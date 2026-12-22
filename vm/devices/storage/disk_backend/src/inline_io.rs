// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Lets a frontend allow serialized blocking disk I/O to run inline.
//!
//! Some backends do blocking I/O that the host kernel serializes, such as
//! `disk_file`'s on a Windows handle opened without `FILE_FLAG_OVERLAPPED`.
//! Handing that I/O to a thread pool adds no concurrency, only a switch to a
//! pool thread and back for every I/O. Running it inline instead blocks the
//! thread that polls it, which costs nothing only when that thread does no
//! other work, and only the frontend knows whether it does: a virtio-blk
//! queue's thread serves one disk, while a storvsp channel's or an NVMe
//! queue's serves every disk behind it.
//!
//! So a frontend whose thread serves one disk polls that disk's I/O under an
//! [`InlineIo`] grant, and a backend runs its serialized I/O inline only when
//! [`claim`] allows it.

use inspect::Inspect;
use loan_cell::LoanCell;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

thread_local! {
    static CURRENT: LoanCell<InlineIo> = const { LoanCell::new() };
}

/// [`InlineIo::owner`] before a file claims the grant. No reference has this
/// address.
const UNCLAIMED: usize = 0;
/// [`InlineIo::owner`] once a second file has claimed the grant. No reference
/// to a live object has this address.
const REVOKED: usize = usize::MAX;

/// A frontend's grant for one file's serialized blocking I/O to run inline on
/// the thread that polls its disk I/O.
///
/// The first file to [`claim`] the grant keeps it. Once a second file claims
/// it, as when a disk spreads its I/O over several files, such as a
/// `disk_striped` disk over its stripes, the grant is revoked for good:
/// running those files' I/O inline would serialize I/O that the pool runs
/// concurrently.
#[derive(Debug, Default)]
pub struct InlineIo {
    /// The address of the claiming file, [`UNCLAIMED`], or [`REVOKED`].
    owner: AtomicUsize,
}

impl InlineIo {
    /// Returns a grant that no file has claimed.
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs `f` with this grant in effect on the current thread.
    ///
    /// The caller asserts that, when the current thread is one that a VM task
    /// driver dedicates to a target VP, it does no work other than the I/O of
    /// the one disk that `f` polls, so that blocking it stalls nothing else.
    pub fn enter<R>(&self, f: impl FnOnce() -> R) -> R {
        CURRENT.with(|current| current.lend(self, f))
    }
}

impl Inspect for InlineIo {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.value(match self.owner.load(Ordering::Relaxed) {
            UNCLAIMED => "unclaimed",
            REVOKED => "revoked",
            _ => "claimed",
        });
    }
}

/// Returns whether blocking I/O to `file` may run inline on the current
/// thread, claiming the current grant for it.
///
/// It may when the current thread is one that a VM task driver dedicates to a
/// target VP, under an [`InlineIo`] grant that no other file has claimed.
/// `file` is the object through which the backend issues the I/O, such as its
/// shared file handle, whose address identifies the file. A backend asks only
/// for I/O that the kernel serializes: I/O that could otherwise run
/// concurrently would lose that concurrency inline.
pub fn claim<T: ?Sized>(file: &T) -> bool {
    let file = std::ptr::from_ref(file).cast::<()>().addr();
    vmcore::vm_task::thread::is_dedicated_thread()
        && CURRENT.with(|current| {
            current.borrow(|grant| {
                let Some(grant) = grant else {
                    return false;
                };
                match grant.owner.compare_exchange(
                    UNCLAIMED,
                    file,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => true,
                    Err(owner) if owner == file => true,
                    Err(_) => {
                        grant.owner.store(REVOKED, Ordering::Relaxed);
                        false
                    }
                }
            })
        })
}

#[cfg(test)]
mod tests {
    use super::InlineIo;
    use super::claim;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use pal_async::task::Spawn;
    use vmcore::vm_task::VmTaskDriverSource;
    use vmcore::vm_task::thread::ThreadDriverBackend;

    /// Runs `f` on a thread that `ThreadDriverBackend` dedicates to a target
    /// VP, as it does for each virtio-blk queue.
    async fn on_dedicated_thread<T: 'static + Send>(
        driver: &DefaultDriver,
        f: impl 'static + Send + FnOnce() -> T,
    ) -> T {
        let source = VmTaskDriverSource::new(ThreadDriverBackend::new(driver.clone()));
        let queue = source.builder().target_vp(0).build("queue");
        queue.spawn("claim", async move { f() }).await
    }

    #[async_test]
    async fn claim_needs_a_grant_on_a_dedicated_thread(driver: DefaultDriver) {
        let file = 0u8;
        assert!(
            !InlineIo::new().enter(|| claim(&file)),
            "a shared executor must not block on I/O"
        );
        assert!(!on_dedicated_thread(&driver, || claim(&0u8)).await);
        let (inside, after) = on_dedicated_thread(&driver, || {
            let file = 0u8;
            let grant = InlineIo::new();
            (grant.enter(|| claim(&file)), claim(&file))
        })
        .await;
        assert!(inside);
        assert!(!after, "the grant ends with enter");
    }

    #[async_test]
    async fn second_file_revokes_the_grant(driver: DefaultDriver) {
        let claims = on_dedicated_thread(&driver, || {
            let files = [0u8; 2];
            let grant = InlineIo::new();
            [0, 0, 1, 0, 1].map(|file| grant.enter(|| claim(&files[file])))
        })
        .await;
        assert_eq!(claims, [true, true, false, false, false]);
    }
}

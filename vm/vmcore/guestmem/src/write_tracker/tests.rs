// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::AccessType;
use crate::AlignedHeapMemory;
use crate::GuestMemory;
use crate::GuestMemoryAccess;
use crate::GuestMemoryBackingError;
use crate::PageFaultAction;
use guestmem_core::ranges::PagedRange;
use parking_lot::Mutex;
use sparse_mmap::SparseMapping;
use std::ptr::NonNull;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;
use test_with_tracing::test;

#[derive(Default)]
struct Recorder(Mutex<Vec<Range<u64>>>);

impl WriteObserver for Recorder {
    fn notify_write(&self, range: Range<u64>) {
        self.0.lock().push(range);
    }
}

struct Observed<T> {
    backing: T,
    tracker: WriteTracker,
}

// SAFETY: all pointer and fallback contracts are provided by the inner backing.
unsafe impl<T: GuestMemoryAccess> GuestMemoryAccess for Observed<T> {
    fn mapping(&self) -> Option<NonNull<u8>> {
        self.backing.mapping()
    }

    fn max_address(&self) -> u64 {
        self.backing.max_address()
    }

    fn write_tracker(&self) -> Option<WriteTracker> {
        Some(self.tracker.clone())
    }

    fn cache_backing(&self) -> Option<crate::cached::CacheBacking> {
        self.backing.cache_backing()
    }

    fn page_fault(&self, address: u64, len: usize, write: bool, bitmap: bool) -> PageFaultAction {
        self.backing.page_fault(address, len, write, bitmap)
    }

    unsafe fn write_fallback(
        &self,
        address: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        // SAFETY: the caller supplies the source buffer contract.
        unsafe { self.backing.write_fallback(address, src, len) }
    }

    fn fill_fallback(
        &self,
        address: u64,
        value: u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        self.backing.fill_fallback(address, value, len)
    }

    fn supports_kernel_lock(&self) -> bool {
        true
    }

    fn supports_user_lock(&self) -> bool {
        true
    }

    fn lock_kernel_gpns(&self, _: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        panic!("observed views must not call backing lock hooks")
    }

    fn lock_user_gpns(&self, _: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        panic!("observed views must not call backing lock hooks")
    }

    fn subrange(
        &self,
        _: u64,
        _: u64,
        _: bool,
    ) -> Result<Option<GuestMemory>, GuestMemoryBackingError> {
        panic!("observed views must not call custom subrange hooks")
    }

    fn base_iova(&self) -> Option<u64> {
        Some(0)
    }

    fn sharing(&self) -> Option<crate::GuestMemorySharing> {
        panic!("observed views must not expose backing sharing handles")
    }
}

#[test]
fn cached_views_preserve_write_observation() {
    let recorder = Arc::new(Recorder::default());
    let gm = GuestMemory::new(
        "observed-cache",
        Observed {
            backing: AlignedHeapMemory::new(4096),
            tracker: WriteTracker::new(recorder.clone()),
        },
    );
    let subrange = gm.subrange(64, 32, true).unwrap();
    let mut cache = gm.cache_range(64, 32);
    let mut alias = subrange.cache_range(0, 32);
    crate::cached::with_access(|scope| {
        cache.access(scope).write_plain(0, &42u64).unwrap();
        alias.access(scope).write_at(8, &[1, 2]).unwrap();
        assert_eq!(alias.access(scope).read_plain::<u64>(0).unwrap(), 42);
    });
    assert_eq!(*recorder.0.lock(), [64..72, 72..74]);
}

#[test]
fn mapped_writes_and_nonwriting_accesses() {
    let recorder = Arc::new(Recorder::default());
    let gm = GuestMemory::new(
        "observed",
        Observed {
            backing: AlignedHeapMemory::new(4096),
            tracker: WriteTracker::new(recorder.clone()),
        },
    );
    gm.write_at(1, &[1, 2, 3]).unwrap();
    gm.fill_at(5, 9, 3).unwrap();
    gm.write_plain(8, &42u64).unwrap();
    gm.write_from_atomic(20, &[AtomicU8::new(7)]).unwrap();
    assert!(gm.compare_exchange(8, 41u64, 3).unwrap().is_err());
    assert!(gm.compare_exchange(8, 42u64, 3).unwrap().is_ok());
    gm.probe_gpa_writable(30).unwrap();
    assert_eq!(
        *recorder.0.lock(),
        [1..4, 5..8, 8..16, 20..21, 8..16, 8..16, 30..31]
    );
    recorder.0.lock().clear();
    gm.read_at(1, &mut [0; 3]).unwrap();
    assert_eq!(gm.read_plain::<u64>(8).unwrap(), 3);
    gm.probe_gpa_readable(0).unwrap();
    gm.write_at(u64::MAX, &[]).unwrap();
    gm.fill_at(u64::MAX, 0, 0).unwrap();
    gm.write_plain(0, &[0u8; 0]).unwrap();
    assert!(gm.write_at(u64::MAX, &[0, 1]).is_err());
    assert!(gm.write_at(4095, &[0, 1]).is_err());
    assert!(recorder.0.lock().is_empty());
}

struct Fallback {
    bytes: AlignedHeapMemory,
    fail: bool,
    panic_after_write: bool,
    pause: Option<(mpsc::SyncSender<()>, Mutex<mpsc::Receiver<()>>)>,
}

impl Fallback {
    fn new(fail: bool) -> Self {
        Self {
            bytes: AlignedHeapMemory::new(4096),
            fail,
            panic_after_write: false,
            pause: None,
        }
    }
}

// SAFETY: no public mapping is exposed, and copies use the inner allocation.
unsafe impl GuestMemoryAccess for Fallback {
    fn mapping(&self) -> Option<NonNull<u8>> {
        None
    }

    fn max_address(&self) -> u64 {
        4096
    }

    unsafe fn write_fallback(
        &self,
        address: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        if let Some((entered, release)) = &self.pause {
            entered.send(()).unwrap();
            release.lock().recv().unwrap();
        }
        let count = if self.fail { len.min(2) } else { len };
        // SAFETY: GuestMemory validates the range, and the caller provides src.
        unsafe {
            trycopy::try_copy(
                src,
                self.bytes.mapping().unwrap().as_ptr().add(address as usize),
                count,
            )
        }
        .unwrap();
        assert!(!self.panic_after_write, "backing panic after partial write");
        if self.fail {
            Err(GuestMemoryBackingError::other(
                address + count as u64,
                crate::NotMapped,
            ))
        } else {
            Ok(())
        }
    }

    fn fill_fallback(
        &self,
        address: u64,
        value: u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        // SAFETY: the temporary buffer is readable for the entire call.
        unsafe { self.write_fallback(address, vec![value; len].as_ptr(), len) }
    }
}

#[test]
fn fallback_unwind_notifies_and_completes_rcu_scope() {
    let recorder = Arc::new(Recorder::default());
    let tracker = WriteTracker::new(recorder.clone());
    let mut backing = Fallback::new(true);
    backing.panic_after_write = true;
    let backing = Arc::new(backing);
    let gm = GuestMemory::new(
        "unwinding-fallback",
        Observed {
            backing: backing.clone(),
            tracker: tracker.clone(),
        },
    );
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| gm.write_at(10, &[3; 5])));
    assert!(result.is_err());
    tracker.register(|| {
        assert_eq!(backing.bytes[10].load(Ordering::Relaxed), 3);
        assert_eq!(backing.bytes[11].load(Ordering::Relaxed), 3);
        assert_eq!(backing.bytes[12].load(Ordering::Relaxed), 0);
        assert_eq!(*recorder.0.lock(), [10..15]);
    });
}

#[test]
fn fallback_partial_errors_and_multi_region_translation() {
    let recorder = Arc::new(Recorder::default());
    let tracker = WriteTracker::new(recorder.clone());
    let backing = Arc::new(Fallback::new(true));
    let gm = GuestMemory::new_multi_region(
        "fallback-multi",
        8192,
        vec![
            Some(Observed {
                backing: backing.clone(),
                tracker: tracker.clone(),
            }),
            Some(Observed {
                backing: backing.clone(),
                tracker: tracker.with_offset(0x10000).unwrap(),
            }),
        ],
    )
    .unwrap();
    assert!(gm.write_at(8192 + 10, &[3; 5]).is_err());
    assert_eq!(backing.bytes[10].load(Ordering::Relaxed), 3);
    assert_eq!(backing.bytes[11].load(Ordering::Relaxed), 3);
    assert_eq!(backing.bytes[12].load(Ordering::Relaxed), 0);
    let subrange = gm.subrange(8192 + 1, 100, true).unwrap();
    let nested = subrange.clone().subrange(3, 50, true).unwrap();
    assert!(nested.fill_at(2, 7, 5).is_err());
    assert_eq!(backing.bytes[6].load(Ordering::Relaxed), 7);
    assert_eq!(*recorder.0.lock(), [0x1000a..0x1000f, 0x10006..0x1000b]);
}

#[test]
fn mapped_multi_region_nested_unaligned_clones() {
    let recorder = Arc::new(Recorder::default());
    let tracker = WriteTracker::new(recorder.clone());
    let gm = GuestMemory::new_multi_region(
        "mapped-multi",
        8192,
        vec![
            None,
            Some(Observed {
                backing: AlignedHeapMemory::new(4096),
                tracker: tracker.with_offset(9000).unwrap(),
            }),
        ],
    )
    .unwrap();
    gm.clone().write_at(8192 + 2, &[8; 2]).unwrap();
    let subrange = gm.subrange(8193, 100, true).unwrap();
    let nested = subrange.subrange(7, 50, true).unwrap();
    nested.clone().write_plain(3, &17u8).unwrap();
    let mut cached = nested.cache_range(0, 20);
    crate::cached::with_access(|scope| {
        cached.access(scope).write_at(4, &[1, 2]).unwrap();
        cached.access(scope).write_plain(6, &3u16).unwrap();
    });
    assert_eq!(gm.read_plain::<u8>(8192 + 11).unwrap(), 17);
    assert_eq!(
        *recorder.0.lock(),
        [9002..9004, 9011..9012, 9012..9014, 9014..9016]
    );
}

#[test]
fn partial_mapped_fault_notifies_before_error_returns() {
    let recorder = Arc::new(Recorder::default());
    let mapping = Arc::new(SparseMapping::new(8192).unwrap());
    mapping.alloc(0, 4096).unwrap();
    let gm = GuestMemory::new(
        "prefix-fault",
        Observed {
            backing: mapping.clone(),
            tracker: WriteTracker::new(recorder.clone()),
        },
    );
    assert!(gm.write_at(4096 - 64, &[0x5a; 128]).is_err());
    let mut prefix = [0; 64];
    gm.read_at(4096 - 64, &mut prefix).unwrap();
    assert_eq!(prefix, [0x5a; 64]);
    assert_eq!(*recorder.0.lock(), [4032..4160]);
}

#[test]
fn observed_views_deny_all_pointer_exposure() {
    struct NoRange;
    // SAFETY: this collector retains no references; observed views reject locking.
    unsafe impl<'a> crate::LockedRange<'a> for NoRange {
        fn push_sub_range(&mut self, _: &'a [AtomicU8]) {
            panic!("observed views must not expose locked ranges");
        }
    }
    let gm = GuestMemory::new(
        "no-pointers",
        Observed {
            backing: AlignedHeapMemory::new(8192),
            tracker: WriteTracker::new(Arc::new(Recorder::default())),
        },
    );
    let range = gm.subrange(0, 4096, true).unwrap();
    for view in [&gm, &range] {
        assert!(!view.supports_user_lock());
        assert!(!view.supports_kernel_lock());
        assert!(view.full_mapping().is_none());
        assert!(view.sharing().is_none());
        assert!(view.iova(0).is_none());
        assert!(view.inner_buf().is_none());
        for access in [AccessType::Read, AccessType::Write] {
            assert!(view.lock_user_gpns(access, &[0]).is_err());
            assert!(view.lock_kernel_gpns(access, &[0]).is_err());
            assert!(
                view.lock_range(access, PagedRange::new(0, 1, &[0]).unwrap(), NoRange)
                    .is_err()
            );
        }
    }
}

#[test]
fn translated_overflow_is_rejected_without_writing_or_notifying() {
    let recorder = Arc::new(Recorder::default());
    let tracker = WriteTracker::new(recorder.clone())
        .with_offset(u64::MAX - 2)
        .unwrap();
    assert!(tracker.with_offset(3).is_err());
    assert!(tracker.notify_write(1, 2).is_err());
    tracker.notify_write(u64::MAX, 0).unwrap();
    let backing = Arc::new(AlignedHeapMemory::new(4096));
    let gm = GuestMemory::new(
        "overflow",
        Observed {
            backing: backing.clone(),
            tracker,
        },
    );
    assert!(gm.write_at(1, &[1, 2]).is_err());
    let mut cached = gm.cache_range(0, 16);
    crate::cached::with_access(|scope| {
        assert!(cached.access(scope).write_at(1, &[1, 2]).is_err());
        assert!(cached.access(scope).write_plain(1, &1u16).is_err());
        cached.access(scope).write_at(0, &[]).unwrap();
    });
    assert!(gm.subrange(3, 1, false).is_err());
    assert_eq!(backing[1].load(Ordering::Relaxed), 0);
    assert!(recorder.0.lock().is_empty());
}

#[test]
fn registration_publishes_before_waiting_for_write_and_callback() {
    struct PausedObserver {
        entered: mpsc::SyncSender<()>,
        release: Mutex<mpsc::Receiver<()>>,
        completed: AtomicBool,
    }
    impl WriteObserver for PausedObserver {
        fn notify_write(&self, _: Range<u64>) {
            self.entered.send(()).unwrap();
            self.release.lock().recv().unwrap();
            self.completed.store(true, Ordering::SeqCst);
        }
    }
    let (in_write, writing) = mpsc::sync_channel(0);
    let (release_write, write_released) = mpsc::sync_channel(0);
    let (in_callback, callback) = mpsc::sync_channel(0);
    let (release_callback, callback_released) = mpsc::sync_channel(0);
    let observer = Arc::new(PausedObserver {
        entered: in_callback,
        release: Mutex::new(callback_released),
        completed: AtomicBool::new(false),
    });
    let tracker = WriteTracker::new(observer.clone());
    let mut backing = Fallback::new(false);
    backing.pause = Some((in_write, Mutex::new(write_released)));
    let gm = GuestMemory::new(
        "paused",
        Observed {
            backing,
            tracker: tracker.clone(),
        },
    );
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| gm.write_at(0, &[1]).unwrap());
        writing.recv().unwrap();
        let (published, publication) = mpsc::sync_channel(0);
        let (done, completion) = mpsc::channel();
        let registration_tracker = &tracker;
        let registration_observer = &observer;
        let registration = scope.spawn(move || {
            registration_tracker.register(|| published.send(()).unwrap());
            assert!(registration_observer.completed.load(Ordering::SeqCst));
            done.send(()).unwrap();
        });
        publication.recv().unwrap();
        let waited_for_write = matches!(
            completion.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        release_write.send(()).unwrap();
        callback.recv().unwrap();
        let waited_for_callback = matches!(
            completion.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        release_callback.send(()).unwrap();
        registration.join().unwrap();
        writer.join().unwrap();
        assert!(waited_for_write);
        assert!(waited_for_callback);
    });
}

#[test]
fn writers_do_not_wait_for_registration_and_can_invalidate_it() {
    struct Validity(AtomicBool);
    impl WriteObserver for Validity {
        fn notify_write(&self, _: Range<u64>) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
    let validity = Arc::new(Validity(AtomicBool::new(false)));
    let tracker = WriteTracker::new(validity.clone());
    let gm = GuestMemory::new(
        "registration",
        Observed {
            backing: AlignedHeapMemory::new(4096),
            tracker: tracker.clone(),
        },
    );
    std::thread::scope(|scope| {
        let (done, completed) = mpsc::channel();
        let (writer, wrote_during_publication) = tracker.register(|| {
            validity.0.store(true, Ordering::SeqCst);
            let gm = &gm;
            let writer = scope.spawn(move || {
                gm.write_at(0, &[1]).unwrap();
                done.send(()).unwrap();
            });
            let completed = completed.recv_timeout(Duration::from_secs(5)).is_ok();
            (writer, completed)
        });
        writer.join().unwrap();
        assert!(wrote_during_publication);
    });
    assert!(!validity.0.load(Ordering::SeqCst));
    assert_eq!(gm.read_plain::<u8>(0).unwrap(), 1);
}

#[test]
fn cached_scope_keeps_post_write_invalidation_inside_registration_grace_period() {
    struct Validity(AtomicBool);
    impl WriteObserver for Validity {
        fn notify_write(&self, _: Range<u64>) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
    let validity = Arc::new(Validity(AtomicBool::new(false)));
    let tracker = WriteTracker::new(validity.clone());
    let gm = GuestMemory::new(
        "cached-registration",
        Observed {
            backing: AlignedHeapMemory::new(4096),
            tracker: tracker.clone(),
        },
    );
    let (entered, reader) = mpsc::sync_channel(0);
    let (write, writing) = mpsc::sync_channel(0);
    let (written, notification) = mpsc::sync_channel(0);
    let (release, released) = mpsc::sync_channel(0);
    std::thread::scope(|scope| {
        let memory = &gm;
        let writer = scope.spawn(move || {
            let mut cached = memory.cache_range(0, 16);
            crate::cached::with_access(|scope| {
                let access = cached.access(scope);
                entered.send(()).unwrap();
                writing.recv().unwrap();
                access.write_plain(0, &42u64).unwrap();
                written.send(()).unwrap();
                released.recv().unwrap();
            });
        });
        reader.recv().unwrap();
        let (published, publication) = mpsc::sync_channel(0);
        let (done, completion) = mpsc::channel();
        let registration_tracker = &tracker;
        let registration_validity = &validity;
        let registration = scope.spawn(move || {
            registration_tracker.register(|| {
                registration_validity.0.store(true, Ordering::SeqCst);
                published.send(()).unwrap();
            });
            done.send(()).unwrap();
        });
        publication.recv().unwrap();
        write.send(()).unwrap();
        notification.recv().unwrap();
        let waited_for_scope = matches!(
            completion.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        release.send(()).unwrap();
        writer.join().unwrap();
        registration.join().unwrap();
        assert!(waited_for_scope);
    });
    assert!(!validity.0.load(Ordering::SeqCst));
    assert_eq!(gm.read_plain::<u64>(0).unwrap(), 42);
}

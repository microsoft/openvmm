// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::ops::Range;
use std::sync::Arc;
use thiserror::Error;

/// Observes completed external write attempts, including attempts that fail
/// after modifying memory or unwind. The range is conservative, not an exact
/// written prefix.
///
/// Callbacks run inside the guest-memory RCU domain, before the writer returns.
/// They should cheaply ignore unwatched ranges and invalidate matching
/// observations. They must not reenter writes or registration, perform remote
/// transport, or block on work waiting for this RCU reader. Callbacks must not
/// panic, including when invoked while a backing operation is unwinding.
pub trait WriteObserver: Send + Sync {
    /// Invalidates observations of the supplied range before the writer returns.
    fn notify_write(&self, range: Range<u64>);
}

struct Inner {
    observer: Arc<dyn WriteObserver>,
}

/// External-write observation and an address-space translation.
///
/// Mediated writes and their callbacks run in the guest-memory RCU domain,
/// without acquiring a registration lock. [`Self::register`] publishes an
/// invalidation target and waits for a grace period before returning it.
/// Observers own watch granularity, range filtering, and validity tokens.
///
/// RCU can span backing fault handling. Callbacks, registration, and backing
/// fault handlers must not form wait cycles. Initial integrations should use
/// eager, local mappings rather than remote or blocking fault resolution.
#[derive(Clone)]
pub struct WriteTracker {
    inner: Arc<Inner>,
    offset: u64,
}

impl std::fmt::Debug for WriteTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteTracker")
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

/// The translated write range cannot be represented.
#[derive(Debug, Error)]
#[error("write observer address overflow")]
pub struct WriteTrackerError;

impl WriteTracker {
    /// Creates a tracker for an observer's address space.
    pub fn new(observer: Arc<dyn WriteObserver>) -> Self {
        Self {
            inner: Arc::new(Inner { observer }),
            offset: 0,
        }
    }

    /// Publishes an invalidation target, then waits for a write grace period.
    ///
    /// `publish` must make the target visible to write callbacks before
    /// returning, without holding locks needed by those callbacks across this
    /// call. Do not expose the observation for use until this method returns.
    /// The observer must also synchronize publication with its callback's
    /// lookup; the grace period does not make an unsynchronized registry safe.
    ///
    /// The grace period drains writes and callbacks that could have missed
    /// publication. Later writes may invalidate the target during or after
    /// registration, so callers must check its validity. This does not exclude
    /// writes or capture an atomic snapshot: read bytes only after registration
    /// and validate the observation after reading.
    ///
    /// Must not be called inside a guest-memory RCU scope, including a write
    /// callback or [`crate::cached::with_access`].
    pub fn register<T>(&self, publish: impl FnOnce() -> T) -> T {
        let observation = publish();
        crate::rcu().synchronize_blocking();
        observation
    }

    /// Creates a descriptor whose address zero is `offset` in this descriptor.
    pub fn with_offset(&self, offset: u64) -> Result<Self, WriteTrackerError> {
        Ok(Self {
            inner: self.inner.clone(),
            offset: self.offset.checked_add(offset).ok_or(WriteTrackerError)?,
        })
    }

    /// Whether descriptors share their callback and address-space origin.
    pub fn same_domain(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner) && self.offset == other.offset
    }

    /// Notifies after a mapping change, inside the guest-memory RCU domain.
    ///
    /// Empty ranges do not notify. Overflow is rejected without a callback.
    /// This does not protect a preceding mapping change. Mediated writes
    /// instead keep both the memory operation and callback in one RCU scope.
    pub fn notify_write(&self, address: u64, len: usize) -> Result<(), WriteTrackerError> {
        if len != 0 {
            let attempt = self.begin_write(address, len)?;
            crate::rcu().run(|| drop(attempt));
        }
        Ok(())
    }

    pub(crate) fn begin_write(
        &self,
        address: u64,
        len: usize,
    ) -> Result<WriteAttempt<'_>, WriteTrackerError> {
        let start = self.offset.checked_add(address).ok_or(WriteTrackerError)?;
        let end = start.checked_add(len as u64).ok_or(WriteTrackerError)?;
        Ok(WriteAttempt {
            tracker: self,
            range: start..end,
        })
    }
}

pub(crate) struct WriteAttempt<'a> {
    tracker: &'a WriteTracker,
    range: Range<u64>,
}

impl Drop for WriteAttempt<'_> {
    fn drop(&mut self) {
        // The caller keeps this attempt inside its RCU scope, even on unwind.
        self.tracker.inner.observer.notify_write(self.range.clone());
    }
}

#[cfg(test)]
mod tests;

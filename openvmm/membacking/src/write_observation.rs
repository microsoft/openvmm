// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest bytes can change without a write through `GuestMemory`. Replacing or
//! removing a mapping changes what a guest physical address refers to. Discarding
//! pages can change their contents even when the mapping stays in place.
//!
//! Report both kinds of change using the canonical GPA range, after the change
//! and outside the mapping index lock. For a synchronous backing write, enter
//! guest-memory RCU before touching the bytes and stay there through notification
//! so that registration waits for the whole operation. Never await in that scope.
//!
//! Without `write-observation`, this type holds no state and sends no notifications.

use crate::MemoryObservationError;
use memory_range::MemoryRange;

#[derive(Debug, Default)]
pub(crate) struct WriteObservation {
    #[cfg(feature = "write-observation")]
    tracker: Option<guestmem::WriteTracker>,
}

#[cfg(feature = "write-observation")]
impl WriteObservation {
    pub(crate) fn new(tracker: Option<guestmem::WriteTracker>) -> Self {
        Self { tracker }
    }

    pub(crate) fn tracker(&self) -> Option<guestmem::WriteTracker> {
        self.tracker.clone()
    }

    pub(crate) fn is_observed(&self) -> bool {
        self.tracker.is_some()
    }

    pub(crate) fn validate_size(&self, len: u64) -> Result<(), MemoryObservationError> {
        if let Some(tracker) = &self.tracker {
            tracker
                .with_offset(len)
                .map_err(|_| MemoryObservationError::AddressOverflow)?;
        }
        Ok(())
    }

    /// Run `during` and notify before leaving the RCU scope. The drop guard
    /// covers partial changes even if `during` returns an error or unwinds.
    pub(crate) fn modify<T>(&self, range: MemoryRange, during: impl FnOnce() -> T) -> T {
        if self.tracker.is_none() {
            return during();
        }
        struct Notify<'a> {
            observation: &'a WriteObservation,
            range: MemoryRange,
        }
        impl Drop for Notify<'_> {
            fn drop(&mut self) {
                self.observation.notify_mapping_change(self.range);
            }
        }
        guestmem::cached::with_access(|_| {
            let notify = Notify {
                observation: self,
                range,
            };
            let result = during();
            drop(notify);
            result
        })
    }

    pub(crate) fn notify_mapping_change(&self, range: MemoryRange) {
        // Callbacks may inspect local mappings; call outside the index lock.
        if let Some(tracker) = &self.tracker {
            tracker
                .notify_write(range.start(), range.len() as usize)
                .expect("mapper ranges fit in the canonical guest address space");
        }
    }
}

#[cfg(not(feature = "write-observation"))]
impl WriteObservation {
    pub(crate) fn is_observed(&self) -> bool {
        false
    }

    pub(crate) fn validate_size(&self, _len: u64) -> Result<(), MemoryObservationError> {
        Ok(())
    }

    pub(crate) fn notify_mapping_change(&self, _range: MemoryRange) {}

    pub(crate) fn modify<T>(&self, _range: MemoryRange, during: impl FnOnce() -> T) -> T {
        during()
    }
}

#[cfg(all(test, feature = "write-observation"))]
mod tests {
    use super::*;
    use std::ops::Range;
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::Duration;
    use test_with_tracing::test;

    #[derive(Default)]
    struct Observer(parking_lot::Mutex<Vec<Range<u64>>>);

    impl guestmem::WriteObserver for Observer {
        fn notify_write(&self, range: Range<u64>) {
            self.0.lock().push(range);
        }
    }

    #[test]
    fn backing_mutation_errors_and_unwind_preserve_notification() {
        let observer = Arc::new(Observer::default());
        let tracker = guestmem::WriteTracker::new(observer.clone());
        let _registration = tracker
            .register(0..4096, |registration| registration)
            .unwrap();
        let observation = WriteObservation::new(Some(tracker));
        let range = MemoryRange::new(0..4096);
        let result = observation.modify(range, || Err::<(), _>("partial failure"));
        assert_eq!(result, Err("partial failure"));
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            observation.modify(range, || panic!("partial mutation"));
        }));
        assert!(panic.is_err());
        assert_eq!(*observer.0.lock(), [0..4096, 0..4096]);
    }

    #[test]
    fn registration_drains_an_inflight_raw_backing_mutation_and_its_notification() {
        let observer = Arc::new(Observer::default());
        let tracker = guestmem::WriteTracker::new(observer.clone());
        let observation = WriteObservation::new(Some(tracker.clone()));
        let (started, writing) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let (published, publishing) = mpsc::channel();
        let (finished, registered) = mpsc::channel();
        std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                observation.modify(MemoryRange::new(0..4096), || {
                    started.send(()).unwrap();
                    resume.recv_timeout(Duration::from_secs(3)).unwrap();
                })
            });
            writing.recv_timeout(Duration::from_secs(3)).unwrap();
            let registrar = scope.spawn(|| {
                let _registration = tracker
                    .register(0..4096, |registration| {
                        published.send(()).unwrap();
                        registration
                    })
                    .unwrap();
                finished.send(()).unwrap();
            });
            publishing.recv_timeout(Duration::from_secs(3)).unwrap();
            let early = registered.recv_timeout(Duration::from_millis(100));
            release.send(()).unwrap();
            writer.join().unwrap();
            registrar.join().unwrap();
            assert!(matches!(early, Err(mpsc::RecvTimeoutError::Timeout)));
            registered.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        assert_eq!(*observer.0.lock(), [0..4096]);
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Connects `membacking` to `guestmem`'s optional page-level write
//! notifications.
//!
//! When an observer is configured, this module binds one fixed notification
//! bitmap to the primary `VaMapper` for the full guest address reservation.
//! Ordinary `GuestMemory` writes and out-of-band backing changes (mapping,
//! unmapping, decommitting, and discarding RAM) consume the same one-shot page
//! bits. Backing mutations notify after the change and outside the mapper's
//! index lock, including after errors; delivery is not guaranteed on unwind.
//! The consumer owns all watch records, invalidation policy, and callback-state
//! synchronization.

use crate::MemoryObservationError;
use memory_range::MemoryRange;

#[derive(Default)]
pub(crate) struct WriteObserverConfig {
    #[cfg(feature = "write-observation")]
    observer: Option<std::sync::Arc<dyn guestmem::WriteObserver>>,
}

impl std::fmt::Debug for WriteObserverConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteObserverConfig")
            .field("observed", &self.is_observed())
            .finish()
    }
}

impl WriteObserverConfig {
    #[cfg(feature = "write-observation")]
    pub(crate) fn new(observer: Option<std::sync::Arc<dyn guestmem::WriteObserver>>) -> Self {
        Self { observer }
    }

    pub(crate) fn is_observed(&self) -> bool {
        #[cfg(feature = "write-observation")]
        {
            self.observer.is_some()
        }
        #[cfg(not(feature = "write-observation"))]
        {
            false
        }
    }

    pub(crate) fn bind(self, len: u64) -> Result<WriteObservation, MemoryObservationError> {
        #[cfg(feature = "write-observation")]
        {
            Ok(WriteObservation {
                notifier: self
                    .observer
                    .map(|observer| guestmem::WriteNotifier::new(0..len, observer))
                    .transpose()
                    .map_err(MemoryObservationError::Bitmap)?,
            })
        }
        #[cfg(not(feature = "write-observation"))]
        {
            let _ = len;
            Ok(WriteObservation::default())
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct WriteObservation {
    #[cfg(feature = "write-observation")]
    notifier: Option<guestmem::WriteNotifier>,
}

#[cfg(feature = "write-observation")]
impl WriteObservation {
    pub(crate) fn notifier(&self) -> Option<guestmem::WriteNotifier> {
        self.notifier.clone()
    }

    pub(crate) fn is_observed(&self) -> bool {
        self.notifier.is_some()
    }

    /// Run `during` and notify before returning, including on errors.
    /// Notifications are not guaranteed if `during` unwinds.
    pub(crate) fn modify<T>(&self, range: MemoryRange, during: impl FnOnce() -> T) -> T {
        let result = during();
        self.notify_mapping_change(range);
        result
    }

    pub(crate) fn notify_mapping_change(&self, range: MemoryRange) {
        // Callbacks may inspect local mappings; call outside the index lock.
        if let Some(notifier) = &self.notifier {
            notifier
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
        fn write_bitmap(
            &self,
            range: Range<u64>,
        ) -> Result<guestmem::WriteBitmap, guestmem::WriteNotifierError> {
            guestmem::WriteBitmap::new(range)
        }

        fn notify_write(&self, range: Range<u64>) {
            self.0.lock().push(range);
        }
    }

    #[test]
    fn backing_mutation_errors_preserve_notification() {
        let observer = Arc::new(Observer::default());
        let observation = WriteObserverConfig::new(Some(observer.clone()))
            .bind(4096)
            .unwrap();
        observation.notifier().unwrap().arm(0..4096).unwrap();
        let range = MemoryRange::new(0..4096);
        let result = observation.modify(range, || Err::<(), _>("partial failure"));
        assert_eq!(result, Err("partial failure"));
        assert_eq!(*observer.0.lock(), [0..4096]);
    }

    #[test]
    fn arming_during_a_raw_backing_mutation_notifies_before_it_returns() {
        let observer = Arc::new(Observer::default());
        let observation = WriteObserverConfig::new(Some(observer.clone()))
            .bind(4096)
            .unwrap();
        let notifier = observation.notifier().unwrap();
        let (started, writing) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                observation.modify(MemoryRange::new(0..4096), || {
                    started.send(()).unwrap();
                    resume.recv_timeout(Duration::from_secs(3)).unwrap();
                })
            });
            writing.recv_timeout(Duration::from_secs(3)).unwrap();
            notifier.arm(0..4096).unwrap();
            release.send(()).unwrap();
            writer.join().unwrap();
        });
        assert_eq!(*observer.0.lock(), [0..4096]);
    }
}

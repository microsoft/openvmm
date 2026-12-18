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

use crate::mapping_manager::VaMapperError;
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

    pub(crate) fn bind(self, len: u64) -> Result<WriteObservation, VaMapperError> {
        #[cfg(feature = "write-observation")]
        {
            Ok(WriteObservation {
                notifier: self
                    .observer
                    .map(|observer| guestmem::WriteNotifier::new(0..len, observer))
                    .transpose()
                    .map_err(VaMapperError::WriteObservation)?,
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
}

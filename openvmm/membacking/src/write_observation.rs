// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Optional write-observation state behind a feature-independent mapping interface.
//!
//! This helper keeps tracker feature gates out of ordinary construction and
//! mapping paths. Without `write-observation`, it is empty and notifications are
//! no-ops; public tracker configuration remains feature-gated.
//!
//! Mapping changes notify in canonical GPA coordinates after the change and
//! outside mapping-index locks, since callbacks may inspect local mappings.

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
}

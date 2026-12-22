// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::cell::UnsafeCell;
use std::fmt::Debug;

/// A wrapper around [`UnsafeCell`] that is [`Sync`] when the inner type is
/// [`Sync`].
///
/// Replace with `std::cell::SyncUnsafeCell` when stabilized.
#[derive(Default)]
pub(crate) struct SyncUnsafeCell<T>(pub UnsafeCell<T>);

impl<T> Debug for SyncUnsafeCell<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Debug::fmt(&self.0, f)
    }
}

impl<T> SyncUnsafeCell<T> {
    pub fn new(value: T) -> Self {
        Self(UnsafeCell::new(value))
    }
}

// SAFETY: no safe operation accesses the contents through `&self` (even
// Debug delegates to UnsafeCell, not T). Users of `get()` must ensure
// exclusive access for mutation; shared reads require `T: Sync`.
unsafe impl<T: Sync> Sync for SyncUnsafeCell<T> {}

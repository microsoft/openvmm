// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Implements the [`MappedDmaTarget`] trait for a wrapped [`MemoryBlock`]
//! returned by [`LowerVtlMemorySpawner`].

// UNSAFETY: Implementing the unsafe `MappedDmaTarget` trait by forwarding to
// the wrapped `MemoryBlock`.
#![expect(unsafe_code)]

use crate::PagesAccessibleToLowerVtl;
use inspect::Inspect;
use user_driver::memory::MappedDmaTarget;
use user_driver::memory::MemoryBlock;

/// A DMA buffer where permissions of the pages have been lowered to allow
/// access to all VTLs.
#[derive(Inspect)]
pub struct LowerVtlDmaBuffer {
    // NOTE: This must be dropped first to restore VTL protections to the
    // underlying pages before we free the MemoryBlock and return any pages to
    // be allocated again.
    pub(crate) _vtl_guard: PagesAccessibleToLowerVtl,
    #[inspect(skip)]
    pub(crate) block: MemoryBlock,
}

// SAFETY: `base()` and `len()` describe the mapping of `block`, which is
// owned by `self`, so it remains mapped for the lifetime of `self`.
unsafe impl MappedDmaTarget for LowerVtlDmaBuffer {
    fn base(&self) -> *const u8 {
        self.block.base()
    }

    fn len(&self) -> usize {
        self.block.len()
    }

    fn pfns(&self) -> &[u64] {
        self.block.pfns()
    }

    fn pfn_bias(&self) -> u64 {
        self.block.pfn_bias()
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use bitvec::order::Lsb0;
use bitvec::slice::BitSlice;
use bitvec::view::BitView;
use memory_range::MemoryRange;
use mesh::MeshPayload;
use std::ops::Range;

/// Committed plug state for one RAM mapping. The owner sends a copy with
/// the mapping, so even a mapper joining after an unplug sees the same bits.
#[derive(Debug, Clone, MeshPayload)]
pub(crate) struct RamPlugState {
    shift: u32,
    /// Granules are aligned to GPA zero, even when a view clips the first or last one.
    first_granule: u64,
    /// One bit per granule, least-significant bit first. Set means plugged.
    bitmap: Vec<u8>,
}

impl RamPlugState {
    pub fn new(view: MemoryRange, granule: u64, plugged: bool) -> Self {
        assert!(granule.is_power_of_two());
        let shift = granule.trailing_zeros();
        let first_granule = view.start() >> shift;
        let count = view.end().div_ceil(granule) - first_granule;
        Self {
            shift,
            first_granule,
            bitmap: vec![if plugged { u8::MAX } else { 0 }; count.div_ceil(8) as usize],
        }
    }

    fn index(&self, address: u64) -> usize {
        ((address >> self.shift) - self.first_granule) as usize
    }

    // Callers clip to a subrange of this mapping. Cache checks need
    // not be page aligned and must include both boundary granules.
    fn indices(&self, start: u64, end: u64) -> Range<usize> {
        if start == end {
            0..0
        } else {
            self.index(start)..self.index(end - 1) + 1
        }
    }

    pub fn bits(&self, start: u64, end: u64) -> &BitSlice<u8, Lsb0> {
        &self.bitmap.view_bits::<Lsb0>()[self.indices(start, end)]
    }

    pub fn is_plugged(&self, address: u64) -> bool {
        self.bitmap.view_bits::<Lsb0>()[self.index(address)]
    }

    pub fn set_plugged(&mut self, range: MemoryRange, plugged: bool) -> bool {
        let indices = self.indices(range.start(), range.end());
        let bits = &mut self.bitmap.view_bits_mut::<Lsb0>()[indices];
        let changed = if plugged { !bits.all() } else { bits.any() };
        if changed {
            bits.fill(plugged);
        }
        changed
    }

    /// Consecutive runs of equal bits, expressed as GPAs and clipped to the
    /// requested range. Never count the unused portion of a boundary granule.
    pub fn runs(&self, range: MemoryRange) -> impl Iterator<Item = (MemoryRange, bool)> + '_ {
        let mut start = range.start();
        let mut bits = self.bits(start, range.end());
        std::iter::from_fn(move || {
            let plugged = *bits.first()?;
            let count = if plugged {
                bits.leading_ones()
            } else {
                bits.leading_zeros()
            };
            bits = &bits[count..];
            let end = if bits.is_empty() {
                range.end()
            } else {
                ((start >> self.shift) + count as u64) << self.shift
            };
            let run = MemoryRange::new(start..end);
            start = end;
            Some((run, plugged))
        })
    }

    pub fn plugged_size(&self, range: MemoryRange) -> u64 {
        self.runs(range)
            .filter_map(|(r, plugged)| plugged.then_some(r.len()))
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn replay_preserves_clipped_granules_and_cross_byte_updates() {
        const PAGE: u64 = 4096;
        const BLOCK: u64 = 512 * PAGE;
        let base = 100 * BLOCK;
        let view = MemoryRange::new(base - PAGE..base + 10 * BLOCK + PAGE);
        let hole = MemoryRange::new(base + 6 * BLOCK..base + 9 * BLOCK);
        let mut state = RamPlugState::new(view, BLOCK, true);
        assert!(state.set_plugged(hole, false));
        assert!(!state.set_plugged(hole, false));
        let wire = mesh::payload::SerializedMessage::from_message(state);
        let state: RamPlugState = wire.into_message().unwrap();
        assert_eq!(
            state.runs(view).collect::<Vec<_>>(),
            [
                (MemoryRange::new(view.start()..hole.start()), true),
                (hole, false),
                (MemoryRange::new(hole.end()..view.end()), true),
            ]
        );
        assert_eq!(state.plugged_size(view), view.len() - hole.len());
        assert!(!state.bits(hole.start() - 1, hole.start() + 1).all());
        assert!(state.is_plugged(view.end() - 1));
    }
}

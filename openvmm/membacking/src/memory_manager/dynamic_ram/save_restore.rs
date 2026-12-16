// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use mesh::payload::Protobuf;

/// Logical RAM state. RAM contents are preserved separately by the VM's
/// memory snapshot or retained backing, as with non-reclaimable RAM.
#[derive(Debug, Clone, Protobuf)]
#[mesh(package = "membacking.dynamic_ram")]
pub struct SavedRamState {
    #[mesh(1)]
    pub(crate) granule: u64,
    #[mesh(2)]
    pub(crate) ranges: Vec<SavedRamRange>,
}

#[derive(Debug, Clone, Protobuf)]
#[mesh(package = "membacking.dynamic_ram")]
pub(crate) struct SavedRamRange {
    #[mesh(1)]
    pub(crate) start: u64,
    #[mesh(2)]
    pub(crate) end: u64,
    #[mesh(3)]
    pub(crate) plugged: bool,
}

impl DynamicRam {
    pub(super) fn save(&self, parts: &[RamPart<'_>]) -> anyhow::Result<SavedRamState> {
        self.check_failed()?;
        let Self {
            granule,
            initially_unplugged: _,
            failed: _,
            failure_watchers: _,
        } = self;
        let mut ranges: Vec<SavedRamRange> = Vec::new();
        for (range, plugged) in parts.iter().flat_map(|part| part.state.runs(part.range)) {
            if let Some(last) = ranges.last_mut()
                && last.end == range.start()
                && last.plugged == plugged
            {
                last.end = range.end();
            } else {
                ranges.push(SavedRamRange {
                    start: range.start(),
                    end: range.end(),
                    plugged,
                });
            }
        }
        Ok(SavedRamState {
            granule: *granule,
            ranges,
        })
    }

    pub(super) async fn restore(
        &mut self,
        mappings: &MappingManagerClient,
        parts: &mut [RamPart<'_>],
        saved: SavedRamState,
    ) -> anyhow::Result<()> {
        self.check_failed()?;
        let SavedRamState { granule, ranges } = saved;
        anyhow::ensure!(granule == self.granule, "saved RAM plug granule differs");
        let mut all = Vec::new();
        let mut plugged = Vec::new();
        let mut end = 0;
        for SavedRamRange {
            start,
            end: range_end,
            plugged: is_plugged,
        } in ranges
        {
            anyhow::ensure!(
                start >= end && start < range_end,
                "invalid saved RAM ranges"
            );
            let range = self.checked_range(start, range_end - start, parts)?;
            all.push(range);
            if is_plugged {
                plugged.push(range);
            }
            end = range_end;
        }
        let expected: Vec<_> =
            memory_range::flatten_ranges(parts.iter().map(|part| part.range)).collect();
        anyhow::ensure!(
            memory_range::flatten_ranges(all).eq(expected),
            "saved RAM geometry differs"
        );
        let current: Vec<_> = memory_range::flatten_ranges(
            parts
                .iter()
                .flat_map(|part| part.state.runs(part.range))
                .filter_map(|(range, plugged)| plugged.then_some(range)),
        )
        .collect();
        let plugged: Vec<_> = memory_range::flatten_ranges(plugged).collect();
        let remove: Vec<_> =
            memory_range::subtract_ranges(current.iter().copied(), plugged.iter().copied())
                .collect();
        let add: Vec<_> = memory_range::subtract_ranges(plugged, current).collect();
        let mut changed = false;
        for (ranges, change) in [(remove, Change::Unplug), (add, Change::Plug)] {
            for range in ranges {
                if let Err(error) = self.change(mappings, parts, range, change).await {
                    if changed && self.failed.is_none() {
                        return Err(self
                            .fail(RemoteError::new(anyhow::anyhow!(
                                "RAM restore failed after changing backing: {error}"
                            )))
                            .into());
                    }
                    return Err(error.into());
                }
                changed = true;
            }
        }
        Ok(())
    }
}

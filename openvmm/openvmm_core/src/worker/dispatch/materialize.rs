// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Materialize logical guest RAM into a standalone file.

use super::LoadedVm;
use anyhow::Context;
use guestmem::GuestMemory;
use memory_range::MemoryRange;
use std::fs::File;
use std::io::BufWriter;
use std::io::Seek;
use std::io::Write;

const COPY_CHUNK_SIZE: u64 = 1024 * 1024;

impl LoadedVm {
    pub(super) fn materialize_memory(&self, mut file: File) -> anyhow::Result<u64> {
        anyhow::ensure!(!self.running, "VM must be paused to materialize guest RAM");

        file.set_len(0)
            .context("failed to truncate materialized memory file")?;
        file.rewind()
            .context("failed to rewind materialized memory file")?;
        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        let bytes = materialize_ranges(
            &self.inner.gm,
            self.inner.mem_layout.ram().iter().map(|range| range.range),
            &mut writer,
        )
        .context("failed to materialize guest RAM")?;
        writer
            .flush()
            .context("failed to flush materialized memory")?;
        writer
            .get_ref()
            .sync_all()
            .context("failed to persist materialized memory")?;
        Ok(bytes)
    }
}

fn materialize_ranges(
    memory: &GuestMemory,
    ranges: impl IntoIterator<Item = MemoryRange>,
    writer: &mut impl Write,
) -> anyhow::Result<u64> {
    let mut buffer = vec![0; COPY_CHUNK_SIZE as usize];
    let mut total = 0u64;

    for range in ranges {
        let mut offset = 0;
        while offset < range.len() {
            let len = range.len().saturating_sub(offset).min(COPY_CHUNK_SIZE);
            let dest = &mut buffer[..len as usize];
            let gpa = range
                .start()
                .checked_add(offset)
                .context("guest RAM range overflow")?;
            memory
                .read_at(gpa, dest)
                .with_context(|| format!("failed to read guest RAM at {gpa:#x}"))?;
            writer.write_all(dest).with_context(|| {
                format!("failed to write materialized guest RAM at output offset {total:#x}")
            })?;
            offset += len;
            total = total
                .checked_add(len)
                .context("materialized guest RAM size overflow")?;
        }
    }

    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::materialize_ranges;
    use guestmem::GuestMemory;
    use memory_range::MemoryRange;

    #[test]
    fn materializes_logical_ram_ranges_in_order() {
        let memory = GuestMemory::allocate(0x8000);
        let first = vec![0x5a; 0x1000];
        let second = vec![0xa5; 0x2000];
        memory.write_at(0x1000, &first).unwrap();
        memory.write_at(0x5000, &second).unwrap();

        let mut output = Vec::new();
        let written = materialize_ranges(
            &memory,
            [
                MemoryRange::new(0x1000..0x2000),
                MemoryRange::new(0x5000..0x7000),
            ],
            &mut output,
        )
        .unwrap();

        assert_eq!(written, 0x3000);
        assert_eq!(&output[..0x1000], &first);
        assert_eq!(&output[0x1000..], &second);
    }
}

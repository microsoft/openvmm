// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

pub(crate) fn clone_or_copy(
    source: &File,
    destination: &File,
    length: u64,
) -> io::Result<&'static str> {
    #[cfg(target_os = "linux")]
    match super::reflink(source, destination) {
        Ok(()) => return Ok("ficlone"),
        Err(error) => tracing::debug!(%error, "FICLONE unavailable"),
    }

    // Discard any extents left by an unsuccessful clone before skipping holes.
    destination.set_len(0)?;
    destination.set_len(length)?;
    #[cfg(target_os = "linux")]
    match allocated_ranges(source, length) {
        Ok(ranges) => {
            copy_nonzero_ranges(source, destination, &ranges)?;
            return Ok("seek-data-hole");
        }
        Err(error) => tracing::debug!(%error, "SEEK_DATA/SEEK_HOLE unavailable"),
    }
    copy_nonzero_ranges(source, destination, &[(0, length)])?;
    Ok("zero-scan")
}

#[cfg(target_os = "linux")]
fn allocated_ranges(file: &File, length: u64) -> io::Result<Vec<(u64, u64)>> {
    use std::os::fd::AsRawFd;

    // Seek on a separate file description so the caller's offset is unchanged.
    let extent_file = File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    let mut ranges = Vec::new();
    let mut cursor = 0;
    while cursor < length {
        let Some(data) = super::seek_data(&extent_file, cursor)? else {
            break;
        };
        if data >= length {
            break;
        }
        let hole = super::seek_hole(&extent_file, data)?.unwrap_or(length);
        if data < cursor || hole <= data || hole > length {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "filesystem returned an invalid sparse extent",
            ));
        }
        ranges.push((data, hole));
        cursor = hole;
    }
    Ok(ranges)
}

fn copy_nonzero_ranges(source: &File, destination: &File, ranges: &[(u64, u64)]) -> io::Result<()> {
    let mut buffer = vec![0; 1024 * 1024];
    for &(mut offset, end) in ranges {
        while offset < end {
            let count = (end - offset).min(buffer.len() as u64) as usize;
            source.read_exact_at(&mut buffer[..count], offset)?;
            write_nonzero_blocks(destination, &buffer[..count], offset)?;
            offset += count as u64;
        }
    }
    Ok(())
}

/// Write adjacent nonzero blocks together, leaving holes even when a large
/// read contains both data and zeros.
fn write_nonzero_blocks(destination: &File, data: &[u8], offset: u64) -> io::Result<()> {
    const BLOCK_SIZE: usize = 4096;

    let mut run_start = None;
    let mut position = 0;
    for block in data.chunks(BLOCK_SIZE) {
        let nonzero = block.iter().any(|byte| *byte != 0);
        match (nonzero, run_start) {
            (true, None) => run_start = Some(position),
            (false, Some(start)) => {
                destination.write_all_at(&data[start..position], offset + start as u64)?;
                run_start = None;
            }
            _ => {}
        }
        position += block.len();
    }
    if let Some(start) = run_start {
        destination.write_all_at(&data[start..], offset + start as u64)?;
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::fs::allocated_file_bytes;
    use std::io::Seek;
    use std::io::SeekFrom;
    use std::io::Write;
    use test_with_tracing::test;

    #[test]
    fn sparse_copy_fallbacks_preserve_extents_and_clone_independence() {
        const MEMORY_SIZE: u64 = 16 * 1024 * 1024;
        const EXTENT_SIZE: u64 = 4096;
        let dir = tempfile::tempdir().unwrap();
        let mut source = tempfile::tempfile().unwrap();
        source.set_len(MEMORY_SIZE).unwrap();
        source.write_all(b"head").unwrap();
        source.seek(SeekFrom::End(-4)).unwrap();
        source.write_all(b"tail").unwrap();
        source.sync_all().unwrap();

        let mut expected = vec![0_u8; MEMORY_SIZE as usize];
        let tail_offset = expected.len() - 4;
        expected[..4].copy_from_slice(b"head");
        expected[tail_offset..].copy_from_slice(b"tail");

        let allocated_ranges = [(0, EXTENT_SIZE), (MEMORY_SIZE - EXTENT_SIZE, MEMORY_SIZE)];
        for (fallback, ranges) in [
            ("allocated-ranges", &allocated_ranges[..]),
            ("zero-scan", &[(0, MEMORY_SIZE)][..]),
        ] {
            let path = dir.path().join(format!("{fallback}.bin"));
            let destination = File::create_new(path).unwrap();
            destination.set_len(MEMORY_SIZE).unwrap();
            copy_nonzero_ranges(&source, &destination, ranges).unwrap();
            destination.sync_all().unwrap();
            let allocated = allocated_file_bytes(&destination, MEMORY_SIZE).unwrap();
            assert!(
                allocated < MEMORY_SIZE / 4,
                "{fallback} allocated {allocated} bytes for a {MEMORY_SIZE}-byte file",
            );
        }

        source.seek(SeekFrom::Start(0)).unwrap();
        source.write_all(b"xxxx").unwrap();
        source.sync_all().unwrap();
        for fallback in ["allocated-ranges", "zero-scan"] {
            assert_eq!(
                std::fs::read(dir.path().join(format!("{fallback}.bin"))).unwrap(),
                expected,
                "{fallback}"
            );
        }
    }

    #[test]
    fn zero_scan_copies_leave_zero_blocks_as_holes() {
        const MEMORY_SIZE: u64 = 16 * 1024 * 1024;
        const MIB: u64 = 1024 * 1024;
        let dir = tempfile::tempdir().unwrap();
        let source_path = dir.path().join("source.bin");
        let source = File::create_new(&source_path).unwrap();
        source.set_len(MEMORY_SIZE).unwrap();
        // One nonzero page in each MiB, which a copy that wrote every read
        // holding a nonzero byte would make dense.
        for mib in 0..MEMORY_SIZE / MIB {
            source
                .write_all_at(&[0x5a; 4096], mib * MIB + 8192)
                .unwrap();
        }
        source.sync_all().unwrap();

        let destination_path = dir.path().join("destination.bin");
        let destination = File::create_new(&destination_path).unwrap();
        destination.set_len(MEMORY_SIZE).unwrap();
        copy_nonzero_ranges(&source, &destination, &[(0, MEMORY_SIZE)]).unwrap();
        destination.sync_all().unwrap();

        let allocated = allocated_file_bytes(&destination, MEMORY_SIZE).unwrap();
        assert!(
            allocated <= MEMORY_SIZE / 16,
            "the copy allocated {allocated} bytes for 64 KiB of nonzero data",
        );
        assert!(
            std::fs::read(&destination_path).unwrap() == std::fs::read(&source_path).unwrap(),
            "the copy differs from its source"
        );
    }
}

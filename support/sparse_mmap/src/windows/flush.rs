// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Flushing modified pages of shared file views to their files.

use super::MappingInfo;
use super::PAGE_SIZE;
use super::SparseMapping;
use std::io;
use std::io::Error;
use windows_sys::Win32::System::Memory::MEM_COMMIT;
use windows_sys::Win32::System::Memory::MEM_MAPPED;
use windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION;
use windows_sys::Win32::System::Memory::PAGE_EXECUTE_READWRITE;
use windows_sys::Win32::System::Memory::PAGE_READWRITE;
use windows_sys::Win32::System::Memory::VirtualQuery;

const MIN_MARK_BYTES_PER_WORKER: usize = 16 * 1024 * 1024;
const MAX_MARK_WORKERS: usize = 8;

/// Runs `op` on disjoint, page-aligned chunks that cover `offset..offset + len`,
/// on up to [`MAX_MARK_WORKERS`] threads, and waits for every chunk, including
/// when one fails.
fn for_each_chunk(
    offset: usize,
    len: usize,
    op: impl Fn(usize, usize) -> io::Result<()> + Sync,
) -> io::Result<()> {
    assert!(offset.is_multiple_of(PAGE_SIZE) && len.is_multiple_of(PAGE_SIZE));
    if len == 0 {
        return Ok(());
    }
    let workers = (len / MIN_MARK_BYTES_PER_WORKER).clamp(1, MAX_MARK_WORKERS);
    if workers == 1 {
        return op(offset, len);
    }

    let chunk_size = (len / PAGE_SIZE).div_ceil(workers) * PAGE_SIZE;
    std::thread::scope(|scope| {
        let op = &op;
        let mut threads = Vec::with_capacity(workers - 1);
        for start in (chunk_size..len).step_by(chunk_size) {
            let chunk_len = (len - start).min(chunk_size);
            threads.push(
                std::thread::Builder::new()
                    .name("mapped-flush".to_owned())
                    .spawn_scoped(scope, move || op(offset + start, chunk_len))?,
            );
        }
        let mut result = op(offset, chunk_size);
        for thread in threads {
            let worker_result = thread.join().expect("mapped-memory flush worker panicked");
            result = result.and(worker_result);
        }
        result
    })
}

/// Marks the range modified before writing it in ascending order.
///
/// NTFS zero-fills a file below a write that starts past its valid data length.
/// Concurrent flushes can therefore duplicate writes, and scattered modified
/// pages cause many small writes. Marking first allows larger sequential writes.
fn mark_then_flush(
    offset: usize,
    len: usize,
    mark: impl Fn(usize, usize) -> io::Result<()> + Sync,
    flush: impl FnOnce(usize, usize) -> io::Result<()>,
) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    for_each_chunk(offset, len, mark)?;
    flush(offset, len)
}

impl SparseMapping {
    /// Flushes a populated local range of shared file views to their files.
    ///
    /// `offset` and `len` must be page-aligned and within the mapping;
    /// otherwise this returns [`io::ErrorKind::InvalidInput`].
    /// A valid empty range is a no-op, including for remote mappings.
    /// Non-empty remote ranges return [`io::ErrorKind::Unsupported`].
    ///
    /// This first marks every page of the range's committed, writable views
    /// modified without changing its contents. Marking uses at most eight
    /// threads, including the caller, and faults in untouched pages too.
    /// Pages with read-only, guard, no-cache, or copy-on-write protections are
    /// left unmarked.
    /// Once marking finishes, each native view is flushed serially in address
    /// order, without splitting a view into concurrent flushes.
    /// The caller remains responsible for any file and directory durability
    /// barriers needed to publish the file.
    pub fn flush(&self, offset: usize, len: usize) -> Result<(), Error> {
        let end = self.validate_offset_len(offset, len)?;
        if len == 0 {
            return Ok(());
        }
        if self.process.is_some() {
            return Err(Error::new(
                io::ErrorKind::Unsupported,
                "flushing a remote mapped view is unsupported",
            ));
        }
        // Keep native view boundaries stable while marking and flushing.
        let mappings = self.mappings.lock();
        let views = &mappings.0[mappings.overlapping(offset, end)];
        let mut next = offset;
        for view in views {
            if view.offset > next || !matches!(view.info, MappingInfo::Section { .. }) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            next = view.end.min(end);
        }
        if next != end {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        mark_then_flush(
            offset,
            len,
            |offset, len| self.mark_writable_pages_modified(offset, len),
            |offset, len| {
                let end = offset + len;
                for view in views {
                    let start = view.offset.max(offset);
                    self.flush_view(start, view.end.min(end) - start)?;
                }
                Ok(())
            },
        )
    }

    /// Writes each page's first byte back to itself in committed, writable
    /// mapped views, so the memory manager treats every such page as modified.
    fn mark_writable_pages_modified(&self, offset: usize, len: usize) -> io::Result<()> {
        let base = self.as_ptr() as usize;
        let end = offset + len;
        let mut region = offset;
        while region < end {
            let mut info = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: the address is within this reservation, and `info` is
            // valid for writes of its size.
            let written = unsafe {
                VirtualQuery(
                    self.as_ptr().byte_add(region),
                    &mut info,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if written == 0 {
                return Err(Error::last_os_error());
            }
            let region_end = (info.BaseAddress as usize + info.RegionSize - base).min(end);
            // Exact protections exclude guard, no-cache, and copy-on-write
            // pages, and deferred-protect views that are still read-only.
            if info.State == MEM_COMMIT
                && info.Type == MEM_MAPPED
                && matches!(info.Protect, PAGE_READWRITE | PAGE_EXECUTE_READWRITE)
            {
                for page in (region..region_end).step_by(PAGE_SIZE) {
                    let byte = self.as_ptr().cast::<u8>().wrapping_add(page);
                    // SAFETY: the page lies within this reservation. A fault
                    // from protection changes or backing I/O is reported.
                    let value =
                        unsafe { trycopy::try_read_volatile(byte) }.map_err(Error::other)?;
                    // A failed exchange means a concurrent write changed the
                    // byte, which also modified the page.
                    // SAFETY: as above.
                    let _ = unsafe { trycopy::try_compare_exchange(byte, value, value) }
                        .map_err(Error::other)?;
                }
            }
            region = region_end;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

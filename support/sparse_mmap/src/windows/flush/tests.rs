// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::MAX_MARK_WORKERS;
use super::MIN_MARK_BYTES_PER_WORKER;
use super::PAGE_SIZE;
use super::SparseMapping;
use super::for_each_chunk;
use super::mark_then_flush;
use pal::windows::Process;
use pal::windows::fs::sparse::allocated_ranges;
use pal::windows::fs::sparse::set_sparse;
use parking_lot::Condvar;
use parking_lot::Mutex;
use std::io;
use std::io::Read;
use std::io::Seek;
use std::ops::Range;
use std::os::windows::io::BorrowedHandle;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;
use test_with_tracing::test;
use windows_sys::Win32::System::Memory::PAGE_READONLY;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const MIB: usize = 1024 * 1024;
const LARGE_RANGE: usize = 128 * MIB;

#[test]
fn for_each_chunk_covers_each_page_once() {
    for len in [
        0,
        PAGE_SIZE,
        MIN_MARK_BYTES_PER_WORKER - PAGE_SIZE,
        MIN_MARK_BYTES_PER_WORKER,
        MIN_MARK_BYTES_PER_WORKER + PAGE_SIZE,
        MIN_MARK_BYTES_PER_WORKER * 2 + PAGE_SIZE,
        LARGE_RANGE,
        MIN_MARK_BYTES_PER_WORKER * 20 + PAGE_SIZE * 3,
    ] {
        let ranges = Mutex::new(Vec::new());
        for_each_chunk(PAGE_SIZE, len, |offset, len| {
            assert!(offset.is_multiple_of(PAGE_SIZE));
            assert!(len.is_multiple_of(PAGE_SIZE));
            assert_ne!(len, 0);
            ranges.lock().push(offset..offset + len);
            Ok(())
        })
        .unwrap();
        let mut ranges = ranges.into_inner();
        ranges.sort_by_key(|range| range.start);
        assert!(ranges.len() <= MAX_MARK_WORKERS);
        let mut end = PAGE_SIZE;
        for range in ranges {
            assert_eq!(range.start, end);
            end = range.end;
        }
        assert_eq!(end, PAGE_SIZE + len);
    }
}

#[test]
fn chunks_are_bounded_parallel_and_join_on_error() {
    let chunk_len = LARGE_RANGE / MAX_MARK_WORKERS;
    for failing_chunk in [None, Some(0), Some(1)] {
        let (started, receiver) = mpsc::channel();
        let released = Mutex::new(false);
        let release = Condvar::new();
        let completed = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let released = &released;
            let release = &release;
            let coordinator = scope.spawn(move || {
                let all_started = (0..MAX_MARK_WORKERS)
                    .all(|_| receiver.recv_timeout(Duration::from_secs(10)).is_ok());
                *released.lock() = true;
                release.notify_all();
                all_started
            });
            let result = for_each_chunk(0, LARGE_RANGE, |offset, len| {
                if len != chunk_len {
                    return Err(io::Error::other("a large range ran as one serial chunk"));
                }
                started.send(()).unwrap();
                let mut released = released.lock();
                while !*released {
                    release.wait(&mut released);
                }
                completed.fetch_add(1, Ordering::SeqCst);
                if failing_chunk == Some(offset / chunk_len) {
                    Err(io::Error::from_raw_os_error(5))
                } else {
                    Ok(())
                }
            });
            drop(started);
            let all_started = coordinator.join().unwrap();
            if failing_chunk.is_some() {
                assert_eq!(result.unwrap_err().raw_os_error(), Some(5));
            } else {
                result.unwrap();
            }
            assert!(all_started, "chunk workers did not overlap");
            assert_eq!(completed.load(Ordering::SeqCst), MAX_MARK_WORKERS);
        });
    }
}

#[test]
fn marks_every_chunk_before_flushing() {
    let len = MIN_MARK_BYTES_PER_WORKER * 3 + PAGE_SIZE;
    let marked = Mutex::new(Vec::new());
    let flushed = Mutex::new(Vec::new());
    mark_then_flush(
        PAGE_SIZE,
        len,
        |offset, len| {
            assert!(flushed.lock().is_empty(), "flushed before marking ended");
            marked.lock().push(offset..offset + len);
            Ok(())
        },
        |offset, len| {
            flushed.lock().push(offset..offset + len);
            Ok(())
        },
    )
    .unwrap();
    let mut marked = marked.into_inner();
    marked.sort_by_key(|range| range.start);
    assert_eq!(marked.len(), 3);
    assert_eq!(marked[0].start, PAGE_SIZE);
    assert_eq!(marked[2].end, PAGE_SIZE + len);
    assert_eq!(flushed.into_inner(), [PAGE_SIZE..PAGE_SIZE + len]);

    let error = mark_then_flush(
        0,
        len,
        |offset, _| {
            if offset == 0 {
                Err(io::Error::from_raw_os_error(5))
            } else {
                Ok(())
            }
        },
        |_, _| panic!("flushed after a failed mark"),
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(5));

    mark_then_flush(
        0,
        0,
        |_, _| panic!("marked an empty range"),
        |_, _| panic!("flushed an empty range"),
    )
    .unwrap();
}

fn allocated_bytes_within(ranges: &[(u64, u64)], window: Range<usize>) -> u64 {
    ranges
        .iter()
        .map(|&(offset, length)| {
            let start = offset.max(window.start as u64);
            let end = (offset + length).min(window.end as u64);
            end.saturating_sub(start)
        })
        .sum()
}

#[test]
fn flush_writes_writable_views_whole_and_read_only_views_as_they_are() {
    let len = 8 * MIB;
    let read_only = 4 * MIB..6 * MIB;
    let mut file = tempfile::tempfile().unwrap();
    // Sparse allocation distinguishes marking untouched writable pages from
    // merely flushing the pages the test dirtied.
    set_sparse(&file).unwrap();
    file.set_len(len as u64).unwrap();
    let mappable = crate::new_mappable_from_file(&file, true, false).unwrap();
    let mapping = SparseMapping::new(len).unwrap();
    mapping.map_file(0, len, &mappable, 0, true).unwrap();
    mapping.write_at(0, b"first").unwrap();
    mapping.write_at(read_only.start, b"read-only").unwrap();
    mapping.write_at(len - PAGE_SIZE, b"last").unwrap();
    mapping
        .protect(read_only.start, read_only.len(), PAGE_READONLY)
        .unwrap();

    mapping.flush(0, len).unwrap();
    drop(mapping);
    drop(mappable);

    let ranges = allocated_ranges(&file, len as u64).unwrap();
    for writable in [0..read_only.start, read_only.end..len] {
        assert_eq!(
            allocated_bytes_within(&ranges, writable.clone()),
            writable.len() as u64,
            "writable view {writable:x?} was not written whole: {ranges:x?}"
        );
    }
    let read_only_bytes = allocated_bytes_within(&ranges, read_only.clone());
    assert!(
        read_only_bytes > 0 && read_only_bytes < MIB as u64,
        "read-only view wrote {read_only_bytes:#x} bytes: {ranges:x?}"
    );

    file.rewind().unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes.len(), len);
    assert_eq!(&bytes[..5], b"first");
    assert_eq!(&bytes[read_only.start..read_only.start + 9], b"read-only");
    assert_eq!(&bytes[len - PAGE_SIZE..len - PAGE_SIZE + 4], b"last");
    assert_eq!(
        bytes.iter().filter(|&&byte| byte != 0).count(),
        b"first".len() + b"read-only".len() + b"last".len()
    );
}

#[test]
fn flush_fragmented_file_preserves_bytes() {
    let len = MIN_MARK_BYTES_PER_WORKER * 2 + PAGE_SIZE * 3;
    let mut file = tempfile::tempfile().unwrap();
    file.set_len(len as u64).unwrap();
    let mappable = crate::new_mappable_from_file(&file, true, false).unwrap();
    let mapping = SparseMapping::new(len).unwrap();
    mapping.map_file(0, len, &mappable, 0, true).unwrap();
    for offset in (0..len).step_by(PAGE_SIZE * 2) {
        mapping.fill_at(offset, 0x5a, PAGE_SIZE).unwrap();
    }

    mapping.flush(0, len).unwrap();
    file.sync_all().unwrap();
    drop(mapping);
    drop(mappable);

    file.rewind().unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes.len(), len);
    for (index, page) in bytes.as_chunks::<PAGE_SIZE>().0.iter().enumerate() {
        let expected = if index.is_multiple_of(2) { 0x5a } else { 0 };
        assert!(page.iter().all(|&byte| byte == expected), "page {index}");
    }
}

#[test]
fn empty_remote_flush_is_a_noop() {
    // SAFETY: the current-process pseudo handle is always valid.
    let handle = unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) };
    let process = Process::from(handle.try_clone_to_owned().unwrap());
    let mapping = SparseMapping::new_remote(process, None, PAGE_SIZE, 1).unwrap();
    mapping.flush(0, 0).unwrap();
    mapping.flush(PAGE_SIZE, 0).unwrap();
    assert_eq!(
        mapping.flush(PAGE_SIZE * 2, 0).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        mapping.flush(0, PAGE_SIZE).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
}

#[test]
fn flush_rejects_gaps_and_anonymous_allocations() {
    let view_len = 64 * 1024;
    let len = 3 * view_len;
    let file = tempfile::tempfile().unwrap();
    file.set_len(len as u64).unwrap();
    let mappable = crate::new_mappable_from_file(&file, true, false).unwrap();
    let mapping = SparseMapping::new(len).unwrap();
    for offset in [0, 2 * view_len] {
        mapping
            .map_file(offset, view_len, &mappable, offset as u64, true)
            .unwrap();
    }
    assert_eq!(
        mapping.flush(0, len).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    mapping.alloc(view_len, view_len).unwrap();
    assert_eq!(
        mapping.flush(0, len).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

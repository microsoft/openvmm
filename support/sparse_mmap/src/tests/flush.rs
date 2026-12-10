// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for flushing shared file mappings.

use crate::SparseMapping;
use crate::new_mappable_from_file;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Seek;
use test_with_tracing::test;

#[test]
fn flush_shared_file_mapping() {
    let page_size = SparseMapping::page_size();
    let mut file = tempfile::tempfile().unwrap();
    file.set_len(page_size as u64).unwrap();
    let mappable = new_mappable_from_file(&file, true, false).unwrap();
    let mapping = SparseMapping::new(page_size).unwrap();
    mapping.map_file(0, page_size, &mappable, 0, true).unwrap();
    mapping.write_at(0, b"flushed").unwrap();

    mapping.flush(0, page_size).unwrap();

    file.rewind().unwrap();
    let mut bytes = [0; 7];
    file.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"flushed");
}

#[test]
fn flush_range_validation() {
    let page_size = SparseMapping::page_size();
    let len = 2 * page_size;
    let file = tempfile::tempfile().unwrap();
    file.set_len(len as u64).unwrap();
    let mappable = new_mappable_from_file(&file, true, false).unwrap();
    let mapping = SparseMapping::new(len).unwrap();
    mapping.map_file(0, len, &mappable, 0, true).unwrap();

    for (offset, len) in [
        (1, page_size),
        (0, page_size + 1),
        (1, 0),
        (len, page_size),
        (len + page_size, 0),
        (page_size, usize::MAX - page_size + 1),
    ] {
        assert_eq!(
            mapping.flush(offset, len).unwrap_err().kind(),
            ErrorKind::InvalidInput,
            "range {offset:#x} + {len:#x}"
        );
    }
    mapping.flush(page_size, page_size).unwrap();
    mapping.flush(0, 0).unwrap();
    mapping.flush(len, 0).unwrap();
}

#[test]
fn flush_spans_adjacent_and_split_views() {
    let page_size = SparseMapping::page_size();
    let view_len = 2 * page_size.max(64 * 1024);
    let len = 3 * view_len;
    for split in [false, true] {
        let mut file = tempfile::tempfile().unwrap();
        file.set_len(len as u64).unwrap();
        let mappable = new_mappable_from_file(&file, true, false).unwrap();
        let mapping = SparseMapping::new(len).unwrap();
        if split {
            mapping.map_file(0, len, &mappable, 0, true).unwrap();
            mapping
                .map_file(view_len, view_len, &mappable, view_len as u64, true)
                .unwrap();
        } else {
            for offset in (0..len).step_by(view_len) {
                mapping
                    .map_file(offset, view_len, &mappable, offset as u64, true)
                    .unwrap();
            }
        }
        let offsets = [page_size, view_len, len - 2 * page_size];
        for (index, offset) in offsets.into_iter().enumerate() {
            mapping.write_at(offset, &[index as u8 + 1]).unwrap();
        }

        mapping.flush(page_size, len - 2 * page_size).unwrap();

        file.rewind().unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        let mut expected = vec![0; len];
        for (index, offset) in offsets.into_iter().enumerate() {
            expected[offset] = index as u8 + 1;
        }
        assert_eq!(bytes, expected);
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::super::restore::read_snapshot;
use super::super::tests::test_manifest;
use super::*;
use test_with_tracing::test;

#[test]
fn growing_file_is_read_only_through_the_first_excess_byte() {
    let file = SnapshotFile {
        name: "state.bin",
        max_len: 4,
    };
    assert_eq!(file.read_bounded(b"1234".as_slice(), 2).unwrap(), b"1234");
    let mut data = b"123456".as_slice();
    let err = file.read_bounded(&mut data, 2).unwrap_err();
    assert!(err.to_string().contains("state.bin"), "{err:#}");
    assert_eq!(data, b"6");
}

#[test]
fn restore_reports_which_file_exceeds_its_limit() {
    for (name, max_len) in [
        ("state.bin", 256 * 1024 * 1024),
        ("manifest.bin", 1024 * 1024),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("manifest.bin"),
            mesh::payload::encode(test_manifest()),
        )
        .unwrap();
        // Restore shares an artifact only with readers on Windows, so the
        // writable handle is closed before the snapshot is read.
        std::fs::File::create(dir.path().join(name))
            .unwrap()
            .set_len(max_len + 1)
            .unwrap();
        let err = read_snapshot(dir.path(), 1024).err().unwrap();
        assert!(
            format!("{err:#}").contains(&format!("{name} exceeds the limit of {max_len} bytes")),
            "{err:#}"
        );
    }
}

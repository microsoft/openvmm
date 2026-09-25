// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::super::restore::read_snapshot;
use super::super::tests::test_manifest;
use super::*;
use test_with_tracing::test;

#[test]
fn save_checks_the_encoded_state_size() {
    let manifest = test_manifest();
    let max_state = 256 * 1024 * 1024;
    prepare_manifest(&manifest, max_state).unwrap();
    let err = prepare_manifest(&manifest, max_state + 1).unwrap_err();
    assert!(err.to_string().contains("state.bin"), "{err:#}");
}

#[test]
fn encoded_manifest_limit_is_inclusive_and_checked_before_creating_directories() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("parent");
    let ram = dir.path().join("ram");
    let mut manifest = test_manifest();
    std::fs::write(&ram, vec![0; manifest.memory_size_bytes as usize]).unwrap();
    let max_len = 1024 * 1024;
    manifest.openvmm_version = "x".repeat(max_len);
    let overhead = mesh::payload::encode(manifest.clone()).len() - max_len;
    manifest.openvmm_version.truncate(max_len - overhead);
    let snap = dir.path().join("snap");
    write_snapshot(&snap, &manifest, b"", &ram).unwrap();
    assert_eq!(
        std::fs::metadata(snap.join("manifest.bin")).unwrap().len(),
        max_len as u64
    );
    let (restored, _) = read_snapshot(&snap, manifest.memory_size_bytes).unwrap();
    assert!(restored.openvmm_version == manifest.openvmm_version);

    // The size check includes the recorded state length.
    let err = write_snapshot(&parent.join("snap"), &manifest, b"x", &ram).unwrap_err();
    assert!(err.to_string().contains("manifest.bin"), "{err:#}");
    assert!(!parent.exists());

    manifest.openvmm_version.push('x');
    let err = write_snapshot(&parent.join("snap"), &manifest, b"", &ram).unwrap_err();
    assert!(err.to_string().contains("manifest.bin"), "{err:#}");
    assert!(!parent.exists());
}

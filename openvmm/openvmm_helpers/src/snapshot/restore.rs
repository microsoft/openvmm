// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Reading VM snapshots from a directory.

use super::SnapshotManifest;
use super::format::MAX_MANIFEST_SIZE_BYTES;
use super::format::MAX_SAVED_STATE_SIZE_BYTES;
use super::format::validate_manifest_header;
use anyhow::Context;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MANIFEST_FILE_NAME: &str = "manifest.bin";
const STATE_FILE_NAME: &str = "state.bin";
const MEMORY_FILE_NAME: &str = "memory.bin";

/// A snapshot opened for restore.
///
/// `manifest.bin` and `state.bin` are read, and `memory.bin` is opened, once
/// each, so a restore checks and maps the same `memory.bin` that it opened.
/// The snapshot's files must not change while it is restored.
pub struct OpenedSnapshot {
    manifest: SnapshotManifest,
    state_bytes: Vec<u8>,
    memory_file: File,
}

impl OpenedSnapshot {
    /// Opens the snapshot in `dir` and reads its manifest and saved state.
    ///
    /// `memory.bin` is opened for reading and writing, since a restore uses it
    /// in place as guest RAM.
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        let (manifest, state_bytes) = read_snapshot(dir)?;
        let memory_file = fs_err::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(MEMORY_FILE_NAME))
            .context("failed to open memory.bin")?
            .into();
        Ok(Self {
            manifest,
            state_bytes,
            memory_file,
        })
    }

    /// Returns the manifest read from the snapshot.
    pub fn manifest(&self) -> &SnapshotManifest {
        &self.manifest
    }

    /// Returns the saved-state bytes read from the snapshot.
    pub fn state_bytes(&self) -> &[u8] {
        &self.state_bytes
    }

    /// Returns a new handle to the `memory.bin` that was opened.
    ///
    /// Fails if the file's length isn't the memory size that the manifest
    /// records.
    pub fn duplicate_memory_file(&self) -> anyhow::Result<File> {
        let memory_file = self
            .memory_file
            .try_clone()
            .context("failed to duplicate the memory.bin handle")?;
        let length = memory_file
            .metadata()
            .context("failed to inspect memory.bin")?
            .len();
        anyhow::ensure!(
            length == self.manifest.memory_size_bytes,
            "memory.bin size ({length} bytes) doesn't match manifest ({} bytes)",
            self.manifest.memory_size_bytes,
        );
        Ok(memory_file)
    }
}

/// Read a snapshot from the given directory.
///
/// Returns the decoded manifest and the raw saved-state bytes. The manifest
/// and `state.bin` are read with bounded sizes, and `state.bin` must have the
/// length that the manifest records. The caller is responsible for validating
/// the manifest against the VM and for opening `memory.bin` separately.
pub fn read_snapshot(dir: &Path) -> anyhow::Result<(SnapshotManifest, Vec<u8>)> {
    let manifest_bytes = read_bounded(
        &dir.join(MANIFEST_FILE_NAME),
        MAX_MANIFEST_SIZE_BYTES,
        "manifest.bin",
    )?;
    let manifest: SnapshotManifest =
        mesh::payload::decode(&manifest_bytes).context("failed to decode snapshot manifest")?;
    validate_manifest_header(&manifest)?;
    anyhow::ensure!(
        manifest.state_size_bytes <= MAX_SAVED_STATE_SIZE_BYTES,
        "state.bin exceeds the maximum size of {MAX_SAVED_STATE_SIZE_BYTES} bytes"
    );

    let state_bytes = read_bounded(
        &dir.join(STATE_FILE_NAME),
        manifest.state_size_bytes,
        "state.bin",
    )?;
    anyhow::ensure!(
        state_bytes.len() as u64 == manifest.state_size_bytes,
        "state.bin length {} does not match the manifest length {}",
        state_bytes.len(),
        manifest.state_size_bytes,
    );

    Ok((manifest, state_bytes))
}

/// Reads at most `limit` bytes of the file at `path`, failing if it is longer.
fn read_bounded(path: &Path, limit: u64, description: &str) -> anyhow::Result<Vec<u8>> {
    let file = fs_err::File::open(path).with_context(|| format!("failed to open {description}"))?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {description}"))?;
    anyhow::ensure!(
        bytes.len() as u64 <= limit,
        "{description} exceeds the maximum size of {limit} bytes"
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::super::publish::write_snapshot;
    use super::super::tests::test_manifest;
    use super::*;
    use std::io::Read;
    use std::path::PathBuf;

    /// Writes a snapshot of the test manifest, the saved state `state`, and a
    /// 1024-byte `memory.bin` filled with `fill` to `dir/snap`, and returns the
    /// snapshot's directory.
    fn write_test_snapshot(dir: &Path, state: &[u8], fill: u8) -> PathBuf {
        write_test_snapshot_with_memory(dir, state, &[fill; 1024])
    }

    fn write_test_snapshot_with_memory(dir: &Path, state: &[u8], memory: &[u8]) -> PathBuf {
        let snap_dir = dir.join("snap");
        let memory_path = dir.join("memory-source.bin");
        std::fs::write(&memory_path, memory).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), state, &memory_path).unwrap();
        snap_dir
    }

    fn read_all(mut file: &File) -> Vec<u8> {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn opened_snapshot_reads_manifest_state_and_memory() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = write_test_snapshot(dir.path(), b"state", 0x5a);

        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        let expected = test_manifest();
        let manifest = snapshot.manifest();
        assert_eq!(manifest.version, expected.version);
        assert_eq!(manifest.memory_size_bytes, expected.memory_size_bytes);
        assert_eq!(manifest.vp_count, expected.vp_count);
        assert_eq!(manifest.snapshot_id, expected.snapshot_id);
        assert_eq!(snapshot.state_bytes(), b"state");
        assert_eq!(
            read_all(&snapshot.duplicate_memory_file().unwrap()),
            [0x5a; 1024]
        );
    }

    #[test]
    fn memory_length_must_match_the_manifest() {
        let dir = tempfile::tempdir().unwrap();
        // Publication refuses RAM of the wrong length, so shorten memory.bin
        // after the snapshot is published.
        let snap_dir = write_test_snapshot(dir.path(), b"state", 0);
        std::fs::OpenOptions::new()
            .write(true)
            .open(snap_dir.join(MEMORY_FILE_NAME))
            .unwrap()
            .set_len(1023)
            .unwrap();

        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        let err = snapshot.duplicate_memory_file().unwrap_err();
        assert!(
            err.to_string()
                .contains("memory.bin size (1023 bytes) doesn't match manifest (1024 bytes)"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn memory_replaced_after_open_keeps_the_opened_file() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = write_test_snapshot(dir.path(), b"state", 0x5a);
        let memory_path = snap_dir.join(MEMORY_FILE_NAME);

        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        std::fs::rename(&memory_path, dir.path().join("moved-memory.bin")).unwrap();
        std::fs::write(&memory_path, [0xa5; 1024]).unwrap();

        assert_eq!(
            read_all(&snapshot.duplicate_memory_file().unwrap()),
            [0x5a; 1024]
        );
    }
}

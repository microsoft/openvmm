// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Reading VM snapshots from a directory.

use super::SnapshotManifest;
use super::file::MANIFEST_FILE;
use super::file::STATE_FILE;
use anyhow::Context;
use std::fs::File;
use std::path::Path;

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
        Self::open_with_options(dir, fs_err::OpenOptions::new().read(true).write(true))
    }

    /// Opens a snapshot with read-only memory access for copy-on-write restore.
    pub fn open_read_only(dir: &Path) -> anyhow::Result<Self> {
        Self::open_with_options(dir, fs_err::OpenOptions::new().read(true))
    }

    fn open_with_options(dir: &Path, options: &fs_err::OpenOptions) -> anyhow::Result<Self> {
        let (manifest, state_bytes) = read_snapshot(dir)?;
        let memory_file = options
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
/// Returns the decoded manifest and the raw saved-state bytes.
/// The caller is responsible for opening `memory.bin` separately.
pub fn read_snapshot(dir: &Path) -> anyhow::Result<(SnapshotManifest, Vec<u8>)> {
    let manifest_bytes = MANIFEST_FILE
        .read(dir)
        .context("failed to read manifest.bin")?;
    let manifest: SnapshotManifest =
        mesh::payload::decode(&manifest_bytes).context("failed to decode snapshot manifest")?;

    let expected = super::format::validate_header(&manifest)?;
    let state_bytes = STATE_FILE.read(dir).context("failed to read state.bin")?;
    anyhow::ensure!(
        state_bytes.len() as u64 == expected,
        "state.bin length does not match the manifest ({expected} bytes)"
    );

    Ok((manifest, state_bytes))
}

#[cfg(test)]
mod tests {
    use super::super::publish::write_snapshot;
    use super::super::tests::test_manifest;
    use super::*;
    use std::io::Read;
    use std::io::Write;
    use std::path::PathBuf;
    use test_with_tracing::test;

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
    fn validate_header_before_opening_state() {
        let dir = tempfile::tempdir().unwrap();
        let reject = |manifest, reason: &str| {
            std::fs::write(
                dir.path().join(MANIFEST_FILE.name),
                mesh::payload::encode(manifest),
            )
            .unwrap();
            // There is no state.bin; the error must identify the header.
            let err = read_snapshot(dir.path()).err().unwrap();
            assert!(
                err.to_string().contains(reason),
                "unexpected error: {err:#}"
            );
        };
        // Manifests written before the format identifiers have no magic.
        let mut m = test_manifest();
        m.format_magic.clear();
        reject(m, "format magic");
        let mut m = test_manifest();
        m.saved_state_schema_version += 1;
        reject(m, "schema version");
        let mut m = test_manifest();
        m.saved_state_root_type = "other.SavedState".into();
        reject(m, "root type");
        for version in [0, 2, 999] {
            let mut m = test_manifest();
            m.version = version;
            reject(m, &format!("version {version} is not supported"));
        }
    }

    #[test]
    fn state_length_must_match_exactly() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = write_test_snapshot(dir.path(), b"", 0);
        assert!(read_snapshot(&snap_dir).unwrap().1.is_empty());

        std::fs::write(snap_dir.join(STATE_FILE.name), b"x").unwrap();
        // Trailing data for an empty state; truncated state, even for a
        // declared length that could never be allocated.
        for expected in [0, 2, u64::MAX] {
            let mut manifest = test_manifest();
            manifest.state_size_bytes = expected;
            std::fs::write(
                snap_dir.join(MANIFEST_FILE.name),
                mesh::payload::encode(manifest),
            )
            .unwrap();
            let err = read_snapshot(&snap_dir).err().unwrap();
            assert!(err.to_string().contains("state.bin length"), "{err:#}");
        }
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
    fn read_only_snapshot_memory_rejects_writes() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = write_test_snapshot(dir.path(), b"state", 0x5a);
        let snapshot = OpenedSnapshot::open_read_only(&snap_dir).unwrap();
        let mut memory = snapshot.duplicate_memory_file().unwrap();
        assert!(memory.write_all(&[0xa5]).is_err());
        assert_eq!(read_all(&memory), [0x5a; 1024]);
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

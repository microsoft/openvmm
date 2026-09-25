// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Restore-side snapshot access: opening one published generation through a
//! retained directory handle, structural validation against its manifest,
//! and paired scratch verification.

use super::SnapshotManifest;
use super::file::MANIFEST_FILE;
use super::file::STATE_FILE;
use super::format::SCRATCH_FILE_NAME;
use super::fs::OpenedFileGeneration;
use super::fs::OpenedSnapshotDirectory;
use super::fs::allocated_file_bytes;
use super::fs::copy_exact;
use super::fs::open_file_with_length;
use super::fs::opened_file_generation;
use super::fs::verify_file_digest;
use super::microvm;
use anyhow::Context;
use std::collections::HashSet;
use std::path::Path;

const MEMORY_FILE_NAME: &str = "memory.bin";

/// One structurally validated snapshot generation opened for restore.
///
/// Artifact access is relative to the retained directory handle. The open
/// artifact handles keep pathname replacement from substituting another
/// generation after validation.
pub struct OpenedSnapshot {
    directory: OpenedSnapshotDirectory,
    manifest_file: std::fs::File,
    state_file: std::fs::File,
    memory_file: std::fs::File,
    memory_generation: OpenedFileGeneration,
    manifest: SnapshotManifest,
    state_bytes: Vec<u8>,
}

impl OpenedSnapshot {
    /// Opens and structurally validates one exact snapshot generation.
    ///
    /// The manifest's format header is validated before `state.bin` is
    /// opened, and `state.bin` must have the length that the manifest records.
    /// `memory.bin` is opened read-only, so a copy-on-write restore leaves the
    /// snapshot unchanged.
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        let directory = OpenedSnapshotDirectory::open(dir)?;
        let (manifest, manifest_file) = read_snapshot_manifest_from_directory(&directory)?;
        let state_file = directory.open_regular_file(STATE_FILE.name, "saved state")?;
        let state_bytes = STATE_FILE
            .read_opened(&state_file)
            .context("failed to read state.bin")?;
        anyhow::ensure!(
            state_bytes.len() as u64 == manifest.state_size_bytes,
            "state.bin length does not match the manifest ({} bytes)",
            manifest.state_size_bytes,
        );
        let memory_file = directory.open_regular_file(MEMORY_FILE_NAME, "snapshot memory")?;
        validate_snapshot_directory(&directory, &manifest)?;

        let memory_generation = opened_file_generation(&memory_file, MEMORY_FILE_NAME)?;
        anyhow::ensure!(
            memory_generation.length() == manifest.memory_size_bytes,
            "memory.bin size ({} bytes) doesn't match manifest ({} bytes)",
            memory_generation.length(),
            manifest.memory_size_bytes,
        );

        Ok(Self {
            directory,
            manifest_file,
            state_file,
            memory_file,
            memory_generation,
            manifest,
            state_bytes,
        })
    }

    /// Returns the authoritative manifest read from this opened generation.
    pub fn manifest(&self) -> &SnapshotManifest {
        &self.manifest
    }

    /// Returns the saved-state bytes read from this opened generation.
    pub fn state_bytes(&self) -> &[u8] {
        &self.state_bytes
    }

    /// Returns total logical and allocated bytes for the opened artifacts.
    ///
    /// This is intended for opt-in profiling. Restore validation does not
    /// depend on allocation accounting being available.
    pub fn artifact_size_counters(&self) -> anyhow::Result<(u64, u64)> {
        [&self.manifest_file, &self.state_file, &self.memory_file]
            .into_iter()
            .try_fold((0_u64, 0_u64), |(logical, allocated), file| {
                let length = file.metadata()?.len();
                Ok((
                    logical
                        .checked_add(length)
                        .context("logical byte count overflow")?,
                    allocated
                        .checked_add(allocated_file_bytes(file, length)?)
                        .context("allocated byte count overflow")?,
                ))
            })
    }

    /// Opens the paired scratch artifact relative to this snapshot generation.
    pub fn open_paired_scratch_file(&self) -> anyhow::Result<Option<std::fs::File>> {
        open_paired_scratch_file_in_directory(&self.directory, &self.manifest)
    }

    /// Duplicates the exact memory handle used to create a private mapping.
    pub fn duplicate_memory_file_for_mapping(
        &self,
        expected_memory_size: u64,
    ) -> anyhow::Result<std::fs::File> {
        self.validate_memory_generation(expected_memory_size)?;
        let duplicate = self
            .memory_file
            .try_clone()
            .context("failed to duplicate snapshot memory handle")?;
        anyhow::ensure!(
            opened_file_generation(&duplicate, MEMORY_FILE_NAME)? == self.memory_generation,
            "snapshot memory duplicate does not refer to the opened generation",
        );
        Ok(duplicate)
    }

    /// Verifies that the opened memory generation and EOF are unchanged.
    pub fn validate_memory_generation(&self, expected_memory_size: u64) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.manifest.memory_size_bytes == expected_memory_size,
            "memory.bin size in the manifest ({} bytes) doesn't match expected ({expected_memory_size} bytes)",
            self.manifest.memory_size_bytes,
        );
        anyhow::ensure!(
            opened_file_generation(&self.memory_file, MEMORY_FILE_NAME)? == self.memory_generation,
            "snapshot memory generation changed after it was opened",
        );
        Ok(())
    }

    /// Consumes this snapshot into decoded data and lifetime guard handles.
    pub fn into_parts(
        self,
    ) -> (
        SnapshotManifest,
        Vec<u8>,
        openvmm_defs::worker::SnapshotRestoreGuards,
    ) {
        (
            self.manifest,
            self.state_bytes,
            openvmm_defs::worker::SnapshotRestoreGuards {
                directory: self.directory.into_file(),
                manifest: self.manifest_file,
                state: self.state_file,
                memory: self.memory_file,
            },
        )
    }
}

fn read_snapshot_manifest_from_directory(
    directory: &OpenedSnapshotDirectory,
) -> anyhow::Result<(SnapshotManifest, std::fs::File)> {
    let manifest_file = directory.open_regular_file(MANIFEST_FILE.name, "snapshot manifest")?;
    let manifest = decode_snapshot_manifest(&manifest_file)?;
    Ok((manifest, manifest_file))
}

fn decode_snapshot_manifest(manifest_file: &std::fs::File) -> anyhow::Result<SnapshotManifest> {
    let manifest_bytes = MANIFEST_FILE
        .read_opened(manifest_file)
        .context("failed to read manifest.bin")?;
    let manifest: SnapshotManifest =
        mesh::payload::decode(&manifest_bytes).context("failed to decode snapshot manifest")?;
    super::format::validate_header(&manifest)?;
    if let Some(contract) = &manifest.machine_contract {
        microvm::validate_machine_contract_shape(
            contract,
            manifest.memory_size_bytes,
            manifest.vp_count,
        )?;
    }
    Ok(manifest)
}

/// Read a snapshot from the given directory.
///
/// Returns the decoded manifest and raw saved-state bytes after structurally
/// validating all three artifacts. `expected_memory_size` bounds memory.
pub fn read_snapshot(
    dir: &Path,
    expected_memory_size: u64,
) -> anyhow::Result<(SnapshotManifest, Vec<u8>)> {
    let snapshot = OpenedSnapshot::open(dir)?;
    snapshot.validate_memory_generation(expected_memory_size)?;
    let (manifest, state_bytes, _) = snapshot.into_parts();
    Ok((manifest, state_bytes))
}

/// Reads and structurally validates only `manifest.bin`.
///
/// Production restore should use [`OpenedSnapshot`] so later artifact access
/// remains anchored to the same opened directory generation.
pub fn read_snapshot_manifest(dir: &Path) -> anyhow::Result<SnapshotManifest> {
    let directory = OpenedSnapshotDirectory::open(dir)?;
    let (manifest, _) = read_snapshot_manifest_from_directory(&directory)?;
    validate_snapshot_directory(&directory, &manifest)?;
    Ok(manifest)
}

/// Read and structurally validate a snapshot, returning its exact memory handle.
///
/// The returned file is positioned at offset zero and must be used directly
/// for restore so a path replacement cannot substitute different memory.
pub fn read_snapshot_with_memory(
    dir: &Path,
    expected_memory_size: u64,
) -> anyhow::Result<(SnapshotManifest, Vec<u8>, std::fs::File)> {
    let snapshot = OpenedSnapshot::open(dir)?;
    snapshot.validate_memory_generation(expected_memory_size)?;
    let (manifest, state_bytes, guards) = snapshot.into_parts();
    let openvmm_defs::worker::SnapshotRestoreGuards { memory, .. } = guards;
    Ok((manifest, state_bytes, memory))
}

/// Opens snapshot artifacts against an already validated manifest.
///
/// This compatibility helper reopens the directory. Production restore should
/// keep an [`OpenedSnapshot`] alive through worker construction instead.
pub fn read_snapshot_artifacts_with_memory(
    dir: &Path,
    manifest: &SnapshotManifest,
    expected_memory_size: u64,
) -> anyhow::Result<(Vec<u8>, std::fs::File)> {
    let directory = OpenedSnapshotDirectory::open(dir)?;
    let expected_state_size = super::format::validate_header(manifest)?;
    if let Some(contract) = &manifest.machine_contract {
        microvm::validate_machine_contract_shape(
            contract,
            manifest.memory_size_bytes,
            manifest.vp_count,
        )?;
    }
    validate_snapshot_directory(&directory, manifest)?;

    let state_file = directory.open_regular_file(STATE_FILE.name, "saved state")?;
    let state_bytes = STATE_FILE
        .read_opened(&state_file)
        .context("failed to read state.bin")?;
    anyhow::ensure!(
        state_bytes.len() as u64 == expected_state_size,
        "state.bin length does not match the manifest ({expected_state_size} bytes)"
    );
    anyhow::ensure!(
        manifest.memory_size_bytes == expected_memory_size,
        "memory.bin size in the manifest ({} bytes) doesn't match expected ({expected_memory_size} bytes)",
        manifest.memory_size_bytes,
    );
    let memory_file = directory.open_file_with_length(
        MEMORY_FILE_NAME,
        expected_memory_size,
        MEMORY_FILE_NAME,
    )?;

    Ok((state_bytes, memory_file))
}

/// Opens the scratch image paired to a snapshot, if present, which must have
/// its recorded length. Its storage generation vouches for its content, which
/// the restore never reads to verify.
pub fn open_paired_scratch_file(
    dir: &Path,
    manifest: &SnapshotManifest,
) -> anyhow::Result<Option<std::fs::File>> {
    let directory = OpenedSnapshotDirectory::open(dir)?;
    open_paired_scratch_file_in_directory(&directory, manifest)
}

fn open_paired_scratch_file_in_directory(
    directory: &OpenedSnapshotDirectory,
    manifest: &SnapshotManifest,
) -> anyhow::Result<Option<std::fs::File>> {
    let Some(scratch) = microvm::paired_scratch_block(manifest) else {
        return Ok(None);
    };
    let file =
        directory.open_file_with_length(SCRATCH_FILE_NAME, scratch.length, SCRATCH_FILE_NAME)?;
    verify_file_digest(&file, scratch.length, &scratch.identity, SCRATCH_FILE_NAME)?;
    Ok(Some(file))
}

/// Copies a verified immutable artifact to a new private path.
pub fn copy_verified_file(
    source: &std::fs::File,
    destination: &Path,
    expected_length: u64,
    expected_digest: &[u8],
    description: &str,
) -> anyhow::Result<()> {
    verify_file_digest(source, expected_length, expected_digest, description)?;
    copy_exact(
        source,
        destination,
        expected_length,
        description,
        "private scratch copy",
    )?;
    let copy = open_file_with_length(destination, expected_length, "private scratch copy")?;
    verify_file_digest(
        &copy,
        expected_length,
        expected_digest,
        "private scratch copy",
    )
}

fn validate_snapshot_directory(
    directory: &OpenedSnapshotDirectory,
    manifest: &SnapshotManifest,
) -> anyhow::Result<()> {
    let has_scratch = microvm::paired_scratch_block(manifest).is_some();
    let mut entries = HashSet::new();
    for name in directory.entry_names()? {
        anyhow::ensure!(
            name == MANIFEST_FILE.name
                || name == STATE_FILE.name
                || name == MEMORY_FILE_NAME
                || (has_scratch && name == SCRATCH_FILE_NAME),
            "unexpected artifact in snapshot directory: {}",
            directory.display_path(&name).display(),
        );
        entries.insert(name);
    }
    anyhow::ensure!(
        entries.len() == 3 + usize::from(has_scratch)
            && entries.contains(std::ffi::OsStr::new(MANIFEST_FILE.name))
            && entries.contains(std::ffi::OsStr::new(STATE_FILE.name))
            && entries.contains(std::ffi::OsStr::new(MEMORY_FILE_NAME))
            && (!has_scratch || entries.contains(std::ffi::OsStr::new(SCRATCH_FILE_NAME))),
        "snapshot directory is incomplete"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use super::super::fs::initialize_snapshot_memory_backing_file;
    use super::super::publish::write_snapshot;
    #[cfg(target_os = "linux")]
    use super::super::publish::write_snapshot_from_owned_memory_and_scratch_files;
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

    fn read_all(mut file: &std::fs::File) -> Vec<u8> {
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
            let err = read_snapshot(dir.path(), 1024).err().unwrap();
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
        assert!(read_snapshot(&snap_dir, 1024).unwrap().1.is_empty());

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
            let err = read_snapshot(&snap_dir, 1024).err().unwrap();
            assert!(err.to_string().contains("state.bin length"), "{err:#}");
        }
    }

    #[test]
    fn read_snapshot_accepts_same_length_state_change_without_legacy_checksum_validation() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap();
        std::fs::write(snap_dir.join(STATE_FILE.name), b"other").unwrap();

        let (_, state) = read_snapshot(&snap_dir, 1024).unwrap();
        assert_eq!(state, b"other");
    }

    #[test]
    fn read_snapshot_accepts_same_length_memory_change_without_legacy_checksum_validation() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap();
        std::fs::write(snap_dir.join(MEMORY_FILE_NAME), vec![1_u8; 1024]).unwrap();

        let (_, _, mut memory) = read_snapshot_with_memory(&snap_dir, 1024).unwrap();
        let mut bytes = Vec::new();
        memory.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, vec![1_u8; 1024]);
    }

    #[test]
    fn supplied_manifest_remains_authoritative_during_artifact_open() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap();
        let manifest = read_snapshot_manifest(&snap_dir).unwrap();

        std::fs::write(snap_dir.join(MANIFEST_FILE.name), b"replacement").unwrap();
        let (state, mut memory) =
            read_snapshot_artifacts_with_memory(&snap_dir, &manifest, 1024).unwrap();
        let mut bytes = Vec::new();
        memory.read_to_end(&mut bytes).unwrap();

        assert_eq!(state, b"state");
        assert_eq!(bytes, vec![0_u8; 1024]);
    }

    #[test]
    fn read_only_snapshot_memory_rejects_writes() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = write_test_snapshot(dir.path(), b"state", 0x5a);
        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        let mut memory = snapshot.duplicate_memory_file_for_mapping(1024).unwrap();
        assert!(memory.write_all(&[0xa5]).is_err());
        assert_eq!(read_all(&memory), [0x5a; 1024]);
    }

    #[test]
    fn read_snapshot_still_requires_exact_memory_length() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap();
        std::fs::write(snap_dir.join(MEMORY_FILE_NAME), vec![1_u8; 1023]).unwrap();

        let error = read_snapshot(&snap_dir, 1024).err().unwrap();
        assert!(error.to_string().contains("memory.bin size"));
    }

    #[test]
    fn read_snapshot_rejects_corrupt_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap();
        std::fs::write(snap_dir.join(MANIFEST_FILE.name), b"not-a-manifest").unwrap();

        let err = read_snapshot(&snap_dir, 1024).err().unwrap();
        assert!(err.to_string().contains("decode snapshot manifest"));
    }

    #[test]
    fn read_snapshot_rejects_truncated_state() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap();
        std::fs::write(snap_dir.join(STATE_FILE.name), b"sta").unwrap();

        let err = read_snapshot(&snap_dir, 1024).err().unwrap();
        assert!(err.to_string().contains("state.bin length"));
    }

    #[test]
    fn read_snapshot_rejects_truncated_memory() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(snap_dir.join(MEMORY_FILE_NAME))
            .unwrap()
            .set_len(512)
            .unwrap();

        let err = read_snapshot(&snap_dir, 1024).err().unwrap();
        assert!(err.to_string().contains("memory.bin size"));
    }

    #[test]
    fn read_snapshot_rejects_unexpected_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap();
        std::fs::write(snap_dir.join("extra.bin"), b"unexpected").unwrap();

        let err = read_snapshot(&snap_dir, 1024).err().unwrap();
        assert!(err.to_string().contains("unexpected artifact"));
    }

    #[cfg(unix)]
    #[test]
    fn read_snapshot_rejects_symlinked_artifact() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap();
        let state_path = snap_dir.join(STATE_FILE.name);
        let moved_state_path = snap_dir.join("state-target.bin");
        std::fs::rename(&state_path, &moved_state_path).unwrap();
        symlink(&moved_state_path, &state_path).unwrap();

        let err = read_snapshot(&snap_dir, 1024).err().unwrap();
        assert!(
            err.to_string().contains("unexpected artifact")
                || err.to_string().contains("not a regular file")
                || err.to_string().contains("failed to open saved state")
        );
    }

    #[cfg(unix)]
    #[test]
    fn opened_memory_handle_survives_path_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0x5a_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap();

        let (_, _, mut opened_memory) = read_snapshot_with_memory(&snap_dir, 1024).unwrap();
        let original_path = snap_dir.join(MEMORY_FILE_NAME);
        let moved_path = snap_dir.join("opened-memory.bin");
        std::fs::rename(&original_path, &moved_path).unwrap();
        std::fs::write(&original_path, vec![0xa5_u8; 1024]).unwrap();

        let mut bytes = Vec::new();
        opened_memory.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, vec![0x5a_u8; 1024]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn opened_snapshot_survives_directory_path_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let moved_dir = dir.path().join("opened-snapshot");
        let memory_source = dir.path().join("memory-source.bin");
        std::fs::write(&memory_source, vec![0x5a_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &memory_source).unwrap();

        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        std::fs::rename(&snap_dir, &moved_dir).unwrap();
        std::fs::write(&memory_source, vec![0xa5_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"other", &memory_source).unwrap();

        snapshot.validate_memory_generation(1024).unwrap();
        let (_, state, guards) = snapshot.into_parts();
        let mut memory = guards.memory;
        let mut bytes = Vec::new();
        memory.read_to_end(&mut bytes).unwrap();
        assert_eq!(state, b"state");
        assert_eq!(bytes, vec![0x5a_u8; 1024]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn opened_snapshot_detects_same_length_memory_write_before_mapping() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let memory_source = dir.path().join("memory-source.bin");
        std::fs::write(&memory_source, vec![0_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &memory_source).unwrap();

        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(1));
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .open(snap_dir.join(MEMORY_FILE_NAME))
            .unwrap();
        writer.write_all(&[1]).unwrap();
        writer.sync_all().unwrap();

        let error = snapshot
            .duplicate_memory_file_for_mapping(1024)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("memory generation changed after it was opened")
        );
    }

    /// A capture with automatic RAM publishes `memory.bin` as a hard link of
    /// the RAM file that the source created beside the destination, and the
    /// source removes that file's temporary name when it tears down, after the
    /// commit. The removal changes `memory.bin`'s change time, but not its
    /// identity, length, modification time, or content, so a restore that
    /// opened the snapshot before the removal still maps the memory that it
    /// opened.
    #[cfg(target_os = "linux")]
    #[test]
    fn source_ram_removal_after_open_keeps_the_memory_generation() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let ram = tempfile::Builder::new()
            .prefix(".openvmm-microvm-memory-")
            .tempfile_in(dir.path())
            .unwrap();
        initialize_snapshot_memory_backing_file(ram.as_file(), 1024).unwrap();
        let mut ram_handle = ram.reopen().unwrap();
        ram_handle.write_all(&[0x5a_u8; 1024]).unwrap();
        write_snapshot_from_owned_memory_and_scratch_files(
            &snap_dir,
            &test_manifest(),
            b"state",
            &ram_handle,
            None,
        )
        .unwrap();
        let memory_path = snap_dir.join(MEMORY_FILE_NAME);
        let published = std::fs::metadata(&memory_path).unwrap();
        assert_eq!(published.ino(), ram.as_file().metadata().unwrap().ino());
        assert_eq!(published.nlink(), 2);

        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        // Let the clock pass the recorded times, even on a file system that
        // keeps them in whole seconds.
        std::thread::sleep(std::time::Duration::from_secs(1));
        drop(ram);

        let unlinked = std::fs::metadata(&memory_path).unwrap();
        assert_eq!(unlinked.nlink(), 1);
        assert_ne!(
            (unlinked.ctime(), unlinked.ctime_nsec()),
            (published.ctime(), published.ctime_nsec())
        );
        assert_eq!(
            (unlinked.mtime(), unlinked.mtime_nsec()),
            (published.mtime(), published.mtime_nsec())
        );
        snapshot.validate_memory_generation(1024).unwrap();
        let mut memory = snapshot.duplicate_memory_file_for_mapping(1024).unwrap();
        let mut bytes = Vec::new();
        memory.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, vec![0x5a_u8; 1024]);
    }

    #[cfg(windows)]
    #[test]
    fn opened_snapshot_denies_mutation_until_guards_drop() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let moved_dir = dir.path().join("moved");
        let memory_source = dir.path().join("memory-source.bin");
        std::fs::write(&memory_source, vec![0_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &memory_source).unwrap();

        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        let memory_path = snap_dir.join(MEMORY_FILE_NAME);
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&memory_path)
                .is_err()
        );
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&memory_path)
                .is_err()
        );
        assert!(std::fs::remove_file(&memory_path).is_err());
        assert!(std::fs::rename(&snap_dir, &moved_dir).is_err());

        drop(snapshot);
        std::fs::rename(&snap_dir, &moved_dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn opened_snapshot_rejects_reparse_artifact() {
        use std::os::windows::fs::symlink_file;

        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let memory_source = dir.path().join("memory-source.bin");
        let replacement = dir.path().join("replacement.bin");
        std::fs::write(&memory_source, vec![0_u8; 1024]).unwrap();
        write_snapshot(&snap_dir, &test_manifest(), b"state", &memory_source).unwrap();
        std::fs::rename(snap_dir.join(MEMORY_FILE_NAME), &replacement).unwrap();
        match symlink_file(&replacement, snap_dir.join(MEMORY_FILE_NAME)) {
            Ok(()) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::PermissionDenied
                    || error.raw_os_error() == Some(1314) =>
            {
                return;
            }
            Err(error) => panic!("failed to create test symlink: {error}"),
        }

        let error = OpenedSnapshot::open(&snap_dir).err().unwrap();
        assert!(
            error.to_string().contains("reparse point")
                || error.to_string().contains("not a regular file")
        );
    }
}

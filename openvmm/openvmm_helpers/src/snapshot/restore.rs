// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Reading VM snapshots from a directory.

use super::SnapshotManifest;
use super::fs::ArtifactAccess;
use super::fs::FileGeneration;
use super::fs::SnapshotDirectory;
use anyhow::Context;
use std::fs::File;
use std::path::Path;

pub use super::fs::FileIdentity;

const MANIFEST_FILE_NAME: &str = "manifest.bin";
const STATE_FILE_NAME: &str = "state.bin";
const MEMORY_FILE_NAME: &str = "memory.bin";

/// A snapshot opened for restore.
///
/// The snapshot directory is opened once, and `manifest.bin`, `state.bin`, and
/// `memory.bin` are opened relative to it, so renaming or replacing the
/// directory after it was opened can't redirect them. Each artifact must be a
/// regular file: symbolic links and reparse points are refused rather than
/// followed.
///
/// The artifacts are opened one after another, so replacing one that isn't
/// open yet can still combine artifacts of different snapshots: the
/// snapshot's files must not change while it is restored.
pub struct OpenedSnapshot {
    directory: SnapshotDirectory,
    manifest_file: File,
    state_file: File,
    memory_file: File,
    memory_generation: FileGeneration,
    manifest: SnapshotManifest,
    state_bytes: Vec<u8>,
}

impl OpenedSnapshot {
    /// Opens the snapshot in `dir` and reads its manifest and saved state.
    ///
    /// `memory.bin` is opened for reading and writing, since a restore uses it
    /// in place as guest RAM, and other handles can still open it. On Windows,
    /// `manifest.bin` and `state.bin` can't be written, renamed, or deleted
    /// while they are open.
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        let directory = SnapshotDirectory::open(dir)?;
        let (manifest_file, manifest) = read_manifest(&directory)?;
        let (state_file, state_bytes) = directory.read_artifact(STATE_FILE_NAME)?;
        let memory_file = directory.open_artifact(MEMORY_FILE_NAME, ArtifactAccess::ReadWrite)?;
        let memory_generation =
            FileGeneration::of(&memory_file).context("failed to inspect memory.bin")?;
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
    /// Fails if the file changed since the snapshot was opened, or if its
    /// length isn't the memory size that the manifest records.
    pub fn duplicate_memory_file(&self) -> anyhow::Result<File> {
        let memory_file = self
            .memory_file
            .try_clone()
            .context("failed to duplicate the memory.bin handle")?;
        let generation =
            FileGeneration::of(&memory_file).context("failed to inspect memory.bin")?;
        anyhow::ensure!(
            generation == self.memory_generation,
            "memory.bin changed after the snapshot was opened"
        );
        anyhow::ensure!(
            generation.length() == self.manifest.memory_size_bytes,
            "memory.bin size ({} bytes) doesn't match manifest ({} bytes)",
            generation.length(),
            self.manifest.memory_size_bytes,
        );
        Ok(memory_file)
    }

    /// Releases the manifest and saved state, and returns the snapshot's open
    /// handles.
    pub fn into_handles(self) -> SnapshotHandles {
        SnapshotHandles {
            _directory: self.directory.into_file(),
            _manifest: self.manifest_file,
            _state: self.state_file,
            _memory: self.memory_file,
        }
    }
}

/// The open handles of a snapshot's directory and artifacts.
///
/// A frontend keeps them for the lifetime of the VM restored from the
/// snapshot, so the files that the VM was restored from stay open while it
/// runs.
pub struct SnapshotHandles {
    _directory: File,
    _manifest: File,
    _state: File,
    _memory: File,
}

/// Read a snapshot from the given directory.
///
/// Returns the decoded manifest and the raw saved-state bytes, which are read
/// relative to the opened directory, like [`OpenedSnapshot::open`] reads
/// them. `memory.bin` isn't opened.
pub fn read_snapshot(dir: &Path) -> anyhow::Result<(SnapshotManifest, Vec<u8>)> {
    let directory = SnapshotDirectory::open(dir)?;
    let (_, manifest) = read_manifest(&directory)?;
    let (_, state_bytes) = directory.read_artifact(STATE_FILE_NAME)?;
    Ok((manifest, state_bytes))
}

fn read_manifest(directory: &SnapshotDirectory) -> anyhow::Result<(File, SnapshotManifest)> {
    let (file, bytes) = directory.read_artifact(MANIFEST_FILE_NAME)?;
    let manifest = mesh::payload::decode(&bytes).context("failed to decode snapshot manifest")?;
    Ok((file, manifest))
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

        let (manifest, state) = read_snapshot(&snap_dir).unwrap();
        assert_eq!(manifest.snapshot_id, expected.snapshot_id);
        assert_eq!(state, b"state");
    }

    #[test]
    fn memory_length_must_match_the_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = write_test_snapshot_with_memory(dir.path(), b"state", &[0; 1023]);

        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        let err = snapshot.duplicate_memory_file().unwrap_err();
        assert!(
            err.to_string()
                .contains("memory.bin size (1023 bytes) doesn't match manifest (1024 bytes)"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn memory_resized_after_open_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = write_test_snapshot(dir.path(), b"state", 0);

        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(snap_dir.join(MEMORY_FILE_NAME))
            .unwrap()
            .set_len(2048)
            .unwrap();
        let err = snapshot.duplicate_memory_file().unwrap_err();
        assert!(
            err.to_string()
                .contains("memory.bin changed after the snapshot was opened"),
            "unexpected error: {err:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn memory_written_after_open_is_detected() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let snap_dir = write_test_snapshot(dir.path(), b"state", 0);
        let memory_path = snap_dir.join(MEMORY_FILE_NAME);
        // Date the file back, so that the write below moves its modification
        // time whatever the granularity of the file system's timestamps.
        File::options()
            .write(true)
            .open(&memory_path)
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();

        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        File::options()
            .write(true)
            .open(&memory_path)
            .unwrap()
            .write_all(&[1])
            .unwrap();
        let err = snapshot.duplicate_memory_file().unwrap_err();
        assert!(
            err.to_string()
                .contains("memory.bin changed after the snapshot was opened"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn memory_replaced_after_open_keeps_the_opened_file() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = write_test_snapshot(dir.path(), b"state", 0x5a);
        let memory_path = snap_dir.join(MEMORY_FILE_NAME);
        let moved_path = dir.path().join("moved-memory.bin");

        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        std::fs::rename(&memory_path, &moved_path).unwrap();
        std::fs::write(&memory_path, [0xa5; 1024]).unwrap();

        let memory_file = snapshot.duplicate_memory_file().unwrap();
        let identity = FileIdentity::of(&memory_file).unwrap();
        assert_eq!(
            identity,
            FileIdentity::of(&File::open(&moved_path).unwrap()).unwrap()
        );
        assert_ne!(
            identity,
            FileIdentity::of(&File::open(&memory_path).unwrap()).unwrap()
        );
        assert_eq!(read_all(&memory_file), [0x5a; 1024]);
    }

    #[cfg(unix)]
    #[test]
    fn directory_replaced_after_open_keeps_the_opened_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = write_test_snapshot(dir.path(), b"state", 0x5a);
        let other_dir = tempfile::tempdir().unwrap();
        let other_snap_dir = write_test_snapshot(other_dir.path(), b"other", 0xa5);

        let snapshot = OpenedSnapshot::open(&snap_dir).unwrap();
        std::fs::rename(&snap_dir, dir.path().join("moved")).unwrap();
        std::fs::rename(&other_snap_dir, &snap_dir).unwrap();

        assert_eq!(snapshot.state_bytes(), b"state");
        assert_eq!(
            read_all(&snapshot.duplicate_memory_file().unwrap()),
            [0x5a; 1024]
        );
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_link_artifacts_are_refused() {
        for name in [MANIFEST_FILE_NAME, STATE_FILE_NAME, MEMORY_FILE_NAME] {
            let dir = tempfile::tempdir().unwrap();
            let snap_dir = write_test_snapshot(dir.path(), b"state", 0);
            let path = snap_dir.join(name);
            let target = dir.path().join("target.bin");
            std::fs::rename(&path, &target).unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();

            let err = OpenedSnapshot::open(&snap_dir).err().unwrap();
            assert!(
                err.to_string().contains("is a symbolic link"),
                "{name}: unexpected error: {err:#}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn reparse_point_artifacts_are_refused() {
        use windows_sys::Win32::Foundation::ERROR_PRIVILEGE_NOT_HELD;

        for name in [MANIFEST_FILE_NAME, STATE_FILE_NAME, MEMORY_FILE_NAME] {
            let dir = tempfile::tempdir().unwrap();
            let snap_dir = write_test_snapshot(dir.path(), b"state", 0);
            let path = snap_dir.join(name);
            let target = dir.path().join("target.bin");
            std::fs::rename(&path, &target).unwrap();
            match std::os::windows::fs::symlink_file(&target, &path) {
                Ok(()) => {}
                Err(err) if err.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD as i32) => {
                    println!(
                        "Test case skipped (creating symbolic links requires \
                         SeCreateSymbolicLinkPrivilege or Developer Mode)"
                    );
                    return;
                }
                Err(err) => panic!("failed to create symbolic link: {err}"),
            }

            let err = OpenedSnapshot::open(&snap_dir).err().unwrap();
            assert!(
                err.to_string().contains("is a reparse point"),
                "{name}: unexpected error: {err:#}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn fifos_are_refused_without_blocking() {
        use nix::sys::stat::Mode;

        // Without a writer, a blocking open of a FIFO for reading never
        // returns.
        for name in [MANIFEST_FILE_NAME, STATE_FILE_NAME, MEMORY_FILE_NAME] {
            let dir = tempfile::tempdir().unwrap();
            let snap_dir = write_test_snapshot(dir.path(), b"state", 0);
            let path = snap_dir.join(name);
            std::fs::remove_file(&path).unwrap();
            nix::unistd::mkfifo(&path, Mode::S_IRUSR | Mode::S_IWUSR).unwrap();

            let err = OpenedSnapshot::open(&snap_dir).err().unwrap();
            assert!(
                err.to_string().contains("is not a regular file"),
                "{name}: unexpected error: {err:#}"
            );
        }

        let dir = tempfile::tempdir().unwrap();
        let fifo_path = dir.path().join("snap");
        nix::unistd::mkfifo(&fifo_path, Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
        OpenedSnapshot::open(&fifo_path).err().unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn retained_handles_share_only_memory_for_writing() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = write_test_snapshot(dir.path(), b"state", 0);
        let handles = OpenedSnapshot::open(&snap_dir).unwrap().into_handles();

        // Saving a VM that was restored in place opens its memory.bin for
        // writing.
        std::fs::OpenOptions::new()
            .write(true)
            .open(snap_dir.join(MEMORY_FILE_NAME))
            .unwrap();
        for name in [MANIFEST_FILE_NAME, STATE_FILE_NAME] {
            std::fs::OpenOptions::new()
                .write(true)
                .open(snap_dir.join(name))
                .unwrap_err();
        }

        drop(handles);
        for name in [MANIFEST_FILE_NAME, STATE_FILE_NAME] {
            std::fs::OpenOptions::new()
                .write(true)
                .open(snap_dir.join(name))
                .unwrap();
        }
    }
}

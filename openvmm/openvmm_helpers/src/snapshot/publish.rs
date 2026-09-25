// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Snapshot publication. Artifacts are written and flushed in a private
//! staging directory next to the destination, which is then renamed into
//! place in one operation; failures roll back and clean up the staging
//! directory. A failure is rollback-safe only once the staging directory is
//! proven to hold neither a snapshot that restore can open nor an alias to
//! live source RAM.

use super::MANIFEST_VERSION;
use super::SnapshotManifest;
use super::format::MANIFEST_FILE_NAME;
use super::format::MAX_MANIFEST_SIZE_BYTES;
use super::format::MAX_SAVED_STATE_SIZE_BYTES;
use super::format::MEMORY_FILE_NAME;
use super::format::STATE_FILE_NAME;
use super::format::validate_manifest_header;
use super::format::validate_manifest_version;
use super::fs::RenamedDirectory;
use super::fs::allocated_file_bytes;
use super::fs::copy_exact;
use super::fs::create_private_directory;
use super::fs::ensure_path_absent;
use super::fs::open_regular_file;
use super::fs::path_exists;
use super::fs::rename_no_replace;
use super::fs::snapshot_parent;
use super::fs::sync_directory;
use super::fs::validate_directory;
use super::fs::write_bytes;
use anyhow::Context;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

static STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Checks that `dir` can receive a new snapshot. The destination must not
/// exist yet, so existing data is never overwritten or deleted, but its parent
/// must be a directory, in which the snapshot is staged.
pub fn check_snapshot_destination(dir: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(_) => anyhow::bail!("snapshot destination {} already exists", dir.display()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to access snapshot destination {}", dir.display())
            });
        }
    }
    validate_directory(snapshot_parent(dir), "snapshot parent directory")
}

/// Error publishing a snapshot.
#[derive(Debug, thiserror::Error)]
pub enum SnapshotWriteError {
    /// Nothing was published at the final destination, and nothing that
    /// remains of the staging directory is a snapshot that restore can open or
    /// an alias to live source RAM.
    #[error(transparent)]
    BeforeCommit(#[from] anyhow::Error),
    /// The directory rename committed, but its parent could not be flushed.
    #[error("snapshot committed to {path:?}, but flushing its parent directory failed: {error:#}")]
    Committed {
        /// Final committed snapshot path.
        path: PathBuf,
        /// Parent-directory flush failure.
        #[source]
        error: anyhow::Error,
    },
}

impl SnapshotWriteError {
    /// Returns whether the final snapshot directory has been published.
    pub fn is_committed(&self) -> bool {
        matches!(self, Self::Committed { .. })
    }

    /// Returns whether a quiesced source may safely roll back and resume.
    pub fn is_rollback_safe(&self) -> bool {
        matches!(self, Self::BeforeCommit(_))
    }
}

/// Write a snapshot to the given directory.
///
/// The final directory must not already exist. The snapshot consists of:
/// - `manifest.bin` — protobuf-encoded [`SnapshotManifest`]
/// - `state.bin` — raw device saved-state bytes
/// - `memory.bin` — private copy of the memory backing file
///
/// The files are written and flushed in a unique sibling staging directory.
/// The completed staging directory is then renamed to `dir` in one operation.
pub fn write_snapshot(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory_file_path: &Path,
) -> Result<(), SnapshotWriteError> {
    let memory_file = open_regular_file(memory_file_path, "memory backing file")?;
    write_snapshot_from_memory_file(dir, manifest, saved_state_bytes, &memory_file)
}

/// Writes a snapshot from the exact open file handle backing guest RAM.
///
/// Capture callers should prefer this over [`write_snapshot`] so replacing the
/// backing pathname cannot substitute different bytes after VM construction.
pub fn write_snapshot_from_memory_file(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory_file: &std::fs::File,
) -> Result<(), SnapshotWriteError> {
    write_snapshot_with_memory_publication(dir, manifest, saved_state_bytes, memory_file)
}

fn write_snapshot_with_memory_publication(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory_file: &std::fs::File,
) -> Result<(), SnapshotWriteError> {
    let mut staging = stage_snapshot(dir, manifest, saved_state_bytes, memory_file)?;
    let commit = openvmm_defs::profile::ProfileSpan::start();
    let renamed =
        match ensure_path_absent(dir, "snapshot destination").and_then(|()| staging.publish(dir)) {
            Ok(renamed) => renamed,
            Err(error) => return Err(staging.rollback(error)),
        };
    commit.complete("capture", "publication_commit", Default::default());

    let parent_sync = openvmm_defs::profile::ProfileSpan::start();
    renamed
        .sync()
        .map_err(|error| SnapshotWriteError::Committed {
            path: dir.to_owned(),
            error,
        })?;
    parent_sync.complete("capture", "publication_parent_sync", Default::default());
    Ok(())
}

fn stage_snapshot(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory_file: &std::fs::File,
) -> Result<StagingDirectory, SnapshotWriteError> {
    validate_manifest_header(manifest)?;
    validate_manifest_version(manifest)?;
    if manifest.version != MANIFEST_VERSION {
        return Err(anyhow::anyhow!(
            "snapshot manifest version {} is not supported for writing (expected {})",
            manifest.version,
            MANIFEST_VERSION,
        )
        .into());
    }
    if u64::try_from(saved_state_bytes.len()).unwrap_or(u64::MAX) > MAX_SAVED_STATE_SIZE_BYTES {
        return Err(anyhow::anyhow!(
            "saved state exceeds the maximum size of {MAX_SAVED_STATE_SIZE_BYTES} bytes"
        )
        .into());
    }

    let parent = snapshot_parent(dir);
    validate_directory(parent, "snapshot parent directory")?;
    ensure_path_absent(dir, "snapshot destination")?;

    let staging = StagingDirectory::create(parent, dir)?;
    let state_path = staging.path().join(STATE_FILE_NAME);
    let memory_path = staging.path().join(MEMORY_FILE_NAME);
    let manifest_path = staging.path().join(MANIFEST_FILE_NAME);

    let result = (|| -> anyhow::Result<()> {
        let state_write = openvmm_defs::profile::ProfileSpan::start();
        write_bytes(&state_path, saved_state_bytes, "saved state")?;
        state_write.complete(
            "capture",
            "publication_state",
            profile_path_counters(&state_path, saved_state_bytes.len() as u64),
        );
        let memory_publish = openvmm_defs::profile::ProfileSpan::start();
        copy_exact(
            memory_file,
            &memory_path,
            manifest.memory_size_bytes,
            "memory backing file",
            "snapshot memory",
        )?;
        memory_publish.complete(
            "capture",
            "publication_memory",
            profile_path_counters(&memory_path, manifest.memory_size_bytes),
        );
        let mut published_manifest = manifest.clone();
        published_manifest.state_size_bytes = saved_state_bytes.len() as u64;
        // Current local snapshots use strict structure and length checks
        // without RAM-sized in-band hashing.
        published_manifest.state_sha256.clear();
        published_manifest.memory_sha256.clear();

        let manifest_bytes = mesh::payload::encode(published_manifest);
        anyhow::ensure!(
            manifest_bytes.len() as u64 <= MAX_MANIFEST_SIZE_BYTES,
            "snapshot manifest exceeds the maximum size of {MAX_MANIFEST_SIZE_BYTES} bytes",
        );
        let manifest_write = openvmm_defs::profile::ProfileSpan::start();
        write_bytes(&manifest_path, &manifest_bytes, "snapshot manifest")?;
        manifest_write.complete(
            "capture",
            "publication_manifest",
            profile_path_counters(&manifest_path, manifest_bytes.len() as u64),
        );

        let staging_sync = openvmm_defs::profile::ProfileSpan::start();
        sync_directory(staging.path())?;
        staging_sync.complete("capture", "publication_staging_sync", Default::default());
        Ok(())
    })();
    match result {
        Ok(()) => Ok(staging),
        Err(error) => Err(staging.rollback(error)),
    }
}

struct StagingDirectory {
    path: Option<PathBuf>,
}

impl StagingDirectory {
    fn create(parent: &Path, destination: &Path) -> anyhow::Result<Self> {
        let sequence = STAGING_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        Self::create_with_sequence(parent, destination, sequence)
    }

    fn create_with_sequence(
        parent: &Path,
        destination: &Path,
        sequence: u64,
    ) -> anyhow::Result<Self> {
        // The staging directory's name starts with at most this many bytes of
        // the destination's name, so that it stays within the 255-byte limit
        // of common file systems even when the destination's name reaches it.
        const NAME_PREFIX_LIMIT: usize = 64;

        let destination_name = destination
            .file_name()
            .context("snapshot destination must name a directory")?
            .to_string_lossy();
        let mut prefix_length = destination_name.len().min(NAME_PREFIX_LIMIT);
        while !destination_name.is_char_boundary(prefix_length) {
            prefix_length -= 1;
        }
        let name_prefix = &destination_name[..prefix_length];

        for attempt in 0..100_u32 {
            let path = parent.join(format!(
                ".{name_prefix}.staging-{}-{sequence}-{attempt}",
                std::process::id()
            ));
            match create_private_directory(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to create staging directory {}", path.display())
                    });
                }
            }
            // A staging name can name the destination: it can be the
            // destination's own name, or, on a file system that ignores case
            // or normalizes names, or through a Windows short name, another
            // name for it. Staging there would expose the snapshot before its
            // publication, which would then fail and delete it. The
            // destination was absent, so if it now exists, either this
            // directory is the destination, or another process created it.
            if !path_exists(destination)? {
                return Ok(Self { path: Some(path) });
            }
            fs_err::remove_dir(&path)?;
            ensure_path_absent(destination, "snapshot destination")?;
        }

        anyhow::bail!(
            "failed to allocate a unique snapshot staging directory in {}",
            parent.display()
        )
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("staging path is present")
    }

    fn publish(&mut self, destination: &Path) -> anyhow::Result<RenamedDirectory> {
        let staging_path = self.path();
        let renamed = rename_no_replace(staging_path, destination).with_context(|| {
            format!(
                "failed to publish snapshot {} to {}",
                staging_path.display(),
                destination.display()
            )
        })?;
        self.path = None;
        Ok(renamed)
    }

    fn rollback(mut self, error: anyhow::Error) -> SnapshotWriteError {
        if let Err(cleanup_error) = self.remove_staging_directory() {
            tracing::warn!(
                error = cleanup_error.as_ref() as &dyn std::error::Error,
                "failed to remove independent snapshot staging artifacts"
            );
        }
        SnapshotWriteError::BeforeCommit(error)
    }

    fn remove_staging_directory(&mut self) -> anyhow::Result<()> {
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };
        let parent = snapshot_parent(path).to_owned();
        match fs_err::remove_dir_all(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to remove staging directory {}", path.display())
                });
            }
        }
        anyhow::ensure!(
            !path_exists(path)?,
            "snapshot staging directory still exists after removal: {}",
            path.display()
        );
        sync_directory(&parent).context("failed to flush snapshot staging cleanup")?;
        self.path = None;
        Ok(())
    }
}

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            if let Err(error) = fs_err::remove_dir_all(path) {
                tracing::error!(
                    error = &error as &dyn std::error::Error,
                    path = %path.display(),
                    "failed to remove dropped snapshot staging directory"
                );
            }
        }
    }
}

fn profile_path_counters(
    path: &Path,
    logical_bytes: u64,
) -> openvmm_defs::profile::ProfileCounters {
    if !openvmm_defs::profile::enabled() {
        return Default::default();
    }
    let allocated_bytes = std::fs::File::open(path)
        .ok()
        .and_then(|file| allocated_file_bytes(&file, logical_bytes).ok());
    openvmm_defs::profile::ProfileCounters {
        logical_bytes: Some(logical_bytes),
        allocated_bytes,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::test_manifest;
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn write_snapshot_rejects_missing_parent() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("a").join("b").join("c");

        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();

        let err = write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap_err();
        assert!(!err.is_committed());
        assert!(err.to_string().contains("snapshot parent directory"));
        assert!(!snap_dir.exists());
    }

    #[test]
    fn write_snapshot_copies_memory() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, b"SAMEFILE").unwrap();

        let mut manifest = test_manifest();
        manifest.memory_size_bytes = 8;
        write_snapshot(&snap_dir, &manifest, b"state", &mem_path).unwrap();
        std::fs::write(&mem_path, b"MODIFIED").unwrap();

        assert_eq!(
            std::fs::read(snap_dir.join(MEMORY_FILE_NAME)).unwrap(),
            b"SAMEFILE"
        );
    }

    #[test]
    fn exact_memory_handle_survives_path_replacement_before_publish() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        let moved_path = dir.path().join("mapped-memory.bin");
        std::fs::write(&mem_path, vec![0x5a_u8; 1024]).unwrap();
        let memory_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&mem_path)
            .unwrap();
        std::fs::rename(&mem_path, &moved_path).unwrap();
        std::fs::write(&mem_path, vec![0xa5_u8; 1024]).unwrap();

        write_snapshot_from_memory_file(&snap_dir, &test_manifest(), b"state", &memory_file)
            .unwrap();

        assert_eq!(
            std::fs::read(snap_dir.join(MEMORY_FILE_NAME)).unwrap(),
            vec![0x5a_u8; 1024]
        );
    }

    #[test]
    fn write_snapshot_rejects_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        std::fs::create_dir(&snap_dir).unwrap();
        std::fs::write(snap_dir.join("sentinel"), b"keep").unwrap();
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();

        let err = write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap_err();
        assert!(err.to_string().contains("already exists"));
        assert_eq!(std::fs::read(snap_dir.join("sentinel")).unwrap(), b"keep");
    }

    #[cfg(unix)]
    #[test]
    fn write_snapshot_follows_a_symlinked_parent() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0xa5_u8; 1024]).unwrap();

        write_snapshot(&link.join("snap"), &test_manifest(), b"state", &mem_path).unwrap();
        assert_eq!(
            std::fs::read(target.join("snap").join(MEMORY_FILE_NAME)).unwrap(),
            vec![0xa5_u8; 1024]
        );

        // The destination itself is still checked without following a link.
        let missing = dir.path().join("missing");
        std::os::unix::fs::symlink(&missing, target.join("dangling")).unwrap();
        let err = write_snapshot(
            &link.join("dangling"),
            &test_manifest(),
            b"state",
            &mem_path,
        )
        .unwrap_err();
        assert!(err.to_string().contains("already exists"));
        assert!(!missing.exists());
    }

    #[test]
    fn publish_does_not_replace_destination_created_after_staging() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mut staging = StagingDirectory::create(dir.path(), &snap_dir).unwrap();
        std::fs::create_dir(&snap_dir).unwrap();
        std::fs::write(snap_dir.join("sentinel"), b"keep").unwrap();

        assert!(staging.publish(&snap_dir).is_err());
        assert_eq!(std::fs::read(snap_dir.join("sentinel")).unwrap(), b"keep");
    }

    #[test]
    fn publish_does_not_replace_empty_destination_created_after_staging() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let memory_path = dir.path().join("memory.bin");
        std::fs::write(&memory_path, vec![0x5a_u8; 1024]).unwrap();
        let memory_file = std::fs::File::open(&memory_path).unwrap();
        let mut staging =
            stage_snapshot(&snap_dir, &test_manifest(), b"state", &memory_file).unwrap();
        let staging_path = staging.path().to_owned();

        // Another process creates the destination, empty, after the
        // publisher's last check that it is absent. A plain rename would
        // replace it with the snapshot.
        std::fs::create_dir(&snap_dir).unwrap();
        let publish_error = staging.publish(&snap_dir).unwrap_err();
        let error = staging.rollback(publish_error);

        assert!(!error.is_committed());
        assert!(!staging_path.exists());
        assert!(std::fs::read_dir(&snap_dir).unwrap().next().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn publication_flushes_the_directory_that_it_renamed_in() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("parent");
        std::fs::create_dir(&parent).unwrap();
        let snap_dir = parent.join("snap");
        let memory_path = dir.path().join("memory.bin");
        std::fs::write(&memory_path, vec![0x5a_u8; 1024]).unwrap();
        let memory_file = std::fs::File::open(&memory_path).unwrap();
        let mut staging =
            stage_snapshot(&snap_dir, &test_manifest(), b"state", &memory_file).unwrap();
        let renamed = staging.publish(&snap_dir).unwrap();

        // Another process moves the parent away between the rename and its
        // flush, so that the parent's path no longer leads to it.
        let moved = dir.path().join("moved");
        std::fs::rename(&parent, &moved).unwrap();

        renamed.sync().unwrap();
        assert!(moved.join("snap").join(MANIFEST_FILE_NAME).exists());
    }

    #[test]
    fn write_snapshot_accepts_long_destination_names() {
        let dir = tempfile::tempdir().unwrap();
        // A valid name, which a staging directory that embedded it whole would
        // push past the 255-byte name limit.
        let snap_dir = dir.path().join("s".repeat(250));
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();

        write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap();

        assert!(snap_dir.join(MEMORY_FILE_NAME).exists());
    }

    #[test]
    fn staging_directory_is_never_the_destination() {
        let dir = tempfile::tempdir().unwrap();
        // The first staging directory for these destinations would have the
        // destination's own name, or, on a file system that ignores case,
        // another name for it.
        for suffix in ["staging", "STAGING"] {
            let destination = dir.path().join(format!(
                "{}.{suffix}-{}-7-0",
                ".".repeat(65),
                std::process::id()
            ));

            let staging =
                StagingDirectory::create_with_sequence(dir.path(), &destination, 7).unwrap();
            assert!(staging.path().exists());
            assert!(!destination.exists(), "staged at {}", destination.display());
        }
    }

    #[test]
    fn staging_leaves_a_destination_that_another_process_created() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("snap");
        std::fs::create_dir(&destination).unwrap();
        std::fs::write(destination.join("sentinel"), b"keep").unwrap();

        let err = StagingDirectory::create(dir.path(), &destination)
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("already exists"), "{err:#}");
        assert_eq!(
            std::fs::read(destination.join("sentinel")).unwrap(),
            b"keep"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn snapshots_are_published_under_long_paths() {
        let dir = tempfile::tempdir().unwrap();
        // Exceed the legacy Win32 limits of directory and file paths.
        let mut parent = dir.path().to_owned();
        while parent.as_os_str().len() <= 320 {
            parent.push("long-snapshot-path-component");
        }
        std::fs::create_dir_all(&parent).unwrap();
        let memory_path = parent.join("memory-source.bin");
        std::fs::write(&memory_path, vec![0xa5_u8; 1024]).unwrap();
        let snap_dir = parent.join("snap");

        write_snapshot(&snap_dir, &test_manifest(), b"state", &memory_path).unwrap();

        assert_eq!(
            std::fs::read(snap_dir.join(MEMORY_FILE_NAME)).unwrap(),
            vec![0xa5_u8; 1024]
        );
        assert_eq!(
            std::fs::read(snap_dir.join(STATE_FILE_NAME)).unwrap(),
            b"state"
        );
        let mut entries: Vec<_> = std::fs::read_dir(&parent)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        assert_eq!(entries, ["memory-source.bin", "snap"]);
    }

    #[test]
    fn write_snapshot_rejects_oversized_memory_without_publishing() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1025]).unwrap();

        let err = write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap_err();
        assert!(err.to_string().contains("doesn't match manifest"));
        assert!(!snap_dir.exists());
        assert!(std::fs::read_dir(dir.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("staging")
        }));
    }

    #[test]
    fn write_snapshot_rejects_oversized_manifest_without_publishing() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();
        let mut manifest = test_manifest();
        manifest.openvmm_version = "x".repeat(MAX_MANIFEST_SIZE_BYTES as usize);

        let err = write_snapshot(&snap_dir, &manifest, b"state", &mem_path).unwrap_err();
        assert!(err.to_string().contains("manifest exceeds"));
        assert!(!snap_dir.exists());
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Private snapshot artifacts and publication checks.

use anyhow::Context;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;

pub(super) fn snapshot_parent(dir: &Path) -> &Path {
    match dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

pub(super) fn path_exists(path: &Path) -> anyhow::Result<bool> {
    match fs_err::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("failed to inspect {}", path.display())),
    }
}

pub(super) fn ensure_path_absent(path: &Path, description: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !path_exists(path)?,
        "{description} already exists: {}",
        path.display(),
    );
    Ok(())
}

/// Checks that `path` is a directory, following a symbolic link there, as the
/// path's other components are followed.
pub(super) fn validate_directory(path: &Path, description: &str) -> anyhow::Result<()> {
    let metadata = fs_err::metadata(path)
        .with_context(|| format!("failed to inspect {description} {}", path.display()))?;
    anyhow::ensure!(
        metadata.file_type().is_dir(),
        "{description} is not a directory: {}",
        path.display(),
    );
    Ok(())
}

pub(super) fn create_private_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let descriptor: pal::windows::security::LocalSecurityDescriptor =
            "D:P(A;;FA;;;SY)(A;;FA;;;OW)".parse()?;
        pal::windows::security::create_directory_with_security(path, &descriptor)
    }
    #[cfg(not(windows))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    #[cfg(not(windows))]
    return builder.create(path);
}

/// Publishes a staged directory without replacing an existing destination.
/// Returns the parent that must be flushed *after* this commit point.
pub(super) fn rename_no_replace(
    source: &Path,
    destination: &Path,
) -> anyhow::Result<RenamedDirectory> {
    let parent = snapshot_parent(destination);
    anyhow::ensure!(
        snapshot_parent(source) == parent,
        "snapshot staging and destination directories have different parents",
    );
    let source_name = source
        .file_name()
        .context("snapshot staging path must name a directory")?;
    // The native relative rename takes the name literally, whereas Win32
    // first normalizes a non-verbatim path (e.g. a trailing period).
    #[cfg(windows)]
    let destination = pal::windows::fs::extended_length_path(destination)?;
    let destination_name = destination
        .file_name()
        .context("snapshot destination must name a directory")?;
    let directory = pal::fs::open_directory(parent).with_context(|| {
        format!(
            "failed to open snapshot parent directory {}",
            parent.display()
        )
    })?;
    #[cfg(unix)]
    pal::unix::fs::rename_no_replace_at(
        &directory,
        Path::new(source_name),
        &directory,
        Path::new(destination_name),
    )?;
    #[cfg(windows)]
    pal::windows::fs::relative::rename_directory_no_replace(
        &directory,
        source_name,
        &directory,
        destination_name,
    )?;
    Ok(RenamedDirectory {
        directory,
        path: parent.to_owned(),
    })
}

#[derive(Debug)]
#[must_use]
pub(super) struct RenamedDirectory {
    directory: File,
    path: PathBuf,
}

impl RenamedDirectory {
    pub(super) fn sync(self) -> anyhow::Result<()> {
        pal::fs::sync_directory(&self.directory)
            .with_context(|| format!("failed to flush directory {}", self.path.display()))
    }
}

fn create_file(path: &Path, description: &str) -> anyhow::Result<File> {
    #[cfg(windows)]
    {
        let descriptor: pal::windows::security::LocalSecurityDescriptor =
            "D:P(A;;FA;;;SY)(A;;FA;;;OW)".parse()?;
        pal::windows::security::create_file_with_security(path, &descriptor)
            .with_context(|| format!("failed to create {description} at {}", path.display()))
    }
    #[cfg(not(windows))]
    let mut options = fs_err::OpenOptions::new();
    #[cfg(not(windows))]
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use fs_err::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(windows))]
    return options
        .open(path)
        .map(Into::into)
        .with_context(|| format!("failed to create {description} at {}", path.display()));
}

pub(super) fn write_bytes(path: &Path, bytes: &[u8], description: &str) -> anyhow::Result<()> {
    let mut file = create_file(path, description)?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write {description}"))?;
    file.sync_all()
        .with_context(|| format!("failed to flush {description}"))?;
    Ok(())
}

pub(super) fn copy_exact(
    source_file: &File,
    destination_path: &Path,
    expected_length: u64,
    source_description: &str,
    destination_description: &str,
) -> anyhow::Result<()> {
    let source_metadata = source_file
        .metadata()
        .with_context(|| format!("failed to inspect {source_description}"))?;
    anyhow::ensure!(
        source_metadata.file_type().is_file(),
        "{source_description} handle is not a regular file"
    );
    let source_length = source_metadata.len();
    anyhow::ensure!(
        source_length == expected_length,
        "{source_description} size ({source_length} bytes) doesn't match manifest ({expected_length} bytes)",
    );
    let destination = create_file(destination_path, destination_description)?;
    let method = pal::fs::clone_or_copy(source_file, &destination, expected_length)
        .with_context(|| format!("failed to copy {source_description}"))?;

    anyhow::ensure!(
        source_file
            .metadata()
            .with_context(|| format!("failed to re-inspect {source_description}"))?
            .len()
            == expected_length,
        "{source_description} changed length while it was being copied",
    );
    anyhow::ensure!(
        destination
            .metadata()
            .with_context(|| format!("failed to inspect {destination_description}"))?
            .len()
            == expected_length,
        "{destination_description} length does not match {source_description}",
    );

    destination
        .sync_all()
        .with_context(|| format!("failed to flush {destination_description}"))?;
    let source_allocated_bytes = pal::fs::allocated_file_bytes(source_file, expected_length).ok();
    let allocated_bytes = pal::fs::allocated_file_bytes(&destination, expected_length).ok();
    tracing::info!(
        method,
        logical_bytes = expected_length,
        ?source_allocated_bytes,
        ?allocated_bytes,
        "published independent snapshot artifact"
    );
    Ok(())
}

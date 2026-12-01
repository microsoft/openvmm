// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! File-system helpers for restoring snapshots: access to the artifacts of a
//! snapshot directory relative to its opened handle, which refuses symbolic
//! links, reparse points, and files that aren't regular files, and the
//! identity and generation of opened files.

use anyhow::Context;
use std::fs::File;
use std::io;
use std::io::Read;
use std::path::Path;
use std::path::PathBuf;

/// The access requested for a snapshot artifact.
#[derive(Clone, Copy, Debug)]
pub(super) enum ArtifactAccess {
    /// Read-only access. On Windows, the file can't be written, and the opened
    /// name can't be renamed or deleted, while the artifact is open.
    ReadOnly,
    /// Read and write access, which doesn't deny other handles any access.
    ReadWrite,
}

/// An opened snapshot directory.
///
/// Its artifacts are opened by name relative to the directory's handle, so
/// renaming or replacing the directory's path after it was opened can't
/// redirect them.
pub(super) struct SnapshotDirectory {
    file: File,
    path: PathBuf,
}

impl SnapshotDirectory {
    /// Opens the directory at `path`, resolving any symbolic links in `path`
    /// once.
    pub(super) fn open(path: &Path) -> anyhow::Result<Self> {
        let file = open_directory(path)
            .with_context(|| format!("failed to open snapshot directory {}", path.display()))?;
        let metadata = file
            .metadata()
            .with_context(|| format!("failed to inspect snapshot directory {}", path.display()))?;
        anyhow::ensure!(
            metadata.is_dir(),
            "snapshot path {} is not a directory",
            path.display()
        );
        Ok(Self {
            file,
            path: path.to_owned(),
        })
    }

    /// Opens the artifact `name` of this directory, which must be a regular
    /// file. A symbolic link or reparse point is refused rather than followed,
    /// and opening a FIFO or a device doesn't block.
    pub(super) fn open_artifact(&self, name: &str, access: ArtifactAccess) -> anyhow::Result<File> {
        let path = self.path.join(name);
        let file = match open_relative(&self.file, name, access) {
            Ok(file) => file,
            // `O_NOFOLLOW` fails with `ELOOP` when the name is a symbolic link.
            #[cfg(unix)]
            Err(err) if err.raw_os_error() == Some(nix::errno::Errno::ELOOP as i32) => {
                anyhow::bail!("{} is a symbolic link", path.display())
            }
            Err(err) => {
                return Err(err).with_context(|| format!("failed to open {}", path.display()));
            }
        };
        let metadata = file
            .metadata()
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

            anyhow::ensure!(
                metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                "{} is a reparse point",
                path.display()
            );
        }
        anyhow::ensure!(
            metadata.is_file(),
            "{} is not a regular file",
            path.display()
        );
        #[cfg(unix)]
        clear_nonblocking(&file)
            .with_context(|| format!("failed to configure {}", path.display()))?;
        Ok(file)
    }

    /// Opens the artifact `name` for reading, like [`Self::open_artifact`],
    /// and reads all of it. Fails if the artifact changes while it is read.
    pub(super) fn read_artifact(&self, name: &str) -> anyhow::Result<(File, Vec<u8>)> {
        let path = self.path.join(name);
        let file = self.open_artifact(name, ArtifactAccess::ReadOnly)?;
        let generation = FileGeneration::of(&file)
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        let length = usize::try_from(generation.length())
            .with_context(|| format!("{} is too large", path.display()))?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .with_context(|| format!("failed to allocate memory for {}", path.display()))?;
        // Read one byte past the expected length, to notice the file growing.
        (&file)
            .take(generation.length().saturating_add(1))
            .read_to_end(&mut bytes)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let changed = bytes.len() != length
            || FileGeneration::of(&file)
                .with_context(|| format!("failed to inspect {}", path.display()))?
                != generation;
        anyhow::ensure!(!changed, "{} changed while it was read", path.display());
        Ok((file, bytes))
    }

    /// Returns the directory's handle.
    pub(super) fn into_file(self) -> File {
        self.file
    }
}

#[cfg(unix)]
fn open_directory(path: &Path) -> io::Result<File> {
    use nix::fcntl::OFlag;
    use nix::sys::stat::Mode;

    // `O_DIRECTORY` fails for a FIFO or a device instead of blocking on it.
    let fd = nix::fcntl::open(
        path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    Ok(fd.into())
}

#[cfg(windows)]
fn open_directory(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

#[cfg(unix)]
fn open_relative(directory: &File, name: &str, access: ArtifactAccess) -> io::Result<File> {
    use nix::fcntl::OFlag;
    use nix::sys::stat::Mode;

    let access = match access {
        ArtifactAccess::ReadOnly => OFlag::O_RDONLY,
        ArtifactAccess::ReadWrite => OFlag::O_RDWR,
    };
    // `O_NONBLOCK` keeps a FIFO or a device from blocking the open, and
    // `open_artifact` clears it once the file is known to be regular.
    let fd = nix::fcntl::openat(
        directory,
        name,
        access | OFlag::O_CLOEXEC | OFlag::O_NOCTTY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK,
        Mode::empty(),
    )?;
    Ok(fd.into())
}

#[cfg(windows)]
fn open_relative(directory: &File, name: &str, access: ArtifactAccess) -> io::Result<File> {
    use pal::windows::fs::relative::open_relative_read_only;
    use pal::windows::fs::relative::open_relative_read_write;

    let name = std::ffi::OsStr::new(name);
    match access {
        ArtifactAccess::ReadOnly => open_relative_read_only(directory, name),
        ArtifactAccess::ReadWrite => open_relative_read_write(directory, name),
    }
}

#[cfg(unix)]
fn clear_nonblocking(file: &File) -> io::Result<()> {
    use nix::fcntl::FcntlArg;
    use nix::fcntl::OFlag;
    use nix::fcntl::fcntl;

    let flags = OFlag::from_bits_retain(fcntl(file, FcntlArg::F_GETFL)?);
    fcntl(file, FcntlArg::F_SETFL(flags.difference(OFlag::O_NONBLOCK)))?;
    Ok(())
}

/// The identity of an opened file, which all of its names and handles share:
/// its device and inode numbers on Unix, and its volume serial number and
/// 128-bit file ID on Windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileIdentity {
    volume: u64,
    file: u128,
}

impl FileIdentity {
    /// Returns the identity of the regular file that `file` refers to.
    pub fn of(file: &File) -> io::Result<Self> {
        Ok(FileGeneration::of(file)?.identity)
    }
}

/// The generation of an opened file: its identity, its length and, on Unix,
/// its modification time.
///
/// Two generations of the same handle differ if the file was truncated or
/// extended in between, or, on Unix, written. Windows doesn't reliably update
/// the modification time while other handles write the file, so it isn't
/// compared there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FileGeneration {
    identity: FileIdentity,
    length: u64,
    #[cfg(unix)]
    modified: (i64, i64),
}

impl FileGeneration {
    /// Returns the current generation of the regular file that `file` refers
    /// to.
    pub(super) fn of(file: &File) -> io::Result<Self> {
        cfg_select! {
            unix => {
                use std::os::unix::fs::MetadataExt;

                let metadata = file.metadata()?;
                Ok(Self {
                    identity: FileIdentity {
                        volume: metadata.dev(),
                        file: metadata.ino().into(),
                    },
                    length: metadata.len(),
                    modified: (metadata.mtime(), metadata.mtime_nsec()),
                })
            }
            windows => {
                let identity = pal::windows::fs::relative::file_identity(file)?;
                Ok(Self {
                    identity: FileIdentity {
                        volume: identity.volume_serial_number,
                        file: u128::from_le_bytes(identity.file_id),
                    },
                    length: identity.end_of_file,
                })
            }
        }
    }

    /// Returns the length of the file in this generation.
    pub(super) fn length(&self) -> u64 {
        self.length
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest disk helpers.

use anyhow::Context;
use std::path::Path;
use vm_resource::Resource;
use vm_resource::kind::DiskHandleKind;

fn disk_open_error(path: &Path, verb: &str) -> String {
    let mut msg = format!("{verb} '{}'", path.display());

    // On windows, attempt to detect we ran under wsl by reading the WSLENV and
    // bail out with a helpful hint that it needs to be a windows path.
    if cfg!(windows) && std::env::var_os("WSLENV").is_some() {
        msg += ". Linux paths are not supported when running Windows executables \
                under WSL, make sure the path is a valid Windows path \
                (use `wslpath -w` to convert)";
    }

    msg
}

/// Options for opening a disk file.
#[derive(Clone, Copy)]
pub struct OpenDiskOptions {
    /// Open the disk as read-only.
    pub read_only: bool,
    /// Bypass the OS page cache for direct disk I/O.
    pub direct: bool,
}

/// Disk image format inferred from a file path's extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskFormat {
    /// Raw file or host block/physical disk device.
    Raw,
    /// VHD (version 1) image (`.vhd`).
    Vhd,
    /// VHDX (version 2) image (`.vhdx`).
    Vhdx,
    /// VMDK descriptor/image (`.vmdk`).
    Vmdk,
    /// ISO optical media image (`.iso`).
    Iso,
    /// VM Guest State fixed VHD1 image (`.vmgs`).
    Vmgs,
}

impl From<&Path> for DiskFormat {
    fn from(path: &Path) -> Self {
        match path.extension().and_then(|s| s.to_str()) {
            Some("vmdk") => Self::Vmdk,
            Some("vhd") => Self::Vhd,
            Some("vhdx") => Self::Vhdx,
            Some("iso") => Self::Iso,
            Some("vmgs") => Self::Vmgs,
            _ => Self::Raw,
        }
    }
}

/// Opens the resources needed for using a disk from a file at `path`.
///
/// If the file ends with .vhd and is a fixed VHD1, it will be opened using
/// the user-mode VHD parser. Otherwise, if the file ends with .vhd, the
/// file will be opened using the kernel-mode VHD parser (Windows only).
///
/// If the file ends with .vhdx, the kernel-mode VHD parser is used on
/// Windows. On Linux, the pure-Rust VHDX parser is used, with automatic
/// parent-locator walking for differencing chains.
///
/// If the file ends with .vmdk, the VMDK backend is used for all platforms.
///
/// On Windows, a path to a whole physical disk, such as `\\.\PhysicalDrive1`,
/// is opened as a physical disk.
pub async fn open_disk_type(
    path: &Path,
    options: OpenDiskOptions,
) -> anyhow::Result<Resource<DiskHandleKind>> {
    let read_only = options.read_only;
    let ensure_no_direct = |ext| {
        if options.direct {
            anyhow::bail!("direct I/O is not supported for {ext} files");
        };
        Ok(())
    };
    Ok(match DiskFormat::from(path) {
        DiskFormat::Vmdk => {
            ensure_no_direct(".vmdk")?;
            disk_vmdk::open_vmdk(path, read_only)
                .with_context(|| disk_open_error(path, "failed to open"))?
        }
        DiskFormat::Vhd => {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(!read_only)
                .open(path)
                .with_context(|| disk_open_error(path, "failed to open"))?;

            match disk_vhd1::Vhd1Disk::open_fixed(file, read_only) {
                Ok(vhd) => {
                    ensure_no_direct("fixed .vhd")?;
                    Resource::new(disk_backend_resources::FixedVhd1DiskHandle(
                        vhd.into_inner(),
                    ))
                }
                Err(disk_vhd1::OpenError::NotFixed) => {
                    #[cfg(windows)]
                    {
                        Resource::new(disk_vhdmp::OpenVhdmpDiskConfig(
                            disk_vhdmp::VhdmpDisk::options()
                                .read_only(read_only)
                                .cached_io(!options.direct)
                                .open(path)
                                .with_context(|| disk_open_error(path, "failed to open"))?,
                        ))
                    }
                    #[cfg(not(windows))]
                    anyhow::bail!("non-fixed VHD not supported on Linux");
                }
                Err(err) => return Err(err.into()),
            }
        }
        DiskFormat::Vhdx => cfg_select! {
            windows => Resource::new(disk_vhdmp::OpenVhdmpDiskConfig(
                disk_vhdmp::VhdmpDisk::options()
                    .read_only(read_only)
                    .cached_io(!options.direct)
                    .open(path)
                    .with_context(|| disk_open_error(path, "failed to open"))?,
            )),
            _ => {{
                ensure_no_direct(".vhdx")?;
                disklayer_vhdx::chain::open_vhdx_chain(path, read_only).await?
            }}
        },
        DiskFormat::Iso if !read_only => {
            anyhow::bail!("iso file cannot be opened as read/write")
        }
        DiskFormat::Vmgs => {
            ensure_no_direct(".vmgs")?;
            // VMGS files are fixed VHD1s. Don't bother to validate the footer
            // here; let the resource resolver do that later.
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(!read_only)
                .open(path)
                .with_context(|| disk_open_error(path, "failed to open"))?;

            Resource::new(disk_backend_resources::FixedVhd1DiskHandle(file))
        }
        DiskFormat::Iso | DiskFormat::Raw => open_raw_disk(path, options, None)?,
    })
}

/// Create and open the resources needed for using a disk from a file at `path`.
pub fn create_disk_type(
    path: &Path,
    size: u64,
    options: OpenDiskOptions,
) -> anyhow::Result<Resource<DiskHandleKind>> {
    Ok(match DiskFormat::from(path) {
        DiskFormat::Vhd | DiskFormat::Vmgs => {
            if options.direct {
                anyhow::bail!("direct I/O is not supported for VHD files");
            }
            let file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(path)
                .with_context(|| disk_open_error(path, "failed to create"))?;

            file.set_len(size)?;
            disk_vhd1::Vhd1Disk::make_fixed(&file)?;
            Resource::new(disk_backend_resources::FixedVhd1DiskHandle(file))
        }
        DiskFormat::Vhdx => {
            anyhow::bail!("creating vhdx not supported")
        }
        DiskFormat::Vmdk => {
            anyhow::bail!("creating vmdk not supported")
        }
        DiskFormat::Iso => {
            anyhow::bail!("creating iso not supported")
        }
        DiskFormat::Raw => open_raw_disk(path, options, Some(size))?,
    })
}

/// Open or create a raw file or block device, returning the appropriate
/// disk resource for the current platform.
fn open_raw_disk(
    path: &Path,
    options: OpenDiskOptions,
    size: Option<u64>,
) -> anyhow::Result<Resource<DiskHandleKind>> {
    let create = size.is_some();
    if options.direct {
        cfg_select! {
            target_os = "linux" => {}
            windows => {
                if create {
                    anyhow::bail!("direct I/O is not supported when creating raw files on Windows");
                }
            }
            _ => {
                anyhow::bail!("direct I/O is not supported for raw files on this platform");
            }
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(!options.read_only);
    if create {
        opts.create(true).truncate(true);
    }

    #[cfg(target_os = "linux")]
    if options.direct {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_DIRECT);
    }

    #[cfg(windows)]
    if options.direct {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_NO_BUFFERING);
    }

    let verb = if create {
        "failed to create"
    } else {
        "failed to open"
    };
    let file = opts
        .open(path)
        .with_context(|| disk_open_error(path, verb))?;

    if let Some(size) = size {
        file.set_len(size)?;
    }

    Ok(cfg_select! {
        target_os = "linux" => {
            Resource::new(disk_backend_resources::BlockDeviceDiskHandle { file })
        }
        windows => {
            if !create && disk_physical::PhysicalDisk::ensure_physical_disk(&file).is_ok() {
                Resource::new(disk_backend_resources::PhysicalDiskHandle(file))
            } else if options.direct {
                anyhow::bail!("direct I/O is not supported for raw files on Windows");
            } else {
                Resource::new(disk_backend_resources::FileDiskHandle(file))
            }
        }
        _ => Resource::new(disk_backend_resources::FileDiskHandle(file)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pal_async::async_test;

    // Creates a minimal flat VMDK descriptor and source file for routing tests.
    fn create_test_vmdk() -> (tempfile::TempDir, std::path::PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("source.bin"), [0; 512]).unwrap();
        let descriptor = directory.path().join("disk.vmdk");
        std::fs::write(
            &descriptor,
            "# Disk DescriptorFile\n\
             version=1\n\
             parentCID=ffffffff\n\
             createType=\"monolithicFlat\"\n\
             # Extent description\n\
             RW 1 FLAT \"source.bin\" 0\n",
        )
        .unwrap();
        (directory, descriptor)
    }

    #[async_test]
    async fn opens_flat_vmdk_read_only() {
        let (_directory, descriptor) = create_test_vmdk();
        open_disk_type(
            &descriptor,
            OpenDiskOptions {
                read_only: true,
                direct: false,
            },
        )
        .await
        .unwrap();
    }

    #[async_test]
    async fn rejects_vmdk_write_direct_io_and_creation() {
        let (_directory, descriptor) = create_test_vmdk();
        // Writable VMDK opens are not supported.
        assert!(
            open_disk_type(
                &descriptor,
                OpenDiskOptions {
                    read_only: false,
                    direct: false,
                },
            )
            .await
            .is_err()
        );
        // VMDK sources cannot use direct I/O.
        assert!(
            open_disk_type(
                &descriptor,
                OpenDiskOptions {
                    read_only: true,
                    direct: true,
                },
            )
            .await
            .is_err()
        );
        // The generic disk creator must not treat VMDK as a raw file.
        assert!(
            create_disk_type(
                &descriptor,
                512,
                OpenDiskOptions {
                    read_only: false,
                    direct: false,
                },
            )
            .is_err()
        );
    }

    /// Regular raw files are opened as `FileDiskHandle`, not `PhysicalDiskHandle`.
    #[cfg(windows)]
    #[async_test]
    async fn opens_raw_file_as_file_disk() {
        use vm_resource::ResourceId;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("PhysicalDrive1");
        std::fs::write(&path, [0; 512]).unwrap();

        let disk = open_disk_type(
            &path,
            OpenDiskOptions {
                read_only: true,
                direct: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(disk.id(), disk_backend_resources::FileDiskHandle::ID);

        // Regular raw files still reject direct I/O on Windows (both open and create).
        assert!(
            open_disk_type(
                &path,
                OpenDiskOptions {
                    read_only: true,
                    direct: true,
                },
            )
            .await
            .is_err()
        );
        let new_path = directory.path().join("new.raw");
        assert!(
            create_disk_type(
                &new_path,
                512,
                OpenDiskOptions {
                    read_only: false,
                    direct: true,
                },
            )
            .is_err()
        );
        assert!(!new_path.exists());
    }
}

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
/// On Windows, a path naming a whole physical disk, such as
/// `\\.\PhysicalDrive1`, is opened as a physical disk.
pub async fn open_disk_type(
    path: &Path,
    options: OpenDiskOptions,
) -> anyhow::Result<Resource<DiskHandleKind>> {
    let read_only = options.read_only;
    #[cfg(windows)]
    if is_physical_drive_path(path) {
        if options.direct {
            anyhow::bail!("direct I/O is not supported for physical disks");
        }
        return open_physical_disk(path, read_only);
    }
    let ensure_no_direct = |ext| {
        if options.direct {
            anyhow::bail!("direct I/O is not supported for {ext} files");
        };
        Ok(())
    };
    Ok(match path.extension().and_then(|s| s.to_str()) {
        Some("vmdk") => {
            ensure_no_direct(".vmdk")?;
            disk_vmdk::open_vmdk(path, read_only)
                .with_context(|| disk_open_error(path, "failed to open"))?
        }
        Some("vhd") => {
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
        Some("vhdx") => cfg_select! {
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
        Some("iso") if !read_only => {
            anyhow::bail!("iso file cannot be opened as read/write")
        }
        Some("vmgs") => {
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
        _ => open_raw_disk(path, options, None)?,
    })
}

/// Create and open the resources needed for using a disk from a file at `path`.
pub fn create_disk_type(
    path: &Path,
    size: u64,
    options: OpenDiskOptions,
) -> anyhow::Result<Resource<DiskHandleKind>> {
    #[cfg(windows)]
    if is_physical_drive_path(path) {
        anyhow::bail!("creating a physical disk is not supported");
    }
    Ok(match path.extension().and_then(|s| s.to_str()) {
        Some("vhd") | Some("vmgs") => {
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
        Some("vhdx") => {
            anyhow::bail!("creating vhdx not supported")
        }
        Some("vmdk") => {
            anyhow::bail!("creating vmdk not supported")
        }
        Some("iso") => {
            anyhow::bail!("creating iso not supported")
        }
        _ => open_raw_disk(path, options, Some(size))?,
    })
}

/// Returns whether `path` names a whole Windows physical disk, such as
/// `\\.\PhysicalDrive1`.
#[cfg(windows)]
fn is_physical_drive_path(path: &Path) -> bool {
    const PREFIX: &str = "PhysicalDrive";
    let Some(path) = path.to_str() else {
        return false;
    };
    let Some(name) = path
        .strip_prefix(r"\\.\")
        .or_else(|| path.strip_prefix(r"\\?\"))
    else {
        return false;
    };
    let Some((prefix, number)) = name.split_at_checked(PREFIX.len()) else {
        return false;
    };
    prefix.eq_ignore_ascii_case(PREFIX)
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
}

/// Opens a whole Windows physical disk, such as `\\.\PhysicalDrive1`.
///
/// The disk is verified to be a whole physical disk when it is resolved.
#[cfg(windows)]
fn open_physical_disk(path: &Path, read_only: bool) -> anyhow::Result<Resource<DiskHandleKind>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(!read_only)
        .open(path)
        .with_context(|| disk_open_error(path, "failed to open"))?;
    Ok(Resource::new(disk_backend_resources::PhysicalDiskHandle(
        file,
    )))
}

/// Open or create a raw file or block device, returning the appropriate
/// disk resource for the current platform.
fn open_raw_disk(
    path: &Path,
    options: OpenDiskOptions,
    size: Option<u64>,
) -> anyhow::Result<Resource<DiskHandleKind>> {
    if options.direct && !cfg!(target_os = "linux") {
        anyhow::bail!("direct I/O is only supported on Linux");
    }

    let create = size.is_some();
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

    /// Only whole physical disk names are opened as physical disks; volumes and
    /// files with similar names are opened by their usual rules.
    #[cfg(windows)]
    #[test]
    fn physical_drive_paths() {
        for path in [
            r"\\.\PhysicalDrive0",
            r"\\.\physicaldrive12",
            r"\\?\PhysicalDrive3",
        ] {
            assert!(is_physical_drive_path(Path::new(path)), "{path}");
        }
        for path in [
            r"\\.\PhysicalDrive",
            r"\\.\PhysicalDrive1a",
            r"\\.\PhysicalDrive+1",
            r"\\.\C:",
            r"\\.\Phys",
            r"C:\images\PhysicalDrive1",
            r"PhysicalDrive1",
        ] {
            assert!(!is_physical_drive_path(Path::new(path)), "{path}");
        }
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows virtual disk and physical disk preparation for `disk_io`.

use super::HostDisk;
use super::PrepareDisk;
use super::RawDisk;
use anyhow::Context as _;
use disk_backend::DiskIo;
use disk_physical::HandleKind;
use disk_vhdmp::Vhd;
use disk_vhdmp::VhdFormat;
use std::path::Path;

impl HostDisk {
    pub(super) fn from_raw_path(path: &Path) -> anyhow::Result<Self> {
        match std::fs::OpenOptions::new().read(true).open(path) {
            Ok(file) => match disk_physical::PhysicalDisk::classify(&file) {
                Ok(HandleKind::WholeDisk) => return Ok(Self::Physical(PhysicalDisk)),
                Ok(HandleKind::PartitionOrVolume) => {
                    anyhow::bail!(
                        "unsupported Windows disk device at {}: handle is a partition or volume, not a whole physical disk",
                        path.display()
                    );
                }
                Ok(HandleKind::Other) => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to inspect data disk at {}", path.display())
                    });
                }
            },
            // Path does not exist yet: treat it as a new raw file (created by
            // `RawDisk::create`, or rejected by `RawDisk::validate_existing` if
            // `--disk-reuse` is set). Other errors (e.g. PermissionDenied on
            // `\\.\PhysicalDriveN`) propagate immediately.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to inspect data disk at {}", path.display()));
            }
        }

        Ok(Self::Raw(RawDisk))
    }
}

pub(super) struct PhysicalDisk;

impl PhysicalDisk {
    fn validate(path: &Path) -> anyhow::Result<()> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("failed to open physical disk at {}", path.display()))?;
        let disk = disk_physical::PhysicalDisk::open(file, false)
            .with_context(|| format!("failed to inspect physical disk at {}", path.display()))?;
        let size_bytes = disk.sector_count() * u64::from(disk.sector_size());
        anyhow::ensure!(
            size_bytes > 0,
            "physical disk at {} reported zero size",
            path.display()
        );
        tracing::info!(
            path = %path.display(),
            size_bytes,
            sector_size = disk.sector_size(),
            "using Windows physical disk (--data-disk-size-gib is ignored)"
        );
        Ok(())
    }
}

impl PrepareDisk for PhysicalDisk {
    fn ensure_direct_supported(&self, _reuse: bool) -> anyhow::Result<()> {
        Ok(())
    }

    fn create(&self, path: &Path, _size_bytes: u64) -> anyhow::Result<()> {
        Self::validate(path)
    }

    fn validate_existing(&self, path: &Path, _expected_size_bytes: u64) -> anyhow::Result<()> {
        Self::validate(path)
    }
}

pub(super) struct VirtualDisk(VhdFormat);

impl VirtualDisk {
    pub(super) fn vhd() -> Self {
        Self(VhdFormat::Vhd)
    }

    pub(super) fn vhdx() -> Self {
        Self(VhdFormat::Vhdx)
    }

    fn extension(&self) -> &'static str {
        match self.0 {
            VhdFormat::Vhd => "vhd",
            VhdFormat::Vhdx => "vhdx",
        }
    }
}

impl PrepareDisk for VirtualDisk {
    fn ensure_direct_supported(&self, reuse: bool) -> anyhow::Result<()> {
        if self.0 == VhdFormat::Vhd && !reuse {
            anyhow::bail!(
                "direct I/O is not supported for newly created fixed .vhd files; \
                 use .vhdx or --disk-reuse with an existing non-fixed .vhd"
            );
        }
        Ok(())
    }

    fn create(&self, path: &Path, size_bytes: u64) -> anyhow::Result<()> {
        // CreateVirtualDisk fails if the destination file already exists.
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to remove existing data disk at {}", path.display())
                });
            }
        }

        Vhd::create_fixed(path, size_bytes, self.0).with_context(|| {
            format!(
                "failed to create fixed .{} data disk at {}",
                self.extension(),
                path.display()
            )
        })?;
        Ok(())
    }

    fn validate_existing(&self, path: &Path, expected_size_bytes: u64) -> anyhow::Result<()> {
        let metadata = std::fs::metadata(path)
            .with_context(|| format!("failed to inspect data disk at {}", path.display()))?;
        anyhow::ensure!(
            metadata.is_file(),
            "reused data disk at {} must be a regular file",
            path.display()
        );

        let virtual_size = Vhd::query_virtual_size(path, self.0).with_context(|| {
            format!(
                "failed to query virtual size of reused .{} data disk at {}",
                self.extension(),
                path.display()
            )
        })?;
        anyhow::ensure!(
            virtual_size == expected_size_bytes,
            "reused .{} data disk has virtual size {virtual_size} bytes, expected {expected_size_bytes} bytes",
            self.extension()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::HostDisk;
    use super::super::PrepareOptions;
    use test_with_tracing::test;

    #[test]
    fn prepare_vhdx_create_reuse_and_open_via_vhdmp() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("disk.vhdx");
        let size = 4 * 1024 * 1024;
        let disk = HostDisk::try_from(path.as_path())?;

        disk.prepare(
            &path,
            PrepareOptions {
                size_bytes: size,
                reuse: false,
                direct: false,
            },
        )?;
        disk.prepare(
            &path,
            PrepareOptions {
                size_bytes: size,
                reuse: true,
                direct: true,
            },
        )?;
        assert!(
            disk.prepare(
                &path,
                PrepareOptions {
                    size_bytes: size * 2,
                    reuse: true,
                    direct: false,
                },
            )
            .is_err()
        );

        // Overwrite existing VHDX without --disk-reuse and verify VHDMP opens it.
        disk.prepare(
            &path,
            PrepareOptions {
                size_bytes: size * 2,
                reuse: false,
                direct: true,
            },
        )?;
        pal_async::DefaultPool::run_with(async |_| -> anyhow::Result<()> {
            for direct in [false, true] {
                let resource = openvmm_helpers::disk::open_disk_type(
                    &path,
                    openvmm_helpers::disk::OpenDiskOptions {
                        read_only: false,
                        direct,
                    },
                )
                .await?;
                assert_eq!(resource.id(), "vhdmp");
            }
            Ok(())
        })
    }

    #[test]
    fn direct_rejected_before_mutating_raw_or_new_vhd() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;

        // Existing raw file must not be truncated when --disk-direct is rejected.
        let raw_path = dir.path().join("disk.raw");
        let sentinel = b"keep-me";
        std::fs::write(&raw_path, sentinel)?;
        let raw_disk = HostDisk::try_from(raw_path.as_path())?;
        assert!(
            raw_disk
                .prepare(
                    &raw_path,
                    PrepareOptions {
                        size_bytes: 4 * 1024 * 1024,
                        reuse: false,
                        direct: true,
                    },
                )
                .is_err()
        );
        assert_eq!(std::fs::read(&raw_path)?, sentinel);

        // Existing .vhd file must not be deleted or overwritten when --disk-direct is rejected.
        let vhd_path = dir.path().join("disk.vhd");
        std::fs::write(&vhd_path, sentinel)?;
        let vhd_disk = HostDisk::try_from(vhd_path.as_path())?;
        assert!(
            vhd_disk
                .prepare(
                    &vhd_path,
                    PrepareOptions {
                        size_bytes: 4 * 1024 * 1024,
                        reuse: false,
                        direct: true,
                    },
                )
                .is_err()
        );
        assert_eq!(std::fs::read(&vhd_path)?, sentinel);

        // Non-NotFound open errors (such as opening a directory) must propagate.
        assert!(HostDisk::try_from(dir.path()).is_err());

        Ok(())
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Linux block-device preparation for `disk_io`.

use super::PrepareDisk;
use anyhow::Context as _;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

pub(super) fn try_from_path(path: &Path) -> anyhow::Result<Option<Box<dyn PrepareDisk>>> {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.file_type().is_block_device() => Ok(Some(Box::new(BlockDevice))),
        Ok(_) => Ok(None),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("failed to inspect data disk at {}", path.display()))
        }
    }
}

struct BlockDevice;

impl BlockDevice {
    fn validate(path: &Path) -> anyhow::Result<()> {
        let metadata = std::fs::metadata(path)
            .with_context(|| format!("failed to inspect block device at {}", path.display()))?;
        anyhow::ensure!(
            metadata.file_type().is_block_device(),
            "data disk at {} is not a block device",
            path.display()
        );
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("failed to open block device at {}", path.display()))?;
        tracing::info!(
            path = %path.display(),
            "using host block device (--data-disk-size-gib is ignored)"
        );
        Ok(())
    }
}

impl PrepareDisk for BlockDevice {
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

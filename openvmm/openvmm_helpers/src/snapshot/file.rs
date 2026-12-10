// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Size limits for the snapshot files that restore reads into memory.

use std::io::Read;
use std::path::Path;

#[derive(Clone, Copy)]
pub(super) struct SnapshotFile {
    pub(super) name: &'static str,
    max_len: u64,
}

pub(super) const MANIFEST_FILE: SnapshotFile = SnapshotFile {
    name: "manifest.bin",
    max_len: 1024 * 1024,
};
pub(super) const STATE_FILE: SnapshotFile = SnapshotFile {
    name: "state.bin",
    max_len: 256 * 1024 * 1024,
};

impl SnapshotFile {
    pub(super) fn check_len(self, len: u64) -> anyhow::Result<()> {
        anyhow::ensure!(
            len <= self.max_len,
            "{} exceeds the limit of {} bytes",
            self.name,
            self.max_len,
        );
        Ok(())
    }

    pub(super) fn read(self, dir: &Path) -> anyhow::Result<Vec<u8>> {
        let file = fs_err::File::open(dir.join(self.name))?;
        let len = file.metadata()?.len();
        self.read_bounded(file, len)
    }

    fn read_bounded(self, reader: impl Read, len: u64) -> anyhow::Result<Vec<u8>> {
        self.check_len(len)?;
        // A file can grow after the metadata check. Read at most one extra
        // byte to distinguish a file right at the limit from a longer one.
        let mut bytes = Vec::with_capacity(len as usize + 1);
        reader.take(self.max_len + 1).read_to_end(&mut bytes)?;
        self.check_len(bytes.len() as u64)?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests;

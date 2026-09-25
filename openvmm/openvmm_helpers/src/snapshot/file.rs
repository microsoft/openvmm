// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Size limits for the snapshot files that restore reads into memory.

use super::fs::opened_file_generation;
use anyhow::Context;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;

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

    /// Reads the file through a handle that restore opened relative to the
    /// snapshot's directory. The file must not change while it is read.
    pub(super) fn read_opened(self, file: &std::fs::File) -> anyhow::Result<Vec<u8>> {
        let generation = opened_file_generation(file, self.name)?;
        let mut reader = file
            .try_clone()
            .with_context(|| format!("failed to duplicate the {} handle", self.name))?;
        reader
            .seek(SeekFrom::Start(0))
            .with_context(|| format!("failed to rewind {}", self.name))?;
        let bytes = self.read_bounded(reader, generation.length())?;
        anyhow::ensure!(
            bytes.len() as u64 == generation.length()
                && opened_file_generation(file, self.name)? == generation,
            "{} changed while it was being read",
            self.name,
        );
        Ok(bytes)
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

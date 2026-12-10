// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Flushing modified pages of shared file mappings to their files.

use super::SparseMapping;
use std::io::Error;

impl SparseMapping {
    /// Flushes modified shared file pages in a populated range to the file.
    ///
    /// `offset` and `len` must be page-aligned and within the mapping;
    /// otherwise this returns [`std::io::ErrorKind::InvalidInput`].
    /// A valid empty range is a no-op.
    ///
    /// This writes back the mapped pages. The caller remains responsible for
    /// any file and directory durability barriers needed to publish the file.
    pub fn flush(&self, offset: usize, len: usize) -> Result<(), Error> {
        let _ = self.validate_offset_len(offset, len)?;
        if len == 0 {
            return Ok(());
        }
        // SAFETY: validation proves the range is page-aligned and within this
        // reservation. Callers use this only for populated shared mappings.
        if unsafe { libc::msync(self.address.add(offset), len, libc::MS_SYNC) } < 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }
}

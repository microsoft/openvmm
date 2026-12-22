// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Support for building shared memory buffers via memfd.

// UNSAFETY: create and seal memfds, then borrow slices over owned mmap ranges.
#![expect(unsafe_code)]

use std::fs::File;
use std::io;
use std::ops::Deref;
use std::ops::DerefMut;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::ptr::null_mut;

/// An object with exclusive access to a writable, mapped memfd.
pub struct MemfdBuilder {
    file: Option<File>,
    mapping: *mut u8,
    len: usize,
}

const SEALS: i32 = libc::F_SEAL_SEAL | libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;

enum Access {
    Build,
    Sealed,
}

fn map(file: &File, len: usize, access: Access) -> io::Result<*mut u8> {
    if len == 0 || len > isize::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid mapping length",
        ));
    }
    let (prot, flags) = match access {
        Access::Build => {
            file.set_len(len as u64)?;
            (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED)
        }
        Access::Sealed => (libc::PROT_READ, libc::MAP_PRIVATE),
    };
    // SAFETY: `file` stays open throughout the call. Without MAP_FIXED the
    // kernel chooses a fresh range, not overlapping any existing allocation.
    let mapping = unsafe { libc::mmap(null_mut(), len, prot, flags, file.as_raw_fd(), 0) };
    if mapping == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    if mapping.is_null() {
        // SAFETY: this successful mapping is ours, but a Rust slice cannot
        // start at address zero.
        unsafe { libc::munmap(mapping, len) };
        return Err(io::Error::other("null memfd mapping"));
    }
    Ok(mapping.cast())
}

impl MemfdBuilder {
    /// Makes a new memfd of the specified size.
    pub fn new(len: usize) -> io::Result<Self> {
        let len = len.checked_next_multiple_of(4096).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "mapping length overflow")
        })?;
        // SAFETY: the name is a valid NUL-terminated string.
        let fd = unsafe {
            libc::memfd_create(
                c"mesh".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: memfd_create returned a fresh descriptor owned by this call.
        let file = unsafe { File::from_raw_fd(fd) };
        let mapping = map(&file, len, Access::Build)?;
        Ok(Self {
            file: Some(file),
            mapping,
            len,
        })
    }

    fn unmap(&mut self) {
        // SAFETY: the mapping being unmapped is exclusively owned by this
        // object.
        if self.len > 0 && unsafe { libc::munmap(self.mapping.cast(), self.len) } < 0 {
            panic!("unmap failure: {}", io::Error::last_os_error());
        }
        self.len = 0;
    }

    pub fn seal(mut self) -> io::Result<File> {
        // Unmap first or the seal operation will fail.
        self.unmap();
        let file = self.file.take().unwrap();
        // SAFETY: `file` is a valid fd, and `F_ADD_SEALS` takes an integer
        // argument and does not access memory.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }
}

impl Drop for MemfdBuilder {
    fn drop(&mut self) {
        self.unmap();
    }
}

impl Deref for MemfdBuilder {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        // SAFETY: `map` returned a non-null, slice-sized range over the
        // zero-filled file. The builder owns both until it is consumed.
        unsafe { std::slice::from_raw_parts(self.mapping, self.len) }
    }
}

impl DerefMut for MemfdBuilder {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: as in `deref`, and the mutable borrow gives exclusive
        // access to the writable mapping.
        unsafe { std::slice::from_raw_parts_mut(self.mapping, self.len) }
    }
}

/// An object with shared access to a sealed, mapped memfd that allows no
/// further writes or resizes.
pub struct SealedMemfd {
    mapping: *const u8,
    len: usize,
}

impl SealedMemfd {
    /// Maps a memfd after ensuring that it is appropriately sealed.
    pub fn new(file: File) -> io::Result<Self> {
        // Make sure the file has been sealed to write access since we will
        // be accessing it as an immutable slice.
        // SAFETY: file is guaranteed to be a valid fd.
        let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
        if seals < 0 {
            return Err(io::Error::last_os_error());
        }
        if seals & SEALS != SEALS {
            return Err(io::Error::other("memfd is not sealed"));
        }
        let len = usize::try_from(file.metadata()?.len())
            .map_err(|_| io::Error::other("memfd is too large"))?;
        let mapping = map(&file, len, Access::Sealed)?;
        Ok(Self { mapping, len })
    }

    fn unmap(&mut self) {
        // SAFETY: this object has exclusive access to this VA range.
        if self.len > 0 && unsafe { libc::munmap(self.mapping.cast_mut().cast(), self.len) } < 0 {
            panic!("unmap failure: {}", io::Error::last_os_error());
        }
        self.len = 0;
    }
}

impl Deref for SealedMemfd {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        // SAFETY: this VA range is valid for read. The memfd seals ensure that
        // the data cannot mutate from under us.
        unsafe { std::slice::from_raw_parts(self.mapping, self.len) }
    }
}

impl Drop for SealedMemfd {
    fn drop(&mut self) {
        self.unmap();
    }
}

#[cfg(test)]
mod tests {
    use super::MemfdBuilder;
    use super::SealedMemfd;
    use test_with_tracing::test;

    #[test]
    fn invalid_len_rejected() {
        assert!(MemfdBuilder::new(0).is_err());
        assert!(MemfdBuilder::new(usize::MAX).is_err());
        assert!(MemfdBuilder::new(isize::MAX as usize).is_err());
    }

    #[test]
    fn write_seal_and_read_back() {
        // Not page aligned, so the length is rounded up.
        let mut builder = MemfdBuilder::new(5000).unwrap();
        assert_eq!(builder.len(), 8192);
        assert!(builder.iter().all(|&b| b == 0));
        builder[..4].copy_from_slice(b"mesh");
        builder[8191] = 0xaa;
        let file = builder.seal().unwrap();

        let sealed = SealedMemfd::new(file).unwrap();
        assert_eq!(sealed.len(), 8192);
        assert_eq!(&sealed[..4], b"mesh");
        assert_eq!(sealed[8191], 0xaa);
        assert!(sealed[4..8191].iter().all(|&b| b == 0));
    }

    #[test]
    fn unsealed_rejected() {
        // Drop the builder without sealing, but keep the file open by
        // duplicating its fd first.
        let builder = MemfdBuilder::new(4096).unwrap();
        let file = builder.file.as_ref().unwrap().try_clone().unwrap();
        drop(builder);
        assert!(SealedMemfd::new(file).is_err());
    }
}

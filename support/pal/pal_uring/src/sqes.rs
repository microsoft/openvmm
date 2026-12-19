// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Revocation of submission queue entries the kernel has not consumed yet.
//!
//! Cancelling an io_uring request by submitting `AsyncCancel` (or
//! `PollRemove`, etc.) only works once the kernel has consumed the request's
//! submission queue entry. Until then the entry just sits in shared memory,
//! and when the kernel eventually consumes it, it looks up the entry's file
//! descriptor by number. If the owner has closed the descriptor by then and
//! the number has been reused, the request runs against an unrelated file.
//!
//! To prevent this, cancellation overwrites the opcode of an unconsumed entry
//! with one the kernel rejects before it looks at the file descriptor. See
//! [`IoRing::cancel_io`](super::ioring::IoRing::cancel_io) for the
//! synchronization that makes this safe against a concurrent submission.
//!
//! The `io-uring` crate maps the entry array but does not expose it, so this
//! module maps it a second time. The second mapping shares the same physical
//! pages; it costs only address space and page table entries.

use io_uring::IoUring;
use io_uring::squeue;
use linux_raw_sys::io_uring::IORING_OFF_SQES;
use linux_raw_sys::io_uring::io_uring_sqe;
use std::io;
use std::mem::offset_of;
use std::os::unix::prelude::*;
use std::ptr::NonNull;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;

// `IoUring` uses 64-byte entries, so the ring was not created with
// `IORING_SETUP_SQE128` and entries have the kernel's base layout.
const _: () = assert!(size_of::<io_uring_sqe>() == size_of::<squeue::Entry>());

/// An opcode outside the range the kernel supports.
///
/// The kernel reads an entry's opcode once and rejects one it does not support
/// with `EINVAL`, before reading the entry's file descriptor. Unlike `NOP`,
/// whose newer variants can look up a file, this cannot touch any file. [`SqeMapping::new`]
/// verifies that the running kernel does not support this opcode.
const REVOKED_OPCODE: u8 = u8::MAX;

/// The errno that a revoked entry completes with.
pub const REVOKED_ERRNO: i32 = libc::EINVAL;

/// A mapping of a ring's submission queue entry array.
pub struct SqeMapping {
    ptr: NonNull<io_uring_sqe>,
    entries: u32,
}

// SAFETY: the mapping is shared memory that is only accessed atomically.
unsafe impl Send for SqeMapping {}
// SAFETY: see above.
unsafe impl Sync for SqeMapping {}

impl SqeMapping {
    pub fn new(ring: &IoUring) -> io::Result<Self> {
        // With SQPOLL, the kernel consumes entries outside `io_uring_enter`,
        // so `IoRing::cancel_io` cannot synchronize with it.
        assert!(!ring.params().is_setup_sqpoll());
        let mut probe = io_uring::Probe::new();
        ring.submitter().register_probe(&mut probe)?;
        assert!(!probe.is_supported(REVOKED_OPCODE));

        let entries = ring.params().sq_entries();
        assert!(entries.is_power_of_two());
        // SAFETY: mapping the ring's entry array as described in
        // io_uring_setup(2). The mapping keeps the pages alive.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                Self::len(entries),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                ring.as_raw_fd(),
                IORING_OFF_SQES.into(),
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            ptr: NonNull::new(ptr.cast()).unwrap(),
            entries,
        })
    }

    fn len(entries: u32) -> usize {
        entries as usize * size_of::<io_uring_sqe>()
    }

    /// Revokes the entry at submission queue position `pos`, so that if the
    /// kernel consumes it after this point, it fails with [`REVOKED_ERRNO`]
    /// without looking at the entry's file descriptor.
    ///
    /// The caller must ensure that `pos` is pushed but not yet consumed, so
    /// that the entry is not being written concurrently.
    pub fn revoke(&self, pos: u64) {
        // The `io-uring` crate initializes the submission queue's index array
        // as the identity map (or sets `IORING_SETUP_NO_SQARRAY`, which has the
        // same effect), so position `pos` uses entry `pos & (entries - 1)`.
        let index = (pos & (self.entries as u64 - 1)) as usize;
        // SAFETY: the entry is within the mapping, which lives as long as
        // `self`. Userspace writes entries only with the ring state lock held,
        // and the kernel only reads them.
        let opcode = unsafe {
            AtomicU8::from_ptr(
                self.ptr
                    .as_ptr()
                    .add(index)
                    .byte_add(offset_of!(io_uring_sqe, opcode))
                    .cast(),
            )
        };
        // Ordering with the kernel's read is provided by its submission lock;
        // see `IoRing::cancel_io`.
        opcode.store(REVOKED_OPCODE, Ordering::Relaxed);
    }
}

impl Drop for SqeMapping {
    fn drop(&mut self) {
        // SAFETY: unmapping the mapping created in `new`.
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), Self::len(self.entries));
        }
    }
}

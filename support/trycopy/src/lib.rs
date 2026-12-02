// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Safe memory operations across trust boundaries with fault recovery.
//!
//! This crate provides memory access primitives (copy, read, write,
//! compare-exchange) that can safely handle access violations without
//! panicking. It's designed for scenarios where you need to access memory that
//! may not be properly mapped or protected, such as guest VM memory in a VMM.
//!
//! # Use Case
//!
//! In virtualization contexts like OpenVMM and OpenHCL, the VMM must access
//! guest memory that may not be fully mapped or may have varying protection
//! levels. Directly accessing such memory can lead to access violations (e.g.,
//! SIGSEGV on Unix or access violations on Windows), which would typically
//! crash the VMM. This crate provides safe abstractions to perform these memory
//! operations while gracefully handling faults.
//!
//! # How It Works
//!
//! The implementation uses a combination of:
//!
//! 1. **Architecture-specific assembly**: Each memory operation is implemented
//!    using inline assembly (for x86_64 and aarch64) with precise control over
//!    which instructions might fault.
//!
//! 2. **Recovery descriptors**: Each faulting code region is annotated with a
//!    `RecoveryDescriptor` stored in a special linker section. These
//!    descriptors map instruction pointer ranges to recovery code and describe
//!    memory operands and remaining work using the existing registers.
//!
//! 3. **Signal/exception handlers**: Global handlers for SIGSEGV/SIGBUS (Unix)
//!    or vectored exception handlers (Windows) intercept access violations.
//!    When a fault occurs, the handler searches the recovery descriptor table
//!    for a matching instruction pointer range and, if found, redirects
//!    execution to the recovery code.
//!
//! 4. **Thread-local fault tracking**: The fault details and reconstructed
//!    operand are stored in thread-local storage. When the OS omits the fault
//!    address, cold recovery finishes the remaining operation bytewise after
//!    returning from the handler, or reports the byte that still faults.
//!
//! Recovery may repeat accesses to locate a fault that the OS did not identify.
//! These operations are intended for retryable memory, not side-effectful MMIO.
//!
//! # Initialization
//!
//! Before using any operations, you must call [`initialize_try_copy`] once.
//! This installs the necessary signal/exception handlers. Calling it multiple
//! times is safe (only the first call has an effect).
//!
//! # Example
//!
//! ```no_run
//! trycopy::initialize_try_copy();
//!
//! // Attempt to read from potentially unmapped guest memory
//! let guest_ptr = 0x1000 as *const u64;
//! match unsafe { trycopy::try_read_volatile(guest_ptr) } {
//!     Ok(value) => println!("Read value: {:#x}", value),
//!     Err(e) => println!("Access failed at offset {}: {}", e.offset(), e),
//! }
//! ```
//!
//! # Safety Guarantees
//!
//! These operations are safe to use even when:
//! - The memory is being concurrently modified
//! - The memory may not be mapped at all
//! - The memory has incorrect protection attributes
//!
//! Unaligned compare-exchanges are supported where the platform supports them.
//! Otherwise, they return an error without accessing memory.
//!
//! However, callers must still ensure:
//! - The address space is valid and reserved (even if not committed/mapped)
//! - Concurrent access doesn't violate Rust's aliasing rules in safe code
//!
//! # Performance
//!
//! The inline assembly can be inlined by the compiler, ensuring overhead in the
//! success case is comparable to an ordinary relaxed `AtomicU<n>` memory access
//! or `memcpy` call. The fault case is expensive (signal handling, table
//! lookup), but that's expected since faults are exceptional conditions.

// UNSAFETY: all kinds of assembly, signal handling.
#![expect(unsafe_code)]

mod aarch64;
mod memcpy;
mod x86_64;

cfg_select! {
    target_arch = "x86_64" => {
        use x86_64::*;
    }
    target_arch = "aarch64" => {
        use aarch64::*;
    }
}

use std::mem::MaybeUninit;
use thiserror::Error;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

#[cfg(target_arch = "aarch64")]
use aarch64::recovery_register;
#[cfg(target_arch = "x86_64")]
use x86_64::recovery_register;

/// Must be called before using [`try_copy`] or other `try_` functions with a
/// memory buffer that could fault.
pub fn initialize_try_copy() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        // SAFETY: calling just once, as required.
        unsafe {
            install_signal_handlers();
        }
    });
}

/// Copies `count` elements from `src` to `dest`, returning an error if an
/// access violation occurs. The source and destination may overlap.
///
/// No guarantees are made about the access width used to perform the copy or
/// the order in which the accesses are made. In the case of failure, some of
/// the bytes (even partial elements) may already have been copied.
///
/// If [`initialize_try_copy`] has not been called and a fault occurs, the
/// process will be terminated according to the platform's default behavior.
///
/// # Safety
/// `src` and `dest` must point to reserved addresses, which may or may not
/// actually be backed. `dest` cannot point to memory that would violate Rust's
/// aliasing rules.
///
/// Note that this creates a bitwise copy of the data, even if `T` is not
/// `Copy`. The caller must ensure that subsequent uses of `src` or `dest` do
/// not cause undefined behavior.
pub unsafe fn try_copy<T>(src: *const T, dest: *mut T, count: usize) -> Result<(), MemoryError> {
    let len = count * size_of::<T>();
    // SAFETY: guaranteed by caller.
    let ret = unsafe { try_memmove(dest.cast::<u8>(), src.cast::<u8>(), len) };
    match ret {
        Ok(()) => Ok(()),
        Err(Fault) => {
            core::hint::cold_path();
            complete_operation(Some(src.cast()), dest.cast(), len)
        }
    }
}

/// Sets `count * size_of::<T>()` bytes of memory at `dest` to the byte value
/// `val`, returning an error if an access violation occurs.
///
/// No guarantees are made about the access width used to perform the set or the
/// order in which the accesses are made. In the case of failure, some of the
/// bytes may already have been set.
///
/// If [`initialize_try_copy`] has not been called and a fault occurs, the
/// process will be terminated according to the platform's default behavior.
///
/// # Safety
/// `dest` must point to reserved addresses, which may or may not be backed.
/// `dest` cannot point to memory that would violate Rust's aliasing rules.
///
/// Note that if the written bytes are not a valid representation of `T`,
/// subsequent uses of the memory may be undefined behavior.
pub unsafe fn try_write_bytes<T>(dest: *mut T, val: u8, count: usize) -> Result<(), MemoryError> {
    let len = count * size_of::<T>();
    // SAFETY: guaranteed by caller.
    let ret = unsafe { try_memset(dest.cast::<u8>(), val, len) };
    match ret {
        Ok(()) => Ok(()),
        Err(Fault) => {
            core::hint::cold_path();
            complete_operation(None, dest.cast(), len)
        }
    }
}

/// Atomically swaps the value at `dest` with `new` when `*dest` is `current`,
/// using a sequentially-consistent memory ordering.
///
/// Returns `Ok(Ok(new))` if the swap was successful, `Ok(Err(*dest))` if the
/// comparison failed, or `Err(MemoryError)` if the access failed.
///
/// Unaligned compare-exchanges are supported where the platform supports them.
/// Otherwise, they return an error without accessing memory.
///
/// On x86_64, 16-byte compare-exchanges require the CPU's CMPXCHG16B feature.
/// If it is unavailable, they return an error without accessing memory.
///
/// Fails at compile time if the size is not 1, 2, 4, 8, or 16 bytes, or if the type
/// is under-aligned.
///
/// `T` must have no padding and be valid for every bit pattern.
///
/// ```compile_fail
/// use std::num::NonZeroU128;
///
/// let initial = NonZeroU128::new(1).unwrap();
/// let mut value = initial;
/// unsafe { trycopy::try_compare_exchange(&mut value, initial, initial) };
/// ```
///
/// ```compile_fail
/// #[repr(C, align(16))]
/// #[derive(Copy, Clone, zerocopy::FromBytes)]
/// struct Padded {
///     low: u64,
///     high: u32,
/// }
///
/// let value = Padded { low: 1, high: 2 };
/// let mut dest = value;
/// unsafe { trycopy::try_compare_exchange(&mut dest, value, value) };
/// ```
///
/// # Safety
/// `dest` must point to a reserved address, which may or may not be backed.
/// `dest` cannot point to memory that would violate Rust's aliasing rules.
pub unsafe fn try_compare_exchange<T: Copy + IntoBytes + FromBytes>(
    dest: *mut T,
    mut current: T,
    new: T,
) -> Result<Result<T, T>, MemoryError> {
    const {
        assert!(matches!(size_of::<T>(), 1 | 2 | 4 | 8 | 16));
        // This `T` must be at least as aligned as the primitive type's natural
        // alignment (which is its size).
        assert!(align_of::<T>() >= size_of::<T>());
    };
    let supports_unaligned = cfg_select! {
        // cmpxchg16b requires 16-byte alignment.
        target_arch = "x86_64" => size_of::<T>() <= 8,
        _ => false,
    };
    if !supports_unaligned && !dest.addr().is_multiple_of(size_of::<T>()) {
        return Err(MemoryError {
            offset: 0,
            is_write: true,
            source: AccessError::UnalignedAtomicAccess {
                address: dest.addr(),
                len: size_of::<T>(),
            },
        });
    }

    // std caches CPUID results after the first call, so this is just a relaxed
    // atomic load and bit test.
    #[cfg(target_arch = "x86_64")]
    if size_of::<T>() == 16 && !std::is_x86_feature_detected!("cmpxchg16b") {
        return Err(MemoryError {
            offset: 0,
            is_write: true,
            source: AccessError::UnsupportedAtomicAccess {
                len: size_of::<T>(),
            },
        });
    }

    // SAFETY: guaranteed by caller
    let ret = unsafe {
        match size_of::<T>() {
            1 => try_cmpxchg8(
                dest.cast(),
                std::mem::transmute::<&mut T, &mut u8>(&mut current),
                std::mem::transmute_copy::<T, u8>(&new),
            ),
            2 => try_cmpxchg16(
                dest.cast(),
                std::mem::transmute::<&mut T, &mut u16>(&mut current),
                std::mem::transmute_copy::<T, u16>(&new),
            ),
            4 => try_cmpxchg32(
                dest.cast(),
                std::mem::transmute::<&mut T, &mut u32>(&mut current),
                std::mem::transmute_copy::<T, u32>(&new),
            ),
            8 => try_cmpxchg64(
                dest.cast(),
                std::mem::transmute::<&mut T, &mut u64>(&mut current),
                std::mem::transmute_copy::<T, u64>(&new),
            ),
            16 => try_cmpxchg128(
                dest.cast(),
                std::mem::transmute::<&mut T, &mut u128>(&mut current),
                std::mem::transmute_copy::<T, u128>(&new),
            ),
            _ => unreachable!(),
        }
    };
    match ret {
        Ok(true) => Ok(Ok(new)),
        Ok(false) => Ok(Err(current)),
        Err(Fault) => {
            core::hint::cold_path();
            complete_atomic::<T>(dest)
        }
    }
}

/// Reads the value at `src` using one or more read instructions, failing if an
/// access violation occurs.
///
/// If no fault occurs and `T` is 1, 2, 4, or 8 bytes in size, exactly one read
/// instruction is used. Fault recovery may complete the access using
/// byte instructions when the OS does not identify the faulting address, and
/// returns the recovered value if all remaining accesses succeed.
///
/// Returns `Ok(T)` if the read was successful, or `Err(MemoryError)` if the
/// read was unsuccessful.
///
/// # Safety
/// `src` must point to a reserved address, which may or may not be backed.
///
/// Note that this creates a bitwise copy of the data, even if `T` is not
/// `Copy`. The caller must ensure that subsequent uses of the returned value
/// do not cause undefined behavior.
pub unsafe fn try_read_volatile<T>(src: *const T) -> Result<T, MemoryError> {
    let mut dest = MaybeUninit::<T>::uninit();
    // SAFETY: guaranteed by caller
    let ret = unsafe {
        match size_of::<T>() {
            1 => try_read8(src.cast()).map(|v| {
                dest.write(std::mem::transmute_copy(&v));
            }),
            2 => try_read16(src.cast()).map(|v| {
                dest.write(std::mem::transmute_copy(&v));
            }),
            4 => try_read32(src.cast()).map(|v| {
                dest.write(std::mem::transmute_copy(&v));
            }),
            8 => try_read64(src.cast()).map(|v| {
                dest.write(std::mem::transmute_copy(&v));
            }),
            _ => try_memmove(dest.as_mut_ptr().cast(), src.cast::<u8>(), size_of::<T>()),
        }
    };
    match ret {
        Ok(()) => {
            // SAFETY: dest was fully initialized by try_read.
            Ok(unsafe { dest.assume_init() })
        }
        Err(Fault) => {
            core::hint::cold_path();
            // SAFETY: dest holds the original read's initialized prefix.
            unsafe { complete_read(src, dest.as_mut_ptr()) }
        }
    }
}

/// Writes `value` at `dest` using one or more write instructions, failing if an
/// access violation occurs.
///
/// If no fault occurs and `T` is 1, 2, 4, or 8 bytes in size, exactly one write
/// instruction is used. Fault recovery may complete the access using
/// byte instructions when the OS does not identify the faulting address, and
/// succeeds if all remaining accesses complete.
///
/// Returns `Ok(())` if the write was successful, or `Err(MemoryError)` if the
/// write was unsuccessful.
///
/// # Safety
/// `dest` must point to a reserved address, which may or may not be backed.
/// `dest` cannot point to memory that would violate Rust's aliasing rules.
///
/// Note that this creates a bitwise copy of the data, even if `T` is not
/// `Copy`. The caller must ensure that subsequent uses of `dest` do not
/// cause undefined behavior.
pub unsafe fn try_write_volatile<T>(dest: *mut T, value: &T) -> Result<(), MemoryError> {
    // SAFETY: guaranteed by caller
    let ret = unsafe {
        match size_of::<T>() {
            1 => try_write8(dest.cast(), std::mem::transmute_copy(value)),
            2 => try_write16(dest.cast(), std::mem::transmute_copy(value)),
            4 => try_write32(dest.cast(), std::mem::transmute_copy(value)),
            8 => try_write64(dest.cast(), std::mem::transmute_copy(value)),
            _ => try_memmove(
                dest.cast(),
                std::ptr::from_ref(value).cast(),
                size_of::<T>(),
            ),
        }
    };
    match ret {
        Ok(()) => Ok(()),
        Err(Fault) => {
            core::hint::cold_path();
            complete_operation(None, dest.cast(), size_of::<T>())
        }
    }
}

/// The kind of memory access failure.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum MemoryErrorKind {
    /// The memory access faulted.
    AccessViolation,
    /// The platform does not support the atomic destination's alignment.
    UnalignedAtomicAccess,
    /// The CPU does not support the atomic access width.
    UnsupportedAtomicAccess,
}

/// Error returned when a memory access fails.
///
/// The diagnostic access direction is best effort when the OS cannot
/// disambiguate a two-operand copy; its buffer-relative offset is independent
/// of which operand faulted.
#[derive(Debug, Error)]
#[error("failed to {} memory", if self.is_write { "write" } else { "read" })]
pub struct MemoryError {
    offset: usize,
    is_write: bool,
    #[source]
    source: AccessError,
}

#[derive(Debug, Error)]
enum AccessError {
    #[cfg(windows)]
    #[error("access violation")]
    AccessViolation,
    #[cfg(unix)]
    #[error(transparent)]
    Os(OsAccessError),
    #[error("unaligned {len}-byte atomic access at address {address:#x}")]
    UnalignedAtomicAccess { address: usize, len: usize },
    #[cfg(target_arch = "x86_64")]
    #[error("CPU does not support {len}-byte atomic accesses")]
    UnsupportedAtomicAccess { len: usize },
}

#[cfg(unix)]
#[derive(Debug, Error)]
struct OsAccessError {
    signal: i32,
    si_code: u32,
    /// The x86_64 exception number (trapno) of the underlying fault.
    #[cfg(target_arch = "x86_64")]
    exception: u8,
    /// The aarch64 Exception Syndrome Register (ESR) value of the underlying
    /// fault.
    #[cfg(target_arch = "aarch64")]
    esr: Option<u64>,
}

#[cfg(unix)]
impl std::fmt::Display for OsAccessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let signal = match self.signal {
            libc::SIGSEGV => "SIGSEGV",
            libc::SIGBUS => "SIGBUS",
            libc::SIGILL => "SIGILL",
            _ => "unknown signal",
        };
        write!(f, "{} (si_code: {:#x})", signal, self.si_code)?;
        #[cfg(target_arch = "x86_64")]
        write!(f, " (exception: {})", self.exception)?;
        #[cfg(target_arch = "aarch64")]
        if let Some(esr) = self.esr {
            write!(f, " (ESR: {:#x})", esr)?;
        }
        Ok(())
    }
}

impl MemoryError {
    /// Returns the kind of memory access failure.
    pub fn kind(&self) -> MemoryErrorKind {
        match self.source {
            AccessError::UnalignedAtomicAccess { .. } => MemoryErrorKind::UnalignedAtomicAccess,
            #[cfg(target_arch = "x86_64")]
            AccessError::UnsupportedAtomicAccess { .. } => MemoryErrorKind::UnsupportedAtomicAccess,
            _ => MemoryErrorKind::AccessViolation,
        }
    }

    fn from_last_failure(src: Option<*const u8>, dest: *mut u8, len: usize) -> Self {
        let failure = LAST_ACCESS_FAILURE.get();
        let locate = |address: *mut u8, is_write: Option<bool>| {
            let source_offset = src.and_then(|src| {
                let offset = address.addr().wrapping_sub(src.addr());
                (offset < len).then_some((offset, false))
            });
            let offset = address.addr().wrapping_sub(dest.addr());
            let dest_offset = (offset < len).then_some((offset, true));
            if is_write == Some(false) {
                source_offset.or(dest_offset)
            } else {
                dest_offset.or(source_offset)
            }
        };
        let (offset, is_write) = if let Some(position) = (!failure.address.is_null())
            .then(|| locate(failure.address, failure.is_write))
            .flatten()
        {
            position
        } else {
            let access = failure.access;
            // MOVSB's two operands have the same buffer-relative position.
            // Choose the side exposed by the public operation (a large
            // volatile write does not expose its temporary source buffer).
            let (address, direction) = match access.kind {
                AccessKind::Copy if src.is_none() => (access.copy_dest, Some(true)),
                AccessKind::Read | AccessKind::Copy => (access.address, Some(false)),
                AccessKind::Write | AccessKind::Atomic => (access.address, Some(true)),
            };
            locate(address, direction).unwrap_or_else(|| {
                panic!(
                    "invalid recovered address: {:p} src: {src:?} dest: {dest:p} len: {len:#x}",
                    address
                )
            })
        };
        let source = cfg_select! {
            windows => AccessError::AccessViolation,
            unix => AccessError::Os(OsAccessError {
                signal: failure.si_signo,
                si_code: failure.si_code,
                #[cfg(target_arch = "x86_64")]
                exception: failure.trapno,
                #[cfg(target_arch = "aarch64")]
                esr: failure.esr,
            }),
        };
        Self {
            offset,
            is_write,
            source,
        }
    }

    /// Returns the byte offset into the buffer at which the access failed.
    ///
    /// If the OS omits the address, cold recovery completes the operation
    /// bytewise, returning an error only if another access faults. Atomics are
    /// retried atomically after checking a split-page operand's permissions.
    pub fn offset(&self) -> usize {
        self.offset
    }
}

#[derive(Debug)]
struct Fault;

#[derive(Copy, Clone)]
struct AccessFailure {
    address: *mut u8,
    /// None when the platform does not report an access direction.
    is_write: Option<bool>,
    access: FaultingAccess,
    continuation: Continuation,
    #[cfg(unix)]
    si_signo: i32,
    #[cfg(unix)]
    si_code: u32,
    #[cfg(all(unix, target_arch = "x86_64"))]
    trapno: u8,
    #[cfg(all(unix, target_arch = "aarch64"))]
    esr: Option<u64>,
}

impl AccessFailure {
    const fn empty() -> Self {
        Self {
            address: std::ptr::null_mut(),
            is_write: None,
            access: FaultingAccess {
                address: std::ptr::null_mut(),
                width: 1,
                kind: AccessKind::Read,
                value: [0; 16],
                expected: [0; 16],
                copy_dest: std::ptr::null_mut(),
            },
            continuation: Continuation {
                src: std::ptr::null(),
                dest: std::ptr::null_mut(),
                len: 0,
                kind: CompletionKind::None,
            },
            #[cfg(unix)]
            si_signo: 0,
            #[cfg(unix)]
            si_code: 0,
            #[cfg(all(unix, target_arch = "x86_64"))]
            trapno: 0,
            #[cfg(all(unix, target_arch = "aarch64"))]
            esr: None,
        }
    }
}

#[derive(Copy, Clone)]
#[repr(u8)]
enum AccessKind {
    Read = 0,
    Write = 1,
    Atomic = 2,
    Copy = 3,
}

#[derive(Copy, Clone)]
struct FaultingAccess {
    address: *mut u8,
    width: usize,
    kind: AccessKind,
    value: [u8; 16],
    expected: [u8; 16],
    copy_dest: *mut u8,
}

#[derive(Copy, Clone)]
enum CompletionKind {
    None,
    CopyForward,
    CopyBackward,
    Fill,
}

#[derive(Copy, Clone)]
struct Continuation {
    src: *const u8,
    dest: *mut u8,
    len: usize,
    kind: CompletionKind,
}

impl Continuation {
    fn advance(&mut self, count: usize) {
        assert!(count <= self.len);
        match self.kind {
            CompletionKind::CopyBackward => {
                self.src = self.src.wrapping_sub(count);
                self.dest = self.dest.wrapping_sub(count);
            }
            _ => {
                self.src = self.src.wrapping_add(count);
                self.dest = self.dest.wrapping_add(count);
            }
        }
        self.len -= count;
    }
}

struct RecoveryGuard;

impl RecoveryGuard {
    fn enter() -> Result<(Self, AccessFailure), Fault> {
        if IN_RECOVERY.get() {
            return Err(Fault);
        }
        let failure = LAST_ACCESS_FAILURE.get();
        let access = failure.access;
        if !failure.address.is_null()
            && (failure.address.addr().wrapping_sub(access.address.addr()) < access.width
                || matches!(access.kind, AccessKind::Copy) && failure.address == access.copy_dest)
        {
            return Err(Fault);
        }
        IN_RECOVERY.set(true);
        #[cfg(test)]
        tests::repair_fault();
        Ok((Self, failure))
    }
}

impl Drop for RecoveryGuard {
    fn drop(&mut self) {
        IN_RECOVERY.set(false);
    }
}

#[cold]
#[inline(never)]
fn recover_copy() -> Result<(), Fault> {
    let (_guard, failure) = RecoveryGuard::enter()?;
    let mut continuation = failure.continuation;
    assert!(matches!(
        continuation.kind,
        CompletionKind::CopyForward | CompletionKind::CopyBackward
    ));
    if matches!(failure.access.kind, AccessKind::Write) {
        // A partial store may already have overwritten an overlapping source.
        // Finish it from the saved register before reading any more source.
        for &value in &failure.access.value[..failure.access.width] {
            // SAFETY: the descriptor captures the remaining original operation.
            unsafe { try_write8(continuation.dest, value)? };
            continuation.advance(1);
        }
    }
    while continuation.len != 0 {
        // SAFETY: the descriptor captures the remaining original operation.
        unsafe {
            let value = try_read8(continuation.src)?;
            try_write8(continuation.dest, value)?;
        }
        continuation.advance(1);
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn recover_fill() -> Result<(), Fault> {
    let (_guard, failure) = RecoveryGuard::enter()?;
    let mut continuation = failure.continuation;
    assert!(matches!(continuation.kind, CompletionKind::Fill));
    while continuation.len != 0 {
        // SAFETY: the descriptor captures the remaining original operation.
        unsafe { try_write8(continuation.dest, failure.access.value[0])? };
        continuation.advance(1);
    }
    Ok(())
}

/// # Safety
/// `dest` is writable for the width of the read captured in LAST_ACCESS_FAILURE.
#[cold]
#[inline(never)]
unsafe fn recover_read(dest: *mut u8) -> Result<(), Fault> {
    let (_guard, failure) = RecoveryGuard::enter()?;
    for i in 0..failure.access.width {
        // SAFETY: the descriptor identifies the original read operand and the
        // caller supplies its output buffer.
        unsafe {
            dest.add(i)
                .write(try_read8(failure.access.address.wrapping_add(i))?);
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn recover_write() -> Result<(), Fault> {
    let (_guard, failure) = RecoveryGuard::enter()?;
    for (i, &value) in failure.access.value[..failure.access.width]
        .iter()
        .enumerate()
    {
        // SAFETY: replay only the captured store operand and its saved value.
        unsafe { try_write8(failure.access.address.wrapping_add(i), value)? };
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn complete_operation(
    src: Option<*const u8>,
    dest: *mut u8,
    len: usize,
) -> Result<(), MemoryError> {
    let result = match LAST_ACCESS_FAILURE.get().continuation.kind {
        CompletionKind::None => recover_write(),
        CompletionKind::Fill => recover_fill(),
        CompletionKind::CopyForward | CompletionKind::CopyBackward => recover_copy(),
    };
    result.map_err(|Fault| MemoryError::from_last_failure(src, dest, len))
}

/// # Safety
/// `dest` is the output of the original read, including any initialized prefix.
#[cold]
#[inline(never)]
unsafe fn complete_read<T>(src: *const T, dest: *mut T) -> Result<T, MemoryError> {
    let result = match LAST_ACCESS_FAILURE.get().continuation.kind {
        CompletionKind::None => {
            // SAFETY: dest is the original output buffer.
            unsafe { recover_read(dest.cast()) }
        }
        CompletionKind::CopyForward | CompletionKind::CopyBackward => recover_copy(),
        CompletionKind::Fill => unreachable!("read cannot fault in a fill"),
    };
    match result {
        // SAFETY: successful cold completion initialized the remaining bytes.
        Ok(()) => Ok(unsafe { dest.read() }),
        Err(Fault) => Err(MemoryError::from_last_failure(
            Some(src.cast()),
            dest.cast(),
            size_of::<T>(),
        )),
    }
}

#[cold]
#[inline(never)]
fn complete_atomic<T: Copy + FromBytes + IntoBytes>(
    dest: *mut T,
) -> Result<Result<T, T>, MemoryError> {
    let error = |Fault| MemoryError::from_last_failure(None, dest.cast(), size_of::<T>());
    let (_guard, failure) = RecoveryGuard::enter().map_err(error)?;
    let access = failure.access;
    if access.address.addr() % 4096 + access.width > 4096 {
        for i in 0..access.width {
            // SAFETY: byte CMPXCHG tests write permission without changing the
            // value, including on comparison failure. Only x86 supports
            // unaligned atomic operands that can straddle these boundaries.
            unsafe { try_cmpxchg8(access.address.wrapping_add(i), &mut 0, 0).map_err(error)? };
        }
    }
    let desired = T::read_from_bytes(&access.value[..size_of::<T>()]).unwrap();
    let expected = T::read_from_bytes(&access.expected[..size_of::<T>()]).unwrap();
    // SAFETY: retry the original operand with its original expected/desired
    // values. Byte probes alone cannot complete an atomic operation.
    unsafe { try_compare_exchange(access.address.cast(), expected, desired) }
}

thread_local! {
    static LAST_ACCESS_FAILURE: std::cell::Cell<AccessFailure> = const {
        std::cell::Cell::new(AccessFailure::empty())
    };
    static IN_RECOVERY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

cfg_select! {
    target_os = "linux" => {
        type Context = libc::mcontext_t;
    }
    target_os = "macos" => {
        type Context = libc::__darwin_mcontext64;
    }
    windows => {
        type Context = windows_sys::Win32::System::Diagnostics::Debug::CONTEXT;
    }
}

/// # Safety
/// This function installs global signal handlers. It must only be called once.
#[cfg(unix)]
unsafe fn install_signal_handlers() {
    fn handle_signal(sig: i32, info: &libc::siginfo_t, ucontext: &mut libc::ucontext_t) {
        let ctx = cfg_select! {
            target_os = "linux" => &mut ucontext.uc_mcontext,
            // SAFETY: mcontext is always valid.
            target_os = "macos" => unsafe { &mut *ucontext.uc_mcontext },
        };

        let address = if sig == libc::SIGSEGV || sig == libc::SIGBUS {
            // SAFETY: si_addr is always valid to read for SIGSEGV and SIGBUS.
            unsafe { info.si_addr().cast() }
        } else {
            // No address available.
            std::ptr::null_mut()
        };

        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        // The W/R bit is valid for page faults, not other x86 exceptions.
        let is_write = (ctx.gregs[libc::REG_TRAPNO as usize] == 14)
            .then_some(ctx.gregs[libc::REG_ERR as usize] & 2 != 0);

        #[cfg(target_arch = "aarch64")]
        let esr = cfg_select! {
            target_os = "linux" => {{
                const ESR_MAGIC: u32 = 0x45535201;
                aarch64_extended_context::<u64>(ctx, ESR_MAGIC).copied()
            }}
            target_os = "macos" => Some(u64::from(ctx.__es.__esr)),
        };
        #[cfg(target_arch = "aarch64")]
        // WnR is defined for data aborts from a lower or the current EL.
        let is_write = esr.and_then(|esr| {
            matches!((esr >> 26) & 0x3f, 0x24 | 0x25).then_some(esr & (1 << 6) != 0)
        });

        let failure = AccessFailure {
            address,
            is_write,
            access: AccessFailure::empty().access,
            continuation: AccessFailure::empty().continuation,
            si_signo: sig,
            si_code: info.si_code as u32,
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            trapno: ctx.gregs[libc::REG_TRAPNO as usize] as u8,
            #[cfg(target_arch = "aarch64")]
            esr,
        };

        let recovered = recover(ctx, failure);
        if !recovered {
            std::process::abort();
        }
    }

    // SAFETY: installing signal handlers as documented.
    unsafe {
        let act = libc::sigaction {
            sa_sigaction: handle_signal as *const () as usize,
            sa_flags: libc::SA_SIGINFO,
            ..core::mem::zeroed()
        };
        for signal in [
            libc::SIGSEGV,
            libc::SIGBUS,
            // SIGILL is used on Linux/aarch64 to signal certain memory access
            // faults from a hypervisor.
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            libc::SIGILL,
        ] {
            // TODO: chain to previous handler. Doing so safely and correctly
            // might require running this code before `main`, via a constructor.
            libc::sigaction(signal, &act, std::ptr::null_mut());
        }
    }
}

/// Finds extended data in the mcontext for Linux/aarch64.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn aarch64_extended_context<T>(ctx: &libc::mcontext_t, magic: u32) -> Option<&T>
where
    T: FromBytes + zerocopy::KnownLayout + zerocopy::Immutable,
{
    use zerocopy::FromBytes;

    #[derive(FromBytes, Debug)]
    #[repr(C)]
    struct Header {
        magic: u32,
        size: u32,
    }

    // SAFETY: This is the `__reserved` field, which should be pub but...
    // <https://github.com/rust-lang/libc/pull/4823>.
    let data = unsafe { &*(&raw const ctx.pstate).add(2).cast::<[u8; 4096]>() };
    let mut data = data.as_ref();

    loop {
        let (header, _) = Header::read_from_prefix(data).ok()?;
        if header.size == 0 {
            break None;
        }
        let (head, rest) = data.split_at(header.size as usize);
        let this_data = &head[size_of::<Header>()..];
        data = rest;
        if header.magic == magic {
            break T::ref_from_bytes(this_data).ok();
        }
    }
}

/// # Safety
/// This function installs global exception handlers. It must only be called once.
#[cfg(windows)]
unsafe fn install_signal_handlers() {
    use windows_sys::Win32::Foundation::EXCEPTION_ACCESS_VIOLATION;
    use windows_sys::Win32::System::Diagnostics::Debug::AddVectoredExceptionHandler;
    use windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_CONTINUE_EXECUTION;
    use windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_CONTINUE_SEARCH;
    use windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS;

    extern "system" fn exception_handler(pointers_ptr: *mut EXCEPTION_POINTERS) -> i32 {
        let (pointers, record, context);
        // SAFETY: pointers and its fields are always valid.
        unsafe {
            pointers = &*pointers_ptr;
            record = &*pointers.ExceptionRecord;
            context = &mut *pointers.ContextRecord;
        }
        if record.ExceptionCode != EXCEPTION_ACCESS_VIOLATION {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        let failure = AccessFailure {
            address: record.ExceptionInformation[1] as *mut u8,
            is_write: match record.ExceptionInformation[0] {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            },
            access: AccessFailure::empty().access,
            continuation: AccessFailure::empty().continuation,
        };
        let recovered = recover(context, failure);
        if recovered {
            EXCEPTION_CONTINUE_EXECUTION
        } else {
            EXCEPTION_CONTINUE_SEARCH
        }
    }

    // SAFETY: installing exception handler as documented.
    let handle = unsafe { AddVectoredExceptionHandler(1, Some(exception_handler)) };
    if handle.is_null() {
        panic!("could not install vectored exception handler");
    }
}

#[repr(C)]
struct RecoveryDescriptor {
    /// Start of the faulting code region (relative to the address of this
    /// field).
    start: i32,
    /// End of the faulting code region (relative to the address of this field).
    end: i32,
    /// Recovery address (relative to the address of this field). If zero,
    /// then the instruction pointer will be set to `end` and the result
    /// register will be set to -1.
    recover: i32,
    /// Register numbers are encoded by the assembler, without constraining
    /// register allocation or executing any bookkeeping instructions.
    base: u8,
    /// 255 denotes an absent register, whose value is zero.
    index: u8,
    /// Narrow-read result, store/atomic data, or the other copy address.
    value: u8,
    /// One of the numeric encodings in AccessKind.
    kind: u8,
    displacement: i32,
    width: u32,
    source: u8,
    dest: u8,
    length: u8,
    /// 0 = single operand; 1/2 = indexed/pointer forward copy; 3 = backward
    /// copy; 4/5 = indexed/pointer fill.
    completion: u8,
    source_displacement: i32,
    dest_displacement: i32,
    length_displacement: i32,
    value_high: u8,
    /// Atomic expected-value registers. The upper register is absent for
    /// scalar atomics; paired atomics capture both halves.
    expected: u8,
    expected_high: u8,
    /// Already-live trailing byte count, used with ARM64's decrementing loops.
    tail: u8,
}

/// Returns the recovery descriptor table, found by linker-defined symbols
/// marking the start and end of the section.
#[cfg(unix)]
fn recovery_table() -> &'static [RecoveryDescriptor] {
    // SAFETY: the linker automatically defines these symbols when the section
    // is non-empty.
    #[cfg(target_os = "linux")]
    unsafe extern "C" {
        #[link_name = "__start_try_copy"]
        static START_TRY_COPY: [RecoveryDescriptor; 0];
        #[link_name = "__stop_try_copy"]
        static STOP_TRY_COPY: [RecoveryDescriptor; 0];
    }

    // SAFETY: the linker automatically defines these symbols when the section
    // is non-empty.
    #[cfg(target_os = "macos")]
    unsafe extern "C" {
        // The linker on macOS uses a special naming scheme for section symbols.
        #[link_name = "\x01section$start$__TEXT$__try_copy"]
        static START_TRY_COPY: [RecoveryDescriptor; 0];
        #[link_name = "\x01section$end$__TEXT$__try_copy"]
        static STOP_TRY_COPY: [RecoveryDescriptor; 0];
    }

    // Ensure the section exists even if there no recovery descriptors get
    // generated.
    //
    // SAFETY: just a no-op asm block to force the section to be created.
    unsafe {
        core::arch::asm!(concat!(
            ".pushsection ",
            crate::recovery_section!(),
            "\n",
            ".popsection"
        ))
    };

    // SAFETY: accessing the trycopy section as defined above.
    unsafe {
        std::slice::from_raw_parts(
            START_TRY_COPY.as_ptr(),
            STOP_TRY_COPY
                .as_ptr()
                .offset_from_unsigned(START_TRY_COPY.as_ptr()),
        )
    }
}

/// Returns the recovery descriptor table, found by finding the .section via the
/// PE headers.
///
/// The more typical way to do this on Windows is to use the grouping feature of
/// the linker to create symbols marking the start and end of the section, via
/// something like `.trycopy$a` and `.trycopy$z`, with the elements in between
/// in `.trycopy$b`.
///
/// However, Rust/LLVM inline asm (but not global asm) seems to drop the '$',
/// so this doesn't work. So, we use a different technique.
#[cfg(windows)]
fn recovery_table() -> &'static [RecoveryDescriptor] {
    /// Find a PE section by name.
    fn find_section(name: [u8; 8]) -> Option<(*const u8, usize)> {
        use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_NT_HEADERS64;
        use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_SECTION_HEADER;
        use windows_sys::Win32::System::SystemServices::IMAGE_DOS_HEADER;

        unsafe extern "C" {
            safe static __ImageBase: IMAGE_DOS_HEADER;
        }

        let dos_header = &__ImageBase;
        let base_ptr = &raw const __ImageBase;
        // SAFETY: the current module must have valid PE headers.
        let pe = unsafe {
            &*base_ptr
                .byte_add(dos_header.e_lfanew as usize)
                .cast::<IMAGE_NT_HEADERS64>()
        };
        let number_of_sections: usize = pe.FileHeader.NumberOfSections.into();

        // SAFETY: the section table is laid out in memory according to the PE format.
        let sections = unsafe {
            let base = (&raw const pe.OptionalHeader)
                .byte_add(pe.FileHeader.SizeOfOptionalHeader.into())
                .cast::<IMAGE_SECTION_HEADER>();
            std::slice::from_raw_parts(base, number_of_sections)
        };

        sections.iter().find_map(|section| {
            (section.Name == name).then_some({
                // SAFETY: section data is valid according to the PE format.
                unsafe {
                    (
                        base_ptr.byte_add(section.VirtualAddress as usize).cast(),
                        section.Misc.VirtualSize as usize,
                    )
                }
            })
        })
    }

    let Some((start, len)) = find_section(*b".trycopy") else {
        // No recovery descriptors.
        return &[];
    };
    assert_eq!(len % size_of::<RecoveryDescriptor>(), 0);
    // SAFETY: this section is made up solely of RecoveryDescriptor entries.
    unsafe {
        std::slice::from_raw_parts(
            start.cast::<RecoveryDescriptor>(),
            len / size_of::<RecoveryDescriptor>(),
        )
    }
}

fn recover(context: &mut Context, mut failure: AccessFailure) -> bool {
    let ip = get_context_ip(context);

    // Search for a matching recovery descriptor.
    for r in recovery_table() {
        let reloc = |addr: &i32| -> usize {
            core::ptr::from_ref(addr)
                .addr()
                .wrapping_add_signed(*addr as isize)
        };
        let end = reloc(&r.end);
        if ip >= reloc(&r.start) && ip < end {
            let kind = match r.kind {
                0 => AccessKind::Read,
                1 => AccessKind::Write,
                2 => AccessKind::Atomic,
                3 => AccessKind::Copy,
                _ => unreachable!("invalid recovery descriptor"),
            };
            failure.access = FaultingAccess {
                address: get_context_register(context, r.base)
                    .wrapping_add(get_context_register(context, r.index))
                    .wrapping_add_signed(r.displacement as isize)
                    as *mut u8,
                width: r.width as usize,
                kind,
                value: if matches!(kind, AccessKind::Write | AccessKind::Atomic) {
                    let mut value = get_context_value(context, r.value);
                    if r.value_high != u8::MAX {
                        value[8..].copy_from_slice(
                            &get_context_register(context, r.value_high).to_le_bytes(),
                        );
                    }
                    value
                } else {
                    [0; 16]
                },
                expected: if matches!(kind, AccessKind::Atomic) {
                    let mut expected =
                        (get_context_register(context, r.expected) as u128).to_le_bytes();
                    if r.expected_high != u8::MAX {
                        expected[8..].copy_from_slice(
                            &get_context_register(context, r.expected_high).to_le_bytes(),
                        );
                    }
                    expected
                } else {
                    [0; 16]
                },
                copy_dest: if matches!(kind, AccessKind::Copy) {
                    get_context_register(context, r.value) as *mut u8
                } else {
                    std::ptr::null_mut()
                },
            };
            let index = get_context_register(context, r.index);
            let (completion, progress) = match r.completion {
                0 => (CompletionKind::None, 0),
                1 => (CompletionKind::CopyForward, index),
                2 => (CompletionKind::CopyForward, 0),
                3 => (CompletionKind::CopyBackward, 0),
                4 => (CompletionKind::Fill, index),
                5 => (CompletionKind::Fill, 0),
                _ => unreachable!("invalid completion descriptor"),
            };
            failure.continuation = Continuation {
                src: get_context_register(context, r.source)
                    .wrapping_add(index)
                    .wrapping_add_signed(r.source_displacement as isize)
                    as *const u8,
                dest: get_context_register(context, r.dest)
                    .wrapping_add(index)
                    .wrapping_add_signed(r.dest_displacement as isize)
                    as *mut u8,
                len: get_context_register(context, r.length)
                    .wrapping_sub(progress)
                    .wrapping_add(get_context_register(context, r.tail))
                    .wrapping_add_signed(r.length_displacement as isize),
                kind: completion,
            };
            failure.is_write = match kind {
                AccessKind::Read => Some(false),
                AccessKind::Write | AccessKind::Atomic => Some(true),
                AccessKind::Copy => failure.is_write,
            };
            #[cfg(test)]
            if OMIT_FAULT_ADDRESS.get() {
                failure.address = std::ptr::null_mut();
                failure.is_write = None;
            }
            // Write the recovery info.
            //
            // Note that this is not generally guaranteed to be async signal safe,
            // but in this case we know the thread is running in a recovery region,
            // so it is fine.
            LAST_ACCESS_FAILURE.set(failure);

            // Adjust the instruction pointer to the recovery address and write
            // the failure code.
            let (ip, result) = if r.recover == 0 {
                let register = if matches!(kind, AccessKind::Read) && r.value != u8::MAX {
                    r.value
                } else {
                    RESULT_REGISTER
                };
                (end, Some((register, -1)))
            } else {
                (reloc(&r.recover), None)
            };

            set_context_ip_and_result(context, ip, result);
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
macro_rules! recovery_section {
    () => {
        // a = allocate, R = retain: don't discard on linking.
        "try_copy,\"aR\""
    };
}

#[cfg(target_os = "windows")]
macro_rules! recovery_section {
    () => {
        // d = data, r = read-only
        ".trycopy,\"dr\""
    };
}

#[cfg(target_os = "macos")]
macro_rules! recovery_section {
    () => {
        // __TEXT = read-only segment, regular = regular section, no_dead_strip
        // = don't discard on linking.
        "__TEXT,__try_copy,regular,no_dead_strip"
    };
}

/// Used within an asm block. Inserts a [`RecoveryDescriptor`] into the binary.
/// The first and second parameters are labels marking the start and end of the
/// code region to recover from--any access faults within that region will be
/// recovered by jumping to the recovery label given as the third parameter.
///
/// If the third parameter is the special value ".", then instead of jumping to
/// the recovery label, the instruction pointer will be set to the end of the
/// code region and -1 will be written to the narrow-read result register, or
/// otherwise to the status register (rcx on x86_64, x0 on aarch64).
///
/// The remaining fields describe `base + index + displacement`, the access
/// width, its numeric [`AccessKind`], and a narrow-read result, store-data, or
/// other address register for [`AccessKind::Copy`]. `"-"` means no register. All
/// register encoding happens in the descriptor section, not in executable code.
/// Optional completion metadata describes the remaining copy/fill, including
/// its tail, or the expected/desired registers needed for an atomic retry.
///
/// FUTURE: remove this extra result register behavior once Rust supports
/// `label` with inline asm blocks that have outputs.
macro_rules! recovery_descriptor {
    ($start:tt, $stop:tt, $recover:tt, $base:tt, $index:tt, $displacement:expr, $width:expr, $kind:expr, $value:tt $(, $completion:ident($($extra:tt)*))?) => {
        concat!(
            ".pushsection ",
            crate::recovery_section!(),
            "\n",
            ".balign 4\n",
            ".long ",
            $start,
            " - .\n",
            ".long ",
            $stop,
            " - .\n",
            ".long ",
            $recover,
            " - .\n",
            crate::recovery_register!($base),
            crate::recovery_register!($index),
            crate::recovery_register!($value),
            ".byte ",
            $kind,
            "\n",
            ".long ",
            $displacement,
            "\n",
            ".long ",
            $width,
            "\n",
            crate::recovery_completion!($($completion($($extra)*))?),
            ".popsection"
        )
    };
}

macro_rules! recovery_completion {
    () => {
        ".byte 255, 255, 255, 0\n.long 0, 0, 0\n.byte 255, 255, 255, 255\n"
    };
    (copy($kind:expr, $src:tt, $dest:tt, $length:tt, $src_bias:expr, $dest_bias:expr, $length_bias:expr)) => {
        crate::recovery_completion!(copy(
            $kind,
            $src,
            $dest,
            $length,
            $src_bias,
            $dest_bias,
            $length_bias,
            "-"
        ))
    };
    (copy($kind:expr, $src:tt, $dest:tt, $length:tt, $src_bias:expr, $dest_bias:expr, $length_bias:expr, $tail:tt)) => {
        concat!(
            crate::recovery_register!($src),
            crate::recovery_register!($dest),
            crate::recovery_register!($length),
            ".byte ",
            $kind,
            "\n",
            ".long ",
            $src_bias,
            ", ",
            $dest_bias,
            ", ",
            $length_bias,
            "\n",
            ".byte 255, 255, 255\n",
            crate::recovery_register!($tail),
        )
    };
    (atomic($high:tt, $expected:tt, $expected_high:tt)) => {
        concat!(
            ".byte 255, 255, 255, 0\n.long 0, 0, 0\n",
            crate::recovery_register!($high),
            crate::recovery_register!($expected),
            crate::recovery_register!($expected_high),
            ".byte 255\n",
        )
    };
}

use recovery_completion;
use recovery_descriptor;
use recovery_section;

#[cfg(test)]
thread_local! {
    static OMIT_FAULT_ADDRESS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
mod tests {
    #![expect(clippy::undocumented_unsafe_blocks)]

    use crate::AccessFailure;
    use crate::LAST_ACCESS_FAILURE;
    use crate::initialize_try_copy;
    use crate::try_cmpxchg8;
    use crate::try_cmpxchg16;
    use crate::try_cmpxchg32;
    use crate::try_cmpxchg64;
    use crate::try_compare_exchange;
    use crate::try_copy;
    use crate::try_memmove;
    use crate::try_memset;
    use crate::try_read_volatile;
    use crate::try_read8;
    use crate::try_read16;
    use crate::try_read32;
    use crate::try_read64;
    use crate::try_write_bytes;
    use crate::try_write_volatile;
    use crate::try_write8;
    use crate::try_write16;
    use crate::try_write32;
    use crate::try_write64;
    use test_with_tracing::test;
    use zerocopy::FromBytes;
    use zerocopy::IntoBytes;

    thread_local! {
        static REPAIR_FAULT: std::cell::Cell<Option<(*mut u8, usize)>> = const {
            std::cell::Cell::new(None)
        };
    }

    pub(super) fn repair_fault() {
        if let Some((address, len)) = REPAIR_FAULT.take() {
            protect(address, len, Protection::ReadWrite);
        }
    }

    enum Protection {
        None,
        ReadOnly,
        ReadWrite,
    }

    fn protect(address: *mut u8, len: usize, protection: Protection) {
        #[cfg(unix)]
        unsafe {
            let protection = match protection {
                Protection::None => libc::PROT_NONE,
                Protection::ReadOnly => libc::PROT_READ,
                Protection::ReadWrite => libc::PROT_READ | libc::PROT_WRITE,
            };
            assert_eq!(libc::mprotect(address.cast(), len, protection), 0);
        }
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::System::Memory;
            let protection = match protection {
                Protection::None => Memory::PAGE_NOACCESS,
                Protection::ReadOnly => Memory::PAGE_READONLY,
                Protection::ReadWrite => Memory::PAGE_READWRITE,
            };
            let mut old = 0;
            assert_ne!(
                Memory::VirtualProtect(address.cast(), len, protection, &mut old),
                0
            );
        }
    }

    fn with_disappearing_fault(mapping: &GuardedMapping, f: impl FnOnce()) {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                REPAIR_FAULT.set(None);
            }
        }
        without_fault_address(|| {
            let _reset = Reset;
            REPAIR_FAULT.set(Some((
                mapping.ptr.wrapping_add(mapping.page_size),
                mapping.page_size,
            )));
            f();
            assert!(REPAIR_FAULT.get().is_none(), "operation did not fault");
        });
    }

    fn without_fault_address(f: impl FnOnce()) {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                super::OMIT_FAULT_ADDRESS.set(self.0);
            }
        }
        let _restore = Restore(super::OMIT_FAULT_ADDRESS.replace(true));
        f();
    }

    struct GuardedMapping {
        ptr: *mut u8,
        page_size: usize,
    }

    impl GuardedMapping {
        fn make_middle_read_only(&self) {
            protect(
                self.ptr.wrapping_add(self.page_size),
                self.page_size,
                Protection::ReadOnly,
            );
        }

        fn patterned() -> (Self, Vec<u8>) {
            let mapping = Self::new();
            let middle = mapping.ptr.wrapping_add(mapping.page_size);
            protect(middle, mapping.page_size, Protection::ReadWrite);
            let bytes: Vec<u8> = (0..3 * mapping.page_size)
                .map(|i| (i % 251 + 1) as u8)
                .collect();
            unsafe {
                mapping
                    .ptr
                    .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len())
            };
            protect(middle, mapping.page_size, Protection::None);
            (mapping, bytes)
        }

        #[cfg(unix)]
        fn new() -> Self {
            initialize_try_copy();
            // SAFETY: reserve three owned pages, then protect the middle page.
            unsafe {
                let page_size = usize::try_from(libc::sysconf(libc::_SC_PAGESIZE)).unwrap();
                let ptr = libc::mmap(
                    std::ptr::null_mut(),
                    3 * page_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                assert_ne!(ptr, libc::MAP_FAILED, "{}", std::io::Error::last_os_error());
                let mapping = Self {
                    ptr: ptr.cast(),
                    page_size,
                };
                assert_eq!(
                    libc::mprotect(ptr.add(page_size), page_size, libc::PROT_NONE),
                    0,
                    "{}",
                    std::io::Error::last_os_error()
                );
                mapping
            }
        }

        #[cfg(windows)]
        fn new() -> Self {
            use windows_sys::Win32::System::Memory;
            use windows_sys::Win32::System::SystemInformation::GetSystemInfo;

            initialize_try_copy();
            // SAFETY: reserve three owned pages, then protect the middle page.
            unsafe {
                let mut info = std::mem::zeroed();
                GetSystemInfo(&mut info);
                let page_size = info.dwPageSize as usize;
                let ptr = Memory::VirtualAlloc(
                    std::ptr::null(),
                    3 * page_size,
                    Memory::MEM_RESERVE | Memory::MEM_COMMIT,
                    Memory::PAGE_READWRITE,
                );
                assert!(!ptr.is_null(), "{}", std::io::Error::last_os_error());
                let mapping = Self {
                    ptr: ptr.cast(),
                    page_size,
                };
                let mut old_protection = 0;
                assert_ne!(
                    Memory::VirtualProtect(
                        ptr.add(page_size),
                        page_size,
                        Memory::PAGE_NOACCESS,
                        &mut old_protection,
                    ),
                    0,
                    "{}",
                    std::io::Error::last_os_error()
                );
                mapping
            }
        }
    }

    impl Drop for GuardedMapping {
        fn drop(&mut self) {
            #[cfg(unix)]
            // SAFETY: this object owns the complete three-page reservation.
            assert_eq!(
                unsafe { libc::munmap(self.ptr.cast(), 3 * self.page_size) },
                0
            );
            #[cfg(windows)]
            // SAFETY: this object owns the reservation, released in its entirety.
            assert_ne!(
                unsafe {
                    windows_sys::Win32::System::Memory::VirtualFree(
                        self.ptr.cast(),
                        0,
                        windows_sys::Win32::System::Memory::MEM_RELEASE,
                    )
                },
                0,
                "{}",
                std::io::Error::last_os_error()
            );
        }
    }

    #[test]
    fn test_overlapping_copy_reports_source_fault() {
        let mapping = GuardedMapping::new();
        let mut dest = [0; 3];
        // SAFETY: both copy ranges are reserved, overlap is permitted, and no
        // Rust references alias the mapping.
        unsafe {
            let src = mapping.ptr.add(mapping.page_size - 1);
            let control = try_copy(src, dest.as_mut_ptr(), 3).unwrap_err();
            assert_eq!(control.offset(), 1);
            assert!(!control.is_write);

            let error = try_copy(src, src.sub(1), 3).unwrap_err();
            assert_eq!(error.offset(), 1, "{error:?}");
            assert!(!error.is_write);
            assert_eq!(error.to_string(), "failed to read memory");
        }
    }

    #[test]
    fn test_public_copy_and_fill_element_counts() {
        initialize_try_copy();
        let src = std::array::from_fn::<_, 19, _>(|i| i as u16);
        let mut dest = [0xfeedu16; 21];
        let mut expected = dest;
        // SAFETY: the source and destination ranges are within the owned arrays.
        unsafe {
            try_copy(src.as_ptr(), dest.as_mut_ptr().add(1), src.len()).unwrap();
            expected[1..20].copy_from_slice(&src);
            assert_eq!(dest, expected);

            try_write_bytes(dest.as_mut_ptr().add(5), 0xa5, 3).unwrap();
            expected[5..8].fill(0xa5a5);
            assert_eq!(dest, expected);

            try_copy(src.as_ptr(), dest.as_mut_ptr(), 0).unwrap();
            try_write_bytes(dest.as_mut_ptr(), 0, 0).unwrap();
            assert_eq!(dest, expected);
        }
    }

    #[test]
    fn test_public_volatile_access_sizes() {
        fn check<T: Copy + Default + PartialEq + std::fmt::Debug>(value: T) {
            let mut dest = T::default();
            // SAFETY: the typed source and destination are valid and exclusively owned.
            unsafe {
                try_write_volatile(&mut dest, &value).unwrap();
                assert_eq!(dest, value);
                assert_eq!(try_read_volatile(&dest).unwrap(), value);
            }
        }

        initialize_try_copy();
        check(0x12u8);
        check(0u8);
        check(0x80u8);
        check(u8::MAX);
        check(0x3456u16);
        check(u16::MAX);
        check(0x789abcdeu32);
        check(u32::MAX);
        check(0x0123456789abcdefu64);
        check(u64::MAX);
        check(std::array::from_fn::<_, 17, _>(|i| i as u8));
    }

    #[test]
    fn test_copy_and_fill_fault_offsets() {
        let mapping = GuardedMapping::new();
        for len in [1, 8, 32, 1024] {
            let prefix = len / 2;
            let mut buffer = vec![0xa5u8; len];
            // SAFETY: all ranges are reserved; the mapping's middle page is
            // inaccessible and the nonoverlapping buffer is exclusively owned.
            unsafe {
                let crossing = mapping.ptr.add(mapping.page_size - prefix);
                let read = try_copy(crossing, buffer.as_mut_ptr(), len).unwrap_err();
                assert_eq!(read.offset(), prefix);
                assert!(!read.is_write);

                let write = try_copy(buffer.as_ptr(), crossing, len).unwrap_err();
                assert_eq!(write.offset(), prefix);
                assert!(write.is_write);

                for value in [0, 0x5f] {
                    let fill = try_write_bytes(crossing, value, len).unwrap_err();
                    assert_eq!(fill.offset(), prefix);
                    assert!(fill.is_write);
                }
            }
        }
    }

    #[test]
    fn test_copy_and_fill_without_fault_address() {
        without_fault_address(|| {
            let mapping = GuardedMapping::new();
            for len in [1, 7, 8, 15, 16, 17, 31, 32, 33, 40, 63, 64, 65, 1031] {
                for prefix in 0..len.min(80) {
                    let mut buffer: Vec<u8> = (0..len).map(|i| i as u8).collect();
                    unsafe {
                        let crossing = mapping.ptr.add(mapping.page_size - prefix);
                        let error = try_copy(crossing, buffer.as_mut_ptr(), len).unwrap_err();
                        assert_eq!(error.offset(), prefix, "read len={len} prefix={prefix}");
                        let error = try_copy(buffer.as_ptr(), crossing, len).unwrap_err();
                        assert_eq!(error.offset(), prefix, "write len={len} prefix={prefix}");
                        for value in [0, 0x5f] {
                            let error = try_write_bytes(crossing, value, len).unwrap_err();
                            assert_eq!(error.offset(), prefix, "fill len={len} prefix={prefix}");
                        }
                    }
                }
            }
            // The first page, rather than the second, can be inaccessible.
            for prefix in 1..16 {
                let mut buffer = [0xa5u8; 32];
                unsafe {
                    let crossing = mapping.ptr.add(2 * mapping.page_size - prefix);
                    assert_eq!(
                        try_copy(crossing, buffer.as_mut_ptr(), 32)
                            .unwrap_err()
                            .offset(),
                        0
                    );
                    assert_eq!(
                        try_copy(buffer.as_ptr(), crossing, 32)
                            .unwrap_err()
                            .offset(),
                        0
                    );
                    assert_eq!(try_write_bytes(crossing, 0, 32).unwrap_err().offset(), 0);
                }
            }
        });
    }

    #[test]
    fn test_disappearing_copy_and_fill_finish_tails() {
        for len in [1, 8, 17, 32, 63, 1031, 4097] {
            for prefix in [0, 1, 7, 15, 17, 31, len / 2]
                .into_iter()
                .filter(|&p| p < len)
            {
                let (mapping, original) = GuardedMapping::patterned();
                let offset = mapping.page_size - prefix;
                let mut dest = vec![0; len];
                with_disappearing_fault(&mapping, || unsafe {
                    try_copy(mapping.ptr.add(offset), dest.as_mut_ptr(), len).unwrap();
                });
                assert_eq!(dest, original[offset..offset + len]);

                let (mapping, mut expected) = GuardedMapping::patterned();
                let offset = mapping.page_size - prefix;
                let source: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
                expected[offset..offset + len].copy_from_slice(&source);
                with_disappearing_fault(&mapping, || unsafe {
                    try_copy(source.as_ptr(), mapping.ptr.add(offset), len).unwrap();
                });
                assert_eq!(
                    unsafe { std::slice::from_raw_parts(mapping.ptr, expected.len()) },
                    expected
                );

                for value in [0, 0x5f] {
                    let (mapping, mut expected) = GuardedMapping::patterned();
                    let offset = mapping.page_size - prefix;
                    expected[offset..offset + len].fill(value);
                    with_disappearing_fault(&mapping, || unsafe {
                        try_write_bytes(mapping.ptr.add(offset), value, len).unwrap();
                    });
                    assert_eq!(
                        unsafe { std::slice::from_raw_parts(mapping.ptr, expected.len()) },
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn test_disappearing_overlapping_copy_preserves_progress() {
        for len in [8, 32, 63, 1031] {
            for prefix in [1, 3, 7, 15, 17, 31, 47].into_iter().filter(|&p| p < len) {
                for read_only in [false, true] {
                    let (mapping, mut expected) = GuardedMapping::patterned();
                    if read_only {
                        mapping.make_middle_read_only();
                    }
                    let dest = mapping.page_size - prefix;
                    let src = dest + 1;
                    expected.copy_within(src..src + len, dest);
                    with_disappearing_fault(&mapping, || unsafe {
                        try_copy(mapping.ptr.add(src), mapping.ptr.add(dest), len).unwrap();
                    });
                    assert_eq!(
                        unsafe { std::slice::from_raw_parts(mapping.ptr, expected.len()) },
                        expected
                    );
                }
            }
            let (mapping, mut expected) = GuardedMapping::patterned();
            let src = 2 * mapping.page_size - 2;
            let dest = src + 1;
            expected.copy_within(src..src + len, dest);
            with_disappearing_fault(&mapping, || unsafe {
                try_copy(mapping.ptr.add(src), mapping.ptr.add(dest), len).unwrap();
            });
            assert_eq!(
                unsafe { std::slice::from_raw_parts(mapping.ptr, expected.len()) },
                expected
            );
        }
    }

    #[test]
    fn test_recovery_reports_a_new_fault_not_the_disappearing_one() {
        for (src_prefix, dest_prefix, repair_source) in [(3, 27, true), (40, 3, false)] {
            let (source, _) = GuardedMapping::patterned();
            let (dest, _) = GuardedMapping::patterned();
            let repaired = if repair_source { &source } else { &dest };
            let mut result = Ok(());
            with_disappearing_fault(repaired, || unsafe {
                result = try_copy(
                    source.ptr.add(source.page_size - src_prefix),
                    dest.ptr.add(dest.page_size - dest_prefix),
                    63,
                );
            });
            let error = result.unwrap_err();
            assert_eq!(
                error.offset(),
                if repair_source {
                    dest_prefix
                } else {
                    src_prefix
                }
            );
            assert_eq!(error.is_write, repair_source);
        }
    }

    #[test]
    fn test_disappearing_volatile_accesses_return_values() {
        fn check<T: Copy + FromBytes + IntoBytes + PartialEq + std::fmt::Debug>() {
            let len = size_of::<T>();
            for prefix in [0, 1, len / 2, len - 1].into_iter().filter(|&p| p < len) {
                let (mapping, original) = GuardedMapping::patterned();
                let offset = mapping.page_size - prefix;
                let expected = T::read_from_bytes(&original[offset..offset + len]).unwrap();
                with_disappearing_fault(&mapping, || unsafe {
                    assert_eq!(
                        try_read_volatile::<T>(mapping.ptr.add(offset).cast()).unwrap(),
                        expected
                    );
                });

                let (mapping, mut expected) = GuardedMapping::patterned();
                let offset = mapping.page_size - prefix;
                expected[offset..offset + len].fill(0xa5);
                let value = T::read_from_bytes(&expected[offset..offset + len]).unwrap();
                with_disappearing_fault(&mapping, || unsafe {
                    try_write_volatile(mapping.ptr.add(offset).cast(), &value).unwrap();
                });
                assert_eq!(
                    unsafe { std::slice::from_raw_parts(mapping.ptr, expected.len()) },
                    expected
                );
            }
        }
        check::<u8>();
        check::<u16>();
        check::<u32>();
        check::<u64>();
        check::<[u8; 17]>();
        check::<[u8; 1031]>();
    }

    #[test]
    fn test_disappearing_atomics_retry_original_comparison() {
        fn check<T: Copy + FromBytes + IntoBytes + PartialEq + std::fmt::Debug>() {
            for comparison_matches in [false, true] {
                let (mapping, mut expected) = GuardedMapping::patterned();
                let offset = mapping.page_size;
                let original =
                    T::read_from_bytes(&expected[offset..offset + size_of::<T>()]).unwrap();
                let mismatch = T::read_from_bytes(&vec![0; size_of::<T>()]).unwrap();
                let desired = T::read_from_bytes(&vec![0xa5; size_of::<T>()]).unwrap();
                let current = if comparison_matches {
                    original
                } else {
                    mismatch
                };
                with_disappearing_fault(&mapping, || unsafe {
                    let result =
                        try_compare_exchange(mapping.ptr.add(offset).cast::<T>(), current, desired)
                            .unwrap();
                    assert_eq!(
                        result,
                        if comparison_matches {
                            Ok(desired)
                        } else {
                            Err(original)
                        }
                    );
                });
                if comparison_matches {
                    expected[offset..offset + size_of::<T>()].fill(0xa5);
                }
                assert_eq!(
                    unsafe { std::slice::from_raw_parts(mapping.ptr, expected.len()) },
                    expected
                );
            }
        }
        check::<u8>();
        check::<u16>();
        check::<u32>();
        check::<u64>();
        #[cfg(target_arch = "x86_64")]
        if !std::is_x86_feature_detected!("cmpxchg16b") {
            return;
        }
        check::<u128>();
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn test_disappearing_split_atomic_retries_after_permission_probes() {
        for prefix in 1..8 {
            for comparison_matches in [false, true] {
                let (mapping, mut expected) = GuardedMapping::patterned();
                let offset = mapping.page_size - prefix;
                let original = u64::from_le_bytes(expected[offset..offset + 8].try_into().unwrap());
                let current = if comparison_matches {
                    original
                } else {
                    !original
                };
                let desired = 0xa5a5a5a5a5a5a5a5u64;
                let mut result = None;
                with_disappearing_fault(&mapping, || unsafe {
                    result = Some(try_compare_exchange(
                        mapping.ptr.add(offset).cast(),
                        current,
                        desired,
                    ));
                });
                match result.unwrap() {
                    Ok(actual) => {
                        assert_eq!(
                            actual,
                            if comparison_matches {
                                Ok(desired)
                            } else {
                                Err(original)
                            }
                        );
                        if comparison_matches {
                            expected[offset..offset + 8].copy_from_slice(&desired.to_le_bytes());
                        }
                    }
                    Err(error) => {
                        // Linux may reject a split lock after the page fault
                        // disappears. Propagate that actual #AC, not success.
                        assert!(
                            matches!(
                                error.source,
                                super::AccessError::Os(super::OsAccessError { exception: 17, .. })
                            ),
                            "{error:?}"
                        );
                    }
                }
                assert_eq!(
                    unsafe { std::slice::from_raw_parts(mapping.ptr, expected.len()) },
                    expected
                );
            }
        }
    }

    #[test]
    fn test_volatile_without_fault_address() {
        without_fault_address(|| {
            let mapping = GuardedMapping::new();
            unsafe {
                for prefix in 0..8 {
                    let crossing = mapping.ptr.add(mapping.page_size - prefix);
                    let error = try_read_volatile::<u64>(crossing.cast()).unwrap_err();
                    assert_eq!(error.offset(), prefix);
                    let value = 0x0123456789abcdefu64;
                    let error = try_write_volatile(crossing.cast(), &value).unwrap_err();
                    assert_eq!(error.offset(), prefix);
                    let actual = std::slice::from_raw_parts(crossing, prefix);
                    assert_eq!(actual, &value.to_le_bytes()[..prefix]);
                }
                let crossing = mapping.ptr.add(mapping.page_size - 113);
                let error = try_read_volatile::<[u8; 1031]>(crossing.cast()).unwrap_err();
                assert_eq!(error.offset(), 113);
                let error = try_write_volatile(crossing.cast(), &[0x5fu8; 1031]).unwrap_err();
                assert_eq!(error.offset(), 113);
            }
        });
    }

    #[test]
    fn test_overlapping_store_refinement_preserves_captured_value() {
        without_fault_address(|| {
            let mapping = GuardedMapping::new();
            mapping.make_middle_read_only();
            for prefix in 1..32 {
                unsafe {
                    let dest = mapping.ptr.add(mapping.page_size - prefix);
                    for i in 0..prefix {
                        dest.add(i).write((i + 1) as u8);
                    }
                    let src = dest.add(1);
                    let expected: Vec<u8> = std::slice::from_raw_parts(src, prefix).to_vec();
                    let error = try_copy(src, dest, 32).unwrap_err();
                    assert_eq!(error.offset(), prefix);
                    assert!(error.is_write);
                    assert_eq!(std::slice::from_raw_parts(dest, prefix), expected);
                }
            }
        });
    }

    #[test]
    fn test_backward_copy_without_fault_address() {
        without_fault_address(|| {
            let mapping = GuardedMapping::new();
            for len in [3, 65, 1031] {
                unsafe {
                    // Copy a valid suffix before the source reaches the guard.
                    let src = mapping.ptr.add(2 * mapping.page_size - 2);
                    let error = try_copy(src, src.add(1), len).unwrap_err();
                    assert_eq!(error.offset(), 1);
                }
            }
        });
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_split_atomic_without_fault_address_does_not_write() {
        without_fault_address(|| {
            let mapping = GuardedMapping::new();
            mapping.make_middle_read_only();
            for prefix in 1..8 {
                unsafe {
                    let crossing = mapping.ptr.add(mapping.page_size - prefix);
                    // A failed comparison must still test write permission.
                    std::slice::from_raw_parts_mut(crossing, prefix).fill(0xa5);
                    let before = std::slice::from_raw_parts(crossing, prefix).to_vec();
                    let error =
                        try_compare_exchange(crossing.cast::<u64>(), 0, u64::MAX).unwrap_err();
                    assert_eq!(error.offset(), prefix);
                    assert_eq!(std::slice::from_raw_parts(crossing, prefix), before);
                }
            }
        });
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn test_general_protection_fault_recovers_operand() {
        initialize_try_copy();
        // Noncanonical with either 48- or 57-bit linear addresses. These
        // low-level routines use it only as an assembly memory operand.
        let address = 0x0100_0000_0000_0000usize as *mut u64;
        unsafe {
            for width in [1, 2, 4, 8] {
                match width {
                    1 => try_read8(address.cast()).map(|_| ()),
                    2 => try_read16(address.cast()).map(|_| ()),
                    4 => try_read32(address.cast()).map(|_| ()),
                    8 => try_read64(address).map(|_| ()),
                    _ => unreachable!(),
                }
                .unwrap_err();
                let failure = LAST_ACCESS_FAILURE.get();
                assert_eq!(failure.trapno, 13);
                assert!(failure.address.is_null());
                assert_eq!(failure.access.address, address.cast());
                let error = super::MemoryError::from_last_failure(
                    Some(address.cast()),
                    std::ptr::null_mut(),
                    width,
                );
                assert_eq!(error.offset(), 0);
                assert!(!error.is_write);
            }

            try_write64(address, 0x0123456789abcdef).unwrap_err();
            let failure = LAST_ACCESS_FAILURE.get();
            assert_eq!(failure.trapno, 13);
            assert_eq!(
                failure.access.value[..8],
                0x0123456789abcdefu64.to_le_bytes()
            );
            let error = super::MemoryError::from_last_failure(None, address.cast(), 8);
            assert_eq!(error.offset(), 0);
            assert!(error.is_write);
        }
    }

    #[test]
    fn test_public_volatile_and_atomic_faults() {
        let mapping = GuardedMapping::new();
        // SAFETY: the middle page is reserved and naturally aligned, with no
        // Rust references to its inaccessible bytes.
        unsafe {
            let guard = mapping.ptr.add(mapping.page_size);
            let read = try_read_volatile::<u64>(guard.cast()).unwrap_err();
            assert_eq!(read.offset(), 0);
            assert!(!read.is_write);
            let read = try_read_volatile::<[u8; 17]>(guard.cast()).unwrap_err();
            assert_eq!(read.offset(), 0);
            assert!(!read.is_write);

            let write = try_write_volatile(guard.cast(), &0x1234u64).unwrap_err();
            assert_eq!(write.offset(), 0);
            assert!(write.is_write);
            let write = try_write_volatile(guard.cast(), &[0u8; 17]).unwrap_err();
            assert_eq!(write.offset(), 0);
            assert!(write.is_write);

            let atomic = try_compare_exchange(guard.cast::<u64>(), 0, 1).unwrap_err();
            assert_eq!(atomic.offset(), 0);
            assert!(atomic.is_write);
            let atomic = try_compare_exchange(guard.cast::<u128>(), 0, 1).unwrap_err();
            assert_eq!(atomic.offset(), 0);
            assert!(atomic.is_write);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_backward_copy_fault_restores_direction_flag() {
        let mapping = GuardedMapping::new();
        for (len, offset, is_write) in [(3, 2, false), (2, 1, true)] {
            // SAFETY: the overlapping ranges are reserved. Reading RFLAGS
            // preserves it and leaves the stack unchanged.
            unsafe {
                let src = mapping.ptr.add(mapping.page_size - 2);
                let error = try_copy(src, src.add(1), len).unwrap_err();
                let flags: usize;
                core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags));
                assert_eq!(
                    flags & 0x400,
                    0,
                    "direction flag must be clear after recovery"
                );
                assert_eq!(error.offset(), offset);
                assert_eq!(error.is_write, is_write);
            }
        }
    }

    #[test]
    fn test_public_compare_exchange_sizes() {
        fn check<T: Copy + IntoBytes + FromBytes + PartialEq + std::fmt::Debug>(
            initial: T,
            new: T,
            wrong: T,
        ) {
            let mut values = [initial; 3];
            // SAFETY: the middle element is a valid, naturally aligned destination.
            unsafe {
                let result = try_compare_exchange(&mut values[1], initial, new);
                #[cfg(target_arch = "x86_64")]
                if size_of::<T>() == 16 && !std::is_x86_feature_detected!("cmpxchg16b") {
                    let error = result.unwrap_err();
                    assert_eq!(
                        error.kind(),
                        crate::MemoryErrorKind::UnsupportedAtomicAccess
                    );
                    assert_eq!(error.offset(), 0);
                    assert!(error.is_write);
                    assert_eq!(values, [initial; 3]);
                    return;
                }
                assert_eq!(result.unwrap(), Ok(new));
                assert_eq!(values, [initial, new, initial]);
                assert_eq!(
                    try_compare_exchange(&mut values[1], wrong, initial).unwrap(),
                    Err(new)
                );
                assert_eq!(values, [initial, new, initial]);
            }
        }

        initialize_try_copy();
        check(0x12u8, 0x34, 0x56);
        check(0x1234u16, 0x5678, 0x9abc);
        check(0x12345678u32, 0x9abcdef0, 0x01234567);
        check(0x0123456789abcdefu64, 0xfedcba9876543210, 0);
        check(
            0x0123456789abcdef_fedcba9876543210u128,
            0x1122334455667788_99aabbccddeeff00,
            0x1122334455667788_99aabbccddeeff01,
        );
        check(
            0x0123456789abcdef_fedcba9876543210u128,
            0x1122334455667788_99aabbccddeeff00,
            0x1122334455667789_99aabbccddeeff00,
        );
        check(u128::MAX, 0, 1);
    }

    #[test]
    fn test_public_compare_exchange_unaligned() {
        fn check<T: Copy + IntoBytes + FromBytes + PartialEq + std::fmt::Debug>(
            initial: T,
            new: T,
        ) {
            for offset in 1..size_of::<T>() {
                let mut buffer = [u128::from_ne_bytes([0xa5; 16]); 3];
                let mut expected = buffer;
                // SAFETY: both ranges are within the exclusively owned buffers.
                // The raw pointers may be unaligned, but no unaligned references
                // are created.
                unsafe {
                    let dest = buffer.as_mut_ptr().cast::<u8>().add(offset).cast::<T>();
                    let expected_dest = expected.as_mut_ptr().cast::<u8>().add(offset).cast::<T>();
                    dest.write_unaligned(initial);
                    expected_dest.write_unaligned(initial);

                    let result = try_compare_exchange(dest, initial, new);
                    let supports_unaligned = cfg_select! {
                        target_arch = "x86_64" => size_of::<T>() <= 8,
                        _ => false,
                    };
                    if supports_unaligned {
                        assert_eq!(result.unwrap(), Ok(new));
                        expected_dest.write_unaligned(new);
                        assert_eq!(
                            try_compare_exchange(dest, initial, initial).unwrap(),
                            Err(new)
                        );
                    } else {
                        let error = result.unwrap_err();
                        assert_eq!(error.offset(), 0);
                        assert!(error.is_write);
                        assert!(matches!(
                            error.source,
                            crate::AccessError::UnalignedAtomicAccess { address, len }
                                if address == dest.addr() && len == size_of::<T>()
                        ));
                    }
                    assert_eq!(buffer, expected);
                }
            }
        }

        initialize_try_copy();
        check(0x1234u16, 0x5678);
        check(0x12345678u32, 0x9abcdef0);
        check(0x0123456789abcdefu64, 0xfedcba9876543210);
        check(
            0x0123456789abcdef_fedcba9876543210u128,
            0x1122334455667788_99aabbccddeeff00,
        );
    }

    #[derive(Copy, Clone, Debug)]
    enum Primitive {
        Read,
        Write,
        CompareAndSwap,
    }

    #[repr(u32)]
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    enum Size {
        Bit8 = 8,
        Bit16 = 16,
        Bit32 = 32,
        Bit64 = 64,
    }

    fn test_unsafe_primitive(primitive: Primitive, size: Size) {
        // NOTE: this test provides a very basic validation of
        // the compare-and-swap operation, mostly to check that
        // the failures address in returned correctly. See other tests
        // for more.
        let mut dest = !0u64;
        let dest_addr = std::ptr::from_mut(&mut dest);
        let src = 0x5555_5555_5555_5555u64;
        let src_addr = std::ptr::from_ref(&src).cast::<()>();
        let bad_addr_mut = 0x100 as *mut (); // Within 0..0x1000
        let bad_addr = bad_addr_mut.cast_const();
        let nonsense_addr = !0u64 as *mut ();
        let expected = if size != Size::Bit64 {
            dest.wrapping_shl(size as u32) | src.wrapping_shr(64 - (size as u32))
        } else {
            src
        };
        LAST_ACCESS_FAILURE.set(AccessFailure {
            address: nonsense_addr.cast(),
            is_write: None,
            ..AccessFailure::empty()
        });

        let res = unsafe {
            match size {
                Size::Bit8 => match primitive {
                    Primitive::Read => try_read8(src_addr.cast()).map(|v| {
                        dest_addr.cast::<u8>().write(v);
                        true
                    }),
                    Primitive::Write => try_write8(dest_addr.cast(), src as u8).map(|()| true),
                    Primitive::CompareAndSwap => {
                        try_cmpxchg8(dest_addr.cast(), &mut (dest as u8), src as u8)
                    }
                },
                Size::Bit16 => match primitive {
                    Primitive::Read => try_read16(src_addr.cast()).map(|v| {
                        dest_addr.cast::<u16>().write(v);
                        true
                    }),
                    Primitive::Write => try_write16(dest_addr.cast(), src as u16).map(|()| true),
                    Primitive::CompareAndSwap => {
                        try_cmpxchg16(dest_addr.cast(), &mut (dest as u16), src as u16)
                    }
                },
                Size::Bit32 => match primitive {
                    Primitive::Read => try_read32(src_addr.cast()).map(|v| {
                        dest_addr.cast::<u32>().write(v);
                        true
                    }),
                    Primitive::Write => try_write32(dest_addr.cast(), src as u32).map(|()| true),
                    Primitive::CompareAndSwap => {
                        try_cmpxchg32(dest_addr.cast(), &mut (dest as u32), src as u32)
                    }
                },
                Size::Bit64 => match primitive {
                    Primitive::Read => try_read64(src_addr.cast()).map(|v| {
                        dest_addr.write(v);
                        true
                    }),
                    Primitive::Write => try_write64(dest_addr.cast(), src).map(|()| true),
                    Primitive::CompareAndSwap => {
                        try_cmpxchg64(dest_addr.cast(), &mut { dest }, src)
                    }
                },
            }
        };
        assert!(
            res.unwrap(),
            "Success should be returned for {primitive:?} and {size:?}"
        );
        assert_eq!(
            dest, expected,
            "Expected value must match the result for {primitive:?} and {size:?}"
        );
        assert_eq!(
            LAST_ACCESS_FAILURE.get().address,
            nonsense_addr.cast(),
            "Fault address must not be set for {primitive:?} and {size:?}"
        );

        let res = unsafe {
            match size {
                Size::Bit8 => match primitive {
                    Primitive::Read => try_read8(bad_addr.cast()).map(drop),
                    Primitive::Write => try_write8(bad_addr_mut.cast(), src as u8),
                    Primitive::CompareAndSwap => {
                        try_cmpxchg8(bad_addr_mut.cast(), &mut (dest as u8), src as u8).map(drop)
                    }
                },
                Size::Bit16 => match primitive {
                    Primitive::Read => try_read16(bad_addr.cast()).map(drop),
                    Primitive::Write => try_write16(bad_addr_mut.cast(), src as u16),
                    Primitive::CompareAndSwap => {
                        try_cmpxchg16(bad_addr_mut.cast(), &mut (dest as u16), src as u16).map(drop)
                    }
                },
                Size::Bit32 => match primitive {
                    Primitive::Read => try_read32(bad_addr.cast()).map(drop),
                    Primitive::Write => try_write32(bad_addr_mut.cast(), src as u32),
                    Primitive::CompareAndSwap => {
                        try_cmpxchg32(bad_addr_mut.cast(), &mut (dest as u32), src as u32).map(drop)
                    }
                },
                Size::Bit64 => match primitive {
                    Primitive::Read => try_read64(bad_addr.cast()).map(drop),
                    Primitive::Write => try_write64(bad_addr_mut.cast(), src),
                    Primitive::CompareAndSwap => {
                        try_cmpxchg64(bad_addr_mut.cast(), &mut { dest }, src).map(drop)
                    }
                },
            }
        };
        res.unwrap_err();
        assert_eq!(
            dest, expected,
            "Fault preserved source and destination for {primitive:?} and {size:?}"
        );
        let af = LAST_ACCESS_FAILURE.get();
        assert_eq!(
            af.address,
            bad_addr_mut.cast(),
            "Fault address must be set for {primitive:?} and {size:?}"
        );
    }

    #[test]
    fn test_unsafe_primitives() {
        initialize_try_copy();

        for primitive in [Primitive::Read, Primitive::Write, Primitive::CompareAndSwap] {
            for size in [Size::Bit8, Size::Bit16, Size::Bit32, Size::Bit64] {
                test_unsafe_primitive(primitive, size);
            }
        }
    }

    #[test]
    fn test_try_memmove_nonoverlapping() {
        initialize_try_copy();
        let max = 8000;
        let src = (0..max).map(|x| (x % 256) as u8).collect::<Vec<u8>>();
        let mut dest = vec![0u8; max];
        for i in 0..max {
            let dest = &mut dest[max - i..];
            let src = &src[max - i..];
            dest.fill(0);
            unsafe {
                try_memmove(dest.as_mut_ptr(), src.as_ptr(), i).unwrap();
            };
            assert_eq!(dest, src);
        }
    }

    #[test]
    fn test_try_memmove_overlapping() {
        initialize_try_copy();

        let data = (0..256).map(|i| i as u8).collect::<Vec<_>>();

        // Reverse overlap
        {
            let mut buf = data.clone();
            unsafe { try_memmove(buf.as_mut_ptr(), buf.as_mut_ptr().add(1), 255).unwrap() };
            assert_eq!(&buf[0..255], &data[1..256]);
        }

        // Forward overlap
        {
            let mut buf = data.clone();
            unsafe { try_memmove(buf.as_mut_ptr().add(1), buf.as_mut_ptr(), 255).unwrap() };
            assert_eq!(&buf[1..256], &data[0..255]);
        }
    }

    #[test]
    fn test_try_memset() {
        initialize_try_copy();

        for c in [0, 0x5f] {
            for n in [
                0, 1, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 528, 1942, 4097,
            ] {
                let mut buf = vec![0u8; n];
                unsafe { try_memset(buf.as_mut_ptr(), c, n).unwrap() };
                assert_eq!(buf, vec![c; n]);
            }
        }
    }

    #[test]
    fn test_cmpxchg() {
        initialize_try_copy();

        let mut mapping = vec![0u64; 256];
        let base = mapping.as_mut_ptr().cast::<u8>();
        unsafe {
            assert_eq!(try_compare_exchange(base.add(8), 0, 1).unwrap().unwrap(), 1);
            assert_eq!(
                try_compare_exchange(base.add(8), 0, 2)
                    .unwrap()
                    .unwrap_err(),
                1
            );
            assert_eq!(
                try_compare_exchange(base.cast::<u64>().add(1), 1, 2)
                    .unwrap()
                    .unwrap(),
                2
            );
            try_compare_exchange(0x1000 as *mut u8, 0, 2).unwrap_err();
        }
    }
}

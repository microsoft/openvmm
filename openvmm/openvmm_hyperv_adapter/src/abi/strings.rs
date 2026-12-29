// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Readers for NUL-terminated strings supplied by the host. Each read stops
//! after a fixed limit, so a string with no terminator fails instead of
//! reading through memory without limit.

use crate::trace;
use std::ffi::OsString;
use std::ffi::c_char;
use std::os::windows::ffi::OsStringExt as _;
use std::path::PathBuf;
use thiserror::Error;

/// Maximum length of a caller-supplied UTF-16 string in code units, excluding
/// the NUL terminator. Matches the Windows long-path limit (`UNICODE_STRING`
/// lengths are 16-bit byte counts).
const MAX_WIDE_STRING_UNITS: usize = 32_767;

/// Why a host-supplied string was rejected. Each message completes a sentence
/// that starts with the field name.
#[derive(Debug, Error, Copy, Clone, Eq, PartialEq)]
pub(super) enum StringError {
    #[error("is null or empty")]
    Missing,
    /// `max_len` counts UTF-16 code units for wide strings and bytes for
    /// provider names.
    #[error("is longer than {max_len} code units")]
    TooLong { max_len: usize },
    #[error("is not valid UTF-16")]
    InvalidUtf16,
    #[error("is not valid UTF-8")]
    InvalidUtf8,
}

/// Reads a required NUL-terminated UTF-16 string that must be valid Unicode.
///
/// # Safety
///
/// Same preconditions as [`read_wide_os_string`].
pub(super) unsafe fn read_required_wide_string(ptr: *const u16) -> Result<String, StringError> {
    // SAFETY: Forwarded to `read_wide_os_string` under the same contract.
    let s = unsafe { read_wide_os_string(ptr) }?;
    s.into_string().map_err(|_| StringError::InvalidUtf16)
}

/// Reads a required NUL-terminated UTF-16 path.
///
/// # Safety
///
/// Same preconditions as [`read_wide_os_string`].
pub(super) unsafe fn read_required_wide_path(ptr: *const u16) -> Result<PathBuf, StringError> {
    // SAFETY: Forwarded to `read_wide_os_string` under the same contract.
    let s = unsafe { read_wide_os_string(ptr) }?;
    Ok(PathBuf::from(s))
}

/// Reads a nonempty UTF-8 provider name of at most
/// [`trace::MAX_PROVIDER_NAME_BYTES`] bytes.
///
/// # Safety
///
/// Same preconditions as [`read_bounded`].
pub(super) unsafe fn read_provider_name(ptr: *const c_char) -> Result<String, StringError> {
    // SAFETY: Forwarded to `read_bounded` under the same contract.
    let bytes = unsafe { read_bounded(ptr.cast::<u8>(), trace::MAX_PROVIDER_NAME_BYTES) }?;
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| StringError::InvalidUtf8)
}

/// Reads a nonempty UTF-16 string of at most [`MAX_WIDE_STRING_UNITS`] units
/// into an `OsString`.
///
/// # Safety
///
/// Same preconditions as [`read_bounded`].
unsafe fn read_wide_os_string(ptr: *const u16) -> Result<OsString, StringError> {
    // SAFETY: Forwarded to `read_bounded` under the same contract.
    let units = unsafe { read_bounded(ptr, MAX_WIDE_STRING_UNITS) }?;
    Ok(OsString::from_wide(units))
}

/// Returns the units of the NUL-terminated string at `ptr`, excluding the NUL.
///
/// Fails with [`StringError::Missing`] if `ptr` is null or the string is
/// empty, and with [`StringError::TooLong`] if it is longer than `max_len`
/// units. The scan stops at the first NUL, so it reads nothing past the
/// terminator.
///
/// # Safety
///
/// If non-null, `ptr` must point to a NUL-terminated string that stays
/// readable and unmodified for `'a`.
unsafe fn read_bounded<'a, T: Copy + Default + PartialEq>(
    ptr: *const T,
    max_len: usize,
) -> Result<&'a [T], StringError> {
    if ptr.is_null() {
        return Err(StringError::Missing);
    }
    // SAFETY: Guaranteed by the caller; every unit up to the first NUL is
    // readable.
    let len = (0..=max_len)
        .find(|&i| unsafe { ptr.add(i).read() } == T::default())
        .ok_or(StringError::TooLong { max_len })?;
    if len == 0 {
        return Err(StringError::Missing);
    }
    // SAFETY: `ptr` has `len` readable units before the NUL, which stay
    // unmodified for `'a`.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;
    use test_with_tracing::test;

    fn wide(len: usize, unit: u16) -> Vec<u16> {
        let mut s = vec![unit; len];
        s.push(0);
        s
    }

    fn narrow(len: usize, byte: u8) -> Vec<u8> {
        let mut s = vec![byte; len];
        s.push(0);
        s
    }

    // Test: Wide strings at, past, and around the length limit, plus null,
    // empty, and unpaired-surrogate input.
    // Expected: The longest allowed string is read; anything longer, missing,
    // or (for a `String`) not valid UTF-16 is rejected with its reason.
    #[test]
    fn wide_strings_enforce_presence_length_and_encoding() {
        let max_len = MAX_WIDE_STRING_UNITS;
        let longest = wide(max_len, u16::from(b'a'));
        let too_long = wide(max_len + 1, u16::from(b'a'));
        let surrogate = wide(1, 0xd800);
        // SAFETY: Every pointer is null or a NUL-terminated buffer.
        unsafe {
            assert_eq!(
                read_required_wide_string(longest.as_ptr()).map(|s| s.len()),
                Ok(max_len)
            );
            assert_eq!(
                read_required_wide_string(too_long.as_ptr()),
                Err(StringError::TooLong { max_len })
            );
            assert_eq!(
                read_required_wide_string(ptr::null()),
                Err(StringError::Missing)
            );
            assert_eq!(
                read_required_wide_path(wide(0, 0).as_ptr()),
                Err(StringError::Missing)
            );
            assert_eq!(
                read_required_wide_string(surrogate.as_ptr()),
                Err(StringError::InvalidUtf16)
            );
            // Paths need not be valid Unicode.
            assert!(read_required_wide_path(surrogate.as_ptr()).is_ok());
        }
    }

    // Test: Provider names at and past the length limit, plus null, empty, and
    // invalid UTF-8 input.
    // Expected: Only a nonempty, valid UTF-8 name within the limit is read.
    #[test]
    fn provider_name_enforces_presence_length_and_encoding() {
        let max_len = trace::MAX_PROVIDER_NAME_BYTES;
        let longest = narrow(max_len, b'a');
        let too_long = narrow(max_len + 1, b'a');
        // SAFETY: Every pointer is null or a NUL-terminated buffer.
        unsafe {
            assert_eq!(
                read_provider_name(longest.as_ptr().cast()).map(|s| s.len()),
                Ok(max_len)
            );
            assert_eq!(
                read_provider_name(too_long.as_ptr().cast()),
                Err(StringError::TooLong { max_len })
            );
            assert_eq!(read_provider_name(ptr::null()), Err(StringError::Missing));
            assert_eq!(
                read_provider_name(narrow(0, 0).as_ptr().cast()),
                Err(StringError::Missing)
            );
            assert_eq!(
                read_provider_name(narrow(1, 0xff).as_ptr().cast()),
                Err(StringError::InvalidUtf8)
            );
        }
    }
}

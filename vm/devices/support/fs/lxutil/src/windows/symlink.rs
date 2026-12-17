// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::windows::fs;
use crate::windows::fs::SymlinkReparse;
use crate::windows::path;
use crate::windows::util;
use headervec::HeaderVec;
use pal::windows::UnicodeString;
use std::mem::offset_of;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::OwnedHandle;
use windows::Wdk::Storage::FileSystem;
use windows::Win32::Foundation;
use windows::Win32::System::SystemServices as W32Ss;
use zerocopy::FromBytes;

/// Get the symlink substitute name and flags from the reparse data.
fn get_substitute_name(reparse: &HeaderVec<SymlinkReparse, u8, 1>) -> lx::Result<(&[u16], u32)> {
    // SAFETY: Any field of a `SymlinkReparse` can be read (see its docs).
    let header = unsafe { &reparse.head.header };
    // SAFETY: Every variant of the REPARSE_DATA_BUFFER union is plain integer
    // data, and all of its bytes are initialized (see `SymlinkReparse`), so any
    // of them can be read.
    let (path_buffer, offset, length, flags) = unsafe {
        match header.ReparseTag {
            W32Ss::IO_REPARSE_TAG_SYMLINK => (
                offset_of!(
                    FileSystem::REPARSE_DATA_BUFFER,
                    Anonymous.SymbolicLinkReparseBuffer.PathBuffer
                ),
                header
                    .Anonymous
                    .SymbolicLinkReparseBuffer
                    .SubstituteNameOffset,
                header
                    .Anonymous
                    .SymbolicLinkReparseBuffer
                    .SubstituteNameLength,
                header.Anonymous.SymbolicLinkReparseBuffer.Flags,
            ),
            W32Ss::IO_REPARSE_TAG_MOUNT_POINT => (
                offset_of!(
                    FileSystem::REPARSE_DATA_BUFFER,
                    Anonymous.MountPointReparseBuffer.PathBuffer
                ),
                header
                    .Anonymous
                    .MountPointReparseBuffer
                    .SubstituteNameOffset,
                header
                    .Anonymous
                    .MountPointReparseBuffer
                    .SubstituteNameLength,
                0,
            ),
            _ => return Err(lx::Error::EIO),
        }
    };

    // The offset and length come from the reparse data, so check them against the buffer.
    let start = path_buffer + offset as usize;
    let name = fs::reparse_bytes(reparse)
        .get(start..start + (length as usize & !1))
        .ok_or(lx::Error::EIO)?;
    let substitute_name = <[u16]>::ref_from_bytes(name).map_err(|_| lx::Error::EIO)?;

    Ok((substitute_name, flags))
}

/// Translates an absolute NT symlink target to an LX path.
fn translate_absolute_target(
    substitute_name: &[u16],
    state: &super::VolumeState,
) -> lx::Result<lx::LxString> {
    if state.options.sandbox || state.options.symlink_root.is_empty() {
        // EPERM is the default return value if no callback is provided
        return Err(lx::Error::EPERM);
    }

    // Convert from UTF-16 slice to String
    if substitute_name.len() < 6 {
        return Err(lx::Error::EIO);
    }
    let name = substitute_name
        .strip_suffix(&[0])
        .unwrap_or(substitute_name);
    let name = match String::from_utf16(name) {
        Ok(name) => name,
        Err(_) => return Err(lx::Error::EIO),
    };

    // If the symlink does not start with \??\, it is malformed.
    if !name.starts_with("\\??\\") {
        return Err(lx::Error::EIO);
    }

    // Next must be a drive letter, a colon, and another separator.
    // N.B. Mount-point junctions, which use a volume GUID style path, are not supported.
    let (_, name) = name.split_at(4);
    let mut name_as_chars = name.chars();
    let drive_letter = match name_as_chars.next() {
        Some(val) => val,
        None => return Err(lx::Error::EIO),
    };
    if name_as_chars.next() != Some(':') || name_as_chars.next() != Some('\\') {
        return Err(lx::Error::EIO);
    };
    let drive_letter = match drive_letter {
        'a'..='z' => drive_letter,
        'A'..='Z' => ((drive_letter as u8) - b'A' + b'a') as char,
        _ => return Err(lx::Error::EIO),
    };

    let (_, name) = name.split_at(2);
    let name = name.replace('\\', "/");
    let target = format!("{}{}{}", state.options.symlink_root, drive_letter, name);

    Ok(target.into())
}

/// Determine the target of an NT symlink. Only relative links are supported.
pub fn read_nt_symlink(
    reparse: &HeaderVec<SymlinkReparse, u8, 1>,
    state: &super::VolumeState,
) -> lx::Result<lx::LxString> {
    let (substitute_name, flags) = get_substitute_name(reparse)?;

    if flags & FileSystem::SYMLINK_FLAG_RELATIVE == 0 {
        translate_absolute_target(substitute_name, state)
    } else {
        let mut name = UnicodeString::new(substitute_name).map_err(|_| lx::Error::EIO)?;

        path::unescape_path(name.as_mut_slice())
    }
}

/// Determine the length of an NT symlink.
pub fn read_nt_symlink_length(
    reparse: &HeaderVec<SymlinkReparse, u8, 1>,
    state: &super::VolumeState,
) -> lx::Result<u32> {
    // The length is just the target's UTF-8 length.
    Ok(read_nt_symlink(reparse, state)?.len() as _)
}

pub fn read(link_file: &OwnedHandle) -> lx::Result<lx::LxString> {
    let standard_info: FileSystem::FILE_STANDARD_INFORMATION =
        util::query_information_file(link_file)?;

    if standard_info.EndOfFile > i16::MAX as i64 || standard_info.EndOfFile == 0 {
        return Err(lx::Error::EIO);
    }

    let mut lx_target = vec![0u8; standard_info.EndOfFile as usize];

    let mut iosb = Default::default();
    let byte_offset = 0;

    // SAFETY: The handle is owned by `link_file` (and opened synchronously),
    // `iosb` and `byte_offset` are valid, and `lx_target` is writable for its
    // length, which fits in u32 (checked above).
    let status = unsafe {
        FileSystem::NtReadFile(
            Foundation::HANDLE(link_file.as_raw_handle()),
            None,
            None,
            None,
            &mut iosb,
            lx_target.as_mut_ptr().cast(),
            lx_target.len() as u32,
            Some(&byte_offset),
            None,
        )
    };

    if status == Foundation::STATUS_INSUFFICIENT_RESOURCES {
        return Err(lx::Error::ENOMEM);
    } else if status != Foundation::STATUS_SUCCESS {
        return Err(lx::Error::EIO);
    }

    Ok(lx::LxString::from_vec(lx_target))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a reparse buffer holding `bytes`, as returned by the file system.
    fn reparse_buffer_from_bytes(bytes: &[u8]) -> HeaderVec<SymlinkReparse, u8, 1> {
        let head_len = bytes.len().min(size_of::<SymlinkReparse>());
        let mut reparse = HeaderVec::new(SymlinkReparse::zeroed());
        // SAFETY: The head is a `SymlinkReparse`, which is plain integer data
        // valid for any initialized bytes, and at most its size is written.
        unsafe {
            reparse
                .as_mut_ptr()
                .cast::<u8>()
                .copy_from_nonoverlapping(bytes.as_ptr(), head_len);
        }
        reparse.extend_tail_from_slice(&bytes[head_len..]);
        reparse
    }

    #[test]
    fn substitute_name_round_trip() {
        // Short targets produce reparse buffers smaller than REPARSE_DATA_BUFFER.
        for target in ["", "a", "dir\\file"] {
            let reparse = util::create_nt_link_reparse_buffer(target.as_ref(), 0).unwrap();
            let reparse = reparse_buffer_from_bytes(&reparse);
            let (name, flags) = get_substitute_name(&reparse).unwrap();
            assert_eq!(name, target.encode_utf16().collect::<Vec<_>>());
            assert_eq!(flags, FileSystem::SYMLINK_FLAG_RELATIVE);
        }
    }

    #[test]
    fn substitute_name_must_be_in_bounds() {
        type ReparseData = FileSystem::REPARSE_DATA_BUFFER;
        let mut reparse = util::create_nt_link_reparse_buffer("target".as_ref(), 0).unwrap();
        let length = offset_of!(
            ReparseData,
            Anonymous.SymbolicLinkReparseBuffer.SubstituteNameLength
        );
        let substitute_name = |reparse: &[u8]| {
            get_substitute_name(&reparse_buffer_from_bytes(reparse))
                .map(|(name, flags)| (name.to_vec(), flags))
        };
        reparse[length..length + 2].copy_from_slice(&u16::MAX.to_ne_bytes());
        assert_eq!(substitute_name(&reparse).err(), Some(lx::Error::EIO));

        // Truncated data and unknown tags are also rejected.
        assert_eq!(substitute_name(&reparse[..12]).err(), Some(lx::Error::EIO));
        reparse[..4].copy_from_slice(&0u32.to_ne_bytes());
        assert_eq!(substitute_name(&reparse).err(), Some(lx::Error::EIO));
    }
}

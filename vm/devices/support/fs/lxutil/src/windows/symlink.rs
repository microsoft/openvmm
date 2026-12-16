// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::LxVolumeOptions;
use crate::windows::path;
use crate::windows::util;
use pal::windows::UnicodeString;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::OwnedHandle;
use widestring::U16CString;
use windows::Wdk::Storage::FileSystem;
use windows::Win32::Foundation;
use windows::Win32::Storage::FileSystem as W32Fs;
use windows::Win32::System::SystemServices as W32Ss;
use windows::core::GUID;
use windows::core::PCWSTR;

// TODO: Remove the need for `unsafe` by enlightening this function of the full
// size of the reparse buffer
/// Get the symlink substitute name and flags from the reparse data.
/// # Safety
/// The caller must guarantee that the reparse data buffer is well-formed,
/// with contains a valid wstring of length `length` at the end of the buffer.
unsafe fn get_substitute_name(
    reparse: &FileSystem::REPARSE_DATA_BUFFER,
) -> lx::Result<(&[u16], u32)> {
    // SAFETY: Caller must guarantee that the reparse data buffer is well-formed.
    let (buffer, offset, length, flags) = unsafe {
        match reparse.ReparseTag {
            W32Ss::IO_REPARSE_TAG_SYMLINK => (
                &reparse.Anonymous.SymbolicLinkReparseBuffer.PathBuffer,
                reparse
                    .Anonymous
                    .SymbolicLinkReparseBuffer
                    .SubstituteNameOffset,
                reparse
                    .Anonymous
                    .SymbolicLinkReparseBuffer
                    .SubstituteNameLength,
                reparse.Anonymous.SymbolicLinkReparseBuffer.Flags,
            ),
            W32Ss::IO_REPARSE_TAG_MOUNT_POINT => (
                &reparse.Anonymous.MountPointReparseBuffer.PathBuffer,
                reparse
                    .Anonymous
                    .MountPointReparseBuffer
                    .SubstituteNameOffset,
                reparse
                    .Anonymous
                    .MountPointReparseBuffer
                    .SubstituteNameLength,
                0,
            ),
            _ => return Err(lx::Error::EIO),
        }
    };

    // SAFETY: The validity of the reparse buffer is provided by the caller. If the buffer is valid,
    // the area pointed to by `buffer + offset` is a valid wstring of length `length`, and this operation is safe.
    let substitute_name = unsafe {
        std::slice::from_raw_parts(
            buffer.as_ptr().byte_offset(offset as _),
            (length as usize) / size_of::<u16>(),
        )
    };

    Ok((substitute_name, flags))
}

fn drive_letter_from_paths(paths: &[u16]) -> lx::Result<u8> {
    paths
        .split(|&unit| unit == 0)
        .take_while(|path| !path.is_empty())
        .filter(|path| path.len() == 3 && path[1..] == [u16::from(b':'), u16::from(b'\\')])
        .filter_map(|path| u8::try_from(path[0]).ok())
        .find(u8::is_ascii_alphabetic)
        .ok_or(lx::Error::EIO)
}

fn volume_drive_letter(name: &str) -> lx::Result<u8> {
    let name = name.strip_prefix(r"\\?\").unwrap_or(name);
    let guid = name
        .strip_prefix("Volume{")
        .and_then(|name| name.strip_suffix(r"}\"))
        .ok_or(lx::Error::EIO)?;
    GUID::try_from(guid).map_err(|_| lx::Error::EIO)?;

    let volume = U16CString::from_str(format!(r"\\?\{name}")).map_err(|_| lx::Error::EIO)?;
    let query_paths = |paths: &mut [u16], length: &mut u32| unsafe {
        W32Fs::GetVolumePathNamesForVolumeNameW(PCWSTR(volume.as_ptr()), Some(paths), length)
    };
    let mut paths = [0; Foundation::MAX_PATH as usize];
    let mut length = 0;
    match query_paths(&mut paths, &mut length) {
        Ok(()) => drive_letter_from_paths(&paths),
        Err(err) if err.code() == Foundation::ERROR_MORE_DATA.to_hresult() => {
            let mut paths = vec![0; length as usize];
            query_paths(&mut paths, &mut length).map_err(|_| lx::Error::EIO)?;
            drive_letter_from_paths(&paths)
        }
        Err(_) => Err(lx::Error::EIO),
    }
}

/// Translates an absolute NT symlink target to an LX path.
fn translate_absolute_target(
    substitute_name: &[u16],
    options: &LxVolumeOptions,
) -> lx::Result<lx::LxString> {
    if options.sandbox || options.symlink_root.is_empty() {
        // EPERM is the default return value if no callback is provided
        return Err(lx::Error::EPERM);
    }

    let name = substitute_name
        .strip_suffix(&[0])
        .unwrap_or(substitute_name);
    let name = String::from_utf16(name).map_err(|_| lx::Error::EIO)?;
    let name = name.strip_prefix(r"\??\").ok_or(lx::Error::EIO)?;
    let (letter, path) = match name.as_bytes() {
        [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic() => (*letter, &name[2..]),
        _ => (volume_drive_letter(name)?, r"\"),
    };

    let drive_letter = char::from(letter.to_ascii_lowercase());
    let path = path.replace('\\', "/");
    let target = format!("{}{}{}", options.symlink_root, drive_letter, path);

    Ok(target.into())
}

/// Determine the target of an NT symlink.
/// The caller must guarantee that the reparse buffer is well-formed.
pub unsafe fn read_nt_symlink(
    reparse: &FileSystem::REPARSE_DATA_BUFFER,
    state: &super::VolumeState,
) -> lx::Result<lx::LxString> {
    let (substitute_name, flags) = unsafe { get_substitute_name(reparse)? };

    if flags & FileSystem::SYMLINK_FLAG_RELATIVE == 0 {
        translate_absolute_target(substitute_name, &state.options)
    } else {
        let mut name = UnicodeString::new(substitute_name).map_err(|_| lx::Error::EIO)?;

        path::unescape_path(name.as_mut_slice())
    }
}

/// Determine the length of an NT symlink.
/// The caller must guarantee that the reparse buffer is well-formed.
pub unsafe fn read_nt_symlink_length(
    reparse: &FileSystem::REPARSE_DATA_BUFFER,
    state: &super::VolumeState,
) -> lx::Result<u32> {
    // The length is just the target's UTF-8 length.
    // SAFETY: The validity of the reparse buffer is guaranteed by the caller.
    Ok(unsafe { read_nt_symlink(reparse, state) }?.len() as _)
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

    // SAFETY: Calling Win32 API with valid parameters.
    let status = unsafe {
        FileSystem::NtReadFile(
            Foundation::HANDLE(link_file.as_raw_handle()),
            None,
            None,
            None,
            &mut iosb,
            lx_target.as_mut_ptr().cast(),
            lx_target.capacity() as u32,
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
    use test_with_tracing::test;
    use widestring::U16CStr;
    use widestring::u16str;

    #[test]
    fn translate_volume_guid_junction() {
        let drive = std::env::var("SystemDrive").unwrap();
        let drive_root = U16CString::from_str(format!(r"{drive}\")).unwrap();
        let mut volume_name = [0; Foundation::MAX_PATH as usize];
        unsafe {
            W32Fs::GetVolumeNameForVolumeMountPointW(PCWSTR(drive_root.as_ptr()), &mut volume_name)
        }
        .unwrap();
        let volume_name = U16CStr::from_slice_truncate(&volume_name)
            .unwrap()
            .to_string()
            .unwrap();
        let volume = volume_name.strip_prefix(r"\\?\").unwrap();

        let mut options = LxVolumeOptions::new();
        options.symlink_root("/drives/");
        let letter = drive.strip_suffix(':').unwrap().to_ascii_lowercase();
        let expected = format!("/drives/{letter}/");
        for name in [volume, volume_name.as_str()] {
            let target = U16CString::from_str(format!(r"\??\{name}")).unwrap();
            let result = translate_absolute_target(target.as_slice_with_nul(), &options).unwrap();
            assert_eq!(result, expected.as_str());
        }
    }

    #[test]
    fn volume_paths_require_a_drive_root() {
        let folders = u16str!("C:\\Working\\\0C:\\Data\\\0\0");
        assert_eq!(
            drive_letter_from_paths(folders.as_slice()),
            Err(lx::Error::EIO)
        );
        let paths = u16str!("C:\\Working\\\0D:\\\0E:\\\0\0");
        assert_eq!(drive_letter_from_paths(paths.as_slice()), Ok(b'D'));
    }

    #[test]
    fn translate_absolute_drive_target() {
        let name = u16str!(r"\??\D:\Projects\src").as_slice();
        let mut options = LxVolumeOptions::new();
        assert_eq!(
            translate_absolute_target(name, &options).unwrap_err(),
            lx::Error::EPERM
        );
        options.symlink_root("/mnt/");
        assert_eq!(
            translate_absolute_target(name, &options).unwrap(),
            "/mnt/d/Projects/src"
        );
        options.sandbox(true);
        assert_eq!(
            translate_absolute_target(name, &options).unwrap_err(),
            lx::Error::EPERM
        );
    }
}

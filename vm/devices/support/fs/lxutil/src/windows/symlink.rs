// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::LxVolumeOptions;
use crate::windows::fs::MountPointReparseHeader;
use crate::windows::fs::ReparseData;
use crate::windows::fs::ReparseDataHeader;
use crate::windows::fs::SymbolicLinkReparseHeader;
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
use zerocopy::FromBytes;

/// Get the symlink substitute name and flags from NT symlink or mount point
/// reparse data.
fn get_substitute_name(reparse: &ReparseData) -> lx::Result<(&[u16], u32)> {
    let bytes = reparse.bytes();
    let (header, _) = ReparseDataHeader::read_from_prefix(bytes).map_err(|_| lx::Error::EIO)?;
    // The fixed fields must have been returned by the file system.
    let (path_buffer, offset, length, flags) = match header.reparse_tag {
        W32Ss::IO_REPARSE_TAG_SYMLINK => {
            let (header, _) =
                SymbolicLinkReparseHeader::read_from_prefix(bytes).map_err(|_| lx::Error::EIO)?;
            (
                size_of::<SymbolicLinkReparseHeader>(),
                header.substitute_name_offset,
                header.substitute_name_length,
                header.flags,
            )
        }
        W32Ss::IO_REPARSE_TAG_MOUNT_POINT => {
            let (header, _) =
                MountPointReparseHeader::read_from_prefix(bytes).map_err(|_| lx::Error::EIO)?;
            (
                size_of::<MountPointReparseHeader>(),
                header.substitute_name_offset,
                header.substitute_name_length,
                0,
            )
        }
        _ => return Err(lx::Error::EIO),
    };

    // The offset and length come from the reparse data, so check them against
    // the returned bytes.
    let start = path_buffer + offset as usize;
    let count = length as usize / size_of::<u16>();
    let name_bytes = bytes.get(start..).ok_or(lx::Error::EIO)?;
    let (substitute_name, _) =
        <[u16]>::ref_from_prefix_with_elems(name_bytes, count).map_err(|_| lx::Error::EIO)?;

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

/// Determine the target of an NT symlink or junction from reparse data.
pub fn read_nt_symlink(
    reparse: &ReparseData,
    state: &super::VolumeState,
) -> lx::Result<lx::LxString> {
    let (substitute_name, flags) = get_substitute_name(reparse)?;

    if flags & FileSystem::SYMLINK_FLAG_RELATIVE == 0 {
        translate_absolute_target(substitute_name, &state.options)
    } else {
        let mut name = UnicodeString::new(substitute_name).map_err(|_| lx::Error::EIO)?;

        path::unescape_path(name.as_mut_slice())
    }
}

/// Determine the length of an NT symlink from reparse data.
pub fn read_nt_symlink_length(
    reparse: &ReparseData,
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
    use std::mem::offset_of;
    use test_with_tracing::test;
    use widestring::U16CStr;
    use widestring::u16str;
    use zerocopy::IntoBytes;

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

    /// Returns the substitute name of an NT link reparse buffer for `target`,
    /// after applying `modify` to it, as if the file system returned only its
    /// first `len` bytes.
    fn substitute_name(
        target: &str,
        len: Option<usize>,
        modify: impl FnOnce(&mut SymbolicLinkReparseHeader),
    ) -> lx::Result<(Vec<u16>, u32)> {
        let mut bytes = util::create_nt_link_reparse_buffer(target.as_ref(), 0).unwrap();
        let (mut header, _) = SymbolicLinkReparseHeader::read_from_prefix(&bytes).unwrap();
        modify(&mut header);
        header.write_to_prefix(&mut bytes).unwrap();
        let len = len.unwrap_or(bytes.len());
        let reparse = ReparseData::from_bytes(&bytes[..len]);
        get_substitute_name(&reparse).map(|(name, flags)| (name.to_vec(), flags))
    }

    #[test]
    fn substitute_name_round_trip() {
        // Short targets produce reparse buffers smaller than REPARSE_DATA_BUFFER.
        for target in ["", "a", "dir\\file"] {
            let (name, flags) = substitute_name(target, None, |_| {}).unwrap();
            assert_eq!(name, target.encode_utf16().collect::<Vec<_>>());
            assert_eq!(flags, FileSystem::SYMLINK_FLAG_RELATIVE);
        }
    }

    #[test]
    fn substitute_name_must_be_in_bounds() {
        let result = substitute_name("target", None, |header| {
            header.substitute_name_length = u16::MAX;
        });
        assert_eq!(result.err(), Some(lx::Error::EIO));

        // Truncated data and unknown tags are also rejected.
        assert_eq!(
            substitute_name("target", Some(12), |_| {}).err(),
            Some(lx::Error::EIO)
        );
        let result = substitute_name("target", None, |header| header.header.reparse_tag = 0);
        assert_eq!(result.err(), Some(lx::Error::EIO));
    }

    #[test]
    fn substitute_name_must_be_in_returned_bytes() {
        // A response that ends right after the fixed fields, while still
        // declaring a short target, must not use the zero fill after it.
        let path_buffer = offset_of!(
            FileSystem::REPARSE_DATA_BUFFER,
            Anonymous.SymbolicLinkReparseBuffer.PathBuffer
        );
        assert_eq!(
            substitute_name("a", Some(path_buffer), |_| {}).err(),
            Some(lx::Error::EIO)
        );
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::VolumeState;
use super::symlink;
use super::util;
use ::windows::Wdk::Storage::FileSystem;
use ::windows::Wdk::System::SystemServices;
use ::windows::Win32::Foundation;
use ::windows::Win32::Storage::FileSystem as W32Fs;
use ::windows::Win32::System::Ioctl;
use ::windows::Win32::System::SystemServices as W32Ss;
use bitfield_struct::bitfield;
use headervec::HeaderVec;
use pal::windows::UnicodeString;
use std::cmp::min;
use std::marker::PhantomData;
use std::mem::offset_of;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use windows::Win32::System;
use zerocopy::FromZeros;

const LX_UTIL_DEFAULT_PERMISSIONS: u32 = 0o777;

const LX_UTIL_FS_DIR_WRITE_ACCESS: u32 =
    W32Fs::FILE_ADD_FILE.0 | W32Fs::FILE_ADD_SUBDIRECTORY.0 | W32Fs::FILE_DELETE_CHILD.0;

pub(crate) const LX_UTIL_FS_CALLER_HAS_TRAVERSE_PRIVILEGE: u32 = 0x1;

const LX_UTIL_FS_ALLOCATION_BLOCK_SIZE: u64 = 512;

const LX_UTIL_FS_NAME_LENGTH: usize = 16;

const LX_FILE_METADATA_UID_EA_NAME: &str = "$LXUID";
const LX_FILE_METADATA_GID_EA_NAME: &str = "$LXGID";
const LX_FILE_METADATA_MODE_EA_NAME: &str = "$LXMOD";
const LX_FILE_METADATA_DEVICE_ID_EA_NAME: &str = "$LXDEV";

const LX_UTIL_FILE_METADATA_EA_NAME_LENGTH: usize = LX_FILE_METADATA_UID_EA_NAME.len();

const LX_UTIL_FS_METADATA_EA_BUFFER_BASE_SIZE: usize = {
    let base_size = offset_of!(FileSystem::FILE_FULL_EA_INFORMATION, EaName)
        + LX_UTIL_FILE_METADATA_EA_NAME_LENGTH
        + 1;
    ((base_size + size_of::<u32>() - 1) & !(size_of::<u32>() - 1)) + size_of::<u32>()
};

const LX_UTIL_FS_METADATA_EA_BUFFER_DEVICE_ID_SIZE: usize =
    LX_UTIL_FS_METADATA_EA_BUFFER_BASE_SIZE + size_of::<u32>();

// Maximum size needed for an EA buffer containing all metadata fields.
pub const LX_UTIL_FS_METADATA_EA_BUFFER_SIZE: usize =
    LX_UTIL_FS_METADATA_EA_BUFFER_BASE_SIZE * 3 + LX_UTIL_FS_METADATA_EA_BUFFER_DEVICE_ID_SIZE;

// Each EA has room for a full FILE_FULL_EA_INFORMATION header.
static_assertions::const_assert!(
    LX_UTIL_FS_METADATA_EA_BUFFER_BASE_SIZE >= size_of::<FileSystem::FILE_FULL_EA_INFORMATION>()
);

pub const LX_DRVFS_DISABLE_NONE: u32 = 0;
pub const LX_DRVFS_DISABLE_QUERY_BY_NAME_AND_STAT_INFO: u32 = 2;

const REPARSE_DATA_BUFFER_HEADER_SIZE: usize = 8;

const LX_PATH_MAX: u16 = 4096;

const LX_UTIL_SYMLINK_DATA_VERSION_1: u32 = 1;
const LX_UTIL_SYMLINK_DATA_VERSION_2: u32 = 2;

const LX_UTIL_SYMLINK_TARGET_OFFSET: u32 = offset_of!(SymlinkData, target) as u32;
const LX_UTIL_SYMLINK_REPARSE_BASE_SIZE: u32 =
    REPARSE_DATA_BUFFER_HEADER_SIZE as u32 + LX_UTIL_SYMLINK_TARGET_OFFSET;

pub(crate) const LX_UTIL_PE_HEADER_SIZE: usize = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct SymlinkData {
    version: u32,
    // 12 bytes to make this struct the same size as REPARSE_DATA_BUFFER
    target: [u8; 12],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SymlinkReparseData {
    buffer: [u8; REPARSE_DATA_BUFFER_HEADER_SIZE],
    symlink: SymlinkData,
}

/// A reparse buffer header, viewed either as a REPARSE_DATA_BUFFER or as LX
/// symlink data.
///
/// Every field is plain integer data, and `data` has no padding and covers the
/// whole union, so a value whose bytes are all initialized (see
/// [`SymlinkReparse::default`]) can be read through any field.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) union SymlinkReparse {
    pub header: FileSystem::REPARSE_DATA_BUFFER,
    data: SymlinkReparseData,
}

static_assertions::const_assert_eq!(
    size_of::<SymlinkReparseData>(),
    REPARSE_DATA_BUFFER_HEADER_SIZE + size_of::<u32>() + 12
);
static_assertions::const_assert_eq!(size_of::<SymlinkReparse>(), size_of::<SymlinkReparseData>());

impl SymlinkReparse {
    /// Returns a zeroed value. It is initialized through `data`, which has no
    /// padding, so that every byte is initialized.
    pub(crate) fn zeroed() -> SymlinkReparse {
        SymlinkReparse {
            data: SymlinkReparseData {
                buffer: [0; REPARSE_DATA_BUFFER_HEADER_SIZE],
                symlink: SymlinkData {
                    version: 0,
                    target: [0; 12],
                },
            },
        }
    }
}

/// Returns the bytes of a reparse buffer: its head followed by its tail.
pub(crate) fn reparse_bytes(reparse_buffer: &HeaderVec<SymlinkReparse, u8, 1>) -> &[u8] {
    // SAFETY: `as_ptr` points to the head, which `HeaderSlice`'s `repr(C)`
    // layout immediately follows with the tail (`u8` needs no padding), so the
    // range covers exactly the head and the initialized tail elements of one
    // allocation. Every byte of the head is initialized (see `SymlinkReparse`),
    // and `u8` has no validity requirements. The slice borrows
    // `reparse_buffer`, so it cannot be mutated meanwhile.
    unsafe {
        std::slice::from_raw_parts(
            reparse_buffer.as_ptr().cast::<u8>(),
            size_of::<SymlinkReparse>() + reparse_buffer.tail.len(),
        )
    }
}

/// Builds a reparse buffer holding `bytes`, as returned by the file system.
#[cfg(test)]
pub(crate) fn reparse_buffer_from_bytes(bytes: &[u8]) -> HeaderVec<SymlinkReparse, u8, 1> {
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

#[bitfield(u32)]
pub struct FsCompatibilityFlags {
    pub supports_query_by_name: bool,
    pub supports_stat_info: bool,
    pub supports_stable_file_id: bool,
    pub supports_case_sensitive_search: bool,
    pub supports_reparse_points: bool,
    pub supports_hard_links: bool,
    pub supports_permission_mapping: bool,
    pub supports_posix_unlink_rename: bool,
    pub custom_fallback_mode: bool,
    pub server_reparse_points: bool,
    pub asynchronous_mode: bool,
    pub supports_stat_lx_info: bool,
    pub supports_metadata: bool,
    pub supports_case_sensitive_dir: bool,
    pub supports_xattr: bool,
    pub supports_ignore_read_only_disposition: bool,
    #[bits(16)]
    _reserved: u16,
}

pub struct FsContext {
    pub compatibility_flags: FsCompatibilityFlags,
    _phantom: PhantomData<()>, // Prevent manual construction
}

impl FsContext {
    /// Initialize an FsContext. The compatibility flags will be set based on the
    /// capabilities of the filesystem.
    pub fn new(
        file_handle: &OwnedHandle,
        fallback_mode: u32,
        async_mode: bool,
    ) -> lx::Result<Self> {
        // Get the filesystem attributes
        let mut iosb = Default::default();
        let mut fs_attributes: HeaderVec<FileSystem::FILE_FS_ATTRIBUTE_INFORMATION, u16, 1> =
            HeaderVec::with_capacity(Default::default(), LX_UTIL_FS_NAME_LENGTH);
        let mut device_info = SystemServices::FILE_FS_DEVICE_INFORMATION::default();

        // SAFETY: The handle is owned by `file_handle`, and `iosb` is a valid
        // out pointer. The first output buffer is the start of
        // `fs_attributes`' allocation, writable for its total capacity, and
        // only its (integer) header fields are read afterward. The second is a
        // writable FILE_FS_DEVICE_INFORMATION (integers only) whose size is
        // passed.
        unsafe {
            let _ = util::check_status(FileSystem::NtQueryVolumeInformationFile(
                Foundation::HANDLE(file_handle.as_raw_handle()),
                &mut iosb,
                fs_attributes.as_mut_ptr().cast(),
                fs_attributes.total_byte_capacity() as _,
                FileSystem::FileFsAttributeInformation,
            ))?;
            let _ = util::check_status(FileSystem::NtQueryVolumeInformationFile(
                Foundation::HANDLE(file_handle.as_raw_handle()),
                &mut iosb,
                (std::ptr::from_mut::<SystemServices::FILE_FS_DEVICE_INFORMATION>(
                    &mut device_info,
                ))
                .cast(),
                size_of::<SystemServices::FILE_FS_DEVICE_INFORMATION>() as _,
                FileSystem::FileFsDeviceInformation,
            ))?;
        };

        let is_remote = device_info.Characteristics & SystemServices::FILE_REMOTE_DEVICE != 0;
        let attr = fs_attributes.head.FileSystemAttributes;

        // SMB does not properly support POSIX unlink/rename.
        let supports_posix_rename =
            attr & W32Ss::FILE_SUPPORTS_POSIX_UNLINK_RENAME != 0 && !is_remote;

        let mut flags = FsCompatibilityFlags::new()
            .with_supports_stable_file_id(attr & W32Ss::FILE_SUPPORTS_OPEN_BY_FILE_ID != 0)
            .with_supports_posix_unlink_rename(supports_posix_rename)
            .with_supports_ignore_read_only_disposition(supports_posix_rename)
            // SMB does not properly support case sensitivity.
            .with_supports_case_sensitive_search(
                attr & W32Ss::FILE_CASE_SENSITIVE_SEARCH != 0 && !is_remote,
            )
            // SMB claims it supports reparse points, but it's only partial support.
            // It appears it only allows NT symlinks to be created (which can then not
            // be followed due to security restrictions); arbitrary reparse points
            // do not work. Therefore, treat SMB as if it doesn't support reparse
            // points.
            .with_supports_reparse_points(
                attr & W32Ss::FILE_SUPPORTS_REPARSE_POINTS != 0 && !is_remote,
            )
            .with_supports_hard_links(attr & W32Ss::FILE_SUPPORTS_HARD_LINKS != 0)
            // On network file systems, permission mapping may not work correctly. If
            // the share is being accessed with different credentials than the logged
            // on user, this would still use the logged on credentials to determine
            // effective access. This leads to incorrect permission bits, which can
            // cause the VFS permission checks to deny access incorrectly. Samba on
            // Linux also returns fake ACLs which break permission mapping.
            .with_supports_permission_mapping(!is_remote)
            .with_server_reparse_points(is_remote)
            .with_asynchronous_mode(async_mode)
            .with_supports_xattr(attr & W32Ss::FILE_SUPPORTS_EXTENDED_ATTRIBUTES != 0);

        // Determine whether query information by name, FILE_STAT_INFORMATION and
        // FILE_STAT_LX_INFORMATION are supported.
        determine_fallback_mode(file_handle, &mut flags, fallback_mode);

        // Determine if per-directory case-sensitivity is supported.
        if util::query_information_file::<FileSystem::FILE_CASE_SENSITIVE_INFORMATION>(file_handle)
            .is_ok()
        {
            flags.set_supports_case_sensitive_dir(true);
        };

        // Metadata support requires EAs and FILE_STAT_LX_INFORMATION.
        if flags.supports_xattr() && flags.supports_stat_lx_info() {
            flags.set_supports_metadata(true);
        }

        Ok(FsContext {
            compatibility_flags: flags,
            _phantom: PhantomData,
        })
    }
}

#[bitfield(u8)]
pub struct RenameFlags {
    pub escape_name: bool,
    pub posix_semantics: bool,
    #[bits(6)]
    _reserved: u8,
}

#[derive(Default)]
pub struct InodeAttributes {
    pub uid: Option<lx::uid_t>,
    pub gid: Option<lx::gid_t>,
    pub mode: Option<lx::mode_t>,
    pub device_id: Option<lx::dev_t>,
}

pub fn rename(
    file_handle: &OwnedHandle,
    target_parent: &OwnedHandle,
    target_path: &Path,
    fs_context: &FsContext,
    flags: RenameFlags,
) -> lx::Result<()> {
    // Set the POSIX semantics flag if the FS supports POSIX unlink rename
    let new_flags = flags.with_posix_semantics(
        fs_context
            .compatibility_flags
            .supports_posix_unlink_rename(),
    );

    util::rename(file_handle, target_parent, target_path, new_flags)
}

/// Implements the chmod operation.
///
/// N.B. Linux permission bits are not fully supported. Only the read-only
/// attribute can be modified by altering the write bits of the file.
///
/// N.B. For unsupported changes this function returns success even though it
/// did nothing.
pub fn chmod(file_handle: &OwnedHandle, mode: lx::mode_t) -> lx::Result<()> {
    let info: FileSystem::FILE_BASIC_INFORMATION = util::query_information_file(file_handle)?;

    if info.FileAttributes & W32Fs::FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        Ok(())
    } else if mode & 0o222 == 0 {
        util::set_readonly_attribute(file_handle, info.FileAttributes, true)
    } else {
        util::set_readonly_attribute(file_handle, info.FileAttributes, false)
    }
}

/// Result of analyzing a delete file error to determine how to proceed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteErrorAction {
    /// The error should be returned as-is without attempting any workarounds.
    ReturnError(lx::Error),
    /// The error might be due to a read-only attribute; try clearing it and retrying.
    TryReadOnlyWorkaround,
}

/// Analyzes an error from a delete file operation to determine the appropriate action.
pub fn analyze_delete_error(error: lx::Error, file_handle: &OwnedHandle) -> DeleteErrorAction {
    // Skip the read-only file workaround for these specific errors that are unrelated to file permissions.
    // For errors like ENOTEMPTY (directory not empty), preserve the original error.
    if error.value() == lx::ENOTEMPTY
        || error.value() == lx::ENOENT
        || error.value() == lx::ENOTDIR
        || error.value() == lx::EISDIR
    {
        DeleteErrorAction::ReturnError(error)
    } else if error.value() == lx::EIO {
        // EIO can come from STATUS_CANNOT_DELETE. Inspect the file's attributes
        // to decide how to proceed:
        // - a non-empty directory surfaces as STATUS_CANNOT_DELETE, so map it to
        //   ENOTEMPTY;
        // - a read-only file cannot be deleted via the non-POSIX
        //   FileDispositionInformation path, so clear the read-only attribute and
        //   retry;
        // - anything else (including a genuine I/O failure, or a handle without
        //   FILE_READ_ATTRIBUTES) is returned as-is so the read-only attribute is
        //   not disturbed.
        match util::query_information_file::<FileSystem::FILE_BASIC_INFORMATION>(file_handle) {
            Ok(info) if info.FileAttributes & W32Fs::FILE_ATTRIBUTE_DIRECTORY.0 != 0 => {
                DeleteErrorAction::ReturnError(lx::Error::ENOTEMPTY)
            }
            Ok(info) if info.FileAttributes & W32Fs::FILE_ATTRIBUTE_READONLY.0 != 0 => {
                DeleteErrorAction::TryReadOnlyWorkaround
            }
            _ => DeleteErrorAction::ReturnError(error),
        }
    } else {
        DeleteErrorAction::TryReadOnlyWorkaround
    }
}

pub fn delete_file(fs_context: &FsContext, file_handle: &OwnedHandle) -> lx::Result<()> {
    let result = delete_file_core(fs_context, file_handle);

    match result {
        Ok(_) => result,
        Err(e) => match analyze_delete_error(e, file_handle) {
            DeleteErrorAction::ReturnError(err) => Err(err),
            DeleteErrorAction::TryReadOnlyWorkaround => {
                delete_read_only_file(fs_context, file_handle)
            }
        },
    }
}

pub fn delete_file_core(fs_context: &FsContext, file_handle: &OwnedHandle) -> lx::Result<()> {
    if fs_context
        .compatibility_flags
        .supports_posix_unlink_rename()
    {
        delete_file_core_posix(fs_context, file_handle)
    } else {
        delete_file_core_non_posix(file_handle)
    }
}

pub fn delete_read_only_file(fs_context: &FsContext, file_handle: &OwnedHandle) -> lx::Result<()> {
    let info: FileSystem::FILE_BASIC_INFORMATION = util::query_information_file(file_handle)?;

    if info.FileAttributes & W32Fs::FILE_ATTRIBUTE_READONLY.0 == 0 {
        Err(lx::Error::from_lx(lx::EIO))
    } else {
        util::set_readonly_attribute(file_handle, info.FileAttributes, false)?;
        delete_file_core(fs_context, file_handle)
    }
}

fn delete_file_core_non_posix(file_handle: &OwnedHandle) -> lx::Result<()> {
    let info = FileSystem::FILE_DISPOSITION_INFORMATION { DeleteFile: true };

    util::set_information_file(file_handle, &info)
}

fn delete_file_core_posix(fs_context: &FsContext, file_handle: &OwnedHandle) -> lx::Result<()> {
    let mut ignore_read_only_disposition = fs_context
        .compatibility_flags
        .supports_ignore_read_only_disposition();
    loop {
        // Set the flags for FILE_DISPOSITION_INFORMATION_EX and set
        // FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE if the flag is set in
        // fs_context
        let flags: FileSystem::FILE_DISPOSITION_INFORMATION_EX_FLAGS =
            FileSystem::FILE_DISPOSITION_INFORMATION_EX_FLAGS(
                FileSystem::FILE_DISPOSITION_DELETE.0
                    | FileSystem::FILE_DISPOSITION_POSIX_SEMANTICS.0
                    | if ignore_read_only_disposition {
                        FileSystem::FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE.0
                    } else {
                        0
                    },
            );
        let info = FileSystem::FILE_DISPOSITION_INFORMATION_EX { Flags: flags };

        let result = util::set_information_file(file_handle, &info);

        match result {
            Ok(_) => return result,
            Err(e) => {
                if e.value() == lx::EPERM && ignore_read_only_disposition {
                    // Try again without the IGNORE_READONLY_ATTRIBUTE flag.
                    ignore_read_only_disposition = false;
                    continue;
                }
            }
        }

        return result;
    }
}

/// Convert file attributes and security to a Linux file mode. If any of the metadata
/// fields provided in `info` is invalid, its flag will be removed from the LxFlags field.
pub fn convert_mode(
    fs_context: &FsContext,
    info: &FileSystem::FILE_STAT_LX_INFORMATION,
    flags: u32,
    umask: u32,
    fmask: u32,
    dmask: u32,
) -> lx::Result<lx::mode_t> {
    let mut local_mode: lx::mode_t;
    if info.FileAttributes & W32Fs::FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        && (info.ReparseTag == FileSystem::IO_REPARSE_TAG_LX_SYMLINK as u32
            || info.ReparseTag == W32Ss::IO_REPARSE_TAG_SYMLINK
            || info.ReparseTag == W32Ss::IO_REPARSE_TAG_MOUNT_POINT)
    {
        return Ok(lx::S_IFLNK | 0o777);
    }

    if info.FileAttributes & W32Fs::FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        local_mode = lx::S_IFDIR;
    } else {
        local_mode = lx::S_IFREG;
    }

    // If the file system doesn't support permission mapping, just return full
    // access.
    //
    // N.B. For read-only files, the write bits are removed from the mode.
    if !fs_context.compatibility_flags.supports_permission_mapping() {
        local_mode |= LX_UTIL_DEFAULT_PERMISSIONS;
        if lx::s_isreg(local_mode) && info.FileAttributes & W32Fs::FILE_ATTRIBUTE_READONLY.0 != 0 {
            local_mode &= !0o222;
        }
    } else {
        // Report read permission if the user has read access to a file, or list
        // access to a directory.
        static_assertions::const_assert_eq!(W32Fs::FILE_READ_DATA.0, W32Fs::FILE_LIST_DIRECTORY.0);

        if info.EffectiveAccess & W32Fs::FILE_READ_DATA.0 != 0 {
            local_mode |= 0o444;
        }

        // Report write permission if the user has write access to a file. For
        // directories, write permission is included if the user either has add
        // file, add subdirectory, or delete child permission.
        //
        // N.B. If the user has only one of the directory permissions reported
        //      as write access, the other operations will fail due to NT access
        //      checks.
        //
        // N.B. For regular files, write permission is not reported if the
        //      read-only attribute is set.
        if !lx::s_isdir(local_mode) {
            if (info.FileAttributes & W32Fs::FILE_ATTRIBUTE_READONLY.0 == 0)
                && (info.EffectiveAccess & W32Fs::FILE_WRITE_DATA.0 != 0)
            {
                local_mode |= 0o222;
            }
        } else if info.EffectiveAccess & LX_UTIL_FS_DIR_WRITE_ACCESS != 0 {
            local_mode |= 0o222;
        }

        // Report execute permission if the user has execute access to a file,
        // or traverse access to a directory. For directories, the bypass
        // traverse checking privilege is also checked.
        static_assertions::const_assert_eq!(W32Fs::FILE_EXECUTE.0, W32Fs::FILE_TRAVERSE.0);

        if info.EffectiveAccess & W32Fs::FILE_EXECUTE.0 == W32Fs::FILE_EXECUTE.0
            || (lx::s_isdir(local_mode) && flags & LX_UTIL_FS_CALLER_HAS_TRAVERSE_PRIVILEGE != 0)
        {
            local_mode |= 0o111;
        }
    }

    // Apply the masks if the mode was automatically determined.
    //
    // N.B. If the mode was present but invalid, the flag for it will have
    //      been removed.
    //
    // N.B. The masks are not applied to symlinks, because they should always
    //      have their access mask set to 777.
    if info.LxFlags & FileSystem::LX_FILE_METADATA_HAS_MODE == 0 {
        debug_assert!(!lx::s_islnk(local_mode));

        local_mode &= umask;
        if lx::s_isdir(local_mode) {
            local_mode &= dmask;
        } else {
            local_mode &= fmask;
        }
    }

    Ok(local_mode)
}

/// Determine the owner and node to use for a file. If any of the metadata fields provided
/// in `info` is invalid, its flag will be removed from the LxFlags field.
pub fn determine_inode_attributes(
    fs_context: &FsContext,
    info: &mut FileSystem::FILE_STAT_LX_INFORMATION,
    flags: u32,
    umask: u32,
    fmask: u32,
    dmask: u32,
) -> lx::Result<InodeAttributes> {
    validate_lx_attributes(info);
    let mut attributes = InodeAttributes::default();

    if (info.LxFlags & FileSystem::LX_FILE_METADATA_HAS_MODE == 0) || lx::s_islnk(info.LxMode) {
        let mode = convert_mode(fs_context, info, flags, umask, fmask, dmask)?;
        attributes.mode = Some(mode);

        debug_assert!(
            info.LxFlags & FileSystem::LX_FILE_METADATA_HAS_MODE == 0
                || !lx::s_islnk(mode)
                || mode == (lx::S_IFLNK | 0o777)
        );
    } else {
        attributes.mode = Some(info.LxMode);
    }

    if info.LxFlags & FileSystem::LX_FILE_METADATA_HAS_UID != 0 {
        attributes.uid = Some(info.LxUid);
    }

    if info.LxFlags & FileSystem::LX_FILE_METADATA_HAS_GID != 0 {
        attributes.gid = Some(info.LxGid);
    }

    if lx::s_ischr(info.LxMode) || lx::s_isblk(info.LxMode) {
        if info.LxFlags & FileSystem::LX_FILE_METADATA_HAS_DEVICE_ID != 0 {
            attributes.device_id = Some(lx::make_dev(info.LxDeviceIdMajor, info.LxDeviceIdMinor));
        } else {
            attributes.device_id = Some(0);
        }
    }

    Ok(attributes)
}

/// Validate the LX attributes on a file and removes flags
/// for invalid attributes
pub fn validate_lx_attributes(info: &mut FileSystem::FILE_STAT_LX_INFORMATION) {
    let mut expected_file_type: lx::mode_t;

    if info.LxFlags & FileSystem::LX_FILE_METADATA_HAS_MODE != 0 {
        if info.LxMode & !lx::MODE_VALID_BITS != 0 {
            info.LxFlags &= !FileSystem::LX_FILE_METADATA_HAS_MODE;
        } else {
            expected_file_type = 0;
            if info.FileAttributes & W32Fs::FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
                expected_file_type = util::reparse_tag_to_file_mode(info.ReparseTag);
            }

            if expected_file_type == 0 {
                if info.FileAttributes & W32Fs::FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
                    expected_file_type = lx::S_IFDIR;
                } else {
                    expected_file_type = lx::S_IFREG;
                }
            }

            if info.LxMode & lx::S_IFMT != expected_file_type {
                info.LxFlags &= !FileSystem::LX_FILE_METADATA_HAS_MODE;
            }
        }
    }

    if (info.LxFlags & FileSystem::LX_FILE_METADATA_HAS_UID != 0) && (info.LxUid == lx::UID_INVALID)
    {
        info.LxFlags &= !FileSystem::LX_FILE_METADATA_HAS_UID;
    }

    if (info.LxFlags & FileSystem::LX_FILE_METADATA_HAS_GID != 0) && (info.LxGid == lx::GID_INVALID)
    {
        info.LxFlags &= !FileSystem::LX_FILE_METADATA_HAS_GID;
    }
}

/// Convert the allocation size reported by NT to a block count
/// used in the results of the stat system call in Linux
pub fn allocation_size_to_block_count(allocation_size: i64, block_size: u32) -> u64 {
    let mut result = 0;
    let size = allocation_size as u64;

    if size >= block_size as u64 {
        result = size / LX_UTIL_FS_ALLOCATION_BLOCK_SIZE;
        if !size.is_multiple_of(LX_UTIL_FS_ALLOCATION_BLOCK_SIZE) {
            result += 1;
        }
    }

    result
}

pub struct LxAttrOptions {
    pub flags: u32,
    pub block_size: u32,
    pub default_uid: lx::uid_t,
    pub default_gid: lx::gid_t,
    pub umask: u32,
    pub fmask: u32,
    pub dmask: u32,
}

/// Convert file information to a stat structure used by Linux.
///
/// N.B. This routine does not provide all fields. The file system's device ID
/// is not provided.
pub fn get_lx_attr(
    fs_context: &FsContext,
    info: &mut FileSystem::FILE_STAT_LX_INFORMATION,
    options: LxAttrOptions,
) -> lx::Result<lx::StatEx> {
    let LxAttrOptions {
        flags,
        block_size,
        default_uid,
        default_gid,
        umask,
        fmask,
        dmask,
    } = options;
    let inode_attr = determine_inode_attributes(fs_context, info, flags, umask, fmask, dmask)?;
    let mode = inode_attr.mode.unwrap_or(0);
    let file_size: u64;
    let block_count: u64;

    if lx::s_isdir(mode) {
        file_size = block_size as u64;
        block_count = 0;
    } else {
        file_size = info.EndOfFile as u64;
        block_count = allocation_size_to_block_count(info.AllocationSize, block_size)
    }

    let attributes_mask = lx::StatExAttributes::new()
        .with_compressed(true)
        .with_encrypted(true)
        .with_nodump(true);
    let attributes = lx::StatExAttributes::new()
        .with_compressed(info.FileAttributes & W32Fs::FILE_ATTRIBUTE_COMPRESSED.0 != 0)
        .with_encrypted(info.FileAttributes & W32Fs::FILE_ATTRIBUTE_ENCRYPTED.0 != 0)
        .with_nodump(info.FileAttributes & W32Fs::FILE_ATTRIBUTE_ARCHIVE.0 == 0);
    let mask = lx::StatExMask::new()
        .with_file_type(true)
        .with_mode(true)
        .with_nlink(true)
        .with_uid(true)
        .with_gid(true)
        .with_atime(true)
        .with_btime(true)
        .with_ctime(info.ChangeTime != 0)
        .with_mtime(true)
        .with_ino(true)
        .with_size(true)
        .with_blocks(true);

    let rdev_id = inode_attr.device_id.unwrap_or(0);
    Ok(lx::StatEx {
        uid: inode_attr.uid.unwrap_or(default_uid),
        gid: inode_attr.gid.unwrap_or(default_gid),
        mode: mode as u16,
        rdev_major: lx::major32(rdev_id),
        rdev_minor: lx::minor(rdev_id),
        inode_id: info.FileId as _,
        link_count: info.NumberOfLinks as _,
        creation_time: util::nt_time_to_timespec(info.CreationTime, true).into(),
        access_time: util::nt_time_to_timespec(info.LastAccessTime, true).into(),
        write_time: util::nt_time_to_timespec(info.LastWriteTime, true).into(),
        change_time: if info.ChangeTime == 0 {
            // Some file systems do not provide a change time. If this is the case,
            // use the write time.
            util::nt_time_to_timespec(info.LastWriteTime, true)
        } else {
            util::nt_time_to_timespec(info.ChangeTime, true)
        }
        .into(),
        block_size: block_size as _,
        file_size,
        block_count,
        attributes_mask,
        attributes,
        mask,
        ..lx::StatEx::new_zeroed()
    })
}

/// Query the stat information for a handle. If the filesystem does not support FILE_STAT_INFORMATION,
/// one will be constructed using different queries.
pub fn query_stat_information(
    file_handle: &OwnedHandle,
    fs_context: &FsContext,
) -> lx::Result<FileSystem::FILE_STAT_INFORMATION> {
    if fs_context.compatibility_flags.supports_stat_info() {
        util::query_information_file(file_handle)
    } else {
        debug_assert!(!fs_context.compatibility_flags.supports_query_by_name());

        let granted_access = if fs_context.compatibility_flags.supports_permission_mapping() {
            util::check_security(
                file_handle,
                W32Fs::FILE_ACCESS_RIGHTS(W32Ss::MAXIMUM_ALLOWED),
            )?
        } else {
            0
        };

        let mut iosb = Default::default();
        let mut all_information: FileSystem::FILE_ALL_INFORMATION = Default::default();
        let (buf, len) = util::FileInformationClass::as_ptr_len_mut(&mut all_information);

        // SAFETY: The handle is owned by `file_handle`, `iosb` is a valid out
        // pointer, and, per the `FileInformationClass` contract, `buf` is
        // writable for `len` bytes and the kernel's output is a valid
        // FILE_ALL_INFORMATION.
        // Don't use util::query_information_file so we can check for STATUS_BUFFER_OVERFLOW, which indicates that
        // the buffer wasn't big enough to have the file name at the end of the FILE_NAME_INFORMATION written.
        // In this case, the rest of the buffer is still valid.
        let status = unsafe {
            FileSystem::NtQueryInformationFile(
                Foundation::HANDLE(file_handle.as_raw_handle()),
                &mut iosb,
                buf.cast(),
                len.try_into().unwrap(),
                FileSystem::FileAllInformation,
            )
        };

        // STATUS_BUFFER_OVERFLOW is acceptable, the result is still valid.
        if status != Foundation::STATUS_SUCCESS && status != Foundation::STATUS_BUFFER_OVERFLOW {
            return Err(util::nt_status_to_lx(status));
        }

        let reparse_tag = if all_information.BasicInformation.FileAttributes
            & W32Fs::FILE_ATTRIBUTE_REPARSE_POINT.0
            != 0
        {
            let tag_information: SystemServices::FILE_ATTRIBUTE_TAG_INFORMATION =
                util::query_information_file(file_handle)?;

            debug_assert!(
                tag_information.FileAttributes & W32Fs::FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
            );
            tag_information.ReparseTag
        } else {
            0
        };

        Ok(FileSystem::FILE_STAT_INFORMATION {
            FileId: all_information.InternalInformation.IndexNumber,
            CreationTime: all_information.BasicInformation.CreationTime,
            LastAccessTime: all_information.BasicInformation.LastAccessTime,
            LastWriteTime: all_information.BasicInformation.LastWriteTime,
            ChangeTime: all_information.BasicInformation.ChangeTime,
            AllocationSize: all_information.StandardInformation.AllocationSize,
            EndOfFile: all_information.StandardInformation.EndOfFile,
            FileAttributes: all_information.BasicInformation.FileAttributes,
            ReparseTag: reparse_tag,
            NumberOfLinks: all_information.StandardInformation.NumberOfLinks,
            EffectiveAccess: granted_access,
        })
    }
}

// TODO?: FILE_STAT_LX_INFORMATION is a superset of FILE_STAT_INFORMATION, so it'd be
// possible to do this by creating a buffer large enough for FILE_STAT_LX_INFORMATION
// and casting
fn stat_info_to_stat_lx_info(
    stat_info: FileSystem::FILE_STAT_INFORMATION,
) -> FileSystem::FILE_STAT_LX_INFORMATION {
    FileSystem::FILE_STAT_LX_INFORMATION {
        FileId: stat_info.FileId,
        CreationTime: stat_info.CreationTime,
        LastAccessTime: stat_info.LastAccessTime,
        LastWriteTime: stat_info.LastWriteTime,
        ChangeTime: stat_info.ChangeTime,
        AllocationSize: stat_info.AllocationSize,
        EndOfFile: stat_info.EndOfFile,
        FileAttributes: stat_info.FileAttributes,
        ReparseTag: stat_info.ReparseTag,
        NumberOfLinks: stat_info.NumberOfLinks,
        EffectiveAccess: stat_info.EffectiveAccess,
        ..Default::default()
    }
}

/// Query the stat information with metadata for a handle. If the filesystem does not support FILE_STAT_INFORMATION,
/// one will be constructed using different queries.
pub fn query_stat_lx_information(
    file_handle: &OwnedHandle,
    fs_context: &FsContext,
) -> lx::Result<FileSystem::FILE_STAT_LX_INFORMATION> {
    if fs_context.compatibility_flags.supports_stat_lx_info() {
        util::query_information_file(file_handle)
    } else {
        let stat_info = query_stat_information(file_handle, fs_context)?;
        let mut info = stat_info_to_stat_lx_info(stat_info);

        if fs_context.compatibility_flags.supports_case_sensitive_dir()
            && stat_info.FileAttributes & W32Fs::FILE_ATTRIBUTE_DIRECTORY.0 != 0
        {
            let case_sensitive_info: FileSystem::FILE_CASE_SENSITIVE_INFORMATION =
                util::query_information_file(file_handle)?;

            if case_sensitive_info.Flags & W32Ss::FILE_CS_FLAG_CASE_SENSITIVE_DIR != 0 {
                info.LxFlags |= FileSystem::LX_FILE_CASE_SENSITIVE_DIR;
            }
        }

        Ok(info)
    }
}

/// Query the stat information with metadata for a file based on its name. If the filesystem does not
/// support FILE_STAT_INFORMATION, one will be constructed using different queries.
pub fn query_stat_lx_information_by_name(
    fs_context: &FsContext,
    parent_handle: Option<&OwnedHandle>,
    path: &UnicodeString,
) -> lx::Result<FileSystem::FILE_STAT_LX_INFORMATION> {
    if fs_context.compatibility_flags.supports_stat_lx_info() {
        util::query_information_file_by_name(parent_handle, path)
    } else {
        let stat_info: FileSystem::FILE_STAT_INFORMATION =
            util::query_information_file_by_name(parent_handle, path)?;
        let mut info = stat_info_to_stat_lx_info(stat_info);

        if fs_context.compatibility_flags.supports_case_sensitive_dir()
            && stat_info.FileAttributes & W32Fs::FILE_ATTRIBUTE_DIRECTORY.0 != 0
        {
            let case_sensitive_info: FileSystem::FILE_CASE_SENSITIVE_INFORMATION =
                util::query_information_file_by_name(parent_handle, path)?;

            if case_sensitive_info.Flags & W32Ss::FILE_CS_FLAG_CASE_SENSITIVE_DIR != 0 {
                info.LxFlags |= FileSystem::LX_FILE_CASE_SENSITIVE_DIR;
            }
        }

        Ok(info)
    }
}

/// Queries the reparse data of a file. On success, `iosb.Information` is the
/// number of bytes returned by the file system, which is at least the header
/// size and at most the size of the buffer passed to the file system, and the
/// tail holds only the returned bytes past the head.
fn query_reparse_data(
    file_handle: &OwnedHandle,
) -> lx::Result<(
    System::IO::IO_STATUS_BLOCK,
    HeaderVec<SymlinkReparse, u8, 1>,
)> {
    let tail_size = W32Fs::MAXIMUM_REPARSE_DATA_BUFFER_SIZE as usize - size_of::<SymlinkReparse>();
    let mut reparse_buffer =
        HeaderVec::<SymlinkReparse, u8, 1>::with_capacity(SymlinkReparse::zeroed(), tail_size);
    // Zero the tail up front, so the whole buffer is initialized regardless of
    // how much the file system writes.
    reparse_buffer
        .spare_tail_capacity_mut()
        .fill(std::mem::MaybeUninit::new(0));
    // SAFETY: The whole tail capacity was just initialized.
    unsafe { reparse_buffer.set_tail_len(tail_size) };
    let mut iosb = Default::default();

    // SAFETY: The handle is owned by `file_handle` (and opened synchronously),
    // `iosb` is a valid out pointer, there is no input buffer, and the output
    // buffer is the start of `reparse_buffer`'s allocation, writable for its
    // total length.
    unsafe {
        let _ = util::check_status(FileSystem::NtFsControlFile(
            Foundation::HANDLE(file_handle.as_raw_handle()),
            Some(Foundation::HANDLE::default()),
            None,
            None,
            &mut iosb,
            Ioctl::FSCTL_GET_REPARSE_POINT,
            None,
            0,
            Some(reparse_buffer.as_mut_ptr().cast()),
            reparse_buffer.total_byte_len() as u32,
        ))?;
    };

    if iosb.Information < REPARSE_DATA_BUFFER_HEADER_SIZE
        || iosb.Information > reparse_buffer.total_byte_len()
    {
        Err(lx::Error::EIO)
    } else {
        reparse_buffer.truncate_tail(iosb.Information.saturating_sub(size_of::<SymlinkReparse>()));
        Ok((iosb, reparse_buffer))
    }
}

/// Determines the length of a symbolic link. This function should not be called for version 1
/// links since their length can be determined from the file size.
pub fn read_link_length(file_handle: &OwnedHandle, state: &VolumeState) -> lx::Result<u32> {
    let (iosb, reparse_buffer) = query_reparse_data(file_handle)?;

    // SAFETY: Any field of a `SymlinkReparse` can be read (see its docs).
    let reparse_tag = unsafe { reparse_buffer.head.header.ReparseTag };
    const IO_REPARSE_TAG_LX_SYMLINK: u32 = FileSystem::IO_REPARSE_TAG_LX_SYMLINK as u32;

    match reparse_tag {
        IO_REPARSE_TAG_LX_SYMLINK => {
            // The version must have been returned by the file system.
            if iosb.Information < LX_UTIL_SYMLINK_REPARSE_BASE_SIZE as usize {
                return Err(lx::Error::EIO);
            }

            // SAFETY: Any field of a `SymlinkReparse` can be read (see its docs).
            let version = unsafe { reparse_buffer.head.data.symlink.version };
            match version {
                LX_UTIL_SYMLINK_DATA_VERSION_2 => {
                    // SAFETY: Any field of a `SymlinkReparse` can be read (see its docs).
                    let data_length = unsafe { reparse_buffer.head.header.ReparseDataLength };
                    (data_length as u32)
                        .checked_sub(LX_UTIL_SYMLINK_TARGET_OFFSET)
                        .ok_or(lx::Error::EIO)
                }
                _ => Err(lx::Error::EIO),
            }
        }
        W32Ss::IO_REPARSE_TAG_SYMLINK | W32Ss::IO_REPARSE_TAG_MOUNT_POINT => {
            symlink::read_nt_symlink_length(&reparse_buffer, iosb.Information, state)
        }
        _ => Err(lx::Error::EIO),
    }
}

/// Reads the target of a symbolic link. If this function returns None, this is a V1 symlink whose
/// target is stored in the file data.
pub fn read_reparse_link(
    file_handle: &OwnedHandle,
    state: &VolumeState,
) -> lx::Result<Option<lx::LxString>> {
    let (iosb, reparse_buffer) = query_reparse_data(file_handle)?;

    // SAFETY: Any field of a `SymlinkReparse` can be read (see its docs).
    let reparse_tag = unsafe { reparse_buffer.head.header.ReparseTag };
    const IO_REPARSE_TAG_LX_SYMLINK: u32 = FileSystem::IO_REPARSE_TAG_LX_SYMLINK as u32;

    match reparse_tag {
        IO_REPARSE_TAG_LX_SYMLINK => {
            // SAFETY: Any field of a `SymlinkReparse` can be read (see its
            // docs). The version is only trusted after the length checks
            // below.
            let version = unsafe { reparse_buffer.head.data.symlink.version };
            match version {
                LX_UTIL_SYMLINK_DATA_VERSION_1 => {
                    if iosb.Information != LX_UTIL_SYMLINK_REPARSE_BASE_SIZE as usize {
                        Err(lx::Error::EIO)
                    } else {
                        Ok(None)
                    }
                }
                LX_UTIL_SYMLINK_DATA_VERSION_2 => {
                    // SAFETY: Any field of a `SymlinkReparse` can be read (see its docs).
                    let data_length = unsafe { reparse_buffer.head.header.ReparseDataLength };
                    if iosb.Information < LX_UTIL_SYMLINK_REPARSE_BASE_SIZE as usize
                        || iosb.Information
                            != REPARSE_DATA_BUFFER_HEADER_SIZE + data_length as usize
                    {
                        Err(lx::Error::EIO)
                    } else {
                        // The checks above ensure the target is the rest of
                        // the returned data: the end of the head's target
                        // field, followed by the tail.
                        let target_len =
                            iosb.Information - LX_UTIL_SYMLINK_REPARSE_BASE_SIZE as usize;
                        if target_len > LX_PATH_MAX as usize {
                            Err(lx::Error::EIO)
                        } else {
                            // SAFETY: Any field of a `SymlinkReparse` can be read (see its docs).
                            let head_target = unsafe { &reparse_buffer.head.data.symlink.target };
                            let mut target =
                                head_target[..target_len.min(head_target.len())].to_vec();
                            target.extend_from_slice(&reparse_buffer.tail);
                            assert_eq!(target.len(), target_len);
                            Ok(Some(lx::LxString::from_vec(target)))
                        }
                    }
                }
                _ => Err(lx::Error::EIO),
            }
        }
        W32Ss::IO_REPARSE_TAG_SYMLINK | W32Ss::IO_REPARSE_TAG_MOUNT_POINT => {
            symlink::read_nt_symlink(&reparse_buffer, iosb.Information, state).map(Some)
        }
        _ => Err(lx::Error::EIO),
    }
}

fn determine_fallback_mode(
    file_handle: &OwnedHandle,
    flags: &mut FsCompatibilityFlags,
    fallback_mode: u32,
) {
    let empty_string = UnicodeString::empty();
    if fallback_mode == LX_DRVFS_DISABLE_NONE {
        if util::query_information_file_by_name::<FileSystem::FILE_STAT_LX_INFORMATION>(
            Some(file_handle),
            &empty_string,
        )
        .is_ok()
        {
            flags.set_supports_query_by_name(true);
            flags.set_supports_stat_info(true);
            flags.set_supports_stat_lx_info(true);
            return;
        };

        // FILE_STAT_LX_INFORMATION didn't work, so try it with FILE_STAT_INFORMATION.
        if util::query_information_file_by_name::<FileSystem::FILE_STAT_INFORMATION>(
            Some(file_handle),
            &empty_string,
        )
        .is_ok()
        {
            flags.set_supports_query_by_name(true);
            flags.set_supports_stat_info(true);
            return;
        };
    }

    // Check if FILE_STAT_(LX_)INFORMATION is supported even if query by name is not.
    if fallback_mode < LX_DRVFS_DISABLE_QUERY_BY_NAME_AND_STAT_INFO {
        if util::query_information_file_by_name::<FileSystem::FILE_STAT_LX_INFORMATION>(
            Some(file_handle),
            &empty_string,
        )
        .is_ok()
        {
            flags.set_supports_stat_info(true);
            flags.set_supports_stat_lx_info(true);
            return;
        };

        if util::query_information_file_by_name::<FileSystem::FILE_STAT_INFORMATION>(
            Some(file_handle),
            &empty_string,
        )
        .is_ok()
        {
            flags.set_supports_query_by_name(true);
            flags.set_supports_stat_info(true);
        };
    }
}

/// Get the block size for atomicity from a file system.
pub fn get_fs_block_size(file_handle: &OwnedHandle) -> u32 {
    let mut iosb = Default::default();
    let mut fs_info = FileSystem::FILE_FS_SECTOR_SIZE_INFORMATION::default();
    // SAFETY: The handle is owned by `file_handle`, `iosb` is a valid out
    // pointer, and the output buffer is a writable
    // FILE_FS_SECTOR_SIZE_INFORMATION (integers only) whose size is passed.
    let result = unsafe {
        util::check_status(FileSystem::NtQueryVolumeInformationFile(
            Foundation::HANDLE(file_handle.as_raw_handle()),
            &mut iosb,
            std::ptr::from_mut(&mut fs_info).cast(),
            size_of::<FileSystem::FILE_FS_SECTOR_SIZE_INFORMATION>() as _,
            FileSystem::FileFsSectorSizeInformation,
        ))
    };

    match result {
        Ok(_) => fs_info.FileSystemEffectivePhysicalBytesPerSectorForAtomicity,
        Err(_) => LX_UTIL_FS_ALLOCATION_BLOCK_SIZE as u32,
    }
}

/// Check whether a file is an app execution alias reparse point.
pub fn is_app_exec_link(attributes: u32, reparse_tag: u32) -> bool {
    (attributes & W32Fs::FILE_ATTRIBUTE_REPARSE_POINT.0 != 0)
        && (reparse_tag == W32Ss::IO_REPARSE_TAG_APPEXECLINK)
}

/// Read the fake PE header generated for app execution aliases into a slice.
pub fn read_app_exec_link(offset: lx::off_t, buf: &mut [u8]) -> usize {
    const PE_HEADER: [u8; LX_UTIL_PE_HEADER_SIZE] = *b"MZ";

    if offset >= LX_UTIL_PE_HEADER_SIZE as _ {
        return 0;
    }

    // Copy PE_HEADER until either the end of PE_HEADER or buf
    let count = min(PE_HEADER.len() - offset as usize, buf.len());
    buf[..count].copy_from_slice(&PE_HEADER[offset as usize..offset as usize + count]);
    count
}

/// Set the file times on a file. Any of the timespecs may have a nanoseconds field of
/// `UTIME_OMIT`, indicating it should not be updated.
pub fn set_file_times(
    file_handle: &OwnedHandle,
    accessed_time: &lx::Timespec,
    modified_time: &lx::Timespec,
    changed_time: &lx::Timespec,
) -> lx::Result<()> {
    // N.B. SystemTime::now uses GetSystemTimePreciseAsFileTime on Windows.
    let current_time = util::system_time_to_nt_time(std::time::SystemTime::now());

    let mut info = FileSystem::FILE_BASIC_INFORMATION::default();
    info.LastAccessTime =
        util::timespec_utime_to_nt_time(accessed_time, current_time).unwrap_or_default();
    info.LastWriteTime =
        util::timespec_utime_to_nt_time(modified_time, current_time).unwrap_or_default();
    info.ChangeTime =
        util::timespec_utime_to_nt_time(changed_time, current_time).unwrap_or_default();

    util::set_information_file(file_handle, &info)
}

/// Create the reparse buffer for an LX symlink. The size of the buffer is returned in `size`.
pub fn create_link_reparse_buffer(target: &lx::LxStr) -> lx::Result<Vec<u8>> {
    let link_target = util::create_ansi_string(target)?;
    let target_length = link_target.as_slice().len();
    let reparse_size =
        REPARSE_DATA_BUFFER_HEADER_SIZE + LX_UTIL_SYMLINK_TARGET_OFFSET as usize + target_length;

    // This should not happen since Linux paths are max 4096 characters.
    if reparse_size > u16::MAX as usize {
        return Err(lx::Error::ENAMETOOLONG);
    }

    let mut reparse = HeaderVec::<SymlinkReparse, u8, 1>::new(SymlinkReparse::zeroed());
    reparse.head.header.ReparseTag = FileSystem::IO_REPARSE_TAG_LX_SYMLINK as u32;
    reparse.head.header.ReparseDataLength =
        LX_UTIL_SYMLINK_TARGET_OFFSET as u16 + target_length as u16;
    reparse.head.data.symlink.version = LX_UTIL_SYMLINK_DATA_VERSION_2;

    let mut buf = Vec::with_capacity(reparse_size);
    buf.extend_from_slice(&reparse_bytes(&reparse)[..LX_UTIL_SYMLINK_REPARSE_BASE_SIZE as usize]);
    buf.extend_from_slice(link_target.as_slice());
    Ok(buf)
}

/// Retrieve the file system attributes and optionally the name of a filesystem.
pub fn get_lx_file_system_attributes(
    file_handle: &OwnedHandle,
    fs_type: u32,
) -> lx::Result<lx::StatFs> {
    let mut iosb = Default::default();
    let mut size_info: SystemServices::FILE_FS_FULL_SIZE_INFORMATION = Default::default();
    let mut attribute_info: HeaderVec<FileSystem::FILE_FS_ATTRIBUTE_INFORMATION, u16, 1> =
        HeaderVec::with_capacity(Default::default(), LX_UTIL_FS_NAME_LENGTH);
    // SAFETY: The handle is owned by `file_handle`, and `iosb` is a valid out
    // pointer. The first output buffer is a writable
    // FILE_FS_FULL_SIZE_INFORMATION (integers only) whose size is passed. The
    // second is the start of `attribute_info`'s allocation, writable for its
    // total capacity, and only its (integer) header fields are read afterward.
    unsafe {
        let _ = util::check_status(FileSystem::NtQueryVolumeInformationFile(
            Foundation::HANDLE(file_handle.as_raw_handle()),
            &mut iosb,
            std::ptr::from_mut(&mut size_info).cast(),
            size_of::<SystemServices::FILE_FS_FULL_SIZE_INFORMATION>() as u32,
            FileSystem::FileFsFullSizeInformation,
        ))?;

        let _ = util::check_status(FileSystem::NtQueryVolumeInformationFile(
            Foundation::HANDLE(file_handle.as_raw_handle()),
            &mut iosb,
            attribute_info.as_mut_ptr().cast(),
            attribute_info.total_byte_capacity() as _,
            FileSystem::FileFsAttributeInformation,
        ))?;
    }

    let block_size = size_info.BytesPerSector * size_info.SectorsPerAllocationUnit;

    Ok(lx::StatFs {
        fs_type: fs_type as _,
        block_size: block_size as _,
        block_count: size_info.TotalAllocationUnits as _,
        free_block_count: size_info.ActualAvailableAllocationUnits as _,
        available_block_count: size_info.CallerAvailableAllocationUnits as _,
        maximum_file_name_length: attribute_info.head.MaximumComponentNameLength as _,
        file_record_size: block_size as _,
        spare: [0; 4],
        // The following values are faked.
        file_system_id: [1, 0, 0, 0, 0, 0, 0, 0],
        file_count: 999,
        available_file_count: 1000000,
        // Flags is filled out by VFS, not here.
        flags: 0,
    })
}

/// Truncates the supplied file to the specified size.
pub fn truncate(file_handle: &OwnedHandle, size: u64) -> lx::Result<()> {
    let info = SystemServices::FILE_END_OF_FILE_INFORMATION {
        EndOfFile: size.try_into().map_err(|_| lx::Error::EINVAL)?,
    };

    util::set_information_file(file_handle, &info)
}

/// Add an item to the EA buffer.
fn add_ea(
    name: &str,
    value1: u32,
    value2: Option<u32>,
    buffer: &mut [u8; LX_UTIL_FS_METADATA_EA_BUFFER_SIZE],
    offset: &mut usize,
) -> lx::Result<usize> {
    assert_eq!(name.len(), LX_UTIL_FILE_METADATA_EA_NAME_LENGTH);

    // The rest of the buffer must be large enough to hold the EA.
    let required_size = if value2.is_some() {
        LX_UTIL_FS_METADATA_EA_BUFFER_DEVICE_ID_SIZE
    } else {
        LX_UTIL_FS_METADATA_EA_BUFFER_BASE_SIZE
    };

    if *offset + required_size > buffer.len() {
        return Err(lx::Error::EINVAL);
    }

    // Copy the name and null terminator into the buffer
    let name_offset = *offset + offset_of!(FileSystem::FILE_FULL_EA_INFORMATION, EaName);
    buffer[name_offset..name_offset + name.len()].copy_from_slice(name.as_bytes());
    buffer[name_offset + name.len()] = 0;

    // Copy value1 after the name and null terminator
    let value_offset =
        *offset + offset_of!(FileSystem::FILE_FULL_EA_INFORMATION, EaName) + name.len() + 1;
    buffer[value_offset..value_offset + size_of::<u32>()].copy_from_slice(&value1.to_ne_bytes());

    let (value_length, next_entry_offset) = if let Some(value2) = value2 {
        // Copy value2 after value1
        let value2_offset = value_offset + size_of::<u32>();
        buffer[value2_offset..value2_offset + size_of::<u32>()]
            .copy_from_slice(&value2.to_ne_bytes());

        (
            size_of::<u32>() * 2,
            LX_UTIL_FS_METADATA_EA_BUFFER_DEVICE_ID_SIZE,
        )
    } else {
        (size_of::<u32>(), LX_UTIL_FS_METADATA_EA_BUFFER_BASE_SIZE)
    };

    // The buffer is not suitably aligned for FILE_FULL_EA_INFORMATION, so the
    // header fields are written through a raw pointer with unaligned writes.
    // This must come after the writes through `buffer` above, which would
    // invalidate the pointer.
    let ea = buffer[*offset..]
        .as_mut_ptr()
        .cast::<FileSystem::FILE_FULL_EA_INFORMATION>();
    // SAFETY: `ea` points to at least `required_size` bytes of `buffer`
    // (checked above), which is enough for a FILE_FULL_EA_INFORMATION, and the
    // writes do not require alignment.
    unsafe {
        (&raw mut (*ea).EaNameLength).write_unaligned(LX_UTIL_FILE_METADATA_EA_NAME_LENGTH as u8);
        (&raw mut (*ea).EaValueLength).write_unaligned(value_length as u16);
        (&raw mut (*ea).NextEntryOffset).write_unaligned(next_entry_offset as u32);
    }

    Ok(*offset + next_entry_offset)
}

/// Creates the EA buffer for LX metadata.
pub fn create_metadata_ea_buffer(
    uid: lx::uid_t,
    gid: lx::gid_t,
    mode: lx::mode_t,
    device_id: lx::dev_t,
    buffer: &mut [u8; LX_UTIL_FS_METADATA_EA_BUFFER_SIZE],
) -> lx::Result<usize> {
    let mut last_offset = 0;
    let mut offset = 0;

    if uid != lx::UID_INVALID {
        offset = add_ea(LX_FILE_METADATA_UID_EA_NAME, uid, None, buffer, &mut offset)?;
    }

    if gid != lx::GID_INVALID {
        last_offset = offset;
        offset = add_ea(LX_FILE_METADATA_GID_EA_NAME, gid, None, buffer, &mut offset)?;
    }

    if mode != lx::MODE_INVALID {
        last_offset = offset;
        offset = add_ea(
            LX_FILE_METADATA_MODE_EA_NAME,
            mode,
            None,
            buffer,
            &mut offset,
        )?;
    }

    if device_id != 0 {
        assert!(lx::s_ischr(mode) || lx::s_isblk(mode));
        last_offset = offset;
        let major = lx::major32(device_id);
        let minor = lx::minor(device_id);

        offset = add_ea(
            LX_FILE_METADATA_DEVICE_ID_EA_NAME,
            major,
            Some(minor),
            buffer,
            &mut offset,
        )?;
    }

    // The last EA added should have a NextEntryOffset of 0.
    if offset > 0 {
        let ea = buffer[last_offset..]
            .as_mut_ptr()
            .cast::<FileSystem::FILE_FULL_EA_INFORMATION>();
        // SAFETY: `last_offset` is the start of an EA written by `add_ea`, so
        // `ea` points to enough bytes of `buffer` for a
        // FILE_FULL_EA_INFORMATION, and the write does not require alignment.
        unsafe { (&raw mut (*ea).NextEntryOffset).write_unaligned(0) };
    }

    Ok(offset)
}

/// Update the metadata EAs for a file
pub fn update_lx_attributes(
    file_handle: &OwnedHandle,
    uid: lx::uid_t,
    gid: lx::gid_t,
    mode: lx::mode_t,
) -> lx::Result<()> {
    if uid == lx::UID_INVALID && gid == lx::GID_INVALID && mode == lx::MODE_INVALID {
        return Err(lx::Error::EINVAL);
    }

    let mut ea_buffer = [0u8; LX_UTIL_FS_METADATA_EA_BUFFER_SIZE];
    let ea_size = create_metadata_ea_buffer(uid, gid, mode, 0, &mut ea_buffer)?;

    util::set_extended_attr(file_handle, &ea_buffer[..ea_size])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lx_link_reparse_buffer_layout() {
        for target in ["", "a", "some/longer/target"] {
            let buf = create_link_reparse_buffer(target.as_ref()).unwrap();
            assert_eq!(
                buf.len(),
                LX_UTIL_SYMLINK_REPARSE_BASE_SIZE as usize + target.len()
            );
            let reparse = reparse_buffer_from_bytes(&buf);
            // SAFETY: Any field of a `SymlinkReparse` can be read (see its docs).
            let (tag, data_length, version) = unsafe {
                (
                    reparse.head.header.ReparseTag,
                    reparse.head.header.ReparseDataLength,
                    reparse.head.data.symlink.version,
                )
            };
            assert_eq!(tag, FileSystem::IO_REPARSE_TAG_LX_SYMLINK as u32);
            assert_eq!(
                data_length as usize,
                buf.len() - REPARSE_DATA_BUFFER_HEADER_SIZE
            );
            assert_eq!(version, LX_UTIL_SYMLINK_DATA_VERSION_2);
            assert_eq!(
                &buf[LX_UTIL_SYMLINK_REPARSE_BASE_SIZE as usize..],
                target.as_bytes()
            );
        }
    }

    #[test]
    fn metadata_ea_buffer_layout() {
        type Ea = FileSystem::FILE_FULL_EA_INFORMATION;
        let mut buffer = [0u8; LX_UTIL_FS_METADATA_EA_BUFFER_SIZE];
        let mode = lx::S_IFCHR | 0o644;
        let device_id = lx::make_dev(5, 7);
        let size = create_metadata_ea_buffer(1000, 2000, mode, device_id, &mut buffer).unwrap();
        assert_eq!(size, LX_UTIL_FS_METADATA_EA_BUFFER_SIZE);

        let mut offset = 0;
        let mut entries = Vec::new();
        loop {
            let name_length = buffer[offset + offset_of!(Ea, EaNameLength)] as usize;
            let value_length =
                util::read_u16(&buffer, offset + offset_of!(Ea, EaValueLength)).unwrap();
            let name_offset = offset + offset_of!(Ea, EaName);
            let name = std::str::from_utf8(&buffer[name_offset..name_offset + name_length])
                .unwrap()
                .to_owned();
            assert_eq!(buffer[name_offset + name_length], 0);
            let value = util::read_u32(&buffer, name_offset + name_length + 1).unwrap();
            entries.push((name, value_length, value));
            let next = util::read_u32(&buffer, offset + offset_of!(Ea, NextEntryOffset)).unwrap();
            if next == 0 {
                break;
            }
            offset += next as usize;
        }
        assert_eq!(
            entries,
            [
                ("$LXUID".to_owned(), 4, 1000),
                ("$LXGID".to_owned(), 4, 2000),
                ("$LXMOD".to_owned(), 4, mode),
                ("$LXDEV".to_owned(), 8, 5),
            ]
        );
        assert_eq!(util::read_u32(&buffer, offset + 19).unwrap(), 7);

        // A single EA is terminated.
        let mut buffer = [0u8; LX_UTIL_FS_METADATA_EA_BUFFER_SIZE];
        let size =
            create_metadata_ea_buffer(lx::UID_INVALID, lx::GID_INVALID, 0o755, 0, &mut buffer)
                .unwrap();
        assert_eq!(size, LX_UTIL_FS_METADATA_EA_BUFFER_BASE_SIZE);
        assert_eq!(util::read_u32(&buffer, 0).unwrap(), 0);
    }
}

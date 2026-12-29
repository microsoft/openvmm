// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! FFI wrapper to provide access to VMGS functions as a cdylib

// UNSAFETY: Exporting no_mangle extern C functions and dealing with the raw
// pointers necessary to do so.
#![expect(unsafe_code)]
#![expect(missing_docs)]

#[cfg(not(test))]
crypto::ensure_single_backend!();

use disk_backend::Disk;
use disk_vhd1::Vhd1Disk;
use futures::executor::block_on;
use std::ffi::CStr;
use std::ffi::c_char;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::path::PathBuf;
use vmgs::EncryptionAlgorithm;
use vmgs::Vmgs;
use vmgs_format::FileId;
use vmgs_format::VMGS_BYTES_PER_BLOCK;
use vmgs_format::VMGS_DEFAULT_CAPACITY;
use vmgs_format::VMGS_ENCRYPTION_KEY_SIZE;

#[repr(u32)]
pub enum VmgsError {
    Ok = 0,
    NullParam = 1,
    CantOpenFile = 2,
    CantReadFile = 3,
    FileDisk = 4,
    InvalidBufSize = 5,
    InvalidFileID = 6,
    InvalidFileSize = 7,
    InvalidString = 8,
    InvalidVmgs = 9,
    FileInfoNotAllocated = 10,
    DecryptionFailed = 11,
    EncryptionFailed = 12,
    WriteFailed = 13,
    FileExists = 14,
}

/// Read the contents of a `FileId` in a VMGS file
///
/// # Safety
///
/// `file_path` must be null or point to a null-terminated string.
/// If `use_encryption` is true, `encryption_key` must be null or point to a
/// null-terminated string.
/// `in_buf` must be null or valid for writes of `in_len` bytes.
/// None of these may be modified by another thread during the call.
// SAFETY: In this library this function name is unique.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn read_vmgs(
    file_path: *const c_char,
    file_id: FileId,
    encryption_key: *const c_char,
    use_encryption: bool,
    in_buf: *mut u8,
    in_len: u64,
) -> VmgsError {
    // SAFETY: `file_path` is checked to be non-null, and the caller guarantees
    // it points to a null-terminated string that is not modified during the call.
    let file_path = unsafe {
        if file_path.is_null() {
            return VmgsError::NullParam;
        }
        match CStr::from_ptr(file_path).to_str() {
            Ok(res) => res,
            Err(_res) => return VmgsError::InvalidString,
        }
    };

    if in_buf.is_null() {
        return VmgsError::NullParam;
    }

    let key = match use_encryption {
        // SAFETY: `encryption_key` is checked to be non-null, and the caller
        // guarantees it is null-terminated if using encryption.
        true => unsafe {
            if encryption_key.is_null() {
                return VmgsError::NullParam;
            }
            let bytes = match CStr::from_ptr(encryption_key).to_str() {
                Ok(res) => res.as_bytes(),
                Err(_res) => return VmgsError::InvalidString,
            };
            match bytes.try_into() {
                Ok(key) => Some(key),
                Err(_) => return VmgsError::InvalidString,
            }
        },
        false => None,
    };

    let data = match block_on(do_read(file_path, file_id, key)) {
        Ok(value) => value,
        Err(value) => return value,
    };

    if data.len() as u64 != in_len {
        return VmgsError::InvalidBufSize;
    }

    // SAFETY: `in_buf` is non-null and the caller guarantees it is valid for
    // writes of `in_len` bytes, which equals `data.len()`; it cannot overlap
    // the newly allocated `data`. Copying through the raw pointer avoids
    // creating a reference to possibly uninitialized caller memory.
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), in_buf, data.len()) };

    VmgsError::Ok
}

fn open_disk(file_path: &str, read_only: bool) -> Result<Disk, VmgsError> {
    let file = File::options()
        .read(true)
        .write(!read_only)
        .open(file_path)
        .map_err(|_| VmgsError::FileDisk)?;

    let disk = Vhd1Disk::open_fixed(file, read_only).map_err(|_| VmgsError::FileDisk)?;
    Disk::new(disk).map_err(|_| VmgsError::FileDisk)
}

async fn do_read(
    file_path: &str,
    file_id: FileId,
    key: Option<&[u8; VMGS_ENCRYPTION_KEY_SIZE]>,
) -> Result<Vec<u8>, VmgsError> {
    let mut vmgs = Vmgs::open(open_disk(file_path, true)?, None)
        .await
        .map_err(|_| VmgsError::InvalidVmgs)?;

    let info = vmgs
        .get_file_info(file_id)
        .map_err(|_| VmgsError::FileInfoNotAllocated)?;
    let data_size = info.valid_bytes;

    if let Some(encryption_key) = key {
        vmgs.unlock_with_encryption_key(encryption_key)
            .await
            .map_err(|_| VmgsError::DecryptionFailed)?;
    }
    let data = vmgs
        .read_file(file_id)
        .await
        .map_err(|_| VmgsError::CantReadFile)?;
    if data.len() != data_size as usize {
        return Err(VmgsError::CantReadFile);
    }

    Ok(data)
}

/// Write from a data file to a `FileId` in a VMGS file
///
/// # Safety
///
/// `file_path` and `data_path` must each be null or point to a
/// null-terminated string.
/// If `use_encryption` is true, `encryption_key` must be null or point to a
/// null-terminated string.
/// None of these may be modified by another thread during the call.
// SAFETY: In this library this function name is unique.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn write_vmgs(
    file_path: *const c_char,
    data_path: *const c_char,
    file_id: FileId,
    encryption_key: *const c_char,
    use_encryption: bool,
) -> VmgsError {
    // SAFETY: Both pointers are checked to be non-null, and the caller
    // guarantees they point to null-terminated strings that are not modified
    // during the call.
    let (file_path, data_path) = unsafe {
        if file_path.is_null() || data_path.is_null() {
            return VmgsError::NullParam;
        }

        let file = CStr::from_ptr(file_path).to_str();
        let data = CStr::from_ptr(data_path).to_str();
        match (file, data) {
            (Ok(f), Ok(d)) => (f, d),
            _ => return VmgsError::InvalidString,
        }
    };

    let key = match use_encryption {
        true => {
            if encryption_key.is_null() {
                return VmgsError::NullParam;
            }
            // SAFETY: `encryption_key` guaranteed by caller to be null-terminated and nonnull if using encryption
            let bytes = match unsafe { CStr::from_ptr(encryption_key) }.to_str() {
                Ok(res) => res.as_bytes(),
                Err(_res) => return VmgsError::InvalidString,
            };
            match bytes.try_into() {
                Ok(key) => Some(key),
                Err(_) => return VmgsError::InvalidString,
            }
        }
        false => None,
    };
    match block_on(do_write(file_path, data_path, key, file_id)) {
        Ok(_) => VmgsError::Ok,
        Err(ret) => ret,
    }
}

async fn do_write(
    file_path: &str,
    data_path: &str,
    key: Option<&[u8; VMGS_ENCRYPTION_KEY_SIZE]>,
    file_id: FileId,
) -> Result<(), VmgsError> {
    let mut buf = Vec::new();

    let mut file = File::open(data_path).map_err(|_| VmgsError::CantOpenFile)?;

    // manually allow, since we want to differentiate between the file not being
    // accessible, and a read operation failing
    #[expect(clippy::verbose_file_reads)]
    file.read_to_end(&mut buf)
        .map_err(|_| VmgsError::CantReadFile)?;

    let mut vmgs = Vmgs::open(open_disk(file_path, false)?, None)
        .await
        .map_err(|_| VmgsError::InvalidVmgs)?;

    if let Some(encryption_key) = key {
        vmgs.unlock_with_encryption_key(encryption_key)
            .await
            .map_err(|_| VmgsError::DecryptionFailed)?;

        vmgs.write_file_encrypted(file_id, &buf)
            .await
            .map_err(|_| VmgsError::WriteFailed)?;
    } else {
        vmgs.write_file(file_id, &buf)
            .await
            .map_err(|_| VmgsError::WriteFailed)?;
    }
    Ok(())
}

/// Create a VMGS file
///
/// If `file_size` is zero, default size of 4MB is used
/// Creation will fail if `path` already exists unless the `force_create` flag is set
/// The VMGS file can optionally be encrypted by setting the `use_encryption` flag and specifying
/// an encryption key
///
/// # Safety
///
/// `path` must be null or point to a null-terminated string.
/// If `use_encryption` is true, `encryption_key` must be null or point to a
/// null-terminated string.
/// None of these may be modified by another thread during the call.
// SAFETY: In this library this function name is unique.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn create_vmgs(
    path: *const c_char,
    file_size: u64,
    force_create: bool,
    encryption_key: *const c_char,
    use_encryption: bool,
) -> VmgsError {
    // SAFETY: `path` is checked to be non-null, and the caller guarantees it
    // points to a null-terminated string that is not modified during the call.
    let path = unsafe {
        if path.is_null() {
            return VmgsError::NullParam;
        }
        match CStr::from_ptr(path).to_str() {
            Ok(res) => res,
            Err(_res) => return VmgsError::InvalidString,
        }
    };
    let key = match use_encryption {
        // SAFETY: `encryption_key` is checked to be non-null, and the caller
        // guarantees it is null-terminated if using encryption.
        true => unsafe {
            if encryption_key.is_null() {
                return VmgsError::NullParam;
            }
            match CStr::from_ptr(encryption_key).to_str() {
                Ok(res) => Some(res.as_bytes()),
                Err(_res) => return VmgsError::InvalidString,
            }
        },
        false => None,
    };
    let file_path = PathBuf::from(path);
    match block_on(do_create(file_path, file_size, force_create, key)) {
        Ok(_) => VmgsError::Ok,
        Err(res) => res,
    }
}

async fn do_create(
    file_path: impl AsRef<Path>,
    file_size: u64,
    force_create: bool,
    key: Option<&[u8]>,
) -> Result<(), VmgsError> {
    let mut overwrite_existing_file = false;

    // Make sure that a file does not already exist.
    if Path::new(file_path.as_ref()).exists() {
        if force_create {
            overwrite_existing_file = true;
        } else {
            return Err(VmgsError::FileExists);
        }
    }

    if file_size != 0 && file_size < (VMGS_BYTES_PER_BLOCK * 4) as u64
        || !file_size.is_multiple_of(512)
    {
        return Err(VmgsError::InvalidFileSize);
    }
    let file_size = if file_size == 0 {
        VMGS_DEFAULT_CAPACITY
    } else {
        file_size
    };
    let file = File::options()
        .create(true)
        .create_new(!overwrite_existing_file)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&file_path)
        .map_err(|_| VmgsError::FileDisk)?;

    file.set_len(file_size).map_err(|_| VmgsError::FileDisk)?;

    Vhd1Disk::make_fixed(&file).map_err(|_| VmgsError::FileDisk)?;

    let disk = Vhd1Disk::open_fixed(file, false).map_err(|_| VmgsError::FileDisk)?;

    let mut vmgs = Vmgs::format_new(Disk::new(disk).map_err(|_| VmgsError::FileDisk)?, None)
        .await
        .map_err(|_| VmgsError::InvalidVmgs)?;

    if let Some(encryption_key) = key {
        vmgs.update_encryption_key(encryption_key, EncryptionAlgorithm::AES_GCM)
            .await
            .map_err(|_| VmgsError::EncryptionFailed)?;
    }
    Ok(())
}

/// Get the size of a `FileId` in a VMGS file
///
/// # Safety
///
/// `path` must be null or point to a null-terminated string that is not
/// modified by another thread during the call.
/// `out_size` must be null or valid and aligned for a `u64` write.
// SAFETY: In this library this function name is unique.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn query_size_vmgs(
    path: *const c_char,
    file_id: FileId,
    out_size: *mut u64,
) -> VmgsError {
    // SAFETY: `path` is checked to be non-null, and the caller guarantees it
    // points to a null-terminated string that is not modified during the call.
    let path = unsafe {
        if path.is_null() || out_size.is_null() {
            return VmgsError::NullParam;
        }
        match CStr::from_ptr(path).to_str() {
            Ok(res) => res,
            Err(_res) => return VmgsError::InvalidString,
        }
    };

    let size = match block_on(do_query_size(path, file_id)) {
        Ok(value) => value,
        Err(value) => return value,
    };

    // SAFETY: `out_size` is non-null, and the caller guarantees it is valid and
    // aligned for a `u64` write.
    unsafe { *out_size = size }
    VmgsError::Ok
}

async fn do_query_size(file_path: &str, file_id: FileId) -> Result<u64, VmgsError> {
    let vmgs = Vmgs::open(open_disk(file_path, true)?, None)
        .await
        .map_err(|_| VmgsError::InvalidVmgs)?;

    let info = vmgs
        .get_file_info(file_id)
        .map_err(|_| VmgsError::FileInfoNotAllocated)?;

    Ok(info.valid_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::ptr::null;
    use std::ptr::null_mut;

    fn c_path(path: &Path) -> CString {
        CString::new(path.to_str().unwrap()).unwrap()
    }

    #[test]
    fn ffi_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let vmgs_path = c_path(&dir.path().join("test.vmgs"));
        let data_path = dir.path().join("data");
        let data = b"abcdefghijk";
        std::fs::write(&data_path, data).unwrap();
        let data_path = c_path(&data_path);
        let file_id = FileId::TPM_NVRAM;
        let mut size = 0;

        // SAFETY: All pointers are null or valid NUL-terminated strings and
        // correctly sized buffers that outlive the calls.
        unsafe {
            assert!(matches!(
                create_vmgs(vmgs_path.as_ptr(), 0, false, null(), false),
                VmgsError::Ok
            ));
            // Creating again without `force_create` fails.
            assert!(matches!(
                create_vmgs(vmgs_path.as_ptr(), 0, false, null(), false),
                VmgsError::FileExists
            ));
            assert!(matches!(
                write_vmgs(
                    vmgs_path.as_ptr(),
                    data_path.as_ptr(),
                    file_id,
                    null(),
                    false
                ),
                VmgsError::Ok
            ));

            assert!(matches!(
                query_size_vmgs(vmgs_path.as_ptr(), file_id, &mut size),
                VmgsError::Ok
            ));
            assert_eq!(size, data.len() as u64);

            // A buffer that is one byte too large is rejected and untouched.
            let mut buf = vec![0xffu8; data.len() + 1];
            assert!(matches!(
                read_vmgs(
                    vmgs_path.as_ptr(),
                    file_id,
                    null(),
                    false,
                    buf.as_mut_ptr(),
                    buf.len() as u64
                ),
                VmgsError::InvalidBufSize
            ));
            assert!(buf.iter().all(|&b| b == 0xff));
        }

        // Reading into uninitialized memory of the exact size succeeds.
        let mut buf = Vec::<u8>::with_capacity(size as usize);
        // SAFETY: The path is a valid NUL-terminated string, and `buf` has
        // capacity for `size` bytes.
        let r = unsafe {
            read_vmgs(
                vmgs_path.as_ptr(),
                file_id,
                null(),
                false,
                buf.as_mut_ptr(),
                size,
            )
        };
        assert!(matches!(r, VmgsError::Ok));
        // SAFETY: `read_vmgs` initialized exactly `size` bytes on success.
        unsafe { buf.set_len(size as usize) };
        assert_eq!(buf, data);
    }

    #[test]
    fn ffi_rejects_bad_arguments() {
        let dir = tempfile::tempdir().unwrap();
        let vmgs_path = c_path(&dir.path().join("test.vmgs"));
        let invalid_utf8 = CString::new(vec![0xff, 0xfe]).unwrap();
        let short_key = CString::new("too short").unwrap();
        let mut buf = [0u8; 4];
        let mut size = 0;

        // SAFETY: All pointers are null or valid NUL-terminated strings and
        // correctly sized buffers that outlive the calls.
        unsafe {
            assert!(matches!(
                create_vmgs(null(), 0, false, null(), false),
                VmgsError::NullParam
            ));
            assert!(matches!(
                create_vmgs(invalid_utf8.as_ptr(), 0, false, null(), false),
                VmgsError::InvalidString
            ));
            assert!(matches!(
                create_vmgs(vmgs_path.as_ptr(), 0, false, null(), true),
                VmgsError::NullParam
            ));
            assert!(matches!(
                create_vmgs(vmgs_path.as_ptr(), 0, false, null(), false),
                VmgsError::Ok
            ));

            assert!(matches!(
                read_vmgs(
                    vmgs_path.as_ptr(),
                    FileId::TPM_NVRAM,
                    null(),
                    false,
                    null_mut(),
                    0
                ),
                VmgsError::NullParam
            ));
            assert!(matches!(
                read_vmgs(
                    vmgs_path.as_ptr(),
                    FileId::TPM_NVRAM,
                    short_key.as_ptr(),
                    true,
                    buf.as_mut_ptr(),
                    buf.len() as u64
                ),
                VmgsError::InvalidString
            ));
            assert!(matches!(
                write_vmgs(
                    vmgs_path.as_ptr(),
                    invalid_utf8.as_ptr(),
                    FileId::TPM_NVRAM,
                    null(),
                    false
                ),
                VmgsError::InvalidString
            ));
            assert!(matches!(
                write_vmgs(vmgs_path.as_ptr(), null(), FileId::TPM_NVRAM, null(), false),
                VmgsError::NullParam
            ));
            assert!(matches!(
                query_size_vmgs(vmgs_path.as_ptr(), FileId::TPM_NVRAM, null_mut()),
                VmgsError::NullParam
            ));
            assert!(matches!(
                query_size_vmgs(vmgs_path.as_ptr(), FileId::TPM_NVRAM, &mut size),
                VmgsError::FileInfoNotAllocated
            ));
        }
    }
}

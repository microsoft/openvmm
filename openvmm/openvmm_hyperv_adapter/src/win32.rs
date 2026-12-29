// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows helpers for the adapter, layered on `pal::windows`.
//!
//! Most of the crate's raw Win32 calls live here; `magic` and `trace` make the
//! few others. This module provides:
//!
//! - `HRESULT` constants and conversions for the C ABI boundary.
//! - Validation and probing of named-pipe paths (`\\.\pipe\...`).
//! - Token helpers: reading a token's user SID and duplicating a token for
//!   `CreateProcessAsUserW`.
//! - Directory and file helpers that keep a `LocalSystem` service away from
//!   attacker-controlled locations: protected DACLs, atomic directory
//!   creation, and reparse-point rejection.
//! - Checking that the `openvmm.exe` worker image is signed by Microsoft
//!   ([`signing`]), and launching it in a Job Object with process
//!   mitigations.
//! - Polling and wait-only duplication of handles, so that `closeContext` can
//!   hand the host a runtime thread to wait for.

// UNSAFETY: Calling Windows C APIs not wrapped directly by `pal::windows`
// (`WaitNamedPipeW`, `SetSecurityInfo`, `GetSecurityDescriptorDacl`,
// `GetFileInformationByHandle`, `LookupPrivilegeValueW`, `DuplicateTokenEx`,
// `AdjustTokenPrivileges`, `WaitForSingleObject`, `GetExitCodeProcess`,
// `DuplicateHandle`), and converting raw handles to and from owned ones.
#![expect(unsafe_code)]

use pal::windows::job::Job;
use pal::windows::process::Builder as ProcessBuilder;
use pal::windows::process::ChildProcessPolicy;
use pal::windows::process::MitigationPolicy;
use pal::windows::process::MitigationPolicyAction;
use pal::windows::process::Stdio;
use pal::windows::security::LocalSecurityDescriptor;
use pal::windows::security::create_directory_with_security;
use pal::windows::security::token_user_sid;
use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::MetadataExt as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::os::windows::io::AsRawHandle as _;
use std::os::windows::io::BorrowedHandle;
use std::os::windows::io::FromRawHandle as _;
use std::os::windows::io::IntoRawHandle as _;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::ptr;
use thiserror::Error;
use windows_sys::Win32::Foundation::DuplicateHandle;
use windows_sys::Win32::Foundation::E_FAIL;
use windows_sys::Win32::Foundation::E_INVALIDARG;
use windows_sys::Win32::Foundation::E_NOINTERFACE;
use windows_sys::Win32::Foundation::E_POINTER;
use windows_sys::Win32::Foundation::E_UNEXPECTED;
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
use windows_sys::Win32::Foundation::ERROR_SEM_TIMEOUT;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::LUID;
use windows_sys::Win32::Foundation::S_OK;
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
use windows_sys::Win32::Security::ACL;
use windows_sys::Win32::Security::AdjustTokenPrivileges;
use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::DuplicateTokenEx;
use windows_sys::Win32::Security::GetSecurityDescriptorDacl;
use windows_sys::Win32::Security::LUID_AND_ATTRIBUTES;
use windows_sys::Win32::Security::LookupPrivilegeValueW;
use windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::SE_PRIVILEGE_ENABLED;
use windows_sys::Win32::Security::SecurityImpersonation;
use windows_sys::Win32::Security::TOKEN_ADJUST_PRIVILEGES;
use windows_sys::Win32::Security::TOKEN_ASSIGN_PRIMARY;
use windows_sys::Win32::Security::TOKEN_DUPLICATE;
use windows_sys::Win32::Security::TOKEN_PRIVILEGES;
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::Security::TokenPrimary;
use windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
use windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle;
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;
use windows_sys::Win32::System::Pipes::NMPWAIT_NOWAIT;
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::Threading::GetExitCodeProcess;
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use windows_sys::core::HRESULT;

pub use signing::ALLOW_UNSIGNED_WORKER_ENV;
pub use signing::open_worker_image;
pub use signing::unsigned_worker_allowed;

/// Windows `S_OK`.
pub const HR_OK: HRESULT = S_OK;
/// Windows `E_POINTER`.
pub const HR_POINTER: HRESULT = E_POINTER;
/// Windows `E_INVALIDARG`.
pub const HR_INVALIDARG: HRESULT = E_INVALIDARG;
/// Windows `E_NOINTERFACE`.
pub const HR_NOINTERFACE: HRESULT = E_NOINTERFACE;
/// Windows `E_FAIL`.
pub const HR_FAIL: HRESULT = E_FAIL;
/// Windows `E_UNEXPECTED`.
pub const HR_UNEXPECTED: HRESULT = E_UNEXPECTED;
/// Windows `E_PENDING`. `windows_sys` defines it only under `Urlmon`.
pub const HR_PENDING: HRESULT = 0x8000_000A_u32 as HRESULT;

/// Prefix of every local Win32 named-pipe path.
const PIPE_PREFIX: &str = r"\\.\pipe\";

/// Longest accepted pipe name (the part after [`PIPE_PREFIX`]). Windows limits
/// the whole pipe path, prefix included, to 256 characters. The name is
/// counted in UTF-8 bytes, which is never fewer than the UTF-16 units Windows
/// counts.
const MAX_PIPE_NAME_BYTES: usize = 256 - PIPE_PREFIX.len();

/// Failure that a helper in this module detects itself, rather than one that a
/// Win32 call reports. Helpers return it inside an [`io::Error`] with the
/// matching [`io::ErrorKind`].
#[derive(Debug, Error)]
enum HelperError {
    #[error("named pipe path is not valid UTF-8")]
    PipePathNotUtf8,
    #[error("named pipe path must start with '\\\\.\\pipe\\'")]
    PipePathPrefix,
    #[error("named pipe name is too long")]
    PipeNameTooLong,
    #[error("named pipe name contains disallowed path characters")]
    PipeNameCharacters,
    #[error("invalid Windows handle")]
    InvalidHandle,
    #[error("invalid VM SID string")]
    InvalidVmSid,
    #[error("unexpected SID format from token")]
    UnexpectedSidFormat,
    #[error("security descriptor has no DACL")]
    NoDacl,
    #[error("refusing to operate on reparse point '{}'", .0.display())]
    ReparsePoint(PathBuf),
    #[error("refusing to operate on '{}': it is not a {expected}", path.display())]
    UnexpectedFileType {
        path: PathBuf,
        expected: &'static str,
    },
    #[error("refusing to operate on '{}': the file has other hard links", .0.display())]
    HardLinked(PathBuf),
}

impl HelperError {
    fn kind(&self) -> io::ErrorKind {
        match self {
            Self::PipePathNotUtf8
            | Self::PipePathPrefix
            | Self::PipeNameTooLong
            | Self::PipeNameCharacters
            | Self::InvalidHandle
            | Self::InvalidVmSid => io::ErrorKind::InvalidInput,
            Self::ReparsePoint(_) | Self::UnexpectedFileType { .. } | Self::HardLinked(_) => {
                io::ErrorKind::PermissionDenied
            }
            Self::UnexpectedSidFormat | Self::NoDacl => io::ErrorKind::Other,
        }
    }
}

impl From<HelperError> for io::Error {
    fn from(err: HelperError) -> Self {
        io::Error::new(err.kind(), err)
    }
}

/// Returns the name after the `\\.\pipe\` prefix (compared case-insensitively),
/// or `None` if `raw` does not start with that prefix.
///
/// Splits with `split_at_checked` because the prefix boundary can fall inside a
/// multi-byte character, and slicing there would panic.
fn strip_pipe_prefix(raw: &str) -> Option<&str> {
    let (prefix, name) = raw.split_at_checked(PIPE_PREFIX.len())?;
    prefix.eq_ignore_ascii_case(PIPE_PREFIX).then_some(name)
}

/// Validates that `pipe_path` is a local Win32 named pipe path (`\\.\pipe\<name>`)
/// with a single safe pipe name segment and no path traversal characters.
pub fn validate_named_pipe_path(pipe_path: &Path) -> io::Result<()> {
    let raw = pipe_path.to_str().ok_or(HelperError::PipePathNotUtf8)?;

    let name = strip_pipe_prefix(raw)
        .filter(|name| !name.is_empty())
        .ok_or(HelperError::PipePathPrefix)?;

    // The name must be a single segment: no separators, NULs, or `..`.
    if name.len() > MAX_PIPE_NAME_BYTES {
        return Err(HelperError::PipeNameTooLong.into());
    }
    if name.contains(['\\', '/', '\0']) || name.contains("..") {
        return Err(HelperError::PipeNameCharacters.into());
    }

    Ok(())
}

/// Checks whether a local Windows named pipe server already exists at
/// `pipe_path` without consuming a server instance or opening the pipe.
///
/// Mirrors Hyper-V's `CreateSerialNamedPipe` auto-detection: returns `Ok(true)`
/// when another process already serves the pipe (for example, a host agent that
/// exposes the guest serial port), and `Ok(false)` when no pipe exists yet so
/// the worker should create a new server atomically via `FILE_CREATE`.
pub fn named_pipe_exists(pipe_path: &Path) -> io::Result<bool> {
    validate_named_pipe_path(pipe_path)?;

    let wide = encode_wide_nul(pipe_path.as_os_str());
    // SAFETY: `wide` is a NUL-terminated UTF-16 pipe path. `NMPWAIT_NOWAIT`
    // makes this a probe that opens nothing and waits about 1 ms. A time-out of
    // `0` would instead wait for the server's default time-out, which the
    // server chooses and may make long.
    if unsafe { WaitNamedPipeW(wide.as_ptr(), NMPWAIT_NOWAIT) } != 0 {
        return Ok(true);
    }

    let err = io::Error::last_os_error();
    match err.raw_os_error().map(|c| c as u32) {
        Some(ERROR_FILE_NOT_FOUND) => Ok(false),
        // The name is owned by a pipe server: every instance is busy
        // (`ERROR_SEM_TIMEOUT`), or this caller may not connect
        // (`ERROR_ACCESS_DENIED`).
        Some(ERROR_SEM_TIMEOUT | ERROR_ACCESS_DENIED) => Ok(true),
        _ => Err(err),
    }
}

/// Converts a Win32 error code into an `HRESULT`, like the
/// `HRESULT_FROM_WIN32` macro does. A value that is already an `HRESULT` is
/// returned unchanged.
pub const fn hr_from_win32(code: u32) -> HRESULT {
    windows_result::HRESULT::from_win32(code).0
}

/// Maps an error to an `HRESULT`.
///
/// Walks the `source()` chain of `err` and stops at the first I/O error that
/// has a Win32 OS error code, returning its `HRESULT`, or that is
/// [`io::ErrorKind::InvalidInput`], returning `E_INVALIDARG`. Returns `E_FAIL`
/// when the chain has neither.
pub fn hr_from_error(err: &(dyn std::error::Error + 'static)) -> HRESULT {
    let mut cause = Some(err);
    while let Some(err) = cause {
        if let Some(io_err) = err.downcast_ref::<io::Error>() {
            if let Some(raw) = io_err.raw_os_error() {
                return hr_from_win32(raw as u32);
            }
            if io_err.kind() == io::ErrorKind::InvalidInput {
                return HR_INVALIDARG;
            }
        }
        cause = err.source();
    }
    HR_FAIL
}

/// Duplicates a borrowed Windows handle into an [`OwnedHandle`] in the current
/// process.
pub fn duplicate_handle_owned(source: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    source.try_clone_to_owned()
}

/// Duplicates a borrowed Windows handle into the current process and returns
/// the raw `HANDLE`.
///
/// The caller takes ownership of the returned raw `HANDLE` and is responsible
/// for closing it via `CloseHandle`.
pub fn duplicate_handle_raw(source: BorrowedHandle<'_>) -> io::Result<HANDLE> {
    Ok(duplicate_handle_owned(source)?.into_raw_handle() as HANDLE)
}

/// Duplicates a caller-supplied raw `HANDLE` into an [`OwnedHandle`].
///
/// # Safety
///
/// `raw` must be a valid Windows handle in the current process.
pub unsafe fn duplicate_raw_handle_owned(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(HelperError::InvalidHandle.into());
    }
    // SAFETY: Caller guarantees `raw` is a valid live handle for this call.
    let borrowed = unsafe { BorrowedHandle::borrow_raw(raw) };
    duplicate_handle_owned(borrowed)
}

/// Longest SID string accepted before it is spliced into SDDL text. Real SIDs
/// are far shorter: a domain user SID is about 50 characters.
const MAX_SID_STRING_LEN: usize = 128;

/// Validates that `sid` is a canonical SDDL SID string (`S-1-...`).
fn is_valid_sid_string(sid: &str) -> bool {
    sid.starts_with("S-1-")
        && sid.len() > 4
        && sid.len() <= MAX_SID_STRING_LEN
        && sid[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

/// Extracts the string SID (e.g., `S-1-5-83-1-...`) of the user represented by
/// `token`.
pub fn get_token_user_sid_string(token: BorrowedHandle<'_>) -> io::Result<String> {
    let sid_str = token_user_sid(token)?.to_string_sid();
    if !is_valid_sid_string(&sid_str) {
        return Err(HelperError::UnexpectedSidFormat.into());
    }
    Ok(sid_str)
}

/// Rejects an existing filesystem path if it is an NTFS symlink, junction, or
/// other reparse point, preventing symlink redirection attacks under `LocalSystem`.
///
/// This is a check-then-use guard: the caller uses the path afterwards, so a
/// link swapped in between is not caught. It is sound only when the parent
/// directory is writable by trusted principals alone. Code that cannot rely on
/// that opens a handle with [`open_no_final_reparse`] and checks the handle
/// instead. Only the final path component is inspected, so the caller must
/// trust the ancestors of `path`.
pub fn reject_reparse_point(path: &Path) -> io::Result<()> {
    // TODO: also reject reparse points in the ancestors of `path`, for example
    // by opening with `OBJ_DONT_REPARSE`, so callers do not have to trust every
    // ancestor directory.
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        // Path does not exist yet (or is inaccessible); not an existing reparse point.
        return Ok(());
    };

    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(HelperError::ReparsePoint(path.to_owned()).into());
    }

    Ok(())
}

/// What [`verify_opened`] requires an opened path to be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpectedFile {
    Directory,
    /// A regular file with no other hard links, so that writing it cannot
    /// change a file that is also reachable under another name.
    SingleLinkFile,
}

/// Opens `path` with `access` without following a reparse point at its final
/// component. `options` adds the create disposition and access flags. Check the
/// result with [`verify_opened`] before using it.
fn open_no_final_reparse(
    path: &Path,
    options: &mut std::fs::OpenOptions,
    flags: u32,
) -> io::Result<std::fs::File> {
    options
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | flags)
        .open(path)
}

/// Checks the object behind `file`, which [`open_no_final_reparse`] opened from
/// `path`. Because the check uses the handle, swapping a link in at `path`
/// afterwards cannot change what the caller then modifies.
fn verify_opened(file: &std::fs::File, path: &Path, expected: ExpectedFile) -> io::Result<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` is an open handle and `info` is a writable buffer of the
    // right type.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(HelperError::ReparsePoint(path.to_owned()).into());
    }
    let is_directory = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    match expected {
        ExpectedFile::Directory if !is_directory => Err(HelperError::UnexpectedFileType {
            path: path.to_owned(),
            expected: "directory",
        }
        .into()),
        ExpectedFile::SingleLinkFile if is_directory => Err(HelperError::UnexpectedFileType {
            path: path.to_owned(),
            expected: "file",
        }
        .into()),
        ExpectedFile::SingleLinkFile if info.nNumberOfLinks > 1 => {
            Err(HelperError::HardLinked(path.to_owned()).into())
        }
        _ => Ok(()),
    }
}

/// Builds the SDDL for a protected (`D:P`), inheritable DACL that grants full
/// access to `LocalSystem` and to `vm_sid`, or to `BUILTIN\Administrators` when
/// `vm_sid` is `None`.
///
/// `vm_sid` is spliced into the SDDL text, so it is validated first.
fn build_protected_directory_sddl(vm_sid: Option<&str>) -> io::Result<String> {
    match vm_sid {
        Some(sid) => {
            if !is_valid_sid_string(sid) {
                return Err(HelperError::InvalidVmSid.into());
            }
            Ok(format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;{sid})"))
        }
        None => Ok("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)".to_owned()),
    }
}

/// Atomically creates a new directory at `dir_path` with a protected DACL
/// (`D:P`) granting access only to `LocalSystem` and `vm_sid` (or
/// `BUILTIN\Administrators` when `vm_sid` is `None`).
///
/// Uses `CreateDirectoryW` with explicit `SECURITY_ATTRIBUTES` via
/// `pal::windows::security::create_directory_with_security`, avoiding any
/// create-then-ACL TOCTOU window and failing if the directory already exists.
pub fn create_protected_directory(dir_path: &Path, vm_sid: Option<&str>) -> io::Result<()> {
    let sddl = build_protected_directory_sddl(vm_sid)?;
    let sd: LocalSecurityDescriptor = sddl.parse()?;
    create_directory_with_security(dir_path, &sd)
}

/// Applies a protected DACL (`D:P`) to an existing directory so only
/// `LocalSystem` and `vm_sid` (or `BUILTIN\Administrators` when `vm_sid` is
/// `None`) can access it.
///
/// Fails without changes if `dir_path` is a reparse point or not a directory.
/// The check and the DACL change both go through one handle opened without
/// following a final reparse point, so a link swapped in at `dir_path` cannot
/// redirect the change.
pub fn set_protected_directory_dacl(dir_path: &Path, vm_sid: Option<&str>) -> io::Result<()> {
    let sddl = build_protected_directory_sddl(vm_sid)?;
    let sd: LocalSecurityDescriptor = sddl.parse()?;
    let dacl = dacl_of(&sd)?;

    let dir = open_no_final_reparse(
        dir_path,
        std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE),
        FILE_FLAG_BACKUP_SEMANTICS,
    )?;
    verify_opened(&dir, dir_path, ExpectedFile::Directory)?;

    // SAFETY: `dir` is an open handle with `WRITE_DAC`, and `dacl` remains
    // valid while `sd` is alive.
    let status = unsafe {
        SetSecurityInfo(
            dir.as_raw_handle() as HANDLE,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }

    Ok(())
}

/// Returns the DACL stored in `sd`. The pointer is valid only while `sd` is
/// alive.
fn dacl_of(sd: &LocalSecurityDescriptor) -> io::Result<*mut ACL> {
    let mut dacl_present = 0;
    let mut dacl_defaulted = 0;
    let mut dacl = ptr::null_mut();

    // SAFETY: `sd.as_ptr()` is a valid self-relative security descriptor owned by `sd`.
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(
            sd.as_ptr(),
            &mut dacl_present,
            &mut dacl,
            &mut dacl_defaulted,
        )
    };
    if got_dacl == 0 {
        return Err(io::Error::last_os_error());
    }
    if dacl_present == 0 {
        return Err(HelperError::NoDacl.into());
    }

    Ok(dacl)
}

/// A spawned worker child process and its owning Job Object (`KILL_ON_JOB_CLOSE`).
pub struct SpawnedProcess {
    /// The child process; closing the last handle does not terminate it.
    pub process_handle: OwnedHandle,
    /// The child's process ID.
    pub process_id: u32,
    /// The Job Object that contains the child. Dropping it kills the child and
    /// any process it spawned.
    pub job_handle: Job,
}

/// Process mitigations applied to every worker, as defense in depth.
///
/// The worker may load only Microsoft-signed images, matching the signature
/// check that [`open_worker_image`] makes on the worker image itself. The
/// test-only [`ALLOW_UNSIGNED_WORKER_ENV`] drops that policy so that tests can
/// launch unsigned mock workers.
fn worker_mitigation_policy() -> MitigationPolicy {
    let policy = MitigationPolicy::new()
        .heap_terminate(MitigationPolicyAction::AlwaysOn)
        .bottom_up_aslr(MitigationPolicyAction::AlwaysOn)
        .high_entropy_aslr(MitigationPolicyAction::AlwaysOn)
        .strict_handle_checks(MitigationPolicyAction::AlwaysOn)
        .extension_point_disable(MitigationPolicyAction::AlwaysOn)
        .image_load_no_remote(MitigationPolicyAction::AlwaysOn)
        .image_load_no_low_label(MitigationPolicyAction::AlwaysOn);
    if unsigned_worker_allowed() {
        policy
    } else {
        policy.block_non_microsoft_binaries(MitigationPolicyAction::AlwaysOn)
    }
}

/// Enables `privilege_name` on the current process token, best effort.
///
/// The result is deliberately not checked. If the privilege cannot be enabled,
/// `CreateProcessAsUserW` fails with `ERROR_PRIVILEGE_NOT_HELD`, and that error
/// reaches the caller of [`spawn_worker_process`].
fn enable_process_privilege(privilege_name: &str) {
    let Ok(token) =
        pal::windows::security::open_process_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)
    else {
        return;
    };

    let wide_name = encode_wide_nul(OsStr::new(privilege_name));
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: `wide_name` is a NUL-terminated UTF-16 privilege name.
    if unsafe { LookupPrivilegeValueW(ptr::null(), wide_name.as_ptr(), &mut luid) } == 0 {
        return;
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: `token` has `TOKEN_ADJUST_PRIVILEGES` and `tp` is valid.
    unsafe {
        AdjustTokenPrivileges(
            token.as_raw_handle() as HANDLE,
            0,
            &tp,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        );
    }
}

/// Duplicates `token` into a Primary token that `CreateProcessAsUserW` can use
/// to launch a process. The duplicate gets only the access
/// `CreateProcessAsUserW` documents as required.
fn duplicate_primary_token(token: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let mut primary_raw: HANDLE = ptr::null_mut();
    // SAFETY: Duplicating `token` into a Primary token for `CreateProcessAsUserW`.
    let dup_ok = unsafe {
        DuplicateTokenEx(
            token.as_raw_handle() as HANDLE,
            TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY,
            ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_raw,
        )
    };
    if dup_ok == 0 || primary_raw.is_null() {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `primary_raw` is a newly duplicated primary token owned exclusively here.
    Ok(unsafe { OwnedHandle::from_raw_handle(primary_raw) })
}

/// Duplicates `token` into a Primary token for launching the worker, first
/// enabling the two privileges that `CreateProcessAsUserW` requires.
fn primary_launch_token(token: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    // TODO: restore each privilege's previous state after the launch. These
    // adjustments currently stay in effect for the rest of the host process.
    enable_process_privilege("SeAssignPrimaryTokenPrivilege");
    enable_process_privilege("SeIncreaseQuotaPrivilege");
    duplicate_primary_token(token)
}

/// Spawns `exe_path` with `args` inside a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// Job Object using `pal::windows::process::Builder`, inheriting only `NUL`
/// (stdin/stdout) and `stderr` (typically a per-launch log file, so no
/// parent-side reader has to stay alive), with
/// [`ChildProcessPolicy::Disallow`] and defense-in-depth process mitigations.
///
/// When `worker_token` is `Some`, duplicates it to a Primary token and launches
/// via `CreateProcessAsUserW` under that token (e.g., Hyper-V's per-VM
/// `NT VIRTUAL MACHINE\<VM-GUID>` token).
pub fn spawn_worker_process(
    exe_path: &Path,
    args: &[&OsStr],
    current_dir: &Path,
    worker_token: Option<BorrowedHandle<'_>>,
    stderr: BorrowedHandle<'_>,
) -> io::Result<SpawnedProcess> {
    let job = Job::new()?;
    job.set_terminate_on_close()?;

    let primary_token = worker_token.map(primary_launch_token).transpose()?;

    // TODO: launch with `DETACHED_PROCESS` once `pal::windows::process::Builder`
    // supports it. Without it, a console-less host such as a Windows service
    // gives the worker a hidden console and its own `conhost.exe`.
    //
    // TODO: call `env_clear` and pass only the variables `openvmm.exe` needs.
    // The worker currently inherits the host environment, even when it runs
    // under a per-VM token.
    let mut builder = ProcessBuilder::from_args(exe_path, args);
    builder
        .current_directory(current_dir)
        .stdin(Stdio::Null)
        .stdout(Stdio::Null)
        .stderr(Stdio::Handle(stderr))
        .job(job.as_handle())
        .mitigation_policy(worker_mitigation_policy())
        .child_process_policy(ChildProcessPolicy::Disallow);
    if let Some(token) = &primary_token {
        builder.token(token.as_handle());
    }

    let process = builder.spawn()?;
    let process_id = process.id();

    Ok(SpawnedProcess {
        process_handle: process.into(),
        process_id,
        job_handle: job,
    })
}

/// Creates or opens the per-launch `openvmm.exe` stderr log file and truncates
/// it. The returned handle is inherited as the child's stderr; the parent
/// closes its copy right after spawning.
///
/// Fails if `path` is a reparse point, a directory, or a file with other hard
/// links. The file is checked through the opened handle before it is
/// truncated, so a link swapped in at `path` cannot redirect the write.
pub fn create_worker_stderr_log(path: &Path) -> io::Result<std::fs::File> {
    // TODO: cap the worker stderr log size, here or in `openvmm.exe`. A noisy
    // or misbehaving worker can currently fill the disk.

    // Gives a clear error for an existing link. The handle check below is what
    // actually guards the write.
    reject_reparse_point(path)?;
    let file = open_no_final_reparse(
        path,
        std::fs::OpenOptions::new().write(true).create(true),
        0,
    )?;
    verify_opened(&file, path, ExpectedFile::SingleLinkFile)?;
    file.set_len(0)?;
    Ok(file)
}

/// Returns whether `object` is signaled, without waiting. The handle needs
/// `SYNCHRONIZE` access.
pub fn is_signaled(object: BorrowedHandle<'_>) -> io::Result<bool> {
    wait_signaled(object, std::time::Duration::ZERO)
}

/// Waits up to `timeout` for `object` to be signaled and returns whether it
/// was. Blocks the calling thread. The handle needs `SYNCHRONIZE` access.
pub fn wait_signaled(object: BorrowedHandle<'_>, timeout: std::time::Duration) -> io::Result<bool> {
    // Clamp below `INFINITE` (`u32::MAX`) so a long timeout stays bounded.
    let timeout_ms =
        u32::try_from(timeout.as_millis()).map_or(u32::MAX - 1, |ms| ms.min(u32::MAX - 1));
    // SAFETY: `object` is a valid borrowed handle.
    match unsafe { WaitForSingleObject(object.as_raw_handle() as HANDLE, timeout_ms) } {
        WAIT_TIMEOUT => Ok(false),
        WAIT_OBJECT_0 => Ok(true),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Duplicates `source` into the current process with only `SYNCHRONIZE`
/// access, so the holder can wait on the object and do nothing else.
pub fn duplicate_handle_synchronize(source: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let mut target: HANDLE = ptr::null_mut();
    // SAFETY: `source` is a valid borrowed handle, the pseudo-handle of the
    // current process needs no closing, and `target` is valid output storage.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            source.as_raw_handle() as HANDLE,
            GetCurrentProcess(),
            &mut target,
            SYNCHRONIZE,
            0,
            0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `DuplicateHandle` succeeded, so `target` is a new handle that
    // this function owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(target.cast()) })
}

/// Returns `Ok(None)` if `process` is still running, or `Ok(Some(exit_code))`
/// once it has exited. The handle needs `SYNCHRONIZE` and
/// `PROCESS_QUERY_LIMITED_INFORMATION` access.
///
/// Checks whether the process is signaled instead of comparing the exit code
/// with `STILL_ACTIVE`, so a process that exits with code 259 is reported as
/// exited.
pub fn try_get_exit_code(process: BorrowedHandle<'_>) -> io::Result<Option<u32>> {
    if !is_signaled(process)? {
        return Ok(None);
    }
    let mut code: u32 = 0;
    // SAFETY: `process` is a valid borrowed process handle.
    if unsafe { GetExitCodeProcess(process.as_raw_handle() as HANDLE, &mut code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(code))
}

/// Encodes an `OsStr` as a NUL-terminated UTF-16 vector.
pub fn encode_wide_nul(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

mod signing;

#[cfg(test)]
mod tests;

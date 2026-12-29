// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for the Win32 helpers: HRESULT mapping, pipe paths, SIDs, protected
//! directories, reparse-point checks, worker image signatures, and worker
//! process launch.

use super::*;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Debug;
use std::io::Write as _;
use std::os::windows::ffi::OsStringExt as _;
use std::path::PathBuf;
use std::time::Duration;
use std::time::Instant;
use test_with_tracing::test;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
use windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW;
use windows_sys::Win32::Security::Authorization::SDDL_REVISION_1;
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use windows_sys::core::PWSTR;

// Values from the Windows documentation. They are written out here instead of
// reusing the code under test, so a regression cannot change them too.

/// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`.
const HR_FILE_NOT_FOUND: HRESULT = 0x8007_0002_u32 as HRESULT;

/// `HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)`.
const HR_ACCESS_DENIED: HRESULT = 0x8007_0005_u32 as HRESULT;

/// `TRUST_E_NOSIGNATURE`: the file has no signature.
const SPEC_TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;

/// `ERROR_SHARING_VIOLATION`.
const SPEC_ERROR_SHARING_VIOLATION: i32 = 32;

/// Prefix of every local named-pipe path.
const SPEC_PIPE_PREFIX: &str = r"\\.\pipe\";

/// SDDL for a protected DACL with inheritable full-access entries for
/// `LocalSystem` and `BUILTIN\Administrators`.
const SPEC_SDDL_SYSTEM_AND_ADMINS: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";

/// An unpaired UTF-16 surrogate, which no valid Unicode string contains.
const LONE_SURROGATE: u16 = 0xD800;

/// A SID shaped like an `NT VIRTUAL MACHINE\<GUID>` SID. It does not have to
/// name an existing account.
const TEST_VM_SID: &str = "S-1-5-83-1-1000000000-2000000000-3000000000-4000000000";

/// A SID that tries to close the SDDL entry and add an `Everyone` entry.
const INJECTING_SID: &str = "S-1-5-)(A;;GA;;;WD";

// Fragments of the errors that the code under test returns.
const ERR_PIPE_NOT_UTF8: &str = "not valid UTF-8";
const ERR_PIPE_PREFIX: &str = "must start with";
const ERR_PIPE_NAME: &str = "disallowed path characters";
const ERR_PIPE_TOO_LONG: &str = "too long";
const ERR_INVALID_SID: &str = "invalid VM SID string";
const ERR_INVALID_HANDLE: &str = "invalid Windows handle";
const ERR_REPARSE_POINT: &str = "refusing to operate on reparse point";

/// The wait that the test pipe server applies when a client waits for a free
/// instance without its own time-out.
const PIPE_DEFAULT_WAIT_MS: u32 = 5_000;

/// The longest that probing a busy pipe may take.
const PROBE_DEADLINE: Duration = Duration::from_secs(2);

// The deadline must be shorter than the wait it is meant to catch.
const _: () = assert!(PROBE_DEADLINE.as_millis() < PIPE_DEFAULT_WAIT_MS as u128);

/// How long a test waits for a child process to exit.
const CHILD_EXIT_TIMEOUT_MS: u32 = 10_000;

/// Exit codes from this value up are `NTSTATUS` crash codes, such as an access
/// violation, and not a code that the child chose.
const FIRST_CRASH_EXIT_CODE: u32 = 0x8000_0000;

/// `ping.exe` arguments that keep it running for about two minutes, far longer
/// than any test waits for it.
const LONG_PING_ARGS: [&str; 3] = ["-n", "120", "127.0.0.1"];

/// An option that the test harness rejects with a message on stderr.
const REJECTED_OPTION_NAME: &str = "invalid-option-for-stderr-test";

/// Asserts that `result` failed with an error of `kind`, and returns the error.
#[track_caller]
fn expect_error_kind<T: Debug>(result: io::Result<T>, kind: io::ErrorKind) -> io::Error {
    let err = result.expect_err("the operation should have failed");
    assert_eq!(err.kind(), kind, "unexpected error: {err}");
    err
}

/// Asserts that `result` failed with an error of `kind` whose message contains
/// `fragment`.
#[track_caller]
fn assert_io_error<T: Debug>(result: io::Result<T>, kind: io::ErrorKind, fragment: &str) {
    let err = expect_error_kind(result, kind);
    assert!(
        err.to_string().contains(fragment),
        "expected '{fragment}' in error: {err}"
    );
}

/// Asserts that `path` is rejected as a pipe path, with a message that
/// contains `fragment`.
#[track_caller]
fn assert_pipe_path_rejected(path: &Path, fragment: &str) {
    assert_io_error(
        validate_named_pipe_path(path),
        io::ErrorKind::InvalidInput,
        fragment,
    );
}

/// Returns the pipe path `\\.\pipe\<name>`.
fn pipe_path(name: &str) -> PathBuf {
    PathBuf::from(format!("{SPEC_PIPE_PREFIX}{name}"))
}

/// Returns a pipe path that no other test or process is likely to use.
fn unique_test_pipe_path(tag: &str) -> PathBuf {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).expect("random bytes");
    let suffix: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    pipe_path(&format!("ov-test-{tag}-{suffix}"))
}

/// Creates a single-instance byte-mode pipe server. `default_timeout_ms` is the
/// wait that `WaitNamedPipeW` applies when its own time-out is `0`.
fn create_test_pipe_server(pipe_path: &Path, default_timeout_ms: u32) -> OwnedHandle {
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_FIRST_PIPE_INSTANCE;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::CreateNamedPipeW;
    use windows_sys::Win32::System::Pipes::PIPE_READMODE_BYTE;
    use windows_sys::Win32::System::Pipes::PIPE_TYPE_BYTE;
    use windows_sys::Win32::System::Pipes::PIPE_WAIT;

    let wide = encode_wide_nul(pipe_path.as_os_str());
    // SAFETY: `wide` is a NUL-terminated pipe name, and the default security
    // attributes are requested with a null pointer.
    let server_raw = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            4096,
            4096,
            default_timeout_ms,
            ptr::null(),
        )
    };
    assert_ne!(server_raw, INVALID_HANDLE_VALUE);
    // SAFETY: `server_raw` is a newly created pipe handle owned by the caller.
    unsafe { OwnedHandle::from_raw_handle(server_raw) }
}

/// Returns the SID string of the user that runs this test process.
fn current_user_sid() -> String {
    let token = pal::windows::security::open_process_token(TOKEN_QUERY).expect("open token");
    get_token_user_sid_string(token.as_handle()).expect("token user SID")
}

/// Frees a buffer that a Win32 call allocated with `LocalAlloc`.
struct LocalAllocGuard(*mut core::ffi::c_void);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` came from `LocalAlloc` and is not freed
            // anywhere else.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// Reads the security descriptor of `path`. The returned guard frees it.
fn read_security_descriptor(path: &Path) -> LocalAllocGuard {
    let wide = encode_wide_nul(path.as_os_str());
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is a NUL-terminated path. On success, `descriptor`
    // receives a `LocalAlloc` buffer that the returned guard frees.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    assert_eq!(status, ERROR_SUCCESS, "cannot read the DACL of {path:?}");

    LocalAllocGuard(descriptor)
}

/// Converts the DACL in `descriptor` to SDDL text.
fn dacl_to_sddl(descriptor: &LocalAllocGuard) -> String {
    let mut sddl: PWSTR = ptr::null_mut();
    // SAFETY: `descriptor` holds a valid security descriptor. The guard made
    // below frees the string that the call allocates.
    let converted = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl,
            ptr::null_mut(),
        )
    };
    assert_ne!(converted, 0, "SDDL conversion failed");
    let _sddl_guard = LocalAllocGuard(sddl.cast());

    let mut len = 0;
    // SAFETY: the converted string is NUL-terminated UTF-16.
    while unsafe { *sddl.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `sddl` points to `len` valid UTF-16 units.
    let units = unsafe { std::slice::from_raw_parts(sddl, len) };

    String::from_utf16(units).expect("SDDL is valid UTF-16")
}

/// Reads the DACL of `path` back from the file system as SDDL text.
fn read_dacl_sddl(path: &Path) -> String {
    dacl_to_sddl(&read_security_descriptor(path))
}

/// Returns the distinct trustees of the access-control entries in `dacl`, in
/// SDDL notation. The trustee is the last field of each entry.
fn ace_trustees(dacl: &str) -> BTreeSet<&str> {
    dacl.split('(')
        .skip(1)
        .filter_map(|entry| entry.trim_end_matches(')').rsplit(';').next())
        .collect()
}

/// Asserts that `dacl` is protected from inheritance and grants access only to
/// `LocalSystem` and `other_trustee`.
#[track_caller]
fn assert_dacl_grants_only(dacl: &str, other_trustee: &str) {
    assert!(dacl.starts_with("D:P"), "DACL is not protected: {dacl}");
    assert_eq!(
        ace_trustees(dacl),
        BTreeSet::from(["SY", other_trustee]),
        "unexpected trustees: {dacl}"
    );
}

/// A path for a directory that a test locks the current user out of, inside a
/// temporary directory.
///
/// The cleanup of the temporary directory cannot list such a directory, so it
/// would leave it behind. The creator of a directory may always change its
/// DACL, so dropping this gives the current user access back first.
struct LockedDirFixture {
    path: PathBuf,
    _parent: tempfile::TempDir,
}

impl LockedDirFixture {
    fn new() -> Self {
        let parent = tempfile::tempdir().expect("tempdir");

        Self {
            path: parent.path().join("run"),
            _parent: parent,
        }
    }
}

impl Drop for LockedDirFixture {
    fn drop(&mut self) {
        // The directory does not exist if the test failed before creating it.
        let _ = set_protected_directory_dacl(&self.path, Some(&current_user_sid()));
    }
}

/// A directory junction, and the directory that it points to.
struct JunctionFixture {
    _dir: tempfile::TempDir,
    link: PathBuf,
    target: PathBuf,
}

/// Creates a junction to a new directory. Junctions need no privilege, unlike
/// symbolic links.
fn junction_fixture() -> JunctionFixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("target");
    std::fs::create_dir(&target).expect("create the junction target");
    let link = dir.path().join("link");

    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("run cmd.exe");
    assert!(status.success(), "mklink /J failed: {status}");

    JunctionFixture {
        _dir: dir,
        link,
        target,
    }
}

/// Waits up to `timeout_ms` for `process` to exit and returns whether it did.
fn wait_for_exit(process: BorrowedHandle<'_>, timeout_ms: u32) -> bool {
    // SAFETY: `process` is a valid process handle.
    let status = unsafe { WaitForSingleObject(process.as_raw_handle() as HANDLE, timeout_ms) };
    assert!(
        status == WAIT_OBJECT_0 || status == WAIT_TIMEOUT,
        "WaitForSingleObject failed: {status:#x}"
    );

    status == WAIT_OBJECT_0
}

/// Spawns `exe` with stderr going to a new log file at `log_path`. The parent's
/// copy of the log handle closes when this returns, as it does in production.
fn spawn_with_stderr_log(
    exe: &Path,
    args: &[&OsStr],
    current_dir: &Path,
    log_path: &Path,
) -> SpawnedProcess {
    let log = create_worker_stderr_log(log_path).expect("create stderr log");
    spawn_worker_process(exe, args, current_dir, None, log.as_handle()).expect("spawn child")
}

/// Spawns a `ping.exe` that keeps running until something stops it.
fn spawn_long_running_child(dir: &Path) -> SpawnedProcess {
    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot is set");
    let ping = PathBuf::from(system_root).join("System32").join("ping.exe");
    let args = LONG_PING_ARGS.map(OsStr::new);

    spawn_with_stderr_log(&ping, &args, dir, &dir.join("child-stderr.log"))
}

// Test: `hr_from_win32` converts Win32 error codes.
// Expected: Zero maps to `S_OK`. Other codes get the failure bit and the Win32
// facility, as `HRESULT_FROM_WIN32` does.
#[test]
fn hr_from_win32_applies_the_win32_facility() {
    assert_eq!(hr_from_win32(0), HR_OK);
    assert_eq!(hr_from_win32(ERROR_FILE_NOT_FOUND), HR_FILE_NOT_FOUND);
    assert_eq!(hr_from_win32(ERROR_ACCESS_DENIED), HR_ACCESS_DENIED);
}

// Test: `hr_from_win32` is given a value that is already an `HRESULT`.
// Expected: The value is returned unchanged, as `HRESULT_FROM_WIN32` does.
#[test]
fn hr_from_win32_passes_existing_hresults_through() {
    assert_eq!(hr_from_win32(HR_FAIL as u32), HR_FAIL);
}

/// An error that wraps an optional source, like the adapter's error enums.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct Layer {
    message: &'static str,
    #[source]
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Layer {
    fn wrap(message: &'static str, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self {
            message,
            source: Some(Box::new(source)),
        }
    }
}

// Test: `hr_from_error` is given an OS error that is wrapped in two error
// layers.
// Expected: The `HRESULT` of the OS error is returned.
#[test]
fn hr_from_error_finds_an_os_error_inside_source_layers() {
    let os_error = io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND as i32);
    let err = Layer::wrap(
        "starting the worker",
        Layer::wrap("opening the log", os_error),
    );

    assert_eq!(hr_from_error(&err), HR_FILE_NOT_FOUND);
}

// Test: `hr_from_error` is given a plain error and an I/O error that carries
// no OS error code.
// Expected: Both map to `E_FAIL`.
#[test]
fn hr_from_error_falls_back_to_e_fail_without_an_os_error() {
    let plain = Layer {
        message: "no OS error here",
        source: None,
    };
    let io_without_code = Layer::wrap("wrapper", io::Error::other("not an OS error"));

    assert_eq!(hr_from_error(&plain), HR_FAIL);
    assert_eq!(hr_from_error(&io_without_code), HR_FAIL);
}

// Test: `hr_from_error` is given a wrapped I/O error of kind `InvalidInput`
// that carries no OS error code, like the adapter's own validation errors.
// Expected: It maps to `E_INVALIDARG`, not `E_FAIL`.
#[test]
fn hr_from_error_maps_invalid_input_to_e_invalidarg() {
    let invalid = io::Error::new(io::ErrorKind::InvalidInput, "bad pipe name");
    let err = Layer::wrap("starting the worker", invalid);

    assert_eq!(hr_from_error(&err), HR_INVALIDARG);
}

// Test: Well-formed local pipe paths, including a mixed-case prefix and a name
// of exactly the length limit.
// Expected: All of them are accepted.
#[test]
fn well_formed_pipe_paths_are_accepted() {
    let accepted = [
        PathBuf::from(r"\\.\pipe\vm-com1"),
        PathBuf::from(r"\\.\PIPE\vm_com1.01"),
        pipe_path(&"a".repeat(MAX_PIPE_NAME_BYTES)),
    ];

    for path in &accepted {
        validate_named_pipe_path(path).unwrap_or_else(|err| panic!("rejected {path:?}: {err}"));
    }
}

// Test: Paths that are not in the local pipe namespace.
// Expected: Each one is rejected as `InvalidInput` because of its prefix.
#[test]
fn paths_outside_the_local_pipe_namespace_are_rejected() {
    let rejected = [
        "",
        "vm-com1",
        r"C:\Windows\System32\cmd.exe",
        r"\\server\pipe\vm-com1",
        r"\\?\pipe\vm-com1",
        r"\\.\mailslot\vm-com1",
        r"\\.\pipe",
        r"\\.\pipe\",
    ];

    for path in rejected {
        assert_pipe_path_rejected(Path::new(path), ERR_PIPE_PREFIX);
    }
}

// Test: Pipe names that are not one safe segment. Each one has a single
// fault: a backslash, a slash, a NUL, or `..`.
// Expected: Each one is rejected as `InvalidInput` for disallowed characters.
#[test]
fn pipe_names_that_are_not_one_safe_segment_are_rejected() {
    let rejected = [r"a\b", "a/b", "a\0b", ".."];

    for name in rejected {
        assert_pipe_path_rejected(&pipe_path(name), ERR_PIPE_NAME);
    }
}

// Test: A name one byte over the length limit, and a name of two-byte
// characters whose character count is under the limit but whose size is not.
// Expected: Both are rejected as too long, because the limit is in UTF-8
// bytes.
#[test]
fn pipe_name_over_the_length_limit_is_rejected() {
    let ascii = "a".repeat(MAX_PIPE_NAME_BYTES + 1);
    let two_byte_chars = "\u{e9}".repeat(MAX_PIPE_NAME_BYTES / 2 + 1);

    assert_pipe_path_rejected(&pipe_path(&ascii), ERR_PIPE_TOO_LONG);
    assert_pipe_path_rejected(&pipe_path(&two_byte_chars), ERR_PIPE_TOO_LONG);
}

// Test: A path that is not valid Unicode: a lone surrogate after the prefix.
// Expected: It is rejected as `InvalidInput` because it is not UTF-8.
#[test]
fn non_unicode_pipe_path_is_rejected() {
    let mut wide: Vec<u16> = SPEC_PIPE_PREFIX.encode_utf16().collect();
    wide.push(LONE_SURROGATE);
    let path = PathBuf::from(OsString::from_wide(&wide));

    assert_pipe_path_rejected(&path, ERR_PIPE_NOT_UTF8);
}

// Test: A path where a multi-byte character straddles the end of the
// 9-byte prefix, so the prefix length is not a character boundary.
// Expected: It is rejected for its prefix and does not panic on a bad slice.
#[test]
fn prefix_boundary_inside_a_multibyte_character_does_not_panic() {
    assert_pipe_path_rejected(Path::new("\\\\.\\pipe\u{e9}"), ERR_PIPE_PREFIX);
}

// Test: Probing a pipe before and after a server creates it.
// Expected: A missing pipe reports `false`. Once a server exists, the same
// pipe reports `true`.
#[test]
fn named_pipe_exists_reports_missing_and_active_pipes() {
    let pipe_path = unique_test_pipe_path("exists");
    assert!(!named_pipe_exists(&pipe_path).expect("probe a missing pipe"));

    let _server = create_test_pipe_server(&pipe_path, 0);

    assert!(named_pipe_exists(&pipe_path).expect("probe an active pipe"));
}

// Test: Probing a pipe whose only instance is already connected, on a server
// whose default wait is much longer than the probe deadline.
// Expected: The pipe is reported as existing, and the probe returns within the
// deadline instead of waiting for a free instance.
#[test]
fn named_pipe_exists_does_not_wait_for_a_busy_pipe() {
    let pipe_path = unique_test_pipe_path("busy");
    let _server = create_test_pipe_server(&pipe_path, PIPE_DEFAULT_WAIT_MS);
    // Connecting a client uses up the only instance.
    let _client = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&pipe_path)
        .expect("connect a client");

    let start = Instant::now();
    let exists = named_pipe_exists(&pipe_path).expect("probe a busy pipe");

    assert!(exists, "a busy pipe still exists");
    assert!(
        start.elapsed() < PROBE_DEADLINE,
        "probe took {:?}",
        start.elapsed()
    );
}

// Test: Probing a path that fails validation: a nested pipe name.
// Expected: The probe fails with the validation error. Probing it instead
// would report the pipe as missing.
#[test]
fn named_pipe_exists_rejects_an_invalid_path_before_probing() {
    let result = named_pipe_exists(&pipe_path(r"nested\name"));

    assert_io_error(result, io::ErrorKind::InvalidInput, ERR_PIPE_NAME);
}

// Test: Reading the user SID from this process's token.
// Expected: It equals the SID that `pal` reports for the same process.
#[test]
fn token_user_sid_matches_the_process_user_sid() {
    let expected = pal::windows::security::current_process_user_sid()
        .expect("process user SID")
        .to_string_sid();

    assert_eq!(current_user_sid(), expected);
}

// Test: SID strings of the shape that Windows produces, including one of
// exactly the length limit.
// Expected: All of them are accepted.
#[test]
fn canonical_sid_strings_are_accepted() {
    let longest = format!("S-1-{}", "1".repeat(MAX_SID_STRING_LEN - 4));
    let accepted = ["S-1-5-18", "S-1-5-32-544", TEST_VM_SID, longest.as_str()];

    for sid in accepted {
        assert!(is_valid_sid_string(sid), "rejected {sid:?}");
    }
}

// Test: SID strings that each have one fault: empty, only a prefix, lower
// case, another revision, a space, a letter, a newline, a non-ASCII character,
// an SDDL injection, and one byte over the length limit.
// Expected: Every one is rejected.
#[test]
fn malformed_sid_strings_are_rejected() {
    let too_long = format!("S-1-{}", "1".repeat(MAX_SID_STRING_LEN - 3));
    let rejected = [
        "",
        "S-1-",
        "s-1-5-18",
        "S-2-5-18",
        "S-1-5-21 1",
        "S-1-5-21-a",
        "S-1-5-18\n",
        "S-1-5-\u{e9}",
        INJECTING_SID,
        too_long.as_str(),
    ];

    for sid in rejected {
        assert!(!is_valid_sid_string(sid), "accepted {sid:?}");
    }
}

// Test: Duplicating a null handle and `INVALID_HANDLE_VALUE`.
// Expected: Both are rejected as `InvalidInput` before the handle is used.
#[test]
fn duplicating_a_null_or_invalid_handle_is_rejected() {
    for raw in [ptr::null_mut(), INVALID_HANDLE_VALUE] {
        // SAFETY: the function rejects these two values without using them.
        let result = unsafe { duplicate_raw_handle_owned(raw) };

        assert_io_error(result, io::ErrorKind::InvalidInput, ERR_INVALID_HANDLE);
    }
}

// Test: Duplicating a token handle from its raw value, then closing the
// original.
// Expected: The duplicate still identifies the same user.
#[test]
fn duplicated_raw_handle_outlives_the_original() {
    let token = pal::windows::security::open_process_token(TOKEN_QUERY).expect("open token");
    // SAFETY: `token` is a valid handle that stays open during the call.
    let duplicate = unsafe { duplicate_raw_handle_owned(token.as_raw_handle() as HANDLE) }
        .expect("duplicate the token");
    drop(token);

    let sid = get_token_user_sid_string(duplicate.as_handle()).expect("token user SID");

    assert_eq!(sid, current_user_sid());
}

// Test: `duplicate_handle_raw` duplicates a token handle, and the caller takes
// ownership of the raw result.
// Expected: The result is a different handle value that still identifies the
// same user after the original is closed.
#[test]
fn duplicate_handle_raw_hands_ownership_to_the_caller() {
    let token = pal::windows::security::open_process_token(TOKEN_QUERY).expect("open token");
    let raw = duplicate_handle_raw(token.as_handle()).expect("duplicate the token");
    // SAFETY: `duplicate_handle_raw` returns a new handle that only the caller
    // owns.
    let duplicate = unsafe { OwnedHandle::from_raw_handle(raw) };
    assert_ne!(duplicate.as_raw_handle(), token.as_raw_handle());
    drop(token);

    let sid = get_token_user_sid_string(duplicate.as_handle()).expect("token user SID");

    assert_eq!(sid, current_user_sid());
}

// Test: Building the SDDL without a VM SID.
// Expected: The result is the protected DACL for `LocalSystem` and
// `BUILTIN\Administrators`.
#[test]
fn sddl_without_a_vm_sid_grants_system_and_administrators() {
    let sddl = build_protected_directory_sddl(None).expect("build SDDL");

    assert_eq!(sddl, SPEC_SDDL_SYSTEM_AND_ADMINS);
}

// Test: Building the SDDL with a VM SID.
// Expected: The result is the protected DACL for `LocalSystem` and that SID.
#[test]
fn sddl_with_a_vm_sid_grants_system_and_that_sid() {
    let sddl = build_protected_directory_sddl(Some(TEST_VM_SID)).expect("build SDDL");

    assert_eq!(
        sddl,
        format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;{TEST_VM_SID})")
    );
}

// Test: Creating a protected directory for a VM SID, then reading its DACL
// back from the file system.
// Expected: The DACL is protected and grants access only to `LocalSystem` and
// the VM SID.
#[test]
fn create_protected_directory_grants_only_system_and_the_vm_sid() {
    let fixture = LockedDirFixture::new();

    create_protected_directory(&fixture.path, Some(TEST_VM_SID)).expect("create directory");

    assert_dacl_grants_only(&read_dacl_sddl(&fixture.path), TEST_VM_SID);
}

// Test: Creating a protected directory without a VM SID, then reading its
// DACL back from the file system.
// Expected: The DACL is protected and grants access only to `LocalSystem` and
// `BUILTIN\Administrators`.
#[test]
fn create_protected_directory_without_a_vm_sid_grants_system_and_administrators() {
    let fixture = LockedDirFixture::new();

    create_protected_directory(&fixture.path, None).expect("create directory");

    assert_dacl_grants_only(&read_dacl_sddl(&fixture.path), "BA");
}

// Test: Creating a file in a protected directory that was created for the
// current user.
// Expected: The file inherits access for `LocalSystem` and the current user
// only, so the entries of the directory are inheritable.
#[test]
fn files_in_a_protected_directory_inherit_only_its_entries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let user_sid = current_user_sid();
    let run_dir = dir.path().join("run");
    create_protected_directory(&run_dir, Some(&user_sid)).expect("create directory");
    let file = run_dir.join("worker.log");
    std::fs::write(&file, "log").expect("create a file in the directory");

    let dacl = read_dacl_sddl(&file);

    assert_eq!(
        ace_trustees(&dacl),
        BTreeSet::from(["SY", user_sid.as_str()]),
        "unexpected trustees: {dacl}"
    );
}

// Test: Creating a protected directory where a directory already exists.
// Expected: It fails with `AlreadyExists` and leaves the DACL of the existing
// directory as it was.
#[test]
fn create_protected_directory_fails_if_the_directory_exists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dacl_before = read_dacl_sddl(dir.path());

    let result = create_protected_directory(dir.path(), Some(TEST_VM_SID));

    expect_error_kind(result, io::ErrorKind::AlreadyExists);
    assert_eq!(read_dacl_sddl(dir.path()), dacl_before);
}

// Test: Creating a protected directory for a SID that tries to inject an
// `Everyone` entry into the SDDL.
// Expected: It fails with `InvalidInput` and creates no directory.
#[test]
fn create_protected_directory_rejects_a_malformed_sid_and_creates_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("run");

    let result = create_protected_directory(&target, Some(INJECTING_SID));

    assert_io_error(result, io::ErrorKind::InvalidInput, ERR_INVALID_SID);
    assert!(!target.exists(), "a directory was created for a bad SID");
}

// Test: Applying a protected DACL to an existing directory that inherits its
// access from its parent.
// Expected: The inherited entries are gone. The DACL is protected and grants
// access only to `LocalSystem` and the VM SID.
#[test]
fn set_protected_directory_dacl_replaces_inherited_access() {
    let fixture = LockedDirFixture::new();
    std::fs::create_dir(&fixture.path).expect("create directory");
    let before = read_dacl_sddl(&fixture.path);
    assert!(
        !before.starts_with("D:P"),
        "the test needs an unprotected DACL"
    );

    set_protected_directory_dacl(&fixture.path, Some(TEST_VM_SID)).expect("set DACL");

    assert_dacl_grants_only(&read_dacl_sddl(&fixture.path), TEST_VM_SID);
}

// Test: Applying a protected DACL for a SID that tries to inject an `Everyone`
// entry into the SDDL.
// Expected: It fails with `InvalidInput` and leaves the DACL as it was.
#[test]
fn set_protected_directory_dacl_rejects_a_malformed_sid_and_changes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dacl_before = read_dacl_sddl(dir.path());

    let result = set_protected_directory_dacl(dir.path(), Some(INJECTING_SID));

    assert_io_error(result, io::ErrorKind::InvalidInput, ERR_INVALID_SID);
    assert_eq!(read_dacl_sddl(dir.path()), dacl_before);
}

// Test: Applying a protected DACL to a directory that does not exist.
// Expected: The Win32 status is returned as an OS error for a missing file.
#[test]
fn set_protected_directory_dacl_reports_a_missing_directory() {
    let dir = tempfile::tempdir().expect("tempdir");

    let result = set_protected_directory_dacl(&dir.path().join("missing"), Some(TEST_VM_SID));

    let err = expect_error_kind(result, io::ErrorKind::NotFound);
    assert_eq!(err.raw_os_error(), Some(ERROR_FILE_NOT_FOUND as i32));
}

// Test: `reject_reparse_point` is given a directory junction.
// Expected: It fails with `PermissionDenied` and names the reparse point.
#[test]
fn reject_reparse_point_rejects_a_junction() {
    let fixture = junction_fixture();

    let result = reject_reparse_point(&fixture.link);

    assert_io_error(result, io::ErrorKind::PermissionDenied, ERR_REPARSE_POINT);
}

// Test: `reject_reparse_point` is given a directory, a regular file, and a
// path that does not exist.
// Expected: All of them are accepted.
#[test]
fn reject_reparse_point_accepts_ordinary_and_missing_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("file.txt");
    std::fs::write(&file, "content").expect("write file");

    reject_reparse_point(dir.path()).expect("a directory");
    reject_reparse_point(&file).expect("a regular file");
    reject_reparse_point(&dir.path().join("missing")).expect("a missing path");
}

// Test: Applying a protected DACL through a junction.
// Expected: It fails as a reparse point, and the DACL of the junction target
// is unchanged.
#[test]
fn set_protected_directory_dacl_does_not_follow_a_junction() {
    let fixture = junction_fixture();
    let dacl_before = read_dacl_sddl(&fixture.target);

    let result = set_protected_directory_dacl(&fixture.link, Some(TEST_VM_SID));

    assert_io_error(result, io::ErrorKind::PermissionDenied, ERR_REPARSE_POINT);
    assert_eq!(read_dacl_sddl(&fixture.target), dacl_before);
}

// Test: Creating a protected directory where an attacker already placed a
// junction.
// Expected: It fails with `AlreadyExists` instead of following the junction,
// and the DACL of the junction target is unchanged.
#[test]
fn create_protected_directory_does_not_follow_a_junction() {
    let fixture = junction_fixture();
    let dacl_before = read_dacl_sddl(&fixture.target);

    let result = create_protected_directory(&fixture.link, Some(TEST_VM_SID));

    expect_error_kind(result, io::ErrorKind::AlreadyExists);
    assert_eq!(read_dacl_sddl(&fixture.target), dacl_before);
}

// Test: Creating the worker stderr log at a path that is a junction.
// Expected: It fails as a reparse point, before any attempt to open the path.
#[test]
fn create_worker_stderr_log_rejects_a_junction() {
    let fixture = junction_fixture();

    let result = create_worker_stderr_log(&fixture.link);

    assert_io_error(result, io::ErrorKind::PermissionDenied, ERR_REPARSE_POINT);
}

// Test: Creating the worker stderr log over a log from an earlier launch.
// Expected: The old content is truncated, and the returned file is writable.
#[test]
fn create_worker_stderr_log_truncates_an_existing_log() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log_path = dir.path().join("worker.log");
    std::fs::write(&log_path, "output of an earlier launch").expect("seed log");

    let mut log = create_worker_stderr_log(&log_path).expect("create log");
    assert_eq!(std::fs::metadata(&log_path).expect("metadata").len(), 0);
    log.write_all(b"new")
        .expect("write through the returned file");
    drop(log);

    assert_eq!(std::fs::read_to_string(&log_path).expect("read log"), "new");
}

// Test: Creating the worker stderr log at a path that is a hard link to
// another file.
// Expected: It fails with `PermissionDenied`, and the linked file keeps its
// content instead of being truncated.
#[test]
fn create_worker_stderr_log_rejects_a_hard_linked_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let victim = dir.path().join("victim.txt");
    std::fs::write(&victim, "keep me").expect("seed victim");
    let log_path = dir.path().join("worker.log");
    std::fs::hard_link(&victim, &log_path).expect("create hard link");

    let result = create_worker_stderr_log(&log_path);

    assert_io_error(result, io::ErrorKind::PermissionDenied, "hard links");
    assert_eq!(
        std::fs::read_to_string(&victim).expect("read victim"),
        "keep me"
    );
}

// Test: Applying a protected DACL to a path that is a regular file.
// Expected: It fails with `PermissionDenied` and leaves the file's DACL
// unchanged.
#[test]
fn set_protected_directory_dacl_rejects_a_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("file.txt");
    std::fs::write(&file, "x").expect("create file");
    let dacl_before = read_dacl_sddl(&file);

    let result = set_protected_directory_dacl(&file, Some(TEST_VM_SID));

    assert_io_error(result, io::ErrorKind::PermissionDenied, "not a directory");
    assert_eq!(read_dacl_sddl(&file), dacl_before);
}

// Test: Encoding an empty string, ASCII text, and a character outside the
// Basic Multilingual Plane.
// Expected: The UTF-16 units are followed by one NUL terminator, and the wide
// character becomes a surrogate pair.
#[test]
fn encode_wide_nul_appends_a_terminator() {
    let encode = |s: &str| encode_wide_nul(OsStr::new(s));

    assert_eq!(encode(""), [0]);
    assert_eq!(encode("ab"), [0x61, 0x62, 0]);
    assert_eq!(encode("\u{1F600}"), [0xD83D, 0xDE00, 0]);
}

// Test: Launching this test binary with an option it rejects. It runs in a
// protected run directory, and its stderr goes to a log file that the parent
// closes after the spawn.
// Expected: The child exits with a non-zero code that is not a crash code, and
// its error message is in the log file.
#[test]
fn worker_stderr_goes_to_the_log_file_and_its_exit_code_is_reported() {
    let dir = tempfile::tempdir().expect("tempdir");
    let run_dir = dir.path().join("run");
    create_protected_directory(&run_dir, Some(&current_user_sid())).expect("create run dir");
    let log_path = dir.path().join("worker-stderr.log");
    let option = format!("--{REJECTED_OPTION_NAME}");
    let exe = std::env::current_exe().expect("current_exe");

    let spawned = spawn_with_stderr_log(&exe, &[OsStr::new(&option)], &run_dir, &log_path);

    let process = spawned.process_handle.as_handle();
    assert!(
        wait_for_exit(process, CHILD_EXIT_TIMEOUT_MS),
        "child did not exit"
    );
    let exit_code = try_get_exit_code(process)
        .expect("query exit code")
        .expect("the child has exited");
    assert!(
        (1..FIRST_CRASH_EXIT_CODE).contains(&exit_code),
        "exit code {exit_code:#x}"
    );
    let log = std::fs::read_to_string(&log_path).expect("read stderr log");
    assert!(
        log.contains(REJECTED_OPTION_NAME),
        "unexpected stderr: {log:?}"
    );
}

// Test: A child exits with code 259, the value of `STILL_ACTIVE`.
// Expected: `try_get_exit_code` reports that exit code instead of reporting
// the child as still running.
#[test]
fn exit_code_259_is_reported_as_exited() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cmd = system32_binary("cmd.exe");
    let args = ["/C", "exit 259"].map(OsStr::new);

    let spawned = spawn_with_stderr_log(&cmd, &args, dir.path(), &dir.path().join("stderr.log"));

    let process = spawned.process_handle.as_handle();
    assert!(
        wait_for_exit(process, CHILD_EXIT_TIMEOUT_MS),
        "child did not exit"
    );
    assert_eq!(
        try_get_exit_code(process).expect("query exit code"),
        Some(259)
    );
}

// Test: Spawning an executable that does not exist.
// Expected: The spawn fails with `NotFound`.
#[test]
fn spawning_a_missing_executable_fails_with_not_found() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log = create_worker_stderr_log(&dir.path().join("stderr.log")).expect("create log");

    let result = spawn_worker_process(
        &dir.path().join("missing.exe"),
        &[],
        dir.path(),
        None,
        log.as_handle(),
    );

    let err = result.err().expect("the spawn should fail");
    assert_eq!(
        err.kind(),
        io::ErrorKind::NotFound,
        "unexpected error: {err}"
    );
}

// Test: Dropping the job handle while a long-running child is alive.
// Expected: The child is alive before the drop and exits soon after it,
// because the job kills its processes when its last handle closes.
#[test]
fn dropping_the_job_kills_the_worker_process() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spawned = spawn_long_running_child(dir.path());
    let process = spawned.process_handle;
    let exit_code = try_get_exit_code(process.as_handle()).expect("query exit code");
    assert_eq!(exit_code, None, "the child exited before its job closed");

    drop(spawned.job_handle);

    assert!(
        wait_for_exit(process.as_handle(), CHILD_EXIT_TIMEOUT_MS),
        "child outlived its job"
    );
}

/// Returns the path of an in-box Windows binary. In-box binaries are signed
/// through a system catalog rather than an embedded signature.
fn system32_binary(name: &str) -> PathBuf {
    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot is set");
    PathBuf::from(system_root).join("System32").join(name)
}

// Test: Checking the signature of an in-box, catalog-signed Windows binary.
// Expected: The check passes through the catalog fallback.
#[test]
fn catalog_signed_windows_binary_is_trusted() {
    let path = system32_binary("cmd.exe");
    let file = std::fs::File::open(&path).expect("open cmd.exe");

    signing::verify_image_signature(&file, &path).expect("cmd.exe should be trusted");
}

// Test: Checking the signature of a Microsoft product binary, whose embedded
// signature chains to Microsoft Root Certificate Authority 2011 (ESRP) rather
// than to a Windows root. Uses the first installed product binary found, and
// skips when none is installed.
// Expected: The check passes.
#[test]
fn product_signed_microsoft_binary_is_trusted() {
    let program_files = |var: &str| std::env::var_os(var).map(PathBuf::from);
    let candidates = [
        program_files("ProgramFiles").map(|p| p.join(r"PowerShell\7\pwsh.exe")),
        program_files("ProgramFiles(x86)")
            .map(|p| p.join(r"Microsoft\Edge\Application\msedge.exe")),
        program_files("ProgramFiles").map(|p| p.join(r"Microsoft VS Code\Code.exe")),
    ];
    let Some(path) = candidates.into_iter().flatten().find(|p| p.is_file()) else {
        eprintln!("no Microsoft product binary installed; skipping");
        return;
    };
    let file = std::fs::File::open(&path).expect("open product binary");

    signing::verify_image_signature(&file, &path)
        .unwrap_or_else(|err| panic!("{} should be trusted: {err}", path.display()));
}

// Test: Checking the signature of this unsigned test executable.
// Expected: The check fails with `TRUST_E_NOSIGNATURE`, which the host sees as
// the HRESULT.
#[test]
fn unsigned_image_is_rejected_with_no_signature() {
    let path = std::env::current_exe().expect("current_exe");
    let file = std::fs::File::open(&path).expect("open test executable");

    let err = signing::verify_image_signature(&file, &path)
        .expect_err("an unsigned image should be rejected");

    assert_eq!(err.raw_os_error(), Some(SPEC_TRUST_E_NOSIGNATURE), "{err}");
    assert_eq!(hr_from_error(&err), SPEC_TRUST_E_NOSIGNATURE);
}

// Test: Opening a file for writing while `open_worker_image` holds it, and
// renaming it.
// Expected: Both fail with a sharing violation, so the checked image cannot
// change before the launch.
#[test]
fn open_worker_image_blocks_writes_and_renames() {
    let dir = tempfile::tempdir().expect("tempdir");
    let image = dir.path().join("image.exe");
    // Catalogs match by hash, so the copy is still trusted.
    std::fs::copy(system32_binary("cmd.exe"), &image).expect("copy cmd.exe");
    let _held = open_worker_image(&image).expect("open image");

    let write = std::fs::OpenOptions::new().write(true).open(&image);
    assert_eq!(
        write.err().and_then(|e| e.raw_os_error()),
        Some(SPEC_ERROR_SHARING_VIOLATION)
    );
    let rename = std::fs::rename(&image, dir.path().join("moved.exe"));
    assert_eq!(
        rename.err().and_then(|e| e.raw_os_error()),
        Some(SPEC_ERROR_SHARING_VIOLATION)
    );
}

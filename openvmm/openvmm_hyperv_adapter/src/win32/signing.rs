// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Signature checks for the `openvmm.exe` worker image.
//!
//! The adapter runs as `LocalSystem` inside `vmms.exe` and `vmcompute.exe` and
//! launches whatever image `OpenVmmPath` names. Before each launch it requires
//! that image to carry a valid Authenticode signature, embedded or in an
//! installed catalog, whose chain ends at a Microsoft root: a Windows root, or
//! the Microsoft Root Certificate Authority 2011 that Microsoft product
//! (ESRP) signing uses. A Microsoft test root is accepted only while the
//! system has test signing turned on.

// UNSAFETY: Calling WinTrust, catalog, certificate chain policy, and
// `NtQuerySystemInformation` APIs.
#![expect(unsafe_code)]

use super::encode_wide_nul;
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::io::Seek as _;
use std::io::SeekFrom;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::path::Path;
use std::ptr;
use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Wdk::System::SystemInformation::SystemCodeIntegrityInformation;
use windows_sys::Win32::Foundation::CERT_E_UNTRUSTEDROOT;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::TRUST_E_FAIL;
use windows_sys::Win32::Foundation::TRUST_E_NOSIGNATURE;
use windows_sys::Win32::Security::Cryptography::CERT_CHAIN_CONTEXT;
use windows_sys::Win32::Security::Cryptography::CERT_CHAIN_POLICY_MICROSOFT_ROOT;
use windows_sys::Win32::Security::Cryptography::CERT_CHAIN_POLICY_PARA;
use windows_sys::Win32::Security::Cryptography::CERT_CHAIN_POLICY_STATUS;
use windows_sys::Win32::Security::Cryptography::Catalog::CATALOG_INFO;
use windows_sys::Win32::Security::Cryptography::Catalog::CryptCATAdminAcquireContext2;
use windows_sys::Win32::Security::Cryptography::Catalog::CryptCATAdminCalcHashFromFileHandle2;
use windows_sys::Win32::Security::Cryptography::Catalog::CryptCATAdminEnumCatalogFromHash;
use windows_sys::Win32::Security::Cryptography::Catalog::CryptCATAdminReleaseCatalogContext;
use windows_sys::Win32::Security::Cryptography::Catalog::CryptCATAdminReleaseContext;
use windows_sys::Win32::Security::Cryptography::Catalog::CryptCATCatalogInfoFromContext;
use windows_sys::Win32::Security::Cryptography::CertVerifyCertificateChainPolicy;
use windows_sys::Win32::Security::Cryptography::MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG;
use windows_sys::Win32::Security::Cryptography::MICROSOFT_ROOT_CERT_CHAIN_POLICY_ENABLE_TEST_ROOT_FLAG;
use windows_sys::Win32::Security::WinTrust::WINTRUST_ACTION_GENERIC_VERIFY_V2;
use windows_sys::Win32::Security::WinTrust::WINTRUST_CATALOG_INFO;
use windows_sys::Win32::Security::WinTrust::WINTRUST_DATA;
use windows_sys::Win32::Security::WinTrust::WINTRUST_DATA_0;
use windows_sys::Win32::Security::WinTrust::WINTRUST_FILE_INFO;
use windows_sys::Win32::Security::WinTrust::WTD_CACHE_ONLY_URL_RETRIEVAL;
use windows_sys::Win32::Security::WinTrust::WTD_CHOICE_CATALOG;
use windows_sys::Win32::Security::WinTrust::WTD_CHOICE_FILE;
use windows_sys::Win32::Security::WinTrust::WTD_REVOCATION_CHECK_NONE;
use windows_sys::Win32::Security::WinTrust::WTD_REVOKE_NONE;
use windows_sys::Win32::Security::WinTrust::WTD_STATEACTION_CLOSE;
use windows_sys::Win32::Security::WinTrust::WTD_STATEACTION_VERIFY;
use windows_sys::Win32::Security::WinTrust::WTD_UI_NONE;
use windows_sys::Win32::Security::WinTrust::WTHelperGetProvSignerFromChain;
use windows_sys::Win32::Security::WinTrust::WTHelperProvDataFromStateData;
use windows_sys::Win32::Security::WinTrust::WinVerifyTrust;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::System::WindowsProgramming::SYSTEM_CODEINTEGRITY_INFORMATION;

/// `CODEINTEGRITY_OPTION_TESTSIGN` from `ntddk.h`: code integrity accepts
/// test-signed images.
const CODEINTEGRITY_OPTION_TESTSIGN: u32 = 0x2;

/// Test only: in a build with debug assertions, setting this environment
/// variable to `1` in the host process lets the adapter launch an unsigned
/// worker image and lets the worker load non-Microsoft images. Builds without
/// debug assertions, such as `hyperv-adapter-release`, ignore it.
pub const ALLOW_UNSIGNED_WORKER_ENV: &str = "OPENVMM_HYPERV_ADAPTER_ALLOW_UNSIGNED_WORKER";

/// Returns whether [`ALLOW_UNSIGNED_WORKER_ENV`] turns off the worker signing
/// checks. Always `false` without debug assertions.
pub fn unsigned_worker_allowed() -> bool {
    cfg!(debug_assertions)
        && std::env::var_os(ALLOW_UNSIGNED_WORKER_ENV).is_some_and(|value| value == "1")
}

/// Opens the worker image at `path` and, unless [`unsigned_worker_allowed`],
/// checks its signature with [`verify_image_signature`].
///
/// Keep the returned file open until the worker process has been created. It
/// denies write and delete sharing, so nobody can modify, replace, or rename the
/// image between the check and the launch.
pub fn open_worker_image(path: &Path) -> io::Result<File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)?;
    if !unsigned_worker_allowed() {
        verify_image_signature(&file, path)?;
    }
    Ok(file)
}

/// Checks that `file`, opened from `path`, has a valid Authenticode signature
/// (embedded, or in an installed catalog) that chains to a Microsoft Windows
/// or product root. A Microsoft test root also passes while test signing is
/// on.
///
/// On failure, the error carries the WinTrust or certificate `HRESULT`, such
/// as `TRUST_E_NOSIGNATURE` or `CERT_E_UNTRUSTEDROOT`.
pub fn verify_image_signature(file: &File, path: &Path) -> io::Result<()> {
    let wide_path = encode_wide_nul(path.as_os_str());
    let allow_test_root = test_signing_enabled();
    match verify_embedded(file, &wide_path, allow_test_root) {
        Err(err) if err.raw_os_error() == Some(TRUST_E_NOSIGNATURE) => {
            verify_catalog(file, &wide_path, allow_test_root)
        }
        result => result,
    }
}

/// Returns whether code integrity currently accepts test-signed images.
fn test_signing_enabled() -> bool {
    let mut info = SYSTEM_CODEINTEGRITY_INFORMATION {
        Length: size_of::<SYSTEM_CODEINTEGRITY_INFORMATION>() as u32,
        CodeIntegrityOptions: 0,
    };
    // SAFETY: `info` is a writable `SYSTEM_CODEINTEGRITY_INFORMATION` whose
    // `Length` is set, as this information class requires.
    let status = unsafe {
        NtQuerySystemInformation(
            SystemCodeIntegrityInformation,
            ptr::from_mut(&mut info).cast(),
            size_of::<SYSTEM_CODEINTEGRITY_INFORMATION>() as u32,
            ptr::null_mut(),
        )
    };
    status >= 0 && info.CodeIntegrityOptions & CODEINTEGRITY_OPTION_TESTSIGN != 0
}

fn trust_error(hr: i32) -> io::Error {
    io::Error::from_raw_os_error(hr)
}

fn rewind(mut file: &File) -> io::Result<()> {
    file.seek(SeekFrom::Start(0)).map(drop)
}

/// Verifies a signature embedded in the image.
fn verify_embedded(file: &File, wide_path: &[u16], allow_test_root: bool) -> io::Result<()> {
    rewind(file)?;
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide_path.as_ptr(),
        hFile: file.as_raw_handle(),
        pgKnownSubject: ptr::null_mut(),
    };
    let mut data = new_trust_data(
        WTD_CHOICE_FILE,
        WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
    );
    verify_trust(&mut data, allow_test_root)
}

/// Verifies the image against the system catalog that lists its hash. Tries
/// SHA-256 catalogs first, then SHA-1 ones. Returns `TRUST_E_NOSIGNATURE` when
/// no catalog lists the image.
fn verify_catalog(file: &File, wide_path: &[u16], allow_test_root: bool) -> io::Result<()> {
    for algorithm in [Some("SHA256"), None] {
        let admin = CatalogAdmin::acquire(algorithm)?;
        let mut hash = admin.hash_file(file)?;
        let Some(catalog) = admin.find_catalog(&hash) else {
            continue;
        };
        let catalog_path = catalog.path()?;
        let member_tag = encode_wide_nul(OsStr::new(
            &hash.iter().map(|b| format!("{b:02X}")).collect::<String>(),
        ));
        let mut catalog_info = WINTRUST_CATALOG_INFO {
            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
            pcwszCatalogFilePath: catalog_path.wszCatalogFile.as_ptr(),
            pcwszMemberTag: member_tag.as_ptr(),
            pcwszMemberFilePath: wide_path.as_ptr(),
            hMemberFile: file.as_raw_handle(),
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: hash.len() as u32,
            hCatAdmin: admin.0,
            ..Default::default()
        };
        rewind(file)?;
        let mut data = new_trust_data(
            WTD_CHOICE_CATALOG,
            WINTRUST_DATA_0 {
                pCatalog: &mut catalog_info,
            },
        );
        return verify_trust(&mut data, allow_test_root);
    }
    Err(trust_error(TRUST_E_NOSIGNATURE))
}

/// Builds `WINTRUST_DATA` for a check with no UI, no revocation check, and no
/// network access.
fn new_trust_data(union_choice: u32, subject: WINTRUST_DATA_0) -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: union_choice,
        Anonymous: subject,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    }
}

/// Runs `WinVerifyTrust` on `data`, then requires the signer's chain to end at
/// a Microsoft root.
fn verify_trust(data: &mut WINTRUST_DATA, allow_test_root: bool) -> io::Result<()> {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    // SAFETY: `data` and the subject it points to are valid for the call.
    let status = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            ptr::from_mut(data).cast(),
        )
    };
    // The Microsoft test roots are not in the trusted root store on most test
    // machines. The chain policy below recognizes them by key instead.
    let result = if status == 0 || (allow_test_root && status == CERT_E_UNTRUSTEDROOT) {
        check_microsoft_root(data.hWVTStateData, allow_test_root)
    } else {
        Err(trust_error(status))
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: Releases the state data that the verify call allocated. A
    // close is required after every `WTD_STATEACTION_VERIFY` call.
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            ptr::from_mut(data).cast(),
        )
    };
    result
}

/// Requires the first signer's chain in the WinTrust `state` to end at a
/// Microsoft Windows or product root, or at a Microsoft test root when
/// `allow_test_root` is set.
fn check_microsoft_root(state: HANDLE, allow_test_root: bool) -> io::Result<()> {
    // SAFETY: `state` comes from a `WTD_STATEACTION_VERIFY` call that has not
    // been closed yet.
    let provider = unsafe { WTHelperProvDataFromStateData(state) };
    if provider.is_null() {
        return Err(trust_error(TRUST_E_FAIL));
    }
    // SAFETY: `provider` is valid until the state data is closed.
    let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, 0, 0) };
    if signer.is_null() {
        return Err(trust_error(TRUST_E_NOSIGNATURE));
    }
    // SAFETY: `signer` points into `provider`, which is still alive.
    let chain = unsafe { (*signer).pChainContext };
    if chain.is_null() {
        return Err(trust_error(TRUST_E_FAIL));
    }

    // Without the application-root flag, only Windows roots pass, which would
    // reject product-signed (ESRP) builds of `openvmm.exe`. The policy fails
    // with `E_INVALIDARG` if the application-root and test-root flags are
    // combined, so the test root gets its own check.
    match check_chain_policy(
        chain,
        MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
    ) {
        Err(err) if allow_test_root => check_chain_policy(
            chain,
            MICROSOFT_ROOT_CERT_CHAIN_POLICY_ENABLE_TEST_ROOT_FLAG,
        )
        .map_err(|_| err),
        result => result,
    }
}

/// Runs the Microsoft root chain policy with `flags` on `chain`.
fn check_chain_policy(chain: *const CERT_CHAIN_CONTEXT, flags: u32) -> io::Result<()> {
    let policy = CERT_CHAIN_POLICY_PARA {
        cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
        dwFlags: flags,
        pvExtraPolicyPara: ptr::null_mut(),
    };
    let mut policy_status = CERT_CHAIN_POLICY_STATUS {
        cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
        ..Default::default()
    };
    // SAFETY: `chain` is a valid chain context owned by the provider data, and
    // the policy structures are initialized.
    let ok = unsafe {
        CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_MICROSOFT_ROOT,
            chain,
            &policy,
            &mut policy_status,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if policy_status.dwError != 0 {
        return Err(trust_error(policy_status.dwError as i32));
    }
    Ok(())
}

/// A catalog administrator context, released on drop.
struct CatalogAdmin(isize);

impl CatalogAdmin {
    /// Acquires a context for catalogs that use `algorithm`, or SHA-1 for
    /// `None`.
    fn acquire(algorithm: Option<&str>) -> io::Result<Self> {
        let algorithm = algorithm.map(|name| encode_wide_nul(OsStr::new(name)));
        let mut handle = 0;
        // SAFETY: `handle` is writable and `algorithm` is NUL-terminated or
        // null.
        let ok = unsafe {
            CryptCATAdminAcquireContext2(
                &mut handle,
                ptr::null(),
                algorithm.as_ref().map_or(ptr::null(), |name| name.as_ptr()),
                ptr::null(),
                0,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    /// Hashes `file` with this context's algorithm.
    fn hash_file(&self, file: &File) -> io::Result<Vec<u8>> {
        let mut hash = vec![0; 64];
        let mut len = hash.len() as u32;
        rewind(file)?;
        // SAFETY: `hash` has room for `len` bytes, and `file` is an open file
        // handle.
        let ok = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                self.0,
                file.as_raw_handle(),
                &mut len,
                hash.as_mut_ptr(),
                0,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        hash.truncate(len as usize);
        Ok(hash)
    }

    /// Returns the first installed catalog that lists `hash`.
    fn find_catalog(&self, hash: &[u8]) -> Option<CatalogContext<'_>> {
        // SAFETY: `hash` is valid for `hash.len()` bytes.
        let context = unsafe {
            CryptCATAdminEnumCatalogFromHash(
                self.0,
                hash.as_ptr(),
                hash.len() as u32,
                0,
                ptr::null_mut(),
            )
        };
        (context != 0).then_some(CatalogContext {
            admin: self,
            context,
        })
    }
}

impl Drop for CatalogAdmin {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a context that `acquire` returned.
        unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

/// A catalog found by [`CatalogAdmin::find_catalog`], released on drop.
struct CatalogContext<'a> {
    admin: &'a CatalogAdmin,
    context: isize,
}

impl CatalogContext<'_> {
    fn path(&self) -> io::Result<CATALOG_INFO> {
        let mut info = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            wszCatalogFile: [0; 260],
        };
        // SAFETY: `info` is writable and `self.context` is a live catalog
        // context.
        if unsafe { CryptCATCatalogInfoFromContext(self.context, &mut info, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info)
    }
}

impl Drop for CatalogContext<'_> {
    fn drop(&mut self) {
        // SAFETY: `self.context` came from `admin` and has not been released.
        unsafe { CryptCATAdminReleaseCatalogContext(self.admin.0, self.context, 0) };
    }
}

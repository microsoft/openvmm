// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Helpers for Windows operations, used by multiple algorithms.

#![cfg(all(native, windows))]

use std::ffi::c_void;
use std::ptr::NonNull;
use windows::Win32::Foundation::HLOCAL;
use windows::Win32::Foundation::LocalFree;
use windows::Win32::Security::Cryptography::BCRYPT_ALG_HANDLE;
use windows::Win32::Security::Cryptography::BCRYPT_KEY_HANDLE;
use windows::Win32::Security::Cryptography::CERT_PUBLIC_KEY_INFO;
use windows::Win32::Security::Cryptography::CRYPT_ALGORITHM_IDENTIFIER;
use windows::Win32::Security::Cryptography::CRYPT_BIT_BLOB;
use windows::Win32::Security::Cryptography::CRYPT_DECODE_ALLOC_FLAG;
use windows::Win32::Security::Cryptography::CRYPT_DECODE_NO_SIGNATURE_BYTE_REVERSAL_FLAG;
use windows::Win32::Security::Cryptography::CRYPT_ENCODE_OBJECT_FLAGS;
use windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB;
use windows::Win32::Security::Cryptography::X509_ASN_ENCODING;
use windows::Win32::Security::Cryptography::X509_CERT;
use windows::core::PCSTR;
use windows::core::PSTR;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

/// Owns the buffers referenced by a native SubjectPublicKeyInfo.
pub(crate) struct PublicKeyInfo {
    algorithm: PCSTR,
    parameters: Vec<u8>,
    public_key: Vec<u8>,
}

impl PublicKeyInfo {
    /// # Safety
    ///
    /// `algorithm` must point to a NUL-terminated OID string that is valid for
    /// reads for the program's lifetime (for example, an `szOID_*` constant).
    pub(crate) unsafe fn new(algorithm: PCSTR, parameters: Vec<u8>, public_key: Vec<u8>) -> Self {
        Self {
            algorithm,
            parameters,
            public_key,
        }
    }

    /// The returned pointers remain valid while `self` is alive.
    pub(crate) fn as_info(&self) -> CERT_PUBLIC_KEY_INFO {
        CERT_PUBLIC_KEY_INFO {
            Algorithm: CRYPT_ALGORITHM_IDENTIFIER {
                pszObjId: PSTR(self.algorithm.0.cast_mut()),
                Parameters: CRYPT_INTEGER_BLOB {
                    cbData: self.parameters.len() as u32,
                    pbData: self.parameters.as_ptr().cast_mut(),
                },
            },
            PublicKey: CRYPT_BIT_BLOB {
                cbData: self.public_key.len() as u32,
                pbData: self.public_key.as_ptr().cast_mut(),
                cUnusedBits: 0,
            },
        }
    }
}

/// Owns a CryptoAPI-decoded structure and the allocation its pointers reference.
pub(crate) struct Decoded<T> {
    /// Invariant: a `LocalAlloc` allocation made by `CryptDecodeObjectEx`,
    /// `len` bytes long, owned by this value.
    ptr: NonNull<c_void>,
    len: u32,
    pub(crate) value: T,
    _phantom: std::marker::PhantomData<*const T>,
}

impl<T> Drop for Decoded<T> {
    fn drop(&mut self) {
        // SAFETY: ptr was allocated by Crypt32 with LocalAlloc semantics.
        let _ = unsafe { LocalFree(Some(HLOCAL(self.ptr.as_ptr()))) };
    }
}

impl<T> Decoded<T> {
    /// Borrow the decoded value while its backing allocation is alive.
    pub(crate) fn get(&self) -> &T {
        &self.value
    }

    /// Returns the allocation as a byte slice.
    ///
    /// # Safety
    ///
    /// Every byte in the allocation, including any padding or unused space,
    /// must be initialized.
    pub(crate) unsafe fn as_bytes(&self) -> &[u8] {
        // SAFETY: ptr is non-null and points to `len` bytes owned by self,
        // all initialized per the caller's contract.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr().cast::<u8>(), self.len as usize) }
    }
}

/// Decode a CryptoAPI-defined object, retaining its allocated backing buffer.
///
/// # Safety
///
/// `T` must be the structure type that `CryptDecodeObjectEx` produces for
/// `struct_type` (or a `#[repr(C)]` prefix of it) whose fields are valid for
/// any bit pattern (integers and raw pointers).
pub(crate) unsafe fn decode_object<T: Copy>(
    struct_type: PCSTR,
    encoded: &[u8],
) -> Result<Decoded<T>, crate::BackendError> {
    let _: u32 = encoded
        .len()
        .try_into()
        .map_err(|_| crate::BackendError::Invalid("ASN.1 object encoding is too large"))?;
    let mut raw: *mut c_void = std::ptr::null_mut();
    let mut size: u32 = 0;
    // SAFETY: With CRYPT_DECODE_ALLOC_FLAG the API allocates the output
    // buffer and writes its pointer into `raw`.
    unsafe {
        windows::Win32::Security::Cryptography::CryptDecodeObjectEx(
            X509_ASN_ENCODING,
            struct_type,
            encoded,
            CRYPT_DECODE_ALLOC_FLAG
                | if struct_type == X509_CERT {
                    // Preserve the DER signature byte order expected by BCrypt.
                    CRYPT_DECODE_NO_SIGNATURE_BYTE_REVERSAL_FLAG
                } else {
                    0
                },
            None,
            Some(std::ptr::from_mut(&mut raw).cast::<c_void>()),
            &mut size,
        )
    }
    .map_err(|e| crate::BackendError::Windows(e, "decoding an ASN.1 object"))?;
    let ptr = NonNull::new(raw).ok_or(crate::BackendError::Invalid(
        "CryptDecodeObjectEx succeeded but returned no buffer",
    ))?;
    if (size as usize) < size_of::<T>() {
        // SAFETY: ptr was allocated by CryptoAPI via CRYPT_DECODE_ALLOC_FLAG.
        let _ = unsafe { LocalFree(Some(HLOCAL(ptr.as_ptr()))) };
        return Err(crate::BackendError::Invalid(
            "CryptDecodeObjectEx returned a buffer smaller than the decoded structure",
        ));
    }
    // SAFETY: the allocation is at least `size_of::<T>()` bytes and begins
    // with the decoded `T` (per the caller's contract), whose fields are
    // valid for any bit pattern; `read_unaligned` imposes no alignment
    // requirement. Any data the copy points to stays alive in the
    // allocation, which is owned by the returned `Decoded`.
    let value = unsafe { std::ptr::read_unaligned(ptr.as_ptr().cast::<T>()) };
    Ok(Decoded {
        ptr,
        len: size,
        value,
        _phantom: std::marker::PhantomData,
    })
}

/// Encode a CryptoAPI-defined object as DER.
///
/// # Safety
///
/// `value` must be a valid instance of the structure that
/// `CryptEncodeObjectEx` expects for `struct_type`, and every pointer and
/// length it contains (transitively) must describe memory that is valid for
/// reads for the duration of the call. For variable-length blob inputs (for
/// example `CNG_RSA_PUBLIC_KEY_BLOB`), the sizes in the blob header must not
/// exceed the bytes that follow it in `value`.
pub(crate) unsafe fn encode_object<T: ?Sized>(
    struct_type: PCSTR,
    value: &T,
) -> Result<Vec<u8>, windows_result::Error> {
    let mut size: u32 = 0;
    let value = std::ptr::from_ref(value).cast();
    let flags = CRYPT_ENCODE_OBJECT_FLAGS(if struct_type == X509_CERT {
        windows::Win32::Security::Cryptography::CRYPT_ENCODE_NO_SIGNATURE_BYTE_REVERSAL_FLAG
    } else {
        0
    });
    // SAFETY: `value` is valid for `struct_type` per the caller's contract.
    // With no output buffer, the call only writes the required size to
    // `size`.
    unsafe {
        windows::Win32::Security::Cryptography::CryptEncodeObjectEx(
            X509_ASN_ENCODING,
            struct_type,
            value,
            flags,
            None,
            None,
            &mut size,
        )
    }?;
    let mut out = vec![0u8; size as usize];
    // SAFETY: `value` is valid for `struct_type` per the caller's contract,
    // and `out` is writable for `size` bytes, the length queried above and
    // passed in `size`. The API writes at most `size` bytes and updates
    // `size` to the length actually written.
    unsafe {
        windows::Win32::Security::Cryptography::CryptEncodeObjectEx(
            X509_ASN_ENCODING,
            struct_type,
            value,
            flags,
            None,
            Some(out.as_mut_ptr().cast::<c_void>()),
            &mut size,
        )
    }?;
    out.truncate(size as usize);
    Ok(out)
}

/// Views a CryptoAPI `(pbData, cbData)` blob as a byte slice. Returns `None`
/// if the blob is malformed (a non-zero `cbData` with a null `pbData`). An
/// empty blob returns `Some(&[])`, whatever its pointer.
///
/// # Safety
///
/// If `blob.cbData` is non-zero and `blob.pbData` is non-null, `pbData` must
/// point to `cbData` initialized bytes that remain valid and unmodified for
/// the lifetime of the borrow of `blob` (for example, because they live in
/// the same CryptoAPI allocation as `blob`).
pub(crate) unsafe fn blob_as_slice(blob: &CRYPT_INTEGER_BLOB) -> Option<&[u8]> {
    if blob.cbData == 0 {
        return Some(&[]);
    }
    if blob.pbData.is_null() {
        return None;
    }
    // SAFETY: pbData is non-null and describes cbData bytes owned by the
    // containing CryptoAPI allocation, per the caller's contract.
    Some(unsafe { std::slice::from_raw_parts(blob.pbData, blob.cbData as usize) })
}

/// Returns whether the OID string `oid` equals `expected`. A null `oid` never
/// matches.
///
/// # Safety
///
/// `oid` must be null or point to a NUL-terminated string valid for reads, and
/// `expected` must point to a NUL-terminated string valid for reads (for
/// example, an `szOID_*` constant).
pub(crate) unsafe fn oid_eq(oid: PSTR, expected: PCSTR) -> bool {
    if oid.is_null() {
        return false;
    }
    // SAFETY: both are non-null NUL-terminated strings, per the caller's
    // contract.
    unsafe { oid.as_bytes() == expected.as_bytes() }
}

/// An owned CNG algorithm provider handle, closed on drop.
///
/// Invariant: `.0` is an open algorithm provider handle (from
/// `BCryptOpenAlgorithmProvider`) owned by this value.
pub struct AlgHandle(pub BCRYPT_ALG_HANDLE);
// SAFETY: CNG algorithm provider handles are not tied to the thread that
// opened them.
unsafe impl Send for AlgHandle {}
// SAFETY: CNG algorithm provider handles may be used concurrently by multiple
// threads to create keys. This crate only changes their properties
// (`BCryptSetProperty`) during initialization, before they are shared.
unsafe impl Sync for AlgHandle {}

impl Drop for AlgHandle {
    fn drop(&mut self) {
        // SAFETY: handle is valid and not aliased
        let _ = unsafe {
            windows::Win32::Security::Cryptography::BCryptCloseAlgorithmProvider(self.0, 0)
        };
    }
}

/// An owned CNG key handle, destroyed on drop.
///
/// Invariant: `.0` is a valid key handle (from a BCrypt key creation or import
/// function) owned by this value.
pub struct KeyHandle(pub BCRYPT_KEY_HANDLE);
// SAFETY: CNG key handles are not tied to the thread that created them.
unsafe impl Send for KeyHandle {}
// SAFETY: the operations this crate performs through a shared `KeyHandle`
// (encrypt/decrypt with caller-provided IV, padding and authentication info;
// sign/verify; export; property queries) keep all per-call state in
// caller-provided buffers and do not modify the key object. Key properties are
// only set while the handle is still uniquely owned, during construction.
unsafe impl Sync for KeyHandle {}

impl Drop for KeyHandle {
    fn drop(&mut self) {
        // SAFETY: handle is valid and not aliased
        let _ = unsafe { windows::Win32::Security::Cryptography::BCryptDestroyKey(self.0) };
    }
}

// TODO: Consider making KeyBlob generic over the key size once zerocopy has better
// const generic support.
#[repr(C)]
#[derive(IntoBytes, Immutable)]
pub struct KeyBlob32 {
    header_magic: u32,
    header_version: u32,
    key_len: u32,
    key: [u8; 32],
}

impl KeyBlob32 {
    pub fn new(key: &[u8; 32]) -> KeyBlob32 {
        KeyBlob32 {
            header_magic: windows::Win32::Security::Cryptography::BCRYPT_KEY_DATA_BLOB_MAGIC,
            header_version: windows::Win32::Security::Cryptography::BCRYPT_KEY_DATA_BLOB_VERSION1,
            key_len: 32,
            key: *key,
        }
    }
}

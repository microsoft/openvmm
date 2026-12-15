// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! X.509 certificate parsing and verification using the Windows CryptoAPI
//! (crypt32.dll). This backend is fully native — it does not depend on the
//! `der` or `x509-cert` RustCrypto crates.

use super::X509Error;
use super::X509PublicKey;
use super::X509VerifyError;
use crate::win::KeyHandle;
use crate::win::blob_as_slice;
use crate::win::decode_object;
#[cfg(any(test, feature = "test_helpers"))]
use crate::win::encode_object;
use std::ffi::c_void;
use std::ptr::NonNull;
use widestring::U16CString;
use windows::Win32::Security::Cryptography::BCRYPT_KEY_HANDLE;
use windows::Win32::Security::Cryptography::CERT_AUTHORITY_KEY_ID2_INFO;
use windows::Win32::Security::Cryptography::CERT_CONTEXT;
use windows::Win32::Security::Cryptography::CERT_EXTENSION;
use windows::Win32::Security::Cryptography::CERT_INFO;
use windows::Win32::Security::Cryptography::CERT_KEY_CERT_SIGN_KEY_USAGE;
use windows::Win32::Security::Cryptography::CERT_NAME_ATTR_TYPE;
#[cfg(any(test, feature = "test_helpers"))]
use windows::Win32::Security::Cryptography::CRYPT_ALGORITHM_IDENTIFIER;
use windows::Win32::Security::Cryptography::CRYPT_BIT_BLOB;
use windows::Win32::Security::Cryptography::CRYPT_IMPORT_PUBLIC_KEY_FLAGS;
use windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB;
use windows::Win32::Security::Cryptography::X509_ASN_ENCODING;
use windows::Win32::Security::Cryptography::X509_AUTHORITY_KEY_ID2;
use windows::Win32::Security::Cryptography::X509_CERT;
use windows::Win32::Security::Cryptography::X509_KEY_USAGE;
use windows::Win32::Security::Cryptography::szOID_AUTHORITY_KEY_IDENTIFIER2;
use windows::Win32::Security::Cryptography::szOID_COMMON_NAME;
use windows::Win32::Security::Cryptography::szOID_ECC_PUBLIC_KEY;
use windows::Win32::Security::Cryptography::szOID_KEY_USAGE;
use windows::Win32::Security::Cryptography::szOID_RSA_RSA;
#[cfg(any(test, feature = "test_helpers"))]
use windows::Win32::Security::Cryptography::szOID_RSA_SHA256RSA;
use windows::Win32::Security::Cryptography::szOID_SUBJECT_KEY_IDENTIFIER;

fn err(err: windows_result::Error, op: &'static str) -> X509Error {
    X509Error(crate::BackendError::Windows(err, op))
}

/// Extract the backend error from an [`X509Error`] produced by this backend,
/// which always wraps a backend error.
pub(crate) fn backend_err(e: X509Error) -> crate::BackendError {
    e.0
}

/// An error for input that decoded but is not valid or supported.
fn invalid_err(reason: &'static str) -> X509Error {
    X509Error(crate::BackendError::Invalid(reason))
}

fn last_err(op: &'static str) -> X509Error {
    err(windows_result::Error::from_thread(), op)
}

/// RAII wrapper around `PCCERT_CONTEXT`.
///
/// Invariant: `.0` is a certificate context from
/// `CertCreateCertificateContext` owned by this value.
pub(crate) struct CertContext(pub(crate) NonNull<CERT_CONTEXT>);

// SAFETY: certificate contexts are reference-counted, thread-safe objects that
// are not tied to the thread that created them.
unsafe impl Send for CertContext {}
// SAFETY: cert context is read-only after creation and safe to share.
unsafe impl Sync for CertContext {}

impl Drop for CertContext {
    fn drop(&mut self) {
        // SAFETY: handle is valid; CertFreeCertificateContext tolerates
        // the call exactly once per CertCreateCertificateContext.
        let _ = unsafe {
            windows::Win32::Security::Cryptography::CertFreeCertificateContext(Some(
                self.0.as_ptr().cast_const(),
            ))
        };
    }
}

impl CertContext {
    pub(crate) fn cert_context(&self) -> &CERT_CONTEXT {
        // SAFETY: self.0 is a valid PCCERT_CONTEXT owned by `self`, and the
        // pointed-to CERT_CONTEXT is immutable for the lifetime of `self`.
        unsafe { self.0.as_ref() }
    }

    pub(crate) fn cert_info(&self) -> &CERT_INFO {
        // SAFETY: pCertInfo is a valid pointer owned by the cert context
        // and the pointed-to CERT_INFO is immutable for the lifetime of
        // `self`.
        unsafe { &*self.cert_context().pCertInfo }
    }
}

pub(crate) struct X509CertificateInner(pub(crate) CertContext);

impl X509CertificateInner {
    pub fn from_der(data: &[u8]) -> Result<Self, X509Error> {
        // SAFETY: `data` is a valid byte slice for its declared length.
        let p = unsafe {
            windows::Win32::Security::Cryptography::CertCreateCertificateContext(
                X509_ASN_ENCODING,
                data,
            )
        };
        let p = NonNull::new(p).ok_or_else(|| last_err("parsing the DER certificate"))?;
        Ok(Self(CertContext(p)))
    }

    pub fn public_key(&self) -> Result<X509PublicKey, X509Error> {
        let info = &self.0.cert_info().SubjectPublicKeyInfo;

        // Dispatch on the key algorithm OID (a null-terminated ASCII PSTR).
        let oid = info.Algorithm.pszObjId;
        // SAFETY: info points to a valid CERT_PUBLIC_KEY_INFO owned by the
        // cert context; OID strings produced by crypt32 and the szOID_*
        // constants are null-terminated ASCII.
        let oid_bytes = (!oid.is_null()).then(|| unsafe { oid.as_bytes() });

        // SAFETY: the szOID_* constants are 'static null-terminated ASCII.
        let szoid_rsa = unsafe { szOID_RSA_RSA.as_bytes() };
        // SAFETY: the szOID_* constants are 'static null-terminated ASCII.
        let szoid_ecc = unsafe { szOID_ECC_PUBLIC_KEY.as_bytes() };

        if oid_bytes == Some(szoid_rsa) {
            // Import the SubjectPublicKeyInfo into a BCrypt key handle.
            let mut h = BCRYPT_KEY_HANDLE::default();
            // SAFETY: info points to a valid CERT_PUBLIC_KEY_INFO owned by
            // the cert context.
            unsafe {
                windows::Win32::Security::Cryptography::CryptImportPublicKeyInfoEx2(
                    X509_ASN_ENCODING,
                    info,
                    CRYPT_IMPORT_PUBLIC_KEY_FLAGS(0),
                    None,
                    &mut h,
                )
            }
            .map_err(|e| err(e, "importing the certificate public key"))?;
            let key = KeyHandle(h);
            Ok(X509PublicKey::Rsa(crate::rsa::RsaPublicKey(
                crate::rsa::win::RsaPublicKeyInner(key),
            )))
        } else if oid_bytes == Some(szoid_ecc) {
            // Hand the certificate's already-parsed public-key info directly to
            // the ECDSA backend rather than extracting and re-parsing the point.
            // SAFETY: `info`'s pointers reference memory owned by the cert
            // context, which outlives the call.
            let inner =
                unsafe { crate::ecdsa::win::EcdsaPublicKeyInner::from_cert_public_key_info(info) }
                    .map_err(|e| X509Error(e.0))?;
            Ok(X509PublicKey::Ecdsa(crate::ecdsa::EcdsaPublicKey(inner)))
        } else {
            Err(invalid_err(
                "certificate public key algorithm is not supported",
            ))
        }
    }

    pub fn verify(&self, issuer_public_key: &X509PublicKey) -> Result<bool, X509VerifyError> {
        // Decode the cert into CERT_SIGNED_CONTENT_INFO to extract the
        // TBS bytes, signature algorithm OID, and signature bits.
        // This avoids constructing a CERT_PUBLIC_KEY_INFO from scratch,
        // which CryptVerifyCertificateSignatureEx is finicky about.
        let ctx = self.0.cert_context();
        // SAFETY: X509_CERT decodes to a CERT_SIGNED_CONTENT_INFO, and the
        // cert context owns these encoded certificate bytes.
        let signed = unsafe {
            decode_object::<windows::Win32::Security::Cryptography::CERT_SIGNED_CONTENT_INFO>(
                X509_CERT,
                std::slice::from_raw_parts(ctx.pbCertEncoded, ctx.cbCertEncoded as usize),
            )
        }
        .map_err(X509Error)?;

        // Hash algorithm from the signature algorithm OID.
        let oid = signed.value.SignatureAlgorithm.pszObjId;
        // SAFETY: `oid` is null or a NUL-terminated string in the decoded
        // allocation owned by `signed`.
        let hash = unsafe {
            match issuer_public_key {
                X509PublicKey::Rsa(_) => crate::HashAlgorithm::from_rsa_signature_oid(oid),
                X509PublicKey::Ecdsa(_) => crate::HashAlgorithm::from_ecdsa_signature_oid(oid),
            }
        }
        .ok_or_else(|| {
            invalid_err("certificate signature algorithm is missing or not supported")
        })?;

        // SAFETY: the blob points into the decoded allocation owned by
        // `signed`, which outlives the borrow.
        let tbs = unsafe { blob_as_slice(&signed.value.ToBeSigned) }
            .ok_or_else(|| invalid_err("malformed certificate ToBeSigned blob"))?;
        // Signature is a CRYPT_BIT_BLOB; reject empty/null defensively.
        let sig_bits = &signed.value.Signature;
        // For X.509 RSA and ECDSA signatures the BIT STRING must be byte-aligned;
        // a non-zero cUnusedBits means the encoding is malformed for this
        // algorithm. Treat as an invalid signature rather than verifying
        // bytes that don't reflect the encoded value.
        if sig_bits.cUnusedBits != 0 {
            return Ok(false);
        }
        let sig = if sig_bits.cbData == 0 || sig_bits.pbData.is_null() {
            &[][..]
        } else {
            // SAFETY: pbData is non-null and describes cbData bytes owned
            // by the decoded CERT_SIGNED_CONTENT_INFO allocation.
            unsafe { std::slice::from_raw_parts(sig_bits.pbData, sig_bits.cbData as usize) }
        };

        match issuer_public_key {
            X509PublicKey::Rsa(key) => Ok(key.pkcs1_verify(tbs, sig, hash)?),
            X509PublicKey::Ecdsa(key) => {
                let signature =
                    crate::ecdsa::EcdsaSignature::from_der(crate::ecdsa::EcdsaCurve::P384, sig)?;
                Ok(key.verify(tbs, &signature, hash)?)
            }
        }
    }

    pub fn issued(&self, subject: &X509CertificateInner) -> Result<bool, X509Error> {
        let issuer_info = self.0.cert_info();
        let subject_info = subject.0.cert_info();

        // Compare issuer DN of subject with subject DN of issuer.
        // SAFETY: blobs come from valid CERT_INFOs.
        let names_match = unsafe {
            windows::Win32::Security::Cryptography::CertCompareCertificateName(
                X509_ASN_ENCODING,
                &issuer_info.Subject,
                &subject_info.Issuer,
            )
        };
        if !names_match.as_bool() {
            return Ok(false);
        }

        // KeyUsage on issuer must permit cert signing if present.
        if let Some(ku_ext) = self.0.find_extension(KnownExtension::KeyUsage) {
            // SAFETY: the extension value is owned by the issuer's cert
            // context.
            let encoded = unsafe { blob_as_slice(&ku_ext.Value) }
                .ok_or_else(|| invalid_err("malformed certificate key usage blob"))?;
            // SAFETY: X509_KEY_USAGE decodes to a CRYPT_BIT_BLOB.
            let bits = unsafe { decode_object::<CRYPT_BIT_BLOB>(X509_KEY_USAGE, encoded) }
                .map_err(X509Error)?;
            let mut u32_usage: u32 = 0;
            // SAFETY: bits.pbData points to at least bits.cbData bytes if
            // non-null. Copy up to 4 bytes; default to 0 otherwise.
            unsafe {
                let n = bits.value.cbData.min(4) as usize;
                if !bits.value.pbData.is_null() {
                    std::ptr::copy_nonoverlapping(
                        bits.value.pbData,
                        std::ptr::from_mut(&mut u32_usage).cast::<u8>(),
                        n,
                    );
                }
            }
            if u32_usage & CERT_KEY_CERT_SIGN_KEY_USAGE == 0 {
                return Ok(false);
            }
        }

        // AKID validation on subject (if present), against issuer.
        if let Some(akid_ext) = subject
            .0
            .find_extension(KnownExtension::AuthorityKeyIdentifier2)
        {
            // SAFETY: the extension value is owned by the subject's cert
            // context.
            let encoded = unsafe { blob_as_slice(&akid_ext.Value) }
                .ok_or_else(|| invalid_err("malformed authority key identifier blob"))?;
            // SAFETY: X509_AUTHORITY_KEY_ID2 decodes to a
            // CERT_AUTHORITY_KEY_ID2_INFO.
            let akid = unsafe {
                decode_object::<CERT_AUTHORITY_KEY_ID2_INFO>(X509_AUTHORITY_KEY_ID2, encoded)
            }
            .map_err(X509Error)?;

            if akid.value.KeyId.cbData != 0 {
                let skid_ext = self.0.find_extension(KnownExtension::SubjectKeyIdentifier);
                match skid_ext {
                    Some(ext) => {
                        // SAFETY: the extension value is owned by the
                        // issuer's cert context.
                        let encoded = unsafe { blob_as_slice(&ext.Value) }
                            .ok_or_else(|| invalid_err("malformed subject key identifier blob"))?;
                        // SAFETY: X509_OCTET_STRING decodes to a
                        // CRYPT_INTEGER_BLOB.
                        let skid = unsafe {
                            decode_object::<CRYPT_INTEGER_BLOB>(
                                windows::Win32::Security::Cryptography::X509_OCTET_STRING,
                                encoded,
                            )
                        }
                        .map_err(X509Error)?;
                        // SAFETY: the blobs point into the decoded
                        // allocations owned by `akid` and `skid`.
                        let (a, b) = unsafe {
                            (blob_as_slice(&akid.value.KeyId), blob_as_slice(&skid.value))
                        };
                        if a.is_none() || b.is_none() || a != b {
                            return Ok(false);
                        }
                    }
                    None => return Ok(false),
                }
            }

            if akid.value.AuthorityCertSerialNumber.cbData != 0 {
                // SAFETY: the blobs point into the decoded allocation owned
                // by `akid` and into the issuer's cert context.
                let (a, b) = unsafe {
                    (
                        blob_as_slice(&akid.value.AuthorityCertSerialNumber),
                        blob_as_slice(&issuer_info.SerialNumber),
                    )
                };
                if a.is_none() || b.is_none() || a != b {
                    return Ok(false);
                }
            }

            // AuthorityCertIssuer (a CERT_ALT_NAME_INFO): if any
            // DirectoryName entry is present, at least one must equal the
            // issuer's subject DN.
            let issuer_names = &akid.value.AuthorityCertIssuer;
            if issuer_names.cAltEntry != 0 {
                if issuer_names.rgAltEntry.is_null() {
                    return Err(invalid_err("malformed authority certificate issuer"));
                }
                // SAFETY: rgAltEntry is non-null and points to cAltEntry
                // entries in the decoded allocation owned by `akid`.
                let entries = unsafe {
                    std::slice::from_raw_parts(
                        issuer_names.rgAltEntry,
                        issuer_names.cAltEntry as usize,
                    )
                };
                let mut has_dn = false;
                let mut has_match = false;
                for e in entries {
                    // CERT_ALT_NAME_DIRECTORY_NAME = 5
                    if e.dwAltNameChoice == 5 {
                        has_dn = true;
                        // SAFETY: union: DirectoryName is the active field.
                        let dn = unsafe { e.Anonymous.DirectoryName };
                        // SAFETY: `dn` references an encoded name in the
                        // decoded allocation owned by `akid`, and the issuer's
                        // subject name is owned by its cert context.
                        let m = unsafe {
                            windows::Win32::Security::Cryptography::CertCompareCertificateName(
                                X509_ASN_ENCODING,
                                &dn,
                                &issuer_info.Subject,
                            )
                        };
                        if m.as_bool() {
                            has_match = true;
                            break;
                        }
                    }
                }
                if has_dn && !has_match {
                    return Ok(false);
                }
            }
        }

        Ok(true)
    }

    pub fn to_der(&self) -> Result<Vec<u8>, X509Error> {
        let ctx = self.0.cert_context();
        // SAFETY: pbCertEncoded/cbCertEncoded describe a valid byte slice.
        let s =
            unsafe { std::slice::from_raw_parts(ctx.pbCertEncoded, ctx.cbCertEncoded as usize) };
        Ok(s.to_vec())
    }

    pub fn issuer_dn(&self) -> Result<String, X509Error> {
        use windows::Win32::Security::Cryptography::CERT_X500_NAME_STR;
        let info = self.0.cert_info();
        let blob = &info.Issuer;
        // SAFETY: blob is a valid CRYPT_INTEGER_BLOB owned by the cert info;
        // passing None for psz queries the required length in WCHARs.
        let needed = unsafe {
            windows::Win32::Security::Cryptography::CertNameToStrW(
                X509_ASN_ENCODING,
                blob,
                CERT_X500_NAME_STR,
                None,
            )
        };
        if needed <= 1 {
            return Ok(String::new());
        }
        let mut buf = vec![0u16; needed as usize];
        // SAFETY: buf is sized per the previous query.
        let written = unsafe {
            windows::Win32::Security::Cryptography::CertNameToStrW(
                X509_ASN_ENCODING,
                blob,
                CERT_X500_NAME_STR,
                Some(&mut buf),
            )
        };
        if written == 0 {
            return Err(last_err("formatting the issuer distinguished name"));
        }
        Ok(U16CString::from_vec_truncate(buf).to_string_lossy())
    }

    pub fn serial_number(&self) -> Result<Vec<u8>, X509Error> {
        let info = self.0.cert_info();
        // SAFETY: the blob points into memory owned by the cert context.
        unsafe { blob_as_slice(&info.SerialNumber) }
            .map(<[u8]>::to_vec)
            .ok_or_else(|| {
                err(
                    windows_result::Error::from_hresult(windows::core::HRESULT(-1)),
                    "malformed serial number blob",
                )
            })
    }

    pub fn subject_common_name(&self) -> Result<Option<String>, X509Error> {
        self.common_name(0)
    }

    pub fn issuer_common_name(&self) -> Result<Option<String>, X509Error> {
        self.common_name(windows::Win32::Security::Cryptography::CERT_NAME_ISSUER_FLAG)
    }

    pub fn validity(
        &self,
    ) -> Result<(jiff::civil::DateTime, jiff::civil::DateTime), super::X509ValidityError> {
        fn time(
            value: windows::Win32::Foundation::FILETIME,
        ) -> Result<jiff::civil::DateTime, jiff::Error> {
            const FILETIME_EPOCH: jiff::civil::DateTime =
                jiff::civil::date(1601, 1, 1).at(0, 0, 0, 0);
            const TICKS_PER_DAY: u64 = 864_000_000_000;
            const NANOS_PER_FILETIME_TICK: u64 = 100;

            let ticks =
                (u64::from(value.dwHighDateTime) << u32::BITS) | u64::from(value.dwLowDateTime);
            let days = jiff::Span::new().try_days((ticks / TICKS_PER_DAY) as i64)?;
            let remainder =
                std::time::Duration::from_nanos((ticks % TICKS_PER_DAY) * NANOS_PER_FILETIME_TICK);
            FILETIME_EPOCH.checked_add(days)?.checked_add(remainder)
        }
        let info = self.0.cert_info();
        Ok((time(info.NotBefore)?, time(info.NotAfter)?))
    }

    pub fn authority_key_identifier(&self) -> Result<Option<Vec<u8>>, X509Error> {
        let Some(extension) = self
            .0
            .find_extension(KnownExtension::AuthorityKeyIdentifier2)
        else {
            return Ok(None);
        };
        // SAFETY: the extension value is owned by the cert context.
        let data = unsafe { blob_as_slice(&extension.Value) }
            .ok_or_else(|| invalid_err("malformed authority key identifier extension"))?;
        // SAFETY: X509_AUTHORITY_KEY_ID2 decodes to a
        // CERT_AUTHORITY_KEY_ID2_INFO.
        let aki =
            unsafe { decode_object::<CERT_AUTHORITY_KEY_ID2_INFO>(X509_AUTHORITY_KEY_ID2, data) }
                .map_err(X509Error)?;
        // SAFETY: the blob points into the decoded allocation owned by `aki`.
        let key = unsafe { blob_as_slice(&aki.value.KeyId) }
            .ok_or_else(|| invalid_err("malformed authority key identifier"))?;
        Ok((!key.is_empty()).then(|| key.to_vec()))
    }

    fn common_name(&self, flags: u32) -> Result<Option<String>, X509Error> {
        let oid = szOID_COMMON_NAME.0.cast::<c_void>();
        // SAFETY: ctx is valid; passing None for psznamestring queries the
        // required size.
        let needed = unsafe {
            windows::Win32::Security::Cryptography::CertGetNameStringW(
                self.0.0.as_ptr().cast_const(),
                CERT_NAME_ATTR_TYPE,
                flags,
                Some(oid),
                None,
            )
        };
        // 0 from the size query indicates a CryptoAPI failure; 1 (just the
        // NUL terminator) indicates the attribute is absent.
        if needed == 0 {
            return Err(last_err("querying the length of the subject common name"));
        }
        if needed == 1 {
            return Ok(None);
        }
        let mut buf = vec![0u16; needed as usize];
        // SAFETY: buf is sized per the previous query.
        let written = unsafe {
            windows::Win32::Security::Cryptography::CertGetNameStringW(
                self.0.0.as_ptr().cast_const(),
                CERT_NAME_ATTR_TYPE,
                flags,
                Some(oid),
                Some(&mut buf),
            )
        };
        if written == 0 {
            return Err(last_err("reading the subject common name"));
        }
        Ok(Some(U16CString::from_vec_truncate(buf).to_string_lossy()))
    }

    #[cfg(any(test, feature = "test_helpers"))]
    pub fn build_self_signed(
        key: super::X509KeyPair<'_>,
        options: &super::X509SelfSignedOptions<'_>,
    ) -> anyhow::Result<Self> {
        use crate::win::PublicKeyInfo;
        use anyhow::Context;
        use windows::Win32::Security::Cryptography::CERT_V3;
        use windows::Win32::Security::Cryptography::X509_CERT_TO_BE_SIGNED;
        use windows::Win32::Security::Cryptography::szOID_ECDSA_SHA384;

        let not_before = parse_time(options.not_before)?;
        let not_after = parse_time(options.not_after)?;
        let ticks = |time: windows::Win32::Foundation::FILETIME| {
            (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
        };
        anyhow::ensure!(
            ticks(not_before) <= ticks(not_after),
            "certificate validity ends before it starts"
        );
        // 1. Encode the subject (== issuer for self-signed) DN.
        let name_der = encode_x500_name(
            options.country,
            options.state,
            options.locality,
            options.organization,
            options.common_name,
        )
        .context("encoding the X.500 name")?;

        // 2. Build the SubjectPublicKeyInfo.
        let (public_key_info, signature_oid, mut signature_params) = match key {
            super::X509KeyPair::Rsa(key) => {
                let public_key = key.to_pkcs1_der().context("encoding the RSA public key")?;
                (
                    // SAFETY: szOID_RSA_RSA is a static NUL-terminated string.
                    unsafe { PublicKeyInfo::new(szOID_RSA_RSA, vec![0x05, 0x00], public_key) },
                    szOID_RSA_SHA256RSA,
                    vec![0x05, 0x00],
                )
            }
            super::X509KeyPair::Ecdsa(key) => (
                key.0.as_pub().0.to_public_key_info()?,
                szOID_ECDSA_SHA384,
                Vec::new(),
            ),
        };

        // 3. Build CERT_INFO and encode TBS.
        let mut serial_bytes: [u8; 1] = [1];
        let mut name_buf = name_der.clone();
        let signature_algorithm = CRYPT_ALGORITHM_IDENTIFIER {
            pszObjId: windows::core::PSTR(signature_oid.0.cast_mut()),
            Parameters: CRYPT_INTEGER_BLOB {
                cbData: signature_params.len() as u32,
                pbData: signature_params.as_mut_ptr(),
            },
        };
        let mut key_id = options
            .authority_key_identifier
            .unwrap_or_default()
            .to_vec();
        let mut authority = if options.authority_key_identifier.is_some() {
            // SAFETY: the CERT_AUTHORITY_KEY_ID2_INFO's only non-empty field
            // points to the live local buffer `key_id` with its length.
            unsafe {
                encode_object(
                    X509_AUTHORITY_KEY_ID2,
                    &CERT_AUTHORITY_KEY_ID2_INFO {
                        KeyId: CRYPT_INTEGER_BLOB {
                            cbData: key_id.len() as u32,
                            pbData: key_id.as_mut_ptr(),
                        },
                        ..Default::default()
                    },
                )
            }
            .context("encoding the authority key identifier")?
        } else {
            Vec::new()
        };
        let mut extension = CERT_EXTENSION {
            pszObjId: windows::core::PSTR(szOID_AUTHORITY_KEY_IDENTIFIER2.0.cast_mut()),
            fCritical: false.into(),
            Value: CRYPT_INTEGER_BLOB {
                cbData: authority.len() as u32,
                pbData: authority.as_mut_ptr(),
            },
        };
        let cert_info = CERT_INFO {
            dwVersion: CERT_V3,
            SerialNumber: CRYPT_INTEGER_BLOB {
                cbData: serial_bytes.len() as u32,
                pbData: serial_bytes.as_mut_ptr(),
            },
            SignatureAlgorithm: signature_algorithm,
            Issuer: CRYPT_INTEGER_BLOB {
                cbData: name_buf.len() as u32,
                pbData: name_buf.as_mut_ptr(),
            },
            NotBefore: not_before,
            NotAfter: not_after,
            Subject: CRYPT_INTEGER_BLOB {
                cbData: name_buf.len() as u32,
                pbData: name_buf.as_mut_ptr(),
            },
            SubjectPublicKeyInfo: public_key_info.as_info(),
            IssuerUniqueId: CRYPT_BIT_BLOB::default(),
            SubjectUniqueId: CRYPT_BIT_BLOB::default(),
            cExtension: u32::from(options.authority_key_identifier.is_some()),
            rgExtension: std::ptr::from_mut(&mut extension),
        };
        // SAFETY: every OID in `cert_info` is a static NUL-terminated string,
        // and every blob and array points to a live local buffer (or
        // `public_key_info`) with its length. `rgExtension` points to
        // `extension` and is only read when `cExtension` is 1.
        let tbs = unsafe { encode_object(X509_CERT_TO_BE_SIGNED, &cert_info) }
            .context("encoding the TBS certificate")?;

        // 4. Sign the TBS.
        let signature = match key {
            super::X509KeyPair::Rsa(key) => key.pkcs1_sign(&tbs, crate::HashAlgorithm::Sha256)?,
            super::X509KeyPair::Ecdsa(key) => key
                .sign(&tbs, crate::HashAlgorithm::Sha384)?
                .to_der()
                .context("encoding the ECDSA certificate signature")?,
        };

        // 5. Build CERT_SIGNED_CONTENT_INFO and encode the whole cert.
        let mut tbs_buf = tbs.clone();
        let mut sig_buf = signature.clone();
        let signed = windows::Win32::Security::Cryptography::CERT_SIGNED_CONTENT_INFO {
            ToBeSigned: CRYPT_INTEGER_BLOB {
                cbData: tbs_buf.len() as u32,
                pbData: tbs_buf.as_mut_ptr(),
            },
            SignatureAlgorithm: signature_algorithm,
            Signature: CRYPT_BIT_BLOB {
                cbData: sig_buf.len() as u32,
                pbData: sig_buf.as_mut_ptr(),
                cUnusedBits: 0,
            },
        };
        // SAFETY: the OID is a static NUL-terminated string and every blob
        // points to a live local buffer with its length.
        let cert_der = unsafe { encode_object(X509_CERT, &signed) }
            .context("encoding the X.509 certificate")?;

        Ok(Self::from_der(&cert_der)?)
    }
}

/// A certificate extension looked up by [`CertContext::find_extension`].
#[derive(Clone, Copy)]
enum KnownExtension {
    AuthorityKeyIdentifier2,
    KeyUsage,
    SubjectKeyIdentifier,
}

impl CertContext {
    /// Finds an extension by OID. Returns `None` if not present. The
    /// extension's pointers reference memory owned by the context.
    fn find_extension(&self, extension: KnownExtension) -> Option<&CERT_EXTENSION> {
        let oid = match extension {
            KnownExtension::AuthorityKeyIdentifier2 => szOID_AUTHORITY_KEY_IDENTIFIER2,
            KnownExtension::KeyUsage => szOID_KEY_USAGE,
            KnownExtension::SubjectKeyIdentifier => szOID_SUBJECT_KEY_IDENTIFIER,
        };
        let info = self.cert_info();
        if info.cExtension == 0 || info.rgExtension.is_null() {
            return None;
        }
        // SAFETY: rgExtension is non-null and points to cExtension extensions
        // owned by the context, which lives as long as `self`.
        let exts =
            unsafe { std::slice::from_raw_parts(info.rgExtension, info.cExtension as usize) };
        // SAFETY: `oid` is a static NUL-terminated string, and `exts` and the
        // OID strings it references are valid for the call.
        let p = unsafe { windows::Win32::Security::Cryptography::CertFindExtension(oid, exts) };
        // SAFETY: a non-null result points to an element of `exts`.
        unsafe { p.as_ref() }
    }
}

#[cfg(any(test, feature = "test_helpers"))]
fn parse_time(value: &str) -> anyhow::Result<windows::Win32::Foundation::FILETIME> {
    use anyhow::Context;
    use windows::Win32::Security::Cryptography::X509_CHOICE_OF_TIME;
    let tag = match value.len() {
        13 => 0x17, // UTCTime
        15 => 0x18, // GeneralizedTime
        _ => anyhow::bail!("invalid certificate time length"),
    };
    anyhow::ensure!(
        value.ends_with('Z')
            && value.as_bytes()[..value.len() - 1]
                .iter()
                .all(u8::is_ascii_digit),
        "invalid certificate time format"
    );
    // CryptoAPI expects the ASN.1 tag and length as well as the time content.
    let mut encoded = vec![tag, value.len() as u8];
    encoded.extend_from_slice(value.as_bytes());
    Ok(
        // SAFETY: X509_CHOICE_OF_TIME decodes to a FILETIME.
        unsafe {
            decode_object::<windows::Win32::Foundation::FILETIME>(X509_CHOICE_OF_TIME, &encoded)
        }
        .context("decoding certificate time")?
        .value,
    )
}

/// Build a single-RDN-per-component DN as `C=…, ST=…, L=…, O=…, CN=…`.
#[cfg(any(test, feature = "test_helpers"))]
fn encode_x500_name(
    country: &str,
    state: &str,
    locality: &str,
    organization: &str,
    common_name: &str,
) -> Result<Vec<u8>, windows_result::Error> {
    use windows::Win32::Security::Cryptography::CERT_NAME_INFO;
    use windows::Win32::Security::Cryptography::CERT_RDN;
    use windows::Win32::Security::Cryptography::CERT_RDN_ATTR;
    use windows::Win32::Security::Cryptography::CERT_RDN_PRINTABLE_STRING;
    use windows::Win32::Security::Cryptography::CERT_RDN_UTF8_STRING;
    use windows::Win32::Security::Cryptography::szOID_COUNTRY_NAME;

    let mut rdn_entries: Vec<_> = [
        (szOID_COUNTRY_NAME, country),
        (
            windows::Win32::Security::Cryptography::szOID_STATE_OR_PROVINCE_NAME,
            state,
        ),
        (
            windows::Win32::Security::Cryptography::szOID_LOCALITY_NAME,
            locality,
        ),
        (
            windows::Win32::Security::Cryptography::szOID_ORGANIZATION_NAME,
            organization,
        ),
        (szOID_COMMON_NAME, common_name),
    ]
    .into_iter()
    .map(|(oid, value)| (oid, widestring::U16String::from_str(value)))
    .collect();
    rdn_entries.retain(|(_, value)| !value.is_empty());

    // Build CERT_RDN_ATTR list and one CERT_RDN per attribute (each in its
    // own RDN so the resulting DN is fully ordered).
    let mut attrs: Vec<CERT_RDN_ATTR> = Vec::with_capacity(rdn_entries.len());
    for (oid, value) in &mut rdn_entries {
        attrs.push(CERT_RDN_ATTR {
            pszObjId: windows::core::PSTR(oid.0.cast_mut()),
            dwValueType: if *oid == szOID_COUNTRY_NAME {
                CERT_RDN_PRINTABLE_STRING.0 as u32
            } else {
                CERT_RDN_UTF8_STRING.0 as u32
            },
            Value: CRYPT_INTEGER_BLOB {
                cbData: (value.len() * size_of::<u16>()) as u32,
                pbData: value.as_mut_ptr().cast(),
            },
        });
    }
    let mut rdns: Vec<CERT_RDN> = attrs
        .iter_mut()
        .map(|a| CERT_RDN {
            cRDNAttr: 1,
            rgRDNAttr: std::ptr::from_mut(a),
        })
        .collect();
    let name_info = CERT_NAME_INFO {
        cRDN: rdns.len() as u32,
        rgRDN: rdns.as_mut_ptr(),
    };
    // SAFETY: `name_info` points to `rdns`, whose entries each point to one
    // element of `attrs`, whose OIDs are static NUL-terminated strings and
    // whose values point into the UTF-16 strings in `rdn_entries` with their
    // byte lengths. All of these outlive the call.
    let out = unsafe {
        encode_object(
            windows::Win32::Security::Cryptography::X509_UNICODE_NAME,
            &name_info,
        )
    }?;
    drop(rdns);
    drop(attrs);
    drop(rdn_entries);
    Ok(out)
}

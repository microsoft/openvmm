// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! RSA implementation using Windows BCrypt APIs.

use super::RsaError;
use super::RsaPublicKeyComponents;
use crate::HashAlgorithm;
use crate::win::KeyHandle;
use crate::win::decode_object;
use crate::win::encode_object;
use crate::win::oid_eq;
use std::ffi::c_void;
use windows::Win32::Foundation::STATUS_INVALID_PARAMETER;
use windows::Win32::Foundation::STATUS_INVALID_SIGNATURE;
use windows::Win32::Security::Cryptography::BCRYPT_FLAGS;
use windows::Win32::Security::Cryptography::BCRYPT_KEY_HANDLE;
use windows::Win32::Security::Cryptography::BCRYPT_OAEP_PADDING_INFO;
use windows::Win32::Security::Cryptography::BCRYPT_PAD_OAEP;
use windows::Win32::Security::Cryptography::BCRYPT_PAD_PKCS1;
use windows::Win32::Security::Cryptography::BCRYPT_PAD_PSS;
use windows::Win32::Security::Cryptography::BCRYPT_PKCS1_PADDING_INFO;
use windows::Win32::Security::Cryptography::BCRYPT_PSS_PADDING_INFO;
use windows::Win32::Security::Cryptography::BCRYPT_RSA_ALG_HANDLE;
use windows::Win32::Security::Cryptography::BCRYPT_RSAFULLPRIVATE_BLOB;
use windows::Win32::Security::Cryptography::BCRYPT_RSAKEY_BLOB;
use windows::Win32::Security::Cryptography::BCRYPT_RSAPRIVATE_BLOB;
use windows::Win32::Security::Cryptography::BCRYPT_RSAPUBLIC_BLOB;
use windows::Win32::Security::Cryptography::BCRYPT_RSAPUBLIC_MAGIC;
use windows::Win32::Security::Cryptography::CNG_RSA_PRIVATE_KEY_BLOB;
use windows::Win32::Security::Cryptography::CNG_RSA_PUBLIC_KEY_BLOB;
#[cfg(any(test, feature = "export_private"))]
use windows::Win32::Security::Cryptography::CRYPT_ALGORITHM_IDENTIFIER;
#[cfg(any(test, feature = "export_private"))]
use windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB;
use windows::Win32::Security::Cryptography::CRYPT_PRIVATE_KEY_INFO;
use windows::Win32::Security::Cryptography::PKCS_PRIVATE_KEY_INFO;
use windows::Win32::Security::Cryptography::szOID_RSA_RSA;
#[cfg(any(test, feature = "export_private"))]
use windows::core::PSTR;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

fn err(err: windows_result::Error, op: &'static str) -> RsaError {
    RsaError(crate::BackendError::Windows(err, op))
}

/// An error for input that decoded but is not valid or supported.
fn invalid_err(reason: &'static str) -> RsaError {
    RsaError(crate::BackendError::Invalid(reason))
}

#[repr(transparent)]
pub(crate) struct RsaKeyPairInner(pub(crate) KeyHandle);

#[repr(transparent)]
pub(crate) struct RsaPublicKeyInner(pub(crate) KeyHandle);

/// Native-endian header of a `BCRYPT_RSAKEY_BLOB`.
#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
struct RsaKeyBlobHeader {
    magic: u32,
    bit_length: u32,
    public_exponent_size: u32,
    modulus_size: u32,
    prime1_size: u32,
    prime2_size: u32,
}

/// Padding structures whose algorithm identifiers are static strings.
enum SignaturePadding {
    Pkcs1(BCRYPT_PKCS1_PADDING_INFO),
    Pss(BCRYPT_PSS_PADDING_INFO),
}

impl SignaturePadding {
    fn pkcs1(hash: HashAlgorithm) -> Self {
        Self::Pkcs1(BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: hash.bcrypt_alg_id(),
        })
    }

    fn pss(hash: HashAlgorithm) -> Self {
        Self::Pss(BCRYPT_PSS_PADDING_INFO {
            pszAlgId: hash.bcrypt_alg_id(),
            cbSalt: hash.output_size() as u32,
        })
    }

    fn as_bcrypt(&self) -> (*const c_void, BCRYPT_FLAGS) {
        match self {
            Self::Pkcs1(info) => (std::ptr::from_ref(info).cast(), BCRYPT_PAD_PKCS1),
            Self::Pss(info) => (std::ptr::from_ref(info).cast(), BCRYPT_PAD_PSS),
        }
    }
}

/// Parse a BCRYPT_RSAFULLPRIVATE_BLOB or BCRYPT_RSAPUBLIC_BLOB into its
/// big-endian component byte ranges.
struct PublicComponents<'a> {
    modulus: &'a [u8],
    public_exponent: &'a [u8],
}

/// Export a BCrypt key as the given blob type.
pub(crate) fn export_key(
    key: &KeyHandle,
    blob_type: windows::core::PCWSTR,
) -> Result<Vec<u8>, RsaError> {
    let mut needed: u32 = 0;
    // SAFETY: handle is valid; first call queries needed size.
    unsafe {
        windows::Win32::Security::Cryptography::BCryptExportKey(
            key.0,
            None,
            blob_type,
            None,
            &mut needed,
            0,
        )
    }
    .ok()
    .map_err(|e| err(e, "querying the key export size"))?;
    let mut out = vec![0u8; needed as usize];
    // SAFETY: out is sized per the previous query.
    unsafe {
        windows::Win32::Security::Cryptography::BCryptExportKey(
            key.0,
            None,
            blob_type,
            Some(&mut out),
            &mut needed,
            0,
        )
    }
    .ok()
    .map_err(|e| err(e, "exporting the key"))?;
    out.truncate(needed as usize);
    Ok(out)
}

/// Import a key blob into a BCrypt key handle.
fn import_key(blob: &[u8], blob_type: windows::core::PCWSTR) -> Result<KeyHandle, RsaError> {
    let mut handle = BCRYPT_KEY_HANDLE::default();
    // SAFETY: BCRYPT_RSA_ALG_HANDLE is a static pseudo-handle; blob is a
    // valid byte slice.
    unsafe {
        windows::Win32::Security::Cryptography::BCryptImportKeyPair(
            BCRYPT_RSA_ALG_HANDLE,
            None,
            blob_type,
            &mut handle,
            blob,
            0,
        )
    }
    .ok()
    .map_err(|e| err(e, "importing the key"))?;
    Ok(KeyHandle(handle))
}

impl RsaKeyPairInner {
    pub fn generate(bits: u32) -> Result<Self, RsaError> {
        let mut handle = BCRYPT_KEY_HANDLE::default();
        // SAFETY: BCRYPT_RSA_ALG_HANDLE is a static pseudo-handle valid for
        // the lifetime of the process.
        unsafe {
            windows::Win32::Security::Cryptography::BCryptGenerateKeyPair(
                BCRYPT_RSA_ALG_HANDLE,
                &mut handle,
                bits,
                0,
            )
        }
        .ok()
        .map_err(|e| err(e, "generating the RSA key"))?;
        let key = KeyHandle(handle);
        // SAFETY: handle is valid.
        unsafe { windows::Win32::Security::Cryptography::BCryptFinalizeKeyPair(key.0, 0) }
            .ok()
            .map_err(|e| err(e, "finalizing the RSA key"))?;
        Ok(Self(key))
    }

    pub fn from_pkcs8_der(der_bytes: &[u8]) -> Result<Self, RsaError> {
        // Step 1: parse the PKCS#8 PrivateKeyInfo wrapper to obtain the
        // algorithm OID and the inner PKCS#1 RSAPrivateKey DER.
        // SAFETY: PKCS_PRIVATE_KEY_INFO decodes to a CRYPT_PRIVATE_KEY_INFO.
        let pki_buf =
            unsafe { decode_object::<CRYPT_PRIVATE_KEY_INFO>(PKCS_PRIVATE_KEY_INFO, der_bytes) }
                .map_err(RsaError)?;
        let pki = pki_buf.get();
        // SAFETY: pszObjId is null or a NUL-terminated string in the decoded
        // allocation owned by `pki_buf`; szOID_RSA_RSA is a static
        // NUL-terminated string.
        if !unsafe { oid_eq(pki.Algorithm.pszObjId, szOID_RSA_RSA) } {
            return Err(invalid_err("PKCS#8 private key is not an RSA key"));
        }
        if pki.PrivateKey.pbData.is_null() || pki.PrivateKey.cbData == 0 {
            return Err(invalid_err(
                "PKCS#8 PrivateKeyInfo has an empty privateKey field",
            ));
        }
        // SAFETY: PrivateKey describes a buffer of cbData bytes owned by
        // the same allocation, containing the PKCS#1 RSAPrivateKey DER;
        // validated non-null and non-empty above.
        let pkcs1_der = unsafe {
            std::slice::from_raw_parts(pki.PrivateKey.pbData, pki.PrivateKey.cbData as usize)
        };

        // Step 2: decode the PKCS#1 RSAPrivateKey DER directly into a
        // BCRYPT_RSAKEY_BLOB layout suitable for BCryptImportKeyPair.
        // CNG_RSA_PRIVATE_KEY_BLOB may produce either the BCRYPT_RSAPRIVATE
        // or BCRYPT_RSAFULLPRIVATE layout depending on which fields are
        // present in the source DER; the magic word at the start of the
        // blob distinguishes them.
        // SAFETY: CNG_RSA_PRIVATE_KEY_BLOB decodes to a buffer that begins
        // with a BCRYPT_RSAKEY_BLOB header.
        let blob_buf =
            unsafe { decode_object::<BCRYPT_RSAKEY_BLOB>(CNG_RSA_PRIVATE_KEY_BLOB, pkcs1_der) }
                .map_err(RsaError)?;
        // SAFETY: CNG RSA blobs contain a padding-free header followed by
        // initialized key component bytes, with no unused allocation space.
        let blob = unsafe { blob_buf.as_bytes() };
        let magic = blob_buf.get().Magic;
        let blob_type = match magic {
            windows::Win32::Security::Cryptography::BCRYPT_RSAFULLPRIVATE_MAGIC => {
                BCRYPT_RSAFULLPRIVATE_BLOB
            }
            windows::Win32::Security::Cryptography::BCRYPT_RSAPRIVATE_MAGIC => {
                BCRYPT_RSAPRIVATE_BLOB
            }
            _ => {
                return Err(invalid_err(
                    "decoded RSA private key blob has an unrecognized magic value",
                ));
            }
        };
        let handle = import_key(blob, blob_type)?;
        Ok(Self(handle))
    }

    #[cfg(any(test, feature = "export_private"))]
    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>, RsaError> {
        // Step 1: export the key as a BCrypt full-private blob, which
        // contains every field needed by the PKCS#1 RSAPrivateKey ASN.1
        // SEQUENCE.
        let blob = export_key(&self.0, BCRYPT_RSAFULLPRIVATE_BLOB)?;

        // Step 2: encode the BCrypt blob as PKCS#1 RSAPrivateKey DER.
        // CryptEncodeObjectEx with CNG_RSA_PRIVATE_KEY_BLOB takes the raw
        // BCRYPT_RSAKEY_BLOB layout (header + concatenated components) as
        // its struct input.
        // SAFETY: `blob` was produced by BCryptExportKey, so its header sizes
        // match the component bytes that follow it.
        let pkcs1_buf = unsafe { encode_object(CNG_RSA_PRIVATE_KEY_BLOB, blob.as_slice()) }
            .map_err(|e| err(e, "encoding the PKCS#1 RSA private key"))?;

        // Step 3: wrap the PKCS#1 DER in a PKCS#8 PrivateKeyInfo with the
        // rsaEncryption algorithm OID and ASN.1 NULL parameters.
        let mut null_params = [0x05u8, 0x00];
        let pki = CRYPT_PRIVATE_KEY_INFO {
            Version: 0,
            Algorithm: CRYPT_ALGORITHM_IDENTIFIER {
                // CryptEncodeObjectEx does not mutate pszObjId; the field
                // is `PSTR` only because the same struct is used by the
                // decode direction.
                pszObjId: PSTR(szOID_RSA_RSA.0.cast_mut()),
                Parameters: CRYPT_INTEGER_BLOB {
                    cbData: null_params.len() as u32,
                    pbData: null_params.as_mut_ptr(),
                },
            },
            PrivateKey: {
                let pkcs1 = pkcs1_buf.as_slice();
                CRYPT_INTEGER_BLOB {
                    cbData: pkcs1.len() as u32,
                    pbData: pkcs1.as_ptr().cast_mut(),
                }
            },
            pAttributes: std::ptr::null_mut(),
        };
        // SAFETY: `pki` is a CRYPT_PRIVATE_KEY_INFO whose OID is a static
        // NUL-terminated string and whose blobs point to the live local
        // buffers `null_params` and `pkcs1_buf` with matching lengths.
        unsafe { encode_object(PKCS_PRIVATE_KEY_INFO, &pki) }
            .map_err(|e| err(e, "encoding the PKCS#8 PrivateKeyInfo"))
    }

    #[cfg(any(test, feature = "export_private"))]
    pub fn to_private_components(&self) -> Result<super::RsaPrivateKeyComponents, RsaError> {
        use windows::Win32::Security::Cryptography::BCRYPT_RSAFULLPRIVATE_MAGIC;
        let blob = export_key(&self.0, BCRYPT_RSAFULLPRIVATE_BLOB)?;

        let (header, mut rest) = RsaKeyBlobHeader::read_from_prefix(&blob)
            .map_err(|_| invalid_err("exported RSA private key blob is too small"))?;
        if header.magic != BCRYPT_RSAFULLPRIVATE_MAGIC.0 {
            return Err(invalid_err(
                "exported RSA private key blob has an invalid magic value",
            ));
        }
        let mut take_component = |size: u32| {
            if size == 0 {
                return Err(invalid_err(
                    "exported RSA private key has an empty component",
                ));
            }
            let (bytes, remaining) = rest
                .split_at_checked(size as usize)
                .ok_or_else(|| invalid_err("exported RSA private key blob is truncated"))?;
            rest = remaining;
            Ok(bytes)
        };
        let public_exponent = take_component(header.public_exponent_size)?.to_vec();
        let modulus = take_component(header.modulus_size)?.to_vec();
        let prime1 = take_component(header.prime1_size)?.to_vec();
        let prime2 = take_component(header.prime2_size)?.to_vec();
        let _exponent1 = take_component(header.prime1_size)?;
        let _exponent2 = take_component(header.prime2_size)?;
        let _coefficient = take_component(header.prime1_size)?;
        // The private exponent is exported at modulus width.
        let private_exponent =
            crate::helpers::unpad_component(take_component(header.modulus_size)?).ok_or_else(
                || invalid_err("exported RSA private key has an empty or zero private exponent"),
            )?;
        if !rest.is_empty() {
            return Err(invalid_err(
                "exported RSA private key blob has trailing bytes",
            ));
        }
        Ok(super::RsaPrivateKeyComponents {
            modulus,
            public_exponent,
            private_exponent,
            prime1,
            prime2,
        })
    }

    pub fn oaep_decrypt(
        &self,
        input: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<Vec<u8>, RsaError> {
        let alg_id = hash_algorithm.bcrypt_alg_id();
        let pad = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: alg_id,
            pbLabel: std::ptr::null_mut(),
            cbLabel: 0,
        };
        let pad_ptr: *const c_void = std::ptr::from_ref(&pad).cast();
        let mut needed: u32 = 0;
        // SAFETY: handle is valid; first call queries needed size.
        unsafe {
            windows::Win32::Security::Cryptography::BCryptDecrypt(
                self.0.0,
                Some(input),
                Some(pad_ptr),
                None,
                None,
                &mut needed,
                BCRYPT_PAD_OAEP,
            )
        }
        .ok()
        .map_err(|e| err(e, "querying the RSA-OAEP plaintext size"))?;
        let mut out = vec![0u8; needed as usize];
        // SAFETY: output buffer is sized to needed.
        unsafe {
            windows::Win32::Security::Cryptography::BCryptDecrypt(
                self.0.0,
                Some(input),
                Some(pad_ptr),
                None,
                Some(&mut out),
                &mut needed,
                BCRYPT_PAD_OAEP,
            )
        }
        .ok()
        .map_err(|e| err(e, "decrypting with RSA-OAEP"))?;
        out.truncate(needed as usize);
        Ok(out)
    }

    pub fn pkcs1_sign(
        &self,
        data: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<Vec<u8>, RsaError> {
        let digest = hash_algorithm.hash(data);
        sign_hash(&self.0, &digest, &SignaturePadding::pkcs1(hash_algorithm))
    }

    pub fn pss_sign(
        &self,
        data: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<Vec<u8>, RsaError> {
        let digest = hash_algorithm.hash(data);
        sign_hash(&self.0, &digest, &SignaturePadding::pss(hash_algorithm))
    }

    pub(crate) fn as_pub(&self) -> &RsaPublicKeyInner {
        // SAFETY: both are #[repr(transparent)] over KeyHandle; a private
        // key handle is valid for any public-key operation.
        unsafe { std::mem::transmute::<&RsaKeyPairInner, &RsaPublicKeyInner>(self) }
    }
}

fn sign_hash(
    key: &KeyHandle,
    digest: &[u8],
    padding: &SignaturePadding,
) -> Result<Vec<u8>, RsaError> {
    let (pad_info, flags) = padding.as_bcrypt();
    let mut needed: u32 = 0;
    // SAFETY: `key` is a valid private key handle; `pad_info` points to the
    // padding structure that `flags` selects, whose algorithm string is
    // static, and `padding` outlives the call. With no output buffer, the
    // call only writes the required size to `needed`.
    unsafe {
        windows::Win32::Security::Cryptography::BCryptSignHash(
            key.0,
            Some(pad_info),
            digest,
            None,
            &mut needed,
            flags,
        )
    }
    .ok()
    .map_err(|e| err(e, "querying the signature size"))?;
    let mut sig = vec![0u8; needed as usize];
    // SAFETY: sig is sized per query.
    unsafe {
        windows::Win32::Security::Cryptography::BCryptSignHash(
            key.0,
            Some(pad_info),
            digest,
            Some(&mut sig),
            &mut needed,
            flags,
        )
    }
    .ok()
    .map_err(|e| err(e, "signing the message hash"))?;
    sig.truncate(needed as usize);
    Ok(sig)
}

fn verify_hash(
    key: &KeyHandle,
    digest: &[u8],
    signature: &[u8],
    padding: &SignaturePadding,
) -> Result<bool, RsaError> {
    let (pad_info, flags) = padding.as_bcrypt();
    // SAFETY: `key` is a valid key handle; `pad_info` points to the padding
    // structure that `flags` selects, whose algorithm string is static, and
    // `padding` outlives the call. `digest` and `signature` are valid slices.
    let status = unsafe {
        windows::Win32::Security::Cryptography::BCryptVerifySignature(
            key.0,
            Some(pad_info),
            digest,
            signature,
            flags,
        )
    };
    if status == STATUS_INVALID_SIGNATURE || status == STATUS_INVALID_PARAMETER {
        // STATUS_INVALID_PARAMETER is what BCrypt returns when the
        // signature bytes don't decode to a valid encoded message (e.g.
        // wrong length, or as an integer >= modulus). Treat that as
        // "bad signature" rather than an infrastructure error, matching
        // the symcrypt backend.
        return Ok(false);
    }
    status.ok().map_err(|e| err(e, "verifying the signature"))?;
    Ok(true)
}

fn parse_public_components(blob: &[u8]) -> Result<PublicComponents<'_>, RsaError> {
    let (header, rest) = RsaKeyBlobHeader::read_from_prefix(blob)
        .map_err(|_| invalid_err("exported RSA public key blob is too small"))?;
    if header.magic != BCRYPT_RSAPUBLIC_MAGIC.0 {
        return Err(invalid_err(
            "exported RSA public key blob has an invalid magic value",
        ));
    }
    if header.public_exponent_size == 0 || header.modulus_size == 0 {
        return Err(invalid_err(
            "exported RSA public key has an empty component",
        ));
    }
    let (public_exponent, rest) = rest
        .split_at_checked(header.public_exponent_size as usize)
        .ok_or_else(|| invalid_err("exported RSA public key blob is truncated"))?;
    let (modulus, rest) = rest
        .split_at_checked(header.modulus_size as usize)
        .ok_or_else(|| invalid_err("exported RSA public key blob is truncated"))?;
    if !rest.is_empty() {
        return Err(invalid_err(
            "exported RSA public key blob has trailing bytes",
        ));
    }
    Ok(PublicComponents {
        public_exponent,
        modulus,
    })
}

impl RsaPublicKeyInner {
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, RsaError> {
        // SAFETY: CNG_RSA_PUBLIC_KEY_BLOB decodes to a buffer that begins
        // with a BCRYPT_RSAKEY_BLOB header.
        let blob = unsafe { decode_object::<BCRYPT_RSAKEY_BLOB>(CNG_RSA_PUBLIC_KEY_BLOB, der) }
            .map_err(RsaError)?;
        // SAFETY: a CNG RSA public blob consists entirely of its padding-free
        // header and initialized public exponent and modulus bytes.
        let bytes = unsafe { blob.as_bytes() };
        parse_public_components(bytes)?;
        import_key(bytes, BCRYPT_RSAPUBLIC_BLOB).map(Self)
    }

    pub fn to_pkcs1_der(&self) -> Result<Vec<u8>, RsaError> {
        let blob = export_key(&self.0, BCRYPT_RSAPUBLIC_BLOB)?;
        // SAFETY: `blob` was produced by BCryptExportKey, so its header sizes
        // match the component bytes that follow it.
        unsafe { encode_object(CNG_RSA_PUBLIC_KEY_BLOB, blob.as_slice()) }
            .map_err(|e| err(e, "encoding the public key as PKCS#1 DER"))
    }

    pub fn from_components(n: &[u8], e: &[u8]) -> Result<Self, RsaError> {
        let cb_n = n.len();
        let cb_e = e.len();
        // Bit length of the modulus (a non-negative big-endian integer).
        let bit_length = n
            .iter()
            .enumerate()
            .find_map(|(i, &b)| (b != 0).then(|| ((n.len() - i) as u32) * 8 - b.leading_zeros()))
            .unwrap_or(0);
        let header = RsaKeyBlobHeader {
            magic: BCRYPT_RSAPUBLIC_MAGIC.0,
            bit_length,
            public_exponent_size: cb_e as u32,
            modulus_size: cb_n as u32,
            prime1_size: 0,
            prime2_size: 0,
        };
        let mut blob = Vec::with_capacity(size_of::<RsaKeyBlobHeader>() + cb_e + cb_n);
        blob.extend_from_slice(header.as_bytes());
        blob.extend_from_slice(e);
        blob.extend_from_slice(n);
        let handle = import_key(&blob, BCRYPT_RSAPUBLIC_BLOB)?;
        Ok(Self(handle))
    }

    pub fn oaep_encrypt(
        &self,
        input: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<Vec<u8>, RsaError> {
        let alg_id = hash_algorithm.bcrypt_alg_id();
        let pad = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: alg_id,
            pbLabel: std::ptr::null_mut(),
            cbLabel: 0,
        };
        let pad_ptr: *const c_void = std::ptr::from_ref(&pad).cast();
        let mut needed: u32 = 0;
        // SAFETY: handle valid; first call queries needed size.
        unsafe {
            windows::Win32::Security::Cryptography::BCryptEncrypt(
                self.0.0,
                Some(input),
                Some(pad_ptr),
                None,
                None,
                &mut needed,
                BCRYPT_PAD_OAEP,
            )
        }
        .ok()
        .map_err(|e| err(e, "querying the RSA-OAEP ciphertext size"))?;
        let mut out = vec![0u8; needed as usize];
        // SAFETY: output sized to needed.
        unsafe {
            windows::Win32::Security::Cryptography::BCryptEncrypt(
                self.0.0,
                Some(input),
                Some(pad_ptr),
                None,
                Some(&mut out),
                &mut needed,
                BCRYPT_PAD_OAEP,
            )
        }
        .ok()
        .map_err(|e| err(e, "encrypting with RSA-OAEP"))?;
        out.truncate(needed as usize);
        Ok(out)
    }

    pub fn pkcs1_verify(
        &self,
        message: &[u8],
        signature: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<bool, RsaError> {
        let digest = hash_algorithm.hash(message);
        verify_hash(
            &self.0,
            &digest,
            signature,
            &SignaturePadding::pkcs1(hash_algorithm),
        )
    }

    pub fn pss_verify(
        &self,
        message: &[u8],
        signature: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<bool, RsaError> {
        let digest = hash_algorithm.hash(message);
        verify_hash(
            &self.0,
            &digest,
            signature,
            &SignaturePadding::pss(hash_algorithm),
        )
    }

    pub fn modulus_size(&self) -> usize {
        self.to_components().unwrap().modulus.len()
    }

    pub fn to_components(&self) -> Result<RsaPublicKeyComponents, RsaError> {
        let blob = export_key(&self.0, BCRYPT_RSAPUBLIC_BLOB)?;
        let components = parse_public_components(&blob)?;
        Ok(RsaPublicKeyComponents {
            modulus: components.modulus.to_vec(),
            public_exponent: components.public_exponent.to_vec(),
        })
    }
}

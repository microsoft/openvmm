// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! RSA cryptographic operations.

#![cfg(any(
    openssl,
    rust,
    symcrypt,
    all(native, windows),
    all(native, target_os = "macos")
))]

cfg_select! {
    openssl => {
        pub(crate) mod ossl;
        use ossl as sys;
    }
    rust => {
        pub(crate) mod rust;
        use rust as sys;
    }
    symcrypt => {
        pub(crate) mod symcrypt;
        use symcrypt as sys;
    }
    all(native, windows) => {
        pub(crate) mod win;
        use win as sys;
    }
    all(native, target_os = "macos") => {
        mod mac;
        use mac as sys;
    }
}

use crate::HashAlgorithm;
use thiserror::Error;

/// An error for RSA operations.
#[cfg(any(
    openssl,
    symcrypt,
    all(native, windows),
    all(native, target_os = "macos")
))]
#[derive(Debug, Error)]
#[error("RSA operation failed")]
pub struct RsaError(#[source] pub(crate) super::BackendError);

/// An error for RSA operations.
// TODO: Make this clone once RustCrypto rsa::errors::Error is cloneable
#[cfg(rust)]
#[derive(Debug, Error)]
#[error("RSA operation failed while {1}")]
pub struct RsaError(
    #[source] pub(crate) rsa::errors::Error,
    pub(crate) &'static str,
);

/// An RSA private key (key pair).
#[repr(transparent)] // Needed for the transmute in deref.
pub struct RsaKeyPair(pub(crate) sys::RsaKeyPairInner);

impl RsaKeyPair {
    /// Generate a new RSA key pair with the given bit size.
    pub fn generate(bits: u32) -> Result<Self, RsaError> {
        sys::RsaKeyPairInner::generate(bits).map(Self)
    }

    /// Parse an RSA private key from PKCS#8 DER-encoded bytes.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, RsaError> {
        sys::RsaKeyPairInner::from_pkcs8_der(der).map(Self)
    }

    #[cfg(any(test, feature = "export_private"))]
    /// Convert the RSA private key to PKCS#8 DER-encoded bytes.
    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>, RsaError> {
        self.0.to_pkcs8_der()
    }

    #[cfg(any(test, feature = "export_private"))]
    /// Returns the components of an RSA private key as big-endian
    /// byte vectors, without leading zero padding.
    pub fn to_private_components(&self) -> Result<RsaPrivateKeyComponents, RsaError> {
        self.0.to_private_components()
    }

    /// Decrypt `input` using RSA-OAEP with the specified hash algorithm.
    pub fn oaep_decrypt(
        &self,
        input: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<Vec<u8>, RsaError> {
        self.0.oaep_decrypt(input, hash_algorithm)
    }

    /// Sign `data` using RSA PKCS#1 v1.5 with the specified hash algorithm.
    pub fn pkcs1_sign(
        &self,
        data: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<Vec<u8>, RsaError> {
        self.0.pkcs1_sign(data, hash_algorithm)
    }

    /// Sign `data` using RSA-PSS (RSASSA-PSS) with the specified hash
    /// algorithm. Uses MGF1 with the same hash and a salt length equal to
    /// the hash output size, matching the convention used by COSE/JWS
    /// (RFC 8230 section 2) and TLS 1.3.
    pub fn pss_sign(
        &self,
        data: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<Vec<u8>, RsaError> {
        self.0.pss_sign(data, hash_algorithm)
    }
}

/// An RSA public key.
#[repr(transparent)] // Needed for the transmute in deref.
pub struct RsaPublicKey(pub(crate) sys::RsaPublicKeyInner);

/// The public components of an RSA key.
///
/// All components are unsigned big-endian integers. Exported components have
/// no leading zero padding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicKeyComponents {
    /// The RSA modulus, `n`.
    pub modulus: Vec<u8>,
    /// The RSA public exponent, `e`.
    pub public_exponent: Vec<u8>,
}

/// The full components of a two-prime RSA private key.
///
/// All components are unsigned big-endian integers. Exported components have
/// no leading zero padding.
#[cfg(any(test, feature = "export_private"))]
#[derive(Clone, PartialEq, Eq)]
pub struct RsaPrivateKeyComponents {
    /// The RSA modulus, `n`.
    pub modulus: Vec<u8>,
    /// The RSA public exponent, `e`.
    pub public_exponent: Vec<u8>,
    /// The RSA private exponent, `d`.
    pub private_exponent: Vec<u8>,
    /// The first prime factor, `p`.
    pub prime1: Vec<u8>,
    /// The second prime factor, `q`.
    pub prime2: Vec<u8>,
}

impl RsaPublicKey {
    /// Construct an RSA public key from a big-endian modulus `n` and
    /// big-endian public exponent `e`.
    pub fn from_components(n: &[u8], e: &[u8]) -> Result<Self, RsaError> {
        sys::RsaPublicKeyInner::from_components(n, e).map(Self)
    }

    /// Parse an RSA public key from PKCS#1 DER-encoded bytes.
    ///
    /// This expects an `RSAPublicKey`, not a SubjectPublicKeyInfo wrapper.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, RsaError> {
        sys::RsaPublicKeyInner::from_pkcs1_der(der).map(Self)
    }

    /// Convert the RSA public key to a PKCS#1 DER-encoded `RSAPublicKey`,
    /// without a SubjectPublicKeyInfo wrapper.
    pub fn to_pkcs1_der(&self) -> Result<Vec<u8>, RsaError> {
        self.0.to_pkcs1_der()
    }

    /// Encrypt `input` using RSA-OAEP with the specified hash algorithm.
    pub fn oaep_encrypt(
        &self,
        input: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<Vec<u8>, RsaError> {
        self.0.oaep_encrypt(input, hash_algorithm)
    }

    /// Verify an RSA PKCS#1 v1.5 signature with the specified hash algorithm.
    /// Returns `Ok(true)` if the signature is valid, `Ok(false)` if the
    /// signature is invalid, or an error for other failures.
    pub fn pkcs1_verify(
        &self,
        message: &[u8],
        signature: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<bool, RsaError> {
        self.0.pkcs1_verify(message, signature, hash_algorithm)
    }

    /// Verify an RSA-PSS (RSASSA-PSS) signature with the specified hash
    /// algorithm. Uses MGF1 with the same hash and a salt length equal to
    /// the hash output size, matching the convention used by COSE/JWS
    /// (RFC 8230 section 2) and TLS 1.3. Returns `Ok(true)` if the
    /// signature is valid, `Ok(false)` if the signature is invalid, or an
    /// error for other failures.
    pub fn pss_verify(
        &self,
        message: &[u8],
        signature: &[u8],
        hash_algorithm: HashAlgorithm,
    ) -> Result<bool, RsaError> {
        self.0.pss_verify(message, signature, hash_algorithm)
    }

    /// Returns the size of the RSA modulus in bytes.
    pub fn modulus_size(&self) -> usize {
        self.0.modulus_size()
    }

    /// Returns the RSA public components as big-endian byte vectors,
    /// without leading zero padding.
    pub fn to_components(&self) -> Result<RsaPublicKeyComponents, RsaError> {
        self.0.to_components()
    }
}

impl std::ops::Deref for RsaKeyPair {
    type Target = RsaPublicKey;

    fn deref(&self) -> &Self::Target {
        // SAFETY: RsaPublicKey is just a wrapper around RsaPublicKeyInner.
        unsafe { std::mem::transmute::<&sys::RsaPublicKeyInner, &RsaPublicKey>(self.0.as_pub()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Decode;
    use der::Encode;

    #[test]
    fn public_pkcs1_der_roundtrip() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let components = key.to_components().unwrap();
        let der = key.to_pkcs1_der().unwrap();

        let decoded = pkcs1::RsaPublicKey::from_der(&der).unwrap();
        assert_eq!(decoded.modulus.as_bytes(), components.modulus);
        assert_eq!(
            decoded.public_exponent.as_bytes(),
            components.public_exponent
        );
        assert_eq!(decoded.to_der().unwrap(), der);

        let imported = RsaPublicKey::from_pkcs1_der(&der).unwrap();
        assert_eq!(imported.to_components().unwrap(), components);
        assert_eq!(imported.to_pkcs1_der().unwrap(), der);
        let message = b"PKCS#1 public key roundtrip";
        let signature = key.pkcs1_sign(message, HashAlgorithm::Sha256).unwrap();
        assert!(
            imported
                .pkcs1_verify(message, &signature, HashAlgorithm::Sha256)
                .unwrap()
        );
        assert!(RsaPublicKey::from_pkcs1_der(&der[..der.len() - 1]).is_err());
    }

    #[test]
    fn public_pkcs1_der_rejects_malformed_input() {
        for der in [
            &b""[..],
            &b"\x30\x00"[..],
            &b"\x04\x00"[..],
            &b"\x30\x03\x02\x01\x03"[..],
        ] {
            assert!(RsaPublicKey::from_pkcs1_der(der).is_err(), "{der:x?}");
        }
    }

    #[test]
    fn public_pkcs1_der_rejects_other_key_formats() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let private_der = key.to_pkcs8_der().unwrap();
        assert!(RsaPublicKey::from_pkcs1_der(&private_der).is_err());
        let private_key = pkcs8::PrivateKeyInfoRef::from_der(&private_der).unwrap();
        assert!(RsaPublicKey::from_pkcs1_der(private_key.private_key.as_bytes()).is_err());

        let spki = x509_cert::spki::SubjectPublicKeyInfoOwned {
            algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
                oid: pkcs1::ALGORITHM_OID,
                parameters: Some(der::Any::null()),
            },
            subject_public_key: der::asn1::BitString::from_bytes(&key.to_pkcs1_der().unwrap())
                .unwrap(),
        };
        assert!(RsaPublicKey::from_pkcs1_der(&spki.to_der().unwrap()).is_err());
    }

    /// Sign and verify a message of arbitrary (i.e. not pre-hashed) length.
    /// Both backends must hash the message internally before applying the
    /// PKCS#1 v1.5 RSA signature, so this test guards against the
    /// hash-vs-raw-message confusion that would otherwise produce
    /// different signatures and/or false rejections across backends.
    #[test]
    fn pkcs1_sign_verify_roundtrip_sha256() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let message = b"the message that needs to be hashed before signing";
        let signature = key.pkcs1_sign(message, HashAlgorithm::Sha256).unwrap();
        let valid = key
            .pkcs1_verify(message, &signature, HashAlgorithm::Sha256)
            .unwrap();
        assert!(valid);
    }

    /// A tampered message must fail verification with `Ok(false)` (and
    /// must not panic or surface as `Err`). This guards against a backend
    /// silently treating verification failures as internal errors,
    /// which would prevent callers from distinguishing "bad signature"
    /// from "infrastructure failure".
    #[test]
    fn pkcs1_verify_rejects_tampered_message() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let message = b"original message";
        let signature = key.pkcs1_sign(message, HashAlgorithm::Sha256).unwrap();
        let tampered = b"tampered message";
        let valid = key
            .pkcs1_verify(tampered, &signature, HashAlgorithm::Sha256)
            .unwrap();
        assert!(!valid);
    }

    /// A signature truncated to less than the modulus size must be
    /// rejected with `Ok(false)` (and must not panic or surface as
    /// `Err`). This keeps malformed signatures in the "bad signature"
    /// bucket rather than conflating them with infrastructure failures.
    #[test]
    fn pkcs1_verify_rejects_truncated_signature() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let message = b"original message";
        let mut signature = key.pkcs1_sign(message, HashAlgorithm::Sha256).unwrap();
        signature.truncate(signature.len() - 1);
        let valid = key
            .pkcs1_verify(message, &signature, HashAlgorithm::Sha256)
            .unwrap();
        assert!(!valid);
    }

    #[test]
    fn pkcs8_der_roundtrip() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let der = key.to_pkcs8_der().unwrap();
        let imported = RsaKeyPair::from_pkcs8_der(&der).unwrap();
        assert_eq!(
            key.to_components().unwrap(),
            imported.to_components().unwrap()
        );

        // Sign with the original and verify with the imported, to confirm
        // the private-key components survived the round-trip.
        let message = b"roundtrip";
        let signature = key.pkcs1_sign(message, HashAlgorithm::Sha256).unwrap();
        let valid = imported
            .pkcs1_verify(message, &signature, HashAlgorithm::Sha256)
            .unwrap();
        assert!(valid);
    }

    /// OAEP encrypt/decrypt round-trip with every supported hash algorithm.
    #[test]
    #[expect(deprecated)]
    fn oaep_roundtrip() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let payload = b"a secret message";
        for alg in [
            HashAlgorithm::Sha1,
            HashAlgorithm::Sha256,
            HashAlgorithm::Sha384,
            HashAlgorithm::Sha512,
        ] {
            let ct = key.oaep_encrypt(payload, alg).unwrap();
            let pt = key.oaep_decrypt(&ct, alg).unwrap();
            assert_eq!(pt, payload);
        }
    }

    /// PSS sign/verify round-trip with SHA-384. Each signature contains
    /// fresh random salt, so this also implicitly checks that the verifier
    /// recovers the salt from the signature rather than requiring a fixed
    /// value across backends.
    ///
    /// Uses a 2048-bit key for test speed; SHA-384's matched-strength
    /// key size is 3072 (NIST SP 800-57) but key generation in the
    /// pure-Rust backend is too slow at that size for unit tests.
    #[test]
    fn pss_sign_verify_roundtrip_sha384() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let message = b"the message that needs to be hashed before signing";
        let signature = key.pss_sign(message, HashAlgorithm::Sha384).unwrap();
        let valid = key
            .pss_verify(message, &signature, HashAlgorithm::Sha384)
            .unwrap();
        assert!(valid);
    }

    /// A tampered message must fail PSS verification with `Ok(false)`.
    #[test]
    fn pss_verify_rejects_tampered_message_sha384() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let message = b"original message";
        let signature = key.pss_sign(message, HashAlgorithm::Sha384).unwrap();
        let tampered = b"tampered message";
        let valid = key
            .pss_verify(tampered, &signature, HashAlgorithm::Sha384)
            .unwrap();
        assert!(!valid);
    }

    /// A truncated PSS signature must be rejected with `Ok(false)`.
    #[test]
    fn pss_verify_rejects_truncated_signature_sha384() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let message = b"original message";
        let mut signature = key.pss_sign(message, HashAlgorithm::Sha384).unwrap();
        signature.truncate(signature.len() - 1);
        let valid = key
            .pss_verify(message, &signature, HashAlgorithm::Sha384)
            .unwrap();
        assert!(!valid);
    }

    /// A PKCS#1 v1.5 signature must not verify as PSS (and vice versa);
    /// the two padding schemes are not interchangeable on the wire.
    #[test]
    fn pss_and_pkcs1_signatures_are_not_interchangeable() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let message = b"scheme-mismatch test";
        let pkcs1_sig = key.pkcs1_sign(message, HashAlgorithm::Sha256).unwrap();
        let pss_sig = key.pss_sign(message, HashAlgorithm::Sha256).unwrap();
        let pkcs1_as_pss = key
            .pss_verify(message, &pkcs1_sig, HashAlgorithm::Sha256)
            .unwrap();
        let pss_as_pkcs1 = key
            .pkcs1_verify(message, &pss_sig, HashAlgorithm::Sha256)
            .unwrap();
        assert!(!pkcs1_as_pss);
        assert!(!pss_as_pkcs1);
    }

    #[test]
    fn public_key_from_components_roundtrip() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let components = key.to_components().unwrap();
        let public =
            RsaPublicKey::from_components(&components.modulus, &components.public_exponent)
                .unwrap();
        assert_eq!(public.to_components().unwrap(), components);
        assert_eq!(public.to_pkcs1_der().unwrap(), key.to_pkcs1_der().unwrap());
        assert_eq!(public.modulus_size(), 256);

        let message = b"public key from components";
        let signature = key.pkcs1_sign(message, HashAlgorithm::Sha256).unwrap();
        assert!(
            public
                .pkcs1_verify(message, &signature, HashAlgorithm::Sha256)
                .unwrap()
        );
        let ciphertext = public.oaep_encrypt(message, HashAlgorithm::Sha256).unwrap();
        assert_eq!(
            key.oaep_decrypt(&ciphertext, HashAlgorithm::Sha256)
                .unwrap(),
            message
        );
    }

    #[test]
    fn pkcs8_der_rejects_non_rsa_and_empty_keys() {
        use der::asn1::OctetString;
        use x509_cert::spki::AlgorithmIdentifierOwned;

        let key = RsaKeyPair::generate(2048).unwrap();
        let der = key.to_pkcs8_der().unwrap();
        let pki = pkcs8::PrivateKeyInfoRef::from_der(&der).unwrap();
        let encode = |oid, private_key: &[u8]| {
            pkcs8::PrivateKeyInfoOwned {
                algorithm: AlgorithmIdentifierOwned {
                    oid,
                    parameters: Some(der::Any::null()),
                },
                private_key: OctetString::new(private_key).unwrap(),
                public_key: None,
            }
            .to_der()
            .unwrap()
        };

        // The original encoding is accepted.
        let valid = encode(pkcs1::ALGORITHM_OID, pki.private_key.as_bytes());
        assert!(RsaKeyPair::from_pkcs8_der(&valid).is_ok());
        // A valid RSA key labeled with another algorithm is rejected.
        let mislabeled = encode(
            const_oid::db::rfc5912::ID_EC_PUBLIC_KEY,
            pki.private_key.as_bytes(),
        );
        assert!(RsaKeyPair::from_pkcs8_der(&mislabeled).is_err());
        // An RSA PrivateKeyInfo without key material is rejected.
        let empty = encode(pkcs1::ALGORITHM_OID, &[]);
        assert!(RsaKeyPair::from_pkcs8_der(&empty).is_err());
    }

    #[test]
    fn private_components_match_pkcs8() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let der = key.to_pkcs8_der().unwrap();
        assert_private_components_match_der(&key, &der);
    }

    fn assert_private_components_match_der(key: &RsaKeyPair, der: &[u8]) {
        let components = key.to_private_components().unwrap();
        let public = key.to_components().unwrap();
        assert_eq!(components.modulus, public.modulus);
        assert_eq!(components.public_exponent, public.public_exponent);

        let pki = pkcs8::PrivateKeyInfoRef::from_der(der).unwrap();
        let decoded = pkcs1::RsaPrivateKey::from_der(pki.private_key.as_bytes()).unwrap();
        for (actual, expected) in [
            (&components.modulus, decoded.modulus),
            (&components.public_exponent, decoded.public_exponent),
            (&components.private_exponent, decoded.private_exponent),
            (&components.prime1, decoded.prime1),
            (&components.prime2, decoded.prime2),
        ] {
            assert!(!actual.is_empty());
            assert_ne!(actual[0], 0);
            assert_eq!(actual.as_slice(), expected.as_bytes());
        }
    }
}

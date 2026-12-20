// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PKCS#7 signed data verification for UEFI Secure Boot authenticated variables.
//!
//! This module intentionally implements only the PKCS#7/CMS verification shape
//! needed by UEFI Secure Boot signature database checks. It is not a general
//! purpose PKCS#7 verifier and should not be used for other PKCS#7 use cases.

#![cfg(any(
    openssl,
    all(native, windows),
    all(native, target_os = "macos"),
    rust,
    symcrypt
))]

cfg_select! {
    openssl => {
        mod ossl;
        use ossl as sys;
    }
    all(native, windows) => {
        mod win;
        use win as sys;
    }
    all(native, target_os = "macos") => {
        mod mac;
        use mac as sys;
    }
    any(rust, symcrypt) => {
        mod symcrypt_rust;
        use symcrypt_rust as sys;
    }
}

use crate::x509::X509Certificate;
use thiserror::Error;

/// A parsed PKCS#7 signedData object.
pub struct Pkcs7SignedData(sys::Pkcs7SignedDataInner);

/// An error for PKCS#7 operations.
#[cfg(not(rust))]
#[derive(Clone, Debug, Error)]
#[error("PKCS#7 operation failed")]
pub struct Pkcs7Error(#[source] super::BackendError);

/// An error for PKCS#7 operations.
#[cfg(rust)]
#[derive(Clone, Debug, Error)]
#[error("PKCS#7 operation failed while {1}")]
pub struct Pkcs7Error(#[source] der::Error, &'static str);

/// An error encountered while verifying a PKCS#7 signed data object.
// TODO: Make this Clone when RsaError becomes Clone
#[derive(Debug, Error)]
pub enum Pkcs7VerifyError {
    /// A PKCS#7 parsing or structural error.
    #[error("failed to process the PKCS#7 signed data")]
    Pkcs7(#[from] Pkcs7Error),
    /// An RSA signature verification error.
    #[error("failed to verify a signature")]
    Rsa(#[from] crate::rsa::RsaError),
    /// An X.509 certificate error.
    #[error("failed to process a certificate")]
    X509(#[from] crate::x509::X509Error),
    /// An X.509 certificate signature verification error.
    #[error("failed to verify a certificate signature")]
    X509Verify(#[from] crate::x509::X509VerifyError),
}

impl Pkcs7SignedData {
    /// Parses a DER-encoded PKCS#7 signedData object.
    pub fn from_der(data: &[u8]) -> Result<Self, Pkcs7Error> {
        sys::Pkcs7SignedDataInner::from_der(data).map(Self)
    }

    /// Encode this PKCS#7 object as DER bytes.
    #[cfg(any(test, feature = "test_helpers"))]
    pub fn to_der(&self) -> Result<Vec<u8>, Pkcs7Error> {
        self.0.to_der()
    }

    /// Creates a detached PKCS#7 signed-data object by signing `data` with the
    /// given certificate and key pair.
    #[cfg(any(test, feature = "test_helpers"))]
    pub fn sign(
        cert: &X509Certificate,
        key_pair: &crate::rsa::RsaKeyPair,
        data: &[u8],
    ) -> Result<Self, crate::rsa::RsaError> {
        sys::Pkcs7SignedDataInner::sign(cert, key_pair, data).map(Self)
    }

    /// Returns the first signer's embedded certificate and their signature.
    /// Errors if there are no or multiple signers.
    #[cfg(not(openssl))]
    pub fn signer_cert_sig(&self) -> Result<(X509Certificate, Vec<u8>), Pkcs7Error> {
        self.0.signer_cert_sig()
    }

    /// Returns every certificate embedded in the PKCS#7 SignedData's
    /// certificate bag.
    #[cfg(not(openssl))]
    pub fn embedded_certificates(&self) -> Result<Vec<X509Certificate>, Pkcs7Error> {
        self.0.embedded_certificates()
    }

    /// Verifies UEFI Secure Boot signed data against trusted certificates.
    ///
    /// This is a narrow verifier for UEFI authenticated variable / Secure Boot
    /// signature-list semantics. It does not provide full PKCS#7/CMS support
    /// and should not be used for other PKCS#7 verification scenarios.
    ///
    /// Returns `Ok(true)` when verification succeeds and `Ok(false)` when the
    /// signature, signer, or trust check fails. No certificate revocation
    /// checking is performed.
    pub fn verify_uefi(
        &self,
        trusted_certs: &[X509Certificate],
        signed_content: &[u8],
    ) -> Result<bool, Pkcs7VerifyError> {
        verify_inner(self, trusted_certs, signed_content)
    }
}

#[cfg(openssl)]
fn verify_inner(
    p7: &Pkcs7SignedData,
    trusted_certs: &[X509Certificate],
    signed_content: &[u8],
) -> Result<bool, Pkcs7VerifyError> {
    p7.0.verify(trusted_certs, signed_content)
}

/// Shared UEFI PKCS#7 verification flow.
///
/// Only RSA signer and issuer keys are supported.
///
/// 1. Require exactly one signer.
/// 2. Verify the signer's signature over the detached content.
/// 3. Walk the chain starting at the signer cert: at each step, succeed
///    if the current cert is itself trusted or is issued (and validly
///    signed) by a trusted cert.
#[cfg(not(openssl))]
fn verify_inner(
    p7: &Pkcs7SignedData,
    trusted_certs: &[X509Certificate],
    signed_content: &[u8],
) -> Result<bool, Pkcs7VerifyError> {
    let (signer, signature) = p7.signer_cert_sig()?;
    // This backend only verifies RSA signatures. A signer key that cannot be
    // extracted (unsupported key type or backend failure) or is not RSA is a
    // verification failure, returned as `Ok(false)` per `verify_uefi`'s
    // documented contract rather than surfaced as an error.
    let Some(signer_key) = signer.public_key().ok().and_then(|key| key.rsa()) else {
        return Ok(false);
    };
    if !signer_key.pkcs1_verify(signed_content, &signature, crate::HashAlgorithm::Sha256)? {
        return Ok(false);
    }

    let embedded = p7.embedded_certificates()?;
    let trusted_ders: Vec<Vec<u8>> = trusted_certs
        .iter()
        .map(X509Certificate::to_der)
        .collect::<Result<_, _>>()?;
    // Walk the chain. At each step:
    //   - succeed if `current` equals any trusted cert (full DER equality,
    //     not just issuer DN + serial number),
    //   - else succeed if any trusted cert issued `current` and that
    //     issuer's signature on `current` verifies,
    //   - else step up to an embedded cert that issued `current` (and
    //     whose signature verifies).
    let mut visited = std::collections::HashSet::new();
    let mut current = &signer;
    'outer: loop {
        let current_der = current.to_der()?;
        if !visited.insert(current_der.clone()) {
            return Ok(false);
        }

        for (trusted, trusted_der) in trusted_certs.iter().zip(&trusted_ders) {
            if *trusted_der == current_der {
                return Ok(true);
            }
            let issuer_verifies = trusted.issued(current)?
                && match trusted.public_key().ok().and_then(|key| key.rsa()) {
                    Some(key) => current.verify(&crate::x509::X509PublicKey::Rsa(key))?,
                    None => false,
                };
            if issuer_verifies {
                return Ok(true);
            }
        }

        for candidate in &embedded {
            let candidate_der = candidate.to_der()?;
            if visited.contains(&candidate_der) {
                continue;
            }
            let issuer_verifies = candidate.issued(current)?
                && match candidate.public_key().ok().and_then(|key| key.rsa()) {
                    Some(key) => current.verify(&crate::x509::X509PublicKey::Rsa(key))?,
                    None => false,
                };
            if issuer_verifies {
                current = candidate;
                continue 'outer;
            }
        }

        return Ok(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rsa::RsaKeyPair;
    use crate::x509::X509SelfSignedOptions;

    /// The detached content used by the cross-backend verification tests.
    const SIGNED_CONTENT: &[u8] = b"openvmm pkcs7 cross-backend test data";

    /// Build a self-signed cert + detached PKCS#7 signature over
    /// `SIGNED_CONTENT`. Used to generate fresh fixtures inside each test
    /// rather than reading them from disk.
    fn make_fixture() -> (X509Certificate, Pkcs7SignedData) {
        let key = RsaKeyPair::generate(2048).unwrap();
        let cert = X509Certificate::build_self_signed((&key).into(), &Default::default()).unwrap();
        let p7 = Pkcs7SignedData::sign(&cert, &key, SIGNED_CONTENT).unwrap();
        (cert, p7)
    }

    /// Garbage input must not panic and must surface as an `Err`. This
    /// guards against unchecked DER parsing across backends.
    #[test]
    fn from_der_rejects_garbage() {
        assert!(Pkcs7SignedData::from_der(&[]).is_err());
        assert!(Pkcs7SignedData::from_der(&[0xff, 0x00, 0x01, 0x02]).is_err());
    }

    /// A PKCS#7 detached signature must verify against the issuing cert using
    /// UEFI Secure Boot trust semantics across all supported backends. This is
    /// the main cross-backend coverage for the UEFI verification path.
    #[test]
    fn verify_with_trusted_cert_succeeds() {
        let (cert, p7) = make_fixture();
        assert!(p7.verify_uefi(&[cert], SIGNED_CONTENT).unwrap());
    }

    /// Helper: verification failures must surface as `Ok(false)`. Backend
    /// errors are reserved for exceptional conditions, not rejected signatures
    /// or trust failures.
    fn assert_verify_rejected(result: Result<bool, Pkcs7VerifyError>) {
        match result {
            Ok(false) => {}
            Err(err) => panic!("verify returned unexpected error: {err}"),
            Ok(true) => panic!("verify unexpectedly succeeded"),
        }
    }

    /// Verifying with content that does not match the signed digest
    /// must not succeed. This is the contract that
    /// `authenticate_variable` in the UEFI nvram service relies on.
    #[test]
    fn verify_rejects_tampered_content() {
        let (cert, p7) = make_fixture();
        let mut tampered = SIGNED_CONTENT.to_vec();
        tampered[0] ^= 0xff;
        assert_verify_rejected(p7.verify_uefi(&[cert], &tampered));
    }

    /// A truncated detached content must not verify.
    #[test]
    fn verify_rejects_truncated_content() {
        let (cert, p7) = make_fixture();
        let truncated = &SIGNED_CONTENT[..SIGNED_CONTENT.len() - 1];
        assert_verify_rejected(p7.verify_uefi(&[cert], truncated));
    }

    /// An empty trust store must cause verification to fail (no trust
    /// anchor available).
    #[test]
    fn verify_with_empty_store_fails() {
        let (_cert, p7) = make_fixture();
        assert_verify_rejected(p7.verify_uefi(&[], SIGNED_CONTENT));
    }

    /// Verification should try every trusted certificate supplied by the
    /// caller. An unrelated cert must not prevent a later matching cert from
    /// succeeding.
    #[test]
    fn verify_with_later_trusted_cert_succeeds() {
        let (cert, p7) = make_fixture();
        let key = RsaKeyPair::generate(2048).unwrap();
        let other = X509Certificate::build_self_signed(
            (&key).into(),
            &X509SelfSignedOptions {
                common_name: "other.test.openvmm",
                ..Default::default()
            },
        )
        .unwrap();
        let certs = vec![other, cert];

        assert!(p7.verify_uefi(&certs, SIGNED_CONTENT).unwrap());
    }

    /// A store populated only with an unrelated cert must cause
    /// verification to fail.
    #[test]
    fn verify_with_unrelated_cert_fails() {
        let (_cert, p7) = make_fixture();
        let key = RsaKeyPair::generate(2048).unwrap();
        let other = X509Certificate::build_self_signed(
            (&key).into(),
            &X509SelfSignedOptions {
                common_name: "other.test.openvmm",
                ..Default::default()
            },
        )
        .unwrap();
        assert_verify_rejected(p7.verify_uefi(&[other], SIGNED_CONTENT));
    }

    /// Full sign + UEFI verification roundtrip using freshly generated keys.
    #[test]
    fn sign_verify_roundtrip() {
        let key = RsaKeyPair::generate(2048).unwrap();
        let cert = X509Certificate::build_self_signed((&key).into(), &Default::default()).unwrap();
        let content = b"hello pkcs7 roundtrip";
        let p7 = Pkcs7SignedData::sign(&cert, &key, content).unwrap();
        assert!(p7.verify_uefi(&[cert], content).unwrap());
    }

    /// Cross-check: a freshly produced signature must fail verification
    /// against a different cert's store.
    #[test]
    fn sign_verify_rejects_wrong_store() {
        let signer_key = RsaKeyPair::generate(2048).unwrap();
        let signer_cert =
            X509Certificate::build_self_signed((&signer_key).into(), &Default::default()).unwrap();
        let other_key = RsaKeyPair::generate(2048).unwrap();
        let other_cert = X509Certificate::build_self_signed(
            (&other_key).into(),
            &X509SelfSignedOptions {
                common_name: "other.test.openvmm",
                ..Default::default()
            },
        )
        .unwrap();
        let content = b"wrong-store content";
        let p7 = Pkcs7SignedData::sign(&signer_cert, &signer_key, content).unwrap();
        assert_verify_rejected(p7.verify_uefi(&[other_cert], content));
    }

    /// Regression test: a different key/certificate that shares the same
    /// issuer DN and serial number as a trusted certificate must NOT pass
    /// verification.
    #[test]
    fn verify_rejects_spoofed_issuer_and_serial() {
        let trusted_key = RsaKeyPair::generate(2048).unwrap();
        let trusted_cert =
            X509Certificate::build_self_signed((&trusted_key).into(), &Default::default()).unwrap();

        let untrusted_key = RsaKeyPair::generate(2048).unwrap();
        let spoofed_cert =
            X509Certificate::build_self_signed((&untrusted_key).into(), &Default::default())
                .unwrap();

        assert_eq!(
            trusted_cert.issuer_dn().unwrap(),
            spoofed_cert.issuer_dn().unwrap()
        );
        assert_eq!(
            trusted_cert.serial_number().unwrap(),
            spoofed_cert.serial_number().unwrap()
        );
        assert_ne!(
            trusted_cert.to_der().unwrap(),
            spoofed_cert.to_der().unwrap()
        );

        let p7 = Pkcs7SignedData::sign(&spoofed_cert, &untrusted_key, SIGNED_CONTENT).unwrap();
        assert_verify_rejected(p7.verify_uefi(&[trusted_cert], SIGNED_CONTENT));
    }

    /// Stress test PKCS#7 UEFI trust verification across spoofed identities,
    /// tampered signatures, multiple/zero signers, self-signed cycles,
    /// multi-cert trust stores, and two-level CA chains.
    #[test]
    fn verify_uefi_hardening_edge_vectors() {
        let trusted_key = RsaKeyPair::generate(2048).unwrap();
        let trusted_cert =
            X509Certificate::build_self_signed((&trusted_key).into(), &Default::default()).unwrap();

        let attacker_key = RsaKeyPair::generate(2048).unwrap();
        let spoofed_cert =
            X509Certificate::build_self_signed((&attacker_key).into(), &Default::default())
                .unwrap();

        let other_key = RsaKeyPair::generate(2048).unwrap();
        let other_cert = X509Certificate::build_self_signed(
            (&other_key).into(),
            &X509SelfSignedOptions {
                common_name: "other-ca.test.openvmm",
                ..Default::default()
            },
        )
        .unwrap();

        let trusted_der = trusted_cert.to_der().unwrap();
        let trusted_copy = || X509Certificate::from_der(&trusted_der).unwrap();

        // 1. Matching DER with valid signature succeeds.
        let valid_p7 = Pkcs7SignedData::sign(&trusted_cert, &trusted_key, SIGNED_CONTENT).unwrap();
        assert!(
            valid_p7
                .verify_uefi(std::slice::from_ref(&trusted_cert), SIGNED_CONTENT)
                .unwrap()
        );

        // 2. Spoofed cert with identical (issuer_dn, serial_number) rejected even
        // when trusted store has multiple certs.
        let spoofed_p7 =
            Pkcs7SignedData::sign(&spoofed_cert, &attacker_key, SIGNED_CONTENT).unwrap();
        assert_verify_rejected(
            spoofed_p7.verify_uefi(&[other_cert, trusted_copy()], SIGNED_CONTENT),
        );

        // 3. Matching DER with tampered signature bytes is rejected.
        let mut tampered_der = valid_p7.to_der().unwrap();
        let last = tampered_der.len() - 1;
        tampered_der[last] ^= 0x01;
        let tampered_p7 = Pkcs7SignedData::from_der(&tampered_der).unwrap();
        assert_verify_rejected(tampered_p7.verify_uefi(&[trusted_copy()], SIGNED_CONTENT));

        // 4. Empty trust store with self-signed cert terminates cleanly as Ok(false).
        assert_verify_rejected(valid_p7.verify_uefi(&[], SIGNED_CONTENT));

        // 5. Multiple signers, zero signers, non-detached content, and self-signed
        // extra embedded certs in CMS SignedData.
        #[cfg(all(not(openssl), not(windows)))]
        {
            use cms::content_info::ContentInfo;
            use cms::signed_data::SignedData;
            use der::Decode;
            use der::Encode;

            let valid_der = valid_p7.to_der().unwrap();
            let ci = ContentInfo::from_der(&valid_der).unwrap();
            let mut sd = ci.content.decode_as::<SignedData>().unwrap();
            let orig_signer = sd.signer_infos.0.get(0).unwrap().clone();
            let mut dup_signer = orig_signer.clone();
            let mut sig = dup_signer.signature.as_bytes().to_vec();
            sig[0] ^= 0xff;
            dup_signer.signature = der::asn1::OctetString::new(sig).unwrap();
            sd.signer_infos.0.insert(dup_signer).unwrap();
            let sd_der = sd.to_der().unwrap();
            let multi_ci = ContentInfo {
                content_type: const_oid::db::rfc5911::ID_SIGNED_DATA,
                content: der::AnyRef::try_from(sd_der.as_slice()).unwrap().into(),
            };
            let multi_p7 = Pkcs7SignedData::from_der(&multi_ci.to_der().unwrap()).unwrap();
            assert!(
                multi_p7.verify_uefi(&[trusted_copy()], SIGNED_CONTENT).is_err(),
                "PKCS#7 with multiple signers must be rejected"
            );

            // 6. Zero signers in CMS SignedData must fail.
            let mut empty_sd = ci.content.decode_as::<SignedData>().unwrap();
            empty_sd.signer_infos = cms::signed_data::SignerInfos(der::asn1::SetOfVec::new());
            let empty_sd_der = empty_sd.to_der().unwrap();
            let zero_ci = ContentInfo {
                content_type: const_oid::db::rfc5911::ID_SIGNED_DATA,
                content: der::AnyRef::try_from(empty_sd_der.as_slice())
                    .unwrap()
                    .into(),
            };
            let zero_der = zero_ci.to_der().unwrap();
            assert!(
                Pkcs7SignedData::from_der(&zero_der)
                    .and_then(|p| p.signer_cert_sig())
                    .is_err(),
                "PKCS#7 with zero signers must be rejected"
            );

            // 7. Embedded spoofed cert + extra unrelated self-signed cert in bag
            // must still terminate cleanly and reject against real trusted cert.
            let mut spoof_ci = ContentInfo::from_der(&spoofed_p7.to_der().unwrap()).unwrap();
            let mut spoof_sd = spoof_ci.content.decode_as::<SignedData>().unwrap();
            let trusted_parsed = x509_cert::Certificate::from_der(&trusted_der).unwrap();
            if let Some(ref mut bag) = spoof_sd.certificates {
                // Embed the real trusted cert alongside the spoofed signer cert!
                // Because spoofed_cert was NOT signed by trusted_cert and their
                // DERs differ, this MUST still fail.
                let _ = bag
                    .0
                    .insert(cms::cert::CertificateChoices::Certificate(trusted_parsed));
            }
            let spoof_sd_der = spoof_sd.to_der().unwrap();
            spoof_ci.content = der::AnyRef::try_from(spoof_sd_der.as_slice())
                .unwrap()
                .into();
            let mixed_p7 = Pkcs7SignedData::from_der(&spoof_ci.to_der().unwrap()).unwrap();
            assert_verify_rejected(mixed_p7.verify_uefi(&[trusted_copy()], SIGNED_CONTENT));
        }
    }

    // Test: Repeatedly sign distinct content with independent keys concurrently.
    // Expected: Signatures verify only their own content, and signing cleanup never crashes.
    #[test]
    fn concurrent_signing_survives_helper_cleanup() {
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for worker in 0..8u8 {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    let key = RsaKeyPair::generate(2048).unwrap();
                    let cert =
                        X509Certificate::build_self_signed((&key).into(), &Default::default())
                            .unwrap();
                    for sequence in 0..16u8 {
                        let content = [worker, sequence, 0, 0xff];
                        let signed = Pkcs7SignedData::sign(&cert, &key, &content).unwrap();
                        assert!(
                            signed
                                .verify_uefi(std::slice::from_ref(&cert), &content)
                                .unwrap()
                        );
                        let mut other_content = content;
                        other_content[0] ^= 1;
                        assert!(
                            !signed
                                .verify_uefi(std::slice::from_ref(&cert), &other_content)
                                .unwrap()
                        );
                    }
                });
            }
        });
    }
}

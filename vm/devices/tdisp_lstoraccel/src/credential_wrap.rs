// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Wrapping namespace auth credentials for the wrapping key (tdi_pub) a local
//! storage accelerator reports in its TDI interface report.
//!
//! While no media encryption key is loaded, the device reports tdi_pub, a
//! P-384 public key, in DEVICE_SPECIFIC_INFO and signs that field with the key
//! of the leaf certificate of its SPDM certificate chain. The auth credential
//! is wrapped with tmp_aes, derived by ECDH between tdi_pub and an ephemeral
//! CSP key, using AES key wrap with padding (RFC 5649).
//!
//! The device discards tdi_pub whenever the TDI leaves the RUN state, so a
//! wrapped auth credential can only be delivered under the bind that produced
//! the report.

use crate::credential_store::CREDENTIAL_LEN;
use crate::credential_store::LstoraccelCredentialStore;
use crate::credential_store::NamespaceCredentialKey;
use crate::key_info::KeyInfo;
use crate::key_info::P384_COORD_LEN;
use crate::key_info::P384_PUB_KEY_LEN;
use crate::key_info::deserialize_key_info;
use crate::split_report_signature;
use anyhow::Context;
use crypto::HashAlgorithm;
use crypto::aes_kwp::AesKeyWrap;
use crypto::ecdsa::EcdsaCurve;
use crypto::ecdsa::EcdsaKeyPair;
use crypto::ecdsa::EcdsaPublicKey;
use crypto::ecdsa::EcdsaPublicKeyComponents;
use crypto::ecdsa::EcdsaSignature;
use crypto::ecdsa::EcdsaSignatureComponents;
// TODO: use secret types from the crypto crate that zeroize on drop, once it
// has them, and drop the direct zeroize dependency.
use zeroize::Zeroizing;

const SHARED_SECRET_LEN: usize = P384_COORD_LEN;
const TMP_AES_LEN: usize = 32;

/// Size of a wrapped auth credential. Key wrap with padding adds one 8-byte
/// block.
pub const WRAPPED_AUTH_CREDENTIAL_LEN: usize = CREDENTIAL_LEN + 8;

/// What the device needs to recover a namespace auth credential: the wrapped
/// auth credential and the CSP public key it needs to derive tmp_aes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCredentialEnvelope {
    /// The ephemeral CSP public key as big-endian Qx || Qy.
    pub csp_pub_key: [u8; P384_PUB_KEY_LEN],
    /// The auth credential wrapped with tmp_aes using AES key wrap with
    /// padding (RFC 5649).
    pub wrapped_auth_credential: [u8; WRAPPED_AUTH_CREDENTIAL_LEN],
}

/// Wraps the auth credential for `namespace_key` for the wrapping key
/// (tdi_pub) reported in `device_specific_info`.
///
/// Uses the stored auth credential for `namespace_key`, generating and
/// persisting one first if none exists. Nothing is stored unless the report
/// verifies.
///
/// * `device_specific_info` - DEVICE_SPECIFIC_INFO from the TDI report of the
///   current bind.
/// * `spdm_leaf_pub_key` - The public key of the leaf certificate of the
///   device's SPDM certificate chain. The caller must already have validated
///   that chain.
/// * `namespace_key` - Identifies the namespace whose auth credential is
///   wrapped.
/// * `store` - The credential store.
///
/// If the report does not verify, the device must not be used. If the error
/// came from persisting the auth credential, or the returned future is dropped
/// before it completes, discard and reopen `store` before using it again.
pub async fn wrap_auth_credential(
    device_specific_info: &[u8],
    spdm_leaf_pub_key: &EcdsaPublicKey,
    namespace_key: &NamespaceCredentialKey,
    store: &mut LstoraccelCredentialStore,
) -> anyhow::Result<AuthCredentialEnvelope> {
    let tdi_pub_key = verified_tdi_pub_key(device_specific_info, spdm_leaf_pub_key)?;

    let auth_credential = match store.get(namespace_key) {
        Some(auth_credential) => Zeroizing::new(*auth_credential),
        None => {
            let mut auth_credential = Zeroizing::new([0; CREDENTIAL_LEN]);
            getrandom::fill(&mut auth_credential[..])
                .map_err(|e| anyhow::anyhow!("failed to generate an auth credential: {e}"))?;
            store
                .put(namespace_key, &auth_credential)
                .await
                .context("failed to persist the auth credential")?;
            auth_credential
        }
    };

    ecdh_kwp_wrap(&tdi_pub_key, &auth_credential)
}

/// Verifies the signature over DEVICE_SPECIFIC_INFO and returns the wrapping
/// key (tdi_pub) it reports.
fn verified_tdi_pub_key(
    device_specific_info: &[u8],
    spdm_leaf_pub_key: &EcdsaPublicKey,
) -> anyhow::Result<EcdsaPublicKey> {
    let (signed, signature) = split_report_signature(device_specific_info)?;
    let (r, s) = signature.split_at(P384_COORD_LEN);
    let signature = EcdsaSignature::from_components(
        EcdsaCurve::P384,
        &EcdsaSignatureComponents {
            r: r.to_vec(),
            s: s.to_vec(),
        },
    )
    .context("invalid report signature encoding")?;
    let valid = spdm_leaf_pub_key
        .verify(signed, &signature, HashAlgorithm::Sha384)
        .context("failed to verify the report signature")?;
    anyhow::ensure!(valid, "report signature does not verify");

    let (key_info, _) = deserialize_key_info(signed)?;
    let KeyInfo::NotLoaded {
        wrapping_key: tdi_pub_key,
    } = key_info
    else {
        anyhow::bail!("device already holds a media encryption key");
    };
    let (qx, qy) = tdi_pub_key.split_at(P384_COORD_LEN);
    EcdsaPublicKey::from_public_key_bytes(
        EcdsaCurve::P384,
        &EcdsaPublicKeyComponents {
            qx: qx.to_vec(),
            qy: qy.to_vec(),
        },
    )
    .context("reported wrapping key is not a P-384 point")
}

fn ecdh_kwp_wrap(
    tdi_pub_key: &EcdsaPublicKey,
    auth_credential: &[u8; CREDENTIAL_LEN],
) -> anyhow::Result<AuthCredentialEnvelope> {
    let csp_key_pair =
        EcdsaKeyPair::generate(EcdsaCurve::P384).context("failed to generate the CSP key pair")?;
    let shared = Zeroizing::new(
        csp_key_pair
            .derive_shared_secret(tdi_pub_key)
            .context("ECDH with the wrapping key failed")?,
    );
    let tmp_aes = derive_tmp_aes(&shared)?;

    let kwp = AesKeyWrap::new(tmp_aes.as_ref()).context("failed to create the key wrap cipher")?;
    let wrapped = kwp
        .wrapper()
        .context("failed to create the key wrap context")?
        .wrap(auth_credential)
        .context("failed to wrap the auth credential")?;
    let wrapped_auth_credential = <[u8; WRAPPED_AUTH_CREDENTIAL_LEN]>::try_from(wrapped.as_slice())
        .map_err(|_| anyhow::anyhow!("wrapped auth credential is {} bytes", wrapped.len()))?;

    Ok(AuthCredentialEnvelope {
        csp_pub_key: raw_public_key(&csp_key_pair)?,
        wrapped_auth_credential,
    })
}

/// Derives the temporary AES key (tmp_aes) the way the device firmware
/// currently does, with no KDF.
///
/// The shared secret is the 48-byte big-endian X coordinate. The firmware
/// keeps its low 256 bits (`shared[16..]`) and stores them little-endian, so
/// tmp_aes is those 32 bytes in reverse order. This matches the firmware
/// and is not required by ECDH or AES.
// TODO: switch to the KBKDF (HMAC-SHA384) once the device firmware uses it.
fn derive_tmp_aes(shared: &[u8]) -> anyhow::Result<Zeroizing<[u8; TMP_AES_LEN]>> {
    anyhow::ensure!(
        shared.len() == SHARED_SECRET_LEN,
        "shared secret is {} bytes, expected {SHARED_SECRET_LEN}",
        shared.len()
    );
    let mut tmp_aes = Zeroizing::new([0; TMP_AES_LEN]);
    for (k, s) in tmp_aes.iter_mut().zip(shared.iter().rev()) {
        *k = *s;
    }
    Ok(tmp_aes)
}

/// Encodes a public key as big-endian Qx || Qy.
fn raw_public_key(key: &EcdsaPublicKey) -> anyhow::Result<[u8; P384_PUB_KEY_LEN]> {
    let public = key
        .public_key_bytes()
        .context("failed to encode the public key")?;
    anyhow::ensure!(
        public.qx.len() == P384_COORD_LEN && public.qy.len() == P384_COORD_LEN,
        "unexpected P-384 coordinate size"
    );
    let mut raw = [0; P384_PUB_KEY_LEN];
    raw[..P384_COORD_LEN].copy_from_slice(&public.qx);
    raw[P384_COORD_LEN..].copy_from_slice(&public.qy);
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_info::SHA384_DIGEST_SIZE;
    use crate::key_info::serialize_key_info;
    use nvme_spec::tdisp::NvmeTdispInfo;
    use pal_async::async_test;
    use test_with_tracing::test;
    use vmcore::non_volatile_store::EphemeralNonVolatileStore;
    use zerocopy::FromZeros;
    use zerocopy::IntoBytes;

    const NAMESPACE_KEY: NamespaceCredentialKey = NamespaceCredentialKey {
        vsn: [1; 20],
        nsid: 1,
    };

    struct Device {
        tdi_key_pair: EcdsaKeyPair,
        signer: EcdsaKeyPair,
    }

    impl Device {
        fn new() -> Self {
            Self {
                tdi_key_pair: EcdsaKeyPair::generate(EcdsaCurve::P384).unwrap(),
                signer: EcdsaKeyPair::generate(EcdsaCurve::P384).unwrap(),
            }
        }

        /// DEVICE_SPECIFIC_INFO reporting `key_info`, signed by this device.
        fn report(&self, key_info: &KeyInfo<'_>) -> Vec<u8> {
            let mut data = serialize_key_info(key_info);
            data.extend_from_slice(NvmeTdispInfo::new_zeroed().as_bytes());
            let signature = self
                .signer
                .sign(&data, HashAlgorithm::Sha384)
                .unwrap()
                .to_components()
                .unwrap();
            data.extend_from_slice(&signature.r);
            data.extend_from_slice(&signature.s);
            data
        }

        fn not_loaded_report(&self) -> Vec<u8> {
            self.report(&KeyInfo::NotLoaded {
                wrapping_key: &raw_public_key(&self.tdi_key_pair).unwrap(),
            })
        }

        /// Recovers the auth credential the way the device firmware does.
        fn unwrap(&self, envelope: &AuthCredentialEnvelope) -> Vec<u8> {
            let (qx, qy) = envelope.csp_pub_key.split_at(P384_COORD_LEN);
            let csp_pub_key = EcdsaPublicKey::from_public_key_bytes(
                EcdsaCurve::P384,
                &EcdsaPublicKeyComponents {
                    qx: qx.to_vec(),
                    qy: qy.to_vec(),
                },
            )
            .unwrap();
            let shared = self
                .tdi_key_pair
                .derive_shared_secret(&csp_pub_key)
                .unwrap();
            // The last 32 bytes of the shared secret, reversed.
            let tmp_aes: Vec<u8> = shared[16..].iter().rev().copied().collect();
            AesKeyWrap::new(&tmp_aes)
                .unwrap()
                .unwrapper()
                .unwrap()
                .unwrap(&envelope.wrapped_auth_credential)
                .unwrap()
        }
    }

    async fn new_store() -> LstoraccelCredentialStore {
        LstoraccelCredentialStore::open(EphemeralNonVolatileStore::new_boxed())
            .await
            .unwrap()
    }

    #[async_test]
    async fn device_recovers_the_stored_auth_credential() {
        let device = Device::new();
        let mut store = new_store().await;

        let first = wrap_auth_credential(
            &device.not_loaded_report(),
            &device.signer,
            &NAMESPACE_KEY,
            &mut store,
        )
        .await
        .unwrap();
        let auth_credential = *store.get(&NAMESPACE_KEY).unwrap();
        assert_eq!(device.unwrap(&first), auth_credential);

        // A new bind reports a new tdi_pub; the stored auth credential is
        // reused.
        let device = Device {
            tdi_key_pair: EcdsaKeyPair::generate(EcdsaCurve::P384).unwrap(),
            ..device
        };
        let second = wrap_auth_credential(
            &device.not_loaded_report(),
            &device.signer,
            &NAMESPACE_KEY,
            &mut store,
        )
        .await
        .unwrap();
        assert_ne!(first.csp_pub_key, second.csp_pub_key);
        assert_eq!(device.unwrap(&second), auth_credential);
    }

    #[async_test]
    async fn unverified_reports_are_rejected_without_storing() {
        let device = Device::new();
        let report = device.not_loaded_report();
        let other_signer = EcdsaKeyPair::generate(EcdsaCurve::P384).unwrap();

        let mut tampered = report.clone();
        tampered[3] ^= 1;
        let mut bad_signature = report.clone();
        *bad_signature.last_mut().unwrap() ^= 1;

        let cases: [(&[u8], &EcdsaPublicKey); 3] = [
            (&report, &other_signer),
            (&tampered, &device.signer),
            (&bad_signature, &device.signer),
        ];
        for (data, signer) in cases {
            let mut store = new_store().await;
            assert!(
                wrap_auth_credential(data, signer, &NAMESPACE_KEY, &mut store)
                    .await
                    .is_err()
            );
            assert!(store.get(&NAMESPACE_KEY).is_none());
        }
    }

    #[async_test]
    async fn unusable_device_keys_are_rejected_without_storing() {
        let device = Device::new();
        let mut off_curve = raw_public_key(&device.tdi_key_pair).unwrap();
        off_curve[P384_PUB_KEY_LEN - 1] ^= 1;

        for report in [
            device.report(&KeyInfo::NotLoaded {
                wrapping_key: &off_curve,
            }),
            device.report(&KeyInfo::Loaded {
                confirmation_digest: &[0x5a; SHA384_DIGEST_SIZE],
            }),
        ] {
            let mut store = new_store().await;
            assert!(
                wrap_auth_credential(&report, &device.signer, &NAMESPACE_KEY, &mut store)
                    .await
                    .is_err()
            );
            assert!(store.get(&NAMESPACE_KEY).is_none());
        }
    }
}

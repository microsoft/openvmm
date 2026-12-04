// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! AES key wrap with padding (RFC 5649).

#![cfg(any(
    openssl,
    symcrypt,
    all(native, windows),
    all(native, target_os = "macos")
))]

cfg_select! {
    openssl => {
        mod ossl;
        use ossl as sys;
    }
    symcrypt => {
        mod symcrypt;
        use symcrypt as sys;
    }
    all(native, windows) => {
        mod win;
        use win as sys;
    }
    all(native, target_os = "macos") => {
        mod mac;
        use mac as sys;
    }
}

#[cfg(any(all(native, windows), all(native, target_os = "macos")))]
mod kwp;

use thiserror::Error;

/// An error for AES key wrap operations.
#[derive(Clone, Debug, Error)]
#[error(transparent)]
pub struct AesKeyWrapError(AesKeyWrapErrorInner);

#[derive(Clone, Debug, Error)]
enum AesKeyWrapErrorInner {
    /// The wrapping key size is not 16, 24, or 32 bytes.
    #[error("invalid wrapping key size {0}, expected 16, 24, or 32 bytes")]
    InvalidKeySize(usize),
    /// The wrapped payload is shorter than 16 bytes or is not a multiple of 8 bytes.
    #[error(
        "invalid wrapped payload size {0}, expected at least 16 bytes and a multiple of 8 bytes"
    )]
    InvalidWrappedSize(usize),
    /// A backend cryptographic error occurred.
    #[error("AES key wrap operation failed")]
    Backend(#[source] super::BackendError),
}

/// AES key wrap with padding (RFC 5649).
///
/// The wrapping key must be 16, 24, or 32 bytes (128, 192, or 256 bits).
pub struct AesKeyWrap(sys::AesKeyWrapInner);

impl AesKeyWrap {
    /// Creates a new AES key wrap context.
    ///
    /// `key` must be 16, 24, or 32 bytes.
    pub fn new(key: &[u8]) -> Result<Self, AesKeyWrapError> {
        sys::AesKeyWrapInner::new(key).map(Self)
    }

    /// Returns a context for wrapping keys.
    pub fn wrapper(&self) -> Result<AesKeyWrapCtx<'_>, AesKeyWrapError> {
        Ok(AesKeyWrapCtx(self.0.wrap_ctx()?))
    }

    /// Returns a context for unwrapping keys.
    pub fn unwrapper(&self) -> Result<AesKeyUnwrapCtx<'_>, AesKeyWrapError> {
        Ok(AesKeyUnwrapCtx(self.0.unwrap_ctx()?))
    }
}

/// Context for AES key wrapping.
pub struct AesKeyWrapCtx<'a>(sys::AesKeyWrapCtxInner<'a>);

impl AesKeyWrapCtx<'_> {
    /// Wraps `payload` using AES key wrap with padding (RFC 5649).
    pub fn wrap(&mut self, payload: &[u8]) -> Result<Vec<u8>, AesKeyWrapError> {
        self.0.wrap(payload)
    }
}

/// Context for AES key unwrapping.
pub struct AesKeyUnwrapCtx<'a>(sys::AesKeyUnwrapCtxInner<'a>);

impl AesKeyUnwrapCtx<'_> {
    /// Unwraps `wrapped_payload` using AES key unwrap with padding (RFC 5649).
    ///
    /// `wrapped_payload` must be at least 16 bytes and a multiple of 8 bytes.
    pub fn unwrap(&mut self, wrapped_payload: &[u8]) -> Result<Vec<u8>, AesKeyWrapError> {
        if wrapped_payload.len() < 16 || !wrapped_payload.len().is_multiple_of(8) {
            return Err(AesKeyWrapError(AesKeyWrapErrorInner::InvalidWrappedSize(
                wrapped_payload.len(),
            )));
        }
        self.0.unwrap(wrapped_payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_key_wrap_with_padding_kat() {
        const KEK: [u8; 24] = [
            0x58, 0x40, 0xdf, 0x6e, 0x29, 0xb0, 0x2a, 0xf1, 0xab, 0x49, 0x3b, 0x70, 0x5b, 0xf1,
            0x6e, 0xa1, 0xae, 0x83, 0x38, 0xf4, 0xdc, 0xc1, 0x76, 0xa8,
        ];
        const KEY20: [u8; 20] = [
            0xc3, 0x7b, 0x7e, 0x64, 0x92, 0x58, 0x43, 0x40, 0xbe, 0xd1, 0x22, 0x07, 0x80, 0x89,
            0x41, 0x15, 0x50, 0x68, 0xf7, 0x38,
        ];
        const WRAP20: [u8; 32] = [
            0x13, 0x8b, 0xde, 0xaa, 0x9b, 0x8f, 0xa7, 0xfc, 0x61, 0xf9, 0x77, 0x42, 0xe7, 0x22,
            0x48, 0xee, 0x5a, 0xe6, 0xae, 0x53, 0x60, 0xd1, 0xae, 0x6a, 0x5f, 0x54, 0xf3, 0x73,
            0xfa, 0x54, 0x3b, 0x6a,
        ];
        const KEY7: [u8; 7] = [0x46, 0x6f, 0x72, 0x50, 0x61, 0x73, 0x69];
        const WRAP7: [u8; 16] = [
            0xaf, 0xbe, 0xb0, 0xf0, 0x7d, 0xfb, 0xf5, 0x41, 0x92, 0x00, 0xf2, 0xcc, 0xb5, 0x0b,
            0xb2, 0x4f,
        ];

        let kek = AesKeyWrap::new(&KEK).unwrap();

        let wrapped_key = kek.wrapper().unwrap().wrap(&KEY20).unwrap();
        assert_eq!(wrapped_key, WRAP20);

        let unwrapped_key = kek.unwrapper().unwrap().unwrap(&WRAP20).unwrap();
        assert_eq!(unwrapped_key, KEY20);

        let wrapped_key = kek.wrapper().unwrap().wrap(&KEY7).unwrap();
        assert_eq!(wrapped_key, WRAP7);

        let unwrapped_key = kek.unwrapper().unwrap().unwrap(&WRAP7).unwrap();
        assert_eq!(unwrapped_key, KEY7);
    }

    #[test]
    fn aes_key_wrap_with_padding_roundtrip() {
        const KEY: [u8; 32] = [
            0x3f, 0xf4, 0xdb, 0xdb, 0x74, 0xd9, 0x3d, 0x22, 0x35, 0xc6, 0x7c, 0x9e, 0x17, 0x6a,
            0x88, 0x7f, 0xf9, 0x11, 0xd6, 0x5b, 0x5a, 0x56, 0x06, 0xa7, 0xfb, 0x52, 0x58, 0xfc,
            0x4e, 0x76, 0xce, 0x49,
        ];

        const AES_WRAPPED_KEY: [u8; 40] = [
            0x56, 0x53, 0xe9, 0x29, 0xa9, 0x35, 0x0c, 0x32, 0xd0, 0x24, 0x22, 0xb4, 0x98, 0xe1,
            0x13, 0xe7, 0x4a, 0x81, 0xc1, 0xf3, 0xb2, 0xa6, 0x27, 0x70, 0x6e, 0x0d, 0x12, 0x97,
            0xfd, 0xa5, 0x07, 0x0a, 0x5e, 0xb0, 0xd2, 0xde, 0xb2, 0x8a, 0x06, 0x72,
        ];

        const WRAPPING_KEY: [u8; 32] = [
            0x10, 0x84, 0xD2, 0x2F, 0x53, 0x5F, 0xD3, 0x10, 0xE2, 0xC6, 0x17, 0x31, 0x3D, 0xCA,
            0xE7, 0xEF, 0x19, 0xDD, 0x45, 0x2A, 0xED, 0x1C, 0xE6, 0xB1, 0xBE, 0xF5, 0xB9, 0xD0,
            0x1B, 0xF1, 0x5F, 0x44,
        ];

        let kw = AesKeyWrap::new(&WRAPPING_KEY).unwrap();

        let wrapped_key = kw.wrapper().unwrap().wrap(&KEY).unwrap();
        assert_eq!(wrapped_key, AES_WRAPPED_KEY);

        let unwrapped_key = kw.unwrapper().unwrap().unwrap(&AES_WRAPPED_KEY).unwrap();
        assert_eq!(unwrapped_key, KEY);
    }
}

#[cfg(test)]
mod integrity_contract {
    use super::*;
    use test_with_tracing::test;

    // Test: Wrap payloads across the single-block and padded multi-block boundary.
    // Expected: Every permitted KEK size preserves exact payload bytes/length;
    //       wrong keys and tampering in either end of the wrapper are rejected.
    #[test]
    fn padded_key_integrity_and_payload_boundaries() {
        for key_length in [16, 24, 32] {
            let key = AesKeyWrap::new(&vec![0x31; key_length]).unwrap();
            let wrong_key = AesKeyWrap::new(&vec![0x32; key_length]).unwrap();
            for length in [1_usize, 7, 8, 9, 16, 17, 31] {
                let payload: Vec<_> = (0..length).map(|i| (i * 17 + 3) as u8).collect();
                let wrapped = key.wrapper().unwrap().wrap(&payload).unwrap();
                assert_eq!(wrapped.len(), (length.div_ceil(8) + 1) * 8);
                assert_eq!(key.unwrapper().unwrap().unwrap(&wrapped).unwrap(), payload);
                assert!(wrong_key.unwrapper().unwrap().unwrap(&wrapped).is_err());
                for index in [0, wrapped.len() - 1] {
                    let mut altered = wrapped.clone();
                    altered[index] ^= 0x40;
                    assert!(key.unwrapper().unwrap().unwrap(&altered).is_err());
                }
            }
        }
        for length in [0, 1, 15, 17, 23, 25, 31, 33] {
            assert!(AesKeyWrap::new(&vec![0x31; length]).is_err());
        }
    }

    // Test: Unwrap an empty RFC5649 representation, which lacks its required AIV.
    // Expected: An empty wrapper is invalid, not a successfully recovered key.
    #[test]
    fn empty_wrapped_key_is_invalid() {
        for key_length in [16, 24, 32] {
            let key = AesKeyWrap::new(&vec![0x31; key_length]).unwrap();
            assert!(key.unwrapper().unwrap().unwrap(&[]).is_err());
        }
    }

    // Test: Unwrap payloads that are too short or not a multiple of 8 bytes.
    // Expected: Each length is rejected for every KEK size, and the same context
    //       can still unwrap a valid payload after rejecting malformed input.
    #[test]
    fn invalid_wrapped_lengths_preserve_context() {
        for key_length in [16, 24, 32] {
            let key = AesKeyWrap::new(&vec![0x31; key_length]).unwrap();
            let payload = [0x42; 9];
            let wrapped = key.wrapper().unwrap().wrap(&payload).unwrap();
            let mut unwrapper = key.unwrapper().unwrap();
            for length in [1, 7, 8, 9, 15, 17, 23, 25, 31, 33] {
                assert!(
                    unwrapper.unwrap(&vec![0; length]).is_err(),
                    "accepted {length} bytes with a {key_length}-byte KEK"
                );
            }
            assert_eq!(unwrapper.unwrap(&wrapped).unwrap(), payload);
        }
    }
}

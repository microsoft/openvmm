// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::AesKeyWrapError;
use super::AesKeyWrapErrorInner;

fn err(err: openssl::error::ErrorStack, op: &'static str) -> AesKeyWrapError {
    AesKeyWrapError(AesKeyWrapErrorInner::Backend(crate::BackendError(err, op)))
}

fn openssl_cipher(key_len: usize) -> Result<&'static openssl::cipher::CipherRef, AesKeyWrapError> {
    match key_len {
        16 => Ok(openssl::cipher::Cipher::aes_128_wrap_pad()),
        24 => Ok(openssl::cipher::Cipher::aes_192_wrap_pad()),
        32 => Ok(openssl::cipher::Cipher::aes_256_wrap_pad()),
        key_size => Err(AesKeyWrapError(AesKeyWrapErrorInner::InvalidKeySize(
            key_size,
        ))),
    }
}

pub struct AesKeyWrapInner {
    key: Vec<u8>,
}

pub struct AesKeyWrapCtxInner<'a> {
    ctx: openssl::cipher_ctx::CipherCtx,
    _dummy: &'a (),
}

pub struct AesKeyUnwrapCtxInner<'a> {
    ctx: openssl::cipher_ctx::CipherCtx,
    _dummy: &'a (),
}

impl AesKeyWrapInner {
    pub fn new(key: &[u8]) -> Result<Self, AesKeyWrapError> {
        // Validate key size early.
        openssl_cipher(key.len())?;
        Ok(AesKeyWrapInner { key: key.to_vec() })
    }

    pub fn wrap_ctx(&self) -> Result<AesKeyWrapCtxInner<'_>, AesKeyWrapError> {
        let cipher = openssl_cipher(self.key.len())?;
        let mut ctx = openssl::cipher_ctx::CipherCtx::new()
            .map_err(|e| err(e, "creating the wrap context"))?;
        ctx.set_flags(openssl::cipher_ctx::CipherCtxFlags::FLAG_WRAP_ALLOW);
        ctx.encrypt_init(Some(cipher), Some(&self.key), None)
            .map_err(|e| err(e, "initializing the wrap context"))?;
        Ok(AesKeyWrapCtxInner { ctx, _dummy: &() })
    }

    pub fn unwrap_ctx(&self) -> Result<AesKeyUnwrapCtxInner<'_>, AesKeyWrapError> {
        let cipher = openssl_cipher(self.key.len())?;
        let mut ctx = openssl::cipher_ctx::CipherCtx::new()
            .map_err(|e| err(e, "creating the unwrap context"))?;
        ctx.set_flags(openssl::cipher_ctx::CipherCtxFlags::FLAG_WRAP_ALLOW);
        ctx.decrypt_init(Some(cipher), Some(&self.key), None)
            .map_err(|e| err(e, "initializing the unwrap context"))?;
        Ok(AesKeyUnwrapCtxInner { ctx, _dummy: &() })
    }
}

impl AesKeyWrapCtxInner<'_> {
    pub fn wrap(&mut self, payload: &[u8]) -> Result<Vec<u8>, AesKeyWrapError> {
        let mut output = Vec::with_capacity(payload.len() + 16);
        self.ctx
            .cipher_update_vec(payload, &mut output)
            .map_err(|e| err(e, "wrapping the key"))?;
        self.ctx
            .cipher_final_vec(&mut output)
            .map_err(|e| err(e, "finalizing the key wrap"))?;
        Ok(output)
    }
}

impl AesKeyUnwrapCtxInner<'_> {
    pub fn unwrap(&mut self, wrapped_payload: &[u8]) -> Result<Vec<u8>, AesKeyWrapError> {
        if wrapped_payload.len() < 16 || !wrapped_payload.len().is_multiple_of(8) {
            return Err(err(
                openssl::error::ErrorStack::get(),
                "checking the wrapped key size",
            ));
        }
        let mut output = Vec::with_capacity(wrapped_payload.len() + 16);
        self.ctx
            .cipher_update_vec(wrapped_payload, &mut output)
            .map_err(|e| err(e, "unwrapping the key"))?;
        self.ctx
            .cipher_final_vec(&mut output)
            .map_err(|e| err(e, "finalizing the key unwrap"))?;
        Ok(output)
    }
}

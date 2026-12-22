// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// See also the LICENSE file in the root of the crate for additional copyright
// information.

use crate::cvt;
use crate::cvt_p;
use crate::params::Params;
use crate::params::ParamsBuilder;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl_sys::EVP_KDF;
use openssl_sys::EVP_KDF_CTX;
use openssl_sys::EVP_KDF_CTX_free;
use openssl_sys::EVP_KDF_CTX_new;
use openssl_sys::EVP_KDF_derive;
use openssl_sys::EVP_KDF_fetch;
use openssl_sys::EVP_KDF_free;
use std::ffi::CStr;
use std::ffi::CString;
use std::ffi::NulError;
use std::ptr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum KdfError {
    #[error("null byte found in string")]
    NulError(#[from] NulError),
    #[error("no such KDF")]
    NoSuchKdf,
    #[error("openSSL error")]
    Ssl(#[from] ErrorStack),
    #[error("failed to allocate KDF parameters")]
    Allocation(#[from] std::collections::TryReserveError),
}

pub struct Kbkdf {
    md: MessageDigest,
    salt: Vec<u8>,
    key: Vec<u8>,
    context: Vec<u8>,
}

impl Kbkdf {
    pub fn new(md: MessageDigest, salt: Vec<u8>, key: Vec<u8>) -> Kbkdf {
        Kbkdf {
            md,
            salt,
            key,
            context: Vec::new(),
        }
    }

    pub fn set_context(&mut self, context: Vec<u8>) {
        self.context = context;
    }
}

pub fn derive(kdf: Kbkdf, output: &mut [u8]) -> Result<(), KdfError> {
    let mut params = ParamsBuilder::with_capacity(8);
    let digest = CString::new(kdf.md.type_().short_name()?)?;
    params.add_string(c"digest", &digest)?;
    params.add_string(c"mac", c"HMAC")?;
    params.add_string(c"mode", c"counter")?;
    params.add_slice(c"key", &kdf.key)?;
    if !kdf.salt.is_empty() {
        params.add_slice(c"salt", &kdf.salt)?;
    }
    if !kdf.context.is_empty() {
        params.add_slice(c"info", &kdf.context)?;
    }
    params.add_i32(c"use-l", 1)?;
    params.add_i32(c"use-separator", 1)?;
    derive_with_params(c"KBKDF", &params.build(), output)
}

fn derive_with_params(name: &CStr, params: &Params, output: &mut [u8]) -> Result<(), KdfError> {
    openssl_sys::init();

    // SAFETY: `name` is a live C string. Null selects the default library
    // context and no property query.
    let ptr = unsafe { EVP_KDF_fetch(ptr::null_mut(), name.as_ptr(), ptr::null()) };
    if ptr.is_null() {
        return Err(KdfError::NoSuchKdf);
    }
    let kdf = Kdf(ptr);

    let ctx = KdfContext::new(kdf)?;

    // SAFETY: `ctx` owns a valid EVP_KDF_CTX; `output` is writable for its
    // length; and `params` keeps the terminated parameter array, its static
    // keys and its input buffers valid for the duration of the call.
    cvt(unsafe { EVP_KDF_derive(ctx.0, output.as_mut_ptr(), output.len(), params.as_ptr()) })?;
    Ok(())
}

// The pointer must be valid and allocated via EVP_KDF_fetch.
struct Kdf(*mut EVP_KDF);

impl Drop for Kdf {
    fn drop(&mut self) {
        // SAFETY: This type guarantees that the pointer is valid and allocated via EVP_KDF_fetch.
        unsafe { EVP_KDF_free(self.0) };
    }
}

/// Invariant: the pointer is a non-null EVP_KDF_CTX from EVP_KDF_CTX_new,
/// owned by this value.
struct KdfContext(*mut EVP_KDF_CTX);

impl KdfContext {
    fn new(kdf: Kdf) -> Result<Self, ErrorStack> {
        // SAFETY: `kdf` holds a valid EVP_KDF. The new context takes its own
        // reference to it, so `kdf` may be dropped afterwards.
        let ctx = cvt_p(unsafe { EVP_KDF_CTX_new(kdf.0) })?;
        Ok(KdfContext(ctx))
    }
}

impl Drop for KdfContext {
    fn drop(&mut self) {
        // SAFETY: This type guarantees that the pointer is valid and allocated via EVP_KDF_CTX_new.
        unsafe { EVP_KDF_CTX_free(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_rejects_unknown_kdf_names() {
        let mut output = [0; 16];
        assert!(matches!(
            derive_with_params(
                c"NO-SUCH-KDF",
                &ParamsBuilder::with_capacity(0).build(),
                &mut output
            ),
            Err(KdfError::NoSuchKdf)
        ));
    }

    #[test]
    fn derive_reports_missing_parameters() {
        // An empty, terminated parameter list reaches OpenSSL, which reports
        // the missing key as an error.
        let mut output = [0; 16];
        assert!(matches!(
            derive_with_params(
                c"KBKDF",
                &ParamsBuilder::with_capacity(0).build(),
                &mut output
            ),
            Err(KdfError::Ssl(_))
        ));
    }
}

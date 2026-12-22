// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// See also the LICENSE file in the root of the crate for additional copyright
// information.

use openssl_sys::OSSL_PARAM;
use std::collections::TryReserveError;
use std::ffi::CStr;
use std::ffi::c_int;
use std::ptr;

// Parameter type tags from OpenSSL's core.h.
const OSSL_PARAM_INTEGER: u8 = 1;
const OSSL_PARAM_UTF8_STRING: u8 = 4;
const OSSL_PARAM_OCTET_STRING: u8 = 5;

enum Param {
    I32(c_int),
    Bytes(u8, Vec<u8>),
}

pub struct ParamsBuilder(Vec<(&'static CStr, Param)>);

impl ParamsBuilder {
    pub fn with_capacity(capacity: usize) -> Self {
        let params = Vec::with_capacity(capacity);
        Self(params)
    }

    pub fn add_i32(&mut self, key: &'static CStr, val: i32) -> Result<(), TryReserveError> {
        self.0.try_reserve(1)?;
        self.0.push((key, Param::I32(val)));
        Ok(())
    }

    pub fn add_string(&mut self, key: &'static CStr, val: &CStr) -> Result<(), TryReserveError> {
        self.add_bytes(key, OSSL_PARAM_UTF8_STRING, val.to_bytes_with_nul())
    }

    pub fn add_slice(&mut self, key: &'static CStr, val: &[u8]) -> Result<(), TryReserveError> {
        self.add_bytes(key, OSSL_PARAM_OCTET_STRING, val)
    }

    fn add_bytes(&mut self, key: &'static CStr, ty: u8, val: &[u8]) -> Result<(), TryReserveError> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(val.len())?;
        bytes.extend_from_slice(val);
        self.0.try_reserve(1)?;
        self.0.push((key, Param::Bytes(ty, bytes)));
        Ok(())
    }

    pub fn build(self) -> Params {
        let len = self.0.len();

        let mut params = Params {
            fixed: self.0,
            output: Vec::with_capacity(len + 1),
        };

        // Only take pointers after the last push to `fixed`. Moving `Params`
        // does not move either the vector's elements or their byte buffers.
        for (name, p) in &mut params.fixed {
            let (ty, data, data_size) = match p {
                Param::I32(v) => (
                    OSSL_PARAM_INTEGER,
                    ptr::from_mut(v).cast(),
                    size_of::<c_int>(),
                ),
                Param::Bytes(ty, buf) if buf.is_empty() => (*ty, ptr::null_mut(), 0),
                Param::Bytes(ty, buf) => (*ty, buf.as_mut_ptr().cast(), buf.len()),
            };
            params.output.push(OSSL_PARAM {
                key: name.as_ptr(),
                data_type: ty.into(),
                data,
                data_size,
                return_size: usize::MAX, // OSSL_PARAM_UNMODIFIED
            });
        }
        params.output.push(OSSL_PARAM {
            key: ptr::null(),
            data_type: 0,
            data: ptr::null_mut(),
            data_size: 0,
            return_size: 0,
        });
        params
    }
}

pub struct Params {
    fixed: Vec<(&'static CStr, Param)>,
    output: Vec<OSSL_PARAM>,
}

impl Params {
    pub fn as_ptr(&self) -> *const OSSL_PARAM {
        self.output.as_ptr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the bytes a built parameter points to.
    fn data(param: &OSSL_PARAM) -> &[u8] {
        if param.data_size == 0 {
            return &[];
        }
        // SAFETY: the parameter was built by `ParamsBuilder`, so `data` points
        // to a live allocation of `data_size` bytes owned by the `Params`
        // that `param` borrows from.
        unsafe { std::slice::from_raw_parts(param.data.cast::<u8>(), param.data_size) }
    }

    #[test]
    fn build_copies_values_and_terminates() {
        let bytes = [1, 2, 3];
        let mut builder = ParamsBuilder::with_capacity(1);
        builder.add_i32(c"int", -7).unwrap();
        builder.add_string(c"string", c"value").unwrap();
        builder.add_slice(c"bytes", &bytes).unwrap();
        builder.add_slice(c"empty", &[]).unwrap();
        let params = builder.build();

        let [int, string, slice, empty, end] = params.output.as_slice() else {
            panic!("unexpected parameter count");
        };

        assert_eq!(int.key, c"int".as_ptr());
        assert_eq!(int.data_type, OSSL_PARAM_INTEGER.into());
        assert_eq!(data(int), (-7 as c_int).to_ne_bytes());

        assert_eq!(string.key, c"string".as_ptr());
        assert_eq!(string.data_type, OSSL_PARAM_UTF8_STRING.into());
        assert_eq!(data(string), b"value\0");

        assert_eq!(slice.key, c"bytes".as_ptr());
        assert_eq!(slice.data_type, OSSL_PARAM_OCTET_STRING.into());
        assert_eq!(data(slice), bytes);
        assert_ne!(slice.data.cast_const(), bytes.as_ptr().cast());

        assert_eq!(empty.key, c"empty".as_ptr());
        assert_eq!(empty.data_type, OSSL_PARAM_OCTET_STRING.into());
        assert!(empty.data.is_null());
        assert_eq!(empty.data_size, 0);

        assert!(end.key.is_null());
    }
}

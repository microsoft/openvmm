// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Offline registry DLL wrappers.

// UNSAFETY: needed for the FFI bindings.
#![expect(unsafe_code)]

use std::ffi::OsStr;
use std::ops::Deref;
use std::path::Path;
use std::ptr::null;
use std::ptr::null_mut;
use std::rc::Rc;
use widestring::U16CString;
use widestring::U16String;
use windows_sys::Wdk::System::OfflineRegistry::ORCloseHive;
use windows_sys::Wdk::System::OfflineRegistry::ORCloseKey;
use windows_sys::Wdk::System::OfflineRegistry::ORCreateHive;
use windows_sys::Wdk::System::OfflineRegistry::ORCreateKey;
use windows_sys::Wdk::System::OfflineRegistry::ORHKEY;
use windows_sys::Wdk::System::OfflineRegistry::ORSaveHive;
use windows_sys::Wdk::System::OfflineRegistry::ORSetValue;
use windows_sys::Win32::System::Registry::REG_DWORD;
use windows_sys::Win32::System::Registry::REG_EXPAND_SZ;
use windows_sys::Win32::System::Registry::REG_MULTI_SZ;
use windows_sys::Win32::System::Registry::REG_SZ;

/// The root key handle of an offline hive, which owns the hive's memory.
struct HiveHandle(ORHKEY);

impl Drop for HiveHandle {
    fn drop(&mut self) {
        // SAFETY: The handle is the root key returned by ORCreateHive, which is
        // owned by this object. Every `Key` holds a reference to this object,
        // so no key that depends on the hive's memory remains open.
        unsafe {
            let _ = ORCloseHive(self.0);
        }
    }
}

pub struct Hive(Key);

impl Hive {
    pub fn create() -> std::io::Result<Self> {
        let mut key = null_mut();
        // SAFETY: `key` is a valid out pointer.
        unsafe {
            chk(ORCreateHive(&mut key))?;
        }
        Ok(Self(Key {
            handle: key,
            hive: Rc::new(HiveHandle(key)),
        }))
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let path16 = wide(path)?;

        // SAFETY: The root key handle is open while `self` is alive, and the
        // path is a NUL-terminated string that outlives the call.
        unsafe {
            chk(ORSaveHive(self.0.handle, path16.as_ptr(), 6, 1))?;
        }
        Ok(())
    }
}

impl AsRef<Key> for Hive {
    fn as_ref(&self) -> &Key {
        &self.0
    }
}

impl Deref for Hive {
    type Target = Key;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub struct OwnedKey(Key);

impl AsRef<Key> for OwnedKey {
    fn as_ref(&self) -> &Key {
        &self.0
    }
}

impl Deref for OwnedKey {
    type Target = Key;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for OwnedKey {
    fn drop(&mut self) {
        // SAFETY: The key handle was returned by ORCreateKey and is owned by
        // this object. The hive is still open, since `self.0.hive` is only
        // released after this.
        unsafe {
            let _ = ORCloseKey(self.0.handle);
        }
    }
}

/// An open key in an offline hive.
pub struct Key {
    handle: ORHKEY,
    // Keeps the hive open for as long as this key is open.
    hive: Rc<HiveHandle>,
}

impl Key {
    pub fn create_key(&self, name: &str) -> anyhow::Result<OwnedKey> {
        let mut new_key = null_mut();
        let name16 = wide(name)?;
        // SAFETY: `self.handle` is an open key, the name is a NUL-terminated
        // string that outlives the call, `new_key` is a valid out pointer, and
        // the optional class, security descriptor, and disposition are null.
        unsafe {
            chk(ORCreateKey(
                self.handle,
                name16.as_ptr(),
                null(),
                0,
                null_mut(),
                &mut new_key,
                null_mut(),
            ))?;
        }
        Ok(OwnedKey(Key {
            handle: new_key,
            hive: self.hive.clone(),
        }))
    }

    pub fn set_dword(&self, name: &str, dword: u32) -> std::io::Result<()> {
        self.set_value(name, REG_DWORD, &dword.to_ne_bytes())
    }

    pub fn set_sz(&self, name: &str, value: &str) -> std::io::Result<()> {
        let value16 = wide(value)?;
        self.set_value(name, REG_SZ, &to_bytes(value16.as_slice_with_nul()))
    }

    pub fn set_expand_sz(&self, name: &str, value: &str) -> std::io::Result<()> {
        let value16 = wide(value)?;
        self.set_value(name, REG_EXPAND_SZ, &to_bytes(value16.as_slice_with_nul()))
    }

    pub fn set_multi_sz<'a>(
        &self,
        name: &str,
        value: impl IntoIterator<Item = &'a str>,
    ) -> std::io::Result<()> {
        let mut value16 = U16String::new();
        for s in value {
            value16.push_slice(wide(s)?.as_slice_with_nul());
        }
        value16.push_char('\0');
        self.set_value(name, REG_MULTI_SZ, &to_bytes(value16.as_slice()))
    }

    fn set_value(&self, name: &str, ty: u32, data: &[u8]) -> std::io::Result<()> {
        let name16 = wide(name)?;
        let len = u32::try_from(data.len())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        // SAFETY: `self.handle` is an open key, the name is a NUL-terminated
        // string, and `data` is valid for `len` bytes; all outlive the call.
        chk(unsafe { ORSetValue(self.handle, name16.as_ptr(), ty, data.as_ptr(), len) })
    }
}

fn to_bytes(s: &[u16]) -> Vec<u8> {
    s.iter().flat_map(|c| c.to_ne_bytes()).collect()
}

fn wide(s: impl AsRef<OsStr>) -> std::io::Result<U16CString> {
    U16CString::from_os_str(s).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
}

fn chk(err: u32) -> std::io::Result<()> {
    if err != 0 {
        return Err(std::io::Error::from_raw_os_error(err as i32));
    }
    Ok(())
}

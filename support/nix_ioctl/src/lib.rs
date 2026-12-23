// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Macros for generating wrapper functions for Linux `ioctl` system calls.
//!
//! Based upon the `ioctl` module of the [`nix`](https://github.com/nix-rust/nix)
//! crate, version 0.30.1 (license copied in source). The macros keep nix's
//! names and signatures, but the generated functions return this crate's
//! `Result`, whose error type is the minimal `Errno` wrapper.
//!
//! There are two kinds of macros:
//!
//! * `ioctl_*!` macros (e.g. `ioctl_read!`) compute the request code from
//!   an identifier, sequence number, and data type, equivalent to the C
//!   `_IO`/`_IOR`/`_IOW`/`_IOWR` macros.
//! * `ioctl_*_bad!` macros (e.g. `ioctl_read_bad!`) take a precomputed
//!   request code, for ioctls that do not follow the standard encoding. The
//!   `request_code_*!` macros can be used to compute these codes.
//!
//! Every generated function is `unsafe`: the caller must uphold whatever
//! contract the driver imposes on the file descriptor and data pointer.
//!
//! # Example
//!
//! ```
//! # #[cfg(target_os = "linux")]
//! # mod linux {
//! const SPI_IOC_MAGIC: u8 = b'k';
//! const SPI_IOC_TYPE_MODE: u8 = 1;
//! nix_ioctl::ioctl_read!(spi_read_mode, SPI_IOC_MAGIC, SPI_IOC_TYPE_MODE, u8);
//! # }
//! ```

// Copyright (c) 2015 Carl Lerche + nix-rust Authors
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
// THE SOFTWARE.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

mod linux;

pub use linux::*;

#[doc(hidden)]
pub mod __private {
    pub use libc;
}

/// The result type returned by generated ioctl functions.
pub type Result<T> = std::result::Result<T, Errno>;

/// An OS error number, as reported via `errno`.
///
/// Associated constants are provided for common values and can be used in
/// patterns, e.g. `Err(Errno::EINTR) => ...`.
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub struct Errno(i32);

impl Errno {
    /// Wraps a raw OS error number.
    pub const fn from_raw(errno: i32) -> Self {
        Self(errno)
    }

    /// Returns the raw OS error number.
    pub const fn raw(self) -> i32 {
        self.0
    }

    /// Returns the calling thread's current `errno` value.
    pub fn last() -> Self {
        Self(
            std::io::Error::last_os_error()
                .raw_os_error()
                .expect("last_os_error always has a raw OS error"),
        )
    }

    /// Converts a raw `ioctl` (or similar libc) return value to a result,
    /// reading `errno` if the value is `-1`.
    pub fn result(value: libc::c_int) -> Result<libc::c_int> {
        if value == -1 {
            Err(Self::last())
        } else {
            Ok(value)
        }
    }
}

macro_rules! errnos {
    ($($name:ident),* $(,)?) => {
        impl Errno {
            $(
                #[expect(missing_docs)]
                pub const $name: Self = Self(libc::$name);
            )*

            fn name(self) -> Option<&'static str> {
                match self {
                    $(Self::$name => Some(stringify!($name)),)*
                    _ => None,
                }
            }
        }
    };
}

// Aliases that share a value on some platforms (e.g. EWOULDBLOCK, ENOTSUP)
// are omitted so the match in `name` has no overlapping patterns.
errnos! {
    EPERM, ENOENT, ESRCH, EINTR, EIO, ENXIO, E2BIG, ENOEXEC, EBADF, ECHILD,
    EAGAIN, ENOMEM, EACCES, EFAULT, EBUSY, EEXIST, EXDEV, ENODEV, ENOTDIR,
    EISDIR, EINVAL, ENFILE, EMFILE, ENOTTY, EFBIG, ENOSPC, ESPIPE, EROFS,
    EPIPE, ERANGE, ENOSYS, EOPNOTSUPP, ETIMEDOUT,
}

impl std::fmt::Debug for Errno {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => f.debug_tuple("Errno").field(&self.0).finish(),
        }
    }
}

impl std::fmt::Display for Errno {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::io::Error::from_raw_os_error(self.0).fmt(f)
    }
}

impl std::error::Error for Errno {}

impl From<Errno> for std::io::Error {
    fn from(errno: Errno) -> Self {
        std::io::Error::from_raw_os_error(errno.0)
    }
}

/// Generates a wrapper function for an ioctl that passes no data to the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl identifier
/// * The ioctl sequence number
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int) -> nix_ioctl::Result<libc::c_int>
/// ```
///
/// # Example
///
/// The `videodev2` driver on Linux defines the `log_status` `ioctl` as:
///
/// ```C
/// #define VIDIOC_LOG_STATUS         _IO('V', 70)
/// ```
///
/// This can be implemented in Rust like:
///
/// ```
/// nix_ioctl::ioctl_none!(log_status, b'V', 70);
/// ```
#[macro_export]
macro_rules! ioctl_none {
    ($(#[$attr:meta])* $name:ident, $ioty:expr, $nr:expr) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int)
                            -> $crate::Result<$crate::__private::libc::c_int> {
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $crate::request_code_none!($ioty, $nr) as $crate::ioctl_num_type))
            }
        }
    )
}

/// Generates a wrapper function for a "bad" ioctl that passes no data to the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl request code
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int) -> nix_ioctl::Result<libc::c_int>
/// ```
#[macro_export]
macro_rules! ioctl_none_bad {
    ($(#[$attr:meta])* $name:ident, $nr:expr) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int)
                            -> $crate::Result<$crate::__private::libc::c_int> {
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $nr as $crate::ioctl_num_type))
            }
        }
    )
}

/// Generates a wrapper function for an ioctl that reads data from the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl identifier
/// * The ioctl sequence number
/// * The data type passed by this ioctl
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int, data: *mut DATA_TYPE) -> nix_ioctl::Result<libc::c_int>
/// ```
///
/// # Example
///
/// ```
/// const SPI_IOC_MAGIC: u8 = b'k'; // Defined in linux/spi/spidev.h
/// const SPI_IOC_TYPE_MODE: u8 = 1;
/// nix_ioctl::ioctl_read!(spi_read_mode, SPI_IOC_MAGIC, SPI_IOC_TYPE_MODE, u8);
/// ```
#[macro_export]
macro_rules! ioctl_read {
    ($(#[$attr:meta])* $name:ident, $ioty:expr, $nr:expr, $ty:ty) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int,
                            data: *mut $ty)
                            -> $crate::Result<$crate::__private::libc::c_int> {
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $crate::request_code_read!($ioty, $nr, ::std::mem::size_of::<$ty>()) as $crate::ioctl_num_type, data))
            }
        }
    )
}

/// Generates a wrapper function for a "bad" ioctl that reads data from the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl request code
/// * The data type passed by this ioctl
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int, data: *mut DATA_TYPE) -> nix_ioctl::Result<libc::c_int>
/// ```
#[macro_export]
macro_rules! ioctl_read_bad {
    ($(#[$attr:meta])* $name:ident, $nr:expr, $ty:ty) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int,
                            data: *mut $ty)
                            -> $crate::Result<$crate::__private::libc::c_int> {
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $nr as $crate::ioctl_num_type, data))
            }
        }
    )
}

/// Generates a wrapper function for an ioctl that writes data through a pointer to the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl identifier
/// * The ioctl sequence number
/// * The data type passed by this ioctl
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int, data: *const DATA_TYPE) -> nix_ioctl::Result<libc::c_int>
/// ```
///
/// # Example
///
/// ```
/// pub struct v4l2_audio {}
/// nix_ioctl::ioctl_write_ptr!(s_audio, b'V', 34, v4l2_audio);
/// ```
#[macro_export]
macro_rules! ioctl_write_ptr {
    ($(#[$attr:meta])* $name:ident, $ioty:expr, $nr:expr, $ty:ty) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int,
                            data: *const $ty)
                            -> $crate::Result<$crate::__private::libc::c_int> {
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $crate::request_code_write!($ioty, $nr, ::std::mem::size_of::<$ty>()) as $crate::ioctl_num_type, data))
            }
        }
    )
}

/// Generates a wrapper function for a "bad" ioctl that writes data through a pointer to the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl request code
/// * The data type passed by this ioctl
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int, data: *const DATA_TYPE) -> nix_ioctl::Result<libc::c_int>
/// ```
#[macro_export]
macro_rules! ioctl_write_ptr_bad {
    ($(#[$attr:meta])* $name:ident, $nr:expr, $ty:ty) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int,
                            data: *const $ty)
                            -> $crate::Result<$crate::__private::libc::c_int> {
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $nr as $crate::ioctl_num_type, data))
            }
        }
    )
}

/// Generates a wrapper function for a ioctl that writes an integer to the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl identifier
/// * The ioctl sequence number
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int, data: libc::c_ulong) -> nix_ioctl::Result<libc::c_int>
/// ```
///
/// # Example
///
/// ```
/// const HCI_IOC_MAGIC: u8 = b'k';
/// const HCI_IOC_HCIDEVUP: u8 = 1;
/// nix_ioctl::ioctl_write_int!(hci_dev_up, HCI_IOC_MAGIC, HCI_IOC_HCIDEVUP);
/// ```
#[macro_export]
macro_rules! ioctl_write_int {
    ($(#[$attr:meta])* $name:ident, $ioty:expr, $nr:expr) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int,
                            data: $crate::ioctl_param_type)
                            -> $crate::Result<$crate::__private::libc::c_int> {
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $crate::request_code_write!($ioty, $nr, ::std::mem::size_of::<$crate::__private::libc::c_int>()) as $crate::ioctl_num_type, data))
            }
        }
    )
}

/// Generates a wrapper function for a "bad" ioctl that writes an integer to the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl request code
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int, data: libc::c_int) -> nix_ioctl::Result<libc::c_int>
/// ```
///
/// # Example
///
/// ```
/// const KVMIO: u8 = 0xAE;
/// nix_ioctl::ioctl_write_int_bad!(kvm_create_vm, nix_ioctl::request_code_none!(KVMIO, 0x03));
/// ```
#[macro_export]
macro_rules! ioctl_write_int_bad {
    ($(#[$attr:meta])* $name:ident, $nr:expr) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int,
                            data: $crate::__private::libc::c_int)
                            -> $crate::Result<$crate::__private::libc::c_int> {
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $nr as $crate::ioctl_num_type, data))
            }
        }
    )
}

/// Generates a wrapper function for an ioctl that reads and writes data to the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl identifier
/// * The ioctl sequence number
/// * The data type passed by this ioctl
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int, data: *mut DATA_TYPE) -> nix_ioctl::Result<libc::c_int>
/// ```
///
/// # Example
///
/// ```
/// pub struct v4l2_audio {}
/// nix_ioctl::ioctl_readwrite!(enum_audio, b'V', 65, v4l2_audio);
/// ```
#[macro_export]
macro_rules! ioctl_readwrite {
    ($(#[$attr:meta])* $name:ident, $ioty:expr, $nr:expr, $ty:ty) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int,
                            data: *mut $ty)
                            -> $crate::Result<$crate::__private::libc::c_int> {
            let ioty = $ioty;
            let nr = $nr;
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $crate::request_code_readwrite!(ioty, nr, ::std::mem::size_of::<$ty>()) as $crate::ioctl_num_type, data))
            }
        }
    )
}

/// Generates a wrapper function for a "bad" ioctl that reads and writes data to the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl request code
/// * The data type passed by this ioctl
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int, data: *mut DATA_TYPE) -> nix_ioctl::Result<libc::c_int>
/// ```
#[macro_export]
macro_rules! ioctl_readwrite_bad {
    ($(#[$attr:meta])* $name:ident, $nr:expr, $ty:ty) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int,
                            data: *mut $ty)
                            -> $crate::Result<$crate::__private::libc::c_int> {
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $nr as $crate::ioctl_num_type, data))
            }
        }
    )
}

/// Generates a wrapper function for an ioctl that reads an array of elements from the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl identifier
/// * The ioctl sequence number
/// * The data type passed by this ioctl
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int, data: &mut [DATA_TYPE]) -> nix_ioctl::Result<libc::c_int>
/// ```
#[macro_export]
macro_rules! ioctl_read_buf {
    ($(#[$attr:meta])* $name:ident, $ioty:expr, $nr:expr, $ty:ty) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int,
                            data: &mut [$ty])
                            -> $crate::Result<$crate::__private::libc::c_int> {
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $crate::request_code_read!($ioty, $nr, ::std::mem::size_of_val(data)) as $crate::ioctl_num_type, data.as_mut_ptr()))
            }
        }
    )
}

/// Generates a wrapper function for an ioctl that writes an array of elements to the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl identifier
/// * The ioctl sequence number
/// * The data type passed by this ioctl
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int, data: &[DATA_TYPE]) -> nix_ioctl::Result<libc::c_int>
/// ```
///
/// # Example
///
/// ```
/// const SPI_IOC_MAGIC: u8 = b'k'; // Defined in linux/spi/spidev.h
/// const SPI_IOC_TYPE_MESSAGE: u8 = 0;
/// pub struct spi_ioc_transfer(u64);
/// nix_ioctl::ioctl_write_buf!(spi_transfer, SPI_IOC_MAGIC, SPI_IOC_TYPE_MESSAGE, spi_ioc_transfer);
/// ```
#[macro_export]
macro_rules! ioctl_write_buf {
    ($(#[$attr:meta])* $name:ident, $ioty:expr, $nr:expr, $ty:ty) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int,
                            data: &[$ty])
                            -> $crate::Result<$crate::__private::libc::c_int> {
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $crate::request_code_write!($ioty, $nr, ::std::mem::size_of_val(data)) as $crate::ioctl_num_type, data.as_ptr()))
            }
        }
    )
}

/// Generates a wrapper function for an ioctl that reads and writes an array of elements to the kernel.
///
/// The arguments to this macro are:
///
/// * The function name
/// * The ioctl identifier
/// * The ioctl sequence number
/// * The data type passed by this ioctl
///
/// The generated function has the following signature:
///
/// ```rust,ignore
/// pub unsafe fn FUNCTION_NAME(fd: libc::c_int, data: &mut [DATA_TYPE]) -> nix_ioctl::Result<libc::c_int>
/// ```
#[macro_export]
macro_rules! ioctl_readwrite_buf {
    ($(#[$attr:meta])* $name:ident, $ioty:expr, $nr:expr, $ty:ty) => (
        $(#[$attr])*
        pub unsafe fn $name(fd: $crate::__private::libc::c_int,
                            data: &mut [$ty])
                            -> $crate::Result<$crate::__private::libc::c_int> {
            unsafe {
                $crate::Errno::result($crate::__private::libc::ioctl(fd, $crate::request_code_readwrite!($ioty, $nr, ::std::mem::size_of_val(data)) as $crate::ioctl_num_type, data.as_mut_ptr()))
            }
        }
    )
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! An asynchronous IO platform.

// UNSAFETY: Platform async IO APIs, raw wakers, and task lifetime management.
#![expect(unsafe_code)]

#[cfg(test)]
extern crate self as pal_async;

#[cfg(unix)]
pub mod fd;
pub mod interest;
#[cfg(target_os = "linux")]
pub mod io_uring;
pub mod local;
pub mod pipe;
pub mod process;
pub mod socket;
pub mod stable_io_handle;
pub mod timer;
pub mod wait;

pub mod driver;
#[cfg(any(test, feature = "tests"))]
pub mod executor_tests;
pub mod io_pool;
pub mod multi_waker;
mod sparsevec;
#[cfg_attr(unix, path = "unix/mod.rs")]
#[cfg_attr(windows, path = "windows/mod.rs")]
mod sys;
pub mod task;
mod waker;

/// Windows-specific async functionality.
#[cfg(windows)]
pub mod windows {
    pub use super::sys::iocp::IocpDriver;
    pub use super::sys::iocp::IocpPool;
    pub use super::sys::overlapped;
    pub use super::sys::pipe;
    pub use super::sys::tp::TpPool;
    pub use crate::process::PolledProcess;
}

/// Unix-specific async functionality.
#[cfg(unix)]
pub mod unix {
    pub use super::sys::pipe;
    pub use super::sys::wait::FdWait;

    #[cfg(target_os = "linux")]
    pub use super::sys::epoll::EpollDriver;
    #[cfg(target_os = "linux")]
    pub use super::sys::epoll::EpollPool;

    #[cfg(target_os = "macos")]
    pub use super::sys::kqueue::KqueueDriver;
    #[cfg(target_os = "macos")]
    pub use super::sys::kqueue::KqueuePool;
}

/// The default single-threaded IO driver for the platform.
pub type DefaultDriver = sys::DefaultDriver;
/// A weak reference to the platform's [`DefaultDriver`].
pub type WeakDefaultDriver = sys::WeakDefaultDriver;
/// The default single-threaded task pool for the platform.
pub type DefaultPool = sys::DefaultPool;

pub use pal_async_test::async_test;

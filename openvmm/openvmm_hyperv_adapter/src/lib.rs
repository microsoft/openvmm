// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows Hyper-V adapter DLL (`openvmm_hyperv_adapter.dll`).
//!
//! Exposes a versioned C ABI (`OpenVmmHyperVGetApi`, declared in
//! `include/openvmm_hyperv_abi.h`) to a host process such as `vmms.exe` or
//! `vmcompute.exe`. For each VM, it launches an out-of-process `openvmm.exe`
//! worker and drives it over TTRPC on a Win32 `AF_UNIX` socket
//! (`openvmm_ttrpc_vmservice`). It connects COM1 and COM2 to the host's named
//! pipes. All state lives in host-owned contexts, so the host can unload the
//! DLL after it closes them.

#![cfg(windows)]

pub mod abi;
mod config;
mod context;
mod error;
mod hcs_schema;
mod magic;
mod runtime;
mod trace;
mod win32;
mod worker;

pub use win32::ALLOW_UNSIGNED_WORKER_ENV;

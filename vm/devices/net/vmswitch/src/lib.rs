// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Crate to interact with the Windows vmswitch-based virtual networking
//! capabilities, including the vmswitch and the HCN/HNS service.

#![cfg(windows)]
#![expect(missing_docs)]
// UNSAFETY: Calling Win32 VMS and HCN APIs.
#![expect(unsafe_code)]

pub mod dio;
pub mod hcn;
pub mod kernel;
mod vmsif;

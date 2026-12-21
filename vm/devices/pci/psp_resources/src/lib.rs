// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PSP resource definitions.

use mesh::MeshPayload;
use vm_resource::Resource;
use vm_resource::ResourceId;
use vm_resource::ResourceKind;
use vm_resource::kind::PciDeviceHandleKind;

/// A provider of the per-VM PSP command backend.
pub enum PspBackendKind {}

impl ResourceKind for PspBackendKind {
    const NAME: &'static str = "psp_backend";
}

/// A PSP PCI endpoint backed by a separately resolved command provider.
#[derive(MeshPayload)]
pub struct PspDeviceHandle {
    /// Firmware command provider for this device.
    pub backend: Resource<PspBackendKind>,
}

impl ResourceId<PciDeviceHandleKind> for PspDeviceHandle {
    const ID: &'static str = "psp";
}

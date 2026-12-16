// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resources for the VM-wide Hyper-V dynamic memory device.

#![forbid(unsafe_code)]

use mesh::MeshPayload;
use vm_resource::Resource;
use vm_resource::ResourceId;
use vm_resource::kind::RamGroupControlHandleKind;
use vm_resource::kind::VmbusDeviceHandleKind;

/// A balloon-free Hyper-V dynamic memory device controlling all RAM nodes.
#[derive(MeshPayload)]
pub struct DynamicMemoryHandle {
    /// The backing owner's VM-wide RAM control capability.
    pub memory: Resource<RamGroupControlHandleKind>,
}

impl ResourceId<VmbusDeviceHandleKind> for DynamicMemoryHandle {
    const ID: &'static str = "dynamic-memory";
}

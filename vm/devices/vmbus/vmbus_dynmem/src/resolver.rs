// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resolution of the VM-wide RAM capability into a VMBus device.

use anyhow::Context;
use async_trait::async_trait;
use vm_resource::AsyncResolveResource;
use vm_resource::ResourceResolver;
use vm_resource::declare_static_async_resolver;
use vm_resource::kind::VmbusDeviceHandleKind;
use vmbus_channel::resources::ResolveVmbusDeviceHandleParams;
use vmbus_channel::resources::ResolvedVmbusDevice;
use vmbus_channel::simple::SimpleDeviceWrapper;
use vmbus_dynmem_resources::DynamicMemoryHandle;
use vmcore::ram_control::RamGroupControlInput;

/// Resolves a Hyper-V dynamic memory device.
pub struct DynamicMemoryResolver;

declare_static_async_resolver! {
    DynamicMemoryResolver,
    (VmbusDeviceHandleKind, DynamicMemoryHandle),
}

#[async_trait]
impl AsyncResolveResource<VmbusDeviceHandleKind, DynamicMemoryHandle> for DynamicMemoryResolver {
    type Output = ResolvedVmbusDevice;
    type Error = anyhow::Error;

    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        resource: DynamicMemoryHandle,
        input: ResolveVmbusDeviceHandleParams<'_>,
    ) -> anyhow::Result<Self::Output> {
        let (target, receiver) = mesh::channel();
        let memory = resolver
            .resolve(resource.memory, RamGroupControlInput { target })
            .await
            .context("failed to resolve dynamic memory RAM group")?;
        let device = crate::Device::new(input.driver_source, memory, receiver)?;
        Ok(SimpleDeviceWrapper::new(input.driver_source.simple(), device).into())
    }
}

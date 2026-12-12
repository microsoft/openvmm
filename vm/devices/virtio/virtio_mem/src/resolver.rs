// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource resolution for virtio-mem.

use anyhow::Context;
use async_trait::async_trait;
use virtio::resolve::ResolvedVirtioDevice;
use virtio::resolve::VirtioResolveInput;
use virtio_resources::mem::VirtioMemHandle;
use vm_resource::AsyncResolveResource;
use vm_resource::ResourceResolver;
use vm_resource::declare_static_async_resolver;
use vm_resource::kind::VirtioDeviceHandle;

/// Resolves a manager-owned RAM capability into a virtio-mem device.
pub struct VirtioMemResolver;

declare_static_async_resolver! {
    VirtioMemResolver,
    (VirtioDeviceHandle, VirtioMemHandle),
}

#[async_trait]
impl AsyncResolveResource<VirtioDeviceHandle, VirtioMemHandle> for VirtioMemResolver {
    type Output = ResolvedVirtioDevice;
    type Error = anyhow::Error;

    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        resource: VirtioMemHandle,
        input: VirtioResolveInput<'_>,
    ) -> Result<Self::Output, Self::Error> {
        let (target, receiver) = mesh::channel();
        let mut device = crate::Device::new(
            input.driver_source,
            input.control.clone(),
            resolver
                .resolve(
                    resource.memory,
                    vmcore::ram_control::RamControlInput { target },
                )
                .await
                .context("failed to resolve virtio-mem RAM control")?,
        )
        .await?;
        device.start_target_control(receiver);
        Ok(device.into())
    }
}

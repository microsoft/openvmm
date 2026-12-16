// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource resolution for virtio-balloon.

use async_trait::async_trait;
use virtio::resolve::ResolvedVirtioDevice;
use virtio::resolve::VirtioResolveInput;
use virtio_resources::balloon::VirtioBalloonHandle;
use vm_resource::AsyncResolveResource;
use vm_resource::ResourceResolver;
use vm_resource::declare_static_async_resolver;
use vm_resource::kind::VirtioDeviceHandle;
use vmcore::balloon_control::BalloonMemoryInput;

/// Resolves a balloon using the VM's memory owner.
pub struct VirtioBalloonResolver;

declare_static_async_resolver! {
    VirtioBalloonResolver,
    (VirtioDeviceHandle, VirtioBalloonHandle),
}

#[async_trait]
impl AsyncResolveResource<VirtioDeviceHandle, VirtioBalloonHandle> for VirtioBalloonResolver {
    type Output = ResolvedVirtioDevice;
    type Error = anyhow::Error;

    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        resource: VirtioBalloonHandle,
        input: VirtioResolveInput<'_>,
    ) -> anyhow::Result<Self::Output> {
        let (target, receiver) = mesh::channel();
        let memory = resolver
            .resolve(resource.memory, BalloonMemoryInput { target })
            .await?;
        Ok(crate::Device::new(
            input.driver_source,
            input.control.clone(),
            memory,
            crate::BalloonOptions {
                initial_size: resource.initial_size,
                deflate_on_oom: resource.deflate_on_oom,
                free_page_reporting: resource.free_page_reporting,
            },
            receiver,
        )
        .await?
        .into())
    }
}

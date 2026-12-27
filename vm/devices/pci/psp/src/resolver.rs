// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource resolver for the PSP PCI endpoint.

use crate::CommandBackend;
use async_trait::async_trait;
use pci_resources::ResolvePciDeviceHandleParams;
use pci_resources::ResolvedPciDevice;
use psp_resources::PspBackendKind;
use psp_resources::PspDeviceHandle;
use vm_resource::AsyncResolveResource;
use vm_resource::CanResolveTo;
use vm_resource::ResolveError;
use vm_resource::ResourceResolver;
use vm_resource::declare_static_async_resolver;
use vm_resource::kind::PciDeviceHandleKind;

/// Resolves a [`PspDeviceHandle`] and its command backend.
pub struct PspDeviceResolver;

/// The command backend returned by a provider resolver.
pub struct ResolvedPspBackend(pub Box<dyn CommandBackend>);

impl CanResolveTo<ResolvedPspBackend> for PspBackendKind {
    type Input<'a> = ();
}

declare_static_async_resolver! {
    PspDeviceResolver,
    (PciDeviceHandleKind, PspDeviceHandle),
}

#[async_trait]
impl AsyncResolveResource<PciDeviceHandleKind, PspDeviceHandle> for PspDeviceResolver {
    type Output = ResolvedPciDevice;
    type Error = ResolveError;

    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        resource: PspDeviceHandle,
        input: ResolvePciDeviceHandleParams<'_>,
    ) -> Result<Self::Output, Self::Error> {
        let ResolvedPspBackend(backend) = resolver.resolve(resource.backend, ()).await?;
        Ok(crate::new_device(input, backend))
    }
}

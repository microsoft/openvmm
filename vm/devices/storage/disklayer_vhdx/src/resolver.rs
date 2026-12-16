// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource resolver for VHDX disk layers.

use crate::VhdxLayer;
use crate::io::BlockingFile;
use async_trait::async_trait;
use disk_backend_resources::layer::VhdxDiskLayerHandle;
use disk_layered::resolve::ResolveDiskLayerParameters;
use disk_layered::resolve::ResolvedDiskLayer;
#[cfg(target_os = "linux")]
use std::sync::Arc;
use thiserror::Error;
use vhdx::VhdxFile;
use vm_resource::AsyncResolveResource;
use vm_resource::ResourceResolver;
use vm_resource::declare_static_async_resolver;
use vm_resource::kind::DiskLayerHandleKind;

/// Resolver for [`VhdxDiskLayerHandle`].
pub struct VhdxDiskLayerResolver;

declare_static_async_resolver!(
    VhdxDiskLayerResolver,
    (DiskLayerHandleKind, VhdxDiskLayerHandle)
);

/// Errors from resolving a VHDX disk layer.
#[derive(Debug, Error)]
pub enum ResolveVhdxError {
    /// Failed to open the VHDX file.
    #[error("failed to open vhdx")]
    Open(#[source] vhdx::OpenError),
}

#[async_trait]
impl AsyncResolveResource<DiskLayerHandleKind, VhdxDiskLayerHandle> for VhdxDiskLayerResolver {
    type Output = ResolvedDiskLayer;
    type Error = ResolveVhdxError;

    async fn resolve(
        &self,
        _resolver: &ResourceResolver,
        resource: VhdxDiskLayerHandle,
        input: ResolveDiskLayerParameters<'_>,
    ) -> Result<Self::Output, Self::Error> {
        let read_only = resource.read_only || input.read_only;
        #[cfg(target_os = "linux")]
        let io_uring_driver = Arc::new(input.driver_source.current());
        let file = BlockingFile::new(resource.file);
        let file2 = file.clone();
        let vhdx = if read_only {
            VhdxFile::open(file)
                .read_only()
                .await
                .map_err(ResolveVhdxError::Open)?
        } else {
            let driver = input.driver_source.simple();
            VhdxFile::open(file)
                .writable(&driver)
                .await
                .map_err(ResolveVhdxError::Open)?
        };
        let layer = VhdxLayer::new(vhdx, file2, read_only);
        #[cfg(target_os = "linux")]
        let layer = layer.with_io_uring_driver(io_uring_driver);
        Ok(ResolvedDiskLayer::new(layer))
    }
}

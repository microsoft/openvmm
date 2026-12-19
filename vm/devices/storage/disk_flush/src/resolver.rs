// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resolver for [`FlushableDiskHandle`].

use crate::FlushableDisk;
use anyhow::Context;
use async_trait::async_trait;
use disk_backend::resolve::ResolveDiskParameters;
use disk_backend::resolve::ResolvedDisk;
use disk_backend_resources::FlushableDiskHandle;
use pal_async::task::Spawn;
use vm_resource::AsyncResolveResource;
use vm_resource::ResourceResolver;
use vm_resource::declare_static_async_resolver;
use vm_resource::kind::DiskHandleKind;

/// A resolver for [`FlushableDiskHandle`]. Wraps the underlying disk in a
/// [`FlushableDisk`] and answers its flush requests from a separate task.
pub struct FlushableDiskResolver;
declare_static_async_resolver!(FlushableDiskResolver, (DiskHandleKind, FlushableDiskHandle));

#[async_trait]
impl AsyncResolveResource<DiskHandleKind, FlushableDiskHandle> for FlushableDiskResolver {
    type Output = ResolvedDisk;
    type Error = anyhow::Error;

    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        rsrc: FlushableDiskHandle,
        input: ResolveDiskParameters<'_>,
    ) -> Result<Self::Output, Self::Error> {
        let disk = resolver.resolve(rsrc.disk, input).await?;
        let (disk, task) = FlushableDisk::new(disk.0, rsrc.flush);
        input
            .driver_source
            .simple()
            .spawn("disk-flush", task)
            .detach();
        ResolvedDisk::new(disk).context("invalid flushable disk")
    }
}

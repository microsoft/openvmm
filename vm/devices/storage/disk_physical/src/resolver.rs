// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resolver for [`PhysicalDiskHandle`].

use crate::PhysicalDisk;
use disk_backend::resolve::ResolveDiskParameters;
use disk_backend::resolve::ResolvedDisk;
use disk_backend_resources::PhysicalDiskHandle;
use thiserror::Error;
use vm_resource::ResolveResource;
use vm_resource::declare_static_resolver;
use vm_resource::kind::DiskHandleKind;

/// Resolver for [`PhysicalDiskHandle`].
pub struct PhysicalDiskResolver;
declare_static_resolver!(PhysicalDiskResolver, (DiskHandleKind, PhysicalDiskHandle));

/// An error resolving a [`PhysicalDiskHandle`].
#[derive(Debug, Error)]
pub enum ResolvePhysicalDiskError {
    /// The physical disk could not be opened.
    #[error("failed to open physical disk")]
    Open(#[source] std::io::Error),
    /// The disk is invalid.
    #[error("invalid disk")]
    InvalidDisk(#[source] disk_backend::InvalidDisk),
}

impl ResolveResource<DiskHandleKind, PhysicalDiskHandle> for PhysicalDiskResolver {
    type Output = ResolvedDisk;
    type Error = ResolvePhysicalDiskError;

    fn resolve(
        &self,
        rsrc: PhysicalDiskHandle,
        input: ResolveDiskParameters<'_>,
    ) -> Result<Self::Output, Self::Error> {
        ResolvedDisk::new(
            PhysicalDisk::open(rsrc.0, input.read_only).map_err(ResolvePhysicalDiskError::Open)?,
        )
        .map_err(ResolvePhysicalDiskError::InvalidDisk)
    }
}

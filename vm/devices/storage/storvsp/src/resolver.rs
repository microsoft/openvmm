// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resolvers for storvsp SCSI and IDE accelerator devices.

use super::StorageDevice;
use crate::ScsiController;
use crate::ScsiControllerDisk;
use crate::ScsiControllerState;
use crate::ScsiPathInUse;
use anyhow::Context;
use async_trait::async_trait;
use futures::StreamExt;
use pal_async::task::Spawn;
use scsi_core::ResolveScsiDeviceHandleParams;
use std::sync::Arc;
use std::sync::Weak;
use storvsp_resources::ScsiControllerHandle;
use storvsp_resources::ScsiControllerRequest;
use storvsp_resources::ScsiDeviceAndPath;
use storvsp_resources::ScsiPath;
use storvsp_resources::StorvspIdeDeviceHandle;
use thiserror::Error;
use vm_resource::AsyncResolveResource;
use vm_resource::ResolveError;
use vm_resource::ResourceResolver;
use vm_resource::declare_static_async_resolver;
use vm_resource::kind::VmbusDeviceHandleKind;
use vmbus_channel::resources::ResolveVmbusDeviceHandleParams;
use vmbus_channel::resources::ResolvedVmbusDevice;
use vmcore::vm_task::VmTaskDriverSource;

/// Default I/O queue depth when not explicitly configured.
const DEFAULT_IO_QUEUE_DEPTH: u32 = 256;

/// The resolver for [`ScsiControllerHandle`].
pub struct StorvspResolver;

declare_static_async_resolver! {
    StorvspResolver,
    (VmbusDeviceHandleKind, ScsiControllerHandle),
}

/// An error returned by [`StorvspResolver`].
#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    ScsiPathInUse(ScsiPathInUse),
    #[error(transparent)]
    ZonedDeviceWithSubchannels(#[from] ZonedDeviceWithSubchannels),
    #[error("failed to resolve scsi device at {path}")]
    Device {
        path: ScsiPath,
        #[source]
        source: ResolveError,
    },
}

#[derive(Debug, Error)]
#[error(
    "zoned SCSI device at {path} requires a controller with no subchannels \
     (configured maximum: {max_sub_channel_count})"
)]
pub struct ZonedDeviceWithSubchannels {
    path: ScsiPath,
    max_sub_channel_count: u16,
}

fn validate_subchannel_configuration(
    path: ScsiPath,
    is_zoned: bool,
    max_sub_channel_count: u16,
) -> Result<(), ZonedDeviceWithSubchannels> {
    if is_zoned && max_sub_channel_count != 0 {
        return Err(ZonedDeviceWithSubchannels {
            path,
            max_sub_channel_count,
        });
    }
    Ok(())
}

#[async_trait]
impl AsyncResolveResource<VmbusDeviceHandleKind, ScsiControllerHandle> for StorvspResolver {
    type Output = ResolvedVmbusDevice;
    type Error = Error;

    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        resource: ScsiControllerHandle,
        input: ResolveVmbusDeviceHandleParams<'_>,
    ) -> Result<Self::Output, Self::Error> {
        let controller =
            ScsiController::new_with_poll_mode_queue_depth(resource.poll_mode_queue_depth);
        let device = StorageDevice::build_scsi(
            input.driver_source,
            &controller,
            resource.instance_id,
            resource.max_sub_channel_count,
            resource.io_queue_depth.unwrap_or(DEFAULT_IO_QUEUE_DEPTH),
        );

        for ScsiDeviceAndPath { path, device } in resource.devices {
            let device = resolver
                .resolve(
                    device,
                    ResolveScsiDeviceHandleParams {
                        driver_source: input.driver_source,
                    },
                )
                .await
                .map_err(|err| Error::Device { path, source: err })?;

            validate_subchannel_configuration(
                path,
                device.0.is_zoned(),
                resource.max_sub_channel_count,
            )?;
            controller
                .attach(path, ScsiControllerDisk { disk: device.0 })
                .map_err(Error::ScsiPathInUse)?;
        }

        let driver = input.driver_source.simple();
        if let Some(requests) = resource.requests {
            driver
                .spawn(
                    "storvsp-requests",
                    handle_requests(
                        input.driver_source.clone(),
                        Arc::downgrade(&controller.state),
                        resolver.clone(),
                        resource.max_sub_channel_count,
                        requests,
                    ),
                )
                .detach();
        }

        Ok(device.into())
    }
}

async fn handle_requests(
    driver_source: VmTaskDriverSource,
    state: Weak<ScsiControllerState>,
    resolver: ResourceResolver,
    max_sub_channel_count: u16,
    mut requests: mesh::Receiver<ScsiControllerRequest>,
) {
    while let Some(req) = requests.next().await {
        match req {
            ScsiControllerRequest::AddDevice(rpc) => {
                rpc.handle_failable(async |ScsiDeviceAndPath { path, device }| {
                    let device = resolver
                        .resolve(
                            device,
                            ResolveScsiDeviceHandleParams {
                                driver_source: &driver_source,
                            },
                        )
                        .await
                        .context("failed to resolve media")?;

                    validate_subchannel_configuration(
                        path,
                        device.0.is_zoned(),
                        max_sub_channel_count,
                    )?;
                    if let Some(state) = state.upgrade() {
                        ScsiController { state }
                            .attach(path, ScsiControllerDisk::new(device.0))
                            .context("failed to attach device")?;
                    }
                    anyhow::Ok(())
                })
                .await
            }
            ScsiControllerRequest::RemoveDevice(rpc) => rpc.handle_failable_sync(|path| {
                if let Some(state) = state.upgrade() {
                    ScsiController { state }
                        .remove(path)
                        .context("failed to remove device")?;
                }
                anyhow::Ok(())
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zoned_devices_require_single_channel_controllers() {
        let path = ScsiPath::default();
        assert!(validate_subchannel_configuration(path, true, 1).is_err());
        assert!(validate_subchannel_configuration(path, true, 0).is_ok());
        assert!(validate_subchannel_configuration(path, false, 1).is_ok());
    }
}

/// The resolver for [`StorvspIdeDeviceHandle`].
pub struct StorvspIdeResolver;

declare_static_async_resolver! {
    StorvspIdeResolver,
    (VmbusDeviceHandleKind, StorvspIdeDeviceHandle),
}

/// An error returned by [`StorvspIdeResolver`].
#[derive(Debug, Error)]
pub enum IdeError {
    #[error("invalid IDE channel {0} (must be 0 or 1)")]
    InvalidChannel(u8),
    #[error("invalid IDE device {0} (must be 0 or 1)")]
    InvalidDevice(u8),
    #[error("failed to resolve IDE disk at channel {0} device {1}")]
    ResolveDisk(u8, u8, #[source] ResolveError),
}

#[async_trait]
impl AsyncResolveResource<VmbusDeviceHandleKind, StorvspIdeDeviceHandle> for StorvspIdeResolver {
    type Output = ResolvedVmbusDevice;
    type Error = IdeError;

    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        resource: StorvspIdeDeviceHandle,
        input: ResolveVmbusDeviceHandleParams<'_>,
    ) -> Result<Self::Output, Self::Error> {
        if resource.channel_id > 1 {
            return Err(IdeError::InvalidChannel(resource.channel_id));
        }
        if resource.device_id > 1 {
            return Err(IdeError::InvalidDevice(resource.device_id));
        }

        let disk = resolver
            .resolve(
                resource.disk,
                ResolveScsiDeviceHandleParams {
                    driver_source: input.driver_source,
                },
            )
            .await
            .map_err(|e| IdeError::ResolveDisk(resource.channel_id, resource.device_id, e))?;

        let device = StorageDevice::build_ide(
            input.driver_source,
            resource.channel_id,
            resource.device_id,
            ScsiControllerDisk::new(disk.0),
            resource.io_queue_depth.unwrap_or(DEFAULT_IO_QUEUE_DEPTH),
        );

        Ok(device.into())
    }
}

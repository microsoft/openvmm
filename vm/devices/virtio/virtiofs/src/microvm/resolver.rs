// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! microVM resource-profile resolution.

use super::profile::MICROVM_MOUNT_TAG;
use super::profile::MicroVmOwnerMode;
use crate::virtio::VirtioFsDevice;
use virtio_resources::fs::VirtioFsBackend;
use virtio_resources::fs::VirtioFsHandle;
use virtio_resources::fs::microvm::VirtioFsProfile;
use vmcore::vm_task::VmTaskDriverSource;

pub(crate) fn resolve(
    resource: &VirtioFsHandle,
    driver_source: &VmTaskDriverSource,
) -> anyhow::Result<Option<VirtioFsDevice>> {
    let device = match &resource.profile {
        VirtioFsProfile::Standard => return Ok(None),
        VirtioFsProfile::MicrovmDormant { stable_id } => {
            anyhow::ensure!(
                resource.tag == MICROVM_MOUNT_TAG,
                "microVM virtio-fs tag must be '{}'",
                MICROVM_MOUNT_TAG
            );
            anyhow::ensure!(
                matches!(resource.fs, VirtioFsBackend::Dormant),
                "dormant microVM virtio-fs cannot have an active backend"
            );
            anyhow::ensure!(
                matches!(resource.num_request_queues, None | Some(1)),
                "microVM virtio-fs has exactly one request queue"
            );
            VirtioFsDevice::new_microvm_dormant(driver_source, stable_id.clone(), None)?
        }
        VirtioFsProfile::Microvm {
            stable_id,
            root_identity,
            read_only,
            denied_paths,
            caller_identity,
        } => {
            anyhow::ensure!(
                resource.tag == MICROVM_MOUNT_TAG,
                "microVM virtio-fs tag must be '{}'",
                MICROVM_MOUNT_TAG
            );
            let VirtioFsBackend::HostFs {
                root_path,
                mount_options,
                windows_options,
            } = &resource.fs
            else {
                anyhow::bail!("microVM virtio-fs requires a HostFs backend");
            };
            anyhow::ensure!(
                mount_options.is_empty(),
                "microVM virtio-fs does not accept HostFs mount options"
            );
            anyhow::ensure!(
                windows_options.is_none(),
                "microVM virtio-fs does not accept HostFs Windows options"
            );
            anyhow::ensure!(
                matches!(resource.num_request_queues, None | Some(1)),
                "microVM virtio-fs has exactly one request queue"
            );
            VirtioFsDevice::new_microvm_hostfs(
                driver_source,
                stable_id.clone(),
                root_identity.clone(),
                *read_only,
                denied_paths.clone(),
                if *caller_identity {
                    MicroVmOwnerMode::Caller
                } else {
                    MicroVmOwnerMode::Vmm
                },
                root_path,
                None,
            )?
        }
    };
    Ok(Some(device))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::MICROVM_ATTACHMENT_ID;
    use crate::profile::microvm_root_identity;
    use crate::resolver::VirtioFsResolver;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use virtio::resolve::ResolvedVirtioDevice;
    use virtio::resolve::VirtioResolveInput;
    use virtio_resources::fs::VirtioFsAggregateChild;
    use virtio_resources::fs::VirtioFsWindowsOptions;
    use vm_resource::ResolveResource;
    use vmcore::vm_task::SingleDriverBackend;

    fn resolve(
        driver: DefaultDriver,
        tag: &str,
        fs: VirtioFsBackend,
    ) -> anyhow::Result<ResolvedVirtioDevice> {
        resolve_with_queues(driver, tag, fs, None)
    }

    fn resolve_with_queues(
        driver: DefaultDriver,
        tag: &str,
        fs: VirtioFsBackend,
        num_request_queues: Option<u32>,
    ) -> anyhow::Result<ResolvedVirtioDevice> {
        let root_path = match &fs {
            VirtioFsBackend::HostFs { root_path, .. } => Some(root_path),
            _ => None,
        };
        let root_identity = root_path
            .map(microvm_root_identity)
            .transpose()?
            .unwrap_or_else(|| vec![1]);
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        let control = virtio::VirtioDeviceControl::new();
        VirtioFsResolver.resolve(
            VirtioFsHandle {
                tag: tag.to_owned(),
                fs,
                num_request_queues,
                profile: VirtioFsProfile::Microvm {
                    stable_id: MICROVM_ATTACHMENT_ID.to_owned(),
                    root_identity,
                    read_only: true,
                    denied_paths: Vec::new(),
                    caller_identity: false,
                },
            },
            VirtioResolveInput {
                driver_source: &driver_source,
                control: &control,
            },
        )
    }

    #[async_test]
    async fn microvm_profile_rejects_non_fixed_tag(driver: DefaultDriver) {
        let root = tempfile::tempdir().unwrap();
        let result = resolve(
            driver,
            "other",
            VirtioFsBackend::HostFs {
                root_path: root.path().to_string_lossy().into_owned(),
                mount_options: String::new(),
                windows_options: None,
            },
        );
        assert!(result.is_err());
    }

    #[async_test]
    async fn microvm_profile_rejects_mount_options(driver: DefaultDriver) {
        let root = tempfile::tempdir().unwrap();
        let result = resolve(
            driver,
            MICROVM_MOUNT_TAG,
            VirtioFsBackend::HostFs {
                root_path: root.path().to_string_lossy().into_owned(),
                mount_options: "ro".to_owned(),
                windows_options: None,
            },
        );
        assert!(result.is_err());
    }

    #[async_test]
    async fn microvm_profile_rejects_windows_options(driver: DefaultDriver) {
        let root = tempfile::tempdir().unwrap();
        let result = resolve(
            driver,
            MICROVM_MOUNT_TAG,
            VirtioFsBackend::HostFs {
                root_path: root.path().to_string_lossy().into_owned(),
                mount_options: String::new(),
                windows_options: Some(VirtioFsWindowsOptions::default()),
            },
        );
        assert!(result.is_err());
    }

    #[async_test]
    async fn microvm_profile_rejects_multiple_request_queues(driver: DefaultDriver) {
        let root = tempfile::tempdir().unwrap();
        let host_fs = || VirtioFsBackend::HostFs {
            root_path: root.path().to_string_lossy().into_owned(),
            mount_options: String::new(),
            windows_options: None,
        };
        assert!(resolve_with_queues(driver.clone(), MICROVM_MOUNT_TAG, host_fs(), Some(1)).is_ok());
        assert!(resolve_with_queues(driver, MICROVM_MOUNT_TAG, host_fs(), Some(2)).is_err());
    }

    #[async_test]
    async fn microvm_dormant_profile_rejects_multiple_request_queues(driver: DefaultDriver) {
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        let control = virtio::VirtioDeviceControl::new();
        let resolve = |num_request_queues| {
            VirtioFsResolver.resolve(
                VirtioFsHandle {
                    tag: MICROVM_MOUNT_TAG.to_owned(),
                    fs: VirtioFsBackend::Dormant,
                    num_request_queues,
                    profile: VirtioFsProfile::MicrovmDormant {
                        stable_id: MICROVM_ATTACHMENT_ID.to_owned(),
                    },
                },
                VirtioResolveInput {
                    driver_source: &driver_source,
                    control: &control,
                },
            )
        };
        assert!(resolve(Some(1)).is_ok());
        assert!(resolve(Some(2)).is_err());
    }

    #[async_test]
    async fn microvm_profile_rejects_non_host_backends(driver: DefaultDriver) {
        let result = resolve(
            driver,
            MICROVM_MOUNT_TAG,
            VirtioFsBackend::Aggregate {
                children: vec![VirtioFsAggregateChild {
                    name: "child".to_owned(),
                    root_path: ".".to_owned(),
                    mount_options: String::new(),
                }],
            },
        );
        assert!(result.is_err());
    }

    #[async_test]
    async fn microvm_profile_rejects_section_backend(driver: DefaultDriver) {
        let result = resolve(
            driver,
            MICROVM_MOUNT_TAG,
            VirtioFsBackend::SectionFs {
                root_path: ".".to_owned(),
            },
        );
        assert!(result.is_err());
    }
}

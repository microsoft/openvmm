// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! microVM virtio-fs device construction and dormant-slot save/restore.

use super::profile::MICROVM_REQUEST_QUEUES;
use super::profile::MicroVmAggregateChild;
use super::profile::MicroVmOwnerMode;
use super::profile::MicroVmVirtioFsProfile;
use super::profile::microvm_mount_tag;
use super::saved_state::SavedState;
use super::state::save_dormant_microvm_state;
use super::state::validate_dormant_microvm_state;
use super::state::validate_microvm_state;
use crate::VirtioFs;
use crate::virtio::VirtioFsDevice;
use crate::virtio::VirtioFsDeviceOptions;
use std::path::Path;
use std::sync::Arc;
use task_control::TaskControl;
use virtio::device::saved_state::DeviceQueueState;
use virtio::device::saved_state::DeviceStateValidator;
use virtio::spec::VirtioDeviceFeatures;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SavedStateBlob;
use vmcore::vm_task::VmTaskDriverSource;

struct DormantMicrovmFs;

impl fuse::Fuse for DormantMicrovmFs {}

/// The options of the fixed no-DAX microVM device shape.
fn microvm_device_options(
    notify_corruption: Option<Arc<dyn Fn() + Sync + Send>>,
) -> VirtioFsDeviceOptions {
    VirtioFsDeviceOptions {
        shared_memory_size: 0,
        notify_corruption,
        num_request_queues: Some(MICROVM_REQUEST_QUEUES),
    }
}

impl VirtioFsDevice {
    /// Creates the fixed no-DAX microVM virtio-fs device.
    ///
    /// The filesystem must have been constructed with
    /// [`VirtioFs::new_microvm`], using this exact profile. This keeps the
    /// device shape and host-enforced filesystem policy inseparable.
    pub fn new_microvm(
        driver_source: &VmTaskDriverSource,
        profile: MicroVmVirtioFsProfile,
        fs: VirtioFs,
        notify_corruption: Option<Arc<dyn Fn() + Sync + Send>>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            fs.microvm_profile() == Some(&profile),
            "microVM device profile does not match the HostFs attachment"
        );
        let attachment_id = profile.attachment_id().to_owned();
        let mut device = Self::new(
            driver_source,
            profile.mount_tag(),
            fs.clone(),
            microvm_device_options(notify_corruption),
        );
        device.microvm_attachment_id = Some(attachment_id);
        device.microvm_profile = Some(profile);
        device.caller_identity = fs.caller_identity();
        device.stateful_fs = Some(fs);
        Ok(device)
    }

    /// Creates the fixed no-DAX microVM virtio-fs device of the slot
    /// identified by `stable_id`, without a host attachment.
    pub fn new_microvm_dormant(
        driver_source: &VmTaskDriverSource,
        stable_id: String,
        notify_corruption: Option<Arc<dyn Fn() + Sync + Send>>,
    ) -> anyhow::Result<Self> {
        let mount_tag = microvm_mount_tag(&stable_id).ok_or_else(|| {
            anyhow::anyhow!("microVM virtio-fs attachment ID '{stable_id}' is not a fixed slot")
        })?;
        let mut device = Self::new(
            driver_source,
            mount_tag,
            DormantMicrovmFs,
            microvm_device_options(notify_corruption),
        );
        device.microvm_attachment_id = Some(stable_id);
        Ok(device)
    }

    /// Creates the fixed no-DAX microVM HostFs device directly from the
    /// `Microvm` resource fields and its process-local host root.
    #[expect(clippy::too_many_arguments)]
    pub fn new_microvm_hostfs(
        driver_source: &VmTaskDriverSource,
        stable_id: String,
        root_identity: Vec<u8>,
        read_only: bool,
        denied_paths: Vec<String>,
        allowed_paths: Vec<String>,
        writable_paths: Vec<String>,
        owner_mode: MicroVmOwnerMode,
        root_path: impl AsRef<Path>,
        notify_corruption: Option<Arc<dyn Fn() + Sync + Send>>,
    ) -> anyhow::Result<Self> {
        let profile = MicroVmVirtioFsProfile::from_attachment_with_policy(
            stable_id,
            root_identity,
            read_only,
            denied_paths,
            allowed_paths,
            writable_paths,
        )?
        .with_owner_mode(owner_mode)?;
        let fs = VirtioFs::new_microvm(root_path, profile.clone())?;
        Self::new_microvm(driver_source, profile, fs, notify_corruption)
    }

    /// Creates the fixed no-DAX microVM aggregate device directly from the
    /// `MicrovmAggregate` resource fields and the process-local host roots of
    /// its children, in child order.
    pub fn new_microvm_aggregate(
        driver_source: &VmTaskDriverSource,
        stable_id: String,
        children: Vec<MicroVmAggregateChild>,
        owner_mode: MicroVmOwnerMode,
        root_paths: &[impl AsRef<Path>],
        notify_corruption: Option<Arc<dyn Fn() + Sync + Send>>,
    ) -> anyhow::Result<Self> {
        let profile = MicroVmVirtioFsProfile::from_aggregate(stable_id, children)?
            .with_owner_mode(owner_mode)?;
        let fs = VirtioFs::new_microvm_aggregate(root_paths, profile.clone())?;
        Self::new_microvm(driver_source, profile, fs, notify_corruption)
    }
}

pub(crate) fn device_features(device: &VirtioFsDevice) -> VirtioDeviceFeatures {
    VirtioDeviceFeatures::new()
        .with_ring_event_idx(true)
        .with_ring_indirect_desc(true)
        .with_ring_packed(device.microvm_attachment_id.is_none())
}

pub(crate) fn supports_accelerated_doorbells(device: &VirtioFsDevice) -> bool {
    device.microvm_attachment_id.is_none() || device.microvm_profile.is_some()
}

pub(crate) fn validate_shared_memory(device: &VirtioFsDevice) -> anyhow::Result<()> {
    anyhow::ensure!(
        device.microvm_attachment_id.is_none(),
        "the microVM virtio-fs profile does not expose shared memory"
    );
    Ok(())
}

pub(crate) fn validate_queue_features(
    device: &VirtioFsDevice,
    features: &VirtioDeviceFeatures,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        device.microvm_attachment_id.is_none() || !features.ring_packed(),
        "the microVM virtio-fs profile forbids packed virtqueues"
    );
    Ok(())
}

pub(crate) fn reset(device: &mut VirtioFsDevice) {
    // Request admission stays as it is: only resuming input reopens it.
    device.save_error = None;
}

pub(crate) fn quiesce_input(device: &mut VirtioFsDevice) {
    if device.microvm_attachment_id.is_some() {
        device.admission.quiesce();
    }
}

pub(crate) fn resume_input(device: &mut VirtioFsDevice) {
    if device.microvm_attachment_id.is_some() {
        device.admission.resume();
        device.save_error = None;
    }
}

pub(crate) fn supports_save_restore(device: &VirtioFsDevice) -> bool {
    device.microvm_attachment_id.is_some()
}

pub(crate) fn save_device(
    device: &mut VirtioFsDevice,
) -> Result<Option<SavedStateBlob>, SaveError> {
    let Some(attachment_id) = device.microvm_attachment_id.as_deref() else {
        return Err(SaveError::NotSupported);
    };
    if let Some(error) = device.save_error.take() {
        return Err(SaveError::Other(error));
    }
    if device.workers.iter().any(TaskControl::is_running) {
        return Err(SaveError::Other(anyhow::anyhow!(
            "virtio-fs queues are still running"
        )));
    }
    device
        .admission
        .verify_drained()
        .map_err(SaveError::Other)?;
    let state = match (&device.microvm_profile, &device.stateful_fs) {
        (Some(profile), Some(fs)) => fs
            .save_microvm_state(profile, device.fs.save_state())
            .map_err(SaveError::Other)?,
        (None, None) => save_dormant_microvm_state(attachment_id, device.fs.save_state())
            .map_err(SaveError::Other)?,
        _ => {
            return Err(SaveError::Other(anyhow::anyhow!(
                "microVM virtio-fs profile and attachment state disagree"
            )));
        }
    };
    Ok(Some(SavedStateBlob::new(state)))
}

pub(crate) fn restore_device(
    device: &mut VirtioFsDevice,
    state: Option<SavedStateBlob>,
) -> Result<(), RestoreError> {
    let attachment_id = device
        .microvm_attachment_id
        .as_deref()
        .ok_or(RestoreError::SavedStateNotSupported)?;
    let state = state.ok_or_else(|| {
        RestoreError::InvalidSavedState(anyhow::anyhow!(
            "microVM virtio-fs is missing device-private saved state"
        ))
    })?;
    let state: SavedState = state.parse().map_err(RestoreError::ProtobufDecode)?;
    if state.dormant {
        let session_state = validate_dormant_microvm_state(&state, attachment_id)
            .map_err(RestoreError::InvalidSavedState)?;
        return device
            .fs
            .restore_state(session_state)
            .map_err(|error| RestoreError::InvalidSavedState(error.into()));
    }
    let profile = device.microvm_profile.as_ref().ok_or_else(|| {
        RestoreError::InvalidSavedState(anyhow::anyhow!(
            "active microVM virtio-fs state requires a host attachment"
        ))
    })?;
    validate_microvm_state(&state, profile).map_err(RestoreError::InvalidSavedState)?;
    let fs = device.stateful_fs.as_ref().ok_or_else(|| {
        RestoreError::InvalidSavedState(anyhow::anyhow!(
            "microVM virtio-fs filesystem attachment is unavailable"
        ))
    })?;
    fs.restore_microvm_state(profile, state, &device.fs)
        .map_err(RestoreError::InvalidSavedState)
}

pub(crate) fn device_state_validator(device: &VirtioFsDevice) -> DeviceStateValidator {
    let attachment_id = device.microvm_attachment_id.clone();
    let profile = device.microvm_profile.clone();
    Box::new(
        move |state, features, queues: &[DeviceQueueState], _guest_memory| {
            let attachment_id = attachment_id
                .as_deref()
                .ok_or(RestoreError::SavedStateNotSupported)?;
            if features.ring_packed() {
                return Err(RestoreError::InvalidSavedState(anyhow::anyhow!(
                    "microVM virtio-fs restored packed virtqueue"
                )));
            }
            if queues.len() != 2 {
                return Err(RestoreError::InvalidSavedState(anyhow::anyhow!(
                    "microVM virtio-fs requires one hiprio queue and one request queue"
                )));
            }
            let state = state.ok_or_else(|| {
                RestoreError::InvalidSavedState(anyhow::anyhow!(
                    "microVM virtio-fs is missing device-private saved state"
                ))
            })?;
            let state: SavedState = state.parse().map_err(RestoreError::ProtobufDecode)?;
            if state.dormant {
                validate_dormant_microvm_state(&state, attachment_id)
                    .map(|_| ())
                    .map_err(RestoreError::InvalidSavedState)
            } else {
                let profile = profile.as_ref().ok_or_else(|| {
                    RestoreError::InvalidSavedState(anyhow::anyhow!(
                        "active microVM virtio-fs state requires a host attachment"
                    ))
                })?;
                validate_microvm_state(&state, profile).map_err(RestoreError::InvalidSavedState)
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::MICROVM_ATTACHMENT_ID;
    use crate::profile::microvm_root_identity;
    use chipset_device::io::IoResult;
    use chipset_device::mmio::MmioIntercept;
    use guestmem::GuestMemory;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use virtio::VirtioDevice;
    use virtio::transport::VirtioMmioDevice;
    use vmcore::device_state::ChangeDeviceState;
    use vmcore::line_interrupt::LineInterrupt;
    use vmcore::save_restore::AsyncSaveRestore;
    use vmcore::vm_task::SingleDriverBackend;

    #[async_test]
    async fn microvm_profile_has_fixed_device_shape(driver: DefaultDriver) {
        let temporary_directory = tempfile::tempdir().unwrap();
        let root_identity = microvm_root_identity(temporary_directory.path()).unwrap();
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        let device = VirtioFsDevice::new_microvm_hostfs(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            root_identity,
            true,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            MicroVmOwnerMode::Vmm,
            temporary_directory.path(),
            None,
        )
        .unwrap();

        assert_eq!(device.config.num_request_queues, MICROVM_REQUEST_QUEUES);
        assert_eq!(device.traits().max_queues, 2);
        assert_eq!(device.traits().shared_memory.size, 0);
        assert!(!device.traits().device_features.ring_packed());
        assert!(device.supports_save_restore());
        assert!(device.supports_accelerated_doorbells());
        assert_eq!(&device.config.tag[..8], b"microvm\0");
    }

    #[async_test]
    async fn microvm_slot_exposes_its_tag(driver: DefaultDriver) {
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        let temporary_directory = tempfile::tempdir().unwrap();
        let active = VirtioFsDevice::new_microvm_hostfs(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            microvm_root_identity(temporary_directory.path()).unwrap(),
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            MicroVmOwnerMode::Vmm,
            temporary_directory.path(),
            None,
        )
        .unwrap();
        let dormant = VirtioFsDevice::new_microvm_dormant(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            None,
        )
        .unwrap();
        let aggregate = VirtioFsDevice::new_microvm_aggregate(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            vec![
                MicroVmAggregateChild::new(
                    "0".to_owned(),
                    microvm_root_identity(temporary_directory.path()).unwrap(),
                    true,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                )
                .unwrap(),
            ],
            MicroVmOwnerMode::Vmm,
            &[temporary_directory.path()],
            None,
        )
        .unwrap();
        for device in [active, dormant, aggregate] {
            assert_eq!(&device.config.tag[..8], b"microvm\0");
            assert_eq!(
                device.microvm_attachment_id.as_deref(),
                Some(MICROVM_ATTACHMENT_ID)
            );
        }
        for stable_id in ["fs:microvm1", "fs:microvm2"] {
            assert!(
                VirtioFsDevice::new_microvm_dormant(&driver_source, stable_id.to_owned(), None)
                    .is_err()
            );
        }
    }

    #[async_test]
    async fn dormant_microvm_profile_uses_emulated_doorbells(driver: DefaultDriver) {
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        let device = VirtioFsDevice::new_microvm_dormant(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            None,
        )
        .unwrap();

        assert_eq!(device.traits().max_queues, 2);
        assert!(device.supports_save_restore());
        assert!(!device.supports_accelerated_doorbells());
    }

    #[async_test]
    async fn microvm_dormant_state_restores_into_active_attachment(driver: DefaultDriver) {
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        let mut source = VirtioFsDevice::new_microvm_dormant(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            None,
        )
        .unwrap();
        source.quiesce_input().await.unwrap();
        let state = source.save_device().unwrap().unwrap();

        let root = tempfile::tempdir().unwrap();
        let mut destination = VirtioFsDevice::new_microvm_hostfs(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            microvm_root_identity(root.path()).unwrap(),
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            MicroVmOwnerMode::Vmm,
            root.path(),
            None,
        )
        .unwrap();
        destination.restore_device(Some(state)).unwrap();
    }

    #[async_test]
    async fn microvm_dormant_state_restores_into_aggregate_attachment(driver: DefaultDriver) {
        use crate::microvm::saved_state::SAVED_DIRECTORY_CHILD;
        use crate::microvm::saved_state::SAVED_FILE_CHILD;
        use crate::profile::microvm_file_identity;

        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        let mut source = VirtioFsDevice::new_microvm_dormant(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            None,
        )
        .unwrap();
        source.quiesce_input().await.unwrap();
        let state = source.save_device().unwrap().unwrap();

        // The slot that a capture left dormant takes an aggregate of a
        // read-write directory and a read-only file, as a cold boot's would.
        let work = tempfile::tempdir().unwrap();
        let files = tempfile::tempdir().unwrap();
        let settings = files.path().join("settings.json");
        std::fs::write(&settings, b"{}").unwrap();
        let mut destination = VirtioFsDevice::new_microvm_aggregate(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            vec![
                MicroVmAggregateChild::new(
                    "work".to_owned(),
                    microvm_root_identity(work.path()).unwrap(),
                    false,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                )
                .unwrap(),
                MicroVmAggregateChild::new_file(
                    "settings".to_owned(),
                    microvm_file_identity(&settings).unwrap(),
                    true,
                )
                .unwrap(),
            ],
            MicroVmOwnerMode::Vmm,
            &[work.path(), settings.as_path()],
            None,
        )
        .unwrap();
        destination.restore_device(Some(state)).unwrap();

        // From then on, the device saves the aggregate rather than the
        // dormant slot.
        destination.quiesce_input().await.unwrap();
        let saved = destination
            .save_device()
            .unwrap()
            .unwrap()
            .parse::<SavedState>()
            .unwrap();
        assert!(!saved.dormant);
        assert_eq!(
            saved
                .aggregate_children
                .iter()
                .map(|child| (child.name.as_str(), child.kind, child.access_mode))
                .collect::<Vec<_>>(),
            [
                ("work", SAVED_DIRECTORY_CHILD, 2),
                ("settings", SAVED_FILE_CHILD, 1),
            ]
        );
    }

    #[async_test]
    async fn microvm_active_state_rejects_dormant_destination(driver: DefaultDriver) {
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        let root = tempfile::tempdir().unwrap();
        let mut source = VirtioFsDevice::new_microvm_hostfs(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            microvm_root_identity(root.path()).unwrap(),
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            MicroVmOwnerMode::Vmm,
            root.path(),
            None,
        )
        .unwrap();
        source.quiesce_input().await.unwrap();
        let state = source.save_device().unwrap().unwrap();

        let mut destination = VirtioFsDevice::new_microvm_dormant(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            None,
        )
        .unwrap();
        assert!(destination.restore_device(Some(state)).is_err());
    }

    #[async_test]
    async fn microvm_device_rejects_a_non_profile_attachment(driver: DefaultDriver) {
        let temporary_directory = tempfile::tempdir().unwrap();
        let profile = MicroVmVirtioFsProfile::from_attachment(
            MICROVM_ATTACHMENT_ID.to_owned(),
            microvm_root_identity(temporary_directory.path()).unwrap(),
            true,
            Vec::new(),
        )
        .unwrap();
        let fs = VirtioFs::new(temporary_directory.path(), None).unwrap();
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));

        assert!(VirtioFsDevice::new_microvm(&driver_source, profile, fs, None).is_err());
    }

    #[async_test]
    async fn inactive_transport_restore_attaches_dormant_microvm_slot(driver: DefaultDriver) {
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
        let source_device = VirtioFsDevice::new_microvm_dormant(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            None,
        )
        .unwrap();
        let mut source = VirtioMmioDevice::new(
            Box::new(source_device),
            virtio::VirtioDeviceControl::new(),
            &driver,
            GuestMemory::empty(),
            LineInterrupt::detached(),
            None,
            0,
            0x1000,
        )
        .unwrap();
        source.quiesce_input().await.unwrap();
        source.stop().await;
        let saved = source.save().await.unwrap();
        let mut invalid_private = saved
            .device_state
            .as_ref()
            .unwrap()
            .parse::<SavedState>()
            .unwrap();
        assert!(invalid_private.dormant);
        invalid_private.attachment_id = "wrong-attachment".to_owned();

        let root = tempfile::tempdir().unwrap();
        let destination_device = VirtioFsDevice::new_microvm_hostfs(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            microvm_root_identity(root.path()).unwrap(),
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            MicroVmOwnerMode::Vmm,
            root.path(),
            None,
        )
        .unwrap();
        let mut destination = VirtioMmioDevice::new(
            Box::new(destination_device),
            virtio::VirtioDeviceControl::new(),
            &driver,
            GuestMemory::empty(),
            LineInterrupt::detached(),
            None,
            0,
            0x1000,
        )
        .unwrap();
        destination.restore(saved).await.unwrap();
        destination.start();
        destination.quiesce_input().await.unwrap();
        destination.stop().await;
        // The restore bound the new attachment to the dormant slot, although
        // no queue has started.
        let mut restored = destination.save().await.unwrap();
        assert!(
            !restored
                .device_state
                .as_ref()
                .unwrap()
                .parse::<SavedState>()
                .unwrap()
                .dormant
        );

        restored.device_state = Some(SavedStateBlob::new(invalid_private));
        let invalid_device = VirtioFsDevice::new_microvm_dormant(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            None,
        )
        .unwrap();
        let mut invalid_destination = VirtioMmioDevice::new(
            Box::new(invalid_device),
            virtio::VirtioDeviceControl::new(),
            &driver,
            GuestMemory::empty(),
            LineInterrupt::detached(),
            None,
            0,
            0x1000,
        )
        .unwrap();
        assert!(invalid_destination.restore(restored).await.is_err());
    }

    /// Returns the microVM HostFs device of the host directory `root` behind
    /// the virtio-mmio transport, which is not DRIVER_OK.
    fn microvm_transport(driver: &DefaultDriver, root: &Path) -> VirtioMmioDevice {
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
        let device = VirtioFsDevice::new_microvm_hostfs(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            microvm_root_identity(root).unwrap(),
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            MicroVmOwnerMode::Vmm,
            root,
            None,
        )
        .unwrap();
        VirtioMmioDevice::new(
            Box::new(device),
            virtio::VirtioDeviceControl::new(),
            driver,
            GuestMemory::empty(),
            LineInterrupt::detached(),
            None,
            0,
            0x1000,
        )
        .unwrap()
    }

    /// A guest that writes 0 to the status of the device while host input is
    /// quiesced, as a vCPU can between a snapshot boundary's input gate and
    /// the vCPU stop, resets the device but leaves its input quiesced, so the
    /// capture's save succeeds.
    #[async_test]
    async fn guest_status_reset_keeps_input_quiesced_for_save(driver: DefaultDriver) {
        let root = tempfile::tempdir().unwrap();
        let mut transport = microvm_transport(&driver, root.path());
        transport.quiesce_input().await.unwrap();

        // The status register of the virtio-mmio transport (virtio 1.2,
        // section 4.2.2).
        assert!(matches!(
            transport.mmio_write(0x70, &0u32.to_le_bytes()),
            IoResult::Ok
        ));
        transport.stop().await;
        transport.save().await.unwrap();
    }

    /// A reset of the VM while host input is quiesced, as during a gated
    /// restore, leaves its input quiesced too: only resuming input releases
    /// the gate.
    #[async_test]
    async fn vm_reset_keeps_input_quiesced_for_save(driver: DefaultDriver) {
        let root = tempfile::tempdir().unwrap();
        let mut transport = microvm_transport(&driver, root.path());
        transport.quiesce_input().await.unwrap();
        transport.stop().await;
        transport.reset().await;

        transport.start();
        transport.stop().await;
        transport.save().await.unwrap();
    }

    /// The restore of the transport reopens the host files of the handles
    /// that the guest held open, so a file that is gone from the host fails
    /// the restore itself, before any queue starts, rather than the start
    /// that follows it.
    #[async_test]
    async fn transport_restore_fails_when_an_open_file_is_gone(driver: DefaultDriver) {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("data"), b"data").unwrap();
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
        let device = VirtioFsDevice::new_microvm_hostfs(
            &driver_source,
            MICROVM_ATTACHMENT_ID.to_owned(),
            microvm_root_identity(root.path()).unwrap(),
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            MicroVmOwnerMode::Vmm,
            root.path(),
            None,
        )
        .unwrap();
        {
            let fs = device.stateful_fs.as_ref().unwrap();
            let (data, _) = fs
                .get_inode(fuse::protocol::FUSE_ROOT_ID)
                .unwrap()
                .lookup_child(lx::LxStr::from_bytes(b"data"))
                .unwrap();
            let (data, _) = fs.insert_inode(data).unwrap();
            fs.insert_file(data.open(lx::O_RDONLY).unwrap()).unwrap();
        }
        let mut source = VirtioMmioDevice::new(
            Box::new(device),
            virtio::VirtioDeviceControl::new(),
            &driver,
            GuestMemory::empty(),
            LineInterrupt::detached(),
            None,
            0,
            0x1000,
        )
        .unwrap();
        source.quiesce_input().await.unwrap();
        source.stop().await;
        let saved = source.save().await.unwrap();
        source.teardown().await;

        std::fs::remove_file(root.path().join("data")).unwrap();
        let mut destination = microvm_transport(&driver, root.path());
        let error = destination.restore(saved).await.unwrap_err();
        assert!(
            format!("{:#}", anyhow::Error::from(error)).contains("cannot be reopened"),
            "the restore failed for another reason"
        );
    }
}

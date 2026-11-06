// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared virtio transport core — state and logic common to PCI and MMIO.

pub(crate) mod restore;

use super::StalledIo;
use super::task::DeviceCommand;
use super::task::EnableParams;
use super::task::StartParams;
use super::task::TransportState;
use super::task::TransportStateResult;
use super::task::run_device_task;
use crate::ConfigRevision;
use crate::DynVirtioDevice;
use crate::QueueResources;
use crate::VirtioDeviceControl;
use crate::VirtioDoorbells;
use crate::queue::QueueParams;
use crate::queue::QueueState;
use crate::spec::VirtioDeviceFeatures;
use crate::spec::VirtioDeviceStatus;
use anyhow::Context as _;
use chipset_device::io::deferred::DeferredWrite;
use futures::task::AtomicWaker;
use guestmem::DoorbellRegistration;
use guestmem::GuestMemory;
use guestmem::RefusalHook;
use guestmem::RestrictError;
use inspect::Inspect;
use mesh::error::RemoteError;
use mesh::rpc::PendingFailableRpc;
use mesh::rpc::RpcError;
use mesh::rpc::RpcSend;
use pal_async::task::Spawn;
use pal_async::task::Task;
use pci_core::capabilities::msix::MsixInterrupt;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Poll;
use vmcore::interrupt::Interrupt;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;

pub(super) const VIRTIO_MSI_NO_VECTOR: u16 = 0xffff;

/// Per-queue transport data shared between PCI and MMIO.
#[derive(Inspect)]
pub(crate) struct QueueData {
    #[inspect(flatten)]
    pub params: QueueParams,
    pub initial_size: u16,
    /// MSI-X vector for this queue. Unused for MMIO.
    pub msix_vector: u16,
    #[inspect(skip)]
    pub event: pal_event::Event,
    #[inspect(skip)]
    pub saved_state: Option<QueueState>,
}

pub(crate) struct QueueDoorbell {
    pub address: u64,
    pub value: Option<u64>,
    pub length: Option<u32>,
}

/// Transport-specific operations that the core delegates to PCI or MMIO.
pub(crate) trait TransportOps: Send {
    /// Create an interrupt for queue `idx`.
    ///
    /// `msix_vector` is the per-queue MSI-X vector (PCI) or unused (MMIO).
    fn create_queue_interrupt(&mut self, idx: usize, msix_vector: u16) -> Interrupt;

    /// Signal a config-change interrupt to the guest.
    fn signal_config_change(&mut self);

    /// Reset transport-specific interrupt state (clear status, deassert lines).
    fn reset_interrupts(&mut self);

    /// Return the notification match for a queue's doorbell registration,
    /// or `None` if the address is not yet known.
    fn queue_doorbell(&mut self, index: u16) -> Option<QueueDoorbell>;
}

/// Latches a device access that the device memory refused, until the
/// transport marks the device as needing reset.
#[derive(Default)]
struct DmaRefusal {
    refused: AtomicBool,
    waker: AtomicWaker,
}

impl DmaRefusal {
    fn refuse(&self, gpa: u64, len: u64) {
        if !self.refused.swap(true, Ordering::SeqCst) {
            tracelimit::warn_ratelimited!(
                gpa,
                len,
                "virtio device addressed memory outside its DMA ranges, marking it as needing reset"
            );
            self.waker.wake();
        }
    }

    fn take(&self) -> bool {
        self.refused.swap(false, Ordering::SeqCst)
    }
}

/// State shared by both the PCI and MMIO virtio transports.
#[derive(Inspect)]
pub(crate) struct VirtioTransportCore {
    #[inspect(rename = "device", send = "DeviceCommand::Inspect")]
    pub device_sender: mesh::Sender<DeviceCommand>,
    #[inspect(skip)]
    pub device_task: Task<()>,
    pub state: TransportState,
    pub device_feature: VirtioDeviceFeatures,
    #[inspect(hex)]
    pub device_feature_select: u32,
    pub driver_feature: VirtioDeviceFeatures,
    #[inspect(hex)]
    pub driver_feature_select: u32,
    pub queue_select: u32,
    #[inspect(iter_by_index)]
    pub queues: Vec<QueueData>,
    #[inspect(hex)]
    pub device_status: VirtioDeviceStatus,
    #[inspect(skip)]
    pub poll_waker: Option<std::task::Waker>,
    #[inspect(skip)]
    pub doorbells: VirtioDoorbells,
    pub supports_save_restore: bool,
    #[inspect(skip)]
    pub restore: restore::TransportRestore,
    #[inspect(skip)]
    pub guest_memory: GuestMemory,
    /// The refusals of the device memory, when [`Self::restrict_dma`]
    /// restricted it.
    #[inspect(rename = "dma_restricted", with = "Option::is_some")]
    dma_refusal: Option<Arc<DmaRefusal>>,
    #[inspect(with = "Option::is_some")]
    pub pending_status_deferred: Option<DeferredWrite>,
    #[inspect(with = "Vec::len")]
    pub stalled_io: Vec<StalledIo>,
    #[inspect(skip)]
    control: VirtioDeviceControl,
    #[inspect(with = "|c| c.lock().generation")]
    config_cursor: Arc<parking_lot::Mutex<ConfigCursor>>,
    /// The device task's answer to the last start, until `confirm_start()` or
    /// `stop()` takes it.
    #[inspect(skip)]
    pending_start: Option<PendingFailableRpc<()>>,
    /// Whether the reset in flight follows a DRIVER_OK that refused its
    /// queues, so that the device needs reset once it completes.
    driver_ok_refused: bool,
}

/// Private to the transport. The device task records the revision before
/// completing guest IO; PCI and MMIO read the resulting generation synchronously.
#[derive(Default)]
pub(super) struct ConfigCursor {
    generation: u32,
    observed: Option<ConfigRevision>,
}

impl ConfigCursor {
    pub(super) fn observe(&mut self, revision: ConfigRevision) {
        if self.observed != Some(revision) {
            self.generation = self.generation.wrapping_add(1);
            self.observed = Some(revision);
        }
    }
}

impl VirtioTransportCore {
    pub fn set_shared_memory_address(&self, address: Option<u64>) {
        self.device_sender
            .send(DeviceCommand::SetSharedMemoryAddress(address));
    }

    /// Create a new transport core, spawning the device task.
    pub fn new(
        device: Box<dyn DynVirtioDevice>,
        control: VirtioDeviceControl,
        driver: &impl Spawn,
        guest_memory: GuestMemory,
        doorbell_registration: Option<Arc<dyn DoorbellRegistration>>,
        interrupts: Vec<MsixInterrupt>,
    ) -> std::io::Result<Self> {
        let traits = device.traits();
        let accelerated_doorbells = device.supports_accelerated_doorbells();
        let doorbell_registration = doorbell_registration.filter(|_| accelerated_doorbells);
        let queues: Vec<QueueData> = (0..traits.max_queues)
            .map(|i| {
                let size = device.queue_size(i);
                super::validate_queue_size(i, size)?;
                Ok(QueueData {
                    params: QueueParams {
                        size,
                        ..Default::default()
                    },
                    initial_size: size,
                    msix_vector: VIRTIO_MSI_NO_VECTOR,
                    event: pal_event::Event::new(),
                    saved_state: None,
                })
            })
            .collect::<std::io::Result<Vec<_>>>()?;

        // Always turn on version 1 (we don't support legacy devices) and
        // access_platform (if the device is behind an IOMMU, DMAs will be
        // translated).
        let device_feature = traits
            .device_features
            .with_version_1(true)
            .with_access_platform(true);
        let supports_save_restore = device.supports_save_restore();
        let restore = restore::TransportRestore::new(&*device);
        let initial_revision = device.config_revision();
        let config_cursor = Arc::new(parking_lot::Mutex::new(ConfigCursor {
            observed: Some(initial_revision),
            ..Default::default()
        }));

        let (sender, receiver) = mesh::channel();
        let cursor = config_cursor.clone();
        let task_control = control.clone();
        let device_task = driver.spawn("virtio-device-task", async move {
            run_device_task(device, receiver, cursor, task_control, interrupts).await;
        });

        Ok(Self {
            device_sender: sender,
            device_task,
            state: TransportState::Ready,
            device_feature,
            device_feature_select: 0,
            driver_feature: VirtioDeviceFeatures::new(),
            driver_feature_select: 0,
            queue_select: 0,
            queues,
            device_status: VirtioDeviceStatus::new(),
            poll_waker: None,
            doorbells: VirtioDoorbells::new(doorbell_registration),
            supports_save_restore,
            restore,
            guest_memory,
            dma_refusal: None,
            pending_status_deferred: None,
            stalled_io: Vec::new(),
            control,
            config_cursor,
            pending_start: None,
            driver_ok_refused: false,
        })
    }

    /// Restricts the DMA of the device to `ranges` of guest memory.
    ///
    /// The device memory then refuses a queue whose rings, or a descriptor
    /// whose buffer, does not lie wholly inside the ranges: the device reads
    /// and writes none of it, and the transport marks the device as needing
    /// reset, sending a configuration-change notification if the driver has
    /// set `DRIVER_OK`. A refused ring fails `DRIVER_OK` and leaves only
    /// `DEVICE_NEEDS_RESET` set. Resetting the device clears the mark.
    ///
    /// The transport itself keeps the unrestricted memory, so the ranges need
    /// not hold transport structures such as a shared interrupt-status word.
    /// Call this before the guest starts the device.
    pub fn restrict_dma(
        &mut self,
        ranges: impl IntoIterator<Item = Range<u64>>,
    ) -> Result<(), RestrictError> {
        let refusal = Arc::new(DmaRefusal::default());
        let on_refused: RefusalHook = {
            let refusal = refusal.clone();
            Arc::new(move |gpa, len| refusal.refuse(gpa, len))
        };
        self.guest_memory = self.guest_memory.restrict(ranges, Some(on_refused))?;
        self.dma_refusal = Some(refusal);
        Ok(())
    }

    /// Takes the latched refusal of the device memory, if any.
    fn take_dma_refusal(&self) -> bool {
        self.dma_refusal
            .as_ref()
            .is_some_and(|refusal| refusal.take())
    }

    pub fn config_generation(&self) -> u32 {
        self.config_cursor.lock().generation
    }

    pub fn status(&self) -> VirtioDeviceStatus {
        self.control.snapshot(self.device_status).0
    }

    fn process_config_change(&mut self, ops: &mut dyn TransportOps) {
        if self.control.take_notification() {
            ops.signal_config_change();
        }
    }

    /// Register doorbells for all queues using the transport's
    /// notification address.
    pub fn install_doorbells(&mut self, ops: &mut dyn TransportOps) {
        for (i, qd) in self.queues.iter().enumerate() {
            if let Some(doorbell) = ops.queue_doorbell(i as u16) {
                self.doorbells
                    .add(doorbell.address, doorbell.value, doorbell.length, &qd.event);
            }
        }
    }

    /// Reset virtio transport configuration, preserving its generation counter.
    ///
    /// Per virtio spec v1.2 §2.4, writing 0 to device_status resets
    /// the device and all its configuration.
    ///
    /// Uses destructuring so the compiler catches any new fields.
    pub fn reset_status(&mut self, ops: &mut dyn TransportOps) {
        let Self {
            // Immutable / long-lived — not reset.
            device_sender: _,
            device_task: _,
            device_feature: _,
            supports_save_restore: _,
            guest_memory: _,

            // Async state machine — not owned by reset_status.
            state: _,
            poll_waker: _,

            // Deferred IO — drop pending writes and stalled accesses.
            pending_status_deferred,
            stalled_io,
            control: _,
            config_cursor: _,

            // A start whose answer is pending — moot once the device resets.
            pending_start,

            // A refusal applies to the reset in flight, which this one supersedes.
            driver_ok_refused,

            // Reset below.
            dma_refusal,
            doorbells,
            device_status,
            device_feature_select,
            driver_feature,
            driver_feature_select,
            queue_select,
            queues,
            restore,
        } = self;

        drop(pending_status_deferred.take());
        stalled_io.clear();
        *pending_start = None;
        *driver_ok_refused = false;
        restore.reset();

        // The device no longer accesses memory, so a refusal latched before
        // the reset does not carry over.
        if let Some(refusal) = dma_refusal {
            refusal.take();
        }
        doorbells.clear();
        *device_status = VirtioDeviceStatus::new();
        ops.reset_interrupts();

        *device_feature_select = 0;
        *driver_feature = VirtioDeviceFeatures::new();
        *driver_feature_select = 0;
        *queue_select = 0;

        for qd in queues.iter_mut() {
            let QueueData {
                params,
                initial_size,
                msix_vector,
                // Event is reused — the device task drains any pending
                // signal during stop_queue before reset_status runs.
                event: _,
                saved_state,
            } = qd;
            *saved_state = None;
            *params = QueueParams {
                size: *initial_size,
                ..Default::default()
            };
            *msix_vector = VIRTIO_MSI_NO_VECTOR;
        }
    }

    /// Apply the result of a completed transport state transition.
    pub fn apply_transport_result(
        &mut self,
        ops: &mut dyn TransportOps,
        result: TransportStateResult,
    ) {
        match result {
            TransportStateResult::FeaturesAccepted => self.device_status.set_features_ok(true),
            TransportStateResult::FeaturesRejected => {}
            TransportStateResult::Enabled => {
                self.device_status.set_features_ok(true);
                self.install_doorbells(ops);
                self.device_status.set_driver_ok(true);
                self.control.set_driver_ok();
            }
            TransportStateResult::EnableFailed => {
                // A refused ring fails the enable. Keep the refusal visible
                // after the reset that the failure entails.
                let refused = self.take_dma_refusal();
                self.reset_status(ops);
                if refused {
                    self.control.request_reset();
                }
            }
            TransportStateResult::Reset => {
                // The device task's reset clears the device control, so a
                // DRIVER_OK that refused its queues requests reset only now.
                let refused = std::mem::take(&mut self.driver_ok_refused);
                self.reset_status(ops);
                if refused {
                    self.control.request_reset();
                }
            }
            TransportStateResult::DeviceTaskGone => {
                self.control.reset();
                self.control.request_reset();
                self.reset_status(ops);
            }
        }
    }

    /// Handle a write to the device_status byte.
    ///
    /// Writing 0 resets the device if it is currently initialized.
    /// Writing a non-zero value sets the corresponding status bits.
    ///
    /// # Panics
    ///
    /// Panics if `self.state.is_busy()`.  The PCI and MMIO transports
    /// enforce this by stalling and deferring all guest MMIO writes to
    /// transport registers while an enable or disable is in flight, so
    /// the writing VCPU blocks until the operation completes before this
    /// function is called.
    pub fn write_device_status(&mut self, ops: &mut dyn TransportOps, val: u8) {
        assert!(
            !self.state.is_busy(),
            "caller must not write STATUS while busy"
        );

        if val == 0 {
            let status = self.status();
            if status.as_u32() == 0 {
                self.control.reset();
                self.reset_inactive_device();
                return;
            }
            if !status.driver_ok() && !status.features_ok() && !status.device_needs_reset() {
                self.control.reset();
                self.reset_inactive_device();
                self.reset_status(ops);
            } else {
                // The disable resets the device, including any private state
                // that a restore gave it.
                self.doorbells.clear();
                self.state.start_disable(&self.device_sender);
                if let Some(waker) = self.poll_waker.take() {
                    waker.wake();
                }
            }
            return;
        }

        let new_status = VirtioDeviceStatus::from(val);
        if new_status.acknowledge() {
            self.device_status.set_acknowledge(true);
        }
        if new_status.driver() {
            self.device_status.set_driver(true);
        }
        if new_status.failed() {
            self.device_status.set_failed(true);
        }

        let enable = !self.device_status.driver_ok() && new_status.driver_ok();
        // Even a driver skipping FEATURES_OK cannot start queues with a
        // feature combination the device has not accepted.
        let accept_features =
            !self.device_status.features_ok() && (new_status.features_ok() || enable);
        if enable {
            // A restore refuses the rings of a DRIVER_OK device that are not
            // valid, so DRIVER_OK refuses them too, as it does a ring that the
            // device memory refuses: the device resets, and holds only
            // DEVICE_NEEDS_RESET.
            if let Err(err) = self.validate_enabled_queues() {
                tracelimit::warn_ratelimited!(
                    error = &*err as &dyn std::error::Error,
                    "virtio device refused invalid queues at DRIVER_OK, marking it as needing reset"
                );
                // Resetting the device discards the private state that a
                // restore gave it; the guest's write completes once it has.
                self.driver_ok_refused = true;
                self.state.start_disable(&self.device_sender);
                if let Some(waker) = self.poll_waker.take() {
                    waker.wake();
                }
                return;
            }
        }
        if accept_features || enable {
            let queues = enable.then(|| {
                self.queues
                    .iter()
                    .enumerate()
                    .filter(|(_, qd)| qd.params.enable)
                    .map(|(i, qd)| {
                        let notify = ops.create_queue_interrupt(i, qd.msix_vector);
                        (
                            i as u16,
                            QueueResources {
                                params: qd.params,
                                notify,
                                event: qd.event.clone(),
                                guest_memory: self.guest_memory.clone(),
                            },
                            qd.saved_state,
                        )
                    })
                    .collect()
            });

            self.state.start_enable(
                &self.device_sender,
                EnableParams {
                    queues,
                    accept_features,
                    features: self.driver_feature,
                },
            );

            if let Some(waker) = self.poll_waker.take() {
                waker.wake();
            }
        }
    }

    /// Poll the transport state machine and complete deferred IO on
    /// transition.
    pub fn poll_device(&mut self, ops: &mut dyn TransportOps, cx: &mut std::task::Context<'_>) {
        self.poll_waker = Some(cx.waker().clone());
        self.control.register(cx.waker());

        if let Poll::Ready(result) = self.state.poll(cx) {
            // reset_status may discard pending writes. Retain the one whose
            // transition just completed until its result is guest-visible.
            let deferred = self.pending_status_deferred.take();
            self.apply_transport_result(ops, result);
            if let Some(deferred) = deferred {
                deferred.complete();
            }
        }

        if let Some(refusal) = &self.dma_refusal {
            refusal.waker.register(cx.waker());
            // An enable or disable in flight applies a refusal when it
            // completes.
            if !self.state.is_busy() && self.take_dma_refusal() {
                self.control.request_reset();
            }
        }

        if !self.state.is_busy() {
            self.process_config_change(ops);
        }
    }

    /// `ChangeDeviceState::start()` implementation.
    ///
    /// `start()` cannot wait for the device task, so `confirm_start()`, or the
    /// next `stop()` when nothing confirms the start, takes its answer.
    pub fn start(&mut self, ops: &mut dyn TransportOps) {
        if let Some(params) = self.start_params(ops) {
            self.pending_start = Some(
                self.device_sender
                    .call_failable(DeviceCommand::Start, params),
            );
        }
    }

    /// `ChangeDeviceState::confirm_start()` implementation.
    ///
    /// Waits for the device task's answer to the last start and fails if a
    /// queue did not start. The device task has then stopped the queues that
    /// did and kept their progress, so the caller's stop leaves the device as
    /// it was before the start. The transport does not mark the device as
    /// needing reset, since the caller stops it again rather than let the
    /// guest use it.
    pub async fn confirm_start(&mut self) -> anyhow::Result<()> {
        if let Some(start) = self.pending_start.take() {
            start
                .await
                .context("virtio device failed to start its queues")?;
        }
        Ok(())
    }

    /// Applies the device task's answer to a start that nothing confirmed: a
    /// device whose queues did not all start processes nothing, so the
    /// transport marks it as needing reset, as virtio 1.2 section 2.1.2
    /// requires of a device in an error state, rather than let the guest wait
    /// on it. The device control latches `DEVICE_NEEDS_RESET` and notifies a
    /// driver that has set `DRIVER_OK`.
    fn complete_start(&mut self, result: Result<(), RpcError<RemoteError>>) {
        if let Err(err) = result {
            tracelimit::error_ratelimited!(
                error = &err as &dyn std::error::Error,
                "virtio device failed to start, marking it as needing reset"
            );
            // The device task failed the start before the reset that a
            // disable in flight performs, which already discards it. A request
            // latched now would outlive that reset.
            if !matches!(self.state, TransportState::Disabling { .. }) {
                self.control.request_reset();
            }
        }
    }

    fn start_params(&mut self, ops: &mut dyn TransportOps) -> Option<StartParams> {
        self.restore.discard_captured();
        if self.device_status.driver_ok() {
            let features = self.driver_feature;
            let mut queues = Vec::new();
            for (i, qd) in self.queues.iter_mut().enumerate() {
                if !qd.params.enable {
                    continue;
                }
                let initial_state = qd.saved_state;
                queues.push((
                    i,
                    qd.params,
                    qd.msix_vector,
                    qd.event.clone(),
                    initial_state,
                ));
            }
            let queues: Vec<_> = queues
                .into_iter()
                .map(|(i, params, msix_vector, event, initial_state)| {
                    let notify = ops.create_queue_interrupt(i, msix_vector);
                    (
                        i as u16,
                        QueueResources {
                            params,
                            notify,
                            event,
                            guest_memory: self.guest_memory.clone(),
                        },
                        initial_state,
                    )
                })
                .collect();

            return Some(StartParams { queues, features });
        }
        None
    }

    /// `ChangeDeviceState::stop()` implementation.
    pub async fn stop(&mut self, ops: &mut dyn TransportOps) {
        if let Some(start) = self.pending_start.take() {
            self.complete_start(start.await);
        }
        if let Some(result) = self.state.drain().await {
            self.apply_transport_result(ops, result);
        }
        drop(self.pending_status_deferred.take());
        self.stalled_io.clear();

        let states = self
            .device_sender
            .call(DeviceCommand::Stop, ())
            .await
            .expect("device task is gone");
        let states = self.restore.capture_stop(states, &self.queues);
        for (i, state) in states.into_iter().enumerate() {
            self.queues[i].saved_state = state;
        }
    }

    /// `ChangeDeviceState::reset()` implementation.
    pub async fn reset(&mut self, ops: &mut dyn TransportOps) {
        self.pending_start = None;
        let _ = self.state.drain().await;
        // A queued mapping may be waiting for this STATUS write.
        drop(self.pending_status_deferred.take());
        if self
            .device_sender
            .call(DeviceCommand::Reset, ())
            .await
            .is_err()
        {
            self.control.reset();
            self.control.request_reset();
        }
        self.reset_status(ops);
    }

    pub async fn teardown(self) {
        assert!(
            !self.state.is_busy(),
            "device must be stopped before teardown"
        );
        // Dropping the task handle only schedules cancellation; await backend
        // destruction and task exit before acknowledging device removal.
        self.device_sender
            .call(DeviceCommand::Teardown, ())
            .await
            .expect("device task is gone");
        self.device_task.await;
    }

    /// Signal a queue notification by index.
    pub fn notify_queue(&self, queue_index: u32) {
        if let Some(qd) = self.queues.get(queue_index as usize) {
            qd.event.signal();
        }
    }

    /// Save the transport-agnostic portion of the common configuration.
    pub fn save_common(&self) -> Result<super::saved_state::state::CommonSavedState, SaveError> {
        if !self.supports_save_restore {
            return Err(SaveError::NotSupported);
        }
        let (status, config_notify_pending) = self.control.snapshot(self.device_status);
        let cursor = self.config_cursor.lock();
        Ok(super::saved_state::state::CommonSavedState {
            device_status: status.into(),
            driver_feature_banks: (0..2usize).map(|i| self.driver_feature.bank(i)).collect(),
            device_feature_select: self.device_feature_select,
            driver_feature_select: self.driver_feature_select,
            queue_select: self.queue_select,
            config_generation: cursor.generation,
            config_notify_pending,
        })
    }

    /// Save the transport-agnostic portion of a single queue.
    pub fn save_queue_common(&self, idx: usize) -> super::saved_state::state::CommonQueueState {
        let qd = &self.queues[idx];
        super::saved_state::state::CommonQueueState {
            size: qd.params.size,
            enable: qd.params.enable,
            desc_addr: qd.params.desc_addr,
            avail_addr: qd.params.avail_addr,
            used_addr: qd.params.used_addr,
            queue_state: qd.saved_state,
        }
    }

    /// Restore the transport-agnostic portion of the common configuration.
    ///
    /// Validates the saved state, then restores feature negotiation, queue
    /// parameters, device status, and doorbells. The caller must restore
    /// transport-specific fields (interrupt status, MSI-X vectors, etc.)
    /// afterward.
    pub async fn restore_common(
        &mut self,
        ops: &mut dyn TransportOps,
        common: &super::saved_state::state::CommonSavedState,
        device_state: &Option<vmcore::save_restore::SavedStateBlob>,
        queue_states: impl Iterator<Item = (super::saved_state::state::CommonQueueState, u16)>,
        saved_queue_count: usize,
    ) -> Result<(), RestoreError> {
        if !self.supports_save_restore {
            return Err(RestoreError::SavedStateNotSupported);
        }

        let queue_items: Vec<_> = queue_states.collect();
        self.validate_restored_state(common, device_state, &queue_items, saved_queue_count)?;

        super::saved_state::validate_restore(
            common,
            &self.device_feature,
            queue_items
                .iter()
                .enumerate()
                .map(|(i, (q, _))| (i, q.size)),
            self.queues.len(),
            saved_queue_count,
            crate::MAX_QUEUE_SIZE,
        )?;

        // Restore feature negotiation.
        self.driver_feature = VirtioDeviceFeatures::new();
        for (i, &bank) in common.driver_feature_banks.iter().enumerate() {
            self.driver_feature.set_bank(i, bank);
        }
        self.device_feature_select = common.device_feature_select;
        self.driver_feature_select = common.driver_feature_select;
        self.queue_select = common.queue_select;

        // Restore per-queue parameters.
        for (i, (q, msix_vector)) in queue_items.into_iter().enumerate() {
            let qd = &mut self.queues[i];
            qd.params = QueueParams {
                size: q.size,
                enable: q.enable,
                desc_addr: q.desc_addr,
                avail_addr: q.avail_addr,
                used_addr: q.used_addr,
            };
            qd.msix_vector = msix_vector;
            qd.saved_state = q.queue_state;
        }

        self.device_status = VirtioDeviceStatus::from(common.device_status);
        let revision = self
            .device_sender
            .call_failable(
                DeviceCommand::RestoreConfig,
                (self.device_status.features_ok() || self.device_status.driver_ok())
                    .then_some(self.driver_feature),
            )
            .await
            .map_err(|err| RestoreError::Other(err.into()))?;
        self.control
            .restore(self.device_status, common.config_notify_pending);
        {
            let mut cursor = self.config_cursor.lock();
            cursor.generation = common.config_generation;
            // Local revision tokens cannot establish continuity across restore.
            cursor.observed = revision.is_fixed().then_some(revision);
        }

        // Verify ephemeral runtime state.
        assert!(!self.state.is_busy());
        self.poll_waker = None;
        self.take_dma_refusal();

        // Reinstall doorbells.
        self.doorbells.clear();
        if self.device_status.driver_ok() {
            self.install_doorbells(ops);
        }

        Ok(())
    }
}

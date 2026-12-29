// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared virtio transport core — state and logic common to PCI and MMIO.

use super::StalledIo;
use super::saved_state::VirtioRestoreError;
use super::task::DeviceCommand;
use super::task::DeviceRunner;
use super::task::DeviceTask;
use super::task::EnableParams;
use super::task::StartParams;
use super::task::TransportState;
use super::task::TransportStateResult;
use crate::ConfigRevision;
use crate::DynVirtioDevice;
use crate::QueueResources;
use crate::VirtioDeviceControl;
use crate::VirtioDoorbells;
use crate::queue::QueueParams;
use crate::queue::QueueState;
use crate::spec::VirtioDeviceFeatures;
use crate::spec::VirtioDeviceStatus;
use chipset_device::io::deferred::DeferredWrite;
use guestmem::DoorbellRegistration;
use guestmem::GuestMemory;
use inspect::Inspect;
use inspect::InspectMut;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend;
use pal_async::task::Spawn;
use pci_core::capabilities::msix::MsixInterrupt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Poll;
use task_control::TaskControl;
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
    pub pending_interrupt: bool,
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

/// State shared by both the PCI and MMIO virtio transports.
#[derive(InspectMut)]
pub(crate) struct VirtioTransportCore {
    #[inspect(skip)]
    pub device_sender: mesh::Sender<DeviceCommand>,
    #[inspect(rename = "device", mut)]
    pub device_task: TaskControl<DeviceRunner, DeviceTask>,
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
    pub guest_memory: GuestMemory,
    #[inspect(with = "Option::is_some")]
    pub pending_status_deferred: Option<DeferredWrite>,
    #[inspect(with = "Vec::len")]
    pub stalled_io: Vec<StalledIo>,
    #[inspect(skip)]
    control: VirtioDeviceControl,
    #[inspect(with = "|c| c.lock().generation")]
    config_cursor: Arc<parking_lot::Mutex<ConfigCursor>>,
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
    pub fn set_shared_memory_address(&mut self, address: Option<u64>) {
        if self.device_task.is_running() {
            self.device_sender
                .send(DeviceCommand::SetSharedMemoryAddress(address));
        } else {
            self.device_task
                .state_mut()
                .expect("device state exists")
                .set_shared_memory_address(address);
        }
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
                    pending_interrupt: false,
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
        let initial_revision = device.config_revision();
        let config_cursor = Arc::new(parking_lot::Mutex::new(ConfigCursor {
            observed: Some(initial_revision),
            ..Default::default()
        }));

        let (sender, receiver) = mesh::channel();
        let mut device_task = TaskControl::new(DeviceRunner::new(receiver));
        device_task.insert(
            driver,
            "virtio-device-task",
            DeviceTask::new(device, control.clone(), config_cursor.clone(), interrupts),
        );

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
            guest_memory,
            pending_status_deferred: None,
            stalled_io: Vec::new(),
            control,
            config_cursor,
        })
    }

    pub fn config_generation(&self) -> u32 {
        self.config_cursor.lock().generation
    }

    pub fn status(&self) -> VirtioDeviceStatus {
        self.control.snapshot(self.device_status).0
    }

    /// An incomplete restore leaves the command processor parked. Guest I/O
    /// must not observe partial device state or enqueue work that cannot run.
    pub(super) fn restore_incomplete(&self) -> bool {
        !self.device_task.is_running()
            && self
                .device_task
                .state()
                .expect("device state exists")
                .activation_ready()
                .is_err()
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

            // Reset below.
            doorbells,
            device_status,
            device_feature_select,
            driver_feature,
            driver_feature_select,
            queue_select,
            queues,
        } = self;

        drop(pending_status_deferred.take());
        stalled_io.clear();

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
                pending_interrupt,
            } = qd;
            *saved_state = None;
            *pending_interrupt = false;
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
            TransportStateResult::Reset => {
                self.reset_status(ops);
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
                return;
            }
            if !status.driver_ok() && !status.features_ok() && !status.device_needs_reset() {
                self.control.reset();
                self.reset_status(ops);
            } else {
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
        if !self.state.is_busy() {
            self.process_config_change(ops);
        }
    }

    /// `ChangeDeviceState::start()` implementation.
    ///
    /// Panics if the device is already running.
    pub fn start(&mut self, ops: &mut dyn TransportOps) {
        assert!(
            !self.device_task.is_running(),
            "virtio device already running"
        );
        if let Err(err) = self
            .device_task
            .state()
            .expect("device state exists")
            .activation_ready()
        {
            tracelimit::error_ratelimited!(
                error = &err as &dyn std::error::Error,
                "virtio start rejected after incomplete restore"
            );
            return;
        }
        if self.device_status.driver_ok() {
            let features = self.driver_feature;
            let mut queues = Vec::new();
            for (i, qd) in self.queues.iter_mut().enumerate() {
                if !qd.params.enable {
                    continue;
                }
                let initial_state = qd.saved_state.take();
                queues.push((
                    i,
                    qd.params,
                    qd.msix_vector,
                    qd.event.clone(),
                    initial_state,
                    std::mem::take(&mut qd.pending_interrupt),
                ));
            }
            let queues: Vec<_> = queues
                .into_iter()
                .map(
                    |(i, params, msix_vector, event, initial_state, pending_interrupt)| {
                        let notify = ops.create_queue_interrupt(i, msix_vector);
                        if pending_interrupt {
                            notify.deliver();
                        }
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
                    },
                )
                .collect();

            let params = StartParams { queues, features };

            // Fire and forget — start() is sync, can't await.
            self.device_sender
                .send(DeviceCommand::Start(Rpc::detached(params)));
        }
        self.device_task.start();
    }

    /// `ChangeDeviceState::stop()` implementation.
    pub async fn stop(&mut self, ops: &mut dyn TransportOps) {
        if !self.device_task.is_running() {
            return;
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
        // The RPC is a barrier for queued Start/config commands. Only park
        // after it completes, so an immediate start/stop cannot leave a stale
        // Start command waiting for the next resume.
        self.device_task.stop().await;
        for (i, state) in states.into_iter().enumerate() {
            self.queues[i].saved_state = state;
        }
    }

    /// `ChangeDeviceState::reset()` implementation.
    pub async fn reset(&mut self, ops: &mut dyn TransportOps) {
        self.stop(ops).await;
        self.device_task
            .state_mut()
            .expect("device state exists")
            .reset()
            .await;
        self.reset_status(ops);
    }

    pub async fn teardown(mut self) {
        assert!(
            !self.state.is_busy(),
            "device must be stopped before teardown"
        );
        self.device_task.stop().await;
        // Take ownership from the parked task so backend destruction finishes
        // before device removal is acknowledged.
        let (_, device) = self.device_task.into_inner();
        device.expect("device state exists").teardown().await;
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
        if self.device_task.is_running() {
            return Err(SaveError::Other(VirtioRestoreError::DeviceRunning.into()));
        }
        self.device_task
            .state()
            .expect("device state exists")
            .activation_ready()
            .map_err(|err| SaveError::Other(err.into()))?;
        let (status, config_notify_pending) = self.control.snapshot(self.device_status);
        for (i, queue) in self.queues.iter().enumerate() {
            super::saved_state::validate_queue_progress(
                status,
                i,
                queue.params.enable,
                queue.saved_state,
            )
            .map_err(|err| SaveError::Other(err.into()))?;
        }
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
            pending_interrupt: qd.pending_interrupt,
        }
    }

    /// Check eligibility and mark restore incomplete before either transport mutates state.
    pub fn begin_restore(&mut self) -> Result<(), RestoreError> {
        if !self.supports_save_restore {
            return Err(RestoreError::SavedStateNotSupported);
        }
        if self.device_task.is_running() {
            return Err(RestoreError::Other(
                VirtioRestoreError::DeviceRunning.into(),
            ));
        }
        self.device_task
            .state_mut()
            .expect("device state exists")
            .prepare_restore();
        Ok(())
    }

    pub fn complete_restore(&mut self) {
        self.device_task
            .state_mut()
            .expect("device state exists")
            .complete_restore();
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
        queue_states: impl Iterator<Item = (super::saved_state::state::CommonQueueState, u16)>,
        saved_queue_count: usize,
    ) -> Result<(), RestoreError> {
        let task = self.device_task.state_mut().expect("device state exists");

        let queue_items: Vec<_> = queue_states.collect();

        super::saved_state::validate_restore(
            common,
            &self.device_feature,
            queue_items.iter().enumerate().map(|(i, (q, _))| (i, q)),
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

        let status = VirtioDeviceStatus::from(common.device_status);
        let device = task
            .restore_features(
                self.device_status.features_ok() || self.device_status.driver_ok(),
                (status.features_ok() || status.driver_ok()).then_some(self.driver_feature),
            )
            .await
            .map_err(RestoreError::Other)?;
        self.device_status = status;
        let revision = device.config_revision();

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
            qd.pending_interrupt = q.pending_interrupt;
            if VirtioDeviceStatus::from(common.device_status).driver_ok() && q.enable {
                let pending = Arc::new(AtomicBool::new(false));
                let notify = Interrupt::from_fn({
                    let pending = pending.clone();
                    move || pending.store(true, Ordering::Relaxed)
                });
                qd.saved_state = Some(device.restore_queue(
                    i as u16,
                    QueueResources {
                        params: qd.params,
                        guest_memory: self.guest_memory.clone(),
                        event: qd.event.clone(),
                        notify,
                    },
                    &self.driver_feature,
                    q.queue_state.expect("active queue state validated"),
                )?);
                qd.pending_interrupt |= pending.load(Ordering::Relaxed);
            }
        }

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

        // Reinstall doorbells.
        self.doorbells.clear();
        if self.device_status.driver_ok() {
            self.install_doorbells(ops);
        }

        Ok(())
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Device task and shared transport state machine for virtio transports.
//!
//! Both the PCI and MMIO transports spawn an async task that owns the
//! `Box<dyn DynVirtioDevice>` and processes commands via a mesh channel.
//! The transports become thin MMIO/PCI forwarders that send RPCs to
//! the task.

pub(super) mod restore;

use super::core::ConfigCursor;
use crate::ConfigRevision;
use crate::DynVirtioDevice;
use crate::QueueResources;
use crate::queue::QueueState;
use crate::spec::VirtioDeviceFeatures;
use chipset_device::io::IoResult;
use chipset_device::io::deferred::DeferredRead;
use chipset_device::io::deferred::DeferredWrite;
use chipset_device::io::deferred::defer_read;
use chipset_device::io::deferred::defer_write;
use futures::StreamExt;
use inspect::Inspect;
use mesh::rpc::FailableRpc;
use mesh::rpc::PendingRpc;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use vmcore::save_restore::SavedStateBlob;

/// Commands sent from the transport to the device task.
pub enum DeviceCommand {
    /// Accept features and/or start queues as requested by a status write.
    Enable(Rpc<EnableParams, TransportStateResult>),
    /// Guest writes status=0 — stop all queues, reset device.
    Disable(Rpc<(), ()>),
    /// ChangeDeviceState::stop() — stop queues, return their states and the
    /// device-private state.
    Stop(Rpc<(), restore::StopResult>),
    /// Reinstate negotiated features on the stopped device before sampling its revision.
    RestoreConfig(FailableRpc<Option<VirtioDeviceFeatures>, ConfigRevision>),
    SetSharedMemoryAddress(Option<u64>),
    /// ChangeDeviceState::start() — activate retained queues.
    Start(Rpc<(), ()>),
    /// Restore device-private state into the stopped device.
    Restore(FailableRpc<RestoreParams, ()>),
    /// ChangeDeviceState::reset() — stop queues, reset device.
    Reset(Rpc<(), ()>),
    /// Drop the stopped backend and exit, acknowledging after destruction.
    Teardown(Rpc<(), ()>),
    /// Gate host input before establishing a snapshot vCPU boundary.
    QuiesceInput(FailableRpc<(), ()>),
    /// Resume host input after a failed snapshot transaction.
    ResumeInput(FailableRpc<(), ()>),
    /// Config register read at byte offset with byte length.
    ReadConfig {
        offset: u16,
        len: u8,
        completion: ConfigReadCompletion,
        deferred: DeferredRead,
    },
    /// Config register write at byte offset with raw data.
    WriteConfig {
        offset: u16,
        len: u8,
        data: [u8; 8],
        deferred: DeferredWrite,
    },
    /// Inspect the device state.
    Inspect(inspect::Deferred),
}

/// How a deferred config read completion should be sized and positioned.
#[derive(Copy, Clone, Debug)]
pub enum ConfigReadCompletion {
    /// Complete exactly `len` bytes at their natural position — used when the
    /// caller polls the deferred read with a `len`-sized buffer (direct MMIO).
    Exact,
    /// Complete a full 4-byte dword with the accessed `len` bytes left-aligned
    /// into the low bytes — used by the `VIRTIO_PCI_CAP_PCI_CFG` `pci_cfg_data`
    /// window, which the PCI config bus polls with a 4-byte dword buffer. Per
    /// the virtio spec the accessed bytes occupy the first `cap.length` bytes.
    LeftAlignedDword,
}

/// Parameters for the Enable command.
pub struct EnableParams {
    pub accept_features: bool,
    /// None for FEATURES_OK without DRIVER_OK; Some(empty) still starts the device.
    pub queues: Option<Vec<(u16, QueueResources, Option<QueueState>)>>,
    pub features: VirtioDeviceFeatures,
}

/// Queue setup used by restore.
pub struct QueueConfiguration {
    pub queues: Vec<(u16, QueueResources, Option<QueueState>)>,
    pub features: VirtioDeviceFeatures,
}

/// A stopped device's private state and configured queues.
pub struct RestoreParams {
    pub device_state: Option<SavedStateBlob>,
    pub queues: QueueConfiguration,
}

/// Transport-side state machine tracking in-flight device operations.
///
/// A FEATURES_OK or DRIVER_OK transition sends one Enable RPC: the device
/// accepts the selected features before starting any requested queues. The
/// transport defers the guest's status write until it has applied the result.
/// Concurrent transport
/// register accesses from other VCPUs are stalled and replayed once the
/// operation finishes.  Device-config register accesses are not stalled —
/// they are forwarded to the device task via the channel and serialized
/// with Enable/Disable naturally.
///
/// Once features have been accepted, STATUS=0 also waits for device reset,
/// even if the driver never started a queue.
#[derive(Inspect)]
#[inspect(tag = "state")]
pub enum TransportState {
    Ready,
    Enabling {
        #[inspect(skip)]
        rpc: PendingRpc<TransportStateResult>,
    },
    Disabling {
        #[inspect(skip)]
        rpc: PendingRpc<()>,
    },
}

/// Result from polling the transport state machine.
#[must_use]
pub enum TransportStateResult {
    FeaturesAccepted,
    FeaturesRejected,
    Enabled,
    /// A queue failed to start, so the device task reset the device.
    EnableFailed,
    Reset,
    DeviceTaskGone,
}

impl TransportState {
    pub fn is_busy(&self) -> bool {
        !matches!(self, TransportState::Ready)
    }

    /// Send Enable to the device task and transition to `Enabling`.
    ///
    /// Panics if the transport is not `Ready`.
    pub fn start_enable(&mut self, sender: &mesh::Sender<DeviceCommand>, params: EnableParams) {
        assert!(!self.is_busy());
        let rpc = sender.call(DeviceCommand::Enable, params);
        *self = TransportState::Enabling { rpc };
    }

    /// Send Disable to the device task and transition to `Disabling`.
    ///
    /// Panics if the transport is not `Ready`.
    pub fn start_disable(&mut self, sender: &mesh::Sender<DeviceCommand>) {
        assert!(!self.is_busy());
        let rpc = sender.call(DeviceCommand::Disable, ());
        *self = TransportState::Disabling { rpc };
    }

    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<TransportStateResult> {
        match self {
            TransportState::Ready => Poll::Pending,
            TransportState::Enabling { rpc } => {
                let result = std::task::ready!(Pin::new(rpc).poll(cx));
                *self = TransportState::Ready;
                Poll::Ready(result.unwrap_or(TransportStateResult::DeviceTaskGone))
            }
            TransportState::Disabling { rpc } => {
                let result = std::task::ready!(Pin::new(rpc).poll(cx));
                *self = TransportState::Ready;
                Poll::Ready(result.map_or(TransportStateResult::DeviceTaskGone, |()| {
                    TransportStateResult::Reset
                }))
            }
        }
    }

    /// Wait for any in-flight enable or disable to complete, returning
    /// the result so the caller can apply the same side-effects as
    /// `poll_device`.
    pub async fn drain(&mut self) -> Option<TransportStateResult> {
        match std::mem::replace(self, TransportState::Ready) {
            TransportState::Enabling { rpc } => {
                Some(rpc.await.unwrap_or(TransportStateResult::DeviceTaskGone))
            }
            TransportState::Disabling { rpc } => Some(
                rpc.await
                    .map_or(TransportStateResult::DeviceTaskGone, |()| {
                        TransportStateResult::Reset
                    }),
            ),
            TransportState::Ready => None,
        }
    }
}

/// Owns the virtio device and processes commands from the transport.
struct DeviceTask {
    device: Box<dyn DynVirtioDevice>,
    control: crate::VirtioDeviceControl,
    max_queues: u16,
    /// The device type reported by restore lifecycle traces.
    device_type: u16,
    /// Per queue, whether it started since the last stop, and so has progress
    /// for the next stop to report.
    started: Vec<bool>,
    configured: Vec<bool>,
}

impl DeviceTask {
    /// Configures one queue without activating it.
    async fn configure_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
        trigger: &'static str,
    ) -> anyhow::Result<()> {
        let restored_progress = initial_state.is_some();
        let result = self
            .device
            .configure_queue(idx, resources, features, initial_state)
            .await;
        tracing::debug!(
            target: "virtio_restore",
            event = "queue_configure",
            device_type = self.device_type,
            trigger,
            queue_index = i32::from(idx),
            restored_progress,
            success = result.is_ok(),
            "virtio restore lifecycle"
        );
        self.configured[idx as usize] = result.is_ok();
        result
    }

    async fn enable(&mut self, params: EnableParams) -> TransportStateResult {
        if params.accept_features
            && let Err(err) = self.device.accept_features(params.features).await
        {
            tracelimit::warn_ratelimited!(
                error = &*err as &dyn std::error::Error,
                "virtio device rejected selected features"
            );
            return TransportStateResult::FeaturesRejected;
        }
        let Some(queues) = params.queues else {
            return TransportStateResult::FeaturesAccepted;
        };
        for (idx, resources, initial_state) in queues {
            if let Err(err) = self
                .configure_queue(idx, resources, &params.features, initial_state, "driver-ok")
                .await
            {
                tracelimit::error_ratelimited!(
                    error = &*err as &dyn std::error::Error,
                    idx,
                    "virtio device configure_queue failed"
                );
                self.reset().await;
                return TransportStateResult::EnableFailed;
            }
        }
        self.start().await;
        TransportStateResult::Enabled
    }

    async fn stop(&mut self) -> restore::StopResult {
        let mut states = vec![None; self.max_queues as usize];
        for idx in 0..self.max_queues {
            if self.configured[idx as usize] {
                states[idx as usize] = self.device.stop_queue(idx).await;
            }
        }
        self.stop_result(states)
    }

    async fn start(&mut self) {
        for idx in 0..self.max_queues {
            if self.configured[idx as usize] && !self.started[idx as usize] {
                self.device.start_queue(idx).await;
                self.started[idx as usize] = true;
            }
        }
    }

    async fn reset(&mut self) {
        // Queue shutdown is part of reset. Preserve requests raised by
        // stop_queue as well as by the device reset hook.
        self.control.reset();
        self.stop_all_queues().await;
        self.device.reset().await;
    }

    async fn stop_all_queues(&mut self) {
        for idx in 0..self.max_queues {
            self.device.stop_queue(idx).await;
            self.started[idx as usize] = false;
            self.configured[idx as usize] = false;
        }
    }
}

/// Runs the device task, processing commands from the transport.
pub(super) async fn run_device_task(
    device: Box<dyn DynVirtioDevice>,
    mut recv: mesh::Receiver<DeviceCommand>,
    cursor: std::sync::Arc<parking_lot::Mutex<ConfigCursor>>,
    control: crate::VirtioDeviceControl,
) {
    let traits = device.traits();
    let mut task = DeviceTask {
        max_queues: traits.max_queues,
        control,
        device_type: traits.device_id.0,
        started: vec![false; traits.max_queues as usize],
        configured: vec![false; traits.max_queues as usize],
        device,
    };

    while let Some(cmd) = recv.next().await {
        match cmd {
            DeviceCommand::Enable(rpc) => {
                rpc.handle(async |params| task.enable(params).await).await;
            }
            DeviceCommand::Disable(rpc) => {
                rpc.handle(async |()| task.reset().await).await;
            }
            DeviceCommand::Stop(rpc) => {
                rpc.handle(async |()| task.stop().await).await;
            }
            DeviceCommand::Start(rpc) => {
                rpc.handle(async |()| task.start().await).await;
            }
            DeviceCommand::RestoreConfig(rpc) => {
                rpc.handle_failable(async |features| {
                    if let Some(features) = features {
                        task.device.accept_features(features).await?;
                    }
                    anyhow::Ok(task.device.config_revision())
                })
                .await;
            }
            DeviceCommand::SetSharedMemoryAddress(address) => {
                task.device.set_shared_memory_address(address);
            }
            DeviceCommand::Restore(rpc) => {
                rpc.handle_failable(async |state| task.restore_device(state).await)
                    .await;
            }
            DeviceCommand::Reset(rpc) => {
                rpc.handle(async |()| task.reset().await).await;
            }
            DeviceCommand::Teardown(rpc) => {
                task.reset().await;
                drop(task);
                rpc.complete(());
                return;
            }
            DeviceCommand::QuiesceInput(rpc) => task.quiesce_input(rpc).await,
            DeviceCommand::ResumeInput(rpc) => task.resume_input(rpc).await,
            DeviceCommand::ReadConfig {
                offset,
                len,
                completion,
                deferred,
            } => {
                let mut buf = [0; 8];
                let data = &mut buf[..usize::from(len)];
                let revision = task.device.read_config(offset, data).await;
                cursor.lock().observe(revision);
                match completion {
                    ConfigReadCompletion::Exact => deferred.complete(data),
                    ConfigReadCompletion::LeftAlignedDword => {
                        let mut dword = [0u8; 4];
                        dword[..len as usize].copy_from_slice(data);
                        deferred.complete(&dword);
                    }
                }
            }
            DeviceCommand::WriteConfig {
                offset,
                len,
                data,
                deferred,
            } => {
                if len == 4 && offset & 3 == 0 {
                    task.device
                        .write_registers_u32(
                            offset,
                            u32::from_ne_bytes(data[..4].try_into().unwrap()),
                        )
                        .await;
                } else {
                    let start_word = offset & !3;
                    let end = offset as usize + len as usize;
                    let byte_off = (offset - start_word) as usize;
                    let mut buf = [0u8; 12];
                    // This snapshot preserves neighboring bytes for the write,
                    // but is not a guest observation of the configuration.
                    let span = end.next_multiple_of(4) - usize::from(start_word);
                    task.device.read_config(start_word, &mut buf[..span]).await;
                    buf[byte_off..byte_off + len as usize].copy_from_slice(&data[..len as usize]);
                    for word_off in (start_word as usize..end).step_by(4) {
                        let i = word_off - start_word as usize;
                        let val = u32::from_ne_bytes(buf[i..i + 4].try_into().unwrap());
                        task.device.write_registers_u32(word_off as u16, val).await;
                    }
                }
                deferred.complete();
            }
            DeviceCommand::Inspect(deferred) => {
                deferred.inspect(&mut *task.device);
            }
        }
    }
}

/// Send a config read to the device task, returning a deferred IO token.
pub fn defer_config_read(
    sender: &mesh::Sender<DeviceCommand>,
    offset: u16,
    len: usize,
    completion: ConfigReadCompletion,
) -> IoResult {
    let max = match completion {
        ConfigReadCompletion::Exact => 8,
        ConfigReadCompletion::LeftAlignedDword => 4,
    };
    if !(1..=max).contains(&len) {
        return IoResult::Err(chipset_device::io::IoError::InvalidAccessSize);
    }
    let (deferred, token) = defer_read();
    sender.send(DeviceCommand::ReadConfig {
        offset,
        len: len as u8,
        completion,
        deferred,
    });
    IoResult::Defer(token)
}

/// Send a config write to the device task, returning a deferred IO token.
pub fn defer_config_write(
    sender: &mesh::Sender<DeviceCommand>,
    offset: u16,
    bytes: &[u8],
) -> IoResult {
    let (deferred, token) = defer_write();
    let mut data = [0u8; 8];
    data[..bytes.len()].copy_from_slice(bytes);
    sender.send(DeviceCommand::WriteConfig {
        offset,
        len: bytes.len() as u8,
        data,
        deferred,
    });
    IoResult::Defer(token)
}

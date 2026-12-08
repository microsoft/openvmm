// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Device task and shared transport state machine for virtio transports.
//!
//! Both transports host the device in a `TaskControl`, processing commands
//! while running and accessing the device inline for fallible restore while
//! parked.

use super::core::ConfigCursor;
use super::saved_state::VirtioRestoreError;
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
use task_control::AsyncRun;
use task_control::Cancelled;
use task_control::InspectTaskMut;
use task_control::StopTask;

/// Commands sent from the transport to the device task.
pub enum DeviceCommand {
    /// Accept features and/or start queues as requested by a status write.
    Enable(Rpc<EnableParams, TransportStateResult>),
    /// Guest writes status=0 — stop all queues, reset device.
    Disable(Rpc<(), ()>),
    /// ChangeDeviceState::stop() — stop queues, return states for resume.
    Stop(Rpc<(), Vec<Option<QueueState>>>),
    SetSharedMemoryAddress(Option<u64>),
    /// ChangeDeviceState::start() — restart queues with saved states.
    Start(FailableRpc<StartParams, ()>),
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
    pub queues: Option<Vec<(u16, QueueResources)>>,
    pub features: VirtioDeviceFeatures,
}

/// Parameters for the Start command.
pub struct StartParams {
    pub queues: Vec<(u16, QueueResources, Option<QueueState>)>,
    pub features: VirtioDeviceFeatures,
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
pub struct DeviceTask {
    device: Box<dyn DynVirtioDevice>,
    control: crate::VirtioDeviceControl,
    cursor: std::sync::Arc<parking_lot::Mutex<ConfigCursor>>,
    max_queues: u16,
    paused: bool,
    restore: RestoreState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RestoreState {
    None,
    Preparing,
    Pending,
}

impl DeviceTask {
    pub(super) fn new(
        device: Box<dyn DynVirtioDevice>,
        control: crate::VirtioDeviceControl,
        cursor: std::sync::Arc<parking_lot::Mutex<ConfigCursor>>,
    ) -> Self {
        Self {
            max_queues: device.traits().max_queues,
            device,
            control,
            cursor,
            paused: false,
            restore: RestoreState::None,
        }
    }

    pub fn prepare_restore(&mut self) {
        self.restore = RestoreState::Preparing;
    }

    pub fn set_shared_memory_address(&mut self, address: Option<u64>) {
        self.device.set_shared_memory_address(address);
    }

    pub async fn restore_features(
        &mut self,
        previously_negotiated: bool,
        features: Option<VirtioDeviceFeatures>,
    ) -> anyhow::Result<&mut dyn DynVirtioDevice> {
        // Discard retained queues without publishing completions into restored
        // RAM. A reset after replaying features would erase that negotiation.
        if std::mem::take(&mut self.paused) || (previously_negotiated && features.is_none()) {
            self.device.reset().await;
        }
        if let Some(features) = features {
            self.device.accept_features(features).await?;
        }
        Ok(&mut *self.device)
    }

    pub fn complete_restore(&mut self) {
        assert!(self.restore == RestoreState::Preparing);
        self.restore = RestoreState::Pending;
    }

    pub fn activation_ready(&self) -> Result<(), VirtioRestoreError> {
        if self.restore == RestoreState::Preparing {
            return Err(VirtioRestoreError::IncompleteRestore);
        }
        Ok(())
    }

    fn begin_activation(&mut self) -> Result<(), VirtioRestoreError> {
        self.activation_ready()?;
        self.restore = RestoreState::None;
        Ok(())
    }

    async fn enable(&mut self, params: EnableParams) -> TransportStateResult {
        if let Err(err) = self.begin_activation() {
            tracelimit::error_ratelimited!(
                error = &err as &dyn std::error::Error,
                "virtio activation rejected after incomplete restore"
            );
            return TransportStateResult::FeaturesRejected;
        }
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
        self.paused = false;
        for (idx, resources) in queues {
            if let Err(err) = self
                .device
                .start_queue(idx, resources, &params.features, None)
                .await
            {
                tracelimit::error_ratelimited!(
                    error = &*err as &dyn std::error::Error,
                    idx,
                    "virtio device start_queue failed"
                );
                self.reset().await;
                return TransportStateResult::Reset;
            }
        }
        TransportStateResult::Enabled
    }

    async fn stop(&mut self) -> Vec<Option<QueueState>> {
        if let Some(states) = self.device.pause().await {
            self.paused = true;
            return states;
        }
        let mut states = vec![None; self.max_queues as usize];
        for idx in 0..self.max_queues {
            states[idx as usize] = self.device.stop_queue(idx).await;
        }
        states
    }

    async fn start(&mut self, params: StartParams) -> anyhow::Result<()> {
        self.begin_activation()?;
        if std::mem::take(&mut self.paused) {
            self.device.resume().await;
            return Ok(());
        }
        for (idx, resources, initial_state) in params.queues {
            self.device
                .start_queue(idx, resources, &params.features, initial_state)
                .await
                .map_err(|err| {
                    tracelimit::error_ratelimited!(
                        error = &*err as &dyn std::error::Error,
                        idx,
                        "virtio device start_queue failed on resume"
                    );
                    err
                })?;
        }
        Ok(())
    }

    pub async fn reset(&mut self) {
        self.control.reset();
        // A paused device owns live work from the pre-snapshot execution.
        // Reset must discard it, not complete it into memory that will be used
        // with restored cursors (including in-place save/reset/restore).
        if !self.paused && self.restore == RestoreState::None {
            self.stop_all_queues().await;
        }
        self.device.reset().await;
        self.paused = false;
        self.restore = RestoreState::None;
    }

    async fn stop_all_queues(&mut self) {
        self.paused = false;
        for idx in 0..self.max_queues {
            self.device.stop_queue(idx).await;
        }
    }

    async fn handle_command(&mut self, cmd: DeviceCommand) {
        match cmd {
            DeviceCommand::Enable(rpc) => {
                rpc.handle(async |params| self.enable(params).await).await;
            }
            DeviceCommand::Disable(rpc) => {
                rpc.handle(async |()| self.reset().await).await;
            }
            DeviceCommand::Stop(rpc) => {
                rpc.handle(async |()| self.stop().await).await;
            }
            DeviceCommand::Start(rpc) => {
                // Start is used by ChangeDeviceState::start(), which is
                // sync and uses Rpc::detached() — errors are logged here
                // but not propagated to the transport.
                // TODO: update ChangeDeviceState to allow async start()
                // so failures can be handled by the transport.
                rpc.handle_failable(async |params| self.start(params).await)
                    .await;
            }
            DeviceCommand::SetSharedMemoryAddress(address) => {
                self.set_shared_memory_address(address)
            }
            DeviceCommand::ReadConfig {
                offset,
                len,
                completion,
                deferred,
            } => {
                let mut buf = [0; 8];
                let data = &mut buf[..usize::from(len)];
                let revision = self.device.read_config(offset, data).await;
                self.cursor.lock().observe(revision);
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
                    self.device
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
                    self.device.read_config(start_word, &mut buf[..span]).await;
                    buf[byte_off..byte_off + len as usize].copy_from_slice(&data[..len as usize]);
                    for word_off in (start_word as usize..end).step_by(4) {
                        let i = word_off - start_word as usize;
                        let val = u32::from_ne_bytes(buf[i..i + 4].try_into().unwrap());
                        self.device.write_registers_u32(word_off as u16, val).await;
                    }
                }
                deferred.complete();
            }
        }
    }
}

pub struct DeviceRunner {
    recv: mesh::Receiver<DeviceCommand>,
}

impl DeviceRunner {
    pub fn new(recv: mesh::Receiver<DeviceCommand>) -> Self {
        Self { recv }
    }
}

impl AsyncRun<DeviceTask> for DeviceRunner {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        state: &mut DeviceTask,
    ) -> Result<(), Cancelled> {
        // Commands already dequeued must finish before parking.
        while let Some(cmd) = stop.until_stopped(self.recv.next()).await? {
            state.handle_command(cmd).await;
        }
        Ok(())
    }
}

impl InspectTaskMut<DeviceTask> for DeviceRunner {
    fn inspect_mut(&mut self, req: inspect::Request<'_>, state: Option<&mut DeviceTask>) {
        if let Some(state) = state {
            state.device.inspect_mut(req);
        } else {
            req.ignore();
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

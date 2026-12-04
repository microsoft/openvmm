// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Device task and shared transport state machine for virtio transports.
//!
//! PCI and MMIO use a TaskControl-owned device. Register operations run through
//! its command channel; snapshot hooks access it exclusively while parked.

use super::saved_state::VirtioRestoreError;
use crate::DynVirtioDevice;
use crate::QueueResources;
use crate::device::DeviceConfigReadContext;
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
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SavedStateBlob;

/// Commands sent from the transport to the device task.
pub enum DeviceCommand {
    /// Guest writes DRIVER_OK — start all enabled queues.
    /// Returns true on success, false on failure (errors are logged
    /// inside the device task).
    Enable(Rpc<EnableParams, bool>),
    /// Guest writes status=0 — stop all queues, reset device.
    Disable(Rpc<(), ()>),
    /// ChangeDeviceState::stop() — stop queues, return states for resume.
    Stop(Rpc<(), Vec<Option<QueueState>>>),
    /// ChangeDeviceState::start() — restart queues with saved states.
    Start(FailableRpc<StartParams, ()>),
    /// Config register read at byte offset with byte length.
    ReadConfig {
        offset: u16,
        len: u8,
        context: DeviceConfigReadContext,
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
    pub queues: Vec<(u16, QueueResources)>,
    pub features: VirtioDeviceFeatures,
}

/// Parameters for the Start command.
pub struct StartParams {
    pub queues: Vec<(u16, QueueResources, Option<QueueState>)>,
    pub features: VirtioDeviceFeatures,
}

/// Transport-side state machine tracking in-flight device operations.
///
/// When the guest writes DRIVER_OK, the transport sends an Enable RPC to
/// the device task and transitions to `Enabling`.  The guest's MMIO/PCI
/// write is deferred (via [`chipset_device::io::IoResult::Defer`]) so the
/// writing VCPU blocks until the enable completes.  Concurrent transport
/// register accesses from other VCPUs are stalled and replayed once the
/// operation finishes.  Device-config register accesses are not stalled —
/// they are forwarded to the device task via the channel and serialized
/// with Enable/Disable naturally.
///
/// Similarly, when the guest writes STATUS=0 with queues active, a Disable
/// RPC is sent and the write is deferred until teardown is complete.
#[derive(Inspect)]
#[inspect(tag = "state")]
pub enum TransportState {
    Ready,
    Enabling {
        #[inspect(skip)]
        rpc: PendingRpc<bool>,
    },
    Disabling {
        #[inspect(skip)]
        rpc: PendingRpc<()>,
    },
}

/// Result from polling the transport state machine.
#[must_use]
pub enum TransportStateResult {
    EnableComplete(bool),
    DisableComplete,
}

impl TransportState {
    pub fn is_busy(&self) -> bool {
        !matches!(self, TransportState::Ready)
    }

    /// Send Enable to the device task and transition to `Enabling`.
    ///
    /// Panics if the transport is not `Ready`.
    pub fn start_enable(
        &mut self,
        sender: &mesh::Sender<DeviceCommand>,
        queues: Vec<(u16, QueueResources)>,
        features: VirtioDeviceFeatures,
    ) {
        assert!(!self.is_busy());
        let rpc = sender.call(DeviceCommand::Enable, EnableParams { queues, features });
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
                Poll::Ready(TransportStateResult::EnableComplete(
                    result.unwrap_or(false),
                ))
            }
            TransportState::Disabling { rpc } => {
                let _ = std::task::ready!(Pin::new(rpc).poll(cx));
                *self = TransportState::Ready;
                Poll::Ready(TransportStateResult::DisableComplete)
            }
        }
    }

    /// Wait for any in-flight enable or disable to complete, returning
    /// the result so the caller can apply the same side-effects as
    /// `poll_device`.
    pub async fn drain(&mut self) -> Option<TransportStateResult> {
        match std::mem::replace(self, TransportState::Ready) {
            TransportState::Enabling { rpc } => {
                let result = rpc.await.unwrap_or(false);
                Some(TransportStateResult::EnableComplete(result))
            }
            TransportState::Disabling { rpc } => {
                let _ = rpc.await;
                Some(TransportStateResult::DisableComplete)
            }
            TransportState::Ready => None,
        }
    }
}

/// Owns the virtio device and processes commands from the transport.
pub struct DeviceTask {
    device: Box<dyn DynVirtioDevice>,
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
    pub fn new(device: Box<dyn DynVirtioDevice>) -> Self {
        Self {
            max_queues: device.traits().max_queues,
            device,
            paused: false,
            restore: RestoreState::None,
        }
    }

    /// A failed or cancelled reconstruction must never activate partial state.
    pub fn prepare_restore(&mut self) -> &mut dyn DynVirtioDevice {
        self.restore = RestoreState::Preparing;
        self.paused = false;
        &mut *self.device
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

    pub async fn save_device_state(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
        if self.restore == RestoreState::Preparing {
            return Err(SaveError::Other(
                VirtioRestoreError::IncompleteRestore.into(),
            ));
        }
        self.device.save_device_state().await
    }

    async fn finish_restore(&mut self) -> anyhow::Result<()> {
        match self.restore {
            RestoreState::Preparing => return Err(VirtioRestoreError::IncompleteRestore.into()),
            RestoreState::Pending => {
                self.device.finish_restore().await;
                self.restore = RestoreState::None;
            }
            RestoreState::None => {}
        }
        Ok(())
    }

    async fn enable(&mut self, params: EnableParams) -> bool {
        if let Err(err) = self.finish_restore().await {
            tracelimit::error_ratelimited!(
                error = err.as_ref() as &dyn std::error::Error,
                "virtio activation rejected after incomplete restore"
            );
            return false;
        }
        self.paused = false;
        for (idx, resources) in params.queues {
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
                self.stop_all_queues().await;
                self.device.reset().await;
                return false;
            }
        }
        true
    }

    async fn disable(&mut self) {
        self.reset().await;
    }

    async fn stop(&mut self) -> Vec<Option<QueueState>> {
        if let Some(states) = self.device.pause().await {
            assert_eq!(states.len(), self.max_queues as usize);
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
        self.finish_restore().await?;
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
        // A retained worker must not finish old work into restored guest RAM.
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
                rpc.handle(async |()| self.disable().await).await;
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
            DeviceCommand::ReadConfig {
                offset,
                len,
                context,
                completion,
                deferred,
            } => {
                let start_word = offset & !3;
                let end = offset as usize + len as usize;
                let mut buf = [0u8; 12];
                for word_off in (start_word as usize..end).step_by(4) {
                    let val = self
                        .device
                        .read_registers_u32_with_context(word_off as u16, context)
                        .await;
                    let i = word_off - start_word as usize;
                    buf[i..i + 4].copy_from_slice(&val.to_ne_bytes());
                }
                let byte_off = (offset - start_word) as usize;
                let data = &buf[byte_off..byte_off + len as usize];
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
                    for word_off in (start_word as usize..end).step_by(4) {
                        let val = self.device.read_registers_u32(word_off as u16).await;
                        let i = word_off - start_word as usize;
                        buf[i..i + 4].copy_from_slice(&val.to_ne_bytes());
                    }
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
        // Finish accepted commands before parking, including their async I/O.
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
    len: u8,
    context: DeviceConfigReadContext,
    completion: ConfigReadCompletion,
) -> IoResult {
    let (deferred, token) = defer_read();
    sender.send(DeviceCommand::ReadConfig {
        offset,
        len,
        context,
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

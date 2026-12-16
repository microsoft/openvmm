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
use chipset_device::io::deferred::DeferredToken;
use chipset_device::io::deferred::DeferredWrite;
use chipset_device::io::deferred::defer_read;
use chipset_device::io::deferred::defer_write;
use futures::StreamExt;
use inspect::Inspect;
use mesh::rpc::FailableRpc;
use mesh::rpc::PendingRpc;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend;
use pci_core::capabilities::msix::MsixInterrupt;
use std::pin::Pin;
use std::sync::Arc;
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
    /// Finish a queue mapping and any STATUS update from the same write.
    MapInterrupt {
        interrupt: MsixInterrupt,
        status: Option<DeferredToken>,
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
    cursor: Arc<parking_lot::Mutex<ConfigCursor>>,
    interrupts: Arc<[MsixInterrupt]>,
    max_queues: u16,
    paused: bool,
    restore: RestoreState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RestoreState {
    None,
    Preparing,
    Pending,
    /// Keep the command loop available for guest reset, but don't retry
    /// queues whose progress was discarded during failed start cleanup.
    StartFailed,
}

impl DeviceTask {
    pub(super) fn new(
        device: Box<dyn DynVirtioDevice>,
        control: crate::VirtioDeviceControl,
        cursor: Arc<parking_lot::Mutex<ConfigCursor>>,
        interrupts: Vec<MsixInterrupt>,
    ) -> Self {
        Self {
            max_queues: device.traits().max_queues,
            device,
            control,
            cursor,
            interrupts: interrupts.into(),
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
        self.device.start_device();
        TransportStateResult::Enabled
    }

    async fn stop(&mut self) -> Vec<Option<QueueState>> {
        self.device.stop_device().await;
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
        anyhow::ensure!(
            self.restore != RestoreState::StartFailed,
            "virtio device requires reset after queue start failure"
        );
        self.begin_activation()?;
        if std::mem::take(&mut self.paused) {
            self.device.resume().await;
            self.device.start_device();
            return Ok(());
        }
        for (idx, resources, initial_state) in params.queues {
            if let Err(err) = self
                .device
                .start_queue(idx, resources, &params.features, initial_state)
                .await
            {
                tracelimit::error_ratelimited!(
                    error = &*err as &dyn std::error::Error,
                    idx,
                    "virtio device start_queue failed on resume"
                );
                // Unlike initial enable, DRIVER_OK is already set. Preserve
                // it so the reset request raises a configuration interrupt.
                self.device.stop_device().await;
                self.stop_all_queues().await;
                self.restore = RestoreState::StartFailed;
                self.control.request_reset();
                return Err(err);
            }
        }
        self.device.start_device();
        Ok(())
    }

    pub async fn reset(&mut self) {
        self.device.stop_device().await;
        self.control.reset();
        // A paused device owns live work from the pre-snapshot execution.
        // Reset must discard it, not complete it into memory that will be used
        // with restored cursors (including in-place save/reset/restore).
        if !self.paused && self.restore == RestoreState::None {
            self.stop_all_queues().await;
        }
        self.device.reset().await;
        for interrupt in self.interrupts.iter() {
            std::future::poll_fn(|cx| interrupt.poll_mapping(cx)).await;
        }
        self.paused = false;
        self.restore = RestoreState::None;
    }

    pub async fn teardown(mut self) {
        self.device.stop_device().await;
        if self.paused {
            // Release retained backend work without publishing it into guest RAM.
            self.device.reset().await;
        }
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
                rpc.handle(async |()| {
                    let states = self.stop().await;
                    for interrupt in self.interrupts.iter() {
                        std::future::poll_fn(|cx| interrupt.poll_drain(cx)).await;
                    }
                    states
                })
                .await;
            }
            DeviceCommand::Start(rpc) => {
                // ChangeDeviceState::start() is synchronous and uses a detached
                // RPC. Queue start failures are reported to the guest instead.
                // TODO: update ChangeDeviceState to allow async start()
                // so failures can be handled by the transport.
                rpc.handle_failable(async |params| self.start(params).await)
                    .await;
            }
            DeviceCommand::SetSharedMemoryAddress(address) => {
                self.set_shared_memory_address(address)
            }
            DeviceCommand::MapInterrupt {
                interrupt,
                status,
                deferred,
            } => {
                std::future::poll_fn(|cx| interrupt.poll_mapping(cx)).await;
                if let Some(status) = status
                    && let Err(error) = status.write_future().await
                {
                    deferred.complete_error(error);
                    return;
                }
                deferred.complete();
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
        let interrupts = state.interrupts.clone();
        let mut commands = std::pin::pin!(async {
            // Commands already dequeued must finish before parking.
            while let Some(cmd) = stop.until_stopped(self.recv.next()).await? {
                state.handle_command(cmd).await;
            }
            Ok(())
        });
        std::future::poll_fn(|cx| {
            if let Poll::Ready(result) = commands.as_mut().poll(cx) {
                return Poll::Ready(result);
            }
            // Keep software notifications progressing even while a command
            // waits for a guest STATUS completion.
            for interrupt in interrupts.iter() {
                if interrupt.poll_event(cx).is_ready() {
                    cx.waker().wake_by_ref();
                }
            }
            Poll::Pending
        })
        .await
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceTraits;
    use crate::VirtioDevice;
    use crate::VirtioDeviceControl;
    use inspect::InspectMut;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use pci_core::capabilities::msix::MsixEmulator;
    use pci_core::msi::MsiConnection;
    use std::future::Future;
    use std::future::poll_fn;

    #[derive(InspectMut)]
    struct IdleDevice;

    fn idle_task(interrupt: MsixInterrupt) -> DeviceTask {
        DeviceTask::new(
            Box::new(IdleDevice),
            VirtioDeviceControl::new(),
            Default::default(),
            vec![interrupt],
        )
    }

    impl VirtioDevice for IdleDevice {
        fn traits(&self) -> DeviceTraits {
            DeviceTraits::default()
        }

        async fn write_registers_u32(&mut self, _: u16, _: u32) {}

        async fn start_queue(
            &mut self,
            _: u16,
            _: QueueResources,
            _: &VirtioDeviceFeatures,
            _: Option<QueueState>,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        async fn stop_queue(&mut self, _: u16) -> Option<QueueState> {
            None
        }
    }

    #[async_test]
    async fn stop_drains_software_interrupt_before_acknowledging(driver: DefaultDriver) {
        use vmcore::save_restore::ProtobufSaveRestore;

        for vector in [Some(0), None] {
            let conn = MsiConnection::new();
            let (msix, mut cap) = MsixEmulator::new(2, 1, &conn.target());
            let source = msix.new_interrupt(&driver).unwrap();
            assert!(source.set_vector(vector));
            let interrupt = source.interrupt();
            let (event, proxy) = interrupt.event_or_proxy(&driver).unwrap();
            assert!(proxy.is_none());

            let (sender, mut receiver) = mesh::channel();
            let stopped = sender.call(DeviceCommand::Stop, ());
            let mut task = idle_task(source);
            event.signal();
            task.handle_command(receiver.next().await.unwrap()).await;
            stopped.await.unwrap();

            let saved = cap.save().unwrap();
            let (restored, mut restored_cap) = MsixEmulator::new(2, 1, &conn.target());
            restored_cap.restore(saved).unwrap();
            assert_eq!(restored.read_u32(16), u32::from(vector.is_some()));
            assert!(!event.try_wait());
        }
    }

    #[async_test]
    async fn disable_finishes_pending_interrupt_mapping_before_acknowledging(
        driver: DefaultDriver,
    ) {
        let conn = MsiConnection::new();
        let (msix, _cap) = MsixEmulator::new(2, 1, &conn.target());
        let source = msix.new_interrupt(&driver).unwrap();
        assert!(source.set_vector(Some(0)));
        let interrupt = source.interrupt();
        let event = interrupt.event().unwrap();
        poll_fn(|cx| {
            assert!(source.poll_event(cx).is_pending());
            Poll::Ready(())
        })
        .await;

        event.signal();
        assert!(source.set_vector(None));
        assert!(source.mapping_pending());

        let (sender, mut receiver) = mesh::channel();
        let disabled = sender.call(DeviceCommand::Disable, ());
        idle_task(source.clone())
            .handle_command(receiver.next().await.unwrap())
            .await;
        disabled.await.unwrap();

        assert_eq!(msix.read_u32(16), 1);
        assert!(!source.mapping_pending());
        assert!(!event.try_wait());
    }

    #[async_test]
    async fn software_interrupt_while_mapping_waits_for_status(driver: DefaultDriver) {
        let conn = MsiConnection::new();
        let (msix, _cap) = MsixEmulator::new(2, 1, &conn.target());
        let source = msix.new_interrupt(&driver).unwrap();
        assert!(source.set_vector(Some(0)));
        let interrupt = source.interrupt();
        let (event, proxy) = interrupt.event_or_proxy(&driver).unwrap();
        assert!(proxy.is_none());

        let (sender, receiver) = mesh::channel();
        let (status, status_token) = defer_write();
        let (deferred, mut token) = defer_write();
        sender.send(DeviceCommand::MapInterrupt {
            interrupt: source.clone(),
            status: Some(status_token),
            deferred,
        });
        let mut runner = DeviceRunner::new(receiver);
        let mut state = idle_task(source);
        let mut task = std::pin::pin!(StopTask::run_unstoppable(async |stop| {
            runner.run(stop, &mut state).await
        }));
        let mut timer = pal_async::timer::PolledTimer::new(&driver);
        let mut timeout = std::pin::pin!(timer.sleep(std::time::Duration::from_secs(5)));
        event.signal();
        poll_fn(|cx| {
            assert!(
                timeout.as_mut().poll(cx).is_pending(),
                "software interrupt stalled"
            );
            assert!(task.as_mut().poll(cx).is_pending());
            assert!(token.poll_write(cx).is_pending());
            if msix.read_u32(16) == 1 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;

        status.complete();
        poll_fn(|cx| {
            assert!(task.as_mut().poll(cx).is_pending());
            token.poll_write(cx)
        })
        .await
        .unwrap();
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Implementation of the device driver core.

use super::spec;
use crate::NVME_PAGE_SHIFT;
use crate::NamespaceError;
use crate::NamespaceHandle;
use crate::RequestError;
use crate::driver::save_restore::IoQueueSavedState;
use crate::namespace::Namespace;
use crate::queue_pair::AdminAerHandler;
use crate::queue_pair::DrainAfterRestore;
use crate::queue_pair::DrainAfterRestoreBuilder;
use crate::queue_pair::Issuer;
use crate::queue_pair::MAX_CQ_ENTRIES;
use crate::queue_pair::MAX_SQ_ENTRIES;
use crate::queue_pair::NoOpAerHandler;
use crate::queue_pair::QueuePair;
use crate::queue_pair::RESET_ABORT_STATUS;
use crate::queue_pair::admin_cmd;
use crate::queue_pair::reset_saved_queue_pair;
use crate::registers::Bar0;
use crate::registers::DeviceRegisters;
use crate::registers::WaitReadyError;
use crate::registers::ready_timeout;
use crate::save_restore::NvmeDriverSavedState;
use anyhow::Context as _;
use futures::StreamExt;
use futures::future::Either;
use futures::future::join_all;
use inspect::Inspect;
use mesh::payload::Protobuf;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend;
use pal_async::task::Spawn;
use pal_async::task::Task;
use pal_async::timer::PolledTimer;
use parking_lot::RwLock;
use save_restore::NvmeDriverWorkerSavedState;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::mem::ManuallyDrop;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::Weak;
use std::time::Instant;
use task_control::AsyncRun;
use task_control::InspectTask;
use task_control::TaskControl;
use thiserror::Error;
use tracing::Instrument;
use tracing::Span;
use tracing::info_span;
use user_driver::DeviceBacking;
use user_driver::backoff::Backoff;
use user_driver::interrupt::DeviceInterrupt;
use user_driver::memory::MemoryBlock;
use vmcore::vm_task::VmTaskDriver;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

/// An NVMe driver.
///
/// Note that if this is dropped, the process will abort. Call
/// [`NvmeDriver::shutdown`] to drop this.
///
/// Further, note that this is an internal interface to be used
/// only by `NvmeDisk`! Remove any sanitization in `fuzz_nvm_driver.rs`
/// if this struct is used anywhere else.
#[derive(Inspect)]
pub struct NvmeDriver<D: DeviceBacking> {
    #[inspect(flatten)]
    task: Option<TaskControl<DriverWorkerTask<D>, WorkerState>>,
    device_id: String,
    identify: Option<Arc<spec::IdentifyController>>,
    #[inspect(skip)]
    driver: VmTaskDriver,
    #[inspect(skip)]
    admin: Option<Arc<Issuer>>,
    #[inspect(skip)]
    io_issuers: Arc<IoIssuers>,
    #[inspect(skip)]
    rescan_notifiers: Arc<RwLock<HashMap<u32, mesh::Sender<()>>>>,
    #[inspect(skip)]
    reset_send: mesh::Sender<ResetRequest>,
    /// NVMe namespaces associated with this driver. Mapping nsid to NamespaceHandle.
    #[inspect(skip)]
    namespaces: HashMap<u32, WeakOrStrong<Namespace>>,
    /// Keeps the controller connected (CC.EN==1) while servicing.
    nvme_keepalive: bool,
    bounce_buffer: bool,
    /// WORKAROUND: a subset of devices require "fused keepalive". When this flag is
    /// set, the driver must be prepared to continue normally if admin queues become
    /// unusable after a servicing event
    fused_keepalive_device: bool,
}

/// A container that can hold either a weak or strong reference to a value.
///
/// During normal operation, the driver ONLY stores weak references. After restore
/// strong references are temporarily held until the StorageController retrieves them.
/// Once retrieved, the strong reference is downgraded to a weak one, resuming
/// normal behavior.
enum WeakOrStrong<T> {
    Weak(Weak<T>),
    Strong(Arc<T>),
}

impl<T> WeakOrStrong<T> {
    /// Returns a strong reference to the underlying value when possible.
    /// Implicitly downgrades Strong to Weak when this function is invoked.
    pub fn get_arc(&mut self) -> Option<Arc<T>> {
        match self {
            WeakOrStrong::Strong(arc) => {
                let strong = arc.clone();
                *self = WeakOrStrong::Weak(Arc::downgrade(arc));
                Some(strong)
            }
            WeakOrStrong::Weak(weak) => weak.upgrade(),
        }
    }

    pub fn is_weak(&self) -> bool {
        matches!(self, WeakOrStrong::Weak(_))
    }
}

#[derive(Inspect)]
struct DriverWorkerTask<D: DeviceBacking> {
    /// The VFIO device backing this driver. For KeepAlive cases, the VFIO handle
    /// is never dropped, otherwise there is a chance that VFIO will reset the
    /// device. We don't want that.
    ///
    /// Dropped in `NvmeDriver::reset`.
    device: ManuallyDrop<D>,
    #[inspect(skip)]
    driver: VmTaskDriver,
    registers: Arc<DeviceRegisters<D>>,
    admin: Option<QueuePair<AdminAerHandler, D>>,
    #[inspect(iter_by_index)]
    io: Vec<IoQueue<D>>,
    /// Prototype IO queues for restoring from saved state. These are queues
    /// that were created on the device at some point, but had no pending
    /// IOs at save/restore time. These will be promoted to full IO queues
    /// on demand.
    ///
    /// cpu => queue info
    #[inspect(skip)]
    proto_io: HashMap<u32, ProtoIoQueue>,
    /// The next qid to use when creating an IO queue for a new issuer.
    next_ioq_id: u16,
    io_issuers: Arc<IoIssuers>,
    #[inspect(skip)]
    recv: mesh::Receiver<NvmeWorkerRequest>,
    #[inspect(skip)]
    reset_recv: mesh::Receiver<ResetRequest>,
    /// Notifies namespaces to rescan after a reset, which may have aborted a
    /// rescan whose notification was already consumed.
    #[inspect(skip)]
    rescan_notifiers: Arc<RwLock<HashMap<u32, mesh::Sender<()>>>>,
    bounce_buffer: bool,
    /// Shared drain-after-restore barrier builder, present while a drain is
    /// in progress after restore. Newly created IO queues use this to obtain
    /// a waiter so they don't accept new guest IO until all pre-save commands
    /// have drained. Cleared lazily when `create_io_issuer` detects the drain
    /// has completed, or `None` when the driver was not restored from saved
    /// state.
    drain_after_restore_builder: Option<DrainAfterRestoreBuilder>,
    /// Copy of the controller's Identify data, used to check that the
    /// controller is unchanged after a reset.
    #[inspect(skip)]
    identify: Option<Arc<spec::IdentifyController>>,
    /// Transparent controller reset state.
    controller_reset: ControllerResetState,
    /// The worker state was saved for servicing; the queues are gone.
    saved: bool,
}

#[derive(Inspect)]
struct WorkerState {
    max_io_queues: u16,
    qsize: u16,
    #[inspect(skip)]
    async_event_task: Option<Task<()>>,
}

/// An error restoring from saved state.
#[derive(Debug, Error)]
pub enum RestoreError {
    #[error("invalid data")]
    InvalidData,
}

#[derive(Debug, Error)]
pub enum DeviceError {
    #[error("no more io queues available, reached maximum {0}")]
    NoMoreIoQueues(u16),
    #[error("failed to map interrupt")]
    InterruptMapFailure(#[source] anyhow::Error),
    #[error("failed to create io queue pair {1}")]
    IoQueuePairCreationFailure(#[source] anyhow::Error, u16),
    #[error("failed to create io completion queue {1}")]
    IoCompletionQueueFailure(#[source] anyhow::Error, u16),
    #[error("failed to create io submission queue {1}")]
    IoSubmissionQueueFailure(#[source] anyhow::Error, u16),
    // Other device related errors
    #[error(transparent)]
    Other(anyhow::Error),
}

struct ProtoIoQueue {
    save_state: IoQueueSavedState,
    mem: MemoryBlock,
    drain_after_restore: DrainAfterRestore,
}

#[derive(Inspect)]
struct IoQueue<D: DeviceBacking> {
    queue: QueuePair<NoOpAerHandler, D>,
    iv: u16,
    cpu: u32,
    /// WORKAROUND: for fused keepalive devices, we eagerly initialize
    /// IO queues. However, we continue to wait for an IO before mapping
    /// the interrupt to a CPU
    unmapped: bool,
}

impl<D: DeviceBacking> IoQueue<D> {
    pub async fn save(&self) -> anyhow::Result<IoQueueSavedState> {
        Ok(IoQueueSavedState {
            cpu: self.cpu,
            iv: self.iv as u32,
            queue_data: self.queue.save().await?,
            unmapped: self.unmapped,
        })
    }

    pub fn restore(
        spawner: VmTaskDriver,
        interrupt: DeviceInterrupt,
        registers: Arc<DeviceRegisters<D>>,
        mem_block: MemoryBlock,
        device_id: &str,
        saved_state: &IoQueueSavedState,
        bounce_buffer: bool,
        drain_after_restore: DrainAfterRestore,
    ) -> anyhow::Result<Self> {
        let IoQueueSavedState {
            cpu,
            iv,
            queue_data,
            unmapped,
        } = saved_state;
        let queue = QueuePair::restore(
            spawner,
            interrupt,
            registers.clone(),
            mem_block,
            device_id,
            queue_data,
            bounce_buffer,
            NoOpAerHandler,
            drain_after_restore,
            false,
        )?;

        Ok(Self {
            queue,
            iv: *iv as u16,
            cpu: *cpu,
            unmapped: *unmapped,
        })
    }
}

#[derive(Debug, Inspect)]
pub(crate) struct IoIssuers {
    #[inspect(iter_by_index)]
    per_cpu: Vec<OnceLock<IoIssuer>>,
    #[inspect(skip)]
    send: mesh::Sender<NvmeWorkerRequest>,
}

#[derive(Debug, Clone, Inspect)]
struct IoIssuer {
    #[inspect(flatten)]
    issuer: Arc<Issuer>,
    cpu: u32,
}

#[derive(Debug)]
enum NvmeWorkerRequest {
    CreateIssuer(Rpc<u32, ()>),
    /// Save worker state.
    Save(Rpc<Span, anyhow::Result<NvmeDriverWorkerSavedState>>),
}

/// A request to reset the controller and replay outstanding I/O.
///
/// Sent on its own channel so that the worker can run a reset while it waits
/// for one of its own admin commands, which the controller may never complete
/// until it is reset.
pub(crate) type ResetRequest = Rpc<ResetReason, ()>;

/// Why a controller reset was requested.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ResetReason {
    /// The controller reported an asynchronous event that requires a reset.
    AsyncEvent { dw0: u32 },
    /// Before servicing, the controller had failed, or a reset it requested
    /// had not run yet.
    Restore,
    /// Requested directly by a unit test.
    #[cfg(test)]
    Test,
}

/// Limits for transparent controller reset.
pub(crate) mod reset_limits {
    use std::time::Duration;

    /// Maximum number of resets within [`BUDGET_WINDOW`] before the
    /// controller is declared failed.
    pub const BUDGET_RESETS: usize = 5;
    pub const BUDGET_WINDOW: Duration = Duration::from_secs(10 * 60);
    /// Maximum number of times a single command is resubmitted.
    pub const MAX_REPLAYS: u8 = 3;
    /// Upper bound for each `CSTS.RDY` transition, regardless of `CAP.TO`.
    pub const MAX_READY_TIMEOUT: Duration = Duration::from_secs(30);
    /// Timeout for each admin command issued while bringing the controller
    /// back up. Shorter in unit tests, so that they can exercise it.
    pub const ADMIN_TIMEOUT: Duration = if cfg!(test) {
        Duration::from_secs(2)
    } else {
        Duration::from_secs(30)
    };
    /// Time from the start of a reset by which the controller must be back
    /// up, so that a controller that is slow at every step cannot hold up
    /// I/O (and servicing, which waits for the reset) indefinitely. Waits
    /// that decide whether outstanding requests can be completed safely,
    /// i.e. for the controller to stop, are not cut short by it.
    pub const RECOVERY_DEADLINE: Duration = if cfg!(test) {
        Duration::from_secs(4)
    } else {
        Duration::from_secs(90)
    };
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Inspect)]
enum ControllerState {
    Live,
    /// The controller could not be recovered. Outstanding requests have
    /// either been failed, or (if the controller never stopped) are left
    /// pending; new requests fail immediately.
    Failed,
}

#[derive(Inspect)]
struct ControllerResetState {
    enabled: bool,
    state: ControllerState,
    reset_count: u64,
    #[inspect(debug)]
    last_reason: Option<ResetReason>,
    last_duration_ms: Option<u64>,
    last_replayed: usize,
    last_aborted: usize,
    #[inspect(skip)]
    recent: VecDeque<Instant>,
}

/// Returns whether controller reset is enabled for a device: only if it was
/// requested, and never for a fused keepalive device. Those devices must not
/// receive admin commands after a servicing restore, but a reset issues
/// them.
fn controller_reset_enabled(controller_reset: bool, fused_keepalive_device: bool) -> bool {
    controller_reset && !fused_keepalive_device
}

impl ControllerResetState {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            state: ControllerState::Live,
            reset_count: 0,
            last_reason: None,
            last_duration_ms: None,
            last_replayed: 0,
            last_aborted: 0,
            recent: VecDeque::new(),
        }
    }
}

impl<D: DeviceBacking> NvmeDriver<D> {
    /// Initializes the driver.
    ///
    /// If `controller_reset` is set, the driver resets the controller when it
    /// reports a Persistent Internal Error, and transparently replays
    /// outstanding I/O. This is never done for fused keepalive devices.
    pub async fn new(
        driver_source: &VmTaskDriverSource,
        cpu_count: u32,
        device: D,
        bounce_buffer: bool,
        fused_keepalive_device: bool,
        controller_reset: bool,
    ) -> anyhow::Result<Self> {
        let pci_id = device.id().to_owned();
        let mut this = Self::new_disabled(
            driver_source,
            cpu_count,
            device,
            bounce_buffer,
            fused_keepalive_device,
            controller_reset,
        )
        .instrument(tracing::info_span!("nvme_new_disabled", pci_id))
        .await?;
        match this
            .enable(cpu_count as u16)
            .instrument(tracing::info_span!("nvme_enable", pci_id))
            .await
        {
            Ok(()) => Ok(this),
            Err(err) => {
                tracing::error!(
                    error = err.as_ref() as &dyn std::error::Error,
                    "device initialization failed, shutting down"
                );
                this.shutdown().await;
                Err(err)
            }
        }
    }

    /// Initializes but does not enable the device. DMA memory
    /// is preallocated from backing device.
    async fn new_disabled(
        driver_source: &VmTaskDriverSource,
        cpu_count: u32,
        mut device: D,
        bounce_buffer: bool,
        fused_keepalive_device: bool,
        controller_reset: bool,
    ) -> anyhow::Result<Self> {
        let driver = driver_source.simple();
        let bar0 = Bar0(
            device
                .map_bar(0)
                .context("failed to map device registers")?,
        );

        let cc = bar0.cc();
        if cc.en() || bar0.csts().rdy() {
            if let Err(e) = bar0
                .reset(&driver)
                .instrument(tracing::info_span!(
                    "nvme_already_enabled",
                    pci_id = device.id().to_owned()
                ))
                .await
            {
                anyhow::bail!("device is gone, csts: {:#x}", e);
            }
        }

        let registers = Arc::new(DeviceRegisters::new(bar0));
        let cap = registers.cap;

        if cap.mpsmin() != 0 {
            anyhow::bail!(
                "unsupported minimum page size: {}",
                cap.mpsmin() + NVME_PAGE_SHIFT
            );
        }

        let (send, recv) = mesh::channel();
        let (reset_send, reset_recv) = mesh::channel();
        let rescan_notifiers: Arc<RwLock<HashMap<u32, mesh::Sender<()>>>> = Default::default();
        let io_issuers = Arc::new(IoIssuers {
            per_cpu: (0..cpu_count).map(|_| OnceLock::new()).collect(),
            send,
        });

        Ok(Self {
            device_id: device.id().to_owned(),
            task: Some(TaskControl::new(DriverWorkerTask {
                device: ManuallyDrop::new(device),
                driver: driver.clone(),
                registers,
                admin: None,
                io: Vec::new(),
                proto_io: HashMap::new(),
                next_ioq_id: 1,
                io_issuers: io_issuers.clone(),
                recv,
                bounce_buffer,
                drain_after_restore_builder: None,
                reset_recv,
                rescan_notifiers: rescan_notifiers.clone(),
                identify: None,
                controller_reset: ControllerResetState::new(controller_reset_enabled(
                    controller_reset,
                    fused_keepalive_device,
                )),
                saved: false,
            })),
            admin: None,
            identify: None,
            driver,
            io_issuers,
            rescan_notifiers,
            reset_send,
            namespaces: Default::default(),
            nvme_keepalive: false,
            bounce_buffer,
            fused_keepalive_device,
        })
    }

    /// Enables the device, aliasing the admin queue memory and adding IO queues.
    async fn enable(&mut self, requested_io_queue_count: u16) -> anyhow::Result<()> {
        const ADMIN_QID: u16 = 0;

        let task = &mut self.task.as_mut().unwrap();
        let worker = task.task_mut();

        // Request the admin queue pair be the same size to avoid potential
        // device bugs where differing sizes might be a less common scenario
        //
        // Namely: using differing sizes revealed a bug in the initial NvmeDirectV2 implementation
        let admin_len = std::cmp::min(MAX_SQ_ENTRIES, MAX_CQ_ENTRIES);
        let admin_sqes = admin_len;
        let admin_cqes = admin_len;

        let interrupt0 = worker
            .device
            .map_interrupt(0, 0)
            .context("failed to map interrupt 0")?;

        // Start the admin queue pair. For fused keepalive devices, disable AER
        // since no admin commands may be issued after initialization.
        let aer_handler = if self.fused_keepalive_device {
            AdminAerHandler::new_disabled()
        } else if worker.controller_reset.enabled {
            AdminAerHandler::new().with_reset(self.reset_send.clone())
        } else {
            AdminAerHandler::new()
        };
        let admin = QueuePair::new(
            self.driver.clone(),
            worker.device.deref(),
            ADMIN_QID,
            admin_sqes,
            admin_cqes,
            interrupt0,
            worker.registers.clone(),
            self.bounce_buffer,
            aer_handler,
            DrainAfterRestoreBuilder::new_no_drain(),
            false,
        )
        .context("failed to create admin queue pair")?;

        let admin = worker.admin.insert(admin);

        // Register the admin queue with the controller.
        program_admin_queue(&worker.registers, admin);

        // Enable the controller.
        let span = tracing::info_span!("nvme_ctrl_enable", pci_id = worker.device.id().to_owned());
        let ctrl_enable_span = span.enter();
        worker.registers.bar0.set_cc(enabled_controller_config());

        // Wait for the controller to be ready.
        let mut backoff = Backoff::new(&self.driver);
        loop {
            let csts = worker.registers.bar0.csts();
            let csts_val: u32 = csts.into();
            if csts_val == !0 {
                anyhow::bail!("device is gone, csts: {:#x}", csts_val);
            }
            if csts.cfs() {
                // Attempt to leave the device in reset state CC.EN 1 -> 0.
                let after_reset = if let Err(e) = worker.registers.bar0.reset(&self.driver).await {
                    e
                } else {
                    0
                };
                anyhow::bail!(
                    "device had fatal error, csts: {:#x}, after reset: {:#}",
                    csts_val,
                    after_reset
                );
            }
            if csts.rdy() {
                break;
            }
            backoff.back_off().await;
        }
        drop(ctrl_enable_span);

        // Get the controller identify structure.
        let identify = self
            .identify
            .insert(Arc::new(spec::IdentifyController::new_zeroed()));

        init_admin_command(
            &mut worker.reset_recv,
            admin.issuer().issue_out(
                spec::Command {
                    cdw10: spec::Cdw10Identify::new()
                        .with_cns(spec::Cns::CONTROLLER.0)
                        .into(),
                    ..admin_cmd(spec::AdminOpcode::IDENTIFY)
                },
                Arc::get_mut(identify).unwrap().as_mut_bytes(),
            ),
        )
        .await
        .context("failed to identify controller")?;
        worker.identify = Some(identify.clone());

        // Configure the number of IO queues.
        //
        // Note that interrupt zero is shared between IO queue 1 and the admin queue.
        let max_interrupt_count = worker.device.max_interrupt_count();
        if max_interrupt_count == 0 {
            anyhow::bail!("bad device behavior: max_interrupt_count == 0");
        }

        let requested_io_queue_count = if max_interrupt_count < requested_io_queue_count as u32 {
            tracing::warn!(
                max_interrupt_count,
                requested_io_queue_count,
                pci_id = ?worker.device.id(),
                "queue count constrained by msi count"
            );
            max_interrupt_count as u16
        } else {
            requested_io_queue_count
        };

        let completion = init_admin_command(
            &mut worker.reset_recv,
            admin.issuer().issue_neither(spec::Command {
                cdw10: spec::Cdw10SetFeatures::new()
                    .with_fid(spec::Feature::NUMBER_OF_QUEUES.0)
                    .into(),
                cdw11: spec::Cdw11FeatureNumberOfQueues::new()
                    .with_ncq_z(requested_io_queue_count - 1)
                    .with_nsq_z(requested_io_queue_count - 1)
                    .into(),
                ..admin_cmd(spec::AdminOpcode::SET_FEATURES)
            }),
        )
        .await
        .context("failed to set number of queues")?;

        // See how many queues are actually available.
        let (sq_count, cq_count) = granted_io_queue_counts(completion.dw0);
        let allocated_io_queue_count = sq_count.min(cq_count);
        if allocated_io_queue_count < requested_io_queue_count.into() {
            tracing::warn!(
                sq_count,
                cq_count,
                requested_io_queue_count,
                pci_id = ?worker.device.id(),
                "queue count constrained by hardware queue count"
            );
        }

        // Fits in a u16 because it is no larger than the requested count.
        let max_io_queues = allocated_io_queue_count.min(requested_io_queue_count.into()) as u16;

        let qsize = {
            if worker.registers.cap.mqes_z() < 1 {
                anyhow::bail!("bad device behavior. mqes cannot be 0");
            }

            let io_cqsize = (MAX_CQ_ENTRIES - 1).min(worker.registers.cap.mqes_z()) + 1;
            let io_sqsize = (MAX_SQ_ENTRIES - 1).min(worker.registers.cap.mqes_z()) + 1;

            tracing::debug!(
                io_cqsize,
                io_sqsize,
                hw_size = worker.registers.cap.mqes_z(),
                pci_id = ?worker.device.id(),
                "io queue sizes"
            );

            // Some hardware (such as ASAP) require that the sq and cq have the same size.
            io_cqsize.min(io_sqsize)
        };

        // Spawn a task to handle asynchronous events.
        // When fused_keepalive_device is set, no commands are issued on the admin queue after init.
        let async_event_task = if !self.fused_keepalive_device {
            Some(self.driver.spawn("nvme_async_event", {
                let admin = admin.issuer().clone();
                let rescan_notifiers = self.rescan_notifiers.clone();
                async move {
                    if let Err(err) = handle_asynchronous_events(&admin, rescan_notifiers).await {
                        tracing::error!(
                            error = err.as_ref() as &dyn std::error::Error,
                            "asynchronous event failure, not processing any more"
                        );
                    }
                }
            }))
        } else {
            None
        };

        let mut state = WorkerState {
            qsize,
            async_event_task,
            max_io_queues,
        };

        self.admin = Some(admin.issuer().clone());

        if self.fused_keepalive_device {
            // Pre-create IO queues for all CPUs, all targeting CPU 0 initially.
            // Interrupts will be lazily re-mapped when a CPU first does IO.
            let num_queues = max_io_queues.min(self.io_issuers.per_cpu.len() as u16);
            tracing::info!(
                num_queues,
                pci_id = ?self.device_id,
                "fused keepalive device mode: eagerly pre-creating all io queues"
            );
            for i in 0..num_queues {
                let issuer = worker
                    .create_io_queue(&mut state, 0)
                    .await
                    .with_context(|| {
                        format!(
                            "failed to create io queue {} for fused keepalive device {}",
                            i + 1,
                            self.device_id
                        )
                    })?;
                if i == 0 {
                    // First queue is assigned to CPU 0 immediately.
                    self.io_issuers.per_cpu[0].set(issuer).unwrap();
                } else {
                    // Mark remaining queues as unmapped — they'll be claimed lazily.
                    let io_queue = worker.io.last_mut().unwrap();
                    io_queue.unmapped = true;
                }
            }
        } else {
            // Pre-create the IO queue 1 for CPU 0. The other queues will be created
            // lazily. Numbering for I/O queues starts with 1 (0 is Admin).
            tracing::info!(
                pci_id = ?self.device_id,
                "pre-creating io queue 1 for cpu 0; remaining queues created lazily"
            );
            let issuer = worker
                .create_io_queue(&mut state, 0)
                .await
                .context("failed to create io queue 1")?;

            self.io_issuers.per_cpu[0].set(issuer).unwrap();
        }
        // A reset requested while creating the queues may have failed the
        // controller. Fail initialization then, so that loading the driver is
        // retried, rather than returning a driver that fails every request.
        if worker.controller_reset.state == ControllerState::Failed {
            anyhow::bail!("controller failed during initialization");
        }
        task.insert(&self.driver, "nvme_worker", state);
        task.start();
        Ok(())
    }

    /// Shuts the device down.
    pub async fn shutdown(mut self) {
        tracing::debug!(pci_id = ?self.device_id, "shutting down nvme driver");

        // If nvme_keepalive was requested, return early.
        // The memory is still aliased as we don't flush pending IOs.
        if self.nvme_keepalive {
            return;
        }
        self.reset().await;
        drop(self);
    }

    fn reset(&mut self) -> impl Send + Future<Output = ()> + use<D> {
        let driver = self.driver.clone();
        let id = self.device_id.clone();
        let mut task = std::mem::take(&mut self.task).unwrap();
        async move {
            task.stop().await;
            let (worker, state) = task.into_inner();
            if let Some(state) = state {
                if let Some(aen_task) = state.async_event_task {
                    aen_task.cancel().await;
                }
            }
            // Hold onto responses until the reset completes so that waiting IOs do
            // not think the memory is unaliased by the device.
            let _io_responses = join_all(worker.io.into_iter().map(|io| io.queue.shutdown())).await;
            let _admin_responses;
            if let Some(admin) = worker.admin {
                _admin_responses = admin.shutdown().await;
            }
            if let Err(e) = worker.registers.bar0.reset(&driver).await {
                tracing::info!(csts = e, "device reset failed");
            }

            let _vfio = ManuallyDrop::into_inner(worker.device);
            tracing::debug!(pci_id = ?id, "dropping vfio handle to device");
        }
    }

    /// Gets the namespace with namespace ID `nsid`.
    pub async fn namespace(&mut self, nsid: u32) -> Result<NamespaceHandle, NamespaceError> {
        if let Some(namespace) = self.namespaces.get_mut(&nsid) {
            // After restore we will have a strong ref -> downgrade and return.
            // If we have a weak ref, make sure it is not upgradeable (that means we have a duplicate somewhere).
            let is_weak = namespace.is_weak(); // This value will change after invoking get_arc().
            let namespace = namespace.get_arc();
            if let Some(namespace) = namespace {
                if is_weak && namespace.check_active().is_ok() {
                    return Err(NamespaceError::Duplicate(nsid));
                }

                tracing::debug!(
                    "reusing existing namespace nsid={}. This should only happen after restore.",
                    nsid
                );
                return Ok(NamespaceHandle::new(namespace));
            }
        }

        let (send, recv) = mesh::channel::<()>();
        let namespace = Arc::new(
            Namespace::new(
                &self.driver,
                self.admin.as_ref().unwrap().clone(),
                recv,
                self.identify.clone().unwrap(),
                &self.io_issuers,
                nsid,
            )
            .await?,
        );
        self.namespaces
            .insert(nsid, WeakOrStrong::Weak(Arc::downgrade(&namespace)));

        // Append the sender to the list of notifiers for this nsid.
        let mut notifiers = self.rescan_notifiers.write();
        notifiers.insert(nsid, send);
        Ok(NamespaceHandle::new(namespace))
    }

    /// Returns the number of CPUs that are in fallback mode (that are using a
    /// remote CPU's queue due to a failure or resource limitation).
    pub fn fallback_cpu_count(&self) -> usize {
        self.io_issuers
            .per_cpu
            .iter()
            .enumerate()
            .filter(|&(cpu, c)| c.get().is_some_and(|c| c.cpu != cpu as u32))
            .count()
    }

    /// Resets the controller and waits for the reset to finish.
    #[cfg(test)]
    pub(crate) async fn reset_controller_for_test(&self) {
        self.reset_send
            .call(|rpc| rpc, ResetReason::Test)
            .await
            .unwrap();
    }

    /// Returns the admin queue's issuer.
    #[cfg(test)]
    pub(crate) fn admin_issuer_for_test(&self) -> &Issuer {
        self.admin.as_ref().unwrap()
    }

    /// Saves the NVMe driver state during servicing.
    pub async fn save(&mut self) -> anyhow::Result<NvmeDriverSavedState> {
        // Nothing to save if Identify Controller was never queried.
        if self.identify.is_none() {
            return Err(save_restore::Error::InvalidState.into());
        }
        let span = tracing::info_span!("nvme_driver_save", pci_id = self.device_id);
        self.nvme_keepalive = true;
        match self
            .io_issuers
            .send
            .call(NvmeWorkerRequest::Save, span.clone())
            .instrument(span.clone())
            .await?
        {
            Ok(s) => {
                assert!(!self.fused_keepalive_device || s.allow_lazy_restore != Some(true));
                let _e = span.entered();
                tracing::info!(
                    namespaces = self
                        .namespaces
                        .keys()
                        .map(|nsid| nsid.to_string())
                        .collect::<Vec<_>>()
                        .join(", "),
                    "saving namespaces",
                );
                let mut saved_namespaces = vec![];
                for (nsid, namespace) in self.namespaces.iter_mut() {
                    let is_weak = namespace.is_weak(); // This value will change after invoking get_arc().
                    if let Some(ns) = namespace.get_arc()
                        && ns.check_active().is_ok()
                        && is_weak
                    {
                        saved_namespaces.push(ns.save().with_context(|| {
                            format!(
                                "failed to save namespace nsid {} device {}",
                                nsid, self.device_id
                            )
                        })?);
                    }
                }
                Ok(NvmeDriverSavedState {
                    identify_ctrl: spec::IdentifyController::read_from_bytes(
                        self.identify.as_ref().unwrap().as_bytes(),
                    )
                    .unwrap(),
                    device_id: self.device_id.clone(),
                    namespaces: saved_namespaces,
                    worker_data: s,
                })
            }
            Err(e) => Err(e),
        }
    }

    /// This should only be called during restore if keepalive is no longer
    /// supported and the previously enabled device needs to be reset. It
    /// performs a controller reset by setting cc.en to 0. It will then also
    /// drop the given device instance.
    pub async fn clear_existing_state(
        driver_source: &VmTaskDriverSource,
        mut device: D,
    ) -> anyhow::Result<()> {
        let driver = driver_source.simple();
        let bar0_mapping = device
            .map_bar(0)
            .context("failed to map device registers to clear existing state")?;
        let bar0 = Bar0(bar0_mapping);
        bar0.reset(&driver)
            .await
            .map_err(|e| anyhow::anyhow!("failed to reset device during clear: {:#x}", e))?;
        Ok(())
    }

    /// Restores NVMe driver state after servicing.
    pub async fn restore(
        driver_source: &VmTaskDriverSource,
        cpu_count: u32,
        mut device: D,
        saved_state: &NvmeDriverSavedState,
        bounce_buffer: bool,
        fused_keepalive_device: bool,
        controller_reset: bool,
    ) -> anyhow::Result<Self> {
        let pci_id = device.id().to_owned();
        let driver = driver_source.simple();
        let bar0_mapping = device
            .map_bar(0)
            .context("failed to map device registers")?;
        let bar0 = Bar0(bar0_mapping);

        // A controller that had failed, or that had requested a reset that
        // had not run before save, is reset after its queues are restored.
        let controller_failed = saved_state.worker_data.controller_failed;
        let reset_pending = saved_state
            .worker_data
            .admin
            .as_ref()
            .and_then(|admin| admin.handler_data.aer_handler.as_ref())
            .is_some_and(|aer| aer.reset_pending);
        let needs_reset = controller_failed || reset_pending;
        let reset_on_restore =
            needs_reset && controller_reset_enabled(controller_reset, fused_keepalive_device);
        if needs_reset {
            tracing::warn!(
                ?pci_id,
                controller_failed,
                reset_pending,
                reset_on_restore,
                "restoring nvme controller that needs a reset"
            );
        }

        // It is expected for the device to be alive when restoring, unless it
        // needs a reset.
        let csts = bar0.csts();
        if !csts.rdy() && !needs_reset {
            tracing::error!(
                csts = u32::from(csts),
                ?pci_id,
                "device is not ready during restore"
            );
            anyhow::bail!(
                "device is not ready during restore, csts: {:#x}",
                u32::from(csts)
            );
        }

        let registers = Arc::new(DeviceRegisters::new(bar0));

        let (send, recv) = mesh::channel();
        let (reset_send, reset_recv) = mesh::channel();
        let rescan_notifiers: Arc<RwLock<HashMap<u32, mesh::Sender<()>>>> = Default::default();
        let io_issuers = Arc::new(IoIssuers {
            per_cpu: (0..cpu_count).map(|_| OnceLock::new()).collect(),
            send,
        });

        let mut this = Self {
            device_id: device.id().to_owned(),
            task: Some(TaskControl::new(DriverWorkerTask {
                device: ManuallyDrop::new(device),
                driver: driver.clone(),
                registers: registers.clone(),
                admin: None, // Updated below.
                io: Vec::new(),
                proto_io: HashMap::new(),
                next_ioq_id: 1,
                io_issuers: io_issuers.clone(),
                recv,
                bounce_buffer,
                drain_after_restore_builder: None, // Updated below after computing drain state.
                reset_recv,
                rescan_notifiers: rescan_notifiers.clone(),
                identify: None, // Updated below.
                controller_reset: ControllerResetState::new(controller_reset_enabled(
                    controller_reset,
                    fused_keepalive_device,
                )),
                saved: false,
            })),
            admin: None, // Updated below.
            identify: Some(Arc::new(
                spec::IdentifyController::read_from_bytes(saved_state.identify_ctrl.as_bytes())
                    .map_err(|_| RestoreError::InvalidData)?,
            )),
            driver: driver.clone(),
            io_issuers,
            rescan_notifiers,
            reset_send,
            namespaces: Default::default(),
            nvme_keepalive: true,
            bounce_buffer,
            fused_keepalive_device,
        };

        let task = &mut this.task.as_mut().unwrap();
        let worker = task.task_mut();
        worker.identify = this.identify.clone();

        // Interrupt 0 is shared between admin queue and I/O queue 1.
        let interrupt0 = worker
            .device
            .map_interrupt(0, 0)
            .with_context(|| format!("failed to map interrupt 0 for {}", pci_id))?;

        let dma_client = worker.device.dma_client();
        let restored_memory = dma_client
            .attach_pending_buffers()
            .with_context(|| format!("failed to restore allocations for {}", pci_id))?;

        let reset_send = worker
            .controller_reset
            .enabled
            .then(|| this.reset_send.clone());

        // Restore the admin queue pair.
        let admin = saved_state
            .worker_data
            .admin
            .as_ref()
            .map(|a| {
                let pending_commands_count = a.handler_data.pending_cmds.commands.len();
                tracing::info!(
                    id = a.qid,
                    pending_commands_count,
                    ?pci_id,
                    "restoring admin queue",
                );
                if fused_keepalive_device && pending_commands_count > 0 {
                    panic!(
                        "fused keepalive device {pci_id} restored with a non-empty admin \
                         queue ({pending_commands_count} pending commands); fused devices \
                         must not issue admin commands after init"
                    );
                }
                // Restore memory block for admin queue pair.
                let mem_block = restored_memory
                    .iter()
                    .find(|mem| mem.len() == a.mem_len && a.base_pfn == mem.pfns()[0])
                    .expect("unable to find restored mem block")
                    .to_owned();
                // For fused keepalive devices, disable AER on restore since no
                // admin commands may be issued after the BAR may be remapped.
                let aer_handler = if fused_keepalive_device {
                    AdminAerHandler::new_disabled()
                } else if let Some(reset_send) = &reset_send {
                    AdminAerHandler::new().with_reset(reset_send.clone())
                } else {
                    AdminAerHandler::new()
                };
                QueuePair::restore(
                    driver.clone(),
                    interrupt0,
                    registers.clone(),
                    mem_block,
                    &pci_id,
                    a,
                    bounce_buffer,
                    aer_handler,
                    DrainAfterRestoreBuilder::new_no_drain(), // admin queue doesn't need draining
                    fused_keepalive_device,
                )
                .expect("failed to restore admin queue pair")
            })
            .expect("attempted to restore admin queue from empty state");

        let admin = worker.admin.insert(admin);

        // Diagnostic: peek at the admin CQ immediately after restore to detect
        // phantom completions written by the device during the keepalive window.
        if let Some(diag) = admin.issuer().request_diagnostic_dump().await {
            if diag.peek_phase_match {
                if fused_keepalive_device {
                    panic!(
                        "admin CQ has a completion at head after restore for fused \
                         keepalive device {pci_id}: phantom completion from keepalive \
                         window (cq_head={}, expected_phase={}, peek_cid={}, peek_sqid={}, \
                         peek_status={:#x}, pending_count={})",
                        diag.head,
                        diag.expected_phase,
                        diag.peek_cid,
                        diag.peek_sqid,
                        diag.peek_status_raw,
                        diag.pending_count,
                    );
                }
                tracing::warn!(
                    ?pci_id,
                    cq_head = diag.head,
                    expected_phase = diag.expected_phase,
                    peek_cid = diag.peek_cid,
                    peek_sqid = diag.peek_sqid,
                    peek_status_raw = format_args!("{:#x}", diag.peek_status_raw),
                    pending_count = diag.pending_count,
                    "admin CQ has a completion at head after restore — \
                     phantom completion from keepalive window detected"
                );
            } else {
                tracing::info!(
                    ?pci_id,
                    cq_head = diag.head,
                    expected_phase = diag.expected_phase,
                    pending_count = diag.pending_count,
                    "admin CQ peek after restore: no phantom completion at head"
                );
            }
        }

        // Spawn a task to handle asynchronous events.
        // When fused_keepalive_device is set, no commands are issued on the admin queue after init.
        let async_event_task = if !fused_keepalive_device {
            Some(this.driver.spawn("nvme_async_event", {
                let admin = admin.issuer().clone();
                let rescan_notifiers = this.rescan_notifiers.clone();
                async move {
                    if let Err(err) = handle_asynchronous_events(&admin, rescan_notifiers)
                        .instrument(tracing::info_span!("async_event_handler"))
                        .await
                    {
                        tracing::error!(
                            error = err.as_ref() as &dyn std::error::Error,
                            "asynchronous event failure, not processing any more"
                        );
                    }
                }
            }))
        } else {
            tracing::info!("fused keepalive device mode: skipping async event handler on restore");
            None
        };

        let mut state = WorkerState {
            qsize: saved_state.worker_data.qsize,
            async_event_task,
            max_io_queues: saved_state.worker_data.max_io_queues,
        };

        this.admin = Some(admin.issuer().clone());

        tracing::info!(
            state = saved_state
                .worker_data
                .io
                .iter()
                .map(|io_state| format!(
                    "{{qid={}, pending_commands_count={}}}",
                    io_state.queue_data.qid,
                    io_state.queue_data.handler_data.pending_cmds.commands.len()
                ))
                .collect::<Vec<_>>()
                .join(", "),
            ?pci_id,
            "restoring io queues",
        );

        // Restore I/O queues.
        //
        // Work around a device bug: when eager restore is
        // active (the default), restore ALL queues sorted by interrupt vector
        // so that VPci receives CreateInterruptMessage calls in ascending
        // order.
        //
        // When `allow_lazy_restore` is explicitly true in saved state, use the
        // original eager+proto split (only qid=1 and non-empty queues are
        // eagerly restored; empty queues become proto queues restored on
        // demand). This path does NOT guarantee interrupt vector ordering.
        //
        // This is a placeholder mechanism so that we can turn this optimization
        // back on once we run on devices with fixed interrupt assignment behavior.
        //
        // Interrupt vector 0 is shared between Admin queue and I/O queue #1.
        let allow_lazy_restore =
            !fused_keepalive_device && saved_state.worker_data.allow_lazy_restore.unwrap_or(false);
        tracing::info!(allow_lazy_restore, ?pci_id, "io queue restore strategy");

        let mut max_seen_qid = 1;
        let nonempty_queues = saved_state
            .worker_data
            .io
            .iter()
            .filter(|q| !q.queue_data.handler_data.pending_cmds.commands.is_empty())
            .count();
        tracing::info!(
            nonempty_queues,
            ?pci_id,
            "drain-after-restore initialization"
        );
        // This DrainAfterRestore template tracks which IO queues need to be
        // drained after restore. We initialize it with the number of non-empty queues
        // we are restoring eagerly here, but all queues (eagerly restored and
        // lazily restored) will wait for all (non-empty) queues to drain.
        let drain_after_restore_template =
            DrainAfterRestoreBuilder::new(nonempty_queues, pci_id.clone());

        // Store the builder in the worker so that any newly created IO queues
        // (not from saved state) also participate in the drain barrier.
        worker.drain_after_restore_builder = if nonempty_queues > 0 {
            Some(drain_after_restore_template.clone())
        } else {
            None
        };

        if allow_lazy_restore {
            // Original eager+proto restore path. Only qid=1 and queues with
            // pending commands are eagerly restored; empty queues become proto
            // queues restored on demand. Does NOT guarantee IV ordering.
            let proto_queues_count = saved_state
                .worker_data
                .io
                .iter()
                .filter(|q| {
                    q.queue_data.qid != 1
                        && q.queue_data.handler_data.pending_cmds.commands.is_empty()
                })
                .count();

            // Precreate waiters for proto queues and for QID 1 (when empty) before
            // creating and starting eager queues. This ensures that if all eager
            // non-empty queues drain before we're able to create the proto queues
            // (or before QID 1's turn in the loop), they will still receive the
            // signal and not wait forever.
            let drain_after_restore_for_proto_queues: Vec<_> = (0..proto_queues_count)
                .map(|_| drain_after_restore_template.new_self_drained())
                .collect();

            let mut drain_after_restore_for_qid1 = saved_state
                .worker_data
                .io
                .iter()
                .find(|q| q.queue_data.qid == 1)
                .filter(|q| q.queue_data.handler_data.pending_cmds.commands.is_empty())
                .map(|_| drain_after_restore_template.new_self_drained());

            worker.io = saved_state
                .worker_data
                .io
                .iter()
                .filter(|q| {
                    q.queue_data.qid == 1
                        || !q.queue_data.handler_data.pending_cmds.commands.is_empty()
                })
                .map(|q| -> Result<IoQueue<D>, anyhow::Error> {
                    let qid = q.queue_data.qid;
                    let cpu = q.cpu;
                    tracing::info!(qid, cpu, ?pci_id, "restoring queue");
                    max_seen_qid = max_seen_qid.max(qid);
                    let interrupt =
                        worker.device.map_interrupt(q.iv, q.cpu).with_context(|| {
                            format!(
                                "failed to map interrupt for {}, cpu {}, iv {}",
                                pci_id, q.cpu, q.iv
                            )
                        })?;
                    tracing::info!(qid, cpu, ?pci_id, "restoring queue: search for mem block");
                    let mem_block = restored_memory
                        .iter()
                        .find(|mem| {
                            mem.len() == q.queue_data.mem_len
                                && q.queue_data.base_pfn == mem.pfns()[0]
                        })
                        .expect("unable to find restored mem block")
                        .to_owned();
                    tracing::info!(qid, cpu, ?pci_id, "restoring queue: restore IoQueue");
                    let q = IoQueue::restore(
                        driver.clone(),
                        interrupt,
                        registers.clone(),
                        mem_block,
                        &pci_id,
                        q,
                        bounce_buffer,
                        if q.queue_data.handler_data.pending_cmds.commands.is_empty() {
                            drain_after_restore_for_qid1
                                .take()
                                .expect("only QID 1 should be empty in eager restore")
                        } else {
                            drain_after_restore_template.new_draining()
                        },
                    )?;
                    tracing::info!(qid, cpu, ?pci_id, "restoring queue: create issuer");
                    if !q.unmapped {
                        let issuer = IoIssuer {
                            issuer: q.queue.issuer().clone(),
                            cpu: q.cpu,
                        };
                        this.io_issuers.per_cpu[q.cpu as usize].set(issuer).unwrap();
                    } else {
                        tracing::info!(
                            qid,
                            cpu,
                            ?pci_id,
                            "restoring unmapped queue into lazy pool"
                        );
                    }
                    Ok(q)
                })
                .collect::<anyhow::Result<Vec<_>>>()?;

            // Create prototype entries for any queues that don't currently have
            // outstanding commands. They will be restored on demand later.
            worker.proto_io = saved_state
                .worker_data
                .io
                .iter()
                .filter(|q| {
                    q.queue_data.qid != 1
                        && q.queue_data.handler_data.pending_cmds.commands.is_empty()
                })
                .zip(drain_after_restore_for_proto_queues)
                .map(|(q, drain_after_restore)| {
                    tracing::info!(
                        qid = q.queue_data.qid,
                        cpu = q.cpu,
                        ?pci_id,
                        "creating prototype io queue entry",
                    );
                    max_seen_qid = max_seen_qid.max(q.queue_data.qid);
                    let mem_block = restored_memory
                        .iter()
                        .find(|mem| {
                            mem.len() == q.queue_data.mem_len
                                && q.queue_data.base_pfn == mem.pfns()[0]
                        })
                        .expect("unable to find restored mem block")
                        .to_owned();
                    (
                        q.cpu,
                        ProtoIoQueue {
                            save_state: q.clone(),
                            mem: mem_block,
                            drain_after_restore,
                        },
                    )
                })
                .collect();
        } else {
            // Eager restore path: restore ALL queues sorted by interrupt
            // vector for ordered VPci allocation (MSI-X ordering workaround).
            //
            // Devnote: Safety of inline new_self_drained(): This loop is fully
            // synchronous (no .await). Although IoQueue::restore() spawns
            // queue handler tasks, they don't poll until the async runtime
            // yields — which happens only after .collect() completes. So all
            // new_self_drained() and new_draining() calls finish before any
            // handler can fire the drain-complete signal. If this loop is ever
            // refactored to be async, the waiters for empty queues must be
            // pre-created (as done in the lazy path above).
            let mut sorted_io: Vec<_> = saved_state.worker_data.io.iter().collect();
            sorted_io.sort_by_key(|q| q.iv);

            worker.io = sorted_io
                .into_iter()
                .map(|q| -> Result<IoQueue<D>, anyhow::Error> {
                    let qid = q.queue_data.qid;
                    let cpu = q.cpu;
                    tracing::info!(qid, cpu, iv = q.iv, ?pci_id, "restoring queue");
                    max_seen_qid = max_seen_qid.max(qid);
                    let interrupt =
                        worker.device.map_interrupt(q.iv, q.cpu).with_context(|| {
                            format!(
                                "failed to map interrupt for {}, cpu {}, iv {}",
                                pci_id, q.cpu, q.iv
                            )
                        })?;
                    tracing::info!(qid, cpu, ?pci_id, "restoring queue: search for mem block");
                    let mem_block = restored_memory
                        .iter()
                        .find(|mem| {
                            mem.len() == q.queue_data.mem_len
                                && q.queue_data.base_pfn == mem.pfns()[0]
                        })
                        .expect("unable to find restored mem block")
                        .to_owned();
                    tracing::info!(qid, cpu, ?pci_id, "restoring queue: restore IoQueue");
                    let q = IoQueue::restore(
                        driver.clone(),
                        interrupt,
                        registers.clone(),
                        mem_block,
                        &pci_id,
                        q,
                        bounce_buffer,
                        if q.queue_data.handler_data.pending_cmds.commands.is_empty() {
                            drain_after_restore_template.new_self_drained()
                        } else {
                            drain_after_restore_template.new_draining()
                        },
                    )?;
                    tracing::info!(
                        qid,
                        cpu,
                        iv = q.iv,
                        ?pci_id,
                        "restoring queue: create issuer"
                    );
                    if !q.unmapped {
                        let issuer = IoIssuer {
                            issuer: q.queue.issuer().clone(),
                            cpu: q.cpu,
                        };
                        this.io_issuers.per_cpu[q.cpu as usize].set(issuer).unwrap();
                    } else {
                        tracing::info!(
                            qid,
                            cpu,
                            iv = q.iv,
                            ?pci_id,
                            "restoring unmapped queue into lazy pool"
                        );
                    }
                    Ok(q)
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
        }

        // Update next_ioq_id to avoid reusing qids.
        worker.next_ioq_id = max_seen_qid + 1;

        tracing::info!(
            namespaces = saved_state
                .namespaces
                .iter()
                .map(|ns| format!("{{nsid={}, size={}}}", ns.nsid, ns.identify_ns.nsze))
                .collect::<Vec<_>>()
                .join(", "),
            ?pci_id,
            "restoring namespaces",
        );

        // Restore namespace(s).
        for ns in &saved_state.namespaces {
            let (send, recv) = mesh::channel::<()>();
            this.namespaces.insert(
                ns.nsid,
                WeakOrStrong::Strong(Arc::new(Namespace::restore(
                    &driver,
                    admin.issuer().clone(),
                    recv,
                    this.identify.clone().unwrap(),
                    &this.io_issuers,
                    ns,
                )?)),
            );
            this.rescan_notifiers.write().insert(ns.nsid, send);
        }

        if reset_on_restore {
            // This reset covers any reset requested while restoring, such as
            // the one the AER handler requests again if it was pending at
            // save. Requests made during the reset stay queued for the
            // worker.
            while let Ok(rpc) = worker.reset_recv.try_recv() {
                rpc.complete(());
            }
            worker
                .reset_controller(&mut state, ResetReason::Restore)
                .instrument(info_span!(
                    "nvme_controller_reset",
                    ?pci_id,
                    reason = "restore"
                ))
                .await;
        } else if needs_reset {
            // Controller reset is not available to recover the controller,
            // so it fails (or stays failed): new requests fail rather than
            // hang, for example behind outstanding commands whose completions
            // the controller lost.
            // Outstanding requests are completed only if the controller has
            // stopped, since it may otherwise still use their memory.
            let stopped = !csts.rdy();
            worker.pause_queues().await;
            worker.enter_failed(stopped, stopped);
        }

        task.insert(&this.driver, "nvme_worker", state);
        task.start();

        Ok(this)
    }

    /// Change device's behavior when servicing.
    pub fn update_servicing_flags(&mut self, nvme_keepalive: bool) {
        tracing::debug!(nvme_keepalive, "updating nvme servicing flags");
        self.nvme_keepalive = nvme_keepalive;
    }
}

async fn handle_asynchronous_events(
    admin: &Issuer,
    rescan_notifiers: Arc<RwLock<HashMap<u32, mesh::Sender<()>>>>,
) -> anyhow::Result<()> {
    tracing::info!("starting asynchronous event handler task");
    loop {
        let dw0 = admin
            .issue_get_aen()
            .await
            .context("asynchronous event request failed")?;

        match spec::AsynchronousEventType(dw0.event_type()) {
            spec::AsynchronousEventType::NOTICE => {
                tracing::info!("received an async notice event (aen) from the controller");

                // Clear the namespace list.
                let mut list = [0u32; 1024];
                match admin
                    .issue_out(
                        spec::Command {
                            cdw10: spec::Cdw10GetLogPage::new()
                                .with_lid(spec::LogPageIdentifier::CHANGED_NAMESPACE_LIST.0)
                                .with_numdl_z(1023)
                                .into(),
                            ..admin_cmd(spec::AdminOpcode::GET_LOG_PAGE)
                        },
                        list.as_mut_bytes(),
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(RequestError::Nvme(err)) if err.status() == RESET_ABORT_STATUS => {
                        // The controller was reset while the log page was
                        // being read. The changed list is lost, so have every
                        // namespace rescan.
                        tracing::warn!(
                            "changed namespace list query aborted by controller reset, rescanning all namespaces"
                        );
                        for notifier in rescan_notifiers.read().values() {
                            notifier.send(());
                        }
                        continue;
                    }
                    Err(err) => {
                        return Err(err).context("failed to query changed namespace list");
                    }
                }

                // Notify only the namespaces that have changed.

                // NOTE: The nvme spec states - If more than 1,024 namespaces have
                // changed attributes since the last time the log page was read,
                // the first entry in the log page shall be set to
                // FFFFFFFFh and the remainder of the list shall be zero filled.
                let notifier_guard = rescan_notifiers.read();
                if list[0] == 0xFFFFFFFF && list[1] == 0 {
                    // More than 1024 namespaces changed - notify all registered namespaces
                    tracing::info!("more than 1024 namespaces changed, notifying all listeners");
                    for notifiers in notifier_guard.values() {
                        notifiers.send(());
                    }
                } else {
                    // Notify specific namespaces that have changed
                    for nsid in list.iter().filter(|&&nsid| nsid != 0) {
                        tracing::info!(nsid, "notifying listeners of changed namespace");
                        if let Some(notifier) = notifier_guard.get(nsid) {
                            notifier.send(());
                        }
                    }
                }
            }
            spec::AsynchronousEventType::ERROR_STATUS
                if spec::AsynchronousEventInformationErrorStatus(dw0.information())
                    == spec::AsynchronousEventInformationErrorStatus::PERSISTENT_INTERNAL_ERROR =>
            {
                // With controller reset enabled, the admin queue requests the
                // reset itself and does not report the event here.
                tracelimit::error_ratelimited!(
                    log_page_identifier = dw0.log_page_identifier(),
                    "persistent internal error reported by controller, controller reset is disabled"
                );
            }
            event_type => {
                tracing::info!(
                    ?event_type,
                    information = dw0.information(),
                    log_page_identifier = dw0.log_page_identifier(),
                    "unhandled asynchronous event"
                );
            }
        }
    }
}

/// Waits for the next reset request. Never completes once the driver has
/// dropped its sender, which can happen while the worker is still running.
async fn next_reset_request(recv: &mut mesh::Receiver<ResetRequest>) -> ResetRequest {
    match recv.next().await {
        Some(rpc) => rpc,
        None => std::future::pending().await,
    }
}

/// Waits for an admin command issued while the driver initializes the
/// controller.
///
/// The worker cannot reset the controller yet, so if the controller needs a
/// reset first (for example, because it reported a Persistent Internal Error),
/// initialization fails rather than waiting for a command that may never
/// complete. Shutting down the driver then resets the controller before its
/// memory is freed, and loading the driver again starts from a reset
/// controller.
async fn init_admin_command<T>(
    reset_recv: &mut mesh::Receiver<ResetRequest>,
    fut: impl Future<Output = Result<T, RequestError>>,
) -> anyhow::Result<T> {
    let fut = std::pin::pin!(fut);
    match futures::future::select(fut, std::pin::pin!(next_reset_request(reset_recv))).await {
        Either::Left((r, _)) => Ok(r?),
        Either::Right((rpc, _)) => {
            let (reason, respond) = rpc.split();
            respond.complete(());
            anyhow::bail!("controller needs a reset during initialization: {reason:?}")
        }
    }
}

/// Clears `CC.EN` and waits, bounded by `CAP.TO`, for `CSTS.RDY` to clear.
async fn disable_controller<D: DeviceBacking>(
    registers: &DeviceRegisters<D>,
    driver: &VmTaskDriver,
) -> Result<(), WaitReadyError> {
    let bar0 = &registers.bar0;
    bar0.set_cc(bar0.cc().with_en(false));
    bar0.wait_ready(
        driver,
        false,
        ready_timeout(registers.cap, reset_limits::MAX_READY_TIMEOUT),
    )
    .await
}

/// Issues an admin command during reset bring-up, giving up after a timeout
/// or once `deadline` passes. On timeout, the controller is disabled before the
/// command is dropped (which frees its buffers).
async fn with_admin_timeout<D: DeviceBacking, T>(
    registers: &DeviceRegisters<D>,
    driver: &VmTaskDriver,
    deadline: Instant,
    fut: impl Future<Output = Result<T, RequestError>>,
) -> anyhow::Result<T> {
    let mut fut = Box::pin(fut);
    let mut timer = PolledTimer::new(driver);
    let timeout =
        reset_limits::ADMIN_TIMEOUT.min(deadline.saturating_duration_since(Instant::now()));
    let sleep = std::pin::pin!(timer.sleep(timeout));
    match futures::future::select(fut.as_mut(), sleep).await {
        Either::Left((r, _)) => Ok(r?),
        Either::Right(_) => {
            if let Err(err) = disable_controller(registers, driver).await {
                // The controller may still DMA into the command's buffers, so
                // never free them.
                std::mem::forget(fut);
                return Err(err).context("admin command timed out and controller did not stop");
            }
            anyhow::bail!("admin command timed out")
        }
    }
}

/// Registers the admin queue's memory with the controller.
fn program_admin_queue<D: DeviceBacking>(
    registers: &DeviceRegisters<D>,
    admin: &QueuePair<AdminAerHandler, D>,
) {
    registers.bar0.set_aqa(
        spec::Aqa::new()
            .with_acqs_z(admin.cq_entries() - 1)
            .with_asqs_z(admin.sq_entries() - 1),
    );
    registers.bar0.set_asq(admin.sq_addr());
    registers.bar0.set_acq(admin.cq_addr());
}

/// Returns the numbers of I/O submission and completion queues granted by a
/// Set Features (Number of Queues) completion's DW0.
///
/// The controller reports 0's based counts. They are widened before adding
/// one, so that a malformed count of 0xffff cannot overflow.
fn granted_io_queue_counts(dw0: u32) -> (u32, u32) {
    let dw0 = spec::Cdw11FeatureNumberOfQueues::from(dw0);
    (u32::from(dw0.nsq_z()) + 1, u32::from(dw0.ncq_z()) + 1)
}

#[cfg(test)]
mod next_reset_request_tests {
    use super::ResetRequest;
    use super::next_reset_request;

    /// The driver can drop the reset sender, for example when it is dropped
    /// with controller reset disabled, while the worker still runs. Waiting
    /// for a reset request must then stay pending rather than panic.
    #[pal_async::async_test]
    async fn closed_channel_stays_pending() {
        let (send, mut recv) = mesh::channel::<ResetRequest>();
        drop(send);
        let mut next = std::pin::pin!(next_reset_request(&mut recv));
        for _ in 0..2 {
            assert!(futures::poll!(next.as_mut()).is_pending());
        }
    }
}

#[cfg(test)]
mod granted_io_queue_counts_tests {
    use super::granted_io_queue_counts;
    use crate::spec;

    #[test]
    fn counts_are_one_based() {
        let dw0 = spec::Cdw11FeatureNumberOfQueues::new()
            .with_nsq_z(3)
            .with_ncq_z(7);
        assert_eq!(granted_io_queue_counts(dw0.into()), (4, 8));
    }

    #[test]
    fn maximum_counts_do_not_overflow() {
        assert_eq!(granted_io_queue_counts(!0), (0x10000, 0x10000));
    }
}

/// Builds a Create I/O Completion Queue command.
fn create_io_cq_command(qid: u16, entries: u16, iv: u16, addr: u64) -> spec::Command {
    spec::Command {
        cdw10: spec::Cdw10CreateIoQueue::new()
            .with_qid(qid)
            .with_qsize_z(entries - 1)
            .into(),
        cdw11: spec::Cdw11CreateIoCompletionQueue::new()
            .with_ien(true)
            .with_iv(iv)
            .with_pc(true)
            .into(),
        dptr: [addr, 0],
        ..admin_cmd(spec::AdminOpcode::CREATE_IO_COMPLETION_QUEUE)
    }
}

/// Builds a Create I/O Submission Queue command, paired with the completion
/// queue of the same ID.
fn create_io_sq_command(qid: u16, entries: u16, addr: u64) -> spec::Command {
    spec::Command {
        cdw10: spec::Cdw10CreateIoQueue::new()
            .with_qid(qid)
            .with_qsize_z(entries - 1)
            .into(),
        cdw11: spec::Cdw11CreateIoSubmissionQueue::new()
            .with_cqid(qid)
            .with_pc(true)
            .into(),
        dptr: [addr, 0],
        ..admin_cmd(spec::AdminOpcode::CREATE_IO_SUBMISSION_QUEUE)
    }
}

/// The controller configuration used by this driver, with `CC.EN` set.
fn enabled_controller_config() -> spec::Cc {
    spec::Cc::new()
        .with_iocqes(4)
        .with_iosqes(6)
        .with_en(true)
        .with_mps(0)
}

impl<D: DeviceBacking> Drop for NvmeDriver<D> {
    fn drop(&mut self) {
        tracing::trace!(pci_id = ?self.device_id, ka = self.nvme_keepalive, task = self.task.is_some(), "dropping nvme driver");
        if self.task.is_some() {
            // Do not reset NVMe device when nvme_keepalive is requested.
            tracing::debug!(nvme_keepalive = self.nvme_keepalive, pci_id = ?self.device_id, "dropping nvme driver");
            if !self.nvme_keepalive {
                // Reset the device asynchronously so that pending IOs are not
                // dropped while their memory is aliased.
                let reset = self.reset();
                self.driver.spawn("nvme_drop", reset).detach();
            }
        }
    }
}

impl IoIssuers {
    pub async fn get(&self, cpu: u32) -> Result<Arc<Issuer>, RequestError> {
        if let Some(v) = self.per_cpu[cpu as usize].get() {
            return Ok(v.issuer.clone());
        }

        self.send
            .call(NvmeWorkerRequest::CreateIssuer, cpu)
            .await
            .map_err(RequestError::Gone)?;

        Ok(self.per_cpu[cpu as usize]
            .get()
            .expect("issuer was set by rpc")
            .issuer
            .clone())
    }
}

impl<D: DeviceBacking> AsyncRun<WorkerState> for DriverWorkerTask<D> {
    async fn run(
        &mut self,
        stop: &mut task_control::StopTask<'_>,
        state: &mut WorkerState,
    ) -> Result<(), task_control::Cancelled> {
        loop {
            let event = stop
                .until_stopped(async {
                    let reset = std::pin::pin!(next_reset_request(&mut self.reset_recv));
                    match futures::future::select(reset, self.recv.next()).await {
                        Either::Left((rpc, _)) => Either::Left(rpc),
                        Either::Right((cmd, _)) => Either::Right(cmd),
                    }
                })
                .await?;
            let cmd = match event {
                Either::Left(rpc) => {
                    self.handle_reset_request(state, rpc).await;
                    continue;
                }
                Either::Right(cmd) => cmd,
            };
            match cmd {
                Some(NvmeWorkerRequest::CreateIssuer(rpc)) => {
                    rpc.handle(async |cpu| self.create_io_issuer(state, cpu).await)
                        .await
                }
                Some(NvmeWorkerRequest::Save(rpc)) => {
                    rpc.handle(async |span| {
                        let child_span = tracing::info_span!(
                            parent: &span,
                            "nvme_worker_save",
                            pci_id = %self.device.id()
                        );
                        self.save(state).instrument(child_span).await
                    })
                    .await
                }
                None => break,
            }
        }
        tracing::info!(pci_id = %self.device.id(), "nvme worker task exiting cleanly");
        Ok(())
    }
}

impl<D: DeviceBacking> DriverWorkerTask<D> {
    async fn handle_reset_request(&mut self, state: &mut WorkerState, rpc: ResetRequest) {
        rpc.handle(async |reason| {
            let span = info_span!(
                "nvme_controller_reset",
                pci_id = %self.device.id(),
                ?reason
            );
            self.reset_controller(state, reason).instrument(span).await
        })
        .await
    }

    /// Waits for an admin command issued by the worker, running any controller
    /// reset requested in the meantime. Otherwise, if the controller stops
    /// completing commands, the reset that would abort this one could never
    /// run. `fut` must not borrow the worker.
    ///
    /// Returns `None` if a reset fails the controller, which may leave the
    /// command pending forever. `fut` is then dropped, so it must not own
    /// memory that the controller may access.
    async fn wait_admin<T>(
        &mut self,
        state: &mut WorkerState,
        fut: impl Future<Output = T>,
    ) -> Option<T> {
        let mut fut = std::pin::pin!(fut);
        loop {
            let rpc = match futures::future::select(
                fut.as_mut(),
                std::pin::pin!(next_reset_request(&mut self.reset_recv)),
            )
            .await
            {
                Either::Left((r, _)) => return Some(r),
                Either::Right((rpc, _)) => rpc,
            };
            self.handle_reset_request(state, rpc).await;
            if self.controller_reset.state == ControllerState::Failed {
                return None;
            }
        }
    }

    /// Resets the controller (`CC.EN` 1 -> 0 -> 1) without touching the PCI
    /// layer, then recreates the queues and resubmits outstanding I/O so that
    /// the reset is invisible to issuers apart from latency.
    async fn reset_controller(&mut self, state: &mut WorkerState, reason: ResetReason) {
        if !self.controller_reset.enabled {
            tracing::warn!(?reason, "controller reset requested, but reset is disabled");
            return;
        }
        if self.saved {
            tracing::info!(?reason, "ignoring controller reset request after save");
            return;
        }
        if self.controller_reset.state == ControllerState::Failed {
            tracing::info!(
                ?reason,
                "ignoring controller reset request, controller has failed"
            );
            return;
        }

        let start = Instant::now();
        let recent = &mut self.controller_reset.recent;
        while recent
            .front()
            .is_some_and(|&t| start.duration_since(t) >= reset_limits::BUDGET_WINDOW)
        {
            recent.pop_front();
        }
        let budget_exhausted = recent.len() >= reset_limits::BUDGET_RESETS;
        recent.push_back(start);
        self.controller_reset.reset_count += 1;
        self.controller_reset.last_reason = Some(reason);

        let aer_dw0 = match reason {
            ResetReason::AsyncEvent { dw0 } => Some(dw0),
            ResetReason::Restore => None,
            #[cfg(test)]
            ResetReason::Test => None,
        };
        tracing::warn!(
            ?reason,
            aer_dw0 = aer_dw0.map(|dw0| format!("{dw0:#x}")),
            reset_count = self.controller_reset.reset_count,
            io_queues = self.io.len(),
            "starting controller reset"
        );

        // Quiesce: stop all queue handlers so that nothing is submitted and
        // their state can be manipulated. New requests are held in the
        // queues' channels.
        self.pause_queues().await;

        // Disable the controller. Once CSTS.RDY reads 0, the controller does
        // no more DMA for commands submitted before the reset, so the queue
        // memory is static.
        if let Err(err) = disable_controller(&self.registers, &self.driver).await {
            tracing::error!(
                error = &err as &dyn std::error::Error,
                "controller did not stop during reset, failing controller and leaving outstanding requests pending"
            );
            self.enter_failed(false, false);
            return;
        }

        // Complete everything the controller finished before it stopped.
        let harvested = self.harvest_all();

        if budget_exhausted {
            tracing::error!(
                max_resets = reset_limits::BUDGET_RESETS,
                window_secs = reset_limits::BUDGET_WINDOW.as_secs(),
                "controller reset budget exhausted, failing controller"
            );
            self.enter_failed(true, true);
            return;
        }

        // Decide what to do with each outstanding command, and reset the
        // host-side queue state.
        let mut stats = self
            .admin
            .as_mut()
            .unwrap()
            .prepare_reenable(reset_limits::MAX_REPLAYS);
        for io in &mut self.io {
            stats += io.queue.prepare_reenable(reset_limits::MAX_REPLAYS);
        }

        let deadline = start + reset_limits::RECOVERY_DEADLINE;
        if let Err(err) = self.reenable_controller(state, deadline).await {
            tracing::error!(
                error = err.as_ref() as &dyn std::error::Error,
                "failed to reinitialize controller after reset, failing controller"
            );
            // The I/O queues were never resumed, so nothing has been
            // resubmitted to the controller and their commands can be failed
            // safely. Admin commands issued during bring-up can only be
            // failed if the controller stops.
            self.admin.as_mut().unwrap().pause().await;
            let stopped = match disable_controller(&self.registers, &self.driver).await {
                Ok(()) => {
                    self.harvest_all();
                    true
                }
                Err(err) => {
                    tracing::error!(
                        error = &err as &dyn std::error::Error,
                        "controller did not stop after failed reinitialization"
                    );
                    false
                }
            };
            self.enter_failed(stopped, true);
            return;
        }

        // Resume the I/O queues. Each resubmits its replayable commands, with
        // their original CIDs, before accepting new ones.
        for io in &mut self.io {
            io.queue.resume();
        }

        let duration = start.elapsed();
        self.controller_reset.last_duration_ms = Some(duration.as_millis() as u64);
        self.controller_reset.last_replayed = stats.replayed;
        self.controller_reset.last_aborted = stats.aborted;
        tracing::warn!(
            ?reason,
            harvested,
            replayed = stats.replayed,
            aborted = stats.aborted,
            dropped_aers = stats.dropped_aers,
            duration_ms = duration.as_millis() as u64,
            "controller reset complete"
        );

        // The reset may have aborted a namespace rescan whose notification
        // was already consumed.
        for notifier in self.rescan_notifiers.read().values() {
            notifier.send(());
        }
    }

    /// Stops every queue handler.
    async fn pause_queues(&mut self) {
        self.admin.as_mut().unwrap().pause().await;
        for io in &mut self.io {
            io.queue.pause().await;
        }
    }

    /// Processes completions posted to every (paused) queue before the
    /// controller was disabled.
    fn harvest_all(&mut self) -> usize {
        let mut count = self.admin.as_mut().unwrap().harvest();
        for io in &mut self.io {
            count += io.queue.harvest();
        }
        count
    }

    /// Fails all (paused) queues and resumes them so that new requests fail
    /// immediately. Outstanding commands are completed only if the controller
    /// is known not to be doing DMA for them.
    fn enter_failed(&mut self, complete_admin: bool, complete_io: bool) {
        let admin = self.admin.as_mut().unwrap();
        let mut failed = admin.fail(complete_admin);
        admin.resume();
        for io in &mut self.io {
            failed += io.queue.fail(complete_io);
            io.queue.resume();
        }
        self.controller_reset.state = ControllerState::Failed;
        tracing::error!(
            failed,
            complete_admin,
            complete_io,
            "nvme controller failed, all new requests will fail"
        );
    }

    /// Brings the disabled controller back up, reusing the existing queue
    /// memory, queue IDs, and interrupt vectors. Resumes the admin queue; I/O
    /// queues are recreated on the controller but left paused.
    async fn reenable_controller(
        &mut self,
        state: &mut WorkerState,
        deadline: Instant,
    ) -> anyhow::Result<()> {
        let admin = self.admin.as_mut().unwrap();
        program_admin_queue(&self.registers, admin);
        self.registers.bar0.set_cc(enabled_controller_config());
        self.registers
            .bar0
            .wait_ready(
                &self.driver,
                true,
                ready_timeout(self.registers.cap, reset_limits::MAX_READY_TIMEOUT)
                    .min(deadline.saturating_duration_since(Instant::now())),
            )
            .await
            .context("controller did not become ready")?;

        // Resuming the admin queue also re-arms the AER.
        admin.resume();
        let admin = admin.issuer().clone();

        let mut identify = spec::IdentifyController::new_zeroed();
        with_admin_timeout(
            &self.registers,
            &self.driver,
            deadline,
            admin.issue_out(
                spec::Command {
                    cdw10: spec::Cdw10Identify::new()
                        .with_cns(spec::Cns::CONTROLLER.0)
                        .into(),
                    ..admin_cmd(spec::AdminOpcode::IDENTIFY)
                },
                identify.as_mut_bytes(),
            ),
        )
        .await
        .context("failed to identify controller")?;

        let old = self.identify.as_ref().expect("identified at enable");
        if identify.mdts != old.mdts
            || identify.oncs.dataset_management() != old.oncs.dataset_management()
            || identify.oncs.reservations() != old.oncs.reservations()
        {
            anyhow::bail!(
                "controller capabilities changed across reset: mdts {} -> {}, oncs {:?} -> {:?}",
                old.mdts,
                identify.mdts,
                old.oncs,
                identify.oncs
            );
        }

        // Make sure every I/O queue that exists can be recreated.
        let highest_qid = self
            .io
            .iter()
            .map(|io| io.queue.qid())
            .chain(
                self.proto_io
                    .values()
                    .map(|proto| proto.save_state.queue_data.qid),
            )
            .max()
            .unwrap_or(0);
        let requested = state.max_io_queues.max(highest_qid);
        let completion = with_admin_timeout(
            &self.registers,
            &self.driver,
            deadline,
            admin.issue_neither(spec::Command {
                cdw10: spec::Cdw10SetFeatures::new()
                    .with_fid(spec::Feature::NUMBER_OF_QUEUES.0)
                    .into(),
                cdw11: spec::Cdw11FeatureNumberOfQueues::new()
                    .with_ncq_z(requested - 1)
                    .with_nsq_z(requested - 1)
                    .into(),
                ..admin_cmd(spec::AdminOpcode::SET_FEATURES)
            }),
        )
        .await
        .context("failed to set number of queues")?;
        let (sq_count, cq_count) = granted_io_queue_counts(completion.dw0);
        let allocated = sq_count.min(cq_count);
        if allocated < highest_qid.into() {
            anyhow::bail!(
                "controller granted {allocated} io queues after reset, {highest_qid} are in use"
            );
        }
        state.max_io_queues = state
            .max_io_queues
            .min(allocated.try_into().unwrap_or(u16::MAX));

        // Recreate the I/O queues with the same IDs, memory, sizes, and
        // interrupt vectors. This includes prototype queues restored from a
        // previous servicing operation that have not been used yet.
        let mut queues: Vec<_> = self
            .io
            .iter()
            .map(|io| {
                (
                    io.queue.qid(),
                    io.queue.sq_entries(),
                    io.queue.cq_entries(),
                    io.iv,
                    io.queue.sq_addr(),
                    io.queue.cq_addr(),
                )
            })
            .collect();
        for proto in self.proto_io.values_mut() {
            let (sq_addr, cq_addr) =
                reset_saved_queue_pair(&mut proto.save_state.queue_data, &proto.mem);
            let queue_data = &proto.save_state.queue_data;
            queues.push((
                queue_data.qid,
                queue_data.sq_entries,
                queue_data.cq_entries,
                proto.save_state.iv as u16,
                sq_addr,
                cq_addr,
            ));
        }
        for (qid, sq_entries, cq_entries, iv, sq_addr, cq_addr) in queues {
            with_admin_timeout(
                &self.registers,
                &self.driver,
                deadline,
                admin.issue_raw(create_io_cq_command(qid, cq_entries, iv, cq_addr)),
            )
            .await
            .with_context(|| format!("failed to recreate io completion queue {qid}"))?;
            with_admin_timeout(
                &self.registers,
                &self.driver,
                deadline,
                admin.issue_raw(create_io_sq_command(qid, sq_entries, sq_addr)),
            )
            .await
            .with_context(|| format!("failed to recreate io submission queue {qid}"))?;
        }
        Ok(())
    }

    fn restore_io_issuer(&mut self, proto: ProtoIoQueue) -> anyhow::Result<()> {
        let pci_id = self.device.id().to_owned();
        let qid = proto.save_state.queue_data.qid;
        let cpu = proto.save_state.cpu;

        tracing::info!(
            qid,
            cpu,
            ?pci_id,
            "restoring queue from prototype: mapping interrupt"
        );
        let interrupt = self
            .device
            .map_interrupt(proto.save_state.iv, proto.save_state.cpu)
            .with_context(|| {
                format!(
                    "failed to map interrupt for {}, cpu {}, iv {}",
                    pci_id, proto.save_state.cpu, proto.save_state.iv
                )
            })?;

        tracing::info!(
            qid,
            cpu,
            ?pci_id,
            "restoring queue from prototype: restore IoQueue"
        );
        let queue = IoQueue::restore(
            self.driver.clone(),
            interrupt,
            self.registers.clone(),
            proto.mem,
            &pci_id,
            &proto.save_state,
            self.bounce_buffer,
            proto.drain_after_restore,
        )
        .with_context(|| format!("failed to restore io queue for {}, cpu {}", pci_id, cpu))?;

        tracing::info!(
            qid,
            cpu,
            ?pci_id,
            "restoring queue from prototype: restore complete"
        );

        let issuer = IoIssuer {
            issuer: queue.queue.issuer().clone(),
            cpu,
        };

        self.io_issuers.per_cpu[cpu as usize]
            .set(issuer)
            .unwrap_or_else(|_| {
                panic!("io issuer for device {pci_id} on cpu {cpu} was already set")
            });
        self.io.push(queue);

        Ok(())
    }

    fn fallback_io_issuer(&self, cpu: u32) -> (usize, IoIssuer) {
        self.io_issuers.per_cpu[..cpu as usize]
            .iter()
            .enumerate()
            .rev()
            .find_map(|(i, issuer)| issuer.get().map(|issuer| (i, issuer.clone())))
            .unwrap_or_else(|| {
                panic!(
                    "io issuer for device {:?} on cpu {} failed to fallback. there must be at least one io issuer for cpu 0",
                    self.device.id(),
                    cpu
                )
            })
    }

    async fn create_io_issuer(&mut self, state: &mut WorkerState, cpu: u32) {
        tracing::debug!(cpu, pci_id = ?self.device.id(), "issuer request");
        if self.io_issuers.per_cpu[cpu as usize].get().is_some() {
            return;
        }

        if self.controller_reset.state == ControllerState::Failed {
            // Don't create queues on a failed controller. Share an existing
            // (failed) queue, which fails requests immediately.
            let (_, fallback) = self.fallback_io_issuer(cpu);
            self.io_issuers.per_cpu[cpu as usize]
                .set(fallback)
                .unwrap_or_else(|_| {
                    panic!(
                        "io issuer for device {:?} on cpu {} was already set",
                        self.device.id(),
                        cpu
                    )
                });
            return;
        }

        // In fused keepalive device mode, claim an unmapped queue from the pool
        // and re-target its interrupt to the requesting CPU.
        if let Some(idx) = self.io.iter().position(|q| q.unmapped) {
            let iv = self.io[idx].iv;
            tracing::debug!(
                cpu,
                iv,
                pci_id = ?self.device.id(),
                "fused mode: claiming unmapped queue"
            );
            match self.device.map_interrupt(iv.into(), cpu) {
                Ok(_interrupt) => {
                    let io_queue = &mut self.io[idx];
                    io_queue.cpu = cpu;
                    io_queue.unmapped = false;
                    let issuer = IoIssuer {
                        issuer: io_queue.queue.issuer().clone(),
                        cpu,
                    };
                    self.io_issuers.per_cpu[cpu as usize]
                        .set(issuer)
                        .unwrap_or_else(|_| {
                            panic!(
                                "io issuer for device {:?} on cpu {} was already set",
                                self.device.id(),
                                cpu
                            )
                        });
                }
                Err(err) => {
                    let (fallback_cpu, fallback) = self.fallback_io_issuer(cpu);
                    tracing::error!(
                        cpu,
                        iv,
                        fallback_cpu,
                        pci_id = ?self.device.id(),
                        error = err.as_ref() as &dyn std::error::Error,
                        "fused mode: failed to re-target interrupt, sharing an existing issuer"
                    );
                    self.io_issuers.per_cpu[cpu as usize]
                        .set(fallback)
                        .unwrap_or_else(|_| {
                            panic!(
                                "io issuer for device {:?} on cpu {} was already set",
                                self.device.id(),
                                cpu
                            )
                        });
                }
            }
            return;
        }

        if let Some(proto) = self.proto_io.remove(&cpu) {
            match self.restore_io_issuer(proto) {
                Ok(()) => return,
                Err(err) => {
                    // The memory block will be dropped as `proto` goes out of scope.
                    //
                    // TODO: in future work, consider trying to issue the NVMe command to delete
                    // the prior IO queue pair. Given that restore failed, and crucially, why
                    // restore failed, that may or may not be the right thing to do. It is probably
                    // the "right" protocol thing to do, though.

                    tracing::error!(
                        pci_id = ?self.device.id(),
                        cpu,
                        error = ?err,
                        "failed to restore io queue from prototype, creating new queue"
                    );
                }
            }
        }

        let pci_id = self.device.id().to_owned();
        let issuer = match self
            .create_io_queue(state, cpu)
            .instrument(info_span!("create_nvme_io_queue", cpu, pci_id = ?pci_id))
            .await
        {
            Ok(issuer) => issuer,
            Err(err) => {
                // Find a fallback queue close in index to the failed queue.
                let (fallback_cpu, fallback) = self.fallback_io_issuer(cpu);

                // Log the error as informational only when there is a lack of
                // hardware resources from the device.
                match err {
                    DeviceError::NoMoreIoQueues(_) => {
                        tracing::info!(
                            pci_id = ?self.device.id(),
                            cpu,
                            fallback_cpu,
                            error = &err as &dyn std::error::Error,
                            "failed to create io queue, falling back"
                        );
                    }
                    _ => {
                        tracing::error!(
                            pci_id = ?self.device.id(),
                            cpu,
                            fallback_cpu,
                            error = &err as &dyn std::error::Error,
                            "failed to create io queue, falling back"
                        );
                    }
                }

                fallback
            }
        };

        self.io_issuers.per_cpu[cpu as usize]
            .set(issuer)
            .unwrap_or_else(|_| {
                panic!(
                    "io issuer for device {:?} on cpu {} was already set",
                    self.device.id(),
                    cpu
                )
            });

        // Lazily clear the drain-after-restore builder once draining is done,
        // to free the shared Arc resources.
        if let Some(builder) = &self.drain_after_restore_builder {
            if builder.is_drain_complete() {
                self.drain_after_restore_builder = None;
            }
        }
    }

    async fn create_io_queue(
        &mut self,
        state: &mut WorkerState,
        cpu: u32,
    ) -> Result<IoIssuer, DeviceError> {
        if self.io.len() >= state.max_io_queues as usize {
            return Err(DeviceError::NoMoreIoQueues(state.max_io_queues));
        }

        // qid is 1-based, iv is 0-based.
        // And, IO queue 1 shares interrupt vector 0 with the admin queue.
        let qid = self.next_ioq_id;
        let iv = qid - 1;
        self.next_ioq_id += 1;

        tracing::debug!(cpu, qid, iv, pci_id = ?self.device.id(), "creating io queue");

        let interrupt = self
            .device
            .map_interrupt(iv.into(), cpu)
            .map_err(DeviceError::InterruptMapFailure)?;

        // Determine the drain-after-restore state for this new queue. If a
        // drain is in progress, the queue must wait until all pre-save IOs
        // complete before accepting new guest IO.
        let drain_after_restore = match &self.drain_after_restore_builder {
            Some(builder) => builder.new_for_new_queue(),
            None => DrainAfterRestoreBuilder::new_no_drain(),
        };

        if matches!(&drain_after_restore, DrainAfterRestore::SelfDrained { .. }) {
            tracing::info!(
                qid,
                cpu,
                pci_id = ?self.device.id(),
                "created io queue in SelfDrained state"
            );
        }

        let queue = QueuePair::new(
            self.driver.clone(),
            self.device.deref(),
            qid,
            state.qsize,
            state.qsize,
            interrupt,
            self.registers.clone(),
            self.bounce_buffer,
            NoOpAerHandler,
            drain_after_restore,
            false,
        )
        .map_err(|err| DeviceError::IoQueuePairCreationFailure(err, qid))?;

        assert_eq!(queue.sq_entries(), queue.cq_entries());
        state.qsize = queue.sq_entries();

        let io_sq_addr = queue.sq_addr();
        let io_cq_addr = queue.cq_addr();

        // Add the queue pair before aliasing its memory with the device so
        // that it can be torn down correctly on failure.
        let io_queue = self.io.push_mut(IoQueue {
            queue,
            iv,
            cpu,
            unmapped: false,
        });
        let issuer = io_queue.queue.issuer().clone();

        let admin = self.admin.as_ref().unwrap().issuer().clone();
        let driver = self.driver.clone();
        let qsize = state.qsize;
        let pci_id_str = self.device.id().to_owned();

        let mut created_completion_queue = false;
        let r = async {
            Self::issue_admin_with_diagnostic(
                &admin,
                &driver,
                &pci_id_str,
                spec::AdminOpcode::CREATE_IO_COMPLETION_QUEUE,
                create_io_cq_command(qid, qsize, iv, io_cq_addr),
            )
            .await
            .map_err(|err| DeviceError::IoCompletionQueueFailure(err.into(), qid))?;

            created_completion_queue = true;

            Self::issue_admin_with_diagnostic(
                &admin,
                &driver,
                &pci_id_str,
                spec::AdminOpcode::CREATE_IO_SUBMISSION_QUEUE,
                create_io_sq_command(qid, qsize, io_sq_addr),
            )
            .await
            .map_err(|err| DeviceError::IoSubmissionQueueFailure(err.into(), qid))?;

            Ok(())
        };

        // A controller reset while creating the queue aborts the creation
        // commands, but recreates this queue along with the others (or fails
        // the controller, and the queue with it), so the queue is kept. The
        // creation commands own no memory besides the queue's.
        let resets_before = self.controller_reset.reset_count;
        if let Some(Err(err)) = self.wait_admin(state, r).await
            && self.controller_reset.reset_count == resets_before
        {
            if created_completion_queue {
                if let Some(Err(err)) = self
                    .wait_admin(
                        state,
                        admin.issue_raw(spec::Command {
                            cdw10: spec::Cdw10DeleteIoQueue::new().with_qid(qid).into(),
                            ..admin_cmd(spec::AdminOpcode::DELETE_IO_COMPLETION_QUEUE)
                        }),
                    )
                    .await
                {
                    tracing::error!(
                        pci_id = ?self.device.id(),
                        error = &err as &dyn std::error::Error,
                        "failed to delete completion queue in teardown path"
                    );
                }
            }
            if self.controller_reset.reset_count == resets_before {
                let io = self.io.pop().unwrap();
                io.queue.shutdown().await;
                return Err(DeviceError::Other(err));
            }
        }

        Ok(IoIssuer { issuer, cpu })
    }

    /// Issue an admin command with a diagnostic timer. If the command does not
    /// complete within 10 seconds, requests a diagnostic dump from the admin
    /// queue handler (CQ peek, pending count, interrupt count) and logs it.
    /// The command is NOT aborted — it continues to be awaited after
    /// diagnostics are emitted.
    async fn issue_admin_with_diagnostic(
        admin: &Issuer,
        driver: &VmTaskDriver,
        device_id: &str,
        opcode: spec::AdminOpcode,
        command: spec::Command,
    ) -> Result<spec::Completion, RequestError> {
        use futures::FutureExt;
        use pal_async::timer::PolledTimer;
        use std::time::Duration;

        let mut cmd_future = std::pin::pin!(admin.issue_raw(command).fuse());

        let mut timer = PolledTimer::new(driver);
        let mut sleep = std::pin::pin!(timer.sleep(Duration::from_secs(10)).fuse());

        futures::select! {
            result = cmd_future => result,
            _ = sleep => {
                tracing::error!(
                    pci_id = %device_id,
                    opcode = opcode.0,
                    "admin command not completed after 10s — requesting CQ diagnostic dump"
                );

                // Request a diagnostic dump from the admin QueueHandler.
                // This peeks at the CQ head without advancing it.
                if let Some(diag) = admin.request_diagnostic_dump().await {
                    tracing::error!(
                        pci_id = %device_id,
                        opcode = opcode.0,
                        cq_head = diag.head,
                        expected_phase = diag.expected_phase,
                        peek_phase_match = diag.peek_phase_match,
                        peek_cid = diag.peek_cid,
                        peek_sqid = diag.peek_sqid,
                        peek_status_raw = format_args!("{:#x}", diag.peek_status_raw),
                        pending_count = diag.pending_count,
                        interrupt_count = diag.interrupt_count,
                        "admin CQ diagnostic dump: {}",
                        if diag.peek_phase_match {
                            "COMPLETION PRESENT in CQ but interrupt not delivered — likely interrupt routing issue"
                        } else {
                            "no completion in CQ at head — device has not processed the command"
                        }
                    );
                } else {
                    tracing::error!(
                        pci_id = %device_id,
                        opcode = opcode.0,
                        "failed to get diagnostic dump from admin queue handler"
                    );
                }

                // Continue awaiting the original command (do NOT abort).
                cmd_future.await
            }
        }
    }

    /// Save NVMe driver state for servicing.
    pub async fn save(
        &mut self,
        worker_state: &mut WorkerState,
    ) -> anyhow::Result<NvmeDriverWorkerSavedState> {
        // A failed controller is saved like any other, so that its memory is
        // kept across servicing. The restored driver resets it again.
        //
        // The queues are handed off below, so no more controller resets.
        self.saved = true;
        tracing::info!(pci_id = ?self.device.id(), "saving nvme driver worker state: admin queue");
        let admin = match self.admin.as_ref() {
            Some(a) => match a.save().await {
                Ok(admin_state) => {
                    tracing::info!(
                        pci_id = ?self.device.id(),
                        id = admin_state.qid,
                        pending_commands_count = admin_state.handler_data.pending_cmds.commands.len(),
                        "saved admin queue",
                    );
                    Some(admin_state)
                }
                Err(e) => {
                    tracing::error!(
                            pci_id = ?self.device.id(),
                            error = e.as_ref() as &dyn std::error::Error,
                            "failed to save admin queue",
                    );
                    return Err(e);
                }
            },
            None => {
                tracing::warn!(pci_id = ?self.device.id(), "no admin queue saved");
                None
            }
        };

        tracing::info!(pci_id = ?self.device.id(), "saving nvme driver worker state: io queues");
        let (ok, errs): (Vec<_>, Vec<_>) =
            join_all(self.io.drain(..).map(async |q| q.save().await))
                .await
                .into_iter()
                .partition(Result::is_ok);
        if !errs.is_empty() {
            for e in errs.into_iter().map(Result::unwrap_err) {
                tracing::error!(
                    pci_id = ?self.device.id(),
                    error = e.as_ref() as &dyn std::error::Error,
                    "failed to save io queue",
                );
            }
            return Err(anyhow::anyhow!("failed to save one or more io queues"));
        }

        let io: Vec<IoQueueSavedState> = ok
            .into_iter()
            .map(Result::unwrap)
            // Don't forget to include any queues that were saved from a _previous_ save, but were never restored
            // because they didn't see any IO.
            .chain(
                self.proto_io
                    .drain()
                    .map(|(_cpu, proto_queue)| proto_queue.save_state),
            )
            .collect();

        match io.is_empty() {
            true => tracing::warn!(pci_id = ?self.device.id(), "no io queues saved"),
            false => tracing::info!(
                pci_id = ?self.device.id(),
                state = io
                    .iter()
                    .map(|io_state| format!(
                        "{{qid={}, pending_commands_count={}}}",
                        io_state.queue_data.qid,
                        io_state.queue_data.handler_data.pending_cmds.commands.len()
                    ))
                    .collect::<Vec<_>>()
                    .join(", "),
                "saved io queues",
            ),
        }

        Ok(NvmeDriverWorkerSavedState {
            admin,
            io,
            qsize: worker_state.qsize,
            max_io_queues: worker_state.max_io_queues,
            allow_lazy_restore: Some(false),
            controller_failed: self.controller_reset.state == ControllerState::Failed,
        })
    }
}

impl<D: DeviceBacking> InspectTask<WorkerState> for DriverWorkerTask<D> {
    fn inspect(&self, req: inspect::Request<'_>, state: Option<&WorkerState>) {
        req.respond().merge(self).merge(state);
    }
}

/// Save/restore data structures exposed by the NVMe driver.
#[expect(missing_docs)]
pub mod save_restore {
    use super::*;

    /// Save and Restore errors for this module.
    #[derive(Debug, Error)]
    pub enum Error {
        /// No data to save.
        #[error("invalid object state")]
        InvalidState,
    }

    /// Save/restore state for NVMe driver.
    #[derive(Protobuf, Clone, Debug)]
    #[mesh(package = "nvme_driver")]
    pub struct NvmeDriverSavedState {
        /// Copy of the controller's IDENTIFY structure.
        /// It is defined as Option<> in original structure.
        #[mesh(1, encoding = "mesh::payload::encoding::ZeroCopyEncoding")]
        pub identify_ctrl: spec::IdentifyController,
        /// Device ID string.
        #[mesh(2)]
        pub device_id: String,
        /// Namespace data.
        #[mesh(3)]
        pub namespaces: Vec<SavedNamespaceData>,
        /// NVMe driver worker task data.
        #[mesh(4)]
        pub worker_data: NvmeDriverWorkerSavedState,
    }

    /// Save/restore state for NVMe driver worker task.
    #[derive(Protobuf, Clone, Debug)]
    #[mesh(package = "nvme_driver")]
    pub struct NvmeDriverWorkerSavedState {
        /// Admin queue state.
        #[mesh(1)]
        pub admin: Option<QueuePairSavedState>,
        /// IO queue states.
        #[mesh(2)]
        pub io: Vec<IoQueueSavedState>,
        /// Queue size as determined by CAP.MQES.
        #[mesh(3)]
        pub qsize: u16,
        /// Max number of IO queue pairs.
        #[mesh(4)]
        pub max_io_queues: u16,
        /// Whether to allow lazy restore of IO queues that had no pending commands at the time of save.
        #[mesh(5)]
        pub allow_lazy_restore: Option<bool>,
        /// The controller had failed and could not be recovered by a reset.
        /// On restore, it is reset again.
        #[mesh(6)]
        pub controller_failed: bool,
    }

    /// Save/restore state for QueuePair.
    #[derive(Protobuf, Clone, Debug)]
    #[mesh(package = "nvme_driver")]
    pub struct QueuePairSavedState {
        /// Allocated memory size in bytes.
        #[mesh(1)]
        pub mem_len: usize,
        /// First PFN of the physically contiguous block.
        #[mesh(2)]
        pub base_pfn: u64,
        /// Queue ID used when creating the pair
        /// (SQ and CQ IDs are using same number).
        #[mesh(3)]
        pub qid: u16,
        /// Submission queue entries.
        #[mesh(4)]
        pub sq_entries: u16,
        /// Completion queue entries.
        #[mesh(5)]
        pub cq_entries: u16,
        /// QueueHandler task data.
        #[mesh(6)]
        pub handler_data: QueueHandlerSavedState,
    }

    /// Save/restore state for IoQueue.
    #[derive(Protobuf, Clone, Debug)]
    #[mesh(package = "nvme_driver")]
    pub struct IoQueueSavedState {
        #[mesh(1)]
        /// Which CPU handles requests.
        pub cpu: u32,
        #[mesh(2)]
        /// Interrupt vector (MSI-X)
        pub iv: u32,
        #[mesh(3)]
        pub queue_data: QueuePairSavedState,
        #[mesh(4)]
        /// When `true`, the queue has not yet been affinitized to its cpu.
        pub unmapped: bool,
    }

    /// Save/restore state for QueueHandler task.
    #[derive(Protobuf, Clone, Debug)]
    #[mesh(package = "nvme_driver")]
    pub struct QueueHandlerSavedState {
        #[mesh(1)]
        pub sq_state: SubmissionQueueSavedState,
        #[mesh(2)]
        pub cq_state: CompletionQueueSavedState,
        #[mesh(3)]
        pub pending_cmds: PendingCommandsSavedState,
        #[mesh(4)]
        pub aer_handler: Option<AerHandlerSavedState>,
    }

    /// Snapshot of submission queue metadata captured during save.
    #[derive(Protobuf, Clone, Debug)]
    #[mesh(package = "nvme_driver")]
    pub struct SubmissionQueueSavedState {
        #[mesh(1)]
        pub sqid: u16,
        #[mesh(2)]
        pub head: u32,
        #[mesh(3)]
        pub tail: u32,
        #[mesh(4)]
        pub committed_tail: u32,
        #[mesh(5)]
        pub len: u32,
    }

    /// Snapshot of completion queue metadata captured during save.
    #[derive(Protobuf, Clone, Debug)]
    #[mesh(package = "nvme_driver")]
    pub struct CompletionQueueSavedState {
        #[mesh(1)]
        pub cqid: u16,
        #[mesh(2)]
        pub head: u32,
        #[mesh(3)]
        pub committed_head: u32,
        #[mesh(4)]
        pub len: u32,
        #[mesh(5)]
        /// NVMe completion tag.
        pub phase: bool,
    }

    /// Pending command entry captured from a queue handler.
    #[derive(Protobuf, Clone, Debug)]
    #[mesh(package = "nvme_driver")]
    pub struct PendingCommandSavedState {
        #[mesh(1, encoding = "mesh::payload::encoding::ZeroCopyEncoding")]
        pub command: spec::Command,
    }

    /// Collection of pending commands indexed by CID.
    #[derive(Protobuf, Clone, Debug)]
    #[mesh(package = "nvme_driver")]
    pub struct PendingCommandsSavedState {
        #[mesh(1)]
        pub commands: Vec<PendingCommandSavedState>,
        #[mesh(2)]
        pub next_cid_high_bits: u16,
        #[mesh(3)]
        pub cid_key_bits: u32,
    }

    /// NVMe namespace data.
    #[derive(Protobuf, Clone, Debug)]
    #[mesh(package = "nvme_driver")]
    pub struct SavedNamespaceData {
        #[mesh(1)]
        pub nsid: u32,
        #[mesh(2, encoding = "mesh::payload::encoding::ZeroCopyEncoding")]
        pub identify_ns: nvme_spec::nvm::IdentifyNamespace,
    }

    /// Saved Async Event Request handler metadata.
    #[derive(Clone, Debug, Protobuf)]
    #[mesh(package = "nvme_driver")]
    pub struct AerHandlerSavedState {
        #[mesh(1)]
        pub last_aen: Option<u32>,
        #[mesh(2)]
        pub await_aen_cid: Option<u16>,
        /// A controller reset was requested and had not run yet.
        #[mesh(3)]
        pub reset_pending: bool,
    }
}

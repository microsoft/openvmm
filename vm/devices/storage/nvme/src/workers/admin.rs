// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Admin queue handler.

use super::IoQueueEntrySizes;
use super::MAX_DATA_TRANSFER_SIZE;
use super::io::IoHandler;
use super::io::IoState;
use crate::BROADCAST_NSID;
use crate::DOORBELL_STRIDE_BITS;
use crate::MAX_NSID;
use crate::MAX_QES;
use crate::NVME_VERSION;
use crate::PAGE_MASK;
use crate::PAGE_SIZE;
use crate::VENDOR_ID;
use crate::error::CommandResult;
use crate::error::NvmeError;
use crate::namespace::Namespace;
use crate::prp::PrpRange;
use crate::queue::CompletionQueue;
use crate::queue::DoorbellMemory;
use crate::queue::QueueError;
use crate::queue::SubmissionQueue;
use crate::spec;
use disk_backend::Disk;
use futures::FutureExt;
use futures::SinkExt;
use futures::StreamExt;
use futures::future::join;
use futures::future::join_all;
use futures_concurrency::future::Race;
use guestmem::GuestMemory;
use guid::Guid;
use inspect::Inspect;
use pal_async::task::Spawn;
use pal_async::task::Task;
use parking_lot::Mutex;
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::collections::btree_map;
use std::future::Future;
use std::future::pending;
use std::future::poll_fn;
use std::io::Cursor;
use std::io::Write;
use std::pin::Pin;
use std::sync::Arc;
use task_control::AsyncRun;
use task_control::Cancelled;
use task_control::InspectTask;
use task_control::StopTask;
use task_control::TaskControl;
use thiserror::Error;
use vmcore::interrupt::Interrupt;
use vmcore::vm_task::VmTaskDriver;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

const IOSQES: u8 = 6;
const IOCQES: u8 = 4;
const MAX_ASYNC_EVENT_REQUESTS: u8 = 4; // minimum recommended by spec
const ERROR_LOG_PAGE_ENTRIES: u8 = 1;

/// Panic message for an admin CQ write that finds the queue full.
///
/// Every admin CQ write has a free slot: `next_event` waits for one before it
/// takes an event, and only the admin task writes the admin CQ. A full queue
/// would mean dropping the completion, which NVMe Base 2.1 section 3.3.1.2.1
/// does not allow ("the controller shall not post status to that Completion
/// Queue until slots become available").
const ADMIN_CQ_SLOT_RESERVED: &str =
    "admin completion queue full despite the slot next_event reserved";

#[derive(Inspect)]
pub struct AdminConfig {
    #[inspect(skip)]
    pub driver_source: VmTaskDriverSource,
    #[inspect(skip)]
    pub mem: GuestMemory,
    #[inspect(skip)]
    pub interrupts: Vec<Interrupt>,
    #[inspect(skip)]
    pub doorbells: Arc<RwLock<DoorbellMemory>>,
    #[inspect(display)]
    pub subsystem_id: Guid,
    pub max_sqs: u16,
    pub max_cqs: u16,
    pub qe_sizes: Arc<Mutex<IoQueueEntrySizes>>,
}

#[derive(Inspect)]
pub struct AdminHandler {
    driver: VmTaskDriver,
    config: AdminConfig,
    #[inspect(iter_by_key)]
    namespaces: BTreeMap<u32, Arc<Namespace>>,
}

#[derive(Inspect)]
pub struct AdminState {
    admin_sq: SubmissionQueue,
    admin_cq: CompletionQueue,
    #[inspect(with = "|x| inspect::iter_by_index(x).map_key(|x| x + 1)")]
    io_sqs: Vec<Option<IoSq>>,
    #[inspect(with = "|x| inspect::iter_by_index(x).map_key(|x| x + 1)")]
    io_cqs: Vec<IoCq>,
    #[inspect(skip)]
    sq_delete_response: mesh::Receiver<u16>,
    #[inspect(iter_by_index)]
    asynchronous_event_requests: Vec<u16>,
    #[inspect(
        rename = "namespaces",
        with = "|x| inspect::iter_by_key(x.iter().map(|v| (v, ChangedNamespace { changed: true })))"
    )]
    changed_namespaces: Vec<u32>,
    notified_changed_namespaces: bool,
    /// Asynchronous Event Configuration (Set Features FID 0x0B / CDW11),
    /// stored verbatim and echoed back via Get Features. The NVMe Base
    /// specification lists this Feature as mandatory for I/O controllers
    /// (Base 2.0c section 3.1.2.1.1 / Base 2.3 section 3.1.3.6, "Feature
    /// Support Requirements"). Each bit in CDW11 enables a class of
    /// asynchronous event notification (refer to
    /// [`spec::Cdw11FeatureAsyncEventConfig`]). Initiators that strictly
    /// follow the spec may refuse to allocate any Asynchronous Event
    /// Request resources when the Set Features command for this Feature
    /// is rejected, which breaks AEN delivery (including the
    /// changed-namespace AEN that drives namespace hot-add notification).
    ///
    /// Defaults to all bits set so that any AEN class the controller
    /// chooses to fire is enabled until the host explicitly narrows the
    /// mask via Set Features.
    async_event_config: u32,
    #[inspect(skip)]
    recv_changed_namespace: futures::channel::mpsc::Receiver<u32>,
    #[inspect(skip)]
    send_changed_namespace: futures::channel::mpsc::Sender<u32>,
    #[inspect(skip)]
    poll_namespace_change: BTreeMap<u32, Task<()>>,
    features: FeatureState,
    /// An admin command whose backend query has not answered yet. Only a
    /// Get Features of Reservation Persistence gets here
    /// (`handle_get_features`). The run loop completes it before it takes
    /// the next admin event, so admin commands keep their order.
    ///
    /// The command and its query live here, not in the run loop, so the
    /// query can be awaited under `until_stopped`: a stop (a VM stop, an
    /// inspect, `update_with`) leaves both in place, and the next run polls
    /// the same query. Awaiting the backend outside `until_stopped`, as the
    /// other handlers await, would make the stop wait for the disk. A query
    /// rebuilt on each run would be dropped by every inspect of a running VM
    /// (`TaskControl` stops and restarts the task for it), so a slow backend
    /// would never answer, and each restart would ask it again.
    ///
    /// A controller reset waits for its query in [`AdminState::drain`] and
    /// discards the answer.
    #[inspect(
        rename = "held_command_cid",
        with = "|x| x.as_ref().map(|h| h.command.cdw0.cid())"
    )]
    held_command: Option<HeldCommand>,
}

/// An admin command held in [`AdminState`] with the backend query that
/// answers it.
struct HeldCommand {
    command: spec::Command,
    /// Built once, when the command is taken; see `AdminState::held_command`.
    /// Owns the command and the namespace it reads, so it outlives the run
    /// that built it, and a namespace removed meanwhile stays alive in it.
    query: Pin<Box<dyn Future<Output = CommandResult> + Send>>,
}

/// Stored configuration for the mandatory Set/Get Features that the controller
/// accepts and echoes back but does not otherwise act upon. Storing and echoing
/// these values satisfies the NVMe Base 2.3 §3.1.3.6 (Figure 32) requirement
/// that an I/O controller accept every mandatory feature.
#[derive(Inspect)]
struct FeatureState {
    #[inspect(hex)]
    arbitration: u32,
    #[inspect(hex)]
    power_management: u32,
    #[inspect(hex)]
    error_recovery: u32,
    #[inspect(hex)]
    interrupt_coalescing: u32,
    /// Coalescing Disable bit per interrupt vector, indexed by interrupt vector.
    #[inspect(iter_by_index)]
    interrupt_vector_coalescing_disable: Vec<bool>,
}

impl FeatureState {
    fn new(num_interrupt_vectors: usize) -> Self {
        Self {
            arbitration: 0,
            power_management: 0,
            error_recovery: 0,
            interrupt_coalescing: 0,
            interrupt_vector_coalescing_disable: vec![false; num_interrupt_vectors],
        }
    }
}

/// The Temperature Threshold value reported for the requested threshold type.
///
/// The emulator models no temperature sensors, so thresholds never trip and no
/// state needs to be stored: Set Features is accepted and ignored, and Get
/// Features always reports the reset defaults — an over-temperature threshold
/// of the maximum (effectively disabled) and an under-temperature threshold of
/// zero.
fn default_temperature_threshold(thsel: u8) -> u16 {
    if thsel == 0 { 0xffff } else { 0x0000 }
}

#[derive(Inspect)]
struct ChangedNamespace {
    changed: bool,
}

#[derive(Inspect)]
struct IoSq {
    pending_delete_cid: Option<u16>,
    sq_idx: usize,
    cqid: u16,
}

#[derive(Inspect)]
struct IoCq {
    driver: VmTaskDriver,
    #[inspect(flatten)]
    task: TaskControl<IoHandler, IoState>,
}

impl AdminState {
    pub fn new(handler: &AdminHandler, asq: u64, asqs: u16, acq: u64, acqs: u16) -> Self {
        // Start polling for namespace changes. Use a bounded channel to avoid
        // unbounded memory allocation when the queue is stuck.
        #[expect(clippy::disallowed_methods)] // TODO
        let (send_changed_namespace, recv_changed_namespace) = futures::channel::mpsc::channel(256);
        let poll_namespace_change = handler
            .namespaces
            .iter()
            .map(|(&nsid, namespace)| {
                (
                    nsid,
                    spawn_namespace_notifier(
                        &handler.driver,
                        nsid,
                        namespace.clone(),
                        send_changed_namespace.clone(),
                    ),
                )
            })
            .collect();

        let admin_cq = CompletionQueue::new(
            handler.config.doorbells.clone(),
            1,
            handler.config.mem.clone(),
            Some(handler.config.interrupts[0].clone()),
            acq,
            acqs,
        );
        let mut state = Self {
            admin_sq: SubmissionQueue::new(&admin_cq, 0, asq, asqs),
            admin_cq,
            io_sqs: Vec::new(),
            io_cqs: Vec::new(),
            sq_delete_response: Default::default(),
            asynchronous_event_requests: Vec::new(),
            changed_namespaces: Vec::new(),
            notified_changed_namespaces: false,
            async_event_config: u32::MAX,
            recv_changed_namespace,
            send_changed_namespace,
            poll_namespace_change,
            features: FeatureState::new(handler.config.interrupts.len()),
            held_command: None,
        };
        state.set_max_queues(handler, handler.config.max_sqs, handler.config.max_cqs);
        state
    }

    /// Stops all I/O workers, then drains their pending I/O and a held admin
    /// query concurrently, discarding the query's result.
    ///
    /// This future may be dropped and reissued.
    pub async fn drain(&mut self) {
        let Self {
            io_cqs,
            held_command,
            ..
        } = self;
        for cq in io_cqs.iter_mut() {
            cq.task.stop().await;
        }
        // I/O on one queue can hold a backend lock needed by another queue,
        // and a held query can hold backend buffers that I/O needs (DMA pool
        // pages with `NvmeDisk`), so none of them waits for another.
        let io = join_all(
            io_cqs
                .iter_mut()
                .filter_map(|cq| cq.task.state_mut())
                .map(IoState::drain),
        );
        let query = async {
            // The backend may still own buffers for the query, so it runs to
            // the end instead of being dropped. It is cleared as soon as it
            // finishes, so a reissued drain does not poll it again.
            if let Some(held) = held_command.as_mut() {
                let _ = (&mut held.query).await;
                *held_command = None;
            }
        };
        join(io, query).await;
        for cq in io_cqs.iter_mut() {
            if cq.task.has_state() {
                cq.task.remove();
            }
        }
    }

    /// Stops every I/O queue task without waiting for its in-flight
    /// commands. They are futures in the task's state, not in its run loop,
    /// so `resume` runs them on. The admin task must already be stopped.
    ///
    /// A failed task has already ended, and its in-flight commands are not
    /// polled again, as on a running VM.
    pub async fn stop_io(&mut self) {
        for cq in &mut self.io_cqs {
            cq.task.stop().await;
        }
    }

    /// Restarts every I/O queue task that has a queue. Starting a failed
    /// task is a no-op.
    pub fn resume(&mut self) {
        for cq in &mut self.io_cqs {
            if cq.task.has_state() {
                cq.task.start();
            }
        }
    }

    pub async fn stop_namespace_notifiers(&mut self) {
        for task in std::mem::take(&mut self.poll_namespace_change).into_values() {
            task.cancel().await;
        }
    }

    /// Caller must ensure that no queues are active.
    fn set_max_queues(&mut self, handler: &AdminHandler, num_sqs: u16, num_cqs: u16) {
        self.io_sqs.truncate(num_sqs.into());
        self.io_sqs.resize_with(num_sqs.into(), || None);
        self.io_cqs.resize_with(num_cqs.into(), || {
            // This driver doesn't explicitly do any IO (that's handled by
            // the storage backends), so the target VP doesn't matter. But
            // set it anyway as a hint to the backend that this queue needs
            // its own thread.
            let driver = handler
                .config
                .driver_source
                .builder()
                .run_on_target(false)
                .target_vp(0)
                .build("nvme");

            IoCq {
                driver,
                task: TaskControl::new(IoHandler::new(
                    handler.config.mem.clone(),
                    self.sq_delete_response.sender(),
                )),
            }
        });
    }

    fn add_changed_namespace(&mut self, nsid: u32) {
        if let Err(i) = self.changed_namespaces.binary_search(&nsid) {
            self.changed_namespaces.insert(i, nsid);
        }
    }

    async fn add_namespace(
        &mut self,
        driver: &VmTaskDriver,
        nsid: u32,
        namespace: &Arc<Namespace>,
    ) {
        // Update the IO queues.
        for cq in &mut self.io_cqs {
            let io_running = cq.task.stop().await;
            if let Some(io_state) = cq.task.state_mut() {
                io_state.add_namespace(nsid, namespace.clone());
            }
            if io_running {
                cq.task.start();
            }
        }

        // Start polling.
        let old = self.poll_namespace_change.insert(
            nsid,
            spawn_namespace_notifier(
                driver,
                nsid,
                namespace.clone(),
                self.send_changed_namespace.clone(),
            ),
        );
        assert!(old.is_none());

        // Notify the guest driver of the change.
        self.add_changed_namespace(nsid);
    }

    async fn remove_namespace(&mut self, nsid: u32) {
        // Update the IO queues.
        for cq in &mut self.io_cqs {
            let io_running = cq.task.stop().await;
            if let Some(io_state) = cq.task.state_mut() {
                io_state.remove_namespace(nsid);
            }
            if io_running {
                cq.task.start();
            }
        }

        // Stop polling.
        self.poll_namespace_change
            .remove(&nsid)
            .unwrap()
            .cancel()
            .await;

        // Notify the guest driver of the change.
        self.add_changed_namespace(nsid);
    }

    /// Completes `held_command`: waits for room in the admin CQ, waits for
    /// the backend's answer, and posts it, each await under `until_stopped`.
    /// The answer is posted in the same synchronous step that drops the held
    /// command, so the command completes exactly once.
    ///
    /// The CQ wait returns at once today, because `next_event` took the
    /// command only with room for its completion and only this task writes
    /// the admin CQ. It is kept so this path does not depend on that:
    /// `post_admin_completion` panics on a full CQ.
    ///
    /// The outer error is a stop; the inner one is a queue error that fails
    /// the admin task.
    async fn complete_held_command(
        &mut self,
        stop: &mut StopTask<'_>,
    ) -> Result<Result<(), QueueError>, Cancelled> {
        if let Err(err) = stop
            .until_stopped(poll_fn(|cx| self.admin_cq.poll_ready(cx)))
            .await?
        {
            return Ok(Err(err));
        }
        let held = self.held_command.as_mut().expect("caller checked");
        let result = stop.until_stopped(&mut held.query).await?;
        let cid = held.command.cdw0.cid();
        self.held_command = None;
        Ok(post_admin_completion(self, cid, result))
    }
}

/// The completion for an admin command that failed, logged as every admin
/// command error is.
fn command_error(command: &spec::Command, err: NvmeError) -> CommandResult {
    tracelimit::warn_ratelimited!(
        error = &err as &dyn std::error::Error,
        cid = command.cdw0.cid(),
        opcode = ?spec::AdminOpcode(command.cdw0.opcode()),
        "command error"
    );
    err.into()
}

/// Posts `result` for admin command `cid` on the admin CQ.
///
/// SQHD is read at the post. For a held command that is still the head just
/// past it, because the run loop takes no further admin SQ entry until the
/// held one is posted.
fn post_admin_completion(
    state: &mut AdminState,
    cid: u16,
    result: CommandResult,
) -> Result<(), QueueError> {
    let completion = spec::Completion {
        dw0: result.dw[0],
        dw1: result.dw[1],
        sqid: 0,
        sqhd: state.admin_sq.sqhd(),
        status: result.completion_status(),
        cid,
    };
    let posted = state.admin_cq.write(completion)?;
    assert!(posted, "{ADMIN_CQ_SLOT_RESERVED}");
    Ok(())
}

fn spawn_namespace_notifier(
    driver: &VmTaskDriver,
    nsid: u32,
    namespace: Arc<Namespace>,
    mut send_changed_namespace: futures::channel::mpsc::Sender<u32>,
) -> Task<()> {
    driver.spawn("wait_resize", async move {
        let mut counter = None;
        loop {
            counter = Some(namespace.wait_change(counter).await);
            tracing::info!(nsid, "namespace changed");
            if send_changed_namespace.send(nsid).await.is_err() {
                break;
            }
        }
    })
}

#[derive(Debug, Error)]
#[error("invalid queue identifier {qid}")]
struct InvalidQueueIdentifier {
    qid: u16,
    #[source]
    reason: InvalidQueueIdentifierReason,
}

#[derive(Debug, Error)]
enum InvalidQueueIdentifierReason {
    #[error("queue id is out of bounds")]
    Oob,
    #[error("queue id is in use")]
    InUse,
    #[error("queue id is not in use")]
    NotInUse,
}

impl From<InvalidQueueIdentifier> for NvmeError {
    fn from(err: InvalidQueueIdentifier) -> Self {
        Self::new(spec::Status::INVALID_QUEUE_IDENTIFIER, err)
    }
}

enum Event {
    Command(Result<spec::Command, QueueError>),
    SqDeleteComplete(u16),
    NamespaceChange(u32),
}

/// Error returned when a namespace cannot be added.
#[derive(Debug, Error)]
pub enum AddNamespaceError {
    /// A namespace with this ID already exists.
    #[error("namespace id conflict for {0}")]
    Conflict(u32),
    /// The namespace ID is outside the valid range supported by the
    /// subsystem (see the `NN` field of Identify Controller).
    #[error("namespace id {0} is out of range (must be 1..={MAX_NSID})")]
    OutOfRange(u32),
    /// The namespace RPC did not complete.
    #[error("NVMe controller is no longer available")]
    ControllerStopped(#[source] mesh::rpc::RpcError),
}

impl AdminHandler {
    pub fn new(driver: VmTaskDriver, config: AdminConfig) -> Self {
        Self {
            driver,
            config,
            namespaces: Default::default(),
        }
    }

    pub async fn add_namespace(
        &mut self,
        state: Option<&mut AdminState>,
        nsid: u32,
        disk: Disk,
    ) -> Result<(), AddNamespaceError> {
        if nsid == 0 || nsid > MAX_NSID {
            return Err(AddNamespaceError::OutOfRange(nsid));
        }
        let namespace = &*match self.namespaces.entry(nsid) {
            btree_map::Entry::Vacant(entry) => entry.insert(Arc::new(Namespace::new(
                self.config.mem.clone(),
                nsid,
                disk,
            ))),
            btree_map::Entry::Occupied(_) => return Err(AddNamespaceError::Conflict(nsid)),
        };

        if let Some(state) = state {
            state.add_namespace(&self.driver, nsid, namespace).await;
        }

        Ok(())
    }

    pub async fn remove_namespace(&mut self, state: Option<&mut AdminState>, nsid: u32) -> bool {
        if self.namespaces.remove(&nsid).is_none() {
            return false;
        }

        if let Some(state) = state {
            state.remove_namespace(nsid).await;
        }

        true
    }

    async fn next_event(&mut self, state: &mut AdminState) -> Result<Event, QueueError> {
        let event = loop {
            // Wait for there to be room for a completion for the next
            // command or the completed sq deletion.
            poll_fn(|cx| state.admin_cq.poll_ready(cx)).await?;

            // Fire the changed-namespace AEN only when the host has
            // enabled the Attached Namespace Attribute Notices class via
            // Set Features 0Bh (NVMe Base 2.0c section 5.21.1.11 /
            // Base 2.3 section 5.2.26.1.5, CDW11 bit 8). Per spec,
            // "If this bit is cleared to '0', then the controller shall
            // not send the Attached Namespace Attribute Changed
            // asynchronous event to the host." The mask defaults to all
            // bits set, so this only suppresses delivery when the host
            // has explicitly opted out via Set Features.
            let ns_aen_enabled = spec::Cdw11FeatureAsyncEventConfig::from(state.async_event_config)
                .namespace_attribute_notices();

            if !state.changed_namespaces.is_empty()
                && !state.notified_changed_namespaces
                && ns_aen_enabled
            {
                if let Some(cid) = state.asynchronous_event_requests.pop() {
                    let posted = state.admin_cq.write(
                        spec::Completion {
                            dw0: spec::AsynchronousEventRequestDw0::new()
                                .with_event_type(spec::AsynchronousEventType::NOTICE.0)
                                .with_log_page_identifier(spec::LogPageIdentifier::CHANGED_NAMESPACE_LIST.0)
                                .with_information(spec::AsynchronousEventInformationNotice::NAMESPACE_ATTRIBUTE_CHANGED.0)
                                .into(),
                            dw1: 0,
                            sqhd: state.admin_sq.sqhd(),
                            sqid: 0,
                            cid,
                            status: spec::CompletionStatus::new(),
                        },
                    )?;
                    assert!(posted, "{ADMIN_CQ_SLOT_RESERVED}");

                    state.notified_changed_namespaces = true;
                    continue;
                }
            }

            let next_command = poll_fn(|cx| state.admin_sq.poll_next(cx)).map(Event::Command);
            let sq_delete_complete = async {
                let Some(sqid) = state.sq_delete_response.next().await else {
                    pending().await
                };
                Event::SqDeleteComplete(sqid)
            };
            let changed_namespace = async {
                let Some(nsid) = state.recv_changed_namespace.next().await else {
                    pending().await
                };
                Event::NamespaceChange(nsid)
            };

            break (next_command, sq_delete_complete, changed_namespace)
                .race()
                .await;
        };
        Ok(event)
    }

    /// Handles one admin event to its end.
    ///
    /// Runs outside `until_stopped`, so a stop of the admin task waits for it
    /// to return, and no handler here may await the disk. The awaits left
    /// are each an I/O task's `TaskControl::stop` (create and delete SQ,
    /// delete CQ), which returns once that task's run loop sees the stop, and
    /// Doorbell Buffer Config, which awaits nothing. The one command that
    /// needs the backend is held instead; see `AdminState::held_command`.
    async fn process_event(
        &mut self,
        state: &mut AdminState,
        event: Result<Event, QueueError>,
    ) -> Result<(), QueueError> {
        let (cid, result) = match event? {
            Event::Command(command) => {
                let command = command?;
                let opcode = spec::AdminOpcode(command.cdw0.opcode());

                tracing::trace!(?opcode, ?command, "command");

                let result = match opcode {
                    // Identify Controller reports no fused operations (FUSES is
                    // 0), and admin commands over PCIe always use PRPs (NVMe
                    // Base 2.1 Figure 91), so any other FUSE or PSDT value is
                    // unsupported.
                    _ if command.cdw0.fuse() != 0 || command.cdw0.psdt() != 0 => Err(
                        NvmeError::do_not_retry(spec::Status::INVALID_FIELD_IN_COMMAND),
                    ),
                    spec::AdminOpcode::IDENTIFY => self
                        .handle_identify(state, &command)
                        .map(|()| Some(Default::default())),
                    spec::AdminOpcode::GET_FEATURES => self.handle_get_features(state, &command),
                    spec::AdminOpcode::SET_FEATURES => {
                        self.handle_set_features(state, &command).map(Some)
                    }
                    spec::AdminOpcode::CREATE_IO_COMPLETION_QUEUE => self
                        .handle_create_io_completion_queue(state, &command)
                        .map(|()| Some(Default::default())),
                    spec::AdminOpcode::CREATE_IO_SUBMISSION_QUEUE => self
                        .handle_create_io_submission_queue(state, &command)
                        .await
                        .map(|()| Some(Default::default())),
                    spec::AdminOpcode::DELETE_IO_COMPLETION_QUEUE => self
                        .handle_delete_io_completion_queue(state, &command)
                        .await
                        .map(|()| Some(Default::default())),
                    spec::AdminOpcode::DELETE_IO_SUBMISSION_QUEUE => {
                        self.handle_delete_io_submission_queue(state, &command)
                            .await
                    }
                    spec::AdminOpcode::ASYNCHRONOUS_EVENT_REQUEST => {
                        self.handle_asynchronous_event_request(state, &command)
                    }
                    spec::AdminOpcode::ABORT => self.handle_abort(),
                    spec::AdminOpcode::GET_LOG_PAGE => self
                        .handle_get_log_page(state, &command)
                        .map(|()| Some(Default::default())),
                    spec::AdminOpcode::DOORBELL_BUFFER_CONFIG
                        if self.supports_shadow_doorbells(state) =>
                    {
                        self.handle_doorbell_buffer_config(state, &command)
                            .await
                            .map(|()| Some(Default::default()))
                    }
                    opcode => {
                        tracelimit::warn_ratelimited!(?opcode, "unsupported opcode");
                        Err(spec::Status::INVALID_COMMAND_OPCODE.into())
                    }
                };

                let result = match result {
                    Ok(Some(cr)) => cr,
                    Ok(None) => return Ok(()),
                    Err(err) => command_error(&command, err),
                };

                (command.cdw0.cid(), result)
            }
            Event::SqDeleteComplete(sqid) => {
                let sq = state.io_sqs[sqid as usize - 1].take().unwrap();
                let cid = sq.pending_delete_cid.unwrap();
                (cid, Default::default())
            }
            Event::NamespaceChange(nsid) => {
                state.add_changed_namespace(nsid);
                return Ok(());
            }
        };

        post_admin_completion(state, cid, result)
    }

    fn handle_identify(
        &mut self,
        state: &AdminState,
        command: &spec::Command,
    ) -> Result<(), NvmeError> {
        let cdw10: spec::Cdw10Identify = command.cdw10.into();
        // All identify results are 4096 bytes.
        let mut buf = [0u64; 512];
        let buf = buf.as_mut_bytes();
        match spec::Cns(cdw10.cns()) {
            spec::Cns::CONTROLLER => {
                let id = spec::IdentifyController::mut_from_prefix(buf).unwrap().0; // TODO: zerocopy: from-prefix (mut_from_prefix): use-rest-of-range (https://github.com/microsoft/openvmm/issues/759)
                *id = self.identify_controller(state);

                write!(
                    Cursor::new(&mut id.subnqn[..]),
                    "nqn.2014-08.org.nvmexpress:uuid:{}",
                    self.config.subsystem_id
                )
                .unwrap();
            }
            spec::Cns::ACTIVE_NAMESPACES => {
                if command.nsid >= 0xfffffffe {
                    return Err(spec::Status::INVALID_NAMESPACE_OR_FORMAT.into());
                }
                let nsids = <[u32]>::mut_from_bytes(buf).unwrap();
                for (ns, nsid) in self
                    .namespaces
                    .keys()
                    .filter(|&ns| *ns > command.nsid)
                    .zip(nsids)
                {
                    *nsid = *ns;
                }
            }
            spec::Cns::NAMESPACE => {
                if command.nsid == 0 || command.nsid > MAX_NSID {
                    return Err(spec::Status::INVALID_NAMESPACE_OR_FORMAT.into());
                }
                if let Some(ns) = self.namespaces.get(&command.nsid) {
                    ns.identify(buf);
                } else {
                    // Valid but inactive namespace: return a zero-filled
                    // structure (the buffer is already zeroed).
                    tracing::trace!(nsid = command.nsid, "inactive namespace id");
                }
            }
            spec::Cns::DESCRIPTOR_NAMESPACE => {
                if command.nsid == 0 || command.nsid > MAX_NSID {
                    return Err(spec::Status::INVALID_NAMESPACE_OR_FORMAT.into());
                }
                if let Some(ns) = self.namespaces.get(&command.nsid) {
                    ns.namespace_id_descriptor(buf);
                } else {
                    // Valid but inactive namespace: return a zero-filled
                    // structure (the buffer is already zeroed).
                    tracing::trace!(nsid = command.nsid, "inactive namespace id");
                }
            }
            spec::Cns::SPECIFIC_CONTROLLER_IO_COMMAND_SET => {
                // CSI is in Command Dword 11, bits 31:24. Only the NVM command
                // set (CSI 0h) is supported, and it defines no I/O Command Set
                // specific Identify Controller data structure, so return a
                // zero-filled structure per NVMe Base 2.3 section 5.2.13.2.6.
                // Any other command set is unsupported.
                let csi = (command.cdw11 >> 24) as u8;
                if csi != 0 {
                    return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
                }
                // The buffer is already zero-filled; fall through to write it
                // back to the host.
            }
            cns => {
                tracelimit::warn_ratelimited!(?cns, "unsupported cns");
                return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
            }
        };
        PrpRange::parse(&self.config.mem, buf.len(), command.dptr)?.write(&self.config.mem, buf)?;
        Ok(())
    }

    fn identify_controller(&self, state: &AdminState) -> spec::IdentifyController {
        spec::IdentifyController {
            vid: VENDOR_ID,
            ssvid: VENDOR_ID,
            mdts: (MAX_DATA_TRANSFER_SIZE / PAGE_SIZE).trailing_zeros() as u8,
            ver: NVME_VERSION,
            rtd3r: 400000,
            rtd3e: 400000,
            sqes: spec::QueueEntrySize::new()
                .with_min(IOSQES)
                .with_max(IOSQES),
            cqes: spec::QueueEntrySize::new()
                .with_min(IOCQES)
                .with_max(IOCQES),
            frmw: spec::FirmwareUpdates::new().with_ffsro(true).with_nofs(1),
            nn: MAX_NSID,
            ieee: [0x74, 0xe2, 0x8c], // Microsoft
            fr: (*b"v1.00000").into(),
            mn: (*b"MSFT NVMe Accelerator v1.0              ").into(),
            sn: (*b"SN: 000001          ").into(),
            aerl: MAX_ASYNC_EVENT_REQUESTS - 1,
            elpe: ERROR_LOG_PAGE_ENTRIES - 1,
            oaes: spec::Oaes::new().with_namespace_attribute(true),
            oncs: spec::Oncs::new()
                .with_dataset_management(true)
                // Namespaces still have to opt in individually via `rescap`.
                .with_reservations(true),
            vwc: spec::VolatileWriteCache::new()
                .with_present(true)
                .with_broadcast_flush_behavior(spec::BroadcastFlushBehavior::NOT_SUPPORTED.0),
            cntrltype: spec::ControllerType::IO_CONTROLLER,
            oacs: spec::OptionalAdminCommandSupport::new()
                .with_doorbell_buffer_config(self.supports_shadow_doorbells(state)),
            ..FromZeros::new_zeroed()
        }
    }

    fn handle_set_features(
        &mut self,
        state: &mut AdminState,
        command: &spec::Command,
    ) -> Result<CommandResult, NvmeError> {
        let cdw10: spec::Cdw10SetFeatures = command.cdw10.into();
        let mut dw = [0; 2];
        // This controller does not support saving feature values across power
        // cycles or resets (Identify Controller ONCS.SSFS is 0), so a request
        // to save a feature value must be rejected rather than silently applied
        // for the current power cycle only.
        if cdw10.save() {
            return Err(spec::Status::FEATURE_IDENTIFIER_NOT_SAVEABLE.into());
        }
        match spec::Feature(cdw10.fid()) {
            spec::Feature::NUMBER_OF_QUEUES => {
                if state.io_sqs.iter().any(|sq| sq.is_some())
                    || state.io_cqs.iter().any(|cq| cq.task.has_state())
                {
                    return Err(spec::Status::COMMAND_SEQUENCE_ERROR.into());
                }
                let cdw11: spec::Cdw11FeatureNumberOfQueues = command.cdw11.into();
                if cdw11.ncq_z() == u16::MAX || cdw11.nsq_z() == u16::MAX {
                    return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
                }
                let num_sqs = (cdw11.nsq_z() + 1).min(self.config.max_sqs);
                let num_cqs = (cdw11.ncq_z() + 1).min(self.config.max_cqs);
                state.set_max_queues(self, num_sqs, num_cqs);

                dw[0] = spec::Cdw11FeatureNumberOfQueues::new()
                    .with_ncq_z(num_cqs - 1)
                    .with_nsq_z(num_sqs - 1)
                    .into();
            }
            spec::Feature::VOLATILE_WRITE_CACHE => {
                let cdw11 = spec::Cdw11FeatureVolatileWriteCache::from(command.cdw11);
                if !cdw11.wce() {
                    tracelimit::warn_ratelimited!(
                        "ignoring unsupported attempt to disable write cache"
                    );
                }
            }
            spec::Feature::ASYNC_EVENT_CONFIG => {
                // The Asynchronous Event Configuration feature is mandatory
                // for I/O controllers per the NVMe Base specification's
                // Feature Support Requirements table (Base 2.0c section
                // 3.1.2.1.1 / Base 2.3 section 3.1.3.6). The host sets bits
                // in CDW11 to enable each class of asynchronous event
                // notification. We store the value verbatim; Get Features
                // echoes it back, and the AEN dispatch loop consults the
                // relevant bits before firing each notification class.
                state.async_event_config = command.cdw11;
            }
            spec::Feature::ARBITRATION => {
                state.features.arbitration = command.cdw11;
            }
            spec::Feature::POWER_MANAGEMENT => {
                let cdw11 = spec::Cdw11FeaturePowerManagement::from(command.cdw11);
                // Only power state 0 is supported (NPSS is 0 in the Identify
                // Controller data structure, i.e. one power state).
                if cdw11.ps() != 0 {
                    return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
                }
                state.features.power_management = command.cdw11;
            }
            spec::Feature::TEMPERATURE_THRESHOLD => {
                let cdw11 = spec::Cdw11FeatureTemperatureThreshold::from(command.cdw11);
                // Only over- and under-temperature thresholds are defined.
                if cdw11.thsel() > 1 {
                    return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
                }
                // Accepted and ignored: the emulator models no temperature.
            }
            spec::Feature::ERROR_RECOVERY => {
                state.features.error_recovery = command.cdw11;
            }
            spec::Feature::INTERRUPT_COALESCING => {
                state.features.interrupt_coalescing = command.cdw11;
            }
            spec::Feature::INTERRUPT_VECTOR_CONFIG => {
                let cdw11 = spec::Cdw11FeatureInterruptVectorConfig::from(command.cdw11);
                let cd = state
                    .features
                    .interrupt_vector_coalescing_disable
                    .get_mut(cdw11.iv() as usize)
                    .ok_or(spec::Status::INVALID_FIELD_IN_COMMAND)?;
                *cd = cdw11.cd();
            }
            feature => {
                tracelimit::warn_ratelimited!(?feature, "unsupported feature");
                return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
            }
        }
        Ok(CommandResult::new(spec::Status::SUCCESS, dw))
    }

    /// Answers a Get Features at once, except Reservation Persistence, which
    /// asks the backend: that one is put in `state.held_command` and returns
    /// `Ok(None)`.
    fn handle_get_features(
        &mut self,
        state: &mut AdminState,
        command: &spec::Command,
    ) -> Result<Option<CommandResult>, NvmeError> {
        let cdw10: spec::Cdw10GetFeatures = command.cdw10.into();
        let mut dw = [0; 2];

        // Only the current value (Select 000b) is supported; the controller
        // does not support default/saved/supported-capabilities selects
        // (Identify Controller ONCS.SSFS is 0).
        if cdw10.sel() != 0 {
            return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
        }
        match spec::Feature(cdw10.fid()) {
            spec::Feature::NUMBER_OF_QUEUES => {
                let num_cqs = state.io_cqs.len();
                let num_sqs = state.io_sqs.len();
                dw[0] = spec::Cdw11FeatureNumberOfQueues::new()
                    .with_ncq_z((num_cqs - 1) as u16)
                    .with_nsq_z((num_sqs - 1) as u16)
                    .into();
            }
            spec::Feature::VOLATILE_WRITE_CACHE => {
                // Write cache is always enabled.
                dw[0] = spec::Cdw11FeatureVolatileWriteCache::new()
                    .with_wce(true)
                    .into();
            }
            spec::Feature::ASYNC_EVENT_CONFIG => {
                // Echo back the most recently configured mask. The cache
                // is initialized to all bits set (refer to
                // [`AdminState::new`]) so that a host which never issues
                // Set Features 0Bh still sees every notification class
                // reported as enabled, preserving the pre-existing
                // behavior of unconditional AEN delivery.
                dw[0] = state.async_event_config;
            }
            spec::Feature::NVM_RESERVATION_PERSISTENCE => {
                // FFFFFFFFh gets Invalid Field in Command (NVMe Base 2.1
                // section 5.1.25.1.30), which overrides the Invalid Namespace
                // or Format section 4.4 gives other namespace-scope features.
                // Other NSIDs follow Figure 92 and section 3.2.1.5.
                if command.nsid == BROADCAST_NSID {
                    return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
                }
                if command.nsid == 0 || command.nsid > MAX_NSID {
                    return Err(spec::Status::INVALID_NAMESPACE_OR_FORMAT.into());
                }
                let namespace = self
                    .namespaces
                    .get(&command.nsid)
                    .ok_or(spec::Status::INVALID_FIELD_IN_COMMAND)?
                    .clone();
                let command = *command;
                state.held_command = Some(HeldCommand {
                    command,
                    query: Box::pin(async move {
                        match namespace.get_feature(&command).await {
                            Ok(result) => result,
                            Err(err) => command_error(&command, err),
                        }
                    }),
                });
                return Ok(None);
            }
            spec::Feature::ARBITRATION => {
                dw[0] = state.features.arbitration;
            }
            spec::Feature::POWER_MANAGEMENT => {
                dw[0] = state.features.power_management;
            }
            spec::Feature::TEMPERATURE_THRESHOLD => {
                let cdw11 = spec::Cdw11FeatureTemperatureThreshold::from(command.cdw11);
                if cdw11.thsel() > 1 {
                    return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
                }
                dw[0] = spec::Cdw11FeatureTemperatureThreshold::new()
                    .with_tmpth(default_temperature_threshold(cdw11.thsel()))
                    .with_tmpsel(cdw11.tmpsel())
                    .with_thsel(cdw11.thsel())
                    .into();
            }
            spec::Feature::ERROR_RECOVERY => {
                dw[0] = state.features.error_recovery;
            }
            spec::Feature::INTERRUPT_COALESCING => {
                dw[0] = state.features.interrupt_coalescing;
            }
            spec::Feature::INTERRUPT_VECTOR_CONFIG => {
                let cdw11 = spec::Cdw11FeatureInterruptVectorConfig::from(command.cdw11);
                let cd = *state
                    .features
                    .interrupt_vector_coalescing_disable
                    .get(cdw11.iv() as usize)
                    .ok_or(spec::Status::INVALID_FIELD_IN_COMMAND)?;
                dw[0] = spec::Cdw11FeatureInterruptVectorConfig::new()
                    .with_iv(cdw11.iv())
                    .with_cd(cd)
                    .into();
            }
            feature => {
                tracelimit::warn_ratelimited!(?feature, "unsupported feature");
                return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
            }
        }
        Ok(Some(CommandResult::new(spec::Status::SUCCESS, dw)))
    }

    fn handle_create_io_completion_queue(
        &mut self,
        state: &mut AdminState,
        command: &spec::Command,
    ) -> Result<(), NvmeError> {
        let cdw10: spec::Cdw10CreateIoQueue = command.cdw10.into();
        let cdw11: spec::Cdw11CreateIoCompletionQueue = command.cdw11.into();
        if !cdw11.pc() {
            return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
        }
        let cqid = cdw10.qid();
        let cq = state
            .io_cqs
            .get_mut((cqid as usize).wrapping_sub(1))
            .ok_or(InvalidQueueIdentifier {
                qid: cqid,
                reason: InvalidQueueIdentifierReason::Oob,
            })?;

        if cq.task.has_state() {
            return Err(InvalidQueueIdentifier {
                qid: cqid,
                reason: InvalidQueueIdentifierReason::InUse,
            }
            .into());
        }

        let interrupt = if cdw11.ien() {
            let iv = cdw11.iv();
            if iv as usize >= self.config.interrupts.len() {
                return Err(spec::Status::INVALID_INTERRUPT_VECTOR.into());
            };
            Some(iv)
        } else {
            None
        };
        let gpa = command.dptr[0] & PAGE_MASK;
        let len0 = cdw10.qsize_z();
        if len0 == 0 || len0 >= MAX_QES || self.config.qe_sizes.lock().cqe_bits != IOCQES {
            return Err(spec::Status::INVALID_QUEUE_SIZE.into());
        }

        let interrupt = interrupt.map(|iv| self.config.interrupts[iv as usize].clone());
        let namespaces = self.namespaces.clone();

        let state = IoState::new(
            &self.config.mem,
            self.config.doorbells.clone(),
            gpa,
            len0 + 1,
            cqid,
            interrupt,
            namespaces,
        );

        cq.task.insert(&cq.driver, "nvme-io", state);
        cq.task.start();
        Ok(())
    }

    async fn handle_create_io_submission_queue(
        &mut self,
        state: &mut AdminState,
        command: &spec::Command,
    ) -> Result<(), NvmeError> {
        let cdw10: spec::Cdw10CreateIoQueue = command.cdw10.into();
        let cdw11: spec::Cdw11CreateIoSubmissionQueue = command.cdw11.into();
        if !cdw11.pc() {
            return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
        }
        let sqid = cdw10.qid();
        let sq = state
            .io_sqs
            .get_mut((sqid as usize).wrapping_sub(1))
            .ok_or(InvalidQueueIdentifier {
                qid: sqid,
                reason: InvalidQueueIdentifierReason::Oob,
            })?;

        if sq.is_some() {
            return Err(InvalidQueueIdentifier {
                qid: sqid,
                reason: InvalidQueueIdentifierReason::InUse,
            }
            .into());
        }

        let cqid = cdw11.cqid();
        let cq = state
            .io_cqs
            .get_mut((cqid as usize).wrapping_sub(1))
            .ok_or(spec::Status::COMPLETION_QUEUE_INVALID)?;

        if !cq.task.has_state() {
            return Err(spec::Status::COMPLETION_QUEUE_INVALID.into());
        }

        let sq_gpa = command.dptr[0] & PAGE_MASK;
        let len0 = cdw10.qsize_z();
        if len0 == 0 || len0 >= MAX_QES || self.config.qe_sizes.lock().sqe_bits != IOSQES {
            return Err(spec::Status::INVALID_QUEUE_SIZE.into());
        }

        let running = cq.task.stop().await;
        let sq_idx = cq
            .task
            .state_mut()
            .unwrap()
            .create_sq(sqid, sq_gpa, len0 + 1);
        if running {
            cq.task.start();
        }
        *sq = Some(IoSq {
            sq_idx,
            pending_delete_cid: None,
            cqid,
        });
        Ok(())
    }

    async fn handle_delete_io_submission_queue(
        &self,
        state: &mut AdminState,
        command: &spec::Command,
    ) -> Result<Option<CommandResult>, NvmeError> {
        let cdw10: spec::Cdw10DeleteIoQueue = command.cdw10.into();
        let sqid = cdw10.qid();
        let sq = state
            .io_sqs
            .get_mut((sqid as usize).wrapping_sub(1))
            .ok_or(InvalidQueueIdentifier {
                qid: sqid,
                reason: InvalidQueueIdentifierReason::Oob,
            })?
            .as_mut()
            .ok_or(InvalidQueueIdentifier {
                qid: sqid,
                reason: InvalidQueueIdentifierReason::NotInUse,
            })?;

        if sq.pending_delete_cid.is_some() {
            return Err(InvalidQueueIdentifier {
                qid: sqid,
                reason: InvalidQueueIdentifierReason::NotInUse,
            }
            .into());
        }

        let cq = &mut state.io_cqs[(sq.cqid as usize).wrapping_sub(1)];
        let running = cq.task.stop().await;
        cq.task.state_mut().unwrap().delete_sq(sq.sq_idx);
        if running {
            cq.task.start();
        }
        sq.pending_delete_cid = Some(command.cdw0.cid());
        Ok(None)
    }

    async fn handle_delete_io_completion_queue(
        &self,
        state: &mut AdminState,
        command: &spec::Command,
    ) -> Result<(), NvmeError> {
        let cdw10: spec::Cdw10DeleteIoQueue = command.cdw10.into();
        let cqid = cdw10.qid();
        let cq = state
            .io_cqs
            .get_mut((cqid as usize).wrapping_sub(1))
            .ok_or(InvalidQueueIdentifier {
                qid: cqid,
                reason: InvalidQueueIdentifierReason::Oob,
            })?;

        if !cq.task.has_state() {
            return Err(InvalidQueueIdentifier {
                qid: cqid,
                reason: InvalidQueueIdentifierReason::NotInUse,
            }
            .into());
        }
        let running = cq.task.stop().await;
        if cq.task.state().unwrap().has_sqs() {
            if running {
                cq.task.start();
            }
            return Err(spec::Status::INVALID_QUEUE_DELETION.into());
        }
        cq.task.remove();
        Ok(())
    }

    fn handle_asynchronous_event_request(
        &self,
        state: &mut AdminState,
        command: &spec::Command,
    ) -> Result<Option<CommandResult>, NvmeError> {
        if state.asynchronous_event_requests.len() >= MAX_ASYNC_EVENT_REQUESTS as usize {
            return Err(spec::Status::ASYNCHRONOUS_EVENT_REQUEST_LIMIT_EXCEEDED.into());
        }
        state.asynchronous_event_requests.push(command.cdw0.cid());
        Ok(None)
    }

    /// Abort is a required command, but a legal implementation is to just
    /// complete it with a status that means "I'm sorry, that command couldn't
    /// be aborted."
    fn handle_abort(&self) -> Result<Option<CommandResult>, NvmeError> {
        Ok(Some(CommandResult {
            status: spec::Status::SUCCESS,
            dw: [1, 0],
            dnr: false,
        }))
    }

    fn handle_get_log_page(
        &self,
        state: &mut AdminState,
        command: &spec::Command,
    ) -> Result<(), NvmeError> {
        let cdw10 = spec::Cdw10GetLogPage::from(command.cdw10);
        let cdw11 = spec::Cdw11GetLogPage::from(command.cdw11);
        let numd =
            ((cdw10.numdl_z() as u32) | ((cdw11.numdu() as u32) << 16)).saturating_add(1) as usize;
        let len = numd * 4;
        let prp = PrpRange::parse(&self.config.mem, len, command.dptr)?;

        match spec::LogPageIdentifier(cdw10.lid()) {
            spec::LogPageIdentifier::SUPPORTED_LOG_PAGES => {
                // Figure 207: one 4-byte LID Supported and Effects entry per
                // LID (0h..=FFh), 1024 bytes total. Mark each log page this
                // controller supports with LSUPP set.
                let mut page = [0u32; 256];
                let supported = spec::LidSupportedAndEffects::new().with_lsupp(true);
                for lid in [
                    spec::LogPageIdentifier::SUPPORTED_LOG_PAGES,
                    spec::LogPageIdentifier::ERROR_INFORMATION,
                    spec::LogPageIdentifier::HEALTH_INFORMATION,
                    spec::LogPageIdentifier::FIRMWARE_SLOT_INFORMATION,
                    spec::LogPageIdentifier::CHANGED_NAMESPACE_LIST,
                ] {
                    page[lid.0 as usize] = supported.into();
                }
                let bytes = page.as_bytes();
                prp.write(&self.config.mem, &bytes[..len.min(bytes.len())])?;
            }
            spec::LogPageIdentifier::ERROR_INFORMATION => {
                // Write empty log entries.
                prp.zero(
                    &self.config.mem,
                    len.min(ERROR_LOG_PAGE_ENTRIES as usize * 64),
                )?;
            }
            spec::LogPageIdentifier::HEALTH_INFORMATION => {
                // Not supported per namespace (LPA.SMARTS is 0): NSID 0h and
                // FFFFFFFFh both name the controller log page.
                if command.nsid != 0 && command.nsid != !0 {
                    return Err(spec::Status::INVALID_FIELD_IN_COMMAND.into());
                }
                // Write an empty page.
                prp.zero(&self.config.mem, len.min(512))?;
            }
            spec::LogPageIdentifier::FIRMWARE_SLOT_INFORMATION => {
                // Write an empty page.
                prp.zero(&self.config.mem, len.min(512))?;
            }
            spec::LogPageIdentifier::CHANGED_NAMESPACE_LIST => {
                // Zero the whole list.
                prp.zero(&self.config.mem, len.min(4096))?;
                // Now write in the changed namespaces.
                if state.changed_namespaces.len() > 1024 {
                    // Too many to fit, write !0 so the driver scans everything.
                    prp.write(&self.config.mem, (!0u32).as_bytes())?;
                } else {
                    let count = state.changed_namespaces.len().min(numd);
                    prp.write(
                        &self.config.mem,
                        state.changed_namespaces[..count].as_bytes(),
                    )?;
                }
                state.changed_namespaces.clear();
                if !cdw10.rae() {
                    state.notified_changed_namespaces = false;
                }
            }
            lid => {
                tracelimit::warn_ratelimited!(?lid, "unsupported log page");
                return Err(spec::Status::INVALID_LOG_PAGE.into());
            }
        }

        Ok(())
    }

    fn supports_shadow_doorbells(&self, state: &AdminState) -> bool {
        let num_queues = state.io_sqs.len().max(state.io_cqs.len()) + 1;
        let len = num_queues * (2 << DOORBELL_STRIDE_BITS);
        // The spec only allows a single shadow doorbell page.
        len <= PAGE_SIZE
    }

    async fn handle_doorbell_buffer_config(
        &self,
        state: &mut AdminState,
        command: &spec::Command,
    ) -> Result<(), NvmeError> {
        // Validated by caller.
        assert!(self.supports_shadow_doorbells(state));

        let shadow_db_gpa = command.dptr[0];
        let event_idx_gpa = command.dptr[1];
        if (shadow_db_gpa | event_idx_gpa) & !PAGE_MASK != 0 {
            return Err(NvmeError::from(spec::Status::INVALID_FIELD_IN_COMMAND));
        }

        self.config
            .doorbells
            .write()
            .replace_mem(self.config.mem.clone(), shadow_db_gpa, Some(event_idx_gpa))
            .map_err(|err| NvmeError::new(spec::Status::DATA_TRANSFER_ERROR, err))?;

        Ok(())
    }
}

impl AsyncRun<AdminState> for AdminHandler {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        state: &mut AdminState,
    ) -> Result<(), Cancelled> {
        loop {
            // A held command first, to keep the admin order.
            let result = if state.held_command.is_some() {
                state.complete_held_command(stop).await?
            } else {
                let event = stop.until_stopped(self.next_event(state)).await?;
                self.process_event(state, event).await
            };
            if let Err(err) = result {
                tracing::error!(
                    error = &err as &dyn std::error::Error,
                    "admin queue failure"
                );
                // A failed admin task never runs again. A held query stays
                // in the state, so the next controller reset waits for it.
                break;
            }
        }
        Ok(())
    }
}

impl InspectTask<AdminState> for AdminHandler {
    fn inspect(&self, req: inspect::Request<'_>, state: Option<&AdminState>) {
        req.respond().merge(self).merge(state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use pal_async::timer::PolledTimer;
    use std::time::Duration;
    use vmcore::vm_task::SingleDriverBackend;

    #[async_test]
    async fn drain_polls_io_across_completion_queues(driver: DefaultDriver) {
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
        let mem = GuestMemory::allocate(0x6000);
        let doorbells = Arc::new(RwLock::new(DoorbellMemory::new(6)));
        let handler = AdminHandler::new(
            driver_source.simple(),
            AdminConfig {
                driver_source,
                mem: mem.clone(),
                interrupts: vec![Interrupt::null()],
                doorbells: doorbells.clone(),
                subsystem_id: Guid::ZERO,
                max_sqs: 2,
                max_cqs: 2,
                qe_sizes: Default::default(),
            },
        );
        let mut admin = AdminState::new(&handler, 0, 2, 0x1000, 2);
        let (release, blocked) = mesh::oneshot();
        let (finished, completion) = mesh::oneshot();

        let first = &mut admin.io_cqs[0];
        let mut state = IoState::new(&mem, doorbells.clone(), 0x2000, 2, 1, None, BTreeMap::new());
        let sq = state.create_sq(1, 0x3000, 2);
        state.push_test_io(sq, async move {
            blocked.await.unwrap();
            finished.send(());
        });
        first.task.insert(&first.driver, "nvme-test-io", state);

        let second = &mut admin.io_cqs[1];
        let mut state = IoState::new(&mem, doorbells, 0x4000, 2, 2, None, BTreeMap::new());
        let sq = state.create_sq(2, 0x5000, 2);
        state.push_test_io(sq, async move { release.send(()) });
        second.task.insert(&second.driver, "nvme-test-io", state);

        let mut timer = PolledTimer::new(&driver);
        futures::select! {
            () = admin.drain().fuse() => {},
            _ = timer.sleep(Duration::from_secs(2)).fuse() => panic!("draining NVMe I/O deadlocked"),
        }
        completion.await.unwrap();
        assert!(admin.io_cqs.iter().all(|cq| !cq.task.has_state()));
    }
}

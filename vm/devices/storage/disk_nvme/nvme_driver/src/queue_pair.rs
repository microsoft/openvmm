// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Implementation of an admin or IO queue pair.

use super::spec;
use crate::driver::ResetReason;
use crate::driver::ResetRequest;
use crate::driver::save_restore::AerHandlerSavedState;
use crate::driver::save_restore::Error;
use crate::driver::save_restore::PendingCommandSavedState;
use crate::driver::save_restore::PendingCommandsSavedState;
use crate::driver::save_restore::QueueHandlerSavedState;
use crate::driver::save_restore::QueuePairSavedState;
use crate::queues::CompletionQueue;
use crate::queues::SubmissionQueue;
use crate::registers::DeviceRegisters;
use anyhow::Context;
use futures::FutureExt;
use futures::StreamExt;
use futures::future::Either;
use guestmem::GuestMemory;
use guestmem::GuestMemoryError;
use guestmem::ranges::PagedRange;
use inspect::Inspect;
use inspect_counters::Counter;
use mesh::rpc::Rpc;
use mesh::rpc::RpcError;
use mesh::rpc::RpcSend;
use nvme_spec::AsynchronousEventRequestDw0;
use pal_async::driver::SpawnDriver;
use safeatomic::AtomicSliceOps;
use slab::Slab;
use std::collections::HashSet;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::num::Wrapping;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::Instant;
use task_control::AsyncRun;
use task_control::TaskControl;
use thiserror::Error;
use user_driver::DeviceBacking;
use user_driver::interrupt::DeviceInterrupt;
use user_driver::interrupt::DeviceInterruptSource;
use user_driver::memory::MemoryBlock;
use user_driver::memory::PAGE_SIZE;
use user_driver::memory::PAGE_SIZE64;
use user_driver::page_allocator::PageAllocationError;
use user_driver::page_allocator::PageAllocator;
use user_driver::page_allocator::ScopedPages;
use zerocopy::FromZeros;

/// Value for unused PRP entries, to catch/mitigate buffer size mismatches.
const INVALID_PAGE_ADDR: u64 = !(PAGE_SIZE as u64 - 1);

const SQ_ENTRY_SIZE: usize = size_of::<spec::Command>();
const CQ_ENTRY_SIZE: usize = size_of::<spec::Completion>();
/// Submission Queue size in bytes.
const SQ_SIZE: usize = PAGE_SIZE * 4;
/// Completion Queue size in bytes.
const CQ_SIZE: usize = PAGE_SIZE;
/// Maximum SQ size in entries.
pub const MAX_SQ_ENTRIES: u16 = (SQ_SIZE / SQ_ENTRY_SIZE) as u16;
/// Maximum CQ size in entries.
pub const MAX_CQ_ENTRIES: u16 = (CQ_SIZE / CQ_ENTRY_SIZE) as u16;
/// Number of pages per queue if bounce buffering.
const PER_QUEUE_PAGES_BOUNCE_BUFFER: usize = 128;
/// Number of pages per queue if not bounce buffering.
const PER_QUEUE_PAGES_NO_BOUNCE_BUFFER: usize = 64;
/// Number of SQ entries per page (64).
const SQ_ENTRIES_PER_PAGE: usize = PAGE_SIZE / SQ_ENTRY_SIZE;

#[derive(Inspect)]
pub(crate) struct QueuePair<A: AerHandler, D: DeviceBacking> {
    #[inspect(skip)]
    task: TaskControl<QueueHandlerLoop<A, D>, ()>,
    #[inspect(flatten, with = "|x| inspect::send(&x.send_req, Req::Inspect)")]
    issuer: Arc<Issuer>,
    #[inspect(skip)]
    mem: MemoryBlock,
    #[inspect(skip)]
    device_id: String,
    #[inspect(skip)]
    qid: u16,
    #[inspect(skip)]
    sq_entries: u16,
    #[inspect(skip)]
    cq_entries: u16,
    sq_addr: u64,
    cq_addr: u64,
}

impl PendingCommands {
    const CID_KEY_BITS: u32 = 10;
    const CID_KEY_MASK: u16 = (1 << Self::CID_KEY_BITS) - 1;
    const MAX_CIDS: usize = 1 << Self::CID_KEY_BITS;
    const CID_SEQ_OFFSET: Wrapping<u16> = Wrapping(1 << Self::CID_KEY_BITS);

    fn new(qid: u16, device_id: String) -> Self {
        Self {
            commands: Slab::new(),
            next_cid_high_bits: Wrapping(0),
            qid,
            device_id,
        }
    }

    fn is_full(&self) -> bool {
        self.commands.len() >= Self::MAX_CIDS
    }

    fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }

    fn len(&self) -> usize {
        self.commands.len()
    }

    /// Inserts a command into the pending list, updating it with a new CID.
    fn insert(&mut self, command: &mut spec::Command, respond: Rpc<(), spec::Completion>) {
        let entry = self.commands.vacant_entry();
        assert!(entry.key() < Self::MAX_CIDS);
        assert_eq!(self.next_cid_high_bits % Self::CID_SEQ_OFFSET, Wrapping(0));
        let cid = entry.key() as u16 | self.next_cid_high_bits.0;
        self.next_cid_high_bits += Self::CID_SEQ_OFFSET;
        command.cdw0.set_cid(cid);
        entry.insert(PendingCommand {
            command: *command,
            respond,
            submitted_at: (self.qid == 0).then(Instant::now),
            replay_count: 0,
            restored: false,
        });
    }

    /// Removes the command at `key` without checking a CID. Used on the
    /// controller reset path, where commands are retired without a CQE.
    fn remove_by_key(&mut self, key: usize) -> PendingCommand {
        self.commands.remove(key)
    }

    fn keys(&self) -> Vec<usize> {
        self.commands.iter().map(|(key, _)| key).collect()
    }

    fn remove(&mut self, cid: u16) -> Rpc<(), spec::Completion> {
        let command = self
            .commands
            .try_remove((cid & Self::CID_KEY_MASK) as usize)
            .unwrap_or_else(|| {
                panic!(
                    "completion for unknown cid {cid} on qid {} for device {}",
                    self.qid, self.device_id
                )
            });
        assert_eq!(
            command.command.cdw0.cid(),
            cid,
            "cid sequence number mismatch: qid={}, command_opcode={:#x}",
            self.qid,
            command.command.cdw0.opcode(),
        );
        command.respond
    }

    /// Save pending commands into a buffer.
    pub fn save(&self) -> PendingCommandsSavedState {
        let commands: Vec<PendingCommandSavedState> = self
            .commands
            .iter()
            .map(|(_index, cmd)| PendingCommandSavedState {
                command: cmd.command,
            })
            .collect();
        PendingCommandsSavedState {
            commands,
            next_cid_high_bits: self.next_cid_high_bits.0,
            // TODO: Not used today, added for future compatibility.
            cid_key_bits: Self::CID_KEY_BITS,
        }
    }

    /// Restore pending commands from the saved state.
    pub fn restore(
        saved_state: &PendingCommandsSavedState,
        qid: u16,
        device_id: String,
    ) -> anyhow::Result<Self> {
        let PendingCommandsSavedState {
            commands,
            next_cid_high_bits,
            cid_key_bits: _, // TODO: For future use.
        } = saved_state;

        Ok(Self {
            // Re-create identical Slab where CIDs are correctly mapped.
            commands: commands
                .iter()
                .map(|state| {
                    // To correctly restore Slab we need both the command index,
                    // inherited from command's CID, and the command itself.
                    (
                        // Remove high CID bits to be used as a key.
                        (state.command.cdw0.cid() & Self::CID_KEY_MASK) as usize,
                        PendingCommand {
                            command: state.command,
                            respond: Rpc::detached(()),
                            submitted_at: None,
                            replay_count: 0,
                            restored: true,
                        },
                    )
                })
                .collect::<Slab<PendingCommand>>(),
            next_cid_high_bits: Wrapping(*next_cid_high_bits),
            qid,
            device_id,
        })
    }
}

// State for drain-after-restore functionality. This is used to track whether we
// are currently draining commands that were in-flight at the time of save
// across multiple IO queues, and to signal when the drain is complete so that
// new commands from the guest can be accepted. This is needed to avoid a race
// condition with the guest issuing new commands (potentially on other queues)
// before the old ones have completed.
//
// We're using DeviceInterruptSource/DeviceInterrupt as a general-purpose
// signaling mechanism, since they have the necessary semantics (wake all
// existing (but not future) waiters) and are already integrated into the code
// base.
#[derive(Inspect)]
#[inspect(external_tag)]
pub enum DrainAfterRestore {
    // Initial state for non-empty queues (that are to be drained). The counter
    // is the number of queues in this state. Whenever a queue is emptied, the
    // counter is decremented and the queue moves to the SelfDrained state. The
    // queue that decrements the counter down to 0 signals itself and all other
    // queues waiting in SelfDrained that draining is complete and all queues
    // move to AllDrained.
    Draining {
        counter: Arc<AtomicUsize>,
        #[inspect(skip)]
        signal: Arc<DeviceInterruptSource>,
        pci_id: String,
    },

    // Empty queues (whether because they got drained already, or were initially
    // empty (e.g. proto queues) wait in this state for a signal coming from the
    // last queue that gets drained. Once this happens, all queues transition to
    // the AllDrained state.
    SelfDrained {
        #[inspect(skip)]
        waiter: DeviceInterrupt,
    },

    // All queues are drained and the signal has been sent, so we can accept new
    // commands without worrying about races. The state for steady-state
    // operation.
    AllDrained,
}

#[derive(Clone, Inspect)]
pub struct DrainAfterRestoreBuilder(Option<DrainAfterRestoreBuilderInner>);

#[derive(Clone, Inspect)]
struct DrainAfterRestoreBuilderInner {
    counter: Arc<AtomicUsize>,
    #[inspect(skip)]
    signal: Arc<DeviceInterruptSource>,
    pci_id: String,
}

impl DrainAfterRestoreBuilder {
    pub fn new(num_queues: usize, pci_id: String) -> Self {
        if num_queues == 0 {
            DrainAfterRestoreBuilder(None)
        } else {
            DrainAfterRestoreBuilder(Some(DrainAfterRestoreBuilderInner {
                counter: Arc::new(AtomicUsize::new(num_queues)),
                signal: Arc::new(DeviceInterruptSource::new()),
                pci_id,
            }))
        }
    }

    pub fn new_draining(&self) -> DrainAfterRestore {
        match &self.0 {
            Some(inner) => DrainAfterRestore::Draining {
                counter: inner.counter.clone(),
                signal: inner.signal.clone(),
                pci_id: inner.pci_id.clone(),
            },
            None => DrainAfterRestore::AllDrained,
        }
    }

    pub fn new_self_drained(&self) -> DrainAfterRestore {
        match &self.0 {
            Some(inner) => DrainAfterRestore::SelfDrained {
                waiter: inner.signal.new_target(),
            },
            None => DrainAfterRestore::AllDrained,
        }
    }

    pub fn new_no_drain() -> DrainAfterRestore {
        DrainAfterRestore::AllDrained
    }

    /// Returns true if all queues have finished draining (or if there was
    /// nothing to drain). This checks the atomic counter and is safe to call
    /// from any thread.
    pub fn is_drain_complete(&self) -> bool {
        self.0
            .as_ref()
            .is_none_or(|inner| inner.counter.load(Ordering::Acquire) == 0)
    }

    /// Returns the drain state appropriate for a newly created IO queue,
    /// considering whether a global drain is still in progress.
    ///
    /// If draining is complete, returns `AllDrained`. Otherwise, returns a
    /// `SelfDrained` waiter that will be signaled when all pre-save IOs
    /// finish draining. Uses a double-check pattern to handle the race
    /// where the drain completes between the initial check and waiter
    /// creation.
    pub fn new_for_new_queue(&self) -> DrainAfterRestore {
        if self.is_drain_complete() {
            return DrainAfterRestore::AllDrained;
        }
        // Drain is still in progress. Create a waiter so this queue blocks
        // new IO until all pre-save commands complete.
        let drain = self.new_self_drained();
        // Double-check: the drain may have completed between our first check
        // and the waiter registration. If so, the waiter might not have
        // received the signal, so fall back to AllDrained.
        if self.is_drain_complete() {
            DrainAfterRestore::AllDrained
        } else {
            drain
        }
    }
}

impl DrainAfterRestore {
    fn mark_drained(&mut self) {
        let Self::Draining {
            counter,
            signal,
            pci_id,
        } = self
        else {
            panic!("unexpected call to DrainAfterRestore::mark_drained when not draining");
        };

        let waiter = signal.new_target();
        let old_counter = counter.fetch_sub(1, Ordering::AcqRel);
        if old_counter == 1 {
            signal.signal_uncached();
            tracing::info!(
                ?pci_id,
                "drain-after-restore: all queues drained, sent signal to continue restore"
            );
        } else if old_counter == 0 {
            panic!("counter underflow in DrainAfterRestore");
        }
        *self = Self::SelfDrained { waiter };
    }
}

struct QueueHandlerLoop<A: AerHandler, D: DeviceBacking> {
    queue_handler: QueueHandler<A>,
    registers: Arc<DeviceRegisters<D>>,
    recv_req: mesh::Receiver<Req>,
    recv_cmd: mesh::Receiver<Cmd>,
    interrupt: DeviceInterrupt,
}

impl<A: AerHandler, D: DeviceBacking> AsyncRun<()> for QueueHandlerLoop<A, D> {
    async fn run(
        &mut self,
        stop: &mut task_control::StopTask<'_>,
        _: &mut (),
    ) -> Result<(), task_control::Cancelled> {
        let check = stop.check_handle()?;
        stop.until_stopped(async {
            self.queue_handler
                .run(
                    &self.registers,
                    &mut self.recv_req,
                    &mut self.recv_cmd,
                    &mut self.interrupt,
                    &check,
                )
                .await
        })
        .await?
    }
}

impl<A: AerHandler, D: DeviceBacking> QueuePair<A, D> {
    /// Create a new queue pair.
    ///
    /// `sq_entries` and `cq_entries` are the requested sizes in entries.
    /// Calling code should request the largest size it thinks the device
    /// will support (see `CAP.MQES`). These may be clamped down to what will
    /// fit in one page should this routine fail to allocate physically
    /// contiguous memory to back the queues.
    /// IMPORTANT: Calling code should check the actual sizes via corresponding
    /// calls to [`QueuePair::sq_entries`] and [`QueuePair::cq_entries`] AFTER calling this routine.
    pub fn new(
        spawner: impl SpawnDriver,
        device: &D,
        qid: u16,
        sq_entries: u16,
        cq_entries: u16,
        interrupt: DeviceInterrupt,
        registers: Arc<DeviceRegisters<D>>,
        bounce_buffer: bool,
        aer_handler: A,
        drain_after_restore: DrainAfterRestore,
        commands_forbidden: bool,
    ) -> anyhow::Result<Self> {
        // FUTURE: Consider splitting this into several allocations, rather than
        // allocating the sum total together. This can increase the likelihood
        // of getting contiguous memory when falling back to the LockedMem
        // allocator, but this is not the expected path. Be careful that any
        // changes you make here work with already established save state.
        let total_size = SQ_SIZE
            + CQ_SIZE
            + if bounce_buffer {
                PER_QUEUE_PAGES_BOUNCE_BUFFER * PAGE_SIZE
            } else {
                PER_QUEUE_PAGES_NO_BOUNCE_BUFFER * PAGE_SIZE
            };
        let dma_client = device.dma_client();

        let mem = dma_client
            .allocate_dma_buffer(total_size)
            .context("failed to allocate memory for queues")?;

        assert!(sq_entries <= MAX_SQ_ENTRIES);
        assert!(cq_entries <= MAX_CQ_ENTRIES);

        QueuePair::new_or_restore(
            spawner,
            device.id(),
            qid,
            sq_entries,
            cq_entries,
            interrupt,
            registers,
            mem,
            None,
            bounce_buffer,
            aer_handler,
            drain_after_restore,
            commands_forbidden,
        )
    }

    fn new_or_restore(
        spawner: impl SpawnDriver,
        device_id: &str,
        qid: u16,
        sq_entries: u16,
        cq_entries: u16,
        interrupt: DeviceInterrupt,
        registers: Arc<DeviceRegisters<D>>,
        mem: MemoryBlock,
        saved_state: Option<&QueueHandlerSavedState>,
        bounce_buffer: bool,
        aer_handler: A,
        drain_after_restore: DrainAfterRestore,
        commands_forbidden: bool,
    ) -> anyhow::Result<Self> {
        // MemoryBlock is either allocated or restored prior calling here.
        let sq_mem_block = mem.subblock(0, SQ_SIZE);
        let cq_mem_block = mem.subblock(SQ_SIZE, CQ_SIZE);
        let data_offset = SQ_SIZE + CQ_SIZE;

        // Make sure that the queue memory is physically contiguous. While the
        // NVMe spec allows for some provisions of queue memory to be
        // non-contiguous, this depends on device support. At least one device
        // that we must support requires that the memory is contiguous (via the
        // CAP.CQR bit). Because of that, just simplify the code paths to use
        // contiguous memory.
        //
        // We could also seek through the memory block to find contiguous pages
        // (for example, if the first 4 pages are not contiguous, but pages 5-8
        // are, use those), but other parts of this driver already assume the
        // math to get the correct offsets.
        //
        // N.B. It is expected that allocations from the private pool will
        // always be contiguous, and that is the normal path. That can fail in
        // some cases (e.g. if we got some guesses about memory size wrong), and
        // we prefer to operate in a perf degraded state rather than fail
        // completely.

        let (sq_is_contiguous, cq_is_contiguous) = (
            sq_mem_block.contiguous_pfns(),
            cq_mem_block.contiguous_pfns(),
        );

        let (sq_entries, cq_entries) = if !sq_is_contiguous || !cq_is_contiguous {
            tracing::warn!(
                qid,
                sq_is_contiguous,
                sq_mem_block.pfns = ?sq_mem_block.pfns(),
                cq_is_contiguous,
                cq_mem_block.pfns = ?cq_mem_block.pfns(),
                "non-contiguous queue memory detected, falling back to single page queues"
            );
            // Clamp both queues to the number of entries that will fit in a
            // single SQ page (since this will be the smaller between the SQ and
            // CQ capacity).
            (SQ_ENTRIES_PER_PAGE as u16, SQ_ENTRIES_PER_PAGE as u16)
        } else {
            (sq_entries, cq_entries)
        };

        let sq_addr = sq_mem_block.pfns()[0] * PAGE_SIZE64;
        let cq_addr = cq_mem_block.pfns()[0] * PAGE_SIZE64;

        let queue_handler = match saved_state {
            Some(s) => QueueHandler::restore(
                sq_mem_block,
                cq_mem_block,
                s,
                aer_handler,
                device_id,
                qid,
                drain_after_restore,
                commands_forbidden,
            )?,
            None => {
                // Create a new one.
                QueueHandler {
                    sq: SubmissionQueue::new(qid, sq_entries, sq_mem_block),
                    cq: CompletionQueue::new(qid, cq_entries, cq_mem_block),
                    commands: PendingCommands::new(qid, device_id.into()),
                    stats: Default::default(),
                    drain_after_restore,
                    aer_handler,
                    device_id: device_id.into(),
                    qid,
                    commands_forbidden,
                    replay: VecDeque::new(),
                    failed: false,
                }
            }
        };

        let (send_req, recv_req) = mesh::channel();
        let (send_cmd, recv_cmd) = mesh::channel();
        let mut task = TaskControl::new(QueueHandlerLoop {
            queue_handler,
            registers,
            recv_req,
            recv_cmd,
            interrupt,
        });
        task.insert(spawner, "nvme-queue", ());
        task.start();

        // Convert the queue pages to bytes, and assert that queue size is large
        // enough.
        const fn pages_to_size_bytes(pages: usize) -> usize {
            let size = pages * PAGE_SIZE;
            assert!(
                size >= 128 * 1024 + PAGE_SIZE,
                "not enough room for an ATAPI IO plus a PRP list"
            );
            size
        }

        // Page allocator uses remaining part of the buffer for dynamic
        // allocation. The length of the page allocator depends on if bounce
        // buffering / double buffering is needed.
        //
        // NOTE: Do not remove the `const` blocks below. This is to force
        // compile time evaluation of the assertion described above.
        let alloc_len = if bounce_buffer {
            const { pages_to_size_bytes(PER_QUEUE_PAGES_BOUNCE_BUFFER) }
        } else {
            const { pages_to_size_bytes(PER_QUEUE_PAGES_NO_BOUNCE_BUFFER) }
        };

        let alloc = PageAllocator::new(mem.subblock(data_offset, alloc_len));

        Ok(Self {
            task,
            issuer: Arc::new(Issuer {
                send_req,
                send_cmd,
                alloc,
                failed: FailedSignal {
                    failed: AtomicBool::new(false),
                    source: DeviceInterruptSource::new(),
                },
            }),
            mem,
            device_id: device_id.into(),
            qid,
            sq_entries,
            cq_entries,
            sq_addr,
            cq_addr,
        })
    }

    /// Returns the actual number of SQ entries supported by this queue pair.
    pub fn sq_entries(&self) -> u16 {
        self.sq_entries
    }

    /// Returns the actual number of CQ entries supported by this queue pair.
    pub fn cq_entries(&self) -> u16 {
        self.cq_entries
    }

    pub fn sq_addr(&self) -> u64 {
        self.sq_addr
    }

    pub fn cq_addr(&self) -> u64 {
        self.cq_addr
    }

    pub fn issuer(&self) -> &Arc<Issuer> {
        &self.issuer
    }

    pub fn qid(&self) -> u16 {
        self.qid
    }

    /// Stops the queue handler so that the queue can be manipulated for a
    /// controller reset. Requests sent to the queue while paused are held.
    pub async fn pause(&mut self) {
        self.task.stop().await;
    }

    /// Resumes the queue handler after [`Self::pause`].
    pub fn resume(&mut self) {
        self.task.start();
    }

    /// Processes completions posted before the controller was disabled. The
    /// queue must be paused, and the controller must report `CSTS.RDY == 0`.
    pub fn harvest(&mut self) -> usize {
        self.task.task_mut().queue_handler.harvest()
    }

    /// Prepares the paused queue to be recreated on a reset controller. See
    /// `QueueHandler::prepare_reenable`.
    pub fn prepare_reenable(&mut self, max_replays: u8) -> ResetQueueStats {
        let QueueHandlerLoop {
            queue_handler,
            recv_cmd,
            ..
        } = self.task.task_mut();
        // Admin commands sent before the reset but not yet accepted by the
        // queue are retired like those already submitted. Otherwise they
        // would reach the controller ahead of its bring-up, for example a
        // Create I/O Queue before Set Features (Number of Queues). Requests
        // buffered for I/O queues are new I/O, which runs after the reset.
        //
        // Take them before completing anything: an issuer may retry a
        // retired command right away, and the retry must not be retired too.
        let mut buffered = Vec::new();
        if self.qid == 0 {
            while let Ok(cmd) = recv_cmd.try_recv() {
                buffered.push(cmd);
            }
        }
        let mut stats = queue_handler.prepare_reenable(max_replays);
        for cmd in buffered {
            if let Cmd::Command(rpc) = cmd {
                let (command, respond) = rpc.split();
                respond.complete(queue_handler.synthesized_completion(command.cdw0.cid()));
                stats.aborted += 1;
            }
        }
        stats
    }

    /// Puts the paused queue into the failed state. See `QueueHandler::fail`.
    pub fn fail(&mut self, complete_pending: bool) -> usize {
        self.issuer.fail();
        self.task.task_mut().queue_handler.fail(complete_pending)
    }

    pub async fn shutdown(mut self) -> impl Send {
        self.task.stop().await;
        self.task.into_inner().0.queue_handler
    }

    /// Save queue pair state for servicing.
    pub async fn save(&self) -> anyhow::Result<QueuePairSavedState> {
        tracing::info!(qid = self.qid, pci_id = ?self.device_id, "saving queue pair state");
        // Return error if the queue does not have any memory allocated.
        if self.mem.pfns().is_empty() {
            return Err(Error::InvalidState.into());
        }
        // Send an RPC request to QueueHandler thread to save its data.
        // QueueHandler stops any other processing after completing Save request.
        let handler_data = self.issuer.send_req.call(Req::Save, ()).await??;

        Ok(QueuePairSavedState {
            mem_len: self.mem.len(),
            base_pfn: self.mem.pfns()[0],
            qid: self.qid,
            sq_entries: self.sq_entries,
            cq_entries: self.cq_entries,
            handler_data,
        })
    }

    /// Restore queue pair state after servicing.
    pub fn restore(
        spawner: impl SpawnDriver,
        interrupt: DeviceInterrupt,
        registers: Arc<DeviceRegisters<D>>,
        mem: MemoryBlock,
        device_id: &str,
        saved_state: &QueuePairSavedState,
        bounce_buffer: bool,
        aer_handler: A,
        drain_after_restore: DrainAfterRestore,
        commands_forbidden: bool,
    ) -> anyhow::Result<Self> {
        let QueuePairSavedState {
            mem_len: _,  // Used to restore DMA buffer before calling this.
            base_pfn: _, // Used to restore DMA buffer before calling this.
            qid,
            sq_entries,
            cq_entries,
            handler_data,
        } = saved_state;

        QueuePair::new_or_restore(
            spawner,
            device_id,
            *qid,
            *sq_entries,
            *cq_entries,
            interrupt,
            registers,
            mem,
            Some(handler_data),
            bounce_buffer,
            aer_handler,
            drain_after_restore,
            commands_forbidden,
        )
    }
}

/// An error issuing an NVMe request.
#[derive(Debug, Error)]
#[expect(missing_docs)]
pub enum RequestError {
    #[error("queue pair is gone")]
    Gone(#[source] RpcError),
    #[error("nvme error")]
    Nvme(#[source] NvmeError),
    #[error("memory error")]
    Memory(#[source] GuestMemoryError),
    #[error("data request too large for double buffering")]
    TooLarge,
}

#[derive(Debug, Error, Copy, Clone, PartialEq, Eq)]
pub struct NvmeError(spec::Status);

impl NvmeError {
    pub fn status(&self) -> spec::Status {
        self.0
    }
}

impl From<spec::Status> for NvmeError {
    fn from(value: spec::Status) -> Self {
        Self(value)
    }
}

impl std::fmt::Display for NvmeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0.status_code_type() {
            spec::StatusCodeType::GENERIC => write!(
                f,
                "NVMe SCT general error, SC: {:#x?}",
                self.0.status_code()
            ),
            spec::StatusCodeType::COMMAND_SPECIFIC => {
                write!(
                    f,
                    "NVMe SCT command-specific error, SC: {:#x?}",
                    self.0.status_code()
                )
            }
            spec::StatusCodeType::MEDIA_ERROR => {
                write!(f, "NVMe SCT media error, SC: {:#x?}", self.0.status_code())
            }
            spec::StatusCodeType::PATH_RELATED => {
                write!(
                    f,
                    "NVMe SCT path-related error, SC: {:#x?}",
                    self.0.status_code()
                )
            }
            spec::StatusCodeType::VENDOR_SPECIFIC => {
                write!(
                    f,
                    "NVMe SCT vendor-specific error, SC: {:#x?}",
                    self.0.status_code()
                )
            }
            _ => write!(
                f,
                "NVMe SCT unknown ({:#x?}), SC: {:#x?} (raw: {:#x?})",
                self.0.status_code_type(),
                self.0.status_code(),
                self.0
            ),
        }
    }
}

#[derive(Debug, Inspect)]
pub struct Issuer {
    #[inspect(skip)]
    send_cmd: mesh::Sender<Cmd>,
    #[inspect(skip)]
    send_req: mesh::Sender<Req>,
    alloc: PageAllocator,
    #[inspect(skip)]
    failed: FailedSignal,
}

/// Signals that a queue has failed, so that requests waiting to allocate
/// pages fail instead of waiting forever: if the controller did not stop,
/// outstanding requests keep their pages, since it may still use them.
struct FailedSignal {
    failed: AtomicBool,
    source: DeviceInterruptSource,
}

impl std::fmt::Debug for FailedSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FailedSignal")
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

/// The error for a request to a failed queue, matching the status of
/// commands the failed queue completes.
fn queue_failed_error() -> RequestError {
    RequestError::Nvme(NvmeError(RESET_ABORT_STATUS))
}

impl Issuer {
    fn fail(&self) {
        self.failed.failed.store(true, Ordering::Release);
        self.failed.source.signal_uncached();
    }

    /// Allocates pages from the queue's pool, failing if the queue fails.
    async fn alloc_bytes(&self, n: usize) -> Result<ScopedPages<'_>, AllocError> {
        // Once the queue has failed, never allocate: the controller may still
        // use pages that the allocator considers free, such as those of
        // commands restored from before servicing, and the caller would write
        // into them.
        if self.failed.failed.load(Ordering::Acquire) {
            return Err(AllocError::QueueFailed);
        }
        // Pages are normally available. Only a request that has to wait for
        // them also waits for the queue to fail, which costs an allocation
        // and a lock.
        if let Some(r) = self.alloc.alloc_bytes(n).now_or_never() {
            return r.map_err(AllocError::TooLarge);
        }
        let mut failed = self.failed.source.new_target();
        // Check after registering the waiter, so that a failure in between
        // is not missed.
        if self.failed.failed.load(Ordering::Acquire) {
            return Err(AllocError::QueueFailed);
        }
        let alloc = std::pin::pin!(self.alloc.alloc_bytes(n));
        let failed = std::pin::pin!(failed.wait());
        match futures::future::select(alloc, failed).await {
            Either::Left((r, _)) => r.map_err(AllocError::TooLarge),
            Either::Right(_) => Err(AllocError::QueueFailed),
        }
    }

    pub async fn issue_raw(
        &self,
        command: spec::Command,
    ) -> Result<spec::Completion, RequestError> {
        match self.send_cmd.call(Cmd::Command, command).await {
            Ok(completion) if completion.status.status() == 0 => Ok(completion),
            Ok(completion) => Err(RequestError::Nvme(NvmeError(spec::Status(
                completion.status.status(),
            )))),
            Err(err) => Err(RequestError::Gone(err)),
        }
    }

    pub async fn issue_get_aen(&self) -> Result<AsynchronousEventRequestDw0, RequestError> {
        match self.send_req.call_failable(Req::NextAen, ()).await {
            Ok(aen_completion) => Ok(aen_completion),
            Err(RpcError::Call(e)) => Err(e),
            Err(RpcError::Channel(e)) => Err(RequestError::Gone(RpcError::Channel(e))),
        }
    }

    /// Request a diagnostic dump of the completion queue state.
    /// Used by the driver to diagnose stuck admin commands.
    pub async fn request_diagnostic_dump(&self) -> Option<CqDiagnosticInfo> {
        self.send_req.call(Req::DiagnosticDump, ()).await.ok()
    }

    pub async fn issue_external(
        &self,
        mut command: spec::Command,
        guest_memory: &GuestMemory,
        mem: PagedRange<'_>,
    ) -> Result<spec::Completion, RequestError> {
        let mut double_buffer_pages = None;
        let opcode = spec::Opcode(command.cdw0.opcode());
        assert!(
            opcode.transfer_controller_to_host()
                || opcode.transfer_host_to_controller()
                || mem.is_empty()
        );

        // Ensure the memory is currently mapped.
        guest_memory
            .probe_gpns(mem.gpns())
            .map_err(RequestError::Memory)?;

        let prp = if mem
            .gpns()
            .iter()
            .all(|&gpn| guest_memory.iova(gpn * PAGE_SIZE64).is_some())
        {
            // Guest memory is available to the device, so issue the IO directly.
            self.make_prp(
                mem.offset() as u64,
                mem.gpns()
                    .iter()
                    .map(|&gpn| guest_memory.iova(gpn * PAGE_SIZE64).unwrap()),
            )
            .await?
        } else {
            tracing::debug!(opcode = opcode.0, size = mem.len(), "double buffering");

            // Guest memory is not accessible by the device. Double buffer
            // through an allocation.
            let double_buffer_pages = double_buffer_pages.insert(
                self.alloc_bytes(mem.len())
                    .await
                    .map_err(AllocError::into_request_error)?,
            );

            if opcode.transfer_host_to_controller() {
                double_buffer_pages
                    .copy_from_guest_memory(guest_memory, mem)
                    .map_err(RequestError::Memory)?;
            }

            self.make_prp(
                0,
                (0..double_buffer_pages.page_count())
                    .map(|i| double_buffer_pages.physical_address(i)),
            )
            .await?
        };

        command.dptr = prp.dptr;
        let r = self.issue_raw(command).await;
        if let Some(double_buffer_pages) = double_buffer_pages {
            if r.is_ok() && opcode.transfer_controller_to_host() {
                double_buffer_pages
                    .copy_to_guest_memory(guest_memory, mem)
                    .map_err(RequestError::Memory)?;
            }
        }
        r
    }

    async fn make_prp(
        &self,
        offset: u64,
        mut iovas: impl ExactSizeIterator<Item = u64>,
    ) -> Result<Prp<'_>, RequestError> {
        let mut prp_pages = None;
        let dptr = match iovas.len() {
            0 => [INVALID_PAGE_ADDR; 2],
            1 => [iovas.next().unwrap() + offset, INVALID_PAGE_ADDR],
            2 => [iovas.next().unwrap() + offset, iovas.next().unwrap()],
            _ => {
                let a = iovas.next().unwrap();
                assert!(iovas.len() <= 4096);
                let prp = match self.alloc_bytes(PAGE_SIZE).await {
                    Ok(prp) => prp,
                    Err(AllocError::QueueFailed) => return Err(queue_failed_error()),
                    Err(AllocError::TooLarge(_)) => panic!("pool capacity is >= 1 page"),
                };

                let prp_addr = prp.physical_address(0);
                let page = prp.page_as_slice(0);
                for (iova, dest) in iovas.zip(page.chunks_exact(8)) {
                    dest.atomic_write_obj(&iova.to_le_bytes());
                }
                prp_pages = Some(prp);
                [a + offset, prp_addr]
            }
        };
        Ok(Prp {
            dptr,
            _pages: prp_pages,
        })
    }

    pub async fn issue_neither(
        &self,
        mut command: spec::Command,
    ) -> Result<spec::Completion, RequestError> {
        command.dptr = [INVALID_PAGE_ADDR; 2];
        self.issue_raw(command).await
    }

    pub async fn issue_in(
        &self,
        mut command: spec::Command,
        data: &[u8],
    ) -> Result<spec::Completion, RequestError> {
        let mem = self.alloc_bytes(data.len()).await.map_err(|e| {
            if let AllocError::TooLarge(e) = &e {
                tracelimit::warn_ratelimited!(
                    requested_pages = e.requested,
                    max_pages = e.max,
                    "Insufficient memory to complete issue in request"
                );
            }
            e.into_request_error()
        })?;

        mem.write(data);
        assert_eq!(
            mem.page_count(),
            1,
            "larger requests not currently supported"
        );
        let prp = Prp {
            dptr: [mem.physical_address(0), INVALID_PAGE_ADDR],
            _pages: None,
        };
        command.dptr = prp.dptr;
        self.issue_raw(command).await
    }

    pub async fn issue_out(
        &self,
        mut command: spec::Command,
        data: &mut [u8],
    ) -> Result<spec::Completion, RequestError> {
        let mem = self.alloc_bytes(data.len()).await.map_err(|e| {
            if let AllocError::TooLarge(e) = &e {
                tracelimit::warn_ratelimited!(
                    requested_pages = e.requested,
                    max_pages = e.max,
                    "Insufficient memory to complete issue out request"
                );
            }
            e.into_request_error()
        })?;

        let prp = self
            .make_prp(0, (0..mem.page_count()).map(|i| mem.physical_address(i)))
            .await?;

        command.dptr = prp.dptr;
        let completion = self.issue_raw(command).await;
        mem.read(data);
        completion
    }
}

struct Prp<'a> {
    dptr: [u64; 2],
    _pages: Option<ScopedPages<'a>>,
}

enum AllocError {
    TooLarge(PageAllocationError),
    QueueFailed,
}

impl AllocError {
    fn into_request_error(self) -> RequestError {
        match self {
            AllocError::TooLarge(_) => RequestError::TooLarge,
            AllocError::QueueFailed => queue_failed_error(),
        }
    }
}

#[derive(Inspect)]
struct PendingCommands {
    /// Mapping from the low bits of cid to pending command.
    #[inspect(iter_by_key)]
    commands: Slab<PendingCommand>,
    #[inspect(hex)]
    next_cid_high_bits: Wrapping<u16>,
    qid: u16,
    #[inspect(skip)]
    device_id: String,
}

#[derive(Inspect)]
struct PendingCommand {
    // Keep the command around for diagnostics.
    command: spec::Command,
    #[inspect(skip)]
    respond: Rpc<(), spec::Completion>,
    /// When the command was submitted to the queue. Used only for the admin queue
    #[inspect(with = "|x| x.map(|submitted_at| submitted_at.elapsed().as_millis() as u64)")]
    submitted_at: Option<Instant>,
    /// Number of times this command has been resubmitted to the controller
    /// after a controller reset.
    replay_count: u8,
    /// The command was restored from servicing. Its issuer, and the memory
    /// that its PRPs point to (such as a PRP list or bounce buffer from the
    /// queue's page allocator), belonged to the previous process, so it is
    /// never resubmitted after a reset.
    restored: bool,
}

/// Diagnostic information about the completion queue state.
/// Used to diagnose stuck admin commands by peeking at the CQ
/// without advancing the head.
pub(crate) struct CqDiagnosticInfo {
    /// CQ head position.
    pub head: u32,
    /// Expected phase bit at the current head.
    pub expected_phase: bool,
    /// Whether a valid completion (matching phase) is sitting at the head.
    pub peek_phase_match: bool,
    /// CID from the peeked completion entry (may be garbage if phase doesn't match).
    pub peek_cid: u16,
    /// SQID from the peeked completion entry.
    pub peek_sqid: u16,
    /// Raw status word from the peeked completion entry.
    pub peek_status_raw: u16,
    /// Number of commands currently pending in this queue.
    pub pending_count: usize,
    /// Interrupt count (completions processed) since queue started.
    pub interrupt_count: u64,
}

// "ControlPlane" requests sent to the QueueHandler. These can be processed at
// any time; regardless of whether submission queue is full or not and will be
// prioritized over IO completions to keep the save path responsive.
enum Req {
    Save(Rpc<(), Result<QueueHandlerSavedState, anyhow::Error>>),
    Inspect(inspect::Deferred),
    NextAen(Rpc<(), Result<AsynchronousEventRequestDw0, RequestError>>),
    DiagnosticDump(Rpc<(), CqDiagnosticInfo>),
}

// "DataPlane" commands sent to the QueueHandler. Actual NVMe commands that
// require space in the submission queue.
enum Cmd {
    Command(Rpc<spec::Command, spec::Completion>),
    SendAer(),
}

/// Functionality for an AER handler. The default implementation
/// represents a NoOp handler with functions on the critical path compiled out
/// for efficiency and should be used for IO Queues.
pub trait AerHandler: Send + Sync + 'static {
    /// Given a completion command, if the command pertains to a pending AEN,
    /// process it.
    #[inline]
    fn handle_completion(&mut self, _completion: &nvme_spec::Completion) {}
    /// Handle a request from the driver to get the most-recent undelivered AEN
    /// or wait for the next one.
    fn handle_aen_request(
        &mut self,
        _rpc: Rpc<(), Result<AsynchronousEventRequestDw0, RequestError>>,
    ) {
    }
    /// Update the CID that the handler is awaiting an AEN on.
    fn update_awaiting_cid(&mut self, _cid: u16) {}
    /// Returns whether an AER needs to sent to the controller or not. Since
    /// this is the only function on the critical path, attempt to inline it.
    #[inline]
    fn poll_send_aer(&self) -> bool {
        false
    }
    fn save(&self) -> Option<AerHandlerSavedState> {
        None
    }
    fn restore(&mut self, _state: &Option<AerHandlerSavedState>) {}
    /// Forget any outstanding AER after a controller reset, which aborts it
    /// without a completion. A new AER will be issued once the queue resumes.
    fn reset_outstanding(&mut self) {}
}

/// Admin queue AER handler. Ensures a single outstanding AER and persists state
/// across save/restore to process AENs received during servicing.
pub struct AdminAerHandler {
    last_aen: Option<AsynchronousEventRequestDw0>,
    await_aen_cid: Option<u16>,
    send_aen: Option<Rpc<(), Result<AsynchronousEventRequestDw0, RequestError>>>, // Channel to return AENs on.
    failed_status: Option<spec::Status>, // If the failed state is reached, it will stop looping until save/restore.
    /// When true, no AER commands will be issued. Used for fused keepalive
    /// devices where admin commands must never be issued after initialization.
    disabled: bool,
    /// Requests a controller reset when the controller reports a Persistent
    /// Internal Error. This is done here, rather than by the driver's event
    /// task, so that the reset cannot wait behind an admin command that the
    /// failed controller never completes.
    reset_send: Option<mesh::Sender<ResetRequest>>,
    /// A reset was requested and has not run yet. No AER is issued
    /// meanwhile, so that the controller cannot request another reset for
    /// the same failure.
    reset_pending: bool,
}

impl AdminAerHandler {
    pub fn new() -> Self {
        Self {
            last_aen: None,
            await_aen_cid: None,
            send_aen: None,
            failed_status: None,
            disabled: false,
            reset_send: None,
            reset_pending: false,
        }
    }

    /// Requests controller resets on `reset_send` for Persistent Internal
    /// Errors, instead of reporting them as events.
    pub fn with_reset(mut self, reset_send: mesh::Sender<ResetRequest>) -> Self {
        self.reset_send = Some(reset_send);
        self
    }

    /// Creates a handler that never issues AER commands. Used for fused
    /// keepalive devices where the admin queue must remain idle after init.
    pub fn new_disabled() -> Self {
        Self {
            last_aen: None,
            await_aen_cid: None,
            send_aen: None,
            failed_status: None,
            disabled: true,
            reset_send: None,
            reset_pending: false,
        }
    }
}

impl AerHandler for AdminAerHandler {
    fn handle_completion(&mut self, completion: &nvme_spec::Completion) {
        if let Some(await_aen_cid) = self.await_aen_cid
            && completion.cid == await_aen_cid
            && self.failed_status.is_none()
        {
            self.await_aen_cid = None;

            // If error, cleanup and stop processing AENs.
            if completion.status.status() != 0 {
                self.last_aen = None;
                let failed_status = spec::Status(completion.status.status());
                self.failed_status = Some(failed_status);
                if let Some(send_aen) = self.send_aen.take() {
                    send_aen.complete(Err(RequestError::Nvme(NvmeError(failed_status))));
                }
                return;
            }
            let aen = AsynchronousEventRequestDw0::from_bits(completion.dw0);
            if let Some(reset_send) = &self.reset_send
                && spec::AsynchronousEventType(aen.event_type())
                    == spec::AsynchronousEventType::ERROR_STATUS
                && spec::AsynchronousEventInformationErrorStatus(aen.information())
                    == spec::AsynchronousEventInformationErrorStatus::PERSISTENT_INTERNAL_ERROR
            {
                tracing::error!(
                    log_page_identifier = aen.log_page_identifier(),
                    "persistent internal error reported by controller, resetting controller"
                );
                reset_send.send(Rpc::detached(ResetReason::AsyncEvent {
                    dw0: completion.dw0,
                }));
                self.reset_pending = true;
                return;
            }
            // Complete the AEN or pend it.
            if let Some(send_aen) = self.send_aen.take() {
                send_aen.complete(Ok(aen));
            } else {
                self.last_aen = Some(aen);
            }
        }
    }

    fn handle_aen_request(
        &mut self,
        rpc: Rpc<(), Result<AsynchronousEventRequestDw0, RequestError>>,
    ) {
        if let Some(aen) = self.last_aen.take() {
            rpc.complete(Ok(aen));
        } else if let Some(failed_status) = self.failed_status {
            rpc.complete(Err(RequestError::Nvme(NvmeError(failed_status))));
        } else {
            self.send_aen = Some(rpc); // Save driver request to be completed later.
        }
    }

    fn poll_send_aer(&self) -> bool {
        !self.disabled
            && !self.reset_pending
            && self.await_aen_cid.is_none()
            && self.failed_status.is_none()
    }

    fn update_awaiting_cid(&mut self, cid: u16) {
        if let Some(await_aen_cid) = self.await_aen_cid {
            panic!("already awaiting on AEN with cid {}", await_aen_cid);
        }
        self.await_aen_cid = Some(cid);
    }

    fn save(&self) -> Option<AerHandlerSavedState> {
        Some(AerHandlerSavedState {
            last_aen: self.last_aen.map(AsynchronousEventRequestDw0::into_bits), // Save as u32
            await_aen_cid: self.await_aen_cid,
            // A reset requested during save is not run by the saving driver.
            reset_pending: self.reset_pending,
        })
    }

    fn restore(&mut self, state: &Option<AerHandlerSavedState>) {
        if let Some(state) = state {
            let AerHandlerSavedState {
                last_aen,
                await_aen_cid,
                reset_pending,
            } = state;
            self.last_aen = last_aen.map(AsynchronousEventRequestDw0::from_bits); // Restore from u32
            self.await_aen_cid = *await_aen_cid;
            if *reset_pending && let Some(reset_send) = &self.reset_send {
                tracing::warn!("requesting controller reset that was pending at save");
                reset_send.send(Rpc::detached(ResetReason::Restore));
                self.reset_pending = true;
            }
        }
    }

    fn reset_outstanding(&mut self) {
        // Keep `last_aen` and `send_aen` (the driver waiting for the next
        // event). Clear the failure and pending reset state so that AERs are
        // re-armed after the reset.
        self.await_aen_cid = None;
        self.failed_status = None;
        self.reset_pending = false;
    }
}

/// No-op AER handler. Should be only used for IO queues.
pub struct NoOpAerHandler;
impl AerHandler for NoOpAerHandler {
    fn handle_aen_request(
        &mut self,
        _rpc: Rpc<(), Result<AsynchronousEventRequestDw0, RequestError>>,
    ) {
        panic!(
            "no-op aer handler should never receive an aen request. This is likely a bug in the driver."
        );
    }

    fn update_awaiting_cid(&mut self, _cid: u16) {
        panic!(
            "no-op aer handler should never be passed a cid to await. This is likely a bug in the driver."
        );
    }
}

#[derive(Inspect)]
struct QueueHandler<A: AerHandler> {
    sq: SubmissionQueue,
    cq: CompletionQueue,
    commands: PendingCommands,
    stats: QueueStats,
    drain_after_restore: DrainAfterRestore,
    #[inspect(skip)]
    aer_handler: A,
    device_id: String,
    qid: u16,
    commands_forbidden: bool,
    /// Pending commands (by table key) to resubmit after a controller reset,
    /// ahead of any new commands.
    #[inspect(with = "VecDeque::len")]
    replay: VecDeque<usize>,
    /// The controller could not be recovered. New commands are failed
    /// immediately and nothing is submitted to the device.
    failed: bool,
}

#[derive(Inspect, Default)]
struct QueueStats {
    issued: Counter,
    completed: Counter,
    interrupts: Counter,
    replayed: Counter,
    aborted: Counter,
}

/// Status used to complete commands that the driver retires itself because
/// of a controller reset, without a completion from the controller.
///
/// The driver never sends an Abort command, so a real controller never
/// returns this status to it. That lets callers tell a reset-aborted command
/// apart from one the controller failed.
pub(crate) const RESET_ABORT_STATUS: spec::Status = spec::Status::COMMAND_ABORT_REQUESTED;

/// Counts of how outstanding commands were handled on a queue during a
/// controller reset.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ResetQueueStats {
    pub replayed: usize,
    pub aborted: usize,
    pub dropped_aers: usize,
}

impl std::ops::AddAssign for ResetQueueStats {
    fn add_assign(&mut self, rhs: Self) {
        self.replayed += rhs.replayed;
        self.aborted += rhs.aborted;
        self.dropped_aers += rhs.dropped_aers;
    }
}

/// Returns whether an I/O command is safe to resubmit after a controller
/// reset, i.e. whether executing it twice has the same effect as once.
fn is_replayable_io(opcode: u8) -> bool {
    match spec::nvm::NvmOpcode(opcode) {
        spec::nvm::NvmOpcode::READ
        | spec::nvm::NvmOpcode::WRITE
        | spec::nvm::NvmOpcode::FLUSH
        | spec::nvm::NvmOpcode::DSM
        | spec::nvm::NvmOpcode::RESERVATION_REPORT => true,
        // Reservation register/acquire/release change reservation state and
        // may already have executed. Anything else is not issued by this
        // driver; fail it rather than guess.
        _ => false,
    }
}

impl<A: AerHandler> QueueHandler<A> {
    async fn run(
        &mut self,
        registers: &DeviceRegisters<impl DeviceBacking>,
        recv_req: &mut mesh::Receiver<Req>,
        recv_cmd: &mut mesh::Receiver<Cmd>,
        interrupt: &mut DeviceInterrupt,
        check: &task_control::StopCheck<'_>,
    ) -> Result<(), task_control::Cancelled> {
        if matches!(
            &self.drain_after_restore,
            DrainAfterRestore::Draining { .. }
        ) {
            tracing::info!(pci_id = ?self.device_id, qid = self.qid, "Have {} outstanding IOs from before save, draining them before allowing new IO...", self.commands.len());
        }

        loop {
            if let Err(cancelled) = check.check() {
                self.sq.commit(registers);
                self.cq.commit(registers);
                return Err(cancelled);
            }
            enum Event {
                Request(Req),
                Command(Cmd),
                Completion(spec::Completion),
                Replay,
                DrainComplete,
                Cancelled(task_control::Cancelled),
            }

            let event = if self.failed {
                // The controller is gone. Accept requests only to fail them.
                poll_fn(|cx| {
                    if let Poll::Ready(Some(req)) = recv_req.poll_next_unpin(cx) {
                        return Event::Request(req).into();
                    }
                    if let Poll::Ready(Some(cmd)) = recv_cmd.poll_next_unpin(cx) {
                        return Event::Command(cmd).into();
                    }
                    Poll::Pending
                })
                .await
            } else if matches!(self.drain_after_restore, DrainAfterRestore::AllDrained) {
                // Normal processing of the requests and completions.
                poll_fn(|cx| {
                    // Look for NVME commands
                    if !self.sq.is_full() {
                        // Commands replayed after a controller reset go
                        // ahead of everything else.
                        if !self.replay.is_empty() {
                            return Event::Replay.into();
                        }
                        if !self.commands.is_full() {
                            // Prioritize sending AERs to keep the cycle going
                            if self.aer_handler.poll_send_aer() {
                                return Event::Command(Cmd::SendAer()).into();
                            }
                            if let Poll::Ready(Some(cmd)) = recv_cmd.poll_next_unpin(cx) {
                                return Event::Command(cmd).into();
                            }
                        }
                    }
                    // Look for control plane requests like Save/Inspect
                    if let Poll::Ready(Some(req)) = recv_req.poll_next_unpin(cx) {
                        return Event::Request(req).into();
                    }
                    // Look for completions
                    while !self.commands.is_empty() {
                        if let Err(cancelled) = check.check() {
                            return Event::Cancelled(cancelled).into();
                        }
                        if let Some(completion) = self.cq.read() {
                            return Event::Completion(completion).into();
                        }
                        if interrupt.poll(cx).is_pending() {
                            break;
                        }
                        self.stats.interrupts.increment();
                    }
                    self.sq.commit(registers);
                    self.cq.commit(registers);
                    Poll::Pending
                })
                .await
            } else {
                // Only process in-flight completions (and resubmit in-flight
                // commands after a controller reset).
                poll_fn(|cx| {
                    if !self.replay.is_empty() && !self.sq.is_full() {
                        return Event::Replay.into();
                    }

                    // Look for control plane requests like Save/Inspect
                    if let Poll::Ready(Some(req)) = recv_req.poll_next_unpin(cx) {
                        return Event::Request(req).into();
                    }

                    if let DrainAfterRestore::SelfDrained { waiter } = &mut self.drain_after_restore
                    {
                        if waiter.poll(cx).is_ready() {
                            return Event::DrainComplete.into();
                        }
                    }

                    while !self.commands.is_empty() {
                        if let Err(cancelled) = check.check() {
                            return Event::Cancelled(cancelled).into();
                        }
                        if let Some(completion) = self.cq.read() {
                            return Event::Completion(completion).into();
                        }
                        if interrupt.poll(cx).is_pending() {
                            break;
                        }
                        self.stats.interrupts.increment();
                    }
                    self.sq.commit(registers);
                    self.cq.commit(registers);
                    Poll::Pending
                })
                .await
            };

            match event {
                Event::Cancelled(cancelled) => {
                    self.sq.commit(registers);
                    self.cq.commit(registers);
                    return Err(cancelled);
                }
                Event::Request(req) => match req {
                    Req::Save(queue_state) => {
                        tracing::info!(pci_id = ?self.device_id, qid = ?self.qid, "received save request, shutting down ...");
                        // Hand every command saved as outstanding to the
                        // controller now. Otherwise the restored driver would
                        // submit commands whose PRP lists or bounce buffers
                        // belonged to this process.
                        self.sq.commit(registers);
                        queue_state.complete(self.save().await);
                        // Do not allow any more processing after save completed.
                        break;
                    }
                    Req::Inspect(deferred) => deferred.inspect(&self),
                    Req::NextAen(rpc) => {
                        self.aer_handler.handle_aen_request(rpc);
                    }
                    Req::DiagnosticDump(rpc) => {
                        let peek = self.cq.peek();
                        rpc.complete(CqDiagnosticInfo {
                            head: peek.head,
                            expected_phase: peek.expected_phase,
                            peek_phase_match: peek.phase_match,
                            peek_cid: peek.completion.cid,
                            peek_sqid: peek.completion.sqid,
                            peek_status_raw: u16::from(peek.completion.status),
                            pending_count: self.commands.len(),
                            interrupt_count: self.stats.interrupts.get(),
                        });
                    }
                },
                Event::Command(cmd) => match cmd {
                    Cmd::Command(rpc) if self.failed => {
                        let (command, respond) = rpc.split();
                        respond.complete(self.synthesized_completion(command.cdw0.cid()));
                        self.stats.aborted.increment();
                    }
                    Cmd::Command(rpc) => {
                        if self.commands_forbidden {
                            panic!(
                                "attempted to submit a command to admin queue {} for device {} after restore; the admin queue must remain idle for fused keepalive devices",
                                self.qid, self.device_id
                            );
                        }
                        let (mut command, respond) = rpc.split();
                        self.commands.insert(&mut command, respond);
                        self.sq.write(command).unwrap();
                        self.stats.issued.increment();
                    }
                    Cmd::SendAer() => {
                        let mut command = admin_cmd(spec::AdminOpcode::ASYNCHRONOUS_EVENT_REQUEST);
                        self.commands.insert(&mut command, Rpc::detached(()));
                        self.aer_handler.update_awaiting_cid(command.cdw0.cid());
                        self.sq.write(command).unwrap();
                        self.stats.issued.increment();
                    }
                },
                Event::Completion(completion) => {
                    self.handle_completion(completion);
                }
                Event::Replay => {
                    let key = self.replay.pop_front().unwrap();
                    // Nothing can complete a command before it is resubmitted,
                    // so the entry must still be present.
                    let entry = &mut self.commands.commands[key];
                    self.sq.write(entry.command).unwrap();
                    // Count only actual resubmissions, so that a command
                    // still in the backlog at a second reset is not charged.
                    entry.replay_count += 1;
                    self.stats.replayed.increment();
                }
                Event::DrainComplete => {
                    // No-op event to trigger marking all queues as drained.
                    self.drain_after_restore = DrainAfterRestore::AllDrained;
                }
            }
        }
        Ok(())
    }

    fn handle_completion(&mut self, completion: spec::Completion) {
        assert_eq!(completion.sqid, self.sq.id());
        let respond = self.commands.remove(completion.cid);
        if matches!(
            &self.drain_after_restore,
            DrainAfterRestore::Draining { .. }
        ) && self.commands.is_empty()
        {
            // Switch to normal processing mode once all in-flight commands completed.
            tracing::info!(pci_id = ?self.device_id, qid = ?self.qid, "done with drain-after-restore");
            self.drain_after_restore.mark_drained();
        }
        self.sq.update_head(completion.sqhd);
        self.aer_handler.handle_completion(&completion);
        respond.complete(completion);
        self.stats.completed.increment();
    }

    fn synthesized_completion(&self, cid: u16) -> spec::Completion {
        spec::Completion {
            dw0: 0,
            dw1: 0,
            sqhd: 0,
            sqid: self.qid,
            cid,
            status: spec::CompletionStatus::new().with_status(RESET_ABORT_STATUS.0),
        }
    }

    /// Completes the pending command at `key` with [`RESET_ABORT_STATUS`].
    fn abort_pending(&mut self, key: usize) {
        let command = self.commands.remove_by_key(key);
        let completion = self.synthesized_completion(command.command.cdw0.cid());
        self.aer_handler.handle_completion(&completion);
        command.respond.complete(completion);
        self.stats.aborted.increment();
    }

    fn mark_drained_if_empty(&mut self) {
        if matches!(
            &self.drain_after_restore,
            DrainAfterRestore::Draining { .. }
        ) && self.commands.is_empty()
        {
            tracing::info!(pci_id = ?self.device_id, qid = ?self.qid, "done with drain-after-restore (commands retired by reset)");
            self.drain_after_restore.mark_drained();
        }
    }

    /// Processes every completion the controller posted before it was
    /// disabled. Doorbells are not written.
    ///
    /// Must only be called once the controller reports `CSTS.RDY == 0`, so
    /// that the completion queue memory is no longer changing.
    fn harvest(&mut self) -> usize {
        let mut count = 0;
        while let Some(completion) = self.cq.read() {
            self.handle_completion(completion);
            count += 1;
        }
        count
    }

    /// After the controller has been disabled and its completions harvested,
    /// decides what to do with each remaining outstanding command and resets
    /// the host-side queue state to match a newly created queue.
    ///
    /// On the admin queue, outstanding AERs are dropped (they are re-armed
    /// once the queue resumes) and other commands are completed with
    /// [`RESET_ABORT_STATUS`]. On I/O queues, idempotent commands are queued
    /// for replay with their original CID, unless they have already been
    /// replayed `max_replays` times; everything else is aborted.
    fn prepare_reenable(&mut self, max_replays: u8) -> ResetQueueStats {
        let mut stats = ResetQueueStats::default();
        self.replay.clear();
        for key in self.commands.keys() {
            let (opcode, cid, replay_count, restored) = {
                let entry = &self.commands.commands[key];
                (
                    entry.command.cdw0.opcode(),
                    entry.command.cdw0.cid(),
                    entry.replay_count,
                    entry.restored,
                )
            };
            if self.qid == 0 {
                if spec::AdminOpcode(opcode) == spec::AdminOpcode::ASYNCHRONOUS_EVENT_REQUEST {
                    self.commands.remove_by_key(key);
                    stats.dropped_aers += 1;
                } else {
                    self.abort_pending(key);
                    stats.aborted += 1;
                }
            } else if restored {
                // The reset dropped the command, and nothing waits for it, so
                // retire it. Resubmitting it could make the controller read a
                // PRP list or bounce buffer that this process has since
                // allocated for other I/O.
                self.abort_pending(key);
                stats.aborted += 1;
            } else if is_replayable_io(opcode) && replay_count < max_replays {
                self.replay.push_back(key);
                stats.replayed += 1;
            } else {
                tracelimit::warn_ratelimited!(
                    pci_id = ?self.device_id,
                    qid = self.qid,
                    cid,
                    opcode,
                    replay_count,
                    "failing outstanding command after controller reset"
                );
                self.abort_pending(key);
                stats.aborted += 1;
            }
        }
        self.aer_handler.reset_outstanding();
        self.mark_drained_if_empty();
        self.sq.reset();
        self.cq.reset();
        stats
    }

    /// Puts the queue into the failed state: new commands are failed
    /// immediately.
    ///
    /// If `complete_pending`, outstanding commands are completed with
    /// [`RESET_ABORT_STATUS`]. Only do this if the controller is known to have
    /// stopped DMA (`CSTS.RDY == 0`); otherwise the issuers could reuse
    /// buffers the device still writes to, so the commands are left pending.
    /// Commands still waiting to be resubmitted after an earlier reset are
    /// completed either way: that reset stopped the controller, which has not
    /// seen them since.
    fn fail(&mut self, complete_pending: bool) -> usize {
        self.failed = true;
        let keys = if complete_pending {
            self.replay.clear();
            self.commands.keys()
        } else {
            std::mem::take(&mut self.replay).into()
        };
        for &key in &keys {
            self.abort_pending(key);
        }
        self.mark_drained_if_empty();
        keys.len()
    }

    /// Save queue data for servicing.
    pub async fn save(&self) -> anyhow::Result<QueueHandlerSavedState> {
        // Log pending admin command wait durations at save time.
        if self.qid == 0 {
            for (_index, cmd) in self.commands.commands.iter() {
                if let Some(elapsed) = cmd.submitted_at {
                    tracing::info!(
                        pci_id = ?self.device_id,
                        cid = cmd.command.cdw0.cid(),
                        opcode = cmd.command.cdw0.opcode(),
                        nsid = cmd.command.nsid,
                        cdw10 = cmd.command.cdw10,
                        cdw11 = cmd.command.cdw11,
                        elapsed = elapsed.elapsed().as_millis() as u64,
                        "pending admin command at save time",
                    );
                }
            }
        }

        // Commands still waiting to be resubmitted after a controller reset
        // are not on the controller (the reset dropped them), so the restored
        // driver must not wait for them. Like other commands pending at save,
        // their issuers do not survive servicing. Saving does not wait for
        // them to be resubmitted, since the controller may stop making
        // progress again.
        let mut pending_cmds = self.commands.save();
        if !self.replay.is_empty() {
            let not_on_controller: HashSet<u16> = self
                .replay
                .iter()
                .map(|&key| self.commands.commands[key].command.cdw0.cid())
                .collect();
            pending_cmds
                .commands
                .retain(|cmd| !not_on_controller.contains(&cmd.command.cdw0.cid()));
        }

        // The data is collected from both QueuePair and QueueHandler.
        Ok(QueueHandlerSavedState {
            sq_state: self.sq.save(),
            cq_state: self.cq.save(),
            pending_cmds,
            aer_handler: self.aer_handler.save(),
        })
    }

    /// Restore queue data after servicing.
    pub fn restore(
        sq_mem_block: MemoryBlock,
        cq_mem_block: MemoryBlock,
        saved_state: &QueueHandlerSavedState,
        mut aer_handler: A,
        device_id: &str,
        qid: u16,
        drain_after_restore: DrainAfterRestore,
        commands_forbidden: bool,
    ) -> anyhow::Result<Self> {
        let QueueHandlerSavedState {
            sq_state,
            cq_state,
            pending_cmds,
            aer_handler: aer_handler_saved_state,
        } = saved_state;

        aer_handler.restore(aer_handler_saved_state);

        Ok(Self {
            sq: SubmissionQueue::restore(sq_mem_block, sq_state)?,
            cq: CompletionQueue::restore(cq_mem_block, cq_state)?,
            commands: PendingCommands::restore(pending_cmds, sq_state.sqid, device_id.into())?,
            stats: Default::default(),
            // Only drain pending commands for I/O queues.
            // Admin queue is expected to have pending Async Event requests.
            drain_after_restore,
            aer_handler,
            device_id: device_id.into(),
            qid,
            commands_forbidden,
            replay: VecDeque::new(),
            failed: false,
        })
    }
}

pub(crate) fn admin_cmd(opcode: spec::AdminOpcode) -> spec::Command {
    spec::Command {
        cdw0: spec::Cdw0::new().with_opcode(opcode.0),
        ..FromZeros::new_zeroed()
    }
}

/// Resets the saved state of a queue pair that has no outstanding commands
/// and no running handler (a prototype queue from a previous servicing), so
/// that it matches a queue newly created on a reset controller. Returns the
/// queue's `(sq_addr, cq_addr)`.
pub(crate) fn reset_saved_queue_pair(
    saved_state: &mut QueuePairSavedState,
    mem: &MemoryBlock,
) -> (u64, u64) {
    let handler = &mut saved_state.handler_data;
    assert!(
        handler.pending_cmds.commands.is_empty(),
        "prototype queue {} has pending commands",
        saved_state.qid
    );
    handler.sq_state.head = 0;
    handler.sq_state.tail = 0;
    handler.sq_state.committed_tail = 0;
    handler.cq_state.head = 0;
    handler.cq_state.committed_head = 0;
    handler.cq_state.phase = true;
    let sq_mem = mem.subblock(0, SQ_SIZE);
    let cq_mem = mem.subblock(SQ_SIZE, CQ_SIZE);
    cq_mem.write_zeros(0, cq_mem.len());
    (
        sq_mem.pfns()[0] * PAGE_SIZE64,
        cq_mem.pfns()[0] * PAGE_SIZE64,
    )
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! I/O queue handler.
//!
//! Each handler task is responsible for a single completion queue and multiple
//! submission queues.
//!
//! This approach simplifies synchronization of the completion queue, but it
//! does limit parallelism across submission queues. This is probably fine,
//! though--most operating systems will only use multiple submission queues with
//! a single completion queue in order to effect multiple IO classes, not to
//! increase throughput.

use crate::BROADCAST_NSID;
use crate::MAX_NSID;
use crate::error::CommandResult;
use crate::error::NvmeError;
use crate::namespace::Namespace;
use crate::queue::CompletionQueue;
use crate::queue::DoorbellMemory;
use crate::queue::QueueError;
use crate::queue::SubmissionQueue;
use crate::spec;
use crate::spec::nvm;
use crate::workers::MAX_DATA_TRANSFER_SIZE;
use futures::StreamExt;
use guestmem::GuestMemory;
use inspect::Inspect;
use parking_lot::RwLock;
use slab::Slab;
use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::future::Future;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use task_control::AsyncRun;
use task_control::Cancelled;
use task_control::InspectTask;
use task_control::StopTask;
use thiserror::Error;
use unicycle::FuturesUnordered;
use vmcore::interrupt::Interrupt;

#[derive(Inspect)]
pub struct IoHandler {
    mem: GuestMemory,
    #[inspect(skip)]
    admin_response: mesh::Sender<u16>,
}

#[derive(Inspect)]
pub struct IoState {
    #[inspect(with = "|x| inspect::iter_by_key(x.iter().map(|(_, sq)| (sq.sqid, sq)))")]
    sqs: Slab<SqState>,
    cq: CompletionQueue,
    #[inspect(skip)]
    namespaces: BTreeMap<u32, Arc<Namespace>>,
    #[inspect(skip)]
    ios: FuturesUnordered<Pin<Box<dyn Future<Output = IoResult> + Send>>>,
    #[inspect(with = "VecDeque::len")]
    completions: VecDeque<IoResult>,
}

#[derive(Inspect)]
struct SqState {
    sqid: u16,
    sq: SubmissionQueue,
    io_count: usize,
    deleting: bool,
}

impl IoState {
    pub fn new(
        mem: &GuestMemory,
        doorbell: Arc<RwLock<DoorbellMemory>>,
        cq_gpa: u64,
        cq_len: u16,
        cqid: u16,
        interrupt: Option<Interrupt>,
        namespaces: BTreeMap<u32, Arc<Namespace>>,
    ) -> Self {
        Self {
            sqs: Slab::new(),
            cq: CompletionQueue::new(
                doorbell,
                cqid * 2 + 1,
                mem.clone(),
                interrupt,
                cq_gpa,
                cq_len,
            ),
            namespaces,
            ios: FuturesUnordered::new(),
            completions: VecDeque::new(),
        }
    }

    pub fn add_namespace(&mut self, nsid: u32, namespace: Arc<Namespace>) {
        assert!(self.namespaces.insert(nsid, namespace).is_none());
    }

    pub fn remove_namespace(&mut self, nsid: u32) {
        let _ = self.namespaces.remove(&nsid).unwrap();
    }

    pub fn has_sqs(&self) -> bool {
        !self.sqs.is_empty()
    }

    pub fn create_sq(&mut self, sqid: u16, sq_gpa: u64, sq_len: u16) -> usize {
        self.sqs.insert(SqState {
            sq: SubmissionQueue::new(&self.cq, sqid * 2, sq_gpa, sq_len),
            deleting: false,
            sqid,
            io_count: 0,
        })
    }

    pub fn delete_sq(&mut self, sq_idx: usize) {
        let sq = &mut self.sqs[sq_idx];
        sq.deleting = true;
        self.completions.retain(|io_result| {
            if io_result.sq_idx != sq_idx {
                return true;
            }
            sq.io_count -= 1;
            tracelimit::warn_ratelimited!("dropped i/o completion during queue deletion");
            false
        });
    }

    /// Drains any pending IOs.
    ///
    /// This future may be dropped and reissued.
    pub async fn drain(&mut self) {
        while let Some(io_result) = self.ios.next().await {
            self.sqs[io_result.sq_idx].io_count -= 1;
        }
    }

    /// Finishes accepted I/O without losing the completions needed on resume.
    pub async fn drain_for_removal(&mut self) {
        while let Some(io_result) = self.ios.next().await {
            self.completions.push_back(io_result);
        }
    }

    #[cfg(test)]
    pub(super) fn push_test_io(
        &mut self,
        sq_idx: usize,
        io: impl Future<Output = ()> + Send + 'static,
    ) {
        self.sqs[sq_idx].io_count += 1;
        self.ios.push(Box::pin(async move {
            io.await;
            IoResult {
                sq_idx,
                cid: 0,
                result: CommandResult::new(spec::Status::SUCCESS, [0; 2]),
            }
        }));
    }
}

struct IoResult {
    sq_idx: usize,
    cid: u16,
    result: CommandResult,
}

impl AsyncRun<IoState> for IoHandler {
    async fn run(&mut self, stop: &mut StopTask<'_>, state: &mut IoState) -> Result<(), Cancelled> {
        let check = stop.check_handle()?;
        match stop.until_stopped(self.process(state, &check)).await? {
            Err(HandlerError::Cancelled(cancelled)) => Err(cancelled),
            result => {
                if let Err(err) = result {
                    tracing::error!(error = &err as &dyn std::error::Error, "io handler failed");
                }
                Ok(())
            }
        }
    }
}

impl InspectTask<IoState> for IoHandler {
    fn inspect(&self, req: inspect::Request<'_>, state: Option<&IoState>) {
        req.respond().merge(self).merge(state);
    }
}

const MAX_IO_QUEUE_DEPTH: usize = 8;

#[derive(Debug, Error)]
enum HandlerError {
    #[error("cancelled")]
    Cancelled(Cancelled),
    #[error("nvme queue error")]
    Queue(#[from] QueueError),
}

impl From<Cancelled> for HandlerError {
    fn from(value: Cancelled) -> Self {
        Self::Cancelled(value)
    }
}

impl IoHandler {
    pub fn new(mem: GuestMemory, admin_response: mesh::Sender<u16>) -> Self {
        Self {
            mem,
            admin_response,
        }
    }

    async fn process(
        &mut self,
        state: &mut IoState,
        check: &task_control::StopCheck<'_>,
    ) -> Result<(), HandlerError> {
        loop {
            check.check()?;
            enum Event {
                Sq(usize, Result<spec::Command, QueueError>),
                Io(IoResult),
                CompletionReady(Result<IoResult, QueueError>),
                Deleted(usize),
            }

            let event = poll_fn(|cx| {
                for (sq_idx, sq) in &mut state.sqs {
                    if !sq.deleting && sq.io_count < MAX_IO_QUEUE_DEPTH {
                        if let Poll::Ready(r) = sq.sq.poll_next(cx) {
                            return Poll::Ready(Event::Sq(sq_idx, r));
                        }
                    } else if sq.deleting && sq.io_count == 0 {
                        return Poll::Ready(Event::Deleted(sq_idx));
                    }
                }
                if let Poll::Ready(Some(r)) = state.ios.poll_next_unpin(cx) {
                    return Poll::Ready(Event::Io(r));
                }
                if !state.completions.is_empty() {
                    if let Poll::Ready(r) = state.cq.poll_ready(cx) {
                        return Poll::Ready(Event::CompletionReady(
                            r.map(|()| state.completions.pop_front().unwrap()),
                        ));
                    }
                }
                Poll::Pending
            })
            .await;

            let io_result = match event {
                Event::Io(io_result) => io_result,
                Event::CompletionReady(r) => r?,
                Event::Deleted(sq_idx) => {
                    let sq = state.sqs.remove(sq_idx);
                    self.admin_response.send(sq.sqid);
                    continue;
                }
                Event::Sq(sq_idx, r) => {
                    let command = r?;
                    let cid = command.cdw0.cid();
                    state.sqs[sq_idx].io_count += 1;

                    if let Some(ns) = state.namespaces.get(&command.nsid) {
                        let ns = ns.clone();
                        let io = Box::pin(async move {
                            let result = ns
                                .nvm_command(MAX_DATA_TRANSFER_SIZE, &command)
                                .await
                                .unwrap_or_else(|err| {
                                    tracelimit::warn_ratelimited!(
                                        error = &err as &dyn std::error::Error,
                                        cid,
                                        nsid = command.nsid,
                                        opcode = ?nvm::NvmOpcode(command.cdw0.opcode()),
                                        "io error"
                                    );
                                    err.into()
                                });
                            IoResult {
                                sq_idx,
                                cid,
                                result,
                            }
                        });
                        state.ios.push(io);
                        continue;
                    }

                    // No namespace behind the NSID: synthesize the completion
                    // inline. `io_count` was already incremented above so the
                    // unconditional decrement on the completion-posting path
                    // (or in `delete_sq`/`state.completions` drain) balances.
                    //
                    // NVMe Base 2.1 section 3.2.1.5: an invalid NSID (0h or
                    // above NN) fails with Invalid Namespace or Format, an
                    // inactive one (valid, nothing attached) with Invalid
                    // Field in Command. FFFFFFFFh is neither (3.2.1.2): only
                    // Flush and Cancel may support it (NVM Command Set 1.1
                    // Figure 21, notes 2 and 4), and this device has no
                    // Cancel, so Figure 92 fails it with Invalid Field in
                    // Command. Flush is the exception: Identify reports Flush
                    // Behavior 10b (Figure 312, VWC), which fails it with
                    // Invalid Namespace or Format (section 7.2). This runs
                    // before opcode dispatch, so an unsupported opcode also
                    // gets its NSID's answer (section 4.2.3 lets the
                    // controller choose when several apply). Each answer
                    // sets Do Not Retry: the same command sent again names
                    // the same NSID and fails the same way.
                    let status = match command.nsid {
                        BROADCAST_NSID
                            if nvm::NvmOpcode(command.cdw0.opcode()) == nvm::NvmOpcode::FLUSH =>
                        {
                            spec::Status::INVALID_NAMESPACE_OR_FORMAT
                        }
                        BROADCAST_NSID => spec::Status::INVALID_FIELD_IN_COMMAND,
                        nsid if nsid == 0 || nsid > MAX_NSID => {
                            spec::Status::INVALID_NAMESPACE_OR_FORMAT
                        }
                        _ => spec::Status::INVALID_FIELD_IN_COMMAND,
                    };
                    IoResult {
                        cid,
                        sq_idx,
                        result: NvmeError::do_not_retry(status).into(),
                    }
                }
            };

            let sq = &mut state.sqs[io_result.sq_idx];
            let completion = spec::Completion {
                dw0: io_result.result.dw[0],
                dw1: io_result.result.dw[1],
                sqhd: sq.sq.sqhd(),
                sqid: sq.sqid,
                cid: io_result.cid,
                status: io_result.result.completion_status(),
            };

            match state.cq.write(completion) {
                Ok(true) => {}
                Ok(false) => {
                    if !sq.deleting {
                        state.completions.push_back(io_result);
                        continue;
                    }
                    tracelimit::warn_ratelimited!("dropped i/o completion during queue deletion");
                }
                Err(err) => {
                    state.completions.push_back(io_result);
                    return Err(err.into());
                }
            }

            sq.io_count -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pal_async::async_test;
    use test_with_tracing::test;

    #[async_test]
    async fn removal_drain_preserves_guest_completion() {
        let mem = GuestMemory::allocate(0x3000);
        let doorbells = Arc::new(RwLock::new(DoorbellMemory::new(4)));
        let mut state = IoState::new(&mem, doorbells, 0x1000, 2, 1, None, BTreeMap::new());
        let sq = state.create_sq(1, 0x2000, 2);
        state.push_test_io(sq, async {});
        state.drain_for_removal().await;

        let mut handler = IoHandler::new(mem.clone(), mesh::channel().0);
        StopTask::run_unstoppable(async |stop| {
            let check = stop.check_handle().unwrap();
            assert!(
                futures::poll!(std::pin::pin!(handler.process(&mut state, &check))).is_pending()
            );
        })
        .await;
        let completion: spec::Completion = mem.read_plain(0x1000).unwrap();
        assert_eq!(completion.cid, 0);
        assert_eq!(completion.sqid, 1);
        assert_eq!(completion.status.status(), spec::Status::SUCCESS.0);
        assert!(completion.status.phase());
        assert_eq!(state.sqs[sq].io_count, 0);
    }
}

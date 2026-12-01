// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! NVMe submission and completion queue types.

use crate::DOORBELL_STRIDE_BITS;
use crate::spec;
use guestmem::GuestMemory;
use guestmem::GuestMemoryError;
use guestmem::cached::CachedRange;
use guestmem::cached::with_access;
use inspect::Inspect;
use parking_lot::RwLock;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::task::ready;
use thiserror::Error;
use vmcore::interrupt::Interrupt;

pub struct DoorbellMemory {
    mem: GuestMemory,
    private_mem: GuestMemory,
    offset: u64,
    event_idx_offset: Option<u64>,
    wakers: Vec<Option<Waker>>,
    generation: u64,
}

pub struct InvalidDoorbell;

impl DoorbellMemory {
    pub fn new(num_qids: u16) -> Self {
        let private_mem = GuestMemory::allocate((num_qids as usize) << DOORBELL_STRIDE_BITS);
        Self {
            mem: private_mem.clone(),
            private_mem,
            offset: 0,
            event_idx_offset: None,
            wakers: (0..num_qids).map(|_| None).collect(),
            generation: 0,
        }
    }

    pub fn reset(&mut self) {
        let Self {
            mem,
            private_mem,
            offset,
            event_idx_offset,
            wakers,
            generation,
        } = self;
        private_mem
            .fill_at(0, 0, wakers.len() << DOORBELL_STRIDE_BITS)
            .expect("private doorbell memory must be writable");
        *mem = private_mem.clone();
        *offset = 0;
        *event_idx_offset = None;
        wakers.fill(None);
        *generation = generation
            .checked_add(1)
            .expect("doorbell generation exhausted");
    }

    /// Update the memory used to store the doorbell values. This is used to
    /// support shadow doorbells, where the values are directly in guest memory.
    pub fn replace_mem(
        &mut self,
        mem: GuestMemory,
        offset: u64,
        event_idx_offset: Option<u64>,
    ) -> Result<(), GuestMemoryError> {
        // Copy the current doorbell values into the new memory.
        let len = self.wakers.len() << DOORBELL_STRIDE_BITS;
        let mut current = vec![0; len];
        self.mem.read_at(self.offset, &mut current)?;
        mem.write_at(offset, &current)?;
        if let Some(event_idx_offset) = event_idx_offset {
            // Catch eventidx up to the current doorbell value.
            mem.write_at(event_idx_offset, &current)?;
        }
        self.mem = mem;
        self.offset = offset;
        self.event_idx_offset = event_idx_offset;
        self.generation = self
            .generation
            .checked_add(1)
            .expect("doorbell generation exhausted");
        Ok(())
    }

    pub fn try_write(&self, db_id: u16, value: u32) -> Result<(), InvalidDoorbell> {
        if (db_id as usize) >= self.wakers.len() {
            return Err(InvalidDoorbell);
        }
        self.write(db_id, value);
        Ok(())
    }

    fn write(&self, db_id: u16, value: u32) {
        assert!((db_id as usize) < self.wakers.len());
        let addr = self
            .offset
            .wrapping_add((db_id as u64) << DOORBELL_STRIDE_BITS);
        if let Err(err) = self.mem.write_plain(addr, &value) {
            tracelimit::error_ratelimited!(
                error = &err as &dyn std::error::Error,
                "failed to write doorbell memory"
            );
        }
        if let Some(waker) = &self.wakers[db_id as usize] {
            waker.wake_by_ref();
        }
    }

    fn read(&self, db_id: u16) -> Option<u32> {
        assert!((db_id as usize) < self.wakers.len());
        self.mem
            .read_plain(
                self.offset
                    .wrapping_add((db_id as u64) << DOORBELL_STRIDE_BITS),
            )
            .inspect_err(|err| {
                tracelimit::error_ratelimited!(
                    error = err as &dyn std::error::Error,
                    "failed to read doorbell memory"
                );
            })
            .ok()
    }

    fn read_event_idx(&self, db_id: u16) -> Option<u32> {
        assert!((db_id as usize) < self.wakers.len());
        self.mem
            .read_plain(
                self.event_idx_offset?
                    .wrapping_add((db_id as u64) << DOORBELL_STRIDE_BITS),
            )
            .inspect_err(|err| {
                tracelimit::error_ratelimited!(
                    error = err as &dyn std::error::Error,
                    "failed to read doorbell memory"
                );
            })
            .ok()
    }
}

#[derive(Inspect)]
#[inspect(extra = "Self::inspect_shadow")]
struct DoorbellState {
    #[inspect(hex)]
    current: u32,
    #[inspect(hex)]
    event_idx: u32,
    db_id: u16,
    db_offset: u64,
    #[inspect(hex)]
    len: u32,
    #[inspect(skip)]
    doorbells: Arc<RwLock<DoorbellMemory>>,
    #[inspect(skip)]
    registered_waker: Option<Waker>,
    #[inspect(skip)]
    cache: Option<DoorbellCache>,
}

struct DoorbellCache {
    generation: u64,
    value: Option<CachedRange>,
    event_idx: Option<CachedRange>,
}

fn cache_range(mem: &GuestMemory, gpa: u64, len: usize) -> Option<CachedRange> {
    match mem.cache_range(gpa, len) {
        Ok(cache) => Some(cache),
        Err(err) => {
            // A queue can span GuestMemory regions even though a cache cannot.
            tracing::debug!(
                error = &err as &dyn std::error::Error,
                "NVMe metadata range cannot be cached; using ordinary guest memory"
            );
            None
        }
    }
}

impl DoorbellState {
    fn inspect_shadow(&self, resp: &mut inspect::Response<'_>) {
        resp.field_with("doorbell", || {
            self.doorbells.read().read(self.db_id).map(inspect::AsHex)
        })
        .field_with("shadow_event_idx", || {
            self.doorbells
                .read()
                .read_event_idx(self.db_id)
                .map(inspect::AsHex)
        });
    }

    fn new(doorbells: Arc<RwLock<DoorbellMemory>>, db_id: u16, len: u32) -> Self {
        Self {
            current: 0,
            event_idx: 0,
            len,
            doorbells,
            registered_waker: None,
            cache: None,
            db_id,
            db_offset: (db_id as u64) << DOORBELL_STRIDE_BITS,
        }
    }

    fn probe_inner(&mut self, update_event_idx: bool) -> Option<u32> {
        let doorbell = self.doorbells.read();
        if self
            .cache
            .as_ref()
            .is_none_or(|cache| cache.generation != doorbell.generation)
        {
            self.cache = Some(DoorbellCache {
                generation: doorbell.generation,
                value: cache_range(
                    &doorbell.mem,
                    doorbell.offset.wrapping_add(self.db_offset),
                    4,
                ),
                event_idx: doorbell.event_idx_offset.and_then(|offset| {
                    cache_range(&doorbell.mem, offset.wrapping_add(self.db_offset), 4)
                }),
            });
        }
        let cache = self.cache.as_mut().unwrap();
        with_access(|scope| {
            let value = cache.value.as_mut().map(|cache| cache.access(scope));
            let read = || {
                value
                    .as_ref()
                    .map_or_else(
                        || {
                            doorbell
                                .mem
                                .read_plain(doorbell.offset.wrapping_add(self.db_offset))
                        },
                        |value| value.read_plain::<u32>(0),
                    )
                    .inspect_err(|err| {
                        tracelimit::error_ratelimited!(
                            error = err as &dyn std::error::Error,
                            "failed to read doorbell memory"
                        );
                    })
                    .ok()
            };
            let val = read()?;
            if val != self.current {
                return Some(val);
            }
            if self.event_idx == val || !update_event_idx {
                return None;
            }
            let offset = doorbell.event_idx_offset?;
            // Publish the event index and recheck in the same admission.
            let result = match cache.event_idx.as_mut() {
                Some(cache) => cache.access(scope).write_plain(0, &val),
                None => doorbell
                    .mem
                    .write_plain(offset.wrapping_add(self.db_offset), &val),
            };
            if let Err(err) = result {
                tracelimit::error_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    "failed to write event_idx memory"
                );
            }
            self.event_idx = val;
            std::sync::atomic::fence(Ordering::SeqCst);
            let val = read()?;
            if val != self.current { Some(val) } else { None }
        })
    }

    fn probe(&mut self, update_event_idx: bool) -> Result<bool, QueueError> {
        // If shadow doorbells are in use, use that instead of what was written to the doorbell
        // register, as it may be more current.
        if let Some(val) = self.probe_inner(update_event_idx) {
            if val >= self.len {
                return Err(QueueError::InvalidDoorbell { val, len: self.len });
            }
            self.current = val;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), QueueError>> {
        // Ensure we get woken up whenever the doorbell is written to.
        if self
            .registered_waker
            .as_ref()
            .is_none_or(|w| !cx.waker().will_wake(w))
        {
            let _old_waker =
                self.doorbells.write().wakers[self.db_id as usize].replace(cx.waker().clone());
            self.registered_waker = Some(cx.waker().clone());
        }
        if !self.probe(true)? {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}

#[derive(Inspect)]
pub struct SubmissionQueue {
    tail: DoorbellState,
    mem: GuestMemory,
    cache: Option<CachedRange>,
    #[inspect(hex)]
    head: u32,
    #[inspect(hex)]
    gpa: u64,
}

#[derive(Debug, Error)]
pub enum QueueError {
    #[error("invalid doorbell value {val:#x}, len {len:#x}")]
    InvalidDoorbell { val: u32, len: u32 },
    #[error("queue access error")]
    Memory(#[source] GuestMemoryError),
}

impl SubmissionQueue {
    pub fn new(cq: &CompletionQueue, db_id: u16, gpa: u64, len: u16) -> Self {
        let doorbells = cq.head.doorbells.clone();
        let mem = cq.mem.clone();
        doorbells.read().write(db_id, 0);
        let cache = cache_range(&mem, gpa, usize::from(len) * size_of::<spec::Command>());
        Self {
            tail: DoorbellState::new(doorbells, db_id, len.into()),
            head: 0,
            gpa,
            mem,
            cache,
        }
    }

    /// This function returns a future for the next entry in the submission queue.  It also
    /// has a side effect of updating the tail.
    pub fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<spec::Command, QueueError>> {
        let tail = self.tail.current;
        if tail == self.head {
            ready!(self.tail.poll(cx))?;
        }
        let offset = self.head as u64 * size_of::<spec::Command>() as u64;
        let command = with_access(|scope| match self.cache.as_mut() {
            Some(cache) => cache.access(scope).read_plain(offset),
            None => self.mem.read_plain(self.gpa.wrapping_add(offset)),
        })
        .map_err(QueueError::Memory)?;

        self.head = advance(self.head, self.tail.len);
        Poll::Ready(Ok(command))
    }

    pub fn sqhd(&self) -> u16 {
        self.head as u16
    }
}

#[derive(Inspect)]
pub struct CompletionQueue {
    #[inspect(hex)]
    tail: u32,
    head: DoorbellState,
    phase: bool,
    #[inspect(hex)]
    gpa: u64,
    #[inspect(with = "Option::is_some")]
    interrupt: Option<Interrupt>,
    mem: GuestMemory,
    cache: Option<CachedRange>,
}

impl CompletionQueue {
    pub fn new(
        doorbells: Arc<RwLock<DoorbellMemory>>,
        db_id: u16,
        mem: GuestMemory,
        interrupt: Option<Interrupt>,
        gpa: u64,
        len: u16,
    ) -> Self {
        doorbells.read().write(db_id, 0);
        let cache = cache_range(&mem, gpa, usize::from(len) * size_of::<spec::Completion>());
        Self {
            tail: 0,
            head: DoorbellState::new(doorbells, db_id, len.into()),
            phase: true,
            gpa,
            interrupt,
            mem,
            cache,
        }
    }

    /// Wait for free completions.
    pub fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), QueueError>> {
        let next_tail = advance(self.tail, self.head.len);
        if self.head.current == next_tail {
            ready!(self.head.poll(cx))?;
        }
        Poll::Ready(Ok(()))
    }

    pub fn write(&mut self, mut data: spec::Completion) -> Result<bool, QueueError> {
        let next = advance(self.tail, self.head.len);
        // Check the doorbell register instead of requiring the caller to
        // go around the slow path and call `poll_ready`.
        if self.head.current == next && !self.head.probe(false)? {
            return Ok(false);
        }
        data.status.set_phase(self.phase);

        // Atomically write the low part of the completion entry first, then the
        // high part, using release fences to ensure ordering.
        //
        // This is necessary to ensure the guest can observe the full completion
        // once it observes the phase bit change (which is in the high part).
        let [low, high]: [u64; 2] = zerocopy::transmute!(data);
        let offset = self.tail as u64 * size_of::<spec::Completion>() as u64;
        with_access(|scope| {
            let cache = self.cache.as_mut().map(|cache| cache.access(scope));
            let write = |offset, value: &u64| match &cache {
                Some(cache) => cache.write_plain(offset, value),
                None => self.mem.write_plain(self.gpa.wrapping_add(offset), value),
            };
            write(offset, &low)?;
            std::sync::atomic::fence(Ordering::Release);
            write(offset + 8, &high)?;
            std::sync::atomic::fence(Ordering::Release);
            Ok(())
        })
        .map_err(QueueError::Memory)?;

        if let Some(interrupt) = &self.interrupt {
            interrupt.deliver();
        }
        self.tail = next;
        if self.tail == 0 {
            self.phase = !self.phase;
        }
        Ok(true)
    }
}

fn advance(n: u32, l: u32) -> u32 {
    if n + 1 < l { n + 1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;
    use zerocopy::FromZeros;

    #[test]
    fn queues_preserve_commands_completions_and_fallback() {
        let memory = GuestMemory::allocate(8192);
        for memory in [memory.clone(), memory.subrange(0, 8192, false).unwrap()] {
            let doorbells = Arc::new(RwLock::new(DoorbellMemory::new(2)));
            let mut cq = CompletionQueue::new(doorbells.clone(), 1, memory.clone(), None, 0, 4);
            let mut sq = SubmissionQueue::new(&cq, 0, 4096, 4);
            let mut cx = Context::from_waker(Waker::noop());
            for slot in 0..2 {
                let mut command = spec::Command::new_zeroed();
                command.cdw0.set_cid(10 + slot);
                memory
                    .write_plain(4096 + u64::from(slot) * 64, &command)
                    .unwrap();
                assert!(doorbells.read().try_write(0, u32::from(slot) + 1).is_ok());
                let Poll::Ready(Ok(command)) = sq.poll_next(&mut cx) else {
                    panic!("command not available");
                };
                assert_eq!(command.cdw0.cid(), 10 + slot);
                let mut completion = spec::Completion::new_zeroed();
                completion.cid = command.cdw0.cid();
                assert!(cq.write(completion).unwrap());
            }
            let mut command = spec::Command::new_zeroed();
            command.cdw0.set_cid(42);
            memory.write_plain(4096 + 2 * 64, &command).unwrap();
            assert!(doorbells.read().try_write(0, 3).is_ok());
            let Poll::Ready(Ok(command)) = sq.poll_next(&mut cx) else {
                panic!("command not available");
            };
            assert_eq!(command.cdw0.cid(), 42);
            let mut completion = spec::Completion::new_zeroed();
            completion.cid = 42;
            assert!(cq.write(completion).unwrap());
            let completion = memory.read_plain::<spec::Completion>(2 * 16).unwrap();
            assert_eq!(completion.cid, 42);
            assert!(completion.status.phase());
        }
    }

    #[test]
    fn per_queue_doorbells_follow_configuration_and_reset() {
        let first = GuestMemory::allocate(8192);
        let second = GuestMemory::allocate(8192);
        let doorbells = Arc::new(RwLock::new(DoorbellMemory::new(4)));
        let mut queues = [0, 2].map(|id| DoorbellState::new(doorbells.clone(), id, 16));
        for queue in &mut queues {
            assert!(!queue.probe(true).unwrap());
        }
        doorbells
            .write()
            .replace_mem(first.clone(), 128, Some(512))
            .unwrap();
        for (index, queue) in queues.iter_mut().enumerate() {
            let offset = queue.db_offset;
            first
                .write_plain(128 + offset, &(index as u32 + 1))
                .unwrap();
            assert!(queue.probe(true).unwrap());
            assert!(!queue.probe(true).unwrap());
            assert_eq!(
                first.read_plain::<u32>(512 + offset).unwrap(),
                index as u32 + 1
            );
        }
        doorbells
            .write()
            .replace_mem(second.clone(), 256, Some(768))
            .unwrap();
        for queue in &mut queues {
            let offset = queue.db_offset;
            first.write_plain(128 + offset, &9u32).unwrap();
            first.write_plain(512 + offset, &99u32).unwrap();
            second.write_plain(256 + offset, &6u32).unwrap();
            assert!(queue.probe(true).unwrap());
            assert_eq!(queue.current, 6);
            assert!(!queue.probe(true).unwrap());
            assert_eq!(second.read_plain::<u32>(768 + offset).unwrap(), 6);
            assert_eq!(first.read_plain::<u32>(512 + offset).unwrap(), 99);
        }
        let generation = doorbells.read().generation;
        assert!(
            doorbells
                .write()
                .replace_mem(GuestMemory::allocate(4096), 4096, None)
                .is_err()
        );
        assert_eq!(doorbells.read().generation, generation);
        doorbells
            .write()
            .replace_mem(second.clone(), 1024, None)
            .unwrap();
        for queue in &mut queues {
            second.write_plain(1024 + queue.db_offset, &7u32).unwrap();
            assert!(queue.probe(true).unwrap());
            assert_eq!(queue.current, 7);
            assert!(!queue.probe(true).unwrap());
            assert_eq!(second.read_plain::<u32>(768 + queue.db_offset).unwrap(), 6);
        }
        doorbells.write().reset();
        for queue in &mut queues {
            second.write_plain(256 + queue.db_offset, &9u32).unwrap();
            assert!(queue.probe(true).unwrap());
            assert_eq!(queue.current, 0);
            assert!(!queue.probe(true).unwrap());
            assert_eq!(second.read_plain::<u32>(768 + queue.db_offset).unwrap(), 6);
        }
    }

    #[test]
    fn queue_access_errors_do_not_advance_cursors() {
        let memory = GuestMemory::allocate(4096);
        let doorbells = Arc::new(RwLock::new(DoorbellMemory::new(2)));
        let mut cq = CompletionQueue::new(doorbells.clone(), 1, memory.clone(), None, 4096 - 8, 4);
        let mut sq = SubmissionQueue::new(&cq, 0, 4096 - 32, 4);
        assert!(doorbells.read().try_write(0, 1).is_ok());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            sq.poll_next(&mut cx),
            Poll::Ready(Err(QueueError::Memory(_)))
        ));
        assert_eq!(sq.sqhd(), 0);
        let mut completion = spec::Completion::new_zeroed();
        completion.dw0 = 123;
        assert!(matches!(cq.write(completion), Err(QueueError::Memory(_))));
        assert_eq!(cq.tail, 0);
        assert!(cq.phase);
        assert_eq!(memory.read_plain::<u64>(4096 - 8).unwrap(), 123);
    }

    #[test]
    fn queues_spanning_memory_regions_retain_ordinary_access() {
        let memory = GuestMemory::new_multi_region(
            "queue-regions",
            4096,
            vec![
                Some(guestmem::AlignedHeapMemory::new(4096)),
                Some(guestmem::AlignedHeapMemory::new(4096)),
            ],
        )
        .unwrap();
        let doorbells = Arc::new(RwLock::new(DoorbellMemory::new(2)));
        let mut cq = CompletionQueue::new(doorbells.clone(), 1, memory.clone(), None, 4096 - 32, 4);
        let mut sq = SubmissionQueue::new(&cq, 0, 4096 - 128, 4);
        assert!(cq.cache.is_none());
        assert!(sq.cache.is_none());
        let mut cx = Context::from_waker(Waker::noop());
        let mut command = spec::Command::new_zeroed();
        command.cdw0.set_cid(42);
        memory.write_plain(4096 - 128, &command).unwrap();
        assert!(doorbells.read().try_write(0, 1).is_ok());
        let Poll::Ready(Ok(command)) = sq.poll_next(&mut cx) else {
            panic!("valid command in an uncacheable queue not available");
        };
        assert_eq!(command.cdw0.cid(), 42);
        let mut completion = spec::Completion::new_zeroed();
        completion.cid = command.cdw0.cid();
        assert!(cq.write(completion).unwrap());
        assert_eq!(
            memory
                .read_plain::<spec::Completion>(4096 - 32)
                .unwrap()
                .cid,
            42
        );
    }
}

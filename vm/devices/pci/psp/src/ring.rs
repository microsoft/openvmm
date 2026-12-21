// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::CommandBackend;
use crate::QueuePages;
use crate::RingMemory;
use crate::RingQueue;
use crate::spec::CommandFlags;
use crate::spec::CommandId;
use crate::spec::CommandResponse;
use crate::spec::CommandStatus;
use crate::spec::RingBufferCommand;
use crate::spec::RingBufferFlags;
use crate::spec::RingControl;
use crate::spec::RingDescriptor;
use crate::spec::RingFlags;
use crate::spec::RingHead;
use crate::spec::RingStatus;
use crate::spec::RingTail;
use std::task::Context;
use std::task::Poll;

pub(crate) struct RingSetup {
    low: QueuePages,
    high: Option<QueuePages>,
    low_threshold: u16,
    high_threshold: Option<u16>,
    interrupt_on_empty: bool,
}

impl RingSetup {
    fn decode(bytes: [u8; 40]) -> Result<Self, CommandStatus> {
        let cmd: RingBufferCommand = zerocopy::transmute!(bytes);
        let flags = RingBufferFlags::from_bits(cmd.flags.get());
        if cmd.low_size != 1 || cmd.high_size > 1 || flags.reserved() != 0 {
            return Err(CommandStatus::INVALID_PARAM);
        }
        let low = QueuePages {
            commands: cmd.low_commands.get(),
            status: cmd.low_status.get(),
        };
        let high = (cmd.high_size == 1).then_some(QueuePages {
            commands: cmd.high_commands.get(),
            status: cmd.high_status.get(),
        });
        for pages in std::iter::once(low).chain(high) {
            if !pages.commands.is_multiple_of(4096) || !pages.status.is_multiple_of(4096) {
                return Err(CommandStatus::INVALID_ADDRESS);
            }
        }
        Ok(Self {
            low,
            high,
            low_threshold: cmd.low_threshold.get(),
            high_threshold: high.map(|_| cmd.high_threshold.get()),
            interrupt_on_empty: flags.interrupt_on_empty(),
        })
    }
}

pub(crate) struct Ring {
    memory: Box<dyn RingMemory>,
    low_threshold: u16,
    high_threshold: Option<u16>,
    interrupt_on_empty: bool,
    state: RingState,
    control: RingControl,
    head: RingHead,
    tail: RingTail,
    work: Option<Work>,
}

#[derive(Clone, Copy)]
enum RingState {
    Configured,
    Processing,
    Idle,
    Exiting(RingExit),
}

#[derive(Clone, Copy)]
pub(crate) enum RingExit {
    Control,
    Mailbox { id: CommandId, ioc: bool },
    Shutdown,
    MemoryError(CommandStatus),
}

#[derive(Clone, Copy)]
enum Work {
    Read(RingQueue),
    Execute(RingQueue, RingDescriptor),
    Publish(RingQueue, RingFlags, CommandId, CommandStatus),
}

pub(crate) struct RingPoll {
    pub interrupt: bool,
    pub exit: Option<RingExit>,
}

impl Ring {
    pub fn poll_setup(
        cx: &mut Context<'_>,
        backend: &mut dyn CommandBackend,
        address: u64,
        setup: &mut Option<RingSetup>,
    ) -> Poll<Result<Self, CommandStatus>> {
        let setup = match setup {
            Some(setup) => setup,
            None => {
                let bytes = std::task::ready!(backend.poll_read_ring_buffer(cx, address))
                    .map_err(CommandStatus)?;
                setup.insert(RingSetup::decode(bytes)?)
            }
        };
        let memory = std::task::ready!(backend.poll_acquire_ring(cx, setup.low, setup.high))
            .map_err(CommandStatus)?;
        Poll::Ready(Ok(Self {
            memory,
            low_threshold: setup.low_threshold,
            high_threshold: setup.high_threshold,
            interrupt_on_empty: setup.interrupt_on_empty,
            state: RingState::Configured,
            control: RingControl::new(),
            head: RingHead::new()
                .with_low_running(true)
                .with_high_running(setup.high_threshold.is_some()),
            tail: RingTail::new(),
            work: None,
        }))
    }

    pub fn head(&self) -> u32 {
        self.head.into_bits()
    }

    pub fn tail(&self) -> u32 {
        self.tail.into_bits()
    }

    pub fn write_tail(&mut self, tail: RingTail) {
        // A running engine samples live tails. Only RBCtl starts an idle scan.
        self.tail = tail;
    }

    pub fn write_control(&mut self, control: RingControl) -> bool {
        if matches!(self.state, RingState::Exiting(_)) {
            return false;
        }
        if control.is_valid() {
            self.control = control;
            self.state = RingState::Processing;
        } else {
            // AMD 55766 section 4.2, Table 9 and the exit rules. Keep
            // the last valid control settings for any in-flight completion.
            let command = CommandResponse::from_bits(control.into_bits());
            self.state = RingState::Exiting(if command.response() {
                RingExit::Control
            } else {
                RingExit::Mailbox {
                    id: command.command_id(),
                    ioc: CommandFlags::from_bits(command.payload()).interrupt_on_completion(),
                }
            });
            if matches!(self.work, Some(Work::Read(_))) {
                self.work = None;
            }
        }
        true
    }

    fn eligible(&self, queue: RingQueue) -> bool {
        match queue {
            RingQueue::Low => {
                self.head.low_running() && !self.control.low_resume() && self.depth(queue) != 0
            }
            RingQueue::High => {
                self.head.high_running() && !self.control.high_resume() && self.depth(queue) != 0
            }
        }
    }

    fn index(&self, queue: RingQueue) -> u8 {
        match queue {
            RingQueue::Low => self.head.low(),
            RingQueue::High => self.head.high(),
        }
    }

    fn depth(&self, queue: RingQueue) -> u8 {
        let tail = match queue {
            RingQueue::Low => self.tail.low(),
            RingQueue::High => self.tail.high(),
        };
        tail.wrapping_sub(self.index(queue))
    }

    fn next_queue(&self) -> Option<RingQueue> {
        [RingQueue::High, RingQueue::Low]
            .into_iter()
            .find(|&queue| self.eligible(queue))
    }

    /// Performs at most one command. A blocked step retains its inputs and an
    /// already executed command retains its status until publication.
    pub fn poll(&mut self, cx: &mut Context<'_>, backend: &mut dyn CommandBackend) -> RingPoll {
        let mut result = RingPoll {
            interrupt: false,
            exit: None,
        };
        if matches!(self.state, RingState::Configured | RingState::Idle) {
            return result;
        }

        if matches!(self.state, RingState::Processing) {
            if self.control.low_resume() && !self.head.low_running() {
                self.head.set_low_running(true);
                result.interrupt = true;
            }
            if self.high_threshold.is_some()
                && self.control.high_resume()
                && !self.head.high_running()
            {
                self.head.set_high_running(true);
                result.interrupt = true;
            }
            if self.work.is_none() {
                self.work = self.next_queue().map(Work::Read);
            }
        }

        if let Some(Work::Read(queue)) = self.work {
            let index = self.index(queue);
            let Poll::Ready(descriptor) = self.memory.poll_read_descriptor(cx, queue, index) else {
                return result;
            };
            match descriptor {
                Ok(bytes) => {
                    if self.control.clear_interrupt_status() {
                        self.head.set_all_empty(false);
                        self.head.set_command_done(false);
                        self.head.set_queue_paused(false);
                        self.head.set_queue_near_empty(false);
                    }
                    self.work = Some(Work::Execute(queue, zerocopy::transmute!(bytes)));
                }
                Err(status) => {
                    self.work = None;
                    self.state = RingState::Exiting(RingExit::MemoryError(CommandStatus(status)));
                }
            }
        }
        if let Some(Work::Execute(queue, descriptor)) = self.work {
            let flags = RingFlags::from_bits(descriptor.flags.get());
            let command = CommandId(descriptor.command.get());
            let status = if flags.reserved() != 0 {
                CommandStatus::INVALID_PARAM
            } else if command == CommandId::RING_BUFFER {
                CommandStatus::INVALID_COMMAND
            } else {
                let Poll::Ready(status) =
                    backend.poll_execute(cx, command.0.into(), descriptor.address.get())
                else {
                    return result;
                };
                CommandStatus(status)
            };
            self.work = Some(Work::Publish(queue, flags, command, status));
        }
        if let Some(Work::Publish(queue, flags, command, status)) = self.work {
            let entry = RingStatus {
                status: status.0.into(),
                reserved: [0; 14],
            };
            let index = self.index(queue);
            let bytes = zerocopy::transmute!(entry);
            let Poll::Ready(written) = self.memory.poll_write_status(cx, queue, index, &bytes)
            else {
                return result;
            };
            self.work = None;
            match written {
                Ok(()) => {
                    result.interrupt |= self.complete(queue, flags, status);
                    if command == CommandId::SHUTDOWN
                        && status == CommandStatus::SUCCESS
                        && !matches!(self.state, RingState::Exiting(_))
                    {
                        self.state = RingState::Exiting(RingExit::Shutdown);
                    }
                }
                Err(status) => {
                    self.state = RingState::Exiting(RingExit::MemoryError(CommandStatus(status)));
                }
            }
        }

        if let RingState::Exiting(reason) = self.state {
            result.exit = Some(reason);
        } else if self.next_queue().is_some() {
            cx.waker().wake_by_ref();
        } else {
            self.state = RingState::Idle;
        }
        result
    }

    fn complete(&mut self, queue: RingQueue, flags: RingFlags, status: CommandStatus) -> bool {
        let index = self.index(queue).wrapping_add(1);
        match queue {
            RingQueue::Low => self.head.set_low(index),
            RingQueue::High => self.head.set_high(index),
        }
        let mut interrupt = flags.interrupt_on_completion();
        if interrupt {
            self.head.set_command_done(true);
        }
        if status != CommandStatus::SUCCESS && !flags.continue_on_error() {
            match queue {
                RingQueue::Low => self.head.set_low_running(false),
                RingQueue::High => self.head.set_high_running(false),
            }
            self.head.set_queue_paused(true);
            interrupt = true;
        }
        if self.interrupt_on_empty
            && self.depth(RingQueue::Low) == 0
            && (self.high_threshold.is_none() || self.depth(RingQueue::High) == 0)
        {
            self.head.set_all_empty(true);
            interrupt = true;
        }
        if (self.control.low_free_interrupt_enable()
            && u16::from(self.depth(RingQueue::Low)) < self.low_threshold)
            || (self.control.high_free_interrupt_enable()
                && self
                    .high_threshold
                    .is_some_and(|threshold| u16::from(self.depth(RingQueue::High)) < threshold))
        {
            self.head.set_queue_near_empty(true);
            interrupt = true;
        }
        interrupt
    }
}

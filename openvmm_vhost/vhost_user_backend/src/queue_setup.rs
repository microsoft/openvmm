// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Per-queue readiness state machine for vhost-user.
//!
//! Each virtio queue accumulates setup messages (SET_VRING_NUM, SET_VRING_ADDR,
//! SET_VRING_KICK, etc.) before it can be started. This module tracks that
//! state and produces `QueueResources` + `QueueState` when all required fields
//! are present.

use crate::memory::VhostUserMemory;
use crate::memory::va_to_gpa;
use crate::protocol::VhostUserVringAddr;
use anyhow::Context as _;
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use pal_async::driver::Driver;
use pal_async::driver::PollImpl;
use pal_async::fd::PollFdReady;
use pal_async::interest::{InterestSlot, PollEvents};
use pal_event::Event;
use std::os::fd::{AsFd, AsRawFd};
use std::task::{Context, Poll};
use virtio::QueueResources;
use virtio::queue::QueueParams;
use virtio::queue::QueueState;
use vmcore::interrupt::Interrupt;

/// Accumulated vring setup state for a single queue.
pub struct QueueSetup {
    /// Queue size from SET_VRING_NUM.
    size: Option<u16>,
    /// Frontend addresses remain valid across changes in VA-to-GPA translation.
    addrs: Option<VhostUserVringAddr>,
    /// Kick eventfd from SET_VRING_KICK.
    kick: Option<Kick>,
    /// `None` until SET_VRING_CALL; explicit NOFD installs a null interrupt.
    call: Option<Interrupt>,
    /// Raw value from SET_VRING_BASE.
    ///
    /// For split ring: low 16 bits = avail index.
    /// For packed ring: bits 0-15 = avail state (index + wrap),
    ///                  bits 16-31 = used state (index + wrap).
    base: u32,
    /// Protocol started state, independent of SET_VRING_ENABLE.
    started: bool,
    /// Whether the device's queue worker is currently active.
    active: bool,
    pub enabled: bool,
    /// The data plane has seen its first kick since GET_VRING_BASE.
    kicked: bool,
    /// Queue state saved when the queue was stopped via
    /// SET_VRING_ENABLE(0). GET_VRING_BASE returns this if the queue
    /// has already been stopped.
    saved_state: Option<QueueState>,
}

struct RingGpas {
    desc_addr: u64,
    avail_addr: u64,
    used_addr: u64,
}

impl RingGpas {
    fn translate(addr: &VhostUserVringAddr, memory: &VhostUserMemory) -> anyhow::Result<Self> {
        Ok(Self {
            desc_addr: va_to_gpa(&memory.regions, addr.desc_user_addr)
                .context("SET_VRING_ADDR desc")?,
            avail_addr: va_to_gpa(&memory.regions, addr.avail_user_addr)
                .context("SET_VRING_ADDR avail")?,
            used_addr: va_to_gpa(&memory.regions, addr.used_user_addr)
                .context("SET_VRING_ADDR used")?,
        })
    }
}

struct Kick {
    // Drop the readiness registration before closing its fd.
    ready: Option<PollImpl<dyn PollFdReady>>,
    event: Event,
}

impl QueueSetup {
    /// Create a new queue setup in the initial (inactive) state.
    pub fn new() -> Self {
        Self {
            size: None,
            addrs: None,
            kick: None,
            call: None,
            base: 0,
            started: false,
            active: false,
            enabled: false,
            kicked: false,
            saved_state: None,
        }
    }

    /// Store the queue size (from SET_VRING_NUM).
    pub fn set_num(&mut self, size: u16) {
        self.size = Some(size);
    }

    /// Validate SET_VRING_ADDR before replacing the previous configuration.
    pub fn set_addr(
        &mut self,
        addr: VhostUserVringAddr,
        memory: &VhostUserMemory,
    ) -> anyhow::Result<()> {
        RingGpas::translate(&addr, memory)?;
        self.addrs = Some(addr);
        Ok(())
    }

    pub(super) fn validate_memory(&self, memory: &VhostUserMemory) -> anyhow::Result<()> {
        if let Some(addr) = &self.addrs {
            RingGpas::translate(addr, memory)?;
        }
        Ok(())
    }

    /// Start the vring and store its optional kick eventfd (from SET_VRING_KICK).
    pub fn set_kick(&mut self, event: Option<Event>) {
        self.kick = event.map(|event| Kick { ready: None, event });
        self.started = true;
    }

    /// Whether SET_VRING_KICK has started this vring without a later GET_VRING_BASE.
    pub fn is_started(&self) -> bool {
        self.started
    }

    /// Stop the protocol vring (from GET_VRING_BASE).
    pub fn set_stopped(&mut self) {
        self.started = false;
        self.kicked = false;
    }

    pub fn watch_kick(&mut self, driver: &(impl Driver + ?Sized)) -> std::io::Result<()> {
        let Some(kick) = &mut self.kick else {
            return Ok(());
        };
        kick.ready = None;
        // An executor wait need not report an already-ready fd on its first
        // poll. Sample it before acknowledging setup, without consuming the
        // signal that the queue worker can use.
        let mut fds = [PollFd::new(kick.event.as_fd(), PollFlags::POLLIN)];
        loop {
            match poll(&mut fds, PollTimeout::ZERO) {
                Err(Errno::EINTR) => continue,
                result => {
                    result?;
                    break;
                }
            }
        }
        let events = fds[0]
            .revents()
            .ok_or_else(|| std::io::Error::other("unknown kick fd events"))?;
        if events.intersects(PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL) {
            return Err(std::io::Error::other("invalid kick fd"));
        }
        self.kicked |= events.contains(PollFlags::POLLIN);
        if !self.kicked {
            kick.ready = Some(driver.new_dyn_fd_ready(kick.event.as_fd().as_raw_fd())?);
        }
        Ok(())
    }

    pub fn poll_start(
        &mut self,
        cx: &mut Context<'_>,
        process_disabled: bool,
    ) -> Poll<std::io::Result<()>> {
        if self.active {
            return Poll::Pending;
        }
        if !self.kicked {
            let Some(kick) = &mut self.kick else {
                return Poll::Pending;
            };
            let Some(ready) = &mut kick.ready else {
                return Poll::Pending;
            };
            let events = std::task::ready!(ready.poll_fd_ready(
                cx,
                InterestSlot::Read,
                PollEvents::IN | PollEvents::ERR | PollEvents::HUP
            ));
            if events.has_err() || events.has_hup() {
                return Poll::Ready(Err(std::io::Error::other("invalid kick fd")));
            }
            kick.ready = None;
            self.kicked = true;
        }
        if (self.enabled || process_disabled) && self.ready_after_kick() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    pub fn ready_after_kick(&self) -> bool {
        !self.active
            && self.kicked
            && self.size.is_some()
            && self.addrs.is_some()
            && self.kick.is_some()
            && self.call.is_some()
    }

    /// Store the call interrupt (from SET_VRING_CALL).
    pub fn set_call(&mut self, interrupt: Interrupt) {
        self.call = Some(interrupt);
    }

    /// Store the raw SET_VRING_BASE value.
    ///
    /// For split ring, only the low 16 bits matter (avail index).
    /// For packed ring, bits 0-15 = avail state, bits 16-31 = used state.
    pub fn set_base(&mut self, base: u32) {
        self.base = base;
        self.saved_state = None;
    }

    pub fn base(&self) -> u32 {
        self.base
    }

    pub fn stop(&mut self) {
        self.set_stopped();
        self.set_inactive();
        self.kick = None;
        self.call = None;
    }

    /// Whether the device's queue worker is currently active.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Mark this queue as active.
    pub fn set_active(&mut self) {
        self.active = true;
    }

    /// Mark this queue as inactive.
    pub fn set_inactive(&mut self) {
        self.active = false;
    }

    /// Mark this queue as inactive and save its state for later
    /// retrieval by GET_VRING_BASE.
    pub fn set_inactive_with_state(&mut self, state: QueueState) {
        self.active = false;
        self.saved_state = Some(state);
        self.base = state.avail_index as u32 | ((state.used_index as u32) << 16);
    }

    /// Take the saved queue state (from a prior SET_VRING_ENABLE(0)).
    pub fn saved_state(&self) -> Option<QueueState> {
        self.saved_state
    }

    /// Try to build `QueueResources` for activation.
    ///
    /// The caller must split `raw_base` into `QueueState` based on the
    /// negotiated features (split vs packed ring).
    ///
    /// Resolve the ring addresses against the same table that backs the worker.
    /// SET_MEM_TABLE may have changed the GPAs since SET_VRING_ADDR.
    pub fn try_activate(&self, memory: &VhostUserMemory) -> anyhow::Result<(QueueResources, u32)> {
        let size = self.size.context("missing SET_VRING_NUM")?;
        let addr = self.addrs.as_ref().context("missing SET_VRING_ADDR")?;
        let addrs = RingGpas::translate(addr, memory)?;
        let kick = self.kick.as_ref().context("missing SET_VRING_KICK")?;
        let notify = self.call.clone().context("missing SET_VRING_CALL")?;

        let resources = QueueResources {
            params: QueueParams {
                size,
                enable: true,
                desc_addr: addrs.desc_addr,
                avail_addr: addrs.avail_addr,
                used_addr: addrs.used_addr,
            },
            notify,
            event: kick.event.clone(),
            guest_memory: memory.guest_memory.clone(),
        };

        Ok((resources, self.base))
    }

    /// Reset all state for this queue.
    pub fn reset(&mut self) {
        self.size = None;
        self.addrs = None;
        self.kick = None;
        self.call = None;
        self.base = 0;
        self.started = false;
        self.active = false;
        self.enabled = false;
        self.kicked = false;
        self.saved_state = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::MemoryRegionInfo;
    use crate::tests::ring_addr;
    use guestmem::GuestMemory;
    use test_with_tracing::test;

    fn test_mem() -> VhostUserMemory {
        VhostUserMemory {
            guest_memory: GuestMemory::allocate(0x4000),
            regions: vec![MemoryRegionInfo {
                guest_phys_addr: 0,
                size: 0x4000,
                userspace_addr: 0,
            }],
        }
    }

    #[test]
    fn incomplete_queue_cannot_activate() {
        let memory = test_mem();
        let mut q = QueueSetup::new();
        assert!(q.try_activate(&memory).is_err());

        q.set_num(256);
        assert!(q.try_activate(&memory).is_err());

        q.set_addr(ring_addr(0, 0x1000), &memory).unwrap();
        // Still missing kick.
        assert!(q.try_activate(&memory).is_err());
    }

    #[test]
    fn complete_queue_activates() {
        let memory = test_mem();
        let mut q = QueueSetup::new();
        q.set_num(256);
        q.set_addr(ring_addr(0, 0x1000), &memory).unwrap();
        q.set_kick(Some(Event::new()));
        q.set_call(Interrupt::from_event(Event::new()));
        q.set_base(42);

        let (resources, raw_base) = q.try_activate(&memory).unwrap();
        assert_eq!(resources.params.size, 256);
        assert_eq!(resources.params.desc_addr, 0x1000);
        assert_eq!(resources.params.avail_addr, 0x2000);
        assert_eq!(resources.params.used_addr, 0x3000);
        assert!(resources.params.enable);
        assert_eq!(raw_base, 42);
    }

    #[test]
    fn activation_distinguishes_missing_call_from_explicit_nofd() {
        let memory = test_mem();
        let mut q = QueueSetup::new();
        q.set_num(128);
        q.set_addr(ring_addr(0, 0x1000), &memory).unwrap();
        q.set_kick(Some(Event::new()));

        assert!(q.try_activate(&memory).is_err());
        q.set_call(Interrupt::null());
        assert!(q.try_activate(&memory).is_ok());
    }

    #[pal_async::async_test]
    async fn early_kick_waits_for_call_and_delivers_completion(driver: pal_async::DefaultDriver) {
        use pal_async::wait::PolledWait;
        use std::future::poll_fn;
        use virtio::VirtioQueue;
        use virtio::spec::VirtioDeviceFeatures;
        use virtio::spec::queue::DescriptorFlags;
        use virtio::test_helpers::{make_available, read_used, write_descriptor};

        let memory = test_mem();
        let mem = memory.guest_memory.clone();
        let mut q = QueueSetup::new();
        q.set_num(8);
        q.set_addr(ring_addr(0, 0), &memory).unwrap();
        q.enabled = true;
        write_descriptor(&mem, 0, 3, 0x3000, 16, DescriptorFlags::new(), 0);
        make_available(&mem, 0x1000, 8, 3, &mut 0);

        let kick = Event::new();
        q.set_kick(Some(kick.clone()));
        q.watch_kick(&driver).unwrap();
        kick.signal();
        poll_fn(|cx| {
            assert!(q.poll_start(cx, false).is_pending(), "started before CALL");
            if q.kicked {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;

        assert!(
            kick.try_wait(),
            "the setup watcher consumed the worker's kick"
        );
        // Even after the signal is cleared, installing CALL must be enough.
        let call = Event::new();
        q.set_call(Interrupt::from_event(call.clone()));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(q.poll_start(&mut cx, false), Poll::Ready(Ok(()))));
        let (resources, _) = q.try_activate(&memory).unwrap();
        let mut queue = VirtioQueue::new(
            VirtioDeviceFeatures::new(),
            resources.params,
            resources.guest_memory,
            resources.notify,
            PolledWait::new(&driver, resources.event).unwrap(),
            None,
        )
        .unwrap();
        let work = queue.try_next().unwrap().unwrap();
        queue.complete(work, 0);
        assert_eq!(read_used(&mem, 0x2000, 8, &mut 0), Some((3, 0)));
        assert!(
            call.try_wait(),
            "completion did not signal the installed CALL"
        );
    }

    #[test]
    fn reset_clears_state() {
        let memory = test_mem();
        let mut q = QueueSetup::new();
        q.set_num(256);
        q.set_addr(ring_addr(0, 0x1000), &memory).unwrap();
        q.set_kick(Some(Event::new()));
        q.set_base(10);
        q.set_active();
        assert!(q.is_active());
        assert!(q.is_started());

        q.reset();
        assert!(!q.is_active());
        assert!(!q.is_started());
        assert!(q.try_activate(&memory).is_err());
    }

    #[test]
    fn try_activate_retains_kick_and_call() {
        let memory = test_mem();
        let mut q = QueueSetup::new();
        q.set_num(64);
        q.set_addr(ring_addr(0, 0x1000), &memory).unwrap();
        q.set_kick(Some(Event::new()));
        q.set_call(Interrupt::from_event(Event::new()));

        // First activation succeeds.
        assert!(q.try_activate(&memory).is_ok());
        // Second activation also succeeds — kick/call are cloned, not consumed.
        assert!(q.try_activate(&memory).is_ok());
    }

    #[test]
    fn stopping_worker_does_not_stop_protocol_vring() {
        let mut q = QueueSetup::new();
        q.set_kick(Some(Event::new()));
        q.set_active();
        q.set_inactive_with_state(QueueState::default());
        assert!(q.is_started());
        q.set_active();
        q.set_inactive();
        assert!(q.is_started());
        q.set_stopped();
        assert!(!q.is_started());
    }
}

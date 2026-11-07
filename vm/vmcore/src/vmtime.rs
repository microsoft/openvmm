// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Support for VM time.
//!
//! This is a VM-specific timeline, which monotonically increases when and only
//! when the VM is running. This module provides types used to access this time
//! and to wait for it to reach target times. This can be used in device
//! emulators to implement VM timers.
//!
//! This is related to the idea of the hypervisor reference time, but it is not
//! guaranteed to be the same value (and is likely not, except when the
//! hypervisor reference time is emulated using VM time).
//!
//! The root of VM time keeping is the [`VmTimeKeeper`]. It manages a clock that
//! can be shared via use of [`VmTimeAccess`] objects. Internally, this clock is
//! based on an offset from the OS's monotonic clock while the VM is running, and
//! a fixed time when the VM is not running.
//!
//! The infrastructure here supports access of VM time across multiple processes
//! in the same OS (but not across machines, virtual or physical). See the
//! comments on [`VmTimeSourceBuilder`] for more information.

pub use saved_state::SavedState;

use futures::StreamExt;
use futures::future::join_all;
use futures_concurrency::future::Race;
use futures_concurrency::stream::Merge;
use inspect::Inspect;
use inspect::InspectMut;
use mesh::MeshPayload;
use mesh::payload::Protobuf;
use mesh::rpc::PendingRpc;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend;
use pal_async::driver::Driver;
use pal_async::driver::PollImpl;
use pal_async::driver::SpawnDriver;
use pal_async::task::Task;
use pal_async::timer::Instant;
use pal_async::timer::PollTimer;
use parking_lot::RwLock;
use save_restore_derive::SavedStateRoot;
use slab::Slab;
use std::future::poll_fn;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::time::Duration;
use thiserror::Error;

/// Roughly analogous to [`std::time::Instant`], but for VM time.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Protobuf, Inspect)]
#[inspect(transparent)]
#[mesh(transparent)]
pub struct VmTime(#[inspect(hex)] u64);

impl VmTime {
    /// Converts from a time in 100ns units.
    pub fn from_100ns(n: u64) -> Self {
        Self(n)
    }

    /// Gets the time from VM boot (or some other origin) in 100ns units.
    pub const fn as_100ns(&self) -> u64 {
        self.0
    }

    /// Adds `d` to the time.
    pub fn wrapping_add(self, d: Duration) -> Self {
        Self((self.0 as u128).wrapping_add(d.as_nanos() / 100) as u64)
    }

    /// Returns whether `self` is before `t`.
    ///
    /// Note that this is a relative comparison in the 64-bit space and is not
    /// transitive: if `a` is before `b`, and `b` is before `c`, `a` still may
    /// be after `c`.
    pub fn is_before(self, t: Self) -> bool {
        let delta = self.0.wrapping_sub(t.0);
        delta.cast_signed() < 0
    }

    /// Returns whether `self` is after `t`.
    ///
    /// See the comment about transitivity in [`Self::is_before`].
    pub fn is_after(self, t: Self) -> bool {
        let delta = self.0.wrapping_sub(t.0);
        delta.cast_signed() > 0
    }

    /// Returns the time between `self` and `t`, returning `None` if `self` is
    /// before `t`.
    pub fn checked_sub(self, t: Self) -> Option<Duration> {
        let delta = self.0.wrapping_sub(t.0);
        if delta.cast_signed() >= 0 {
            Some(duration_from_100ns(delta))
        } else {
            None
        }
    }

    /// Returns `self` or `t`, whichever is earlier.
    pub fn min(self, t: Self) -> Self {
        if self.is_before(t) { self } else { t }
    }

    /// Returns `self` or `t`, whichever is later.
    pub fn max(self, t: Self) -> Self {
        if self.is_before(t) { t } else { self }
    }
}

fn duration_from_100ns(n: u64) -> Duration {
    Duration::from_nanos_u128(u128::from(n) * 100)
}

#[derive(Inspect)]
struct TimerState {
    time: TimeState,
    #[inspect(skip)]
    timer: PollImpl<dyn PollTimer>,
    #[inspect(with = "|x| inspect::iter_by_key(x.iter().map(|(_, w)| (&w.name, w)))")]
    waiters: Slab<WaiterState>,
    next: Option<VmTime>,
    last: VmTime,
}

#[derive(Debug, Inspect)]
struct WaiterState {
    #[inspect(skip)] // used as a key
    name: Arc<str>,
    next: Option<VmTime>,
    #[inspect(rename = "waiting", with = "Option::is_some")]
    waker: Option<Waker>,
}

impl WaiterState {
    fn new(name: Arc<str>) -> Self {
        Self {
            name,
            next: None,
            waker: None,
        }
    }
}

#[derive(Copy, Clone, Debug, Protobuf)]
struct Timestamp {
    vmtime: VmTime,
    os_time: u64, // Instant::as_nanos()
}

impl Timestamp {
    fn new(vmtime: VmTime, os_time: Instant) -> Self {
        Self {
            vmtime,
            os_time: os_time.as_nanos(),
        }
    }

    fn os_time(&self) -> Instant {
        Instant::from_nanos(self.os_time)
    }
}

impl TimerState {
    fn new(driver: &impl Driver, uptime: VmTime) -> Self {
        Self {
            time: TimeState::Stopped(uptime),
            timer: driver.new_dyn_timer(),
            waiters: Slab::new(),
            next: None,
            last: uptime,
        }
    }

    /// Starts the timer.
    fn start(&mut self, now: Timestamp) {
        let vmtime = self.time.stop_time().expect("should be stopped");
        assert_eq!(now.vmtime, vmtime);
        self.time = TimeState::Started(now);
        tracing::trace!(?now, "vmtime start");
        self.wake(now);
    }

    /// Stops the timer.
    fn stop(&mut self, now_os: Instant) -> VmTime {
        assert!(self.time.is_started());
        let now = self.now(now_os);
        self.time = TimeState::Stopped(now.vmtime);
        tracing::debug!(?now, "vmtime stop");
        now.vmtime
    }

    /// Resets the current time to `time`.
    fn reset(&mut self, time: VmTime) {
        assert!(!self.time.is_started());
        self.time = TimeState::Stopped(time);
        self.last = time;
        self.next = None;
        // Wake all the wakers to re-evaluate things.
        for (_, waiter) in &mut self.waiters {
            if let Some(waker) = waiter.waker.take() {
                waker.wake();
            }
        }
    }

    /// Returns the timestamp corresponding to the given VM time.
    ///
    /// If the VM time is in the past and before the last start time, then the
    /// timestamp is at the host time when the VM last started. If the VM time
    /// is in the future, beyond what the host clock can represent, then the
    /// timestamp is at the host clock's latest time.
    fn timestamp(&self, time: VmTime) -> Option<Timestamp> {
        let start_time = self.time.start_time()?;
        let os_time = if let Some(since) = time.checked_sub(start_time.vmtime) {
            start_time.os_time().saturating_add(since)
        } else if time.is_after(self.now(Instant::now()).vmtime) {
            // Once VM time has run since the start, a time nearly half the ring
            // after now is more than half the ring after the start, which VM
            // time's circular order puts before it. Such a time is still in
            // the future, far beyond the host clock.
            Instant::from_nanos(u64::MAX)
        } else {
            start_time.os_time()
        };
        Some(Timestamp::new(time, os_time))
    }

    /// Returns the current guest time given a host time.
    fn now(&self, now_os: Instant) -> Timestamp {
        self.time.now(now_os)
    }

    fn set_next(&mut self, next: VmTime) {
        if !self.time.is_started() {
            return;
        }
        if self
            .next
            .is_none_or(|current_next| next.is_before(current_next))
        {
            let deadline = self.timestamp(next).unwrap().os_time();
            tracing::trace!(?deadline, "updating deadline");
            self.timer.set_deadline(deadline);
            self.next = Some(next);
        }
    }

    fn wake(&mut self, now: Timestamp) {
        assert!(!now.vmtime.is_before(self.last));
        self.last = now.vmtime;
        let mut next = None;
        for (_, state) in &mut self.waiters {
            if let Some(this_next) = state.next {
                if this_next.is_after(now.vmtime) {
                    if next.is_none_or(|next| this_next.is_before(next)) {
                        next = Some(this_next);
                    }
                } else if let Some(waker) = state.waker.take() {
                    waker.wake();
                }
            }
        }
        if let Some(next) = next {
            self.set_next(next);
        }
    }

    fn cancel_timeout(&mut self, index: usize) {
        self.waiters[index].next = None;
    }

    /// Updates the next timeout for an individual waiter.
    fn update_timeout(&mut self, index: usize, time: VmTime) {
        let state = &mut self.waiters[index];
        tracing::trace!(vmtime = ?time, user = state.name.as_ref(), "timeout update");
        state.next = Some(time);
        if time.is_before(self.last) {
            // The wake time is even before the last timer wake, so just wake
            // the waiter and skip updating the timer.
            if let Some(waker) = state.waker.take() {
                waker.wake();
            }
            return;
        }

        // Update the timer if needed.
        if self.next.is_some_and(|next| next.is_before(time)) {
            return;
        }
        self.set_next(time);
    }

    /// Polls a single waiter.
    fn poll_timeout(
        &mut self,
        cx: &mut Context<'_>,
        index: usize,
        now_os: Instant,
        next: Option<VmTime>,
    ) -> Poll<Timestamp> {
        let now = self.now(now_os);
        let state = &mut self.waiters[index];
        if next.is_some_and(|next| next.is_before(now.vmtime)) {
            state.waker = None;
            state.next = None;
            return Poll::Ready(now);
        }
        state.next = next;
        state.waker = Some(cx.waker().clone());
        if let Some(next) = next {
            self.set_next(next);
        }
        Poll::Pending
    }

    /// Polls a single waiter whose timeout recurs every `period` units, at
    /// least one and below 2^63, from `timeout` on.
    ///
    /// Once `timeout` is before now, this moves it to the first of its
    /// recurrences after now, however many that skips, and returns
    /// `Poll::Ready(now)`. Either way, the waiter then waits for the timeout,
    /// which this returns too, and which is after the time that the poll read,
    /// so that no recurrence is due before the waiter's next wake.
    fn poll_periodic_timeout(
        &mut self,
        cx: &mut Context<'_>,
        index: usize,
        now_os: Instant,
        timeout: VmTime,
        period: u64,
    ) -> (Poll<Timestamp>, VmTime) {
        let now = self.now(now_os);
        let (res, next) = if timeout.is_before(now.vmtime) {
            // `timeout` is before `now` by at most 2^63 units, so the first
            // recurrence after `now` is within a period of it, and its offset
            // from `timeout` fits in 64 bits.
            let missed = now.vmtime.0.wrapping_sub(timeout.0) / period;
            let next = VmTime(timeout.0.wrapping_add((missed + 1) * period));
            (Poll::Ready(now), next)
        } else {
            (Poll::Pending, timeout)
        };
        let state = &mut self.waiters[index];
        state.next = Some(next);
        state.waker = Some(cx.waker().clone());
        self.set_next(next);
        (res, next)
    }

    /// Polls the timer, waking any waiters whose timeout has expired.
    fn poll(&mut self, cx: &mut Context<'_>) {
        while self.time.is_started() {
            let next = match self.next {
                Some(_) => {
                    // The timer's deadline is already set.
                    tracing::trace!("polling existing deadline");
                    None
                }
                None => {
                    // Set the timer far out in the future.
                    let deadline = Instant::now() + Duration::from_hours(24);
                    tracing::trace!(?deadline, "polling with long timeout");
                    Some(deadline)
                }
            };
            if let Poll::Ready(now) = self.timer.poll_timer(cx, next) {
                self.next = None;
                self.wake(self.now(now));
            } else {
                return;
            }
        }
    }
}

/// A time keeper, which tracks the current time and all waiters.
///
/// Dropping the future of one of its methods leaves the keeper consistent.
/// Once a method has asked the time keeping tasks to start, stop, or reset VM
/// time, that change happens even if the method's future is dropped before it
/// completes. A stop whose future is dropped stays pending until the next call
/// to [`stop`](Self::stop), [`start`](Self::start), [`reset`](Self::reset),
/// [`restore`](Self::restore), or [`advance`](Self::advance), which finishes it
/// first; `stop` then returns without stopping VM time again.
/// [`save`](Self::save) cannot wait for a pending stop, so await `stop` again
/// before saving.
#[derive(Debug, InspectMut)]
pub struct VmTimeKeeper {
    #[inspect(skip)]
    _task: Task<()>,
    #[inspect(flatten, send = "KeeperRequest::Inspect")]
    req_send: mesh::Sender<KeeperRequest>,
    #[inspect(skip)]
    builder: VmTimeSourceBuilder,
    #[inspect(skip)]
    time: TimeState,
    #[inspect(skip)]
    stop_host_time: Option<u64>,
    /// The host instant from which VM time runs once it next starts, when an
    /// advance set one.
    #[inspect(skip)]
    resumed: Option<Instant>,
    /// The result of a stop that the primary keeper has not yet returned,
    /// kept here rather than in the stop's future so that dropping that
    /// future does not lose it. `time` stays started until it arrives.
    #[inspect(skip)]
    stopping: Option<PendingRpc<StoppedTime>>,
}

// UNSAFETY: Needed to derive SavedStateRoot in the same crate it is declared
#[expect(unsafe_code)]
mod saved_state {
    use super::*;

    /// Saved state for [`VmTimeKeeper`].
    #[derive(Protobuf, SavedStateRoot)]
    #[mesh(package = "vmtime")]
    pub struct SavedState {
        #[mesh(1)]
        pub(super) vmtime: VmTime,
        #[mesh(2)]
        pub(super) stop_host_time: Option<u64>,
    }

    impl SavedState {
        /// Create a new instance of `SavedState` from an existing `VmTime`.
        pub fn from_vmtime(vmtime: VmTime) -> Self {
            SavedState {
                vmtime,
                stop_host_time: None,
            }
        }

        /// Returns the reading of the keeper's stop clock at the instant VM
        /// time stopped, if the keeper has a stop clock.
        pub fn stop_host_time(&self) -> Option<u64> {
            self.stop_host_time
        }
    }
}

/// The time at which the keepers stopped.
#[derive(Debug, MeshPayload, Copy, Clone)]
struct StoppedTime {
    vmtime: VmTime,
    /// The primary keeper's stop clock reading at the stop.
    host_time: Option<u64>,
}

#[derive(Debug, MeshPayload, Copy, Clone)]
enum TimeState {
    Stopped(VmTime),
    Started(Timestamp),
}

impl Inspect for TimeState {
    fn inspect(&self, req: inspect::Request<'_>) {
        let mut resp = req.respond();
        let state = match *self {
            TimeState::Stopped(_time) => "stopped",
            TimeState::Started(time) => {
                resp.field("start_time", time.vmtime);
                "started"
            }
        };
        resp.field("state", state)
            .field("now", self.now(Instant::now()).vmtime);
    }
}

impl TimeState {
    fn is_started(&self) -> bool {
        self.start_time().is_some()
    }

    fn stop_time(&self) -> Option<VmTime> {
        match *self {
            TimeState::Stopped(time) => Some(time),
            TimeState::Started(_) => None,
        }
    }

    fn start_time(&self) -> Option<Timestamp> {
        match *self {
            TimeState::Stopped(_) => None,
            TimeState::Started(time) => Some(time),
        }
    }

    fn now(&self, now_os: Instant) -> Timestamp {
        match *self {
            TimeState::Stopped(time) => Timestamp::new(time, now_os),
            TimeState::Started(start_time) => {
                if now_os >= start_time.os_time() {
                    Timestamp::new(
                        start_time
                            .vmtime
                            .wrapping_add(now_os - start_time.os_time()),
                        now_os,
                    )
                } else {
                    // `now` can be before `running.start_host` if it was captured
                    // outside the lock and raced with the call to `start()`. Treat
                    // this as `now` being the same as `start_host`.
                    //
                    // But if `now` is too much before `running.start_host`, then
                    // there is probably some serious OS timekeeping bug, or maybe
                    // the debugger broke in at just the wrong time.
                    let delta = start_time.os_time() - now_os;
                    if delta > Duration::from_secs(1) {
                        tracing::error!(
                            now = now_os.as_nanos(),
                            start_host = start_time.os_time().as_nanos(),
                            ?delta,
                            "time went backward"
                        );
                    }
                    start_time
                }
            }
        }
    }
}

impl VmTimeKeeper {
    /// Creates a new time keeper with the specified current guest time.
    pub fn new(driver: &impl SpawnDriver, uptime: VmTime) -> Self {
        Self::new_inner(driver, uptime, None)
    }

    /// Creates a new time keeper with the specified current guest time whose
    /// stops read `stop_clock`, a host clock that returns `None` when it
    /// cannot be read, at the instant VM time stops, so that saved state
    /// records when VM time stopped on that clock.
    pub fn with_stop_clock(
        driver: &impl SpawnDriver,
        uptime: VmTime,
        stop_clock: fn() -> Option<u64>,
    ) -> Self {
        Self::new_inner(driver, uptime, Some(stop_clock))
    }

    fn new_inner(
        driver: &impl SpawnDriver,
        uptime: VmTime,
        stop_clock: Option<fn() -> Option<u64>>,
    ) -> Self {
        let (new_send, new_recv) = mesh::mpsc_channel();
        let (req_send, req_recv) = mesh::channel();
        let time = TimeState::Stopped(uptime);
        let task = driver.spawn("vm-time-keeper", async move {
            let mut primary = PrimaryKeeper {
                req_recv,
                new_recv,
                keepers: Vec::new(),
                next_id: 0,
                time,
                stop_clock,
            };
            primary.run().await;
        });
        Self {
            time,
            stop_host_time: None,
            resumed: None,
            stopping: None,
            req_send,
            builder: VmTimeSourceBuilder { new_send },
            _task: task,
        }
    }

    /// Saves the time state.
    ///
    /// VM time must be stopped. This method cannot wait for a pending stop,
    /// whose future was dropped before it completed, so it panics instead of
    /// saving a time that the stop has not reconciled. Await
    /// [`stop`](Self::stop) again to finish the stop first.
    pub fn save(&self) -> SavedState {
        assert!(
            self.stopping.is_none(),
            "VM time is still stopping; await `stop` before saving"
        );
        SavedState {
            vmtime: self.time.stop_time().expect("should be stopped"),
            stop_host_time: self.stop_host_time,
        }
    }

    /// Restores the time state.
    pub async fn restore(&mut self, state: SavedState) {
        let SavedState {
            vmtime,
            stop_host_time: _,
        } = state;
        self.reset_to(vmtime, None).await
    }

    /// Advances stopped VM time by `duration`, the time that passed while it
    /// was stopped until the host instant `resumed`, from which the guest's
    /// other clocks run again. Unless a restore or reset comes first, VM time
    /// then runs from `resumed` once it starts, rather than from the start,
    /// so that it keeps in step with those clocks.
    pub async fn advance(&mut self, duration: Duration, resumed: Instant) {
        self.finish_stop().await;
        let vmtime = self
            .time
            .stop_time()
            .expect("VM time must be stopped before advancing")
            .wrapping_add(duration);
        self.reset_to(vmtime, Some(resumed)).await;
    }

    /// Resets VM time to `vmtime`, which runs from `resumed`, if any, once it
    /// starts.
    async fn reset_to(&mut self, vmtime: VmTime, resumed: Option<Instant>) {
        self.finish_stop().await;
        assert!(!self.time.is_started(), "should be stopped");
        self.stop_host_time = None;
        self.resumed = resumed;
        self.time = TimeState::Stopped(vmtime);
        self.req_send
            .call(KeeperRequest::Reset, vmtime)
            .await
            .unwrap();
    }

    /// Reset the VM time to 0.
    pub async fn reset(&mut self) {
        self.reset_to(VmTime::from_100ns(0), None).await
    }

    /// Starts the timer, so that the current time will increase: from the
    /// instant that a preceding [`Self::advance`] named, and otherwise from
    /// now.
    pub async fn start(&mut self) {
        self.finish_stop().await;
        let vmtime = self.time.stop_time().expect("should be stopped");
        self.stop_host_time = None;
        let now = Instant::now();
        // An instant later than now would hold VM time still while it runs.
        let start = self.resumed.take().map_or(now, |resumed| resumed.min(now));
        let timestamp = Timestamp::new(vmtime, start);
        self.time = TimeState::Started(timestamp);
        self.req_send
            .call(KeeperRequest::Start, timestamp)
            .await
            .unwrap();
    }

    /// Stops the timer, so that the current time will stop increasing.
    ///
    /// If a stop whose future was dropped is pending, finishes that stop
    /// instead of stopping again.
    pub async fn stop(&mut self) {
        if self.stopping.is_none() {
            assert!(self.time.is_started(), "should be running");
            self.stopping = Some(self.req_send.call(KeeperRequest::Stop, ()));
        }
        self.finish_stop().await;
    }

    /// Finishes a pending stop, if any, by adopting the VM time at which the
    /// primary keeper stopped VM time and its stop clock's reading then.
    ///
    /// The stop's result stays in `self.stopping` until it arrives, so that
    /// dropping this future leaves the stop pending instead of losing it.
    async fn finish_stop(&mut self) {
        if let Some(stopping) = &mut self.stopping {
            let stopped = stopping.await.unwrap();
            self.stopping = None;
            self.time = TimeState::Stopped(stopped.vmtime);
            self.stop_host_time = stopped.host_time;
        }
    }

    /// Returns a time source builder, which can be used to spawn tasks that
    /// back [`VmTimeSource`] instances, all backed by this time keeper's clock.
    pub fn builder(&self) -> &VmTimeSourceBuilder {
        &self.builder
    }
}

/// A time source builder, used to spawn tasks that back [`VmTimeSource`]
/// instances.
///
/// Note that this can be sent across processes via `mesh`.
///
/// However, the time keeping infrastructure assumes that all time keeping tasks
/// share a single global monotonic OS clock. This means that if you send this
/// across a VM/kernel/network boundary, the resulting time sources will not be
/// in sync with each other.
#[derive(MeshPayload, Clone, Debug)]
pub struct VmTimeSourceBuilder {
    new_send: mesh::Sender<NewKeeperRequest>,
}

/// Error returned by [`VmTimeSourceBuilder::build`] when the time keeper has
/// been torn down.
#[derive(Debug, Error)]
#[error("the time keeper has been torn down")]
pub struct TimeKeeperIsGone;

impl VmTimeSourceBuilder {
    /// Builds and spawns a backing task for [`VmTimeSource`]s. All
    /// [`VmTimeSource`] instances cloned from the first one will share a
    /// backing task.
    pub async fn build(&self, driver: &impl SpawnDriver) -> Result<VmTimeSource, TimeKeeperIsGone> {
        let (send, recv) = mesh::channel();
        let time = self
            .new_send
            .call(NewKeeperRequest::New, send)
            .await
            .map_err(|_| TimeKeeperIsGone)?;

        let mut state = Arc::new(RwLock::new(TimerState::new(driver, VmTime::from_100ns(0))));
        // Synchronize the time.
        {
            let state = Arc::get_mut(&mut state).unwrap().get_mut();
            match time {
                TimeState::Stopped(vmtime) => state.reset(vmtime),
                TimeState::Started(timestamp) => {
                    // Starting resumes from the stopped time, so stop at the
                    // running clock's start time before joining that clock.
                    state.reset(timestamp.vmtime);
                    state.start(timestamp);
                }
            }
        }
        let mut keeper = SecondaryKeeper {
            state: state.clone(),
            recv,
        };
        driver
            .spawn("vm-time", async move { keeper.run().await })
            .detach();
        Ok(VmTimeSource {
            state,
            remote: self.clone(),
        })
    }
}

/// Task that stores the current time state and manages the list of secondary
/// keepers.
///
/// There is one of these per VM time clock (i.e. one per VM).
#[derive(Inspect)]
struct PrimaryKeeper {
    #[inspect(skip)]
    req_recv: mesh::Receiver<KeeperRequest>,
    #[inspect(skip)]
    new_recv: mesh::Receiver<NewKeeperRequest>,
    #[inspect(
        with = "|x| inspect::iter_by_key(x.iter().map(|(id, sender)| (id, inspect::send(sender, KeeperRequest::Inspect))))"
    )]
    keepers: Vec<(u64, mesh::Sender<KeeperRequest>)>,
    #[inspect(skip)]
    next_id: u64,
    time: TimeState,
    #[inspect(skip)]
    stop_clock: Option<fn() -> Option<u64>>,
}

#[derive(MeshPayload)]
enum KeeperRequest {
    Start(Rpc<Timestamp, ()>),
    Stop(Rpc<(), StoppedTime>),
    Reset(Rpc<VmTime, ()>),
    Inspect(inspect::Deferred),
}

#[derive(MeshPayload)]
enum NewKeeperRequest {
    New(Rpc<mesh::Sender<KeeperRequest>, TimeState>),
}

impl PrimaryKeeper {
    async fn run(&mut self) {
        enum Event {
            New(NewKeeperRequest),
            Request(KeeperRequest),
        }

        while let Some(event) = (
            (&mut self.new_recv).map(Event::New),
            (&mut self.req_recv).map(Event::Request),
        )
            .merge()
            .next()
            .await
        {
            // Garbage collect the existing keepers.
            self.keepers.retain(|(_, s)| !s.is_closed());
            match event {
                Event::New(req) => match req {
                    NewKeeperRequest::New(rpc) => rpc.handle_sync(|sender| {
                        self.keepers.push((self.next_id, sender));
                        self.next_id += 1;
                        self.time
                    }),
                },
                Event::Request(req) => {
                    match req {
                        KeeperRequest::Start(rpc) => {
                            rpc.handle(async |start_time| {
                                assert!(!self.time.is_started());
                                self.time = TimeState::Started(start_time);
                                join_all(self.keepers.iter().map(|(_, sender)| {
                                    sender.call(KeeperRequest::Start, start_time)
                                }))
                                .await;
                            })
                            .await
                        }
                        KeeperRequest::Stop(rpc) => {
                            rpc.handle(async |()| {
                                let results = join_all(
                                    self.keepers
                                        .iter()
                                        .map(|(_, sender)| sender.call(KeeperRequest::Stop, ())),
                                )
                                .await;

                                let start_time = self.time.start_time().expect("should be running");
                                // Read the stop clock beside the instant that
                                // stops VM time, so that both describe the
                                // same cut.
                                let host_time = self.stop_clock.and_then(|clock| clock());
                                let now = start_time
                                    .vmtime
                                    .wrapping_add(Instant::now() - start_time.os_time());

                                // Compute the stop time as the max of all stop
                                // times so that no keeper goes backwards next
                                // start.
                                let stop_time = results
                                    .into_iter()
                                    .filter_map(|r| r.ok())
                                    .map(|stopped| stopped.vmtime)
                                    .fold(now, |a, b| a.max(b));

                                self.time = TimeState::Stopped(stop_time);

                                // Update all the keepers with the stop time so that
                                // it's consistent.
                                join_all(self.keepers.iter().map(|(_, sender)| {
                                    sender.call(KeeperRequest::Reset, stop_time)
                                }))
                                .await;

                                StoppedTime {
                                    vmtime: stop_time,
                                    host_time,
                                }
                            })
                            .await
                        }
                        KeeperRequest::Reset(rpc) => {
                            rpc.handle(async |time| {
                                assert!(!self.time.is_started(), "should not be running");
                                self.time = TimeState::Stopped(time);
                                join_all(
                                    self.keepers
                                        .iter()
                                        .map(|(_, sender)| sender.call(KeeperRequest::Reset, time)),
                                )
                                .await;
                            })
                            .await
                        }
                        KeeperRequest::Inspect(deferred) => deferred.inspect(&self),
                    }
                }
            }
        }
    }
}

/// Task that provides access to the current VM time.
///
/// There can be multiple of these per VM, across multiple processes. They are
/// all backed by the same clock and report the same time.
#[derive(InspectMut)]
struct SecondaryKeeper {
    #[inspect(flatten)]
    state: Arc<RwLock<TimerState>>,
    #[inspect(skip)]
    recv: mesh::Receiver<KeeperRequest>,
}

impl SecondaryKeeper {
    async fn run(&mut self) {
        loop {
            let r = {
                let state = &self.state;
                (
                    self.recv.next(),
                    poll_fn(|cx| {
                        state.write().poll(cx);
                        Poll::Pending
                    }),
                )
                    .race()
                    .await
            };
            match r {
                Some(req) => match req {
                    KeeperRequest::Start(rpc) => rpc.handle_sync(|start_time| {
                        let mut state = self.state.write();
                        state.start(start_time);
                    }),
                    KeeperRequest::Reset(rpc) => rpc.handle_sync(|vmtime| {
                        let mut state = self.state.write();
                        state.reset(vmtime);
                    }),
                    KeeperRequest::Stop(rpc) => rpc.handle_sync(|()| {
                        let mut state = self.state.write();
                        StoppedTime {
                            vmtime: state.stop(Instant::now()),
                            host_time: None,
                        }
                    }),
                    KeeperRequest::Inspect(deferred) => deferred.inspect(&mut *self),
                },
                None => break,
            }
        }
    }
}

/// A time source, used to instantiate [`VmTimeAccess`].
#[derive(Clone)]
pub struct VmTimeSource {
    state: Arc<RwLock<TimerState>>,
    remote: VmTimeSourceBuilder,
}

impl VmTimeSource {
    /// Gets a time accessor.
    ///
    /// `name` is used for diagnostics via `inspect`.
    pub fn access(&self, name: impl Into<Arc<str>>) -> VmTimeAccess {
        let name = name.into();
        VmTimeAccess {
            timeout: None,
            waiting: false,
            index: self
                .state
                .write()
                .waiters
                .insert(WaiterState::new(name.clone())),
            state: self.state.clone(),
            name,
        }
    }

    /// Gets the builder for creating additional time sources backing tasks
    /// whose times are in sync with this one.
    pub fn builder(&self) -> &VmTimeSourceBuilder {
        &self.remote
    }
}

/// An individual time accessor, used to query and wait for time.
#[derive(Inspect)]
pub struct VmTimeAccess {
    timeout: Option<VmTime>,
    waiting: bool,
    #[inspect(skip)]
    index: usize,
    #[inspect(skip)]
    state: Arc<RwLock<TimerState>>,
    name: Arc<str>,
}

impl Drop for VmTimeAccess {
    fn drop(&mut self) {
        self.state.write().waiters.remove(self.index);
    }
}

impl VmTimeAccess {
    /// Gets the current time.
    pub fn now(&self) -> VmTime {
        let now = Instant::now();
        self.state.read().now(now).vmtime
    }

    /// Returns the host time corresponding to a guest time.
    ///
    /// If the guest time is in the past and before the VM last resumed, then
    /// returns the time the VM last resumed. If the guest time is in the
    /// future, beyond what the host clock can represent, then returns the host
    /// clock's latest time.
    ///
    /// If the VM is not running, returns `None`.
    pub fn host_time(&self, time: VmTime) -> Option<Instant> {
        Some(self.state.read().timestamp(time)?.os_time())
    }

    /// Get the currently set timeout.
    pub fn get_timeout(&self) -> Option<VmTime> {
        self.timeout
    }

    /// Sets the timeout [`poll_timeout`](Self::poll_timeout) will return ready.
    pub fn set_timeout(&mut self, time: VmTime) {
        self.timeout = Some(time);
        if self.waiting {
            self.state.write().update_timeout(self.index, time);
        }
    }

    /// Sets the timeout for [`poll_timeout`](Self::poll_timeout) will return ready,
    /// but only if `time` is earlier than the current timeout.
    pub fn set_timeout_if_before(&mut self, time: VmTime) {
        if self.timeout.is_none_or(|timeout| time.is_before(timeout)) {
            self.set_timeout(time);
        }
    }

    /// Clears the current timeout for [`poll_timeout`](Self::poll_timeout).
    pub fn cancel_timeout(&mut self) {
        if self.waiting && self.timeout.is_some() {
            self.state.write().cancel_timeout(self.index);
        }
        self.timeout = None;
    }

    /// Polls the current time against the current timeout.
    ///
    /// Returns `Poll::Ready(self.now())` if the current timeout is before now.
    /// Returns `Poll::Pending` if there is no current timeout, or if the
    /// current timeout is after now.
    ///
    /// Although this takes `&self`, note that it only stores a single waker,
    /// meaning that if you poll this from multiple tasks concurrently, only one
    /// task will be woken when the time elapses. Create another instance of
    /// this type with [`VmTimeSource`] if you need to poll this from multiple
    /// tasks.
    pub fn poll_timeout(&mut self, cx: &mut Context<'_>) -> Poll<VmTime> {
        let now = Instant::now();
        match self
            .state
            .write()
            .poll_timeout(cx, self.index, now, self.timeout)
        {
            Poll::Ready(now) => {
                self.waiting = false;
                self.timeout = None;
                Poll::Ready(now.vmtime)
            }
            Poll::Pending => {
                self.waiting = true;
                Poll::Pending
            }
        }
    }

    /// Polls the current timeout as one that recurs every `period` units, at
    /// least one and below 2^63: once it is before now, this moves it to the
    /// first of its recurrences after now, however many that skips, and
    /// returns `Poll::Ready(now)`. Either way, this then waits for the
    /// timeout, which is after the time that the poll read.
    fn poll_periodic_timeout(&mut self, cx: &mut Context<'_>, period: u64) -> Poll<VmTime> {
        let timeout = self.timeout.expect("a periodic timeout is set");
        let now = Instant::now();
        let (res, next) = self
            .state
            .write()
            .poll_periodic_timeout(cx, self.index, now, timeout, period);
        self.timeout = Some(next);
        self.waiting = true;
        res.map(|now| now.vmtime)
    }
}

#[derive(Debug, Inspect)]
#[inspect(tag = "state")]
enum VmTimerPeriodicInner {
    Stopped,
    Running { period: Duration },
}

/// An abstraction over [`VmTimeAccess`] that streamlines the process of setting
/// up a periodic timer.
#[derive(Inspect)]
pub struct VmTimerPeriodic {
    vmtime: VmTimeAccess,
    inner: VmTimerPeriodicInner,
}

impl VmTimerPeriodic {
    /// Create a new periodic timer, backed by the given [`VmTimeAccess`].
    pub fn new(vmtime_access: VmTimeAccess) -> Self {
        Self {
            vmtime: vmtime_access,
            inner: VmTimerPeriodicInner::Stopped,
        }
    }

    /// Cancel the timer.
    ///
    /// If the timer isn't running, this method is a no-op.
    pub fn cancel(&mut self) {
        self.vmtime.cancel_timeout();
        self.inner = VmTimerPeriodicInner::Stopped;
    }

    /// Start the timer, configuring it to fire at the specified period.
    ///
    /// VM time counts the period in whole 100 ns units: a period shorter than
    /// 100 ns counts as 100 ns.
    ///
    /// If the timer is currently running, the timer will be cancelled +
    /// restarted.
    pub fn start(&mut self, period: Duration) {
        let period = Self::whole_period(period);
        self.start_at(period, self.vmtime.now().wrapping_add(period));
    }

    /// Start the timer, configuring it to fire first at `deadline` and then
    /// every period after it, as a restore resumes a timer at the phase that
    /// it saved. A `deadline` before now fires at the next poll.
    ///
    /// VM time counts the period as [`start`](Self::start) does. If the timer
    /// is currently running, the timer will be cancelled + restarted.
    pub fn start_at(&mut self, period: Duration, deadline: VmTime) {
        self.cancel();
        self.vmtime.set_timeout(deadline);
        self.inner = VmTimerPeriodicInner::Running {
            period: Self::whole_period(period),
        }
    }

    /// Returns `period` in whole 100 ns units: at least one unit, so that each
    /// deadline is after the one before it, and at most the longest interval
    /// that VM time's circular order puts after a time.
    fn whole_period(period: Duration) -> Duration {
        duration_from_100ns((period.as_nanos() / 100).clamp(1, i64::MAX as u128) as u64)
    }

    /// Check if the timer is currently running.
    pub fn is_running(&self) -> bool {
        matches!(self.inner, VmTimerPeriodicInner::Running { .. })
    }

    /// Returns the next deadline of the timer while it runs.
    ///
    /// The deadline moves only when a poll fires, so it is before now when
    /// the timer has not been polled since it passed.
    pub fn deadline(&self) -> Option<VmTime> {
        match self.inner {
            VmTimerPeriodicInner::Stopped => None,
            VmTimerPeriodicInner::Running { .. } => self.vmtime.get_timeout(),
        }
    }

    /// Polls the timer.
    ///
    /// Returns `Poll::Ready(now)` when the timer is past-due, returning
    /// `Poll::Pending` otherwise. A ready poll accounts at once for every
    /// deadline up to `now`, however many periods VM time skipped, as it does
    /// across a downtime, and the timer then waits for the first deadline
    /// after `now`, a whole number of periods after the timer started.
    pub fn poll_timeout(&mut self, cx: &mut Context<'_>) -> Poll<VmTime> {
        match self.inner {
            VmTimerPeriodicInner::Stopped => {
                assert_eq!(self.vmtime.get_timeout(), None);
                // Make sure the waker is still managed properly
                // This is guaranteed to return Pending according to its documentation thanks to the above assert.
                self.vmtime.poll_timeout(cx)
            }
            VmTimerPeriodicInner::Running { period } => self
                .vmtime
                .poll_periodic_timeout(cx, (period.as_nanos() / 100) as u64),
        }
    }
}

#[cfg(test)]
mod cancel_tests;

#[cfg(test)]
mod tests {
    use super::SavedState;
    use super::VmTime;
    use super::VmTimeAccess;
    use super::VmTimeKeeper;
    use futures::FutureExt;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use pal_async::timer::Instant;
    use pal_async::timer::PolledTimer;
    use std::future::poll_fn;
    use std::time::Duration;
    use test_with_tracing::test;

    #[test]
    fn test_duration_from_100ns() {
        for n in [0, 1, 9_999_999, 10_000_000, u64::MAX] {
            let duration = super::duration_from_100ns(n);
            assert_eq!(duration.as_nanos(), u128::from(n) * 100);
        }
    }

    #[async_test]
    async fn test_vmtime(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let mut access = keeper
            .builder()
            .build(&driver)
            .await
            .unwrap()
            .access("test");
        keeper.start().await;

        // Test long timeout.
        access.set_timeout(access.now().wrapping_add(Duration::from_secs(1000)));
        let mut timer = PolledTimer::new(&driver);
        futures::select! {
            _ = timer.sleep(Duration::from_millis(50)).fuse() => {}
            _ = poll_fn(|cx| access.poll_timeout(cx)).fuse() => panic!("unexpected wait completion"),
        }

        // Test short timeout.
        let deadline = access.now().wrapping_add(Duration::from_millis(10));
        access.set_timeout(deadline);
        futures::select! {
            _ = timer.sleep(Duration::from_millis(1000)).fuse() => panic!("unexpected timeout"),
            now = poll_fn(|cx| access.poll_timeout(cx)).fuse() => {
                assert!(now.is_after(deadline));
            }
        }
        // Timeout should be cleared by the successful poll.
        assert!(
            poll_fn(|cx| access.poll_timeout(cx))
                .now_or_never()
                .is_none()
        );

        // Test changing timeout.
        let now = access.now();
        let deadline = now.wrapping_add(Duration::from_millis(2000));
        access.set_timeout(deadline);
        futures::select! {
            _ = timer.sleep(Duration::from_millis(30)).fuse() => {
                let deadline = now.wrapping_add(Duration::from_millis(50));
                access.set_timeout(deadline);
                futures::select! {
                    _ = timer.sleep(Duration::from_millis(1000)).fuse() => panic!("unexpected timeout"),
                    now = poll_fn(|cx| access.poll_timeout(cx)).fuse() => {
                        assert!(now.is_after(deadline));
                    }
                }
            }
            _ = poll_fn(|cx| access.poll_timeout(cx)).fuse() => panic!("unexpected wait completion"),
        }
        keeper.stop().await;
    }

    /// Tests of [`VmTimerPeriodic`](crate::vmtime::VmTimerPeriodic).
    mod periodic {
        use crate::vmtime::SavedState;
        use crate::vmtime::VmTime;
        use crate::vmtime::VmTimeKeeper;
        use crate::vmtime::VmTimerPeriodic;
        use futures::FutureExt;
        use pal_async::DefaultDriver;
        use pal_async::DefaultPool;
        use pal_async::async_test;
        use std::future::poll_fn;
        use std::sync::mpsc;
        use std::time::Duration;
        use test_with_tracing::test;

        /// Runs `test` with a pool of its own on a thread of its own, and
        /// fails unless it completes within 10 s, so that a timer that spins
        /// in its poll fails the test rather than hanging the test runner.
        fn run_bounded(what: &str, test: impl 'static + Send + AsyncFnOnce(DefaultDriver)) {
            let (send, recv) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                DefaultPool::run_with(test);
                // The test may have stopped waiting.
                let _ = send.send(());
            });
            match recv.recv_timeout(Duration::from_secs(10)) {
                Ok(()) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    panic!("{what} did not complete within 10 s")
                }
                // The thread panicked. Report that panic rather than this one.
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    std::panic::resume_unwind(thread.join().unwrap_err())
                }
            }
        }

        #[test]
        fn test_skips_missed_periods_at_once() {
            run_bounded("a periodic timer's catch-up", async |driver| {
                let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
                let source = keeper.builder().build(&driver).await.unwrap();
                let mut timer = VmTimerPeriodic::new(source.access("test"));
                // The RTC's fastest periodic rate, 8192 Hz, whose period VM
                // time truncates to 1220 units of 100 ns.
                timer.start(Duration::from_nanos(122_070));
                let period = 1220;
                // VM time moves 30 days ahead, as it does across a downtime,
                // which leaves some 21 billion periods behind.
                let now = VmTime::from_100ns(30 * 24 * 60 * 60 * 10_000_000);
                keeper.restore(SavedState::from_vmtime(now)).await;
                assert_eq!(
                    poll_fn(|cx| timer.poll_timeout(cx)).now_or_never(),
                    Some(now)
                );
                // The timer fired once for all of them, and waits for the
                // first deadline after now, a whole number of periods after
                // its start.
                let next = VmTime::from_100ns((now.as_100ns() / period + 1) * period);
                assert_eq!(timer.vmtime.get_timeout(), Some(next));
                assert!(
                    poll_fn(|cx| timer.poll_timeout(cx))
                        .now_or_never()
                        .is_none()
                );

                // Once VM time passes that deadline, the timer fires again,
                // and waits for the deadline a period later.
                let later = VmTime::from_100ns(next.as_100ns() + 1);
                keeper.restore(SavedState::from_vmtime(later)).await;
                assert_eq!(
                    poll_fn(|cx| timer.poll_timeout(cx)).now_or_never(),
                    Some(later)
                );
                assert_eq!(
                    timer.vmtime.get_timeout(),
                    Some(VmTime::from_100ns(next.as_100ns() + period))
                );
            });
        }

        #[test]
        fn test_rounds_short_periods_up() {
            run_bounded("a periodic timer with a 50 ns period", async |driver| {
                let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
                let source = keeper.builder().build(&driver).await.unwrap();
                let mut timer = VmTimerPeriodic::new(source.access("test"));
                // A period shorter than VM time's 100 ns resolution counts as
                // 100 ns, so the deadlines are at 1, 2, 3, and so on.
                timer.start(Duration::from_nanos(50));
                keeper
                    .restore(SavedState::from_vmtime(VmTime::from_100ns(2)))
                    .await;
                assert_eq!(
                    poll_fn(|cx| timer.poll_timeout(cx)).now_or_never(),
                    Some(VmTime::from_100ns(2))
                );
                assert_eq!(timer.vmtime.get_timeout(), Some(VmTime::from_100ns(3)));
                assert!(
                    poll_fn(|cx| timer.poll_timeout(cx))
                        .now_or_never()
                        .is_none()
                );

                // While VM time runs, each poll that fires leaves the timer
                // waiting for a deadline after the time that it read, which
                // wakes the timer's task once it passes.
                keeper.start().await;
                for _ in 0..100 {
                    let now = poll_fn(|cx| timer.poll_timeout(cx)).await;
                    assert!(timer.vmtime.get_timeout().unwrap().is_after(now));
                }
                keeper.stop().await;
            });
        }

        #[test]
        fn test_start_at_keeps_the_phase_of_the_deadline() {
            run_bounded("a periodic timer started at a deadline", async |driver| {
                let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(25_000));
                let source = keeper.builder().build(&driver).await.unwrap();
                let mut timer = VmTimerPeriodic::new(source.access("test"));
                assert_eq!(timer.deadline(), None);
                let period = Duration::from_millis(1);

                // The first deadline is the given one, not a period from now.
                timer.start_at(period, VmTime::from_100ns(28_000));
                assert_eq!(timer.deadline(), Some(VmTime::from_100ns(28_000)));
                assert!(
                    poll_fn(|cx| timer.poll_timeout(cx))
                        .now_or_never()
                        .is_none()
                );

                // A deadline 2.5 periods before now, as a restore resumes a
                // timer that missed it, fires at once, and the timer then
                // keeps the deadline's phase.
                timer.start_at(period, VmTime::from_100ns(0));
                assert_eq!(
                    poll_fn(|cx| timer.poll_timeout(cx)).now_or_never(),
                    Some(VmTime::from_100ns(25_000))
                );
                assert_eq!(timer.deadline(), Some(VmTime::from_100ns(30_000)));
                assert!(
                    poll_fn(|cx| timer.poll_timeout(cx))
                        .now_or_never()
                        .is_none()
                );

                timer.cancel();
                assert_eq!(timer.deadline(), None);
            });
        }

        #[async_test]
        async fn test_catch_up_across_the_wrap(driver: DefaultDriver) {
            // VM time starts 30 units before it wraps around.
            let start = VmTime::from_100ns(u64::MAX - 29);
            let mut keeper = VmTimeKeeper::new(&driver, start);
            let source = keeper.builder().build(&driver).await.unwrap();
            let mut timer = VmTimerPeriodic::new(source.access("test"));
            let period = Duration::from_micros(1);
            timer.start(period);
            // VM time crosses the wrap and stops on the timer's 20th deadline.
            let now = start.wrapping_add(20 * period);
            keeper.restore(SavedState::from_vmtime(now)).await;
            assert_eq!(
                poll_fn(|cx| timer.poll_timeout(cx)).now_or_never(),
                Some(now)
            );
            // The poll fired for the deadline at now too, so the timer waits
            // for the next one.
            assert_eq!(timer.vmtime.get_timeout(), Some(now.wrapping_add(period)));
            assert!(
                poll_fn(|cx| timer.poll_timeout(cx))
                    .now_or_never()
                    .is_none()
            );
        }
    }

    /// Asserts that each of `sources` reads the VM time of `keeper`: its stop
    /// time while VM time is stopped or, while VM time runs, the clock that
    /// the keeper started, anchored at the keeper's start timestamp.
    #[track_caller]
    fn assert_keeper_time(keeper: &VmTimeKeeper, sources: &[&VmTimeAccess]) {
        match keeper.time {
            super::TimeState::Stopped(vmtime) => {
                for source in sources {
                    assert_eq!(source.now(), vmtime, "{}", source.name);
                    assert_eq!(source.host_time(vmtime), None, "{}", source.name);
                }
            }
            super::TimeState::Started(start) => {
                for source in sources {
                    assert_eq!(
                        source.host_time(start.vmtime),
                        Some(start.os_time()),
                        "{}",
                        source.name
                    );
                    let before = keeper.time.now(Instant::now()).vmtime;
                    let now = source.now();
                    let after = keeper.time.now(Instant::now()).vmtime;
                    assert!(
                        !now.is_before(before) && !after.is_before(now),
                        "{}: {before:?} {now:?} {after:?}",
                        source.name
                    );
                }
            }
        }
    }

    /// Checks that a timeout of `access` fires once VM time reaches it.
    async fn check_timeout_fires(driver: &DefaultDriver, access: &mut VmTimeAccess) {
        let deadline = access.now().wrapping_add(Duration::from_millis(10));
        access.set_timeout(deadline);
        let mut timer = PolledTimer::new(driver);
        futures::select! {
            _ = timer.sleep(Duration::from_secs(10)).fuse() => panic!("unexpected timeout"),
            now = poll_fn(|cx| access.poll_timeout(cx)).fuse() => {
                assert!(now.is_after(deadline));
            }
        }
    }

    /// Builds a source while VM time runs from a restored time other than 0.
    #[async_test]
    async fn test_build_while_running_after_restore(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        keeper
            .restore(SavedState::from_vmtime(VmTime::from_100ns(1_000_000)))
            .await;
        keeper.start().await;
        let mut access = keeper
            .builder()
            .build(&driver)
            .await
            .unwrap()
            .access("test");
        assert_keeper_time(&keeper, &[&access]);
        check_timeout_fires(&driver, &mut access).await;
        keeper.stop().await;
        assert_keeper_time(&keeper, &[&access]);
    }

    /// Builds a source while VM time runs again after it advanced and stopped.
    #[async_test]
    async fn test_build_while_running_after_restart(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let existing = keeper
            .builder()
            .build(&driver)
            .await
            .unwrap()
            .access("existing");
        keeper.start().await;
        PolledTimer::new(&driver)
            .sleep(Duration::from_millis(10))
            .await;
        keeper.stop().await;
        assert_ne!(keeper.save().vmtime, VmTime::from_100ns(0));
        keeper.start().await;
        let mut access = keeper.builder().build(&driver).await.unwrap().access("new");
        assert_keeper_time(&keeper, &[&existing, &access]);
        check_timeout_fires(&driver, &mut access).await;
        keeper.stop().await;
        assert_keeper_time(&keeper, &[&existing, &access]);
    }

    /// Builds a source in each keeper state, with VM time stopped or running,
    /// from 0 or from a later time. The new source reads the keeper's VM time
    /// and then follows the keeper's stops, starts, resets, and restores, like
    /// a source built before.
    #[async_test]
    async fn test_build_in_every_keeper_state(driver: DefaultDriver) {
        let zero = VmTime::from_100ns(0);
        let later = VmTime::from_100ns(1_000_000);
        for (vmtime, running) in [(zero, false), (later, false), (zero, true), (later, true)] {
            let mut keeper = VmTimeKeeper::new(&driver, zero);
            let existing = keeper
                .builder()
                .build(&driver)
                .await
                .unwrap()
                .access("existing");
            keeper.restore(SavedState::from_vmtime(vmtime)).await;
            if running {
                keeper.start().await;
            }
            let mut access = keeper.builder().build(&driver).await.unwrap().access("new");
            assert_keeper_time(&keeper, &[&existing, &access]);
            if !running {
                keeper.start().await;
                assert_keeper_time(&keeper, &[&existing, &access]);
            }
            check_timeout_fires(&driver, &mut access).await;
            let before_stop = access.now();
            keeper.stop().await;
            assert!(!keeper.save().vmtime.is_before(before_stop));
            assert_keeper_time(&keeper, &[&existing, &access]);
            keeper.reset().await;
            assert_keeper_time(&keeper, &[&existing, &access]);
            keeper
                .restore(SavedState::from_vmtime(VmTime::from_100ns(5_000_000)))
                .await;
            assert_keeper_time(&keeper, &[&existing, &access]);
            keeper.start().await;
            assert_keeper_time(&keeper, &[&existing, &access]);
            check_timeout_fires(&driver, &mut access).await;
            keeper.stop().await;
            assert_keeper_time(&keeper, &[&existing, &access]);
        }
    }

    /// Builds a source just before and one just after each of the keeper's
    /// restores, starts, and stops. The keeper handles registrations and
    /// requests one at a time, so a source registered before a request
    /// receives it with the sources built earlier, and one registered after it
    /// starts from the state that the request left. Every source then reads
    /// the keeper's VM time.
    #[async_test]
    async fn test_build_before_and_after_keeper_requests(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let mut sources = Vec::new();
        for round in 1..=4 {
            for request in ["restore", "start", "stop"] {
                let before = keeper.builder().build(&driver).await.unwrap();
                sources.push(before.access(format!("before {request} {round}")));
                match request {
                    "restore" => {
                        keeper
                            .restore(SavedState::from_vmtime(VmTime::from_100ns(
                                round * 1_000_000,
                            )))
                            .await
                    }
                    "start" => keeper.start().await,
                    "stop" => keeper.stop().await,
                    _ => unreachable!(),
                }
                let after = keeper.builder().build(&driver).await.unwrap();
                sources.push(after.access(format!("after {request} {round}")));
                assert_keeper_time(&keeper, &sources.iter().collect::<Vec<_>>());
            }
        }
    }

    #[async_test]
    async fn test_multi_vmtime(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::with_stop_clock(&driver, VmTime::from_100ns(0), || Some(7));
        let src1 = keeper.builder().build(&driver).await.unwrap();
        keeper.start().await;
        let src2 = src1.builder().build(&driver).await.unwrap();
        let acc1 = src1.access("test");
        let acc2 = src2.access("test");
        {
            let t1 = acc1.now();
            let t2 = acc2.now();
            let t3 = acc1.now();
            assert!(!t2.is_before(t1), "{t1:?} {t2:?}");
            assert!(!t3.is_before(t2), "{t2:?} {t3:?}");
        }
        let now = acc1.now();
        keeper.stop().await;
        let t1 = acc1.now();
        let t2 = acc2.now();
        assert!(!t1.is_before(now));
        assert_eq!(t1, t2);
        assert_eq!(keeper.save().stop_host_time(), Some(7));
        let zero = VmTime::from_100ns(0);
        // Even on very fast machines, at least _some_ time will have advanced.
        assert_ne!(t1, zero);
        keeper.reset().await;
        assert_eq!(keeper.save().stop_host_time(), None);
        assert_eq!(acc1.now(), zero);
        assert_eq!(acc2.now(), zero);
    }

    #[async_test]
    async fn test_advance_runs_from_the_resumed_instant(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let access = keeper
            .builder()
            .build(&driver)
            .await
            .unwrap()
            .access("test");
        let mut timer = PolledTimer::new(&driver);
        let advanced = VmTime::from_100ns(10_000_000);

        // Time advanced across a downtime that ended before the start runs
        // from the end of the downtime, not from the start.
        let resumed = Instant::now();
        keeper.advance(Duration::from_secs(1), resumed).await;
        assert_eq!(access.now(), advanced);
        timer.sleep(Duration::from_millis(10)).await;
        keeper.start().await;
        assert_eq!(access.host_time(advanced), Some(resumed));
        assert!(
            !access
                .now()
                .is_before(advanced.wrapping_add(Duration::from_millis(10)))
        );
        keeper.stop().await;

        // The next start runs from itself again.
        let stopped = access.now();
        let before = Instant::now();
        keeper.start().await;
        assert!(access.host_time(stopped).unwrap() >= before);
        keeper.stop().await;

        // A restore discards the instant of an earlier advance.
        keeper.advance(Duration::from_secs(1), Instant::now()).await;
        keeper
            .restore(SavedState::from_vmtime(VmTime::from_100ns(0)))
            .await;
        timer.sleep(Duration::from_millis(10)).await;
        let before = Instant::now();
        keeper.start().await;
        assert!(access.host_time(VmTime::from_100ns(0)).unwrap() >= before);
        keeper.stop().await;

        // VM time never runs from a later instant than its start.
        let stopped = access.now();
        keeper
            .advance(Duration::ZERO, Instant::now() + Duration::from_secs(3600))
            .await;
        keeper.start().await;
        assert!(access.host_time(stopped).unwrap() <= Instant::now());
        keeper.stop().await;
    }

    /// Checks that `access`, waiting for a timeout that the host clock cannot
    /// represent, keeps waiting, and that an earlier timeout still fires.
    async fn check_unrepresentable_timeout(driver: &DefaultDriver, access: &mut VmTimeAccess) {
        let mut timer = PolledTimer::new(driver);
        futures::select! {
            _ = timer.sleep(Duration::from_millis(50)).fuse() => {}
            _ = poll_fn(|cx| access.poll_timeout(cx)).fuse() => panic!("unexpected wait completion"),
        }

        let deadline = access.now().wrapping_add(Duration::from_millis(10));
        access.set_timeout(deadline);
        futures::select! {
            _ = timer.sleep(Duration::from_millis(1000)).fuse() => panic!("unexpected timeout"),
            now = poll_fn(|cx| access.poll_timeout(cx)).fuse() => {
                assert!(now.is_after(deadline));
            }
        }
    }

    #[async_test]
    async fn test_timeout_beyond_host_clock(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let mut access = keeper
            .builder()
            .build(&driver)
            .await
            .unwrap()
            .access("test");
        keeper.start().await;

        // The host clock counts nanoseconds in 64 bits, about 584 years, so it
        // cannot represent a time 1000 years ahead.
        let timeout = access
            .now()
            .wrapping_add(Duration::from_secs(1000 * 365 * 24 * 60 * 60));
        assert_eq!(
            access.host_time(timeout),
            Some(Instant::from_nanos(u64::MAX))
        );
        access.set_timeout(timeout);
        check_unrepresentable_timeout(&driver, &mut access).await;
        keeper.stop().await;
    }

    #[async_test]
    async fn test_timeout_beyond_host_clock_after_restore(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let mut access = keeper
            .builder()
            .build(&driver)
            .await
            .unwrap()
            .access("test");

        // Arm a timeout while VM time is stopped, and poll once to register
        // it.
        let timeout = VmTime::from_100ns(18_000_000_000_000_000);
        access.set_timeout(timeout);
        assert!(
            poll_fn(|cx| access.poll_timeout(cx))
                .now_or_never()
                .is_none()
        );

        // Restore VM time to a time that the timeout follows, in VM time's
        // circular order, by more nanoseconds than the host clock can count.
        // The timeout stays armed, so starting VM time arms the host timer for
        // it.
        let restored = VmTime::from_100ns(15_800_000_000_000_000_000);
        assert!(timeout.checked_sub(restored).unwrap().as_nanos() > u64::MAX.into());
        keeper.restore(SavedState::from_vmtime(restored)).await;
        keeper.start().await;
        check_unrepresentable_timeout(&driver, &mut access).await;
        keeper.stop().await;
    }

    #[async_test]
    async fn test_timeout_nearly_half_the_ring_ahead(driver: DefaultDriver) {
        let start = VmTime::from_100ns(0);
        let mut keeper = VmTimeKeeper::new(&driver, start);
        let mut access = keeper
            .builder()
            .build(&driver)
            .await
            .unwrap()
            .access("test");
        keeper.start().await;
        PolledTimer::new(&driver)
            .sleep(Duration::from_millis(10))
            .await;

        // The latest time that follows now in VM time's circular order. As VM
        // time has run since the start, that order puts it before the start.
        let now = access.now();
        let timeout = VmTime::from_100ns(now.as_100ns().wrapping_add(i64::MAX as u64));
        assert!(timeout.is_after(now));
        assert!(timeout.is_before(start));
        assert_eq!(
            access.host_time(timeout),
            Some(Instant::from_nanos(u64::MAX))
        );
        // A time in the past before the start still maps to the start.
        assert_eq!(
            access.host_time(VmTime::from_100ns(u64::MAX)),
            access.host_time(start)
        );
        access.set_timeout(timeout);
        check_unrepresentable_timeout(&driver, &mut access).await;
        keeper.stop().await;
    }
}

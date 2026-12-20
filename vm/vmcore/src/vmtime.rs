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
    /// If the VM time is before the last start time, then the timestamp is at
    /// the host time when the VM last started.
    fn timestamp(&self, time: VmTime) -> Option<Timestamp> {
        let start_time = self.time.start_time()?;
        let since = time
            .checked_sub(start_time.vmtime)
            .unwrap_or(Duration::ZERO);
        Some(Timestamp::new(time, start_time.os_time() + since))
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
    }

    impl SavedState {
        /// Create a new instance of `SavedState` from an existing `VmTime`.
        pub fn from_vmtime(vmtime: VmTime) -> Self {
            SavedState { vmtime }
        }
    }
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
            };
            primary.run().await;
        });
        Self {
            time,
            req_send,
            builder: VmTimeSourceBuilder { new_send },
            _task: task,
        }
    }

    /// Saves the time state.
    pub fn save(&self) -> SavedState {
        SavedState {
            vmtime: self.time.stop_time().expect("should be stopped"),
        }
    }

    /// Restores the time state.
    pub async fn restore(&mut self, state: SavedState) {
        let SavedState { vmtime } = state;
        self.reset_to(vmtime).await
    }

    async fn reset_to(&mut self, vmtime: VmTime) {
        assert!(!self.time.is_started(), "should be stopped");
        self.time = TimeState::Stopped(vmtime);
        self.req_send
            .call(KeeperRequest::Reset, vmtime)
            .await
            .unwrap();
    }

    /// Reset the VM time to 0.
    pub async fn reset(&mut self) {
        self.reset_to(VmTime::from_100ns(0)).await
    }

    /// Starts the timer, so that the current time will increase.
    pub async fn start(&mut self) {
        let vmtime = self.time.stop_time().expect("should be stopped");
        let timestamp = Timestamp::new(vmtime, Instant::now());
        self.time = TimeState::Started(timestamp);
        self.req_send
            .call(KeeperRequest::Start, timestamp)
            .await
            .unwrap();
    }

    /// Stops the timer, so that the current time will stop increasing.
    pub async fn stop(&mut self) {
        assert!(self.time.is_started(), "should be running");
        let stop_time = self.req_send.call(KeeperRequest::Stop, ()).await.unwrap();
        self.time = TimeState::Stopped(stop_time);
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
}

#[derive(MeshPayload)]
enum KeeperRequest {
    Start(Rpc<Timestamp, ()>),
    Stop(Rpc<(), VmTime>),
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
                                let now = start_time
                                    .vmtime
                                    .wrapping_add(Instant::now() - start_time.os_time());

                                // Compute the stop time as the max of all stop
                                // times so that no keeper goes backwards next
                                // start.
                                let stop_time = results
                                    .into_iter()
                                    .filter_map(|r| r.ok())
                                    .fold(now, |a, b| a.max(b));

                                self.time = TimeState::Stopped(stop_time);

                                // Update all the keepers with the stop time so that
                                // it's consistent.
                                join_all(self.keepers.iter().map(|(_, sender)| {
                                    sender.call(KeeperRequest::Reset, stop_time)
                                }))
                                .await;

                                stop_time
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
                        state.stop(Instant::now())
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
    /// If the guest time is before the VM last resumed, then returns the time
    /// the VM last resumed.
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
mod tests {
    use super::SavedState;
    use super::TimeKeeperIsGone;
    use super::TimeState;
    use super::Timestamp;
    use super::VmTime;
    use super::VmTimeAccess;
    use super::VmTimeKeeper;
    use super::VmTimerPeriodic;
    use futures::FutureExt;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use pal_async::timer::Instant;
    use pal_async::timer::PolledTimer;
    use std::future::poll_fn;
    use std::sync::Arc;
    use std::task::Context;
    use std::task::Poll;
    use std::task::Wake;
    use std::task::Waker;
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

    #[async_test]
    async fn test_late_vmtime_source_after_restart(driver: DefaultDriver) {
        let uptime = VmTime::from_100ns(10_000_000);
        let mut keeper = VmTimeKeeper::new(&driver, uptime);
        let source = keeper.builder().build(&driver).await.unwrap();
        let access = source.access("initial");
        for _ in 0..2 {
            keeper.start().await;
            let before = access.now();
            let late_source = source.builder().build(&driver).await.unwrap();
            let late_access = late_source.access("late");
            let now = late_access.now();
            assert!(!now.is_before(before));
            assert!(!access.now().is_before(now));
            let deadline = now.wrapping_add(Duration::from_secs(60));
            assert_eq!(late_access.host_time(deadline), access.host_time(deadline));

            keeper.stop().await;
            assert_eq!(late_access.now(), access.now());
        }
    }

    #[async_test]
    async fn test_multi_vmtime(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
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
        let zero = VmTime::from_100ns(0);
        // Even on very fast machines, at least _some_ time will have advanced.
        assert_ne!(t1, zero);
        keeper.reset().await;
        assert_eq!(acc1.now(), zero);
        assert_eq!(acc2.now(), zero);
    }

    const NS_PER_TICK: u64 = 100;
    const INITIAL_GUEST_100NS: u64 = 123;
    const GUEST_START_100NS: u64 = 900;
    const EARLIER_GUEST_100NS: u64 = 800;
    const HOST_START_NS: u64 = 5_000_000_000;
    const HOST_ADVANCE_TICKS: u64 = 12;
    const HOST_SUBTICK_REMAINDER_NS: u64 = 99;
    const HOST_AFTER_START_NS: u64 =
        HOST_START_NS + HOST_ADVANCE_TICKS * NS_PER_TICK + HOST_SUBTICK_REMAINDER_NS;
    const HOST_LARGE_BACKWARD_NS: u64 = 2_000_000_000;
    const EARLY_TIMEOUT_100NS: u64 = 100_000;
    const LATE_TIMEOUT_100NS: u64 = 400_000;
    const WAIT_TIMEOUT: Duration = Duration::from_secs(10);
    const STOPPED_BASE_100NS: u64 = 1000;
    const EARLIER_DEADLINE_100NS: u64 = 1100;
    const INITIAL_DEADLINE_100NS: u64 = 1200;
    const LATER_DEADLINE_100NS: u64 = 1300;
    const PAST_DEADLINE_100NS: u64 = 900;
    const PERIODIC_START_100NS: u64 = 100;
    const PERIODIC_RESTORE_100NS: u64 = 145;
    const SHORT_PERIOD_NS: u64 = 1000;
    const RESTART_PERIOD_NS: u64 = 2000;
    const RESTART_DEADLINE_100NS: u64 = PERIODIC_RESTORE_100NS + RESTART_PERIOD_NS / NS_PER_TICK;
    const SUB_TICK_START_100NS: u64 = 50;
    const SUB_TICK_ADD_NS: u64 = 199;

    fn poll_periodic_once(timer: &mut VmTimerPeriodic) -> Option<VmTime> {
        poll_fn(|cx| timer.poll_timeout(cx)).now_or_never()
    }

    fn poll_timeout_once(access: &mut VmTimeAccess) -> Option<VmTime> {
        poll_fn(|cx| access.poll_timeout(cx)).now_or_never()
    }

    // Test: Compare VM times across zero and the 64-bit wrap boundary, and add
    //       a sub-2-tick duration.
    // Expected: Ordering, min/max, subtraction, and addition use relative
    //           modular time, and sub-100ns remainders truncate.
    #[test]
    fn modular_time_arithmetic_preserves_wrap_order_and_tick_resolution() {
        const SAMPLE_TICKS: u64 = 7;
        const WRAP_PRE_OFFSET: u64 = 3;
        for (earlier, later) in [
            (0, SAMPLE_TICKS),
            (u64::MAX - WRAP_PRE_OFFSET, WRAP_PRE_OFFSET),
        ] {
            let earlier = VmTime::from_100ns(earlier);
            let later = VmTime::from_100ns(later);
            let delta = Duration::from_nanos(SAMPLE_TICKS * NS_PER_TICK);
            assert!(earlier.is_before(later));
            assert!(later.is_after(earlier));
            assert_eq!(earlier.min(later), earlier);
            assert_eq!(later.min(earlier), earlier);
            assert_eq!(earlier.max(later), later);
            assert_eq!(later.max(earlier), later);
            assert_eq!(later.checked_sub(earlier), Some(delta));
            assert_eq!(earlier.checked_sub(later), None);
            assert_eq!(earlier.wrapping_add(delta), later);
            assert!(!earlier.is_before(earlier));
            assert!(!earlier.is_after(earlier));
        }
        let truncated = VmTime::from_100ns(SUB_TICK_START_100NS)
            .wrapping_add(Duration::from_nanos(SUB_TICK_ADD_NS));
        assert_eq!(truncated.as_100ns(), SUB_TICK_START_100NS + 1);
    }

    // Test: Restore a stopped keeper shared by two time sources.
    // Expected: Every source sees the restored time and the stopped clock has
    //           no host mapping.
    #[async_test]
    async fn keeper_restore_updates_all_stopped_sources(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(INITIAL_GUEST_100NS));
        let first = keeper.builder().build(&driver).await.unwrap();
        let second = first.builder().build(&driver).await.unwrap();
        let first = first.access("first");
        let second = second.access("second");
        assert_eq!(keeper.save().vmtime.as_100ns(), INITIAL_GUEST_100NS);
        assert_eq!(first.now().as_100ns(), INITIAL_GUEST_100NS);
        assert!(
            first
                .host_time(VmTime::from_100ns(INITIAL_GUEST_100NS))
                .is_none()
        );
        keeper
            .restore(SavedState::from_vmtime(VmTime::from_100ns(
                GUEST_START_100NS,
            )))
            .await;
        assert_eq!(keeper.save().vmtime.as_100ns(), GUEST_START_100NS);
        assert_eq!(first.now().as_100ns(), GUEST_START_100NS);
        assert_eq!(second.now().as_100ns(), GUEST_START_100NS);
    }

    // Test: Start and stop a keeper after restoring it while two time sources
    //       remain attached.
    // Expected: Earlier guest times map to the resume point and stopped sources
    //           agree without a host mapping.
    #[async_test]
    async fn keeper_host_mapping_tracks_resume_and_stop(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(INITIAL_GUEST_100NS));
        let first = keeper.builder().build(&driver).await.unwrap();
        let second = first.builder().build(&driver).await.unwrap();
        let first = first.access("first");
        let second = second.access("second");
        keeper
            .restore(SavedState::from_vmtime(VmTime::from_100ns(
                GUEST_START_100NS,
            )))
            .await;
        keeper.start().await;
        let resume = first
            .host_time(VmTime::from_100ns(GUEST_START_100NS))
            .unwrap();
        assert_eq!(
            first.host_time(VmTime::from_100ns(EARLIER_GUEST_100NS)),
            Some(resume)
        );
        let next_tick = first
            .host_time(VmTime::from_100ns(GUEST_START_100NS + 1))
            .unwrap();
        assert_eq!(next_tick.as_nanos() - resume.as_nanos(), NS_PER_TICK);
        keeper.stop().await;
        assert_eq!(first.now(), second.now());
        assert!(!first.now().is_before(VmTime::from_100ns(GUEST_START_100NS)));
        assert!(second.host_time(second.now()).is_none());
    }

    // Test: Sample a started clock with host timestamps before and after its
    //       recorded start, including a large backward jump.
    // Expected: Earlier samples clamp to the start timestamp instead of
    //           underflowing VM time; later samples advance by complete 100-ns
    //           ticks.
    #[test]
    fn host_samples_before_start_clamp_without_wrapping_the_guest_clock() {
        let start = Timestamp::new(
            VmTime::from_100ns(GUEST_START_100NS),
            Instant::from_nanos(HOST_START_NS),
        );
        let state = TimeState::Started(start);
        for now in [
            HOST_START_NS - NS_PER_TICK,
            HOST_START_NS - HOST_LARGE_BACKWARD_NS,
        ] {
            let timestamp = state.now(Instant::from_nanos(now));
            assert_eq!(timestamp.vmtime, start.vmtime);
            assert_eq!(timestamp.os_time(), start.os_time());
        }
        let later = state.now(Instant::from_nanos(HOST_AFTER_START_NS));
        assert_eq!(
            later.vmtime.as_100ns(),
            GUEST_START_100NS + HOST_ADVANCE_TICKS
        );
        assert_eq!(later.os_time(), Instant::from_nanos(HOST_AFTER_START_NS));
    }

    struct ChannelWake(mesh::Sender<()>);

    impl Wake for ChannelWake {
        fn wake(self: Arc<Self>) {
            self.0.send(());
        }
    }

    fn register_timeout_waiter(
        access: &mut VmTimeAccess,
        deadline: VmTime,
    ) -> (Waker, mesh::Receiver<()>) {
        let (send, recv) = mesh::channel();
        let waker = Waker::from(Arc::new(ChannelWake(send)));
        access.set_timeout(deadline);
        assert_eq!(
            access.poll_timeout(&mut Context::from_waker(&waker)),
            Poll::Pending
        );
        (waker, recv)
    }

    async fn await_timeout_wake(
        driver: &DefaultDriver,
        wakes: &mut mesh::Receiver<()>,
        access: &mut VmTimeAccess,
        waker: &Waker,
        deadline: VmTime,
    ) {
        let mut timer = PolledTimer::new(driver);
        let mut timeout = timer.sleep(WAIT_TIMEOUT).fuse();
        let now = loop {
            futures::select! {
                _ = timeout => panic!("timeout did not wake within {WAIT_TIMEOUT:?}"),
                wake = wakes.recv().fuse() => wake.unwrap(),
            }
            if let Poll::Ready(now) = access.poll_timeout(&mut Context::from_waker(waker)) {
                break now;
            }
        };
        assert!(now.is_after(deadline));
        assert_eq!(access.get_timeout(), None);
    }

    // Test: Register two stopped-clock waiters with distinct wakers and
    //       different deadlines, then start the shared clock and await each
    //       independently.
    // Expected: Waking the early waiter rearms the keeper for the later
    //           waiter without repolling it, neither expires early, and both
    //           one-shot timeouts are consumed.
    #[async_test]
    async fn running_clock_rearms_and_completes_each_registered_timeout(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let source = keeper.builder().build(&driver).await.unwrap();
        let mut early = source.access("early");
        let mut late = source.access("late");
        let early_deadline = VmTime::from_100ns(EARLY_TIMEOUT_100NS);
        let late_deadline = VmTime::from_100ns(LATE_TIMEOUT_100NS);
        let (early_waker, mut early_wakes) = register_timeout_waiter(&mut early, early_deadline);
        let (late_waker, mut late_wakes) = register_timeout_waiter(&mut late, late_deadline);
        keeper.start().await;
        await_timeout_wake(
            &driver,
            &mut early_wakes,
            &mut early,
            &early_waker,
            early_deadline,
        )
        .await;
        await_timeout_wake(
            &driver,
            &mut late_wakes,
            &mut late,
            &late_waker,
            late_deadline,
        )
        .await;
        keeper.stop().await;
    }

    // Test: Shorten but never extend an existing timeout, then cancel it while
    //       waiting and advance the shared clock past the cancelled deadline.
    // Expected: The earliest deadline wins and cancellation clears the waiter
    //           in TimerState so its waker is never fired.
    #[async_test]
    async fn timeout_shortening_and_cancellation_preserve_the_earliest_deadline(
        driver: DefaultDriver,
    ) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(STOPPED_BASE_100NS));
        let source = keeper.builder().build(&driver).await.unwrap();
        let mut access = source.access("timeout");
        let initial = VmTime::from_100ns(INITIAL_DEADLINE_100NS);
        let earlier = VmTime::from_100ns(EARLIER_DEADLINE_100NS);
        let later = VmTime::from_100ns(LATER_DEADLINE_100NS);
        access.set_timeout_if_before(initial);
        access.set_timeout_if_before(later);
        assert_eq!(access.get_timeout(), Some(initial));
        access.set_timeout_if_before(earlier);
        assert_eq!(access.get_timeout(), Some(earlier));
        let (send, mut cancelled_wakes) = mesh::channel();
        let waker = Waker::from(Arc::new(ChannelWake(send)));
        assert_eq!(
            access.poll_timeout(&mut Context::from_waker(&waker)),
            Poll::Pending
        );
        access.cancel_timeout();
        access.cancel_timeout();
        assert_eq!(access.get_timeout(), None);

        let mut control = source.access("control");
        let (ctrl_waker, mut ctrl_wakes) = register_timeout_waiter(&mut control, later);
        keeper.start().await;
        await_timeout_wake(&driver, &mut ctrl_wakes, &mut control, &ctrl_waker, later).await;
        assert!(cancelled_wakes.try_recv().is_err());
        keeper.stop().await;
        assert_eq!(poll_timeout_once(&mut access), None);
    }

    // Test: Request an already-due timeout on a stopped clock.
    // Expected: Polling completes immediately with current guest time and
    //           consumes the timeout.
    #[async_test]
    async fn already_due_timeout_completes_and_consumes_its_deadline(driver: DefaultDriver) {
        let base = VmTime::from_100ns(STOPPED_BASE_100NS);
        let keeper = VmTimeKeeper::new(&driver, base);
        let source = keeper.builder().build(&driver).await.unwrap();
        let mut access = source.access("timeout");
        access.set_timeout(VmTime::from_100ns(PAST_DEADLINE_100NS));
        assert_eq!(poll_timeout_once(&mut access), Some(base));
        assert_eq!(access.get_timeout(), None);
    }

    // Test: Start a periodic timer on a stopped clock and restore beyond
    //       several periods.
    // Expected: One poll reports the current due time, catches up, and does not
    //           redeliver after cancellation.
    #[async_test]
    async fn periodic_timer_catches_up_without_redelivery(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(PERIODIC_START_100NS));
        let source = keeper.builder().build(&driver).await.unwrap();
        let mut timer = VmTimerPeriodic::new(source.access("periodic"));
        assert!(!timer.is_running());
        assert_eq!(poll_periodic_once(&mut timer), None);
        timer.start(Duration::from_nanos(SHORT_PERIOD_NS));
        assert!(timer.is_running());
        assert_eq!(poll_periodic_once(&mut timer), None);
        let restored = VmTime::from_100ns(PERIODIC_RESTORE_100NS);
        keeper.restore(SavedState::from_vmtime(restored)).await;
        assert_eq!(poll_periodic_once(&mut timer), Some(restored));
        assert_eq!(poll_periodic_once(&mut timer), None);
        timer.cancel();
        assert!(!timer.is_running());
        assert_eq!(poll_periodic_once(&mut timer), None);
    }

    // Test: Cancel and restart a periodic timer on a stopped clock, then
    //       restore around its new deadline.
    // Expected: The restarted timer stays pending through its deadline and
    //           expires only after it.
    #[async_test]
    async fn periodic_timer_restart_waits_for_its_new_deadline(driver: DefaultDriver) {
        let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(PERIODIC_RESTORE_100NS));
        let source = keeper.builder().build(&driver).await.unwrap();
        let mut timer = VmTimerPeriodic::new(source.access("periodic"));
        timer.start(Duration::from_nanos(SHORT_PERIOD_NS));
        timer.cancel();
        assert!(!timer.is_running());
        assert_eq!(poll_periodic_once(&mut timer), None);
        timer.start(Duration::from_nanos(RESTART_PERIOD_NS));
        assert!(timer.is_running());
        let after_deadline = RESTART_DEADLINE_100NS + 1;
        for (guest_time, expected) in [
            (RESTART_DEADLINE_100NS - 1, None),
            (RESTART_DEADLINE_100NS, None),
            (after_deadline, Some(VmTime::from_100ns(after_deadline))),
        ] {
            keeper
                .restore(SavedState::from_vmtime(VmTime::from_100ns(guest_time)))
                .await;
            assert_eq!(poll_periodic_once(&mut timer), expected);
        }
        timer.cancel();
    }

    // Test: Retain a time-source builder after its owning keeper has been
    //       dropped.
    // Expected: Building a new source returns TimeKeeperIsGone rather than
    //           hanging or constructing a disconnected clock.
    #[async_test]
    async fn building_after_keeper_drop_returns_the_public_lifetime_error(driver: DefaultDriver) {
        let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let builder = keeper.builder().clone();
        drop(keeper);
        assert!(matches!(
            builder.build(&driver).await,
            Err(TimeKeeperIsGone)
        ));
    }
}

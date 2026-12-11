// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host wall-clock time is seeded asynchronously during cold initialization
//! (or from saved state without waiting on GET during servicing restore when a
//! saved host timestamp is present), extrapolated locally with monotonic time,
//! and refreshed asynchronously in the background once a sample is more than
//! one second old, so [`LocalClock`] methods never block on the GET. Replies are
//! anchored against their request round-trip window so slow host replies do not
//! cause jitter or backward steps (bounds uncertainty to the request RTT).
//!
//! Guest RTC updates commonly write several time registers in a batch. Apply
//! each write immediately in memory anchored to local monotonic time, rather
//! than computing a skew against a potentially stale cached host time. Before
//! persisting any skew to VMGS, resolve the guest's time against a fresh host
//! time sample initiated after the write so pre-write VM pauses, restores, or
//! host clock jumps exceeding the request RTT are not baked into the persisted
//! offset for full time updates. (Because `LocalClock` is synchronous and VTL2
//! has no host pause notification, a single-register partial CMOS
//! read-modify-write before a post-pause refresh, a clock step smaller than the
//! request RTT, or a pause during the narrow window between `set_time` and the
//! host sampling the follow-up `TIME` request remains ambiguous.) Coalesce VMGS
//! persistence with a fixed one-second timer so batched writes do not each
//! block on storage I/O. Later updates replace the pending update without
//! extending the deadline, preventing continuous writes from postponing
//! persistence indefinitely. Failed writes are retried without discarding newer
//! updates. Servicing and orderly teardown resolve and flush pending writes;
//! restore queues the saved offset again. Abrupt termination can lose updates
//! that have not yet been persisted.

use cvm_tracing::CVM_ALLOWED;
use futures::StreamExt;
use futures_concurrency::future::Race;
use guest_emulation_transport::GuestEmulationTransportClient;
use inspect::Inspect;
use local_clock::LocalClock;
use local_clock::LocalClockDelta;
use local_clock::LocalClockTime;
use mesh::rpc::PendingRpc;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend;
use pal_async::driver::Driver;
use pal_async::task::Spawn;
use pal_async::task::Task;
use pal_async::timer::Instant;
use pal_async::timer::PolledTimer;
use parking_lot::Mutex;
use std::future::poll_fn;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use vmcore::non_volatile_store::NonVolatileStore;
use vmcore::non_volatile_store::NonVolatileStoreError;
use vmcore::save_restore::AsyncSaveRestore;

const MILLIS_IN_TWO_DAYS: i64 = 1000 * 60 * 60 * 24 * 2;
const RTC_SKEW_PERSIST_DELAY: Duration = Duration::from_secs(1);
const HOST_TIME_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
/// Hold sub-second backward steps (e.g. minor clock-rate drift between local
/// monotonic time and host wall time) so guest reads and CMOS UIP detection do
/// not see spurious backward ticks, while still allowing larger genuine
/// backward host clock adjustments.
const MAX_BACKWARD_HOLD_MILLIS: i64 = 1_000;
/// Maximum number of immediate `set_time`-triggered host-time refreshes allowed
/// per [`HOST_TIME_REFRESH_INTERVAL`] window. A burst of 2 lets a multi-byte
/// CMOS RTC write batch resolve promptly while keeping malicious guests from
/// flooding GET with time requests.
const SET_TIME_REFRESH_BURST: u8 = 2;

/// Implementation of [`LocalClock`], backed by a real time source on the host.
///
/// The linux kernel in VTL2 doesn't (currently) have any native way to track
/// "real time" outside of VTL2, and as such, Underhill queries the host over
/// GET and extrapolates locally from the latest sample using monotonic time,
/// refreshing asynchronously in the background.
#[derive(Inspect)]
pub struct UnderhillLocalClock {
    #[inspect(flatten)]
    shared: Arc<Mutex<SharedClockState>>,
    #[inspect(skip)]
    host_time: HostTimeRefresher,
    #[inspect(skip)]
    persistence: SkewPersistence,
}

fn add_duration(time: LocalClockTime, duration: Duration) -> LocalClockTime {
    let millis = i64::try_from(duration.as_millis()).unwrap_or(i64::MAX);
    LocalClockTime::from_millis_since_unix_epoch(
        time.as_millis_since_unix_epoch().saturating_add(millis),
    )
}

fn add_delta(time: LocalClockTime, delta: LocalClockDelta) -> LocalClockTime {
    LocalClockTime::from_millis_since_unix_epoch(
        time.as_millis_since_unix_epoch()
            .saturating_add(delta.as_millis()),
    )
}

fn diff_clock_time(lhs: LocalClockTime, rhs: LocalClockTime) -> LocalClockDelta {
    LocalClockDelta::from_millis(
        lhs.as_millis_since_unix_epoch()
            .saturating_sub(rhs.as_millis_since_unix_epoch()),
    )
}

#[derive(Clone, Inspect)]
struct HostTimeSample {
    /// Anchored host UTC time.
    host_time: LocalClockTime,
    /// Host timezone offset in seconds (from the latest GET reply).
    tz_offset_secs: i32,
    /// Monotonic instant to which `host_time` is anchored.
    #[inspect(
        rename = "since_last_query",
        with = "|t| inspect::AsDebug(Instant::now().saturating_sub(*t))"
    )]
    sampled_at: Instant,
    /// Whether this sample came from servicing saved state rather than a fresh
    /// GET query in this OpenHCL instance.
    from_saved_state: bool,
}

impl HostTimeSample {
    fn extrapolate(&self, now: Instant) -> LocalClockTime {
        let elapsed = now.saturating_sub(self.sampled_at);
        add_duration(self.host_time, elapsed)
    }

    fn is_stale(&self, now: Instant) -> bool {
        self.from_saved_state || now.saturating_sub(self.sampled_at) >= HOST_TIME_REFRESH_INTERVAL
    }
}

#[derive(Clone, Copy, Inspect)]
struct PendingSetTime {
    target_time: LocalClockTime,
    #[inspect(
        rename = "age",
        with = "|t| inspect::AsDebug(Instant::now().saturating_sub(*t))"
    )]
    set_at: Instant,
    #[inspect(skip)]
    generation: u64,
}

impl PendingSetTime {
    fn current_time(&self, now: Instant) -> LocalClockTime {
        let elapsed = now.saturating_sub(self.set_at);
        add_duration(self.target_time, elapsed)
    }
}

#[derive(Inspect)]
struct RefreshRateLimiter {
    #[inspect(
        rename = "window_age",
        with = "|t| inspect::AsDebug(Instant::now().saturating_sub(*t))"
    )]
    window_start: Instant,
    remaining: u8,
}

impl RefreshRateLimiter {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            remaining: SET_TIME_REFRESH_BURST,
        }
    }

    fn can_refresh(&self, now: Instant) -> bool {
        self.remaining > 0 || now.saturating_sub(self.window_start) >= HOST_TIME_REFRESH_INTERVAL
    }

    fn consume(&mut self, now: Instant) -> bool {
        if now.saturating_sub(self.window_start) >= HOST_TIME_REFRESH_INTERVAL {
            self.window_start = now;
            self.remaining = SET_TIME_REFRESH_BURST;
        }
        if self.remaining > 0 {
            self.remaining -= 1;
            true
        } else {
            false
        }
    }
}

#[derive(Inspect)]
struct SharedClockState {
    #[inspect(rename = "host_time")]
    host_sample: HostTimeSample,
    offset_from_host_time: LocalClockDelta,
    pending_set_time: Option<PendingSetTime>,
    set_time_generation: u64,
    pending_persist: Option<LocalClockDelta>,
    last_returned: Option<LocalClockTime>,
    refresh_queued: bool,
    set_time_limiter: RefreshRateLimiter,
}

impl SharedClockState {
    fn new(
        host_sample: HostTimeSample,
        offset_from_host_time: LocalClockDelta,
        now: Instant,
    ) -> Self {
        Self {
            host_sample,
            offset_from_host_time,
            pending_set_time: None,
            set_time_generation: 0,
            pending_persist: None,
            last_returned: None,
            refresh_queued: false,
            set_time_limiter: RefreshRateLimiter::new(now),
        }
    }

    fn has_pending_work(&self) -> bool {
        self.pending_persist.is_some() || self.pending_set_time.is_some()
    }
}

impl UnderhillLocalClock {
    /// Create a new [`UnderhillLocalClock`].
    ///
    /// When `saved_state` carries a saved host timestamp (normal servicing
    /// restore), this resolves without waiting for a GET host-time round trip
    /// and refreshes asynchronously on the first guest clock access after
    /// resume. Legacy saved states without a saved host timestamp fetch one
    /// initial host-time sample so the clock never reports the Unix epoch.
    pub async fn new(
        driver: &(impl Driver + Spawn),
        get: GuestEmulationTransportClient,
        mut store: Box<dyn NonVolatileStore>,
        saved_state: Option<<Self as AsyncSaveRestore>::SavedState>,
    ) -> anyhow::Result<Self> {
        // prevent guests from persisting an RTC time in the distant past,
        // which could be used to circumvent time-based licensing checks.
        let clamp_skew = |millis: i64| {
            if millis < -MILLIS_IN_TWO_DAYS {
                tracing::warn!(
                    CVM_ALLOWED,
                    "Guest time was more than two days in the past."
                );
                -MILLIS_IN_TWO_DAYS
            } else {
                millis
            }
        };

        let (initial_sample, initial_offset) = match &saved_state {
            Some(state) if state.host_time_millis.is_some() => {
                // Normal servicing restore: avoid a GET round trip during
                // blackout; `restore()` below seeds the saved host timestamp
                // and marks it stale for lazy background refresh after resume.
                let millis = state.host_time_millis.unwrap();
                (
                    HostTimeSample {
                        host_time: LocalClockTime::from_millis_since_unix_epoch(millis),
                        tz_offset_secs: 0,
                        sampled_at: Instant::now(),
                        from_saved_state: true,
                    },
                    LocalClockDelta::from_millis(0),
                )
            }
            Some(_) => {
                // One-time upgrade from legacy saved state without a saved host
                // timestamp: seed once from GET so callers (including
                // `Rtc::restore` alarm setup) never observe epoch 1970.
                let req_started_at = Instant::now();
                let initial_host_time = get.host_time().await.to_jiff();
                let resp_received_at = Instant::now();
                let rtt = resp_received_at.saturating_sub(req_started_at);
                (
                    HostTimeSample {
                        host_time: add_duration(
                            LocalClockTime::from(initial_host_time.timestamp()),
                            rtt / 2,
                        ),
                        tz_offset_secs: initial_host_time.offset().seconds(),
                        sampled_at: resp_received_at,
                        from_saved_state: false,
                    },
                    LocalClockDelta::from_millis(0),
                )
            }
            None => {
                let stored_skew = fetch_skew_from_store(&mut *store).await?;
                let req_started_at = Instant::now();
                let initial_host_time = get.host_time().await.to_jiff();
                let resp_received_at = Instant::now();
                let rtt = resp_received_at.saturating_sub(req_started_at);
                let sample = HostTimeSample {
                    host_time: add_duration(
                        LocalClockTime::from(initial_host_time.timestamp()),
                        rtt / 2,
                    ),
                    tz_offset_secs: initial_host_time.offset().seconds(),
                    sampled_at: resp_received_at,
                    from_saved_state: false,
                };

                let offset = match stored_skew {
                    Some(skew) => skew,
                    None => {
                        // If there is no existing host time offset, default to using
                        // the host's provided timezone offset.
                        //
                        // Hosts _could_ choose to pass time as UTC, but in Hyper-V,
                        // this is set to the host's _local_ time, as this allows
                        // Windows guests to report the correct time on first boot.
                        // Windows assumes the time stored in the RTC is the machine's
                        // _local_ time, whereas Linux assume the time stored in the RTC
                        // stores UTC.
                        let skew =
                            LocalClockDelta::from_millis(sample.tz_offset_secs as i64 * 1000);
                        tracing::info!(
                            CVM_ALLOWED,
                            ?skew,
                            "no saved skew found: defaulting to host local time"
                        );
                        skew
                    }
                };
                (
                    sample,
                    LocalClockDelta::from_millis(clamp_skew(offset.as_millis())),
                )
            }
        };

        let now = Instant::now();
        let shared = Arc::new(Mutex::new(SharedClockState::new(
            initial_sample,
            initial_offset,
            now,
        )));
        let host_time = HostTimeRefresher::new(driver, get, shared.clone());
        let persistence =
            SkewPersistence::new(driver, store, shared.clone(), host_time.resolve_sender());

        let mut this = Self {
            shared,
            host_time,
            persistence,
        };
        if let Some(mut state) = saved_state {
            state.offset_from_host_time_millis = clamp_skew(state.offset_from_host_time_millis);
            this.restore(state).await?;
        }
        Ok(this)
    }
}

async fn fetch_skew_from_store(
    store: &mut dyn NonVolatileStore,
) -> Result<Option<LocalClockDelta>, NonVolatileStoreError> {
    let raw_skew = match store.restore().await? {
        Some(x) => x,
        None => return Ok(None),
    };

    let raw_skew_100ns = i64::from_le_bytes(raw_skew.try_into().expect("invalid stored RTC skew"));
    let skew_millis = raw_skew_100ns / 10_000; // 100ns units to millis
    let skew = LocalClockDelta::from_millis(skew_millis);
    tracing::info!(CVM_ALLOWED, ?skew, "restored existing RTC skew");
    Ok(Some(skew))
}

impl LocalClock for UnderhillLocalClock {
    fn get_time(&mut self) -> LocalClockTime {
        let now = Instant::now();

        let mut shared = self.shared.lock();
        let need_refresh = if shared.host_sample.is_stale(now) && !shared.refresh_queued {
            shared.refresh_queued = true;
            true
        } else {
            false
        };
        let result = match shared.pending_set_time {
            Some(pending) => {
                let time = pending.current_time(now);
                shared.last_returned = Some(time);
                time
            }
            None => {
                let computed = add_delta(
                    shared.host_sample.extrapolate(now),
                    shared.offset_from_host_time,
                );
                let effective = match shared.last_returned {
                    Some(last) if computed < last => {
                        let back = diff_clock_time(last, computed);
                        if back.as_millis() <= MAX_BACKWARD_HOLD_MILLIS {
                            last
                        } else {
                            computed
                        }
                    }
                    _ => computed,
                };
                shared.last_returned = Some(effective);
                effective
            }
        };
        drop(shared);

        if need_refresh {
            self.host_time.request_refresh();
        }
        result
    }

    fn set_time(&mut self, new_time: LocalClockTime) {
        let now = Instant::now();

        let mut shared = self.shared.lock();
        let was_idle = !shared.has_pending_work();
        shared.set_time_generation = shared.set_time_generation.wrapping_add(1);
        let generation = shared.set_time_generation;
        shared.pending_set_time = Some(PendingSetTime {
            target_time: new_time,
            set_at: now,
            generation,
        });
        // An explicit guest time write may move the clock backward.
        shared.last_returned = None;
        let need_refresh = if !shared.refresh_queued
            && (shared.set_time_limiter.can_refresh(now) || shared.host_sample.is_stale(now))
        {
            shared.refresh_queued = true;
            true
        } else {
            false
        };
        drop(shared);

        if need_refresh {
            self.host_time.request_refresh();
        }
        if was_idle {
            self.persistence.notify_dirty();
        }
    }
}

struct HostTimeRefresher {
    refresh_requests: mesh::Sender<()>,
    resolve_requests: mesh::Sender<Rpc<(), ()>>,
    _task: Task<()>,
}

impl HostTimeRefresher {
    fn new(
        driver: &(impl Driver + Spawn),
        get: GuestEmulationTransportClient,
        shared: Arc<Mutex<SharedClockState>>,
    ) -> Self {
        let (refresh_requests, refresh_recv) = mesh::channel();
        let (resolve_requests, resolve_recv) = mesh::channel();
        let task = driver.spawn(
            "RTC host time refresh",
            host_time_refresh_worker(get, shared, refresh_recv, resolve_recv),
        );
        Self {
            refresh_requests,
            resolve_requests,
            _task: task,
        }
    }

    fn request_refresh(&self) {
        self.refresh_requests.send(());
    }

    fn resolve_sender(&self) -> mesh::Sender<Rpc<(), ()>> {
        self.resolve_requests.clone()
    }
}

async fn host_time_refresh_worker(
    get: GuestEmulationTransportClient,
    shared: Arc<Mutex<SharedClockState>>,
    mut refresh_recv: mesh::Receiver<()>,
    mut resolve_recv: mesh::Receiver<Rpc<(), ()>>,
) {
    let mut retry_pending = false;
    loop {
        enum Event {
            Resolve(Rpc<(), ()>),
            Refresh,
        }

        // Always prioritize ResolvePending (from the persistence timer or
        // servicing flush) over opportunistic background refreshes and burst
        // follow-ups so sustained guest writes with slow host replies can
        // never starve VMGS persistence.
        let was_retry = std::mem::take(&mut retry_pending);
        let event = match resolve_recv.try_recv() {
            Ok(rpc) => Event::Resolve(rpc),
            Err(mesh::TryRecvError::Closed | mesh::TryRecvError::Error(_)) => return,
            Err(mesh::TryRecvError::Empty) if was_retry => Event::Refresh,
            Err(mesh::TryRecvError::Empty) => {
                let Some(event) = (
                    async { resolve_recv.next().await.map(Event::Resolve) },
                    async { refresh_recv.next().await.map(|()| Event::Refresh) },
                )
                    .race()
                    .await
                else {
                    return;
                };
                event
            }
        };

        match event {
            Event::Refresh => {
                let should_fetch = {
                    let mut state = shared.lock();
                    // Drain any coalesced refresh notification while holding
                    // the lock before clearing `refresh_queued` so the channel
                    // can never accumulate more than one pending message, even
                    // across synthetic retries.
                    while refresh_recv.try_recv().is_ok() {}
                    state.refresh_queued = false;
                    let now = Instant::now();
                    if state.pending_set_time.is_some() {
                        state.set_time_limiter.consume(now) || state.host_sample.is_stale(now)
                    } else {
                        state.host_sample.is_stale(now)
                    }
                };
                if !should_fetch {
                    continue;
                }

                if fetch_and_apply_host_time(&get, &shared, false).await {
                    let state = shared.lock();
                    let now = Instant::now();
                    if state.pending_set_time.is_some() && state.set_time_limiter.can_refresh(now) {
                        retry_pending = true;
                    }
                }
            }
            Event::Resolve(rpc) => {
                rpc.handle(async |()| {
                    let has_pending = {
                        let mut state = shared.lock();
                        if state.pending_set_time.is_some() {
                            let now = Instant::now();
                            let _ = state.set_time_limiter.consume(now);
                            true
                        } else {
                            false
                        }
                    };
                    if has_pending {
                        let _ = fetch_and_apply_host_time(&get, &shared, true).await;
                    }
                })
                .await;
            }
        }
    }
}

/// Fetches a fresh host-time sample and updates the cache.
///
/// The reply `H` was sampled by the host at some instant inside
/// `[req_started_at, resp_received_at]`, so at `resp_received_at` the true
/// host time lies in `[H, H + rtt]`. Clamping the existing extrapolated host
/// time to `[H, H + rtt]` avoids jitter, backward steps, and skew error from
/// delayed host replies while still tracking real pauses and host clock jumps.
///
/// Any `pending_set_time` captured *before* initiating the host-time request is
/// guaranteed to have occurred before the host sampled its clock, so its skew
/// is unaffected by pauses, restores, or host clock jumps that preceded the
/// write.
///
/// When `commit_stale_snapshot` is `true` (used by the persistence timer and
/// flush path), the captured snapshot is committed even if a newer `set_time`
/// arrived while the host-time request was in flight so continuous writes
/// cannot starve persistence indefinitely.
///
/// Returns `true` if a newer unresolved `pending_set_time` still remains.
async fn fetch_and_apply_host_time(
    get: &GuestEmulationTransportClient,
    shared: &Mutex<SharedClockState>,
    commit_stale_snapshot: bool,
) -> bool {
    let (snapshot, req_started_at) = {
        let state = shared.lock();
        (state.pending_set_time, Instant::now())
    };
    let host_time = get.host_time().await.to_jiff();
    let resp_received_at = Instant::now();
    let rtt = resp_received_at.saturating_sub(req_started_at);
    let raw_host = LocalClockTime::from(host_time.timestamp());
    let tz_offset_secs = host_time.offset().seconds();
    let low = raw_host;
    let high = add_duration(raw_host, rtt);

    let mut state = shared.lock();
    let anchored_host = if !state.host_sample.from_saved_state {
        state
            .host_sample
            .extrapolate(resp_received_at)
            .clamp(low, high)
    } else {
        add_duration(raw_host, rtt / 2)
    };
    state.host_sample = HostTimeSample {
        host_time: anchored_host,
        tz_offset_secs,
        sampled_at: resp_received_at,
        from_saved_state: false,
    };

    let Some(snap) = snapshot else {
        return state.pending_set_time.is_some();
    };

    let Some(current) = state.pending_set_time else {
        return false;
    };

    let skew = diff_clock_time(snap.current_time(resp_received_at), anchored_host);
    if current.generation == snap.generation {
        state.offset_from_host_time = skew;
        state.pending_set_time = None;
        state.pending_persist = Some(skew);
        false
    } else {
        if commit_stale_snapshot {
            state.offset_from_host_time = skew;
            state.pending_persist = Some(skew);
        }
        true
    }
}

struct SkewPersistence {
    requests: mesh::Sender<PersistenceRequest>,
    _task: Task<()>,
}

enum PersistenceRequest {
    Dirty,
    Persist,
    Flush(Rpc<(), Result<(), NonVolatileStoreError>>),
}

impl SkewPersistence {
    fn new(
        driver: &(impl Driver + Spawn),
        store: Box<dyn NonVolatileStore>,
        shared: Arc<Mutex<SharedClockState>>,
        resolve_requests: mesh::Sender<Rpc<(), ()>>,
    ) -> Self {
        let (requests, recv) = mesh::channel();
        let task = driver.spawn(
            "RTC skew persistence",
            persist_skew_worker(
                store,
                shared,
                resolve_requests,
                recv,
                PolledTimer::new(driver),
            ),
        );
        Self {
            requests,
            _task: task,
        }
    }

    fn notify_dirty(&self) {
        self.requests.send(PersistenceRequest::Dirty);
    }

    fn request_flush(&self) -> PendingRpc<Result<(), NonVolatileStoreError>> {
        self.requests.call(PersistenceRequest::Flush, ())
    }
}

async fn resolve_if_pending(
    shared: &Mutex<SharedClockState>,
    resolve_requests: &mesh::Sender<Rpc<(), ()>>,
) {
    if shared.lock().pending_set_time.is_some() {
        let _ = resolve_requests.call(|rpc| rpc, ()).await;
    }
}

async fn persist_skew_worker(
    mut store: Box<dyn NonVolatileStore>,
    shared: Arc<Mutex<SharedClockState>>,
    resolve_requests: mesh::Sender<Rpc<(), ()>>,
    mut requests: mesh::Receiver<PersistenceRequest>,
    mut timer: PolledTimer,
) {
    let idle_deadline = Instant::from_nanos(u64::MAX);
    let mut deadline = idle_deadline;
    loop {
        match poll_fn(|cx| {
            if timer.poll_until(cx, deadline).is_ready() {
                Poll::Ready(Some(PersistenceRequest::Persist))
            } else {
                requests.poll_next_unpin(cx)
            }
        })
        .await
        {
            Some(PersistenceRequest::Dirty) => {}
            Some(PersistenceRequest::Persist) => {
                resolve_if_pending(&shared, &resolve_requests).await;
                let _ = persist_pending_skew(&mut *store, &shared).await;
                deadline = idle_deadline;
            }
            Some(PersistenceRequest::Flush(rpc)) => {
                rpc.handle(async |()| {
                    resolve_if_pending(&shared, &resolve_requests).await;
                    persist_pending_skew(&mut *store, &shared).await
                })
                .await;
                deadline = idle_deadline;
            }
            None => return,
        }
        deadline = if shared.lock().has_pending_work() {
            deadline.min(Instant::now() + RTC_SKEW_PERSIST_DELAY)
        } else {
            idle_deadline
        };
    }
}

async fn persist_pending_skew(
    store: &mut dyn NonVolatileStore,
    shared: &Mutex<SharedClockState>,
) -> Result<(), NonVolatileStoreError> {
    let Some(skew) = shared.lock().pending_persist.take() else {
        return Ok(());
    };
    let raw_skew = skew.as_millis().saturating_mul(10_000);
    if let Err(err) = store.persist(raw_skew.to_le_bytes().into()).await {
        let mut state = shared.lock();
        if state.pending_set_time.is_none() {
            state.pending_persist.get_or_insert(skew);
        }
        tracelimit::error_ratelimited!(
            CVM_ALLOWED,
            err = &err as &dyn std::error::Error,
            "failed to persist RTC skew"
        );
        return Err(err);
    }
    Ok(())
}

#[derive(Inspect)]
#[inspect(transparent)]
pub struct ArcMutexUnderhillLocalClock(pub Arc<Mutex<UnderhillLocalClock>>);

impl ArcMutexUnderhillLocalClock {
    pub async fn flush(&self) -> anyhow::Result<()> {
        let completion = self.0.lock().persistence.request_flush();
        completion.await??;
        Ok(())
    }

    /// Creates a new clock that is backed by the same time source.
    ///
    /// It is appropriate to use this method if the system is expected to have
    /// one time source / RTC device, like a normal physical machine. It would
    /// not be appropriate to use this method if there are multiple independent
    /// time sources in the system. The VMGS file can only store the state for
    /// one time source, so the time sources would trample each other without
    /// extending the VMGS file or saving a second one.
    pub fn new_linked_clock(&self) -> Self {
        ArcMutexUnderhillLocalClock(self.0.clone())
    }
}

// required for emuplat servicing optimization
impl LocalClock for ArcMutexUnderhillLocalClock {
    fn get_time(&mut self) -> LocalClockTime {
        self.0.lock().get_time()
    }

    fn set_time(&mut self, new_time: LocalClockTime) {
        self.0.lock().set_time(new_time)
    }
}

mod save_restore {
    use super::*;
    use vmcore::save_restore::AsyncSaveRestore;
    use vmcore::save_restore::RestoreError;
    use vmcore::save_restore::SaveError;

    mod state {
        use mesh::payload::Protobuf;
        use vmcore::save_restore::SavedStateRoot;

        #[derive(Protobuf, SavedStateRoot)]
        #[mesh(package = "underhill.emuplat.local_clock")]
        pub struct SavedState {
            #[mesh(1)]
            pub offset_from_host_time_millis: i64,
            #[mesh(2)]
            pub host_time_millis: Option<i64>,
        }
    }

    async fn save_shared(
        shared: &Mutex<SharedClockState>,
        resolve_requests: &mesh::Sender<Rpc<(), ()>>,
    ) -> Result<state::SavedState, SaveError> {
        loop {
            {
                let state = shared.lock();
                if state.pending_set_time.is_none() {
                    let host_time_millis = Some(
                        state
                            .host_sample
                            .extrapolate(Instant::now())
                            .as_millis_since_unix_epoch(),
                    );
                    return Ok(state::SavedState {
                        offset_from_host_time_millis: state.offset_from_host_time.as_millis(),
                        host_time_millis,
                    });
                }
            }
            resolve_requests
                .call(|rpc| rpc, ())
                .await
                .map_err(|err| SaveError::Other(err.into()))?;
        }
    }

    fn restore_clock(
        clock: &mut UnderhillLocalClock,
        state: state::SavedState,
    ) -> Result<(), RestoreError> {
        let state::SavedState {
            offset_from_host_time_millis,
            host_time_millis,
        } = state;

        let now = Instant::now();
        let skew = LocalClockDelta::from_millis(offset_from_host_time_millis);
        let notify_persistence = {
            let mut shared = clock.shared.lock();
            let was_idle = !shared.has_pending_work();
            shared.offset_from_host_time = skew;
            shared.pending_set_time = None;
            shared.set_time_generation = shared.set_time_generation.wrapping_add(1);
            shared.pending_persist = Some(skew);
            shared.last_returned = None;
            if let Some(millis) = host_time_millis {
                // Mark stale without eagerly queueing a GET TIME request
                // during restore so critical-path restore I/O (such as VMGS
                // reads on GET's primary queue) is not delayed; the first
                // post-resume clock access triggers the asynchronous
                // refresh.
                shared.host_sample = HostTimeSample {
                    host_time: LocalClockTime::from_millis_since_unix_epoch(millis),
                    tz_offset_secs: 0,
                    sampled_at: now,
                    from_saved_state: true,
                };
            }
            was_idle
        };
        if notify_persistence {
            clock.persistence.notify_dirty();
        }

        Ok(())
    }

    impl AsyncSaveRestore for UnderhillLocalClock {
        type SavedState = state::SavedState;

        async fn save(&mut self) -> Result<Self::SavedState, SaveError> {
            let resolve_requests = self.host_time.resolve_sender();
            save_shared(&self.shared, &resolve_requests).await
        }

        async fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
            restore_clock(self, state)
        }
    }

    impl AsyncSaveRestore for ArcMutexUnderhillLocalClock {
        type SavedState = state::SavedState;

        async fn save(&mut self) -> Result<Self::SavedState, SaveError> {
            let (shared, resolve_requests) = {
                let clock = self.0.lock();
                (clock.shared.clone(), clock.host_time.resolve_sender())
            };
            save_shared(&shared, &resolve_requests).await
        }

        async fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
            restore_clock(&mut self.0.lock(), state)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use test_with_tracing::test;

    fn utc_time(seconds: i64) -> jiff::Zoned {
        jiff::Timestamp::from_second(seconds)
            .unwrap()
            .to_zoned(jiff::tz::TimeZone::UTC)
    }

    fn test_shared_state(pending: Option<LocalClockDelta>) -> Arc<Mutex<SharedClockState>> {
        let mut state = SharedClockState::new(
            HostTimeSample {
                host_time: LocalClockTime::from(utc_time(1_700_000_000).timestamp()),
                tz_offset_secs: 0,
                sampled_at: Instant::from_nanos(0),
                from_saved_state: false,
            },
            LocalClockDelta::from_millis(0),
            Instant::from_nanos(0),
        );
        state.pending_persist = pending;
        Arc::new(Mutex::new(state))
    }

    fn queue_skew(
        persistence: &SkewPersistence,
        shared: &Mutex<SharedClockState>,
        skew: LocalClockDelta,
    ) {
        let first = {
            let mut state = shared.lock();
            let was_idle = !state.has_pending_work();
            state.pending_persist = Some(skew);
            was_idle
        };
        if first {
            persistence.notify_dirty();
        }
    }

    fn decoded_skew_millis(bytes: &[u8]) -> i64 {
        i64::from_le_bytes(bytes.try_into().unwrap()) / 10_000
    }

    struct RecordingStore {
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
        completion: Option<mesh::OneshotReceiver<bool>>,
        attempts: Option<mesh::Sender<Vec<u8>>>,
    }

    #[async_trait::async_trait]
    impl NonVolatileStore for RecordingStore {
        async fn persist(&mut self, data: Vec<u8>) -> Result<(), NonVolatileStoreError> {
            self.writes.lock().push(data.clone());
            if let Some(attempts) = &self.attempts {
                attempts.send(data);
            }
            if let Some(completion) = self.completion.take() {
                if !completion.await.unwrap() {
                    return Err(NonVolatileStoreError::new(std::io::Error::other(
                        "test persistence failure",
                    )));
                }
            }
            Ok(())
        }

        async fn restore(&mut self) -> Result<Option<Vec<u8>>, NonVolatileStoreError> {
            Ok(None)
        }
    }

    #[test]
    fn pending_skew_coalesces_writes() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut store = RecordingStore {
            writes: writes.clone(),
            completion: None,
            attempts: None,
        };
        let shared = test_shared_state(None);
        for millis in [100, 200, 300] {
            shared.lock().pending_persist = Some(LocalClockDelta::from_millis(millis));
        }

        futures::executor::block_on(persist_pending_skew(&mut store, &shared)).unwrap();
        futures::executor::block_on(persist_pending_skew(&mut store, &shared)).unwrap();
        assert_eq!(*writes.lock(), [3_000_000i64.to_le_bytes().to_vec()]);
        assert!(shared.lock().pending_persist.is_none());
    }

    #[test]
    fn pending_skew_preserves_writes_during_persistence() {
        for success in [true, false] {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let (complete, completion) = mesh::oneshot();
            let mut store = RecordingStore {
                writes: writes.clone(),
                completion: Some(completion),
                attempts: None,
            };
            let shared = test_shared_state(Some(LocalClockDelta::from_millis(100)));
            let mut persist = std::pin::pin!(persist_pending_skew(&mut store, &shared));
            assert!(persist.as_mut().now_or_never().is_none());
            shared.lock().pending_persist = Some(LocalClockDelta::from_millis(200));
            complete.send(success);
            assert_eq!(futures::executor::block_on(persist).is_ok(), success);
            assert_eq!(
                shared.lock().pending_persist,
                Some(LocalClockDelta::from_millis(200))
            );
            assert_eq!(*writes.lock(), [1_000_000i64.to_le_bytes().to_vec()]);
        }
    }

    #[test]
    fn pending_skew_retries_failed_persistence() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let (complete, completion) = mesh::oneshot();
        let mut store = RecordingStore {
            writes: writes.clone(),
            completion: Some(completion),
            attempts: None,
        };
        let skew = LocalClockDelta::from_millis(100);
        let shared = test_shared_state(Some(skew));
        complete.send(false);
        assert!(futures::executor::block_on(persist_pending_skew(&mut store, &shared)).is_err());
        assert_eq!(shared.lock().pending_persist, Some(skew));

        futures::executor::block_on(persist_pending_skew(&mut store, &shared)).unwrap();
        assert!(shared.lock().pending_persist.is_none());
        assert_eq!(*writes.lock(), vec![1_000_000i64.to_le_bytes().to_vec(); 2]);
    }

    async fn next_attempt(
        attempts: &mut mesh::Receiver<Vec<u8>>,
        driver: &DefaultDriver,
    ) -> Vec<u8> {
        let mut timer = PolledTimer::new(driver);
        (async { attempts.next().await.unwrap() }, async {
            timer.sleep(Duration::from_secs(5)).await;
            panic!("timed out waiting for RTC skew persistence")
        })
            .race()
            .await
    }

    fn new_test_persistence(
        driver: &DefaultDriver,
        store: RecordingStore,
    ) -> (SkewPersistence, Arc<Mutex<SharedClockState>>) {
        let shared = test_shared_state(None);
        let (host_time_requests, _recv) = mesh::channel();
        let persistence =
            SkewPersistence::new(driver, Box::new(store), shared.clone(), host_time_requests);
        (persistence, shared)
    }

    #[async_test]
    async fn persistence_worker_batches_writes(driver: DefaultDriver) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let (send, mut attempts) = mesh::channel();
        let store = RecordingStore {
            writes: writes.clone(),
            completion: None,
            attempts: Some(send),
        };
        let (persistence, shared) = new_test_persistence(&driver, store);
        for millis in 1..=100 {
            queue_skew(&persistence, &shared, LocalClockDelta::from_millis(millis));
        }
        assert!(writes.lock().is_empty());
        assert_eq!(
            next_attempt(&mut attempts, &driver).await,
            1_000_000i64.to_le_bytes()
        );
        persistence.request_flush().await.unwrap().unwrap();
        assert_eq!(writes.lock().len(), 1);
        assert!(shared.lock().pending_persist.is_none());
    }

    #[async_test]
    async fn persistence_worker_flushes_without_waiting_for_timer(driver: DefaultDriver) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let store = RecordingStore {
            writes: writes.clone(),
            completion: None,
            attempts: None,
        };
        let (persistence, shared) = new_test_persistence(&driver, store);
        queue_skew(&persistence, &shared, LocalClockDelta::from_millis(100));
        queue_skew(&persistence, &shared, LocalClockDelta::from_millis(200));
        persistence.request_flush().await.unwrap().unwrap();
        persistence.request_flush().await.unwrap().unwrap();
        assert_eq!(*writes.lock(), [2_000_000i64.to_le_bytes().to_vec()]);
    }

    #[async_test]
    async fn persistence_worker_preserves_newer_write_after_dropped_flush(driver: DefaultDriver) {
        for success in [true, false] {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let (complete, completion) = mesh::oneshot();
            let (send, mut attempts) = mesh::channel();
            let (persistence, shared) = new_test_persistence(
                &driver,
                RecordingStore {
                    writes: writes.clone(),
                    completion: Some(completion),
                    attempts: Some(send),
                },
            );
            queue_skew(&persistence, &shared, LocalClockDelta::from_millis(100));
            let flush = persistence.request_flush();
            assert_eq!(
                next_attempt(&mut attempts, &driver).await,
                1_000_000i64.to_le_bytes()
            );
            drop(flush);
            queue_skew(&persistence, &shared, LocalClockDelta::from_millis(200));
            let flush = persistence.request_flush();
            complete.send(success);
            flush.await.unwrap().unwrap();
            assert_eq!(
                *writes.lock(),
                [
                    1_000_000i64.to_le_bytes().to_vec(),
                    2_000_000i64.to_le_bytes().to_vec(),
                ]
            );
            assert!(shared.lock().pending_persist.is_none());
        }
    }

    #[async_test]
    async fn persistence_worker_retries_without_another_guest_write(driver: DefaultDriver) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let (complete, completion) = mesh::oneshot();
        let (send, mut attempts) = mesh::channel();
        let store = RecordingStore {
            writes: writes.clone(),
            completion: Some(completion),
            attempts: Some(send),
        };
        let (persistence, shared) = new_test_persistence(&driver, store);
        complete.send(false);
        queue_skew(&persistence, &shared, LocalClockDelta::from_millis(100));
        for _ in 0..2 {
            assert_eq!(
                next_attempt(&mut attempts, &driver).await,
                1_000_000i64.to_le_bytes()
            );
        }
        persistence.request_flush().await.unwrap().unwrap();
        assert_eq!(writes.lock().len(), 2);
    }

    #[async_test]
    async fn persistence_worker_flush_preserves_newer_write_after_failure(driver: DefaultDriver) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let (complete, completion) = mesh::oneshot();
        let (send, mut attempts) = mesh::channel();
        let store = RecordingStore {
            writes: writes.clone(),
            completion: Some(completion),
            attempts: Some(send),
        };
        let (persistence, shared) = new_test_persistence(&driver, store);
        queue_skew(&persistence, &shared, LocalClockDelta::from_millis(100));
        assert_eq!(
            next_attempt(&mut attempts, &driver).await,
            1_000_000i64.to_le_bytes()
        );
        queue_skew(&persistence, &shared, LocalClockDelta::from_millis(200));
        let flush = persistence.request_flush();
        complete.send(false);
        flush.await.unwrap().unwrap();
        assert_eq!(
            *writes.lock(),
            [
                1_000_000i64.to_le_bytes().to_vec(),
                2_000_000i64.to_le_bytes().to_vec(),
            ]
        );
        assert!(shared.lock().pending_persist.is_none());
    }

    #[async_test]
    async fn persistence_worker_does_not_postpone_for_continuous_writes(driver: DefaultDriver) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let (send, mut attempts) = mesh::channel();
        let store = RecordingStore {
            writes: writes.clone(),
            completion: None,
            attempts: Some(send),
        };
        let (persistence, shared) = new_test_persistence(&driver, store);
        let mut millis = 100;
        queue_skew(&persistence, &shared, LocalClockDelta::from_millis(millis));
        let mut timer = PolledTimer::new(&driver);
        {
            (next_attempt(&mut attempts, &driver).map(|_| ()), async {
                loop {
                    timer.sleep(Duration::from_millis(10)).await;
                    millis += 1;
                    queue_skew(&persistence, &shared, LocalClockDelta::from_millis(millis));
                }
            })
                .race()
                .await;
        }
        assert!(millis > 100);
        persistence.request_flush().await.unwrap().unwrap();
        assert_eq!(
            writes.lock().last().unwrap(),
            &(millis * 10_000).to_le_bytes().to_vec()
        );
    }

    #[async_test]
    async fn persistence_worker_reports_flush_failure_and_retains_pending(driver: DefaultDriver) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let (complete, completion) = mesh::oneshot();
        let store = RecordingStore {
            writes: writes.clone(),
            completion: Some(completion),
            attempts: None,
        };
        let (persistence, shared) = new_test_persistence(&driver, store);
        let skew = LocalClockDelta::from_millis(100);
        queue_skew(&persistence, &shared, skew);
        complete.send(false);
        assert!(persistence.request_flush().await.unwrap().is_err());
        assert_eq!(shared.lock().pending_persist, Some(skew));
        persistence.request_flush().await.unwrap().unwrap();
        assert_eq!(writes.lock().len(), 2);
        assert!(shared.lock().pending_persist.is_none());
    }

    #[async_test]
    async fn restore_queues_unflushed_saved_offset(driver: DefaultDriver) {
        let get = guest_emulation_transport::test_utilities::new_transport_pair(
            driver.clone(),
            None,
            get_protocol::ProtocolVersion::NICKEL_REV2,
            None,
            None,
        )
        .await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let store = || {
            Box::new(RecordingStore {
                writes: writes.clone(),
                completion: None,
                attempts: None,
            }) as Box<dyn NonVolatileStore>
        };
        let mut clock = UnderhillLocalClock::new(&driver, get.client.clone(), store(), None)
            .await
            .unwrap();
        {
            let mut shared = clock.shared.lock();
            shared.offset_from_host_time = LocalClockDelta::from_millis(100);
            shared.pending_persist = Some(LocalClockDelta::from_millis(100));
        }
        let saved = clock.save().await.unwrap();
        assert!(writes.lock().is_empty());
        drop(clock);

        let restored = UnderhillLocalClock::new(&driver, get.client.clone(), store(), Some(saved))
            .await
            .unwrap();
        assert_eq!(
            restored.shared.lock().offset_from_host_time,
            LocalClockDelta::from_millis(100)
        );
        ArcMutexUnderhillLocalClock(Arc::new(Mutex::new(restored)))
            .flush()
            .await
            .unwrap();
        assert_eq!(*writes.lock(), [1_000_000i64.to_le_bytes().to_vec()]);
    }

    #[async_test]
    async fn constructor_restore_clamps_pending_offset(driver: DefaultDriver) {
        let get = guest_emulation_transport::test_utilities::new_transport_pair(
            driver.clone(),
            None,
            get_protocol::ProtocolVersion::NICKEL_REV2,
            None,
            None,
        )
        .await;
        for millis in [-MILLIS_IN_TWO_DAYS - 1, -MILLIS_IN_TWO_DAYS, 100] {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let store = || {
                Box::new(RecordingStore {
                    writes: writes.clone(),
                    completion: None,
                    attempts: None,
                }) as Box<dyn NonVolatileStore>
            };
            let mut clock = UnderhillLocalClock::new(&driver, get.client.clone(), store(), None)
                .await
                .unwrap();
            clock.shared.lock().offset_from_host_time = LocalClockDelta::from_millis(millis);
            let saved = clock.save().await.unwrap();
            drop(clock);
            let clock = UnderhillLocalClock::new(&driver, get.client.clone(), store(), Some(saved))
                .await
                .unwrap();
            let expected = millis.max(-MILLIS_IN_TWO_DAYS);
            assert_eq!(
                clock.shared.lock().offset_from_host_time.as_millis(),
                expected
            );
            assert_eq!(
                clock.shared.lock().pending_persist,
                Some(LocalClockDelta::from_millis(expected))
            );
            ArcMutexUnderhillLocalClock(Arc::new(Mutex::new(clock)))
                .flush()
                .await
                .unwrap();
            assert_eq!(*writes.lock(), [(expected * 10_000).to_le_bytes().to_vec()]);
        }
    }

    #[async_test]
    async fn servicing_flush_and_save_release_clock_lock(driver: DefaultDriver) {
        let get = guest_emulation_transport::test_utilities::new_transport_pair(
            driver.clone(),
            None,
            get_protocol::ProtocolVersion::NICKEL_REV2,
            None,
            None,
        )
        .await;
        for (save_state, success) in [(true, true), (true, false), (false, true), (false, false)] {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let (complete, completion) = mesh::oneshot();
            let (send, mut attempts) = mesh::channel();
            let clock = Arc::new(Mutex::new(
                UnderhillLocalClock::new(
                    &driver,
                    get.client.clone(),
                    Box::new(RecordingStore {
                        writes: writes.clone(),
                        completion: Some(completion),
                        attempts: Some(send),
                    }),
                    None,
                )
                .await
                .unwrap(),
            ));
            {
                let clock = clock.lock();
                clock.shared.lock().offset_from_host_time = LocalClockDelta::from_millis(100);
                queue_skew(
                    &clock.persistence,
                    &clock.shared,
                    LocalClockDelta::from_millis(100),
                );
            }
            let mut servicing = super::super::EmuplatServicing {
                rtc_local_clock: ArcMutexUnderhillLocalClock(clock.clone()),
                get_backed_adjust_gpa_range: None,
                netvsp_state: Vec::new(),
                network_adapter_index: super::super::netvsp::NetworkAdapterIndex::new(None),
            };
            let mut operation = async {
                if save_state {
                    servicing
                        .save()
                        .await
                        .map(|state| Some(state.rtc_local_clock.offset_from_host_time_millis))
                } else {
                    servicing.flush().await.map(|()| None)
                }
            }
            .boxed();
            assert!(operation.as_mut().now_or_never().is_none());
            assert_eq!(
                next_attempt(&mut attempts, &driver).await,
                1_000_000i64.to_le_bytes()
            );
            assert!(clock.try_lock().is_some());
            assert!(operation.as_mut().now_or_never().is_none());
            complete.send(success);
            let result = operation.await;
            if success {
                assert_eq!(result.unwrap(), save_state.then_some(100));
                assert!(clock.lock().shared.lock().pending_persist.is_none());
            } else {
                assert!(
                    result
                        .err()
                        .unwrap()
                        .to_string()
                        .contains("RTC skew flush failed")
                );
                assert_eq!(
                    clock.lock().shared.lock().pending_persist,
                    Some(LocalClockDelta::from_millis(100))
                );
            }
            assert_eq!(*writes.lock(), [1_000_000i64.to_le_bytes().to_vec()]);
        }
    }

    #[async_test]
    async fn get_time_extrapolates_and_refreshes_in_background(driver: DefaultDriver) {
        let get = guest_emulation_transport::test_utilities::new_transport_pair(
            driver.clone(),
            None,
            get_protocol::ProtocolVersion::NICKEL_REV2,
            None,
            None,
        )
        .await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut clock = UnderhillLocalClock::new(
            &driver,
            get.client.clone(),
            Box::new(RecordingStore {
                writes,
                completion: None,
                attempts: None,
            }),
            None,
        )
        .await
        .unwrap();

        let real_host_now = clock.shared.lock().host_sample.host_time;

        // Simulate a 2-hour VM pause with a stale sample (> 1s old).
        let stale_sampled_at = Instant::from_nanos(
            Instant::now()
                .as_nanos()
                .saturating_sub(Duration::from_secs(2).as_nanos() as u64),
        );
        let stale_host_time = add_delta(real_host_now, LocalClockDelta::from_millis(-7_200_000));
        {
            let mut shared = clock.shared.lock();
            shared.offset_from_host_time = LocalClockDelta::ZERO;
            shared.last_returned = None;
            shared.host_sample.host_time = stale_host_time;
            shared.host_sample.sampled_at = stale_sampled_at;
        }

        // First read returns the extrapolated stale time immediately without
        // blocking and queues a background refresh.
        let before_refresh = clock.get_time();
        assert!((real_host_now - before_refresh).as_millis() > 7_000_000);

        let mut timer = PolledTimer::new(&driver);
        for _ in 0..100 {
            if clock.shared.lock().host_sample.sampled_at != stale_sampled_at {
                break;
            }
            timer.sleep(Duration::from_millis(5)).await;
        }
        assert_ne!(clock.shared.lock().host_sample.sampled_at, stale_sampled_at);

        // Once the background refresh completes, reads reflect real host time.
        let after_refresh = clock.get_time();
        assert!((after_refresh - real_host_now).as_millis().abs() < 60_000);
    }

    #[async_test]
    async fn set_time_after_pause_does_not_corrupt_vmgs_within_cache_ttl(driver: DefaultDriver) {
        let get = guest_emulation_transport::test_utilities::new_transport_pair(
            driver.clone(),
            None,
            get_protocol::ProtocolVersion::NICKEL_REV2,
            None,
            None,
        )
        .await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut clock = UnderhillLocalClock::new(
            &driver,
            get.client.clone(),
            Box::new(RecordingStore {
                writes: writes.clone(),
                completion: None,
                attempts: None,
            }),
            None,
        )
        .await
        .unwrap();

        let real_host_now = clock.shared.lock().host_sample.host_time;

        // Simulate a 2-hour VM pause while keeping `sampled_at` fresh (within
        // the 1s cache TTL).
        {
            let mut shared = clock.shared.lock();
            shared.offset_from_host_time = LocalClockDelta::ZERO;
            shared.host_sample.host_time =
                add_delta(real_host_now, LocalClockDelta::from_millis(-7_200_000));
            shared.host_sample.sampled_at = Instant::now();
        }

        let intended_skew_millis = 5_000i64;
        let target = add_delta(
            real_host_now,
            LocalClockDelta::from_millis(intended_skew_millis),
        );
        clock.set_time(target);

        // Immediate readback reflects the written time rather than the stale cache.
        assert!(clock.get_time() >= target);

        // Flush resolves against a fresh GET host time and persists ~+5s, NOT +2h 5s.
        let clock = ArcMutexUnderhillLocalClock(Arc::new(Mutex::new(clock)));
        clock.flush().await.unwrap();
        let writes = writes.lock();
        assert_eq!(writes.len(), 1);
        let persisted_skew = decoded_skew_millis(&writes[0]);
        assert!(
            (persisted_skew - intended_skew_millis).abs() < 1_000,
            "expected skew near {intended_skew_millis}ms, got {persisted_skew}ms"
        );
    }

    #[async_test]
    async fn set_time_burst_resolves_final_write(driver: DefaultDriver) {
        let get = guest_emulation_transport::test_utilities::new_transport_pair(
            driver.clone(),
            None,
            get_protocol::ProtocolVersion::NICKEL_REV2,
            None,
            None,
        )
        .await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut clock = UnderhillLocalClock::new(
            &driver,
            get.client.clone(),
            Box::new(RecordingStore {
                writes: writes.clone(),
                completion: None,
                attempts: None,
            }),
            None,
        )
        .await
        .unwrap();

        let host_now = clock.shared.lock().host_sample.host_time;

        // Simulate a burst of guest RTC writes; each write is immediately
        // visible to subsequent reads.
        for step in 1..=20i64 {
            let target = add_delta(host_now, LocalClockDelta::from_millis(step * 1_000));
            clock.set_time(target);
            assert!(clock.get_time() >= target);
        }

        let clock = ArcMutexUnderhillLocalClock(Arc::new(Mutex::new(clock)));
        clock.flush().await.unwrap();
        let writes = writes.lock();
        assert_eq!(writes.len(), 1);
        let persisted_skew = decoded_skew_millis(&writes[0]);
        assert!(
            (persisted_skew - 20_000).abs() < 1_000,
            "expected final burst skew near 20000ms, got {persisted_skew}ms"
        );
    }

    #[async_test]
    async fn servicing_save_resolves_pending_set_time(driver: DefaultDriver) {
        let get = guest_emulation_transport::test_utilities::new_transport_pair(
            driver.clone(),
            None,
            get_protocol::ProtocolVersion::NICKEL_REV2,
            None,
            None,
        )
        .await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let clock = Arc::new(Mutex::new(
            UnderhillLocalClock::new(
                &driver,
                get.client.clone(),
                Box::new(RecordingStore {
                    writes: writes.clone(),
                    completion: None,
                    attempts: None,
                }),
                None,
            )
            .await
            .unwrap(),
        ));

        let real_host_now = clock.lock().shared.lock().host_sample.host_time;
        {
            let clock = clock.lock();
            let mut shared = clock.shared.lock();
            shared.offset_from_host_time = LocalClockDelta::ZERO;
            shared.host_sample.host_time =
                add_delta(real_host_now, LocalClockDelta::from_millis(-3_600_000));
        }

        clock.lock().set_time(add_delta(
            real_host_now,
            LocalClockDelta::from_millis(4_000),
        ));

        let mut servicing = super::super::EmuplatServicing {
            rtc_local_clock: ArcMutexUnderhillLocalClock(clock),
            get_backed_adjust_gpa_range: None,
            netvsp_state: Vec::new(),
            network_adapter_index: super::super::netvsp::NetworkAdapterIndex::new(None),
        };
        let saved = servicing.save().await.unwrap();
        assert!(
            (saved.rtc_local_clock.offset_from_host_time_millis - 4_000).abs() < 1_000,
            "expected saved skew near 4000ms, got {}ms",
            saved.rtc_local_clock.offset_from_host_time_millis
        );
        let writes = writes.lock();
        assert_eq!(writes.len(), 1);
        assert_eq!(
            decoded_skew_millis(&writes[0]),
            saved.rtc_local_clock.offset_from_host_time_millis
        );
    }

    #[async_test]
    async fn small_backward_drift_is_held_and_large_backward_step_applies(driver: DefaultDriver) {
        let get = guest_emulation_transport::test_utilities::new_transport_pair(
            driver.clone(),
            None,
            get_protocol::ProtocolVersion::NICKEL_REV2,
            None,
            None,
        )
        .await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut clock = UnderhillLocalClock::new(
            &driver,
            get.client.clone(),
            Box::new(RecordingStore {
                writes,
                completion: None,
                attempts: None,
            }),
            None,
        )
        .await
        .unwrap();

        let base = clock.get_time();

        // A sub-second backward step (e.g. 200ms) is held at `last_returned`.
        let small_ahead = add_delta(base, LocalClockDelta::from_millis(200));
        clock.shared.lock().last_returned = Some(small_ahead);
        assert_eq!(clock.get_time(), small_ahead);

        // A genuine large backward step (> 1s, e.g. 60s) is not held.
        let large_ahead = add_delta(base, LocalClockDelta::from_millis(60_000));
        clock.shared.lock().last_returned = Some(large_ahead);
        assert!(clock.get_time() < large_ahead);
    }

    #[async_test]
    async fn restore_with_saved_host_time_and_legacy_restore_seed_properly(driver: DefaultDriver) {
        let get = guest_emulation_transport::test_utilities::new_transport_pair(
            driver.clone(),
            None,
            get_protocol::ProtocolVersion::NICKEL_REV2,
            None,
            None,
        )
        .await;
        type SavedState = <UnderhillLocalClock as AsyncSaveRestore>::SavedState;
        let real_now = LocalClockTime::from(get.client.host_time().await.to_jiff().timestamp());

        // New -> new servicing restore carries host_time_millis: construction
        // keeps the saved sample marked stale without awaiting GET, then the
        // first read triggers an async refresh to real host time.
        {
            let saved_host_time = add_delta(real_now, LocalClockDelta::from_millis(-300_000));
            let mut clock = UnderhillLocalClock::new(
                &driver,
                get.client.clone(),
                Box::new(RecordingStore {
                    writes: Arc::new(Mutex::new(Vec::new())),
                    completion: None,
                    attempts: None,
                }),
                Some(SavedState {
                    offset_from_host_time_millis: 5_000,
                    host_time_millis: Some(saved_host_time.as_millis_since_unix_epoch()),
                }),
            )
            .await
            .unwrap();

            assert!(clock.shared.lock().host_sample.from_saved_state);
            let initial = clock.get_time();
            assert!(
                (initial - add_delta(saved_host_time, LocalClockDelta::from_millis(5_000)))
                    .as_millis()
                    .abs()
                    < 1_000
            );

            let mut timer = PolledTimer::new(&driver);
            for _ in 0..100 {
                if !clock.shared.lock().host_sample.from_saved_state {
                    break;
                }
                timer.sleep(Duration::from_millis(5)).await;
            }
            assert!(!clock.shared.lock().host_sample.from_saved_state);
            let refreshed = clock.get_time();
            assert!(
                (refreshed - add_delta(real_now, LocalClockDelta::from_millis(5_000)))
                    .as_millis()
                    .abs()
                    < 60_000
            );
        }

        // Legacy servicing restore without host_time_millis fetches one initial
        // host-time sample during construction so callers never observe 1970.
        {
            let mut clock = UnderhillLocalClock::new(
                &driver,
                get.client.clone(),
                Box::new(RecordingStore {
                    writes: Arc::new(Mutex::new(Vec::new())),
                    completion: None,
                    attempts: None,
                }),
                Some(SavedState {
                    offset_from_host_time_millis: 5_000,
                    host_time_millis: None,
                }),
            )
            .await
            .unwrap();

            assert!(!clock.shared.lock().host_sample.from_saved_state);
            let time = clock.get_time();
            assert!(
                (time - add_delta(real_now, LocalClockDelta::from_millis(5_000)))
                    .as_millis()
                    .abs()
                    < 60_000
            );
        }
    }

    #[async_test]
    async fn save_waits_for_pending_set_time_resolution(driver: DefaultDriver) {
        let get = guest_emulation_transport::test_utilities::new_transport_pair(
            driver.clone(),
            None,
            get_protocol::ProtocolVersion::NICKEL_REV2,
            None,
            None,
        )
        .await;
        let mut clock = UnderhillLocalClock::new(
            &driver,
            get.client.clone(),
            Box::new(RecordingStore {
                writes: Arc::new(Mutex::new(Vec::new())),
                completion: None,
                attempts: None,
            }),
            None,
        )
        .await
        .unwrap();

        let real_host_now = clock.shared.lock().host_sample.host_time;
        {
            let mut shared = clock.shared.lock();
            shared.offset_from_host_time = LocalClockDelta::ZERO;
            shared.host_sample.host_time =
                add_delta(real_host_now, LocalClockDelta::from_millis(-7_200_000));
        }

        clock.set_time(add_delta(
            real_host_now,
            LocalClockDelta::from_millis(5_000),
        ));
        let saved = clock.save().await.unwrap();
        assert!(clock.shared.lock().pending_set_time.is_none());
        assert!(
            (saved.offset_from_host_time_millis - 5_000).abs() < 1_000,
            "expected saved skew near 5000ms, got {}ms",
            saved.offset_from_host_time_millis
        );
    }

    #[async_test]
    async fn constructor_with_real_get_and_empty_store_does_not_block_executor(
        driver: DefaultDriver,
    ) {
        let get = guest_emulation_transport::test_utilities::new_transport_pair(
            driver.clone(),
            None,
            get_protocol::ProtocolVersion::NICKEL_REV2,
            None,
            None,
        )
        .await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut clock = UnderhillLocalClock::new(
            &driver,
            get.client.clone(),
            Box::new(RecordingStore {
                writes: writes.clone(),
                completion: None,
                attempts: None,
            }),
            None,
        )
        .await
        .unwrap();

        let initial = clock.get_time();
        let target = add_delta(initial, LocalClockDelta::from_millis(10_000));
        clock.set_time(target);
        assert!(clock.get_time() >= target);

        let clock = ArcMutexUnderhillLocalClock(Arc::new(Mutex::new(clock)));
        clock.flush().await.unwrap();
        assert_eq!(writes.lock().len(), 1);
    }
}

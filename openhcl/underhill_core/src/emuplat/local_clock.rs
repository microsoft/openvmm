// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest RTC updates commonly write several time registers in a batch. Apply
//! each offset change immediately in memory, but coalesce VMGS persistence with
//! a fixed one-second timer so those writes do not each block on storage I/O.
//! Later updates replace the pending offset without extending the deadline,
//! preventing continuous writes from postponing persistence indefinitely.
//! Failed writes are retried without discarding newer updates. Servicing and
//! orderly teardown flush pending writes; restore queues the saved offset again.
//! Abrupt termination can lose updates that have not yet been persisted.

use self::host_time::HostSystemTimeAccess;
use cvm_tracing::CVM_ALLOWED;
use futures::StreamExt;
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
use vmcore::save_restore::SaveRestore;

const MILLIS_IN_TWO_DAYS: i64 = 1000 * 60 * 60 * 24 * 2;
const RTC_SKEW_PERSIST_DELAY: Duration = Duration::from_secs(1);

/// Implementation of [`LocalClock`], backed a real time source on the host.
///
/// The linux kernel in VTL2 doesn't (currently) have any native way to track
/// "real time" outside of VTL2, and as such, Underhill is forced to query the
/// host whenever it needs to check the real time.
///
/// DEVNOTE: If VTL2 gains some kind of "notification on resume" functionality,
/// it should be possible to avoid querying the host on each `get_time` call,
/// and instead use VTL2-local time keeping facilities to track deltas from a
/// single host time query.
#[derive(Inspect)]
pub struct UnderhillLocalClock {
    persistence: SkewPersistence,
    host_time: Arc<HostSystemTimeAccess>,
    offset_from_host_time: LocalClockDelta,
}

impl std::fmt::Debug for UnderhillLocalClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            persistence: _,
            host_time,
            offset_from_host_time,
        } = self;

        f.debug_struct("UnderhillLocalClock")
            .field("host_time", host_time)
            .field("offset_from_host_time", offset_from_host_time)
            .finish_non_exhaustive()
    }
}

impl UnderhillLocalClock {
    /// Create a new [`UnderhillLocalClock`]. Resolves immediately if provided
    /// with `saved_state`.
    pub async fn new(
        driver: &(impl Driver + Spawn),
        get: guest_emulation_transport::GuestEmulationTransportClient,
        mut store: Box<dyn NonVolatileStore>,
        saved_state: Option<<Self as SaveRestore>::SavedState>,
    ) -> anyhow::Result<Self> {
        let host_time = Arc::new(HostSystemTimeAccess::new(get));
        let offset_from_host_time = if saved_state.is_some() {
            LocalClockDelta::from_millis(0)
        } else {
            match fetch_skew_from_store(&mut store).await? {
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
                    let skew = host_time.now().await.offset();
                    let skew = LocalClockDelta::from_millis(skew.seconds() as i64 * 1000);
                    tracing::info!(
                        CVM_ALLOWED,
                        ?skew,
                        "no saved skew found: defaulting to host local time"
                    );
                    skew
                }
            }
        };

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

        let mut this = Self {
            persistence: SkewPersistence::new(driver, store),
            host_time,
            offset_from_host_time,
        };
        if let Some(mut state) = saved_state {
            state.offset_from_host_time_millis = clamp_skew(state.offset_from_host_time_millis);
            this.restore(state)?;
        } else {
            this.offset_from_host_time =
                LocalClockDelta::from_millis(clamp_skew(offset_from_host_time.as_millis()));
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

#[async_trait::async_trait]
impl LocalClock for UnderhillLocalClock {
    async fn get_time(&mut self) -> LocalClockTime {
        LocalClockTime::from(self.host_time.now().await) + self.offset_from_host_time
    }

    fn set_time(&mut self, new_time: LocalClockTime) {
        // TODO: this block_on really ain't great, but since we're not
        // hammering the GET on _each_ access, it's okay for now...
        let host_time = pal_async::local::block_on(self.host_time.now());
        let new_skew = new_time - LocalClockTime::from(host_time);
        self.offset_from_host_time = new_skew;
        self.persistence.queue(new_skew);
    }
}

#[derive(Inspect)]
struct SkewPersistence {
    #[inspect(skip)]
    pending: Arc<Mutex<Option<LocalClockDelta>>>,
    #[inspect(skip)]
    requests: mesh::Sender<PersistenceRequest>,
    #[inspect(skip)]
    _task: Task<()>,
}

enum PersistenceRequest {
    Dirty,
    Persist,
    Flush(Rpc<(), Result<(), NonVolatileStoreError>>),
}

impl SkewPersistence {
    fn new(driver: &(impl Driver + Spawn), store: Box<dyn NonVolatileStore>) -> Self {
        let pending = Arc::new(Mutex::new(None));
        let (requests, recv) = mesh::channel();
        let task = driver.spawn(
            "RTC skew persistence",
            persist_skew_worker(store, pending.clone(), recv, PolledTimer::new(driver)),
        );
        Self {
            pending,
            requests,
            _task: task,
        }
    }

    fn queue(&self, skew: LocalClockDelta) {
        let first = self.pending.lock().replace(skew).is_none();
        if first {
            self.requests.send(PersistenceRequest::Dirty);
        }
    }

    fn request_flush(&self) -> PendingRpc<Result<(), NonVolatileStoreError>> {
        self.requests.call(PersistenceRequest::Flush, ())
    }
}

async fn persist_skew_worker(
    mut store: Box<dyn NonVolatileStore>,
    pending: Arc<Mutex<Option<LocalClockDelta>>>,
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
                let _ = persist_pending_skew(&mut *store, &pending).await;
                deadline = idle_deadline;
            }
            Some(PersistenceRequest::Flush(rpc)) => {
                rpc.handle(async |()| persist_pending_skew(&mut *store, &pending).await)
                    .await;
                deadline = idle_deadline;
            }
            None => return,
        }
        deadline = if pending.lock().is_some() {
            deadline.min(Instant::now() + RTC_SKEW_PERSIST_DELAY)
        } else {
            idle_deadline
        };
    }
}

async fn persist_pending_skew(
    store: &mut dyn NonVolatileStore,
    pending: &Mutex<Option<LocalClockDelta>>,
) -> Result<(), NonVolatileStoreError> {
    let Some(skew) = pending.lock().take() else {
        return Ok(());
    };
    let raw_skew = skew.as_millis() * 10_000;
    if let Err(err) = store.persist(raw_skew.to_le_bytes().into()).await {
        pending.lock().get_or_insert(skew);
        tracelimit::error_ratelimited!(
            CVM_ALLOWED,
            err = &err as &dyn std::error::Error,
            "failed to persist RTC skew"
        );
        return Err(err);
    }
    Ok(())
}

mod host_time {
    use inspect::Inspect;
    use jiff::Zoned;
    use parking_lot::Mutex;
    use std::time::Duration;
    use std::time::Instant;

    /// Encapsulates all the nitty-gritty details of how real time gets fetched
    /// from the Host.
    #[derive(Debug)]
    pub struct HostSystemTimeAccess {
        get: guest_emulation_transport::GuestEmulationTransportClient,
        cached_host_time: Mutex<Option<(Instant, Zoned)>>,
    }

    impl Inspect for HostSystemTimeAccess {
        fn inspect(&self, req: inspect::Request<'_>) {
            let HostSystemTimeAccess {
                get: _,
                cached_host_time,
            } = self;

            let mut res = req.respond();

            if let Some((last_query, ref cached_time)) = *cached_host_time.lock() {
                res.display_debug("since_last_query", &(Instant::now() - last_query))
                    .display("cached_time", cached_time);
            }
        }
    }

    impl HostSystemTimeAccess {
        pub fn new(
            get: guest_emulation_transport::GuestEmulationTransportClient,
        ) -> HostSystemTimeAccess {
            HostSystemTimeAccess {
                get,
                cached_host_time: Mutex::new(None),
            }
        }

        /// Return the host's current time
        pub async fn now(&self) -> Zoned {
            // The RTC only has 1s time granularity, so there's no reason to
            // spam the GET with time requests if the previous request was less
            // than a second ago.
            //
            // TODO: if the GET was updated to include a "on VTL2 resume"
            // packet, we could hook into that notification to avoid having to
            // constantly query the host over the GET to get current time (using
            // VTL2 local time-keeping to maintain a delta since last host
            // query).
            //
            // ...but this is fine for now.
            let now = Instant::now();
            if let Some((last_query, cached_time)) = &*self.cached_host_time.lock()
                && now.duration_since(*last_query) < Duration::from_secs(1)
            {
                return cached_time.clone();
            }

            let new_time = self.get.host_time().await.to_jiff();
            // Users of a linked clock can read the time concurrently. Don't
            // replace a later read with an earlier one.
            let mut cached_host_time = self.cached_host_time.lock();
            if cached_host_time
                .as_ref()
                .is_none_or(|(last_query, _)| *last_query <= now)
            {
                *cached_host_time = Some((now, new_time.clone()));
            }
            new_time
        }
    }
}

#[derive(Debug, Inspect)]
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
#[async_trait::async_trait]
impl LocalClock for ArcMutexUnderhillLocalClock {
    async fn get_time(&mut self) -> LocalClockTime {
        loop {
            // Don't hold the clock while waiting for the host: a synchronous
            // user of the clock, such as IPMI, may be blocking the only thread
            // that would poll this future.
            let (host_time, offset) = {
                let clock = self.0.lock();
                (clock.host_time.clone(), clock.offset_from_host_time)
            };
            let now = host_time.now().await;
            // If the time was set meanwhile, the new offset may be relative to
            // a later host time than `now`, so read again.
            if self.0.lock().offset_from_host_time == offset {
                break LocalClockTime::from(now) + offset;
            }
        }
    }

    fn set_time(&mut self, new_time: LocalClockTime) {
        self.0.lock().set_time(new_time)
    }
}

mod save_restore {
    use super::*;
    use vmcore::save_restore::RestoreError;
    use vmcore::save_restore::SaveError;
    use vmcore::save_restore::SaveRestore;

    mod state {
        use mesh::payload::Protobuf;
        use vmcore::save_restore::SavedStateRoot;

        #[derive(Protobuf, SavedStateRoot)]
        #[mesh(package = "underhill.emuplat.local_clock")]
        pub struct SavedState {
            #[mesh(1)]
            pub offset_from_host_time_millis: i64,
        }
    }

    impl SaveRestore for UnderhillLocalClock {
        type SavedState = state::SavedState;

        fn save(&mut self) -> Result<Self::SavedState, SaveError> {
            Ok(state::SavedState {
                offset_from_host_time_millis: self.offset_from_host_time.as_millis(),
            })
        }

        fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
            let state::SavedState {
                offset_from_host_time_millis,
            } = state;

            self.offset_from_host_time = LocalClockDelta::from_millis(offset_from_host_time_millis);
            self.persistence.queue(self.offset_from_host_time);

            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    use futures_concurrency::future::Race;
    use guest_emulation_device::test_utilities::Event;
    use guest_emulation_device::test_utilities::TestGetResponses;
    use guest_emulation_transport::test_utilities::TestGet;
    use pal_async::DefaultDriver;
    use pal_async::DefaultPool;
    use pal_async::async_test;
    use test_with_tracing::test;
    use vmcore::non_volatile_store::EphemeralNonVolatileStore;
    use zerocopy::IntoBytes;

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
        let pending = Mutex::new(None);
        for millis in [100, 200, 300] {
            *pending.lock() = Some(LocalClockDelta::from_millis(millis));
        }

        futures::executor::block_on(persist_pending_skew(&mut store, &pending)).unwrap();
        futures::executor::block_on(persist_pending_skew(&mut store, &pending)).unwrap();
        assert_eq!(*writes.lock(), [3_000_000i64.to_le_bytes().to_vec()]);
        assert!(pending.lock().is_none());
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
            let pending = Mutex::new(Some(LocalClockDelta::from_millis(100)));
            let mut persist = std::pin::pin!(persist_pending_skew(&mut store, &pending));
            assert!(persist.as_mut().now_or_never().is_none());
            *pending.lock() = Some(LocalClockDelta::from_millis(200));
            complete.send(success);
            assert_eq!(futures::executor::block_on(persist).is_ok(), success);
            assert_eq!(*pending.lock(), Some(LocalClockDelta::from_millis(200)));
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
        let pending = Mutex::new(Some(skew));
        complete.send(false);
        assert!(futures::executor::block_on(persist_pending_skew(&mut store, &pending)).is_err());
        assert_eq!(*pending.lock(), Some(skew));

        futures::executor::block_on(persist_pending_skew(&mut store, &pending)).unwrap();
        assert!(pending.lock().is_none());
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

    #[async_test]
    async fn persistence_worker_batches_writes(driver: DefaultDriver) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let (send, mut attempts) = mesh::channel();
        let store = RecordingStore {
            writes: writes.clone(),
            completion: None,
            attempts: Some(send),
        };
        let persistence = SkewPersistence::new(&driver, Box::new(store));
        for millis in 1..=100 {
            persistence.queue(LocalClockDelta::from_millis(millis));
        }
        assert!(writes.lock().is_empty());
        assert_eq!(
            next_attempt(&mut attempts, &driver).await,
            1_000_000i64.to_le_bytes()
        );
        persistence.request_flush().await.unwrap().unwrap();
        assert_eq!(writes.lock().len(), 1);
        assert!(persistence.pending.lock().is_none());
    }

    #[async_test]
    async fn persistence_worker_flushes_without_waiting_for_timer(driver: DefaultDriver) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let store = RecordingStore {
            writes: writes.clone(),
            completion: None,
            attempts: None,
        };
        let persistence = SkewPersistence::new(&driver, Box::new(store));
        persistence.queue(LocalClockDelta::from_millis(100));
        persistence.queue(LocalClockDelta::from_millis(200));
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
            let persistence = SkewPersistence::new(
                &driver,
                Box::new(RecordingStore {
                    writes: writes.clone(),
                    completion: Some(completion),
                    attempts: Some(send),
                }),
            );
            persistence.queue(LocalClockDelta::from_millis(100));
            let flush = persistence.request_flush();
            assert_eq!(
                next_attempt(&mut attempts, &driver).await,
                1_000_000i64.to_le_bytes()
            );
            drop(flush);
            persistence.queue(LocalClockDelta::from_millis(200));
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
            assert!(persistence.pending.lock().is_none());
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
        let persistence = SkewPersistence::new(&driver, Box::new(store));
        complete.send(false);
        persistence.queue(LocalClockDelta::from_millis(100));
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
        let persistence = SkewPersistence::new(&driver, Box::new(store));
        persistence.queue(LocalClockDelta::from_millis(100));
        assert_eq!(
            next_attempt(&mut attempts, &driver).await,
            1_000_000i64.to_le_bytes()
        );
        persistence.queue(LocalClockDelta::from_millis(200));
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
        assert!(persistence.pending.lock().is_none());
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
        let persistence = SkewPersistence::new(&driver, Box::new(store));
        let mut millis = 100;
        persistence.queue(LocalClockDelta::from_millis(millis));
        let mut timer = PolledTimer::new(&driver);
        {
            (next_attempt(&mut attempts, &driver).map(|_| ()), async {
                loop {
                    timer.sleep(Duration::from_millis(10)).await;
                    millis += 1;
                    persistence.queue(LocalClockDelta::from_millis(millis));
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
        let persistence = SkewPersistence::new(&driver, Box::new(store));
        let skew = LocalClockDelta::from_millis(100);
        persistence.queue(skew);
        complete.send(false);
        assert!(persistence.request_flush().await.unwrap().is_err());
        assert_eq!(*persistence.pending.lock(), Some(skew));
        persistence.request_flush().await.unwrap().unwrap();
        assert_eq!(writes.lock().len(), 2);
        assert!(persistence.pending.lock().is_none());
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
        let mut clock = UnderhillLocalClock {
            persistence: SkewPersistence::new(&driver, store()),
            host_time: Arc::new(HostSystemTimeAccess::new(get.client.clone())),
            offset_from_host_time: LocalClockDelta::from_millis(100),
        };
        clock.persistence.queue(clock.offset_from_host_time);
        let saved = clock.save().unwrap();
        assert!(writes.lock().is_empty());
        drop(clock);

        let restored = UnderhillLocalClock::new(&driver, get.client.clone(), store(), Some(saved))
            .await
            .unwrap();
        assert_eq!(
            restored.offset_from_host_time,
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
            let mut clock = UnderhillLocalClock {
                persistence: SkewPersistence::new(&driver, store()),
                host_time: Arc::new(HostSystemTimeAccess::new(get.client.clone())),
                offset_from_host_time: LocalClockDelta::from_millis(millis),
            };
            let saved = clock.save().unwrap();
            drop(clock);
            let clock = UnderhillLocalClock::new(&driver, get.client.clone(), store(), Some(saved))
                .await
                .unwrap();
            let expected = millis.max(-MILLIS_IN_TWO_DAYS);
            assert_eq!(clock.offset_from_host_time.as_millis(), expected);
            assert_eq!(
                *clock.persistence.pending.lock(),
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
            let clock = Arc::new(Mutex::new(UnderhillLocalClock {
                persistence: SkewPersistence::new(
                    &driver,
                    Box::new(RecordingStore {
                        writes: writes.clone(),
                        completion: Some(completion),
                        attempts: Some(send),
                    }),
                ),
                host_time: Arc::new(HostSystemTimeAccess::new(get.client.clone())),
                offset_from_host_time: LocalClockDelta::from_millis(100),
            }));
            clock
                .lock()
                .persistence
                .queue(LocalClockDelta::from_millis(100));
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
                assert!(clock.lock().persistence.pending.lock().is_none());
            } else {
                assert!(
                    result
                        .err()
                        .unwrap()
                        .to_string()
                        .contains("RTC skew flush failed")
                );
                assert_eq!(
                    *clock.lock().persistence.pending.lock(),
                    Some(LocalClockDelta::from_millis(100))
                );
            }
            assert_eq!(*writes.lock(), [1_000_000i64.to_le_bytes().to_vec()]);
        }
    }

    /// Return a GET transport, run on `spawn`, whose host sends `responses` to
    /// its requests, in order, or answers them itself if `None`.
    async fn get_with_host(spawn: impl Spawn, responses: Option<Vec<TestGetResponses>>) -> TestGet {
        guest_emulation_transport::test_utilities::new_transport_pair(
            spawn,
            responses,
            get_protocol::ProtocolVersion::NICKEL_REV2,
            None,
            None,
        )
        .await
    }

    /// A host reply to a time request, with `unix_secs`.
    fn time_reply(unix_secs: i64) -> TestGetResponses {
        const WINDOWS_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;
        let utc = (unix_secs + WINDOWS_TO_UNIX_EPOCH_SECS) * 10_000_000;
        TestGetResponses::new(Event::Response(
            get_protocol::TimeResponse::new(0, utc, 0, false)
                .as_bytes()
                .to_vec(),
        ))
    }

    fn new_clock(driver: &DefaultDriver, get: &TestGet) -> ArcMutexUnderhillLocalClock {
        ArcMutexUnderhillLocalClock(Arc::new(Mutex::new(UnderhillLocalClock {
            persistence: SkewPersistence::new(driver, EphemeralNonVolatileStore::new_boxed()),
            host_time: Arc::new(HostSystemTimeAccess::new(get.client.clone())),
            offset_from_host_time: LocalClockDelta::ZERO,
        })))
    }

    #[async_test]
    async fn linked_clocks_read_the_host(driver: DefaultDriver) {
        // The GET runs on its own thread, as it does in Underhill, so that
        // setting the time can block on it.
        let (_, get_driver) = DefaultPool::spawn_on_thread("get");
        let get = get_with_host(get_driver, None).await;
        let clock = ArcMutexUnderhillLocalClock(Arc::new(Mutex::new(
            UnderhillLocalClock::new(
                &driver,
                get.client.clone(),
                EphemeralNonVolatileStore::new_boxed(),
                None,
            )
            .await
            .unwrap(),
        )));

        // A time set through one linked clock is read through another, as
        // offset from the host time.
        let time = LocalClockTime::from_millis_since_unix_epoch(1_767_225_600_000);
        clock.new_linked_clock().set_time(time);
        let read = clock.new_linked_clock().get_time().await;
        assert!(read >= time && read - time < LocalClockDelta::from_millis(10_000));
    }

    #[async_test]
    async fn waiting_for_the_host_does_not_hold_the_clock(driver: DefaultDriver) {
        // The host takes the time request and never answers it.
        let get = get_with_host(driver.clone(), Some(vec![TestGetResponses::default()])).await;
        let clock = new_clock(&driver, &get);

        // While a read through one linked clock waits for the host, another
        // user of the clock can take it without that read being polled again,
        // as when it blocks the only thread that would poll the read.
        let mut rtc = clock.new_linked_clock();
        let mut read = rtc.get_time();
        assert!(futures::poll!(read.as_mut()).is_pending());
        assert!(clock.0.try_lock().is_some());
    }

    #[async_test]
    async fn a_late_reply_does_not_replace_a_later_one(driver: DefaultDriver) {
        const FIRST: i64 = 1_767_225_600;
        // The GET runs on the test's thread, so the first reply can't arrive
        // until the second read waits.
        let get = get_with_host(
            driver.clone(),
            Some(vec![
                time_reply(FIRST),
                time_reply(FIRST + 1),
                time_reply(FIRST + 2),
            ]),
        )
        .await;
        let clock = new_clock(&driver, &get);

        // Two linked clocks read the time, one after the other, and the second
        // takes its reply first.
        let mut first_clock = clock.new_linked_clock();
        let mut first = first_clock.get_time();
        assert!(futures::poll!(first.as_mut()).is_pending());
        // Start the second read at a later instant.
        std::thread::sleep(Duration::from_millis(1));
        let second = clock.new_linked_clock().get_time().await;
        assert_eq!(second.as_millis_since_unix_epoch(), (FIRST + 1) * 1000);
        assert_eq!(first.await.as_millis_since_unix_epoch(), FIRST * 1000);

        // The cache keeps the later reply; a read that missed it would get the
        // third.
        let cached = clock.new_linked_clock().get_time().await;
        assert_eq!(cached, second);
    }

    #[async_test]
    async fn a_read_does_not_mix_host_times_across_set_time(driver: DefaultDriver) {
        const FIRST: i64 = 1_767_225_600;
        // The GET's pool doesn't run until the read has sent its request, so
        // the read can't get its reply before its first poll. After that, the
        // pool runs on its own thread, so that setting the time can block on
        // it.
        let mut pool = DefaultPool::new();
        let get = pool.run_until(get_with_host(
            pool.driver(),
            Some(vec![
                time_reply(FIRST),
                time_reply(FIRST + 60),
                time_reply(FIRST + 61),
            ]),
        ));
        let clock = new_clock(&driver, &get);

        // A read waits for the host, and the time is set from a later host
        // time before the read is polled again.
        let mut rtc = clock.new_linked_clock();
        let mut read = rtc.get_time();
        assert!(futures::poll!(read.as_mut()).is_pending());
        std::thread::spawn(move || pool.run());
        // Set the time at a later instant, so its host time is cached.
        std::thread::sleep(Duration::from_millis(1));
        let time = LocalClockTime::from_millis_since_unix_epoch((FIRST + 3600) * 1000);
        clock.new_linked_clock().set_time(time);

        // The read doesn't add the new offset to its earlier host time, which
        // would be a minute before the time set. The third reply is only used
        // if the cache expired first.
        let read = read.await;
        assert!(read >= time && read - time <= LocalClockDelta::from_millis(1000));
    }
}

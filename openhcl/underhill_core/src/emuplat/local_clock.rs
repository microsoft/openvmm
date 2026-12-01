// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use self::host_time::HostSystemTimeAccess;
use cvm_tracing::CVM_ALLOWED;
use inspect::Inspect;
use local_clock::LocalClock;
use local_clock::LocalClockDelta;
use local_clock::LocalClockTime;
use vmcore::non_volatile_store::NonVolatileStore;
use vmcore::non_volatile_store::NonVolatileStoreError;
use vmcore::save_restore::SaveRestore;

const MILLIS_IN_TWO_DAYS: i64 = 1000 * 60 * 60 * 24 * 2;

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
    #[inspect(skip)]
    store: Box<dyn NonVolatileStore>,
    host_time: std::sync::Arc<HostSystemTimeAccess>,
    offset_from_host_time: LocalClockDelta,
}

impl std::fmt::Debug for UnderhillLocalClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            store: _,
            host_time,
            offset_from_host_time,
        } = self;

        f.debug_struct("UnderhillLocalClock")
            .field("host_time", host_time)
            .field("offset_from_host_time", offset_from_host_time)
            .finish()
    }
}

impl UnderhillLocalClock {
    /// Create a new [`UnderhillLocalClock`]. Resolves immediately if provided
    /// with `saved_state`.
    pub async fn new(
        get: guest_emulation_transport::GuestEmulationTransportClient,
        store: Box<dyn NonVolatileStore>,
        saved_state: Option<<Self as SaveRestore>::SavedState>,
    ) -> anyhow::Result<Self> {
        let host_time = std::sync::Arc::new(HostSystemTimeAccess::new(get));

        let mut this = Self {
            store,
            host_time,
            offset_from_host_time: LocalClockDelta::default(),
        };

        match saved_state {
            Some(state) => this.restore(state)?,
            None => {
                this.offset_from_host_time = match fetch_skew_from_store(&mut this.store).await? {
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
                        let skew = this.host_time.now().await.offset();
                        let skew = LocalClockDelta::from_millis(skew.seconds() as i64 * 1000);
                        tracing::info!(
                            CVM_ALLOWED,
                            ?skew,
                            "no saved skew found: defaulting to host local time"
                        );
                        skew
                    }
                }
            }
        };

        // prevent guests from persisting an RTC time in the distant past,
        // which could be used to circumvent time-based licensing checks.
        let neg_two_days = LocalClockDelta::from_millis(-MILLIS_IN_TWO_DAYS);
        if this.offset_from_host_time < neg_two_days {
            this.offset_from_host_time = neg_two_days;
            tracing::warn!(
                CVM_ALLOWED,
                "Guest time was more than two days in the past."
            );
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

        // persist the skew in units of 100ns
        let raw_skew: i64 = new_skew.as_millis() * 10_000; // millis to 100ns units

        // TODO: swap this out for a non-blocking version that guarantees the skew is written out _eventually_
        let res = pal_async::local::block_on(self.store.persist(raw_skew.to_le_bytes().into()));
        if let Err(err) = res {
            tracing::error!(
                CVM_ALLOWED,
                err = &err as &dyn std::error::Error,
                "failed to persist RTC skew"
            );
        }
    }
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
pub struct ArcMutexUnderhillLocalClock(pub std::sync::Arc<parking_lot::Mutex<UnderhillLocalClock>>);

impl ArcMutexUnderhillLocalClock {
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
        // Don't hold the clock while waiting for the host: a synchronous user
        // of the clock, such as IPMI, may be blocking the only thread that
        // would poll this future.
        let host_time = self.0.lock().host_time.clone();
        let now = host_time.now().await;
        LocalClockTime::from(now) + self.0.lock().offset_from_host_time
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

            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ArcMutexUnderhillLocalClock;
    use super::UnderhillLocalClock;
    use super::host_time::HostSystemTimeAccess;
    use guest_emulation_device::test_utilities::Event;
    use guest_emulation_device::test_utilities::TestGetResponses;
    use guest_emulation_transport::test_utilities::TestGet;
    use local_clock::LocalClock;
    use local_clock::LocalClockDelta;
    use local_clock::LocalClockTime;
    use pal_async::DefaultDriver;
    use pal_async::DefaultPool;
    use pal_async::async_test;
    use pal_async::task::Spawn;
    use parking_lot::Mutex;
    use std::sync::Arc;
    use std::time::Duration;
    use test_with_tracing::test;
    use vmcore::non_volatile_store::EphemeralNonVolatileStore;
    use zerocopy::IntoBytes;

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

    fn new_clock(get: &TestGet) -> ArcMutexUnderhillLocalClock {
        ArcMutexUnderhillLocalClock(Arc::new(Mutex::new(UnderhillLocalClock {
            store: EphemeralNonVolatileStore::new_boxed(),
            host_time: Arc::new(HostSystemTimeAccess::new(get.client.clone())),
            offset_from_host_time: LocalClockDelta::ZERO,
        })))
    }

    #[async_test]
    async fn linked_clocks_read_the_host() {
        // The GET runs on its own thread, as it does in Underhill, so that
        // setting the time can block on it.
        let (_, get_driver) = DefaultPool::spawn_on_thread("get");
        let get = get_with_host(get_driver, None).await;
        let clock = ArcMutexUnderhillLocalClock(Arc::new(Mutex::new(
            UnderhillLocalClock::new(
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
        let get = get_with_host(driver, Some(vec![TestGetResponses::default()])).await;
        let clock = new_clock(&get);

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
            driver,
            Some(vec![
                time_reply(FIRST),
                time_reply(FIRST + 1),
                time_reply(FIRST + 2),
            ]),
        )
        .await;
        let clock = new_clock(&get);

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
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::vmtime::HostTime;
use crate::vmtime::SavedState;
use crate::vmtime::TimerState;
use crate::vmtime::Timestamp;
use crate::vmtime::VmTime;
use crate::vmtime::VmTimeAccess;
use crate::vmtime::VmTimeKeeper;
use crate::vmtime::WaiterState;
use futures::FutureExt;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::timer::Instant;
use pal_async::timer::PolledTimer;
use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Wake;
use std::task::Waker;
use std::time::Duration;
use test_with_tracing::test;

#[async_test]
async fn representable_host_times_across_vm_time_wrap(driver: DefaultDriver) {
    let start = VmTime::from_100ns(u64::MAX - 2);
    let mut keeper = VmTimeKeeper::new(&driver, start);
    let access = keeper
        .builder()
        .build(&driver)
        .await
        .unwrap()
        .access("test");
    assert_eq!(access.host_time(start), HostTime::Stopped);
    keeper.start().await;

    let HostTime::At(host_start) = access.host_time(start) else {
        panic!("VM time should be running");
    };
    assert_eq!(
        access.host_time(VmTime::from_100ns(u64::MAX - 3)),
        HostTime::BeforeResume {
            resume_time: host_start
        }
    );
    assert_eq!(
        access.host_time(VmTime::from_100ns(u64::MAX)),
        HostTime::At(host_start + Duration::from_nanos(200))
    );
    assert_eq!(
        access.host_time(VmTime::from_100ns(0)),
        HostTime::At(host_start + Duration::from_nanos(300))
    );
    keeper.stop().await;
    assert_eq!(access.host_time(start), HostTime::Stopped);
}

#[async_test]
async fn timeout_before_resume(driver: DefaultDriver) {
    let start = VmTime::from_100ns(1000);
    let host_start = Instant::now();
    let mut state = TimerState::new(&driver, start);
    state.start(Timestamp::new(start, host_start));

    let past = VmTime::from_100ns(999);
    assert_eq!(
        state.host_time(past),
        HostTime::BeforeResume {
            resume_time: host_start
        }
    );
    state.set_next(past);
    assert_eq!(state.next, Some(past));
    assert!(
        poll_fn(|cx| state.timer.poll_timer(cx, None))
            .now_or_never()
            .is_some()
    );
}

#[async_test]
async fn host_clock_limit(driver: DefaultDriver) {
    let start = VmTime::from_100ns(0);
    let mut state = TimerState::new(&driver, start);
    assert_eq!(state.host_time(start), HostTime::Stopped);
    state.set_next(VmTime::from_100ns(4));
    assert_eq!(state.next, None);
    state.start(Timestamp::new(start, Instant::from_nanos(u64::MAX - 300)));

    for (ticks, expected) in [
        (0, HostTime::At(Instant::from_nanos(u64::MAX - 300))),
        (2, HostTime::At(Instant::from_nanos(u64::MAX - 100))),
        (3, HostTime::At(Instant::from_nanos(u64::MAX))),
        (4, HostTime::BeyondHostRange),
        (u64::MAX / 100 + 1, HostTime::BeyondHostRange),
    ] {
        assert_eq!(state.host_time(VmTime::from_100ns(ticks)), expected);
    }
}

/// An unrepresentable deadline must stay pending without preventing an earlier
/// replacement from waking the same waiter.
async fn check_unrepresentable_timeout(driver: &DefaultDriver, access: &mut VmTimeAccess) {
    let mut timer = PolledTimer::new(driver);
    futures::select! {
        _ = timer.sleep(Duration::from_millis(50)).fuse() => {}
        _ = poll_fn(|cx| access.poll_timeout(cx)).fuse() => panic!("unexpected wait completion"),
    }
    assert!(access.get_timeout().is_some());

    let deadline = access.now().wrapping_add(Duration::from_millis(10));
    access.set_timeout(deadline);
    futures::select! {
        _ = timer.sleep(Duration::from_secs(5)).fuse() => panic!("earlier timeout did not wake"),
        now = poll_fn(|cx| access.poll_timeout(cx)).fuse() => {
            assert!(now.is_after(deadline));
        }
    }
    assert_eq!(access.get_timeout(), None);
}

#[async_test]
async fn timeout_beyond_host_clock(driver: DefaultDriver) {
    let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let mut access = keeper
        .builder()
        .build(&driver)
        .await
        .unwrap()
        .access("test");
    keeper.start().await;

    // The host clock counts nanoseconds in 64 bits, about 584 years.
    let timeout = access
        .now()
        .wrapping_add(Duration::from_secs(1000 * 365 * 24 * 60 * 60));
    assert_eq!(access.host_time(timeout), HostTime::BeyondHostRange);
    access.set_timeout(timeout);
    check_unrepresentable_timeout(&driver, &mut access).await;
    keeper.stop().await;
}

#[async_test]
async fn timeout_beyond_host_clock_after_restore(driver: DefaultDriver) {
    let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let mut access = keeper
        .builder()
        .build(&driver)
        .await
        .unwrap()
        .access("test");

    // Register the waiter while stopped, before changing the VM time origin.
    let timeout = VmTime::from_100ns(18_000_000_000_000_000);
    access.set_timeout(timeout);
    assert!(
        poll_fn(|cx| access.poll_timeout(cx))
            .now_or_never()
            .is_none()
    );

    // In circular VM time, this restore leaves the armed timeout in the future
    // by more nanoseconds than the host clock can represent.
    let restored = VmTime::from_100ns(15_800_000_000_000_000_000);
    assert!(timeout.checked_sub(restored).unwrap().as_nanos() > u64::MAX.into());
    keeper.restore(SavedState::from_vmtime(restored)).await;
    assert_eq!(access.host_time(timeout), HostTime::Stopped);
    keeper.start().await;
    assert_eq!(access.host_time(timeout), HostTime::BeyondHostRange);
    check_unrepresentable_timeout(&driver, &mut access).await;
    keeper.stop().await;
}

#[async_test]
async fn timeout_nearly_half_the_ring_ahead(driver: DefaultDriver) {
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

    // Circular ordering puts this after now but before the last start.
    let now = access.now();
    let timeout = VmTime::from_100ns(now.as_100ns().wrapping_add(i64::MAX as u64));
    assert!(timeout.is_after(now));
    assert!(timeout.is_before(start));
    assert_eq!(access.host_time(timeout), HostTime::BeyondHostRange);
    // A genuinely past time is distinguished from the near-half-ring future.
    let HostTime::At(host_start) = access.host_time(start) else {
        panic!("VM time should be running");
    };
    assert_eq!(
        access.host_time(VmTime::from_100ns(u64::MAX)),
        HostTime::BeforeResume {
            resume_time: host_start
        }
    );
    access.set_timeout(timeout);
    check_unrepresentable_timeout(&driver, &mut access).await;
    keeper.stop().await;
}

#[async_test]
async fn overdue_update_wakes_waiter_with_distant_deadline(driver: DefaultDriver) {
    struct WakeFlag(AtomicBool);

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let start = VmTime::from_100ns(0);
    let mut state = TimerState::new(&driver, start);
    let now = Instant::now();
    state.start(Timestamp::new(start, now - Duration::from_micros(100)));

    // At tick 1000, the distant deadline is still in the future but compares
    // before tick 900, which has passed since the last wake at tick 0.
    let distant = VmTime::from_100ns(1000 + i64::MAX as u64);
    let overdue = VmTime::from_100ns(900);
    let index = state.waiters.insert(WaiterState::new("test".into()));
    let flag = Arc::new(WakeFlag(AtomicBool::new(false)));
    let waker = Waker::from(flag.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(
        state
            .poll_timeout(&mut cx, index, now, Some(distant))
            .is_pending()
    );
    assert!(!flag.0.load(Ordering::SeqCst));

    state.update_timeout(index, overdue);
    assert!(flag.0.load(Ordering::SeqCst));
}

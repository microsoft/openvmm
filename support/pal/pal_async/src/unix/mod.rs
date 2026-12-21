// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unix-specific async infrastructure.

pub mod local;
pub mod pipe;
pub mod process;
pub mod wait;

cfg_select! {
    target_os = "linux" => {
        pub mod epoll;
        mod epoll_uring;

        pub use epoll::EpollDriver as DefaultDriver;
        pub use epoll::EpollPool as DefaultPool;
        pub use epoll::WeakEpollDriver as WeakDefaultDriver;
    }
    target_os = "macos" => {
        pub mod kqueue;

        pub use kqueue::KqueueDriver as DefaultDriver;
        pub use kqueue::KqueuePool as DefaultPool;
        pub use kqueue::WeakKqueueDriver as WeakDefaultDriver;
    }
    _ => {}
}

pub(crate) fn monotonic_nanos_now() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    unsafe {
        assert_eq!(libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts), 0);
    }

    let sec: u64 = ts.tv_sec as u64;
    sec.checked_mul(1000 * 1000 * 1000)
        .and_then(|n| n.checked_add(ts.tv_nsec as u64))
        .expect("time does not fit in u64")
}

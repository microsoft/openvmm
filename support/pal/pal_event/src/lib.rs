// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! An abstraction over platform-specific event primitives:
//!
//! Windows: [event objects](https://learn.microsoft.com/en-us/windows/win32/sync/event-objects)
//! Linux: [eventfd](https://man7.org/linux/man-pages/man2/eventfd.2.html)
//! Other Unix: [fifo](https://man.openbsd.org/mkfifo.2)

// UNSAFETY: FFI into platform-specific APIs.
#![expect(unsafe_code)]

mod unix;
mod windows;

cfg_select! {
    unix => {
        use unix as sys;
    }
    windows => {
        use windows as sys;
    }
}

/// A platform-specific synchronization event.
#[derive(Debug)]
pub struct Event(sys::Inner);

impl Event {
    /// Creates a new event.
    ///
    /// Panics if the event cannot be created. This should only be due to low
    /// resources.
    pub fn new() -> Self {
        match Self::new_inner() {
            Ok(event) => event,
            Err(err) => panic!("failed to create event: {}", err),
        }
    }

    /// Signals the event.
    pub fn signal(&self) {
        self.signal_inner();
    }

    /// Waits for the event to be signaled and consumes the signal.
    pub fn wait(&self) {
        self.wait_inner();
    }

    /// Tries to consume the event signal.
    ///
    /// Returns `false` if the event is not currently signaled.
    pub fn try_wait(&self) -> bool {
        self.try_wait_inner()
    }
}

#[cfg(test)]
mod tests {
    use crate::Event;

    #[test]
    fn test_event() {
        let event = Event::new();
        event.signal();
        event.wait();
    }

    #[test]
    fn try_wait_consumes_signal() {
        let event = Event::new();
        assert!(!event.try_wait());
        event.signal();
        assert!(event.try_wait());
        assert!(!event.try_wait());
    }

    #[test]
    fn repeated_signals_coalesce() {
        let event = Event::new();
        event.signal();
        event.signal();
        event.signal();
        assert!(event.try_wait());
        assert!(!event.try_wait());
    }

    #[test]
    fn clone_shares_signal_state() {
        let event = Event::new();
        let clone = event.clone();
        clone.signal();
        assert!(event.try_wait());
        assert!(!clone.try_wait());
    }

    #[test]
    fn os_resource_round_trip() {
        #[cfg(unix)]
        type Os = std::os::fd::OwnedFd;
        #[cfg(windows)]
        type Os = std::os::windows::io::OwnedHandle;

        let event = Event::new();
        event.signal();
        let event = Event::from(Os::from(event));
        assert!(event.try_wait());
        assert!(!event.try_wait());
    }

    #[test]
    fn wait_blocks_until_signaled_from_other_thread() {
        use std::sync::mpsc;
        use std::time::Duration;

        let event = Event::new();
        let (ready_send, ready_recv) = mpsc::channel();
        let (send, recv) = mpsc::channel();
        // Not scoped, so a waiter that misses the signal fails the test via
        // the timeout below instead of hanging on join.
        std::thread::spawn({
            let event = event.clone();
            move || {
                ready_send.send(()).unwrap();
                event.wait();
                send.send(()).unwrap();
            }
        });

        // Wait for the thread to start so that thread startup time isn't
        // counted as time spent in `wait`.
        ready_recv
            .recv_timeout(Duration::from_secs(30))
            .expect("waiter thread did not start");
        assert_eq!(
            recv.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "wait returned before the event was signaled"
        );
        event.signal();
        recv.recv_timeout(Duration::from_secs(30))
            .expect("wait did not return after the event was signaled");
        assert!(!event.try_wait());
    }
}

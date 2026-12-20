// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Event support.

#![forbid(unsafe_code)]

use futures::Stream;
use parking_lot::Mutex;
use std::future::Future;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;

/// An event for signaling a task, without requiring an OS event.
#[derive(Debug, Default)]
pub struct SlimEvent {
    state: Mutex<State>,
}

#[derive(Debug, Clone, Default)]
struct State {
    signaled: bool,
    waker: Option<Waker>,
}

impl SlimEvent {
    /// Returns a new event.
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals the event.
    pub fn signal(&self) {
        let waker = {
            let mut state = self.state.lock();
            state.signaled = true;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Polls the event.
    pub fn poll_wait(&self, cx: &mut Context<'_>) -> Poll<()> {
        let _dead_waker;
        let mut state = self.state.lock();
        if state.signaled {
            state.signaled = false;
            _dead_waker = state.waker.take();
            Poll::Ready(())
        } else {
            if !state
                .waker
                .as_ref()
                .map(|w| cx.waker().will_wake(w))
                .unwrap_or(false)
            {
                _dead_waker = state.waker.replace(cx.waker().clone());
            }
            Poll::Pending
        }
    }

    /// Waits for the event to be signaled.
    pub fn wait(&self) -> impl '_ + Unpin + Future<Output = ()> {
        poll_fn(move |cx| self.poll_wait(cx))
    }

    /// Returns a stream, with an entry for each received signal.
    pub fn as_stream(&self) -> SlimEventStream<'_> {
        SlimEventStream { wait: self }
    }
}

/// A stream of signals.
pub struct SlimEventStream<'a> {
    wait: &'a SlimEvent,
}

impl Stream for SlimEventStream<'_> {
    type Item = ();

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        std::task::ready!(self.wait.poll_wait(cx));
        Poll::Ready(Some(()))
    }
}

#[cfg(test)]
mod tests {
    use crate::slim_event::SlimEvent;
    use futures::FutureExt;
    use futures::StreamExt;
    use futures::executor::block_on;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::task::Context;
    use std::task::Poll;
    use std::task::Wake;
    use std::task::Waker;
    use test_with_tracing::test;

    #[derive(Default)]
    struct FlagWake(AtomicBool);

    impl Wake for FlagWake {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    // Test: Poll a freshly created SlimEvent, signal it, and await completion.
    // Expected: Initial non-blocking wait is Pending and awaiting after signal completes.
    #[test]
    fn test() {
        block_on(async {
            let e = SlimEvent::new();
            assert!(e.wait().now_or_never().is_none());
            e.signal();
            e.wait().await;
        })
    }

    // Test: Replace a pending waiter and send two signals before consuming the event.
    // Expected: Only the latest waiter wakes and the signals coalesce into one delivery.
    #[test]
    fn waiter_replacement_coalesces_signals() {
        let e = SlimEvent::new();
        let first = Arc::new(FlagWake::default());
        let second = Arc::new(FlagWake::default());
        let first_waker = Waker::from(first.clone());
        let second_waker = Waker::from(second.clone());
        assert_eq!(
            e.poll_wait(&mut Context::from_waker(&first_waker)),
            Poll::Pending
        );
        assert_eq!(
            e.poll_wait(&mut Context::from_waker(&second_waker)),
            Poll::Pending
        );
        e.signal();
        e.signal();
        assert!(!first.0.load(Ordering::SeqCst));
        assert!(second.0.load(Ordering::SeqCst));
        assert!(e.wait().now_or_never().is_some());
        assert!(e.wait().now_or_never().is_none());
    }

    // Test: Signal an event again after the same waiter consumes its first notification.
    // Expected: Re-registration lets that waiter wake again, with each notification consumed once.
    #[test]
    fn consumed_signal_can_wake_the_same_waiter_again() {
        let e = SlimEvent::new();
        let waiter = Arc::new(FlagWake::default());
        let waker = Waker::from(waiter.clone());
        assert_eq!(e.poll_wait(&mut Context::from_waker(&waker)), Poll::Pending);
        e.signal();
        assert!(waiter.0.load(Ordering::SeqCst));
        assert!(e.wait().now_or_never().is_some());
        assert!(e.wait().now_or_never().is_none());
        waiter.0.store(false, Ordering::SeqCst);
        assert_eq!(e.poll_wait(&mut Context::from_waker(&waker)), Poll::Pending);
        e.signal();
        assert!(waiter.0.load(Ordering::SeqCst));
        assert!(e.wait().now_or_never().is_some());
        assert!(e.wait().now_or_never().is_none());
    }

    // Test: Signal a slim event repeatedly before and after consuming a stream item.
    // Expected: Multiple outstanding signals coalesce into one item, each item consumes its signal, and future signals remain observable through either stream or wait APIs.
    #[test]
    fn slim_event_stream_coalesces_signals_and_consumes_each_notification() {
        block_on(async {
            let event = SlimEvent::new();
            {
                let mut stream = event.as_stream();
                assert!(stream.next().now_or_never().is_none());
                event.signal();
                event.signal();
                assert_eq!(stream.next().await, Some(()));
                assert!(stream.next().now_or_never().is_none());
                event.signal();
                assert_eq!(stream.next().await, Some(()));
            }
            assert!(event.wait().now_or_never().is_none());
            event.signal();
            event.wait().await;
            assert!(event.wait().now_or_never().is_none());
        });
    }
}

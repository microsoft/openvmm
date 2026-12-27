// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Orderly removal on native PCIe hotplug ports.
//!
//! The port presses its attention button and the guest powers the slot off when its
//! driver has let go of the device. This module tracks the removal requests waiting for
//! that, one per port. The worker detaches the device when [`NativeOrderlyRemovals::next`]
//! reports a finished wait.

use mesh::error::RemoteError;
use mesh::rpc::FailableRpc;
use pal_async::task::Spawn;
use std::collections::HashMap;

/// The end of one wait for the guest, sent from the waiting task to the worker.
pub(super) struct NativeEjected {
    pub port: String,
    generation: u64,
    /// Whether the guest powered the slot off. False when the wait was cancelled.
    pub finished: bool,
}

struct Pending {
    generation: u64,
    response: FailableRpc<(), ()>,
}

/// Orderly removals waiting for the guest, by port name.
pub(super) struct NativeOrderlyRemovals {
    pending: HashMap<String, Pending>,
    // A request replaced by a surprise removal leaves its waiting task behind, and the
    // port can get a new device and a new request before that task reports. The
    // generation tells the stale report from the current one.
    next_generation: u64,
    send: mesh::Sender<NativeEjected>,
    recv: mesh::Receiver<NativeEjected>,
}

impl NativeOrderlyRemovals {
    pub fn new() -> Self {
        let (send, recv) = mesh::channel();
        Self {
            pending: HashMap::new(),
            next_generation: 0,
            send,
            recv,
        }
    }

    pub fn is_pending(&self, port: &str) -> bool {
        self.pending.contains_key(port)
    }

    /// The port of some pending removal, if there is one.
    pub fn any_pending(&self) -> Option<&str> {
        self.pending.keys().next().map(String::as_str)
    }

    /// Records a request and waits for the guest in a task of its own, so the worker
    /// keeps serving other requests meanwhile.
    pub fn start(
        &mut self,
        driver: &impl Spawn,
        port: String,
        completion: mesh::OneshotReceiver<()>,
        response: FailableRpc<(), ()>,
    ) {
        assert!(
            !self.is_pending(&port),
            "a native PCIe removal is already pending on port '{port}'"
        );
        let generation = self.next_generation;
        self.next_generation += 1;
        self.pending.insert(
            port.clone(),
            Pending {
                generation,
                response,
            },
        );
        let send = self.send.clone();
        driver
            .spawn("pcie-orderly-removal", async move {
                let finished = completion.await.is_ok();
                send.send(NativeEjected {
                    port,
                    generation,
                    finished,
                });
            })
            .detach();
    }

    /// Fails the request pending on `port`, if any, because a surprise removal replaced
    /// it.
    pub fn supersede(&mut self, port: &str) {
        if let Some(pending) = self.pending.remove(port) {
            pending
                .response
                .complete(Err(RemoteError::new(anyhow::anyhow!(
                    "orderly PCIe removal on port '{port}' was superseded by surprise removal"
                ))));
        }
    }

    /// Fails every pending request because the VM was reset.
    ///
    /// The ports' reset cancels the waits, but a wait that finished before the reset may
    /// already have queued its report. Removing the requests here makes [`Self::take`]
    /// drop that report, so a guest that powers the slot off again after the reset
    /// cannot complete a request made before it.
    pub fn reset(&mut self) {
        for (port, pending) in self.pending.drain() {
            pending
                .response
                .complete(Err(RemoteError::new(anyhow::anyhow!(
                    "VM reset while waiting for the guest to power off PCIe slot '{port}'"
                ))));
        }
    }

    /// Takes the request a report belongs to, or `None` for a report from a request
    /// already superseded or failed by a reset.
    pub fn take(&mut self, ejected: &NativeEjected) -> Option<FailableRpc<(), ()>> {
        if self
            .pending
            .get(&ejected.port)
            .is_none_or(|pending| pending.generation != ejected.generation)
        {
            return None;
        }
        self.pending
            .remove(&ejected.port)
            .map(|pending| pending.response)
    }

    /// Waits for the next report from a waiting task.
    pub async fn next(&mut self) -> NativeEjected {
        match self.recv.recv().await {
            Ok(ejected) => ejected,
            // `self` holds a sender, so the channel cannot close.
            Err(_) => std::future::pending().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    use mesh::rpc::RpcSend;
    use pal_async::DefaultDriver;
    use test_with_tracing::test;

    fn request(
        removals: &mut NativeOrderlyRemovals,
        driver: &DefaultDriver,
        port: &str,
    ) -> (
        mesh::OneshotSender<()>,
        impl Future<Output = Result<(), mesh::rpc::RpcError<RemoteError>>> + use<>,
    ) {
        let (complete, completion) = mesh::oneshot();
        let (send, mut recv) = mesh::channel();
        let result = send.call_failable(|rpc| rpc, ());
        let response = recv.try_recv().unwrap();
        removals.start(driver, port.into(), completion, response);
        (complete, result)
    }

    #[pal_async::async_test]
    async fn a_finished_wait_returns_the_request(driver: DefaultDriver) {
        let mut removals = NativeOrderlyRemovals::new();
        let (complete, result) = request(&mut removals, &driver, "rp0");
        assert!(removals.is_pending("rp0"));
        complete.send(());
        let ejected = removals.next().await;
        assert_eq!(ejected.port, "rp0");
        assert!(ejected.finished);
        removals.take(&ejected).unwrap().complete(Ok(()));
        assert!(!removals.is_pending("rp0"));
        result.await.unwrap();
    }

    #[pal_async::async_test]
    async fn a_cancelled_wait_reports_unfinished(driver: DefaultDriver) {
        let mut removals = NativeOrderlyRemovals::new();
        let (complete, _result) = request(&mut removals, &driver, "rp0");
        drop(complete);
        let ejected = removals.next().await;
        assert!(!ejected.finished);
        assert!(removals.take(&ejected).is_some());
    }

    #[pal_async::async_test]
    async fn surprise_removal_fails_the_pending_request(driver: DefaultDriver) {
        let mut removals = NativeOrderlyRemovals::new();
        let (_complete, result) = request(&mut removals, &driver, "rp0");
        removals.supersede("rp0");
        assert!(!removals.is_pending("rp0"));
        let error = result.await.unwrap_err();
        assert!(error.to_string().contains("superseded by surprise removal"));
    }

    #[pal_async::async_test]
    async fn a_stale_report_does_not_take_the_next_request(driver: DefaultDriver) {
        let mut removals = NativeOrderlyRemovals::new();
        let (old_complete, _old) = request(&mut removals, &driver, "rp0");
        removals.supersede("rp0");
        let (_new_complete, mut new) = request(&mut removals, &driver, "rp0");
        // The superseded wait ends (the device was removed) after the new request began.
        drop(old_complete);
        let stale = removals.next().await;
        assert!(removals.take(&stale).is_none());
        assert!(removals.is_pending("rp0"));
        assert!((&mut new).now_or_never().is_none());
    }

    #[pal_async::async_test]
    async fn reset_fails_a_request_whose_finished_report_is_queued(driver: DefaultDriver) {
        let mut removals = NativeOrderlyRemovals::new();
        let (complete, result) = request(&mut removals, &driver, "rp0");
        complete.send(());
        // The report is queued before the worker sees the reset.
        let queued = removals.next().await;
        assert!(queued.finished);
        removals.reset();
        assert!(!removals.is_pending("rp0"));
        assert!(removals.take(&queued).is_none());
        let error = result.await.unwrap_err();
        assert!(error.to_string().contains("VM reset"));
    }

    #[pal_async::async_test]
    async fn ports_are_tracked_apart(driver: DefaultDriver) {
        let mut removals = NativeOrderlyRemovals::new();
        let (_a, _ra) = request(&mut removals, &driver, "rp0");
        let (b, _rb) = request(&mut removals, &driver, "rp1");
        b.send(());
        let ejected = removals.next().await;
        assert_eq!(ejected.port, "rp1");
        assert!(removals.take(&ejected).is_some());
        assert!(removals.is_pending("rp0"));
        assert_eq!(removals.any_pending(), Some("rp0"));
    }
}

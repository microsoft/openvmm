// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Process-tree execution for filesystem workloads.
//!
//! Call [`ProcessTree::stop`] before cleaning up files the command may have open.
//! On Windows it waits for job termination; on Linux it signals the group and
//! waits only for the leader. Dropping the tree is a fallback, not a way to
//! wait for descendants to exit.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(not(any(target_os = "linux", windows)))]
mod unsupported;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub(crate) use linux::ProcessTree;
#[cfg(not(any(target_os = "linux", windows)))]
pub(crate) use unsupported::ProcessTree;
#[cfg(windows)]
pub(crate) use windows::ProcessTree;

use pal_async::timer::PolledTimer;
use std::future::Future;
use std::time::Duration;

/// Runs `future`, giving up after `timeout`.
pub(crate) async fn with_timeout<F: Future>(
    timer: &mut PolledTimer,
    timeout: Duration,
    future: F,
) -> Option<F::Output> {
    match futures::future::select(std::pin::pin!(future), std::pin::pin!(timer.sleep(timeout)))
        .await
    {
        futures::future::Either::Left((output, _)) => Some(output),
        futures::future::Either::Right(_) => None,
    }
}

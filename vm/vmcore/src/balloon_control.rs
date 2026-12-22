// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Balloon control, independent of the RAM backing implementation.

use crate::ram_control::RamError;
use mesh::MeshPayload;
use mesh::rpc::FailableRpc;
use std::sync::Arc;
use vm_resource::CanResolveTo;
use vm_resource::kind::BalloonMemoryHandleKind;

/// A guest-supplied statistics counter.
#[derive(Debug, Clone, PartialEq, Eq, MeshPayload)]
pub struct BalloonStat {
    /// Virtio statistics tag.
    pub tag: u16,
    /// Counter value in the units defined by the tag.
    pub value: u64,
}

/// Balloon occupancy and the most recent complete guest sample.
#[derive(Debug, Clone, Default, MeshPayload)]
pub struct BalloonState {
    /// Host target in bytes, not a resident-memory limit.
    pub target: u64,
    /// Guest-reported occupancy in bytes.
    pub actual: u64,
    /// Sample time in UNIX milliseconds, or zero before the first sample.
    pub last_update: u64,
    /// Supported counters; absent counters are not zero-filled.
    pub statistics: Vec<BalloonStat>,
}

/// Runtime management of a boot-configured balloon.
#[derive(MeshPayload)]
pub enum BalloonRequest {
    /// Accept a new target in bytes.
    Set(FailableRpc<u64, ()>),
    /// Read cached state, optionally requesting an asynchronous statistics refresh.
    Query(FailableRpc<bool, BalloonState>),
}

/// Resolving a balloon registers its management endpoint with the worker.
pub struct BalloonMemoryInput {
    /// Device endpoint.
    pub target: mesh::Sender<BalloonRequest>,
}

/// Resolved, VM-owned memory access for a balloon.
pub struct ResolvedBalloonMemory {
    /// Serialized backing owner.
    pub memory: Arc<dyn BalloonMemory>,
    /// Total usable RAM, excluding reserved growth capacity.
    pub usable_size: u64,
}

impl CanResolveTo<ResolvedBalloonMemory> for BalloonMemoryHandleKind {
    type Input<'a> = BalloonMemoryInput;
}

/// Discards relinquished RAM without changing layout or logical plug state.
///
/// The caller prevents guest reuse until completion. Implementations retire
/// cached readers, refuse pinned pages, and restore admission before returning
/// success. Dropping the future must not interrupt an accepted transition.
#[async_trait::async_trait]
pub trait BalloonMemory: inspect::Inspect + Send + Sync {
    /// Smallest safe discard unit.
    fn page_size(&self) -> u64;
    /// Discard a nonempty, aligned range of currently plugged RAM.
    async fn discard(&self, address: u64, len: u64) -> Result<(), RamError>;
    /// Observe terminal failure, including a failure that already occurred.
    async fn watch_failure(&self) -> Result<mesh::Receiver<mesh::error::RemoteError>, RamError>;
}

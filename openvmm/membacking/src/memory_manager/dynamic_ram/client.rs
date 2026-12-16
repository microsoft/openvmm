// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Local and remote access to the serialized dynamic RAM owner.

use crate::region_manager::RegionManagerClient;
use inspect::Inspect;
use memory_range::MemoryRange;
use mesh::MeshPayload;
use mesh::error::RemoteError;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend;
use thiserror::Error;

/// Plug state of a range of guest RAM.
#[derive(Debug, Copy, Clone, PartialEq, Eq, MeshPayload)]
pub enum RamRangeState {
    /// Every block is plugged.
    Plugged,
    /// Every block is unplugged.
    Unplugged,
    /// The range contains both plugged and unplugged blocks.
    Mixed,
}

/// Failure to change or query guest RAM.
#[derive(Debug, Error, MeshPayload)]
pub enum RamError {
    /// The range is empty, misaligned, or not entirely backed by ordinary RAM.
    #[error("invalid dynamic RAM range")]
    InvalidRange,
    /// At least one block is not in the required state.
    #[error("dynamic RAM block has the wrong state")]
    WrongState,
    /// A page lock prevents withdrawal. No backing has been reclaimed.
    #[error("dynamic RAM is busy")]
    Busy,
    /// The memory service or backing operation failed.
    #[error("dynamic RAM operation failed")]
    Failed(#[source] RemoteError),
}

impl RamError {
    pub(crate) fn failed(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Failed(RemoteError::new(error))
    }
}

#[derive(Clone, Copy, MeshPayload)]
pub(crate) enum Change {
    Plug,
    Unplug,
    UnplugAll,
}

#[derive(MeshPayload)]
pub(crate) enum RamRequest {
    Inspect(inspect::Deferred),
    InspectRange(MemoryRange, inspect::Deferred),
    Change(Rpc<(u64, u64, Change), Result<(), RamError>>),
    PluggedSize(Rpc<(u64, u64), Result<u64, RamError>>),
    Reset(Rpc<(), Result<(), RamError>>),
    Save(Rpc<(), Result<super::SavedRamState, RemoteError>>),
    Restore(Rpc<super::SavedRamState, Result<(), RemoteError>>),
    WatchFailure(Rpc<mesh::Sender<RemoteError>, ()>),
}

/// Controls ordinary RAM by guest physical address. Requests must cover
/// whole plug granules and may span contiguous RAM from different backings.
///
/// The caller must enforce any device-specific address limits and stop guest
/// use before unplugging. Linux retains the VA, so ordinary accesses can
/// repopulate discarded pages.
#[derive(Debug, Clone, MeshPayload, Inspect)]
pub struct DynamicRamClient {
    #[inspect(skip)]
    granule: u64,
    #[inspect(flatten, send = "RamRequest::Inspect")]
    control: RamControl,
}

#[derive(Debug, Clone, MeshPayload)]
struct RamControl(RegionManagerClient);

impl DynamicRamClient {
    pub(super) fn inspect_range(&self, range: MemoryRange, req: inspect::Request<'_>) {
        self.control
            .send_rpc(RamRequest::InspectRange(range, req.defer()));
    }
    pub(crate) fn new(granule: u64, manager: RegionManagerClient) -> Self {
        Self {
            granule,
            control: RamControl(manager),
        }
    }

    /// Granularity of plug and unplug operations in bytes.
    pub fn plug_granule(&self) -> u64 {
        self.granule
    }

    /// Reports the owner's terminal failure, including one that already occurred.
    /// A closed channel means that the memory owner is no longer available.
    pub async fn watch_failure(&self) -> Result<mesh::Receiver<RemoteError>, RamError> {
        let (send, recv) = mesh::channel();
        self.control
            .call(RamRequest::WatchFailure, send)
            .await
            .map_err(RamError::failed)?;
        Ok(recv)
    }

    /// Makes previously unplugged blocks eligible for direct caching and pinning.
    pub async fn plug(&self, address: u64, len: u64) -> Result<(), RamError> {
        self.control
            .call(RamRequest::Change, (address, len, Change::Plug))
            .await
            .map_err(RamError::failed)?
    }

    /// Reclaims a plugged range after closing admission and retiring cached
    /// readers. An existing page lock returns [`RamError::Busy`] instead.
    pub async fn unplug(&self, address: u64, len: u64) -> Result<(), RamError> {
        self.control
            .call(RamRequest::Change, (address, len, Change::Unplug))
            .await
            .map_err(RamError::failed)?
    }

    /// Unplugs the entire requested range, including already-unplugged blocks.
    /// If any block is pinned, returns [`RamError::Busy`] before discarding anything.
    pub async fn unplug_all(&self, address: u64, len: u64) -> Result<(), RamError> {
        self.control
            .call(RamRequest::Change, (address, len, Change::UnplugAll))
            .await
            .map_err(RamError::failed)?
    }

    /// Queries the logical state of a range of blocks.
    pub async fn state(&self, address: u64, len: u64) -> Result<RamRangeState, RamError> {
        Ok(match self.plugged_size(address, len).await? {
            0 => RamRangeState::Unplugged,
            n if n == len => RamRangeState::Plugged,
            _ => RamRangeState::Mixed,
        })
    }

    /// Returns the plugged byte count in the range, not its resident host size.
    pub async fn plugged_size(&self, address: u64, len: u64) -> Result<u64, RamError> {
        self.control
            .call(RamRequest::PluggedSize, (address, len))
            .await
            .map_err(RamError::failed)?
    }

    pub(crate) async fn reset(&self) -> Result<(), RamError> {
        self.control
            .call(RamRequest::Reset, ())
            .await
            .map_err(RamError::failed)?
    }

    /// Saves logical plug state with all guest execution and RAM controllers stopped.
    /// RAM contents must be retained or captured by the caller's memory snapshot.
    pub async fn save(&self) -> anyhow::Result<super::SavedRamState> {
        Ok(self.control.call(RamRequest::Save, ()).await??)
    }

    /// Restores logical plug state before devices or guest execution resume.
    /// After failure, reset or recreate the VM rather than resuming partial state.
    pub async fn restore(&self, state: super::SavedRamState) -> anyhow::Result<()> {
        Ok(self.control.call(RamRequest::Restore, state).await??)
    }
}

impl RpcSend for &RamControl {
    type Message = RamRequest;

    fn send_rpc(self, request: RamRequest) {
        self.0.send_ram(request);
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Device-neutral control of dynamic RAM windows and ordinary guest RAM.

use mesh::MeshPayload;
use mesh::error::RemoteError;
use std::sync::Arc;
use thiserror::Error;
use vm_resource::CanResolveTo;
use vm_resource::kind::RamControlHandleKind;

/// State of a range of dynamic RAM blocks.
#[derive(Debug, Copy, Clone, PartialEq, Eq, MeshPayload)]
pub enum RamState {
    /// Every block is plugged.
    Plugged,
    /// Every block is unplugged.
    Unplugged,
    /// The range contains both plugged and unplugged blocks.
    Mixed,
}

/// Failure to change or query dynamic RAM.
#[derive(Debug, Error, MeshPayload)]
pub enum RamError {
    /// The request is outside the window, empty, or misaligned.
    #[error("invalid dynamic RAM range")]
    InvalidRange,
    /// At least one block is not in the required state.
    #[error("dynamic RAM block has the wrong state")]
    WrongState,
    /// A block is locked or already being changed.
    #[error("dynamic RAM is busy")]
    Busy,
    /// The memory service or backing operation failed.
    #[error("dynamic RAM operation failed")]
    Failed(#[source] RemoteError),
}

impl CanResolveTo<ResolvedRamControl> for RamControlHandleKind {
    type Input<'a> = RamControlInput;
}

/// Device endpoint for applying a dynamic-memory target in bytes.
pub struct RamControlInput {
    /// Acknowledges target acceptance, not guest convergence.
    pub target: mesh::Sender<RamTargetRequest>,
}

/// Target control and lifecycle messages handled by a dynamic-memory device.
#[derive(MeshPayload)]
pub enum RamTargetRequest {
    /// Changes the dynamic target in bytes.
    Set(mesh::rpc::FailableRpc<u64, ()>),
    /// Samples target and backing state.
    Query(mesh::rpc::FailableRpc<(), RamTargetState>),
    /// Synchronizes the count after system reset, with guest execution stopped.
    /// Does not change the target or recover a terminal backing failure.
    Reset(mesh::rpc::FailableRpc<u64, ()>),
    /// Invalidates this window after an owner-wide terminal failure.
    Failed(String),
}

/// Dynamic target and completed backing state.
#[derive(MeshPayload)]
pub struct RamTargetState {
    /// Host-accepted dynamic target in bytes.
    pub requested_size: u64,
    /// Completed plugged byte count.
    pub plugged_size: u64,
}

/// Runtime result of resolving a dynamic RAM resource.
pub struct ResolvedRamControl {
    /// Control of the placed RAM window.
    pub control: Arc<dyn RamControl>,
    /// Maximum plugged bytes, excluding any address-placement padding.
    pub max_plugged_size: u64,
    /// ACPI proximity domain, if the platform exposes one for this RAM.
    pub proximity_domain: Option<u32>,
}

/// Controls one RAM window whose state and lifetime are owned by the backing.
///
/// Implementations serialize transitions. Successful unplug closes new lock
/// and cache admission, drains admitted cached readers, and reclaims backing
/// before returning. BUSY leaves block state and contents unchanged and restores
/// lock admission. Irrecoverable partial failures return [`RamError::Failed`].
///
/// Dropping a transition future must not release backing under live references
/// or leave admission temporarily closed without completing or failing the
/// transition. Callers that accept a guest request must finish the transition
/// and publish its response before observing cancellation.
///
/// A device may maintain its plugged count from successful transitions.
/// External changes such as system reset must quiesce the device and
/// synchronize its count before guest execution resumes.
#[async_trait::async_trait]
pub trait RamControl: inspect::Inspect + Send + Sync {
    /// The fixed guest-physical base.
    fn base(&self) -> u64;

    /// The fixed capacity in bytes.
    fn size(&self) -> u64;

    /// The plug/unplug granularity in bytes.
    fn block_size(&self) -> u64;

    /// Plugs a byte range.
    async fn plug(&self, address: u64, len: u64) -> Result<(), RamError>;

    /// Unplugs a byte range without waiting for long-lived page locks.
    async fn unplug(&self, address: u64, len: u64) -> Result<(), RamError>;

    /// Unplugs the entire window, or returns busy if any block is locked.
    async fn unplug_all(&self) -> Result<(), RamError>;

    /// Queries block state.
    async fn state(&self, address: u64, len: u64) -> Result<RamState, RamError>;

    /// Queries the actual plugged byte count.
    async fn plugged_size(&self) -> Result<u64, RamError>;
}

/// Ordinary RAM and growth capacity belonging to one guest NUMA node.
#[derive(Clone, MeshPayload)]
pub struct RamNode {
    /// Guest NUMA node index.
    pub node: u32,
    /// Startup bytes, also the minimum total target.
    pub startup_size: u64,
    /// Maximum total plugged bytes.
    pub maximum_size: u64,
    /// Minimum backing transition granularity, including hugepage alignment.
    pub block_size: u64,
    /// Firmware-enumerated startup RAM.
    pub boot_ranges: Vec<memory_range::MemoryRange>,
    /// Reserved address space for fresh hot-adds.
    pub growth_range: Option<memory_range::MemoryRange>,
}

/// Target requests for a VM-wide controller. All byte counts are node totals.
#[derive(MeshPayload)]
pub enum RamNodeTargetRequest {
    /// Accepts a total target for a guest node.
    Set(mesh::rpc::FailableRpc<(u32, u64), ()>),
    /// Queries one node's total target and completed plugged size.
    Query(mesh::rpc::FailableRpc<u32, RamTargetState>),
    /// Synchronizes one node after a successful backing reset with guest execution stopped.
    Reset(mesh::rpc::FailableRpc<(u32, u64), ()>),
    /// Blocks the controller after an incomplete backing reset, without clearing
    /// its ledger. A subsequent successful reset can recover the controller.
    ResetIncomplete(mesh::rpc::FailableRpc<(), ()>),
    /// Reports an owner-wide terminal failure.
    Failed(String),
}

/// Per-resolution target endpoint for a VM-wide RAM controller.
pub struct RamGroupControlInput {
    /// Management endpoint, independent of channel open/close.
    pub target: mesh::Sender<RamNodeTargetRequest>,
}

/// Runtime ordinary-RAM control and topology for a VM-wide device.
pub struct ResolvedRamGroupControl {
    /// The nodes controlled by this device.
    pub nodes: Vec<RamNode>,
    /// Backing transitions shared with other RAM mechanisms.
    pub control: Arc<dyn RamRangeControl>,
    /// Common transition alignment; individual nodes may require larger blocks.
    pub block_size: u64,
}

impl CanResolveTo<ResolvedRamGroupControl> for vm_resource::kind::RamGroupControlHandleKind {
    type Input<'a> = RamGroupControlInput;
}

/// Backing-owner transitions for ordinary RAM, including startup GPAs.
///
/// The caller must validate ownership and guest relinquishment before unplug.
/// The pin, cache retirement, failure, and cancellation contracts of
/// [`RamControl`] apply equally here.
#[async_trait::async_trait]
pub trait RamRangeControl: inspect::Inspect + Send + Sync {
    /// Makes an unplugged range available before it is returned to the guest.
    async fn plug(&self, address: u64, len: u64) -> Result<(), RamError>;
    /// Reclaims a relinquished range, or leaves it unchanged on busy.
    async fn unplug(&self, address: u64, len: u64) -> Result<(), RamError>;
    /// Queries the logical state of a range.
    async fn state(&self, address: u64, len: u64) -> Result<RamState, RamError>;
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Mesh worker definitions for the VM worker.

use crate::config::Config;
use crate::rpc::VmRpc;
use hypervisor_resources::HypervisorKind;
use mesh::MeshPayload;
use mesh::payload::Protobuf;
use mesh::payload::message::ProtobufMessage;
use mesh_worker::WorkerId;
use state_unit::SavedStateUnit;
use vm_resource::Resource;
use vmcore::save_restore::SavedStateRoot;
use vmm_core_defs::HaltReason;

/// File descriptor (Unix) or section handle (Windows) for file-backed guest RAM.
pub type SharedMemoryFd = sparse_mmap::Mappable;

pub const VM_WORKER: WorkerId<VmWorkerParameters> = WorkerId::new("VmWorker");

/// Whether a VM restored from saved state is the VM that was saved, or a
/// clone of it.
#[derive(MeshPayload, Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreKind {
    /// The same VM that was saved, continuing where it left off.
    SameVm,
    /// A new copy of the saved VM.
    Clone,
}

/// Parameters for restoring the VM from saved state.
#[derive(MeshPayload)]
pub struct RestoreParameters {
    /// The saved state to restore.
    pub saved_state: ProtobufMessage,
    /// Whether the restored VM is the saved VM or a clone of it.
    pub kind: RestoreKind,
}

/// How the VM worker sources guest RAM.
#[derive(MeshPayload)]
pub enum GuestRamSource {
    /// Map this file-backed object as guest RAM. Used for CreateVM with a
    /// backing file, and for restoring a snapshot in place.
    MapShared(SharedMemoryFd),
    /// Map this file-backed object as guest RAM privately copy-on-write, so
    /// the guest's writes stay in the VM worker's process and never reach the
    /// file. Used for restoring a snapshot without modifying it.
    ///
    /// Pages that the guest hasn't written are read from the file, so the
    /// file must not change while the VM runs.
    MapPrivate(SharedMemoryFd),
}

/// Complete event written before a restored VM can execute.
pub const RESTORE_READY_EVENT_V1: &[u8] = b"OPENVMM_RESTORE_READY_V1\n";

/// Exact snapshot-generation handles retained for a restored VM's lifetime.
#[derive(MeshPayload)]
pub struct SnapshotRestoreGuards {
    /// Open snapshot directory used for relative artifact access and resume claims.
    pub directory: std::fs::File,
    /// Open manifest artifact.
    pub manifest: std::fs::File,
    /// Open saved-state artifact.
    pub state: std::fs::File,
    /// Open memory artifact backing the copy-on-write section.
    pub memory: std::fs::File,
}

/// Complete saved state consumed by the VM worker.
#[derive(Protobuf, SavedStateRoot)]
#[mesh(package = "openvmm")]
pub struct SavedState {
    #[mesh(1)]
    pub units: Vec<SavedStateUnit>,
    /// Complete state-unit inventory, including units with no mutable state.
    #[mesh(2)]
    pub inventory: Vec<String>,
}

/// Launch parameters for the VM worker.
#[derive(MeshPayload)]
pub struct VmWorkerParameters {
    /// The hypervisor to use.
    pub hypervisor: Resource<HypervisorKind>,
    /// The initial configuration.
    pub cfg: Config,
    /// Restore the VM from saved state instead of booting it, if set.
    pub restore: Option<RestoreParameters>,
    /// How guest RAM is sourced. When `None`, fresh memory is allocated
    /// according to `cfg`.
    pub guest_ram: Option<GuestRamSource>,
    /// Snapshot generation handles that must outlive the restored VM.
    pub snapshot_restore_guards: Option<SnapshotRestoreGuards>,
    /// Deferred microVM PMIO requests awaiting an exact post-OUT boundary.
    pub snapshot_boundary_requests:
        Option<mesh::Receiver<chipset_resources::microvm::MicrovmSnapshotBoundaryRequest>>,
    /// Notifies the controller after the worker establishes the boundary.
    pub snapshot_ready:
        Option<mesh::Sender<chipset_resources::microvm::MicrovmSnapshotScratchPolicy>>,
    /// Whether this cold boot can publish a microVM snapshot.
    pub snapshot_capture_enabled: bool,
    /// Host downtime to apply before starting a restored VM.
    pub restore_downtime: Option<std::time::Duration>,
    /// Saved effective TSC frequency required by restore.
    pub restore_tsc_frequency_hz: Option<u64>,
    /// Saved local APIC timer frequency required by restore.
    pub restore_apic_frequency_hz: Option<u64>,
    /// Saved canonical CPU contract required by restore.
    pub restore_cpu_contract: Option<Vec<u8>>,
    /// Single-use process-local sink for the restore readiness event.
    pub restore_ready_sink: Option<std::fs::File>,
    /// Timeout for the microVM post-restore input gate, when required.
    pub restore_gate_timeout: Option<std::time::Duration>,
    /// Explicit restore-time activation target. MSHV instantiates and binds
    /// only VPs `0..N-1`; other backends instantiate the full VP capacity.
    pub restore_vp_count: Option<u32>,
    /// The VM RPC channel.
    pub rpc: mesh::Receiver<VmRpc>,
    /// The notification channel.
    pub notify: mesh::Sender<HaltReason>,
}

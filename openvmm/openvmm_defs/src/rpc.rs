// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! RPC types for communicating with the VM worker.

use crate::config::DeviceVtl;
use guid::Guid;
use mesh::CancelContext;
use mesh::MeshPayload;
use mesh::error::RemoteError;
use mesh::payload::message::ProtobufMessage;
use mesh::rpc::FailableRpc;
use mesh::rpc::Rpc;
use std::fs::File;
use vm_resource::Resource;
use vm_resource::kind::PciDeviceHandleKind;
use vm_resource::kind::VmbusDeviceHandleKind;

#[derive(MeshPayload)]
pub enum VmRpc {
    Save(FailableRpc<(), ProtobufMessage>),
    /// Quiesce the VM and return saved state while leaving it stopped.
    ///
    /// The quiesce has no deadline: the process that drives the VM bounds the
    /// capture.
    QuiesceForSnapshot(Rpc<(), Result<SnapshotSaveResponse, SnapshotQuiesceError>>),
    /// Resume a VM after a snapshot failure that followed a complete quiesce,
    /// before commit.
    ResumeAfterFailedSnapshot(FailableRpc<(), ()>),
    /// Release a post-OUT boundary without starting a snapshot transaction.
    ReleaseSnapshotBoundary(FailableRpc<(), ()>),
    Resume(FailableRpc<(), bool>),
    /// Pause the VM, returning whether it was running.
    ///
    /// Fails if a state unit does not stop; the worker then tears the VM
    /// down, since that unit can never start again.
    Pause(FailableRpc<(), bool>),
    ClearHalt(Rpc<(), bool>),
    Reset(FailableRpc<(), ()>),
    /// Sets a NUMA node's total RAM target in bytes, including startup RAM.
    /// Success acknowledges acceptance, not guest convergence.
    ResizeRam(FailableRpc<(u32, u64), ()>),
    /// Queries per-node configured, requested and actually plugged RAM.
    QueryMemory(FailableRpc<(), Vec<NodeMemoryState>>),
    Nmi(Rpc<u32, ()>),
    AddVmbusDevice(FailableRpc<(DeviceVtl, Resource<VmbusDeviceHandleKind>), ()>),
    ConnectHvsock(FailableRpc<(CancelContext, Guid, DeviceVtl), unix_socket::UnixStream>),
    AddHvsockListener(FailableRpc<(DeviceVtl, Guid, unix_socket::UnixListener), ()>),
    RemoveHvsockListener(FailableRpc<(DeviceVtl, Guid), ()>),
    PulseSaveRestore(Rpc<(), Result<(), PulseSaveRestoreError>>),
    StartReloadIgvm(FailableRpc<File, ()>),
    CompleteReloadIgvm(FailableRpc<bool, ()>),
    ReadMemory(FailableRpc<(u64, usize), Vec<u8>>),
    WriteMemory(FailableRpc<(u64, Vec<u8>), ()>),
    /// Updates the command line parameters that will be passed to the boot shim
    /// on the *next* VM load. This will replace the existing command line parameters.
    UpdateCliParams(FailableRpc<String, ()>),
    /// Hot-add a PCIe device to a named port at runtime.
    /// Tuple is (port_name, device_resource).
    AddPcieDevice(FailableRpc<(String, Resource<PciDeviceHandleKind>), ()>),
    /// Hot-remove a PCIe device from a named port at runtime.
    RemovePcieDevice(FailableRpc<String, ()>),
    /// Request orderly ACPI ejection and wait for host cleanup.
    ///
    /// The guest eject command is ignored until the host requests eject.
    EjectPcieDevice(FailableRpc<(String, std::time::Duration), ()>),
    /// Hot-add a VPCI device to VTL0 at runtime with the supplied instance ID.
    AddVpciDevice(FailableRpc<(Guid, Resource<PciDeviceHandleKind>), ()>),
    /// Hot-remove a dynamically added VPCI device by instance ID.
    RemoveVpciDevice(FailableRpc<Guid, ()>),
    /// Dump VM state (VP registers + memory) to a `.vmrs` file.
    ///
    /// The worker pauses the VM internally, collects state, and restores
    /// the prior running state afterward. The caller provides an open file
    /// handle to write to (typically a temporary file that gets renamed
    /// into place on success).
    DumpState(FailableRpc<File, ()>),
    /// Force removal from an ACPI PCIe port after orderly eject times out.
    ///
    /// Only endpoints that opt in can be removed this way. The guest may
    /// retain stale device state. The slot can be reused after host cleanup.
    ForceRemovePcieDevice(FailableRpc<String, ()>),
}

#[derive(Debug, MeshPayload)]
pub struct NodeMemoryState {
    pub node: u32,
    pub startup_bytes: u64,
    pub maximum_bytes: u64,
    pub requested_bytes: u64,
    pub plugged_bytes: u64,
}

/// State returned after a successful snapshot quiesce.
#[derive(Debug, MeshPayload)]
pub struct SnapshotSaveResponse {
    /// Encoded VM saved state.
    pub saved_state: ProtobufMessage,
    /// Complete state-unit inventory in stable registration order.
    pub state_unit_names: Vec<String>,
    /// Effective Linux direct command line loaded into the guest.
    pub effective_command_line: String,
    /// Effective guest TSC frequency.
    pub tsc_frequency_hz: u64,
    /// Effective local APIC timer frequency.
    pub apic_frequency_hz: u64,
    /// Host wall time at the stopped capture boundary.
    pub capture_wall_clock: mesh::payload::Timestamp,
    /// Canonical effective CPU compatibility contract.
    pub cpu_contract: Vec<u8>,
}

/// Failure classification for a snapshot quiesce/save operation.
#[derive(Debug, MeshPayload, thiserror::Error)]
pub enum SnapshotQuiesceError {
    /// The request was rejected before any state transition began.
    #[error("snapshot quiesce request was rejected")]
    Rejected(#[source] RemoteError),
    /// The VM quiesced completely; the controller may request rollback.
    #[error("snapshot failed after the VM quiesced")]
    RollbackSafe(#[source] RemoteError),
    /// A state unit did not stop, so the VM can neither roll back nor run
    /// again; the controller terminates the source.
    #[error("snapshot quiesce left the VM unable to run again")]
    Unrecoverable(#[source] RemoteError),
}

#[derive(Debug, MeshPayload, thiserror::Error)]
pub enum PulseSaveRestoreError {
    #[error("reset not supported")]
    ResetNotSupported,
    #[error("pulse save+restore failed")]
    Other(#[source] RemoteError),
    #[error("save and restore are unavailable for this machine profile")]
    UnsupportedMachineProfile,
}

impl From<anyhow::Error> for PulseSaveRestoreError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(RemoteError::new(err))
    }
}

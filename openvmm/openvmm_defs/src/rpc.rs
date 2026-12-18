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
    Resume(Rpc<(), bool>),
    Pause(Rpc<(), bool>),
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
    /// Admit the specified processor identities.
    AddProcessors(FailableRpc<Vec<u32>, ProcessorState>),
    /// Request removal of the specified processors; guest ejection may remain pending.
    RemoveProcessors(FailableRpc<Vec<u32>, ProcessorState>),
    /// Query guest presence and pending host/guest removal completion.
    GetProcessorState(FailableRpc<(), ProcessorState>),
}

#[derive(Debug, MeshPayload)]
pub struct NodeMemoryState {
    pub node: u32,
    pub startup_bytes: u64,
    pub maximum_bytes: u64,
    pub requested_bytes: u64,
    pub plugged_bytes: u64,
}

#[derive(Debug, MeshPayload, thiserror::Error)]
pub enum PulseSaveRestoreError {
    #[error("reset not supported")]
    ResetNotSupported,
    #[error("pulse save+restore failed")]
    Other(#[source] RemoteError),
}

impl From<anyhow::Error> for PulseSaveRestoreError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(RemoteError::new(err))
    }
}

/// VMM CPU presence and outstanding ejections, independent of guest online state.
#[derive(Debug, MeshPayload)]
pub struct ProcessorState {
    pub maximum: u32,
    pub requested: Vec<u32>,
    pub present: Vec<u32>,
    pub pending_removal: Vec<u32>,
    pub errors: Vec<(u32, String)>,
}

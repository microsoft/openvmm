// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! KVM implementation of the virt::generic interfaces.

#![cfg(all(target_os = "linux", guest_is_native))]
#![expect(missing_docs)]
// UNSAFETY: Calling KVM APIs and manually managing memory.
#![expect(unsafe_code)]
#![expect(clippy::undocumented_unsafe_blocks)]

mod arch;
mod gsi;
mod memory;

cfg_select! {
    guest_arch = "x86_64" => {
        mod snp;
        pub use snp::SnpError;
        use snp::SnpLaunchState;
    }
    _ => {}
}

pub use arch::Kvm;
pub use memory::MemoryError;

#[cfg(guest_arch = "x86_64")]
use anyhow::Context as _;
use guestmem::GuestMemory;
use inspect::Inspect;
use memory::KvmMemoryBackingMode;
use memory::KvmMemoryRangeState;
use memory_range::MemoryRange;
use parking_lot::Mutex;
use std::sync::Arc;
use thiserror::Error;
use virt::state::StateError;

/// Returns whether KVM is available on this machine.
pub fn is_available() -> Result<bool, KvmError> {
    match std::fs::metadata("/dev/kvm") {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(KvmError::AvailableCheck(err)),
    }
}

/// Returns whether KVM supports the nested-state ioctls on this machine.
#[cfg(guest_arch = "x86_64")]
pub fn is_nested_state_available() -> bool {
    let probe = || -> anyhow::Result<bool> {
        let kvm = kvm::Kvm::new().context("open KVM for nested-state probe")?;
        Ok(kvm
            .check_extension(kvm::KVM_CAP_NESTED_STATE)
            .context("query KVM_CAP_NESTED_STATE")?
            > 0)
    };
    match probe() {
        Ok(supported) => supported,
        Err(err) => {
            tracing::warn!(error = &*err, "KVM nested-state probe failed");
            false
        }
    }
}

use arch::KvmVpInner;
use std::sync::atomic::Ordering;
use virt::VpIndex;
use vmcore::vmtime::VmTimeAccess;

#[derive(Error, Debug)]
pub enum KvmError {
    #[error("operation not supported")]
    NotSupported,
    #[error("vtl2 is not supported on this hypervisor")]
    Vtl2NotSupported,
    #[error("isolation is not supported on this hypervisor")]
    IsolationNotSupported,
    #[error("kvm error")]
    Kvm(#[from] kvm::Error),
    #[error(transparent)]
    Memory(#[from] MemoryError),
    #[cfg(guest_arch = "x86_64")]
    #[error(transparent)]
    Snp(#[from] SnpError),
    #[error("failed to stat /dev/kvm")]
    AvailableCheck(#[source] std::io::Error),
    #[error(transparent)]
    State(#[from] Box<StateError<KvmError>>),
    #[error("invalid state while restoring: {0}")]
    InvalidState(&'static str),
    #[error("unsupported isolation configuration: {0}")]
    UnsupportedIsolationConfiguration(&'static str),
    #[error("misaligned gic base address")]
    Misaligned,
    #[error("host does not support GICv2 or GICv3")]
    NoGic,
    #[error("host does not support required cpu capabilities")]
    Capabilities(#[source] virt::PartitionCapabilitiesError),
    #[cfg(guest_arch = "aarch64")]
    #[error("failed to set MPIDR_EL1 for VP {vp_index}")]
    SetMpidr {
        vp_index: u32,
        #[source]
        err: kvm::Error,
    },
    #[cfg(guest_arch = "x86_64")]
    #[error("nested virtualization was requested but the host does not support it")]
    NestedVirtUnsupported,
    #[cfg(guest_arch = "x86_64")]
    #[error("restoring saved nested state is not supported; only reset is implemented")]
    NestedStateRestoreUnsupported,
    #[cfg(guest_arch = "x86_64")]
    #[error("unsupported CPU vendor")]
    UnsupportedCpuVendor,
    #[cfg(guest_arch = "x86_64")]
    #[error("failed to compute topology cpuid")]
    TopologyCpuid(#[source] virt::x86::topology::UnknownVendor),
    #[cfg(guest_arch = "x86_64")]
    #[error(transparent)]
    TimeAbi(#[from] virt::time_abi::TimeAbiError),
    #[cfg(guest_arch = "x86_64")]
    #[error("the time ABI does not support {0}")]
    TimeAbiUnsupported(&'static str),
    #[cfg(guest_arch = "x86_64")]
    #[error("a partition with Hyper-V enlightenments supports at most {max} VPs, not {vp_count}")]
    TooManyVps { vp_count: u32, max: u32 },
    #[cfg(guest_arch = "x86_64")]
    #[error(
        "the global interrupt flag (GIF) of VP {vp_index} is clear, which a save cannot hold: the guest ran CLGI and has not run STGI"
    )]
    GifClear { vp_index: u32 },
    #[cfg(guest_arch = "x86_64")]
    #[error(transparent)]
    Xsave(#[from] virt::x86::vp::XsaveError),
    #[cfg(guest_arch = "x86_64")]
    #[error(
        "VP {vp_index} is in system management mode (SMM) or has a system management interrupt (SMI) pending, which a save cannot hold: the guest has not finished handling an SMI"
    )]
    SmmState { vp_index: u32 },
    #[cfg(guest_arch = "x86_64")]
    #[error(
        "VP {vp_index} is in KVM MP state {mp_state}, which a save cannot hold (9 is the AP reset hold of an SEV-ES or SEV-SNP guest)"
    )]
    UnsupportedMpState { vp_index: u32, mp_state: u32 },
    #[cfg(guest_arch = "x86_64")]
    #[error(
        "VP {vp_index} cannot be halted: it holds a paravirtual kick that the guest sent it, which KVM clears only from Linux 6.15 on"
    )]
    PvKick { vp_index: u32 },
}

#[derive(Inspect)]
pub struct KvmPartition {
    #[inspect(flatten)]
    inner: Arc<KvmPartitionInner>,
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    synic_ports: Arc<virt::synic::SynicPorts<KvmPartitionInner>>,
    #[inspect(skip)]
    irqfd_state: Arc<gsi::KvmIrqFdState>,
}

#[derive(Inspect)]
struct KvmPartitionInner {
    #[inspect(skip)]
    kvm: kvm::Partition,
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    sev: Option<std::fs::File>,
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    snp_config: Option<snp::KvmSnpConfig>,
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    snp_launch_state: Mutex<SnpLaunchState>,
    memory: Mutex<KvmMemoryRangeState>,
    memory_backing_mode: KvmMemoryBackingMode,
    #[inspect(iter_by_index)]
    ram_ranges: Vec<MemoryRange>,
    hv1_enabled: bool,
    /// Whether KVM enforces the partition's Hyper-V CPUID
    /// (`KVM_CAP_HYPERV_ENFORCE_CPUID`), as for a partition in the time ABI's
    /// reference-time mode, and so serves only the Hyper-V MSRs and
    /// hypercalls that the CPUID grants.
    #[cfg(guest_arch = "x86_64")]
    hyperv_enforce_cpuid: bool,
    gm: GuestMemory,
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    bsp_cpuid: Vec<kvm::kvm_cpuid_entry2>,
    #[inspect(skip)]
    vps: Vec<KvmVpInner>,
    #[inspect(skip)]
    gsi_routing: Mutex<gsi::GsiRouting>,
    caps: virt::PartitionCapabilities,

    // This is used for debugging via Inspect
    #[cfg(guest_arch = "x86_64")]
    cpuid: virt::CpuidLeafSet,

    #[cfg(guest_arch = "x86_64")]
    reserved_vps_per_socket: u32,

    /// Whether the host allows advertising `MCG_CMCI_P` in the guest's
    /// `IA32_MCG_CAP` (required for KVM to expose the CMCI LVT register).
    #[cfg(guest_arch = "x86_64")]
    mce_cmci_supported: bool,

    /// Whether KVM runs on Intel's VMX, as on an Intel host, rather than on
    /// AMD's SVM. Only KVM's VMX code has `IA32_FEATURE_CONTROL`, so a VP has
    /// that MSR there alone, whatever vendor the guest's CPUID names.
    #[cfg(guest_arch = "x86_64")]
    host_vmx: bool,

    /// Whether KVM may run LAPIC timers on the VMX preemption timer, whose
    /// expiry it does not record while a VP is outside guest mode.
    #[cfg(guest_arch = "x86_64")]
    lapic_preemption_timer: bool,

    /// Whether every RAM slot is also registered in KVM's address space 1,
    /// which a VP uses while in SMM. A guest can send itself an SMI, and a VP
    /// that takes one saves its state at SMBASE, which is in RAM, through that
    /// address space: with no RAM there, KVM marks the whole VM dead.
    #[cfg(guest_arch = "x86_64")]
    smm_address_space: bool,

    /// The GIC device fd, kept alive for the VM lifetime.
    #[cfg(guest_arch = "aarch64")]
    #[inspect(skip)]
    _gic_device: kvm::Device,
    /// The ITS device fd, kept alive for the VM lifetime.
    #[cfg(guest_arch = "aarch64")]
    #[inspect(skip)]
    _its_device: Option<kvm::Device>,
    /// MSI controller configuration (v2m, ITS, or none).
    #[cfg(guest_arch = "aarch64")]
    #[inspect(skip)]
    gic_msi: vm_topology::processor::aarch64::GicMsiController,
    /// Total configured GIC interrupt count (SGIs + PPIs + SPIs).
    #[cfg(guest_arch = "aarch64")]
    gic_nr_irqs: u32,
    #[cfg(guest_arch = "x86_64")]
    synic_ports: virt::synic::SynicPortMap,
    /// The CPU profile state, for a partition built with a CPU profile
    /// configuration.
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    cpu_profile: Option<arch::KvmCpuProfile>,
    /// The NVX time ABI state, for a partition built with a time ABI
    /// configuration in its raw-TSC mode.
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    time_abi: Option<arch::KvmTimeAbi>,
    /// The time ABI's reference-time state, for a partition built with a time
    /// ABI configuration in its reference-time mode.
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    reference_time: Option<arch::KvmReferenceTime>,
}

// TODO: Chunk this up into smaller types.
#[derive(Debug, Error)]
enum KvmRunVpError {
    #[error("KVM internal error: {0:#x}")]
    InternalError(u32),
    #[error("invalid vp state")]
    InvalidVpState,
    #[error("failed to run VP")]
    Run(#[source] kvm::Error),
    #[error("unhandled system event type: {0:#x}")]
    UnhandledSystemEvent(u32),
    #[cfg(guest_arch = "x86_64")]
    #[error("unhandled KVM hypercall: nr={nr:#x}, flags={flags:#x}")]
    UnhandledHypercall { nr: u64, flags: u64 },
    #[cfg(guest_arch = "x86_64")]
    #[error(
        "SEV guest requested termination: ghcb_msr={ghcb_msr:#x} reason_set={reason_set:#x} reason={reason:#x}"
    )]
    SevTermination {
        ghcb_msr: u64,
        reason_set: u64,
        reason: u64,
    },
    #[cfg(guest_arch = "x86_64")]
    #[error("failed to inject an extint interrupt")]
    ExtintInterrupt(#[source] kvm::Error),
    #[cfg(guest_arch = "x86_64")]
    #[error("cannot inject an extint: the VP is not ready for interrupt injection")]
    ExtintNotInjectable,
    #[cfg(guest_arch = "x86_64")]
    #[error(transparent)]
    TimeAbi(virt::time_abi::TimeAbiError),
}

pub struct KvmProcessorBinder {
    partition: Arc<KvmPartitionInner>,
    vpindex: VpIndex,
    vmtime: VmTimeAccess,
}

impl KvmPartitionInner {
    #[cfg(guest_arch = "x86_64")]
    fn bsp(&self) -> &KvmVpInner {
        &self.vps[0]
    }

    fn vp(&self, vp_index: VpIndex) -> Option<&KvmVpInner> {
        self.vps.get(vp_index.index() as usize)
    }

    fn evaluate_vp(&self, vp_index: VpIndex) {
        let Some(vp) = self.vp(vp_index) else { return };
        vp.set_eval(true, Ordering::Relaxed);

        let vp_id = cfg_select! {
            guest_arch = "x86_64" => vp.vp_info().apic_id,
            guest_arch = "aarch64" => vp.vp_info().base.vp_index.index(),
        };
        self.kvm.vp(vp_id).force_exit();
    }
}

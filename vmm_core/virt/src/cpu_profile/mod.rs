// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The CPU profile of a partition.
//!
//! A CPU profile pins the CPU surface that the guest sees to one generation
//! of CPUs. The partition's effective CPUID is its profile completed with
//! OpenVMM's topology leaves, the APIC mode, and the hypervisor leaves of the
//! partition's time contract, and it satisfies the CPU time bits
//! (`time_bits`). Under an AMD profile, the partition also pins AMD's
//! configuration MSRs (`msr`). A host, backend, or snapshot that cannot meet
//! the profile fails with a stable
//! [`TimeAbiCode`](crate::time_abi::TimeAbiCode), and nothing falls back to
//! another CPU surface.

#[cfg(guest_arch = "x86_64")]
pub mod cpuid;
#[cfg(guest_arch = "x86_64")]
pub mod msr;
pub mod surface;
#[cfg(guest_arch = "x86_64")]
pub mod time_bits;

#[cfg(guest_arch = "x86_64")]
use crate::CpuidLeaf;
#[cfg(guest_arch = "x86_64")]
use crate::time_abi::TimeAbiError;

/// CPU profile configuration of a partition, set in
/// [`ProtoPartitionConfig::cpu_profile`](crate::ProtoPartitionConfig::cpu_profile).
///
/// A backend that receives it must program `cpuid` after every other CPUID
/// source, derive its processor features from `profile`, pin the MSRs that
/// the profile fixes, and implement [`CpuProfileBackend`]. A partition has
/// it exactly when it has a
/// [`TimeAbiConfig`](crate::time_abi::TimeAbiConfig).
#[cfg(guest_arch = "x86_64")]
#[derive(Debug, Clone)]
pub struct CpuProfileConfig {
    /// The complete CPUID of the partition, which the backend programs on
    /// every VP: the effective CPUID of the CPU profile (every leaf and
    /// subleaf of the profile, the topology leaves, and the hypervisor leaves
    /// of the partition's time contract). Bits it leaves unmasked are not the
    /// profile's: the runtime-owned bits, and the per-VP fields (the initial
    /// APIC ID in leaf 1, the x2APIC IDs in leaves 0xB and 0x1F, and the IDs
    /// in leaf 0x8000001E), which the backend sets for each VP.
    pub cpuid: std::sync::Arc<crate::CpuidLeafSet>,
    /// The partition's CPU profile, selected or restored before the partition
    /// is created: a pinned profile or a host profile, from which a backend
    /// derives its processor features. Only the partitions that use a host
    /// profile hold it.
    pub profile: cpu_profile::PartitionProfile,
}

/// CPU profile primitives of a backend partition, returned by
/// [`Partition::cpu_profile`](crate::Partition::cpu_profile) when the
/// partition was built with [`CpuProfileConfig`].
///
/// Every method is called with all VPs stopped. No method falls back to
/// another mechanism: a backend that cannot meet an obligation returns the
/// failure code for that condition.
#[cfg(guest_arch = "x86_64")]
pub trait CpuProfileBackend: Send + Sync {
    /// Returns the CPUID that VP 0 observes for the leaves of
    /// [`CpuProfileConfig::cpuid`], or a superset, with VP 0's own APIC
    /// identity in the per-VP fields. Core compares it with the CPU
    /// profile's effective CPUID under its masks (`E_CPU_SURFACE`). Fails
    /// with `E_CPU_SURFACE`.
    ///
    /// A backend whose guests read the hypervisor's own values outside that
    /// table (MSHV, WHP) also returns VP 0's view at every entry the host's
    /// CPUID enumerates outside the profile's tables
    /// (`cpu_profile::unlisted_cpuid_candidates`), at subleaf 0 for a
    /// subleaf-independent entry. Core requires each to read zero
    /// (`E_CPU_UNLISTED`), so that no reserved entry exposes a host feature.
    ///
    /// Core calls it with all VPs stopped, before any VP runs and before any
    /// VP state is restored, on cold boot and restore. Core's first call to
    /// this method or to the time ABI's
    /// [`preflight`](crate::time_abi::reftime::ReferenceTimeBackend::preflight) comes before
    /// any VP runs, so a backend that can only read VP 0's live view reads it
    /// then and keeps it.
    fn effective_cpuid(&self) -> Result<Vec<CpuidLeaf>, TimeAbiError>;

    /// Returns the CPU surface the backend supports on this host, for the CPU
    /// profile's support check (`E_PROFILE_UNSUPPORTED`), which core runs at
    /// every cold boot and restore. It must be cheap: capability queries and
    /// the host's CPUID, never a probe partition. A backend that cannot report
    /// its surface returns `None`, which fails every boot with a CPU profile
    /// (`E_PROFILE_UNSUPPORTED`).
    fn supported_cpu_surface(&self) -> Result<Option<surface::SupportedCpuSurface>, TimeAbiError>;
}

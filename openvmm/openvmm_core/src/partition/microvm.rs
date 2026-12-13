// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hypervisor partition operations used by the microVM profile.

use super::ArchPartition;
use super::BasicPartitionStateAccess;
#[cfg(guest_arch = "x86_64")]
use virt::Partition;
use virt::PartitionAccessState;
use virt::PartitionMemoryMapper;

/// Backend partition operations required by the microVM lifecycle.
pub trait MicrovmPartition: Send + Sync {
    /// Returns the NVX time ABI primitives, if the partition was built with a
    /// time ABI configuration in its raw-TSC mode.
    #[cfg(guest_arch = "x86_64")]
    fn time_abi(&self) -> Option<&dyn virt::time_abi::TimeAbiBackend>;

    /// Returns the reference-time primitives, if the partition was built with
    /// a time ABI configuration in its reference-time mode.
    #[cfg(guest_arch = "x86_64")]
    fn reference_time(&self) -> Option<&dyn virt::time_abi::reftime::ReferenceTimeBackend>;

    /// Returns the CPU profile primitives, if the partition was built with a
    /// CPU profile configuration.
    #[cfg(guest_arch = "x86_64")]
    fn cpu_profile(&self) -> Option<&dyn virt::cpu_profile::CpuProfileBackend>;
}

impl<T> MicrovmPartition for T
where
    T: BasicPartitionStateAccess + ArchPartition + PartitionMemoryMapper + PartitionAccessState,
{
    #[cfg(guest_arch = "x86_64")]
    fn time_abi(&self) -> Option<&dyn virt::time_abi::TimeAbiBackend> {
        Partition::time_abi(self)
    }

    #[cfg(guest_arch = "x86_64")]
    fn reference_time(&self) -> Option<&dyn virt::time_abi::reftime::ReferenceTimeBackend> {
        Partition::reference_time(self)
    }

    #[cfg(guest_arch = "x86_64")]
    fn cpu_profile(&self) -> Option<&dyn virt::cpu_profile::CpuProfileBackend> {
        Partition::cpu_profile(self)
    }
}

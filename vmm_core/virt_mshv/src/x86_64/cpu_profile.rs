// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The CPU profile of an MSHV partition.
//!
//! A partition built with a [`CpuProfileConfig`], which has the time ABI too
//! ([`super::reftime`]), presents its CPU profile with these MSHV mechanisms:
//!
//! - CPUID intercept results present the configured CPUID verbatim: it is the
//!   CPU profile's complete effective CPUID, and the backend adds nothing to
//!   it. The per-VP topology leaves (the extended topology leaves and AMD's
//!   `0x8000001E`) are registered once per VP with that VP's APIC identity,
//!   which the hypervisor does not provide for these partitions. Entries the
//!   effective CPUID does not list show the hypervisor's own guest view,
//!   which reads zero there: the CPUID sweep hardware test checks it, and
//!   verification (`E_CPU_UNLISTED`) checks the ones the host enumerates at
//!   every boot and restore.
//! - The processor feature banks follow the CPU profile (see
//!   [`profile_features`](super::profile_features)), keep the invariant TSC,
//!   and hide the TSC-deadline timer, `IA32_TSC_ADJUST`, and APERF/MPERF.
//! - Under an AMD CPU profile, MSR-index intercepts route HWCR and DE_CFG,
//!   which OpenVMM serves with the profile's fixed values
//!   ([`AMD_CONFIG_MSRS`]); no AMD MSHV host has verified them yet.
//!
//! These semantics were verified on hypervisor builds 10.0.26100.30000 (bare
//! metal) and 10.0.26100.9444 (Azure nested), where they are identical.

use super::error_chain;
use crate::KernelError;
use crate::MshvPartition;
use crate::MshvPartitionInner;
use crate::MshvProcessor;
use crate::VcpuFdExt;
use cpu_profile::CpuProfile;
use cpu_profile::CpuVendor;
use cpu_profile::PartitionProfile;
use cpu_profile::hv_banks::HvFeatures;
use hvdef::HvInterceptAccessType;
use hvdef::HvMessage;
use hvdef::HvPartitionPropertyCode;
use hvdef::HvX64RegisterName;
use hvdef::hypercall::HV_INTERCEPT_ACCESS_MASK_READ_WRITE;
use hvdef::hypercall::HvRegisterAssoc;
use mshv_ioctls::VcpuFd;
use mshv_ioctls::VmFd;
use virt::CpuidLeaf;
use virt::CpuidLeafSet;
use virt::VpIndex;
use virt::cpu_profile::CpuProfileBackend;
use virt::cpu_profile::CpuProfileConfig;
use virt::cpu_profile::msr::AMD_CONFIG_MSRS;
use virt::cpu_profile::msr::amd_config_msr_read;
use virt::cpu_profile::msr::amd_config_msr_write;
use virt::cpu_profile::surface::SupportedCpuSurface;
use virt::time_abi::TimeAbiCode;
use virt::time_abi::TimeAbiError;
use virt::x86::MsrError;

/// Leaves read from VP 0 for the effective CPUID besides the programmed ones:
/// the maximum basic and extended leaves.
const EFFECTIVE_CPUID_MAX_LEAVES: [u32; 2] = [0, 0x8000_0000];

/// CPU profile state of an MSHV partition.
pub(crate) struct MshvCpuProfile {
    /// The partition's CPUID. Its partition-wide results are registered where
    /// VP 0's own view differs (see [`Self::register_cpuid`]), and its
    /// extended topology leaves for each VP when it is created.
    pub(super) cpuid: Vec<CpuidLeaf>,
    /// The effective CPUID: VP 0's view of the configured CPUID's leaves at
    /// reset, and of the host's entries outside the CPU profile's tables,
    /// read once before any VP runs. Later reads would fold in VP state (the
    /// hypervisor applies the VP's XCR0, XSS, and control registers), so the
    /// capture and the restore of one snapshot would disagree.
    effective_cpuid: std::sync::OnceLock<Vec<CpuidLeaf>>,
    /// The processor features the host partition offered at creation, for
    /// the supported CPU surface.
    host_features: HvFeatures,
    /// The CPU profile, whose unlisted candidates the host's CPUID gives.
    profile: PartitionProfile,
    /// Where the host's CPUID table comes from. After its first use, this
    /// holds only the drained channel, if any, which the partition frees when
    /// it drops.
    host_cpuid_source: parking_lot::Mutex<Option<HostCpuidSource>>,
    /// The host's CPUID table and the CPU profile's unlisted candidates in
    /// it, from [`Self::host_cpuid_source`] at first use.
    host_cpuid: std::sync::OnceLock<HostCpuid>,
    /// How long partition build took to start reading the host's CPUID, in
    /// microseconds.
    host_cpuid_spawn_us: u64,
}

/// The host's CPUID table, for the supported CPU surface and the unlisted
/// candidates.
pub(super) enum HostCpuidSource {
    /// Already read.
    Ready(HostCpuid),
    /// Being read on another thread, which sends the table with its unlisted
    /// candidates and how long it took, in microseconds. Every CPUID
    /// instruction in the root partition exits to the hypervisor, so this
    /// keeps the read off the start path: its first use comes after guest
    /// memory registration.
    Pending(std::sync::mpsc::Receiver<(HostCpuid, u64)>),
}

impl HostCpuidSource {
    /// Starts reading the host's CPUID table and finding `cpu_profile`'s
    /// unlisted candidates in it on another thread, or does both here if no
    /// thread can start.
    pub(super) fn spawn(cpu_profile: &PartitionProfile) -> Self {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let thread_profile = cpu_profile.clone();
        // The thread is detached, so it releases its own stack when it exits
        // instead of a join on the start path.
        let read = move || {
            let started = std::time::Instant::now();
            let host = HostCpuid::read(&thread_profile);
            let _ = sender.send((host, started.elapsed().as_micros() as u64));
        };
        match std::thread::Builder::new()
            .name("mshv-host-cpuid".into())
            .spawn(read)
        {
            Ok(_) => Self::Pending(receiver),
            Err(error) => {
                tracing::warn!(
                    error = &error as &dyn std::error::Error,
                    "cannot start a thread to read the host CPUID, reading it now"
                );
                Self::Ready(HostCpuid::read(cpu_profile))
            }
        }
    }
}

/// The host's CPUID table and the CPU profile's unlisted candidates in it.
pub(super) struct HostCpuid {
    table: Vec<cpu_profile::cpuid::CpuidEntry>,
    /// The entries the host's CPUID enumerates outside the CPU profile's
    /// tables (`cpu_profile::unlisted_cpuid_candidates`). The effective CPUID
    /// reports VP 0's view there, which core requires to be zero
    /// (`E_CPU_UNLISTED`).
    unlisted_candidates: Vec<(u32, Option<u32>)>,
    /// How long the other thread took to read the table and find the
    /// candidates, in microseconds, if it did.
    read_us: Option<u64>,
    /// How long the first use waited for them, in microseconds. The
    /// effective CPUID's log line reports both, so the first use logs
    /// nothing of its own: a separate event cost about 25 us on the start
    /// path.
    wait_us: u64,
}

impl HostCpuid {
    /// Finds `cpu_profile`'s unlisted candidates in `table`.
    fn new(cpu_profile: &CpuProfile, table: Vec<cpu_profile::cpuid::CpuidEntry>) -> Self {
        let unlisted_candidates = cpu_profile::unlisted_cpuid_candidates(cpu_profile, &table);
        Self {
            table,
            unlisted_candidates,
            read_us: None,
            wait_us: 0,
        }
    }

    /// Reads the host's CPUID table on this thread.
    fn read(cpu_profile: &CpuProfile) -> Self {
        Self::new(cpu_profile, super::profile_features::host_cpuid_table())
    }
}

impl MshvCpuProfile {
    pub(super) fn new(
        config: &CpuProfileConfig,
        cpuid: &CpuidLeafSet,
        host_features: HvFeatures,
        host_cpuid: HostCpuidSource,
        host_cpuid_spawn_us: u64,
    ) -> Self {
        Self {
            cpuid: cpuid.leaves().to_vec(),
            effective_cpuid: std::sync::OnceLock::new(),
            host_features,
            profile: config.profile.clone(),
            host_cpuid_source: parking_lot::Mutex::new(Some(host_cpuid)),
            host_cpuid: std::sync::OnceLock::new(),
            host_cpuid_spawn_us,
        }
    }

    /// The vendor of the CPU profile, whose MSRs the partition pins.
    pub(super) fn vendor(&self) -> CpuVendor {
        self.profile.cpu_vendor()
    }

    /// Registers the partition-wide results of the configured CPUID that VP 0's
    /// own view does not already present, once VP 0 exists and before any VP
    /// runs or the effective CPUID is read.
    ///
    /// Under the CPU profile's processor features the hypervisor's own view
    /// presents most of the profile, and every hypervisor-range leaf past the
    /// identity reads zero. A result it already presents would change nothing
    /// the guest reads but cost a hypercall (about 3.3 us on bare metal and
    /// 5 us nested), so one bulk read of VP 0's view at reset decides. The
    /// effective CPUID report reads every leaf back, and core checks it. If
    /// the bulk read fails, every result is registered. The extended topology
    /// leaves get per-VP results when each VP is created (see `create_vp`).
    pub(super) fn register_cpuid(
        &self,
        vmfd: &VmFd,
        bsp: &VcpuFd,
        cpuid: &CpuidLeafSet,
    ) -> Result<(), crate::Error> {
        let started = std::time::Instant::now();
        let leaves: Vec<&CpuidLeaf> = cpuid
            .leaves()
            .iter()
            .filter(|leaf| !is_per_vp_leaf(leaf.function))
            .collect();
        let entries: Vec<(u32, u32)> = leaves
            .iter()
            .map(|leaf| (leaf.function, leaf.index.unwrap_or(0)))
            .collect();
        let native = vp_cpuid_many(bsp, VpIndex::BSP.index(), &entries)
            .inspect_err(|error| {
                tracing::warn!(
                    error = error as &dyn std::error::Error,
                    "MSHV bulk CPUID read failed, registering every configured CPUID result"
                );
            })
            .ok();
        let read_us = started.elapsed().as_micros() as u64;
        let mut registered = 0;
        for (index, leaf) in leaves.iter().enumerate() {
            if native
                .as_ref()
                .is_some_and(|native| presents(leaf, native[index]))
            {
                continue;
            }
            super::register_cpuid_result(vmfd, leaf)?;
            registered += 1;
        }
        tracing::info!(
            leaves = cpuid.leaves().len(),
            per_vp_leaves = cpuid.leaves().len() - leaves.len(),
            native_leaves = leaves.len() - registered,
            registered_leaves = registered,
            host_cpuid_spawn_us = self.host_cpuid_spawn_us,
            read_us,
            elapsed_us = started.elapsed().as_micros() as u64,
            "registered MSHV CPUID results"
        );
        Ok(())
    }

    /// Returns the host's CPUID table and the unlisted candidates, waiting
    /// for the read that partition creation started if it is still running.
    pub(super) fn host_cpuid(&self) -> &HostCpuid {
        self.host_cpuid.get_or_init(|| {
            let started = std::time::Instant::now();
            let mut source = self.host_cpuid_source.lock();
            let (mut host, read_us) = match source.take() {
                Some(HostCpuidSource::Ready(host)) => (host, None),
                Some(HostCpuidSource::Pending(receiver)) => {
                    let received = receiver.recv();
                    // Freeing the channel can hand its memory back to the
                    // kernel, which took about 12 us on a bare-metal host,
                    // so the channel lives until the partition drops.
                    *source = Some(HostCpuidSource::Pending(receiver));
                    match received {
                        Ok((host, read_us)) => (host, Some(read_us)),
                        // The reading thread panicked.
                        Err(_) => (HostCpuid::read(&self.profile), None),
                    }
                }
                None => (HostCpuid::read(&self.profile), None),
            };
            drop(source);
            host.read_us = read_us;
            host.wait_us = started.elapsed().as_micros() as u64;
            host
        })
    }
}

/// Returns processor feature bank 1 for a time ABI partition: `supported`,
/// with the invariant TSC, and without the TSC-deadline timer,
/// `IA32_TSC_ADJUST`, or APERF/MPERF.
pub(super) fn processor_features1(
    supported: hvdef::HvX64PartitionProcessorFeatures1,
) -> hvdef::HvX64PartitionProcessorFeatures1 {
    supported
        .with_tsc_invariant_support(true)
        .with_tsc_deadline_tmr_support(false)
        .with_tsc_adjust_support(false)
        .with_a_count_m_count_support(false)
}

/// Returns the processor features of a time ABI partition with CPU profile
/// `profile` on a host whose partition offers `host`: the profile's, within
/// what the host offers, under the time ABI's policy (see
/// [`time_abi_features`](super::profile_features::time_abi_features)). Fails
/// with `E_PROFILE_UNSUPPORTED`.
pub(super) fn partition_features(
    profile: &CpuProfile,
    host: HvFeatures,
) -> Result<HvFeatures, TimeAbiError> {
    let features = super::profile_features::time_abi_features(profile, host)?;
    tracing::info!(
        cpu_profile = profile.id(),
        bank0 = features.banks[0],
        bank1 = features.banks[1],
        xsave = features.xsave,
        host_bank0 = host.banks[0],
        host_bank1 = host.banks[1],
        host_xsave = host.xsave,
        "MSHV processor features from the CPU profile"
    );
    Ok(features)
}

/// Applies `features` to the partition creation arguments, whose banks hold
/// the disabled features.
pub(super) fn with_features(
    mut args: mshv_bindings::mshv_create_partition_v2,
    features: HvFeatures,
) -> mshv_bindings::mshv_create_partition_v2 {
    args.pt_cpu_fbanks = [!features.banks[0], !features.banks[1]];
    args.pt_disabled_xsave = !features.xsave;
    args
}

/// Returns the MSRs that a partition with a CPU profile of `vendor` routes
/// to OpenVMM, which pins their values: under an AMD profile, AMD's
/// configuration MSRs ([`AMD_CONFIG_MSRS`]).
pub(super) fn profile_msrs(vendor: CpuVendor) -> Vec<u32> {
    match vendor {
        CpuVendor::Amd => AMD_CONFIG_MSRS.iter().map(|&(msr, _)| msr).collect(),
        CpuVendor::Intel => Vec::new(),
    }
}

/// Returns the MSR-index intercept that routes reads and writes of `msr` to
/// OpenVMM.
fn msr_index_intercept(msr: u32) -> mshv_bindings::mshv_install_intercept {
    mshv_bindings::mshv_install_intercept {
        access_type_mask: HV_INTERCEPT_ACCESS_MASK_READ_WRITE,
        intercept_type: mshv_bindings::hv_intercept_type_HV_INTERCEPT_TYPE_X64_MSR_INDEX,
        intercept_parameter: mshv_bindings::hv_intercept_parameters {
            as_uint64: u64::from(msr),
        },
    }
}

/// Installs MSR-index intercepts that route `msrs` to OpenVMM. Fails with
/// `E_IDENTITY_ROUTING`, naming the MSR whose intercept the hypervisor
/// refused.
fn install_msr_intercepts(vmfd: &VmFd, msrs: &[u32]) -> Result<(), TimeAbiError> {
    for &msr in msrs {
        vmfd.install_intercept(msr_index_intercept(msr))
            .map_err(|error| {
                TimeAbiError::new(
                    TimeAbiCode::IdentityRouting,
                    format!(
                        "cannot intercept MSR {msr:#x}: {}",
                        error_chain(&KernelError::from(error))
                    ),
                )
            })?;
    }
    Ok(())
}

/// Routes the MSRs that a CPU profile of `vendor` pins to OpenVMM
/// ([`profile_msrs`]). Fails with `E_IDENTITY_ROUTING`, naming the MSR whose
/// intercept the hypervisor refused.
pub(super) fn route_profile_msrs(vmfd: &VmFd, vendor: CpuVendor) -> Result<(), TimeAbiError> {
    install_msr_intercepts(vmfd, &profile_msrs(vendor))
}

/// Returns the CPUID table of a partition with a CPU profile: the configured
/// CPUID verbatim.
///
/// It is the CPU profile's complete effective CPUID (the profile's leaves,
/// OpenVMM's topology leaves and APIC mode, and the identity and explicit zero
/// leaves), so neither the worker's leaves nor the backend's own add a leaf or
/// a bit. The partition registers its results where VP 0's own view differs
/// ([`MshvCpuProfile::register_cpuid`]): under the time ABI's synthetic
/// processor features the hypervisor presents hypervisor leaves of its own,
/// `0x40000000` to `0x40000006`, which the identity and explicit zero leaves
/// replace, and under the profile's processor features it presents most of
/// the profile. The hypervisor's own values also show where a result's mask is
/// clear (each VP's APIC identity, the runtime XSAVE sizes) and where no
/// result applies: the reserved entries, which its guest view reads as zero.
pub(super) fn partition_cpuid(config: &CpuidLeafSet) -> CpuidLeafSet {
    CpuidLeafSet::new(config.leaves().to_vec())
}

/// Returns whether CPUID leaf `function` carries a field that differs per VP
/// and that the hypervisor does not provide for a time ABI partition: the
/// extended topology leaves `0xB` and `0x1F`, whose `EDX` is the VP's x2APIC
/// ID, and AMD's processor topology leaf `0x8000001E`, whose extended APIC,
/// compute unit, and node IDs are the VP's. The hypervisor does not
/// implement the extended topology leaves for these partitions and reads
/// that `EDX` as 0 on every VP, so each VP gets its own results; without
/// `0x8000001E`'s, a guest that takes its APIC ID from there would log
/// `APIC ID mismatch` on every AP. Leaf 1's initial APIC ID, the other
/// per-VP field, is the hypervisor's own.
pub(super) fn is_per_vp_leaf(function: u32) -> bool {
    matches!(function, 0xb | 0x1f | 0x8000_001e)
}

/// Returns `leaf` for the VP with APIC ID `apic_id` in a partition with
/// `reserved_vps_per_socket` APIC IDs per socket, its per-VP fields set as
/// `virt::x86::topology` sets the BSP's: the x2APIC ID in the extended
/// topology leaves' `EDX`, and in `0x8000001E` the extended APIC ID, the
/// compute unit ID within the socket, and the socket's node ID.
pub(super) fn with_vp_identity(
    leaf: &CpuidLeaf,
    apic_id: u32,
    reserved_vps_per_socket: u32,
) -> CpuidLeaf {
    let mut leaf = *leaf;
    if leaf.function == 0x8000_001e {
        let ebx = x86defs::cpuid::ProcessorTopologyDefinitionEbx::from(leaf.result[1]);
        let threads_per_compute_unit = u32::from(ebx.threads_per_compute_unit()) + 1;
        let reserved_vps_per_socket = reserved_vps_per_socket.max(1);
        leaf.result[0] = apic_id;
        leaf.result[1] = ebx
            .with_compute_unit_id(
                (apic_id % reserved_vps_per_socket / threads_per_compute_unit) as u8,
            )
            .into();
        leaf.result[2] = x86defs::cpuid::ProcessorTopologyDefinitionEcx::from(leaf.result[2])
            .with_node_id((apic_id / reserved_vps_per_socket) as u8)
            .into();
    } else {
        leaf.result[3] = apic_id;
    }
    let per_vp = virt::x86::topology::per_vp_cpuid_bits(leaf.function);
    for (mask, per_vp) in leaf.mask.iter_mut().zip(per_vp) {
        *mask |= per_vp;
    }
    leaf
}

/// An intercepted access to an MSR that OpenVMM serves.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(super) enum MsrAccess {
    Read,
    Write(u64),
}

/// How an intercepted MSR access completes.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(super) enum MsrOutcome {
    /// The read returns this value.
    Read(u64),
    /// The write takes effect.
    Written,
    /// The access raises #GP.
    Fault,
}

/// Serves an intercepted access to an MSR that a CPU profile of `vendor`
/// pins: under an AMD profile, AMD's configuration MSRs with their fixed
/// values. Returns `None` for every other MSR.
pub(super) fn serve_msr(
    vendor: CpuVendor,
    msr: u32,
    access: MsrAccess,
) -> Option<Result<MsrOutcome, MsrError>> {
    if vendor != CpuVendor::Amd {
        return None;
    }
    match access {
        MsrAccess::Read => amd_config_msr_read(msr).map(|value| Ok(MsrOutcome::Read(value))),
        MsrAccess::Write(value) => {
            amd_config_msr_write(msr, value).map(|r| r.map(|()| MsrOutcome::Written))
        }
    }
}

/// Serves an intercepted access of a partition whose CPU profile, if any, is
/// of `vendor`: the MSRs that the CPU profile pins ([`serve_msr`]). Every
/// other access raises #GP.
fn serve_intercepted_msr(
    vendor: Option<CpuVendor>,
    vp: VpIndex,
    msr: u32,
    access: MsrAccess,
) -> MsrOutcome {
    match vendor.and_then(|vendor| serve_msr(vendor, msr, access)) {
        Some(Ok(outcome)) => outcome,
        Some(Err(_)) => MsrOutcome::Fault,
        None => {
            // Only the pinned MSRs are intercepted, so this is a hypervisor
            // defect; the access still faults as an unknown MSR would.
            tracelimit::error_ratelimited!(
                vp = vp.index(),
                msr,
                "MSR intercept outside the CPU profile's pinned MSRs"
            );
            MsrOutcome::Fault
        }
    }
}

/// Returns the pending-event register value that raises #GP(0).
fn gp_fault_event() -> u128 {
    hvdef::HvX64PendingExceptionEvent::new()
        .with_event_pending(true)
        .with_event_type(hvdef::HV_X64_PENDING_EVENT_EXCEPTION)
        .with_vector(x86defs::Exception::GENERAL_PROTECTION_FAULT.0.into())
        .with_deliver_error_code(true)
        .with_error_code(0)
        .into()
}

impl MshvProcessor<'_> {
    /// Completes an intercepted access to an MSR that the CPU profile of
    /// `vendor` pins, or raises #GP.
    pub(super) fn handle_profile_msr_intercept(
        &mut self,
        vendor: Option<CpuVendor>,
        message: &HvMessage,
    ) {
        let info = message.as_message::<hvdef::HvX64MsrInterceptMessage>();
        let access = if info.header.intercept_access_type == HvInterceptAccessType::WRITE {
            MsrAccess::Write((info.rdx << 32) | (info.rax & 0xffff_ffff))
        } else {
            MsrAccess::Read
        };
        let outcome = serve_intercepted_msr(vendor, self.vpindex, info.msr_number, access);
        tracing::trace!(
            vp = self.vpindex.index(),
            msr = info.msr_number,
            ?access,
            ?outcome,
            "CPU profile MSR access"
        );
        let next_rip = info.header.rip + u64::from(info.header.instruction_len());
        match outcome {
            MsrOutcome::Read(value) => {
                let rp = self.runner.reg_page();
                rp.gp_registers[x86emu::Gp::RAX as usize] = value & 0xffff_ffff;
                rp.gp_registers[x86emu::Gp::RDX as usize] = value >> 32;
                rp.rip = next_rip;
                rp.dirty.set_general_purpose(true);
                rp.dirty.set_instruction_pointer(true);
            }
            MsrOutcome::Written => {
                let rp = self.runner.reg_page();
                rp.rip = next_rip;
                rp.dirty.set_instruction_pointer(true);
            }
            MsrOutcome::Fault => {
                // The faulting instruction does not retire, so RIP stays.
                self.runner
                    .vcpufd
                    .set_hvdef_regs(&[HvRegisterAssoc::from((
                        HvX64RegisterName::PendingEvent0,
                        gp_fault_event(),
                    ))])
                    .expect("failed to inject #GP for a pinned MSR access");
            }
        }
    }
}

/// Reads one CPUID leaf as VP 0 sees it.
pub(super) fn vp_cpuid(bsp: &VcpuFd, function: u32, index: u32) -> Result<[u32; 4], KernelError> {
    Ok(bsp.get_cpuid_values(function, index, 0, 0)?)
}

/// The most CPUID entries that one `HvCallGetVpCpuidValues` reads. Its input,
/// a header and one leaf description per entry, must fit in the page that the
/// kernel copies it to.
const CPUID_READS_PER_CALL: usize = 128;

/// The input of `HvCallGetVpCpuidValues` for up to [`CPUID_READS_PER_CALL`]
/// entries.
#[repr(C, packed)]
struct VpCpuidValuesInput {
    header: mshv_bindings::hv_input_get_vp_cpuid_values,
    leaves: [mshv_bindings::hv_cpuid_leaf_info; CPUID_READS_PER_CALL],
}

const _: () = assert!(size_of::<VpCpuidValuesInput>() <= 4096);

/// Reads CPUID `entries`, each a leaf and subleaf, as VP `vp_index` sees them
/// with the registered results applied, which is how
/// `VcpuFd::get_cpuid_values` reads one entry. `HvCallGetVpCpuidValues` is a
/// rep hypercall, so one call reads up to [`CPUID_READS_PER_CALL`] entries
/// instead of paying a hypercall per entry.
pub(super) fn vp_cpuid_many(
    vp: &VcpuFd,
    vp_index: u32,
    entries: &[(u32, u32)],
) -> Result<Vec<[u32; 4]>, KernelError> {
    use mshv_bindings::hv_cpuid_leaf_info;
    use mshv_bindings::hv_input_get_vp_cpuid_values;
    use mshv_bindings::hv_output_get_vp_cpuid_values;

    let mut input = VpCpuidValuesInput {
        header: hv_input_get_vp_cpuid_values {
            vp_index,
            ..Default::default()
        },
        leaves: [hv_cpuid_leaf_info::default(); CPUID_READS_PER_CALL],
    };
    // SAFETY: both fields of the flags union are the same 32 bits.
    unsafe {
        let flags = &mut input.header.flags.__bindgen_anon_1;
        flags.set_use_vp_xfem_xss(1);
        flags.set_apply_registered_values(1);
    }
    let mut output = [hv_output_get_vp_cpuid_values::default(); CPUID_READS_PER_CALL];
    let mut results = Vec::with_capacity(entries.len());
    let mut pending = entries;
    while !pending.is_empty() {
        let count = pending.len().min(CPUID_READS_PER_CALL);
        for (leaf, &(eax, ecx)) in input.leaves.iter_mut().zip(&pending[..count]) {
            *leaf = hv_cpuid_leaf_info {
                eax,
                ecx,
                xfem: 0,
                xss: 0,
            };
        }
        let mut args = mshv_bindings::mshv_root_hvcall {
            code: hvdef::HypercallCode::HvCallGetVpCpuidValues.0,
            reps: count as u16,
            in_sz: (size_of::<hv_input_get_vp_cpuid_values>()
                + count * size_of::<hv_cpuid_leaf_info>()) as u16,
            in_ptr: std::ptr::addr_of!(input) as u64,
            out_sz: (count * size_of::<hv_output_get_vp_cpuid_values>()) as u16,
            out_ptr: output.as_mut_ptr() as u64,
            ..Default::default()
        };
        vp.hvcall(&mut args)?;
        // A call that completes only some of its entries is continued with
        // the rest.
        let completed = usize::from(args.reps);
        if completed == 0 || completed > count {
            return Err(KernelError::Kernel(std::io::Error::from_raw_os_error(
                libc::EINTR,
            )));
        }
        // SAFETY: both fields of the output union are the same four
        // registers.
        results.extend(
            output[..completed]
                .iter()
                .map(|values| unsafe { values.as_uint32 }),
        );
        pending = &pending[completed..];
    }
    Ok(results)
}

impl MshvPartitionInner {
    /// Returns the CPU profile state (`E_REFTIME_UNSUPPORTED` for a partition
    /// built without a CPU profile).
    pub(super) fn cpu_profile_state(&self) -> Result<&MshvCpuProfile, TimeAbiError> {
        self.cpu_profile.as_ref().ok_or_else(|| {
            TimeAbiError::new(
                TimeAbiCode::ReftimeUnsupported,
                "the partition was built without a CPU profile",
            )
        })
    }

    /// Returns the effective CPUID, reading it from VP 0 the first time. The
    /// first read happens in preflight, before any VP runs, on both cold boot
    /// and restore, so it is VP 0's view at reset.
    pub(super) fn cpu_profile_effective_cpuid(&self) -> Result<&[CpuidLeaf], TimeAbiError> {
        let state = self.cpu_profile_state()?;
        if let Some(leaves) = state.effective_cpuid.get() {
            return Ok(leaves);
        }
        let bsp = self.time_abi_bsp(TimeAbiCode::CpuSurface)?;
        let started = std::time::Instant::now();
        // VP 0 reads, in the report's order: the maximum leaves, the configured
        // CPUID's leaves, and the entries outside the profile's tables where
        // the host's CPUID has any. Guests read the hypervisor's own values
        // wherever no result was registered (see `register_cpuid`) and at the
        // unlisted entries (at subleaf 0 for a subleaf-independent entry),
        // which core requires to read zero.
        let reads: Vec<(u32, Option<u32>)> = EFFECTIVE_CPUID_MAX_LEAVES
            .into_iter()
            .map(|function| (function, None))
            .chain(state.cpuid.iter().map(|leaf| (leaf.function, leaf.index)))
            .chain(state.host_cpuid().unlisted_candidates.iter().copied())
            .collect();
        let entries: Vec<(u32, u32)> = reads
            .iter()
            .map(|&(function, index)| (function, index.unwrap_or(0)))
            .collect();
        let (values, bulk) = vp0_cpuid_entries(bsp, &entries, TimeAbiCode::CpuSurface)?;
        let leaves: Vec<_> = reads
            .iter()
            .zip(values)
            .map(|(&(function, index), result)| {
                let leaf = CpuidLeaf::new(function, result);
                match index {
                    Some(index) => leaf.indexed(index),
                    None => leaf,
                }
            })
            .collect();
        let host = state.host_cpuid();
        tracing::info!(
            leaves = leaves.len(),
            reads = entries.len(),
            bulk,
            unlisted_candidates = host.unlisted_candidates.len(),
            host_cpuid_entries = host.table.len(),
            host_cpuid_read_us = host.read_us,
            host_cpuid_wait_us = host.wait_us,
            elapsed_us = started.elapsed().as_micros() as u64,
            "MSHV effective CPUID read"
        );
        // A concurrent first read stores identical values.
        let _ = state
            .effective_cpuid
            .set(CpuidLeafSet::new(leaves).into_leaves());
        Ok(state.effective_cpuid.get().expect("set above"))
    }
}

/// Reads CPUID `entries` of VP 0 in one bulk call ([`vp_cpuid_many`]),
/// falling back to one read per entry, with a warning, if the bulk call
/// fails. Returns the values and whether the bulk call served them; a read
/// that fails fails with `code`.
pub(super) fn vp0_cpuid_entries(
    bsp: &VcpuFd,
    entries: &[(u32, u32)],
    code: TimeAbiCode,
) -> Result<(Vec<[u32; 4]>, bool), TimeAbiError> {
    match vp_cpuid_many(bsp, VpIndex::BSP.index(), entries) {
        Ok(values) => Ok((values, true)),
        Err(error) => {
            tracing::warn!(
                error = &error as &dyn std::error::Error,
                "MSHV bulk CPUID read failed, reading one entry per call"
            );
            let values = entries
                .iter()
                .map(|&(function, index)| {
                    vp_cpuid(bsp, function, index).map_err(|error| {
                        TimeAbiError::new(
                            code,
                            format!(
                                "cannot read CPUID {function:#x}/{index:#x} of VP 0: {}",
                                error_chain(&error)
                            ),
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((values, false))
        }
    }
}

/// Returns whether VP 0's `actual` result agrees with `leaf` under its mask.
pub(super) fn presents(leaf: &CpuidLeaf, actual: [u32; 4]) -> bool {
    let mut expected = actual;
    leaf.apply(&mut expected);
    actual == expected
}

impl CpuProfileBackend for MshvPartition {
    fn effective_cpuid(&self) -> Result<Vec<CpuidLeaf>, TimeAbiError> {
        Ok(self.inner.cpu_profile_effective_cpuid()?.to_vec())
    }

    fn supported_cpu_surface(&self) -> Result<Option<SupportedCpuSurface>, TimeAbiError> {
        let started = std::time::Instant::now();
        let state = self.inner.cpu_profile_state()?;
        let width = self
            .inner
            .vmfd
            .get_partition_property(HvPartitionPropertyCode::PhysicalAddressWidth.0)
            .map_err(|error| {
                TimeAbiError::new(
                    TimeAbiCode::ProfileUnsupported,
                    format!(
                        "cannot read the PhysicalAddressWidth partition property: {}",
                        error_chain(&KernelError::from(error))
                    ),
                )
            })?;
        let surface = super::profile_features::supported_cpu_surface(
            state.host_cpuid().table.clone(),
            state.host_features,
            width as u8,
        );
        tracing::info!(
            leaves = surface.cpuid.len(),
            physical_address_width = surface.physical_address_width,
            elapsed_us = started.elapsed().as_micros() as u64,
            "MSHV supported CPU surface"
        );
        Ok(Some(surface))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const VP_COUNT: u32 = 8;

    /// Returns the time ABI's CPUID of a VM with `vp_count` VPs: the CPU time
    /// bits and the identity leaves, which every effective CPUID holds.
    fn time_abi_cpuid(vp_count: u32) -> CpuidLeafSet {
        let mut leaves = virt::cpu_profile::time_bits::time_bits_cpuid_leaves(true);
        leaves.extend(virt::time_abi::reftime::hypervisor_cpuid_leaves(vp_count));
        CpuidLeafSet::new(leaves)
    }

    /// Returns a partition's CPU profile state with the configured CPUID of
    /// `config`, on a host whose CPUID table is `host`.
    fn profile_state(config: &CpuProfileConfig, host: HostCpuidSource) -> MshvCpuProfile {
        MshvCpuProfile::new(
            config,
            &partition_cpuid(&config.cpuid),
            super::super::profile_features::legacy_features(),
            host,
            0,
        )
    }

    #[test]
    fn profile_msrs_are_the_amd_config_msrs_under_an_amd_profile() {
        assert_eq!(profile_msrs(CpuVendor::Intel), [0_u32; 0]);
        assert_eq!(profile_msrs(CpuVendor::Amd), [0xc001_0015, 0xc001_1029]);
    }

    /// A time ABI partition intercepts only the MSRs that its CPU profile
    /// pins: under an AMD profile, OpenVMM serves HWCR and DE_CFG with the
    /// profile's fixed values, and an intercept of any other MSR raises #GP.
    #[test]
    fn intercepts_serve_only_the_pinned_msrs() {
        let serve =
            |vendor, msr, access| serve_intercepted_msr(vendor, VpIndex::new(2), msr, access);
        let amd = Some(CpuVendor::Amd);
        assert_eq!(
            serve(amd, 0xc001_0015, MsrAccess::Read),
            MsrOutcome::Read(1 << 24)
        );
        assert_eq!(
            serve(amd, 0xc001_1029, MsrAccess::Read),
            MsrOutcome::Read(1 << 1)
        );
        assert_eq!(
            serve(amd, 0xc001_0015, MsrAccess::Write(1 << 24)),
            MsrOutcome::Written
        );
        assert_eq!(
            serve(amd, 0xc001_0015, MsrAccess::Write(1 << 24 | 1 << 30)),
            MsrOutcome::Fault
        );
        assert_eq!(
            serve(amd, 0xc001_1029, MsrAccess::Write(0)),
            MsrOutcome::Fault
        );
        for msr in [0x4000_0002, 0x4000_0022, 0x10] {
            assert_eq!(
                serve(amd, msr, MsrAccess::Read),
                MsrOutcome::Fault,
                "{msr:#x}"
            );
        }
        // An Intel profile does not route them, so an intercept faults.
        for vendor in [Some(CpuVendor::Intel), None] {
            assert_eq!(
                serve(vendor, 0xc001_0015, MsrAccess::Read),
                MsrOutcome::Fault
            );
        }
    }

    #[test]
    fn msr_index_intercepts_route_reads_and_writes() {
        for msr in profile_msrs(CpuVendor::Amd) {
            let intercept = msr_index_intercept(msr);
            assert_eq!(
                intercept.access_type_mask,
                HV_INTERCEPT_ACCESS_MASK_READ_WRITE
            );
            assert_eq!(
                intercept.intercept_type,
                mshv_bindings::hv_intercept_type_HV_INTERCEPT_TYPE_X64_MSR_INDEX
            );
            // SAFETY: `msr_index_intercept` writes the union through
            // `as_uint64`, so all eight bytes are initialized.
            let parameter = unsafe { intercept.intercept_parameter.as_uint64 };
            assert_eq!(parameter, u64::from(msr));
        }
    }

    #[test]
    fn gp_fault_event_raises_gp_with_error_code_zero() {
        let event = hvdef::HvX64PendingExceptionEvent::from(gp_fault_event());
        assert!(event.event_pending());
        assert_eq!(event.event_type(), hvdef::HV_X64_PENDING_EVENT_EXCEPTION);
        assert_eq!(event.vector(), 13);
        assert!(event.deliver_error_code());
        assert_eq!(event.error_code(), 0);
    }

    #[test]
    fn partition_cpuid_is_the_time_abi_cpuid_verbatim() {
        let config = time_abi_cpuid(VP_COUNT);
        let cpuid = partition_cpuid(&config);
        let leaves = |set: &CpuidLeafSet| -> Vec<_> {
            set.leaves()
                .iter()
                .map(|leaf| (leaf.function, leaf.index, leaf.result, leaf.mask))
                .collect()
        };
        assert_eq!(leaves(&cpuid), leaves(&config));

        assert_eq!(cpuid.result(0x4000_0081, 0, &[0; 4]), [0; 4]);
        let mut lookup = |leaf, subleaf| cpuid.result(leaf, subleaf, &[0; 4]);
        virt::time_abi::reftime::check_identity(&mut lookup, VP_COUNT).unwrap();

        // The time bits are the configured ones, and the bits the table does
        // not mask are left to the hypervisor.
        let [_, _, ecx, _] = cpuid.result(1, 0, &[!0; 4]);
        assert_eq!(ecx & (1 << 31), 1 << 31, "hypervisor present");
        assert_eq!(ecx & (1 << 24), 0, "TSC-deadline timer");
        assert_eq!(ecx & (1 << 15), 0, "PDCM");
        assert_eq!(cpuid.result(6, 0, &[!0; 4]), [4, 0, 0, 0]);
        assert_eq!(cpuid.result(0x15, 0, &[!0; 4]), [0; 4]);
        assert_eq!(cpuid.result(0x8000_0007, 0, &[!0; 4]), [0, 0, 0, 0x100]);
    }

    #[test]
    fn per_vp_topology_leaves_take_each_vp_apic_identity() {
        for function in [0xb, 0x1f, 0x8000_001e] {
            assert!(is_per_vp_leaf(function), "{function:#x}");
        }
        // Leaf 1's initial APIC ID is the hypervisor's own per-VP value.
        for function in [0, 1, 4, 0xd, 0x4000_0000, 0x8000_001d] {
            assert!(!is_per_vp_leaf(function), "{function:#x}");
        }
        let level = CpuidLeaf::new(0xb, [1, 2, 0x100, 0])
            .indexed(0)
            .masked([!0, !0, !0, 0]);
        let leaf = with_vp_identity(&level, 5, 8);
        assert_eq!(
            (leaf.function, leaf.index, leaf.result, leaf.mask),
            (0xb, Some(0), [1, 2, 0x100, 5], [!0; 4])
        );

        // AMD's processor topology, as the partition table holds it: the
        // threads per compute unit and the nodes per processor, with the
        // per-VP IDs unmasked. With SMT, APIC IDs 2 and 3 share compute unit
        // 1; APIC ID 13 is compute unit 2 of socket 1's node.
        let amd =
            CpuidLeaf::new(0x8000_001e, [0, 0x100, 0, 0]).masked([0, 0xffff_ff00, 0xffff_ff00, !0]);
        for (apic_id, expected) in [
            (0, [0, 0x100, 0, 0]),
            (3, [3, 0x101, 0, 0]),
            (13, [13, 0x102, 1, 0]),
        ] {
            let leaf = with_vp_identity(&amd, apic_id, 8);
            assert_eq!(leaf.result, expected, "APIC ID {apic_id}");
            assert_eq!(leaf.mask, [!0; 4], "APIC ID {apic_id}");
        }
    }

    #[test]
    fn the_effective_cpuid_reads_the_host_entries_outside_the_profile() {
        let profile = cpu_profile::pinned("intel.skylake-sp.v1").unwrap();
        let entry = cpu_profile::cpuid::CpuidEntry::new;
        let mut host: Vec<_> = profile
            .cpuid()
            .iter()
            .map(|listed| {
                let (leaf, subleaf) = listed.key();
                entry(leaf, subleaf, listed.values())
            })
            .collect();
        // A cache past the profile's terminator and leaves past its maxima.
        host.push(entry(4, Some(5), [0x121, 0, 0, 0]));
        host.push(entry(0x17, None, [1, 0, 0, 0]));
        host.push(entry(0x8000_0009, None, [1, 0, 0, 0]));
        // The VM's topology and the identity range are not candidates.
        host.push(entry(0xb, Some(2), [0, 0, 2, 0]));
        host.push(entry(0x4000_0000, None, [0x4000_000b, 0, 0, 0]));
        host.sort_by_key(cpu_profile::cpuid::CpuidEntry::key);
        let config = CpuProfileConfig {
            cpuid: Arc::new(time_abi_cpuid(VP_COUNT)),
            profile: PartitionProfile::pinned(profile.id()).unwrap(),
        };
        let state = profile_state(
            &config,
            HostCpuidSource::Ready(HostCpuid::new(&config.profile, host)),
        );
        assert_eq!(
            state.host_cpuid().unlisted_candidates,
            [(4, Some(5)), (0x17, None), (0x8000_0009, None)]
        );
    }

    #[test]
    fn the_host_cpuid_is_read_in_the_background() {
        let config = CpuProfileConfig {
            cpuid: Arc::new(time_abi_cpuid(VP_COUNT)),
            profile: PartitionProfile::pinned("intel.skylake-sp.v1").unwrap(),
        };
        let state = profile_state(&config, HostCpuidSource::spawn(&config.profile));
        let here = HostCpuid::read(&config.profile);
        // The reading thread may run on another CPU, whose per-CPU fields
        // (the APIC IDs) differ, so compare the entries it enumerates. The
        // candidates exclude the topology leaves, so they are the same.
        let keys = |table: &[cpu_profile::cpuid::CpuidEntry]| {
            table
                .iter()
                .map(cpu_profile::cpuid::CpuidEntry::key)
                .collect::<Vec<_>>()
        };
        let host = state.host_cpuid();
        assert!(host.read_us.is_some(), "read on another thread");
        assert_eq!(keys(&host.table), keys(&here.table));
        assert_eq!(host.unlisted_candidates, here.unlisted_candidates);
    }

    #[test]
    fn a_result_is_presented_when_the_view_agrees_under_its_mask() {
        let leaf = CpuidLeaf::new(6, [4, 0, 0, 0]).masked([!0, !0, 1, 0]);
        assert!(presents(&leaf, [4, 0, 0, 0]));
        // Bits outside the mask are the hypervisor's own.
        assert!(presents(&leaf, [4, 0, 2, 0x55]));
        assert!(!presents(&leaf, [0, 0, 0, 0]));
        assert!(!presents(&leaf, [4, 0, 1, 0]));
    }

    #[test]
    fn time_abi_bank1_keeps_invariant_tsc_and_hides_the_other_time_features() {
        let supported = super::super::supported_processor_features1();
        assert!(supported.tsc_deadline_tmr_support());
        assert!(supported.tsc_adjust_support());
        assert!(supported.a_count_m_count_support());
        let features = processor_features1(supported);
        assert!(features.tsc_invariant_support());
        assert!(!features.tsc_deadline_tmr_support());
        assert!(!features.tsc_adjust_support());
        assert!(!features.a_count_m_count_support());
        // Nothing else changes.
        let time_bits = hvdef::HvX64PartitionProcessorFeatures1::new()
            .with_tsc_invariant_support(true)
            .with_tsc_deadline_tmr_support(true)
            .with_tsc_adjust_support(true)
            .with_a_count_m_count_support(true);
        let others = !u64::from(time_bits);
        assert_eq!(u64::from(features) & others, u64::from(supported) & others);

        let features = HvFeatures {
            banks: [0x1234, 0x5678],
            xsave: 0x3f,
        };
        let args = with_features(
            super::super::partition_create_args(
                &virt::ProtoPartitionIsolation::None,
                super::super::PartitionCreateOptions::default(),
            )
            .unwrap(),
            features,
        );
        let banks = args.pt_cpu_fbanks;
        let disabled_xsave = args.pt_disabled_xsave;
        assert_eq!(banks, [!0x1234, !0x5678]);
        assert_eq!(disabled_xsave, !0x3f);
    }
}

/// Hardware tests. Run them on an MSHV root partition with
/// `cargo test -p virt_mshv -- --ignored --nocapture --test-threads=1 cpu_profile::hw`.
#[cfg(test)]
mod hw {
    use super::*;
    use crate::LinuxMshv;
    use cpu_profile::PartitionProfile;
    use guestmem::GuestMemory;
    use hvdef::Vtl;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use std::sync::Arc;
    use virt::BindProcessor;
    use virt::Hypervisor;
    use virt::Partition;
    use virt::PartitionConfig;
    use virt::PartitionMemoryMapper;
    use virt::ProtoPartition;
    use virt::ProtoPartitionConfig;
    use virt::cpu_profile::CpuProfileConfig;
    use virt::time_abi::TimeAbiConfig;
    use vm_topology::memory::MemoryLayout;
    use vm_topology::processor::TopologyBuilder;
    use vm_topology::processor::x86::X2ApicState;
    use vmcore::vmtime::VmTime;
    use vmcore::vmtime::VmTimeKeeper;

    /// Returns the pinned CPU profile of this host's generation.
    fn host_profile() -> PartitionProfile {
        let selected = cpu_profile::select_auto(&cpu_profile::HostCpuSignature::current()).unwrap();
        PartitionProfile::pinned(selected.id()).unwrap()
    }

    /// Returns the effective CPUID of this host's profile for `topology`, and
    /// the CPUID table that core programs for it (`CpuProfileConfig::cpuid`).
    fn host_profile_cpuid(
        topology: &vm_topology::processor::ProcessorTopology,
    ) -> (cpu_profile::EffectiveCpuid, CpuidLeafSet) {
        let effective = virt::cpu_profile::cpuid::effective_cpuid(
            &host_profile(),
            topology,
            &virt::time_abi::reftime::hypervisor_cpuid_leaves(topology.vp_count()),
        )
        .unwrap();
        let table = virt::cpu_profile::cpuid::backend_cpuid(&effective);
        (effective, table)
    }

    /// Whether `effective` lists CPUID `function` at subleaf `index`.
    fn is_listed(effective: &cpu_profile::EffectiveCpuid, function: u32, index: u32) -> bool {
        effective
            .results()
            .any(|result| result.function == function && result.index.is_none_or(|i| i == index))
    }

    /// The CPUID entries that a sweep of VP 0 probes for `effective`.
    ///
    /// - Near, where guests enumerate: subleaves 0 to 63 of every indexed
    ///   leaf, and the four leaves past each maximum.
    /// - Far, where no enumeration reaches, without the entries `effective`
    ///   lists: subleaves 64 to 255 of every indexed leaf, the leaves past the
    ///   near ones up to 0xff and 0x800000ff, the hypervisor range up to
    ///   0x400001ff, and a few distant leaves.
    fn sweep_probes(effective: &cpu_profile::EffectiveCpuid) -> (Vec<(u32, u32)>, Vec<(u32, u32)>) {
        let mut indexed: Vec<u32> = effective
            .results()
            .filter(|result| result.index.is_some())
            .map(|result| result.function)
            .collect();
        indexed.dedup();
        let max_basic = effective.lookup(0, 0)[0];
        let max_extended = effective.lookup(0x8000_0000, 0)[0];
        let near = indexed
            .iter()
            .flat_map(|&function| (0..64).map(move |index| (function, index)))
            .chain((max_basic + 1..=max_basic + 4).map(|function| (function, 0)))
            .chain((max_extended + 1..=max_extended + 4).map(|function| (function, 0)))
            .collect();
        let far = indexed
            .iter()
            .flat_map(|&function| (64..256).map(move |index| (function, index)))
            .chain((max_basic + 5..=0xff).map(|function| (function, 0)))
            .chain((max_extended + 5..=0x8000_00ff).map(|function| (function, 0)))
            .chain((0x4000_0000..=0x4000_01ff).map(|function| (function, 0)))
            .chain(
                [
                    0x100,
                    0x1000,
                    0x2000_0000,
                    0x3fff_ffff,
                    0x8000_0100,
                    0x8fff_ffff,
                    0xc000_0000,
                    0xc000_0001,
                    0xffff_ffff,
                ]
                .map(|function| (function, 0)),
            )
            .filter(|&(function, index)| !is_listed(effective, function, index))
            .collect();
        (near, far)
    }

    /// Sweeps, as VP 0 of a time ABI partition observes them, subleaves 0 to
    /// 63 of every indexed leaf of the effective CPUID and the four leaves
    /// past the maximum basic and extended leaves. Listed results must match
    /// under their masks. A leaf or subleaf that the table does not list must
    /// read zero, which is the hypervisor's own guest view there (the backend
    /// registers no result for it), except past the extended topology leaves'
    /// terminators: those are reserved, and the sweep only reports them. One
    /// rep hypercall must read every probe as the single reads do, and the
    /// test times both ways. Farther out, where no guest enumeration reaches
    /// (subleaves 64 to 255, leaves up to 0xff and 0x800000ff, the hypervisor
    /// range up to 0x400001ff, and a few distant leaves), every unlisted entry
    /// must read zero as well (see `sweep_probes`). Last, a non-zero value
    /// planted at a reserved entry that the host enumerates must reach the
    /// backend's effective CPUID report and fail core's `E_CPU_UNLISTED`
    /// check.
    #[async_test]
    #[ignore = "requires /dev/mshv"]
    async fn unlisted_cpuid_entries_read_zero(driver: DefaultDriver) {
        let processor_topology = TopologyBuilder::new_x86()
            .x2apic(X2ApicState::Supported)
            .build(2)
            .unwrap();
        let (effective, table) = host_profile_cpuid(&processor_topology);
        let mem_layout = MemoryLayout::new(0x400000, &[], &[], &[], None).unwrap();
        let vmtime_keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let vmtime = vmtime_keeper.builder().build(&driver).await.unwrap();
        let guest_memory = GuestMemory::allocate(mem_layout.end_of_ram() as usize);
        let mut mshv = LinuxMshv::new().unwrap();
        let (partition, mut binders) = mshv
            .new_partition(ProtoPartitionConfig {
                processor_topology: &processor_topology,
                hv_config: Some(virt::HvConfig {
                    allow_device_assignment: false,
                    vtl2: None,
                }),
                vmtime: &vmtime,
                isolation: virt::ProtoPartitionIsolation::None,
                nested_virt: false,
                user_mode_memory_faults: false,
                lazy_memory_registration: false,
                time_abi: Some(TimeAbiConfig::ReferenceTime),
                cpu_profile: Some(CpuProfileConfig {
                    cpuid: Arc::new(table),
                    profile: host_profile(),
                }),
            })
            .unwrap()
            .build(PartitionConfig {
                mem_layout: &mem_layout,
                guest_memory: &guest_memory,
                cpuid: &[],
                vtl0_alias_map: None,
                fault_resolver: None,
            })
            .unwrap();
        let ram = guest_memory.inner_buf().unwrap();
        // SAFETY: the guest memory outlives the partition.
        unsafe {
            partition.memory_mapper(Vtl::Vtl0).map_range(
                ram.as_ptr().cast_mut().cast(),
                ram.len(),
                0,
                true,
                true,
            )
        }
        .unwrap();
        partition.finalize_memory().unwrap();
        binders[0].bind().unwrap();
        let bsp = &partition.inner.finalized().unwrap().bsp_vcpufd;

        let mut indexed: Vec<u32> = effective
            .results()
            .filter(|result| result.index.is_some())
            .map(|result| result.function)
            .collect();
        indexed.dedup();
        let max_basic = effective.lookup(0, 0)[0];
        let max_extended = effective.lookup(0x8000_0000, 0)[0];
        let (probes, far) = sweep_probes(&effective);
        let (mut count, mut listed_failures, mut unlisted, mut reserved) =
            (0, Vec::new(), Vec::new(), Vec::new());
        let mut single = Vec::with_capacity(probes.len());
        for &(function, index) in &probes {
            count += 1;
            let listed = effective.results().find(|result| {
                result.function == function && result.index.is_none_or(|i| i == index)
            });
            let (expected, mask) =
                listed.map_or(([0; 4], [!0; 4]), |result| (result.result, result.mask));
            let actual = bsp.get_cpuid_values(function, index, 0, 0).unwrap();
            single.push(actual);
            if (0..4).all(|register| (actual[register] ^ expected[register]) & mask[register] == 0)
            {
                continue;
            }
            let line = format!("{function:#x}.{index}: {actual:08x?}");
            if listed.is_some() {
                listed_failures.push(format!("{line} expected {expected:08x?} mask {mask:08x?}"));
            } else if is_per_vp_leaf(function) {
                reserved.push(line);
            } else {
                unlisted.push(line);
            }
        }
        println!(
            "{}: {count} probes of {} indexed leaves (max basic {max_basic:#x}, max extended {max_extended:#x}); {} listed results differ, {} unlisted results are not zero, {} reserved topology entries are not zero",
            host_profile().id(),
            indexed.len(),
            listed_failures.len(),
            unlisted.len(),
            reserved.len()
        );
        for line in listed_failures.iter().chain(&unlisted).chain(&reserved) {
            println!("  {line}");
        }
        assert!(listed_failures.is_empty(), "{listed_failures:#?}");
        assert!(unlisted.is_empty(), "{unlisted:#?}");

        // One rep hypercall reads the same values, registered results
        // included, over several calls when the probes exceed one call.
        assert_eq!(
            vp_cpuid_many(bsp, 0, &probes).unwrap(),
            single,
            "bulk and single CPUID reads differ"
        );
        // Time both ways over the entries that the effective CPUID report
        // reads, as `cpu_profile_effective_cpuid` does, and the bulk read with
        // the host's unlisted candidates as well.
        let report: Vec<(u32, u32)> = effective
            .results()
            .map(|result| (result.function, result.index.unwrap_or(0)))
            .collect();
        let profile = host_profile();
        let candidates = cpu_profile::unlisted_cpuid_candidates(
            &profile,
            &super::super::profile_features::host_cpuid_table(),
        );
        let with_candidates: Vec<(u32, u32)> = report
            .iter()
            .copied()
            .chain(
                candidates
                    .iter()
                    .map(|&(function, index)| (function, index.unwrap_or(0))),
            )
            .collect();
        let (mut single_us, mut bulk_us, mut candidates_us) = (Vec::new(), Vec::new(), Vec::new());
        for _ in 0..11 {
            let started = std::time::Instant::now();
            for &(function, index) in &report {
                bsp.get_cpuid_values(function, index, 0, 0).unwrap();
            }
            single_us.push(started.elapsed().as_micros() as u64);
            let started = std::time::Instant::now();
            vp_cpuid_many(bsp, 0, &report).unwrap();
            bulk_us.push(started.elapsed().as_micros() as u64);
            let started = std::time::Instant::now();
            vp_cpuid_many(bsp, 0, &with_candidates).unwrap();
            candidates_us.push(started.elapsed().as_micros() as u64);
        }
        single_us.sort_unstable();
        bulk_us.sort_unstable();
        candidates_us.sort_unstable();
        println!(
            "bulk CPUID read: {} probes match single reads; {} entries in {} us one per call, {} us in one call, {} us with the {} unlisted candidates (p50 of 11)",
            probes.len(),
            report.len(),
            single_us[5],
            bulk_us[5],
            candidates_us[5],
            candidates.len()
        );

        // Farther out, every entry the effective CPUID does not list must read
        // zero too (see `sweep_probes`).
        let values = vp_cpuid_many(bsp, 0, &far).unwrap();
        let (mut far_unlisted, mut far_reserved) = (Vec::new(), Vec::new());
        for (&(function, index), actual) in far.iter().zip(&values) {
            if *actual == [0; 4] {
                continue;
            }
            let line = format!("{function:#x}.{index}: {actual:08x?}");
            if is_per_vp_leaf(function) {
                far_reserved.push(line);
            } else {
                far_unlisted.push(line);
            }
        }
        println!(
            "{} far probes: {} unlisted results are not zero, {} reserved topology entries are not zero",
            far.len(),
            far_unlisted.len(),
            far_reserved.len()
        );
        for line in far_unlisted.iter().chain(&far_reserved) {
            println!("  {line}");
        }
        assert!(far_unlisted.is_empty(), "{far_unlisted:#?}");

        // The negative path of the unlisted-entry check,
        // `cpu_profile::check_unlisted_cpuid`. A non-zero value at a
        // reserved entry that the host enumerates, planted here as a
        // registered result, must reach the backend's effective CPUID report,
        // which core then rejects with E_CPU_UNLISTED: the report reads the
        // hypervisor's view at the candidates and never synthesizes zero.
        // Nothing has read the report before, so its first read sees the plant.
        let &(function, index) = candidates
            .first()
            .expect("the host enumerates reserved entries");
        let planted = CpuidLeaf::new(function, [0x5a5a_5a5a, 0, 0, 0]);
        let planted = match index {
            Some(index) => planted.indexed(index),
            None => planted,
        };
        super::super::register_cpuid_result(&partition.inner.vmfd, &planted).unwrap();
        let backend_report = partition.inner.cpu_profile_effective_cpuid().unwrap();
        assert!(
            backend_report.iter().any(|leaf| leaf.function == function
                && leaf.index == index
                && leaf.result == planted.result),
            "the report lacks the planted {function:#x} {index:?}"
        );
        let entries: Vec<_> = backend_report
            .iter()
            .map(|leaf| cpu_profile::cpuid::CpuidEntry::new(leaf.function, leaf.index, leaf.result))
            .collect();
        let error = cpu_profile::check_unlisted_cpuid(&profile, &entries).unwrap_err();
        assert_eq!(
            error.code,
            cpu_profile::ProfileErrorCode::CpuUnlisted,
            "{error}"
        );
        println!("planted {function:#x}.{index:?} = {planted:x?}: {error}");
    }

    /// Every VP of a time ABI partition reads its own APIC identity in the
    /// per-VP topology leaves, which OpenVMM registers per VP because the
    /// hypervisor reads it as 0 on every VP: the x2APIC ID in `EDX` of the
    /// extended topology leaves, and, under an AMD profile, the extended
    /// APIC, compute unit, and node IDs of `0x8000001E`; and the table's
    /// other registers. Leaf 1's initial APIC ID is the hypervisor's own and
    /// must be the VP's too.
    #[async_test]
    #[ignore = "requires /dev/mshv"]
    async fn extended_topology_reports_each_vp_x2apic_id(driver: DefaultDriver) {
        const VPS: u32 = 4;
        let processor_topology = TopologyBuilder::new_x86()
            .x2apic(X2ApicState::Supported)
            .build(VPS)
            .unwrap();
        let (_, table) = host_profile_cpuid(&processor_topology);
        let topology_leaves: Vec<CpuidLeaf> = table
            .leaves()
            .iter()
            .filter(|leaf| is_per_vp_leaf(leaf.function))
            .copied()
            .collect();
        assert!(!topology_leaves.is_empty());
        let mem_layout = MemoryLayout::new(0x400000, &[], &[], &[], None).unwrap();
        let vmtime_keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let vmtime = vmtime_keeper.builder().build(&driver).await.unwrap();
        let guest_memory = GuestMemory::allocate(mem_layout.end_of_ram() as usize);
        let mut mshv = LinuxMshv::new().unwrap();
        let (partition, mut binders) = mshv
            .new_partition(ProtoPartitionConfig {
                processor_topology: &processor_topology,
                hv_config: Some(virt::HvConfig {
                    allow_device_assignment: false,
                    vtl2: None,
                }),
                vmtime: &vmtime,
                isolation: virt::ProtoPartitionIsolation::None,
                nested_virt: false,
                user_mode_memory_faults: false,
                lazy_memory_registration: false,
                time_abi: Some(TimeAbiConfig::ReferenceTime),
                cpu_profile: Some(CpuProfileConfig {
                    cpuid: Arc::new(table),
                    profile: host_profile(),
                }),
            })
            .unwrap()
            .build(PartitionConfig {
                mem_layout: &mem_layout,
                guest_memory: &guest_memory,
                cpuid: &[],
                vtl0_alias_map: None,
                fault_resolver: None,
            })
            .unwrap();
        let ram = guest_memory.inner_buf().unwrap();
        // SAFETY: the guest memory outlives the partition.
        unsafe {
            partition.memory_mapper(Vtl::Vtl0).map_range(
                ram.as_ptr().cast_mut().cast(),
                ram.len(),
                0,
                true,
                true,
            )
        }
        .unwrap();
        partition.finalize_memory().unwrap();
        for binder in &mut binders {
            binder.bind().unwrap();
        }
        let finalized = partition.inner.finalized().unwrap();
        let mut checked = 0;
        for (vp, binder) in processor_topology.vps_arch().zip(&binders) {
            let vcpufd = if vp.base.vp_index.is_bsp() {
                &finalized.bsp_vcpufd
            } else {
                binder.vcpufd.as_ref().unwrap()
            };
            for leaf in &topology_leaves {
                let index = leaf.index.unwrap_or(0);
                let actual = vcpufd.get_cpuid_values(leaf.function, index, 0, 0).unwrap();
                let expected = with_vp_identity(
                    leaf,
                    vp.apic_id,
                    processor_topology.reserved_vps_per_socket(),
                );
                assert!(
                    (0..4).all(|r| (actual[r] ^ expected.result[r]) & expected.mask[r] == 0),
                    "VP {} CPUID {:#x}.{index}: {actual:08x?}, expected {:08x?}",
                    vp.base.vp_index.index(),
                    leaf.function,
                    expected.result
                );
                checked += 1;
            }
            let [_, ebx, _, _] = vcpufd.get_cpuid_values(1, 0, 0, 0).unwrap();
            assert_eq!(
                ebx >> 24,
                vp.apic_id & 0xff,
                "VP {} initial APIC ID",
                vp.base.vp_index.index()
            );
        }
        println!(
            "{VPS} VPs with x2APIC IDs {:?}: {checked} extended topology entries carry each VP's ID, and leaf 1 its initial APIC ID",
            processor_topology
                .vps_arch()
                .map(|vp| vp.apic_id)
                .collect::<Vec<_>>()
        );
    }

    /// The negative path of the CPU profile's MSR routing: the hypervisor
    /// refuses an MSR-index intercept for `IA32_ARCH_CAPABILITIES`
    /// (AccessDenied), which must surface as `E_IDENTITY_ROUTING` naming the
    /// MSR.
    #[test]
    #[ignore = "requires /dev/mshv"]
    fn refused_msr_intercept_fails_identity_routing() {
        let mshv = mshv_ioctls::Mshv::new().unwrap();
        let features = partition_features(
            &host_profile(),
            super::super::profile_features::host_features(&mshv).unwrap(),
        )
        .unwrap();
        let args = with_features(
            super::super::partition_create_args(
                &virt::ProtoPartitionIsolation::None,
                super::super::PartitionCreateOptions::default(),
            )
            .unwrap(),
            features,
        );
        let vmfd = crate::create_vm_with_retry(&mshv, &args).unwrap();
        vmfd.initialize().unwrap();
        let error = install_msr_intercepts(&vmfd, &[0x10a]).unwrap_err();
        println!("refused intercept: {error}");
        assert_eq!(error.code, TimeAbiCode::IdentityRouting);
        assert!(error.message.contains("MSR 0x10a"), "{error}");
    }

    /// Reports whether the processor feature banks can expose `BHI_CTRL`
    /// (CPUID.(EAX=7,ECX=2):EDX[4]) to a guest: Linux treats a guest with it
    /// as not vulnerable to indirect target selection.
    #[test]
    #[ignore = "requires /dev/mshv"]
    fn bhi_ctrl_exposure() {
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap();
        let line = |prefix: &str| {
            cpuinfo
                .lines()
                .find(|line| line.starts_with(prefix))
                .unwrap_or_default()
        };
        let has = |line: &str, token: &str| line.split_whitespace().any(|word| word == token);
        println!(
            "host: {}; root flags bhi_ctrl={} bugs its={}",
            line("model name"),
            has(line("flags"), "bhi_ctrl"),
            has(line("bugs"), "its")
        );
        let mshv = mshv_ioctls::Mshv::new().unwrap();
        match mshv.get_host_partition_property(HvPartitionPropertyCode::ProcessorFeatures1.0) {
            Ok(bank1) => {
                let bank1 = hvdef::HvX64PartitionProcessorFeatures1::from(bank1);
                println!(
                    "host ProcessorFeatures1={:#018x}: bhi_dis_support={} bhi_no_support={}",
                    u64::from(bank1),
                    bank1.bhi_dis_support(),
                    bank1.bhi_no_support()
                );
            }
            Err(error) => println!("host ProcessorFeatures1 unavailable: {error}"),
        }
        let supported = super::super::supported_processor_features1();
        for (name, features1) in [
            ("default", supported),
            ("time-abi", processor_features1(supported)),
            (
                "bhi_dis",
                processor_features1(supported).with_bhi_dis_support(true),
            ),
            (
                "bhi_dis+bhi_no",
                processor_features1(supported)
                    .with_bhi_dis_support(true)
                    .with_bhi_no_support(true),
            ),
        ] {
            let mut args = super::super::partition_create_args(
                &virt::ProtoPartitionIsolation::None,
                super::super::PartitionCreateOptions::default(),
            )
            .unwrap();
            let mut banks = args.pt_cpu_fbanks;
            banks[1] = !u64::from(features1);
            args.pt_cpu_fbanks = banks;
            let vmfd = crate::create_vm_with_retry(&mshv, &args).unwrap();
            vmfd.initialize().unwrap();
            let vp = vmfd.create_vcpu(0).unwrap();
            let leaf7 = vp.get_cpuid_values(7, 0, 0, 0).unwrap();
            let leaf7_2 = vp.get_cpuid_values(7, 2, 0, 0).unwrap();
            println!(
                "banks={name}: CPUID.7.0={leaf7:#010x?} CPUID.7.2={leaf7_2:#010x?} \
                 BHI_CTRL={}",
                leaf7[0] >= 2 && leaf7_2[3] & (1 << 4) != 0
            );
        }
    }
}

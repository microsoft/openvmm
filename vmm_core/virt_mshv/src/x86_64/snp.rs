// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! AMD SEV-SNP support for the x86_64 MSHV backend.

use super::*;
use crate::KernelError;
use headervec::HeaderSlice;
use mshv_ioctls::VmFd;
use std::io;

pub(super) const SNP_IMPORT_CHUNK_PAGES: usize = 256;

#[derive(Debug, Error)]
pub(crate) enum SnpError {
    #[error("failed to map the SNP GHCB page")]
    MapGhcbPage(#[source] io::Error),
    #[error("SNP launch is already in progress")]
    LaunchInProgress,
    #[error("SNP launch previously failed")]
    LaunchFailed,
    #[error("unsupported SNP initial page import type: {0:?}")]
    UnsupportedPageImportType(virt::InitialPageImportType),
    #[error("invalid SNP initial page range")]
    InvalidPageRange,
    #[error("missing SNP VMSA import")]
    MissingVmsa,
    #[error("multiple SNP VMSA imports")]
    MultipleVmsa,
    #[error("missing SNP CPUID import")]
    MissingCpuid,
    #[error("multiple SNP CPUID imports")]
    MultipleCpuid,
    #[error("too many SNP CPUID entries: {0}")]
    TooManyCpuidEntries(usize),
    #[error("failed to query SNP CPUID")]
    Cpuid(#[source] KernelError),
    #[error("failed to write SNP CPUID page")]
    GuestMemory(#[source] guestmem::GuestMemoryError),
    #[error("failed to map SNP guest memory")]
    MapGuestMemory(#[source] KernelError),
    #[error("failed to import SNP pages")]
    ImportIsolatedPages(#[source] KernelError),
    #[error("failed to complete SNP isolated import")]
    CompleteIsolatedImport(#[source] KernelError),
}

pub(super) const SNP_HYPERV_CPUID_FUNCTIONS: [u32; 10] = [
    hvdef::HV_CPUID_FUNCTION_HV_VENDOR_AND_MAX_FUNCTION,
    hvdef::HV_CPUID_FUNCTION_HV_INTERFACE,
    hvdef::HV_CPUID_FUNCTION_MS_HV_VERSION,
    hvdef::HV_CPUID_FUNCTION_MS_HV_FEATURES,
    hvdef::HV_CPUID_FUNCTION_MS_HV_ENLIGHTENMENT_INFORMATION,
    hvdef::HV_CPUID_FUNCTION_MS_HV_IMPLEMENTATION_LIMITS,
    hvdef::HV_CPUID_FUNCTION_MS_HV_HARDWARE_FEATURES,
    hvdef::HV_CPUID_FUNCTION_MS_HV_NESTED_FEATURES,
    hvdef::HV_CPUID_FUNCTION_MS_HV_ISOLATION_CONFIGURATION,
    hvdef::VIRTUALIZATION_STACK_CPUID_PROPERTIES,
];

#[derive(Debug, Copy, Clone, Eq, PartialEq, inspect::Inspect)]
pub(crate) enum SnpLaunchState {
    NotStarted,
    Started,
    Finished,
    Failed,
}

#[derive(Debug, inspect::Inspect)]
pub(crate) struct MshvSnpConfig {
    #[inspect(hex)]
    host_data: Option<[u8; 32]>,
    #[inspect(hex)]
    snp_policy: u64,
    #[inspect(rename = "id_block_enabled", with = "Option::is_some")]
    id_block: Option<virt::SnpIdBlock>,
    #[inspect(hex)]
    pub(super) vmsa_gpa: u64,
    /// Stable userspace backing for the VMSA mapping registered with MSHV.
    #[inspect(skip)]
    vmsa_memory: GuestMemory,
    #[inspect(hex)]
    sev_features: u64,
}

pub(super) fn snp_sev_features(
    config: &virt::SnpConfig,
) -> Result<x86defs::snp::SevFeatures, Error> {
    if config.highest_vtl != 0 {
        return Err(ErrorInner::UnsupportedSnpVtl(config.highest_vtl).into());
    }
    if config.shared_gpa_boundary != 0 {
        return Err(ErrorInner::UnsupportedSnpSharedGpaBoundary(config.shared_gpa_boundary).into());
    }
    if config.has_relocation {
        return Err(ErrorInner::SnpIgvmRelocationUnsupported.into());
    }
    if config.vp_contexts.len() != 1 || config.vp_contexts[0].vp_index != VpIndex::BSP {
        return Err(ErrorInner::InvalidSnpIgvmTopology.into());
    }

    let vmsa = &config.vp_contexts[0];
    if !vmsa.gpa.is_multiple_of(hvdef::HV_PAGE_SIZE)
        || vmsa.gpa.checked_add(hvdef::HV_PAGE_SIZE).is_none()
    {
        return Err(ErrorInner::InvalidSnpVmsaGpa(vmsa.gpa).into());
    }

    let (parsed_vmsa, _) = x86defs::snp::SevVmsa::read_from_prefix(&vmsa.page.data)
        .map_err(|_| ErrorInner::InvalidSnpIgvmVmsa)?;
    // This mask permits either injection mode; it does not select one.
    let allowed_features = x86defs::snp::SevFeatures::new()
        .with_snp(true)
        .with_restrict_injection(true);
    if !parsed_vmsa.sev_features.snp()
        || parsed_vmsa.sev_features.vtom()
        || parsed_vmsa.virtual_tom != 0
        || u64::from(parsed_vmsa.sev_features) & !u64::from(allowed_features) != 0
    {
        return Err(ErrorInner::UnsupportedSnpIgvmVmsa {
            sev_features: parsed_vmsa.sev_features.into_bits(),
            virtual_tom: parsed_vmsa.virtual_tom,
        }
        .into());
    }

    Ok(parsed_vmsa.sev_features)
}

pub(super) fn prepare_snp_config(
    config: &virt::SnpConfig,
    physical_address_width: u8,
) -> Result<MshvSnpConfig, Error> {
    let sev_features = snp_sev_features(config)?;
    let vmsa = &config.vp_contexts[0];
    let vmsa_end = vmsa
        .gpa
        .checked_add(hvdef::HV_PAGE_SIZE)
        .ok_or(ErrorInner::InvalidSnpVmsaGpa(vmsa.gpa))?;
    if physical_address_width < u64::BITS as u8 && vmsa_end > (1u64 << physical_address_width) {
        return Err(ErrorInner::InvalidSnpVmsaGpa(vmsa.gpa).into());
    }

    let mut vmsa_memory = GuestMemory::allocate(hvdef::HV_PAGE_SIZE as usize);
    let Some(vmsa_bytes) = vmsa_memory.inner_buf_mut() else {
        return Err(ErrorInner::InvalidSnpVmsaBacking.into());
    };
    vmsa_bytes.copy_from_slice(&vmsa.page.data);
    let vmsa_gpa = vmsa.gpa;

    Ok(MshvSnpConfig {
        host_data: config.host_data,
        snp_policy: config.policy,
        id_block: config.id_block.clone(),
        vmsa_gpa,
        vmsa_memory,
        sev_features: sev_features.into_bits(),
    })
}

#[derive(inspect::Inspect)]
pub(crate) struct SnpPartitionState {
    /// Launch progress is synchronized because loading and memory mapping use
    /// shared partition references.
    pub(crate) launch_state: Mutex<SnpLaunchState>,
    /// BSP SEV features used to validate GHCB AP-creation requests.
    ///
    /// AMD GHCB specification 56421, "SNP AP Creation", supplies the AP VMSA's
    /// SEV_FEATURES in RAX and requires them to match the requesting vCPU. Each
    /// created AP is validated against this BSP value, making it the canonical
    /// feature set for subsequent requests.
    pub(super) sev_features: Mutex<Option<u64>>,
    pub(super) cpuid_offloads_enabled: bool,
    config: Option<Box<MshvSnpConfig>>,
}

impl SnpPartitionState {
    pub(super) fn new(disable_cpuid_offload: bool) -> Self {
        Self {
            launch_state: Mutex::new(SnpLaunchState::NotStarted),
            sev_features: Mutex::new(None),
            cpuid_offloads_enabled: !disable_cpuid_offload,
            config: None,
        }
    }

    pub(super) fn with_config(
        disable_cpuid_offload: bool,
        config: Option<Box<MshvSnpConfig>>,
    ) -> Self {
        let mut state = Self::new(disable_cpuid_offload);
        state.config = config;
        state
    }

    pub(crate) fn acquire_host_access(
        &self,
        partition: &MshvPartitionInner,
        addr: u64,
        size: u64,
        write: bool,
    ) -> anyhow::Result<()> {
        if *self.launch_state.lock() == SnpLaunchState::Failed {
            return Err(SnpError::LaunchFailed.into());
        }
        let range = PageRange::new(addr, size)?;
        let memory = partition.memory.lock();
        let (ram, mappings) = host_access_ram(partition, &memory)?;
        validate_ram(range, write, &ram, &mappings)?;
        modify_snp_host_access(
            &partition.vmfd,
            range.start,
            range.end - range.start,
            if write {
                HostAccessOperation::AcquireReadWrite
            } else {
                HostAccessOperation::AcquireRead
            },
        )?;
        tracing::trace!(
            addr,
            size,
            write,
            "acquired SNP host access after mapping fault"
        );
        Ok(())
    }

    fn revoke_gpa_attribute_access(
        &self,
        partition: &MshvPartitionInner,
        message: &hvdef::HvX64GpaAttributeInterceptMessage,
    ) -> anyhow::Result<()> {
        let memory = partition.memory.lock();
        let (ram, mappings) = host_access_ram(partition, &memory)?;
        let ranges = attribute_ranges(message)?;
        release_host_access_ranges(&ranges, false, &ram, &mappings, |range| {
            modify_snp_host_access(
                &partition.vmfd,
                range.start,
                range.end - range.start,
                HostAccessOperation::Release,
            )
            .map_err(Into::into)
        })?;
        tracing::trace!(
            vp_index = message.vp_index,
            adjust = message.flags.adjust(),
            host_visibility = message.flags.host_visibility(),
            memory_type = message.flags.memory_type(),
            ?ranges,
            "released SNP host access; retrying guest GPA attribute operation"
        );
        Ok(())
    }
}

type HostAccessMapping = (PageRange, bool);

#[derive(Debug, Error)]
enum HostAccessError {
    #[error("invalid or overflowing SNP host-access range")]
    InvalidRange,
    #[error("SNP host access requires mapped RAM with suitable permissions")]
    NotRam,
    #[error(
        "SNP host access {operation:?} for {start:#x}..{end:#x} failed in batch \
         {batch_start:#x}..{batch_end:#x}; completed prefix {start:#x}..{batch_start:#x}; \
         the failed batch may have partial effects"
    )]
    Modify {
        operation: HostAccessOperation,
        start: u64,
        end: u64,
        batch_start: u64,
        batch_end: u64,
        #[source]
        source: KernelError,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PageRange {
    start: u64,
    end: u64,
}

impl PageRange {
    fn new(addr: u64, size: u64) -> Result<Self, HostAccessError> {
        let end = addr
            .checked_add(size)
            .filter(|_| size != 0)
            .and_then(|end| end.checked_add(hvdef::HV_PAGE_SIZE - 1))
            .ok_or(HostAccessError::InvalidRange)?
            & !(hvdef::HV_PAGE_SIZE - 1);
        Ok(Self {
            start: addr & !(hvdef::HV_PAGE_SIZE - 1),
            end,
        })
    }
}

fn validate_ram(
    range: PageRange,
    write: bool,
    ram: &[PageRange],
    mappings: &[HostAccessMapping],
) -> Result<(), HostAccessError> {
    let mut cursor = range.start;
    while cursor < range.end {
        let end = ram
            .iter()
            .filter(|ram| ram.start <= cursor && cursor < ram.end)
            .map(|ram| ram.end)
            .max()
            .ok_or(HostAccessError::NotRam)?;
        cursor = end.min(range.end);
    }
    let mut cursor = range.start;
    while cursor < range.end {
        let end = mappings
            .iter()
            .filter(|(mapping, writable)| {
                mapping.start <= cursor && cursor < mapping.end && (!write || *writable)
            })
            .map(|(mapping, _)| mapping.end)
            .max()
            .ok_or(HostAccessError::NotRam)?;
        cursor = end.min(range.end);
    }
    Ok(())
}

fn attribute_ranges(
    message: &hvdef::HvX64GpaAttributeInterceptMessage,
) -> Result<Vec<PageRange>, HostAccessError> {
    if message.flags.into_bits() >> 14 != 0 {
        return Err(HostAccessError::InvalidRange);
    }
    let count = message.flags.range_count() as usize;
    let ranges = message
        .ranges
        .get(..count)
        .filter(|ranges| !ranges.is_empty())
        .ok_or(HostAccessError::InvalidRange)?;
    ranges
        .iter()
        .map(|range| {
            let extended = range.as_extended();
            let (page, address_shift, size_shift) = if extended.large_page() {
                let large = range.as_extended_large_page();
                if range.0 & (0xff << 13) != 0 {
                    return Err(HostAccessError::InvalidRange);
                }
                (
                    large.gpa_large_page_number(),
                    21,
                    if large.page_size() { 30 } else { 21 },
                )
            } else {
                (extended.gpa_page_number(), 12, 12)
            };
            let granularity = 1u64 << size_shift;
            let start = page
                .checked_mul(1u64 << address_shift)
                .ok_or(HostAccessError::InvalidRange)?;
            if !start.is_multiple_of(granularity) {
                return Err(HostAccessError::InvalidRange);
            }
            let size = (extended.additional_pages() + 1)
                .checked_mul(granularity)
                .ok_or(HostAccessError::InvalidRange)?;
            PageRange::new(start, size)
        })
        .collect()
}

fn release_host_access_ranges(
    ranges: &[PageRange],
    write: bool,
    ram: &[PageRange],
    mappings: &[HostAccessMapping],
    mut release: impl FnMut(PageRange) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    for range in ranges {
        validate_ram(*range, write, ram, mappings)?;
    }
    for (index, range) in ranges.iter().enumerate() {
        release(*range).map_err(|error| {
            error.context(format!(
                "SNP host release failed after {index} completed ranges"
            ))
        })?;
    }
    Ok(())
}

fn host_access_ram(
    partition: &MshvPartitionInner,
    memory: &crate::MshvMemoryRangeState,
) -> Result<(Vec<PageRange>, Vec<HostAccessMapping>), HostAccessError> {
    let ram = partition
        .mem_layout
        .ram()
        .iter()
        .map(|ram| PageRange {
            start: ram.range.start(),
            end: ram.range.end(),
        })
        .collect();
    let mappings = memory
        .ranges
        .iter()
        .flatten()
        .filter(|mapping| mapping.mapped)
        .map(|mapping| {
            let region = &mapping.region;
            let addr = region
                .guest_pfn
                .checked_mul(hvdef::HV_PAGE_SIZE)
                .ok_or(HostAccessError::InvalidRange)?;
            Ok((
                PageRange::new(addr, region.size)?,
                region.flags & (1 << mshv_bindings::MSHV_SET_MEM_BIT_WRITABLE) != 0,
            ))
        })
        .collect::<Result<_, HostAccessError>>()?;
    Ok((ram, mappings))
}

pub(crate) struct SnpVpState {
    ghcb_page: MshvGhcbPage,
}

impl SnpVpState {
    pub(super) fn new(vcpufd: &VcpuFd) -> Result<Self, Error> {
        // SAFETY: The VP fd owns a kernel GHCB state page at this documented
        // mmap offset for encrypted VPs when the target kernel advertises support.
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                hvdef::HV_PAGE_SIZE as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                vcpufd.as_raw_fd(),
                i64::from(mshv_bindings::MSHV_VP_MMAP_OFFSET_GHCB)
                    * libc::sysconf(libc::_SC_PAGE_SIZE),
            )
        };
        if page == libc::MAP_FAILED {
            return Err(SnpError::MapGhcbPage(io::Error::last_os_error()).into());
        }
        Ok(Self {
            ghcb_page: MshvGhcbPage(page.cast()),
        })
    }

    pub(super) fn page_ptr(&mut self) -> *mut x86defs::snp::GhcbPage {
        self.ghcb_page.0
    }
}

struct MshvGhcbPage(*mut x86defs::snp::GhcbPage);

// SAFETY: The mapping is uniquely owned by the processor binder and is only
// accessed while the binder is mutably borrowed by a bound processor.
unsafe impl Send for MshvGhcbPage {}

impl Drop for MshvGhcbPage {
    fn drop(&mut self) {
        // SAFETY: The pointer was returned by mmap for exactly one page and is
        // unmapped exactly once here.
        unsafe {
            libc::munmap(self.0.cast(), hvdef::HV_PAGE_SIZE as usize);
        }
    }
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub(super) struct ImportIsolatedPagesHeader {
    pub(super) page_type: u8,
    pub(super) rsvd: [u8; 7],
    pub(super) page_count: u64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub(super) struct ModifyGpaHostAccessHeader {
    pub(super) flags: u8,
    pub(super) rsvd: [u8; 7],
    pub(super) page_count: u64,
}

pub(super) const GHCB_RAX_VALID_BIT: u64 =
    1 << (std::mem::offset_of!(x86defs::snp::GhcbSaveArea, rax) / size_of::<u64>());
pub(super) const GHCB_RBX_VALID_BIT: u64 =
    1 << (std::mem::offset_of!(x86defs::snp::GhcbSaveArea, rbx) / size_of::<u64>() - 64);
pub(super) const GHCB_RCX_VALID_BIT: u64 =
    1 << (std::mem::offset_of!(x86defs::snp::GhcbSaveArea, rcx) / size_of::<u64>() - 64);
pub(super) const GHCB_RDX_VALID_BIT: u64 =
    1 << (std::mem::offset_of!(x86defs::snp::GhcbSaveArea, rdx) / size_of::<u64>() - 64);
pub(super) const GHCB_R8_VALID_BIT: u64 =
    1 << (std::mem::offset_of!(x86defs::snp::GhcbSaveArea, r8) / size_of::<u64>() - 64);
pub(super) const GHCB_SW_EXIT_CODE_VALID_BIT: u64 =
    1 << (std::mem::offset_of!(x86defs::snp::GhcbSaveArea, sw_exit_code) / size_of::<u64>() - 64);
pub(super) const GHCB_SW_EXIT_INFO1_VALID_BIT: u64 =
    1 << (std::mem::offset_of!(x86defs::snp::GhcbSaveArea, sw_exit_info1) / size_of::<u64>() - 64);
pub(super) const GHCB_SW_EXIT_INFO2_VALID_BIT: u64 =
    1 << (std::mem::offset_of!(x86defs::snp::GhcbSaveArea, sw_exit_info2) / size_of::<u64>() - 64);
pub(super) const GHCB_SW_SCRATCH_VALID_BIT: u64 =
    1 << (std::mem::offset_of!(x86defs::snp::GhcbSaveArea, sw_scratch) / size_of::<u64>() - 64);
pub(super) const GHCB_XCR0_VALID_BIT: u64 =
    1 << (std::mem::offset_of!(x86defs::snp::GhcbSaveArea, xcr0) / size_of::<u64>() - 64);
pub(super) const GHCB_XSS_VALID_BIT: u64 =
    1 << (std::mem::offset_of!(x86defs::snp::GhcbSaveArea, xss) / size_of::<u64>());
pub(super) const SVM_EXITCODE_CPUID: u64 = 0x72;
pub(super) const GHCB_SHARED_BUFFER_OFFSET: u64 =
    std::mem::offset_of!(x86defs::snp::GhcbPage, shared_buffer) as u64;
pub(super) const SVM_NAE_SNP_AP_CREATE: u32 = 1;
pub(super) const GHCB_ERROR_RESPONSE: u64 = 2;
pub(super) const GHCB_ERROR_MISSING_VALID_BITMAP_BIT: u64 = 4;
pub(super) const GHCB_ERROR_INVALID_INPUT: u64 = 5;
pub(super) const SNP_UNSAFE_VMSA_ALIGNMENT: u64 = 2 * 1024 * 1024;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(super) struct SnpApCreateRequest {
    pub(super) apic_id: u32,
    pub(super) vmsa_gpa: u64,
    pub(super) sev_features: u64,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(super) enum SnpApCreateRequestError {
    MissingInput,
    UnsupportedOperation(u16),
    UnsupportedVmpl(u16),
    InvalidSevFeatures(u64),
    InvalidVmsaGpa(u64),
}

pub(super) fn set_ghcb_rax(ghcb: &mut x86defs::snp::GhcbPage, rax: u64) {
    ghcb.save.rax = rax;
    ghcb.save.valid_bitmap0 |= GHCB_RAX_VALID_BIT;
}

pub(super) fn set_ghcb_gp(ghcb: &mut x86defs::snp::GhcbPage, index: usize, value: u64) -> bool {
    match index {
        index if index == x86emu::Gp::RAX as usize => set_ghcb_rax(ghcb, value),
        index if index == x86emu::Gp::RCX as usize => {
            ghcb.save.rcx = value;
            ghcb.save.valid_bitmap1 |= GHCB_RCX_VALID_BIT;
        }
        index if index == x86emu::Gp::RDX as usize => {
            ghcb.save.rdx = value;
            ghcb.save.valid_bitmap1 |= GHCB_RDX_VALID_BIT;
        }
        index if index == x86emu::Gp::R8 as usize => {
            ghcb.save.r8 = value;
            ghcb.save.valid_bitmap1 |= GHCB_R8_VALID_BIT;
        }
        _ => return false,
    }
    true
}

pub(super) fn ghcb_rax_is_valid(ghcb: &x86defs::snp::GhcbPage) -> bool {
    ghcb.save.valid_bitmap0 & GHCB_RAX_VALID_BIT != 0
}

/// Checks registers duplicated between the kernel-produced MSHV intercept
/// message and the guest-populated GHCB.
///
/// RAX and RCX identify the Hyper-V hypercall and must be valid in both
/// sources. MSHV does not always mark RDX and R8 valid in the GHCB, so compare
/// those fields only when the guest included them there. The intercept message
/// remains the register source used to dispatch the hypercall.
fn snp_hypercall_registers_are_consistent(
    ghcb: &x86defs::snp::GhcbPage,
    info: &hvdef::HvX64HypercallInterceptMessage,
) -> bool {
    ghcb_rax_is_valid(ghcb)
        && ghcb.save.valid_bitmap1 & GHCB_RCX_VALID_BIT != 0
        && ghcb.save.rax == info.rax
        && ghcb.save.rcx == info.rcx
        && (ghcb.save.valid_bitmap1 & GHCB_RDX_VALID_BIT == 0 || ghcb.save.rdx == info.rdx)
        && (ghcb.save.valid_bitmap1 & GHCB_R8_VALID_BIT == 0 || ghcb.save.r8 == info.r8)
}

pub(super) fn ghcb_exit_fields_are_valid(ghcb: &x86defs::snp::GhcbPage) -> bool {
    ghcb.save.valid_bitmap1 & (GHCB_SW_EXIT_CODE_VALID_BIT | GHCB_SW_EXIT_INFO1_VALID_BIT)
        == GHCB_SW_EXIT_CODE_VALID_BIT | GHCB_SW_EXIT_INFO1_VALID_BIT
}

pub(super) fn ghcb_mmio_fields_are_valid(ghcb: &x86defs::snp::GhcbPage) -> bool {
    ghcb.save.valid_bitmap1 & (GHCB_SW_EXIT_INFO2_VALID_BIT | GHCB_SW_SCRATCH_VALID_BIT)
        == GHCB_SW_EXIT_INFO2_VALID_BIT | GHCB_SW_SCRATCH_VALID_BIT
}

pub(super) fn ghcb_exit_info2_is_valid(ghcb: &x86defs::snp::GhcbPage) -> bool {
    ghcb.save.valid_bitmap1 & GHCB_SW_EXIT_INFO2_VALID_BIT != 0
}

pub(super) fn set_ghcb_error(ghcb: &mut x86defs::snp::GhcbPage, error: u64) {
    ghcb.save.sw_exit_info1 = GHCB_ERROR_RESPONSE;
    ghcb.save.sw_exit_info2 = error;
    ghcb.save.valid_bitmap1 |= GHCB_SW_EXIT_INFO1_VALID_BIT | GHCB_SW_EXIT_INFO2_VALID_BIT;
}

pub(super) fn parse_snp_ap_create_request(
    ghcb: &x86defs::snp::GhcbPage,
) -> Result<SnpApCreateRequest, SnpApCreateRequestError> {
    let operation = ghcb.save.sw_exit_info1 as u16;
    if operation != SVM_NAE_SNP_AP_CREATE as u16 {
        // TODO: Implement CREATE_ON_INIT and DESTROY once the MSHV kernel ABI
        // provides the target-VP lifecycle operations needed for them.
        return Err(SnpApCreateRequestError::UnsupportedOperation(operation));
    }

    let vmpl = (ghcb.save.sw_exit_info1 >> 16) as u16;
    if vmpl != 0 {
        return Err(SnpApCreateRequestError::UnsupportedVmpl(vmpl));
    }

    if !ghcb_rax_is_valid(ghcb) || !ghcb_exit_info2_is_valid(ghcb) {
        return Err(SnpApCreateRequestError::MissingInput);
    }

    let sev_features = ghcb.save.rax;
    if sev_features & 1 == 0 {
        return Err(SnpApCreateRequestError::InvalidSevFeatures(sev_features));
    }

    let vmsa_gpa = ghcb.save.sw_exit_info2;
    // Conservatively mirror KVM's workaround for the SNP erratum where a
    // hugepage can collide with a 2 MiB-aligned VMSA RMP entry.
    if !vmsa_gpa.is_multiple_of(hvdef::HV_PAGE_SIZE)
        || vmsa_gpa.is_multiple_of(SNP_UNSAFE_VMSA_ALIGNMENT)
    {
        return Err(SnpApCreateRequestError::InvalidVmsaGpa(vmsa_gpa));
    }

    Ok(SnpApCreateRequest {
        apic_id: (ghcb.save.sw_exit_info1 >> 32) as u32,
        vmsa_gpa,
        sev_features,
    })
}

pub(super) fn vp_index_for_apic_id(
    apic_id: u32,
    vps: impl IntoIterator<Item = (VpIndex, u32)>,
) -> Option<VpIndex> {
    vps.into_iter()
        .find_map(|(vp_index, candidate)| (candidate == apic_id).then_some(vp_index))
}

fn modify_snp_host_access(
    vmfd: &VmFd,
    addr: u64,
    size: u64,
    operation: HostAccessOperation,
) -> Result<(), HostAccessError> {
    submit_host_access_batches(addr, size, operation, |buf| {
        // SAFETY: the custom header matches `mshv_modify_gpa_host_access`,
        // followed by `page_count` contiguous GPA values.
        let args = unsafe {
            &*std::ptr::from_ref(buf).cast::<mshv_bindings::mshv_modify_gpa_host_access>()
        };
        vmfd.modify_gpa_host_access(args).map_err(KernelError::from)
    })
}

#[derive(Debug, Clone, Copy)]
enum HostAccessOperation {
    Release,
    AcquireRead,
    AcquireReadWrite,
}

// Keep the inline GPA list small even for guest-controlled multi-GiB releases.
const HOST_ACCESS_BATCH_PAGES: usize = 256;

fn submit_host_access_batches(
    addr: u64,
    size: u64,
    operation: HostAccessOperation,
    mut submit: impl FnMut(&HeaderSlice<ModifyGpaHostAccessHeader, [u64]>) -> Result<(), KernelError>,
) -> Result<(), HostAccessError> {
    let end = addr
        .checked_add(size)
        .filter(|_| {
            size != 0
                && addr.is_multiple_of(hvdef::HV_PAGE_SIZE)
                && size.is_multiple_of(hvdef::HV_PAGE_SIZE)
        })
        .ok_or(HostAccessError::InvalidRange)?;
    let mut buf = HeaderVec::<ModifyGpaHostAccessHeader, u64, HOST_ACCESS_BATCH_PAGES>::new(
        ModifyGpaHostAccessHeader {
            flags: host_access_flags(operation),
            rsvd: [0; 7],
            page_count: 0,
        },
    );
    let mut cursor = addr;
    while cursor < end {
        let batch_start = cursor;
        buf.clear_tail();
        let page_count = ((end - cursor) / hvdef::HV_PAGE_SIZE).min(HOST_ACCESS_BATCH_PAGES as u64);
        // At most the inline capacity is pushed, so HeaderVec cannot allocate.
        for _ in 0..page_count {
            buf.push_tail(cursor);
            cursor += hvdef::HV_PAGE_SIZE;
        }
        buf.head.page_count = page_count;
        submit(&buf).map_err(|source| HostAccessError::Modify {
            operation,
            start: addr,
            end,
            batch_start,
            batch_end: cursor,
            source,
        })?;
    }
    Ok(())
}

fn host_access_flags(operation: HostAccessOperation) -> u8 {
    if matches!(operation, HostAccessOperation::Release) {
        return 0;
    }
    (1 << mshv_bindings::MSHV_GPA_HOST_ACCESS_BIT_ACQUIRE)
        | (1 << mshv_bindings::MSHV_GPA_HOST_ACCESS_BIT_READABLE)
        | if matches!(operation, HostAccessOperation::AcquireReadWrite) {
            1 << mshv_bindings::MSHV_GPA_HOST_ACCESS_BIT_WRITABLE
        } else {
            0
        }
}

pub(super) fn sanitize_snp_cpuid(
    function: u32,
    index: u32,
    expose_hypervisor: bool,
    values: &mut [u32; 4],
) {
    if function == x86defs::cpuid::CpuidFunction::VersionAndFeatures.0 && !expose_hypervisor {
        values[2] &= !(1 << 31);
    }
    if function == x86defs::cpuid::CpuidFunction::ExtendedStateEnumeration.0 && index == 1 {
        // TODO: Import a CPUID extended-state page and preserve supported XSS
        // components. The normal SNP CPUID page does not contain the required
        // component subleaves, so exposing this bitmap makes Linux consume
        // missing entries as zero-offset user state.
        values[2] = 0;
        values[3] = 0;
    }
}

pub(super) fn get_snp_cpuid_values(
    vcpufd: &VcpuFd,
    function: u32,
    index: u32,
    xfem: u64,
    xss: u64,
    expose_hypervisor: bool,
) -> Result<[u32; 4], mshv_ioctls::MshvError> {
    let mut values = vcpufd.get_cpuid_values(function, index, xfem, xss)?;
    sanitize_snp_cpuid(function, index, expose_hypervisor, &mut values);
    Ok(values)
}

pub(super) fn snp_cpuid_overrides(expose_hypervisor: bool) -> [virt::CpuidLeaf; 2] {
    [
        // Make the hypervisor-present bit match the guest contract.
        virt::CpuidLeaf::new(
            x86defs::cpuid::CpuidFunction::VersionAndFeatures.0,
            [0, 0, u32::from(expose_hypervisor) << 31, 0],
        )
        .masked([0, 0, 1 << 31, 0]),
        // Do not expose supervisor state without an SNP extended-state page.
        virt::CpuidLeaf::new(
            x86defs::cpuid::CpuidFunction::ExtendedStateEnumeration.0,
            [0; 4],
        )
        .indexed(1)
        .masked([0, 0, u32::MAX, u32::MAX]),
    ]
}

pub(super) fn add_snp_hyperv_cpuid_leaves(
    page: &mut x86defs::snp::HvPspCpuidPage,
) -> Result<(), usize> {
    let mut count = page.count as usize;
    if count > x86defs::snp::HV_PSP_CPUID_LEAF_COUNT_MAX {
        return Err(count);
    }

    for function in SNP_HYPERV_CPUID_FUNCTIONS {
        if page.cpuid_leaf_info[..count]
            .iter()
            .any(|leaf| leaf.eax_in == function && leaf.ecx_in == 0)
        {
            continue;
        }
        if count == x86defs::snp::HV_PSP_CPUID_LEAF_COUNT_MAX {
            return Err(count + 1);
        }

        page.cpuid_leaf_info[count].eax_in = function;
        count += 1;
    }
    page.count = count as u32;
    Ok(())
}

pub(super) fn snp_hv_cpuid_overrides(native_max_leaf: u32) -> [virt::CpuidLeaf; 3] {
    const HV_ISOLATION_TYPE_SNP: u32 = 2;
    let privileges = hvdef::HvPartitionPrivilege::new()
        .with_start_virtual_processor(true)
        .with_isolation(true)
        .into_bits();
    let privilege_high = (privileges >> 32) as u32;

    // MSHV uses EXO partitions. Hyper-V selects their synthetic CPUID limit
    // before checking isolation, so SNP does not make the isolation leaf
    // discoverable. EXO partitions also do not receive the default isolation
    // and StartVP privileges granted to ordinary isolated partitions. Supply
    // the guest-facing isolation contract and advertise OpenVMM's StartVP
    // handling here.
    //
    // Without these overrides, Linux uses the hypercall-page overlay instead
    // of direct VMMCALL hypercalls. Describing non-paravisor SNP isolation also
    // keeps the restricted-injection doorbell EOI path active.
    [
        // Make the isolation configuration leaf discoverable.
        virt::CpuidLeaf::new(
            hvdef::HV_CPUID_FUNCTION_HV_VENDOR_AND_MAX_FUNCTION,
            [
                native_max_leaf.max(hvdef::HV_CPUID_FUNCTION_MS_HV_ISOLATION_CONFIGURATION),
                0,
                0,
                0,
            ],
        )
        .masked([u32::MAX, 0, 0, 0]),
        // Tell the guest that this is an isolated Hyper-V partition.
        virt::CpuidLeaf::new(
            hvdef::HV_CPUID_FUNCTION_MS_HV_FEATURES,
            [0, privilege_high, 0, 0],
        )
        .masked([0, privilege_high, 0, 0]),
        // Describe physical SNP without a paravisor or vTOM boundary.
        virt::CpuidLeaf::new(
            hvdef::HV_CPUID_FUNCTION_MS_HV_ISOLATION_CONFIGURATION,
            [0, HV_ISOLATION_TYPE_SNP, 0, 0],
        )
        .masked([u32::MAX; 4]),
    ]
}

pub(super) fn snp_start_vp_vmsa_gpa(
    context: &hvdef::hypercall::InitialVpContextX64,
) -> Option<u64> {
    // Hyper-V's SNP StartVP guest ABI carries the SEV control register in
    // the nominal RIP field, as supplied by Linux's hv_snp_boot_ap().
    let sev_control = hvdef::HvX64RegisterSevControl::from(context.rip);
    // Bits 1..=11 of SEV control are reserved.
    if !sev_control.enable_encrypted_state() || context.rip & 0xffe != 0 {
        return None;
    }
    // OpenVMM requires the unused context fields to be zero; Hyper-V ignores them.
    if context.as_bytes()[size_of::<u64>()..]
        .iter()
        .any(|&x| x != 0)
    {
        return None;
    }
    let vmsa_gpa = sev_control.vmsa_gpa_page_number() * hvdef::HV_PAGE_SIZE;
    (!vmsa_gpa.is_multiple_of(SNP_UNSAFE_VMSA_ALIGNMENT)).then_some(vmsa_gpa)
}

impl virt::AcceptInitialPages for MshvPartition {
    type Error = Error;

    fn accept_initial_pages(&self, pages: &[virt::InitialPageImport]) -> Result<(), Self::Error> {
        self.inner.snp_launch_initial_pages(pages)
    }
}

impl MshvPartitionInner {
    pub(super) fn add_snp_vmsa_mapping(&self) -> Result<(), Error> {
        let Some(config) = self.isolation.snp().and_then(|snp| snp.config.as_deref()) else {
            return Ok(());
        };
        let Some(vmsa_bytes) = config.vmsa_memory.inner_buf() else {
            return Err(ErrorInner::InvalidSnpVmsaBacking.into());
        };
        let flags = (1 << mshv_bindings::MSHV_SET_MEM_BIT_WRITABLE)
            | (1 << mshv_bindings::MSHV_SET_MEM_BIT_EXECUTABLE);
        let region = mshv_bindings::mshv_user_mem_region {
            size: hvdef::HV_PAGE_SIZE,
            guest_pfn: config.vmsa_gpa / hvdef::HV_PAGE_SIZE,
            userspace_addr: vmsa_bytes.as_ptr() as u64,
            flags,
            rsvd: [0; 7],
        };
        self.memory.lock().ranges.push(Some(crate::MshvMemoryRange {
            region,
            mapped: false,
        }));
        Ok(())
    }

    fn snp_launch_initial_pages(&self, pages: &[virt::InitialPageImport]) -> Result<(), Error> {
        let Some(snp) = self.isolation.snp() else {
            return Err(ErrorInner::IsolationNotSupported.into());
        };
        {
            let mut state = snp.launch_state.lock();
            match *state {
                SnpLaunchState::NotStarted => *state = SnpLaunchState::Started,
                SnpLaunchState::Started => return Err(SnpError::LaunchInProgress.into()),
                SnpLaunchState::Finished => return Ok(()),
                SnpLaunchState::Failed => return Err(SnpError::LaunchFailed.into()),
            }
        }

        match self.snp_launch_initial_pages_inner(snp, pages) {
            Ok(()) => {
                *snp.launch_state.lock() = SnpLaunchState::Finished;
                Ok(())
            }
            Err(err) => {
                *snp.launch_state.lock() = SnpLaunchState::Failed;
                Err(err)
            }
        }
    }

    fn snp_launch_initial_pages_inner(
        &self,
        snp: &SnpPartitionState,
        pages: &[virt::InitialPageImport],
    ) -> Result<(), Error> {
        let (vmsa_gpa, cpuid_gpa) = snp_launch_pages(pages)?;
        let sev_features = if let Some(config) = &snp.config {
            if vmsa_gpa != config.vmsa_gpa {
                return Err(ErrorInner::InvalidSnpVmsaImport.into());
            }
            config.sev_features
        } else {
            let vmsa = self
                .gm
                .read_plain::<x86defs::snp::SevVmsa>(vmsa_gpa)
                .map_err(SnpError::GuestMemory)?;
            vmsa.sev_features.into_bits()
        };
        // GHCB SNP AP-creation requests supply a new VMSA. Save the BSP launch
        // features so handle_snp_ap_create can require each AP VMSA to use the
        // same guest-visible SEV feature set.
        *snp.sev_features.lock() = Some(sev_features);
        self.write_snp_cpuid_page(cpuid_gpa)?;

        self.vmfd
            .set_partition_property(
                HvPartitionPropertyCode::IsolationState.0,
                mshv_bindings::hv_partition_isolation_state_HV_PARTITION_ISOLATION_SECURE as u64,
            )
            .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;

        {
            let mut memory = self.memory.lock();
            for range in memory.ranges.iter_mut().flatten() {
                if !range.mapped {
                    self.vmfd
                        .map_user_memory(range.region)
                        .map_err(|e| SnpError::MapGuestMemory(e.into()))?;
                    range.mapped = true;
                }
            }
        }

        let mut batch_type = None;
        let mut batch = Vec::with_capacity(SNP_IMPORT_CHUNK_PAGES);
        for page in ordered_snp_import_pages(pages, snp.config.is_some()) {
            let Some(page_type) = snp_isolated_page_type(page.import_type)? else {
                continue;
            };
            validate_snp_page_range(page.range)?;
            for pfn in
                page.range.start() / hvdef::HV_PAGE_SIZE..page.range.end() / hvdef::HV_PAGE_SIZE
            {
                if batch_type != Some(page_type) || batch.len() == SNP_IMPORT_CHUNK_PAGES {
                    if let Some(current_type) = batch_type {
                        self.import_isolated_pages(current_type, &batch)?;
                        batch.clear();
                    }
                    batch_type = Some(page_type);
                }
                batch.push(pfn);
            }
        }
        if let Some(page_type) = batch_type {
            self.import_isolated_pages(page_type, &batch)?;
        }

        self.complete_isolated_import(snp.config.as_deref())?;

        let sev_control =
            mshv_bindings::snp::get_sev_control_register(vmsa_gpa / hvdef::HV_PAGE_SIZE);
        self.finalized()?
            .bsp_vcpufd
            .set_hvdef_regs(&[HvRegisterAssoc::from((
                HvX64RegisterName::SevControl,
                sev_control,
            ))])
            .map_err(ErrorInner::Register)?;
        Ok(())
    }

    fn write_snp_cpuid_page(&self, cpuid_gpa: u64) -> Result<(), Error> {
        let mut page = self
            .gm
            .read_plain::<x86defs::snp::HvPspCpuidPage>(cpuid_gpa)
            .map_err(SnpError::GuestMemory)?;
        let count = page.count as usize;
        if count > x86defs::snp::HV_PSP_CPUID_LEAF_COUNT_MAX {
            return Err(SnpError::TooManyCpuidEntries(count).into());
        }
        let finalized = self.finalized()?;
        if finalized.caps.hv1 {
            // Add Hyper-V leaves to the loader's SNP CPUID page. Their values depend
            // on the MSHV partition configuration and are filled in below before import.
            //
            // The SNP and GHCB protocols do not require these leaves in the CPUID page;
            // guests can request them through GHCB instead. This is needed for Linux
            // compatibility: upstream Linux returns zeros for missing synthetic leaves
            // rather than falling back to GHCB. A zero vendor leaf (0x40000000) prevents
            // Hyper-V detection.
            //
            // FUTURE: Consider relying on GHCB CPUID fallback instead. Removing these
            // entries requires updating all supported guests that lack this fallback.
            add_snp_hyperv_cpuid_leaves(&mut page).map_err(SnpError::TooManyCpuidEntries)?;
        }
        let count = page.count as usize;

        for leaf in &mut page.cpuid_leaf_info[..count] {
            let values = get_snp_cpuid_values(
                &finalized.bsp_vcpufd,
                leaf.eax_in,
                leaf.ecx_in,
                leaf.xfem_in,
                leaf.xss_in,
                finalized.caps.hv1,
            )
            .map_err(|e| SnpError::Cpuid(e.into()))?;
            leaf.eax_out = values[0];
            leaf.ebx_out = values[1];
            leaf.ecx_out = values[2];
            leaf.edx_out = values[3];
            leaf.reserved_z = 0;
        }
        self.gm
            .write_plain(cpuid_gpa, &page)
            .map_err(SnpError::GuestMemory)?;
        Ok(())
    }

    fn import_isolated_pages(&self, page_type: u8, pfns: &[u64]) -> Result<(), Error> {
        if pfns.is_empty() {
            return Ok(());
        }

        let mut buf =
            HeaderVec::<ImportIsolatedPagesHeader, u64, 0>::new(ImportIsolatedPagesHeader {
                page_type,
                rsvd: [0; 7],
                page_count: pfns.len() as u64,
            });
        buf.extend_tail_from_slice(pfns);
        // SAFETY: The custom header has the same C layout as
        // `mshv_import_isolated_pages`, followed by `page_count` u64 PFNs.
        let args = unsafe {
            &*buf
                .as_ptr()
                .cast::<mshv_bindings::mshv_import_isolated_pages>()
        };
        self.vmfd
            .import_isolated_pages(args)
            .map_err(|e| SnpError::ImportIsolatedPages(e.into()))?;
        Ok(())
    }

    fn complete_isolated_import(&self, config: Option<&MshvSnpConfig>) -> Result<(), Error> {
        let mut data = mshv_bindings::mshv_complete_isolated_import::default();
        let (parameters, snp_policy) = snp_launch_finish_data(config);
        tracing::info!(
            snp_policy,
            id_block_enabled = parameters.id_block_enabled != 0,
            vmsa_gpa = config.map(|config| config.vmsa_gpa),
            restricted_injection = config.map(|config| {
                x86defs::snp::SevFeatures::from(config.sev_features).restrict_injection()
            }),
            "completing MSHV SNP launch"
        );
        data.import_data.psp_parameters = parameters;
        self.vmfd
            .complete_isolated_import(&data)
            .map_err(|e| SnpError::CompleteIsolatedImport(e.into()))?;
        Ok(())
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct SnpGuestRequest {
    request_gpa: u64,
    response_gpa: u64,
    data_gpa: Option<u64>,
}

#[derive(Debug, Error, Copy, Clone, Eq, PartialEq)]
enum SnpGuestRequestError {
    #[error("required bit is not set in the GHCB valid bitmap")]
    MissingValidBitmapBit,
    #[error("request and response addresses are identical")]
    SameRequestAndResponseAddress,
    #[error("data pages overlap the request or response page")]
    OverlappingDataPages,
    #[error("page at {0:#x} is the active GHCB")]
    AddressMatchesGhcb(u64),
    #[error("address {0:#x} is not page-aligned")]
    UnalignedAddress(u64),
    #[error("page at {0:#x} overflows the address space")]
    AddressOverflow(u64),
    #[error("page at {0:#x} is not fully within guest RAM")]
    PageOutsideGuestRam(u64),
    #[error("cannot read SNP guest message header")]
    UnreadableMessageHeader,
}

fn parse_snp_guest_request(
    ghcb: &x86defs::snp::GhcbPage,
    ghcb_gpa: u64,
    mem_layout: &vm_topology::memory::MemoryLayout,
    gm: &GuestMemory,
) -> Result<SnpGuestRequest, SnpGuestRequestError> {
    if !ghcb_exit_info2_is_valid(ghcb) {
        return Err(SnpGuestRequestError::MissingValidBitmapBit);
    }
    let request_gpa = ghcb.save.sw_exit_info1;
    let response_gpa = ghcb.save.sw_exit_info2;
    if request_gpa == response_gpa {
        return Err(SnpGuestRequestError::SameRequestAndResponseAddress);
    }
    // GHCB specification 56421, section 4.1.7, requires distinct, page-aligned pages.
    let validate_range = |gpa: u64, pages: u64| {
        if !gpa.is_multiple_of(hvdef::HV_PAGE_SIZE) {
            return Err(SnpGuestRequestError::UnalignedAddress(gpa));
        }
        let end = pages
            .checked_mul(hvdef::HV_PAGE_SIZE)
            .and_then(|len| gpa.checked_add(len))
            .ok_or(SnpGuestRequestError::AddressOverflow(gpa))?;
        let range = MemoryRange::new(gpa..end);
        if range.contains_addr(ghcb_gpa) {
            return Err(SnpGuestRequestError::AddressMatchesGhcb(ghcb_gpa));
        }
        let mut ram = memory_range::flatten_ranges(mem_layout.ram().iter().map(|ram| ram.range));
        if !ram.any(|r| r.contains(&range)) {
            return Err(SnpGuestRequestError::PageOutsideGuestRam(gpa));
        }
        Ok(range)
    };
    validate_range(request_gpa, 1)?;
    validate_range(response_gpa, 1)?;
    let mut data_gpa = None;
    // GHCB spec 4.1.8: Extended guest requests behave like regular guest requests,
    // except MSG_REPORT_REQ which uses data page/s to return certificates.
    if ghcb.save.sw_exit_code
        == u64::from(mshv_bindings::snp::SVM_EXITCODE_SNP_EXTENDED_GUEST_REQUEST)
        && gm
            .read_plain::<x86defs::snp::SnpGuestMessageHeader>(request_gpa)
            .map_err(|_| SnpGuestRequestError::UnreadableMessageHeader)?
            .msg_type
            == x86defs::snp::SnpGuestMessageType::REPORT_REQ
    {
        if !ghcb_rax_is_valid(ghcb) || ghcb.save.valid_bitmap1 & GHCB_RBX_VALID_BIT == 0 {
            return Err(SnpGuestRequestError::MissingValidBitmapBit);
        }
        if ghcb.save.rbx != 0 {
            let data = validate_range(ghcb.save.rax, ghcb.save.rbx)?;
            if data.contains_addr(request_gpa) || data.contains_addr(response_gpa) {
                return Err(SnpGuestRequestError::OverlappingDataPages);
            }
            data_gpa = Some(ghcb.save.rax);
        }
    }
    Ok(SnpGuestRequest {
        request_gpa,
        response_gpa,
        data_gpa,
    })
}

fn complete_snp_guest_request(ghcb: &mut x86defs::snp::GhcbPage) {
    ghcb.save.sw_exit_info1 = 0;
    ghcb.save.sw_exit_info2 = 0;
    ghcb.save.valid_bitmap1 |= GHCB_SW_EXIT_INFO1_VALID_BIT | GHCB_SW_EXIT_INFO2_VALID_BIT;
}

/// Builds the PSP launch-finish data from the prepared MSHV SNP configuration.
///
/// The returned `u64` is the effective SNP policy, which the caller records in
/// launch diagnostics.
fn snp_launch_finish_data(
    config: Option<&MshvSnpConfig>,
) -> (mshv_bindings::hv_psp_launch_finish_data, u64) {
    let mut parameters = mshv_bindings::hv_psp_launch_finish_data::default();
    let policy = config.map_or_else(
        || {
            let policy = mshv_bindings::snp::get_default_snp_guest_policy();
            // SAFETY: This generated C union contains a valid u64 view.
            unsafe { policy.as_uint64 }
        },
        |config| config.snp_policy,
    );
    parameters.id_block.policy = mshv_bindings::hv_snp_guest_policy { as_uint64: policy };
    parameters.host_data = config
        .and_then(|config| config.host_data)
        .unwrap_or_default();

    if let Some(source) = config.and_then(|config| config.id_block.as_ref()) {
        let id_block = virt::x86::snp::snp_id_block(source, policy);
        parameters.id_block.launch_digest = id_block.ld;
        parameters.id_block.family_id = id_block.family_id;
        parameters.id_block.image_id = id_block.image_id;
        parameters.id_block.version = id_block.version;
        parameters.id_block.guest_svn = id_block.guest_svn;

        let id_auth = virt::x86::snp::snp_id_auth(source);
        parameters
            .id_auth_info
            .id_block_signature
            .copy_from_slice(id_auth.id_block_signature.as_bytes());
        parameters
            .id_auth_info
            .id_key
            .copy_from_slice(id_auth.id_key.as_bytes());
        parameters
            .id_auth_info
            .id_key_signature
            .copy_from_slice(id_auth.id_key_signature.as_bytes());
        parameters
            .id_auth_info
            .author_key
            .copy_from_slice(id_auth.author_key.as_bytes());
        parameters.id_auth_info.id_key_algorithm = id_auth.id_key_algorithm;
        parameters.id_auth_info.auth_key_algorithm = id_auth.author_key_algorithm;
        parameters.id_block_enabled = 1;
        parameters.author_key_enabled = u8::from(source.author_key_enabled != 0);
    }

    (parameters, policy)
}

/// Returns launch pages in the order required by the active launch source.
///
/// IGVM page directives must retain file order so MSHV reproduces the launch
/// digest signed by the ID block. Loader-generated launches have no external
/// measurement order, so they retain the existing deterministic GPA sort.
fn ordered_snp_import_pages(
    pages: &[virt::InitialPageImport],
    preserve_measurement_order: bool,
) -> Vec<virt::InitialPageImport> {
    let mut ordered_pages = pages.to_vec();
    if !preserve_measurement_order {
        ordered_pages.sort_by_key(|page| page.range.start());
    }
    ordered_pages
}

/// Finds and validates the unique VMSA and CPUID pages needed for SNP launch.
fn snp_launch_pages(pages: &[virt::InitialPageImport]) -> Result<(u64, u64), Error> {
    let mut vmsa = None;
    let mut cpuid = None;
    for page in pages {
        let slot = match page.import_type {
            virt::InitialPageImportType::VpContext => &mut vmsa,
            virt::InitialPageImportType::Cpuid => &mut cpuid,
            _ => continue,
        };
        if slot.is_some() {
            return Err(match page.import_type {
                virt::InitialPageImportType::VpContext => SnpError::MultipleVmsa,
                virt::InitialPageImportType::Cpuid => SnpError::MultipleCpuid,
                _ => unreachable!(),
            }
            .into());
        }
        validate_snp_page_range(page.range)?;
        if page.range.len() != hvdef::HV_PAGE_SIZE {
            return Err(SnpError::InvalidPageRange.into());
        }
        *slot = Some(page.range.start());
    }
    Ok((
        vmsa.ok_or(SnpError::MissingVmsa)?,
        cpuid.ok_or(SnpError::MissingCpuid)?,
    ))
}

fn validate_snp_page_range(range: MemoryRange) -> Result<(), Error> {
    if range.is_empty()
        || !range.start().is_multiple_of(hvdef::HV_PAGE_SIZE)
        || !range.end().is_multiple_of(hvdef::HV_PAGE_SIZE)
    {
        return Err(SnpError::InvalidPageRange.into());
    }
    Ok(())
}

fn snp_isolated_page_type(import_type: virt::InitialPageImportType) -> Result<Option<u8>, Error> {
    Ok(Some(match import_type {
        virt::InitialPageImportType::Normal => mshv_bindings::MSHV_ISOLATED_PAGE_NORMAL as u8,
        virt::InitialPageImportType::NormalUnmeasured => {
            mshv_bindings::MSHV_ISOLATED_PAGE_UNMEASURED as u8
        }
        virt::InitialPageImportType::VpContext => mshv_bindings::MSHV_ISOLATED_PAGE_VMSA as u8,
        virt::InitialPageImportType::Secrets => mshv_bindings::MSHV_ISOLATED_PAGE_SECRETS as u8,
        virt::InitialPageImportType::Cpuid => mshv_bindings::MSHV_ISOLATED_PAGE_CPUID as u8,
        virt::InitialPageImportType::Shared => return Ok(None),
        virt::InitialPageImportType::CpuidExtendedState => {
            return Err(SnpError::UnsupportedPageImportType(import_type).into());
        }
    }))
}

impl MshvProcessor<'_> {
    fn snp_state(partition: &MshvPartitionInner) -> &SnpPartitionState {
        // handle_exit dispatches to these handlers only for an SNP partition.
        partition
            .isolation
            .snp()
            .expect("SNP exit requires SNP state")
    }

    fn snp_hypercall_registers(
        &mut self,
        info: &hvdef::HvX64HypercallInterceptMessage,
    ) -> Result<HvX64RegisterPage, VpHaltReason> {
        let ghcb = self
            .runner
            .ghcb_page()
            .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
        if !snp_hypercall_registers_are_consistent(ghcb, info) {
            tracelimit::warn_ratelimited!("inconsistent SNP hypercall registers");
            return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
        }

        let mut regs = HvX64RegisterPage::new_zeroed();
        regs.gp_registers[x86emu::Gp::RAX as usize] = info.rax;
        regs.gp_registers[x86emu::Gp::RBX as usize] = info.rbx;
        regs.gp_registers[x86emu::Gp::RCX as usize] = info.rcx;
        regs.gp_registers[x86emu::Gp::RDX as usize] = info.rdx;
        regs.gp_registers[x86emu::Gp::RSI as usize] = info.rsi;
        regs.gp_registers[x86emu::Gp::RDI as usize] = info.rdi;
        regs.gp_registers[x86emu::Gp::R8 as usize] = info.r8;
        for (dst, src) in regs.xmm.iter_mut().zip(&info.xmm_registers) {
            *dst = u128::from(*src);
        }
        Ok(regs)
    }

    fn dispatch_snp_hypercall(&mut self, regs: &mut HvX64RegisterPage) -> (u16, u8) {
        let mut handler = MshvHypercallHandler {
            partition: self.partition,
            reg_page: regs,
            caller_vp: self.vpindex,
            isolated: true,
            modified_gp: 0,
            modified_xmm: 0,
        };

        MshvHypercallHandler::DISPATCHER.dispatch(
            &self.partition.gm,
            X64RegisterIo::new(&mut handler, true, false),
        );
        (handler.modified_gp, handler.modified_xmm)
    }

    fn write_snp_hypercall_output(
        &mut self,
        regs: &HvX64RegisterPage,
        modified_gp: u16,
        modified_xmm: u8,
    ) -> Result<(), VpHaltReason> {
        if modified_xmm != 0 {
            tracelimit::warn_ratelimited!(modified_xmm, "unsupported SNP hypercall XMM output");
            return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
        }
        let ghcb = self
            .runner
            .ghcb_page()
            .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
        for (index, value) in regs.gp_registers.iter().copied().enumerate() {
            if modified_gp & (1 << index) != 0 && !set_ghcb_gp(ghcb, index, value) {
                tracelimit::warn_ratelimited!(
                    index,
                    "unsupported SNP hypercall GP-register output"
                );
                return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
            }
        }
        Ok(())
    }

    fn handle_snp_hypercall_intercept(&mut self, message: &HvMessage) -> Result<(), VpHaltReason> {
        let info = message.as_message::<hvdef::HvX64HypercallInterceptMessage>();
        let mut regs = self.snp_hypercall_registers(info)?;
        let (modified_gp, modified_xmm) = self.dispatch_snp_hypercall(&mut regs);
        self.write_snp_hypercall_output(&regs, modified_gp, modified_xmm)
    }

    /// Dispatches SNP exits that can be handled without a VP register page.
    pub(super) async fn handle_snp_exit(
        &mut self,
        exit: &HvMessage,
        dev: &impl CpuIo,
    ) -> Result<(), VpHaltReason> {
        match exit.header.typ {
            HvMessageType::HvMessageTypeInvalidVpRegisterValue => {
                Err(handle_invalid_vp_register_exit(self.vpindex, exit, dev))
            }
            HvMessageType::HvMessageTypeUnrecoverableException => {
                let info = exit.as_message::<hvdef::HvX64UnrecoverableExceptionMessage>();
                tracelimit::warn_ratelimited!(
                    rip = info.header.rip,
                    "SNP VP reported an unrecoverable exception"
                );
                Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })
            }
            HvMessageType::HvMessageTypeGpaAttributeIntercept => {
                {
                    let snp = Self::snp_state(self.partition);
                    let info = exit.as_message::<hvdef::HvX64GpaAttributeInterceptMessage>();
                    assert_eq!(info.vp_index, self.vpindex.index());
                    if let Err(error) = snp.revoke_gpa_attribute_access(self.partition, info) {
                        tracelimit::warn_ratelimited!(
                            error = &*error,
                            vp_index = info.vp_index,
                            "rejected SNP GPA attribute request"
                        );
                        // TODO: Complete the intercept so the hypervisor fails the
                        // pending guest visibility change to the guest. This requires
                        // MSHV support that is not available yet.
                        return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
                    }
                }
                // MSHV_RUN_VP clears intercept suspend and retries the existing
                // guest operation. No completion-register encoding is needed.
                Ok(())
            }
            HvMessageType::HvMessageTypeHypercallIntercept => {
                tracing::trace!("HYPERCALL_INTERCEPT");
                self.handle_snp_hypercall_intercept(exit)
            }
            HvMessageType::HvMessageTypeSynicSintDeliverable => {
                let info = exit.as_message::<hvdef::HvX64SynicSintDeliverableMessage>();
                self.handle_sint_deliverable(info.deliverable_sints);
                Ok(())
            }
            HvMessageType::HvMessageTypeX64ApicEoi => {
                let info = exit.as_message::<hvdef::HvX64ApicEoiMessage>();
                dev.handle_eoi(info.interrupt_vector);
                Ok(())
            }
            HvMessageType::HvMessageTypeX64SevVmgexitIntercept => {
                self.handle_sev_vmgexit_intercept(exit, dev).await
            }
            HvMessageType::HvMessageTypeUnacceptedGpa
            | HvMessageType::HvMessageTypeUnmappedGpa
            | HvMessageType::HvMessageTypeGpaIntercept => {
                let info = exit.as_message::<hvdef::HvX64MemoryInterceptMessage>();
                let instruction = info
                    .instruction_bytes
                    .get(..info.instruction_byte_count as usize);
                tracelimit::warn_ratelimited!(
                    gpa = info.guest_physical_address,
                    gva = info.guest_virtual_address,
                    rip = info.header.rip,
                    access = ?info.header.intercept_access_type,
                    instruction_count = info.instruction_byte_count,
                    ?instruction,
                    exit_type = ?exit.header.typ,
                    "unexpected memory intercept for SNP VP"
                );
                Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })
            }
            exit_type => {
                tracelimit::warn_ratelimited!(
                    ?exit_type,
                    "unexpected non-VMGEXIT message for SNP VP"
                );
                Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })
            }
        }
    }

    fn ensure_cpuid_intercept_expected(
        cpuid_offloads_enabled: bool,
        protocol: &'static str,
        function: u32,
        index: u32,
    ) -> Result<(), VpHaltReason> {
        if cpuid_offloads_enabled {
            tracelimit::warn_ratelimited!(
                protocol,
                function,
                index,
                "unexpected SNP CPUID intercept while CPUID offloads are enabled"
            );
            return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
        }
        Ok(())
    }

    pub(super) fn sev_set_reg(
        &self,
        name: HvX64RegisterName,
        value: u64,
    ) -> Result<(), VpHaltReason> {
        self.runner
            .vcpufd
            .set_hvdef_regs(&[HvRegisterAssoc::from((name, value))])
            .map_err(|err| {
                tracelimit::error_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    ?name,
                    "failed to set SNP VP register"
                );
                VpHaltReason::TripleFault { vtl: Vtl::Vtl0 }
            })
    }

    pub(super) fn sev_get_reg(&self, name: HvX64RegisterName) -> Result<u64, VpHaltReason> {
        let mut assoc = [HvRegisterAssoc::from((name, 0u64))];
        self.runner
            .vcpufd
            .get_hvdef_regs(&mut assoc)
            .map_err(|err| {
                tracelimit::error_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    ?name,
                    "failed to get SNP VP register"
                );
                VpHaltReason::TripleFault { vtl: Vtl::Vtl0 }
            })?;
        Ok(assoc[0].value.as_u64())
    }

    pub(super) async fn handle_sev_vmgexit_intercept(
        &mut self,
        message: &HvMessage,
        dev: &impl CpuIo,
    ) -> Result<(), VpHaltReason> {
        use mshv_bindings::snp::*;
        use x86defs::snp::GhcbInfo;

        let info = message.as_message::<hvdef::HvX64VmgexitInterceptMessage>();
        let ghcb_op = (info.ghcb_msr & GHCB_INFO_MASK as u64) as u32;
        let ghcb_data = info.ghcb_msr >> GHCB_INFO_BIT_WIDTH;
        tracing::trace!(
            ghcb_op,
            ghcb_data,
            ghcb_page_valid = info.flags.ghcb_page_valid(),
            "SNP VMGEXIT"
        );

        // CPUID requests reach userspace only when the corresponding VMGEXIT
        // offloads are disabled. The negotiation, registration, unregistration,
        // shutdown, and normal page-protocol operations are always handled here.
        match ghcb_op {
            GHCB_INFO_SPECIAL_DBGPRINT => {}
            GHCB_INFO_HYP_FEATURE_REQUEST if ghcb_data == 0 => {
                let features = x86defs::snp::GhcbHypervisorFeatures::new()
                    .with_sev_snp(true)
                    .with_sev_snp_ap_creation(true)
                    .with_ghcb_unregister(true)
                    .into_bits();
                let response =
                    GHCB_INFO_HYP_FEATURE_RESPONSE as u64 | features << GHCB_INFO_BIT_WIDTH;
                self.sev_set_reg(HvX64RegisterName::Ghcb, response)?;
            }
            GHCB_INFO_CPUID_REQUEST => {
                let function = (info.ghcb_msr >> 32) as u32;
                let register = ((info.ghcb_msr >> 30) & 3) as usize;
                Self::ensure_cpuid_intercept_expected(
                    self.partition
                        .isolation
                        .snp()
                        .is_some_and(|snp| snp.cpuid_offloads_enabled),
                    "MSR",
                    function,
                    0,
                )?;
                let values = get_snp_cpuid_values(
                    self.runner.vcpufd,
                    function,
                    0,
                    0,
                    0,
                    self.partition.caps().hv1,
                )
                .map_err(|err| {
                    tracelimit::error_ratelimited!(
                        error = &err as &dyn std::error::Error,
                        function,
                        "failed to service SNP MSR CPUID request"
                    );
                    VpHaltReason::TripleFault { vtl: Vtl::Vtl0 }
                })?;
                let response = GHCB_INFO_CPUID_RESPONSE as u64 | u64::from(values[register]) << 32;
                self.sev_set_reg(HvX64RegisterName::Ghcb, response)?;
            }
            GHCB_INFO_SEV_INFO_REQUEST => {
                let values = self
                    .runner
                    .vcpufd
                    .get_cpuid_values(0x8000_001f, 0, 0, 0)
                    .map_err(|err| {
                        tracelimit::error_ratelimited!(
                            error = &err as &dyn std::error::Error,
                            "failed to query SNP CPUID leaf"
                        );
                        VpHaltReason::TripleFault { vtl: Vtl::Vtl0 }
                    })?;
                let c_bit = u64::from(values[1] & 0x3f);
                let response = GHCB_INFO_SEV_INFO_RESPONSE as u64
                    | u64::from(GHCB_PROTOCOL_VERSION_MAX) << 48
                    | u64::from(GHCB_PROTOCOL_VERSION_MIN) << 32
                    | c_bit << 24;
                self.sev_set_reg(HvX64RegisterName::Ghcb, response)?;
            }
            GHCB_INFO_REGISTER_REQUEST => {
                let previous = self.sev_get_reg(HvX64RegisterName::SevGhcbGpa)?;
                let page_number = ghcb_data;
                let ghcb_gpa = page_number << GHCB_INFO_BIT_WIDTH;
                self.sev_set_reg(HvX64RegisterName::SevGhcbGpa, previous & !1)?;
                self.sev_set_reg(HvX64RegisterName::SevGhcbGpa, ghcb_gpa | 1)?;
                self.sev_set_reg(
                    HvX64RegisterName::Ghcb,
                    GHCB_INFO_REGISTER_RESPONSE as u64 | page_number << GHCB_INFO_BIT_WIDTH,
                )?;
            }
            op if u64::from(op) == GhcbInfo::UNREGISTER_REQUEST.0 => {
                let failed = u64::MAX >> GHCB_INFO_BIT_WIDTH;
                let gfn = if ghcb_data != 0 {
                    tracelimit::warn_ratelimited!(
                        ghcb_data,
                        "nonzero reserved data in SNP GHCB unregister request"
                    );
                    failed
                } else {
                    // Release the hypervisor's GHCB mapping before acknowledging
                    // the request, so the guest can make the page private.
                    let result =
                        self.sev_get_reg(HvX64RegisterName::SevGhcbGpa)
                            .and_then(|registered| {
                                if registered & 1 == 0 {
                                    return Ok(0);
                                }
                                self.sev_set_reg(HvX64RegisterName::SevGhcbGpa, registered & !1)?;
                                Ok(registered >> GHCB_INFO_BIT_WIDTH)
                            });
                    // Register access failures are logged by sev_get/set_reg.
                    result.unwrap_or(failed)
                };
                self.sev_set_reg(
                    HvX64RegisterName::Ghcb,
                    (gfn << GHCB_INFO_BIT_WIDTH) | GhcbInfo::UNREGISTER_RESPONSE.0,
                )?;
            }
            GHCB_INFO_SHUTDOWN_REQUEST => {
                tracing::error!(ghcb_data, "SNP guest requested shutdown");
                return Err(VpHaltReason::PowerOff);
            }
            GHCB_INFO_NORMAL => {
                self.handle_sev_nae(info, ghcb_data, dev).await?;
            }
            _ => {
                tracelimit::warn_ratelimited!(
                    ghcb_op,
                    ghcb_data,
                    "unsupported SNP GHCB MSR operation"
                );
                return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
            }
        }

        Ok(())
    }

    /// Handles GHCB page-protocol non-automatic exits forwarded by MSHV.
    ///
    /// The GHCB is guest-writable shared memory, so validate its fields against
    /// the hypervisor-supplied intercept snapshot before using them.
    pub(super) async fn handle_sev_nae(
        &mut self,
        info: &hvdef::HvX64VmgexitInterceptMessage,
        ghcb_pfn: u64,
        dev: &impl CpuIo,
    ) -> Result<(), VpHaltReason> {
        use mshv_bindings::snp::*;

        if !info.flags.ghcb_page_valid()
            || x86defs::snp::GhcbUsage(info.ghcb_page.ghcb_usage) != x86defs::snp::GhcbUsage::BASE
            || !(GHCB_PROTOCOL_VERSION_MIN..=GHCB_PROTOCOL_VERSION_MAX)
                .contains(&u32::from(info.ghcb_page.standard.ghcb_protocol_version))
        {
            tracelimit::warn_ratelimited!(
                ghcb_page_valid = info.flags.ghcb_page_valid(),
                ghcb_usage = info.ghcb_page.ghcb_usage,
                "invalid SNP GHCB page"
            );
            return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
        }

        let ghcb = self
            .runner
            .ghcb_page()
            .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
        if !ghcb_exit_fields_are_valid(ghcb)
            || ghcb.save.sw_exit_code != info.ghcb_page.standard.sw_exit_code
            || ghcb.save.sw_exit_info1 != info.ghcb_page.standard.sw_exit_info1
        {
            return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
        }

        let ghcb_gpa = ghcb_pfn
            .checked_mul(hvdef::HV_PAGE_SIZE)
            .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
        let registered = self.sev_get_reg(HvX64RegisterName::SevGhcbGpa)?;
        if registered & 1 == 0 || registered & !0xfff != ghcb_gpa {
            tracelimit::warn_ratelimited!(
                ghcb_gpa,
                registered,
                "SNP VMGEXIT used an unregistered GHCB page"
            );
            return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
        }

        match info.ghcb_page.standard.sw_exit_code {
            SVM_EXITCODE_CPUID => {
                let cpuid_offloads_enabled = self
                    .partition
                    .isolation
                    .snp()
                    .is_some_and(|snp| snp.cpuid_offloads_enabled);
                let ghcb = self
                    .runner
                    .ghcb_page()
                    .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                if !ghcb_rax_is_valid(ghcb) || ghcb.save.valid_bitmap1 & GHCB_RCX_VALID_BIT == 0 {
                    return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
                }

                let function = ghcb.save.rax as u32;
                let index = ghcb.save.rcx as u32;
                Self::ensure_cpuid_intercept_expected(
                    cpuid_offloads_enabled,
                    "NAE",
                    function,
                    index,
                )?;
                let xfem = if ghcb.save.valid_bitmap1 & GHCB_XCR0_VALID_BIT != 0 {
                    ghcb.save.xcr0
                } else {
                    1
                };
                let xss = if ghcb.save.valid_bitmap0 & GHCB_XSS_VALID_BIT != 0 {
                    ghcb.save.xss
                } else {
                    0
                };
                let values = get_snp_cpuid_values(
                    self.runner.vcpufd,
                    function,
                    index,
                    xfem,
                    xss,
                    self.partition.caps().hv1,
                )
                .map_err(|err| {
                    tracelimit::error_ratelimited!(
                        error = &err as &dyn std::error::Error,
                        function,
                        index,
                        "failed to service SNP GHCB CPUID request"
                    );
                    VpHaltReason::TripleFault { vtl: Vtl::Vtl0 }
                })?;

                let ghcb = self
                    .runner
                    .ghcb_page()
                    .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                set_ghcb_rax(ghcb, u64::from(values[0]));
                ghcb.save.rbx = u64::from(values[1]);
                ghcb.save.rcx = u64::from(values[2]);
                ghcb.save.rdx = u64::from(values[3]);
                ghcb.save.valid_bitmap1 |=
                    GHCB_RBX_VALID_BIT | GHCB_RCX_VALID_BIT | GHCB_RDX_VALID_BIT;
                ghcb.save.sw_exit_info1 = 0;
            }
            exit_code if exit_code == u64::from(SVM_EXITCODE_IOIO_PROT) => {
                let exit_info = u32::try_from(info.ghcb_page.standard.sw_exit_info1)
                    .map_err(|_| VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                if exit_info & ((1 << 1) | (1 << 2) | (1 << 3) | (0x7 << 13)) != 0 {
                    return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
                }
                let len = match exit_info & 0x70 {
                    0x10 => 1,
                    0x20 => 2,
                    0x40 => 4,
                    _ => return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 }),
                };
                let port = (exit_info >> 16) as u16;
                let is_write = exit_info & 1 == 0;
                let ghcb = self
                    .runner
                    .ghcb_page()
                    .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                if is_write && !ghcb_rax_is_valid(ghcb) {
                    return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
                }
                let mut rax = ghcb.save.rax;
                virt_support_x86emu::emulate::emulate_io(
                    self.vpindex,
                    is_write,
                    port,
                    &mut rax,
                    len,
                    dev,
                )
                .await;
                let ghcb = self
                    .runner
                    .ghcb_page()
                    .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                if !is_write {
                    set_ghcb_rax(ghcb, rax);
                }
                ghcb.save.sw_exit_info1 = 0;
            }
            exit_code
                if exit_code == u64::from(SVM_EXITCODE_MMIO_READ)
                    || exit_code == u64::from(SVM_EXITCODE_MMIO_WRITE) =>
            {
                let ghcb = self
                    .runner
                    .ghcb_page()
                    .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                let len = usize::try_from(info.ghcb_page.standard.sw_exit_info2)
                    .ok()
                    .filter(|len| matches!(len, 1 | 2 | 4 | 8))
                    .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                let expected_scratch = ghcb_gpa
                    .checked_add(GHCB_SHARED_BUFFER_OFFSET)
                    .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                if !ghcb_mmio_fields_are_valid(ghcb)
                    || ghcb.save.sw_exit_info2 != info.ghcb_page.standard.sw_exit_info2
                    || ghcb.save.sw_scratch != info.ghcb_page.standard.sw_scratch
                    || info.ghcb_page.standard.sw_scratch != expected_scratch
                {
                    return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
                }

                let address = info.ghcb_page.standard.sw_exit_info1;
                address
                    .checked_add((len - 1) as u64)
                    .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                if exit_code == u64::from(SVM_EXITCODE_MMIO_READ) {
                    let mut data = [0; 8];
                    dev.read_mmio(self.vpindex, address, &mut data[..len]).await;
                    let ghcb = self
                        .runner
                        .ghcb_page()
                        .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                    ghcb.shared_buffer[..len].copy_from_slice(&data[..len]);
                    ghcb.save.sw_exit_info1 = 0;
                } else {
                    let mut data = [0; 8];
                    data[..len].copy_from_slice(&ghcb.shared_buffer[..len]);
                    dev.write_mmio(self.vpindex, address, &data[..len]).await;
                    let ghcb = self
                        .runner
                        .ghcb_page()
                        .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                    ghcb.save.sw_exit_info1 = 0;
                }
            }
            exit_code if exit_code == u64::from(SVM_EXITCODE_HV_DOORBELL_PAGE) => {
                if info.ghcb_page.standard.sw_exit_info1 != u64::from(SVM_NAE_HV_DOORBELL_PAGE_SET)
                {
                    return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
                }

                let ghcb = self
                    .runner
                    .ghcb_page()
                    .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                let doorbell_gpa = info.ghcb_page.standard.sw_exit_info2;
                let doorbell_end = doorbell_gpa
                    .checked_add(hvdef::HV_PAGE_SIZE)
                    .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                if !ghcb_exit_info2_is_valid(ghcb)
                    || ghcb.save.sw_exit_info2 != doorbell_gpa
                    || !doorbell_gpa.is_multiple_of(hvdef::HV_PAGE_SIZE)
                    || !self.partition.mem_layout.ram().iter().any(|range| {
                        range
                            .range
                            .contains(&MemoryRange::new(doorbell_gpa..doorbell_end))
                    })
                {
                    return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
                }

                // Userspace does not maintain SNP page-visibility state yet.
                // Hyper-V validates that the GPA is suitable for use as a
                // doorbell page; propagate a rejected register write as a
                // fatal guest error.
                self.sev_set_reg(HvX64RegisterName::SevDoorbellGpa, doorbell_gpa | 1)?;
                let ghcb = self
                    .runner
                    .ghcb_page()
                    .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                ghcb.save.sw_exit_info1 = 0;
            }
            exit_code if exit_code == u64::from(SVM_EXITCODE_SNP_AP_CREATION) => {
                self.handle_snp_ap_create(info, ghcb_gpa)?;
            }
            exit_code
                if exit_code == u64::from(SVM_EXITCODE_SNP_GUEST_REQUEST)
                    || exit_code == u64::from(SVM_EXITCODE_SNP_EXTENDED_GUEST_REQUEST) =>
            {
                self.handle_snp_guest_request(info, ghcb_gpa)?;
            }
            exit_code => {
                tracelimit::warn_ratelimited!(
                    exit_code,
                    sw_exit_info1 = info.ghcb_page.standard.sw_exit_info1,
                    sw_exit_info2 = info.ghcb_page.standard.sw_exit_info2,
                    sw_scratch = info.ghcb_page.standard.sw_scratch,
                    "unhandled SNP GHCB NAE"
                );
                return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
            }
        }

        Ok(())
    }

    fn handle_snp_guest_request(
        &mut self,
        info: &hvdef::HvX64VmgexitInterceptMessage,
        ghcb_gpa: u64,
    ) -> Result<(), VpHaltReason> {
        let request_gpa = info.ghcb_page.standard.sw_exit_info1;
        let response_gpa = info.ghcb_page.standard.sw_exit_info2;
        let request = {
            let ghcb = self.runner.ghcb_page().ok_or_else(|| {
                tracelimit::error_ratelimited!("missing GHCB for SNP guest request");
                VpHaltReason::TripleFault { vtl: Vtl::Vtl0 }
            })?;
            if ghcb.save.sw_exit_info2 != response_gpa {
                tracelimit::warn_ratelimited!(
                    ghcb_response_gpa = ghcb.save.sw_exit_info2,
                    response_gpa,
                    "SNP guest request response address differs from the intercept"
                );
                return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
            }
            let gm = &self.partition.gm;
            let layout = &self.partition.mem_layout;
            let request = match parse_snp_guest_request(ghcb, ghcb_gpa, layout, gm) {
                Ok(request) => request,
                Err(error) => {
                    tracelimit::warn_ratelimited!(
                        error = &error as &dyn std::error::Error,
                        request_gpa,
                        response_gpa,
                        "rejected invalid SNP guest request"
                    );
                    // AMD GHCB specification 56421, revision 2.04, section 4.1, Table 8 (p. 49):
                    // https://docs.amd.com/api/khub/documents/oJly8EPzLO1Bt7ncrkCytw/content
                    let reason = match error {
                        SnpGuestRequestError::MissingValidBitmapBit => {
                            GHCB_ERROR_MISSING_VALID_BITMAP_BIT
                        }
                        _ => GHCB_ERROR_INVALID_INPUT,
                    };
                    set_ghcb_error(ghcb, reason);
                    return Ok(());
                }
            };
            // Per GHCB spec 4.1.8.1: hypervisor is not required to return the certificates,
            // so for now let's write an empty table by zeroing the first cert_table entry
            // (16-byte GUID, 4-byte offset, 4-byte length).
            if let Some(gpa) = request.data_gpa
                && let Err(error) = gm.write_at(gpa, &[0; 24])
            {
                tracelimit::warn_ratelimited!(
                    error = &error as &dyn std::error::Error,
                    data_gpa = gpa,
                    "failed to write empty SNP certificate table"
                );
                set_ghcb_error(ghcb, GHCB_ERROR_INVALID_INPUT);
                return Ok(());
            }
            request
        };
        let request = mshv_bindings::mshv_issue_psp_guest_request {
            req_gpa: request.request_gpa,
            rsp_gpa: request.response_gpa,
        };
        if let Err(error) = self.partition.vmfd.psp_issue_guest_request(&request) {
            tracelimit::error_ratelimited!(
                error = &error as &dyn std::error::Error,
                request_gpa,
                response_gpa,
                "MSHV SNP guest request failed"
            );
            return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
        }

        let ghcb = self.runner.ghcb_page().ok_or_else(|| {
            tracelimit::error_ratelimited!("missing GHCB after SNP guest request");
            VpHaltReason::TripleFault { vtl: Vtl::Vtl0 }
        })?;
        complete_snp_guest_request(ghcb);
        Ok(())
    }

    pub(super) fn handle_snp_ap_create(
        &mut self,
        info: &hvdef::HvX64VmgexitInterceptMessage,
        ghcb_gpa: u64,
    ) -> Result<(), VpHaltReason> {
        let request = {
            let ghcb = self
                .runner
                .ghcb_page()
                .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
            if ghcb.save.sw_exit_info2 != info.ghcb_page.standard.sw_exit_info2 {
                return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
            }
            match parse_snp_ap_create_request(ghcb) {
                Ok(request) => request,
                Err(error) => {
                    tracelimit::warn_ratelimited!(
                        ?error,
                        "rejected invalid SNP AP creation request"
                    );
                    set_ghcb_error(ghcb, GHCB_ERROR_INVALID_INPUT);
                    return Ok(());
                }
            }
        };
        let Some(snp) = self.partition.isolation.snp() else {
            return Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 });
        };
        let launch_sev_features = *snp.sev_features.lock();
        if launch_sev_features != Some(request.sev_features) {
            tracelimit::warn_ratelimited!(
                sev_features = request.sev_features,
                ?launch_sev_features,
                "rejected SNP AP creation with mismatched SEV features"
            );
            let ghcb = self
                .runner
                .ghcb_page()
                .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
            set_ghcb_error(ghcb, GHCB_ERROR_INVALID_INPUT);
            return Ok(());
        }

        let target_vp = vp_index_for_apic_id(
            request.apic_id,
            self.partition
                .vps
                .iter()
                .map(|vp| (vp.vp_info.base.vp_index, vp.vp_info.apic_id)),
        );
        let vmsa_end = request.vmsa_gpa.checked_add(hvdef::HV_PAGE_SIZE);
        let valid_vmsa = vmsa_end.is_some_and(|end| {
            request.vmsa_gpa != ghcb_gpa
                && self.partition.mem_layout.ram().iter().any(|range| {
                    range
                        .range
                        .contains(&MemoryRange::new(request.vmsa_gpa..end))
                })
        });
        let target_vp = match target_vp {
            Some(target_vp) if valid_vmsa && !target_vp.is_bsp() && target_vp != self.vpindex => {
                target_vp
            }
            _ => {
                tracelimit::warn_ratelimited!(
                    apic_id = request.apic_id,
                    vmsa_gpa = request.vmsa_gpa,
                    sev_features = request.sev_features,
                    ?target_vp,
                    "rejected invalid SNP AP creation target"
                );
                let ghcb = self
                    .runner
                    .ghcb_page()
                    .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
                set_ghcb_error(ghcb, GHCB_ERROR_INVALID_INPUT);
                return Ok(());
            }
        };
        tracing::trace!(
            target_vp = target_vp.index(),
            apic_id = request.apic_id,
            vmsa_gpa = request.vmsa_gpa,
            sev_features = request.sev_features,
            "creating SNP AP"
        );
        let request = mshv_bindings::mshv_sev_snp_ap_create {
            vp_id: u64::from(target_vp.index()),
            vmsa_gpa: request.vmsa_gpa,
        };
        if let Err(error) = self.partition.vmfd.sev_snp_ap_create(&request) {
            tracelimit::error_ratelimited!(
                error = &error as &dyn std::error::Error,
                target_vp = target_vp.index(),
                vmsa_gpa = request.vmsa_gpa,
                "failed to create SNP AP"
            );
            let ghcb = self
                .runner
                .ghcb_page()
                .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
            set_ghcb_error(ghcb, GHCB_ERROR_INVALID_INPUT);
            return Ok(());
        }

        let ghcb = self
            .runner
            .ghcb_page()
            .ok_or(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })?;
        ghcb.save.sw_exit_info1 = 0;
        ghcb.save.valid_bitmap1 |= GHCB_SW_EXIT_INFO1_VALID_BIT;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn host_access_validates_complete_mapped_ram_ranges() {
        for (addr, size) in [(0, 0), (u64::MAX, 1), (u64::MAX - 1, 1), (1, u64::MAX)] {
            assert!(PageRange::new(addr, size).is_err());
        }
        let range = PageRange::new(4095, 2).unwrap();
        let first = PageRange::new(0, 4096).unwrap();
        let second = PageRange::new(4096, 4096).unwrap();
        assert_eq!(range.start, 0);
        assert_eq!(range.end, 8192);
        assert!(validate_ram(range, false, &[first, second], &[(range, false)]).is_ok());
        assert!(validate_ram(range, true, &[first, second], &[(range, false)]).is_err());
        assert!(validate_ram(range, false, &[first], &[(range, true)]).is_err());
        assert!(validate_ram(range, false, &[first, second], &[(first, true)]).is_err());
        assert!(
            validate_ram(
                range,
                true,
                &[first, second],
                &[(second, true), (first, true)]
            )
            .is_ok()
        );
        assert!(
            validate_ram(
                range,
                false,
                &[first, second],
                &[(first, true), (second, false)]
            )
            .is_ok()
        );
        assert!(
            validate_ram(
                range,
                true,
                &[first, second],
                &[(first, true), (second, false)]
            )
            .is_err()
        );
    }

    #[test]
    fn host_release_validates_all_ranges_and_reports_partial_failure() {
        let first = PageRange::new(0, 4096).unwrap();
        let second = PageRange::new(4096, 4096).unwrap();
        let ram = PageRange::new(0, 8192).unwrap();
        let mut released = Vec::new();
        assert!(
            release_host_access_ranges(
                &[first, second],
                false,
                &[first],
                &[(ram, true)],
                |range| {
                    released.push(range);
                    Ok(())
                }
            )
            .is_err()
        );
        assert!(released.is_empty());
        assert!(
            release_host_access_ranges(&[first, second], true, &[ram], &[(ram, false)], |range| {
                released.push(range);
                Ok(())
            })
            .is_err()
        );
        assert!(released.is_empty());
        let error =
            release_host_access_ranges(&[first, second], true, &[ram], &[(ram, true)], |range| {
                if range == second {
                    anyhow::bail!("backend release denied");
                }
                released.push(range);
                Ok(())
            })
            .unwrap_err();
        assert_eq!(released, [first]);
        assert!(error.to_string().contains("after 1 completed ranges"));
        released.clear();
        for _ in 0..16 {
            release_host_access_ranges(&[first, second], false, &[ram], &[(ram, true)], |range| {
                released.push(range);
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(released.len(), 32);
    }

    #[test]
    fn attribute_ranges_reject_malformed_input_and_expand_page_sizes() {
        use hvdef::hypercall::HvGpaRange;
        use hvdef::hypercall::HvGpaRangeExtended;
        use hvdef::hypercall::HvGpaRangeExtendedLargePage;

        let mut message = hvdef::HvX64GpaAttributeInterceptMessage::new_zeroed();
        for count in [0, 30, 31] {
            message.flags.set_range_count(count);
            assert!(attribute_ranges(&message).is_err());
        }
        message.flags.set_range_count(3);
        message.ranges[0] = HvGpaRange(
            HvGpaRangeExtended::new()
                .with_gpa_page_number(1)
                .with_additional_pages(1)
                .into_bits(),
        );
        message.ranges[1] = HvGpaRange(
            HvGpaRangeExtendedLargePage::new()
                .with_large_page(true)
                .with_gpa_large_page_number(2)
                .with_additional_pages(1)
                .into_bits(),
        );
        message.ranges[2] = HvGpaRange(
            HvGpaRangeExtendedLargePage::new()
                .with_large_page(true)
                .with_page_size(true)
                .with_gpa_large_page_number(512)
                .into_bits(),
        );
        assert_eq!(
            attribute_ranges(&message).unwrap(),
            [
                PageRange {
                    start: 4096,
                    end: 12288
                },
                PageRange {
                    start: 4 << 20,
                    end: 8 << 20
                },
                PageRange {
                    start: 1 << 30,
                    end: 2 << 30
                },
            ]
        );
        message.flags.set_range_count(1);
        for malformed in [
            HvGpaRange(
                HvGpaRangeExtended::new()
                    .with_gpa_page_number((1 << 52) - 1)
                    .into_bits(),
            ),
            HvGpaRange(
                HvGpaRangeExtendedLargePage::new()
                    .with_large_page(true)
                    .with_page_size(true)
                    .with_gpa_large_page_number(1)
                    .into_bits(),
            ),
            HvGpaRange((1 << 11) | (1 << 13)),
        ] {
            message.ranges[0] = malformed;
            assert!(attribute_ranges(&message).is_err());
        }
        message.ranges.fill(HvGpaRange(0));
        message.flags.set_range_count(29);
        assert_eq!(attribute_ranges(&message).unwrap().len(), 29);
        message.flags = hvdef::HvX64GpaAttributeInterceptMessageFlags::from_bits(1 | (1 << 14));
        assert!(attribute_ranges(&message).is_err());
    }

    #[test]
    fn host_access_batches_preserve_headers_and_gpas() {
        let acquire = 1 << mshv_bindings::MSHV_GPA_HOST_ACCESS_BIT_ACQUIRE;
        let readable = 1 << mshv_bindings::MSHV_GPA_HOST_ACCESS_BIT_READABLE;
        let writable = 1 << mshv_bindings::MSHV_GPA_HOST_ACCESS_BIT_WRITABLE;
        let start = 7 * hvdef::HV_PAGE_SIZE;
        let pages = HOST_ACCESS_BATCH_PAGES as u64 * 2 + 3;
        for (operation, flags) in [
            (HostAccessOperation::Release, 0),
            (HostAccessOperation::AcquireRead, acquire | readable),
            (
                HostAccessOperation::AcquireReadWrite,
                acquire | readable | writable,
            ),
        ] {
            let mut next = start;
            let mut counts = Vec::new();
            submit_host_access_batches(start, pages * hvdef::HV_PAGE_SIZE, operation, |buf| {
                assert_eq!(buf.head.flags, flags);
                assert_eq!(buf.head.rsvd, [0; 7]);
                assert_eq!(buf.head.page_count, buf.tail.len() as u64);
                counts.push(buf.tail.len());
                for &gpa in &buf.tail {
                    assert_eq!(gpa, next);
                    next += hvdef::HV_PAGE_SIZE;
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(
                counts,
                [HOST_ACCESS_BATCH_PAGES, HOST_ACCESS_BATCH_PAGES, 3]
            );
            assert_eq!(next, start + pages * hvdef::HV_PAGE_SIZE);
        }
    }

    #[test]
    fn host_access_batch_failure_stops_and_reports_only_completed_prefix() {
        let start = 7 * hvdef::HV_PAGE_SIZE;
        let batch_size = HOST_ACCESS_BATCH_PAGES as u64 * hvdef::HV_PAGE_SIZE;
        let size = batch_size * 2 + hvdef::HV_PAGE_SIZE;
        for failed_batch in 0..3 {
            let mut submissions = 0;
            let error =
                submit_host_access_batches(start, size, HostAccessOperation::Release, |_| {
                    let batch = submissions;
                    submissions += 1;
                    if batch == failed_batch {
                        Err(KernelError::Kernel(io::Error::other("injected failure")))
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
            assert_eq!(submissions, failed_batch + 1);
            let HostAccessError::Modify {
                operation: HostAccessOperation::Release,
                start: actual_start,
                end,
                batch_start,
                batch_end,
                ..
            } = &error
            else {
                panic!("unexpected error: {error}");
            };
            assert_eq!(*actual_start, start);
            assert_eq!(*end, start + size);
            assert_eq!(*batch_start, start + failed_batch * batch_size);
            assert_eq!(*batch_end, (batch_start + batch_size).min(start + size));
            let context = error.to_string();
            assert!(context.contains(&format!("completed prefix {start:#x}..{batch_start:#x}")));
            assert!(context.contains("failed batch may have partial effects"));
            assert!(std::error::Error::source(&error).is_some());
        }
    }

    #[test]
    fn invalid_host_access_batch_ranges_do_not_submit() {
        for (addr, size) in [
            (0, 0),
            (1, hvdef::HV_PAGE_SIZE),
            (0, 1),
            (u64::MAX - hvdef::HV_PAGE_SIZE + 1, hvdef::HV_PAGE_SIZE),
        ] {
            let error =
                submit_host_access_batches(addr, size, HostAccessOperation::AcquireRead, |_| {
                    panic!("invalid range must not reach submission")
                })
                .unwrap_err();
            assert!(matches!(error, HostAccessError::InvalidRange));
        }
    }

    fn snp_config(features: x86defs::snp::SevFeatures) -> virt::SnpConfig {
        let mut page = Box::new(virt::SnpVmsaPage::new_zeroed());
        let (vmsa, _) = x86defs::snp::SevVmsa::mut_from_prefix(&mut page.data).unwrap();
        vmsa.sev_features = features;
        vmsa.rip = 0x1234;
        virt::SnpConfig {
            host_data: None,
            policy: 0x30000,
            highest_vtl: 0,
            shared_gpa_boundary: 0,
            has_relocation: false,
            vp_contexts: vec![virt::SnpVpContext {
                gpa: 0x1000,
                vp_index: VpIndex::BSP,
                page,
            }],
            id_block: None,
        }
    }

    #[test]
    fn snp_igvm_injection_selects_creation_policy_and_preserves_vmsa() {
        let restricted_args = partition_create_args(
            &virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::DirectBoot {
                restricted_injection: true,
            }),
            Default::default(),
        )
        .unwrap();
        for restricted in [false, true] {
            let features = x86defs::snp::SevFeatures::new()
                .with_snp(true)
                .with_restrict_injection(restricted);
            let config = snp_config(features);
            let sev_features = snp_sev_features(&config).unwrap();
            assert_eq!(sev_features.restrict_injection(), restricted);
            let args = partition_create_args(
                &virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::Igvm(Box::new(
                    config.clone(),
                ))),
                Default::default(),
            )
            .unwrap();
            assert_eq!(
                args.pt_flags ^ restricted_args.pt_flags,
                if restricted {
                    0
                } else {
                    MSHV_PT_SNP_NORMAL_INJECTION << MSHV_PT_SNP_INJECTION_POLICY_SHIFT
                },
            );
            assert_eq!(
                (args.pt_flags >> MSHV_PT_SNP_INJECTION_POLICY_SHIFT) & 3,
                if restricted { 0 } else { 1 },
            );

            let mut prepared = prepare_snp_config(&config, 48).unwrap();
            assert_eq!(prepared.sev_features, features.into_bits());
            assert_eq!(prepared.snp_policy, config.policy);
            assert_eq!(prepared.vmsa_gpa, config.vp_contexts[0].gpa);
            let prepared_page = prepared.vmsa_memory.inner_buf_mut().unwrap();
            assert_eq!(prepared_page, &config.vp_contexts[0].page.data);
            let (vmsa, _) = x86defs::snp::SevVmsa::read_from_prefix(prepared_page).unwrap();
            assert_eq!(vmsa.rip, 0x1234);
        }
    }

    #[test]
    fn snp_direct_boot_partition_policy_matches_vmsa() {
        for restricted_injection in [false, true] {
            let args = partition_create_args(
                &virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::DirectBoot {
                    restricted_injection,
                }),
                Default::default(),
            )
            .unwrap();
            let vmsa = virt::x86::snp::vmsa_from_initial_regs(
                &virt::x86::X86InitialRegs {
                    registers: Default::default(),
                    mtrrs: Default::default(),
                    pat: Default::default(),
                },
                virt::x86::snp::SnpVmsaConfig {
                    restricted_injection,
                },
            );
            assert_eq!(vmsa.sev_features.restrict_injection(), restricted_injection);
            assert_eq!(
                (args.pt_flags >> MSHV_PT_SNP_INJECTION_POLICY_SHIFT) & 3,
                if vmsa.sev_features.restrict_injection() {
                    0
                } else {
                    1
                },
            );
        }
    }

    #[test]
    fn injection_policy_is_snp_only() {
        let args = partition_create_args(&virt::ProtoPartitionIsolation::None, Default::default())
            .unwrap();
        assert_eq!(args.pt_flags & (3 << MSHV_PT_SNP_INJECTION_POLICY_SHIFT), 0);
    }

    #[test]
    fn snp_igvm_rejects_unsupported_injection_features_before_creation() {
        let features = x86defs::snp::SevFeatures::new().with_snp(true);
        for features in [
            features.with_snp(false),
            features.with_alternate_injection(true),
            features.with_secure_avic(true),
            features
                .with_restrict_injection(true)
                .with_alternate_injection(true),
            features.with_vtom(true),
        ] {
            let config = snp_config(features);
            assert!(matches!(
                partition_create_args(
                    &virt::ProtoPartitionIsolation::Snp(virt::SnpPartitionConfig::Igvm(Box::new(
                        config
                    ))),
                    Default::default(),
                )
                .unwrap_err()
                .0,
                ErrorInner::UnsupportedSnpIgvmVmsa { .. }
            ));
        }
    }

    #[test]
    fn snp_igvm_rejects_invalid_topology_before_creation() {
        let mut config = snp_config(x86defs::snp::SevFeatures::new().with_snp(true));
        config.vp_contexts[0].vp_index = VpIndex::new(1);
        assert!(matches!(
            snp_sev_features(&config).unwrap_err().0,
            ErrorInner::InvalidSnpIgvmTopology
        ));
        config.vp_contexts[0].vp_index = VpIndex::BSP;
        config.vp_contexts.push(config.vp_contexts[0].clone());
        assert!(matches!(
            snp_sev_features(&config).unwrap_err().0,
            ErrorInner::InvalidSnpIgvmTopology
        ));
        config.vp_contexts.clear();
        assert!(matches!(
            snp_sev_features(&config).unwrap_err().0,
            ErrorInner::InvalidSnpIgvmTopology
        ));
    }

    #[test]
    fn snp_igvm_rejects_invalid_vmsa_gpa_before_creation() {
        for gpa in [0x1001, !(hvdef::HV_PAGE_SIZE - 1)] {
            let mut config = snp_config(x86defs::snp::SevFeatures::new().with_snp(true));
            config.vp_contexts[0].gpa = gpa;
            assert!(matches!(
                snp_sev_features(&config).unwrap_err().0,
                ErrorInner::InvalidSnpVmsaGpa(invalid) if invalid == gpa
            ));
        }
    }

    #[test]
    fn snp_igvm_preparation_checks_partition_address_width() {
        let config = snp_config(x86defs::snp::SevFeatures::new().with_snp(true));
        snp_sev_features(&config).unwrap();
        assert!(matches!(
            prepare_snp_config(&config, 12).unwrap_err().0,
            ErrorInner::InvalidSnpVmsaGpa(0x1000)
        ));
        for width in [13, 48, 64] {
            prepare_snp_config(&config, width).unwrap();
        }
    }

    #[test]
    fn validates_snp_certificate_buffer() {
        use SnpGuestRequestError::*;

        let layout = vm_topology::memory::MemoryLayout::new_with_numa(
            &[0x5000, 0x3000],
            &[MemoryRange::new(0x6000..0x7000)],
            &[],
            &[],
            None,
        )
        .unwrap();
        let gm = GuestMemory::allocate(0x9000);
        let mut ghcb = x86defs::snp::GhcbPage::new_zeroed();
        ghcb.save.sw_exit_code =
            u64::from(mshv_bindings::snp::SVM_EXITCODE_SNP_EXTENDED_GUEST_REQUEST);
        ghcb.save.sw_exit_info1 = 0x2000;
        ghcb.save.sw_exit_info2 = 0x3000;
        ghcb.save.valid_bitmap1 = GHCB_SW_EXIT_INFO2_VALID_BIT;
        let check = |ghcb: &x86defs::snp::GhcbPage| {
            parse_snp_guest_request(ghcb, 0x1000, &layout, &gm).map(|r| r.data_gpa)
        };
        let mut header = x86defs::snp::SnpGuestMessageHeader::new_zeroed();
        header.msg_type = x86defs::snp::SnpGuestMessageType::KEY_REQ;
        gm.write_plain(0x2000, &header).unwrap();
        assert_eq!(check(&ghcb), Ok(None));

        header.msg_type = x86defs::snp::SnpGuestMessageType::REPORT_REQ;
        gm.write_plain(0x2000, &header).unwrap();
        ghcb.save.valid_bitmap1 |= GHCB_RBX_VALID_BIT;
        assert_eq!(check(&ghcb), Err(MissingValidBitmapBit));
        ghcb.save.valid_bitmap0 |= GHCB_RAX_VALID_BIT;
        ghcb.save.valid_bitmap1 &= !GHCB_RBX_VALID_BIT;
        assert_eq!(check(&ghcb), Err(MissingValidBitmapBit));
        ghcb.save.valid_bitmap1 |= GHCB_RBX_VALID_BIT;

        for (gpa, pages, expected) in [
            (0, 0, Ok(None)),
            (0x4000, 2, Ok(Some(0x4000))), // Adjacent NUMA nodes.
            (0x5000, 3, Err(PageOutsideGuestRam(0x5000))), // MMIO gap.
            (0x1000, 1, Err(AddressMatchesGhcb(0x1000))),
            (0x2000, 1, Err(OverlappingDataPages)),
            (0x3000, 1, Err(OverlappingDataPages)),
            (0x8000, 2, Err(PageOutsideGuestRam(0x8000))),
            (0x7000, u64::MAX, Err(AddressOverflow(0x7000))),
        ] {
            ghcb.save.rax = gpa;
            ghcb.save.rbx = pages;
            assert_eq!(check(&ghcb), expected, "gpa={gpa:#x}, pages={pages}");
        }
    }

    #[test]
    fn validates_snp_guest_request_pages() {
        let layout = vm_topology::memory::MemoryLayout::new(0x4000, &[], &[], &[], None).unwrap();
        let gm = GuestMemory::allocate(0x4000);
        let mut ghcb = x86defs::snp::GhcbPage::new_zeroed();
        ghcb.save.valid_bitmap1 |= GHCB_SW_EXIT_INFO2_VALID_BIT;
        for (request_gpa, response_gpa) in [(0, 0x3000), (0x1000, 0x2000)] {
            ghcb.save.sw_exit_info1 = request_gpa;
            ghcb.save.sw_exit_info2 = response_gpa;
            assert_eq!(
                parse_snp_guest_request(&ghcb, 0x8000, &layout, &gm),
                Ok(SnpGuestRequest {
                    request_gpa,
                    response_gpa,
                    data_gpa: None,
                })
            );
        }

        let last_page = !(hvdef::HV_PAGE_SIZE - 1);
        for (request_gpa, response_gpa, error) in [
            (
                0x1000,
                0x1000,
                SnpGuestRequestError::SameRequestAndResponseAddress,
            ),
            (
                0x1001,
                0x2000,
                SnpGuestRequestError::UnalignedAddress(0x1001),
            ),
            (
                0x1000,
                0x2001,
                SnpGuestRequestError::UnalignedAddress(0x2001),
            ),
            (
                last_page,
                0x2000,
                SnpGuestRequestError::AddressOverflow(last_page),
            ),
            (
                0x1000,
                last_page,
                SnpGuestRequestError::AddressOverflow(last_page),
            ),
            (
                0x4000,
                0x2000,
                SnpGuestRequestError::PageOutsideGuestRam(0x4000),
            ),
            (
                0x1000,
                0x4000,
                SnpGuestRequestError::PageOutsideGuestRam(0x4000),
            ),
        ] {
            ghcb.save.sw_exit_info1 = request_gpa;
            ghcb.save.sw_exit_info2 = response_gpa;
            assert_eq!(
                parse_snp_guest_request(&ghcb, 0x8000, &layout, &gm),
                Err(error)
            );
        }
    }

    #[test]
    fn requires_snp_guest_request_response_valid_bit() {
        let layout = vm_topology::memory::MemoryLayout::new(0x4000, &[], &[], &[], None).unwrap();
        let gm = GuestMemory::allocate(0x4000);
        let mut ghcb = x86defs::snp::GhcbPage::new_zeroed();
        ghcb.save.sw_exit_info1 = 0x1000;
        ghcb.save.sw_exit_info2 = 0x2000;
        assert_eq!(
            parse_snp_guest_request(&ghcb, 0x8000, &layout, &gm),
            Err(SnpGuestRequestError::MissingValidBitmapBit)
        );
        ghcb.save.valid_bitmap1 |= GHCB_SW_EXIT_INFO2_VALID_BIT;
        assert_eq!(
            parse_snp_guest_request(&ghcb, 0x8000, &layout, &gm),
            Ok(SnpGuestRequest {
                request_gpa: 0x1000,
                response_gpa: 0x2000,
                data_gpa: None,
            })
        );
    }

    #[test]
    fn completes_snp_guest_request() {
        let mut ghcb = x86defs::snp::GhcbPage::new_zeroed();
        ghcb.save.sw_exit_info1 = 0x400000;
        ghcb.save.sw_exit_info2 = 0x500000;
        ghcb.save.valid_bitmap1 |= GHCB_SW_EXIT_CODE_VALID_BIT;
        complete_snp_guest_request(&mut ghcb);
        assert_eq!(ghcb.save.sw_exit_info1, 0);
        assert_eq!(ghcb.save.sw_exit_info2, 0);
        assert!(ghcb_exit_fields_are_valid(&ghcb));
        assert!(ghcb_exit_info2_is_valid(&ghcb));
    }

    #[test]
    fn snp_hypercall_requires_valid_consistent_registers() {
        let mut ghcb = x86defs::snp::GhcbPage::new_zeroed();
        let mut info = hvdef::HvX64HypercallInterceptMessage::new_zeroed();
        for (index, value) in [
            (x86emu::Gp::RAX as usize, 1),
            (x86emu::Gp::RCX as usize, 2),
            (x86emu::Gp::RDX as usize, 3),
            (x86emu::Gp::R8 as usize, 4),
        ] {
            assert!(set_ghcb_gp(&mut ghcb, index, value));
        }
        info.rax = ghcb.save.rax;
        info.rcx = ghcb.save.rcx;
        info.rdx = ghcb.save.rdx;
        info.r8 = ghcb.save.r8;

        assert!(snp_hypercall_registers_are_consistent(&ghcb, &info));

        ghcb.save.rdx ^= 1;
        assert!(!snp_hypercall_registers_are_consistent(&ghcb, &info));
        ghcb.save.valid_bitmap1 &= !GHCB_RDX_VALID_BIT;
        assert!(snp_hypercall_registers_are_consistent(&ghcb, &info));

        ghcb.save.r8 ^= 1;
        assert!(!snp_hypercall_registers_are_consistent(&ghcb, &info));
        ghcb.save.valid_bitmap1 &= !GHCB_R8_VALID_BIT;
        assert!(snp_hypercall_registers_are_consistent(&ghcb, &info));
    }

    #[test]
    fn snp_hv_cpuid_exposes_isolation() {
        let leaves = snp_hv_cpuid_overrides(0x40000010);
        assert_eq!(leaves[0].result[0], 0x40000010);
        let privileges = hvdef::HvPartitionPrivilege::from(
            u64::from(leaves[1].result[0]) | (u64::from(leaves[1].result[1]) << 32),
        );
        assert!(privileges.start_virtual_processor());
        assert!(privileges.isolation());
        assert_eq!(leaves[2].result, [0, 2, 0, 0]);
    }

    #[test]
    fn snp_cpuid_overrides_match_sanitization() {
        let hidden = snp_cpuid_overrides(false);
        assert_eq!(hidden[0].result[2], 0);
        assert_eq!(hidden[0].mask[2], 1 << 31);

        let exposed = snp_cpuid_overrides(true);
        assert_eq!(exposed[0].result[2], 1 << 31);
        assert_eq!(exposed[0].mask[2], 1 << 31);

        assert_eq!(
            exposed[1].function,
            x86defs::cpuid::CpuidFunction::ExtendedStateEnumeration.0
        );
        assert_eq!(exposed[1].index, Some(1));
        assert_eq!(exposed[1].result[2..], [0, 0]);
        assert_eq!(exposed[1].mask[2..], [u32::MAX, u32::MAX]);
    }

    #[test]
    fn adds_hyperv_leaves_to_snp_cpuid_page() {
        let mut page = x86defs::snp::HvPspCpuidPage::new_zeroed();
        page.count = 1;
        page.cpuid_leaf_info[0].eax_in = hvdef::HV_CPUID_FUNCTION_HV_VENDOR_AND_MAX_FUNCTION;

        add_snp_hyperv_cpuid_leaves(&mut page).unwrap();

        assert_eq!(page.count as usize, SNP_HYPERV_CPUID_FUNCTIONS.len());
        for function in SNP_HYPERV_CPUID_FUNCTIONS {
            assert_eq!(
                page.cpuid_leaf_info[..page.count as usize]
                    .iter()
                    .filter(|leaf| leaf.eax_in == function && leaf.ecx_in == 0)
                    .count(),
                1
            );
        }
    }

    #[test]
    fn parses_snp_start_vp_context() {
        let mut context = hvdef::hypercall::InitialVpContextX64::new_zeroed();
        context.rip = 0x517001;
        assert_eq!(snp_start_vp_vmsa_gpa(&context), Some(0x517000));

        context.rflags = 2;
        assert_eq!(snp_start_vp_vmsa_gpa(&context), None);
        context.rflags = 0;
        context.rip = 0x517000;
        assert_eq!(snp_start_vp_vmsa_gpa(&context), None);
        // SEV control reserves the page-offset bits except bit 0 (enable).
        let reserved_mask = (hvdef::HV_PAGE_SIZE - 1) & !1;
        context.rip = 0x517001 | reserved_mask;
        assert_eq!(snp_start_vp_vmsa_gpa(&context), None);
        context.rip = SNP_UNSAFE_VMSA_ALIGNMENT | 1;
        assert_eq!(snp_start_vp_vmsa_gpa(&context), None);
    }

    #[test]
    fn maps_supported_snp_import_types() {
        assert_eq!(
            snp_isolated_page_type(virt::InitialPageImportType::Normal).unwrap(),
            Some(mshv_bindings::MSHV_ISOLATED_PAGE_NORMAL as u8)
        );
        assert_eq!(
            snp_isolated_page_type(virt::InitialPageImportType::NormalUnmeasured).unwrap(),
            Some(mshv_bindings::MSHV_ISOLATED_PAGE_UNMEASURED as u8)
        );
        assert_eq!(
            snp_isolated_page_type(virt::InitialPageImportType::VpContext).unwrap(),
            Some(mshv_bindings::MSHV_ISOLATED_PAGE_VMSA as u8)
        );
        assert_eq!(
            snp_isolated_page_type(virt::InitialPageImportType::Secrets).unwrap(),
            Some(mshv_bindings::MSHV_ISOLATED_PAGE_SECRETS as u8)
        );
        assert_eq!(
            snp_isolated_page_type(virt::InitialPageImportType::Cpuid).unwrap(),
            Some(mshv_bindings::MSHV_ISOLATED_PAGE_CPUID as u8)
        );
        assert_eq!(
            snp_isolated_page_type(virt::InitialPageImportType::Shared).unwrap(),
            None
        );
        assert!(matches!(
            snp_isolated_page_type(virt::InitialPageImportType::CpuidExtendedState),
            Err(Error(ErrorInner::Snp(SnpError::UnsupportedPageImportType(
                virt::InitialPageImportType::CpuidExtendedState
            ))))
        ));
    }

    #[test]
    fn orders_snp_import_pages_for_launch_source() {
        let pages = [
            virt::InitialPageImport {
                range: MemoryRange::new(0x3000..0x4000),
                import_type: virt::InitialPageImportType::Normal,
                tag: "third",
            },
            virt::InitialPageImport {
                range: MemoryRange::new(0x1000..0x2000),
                import_type: virt::InitialPageImportType::Normal,
                tag: "first",
            },
        ];

        assert_eq!(ordered_snp_import_pages(&pages, true), pages);
        assert_eq!(
            ordered_snp_import_pages(&pages, false),
            [pages[1].clone(), pages[0].clone()]
        );
    }

    #[test]
    fn validates_unique_snp_pages() {
        let pages = [
            virt::InitialPageImport {
                range: MemoryRange::new(0x1000..0x2000),
                import_type: virt::InitialPageImportType::VpContext,
                tag: "vmsa",
            },
            virt::InitialPageImport {
                range: MemoryRange::new(0x2000..0x3000),
                import_type: virt::InitialPageImportType::Cpuid,
                tag: "cpuid",
            },
        ];

        assert_eq!(snp_launch_pages(&pages).unwrap(), (0x1000, 0x2000));

        let duplicate = [pages[0].clone(), pages[0].clone(), pages[1].clone()];
        assert!(matches!(
            snp_launch_pages(&duplicate),
            Err(Error(ErrorInner::Snp(SnpError::MultipleVmsa)))
        ));
    }

    #[test]
    fn rejects_invalid_snp_page_ranges() {
        assert!(matches!(
            validate_snp_page_range(MemoryRange::EMPTY),
            Err(Error(ErrorInner::Snp(SnpError::InvalidPageRange)))
        ));

        let pages = [
            virt::InitialPageImport {
                range: MemoryRange::new(0x1000..0x3000),
                import_type: virt::InitialPageImportType::VpContext,
                tag: "vmsa",
            },
            virt::InitialPageImport {
                range: MemoryRange::new(0x3000..0x4000),
                import_type: virt::InitialPageImportType::Cpuid,
                tag: "cpuid",
            },
        ];
        assert!(matches!(
            snp_launch_pages(&pages),
            Err(Error(ErrorInner::Snp(SnpError::InvalidPageRange)))
        ));
    }

    #[test]
    fn marks_ghcb_rax_valid() {
        let mut ghcb = x86defs::snp::GhcbPage::new_zeroed();

        assert!(!ghcb_rax_is_valid(&ghcb));
        set_ghcb_rax(&mut ghcb, 0x1234_5678);

        assert_eq!(ghcb.save.rax, 0x1234_5678);
        assert!(ghcb_rax_is_valid(&ghcb));
    }

    #[test]
    fn validates_ghcb_exit_fields() {
        let mut ghcb = x86defs::snp::GhcbPage::new_zeroed();

        assert!(!ghcb_exit_fields_are_valid(&ghcb));
        ghcb.save.valid_bitmap1 |= GHCB_SW_EXIT_CODE_VALID_BIT;
        assert!(!ghcb_exit_fields_are_valid(&ghcb));
        ghcb.save.valid_bitmap1 |= GHCB_SW_EXIT_INFO1_VALID_BIT;
        assert!(ghcb_exit_fields_are_valid(&ghcb));
    }

    #[test]
    fn validates_ghcb_mmio_fields() {
        let mut ghcb = x86defs::snp::GhcbPage::new_zeroed();

        assert!(!ghcb_mmio_fields_are_valid(&ghcb));
        ghcb.save.valid_bitmap1 |= GHCB_SW_EXIT_INFO2_VALID_BIT;
        assert!(!ghcb_mmio_fields_are_valid(&ghcb));
        ghcb.save.valid_bitmap1 |= GHCB_SW_SCRATCH_VALID_BIT;
        assert!(ghcb_mmio_fields_are_valid(&ghcb));
    }

    #[test]
    fn validates_ghcb_exit_info2() {
        let mut ghcb = x86defs::snp::GhcbPage::new_zeroed();

        assert!(!ghcb_exit_info2_is_valid(&ghcb));
        ghcb.save.valid_bitmap1 |= GHCB_SW_EXIT_INFO2_VALID_BIT;
        assert!(ghcb_exit_info2_is_valid(&ghcb));
    }

    #[test]
    fn parses_snp_ap_create_requests() {
        let mut ghcb = x86defs::snp::GhcbPage::new_zeroed();
        ghcb.save.sw_exit_info1 = (7u64 << 32) | u64::from(SVM_NAE_SNP_AP_CREATE);
        ghcb.save.sw_exit_info2 = 0x20_000;
        set_ghcb_rax(&mut ghcb, 9);
        ghcb.save.valid_bitmap1 |= GHCB_SW_EXIT_INFO1_VALID_BIT | GHCB_SW_EXIT_INFO2_VALID_BIT;

        assert_eq!(
            parse_snp_ap_create_request(&ghcb),
            Ok(SnpApCreateRequest {
                apic_id: 7,
                vmsa_gpa: 0x20_000,
                sev_features: 9,
            })
        );

        ghcb.save.sw_exit_info1 = 2;
        assert_eq!(
            parse_snp_ap_create_request(&ghcb),
            Err(SnpApCreateRequestError::UnsupportedOperation(2))
        );

        ghcb.save.sw_exit_info1 = 0;
        assert_eq!(
            parse_snp_ap_create_request(&ghcb),
            Err(SnpApCreateRequestError::UnsupportedOperation(0))
        );

        ghcb.save.sw_exit_info1 = (7u64 << 32) | (1 << 16) | u64::from(SVM_NAE_SNP_AP_CREATE);
        assert_eq!(
            parse_snp_ap_create_request(&ghcb),
            Err(SnpApCreateRequestError::UnsupportedVmpl(1))
        );

        ghcb.save.sw_exit_info1 = (7u64 << 32) | u64::from(SVM_NAE_SNP_AP_CREATE);
        ghcb.save.sw_exit_info2 = 0x20_001;
        assert_eq!(
            parse_snp_ap_create_request(&ghcb),
            Err(SnpApCreateRequestError::InvalidVmsaGpa(0x20_001))
        );

        ghcb.save.sw_exit_info2 = SNP_UNSAFE_VMSA_ALIGNMENT;
        assert_eq!(
            parse_snp_ap_create_request(&ghcb),
            Err(SnpApCreateRequestError::InvalidVmsaGpa(
                SNP_UNSAFE_VMSA_ALIGNMENT
            ))
        );

        ghcb.save.sw_exit_info2 = 0x20_000;
        ghcb.save.rax = 0;
        assert_eq!(
            parse_snp_ap_create_request(&ghcb),
            Err(SnpApCreateRequestError::InvalidSevFeatures(0))
        );

        set_ghcb_rax(&mut ghcb, 9);
        ghcb.save.valid_bitmap1 &= !GHCB_SW_EXIT_INFO2_VALID_BIT;
        assert_eq!(
            parse_snp_ap_create_request(&ghcb),
            Err(SnpApCreateRequestError::MissingInput)
        );
    }

    #[test]
    fn maps_snp_apic_ids_to_vp_indices() {
        let vps = [(VpIndex::new(0), 0), (VpIndex::new(1), 4)];
        assert_eq!(vp_index_for_apic_id(4, vps), Some(VpIndex::new(1)));
        assert_eq!(vp_index_for_apic_id(3, vps), None);
    }

    #[test]
    fn encodes_ghcb_errors() {
        for reason in [
            GHCB_ERROR_MISSING_VALID_BITMAP_BIT,
            GHCB_ERROR_INVALID_INPUT,
        ] {
            let mut ghcb = x86defs::snp::GhcbPage::new_zeroed();
            ghcb.save.valid_bitmap1 |= GHCB_SW_EXIT_CODE_VALID_BIT;
            set_ghcb_error(&mut ghcb, reason);

            assert_eq!(ghcb.save.sw_exit_info1, GHCB_ERROR_RESPONSE);
            assert_eq!(ghcb.save.sw_exit_info2, reason);
            assert!(ghcb_exit_fields_are_valid(&ghcb));
            assert!(ghcb_exit_info2_is_valid(&ghcb));
        }
    }

    #[test]
    fn validates_snp_gpa_attribute_range_count_independent_of_attributes() {
        for adjust in [false, true] {
            for memory_type in [0, 1] {
                for host_visibility in 0..4 {
                    for range_count in [0, 1, 29, 30, 31] {
                        let mut info = hvdef::HvX64GpaAttributeInterceptMessage::new_zeroed();
                        info.flags = hvdef::HvX64GpaAttributeInterceptMessageFlags::new()
                            .with_adjust(adjust)
                            .with_memory_type(memory_type)
                            .with_host_visibility(host_visibility)
                            .with_range_count(range_count);
                        assert_eq!(
                            attribute_ranges(&info).is_ok(),
                            range_count == 1 || range_count == 29
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn sanitizes_snp_cpuid() {
        let mut values = [0, 0, 1 << 31, 0];
        sanitize_snp_cpuid(
            x86defs::cpuid::CpuidFunction::VersionAndFeatures.0,
            0,
            false,
            &mut values,
        );
        assert_eq!(values[2], 0);

        let mut values = [0, 0, 1 << 31, 0];
        sanitize_snp_cpuid(
            x86defs::cpuid::CpuidFunction::VersionAndFeatures.0,
            0,
            true,
            &mut values,
        );
        assert_eq!(values[2], 1 << 31);

        let mut values = [0xb, 0x240, 0x1800, 1];
        sanitize_snp_cpuid(
            x86defs::cpuid::CpuidFunction::ExtendedStateEnumeration.0,
            1,
            false,
            &mut values,
        );
        assert_eq!(values, [0xb, 0x240, 0, 0]);
    }
}

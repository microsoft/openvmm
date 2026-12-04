// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! SEV-SNP launch support for KVM partitions.
//!
//! The loader writes initial contents through shared guestmemfd mappings.
//! After all host access is complete, RAM becomes private in place. This module
//! translates the loader's import types
//! into SNP launch updates, constructs the firmware CPUID page from the BSP's
//! effective KVM CPUID table, validates the initial BSP state, and finalizes
//! the launch context. Runtime shared/private transitions are handled by the
//! memory module rather than the launch path.

use crate::KvmError;
use crate::KvmPartition;
use crate::KvmPartitionInner;
use crate::memory::MemoryError;
use guestmem::GuestMemory;
use memory_range::MemoryRange;
use std::os::fd::AsFd;
use thiserror::Error;
use virt::InitialPageImportType;
use zerocopy::FromBytes;
use zerocopy::FromZeros;

pub(crate) const KVM_SNP_VMSA_GPA: u64 = 0xffff_ffff_f000;

#[derive(Debug, Error)]
pub enum SnpError {
    #[error("SNP isolation is not configured")]
    IsolationNotSupported,
    #[error("failed to open /dev/sev")]
    OpenSev(#[source] std::io::Error),
    #[error("unsupported SNP launch page import type: {0:?}")]
    UnsupportedPageImportType(InitialPageImportType),
    #[error("missing SNP VMSA import")]
    MissingVmsa,
    #[error("multiple SNP VMSA imports")]
    MultipleVmsa,
    #[error("invalid SNP VMSA")]
    InvalidVmsa(#[source] virt::x86::snp::SnpVmsaError),
    #[error("failed to access SNP VMSA memory")]
    VmsaMemory(#[source] guestmem::GuestMemoryError),
    #[error("failed to write SNP CPUID memory")]
    CpuidMemory(#[source] guestmem::GuestMemoryError),
    #[error("invalid SNP launch range")]
    InvalidLaunchRange,
    #[error("too many CPUID entries for SNP launch page: {0}")]
    TooManyCpuidEntries(usize),
    #[error("SNP launch is already in progress")]
    LaunchInProgress,
    #[error("SNP launch is already complete")]
    LaunchAlreadyFinished,
    #[error("SNP launch previously failed")]
    LaunchFailed,
    #[error("invalid SNP BSP state: {0}")]
    InvalidBspState(&'static str),
    #[error("SNP IGVM must contain exactly one BSP VMSA context")]
    InvalidIgvmTopology,
    #[error("SNP IGVM VMSA import markers do not match the supplied VP contexts")]
    InvalidIgvmVmsaImports,
    #[error("SNP IGVM VMSA GPA {0:#x} is not supported by KVM")]
    InvalidVmsaGpa(u64),
    #[error("invalid SNP IGVM VMSA: {0}")]
    InvalidIgvmVmsa(&'static str),
    #[error("KVM does not support SNP VMSA feature bits {0:#x}")]
    UnsupportedVmsaFeatures(u64),
    #[error("SNP IGVM requests unsupported highest VTL {0}")]
    UnsupportedVtl(u8),
    #[error("SNP IGVM requests unsupported shared GPA boundary {0:#x}")]
    UnsupportedSharedGpaBoundary(u64),
    #[error("KVM does not support SNP IGVM relocation")]
    IgvmRelocationUnsupported,
    #[error("KVM SNP operation failed")]
    Kvm(#[from] kvm::Error),
    #[error(transparent)]
    Memory(#[from] MemoryError),
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
/// Progress of the one-shot SNP launch sequence.
pub(crate) enum SnpLaunchState {
    /// No launch command has been issued.
    NotStarted,
    /// Launch is in progress.
    Started,
    /// Launch completed successfully.
    Finished,
    /// Launch failed and cannot be retried on this partition.
    Failed,
}

#[derive(Debug)]
pub(crate) struct KvmSnpVpConfig {
    pub(crate) gpa: u64,
    pub(crate) vmsa: x86defs::snp::SevVmsa,
}

#[derive(Debug)]
pub(crate) struct KvmSnpConfig {
    pub(crate) generic: virt::SnpConfig,
    pub(crate) bsp: KvmSnpVpConfig,
    pub(crate) vmsa_features: u64,
}

fn parse_vmsa_page(context: &virt::SnpVpContext) -> Result<KvmSnpVpConfig, SnpError> {
    let (vmsa, _) = x86defs::snp::SevVmsa::read_from_prefix(context.page.as_ref())
        .map_err(|_| SnpError::InvalidIgvmVmsa("invalid VMSA page size"))?;
    Ok(KvmSnpVpConfig {
        gpa: context.gpa,
        vmsa,
    })
}

pub(crate) fn prepare_snp_config(
    config: virt::SnpConfig,
    supported_vmsa_features: u64,
) -> Result<KvmSnpConfig, SnpError> {
    if config.highest_vtl != 0 {
        return Err(SnpError::UnsupportedVtl(config.highest_vtl));
    }
    if config.shared_gpa_boundary != 0 {
        return Err(SnpError::UnsupportedSharedGpaBoundary(
            config.shared_gpa_boundary,
        ));
    }
    if config.has_relocation {
        return Err(SnpError::IgvmRelocationUnsupported);
    }
    let [context] = config.vp_contexts.as_slice() else {
        return Err(SnpError::InvalidIgvmTopology);
    };
    if !context.vp_index.is_bsp() {
        return Err(SnpError::InvalidIgvmTopology);
    }

    // KVM_SEV_INIT2 needs the VM-wide VMSA feature bits before any vCPUs
    // exist. The IGVM describes only the BSP; KVM synthesizes AP VMSAs from
    // the reset state configured by this backend.
    let bsp = parse_vmsa_page(context)?;
    if bsp.vmsa.sev_features.vtom() || bsp.vmsa.virtual_tom != 0 {
        return Err(SnpError::InvalidIgvmVmsa("vTOM is not supported"));
    }
    // KVM_SEV_INIT2 takes the feature bits that configure the VMSA, excluding
    // the SNP-active bit stored in the VMSA itself. KVM adds that bit when it
    // initializes an SNP VM.
    let vmsa_features = u64::from(bsp.vmsa.sev_features.with_snp(false));
    let unsupported_features = vmsa_features & !supported_vmsa_features;
    if unsupported_features != 0 {
        return Err(SnpError::UnsupportedVmsaFeatures(unsupported_features));
    }
    validate_snp_igvm_vmsa_state(&bsp.vmsa)?;

    Ok(KvmSnpConfig {
        generic: config,
        bsp,
        vmsa_features,
    })
}

impl virt::AcceptInitialPages for KvmPartition {
    type Error = KvmError;

    fn accept_initial_pages(&self, pages: &[virt::InitialPageImport]) -> Result<(), Self::Error> {
        self.inner.snp_launch_initial_pages(pages)?;
        Ok(())
    }
}

impl KvmPartitionInner {
    /// Runs the SNP launch sequence once and records its terminal state.
    fn snp_launch_initial_pages(&self, pages: &[virt::InitialPageImport]) -> Result<(), SnpError> {
        {
            let mut state = self.snp_launch_state.lock();
            match *state {
                SnpLaunchState::NotStarted => *state = SnpLaunchState::Started,
                SnpLaunchState::Started => return Err(SnpError::LaunchInProgress),
                SnpLaunchState::Finished => return Err(SnpError::LaunchAlreadyFinished),
                SnpLaunchState::Failed => return Err(SnpError::LaunchFailed),
            }
        }

        tracing::info!(page_ranges = pages.len(), "starting SNP launch");
        match self.snp_launch_initial_pages_inner(pages) {
            Ok(()) => {
                *self.snp_launch_state.lock() = SnpLaunchState::Finished;
                tracing::info!("finished SNP launch");
                Ok(())
            }
            Err(err) => {
                *self.snp_launch_state.lock() = SnpLaunchState::Failed;
                tracing::error!(error = &err as &dyn std::error::Error, "failed SNP launch");
                Err(err)
            }
        }
    }

    /// Adds every loader-provided range to the SNP launch context and finalizes it.
    fn snp_launch_initial_pages_inner(
        &self,
        pages: &[virt::InitialPageImport],
    ) -> Result<(), SnpError> {
        let sev = self.sev.as_ref().ok_or(SnpError::IsolationNotSupported)?;
        let private_ranges =
            initial_private_ranges(&self.ram_ranges, pages, self.snp_config.is_some())?;
        if let Some(config) = &self.snp_config {
            validate_vp_context_imports(pages, &config.generic)?;
        } else {
            self.apply_snp_vmsa(pages)?;
        }
        self.kvm.check_sev_snp_launch_extensions()?;
        let mut launch_start = kvm::kvm_sev_snp_launch_start {
            policy: self
                .snp_config
                .as_ref()
                .map_or((1 << 19) | (1 << 17) | (1 << 16), |config| {
                    config.generic.policy
                }),
            ..Default::default()
        };
        tracing::debug!(policy = launch_start.policy, "KVM_SEV_SNP_LAUNCH_START");
        self.kvm
            .sev_snp_launch_start(sev.as_fd(), &mut launch_start)?;

        let mut launch_pages = Vec::new();
        for page in pages {
            if page.import_type == InitialPageImportType::Shared {
                continue;
            }
            if self.snp_config.is_some() && page.import_type == InitialPageImportType::VpContext {
                // KVM synthesizes and measures IGVM VMSAs from vCPU register
                // state during launch finish.
                continue;
            }

            let kvm_page_type = crate::arch::snp::snp_launch_page_type(page.import_type)?;

            if page.import_type == InitialPageImportType::Cpuid {
                tracing::debug!(
                    gpa = page.range.start(),
                    len = page.range.len(),
                    cpuid_entries = self.bsp_cpuid.len(),
                    "writing SNP CPUID page"
                );
                let (xcr0, xss) = self
                    .snp_config
                    .as_ref()
                    .map_or((1, 0), |config| (config.bsp.vmsa.xcr0, config.bsp.vmsa.xss));
                write_snp_cpuid_page(&self.gm, page.range, &self.bsp_cpuid, xcr0, xss)?;
            }
            launch_pages.push((page, kvm_page_type));
        }
        self.prepare_snp_vmsa_register_state()?;

        // No host memory access is allowed after this point. Include unimported
        // RAM: KVM assigns its private pages lazily when the guest accesses them.
        for range in private_ranges {
            self.set_guest_memfd_attributes(range, true)?;
        }
        for (page, kvm_page_type) in launch_pages {
            let gpa = page.range.start();
            tracing::trace!(
                gpa,
                len = page.range.len(),
                ?kvm_page_type,
                import_type = ?page.import_type,
                tag = page.tag,
                "KVM_SEV_SNP_LAUNCH_UPDATE"
            );
            self.kvm.sev_snp_launch_update(
                sev.as_fd(),
                gpa / hvdef::HV_PAGE_SIZE,
                0,
                page.range.len(),
                kvm_page_type,
            )?;
        }
        tracing::debug!("KVM_SEV_SNP_LAUNCH_FINISH");
        let mut finish = kvm::kvm_sev_snp_launch_finish {
            host_data: self
                .snp_config
                .as_ref()
                .and_then(|config| config.generic.host_data)
                .unwrap_or_default(),
            ..Default::default()
        };
        self.kvm.sev_snp_launch_finish(sev.as_fd(), &mut finish)?;
        Ok(())
    }

    // TODO: Remove this register translation once KVM supports importing a
    // loader-provided VMSA directly.
    fn apply_snp_vmsa(&self, pages: &[virt::InitialPageImport]) -> Result<(), SnpError> {
        let mut vmsa_pages = pages
            .iter()
            .filter(|page| page.import_type == InitialPageImportType::VpContext);
        let page = vmsa_pages.next().ok_or(SnpError::MissingVmsa)?;
        if vmsa_pages.next().is_some() {
            return Err(SnpError::MultipleVmsa);
        }
        if page.range.len() != hvdef::HV_PAGE_SIZE {
            return Err(SnpError::InvalidLaunchRange);
        }

        let vmsa = self
            .gm
            .read_plain::<x86defs::snp::SevVmsa>(page.range.start())
            .map_err(SnpError::VmsaMemory)?;
        let state = virt::x86::snp::state_from_vmsa(&vmsa).map_err(SnpError::InvalidVmsa)?;
        let kvm_vp = self.vp_kvm(virt::VpIndex::BSP);
        let registers = state.registers;
        let regs = kvm::kvm_regs {
            rax: registers.rax,
            rbx: registers.rbx,
            rcx: registers.rcx,
            rdx: registers.rdx,
            rsi: registers.rsi,
            rdi: registers.rdi,
            rsp: registers.rsp,
            rbp: registers.rbp,
            r8: registers.r8,
            r9: registers.r9,
            r10: registers.r10,
            r11: registers.r11,
            r12: registers.r12,
            r13: registers.r13,
            r14: registers.r14,
            r15: registers.r15,
            rip: registers.rip,
            rflags: registers.rflags,
        };
        let old_sregs = kvm_vp.get_sregs()?;
        let sregs = kvm::kvm_sregs {
            cs: crate::arch::seg_reg(registers.cs),
            ds: crate::arch::seg_reg(registers.ds),
            es: crate::arch::seg_reg(registers.es),
            fs: crate::arch::seg_reg(registers.fs),
            gs: crate::arch::seg_reg(registers.gs),
            ss: crate::arch::seg_reg(registers.ss),
            tr: crate::arch::seg_reg(registers.tr),
            ldt: crate::arch::seg_reg(registers.ldtr),
            gdt: crate::arch::table_reg(registers.gdtr),
            idt: crate::arch::table_reg(registers.idtr),
            cr0: registers.cr0,
            cr2: registers.cr2,
            cr3: registers.cr3,
            cr4: registers.cr4,
            cr8: registers.cr8,
            efer: registers.efer,
            interrupt_bitmap: [0; 4],
            ..old_sregs
        };

        kvm_vp.set_regs(&regs)?;
        kvm_vp.set_sregs(&sregs)?;
        kvm_vp.set_msrs(&[(x86defs::X86X_MSR_CR_PAT, state.pat)])?;
        kvm_vp.set_xcr0(state.xcr0)?;
        Ok(())
    }

    /// Prepares the vCPU state that KVM will encode into each SNP VMSA.
    ///
    /// KVM owns the VMSA pages and does not expose them as launch imports.
    /// During `KVM_SEV_SNP_LAUNCH_FINISH`, KVM copies each vCPU's current
    /// register, VMCB, and FPU state into its VMSA before measuring and
    /// encrypting it. Normalize the required XCR0 state for every vCPU and
    /// validate the direct-boot BSP before that state becomes protected.
    ///
    /// AP register state is not validated here because SNP APs are started
    /// later through GHCB AP creation with guest-provided VMSAs.
    fn prepare_snp_vmsa_register_state(&self) -> Result<(), SnpError> {
        for vp in &self.vps {
            let vp_info = vp.vp_info();
            let kvm_vp = self.kvm.vp(vp_info.apic_id);
            if let Some(config) = &self.snp_config
                && vp_info.base.vp_index.is_bsp()
            {
                set_snp_igvm_vmsa_state(&kvm_vp, &config.bsp.vmsa)?;
            }
            let sregs = kvm_vp.get_sregs()?;

            let xcr0 = kvm_vp.get_xcr0()?;
            if !x86defs::xsave::XsaveFeatures::from(xcr0).x87() {
                kvm_vp.set_xcr0(
                    x86defs::xsave::XsaveFeatures::from(xcr0)
                        .with_x87(true)
                        .into_bits(),
                )?;
            }

            if vp_info.base.vp_index.is_bsp() {
                validate_snp_bsp_register_state(&kvm_vp.get_regs()?, &sregs)?;
            }
        }

        Ok(())
    }
}

/// Selects all RAM that must become private before SNP launch updates.
///
/// RAM is collected from a validated layout in sorted, nonoverlapping order.
/// Only explicitly shared imports remain host-accessible. Unpopulated RAM
/// must also be private so KVM can allocate it lazily for the guest.
///
/// IGVM VP-context markers are excluded when `skip_vp_context` is set: KVM
/// creates and measures VMSAs from vCPU state, not those marked RAM pages.
/// Validate every remaining import before changing any memory visibility.
fn initial_private_ranges(
    ram: &[MemoryRange],
    pages: &[virt::InitialPageImport],
    skip_vp_context: bool,
) -> Result<Vec<MemoryRange>, SnpError> {
    let mut imports = pages
        .iter()
        .filter(|page| !(skip_vp_context && page.import_type == InitialPageImportType::VpContext))
        .collect::<Vec<_>>();
    imports.sort_by_key(|page| page.range.start());
    validate_initial_imports(ram, &imports)?;

    // Shared holes remain host-accessible; everything else, including RAM
    // absent from the loader's imports, uses the private guestmemfd state.
    let shared = imports
        .iter()
        .filter(|page| page.import_type == InitialPageImportType::Shared)
        .map(|page| page.range);
    Ok(memory_range::subtract_ranges(ram.iter().copied(), shared).collect())
}

/// Rejects malformed loader imports after sorting them by GPA, independently
/// of the trusted RAM layout invariants.
fn validate_initial_imports(
    ram: &[MemoryRange],
    imports: &[&virt::InitialPageImport],
) -> Result<(), SnpError> {
    if imports
        .windows(2)
        .any(|pair| pair[0].range.overlaps(&pair[1].range))
    {
        return Err(SnpError::InvalidLaunchRange);
    }
    for page in imports {
        if page.range.is_empty()
            || !page.range.start().is_multiple_of(hvdef::HV_PAGE_SIZE)
            || !page.range.len().is_multiple_of(hvdef::HV_PAGE_SIZE)
            || memory_range::subtract_ranges([page.range], ram.iter().copied())
                .next()
                .is_some()
        {
            return Err(SnpError::InvalidLaunchRange);
        }
    }
    Ok(())
}

/// Verifies that loader-generated VP-context markers match the contexts
/// extracted from the IGVM before partition construction.
///
/// KVM skips these marked pages during launch updates because it constructs
/// and measures VMSAs from vCPU state during launch finish.
fn validate_vp_context_imports(
    pages: &[virt::InitialPageImport],
    config: &virt::SnpConfig,
) -> Result<(), SnpError> {
    let mut imports = pages
        .iter()
        .filter(|page| page.import_type == InitialPageImportType::VpContext);
    for context in &config.vp_contexts {
        let Some(import) = imports.next() else {
            return Err(SnpError::InvalidIgvmVmsaImports);
        };
        if import.range.start() != context.gpa || import.range.len() != hvdef::HV_PAGE_SIZE {
            return Err(SnpError::InvalidIgvmVmsaImports);
        }
    }
    if imports.next().is_some() {
        return Err(SnpError::InvalidIgvmVmsaImports);
    }

    Ok(())
}

fn segment_from_vmsa(segment: x86defs::snp::SevSelector) -> kvm::kvm_segment {
    kvm::kvm_segment {
        base: segment.base,
        limit: segment.limit,
        selector: segment.selector,
        type_: (segment.attrib & 0xf) as u8,
        present: ((segment.attrib >> 7) & 1) as u8,
        dpl: ((segment.attrib >> 5) & 3) as u8,
        db: ((segment.attrib >> 10) & 1) as u8,
        s: ((segment.attrib >> 4) & 1) as u8,
        l: ((segment.attrib >> 9) & 1) as u8,
        g: ((segment.attrib >> 11) & 1) as u8,
        avl: ((segment.attrib >> 8) & 1) as u8,
        unusable: 0,
        padding: 0,
    }
}

fn table_from_vmsa(table: x86defs::snp::SevSelector) -> kvm::kvm_dtable {
    kvm::kvm_dtable {
        base: table.base,
        limit: table
            .limit
            .try_into()
            .expect("SNP IGVM VMSA table limits were validated"),
        padding: [0; 3],
    }
}

/// Rejects VMSA fields that this register-based KVM launch path cannot import.
///
/// KVM constructs the measured VMSA from its vCPU state, so silently ignoring
/// a file-provided field would produce a different initial context.
fn validate_snp_igvm_vmsa_state(vmsa: &x86defs::snp::SevVmsa) -> Result<(), SnpError> {
    if u16::try_from(vmsa.gdtr.limit).is_err() || u16::try_from(vmsa.idtr.limit).is_err() {
        return Err(SnpError::InvalidIgvmVmsa(
            "descriptor table limit exceeds KVM representation",
        ));
    }

    let mut supported = x86defs::snp::SevVmsa::new_zeroed();
    supported.es = vmsa.es;
    supported.cs = vmsa.cs;
    supported.ss = vmsa.ss;
    supported.ds = vmsa.ds;
    supported.fs = vmsa.fs;
    supported.gs = vmsa.gs;
    supported.gdtr = vmsa.gdtr;
    supported.ldtr = vmsa.ldtr;
    supported.idtr = vmsa.idtr;
    supported.tr = vmsa.tr;
    supported.efer = vmsa.efer;
    supported.xss = vmsa.xss;
    supported.cr4 = vmsa.cr4;
    supported.cr3 = vmsa.cr3;
    supported.cr0 = vmsa.cr0;
    supported.dr7 = vmsa.dr7;
    supported.dr6 = vmsa.dr6;
    supported.rflags = vmsa.rflags;
    supported.rip = vmsa.rip;
    supported.dr0 = vmsa.dr0;
    supported.dr1 = vmsa.dr1;
    supported.dr2 = vmsa.dr2;
    supported.dr3 = vmsa.dr3;
    supported.rsp = vmsa.rsp;
    supported.rax = vmsa.rax;
    supported.star = vmsa.star;
    supported.lstar = vmsa.lstar;
    supported.cstar = vmsa.cstar;
    supported.sfmask = vmsa.sfmask;
    supported.kernel_gs_base = vmsa.kernel_gs_base;
    supported.sysenter_cs = vmsa.sysenter_cs;
    supported.sysenter_esp = vmsa.sysenter_esp;
    supported.sysenter_eip = vmsa.sysenter_eip;
    supported.cr2 = vmsa.cr2;
    supported.pat = vmsa.pat;
    supported.spec_ctrl = vmsa.spec_ctrl;
    supported.tsc_aux = vmsa.tsc_aux;
    supported.rcx = vmsa.rcx;
    supported.rdx = vmsa.rdx;
    supported.rbx = vmsa.rbx;
    supported.rbp = vmsa.rbp;
    supported.rsi = vmsa.rsi;
    supported.rdi = vmsa.rdi;
    supported.r8 = vmsa.r8;
    supported.r9 = vmsa.r9;
    supported.r10 = vmsa.r10;
    supported.r11 = vmsa.r11;
    supported.r12 = vmsa.r12;
    supported.r13 = vmsa.r13;
    supported.r14 = vmsa.r14;
    supported.r15 = vmsa.r15;
    supported.sev_features = vmsa.sev_features;
    supported.xcr0 = vmsa.xcr0;
    supported.x87dp = vmsa.x87dp;
    supported.mxcsr = vmsa.mxcsr;
    supported.x87_fsw = vmsa.x87_fsw;
    supported.x87_fcw = vmsa.x87_fcw;
    supported.x87_op = vmsa.x87_op;
    supported.x87_rip = vmsa.x87_rip;

    if &supported != vmsa {
        return Err(SnpError::InvalidIgvmVmsa(
            "contains state that KVM cannot import",
        ));
    }

    Ok(())
}

fn snp_igvm_vmsa_msrs(vmsa: &x86defs::snp::SevVmsa) -> Vec<(u32, u64)> {
    let mut msrs = vec![
        (x86defs::X86X_MSR_CR_PAT, vmsa.pat),
        (x86defs::X86X_MSR_XSS, vmsa.xss),
    ];
    msrs.extend(
        [
            (x86defs::X86X_MSR_STAR, vmsa.star),
            (x86defs::X86X_MSR_LSTAR, vmsa.lstar),
            (x86defs::X86X_MSR_CSTAR, vmsa.cstar),
            (x86defs::X86X_MSR_SFMASK, vmsa.sfmask),
            (x86defs::X64_MSR_KERNEL_GS_BASE, vmsa.kernel_gs_base),
            (x86defs::X86X_MSR_SYSENTER_CS, vmsa.sysenter_cs),
            (x86defs::X86X_MSR_SYSENTER_ESP, vmsa.sysenter_esp),
            (x86defs::X86X_MSR_SYSENTER_EIP, vmsa.sysenter_eip),
            (x86defs::X86X_MSR_SPEC_CTRL, vmsa.spec_ctrl),
            (x86defs::X86X_MSR_TSC_AUX, u64::from(vmsa.tsc_aux)),
        ]
        .into_iter()
        .filter(|(_, value)| *value != 0),
    );
    msrs
}

fn snp_igvm_vmsa_xsave(vmsa: &x86defs::snp::SevVmsa) -> [u8; 4096] {
    let mut xsave = [0; 4096];
    xsave[0..2].copy_from_slice(&vmsa.x87_fcw.to_le_bytes());
    xsave[2..4].copy_from_slice(&vmsa.x87_fsw.to_le_bytes());
    xsave[4] = vmsa.x87_ftw as u8;
    xsave[6..8].copy_from_slice(&vmsa.x87_op.to_le_bytes());
    xsave[8..16].copy_from_slice(&vmsa.x87_rip.to_le_bytes());
    xsave[16..24].copy_from_slice(&vmsa.x87dp.to_le_bytes());
    xsave[24..28].copy_from_slice(&vmsa.mxcsr.to_le_bytes());

    let xstate_bv = vmsa.xcr0 & x86defs::xsave::XsaveFeatures::LEGACY.into_bits();
    let header = x86defs::xsave::XSAVE_LEGACY_LEN;
    xsave[header..header + size_of::<u64>()].copy_from_slice(&xstate_bv.to_le_bytes());
    xsave
}

fn set_snp_igvm_vmsa_state(
    kvm_vp: &kvm::Processor<'_>,
    vmsa: &x86defs::snp::SevVmsa,
) -> Result<(), SnpError> {
    let regs = kvm::kvm_regs {
        rax: vmsa.rax,
        rbx: vmsa.rbx,
        rcx: vmsa.rcx,
        rdx: vmsa.rdx,
        rsi: vmsa.rsi,
        rdi: vmsa.rdi,
        rsp: vmsa.rsp,
        rbp: vmsa.rbp,
        r8: vmsa.r8,
        r9: vmsa.r9,
        r10: vmsa.r10,
        r11: vmsa.r11,
        r12: vmsa.r12,
        r13: vmsa.r13,
        r14: vmsa.r14,
        r15: vmsa.r15,
        rip: vmsa.rip,
        rflags: vmsa.rflags,
    };
    let mut sregs = kvm_vp.get_sregs()?;
    sregs.cs = segment_from_vmsa(vmsa.cs);
    sregs.ds = segment_from_vmsa(vmsa.ds);
    sregs.es = segment_from_vmsa(vmsa.es);
    sregs.fs = segment_from_vmsa(vmsa.fs);
    sregs.gs = segment_from_vmsa(vmsa.gs);
    sregs.ss = segment_from_vmsa(vmsa.ss);
    sregs.tr = segment_from_vmsa(vmsa.tr);
    sregs.ldt = segment_from_vmsa(vmsa.ldtr);
    sregs.gdt = table_from_vmsa(vmsa.gdtr);
    sregs.idt = table_from_vmsa(vmsa.idtr);
    sregs.cr0 = vmsa.cr0;
    sregs.cr2 = vmsa.cr2;
    sregs.cr3 = vmsa.cr3;
    sregs.cr4 = vmsa.cr4;
    sregs.cr8 = 0;
    sregs.efer = x86defs::Efer::from(vmsa.efer).with_svme(false).into_bits();
    sregs.interrupt_bitmap = [0; 4];

    kvm_vp.set_regs(&regs)?;
    kvm_vp.set_sregs(&sregs)?;
    kvm_vp.set_debug_regs(&kvm::DebugRegisters {
        db: [vmsa.dr0, vmsa.dr1, vmsa.dr2, vmsa.dr3],
        dr6: vmsa.dr6,
        dr7: vmsa.dr7,
    })?;
    kvm_vp.set_xcr0(vmsa.xcr0)?;
    kvm_vp.set_msrs(&snp_igvm_vmsa_msrs(vmsa))?;

    // Validation rejects live x87, XMM, YMM, PKRU, and CET state that this
    // register-based KVM launch path cannot import.
    let xsave = snp_igvm_vmsa_xsave(vmsa);
    kvm_vp.set_xsave(&xsave)?;
    Ok(())
}

/// Validates the BSP state that KVM will seal into the initial VMSA.
///
/// This catches loader or register-plumbing errors before launch finish, where
/// they would otherwise surface as a firmware error or a guest that cannot
/// execute the direct Linux entry point.
fn validate_snp_bsp_register_state(
    regs: &kvm::kvm_regs,
    sregs: &kvm::kvm_sregs,
) -> Result<(), SnpError> {
    const REQUIRED_CR0: u64 = x86defs::Cr0::new().with_pe(true).with_pg(true).into_bits();
    const REQUIRED_CR4: u64 = x86defs::Cr4::new().with_pae(true).into_bits();
    const REQUIRED_EFER: u64 = x86defs::Efer::new()
        .with_lme(true)
        .with_lma(true)
        .with_nxe(true)
        .into_bits();

    if sregs.cr0 & REQUIRED_CR0 != REQUIRED_CR0 {
        return Err(SnpError::InvalidBspState("CR0"));
    }
    if sregs.cr3 == 0 {
        return Err(SnpError::InvalidBspState("CR3"));
    }
    if sregs.cr4 & REQUIRED_CR4 != REQUIRED_CR4 {
        return Err(SnpError::InvalidBspState("CR4"));
    }
    if sregs.efer & REQUIRED_EFER != REQUIRED_EFER {
        return Err(SnpError::InvalidBspState("EFER"));
    }
    if sregs.cs.present == 0 || sregs.cs.l == 0 {
        return Err(SnpError::InvalidBspState("CS"));
    }
    if regs.rip == 0 {
        return Err(SnpError::InvalidBspState("RIP"));
    }

    tracing::debug!(
        rip = regs.rip,
        rsi = regs.rsi,
        cr0 = sregs.cr0,
        cr3 = sregs.cr3,
        cr4 = sregs.cr4,
        efer = sregs.efer,
        vmsa_efer = x86defs::Efer::from(sregs.efer).with_svme(true).into_bits(),
        cs_selector = sregs.cs.selector,
        cs_base = sregs.cs.base,
        cs_limit = sregs.cs.limit,
        cs_type = sregs.cs.type_,
        ds_selector = sregs.ds.selector,
        es_selector = sregs.es.selector,
        ss_selector = sregs.ss.selector,
        "validated SNP BSP register state"
    );

    Ok(())
}

const SNP_CPUID_COUNT_MAX: usize = 64;
const SNP_CPUID_TABLE_HEADER_SIZE: usize = 16;
const SNP_CPUID_FN_SIZE: usize = 48;

/// Serializes the effective BSP CPUID table in the SNP firmware page format.
///
/// Entries that become all-zero after firmware-required sanitization are
/// omitted so the fixed 64-entry firmware limit is applied to the serialized
/// table rather than the unsanitized KVM table.
fn write_snp_cpuid_page(
    memory: &GuestMemory,
    range: MemoryRange,
    cpuid: &[kvm::kvm_cpuid_entry2],
    initial_xcr0: u64,
    initial_xss: u64,
) -> Result<(), SnpError> {
    if range.len() < hvdef::HV_PAGE_SIZE {
        return Err(SnpError::InvalidLaunchRange);
    }

    let cpuid = cpuid
        .iter()
        .copied()
        .filter_map(|mut entry| {
            sanitize_snp_cpuid_entry(&mut entry);
            (entry.eax != 0 || entry.ebx != 0 || entry.ecx != 0 || entry.edx != 0).then_some(entry)
        })
        .collect::<Vec<_>>();
    if cpuid.len() > SNP_CPUID_COUNT_MAX {
        return Err(SnpError::TooManyCpuidEntries(cpuid.len()));
    }

    let mut page = [0; hvdef::HV_PAGE_SIZE as usize];
    page[..4].copy_from_slice(&(cpuid.len() as u32).to_le_bytes());

    for (index, cpuid) in cpuid.iter().copied().enumerate() {
        let entry = &mut page[SNP_CPUID_TABLE_HEADER_SIZE + index * SNP_CPUID_FN_SIZE..]
            [..SNP_CPUID_FN_SIZE];
        entry[0..4].copy_from_slice(&cpuid.function.to_le_bytes());
        entry[4..8].copy_from_slice(&cpuid.index.to_le_bytes());
        let initial_xsave_leaf = cpuid.function
            == x86defs::cpuid::CpuidFunction::ExtendedStateEnumeration.0
            && (cpuid.index == 0 || cpuid.index == 1);
        let (xcr0, xss) = if initial_xsave_leaf {
            (initial_xcr0, initial_xss)
        } else {
            (0_u64, 0_u64)
        };
        entry[8..16].copy_from_slice(&xcr0.to_le_bytes());
        entry[16..24].copy_from_slice(&xss.to_le_bytes());
        entry[24..28].copy_from_slice(&cpuid.eax.to_le_bytes());
        let ebx = if initial_xsave_leaf { 0x240 } else { cpuid.ebx };
        entry[28..32].copy_from_slice(&ebx.to_le_bytes());
        entry[32..36].copy_from_slice(&cpuid.ecx.to_le_bytes());
        entry[36..40].copy_from_slice(&cpuid.edx.to_le_bytes());
    }

    // Zero the entire import, including extra pages beyond the CPUID table.
    // Finish these host writes before privatizing RAM.
    memory
        .fill_at(range.start(), 0, range.len() as usize)
        .map_err(SnpError::CpuidMemory)?;
    memory
        .write_at(range.start(), &page)
        .map_err(SnpError::CpuidMemory)
}

/// Filters the copied CPUID entries used to build the SNP launch page.
///
/// KVM can advertise software-emulated features even when the host CPU lacks
/// them. SNP firmware validates this page against physical CPU support, not
/// KVM's emulation. Clearing these bits neither enables emulation nor changes
/// the CPUID table configured on KVM's vCPUs.
fn sanitize_snp_cpuid_entry(entry: &mut kvm::kvm_cpuid_entry2) {
    match (entry.function, entry.index) {
        // SNP firmware validates the CPUID page against hardware-supported
        // CPUID values, not KVM's synthetic guest CPUID additions.
        (0x1, _) => entry.ecx &= !0x01000000,
        (0x7, 0) => {
            entry.ebx &= !0x2;
            entry.edx = 0;
        }
        (0x80000008, _) => entry.ebx &= !0x02000000,
        (function, _) if function == x86defs::cpuid::CpuidFunction::ExtendedFeatures2.0 => {
            // Do not claim KVM-emulated features in the firmware-validated page.
            entry.eax = x86defs::cpuid::ExtendedFeatures2Eax::from(entry.eax)
                .with_no_smm_ctl_msr(false)
                .with_gp_on_user_cpuid(false)
                .into();
            entry.ecx = 0;
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;
    use zerocopy::FromZeros;
    use zerocopy::IntoBytes;

    fn valid_vmsa_page_at_rip(features: x86defs::snp::SevFeatures, rip: u64) -> Box<[u8; 4096]> {
        let mut vmsa = x86defs::snp::SevVmsa::new_zeroed();
        vmsa.efer = x86defs::Efer::new()
            .with_svme(true)
            .with_lme(true)
            .with_lma(true)
            .with_nxe(true)
            .into_bits();
        vmsa.cr4 = x86defs::Cr4::new()
            .with_mce(true)
            .with_pae(true)
            .into_bits();
        vmsa.cr3 = (1 << 51) | 0x1000;
        vmsa.cr0 = x86defs::Cr0::new()
            .with_et(true)
            .with_pe(true)
            .with_pg(true)
            .into_bits();
        vmsa.dr7 = 0x400;
        vmsa.dr6 = 0xffff_0ff0;
        vmsa.rflags = 2;
        vmsa.rip = rip;
        vmsa.sev_features = features;
        vmsa.xcr0 = 1;
        vmsa.x87_fcw = x86defs::xsave::INIT_FCW;
        vmsa.mxcsr = x86defs::xsave::DEFAULT_MXCSR;

        let mut page = [0; 4096];
        page[..size_of::<x86defs::snp::SevVmsa>()].copy_from_slice(vmsa.as_bytes());
        Box::new(page)
    }

    fn valid_vmsa_page(features: x86defs::snp::SevFeatures) -> Box<[u8; 4096]> {
        valid_vmsa_page_at_rip(features, 0x100000)
    }

    fn vmsa_mut(page: &mut [u8; 4096]) -> &mut x86defs::snp::SevVmsa {
        x86defs::snp::SevVmsa::mut_from_prefix(page).unwrap().0
    }

    fn vp_context(vp_index: u32, page: Box<[u8; 4096]>) -> virt::SnpVpContext {
        virt::SnpVpContext {
            gpa: KVM_SNP_VMSA_GPA,
            vp_index: virt::VpIndex::new(vp_index),
            page,
        }
    }

    fn snp_config_with_contexts(vp_contexts: Vec<virt::SnpVpContext>) -> virt::SnpConfig {
        virt::SnpConfig {
            host_data: None,
            policy: 0x30000,
            highest_vtl: 0,
            shared_gpa_boundary: 0,
            has_relocation: false,
            vp_contexts,
            id_block: None,
        }
    }

    fn snp_config(page: Box<[u8; 4096]>) -> virt::SnpConfig {
        snp_config_with_contexts(vec![vp_context(0, page)])
    }

    fn page_import(gpa: u64, import_type: InitialPageImportType) -> virt::InitialPageImport {
        virt::InitialPageImport {
            range: MemoryRange::new(gpa..gpa + hvdef::HV_PAGE_SIZE),
            import_type,
            tag: "test",
        }
    }

    #[test]
    fn initial_private_ram_excludes_only_explicit_shared_imports() {
        use memory_range::MemoryRange;
        let ram = [
            MemoryRange::new(0..0x8000),
            MemoryRange::new(0x10_000..0x14_000),
        ];
        let pages = [
            page_import(0x11_000, InitialPageImportType::Shared),
            page_import(0x2000, InitialPageImportType::Cpuid),
            page_import(KVM_SNP_VMSA_GPA, InitialPageImportType::VpContext),
            page_import(0x1000, InitialPageImportType::Shared),
        ];
        assert_eq!(
            initial_private_ranges(&ram, &pages, true).unwrap(),
            [
                MemoryRange::new(0..0x1000),
                MemoryRange::new(0x2000..0x8000),
                MemoryRange::new(0x10_000..0x11_000),
                MemoryRange::new(0x12_000..0x14_000),
            ],
        );
        assert!(initial_private_ranges(&ram, &pages, false).is_err());
        assert_eq!(initial_private_ranges(&ram, &[], false).unwrap(), ram);
    }

    #[test]
    fn initial_private_ram_rejects_conflicting_or_outside_imports() {
        use memory_range::MemoryRange;
        let ram = [MemoryRange::new(0..0x4000)];
        for pages in [
            vec![
                page_import(0x1000, InitialPageImportType::Shared),
                page_import(0x1000, InitialPageImportType::Normal),
            ],
            vec![page_import(0x4000, InitialPageImportType::Shared)],
            vec![virt::InitialPageImport {
                range: MemoryRange::new(0x1000..0x1000),
                import_type: InitialPageImportType::Shared,
                tag: "empty",
            }],
        ] {
            assert!(matches!(
                initial_private_ranges(&ram, &pages, false),
                Err(SnpError::InvalidLaunchRange),
            ));
        }
    }

    #[test]
    fn initial_private_ram_uses_validated_optional_vtl2_ranges() {
        use memory_range::MemoryRange;
        use vm_topology::memory::MemoryLayout;
        use vm_topology::memory::MemoryRangeWithNode;

        let ram = MemoryRange::new(0..0x4000);
        for vtl2 in [
            MemoryRange::new(0x8000..0x8000),
            MemoryRange::new(0x8000..0xa000),
        ] {
            let layout = MemoryLayout::new_from_resolved_ranges(
                vec![MemoryRangeWithNode {
                    range: ram,
                    vnode: 0,
                }],
                vec![],
                vec![],
                vec![],
                Some(vtl2),
            )
            .unwrap();
            let expected = if vtl2.is_empty() {
                vec![ram]
            } else {
                vec![ram, vtl2]
            };
            assert_eq!(
                initial_private_ranges(&crate::ram_ranges(&layout), &[], false).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn validates_kvm_igvm_vmsa_import_markers() {
        let features = x86defs::snp::SevFeatures::new().with_snp(true);
        let config = snp_config(valid_vmsa_page(features));
        let pages = [
            page_import(0x1000, InitialPageImportType::Normal),
            page_import(KVM_SNP_VMSA_GPA, InitialPageImportType::VpContext),
        ];

        validate_vp_context_imports(&pages, &config).unwrap();

        let missing = [page_import(0x1000, InitialPageImportType::Normal)];
        assert!(matches!(
            validate_vp_context_imports(&missing, &config),
            Err(SnpError::InvalidIgvmVmsaImports)
        ));
    }

    #[test]
    fn accepts_vmsa_before_measured_pages() {
        let features = x86defs::snp::SevFeatures::new().with_snp(true);
        let config = snp_config(valid_vmsa_page(features));
        let pages = [
            page_import(KVM_SNP_VMSA_GPA, InitialPageImportType::VpContext),
            page_import(0x1000, InitialPageImportType::Normal),
        ];

        validate_vp_context_imports(&pages, &config).unwrap();
    }

    #[test]
    fn propagates_supported_nonzero_vmsa_features() {
        let features = x86defs::snp::SevFeatures::new()
            .with_snp(true)
            .with_restrict_injection(true);
        let supported = u64::from(features.with_snp(false));
        let prepared =
            prepare_snp_config(snp_config(valid_vmsa_page(features)), supported).unwrap();
        assert_eq!(prepared.vmsa_features, supported);

        assert!(matches!(
            prepare_snp_config(
                snp_config(valid_vmsa_page(features)),
                0,
            ),
            Err(SnpError::UnsupportedVmsaFeatures(bits)) if bits == supported
        ));
    }

    #[test]
    fn preserves_supported_vmsa_msrs() {
        let features = x86defs::snp::SevFeatures::new().with_snp(true);
        let mut page = valid_vmsa_page(features);
        {
            let vmsa = vmsa_mut(&mut page);
            vmsa.pat = 1;
            vmsa.xss = 2;
            vmsa.star = 3;
            vmsa.lstar = 4;
            vmsa.cstar = 5;
            vmsa.sfmask = 6;
            vmsa.kernel_gs_base = 7;
            vmsa.sysenter_cs = 8;
            vmsa.sysenter_esp = 9;
            vmsa.sysenter_eip = 10;
            vmsa.spec_ctrl = 11;
            vmsa.tsc_aux = 12;
        }

        let prepared = prepare_snp_config(snp_config(page), u64::MAX).unwrap();
        assert_eq!(
            snp_igvm_vmsa_msrs(&prepared.bsp.vmsa),
            vec![
                (x86defs::X86X_MSR_CR_PAT, 1),
                (x86defs::X86X_MSR_XSS, 2),
                (x86defs::X86X_MSR_STAR, 3),
                (x86defs::X86X_MSR_LSTAR, 4),
                (x86defs::X86X_MSR_CSTAR, 5),
                (x86defs::X86X_MSR_SFMASK, 6),
                (x86defs::X64_MSR_KERNEL_GS_BASE, 7),
                (x86defs::X86X_MSR_SYSENTER_CS, 8),
                (x86defs::X86X_MSR_SYSENTER_ESP, 9),
                (x86defs::X86X_MSR_SYSENTER_EIP, 10),
                (x86defs::X86X_MSR_SPEC_CTRL, 11),
                (x86defs::X86X_MSR_TSC_AUX, 12),
            ]
        );
    }

    #[test]
    fn writes_supported_vmsa_xsave_state() {
        let mut vmsa = x86defs::snp::SevVmsa::new_zeroed();
        vmsa.xcr0 = x86defs::xsave::XsaveFeatures::LEGACY.into_bits();
        vmsa.x87_fcw = 0x123;
        vmsa.x87_fsw = 0x456;
        vmsa.x87_op = 0x789;
        vmsa.x87_rip = 0x1234_5678;
        vmsa.x87dp = 0x8765_4321;
        vmsa.mxcsr = 0x1f80;

        let xsave = snp_igvm_vmsa_xsave(&vmsa);
        assert_eq!(&xsave[0..2], &vmsa.x87_fcw.to_le_bytes());
        assert_eq!(&xsave[2..4], &vmsa.x87_fsw.to_le_bytes());
        assert_eq!(&xsave[6..8], &vmsa.x87_op.to_le_bytes());
        assert_eq!(&xsave[8..16], &vmsa.x87_rip.to_le_bytes());
        assert_eq!(&xsave[16..24], &vmsa.x87dp.to_le_bytes());
        assert_eq!(&xsave[24..28], &vmsa.mxcsr.to_le_bytes());
        let header = x86defs::xsave::XSAVE_LEGACY_LEN;
        assert_eq!(
            &xsave[header..header + size_of::<u64>()],
            &vmsa.xcr0.to_le_bytes()
        );
    }

    #[test]
    fn rejects_vmsa_state_kvm_cannot_import() {
        let features = x86defs::snp::SevFeatures::new().with_snp(true);
        for update in [
            |vmsa: &mut x86defs::snp::SevVmsa| vmsa.pkru = 1,
            |vmsa: &mut x86defs::snp::SevVmsa| vmsa.x87_ftw = 1,
        ] {
            let mut page = valid_vmsa_page(features);
            update(vmsa_mut(&mut page));
            assert!(matches!(
                prepare_snp_config(snp_config(page), u64::MAX),
                Err(SnpError::InvalidIgvmVmsa(
                    "contains state that KVM cannot import"
                ))
            ));
        }
    }

    #[test]
    fn rejects_vmsa_table_limit_kvm_cannot_represent() {
        let features = x86defs::snp::SevFeatures::new().with_snp(true);
        for update in [
            |vmsa: &mut x86defs::snp::SevVmsa| vmsa.gdtr.limit = u32::from(u16::MAX) + 1,
            |vmsa: &mut x86defs::snp::SevVmsa| vmsa.idtr.limit = u32::from(u16::MAX) + 1,
        ] {
            let mut page = valid_vmsa_page(features);
            update(vmsa_mut(&mut page));
            assert!(matches!(
                prepare_snp_config(snp_config(page), u64::MAX),
                Err(SnpError::InvalidIgvmVmsa(
                    "descriptor table limit exceeds KVM representation"
                ))
            ));
        }
    }

    #[test]
    fn rejects_multiple_vp_contexts() {
        let features = x86defs::snp::SevFeatures::new().with_snp(true);
        assert!(matches!(
            prepare_snp_config(
                snp_config_with_contexts(vec![
                    vp_context(0, valid_vmsa_page(features)),
                    vp_context(1, valid_vmsa_page(features)),
                ]),
                u64::MAX,
            ),
            Err(SnpError::InvalidIgvmTopology)
        ));
    }

    #[test]
    fn rejects_non_bsp_vmsa_context() {
        let features = x86defs::snp::SevFeatures::new().with_snp(true);
        assert!(matches!(
            prepare_snp_config(
                snp_config_with_contexts(vec![vp_context(1, valid_vmsa_page(features))]),
                u64::MAX,
            ),
            Err(SnpError::InvalidIgvmTopology)
        ));
    }

    #[test]
    fn write_snp_cpuid_page_writes_linux_table_and_xsave_inputs() {
        let memory = GuestMemory::allocate(hvdef::HV_PAGE_SIZE as usize);
        memory
            .fill_at(0, 0xff, hvdef::HV_PAGE_SIZE as usize)
            .unwrap();
        let range = MemoryRange::new(0..hvdef::HV_PAGE_SIZE);
        let cpuid = [
            kvm::kvm_cpuid_entry2 {
                function: 1,
                index: 0,
                eax: 0x11,
                ebx: 0x12,
                ecx: 0x13,
                edx: 0x14,
                ..Default::default()
            },
            kvm::kvm_cpuid_entry2 {
                function: x86defs::cpuid::CpuidFunction::ExtendedStateEnumeration.0,
                index: 0,
                eax: 0x21,
                ebx: 0x22,
                ecx: 0x23,
                edx: 0x24,
                ..Default::default()
            },
        ];

        write_snp_cpuid_page(&memory, range, &cpuid, 1, 0).unwrap();
        let mut page = vec![0; hvdef::HV_PAGE_SIZE as usize];
        memory.read_at(0, &mut page).unwrap();

        assert_eq!(u32::from_le_bytes(page[0..4].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(page[16..20].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(page[40..44].try_into().unwrap()), 0x11);
        assert_eq!(u32::from_le_bytes(page[44..48].try_into().unwrap()), 0x12);
        let xsave = 16 + 48;
        assert_eq!(
            u32::from_le_bytes(page[xsave..xsave + 4].try_into().unwrap()),
            x86defs::cpuid::CpuidFunction::ExtendedStateEnumeration.0
        );
        assert_eq!(
            u64::from_le_bytes(page[xsave + 8..xsave + 16].try_into().unwrap()),
            1
        );
        assert_eq!(
            u32::from_le_bytes(page[xsave + 28..xsave + 32].try_into().unwrap()),
            0x240
        );
    }

    #[test]
    fn write_snp_cpuid_page_strips_emulated_amd_cpuid_faulting() {
        let memory = GuestMemory::allocate(hvdef::HV_PAGE_SIZE as usize);
        let range = MemoryRange::new(0..hvdef::HV_PAGE_SIZE);
        let cpuid = [kvm::kvm_cpuid_entry2 {
            function: 0x8000_0021,
            eax: 0x1802_0245,
            ..Default::default()
        }];

        write_snp_cpuid_page(&memory, range, &cpuid, 1, 0).unwrap();
        let mut page = vec![0; hvdef::HV_PAGE_SIZE as usize];
        memory.read_at(0, &mut page).unwrap();

        let page = x86defs::snp::HvPspCpuidPage::read_from_bytes(&page).unwrap();
        assert_eq!(page.count, 1);
        assert_eq!(page.cpuid_leaf_info[0].eax_in, 0x8000_0021);
        assert_eq!(page.cpuid_leaf_info[0].eax_out, 0x1800_0045);
    }

    #[test]
    fn write_snp_cpuid_page_sparsifies_after_sanitizing() {
        let memory = GuestMemory::allocate(hvdef::HV_PAGE_SIZE as usize);
        memory
            .fill_at(0, 0xff, hvdef::HV_PAGE_SIZE as usize)
            .unwrap();
        let range = MemoryRange::new(0..hvdef::HV_PAGE_SIZE);
        let cpuid = [
            kvm::kvm_cpuid_entry2 {
                function: 1,
                ecx: 0x0100_0000,
                ..Default::default()
            },
            kvm::kvm_cpuid_entry2 {
                function: 2,
                ..Default::default()
            },
            kvm::kvm_cpuid_entry2 {
                function: 0x4000_0000,
                eax: 0x4000_0001,
                ..Default::default()
            },
        ];

        write_snp_cpuid_page(&memory, range, &cpuid, 1, 0).unwrap();
        let mut page = vec![0; hvdef::HV_PAGE_SIZE as usize];
        memory.read_at(0, &mut page).unwrap();

        assert_eq!(u32::from_le_bytes(page[0..4].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(page[16..20].try_into().unwrap()),
            0x4000_0000
        );
    }

    #[test]
    fn write_snp_cpuid_page_enforces_limit_after_sparsifying() {
        let memory = GuestMemory::allocate(hvdef::HV_PAGE_SIZE as usize);
        memory
            .fill_at(0, 0xff, hvdef::HV_PAGE_SIZE as usize)
            .unwrap();
        let range = MemoryRange::new(0..hvdef::HV_PAGE_SIZE);
        let mut cpuid = (0..SNP_CPUID_COUNT_MAX as u32)
            .map(|function| kvm::kvm_cpuid_entry2 {
                function,
                eax: 1,
                ..Default::default()
            })
            .collect::<Vec<_>>();
        cpuid.push(kvm::kvm_cpuid_entry2 {
            function: 0xffff,
            ..Default::default()
        });

        write_snp_cpuid_page(&memory, range, &cpuid, 1, 0).unwrap();
        let mut page = vec![0; hvdef::HV_PAGE_SIZE as usize];
        memory.read_at(0, &mut page).unwrap();
        assert_eq!(
            u32::from_le_bytes(page[0..4].try_into().unwrap()),
            SNP_CPUID_COUNT_MAX as u32
        );

        cpuid.last_mut().unwrap().eax = 1;
        memory
            .fill_at(0, 0xa5, hvdef::HV_PAGE_SIZE as usize)
            .unwrap();
        assert!(matches!(
            write_snp_cpuid_page(&memory, range, &cpuid, 1, 0),
            Err(SnpError::TooManyCpuidEntries(count)) if count == SNP_CPUID_COUNT_MAX + 1
        ));
        assert_eq!(memory.read_plain::<u32>(0).unwrap(), 0xa5a5_a5a5);
    }

    #[test]
    fn write_snp_cpuid_page_zeroes_only_the_imported_range() {
        let size = hvdef::HV_PAGE_SIZE as usize;
        let memory = GuestMemory::allocate(4 * size);
        memory.fill_at(0, 0xa5, 4 * size).unwrap();
        let range = MemoryRange::new(hvdef::HV_PAGE_SIZE..3 * hvdef::HV_PAGE_SIZE);
        let cpuid = [kvm::kvm_cpuid_entry2 {
            function: 1,
            eax: 0x42,
            ..Default::default()
        }];
        write_snp_cpuid_page(&memory, range, &cpuid, 1, 0).unwrap();
        let mut page = vec![0; 4 * size];
        memory.read_at(0, &mut page).unwrap();
        assert_eq!(memory.read_plain::<u32>(range.start()).unwrap(), 1);
        assert!(page[..size].iter().all(|&byte| byte == 0xa5));
        assert!(
            page[size + SNP_CPUID_TABLE_HEADER_SIZE + SNP_CPUID_FN_SIZE..3 * size]
                .iter()
                .all(|&byte| byte == 0)
        );
        assert!(page[3 * size..].iter().all(|&byte| byte == 0xa5));
    }

    #[test]
    fn write_snp_cpuid_page_rejects_empty_or_inaccessible_imports() {
        let memory = GuestMemory::allocate(hvdef::HV_PAGE_SIZE as usize);
        assert!(matches!(
            write_snp_cpuid_page(&memory, MemoryRange::EMPTY, &[], 1, 0),
            Err(SnpError::InvalidLaunchRange),
        ));
        assert!(matches!(
            write_snp_cpuid_page(
                &memory,
                MemoryRange::new(hvdef::HV_PAGE_SIZE..2 * hvdef::HV_PAGE_SIZE),
                &[],
                1,
                0
            ),
            Err(SnpError::CpuidMemory(_)),
        ));
    }
}

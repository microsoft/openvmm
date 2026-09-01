// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Intel VT-d (Virtualization Technology for Directed I/O) IOMMU emulator.
//!
//! Provides emulated DMA address translation (IOVA → GPA via root/context
//! tables and second-level page table walking) and interrupt remapping for
//! emulated PCI devices.
//!
//! Unlike the AMD IOMMU (which is a PCI device), VT-d is a pure MMIO platform
//! device discovered via the ACPI DMAR table. It has no PCI config space.
//!
//! Legacy and scalable second-stage translation support 39/48-bit addresses,
//! 4KB/2MB/1GB pages, and pass-through. ECAP advertises SMTS, SSTS, SMPWCS,
//! SSADS and RPS together. Scalable requests use the context's implied RID_PASID;
//! explicitly PASID-tagged requests, first-stage/nested translation, ATS, PRI,
//! and supervisor requests are not supported.
//!
//! Tracking is optional per PASID entry: SSADE-enabled second-stage walks
//! atomically set accessed flags and, for accepted writes, the leaf dirty flag
//! before the DMA operation, even if that operation subsequently fails
//! (§§3.7.2, 9.8). Updates require PWSNP=1; a required non-snooping update faults
//! with reason 0x7c, and a failed atomic update faults with 0x7d (§7.1.3).
//! Legacy translation and pass-through never update A/D flags.
//!
//! Walks are uncached, so cleared A/D flags can be set again immediately. This
//! is an implementation property, not a portable software guarantee: software
//! must use the invalidation protocol in §6.5.3.3. The state lock drains walks
//! and DMA operations against invalidation, not guest page-table writes.
//! Unsynchronized clearing does not provide a race-free dirty snapshot. There
//! is no migration bitmap API. Interrupt remapping supports MSI and IOAPIC
//! routes; queued invalidation uses 128/256-bit descriptors in legacy mode and
//! 256-bit descriptors in scalable mode.

#![forbid(unsafe_code)]

pub mod spec;

use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::mmio::MmioIntercept;
use guestmem::GuestMemory;
use guestmem::GuestMemoryError;
use inspect::InspectMut;
use parking_lot::RwLock;
use parking_lot::RwLockWriteGuard;
use pci_core::msi::SignalMsi;
use spec::invalidation::DescriptorType;
use spec::invalidation::DescriptorWidth;
use spec::invalidation::InvalidationDescriptor256;
use spec::invalidation::InvalidationError;
use spec::invalidation::InvalidationWaitDw0Dw1;
use spec::invalidation::InvalidationWaitDw2Dw3;
use spec::irte::Irte;
use spec::irte::IrteLo;
use spec::irte::SourceValidationType;
use spec::pte::SlPte;
use spec::registers::CapReg;
use spec::registers::CcmdReg;
use spec::registers::EcapReg;
use spec::registers::FaultReason;
use spec::registers::FectlReg;
use spec::registers::FrcdHi;
use spec::registers::FrcdLo;
use spec::registers::FstsReg;
use spec::registers::GcmdReg;
use spec::registers::GstsReg;
use spec::registers::IcsReg;
use spec::registers::IectlReg;
use spec::registers::IotlbReg;
use spec::registers::IqaReg;
use spec::registers::IqhReg;
use spec::registers::IqtReg;
use spec::registers::IrtaReg;
use spec::registers::MmioRegister as Reg;
use spec::registers::NumDomains;
use spec::registers::RtaddrReg;
use spec::registers::TranslationTableMode;
use spec::registers::VersionReg;
use spec::root_context::AddressWidth;
use spec::root_context::ContextEntry;
use spec::root_context::RootEntry;
use spec::root_context::TranslationType;
use spec::scalable::PasidDirectoryEntry;
use spec::scalable::PasidTableEntry;
use spec::scalable::PasidTranslationType;
use spec::scalable::ScalableContextEntry;
use spec::scalable::ScalableRootEntry;
use spec::scalable::ScalableValidationError;
use std::ops::RangeInclusive;
use std::sync::Arc;
use vmcore::msi::MsiMessage;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

/// MMIO region size (4KB).
pub const MMIO_REGION_SIZE: u64 = spec::registers::MMIO_REGION_SIZE;

// =============================================================================
// Hardcoded Capability Values (1B.3)
// =============================================================================

/// Value returned by the VT-d version register (major = 1, minor = 0).
const VER_VALUE: u32 = VersionReg::new().with_max(1).with_min(0).into_bits();

/// Maximum guest address width in bits.
const MGAW_BITS: u8 = 48;

/// Host width advertised by OpenVMM's IntelVtdDmarConfig, independently of
/// second-stage input MGAW/AGAW. SlPte can encode up to 52 address bits.
const HAW_BITS: u8 = 48;
const HOST_ADDRESS_MASK: u64 = (1 << HAW_BITS) - 1;

/// Bounds the entire walk, including all CAS-conflict restarts (at most 64 PTEs).
const MAX_AD_WALK_ATTEMPTS: usize = 16;

/// SAGAW bitmask: supported address widths (39-bit + 48-bit).
const SAGAW_MASK: u8 = (1 << AddressWidth::AW_39BIT.0) | (1 << AddressWidth::AW_48BIT.0);

/// Largest advertised AGAW, which bounds DMA fault information (§11.4.7.6).
const MAX_AGAW_BITS: u32 = 30 + 9 * SAGAW_MASK.ilog2();

/// Number of fault recording registers.
const NUM_FAULT_RECORDS: u8 = 1;

/// Capability Register value.
const CAP_VALUE: u64 = CapReg::new()
    .with_nd(NumDomains::ND_64K.0)
    .with_afl(false)
    .with_rwbf(false)
    .with_cm(false)
    .with_sagaw(SAGAW_MASK)
    .with_mgaw(MGAW_BITS - 1)
    .with_zlr(true)
    .with_fro(Reg::FRCD_DW0.0 / 16)
    .with_sllps(spec::registers::SLLPS_2MB | spec::registers::SLLPS_1GB)
    .with_psi(true)
    .with_nfr(NUM_FAULT_RECORDS - 1)
    .with_mamv(30 - 12) // max invalidation range = 1GB (2^30) / 4KB page (2^12)
    .with_dwd(true)
    .with_drd(true)
    .into_bits();

/// Extended Capability Register value.
const ECAP_VALUE: u64 = EcapReg::new()
    .with_c(true)
    .with_qi(true)
    .with_ir(true)
    .with_eim(true)
    .with_pt(true)
    .with_sc(true)
    .with_smts(true)
    .with_ssts(true)
    .with_smpwcs(true)
    .with_ssads(true)
    .with_rps(true)
    .with_iro(Reg::IVA.0 / 16)
    .with_mhmv(15) // max IM field in interrupt cache invalidation (4-bit max)
    .into_bits();

// =============================================================================
// Configuration
// =============================================================================

/// Configuration for constructing an [`IntelVtdDevice`].
#[derive(Debug, Clone)]
pub struct IntelVtdConfig {
    /// MMIO base address for the VT-d register file.
    pub mmio_base: u64,
}

// =============================================================================
// Internal Register State
// =============================================================================

/// Internal mutable state of the VT-d IOMMU.
///
/// All fields are behind `RwLock<VtdState>` in [`VtdSharedState`].
/// DMA translations take a read lock; MMIO writes take a write lock.
#[derive(Debug, inspect::Inspect)]
struct VtdState {
    // -- Global status (mirrors GCMD operations) --
    /// Global Status Register value.
    gsts: GstsReg,

    // -- Root table --
    /// Root Table Address Register (raw value, written freely).
    rtaddr: RtaddrReg,
    /// Latched root table address (set when SRTP is processed).
    latched_rtaddr: RtaddrReg,

    // -- Interrupt remapping table --
    /// Interrupt Remapping Table Address Register (raw value).
    irta: IrtaReg,
    /// Latched IRTA (set when SIRTP is processed).
    latched_irta: IrtaReg,

    // -- Context command register (register-based invalidation) --
    ccmd: CcmdReg,

    // -- Fault recording --
    /// Fault Status Register (RW1C bits: PFO, IQE, ICE, ITE).
    fsts: FstsReg,
    /// Fault Event Control Register.
    fectl: FectlReg,
    /// Fault Event Data Register.
    #[inspect(hex)]
    fedata: u32,
    /// Fault Event Address Register.
    #[inspect(hex)]
    feaddr: u32,
    /// Fault Event Upper Address Register.
    #[inspect(hex)]
    feuaddr: u32,
    /// Fault Recording Register — low 64 bits.
    frcd_lo: FrcdLo,
    /// Fault Recording Register — high 64 bits.
    frcd_hi: FrcdHi,

    // -- Invalidation queue --
    /// Invalidation Queue Address Register.
    iqa: IqaReg,
    /// Invalidation Queue Head.
    iqh: IqhReg,
    /// Invalidation Queue Tail.
    iqt: IqtReg,
    /// Whether the last consumed descriptor was an invalidation wait.
    invalidation_queue_last_wait: bool,
    /// Invalidation Completion Status Register (IWC bit).
    ics: IcsReg,
    /// Invalidation Event Control Register.
    iectl: IectlReg,
    /// Invalidation Event Data Register.
    #[inspect(hex)]
    iedata: u32,
    /// Invalidation Event Address Register.
    #[inspect(hex)]
    ieaddr: u32,
    /// Invalidation Event Upper Address Register.
    #[inspect(hex)]
    ieuaddr: u32,

    // -- IOTLB registers (register-based invalidation, pre-QI) --
    /// Invalidate Address Register (IVA_REG at 0x100).
    #[inspect(hex)]
    iva: u64,
    /// IOTLB Invalidate Register (IOTLB_REG at 0x108).
    iotlb: IotlbReg,
}

impl VtdState {
    fn new() -> Self {
        Self {
            // Per VT-d spec §10.4.10 and §10.4.21, FECTL.IM and IECTL.IM
            // default to 1 (masked) at power-up reset. Without this, the
            // IOMMU may deliver spurious MSIs with uninitialized FEADDR/IEADDR
            // registers (address=0, data=0) during early initialization, which
            // can inject vector 0 (#DE) into the guest and crash it.
            fectl: FectlReg::new().with_im(true),
            iectl: IectlReg::new().with_im(true),
            gsts: GstsReg::new(),
            rtaddr: RtaddrReg::new(),
            latched_rtaddr: RtaddrReg::new(),
            irta: IrtaReg::new(),
            latched_irta: IrtaReg::new(),
            ccmd: CcmdReg::new(),
            fsts: FstsReg::new(),
            fedata: 0,
            feaddr: 0,
            feuaddr: 0,
            frcd_lo: FrcdLo::new(),
            frcd_hi: FrcdHi::new(),
            iqa: IqaReg::new(),
            iqh: IqhReg::new(),
            iqt: IqtReg::new(),
            invalidation_queue_last_wait: false,
            ics: IcsReg::new(),
            iedata: 0,
            ieaddr: 0,
            ieuaddr: 0,
            iva: 0,
            iotlb: IotlbReg::new(),
        }
    }
}

/// Validated queue geometry. Offsets are bytes, not descriptor indices.
struct InvalidationQueue {
    base: u64,
    size: u64,
    width: DescriptorWidth,
    head: u64,
    pending: u64,
}

impl InvalidationQueue {
    fn new(state: &VtdState, ecap: EcapReg) -> Result<Self, InvalidationError> {
        let iqa = state.iqa;
        let width = DescriptorWidth::checked(
            iqa.dw(),
            TranslationTableMode(state.latched_rtaddr.ttm()),
            ecap,
        )?;
        let base = iqa.queue_base_address();
        let size = iqa.queue_size_bytes();
        // Check the last byte, allowing a queue ending exactly at u64::MAX.
        if iqa.into_bits() & 0x7f8 != 0 || base.checked_add(size - 1).is_none() {
            return Err(InvalidationError::QueueAddress);
        }
        let head = state.iqh.into_bits();
        let tail = state.iqt.into_bits();
        let stride = width.bytes() as u64;
        if head >= size || !head.is_multiple_of(stride) {
            return Err(InvalidationError::QueueHead(head));
        }
        if tail >= size || !tail.is_multiple_of(stride) {
            return Err(InvalidationError::QueueTail(tail));
        }
        Ok(Self {
            base,
            size,
            width,
            head,
            pending: (tail + size - head) % size / stride,
        })
    }
}

// =============================================================================
// Shared IOMMU State
// =============================================================================

/// Original, untagged DMA request and the fault policy accumulated during lookup.
#[derive(Debug, Clone, Copy)]
struct TranslationContext {
    source_id: u16,
    iova: u64,
    mode: TranslationTableMode,
    fpd: bool,
}

impl TranslationContext {
    fn ad_fault(self, error: SecondStageAdError) -> VtdFault {
        VtdFault::AdUpdate {
            source_id: self.source_id,
            iova: self.iova,
            fpd: self.fpd,
            error,
        }
    }

    fn reason(self, legacy: FaultReason, scalable: FaultReason) -> FaultReason {
        if self.mode == TranslationTableMode::LEGACY {
            legacy
        } else {
            scalable
        }
    }

    fn fault(self, reason: FaultReason) -> VtdFault {
        let Self {
            source_id,
            iova,
            fpd,
            ..
        } = self;
        match reason {
            FaultReason::ROOT_NOT_PRESENT => VtdFault::RootNotPresent { source_id, iova },
            FaultReason::CONTEXT_NOT_PRESENT => VtdFault::ContextNotPresent {
                source_id,
                iova,
                fpd,
            },
            FaultReason::INVALID_CONTEXT_ENTRY => VtdFault::InvalidContextEntry {
                source_id,
                iova,
                fpd,
            },
            FaultReason::ADDRESS_BEYOND_MGAW => VtdFault::AddressBeyondMgaw {
                source_id,
                iova,
                fpd,
            },
            FaultReason::WRITE_ACCESS_DENIED | FaultReason::READ_ACCESS_DENIED => {
                VtdFault::AccessDenied {
                    source_id,
                    iova,
                    fpd,
                    write: reason == FaultReason::WRITE_ACCESS_DENIED,
                }
            }
            FaultReason::ROOT_ENTRY_ACCESS_ERROR => {
                VtdFault::RootEntryAccessError { source_id, iova }
            }
            FaultReason::CONTEXT_ENTRY_ACCESS_ERROR => {
                VtdFault::ContextEntryAccessError { source_id, iova }
            }
            FaultReason::SL_PTE_ACCESS_ERROR => VtdFault::PageTableAccessError {
                source_id,
                iova,
                fpd,
            },
            _ => VtdFault::Dma {
                source_id,
                iova,
                reason,
                fpd,
            },
        }
    }
}

/// Validated lookup result; pass-through has no paging/A-D configuration.
#[derive(Debug)]
enum TranslationDescriptor {
    PassThrough {
        context: TranslationContext,
        domain_id: u16,
    },
    SecondStage(SecondStageTranslation),
}

#[derive(Debug)]
struct SecondStageTranslation {
    context: TranslationContext,
    root: u64,
    levels: u8,
    domain_id: u16,
    ssade: bool,
    pwsnp: bool,
}

/// Shared VT-d IOMMU state accessible by per-device wrappers.
///
/// This struct holds the MMIO register state and guest memory reference
/// behind a `RwLock`, allowing concurrent reads from per-device translation
/// wrappers while the `IntelVtdDevice` performs exclusive writes via MMIO.
pub struct VtdSharedState {
    /// Guest memory for reading root/context/page tables and IRT.
    guest_memory: GuestMemory,
    /// MMIO register state, protected by a RwLock.
    state: RwLock<VtdState>,
    /// MSI delivery handle for the IOMMU's own interrupts (fault events
    /// and invalidation completion events). VT-d is a platform device
    /// with no PCI MSI capability — it programs MSI address/data directly
    /// into MMIO registers (FEADDR/FEDATA, IEADDR/IEDATA).
    signal_msi: Arc<dyn SignalMsi>,
    /// Registered interrupt routes for invalidation callbacks.
    retranslate_interrupts: iommu_common::RetranslateInterruptsList,
}

impl VtdSharedState {
    /// Create new shared state.
    fn new(guest_memory: GuestMemory, signal_msi: Arc<dyn SignalMsi>) -> Self {
        Self {
            guest_memory,
            state: RwLock::new(VtdState::new()),
            signal_msi,
            retranslate_interrupts: iommu_common::RetranslateInterruptsList::new(),
        }
    }

    /// Returns whether translation is currently enabled (GSTS.TES).
    pub fn is_enabled(&self) -> bool {
        let state = self.state.read();
        state.gsts.tes()
    }

    /// Returns whether interrupt remapping is currently enabled (GSTS.IRES).
    pub fn is_ir_enabled(&self) -> bool {
        let state = self.state.read();
        state.gsts.ires()
    }

    /// Create a per-device IOVA→GPA translator.
    pub fn translator(self: &Arc<Self>) -> VtdTranslator {
        VtdTranslator {
            shared: self.clone(),
        }
    }

    /// Create a per-device MSI remapping wrapper.
    pub fn wrap_signal_msi(
        self: &Arc<Self>,
        inner: Arc<dyn vmcore::apic::SignalApicInterrupt>,
    ) -> Arc<VtdSignalMsi> {
        Arc::new(VtdSignalMsi {
            shared: self.clone(),
            inner,
        })
    }

    /// Deliver the IOMMU's own fault event MSI.
    ///
    /// VT-d delivers its own MSIs directly (not through its own interrupt
    /// remapping). Uses `signal_msi(None, ...)` — the `None` devid means
    /// if this MSI were to pass through a VtdSignalMsi wrapper it would be
    /// dropped, which is correct (IOMMU MSIs must not loop through IR).
    fn deliver_fault_interrupt(&self, state: &VtdState) {
        let fectl = state.fectl;
        if fectl.im() {
            // Masked — don't deliver, IP will be set by caller.
            return;
        }
        let addr = (state.feuaddr as u64) << 32 | (state.feaddr as u64);
        let data = state.fedata;
        self.signal_msi.signal_msi(None, addr, data);
    }

    /// Deliver the IOMMU's own invalidation completion event MSI.
    fn deliver_invalidation_interrupt(&self, state: &VtdState) {
        let iectl = state.iectl;
        if iectl.im() {
            return;
        }
        let addr = (state.ieuaddr as u64) << 32 | (state.ieaddr as u64);
        let data = state.iedata;
        self.signal_msi.signal_msi(None, addr, data);
    }

    // =========================================================================
    // Fault Recording (1D)
    // =========================================================================

    /// Record a translation fault in the Fault Recording Register.
    ///
    /// Must be called under a **write lock** on `self.state`.
    /// `fpd` must already account for the fault's qualification (Table 26).
    fn record_fault_locked(
        &self,
        state: &mut VtdState,
        source_id: u16,
        fault_reason: FaultReason,
        fault_addr: u64,
        is_read: bool,
        fpd: bool,
    ) {
        if fpd {
            return;
        }

        // Check if FRCD[0].F is already set (fault record occupied).
        if state.frcd_hi.f() {
            // Overflow — set PFO, discard new fault.
            let mut fsts = state.fsts;
            fsts.set_pfo(true);
            state.fsts = fsts;
            return;
        }

        // Write fault recording register.
        let frcd_lo = FrcdLo::new().with_fi((fault_addr & ((1 << MAX_AGAW_BITS) - 1)) >> 12);
        let frcd_hi = FrcdHi::new()
            .with_sid(source_id)
            .with_fr(fault_reason.0)
            .with_t(is_read)
            .with_f(true);

        state.frcd_lo = frcd_lo;
        state.frcd_hi = frcd_hi;

        // Signal fault event MSI if unmasked.
        // PPF transitions 0→1 since we just set F=1 and it was 0 before.
        let fectl = state.fectl;
        if !fectl.im() {
            self.deliver_fault_interrupt(state);
        } else {
            // Masked — set IP (interrupt pending).
            state.fectl = state.fectl.with_ip(true);
        }
    }

    // =========================================================================
    // DMA Translation (1E)
    // =========================================================================

    /// Translate an IOVA to a GPA while holding the read lock.
    ///
    /// Production callers use ECAP_VALUE; tests also exercise reduced profiles.
    /// Returns `Ok(gpa)` on success or `Err(VtdFault)` on failure.
    fn translate_locked(
        &self,
        state: &VtdState,
        bus: u8,
        devfn: u8,
        iova: u64,
        write: bool,
        ecap: EcapReg,
    ) -> Result<u64, VtdFault> {
        if !state.gsts.tes() {
            return Ok(iova);
        }

        let context = TranslationContext {
            source_id: bdf(bus, devfn),
            iova,
            mode: TranslationTableMode(state.latched_rtaddr.ttm()),
            fpd: false,
        };
        let root = state.latched_rtaddr.root_table_address();
        let translation = match context.mode {
            TranslationTableMode::LEGACY => self.resolve_legacy(root, context, ecap)?,
            TranslationTableMode::SCALABLE if ecap.smts() => {
                self.resolve_scalable(root, context, ecap)?
            }
            _ => return Err(context.fault(FaultReason::INVALID_ROOT_TABLE_MODE)),
        };
        match translation {
            TranslationDescriptor::PassThrough { context, domain_id } => {
                tracing::trace!(domain_id, "vtd: pass-through DMA");
                if iova > HOST_ADDRESS_MASK {
                    return Err(context.fault(context.reason(
                        FaultReason::ADDRESS_BEYOND_MGAW,
                        FaultReason::SCALABLE_ADDRESS_BEYOND_HAW,
                    )));
                }
                Self::check_dma_output(context, iova)
            }
            TranslationDescriptor::SecondStage(translation) => {
                self.walk_sl_page_table(&translation, write, ecap)
            }
        }
    }

    fn resolve_legacy(
        &self,
        root: u64,
        mut context: TranslationContext,
        ecap: EcapReg,
    ) -> Result<TranslationDescriptor, VtdFault> {
        let entry: RootEntry = self.read_translation_entry(
            root,
            u64::from(context.source_id >> 8),
            context,
            FaultReason::ROOT_ENTRY_ACCESS_ERROR,
        )?;
        if !entry.lo.p() {
            return Err(context.fault(FaultReason::ROOT_NOT_PRESENT));
        }
        if entry.lo.into_bits() & (0xffe | !HOST_ADDRESS_MASK) != 0 || entry.hi != 0 {
            return Err(context.fault(FaultReason::ROOT_ENTRY_RESERVED_BIT));
        }
        let entry: ContextEntry = self.read_translation_entry(
            entry.lo.context_table_address(),
            u64::from(context.source_id & 0xff),
            context,
            FaultReason::CONTEXT_ENTRY_ACCESS_ERROR,
        )?;
        context.fpd = entry.lo.fpd();
        if !entry.lo.p() {
            return Err(context.fault(FaultReason::CONTEXT_NOT_PRESENT));
        }
        // Context bits 70:67 are ignored, not reserved (§9.3).
        if entry.lo.into_bits() & 0xff0 != 0 || entry.hi.into_bits() & 0xffff_ffff_ff00_0080 != 0 {
            return Err(context.fault(FaultReason::CONTEXT_ENTRY_RESERVED_BIT));
        }
        let aw = AddressWidth(entry.hi.aw());
        let domain_id = entry.hi.did();
        match TranslationType(entry.lo.tt()) {
            TranslationType::PASS_THROUGH if ecap.pt() => {
                // §9.3 requires the largest supported AW. For compatibility,
                // tolerate any supported AW, but not invalid encodings.
                // Identity addresses still use HAW (§3.9), not paging AGAW.
                if Self::supported_levels(aw).is_none() {
                    return Err(context.fault(FaultReason::INVALID_CONTEXT_ENTRY));
                }
                Ok(TranslationDescriptor::PassThrough { context, domain_id })
            }
            TranslationType::UNTRANSLATED_ONLY | TranslationType::ALL => {
                if entry.lo.page_table_address() > HOST_ADDRESS_MASK {
                    return Err(context.fault(FaultReason::CONTEXT_ENTRY_RESERVED_BIT));
                }
                let levels = Self::supported_levels(aw)
                    .ok_or_else(|| context.fault(FaultReason::INVALID_CONTEXT_ENTRY))?;
                Ok(TranslationDescriptor::SecondStage(SecondStageTranslation {
                    context,
                    root: entry.lo.page_table_address(),
                    levels,
                    domain_id,
                    ssade: false,
                    pwsnp: ecap.c(),
                }))
            }
            _ => Err(context.fault(FaultReason::INVALID_CONTEXT_ENTRY)),
        }
    }

    /// Resolve an untagged RID through the scalable tables (§§3.4.3, 9.2, 9.4-9.6).
    fn resolve_scalable(
        &self,
        root: u64,
        mut context: TranslationContext,
        ecap: EcapReg,
    ) -> Result<TranslationDescriptor, VtdFault> {
        let devfn = context.source_id as u8;
        let entry: ScalableRootEntry = self.read_translation_entry(
            root,
            u64::from(context.source_id >> 8),
            context,
            FaultReason::SCALABLE_ROOT_ACCESS_ERROR,
        )?;
        let half = entry.half(devfn);
        half.validate(HAW_BITS).map_err(|error| {
            context.fault(match error {
                ScalableValidationError::NotPresent => FaultReason::SCALABLE_ROOT_NOT_PRESENT,
                _ => FaultReason::SCALABLE_ROOT_RESERVED_BIT,
            })
        })?;

        let entry: ScalableContextEntry = self.read_translation_entry(
            half.context_table_address(),
            ScalableContextEntry::table_index(devfn) as u64,
            context,
            FaultReason::SCALABLE_CONTEXT_ACCESS_ERROR,
        )?;
        context.fpd |= entry.lo.fpd();
        // Apply capability-dependent reserved-zero rules before profile validation,
        // but ignore all fields except FPD when P=0 (§9.4).
        if entry.lo.p() && !ecap.rps() && entry.hi.rid_pasid() != 0 {
            return Err(context.fault(FaultReason::SCALABLE_CONTEXT_RESERVED_BIT));
        }
        entry.validate(HAW_BITS).map_err(|error| {
            context.fault(match error {
                ScalableValidationError::NotPresent => FaultReason::SCALABLE_CONTEXT_NOT_PRESENT,
                ScalableValidationError::PasidOutOfRange { .. } => {
                    FaultReason::SCALABLE_INVALID_CONTEXT
                }
                _ => FaultReason::SCALABLE_CONTEXT_RESERVED_BIT,
            })
        })?;
        let (directory_index, table_index) = entry
            .pasid_indices(entry.hi.rid_pasid())
            .map_err(|_| context.fault(FaultReason::SCALABLE_INVALID_CONTEXT))?;

        let entry: PasidDirectoryEntry = self.read_translation_entry(
            entry.directory_address(),
            u64::from(directory_index),
            context,
            FaultReason::PASID_DIRECTORY_ACCESS_ERROR,
        )?;
        context.fpd |= entry.fpd();
        entry.validate(HAW_BITS).map_err(|error| {
            context.fault(match error {
                ScalableValidationError::NotPresent => FaultReason::PASID_DIRECTORY_NOT_PRESENT,
                _ => FaultReason::PASID_DIRECTORY_RESERVED_BIT,
            })
        })?;

        let entry: PasidTableEntry = self.read_translation_entry(
            entry.table_address(),
            u64::from(table_index),
            context,
            FaultReason::PASID_TABLE_ACCESS_ERROR,
        )?;
        context.fpd |= entry.lo.fpd();
        // Capability-dependent reserved fields must not reach PGTT/AW validation;
        // not-present entries still ignore everything except FPD (§9.6).
        if entry.lo.p()
            && ((!ecap.ssts()
                && (entry.lo.aw() != 0 || entry.lo.ssptptr() != 0 || entry.lo.ssade()))
                || (!ecap.ssads() && entry.lo.ssade())
                || (!ecap.smpwcs() && entry.hi.pwsnp())
                || (!ecap.sc() && entry.hi.pgsnp()))
        {
            return Err(context.fault(FaultReason::PASID_TABLE_RESERVED_BIT));
        }
        entry.validate(HAW_BITS).map_err(|error| {
            context.fault(match error {
                ScalableValidationError::NotPresent => FaultReason::PASID_TABLE_NOT_PRESENT,
                ScalableValidationError::UnsupportedTranslationType(_)
                | ScalableValidationError::UnsupportedAddressWidth(_) => {
                    FaultReason::PASID_TABLE_INVALID_ENTRY
                }
                _ => FaultReason::PASID_TABLE_RESERVED_BIT,
            })
        })?;
        let domain_id = entry.hi.did();
        match PasidTranslationType(entry.lo.pgtt()) {
            PasidTranslationType::PASS_THROUGH if ecap.pt() => {
                Ok(TranslationDescriptor::PassThrough { context, domain_id })
            }
            PasidTranslationType::SECOND_STAGE if ecap.ssts() => {
                let levels = Self::supported_levels(AddressWidth(entry.lo.aw()))
                    .ok_or_else(|| context.fault(FaultReason::PASID_TABLE_INVALID_ENTRY))?;
                Ok(TranslationDescriptor::SecondStage(SecondStageTranslation {
                    context,
                    root: entry.page_table_address(),
                    levels,
                    domain_id,
                    ssade: entry.lo.ssade(),
                    pwsnp: entry.hi.pwsnp(),
                }))
            }
            _ => Err(context.fault(FaultReason::PASID_TABLE_INVALID_ENTRY)),
        }
    }

    fn supported_levels(aw: AddressWidth) -> Option<u8> {
        match aw {
            AddressWidth::AW_39BIT => Some(3),
            AddressWidth::AW_48BIT => Some(4),
            _ => None,
        }
    }

    fn read_translation_entry<T: FromBytes + KnownLayout + Immutable>(
        &self,
        base: u64,
        index: u64,
        context: TranslationContext,
        reason: FaultReason,
    ) -> Result<T, VtdFault> {
        let address = Self::translation_entry_address::<T>(base, index)
            .ok_or_else(|| context.fault(reason))?;
        self.guest_memory
            .read_plain(address)
            .map_err(|_| context.fault(reason))
    }

    fn translation_entry_address<T>(base: u64, index: u64) -> Option<u64> {
        let size = size_of::<T>() as u64;
        index
            .checked_mul(size)
            .and_then(|offset| base.checked_add(offset))
            .filter(|address| {
                address
                    .checked_add(size - 1)
                    .is_some_and(|end| end <= HOST_ADDRESS_MASK)
            })
    }

    fn check_dma_output(context: TranslationContext, gpa: u64) -> Result<u64, VtdFault> {
        if gpa & !0xf_ffff == 0xfee0_0000 {
            return Err(context.fault(context.reason(
                FaultReason::OUTPUT_ADDR_IN_INTR_RANGE,
                FaultReason::SCALABLE_OUTPUT_ADDR_IN_INTR_RANGE,
            )));
        }
        Ok(gpa)
    }

    /// Shared second-stage walk (§§3.7, 3.7.1, 3.7.2, 9.8).
    fn walk_sl_page_table(
        &self,
        translation: &SecondStageTranslation,
        write: bool,
        ecap: EcapReg,
    ) -> Result<u64, VtdFault> {
        self.walk_sl_page_table_with_cas(translation, write, ecap, |address, current, new| {
            self.guest_memory
                .compare_exchange::<u64>(address, current.to_le(), new.to_le())
                .map(|result| result.is_ok())
        })
    }

    /// The callable operates on decoded little-endian words and reports whether
    /// the CAS succeeded. A conflict always requires a fresh, validated walk.
    fn walk_sl_page_table_with_cas(
        &self,
        translation: &SecondStageTranslation,
        write: bool,
        ecap: EcapReg,
        mut compare_exchange: impl FnMut(u64, u64, u64) -> Result<bool, GuestMemoryError>,
    ) -> Result<u64, VtdFault> {
        let &SecondStageTranslation {
            context,
            root,
            levels,
            domain_id,
            ssade,
            pwsnp,
        } = translation;
        tracing::trace!(domain_id, ssade, pwsnp, "vtd: second-stage DMA");
        if !matches!(levels, 3 | 4) {
            return Err(context.fault(context.reason(
                FaultReason::INVALID_CONTEXT_ENTRY,
                FaultReason::PASID_TABLE_INVALID_ENTRY,
            )));
        }
        let iova = context.iova;
        if iova >> MGAW_BITS.min(12 + 9 * levels) != 0 {
            return Err(context.fault(context.reason(
                FaultReason::ADDRESS_BEYOND_MGAW,
                FaultReason::SCALABLE_ADDRESS_BEYOND_AGAW,
            )));
        }
        let track_ad = ssade && context.mode == TranslationTableMode::SCALABLE;

        'walk: for _ in 0..MAX_AD_WALK_ATTEMPTS {
            let mut table_addr = root;
            let mut can_read = true;
            let mut can_write = true;
            for level in (1..=levels).rev() {
                // Table 26 distinguishes SSPTPTR access (LCT.4.3/SSS.4) from
                // access through a preceding paging entry's ADDR (LSS.1/SSS.1).
                let reason = if level == levels {
                    context.reason(
                        FaultReason::INVALID_CONTEXT_ENTRY,
                        FaultReason::SCALABLE_SL_ROOT_ACCESS_ERROR,
                    )
                } else {
                    context.reason(
                        FaultReason::SL_PTE_ACCESS_ERROR,
                        FaultReason::SCALABLE_SL_PTE_ACCESS_ERROR,
                    )
                };
                let address = Self::translation_entry_address::<u64>(
                    table_addr,
                    SlPte::iova_index(iova, level) as u64,
                )
                .ok_or_else(|| context.fault(reason))?;
                let raw = self
                    .guest_memory
                    .read_plain::<u64>(address)
                    .map(u64::from_le)
                    .map_err(|_| context.fault(reason))?;
                let pte = SlPte::from(raw);
                can_read &= pte.r();
                can_write &= pte.w();
                let denied = context.reason(
                    if write {
                        FaultReason::WRITE_ACCESS_DENIED
                    } else {
                        FaultReason::READ_ACCESS_DENIED
                    },
                    if write {
                        FaultReason::SCALABLE_WRITE_ACCESS_DENIED
                    } else {
                        FaultReason::SCALABLE_READ_ACCESS_DENIED
                    },
                );
                if !pte.is_present() || (!can_read && !can_write) {
                    return Err(context
                        .fault(context.reason(denied, FaultReason::SCALABLE_SL_PTE_NOT_PRESENT)));
                }

                let leaf = level == 1 || (pte.ps() && matches!(level, 2 | 3));
                let offset_mask = SlPte::page_size_at_level(level) - 1;
                let reserved = (1 << 62)
                    | (((1u64 << 52) - 1) & !HOST_ADDRESS_MASK)
                    | if !leaf || !ecap.sc() { 1 << 11 } else { 0 }
                    | if level == 4 { 1 << 7 } else { 0 }
                    | if leaf { offset_mask & !0xfff } else { 0 };
                if raw & reserved != 0 {
                    return Err(context.fault(context.reason(
                        FaultReason::SL_PTE_RESERVED_BIT,
                        FaultReason::SCALABLE_SL_PTE_RESERVED_BIT,
                    )));
                }
                let output = if leaf {
                    if (write && !can_write) || (!write && !can_read) {
                        return Err(context.fault(denied));
                    }
                    Some(Self::check_dma_output(
                        context,
                        pte.phys_address() | (iova & offset_mask),
                    )?)
                } else {
                    None
                };
                // Only validated entries acquire A; D additionally requires an
                // accepted write translation, including the output-range check.
                let updated = pte
                    .with_a(true)
                    .with_d(pte.d() || (leaf && write))
                    .into_bits();
                if track_ad && updated != raw {
                    if !ecap.smpwcs() || !pwsnp {
                        return Err(context.ad_fault(SecondStageAdError::NonSnooping));
                    }
                    if !compare_exchange(address, raw, updated)
                        .map_err(|error| context.ad_fault(SecondStageAdError::Memory(error)))?
                    {
                        // Restart permissions and geometry from the root, even
                        // for A/D-only conflicts. Never OR into a stale mapping.
                        // The attempt budget is shared across every level.
                        continue 'walk;
                    }
                }
                if let Some(gpa) = output {
                    return Ok(gpa);
                }
                table_addr = pte.phys_address();
            }
        }
        Err(context.ad_fault(SecondStageAdError::RetryExhausted))
    }

    // =========================================================================
    // Interrupt Remapping (1F)
    // =========================================================================

    /// Remap an MSI using the Interrupt Remapping Table.
    ///
    /// Called under the read lock. On fault, returns `Err(VtdFault)`.
    fn remap_msi_locked(
        &self,
        state: &VtdState,
        source_id: u16,
        message: MsiMessage,
    ) -> Result<iommu_common::InterruptRemapOutcome, VtdFault> {
        let MsiMessage { address, data } = message;
        let gsts = state.gsts;
        if !gsts.ires() {
            // IR disabled — pass through.
            return Ok(iommu_common::InterruptRemapOutcome::PassThrough);
        }

        // Check for compatibility-format MSI (bit 4 of address = 0).
        let is_remappable = (address >> 4) & 1 != 0;
        if !is_remappable {
            return self.handle_compat_format(state, source_id, address, data);
        }

        // Extract IRTE index from remappable-format MSI.
        let irte_index = Self::extract_irte_index(address, data);

        // Validate index against IRT size.
        let irta = state.latched_irta;
        let max_entries = irta.entry_count();
        if irte_index as u32 >= max_entries {
            return Err(VtdFault::IrteIndexExceedsSize {
                source_id,
                irte_index,
            });
        }

        // Look up IRTE.
        let irt_base = irta.irt_base_address();
        let irte = self.lookup_irte(irt_base, irte_index, source_id)?;

        // Validate source ID.
        self.validate_irte_source(source_id, &irte, irte_index)?;

        // Check IRTE mode (IM=0 for remapped, IM=1 for posted — not supported).
        let irte_lo = irte.lo;
        if irte_lo.im() {
            return Err(VtdFault::IrteReservedField {
                source_id,
                irte_index,
                fpd: irte_lo.fpd(),
            });
        }

        // Resolve the APIC destination without encoding it as a guest MSI.
        let eime = irta.eime();
        Ok(Self::construct_remapped_msi(irte_lo, eime))
    }

    /// Handle compatibility-format MSI when IR is enabled.
    fn handle_compat_format(
        &self,
        state: &VtdState,
        source_id: u16,
        _address: u64,
        _data: u32,
    ) -> Result<iommu_common::InterruptRemapOutcome, VtdFault> {
        let irta = state.latched_irta;
        let gsts = state.gsts;

        // EIME=1 → always block compatibility-format interrupts.
        if irta.eime() {
            return Err(VtdFault::CompatibilityFormatBlocked { source_id });
        }

        // CFIS=1 → pass through.
        if gsts.cfis() {
            return Ok(iommu_common::InterruptRemapOutcome::PassThrough);
        }

        // CFIS=0 → block.
        Err(VtdFault::CompatibilityFormatBlocked { source_id })
    }

    /// Extract the IRTE index from remappable-format MSI address/data.
    ///
    /// Handle = {address[2], address[19:5]} (16-bit).
    /// SHV = address[3].
    /// If SHV=0: index = handle.
    /// If SHV=1: index = handle + data[15:0].
    fn extract_irte_index(address: u64, data: u32) -> u16 {
        let handle_lo = ((address >> 5) & 0x7FFF) as u16; // address[19:5] = 15 bits
        let handle_hi = ((address >> 2) & 1) as u16; // address[2] = 1 bit
        let handle = (handle_hi << 15) | handle_lo;

        let shv = (address >> 3) & 1 != 0;
        if shv {
            handle.wrapping_add(data as u16)
        } else {
            handle
        }
    }

    /// Look up an IRTE by index.
    fn lookup_irte(
        &self,
        irt_base: u64,
        irte_index: u16,
        source_id: u16,
    ) -> Result<Irte, VtdFault> {
        let entry_addr = irt_base + (irte_index as u64) * 16;
        let irte: Irte =
            self.guest_memory
                .read_plain(entry_addr)
                .map_err(|_| VtdFault::IrteAccessError {
                    source_id,
                    irte_index,
                })?;

        if !irte.lo.p() {
            return Err(VtdFault::IrteNotPresent {
                source_id,
                irte_index,
                fpd: irte.lo.fpd(),
            });
        }

        Ok(irte)
    }

    /// Validate the interrupt source against the IRTE's SVT/SID/SQ fields.
    fn validate_irte_source(
        &self,
        source_id: u16,
        irte: &Irte,
        irte_index: u16,
    ) -> Result<(), VtdFault> {
        let svt = SourceValidationType(irte.hi.svt());
        let irte_sid = irte.hi.sid();
        let sq = irte.hi.sq();
        let fpd = irte.lo.fpd();

        match svt {
            SourceValidationType::NONE => Ok(()),
            SourceValidationType::VERIFY_SID => {
                // Mask based on SQ: SQ=00 all 16 bits, SQ=01 ignore bit 2,
                // SQ=10 ignore bits 2:1, SQ=11 ignore bits 2:0.
                let mask: u16 = match sq {
                    0b00 => 0xFFFF,
                    0b01 => !0x04,
                    0b10 => !0x06,
                    0b11 => !0x07,
                    _ => 0xFFFF,
                };
                if (source_id & mask) != (irte_sid & mask) {
                    Err(VtdFault::SourceValidationFailed {
                        source_id,
                        irte_index,
                        fpd,
                    })
                } else {
                    Ok(())
                }
            }
            SourceValidationType::VERIFY_BUS_RANGE => {
                // SID[7:0] = start bus, SID[15:8] = end bus.
                let start_bus = (irte_sid & 0xFF) as u8;
                let end_bus = ((irte_sid >> 8) & 0xFF) as u8;
                let source_bus = ((source_id >> 8) & 0xFF) as u8;
                if source_bus < start_bus || source_bus > end_bus {
                    Err(VtdFault::SourceValidationFailed {
                        source_id,
                        irte_index,
                        fpd,
                    })
                } else {
                    Ok(())
                }
            }
            _ => {
                // Unknown SVT — treat as no validation.
                Ok(())
            }
        }
    }

    /// Resolve APIC delivery fields from an IRTE.
    fn construct_remapped_msi(irte_lo: IrteLo, eime: bool) -> iommu_common::InterruptRemapOutcome {
        let dst = if eime {
            // x2APIC: full 32-bit destination.
            irte_lo.dst()
        } else {
            // xAPIC: 8-bit destination from bits 15:8 of DST field.
            irte_lo.xapic_destination() as u32
        };

        iommu_common::InterruptRemapOutcome::Remapped(vmcore::apic::ApicInterrupt {
            destination: dst,
            logical: irte_lo.dm(),
            delivery_mode: x86defs::apic::DeliveryMode(irte_lo.dlm()),
            vector: irte_lo.vector(),
            level_triggered: irte_lo.tm(),
            asserted: false,
        })
    }
}

// =============================================================================
// VtdFault — IOMMU-specific translation/remapping error
// =============================================================================

/// Failure to atomically mark a second-stage paging entry (§7.1.3, SSS.5/6).
#[derive(Debug, thiserror::Error)]
pub enum SecondStageAdError {
    /// A required update cannot be performed without page-walk snooping.
    #[error("second-stage A/D update requires page-walk snooping")]
    NonSnooping,
    /// Guest memory rejected the atomic access.
    #[error("second-stage A/D atomic memory access failed")]
    Memory(#[source] GuestMemoryError),
    /// Conflicting page-table changes exhausted the per-translation budget.
    #[error("second-stage A/D walk retry budget exhausted")]
    RetryExhausted,
}

/// VT-d translation or interrupt remapping fault.
///
/// Each variant carries the source ID and faulting address/index,
/// and maps to a specific VT-d fault reason code.
#[derive(Debug, thiserror::Error)]
#[expect(missing_docs)]
pub enum VtdFault {
    #[error("{error} (source_id={source_id:#06x}, iova={iova:#x})")]
    AdUpdate {
        source_id: u16,
        iova: u64,
        fpd: bool,
        #[source]
        error: SecondStageAdError,
    },

    #[error("DMA fault {reason:?} (source_id={source_id:#06x}, iova={iova:#x})")]
    Dma {
        source_id: u16,
        iova: u64,
        reason: FaultReason,
        fpd: bool,
    },

    #[error("root entry not present (source_id={source_id:#06x})")]
    RootNotPresent { source_id: u16, iova: u64 },

    #[error("context entry not present (source_id={source_id:#06x})")]
    ContextNotPresent {
        source_id: u16,
        iova: u64,
        fpd: bool,
    },

    #[error("invalid context entry (source_id={source_id:#06x}, iova={iova:#x})")]
    InvalidContextEntry {
        source_id: u16,
        iova: u64,
        fpd: bool,
    },

    #[error("IOVA beyond MGAW (source_id={source_id:#06x}, iova={iova:#x})")]
    AddressBeyondMgaw {
        source_id: u16,
        iova: u64,
        fpd: bool,
    },

    #[error("{} access denied (source_id={source_id:#06x}, iova={iova:#x})", if *write { "write" } else { "read" })]
    AccessDenied {
        source_id: u16,
        iova: u64,
        fpd: bool,
        write: bool,
    },

    #[error("root entry access error (source_id={source_id:#06x})")]
    RootEntryAccessError { source_id: u16, iova: u64 },

    #[error("context entry access error (source_id={source_id:#06x})")]
    ContextEntryAccessError { source_id: u16, iova: u64 },

    #[error("page table access error (source_id={source_id:#06x}, iova={iova:#x})")]
    PageTableAccessError {
        source_id: u16,
        iova: u64,
        fpd: bool,
    },

    #[error("IRTE not present (source_id={source_id:#06x}, index={irte_index})")]
    IrteNotPresent {
        source_id: u16,
        irte_index: u16,
        fpd: bool,
    },

    #[error("IRTE access error (source_id={source_id:#06x}, index={irte_index})")]
    IrteAccessError { source_id: u16, irte_index: u16 },

    #[error("IRTE index exceeds IRT size (source_id={source_id:#06x}, index={irte_index})")]
    IrteIndexExceedsSize { source_id: u16, irte_index: u16 },

    #[error("IRTE reserved field set (source_id={source_id:#06x}, index={irte_index})")]
    IrteReservedField {
        source_id: u16,
        irte_index: u16,
        fpd: bool,
    },

    #[error("source validation failed (source_id={source_id:#06x})")]
    SourceValidationFailed {
        source_id: u16,
        irte_index: u16,
        fpd: bool,
    },

    #[error("compatibility-format interrupt blocked (source_id={source_id:#06x})")]
    CompatibilityFormatBlocked { source_id: u16 },
}

impl VtdFault {
    /// Get the fault reason code for this fault.
    fn fault_reason(&self) -> FaultReason {
        match self {
            Self::AdUpdate { error, .. } => match error {
                SecondStageAdError::NonSnooping => FaultReason::SL_AD_UPDATE_NON_SNOOP,
                SecondStageAdError::Memory(_) | SecondStageAdError::RetryExhausted => {
                    FaultReason::SL_AD_UPDATE_FAILED
                }
            },
            Self::Dma { reason, .. } => *reason,
            Self::RootNotPresent { .. } => FaultReason::ROOT_NOT_PRESENT,
            Self::ContextNotPresent { .. } => FaultReason::CONTEXT_NOT_PRESENT,
            Self::InvalidContextEntry { .. } => FaultReason::INVALID_CONTEXT_ENTRY,
            Self::AddressBeyondMgaw { .. } => FaultReason::ADDRESS_BEYOND_MGAW,
            Self::AccessDenied { write: true, .. } => FaultReason::WRITE_ACCESS_DENIED,
            Self::AccessDenied { write: false, .. } => FaultReason::READ_ACCESS_DENIED,
            Self::RootEntryAccessError { .. } => FaultReason::ROOT_ENTRY_ACCESS_ERROR,
            Self::ContextEntryAccessError { .. } => FaultReason::CONTEXT_ENTRY_ACCESS_ERROR,
            Self::PageTableAccessError { .. } => FaultReason::SL_PTE_ACCESS_ERROR,
            Self::IrteNotPresent { .. } => FaultReason::IRTE_NOT_PRESENT,
            Self::IrteAccessError { .. } => FaultReason::IRTE_ACCESS_ERROR,
            Self::IrteIndexExceedsSize { .. } => FaultReason::IR_INDEX_EXCEEDS_SIZE,
            Self::IrteReservedField { .. } => FaultReason::IRTE_RESERVED_FIELD,
            Self::SourceValidationFailed { .. } => FaultReason::SOURCE_ID_VERIFICATION_FAIL,
            Self::CompatibilityFormatBlocked { .. } => FaultReason::COMPAT_FORMAT_BLOCKED,
        }
    }

    /// Get the source ID from this fault.
    fn source_id(&self) -> u16 {
        match self {
            Self::AdUpdate { source_id, .. }
            | Self::Dma { source_id, .. }
            | Self::RootNotPresent { source_id, .. }
            | Self::ContextNotPresent { source_id, .. }
            | Self::InvalidContextEntry { source_id, .. }
            | Self::AddressBeyondMgaw { source_id, .. }
            | Self::AccessDenied { source_id, .. }
            | Self::RootEntryAccessError { source_id, .. }
            | Self::ContextEntryAccessError { source_id, .. }
            | Self::PageTableAccessError { source_id, .. }
            | Self::IrteNotPresent { source_id, .. }
            | Self::IrteAccessError { source_id, .. }
            | Self::IrteIndexExceedsSize { source_id, .. }
            | Self::IrteReservedField { source_id, .. }
            | Self::SourceValidationFailed { source_id, .. }
            | Self::CompatibilityFormatBlocked { source_id, .. } => *source_id,
        }
    }

    /// Get the faulting address (IOVA for DMA, 0 for IR faults).
    fn fault_address(&self) -> u64 {
        match self {
            Self::AdUpdate { iova, .. }
            | Self::Dma { iova, .. }
            | Self::RootNotPresent { iova, .. }
            | Self::ContextNotPresent { iova, .. }
            | Self::InvalidContextEntry { iova, .. }
            | Self::AddressBeyondMgaw { iova, .. }
            | Self::AccessDenied { iova, .. }
            | Self::RootEntryAccessError { iova, .. }
            | Self::ContextEntryAccessError { iova, .. }
            | Self::PageTableAccessError { iova, .. } => *iova,
            // Interrupt remapping faults don't have an IOVA.
            Self::IrteNotPresent { .. }
            | Self::IrteAccessError { .. }
            | Self::IrteIndexExceedsSize { .. }
            | Self::IrteReservedField { .. }
            | Self::SourceValidationFailed { .. }
            | Self::CompatibilityFormatBlocked { .. } => 0,
        }
    }

    /// Whether fault processing is disabled for this fault.
    fn fpd(&self) -> bool {
        match self {
            // Table 26: lookup access errors are unqualified even after a
            // parent FPD has been observed. Page-walk faults are qualified.
            Self::Dma { reason, fpd, .. } => {
                *fpd && !matches!(
                    *reason,
                    FaultReason::INVALID_ROOT_TABLE_MODE
                        | FaultReason::SCALABLE_ROOT_ACCESS_ERROR
                        | FaultReason::SCALABLE_ROOT_NOT_PRESENT
                        | FaultReason::SCALABLE_ROOT_RESERVED_BIT
                        | FaultReason::SCALABLE_CONTEXT_ACCESS_ERROR
                        | FaultReason::PASID_DIRECTORY_ACCESS_ERROR
                        | FaultReason::PASID_TABLE_ACCESS_ERROR
                )
            }
            Self::AdUpdate { fpd, .. }
            | Self::ContextNotPresent { fpd, .. }
            | Self::AddressBeyondMgaw { fpd, .. }
            | Self::InvalidContextEntry { fpd, .. }
            | Self::AccessDenied { fpd, .. }
            | Self::PageTableAccessError { fpd, .. }
            | Self::IrteNotPresent { fpd, .. }
            | Self::IrteReservedField { fpd, .. }
            | Self::SourceValidationFailed { fpd, .. } => *fpd,
            // Faults without FPD context are always recorded.
            Self::RootNotPresent { .. }
            | Self::RootEntryAccessError { .. }
            | Self::ContextEntryAccessError { .. }
            | Self::IrteAccessError { .. }
            | Self::IrteIndexExceedsSize { .. }
            | Self::CompatibilityFormatBlocked { .. } => false,
        }
    }

    /// Record this fault in the IOMMU's fault recording registers.
    ///
    /// `is_write` is the access type of the faulting request. This sets
    /// FRCD.T (0=write, 1=read/non-write) per §7.1. The access type is a
    /// property of the DMA/interrupt request, not of the fault itself.
    ///
    /// Takes a write lock on the shared state.
    fn record(&self, shared: &VtdSharedState, is_write: bool) {
        let mut state = shared.state.write();
        shared.record_fault_locked(
            &mut state,
            self.source_id(),
            self.fault_reason(),
            self.fault_address(),
            !is_write, // FRCD.T: 1=read, 0=write
            self.fpd(),
        );
    }
}

/// Combine bus and devfn into a 16-bit BDF source ID.
fn bdf(bus: u8, devfn: u8) -> u16 {
    ((bus as u16) << 8) | devfn as u16
}

// =============================================================================
// VtdTranslator — IommuTranslator implementation (1G.2)
// =============================================================================

/// Per-device IOVA→GPA translator for Intel VT-d.
///
/// Implements [`iommu_common::IommuTranslator`] using the closure-based API
/// that holds the read lock across translation and the memory access operation.
#[derive(Clone)]
pub struct VtdTranslator {
    shared: Arc<VtdSharedState>,
}

impl iommu_common::IommuTranslator for VtdTranslator {
    type Error = VtdFault;

    fn max_iova(&self) -> u64 {
        // 48-bit address space.
        (1u64 << 48) - 1
    }

    fn translate<R>(
        &self,
        rid: u16,
        iova: u64,
        write: bool,
        op: impl FnOnce(u64) -> R,
    ) -> Result<R, iommu_common::TranslationFault<VtdFault>> {
        self.translate_with_capabilities(rid, iova, write, EcapReg::from(ECAP_VALUE), op)
    }
}

impl VtdTranslator {
    fn translate_with_capabilities<R>(
        &self,
        rid: u16,
        iova: u64,
        write: bool,
        ecap: EcapReg,
        op: impl FnOnce(u64) -> R,
    ) -> Result<R, iommu_common::TranslationFault<VtdFault>> {
        let bus = (rid >> 8) as u8;
        let devfn = rid as u8;
        self.translate_with(
            iova,
            write,
            |state| {
                self.shared
                    .translate_locked(state, bus, devfn, iova, write, ecap)
            },
            op,
        )
    }

    fn translate_with<R>(
        &self,
        iova: u64,
        write: bool,
        translate: impl FnOnce(&VtdState) -> Result<u64, VtdFault>,
        op: impl FnOnce(u64) -> R,
    ) -> Result<R, iommu_common::TranslationFault<VtdFault>> {
        // Serialize translate + op against invalidation, not guest PTE writes.
        let state = self.shared.state.read();
        let gpa = match translate(&state) {
            Ok(gpa) => gpa,
            Err(fault) => {
                // Drop the read lock before acquiring write lock for fault recording.
                drop(state);
                fault.record(&self.shared, write);
                return Err(iommu_common::TranslationFault { iova, error: fault });
            }
        };

        let result = op(gpa);
        drop(state);
        Ok(result)
    }
}

// =============================================================================
// VtdSignalMsi — MSI remapping wrapper (1G.3)
// =============================================================================

/// MSI remapping wrapper for Intel VT-d interrupt remapping.
///
/// Wraps a resolved APIC target and intercepts MSI writes to remap them
/// through the Interrupt Remapping Table.
pub struct VtdSignalMsi {
    shared: Arc<VtdSharedState>,
    inner: Arc<dyn vmcore::apic::SignalApicInterrupt>,
}

impl SignalMsi for VtdSignalMsi {
    fn signal_msi(&self, devid: Option<u32>, address: u64, data: u32) {
        let Some(device_id) = devid else {
            // No source ID — drop the MSI. Without a BDF, source validation
            // and IRTE lookup are impossible.
            return;
        };
        let source_id = device_id as u16;
        let message = MsiMessage { address, data };

        let state = self.shared.state.read();
        match self.shared.remap_msi_locked(&state, source_id, message) {
            Ok(outcome) => {
                drop(state);
                if let Some(interrupt) = outcome.resolve(message) {
                    self.inner.signal_apic_interrupt(interrupt);
                }
            }
            Err(fault) => {
                drop(state);
                tracelimit::warn_ratelimited!(
                    source_id,
                    address,
                    data,
                    error = &fault as &dyn std::error::Error,
                    "vtd: MSI remapping fault, interrupt dropped"
                );
                // MSI is a posted write transaction, so is_write=true.
                fault.record(&self.shared, true);
            }
        }
    }
}

impl iommu_common::InterruptRemapper for VtdSharedState {
    fn remap_msi(
        &self,
        device_id: u16,
        message: MsiMessage,
    ) -> Option<iommu_common::InterruptRemapOutcome> {
        let state = self.state.read();
        match self.remap_msi_locked(&state, device_id, message) {
            Ok(result) => Some(result),
            Err(fault) => {
                drop(state);
                // This runs at interrupt delivery time (the IOAPIC wiring
                // translates its routes lazily, on assertion), so a fault here
                // corresponds to an interrupt actually firing through a bad
                // entry. Record it, matching hardware which performs the IRTE
                // lookup and records faults at delivery time.
                tracelimit::warn_ratelimited!(
                    device_id,
                    address = message.address,
                    data = message.data,
                    error = &fault as &dyn std::error::Error,
                    "vtd: interrupt remapping fault on registered-route delivery, dropping interrupt"
                );
                fault.record(self, true);
                None
            }
        }
    }

    fn register_route(&self, route: &Arc<dyn iommu_common::RetranslateInterrupts>) {
        self.retranslate_interrupts.register(route);
    }

    fn unregister_route(&self, route: &Arc<dyn iommu_common::RetranslateInterrupts>) {
        self.retranslate_interrupts.unregister(route);
    }
}

// =============================================================================
// IntelVtdDevice
// =============================================================================

/// Intel VT-d IOMMU emulator device.
///
/// A pure MMIO platform device (no PCI config space) discovered via the ACPI
/// DMAR table. Implements the VT-d register file for IOMMU control, DMA
/// translation, interrupt remapping, invalidation queue, and fault recording.
pub struct IntelVtdDevice {
    /// Fixed MMIO base address.
    mmio_base: u64,
    /// Static region descriptor for MmioIntercept.
    mmio_region: (&'static str, RangeInclusive<u64>),
    /// Shared IOMMU state (accessible by per-device wrappers).
    shared: Arc<VtdSharedState>,
}

impl IntelVtdDevice {
    /// Create a new Intel VT-d IOMMU device.
    ///
    /// `guest_memory` is used for reading root/context/page tables and IRT.
    /// `signal_msi` is the partition's MSI delivery handle — used for the
    /// IOMMU's own fault event and invalidation completion interrupts.
    pub fn new(
        guest_memory: GuestMemory,
        config: IntelVtdConfig,
        signal_msi: Arc<dyn SignalMsi>,
    ) -> (Self, Arc<VtdSharedState>) {
        let mmio_base = config.mmio_base;
        let shared = Arc::new(VtdSharedState::new(guest_memory, signal_msi));

        let device = Self {
            mmio_base,
            mmio_region: (
                "intel-vtd-mmio",
                mmio_base..=mmio_base + MMIO_REGION_SIZE - 1,
            ),
            shared: shared.clone(),
        };

        (device, shared)
    }

    /// Returns the shared IOMMU state for creating per-device wrappers.
    pub fn shared_state(&self) -> &Arc<VtdSharedState> {
        &self.shared
    }

    // =========================================================================
    // MMIO Register Read (DWORD granularity)
    // =========================================================================

    /// Read a 32-bit register value at a DWORD-aligned MMIO offset.
    ///
    /// All register reads go through this function. 64-bit reads are composed
    /// from two DWORD reads. This avoids alignment issues with 32-bit registers
    /// at non-8-byte-aligned offsets (e.g. GSTS at 0x01C, FSTS at 0x034).
    fn read_register_dword(&self, offset: u16) -> u32 {
        let state = self.shared.state.read();
        self.read_register_dword_locked(&state, offset)
    }

    /// Read a DWORD register while already holding the state lock.
    fn read_register_dword_locked(&self, state: &VtdState, offset: u16) -> u32 {
        /// Extract the lo DWORD from a 64-bit value.
        fn lo(val: u64) -> u32 {
            val as u32
        }
        /// Extract the hi DWORD from a 64-bit value.
        fn hi(val: u64) -> u32 {
            (val >> 32) as u32
        }

        match Reg(offset) {
            Reg::VER => VER_VALUE,
            Reg::CAP => lo(CAP_VALUE),
            Reg::CAP_HI => hi(CAP_VALUE),
            Reg::ECAP => lo(ECAP_VALUE),
            Reg::ECAP_HI => hi(ECAP_VALUE),
            Reg::GCMD => 0, // write-only
            Reg::GSTS => state.gsts.into_bits(),
            Reg::RTADDR => lo(state.rtaddr.into_bits()),
            Reg::RTADDR_HI => hi(state.rtaddr.into_bits()),
            Reg::CCMD => lo(state.ccmd.into_bits()),
            Reg::CCMD_HI => hi(state.ccmd.into_bits()),
            Reg::FSTS => self.read_fsts(state),
            Reg::FECTL => state.fectl.into_bits(),
            Reg::FEDATA => state.fedata,
            Reg::FEADDR => state.feaddr,
            Reg::FEUADDR => state.feuaddr,
            Reg::IQH => lo(state.iqh.into_bits()),
            Reg::IQH_HI => hi(state.iqh.into_bits()),
            Reg::IQT => lo(state.iqt.into_bits()),
            Reg::IQT_HI => hi(state.iqt.into_bits()),
            Reg::IQA => lo(state.iqa.into_bits()),
            Reg::IQA_HI => hi(state.iqa.into_bits()),
            Reg::ICS => state.ics.into_bits(),
            Reg::IECTL => state.iectl.into_bits(),
            Reg::IEDATA => state.iedata,
            Reg::IEADDR => state.ieaddr,
            Reg::IEUADDR => state.ieuaddr,
            Reg::IRTA => lo(state.irta.into_bits()),
            Reg::IRTA_HI => hi(state.irta.into_bits()),
            Reg::IVA => lo(state.iva),
            Reg::IVA_HI => hi(state.iva),
            Reg::IOTLB => lo(state.iotlb.into_bits()),
            Reg::IOTLB_HI => hi(state.iotlb.into_bits()),
            Reg::FRCD_DW0 => lo(state.frcd_lo.into_bits()),
            Reg::FRCD_DW1 => hi(state.frcd_lo.into_bits()),
            Reg::FRCD_DW2 => lo(state.frcd_hi.into_bits()),
            Reg::FRCD_DW3 => hi(state.frcd_hi.into_bits()),
            _ => 0,
        }
    }

    /// Read FSTS with PPF dynamically computed as OR of FRCD[n].F bits.
    fn read_fsts(&self, state: &VtdState) -> u32 {
        let mut fsts = state.fsts;
        // PPF = OR of all FRCD[n].F bits. With NFR=0 (1 record), this
        // is just FRCD[0].F.
        fsts.set_ppf(state.frcd_hi.f());
        fsts.into_bits()
    }

    /// Cancel an undelivered fault interrupt once all sources are serviced
    /// (§§7.3 and 11.4.7.2). Residual status must not re-latch a delivered event.
    fn reconcile_fault_interrupt(&self, state: &mut VtdState) {
        let fsts = FstsReg::from(self.read_fsts(state));
        if !fsts.ppf() && !fsts.pfo() && !fsts.iqe() && !fsts.ice() && !fsts.ite() {
            state.fectl.set_ip(false);
        }
    }

    // =========================================================================
    // MMIO Register Write (DWORD granularity)
    // =========================================================================

    /// Write a 32-bit value at a DWORD-aligned MMIO offset.
    ///
    /// Acquires the write lock, performs the register write, and releases it.
    /// 64-bit MMIO writes other than IQT call this twice. Command registers
    /// trigger on one DWORD and configuration registers are separately latched.
    /// IQT is handled atomically so an invalid upper half cannot be overlooked.
    fn write_register_dword(&mut self, offset: u16, value: u32) {
        let mut state = self.shared.state.write();
        let mut process_queue = false;
        tracing::trace!(offset, value, "vtd mmio_write_dword");

        /// Merge a DWORD write into the lo or hi half of a 64-bit value.
        fn write_lo(old: u64, value: u32) -> u64 {
            (old & !0xFFFF_FFFF) | value as u64
        }
        fn write_hi(old: u64, value: u32) -> u64 {
            (old & 0xFFFF_FFFF) | ((value as u64) << 32)
        }

        match Reg(offset) {
            // Read-only registers.
            Reg::VER
            | Reg::CAP
            | Reg::CAP_HI
            | Reg::ECAP
            | Reg::ECAP_HI
            | Reg::GSTS
            | Reg::IQH
            | Reg::IQH_HI
            | Reg::FRCD_DW0
            | Reg::FRCD_DW1
            | Reg::FRCD_DW2 => {}

            Reg::GCMD => {
                self.process_gcmd(&mut state, value);
                process_queue = true;
            }

            Reg::RTADDR => {
                state.rtaddr = RtaddrReg::from(write_lo(state.rtaddr.into_bits(), value));
            }
            Reg::RTADDR_HI => {
                state.rtaddr = RtaddrReg::from(write_hi(state.rtaddr.into_bits(), value));
            }

            Reg::CCMD => {
                state.ccmd = CcmdReg::from(write_lo(state.ccmd.into_bits(), value));
            }
            Reg::CCMD_HI => {
                // ICC is bit 63 — process on hi DWORD write.
                let full = write_hi(state.ccmd.into_bits(), value);
                self.process_ccmd(&mut state, full);
            }

            Reg::FSTS => {
                let write_val = FstsReg::from(value);
                let mut fsts = state.fsts;
                if write_val.pfo() {
                    fsts.set_pfo(false);
                }
                if write_val.iqe() {
                    fsts.set_iqe(false);
                }
                if write_val.ice() {
                    fsts.set_ice(false);
                }
                if write_val.ite() {
                    fsts.set_ite(false);
                }
                state.fsts = fsts;
                self.reconcile_fault_interrupt(&mut state);
                process_queue = write_val.iqe() || write_val.ite();
            }

            Reg::FECTL => {
                let new = FectlReg::from(value);
                let old = state.fectl;
                state.fectl = FectlReg::new().with_im(new.im()).with_ip(old.ip());
                if old.im() && !new.im() && old.ip() {
                    state.fectl = state.fectl.with_ip(false);
                    self.shared.deliver_fault_interrupt(&state);
                }
            }

            Reg::FEDATA => state.fedata = value,
            Reg::FEADDR => state.feaddr = value,
            Reg::FEUADDR => state.feuaddr = value,

            Reg::IQT => {
                state.iqt = IqtReg::from(write_lo(state.iqt.into_bits(), value));
                process_queue = true;
            }
            Reg::IQT_HI => {
                state.iqt = IqtReg::from(write_hi(state.iqt.into_bits(), value));
                process_queue = true;
            }

            Reg::IQA => {
                if !state.gsts.qies() {
                    state.iqa = IqaReg::from(write_lo(state.iqa.into_bits(), value));
                } else {
                    tracelimit::warn_ratelimited!("vtd: write to IQA while QIE=1, ignored");
                }
            }
            Reg::IQA_HI => {
                if !state.gsts.qies() {
                    state.iqa = IqaReg::from(write_hi(state.iqa.into_bits(), value));
                } else {
                    tracelimit::warn_ratelimited!("vtd: write to IQA while QIE=1, ignored");
                }
            }

            Reg::ICS => {
                let write_val = IcsReg::from(value);
                let mut ics = state.ics;
                if write_val.iwc() {
                    ics.set_iwc(false);
                    state.iectl.set_ip(false);
                }
                state.ics = ics;
            }

            Reg::IECTL => {
                let new = IectlReg::from(value);
                let old = state.iectl;
                state.iectl = IectlReg::new().with_im(new.im()).with_ip(old.ip());
                if old.im() && !new.im() && old.ip() {
                    state.iectl = state.iectl.with_ip(false);
                    self.shared.deliver_invalidation_interrupt(&state);
                }
            }

            Reg::IEDATA => state.iedata = value,
            Reg::IEADDR => state.ieaddr = value,
            Reg::IEUADDR => state.ieuaddr = value,

            Reg::IRTA => {
                if !state.gsts.ires() {
                    state.irta = IrtaReg::from(write_lo(state.irta.into_bits(), value));
                } else {
                    tracelimit::warn_ratelimited!("vtd: write to IRTA while IRE=1, ignored");
                }
            }
            Reg::IRTA_HI => {
                if !state.gsts.ires() {
                    state.irta = IrtaReg::from(write_hi(state.irta.into_bits(), value));
                } else {
                    tracelimit::warn_ratelimited!("vtd: write to IRTA while IRE=1, ignored");
                }
            }

            Reg::IVA => state.iva = write_lo(state.iva, value),
            Reg::IVA_HI => state.iva = write_hi(state.iva, value),

            Reg::IOTLB => {
                state.iotlb = IotlbReg::from(write_lo(state.iotlb.into_bits(), value));
            }
            Reg::IOTLB_HI => {
                // IVT is bit 63 — process on hi DWORD write.
                let full = write_hi(state.iotlb.into_bits(), value);
                self.process_iotlb_reg(&mut state, full);
            }

            Reg::FRCD_DW3 => {
                // F bit (bit 31 of this DWORD = bit 63 of FRCD_HI) is RW1C.
                if (value >> 31) & 1 != 0 {
                    state.frcd_hi = state.frcd_hi.with_f(false);
                    self.reconcile_fault_interrupt(&mut state);
                }
            }

            _ => {} // Unmapped offsets: silently ignored.
        }

        drop(state);
        if process_queue {
            self.process_invalidation_queue();
        }
    }

    // =========================================================================
    // GCMD Processing (1B.2)
    // =========================================================================

    /// Process a write to the Global Command Register (GCMD).
    ///
    /// GCMD is write-only. Each bit triggers an action; status is reflected
    /// in GSTS. Toggle bits (TE, QIE, IRE, CFI) compare against current GSTS.
    /// One-shot bits (SRTP, SIRTP, WBF) fire if set.
    fn process_gcmd(&self, state: &mut VtdState, value: u32) {
        let gcmd = GcmdReg::from(value);
        let mut gsts = state.gsts;

        // -- One-shot: Set Root Table Pointer (SRTP) --
        if gcmd.srtp() {
            state.latched_rtaddr = state.rtaddr;
            gsts.set_rtps(true);
        }

        // -- One-shot: Set Interrupt Remapping Table Pointer (SIRTP) --
        if gcmd.sirtp() {
            state.latched_irta = state.irta;
            gsts.set_irtps(true);
        }

        // -- One-shot: Write Buffer Flush (WBF) --
        if gcmd.wbf() {
            // No write buffer in emulator — set status immediately.
            gsts.set_wbfs(true);
        }

        // -- One-shot: Set Fault Log / Enable Advanced Fault Logging --
        // AFL=0 in CAP, so these are no-ops, but set status for compatibility.
        if gcmd.sfl() {
            gsts.set_fls(true);
        }
        if gcmd.eafl() {
            gsts.set_afls(true);
        }

        // -- Toggle: Queued Invalidation Enable (QIE) --
        if gcmd.qie() != gsts.qies() {
            if gcmd.qie() {
                // Enable QI.
                gsts.set_qies(true);
                // Reset head on enable.
                state.iqh = IqhReg::new();
                state.invalidation_queue_last_wait = false;
            } else {
                // VT-d 6.5.2 requires a drained queue ending in a wait, not TE/IRE off.
                if state.iqh.head_offset() != state.iqt.tail_offset()
                    || !state.invalidation_queue_last_wait
                    || state.fsts.iqe()
                {
                    tracelimit::warn_ratelimited!(
                        head = state.iqh.head_offset(),
                        tail = state.iqt.tail_offset(),
                        last_wait = state.invalidation_queue_last_wait,
                        iqe = state.fsts.iqe(),
                        "vtd: cannot disable QIE before invalidation queue is quiescent"
                    );
                } else {
                    tracelimit::info_ratelimited!(
                        te = gsts.tes(),
                        ire = gsts.ires(),
                        head = state.iqh.head_offset(),
                        tail = state.iqt.tail_offset(),
                        "vtd: disabling QIE after completed invalidation wait"
                    );
                    gsts.set_qies(false);
                    state.iqh = IqhReg::new();
                }
            }
        }

        // -- Toggle: Translation Enable (TE) --
        if gcmd.te() != gsts.tes() {
            if gcmd.te() {
                // Enable TE — reject if RTPS=0.
                if !gsts.rtps() {
                    tracelimit::warn_ratelimited!(
                        "vtd: cannot enable TE without root table pointer set (RTPS=0)"
                    );
                } else {
                    gsts.set_tes(true);
                }
            } else {
                gsts.set_tes(false);
            }
        }

        // -- Toggle: Interrupt Remapping Enable (IRE) --
        if gcmd.ire() != gsts.ires() {
            if gcmd.ire() {
                // Enable IRE — reject if IRTPS=0.
                if !gsts.irtps() {
                    tracelimit::warn_ratelimited!(
                        "vtd: cannot enable IRE without IRT pointer set (IRTPS=0)"
                    );
                } else {
                    gsts.set_ires(true);
                }
            } else {
                gsts.set_ires(false);
            }
        }

        // -- Toggle: Compatibility Format Interrupt (CFI) --
        if gcmd.cfi() != gsts.cfis() {
            gsts.set_cfis(gcmd.cfi());
        }

        state.gsts = gsts;
    }

    // =========================================================================
    // Register-based invalidation (pre-QI)
    // =========================================================================

    /// Process a write to the Context Command Register (CCMD).
    ///
    /// Register-based context-cache invalidation. Linux writes this during
    /// early init before QI is enabled. No-op since we don't cache.
    fn process_ccmd(&self, state: &mut VtdState, value: u64) {
        let ccmd = CcmdReg::from(value);
        if ccmd.icc() {
            // Clear ICC, set CAIG = CIRG (echo back granularity).
            state.ccmd = ccmd.with_icc(false).with_caig(ccmd.cirg());
        } else {
            state.ccmd = CcmdReg::from(value);
        }
    }

    /// Process a write to the IOTLB Invalidate Register (0x108).
    ///
    /// Register-based IOTLB invalidation. No-op since we don't cache.
    fn process_iotlb_reg(&self, state: &mut VtdState, value: u64) {
        let reg = IotlbReg::from(value);
        if reg.ivt() {
            // Clear IVT and echo IAIG = IIRG.
            state.iotlb = reg.with_ivt(false).with_iaig(reg.iirg());
        } else {
            state.iotlb = IotlbReg::from(value);
        }
    }

    // =========================================================================
    // Invalidation Queue Processing (1C)
    // =========================================================================

    /// Process the invalidation queue.
    ///
    /// Queue execution is serialized by exclusive access to the device. The
    /// state lock is also a DMA drain point: translators hold it across the
    /// translation and the entire memory operation.
    fn process_invalidation_queue(&mut self) {
        let cap = CapReg::from(CAP_VALUE);
        let ecap = EcapReg::from(ECAP_VALUE);
        let mut state = self.shared.state.write();
        if !state.gsts.qies() || state.fsts.iqe() || state.fsts.ite() {
            return;
        }
        let mut queue = match InvalidationQueue::new(&state, ecap) {
            Ok(queue) => queue,
            Err(err) => {
                tracelimit::warn_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    "vtd: invalid queue"
                );
                self.invalidation_queue_error(&mut state);
                return;
            }
        };
        let mode = TranslationTableMode(state.latched_rtaddr.ttm());
        // Both offsets have been checked against the size and stride. Bound
        // the work explicitly rather than chasing an unchecked guest tail.
        for _ in 0..queue.pending {
            let entry_addr = queue.base + queue.head;
            let mut desc = InvalidationDescriptor256::new_zeroed();
            if let Err(err) = self
                .shared
                .guest_memory
                .read_at(entry_addr, &mut desc.as_mut_bytes()[..queue.width.bytes()])
            {
                tracelimit::warn_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    addr = entry_addr,
                    "vtd: failed to read invalidation queue descriptor"
                );
                self.invalidation_queue_error(&mut state);
                break;
            }
            if let Err(err) = desc.validate(queue.width, mode, cap, ecap) {
                tracelimit::warn_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    addr = entry_addr,
                    "vtd: invalid invalidation descriptor"
                );
                self.invalidation_queue_error(&mut state);
                break;
            }
            match desc.lower.descriptor_type() {
                DescriptorType::CONTEXT_CACHE_INVALIDATE
                | DescriptorType::IOTLB_INVALIDATE
                | DescriptorType::PASID_CACHE_INVALIDATE
                | DescriptorType::PASID_IOTLB_INVALIDATE => {
                    // No translation caches. Acquiring the exclusive state
                    // lock drains all earlier DMA reads and writes.
                }
                DescriptorType::INTERRUPT_ENTRY_CACHE_INVALIDATE => {
                    let desc = spec::invalidation::parse_interrupt_cache_invalidate(&desc.lower);
                    tracing::trace!(
                        granularity = desc.granularity(),
                        im = desc.im(),
                        iidx = desc.iidx(),
                        "vtd: interrupt entry cache invalidate"
                    );
                    // Callbacks may read translation state or record faults.
                    // Finish them before advancing to a wait, without holding
                    // the state lock they may reacquire. &mut self prevents a
                    // second MMIO writer/queue executor from overtaking us.
                    RwLockWriteGuard::unlocked(&mut state, || {
                        self.shared.retranslate_interrupts.invalidate(None);
                    });
                }
                DescriptorType::INVALIDATION_WAIT => {
                    let (lo, hi) = spec::invalidation::parse_invalidation_wait(&desc.lower);
                    if !self.process_invalidation_wait(&mut state, lo, hi) {
                        break;
                    }
                }
                dt => {
                    tracelimit::warn_ratelimited!(?dt, "vtd: unknown invalidation descriptor type");
                    self.invalidation_queue_error(&mut state);
                    break;
                }
            }

            state.invalidation_queue_last_wait =
                desc.lower.descriptor_type() == DescriptorType::INVALIDATION_WAIT;

            // Advance head with wrap-around.
            queue.head = (queue.head + queue.width.bytes() as u64) % queue.size;
            state.iqh = IqhReg::from(queue.head);
        }
    }

    fn invalidation_queue_error(&self, state: &mut VtdState) {
        state.fsts.set_iqe(true);
        if state.fectl.im() {
            state.fectl.set_ip(true);
        } else {
            self.shared.deliver_fault_interrupt(state);
        }
    }

    /// Process an INVALIDATION_WAIT descriptor (type 0x05).
    fn process_invalidation_wait(
        &self,
        state: &mut VtdState,
        lo: InvalidationWaitDw0Dw1,
        hi: InvalidationWaitDw2Dw3,
    ) -> bool {
        if lo.sw() {
            let status_address = hi.status_address();

            if let Err(e) = self
                .shared
                .guest_memory
                .write_at(status_address, &lo.status_data().to_le_bytes())
            {
                tracelimit::warn_ratelimited!(
                    error = &e as &dyn std::error::Error,
                    addr = status_address,
                    "vtd: failed to write invalidation wait status"
                );
                // Do not manufacture a completion when its status write failed.
                self.invalidation_queue_error(state);
                return false;
            }
        }

        if lo.iflag() && !state.ics.iwc() {
            // Set IWC in ICS.
            let mut ics = state.ics;
            ics.set_iwc(true);
            state.ics = ics;

            // Signal invalidation completion interrupt.
            let iectl = state.iectl;
            if !iectl.im() {
                self.shared.deliver_invalidation_interrupt(state);
            } else {
                // Masked — set IP.
                state.iectl = state.iectl.with_ip(true);
            }
        }
        // Sequential execution is stronger than FN=0 requires, and satisfies
        // FN=1 without letting later descriptors pass this completion.
        true
    }
}

// =============================================================================
// ChipsetDevice trait implementation
// =============================================================================

impl ChipsetDevice for IntelVtdDevice {
    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        Some(self)
    }
}

// =============================================================================
// MMIO Register Access
// =============================================================================

impl MmioIntercept for IntelVtdDevice {
    fn mmio_read(&mut self, addr: u64, data: &mut [u8]) -> IoResult {
        let offset = addr - self.mmio_base;

        // VT-d supports 4-byte and 8-byte naturally aligned accesses.
        match data.len() {
            8 => {
                // Acquire the read lock once for both DWORD reads to avoid
                // a torn read if a writer intervenes between the two halves.
                let state = self.shared.state.read();
                let lo = self.read_register_dword_locked(&state, offset as u16);
                let hi = self.read_register_dword_locked(&state, (offset + 4) as u16);
                let val = lo as u64 | ((hi as u64) << 32);
                data.copy_from_slice(&val.to_le_bytes());
            }
            4 => {
                let val = self.read_register_dword(offset as u16);
                data.copy_from_slice(&val.to_le_bytes());
            }
            _ => {
                tracelimit::warn_ratelimited!(
                    addr,
                    len = data.len(),
                    "vtd: unsupported MMIO read size"
                );
                data.fill(0xff);
                return IoResult::Err(IoError::InvalidAccessSize);
            }
        }

        IoResult::Ok
    }

    fn mmio_write(&mut self, _vp_index: u32, addr: u64, data: &[u8]) -> IoResult {
        let offset = addr - self.mmio_base;

        match data.len() {
            8 => {
                let val = u64::from_le_bytes(data.try_into().unwrap());
                if offset == u64::from(Reg::IQT.0) {
                    // Validate the complete tail before fetching anything.
                    self.shared.state.write().iqt = IqtReg::from(val);
                    self.process_invalidation_queue();
                } else {
                    self.write_register_dword(offset as u16, val as u32);
                    self.write_register_dword((offset + 4) as u16, (val >> 32) as u32);
                }
            }
            4 => {
                let val = u32::from_le_bytes(data.try_into().unwrap());
                self.write_register_dword(offset as u16, val);
            }
            _ => {
                tracelimit::warn_ratelimited!(
                    addr,
                    len = data.len(),
                    "vtd: unsupported MMIO write size"
                );
                return IoResult::Err(IoError::InvalidAccessSize);
            }
        }

        IoResult::Ok
    }

    fn get_static_regions(&mut self) -> &[(&str, RangeInclusive<u64>)] {
        std::slice::from_ref(&self.mmio_region)
    }
}

// =============================================================================
// ChangeDeviceState
// =============================================================================

impl vmcore::device_state::ChangeDeviceState for IntelVtdDevice {
    fn start(&mut self) {}

    async fn stop(&mut self) {}

    async fn reset(&mut self) {
        let mut state = self.shared.state.write();
        *state = VtdState::new();
    }
}

// =============================================================================
// SaveRestore (stub)
// =============================================================================

impl vmcore::save_restore::SaveRestore for IntelVtdDevice {
    type SavedState = vmcore::save_restore::SavedStateNotSupported;

    fn save(&mut self) -> Result<Self::SavedState, vmcore::save_restore::SaveError> {
        Err(vmcore::save_restore::SaveError::NotSupported)
    }

    fn restore(
        &mut self,
        state: Self::SavedState,
    ) -> Result<(), vmcore::save_restore::RestoreError> {
        match state {}
    }
}

// =============================================================================
// InspectMut
// =============================================================================

impl InspectMut for IntelVtdDevice {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        let state = self.shared.state.read();
        let gsts = state.gsts;
        req.respond()
            .hex("mmio_base", self.mmio_base)
            .field("translation_enabled", gsts.tes())
            .field("ir_enabled", gsts.ires())
            .field("qi_enabled", gsts.qies())
            .field("fault_status", self.read_fsts(&state))
            .field("translation_table_mode", state.latched_rtaddr.ttm())
            .field(
                "queue_descriptor_bits",
                if state.iqa.dw() { 256u16 } else { 128 },
            )
            .hex("root_table_addr", state.latched_rtaddr.root_table_address())
            .hex("irt_addr", state.latched_irta.irt_base_address())
            .field("state", &*state);
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    mod accessed_dirty;
    mod queued_invalidation;
    mod scalable_fixture;
    mod scalable_translation;

    use super::*;
    use guestmem::GuestMemory;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::Ordering;
    use test_with_tracing::test;

    const TEST_MMIO_BASE: u64 = 0xFED9_0000;

    struct TestSignalMsi;
    impl SignalMsi for TestSignalMsi {
        fn signal_msi(&self, _devid: Option<u32>, _address: u64, _data: u32) {}
    }

    fn create_test_device() -> IntelVtdDevice {
        let gm = GuestMemory::empty();
        let signal_msi = Arc::new(TestSignalMsi);
        let (device, _shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );
        device
    }

    /// Helper to read a 32-bit register.
    fn read32(dev: &mut IntelVtdDevice, reg_offset: u16) -> u32 {
        let mut data = [0u8; 4];
        let result = dev.mmio_read(TEST_MMIO_BASE + reg_offset as u64, &mut data);
        assert!(matches!(result, IoResult::Ok));
        u32::from_le_bytes(data)
    }

    /// Helper to write a 32-bit register.
    fn write32(dev: &mut IntelVtdDevice, reg_offset: u16, value: u32) {
        let data = value.to_le_bytes();
        let result = dev.mmio_write(0, TEST_MMIO_BASE + reg_offset as u64, &data);
        assert!(matches!(result, IoResult::Ok));
    }

    /// Helper to read a 64-bit register.
    fn read64(dev: &mut IntelVtdDevice, reg_offset: u16) -> u64 {
        let mut data = [0u8; 8];
        let result = dev.mmio_read(TEST_MMIO_BASE + reg_offset as u64, &mut data);
        assert!(matches!(result, IoResult::Ok));
        u64::from_le_bytes(data)
    }

    /// Helper to write a 64-bit register.
    fn write64(dev: &mut IntelVtdDevice, reg_offset: u16, value: u64) {
        let data = value.to_le_bytes();
        let result = dev.mmio_write(0, TEST_MMIO_BASE + reg_offset as u64, &data);
        assert!(matches!(result, IoResult::Ok));
    }

    #[test]
    fn test_ver_register() {
        let mut dev = create_test_device();
        let ver = read32(&mut dev, 0x000);
        let ver_reg = VersionReg::from(ver);
        assert_eq!(ver_reg.max(), 1);
        assert_eq!(ver_reg.min(), 0);
    }

    #[test]
    fn test_inspect_reports_latched_mode_not_pending_rtaddr() {
        let mut dev = create_test_device();
        let mode = |dev: &mut IntelVtdDevice| {
            inspect::inspect("translation_table_mode", dev)
                .results()
                .to_string()
        };
        assert_eq!(mode(&mut dev), "0");
        write64(&mut dev, 0x020, 0x1000 | (1 << 10));
        assert_eq!(mode(&mut dev), "0");
        write32(&mut dev, 0x018, 1 << 30);
        assert_eq!(mode(&mut dev), "1");
        write64(&mut dev, 0x020, 0x2000);
        assert_eq!(mode(&mut dev), "1");
        write32(&mut dev, 0x018, 1 << 30);
        assert_eq!(mode(&mut dev), "0");
    }

    #[test]
    fn test_cap_register() {
        let mut dev = create_test_device();
        let cap = read64(&mut dev, 0x008);
        let cap_reg = CapReg::from(cap);
        assert_eq!(cap_reg.mgaw(), 47); // 48-bit
        assert_eq!(cap_reg.sagaw(), 0x6); // 39-bit + 48-bit
        assert_eq!(cap_reg.nfr(), 0); // 1 fault record
        assert_eq!(cap_reg.fro(), 0x12); // 0x120
        assert_eq!(cap_reg.sllps(), 0x3); // 2MB + 1GB
        assert!(cap_reg.dwd());
        assert!(cap_reg.drd());
        assert!(!cap_reg.cm());
        assert_eq!(cap_reg.nd(), 6);
    }

    #[test]
    fn test_ecap_register() {
        let mut dev = create_test_device();
        let ecap = read64(&mut dev, 0x010);
        let ecap_reg = EcapReg::from(ecap);
        assert!(ecap_reg.c());
        assert!(ecap_reg.qi());
        assert!(ecap_reg.ir());
        assert!(ecap_reg.eim());
        assert_eq!(ecap_reg.iro(), 0x10); // 0x100
        assert_eq!(ecap_reg.mhmv(), 0xF);
        assert!(ecap_reg.smts());
        assert!(ecap_reg.ssts());
        assert!(ecap_reg.ssads());
        assert!(ecap_reg.smpwcs());
        assert!(ecap_reg.rps());
        assert!(!ecap_reg.flts());
        assert!(!ecap_reg.eafs());
        assert!(!ecap_reg.nest());
        assert!(!ecap_reg.pasid());
        assert!(!ecap_reg.dt());
        assert!(!ecap_reg.prs());
        assert!(!ecap_reg.srs());
        assert_eq!(ecap, 0x0003_6800_00f0_10db);
    }

    #[test]
    fn test_gcmd_read_returns_zero() {
        let mut dev = create_test_device();
        assert_eq!(read32(&mut dev, 0x018), 0);
    }

    #[test]
    fn test_gsts_initial() {
        let mut dev = create_test_device();
        let gsts = read32(&mut dev, 0x01C);
        assert_eq!(gsts, 0); // All disabled initially
    }

    #[test]
    fn test_srtp_and_te_enable() {
        let mut dev = create_test_device();

        // Write RTADDR.
        let root_table_addr = 0x1000_0000u64;
        write64(&mut dev, 0x020, root_table_addr);
        assert_eq!(read64(&mut dev, 0x020), root_table_addr);

        // GCMD: SRTP (bit 30).
        write32(&mut dev, 0x018, GcmdReg::new().with_srtp(true).into_bits());
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(gsts.rtps());

        // GCMD: TE (bit 31).
        write32(&mut dev, 0x018, GcmdReg::new().with_te(true).into_bits());
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(gsts.tes());
    }

    #[test]
    fn test_te_rejected_without_rtps() {
        let mut dev = create_test_device();

        // Try to enable TE without setting root table pointer.
        write32(&mut dev, 0x018, GcmdReg::new().with_te(true).into_bits());
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(!gsts.tes()); // Should be rejected
    }

    #[test]
    fn test_ire_rejected_without_irtps() {
        let mut dev = create_test_device();

        // Try to enable IRE without setting IRT pointer.
        write32(&mut dev, 0x018, GcmdReg::new().with_ire(true).into_bits());
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(!gsts.ires()); // Should be rejected
    }

    #[test]
    fn test_sirtp_and_ire_enable() {
        let mut dev = create_test_device();

        // Write IRTA.
        let irt_addr = 0x2000_0000u64;
        write64(&mut dev, 0x0B8, irt_addr);
        assert_eq!(read64(&mut dev, 0x0B8), irt_addr);

        // GCMD: SIRTP.
        write32(&mut dev, 0x018, GcmdReg::new().with_sirtp(true).into_bits());
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(gsts.irtps());

        // GCMD: IRE.
        write32(&mut dev, 0x018, GcmdReg::new().with_ire(true).into_bits());
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(gsts.ires());
    }

    #[test]
    fn test_wbf() {
        let mut dev = create_test_device();

        // GCMD: WBF (bit 27).
        write32(&mut dev, 0x018, GcmdReg::new().with_wbf(true).into_bits());
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(gsts.wbfs());
    }

    #[test]
    fn test_qie_enable_disable() {
        for (te, ire) in [(true, true), (true, false), (false, true), (false, false)] {
            let gm = GuestMemory::allocate(0x4000);
            let (mut dev, _) = IntelVtdDevice::new(
                gm.clone(),
                IntelVtdConfig {
                    mmio_base: TEST_MMIO_BASE,
                },
                Arc::new(TestSignalMsi),
            );
            write64(&mut dev, 0x090, 0x1000);
            let enabled = GcmdReg::new().with_qie(true).with_te(te).with_ire(ire);
            write32(
                &mut dev,
                0x018,
                enabled.with_srtp(true).with_sirtp(true).into_bits(),
            );
            assert!(GstsReg::from(read32(&mut dev, 0x01C)).qies());

            let wait = spec::invalidation::InvalidationDescriptor {
                dw0: DescriptorType::INVALIDATION_WAIT.0 as u32,
                dw1: 0,
                dw2: 0,
                dw3: 0,
            };
            gm.write_at(0x1000, wait.as_bytes()).unwrap();
            write64(&mut dev, 0x088, IqtReg::new().with_qt(1).into_bits());
            assert_eq!(IqhReg::from(read64(&mut dev, 0x080)).head_offset(), 16);
            write32(&mut dev, 0x018, enabled.with_qie(false).into_bits());
            let gsts = GstsReg::from(read32(&mut dev, 0x01C));
            assert!(!gsts.qies(), "QI disable rejected with TE={te}, IRE={ire}");
            assert_eq!(gsts.tes(), te);
            assert_eq!(gsts.ires(), ire);
            assert_eq!(read64(&mut dev, 0x080), 0);
        }
    }

    #[test]
    fn test_qie_disable_requires_quiescent_queue() {
        let gm = GuestMemory::allocate(0x4000);
        let (mut dev, _) = IntelVtdDevice::new(
            gm.clone(),
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            Arc::new(TestSignalMsi),
        );
        write64(&mut dev, 0x090, 0x1000);
        let enabled = GcmdReg::new().with_qie(true).into_bits();
        write32(&mut dev, 0x018, enabled);
        write32(&mut dev, 0x018, 0);
        assert!(GstsReg::from(read32(&mut dev, 0x01C)).qies());

        for (index, kind) in [
            DescriptorType::INVALIDATION_WAIT,
            DescriptorType::IOTLB_INVALIDATE,
            DescriptorType::INVALIDATION_WAIT,
        ]
        .into_iter()
        .enumerate()
        {
            let descriptor = spec::invalidation::InvalidationDescriptor {
                dw0: kind.0 as u32
                    | if kind == DescriptorType::IOTLB_INVALIDATE {
                        1 << 4
                    } else {
                        0
                    },
                dw1: 0,
                dw2: 0,
                dw3: 0,
            };
            gm.write_at(0x1000 + index as u64 * 16, descriptor.as_bytes())
                .unwrap();
        }
        write64(&mut dev, 0x088, IqtReg::new().with_qt(2).into_bits());
        assert_eq!(IqhReg::from(read64(&mut dev, 0x080)).head_offset(), 32);
        assert!(!FstsReg::from(read32(&mut dev, 0x034)).iqe());
        write32(&mut dev, 0x018, 0);
        assert!(GstsReg::from(read32(&mut dev, 0x01C)).qies());

        write64(&mut dev, 0x088, IqtReg::new().with_qt(3).into_bits());
        for (head, iqe) in [(2, false), (3, true)] {
            {
                let mut state = dev.shared.state.write();
                state.iqh = IqhReg::new().with_qh(head);
                state.fsts.set_iqe(iqe);
            }
            write32(&mut dev, 0x018, 0);
            assert!(GstsReg::from(read32(&mut dev, 0x01C)).qies());
        }
        {
            let mut state = dev.shared.state.write();
            state.fsts.set_iqe(false);
        }
        write32(&mut dev, 0x018, 0);
        assert!(!GstsReg::from(read32(&mut dev, 0x01C)).qies());
        assert_eq!(read64(&mut dev, 0x080), 0);

        // Empty the queue before enabling so replay or a queue error cannot
        // mask a failure to reset completion tracking.
        write64(&mut dev, 0x088, 0);
        write32(&mut dev, 0x018, enabled);
        assert_eq!(read64(&mut dev, 0x080), 0);
        assert_eq!(read64(&mut dev, 0x088), 0);
        assert!(!FstsReg::from(read32(&mut dev, 0x034)).iqe());
        write32(&mut dev, 0x018, 0);
        assert!(GstsReg::from(read32(&mut dev, 0x01C)).qies());
        assert!(!FstsReg::from(read32(&mut dev, 0x034)).iqe());
    }

    #[test]
    fn test_ccmd_register_invalidation() {
        let mut dev = create_test_device();

        // Write CCMD with ICC=1, CIRG=01 (global).
        let ccmd = CcmdReg::new().with_icc(true).with_cirg(1);
        write64(&mut dev, 0x028, ccmd.into_bits());

        // Read back — ICC should be cleared, CAIG should equal CIRG.
        let result = CcmdReg::from(read64(&mut dev, 0x028));
        assert!(!result.icc());
        assert_eq!(result.caig(), 1);
    }

    #[test]
    fn test_fsts_rw1c() {
        let mut dev = create_test_device();

        // Manually set fault status bits via shared state.
        {
            let mut state = dev.shared.state.write();
            state.fsts = FstsReg::new().with_pfo(true).with_iqe(true);
        }

        let fsts = FstsReg::from(read32(&mut dev, 0x034));
        assert!(fsts.pfo());
        assert!(fsts.iqe());

        // Clear PFO by writing 1.
        write32(&mut dev, 0x034, FstsReg::new().with_pfo(true).into_bits());
        let fsts = FstsReg::from(read32(&mut dev, 0x034));
        assert!(!fsts.pfo());
        assert!(fsts.iqe()); // IQE should still be set
    }

    #[test]
    fn test_ppf_dynamic_computation() {
        let mut dev = create_test_device();

        // Initially PPF should be 0.
        let fsts = FstsReg::from(read32(&mut dev, 0x034));
        assert!(!fsts.ppf());

        // Set FRCD[0].F (bit 63 of frcd_hi).
        {
            let mut state = dev.shared.state.write();
            state.frcd_hi = FrcdHi::new().with_f(true);
        }

        // Now PPF should be 1.
        let fsts = FstsReg::from(read32(&mut dev, 0x034));
        assert!(fsts.ppf());

        // Clear F bit via RW1C on FRCD_HI.
        write64(&mut dev, Reg::FRCD_DW2.0, 1u64 << 63);

        // PPF should be 0 again.
        let fsts = FstsReg::from(read32(&mut dev, 0x034));
        assert!(!fsts.ppf());
    }

    #[test]
    fn test_ics_rw1c() {
        let mut dev = create_test_device();

        // Set IWC.
        {
            let mut state = dev.shared.state.write();
            state.ics = IcsReg::new().with_iwc(true);
        }

        let ics = IcsReg::from(read32(&mut dev, 0x09C));
        assert!(ics.iwc());

        // Clear IWC.
        write32(&mut dev, 0x09C, IcsReg::new().with_iwc(true).into_bits());
        let ics = IcsReg::from(read32(&mut dev, 0x09C));
        assert!(!ics.iwc());
    }

    #[test]
    fn test_iqa_write_guard() {
        let mut dev = create_test_device();

        // Write IQA before QIE is enabled — should succeed.
        write64(&mut dev, 0x090, 0x5000_0000u64);
        assert_eq!(read64(&mut dev, 0x090), 0x5000_0000u64);

        // Enable QIE.
        write32(&mut dev, 0x018, GcmdReg::new().with_qie(true).into_bits());

        // Write IQA while QIE=1 — should be ignored.
        write64(&mut dev, 0x090, 0x6000_0000u64);
        assert_eq!(read64(&mut dev, 0x090), 0x5000_0000u64);
    }

    #[test]
    fn test_irta_write_guard() {
        let mut dev = create_test_device();

        // Write IRTA before IRE is enabled — should succeed.
        write64(&mut dev, 0x0B8, 0x7000_0000u64);
        assert_eq!(read64(&mut dev, 0x0B8), 0x7000_0000u64);

        // Enable IRE (need SIRTP first).
        write32(&mut dev, 0x018, GcmdReg::new().with_sirtp(true).into_bits());
        write32(&mut dev, 0x018, GcmdReg::new().with_ire(true).into_bits());

        // Write IRTA while IRE=1 — should be ignored.
        write64(&mut dev, 0x0B8, 0x8000_0000u64);
        assert_eq!(read64(&mut dev, 0x0B8), 0x7000_0000u64);
    }

    #[test]
    fn test_unmapped_offset_returns_zero() {
        let mut dev = create_test_device();
        // Read an offset that doesn't correspond to any register.
        assert_eq!(read32(&mut dev, 0x050), 0);
        assert_eq!(read64(&mut dev, 0x060), 0);
    }

    #[test]
    fn test_unsupported_access_size() {
        let mut dev = create_test_device();
        let mut data = [0u8; 2];
        let result = dev.mmio_read(TEST_MMIO_BASE, &mut data);
        assert!(matches!(result, IoResult::Err(IoError::InvalidAccessSize)));
    }

    #[test]
    fn test_32bit_access_to_64bit_register() {
        let mut dev = create_test_device();

        // CAP is 64-bit at offset 0x008.
        let cap_lo = read32(&mut dev, 0x008);
        let cap_hi = read32(&mut dev, 0x00C);
        let cap_full = read64(&mut dev, 0x008);

        assert_eq!(cap_full as u32, cap_lo);
        assert_eq!((cap_full >> 32) as u32, cap_hi);
    }

    #[test]
    fn test_iotlb_register_invalidation() {
        let mut dev = create_test_device();

        // Write IOTLB_REG with IVT=1, IIRG=01 (global).
        let iotlb_val = IotlbReg::new().with_ivt(true).with_iirg(1).into_bits();
        write64(&mut dev, Reg::IOTLB.0, iotlb_val);

        // Read back — IVT should be cleared, IAIG should match IIRG.
        let result = IotlbReg::from(read64(&mut dev, Reg::IOTLB.0));
        assert!(!result.ivt()); // IVT cleared
        assert_eq!(result.iaig(), 1); // IAIG = IIRG = 01
    }

    #[test]
    fn test_cfi_toggle() {
        let mut dev = create_test_device();

        // Enable CFI.
        write32(&mut dev, 0x018, GcmdReg::new().with_cfi(true).into_bits());
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(gsts.cfis());

        // Disable CFI.
        write32(&mut dev, 0x018, GcmdReg::new().with_cfi(false).into_bits());
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(!gsts.cfis());
    }

    #[test]
    fn test_frcd_hi_rw1c() {
        let mut dev = create_test_device();

        // Set F bit (bit 63) in FRCD_HI.
        {
            let mut state = dev.shared.state.write();
            state.frcd_hi = FrcdHi::new().with_f(true);
        }

        // Verify it reads back.
        let frcd_hi = read64(&mut dev, Reg::FRCD_DW2.0);
        assert_eq!((frcd_hi >> 63) & 1, 1);

        // Clear F via RW1C.
        write64(&mut dev, Reg::FRCD_DW2.0, 1u64 << 63);
        let frcd_hi = read64(&mut dev, Reg::FRCD_DW2.0);
        assert_eq!((frcd_hi >> 63) & 1, 0);
    }

    // =========================================================================
    // Translation tests (1E)
    // =========================================================================

    use spec::pte::SlPte;
    use spec::root_context::AddressWidth;
    use spec::root_context::ContextEntry;
    use spec::root_context::ContextEntryHi;
    use spec::root_context::ContextEntryLo;
    use spec::root_context::RootEntry;
    use spec::root_context::RootEntryLo;
    use zerocopy::IntoBytes;

    const ROOT_TABLE_ADDR: u64 = 0x10_0000; // 1 MiB
    const CONTEXT_TABLE_ADDR: u64 = 0x11_0000;
    const PAGE_TABLE_L4_ADDR: u64 = 0x12_0000;
    const PAGE_TABLE_L3_ADDR: u64 = 0x13_0000;
    const PAGE_TABLE_L2_ADDR: u64 = 0x14_0000;
    const PAGE_TABLE_L1_ADDR: u64 = 0x15_0000;
    const TARGET_GPA: u64 = 0x20_0000; // Where IOVA 0 maps to

    /// Create a device with guest memory and pre-populate page tables
    /// for a 4-level walk mapping IOVA 0 → TARGET_GPA.
    fn create_test_device_with_translation() -> (IntelVtdDevice, Arc<VtdSharedState>) {
        // 4 MiB of guest memory.
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);

        // Set up root entry: bus 0 → CONTEXT_TABLE_ADDR.
        let root_entry = RootEntry {
            lo: RootEntryLo::new()
                .with_p(true)
                .with_ctp(CONTEXT_TABLE_ADDR >> 12),
            hi: 0,
        };
        gm.write_at(ROOT_TABLE_ADDR, root_entry.as_bytes()).unwrap();

        // Set up context entry: devfn 0 → page table at L4, AW=2 (48-bit/4-level).
        let context_entry = ContextEntry {
            lo: ContextEntryLo::new()
                .with_p(true)
                .with_tt(TranslationType::UNTRANSLATED_ONLY.0)
                .with_ssptptr(PAGE_TABLE_L4_ADDR >> 12),
            hi: ContextEntryHi::new()
                .with_aw(AddressWidth::AW_48BIT.0)
                .with_did(1), // 48-bit / 4-level
        };
        gm.write_at(CONTEXT_TABLE_ADDR, context_entry.as_bytes())
            .unwrap();

        // Build 4-level page tables: L4 → L3 → L2 → L1 → TARGET_GPA.
        // Level 4 entry 0 → L3
        let pte_l4 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(PAGE_TABLE_L3_ADDR >> 12);
        gm.write_at(PAGE_TABLE_L4_ADDR, pte_l4.into_bits().as_bytes())
            .unwrap();

        // Level 3 entry 0 → L2
        let pte_l3 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(PAGE_TABLE_L2_ADDR >> 12);
        gm.write_at(PAGE_TABLE_L3_ADDR, pte_l3.into_bits().as_bytes())
            .unwrap();

        // Level 2 entry 0 → L1
        let pte_l2 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(PAGE_TABLE_L1_ADDR >> 12);
        gm.write_at(PAGE_TABLE_L2_ADDR, pte_l2.into_bits().as_bytes())
            .unwrap();

        // Level 1 entry 0 → TARGET_GPA (4KB page)
        let pte_l1 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(TARGET_GPA >> 12);
        gm.write_at(PAGE_TABLE_L1_ADDR, pte_l1.into_bits().as_bytes())
            .unwrap();

        let (dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        // Enable translation: set root table, SRTP, TE.
        {
            let mut state = shared.state.write();
            state.rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.latched_rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.gsts = GstsReg::new().with_rtps(true).with_tes(true);
        }

        (dev, shared)
    }

    #[test]
    fn test_translate_4level_4kb() {
        let (_dev, shared) = create_test_device_with_translation();
        let state = shared.state.read();
        let gpa = shared
            .translate_locked(&state, 0, 0, 0x0000, false, EcapReg::from(ECAP_VALUE))
            .unwrap();
        assert_eq!(gpa, TARGET_GPA);
    }

    #[test]
    fn test_translate_4level_4kb_with_offset() {
        let (_dev, shared) = create_test_device_with_translation();
        let state = shared.state.read();
        // IOVA 0x123 → TARGET_GPA + 0x123
        let gpa = shared
            .translate_locked(&state, 0, 0, 0x0123, false, EcapReg::from(ECAP_VALUE))
            .unwrap();
        assert_eq!(gpa, TARGET_GPA + 0x123);
    }

    #[test]
    fn test_translate_disabled_is_identity() {
        let (_dev, shared) = create_test_device_with_translation();
        // Disable translation.
        {
            let mut state = shared.state.write();
            state.gsts = GstsReg::new().with_rtps(true);
        }
        let state = shared.state.read();
        let gpa = shared
            .translate_locked(&state, 0, 0, 0xDEAD_BEEF, false, EcapReg::from(ECAP_VALUE))
            .unwrap();
        assert_eq!(gpa, 0xDEAD_BEEF);
    }

    #[test]
    fn test_translate_3level() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);

        // Set up root entry and context entry with AW=001 (39-bit/3-level).
        let root_entry = RootEntry {
            lo: RootEntryLo::new()
                .with_p(true)
                .with_ctp(CONTEXT_TABLE_ADDR >> 12),
            hi: 0,
        };
        gm.write_at(ROOT_TABLE_ADDR, root_entry.as_bytes()).unwrap();

        let context_entry = ContextEntry {
            lo: ContextEntryLo::new()
                .with_p(true)
                .with_tt(TranslationType::UNTRANSLATED_ONLY.0)
                .with_ssptptr(PAGE_TABLE_L3_ADDR >> 12),
            hi: ContextEntryHi::new()
                .with_aw(AddressWidth::AW_39BIT.0)
                .with_did(1), // 39-bit / 3-level
        };
        gm.write_at(CONTEXT_TABLE_ADDR, context_entry.as_bytes())
            .unwrap();

        // 3-level walk: L3 → L2 → L1 → TARGET_GPA.
        let pte_l3 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(PAGE_TABLE_L2_ADDR >> 12);
        gm.write_at(PAGE_TABLE_L3_ADDR, pte_l3.into_bits().as_bytes())
            .unwrap();

        let pte_l2 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(PAGE_TABLE_L1_ADDR >> 12);
        gm.write_at(PAGE_TABLE_L2_ADDR, pte_l2.into_bits().as_bytes())
            .unwrap();

        let pte_l1 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(TARGET_GPA >> 12);
        gm.write_at(PAGE_TABLE_L1_ADDR, pte_l1.into_bits().as_bytes())
            .unwrap();

        let (_dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );
        {
            let mut state = shared.state.write();
            state.rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.latched_rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.gsts = GstsReg::new().with_rtps(true).with_tes(true);
        }

        let state = shared.state.read();
        let gpa = shared
            .translate_locked(&state, 0, 0, 0x0000, false, EcapReg::from(ECAP_VALUE))
            .unwrap();
        assert_eq!(gpa, TARGET_GPA);
    }

    #[test]
    fn test_translate_2mb_large_page() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);

        let root_entry = RootEntry {
            lo: RootEntryLo::new()
                .with_p(true)
                .with_ctp(CONTEXT_TABLE_ADDR >> 12),
            hi: 0,
        };
        gm.write_at(ROOT_TABLE_ADDR, root_entry.as_bytes()).unwrap();

        let context_entry = ContextEntry {
            lo: ContextEntryLo::new()
                .with_p(true)
                .with_tt(TranslationType::UNTRANSLATED_ONLY.0)
                .with_ssptptr(PAGE_TABLE_L4_ADDR >> 12),
            hi: ContextEntryHi::new()
                .with_aw(AddressWidth::AW_48BIT.0)
                .with_did(1),
        };
        gm.write_at(CONTEXT_TABLE_ADDR, context_entry.as_bytes())
            .unwrap();

        // L4 → L3 → L2 (PS=1, 2MB page)
        let pte_l4 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(PAGE_TABLE_L3_ADDR >> 12);
        gm.write_at(PAGE_TABLE_L4_ADDR, pte_l4.into_bits().as_bytes())
            .unwrap();

        let pte_l3 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(PAGE_TABLE_L2_ADDR >> 12);
        gm.write_at(PAGE_TABLE_L3_ADDR, pte_l3.into_bits().as_bytes())
            .unwrap();

        // 2MB page at 0x200000
        let pte_l2 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_ps(true)
            .with_address(0x20_0000 >> 12); // Base GPA = 0x200000
        gm.write_at(PAGE_TABLE_L2_ADDR, pte_l2.into_bits().as_bytes())
            .unwrap();

        let (_dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );
        {
            let mut state = shared.state.write();
            state.rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.latched_rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.gsts = GstsReg::new().with_rtps(true).with_tes(true);
        }

        let state = shared.state.read();
        // IOVA 0x1234 within the 2MB page → GPA 0x201234.
        let gpa = shared
            .translate_locked(&state, 0, 0, 0x1234, false, EcapReg::from(ECAP_VALUE))
            .unwrap();
        assert_eq!(gpa, 0x20_1234);
    }

    #[test]
    fn test_translate_passthrough() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);

        let root_entry = RootEntry {
            lo: RootEntryLo::new()
                .with_p(true)
                .with_ctp(CONTEXT_TABLE_ADDR >> 12),
            hi: 0,
        };
        gm.write_at(ROOT_TABLE_ADDR, root_entry.as_bytes()).unwrap();

        // Context entry with TT=10 (pass-through).
        let context_entry = ContextEntry {
            lo: ContextEntryLo::new()
                .with_p(true)
                .with_tt(TranslationType::PASS_THROUGH.0)
                .with_ssptptr(0),
            hi: ContextEntryHi::new()
                .with_aw(AddressWidth::AW_48BIT.0)
                .with_did(1),
        };
        gm.write_at(CONTEXT_TABLE_ADDR, context_entry.as_bytes())
            .unwrap();

        let (_dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );
        {
            let mut state = shared.state.write();
            state.rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.latched_rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.gsts = GstsReg::new().with_rtps(true).with_tes(true);
        }

        let state = shared.state.read();
        let gpa = shared
            .translate_locked(&state, 0, 0, 0xABCD_0000, false, EcapReg::from(ECAP_VALUE))
            .unwrap();
        assert_eq!(gpa, 0xABCD_0000);
    }

    #[test]
    fn test_translate_root_not_present() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);

        // Root entry with P=0.
        let root_entry = RootEntry {
            lo: RootEntryLo::new().with_p(false),
            hi: 0,
        };
        gm.write_at(ROOT_TABLE_ADDR, root_entry.as_bytes()).unwrap();

        let (_dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );
        {
            let mut state = shared.state.write();
            state.rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.latched_rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.gsts = GstsReg::new().with_rtps(true).with_tes(true);
        }

        let state = shared.state.read();
        let err = shared
            .translate_locked(&state, 0, 0, 0x1000, false, EcapReg::from(ECAP_VALUE))
            .unwrap_err();
        assert!(matches!(err, VtdFault::RootNotPresent { .. }));
    }

    #[test]
    fn test_translate_context_not_present() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);

        let root_entry = RootEntry {
            lo: RootEntryLo::new()
                .with_p(true)
                .with_ctp(CONTEXT_TABLE_ADDR >> 12),
            hi: 0,
        };
        gm.write_at(ROOT_TABLE_ADDR, root_entry.as_bytes()).unwrap();

        // Context entry with P=0.
        let context_entry = ContextEntry {
            lo: ContextEntryLo::new().with_p(false),
            hi: ContextEntryHi::new(),
        };
        gm.write_at(CONTEXT_TABLE_ADDR, context_entry.as_bytes())
            .unwrap();

        let (_dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );
        {
            let mut state = shared.state.write();
            state.rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.latched_rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.gsts = GstsReg::new().with_rtps(true).with_tes(true);
        }

        let state = shared.state.read();
        let err = shared
            .translate_locked(&state, 0, 0, 0x1000, false, EcapReg::from(ECAP_VALUE))
            .unwrap_err();
        assert!(matches!(err, VtdFault::ContextNotPresent { .. }));
    }

    #[test]
    fn test_translate_pte_not_present() {
        let (_dev, shared) = create_test_device_with_translation();

        // Write a non-present PTE at L1 entry 1 (IOVA 0x1000).
        let pte = SlPte::new(); // R=W=0
        shared
            .guest_memory
            .write_at(PAGE_TABLE_L1_ADDR + 8, pte.into_bits().as_bytes())
            .unwrap();

        let state = shared.state.read();
        let err = shared
            .translate_locked(&state, 0, 0, 0x1000, false, EcapReg::from(ECAP_VALUE))
            .unwrap_err();
        // Non-present PTE (R=W=0) on a read → AccessDenied with write=false (fault 0x06).
        assert!(matches!(err, VtdFault::AccessDenied { write: false, .. }));
    }

    #[test]
    fn test_translate_write_to_readonly() {
        let (_dev, shared) = create_test_device_with_translation();

        // Write a read-only PTE at L1 entry 0 (R=1, W=0).
        let pte = SlPte::new().with_r(true).with_w(false);
        shared
            .guest_memory
            .write_at(PAGE_TABLE_L1_ADDR, pte.into_bits().as_bytes())
            .unwrap();

        let state = shared.state.read();
        // Read should succeed.
        let gpa = shared
            .translate_locked(&state, 0, 0, 0x0000, false, EcapReg::from(ECAP_VALUE))
            .unwrap();
        assert_eq!(gpa, 0); // PTE address field is 0
        // Write should fail.
        let err = shared
            .translate_locked(&state, 0, 0, 0x0000, true, EcapReg::from(ECAP_VALUE))
            .unwrap_err();
        assert!(matches!(err, VtdFault::AccessDenied { write: true, .. }));
    }

    #[test]
    fn test_translate_pde_permission_restricts() {
        let (_dev, shared) = create_test_device_with_translation();

        // Make L2 entry 0 read-only (R=1, W=0), L1 entry 0 has W=1.
        // AND-accumulation means write should fail.
        let pte_l2 = SlPte::new()
            .with_r(true)
            .with_w(false) // No write at L2
            .with_address(PAGE_TABLE_L1_ADDR >> 12);
        shared
            .guest_memory
            .write_at(PAGE_TABLE_L2_ADDR, pte_l2.into_bits().as_bytes())
            .unwrap();

        let state = shared.state.read();
        let err = shared
            .translate_locked(&state, 0, 0, 0x0000, true, EcapReg::from(ECAP_VALUE))
            .unwrap_err();
        assert!(matches!(err, VtdFault::AccessDenied { write: true, .. }));
    }

    #[test]
    fn test_translate_fpd_suppresses_fault() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);

        let root_entry = RootEntry {
            lo: RootEntryLo::new()
                .with_p(true)
                .with_ctp(CONTEXT_TABLE_ADDR >> 12),
            hi: 0,
        };
        gm.write_at(ROOT_TABLE_ADDR, root_entry.as_bytes()).unwrap();

        // Context entry with FPD=1, pointing to a non-existent page table.
        let context_entry = ContextEntry {
            lo: ContextEntryLo::new()
                .with_p(true)
                .with_fpd(true)
                .with_tt(TranslationType::UNTRANSLATED_ONLY.0)
                .with_ssptptr(0x30_0000 >> 12), // Points to zeroed memory
            hi: ContextEntryHi::new()
                .with_aw(AddressWidth::AW_48BIT.0)
                .with_did(1),
        };
        gm.write_at(CONTEXT_TABLE_ADDR, context_entry.as_bytes())
            .unwrap();

        let (_dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );
        {
            let mut state = shared.state.write();
            state.rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.latched_rtaddr = RtaddrReg::from(ROOT_TABLE_ADDR);
            state.gsts = GstsReg::new().with_rtps(true).with_tes(true);
        }

        // Translation should fail (PTE not present in zeroed memory).
        let state = shared.state.read();
        let err = shared
            .translate_locked(&state, 0, 0, 0x0000, false, EcapReg::from(ECAP_VALUE))
            .unwrap_err();
        assert!(err.fpd()); // FPD should be true

        // Record the fault — it should be suppressed by FPD.
        drop(state);
        err.record(&shared, false); // read access

        // FRCD.F should NOT be set (fault suppressed).
        let state = shared.state.read();
        assert!(!state.frcd_hi.f());
    }

    // =========================================================================
    // Interrupt remapping tests (1F)
    // =========================================================================

    use spec::irte::Irte;
    use spec::irte::IrteHi;
    use spec::irte::IrteLo;

    const IRT_BASE_ADDR: u64 = 0x18_0000;

    #[test]
    fn test_extract_irte_index_no_shv() {
        // Handle = {addr[2], addr[19:5]}. SHV = addr[3] = 0.
        // addr = 0xFEE0_0010 (bit 4=1, remappable format, handle=0x0000).
        let index = VtdSharedState::extract_irte_index(0xFEE0_0010, 0);
        assert_eq!(index, 0);

        // addr[19:5] = 0x7 (handle[14:0] = 7), addr[2] = 0 (handle[15]=0).
        // addr = 0xFEE0_00F0 (bits 7:5 = 111).
        let addr = 0xFEE0_0010 | (0x7 << 5);
        let index = VtdSharedState::extract_irte_index(addr, 0);
        assert_eq!(index, 7);
    }

    #[test]
    fn test_extract_irte_index_with_shv() {
        // SHV = addr[3] = 1. handle = {addr[2], addr[19:5]}.
        // index = handle + data[15:0].
        let addr = 0xFEE0_0018 | (0x5 << 5); // handle=5, SHV=1
        let index = VtdSharedState::extract_irte_index(addr, 3);
        assert_eq!(index, 8); // 5 + 3
    }

    fn setup_ir_state(shared: &Arc<VtdSharedState>, eime: bool) {
        let mut state = shared.state.write();
        // Set up IRT: base at IRT_BASE_ADDR, size=0xF (65536 entries).
        state.irta = IrtaReg::new()
            .with_irta(IRT_BASE_ADDR >> 12)
            .with_s(0xF)
            .with_eime(eime);
        state.latched_irta = state.irta;
        // Enable IR.
        let mut gsts = state.gsts;
        gsts.set_ires(true);
        gsts.set_irtps(true);
        state.gsts = gsts;
    }

    struct CountingRoute {
        device_id: u16,
        retranslate_count: AtomicU32,
    }

    impl iommu_common::RetranslateInterrupts for CountingRoute {
        fn device_id(&self) -> u16 {
            self.device_id
        }

        fn retranslate(&self) {
            self.retranslate_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn test_remap_msi_basic() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);
        let (_dev, shared) = IntelVtdDevice::new(
            gm.clone(),
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        setup_ir_state(&shared, false);

        // Write IRTE at index 0: vector=0x42, DST xAPIC ID=3, fixed delivery.
        let irte = Irte {
            lo: IrteLo::new()
                .with_p(true)
                .with_vector(0x42)
                .with_dst(0x0300) // xAPIC: APIC ID in bits 15:8
                .with_dlm(0) // Fixed
                .with_dm(false), // Physical
            hi: IrteHi::new().with_svt(0), // No source validation
        };
        gm.write_at(IRT_BASE_ADDR, irte.as_bytes()).unwrap();

        // Remappable MSI: addr bit4=1, handle=0, SHV=0 → IRTE index 0.
        let addr = 0xFEE0_0010u64;
        let data = 0u32;
        let state = shared.state.read();
        let iommu_common::InterruptRemapOutcome::Remapped(interrupt) = shared
            .remap_msi_locked(
                &state,
                0x0000,
                MsiMessage {
                    address: addr,
                    data,
                },
            )
            .unwrap()
        else {
            panic!("expected remapping");
        };
        assert_eq!(interrupt.destination, 3);
        assert_eq!(interrupt.vector, 0x42);
    }

    #[test]
    fn test_remap_msi_x2apic_destination() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);
        let (_dev, shared) = IntelVtdDevice::new(
            gm.clone(),
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        // Enable IR with EIME=1 (x2APIC mode).
        setup_ir_state(&shared, true);

        for apic_id in [0xff, 0x100, 0x7fff, 0x8000, 0x1234_5678, u32::MAX] {
            for logical in [false, true] {
                let irte = Irte {
                    lo: IrteLo::new()
                        .with_p(true)
                        .with_vector(0x50)
                        .with_dst(apic_id)
                        .with_dlm(0)
                        .with_dm(logical),
                    hi: IrteHi::new().with_svt(0),
                };
                gm.write_at(IRT_BASE_ADDR, irte.as_bytes()).unwrap();

                let addr = 0xFEE0_0010u64;
                let state = shared.state.read();
                let request = shared
                    .remap_msi_locked(
                        &state,
                        0x0000,
                        MsiMessage {
                            address: addr,
                            data: 0,
                        },
                    )
                    .unwrap();
                let iommu_common::InterruptRemapOutcome::Remapped(interrupt) = request else {
                    panic!("remapped interrupt must not be re-encoded as an MSI");
                };
                assert_eq!(interrupt.destination, apic_id);
                assert_eq!(interrupt.logical, logical);
                assert_eq!(interrupt.vector, 0x50);
            }
        }
    }

    #[test]
    fn test_remap_msi_ir_disabled_passthrough() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);
        let (_dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );
        // IR not enabled — pass through.
        let state = shared.state.read();
        let request = shared
            .remap_msi_locked(
                &state,
                0,
                MsiMessage {
                    address: 0xFEE0_1234,
                    data: 0x42,
                },
            )
            .unwrap();
        assert_eq!(request, iommu_common::InterruptRemapOutcome::PassThrough);
    }

    #[test]
    fn test_interrupt_remapper_transitions_from_passthrough_to_remap() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);
        let (_dev, shared) = IntelVtdDevice::new(
            gm.clone(),
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        let compat_addr = 0xFEE0_0000u64;
        assert_eq!(
            iommu_common::InterruptRemapper::remap_msi(
                &*shared,
                0x00A0,
                MsiMessage {
                    address: compat_addr,
                    data: 0x31,
                },
            ),
            Some(iommu_common::InterruptRemapOutcome::PassThrough)
        );

        setup_ir_state(&shared, false);
        let irte = Irte {
            lo: IrteLo::new()
                .with_p(true)
                .with_vector(0x45)
                .with_dst(0x0200)
                .with_dlm(0)
                .with_dm(false),
            hi: IrteHi::new().with_svt(0b01).with_sq(0).with_sid(0x00A0),
        };
        gm.write_at(IRT_BASE_ADDR, irte.as_bytes()).unwrap();

        let request = iommu_common::InterruptRemapper::resolve_msi(
            &*shared,
            0x00A0,
            MsiMessage {
                address: 0xFEE0_0010,
                data: 0,
            },
        )
        .unwrap();
        assert_eq!(request.destination, 2);
        assert_eq!(request.vector, 0x45);
    }

    #[test]
    fn test_remap_msi_irte_not_present() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);
        let (_dev, shared) = IntelVtdDevice::new(
            gm.clone(),
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        setup_ir_state(&shared, false);

        // IRTE at index 0 is all zeros (P=0).
        let addr = 0xFEE0_0010u64;
        let state = shared.state.read();
        let err = shared
            .remap_msi_locked(
                &state,
                0x0000,
                MsiMessage {
                    address: addr,
                    data: 0,
                },
            )
            .unwrap_err();
        assert!(matches!(err, VtdFault::IrteNotPresent { .. }));
    }

    #[test]
    fn test_remap_msi_posted_irte_rejected() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);
        let (_dev, shared) = IntelVtdDevice::new(
            gm.clone(),
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        setup_ir_state(&shared, false);

        let irte = Irte {
            lo: IrteLo::new().with_p(true).with_im(true).with_vector(0x40),
            hi: IrteHi::new().with_svt(0),
        };
        gm.write_at(IRT_BASE_ADDR, irte.as_bytes()).unwrap();

        let state = shared.state.read();
        let err = shared
            .remap_msi_locked(
                &state,
                0x0000,
                MsiMessage {
                    address: 0xFEE0_0010,
                    data: 0,
                },
            )
            .unwrap_err();
        assert!(matches!(err, VtdFault::IrteReservedField { .. }));
    }

    #[test]
    fn test_interrupt_entry_cache_invalidate_retranslates_routes() {
        const IQ_BASE: u64 = 0x20_0000;

        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);
        let (mut dev, shared) = IntelVtdDevice::new(
            gm.clone(),
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        let route = Arc::new(CountingRoute {
            device_id: 0x00A0,
            retranslate_count: AtomicU32::new(0),
        });
        let route_dyn: Arc<dyn iommu_common::RetranslateInterrupts> = route.clone();
        iommu_common::InterruptRemapper::register_route(&*shared, &route_dyn);

        let iqa = IqaReg::new().with_qs(0).with_iqa(IQ_BASE >> 12);
        write64(&mut dev, Reg::IQA.0, iqa.into_bits());
        write32(
            &mut dev,
            Reg::GCMD.0,
            GcmdReg::new().with_qie(true).into_bits(),
        );

        let desc = spec::invalidation::InvalidationDescriptor {
            dw0: DescriptorType::INTERRUPT_ENTRY_CACHE_INVALIDATE.0 as u32,
            dw1: 0,
            dw2: 0,
            dw3: 0,
        };
        gm.write_at(IQ_BASE, desc.as_bytes()).unwrap();

        write64(&mut dev, Reg::IQT.0, IqtReg::new().with_qt(1).into_bits());

        assert_eq!(route.retranslate_count.load(Ordering::SeqCst), 1);
        assert_eq!(IqhReg::from(read64(&mut dev, Reg::IQH.0)).head_offset(), 16);
    }

    #[test]
    fn test_remap_msi_compat_format_blocked() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);
        let (_dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        setup_ir_state(&shared, false);
        // CFIS=0 (default) → compat-format blocked.

        // Compatibility format: bit 4 = 0.
        let addr = 0xFEE0_0000u64; // bit 4 = 0
        let state = shared.state.read();
        let err = shared
            .remap_msi_locked(
                &state,
                0x0000,
                MsiMessage {
                    address: addr,
                    data: 0,
                },
            )
            .unwrap_err();
        assert!(matches!(err, VtdFault::CompatibilityFormatBlocked { .. }));
    }

    #[test]
    fn test_remap_msi_compat_format_passthrough_cfis() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);
        let (_dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        setup_ir_state(&shared, false);

        // Set CFIS=1 → pass-through for compat-format.
        {
            let mut state = shared.state.write();
            let mut gsts = state.gsts;
            gsts.set_cfis(true);
            state.gsts = gsts;
        }

        let addr = 0xFEE0_0000u64; // bit 4 = 0
        let state = shared.state.read();
        let request = shared
            .remap_msi_locked(
                &state,
                0x0000,
                MsiMessage {
                    address: addr,
                    data: 0x42,
                },
            )
            .unwrap();
        assert_eq!(request, iommu_common::InterruptRemapOutcome::PassThrough);
    }

    #[test]
    fn test_remap_msi_source_validation_verify_sid() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);
        let (_dev, shared) = IntelVtdDevice::new(
            gm.clone(),
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        setup_ir_state(&shared, false);

        // IRTE with SVT=01 (verify SID), SQ=00 (exact match), SID=0x0100.
        let irte = Irte {
            lo: IrteLo::new()
                .with_p(true)
                .with_vector(0x30)
                .with_dst(0x0100)
                .with_dlm(0)
                .with_dm(false),
            hi: IrteHi::new().with_svt(0b01).with_sq(0b00).with_sid(0x0100),
        };
        gm.write_at(IRT_BASE_ADDR, irte.as_bytes()).unwrap();

        let addr = 0xFEE0_0010u64;
        let state = shared.state.read();

        // Matching SID should succeed.
        assert!(
            shared
                .remap_msi_locked(
                    &state,
                    0x0100,
                    MsiMessage {
                        address: addr,
                        data: 0
                    }
                )
                .is_ok()
        );

        // Non-matching SID should fail.
        let err = shared
            .remap_msi_locked(
                &state,
                0x0200,
                MsiMessage {
                    address: addr,
                    data: 0,
                },
            )
            .unwrap_err();
        assert!(matches!(err, VtdFault::SourceValidationFailed { .. }));
    }

    #[test]
    fn test_record_fault() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);
        let (_dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        let fault = VtdFault::RootNotPresent {
            source_id: 0x0100,
            iova: 0x1000,
        };
        fault.record(&shared, false); // simulate a read fault

        let state = shared.state.read();
        let frcd_hi = state.frcd_hi;
        assert!(frcd_hi.f());
        assert_eq!(frcd_hi.sid(), 0x0100);
        assert_eq!(frcd_hi.fr(), FaultReason::ROOT_NOT_PRESENT.0);
        assert!(frcd_hi.t()); // T=1 for read

        let frcd_lo = state.frcd_lo;
        assert_eq!(frcd_lo.fault_address(), 0x1000);
    }

    #[test]
    fn test_frcd_raw_mmio_reason_position() {
        let mut dev = create_test_device();
        for reason in 0..=u8::MAX {
            for is_read in [false, true] {
                {
                    let mut state = dev.shared.state.write();
                    dev.shared.record_fault_locked(
                        &mut state,
                        0xabcd,
                        FaultReason(reason),
                        0x1234_5678_abcd,
                        is_read,
                        false,
                    );
                }
                // §11.4.7.6: FR is full-register bits 103:96, hence the
                // low byte of DWORD 3, not bits 23:16 of that DWORD.
                let dw3 = 0x8000_0000 | ((is_read as u32) << 30) | u32::from(reason);
                assert_eq!(read32(&mut dev, 0x120), 0x5678_a000);
                assert_eq!(read32(&mut dev, 0x124), 0x1234);
                assert_eq!(read32(&mut dev, 0x128), 0xabcd);
                assert_eq!(read32(&mut dev, 0x12c), dw3);
                assert_eq!(read64(&mut dev, 0x128), (u64::from(dw3) << 32) | 0xabcd);
                // RW1C clears F without changing the reason or request metadata.
                write32(&mut dev, 0x12c, 1 << 31);
                assert_eq!(read32(&mut dev, 0x12c), dw3 & !(1 << 31));
            }
        }
    }

    #[test]
    fn test_iqa_raw_mmio_layout() {
        let mut dev = create_test_device();
        for qs in 0..=7 {
            for dw in [0, 1] {
                let raw = 0x1234_5678_9000 | (dw << 11) | qs;
                write64(&mut dev, 0x090, raw);
                assert_eq!(read64(&mut dev, 0x090), raw);
                let state = dev.shared.state.read();
                assert_eq!(state.iqa.dw(), dw != 0);
                assert_eq!(state.iqa.qs(), qs as u8);
                assert_eq!(state.iqa.queue_size_bytes(), 4096 << qs);
            }
        }
    }

    #[test]
    fn test_record_fault_overflow() {
        let gm = GuestMemory::allocate(0x40_0000);
        let signal_msi = Arc::new(TestSignalMsi);
        let (_dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        // Record first fault.
        let fault1 = VtdFault::RootNotPresent {
            source_id: 0x0100,
            iova: 0x1000,
        };
        fault1.record(&shared, true); // write fault

        // Record second fault — should overflow.
        let fault2 = VtdFault::ContextNotPresent {
            source_id: 0x0200,
            iova: 0x2000,
            fpd: false,
        };
        fault2.record(&shared, false);

        let state = shared.state.read();
        // PFO should be set.
        let fsts = state.fsts;
        assert!(fsts.pfo());
        // FRCD should still have first fault.
        let frcd_hi = state.frcd_hi;
        assert_eq!(frcd_hi.sid(), 0x0100);
    }

    #[test]
    fn test_vtd_translator() {
        let (_dev, shared) = create_test_device_with_translation();
        let translator = shared.translator();

        // Test via IommuTranslator trait.
        let result = iommu_common::IommuTranslator::translate(
            &translator,
            0x0000, // RID: bus=0, devfn=0
            0x0000, // IOVA
            false,
            |gpa| gpa,
        )
        .unwrap();
        assert_eq!(result, TARGET_GPA);
    }

    #[test]
    fn test_vtd_signal_msi() {
        use std::sync::atomic::{AtomicU64, Ordering};

        struct RecordingMsi {
            last_destination: AtomicU64,
        }
        impl vmcore::apic::SignalApicInterrupt for RecordingMsi {
            fn signal_apic_interrupt(&self, interrupt: vmcore::apic::ApicInterrupt) {
                self.last_destination
                    .store(interrupt.destination.into(), Ordering::SeqCst);
            }
        }

        let gm = GuestMemory::allocate(0x40_0000);
        let inner_msi = Arc::new(RecordingMsi {
            last_destination: AtomicU64::new(0),
        });
        let signal_msi = Arc::new(TestSignalMsi);

        let (_dev, shared) = IntelVtdDevice::new(
            gm.clone(),
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        // No IR enabled → pass-through.
        let wrapper = shared.wrap_signal_msi(inner_msi.clone());
        wrapper.signal_msi(Some(0x0100), 0xFEE0_1234, 0x42);
        assert_eq!(inner_msi.last_destination.load(Ordering::SeqCst), 0x1101);
    }

    #[test]
    fn test_vtd_signal_msi_no_devid_dropped() {
        use std::sync::atomic::{AtomicU32, Ordering};

        struct CountingMsi {
            count: AtomicU32,
        }
        impl vmcore::apic::SignalApicInterrupt for CountingMsi {
            fn signal_apic_interrupt(&self, _interrupt: vmcore::apic::ApicInterrupt) {
                self.count.fetch_add(1, Ordering::SeqCst);
            }
        }

        let gm = GuestMemory::allocate(0x40_0000);
        let inner_msi = Arc::new(CountingMsi {
            count: AtomicU32::new(0),
        });
        let signal_msi = Arc::new(TestSignalMsi);

        let (_dev, shared) = IntelVtdDevice::new(
            gm,
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            signal_msi,
        );

        let wrapper = shared.wrap_signal_msi(inner_msi.clone());

        // devid=None should be silently dropped.
        wrapper.signal_msi(None, 0xFEE0_1234, 0x42);
        assert_eq!(inner_msi.count.load(Ordering::SeqCst), 0);
    }

    // =========================================================================
    // End-to-end integration test (1J.1)
    // =========================================================================
    //
    // This test constructs the full VT-d stack and programs it via MMIO,
    // mimicking a Linux `intel-iommu` driver init sequence.

    use spec::invalidation::InvalidationWaitDw0Dw1;
    use spec::invalidation::InvalidationWaitDw2Dw3;

    /// Guest memory layout for the end-to-end test.
    ///
    /// 8 MiB of guest memory. Addresses chosen to be well-separated.
    const E2E_MEM_SIZE: usize = 0x80_0000;
    const E2E_ROOT_TABLE: u64 = 0x10_0000; // 1 MiB
    const E2E_CONTEXT_TABLE: u64 = 0x11_0000; // 1 MiB + 64 KiB
    const E2E_PT_L4: u64 = 0x12_0000;
    const E2E_PT_L3: u64 = 0x13_0000;
    const E2E_PT_L2: u64 = 0x14_0000;
    const E2E_PT_L1: u64 = 0x15_0000;
    const E2E_TARGET_GPA: u64 = 0x20_0000; // 2 MiB — where IOVA 0 maps to
    const E2E_IQ_BASE: u64 = 0x30_0000; // Invalidation queue
    const E2E_IQ_STATUS: u64 = 0x31_0000; // Status write address for INVALIDATION_WAIT
    const E2E_IRT_BASE: u64 = 0x40_0000; // Interrupt remapping table
    /// Test device BDF: bus=1, dev=0, fn=0 → devfn=0x00, RID=0x0100.
    const E2E_TEST_BUS: u8 = 1;
    const E2E_TEST_DEVFN: u8 = 0x00;
    const E2E_TEST_RID: u16 = 0x0100;

    /// End-to-end test mimicking a Linux intel-iommu driver init sequence.
    ///
    /// Steps:
    ///  1. Read CAP/ECAP, verify capabilities.
    ///  2. Allocate root table, context tables, page tables in guest memory.
    ///  3. Write RTADDR with root table GPA.
    ///  4. Write GCMD with SRTP=1, verify RTPS in GSTS.
    ///  5. Register-based invalidation (CCMD, IOTLB) before QI.
    ///  6. Allocate invalidation queue, write IQA.
    ///  7. Write GCMD with QIE=1, verify QIES.
    ///  8. Program context entries for test devices.
    ///  9. Build 4-level page table mapping IOVA 0x0 → E2E_TARGET_GPA.
    /// 10. Write GCMD with TE=1, verify TES.
    /// 11. Submit invalidation queue descriptors (context + IOTLB + wait).
    /// 12. DMA read/write via VtdTranslator, verify translation.
    /// 13. Allocate IRT, program IRTE entries.
    /// 14. Write IRTA with IRT base, GCMD with SIRTP=1 then IRE=1.
    /// 15. MSI via VtdSignalMsi, verify remapping.
    /// 16. Access unmapped IOVA, verify fault recording.
    #[test]
    fn test_end_to_end_linux_init_sequence() {
        for (scalable, dw) in [(false, false), (false, true), (true, true)] {
            linux_init_sequence(scalable, dw);
        }
    }

    fn linux_init_sequence(scalable: bool, dw: bool) {
        use parking_lot::Mutex;
        use std::sync::atomic::{AtomicU32, Ordering};

        // -- Recording MSI sink to verify interrupt delivery --
        struct RecordingMsi {
            last: Mutex<Option<vmcore::apic::ApicInterrupt>>,
            count: AtomicU32,
        }
        impl RecordingMsi {
            fn new() -> Self {
                Self {
                    last: Mutex::new(None),
                    count: AtomicU32::new(0),
                }
            }
        }
        impl SignalMsi for RecordingMsi {
            fn signal_msi(&self, _devid: Option<u32>, address: u64, data: u32) {
                if let Some(interrupt) = (MsiMessage { address, data }).decode_x86() {
                    vmcore::apic::SignalApicInterrupt::signal_apic_interrupt(self, interrupt);
                }
            }
        }

        impl vmcore::apic::SignalApicInterrupt for RecordingMsi {
            fn signal_apic_interrupt(&self, request: vmcore::apic::ApicInterrupt) {
                *self.last.lock() = Some(request);
                self.count.fetch_add(1, Ordering::SeqCst);
            }
        }

        let gm = GuestMemory::allocate(E2E_MEM_SIZE);
        let iommu_msi = Arc::new(RecordingMsi::new());
        let (mut dev, shared) = IntelVtdDevice::new(
            gm.clone(),
            IntelVtdConfig {
                mmio_base: TEST_MMIO_BASE,
            },
            iommu_msi.clone(),
        );

        // =====================================================================
        // Step 1: Read and verify capabilities
        // =====================================================================
        let ver = read32(&mut dev, 0x000);
        assert_eq!(VersionReg::from(ver).max(), 1);
        assert_eq!(VersionReg::from(ver).min(), 0);

        let cap = read64(&mut dev, 0x008);
        let cap_reg = CapReg::from(cap);
        assert_eq!(cap_reg.mgaw(), 47); // 48-bit
        assert!(cap_reg.sagaw() & 0x4 != 0); // 48-bit/4-level supported
        assert!(cap_reg.sagaw() & 0x2 != 0); // 39-bit/3-level supported
        assert_eq!(cap_reg.nfr(), 0); // 1 fault record

        let ecap = read64(&mut dev, 0x010);
        assert_eq!(ecap, 0x0003_6800_00f0_10db);
        let ecap_reg = EcapReg::from(ecap);
        assert!(ecap_reg.qi()); // Queued invalidation
        assert!(ecap_reg.ir()); // Interrupt remapping
        assert!(ecap_reg.eim()); // x2APIC
        assert!(ecap_reg.c()); // Page-walk coherency

        // Initial GSTS should be all zeros.
        assert_eq!(read32(&mut dev, 0x01C), 0);

        // =====================================================================
        // Step 2–4: Set root table pointer
        // =====================================================================

        // Write root table, context table entries, and page tables into guest
        // memory for bus 1, devfn 0.

        // Root table entry for bus 1 → context table.
        let root_entry = RootEntry {
            lo: RootEntryLo::new()
                .with_p(true)
                .with_ctp(E2E_CONTEXT_TABLE >> 12),
            hi: 0,
        };
        gm.write_at(
            E2E_ROOT_TABLE + (E2E_TEST_BUS as u64) * 16,
            root_entry.as_bytes(),
        )
        .unwrap();

        // Context entry for devfn 0 → 4-level page table.
        let context_entry = ContextEntry {
            lo: ContextEntryLo::new()
                .with_p(true)
                .with_tt(TranslationType::UNTRANSLATED_ONLY.0)
                .with_ssptptr(E2E_PT_L4 >> 12),
            hi: ContextEntryHi::new()
                .with_aw(AddressWidth::AW_48BIT.0)
                .with_did(1), // 48-bit/4-level
        };
        gm.write_at(
            E2E_CONTEXT_TABLE + (E2E_TEST_DEVFN as u64) * 16,
            context_entry.as_bytes(),
        )
        .unwrap();
        if scalable {
            // RID_PASID=65 resolves directory entry 1 and PASID-table entry 1.
            let directory = 0x16_0000u64;
            let pasid_table = 0x17_0000u64;
            for (address, words) in [
                (E2E_CONTEXT_TABLE, vec![directory | 1, 65, 0, 0]),
                (directory + 8, vec![pasid_table | 1]),
                (
                    pasid_table + 64,
                    vec![
                        E2E_PT_L4 | 1 | (2 << 2) | (2 << 6) | (1 << 9),
                        1 | (1 << 23),
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                ),
            ] {
                for (index, word) in words.into_iter().enumerate() {
                    gm.write_at(address + index as u64 * 8, &word.to_le_bytes())
                        .unwrap();
                }
            }
        }

        // Build 4-level page tables: L4 → L3 → L2 → L1 → TARGET_GPA.
        let pte_l4 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(E2E_PT_L3 >> 12);
        gm.write_at(E2E_PT_L4, pte_l4.into_bits().as_bytes())
            .unwrap();

        let pte_l3 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(E2E_PT_L2 >> 12);
        gm.write_at(E2E_PT_L3, pte_l3.into_bits().as_bytes())
            .unwrap();

        let pte_l2 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(E2E_PT_L1 >> 12);
        gm.write_at(E2E_PT_L2, pte_l2.into_bits().as_bytes())
            .unwrap();

        let pte_l1 = SlPte::new()
            .with_r(true)
            .with_w(true)
            .with_address(E2E_TARGET_GPA >> 12);
        gm.write_at(E2E_PT_L1, pte_l1.into_bits().as_bytes())
            .unwrap();

        // Write RTADDR register.
        let rtaddr = E2E_ROOT_TABLE | (u64::from(scalable) << 10);
        write64(&mut dev, 0x020, rtaddr);
        assert_eq!(read64(&mut dev, 0x020), rtaddr);

        // GCMD: SRTP (set root table pointer).
        write32(&mut dev, 0x018, GcmdReg::new().with_srtp(true).into_bits());
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(gsts.rtps(), "RTPS must be set after SRTP");

        // =====================================================================
        // Step 5: Register-based invalidation (legacy only)
        // =====================================================================

        if !scalable {
            // Context-cache invalidation: global.
            let ccmd = CcmdReg::new().with_icc(true).with_cirg(1); // global
            write64(&mut dev, 0x028, ccmd.into_bits());
            let ccmd_result = CcmdReg::from(read64(&mut dev, 0x028));
            assert!(!ccmd_result.icc(), "ICC must be cleared after invalidation");
            assert_eq!(ccmd_result.caig(), 1, "CAIG must echo CIRG");

            // IOTLB invalidation: global.
            let iotlb_val = IotlbReg::new().with_ivt(true).with_iirg(1).into_bits();
            write64(&mut dev, Reg::IOTLB.0, iotlb_val);
            let iotlb_result = IotlbReg::from(read64(&mut dev, Reg::IOTLB.0));
            assert!(!iotlb_result.ivt(), "IVT must be cleared");
            assert_eq!(iotlb_result.iaig(), 1, "IAIG must echo IIRG");
        }

        // =====================================================================
        // Step 6–7: Enable queued invalidation
        // =====================================================================

        // QS=0: 4KB, with 256 narrow or 128 wide descriptors.
        let stride = if dw { 32 } else { 16 };
        let iqa = IqaReg::new()
            .with_qs(0)
            .with_dw(dw)
            .with_iqa(E2E_IQ_BASE >> 12);
        write64(&mut dev, 0x090, iqa.into_bits());
        assert_eq!(read64(&mut dev, 0x090), iqa.into_bits());

        // Enable QI.
        write32(&mut dev, 0x018, GcmdReg::new().with_qie(true).into_bits());
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(gsts.qies(), "QIES must be set after QIE");

        // Verify IQH starts at 0.
        assert_eq!(read64(&mut dev, 0x080), 0, "IQH must start at 0");

        // =====================================================================
        // Step 10: Enable translation
        // =====================================================================

        // GCMD is a write-only register where toggle bits are compared against
        // GSTS. Must include the current state of all toggle bits (QIE=1) plus
        // the new bit (TE=1) to avoid inadvertently disabling QI.
        write32(
            &mut dev,
            0x018,
            GcmdReg::new().with_te(true).with_qie(true).into_bits(),
        );
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(gsts.tes(), "TES must be set after TE");
        assert!(gsts.qies(), "QIES must remain set");

        // =====================================================================
        // Step 11: Submit invalidation queue descriptors
        // =====================================================================

        // Write 3 descriptors: context-cache invalidate, IOTLB invalidate,
        // invalidation-wait with status write.

        // Descriptor 0: context-cache invalidation (global, type=0x01).
        let desc0 = spec::invalidation::InvalidationDescriptor {
            dw0: DescriptorType::CONTEXT_CACHE_INVALIDATE.0 as u32 | (1u32 << 4), // global granularity
            dw1: 0,
            dw2: 0,
            dw3: 0,
        };
        gm.write_at(E2E_IQ_BASE, desc0.as_bytes()).unwrap();

        // Descriptor 1: IOTLB invalidation (global, type=0x02).
        let desc1 = spec::invalidation::InvalidationDescriptor {
            dw0: DescriptorType::IOTLB_INVALIDATE.0 as u32 | (1u32 << 4), // global
            dw1: 0,
            dw2: 0,
            dw3: 0,
        };
        gm.write_at(E2E_IQ_BASE + stride, desc1.as_bytes()).unwrap();

        // Descriptor 2: invalidation-wait with status write (type=0x05).
        let iw_lo = InvalidationWaitDw0Dw1::new()
            .with_desc_type(DescriptorType::INVALIDATION_WAIT.0)
            .with_sw(true)
            .with_status_data(0xDEAD_BEEF);
        let iw_hi = InvalidationWaitDw2Dw3::new().with_sal(E2E_IQ_STATUS >> 2);
        let desc2 = spec::invalidation::InvalidationDescriptor {
            dw0: iw_lo.into_bits() as u32,
            dw1: (iw_lo.into_bits() >> 32) as u32,
            dw2: iw_hi.into_bits() as u32,
            dw3: (iw_hi.into_bits() >> 32) as u32,
        };
        gm.write_at(E2E_IQ_BASE + 2 * stride, desc2.as_bytes())
            .unwrap();

        // Clear status location.
        gm.write_at(E2E_IQ_STATUS, &0u32.to_le_bytes()).unwrap();

        write64(&mut dev, 0x088, 3 * stride);

        // Verify head advanced to tail.
        let iqh = IqhReg::from(read64(&mut dev, 0x080));
        assert_eq!(
            iqh.head_offset(),
            3 * stride,
            "IQH must advance to tail after processing"
        );

        // Verify status data was written by INVALIDATION_WAIT.
        let status: u32 = gm.read_plain(E2E_IQ_STATUS).unwrap();
        assert_eq!(
            status, 0xDEAD_BEEF,
            "INVALIDATION_WAIT must write status data"
        );

        // =====================================================================
        // Step 12: DMA translation via VtdTranslator
        // =====================================================================
        let translator = shared.translator();

        // Translate IOVA 0x0 → should map to E2E_TARGET_GPA.
        let gpa = iommu_common::IommuTranslator::translate(
            &translator,
            E2E_TEST_RID,
            0x0000,
            false, // read
            |gpa| {
                assert_eq!(gm.read_plain::<[u8; 2]>(gpa).unwrap(), [0, 0]);
                gpa
            },
        )
        .unwrap();
        assert_eq!(gpa, E2E_TARGET_GPA, "IOVA 0x0 must map to target GPA");
        assert_eq!(
            u64::from_le(gm.read_plain::<u64>(E2E_PT_L1).unwrap()),
            pte_l1.into_bits() | if scalable { 1 << 8 } else { 0 },
        );

        // Translate IOVA 0x0 with write.
        let gpa = iommu_common::IommuTranslator::translate(
            &translator,
            E2E_TEST_RID,
            0x0000,
            true, // write
            |gpa| {
                gm.write_at(gpa, &[0x5a, 0xa5]).unwrap();
                gpa
            },
        )
        .unwrap();
        assert_eq!(gpa, E2E_TARGET_GPA, "IOVA 0x0 write must map to target GPA");
        let payload =
            iommu_common::IommuTranslator::translate(&translator, E2E_TEST_RID, 0, false, |gpa| {
                gm.read_plain::<[u8; 2]>(gpa).unwrap()
            })
            .unwrap();
        assert_eq!(payload, [0x5a, 0xa5]);
        for (address, original, leaf) in [
            (E2E_PT_L4, pte_l4, false),
            (E2E_PT_L3, pte_l3, false),
            (E2E_PT_L2, pte_l2, false),
            (E2E_PT_L1, pte_l1, true),
        ] {
            assert_eq!(
                u64::from_le(gm.read_plain::<u64>(address).unwrap()),
                original.into_bits()
                    | if scalable {
                        (1 << 8) | if leaf { 1 << 9 } else { 0 }
                    } else {
                        0
                    },
            );
        }

        // Translate with page offset.
        let gpa = iommu_common::IommuTranslator::translate(
            &translator,
            E2E_TEST_RID,
            0x0ABC,
            false,
            |gpa| gpa,
        )
        .unwrap();
        assert_eq!(
            gpa,
            E2E_TARGET_GPA + 0xABC,
            "IOVA page offset must be preserved"
        );

        // =====================================================================
        // Step 13–14: Set up interrupt remapping
        // =====================================================================

        // Program IRTE at index 0: vector=0x42, DST=5 (xAPIC), fixed delivery.
        let irte = Irte {
            lo: IrteLo::new()
                .with_p(true)
                .with_vector(0x42)
                .with_dst(0x0500) // xAPIC: APIC ID in bits 15:8
                .with_dlm(0) // Fixed delivery
                .with_dm(false), // Physical
            hi: IrteHi::new()
                .with_svt(0b01) // Verify SID
                .with_sq(0b00) // Exact match
                .with_sid(E2E_TEST_RID),
        };
        gm.write_at(E2E_IRT_BASE, irte.as_bytes()).unwrap();

        // Write IRTA: base at E2E_IRT_BASE, S=0 (2 entries), EIME=0.
        let irta = IrtaReg::new()
            .with_irta(E2E_IRT_BASE >> 12)
            .with_s(0) // 2 entries
            .with_eime(false);
        write64(&mut dev, 0x0B8, irta.into_bits());

        // GCMD: SIRTP (set IRT pointer). Must preserve toggle bits.
        write32(
            &mut dev,
            0x018,
            GcmdReg::new()
                .with_sirtp(true)
                .with_te(true)
                .with_qie(true)
                .into_bits(),
        );
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(gsts.irtps(), "IRTPS must be set after SIRTP");

        // GCMD: IRE (enable interrupt remapping). Must preserve toggle bits.
        write32(
            &mut dev,
            0x018,
            GcmdReg::new()
                .with_ire(true)
                .with_te(true)
                .with_qie(true)
                .into_bits(),
        );
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(gsts.ires(), "IRES must be set after IRE");

        // =====================================================================
        // Step 15: MSI remapping via VtdSignalMsi
        // =====================================================================
        let inner_msi = Arc::new(RecordingMsi::new());
        let wrapper = shared.wrap_signal_msi(inner_msi.clone());

        // Send remappable-format MSI: addr bit4=1, handle=0, SHV=0 → IRTE index 0.
        let msi_addr = 0xFEE0_0010u64;
        let msi_data = 0u32;
        wrapper.signal_msi(Some(E2E_TEST_RID as u32), msi_addr, msi_data);

        // Verify remapped MSI was delivered.
        assert_eq!(
            inner_msi.count.load(Ordering::SeqCst),
            1,
            "Remapped MSI must be delivered"
        );
        let interrupt = inner_msi.last.lock().unwrap();
        assert_eq!(interrupt.destination, 5);
        assert_eq!(interrupt.vector, 0x42);

        // =====================================================================
        // Step 16: Fault recording — unmapped IOVA
        // =====================================================================

        // IOVA 0x1000 maps to L1 entry index 1, which is not populated (zeros).
        let fault_result = iommu_common::IommuTranslator::translate(
            &translator,
            E2E_TEST_RID,
            0x1000,
            false,
            |gpa| gpa,
        );
        assert!(
            fault_result.is_err(),
            "Unmapped IOVA must produce a translation fault"
        );

        // Verify fault was recorded in FRCD.
        let frcd_hi = read64(&mut dev, Reg::FRCD_DW2.0);
        let frcd = FrcdHi::from(frcd_hi);
        assert!(frcd.f(), "Fault must be recorded (F=1)");
        assert_eq!(
            frcd.sid(),
            E2E_TEST_RID,
            "Fault source ID must match test device"
        );

        // Verify FSTS.PPF is set.
        let fsts = FstsReg::from(read32(&mut dev, 0x034));
        assert!(fsts.ppf(), "PPF must be set when fault is pending");

        // Clear fault by writing 1 to F bit (RW1C).
        write64(&mut dev, Reg::FRCD_DW2.0, 1u64 << 63);
        let fsts = FstsReg::from(read32(&mut dev, 0x034));
        assert!(!fsts.ppf(), "PPF must clear when F is cleared");

        // =====================================================================
        // Verify source validation: wrong BDF should be rejected
        // =====================================================================
        let wrong_rid_wrapper = shared.wrap_signal_msi(inner_msi.clone());
        let pre_count = inner_msi.count.load(Ordering::SeqCst);
        wrong_rid_wrapper.signal_msi(Some(0x0200), msi_addr, msi_data); // Wrong BDF
        assert_eq!(
            inner_msi.count.load(Ordering::SeqCst),
            pre_count,
            "MSI with wrong source ID must be dropped"
        );

        // =====================================================================
        // Verify disable: turn off translation, check identity mapping
        // =====================================================================
        // Write GCMD with TE=0, preserving QIE and IRE.
        write32(
            &mut dev,
            0x018,
            GcmdReg::new()
                .with_te(false)
                .with_qie(true)
                .with_ire(true)
                .into_bits(),
        );
        let gsts = GstsReg::from(read32(&mut dev, 0x01C));
        assert!(!gsts.tes(), "TES must clear when TE=0");
        assert!(gsts.qies(), "QIES must remain set");
        assert!(gsts.ires(), "IRES must remain set");

        // With translation disabled, IOVA = GPA (identity mapping).
        let gpa = iommu_common::IommuTranslator::translate(
            &translator,
            E2E_TEST_RID,
            0xDEAD_0000,
            false,
            |gpa| gpa,
        )
        .unwrap();
        assert_eq!(
            gpa, 0xDEAD_0000,
            "Disabled translation must return identity mapping"
        );
    }
}

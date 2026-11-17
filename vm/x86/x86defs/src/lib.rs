// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Definitions relating to the x86 architecture, including the core CPU and
//! its interrupt controller (APIC).

#![expect(missing_docs)]
#![no_std]
#![forbid(unsafe_code)]

pub mod apic;
pub mod cpuid;
pub mod msi;
pub mod serial;
pub mod snp;
pub mod tdx;
pub mod vmx;
pub mod xsave;

use bitfield_struct::bitfield;
use open_enum::open_enum;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

/// The CR0 control register.
#[bitfield(u64)]
#[derive(PartialEq, Eq)]
pub struct Cr0 {
    /// Protection enable.
    pub pe: bool,
    /// Monitor coprocessor.
    pub mp: bool,
    /// Emulate math coprocessor.
    pub em: bool,
    /// Task switched.
    pub ts: bool,
    /// Extension type (80387).
    pub et: bool,
    /// Numeric error.
    pub ne: bool,
    /// Reserved bits 6-15.
    #[bits(10)]
    pub reserved_6_15: u16,
    /// Write protect.
    pub wp: bool,
    /// Reserved bit 17.
    pub reserved_17: bool,
    /// Alignment mask.
    pub am: bool,
    /// Reserved bits 19-28.
    #[bits(10)]
    pub reserved_19_28: u16,
    /// Not write-through.
    pub nw: bool,
    /// Cache disable.
    pub cd: bool,
    /// Paging.
    pub pg: bool,
    /// Reserved bits 32-63.
    pub reserved_high: u32,
}

/// The CR4 control register.
#[bitfield(u64)]
#[derive(PartialEq, Eq)]
pub struct Cr4 {
    /// Virtual 8086 mode extensions.
    pub vme: bool,
    /// Protected mode virtual interrupts.
    pub pvi: bool,
    /// Time stamp disable.
    pub tsd: bool,
    /// Debugging extensions.
    pub de: bool,
    /// Page size extensions.
    pub pse: bool,
    /// Physical address extensions.
    pub pae: bool,
    /// Machine check enable.
    pub mce: bool,
    /// Page global enable.
    pub pge: bool,
    /// Performance counter enable.
    pub pce: bool,
    /// FXSAVE/FXRSTOR used by OS.
    pub fxsr: bool,
    /// Unmasked SIMD floating-point exceptions supported by OS.
    pub xmmexcpt: bool,
    /// User-mode instruction prevention.
    pub umip: bool,
    /// 5-level paging enabled.
    pub la57: bool,
    /// VMX enabled.
    pub vmxe: bool,
    /// SMX enabled.
    pub smxe: bool,
    _reserved15: bool,
    /// RDFSBASE/RDGSBASE/WRFSBASE/WRGSBASE enabled by OS.
    pub rwfsgs: bool,
    /// PCID enabled by OS.
    pub pcide: bool,
    /// XSAVE enabled by OS.
    pub osxsave: bool,
    /// Key Locker enabled.
    pub kl: bool,
    /// Supervisor mode execution protection.
    pub smep: bool,
    /// Supervisor mode access protection.
    pub smap: bool,
    /// Protection keys for user-mode pages.
    pub pke: bool,
    /// CET enabled by OS.
    pub cet: bool,
    /// Protection keys for supervisor-mode pages.
    pub pks: bool,
    /// User interrupts enabled.
    pub uintr: bool,
    _reserved26: bool,
    /// Linear address space separation.
    pub lass: bool,
    #[bits(4)]
    _reserved28: u8,
    /// Flexible return and event delivery.
    pub fred: bool,
    #[bits(31)]
    _reserved33: u32,
}

/// The EFER (extended feature enable) MSR.
#[bitfield(u64)]
#[derive(PartialEq, Eq)]
pub struct Efer {
    /// Syscall enable.
    pub sce: bool,
    #[bits(7)]
    _reserved1: u8,
    /// Long mode enable.
    pub lme: bool,
    _reserved9: bool,
    /// Long mode active.
    pub lma: bool,
    /// No-execute enable.
    pub nxe: bool,
    /// SVM enable.
    pub svme: bool,
    /// Long mode segment limit enable.
    pub lmsle: bool,
    /// Fast FXSAVE/FXRSTOR enable.
    pub ffxsr: bool,
    /// Translation cache extension enable.
    pub tce: bool,
    #[bits(48)]
    _reserved16: u64,
}

pub const X86X_MSR_DEFAULT_PAT: u64 = 0x0007040600070406;
pub const X64_EMPTY_DR7: u64 = 0x0000000000000400;

pub const USER_MODE_DPL: u8 = 3;

/// Returns true if `v` is a canonical linear address for a paging mode with
/// `bits` effective virtual address bits (48 or 57): the top `64 - bits` bits
/// must be a sign-extension of the highest used bit.
pub fn is_canonical_address(v: u64, bits: u32) -> bool {
    let high = v.cast_signed() >> (bits - 1);
    high == 0 || high == -1
}

pub const X64_DEFAULT_CODE_SEGMENT_ATTRIBUTES: SegmentAttributes = SegmentAttributes::new()
    .with_granularity(true)
    .with_long(true)
    .with_present(true)
    .with_non_system_segment(true)
    .with_segment_type(0xb);
pub const X64_DEFAULT_DATA_SEGMENT_ATTRIBUTES: SegmentAttributes = SegmentAttributes::new()
    .with_granularity(true)
    .with_default(true)
    .with_present(true)
    .with_non_system_segment(true)
    .with_segment_type(0x3);
pub const X64_BUSY_TSS_SEGMENT_ATTRIBUTES: SegmentAttributes = SegmentAttributes::new()
    .with_present(true)
    .with_segment_type(0xb);

#[bitfield(u16)]
#[derive(PartialEq)]
pub struct SegmentAttributes {
    #[bits(4)]
    pub segment_type: u8,
    pub non_system_segment: bool,
    #[bits(2)]
    pub descriptor_privilege_level: u8,
    pub present: bool,
    #[bits(4)]
    _reserved: u8,
    pub available: bool,
    pub long: bool,
    pub default: bool,
    pub granularity: bool,
}

impl SegmentAttributes {
    pub const fn as_bits(&self) -> u16 {
        self.0
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for SegmentAttributes {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let x: u16 = u.arbitrary()?;
        Ok(x.into())
    }
}

/// Segment selector (what goes into a segment register)
#[bitfield(u16)]
#[derive(PartialEq, Eq)]
pub struct SegmentSelector {
    #[bits(2)]
    /// Request Privilege Level (ring 0-3, where 0 is the highest)
    pub rpl: u8,
    /// Table indicator: 0 - GDT, 1 - LDT
    pub ti: bool,
    #[bits(13)]
    /// Index in the descriptor table
    pub index: u16,
}

impl SegmentSelector {
    pub const fn as_bits(&self) -> u16 {
        self.0
    }

    pub fn from_gdt_index(index: u16, rpl: u8) -> Self {
        Self::new().with_index(index).with_rpl(rpl).with_ti(false)
    }
}

#[derive(Debug, Copy, Clone, PartialEq)]
pub struct SegmentRegister {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub attributes: SegmentAttributes,
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for SegmentRegister {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(SegmentRegister {
            base: u.arbitrary()?,
            limit: u.arbitrary()?,
            selector: u.arbitrary()?,
            attributes: u.arbitrary()?,
        })
    }
}

/// Values for `X86X_IA32_MSR_MISC_ENABLE` MSR.
///
/// Many of these fields are undocumented or underdocumented and do not always
/// have the same meaning across different CPU models. However, this MSR must
/// have appropriate values for Linux to successfully boot.
#[bitfield(u64)]
pub struct MiscEnable {
    pub fast_string: bool,
    pub tcc: bool,
    pub x87_compat: bool,
    pub tm1: bool,
    pub split_lock_disable: bool,
    _reserved5: bool,
    pub l3cache_disable: bool,
    pub emon: bool,
    pub suppress_lock: bool,
    pub prefetch_disable: bool,
    pub ferr: bool,
    pub bts_unavailable: bool,
    pub pebs_unavailable: bool,
    pub tm2: bool,
    _reserved14: bool,
    _reserved15: bool,
    pub enhanced_speedstep: bool,
    _reserved17: bool,
    pub mwait: bool,
    pub adj_prefetch_disable: bool,
    pub enable_speedstep_lock: bool,
    _reserved21: bool,
    pub limit_cpuid: bool,
    pub xtpr_disable: bool,
    pub l1d_context: bool,
    #[bits(39)]
    _reserved: u64,
}

/// The value of `X86X_IA32_MSR_MISC_ENABLE` that the Microsoft hypervisor
/// presents, and that a VP of a backend that lets the guest write the MSR starts
/// with and returns to at reset.
pub const MISC_ENABLE_DEFAULT: MiscEnable = MiscEnable::new()
    .with_fast_string(true)
    .with_tm1(true)
    .with_bts_unavailable(true)
    .with_pebs_unavailable(true)
    .with_enhanced_speedstep(true)
    .with_mwait(true)
    .with_xtpr_disable(true);

pub const X86X_MSR_TSC: u32 = 0x10;
pub const X86X_MSR_TSC_DEADLINE: u32 = 0x6e0;
pub const X86X_IA32_MSR_PLATFORM_ID: u32 = 0x17;
pub const X86X_MSR_APIC_BASE: u32 = 0x1b;
pub const X86X_MSR_EBL_CR_POWERON: u32 = 0x2a;
pub const X86X_IA32_MSR_SMI_COUNT: u32 = 0x34;
pub const X86X_IA32_MSR_FEATURE_CONTROL: u32 = 0x3a;
pub const X86X_MSR_PPIN_CTL: u32 = 0x4e;
pub const X86X_MSR_BIOS_UPDT_TRIG: u32 = 0x79;
pub const X86X_MSR_MC_UPDATE_PATCH_LEVEL: u32 = 0x8b;
pub const X86X_MSR_PLATFORM_INFO: u32 = 0xce;
pub const X86X_MSR_UMWAIT_CONTROL: u32 = 0xe1;
pub const X86X_MSR_MTRR_CAP: u32 = 0xfe;
pub const X86X_MSR_MISC_FEATURE_ENABLES: u32 = 0x140;
pub const X86X_MSR_SYSENTER_CS: u32 = 0x174;
pub const X86X_MSR_SYSENTER_ESP: u32 = 0x175;
pub const X86X_MSR_SYSENTER_EIP: u32 = 0x176;
pub const X86X_MSR_MCG_CAP: u32 = 0x179;
pub const X86X_MSR_MCG_STATUS: u32 = 0x17a;
pub const X86X_MSR_MCG_CTL: u32 = 0x17b;

/// [`X86X_MSR_MCG_CAP`] (MSR 0x179): global machine-check capability register.
///
/// Layout per the Intel SDM Volume 3B, Section 18.3.1.1 / Figure 18-2
/// (doc 325384-092).
#[bitfield(u64)]
#[derive(PartialEq, Eq)]
pub struct McgCap {
    /// Number of hardware unit error-reporting banks.
    pub count: u8,
    /// `MCG_CTL_P`: `IA32_MCG_CTL` MSR is present.
    pub ctl_p: bool,
    /// `MCG_EXT_P`: extended machine-check state MSRs (at 0x180) are present.
    pub ext_p: bool,
    /// `MCG_CMCI_P`: corrected MC error counting/signaling extension present.
    pub cmci_p: bool,
    /// `MCG_TES_P`: threshold-based error status present.
    pub tes_p: bool,
    /// `MCG_SEAM_NR_P`: `IA32_MCG_STATUS.SEAM_NR` (bit 12) is supported.
    pub seam_nr_p: bool,
    #[bits(3)]
    _reserved: u8,
    /// `MCG_EXT_CNT`: number of extended machine-check state registers
    /// (meaningful only when `ext_p` is set).
    pub ext_cnt: u8,
    /// `MCG_SER_P`: software error recovery is supported.
    pub ser_p: bool,
    /// `MCG_EMC_P`: enhanced machine-check capability (firmware-first
    /// signaling) is supported.
    pub emc_p: bool,
    /// `MCG_ELOG_P`: extended error logging is supported.
    pub elog_p: bool,
    /// `MCG_LMCE_P`: local machine-check exception is supported.
    pub lmce_p: bool,
    #[bits(36)]
    _reserved2: u64,
}

pub const X86X_IA32_MSR_MISC_ENABLE: u32 = 0x1a0;
pub const X86X_MSR_DEBUGCTL: u32 = 0x1d9;
pub const X86X_MSR_POWER_CTL: u32 = 0x1fc;
pub const X86X_MSR_MTRR_PHYSBASE0: u32 = 0x200;
pub const X86X_MSR_MTRR_FIX64K_00000: u32 = 0x0250;
pub const X86X_MSR_MTRR_FIX16K_80000: u32 = 0x0258;
pub const X86X_MSR_MTRR_FIX16K_A0000: u32 = 0x0259;
pub const X86X_MSR_MTRR_FIX4K_C0000: u32 = 0x0268;
pub const X86X_MSR_MTRR_FIX4K_C8000: u32 = 0x0269;
pub const X86X_MSR_MTRR_FIX4K_D0000: u32 = 0x026A;
pub const X86X_MSR_MTRR_FIX4K_D8000: u32 = 0x026B;
pub const X86X_MSR_MTRR_FIX4K_E0000: u32 = 0x026C;
pub const X86X_MSR_MTRR_FIX4K_E8000: u32 = 0x026D;
pub const X86X_MSR_MTRR_FIX4K_F0000: u32 = 0x026E;
pub const X86X_MSR_MTRR_FIX4K_F8000: u32 = 0x026F;
pub const X86X_MSR_CR_PAT: u32 = 0x277;
/// `IA32_MC0_CTL2`, the first of the CMCI control registers, one per bank.
pub const X86X_MSR_MC0_CTL2: u32 = 0x280;
pub const X86X_MSR_MTRR_DEF_TYPE: u32 = 0x2ff;
/// `IA32_MC0_CTL`, the first of the machine-check bank registers: each bank
/// has four, `CTL`, `STATUS`, `ADDR`, and `MISC`, in that order.
pub const X86X_MSR_MC0_CTL: u32 = 0x400;

/// `IA32_BNDCFGS`, MPX's supervisor-mode configuration.
pub const X86X_MSR_BNDCFGS: u32 = 0xd90;
pub const X86X_MSR_XSS: u32 = 0xda0;

pub const X86X_IA32_MSR_RAPL_POWER_UNIT: u32 = 0x606;
pub const X86X_IA32_MSR_PKG_ENERGY_STATUS: u32 = 0x611;
pub const X86X_IA32_MSR_DRAM_ENERGY_STATUS: u32 = 0x619;
pub const X86X_IA32_MSR_PP0_ENERGY_STATUS: u32 = 0x639;

pub const X86X_MSR_U_CET: u32 = 0x6a0;
pub const X86X_MSR_S_CET: u32 = 0x6a2;
pub const X86X_MSR_PL0_SSP: u32 = 0x6a4;
pub const X86X_MSR_PL1_SSP: u32 = 0x6a5;
pub const X86X_MSR_PL2_SSP: u32 = 0x6a6;
pub const X86X_MSR_PL3_SSP: u32 = 0x6a7;
pub const X86X_MSR_INTERRUPT_SSP_TABLE_ADDR: u32 = 0x6a8;

pub const X86X_MSR_STAR: u32 = 0xC0000081;
pub const X86X_MSR_LSTAR: u32 = 0xC0000082;
pub const X86X_MSR_CSTAR: u32 = 0xC0000083;
pub const X86X_MSR_SFMASK: u32 = 0xC0000084;

pub const X86X_MSR_EFER: u32 = 0xC0000080;
pub const X64_MSR_FS_BASE: u32 = 0xC0000100;
pub const X64_MSR_GS_BASE: u32 = 0xC0000101;
pub const X64_MSR_KERNEL_GS_BASE: u32 = 0xC0000102;

pub const X86X_MSR_TSC_AUX: u32 = 0xC0000103;

pub const X86X_MSR_SPEC_CTRL: u32 = 0x48;
pub const X86X_IA32_MSR_XFD: u32 = 0x1C4;
pub const X86X_IA32_MSR_XFD_ERR: u32 = 0x1C5;

pub const X86X_AMD_MSR_PERF_EVT_SEL0: u32 = 0xC0010000;
pub const X86X_AMD_MSR_PERF_EVT_SEL1: u32 = 0xC0010001;
pub const X86X_AMD_MSR_PERF_EVT_SEL2: u32 = 0xC0010002;
pub const X86X_AMD_MSR_PERF_EVT_SEL3: u32 = 0xC0010003;
pub const X86X_AMD_MSR_PERF_CTR0: u32 = 0xC0010004;
pub const X86X_AMD_MSR_PERF_CTR1: u32 = 0xC0010005;
pub const X86X_AMD_MSR_PERF_CTR2: u32 = 0xC0010006;
pub const X86X_AMD_MSR_PERF_CTR3: u32 = 0xC0010007;
pub const X86X_AMD_MSR_SYSCFG: u32 = 0xC0010010;
pub const X86X_AMD_MSR_HW_CFG: u32 = 0xC0010015;
pub const X86X_AMD_MSR_NB_CFG: u32 = 0xC001001F;
pub const X86X_AMD_MSR_VM_CR: u32 = 0xC0010114;
pub const X86X_AMD_MSR_IGNNE: u32 = 0xC0010115;
/// `VM_HSAVE_PA`, the physical address of SVM's host save area.
pub const X86X_AMD_MSR_VM_HSAVE_PA: u32 = 0xC0010117;
pub const X86X_AMD_MSR_GHCB: u32 = 0xC0010130;
pub const X86X_AMD_MSR_SEV: u32 = 0xC0010131;
pub const X86X_AMD_MSR_SECURE_AVIC_CONTROL: u32 = 0xc0010138;
pub const X86X_AMD_MSR_OSVW_ID_LENGTH: u32 = 0xc0010140;
pub const X86X_AMD_MSR_OSVW_ID_STATUS: u32 = 0xc0010141;
/// Load-Store Configuration Register, the first of the AMD
/// implementation-specific unit configuration registers.
pub const X86X_AMD_MSR_LS_CFG: u32 = 0xc0011020;
pub const X86X_AMD_MSR_DE_CFG: u32 = 0xc0011029;
/// Bus Unit Configuration Register 2.
pub const X86X_AMD_MSR_BU_CFG2: u32 = 0xc001102a;
/// Execution Unit Configuration Register, the last of the AMD
/// implementation-specific unit configuration registers that a guest is known
/// to access. Linux calls this `MSR_F15H_EX_CFG`.
pub const X86X_AMD_MSR_EX_CFG: u32 = 0xc001102c;

/// The DR6 debug status register.
#[bitfield(u64)]
#[derive(PartialEq, Eq)]
pub struct Dr6 {
    /// Breakpoint conditions detected (B0-B3), one bit per breakpoint.
    #[bits(4)]
    pub breakpoints: u8,
    #[bits(7)]
    _reserved4: u8,
    /// Bus lock detected (active low).
    pub bld: bool,
    _reserved12: bool,
    /// Debug register access detected.
    pub bd: bool,
    /// Single step.
    pub bs: bool,
    /// Task switch.
    pub bt: bool,
    /// Restricted transactional memory (active low).
    pub rtm: bool,
    #[bits(47)]
    _reserved17: u64,
}

#[bitfield(u64, default = false)]
#[derive(PartialEq)]
pub struct RFlags {
    // FLAGS
    pub carry: bool,
    pub reserved_must_be_1: bool,
    pub parity: bool,
    _reserved1: bool,
    pub adjust: bool,
    _reserved2: bool,
    pub zero: bool,
    pub sign: bool,
    pub trap: bool,
    pub interrupt_enable: bool,
    pub direction: bool,
    pub overflow: bool,
    #[bits(2)]
    pub io_privilege_level: u8,
    pub nested_task: bool,
    pub mode: bool,

    // EFLAGS
    pub resume: bool,
    pub virtual_8086_mode: bool,
    pub alignment_check: bool,
    pub virtual_interrupt: bool,
    pub virtual_interrupt_pending: bool,
    pub cpuid_allowed: bool,
    _reserved3: u8,
    pub aes_key_schedule_loaded: bool,
    _reserved4: bool,

    // RFLAGS
    _reserved5: u32,
}

impl RFlags {
    /// Returns the reset value of the RFLAGS register.
    pub fn at_reset() -> Self {
        Self::new().with_reserved_must_be_1(true)
    }
}

impl core::ops::BitAnd<RFlags> for RFlags {
    type Output = RFlags;

    fn bitand(self, rhs: RFlags) -> Self::Output {
        RFlags(self.0 & rhs.0)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for RFlags {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let x: u64 = u.arbitrary()?;
        Ok(x.into())
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct IdtEntry64 {
    pub offset_low: u16,
    pub selector: u16,
    pub attributes: IdtAttributes,
    pub offset_middle: u16,
    pub offset_high: u32,
    pub reserved: u32,
}

/// The 10-byte operand of `LGDT`, `LIDT`, `SGDT`, and `SIDT` in 64-bit mode
/// (Intel SDM Vol. 3A, 3.5.1 and 6.10).
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct DescriptorTableRegister {
    /// The size of the table in bytes, minus one.
    pub limit: u16,
    /// The linear address of the table.
    pub base: u64,
}

/// The [`IdtAttributes::gate_type`] of a 64-bit interrupt gate.
pub const X64_IDT_GATE_TYPE_INTERRUPT: u8 = 0xe;
/// The [`IdtAttributes::gate_type`] of a 64-bit trap gate.
pub const X64_IDT_GATE_TYPE_TRAP: u8 = 0xf;

#[bitfield(u16)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct IdtAttributes {
    #[bits(3)]
    pub ist: u8,
    #[bits(5)]
    _reserved: u8,
    #[bits(4)]
    pub gate_type: u8,
    _reserved2: bool,
    #[bits(2)]
    pub dpl: u8,
    pub present: bool,
}

#[repr(C)]
#[derive(Clone, Copy, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct GdtEntry {
    pub limit_low: u16,
    pub base_low: u16,
    pub base_middle: u8,
    pub attr_low: u8,
    pub attr_high: u8,
    pub base_high: u8,
}

#[repr(C)]
#[derive(Clone, Copy, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct LargeGdtEntry {
    pub limit_low: u16,
    pub base_low: u16,
    pub base_middle: u8,
    pub attr_low: u8,
    pub attr_high: u8,
    pub base_high: u8,
    pub base_upper: u32,
    pub mbz: u32,
}

impl LargeGdtEntry {
    /// Get the large GDT entry as two smaller GDT entries, for building a GDT.
    pub fn get_gdt_entries(&self) -> [GdtEntry; 2] {
        let mut entries = [GdtEntry::new_zeroed(); 2];
        entries.as_mut_bytes().copy_from_slice(self.as_bytes());
        entries
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy, Immutable, KnownLayout, IntoBytes, FromBytes)]
pub struct Tss64 {
    pub _mbz0: u32,
    pub rsp: [u64; 3],
    pub ist: [u64; 8],
    pub _mbz1: u64,
    pub _mbz2: u16,
    pub io_map_base: u16,
}

open_enum! {
    pub enum Exception: u8 {
        DIVIDE_ERROR = 0x0,
        DEBUG = 0x1,
        BREAKPOINT = 0x3,
        OVERFLOW = 0x4,
        BOUND_RANGE_EXCEEDED = 0x5,
        INVALID_OPCODE = 0x6,
        DEVICE_NOT_AVAILABLE = 0x7,
        DOUBLE_FAULT = 0x8,
        INVALID_TSS = 0x0A,
        SEGMENT_NOT_PRESENT = 0x0B,
        STACK_SEGMENT_FAULT = 0x0C,
        GENERAL_PROTECTION_FAULT = 0x0D,
        PAGE_FAULT = 0x0E,
        FLOATING_POINT_EXCEPTION = 0x10,
        ALIGNMENT_CHECK = 0x11,
        MACHINE_CHECK = 0x12,
        SIMD_FLOATING_POINT_EXCEPTION = 0x13,
        CONTROL_PROTECTION_EXCEPTION = 0x15,
        SEV_VMM_COMMUNICATION = 0x1D,
    }
}

#[bitfield(u32)]
pub struct PageFaultErrorCode {
    pub present: bool,
    pub write: bool,
    pub user: bool,
    pub reserved: bool,
    pub fetch: bool,
    #[bits(27)]
    _unused: u32,
}

pub const X64_PAGE_SIZE: u64 = 0x1000;
pub const X64_LARGE_PAGE_SIZE: u64 = 0x200000;

#[bitfield(u64)]
#[derive(PartialEq, Eq, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct Pte {
    pub present: bool,
    pub read_write: bool,
    pub user: bool,
    pub write_through: bool,
    pub cache_disable: bool,
    pub accessed: bool,
    pub dirty: bool,
    pub pat: bool,
    pub global: bool,
    #[bits(3)]
    pub available0: u64,
    #[bits(40)]
    pub pfn: u64,
    #[bits(11)]
    pub available1: u64,
    pub no_execute: bool,
}

impl Pte {
    pub fn address(&self) -> u64 {
        self.pfn() << 12
    }

    pub fn with_address(self, address: u64) -> Self {
        assert!(address & 0xfff == 0);
        self.with_pfn(address >> 12)
    }

    pub fn set_address(&mut self, address: u64) -> &mut Self {
        *self = self.with_address(address);
        self
    }
}

#[bitfield(u64)]
#[derive(PartialEq, Eq, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct LargePde {
    pub present: bool,
    pub read_write: bool,
    pub user: bool,
    pub write_through: bool,
    pub cache_disable: bool,
    pub accessed: bool,
    pub dirty: bool,
    pub large_page: bool,
    pub global: bool,
    #[bits(3)]
    pub available0: u64,
    pub pat: bool,
    #[bits(8)]
    _reserved0: u64,
    #[bits(31)]
    pub large_page_base: u64,
    #[bits(11)]
    pub available1: u64,
    pub no_execute: bool,
}

#[bitfield(u64)]
#[derive(PartialEq, Eq, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct X86xMcgStatusRegister {
    pub ripv: bool, // Restart IP is valid
    pub eipv: bool, // Error IP is valid
    pub mcip: bool, // Machine check is in progress
    #[bits(61)]
    pub reserved0: u64,
}

#[repr(C)]
#[derive(Debug, Copy, Clone, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct ApicRegisterValue {
    pub value: u32,
    _reserved: [u32; 3],
}

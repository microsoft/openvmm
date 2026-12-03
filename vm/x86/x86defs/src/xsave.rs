// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Xsave-related definitions.

use bitfield_struct::bitfield;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

#[repr(C)]
#[derive(Clone, Debug, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct Fxsave {
    pub fcw: u16,
    pub fsw: u16,
    pub ftw: u8,
    pub reserved: u8,
    pub fop: u16,
    pub fip: u64,
    pub fdp: u64,
    pub mxcsr: u32,
    pub mxcsr_mask: u32,
    pub st: [[u8; 16]; 8],
    pub xmm: [[u8; 16]; 16],
    pub reserved2: [u8; 48],
    pub unused: [u8; 48],
}

#[repr(C)]
#[derive(Clone, Debug, IntoBytes, Immutable, KnownLayout, FromBytes)]
pub struct XsaveHeader {
    pub xstate_bv: u64,
    pub xcomp_bv: u64,
    pub reserved: [u64; 6],
}

pub const DEFAULT_MXCSR: u32 = 0x1f80;
pub const INIT_FCW: u16 = 0x37f;

pub const XSAVE_LEGACY_LEN: usize = size_of::<Fxsave>();
pub const XSAVE_HEADER_LEN: usize = size_of::<XsaveHeader>();
pub const XSAVE_VARIABLE_OFFSET: usize = XSAVE_LEGACY_LEN + XSAVE_HEADER_LEN;
pub const XSAVE_MINIMUM_XSAVE_AREA_SIZE: u32 = 576;
pub const XSAVE_REQUIRED_XSAVE_AREA_ALIGNMENT: u32 = 64;

/// The XSAVE supervisor state component index of CET user state.
pub const XSAVE_SUPERVISOR_FEATURE_INDEX_CET_U: u32 = 11;
/// The XSAVE supervisor state component index of CET supervisor state.
pub const XSAVE_SUPERVISOR_FEATURE_INDEX_CET_S: u32 = 12;

pub const X86X_XSAVE_NUM_LEGACY_FEATURES: u32 = 2;

/// An XSAVE state-component bitmap, as used in XCR0, IA32_XSS, XSTATE_BV and
/// XCOMP_BV.
#[bitfield(u64)]
#[derive(PartialEq, Eq)]
pub struct XsaveFeatures {
    /// Legacy x87 state.
    pub x87: bool,
    /// Legacy SSE state.
    pub sse: bool,
    /// AVX (upper halves of YMM registers) state.
    pub ymm: bool,
    /// MPX bound register state.
    pub mpx_bndreg: bool,
    /// MPX bound configuration and status state.
    pub mpx_bndcsr: bool,
    /// AVX-512 opmask state.
    pub avx512_opmask: bool,
    /// AVX-512 upper halves of ZMM0-15 state.
    pub avx512_zmm_hi256: bool,
    /// AVX-512 ZMM16-31 state.
    pub avx512_hi16_zmm: bool,
    /// Processor trace state (supervisor).
    pub pt: bool,
    /// Protection key state.
    pub pkru: bool,
    /// PASID state (supervisor).
    pub pasid: bool,
    /// CET user state (supervisor).
    pub cet_u: bool,
    /// CET supervisor state (supervisor).
    pub cet_s: bool,
    /// Hardware duty cycling state (supervisor).
    pub hdc: bool,
    /// User interrupt state (supervisor).
    pub uintr: bool,
    /// Last branch record state (supervisor).
    pub lbr: bool,
    /// Hardware P-state state (supervisor).
    pub hwp: bool,
    /// AMX tile configuration state.
    pub xtilecfg: bool,
    /// AMX tile data state.
    pub xtiledata: bool,
    #[bits(44)]
    _reserved: u64,
    /// In XCOMP_BV, indicates that the compacted format is in use. Reserved in
    /// all other bitmaps.
    pub compacted: bool,
}

impl XsaveFeatures {
    /// The legacy (x87 and SSE) state components.
    pub const LEGACY: Self = Self::new().with_x87(true).with_sse(true);
    /// The CET state components.
    pub const CET: Self = Self::new().with_cet_u(true).with_cet_s(true);
}

/// The layout of the IA32_U_CET and IA32_S_CET MSRs.
#[bitfield(u64)]
#[derive(PartialEq, Eq)]
pub struct CetConfig {
    /// Shadow stack enable.
    pub sh_stk_en: bool,
    /// WRSS{D,Q} enable.
    pub wr_shstk_en: bool,
    /// Indirect branch tracking (ENDBRANCH) enable.
    pub endbr_en: bool,
    /// Legacy compatibility treatment enable.
    pub leg_iw_en: bool,
    /// NOTRACK prefix enable.
    pub no_track_en: bool,
    /// Disable suppression of CET indirect branch tracking on legacy
    /// compatibility.
    pub suppress_dis: bool,
    #[bits(4)]
    _reserved: u8,
    /// Suppress indirect branch tracking.
    pub suppress: bool,
    /// Indirect branch tracker state (`WAIT_FOR_ENDBRANCH`).
    pub tracker: bool,
    /// Linear address of the legacy code page bitmap, bits 63:12.
    #[bits(52)]
    pub eb_leg_bitmap_base: u64,
}

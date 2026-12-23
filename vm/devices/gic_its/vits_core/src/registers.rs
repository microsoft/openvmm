// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! GICv3 ITS register offsets and bitfield definitions (ARM IHI 0069).

use bitfield_struct::bitfield;

pub(crate) const PAGE_SIZE: u64 = 1 << 12;

// ITS register offsets
pub(crate) const GITS_CTLR_OFFSET: u32 = 0x0000;
pub(crate) const GITS_IIDR_OFFSET: u32 = 0x0004;
pub(crate) const GITS_TYPER_OFFSET: u32 = 0x0008;
pub(crate) const GITS_CBASER_OFFSET: u32 = 0x0080;
pub(crate) const GITS_CWRITER_OFFSET: u32 = 0x0088;
pub(crate) const GITS_CREADR_OFFSET: u32 = 0x0090;
pub(crate) const GITS_BASER0_OFFSET: u32 = 0x0100;
pub(crate) const GITS_BASER1_OFFSET: u32 = 0x0108;
pub(crate) const GITS_PIDR2_OFFSET: u32 = 0xFFE8;

// ITS identification registers
pub(crate) const GITS_IIDR_MSFT: u32 = 0x115;
pub(crate) const GITS_PIDR2_GICV3: u32 = 0x30;

// GITS_TYPER capability values (encoded as width / size minus one)
pub(crate) const GITS_TYPER_DEVBITS: u8 = 31; // 32-bit DeviceID (16-bit PCI segment + 16-bit BDF)
pub(crate) const GITS_TYPER_IDBITS: u8 = 15; // 16-bit EventID
pub(crate) const GITS_TYPER_ITTE_SIZE: u8 = 7; // 8-byte ITTE

// Command queue entry size in bytes
pub(crate) const GITS_COMMAND_SIZE: u64 = 32;

// GITS_BASER field values
pub(crate) const GITS_BASER_TYPE_NONE: u8 = 0;
pub(crate) const GITS_BASER_TYPE_DEVICE: u8 = 1;
pub(crate) const GITS_BASER_TYPE_COLLECTION: u8 = 4;
pub(crate) const GITS_BASER_CACHE_SAME_AS_INNER: u8 = 0;
pub(crate) const GITS_BASER_CACHE_RA_WB: u8 = 3;
pub(crate) const GITS_BASER_INNER_SHAREABLE: u8 = 1;

/// `GITS_CTLR`: Control register.
#[bitfield(u32)]
#[derive(PartialEq, Eq)]
pub(crate) struct GitsCtlr {
    pub enabled: bool,
    #[bits(30)]
    _reserved: u32,
    pub quiescent: bool,
}

/// `GITS_TYPER`: Feature and capability identification register.
#[bitfield(u64)]
#[derive(PartialEq, Eq)]
pub(crate) struct GitsTyper {
    /// Physical LPIs supported (`Physical`).
    pub physical: bool,
    #[bits(3)]
    _reserved0: u8,
    /// Bytes per ITT entry, minus one (`ITT_entry_size`, bits `[7:4]`).
    #[bits(4)]
    pub itt_entry_size: u8,
    /// EventID bits implemented, minus one (`ID_bits`, bits `[12:8]`).
    #[bits(5)]
    pub id_bits: u8,
    /// DeviceID bits implemented, minus one (`Devbits`, bits `[17:13]`).
    #[bits(5)]
    pub dev_bits: u8,
    #[bits(18)]
    _reserved1: u32,
    /// Collection ID limit (`CIL`, bit 36). Clear means 16-bit ICIDs.
    pub cil: bool,
    #[bits(27)]
    _reserved2: u32,
}

/// `GITS_CBASER`: Command queue base register.
///
/// Per ARM IHI 0069, `Valid` is bit 63, physical address bits `[51:12]` hold
/// the 4 KiB-aligned base address, and `Size` (`[7:0]`) holds the number of
/// 4 KiB pages in the command queue minus one.
#[bitfield(u64)]
#[derive(PartialEq, Eq)]
pub(crate) struct GitsCbaser {
    pub size: u8,
    #[bits(2)]
    _reserved0: u8,
    #[bits(2)]
    pub shareability: u8,
    #[bits(40)]
    pub phys_addr: u64,
    _reserved1: bool,
    #[bits(3)]
    pub outer_cache: u8,
    #[bits(3)]
    _reserved2: u8,
    #[bits(3)]
    pub inner_cache: u8,
    _reserved3: bool,
    pub valid: bool,
}

impl GitsCbaser {
    /// Guest physical base address of the command queue.
    pub fn base_gpa(self) -> u64 {
        self.phys_addr() << 12
    }

    /// Size of the command queue in bytes.
    pub fn size_bytes(self) -> u64 {
        (u64::from(self.size()) + 1) * PAGE_SIZE
    }
}

/// `GITS_CWRITER`: Command queue write pointer register.
#[bitfield(u64)]
#[derive(PartialEq, Eq)]
pub(crate) struct GitsCwriter {
    pub retry: bool,
    #[bits(4)]
    _reserved: u8,
    /// Producer offset in 32-byte command entries (bits `[63:5]`).
    #[bits(59)]
    pub index: u64,
}

/// `GITS_CREADR`: Command queue read pointer register.
#[bitfield(u64)]
#[derive(PartialEq, Eq)]
pub(crate) struct GitsCreadr {
    pub stalled: bool,
    #[bits(4)]
    _reserved: u8,
    /// Consumer offset in 32-byte command entries (bits `[63:5]`).
    #[bits(59)]
    pub index: u64,
}

/// `GITS_BASER<n>`: Translation table descriptor register.
#[bitfield(u64)]
#[derive(PartialEq, Eq)]
pub(crate) struct GitsBaser {
    pub size: u8,
    #[bits(2)]
    pub page_size: u8,
    #[bits(2)]
    pub shareability: u8,
    #[bits(36)]
    pub phys_addr: u64,
    /// Table entry size minus one (bits `[52:48]`, read-only).
    #[bits(5)]
    pub entry_size: u8,
    #[bits(3)]
    pub outer_cache: u8,
    /// Table type (bits `[58:56]`, read-only).
    #[bits(3)]
    pub table_type: u8,
    #[bits(3)]
    pub inner_cache: u8,
    pub indirect: bool,
    pub valid: bool,
}

impl GitsBaser {
    /// Applies a guest write while preserving the read-only `Entry_Size` and
    /// `Type` fields.
    pub fn write_guest(self, value: u64) -> Self {
        Self::from(value)
            .with_entry_size(self.entry_size())
            .with_table_type(self.table_type())
    }
}

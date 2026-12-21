// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! SEV mailbox fields and the Milan PCI register map.

use bitfield_struct::bitfield;
use inspect::Inspect;
use open_enum::open_enum;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;
use zerocopy::little_endian::U16;
use zerocopy::little_endian::U32;
use zerocopy::little_endian::U64;

pub const BAR: u8 = 2;
pub const BAR_SIZE: u64 = 0x20000;

open_enum! {
    /// Milan (1022:1486) BAR 2 offsets, as used by Linux's PSP v2 driver.
    pub enum RegisterOffset: u64 {
        INT_ENABLE  = 0x10690,
        INT_STATUS  = 0x10694,
        CMD_RESP    = 0x10980,
        CMD_ADDR_LO = 0x109e0,
        CMD_ADDR_HI = 0x109e4,
        FEATURE     = 0x109fc,
    }
}

open_enum! {
    #[derive(Inspect)]
    #[inspect(debug)]
    pub enum CommandId: u16 {
        SHUTDOWN = 0x0002,
        RING_BUFFER = 0x000f,
    }
}

impl CommandId {
    const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    const fn into_bits(self) -> u16 {
        self.0
    }
}

open_enum! {
    #[derive(Inspect)]
    #[inspect(debug)]
    pub enum CommandStatus: u16 {
        SUCCESS = 0x0000,
        INVALID_ADDRESS = 0x0009,
        INVALID_COMMAND = 0x0011,
        INVALID_PARAM = 0x0016,
        RB_MODE_EXITED = 0x001f,
    }
}

/// RING_BUFFER command buffer, AMD 55766 rev. 3.24, Table 40.
#[derive(Clone, Copy, FromBytes)]
#[repr(C)]
pub struct RingBufferCommand {
    pub low_commands: U64,
    pub low_status: U64,
    pub high_commands: U64,
    pub high_status: U64,
    pub low_size: u8,
    pub high_size: u8,
    pub low_threshold: U16,
    pub high_threshold: U16,
    pub flags: U16,
}

#[bitfield(u16)]
pub struct RingBufferFlags {
    pub interrupt_on_empty: bool,
    #[bits(15)]
    pub reserved: u16,
}

/// CmdResp, AMD SEV API (55766 rev. 3.24), Table 3.
#[bitfield(u32)]
pub struct CommandResponse {
    /// Command flags on submission, firmware status on completion.
    pub payload: u16,
    #[bits(10, from = CommandId::from_bits, into = CommandId::into_bits)]
    pub command_id: CommandId,
    #[bits(5)]
    pub reserved: u8,
    pub response: bool,
}

#[bitfield(u16)]
pub struct CommandFlags {
    pub interrupt_on_completion: bool,
    #[bits(15)]
    pub reserved: u16,
}

/// Ring descriptor and completion records, Tables 6–8.
#[derive(Clone, Copy, FromBytes)]
#[repr(C)]
pub struct RingDescriptor {
    pub command: U16,
    pub flags: U16,
    _software_data: U32,
    pub address: U64,
}

#[derive(IntoBytes)]
#[repr(C)]
pub struct RingStatus {
    pub status: U16,
    pub reserved: [u8; 14],
}

#[bitfield(u16)]
pub struct RingFlags {
    pub interrupt_on_completion: bool,
    pub continue_on_error: bool,
    #[bits(14)]
    pub reserved: u16,
}

/// CmdBufAddr_Lo and CmdBufAddr_Hi, Tables 4 and 5. The same registers
/// hold the ring heads and tails in ring mode.
#[bitfield(u64)]
#[derive(Inspect)]
pub struct CommandAddress {
    pub low: u32,
    pub high: u32,
}

/// RBCtl, Table 9.
#[bitfield(u32)]
pub struct RingControl {
    pub low_free_interrupt_enable: bool,
    pub high_free_interrupt_enable: bool,
    #[bits(6)]
    reserved_low: u8,
    pub low_resume: bool,
    pub high_resume: bool,
    #[bits(19)]
    reserved_high: u32,
    pub clear_interrupt_status: bool,
    pub active: bool,
    pub host_owned: bool,
}

impl RingControl {
    pub fn is_valid(self) -> bool {
        self.host_owned() && self.active() && self.reserved_low() == 0 && self.reserved_high() == 0
    }
}

/// RBTail, Table 10.
#[bitfield(u32)]
pub struct RingTail {
    pub low: u8,
    reserved_low: u8,
    pub high: u8,
    reserved_high: u8,
}

impl RingTail {
    pub fn clear_reserved(self) -> Self {
        self.with_reserved_low(0).with_reserved_high(0)
    }
}

/// RBHead, Table 11.
#[bitfield(u32)]
pub struct RingHead {
    pub low: u8,
    #[bits(3)]
    _reserved_low: u8,
    pub low_running: bool,
    #[bits(4)]
    _reserved_middle: u8,
    pub high: u8,
    #[bits(3)]
    _reserved_high: u8,
    pub high_running: bool,
    pub all_empty: bool,
    pub command_done: bool,
    pub queue_paused: bool,
    pub queue_near_empty: bool,
}

#[bitfield(u32)]
#[derive(Inspect)]
pub struct InterruptBits {
    #[bits(1)]
    _reserved_low: u8,
    pub complete: bool,
    #[bits(30)]
    _reserved_high: u32,
}

#[bitfield(u32)]
pub struct Features {
    pub sev: bool,
    #[bits(6)]
    _reserved_low: u8,
    pub security_reporting_valid: bool,
    #[bits(24)]
    _reserved_high: u32,
}

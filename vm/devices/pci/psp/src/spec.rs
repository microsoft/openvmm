// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! SEV mailbox fields and the Milan PCI register map.

// Milan (1022:1486) BAR 2 offsets, as used by Linux's PSP v2 driver.
pub const BAR: u8 = 2;
pub const BAR_SIZE: u64 = 0x20000;
pub const CMD_RESP: u64 = 0x10980;
pub const CMD_ADDR_LO: u64 = 0x109e0;
pub const CMD_ADDR_HI: u64 = 0x109e4;
pub const FEATURE: u64 = 0x109fc;
pub const INT_ENABLE: u64 = 0x10690;
pub const INT_STATUS: u64 = 0x10694;
pub const COMPLETE: u32 = 1 << 1;

// AMD SEV API (55766 rev. 3.24), Chapter 4.
pub const RESPONSE: u32 = 1 << 31;
pub const IOC: u32 = 1;
pub const COMMAND_ID_MASK: u32 = 0x3ff;
pub const RESERVED_COMMAND_BIT: u32 = 1 << 26;
pub const RING_BUFFER: u32 = 0xf;
pub const RING_CONTROL_MASK: u32 = 0xe0000303;
pub const RING_TAIL_MASK: u32 = 0x00ff00ff;

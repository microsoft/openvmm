// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Virtio memory device definitions from OASIS VIRTIO v1.4 CS01.

use crate::u16_le;
use crate::u64_le;
use open_enum::open_enum;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

/// The configuration's node ID is a valid ACPI proximity domain.
pub const ACPI_PXM: u32 = 1 << 0;
/// The driver must not access unplugged memory.
pub const UNPLUGGED_INACCESSIBLE: u32 = 1 << 1;
/// Plugged memory survives suspend-to-RAM.
pub const PERSISTENT_SUSPEND: u32 = 1 << 2;

pub const ACK: u16 = 0;
pub const NACK: u16 = 1;
pub const BUSY: u16 = 2;
pub const ERROR: u16 = 3;

open_enum! {
    /// Guest-request virtqueue command.
    pub enum RequestType: u16 {
        PLUG = 0,
        UNPLUG = 1,
        UNPLUG_ALL = 2,
        STATE = 3,
    }
}

open_enum! {
    /// Block state returned by a successful STATE request.
    pub enum State: u16 {
        PLUGGED = 0,
        UNPLUGGED = 1,
        MIXED = 2,
    }
}

/// Guest request. UNPLUG_ALL ignores all fields except `kind`.
#[repr(C)]
#[derive(Default, FromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct Request {
    pub kind: u16_le,
    pub padding: [u8; 6],
    pub address: u64_le,
    pub blocks: u16_le,
    pub padding2: [u8; 6],
}

/// Device response. `state` is meaningful only for an acknowledged STATE request.
#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout)]
pub struct Response {
    pub status: u16_le,
    pub padding: [u8; 6],
    pub state: u16_le,
}

impl Response {
    /// Creates a response with zeroed padding and request-specific data.
    pub fn new(status: u16) -> Self {
        Self {
            status: status.into(),
            padding: [0; 6],
            state: 0.into(),
        }
    }
}

/// Read-only device configuration.
#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout)]
pub struct Config {
    pub block_size: u64_le,
    pub node_id: u16_le,
    pub padding: [u8; 6],
    pub address: u64_le,
    pub region_size: u64_le,
    pub usable_region_size: u64_le,
    pub plugged_size: u64_le,
    pub requested_size: u64_le,
}

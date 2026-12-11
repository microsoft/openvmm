// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hyper-V dynamic memory 2.0 wire encoding. No balloon requests are emitted.

use memory_range::MemoryRange;
use thiserror::Error;

pub const MAX_MESSAGE: usize = 4096;
pub const VERSION: u32 = 0x0002_0000;
pub const LARGE_PAGE: u64 = 2 * 1024 * 1024;
pub const BATCH: u64 = 128 * 1024 * 1024;
pub const CAP_HOT_ADD: u64 = 1 << 1;
pub const CAP_HOT_REMOVE: u64 = 1 << 6;
pub const CAPABILITIES_ACCEPTED: u64 = 1;
pub const USE_HOT_REMOVE: u64 = 1 << 1;
pub const SUPPRESS_PRESSURE_REPORTS: u64 = 1 << 2;
pub const REMOVE_QOS_LARGE: u32 = 1;
pub const REMOVE_QOS_LOCAL: u32 = 1 << 1;
pub const MAX_READD_RANGES: usize = (MAX_MESSAGE - 16) / 8;
const _: () = assert!(BATCH / LARGE_PAGE <= MAX_READD_RANGES as u64);
pub const VERSION_REQUEST: u16 = 1;
pub const VERSION_RESPONSE: u16 = 2;
pub const CAPABILITIES_REPORT: u16 = 3;
pub const CAPABILITIES_RESPONSE: u16 = 4;
pub const STATUS_REPORT: u16 = 5;
pub const UNBALLOON_REQUEST: u16 = 8;
pub const UNBALLOON_RESPONSE: u16 = 9;
pub const HOT_ADD_REQUEST: u16 = 10;
pub const HOT_ADD_RESPONSE: u16 = 11;
pub const REMOVE_REQUEST: u16 = 13;
pub const REMOVE_RESPONSE: u16 = 14;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid dynamic memory message size or reserved bits")]
    InvalidMessage,
    #[error("unexpected dynamic memory message or transaction")]
    UnexpectedMessage,
    #[error("guest returned invalid, overlapping, nonlocal, or excessive memory ranges")]
    InvalidRanges,
    #[error("guest does not support balloon-free dynamic memory 2.0")]
    Unsupported,
}

pub struct Message<'a> {
    pub kind: u16,
    pub transaction: u32,
    pub body: &'a [u8],
}

impl<'a> Message<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < 8
            || bytes.len() > MAX_MESSAGE
            || !bytes.len().is_multiple_of(8)
            || usize::from(u16::from_le_bytes([bytes[2], bytes[3]])) != bytes.len()
        {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(Self {
            kind: u16::from_le_bytes([bytes[0], bytes[1]]),
            transaction: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            body: &bytes[8..],
        })
    }

    pub fn exact(&self, len: usize) -> Result<(), ProtocolError> {
        if self.body.len() != len {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(())
    }

    pub fn u32(&self, offset: usize) -> Result<u32, ProtocolError> {
        let value = self
            .body
            .get(offset..offset + 4)
            .ok_or(ProtocolError::InvalidMessage)?;
        Ok(u32::from_le_bytes(
            value
                .try_into()
                .map_err(|_| ProtocolError::InvalidMessage)?,
        ))
    }

    pub fn u64(&self, offset: usize) -> Result<u64, ProtocolError> {
        let value = self
            .body
            .get(offset..offset + 8)
            .ok_or(ProtocolError::InvalidMessage)?;
        Ok(u64::from_le_bytes(
            value
                .try_into()
                .map_err(|_| ProtocolError::InvalidMessage)?,
        ))
    }
}

pub fn packet(kind: u16, transaction: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(8 + body.len());
    bytes.extend(kind.to_le_bytes());
    bytes.extend(((8 + body.len()) as u16).to_le_bytes());
    bytes.extend(transaction.to_le_bytes());
    bytes.extend(body);
    bytes
}

pub fn range_bits(range: MemoryRange) -> u64 {
    (range.start() >> 12) | ((range.len() >> 12) << 40)
}

pub fn decode_range(bits: u64) -> Result<MemoryRange, ProtocolError> {
    let address = (bits & ((1 << 40) - 1)) << 12;
    let len = (bits >> 40) << 12;
    if len == 0 || !address.is_multiple_of(LARGE_PAGE) || !len.is_multiple_of(LARGE_PAGE) {
        return Err(ProtocolError::InvalidRanges);
    }
    Ok(MemoryRange::new(address..address + len))
}

pub fn overlaps(a: MemoryRange, b: MemoryRange) -> bool {
    a.start() < b.end() && b.start() < a.end()
}

pub fn contains(outer: MemoryRange, inner: MemoryRange) -> bool {
    outer.start() <= inner.start() && inner.end() <= outer.end()
}

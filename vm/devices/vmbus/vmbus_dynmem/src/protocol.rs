// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hyper-V dynamic memory wire definitions and structural validation.
//!
//! Payload types exclude the common header. Allocation policy, supported
//! capabilities, and transaction ordering belong to the device.

use bitfield_struct::bitfield;
use memory_range::MemoryRange;
use open_enum::open_enum;
use thiserror::Error;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

pub const MAX_MESSAGE: usize = 4096;
pub const VERSION_2_0: u32 = 0x0002_0000;
pub const PAGE_SIZE: u64 = 4096;
pub const MAX_PAGE_NUMBER: u64 = (1 << 40) - 1;
pub const MAX_ADDRESS: u64 = (MAX_PAGE_NUMBER + 1) * PAGE_SIZE;
pub const MAX_READD_RANGES: usize =
    (MAX_MESSAGE - size_of::<Header>() - size_of::<ReaddRequest>()) / size_of::<PageRange>();

open_enum! {
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub enum MessageType: u16 {
        ERROR = 0,
        VERSION_REQUEST = 1,
        VERSION_RESPONSE = 2,
        CAPABILITIES_REPORT = 3,
        CAPABILITIES_RESPONSE = 4,
        STATUS_REPORT = 5,
        BALLOON_REQUEST = 6,
        BALLOON_RESPONSE = 7,
        UNBALLOON_REQUEST = 8,
        UNBALLOON_RESPONSE = 9,
        HOT_ADD_REQUEST = 10,
        HOT_ADD_RESPONSE = 11,
        INFORMATION = 12,
        REMOVE_REQUEST = 13,
        REMOVE_RESPONSE = 14,
    }
}

open_enum! {
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub enum HotAddResult: u32 {
        FAILURE = 0,
        SUCCESS = 1,
    }
}

open_enum! {
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub enum RemoveResult: u32 {
        SUCCESS = 0,
        FAILURE = 1,
        INSUFFICIENT_RESOURCES = 2,
    }
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid dynamic memory message size or reserved bits")]
    InvalidMessage,
    #[error("expected {expected:?}, received {actual:?}")]
    MessageType {
        expected: MessageType,
        actual: MessageType,
    },
    #[error("invalid dynamic memory page range")]
    InvalidRange,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct Header {
    pub message_type: MessageType,
    pub size: u16,
    /// Windows stamps a sender-local sequence number on responses.
    pub transaction: u32,
}

#[bitfield(u32)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct VersionRequestFlags {
    pub last_attempt: bool,
    #[bits(31)]
    reserved: u32,
}

#[bitfield(u64)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct VersionResponseFlags {
    pub accepted: bool,
    #[bits(63)]
    reserved: u64,
}

#[bitfield(u64)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct Capabilities {
    pub balloon: bool,
    pub hot_add: bool,
    #[bits(4)]
    pub hot_add_alignment_power: u8,
    pub hot_remove: bool,
    pub huge_page_allocations: bool,
    #[bits(56)]
    reserved: u64,
}

impl Capabilities {
    pub fn hot_add_alignment(self) -> u64 {
        (1024 * 1024u64) << self.hot_add_alignment_power()
    }
}

#[bitfield(u64)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct CapabilitiesResponseFlags {
    pub accepted: bool,
    pub hot_remove: bool,
    pub suppress_pressure_reports: bool,
    #[bits(61)]
    reserved: u64,
}

#[bitfield(u32)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct RemoveQos {
    pub large: bool,
    pub local: bool,
    pub huge: bool,
    #[bits(29)]
    reserved: u32,
}

#[bitfield(u64)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct RemoveResponseFlags {
    pub more_pages: bool,
    #[bits(63)]
    reserved: u64,
}

#[bitfield(u32)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct ReaddFlags {
    pub more_pages: bool,
    #[bits(31)]
    reserved: u32,
}

#[bitfield(u64)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct PageRange {
    #[bits(40)]
    pub start_page: u64,
    #[bits(24)]
    pub page_count: u32,
}

impl TryFrom<MemoryRange> for PageRange {
    type Error = ProtocolError;

    fn try_from(range: MemoryRange) -> Result<Self, Self::Error> {
        if range.is_empty()
            || !range.start().is_multiple_of(PAGE_SIZE)
            || !range.len().is_multiple_of(PAGE_SIZE)
            || range.end() > MAX_ADDRESS
            || range.len() / PAGE_SIZE >= (1 << 24)
        {
            return Err(ProtocolError::InvalidRange);
        }
        Ok(Self::new()
            .with_start_page(range.start() / PAGE_SIZE)
            .with_page_count((range.len() / PAGE_SIZE) as u32))
    }
}

impl TryFrom<PageRange> for MemoryRange {
    type Error = ProtocolError;

    fn try_from(range: PageRange) -> Result<Self, Self::Error> {
        let start = range.start_page();
        let end = start + u64::from(range.page_count());
        if range.page_count() == 0 || end > MAX_PAGE_NUMBER + 1 {
            return Err(ProtocolError::InvalidRange);
        }
        Ok(Self::new(start * PAGE_SIZE..end * PAGE_SIZE))
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct VersionRequest {
    pub version: u32,
    pub flags: VersionRequestFlags,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct VersionResponse {
    pub flags: VersionResponseFlags,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct CapabilitiesReport {
    pub capabilities: Capabilities,
    pub minimum_page_count: u64,
    pub maximum_page_number: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct CapabilitiesResponse {
    pub flags: CapabilitiesResponseFlags,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct StatusReport {
    pub available: u64,
    pub committed: u64,
    pub page_file_size: u64,
    pub zero_free: u64,
    pub page_file_writes: u32,
    pub io_diff: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct RemoveRequest {
    pub virtual_node: u32,
    pub page_count: u32,
    pub qos: RemoveQos,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct RemoveResponse {
    pub result: RemoveResult,
    pub range_count: u32,
    pub flags: RemoveResponseFlags,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct HotAddRequest {
    pub range: PageRange,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct HotAddResponse {
    pub page_count: u32,
    pub result: HotAddResult,
}

/// Re-adds removed pages when hot-remove is negotiated, despite its wire name.
#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct ReaddRequest {
    pub flags: ReaddFlags,
    pub range_count: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct ReaddResponse {}

/// A fixed-size payload and its wire message type.
pub trait FixedMessage: FromBytes + IntoBytes + Immutable + KnownLayout {
    const TYPE: MessageType;

    fn validate(&self) -> Result<(), ProtocolError> {
        Ok(())
    }

    fn encode(&self, transaction: u32) -> Result<OutgoingMessage, ProtocolError> {
        self.validate()?;
        encode_parts(Self::TYPE, transaction, self.as_bytes(), &[])
    }
}

impl FixedMessage for VersionRequest {
    const TYPE: MessageType = MessageType::VERSION_REQUEST;

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.flags.reserved() != 0 {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(())
    }
}
impl FixedMessage for VersionResponse {
    const TYPE: MessageType = MessageType::VERSION_RESPONSE;

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.flags.reserved() != 0 {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(())
    }
}
impl FixedMessage for CapabilitiesReport {
    const TYPE: MessageType = MessageType::CAPABILITIES_REPORT;
}
impl FixedMessage for CapabilitiesResponse {
    const TYPE: MessageType = MessageType::CAPABILITIES_RESPONSE;

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.flags.reserved() != 0 {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(())
    }
}
impl FixedMessage for StatusReport {
    const TYPE: MessageType = MessageType::STATUS_REPORT;
}
impl FixedMessage for RemoveRequest {
    const TYPE: MessageType = MessageType::REMOVE_REQUEST;

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.reserved != 0 || self.qos.reserved() != 0 {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(())
    }
}
impl FixedMessage for HotAddRequest {
    const TYPE: MessageType = MessageType::HOT_ADD_REQUEST;
}
impl FixedMessage for HotAddResponse {
    const TYPE: MessageType = MessageType::HOT_ADD_RESPONSE;

    fn validate(&self) -> Result<(), ProtocolError> {
        if self.result != HotAddResult::SUCCESS
            && (self.result != HotAddResult::FAILURE || self.page_count != 0)
        {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(())
    }
}
impl FixedMessage for ReaddResponse {
    const TYPE: MessageType = MessageType::UNBALLOON_RESPONSE;
}

/// A fixed prefix followed by an array of page ranges.
pub trait RangeMessage: FromBytes + IntoBytes + Immutable + KnownLayout + Copy {
    const TYPE: MessageType;
    fn range_count(&self) -> u32;
    fn with_range_count(self, count: u32) -> Self;
    fn validate(&self) -> Result<(), ProtocolError>;

    /// Sets the wire range count from the supplied array.
    fn encode(
        self,
        transaction: u32,
        ranges: &[PageRange],
    ) -> Result<OutgoingMessage, ProtocolError> {
        let prefix = self.with_range_count(
            ranges
                .len()
                .try_into()
                .map_err(|_| ProtocolError::InvalidMessage)?,
        );
        prefix.validate()?;
        encode_parts(Self::TYPE, transaction, prefix.as_bytes(), ranges)
    }
}

impl RangeMessage for RemoveResponse {
    const TYPE: MessageType = MessageType::REMOVE_RESPONSE;
    fn range_count(&self) -> u32 {
        self.range_count
    }
    fn with_range_count(self, range_count: u32) -> Self {
        Self {
            range_count,
            ..self
        }
    }
    fn validate(&self) -> Result<(), ProtocolError> {
        if self.flags.reserved() != 0
            || (self.flags.more_pages() && self.range_count == 0)
            || (self.result != RemoveResult::SUCCESS
                && (self.range_count != 0 || self.flags.more_pages()))
        {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(())
    }
}

impl RangeMessage for ReaddRequest {
    const TYPE: MessageType = MessageType::UNBALLOON_REQUEST;
    fn range_count(&self) -> u32 {
        self.range_count
    }
    fn with_range_count(self, range_count: u32) -> Self {
        Self {
            range_count,
            ..self
        }
    }
    fn validate(&self) -> Result<(), ProtocolError> {
        if self.flags.reserved() != 0 {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(())
    }
}

pub struct RangedMessage<T> {
    pub message: T,
    pub ranges: Vec<PageRange>,
}

/// A validated envelope whose payload can be decoded as a typed message.
pub struct Message<'a> {
    pub header: Header,
    body: &'a [u8],
}

impl<'a> Message<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ProtocolError> {
        let (header, body) =
            Header::read_from_prefix(bytes).map_err(|_| ProtocolError::InvalidMessage)?;
        if bytes.len() > MAX_MESSAGE
            || !bytes.len().is_multiple_of(size_of::<Header>())
            || usize::from(header.size) != bytes.len()
        {
            return Err(ProtocolError::InvalidMessage);
        }
        Ok(Self { header, body })
    }

    fn expect_type(&self, expected: MessageType) -> Result<(), ProtocolError> {
        if self.header.message_type != expected {
            return Err(ProtocolError::MessageType {
                expected,
                actual: self.header.message_type,
            });
        }
        Ok(())
    }

    pub fn read<T: FixedMessage>(&self) -> Result<T, ProtocolError> {
        self.expect_type(T::TYPE)?;
        let message = T::read_from_bytes(self.body).map_err(|_| ProtocolError::InvalidMessage)?;
        message.validate()?;
        Ok(message)
    }

    pub fn read_ranges<T: RangeMessage>(&self) -> Result<RangedMessage<T>, ProtocolError> {
        self.expect_type(T::TYPE)?;
        let (message, bytes) =
            T::read_from_prefix(self.body).map_err(|_| ProtocolError::InvalidMessage)?;
        message.validate()?;
        if !bytes.len().is_multiple_of(size_of::<PageRange>())
            || message.range_count() as usize != bytes.len() / size_of::<PageRange>()
        {
            return Err(ProtocolError::InvalidMessage);
        }
        let ranges = bytes
            .chunks_exact(size_of::<PageRange>())
            .map(|bytes| {
                PageRange::read_from_bytes(bytes).map_err(|_| ProtocolError::InvalidMessage)
            })
            .collect::<Result<_, _>>()?;
        Ok(RangedMessage { message, ranges })
    }
}

/// An encoded message whose header and payload cannot be modified independently.
#[derive(Clone)]
pub struct OutgoingMessage {
    header: Header,
    bytes: Vec<u8>,
}

impl OutgoingMessage {
    /// Validates and reconstructs a saved host packet through its typed codec.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let packet = Message::parse(bytes)?;
        let transaction = packet.header.transaction;
        match packet.header.message_type {
            MessageType::VERSION_RESPONSE => packet.read::<VersionResponse>()?.encode(transaction),
            MessageType::CAPABILITIES_RESPONSE => {
                packet.read::<CapabilitiesResponse>()?.encode(transaction)
            }
            MessageType::HOT_ADD_REQUEST => packet.read::<HotAddRequest>()?.encode(transaction),
            MessageType::REMOVE_REQUEST => packet.read::<RemoveRequest>()?.encode(transaction),
            MessageType::UNBALLOON_REQUEST => {
                let packet = packet.read_ranges::<ReaddRequest>()?;
                packet.message.encode(transaction, &packet.ranges)
            }
            _ => Err(ProtocolError::InvalidMessage),
        }
    }

    pub fn header(&self) -> &Header {
        &self.header
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    #[cfg(test)]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

fn encode_parts(
    message_type: MessageType,
    transaction: u32,
    body: &[u8],
    ranges: &[PageRange],
) -> Result<OutgoingMessage, ProtocolError> {
    let size = size_of::<Header>()
        .checked_add(body.len())
        .and_then(|size| size.checked_add(size_of_val(ranges)))
        .filter(|&size| size <= MAX_MESSAGE && size.is_multiple_of(size_of::<Header>()))
        .ok_or(ProtocolError::InvalidMessage)?;
    let header = Header {
        message_type,
        size: size as u16,
        transaction,
    };
    let mut bytes = Vec::with_capacity(size);
    bytes.extend_from_slice(header.as_bytes());
    bytes.extend_from_slice(body);
    bytes.extend_from_slice(ranges.as_bytes());
    Ok(OutgoingMessage { header, bytes })
}

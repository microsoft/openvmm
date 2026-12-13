// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The microVM restore packet and the time sample of the NVX time ABI, as the
//! guest reads them through the portb device, and the platform resource that
//! pairs each time sample's host UTC with the guest clock: the guest TSC in
//! the time ABI's raw-TSC mode, and the partition's reference time in its
//! reference-time mode.
//!
//! Every byte the guest reads is a port exit, so the records are compact and
//! readable four bytes at a time.

use mesh::MeshPayload;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::sync::Arc;
use thiserror::Error;
use vm_resource::CanResolveTo;
use vm_resource::ResourceKind;

/// The restore packet magic.
pub const RESTORE_PACKET_MAGIC: [u8; 3] = *b"OVR";
/// The restore packet version.
pub const RESTORE_PACKET_VERSION: u8 = 1;
/// The length of the restore packet header.
pub const RESTORE_PACKET_HEADER_LEN: usize = 24;
/// The length of one memory range record.
pub const RESTORE_RANGE_LEN: usize = 16;
/// The length of the restore entropy.
pub const RESTORE_ENTROPY_LEN: usize = 64;
/// The length of the DNS server record, which follows the entropy: an IPv6
/// address, or an IPv4 address and twelve zero bytes, or zeros without a DNS
/// server.
pub const RESTORE_DNS_SERVER_LEN: usize = 16;
/// The length of the activation record's length field, which follows the
/// DNS server record in a packet with [`FLAG_ACTIVATION`], and keeps the
/// record's bytes aligned to the guest's four-byte reads.
pub const RESTORE_ACTIVATION_LENGTH_LEN: usize = 4;
/// The most bytes of an activation record.
pub const MAX_RESTORE_ACTIVATION_LEN: usize = 1024;
/// The most memory ranges a packet can carry.
pub const MAX_RESTORE_RANGES: usize = u8::MAX as usize;
/// The online VP targets a packet can carry; 0 means no processor target.
pub const VALID_ONLINE_VP_COUNTS: [u8; 5] = [0, 1, 2, 4, 8];
/// The largest rate deviation magnitude: 250 ppm scaled by 2^16.
pub const MAX_RATE_DEVIATION: i32 = 250 * 65_536;

/// `D` came from the UTC delta.
pub const FLAG_DOWNTIME_UTC: u8 = 1 << 0;
/// An explicit RAM target was requested.
pub const FLAG_MEMORY_TARGET: u8 = 1 << 1;
/// Host input is gated until the guest acknowledges through port `0x605`.
pub const FLAG_ACK_REQUIRED: u8 = 1 << 2;
/// A test hook altered time ABI behavior.
pub const FLAG_TEST_HOOKS: u8 = 1 << 3;
/// The network byte and the DNS server carry the network settings of a
/// restore that replaces the network policy of a snapshot without a tier.
/// Without it, both are zero.
pub const FLAG_NETWORK: u8 = 1 << 4;
/// The packet ends with the activation record of a platform clone, which
/// the launcher supplied: its length, a little-endian `u32` from 1 to
/// [`MAX_RESTORE_ACTIVATION_LEN`], then its bytes, which OpenVMM passes to
/// the guest without reading them. A guest that predates the flag refuses
/// the packet by its reserved bit, rather than ignore the record.
pub const FLAG_ACTIVATION: u8 = 1 << 5;
const RESTORE_PACKET_FLAGS: u8 = FLAG_DOWNTIME_UTC
    | FLAG_MEMORY_TARGET
    | FLAG_ACK_REQUIRED
    | FLAG_TEST_HOOKS
    | FLAG_NETWORK
    | FLAG_ACTIVATION;

/// The bits of the network byte that give the family of the DNS server: 0
/// for none, [`NETWORK_DNS_IPV4`], or [`NETWORK_DNS_IPV6`].
pub const NETWORK_DNS_MASK: u8 = 0x3;
/// The network byte's family of an IPv4 DNS server.
pub const NETWORK_DNS_IPV4: u8 = 1;
/// The network byte's family of an IPv6 DNS server.
pub const NETWORK_DNS_IPV6: u8 = 2;
/// The network byte's bit that asks the guest to announce its listeners.
pub const NETWORK_ANNOUNCE_LISTENERS: u8 = 1 << 2;
const NETWORK_BITS: u8 = NETWORK_DNS_MASK | NETWORK_ANNOUNCE_LISTENERS;

/// The portb selector of the restore packet.
pub const RESTORE_PACKET_SELECT: u8 = 0xa5;
/// The portb selector of the generation ID.
pub const GENERATION_ID_SELECT: u8 = 0xa6;
/// The portb selector that latches a time sample.
pub const TIME_SAMPLE_SELECT: u8 = 0xa7;
/// The port of the time-sample window.
pub const TIME_WINDOW_PORT: u16 = 0xeb;
/// The portb status bit advertising the time-sample window.
pub const STATUS_TIME_SAMPLE_AVAILABLE: u8 = 1 << 6;
/// The time sample version.
pub const TIME_SAMPLE_VERSION: u8 = 1;
/// The length of a time sample.
pub const TIME_SAMPLE_LEN: usize = 48;
/// The encoding of an unknown bound in a time sample.
pub const TIME_SAMPLE_UNKNOWN: u32 = u32::MAX;

/// A restore packet or time sample is malformed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RestorePacketError {
    /// The record is shorter than its header.
    #[error("record is {0} bytes, shorter than its header")]
    Truncated(usize),
    /// The magic is wrong.
    #[error("bad restore packet magic")]
    Magic,
    /// The version is not supported.
    #[error("unsupported version {0}")]
    Version(u8),
    /// Reserved flag bits or bytes are set.
    #[error("reserved bits are set")]
    Reserved,
    /// The online VP target is not 0, 1, 2, 4, or 8.
    #[error("invalid online VP target {0}")]
    OnlineVpCount(u8),
    /// Memory ranges without a memory target, or too many ranges.
    #[error("invalid memory range count {0}")]
    MemoryRanges(usize),
    /// The generation counter of a restore is zero.
    #[error("restore generation is zero")]
    Generation,
    /// The rate deviation is beyond the tolerance.
    #[error("rate deviation {0} is beyond the tolerance")]
    RateDeviation(i32),
    /// The host clock status of a time sample is unknown to this version.
    #[error("unknown host clock status {0}")]
    Status(u8),
    /// The network byte sets reserved bits, or names no DNS server family.
    #[error("invalid network byte {0:#04x}")]
    Network(u8),
    /// The DNS server is unspecified, pads an IPv4 address with a byte that is
    /// not zero, or is not zero although the network byte names no DNS server.
    #[error("invalid DNS server")]
    DnsServer,
    /// The activation record is empty, or longer than
    /// [`MAX_RESTORE_ACTIVATION_LEN`] bytes.
    #[error("activation record is {0} bytes, not 1 to {MAX_RESTORE_ACTIVATION_LEN}")]
    Activation(usize),
    /// The record length does not match its counts.
    #[error("record is {actual} bytes, expected {expected}")]
    Length {
        /// The expected length.
        expected: usize,
        /// The actual length.
        actual: usize,
    },
}

/// A guest RAM range in the restore packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, MeshPayload)]
pub struct RestoreMemoryRange {
    /// The first guest physical address.
    pub gpa_start: u64,
    /// The length in bytes.
    pub length: u64,
}

/// The DNS server of a [`RestoreNetwork`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, MeshPayload)]
pub enum RestoreDnsServer {
    /// An IPv4 server.
    Ipv4(Ipv4Addr),
    /// An IPv6 server.
    Ipv6(Ipv6Addr),
}

impl From<IpAddr> for RestoreDnsServer {
    fn from(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(address) => Self::Ipv4(address),
            IpAddr::V6(address) => Self::Ipv6(address),
        }
    }
}

impl From<RestoreDnsServer> for IpAddr {
    fn from(server: RestoreDnsServer) -> Self {
        match server {
            RestoreDnsServer::Ipv4(address) => Self::V4(address),
            RestoreDnsServer::Ipv6(address) => Self::V6(address),
        }
    }
}

/// The network settings of a restore that replaces the network policy of a
/// snapshot without a tier, which the packet carries with [`FLAG_NETWORK`]:
/// what a cold boot under the new policy names on the guest's command line,
/// and the guest learns from no other source after such a restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, MeshPayload)]
pub struct RestoreNetwork {
    /// The guest's DNS server, one of its gateway's addresses, which a cold
    /// boot names with `virtnet_dns=`.
    pub dns_server: Option<RestoreDnsServer>,
    /// Whether the guest announces its listeners to its gateway, which a
    /// cold boot asks with `virtnet_ingress=`.
    pub announce_listeners: bool,
}

impl RestoreNetwork {
    /// Returns the network byte that encodes the settings.
    fn byte(&self) -> u8 {
        let dns = match self.dns_server {
            None => 0,
            Some(RestoreDnsServer::Ipv4(_)) => NETWORK_DNS_IPV4,
            Some(RestoreDnsServer::Ipv6(_)) => NETWORK_DNS_IPV6,
        };
        let announce = if self.announce_listeners {
            NETWORK_ANNOUNCE_LISTENERS
        } else {
            0
        };
        dns | announce
    }

    /// Returns the DNS server record that encodes the settings.
    fn dns_server_record(&self) -> [u8; RESTORE_DNS_SERVER_LEN] {
        let mut record = [0; RESTORE_DNS_SERVER_LEN];
        match self.dns_server {
            None => {}
            Some(RestoreDnsServer::Ipv4(address)) => record[..4].copy_from_slice(&address.octets()),
            Some(RestoreDnsServer::Ipv6(address)) => record = address.octets(),
        }
        record
    }

    /// Decodes the settings from the network byte `byte` and the DNS server
    /// record `record`.
    fn decode(byte: u8, record: &[u8; RESTORE_DNS_SERVER_LEN]) -> Result<Self, RestorePacketError> {
        if byte & !NETWORK_BITS != 0 {
            return Err(RestorePacketError::Network(byte));
        }
        let [a, b, c, d, padding @ ..] = *record;
        let dns_server = match byte & NETWORK_DNS_MASK {
            0 if *record == [0; RESTORE_DNS_SERVER_LEN] => None,
            NETWORK_DNS_IPV4 if padding == [0; RESTORE_DNS_SERVER_LEN - 4] => {
                Some(RestoreDnsServer::Ipv4(Ipv4Addr::new(a, b, c, d)))
            }
            NETWORK_DNS_IPV6 => Some(RestoreDnsServer::Ipv6(Ipv6Addr::from(*record))),
            NETWORK_DNS_MASK => return Err(RestorePacketError::Network(byte)),
            _ => return Err(RestorePacketError::DnsServer),
        };
        let network = Self {
            dns_server,
            announce_listeners: byte & NETWORK_ANNOUNCE_LISTENERS != 0,
        };
        network.validate()?;
        Ok(network)
    }

    /// Checks that the DNS server, if any, is not unspecified.
    fn validate(&self) -> Result<(), RestorePacketError> {
        if self
            .dns_server
            .is_some_and(|server| IpAddr::from(server).is_unspecified())
        {
            return Err(RestorePacketError::DnsServer);
        }
        Ok(())
    }
}

/// The restore packet fields the controller knows before the worker starts.
#[derive(Debug, Clone, PartialEq, Eq, MeshPayload)]
pub struct RestorePacketBase {
    /// The online VP target: 0 for none, else 1, 2, 4, or 8.
    pub online_vp_count: u8,
    /// Whether an explicit RAM target was requested.
    pub memory_target: bool,
    /// Whether the guest must acknowledge through port `0x605`.
    pub ack_required: bool,
    /// The generation counter `g` of the restored process, at least 1.
    pub generation: u32,
    /// The RAM ranges to online, only with a memory target.
    pub ranges: Vec<RestoreMemoryRange>,
    /// The restore entropy; its first 16 bytes are the generation ID.
    pub entropy: [u8; RESTORE_ENTROPY_LEN],
    /// The network settings of a restore that replaces the network policy of
    /// a snapshot without a tier, which set [`FLAG_NETWORK`].
    pub network: Option<RestoreNetwork>,
    /// The activation record of a platform clone, which sets
    /// [`FLAG_ACTIVATION`]: 1 to [`MAX_RESTORE_ACTIVATION_LEN`] bytes that
    /// the launcher supplied, which the guest decodes. The record carries no
    /// secret, since the packet is no confidential channel.
    pub activation: Option<Vec<u8>>,
}

impl RestorePacketBase {
    /// Checks the fields the packet encoding constrains.
    pub fn validate(&self) -> Result<(), RestorePacketError> {
        if !VALID_ONLINE_VP_COUNTS.contains(&self.online_vp_count) {
            return Err(RestorePacketError::OnlineVpCount(self.online_vp_count));
        }
        if self.ranges.len() > MAX_RESTORE_RANGES
            || (!self.memory_target && !self.ranges.is_empty())
        {
            return Err(RestorePacketError::MemoryRanges(self.ranges.len()));
        }
        if self.generation == 0 {
            return Err(RestorePacketError::Generation);
        }
        if let Some(network) = &self.network {
            network.validate()?;
        }
        if let Some(record) = &self.activation
            && !(1..=MAX_RESTORE_ACTIVATION_LEN).contains(&record.len())
        {
            return Err(RestorePacketError::Activation(record.len()));
        }
        Ok(())
    }

    /// Returns the encoded length of the packet.
    pub fn encoded_len(&self) -> usize {
        RESTORE_PACKET_HEADER_LEN
            + RESTORE_RANGE_LEN * self.ranges.len()
            + RESTORE_ENTROPY_LEN
            + RESTORE_DNS_SERVER_LEN
            + self
                .activation
                .as_ref()
                .map_or(0, |record| RESTORE_ACTIVATION_LENGTH_LEN + record.len())
    }
}

/// The time fields of the restore packet, sealed by the worker before the
/// first restored VP runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, MeshPayload)]
pub struct RestoreTimeRecord {
    /// The downtime `D`, in nanoseconds. In the reference-time mode, it is
    /// `max(D, 0)`, without a bound.
    pub downtime_ns: u64,
    /// Whether `D` came from the UTC delta.
    pub downtime_utc: bool,
    /// `(F_d - F_s) / F_s` in ppm scaled by 2^16. The reference-time mode
    /// reserves it, as 0: reference time runs at the hypervisor's rate on
    /// every host.
    pub rate_deviation: i32,
    /// Whether a test hook is active.
    pub test_hooks: bool,
}

/// A complete restore packet.
///
/// It carries no host UTC: the guest takes a time sample, which pairs host
/// UTC with its clock, to set its clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePacket {
    /// The controller's fields.
    pub base: RestorePacketBase,
    /// The worker's sealed time fields.
    pub time: RestoreTimeRecord,
}

impl RestorePacket {
    /// Encodes the packet.
    pub fn encode(&self) -> Result<Vec<u8>, RestorePacketError> {
        self.base.validate()?;
        if self.time.rate_deviation.unsigned_abs() > MAX_RATE_DEVIATION.unsigned_abs() {
            return Err(RestorePacketError::RateDeviation(self.time.rate_deviation));
        }
        let mut flags = 0;
        for (set, flag) in [
            (self.time.downtime_utc, FLAG_DOWNTIME_UTC),
            (self.base.memory_target, FLAG_MEMORY_TARGET),
            (self.base.ack_required, FLAG_ACK_REQUIRED),
            (self.time.test_hooks, FLAG_TEST_HOOKS),
            (self.base.network.is_some(), FLAG_NETWORK),
            (self.base.activation.is_some(), FLAG_ACTIVATION),
        ] {
            if set {
                flags |= flag;
            }
        }
        let mut bytes = Vec::with_capacity(self.base.encoded_len());
        bytes.extend_from_slice(&RESTORE_PACKET_MAGIC);
        bytes.extend_from_slice(&[
            RESTORE_PACKET_VERSION,
            flags,
            self.base.online_vp_count,
            self.base.ranges.len() as u8,
            self.base.network.map_or(0, |network| network.byte()),
        ]);
        bytes.extend_from_slice(&self.base.generation.to_le_bytes());
        bytes.extend_from_slice(&self.time.rate_deviation.to_le_bytes());
        bytes.extend_from_slice(&self.time.downtime_ns.to_le_bytes());
        for range in &self.base.ranges {
            bytes.extend_from_slice(&range.gpa_start.to_le_bytes());
            bytes.extend_from_slice(&range.length.to_le_bytes());
        }
        bytes.extend_from_slice(&self.base.entropy);
        bytes.extend_from_slice(
            &self
                .base
                .network
                .map_or([0; RESTORE_DNS_SERVER_LEN], |network| {
                    network.dns_server_record()
                }),
        );
        if let Some(record) = &self.base.activation {
            // The validation bounds the record by MAX_RESTORE_ACTIVATION_LEN,
            // which fits the length field.
            bytes.extend_from_slice(&(record.len() as u32).to_le_bytes());
            bytes.extend_from_slice(record);
        }
        debug_assert_eq!(bytes.len(), self.base.encoded_len());
        Ok(bytes)
    }

    /// Decodes and validates a packet.
    pub fn decode(bytes: &[u8]) -> Result<Self, RestorePacketError> {
        let header: &[u8; RESTORE_PACKET_HEADER_LEN] = bytes
            .get(..RESTORE_PACKET_HEADER_LEN)
            .and_then(|header| header.try_into().ok())
            .ok_or(RestorePacketError::Truncated(bytes.len()))?;
        if header[..3] != RESTORE_PACKET_MAGIC {
            return Err(RestorePacketError::Magic);
        }
        if header[3] != RESTORE_PACKET_VERSION {
            return Err(RestorePacketError::Version(header[3]));
        }
        let flags = header[4];
        if flags & !RESTORE_PACKET_FLAGS != 0 {
            return Err(RestorePacketError::Reserved);
        }
        let range_count = usize::from(header[6]);
        let entropy_offset = RESTORE_PACKET_HEADER_LEN + RESTORE_RANGE_LEN * range_count;
        let dns_server_offset = entropy_offset + RESTORE_ENTROPY_LEN;
        let activation_offset = dns_server_offset + RESTORE_DNS_SERVER_LEN;
        let record_offset = activation_offset + RESTORE_ACTIVATION_LENGTH_LEN;
        let expected = if flags & FLAG_ACTIVATION != 0 {
            let length: &[u8; RESTORE_ACTIVATION_LENGTH_LEN] = bytes
                .get(activation_offset..record_offset)
                .and_then(|length| length.try_into().ok())
                .ok_or(RestorePacketError::Length {
                    expected: record_offset,
                    actual: bytes.len(),
                })?;
            // A length beyond the bound fails before the packet's length
            // is checked against it.
            let length = u32::from_le_bytes(*length);
            let length = usize::try_from(length)
                .ok()
                .filter(|length| *length <= MAX_RESTORE_ACTIVATION_LEN)
                .ok_or(RestorePacketError::Activation(length as usize))?;
            record_offset + length
        } else {
            activation_offset
        };
        if bytes.len() != expected {
            return Err(RestorePacketError::Length {
                expected,
                actual: bytes.len(),
            });
        }
        let u32_at =
            |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let u64_at =
            |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        let ranges = (0..range_count)
            .map(|i| {
                let offset = RESTORE_PACKET_HEADER_LEN + RESTORE_RANGE_LEN * i;
                RestoreMemoryRange {
                    gpa_start: u64_at(offset),
                    length: u64_at(offset + 8),
                }
            })
            .collect();
        let dns_server_record: &[u8; RESTORE_DNS_SERVER_LEN] = bytes
            [dns_server_offset..activation_offset]
            .try_into()
            .unwrap();
        let network = if flags & FLAG_NETWORK != 0 {
            Some(RestoreNetwork::decode(header[7], dns_server_record)?)
        } else if header[7] != 0 || *dns_server_record != [0; RESTORE_DNS_SERVER_LEN] {
            return Err(RestorePacketError::Reserved);
        } else {
            None
        };
        let activation = (flags & FLAG_ACTIVATION != 0).then(|| bytes[record_offset..].to_vec());
        let packet = Self {
            base: RestorePacketBase {
                online_vp_count: header[5],
                memory_target: flags & FLAG_MEMORY_TARGET != 0,
                ack_required: flags & FLAG_ACK_REQUIRED != 0,
                generation: u32_at(8),
                ranges,
                entropy: bytes[entropy_offset..dns_server_offset].try_into().unwrap(),
                network,
                activation,
            },
            time: RestoreTimeRecord {
                downtime_ns: u64_at(16),
                downtime_utc: flags & FLAG_DOWNTIME_UTC != 0,
                rate_deviation: u32_at(12) as i32,
                test_hooks: flags & FLAG_TEST_HOOKS != 0,
            },
        };
        packet.base.validate()?;
        if packet.time.rate_deviation.unsigned_abs() > MAX_RATE_DEVIATION.unsigned_abs() {
            return Err(RestorePacketError::RateDeviation(
                packet.time.rate_deviation,
            ));
        }
        Ok(packet)
    }
}

/// The status of host UTC in a time sample, as the host's time service
/// reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostClockStatus {
    /// The host does not report its clock's status.
    Unknown,
    /// A time service synchronizes host UTC with a reference.
    Synchronized,
    /// No time service synchronizes host UTC, which runs on its own.
    FreeRunning,
    /// The host reports a fault of its clock.
    Unreliable,
}

impl HostClockStatus {
    /// Returns the encoding of the status.
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Synchronized => 1,
            Self::FreeRunning => 2,
            Self::Unreliable => 3,
        }
    }

    /// Returns the status that `byte` encodes, if any.
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Unknown),
            1 => Some(Self::Synchronized),
            2 => Some(Self::FreeRunning),
            3 => Some(Self::Unreliable),
            _ => None,
        }
    }
}

/// The host's fields of a time sample: host UTC paired with the guest clock,
/// and the discipline of host UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostTimeFields {
    /// Host UTC at the latch, in nanoseconds since the Unix epoch.
    pub utc_ns: u64,
    /// The guest clock at the instant of `utc_ns`: the guest TSC in the time
    /// ABI's raw-TSC mode, and the partition's reference time, in 100 ns
    /// units, in its reference-time mode.
    pub guest_clock: u64,
    /// The most the instants of `guest_clock` and `utc_ns` can differ, in
    /// nanoseconds.
    pub pairing_ns: u32,
    /// The status of host UTC.
    pub status: HostClockStatus,
    /// A counter that changes when host UTC steps, the host resumes from a
    /// suspension, or the guest clock's relation to the host's changes: the
    /// guest TSC's offset from the host TSC, or reference time, which a
    /// capture's rollback resumes from where the capture stopped it.
    pub disruption: u32,
    /// How fast host UTC runs against the guest clock, minus one, in ppm
    /// scaled by 2^16: against the guest TSC counted at the declared rate `F`,
    /// or against reference time.
    pub correction: i64,
    /// A bound on the error of `correction`, in ppm scaled by 2^16, if
    /// known.
    pub correction_bound: Option<u32>,
    /// The time service's bound on the error of host UTC, in microseconds,
    /// if it reports one.
    pub max_error_us: Option<u32>,
}

/// A time sample, latched by selector [`TIME_SAMPLE_SELECT`] and
/// read from port [`TIME_WINDOW_PORT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSample {
    /// Whether a test hook is active.
    pub test_hooks: bool,
    /// The generation counter `g` of this VM process.
    pub generation: u32,
    /// The host's fields.
    pub host: HostTimeFields,
}

/// Encodes an optional bound, saturating a known one below
/// [`TIME_SAMPLE_UNKNOWN`].
fn encode_bound(bound: Option<u32>) -> u32 {
    bound.map_or(TIME_SAMPLE_UNKNOWN, |bound| {
        bound.min(TIME_SAMPLE_UNKNOWN - 1)
    })
}

/// Decodes an optional bound.
fn decode_bound(value: u32) -> Option<u32> {
    (value != TIME_SAMPLE_UNKNOWN).then_some(value)
}

impl TimeSample {
    /// Encodes the sample.
    pub fn encode(&self) -> [u8; TIME_SAMPLE_LEN] {
        let host = &self.host;
        let mut bytes = [0; TIME_SAMPLE_LEN];
        bytes[0] = TIME_SAMPLE_VERSION;
        bytes[1] = if self.test_hooks { FLAG_TEST_HOOKS } else { 0 };
        bytes[2] = host.status.to_byte();
        bytes[4..8].copy_from_slice(&self.generation.to_le_bytes());
        bytes[8..16].copy_from_slice(&host.utc_ns.to_le_bytes());
        bytes[16..24].copy_from_slice(&host.guest_clock.to_le_bytes());
        bytes[24..28].copy_from_slice(&host.pairing_ns.to_le_bytes());
        bytes[28..32].copy_from_slice(&host.disruption.to_le_bytes());
        bytes[32..40].copy_from_slice(&host.correction.to_le_bytes());
        bytes[40..44].copy_from_slice(&encode_bound(host.correction_bound).to_le_bytes());
        bytes[44..48].copy_from_slice(&encode_bound(host.max_error_us).to_le_bytes());
        bytes
    }

    /// Decodes and validates a sample.
    pub fn decode(bytes: &[u8]) -> Result<Self, RestorePacketError> {
        let bytes: &[u8; TIME_SAMPLE_LEN] =
            bytes.try_into().map_err(|_| RestorePacketError::Length {
                expected: TIME_SAMPLE_LEN,
                actual: bytes.len(),
            })?;
        if bytes[0] != TIME_SAMPLE_VERSION {
            return Err(RestorePacketError::Version(bytes[0]));
        }
        if bytes[1] & !FLAG_TEST_HOOKS != 0 || bytes[3] != 0 {
            return Err(RestorePacketError::Reserved);
        }
        let status =
            HostClockStatus::from_byte(bytes[2]).ok_or(RestorePacketError::Status(bytes[2]))?;
        let u32_at =
            |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let u64_at =
            |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        Ok(Self {
            test_hooks: bytes[1] & FLAG_TEST_HOOKS != 0,
            generation: u32_at(4),
            host: HostTimeFields {
                utc_ns: u64_at(8),
                guest_clock: u64_at(16),
                pairing_ns: u32_at(24),
                status,
                disruption: u32_at(28),
                correction: u64_at(32) as i64,
                correction_bound: decode_bound(u32_at(40)),
                max_error_us: decode_bound(u32_at(44)),
            },
        })
    }
}

/// The platform's source of the host's fields of time samples, which pairs
/// host UTC with the guest clock.
pub trait TimeSampleSource: Send + Sync {
    /// Pairs host UTC with the guest clock now and reads the discipline of
    /// host UTC, or returns `None` if the host cannot, which leaves the time
    /// window empty.
    fn sample(&self) -> Option<HostTimeFields>;
}

/// The resource kind of the platform's [`TimeSampleSource`], which the
/// microVM portb device resolves from
/// [`PlatformResource`](vm_resource::PlatformResource).
pub enum TimeSampleSourceKind {}

impl ResourceKind for TimeSampleSourceKind {
    const NAME: &'static str = "microvm_time_sample_source";
}

impl CanResolveTo<ResolvedTimeSampleSource> for TimeSampleSourceKind {
    type Input<'a> = ();
}

/// A resolved [`TimeSampleSourceKind`] resource.
pub struct ResolvedTimeSampleSource(pub Arc<dyn TimeSampleSource>);

#[cfg(test)]
mod tests {
    use super::*;

    fn entropy() -> [u8; RESTORE_ENTROPY_LEN] {
        std::array::from_fn(|i| i as u8)
    }

    fn packet_without_ranges() -> RestorePacket {
        RestorePacket {
            base: RestorePacketBase {
                online_vp_count: 2,
                memory_target: false,
                ack_required: true,
                generation: 7,
                ranges: Vec::new(),
                entropy: entropy(),
                network: None,
                activation: None,
            },
            time: RestoreTimeRecord {
                downtime_ns: 0x0102_0304_0506_0708,
                downtime_utc: true,
                rate_deviation: -2,
                test_hooks: false,
            },
        }
    }

    fn packet_with_ranges() -> RestorePacket {
        RestorePacket {
            base: RestorePacketBase {
                online_vp_count: 0,
                memory_target: true,
                ack_required: false,
                generation: 1,
                ranges: vec![
                    RestoreMemoryRange {
                        gpa_start: 0x1_0000_0000,
                        length: 0x800_0000,
                    },
                    RestoreMemoryRange {
                        gpa_start: 0x2_0000_0000,
                        length: 0x1000_0000,
                    },
                ],
                entropy: entropy(),
                network: None,
                activation: None,
            },
            time: RestoreTimeRecord {
                downtime_ns: 30_000_000_000,
                downtime_utc: false,
                rate_deviation: MAX_RATE_DEVIATION,
                test_hooks: true,
            },
        }
    }

    #[test]
    fn golden_packet_without_ranges() {
        let mut expected = vec![
            b'O', b'V', b'R', 1, 0x05, 2, 0, 0, // header
            7, 0, 0, 0, // generation
            0xfe, 0xff, 0xff, 0xff, // rate deviation
            0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // downtime
        ];
        expected.extend(entropy());
        expected.extend([0; RESTORE_DNS_SERVER_LEN]);
        let packet = packet_without_ranges();
        let bytes = packet.encode().unwrap();
        assert_eq!(bytes.len(), 104);
        assert_eq!(bytes, expected);
        assert_eq!(RestorePacket::decode(&bytes).unwrap(), packet);
    }

    #[test]
    fn golden_packet_with_ranges() {
        let mut expected = vec![
            b'O', b'V', b'R', 1, 0x0a, 0, 2, 0, // header
            1, 0, 0, 0, // generation
            0x00, 0x00, 0xfa, 0x00, // rate deviation 250 * 2^16
            0x00, 0xac, 0x23, 0xfc, 0x06, 0x00, 0x00, 0x00, // downtime 30 s
            0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // range 0 start
            0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, // range 0 length
            0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, // range 1 start
            0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, // range 1 length
        ];
        expected.extend(entropy());
        expected.extend([0; RESTORE_DNS_SERVER_LEN]);
        let packet = packet_with_ranges();
        let bytes = packet.encode().unwrap();
        assert_eq!(bytes.len(), 136);
        assert_eq!(bytes, expected);
        assert_eq!(RestorePacket::decode(&bytes).unwrap(), packet);
    }

    #[test]
    fn decode_rejects_malformed_packets() {
        let good = packet_with_ranges().encode().unwrap();
        let mutate = |offset: usize, value: u8| {
            let mut bytes = good.clone();
            bytes[offset] = value;
            RestorePacket::decode(&bytes).unwrap_err()
        };
        assert_eq!(mutate(0, b'X'), RestorePacketError::Magic);
        assert_eq!(mutate(3, 4), RestorePacketError::Version(4));
        assert_eq!(mutate(4, 0x4a), RestorePacketError::Reserved);
        assert_eq!(mutate(4, 0x8a), RestorePacketError::Reserved);
        assert_eq!(mutate(7, 1), RestorePacketError::Reserved);
        assert_eq!(mutate(5, 3), RestorePacketError::OnlineVpCount(3));
        assert_eq!(mutate(4, 0x08), RestorePacketError::MemoryRanges(2));
        assert!(matches!(mutate(6, 3), RestorePacketError::Length { .. }));
        assert_eq!(mutate(8, 0), RestorePacketError::Generation);
        assert!(matches!(
            mutate(14, 0xfb),
            RestorePacketError::RateDeviation(_)
        ));
        assert_eq!(
            RestorePacket::decode(&good[..23]).unwrap_err(),
            RestorePacketError::Truncated(23)
        );
        assert!(matches!(
            RestorePacket::decode(&good[..good.len() - 1]).unwrap_err(),
            RestorePacketError::Length { .. }
        ));
    }

    #[test]
    fn encode_rejects_invalid_fields() {
        let mut packet = packet_without_ranges();
        packet.base.online_vp_count = 3;
        assert_eq!(
            packet.encode().unwrap_err(),
            RestorePacketError::OnlineVpCount(3)
        );

        let mut packet = packet_with_ranges();
        packet.base.memory_target = false;
        assert_eq!(
            packet.encode().unwrap_err(),
            RestorePacketError::MemoryRanges(2)
        );

        let mut packet = packet_without_ranges();
        packet.base.generation = 0;
        assert_eq!(packet.encode().unwrap_err(), RestorePacketError::Generation);

        let mut packet = packet_without_ranges();
        packet.time.rate_deviation = -MAX_RATE_DEVIATION - 1;
        assert!(matches!(
            packet.encode().unwrap_err(),
            RestorePacketError::RateDeviation(_)
        ));

        for unspecified in [
            RestoreDnsServer::Ipv4(Ipv4Addr::UNSPECIFIED),
            RestoreDnsServer::Ipv6(Ipv6Addr::UNSPECIFIED),
        ] {
            let packet = network_packet(RestoreNetwork {
                dns_server: Some(unspecified),
                announce_listeners: false,
            });
            assert_eq!(packet.encode().unwrap_err(), RestorePacketError::DnsServer);
        }
    }

    fn network_packet(network: RestoreNetwork) -> RestorePacket {
        let mut packet = packet_without_ranges();
        packet.base.network = Some(network);
        packet
    }

    #[test]
    fn golden_packets_with_network_settings() {
        let ipv6: Ipv6Addr = "fd00::a00:1".parse().unwrap();
        for (network, network_byte, dns_server) in [
            // An IPv4 DNS server, with the guest's listeners announced.
            (
                RestoreNetwork {
                    dns_server: Some(RestoreDnsServer::Ipv4(Ipv4Addr::new(10, 0, 0, 1))),
                    announce_listeners: true,
                },
                0x05,
                [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
            // An IPv6 DNS server, without announcements.
            (
                RestoreNetwork {
                    dns_server: Some(RestoreDnsServer::Ipv6(ipv6)),
                    announce_listeners: false,
                },
                0x02,
                ipv6.octets(),
            ),
            // A policy that names no DNS server and publishes no listener.
            (
                RestoreNetwork {
                    dns_server: None,
                    announce_listeners: false,
                },
                0x00,
                [0; RESTORE_DNS_SERVER_LEN],
            ),
        ] {
            let mut expected = vec![
                b'O',
                b'V',
                b'R',
                1,
                0x15,
                2,
                0,
                network_byte, // header
                7,
                0,
                0,
                0, // generation
                0xfe,
                0xff,
                0xff,
                0xff, // rate deviation
                0x08,
                0x07,
                0x06,
                0x05,
                0x04,
                0x03,
                0x02,
                0x01, // downtime
            ];
            expected.extend(entropy());
            expected.extend(dns_server);
            let packet = network_packet(network);
            let bytes = packet.encode().unwrap();
            assert_eq!(bytes.len(), 104, "{network:?}");
            assert_eq!(bytes, expected, "{network:?}");
            assert_eq!(
                RestorePacket::decode(&bytes).unwrap(),
                packet,
                "{network:?}"
            );
        }
    }

    #[test]
    fn decode_rejects_malformed_network_settings() {
        let good = network_packet(RestoreNetwork {
            dns_server: Some(RestoreDnsServer::Ipv4(Ipv4Addr::new(10, 0, 0, 1))),
            announce_listeners: true,
        })
        .encode()
        .unwrap();
        let dns_server = good.len() - RESTORE_DNS_SERVER_LEN;
        let mutate = |offset: usize, value: u8| {
            let mut bytes = good.clone();
            bytes[offset] = value;
            RestorePacket::decode(&bytes).unwrap_err()
        };
        // Reserved bits, and the DNS server family that no version defines.
        assert_eq!(mutate(7, 0x0d), RestorePacketError::Network(0x0d));
        assert_eq!(mutate(7, 0x07), RestorePacketError::Network(0x07));
        // A nonzero byte after an IPv4 server, and a server where the network
        // byte names none.
        assert_eq!(mutate(dns_server + 4, 1), RestorePacketError::DnsServer);
        assert_eq!(mutate(7, 0x04), RestorePacketError::DnsServer);
        // Unspecified servers.
        let mut unspecified = good.clone();
        unspecified[dns_server..dns_server + 4].fill(0);
        assert_eq!(
            RestorePacket::decode(&unspecified).unwrap_err(),
            RestorePacketError::DnsServer
        );
        unspecified[7] = 0x06;
        assert_eq!(
            RestorePacket::decode(&unspecified).unwrap_err(),
            RestorePacketError::DnsServer
        );
        // Without the network flag, the network byte and the DNS server are
        // zero.
        assert_eq!(mutate(4, 0x05), RestorePacketError::Reserved);
        let mut no_network = good.clone();
        no_network[4] = 0x05;
        no_network[7] = 0;
        assert_eq!(
            RestorePacket::decode(&no_network).unwrap_err(),
            RestorePacketError::Reserved
        );
        no_network[dns_server..].fill(0);
        assert_eq!(
            RestorePacket::decode(&no_network).unwrap().base.network,
            None
        );
        assert_eq!(mutate(3, 6), RestorePacketError::Version(6));
        assert!(matches!(
            RestorePacket::decode(&good[..dns_server]).unwrap_err(),
            RestorePacketError::Length { .. }
        ));
    }

    fn activation_packet(record: Vec<u8>) -> RestorePacket {
        let mut packet = packet_with_ranges();
        packet.base.activation = Some(record);
        packet
    }

    #[test]
    fn golden_packet_with_an_activation_record() {
        let packet = activation_packet(vec![0xa1, 0xa2, 0xa3]);
        let bytes = packet.encode().unwrap();
        let plain = packet_with_ranges().encode().unwrap();
        // The activation flag, then the record after the DNS server: its
        // length, a little-endian u32, and its bytes.
        let mut expected = plain.clone();
        expected[4] |= FLAG_ACTIVATION;
        expected.extend([3, 0, 0, 0, 0xa1, 0xa2, 0xa3]);
        assert_eq!(bytes, expected);
        assert_eq!(bytes.len(), packet.base.encoded_len());
        assert_eq!(RestorePacket::decode(&bytes).unwrap(), packet);

        // The longest record.
        let packet = activation_packet(vec![0x5a; MAX_RESTORE_ACTIVATION_LEN]);
        let bytes = packet.encode().unwrap();
        assert_eq!(
            bytes.len(),
            plain.len() + RESTORE_ACTIVATION_LENGTH_LEN + MAX_RESTORE_ACTIVATION_LEN
        );
        assert_eq!(
            bytes[plain.len()..plain.len() + 4],
            [0x00, 0x04, 0x00, 0x00]
        );
        assert_eq!(RestorePacket::decode(&bytes).unwrap(), packet);
    }

    #[test]
    fn activation_records_are_bounded() {
        for length in [0, MAX_RESTORE_ACTIVATION_LEN + 1] {
            assert_eq!(
                activation_packet(vec![0; length]).encode().unwrap_err(),
                RestorePacketError::Activation(length)
            );
        }

        let good = activation_packet(vec![0xa1, 0xa2, 0xa3]).encode().unwrap();
        let length = good.len() - 7;
        // An empty record, and one longer than the bound, whose bytes are
        // all there, or whose length is too large to read.
        let mut empty = good[..length + 4].to_vec();
        empty[length..].copy_from_slice(&[0; 4]);
        assert_eq!(
            RestorePacket::decode(&empty).unwrap_err(),
            RestorePacketError::Activation(0)
        );
        let mut long = good[..length].to_vec();
        long.extend((MAX_RESTORE_ACTIVATION_LEN as u32 + 1).to_le_bytes());
        long.resize(long.len() + MAX_RESTORE_ACTIVATION_LEN + 1, 0);
        assert_eq!(
            RestorePacket::decode(&long).unwrap_err(),
            RestorePacketError::Activation(MAX_RESTORE_ACTIVATION_LEN + 1)
        );
        let mut huge = good[..length].to_vec();
        huge.extend(u32::MAX.to_le_bytes());
        assert_eq!(
            RestorePacket::decode(&huge).unwrap_err(),
            RestorePacketError::Activation(u32::MAX as usize)
        );
        // A packet that ends within the length, or before or after the
        // record's bytes.
        for end in [length, length + 3, good.len() - 1] {
            assert!(matches!(
                RestorePacket::decode(&good[..end]).unwrap_err(),
                RestorePacketError::Length { .. }
            ));
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(matches!(
            RestorePacket::decode(&trailing).unwrap_err(),
            RestorePacketError::Length { .. }
        ));
        // Without the flag, the packet ends at the DNS server.
        let mut unflagged = good.clone();
        unflagged[4] &= !FLAG_ACTIVATION;
        assert_eq!(
            RestorePacket::decode(&unflagged).unwrap_err(),
            RestorePacketError::Length {
                expected: length,
                actual: good.len()
            }
        );
    }

    fn sample() -> TimeSample {
        TimeSample {
            test_hooks: true,
            generation: 3,
            host: HostTimeFields {
                utc_ns: 0x0102_0304_0506_0708,
                guest_clock: 0x1112_1314_1516_1718,
                pairing_ns: 0x2122_2324,
                status: HostClockStatus::Synchronized,
                disruption: 0x3132_3334,
                correction: -2,
                correction_bound: Some(66),
                max_error_us: None,
            },
        }
    }

    #[test]
    fn golden_time_sample() {
        let sample = sample();
        let bytes = sample.encode();
        assert_eq!(
            bytes,
            [
                1, 0x08, 1, 0, // version, flags, status, reserved
                3, 0, 0, 0, // generation
                0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // UTC
                0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, // guest clock
                0x24, 0x23, 0x22, 0x21, // pairing
                0x34, 0x33, 0x32, 0x31, // disruption
                0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // correction
                66, 0, 0, 0, // correction bound
                0xff, 0xff, 0xff, 0xff, // maximum error, unknown
            ]
        );
        assert_eq!(TimeSample::decode(&bytes).unwrap(), sample);

        let mut bad = bytes;
        bad[0] = 2;
        assert_eq!(
            TimeSample::decode(&bad).unwrap_err(),
            RestorePacketError::Version(2)
        );
        let mut bad = bytes;
        bad[1] = 0x01;
        assert_eq!(
            TimeSample::decode(&bad).unwrap_err(),
            RestorePacketError::Reserved
        );
        let mut bad = bytes;
        bad[3] = 1;
        assert_eq!(
            TimeSample::decode(&bad).unwrap_err(),
            RestorePacketError::Reserved
        );
        let mut bad = bytes;
        bad[2] = 4;
        assert_eq!(
            TimeSample::decode(&bad).unwrap_err(),
            RestorePacketError::Status(4)
        );
        assert!(matches!(
            TimeSample::decode(&bytes[..47]).unwrap_err(),
            RestorePacketError::Length { .. }
        ));
    }

    #[test]
    fn known_bounds_never_encode_as_unknown() {
        let mut sample = sample();
        sample.host.correction_bound = Some(u32::MAX);
        sample.host.max_error_us = Some(0);
        let decoded = TimeSample::decode(&sample.encode()).unwrap();
        assert_eq!(decoded.host.correction_bound, Some(u32::MAX - 1));
        assert_eq!(decoded.host.max_error_us, Some(0));
        for status in [
            HostClockStatus::Unknown,
            HostClockStatus::Synchronized,
            HostClockStatus::FreeRunning,
            HostClockStatus::Unreliable,
        ] {
            assert_eq!(HostClockStatus::from_byte(status.to_byte()), Some(status));
        }
    }
}

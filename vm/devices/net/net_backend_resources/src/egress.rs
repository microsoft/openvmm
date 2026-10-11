// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Canonical microVM egress policy and packet validation.
//!
//! A policy is bound to one static link: an IPv4 identity and, on a
//! dual-stack link, an IPv6 identity. Rules name IPv4 or IPv6 destinations,
//! and each rule matches only packets of its own address family.
//!
//! A policy that allows ingress, from the host's private networks or from host
//! loopback alone, also admits, whatever its rules, the guest's
//! [listener announcements](crate::ingress), neighbor resolution within the
//! guest's subnets, and [reply candidates](crate::ingress::ReplyCandidate).
//! [`EgressPolicy::authorize_frame`] admits every candidate, and
//! [`EgressPolicy::authorize_frame_with_flows`] only those whose flow the
//! endpoint already carries.
//!
//! An endpoint may present host-local peers, such as host loopback, at
//! virtual addresses that it routes to their host addresses.
//! [`EgressPolicy::authorize_frame_with_flows`] evaluates the rules for the
//! guest's traffic to such an address at that host address, and at the
//! gateway of its family for host loopback, which the gateway stands for, so
//! that a peer's virtual address grants the guest no access that the rules
//! deny it at the gateway.

mod ipv6;

pub use ipv6::EgressIpv6Link;
pub use ipv6::Ipv6Cidr;
pub use ipv6::ParseIpv6CidrError;

use crate::ingress::IngressTransport;
use crate::ingress::ReplyCandidate;
use crate::mac_address::MacAddress;
use mesh::MeshPayload;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::str::FromStr;
use thiserror::Error;

/// Encoding version of a policy that allows ingress, from the host's private
/// networks or from host loopback alone, which no snapshot records.
pub const INGRESS_EGRESS_POLICY_ENCODING_VERSION: u32 = 5;
/// Current encoding version used for snapshot egress-policy digests, which a
/// policy with an IPv6 identity or IPv6 rules requires.
pub const EGRESS_POLICY_ENCODING_VERSION: u32 = 4;
/// Encoding version of policies without IPv6, which keep their digests.
const IPV4_EGRESS_POLICY_ENCODING_VERSION: u32 = 3;
const PREVIOUS_EGRESS_POLICY_ENCODING_VERSION: u32 = 2;
const LEGACY_EGRESS_POLICY_ENCODING_VERSION: u32 = 1;
const ETHERNET_BROADCAST: [u8; 6] = [0xff; 6];
const ETHERNET_UNSPECIFIED: [u8; 6] = [0; 6];

/// A canonical IPv4 network prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, MeshPayload)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix_length: u8,
}

impl Ipv4Cidr {
    /// Returns whether `address` belongs to this prefix.
    pub fn contains(self, address: Ipv4Addr) -> bool {
        let mask = prefix_mask(self.prefix_length);
        u32::from(address) & mask == u32::from(self.network)
    }

    /// Returns the canonical network address.
    pub fn network(self) -> Ipv4Addr {
        self.network
    }

    /// Returns the prefix length.
    pub fn prefix_length(self) -> u8 {
        self.prefix_length
    }
}

/// Error returned when parsing an IPv4 address or CIDR policy rule.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseIpv4CidrError {
    /// The address portion is not IPv4.
    #[error("invalid IPv4 address '{0}'")]
    InvalidAddress(String),
    /// The prefix portion is not an integer.
    #[error("invalid IPv4 prefix '{0}'")]
    InvalidPrefix(String),
    /// The prefix is greater than 32.
    #[error("IPv4 prefix /{0} is outside the supported range /0 through /32")]
    PrefixOutOfRange(u8),
    /// The rule has more than one prefix separator.
    #[error("invalid IPv4 CIDR '{0}'")]
    InvalidFormat(String),
}

impl FromStr for Ipv4Cidr {
    type Err = ParseIpv4CidrError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) if !prefix.contains('/') => (address, Some(prefix)),
            Some(_) => return Err(ParseIpv4CidrError::InvalidFormat(value.to_owned())),
            None => (value, None),
        };
        let address = address
            .parse::<Ipv4Addr>()
            .map_err(|_| ParseIpv4CidrError::InvalidAddress(address.to_owned()))?;
        let prefix_length = prefix
            .map(|prefix| {
                prefix
                    .parse::<u8>()
                    .map_err(|_| ParseIpv4CidrError::InvalidPrefix(prefix.to_owned()))
            })
            .transpose()?
            .unwrap_or(32);
        if prefix_length > 32 {
            return Err(ParseIpv4CidrError::PrefixOutOfRange(prefix_length));
        }
        let network = Ipv4Addr::from(u32::from(address) & prefix_mask(prefix_length));
        Ok(Self {
            network,
            prefix_length,
        })
    }
}

/// An exact IPv4 TCP destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, MeshPayload)]
pub struct TcpEndpoint {
    address: Ipv4Addr,
    port: u16,
}

impl TcpEndpoint {
    /// Returns the destination address.
    pub fn address(self) -> Ipv4Addr {
        self.address
    }

    /// Returns the destination TCP port.
    pub fn port(self) -> u16 {
        self.port
    }
}

/// Error returned when parsing an exact TCP endpoint policy rule.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseTcpEndpointError {
    /// The endpoint is missing its port separator.
    #[error("expected <IPv4>:<TCP-port>")]
    InvalidFormat,
    /// The address portion is not IPv4.
    #[error("invalid IPv4 address '{0}'")]
    InvalidAddress(String),
    /// The port portion is not a `u16`.
    #[error("invalid TCP port '{0}'")]
    InvalidPort(String),
    /// Port zero is not a connectable endpoint.
    #[error("TCP port must be nonzero")]
    ZeroPort,
}

impl FromStr for TcpEndpoint {
    type Err = ParseTcpEndpointError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, port) = value
            .rsplit_once(':')
            .ok_or(ParseTcpEndpointError::InvalidFormat)?;
        let address = address
            .parse::<Ipv4Addr>()
            .map_err(|_| ParseTcpEndpointError::InvalidAddress(address.to_owned()))?;
        let port = port
            .parse::<u16>()
            .map_err(|_| ParseTcpEndpointError::InvalidPort(port.to_owned()))?;
        if port == 0 {
            return Err(ParseTcpEndpointError::ZeroPort);
        }
        Ok(Self { address, port })
    }
}

/// Default action for a rule-based egress policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, MeshPayload)]
pub enum EgressAction {
    /// Permit traffic that matches no rule.
    Allow,
    /// Deny traffic that matches no rule.
    Deny,
}

/// Optional transport restriction for an egress rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, MeshPayload)]
pub enum EgressTransport {
    /// Match every protocol and port.
    Any,
    /// Match TCP on one destination port, on an inclusive range of them, or
    /// on every port.
    Tcp,
    /// Match UDP on one destination port, on an inclusive range of them, or
    /// on every port.
    Udp,
    /// Match every ICMP message, which for an IPv6 destination is every
    /// ICMPv6 message.
    Icmp,
}

/// A canonical destination network of an egress rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, MeshPayload)]
pub enum EgressDestination {
    /// An IPv4 network, which matches only IPv4 packets.
    Ipv4(Ipv4Cidr),
    /// An IPv6 network, which matches only IPv6 packets.
    Ipv6(Ipv6Cidr),
}

impl EgressDestination {
    /// Returns whether `address` belongs to this network. An address of the
    /// other family never does.
    pub fn contains(self, address: IpAddr) -> bool {
        match (self, address) {
            (Self::Ipv4(network), IpAddr::V4(address)) => network.contains(address),
            (Self::Ipv6(network), IpAddr::V6(address)) => network.contains(address),
            _ => false,
        }
    }

    /// Returns whether this is an IPv6 network.
    pub fn is_ipv6(self) -> bool {
        matches!(self, Self::Ipv6(_))
    }
}

impl FromStr for EgressDestination {
    type Err = ParseEgressRuleError;

    /// Parses an IPv4 or IPv6 address with an optional prefix length.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(if value.contains(':') {
            Self::Ipv6(value.parse()?)
        } else {
            Self::Ipv4(value.parse()?)
        })
    }
}

/// A canonical IPv4 or IPv6 destination rule with an optional protocol and
/// TCP or UDP destination port or inclusive range of destination ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, MeshPayload)]
pub struct EgressRule {
    destination: EgressDestination,
    transport: EgressTransport,
    port: u16,
    end_port: u16,
}

impl EgressRule {
    /// Returns the destination network.
    pub fn destination(self) -> EgressDestination {
        self.destination
    }

    /// Returns the optional transport restriction.
    pub fn transport(self) -> EgressTransport {
        self.transport
    }

    /// Returns the restricted TCP or UDP destination port, which is the first
    /// port of a range, or zero for a rule without a port: an address-only
    /// rule, a TCP or UDP rule for every port, or an ICMP rule.
    pub fn port(self) -> u16 {
        self.port
    }

    /// Returns the last restricted TCP or UDP destination port of the
    /// inclusive range that starts at [`Self::port`], which equals
    /// [`Self::port`] for a single port, or zero for a rule without a port.
    pub fn end_port(self) -> u16 {
        self.end_port
    }

    /// Returns whether the rule has a form that parsing produces: only a TCP
    /// or UDP rule restricts ports, and its range is nonzero and not reversed.
    fn has_canonical_ports(self) -> bool {
        match self.transport {
            EgressTransport::Tcp | EgressTransport::Udp => {
                (self.port, self.end_port) == (0, 0)
                    || (self.port != 0 && self.port <= self.end_port)
            }
            EgressTransport::Any | EgressTransport::Icmp => (self.port, self.end_port) == (0, 0),
        }
    }

    fn matches(self, destination: IpAddr, packet: Option<PacketTransport>) -> bool {
        if !self.destination.contains(destination) {
            return false;
        }
        match self.transport {
            EgressTransport::Any => true,
            expected => packet.is_some_and(|packet| {
                packet.transport == expected
                    && (self.port == 0
                        || packet
                            .port
                            .is_some_and(|port| (self.port..=self.end_port).contains(&port)))
            }),
        }
    }
}

/// The transport of one packet, as far as rule evaluation can classify it.
#[derive(Clone, Copy)]
struct PacketTransport {
    /// TCP, UDP, or ICMP, and never `Any`, which only rules use.
    transport: EgressTransport,
    /// Destination port of an unfragmented TCP or UDP packet.
    port: Option<u16>,
}

/// Error returned when parsing an L3/L4 egress rule.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseEgressRuleError {
    /// The rule did not use a supported address, protocol, or port form.
    #[error(
        "expected <CIDR>, <CIDR>:<tcp|udp|icmp>, or <CIDR>:<tcp|udp>:<PORT|FIRST-LAST>, where CIDR is an IPv4 or IPv6 address with an optional /PREFIX"
    )]
    InvalidFormat,
    /// The IPv4 destination prefix is invalid.
    #[error(transparent)]
    InvalidDestination(#[from] ParseIpv4CidrError),
    /// The IPv6 destination prefix is invalid.
    #[error(transparent)]
    InvalidIpv6Destination(#[from] ParseIpv6CidrError),
    /// The transport is not TCP, UDP, or ICMP.
    #[error("invalid egress transport '{0}'; expected tcp, udp, or icmp")]
    InvalidTransport(String),
    /// ICMP has no destination ports to select.
    #[error("ICMP egress rules do not take a port")]
    IcmpPort,
    /// The port, or a port of a range, is not a `u16`.
    #[error("invalid egress port '{0}'")]
    InvalidPort(String),
    /// Port zero is not a connectable destination.
    #[error("egress rule port must be nonzero")]
    ZeroPort,
    /// The port range lacks its first or last port, or has more than two.
    #[error("invalid egress port range '{0}'; expected <FIRST>-<LAST>")]
    InvalidPortRange(String),
    /// The port range ends below its first port.
    #[error("egress port range {first}-{last} ends below its first port")]
    ReversedPortRange {
        /// First port of the range.
        first: u16,
        /// Last port of the range.
        last: u16,
    },
}

impl FromStr for EgressRule {
    type Err = ParseEgressRuleError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (destination, selector) = split_egress_rule(value);
        let (protocol, ports) = match selector {
            None => (None, None),
            Some(selector) => match selector.split(':').collect::<Vec<_>>().as_slice() {
                [protocol] => (Some(*protocol), None),
                [protocol, ports] => (Some(*protocol), Some(*ports)),
                _ => return Err(ParseEgressRuleError::InvalidFormat),
            },
        };
        let transport = match protocol {
            None => EgressTransport::Any,
            Some("tcp") => EgressTransport::Tcp,
            Some("udp") => EgressTransport::Udp,
            Some("icmp") => EgressTransport::Icmp,
            Some(other) => {
                return Err(ParseEgressRuleError::InvalidTransport(other.to_owned()));
            }
        };
        let (port, end_port) = match ports {
            None => (0, 0),
            Some(_) if transport == EgressTransport::Icmp => {
                return Err(ParseEgressRuleError::IcmpPort);
            }
            Some(ports) => parse_port_range(ports)?,
        };
        Ok(Self {
            destination: destination.parse()?,
            transport,
            port,
            end_port,
        })
    }
}

/// Parses `PORT`, or the inclusive range `FIRST-LAST`, into its first and last
/// ports. A range of one port is that port.
fn parse_port_range(value: &str) -> Result<(u16, u16), ParseEgressRuleError> {
    let parse = |text: &str| {
        let port = text
            .parse::<u16>()
            .map_err(|_| ParseEgressRuleError::InvalidPort(text.to_owned()))?;
        if port == 0 {
            return Err(ParseEgressRuleError::ZeroPort);
        }
        Ok(port)
    };
    let Some((first, last)) = value.split_once('-') else {
        let port = parse(value)?;
        return Ok((port, port));
    };
    if first.is_empty() || last.is_empty() || last.contains('-') {
        return Err(ParseEgressRuleError::InvalidPortRange(value.to_owned()));
    }
    let (first, last) = (parse(first)?, parse(last)?);
    if last < first {
        return Err(ParseEgressRuleError::ReversedPortRange { first, last });
    }
    Ok((first, last))
}

/// Splits an egress rule into its destination and its optional protocol and
/// port selector.
///
/// An IPv4 address contains no `:`, so its first `:` starts the selector. An
/// IPv6 network with a prefix ends at the first `:` after its `/`. Without a
/// prefix, the selector follows the last `:` that leaves an IPv6 address
/// before it: protocol names are not hexadecimal, so they never belong to
/// the address.
fn split_egress_rule(value: &str) -> (&str, Option<&str>) {
    let split_at = |index: usize| (&value[..index], Some(&value[index + 1..]));
    if let Some(slash) = value.find('/') {
        return match value[slash..].find(':') {
            Some(colon) => split_at(slash + colon),
            None => (value, None),
        };
    }
    match value.find(':') {
        None => (value, None),
        Some(colon) if value[..colon].contains('.') => split_at(colon),
        Some(_) if value.parse::<Ipv6Addr>().is_ok() => (value, None),
        Some(_) => value
            .rmatch_indices(':')
            .map(|(index, _)| index)
            .find(|&index| value[..index].parse::<Ipv6Addr>().is_ok())
            .map_or((value, None), split_at),
    }
}

/// Run-scoped egress policy mode.
///
/// Only [`EgressPolicyMode::Rules`] can name IPv6 destinations. The other
/// modes are IPv4 policies that deny every IPv6 frame.
#[derive(Clone, Debug, PartialEq, Eq, MeshPayload)]
pub enum EgressPolicyMode {
    /// No packet filtering.
    AllowAll,
    /// Permit only destinations in these IPv4 prefixes.
    AllowList(Vec<Ipv4Cidr>),
    /// Permit IPv4 destinations except those in these prefixes.
    BlockList(Vec<Ipv4Cidr>),
    /// Permit only exact IPv4 TCP destinations.
    TcpEndpoints(Vec<TcpEndpoint>),
    /// Deny every guest-originated frame.
    DenyAll,
    /// Apply canonical allow and deny rules with deny precedence. The default
    /// action applies to both address families, and each rule matches only
    /// packets of its own family.
    Rules {
        /// Action for traffic that matches no rule.
        default_action: EgressAction,
        /// Rules that permit matching traffic.
        allow: Vec<EgressRule>,
        /// Rules that reject matching traffic before allow evaluation.
        deny: Vec<EgressRule>,
    },
}

/// Reason an endpoint address cannot be used by exact endpoint policy.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum InvalidEndpointAddress {
    /// The address is `0.0.0.0`.
    #[error("it is unspecified")]
    Unspecified,
    /// The address belongs to the reserved current-network block.
    #[error("it belongs to the reserved 0.0.0.0/8 current-network block")]
    CurrentNetwork,
    /// The address belongs to IPv4 loopback.
    #[error("it is loopback")]
    Loopback,
    /// The address is IPv4 link-local.
    #[error("it is link-local")]
    LinkLocal,
    /// The address is multicast.
    #[error("it is multicast")]
    Multicast,
    /// The address is the limited broadcast address.
    #[error("it is the limited broadcast address")]
    LimitedBroadcast,
    /// The address belongs to the reserved high-address block.
    #[error("it belongs to the reserved 240.0.0.0/4 block")]
    Reserved,
    /// The address is the guest itself.
    #[error("it matches the guest IPv4 address")]
    Guest,
    /// The address is the guest subnet's network address.
    #[error("it is the guest subnet network address")]
    SubnetNetwork,
    /// The address is the guest subnet's broadcast address.
    #[error("it is the guest subnet broadcast address")]
    SubnetBroadcast,
}

/// Error returned when binding an egress policy to a static network identity.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum InvalidEgressPolicy {
    /// The prefix cannot describe a microVM subnet.
    #[error("IPv4 prefix /{0} is outside the supported range /1 through /30")]
    PrefixOutOfRange(u8),
    /// The guest address is the subnet network address.
    #[error("guest IPv4 address {0} is the subnet network address")]
    GuestNetworkAddress(Ipv4Addr),
    /// The guest address is the subnet broadcast address.
    #[error("guest IPv4 address {0} is the subnet broadcast address")]
    GuestBroadcastAddress(Ipv4Addr),
    /// The guest address collides with the canonical gateway.
    #[error("guest IPv4 address {0} collides with the canonical gateway")]
    GuestGatewayCollision(Ipv4Addr),
    /// The gateway is not the first usable address in the guest subnet.
    #[error("gateway IPv4 address {actual} does not match canonical gateway {expected}")]
    GatewayMismatch {
        /// Supplied gateway address.
        actual: Ipv4Addr,
        /// Canonical first usable subnet address.
        expected: Ipv4Addr,
    },
    /// The guest MAC cannot identify a transmitting endpoint.
    #[error("guest MAC address {0} is not a nonzero unicast address")]
    InvalidGuestMac(MacAddress),
    /// The gateway cannot serve as an endpoint next hop.
    #[error("gateway IPv4 address {address} is not a valid endpoint next hop: {reason}")]
    InvalidGateway {
        /// Invalid gateway address.
        address: Ipv4Addr,
        /// Reason the address is invalid.
        reason: InvalidEndpointAddress,
    },
    /// An exact endpoint address is invalid.
    #[error("endpoint IPv4 address {address} is invalid: {reason}")]
    InvalidEndpoint {
        /// Invalid endpoint address.
        address: Ipv4Addr,
        /// Reason the address is invalid.
        reason: InvalidEndpointAddress,
    },
    /// A decoded policy did not preserve canonical rule forms, order, and
    /// uniqueness.
    #[error("egress policy rules are not canonical")]
    NonCanonicalRules,
    /// A decoded policy carried next hops that do not match its bound rules.
    #[error("egress policy next hops do not match the bound endpoint rules")]
    InvalidNextHops,
    /// A proxy exception did not use the guest-visible gateway address.
    #[error("network proxy address {actual} must match the guest gateway {expected}")]
    InvalidProxyAddress {
        /// Supplied proxy address.
        actual: Ipv4Addr,
        /// Required guest-visible address.
        expected: Ipv4Addr,
    },
    /// The IPv6 prefix cannot describe a microVM subnet.
    #[error("IPv6 prefix /{0} is outside the supported range /1 through /126")]
    Ipv6PrefixOutOfRange(u8),
    /// The guest IPv6 address cannot identify the guest on the link.
    #[error(
        "guest IPv6 address {0} is not a unicast address outside the loopback, link-local, and IPv4-mapped ranges"
    )]
    InvalidGuestIpv6(Ipv6Addr),
    /// The guest IPv6 address is the subnet network address.
    #[error("guest IPv6 address {0} is the subnet network address")]
    GuestIpv6NetworkAddress(Ipv6Addr),
    /// The guest IPv6 address collides with the canonical gateway.
    #[error("guest IPv6 address {0} collides with the canonical gateway")]
    GuestIpv6GatewayCollision(Ipv6Addr),
    /// The IPv6 gateway is not the first address after the subnet network
    /// address.
    #[error("gateway IPv6 address {actual} does not match canonical gateway {expected}")]
    Ipv6GatewayMismatch {
        /// Supplied gateway address.
        actual: Ipv6Addr,
        /// Canonical first address after the subnet network address.
        expected: Ipv6Addr,
    },
}

/// Egress policy bound to one static microVM link.
#[derive(Clone, Debug, PartialEq, Eq, MeshPayload)]
pub struct EgressPolicy {
    guest_ipv4: Ipv4Addr,
    prefix_length: u8,
    guest_mac: MacAddress,
    gateway_ipv4: Ipv4Addr,
    next_hops: Vec<Ipv4Addr>,
    mode: EgressPolicyMode,
    host_loopback: EgressAction,
    proxy_endpoint: Option<TcpEndpoint>,
    ipv6: Option<EgressIpv6Link>,
    ingress: EgressAction,
    host_loopback_ingress: EgressAction,
}

impl EgressPolicy {
    /// Binds a policy to a validated static identity and canonicalizes its rules.
    pub fn bind(
        guest_ipv4: Ipv4Addr,
        prefix_length: u8,
        guest_mac: MacAddress,
        gateway_ipv4: Ipv4Addr,
        mut mode: EgressPolicyMode,
    ) -> Result<Self, InvalidEgressPolicy> {
        if !(1..=30).contains(&prefix_length) {
            return Err(InvalidEgressPolicy::PrefixOutOfRange(prefix_length));
        }
        let mask = prefix_mask(prefix_length);
        let network = Ipv4Addr::from(u32::from(guest_ipv4) & mask);
        let broadcast = Ipv4Addr::from(u32::from(network) | !mask);
        if guest_ipv4 == network {
            return Err(InvalidEgressPolicy::GuestNetworkAddress(guest_ipv4));
        }
        if guest_ipv4 == broadcast {
            return Err(InvalidEgressPolicy::GuestBroadcastAddress(guest_ipv4));
        }
        let expected_gateway = Ipv4Addr::from(u32::from(network) + 1);
        if guest_ipv4 == expected_gateway {
            return Err(InvalidEgressPolicy::GuestGatewayCollision(guest_ipv4));
        }
        if gateway_ipv4 != expected_gateway {
            return Err(InvalidEgressPolicy::GatewayMismatch {
                actual: gateway_ipv4,
                expected: expected_gateway,
            });
        }
        let guest_mac_bytes = guest_mac.to_bytes();
        if guest_mac_bytes == ETHERNET_UNSPECIFIED || guest_mac_bytes[0] & 1 != 0 {
            return Err(InvalidEgressPolicy::InvalidGuestMac(guest_mac));
        }

        match &mut mode {
            EgressPolicyMode::AllowList(rules) | EgressPolicyMode::BlockList(rules) => {
                rules.sort_unstable();
                rules.dedup();
            }
            EgressPolicyMode::TcpEndpoints(endpoints) => {
                endpoints.sort_unstable();
                endpoints.dedup();
            }
            EgressPolicyMode::Rules { allow, deny, .. } => {
                if !allow
                    .iter()
                    .chain(deny.iter())
                    .all(|rule| rule.has_canonical_ports())
                {
                    return Err(InvalidEgressPolicy::NonCanonicalRules);
                }
                allow.sort_unstable();
                allow.dedup();
                deny.sort_unstable();
                deny.dedup();
            }
            EgressPolicyMode::AllowAll | EgressPolicyMode::DenyAll => {}
        }

        let next_hops = match &mode {
            EgressPolicyMode::AllowAll | EgressPolicyMode::DenyAll => Vec::new(),
            EgressPolicyMode::AllowList(_) | EgressPolicyMode::BlockList(_) => {
                vec![gateway_ipv4]
            }
            EgressPolicyMode::TcpEndpoints(endpoints) => {
                if let Some(reason) =
                    invalid_special_endpoint_address(gateway_ipv4, guest_ipv4, network, broadcast)
                {
                    return Err(InvalidEgressPolicy::InvalidGateway {
                        address: gateway_ipv4,
                        reason,
                    });
                }
                let mut next_hops = Vec::with_capacity(endpoints.len());
                for endpoint in endpoints {
                    if let Some(reason) = invalid_special_endpoint_address(
                        endpoint.address,
                        guest_ipv4,
                        network,
                        broadcast,
                    ) {
                        return Err(InvalidEgressPolicy::InvalidEndpoint {
                            address: endpoint.address,
                            reason,
                        });
                    }
                    next_hops.push(if contains_address(network, mask, endpoint.address) {
                        endpoint.address
                    } else {
                        gateway_ipv4
                    });
                }
                next_hops.sort_unstable();
                next_hops.dedup();
                next_hops
            }
            EgressPolicyMode::Rules {
                default_action,
                allow,
                ..
            } => {
                if *default_action == EgressAction::Deny
                    && allow.iter().all(|rule| rule.destination.is_ipv6())
                {
                    Vec::new()
                } else {
                    vec![gateway_ipv4]
                }
            }
        };

        Ok(Self {
            guest_ipv4,
            prefix_length,
            guest_mac,
            gateway_ipv4,
            next_hops,
            mode,
            host_loopback: EgressAction::Allow,
            proxy_endpoint: None,
            ipv6: None,
            ingress: EgressAction::Deny,
            host_loopback_ingress: EgressAction::Deny,
        })
    }

    /// Binds the policy to the IPv6 identity of a dual-stack link.
    ///
    /// A policy without an IPv6 identity denies every IPv6 frame.
    pub fn with_ipv6(
        mut self,
        guest_ipv6: Ipv6Addr,
        prefix_length: u8,
        gateway_ipv6: Ipv6Addr,
    ) -> Result<Self, InvalidEgressPolicy> {
        self.ipv6 = Some(EgressIpv6Link::new(
            guest_ipv6,
            prefix_length,
            gateway_ipv6,
        )?);
        Ok(self)
    }

    /// Applies the host-loopback posture and optional exact proxy exception.
    pub fn with_host_loopback(
        mut self,
        host_loopback: EgressAction,
        proxy_endpoint: Option<TcpEndpoint>,
    ) -> Result<Self, InvalidEgressPolicy> {
        if let Some(proxy) = proxy_endpoint
            && proxy.address != self.gateway_ipv4
        {
            return Err(InvalidEgressPolicy::InvalidProxyAddress {
                actual: proxy.address,
                expected: self.gateway_ipv4,
            });
        }
        if proxy_endpoint.is_some() && !self.next_hops.contains(&self.gateway_ipv4) {
            self.next_hops.push(self.gateway_ipv4);
            self.next_hops.sort_unstable();
            self.next_hops.dedup();
        }
        self.host_loopback = host_loopback;
        self.proxy_endpoint = proxy_endpoint;
        Ok(self)
    }

    /// Applies the default action for new inbound connections from the
    /// host's private networks.
    ///
    /// With [`EgressAction::Allow`], the policy admits the frames that
    /// private-network ingress needs regardless of its egress rules: listener
    /// announcements, neighbor resolution within the guest's subnets, and
    /// replies to the flows that the endpoint admitted.
    pub fn with_ingress(mut self, ingress: EgressAction) -> Self {
        self.ingress = ingress;
        self
    }

    /// Applies the action for new inbound connections from host loopback,
    /// which explicit host-loopback access requests.
    ///
    /// With [`EgressAction::Allow`] and ingress denied, the endpoint publishes
    /// the guest's announced listeners on host loopback alone, and the policy
    /// admits the same frames regardless of its egress rules as a policy that
    /// allows ingress does. A policy that allows ingress already admits them,
    /// so this action changes neither its behavior nor its encoding.
    pub fn with_host_loopback_ingress(mut self, host_loopback_ingress: EgressAction) -> Self {
        self.host_loopback_ingress = host_loopback_ingress;
        self
    }

    /// Revalidates canonical fields after a serialized policy crosses a boundary.
    pub fn validate(&self) -> Result<(), InvalidEgressPolicy> {
        let mut rebound = Self::bind(
            self.guest_ipv4,
            self.prefix_length,
            self.guest_mac,
            self.gateway_ipv4,
            self.mode.clone(),
        )?;
        if let Some(link) = self.ipv6 {
            rebound = rebound.with_ipv6(link.guest(), link.prefix_length(), link.gateway())?;
        }
        let rebound = rebound
            .with_host_loopback(self.host_loopback, self.proxy_endpoint)?
            .with_ingress(self.ingress)
            .with_host_loopback_ingress(self.host_loopback_ingress);
        if rebound.mode != self.mode {
            return Err(InvalidEgressPolicy::NonCanonicalRules);
        }
        if rebound.next_hops != self.next_hops {
            return Err(InvalidEgressPolicy::InvalidNextHops);
        }
        Ok(())
    }

    /// Returns the canonical policy mode.
    pub fn mode(&self) -> &EgressPolicyMode {
        &self.mode
    }

    /// Returns the IPv6 identity of a dual-stack link.
    pub fn ipv6_link(&self) -> Option<EgressIpv6Link> {
        self.ipv6
    }

    /// Returns the stable manifest name of this policy mode.
    pub fn mode_name(&self) -> &'static str {
        match self.mode {
            EgressPolicyMode::AllowAll => "allow-all",
            EgressPolicyMode::DenyAll => "deny-all",
            EgressPolicyMode::AllowList(_) => "allow-list",
            EgressPolicyMode::BlockList(_) => "block-list",
            EgressPolicyMode::TcpEndpoints(_) => "endpoint",
            EgressPolicyMode::Rules { .. } => "rules",
        }
    }

    /// Returns the canonical next hops that ARP may resolve.
    pub fn next_hops(&self) -> &[Ipv4Addr] {
        &self.next_hops
    }

    /// Returns whether general host-loopback connectivity is permitted.
    pub fn host_loopback_action(&self) -> EgressAction {
        self.host_loopback
    }

    /// Returns the exact proxy endpoint exempted from host-loopback denial.
    pub fn proxy_endpoint(&self) -> Option<TcpEndpoint> {
        self.proxy_endpoint
    }

    /// Returns the default action for new inbound connections from the
    /// host's private networks.
    pub fn ingress_action(&self) -> EgressAction {
        self.ingress
    }

    /// Returns the action for new inbound connections from host loopback.
    pub fn host_loopback_ingress_action(&self) -> EgressAction {
        self.host_loopback_ingress
    }

    /// Returns whether the policy allows ingress, from the host's private
    /// networks or from host loopback alone, and so admits the frames that
    /// the publication of the guest's listeners needs.
    fn allows_ingress(&self) -> bool {
        self.ingress == EgressAction::Allow || self.host_loopback_ingress == EgressAction::Allow
    }

    /// Returns the range of a listener announcement's payload within a guest
    /// frame, or `None` when the policy denies ingress, including from host
    /// loopback, or the frame is no announcement. See
    /// [`crate::ingress::listener_announcement_payload`].
    pub fn listener_announcement(
        &self,
        frame_prefix: &[u8],
        frame_length: usize,
    ) -> Option<std::ops::Range<usize>> {
        if !self.allows_ingress() {
            return None;
        }
        crate::ingress::listener_announcement_payload(
            frame_prefix,
            frame_length,
            self.guest_mac.to_bytes(),
            self.guest_ipv4,
            self.gateway_ipv4,
        )
    }

    /// Returns whether `address` belongs to the guest's IPv4 subnet without
    /// being the guest itself.
    fn ipv4_subnet_contains(&self, address: Ipv4Addr) -> bool {
        let mask = prefix_mask(self.prefix_length);
        address != self.guest_ipv4 && u32::from(address) & mask == u32::from(self.guest_ipv4) & mask
    }

    /// Admits a frame that the rules denied with `denied` when it is a reply
    /// candidate and, with `carried`, when the endpoint carries its flow.
    fn admit_reply(
        candidate: Option<ReplyCandidate>,
        carried: Option<&mut dyn FnMut(&ReplyCandidate) -> bool>,
        denied: EgressDenied,
    ) -> Result<(), EgressDenied> {
        let admitted = match (candidate, carried) {
            (Some(_), None) => true,
            (Some(candidate), Some(carried)) => carried(&candidate),
            (None, _) => false,
        };
        if admitted { Ok(()) } else { Err(denied) }
    }

    /// Returns whether packet parsing and filtering are active.
    pub fn is_active(&self) -> bool {
        match &self.mode {
            EgressPolicyMode::AllowAll => false,
            EgressPolicyMode::Rules {
                default_action: EgressAction::Allow,
                deny,
                ..
            } if deny.is_empty() => false,
            _ => true,
        }
    }

    /// Returns whether the guest may reach the IPv4 gateway's DNS service
    /// under this policy.
    pub fn allows_gateway_dns(&self) -> bool {
        match &self.mode {
            EgressPolicyMode::AllowAll => true,
            EgressPolicyMode::DenyAll => false,
            EgressPolicyMode::AllowList(rules) => {
                rules.iter().any(|rule| rule.contains(self.gateway_ipv4))
            }
            EgressPolicyMode::BlockList(rules) => {
                !rules.iter().any(|rule| rule.contains(self.gateway_ipv4))
            }
            EgressPolicyMode::TcpEndpoints(_) => false,
            EgressPolicyMode::Rules { .. } => [EgressTransport::Tcp, EgressTransport::Udp]
                .into_iter()
                .any(|transport| {
                    self.rules_allow_destination(
                        IpAddr::V4(self.gateway_ipv4),
                        Some(PacketTransport {
                            transport,
                            port: Some(53),
                        }),
                    )
                }),
        }
    }

    /// Returns the gateway address whose DNS service the guest should use:
    /// the IPv4 gateway when the guest may reach its DNS service, and
    /// otherwise the IPv6 gateway when the guest may reach that one's. A
    /// policy that permits DNS over IPv6 alone thus still yields a resolver.
    pub fn gateway_dns_server(&self) -> Option<IpAddr> {
        if self.allows_gateway_dns() {
            return Some(IpAddr::V4(self.gateway_ipv4));
        }
        let gateway = IpAddr::V6(self.ipv6?.gateway());
        let EgressPolicyMode::Rules { .. } = &self.mode else {
            return None;
        };
        [EgressTransport::Tcp, EgressTransport::Udp]
            .into_iter()
            .any(|transport| {
                self.rules_allow_destination(
                    gateway,
                    Some(PacketTransport {
                        transport,
                        port: Some(53),
                    }),
                )
            })
            .then_some(gateway)
    }

    /// Returns canonical rule counts without exposing destinations.
    pub fn rule_counts(&self) -> (usize, usize) {
        match &self.mode {
            EgressPolicyMode::Rules { allow, deny, .. } => (allow.len(), deny.len()),
            EgressPolicyMode::AllowList(rules) => (rules.len(), 0),
            EgressPolicyMode::BlockList(rules) => (0, rules.len()),
            EgressPolicyMode::TcpEndpoints(rules) => (rules.len(), 0),
            EgressPolicyMode::AllowAll | EgressPolicyMode::DenyAll => (0, 0),
        }
    }

    fn rules_allow_destination(
        &self,
        destination: IpAddr,
        packet: Option<PacketTransport>,
    ) -> bool {
        let EgressPolicyMode::Rules {
            default_action,
            allow,
            deny,
        } = &self.mode
        else {
            return false;
        };
        if deny.iter().any(|rule| rule.matches(destination, packet)) {
            return false;
        }
        if allow.iter().any(|rule| rule.matches(destination, packet)) {
            return true;
        }
        *default_action == EgressAction::Allow
    }

    /// Returns whether the rules let the guest resolve the link-layer address
    /// of `target`: the gateway when the rules may permit traffic of the
    /// target's family, and another neighbor as a destination of every
    /// protocol.
    fn rules_allow_neighbor(&self, target: IpAddr, gateway: IpAddr) -> bool {
        let EgressPolicyMode::Rules {
            default_action,
            allow,
            deny,
        } = &self.mode
        else {
            return false;
        };
        if target == gateway {
            return *default_action == EgressAction::Allow
                || allow
                    .iter()
                    .any(|rule| rule.destination.is_ipv6() == target.is_ipv6());
        }
        if deny
            .iter()
            .any(|rule| rule.transport == EgressTransport::Any && rule.destination.contains(target))
        {
            return false;
        }
        if allow.iter().any(|rule| rule.destination.contains(target)) {
            return true;
        }
        *default_action == EgressAction::Allow
    }

    /// Returns whether an IPv4 rule names a port, which IPv4 fragments after
    /// the first cannot be checked against.
    fn rules_have_ipv4_port_restrictions(&self) -> bool {
        matches!(
            &self.mode,
            EgressPolicyMode::Rules { allow, deny, .. }
                if allow
                    .iter()
                    .chain(deny)
                    .any(|rule| rule.port != 0 && !rule.destination.is_ipv6())
        )
    }

    /// Returns whether the policy has an IPv6 identity or an IPv6 rule.
    fn has_ipv6(&self) -> bool {
        self.ipv6.is_some()
            || matches!(
                &self.mode,
                EgressPolicyMode::Rules { allow, deny, .. }
                    if allow.iter().chain(deny).any(|rule| rule.destination.is_ipv6())
            )
    }

    /// Returns the encoding version of [`Self::canonical_bytes`]: the ingress
    /// version for a policy that allows ingress, including from host loopback
    /// alone, the current version for a policy with IPv6, and otherwise the
    /// previous one, so that IPv4 policies keep their digests.
    pub fn encoding_version(&self) -> u32 {
        if self.allows_ingress() {
            INGRESS_EGRESS_POLICY_ENCODING_VERSION
        } else if self.has_ipv6() {
            EGRESS_POLICY_ENCODING_VERSION
        } else {
            IPV4_EGRESS_POLICY_ENCODING_VERSION
        }
    }

    /// Returns stable bytes suitable for a policy digest, in the encoding of
    /// [`Self::encoding_version`].
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.canonical_bytes_for_version(self.encoding_version())
            .expect("a policy's encoding version represents it")
    }

    /// Returns canonical bytes for a supported snapshot encoding version, or
    /// `None` when that version cannot represent the policy's ingress action,
    /// IPv6 identity, or rules.
    pub fn canonical_bytes_for_version(&self, version: u32) -> Option<Vec<u8>> {
        match version {
            INGRESS_EGRESS_POLICY_ENCODING_VERSION => Some(self.canonical_bytes_v5()),
            _ if self.allows_ingress() => None,
            EGRESS_POLICY_ENCODING_VERSION => Some(self.canonical_bytes_v4()),
            _ if self.has_ipv6() => None,
            LEGACY_EGRESS_POLICY_ENCODING_VERSION => Some(self.canonical_bytes_v1()),
            PREVIOUS_EGRESS_POLICY_ENCODING_VERSION => Some(self.canonical_bytes_v2()),
            IPV4_EGRESS_POLICY_ENCODING_VERSION => Some(self.canonical_bytes_v3()),
            _ => None,
        }
    }

    fn canonical_bytes_v1(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.push(LEGACY_EGRESS_POLICY_ENCODING_VERSION as u8);
        bytes.extend_from_slice(&self.guest_ipv4.octets());
        bytes.extend_from_slice(&self.gateway_ipv4.octets());
        append_policy_mode(&mut bytes, &self.mode, false);
        bytes
    }

    fn canonical_bytes_v2(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        // Version 2 bytes begin with the version 3 marker, as version 3 bytes
        // do.
        bytes.push(IPV4_EGRESS_POLICY_ENCODING_VERSION as u8);
        bytes.extend_from_slice(&self.guest_ipv4.octets());
        bytes.push(self.prefix_length);
        bytes.extend_from_slice(&self.guest_mac.to_bytes());
        bytes.extend_from_slice(&self.gateway_ipv4.octets());
        append_policy_mode(&mut bytes, &self.mode, false);
        bytes.push(0xff);
        bytes.extend_from_slice(&(self.next_hops.len() as u64).to_be_bytes());
        for next_hop in &self.next_hops {
            bytes.extend_from_slice(&next_hop.octets());
        }
        bytes
    }

    fn canonical_bytes_v3(&self) -> Vec<u8> {
        let mut bytes = self.canonical_bytes_v2();
        self.append_host_loopback(&mut bytes);
        bytes
    }

    /// Encodes the version 3 fields with every rule tagged by its address
    /// family, followed by the IPv6 identity.
    fn canonical_bytes_v4(&self) -> Vec<u8> {
        let mut bytes = vec![EGRESS_POLICY_ENCODING_VERSION as u8];
        bytes.extend_from_slice(&self.guest_ipv4.octets());
        bytes.push(self.prefix_length);
        bytes.extend_from_slice(&self.guest_mac.to_bytes());
        bytes.extend_from_slice(&self.gateway_ipv4.octets());
        append_policy_mode(&mut bytes, &self.mode, true);
        bytes.push(0xff);
        bytes.extend_from_slice(&(self.next_hops.len() as u64).to_be_bytes());
        for next_hop in &self.next_hops {
            bytes.extend_from_slice(&next_hop.octets());
        }
        self.append_host_loopback(&mut bytes);
        match self.ipv6 {
            Some(link) => {
                bytes.push(1);
                bytes.extend_from_slice(&link.guest().octets());
                bytes.push(link.prefix_length());
                bytes.extend_from_slice(&link.gateway().octets());
            }
            None => bytes.push(0),
        }
        bytes
    }

    /// Encodes the version 4 fields under the version 5 marker, followed by
    /// the ingress action: 0 allows ingress, 1 denies it, and 2 allows it from
    /// host loopback alone.
    fn canonical_bytes_v5(&self) -> Vec<u8> {
        let mut bytes = self.canonical_bytes_v4();
        bytes[0] = INGRESS_EGRESS_POLICY_ENCODING_VERSION as u8;
        bytes.push(match (self.ingress, self.host_loopback_ingress) {
            (EgressAction::Allow, _) => 0,
            (EgressAction::Deny, EgressAction::Deny) => 1,
            (EgressAction::Deny, EgressAction::Allow) => 2,
        });
        bytes
    }

    fn append_host_loopback(&self, bytes: &mut Vec<u8>) {
        bytes.push(match self.host_loopback {
            EgressAction::Allow => 0,
            EgressAction::Deny => 1,
        });
        if let Some(proxy) = self.proxy_endpoint {
            bytes.push(1);
            bytes.extend_from_slice(&proxy.address.octets());
            bytes.extend_from_slice(&proxy.port.to_be_bytes());
        } else {
            bytes.push(0);
        }
    }

    /// Validates and authorizes an Ethernet frame before backend submission.
    ///
    /// When the policy allows ingress, this admits every reply candidate; use
    /// [`Self::authorize_frame_with_flows`] where the endpoint's flows are
    /// known.
    pub fn authorize_frame(
        &self,
        frame_prefix: &[u8],
        frame_length: usize,
    ) -> Result<(), EgressDenied> {
        self.authorize(frame_prefix, frame_length, None)
    }

    /// Validates and authorizes an Ethernet frame like
    /// [`Self::authorize_frame`], but admits a reply candidate that the rules
    /// deny only when `carried` reports that the endpoint carries its flow.
    /// `routed` returns the host address to which the endpoint routes the
    /// guest's traffic to a virtual address, and the rules evaluate that
    /// traffic at the host address, or at the gateway of its family for host
    /// loopback.
    pub fn authorize_frame_with_flows(
        &self,
        frame_prefix: &[u8],
        frame_length: usize,
        carried: &mut dyn FnMut(&ReplyCandidate) -> bool,
        routed: &dyn Fn(IpAddr) -> Option<IpAddr>,
    ) -> Result<(), EgressDenied> {
        self.authorize(
            frame_prefix,
            frame_length,
            Some(Endpoint { carried, routed }),
        )
    }

    fn authorize(
        &self,
        frame_prefix: &[u8],
        frame_length: usize,
        endpoint: Option<Endpoint<'_>>,
    ) -> Result<(), EgressDenied> {
        if !self.is_active() {
            return Ok(());
        }
        if matches!(self.mode, EgressPolicyMode::DenyAll)
            && self.proxy_endpoint.is_none()
            && !self.allows_ingress()
        {
            return Err(EgressDenied::AllTrafficDenied);
        }
        ensure_available(frame_prefix, frame_length, 14, "Ethernet header")?;
        if frame_prefix[6..12] != self.guest_mac.to_bytes() {
            return Err(EgressDenied::SourceMacDenied);
        }
        let mut ether_type = read_u16(frame_prefix, 12);
        let mut l3_offset = 14;
        let vlan = matches!(ether_type, 0x8100 | 0x88a8);
        if vlan {
            if matches!(self.mode, EgressPolicyMode::TcpEndpoints(_)) {
                return Err(EgressDenied::VlanDenied);
            }
            ensure_available(frame_prefix, frame_length, 18, "VLAN header")?;
            ether_type = read_u16(frame_prefix, 16);
            l3_offset = 18;
            if matches!(ether_type, 0x8100 | 0x88a8) {
                return Err(EgressDenied::Malformed("stacked VLAN header"));
            }
        }

        match ether_type {
            0x0806 => self.authorize_arp(frame_prefix, frame_length, l3_offset),
            0x0800 => self.authorize_ipv4(frame_prefix, frame_length, l3_offset, endpoint),
            ipv6::ETHER_TYPE_IPV6 => {
                self.authorize_ipv6(frame_prefix, frame_length, l3_offset, endpoint)
            }
            other => Err(EgressDenied::UnsupportedEtherType(other)),
        }
    }

    fn authorize_arp(
        &self,
        frame: &[u8],
        frame_length: usize,
        offset: usize,
    ) -> Result<(), EgressDenied> {
        ensure_available(frame, frame_length, offset + 28, "ARP packet")?;
        if read_u16(frame, offset) != 1
            || read_u16(frame, offset + 2) != 0x0800
            || frame[offset + 4] != 6
            || frame[offset + 5] != 4
            || read_u16(frame, offset + 6) != 1
        {
            return Err(EgressDenied::Malformed("ARP request"));
        }
        let ethernet_destination = &frame[..6];
        let sender_hardware = &frame[offset + 8..offset + 14];
        let target_hardware = &frame[offset + 18..offset + 24];
        let broadcast_request =
            ethernet_destination == ETHERNET_BROADCAST && target_hardware == ETHERNET_UNSPECIFIED;
        // Linux probes a cached neighbor by unicast with an unspecified ARP target MAC.
        let unicast_request = ethernet_destination[0] & 1 == 0
            && ethernet_destination != ETHERNET_UNSPECIFIED
            && (target_hardware == ETHERNET_UNSPECIFIED || target_hardware == ethernet_destination);
        let sender = read_ipv4(frame, offset + 14);
        let target = read_ipv4(frame, offset + 24);
        if sender_hardware != self.guest_mac.to_bytes()
            || sender != self.guest_ipv4
            || !(match &self.mode {
                EgressPolicyMode::Rules { .. } => {
                    self.rules_allow_neighbor(IpAddr::V4(target), IpAddr::V4(self.gateway_ipv4))
                }
                _ => self.next_hops.contains(&target),
            } || (self.allows_ingress() && self.ipv4_subnet_contains(target)))
            || (!broadcast_request && !unicast_request)
        {
            return Err(EgressDenied::ArpDenied);
        }
        Ok(())
    }

    fn authorize_ipv4(
        &self,
        frame: &[u8],
        frame_length: usize,
        offset: usize,
        endpoint: Option<Endpoint<'_>>,
    ) -> Result<(), EgressDenied> {
        ensure_available(frame, frame_length, offset + 20, "IPv4 header")?;
        let version_ihl = frame[offset];
        let header_length = usize::from(version_ihl & 0x0f) * 4;
        if version_ihl >> 4 != 4 || header_length < 20 {
            return Err(EgressDenied::Malformed("IPv4 header"));
        }
        if header_length != 20 {
            return Err(EgressDenied::Ipv4OptionsDenied);
        }
        ensure_available(frame, frame_length, offset + header_length, "IPv4 options")?;
        let total_length = usize::from(read_u16(frame, offset + 2));
        if total_length < header_length
            || offset
                .checked_add(total_length)
                .is_none_or(|end| end > frame_length)
        {
            return Err(EgressDenied::Malformed("IPv4 total length"));
        }
        if !ipv4_checksum_is_valid(&frame[offset..offset + header_length]) {
            return Err(EgressDenied::Malformed("IPv4 checksum"));
        }
        if read_ipv4(frame, offset + 12) != self.guest_ipv4 {
            return Err(EgressDenied::SourceAddressDenied);
        }

        let destination = read_ipv4(frame, offset + 16);
        let fragments = read_u16(frame, offset + 6) & 0x3fff;
        if offset == 14 && self.listener_announcement(frame, frame_length).is_some() {
            return Ok(());
        }
        if let Some(proxy) = self.proxy_endpoint
            && destination == proxy.address
            && fragments == 0
            && frame[offset + 9] == 6
        {
            validate_transport(
                frame,
                frame_length,
                offset,
                header_length,
                total_length,
                fragments,
            )?;
            if read_u16(frame, offset + header_length + 2) == proxy.port {
                return Ok(());
            }
        }
        let rule_destination = match endpoint
            .as_ref()
            .and_then(|endpoint| endpoint.route(IpAddr::V4(destination)))
        {
            Some(IpAddr::V4(routed)) if routed.is_loopback() => self.gateway_ipv4,
            Some(IpAddr::V4(routed)) => routed,
            _ => destination,
        };
        let packet = Ipv4Packet {
            frame,
            frame_length,
            offset,
            header_length,
            total_length,
            fragments,
            destination,
            rule_destination,
        };
        match self.authorize_ipv4_destination(&packet) {
            Err(
                denied @ (EgressDenied::DestinationDenied
                | EgressDenied::AllTrafficDenied
                | EgressDenied::EndpointDenied),
            ) if self.allows_ingress() => Self::admit_reply(
                packet.reply_candidate()?,
                endpoint.map(|endpoint| endpoint.carried),
                denied,
            ),
            verdict => verdict,
        }
    }

    /// Applies the policy mode to a validated IPv4 packet.
    fn authorize_ipv4_destination(&self, packet: &Ipv4Packet<'_>) -> Result<(), EgressDenied> {
        let Ipv4Packet {
            frame,
            frame_length,
            offset,
            header_length,
            total_length,
            fragments,
            destination: _,
            rule_destination: destination,
        } = *packet;
        match &self.mode {
            EgressPolicyMode::AllowAll => Ok(()),
            EgressPolicyMode::DenyAll => Err(EgressDenied::AllTrafficDenied),
            EgressPolicyMode::AllowList(rules) => {
                validate_transport(
                    frame,
                    frame_length,
                    offset,
                    header_length,
                    total_length,
                    fragments,
                )?;
                if rules.iter().any(|rule| rule.contains(destination)) {
                    Ok(())
                } else {
                    Err(EgressDenied::DestinationDenied)
                }
            }
            EgressPolicyMode::BlockList(rules) => {
                validate_transport(
                    frame,
                    frame_length,
                    offset,
                    header_length,
                    total_length,
                    fragments,
                )?;
                if rules.iter().any(|rule| rule.contains(destination)) {
                    Err(EgressDenied::DestinationDenied)
                } else {
                    Ok(())
                }
            }
            EgressPolicyMode::TcpEndpoints(endpoints) => {
                if fragments != 0 || frame[offset + 9] != 6 {
                    return Err(EgressDenied::EndpointDenied);
                }
                let tcp_offset = offset + header_length;
                ensure_available(frame, frame_length, tcp_offset + 20, "TCP header")?;
                if total_length < header_length + 20 {
                    return Err(EgressDenied::Malformed("TCP length"));
                }
                let tcp_header_length = usize::from(frame[tcp_offset + 12] >> 4) * 4;
                if tcp_header_length < 20 || total_length < header_length + tcp_header_length {
                    return Err(EgressDenied::Malformed("TCP header"));
                }
                let destination_port = read_u16(frame, tcp_offset + 2);
                if endpoints.iter().any(|endpoint| {
                    endpoint.address == destination && endpoint.port == destination_port
                }) {
                    Ok(())
                } else {
                    Err(EgressDenied::EndpointDenied)
                }
            }
            EgressPolicyMode::Rules { .. } => {
                let packet = rule_transport(
                    frame,
                    frame_length,
                    offset,
                    header_length,
                    total_length,
                    fragments,
                    self.rules_have_ipv4_port_restrictions(),
                )?;
                if self.rules_allow_destination(IpAddr::V4(destination), packet) {
                    Ok(())
                } else {
                    Err(EgressDenied::DestinationDenied)
                }
            }
        }
    }
}

/// A guest IPv4 packet whose header the policy validated.
#[derive(Clone, Copy)]
struct Ipv4Packet<'a> {
    frame: &'a [u8],
    frame_length: usize,
    offset: usize,
    header_length: usize,
    total_length: usize,
    fragments: u16,
    destination: Ipv4Addr,
    /// The address at which the rules evaluate the packet.
    rule_destination: Ipv4Addr,
}

/// What the endpoint that applies a policy knows about the guest's traffic.
struct Endpoint<'a> {
    /// Reports whether the endpoint carries a reply candidate's flow.
    carried: &'a mut dyn FnMut(&ReplyCandidate) -> bool,
    /// Returns the host address to which the endpoint routes the guest's
    /// traffic to a virtual address.
    routed: &'a dyn Fn(IpAddr) -> Option<IpAddr>,
}

impl Endpoint<'_> {
    /// Returns the host address to which the endpoint routes the guest's
    /// traffic to `destination`, when that is a virtual address.
    fn route(&self, destination: IpAddr) -> Option<IpAddr> {
        (self.routed)(destination)
    }
}

impl Ipv4Packet<'_> {
    /// Returns the packet's reply candidate: an unfragmented TCP segment that
    /// opens no connection, or an unfragmented UDP datagram.
    fn reply_candidate(&self) -> Result<Option<ReplyCandidate>, EgressDenied> {
        if self.fragments != 0 {
            return Ok(None);
        }
        validate_transport(
            self.frame,
            self.frame_length,
            self.offset,
            self.header_length,
            self.total_length,
            self.fragments,
        )?;
        let transport_offset = self.offset + self.header_length;
        let transport = match self.frame[self.offset + 9] {
            6 if !opens_tcp_connection(self.frame[transport_offset + 13]) => IngressTransport::Tcp,
            17 => IngressTransport::Udp,
            _ => return Ok(None),
        };
        Ok(Some(ReplyCandidate {
            transport,
            guest: SocketAddr::from((
                read_ipv4(self.frame, self.offset + 12),
                read_u16(self.frame, transport_offset),
            )),
            peer: SocketAddr::from((self.destination, read_u16(self.frame, transport_offset + 2))),
        }))
    }
}

/// Returns whether TCP `flags` are those of a segment that opens a
/// connection: SYN without ACK.
fn opens_tcp_connection(flags: u8) -> bool {
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    flags & (SYN | ACK) == SYN
}

/// Reason an active egress policy rejected a frame.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum EgressDenied {
    /// The configured posture denies every guest-originated frame.
    #[error("all egress traffic is denied")]
    AllTrafficDenied,
    /// A required packet structure was truncated or internally inconsistent.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// The policy does not permit this layer-2 protocol.
    #[error("unsupported Ethernet type {0:#06x}")]
    UnsupportedEtherType(u16),
    /// Exact endpoint mode does not permit VLAN encapsulation.
    #[error("VLAN traffic is denied by exact endpoint policy")]
    VlanDenied,
    /// The Ethernet source does not match the bound guest identity.
    #[error("Ethernet source does not match the configured guest")]
    SourceMacDenied,
    /// ARP was not a canonical request for an authorized next hop.
    #[error("ARP request does not resolve an authorized next hop")]
    ArpDenied,
    /// The packet tried to spoof another source address.
    #[error("IP source does not match the configured guest")]
    SourceAddressDenied,
    /// IPv4 options are not supported because source routing can change the
    /// effective destination after policy evaluation.
    #[error("IPv4 options are denied by policy")]
    Ipv4OptionsDenied,
    /// An allow-list, block-list, or rule denied the destination.
    #[error("IP destination is denied")]
    DestinationDenied,
    /// Exact endpoint mode denied the protocol, address, or TCP port.
    #[error("traffic does not match an allowed TCP endpoint")]
    EndpointDenied,
    /// Port-specific rules cannot safely authorize fragmented transport headers.
    #[error("IPv4 fragments are denied by port-specific egress policy")]
    FragmentDenied,
    /// IPv6 extension headers are not supported because they can hide the
    /// transport header, fragment the packet, or, as a routing header, change
    /// the effective destination after policy evaluation.
    #[error("IPv6 extension headers are denied by policy")]
    Ipv6ExtensionHeaderDenied,
    /// An IPv4-mapped IPv6 destination would reach an IPv4 host outside the
    /// IPv4 rules.
    #[error("IPv4-mapped IPv6 destinations are denied by policy")]
    Ipv4MappedDestinationDenied,
    /// Neighbor Discovery was not a canonical solicitation of an authorized
    /// neighbor.
    #[error("Neighbor Discovery does not resolve an authorized neighbor")]
    NeighborDiscoveryDenied,
}

fn prefix_mask(prefix_length: u8) -> u32 {
    if prefix_length == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_length)
    }
}

fn contains_address(network: Ipv4Addr, mask: u32, address: Ipv4Addr) -> bool {
    u32::from(address) & mask == u32::from(network)
}

fn invalid_special_endpoint_address(
    address: Ipv4Addr,
    guest: Ipv4Addr,
    network: Ipv4Addr,
    broadcast: Ipv4Addr,
) -> Option<InvalidEndpointAddress> {
    let first = address.octets()[0];
    if address.is_unspecified() {
        Some(InvalidEndpointAddress::Unspecified)
    } else if first == 0 {
        Some(InvalidEndpointAddress::CurrentNetwork)
    } else if address.is_loopback() {
        Some(InvalidEndpointAddress::Loopback)
    } else if address.is_link_local() {
        Some(InvalidEndpointAddress::LinkLocal)
    } else if address.is_multicast() {
        Some(InvalidEndpointAddress::Multicast)
    } else if address.is_broadcast() {
        Some(InvalidEndpointAddress::LimitedBroadcast)
    } else if first >= 240 {
        Some(InvalidEndpointAddress::Reserved)
    } else if address == guest {
        Some(InvalidEndpointAddress::Guest)
    } else if address == network {
        Some(InvalidEndpointAddress::SubnetNetwork)
    } else if address == broadcast {
        Some(InvalidEndpointAddress::SubnetBroadcast)
    } else {
        None
    }
}

/// Appends the canonical encoding of `mode`. With `tagged_rules`, each rule
/// begins with its address family, which encodings that predate IPv6 rules
/// omit.
fn append_policy_mode(bytes: &mut Vec<u8>, mode: &EgressPolicyMode, tagged_rules: bool) {
    match mode {
        EgressPolicyMode::AllowAll => bytes.push(0),
        EgressPolicyMode::DenyAll => bytes.push(4),
        EgressPolicyMode::AllowList(rules) => {
            bytes.push(1);
            append_cidrs(bytes, rules);
        }
        EgressPolicyMode::BlockList(rules) => {
            bytes.push(2);
            append_cidrs(bytes, rules);
        }
        EgressPolicyMode::TcpEndpoints(endpoints) => {
            bytes.push(3);
            let mut endpoints = endpoints.clone();
            endpoints.sort_unstable();
            endpoints.dedup();
            for endpoint in endpoints {
                bytes.extend_from_slice(&endpoint.address.octets());
                bytes.extend_from_slice(&endpoint.port.to_be_bytes());
            }
        }
        EgressPolicyMode::Rules {
            default_action,
            allow,
            deny,
        } => {
            bytes.push(5);
            bytes.push(match default_action {
                EgressAction::Allow => 0,
                EgressAction::Deny => 1,
            });
            append_rules(bytes, allow, tagged_rules);
            append_rules(bytes, deny, tagged_rules);
        }
    }
}

fn append_cidrs(bytes: &mut Vec<u8>, rules: &[Ipv4Cidr]) {
    let mut rules = rules.to_vec();
    rules.sort_unstable();
    rules.dedup();
    for rule in rules {
        bytes.extend_from_slice(&rule.network.octets());
        bytes.push(rule.prefix_length);
    }
}

fn append_rules(bytes: &mut Vec<u8>, rules: &[EgressRule], tagged: bool) {
    let mut rules = rules.to_vec();
    rules.sort_unstable();
    rules.dedup();
    bytes.extend_from_slice(&(rules.len() as u64).to_be_bytes());
    for rule in rules {
        match rule.destination {
            EgressDestination::Ipv4(network) => {
                if tagged {
                    bytes.push(4);
                }
                bytes.extend_from_slice(&network.network.octets());
                bytes.push(network.prefix_length);
            }
            EgressDestination::Ipv6(network) => {
                assert!(tagged, "only tagged encodings represent IPv6 rules");
                bytes.push(6);
                bytes.extend_from_slice(&network.network().octets());
                bytes.push(network.prefix_length());
            }
        }
        // A range of TCP or UDP ports encodes as transport 4 or 5 and appends
        // its last port, so it differs from every other rule while their
        // encodings stay unchanged.
        let (transport, end_port) = match rule.transport {
            EgressTransport::Any => (0, None),
            EgressTransport::Tcp if rule.end_port == rule.port => (1, None),
            EgressTransport::Udp if rule.end_port == rule.port => (2, None),
            EgressTransport::Icmp => (3, None),
            EgressTransport::Tcp => (4, Some(rule.end_port)),
            EgressTransport::Udp => (5, Some(rule.end_port)),
        };
        bytes.push(transport);
        bytes.extend_from_slice(&rule.port.to_be_bytes());
        if let Some(end_port) = end_port {
            bytes.extend_from_slice(&end_port.to_be_bytes());
        }
    }
}

fn ensure_available(
    prefix: &[u8],
    frame_length: usize,
    needed: usize,
    description: &'static str,
) -> Result<(), EgressDenied> {
    if needed > frame_length || needed > prefix.len() {
        Err(EgressDenied::Malformed(description))
    } else {
        Ok(())
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_ipv4(bytes: &[u8], offset: usize) -> Ipv4Addr {
    Ipv4Addr::new(
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    )
}

fn ipv4_checksum_is_valid(header: &[u8]) -> bool {
    let mut sum = header
        .chunks_exact(2)
        .fold(0u32, |sum, word| sum + u32::from(read_u16(word, 0)));
    while sum > u32::from(u16::MAX) {
        sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
    }
    sum == u32::from(u16::MAX)
}

fn validate_transport(
    frame: &[u8],
    frame_length: usize,
    ip_offset: usize,
    ip_header_length: usize,
    ip_total_length: usize,
    fragments: u16,
) -> Result<(), EgressDenied> {
    if fragments != 0 {
        return Ok(());
    }
    let transport_offset = ip_offset + ip_header_length;
    let payload_length = ip_total_length - ip_header_length;
    match frame[ip_offset + 9] {
        6 => {
            ensure_available(frame, frame_length, transport_offset + 20, "TCP header")?;
            if payload_length < 20 {
                return Err(EgressDenied::Malformed("TCP length"));
            }
            let header_length = usize::from(frame[transport_offset + 12] >> 4) * 4;
            if header_length < 20 || header_length > payload_length {
                return Err(EgressDenied::Malformed("TCP header"));
            }
        }
        17 => {
            ensure_available(frame, frame_length, transport_offset + 8, "UDP header")?;
            let length = usize::from(read_u16(frame, transport_offset + 4));
            if length < 8 || length > payload_length {
                return Err(EgressDenied::Malformed("UDP length"));
            }
        }
        1 => {
            ensure_available(frame, frame_length, transport_offset + 8, "ICMP header")?;
            if payload_length < 8 {
                return Err(EgressDenied::Malformed("ICMP length"));
            }
        }
        _ => {}
    }
    Ok(())
}

fn rule_transport(
    frame: &[u8],
    frame_length: usize,
    ip_offset: usize,
    ip_header_length: usize,
    ip_total_length: usize,
    fragments: u16,
    has_port_restrictions: bool,
) -> Result<Option<PacketTransport>, EgressDenied> {
    validate_transport(
        frame,
        frame_length,
        ip_offset,
        ip_header_length,
        ip_total_length,
        fragments,
    )?;
    // Later fragments carry no transport header, so only port-free rules can
    // classify a fragment, by its IPv4 protocol.
    if fragments != 0 && has_port_restrictions {
        return Err(EgressDenied::FragmentDenied);
    }
    let transport = match frame[ip_offset + 9] {
        1 => EgressTransport::Icmp,
        6 => EgressTransport::Tcp,
        17 => EgressTransport::Udp,
        _ => return Ok(None),
    };
    let port = (fragments == 0 && transport != EgressTransport::Icmp)
        .then(|| read_u16(frame, ip_offset + ip_header_length + 2));
    Ok(Some(PacketTransport { transport, port }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    const GUEST_IPV4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const PREFIX_LENGTH: u8 = 24;
    const GATEWAY_IPV4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const GUEST_MAC_BYTES: [u8; 6] = [0x52, 0x54, 0, 0, 0, 2];

    fn bind(mode: EgressPolicyMode) -> EgressPolicy {
        EgressPolicy::bind(
            GUEST_IPV4,
            PREFIX_LENGTH,
            MacAddress::new(GUEST_MAC_BYTES),
            GATEWAY_IPV4,
            mode,
        )
        .unwrap()
    }

    fn set_ipv4_checksum(frame: &mut [u8], ip_offset: usize) {
        frame[ip_offset + 10..ip_offset + 12].fill(0);
        let header_length = usize::from(frame[ip_offset] & 0x0f) * 4;
        let header = &frame[ip_offset..ip_offset + header_length];
        let mut sum = header
            .chunks_exact(2)
            .fold(0u32, |sum, word| sum + u32::from(read_u16(word, 0)));
        while sum > u32::from(u16::MAX) {
            sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
        }
        frame[ip_offset + 10..ip_offset + 12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    }

    fn tcp_frame(destination: Ipv4Addr, destination_port: u16) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 20];
        frame[6..12].copy_from_slice(&GUEST_MAC_BYTES);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut frame[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&40u16.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&Ipv4Addr::new(10, 0, 0, 2).octets());
        ip[16..20].copy_from_slice(&destination.octets());
        ip[20..22].copy_from_slice(&12345u16.to_be_bytes());
        ip[22..24].copy_from_slice(&destination_port.to_be_bytes());
        ip[32] = 5 << 4;
        set_ipv4_checksum(&mut frame, 14);
        frame
    }

    fn udp_frame(destination: Ipv4Addr, destination_port: u16) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 8];
        frame[6..12].copy_from_slice(&GUEST_MAC_BYTES);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut frame[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&28u16.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&Ipv4Addr::new(10, 0, 0, 2).octets());
        ip[16..20].copy_from_slice(&destination.octets());
        ip[20..22].copy_from_slice(&12345u16.to_be_bytes());
        ip[22..24].copy_from_slice(&destination_port.to_be_bytes());
        ip[24..26].copy_from_slice(&8u16.to_be_bytes());
        set_ipv4_checksum(&mut frame, 14);
        frame
    }

    fn icmp_echo_frame(destination: Ipv4Addr) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 8];
        frame[6..12].copy_from_slice(&GUEST_MAC_BYTES);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut frame[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&28u16.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 1;
        ip[12..16].copy_from_slice(&GUEST_IPV4.octets());
        ip[16..20].copy_from_slice(&destination.octets());
        ip[20] = 8;
        set_ipv4_checksum(&mut frame, 14);
        frame
    }

    /// Rewrites the IPv4 flags and fragment offset of `frame`.
    fn fragmented(mut frame: Vec<u8>, flags_and_offset: u16) -> Vec<u8> {
        frame[20..22].copy_from_slice(&flags_and_offset.to_be_bytes());
        set_ipv4_checksum(&mut frame, 14);
        frame
    }

    fn rule_policy(default_action: EgressAction, allow: &[&str], deny: &[&str]) -> EgressPolicy {
        let parse = |rules: &[&str]| {
            rules
                .iter()
                .map(|rule| rule.parse().unwrap())
                .collect::<Vec<EgressRule>>()
        };
        bind(EgressPolicyMode::Rules {
            default_action,
            allow: parse(allow),
            deny: parse(deny),
        })
    }

    fn arp_request(
        target: Ipv4Addr,
        ethernet_destination: [u8; 6],
        target_hardware: [u8; 6],
    ) -> Vec<u8> {
        let mut frame = vec![0u8; 42];
        frame[..6].copy_from_slice(&ethernet_destination);
        frame[6..12].copy_from_slice(&GUEST_MAC_BYTES);
        frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        frame[14..16].copy_from_slice(&1u16.to_be_bytes());
        frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[18] = 6;
        frame[19] = 4;
        frame[20..22].copy_from_slice(&1u16.to_be_bytes());
        frame[22..28].copy_from_slice(&GUEST_MAC_BYTES);
        frame[28..32].copy_from_slice(&GUEST_IPV4.octets());
        frame[32..38].copy_from_slice(&target_hardware);
        frame[38..42].copy_from_slice(&target.octets());
        frame
    }

    #[test]
    fn policy_rules_are_parsed_and_canonicalized() {
        let policy = bind(EgressPolicyMode::AllowList(vec![
            "192.168.1.9/24".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "192.168.1.0/24".parse().unwrap(),
        ]));
        let EgressPolicyMode::AllowList(rules) = policy.mode() else {
            panic!("unexpected policy mode")
        };
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1].network(), Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(policy.next_hops(), &[GATEWAY_IPV4]);
        assert!(policy.allows_gateway_dns());
        assert!(policy.validate().is_ok());
        assert_ne!(
            policy
                .canonical_bytes_for_version(LEGACY_EGRESS_POLICY_ENCODING_VERSION)
                .unwrap(),
            policy.canonical_bytes()
        );
    }

    #[test]
    fn exact_endpoint_policy_filters_before_transmission() {
        let policy = bind(EgressPolicyMode::TcpEndpoints(vec![
            "192.0.2.7:443".parse().unwrap(),
        ]));
        let allowed = tcp_frame(Ipv4Addr::new(192, 0, 2, 7), 443);
        policy.authorize_frame(&allowed, allowed.len()).unwrap();

        let denied = tcp_frame(Ipv4Addr::new(192, 0, 2, 7), 80);
        assert_eq!(
            policy.authorize_frame(&denied, denied.len()),
            Err(EgressDenied::EndpointDenied)
        );
        let mut malformed = allowed.clone();
        malformed[24] ^= 1;
        assert_eq!(
            policy.authorize_frame(&malformed, malformed.len()),
            Err(EgressDenied::Malformed("IPv4 checksum"))
        );
        let mut spoofed_mac = allowed.clone();
        spoofed_mac[11] ^= 1;
        assert_eq!(
            policy.authorize_frame(&spoofed_mac, spoofed_mac.len()),
            Err(EgressDenied::SourceMacDenied)
        );

        let mut with_options = allowed.clone();
        with_options.splice(34..34, [1, 1, 1, 0]);
        with_options[14] = 0x46;
        with_options[16..18].copy_from_slice(&44u16.to_be_bytes());
        set_ipv4_checksum(&mut with_options, 14);
        assert_eq!(
            policy.authorize_frame(&with_options, with_options.len()),
            Err(EgressDenied::Ipv4OptionsDenied)
        );

        let udp = udp_frame(Ipv4Addr::new(192, 0, 2, 7), 443);
        assert_eq!(
            policy.authorize_frame(&udp, udp.len()),
            Err(EgressDenied::EndpointDenied)
        );
        let mut ipv6 = vec![0u8; 14 + 40];
        ipv6[6..12].copy_from_slice(&GUEST_MAC_BYTES);
        ipv6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        assert_eq!(
            policy.authorize_frame(&ipv6, ipv6.len()),
            Err(EgressDenied::UnsupportedEtherType(0x86dd))
        );
        let mut vlan = vec![0u8; allowed.len() + 4];
        vlan[..12].copy_from_slice(&allowed[..12]);
        vlan[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        vlan[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        vlan[18..].copy_from_slice(&allowed[14..]);
        assert_eq!(
            policy.authorize_frame(&vlan, vlan.len()),
            Err(EgressDenied::VlanDenied)
        );
    }

    #[test]
    fn endpoint_policy_resolves_only_required_next_hops_without_widening_ipv4() {
        let on_link = Ipv4Addr::new(10, 0, 0, 9);
        let off_subnet = Ipv4Addr::new(192, 0, 2, 7);
        let unrelated = Ipv4Addr::new(10, 0, 0, 10);
        let policy = bind(EgressPolicyMode::TcpEndpoints(vec![
            "10.0.0.9:8443".parse().unwrap(),
            "192.0.2.7:443".parse().unwrap(),
            "10.0.0.9:443".parse().unwrap(),
            "10.0.0.9:443".parse().unwrap(),
        ]));

        assert_eq!(policy.next_hops(), &[GATEWAY_IPV4, on_link]);
        for target in [GATEWAY_IPV4, on_link] {
            let request = arp_request(target, ETHERNET_BROADCAST, ETHERNET_UNSPECIFIED);
            policy
                .authorize_frame(&request, request.len())
                .expect("required next hop must be resolvable");
        }
        let unrelated_request = arp_request(unrelated, ETHERNET_BROADCAST, ETHERNET_UNSPECIFIED);
        assert_eq!(
            policy.authorize_frame(&unrelated_request, unrelated_request.len()),
            Err(EgressDenied::ArpDenied)
        );

        policy
            .authorize_frame(&tcp_frame(on_link, 443), 54)
            .unwrap();
        policy
            .authorize_frame(&tcp_frame(off_subnet, 443), 54)
            .unwrap();
        let wrong_port = tcp_frame(on_link, 80);
        assert_eq!(
            policy.authorize_frame(&wrong_port, wrong_port.len()),
            Err(EgressDenied::EndpointDenied)
        );
        let unrelated_ipv4 = tcp_frame(unrelated, 443);
        assert_eq!(
            policy.authorize_frame(&unrelated_ipv4, unrelated_ipv4.len()),
            Err(EgressDenied::EndpointDenied)
        );
    }

    #[test]
    fn endpoint_policy_rejects_invalid_destination_identities() {
        let invalid = [
            (Ipv4Addr::UNSPECIFIED, InvalidEndpointAddress::Unspecified),
            (
                Ipv4Addr::new(0, 1, 2, 3),
                InvalidEndpointAddress::CurrentNetwork,
            ),
            (
                Ipv4Addr::new(127, 0, 0, 1),
                InvalidEndpointAddress::Loopback,
            ),
            (
                Ipv4Addr::new(169, 254, 1, 1),
                InvalidEndpointAddress::LinkLocal,
            ),
            (
                Ipv4Addr::new(224, 0, 0, 1),
                InvalidEndpointAddress::Multicast,
            ),
            (
                Ipv4Addr::BROADCAST,
                InvalidEndpointAddress::LimitedBroadcast,
            ),
            (
                Ipv4Addr::new(240, 0, 0, 1),
                InvalidEndpointAddress::Reserved,
            ),
            (GUEST_IPV4, InvalidEndpointAddress::Guest),
            (
                Ipv4Addr::new(10, 0, 0, 0),
                InvalidEndpointAddress::SubnetNetwork,
            ),
            (
                Ipv4Addr::new(10, 0, 0, 255),
                InvalidEndpointAddress::SubnetBroadcast,
            ),
        ];

        for (address, reason) in invalid {
            let endpoint = format!("{address}:443").parse().unwrap();
            assert_eq!(
                EgressPolicy::bind(
                    GUEST_IPV4,
                    PREFIX_LENGTH,
                    MacAddress::new(GUEST_MAC_BYTES),
                    GATEWAY_IPV4,
                    EgressPolicyMode::TcpEndpoints(vec![endpoint]),
                ),
                Err(InvalidEgressPolicy::InvalidEndpoint { address, reason })
            );
        }
    }

    #[test]
    fn decoded_policy_must_preserve_canonical_rules_and_next_hops() {
        let mut noncanonical_rules = bind(EgressPolicyMode::TcpEndpoints(vec![
            "10.0.0.9:443".parse().unwrap(),
        ]));
        let EgressPolicyMode::TcpEndpoints(endpoints) = &mut noncanonical_rules.mode else {
            panic!("expected endpoint policy")
        };
        endpoints.push("10.0.0.9:443".parse().unwrap());
        assert_eq!(
            noncanonical_rules.validate(),
            Err(InvalidEgressPolicy::NonCanonicalRules)
        );

        let mut invalid_next_hops = bind(EgressPolicyMode::TcpEndpoints(vec![
            "10.0.0.9:443".parse().unwrap(),
        ]));
        invalid_next_hops
            .next_hops
            .push(Ipv4Addr::new(10, 0, 0, 10));
        assert_eq!(
            invalid_next_hops.validate(),
            Err(InvalidEgressPolicy::InvalidNextHops)
        );
    }

    #[test]
    fn arp_requires_canonical_guest_requests() {
        let on_link = Ipv4Addr::new(10, 0, 0, 9);
        let peer_mac = [0x52, 0x54, 0, 0, 0, 9];
        let policy = bind(EgressPolicyMode::TcpEndpoints(vec![
            "10.0.0.9:443".parse().unwrap(),
        ]));

        let broadcast = arp_request(on_link, ETHERNET_BROADCAST, ETHERNET_UNSPECIFIED);
        policy.authorize_frame(&broadcast, broadcast.len()).unwrap();
        let unicast_refresh = arp_request(on_link, peer_mac, peer_mac);
        policy
            .authorize_frame(&unicast_refresh, unicast_refresh.len())
            .unwrap();

        let mut ethernet_spoof = broadcast.clone();
        ethernet_spoof[11] ^= 1;
        assert_eq!(
            policy.authorize_frame(&ethernet_spoof, ethernet_spoof.len()),
            Err(EgressDenied::SourceMacDenied)
        );
        let mut sender_hardware_spoof = broadcast.clone();
        sender_hardware_spoof[27] ^= 1;
        assert_eq!(
            policy.authorize_frame(&sender_hardware_spoof, sender_hardware_spoof.len()),
            Err(EgressDenied::ArpDenied)
        );
        let mut sender_ip_spoof = broadcast.clone();
        sender_ip_spoof[31] ^= 1;
        assert_eq!(
            policy.authorize_frame(&sender_ip_spoof, sender_ip_spoof.len()),
            Err(EgressDenied::ArpDenied)
        );
        let mut noncanonical_target_hardware = broadcast.clone();
        noncanonical_target_hardware[37] = 1;
        assert_eq!(
            policy.authorize_frame(
                &noncanonical_target_hardware,
                noncanonical_target_hardware.len()
            ),
            Err(EgressDenied::ArpDenied)
        );
        let mut reply = broadcast.clone();
        reply[20..22].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(
            policy.authorize_frame(&reply, reply.len()),
            Err(EgressDenied::Malformed("ARP request"))
        );
        assert_eq!(
            policy.authorize_frame(&broadcast[..40], broadcast.len()),
            Err(EgressDenied::Malformed("ARP packet"))
        );
    }

    #[test]
    fn unicast_arp_probe_to_the_gateway() {
        let gateway = Ipv4Addr::new(10, 0, 0, 1);
        let gateway_mac = [0x52, 0x54, 0, 0, 0, 1];
        let probe = arp_request(gateway, gateway_mac, ETHERNET_UNSPECIFIED);
        let policy = rule_policy(EgressAction::Allow, &[], &["10.0.0.1:tcp:8765"]);
        assert_eq!(policy.authorize_frame(&probe, probe.len()), Ok(()));

        let deny = rule_policy(EgressAction::Deny, &[], &[]);
        assert_eq!(
            deny.authorize_frame(&probe, probe.len()),
            Err(EgressDenied::ArpDenied)
        );
        let mismatched = arp_request(gateway, gateway_mac, [0x52, 0x54, 0, 0, 0, 9]);
        assert_eq!(
            policy.authorize_frame(&mismatched, mismatched.len()),
            Err(EgressDenied::ArpDenied)
        );
    }

    #[test]
    fn list_policies_filter_destinations_and_allow_only_gateway_arp() {
        let allowed_destination = Ipv4Addr::new(192, 0, 2, 7);
        let blocked_destination = Ipv4Addr::new(198, 51, 100, 9);
        let allow = bind(EgressPolicyMode::AllowList(vec![
            "192.0.2.0/24".parse().unwrap(),
        ]));
        let allowed = tcp_frame(allowed_destination, 80);
        allow.authorize_frame(&allowed, allowed.len()).unwrap();
        let denied = tcp_frame(blocked_destination, 80);
        assert_eq!(
            allow.authorize_frame(&denied, denied.len()),
            Err(EgressDenied::DestinationDenied)
        );

        let block = bind(EgressPolicyMode::BlockList(vec![
            "198.51.100.0/24".parse().unwrap(),
        ]));
        block.authorize_frame(&allowed, allowed.len()).unwrap();
        assert_eq!(
            block.authorize_frame(&denied, denied.len()),
            Err(EgressDenied::DestinationDenied)
        );

        let gateway_request = arp_request(GATEWAY_IPV4, ETHERNET_BROADCAST, ETHERNET_UNSPECIFIED);
        allow
            .authorize_frame(&gateway_request, gateway_request.len())
            .unwrap();
        let other_arp = arp_request(
            Ipv4Addr::new(10, 0, 0, 9),
            ETHERNET_BROADCAST,
            ETHERNET_UNSPECIFIED,
        );
        assert_eq!(
            allow.authorize_frame(&other_arp, other_arp.len()),
            Err(EgressDenied::ArpDenied)
        );
    }

    #[test]
    fn l3_l4_rules_parse_and_apply_deny_precedence() {
        assert_eq!(
            "192.0.2.9/24:tcp:443".parse::<EgressRule>().unwrap(),
            EgressRule {
                destination: "192.0.2.0/24".parse().unwrap(),
                transport: EgressTransport::Tcp,
                port: 443,
                end_port: 443,
            }
        );
        assert_eq!(
            "198.51.100.0/24".parse::<EgressRule>().unwrap().transport(),
            EgressTransport::Any
        );
        for invalid in [
            "192.0.2.0/24:icmp:8",
            "192.0.2.0/24:tcp:0",
            "192.0.2.0/24:any",
            "192.0.2.0/24:tcp:443:extra",
        ] {
            assert!(invalid.parse::<EgressRule>().is_err(), "{invalid}");
        }

        let policy = bind(EgressPolicyMode::Rules {
            default_action: EgressAction::Deny,
            allow: vec![
                "192.0.2.0/24:tcp:443".parse().unwrap(),
                "192.0.2.0/24:udp:53".parse().unwrap(),
                "10.0.0.9".parse().unwrap(),
                "192.0.2.0/24:tcp:443".parse().unwrap(),
            ],
            deny: vec!["192.0.2.7:tcp:443".parse().unwrap()],
        });
        assert_eq!(policy.mode_name(), "rules");
        assert_eq!(policy.rule_counts(), (3, 1));
        assert_eq!(policy.next_hops(), &[GATEWAY_IPV4]);

        let allowed_tcp = tcp_frame(Ipv4Addr::new(192, 0, 2, 8), 443);
        policy
            .authorize_frame(&allowed_tcp, allowed_tcp.len())
            .unwrap();
        let denied_by_precedence = tcp_frame(Ipv4Addr::new(192, 0, 2, 7), 443);
        assert_eq!(
            policy.authorize_frame(&denied_by_precedence, denied_by_precedence.len()),
            Err(EgressDenied::DestinationDenied)
        );
        let wrong_port = tcp_frame(Ipv4Addr::new(192, 0, 2, 8), 80);
        assert_eq!(
            policy.authorize_frame(&wrong_port, wrong_port.len()),
            Err(EgressDenied::DestinationDenied)
        );
        let allowed_udp = udp_frame(Ipv4Addr::new(192, 0, 2, 7), 53);
        policy
            .authorize_frame(&allowed_udp, allowed_udp.len())
            .unwrap();

        let on_link = Ipv4Addr::new(10, 0, 0, 9);
        let on_link_arp = arp_request(on_link, ETHERNET_BROADCAST, ETHERNET_UNSPECIFIED);
        policy
            .authorize_frame(&on_link_arp, on_link_arp.len())
            .unwrap();

        let mut fragment = allowed_tcp;
        fragment[20..22].copy_from_slice(&0x2000u16.to_be_bytes());
        set_ipv4_checksum(&mut fragment, 14);
        assert_eq!(
            policy.authorize_frame(&fragment, fragment.len()),
            Err(EgressDenied::FragmentDenied)
        );
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn protocol_wide_rules_parse_canonically() {
        for (rule, transport) in [
            ("192.0.2.9/24:tcp", EgressTransport::Tcp),
            ("192.0.2.9/24:udp", EgressTransport::Udp),
            ("192.0.2.9/24:icmp", EgressTransport::Icmp),
        ] {
            assert_eq!(
                rule.parse::<EgressRule>(),
                Ok(EgressRule {
                    destination: "192.0.2.0/24".parse().unwrap(),
                    transport,
                    port: 0,
                    end_port: 0,
                }),
                "{rule}"
            );
        }
        for (rule, error) in [
            ("192.0.2.0/24:icmp:8", ParseEgressRuleError::IcmpPort),
            ("192.0.2.0/24:icmp:", ParseEgressRuleError::IcmpPort),
            (
                "192.0.2.0/24:any",
                ParseEgressRuleError::InvalidTransport("any".to_owned()),
            ),
            (
                "192.0.2.0/24:any:443",
                ParseEgressRuleError::InvalidTransport("any".to_owned()),
            ),
            (
                "192.0.2.0/24:",
                ParseEgressRuleError::InvalidTransport(String::new()),
            ),
            (
                "192.0.2.0/24:tcp:",
                ParseEgressRuleError::InvalidPort(String::new()),
            ),
            ("192.0.2.0/24:udp:0", ParseEgressRuleError::ZeroPort),
            (
                "192.0.2.0/24:udp:65536",
                ParseEgressRuleError::InvalidPort("65536".to_owned()),
            ),
            (
                "192.0.2.0/24:tcp:443:extra",
                ParseEgressRuleError::InvalidFormat,
            ),
        ] {
            assert_eq!(rule.parse::<EgressRule>(), Err(error), "{rule}");
        }
    }

    #[test]
    fn protocol_selectors_match_only_their_traffic_in_allow_and_deny_rules() {
        let target = Ipv4Addr::new(192, 0, 2, 7);
        let neighbor = Ipv4Addr::new(192, 0, 2, 8);
        let probes = [
            ("tcp:443", tcp_frame(target, 443)),
            ("tcp:8443", tcp_frame(target, 8443)),
            ("udp:443", udp_frame(target, 443)),
            ("udp:8443", udp_frame(target, 8443)),
            ("icmp", icmp_echo_frame(target)),
        ];
        let neighbors = [
            tcp_frame(neighbor, 443),
            udp_frame(neighbor, 443),
            icmp_echo_frame(neighbor),
        ];
        // Each selector lists the probes it matches. NVX lowers protocol `any`
        // with port 443 to the TCP and UDP rules of the last selector.
        let selectors: [(&[&str], &[&str]); 5] = [
            (&["192.0.2.7:tcp"], &["tcp:443", "tcp:8443"]),
            (&["192.0.2.7:udp"], &["udp:443", "udp:8443"]),
            (&["192.0.2.7:icmp"], &["icmp"]),
            (
                &["192.0.2.7"],
                &["tcp:443", "tcp:8443", "udp:443", "udp:8443", "icmp"],
            ),
            (
                &["192.0.2.7:tcp:443", "192.0.2.7:udp:443"],
                &["tcp:443", "udp:443"],
            ),
        ];
        for (selector, matched) in selectors {
            let allow = rule_policy(EgressAction::Deny, selector, &[]);
            // The deny rules must win over an allow rule that covers every probe.
            let deny = rule_policy(EgressAction::Deny, &["192.0.2.0/24"], selector);
            assert!(allow.validate().is_ok());
            assert!(deny.validate().is_ok());
            for (name, frame) in &probes {
                let (allowed, denied) = if matched.contains(name) {
                    (Ok(()), Err(EgressDenied::DestinationDenied))
                } else {
                    (Err(EgressDenied::DestinationDenied), Ok(()))
                };
                assert_eq!(
                    allow.authorize_frame(frame, frame.len()),
                    allowed,
                    "allow {selector:?}: {name}"
                );
                assert_eq!(
                    deny.authorize_frame(frame, frame.len()),
                    denied,
                    "deny {selector:?}: {name}"
                );
            }
            for frame in &neighbors {
                assert_eq!(
                    allow.authorize_frame(frame, frame.len()),
                    Err(EgressDenied::DestinationDenied),
                    "allow {selector:?}: neighbor"
                );
                deny.authorize_frame(frame, frame.len()).unwrap();
            }
        }
    }

    #[test]
    fn protocol_wide_and_port_rules_compose_with_deny_precedence() {
        let target = Ipv4Addr::new(192, 0, 2, 7);
        let policy = rule_policy(
            EgressAction::Deny,
            &["192.0.2.0/24:tcp"],
            &["192.0.2.7:tcp:443"],
        );
        let denied = tcp_frame(target, 443);
        assert_eq!(
            policy.authorize_frame(&denied, denied.len()),
            Err(EgressDenied::DestinationDenied)
        );
        let allowed = tcp_frame(target, 8443);
        policy.authorize_frame(&allowed, allowed.len()).unwrap();
        let udp = udp_frame(target, 8443);
        assert_eq!(
            policy.authorize_frame(&udp, udp.len()),
            Err(EgressDenied::DestinationDenied)
        );

        let policy = rule_policy(
            EgressAction::Allow,
            &["192.0.2.7:tcp:443"],
            &["192.0.2.0/24:tcp"],
        );
        for port in [443, 8443] {
            let tcp = tcp_frame(target, port);
            assert_eq!(
                policy.authorize_frame(&tcp, tcp.len()),
                Err(EgressDenied::DestinationDenied),
                "{port}"
            );
        }
        let udp = udp_frame(target, 443);
        policy.authorize_frame(&udp, udp.len()).unwrap();
        let icmp = icmp_echo_frame(target);
        policy.authorize_frame(&icmp, icmp.len()).unwrap();
    }

    #[test]
    fn port_free_rules_classify_fragments_by_ipv4_protocol() {
        const FIRST_FRAGMENT: u16 = 0x2000;
        const LATER_FRAGMENT: u16 = 0x00b9;
        let target = Ipv4Addr::new(192, 0, 2, 7);
        let policy = rule_policy(
            EgressAction::Deny,
            &["192.0.2.7:udp", "192.0.2.7:icmp"],
            &["192.0.2.7:tcp"],
        );
        for flags in [FIRST_FRAGMENT, LATER_FRAGMENT] {
            for frame in [
                fragmented(udp_frame(target, 53), flags),
                fragmented(icmp_echo_frame(target), flags),
            ] {
                policy.authorize_frame(&frame, frame.len()).unwrap();
            }
            let tcp = fragmented(tcp_frame(target, 443), flags);
            assert_eq!(
                policy.authorize_frame(&tcp, tcp.len()),
                Err(EgressDenied::DestinationDenied)
            );
        }

        // A port-specific rule cannot classify a fragment of any protocol.
        let policy = rule_policy(
            EgressAction::Deny,
            &["192.0.2.7:udp", "192.0.2.7:icmp", "192.0.2.7:tcp:443"],
            &[],
        );
        for frame in [
            fragmented(udp_frame(target, 53), FIRST_FRAGMENT),
            fragmented(icmp_echo_frame(target), LATER_FRAGMENT),
        ] {
            assert_eq!(
                policy.authorize_frame(&frame, frame.len()),
                Err(EgressDenied::FragmentDenied)
            );
        }
        let unfragmented = udp_frame(target, 53);
        policy
            .authorize_frame(&unfragmented, unfragmented.len())
            .unwrap();
    }

    #[test]
    fn protocol_wide_rules_have_distinct_canonical_encodings() {
        // Each rule is encoded as its network, prefix length, transport, and port.
        let encodings = [
            ("192.0.2.0/24", [192, 0, 2, 0, 24, 0, 0, 0]),
            ("192.0.2.0/24:tcp", [192, 0, 2, 0, 24, 1, 0, 0]),
            ("192.0.2.0/24:udp", [192, 0, 2, 0, 24, 2, 0, 0]),
            ("192.0.2.0/24:icmp", [192, 0, 2, 0, 24, 3, 0, 0]),
            ("192.0.2.0/24:tcp:443", [192, 0, 2, 0, 24, 1, 1, 187]),
        ]
        .map(|(rule, record)| {
            let policy = rule_policy(EgressAction::Deny, &[rule], &[]);
            assert!(policy.validate().is_ok(), "{rule}");
            let bytes = policy.canonical_bytes();
            assert!(
                bytes.windows(record.len()).any(|window| window == record),
                "{rule}"
            );
            bytes
        });
        for (index, encoding) in encodings.iter().enumerate() {
            assert!(!encodings[index + 1..].contains(encoding));
        }
    }

    #[test]
    fn protocol_wide_rules_preserve_gateway_dns_and_arp_semantics() {
        assert!(rule_policy(EgressAction::Deny, &["10.0.0.1:udp"], &[]).allows_gateway_dns());
        assert!(rule_policy(EgressAction::Deny, &["10.0.0.1:tcp"], &[]).allows_gateway_dns());
        assert!(!rule_policy(EgressAction::Deny, &["10.0.0.1:icmp"], &[]).allows_gateway_dns());
        assert!(
            !rule_policy(EgressAction::Allow, &[], &["10.0.0.1:tcp", "10.0.0.1:udp"])
                .allows_gateway_dns()
        );

        // A protocol-wide deny leaves the destination's other protocols
        // reachable, so the guest may still resolve it.
        let on_link = Ipv4Addr::new(10, 0, 0, 9);
        let policy = rule_policy(EgressAction::Deny, &["10.0.0.9"], &["10.0.0.9:tcp"]);
        let arp = arp_request(on_link, ETHERNET_BROADCAST, ETHERNET_UNSPECIFIED);
        policy.authorize_frame(&arp, arp.len()).unwrap();
        let tcp = tcp_frame(on_link, 443);
        assert_eq!(
            policy.authorize_frame(&tcp, tcp.len()),
            Err(EgressDenied::DestinationDenied)
        );
        let icmp = icmp_echo_frame(on_link);
        policy.authorize_frame(&icmp, icmp.len()).unwrap();
    }

    #[test]
    fn port_ranges_parse_canonically() {
        for (rule, transport, port, end_port) in [
            (
                "192.0.2.9/24:tcp:8000-8010",
                EgressTransport::Tcp,
                8000,
                8010,
            ),
            (
                "192.0.2.9/24:udp:5000-5010",
                EgressTransport::Udp,
                5000,
                5010,
            ),
            ("192.0.2.9/24:tcp:1-65535", EgressTransport::Tcp, 1, 65535),
            (
                "192.0.2.9/24:udp:65534-65535",
                EgressTransport::Udp,
                65534,
                65535,
            ),
            // A range of one port is that port's rule.
            (
                "192.0.2.9/24:tcp:8000-8000",
                EgressTransport::Tcp,
                8000,
                8000,
            ),
            ("192.0.2.9/24:tcp:8000", EgressTransport::Tcp, 8000, 8000),
        ] {
            assert_eq!(
                rule.parse::<EgressRule>(),
                Ok(EgressRule {
                    destination: "192.0.2.0/24".parse().unwrap(),
                    transport,
                    port,
                    end_port,
                }),
                "{rule}"
            );
        }
        for (rule, error) in [
            (
                "192.0.2.0/24:tcp:8010-8000",
                ParseEgressRuleError::ReversedPortRange {
                    first: 8010,
                    last: 8000,
                },
            ),
            (
                "192.0.2.0/24:tcp:-8010",
                ParseEgressRuleError::InvalidPortRange("-8010".to_owned()),
            ),
            (
                "192.0.2.0/24:udp:8000-",
                ParseEgressRuleError::InvalidPortRange("8000-".to_owned()),
            ),
            (
                "192.0.2.0/24:tcp:-",
                ParseEgressRuleError::InvalidPortRange("-".to_owned()),
            ),
            (
                "192.0.2.0/24:tcp:8000-8005-8010",
                ParseEgressRuleError::InvalidPortRange("8000-8005-8010".to_owned()),
            ),
            ("192.0.2.0/24:tcp:0-8010", ParseEgressRuleError::ZeroPort),
            ("192.0.2.0/24:udp:1-0", ParseEgressRuleError::ZeroPort),
            (
                "192.0.2.0/24:udp:8000-65536",
                ParseEgressRuleError::InvalidPort("65536".to_owned()),
            ),
            (
                "192.0.2.0/24:tcp:http-8010",
                ParseEgressRuleError::InvalidPort("http".to_owned()),
            ),
            ("192.0.2.0/24:icmp:1-2", ParseEgressRuleError::IcmpPort),
            (
                "192.0.2.0/24:tcp:8000-8010:extra",
                ParseEgressRuleError::InvalidFormat,
            ),
        ] {
            assert_eq!(rule.parse::<EgressRule>(), Err(error), "{rule}");
        }
    }

    #[test]
    fn port_ranges_match_their_boundaries_in_allow_and_deny_rules() {
        let target = Ipv4Addr::new(192, 0, 2, 7);
        // The range's first and last ports, a port inside it, and the ports
        // next to it, for TCP and UDP.
        let probes = [7999, 8000, 8005, 8010, 8011]
            .into_iter()
            .flat_map(|port| {
                [
                    (("tcp", port), tcp_frame(target, port)),
                    (("udp", port), udp_frame(target, port)),
                ]
            })
            .collect::<Vec<_>>();
        let inside = |transport| [(transport, 8000), (transport, 8005), (transport, 8010)];
        // Each selector lists the probes it matches. NVX lowers protocol `any`
        // with a port range to the TCP and UDP ranges of the last selector.
        let selectors: [(&[&str], Vec<(&str, u16)>); 3] = [
            (&["192.0.2.7:tcp:8000-8010"], inside("tcp").to_vec()),
            (&["192.0.2.7:udp:8000-8010"], inside("udp").to_vec()),
            (
                &["192.0.2.7:tcp:8000-8010", "192.0.2.7:udp:8000-8010"],
                [inside("tcp"), inside("udp")].concat(),
            ),
        ];
        for (selector, matched) in selectors {
            let allow = rule_policy(EgressAction::Deny, selector, &[]);
            // The deny rules must win over an allow rule that covers every probe.
            let deny = rule_policy(EgressAction::Deny, &["192.0.2.0/24"], selector);
            assert!(allow.validate().is_ok());
            assert!(deny.validate().is_ok());
            for (probe, frame) in &probes {
                let (allowed, denied) = if matched.contains(probe) {
                    (Ok(()), Err(EgressDenied::DestinationDenied))
                } else {
                    (Err(EgressDenied::DestinationDenied), Ok(()))
                };
                assert_eq!(
                    allow.authorize_frame(frame, frame.len()),
                    allowed,
                    "allow {selector:?}: {probe:?}"
                );
                assert_eq!(
                    deny.authorize_frame(frame, frame.len()),
                    denied,
                    "deny {selector:?}: {probe:?}"
                );
            }
        }

        // A deny rule for one port inside an allowed range blocks that port alone.
        let policy = rule_policy(
            EgressAction::Deny,
            &["192.0.2.7:tcp:8000-8010"],
            &["192.0.2.7:tcp:8005"],
        );
        for (port, allowed) in [
            (7999, false),
            (8000, true),
            (8004, true),
            (8005, false),
            (8006, true),
            (8010, true),
            (8011, false),
        ] {
            let frame = tcp_frame(target, port);
            assert_eq!(
                policy.authorize_frame(&frame, frame.len()).is_ok(),
                allowed,
                "{port}"
            );
        }
    }

    #[test]
    fn port_ranges_preserve_fragment_and_gateway_dns_semantics() {
        // A range restricts ports, so it cannot classify a fragment of any
        // protocol.
        let fragment = fragmented(udp_frame(Ipv4Addr::new(192, 0, 2, 7), 53), 0x2000);
        let policy = rule_policy(
            EgressAction::Deny,
            &["192.0.2.7:udp", "192.0.2.7:tcp:8000-8010"],
            &[],
        );
        assert_eq!(
            policy.authorize_frame(&fragment, fragment.len()),
            Err(EgressDenied::FragmentDenied)
        );

        let cases: [(&[&str], &[&str], bool); 5] = [
            (&["10.0.0.1:udp:1-1024"], &[], true),
            (&["10.0.0.1:tcp:53-80"], &[], true),
            (&["10.0.0.1:tcp:1-52"], &[], false),
            (&["10.0.0.1:udp:54-1024"], &[], false),
            (&["10.0.0.1:udp:1-1024"], &["10.0.0.1:udp:53"], false),
        ];
        for (allow, deny, allows_dns) in cases {
            assert_eq!(
                rule_policy(EgressAction::Deny, allow, deny).allows_gateway_dns(),
                allows_dns,
                "allow {allow:?}, deny {deny:?}"
            );
        }
    }

    #[test]
    fn port_ranges_have_distinct_canonical_encodings() {
        // A range encodes as its network, prefix length, transport 4 for TCP
        // or 5 for UDP, and its first and last ports.
        let encodings = [
            (
                "192.0.2.0/24:tcp:8000-8010",
                vec![192, 0, 2, 0, 24, 4, 0x1f, 0x40, 0x1f, 0x4a],
            ),
            (
                "192.0.2.0/24:udp:8000-8010",
                vec![192, 0, 2, 0, 24, 5, 0x1f, 0x40, 0x1f, 0x4a],
            ),
            (
                "192.0.2.0/24:tcp:8000-8001",
                vec![192, 0, 2, 0, 24, 4, 0x1f, 0x40, 0x1f, 0x41],
            ),
            (
                "192.0.2.0/24:tcp:8000",
                vec![192, 0, 2, 0, 24, 1, 0x1f, 0x40],
            ),
            (
                "192.0.2.0/24:udp:8000",
                vec![192, 0, 2, 0, 24, 2, 0x1f, 0x40],
            ),
            ("192.0.2.0/24:tcp", vec![192, 0, 2, 0, 24, 1, 0, 0]),
        ]
        .map(|(rule, record)| {
            let policy = rule_policy(EgressAction::Deny, &[rule], &[]);
            assert!(policy.validate().is_ok(), "{rule}");
            let bytes = policy.canonical_bytes();
            assert!(
                bytes.windows(record.len()).any(|window| window == record),
                "{rule}"
            );
            bytes
        });
        for (index, encoding) in encodings.iter().enumerate() {
            assert!(!encodings[index + 1..].contains(encoding));
        }

        // A range of one port encodes as that port, and a snapshot of either
        // encoding version cannot be restored with a range in place of its
        // first port.
        let canonical = |rule: &str| rule_policy(EgressAction::Deny, &[rule], &[]);
        assert_eq!(
            canonical("192.0.2.0/24:tcp:8000-8000").canonical_bytes(),
            canonical("192.0.2.0/24:tcp:8000").canonical_bytes()
        );
        for version in [
            LEGACY_EGRESS_POLICY_ENCODING_VERSION,
            PREVIOUS_EGRESS_POLICY_ENCODING_VERSION,
            EGRESS_POLICY_ENCODING_VERSION,
        ] {
            assert_ne!(
                canonical("192.0.2.0/24:tcp:8000").canonical_bytes_for_version(version),
                canonical("192.0.2.0/24:tcp:8000-8010").canonical_bytes_for_version(version),
                "{version}"
            );
        }
    }

    #[test]
    fn decoded_policy_must_preserve_canonical_rule_forms() {
        let destination = "192.0.2.7".parse().unwrap();
        for (transport, port, end_port) in [
            (EgressTransport::Tcp, 8010, 8000),
            (EgressTransport::Udp, 0, 8000),
            (EgressTransport::Tcp, 8000, 0),
            (EgressTransport::Icmp, 8, 8),
            (EgressTransport::Any, 443, 443),
        ] {
            let rule = EgressRule {
                destination,
                transport,
                port,
                end_port,
            };
            let mut policy = rule_policy(EgressAction::Deny, &["192.0.2.7:tcp:8000-8010"], &[]);
            let EgressPolicyMode::Rules { deny, .. } = &mut policy.mode else {
                panic!("expected rule-based egress policy")
            };
            deny.push(rule);
            assert_eq!(
                policy.validate(),
                Err(InvalidEgressPolicy::NonCanonicalRules),
                "{rule:?}"
            );
            assert_eq!(
                EgressPolicy::bind(
                    GUEST_IPV4,
                    PREFIX_LENGTH,
                    MacAddress::new(GUEST_MAC_BYTES),
                    GATEWAY_IPV4,
                    policy.mode.clone(),
                ),
                Err(InvalidEgressPolicy::NonCanonicalRules),
                "{rule:?}"
            );
        }
    }

    #[test]
    fn host_loopback_denial_preserves_only_the_exact_proxy() {
        let proxy: TcpEndpoint = "10.0.0.1:8443".parse().unwrap();
        let policy = bind(EgressPolicyMode::DenyAll)
            .with_host_loopback(EgressAction::Deny, Some(proxy))
            .unwrap();
        assert_eq!(policy.host_loopback_action(), EgressAction::Deny);
        assert_eq!(policy.proxy_endpoint(), Some(proxy));
        assert_eq!(policy.next_hops(), &[GATEWAY_IPV4]);

        let arp = arp_request(GATEWAY_IPV4, ETHERNET_BROADCAST, ETHERNET_UNSPECIFIED);
        policy.authorize_frame(&arp, arp.len()).unwrap();
        let allowed = tcp_frame(GATEWAY_IPV4, 8443);
        policy.authorize_frame(&allowed, allowed.len()).unwrap();
        let denied = tcp_frame(GATEWAY_IPV4, 8080);
        assert_eq!(
            policy.authorize_frame(&denied, denied.len()),
            Err(EgressDenied::AllTrafficDenied)
        );
        assert_ne!(
            policy
                .canonical_bytes_for_version(PREVIOUS_EGRESS_POLICY_ENCODING_VERSION)
                .unwrap(),
            policy.canonical_bytes()
        );
        assert!(policy.validate().is_ok());

        let invalid_proxy: TcpEndpoint = "192.0.2.1:8443".parse().unwrap();
        assert_eq!(
            bind(EgressPolicyMode::AllowAll)
                .with_host_loopback(EgressAction::Deny, Some(invalid_proxy)),
            Err(InvalidEgressPolicy::InvalidProxyAddress {
                actual: Ipv4Addr::new(192, 0, 2, 1),
                expected: GATEWAY_IPV4,
            })
        );
    }

    #[test]
    fn allow_all_does_not_parse_guest_frames() {
        let policy = bind(EgressPolicyMode::AllowAll);
        policy.authorize_frame(&[], 0).unwrap();
    }

    #[test]
    fn deny_all_rejects_every_guest_frame_before_parsing() {
        let policy = bind(EgressPolicyMode::DenyAll);
        assert!(policy.is_active());
        assert!(!policy.allows_gateway_dns());
        assert!(policy.next_hops().is_empty());

        for frame in [
            tcp_frame(Ipv4Addr::new(192, 0, 2, 7), 443),
            arp_request(GATEWAY_IPV4, ETHERNET_BROADCAST, ETHERNET_UNSPECIFIED),
            Vec::new(),
        ] {
            assert_eq!(
                policy.authorize_frame(&frame, frame.len()),
                Err(EgressDenied::AllTrafficDenied)
            );
        }
    }

    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;

    fn with_tcp_flags(mut frame: Vec<u8>, flags: u8) -> Vec<u8> {
        frame[14 + 20 + 13] = flags;
        frame
    }

    fn admitted_with(
        policy: &EgressPolicy,
        frame: &[u8],
        carried: bool,
    ) -> (Result<(), EgressDenied>, Vec<ReplyCandidate>) {
        let mut seen = Vec::new();
        let result = policy.authorize_frame_with_flows(
            frame,
            frame.len(),
            &mut |candidate| {
                seen.push(*candidate);
                carried
            },
            &|_| None,
        );
        (result, seen)
    }

    #[test]
    fn ingress_admits_replies_but_not_new_connections() {
        let peer = Ipv4Addr::new(192, 168, 1, 50);
        for (mode, denied) in [
            (EgressPolicyMode::DenyAll, EgressDenied::AllTrafficDenied),
            (
                EgressPolicyMode::AllowList(vec!["192.0.2.0/24".parse().unwrap()]),
                EgressDenied::DestinationDenied,
            ),
            (
                EgressPolicyMode::BlockList(vec!["192.168.0.0/16".parse().unwrap()]),
                EgressDenied::DestinationDenied,
            ),
            (
                EgressPolicyMode::TcpEndpoints(vec!["192.0.2.7:443".parse().unwrap()]),
                EgressDenied::EndpointDenied,
            ),
            (
                EgressPolicyMode::Rules {
                    default_action: EgressAction::Deny,
                    allow: vec!["192.0.2.0/24:tcp:443".parse().unwrap()],
                    deny: Vec::new(),
                },
                EgressDenied::DestinationDenied,
            ),
        ] {
            let without_ingress = bind(mode.clone());
            let with_ingress = bind(mode).with_ingress(EgressAction::Allow);
            assert_eq!(with_ingress.ingress_action(), EgressAction::Allow);

            for (frame, transport) in [
                (
                    with_tcp_flags(tcp_frame(peer, 51000), SYN | ACK),
                    IngressTransport::Tcp,
                ),
                (
                    with_tcp_flags(tcp_frame(peer, 51000), ACK),
                    IngressTransport::Tcp,
                ),
                (udp_frame(peer, 51000), IngressTransport::Udp),
            ] {
                assert!(
                    without_ingress
                        .authorize_frame(&frame, frame.len())
                        .is_err()
                );
                // The prefilter admits the candidate, and the endpoint only
                // for a flow that it carries.
                with_ingress.authorize_frame(&frame, frame.len()).unwrap();
                let candidate = ReplyCandidate {
                    transport,
                    guest: SocketAddr::from((GUEST_IPV4, 12345)),
                    peer: SocketAddr::from((peer, 51000)),
                };
                assert_eq!(
                    admitted_with(&with_ingress, &frame, false),
                    (Err(denied), vec![candidate])
                );
                assert_eq!(
                    admitted_with(&with_ingress, &frame, true),
                    (Ok(()), vec![candidate])
                );
            }

            // A connection-opening SYN, ICMP, and fragments follow the mode.
            for frame in [
                with_tcp_flags(tcp_frame(peer, 51000), SYN),
                icmp_echo_frame(peer),
                fragmented(udp_frame(peer, 51000), 0x2000),
            ] {
                assert_eq!(
                    admitted_with(&with_ingress, &frame, true),
                    (
                        without_ingress.authorize_frame(&frame, frame.len()),
                        Vec::new()
                    )
                );
            }
        }

        // What the rules allow needs no flow.
        let rules = rule_policy(EgressAction::Deny, &["192.0.2.0/24:tcp:443"], &[])
            .with_ingress(EgressAction::Allow);
        let opening = with_tcp_flags(tcp_frame(Ipv4Addr::new(192, 0, 2, 7), 443), SYN);
        assert_eq!(admitted_with(&rules, &opening, false), (Ok(()), Vec::new()));

        // An allow-all posture filters nothing, with or without ingress.
        let open = bind(EgressPolicyMode::AllowAll).with_ingress(EgressAction::Allow);
        assert!(!open.is_active());
        open.authorize_frame(&[], 0).unwrap();
    }

    #[test]
    fn ingress_admits_neighbor_resolution_within_the_subnet() {
        let policy = bind(EgressPolicyMode::DenyAll).with_ingress(EgressAction::Allow);
        for target in [GATEWAY_IPV4, Ipv4Addr::new(10, 0, 0, 77)] {
            for frame in [
                arp_request(target, ETHERNET_BROADCAST, ETHERNET_UNSPECIFIED),
                arp_request(target, [0x52, 0x54, 0, 0, 0, 1], [0x52, 0x54, 0, 0, 0, 1]),
            ] {
                policy.authorize_frame(&frame, frame.len()).unwrap();
            }
        }
        for target in [GUEST_IPV4, Ipv4Addr::new(10, 0, 1, 1)] {
            let frame = arp_request(target, ETHERNET_BROADCAST, ETHERNET_UNSPECIFIED);
            assert_eq!(
                policy.authorize_frame(&frame, frame.len()),
                Err(EgressDenied::ArpDenied)
            );
        }
    }

    #[test]
    fn ingress_recognizes_listener_announcements() {
        use crate::ingress::LISTENER_ANNOUNCEMENT_PORT;
        use crate::ingress::ListenerAnnouncement;
        use crate::ingress::tests::announcement_frame;

        let payload = ListenerAnnouncement::default().to_bytes();
        let announcement =
            announcement_frame(1023, GATEWAY_IPV4, LISTENER_ANNOUNCEMENT_PORT, &payload);
        let with_ingress = bind(EgressPolicyMode::DenyAll).with_ingress(EgressAction::Allow);
        assert_eq!(
            with_ingress.listener_announcement(&announcement, announcement.len()),
            Some(42..42 + payload.len())
        );
        // The announcement needs no flow.
        assert_eq!(
            admitted_with(&with_ingress, &announcement, false),
            (Ok(()), Vec::new())
        );

        let without_ingress = bind(EgressPolicyMode::DenyAll);
        assert_eq!(
            without_ingress.listener_announcement(&announcement, announcement.len()),
            None
        );
        assert_eq!(
            without_ingress.authorize_frame(&announcement, announcement.len()),
            Err(EgressDenied::AllTrafficDenied)
        );

        // From an unprivileged port, the datagram is an ordinary candidate.
        let forged = announcement_frame(1024, GATEWAY_IPV4, LISTENER_ANNOUNCEMENT_PORT, &payload);
        assert_eq!(
            with_ingress.listener_announcement(&forged, forged.len()),
            None
        );
        assert_eq!(
            admitted_with(&with_ingress, &forged, false).0,
            Err(EgressDenied::AllTrafficDenied)
        );
    }

    #[test]
    fn ingress_has_its_own_canonical_encoding() {
        let denied = rule_policy(EgressAction::Deny, &["192.0.2.0/24:tcp:443"], &[]);
        let allowed = denied.clone().with_ingress(EgressAction::Allow);
        assert_eq!(
            denied.encoding_version(),
            IPV4_EGRESS_POLICY_ENCODING_VERSION
        );
        assert_eq!(
            denied
                .clone()
                .with_ingress(EgressAction::Deny)
                .canonical_bytes(),
            denied.canonical_bytes()
        );
        assert_eq!(
            allowed.encoding_version(),
            INGRESS_EGRESS_POLICY_ENCODING_VERSION
        );
        let bytes = allowed.canonical_bytes();
        assert_eq!(bytes[0], INGRESS_EGRESS_POLICY_ENCODING_VERSION as u8);
        assert_eq!(bytes[1..bytes.len() - 1], denied.canonical_bytes_v4()[1..]);
        assert_eq!(bytes.last(), Some(&0));
        for version in [
            LEGACY_EGRESS_POLICY_ENCODING_VERSION,
            PREVIOUS_EGRESS_POLICY_ENCODING_VERSION,
            IPV4_EGRESS_POLICY_ENCODING_VERSION,
            EGRESS_POLICY_ENCODING_VERSION,
        ] {
            assert_eq!(allowed.canonical_bytes_for_version(version), None);
        }
        allowed.validate().unwrap();
        assert_ne!(allowed, denied);
    }

    #[test]
    fn host_loopback_ingress_admits_what_ingress_admits() {
        use crate::ingress::LISTENER_ANNOUNCEMENT_PORT;
        use crate::ingress::ListenerAnnouncement;
        use crate::ingress::tests::announcement_frame;

        let peer = Ipv4Addr::new(10, 0, 0, 77);
        let without = bind(EgressPolicyMode::DenyAll);
        let with = bind(EgressPolicyMode::DenyAll).with_host_loopback_ingress(EgressAction::Allow);
        assert_eq!(with.ingress_action(), EgressAction::Deny);
        assert_eq!(with.host_loopback_ingress_action(), EgressAction::Allow);

        // Replies need a flow that the endpoint carries; new connections are
        // still denied.
        let reply = with_tcp_flags(tcp_frame(peer, 51000), SYN | ACK);
        assert_eq!(
            without.authorize_frame(&reply, reply.len()),
            Err(EgressDenied::AllTrafficDenied)
        );
        assert_eq!(
            admitted_with(&with, &reply, false).0,
            Err(EgressDenied::AllTrafficDenied)
        );
        assert_eq!(admitted_with(&with, &reply, true).0, Ok(()));
        let datagram = udp_frame(peer, 51000);
        assert_eq!(admitted_with(&with, &datagram, true).0, Ok(()));
        let opening = with_tcp_flags(tcp_frame(peer, 51000), SYN);
        assert_eq!(
            admitted_with(&with, &opening, true),
            (Err(EgressDenied::AllTrafficDenied), Vec::new())
        );

        // The guest announces its listeners and resolves the addresses at
        // which the gateway presents the host.
        let payload = ListenerAnnouncement::default().to_bytes();
        let announcement =
            announcement_frame(1023, GATEWAY_IPV4, LISTENER_ANNOUNCEMENT_PORT, &payload);
        assert_eq!(
            with.listener_announcement(&announcement, announcement.len()),
            Some(42..42 + payload.len())
        );
        assert_eq!(
            admitted_with(&with, &announcement, false),
            (Ok(()), Vec::new())
        );
        let arp = arp_request(peer, ETHERNET_BROADCAST, ETHERNET_UNSPECIFIED);
        with.authorize_frame(&arp, arp.len()).unwrap();
        assert_eq!(
            without.authorize_frame(&arp, arp.len()),
            Err(EgressDenied::AllTrafficDenied)
        );
    }

    #[test]
    fn rules_evaluate_virtual_addresses_where_the_endpoint_routes_them() {
        // The endpoint presents a host-loopback peer and another host-local
        // peer at virtual addresses in the guest's subnet.
        let loopback_peer = Ipv4Addr::new(10, 0, 0, 254);
        let other_peer = Ipv4Addr::new(10, 0, 0, 253);
        let routed = |address: IpAddr| match address {
            IpAddr::V4(address) if address == loopback_peer => {
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
            }
            IpAddr::V4(address) if address == other_peer => {
                Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
            }
            _ => None,
        };
        let authorize = |policy: &EgressPolicy, frame: &[u8], carried: bool| {
            policy.authorize_frame_with_flows(frame, frame.len(), &mut |_| carried, &routed)
        };
        let policy = rule_policy(
            EgressAction::Allow,
            &[],
            &[
                "10.0.0.1/32:tcp:2375",
                "10.0.0.1/32:udp:2375",
                "192.0.2.7/32",
            ],
        )
        .with_host_loopback_ingress(EgressAction::Allow);

        // Host loopback is evaluated at the gateway, which stands for it, so
        // the peer's address opens nothing that the gateway's rules deny.
        for destination in [GATEWAY_IPV4, loopback_peer] {
            for frame in [
                with_tcp_flags(tcp_frame(destination, 2375), SYN),
                udp_frame(destination, 2375),
            ] {
                assert_eq!(
                    authorize(&policy, &frame, false),
                    Err(EgressDenied::DestinationDenied)
                );
            }
            let allowed = with_tcp_flags(tcp_frame(destination, 8080), SYN);
            authorize(&policy, &allowed, false).unwrap();
        }
        // The prefilter, which knows no virtual addresses, leaves them to the
        // endpoint.
        let opening = with_tcp_flags(tcp_frame(loopback_peer, 2375), SYN);
        policy.authorize_frame(&opening, opening.len()).unwrap();

        // Replies to the peer pass for the flows that the endpoint carries.
        for frame in [
            with_tcp_flags(tcp_frame(loopback_peer, 2375), ACK),
            udp_frame(loopback_peer, 2375),
        ] {
            authorize(&policy, &frame, true).unwrap();
            assert_eq!(
                authorize(&policy, &frame, false),
                Err(EgressDenied::DestinationDenied)
            );
        }

        // Another host address is evaluated as itself.
        let datagram = udp_frame(other_peer, 53);
        assert_eq!(
            authorize(&policy, &datagram, false),
            Err(EgressDenied::DestinationDenied)
        );
        policy.authorize_frame(&datagram, datagram.len()).unwrap();

        // Legacy modes evaluate the same address.
        let blocked = bind(EgressPolicyMode::BlockList(vec![
            "10.0.0.1/32".parse().unwrap(),
        ]));
        let opening = with_tcp_flags(tcp_frame(loopback_peer, 8080), SYN);
        assert_eq!(
            authorize(&blocked, &opening, false),
            Err(EgressDenied::DestinationDenied)
        );
        blocked.authorize_frame(&opening, opening.len()).unwrap();
    }

    #[test]
    fn host_loopback_ingress_has_its_own_ingress_encoding() {
        let denied = rule_policy(EgressAction::Deny, &["192.0.2.0/24:tcp:443"], &[]);
        let host_loopback = denied
            .clone()
            .with_host_loopback_ingress(EgressAction::Allow);
        let ingress = denied.clone().with_ingress(EgressAction::Allow);
        assert_eq!(
            denied
                .clone()
                .with_host_loopback_ingress(EgressAction::Deny)
                .canonical_bytes(),
            denied.canonical_bytes()
        );
        assert_eq!(
            host_loopback.encoding_version(),
            INGRESS_EGRESS_POLICY_ENCODING_VERSION
        );
        let bytes = host_loopback.canonical_bytes();
        assert_eq!(
            bytes[..bytes.len() - 1],
            ingress.canonical_bytes()[..bytes.len() - 1]
        );
        assert_eq!(bytes.last(), Some(&2));
        assert_eq!(
            denied
                .canonical_bytes_for_version(INGRESS_EGRESS_POLICY_ENCODING_VERSION)
                .unwrap()
                .last(),
            Some(&1)
        );
        // Ingress already admits the host's publications' frames.
        assert_eq!(
            ingress
                .clone()
                .with_host_loopback_ingress(EgressAction::Allow)
                .canonical_bytes(),
            ingress.canonical_bytes()
        );
        for version in [
            LEGACY_EGRESS_POLICY_ENCODING_VERSION,
            PREVIOUS_EGRESS_POLICY_ENCODING_VERSION,
            IPV4_EGRESS_POLICY_ENCODING_VERSION,
            EGRESS_POLICY_ENCODING_VERSION,
        ] {
            assert_eq!(host_loopback.canonical_bytes_for_version(version), None);
        }
        host_loopback.validate().unwrap();
        assert_ne!(host_loopback, denied);
    }
}

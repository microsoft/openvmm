// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! UDP traffic coordination, gateway interception, and routing across roles.
//!
//! Guest UDP packets are classified in order:
//! 1. **Gateway services** — DHCP (67), DHCPv6 (547), and internal/static DNS
//!    (53) are intercepted here and answered without host UDP forwarding
//!    sockets.
//! 2. **Replies to a forwarded port's peer** — matched against
//!    [`forwarded::ForwardedRole`] so replies leave from the bound host port
//!    `H` (and never self-loop even when a host client's source port equals the
//!    forwarded guest port `G`).
//! 3. **Port-remapped local loopback** — guest traffic targeting a local IP on
//!    forwarded guest port `G` with host bind port `H != G` is routed via
//!    [`port_remap::PortRemapRole`] so replies restore source port `G`.
//! 4. **Standard outbound traffic** — all remaining guest traffic (external
//!    hosts, unforwarded host services, direct sends to host port `H`, and
//!    unsolicited outbound traffic from guest port `G`) uses
//!    [`outbound::OutboundRole`].
//!
//! All three socket roles share [`endpoint::UdpEndpoint`] for polled socket
//! I/O, GSO, driver refresh, and packet framing, and rely on
//! [`endpoint::AddressTranslator`] to handle normal subnet NIC vs. dedicated
//! loopback NIC IP translation transparently.

cfg_select! {
    unix => {
        use crate::unix as platform;
    }
    windows => {
        use crate::windows as platform;
    }
}

use super::Access;
use super::BindError;
use super::Client;
use super::DropReason;
use super::dhcp::DHCP_SERVER;
use super::dhcpv6::DHCPV6_ALL_AGENTS_MULTICAST;
use super::dhcpv6::DHCPV6_SERVER;
use crate::ChecksumState;
use crate::IpAddresses;
use crate::IpVersion;
use crate::Ipv4Addresses;
use crate::Ipv6Addresses;
use crate::PortForwardKey;
use crate::dns_resolver::DnsFlow;
use crate::dns_resolver::DnsRequest;
use crate::dns_resolver::DnsResponse;
use crate::limits::FlowProtocol;
use endpoint::EndpointRole;
use endpoint::GuestAddr;
use endpoint::GuestSocketIndex;
use endpoint::HostAddr;
use endpoint::UdpEndpoint;
use forwarded::ForwardedRole;
use inspect::InspectMut;
use outbound::OutboundRole;
use pal_async::driver::Driver;
use pal_async::socket::PolledSocket;
use port_remap::PortRemapKey;
use port_remap::PortRemapRole;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::ETHERNET_HEADER_LEN;
use smoltcp::wire::EthernetAddress;
use smoltcp::wire::EthernetFrame;
use smoltcp::wire::EthernetProtocol;
use smoltcp::wire::EthernetRepr;
use smoltcp::wire::IPV4_HEADER_LEN;
use smoltcp::wire::IPV6_HEADER_LEN;
use smoltcp::wire::IpAddress;
use smoltcp::wire::IpProtocol;
use smoltcp::wire::IpRepr;
use smoltcp::wire::UDP_HEADER_LEN;
use smoltcp::wire::UdpPacket;
use smoltcp::wire::UdpRepr;
use smoltcp::wire::checksum;
use socket2::Socket;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::net::SocketAddrV4;
use std::net::SocketAddrV6;
use std::net::UdpSocket;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use std::time::Instant;

mod endpoint;
mod forwarded;
mod outbound;
mod port_remap;

use crate::DNS_PORT;

pub(crate) struct Udp {
    outbound: HashMap<GuestAddr, UdpEndpoint<OutboundRole>>,
    port_remaps: HashMap<PortRemapKey, UdpEndpoint<PortRemapRole>>,
    forwarded: HashMap<PortForwardKey, UdpEndpoint<ForwardedRole>>,
    guest_sockets: GuestSocketIndex,
    timeout: Duration,
    /// The limit on the number of active guest-initiated UDP sockets.
    max_connections: Option<usize>,
}

/// How a guest UDP packet should be routed onto a host socket.
enum TxRoute {
    /// `guest_src` is a forwarded guest port `G` and `guest_dst` is a recorded
    /// peer of it. Checked before [`TxRoute::PortRemap`] so a host client whose
    /// source port happens to equal `G` receives its reply instead of
    /// self-looping.
    ForwardedReply {
        forward_key: PortForwardKey,
        host_dst: HostAddr,
    },
    /// `host_dst` is local and targets a forwarded guest port `G` whose host
    /// bind port `H` differs (`H != G`), requiring a port-remapped socket so
    /// replies restore source port `G`.
    PortRemap {
        forward_key: PortForwardKey,
        host_bind: HostAddr,
    },
    /// Standard outbound traffic: external hosts, unforwarded local services,
    /// or direct sends to a forwarded host port `H`.
    Outbound { host_dst: HostAddr },
}

impl Udp {
    pub fn new(timeout: Duration, max_connections: Option<usize>) -> Self {
        Self {
            outbound: HashMap::new(),
            port_remaps: HashMap::new(),
            forwarded: HashMap::new(),
            guest_sockets: GuestSocketIndex::default(),
            timeout,
            max_connections,
        }
    }

    fn active_flow_count(&self) -> usize {
        self.outbound.len() + self.port_remaps.len()
    }

    /// Drops mappings derived from the local address map across all endpoints.
    pub(crate) fn on_local_addr_map_cleared(&mut self) {
        let guest_sockets = &mut self.guest_sockets;
        self.port_remaps.retain(|_, endpoint| {
            if endpoint.role().uses_virtual_ip() {
                if let Some(port) = endpoint.local_port() {
                    guest_sockets.remove(port);
                }
                false
            } else {
                true
            }
        });
        for endpoint in self.forwarded.values_mut() {
            endpoint.on_local_addr_map_cleared();
        }
    }

    /// Classifies a guest UDP packet into the host socket route it should take.
    fn classify_tx(
        &mut self,
        state: &crate::ConsommeState,
        guest_src: GuestAddr,
        guest_dst: GuestAddr,
        now: Instant,
    ) -> TxRoute {
        // Check source port first: replies from a forwarded guest port `G` to a
        // recorded peer must leave from its forwarded host port `H`, even if
        // the peer's port happens to equal `G`.
        let src_forward_key = PortForwardKey::from_socket_addr(guest_src.0, guest_src.port());
        if let Some(forwarded) = self.forwarded.get_mut(&src_forward_key)
            && let Some(host_dst) = forwarded.role_mut().resolve_reply(guest_dst, now)
        {
            return TxRoute::ForwardedReply {
                forward_key: src_forward_key,
                host_dst,
            };
        }

        // Check destination port next: local sends targeting a forwarded guest
        // port `G` with host bind port `H != G` need a port-remapped socket.
        let host_dst = state.host_view(guest_dst);
        if state.params.is_local_address(&host_dst.0) {
            let dst_forward_key = PortForwardKey::from_socket_addr(host_dst.0, host_dst.port());
            if let Some(forwarded) = self.forwarded.get(&dst_forward_key) {
                let host_bind = host_dst.with_port(forwarded.role().bind().port());
                if host_bind.port() != guest_dst.port() {
                    return TxRoute::PortRemap {
                        forward_key: dst_forward_key,
                        host_bind,
                    };
                }
            }
        }

        TxRoute::Outbound { host_dst }
    }
}

impl InspectMut for Udp {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        let mut resp = req.respond();
        resp.field("max_connections", self.max_connections)
            .field("active_connections", self.active_flow_count());
        for (guest, endpoint) in &mut self.outbound {
            resp.field_mut(&guest.to_string(), endpoint);
        }
        for (key, endpoint) in &mut self.port_remaps {
            resp.field_mut(
                &format!("remap:{}->{}", key.guest_src, key.guest_dst),
                endpoint,
            );
        }
        for (key, endpoint) in &mut self.forwarded {
            resp.field_mut(&format!("listener:{key}"), endpoint);
        }
    }
}

fn poll_endpoints<K, R: EndpointRole>(
    endpoints: &mut HashMap<K, UdpEndpoint<R>>,
    cx: &mut Context<'_>,
    now: Instant,
    timeout: Duration,
    guest_sockets: &GuestSocketIndex,
    state: &mut crate::ConsommeState,
    client: &mut impl Client,
    removed_ports: &mut Vec<u16>,
) {
    endpoints.retain(|_, endpoint| {
        let keep = endpoint.poll_rx(cx, now, timeout, guest_sockets, state, client);
        if !keep && let Some(port) = endpoint.local_port() {
            removed_ports.push(port);
        }
        keep
    });
}

fn refresh_drivers<K: fmt::Debug, R: EndpointRole>(
    endpoints: &mut HashMap<K, UdpEndpoint<R>>,
    driver: &dyn Driver,
    removed_ports: &mut Vec<u16>,
) {
    endpoints.retain(|key, endpoint| match endpoint.refresh_driver(driver) {
        Ok(()) => true,
        Err(err) => {
            tracing::warn!(
                error = &err as &dyn std::error::Error,
                endpoint = ?key,
                "failed to update driver for udp endpoint"
            );
            if let Some(port) = endpoint.local_port() {
                removed_ports.push(port);
            }
            false
        }
    });
}

impl<T: Client> Access<'_, T> {
    pub(crate) fn poll_udp(&mut self, cx: &mut Context<'_>) {
        let udp = &mut self.inner.udp;
        let timeout = udp.timeout;
        let now = Instant::now();
        let mut removed_ports = Vec::new();

        // Poll guest-initiated sockets first and remove retired ports from the
        // index before polling or expiring forwarded ports so a retired socket
        // cannot be matched on the same tick.
        poll_endpoints(
            &mut udp.outbound,
            cx,
            now,
            timeout,
            &udp.guest_sockets,
            &mut self.inner.state,
            self.client,
            &mut removed_ports,
        );
        poll_endpoints(
            &mut udp.port_remaps,
            cx,
            now,
            timeout,
            &udp.guest_sockets,
            &mut self.inner.state,
            self.client,
            &mut removed_ports,
        );
        for port in removed_ports.drain(..) {
            udp.guest_sockets.remove(port);
        }

        poll_endpoints(
            &mut udp.forwarded,
            cx,
            now,
            timeout,
            &udp.guest_sockets,
            &mut self.inner.state,
            self.client,
            &mut removed_ports,
        );

        for endpoint in udp.forwarded.values_mut() {
            endpoint.expire(now, timeout, &udp.guest_sockets);
        }

        while let Poll::Ready(Some(response)) = self.inner.dns.poll_udp_response(cx) {
            if let Err(e) = self.send_dns_response(&response) {
                tracelimit::error_ratelimited!(error = ?e, "Failed to send DNS response");
            }
        }
    }

    pub(crate) fn refresh_udp_driver(&mut self) {
        let driver = self.client.driver();
        let udp = &mut self.inner.udp;
        let mut removed_ports = Vec::new();
        refresh_drivers(&mut udp.outbound, driver, &mut removed_ports);
        refresh_drivers(&mut udp.port_remaps, driver, &mut removed_ports);
        for port in removed_ports.drain(..) {
            udp.guest_sockets.remove(port);
        }
        refresh_drivers(&mut udp.forwarded, driver, &mut removed_ports);
    }

    pub(crate) fn handle_udp(
        &mut self,
        frame: &EthernetRepr,
        addresses: &IpAddresses,
        payload: &[u8],
        checksum: &ChecksumState,
    ) -> Result<(), DropReason> {
        let udp_packet = UdpPacket::new_checked(payload)?;

        // Parse UDP header and check gateway handling
        let (guest_addr, dst_sock_addr) = match addresses {
            IpAddresses::V4(addrs) => {
                let udp = UdpRepr::parse(
                    &udp_packet,
                    &addrs.src_addr.into(),
                    &addrs.dst_addr.into(),
                    &checksum.caps(),
                )?;

                if udp.dst_port == DNS_PORT
                    && self.inner.dns.should_intercept_static_queries()
                    && self.handle_dns(
                        frame,
                        addrs.src_addr.into(),
                        addrs.dst_addr.into(),
                        &udp_packet,
                        true,
                    )?
                {
                    return Ok(());
                }

                // Check for gateway-destined packets
                if addrs.dst_addr == self.inner.state.params.gateway_ip
                    || addrs.dst_addr.is_broadcast()
                {
                    if self.handle_gateway_udp(frame, addrs, &udp_packet)? {
                        return Ok(());
                    }
                }

                let guest_addr = SocketAddr::V4(SocketAddrV4::new(addrs.src_addr, udp.src_port));

                let dst_sock_addr = SocketAddr::V4(SocketAddrV4::new(addrs.dst_addr, udp.dst_port));

                (guest_addr, dst_sock_addr)
            }
            IpAddresses::V6(addrs) => {
                let udp = UdpRepr::parse(
                    &udp_packet,
                    &addrs.src_addr.into(),
                    &addrs.dst_addr.into(),
                    &checksum.caps(),
                )?;

                if udp.dst_port == DNS_PORT
                    && self.inner.dns.should_intercept_static_queries()
                    && self.handle_dns(
                        frame,
                        addrs.src_addr.into(),
                        addrs.dst_addr.into(),
                        &udp_packet,
                        true,
                    )?
                {
                    return Ok(());
                }

                // Check for gateway-destined packets (IPv6 uses multicast instead of broadcast)
                if addrs.dst_addr == self.inner.state.params.gateway_link_local_ipv6
                    || addrs.dst_addr == DHCPV6_ALL_AGENTS_MULTICAST
                {
                    if self.handle_gateway_udp_v6(frame, addrs, &udp_packet)? {
                        return Ok(());
                    }
                }

                let guest_addr =
                    SocketAddr::V6(SocketAddrV6::new(addrs.src_addr, udp.src_port, 0, 0));

                let dst_sock_addr =
                    SocketAddr::V6(SocketAddrV6::new(addrs.dst_addr, udp.dst_port, 0, 0));

                (guest_addr, dst_sock_addr)
            }
        };

        let guest_src = GuestAddr(guest_addr);
        let guest_dst = GuestAddr(dst_sock_addr);
        let route =
            self.inner
                .udp
                .classify_tx(&self.inner.state, guest_src, guest_dst, Instant::now());
        match route {
            TxRoute::ForwardedReply {
                forward_key,
                host_dst,
            } => {
                let forwarded = self
                    .inner
                    .udp
                    .forwarded
                    .get_mut(&forward_key)
                    .expect("classified forwarded port exists");
                forwarded.send_to(udp_packet.payload(), host_dst, checksum.gso)
            }
            TxRoute::PortRemap {
                forward_key,
                host_bind,
            } => {
                let endpoint = self.get_or_insert_port_remap(
                    guest_src,
                    guest_dst,
                    host_bind,
                    forward_key,
                    Some(frame.src_addr),
                )?;
                endpoint.send_to(udp_packet.payload(), host_bind, checksum.gso)
            }
            TxRoute::Outbound { host_dst } => {
                let endpoint = self.get_or_insert_outbound(guest_src, Some(frame.src_addr))?;
                endpoint.send_to(udp_packet.payload(), host_dst, checksum.gso)
            }
        }
    }

    fn bind_guest_udp_socket(
        &self,
        guest_src: GuestAddr,
    ) -> Result<(PolledSocket<UdpSocket>, u16), DropReason> {
        let udp = &self.inner.udp;
        if let Some(max_connections) =
            crate::limits::reached(udp.max_connections, udp.active_flow_count())
        {
            return Err(crate::limits::reject(
                FlowProtocol::Udp,
                max_connections,
                &guest_src,
            ));
        }

        let bind_addr: SocketAddr = match guest_src.0 {
            SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
        };

        let socket = UdpSocket::bind(bind_addr).map_err(DropReason::Io)?;
        let socket = PolledSocket::new(self.client.driver(), socket).map_err(DropReason::Io)?;
        let host_port = socket.get().local_addr().map_err(DropReason::Io)?.port();
        Ok((socket, host_port))
    }

    fn get_or_insert_outbound(
        &mut self,
        guest: GuestAddr,
        guest_mac: Option<EthernetAddress>,
    ) -> Result<&mut UdpEndpoint<OutboundRole>, DropReason> {
        if !self.inner.udp.outbound.contains_key(&guest) {
            let (socket, host_port) = self.bind_guest_udp_socket(guest)?;
            let mac = guest_mac.unwrap_or(self.inner.state.params.client_mac);
            self.inner.udp.guest_sockets.insert(host_port, guest);
            self.inner.udp.outbound.insert(
                guest,
                UdpEndpoint::new(Some(socket), OutboundRole::new(guest, mac)),
            );
        }
        Ok(self.inner.udp.outbound.get_mut(&guest).unwrap())
    }

    fn get_or_insert_port_remap(
        &mut self,
        guest_src: GuestAddr,
        guest_dst: GuestAddr,
        host_bind: HostAddr,
        forward_key: PortForwardKey,
        guest_mac: Option<EthernetAddress>,
    ) -> Result<&mut UdpEndpoint<PortRemapRole>, DropReason> {
        let key = PortRemapKey {
            guest_src,
            guest_dst,
        };
        if !self.inner.udp.port_remaps.contains_key(&key) {
            let (socket, host_port) = self.bind_guest_udp_socket(guest_src)?;
            let mac = guest_mac.unwrap_or(self.inner.state.params.client_mac);
            self.inner.udp.guest_sockets.insert(host_port, guest_src);
            self.inner.udp.port_remaps.insert(
                key,
                UdpEndpoint::new(
                    Some(socket),
                    PortRemapRole::new(guest_src, guest_dst, host_bind, mac, forward_key),
                ),
            );
        }
        Ok(self.inner.udp.port_remaps.get_mut(&key).unwrap())
    }

    fn handle_gateway_udp(
        &mut self,
        frame: &EthernetRepr,
        addresses: &Ipv4Addresses,
        udp: &UdpPacket<&[u8]>,
    ) -> Result<bool, DropReason> {
        match udp.dst_port() {
            DHCP_SERVER => {
                self.handle_dhcp(udp.payload())?;
                Ok(true)
            }
            DNS_PORT => self.handle_dns(
                frame,
                addresses.src_addr.into(),
                addresses.dst_addr.into(),
                udp,
                false,
            ),
            _ => Ok(false),
        }
    }

    fn handle_gateway_udp_v6(
        &mut self,
        frame: &EthernetRepr,
        addresses: &Ipv6Addresses,
        udp: &UdpPacket<&[u8]>,
    ) -> Result<bool, DropReason> {
        let payload = udp.payload();
        match udp.dst_port() {
            DHCPV6_SERVER => {
                self.handle_dhcpv6(payload, Some(addresses.src_addr))?;
                Ok(true)
            }
            DNS_PORT => self.handle_dns(
                frame,
                addresses.src_addr.into(),
                addresses.dst_addr.into(),
                udp,
                false,
            ),
            _ => Ok(false),
        }
    }

    /// Binds to the specified host IP and port for forwarding inbound UDP
    /// packets to the guest.
    pub fn bind_udp_port(&mut self, socket: Socket, guest_port: u16) -> Result<(), BindError> {
        let socket: UdpSocket = socket.into();
        let socket = PolledSocket::new(self.client.driver(), socket).map_err(BindError::Io)?;
        let host_addr = socket.get().local_addr().map_err(BindError::Io)?;
        let key = PortForwardKey::from_socket_addr(host_addr, guest_port);
        if self.inner.udp.forwarded.contains_key(&key) {
            return Err(BindError::PortAlreadyBound(guest_port));
        }
        self.inner.udp.forwarded.insert(
            key,
            UdpEndpoint::new(
                Some(socket),
                ForwardedRole::new(HostAddr(host_addr), guest_port),
            ),
        );
        Ok(())
    }

    /// Unbinds from the specified guest port and IP family.
    pub fn unbind_udp_port(&mut self, family: IpVersion, port: u16) -> Result<(), BindError> {
        let key = PortForwardKey::new(family, port);
        if self.inner.udp.forwarded.remove(&key).is_some() {
            let guest_sockets = &mut self.inner.udp.guest_sockets;
            self.inner.udp.port_remaps.retain(|_, endpoint| {
                if endpoint.role().forward_key() == key {
                    if let Some(host_port) = endpoint.local_port() {
                        guest_sockets.remove(host_port);
                    }
                    false
                } else {
                    true
                }
            });
            Ok(())
        } else {
            Err(BindError::PortNotBound)
        }
    }

    fn handle_dns(
        &mut self,
        frame: &EthernetRepr,
        src_addr: IpAddress,
        dst_addr: IpAddress,
        udp: &UdpPacket<&[u8]>,
        forward_static_misses: bool,
    ) -> Result<bool, DropReason> {
        let flow = DnsFlow {
            src: SocketAddr::new(src_addr.into(), udp.src_port()),
            dst: SocketAddr::new(dst_addr.into(), udp.dst_port()),
            gateway_mac: self.inner.state.params.gateway_mac,
            client_mac: frame.src_addr,
            transport: crate::dns_resolver::DnsTransport::Udp,
        };

        // Limit static DNS response sizes to the MTU, and to the 512-byte
        // maximum for DNS over UDP (no EDNS0 negotiation is performed).
        let ip_header_len = if matches!(dst_addr, IpAddress::Ipv4(_)) {
            IPV4_HEADER_LEN
        } else {
            IPV6_HEADER_LEN
        };

        let max_response_len = self
            .client
            .rx_mtu()
            .saturating_sub(ETHERNET_HEADER_LEN + ip_header_len + UDP_HEADER_LEN)
            .min(crate::dns_resolver::MAX_DNS_UDP_RESPONSE_LEN);

        if let Some(response_data) = self
            .inner
            .dns
            .build_static_response(udp.payload(), max_response_len)
        {
            let response = DnsResponse {
                flow,
                response_data,
            };
            if let Err(e) = self.send_dns_response(&response) {
                tracelimit::error_ratelimited!(error = ?e, "Failed to send static DNS response");
            }
            return Ok(true);
        }

        if forward_static_misses {
            return Ok(false);
        }

        let request = DnsRequest {
            flow,
            dns_query: udp.payload(),
        };

        // Submit the DNS query with addressing information.
        // The response will be queued and sent later in poll_udp, unless the
        // resolver cannot accept the query, in which case it returns a
        // SERVFAIL to emit immediately.
        let immediate_response = self.inner.dns.submit_udp_query(&request).map_err(|e| {
            tracelimit::error_ratelimited!(error = ?e, "Failed to start DNS query");
            DropReason::Packet(smoltcp::wire::Error)
        })?;

        if let Some(response) = immediate_response {
            if let Err(e) = self.send_dns_response(&response) {
                tracelimit::error_ratelimited!(error = ?e, "Failed to send DNS SERVFAIL response");
            }
        }

        Ok(true)
    }

    fn send_dns_response(&mut self, response: &DnsResponse) -> Result<(), DropReason> {
        tracing::debug!(
            response_len = response.response_data.len(),
            src = %response.flow.src,
            dst = %response.flow.dst,
            "Sending UDP DNS response"
        );

        let buffer = &mut self.inner.state.buffer;

        // Determine header length based on IP version
        let ip_header_len = match response.flow.src.ip() {
            IpAddr::V4(_) => IPV4_HEADER_LEN,
            IpAddr::V6(_) => IPV6_HEADER_LEN,
        };

        let payload_offset = ETHERNET_HEADER_LEN + ip_header_len + UDP_HEADER_LEN;
        let required_size = payload_offset + response.response_data.len();

        if required_size > buffer.len() {
            return Err(DropReason::SendBufferFull);
        }

        buffer[payload_offset..required_size].copy_from_slice(&response.response_data);

        let mut eth_frame = EthernetFrame::new_unchecked(&mut buffer[..]);
        let (frame_len, checksum_state) = build_udp_packet(
            &mut eth_frame,
            response.flow.dst.ip().into(),
            response.flow.src.ip().into(),
            response.flow.dst.port(),
            response.flow.src.port(),
            response.response_data.len(),
            response.flow.gateway_mac,
            response.flow.client_mac,
            self.client.rx_checksum_supported(),
        );

        self.client.recv(&buffer[..frame_len], &checksum_state);

        Ok(())
    }

    #[cfg(test)]
    /// Returns the current number of active UDP connections.
    pub fn udp_connection_count(&self) -> usize {
        self.inner.udp.active_flow_count()
    }
}

/// Helper function to build a complete UDP packet in an Ethernet frame.
///
/// This function constructs the Ethernet, IP (v4 or v6), and UDP headers, and assumes
/// the UDP payload is already present in the buffer at the correct offset.
///
/// Returns the total frame length and receive checksum state.
fn build_udp_packet<T: AsRef<[u8]> + AsMut<[u8]> + ?Sized>(
    eth_frame: &mut EthernetFrame<&mut T>,
    src_ip: IpAddress,
    dst_ip: IpAddress,
    src_port: u16,
    dst_port: u16,
    payload_len: usize,
    src_mac: EthernetAddress,
    dst_mac: EthernetAddress,
    partial_checksum: bool,
) -> (usize, ChecksumState) {
    eth_frame.set_src_addr(src_mac);
    eth_frame.set_dst_addr(dst_mac);
    let udp_len = UDP_HEADER_LEN + payload_len;
    let ip = IpRepr::new(src_ip, dst_ip, IpProtocol::Udp, udp_len, 64);
    let ipv4 = matches!(ip, IpRepr::Ipv4(_));
    eth_frame.set_ethertype(if ipv4 {
        EthernetProtocol::Ipv4
    } else {
        EthernetProtocol::Ipv6
    });
    ip.emit(eth_frame.payload_mut(), &ChecksumCapabilities::default());

    let mut udp_packet =
        UdpPacket::new_unchecked(&mut eth_frame.payload_mut()[ip.header_len()..][..udp_len]);
    udp_packet.set_src_port(src_port);
    udp_packet.set_dst_port(dst_port);
    udp_packet.set_len(udp_len as u16);
    if partial_checksum {
        udp_packet.set_checksum(checksum::pseudo_header(
            &src_ip,
            &dst_ip,
            IpProtocol::Udp,
            udp_len as u32,
        ));
    } else {
        udp_packet.fill_checksum(&src_ip, &dst_ip);
    }

    (
        ETHERNET_HEADER_LEN + ip.header_len() + udp_len,
        ChecksumState {
            ipv4,
            udp: true,
            partial: partial_checksum,
            ..ChecksumState::NONE
        },
    )
}

#[cfg(all(unix, test))]
mod tests {
    mod limits;

    use super::*;
    use crate::Consomme;
    use crate::ConsommeParams;
    use crate::IpVersion;
    use crate::PortForwardKey;
    use crate::dns_resolver::DnsTransport;
    use pal_async::DefaultDriver;
    use pal_async::interest::InterestSlot;
    use pal_async::interest::PollEvents;
    use parking_lot::Mutex;
    use smoltcp::wire::Ipv4Address;
    use smoltcp::wire::Ipv4Packet;
    use smoltcp::wire::Ipv6Packet;
    use std::io::ErrorKind;
    use std::net::Ipv6Addr;
    use std::net::SocketAddrV6;
    use std::sync::Arc;

    /// Mock test client that captures received packets
    struct TestClient {
        driver: Arc<DefaultDriver>,
        received_packets: Arc<Mutex<Vec<Vec<u8>>>>,
        rx_mtu: usize,
        rx_checksum: bool,
        received_checksums: Vec<ChecksumState>,
    }

    impl TestClient {
        fn new(driver: Arc<DefaultDriver>) -> Self {
            Self {
                driver,
                received_packets: Arc::new(Mutex::new(Vec::new())),
                rx_mtu: 1514, // Standard Ethernet MTU
                rx_checksum: false,
                received_checksums: Vec::new(),
            }
        }
    }

    impl Client for TestClient {
        fn driver(&self) -> &dyn Driver {
            &*self.driver
        }

        fn recv(&mut self, data: &[u8], checksum: &ChecksumState) {
            self.received_packets.lock().push(data.to_vec());
            self.received_checksums.push(*checksum);
        }

        fn rx_mtu(&mut self) -> usize {
            self.rx_mtu
        }

        fn rx_checksum_supported(&self) -> bool {
            self.rx_checksum
        }
    }

    fn create_consomme_with_timeout(timeout: Duration) -> Consomme {
        let mut params = ConsommeParams::new().expect("Failed to create params");
        params.udp_timeout = timeout;
        params.allow_host_local_access = true;
        Consomme::new(params)
    }

    #[pal_async::async_test]
    async fn test_udp_receive_partial_checksum(driver: DefaultDriver) {
        for ipv6 in [false, true] {
            for partial in [false, true] {
                for payload in [&b""[..], &b"odd"[..], &b"even"[..]] {
                    let mut client = TestClient::new(Arc::new(driver.clone()));
                    client.rx_checksum = partial;
                    let mut consomme = Consomme::new(ConsommeParams::new().unwrap());
                    let response = DnsResponse {
                        flow: DnsFlow {
                            src: if ipv6 {
                                "[fd00::2]:1234"
                            } else {
                                "10.0.0.2:1234"
                            }
                            .parse()
                            .unwrap(),
                            dst: if ipv6 { "[fd00::1]:53" } else { "10.0.0.1:53" }
                                .parse()
                                .unwrap(),
                            gateway_mac: consomme.state.params.gateway_mac,
                            client_mac: consomme.state.params.client_mac,
                            transport: DnsTransport::Udp,
                        },
                        response_data: payload.to_vec(),
                    };
                    consomme
                        .access(&mut client)
                        .send_dns_response(&response)
                        .unwrap();
                    let state = &client.received_checksums[0];
                    assert_eq!(state.ipv4, !ipv6);
                    assert!(state.udp);
                    assert_eq!(state.partial, partial);
                    assert!(state.tso.is_none() && state.gso.is_none());
                    let packets = client.received_packets.lock();
                    let eth = EthernetFrame::new_checked(packets[0].as_slice()).unwrap();
                    let data = if ipv6 {
                        let ip = Ipv6Packet::new_checked(eth.payload()).unwrap();
                        assert_eq!(ip.total_len(), eth.payload().len());
                        ip.payload()
                    } else {
                        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
                        assert!(ip.verify_checksum());
                        assert_eq!(ip.total_len() as usize, eth.payload().len());
                        ip.payload()
                    };
                    let mut bytes = data.to_vec();
                    let mut udp = UdpPacket::new_checked(&mut bytes[..]).unwrap();
                    assert_eq!(udp.payload_mut(), payload);
                    let src = response.flow.dst.ip().into();
                    let dst = response.flow.src.ip().into();
                    if partial {
                        assert_eq!(
                            udp.checksum(),
                            checksum::pseudo_header(&src, &dst, IpProtocol::Udp, data.len() as u32)
                        );
                        let completed = !checksum::data(udp.as_ref());
                        udp.set_checksum(if completed == 0 { 0xffff } else { completed });
                    }
                    assert!(udp.verify_checksum(&src, &dst));
                }
            }
        }
    }

    #[pal_async::async_test]
    async fn test_udp_connection_timeout(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        let mut consomme = create_consomme_with_timeout(Duration::from_millis(100));
        let mut client = TestClient::new(driver);

        let guest_mac = consomme.params_mut().client_mac;
        let gateway_mac = consomme.params_mut().gateway_mac;
        let guest_ip: Ipv4Address = consomme.params_mut().client_ip;
        let target_ip: Ipv4Address = Ipv4Addr::LOCALHOST;

        // Create a buffer and place the payload at the correct offset
        let payload = b"test";
        let mut buffer =
            vec![0u8; ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN + payload.len()];
        buffer[ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN..].copy_from_slice(payload);

        let mut eth_frame = EthernetFrame::new_unchecked(&mut buffer[..]);
        let (packet_len, _) = build_udp_packet(
            &mut eth_frame,
            IpAddress::Ipv4(guest_ip),
            IpAddress::Ipv4(target_ip),
            12345,
            54321,
            payload.len(),
            guest_mac,
            gateway_mac,
            false,
        );

        let mut access = consomme.access(&mut client);
        let _ = access.send(&buffer[..packet_len], &ChecksumState::NONE);

        let mut cx = Context::from_waker(std::task::Waker::noop());
        access.poll(&mut cx);

        assert_eq!(
            access.udp_connection_count(),
            1,
            "Connection should be created"
        );

        // Manually update the last_activity to simulate timeout
        for conn in access.inner.udp.outbound.values_mut() {
            conn.last_activity = Instant::now() - Duration::from_millis(150);
        }

        // Poll should remove timed out connections
        access.poll(&mut cx);

        assert_eq!(
            access.udp_connection_count(),
            0,
            "Connection should be removed after timeout"
        );
    }

    #[pal_async::async_test]
    async fn test_udp_bind_port_forward(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
        let mut client = TestClient::new(driver.clone());

        // Bind a UDP listener socket on an ephemeral port.
        let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        socket
            .bind(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into())
            .unwrap();
        let host_addr: SocketAddr = socket.local_addr().unwrap().as_socket().unwrap();

        let guest_port = 5555;
        let packets = client.received_packets.clone();
        let mut access = consomme.access(&mut client);
        access
            .bind_udp_port(socket, guest_port)
            .expect("bind should succeed");

        assert!(
            access
                .inner
                .udp
                .forwarded
                .contains_key(&PortForwardKey::new(IpVersion::Ipv4, guest_port)),
            "listener should be registered"
        );

        // Send a UDP packet to the listener from another socket.
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"hello", host_addr).unwrap();

        // Poll until the forwarded packet arrives (the first poll registers
        // interest, subsequent polls receive the data).
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            std::future::poll_fn(|cx| {
                access.poll(cx);
                Poll::Ready(())
            })
            .await;

            if !packets.lock().is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for forwarded UDP packet"
            );
            pal_async::timer::PolledTimer::new(&*driver)
                .sleep(Duration::from_millis(10))
                .await;
        }

        // Verify the packet targets the guest IP and the correct guest port.
        let packets = packets.lock();
        let pkt = &packets[0];
        let eth = EthernetFrame::new_unchecked(pkt.as_slice());
        let ipv4 = Ipv4Packet::new_unchecked(eth.payload());
        let udp = UdpPacket::new_unchecked(ipv4.payload());
        assert_eq!(
            udp.dst_port(),
            guest_port,
            "forwarded packet should target the guest port"
        );
    }

    #[pal_async::async_test]
    async fn test_udp_bind_duplicate_port(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
        let mut client = TestClient::new(driver.clone());

        let guest_port = 6666;

        let socket1 = Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        socket1
            .bind(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into())
            .unwrap();

        let socket2_inst = Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        socket2_inst
            .bind(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into())
            .unwrap();

        let mut access = consomme.access(&mut client);
        access
            .bind_udp_port(socket1, guest_port)
            .expect("first bind should succeed");

        let err = access
            .bind_udp_port(socket2_inst, guest_port)
            .expect_err("duplicate bind should fail");
        assert!(
            matches!(err, BindError::PortAlreadyBound(_)),
            "error should be PortAlreadyBound"
        );
    }

    #[pal_async::async_test]
    async fn test_udp_bind_same_port_different_families(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
        let mut client = TestClient::new(driver);

        let guest_port = 6667;

        let socket_v4 = Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        socket_v4
            .bind(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into())
            .unwrap();

        let socket_v6 = Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
        socket_v6.set_only_v6(true).unwrap();
        match socket_v6.bind(&SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0).into()) {
            Ok(()) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::AddrNotAvailable | ErrorKind::Unsupported
                ) =>
            {
                return;
            }
            Err(err) => panic!("IPv6 bind failed: {err}"),
        }

        let mut access = consomme.access(&mut client);
        access
            .bind_udp_port(socket_v4, guest_port)
            .expect("IPv4 bind should succeed");
        access
            .bind_udp_port(socket_v6, guest_port)
            .expect("IPv6 bind should succeed");

        access
            .unbind_udp_port(IpVersion::Ipv4, guest_port)
            .expect("IPv4 unbind should succeed");
        assert!(
            access
                .inner
                .udp
                .forwarded
                .contains_key(&PortForwardKey::new(IpVersion::Ipv6, guest_port)),
            "IPv6 listener should remain registered"
        );
    }

    /// Test that when a UDP packet arrives from a loopback sender, the source
    /// IP forwarded to the guest is rewritten to a virtual address (not
    /// 127.0.0.1), so the guest routes its reply through the virtual adapter.
    #[pal_async::async_test]
    async fn test_udp_port_forward_loopback_src_rewritten(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
        let mut client = TestClient::new(driver.clone());

        let client_ip: Ipv4Address = consomme.params_mut().client_ip;

        // Bind a UDP listener socket on an ephemeral port.
        let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        socket
            .bind(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into())
            .unwrap();
        let host_addr: SocketAddr = socket.local_addr().unwrap().as_socket().unwrap();

        let guest_port = 5556;
        let packets = client.received_packets.clone();
        let mut access = consomme.access(&mut client);
        access
            .bind_udp_port(socket, guest_port)
            .expect("bind should succeed");

        // Send a UDP packet from loopback to the listener.
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"hello", host_addr).unwrap();

        // Poll until the forwarded packet arrives.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            std::future::poll_fn(|cx| {
                access.poll(cx);
                Poll::Ready(())
            })
            .await;

            if !packets.lock().is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for forwarded UDP packet"
            );
            pal_async::timer::PolledTimer::new(&*driver)
                .sleep(Duration::from_millis(10))
                .await;
        }

        // Verify the source IP is NOT loopback and NOT the guest's own IP.
        let packets = packets.lock();
        let pkt = &packets[0];
        let eth = EthernetFrame::new_unchecked(pkt.as_slice());
        let ipv4 = Ipv4Packet::new_unchecked(eth.payload());
        let src_ip = ipv4.src_addr();
        let dst_ip = ipv4.dst_addr();

        // Destination should be the guest.
        assert_eq!(dst_ip, client_ip);
        // Source must not be loopback — the guest would route replies to its
        // own loopback interface instead of back through the virtual NIC.
        assert!(
            !src_ip.is_loopback(),
            "forwarded UDP source IP should not be loopback, got {src_ip}"
        );
        // Source must not be the guest's own IP either.
        assert_ne!(
            src_ip, client_ip,
            "forwarded UDP source IP should not be the guest's own IP"
        );
    }

    /// Test that the UDP loopback port remapping works end-to-end:
    /// when the guest sends a UDP packet to localhost on a listener port,
    /// consomme routes it through the host listener, and the returned packet
    /// has the guest's original source port (not the proxy ephemeral port).
    #[pal_async::async_test]
    async fn test_udp_loopback_port_remap(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
        let mut client = TestClient::new(driver.clone());

        let guest_mac = consomme.params_mut().client_mac;
        let gateway_mac = consomme.params_mut().gateway_mac;
        let guest_ip: Ipv4Address = consomme.params_mut().client_ip;
        let dst_ip: IpAddress = IpAddress::Ipv4(Ipv4Addr::LOCALHOST);
        let listener_guest_port = 7070u16;
        let guest_src_port = 44444u16;

        // Bind a UDP listener on an ephemeral host port, mapped to guest port 7070.
        let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        socket
            .bind(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into())
            .unwrap();

        let packets = client.received_packets.clone();
        let mut access = consomme.access(&mut client);
        access
            .bind_udp_port(socket, listener_guest_port)
            .expect("bind should succeed");

        // Guest sends a UDP packet to 127.0.0.1 on the listener port.
        // This simulates the guest trying to send to a host service that is
        // also forwarded back to the guest (loopback through consomme).
        let payload = b"loopback_test";
        let total_len = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN + payload.len();
        let mut buffer = vec![0u8; total_len];
        // Place the payload at the correct offset.
        buffer[ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN..].copy_from_slice(payload);

        let mut eth_frame = EthernetFrame::new_unchecked(&mut buffer[..]);
        let (packet_len, _) = build_udp_packet(
            &mut eth_frame,
            IpAddress::Ipv4(guest_ip),
            dst_ip,
            guest_src_port,
            listener_guest_port,
            payload.len(),
            guest_mac,
            gateway_mac,
            false,
        );

        let _ = access.send(&buffer[..packet_len], &ChecksumState::NONE);

        // Poll until the loopback packet arrives back at the guest.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            std::future::poll_fn(|cx| {
                access.poll(cx);
                Poll::Ready(())
            })
            .await;

            let has_packet = packets.lock().iter().any(|p| {
                if p.len() < ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN {
                    return false;
                }
                let eth = EthernetFrame::new_unchecked(p.as_slice());
                if eth.ethertype() != EthernetProtocol::Ipv4 {
                    return false;
                }
                let ipv4 = Ipv4Packet::new_unchecked(eth.payload());
                if ipv4.next_header() != IpProtocol::Udp {
                    return false;
                }
                let udp = UdpPacket::new_unchecked(ipv4.payload());
                udp.dst_port() == listener_guest_port
            });
            if has_packet {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for loopback UDP packet to be forwarded back to guest"
            );
            pal_async::timer::PolledTimer::new(&*driver)
                .sleep(Duration::from_millis(10))
                .await;
        }

        // Find the packet forwarded to the guest on the listener port.
        let packets = packets.lock();
        let loopback_pkt = packets
            .iter()
            .find(|p| {
                if p.len() < ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN {
                    return false;
                }
                let eth = EthernetFrame::new_unchecked(p.as_slice());
                if eth.ethertype() != EthernetProtocol::Ipv4 {
                    return false;
                }
                let ipv4 = Ipv4Packet::new_unchecked(eth.payload());
                if ipv4.next_header() != IpProtocol::Udp {
                    return false;
                }
                let udp = UdpPacket::new_unchecked(ipv4.payload());
                udp.dst_port() == listener_guest_port
            })
            .expect("should have received a loopback UDP packet");

        let eth = EthernetFrame::new_unchecked(loopback_pkt.as_slice());
        let ipv4 = Ipv4Packet::new_unchecked(eth.payload());
        let udp = UdpPacket::new_unchecked(ipv4.payload());
        let src_ip = ipv4.src_addr();

        // The source port should be the guest's original source port (remapped
        // from the proxy's ephemeral host port back to the guest port).
        assert_eq!(
            udp.src_port(),
            guest_src_port,
            "loopback UDP source port should be the guest's original source port \
             ({guest_src_port}), not a proxy ephemeral port; got {}",
            udp.src_port()
        );
        // Destination port should be the listener's guest port.
        assert_eq!(udp.dst_port(), listener_guest_port);
        // Source IP should not be loopback.
        assert!(
            !src_ip.is_loopback(),
            "loopback UDP source IP should not be 127.x.x.x, got {src_ip}"
        );
        // Source IP should not be the guest's own IP.
        assert_ne!(
            src_ip, guest_ip,
            "loopback UDP source IP should not be the guest's own IP"
        );
    }

    fn loopback_socket() -> (UdpSocket, SocketAddrV4) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port());
        (socket, addr)
    }

    async fn wait_for_udp<R>(driver: &DefaultDriver, receive: impl Future<Output = R>) -> R {
        let mut timer = pal_async::timer::PolledTimer::new(driver);
        match futures::future::select(
            std::pin::pin!(receive),
            std::pin::pin!(timer.sleep(Duration::from_secs(5))),
        )
        .await
        {
            futures::future::Either::Left((result, _)) => result,
            futures::future::Either::Right(_) => panic!("timed out waiting for UDP packet"),
        }
    }

    /// Receives one packet on a host socket, returning it and its source.
    async fn recv_udp(driver: &DefaultDriver, socket: UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut socket = PolledSocket::new(driver, socket).unwrap();
        let mut buffer = [0; 64];
        let receive = std::future::poll_fn(|cx| {
            socket.poll_io(cx, InterestSlot::Read, PollEvents::IN, |socket| {
                socket.get().recv_from(&mut buffer)
            })
        });
        let (size, addr) = wait_for_udp(driver, receive).await.unwrap();
        (buffer[..size].to_vec(), addr)
    }

    /// Sends a packet from the guest.
    fn send_guest_udp(
        access: &mut Access<'_, TestClient>,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        payload: &[u8],
    ) {
        let headers = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN;
        let mut buffer = vec![0; headers + payload.len()];
        buffer[headers..].copy_from_slice(payload);
        let params = &access.inner.state.params;
        build_udp_packet(
            &mut EthernetFrame::new_unchecked(&mut buffer[..]),
            (*src.ip()).into(),
            (*dst.ip()).into(),
            src.port(),
            dst.port(),
            payload.len(),
            params.client_mac,
            params.gateway_mac,
            false,
        );
        access.send(&buffer, &ChecksumState::NONE).unwrap();
    }

    /// Receives one packet delivered to the guest, returning its source,
    /// destination and payload.
    async fn recv_guest_udp(
        driver: &DefaultDriver,
        access: &mut Access<'_, TestClient>,
    ) -> (SocketAddrV4, SocketAddrV4, Vec<u8>) {
        let receive = std::future::poll_fn(|cx| {
            access.poll(cx);
            let mut packets = access.client.received_packets.lock();
            if packets.is_empty() {
                Poll::Pending
            } else {
                Poll::Ready(packets.remove(0))
            }
        });
        let packet = wait_for_udp(driver, receive).await;
        let eth = EthernetFrame::new_checked(&packet[..]).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        (
            SocketAddrV4::new(ip.src_addr(), udp.src_port()),
            SocketAddrV4::new(ip.dst_addr(), udp.dst_port()),
            udp.payload().to_vec(),
        )
    }

    /// A reply to a host client leaves from the published port, and does not
    /// follow the guest-port mapping back to the published socket itself.
    #[pal_async::async_test]
    async fn test_udp_reply_source_port(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
        let mut client = TestClient::new(driver.clone());
        let mut access = consomme.access(&mut client);

        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let published = listener.local_addr().unwrap();
        let host_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        host_client.connect(published).unwrap();
        let unrelated = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();

        let guest_port = host_client.local_addr().unwrap().port();
        access.bind_udp_port(listener.into(), guest_port).unwrap();
        host_client.send(b"request").unwrap();
        let (peer, service, request) = recv_guest_udp(&driver, &mut access).await;
        assert_eq!(request, b"request");
        assert_eq!(service.port(), guest_port);
        send_guest_udp(&mut access, service, peer, b"reply");
        let (received, src) = recv_udp(&driver, host_client).await;
        assert_eq!(received, b"reply");
        assert_eq!(src, published);
        assert_eq!(access.udp_connection_count(), 0);

        // Unrelated outbound traffic from the same guest socket still uses a
        // routable proxy socket.
        let dst = SocketAddrV4::new(*peer.ip(), unrelated.local_addr().unwrap().port());
        send_guest_udp(&mut access, service, dst, b"outbound");
        let (received, src) = recv_udp(&driver, unrelated).await;
        assert_eq!(received, b"outbound");
        assert_ne!(src.port(), published.port());
        assert_eq!(access.udp_connection_count(), 1);
    }

    /// Host clients and the guest interleave through the same forwarded port—
    /// even while colliding on the same guest-visible port—and every reply
    /// finds its exact sender with the expected source port.
    #[pal_async::async_test]
    async fn test_udp_interleaved_replies(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        for host_first in [true, false] {
            let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
            consomme.params_mut().client_ip = Ipv4Addr::LOCALHOST;
            let mut client = TestClient::new(driver.clone());
            let mut access = consomme.access(&mut client);
            let (host_client, shared) = loopback_socket();
            let (listener, published) = loopback_socket();
            let (_service_socket, service) = loopback_socket();
            access
                .bind_udp_port(listener.into(), service.port())
                .unwrap();
            host_client.connect(published).unwrap();

            let mut requests = [
                (Some(service), b"guest".as_slice()),
                (None, b"host"),
                (Some(published), b"direct"),
            ];
            if host_first {
                requests.swap(0, 1);
            }
            let mut replies = Vec::new();
            for (target, tag) in requests {
                if let Some(target) = target {
                    send_guest_udp(&mut access, shared, target, tag);
                } else {
                    host_client.send(tag).unwrap();
                }
                let (peer, destination, payload) = recv_guest_udp(&driver, &mut access).await;
                assert_eq!(destination, service);
                assert_eq!(payload, tag);
                replies.push((peer, target, payload));
            }
            for (peer, target, payload) in replies.into_iter().rev() {
                send_guest_udp(&mut access, service, peer, &payload);
                if let Some(expected) = target {
                    let (source, destination, received) =
                        recv_guest_udp(&driver, &mut access).await;
                    assert_eq!((source, destination), (expected, shared));
                    assert_eq!(received, payload);
                }
            }
            let (payload, source) = recv_udp(&driver, host_client).await;
            assert_eq!(source, published.into());
            assert_eq!(payload, b"host");

            // Unbinding immediately tears down port-remapped sockets targeting
            // this forwarded port.
            assert_eq!(access.inner.udp.port_remaps.len(), 1);
            access
                .unbind_udp_port(IpVersion::Ipv4, service.port())
                .unwrap();
            assert!(access.inner.udp.port_remaps.is_empty());
        }
    }

    /// Same-guest traffic through a forwarded port keeps the guest's view of
    /// ports and addresses in both directions, and the peer entries that make
    /// this work go away when the guest socket retires.
    #[pal_async::async_test]
    async fn test_udp_loopback_port_remap_replies(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        for (loopback_adapter, publish_client) in [(true, false), (true, true), (false, false)] {
            let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
            if loopback_adapter {
                consomme.params_mut().client_ip = Ipv4Addr::LOCALHOST;
            }
            let guest_ip = consomme.params_mut().client_ip;
            let mut client = TestClient::new(driver.clone());
            let mut access = consomme.access(&mut client);

            let (host_guard, host_client) = loopback_socket();
            let guest_client = SocketAddrV4::new(guest_ip, host_client.port());
            let bind_ip = if loopback_adapter {
                Ipv4Addr::UNSPECIFIED
            } else {
                Ipv4Addr::LOCALHOST
            };
            let listener = UdpSocket::bind((bind_ip, 0)).unwrap();
            let (_, server) = loopback_socket();
            access
                .bind_udp_port(listener.into(), server.port())
                .unwrap();
            if publish_client {
                access
                    .bind_udp_port(host_guard.into(), guest_client.port())
                    .unwrap();
            }

            send_guest_udp(&mut access, guest_client, server, b"request");
            let (peer, service, request) = recv_guest_udp(&driver, &mut access).await;
            assert_eq!(request, b"request");
            assert_eq!(service, SocketAddrV4::new(guest_ip, server.port()));
            assert_eq!(peer.port(), guest_client.port());
            if loopback_adapter {
                assert_eq!(peer.ip(), &Ipv4Addr::LOCALHOST);
            } else {
                assert!(!peer.ip().is_loopback());
                assert_ne!(peer.ip(), &guest_ip);
            }

            send_guest_udp(&mut access, service, peer, b"reply");
            let (source, destination, reply) = recv_guest_udp(&driver, &mut access).await;
            assert_eq!(destination, guest_client);
            assert_eq!(source.port(), server.port());
            if loopback_adapter {
                assert_eq!(source, server);
            }
            assert_eq!(reply, b"reply");

            let key = PortForwardKey::new(IpVersion::Ipv4, service.port());
            assert_eq!(access.udp_connection_count(), 1);
            assert_eq!(access.inner.udp.forwarded[&key].role().peer_count(), 1);
            for endpoint in access.inner.udp.outbound.values_mut() {
                endpoint.last_activity = Instant::now() - Duration::from_secs(31);
            }
            for endpoint in access.inner.udp.port_remaps.values_mut() {
                endpoint.last_activity = Instant::now() - Duration::from_secs(31);
            }
            access.poll_udp(&mut Context::from_waker(std::task::Waker::noop()));
            assert_eq!(access.udp_connection_count(), 0);
            assert_eq!(
                access.inner.udp.forwarded[&key].role().peer_count(),
                0,
                "the forwarded endpoint must forget the retired guest socket"
            );
        }
    }

    /// Mapped peers hold addresses derived from the local address map, so they
    /// are dropped when the map is cleared.
    #[pal_async::async_test]
    async fn test_udp_clear_local_addr_map_drops_aliases(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
        let mut client = TestClient::new(driver.clone());
        let mut access = consomme.access(&mut client);

        let (listener, published) = loopback_socket();
        let guest_port = 5557;
        access.bind_udp_port(listener.into(), guest_port).unwrap();
        let (host_client, _) = loopback_socket();
        host_client.send_to(b"hello", published).unwrap();
        let (peer, _, _) = recv_guest_udp(&driver, &mut access).await;
        assert!(!peer.ip().is_loopback());

        let key = PortForwardKey::new(IpVersion::Ipv4, guest_port);
        assert_eq!(access.inner.udp.forwarded[&key].role().peer_count(), 1);
        access.get_mut().clear_local_addr_map();
        assert_eq!(access.inner.udp.forwarded[&key].role().peer_count(), 0);
    }
}

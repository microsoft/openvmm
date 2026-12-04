// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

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
use crate::ConsommeState;
use crate::FourTuple;
use crate::IpAddresses;
use crate::IpVersion;
use crate::Ipv4Addresses;
use crate::Ipv6Addresses;
use crate::PortForwardKey;
use crate::dns_resolver::DnsFlow;
use crate::dns_resolver::DnsRequest;
use crate::dns_resolver::DnsResponse;
use crate::limits::FlowProtocol;
use inspect::Inspect;
use inspect::InspectMut;
use inspect_counters::Counter;
use pal_async::interest::InterestSlot;
use pal_async::interest::PollEvents;
use pal_async::socket::PolledSocket;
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
use std::collections::hash_map;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::net::SocketAddrV4;
use std::net::SocketAddrV6;
use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::Weak;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use std::time::Instant;

use crate::DNS_PORT;

pub(crate) struct Udp {
    connections: HashMap<UdpFlow, UdpConnection>,
    listeners: HashMap<PortForwardKey, UdpListener>,
    timeout: Duration,
    max_connections: Option<usize>,
}

impl Udp {
    pub fn new(timeout: Duration, max_connections: Option<usize>) -> Self {
        Self {
            connections: HashMap::new(),
            listeners: HashMap::new(),
            timeout,
            max_connections,
        }
    }

    pub(super) fn clear_mapped_peers(&mut self) {
        self.connections.retain(|flow, _| match flow {
            UdpFlow::Outbound(_) => true,
            UdpFlow::Forwarded {
                guest, host_dst, ..
            } => guest.dst.ip() == host_dst.ip(),
        });
        for listener in self.listeners.values_mut() {
            listener.retain_peers(|addr, peer| addr.ip() == peer.host_addr.ip());
        }
    }

    fn reclaim_peer_slots(&mut self, now: Instant) -> usize {
        let mut slots = self.max_connections.unwrap_or(usize::MAX);
        for listener in self.listeners.values_mut() {
            listener.retain_peers(|_, peer| peer.is_active(now, self.timeout));
            slots = slots.saturating_sub(listener.peers.len());
        }
        slots
    }

    fn prune_unbound_flows(&mut self) {
        self.connections.retain(|flow, _| match flow {
            UdpFlow::Outbound(_) => true,
            UdpFlow::Forwarded { listener, .. } => self.listeners.contains_key(listener),
        });
    }

    fn listener_for_destination(&self, dst: SocketAddr) -> Option<(&PortForwardKey, &UdpListener)> {
        let key = PortForwardKey::from_socket_addr(dst, dst.port());
        let by_guest_port = self.listeners.get_key_value(&key);
        let by_host_port = self
            .listeners
            .iter()
            .filter(|(_, listener)| listener.host_addr.port() == dst.port());
        by_guest_port
            .into_iter()
            .chain(by_host_port)
            .find(|(_, listener)| {
                let bound = listener.host_addr;
                bound.is_ipv4() == dst.is_ipv4()
                    && (bound.ip().is_unspecified() || bound.ip() == dst.ip())
            })
    }

    /// Rejects a new guest flow when the active-flow limit is reached, before
    /// a host socket is bound for it.
    fn check_flow_limit(&self, flow: &UdpFlow) -> Result<(), DropReason> {
        crate::limits::check_flow_limit(
            FlowProtocol::Udp,
            &self.connections,
            self.max_connections,
            flow,
        )
    }
}

impl InspectMut for Udp {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        let mut resp = req.respond();
        resp.field("max_connections", self.max_connections)
            .field("active_connections", self.connections.len());
        for (addr, conn) in &mut self.connections {
            let key = addr.to_string();
            resp.field_mut(&key, conn);
        }
        for (key, listener) in &mut self.listeners {
            resp.field_mut(&format!("listener:{key}"), listener);
        }
    }
}

#[derive(InspectMut)]
struct UdpListener {
    #[inspect(flatten)]
    socket_state: UdpSocketState,
    // The host address listening for UDP packets.
    #[inspect(display)]
    host_addr: SocketAddr,
    /// The guest port to forward received packets to.
    guest_port: u16,
    #[inspect(with = "|x| x.len()")]
    peers: HashMap<SocketAddr, UdpListenerPeer>,
    #[inspect(skip)]
    guest_addr_by_host: HashMap<SocketAddr, SocketAddr>,
    rx_dropped_no_peer: Counter,
}

struct UdpListenerPeer {
    host_addr: SocketAddr,
    proxy_socket: Option<Weak<UdpSocket>>,
    last_activity: Instant,
}

impl UdpListenerPeer {
    fn is_active(&self, now: Instant, timeout: Duration) -> bool {
        now.duration_since(self.last_activity) <= timeout
            && self
                .proxy_socket
                .as_ref()
                .is_none_or(|socket| socket.strong_count() != 0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum UdpFlow {
    Outbound(SocketAddr),
    Forwarded {
        guest: FourTuple,
        host_dst: SocketAddr,
        listener: PortForwardKey,
    },
}

impl UdpFlow {
    fn guest_addr(&self) -> SocketAddr {
        match self {
            Self::Outbound(addr) => *addr,
            Self::Forwarded { guest, .. } => guest.src,
        }
    }
}

impl std::fmt::Display for UdpFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Outbound(addr) => write!(f, "{addr}"),
            Self::Forwarded {
                guest, host_dst, ..
            } => write!(f, "{guest} via {host_dst}"),
        }
    }
}

#[derive(InspectMut)]
struct UdpConnection {
    #[inspect(flatten)]
    socket_state: UdpSocketState,
    host_port: u16,
    #[inspect(display)]
    guest_mac: EthernetAddress,
    #[inspect(mut)]
    recycle: bool,
    #[inspect(debug)]
    last_activity: Instant,
}

#[derive(Inspect)]
struct UdpSocketState {
    #[inspect(skip)]
    socket: Option<PolledSocket<Arc<UdpSocket>>>,
    stats: Stats,
    gso_size: Option<u16>,
}

#[derive(Inspect, Default)]
struct Stats {
    tx_packets: Counter,
    tx_dropped: Counter,
    tx_errors: Counter,
    rx_packets: Counter,
}

impl UdpSocketState {
    fn new(socket: PolledSocket<UdpSocket>) -> Self {
        Self {
            socket: Some(socket.convert()),
            stats: Default::default(),
            gso_size: None,
        }
    }

    fn send_to(
        &mut self,
        payload: &[u8],
        dst_addr: &SocketAddr,
        gso_size: Option<u16>,
    ) -> Result<(), DropReason> {
        let socket = self.socket.as_ref().unwrap().get();
        if self.gso_size != gso_size {
            platform::set_udp_gso_size(socket, gso_size.unwrap_or(0)).map_err(DropReason::Io)?;
            self.gso_size = gso_size;
        }

        match platform::send_to(socket, payload, dst_addr, gso_size) {
            Ok(_) => {
                self.stats.tx_packets.increment();
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                self.stats.tx_dropped.increment();
                Err(DropReason::SendBufferFull)
            }
            Err(err) => {
                self.stats.tx_errors.increment();
                Err(DropReason::Io(err))
            }
        }
    }
}

impl UdpConnection {
    fn poll_conn(
        &mut self,
        cx: &mut Context<'_>,
        flow: &UdpFlow,
        state: &mut ConsommeState,
        client: &mut impl Client,
    ) -> bool {
        if self.recycle {
            return false;
        }

        let dst_addr = flow.guest_addr();
        let mut eth = EthernetFrame::new_unchecked(&mut state.buffer);
        loop {
            // Receive UDP packets while there are receive buffers available. This
            // means we won't drop UDP packets at this level--instead, we only drop
            // UDP packets if the kernel socket's receive buffer fills up. If this
            // results in latency problems, then we could try sizing this buffer
            // more carefully.
            if client.rx_mtu() == 0 {
                break true;
            }

            let header_offset = match dst_addr {
                SocketAddr::V4(_) => IPV4_HEADER_LEN + UDP_HEADER_LEN,
                SocketAddr::V6(_) => IPV6_HEADER_LEN + UDP_HEADER_LEN,
            };

            match self.socket_state.socket.as_mut().unwrap().poll_io(
                cx,
                InterestSlot::Read,
                PollEvents::IN,
                |socket| {
                    socket
                        .get()
                        .recv_from(&mut eth.payload_mut()[header_offset..])
                },
            ) {
                Poll::Ready(Ok((n, src_addr))) => {
                    let ft = match flow {
                        UdpFlow::Forwarded {
                            guest, host_dst, ..
                        } if src_addr == *host_dst => FourTuple {
                            src: guest.dst,
                            dst: guest.src,
                        },
                        _ => ConsommeState::translate_remote_address(
                            &state.params,
                            &mut state.local_addr_map,
                            &src_addr,
                            dst_addr.port(),
                        )
                        .unwrap_or(FourTuple {
                            src: src_addr,
                            dst: dst_addr,
                        }),
                    };
                    let (packet_len, checksum_state) = build_udp_packet(
                        &mut eth,
                        ft.src.ip().into(),
                        ft.dst.ip().into(),
                        ft.src.port(),
                        ft.dst.port(),
                        n,
                        state.params.gateway_mac,
                        self.guest_mac,
                        client.rx_checksum_supported(),
                    );
                    client.recv(&eth.as_ref()[..packet_len], &checksum_state);
                    self.socket_state.stats.rx_packets.increment();
                    self.last_activity = Instant::now();
                }
                Poll::Ready(Err(err)) => {
                    tracelimit::error_ratelimited!(
                        error = &err as &dyn std::error::Error,
                        guest = %dst_addr,
                        "udp recv error"
                    );
                    break false;
                }
                Poll::Pending => break true,
            }
        }
    }
}

impl UdpListener {
    fn record_peer(
        &mut self,
        preferred: SocketAddr,
        host_addr: SocketAddr,
        proxy_socket: Option<Weak<UdpSocket>>,
        slots: &mut usize,
    ) -> Option<SocketAddr> {
        let guest_addr = match self.guest_addr_by_host.entry(host_addr) {
            hash_map::Entry::Occupied(entry) => *entry.get(),
            hash_map::Entry::Vacant(entry) => {
                if *slots == 0 {
                    return None;
                }
                let start = host_addr.port().max(1);
                let alternatives = (start..=u16::MAX)
                    .chain(1..start)
                    .map(|port| SocketAddr::new(preferred.ip(), port));
                let addr = std::iter::once(preferred)
                    .chain(alternatives)
                    .find(|addr| !self.peers.contains_key(addr))?;
                *slots -= 1;
                *entry.insert(addr)
            }
        };
        self.peers.insert(
            guest_addr,
            UdpListenerPeer {
                host_addr,
                proxy_socket,
                last_activity: Instant::now(),
            },
        );
        Some(guest_addr)
    }

    fn reply_addr(&mut self, guest_addr: &SocketAddr, timeout: Duration) -> Option<SocketAddr> {
        let peer = self.peers.get_mut(guest_addr)?;
        let now = Instant::now();
        if !peer.is_active(now, timeout) {
            self.guest_addr_by_host.remove(&peer.host_addr);
            self.peers.remove(guest_addr);
            return None;
        }
        peer.last_activity = now;
        Some(peer.host_addr)
    }

    fn retain_peers(&mut self, mut keep: impl FnMut(&SocketAddr, &UdpListenerPeer) -> bool) {
        self.peers.retain(|addr, peer| {
            let keep = keep(addr, peer);
            if !keep {
                self.guest_addr_by_host.remove(&peer.host_addr);
            }
            keep
        });
    }

    fn poll_listener(
        &mut self,
        cx: &mut Context<'_>,
        state: &mut ConsommeState,
        client: &mut impl Client,
        connections: &HashMap<UdpFlow, UdpConnection>,
        slots: &mut usize,
    ) {
        let mut eth = EthernetFrame::new_unchecked(&mut state.buffer);
        while let Some(socket) = self.socket_state.socket.as_mut() {
            if client.rx_mtu() == 0 {
                break;
            }

            let header_offset = match self.host_addr.ip() {
                IpAddr::V4(_) => IPV4_HEADER_LEN + UDP_HEADER_LEN,
                IpAddr::V6(_) => IPV6_HEADER_LEN + UDP_HEADER_LEN,
            };
            match socket.poll_io(cx, InterestSlot::Read, PollEvents::IN, |socket| {
                socket
                    .get()
                    .recv_from(&mut eth.payload_mut()[header_offset..])
            }) {
                Poll::Ready(Ok((n, other_addr))) => {
                    // Check if this connection originated from the same guest in order to adjust
                    // the port in the crafted packet to match the guest value.
                    let mut guest_peer = other_addr;
                    let mut proxy_socket = None;
                    if state.params.is_local_address(&other_addr) {
                        for (flow, connection) in connections {
                            let guest_addr = flow.guest_addr();
                            if guest_addr.is_ipv4() == other_addr.is_ipv4()
                                && other_addr.port() == connection.host_port
                                && let Some(socket) = &connection.socket_state.socket
                            {
                                guest_peer.set_port(guest_addr.port());
                                proxy_socket = Some(Arc::downgrade(socket.get()));
                                break;
                            }
                        }
                    }
                    let Some(ft) = ConsommeState::translate_remote_address(
                        &state.params,
                        &mut state.local_addr_map,
                        &guest_peer,
                        self.guest_port,
                    ) else {
                        continue;
                    };
                    let Some(guest_peer) =
                        self.record_peer(ft.src, other_addr, proxy_socket, slots)
                    else {
                        self.rx_dropped_no_peer.increment();
                        continue;
                    };
                    tracing::trace!(
                        ?other_addr,
                        guest_port = self.guest_port,
                        "Received UDP packet on listener"
                    );
                    let (packet_len, checksum_state) = build_udp_packet(
                        &mut eth,
                        guest_peer.ip().into(),
                        ft.dst.ip().into(),
                        guest_peer.port(),
                        ft.dst.port(),
                        n,
                        state.params.gateway_mac,
                        state.params.client_mac,
                        client.rx_checksum_supported(),
                    );
                    client.recv(&eth.as_ref()[..packet_len], &checksum_state);
                    self.socket_state.stats.rx_packets.increment();
                }
                Poll::Ready(Err(err)) => {
                    tracelimit::error_ratelimited!(
                        error = &err as &dyn std::error::Error,
                        host_addr = %self.host_addr,
                        guest_port = self.guest_port,
                        "udp listener recv error"
                    );
                    break;
                }
                Poll::Pending => break,
            }
        }
    }
}

impl<T: Client> Access<'_, T> {
    pub(crate) fn poll_udp(&mut self, cx: &mut Context<'_>) {
        let timeout = self.inner.udp.timeout;
        let now = Instant::now();

        self.inner.udp.connections.retain(|flow, conn| {
            // Check if connection has timed out
            if now.duration_since(conn.last_activity) > timeout {
                tracing::debug!(
                    guest = %flow,
                    "UDP connection timed out"
                );
                return false;
            }

            conn.poll_conn(cx, flow, &mut self.inner.state, self.client)
        });

        let mut slots = self.inner.udp.reclaim_peer_slots(now);
        for listener in self.inner.udp.listeners.values_mut() {
            listener.poll_listener(
                cx,
                &mut self.inner.state,
                self.client,
                &self.inner.udp.connections,
                &mut slots,
            );
        }

        while let Poll::Ready(Some(response)) = self.inner.dns.poll_udp_response(cx) {
            if let Err(e) = self.send_dns_response(&response) {
                tracelimit::error_ratelimited!(error = ?e, "Failed to send DNS response");
            }
        }
    }

    pub(crate) fn refresh_udp_driver(&mut self) {
        self.inner.udp.connections.retain(|dst_addr, conn| {
            let socket = conn.socket_state.socket.take().unwrap().into_inner();
            match PolledSocket::new(self.client.driver(), socket) {
                Ok(socket) => {
                    conn.socket_state.socket = Some(socket);
                    true
                }
                Err(err) => {
                    tracing::warn!(
                        error = &err as &dyn std::error::Error,
                        guest = %dst_addr,
                        "failed to update driver for udp connection"
                    );
                    false
                }
            }
        });
        self.inner.udp.listeners.retain(|key, listener| {
            let socket = listener.socket_state.socket.take().unwrap().into_inner();
            match PolledSocket::new(self.client.driver(), socket) {
                Ok(socket) => {
                    listener.socket_state.socket = Some(socket);
                    true
                }
                Err(err) => {
                    tracing::warn!(
                        guest_port = key.guest_port,
                        family = %key.family,
                        error = &err as &dyn std::error::Error,
                        "failed to update driver for udp listener"
                    );
                    false
                }
            }
        });
        self.inner.udp.prune_unbound_flows();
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

        // A listener reply goes to the socket that sent the request, even if its port
        // differs from the one presented to the guest. Only new flows need translation.
        let src_key = PortForwardKey::from_socket_addr(guest_addr, guest_addr.port());
        if let Some(listener) = self.inner.udp.listeners.get_mut(&src_key)
            && let Some(peer) = listener.reply_addr(&dst_sock_addr, self.inner.udp.timeout)
        {
            return listener
                .socket_state
                .send_to(udp_packet.payload(), &peer, checksum.gso);
        }

        let mut host_dst = self.inner.state.resolve_destination(&dst_sock_addr);
        let flow = if self.inner.state.params.is_local_address(&host_dst)
            && let Some((&key, listener)) = self.inner.udp.listener_for_destination(host_dst)
        {
            host_dst.set_port(listener.host_addr.port());
            UdpFlow::Forwarded {
                guest: FourTuple {
                    src: guest_addr,
                    dst: dst_sock_addr,
                },
                host_dst,
                listener: key,
            }
        } else {
            UdpFlow::Outbound(guest_addr)
        };

        let conn = self.get_or_insert(flow, Some(frame.src_addr))?;
        let result = conn
            .socket_state
            .send_to(udp_packet.payload(), &host_dst, checksum.gso);
        if result.is_ok() {
            conn.last_activity = Instant::now();
        }
        result
    }

    fn get_or_insert(
        &mut self,
        flow: UdpFlow,
        guest_mac: Option<EthernetAddress>,
    ) -> Result<&mut UdpConnection, DropReason> {
        self.inner.udp.check_flow_limit(&flow)?;
        let entry = self.inner.udp.connections.entry(flow);
        match entry {
            hash_map::Entry::Occupied(conn) => Ok(conn.into_mut()),
            hash_map::Entry::Vacant(e) => {
                let bind_addr: SocketAddr = match flow.guest_addr() {
                    SocketAddr::V4(_) => {
                        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                    }
                    SocketAddr::V6(_) => {
                        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
                    }
                };

                let socket = UdpSocket::bind(bind_addr).map_err(DropReason::Io)?;
                let socket =
                    PolledSocket::new(self.client.driver(), socket).map_err(DropReason::Io)?;
                let host_port = socket.get().local_addr().map_err(DropReason::Io)?.port();
                let conn = UdpConnection {
                    socket_state: UdpSocketState::new(socket),
                    host_port,
                    guest_mac: guest_mac.unwrap_or(self.inner.state.params.client_mac),
                    recycle: false,
                    last_activity: Instant::now(),
                };
                Ok(e.insert(conn))
            }
        }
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
        if self.inner.udp.listeners.contains_key(&key) {
            return Err(BindError::PortAlreadyBound(guest_port));
        }
        self.inner.udp.listeners.insert(
            key,
            UdpListener {
                socket_state: UdpSocketState::new(socket),
                host_addr,
                guest_port,
                peers: HashMap::new(),
                guest_addr_by_host: HashMap::new(),
                rx_dropped_no_peer: Counter::default(),
            },
        );
        Ok(())
    }

    /// Unbinds from the specified guest port and IP family.
    pub fn unbind_udp_port(&mut self, family: IpVersion, port: u16) -> Result<(), BindError> {
        let key = PortForwardKey::new(family, port);
        self.inner
            .udp
            .listeners
            .remove(&key)
            .ok_or(BindError::PortNotBound)?;
        self.inner.udp.prune_unbound_flows();
        Ok(())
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
        self.inner.udp.connections.len()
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
    use smoltcp::wire::Ipv4Address;
    use smoltcp::wire::Ipv4Packet;
    use smoltcp::wire::Ipv6Packet;
    use std::collections::VecDeque;
    use std::io::ErrorKind;
    use std::net::Ipv6Addr;
    use std::net::SocketAddrV6;
    use std::sync::Arc;

    /// Mock test client that captures received packets
    struct TestClient {
        driver: Arc<DefaultDriver>,
        received_packets: VecDeque<Vec<u8>>,
        rx_mtu: usize,
        rx_checksum: bool,
        received_checksums: Vec<ChecksumState>,
    }

    impl TestClient {
        fn new(driver: Arc<DefaultDriver>) -> Self {
            Self {
                driver,
                received_packets: VecDeque::new(),
                rx_mtu: 1514, // Standard Ethernet MTU
                rx_checksum: false,
                received_checksums: Vec::new(),
            }
        }
    }

    impl Client for TestClient {
        fn driver(&self) -> &dyn pal_async::driver::Driver {
            &*self.driver
        }

        fn recv(&mut self, data: &[u8], checksum: &ChecksumState) {
            self.received_packets.push_back(data.to_vec());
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

    async fn recv_guest_udp(
        driver: &DefaultDriver,
        access: &mut Access<'_, TestClient>,
    ) -> (SocketAddrV4, SocketAddrV4, Vec<u8>) {
        let receive = std::future::poll_fn(|cx| {
            access.poll(cx);
            access
                .client
                .received_packets
                .pop_front()
                .map_or(Poll::Pending, Poll::Ready)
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
                    let packets = &client.received_packets;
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
        for conn in access.inner.udp.connections.values_mut() {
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
        let mut access = consomme.access(&mut client);
        access
            .bind_udp_port(socket, guest_port)
            .expect("bind should succeed");

        assert!(
            access
                .inner
                .udp
                .listeners
                .contains_key(&PortForwardKey::new(IpVersion::Ipv4, guest_port)),
            "listener should be registered"
        );

        // Send a UDP packet to the listener from another socket.
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"hello", host_addr).unwrap();

        let (_, destination, _) = recv_guest_udp(&driver, &mut access).await;
        assert_eq!(destination.port(), guest_port);
    }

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

        // A reply to this client must not follow the guest-port mapping back to the listener itself.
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

        // Unrelated outbound traffic must use a routable connection socket.
        let dst = SocketAddrV4::new(*peer.ip(), unrelated.local_addr().unwrap().port());
        send_guest_udp(&mut access, service, dst, b"outbound");
        let (received, src) = recv_udp(&driver, unrelated).await;
        assert_eq!(received, b"outbound");
        assert_ne!(src.port(), published.port());
    }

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
            let (_, service) = loopback_socket();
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

            access
                .unbind_udp_port(IpVersion::Ipv4, service.port())
                .unwrap();
            assert_eq!(access.udp_connection_count(), 0);
        }
    }

    #[pal_async::async_test]
    async fn test_udp_listener_peers_expire_when_idle(driver: DefaultDriver) {
        let mut params = ConsommeParams::new().unwrap();
        params.flow_limits.udp = Some(1);
        let timeout = params.udp_timeout;
        let mut consomme = Consomme::new(params);
        let mut client = TestClient::new(Arc::new(driver));
        let mut access = consomme.access(&mut client);
        let [first, second] = [7779, 7780].map(|port| {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            access.bind_udp_port(socket.into(), port).unwrap();
            PortForwardKey::new(IpVersion::Ipv4, port)
        });
        let udp = &mut access.inner.udp;
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let mut admit = |key, now| {
            let mut slots = udp.reclaim_peer_slots(now);
            udp.listeners
                .get_mut(&key)
                .unwrap()
                .record_peer(peer, peer, None, &mut slots)
        };
        let now = Instant::now();
        assert_eq!(admit(first, now), Some(peer));
        assert_eq!(admit(second, now), None);
        assert_eq!(admit(first, now), Some(peer));
        assert_eq!(
            admit(second, Instant::now() + timeout + Duration::from_secs(1)),
            Some(peer)
        );

        let listener = udp.listeners.get_mut(&second).unwrap();
        listener.peers.get_mut(&peer).unwrap().last_activity =
            now - timeout - Duration::from_secs(1);
        assert!(listener.reply_addr(&peer, timeout).is_none());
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
                .listeners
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
        let mut access = consomme.access(&mut client);
        access
            .bind_udp_port(socket, guest_port)
            .expect("bind should succeed");

        // Send a UDP packet from loopback to the listener.
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"hello", host_addr).unwrap();

        let (peer, destination, _) = recv_guest_udp(&driver, &mut access).await;
        assert_eq!(*destination.ip(), client_ip);
        assert!(!peer.ip().is_loopback());
        assert_ne!(*peer.ip(), client_ip);

        let alias = SocketAddr::V4(peer);
        let key = PortForwardKey::new(IpVersion::Ipv4, guest_port);
        let mut slots = access.inner.udp.reclaim_peer_slots(Instant::now());
        let listener = access.inner.udp.listeners.get_mut(&key).unwrap();
        assert!(listener.peers.contains_key(&alias));
        let direct_peer = SocketAddr::from(([192, 0, 2, 1], peer.port()));
        listener
            .record_peer(direct_peer, direct_peer, None, &mut slots)
            .unwrap();

        access.get_mut().clear_local_addr_map();
        let peers = &access.inner.udp.listeners[&key].peers;
        assert!(
            !peers.contains_key(&alias),
            "route survived its address mapping"
        );
        assert!(peers.contains_key(&direct_peer));
    }

    #[pal_async::async_test]
    async fn test_udp_loopback_port_remap(driver: DefaultDriver) {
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
            access
                .inner
                .udp
                .connections
                .values_mut()
                .next()
                .unwrap()
                .recycle = true;
            access.poll_udp(&mut Context::from_waker(std::task::Waker::noop()));
            assert_eq!(access.udp_connection_count(), 0);
            assert!(
                !access.inner.udp.listeners[&key]
                    .peers
                    .contains_key(&peer.into()),
                "the listener must forget the retired proxy"
            );
        }
    }
}

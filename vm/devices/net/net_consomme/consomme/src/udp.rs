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
use crate::ConsommeParams;
use crate::ConsommeState;
use crate::DNS_PORT;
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
use crate::local_addr_map::LocalAddrMap;
use inspect::Inspect;
use inspect::InspectMut;
use inspect_counters::Counter;
use pal_async::driver::Driver;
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
use std::fmt;
use std::io;
use std::io::ErrorKind;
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

const MAX_PEERS_PER_LISTENER: usize = 256;

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
struct GuestAddr(SocketAddr);

impl fmt::Display for GuestAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
struct HostAddr(SocketAddr);

impl fmt::Display for HostAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

pub(crate) struct Udp {
    connections: HashMap<GuestAddr, UdpConnection>,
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

    pub(crate) fn on_local_addr_map_cleared(&mut self) {
        for listener in self.listeners.values_mut() {
            listener.peers.retain_unmapped();
        }
    }

    fn find_hairpin_listener(&self, host_dst: HostAddr) -> Option<PortForwardKey> {
        let matches_bind = |bind: HostAddr| {
            bind.0.is_ipv6() == host_dst.0.is_ipv6()
                && (bind.0.ip().is_unspecified() || bind.0.ip() == host_dst.0.ip())
        };
        // Match either the forwarded guest port or the bound host port.
        let by_guest_key = PortForwardKey::from_socket_addr(host_dst.0, host_dst.0.port());
        if let Some(listener) = self.listeners.get(&by_guest_key)
            && matches_bind(listener.host_addr)
        {
            return Some(by_guest_key);
        }
        self.listeners
            .iter()
            .find(|(_, listener)| {
                listener.host_addr.0.port() == host_dst.0.port() && matches_bind(listener.host_addr)
            })
            .map(|(key, _)| *key)
    }
}

impl InspectMut for Udp {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        let mut resp = req.respond();
        resp.field("max_connections", self.max_connections)
            .field("active_connections", self.connections.len());
        for (addr, conn) in &mut self.connections {
            resp.field_mut(&addr.to_string(), conn);
        }
        for (key, listener) in &self.listeners {
            resp.field(&format!("listener:{key}"), listener);
        }
    }
}

#[derive(Inspect, Default)]
struct Stats {
    tx_packets: Counter,
    tx_dropped: Counter,
    tx_errors: Counter,
    rx_packets: Counter,
}

#[derive(Inspect)]
struct UdpSocketIo {
    #[inspect(skip)]
    socket: Option<PolledSocket<UdpSocket>>,
    stats: Stats,
    gso_size: Option<u16>,
}

impl UdpSocketIo {
    fn new(socket: Option<PolledSocket<UdpSocket>>) -> Self {
        Self {
            socket,
            stats: Stats::default(),
            gso_size: None,
        }
    }

    fn refresh_driver(&mut self, driver: &dyn Driver) -> io::Result<()> {
        if let Some(socket) = self.socket.take() {
            self.socket = Some(PolledSocket::new(driver, socket.into_inner())?);
        }
        Ok(())
    }

    fn send_to(
        &mut self,
        payload: &[u8],
        dst: HostAddr,
        gso_size: Option<u16>,
    ) -> Result<(), DropReason> {
        let socket = self.socket.as_ref().unwrap().get();
        if self.gso_size != gso_size {
            platform::set_udp_gso_size(socket, gso_size.unwrap_or(0)).map_err(DropReason::Io)?;
            self.gso_size = gso_size;
        }
        match platform::send_to(socket, payload, &dst.0, gso_size) {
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

    fn poll_rx(
        &mut self,
        cx: &mut Context<'_>,
        is_ipv6: bool,
        state: &mut ConsommeState,
        client: &mut impl Client,
        mut translate: impl FnMut(
            HostAddr,
            &ConsommeParams,
            &mut LocalAddrMap,
        ) -> Option<(FourTuple, EthernetAddress)>,
    ) -> io::Result<bool> {
        let Some(socket) = self.socket.as_mut() else {
            return Ok(false);
        };

        let header_offset = if is_ipv6 {
            IPV6_HEADER_LEN + UDP_HEADER_LEN
        } else {
            IPV4_HEADER_LEN + UDP_HEADER_LEN
        };
        let gateway_mac = state.params.gateway_mac;
        let mut eth = EthernetFrame::new_unchecked(&mut state.buffer);
        let mut received_any = false;
        loop {
            // Receive UDP packets while there are receive buffers available. This
            // means we won't drop UDP packets at this level--instead, we only drop
            // UDP packets if the kernel socket's receive buffer fills up. If this
            // results in latency problems, then we could try sizing this buffer
            // more carefully.
            if client.rx_mtu() == 0 {
                return Ok(received_any);
            }

            let (n, src_addr) =
                match socket.poll_io(cx, InterestSlot::Read, PollEvents::IN, |socket| {
                    socket
                        .get()
                        .recv_from(&mut eth.payload_mut()[header_offset..])
                }) {
                    Poll::Ready(Ok(received)) => received,
                    Poll::Ready(Err(err)) if platform::is_transient_udp_recv_error(&err) => {
                        // Skip per-datagram errors so poll_io drains to
                        // Poll::Pending and re-arms the waker.
                        tracelimit::warn_ratelimited!(
                            error = &err as &dyn std::error::Error,
                            "transient udp recv error, continuing"
                        );
                        continue;
                    }
                    Poll::Ready(Err(err)) => return Err(err),
                    Poll::Pending => return Ok(received_any),
                };

            let Some((ft, dst_mac)) =
                translate(HostAddr(src_addr), &state.params, &mut state.local_addr_map)
            else {
                continue;
            };

            let (packet_len, checksum_state) = build_udp_packet(
                &mut eth,
                ft.src.ip().into(),
                ft.dst.ip().into(),
                ft.src.port(),
                ft.dst.port(),
                n,
                gateway_mac,
                dst_mac,
                client.rx_checksum_supported(),
            );
            client.recv(&eth.as_ref()[..packet_len], &checksum_state);
            self.stats.rx_packets.increment();
            received_any = true;
        }
    }
}

#[derive(InspectMut)]
struct UdpConnection {
    #[inspect(flatten)]
    io: UdpSocketIo,
    #[inspect(display)]
    guest_mac: EthernetAddress,
    #[inspect(mut)]
    recycle: bool,
    #[inspect(debug)]
    last_activity: Instant,
}

impl UdpConnection {
    fn new(socket: Option<PolledSocket<UdpSocket>>, guest_mac: EthernetAddress) -> Self {
        Self {
            io: UdpSocketIo::new(socket),
            guest_mac,
            recycle: false,
            last_activity: Instant::now(),
        }
    }

    fn send_to(
        &mut self,
        payload: &[u8],
        dst: HostAddr,
        gso_size: Option<u16>,
    ) -> Result<(), DropReason> {
        self.io.send_to(payload, dst, gso_size)?;
        self.last_activity = Instant::now();
        Ok(())
    }

    fn poll_conn(
        &mut self,
        cx: &mut Context<'_>,
        guest_addr: GuestAddr,
        now: Instant,
        timeout: Duration,
        state: &mut ConsommeState,
        client: &mut impl Client,
    ) -> bool {
        if self.recycle {
            return false;
        }
        if now.duration_since(self.last_activity) > timeout {
            tracing::debug!(guest = %guest_addr, "UDP connection timed out");
            return false;
        }
        let guest_mac = self.guest_mac;
        match self.io.poll_rx(
            cx,
            guest_addr.0.is_ipv6(),
            state,
            client,
            |src_addr, params, local_addr_map| {
                let ft = ConsommeState::translate_remote_address(
                    params,
                    local_addr_map,
                    &src_addr.0,
                    guest_addr.0.port(),
                )
                .unwrap_or(FourTuple {
                    src: src_addr.0,
                    dst: guest_addr.0,
                });
                Some((ft, guest_mac))
            },
        ) {
            Ok(received) => {
                if received {
                    self.last_activity = now;
                }
                true
            }
            Err(err) => {
                tracelimit::error_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    guest = %guest_addr,
                    "udp recv error"
                );
                false
            }
        }
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
enum ReplyPeer {
    Host(HostAddr),
    Hairpin {
        client: GuestAddr,
        client_mac: EthernetAddress,
        /// Source address to stamp on replies (the port the guest targeted).
        reply_src: GuestAddr,
    },
}

struct PeerEntry {
    peer: ReplyPeer,
    uses_virtual_ip: bool,
    last_activity: Instant,
}

impl PeerEntry {
    fn is_alive(&self, now: Instant, timeout: Duration) -> bool {
        now.duration_since(self.last_activity) <= timeout
    }
}

#[derive(Default)]
struct ReplyPeers {
    guest_addr_to_entry: HashMap<GuestAddr, PeerEntry>,
    peer_to_guest_addr: HashMap<ReplyPeer, GuestAddr>,
}

impl Inspect for ReplyPeers {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.respond().field("count", self.guest_addr_to_entry.len());
    }
}

impl ReplyPeers {
    fn guest_addr_for(
        &mut self,
        peer: ReplyPeer,
        now: Instant,
        timeout: Duration,
    ) -> Option<GuestAddr> {
        let guest_addr = *self.peer_to_guest_addr.get(&peer)?;
        if self
            .guest_addr_to_entry
            .get(&guest_addr)
            .is_some_and(|entry| entry.is_alive(now, timeout))
        {
            self.guest_addr_to_entry
                .get_mut(&guest_addr)
                .unwrap()
                .last_activity = now;
            Some(guest_addr)
        } else {
            self.remove_guest_addr(guest_addr);
            None
        }
    }

    fn peer_for(
        &mut self,
        guest_addr: GuestAddr,
        now: Instant,
        timeout: Duration,
    ) -> Option<ReplyPeer> {
        if self
            .guest_addr_to_entry
            .get(&guest_addr)
            .is_some_and(|entry| entry.is_alive(now, timeout))
        {
            let entry = self.guest_addr_to_entry.get_mut(&guest_addr).unwrap();
            entry.last_activity = now;
            Some(entry.peer)
        } else {
            self.remove_guest_addr(guest_addr);
            None
        }
    }

    fn assign(
        &mut self,
        preferred: GuestAddr,
        peer: ReplyPeer,
        uses_virtual_ip: bool,
        now: Instant,
        timeout: Duration,
    ) -> GuestAddr {
        if let Some(existing) = self.guest_addr_for(peer, now, timeout) {
            return existing;
        }
        if self.guest_addr_to_entry.len() >= MAX_PEERS_PER_LISTENER {
            self.expire(now, timeout);
        }
        if self.guest_addr_to_entry.len() >= MAX_PEERS_PER_LISTENER {
            if let Some(oldest) = self
                .guest_addr_to_entry
                .iter()
                .min_by_key(|(_, entry)| entry.last_activity)
                .map(|(guest_addr, _)| *guest_addr)
            {
                self.remove_guest_addr(oldest);
            }
        }
        // Pick a free port on the same IP if another live peer already owns preferred.
        let start = preferred.0.port().max(1);
        let assigned = std::iter::once(preferred)
            .chain(
                (start..=u16::MAX)
                    .chain(1..start)
                    .map(|port| GuestAddr(SocketAddr::new(preferred.0.ip(), port))),
            )
            .find(|addr| {
                self.guest_addr_to_entry
                    .get(addr)
                    .is_none_or(|entry| !entry.is_alive(now, timeout))
            })
            .unwrap_or(preferred);
        self.remove_guest_addr(assigned);
        self.peer_to_guest_addr.insert(peer, assigned);
        self.guest_addr_to_entry.insert(
            assigned,
            PeerEntry {
                peer,
                uses_virtual_ip,
                last_activity: now,
            },
        );
        assigned
    }

    fn remove_guest_addr(&mut self, guest_addr: GuestAddr) {
        if let Some(entry) = self.guest_addr_to_entry.remove(&guest_addr) {
            self.peer_to_guest_addr.remove(&entry.peer);
        }
    }

    fn expire(&mut self, now: Instant, timeout: Duration) {
        self.guest_addr_to_entry
            .retain(|_, entry| entry.is_alive(now, timeout));
        self.peer_to_guest_addr
            .retain(|_, guest_addr| self.guest_addr_to_entry.contains_key(guest_addr));
    }

    fn retain_unmapped(&mut self) {
        self.guest_addr_to_entry
            .retain(|_, entry| !entry.uses_virtual_ip);
        self.peer_to_guest_addr
            .retain(|_, guest_addr| self.guest_addr_to_entry.contains_key(guest_addr));
    }
}

#[derive(Inspect)]
struct UdpListener {
    #[inspect(flatten)]
    io: UdpSocketIo,
    #[inspect(display)]
    host_addr: HostAddr,
    guest_port: u16,
    peers: ReplyPeers,
}

impl UdpListener {
    fn new(socket: Option<PolledSocket<UdpSocket>>, host_addr: HostAddr, guest_port: u16) -> Self {
        Self {
            io: UdpSocketIo::new(socket),
            host_addr,
            guest_port,
            peers: ReplyPeers::default(),
        }
    }

    fn poll_listener(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        timeout: Duration,
        state: &mut ConsommeState,
        client: &mut impl Client,
    ) {
        self.peers.expire(now, timeout);
        let guest_port = self.guest_port;
        let peers = &mut self.peers;
        if let Err(err) = self.io.poll_rx(
            cx,
            self.host_addr.0.is_ipv6(),
            state,
            client,
            |src_addr, params, local_addr_map| {
                let mut ft = ConsommeState::translate_remote_address(
                    params,
                    local_addr_map,
                    &src_addr.0,
                    guest_port,
                )?;
                let uses_virtual_ip = ft.src.ip() != src_addr.0.ip();
                ft.src = peers
                    .assign(
                        GuestAddr(ft.src),
                        ReplyPeer::Host(src_addr),
                        uses_virtual_ip,
                        now,
                        timeout,
                    )
                    .0;
                Some((ft, params.client_mac))
            },
        ) {
            tracelimit::error_ratelimited!(
                error = &err as &dyn std::error::Error,
                host_addr = %self.host_addr,
                guest_port = self.guest_port,
                "udp listener recv error"
            );
        }
    }

    fn hairpin_rx(
        &mut self,
        guest_src: GuestAddr,
        client_mac: EthernetAddress,
        host_dst: HostAddr,
        now: Instant,
        timeout: Duration,
        params: &ConsommeParams,
        local_addr_map: &mut LocalAddrMap,
    ) -> Option<FourTuple> {
        let sender_host = SocketAddr::new(host_dst.0.ip(), guest_src.0.port());
        let mut ft = ConsommeState::translate_remote_address(
            params,
            local_addr_map,
            &sender_host,
            self.guest_port,
        )?;
        let reply_src = GuestAddr(SocketAddr::new(ft.src.ip(), host_dst.0.port()));
        let uses_virtual_ip = ft.src.ip() != host_dst.0.ip();
        ft.src = self
            .peers
            .assign(
                GuestAddr(ft.src),
                ReplyPeer::Hairpin {
                    client: guest_src,
                    client_mac,
                    reply_src,
                },
                uses_virtual_ip,
                now,
                timeout,
            )
            .0;
        Some(ft)
    }
}

fn refresh_drivers<K: fmt::Debug, V>(
    endpoints: &mut HashMap<K, V>,
    driver: &dyn Driver,
    mut refresh: impl FnMut(&mut V, &dyn Driver) -> io::Result<()>,
) {
    endpoints.retain(|key, endpoint| match refresh(endpoint, driver) {
        Ok(()) => true,
        Err(err) => {
            tracing::warn!(
                error = &err as &dyn std::error::Error,
                endpoint = ?key,
                "failed to update driver for udp endpoint"
            );
            false
        }
    });
}

impl<T: Client> Access<'_, T> {
    pub(crate) fn poll_udp(&mut self, cx: &mut Context<'_>) {
        let udp = &mut self.inner.udp;
        let timeout = udp.timeout;
        let now = Instant::now();

        udp.connections.retain(|guest_addr, conn| {
            conn.poll_conn(
                cx,
                *guest_addr,
                now,
                timeout,
                &mut self.inner.state,
                self.client,
            )
        });
        for listener in udp.listeners.values_mut() {
            listener.poll_listener(cx, now, timeout, &mut self.inner.state, self.client);
        }

        while let Poll::Ready(Some(response)) = self.inner.dns.poll_udp_response(cx) {
            if let Err(e) = self.send_dns_response(&response) {
                tracelimit::error_ratelimited!(error = ?e, "Failed to send DNS response");
            }
        }
    }

    pub(crate) fn refresh_udp_driver(&mut self) {
        let driver = self.client.driver();
        refresh_drivers(&mut self.inner.udp.connections, driver, |c, d| {
            c.io.refresh_driver(d)
        });
        refresh_drivers(&mut self.inner.udp.listeners, driver, |l, d| {
            l.io.refresh_driver(d)
        });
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
        let now = Instant::now();
        let timeout = self.inner.udp.timeout;

        // Check replies from a forwarded port first so a host peer whose source
        // port equals the guest port doesn't hairpin.
        let src_key = PortForwardKey::from_socket_addr(guest_src.0, guest_src.0.port());
        if let Some(listener) = self.inner.udp.listeners.get_mut(&src_key)
            && let Some(peer) = listener.peers.peer_for(guest_dst, now, timeout)
        {
            return match peer {
                ReplyPeer::Host(host_dst) => {
                    listener
                        .io
                        .send_to(udp_packet.payload(), host_dst, checksum.gso)
                }
                ReplyPeer::Hairpin {
                    client,
                    client_mac,
                    reply_src,
                } => self.deliver_guest_udp(
                    FourTuple {
                        src: reply_src.0,
                        dst: client.0,
                    },
                    client_mac,
                    udp_packet.payload(),
                    checksum.gso,
                ),
            };
        }

        let host_dst = HostAddr(self.inner.state.resolve_destination(&guest_dst.0));
        if self.inner.state.params.is_local_address(&host_dst.0)
            && let Some(key) = self.inner.udp.find_hairpin_listener(host_dst)
        {
            let listener = self
                .inner
                .udp
                .listeners
                .get_mut(&key)
                .expect("matched listener exists");
            let Some(ft) = listener.hairpin_rx(
                guest_src,
                frame.src_addr,
                host_dst,
                now,
                timeout,
                &self.inner.state.params,
                &mut self.inner.state.local_addr_map,
            ) else {
                return Ok(());
            };
            let dst_mac = self.inner.state.params.client_mac;
            return self.deliver_guest_udp(ft, dst_mac, udp_packet.payload(), checksum.gso);
        }

        let conn = self.get_or_insert(guest_src, Some(frame.src_addr))?;
        conn.send_to(udp_packet.payload(), host_dst, checksum.gso)
    }

    fn deliver_guest_udp(
        &mut self,
        ft: FourTuple,
        dst_mac: EthernetAddress,
        payload: &[u8],
        gso_size: Option<u16>,
    ) -> Result<(), DropReason> {
        let ip_header_len = if ft.src.is_ipv6() {
            IPV6_HEADER_LEN
        } else {
            IPV4_HEADER_LEN
        };
        let payload_offset = ETHERNET_HEADER_LEN + ip_header_len + UDP_HEADER_LEN;
        let gateway_mac = self.inner.state.params.gateway_mac;
        let rx_checksum = self.client.rx_checksum_supported();

        let segment_len = gso_size
            .filter(|&size| size > 0)
            .map_or(payload.len().max(1), usize::from);
        let mut offset = 0;
        loop {
            let end = (offset + segment_len).min(payload.len());
            let segment = &payload[offset..end];
            let required_size = payload_offset + segment.len();
            let rx_mtu = self.client.rx_mtu();
            if rx_mtu == 0
                || required_size > rx_mtu
                || required_size > self.inner.state.buffer.len()
            {
                return Err(DropReason::SendBufferFull);
            }

            let buffer = &mut self.inner.state.buffer;
            buffer[payload_offset..required_size].copy_from_slice(segment);
            let mut eth = EthernetFrame::new_unchecked(&mut buffer[..]);
            let (frame_len, checksum_state) = build_udp_packet(
                &mut eth,
                ft.src.ip().into(),
                ft.dst.ip().into(),
                ft.src.port(),
                ft.dst.port(),
                segment.len(),
                gateway_mac,
                dst_mac,
                rx_checksum,
            );
            self.client.recv(&buffer[..frame_len], &checksum_state);

            offset = end;
            if offset >= payload.len() {
                return Ok(());
            }
        }
    }

    fn get_or_insert(
        &mut self,
        guest_addr: GuestAddr,
        guest_mac: Option<EthernetAddress>,
    ) -> Result<&mut UdpConnection, DropReason> {
        if !self.inner.udp.connections.contains_key(&guest_addr) {
            let udp = &self.inner.udp;
            if let Some(max_connections) =
                crate::limits::reached(udp.max_connections, udp.connections.len())
            {
                return Err(crate::limits::reject(
                    FlowProtocol::Udp,
                    max_connections,
                    &guest_addr,
                ));
            }

            let bind_addr: SocketAddr = match guest_addr.0 {
                SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                SocketAddr::V6(_) => {
                    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
                }
            };

            let socket = UdpSocket::bind(bind_addr).map_err(DropReason::Io)?;
            if let Err(err) = platform::disable_udp_connreset(&socket) {
                tracelimit::warn_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    guest = %guest_addr,
                    "failed to disable UDP CONNRESET on outbound socket"
                );
            }
            let socket = PolledSocket::new(self.client.driver(), socket).map_err(DropReason::Io)?;
            let mac = guest_mac.unwrap_or(self.inner.state.params.client_mac);
            self.inner
                .udp
                .connections
                .insert(guest_addr, UdpConnection::new(Some(socket), mac));
        }
        Ok(self.inner.udp.connections.get_mut(&guest_addr).unwrap())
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
        if let Err(err) = platform::disable_udp_connreset(&socket) {
            tracelimit::warn_ratelimited!(
                error = &err as &dyn std::error::Error,
                guest_port,
                "failed to disable UDP CONNRESET on forwarded socket"
            );
        }
        let socket = PolledSocket::new(self.client.driver(), socket).map_err(BindError::Io)?;
        let host_addr = socket.get().local_addr().map_err(BindError::Io)?;
        let key = PortForwardKey::from_socket_addr(host_addr, guest_port);
        if self.inner.udp.listeners.contains_key(&key) {
            return Err(BindError::PortAlreadyBound(guest_port));
        }
        self.inner.udp.listeners.insert(
            key,
            UdpListener::new(Some(socket), HostAddr(host_addr), guest_port),
        );
        Ok(())
    }

    /// Unbinds from the specified guest port and IP family.
    pub fn unbind_udp_port(&mut self, family: IpVersion, port: u16) -> Result<(), BindError> {
        if self
            .inner
            .udp
            .listeners
            .remove(&PortForwardKey::new(family, port))
            .is_some()
        {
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

#[cfg(test)]
mod tests;

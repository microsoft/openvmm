// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! UDP traffic handling, gateway services, and port forwarding.
//!
//! [`Udp`] manages two independent socket tables:
//! * `connections` ([`UdpConnection`]): guest-initiated outbound traffic on
//!   ephemeral host UDP sockets (idle-expired after `udp_timeout`, bounded by
//!   `flow_limits.udp`).
//! * `listeners` ([`UdpListener`]): host-bound forwarded ports (`H -> G`) with
//!   a bounded [`ReplyPeers`] table so guest replies leave from `H` and
//!   same-guest traffic targeting `G` or `H` hairpins directly in-memory.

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

/// Maximum number of active reply peers remembered per forwarded listener.
const MAX_PEERS_PER_LISTENER: usize = 256;

pub(crate) struct Udp {
    connections: HashMap<SocketAddr, UdpConnection>,
    listeners: HashMap<PortForwardKey, UdpListener>,
    timeout: Duration,
    /// The limit on the number of active guest-initiated outbound UDP sockets.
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

    /// Drops mappings derived from the local address map across all forwarded
    /// listeners.
    pub(crate) fn on_local_addr_map_cleared(&mut self) {
        for listener in self.listeners.values_mut() {
            listener.peers.retain_unmapped();
        }
    }

    /// Finds a forwarded listener matching a local destination address (either
    /// its guest port `G` or its bound host port `H`).
    fn find_hairpin_listener(&self, host_dst: SocketAddr) -> Option<PortForwardKey> {
        let matches_bind = |bind: SocketAddr| {
            bind.is_ipv6() == host_dst.is_ipv6()
                && (bind.ip().is_unspecified() || bind.ip() == host_dst.ip())
        };
        let by_guest_key = PortForwardKey::from_socket_addr(host_dst, host_dst.port());
        if let Some(listener) = self.listeners.get(&by_guest_key)
            && matches_bind(listener.host_addr)
        {
            return Some(by_guest_key);
        }
        self.listeners
            .iter()
            .find(|(_, listener)| {
                listener.host_addr.port() == host_dst.port() && matches_bind(listener.host_addr)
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

/// Shared host UDP socket I/O state (polled socket, GSO, and packet counters).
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
        dst: SocketAddr,
        gso_size: Option<u16>,
    ) -> Result<(), DropReason> {
        let socket = self.socket.as_ref().unwrap().get();
        if self.gso_size != gso_size {
            platform::set_udp_gso_size(socket, gso_size.unwrap_or(0)).map_err(DropReason::Io)?;
            self.gso_size = gso_size;
        }
        match platform::send_to(socket, payload, &dst, gso_size) {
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

    /// Drains datagrams from the host socket into the guest. Returns
    /// `Ok(received_any)` when drained to `Poll::Pending` (or when guest RX
    /// buffers are exhausted). Transient per-datagram errors are skipped so
    /// `poll_io` re-arms the socket waker.
    fn poll_rx(
        &mut self,
        cx: &mut Context<'_>,
        is_ipv6: bool,
        state: &mut ConsommeState,
        client: &mut impl Client,
        mut translate: impl FnMut(
            SocketAddr,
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
                        tracelimit::warn_ratelimited!(
                            error = &err as &dyn std::error::Error,
                            "transient udp recv error, continuing"
                        );
                        continue;
                    }
                    Poll::Ready(Err(err)) => return Err(err),
                    Poll::Pending => return Ok(received_any),
                };

            let Some((ft, dst_mac)) = translate(src_addr, &state.params, &mut state.local_addr_map)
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

/// Guest-initiated outbound UDP connection on an ephemeral host socket.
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
        dst: SocketAddr,
        gso_size: Option<u16>,
    ) -> Result<(), DropReason> {
        self.io.send_to(payload, dst, gso_size)?;
        self.last_activity = Instant::now();
        Ok(())
    }

    fn poll_conn(
        &mut self,
        cx: &mut Context<'_>,
        guest_addr: SocketAddr,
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
            guest_addr.is_ipv6(),
            state,
            client,
            |src_addr, params, local_addr_map| {
                let ft = ConsommeState::translate_remote_address(
                    params,
                    local_addr_map,
                    &src_addr,
                    guest_addr.port(),
                )
                .unwrap_or(FourTuple {
                    src: src_addr,
                    dst: guest_addr,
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

/// Identifies a unique sender talking to a forwarded UDP listener.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
enum PeerKey {
    /// An external or local host UDP socket.
    Host(SocketAddr),
    /// A same-guest socket sending to `reply_src` (`G` or `H`).
    Hairpin {
        client: SocketAddr,
        reply_src: SocketAddr,
    },
}

/// How a guest reply to a recorded peer should be delivered.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum ReplyTarget {
    /// Transmit out the forwarded host UDP socket to this host peer.
    Host(SocketAddr),
    /// Deliver directly back into the guest without a host socket round-trip.
    Hairpin {
        client: SocketAddr,
        client_mac: EthernetAddress,
        reply_src: SocketAddr,
    },
}

struct PeerEntry {
    key: PeerKey,
    target: ReplyTarget,
    /// `true` if this entry holds a virtual subnet IP allocated by
    /// `LocalAddrMap` and must be dropped on `clear_local_addr_map`.
    uses_virtual_ip: bool,
    last_activity: Instant,
}

impl PeerEntry {
    fn is_alive(&self, now: Instant, timeout: Duration) -> bool {
        now.duration_since(self.last_activity) <= timeout
    }
}

/// Bounded, idle-expiring bidirectional table mapping guest-visible peer
/// addresses to the host or hairpinned guest senders talking to a listener.
#[derive(Default)]
struct ReplyPeers {
    by_guest: HashMap<SocketAddr, PeerEntry>,
    by_peer: HashMap<PeerKey, SocketAddr>,
}

impl Inspect for ReplyPeers {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.respond().field("count", self.by_guest.len());
    }
}

impl ReplyPeers {
    fn guest_for(&mut self, key: PeerKey, now: Instant, timeout: Duration) -> Option<SocketAddr> {
        let guest = *self.by_peer.get(&key)?;
        if self
            .by_guest
            .get(&guest)
            .is_some_and(|entry| entry.is_alive(now, timeout))
        {
            self.by_guest.get_mut(&guest).unwrap().last_activity = now;
            Some(guest)
        } else {
            self.remove_guest(guest);
            None
        }
    }

    fn target_for(
        &mut self,
        guest: SocketAddr,
        now: Instant,
        timeout: Duration,
    ) -> Option<ReplyTarget> {
        if self
            .by_guest
            .get(&guest)
            .is_some_and(|entry| entry.is_alive(now, timeout))
        {
            let entry = self.by_guest.get_mut(&guest).unwrap();
            entry.last_activity = now;
            Some(entry.target)
        } else {
            self.remove_guest(guest);
            None
        }
    }

    /// Returns the guest-visible address assigned to `key`, inserting a new
    /// entry if needed. Prefers `preferred`, but picks an unused port on the
    /// same IP when another live sender already owns `preferred` so concurrent
    /// senders can each receive their own replies.
    fn assign(
        &mut self,
        preferred: SocketAddr,
        key: PeerKey,
        target: ReplyTarget,
        uses_virtual_ip: bool,
        now: Instant,
        timeout: Duration,
    ) -> SocketAddr {
        if let Some(existing) = self.guest_for(key, now, timeout) {
            return existing;
        }
        if self.by_guest.len() >= MAX_PEERS_PER_LISTENER {
            self.expire(now, timeout);
        }
        if self.by_guest.len() >= MAX_PEERS_PER_LISTENER {
            if let Some(oldest) = self
                .by_guest
                .iter()
                .min_by_key(|(_, entry)| entry.last_activity)
                .map(|(guest, _)| *guest)
            {
                self.remove_guest(oldest);
            }
        }
        let start = preferred.port().max(1);
        let assigned = std::iter::once(preferred)
            .chain(
                (start..=u16::MAX)
                    .chain(1..start)
                    .map(|port| SocketAddr::new(preferred.ip(), port)),
            )
            .find(|addr| {
                self.by_guest
                    .get(addr)
                    .is_none_or(|entry| !entry.is_alive(now, timeout))
            })
            .unwrap_or(preferred);
        self.remove_guest(assigned);
        self.by_peer.insert(key, assigned);
        self.by_guest.insert(
            assigned,
            PeerEntry {
                key,
                target,
                uses_virtual_ip,
                last_activity: now,
            },
        );
        assigned
    }

    fn remove_guest(&mut self, guest: SocketAddr) {
        if let Some(entry) = self.by_guest.remove(&guest) {
            self.by_peer.remove(&entry.key);
        }
    }

    fn expire(&mut self, now: Instant, timeout: Duration) {
        self.by_guest
            .retain(|_, entry| entry.is_alive(now, timeout));
        self.by_peer
            .retain(|_, guest| self.by_guest.contains_key(guest));
    }

    fn retain_unmapped(&mut self) {
        self.by_guest.retain(|_, entry| !entry.uses_virtual_ip);
        self.by_peer
            .retain(|_, guest| self.by_guest.contains_key(guest));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_guest.len()
    }
}

/// Host-bound UDP port forwarding inbound datagrams to a guest port.
#[derive(Inspect)]
struct UdpListener {
    #[inspect(flatten)]
    io: UdpSocketIo,
    #[inspect(display)]
    host_addr: SocketAddr,
    guest_port: u16,
    peers: ReplyPeers,
}

impl UdpListener {
    fn new(
        socket: Option<PolledSocket<UdpSocket>>,
        host_addr: SocketAddr,
        guest_port: u16,
    ) -> Self {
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
            self.host_addr.is_ipv6(),
            state,
            client,
            |src_addr, params, local_addr_map| {
                let mut ft = ConsommeState::translate_remote_address(
                    params,
                    local_addr_map,
                    &src_addr,
                    guest_port,
                )?;
                let uses_virtual_ip = ft.src.ip() != src_addr.ip();
                ft.src = peers.assign(
                    ft.src,
                    PeerKey::Host(src_addr),
                    ReplyTarget::Host(src_addr),
                    uses_virtual_ip,
                    now,
                    timeout,
                );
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

    /// Translates an in-memory same-guest hairpin datagram targeting this
    /// listener and records a [`ReplyTarget::Hairpin`] peer entry so replies
    /// return directly to `guest_src` from the port (`G` or `H`) it targeted.
    fn hairpin_rx(
        &mut self,
        guest_src: SocketAddr,
        client_mac: EthernetAddress,
        host_dst: SocketAddr,
        now: Instant,
        timeout: Duration,
        params: &ConsommeParams,
        local_addr_map: &mut LocalAddrMap,
    ) -> Option<FourTuple> {
        let sender_host = SocketAddr::new(host_dst.ip(), guest_src.port());
        let mut ft = ConsommeState::translate_remote_address(
            params,
            local_addr_map,
            &sender_host,
            self.guest_port,
        )?;
        let reply_src = SocketAddr::new(ft.src.ip(), host_dst.port());
        let uses_virtual_ip = ft.src.ip() != host_dst.ip();
        ft.src = self.peers.assign(
            ft.src,
            PeerKey::Hairpin {
                client: guest_src,
                reply_src,
            },
            ReplyTarget::Hairpin {
                client: guest_src,
                client_mac,
                reply_src,
            },
            uses_virtual_ip,
            now,
            timeout,
        );
        Some(ft)
    }

    #[cfg(test)]
    fn age_peers(&mut self, delta: Duration) {
        for entry in self.peers.by_guest.values_mut() {
            entry.last_activity -= delta;
        }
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

        let now = Instant::now();
        let timeout = self.inner.udp.timeout;

        // 1. Replies from a forwarded guest port `G` to a recorded peer route
        //    back to that peer (leaving from bound host port `H` or delivering
        //    directly to a hairpinned guest socket). Checked before destination
        //    hairpin matching so a host client whose source port equals `G`
        //    receives its reply instead of looping back into `G`.
        let src_key = PortForwardKey::from_socket_addr(guest_addr, guest_addr.port());
        if let Some(listener) = self.inner.udp.listeners.get_mut(&src_key)
            && let Some(target) = listener.peers.target_for(dst_sock_addr, now, timeout)
        {
            return match target {
                ReplyTarget::Host(host_dst) => {
                    listener
                        .io
                        .send_to(udp_packet.payload(), host_dst, checksum.gso)
                }
                ReplyTarget::Hairpin {
                    client,
                    client_mac,
                    reply_src,
                } => self.deliver_guest_udp(
                    FourTuple {
                        src: reply_src,
                        dst: client,
                    },
                    client_mac,
                    udp_packet.payload(),
                    checksum.gso,
                ),
            };
        }

        // 2. Local traffic targeting a forwarded port (guest port `G` or bound
        //    host port `H`) hairpins directly in-memory without a host socket.
        let host_dst = self.inner.state.resolve_destination(&dst_sock_addr);
        if self.inner.state.params.is_local_address(&host_dst)
            && let Some(key) = self.inner.udp.find_hairpin_listener(host_dst)
        {
            let listener = self
                .inner
                .udp
                .listeners
                .get_mut(&key)
                .expect("matched listener exists");
            let Some(ft) = listener.hairpin_rx(
                guest_addr,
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

        // 3. Standard outbound traffic: external hosts, unforwarded host
        //    services, and unsolicited sends from a forwarded guest port.
        let conn = self.get_or_insert(guest_addr, Some(frame.src_addr))?;
        conn.send_to(udp_packet.payload(), host_dst, checksum.gso)
    }

    /// Delivers a UDP payload directly to the guest without a host socket
    /// round-trip, splitting by `gso_size` if UDP GSO was requested.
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
        guest_addr: SocketAddr,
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

            let bind_addr: SocketAddr = match guest_addr {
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
        self.inner
            .udp
            .listeners
            .insert(key, UdpListener::new(Some(socket), host_addr, guest_port));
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
        let packets = client.received_packets.clone();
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

    /// Test that same-guest UDP hairpinning works end-to-end: when the guest
    /// sends a UDP packet to localhost on a forwarded port, consomme hairpins
    /// it in-memory to the guest listener with the guest's original source
    /// port and a non-loopback virtual source IP.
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

        // The source port should be the guest's original source port.
        assert_eq!(
            udp.src_port(),
            guest_src_port,
            "hairpinned UDP source port should be the guest's original source port \
             ({guest_src_port}); got {}",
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

            // Hairpin traffic creates no outbound host sockets, and unbinding
            // removes the forwarded port and all of its peers.
            assert_eq!(access.udp_connection_count(), 0);
            access
                .unbind_udp_port(IpVersion::Ipv4, service.port())
                .unwrap();
            assert_eq!(access.udp_connection_count(), 0);
        }
    }

    /// Same-guest traffic through a forwarded port keeps the guest's view of
    /// ports and addresses in both directions without allocating a host socket,
    /// and its hairpin peer expires after `udp_timeout`.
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
            assert_eq!(access.udp_connection_count(), 0);
            assert_eq!(access.inner.udp.listeners[&key].peers.len(), 1);
            access
                .inner
                .udp
                .listeners
                .get_mut(&key)
                .unwrap()
                .age_peers(Duration::from_secs(31));
            access.poll_udp(&mut Context::from_waker(std::task::Waker::noop()));
            assert_eq!(
                access.inner.udp.listeners[&key].peers.len(),
                0,
                "the forwarded endpoint must expire idle hairpin peers"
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
        assert_eq!(access.inner.udp.listeners[&key].peers.len(), 1);
        access.get_mut().clear_local_addr_map();
        assert_eq!(access.inner.udp.listeners[&key].peers.len(), 0);
    }

    #[test_with_tracing::test]
    fn test_reply_peers_evicts_least_recently_active_when_full() {
        const TIMEOUT: Duration = Duration::from_secs(10);
        let start = Instant::now();
        let mut peers = ReplyPeers::default();
        for i in 0..MAX_PEERS_PER_LISTENER as u16 {
            let at = start + Duration::from_millis(i.into());
            let g = SocketAddr::from(([10, 0, 0, 3], i));
            let h = SocketAddr::from(([127, 0, 0, 1], i));
            peers.assign(g, PeerKey::Host(h), ReplyTarget::Host(h), true, at, TIMEOUT);
        }
        // Touching the oldest entry makes port 1 the eviction candidate.
        let now = start + Duration::from_secs(1);
        assert_eq!(
            peers.target_for(SocketAddr::from(([10, 0, 0, 3], 0)), now, TIMEOUT),
            Some(ReplyTarget::Host(SocketAddr::from(([127, 0, 0, 1], 0))))
        );
        let h1000 = SocketAddr::from(([127, 0, 0, 1], 1000));
        peers.assign(
            SocketAddr::from(([10, 0, 0, 3], 1000)),
            PeerKey::Host(h1000),
            ReplyTarget::Host(h1000),
            true,
            now,
            TIMEOUT,
        );

        assert_eq!(peers.len(), MAX_PEERS_PER_LISTENER);
        assert!(
            peers
                .target_for(SocketAddr::from(([10, 0, 0, 3], 0)), now, TIMEOUT)
                .is_some()
        );
        assert_eq!(
            peers.target_for(SocketAddr::from(([10, 0, 0, 3], 1000)), now, TIMEOUT),
            Some(ReplyTarget::Host(h1000))
        );
        assert_eq!(
            peers.target_for(SocketAddr::from(([10, 0, 0, 3], 1)), now, TIMEOUT),
            None
        );
        assert_eq!(
            peers.guest_for(
                PeerKey::Host(SocketAddr::from(([127, 0, 0, 1], 1))),
                now,
                TIMEOUT
            ),
            None
        );
    }

    #[test_with_tracing::test]
    fn test_reply_peers_clear_keeps_external_and_loopback_peers() {
        const TIMEOUT: Duration = Duration::from_secs(10);
        let now = Instant::now();
        let mut peers = ReplyPeers::default();

        let mapped_h = SocketAddr::from(([127, 0, 0, 1], 1001));
        let mapped = peers.assign(
            SocketAddr::from(([10, 0, 0, 3], 1001)),
            PeerKey::Host(mapped_h),
            ReplyTarget::Host(mapped_h),
            true,
            now,
            TIMEOUT,
        );
        let external_h = SocketAddr::from(([192, 0, 2, 10], 1002));
        let external = peers.assign(
            external_h,
            PeerKey::Host(external_h),
            ReplyTarget::Host(external_h),
            false,
            now,
            TIMEOUT,
        );
        let loopback_h = SocketAddr::from(([127, 0, 0, 1], 1003));
        let loopback = peers.assign(
            loopback_h,
            PeerKey::Host(loopback_h),
            ReplyTarget::Host(loopback_h),
            false,
            now,
            TIMEOUT,
        );

        peers.retain_unmapped();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers.target_for(mapped, now, TIMEOUT), None);
        assert_eq!(
            peers.target_for(external, now, TIMEOUT),
            Some(ReplyTarget::Host(external_h))
        );
        assert_eq!(
            peers.target_for(loopback, now, TIMEOUT),
            Some(ReplyTarget::Host(loopback_h))
        );
    }

    /// Replying to a host client that already closed its socket (triggering
    /// ICMP Port Unreachable / `WSAECONNRESET` on Windows) must not wedge the
    /// forwarded socket for subsequent host clients.
    #[pal_async::async_test]
    async fn test_udp_forwarded_survives_closed_host_client(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
        let mut client = TestClient::new(driver.clone());
        let mut access = consomme.access(&mut client);

        let (listener, published) = loopback_socket();
        let guest_port = 5558;
        access.bind_udp_port(listener.into(), guest_port).unwrap();

        let (gone_client, _) = loopback_socket();
        gone_client.send_to(b"bye", published).unwrap();
        let (peer, service, payload) = recv_guest_udp(&driver, &mut access).await;
        assert_eq!(payload, b"bye");
        drop(gone_client);

        // Send a reply to the now-closed host client socket, then poll so any
        // asynchronous ICMP error is observed before a second client arrives.
        send_guest_udp(&mut access, service, peer, b"late-reply");
        std::future::poll_fn(|cx| {
            access.poll(cx);
            Poll::Ready(())
        })
        .await;

        let (live_client, _) = loopback_socket();
        live_client.send_to(b"still-alive", published).unwrap();
        let (peer2, service2, payload2) = recv_guest_udp(&driver, &mut access).await;
        assert_eq!(payload2, b"still-alive");
        send_guest_udp(&mut access, service2, peer2, b"ok");
        let (reply, src) = recv_udp(&driver, live_client).await;
        assert_eq!(reply, b"ok");
        assert_eq!(src, published.into());
    }

    /// Multi-segment UDP GSO packets sent over in-memory hairpinning are split
    /// into individual datagrams in both request and reply directions.
    #[pal_async::async_test]
    async fn test_udp_hairpin_gso(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
        consomme.params_mut().client_ip = Ipv4Addr::LOCALHOST;
        let mut client = TestClient::new(driver.clone());
        let mut access = consomme.access(&mut client);

        let (listener, _) = loopback_socket();
        let service = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5559);
        let guest_client = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50059);
        access
            .bind_udp_port(listener.into(), service.port())
            .unwrap();

        let send_gso = |access: &mut Access<'_, TestClient>,
                        src: SocketAddrV4,
                        dst: SocketAddrV4,
                        payload: &[u8],
                        gso: u16| {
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
            access
                .send(
                    &buffer,
                    &ChecksumState {
                        ipv4: true,
                        udp: true,
                        gso: Some(gso),
                        ..ChecksumState::NONE
                    },
                )
                .unwrap();
        };

        send_gso(&mut access, guest_client, service, b"aaabbbcc", 3);
        let mut req_segments = Vec::new();
        let mut peer = None;
        for _ in 0..3 {
            let (src, dst, data) = recv_guest_udp(&driver, &mut access).await;
            assert_eq!(dst, service);
            peer = Some(src);
            req_segments.push(data);
        }
        assert_eq!(
            req_segments,
            vec![b"aaa".to_vec(), b"bbb".to_vec(), b"cc".to_vec()]
        );

        send_gso(&mut access, service, peer.unwrap(), b"11223", 2);
        let mut reply_segments = Vec::new();
        for _ in 0..3 {
            let (src, dst, data) = recv_guest_udp(&driver, &mut access).await;
            assert_eq!((src, dst), (service, guest_client));
            reply_segments.push(data);
        }
        assert_eq!(
            reply_segments,
            vec![b"11".to_vec(), b"22".to_vec(), b"3".to_vec()]
        );
    }

    /// IPv6 forwarded ports preserve the bound host port on replies and support
    /// in-memory same-guest hairpinning.
    #[pal_async::async_test]
    async fn test_udp_ipv6_forwarded_reply_and_hairpin(driver: DefaultDriver) {
        let driver = Arc::new(driver);
        let listener = Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
        listener.set_only_v6(true).unwrap();
        match listener.bind(&SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0).into()) {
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
        let published: SocketAddr = listener.local_addr().unwrap().as_socket().unwrap();

        let mut params = ConsommeParams::new().unwrap();
        params.udp_timeout = Duration::from_secs(30);
        params.allow_host_local_access = true;
        params.skip_ipv6_checks = true;
        params.client_ip = Ipv4Addr::LOCALHOST;
        let guest_v6 = Ipv6Addr::LOCALHOST;
        params.client_ip_ipv6_routable = Some(guest_v6);
        let mut consomme = Consomme::new(params);
        let mut client = TestClient::new(driver.clone());
        let mut access = consomme.access(&mut client);

        let guest_port = 5560;
        access.bind_udp_port(listener, guest_port).unwrap();

        let send_guest_v6 = |access: &mut Access<'_, TestClient>,
                             src: SocketAddrV6,
                             dst: SocketAddrV6,
                             payload: &[u8]| {
            let headers = ETHERNET_HEADER_LEN + IPV6_HEADER_LEN + UDP_HEADER_LEN;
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
        };

        async fn recv_guest_v6(
            driver: &DefaultDriver,
            access: &mut Access<'_, TestClient>,
        ) -> (SocketAddrV6, SocketAddrV6, Vec<u8>) {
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
            let ip = Ipv6Packet::new_checked(eth.payload()).unwrap();
            let udp = UdpPacket::new_checked(ip.payload()).unwrap();
            (
                SocketAddrV6::new(ip.src_addr(), udp.src_port(), 0, 0),
                SocketAddrV6::new(ip.dst_addr(), udp.dst_port(), 0, 0),
                udp.payload().to_vec(),
            )
        }

        // Host IPv6 client -> forwarded port -> reply leaves from published port.
        let host_client = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        host_client.send_to(b"v6-host", published).unwrap();
        let (peer, service, payload) = recv_guest_v6(&driver, &mut access).await;
        assert_eq!(payload, b"v6-host");
        assert_eq!(service, SocketAddrV6::new(guest_v6, guest_port, 0, 0));
        send_guest_v6(&mut access, service, peer, b"v6-reply");
        let (reply, src) = recv_udp(&driver, host_client).await;
        assert_eq!(reply, b"v6-reply");
        assert_eq!(src, published);

        // Same-guest IPv6 hairpin targeting guest port -> reply returns directly.
        let guest_client = SocketAddrV6::new(guest_v6, 50060, 0, 0);
        send_guest_v6(&mut access, guest_client, service, b"v6-hairpin");
        let (hairpin_peer, hairpin_dst, hairpin_req) = recv_guest_v6(&driver, &mut access).await;
        assert_eq!(hairpin_req, b"v6-hairpin");
        assert_eq!(hairpin_dst, service);
        send_guest_v6(&mut access, service, hairpin_peer, b"v6-hairpin-reply");
        let (reply_src, reply_dst, reply_data) = recv_guest_v6(&driver, &mut access).await;
        assert_eq!((reply_src, reply_dst), (service, guest_client));
        assert_eq!(reply_data, b"v6-hairpin-reply");
        assert_eq!(access.udp_connection_count(), 0);
    }
}

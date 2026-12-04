// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Generic UDP socket endpoint layer and address types.
//!
//! Every host UDP socket consomme owns is a [`UdpEndpoint<R>`], parameterized
//! by an [`EndpointRole`] that defines scenario-specific lifecycle and
//! address-translation policy:
//!
//! * [`super::outbound::OutboundRole`] — standard guest-initiated outbound
//!   traffic (external hosts, unforwarded host services, direct sends to a
//!   forwarded host port `H`).
//! * [`super::port_remap::PortRemapRole`] — guest-initiated traffic targeting
//!   a local forwarded guest port `G` whose host bind port is `H != G`,
//!   restoring `G` as the reply source port.
//! * [`super::forwarded::ForwardedRole`] — host-bound forwarded ports (`H -> G`)
//!   handling inbound host/remote traffic, same-guest loopback senders, reply
//!   source-port preservation, and peer port-collision disambiguation.
//!
//! All shared socket mechanics (polled I/O, GSO, receive drain loop, frame
//! construction, driver refresh, stats, and `recycle`) live once on
//! [`UdpEndpoint`].
//!
//! ## Address types & NIC translation modes
//!
//! Addresses come in two types so roles cannot be mixed up: [`GuestAddr`] is
//! what the guest sees on the wire, and [`HostAddr`] is what host sockets see.
//! [`AddressTranslator`] and [`ConsommeState::host_view`] form the sole
//! boundary between them, insulating the UDP roles from the adapter mode:
//!
//! * **Normal subnet NIC** (`client_ip = 10.0.0.2`): guest `127.0.0.1` stays
//!   inside the guest's `lo` interface; host `127.0.0.1` is translated to/from
//!   a virtual subnet IP (e.g. `10.0.0.3`) via `LocalAddrMap`.
//! * **Dedicated loopback virtual NIC** (`client_ip = 127.0.0.1`): the guest
//!   routes `127.0.0.1` across this NIC into consomme, and host `127.0.0.1` is
//!   left unmapped so the guest routes replies back over the same NIC.

use super::build_udp_packet;
use super::platform;
use crate::Client;
use crate::ConsommeParams;
use crate::ConsommeState;
use crate::DropReason;
use crate::local_addr_map::LocalAddrMap;
use inspect::Inspect;
use inspect::InspectMut;
use inspect_counters::Counter;
use pal_async::driver::Driver;
use pal_async::interest::InterestSlot;
use pal_async::interest::PollEvents;
use pal_async::socket::PolledSocket;
use smoltcp::wire::EthernetAddress;
use smoltcp::wire::EthernetFrame;
use smoltcp::wire::IPV4_HEADER_LEN;
use smoltcp::wire::IPV6_HEADER_LEN;
use smoltcp::wire::UDP_HEADER_LEN;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use std::time::Instant;

/// An address as the guest sees it on the wire.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub(super) struct GuestAddr(pub SocketAddr);

impl GuestAddr {
    pub fn ip(self) -> IpAddr {
        self.0.ip()
    }

    pub fn port(self) -> u16 {
        self.0.port()
    }

    pub fn is_ipv6(self) -> bool {
        self.0.is_ipv6()
    }
}

impl fmt::Display for GuestAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A real address as the host's sockets see it.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub(super) struct HostAddr(pub SocketAddr);

impl HostAddr {
    pub fn ip(self) -> IpAddr {
        self.0.ip()
    }

    pub fn port(self) -> u16 {
        self.0.port()
    }

    pub fn is_ipv6(self) -> bool {
        self.0.is_ipv6()
    }

    pub fn with_port(self, port: u16) -> Self {
        let mut addr = self.0;
        addr.set_port(port);
        Self(addr)
    }
}

impl fmt::Display for HostAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Guest-side header fields for delivering a received host datagram.
pub(super) struct GuestDelivery {
    pub src: GuestAddr,
    pub dst: GuestAddr,
    pub dst_mac: EthernetAddress,
}

/// Result of translating a host-side source address into guest-visible
/// source and destination addresses.
pub(super) enum GuestView {
    /// Successfully translated into guest-visible addresses.
    Found { src: GuestAddr, dst: GuestAddr },
    /// Cannot be delivered to the guest (for example, an IPv6 packet arrived
    /// before the guest's IPv6 address is known).
    NotFound,
}

/// Disjoint view of [`ConsommeState`] used during RX translation so that
/// [`UdpEndpoint::poll_rx`] can borrow the packet buffer at the same time.
pub(super) struct AddressTranslator<'a> {
    params: &'a ConsommeParams,
    local_addr_map: &'a mut LocalAddrMap,
}

impl AddressTranslator<'_> {
    pub fn is_local(&self, addr: HostAddr) -> bool {
        self.params.is_local_address(&addr.0)
    }

    pub fn client_mac(&self) -> EthernetAddress {
        self.params.client_mac
    }

    /// Translates a host source into guest-visible source and destination
    /// addresses for delivery to `guest_dst_port`.
    pub fn guest_view(&mut self, host: HostAddr, guest_dst_port: u16) -> GuestView {
        match ConsommeState::translate_remote_address(
            self.params,
            self.local_addr_map,
            &host.0,
            guest_dst_port,
        ) {
            Some(ft) => GuestView::Found {
                src: GuestAddr(ft.src),
                dst: GuestAddr(ft.dst),
            },
            None => GuestView::NotFound,
        }
    }
}

impl ConsommeState {
    /// Returns the host address that a guest packet sent to `guest` reaches.
    pub(super) fn host_view(&self, guest: GuestAddr) -> HostAddr {
        HostAddr(self.resolve_destination(&guest.0))
    }

    /// Splits state into the RX packet buffer and an [`AddressTranslator`].
    fn split_for_rx(&mut self) -> (&mut [u8], AddressTranslator<'_>) {
        (
            &mut self.buffer,
            AddressTranslator {
                params: &self.params,
                local_addr_map: &mut self.local_addr_map,
            },
        )
    }
}

/// Lookup index from a guest-initiated socket's ephemeral host port to the
/// guest source address it represents. Used for same-guest loopback port
/// remapping and retiring forwarded-port peers when a guest socket goes away.
#[derive(Default)]
pub(super) struct GuestSocketIndex {
    by_host_port: HashMap<u16, GuestAddr>,
}

impl GuestSocketIndex {
    pub fn insert(&mut self, host_port: u16, guest: GuestAddr) {
        self.by_host_port.insert(host_port, guest);
    }

    pub fn remove(&mut self, host_port: u16) {
        self.by_host_port.remove(&host_port);
    }

    pub fn guest_for_host_port(&self, host_port: u16) -> Option<GuestAddr> {
        self.by_host_port.get(&host_port).copied()
    }

    pub fn contains_host_port(&self, host_port: u16) -> bool {
        self.by_host_port.contains_key(&host_port)
    }
}

/// Scenario-specific lifecycle and address-translation policy for a UDP
/// endpoint.
pub(super) trait EndpointRole: Inspect + fmt::Debug {
    fn is_ipv6(&self) -> bool;

    /// Returns `false` if the endpoint should be removed due to inactivity.
    fn is_alive(&self, now: Instant, last_activity: Instant, timeout: Duration) -> bool;

    /// Returns `true` if the endpoint should remain active after a host socket
    /// receive error.
    fn keep_on_recv_error(&self) -> bool;

    /// Translates an incoming host datagram's source into guest delivery
    /// headers, updating any scenario-specific mapping state.
    /// Returns `None` to drop the packet.
    fn translate_rx(
        &mut self,
        src: HostAddr,
        now: Instant,
        guest_sockets: &GuestSocketIndex,
        translator: &mut AddressTranslator<'_>,
    ) -> Option<GuestDelivery>;

    /// Drops expired or orphaned scenario-specific state.
    fn expire(&mut self, now: Instant, timeout: Duration, guest_sockets: &GuestSocketIndex);

    /// Drops scenario-specific mappings derived from `LocalAddrMap`.
    fn on_local_addr_map_cleared(&mut self);
}

#[derive(Inspect, Default)]
struct Stats {
    tx_packets: Counter,
    tx_dropped: Counter,
    tx_errors: Counter,
    rx_packets: Counter,
}

/// A host UDP socket and the shared I/O state needed to forward traffic through
/// it, parameterized by its scenario [`EndpointRole`].
pub(super) struct UdpEndpoint<R: EndpointRole> {
    socket: Option<PolledSocket<UdpSocket>>,
    local_port: Option<u16>,
    role: R,
    stats: Stats,
    recycle: bool,
    pub(super) last_activity: Instant,
    gso_size: Option<u16>,
}

impl<R: EndpointRole> InspectMut for UdpEndpoint<R> {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        req.respond()
            .merge(&self.role)
            .field("stats", &self.stats)
            .field_mut("recycle", &mut self.recycle)
            .field("last_activity", inspect::AsDebug(&self.last_activity))
            .field("gso_size", self.gso_size);
    }
}

impl<R: EndpointRole> UdpEndpoint<R> {
    pub fn new(socket: Option<PolledSocket<UdpSocket>>, role: R) -> Self {
        let local_port = socket
            .as_ref()
            .and_then(|s| s.get().local_addr().ok())
            .map(|a| a.port());
        Self {
            socket,
            local_port,
            role,
            stats: Stats::default(),
            recycle: false,
            last_activity: Instant::now(),
            gso_size: None,
        }
    }

    pub fn local_port(&self) -> Option<u16> {
        self.local_port
    }

    pub fn role(&self) -> &R {
        &self.role
    }

    pub fn role_mut(&mut self) -> &mut R {
        &mut self.role
    }

    pub fn expire(&mut self, now: Instant, timeout: Duration, guest_sockets: &GuestSocketIndex) {
        self.role.expire(now, timeout, guest_sockets);
    }

    pub fn on_local_addr_map_cleared(&mut self) {
        self.role.on_local_addr_map_cleared();
    }

    pub fn refresh_driver(&mut self, driver: &dyn Driver) -> io::Result<()> {
        if let Some(socket) = self.socket.take() {
            let socket = PolledSocket::new(driver, socket.into_inner())?;
            self.socket = Some(socket);
        }
        Ok(())
    }

    /// Sends `payload` to `dst` from this endpoint's socket.
    pub fn send_to(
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
                self.last_activity = Instant::now();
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

    /// Delivers packets received on the socket to the guest. Returns `false`
    /// if the endpoint should be removed.
    pub fn poll_rx(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        timeout: Duration,
        guest_sockets: &GuestSocketIndex,
        state: &mut ConsommeState,
        client: &mut impl Client,
    ) -> bool {
        if self.recycle {
            return false;
        }
        if !self.role.is_alive(now, self.last_activity, timeout) {
            tracing::debug!(endpoint = ?self.role, "UDP endpoint timed out");
            return false;
        }
        let Some(socket) = self.socket.as_mut() else {
            return true;
        };

        let header_offset = if self.role.is_ipv6() {
            IPV6_HEADER_LEN + UDP_HEADER_LEN
        } else {
            IPV4_HEADER_LEN + UDP_HEADER_LEN
        };
        let gateway_mac = state.params.gateway_mac;
        let (buffer, mut translator) = state.split_for_rx();
        let mut eth = EthernetFrame::new_unchecked(buffer);
        loop {
            // Receive UDP packets while there are receive buffers available. This
            // means we won't drop UDP packets at this level--instead, we only drop
            // UDP packets if the kernel socket's receive buffer fills up. If this
            // results in latency problems, then we could try sizing this buffer
            // more carefully.
            if client.rx_mtu() == 0 {
                return true;
            }

            let (n, src) = match socket.poll_io(cx, InterestSlot::Read, PollEvents::IN, |socket| {
                socket
                    .get()
                    .recv_from(&mut eth.payload_mut()[header_offset..])
            }) {
                Poll::Ready(Ok(received)) => received,
                Poll::Ready(Err(err)) => {
                    tracelimit::error_ratelimited!(
                        error = &err as &dyn std::error::Error,
                        endpoint = ?self.role,
                        "udp recv error"
                    );
                    return self.role.keep_on_recv_error();
                }
                Poll::Pending => return true,
            };

            let Some(delivery) =
                self.role
                    .translate_rx(HostAddr(src), now, guest_sockets, &mut translator)
            else {
                continue;
            };

            let (packet_len, checksum_state) = build_udp_packet(
                &mut eth,
                delivery.src.ip().into(),
                delivery.dst.ip().into(),
                delivery.src.port(),
                delivery.dst.port(),
                n,
                gateway_mac,
                delivery.dst_mac,
                client.rx_checksum_supported(),
            );
            client.recv(&eth.as_ref()[..packet_len], &checksum_state);
            self.stats.rx_packets.increment();
            self.last_activity = now;
        }
    }
}

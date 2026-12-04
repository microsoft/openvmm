// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Forwarded (inbound host-to-guest) UDP port role (`ForwardedRole`).
//!
//! Owns the host socket bound on port `H` forwarding inbound datagrams to guest
//! port `G` (tracked independently per IPv4/IPv6 family via `PortForwardKey`),
//! and handles:
//!
//! * **External client -> forwarded port `H`**: delivers `1.2.3.4:7000 ->
//!   10.0.0.2:G`, records the peer in [`ReplyPeers`], and sends guest replies
//!   back out from host port `H` (not an ephemeral port `E`).
//! * **Local host client -> forwarded port `H`**:
//!   * *Normal subnet NIC*: rewrites `127.0.0.1:7000` to a virtual subnet IP
//!     (`10.0.0.3:7000`) and sends guest replies out from port `H` back to
//!     `127.0.0.1:7000`.
//!   * *Dedicated loopback NIC*: keeps `127.0.0.1:7000` unchanged and replies
//!     out from port `H` back to `127.0.0.1:7000`.
//! * **Host client whose source port equals `G`**: because the peer is recorded
//!   in [`ReplyPeers`], guest replies from `G` match here first and go to the
//!   host client from port `H` instead of looping back via port remapping.
//! * **Same-guest senders arriving on `H`** (via [`super::outbound::OutboundRole`]
//!   or [`super::port_remap::PortRemapRole`]): recognizes the sender's ephemeral
//!   host port via [`GuestSocketIndex`], rewrites it back to the guest's source
//!   port, and retires the peer entry as soon as that guest socket closes so OS
//!   port reuse cannot hijack replies.
//! * **Concurrent senders colliding on the same guest-visible `IP:port`** (for
//!   example a loopback-NIC host client and hairpinned guest sockets sharing
//!   `127.0.0.1:6000`, or virtual-IP pool exhaustion falling back to the
//!   gateway IP): disambiguates colliding senders onto unused ports on the same
//!   IP so every sender's reply returns to that exact sender.
//!
//! Forwarded endpoints live until `unbind_udp_port`, survive receive errors,
//! and do not count toward `flow_limits.udp`. Their [`ReplyPeers`] table is
//! bounded at [`MAX_PEERS_PER_FORWARDED`] with least-recently-active eviction,
//! idle-expires entries after `udp_timeout`, and on `clear_local_addr_map`
//! drops only virtual-IP mapped peers (leaving external and loopback-NIC peers
//! intact).

use super::endpoint::AddressTranslator;
use super::endpoint::EndpointRole;
use super::endpoint::GuestAddr;
use super::endpoint::GuestDelivery;
use super::endpoint::GuestSocketIndex;
use super::endpoint::GuestView;
use super::endpoint::HostAddr;
use inspect::Inspect;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use std::time::Instant;

/// Maximum number of active peers remembered per forwarded port.
pub(super) const MAX_PEERS_PER_FORWARDED: usize = 256;

/// Where an inbound datagram on a forwarded port originated.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum PeerOrigin {
    /// An ordinary host-side sender (external or local).
    Host,
    /// One of this guest's own outbound UDP sockets, identified by its
    /// ephemeral host port. Dropped as soon as that socket retires.
    GuestSocket { host_port: u16 },
}

#[derive(Debug)]
struct PeerEntry {
    host: HostAddr,
    origin: PeerOrigin,
    last_activity: Instant,
}

/// Bounded, idle-expiring bidirectional table mapping guest-visible peer
/// addresses to the host addresses that sent to a forwarded port.
#[derive(Debug, Default)]
struct ReplyPeers {
    by_guest: HashMap<GuestAddr, PeerEntry>,
    by_host: HashMap<HostAddr, GuestAddr>,
}

impl Inspect for ReplyPeers {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.respond().field("count", self.by_guest.len());
    }
}

impl ReplyPeers {
    fn guest_for(&mut self, host: HostAddr, now: Instant) -> Option<GuestAddr> {
        let guest = *self.by_host.get(&host)?;
        if let Some(entry) = self.by_guest.get_mut(&guest) {
            entry.last_activity = now;
        }
        Some(guest)
    }

    fn host_for(&mut self, guest: GuestAddr, now: Instant) -> Option<HostAddr> {
        let entry = self.by_guest.get_mut(&guest)?;
        entry.last_activity = now;
        Some(entry.host)
    }

    /// Returns the guest-visible address assigned to `host`, inserting a new
    /// entry if needed. Prefers `preferred`, but picks an unused port on the
    /// same IP when another active sender already owns `preferred` so
    /// concurrent senders can each receive their own replies.
    fn assign(
        &mut self,
        preferred: GuestAddr,
        host: HostAddr,
        origin: PeerOrigin,
        now: Instant,
    ) -> GuestAddr {
        if let Some(existing) = self.guest_for(host, now) {
            return existing;
        }
        if self.by_guest.len() >= MAX_PEERS_PER_FORWARDED {
            if let Some(oldest) = self
                .by_guest
                .iter()
                .min_by_key(|(_, entry)| entry.last_activity)
                .map(|(guest, _)| *guest)
            {
                self.remove_guest(oldest);
            }
        }
        let start = host.port().max(1);
        let assigned = std::iter::once(preferred)
            .chain(
                (start..=u16::MAX)
                    .chain(1..start)
                    .map(|port| GuestAddr(SocketAddr::new(preferred.ip(), port))),
            )
            .find(|addr| !self.by_guest.contains_key(addr))
            .unwrap_or(preferred);
        self.remove_guest(assigned);
        self.by_host.insert(host, assigned);
        self.by_guest.insert(
            assigned,
            PeerEntry {
                host,
                origin,
                last_activity: now,
            },
        );
        assigned
    }

    fn remove_guest(&mut self, guest: GuestAddr) {
        if let Some(entry) = self.by_guest.remove(&guest) {
            self.by_host.remove(&entry.host);
        }
    }

    fn expire(&mut self, now: Instant, timeout: Duration, guest_sockets: &GuestSocketIndex) {
        self.by_guest.retain(|_, entry| {
            now.duration_since(entry.last_activity) <= timeout
                && match entry.origin {
                    PeerOrigin::Host => true,
                    PeerOrigin::GuestSocket { host_port } => {
                        guest_sockets.contains_host_port(host_port)
                    }
                }
        });
        self.by_host
            .retain(|_, guest| self.by_guest.contains_key(guest));
    }

    fn retain_unmapped(&mut self) {
        self.by_guest
            .retain(|guest, entry| guest.ip() == entry.host.ip());
        self.by_host
            .retain(|_, guest| self.by_guest.contains_key(guest));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_guest.len()
    }
}

/// Role for a host-bound UDP port forwarding inbound traffic to a guest port.
#[derive(Debug, Inspect)]
pub(super) struct ForwardedRole {
    #[inspect(display)]
    bind: HostAddr,
    guest_port: u16,
    peers: ReplyPeers,
}

impl ForwardedRole {
    pub fn new(bind: HostAddr, guest_port: u16) -> Self {
        Self {
            bind,
            guest_port,
            peers: ReplyPeers::default(),
        }
    }

    pub fn bind(&self) -> HostAddr {
        self.bind
    }

    /// Resolves a guest reply destination to a recorded host peer so the reply
    /// leaves from this forwarded host port.
    pub fn resolve_reply(&mut self, guest_dst: GuestAddr, now: Instant) -> Option<HostAddr> {
        self.peers.host_for(guest_dst, now)
    }

    #[cfg(test)]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }
}

impl EndpointRole for ForwardedRole {
    fn is_ipv6(&self) -> bool {
        self.bind.is_ipv6()
    }

    fn is_alive(&self, _now: Instant, _last_activity: Instant, _timeout: Duration) -> bool {
        true
    }

    fn keep_on_recv_error(&self) -> bool {
        true
    }

    fn translate_rx(
        &mut self,
        src: HostAddr,
        now: Instant,
        guest_sockets: &GuestSocketIndex,
        translator: &mut AddressTranslator<'_>,
    ) -> Option<GuestDelivery> {
        // A sender that is one of the guest's own outbound sockets is shown
        // with the guest socket's port, so the guest sees the address it sent
        // from.
        let (visible, origin) = if translator.is_local(src)
            && let Some(guest_src) = guest_sockets.guest_for_host_port(src.port())
        {
            (
                src.with_port(guest_src.port()),
                PeerOrigin::GuestSocket {
                    host_port: src.port(),
                },
            )
        } else {
            (src, PeerOrigin::Host)
        };

        let (preferred_src, guest_dst) = match translator.guest_view(visible, self.guest_port) {
            GuestView::Found { src, dst } => (src, dst),
            GuestView::NotFound => return None,
        };
        let guest_src = self.peers.assign(preferred_src, src, origin, now);

        Some(GuestDelivery {
            src: guest_src,
            dst: guest_dst,
            dst_mac: translator.client_mac(),
        })
    }

    fn expire(&mut self, now: Instant, timeout: Duration, guest_sockets: &GuestSocketIndex) {
        self.peers.expire(now, timeout, guest_sockets);
    }

    fn on_local_addr_map_cleared(&mut self) {
        self.peers.retain_unmapped();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    fn guest(ip: [u8; 4], port: u16) -> GuestAddr {
        GuestAddr(SocketAddr::from((ip, port)))
    }

    fn host(ip: [u8; 4], port: u16) -> HostAddr {
        HostAddr(SocketAddr::from((ip, port)))
    }

    #[test]
    fn assign_evicts_least_recently_active_when_full() {
        let start = Instant::now();
        let mut peers = ReplyPeers::default();
        for i in 0..MAX_PEERS_PER_FORWARDED as u16 {
            let at = start + Duration::from_millis(i.into());
            peers.assign(
                guest([10, 0, 0, 3], i),
                host([127, 0, 0, 1], i),
                PeerOrigin::Host,
                at,
            );
        }
        // Using the oldest peer makes the next oldest the eviction candidate.
        let now = start + Duration::from_secs(1);
        assert_eq!(
            peers.host_for(guest([10, 0, 0, 3], 0), now),
            Some(host([127, 0, 0, 1], 0))
        );
        peers.assign(
            guest([10, 0, 0, 3], 1000),
            host([127, 0, 0, 1], 1000),
            PeerOrigin::Host,
            now,
        );

        assert_eq!(peers.len(), MAX_PEERS_PER_FORWARDED);
        assert_eq!(
            peers.host_for(guest([10, 0, 0, 3], 0), now),
            Some(host([127, 0, 0, 1], 0))
        );
        assert_eq!(
            peers.host_for(guest([10, 0, 0, 3], 1000), now),
            Some(host([127, 0, 0, 1], 1000))
        );
        assert_eq!(peers.host_for(guest([10, 0, 0, 3], 1), now), None);
        assert_eq!(peers.guest_for(host([127, 0, 0, 1], 1), now), None);
    }

    #[test]
    fn assign_disambiguates_colliding_preferred_addresses() {
        let now = Instant::now();
        let mut peers = ReplyPeers::default();
        let first = peers.assign(
            guest([127, 0, 0, 1], 6000),
            host([127, 0, 0, 1], 6000),
            PeerOrigin::Host,
            now,
        );
        let second = peers.assign(
            guest([127, 0, 0, 1], 6000),
            host([127, 0, 0, 1], 40001),
            PeerOrigin::GuestSocket { host_port: 40001 },
            now,
        );

        assert_eq!(first, guest([127, 0, 0, 1], 6000));
        assert_ne!(second, first);
        assert_eq!(second.ip(), first.ip());
        assert_eq!(peers.host_for(first, now), Some(host([127, 0, 0, 1], 6000)));
        assert_eq!(
            peers.host_for(second, now),
            Some(host([127, 0, 0, 1], 40001))
        );
        assert_eq!(peers.len(), 2);
    }

    #[test]
    fn expire_drops_idle_peers_and_peers_of_dead_guest_sockets() {
        let start = Instant::now();
        let timeout = Duration::from_secs(10);
        let mut guest_sockets = GuestSocketIndex::default();
        guest_sockets.insert(60, guest([10, 0, 0, 2], 60));

        let mut peers = ReplyPeers::default();
        let g1 = peers.assign(
            guest([10, 0, 0, 3], 1),
            host([127, 0, 0, 1], 1),
            PeerOrigin::Host,
            start,
        );
        let g2 = peers.assign(
            guest([10, 0, 0, 3], 2),
            host([127, 0, 0, 1], 2),
            PeerOrigin::GuestSocket { host_port: 50 },
            start,
        );
        let g3 = peers.assign(
            guest([10, 0, 0, 3], 3),
            host([127, 0, 0, 1], 3),
            PeerOrigin::GuestSocket { host_port: 60 },
            start,
        );

        let now = start + Duration::from_secs(1);
        peers.expire(now, timeout, &guest_sockets);
        assert_eq!(peers.guest_for(host([127, 0, 0, 1], 1), now), Some(g1));
        assert_eq!(peers.guest_for(host([127, 0, 0, 1], 2), now), None);
        assert_eq!(peers.guest_for(host([127, 0, 0, 1], 3), now), Some(g3));
        assert_eq!(peers.host_for(g2, now), None);

        peers.expire(start + Duration::from_secs(20), timeout, &guest_sockets);
        assert_eq!(peers.len(), 0);
    }

    #[test]
    fn local_addr_map_clear_keeps_external_and_loopback_peers() {
        let now = Instant::now();
        let mut role = ForwardedRole::new(host([127, 0, 0, 1], 40000), 8080);

        // Local host sender translated to a virtual IP -> dropped.
        let mapped_guest = role.peers.assign(
            guest([10, 0, 0, 3], 1001),
            host([127, 0, 0, 1], 1001),
            PeerOrigin::Host,
            now,
        );
        // External host sender (same IP) -> retained.
        let external_host = host([192, 0, 2, 10], 1002);
        let external_guest = role.peers.assign(
            guest([192, 0, 2, 10], 1002),
            external_host,
            PeerOrigin::Host,
            now,
        );
        // Loopback-adapter sender (same IP) -> retained.
        let loopback_host = host([127, 0, 0, 1], 1003);
        let loopback_guest = role.peers.assign(
            guest([127, 0, 0, 1], 1003),
            loopback_host,
            PeerOrigin::Host,
            now,
        );

        assert_eq!(role.peer_count(), 3);
        role.on_local_addr_map_cleared();
        assert_eq!(role.peer_count(), 2);
        assert_eq!(role.resolve_reply(mapped_guest, now), None);
        assert_eq!(role.resolve_reply(external_guest, now), Some(external_host));
        assert_eq!(role.resolve_reply(loopback_guest, now), Some(loopback_host));
    }
}

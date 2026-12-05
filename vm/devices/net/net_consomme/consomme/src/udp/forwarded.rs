// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Forwarded (inbound host-to-guest) UDP port role (`ForwardedRole`).
//!
//! Owns the host socket bound on port `H` forwarding inbound datagrams to guest
//! port `G` (tracked independently per IPv4/IPv6 family via `PortForwardKey`),
//! and handles:
//!
//! * **External client -> forwarded port `H`**: delivers `1.2.3.4:7000 ->
//!   10.0.0.2:G`, records [`ReplyTarget::Host`] in [`ReplyPeers`], and sends
//!   guest replies back out from host port `H` (not an ephemeral port `E`).
//! * **Local host client -> forwarded port `H`**:
//!   * *Normal subnet NIC*: rewrites `127.0.0.1:7000` to a virtual subnet IP
//!     (`10.0.0.3:7000`) and sends guest replies out from port `H` back to
//!     `127.0.0.1:7000`.
//!   * *Dedicated loopback NIC*: keeps `127.0.0.1:7000` unchanged and replies
//!     out from port `H` back to `127.0.0.1:7000`.
//! * **Host client whose source port equals `G`**: because the peer is recorded
//!   in [`ReplyPeers`], guest replies from `G` match here first and go to the
//!   host client from port `H` instead of hairpinning back into `G`.
//! * **Same-guest hairpin traffic targeting `G` or `H`** (on either NIC mode):
//!   handled directly in-memory via [`ForwardedRole::hairpin_rx`], recording
//!   [`ReplyTarget::GuestHairpin`] so replies return straight to the guest
//!   client with the exact source address (`G` or `H`) it originally targeted,
//!   without allocating a host socket or round-tripping through the host
//!   kernel.
//! * **Concurrent senders colliding on the same guest-visible `IP:port`** (for
//!   example a loopback-NIC host client and hairpinned guest sockets sharing
//!   `127.0.0.1:6000`, or virtual-IP pool exhaustion falling back to the
//!   gateway IP): disambiguates colliding senders onto unused ports on the same
//!   IP so every sender's reply returns to that exact sender.
//!
//! Forwarded endpoints live until removed (`unbind_udp_port`, `recycle`, or
//! failed driver refresh), survive receive errors, and do not count toward
//! `flow_limits.udp`. Their [`ReplyPeers`] table is bounded at
//! [`MAX_PEERS_PER_FORWARDED`] with least-recently-active eviction,
//! idle-expires entries after `udp_timeout`, and on `clear_local_addr_map`
//! drops only virtual-IP mapped peers (leaving external and loopback-NIC peers
//! intact).

use super::endpoint::AddressTranslator;
use super::endpoint::EndpointRole;
use super::endpoint::GuestAddr;
use super::endpoint::GuestDelivery;
use super::endpoint::GuestView;
use super::endpoint::HostAddr;
use inspect::Inspect;
use smoltcp::wire::EthernetAddress;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use std::time::Instant;

/// Maximum number of active peers remembered per forwarded port.
pub(super) const MAX_PEERS_PER_FORWARDED: usize = 256;

/// Identifies a unique sender talking to a forwarded UDP port.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
enum PeerKey {
    /// An external or local host UDP socket.
    Host(HostAddr),
    /// A same-guest socket sending to `reply_src` (`G` or `H`).
    GuestHairpin {
        client: GuestAddr,
        reply_src: GuestAddr,
    },
}

/// How a guest reply to a recorded peer should be delivered.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(super) enum ReplyTarget {
    /// Transmit out the forwarded host UDP socket to this host peer.
    Host(HostAddr),
    /// Deliver directly back into the guest without a host socket round-trip.
    GuestHairpin {
        client: GuestAddr,
        client_mac: EthernetAddress,
        reply_src: GuestAddr,
    },
}

#[derive(Debug)]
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
/// addresses to the host or hairpinned guest senders talking to a forwarded
/// port.
#[derive(Debug, Default)]
struct ReplyPeers {
    by_guest: HashMap<GuestAddr, PeerEntry>,
    by_peer: HashMap<PeerKey, GuestAddr>,
}

impl Inspect for ReplyPeers {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.respond().field("count", self.by_guest.len());
    }
}

impl ReplyPeers {
    fn guest_for(&mut self, key: PeerKey, now: Instant, timeout: Duration) -> Option<GuestAddr> {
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
        guest: GuestAddr,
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
        preferred: GuestAddr,
        key: PeerKey,
        target: ReplyTarget,
        uses_virtual_ip: bool,
        now: Instant,
        timeout: Duration,
    ) -> GuestAddr {
        if let Some(existing) = self.guest_for(key, now, timeout) {
            return existing;
        }
        if self.by_guest.len() >= MAX_PEERS_PER_FORWARDED {
            self.expire(now, timeout);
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
        let start = preferred.port().max(1);
        let assigned = std::iter::once(preferred)
            .chain(
                (start..=u16::MAX)
                    .chain(1..start)
                    .map(|port| GuestAddr(SocketAddr::new(preferred.ip(), port))),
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

    fn remove_guest(&mut self, guest: GuestAddr) {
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

/// Role for a host-bound UDP port forwarding inbound traffic to a guest port.
#[derive(Debug, Inspect)]
pub(super) struct ForwardedRole {
    #[inspect(display)]
    bind: HostAddr,
    guest_port: u16,
    #[inspect(skip)]
    peer_timeout: Duration,
    peers: ReplyPeers,
}

impl ForwardedRole {
    pub fn new(bind: HostAddr, guest_port: u16, peer_timeout: Duration) -> Self {
        Self {
            bind,
            guest_port,
            peer_timeout,
            peers: ReplyPeers::default(),
        }
    }

    pub fn bind(&self) -> HostAddr {
        self.bind
    }

    /// Resolves a guest reply destination to its recorded [`ReplyTarget`].
    pub fn resolve_reply(&mut self, guest_dst: GuestAddr, now: Instant) -> Option<ReplyTarget> {
        self.peers.target_for(guest_dst, now, self.peer_timeout)
    }

    /// Translates an in-memory same-guest hairpin datagram targeting this
    /// forwarded port and records a [`ReplyTarget::GuestHairpin`] peer entry so
    /// replies return directly to `guest_src` with the source address (`G` or
    /// `H`) that `guest_src` originally targeted.
    pub fn hairpin_rx(
        &mut self,
        guest_src: GuestAddr,
        client_mac: EthernetAddress,
        guest_dst: GuestAddr,
        host_dst: HostAddr,
        now: Instant,
        translator: &mut AddressTranslator<'_>,
    ) -> Option<GuestDelivery> {
        let sender_host = host_dst.with_port(guest_src.port());
        let (preferred_src, service_dst) = match translator.guest_view(sender_host, self.guest_port)
        {
            GuestView::Found { src, dst } => (src, dst),
            GuestView::NotFound => return None,
        };

        let reply_src = match translator.guest_view(host_dst, guest_src.port()) {
            GuestView::Found { src, .. } => src,
            GuestView::NotFound => guest_dst,
        };

        let key = PeerKey::GuestHairpin {
            client: guest_src,
            reply_src,
        };
        let target = ReplyTarget::GuestHairpin {
            client: guest_src,
            client_mac,
            reply_src,
        };
        let uses_virtual_ip =
            preferred_src.ip() != sender_host.ip() || reply_src.ip() != host_dst.ip();
        let assigned_src = self.peers.assign(
            preferred_src,
            key,
            target,
            uses_virtual_ip,
            now,
            self.peer_timeout,
        );

        Some(GuestDelivery {
            src: assigned_src,
            dst: service_dst,
            dst_mac: translator.client_mac(),
        })
    }

    pub fn on_local_addr_map_cleared(&mut self) {
        self.peers.retain_unmapped();
    }

    #[cfg(test)]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    #[cfg(all(unix, test))]
    pub fn age_peers(&mut self, delta: Duration) {
        for entry in self.peers.by_guest.values_mut() {
            entry.last_activity -= delta;
        }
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
        translator: &mut AddressTranslator<'_>,
    ) -> Option<GuestDelivery> {
        let (preferred_src, guest_dst) = match translator.guest_view(src, self.guest_port) {
            GuestView::Found { src, dst } => (src, dst),
            GuestView::NotFound => return None,
        };
        let uses_virtual_ip = preferred_src.ip() != src.ip();
        let guest_src = self.peers.assign(
            preferred_src,
            PeerKey::Host(src),
            ReplyTarget::Host(src),
            uses_virtual_ip,
            now,
            self.peer_timeout,
        );

        Some(GuestDelivery {
            src: guest_src,
            dst: guest_dst,
            dst_mac: translator.client_mac(),
        })
    }

    fn poll_state(&mut self, now: Instant) {
        self.peers.expire(now, self.peer_timeout);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    const TIMEOUT: Duration = Duration::from_secs(10);

    fn guest(ip: [u8; 4], port: u16) -> GuestAddr {
        GuestAddr(SocketAddr::from((ip, port)))
    }

    fn host(ip: [u8; 4], port: u16) -> HostAddr {
        HostAddr(SocketAddr::from((ip, port)))
    }

    fn insert_host(peers: &mut ReplyPeers, g: GuestAddr, h: HostAddr, at: Instant) -> GuestAddr {
        peers.assign(
            g,
            PeerKey::Host(h),
            ReplyTarget::Host(h),
            g.ip() != h.ip(),
            at,
            TIMEOUT,
        )
    }

    #[test]
    fn assign_evicts_least_recently_active_when_full() {
        let start = Instant::now();
        let mut peers = ReplyPeers::default();
        for i in 0..MAX_PEERS_PER_FORWARDED as u16 {
            let at = start + Duration::from_millis(i.into());
            insert_host(
                &mut peers,
                guest([10, 0, 0, 3], i),
                host([127, 0, 0, 1], i),
                at,
            );
        }
        // Touching the oldest entry makes port 1 the eviction candidate.
        let now = start + Duration::from_secs(1);
        assert_eq!(
            peers.target_for(guest([10, 0, 0, 3], 0), now, TIMEOUT),
            Some(ReplyTarget::Host(host([127, 0, 0, 1], 0)))
        );
        let h1000 = host([127, 0, 0, 1], 1000);
        insert_host(&mut peers, guest([10, 0, 0, 3], 1000), h1000, now);

        assert_eq!(peers.len(), MAX_PEERS_PER_FORWARDED);
        assert!(
            peers
                .target_for(guest([10, 0, 0, 3], 0), now, TIMEOUT)
                .is_some()
        );
        assert_eq!(
            peers.target_for(guest([10, 0, 0, 3], 1000), now, TIMEOUT),
            Some(ReplyTarget::Host(h1000))
        );
        assert_eq!(
            peers.target_for(guest([10, 0, 0, 3], 1), now, TIMEOUT),
            None
        );
        assert_eq!(
            peers.guest_for(PeerKey::Host(host([127, 0, 0, 1], 1)), now, TIMEOUT),
            None
        );
    }

    #[test]
    fn local_addr_map_clear_keeps_external_and_loopback_peers() {
        let now = Instant::now();
        let mut role = ForwardedRole::new(host([127, 0, 0, 1], 40000), 8080, TIMEOUT);

        let mapped = insert_host(
            &mut role.peers,
            guest([10, 0, 0, 3], 1001),
            host([127, 0, 0, 1], 1001),
            now,
        );
        let external_host = host([192, 0, 2, 10], 1002);
        let external = insert_host(
            &mut role.peers,
            guest([192, 0, 2, 10], 1002),
            external_host,
            now,
        );
        let loopback_host = host([127, 0, 0, 1], 1003);
        let loopback = insert_host(
            &mut role.peers,
            guest([127, 0, 0, 1], 1003),
            loopback_host,
            now,
        );

        role.on_local_addr_map_cleared();
        assert_eq!(role.peer_count(), 2);
        assert_eq!(role.resolve_reply(mapped, now), None);
        assert_eq!(
            role.resolve_reply(external, now),
            Some(ReplyTarget::Host(external_host))
        );
        assert_eq!(
            role.resolve_reply(loopback, now),
            Some(ReplyTarget::Host(loopback_host))
        );
    }
}

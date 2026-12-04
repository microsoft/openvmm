// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Port-remapped outbound UDP socket role (`PortRemapRole`).
//!
//! Handles same-guest hairpin traffic targeting a forwarded guest port `G`
//! whose bound host port `H` differs (`H != G`), across both NIC modes:
//!
//! * **Normal subnet NIC**: guest A sends `10.0.0.2:6000 -> 10.0.0.3:G`.
//!   Consomme routes it through a dedicated ephemeral socket to `127.0.0.1:H`
//!   (where [`super::forwarded::ForwardedRole`] delivers it to guest B on port
//!   `G`). When guest B's reply returns from `127.0.0.1:H`, this role restores
//!   source `10.0.0.3:G` so guest A sees the port it originally addressed.
//! * **Dedicated loopback NIC**: guest A sends `127.0.0.1:6000 -> 127.0.0.1:G`,
//!   routed to `127.0.0.1:H`, and replies return to guest A as
//!   `127.0.0.1:G -> 127.0.0.1:6000`.
//!
//! Because each `(guest_src, guest_dst)` remap owns its own ephemeral host
//! socket, concurrent traffic from the same guest socket to port `G` (remapped)
//! and directly to port `H` (via [`super::outbound::OutboundRole`]) stays
//! unambiguous.
//!
//! Endpoints count toward `flow_limits.udp`, idle-expire after `udp_timeout`,
//! and are torn down immediately when their forwarded port is unbound or when
//! `clear_local_addr_map` invalidates a virtual-IP `guest_dst`.

use super::endpoint::AddressTranslator;
use super::endpoint::EndpointRole;
use super::endpoint::GuestAddr;
use super::endpoint::GuestDelivery;
use super::endpoint::GuestSocketIndex;
use super::endpoint::GuestView;
use super::endpoint::HostAddr;
use crate::PortForwardKey;
use inspect::Inspect;
use smoltcp::wire::EthernetAddress;
use std::time::Duration;
use std::time::Instant;

/// Identifies a port-remapped outbound flow from `guest_src` to `guest_dst`.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub(super) struct PortRemapKey {
    pub guest_src: GuestAddr,
    pub guest_dst: GuestAddr,
}

/// Role for an outbound UDP socket whose destination port was remapped to a
/// local forwarded socket's host bind port.
#[derive(Debug, Inspect)]
pub(super) struct PortRemapRole {
    #[inspect(display)]
    guest_src: GuestAddr,
    #[inspect(display)]
    guest_dst: GuestAddr,
    #[inspect(display)]
    host_bind: HostAddr,
    #[inspect(display)]
    guest_mac: EthernetAddress,
    #[inspect(display)]
    forward_key: PortForwardKey,
}

impl PortRemapRole {
    pub fn new(
        guest_src: GuestAddr,
        guest_dst: GuestAddr,
        host_bind: HostAddr,
        guest_mac: EthernetAddress,
        forward_key: PortForwardKey,
    ) -> Self {
        Self {
            guest_src,
            guest_dst,
            host_bind,
            guest_mac,
            forward_key,
        }
    }

    pub fn forward_key(&self) -> PortForwardKey {
        self.forward_key
    }

    /// Returns `true` if `guest_dst` used a virtual IP from `LocalAddrMap`.
    pub fn uses_virtual_ip(&self) -> bool {
        self.guest_dst.ip() != self.host_bind.ip()
    }
}

impl EndpointRole for PortRemapRole {
    fn is_ipv6(&self) -> bool {
        self.guest_src.is_ipv6()
    }

    fn is_alive(&self, now: Instant, last_activity: Instant, timeout: Duration) -> bool {
        now.duration_since(last_activity) <= timeout
    }

    fn keep_on_recv_error(&self) -> bool {
        false
    }

    fn translate_rx(
        &mut self,
        src: HostAddr,
        _now: Instant,
        _guest_sockets: &GuestSocketIndex,
        translator: &mut AddressTranslator<'_>,
    ) -> Option<GuestDelivery> {
        let (translated_src, guest_dst) = match translator.guest_view(src, self.guest_src.port()) {
            GuestView::Found { src, dst } => (src, dst),
            GuestView::NotFound => (GuestAddr(src.0), self.guest_src),
        };
        let guest_src = if src == self.host_bind {
            self.guest_dst
        } else {
            translated_src
        };
        Some(GuestDelivery {
            src: guest_src,
            dst: guest_dst,
            dst_mac: self.guest_mac,
        })
    }

    fn expire(&mut self, _now: Instant, _timeout: Duration, _guest_sockets: &GuestSocketIndex) {}

    fn on_local_addr_map_cleared(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IpVersion;
    use std::net::SocketAddr;
    use test_with_tracing::test;

    #[test]
    fn uses_virtual_ip_distinguishes_mapped_and_loopback_adapters() {
        let key = PortForwardKey::new(IpVersion::Ipv4, 53000);
        let mapped = PortRemapRole::new(
            GuestAddr(SocketAddr::from(([10, 0, 0, 2], 6000))),
            GuestAddr(SocketAddr::from(([10, 0, 0, 3], 53000))),
            HostAddr(SocketAddr::from(([127, 0, 0, 1], 5000))),
            EthernetAddress([0; 6]),
            key,
        );
        assert!(mapped.uses_virtual_ip());

        let loopback = PortRemapRole::new(
            GuestAddr(SocketAddr::from(([127, 0, 0, 1], 6000))),
            GuestAddr(SocketAddr::from(([127, 0, 0, 1], 53000))),
            HostAddr(SocketAddr::from(([127, 0, 0, 1], 5000))),
            EthernetAddress([0; 6]),
            key,
        );
        assert!(!loopback.uses_virtual_ip());
    }
}

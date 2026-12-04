// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Standard guest-initiated outbound UDP socket role (`OutboundRole`).
//!
//! Allocates one ephemeral host UDP socket per guest source address (`GuestAddr`)
//! and handles guest-initiated traffic whose destination port does not need
//! remapping:
//!
//! * **Guest -> external remote host** (any guest source port, including
//!   unsolicited outbound packets sent from a forwarded guest port `G`):
//!   `10.0.0.2:6000 -> 1.2.3.4:9000` leaves from host ephemeral port `E`, and
//!   replies return as `1.2.3.4:9000 -> 10.0.0.2:6000`.
//! * **Guest -> unforwarded host service (normal subnet NIC)**:
//!   `10.0.0.2:6000 -> 10.0.0.3:P` resolves via `LocalAddrMap` to
//!   `127.0.0.1:E -> 127.0.0.1:P`, and replies return as
//!   `10.0.0.3:P -> 10.0.0.2:6000`.
//! * **Guest -> unforwarded host `localhost` service (dedicated loopback NIC)**:
//!   `127.0.0.1:6000 -> 127.0.0.1:P` leaves as `127.0.0.1:E -> 127.0.0.1:P`,
//!   and replies return as `127.0.0.1:P -> 127.0.0.1:6000`.
//! * **Guest -> forwarded host port `H` directly** (whether `H == G` or
//!   `H != G`, on either NIC mode): sends directly to `127.0.0.1:H` so replies
//!   from the forwarded socket arrive back with source port `H` (matching what
//!   the guest addressed).
//!
//! Endpoints time out after `udp_timeout` of inactivity and count toward
//! `flow_limits.udp`.

use super::endpoint::AddressTranslator;
use super::endpoint::EndpointRole;
use super::endpoint::GuestAddr;
use super::endpoint::GuestDelivery;
use super::endpoint::GuestSocketIndex;
use super::endpoint::GuestView;
use super::endpoint::HostAddr;
use inspect::Inspect;
use smoltcp::wire::EthernetAddress;
use std::time::Duration;
use std::time::Instant;

/// Role for a standard outbound UDP socket carrying traffic originated by a
/// guest socket.
#[derive(Debug, Inspect)]
pub(super) struct OutboundRole {
    #[inspect(display)]
    guest: GuestAddr,
    #[inspect(display)]
    guest_mac: EthernetAddress,
}

impl OutboundRole {
    pub fn new(guest: GuestAddr, guest_mac: EthernetAddress) -> Self {
        Self { guest, guest_mac }
    }
}

impl EndpointRole for OutboundRole {
    fn is_ipv6(&self) -> bool {
        self.guest.is_ipv6()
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
        let (guest_src, guest_dst) = match translator.guest_view(src, self.guest.port()) {
            GuestView::Found { src, dst } => (src, dst),
            GuestView::NotFound => (GuestAddr(src.0), self.guest),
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

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

mod limits;

use super::*;
use crate::Consomme;
use crate::ConsommeParams;
use crate::IpVersion;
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

fn send_guest_udp_v6(
    access: &mut Access<'_, TestClient>,
    src: SocketAddrV6,
    dst: SocketAddrV6,
    payload: &[u8],
) {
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
}

async fn recv_guest_udp_v6(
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
    let mut consomme = create_consomme_with_timeout(Duration::from_millis(50));
    let mut client = TestClient::new(driver.clone());
    let guest_src = SocketAddrV4::new(consomme.params_mut().client_ip, 12345);
    let mut access = consomme.access(&mut client);

    let (host_peer, host_addr) = loopback_socket();
    let host_peer_reply = host_peer.try_clone().unwrap();

    send_guest_udp(&mut access, guest_src, host_addr, b"ping");
    let (data, ephemeral_src) = recv_udp(&driver, host_peer).await;
    assert_eq!(data, b"ping");

    pal_async::timer::PolledTimer::new(&*driver)
        .sleep(Duration::from_millis(100))
        .await;
    std::future::poll_fn(|cx| {
        access.poll(cx);
        Poll::Ready(())
    })
    .await;

    host_peer_reply.send_to(b"late", ephemeral_src).unwrap();
    pal_async::timer::PolledTimer::new(&*driver)
        .sleep(Duration::from_millis(20))
        .await;
    std::future::poll_fn(|cx| {
        access.poll(cx);
        Poll::Ready(())
    })
    .await;
    assert!(access.client.received_packets.lock().is_empty());
}

#[pal_async::async_test]
async fn test_udp_bind_duplicate_port(driver: DefaultDriver) {
    let driver = Arc::new(driver);
    let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
    let mut client = TestClient::new(driver);

    let guest_port = 6666;
    let (socket1, _) = loopback_socket();
    let (socket2, _) = loopback_socket();

    let mut access = consomme.access(&mut client);
    access
        .bind_udp_port(socket1.into(), guest_port)
        .expect("first bind should succeed");

    let err = access
        .bind_udp_port(socket2.into(), guest_port)
        .expect_err("duplicate bind should fail");
    assert!(
        matches!(err, BindError::PortAlreadyBound(_)),
        "error should be PortAlreadyBound"
    );
}

#[pal_async::async_test]
async fn test_udp_bind_same_port_different_families(driver: DefaultDriver) {
    let driver = Arc::new(driver);
    let guest_port = 6667;

    let (socket_v4, _) = loopback_socket();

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
    let published_v6: SocketAddr = socket_v6.local_addr().unwrap().as_socket().unwrap();

    let mut params = ConsommeParams::new().unwrap();
    params.udp_timeout = Duration::from_secs(30);
    params.allow_host_local_access = true;
    params.skip_ipv6_checks = true;
    params.client_ip_ipv6_routable = Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2));
    let mut consomme = Consomme::new(params);
    let mut client = TestClient::new(driver.clone());
    let mut access = consomme.access(&mut client);

    access
        .bind_udp_port(socket_v4.into(), guest_port)
        .expect("IPv4 bind should succeed");
    access
        .bind_udp_port(socket_v6, guest_port)
        .expect("IPv6 bind should succeed");

    access
        .unbind_udp_port(IpVersion::Ipv4, guest_port)
        .expect("IPv4 unbind should succeed");

    let sender_v6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    sender_v6.send_to(b"still-v6", published_v6).unwrap();
    let (_, dst, payload) = recv_guest_udp_v6(&driver, &mut access).await;
    assert_eq!(dst.port(), guest_port);
    assert_eq!(payload, b"still-v6");
}

/// Test that when a UDP packet arrives from a loopback sender, the source
/// IP forwarded to the guest is rewritten to a virtual address (not
/// 127.0.0.1), so the guest routes its reply through the virtual adapter.
#[pal_async::async_test]
async fn test_udp_port_forward_loopback_src_rewritten(driver: DefaultDriver) {
    let driver = Arc::new(driver);
    let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
    let client_ip: Ipv4Address = consomme.params_mut().client_ip;
    let mut client = TestClient::new(driver.clone());

    let (listener, host_addr) = loopback_socket();
    let guest_port = 5556;
    let mut access = consomme.access(&mut client);
    access
        .bind_udp_port(listener.into(), guest_port)
        .expect("bind should succeed");

    let (sender, _) = loopback_socket();
    sender.send_to(b"hello", host_addr).unwrap();

    let (src, dst, payload) = recv_guest_udp(&driver, &mut access).await;
    assert_eq!(payload, b"hello");
    assert_eq!(*dst.ip(), client_ip);
    assert_eq!(dst.port(), guest_port);
    assert!(
        !src.ip().is_loopback(),
        "forwarded UDP source IP should not be loopback, got {}",
        src.ip()
    );
    assert_ne!(
        *src.ip(),
        client_ip,
        "forwarded UDP source IP should not be the guest's own IP"
    );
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

    // Unrelated outbound traffic from the same guest socket still uses a
    // routable proxy socket.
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
                let (source, destination, received) = recv_guest_udp(&driver, &mut access).await;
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
    }
}

#[pal_async::async_test]
async fn test_udp_loopback_port_remap_replies(driver: DefaultDriver) {
    let driver = Arc::new(driver);
    for (loopback_adapter, publish_client) in [(true, false), (true, true), (false, false)] {
        let mut consomme = create_consomme_with_timeout(Duration::from_millis(50));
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

        if !publish_client {
            pal_async::timer::PolledTimer::new(&*driver)
                .sleep(Duration::from_millis(100))
                .await;
            std::future::poll_fn(|cx| {
                access.poll(cx);
                Poll::Ready(())
            })
            .await;

            send_guest_udp(&mut access, service, peer, b"after-expiry");
            assert!(
                access.client.received_packets.lock().is_empty(),
                "expired hairpin peer must not deliver replies back into the guest"
            );
        }
    }
}

#[pal_async::async_test]
async fn test_udp_clear_local_addr_map_drops_aliases(driver: DefaultDriver) {
    let driver = Arc::new(driver);

    // Normal subnet NIC: mapped virtual IP peer is dropped.
    {
        let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
        let mut client = TestClient::new(driver.clone());
        let mut access = consomme.access(&mut client);

        let (listener, published) = loopback_socket();
        let guest_port = 5557;
        access.bind_udp_port(listener.into(), guest_port).unwrap();
        let (host_client, _) = loopback_socket();
        host_client.set_nonblocking(true).unwrap();
        host_client.send_to(b"hello", published).unwrap();
        let (peer, service, _) = recv_guest_udp(&driver, &mut access).await;
        assert!(!peer.ip().is_loopback());

        access.get_mut().clear_local_addr_map();

        send_guest_udp(&mut access, service, peer, b"stale");
        pal_async::timer::PolledTimer::new(&*driver)
            .sleep(Duration::from_millis(20))
            .await;
        let mut buf = [0u8; 16];
        assert_eq!(
            host_client.recv_from(&mut buf).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }

    // Loopback NIC: unmapped 127.0.0.1 peer is kept.
    {
        let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
        consomme.params_mut().client_ip = Ipv4Addr::LOCALHOST;
        let mut client = TestClient::new(driver.clone());
        let mut access = consomme.access(&mut client);

        let (listener, published) = loopback_socket();
        let guest_port = 5557;
        access.bind_udp_port(listener.into(), guest_port).unwrap();
        let (host_client, _) = loopback_socket();
        host_client.send_to(b"hello", published).unwrap();
        let (peer, service, _) = recv_guest_udp(&driver, &mut access).await;
        assert_eq!(*peer.ip(), Ipv4Addr::LOCALHOST);

        access.get_mut().clear_local_addr_map();

        send_guest_udp(&mut access, service, peer, b"still-valid");
        let (reply, src) = recv_udp(&driver, host_client).await;
        assert_eq!(reply, b"still-valid");
        assert_eq!(src, published.into());
    }
}

#[pal_async::async_test]
async fn test_udp_forwarded_peer_eviction_lra(driver: DefaultDriver) {
    let driver = Arc::new(driver);
    let mut consomme = create_consomme_with_timeout(Duration::from_secs(30));
    consomme.params_mut().client_ip = Ipv4Addr::LOCALHOST;
    let mut client = TestClient::new(driver.clone());
    let mut access = consomme.access(&mut client);

    let (listener, _) = loopback_socket();
    let service = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5561);
    access
        .bind_udp_port(listener.into(), service.port())
        .unwrap();

    let client_addr = |i: u16| SocketAddrV4::new(Ipv4Addr::LOCALHOST, 20000 + i);
    let mut peers = Vec::with_capacity(MAX_PEERS_PER_LISTENER);
    for i in 0..MAX_PEERS_PER_LISTENER as u16 {
        send_guest_udp(&mut access, client_addr(i), service, b"req");
        let (peer, dst, _) = recv_guest_udp(&driver, &mut access).await;
        assert_eq!(dst, service);
        peers.push(peer);
    }

    // Ensure peer 0's timestamp advances past peer 1 so peer 1 is evicted.
    pal_async::timer::PolledTimer::new(&*driver)
        .sleep(Duration::from_millis(2))
        .await;
    send_guest_udp(&mut access, service, peers[0], b"touch");
    let (src, dst, data) = recv_guest_udp(&driver, &mut access).await;
    assert_eq!((src, dst), (service, client_addr(0)));
    assert_eq!(data, b"touch");

    let newest = client_addr(MAX_PEERS_PER_LISTENER as u16);
    send_guest_udp(&mut access, newest, service, b"new");
    let (newest_peer, _, _) = recv_guest_udp(&driver, &mut access).await;

    send_guest_udp(&mut access, service, peers[0], b"r0");
    let (src, dst, data) = recv_guest_udp(&driver, &mut access).await;
    assert_eq!((src, dst), (service, client_addr(0)));
    assert_eq!(data, b"r0");

    send_guest_udp(&mut access, service, newest_peer, b"rnew");
    let (src, dst, data) = recv_guest_udp(&driver, &mut access).await;
    assert_eq!((src, dst), (service, newest));
    assert_eq!(data, b"rnew");

    send_guest_udp(&mut access, service, peers[1], b"evicted");
    assert!(access.client.received_packets.lock().is_empty());
}

/// Replying to a closed host client triggers `WSAECONNRESET` on Windows; the
/// forwarded socket must still deliver packets from later host clients.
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

    let host_client = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    host_client.send_to(b"v6-host", published).unwrap();
    let (peer, service, payload) = recv_guest_udp_v6(&driver, &mut access).await;
    assert_eq!(payload, b"v6-host");
    assert_eq!(service, SocketAddrV6::new(guest_v6, guest_port, 0, 0));
    send_guest_udp_v6(&mut access, service, peer, b"v6-reply");
    let (reply, src) = recv_udp(&driver, host_client).await;
    assert_eq!(reply, b"v6-reply");
    assert_eq!(src, published);

    let guest_client = SocketAddrV6::new(guest_v6, 50060, 0, 0);
    send_guest_udp_v6(&mut access, guest_client, service, b"v6-hairpin");
    let (hairpin_peer, hairpin_dst, hairpin_req) = recv_guest_udp_v6(&driver, &mut access).await;
    assert_eq!(hairpin_req, b"v6-hairpin");
    assert_eq!(hairpin_dst, service);
    send_guest_udp_v6(&mut access, service, hairpin_peer, b"v6-hairpin-reply");
    let (reply_src, reply_dst, reply_data) = recv_guest_udp_v6(&driver, &mut access).await;
    assert_eq!((reply_src, reply_dst), (service, guest_client));
    assert_eq!(reply_data, b"v6-hairpin-reply");
}

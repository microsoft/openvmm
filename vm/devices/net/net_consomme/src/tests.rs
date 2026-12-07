// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use consomme::Client as _;
use guestmem::GuestMemory;
use net_backend::Endpoint as _;
use net_backend::TxMetadata;
use net_backend::TxSegmentType;
use net_backend::tests::Bufs;
use pal_async::DefaultDriver;
use smoltcp::wire::ArpOperation;
use smoltcp::wire::ArpPacket;
use smoltcp::wire::ArpRepr;
use smoltcp::wire::EthernetAddress;
use smoltcp::wire::EthernetFrame;
use smoltcp::wire::EthernetProtocol;
use smoltcp::wire::EthernetRepr;
use std::task::Waker;
use test_with_tracing::test;

fn gateway_arp_request(params: &ConsommeParams) -> Vec<u8> {
    let ethernet = EthernetRepr {
        src_addr: params.client_mac,
        dst_addr: EthernetAddress::BROADCAST,
        ethertype: EthernetProtocol::Arp,
    };
    let arp = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr: params.client_mac,
        source_protocol_addr: params.client_ip,
        target_hardware_addr: EthernetAddress::BROADCAST,
        target_protocol_addr: params.gateway_ip,
    };
    let mut bytes = vec![0; ethernet.buffer_len() + arp.buffer_len()];
    let mut frame = EthernetFrame::new_unchecked(&mut bytes);
    ethernet.emit(&mut frame);
    arp.emit(&mut ArpPacket::new_unchecked(frame.payload_mut()));
    bytes
}

#[pal_async::async_test]
async fn quiesce_drains_accepted_work_and_resume_reopens_input(driver: DefaultDriver) {
    let params = ConsommeParams::new().unwrap();
    let request = gateway_arp_request(&params);
    let (mut endpoint, control) = ConsommeEndpoint::new_dynamic(params);
    let mut queues = Vec::new();
    endpoint
        .get_queues(
            vec![QueueConfig {
                driver: Box::new(driver),
                enabled_rx_offloads: Default::default(),
            }],
            None,
            &mut queues,
        )
        .await
        .unwrap();
    let mut queue = queues.pop().unwrap();
    let mut pool = Bufs::new(GuestMemory::allocate(16 * 1024));
    pool.guest_memory().write_at(0, &request).unwrap();
    let segment = |id| TxSegment {
        ty: TxSegmentType::Head(TxMetadata {
            id: TxId(id),
            segment_count: 1,
            len: request.len() as u32,
            ..Default::default()
        }),
        gpa: 0,
        len: request.len() as u32,
    };
    queue.rx_avail(&mut pool, &[RxId(1), RxId(2)]);
    assert_eq!(
        queue.tx_avail(&mut pool, &[segment(5)]).unwrap(),
        (false, 1)
    );

    // Draining the already accepted ARP request produces both its TX
    // completion and a reply in the first posted RX buffer.
    assert_eq!(
        queue.quiesce(&mut pool).await.unwrap(),
        QueueQuiesceResult {
            rx_ready: 1,
            tx_ready: 1
        }
    );
    let mut cx = Context::from_waker(Waker::noop());
    let mut update = std::pin::pin!(control.update_state(Box::new(|_| {})));
    assert!(update.as_mut().poll(&mut cx).is_pending());
    assert!(queue.poll_ready(&mut cx, &mut pool).is_ready());
    let mut tx = [TxId(0)];
    assert_eq!(queue.tx_poll(&mut pool, &mut tx).unwrap(), 1);
    assert_eq!(tx[0].0, 5);
    assert!(queue.poll_ready(&mut cx, &mut pool).is_ready());
    let mut rx = [RxId(0)];
    assert_eq!(queue.rx_poll(&mut pool, &mut rx).unwrap(), 1);
    assert_eq!(rx[0].0, 1);
    queue.rx_avail(&mut pool, &[RxId(3)]);
    assert!(queue.poll_ready(&mut cx, &mut pool).is_pending());
    assert!(update.as_mut().poll(&mut cx).is_pending());

    // Roll back. Neither the unused pre-quiesce buffer (2) nor the buffer
    // posted while quiesced (3) may be used for the next reply.
    queue.resume().unwrap();
    queue.rx_avail(&mut pool, &[RxId(4)]);
    assert_eq!(
        queue.tx_avail(&mut pool, &[segment(6)]).unwrap(),
        (false, 1)
    );
    assert!(queue.poll_ready(&mut cx, &mut pool).is_ready());
    assert!(matches!(update.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(queue.rx_poll(&mut pool, &mut rx).unwrap(), 1);
    assert_eq!(rx[0].0, 4);
    assert_eq!(queue.tx_poll(&mut pool, &mut tx).unwrap(), 1);
    assert_eq!(tx[0].0, 6);
}

#[pal_async::async_test]
async fn receive_gso_metadata(driver: DefaultDriver) {
    for ipv6 in [false, true] {
        let start = if ipv6 { 54 } else { 34 };
        let header_len = start + 24;
        let mut header = vec![0; header_len];
        header[start + 12] = 6 << 4;
        let payload = vec![0xa5; 3001];
        let mut pool = Bufs::new(GuestMemory::allocate(65536));
        pool.set_capacity(RxId(0), 65536);
        let mut state = QueueState {
            rx_avail: [RxId(0)].into(),
            rx_ready: VecDeque::new(),
            tx_avail: VecDeque::new(),
            tx_ready: VecDeque::new(),
            tx_scratch: Vec::new(),
        };
        let mut stats = Stats::default();
        let mut client = Client {
            state: &mut state,
            stats: &mut stats,
            driver: &driver,
            pool: &mut pool,
            enabled_rx_offloads: RxOffloadSupport {
                checksum: true,
                tcpv4_gso: !ipv6,
                tcpv6_gso: ipv6,
                vlan_strip: false,
            },
        };
        client.recv_segments(
            &[&header, &payload[..1], &payload[1..]],
            &ChecksumState {
                ipv4: !ipv6,
                tcp: true,
                udp: false,
                partial: true,
                tso: Some(1460),
                gso: None,
            },
        );
        let metadata = pool.rx_metadata(RxId(0)).unwrap();
        assert_eq!(metadata.len, header_len + payload.len());
        assert_eq!(metadata.l4_protocol, L4Protocol::Tcp);
        assert_eq!(metadata.l4_checksum, RxChecksumState::Unknown);
        assert_eq!(
            metadata.ip_checksum,
            if ipv6 {
                RxChecksumState::Unknown
            } else {
                RxChecksumState::Good
            }
        );
        let gso = metadata.offload.gso().unwrap();
        assert_eq!(
            gso.protocol,
            if ipv6 {
                RxGsoProtocol::TcpV6
            } else {
                RxGsoProtocol::TcpV4
            }
        );
        assert_eq!(gso.header_len as usize, header_len);
        assert_eq!(gso.max_segment_size, 1460);
        let checksum = metadata.offload.checksum_metadata().unwrap();
        assert_eq!(checksum.start as usize, start);
        assert_eq!(checksum.offset, 16);
        assert_eq!(state.rx_ready.pop_front().unwrap().0, 0);
        let mut packet = vec![0; metadata.len];
        pool.guest_memory().read_at(0, &mut packet).unwrap();
        assert_eq!(&packet[..header_len], header);
        assert_eq!(&packet[header_len..], payload);
    }
}

#[pal_async::async_test]
async fn receive_partial_checksum_metadata_without_gso(driver: DefaultDriver) {
    for ipv6 in [false, true] {
        for tcp in [false, true] {
            for partial in [false, true] {
                let start = if ipv6 { 54 } else { 34 };
                let header_len = start + if tcp { 20 } else { 8 };
                let packet = vec![0xa5; header_len + 101];
                let mut pool = Bufs::new(GuestMemory::allocate(4096));
                pool.set_capacity(RxId(0), 1514);
                let mut state = QueueState {
                    rx_avail: [RxId(0)].into(),
                    rx_ready: VecDeque::new(),
                    tx_avail: VecDeque::new(),
                    tx_ready: VecDeque::new(),
                    tx_scratch: Vec::new(),
                };
                let mut stats = Stats::default();
                let mut client = Client {
                    state: &mut state,
                    stats: &mut stats,
                    driver: &driver,
                    pool: &mut pool,
                    enabled_rx_offloads: RxOffloadSupport {
                        checksum: partial,
                        ..Default::default()
                    },
                };
                client.recv_segments(
                    &[&packet[..header_len], &packet[header_len..]],
                    &ChecksumState {
                        ipv4: !ipv6,
                        tcp,
                        udp: !tcp,
                        partial,
                        tso: None,
                        gso: None,
                    },
                );
                let metadata = pool.rx_metadata(RxId(0)).unwrap();
                assert_eq!(metadata.len, packet.len());
                assert_eq!(
                    metadata.l4_protocol,
                    if tcp {
                        L4Protocol::Tcp
                    } else {
                        L4Protocol::Udp
                    }
                );
                assert_eq!(
                    metadata.l4_checksum,
                    if partial {
                        RxChecksumState::Unknown
                    } else {
                        RxChecksumState::Good
                    }
                );
                assert!(metadata.offload.gso().is_none());
                if partial {
                    let checksum = metadata.offload.checksum_metadata().unwrap();
                    assert_eq!(checksum.start as usize, start);
                    assert_eq!(checksum.offset, if tcp { 16 } else { 6 });
                } else {
                    assert!(metadata.offload.checksum_metadata().is_none());
                }
                assert_eq!(state.rx_ready.pop_front().unwrap().0, 0);
                let mut received = vec![0; packet.len()];
                pool.guest_memory().read_at(0, &mut received).unwrap();
                assert_eq!(received, packet);
            }
        }
    }
}

#[pal_async::async_test]
async fn receive_gso_requires_negotiated_checksum_and_ip_version(driver: DefaultDriver) {
    let mut pool = Bufs::new(GuestMemory::empty());
    let mut state = QueueState {
        rx_avail: VecDeque::new(),
        rx_ready: VecDeque::new(),
        tx_avail: VecDeque::new(),
        tx_ready: VecDeque::new(),
        tx_scratch: Vec::new(),
    };
    let mut stats = Stats::default();
    for checksum in [false, true] {
        for tcpv4_gso in [false, true] {
            for tcpv6_gso in [false, true] {
                let client = Client {
                    state: &mut state,
                    stats: &mut stats,
                    driver: &driver,
                    pool: &mut pool,
                    enabled_rx_offloads: RxOffloadSupport {
                        checksum,
                        tcpv4_gso,
                        tcpv6_gso,
                        vlan_strip: false,
                    },
                };
                assert_eq!(client.rx_checksum_supported(), checksum);
                assert_eq!(client.rx_gso_supported(false), checksum && tcpv4_gso);
                assert_eq!(client.rx_gso_supported(true), checksum && tcpv6_gso);
            }
        }
    }
}

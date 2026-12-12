// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(test)]

use crate::GuestDmaMode;
use crate::ManaEndpoint;
use crate::ManaTestConfiguration;
use crate::QueueStats;
use async_trait::async_trait;
use chipset_device::mmio::ExternallyManagedMmioIntercepts;
use gdma::VportConfig;
use gdma_defs::bnic::ManaQueryDeviceCfgResp;
use inspect::InspectMut;
use inspect_counters::Counter;
use mana_driver::mana::ManaDevice;
use mesh::CancelContext;
use mesh::CancelReason;
use net_backend::BufferAccess;
use net_backend::Endpoint;
use net_backend::QueueConfig;
use net_backend::RxId;
use net_backend::TxId;
use net_backend::TxSegment;
use net_backend::VlanMetadata;
use net_backend::loopback::LoopbackEndpoint;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pci_core::msi::MsiConnection;
use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Duration;
use test_with_tracing::test;
use user_driver_emulated_mock::DeviceTestMemory;
use user_driver_emulated_mock::EmulatedDevice;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;

const IPV4_HEADER_LENGTH: usize = 54;
const IPV4_VLAN_HEADER_LENGTH: usize = 58;
const MAX_GDMA_SGE_PER_TX_PACKET: usize = 31;

struct TxPacketBuilder {
    /// Tracks segments for all the packets
    segments: Vec<TxSegment>,
    /// Total length of all the segments
    total_len: u64,
    /// Tracks the length of each packet. The length of this vector is the number of packets.
    pkt_len: Vec<u64>,
}

impl TxPacketBuilder {
    fn new() -> Self {
        Self {
            segments: Vec::new(),
            total_len: 0,
            pkt_len: Vec::new(),
        }
    }

    fn push(&mut self, segment: TxSegment) {
        self.total_len += segment.len as u64;
        if let net_backend::TxSegmentType::Head(metadata) = &segment.ty {
            self.pkt_len.push(metadata.len as u64);
        }
        self.segments.push(segment);
    }

    fn packet_data(&self) -> Vec<u8> {
        (0..self.total_len).map(|v| v as u8).collect::<Vec<u8>>()
    }

    fn data_len(&self) -> u64 {
        self.total_len
    }

    fn segments(&self) -> &[TxSegment] {
        &self.segments
    }
}

/// Constructs a mana emulator backed by the loopback endpoint, then hooks a
/// mana driver up to it, puts the net_mana endpoint on top of that, and
/// ensures that packets can be sent and received.
#[async_test]
async fn test_endpoint_direct_dma(driver: DefaultDriver) {
    // 1 segment of 1138 bytes
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        1138,
        1,
        false, // LSO?
        None,  // Test config
        None,  // Default expected stats
    )
    .await;

    // 10 segments of 113 bytes each == 1130
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        1130,
        10,
        false, // LSO?
        None,  // Test config
        None,  // Default expected stats
    )
    .await;
}

#[async_test]
async fn test_endpoint_bounce_buffer(driver: DefaultDriver) {
    // 1 segment of 1138 bytes
    send_test_packet(
        driver,
        GuestDmaMode::BounceBuffer,
        1138,
        1,
        false, // LSO?
        None,  // Test config
        None,  // Default expected stats
    )
    .await;
}

#[async_test]
async fn test_segment_coalescing(driver: DefaultDriver) {
    // 34 segments of 60 bytes each == 2040
    send_test_packet(
        driver,
        GuestDmaMode::DirectDma,
        2040,
        34,
        false, // LSO?
        None,  // Test config
        None,  // Default expected stats
    )
    .await;
}

#[async_test]
async fn test_segment_coalescing_many(driver: DefaultDriver) {
    // 128 segments of 16 bytes each == 2048
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        2048,
        128,
        false, // LSO?
        None,  // Test config
        None,  // Default expected stats
    )
    .await;
}

#[async_test]
async fn test_packet_header_gt_head(driver: DefaultDriver) {
    let num_segments = 32;
    let packet_len = num_segments * (IPV4_HEADER_LENGTH - 10);
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        false, // LSO?
        None,  // Test config
        None,  // Default expected stats
    )
    .await;
}

#[async_test]
async fn test_lso_header_eq_head(driver: DefaultDriver) {
    // For the header (i.e. protocol) length to be equal to the head segment, make
    // the segment length equal to the protocol header length.
    let segment_len = IPV4_HEADER_LENGTH;
    let num_segments = MAX_GDMA_SGE_PER_TX_PACKET - 10;
    let packet_len = num_segments * segment_len;
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        true, // LSO?
        None, // Test config
        None, // Default expected stats
    )
    .await;

    // Caolescing test
    let num_segments = MAX_GDMA_SGE_PER_TX_PACKET + 1;
    let packet_len = num_segments * segment_len;
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        true, // LSO?
        None, // Test config
        None, // Default expected stats
    )
    .await;
}

#[async_test]
async fn test_lso_header_lt_head(driver: DefaultDriver) {
    // For the header (i.e. protocol) length to be less than the head segment, make
    // the segment length greater than the protocol header length to force the header
    // to fit in the first segment.
    let segment_len = IPV4_HEADER_LENGTH + 6;
    let num_segments = MAX_GDMA_SGE_PER_TX_PACKET - 10;
    let packet_len = num_segments * segment_len;
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        true, // LSO?
        None, // Test config
        None, // Default expected stats
    )
    .await;

    // Coalescing test
    let num_segments = MAX_GDMA_SGE_PER_TX_PACKET + 1;
    let packet_len = num_segments * segment_len;
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        true, // LSO?
        None, // Test config
        None, // Default expected stats
    )
    .await;
}

#[async_test]
async fn test_lso_header_gt_head(driver: DefaultDriver) {
    // For the header (i.e. protocol) length to be greater than the head segment, make
    // the segment length smaller than the protocol header length to force the header
    // to not fit in the first segment.
    let segment_len = IPV4_HEADER_LENGTH - 5;
    let num_segments = MAX_GDMA_SGE_PER_TX_PACKET - 10;
    let packet_len = num_segments * segment_len;
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        true, // LSO?
        None, // Test config
        None, // Default expected stats
    )
    .await;

    // Coalescing test
    let num_segments = MAX_GDMA_SGE_PER_TX_PACKET + 1;
    let packet_len = num_segments * segment_len;
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        true, // LSO?
        None, // Test config
        None, // Default expected stats
    )
    .await;
}

#[async_test]
async fn test_lso_split_header(driver: DefaultDriver) {
    // Invalid split header with header missing bytes (packet should get dropped).
    // Keep the total packet length less than the protocol header length.
    let segment_len = 1;
    let num_segments = IPV4_HEADER_LENGTH - 10;
    let packet_len = num_segments * segment_len;
    let expected_stats = Some(QueueStats {
        tx_packets: Counter::new(),
        rx_packets: Counter::new(),
        tx_errors: Counter::new(),
        rx_errors: Counter::new(),
        ..Default::default()
    });
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        true, // LSO?
        None, // Test config
        expected_stats,
    )
    .await;

    // Excessive splitting of the header, but keep the total packet length
    // the same as the protocol header length. The header should get coalesced
    // correctly back to one segment. With LSO, packet with one segment is
    // invalid and the expected result is that the packet gets dropped.
    let segment_len = 1;
    let num_segments = IPV4_HEADER_LENGTH;
    let packet_len = num_segments * segment_len;
    let expected_stats = Some(QueueStats {
        tx_packets: Counter::new(),
        rx_packets: Counter::new(),
        tx_errors: Counter::new(),
        rx_errors: Counter::new(),
        ..Default::default()
    });
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        true, // LSO?
        None, // Test config
        expected_stats,
    )
    .await;

    // Excessive splitting of the header, but total segment will be more than
    // one after coalescing. The packet should be accepted.
    let segment_len = 1;
    let num_segments = IPV4_HEADER_LENGTH + 10;
    let packet_len = num_segments * segment_len;
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        true, // LSO?
        None, // Test config
        None, // Default expected stats
    )
    .await;

    // Split headers such that the last header has both header and payload bytes.
    // i.e. The header should not evenly split into segments.
    let segment_len = 5;
    assert!(!IPV4_HEADER_LENGTH.is_multiple_of(segment_len));
    let num_segments = IPV4_HEADER_LENGTH + 10;
    let packet_len = num_segments * segment_len;
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        true, // LSO?
        None, // Test config
        None, // Default expected stats
    )
    .await;
}

#[async_test]
async fn test_lso_segment_coalescing_only_header(driver: DefaultDriver) {
    let segment_len = IPV4_HEADER_LENGTH;
    let num_segments = 1;
    let packet_len = num_segments * segment_len;
    // An LSO packet without any payload is considered bad packet and should be dropped.
    let expected_stats = Some(QueueStats {
        tx_packets: Counter::new(),
        rx_packets: Counter::new(),
        tx_errors: Counter::new(),
        rx_errors: Counter::new(),
        ..Default::default()
    });
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        true, // LSO?
        None, // Test config
        expected_stats,
    )
    .await;

    // Allow LSO with only header segment for test coverage and check that it
    // results in error stats incremented.
    let mut expected_stats = Some(QueueStats {
        tx_packets: Counter::new(),
        rx_packets: Counter::new(),
        tx_errors: Counter::new(),
        rx_errors: Counter::new(),
        ..Default::default()
    });

    expected_stats.as_mut().unwrap().tx_errors.add(1);
    let test_config = Some(ManaTestConfiguration {
        allow_lso_pkt_with_one_sge: true,
    });
    send_test_packet(
        driver.clone(),
        GuestDmaMode::DirectDma,
        packet_len,
        num_segments,
        true, // LSO?
        test_config,
        expected_stats,
    )
    .await;
}

// Tests for multiple packets in a single Tx call.
#[async_test]
async fn test_multi_packet(driver: DefaultDriver) {
    let mut num_packets = 0;
    let mut pkt_builder = TxPacketBuilder::new();
    let packet_len = 550;
    let num_segments = 1;
    let enable_lso = false;
    build_tx_segments(packet_len, num_segments, enable_lso, &mut pkt_builder);
    num_packets += 1;

    // Coalescing
    let packet_len = 2040;
    let num_segments = MAX_GDMA_SGE_PER_TX_PACKET + 3;
    build_tx_segments(packet_len, num_segments, enable_lso, &mut pkt_builder);
    num_packets += 1;

    // Split headers
    let segment_len = 1;
    let num_segments = IPV4_HEADER_LENGTH - 10;
    let packet_len = num_segments * segment_len;
    build_tx_segments(packet_len, num_segments, enable_lso, &mut pkt_builder);
    num_packets += 1;

    let packet_len = 650;
    let num_segments = 10;
    build_tx_segments(packet_len, num_segments, enable_lso, &mut pkt_builder);
    num_packets += 1;

    let mut expected_stats = QueueStats {
        ..Default::default()
    };
    expected_stats.tx_packets.add(num_packets);
    expected_stats.rx_packets.add(num_packets);

    send_test_packet_multi(
        driver.clone(),
        GuestDmaMode::DirectDma,
        &mut pkt_builder,
        None,                 // Test config
        Some(expected_stats), // Default expected stats
    )
    .await;
}

// Tests for multiple LSO packets in a single Tx call.
#[async_test]
async fn test_multi_lso_packet(driver: DefaultDriver) {
    let mut num_packets = 0;
    let enable_lso = true;
    let mut pkt_builder = TxPacketBuilder::new();
    // Header equals head segment.
    let segment_len = IPV4_HEADER_LENGTH;
    let num_segments = MAX_GDMA_SGE_PER_TX_PACKET - 10;
    let packet_len = segment_len * num_segments;
    build_tx_segments(packet_len, num_segments, enable_lso, &mut pkt_builder);
    num_packets += 1;

    // Coalescing
    let num_segments = MAX_GDMA_SGE_PER_TX_PACKET + 1;
    let packet_len = num_segments * segment_len;
    build_tx_segments(packet_len, num_segments, enable_lso, &mut pkt_builder);
    num_packets += 1;

    // Excessive splitting of split headers
    let segment_len = 1;
    let num_segments = IPV4_HEADER_LENGTH + 10;
    let packet_len = num_segments * segment_len;
    build_tx_segments(packet_len, num_segments, enable_lso, &mut pkt_builder);
    num_packets += 1;

    // Header greater than head segment.
    let segment_len = IPV4_HEADER_LENGTH - 5;
    let num_segments = MAX_GDMA_SGE_PER_TX_PACKET - 10;
    let packet_len = num_segments * segment_len;
    build_tx_segments(packet_len, num_segments, enable_lso, &mut pkt_builder);
    num_packets += 1;

    let mut expected_stats = QueueStats {
        ..Default::default()
    };
    expected_stats.tx_packets.add(num_packets);
    expected_stats.rx_packets.add(num_packets);

    send_test_packet_multi(
        driver.clone(),
        GuestDmaMode::DirectDma,
        &mut pkt_builder,
        None,                 // Test config
        Some(expected_stats), // Default expected stats
    )
    .await;
}

// Tests for multiple mixed (LSO and non-LSO) packets in a single Tx call.
#[async_test]
async fn test_multi_mixed_packet(driver: DefaultDriver) {
    let mut num_packets = 0;
    let mut pkt_builder = TxPacketBuilder::new();

    // Simple non-LSO packet
    let packet_len = 550;
    let num_segments = 1;
    build_tx_segments(packet_len, num_segments, false, &mut pkt_builder);
    num_packets += 1;

    // Excessive splitting of split headers for LSO packet
    let segment_len = 1;
    let num_segments = IPV4_HEADER_LENGTH + 10;
    let packet_len = num_segments * segment_len;
    build_tx_segments(packet_len, num_segments, true, &mut pkt_builder);
    num_packets += 1;

    // Coalescing for non-LSO packet
    let packet_len = 2040;
    let num_segments = MAX_GDMA_SGE_PER_TX_PACKET + 3;
    build_tx_segments(packet_len, num_segments, false, &mut pkt_builder);
    num_packets += 1;

    // Finish with a LSO packet.
    let segment_len = IPV4_HEADER_LENGTH - 5;
    let num_segments = MAX_GDMA_SGE_PER_TX_PACKET - 10;
    let packet_len = num_segments * segment_len;
    build_tx_segments(packet_len, num_segments, true, &mut pkt_builder);
    num_packets += 1;

    let mut expected_stats = QueueStats {
        ..Default::default()
    };
    expected_stats.tx_packets.add(num_packets);
    expected_stats.rx_packets.add(num_packets);

    send_test_packet_multi(
        driver.clone(),
        GuestDmaMode::DirectDma,
        &mut pkt_builder,
        None,                 // Test config
        Some(expected_stats), // Default expected stats
    )
    .await;
}

/// A loopback endpoint that records whether it was asked for the VLAN tag out of band.
#[derive(InspectMut)]
#[inspect(skip)]
struct VlanRecordingEndpoint {
    inner: LoopbackEndpoint,
    vlan: Arc<AtomicBool>,
}

#[async_trait]
impl Endpoint for VlanRecordingEndpoint {
    fn endpoint_type(&self) -> &'static str {
        "vlan-recording"
    }

    async fn get_queues(
        &mut self,
        config: Vec<QueueConfig>,
        rss: Option<&net_backend::RssConfig<'_>>,
        queues: &mut Vec<Box<dyn net_backend::Queue>>,
    ) -> anyhow::Result<()> {
        self.vlan
            .store(config[0].enabled_rx_offloads.vlan_strip, Ordering::Relaxed);
        self.inner.get_queues(config, rss, queues).await
    }

    async fn stop(&mut self) {
        self.inner.stop().await
    }

    fn is_ordered(&self) -> bool {
        self.inner.is_ordered()
    }
}

/// The guest reads the tag from the completion, so the backend has to take it out of the frame.
#[async_test]
async fn test_backend_is_asked_for_the_vlan_tag_out_of_band(driver: DefaultDriver) {
    let pages = 256; // 1MB
    let mem = DeviceTestMemory::new(pages * 2, true, "test_vlan_out_of_band");
    let vlan = Arc::new(AtomicBool::new(false));
    let msi_conn = MsiConnection::new();
    let device = gdma::GdmaDevice::new(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        mem.guest_memory(),
        &msi_conn.target(),
        vec![VportConfig {
            mac_address: [1, 2, 3, 4, 5, 6].into(),
            endpoint: Box::new(VlanRecordingEndpoint {
                inner: LoopbackEndpoint::new(),
                vlan: vlan.clone(),
            }),
        }],
        &mut ExternallyManagedMmioIntercepts,
    );
    let device = EmulatedDevice::new(device, msi_conn, mem.dma_client());
    let dev_config = ManaQueryDeviceCfgResp {
        pf_cap_flags1: 0.into(),
        pf_cap_flags2: 0,
        pf_cap_flags3: 0,
        pf_cap_flags4: 0,
        max_num_vports: 1,
        reserved: 0,
        max_num_eqs: 64,
        adapter_mtu: 0,
        reserved2: 0,
        adapter_link_speed_mbps: 0,
    };
    let thing = ManaDevice::new(&driver, device, 1, 1, None).await.unwrap();
    let vport = thing.new_vport(0, None, &dev_config).await.unwrap();
    let mut endpoint = ManaEndpoint::new(driver.clone(), vport, GuestDmaMode::DirectDma).await;
    let mut queues = Vec::new();
    endpoint
        .get_queues(
            vec![QueueConfig {
                driver: Box::new(driver.clone()),
                enabled_rx_offloads: Default::default(),
            }],
            None,
            &mut queues,
        )
        .await
        .unwrap();
    assert!(vlan.load(Ordering::Relaxed));
}

#[async_test]
async fn test_vport_with_query_filter_state(driver: DefaultDriver) {
    let pages = 512; // 2MB
    let mem = DeviceTestMemory::new(pages, false, "test_vport_with_query_filter_state");
    let msi_conn = MsiConnection::new();
    let device = gdma::GdmaDevice::new(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        mem.guest_memory(),
        &msi_conn.target(),
        vec![VportConfig {
            mac_address: [1, 2, 3, 4, 5, 6].into(),
            endpoint: Box::new(LoopbackEndpoint::new()),
        }],
        &mut ExternallyManagedMmioIntercepts,
    );
    let dma_client = mem.dma_client();
    let device = EmulatedDevice::new(device, msi_conn, dma_client);
    let cap_flags1 = gdma_defs::bnic::BasicNicDriverFlags::new().with_query_filter_state(1);
    let dev_config = ManaQueryDeviceCfgResp {
        pf_cap_flags1: cap_flags1,
        pf_cap_flags2: 0,
        pf_cap_flags3: 0,
        pf_cap_flags4: 0,
        max_num_vports: 1,
        reserved: 0,
        max_num_eqs: 64,
        adapter_mtu: 0,
        reserved2: 0,
        adapter_link_speed_mbps: 0,
    };
    let thing = ManaDevice::new(&driver, device, 1, 1, None).await.unwrap();
    let _ = thing.new_vport(0, None, &dev_config).await.unwrap();
}

/// Verifies that the link speed queried from the adapter via the full driver
/// stack is reported correctly through `dev_config().link_speed_bps()`,
/// `vport.link_speed_bps()`, and `endpoint.link_speed()`.
///
/// The emulated GDMA device returns `adapter_link_speed_mbps = 0`, so the
/// driver-stack path exercises the 200 Gbps fallback.
#[async_test]
async fn test_link_speed_default(driver: DefaultDriver) {
    // Verify that a non-zero adapter_link_speed_mbps is converted to bps
    // correctly, without going through the driver stack.
    let dev_config_nonzero = ManaQueryDeviceCfgResp {
        pf_cap_flags1: 0.into(),
        pf_cap_flags2: 0,
        pf_cap_flags3: 0,
        pf_cap_flags4: 0,
        max_num_vports: 1,
        reserved: 0,
        max_num_eqs: 64,
        adapter_mtu: 0,
        reserved2: 0,
        adapter_link_speed_mbps: 100 * 1000, // 100 Gbps
    };
    assert_eq!(
        dev_config_nonzero.link_speed_bps(),
        100 * 1000 * 1000 * 1000
    );

    // Now exercise the full driver stack. The emulated GDMA device returns
    // adapter_link_speed_mbps = 0, so the 200 Gbps fallback is expected
    // throughout.
    const FALLBACK_LINK_SPEED_BPS: u64 = 200 * 1000 * 1000 * 1000;

    let pages = 512; // 2MB
    let mem = DeviceTestMemory::new(pages, false, "test_link_speed_default");
    let msi_conn = MsiConnection::new();
    let device = gdma::GdmaDevice::new(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        mem.guest_memory(),
        &msi_conn.target(),
        vec![VportConfig {
            mac_address: [1, 2, 3, 4, 5, 6].into(),
            endpoint: Box::new(LoopbackEndpoint::new()),
        }],
        &mut ExternallyManagedMmioIntercepts,
    );
    let device = EmulatedDevice::new(device, msi_conn, mem.dma_client());

    let mana_device = ManaDevice::new(&driver, device, 1, 1, None).await.unwrap();

    // Verify the link speed as seen in the device config populated by
    // query_dev_config() during ManaDevice::new().
    assert_eq!(
        mana_device.dev_config().link_speed_bps(),
        FALLBACK_LINK_SPEED_BPS
    );

    let vport = mana_device
        .new_vport(
            0,
            None,
            &ManaQueryDeviceCfgResp {
                pf_cap_flags1: 0.into(),
                pf_cap_flags2: 0,
                pf_cap_flags3: 0,
                pf_cap_flags4: 0,
                max_num_vports: 1,
                reserved: 0,
                max_num_eqs: 64,
                adapter_mtu: 0,
                reserved2: 0,
                adapter_link_speed_mbps: 0,
            },
        )
        .await
        .unwrap();

    // The vport inherits the link speed from the ManaDevice (emulator value).
    assert_eq!(vport.link_speed_bps(), FALLBACK_LINK_SPEED_BPS);

    // Verify it is also surfaced correctly through the Endpoint trait.
    let mut endpoint = ManaEndpoint::new(driver.clone(), vport, GuestDmaMode::DirectDma).await;
    assert_eq!(endpoint.link_speed(), FALLBACK_LINK_SPEED_BPS);
    endpoint.stop().await;
}

/// Verifies that a link speed configured on the emulated GDMA device propagates
/// through the full net_mana driver stack: `dev_config().link_speed_bps()`,
/// `vport.link_speed_bps()`, and `endpoint.link_speed()`.
#[async_test]
async fn test_link_speed_expected(driver: DefaultDriver) {
    verify_link_speed_expected(driver, 400 * 1000).await; // 400 Gbps
}

async fn verify_link_speed_expected(driver: DefaultDriver, link_speed_mbps: u32) {
    let link_speed_bps = link_speed_mbps as u64 * 1000 * 1000;

    let pages = 512;
    let mem = DeviceTestMemory::new(pages, false, "test_link_speed_expected");
    let msi_conn = MsiConnection::new();
    let device = gdma::GdmaDevice::new_with_config(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        mem.guest_memory(),
        &msi_conn.target(),
        vec![VportConfig {
            mac_address: [1, 2, 3, 4, 5, 6].into(),
            endpoint: Box::new(LoopbackEndpoint::new()),
        }],
        &mut ExternallyManagedMmioIntercepts,
        gdma::BnicConfig {
            adapter_link_speed_mbps: link_speed_mbps,
        },
    );
    let device = EmulatedDevice::new(device, msi_conn, mem.dma_client());

    let thing = ManaDevice::new(&driver, device, 1, 1, None).await.unwrap();

    // Layer 1: dev_config stored on ManaDevice.
    assert_eq!(
        thing.dev_config().link_speed_bps(),
        link_speed_bps,
        "dev_config().link_speed_bps() should reflect the configured link speed"
    );

    let vport_dev_config = ManaQueryDeviceCfgResp {
        pf_cap_flags1: 0.into(),
        pf_cap_flags2: 0,
        pf_cap_flags3: 0,
        pf_cap_flags4: 0,
        max_num_vports: 1,
        reserved: 0,
        max_num_eqs: 64,
        adapter_mtu: 0,
        reserved2: 0,
        adapter_link_speed_mbps: 0,
    };
    let vport = thing.new_vport(0, None, &vport_dev_config).await.unwrap();

    // Layer 2: vport derives its link speed from the stored dev_config,
    // not from the per-call vport_dev_config.
    assert_eq!(
        vport.link_speed_bps(),
        link_speed_bps,
        "vport.link_speed_bps() should reflect the configured link speed"
    );

    // Layer 3: ManaEndpoint surfaces it via the Endpoint trait.
    let mut endpoint = ManaEndpoint::new(driver.clone(), vport, GuestDmaMode::DirectDma).await;
    assert_eq!(
        endpoint.link_speed(),
        link_speed_bps,
        "endpoint.link_speed() should reflect the configured link speed"
    );
    endpoint.stop().await;
}

#[async_test]
async fn test_rx_error_handling(driver: DefaultDriver) {
    // Send a packet larger than the 2048-byte RX buffer, causing the GDMA BNIC emulator
    // to return CQE_RX_TRUNCATED, exercising the rx_poll error path.
    let expected_num_tx_packets = 1;
    let expected_num_rx_packets = 0;
    let num_segments = 1;
    let packet_len = 4096; // Exceeds the 2048-byte RX buffer

    let mut pkt_builder = TxPacketBuilder::new();
    build_tx_segments(packet_len, num_segments, false, &mut pkt_builder);

    let (stats, _) = test_endpoint(
        driver,
        GuestDmaMode::DirectDma,
        &pkt_builder,
        expected_num_tx_packets,
        expected_num_rx_packets,
        ManaTestConfiguration::default(),
    )
    .await;

    assert_eq!(stats.rx_errors.get(), 1, "rx_errors should increase");
    assert_eq!(stats.rx_packets.get(), 0, "rx_packets should stay the same");
    assert_eq!(stats.tx_packets.get(), 1, "tx_packets should increase");
}

async fn send_test_packet(
    driver: DefaultDriver,
    dma_mode: GuestDmaMode,
    packet_len: usize,
    num_segments: usize,
    enable_lso: bool,
    test_config: Option<ManaTestConfiguration>,
    expected_stats: Option<QueueStats>,
) {
    let mut pkt_builder = TxPacketBuilder::new();
    build_tx_segments(packet_len, num_segments, enable_lso, &mut pkt_builder);
    send_test_packet_multi(
        driver,
        dma_mode,
        &mut pkt_builder,
        test_config,
        expected_stats,
    )
    .await;
}

async fn send_test_packet_multi(
    driver: DefaultDriver,
    dma_mode: GuestDmaMode,
    pkt_builder: &mut TxPacketBuilder,
    test_config: Option<ManaTestConfiguration>,
    expected_stats: Option<QueueStats>,
) {
    let test_config = test_config.unwrap_or_default();
    let expected_stats = expected_stats.unwrap_or_else(|| {
        let mut tx_packets = Counter::new();
        tx_packets.add(1);
        let mut rx_packets = Counter::new();
        rx_packets.add(1);
        QueueStats {
            tx_packets,
            rx_packets,
            tx_errors: Counter::new(),
            rx_errors: Counter::new(),
            ..Default::default()
        }
    });

    let (stats, _) = test_endpoint(
        driver,
        dma_mode,
        pkt_builder,
        expected_stats.tx_packets.get() as usize,
        expected_stats.rx_packets.get() as usize,
        test_config,
    )
    .await;

    assert_eq!(
        stats.tx_packets.get(),
        expected_stats.tx_packets.get(),
        "tx_packets mismatch"
    );
    assert_eq!(
        stats.rx_packets.get(),
        expected_stats.rx_packets.get(),
        "rx_packets mismatch"
    );
    assert_eq!(
        stats.tx_errors.get(),
        expected_stats.tx_errors.get(),
        "tx_errors mismatch"
    );
    assert_eq!(
        stats.rx_errors.get(),
        expected_stats.rx_errors.get(),
        "rx_errors mismatch"
    );
}

fn build_tx_segments_internal(
    packet_len: usize,
    num_segments: usize,
    enable_lso: bool,
    vlan: Option<VlanMetadata>,
    pkt_builder: &mut TxPacketBuilder,
) {
    assert_eq!(packet_len % num_segments, 0);
    let tx_id = 1;
    let segment_len = packet_len / num_segments;
    let mut tx_metadata = net_backend::TxMetadata {
        id: TxId(tx_id),
        segment_count: num_segments as u8,
        len: packet_len as u32,
        l2_len: if vlan.is_some() {
            18 // Ethernet header with 802.1q
        } else {
            14 // Ethernet header
        },
        l3_len: 20,             // IPv4 header
        l4_len: 20,             // TCP header
        max_segment_size: 1460, // Typical MSS for Ethernet
        vlan,
        ..Default::default()
    };

    tx_metadata.flags.set_offload_tcp_segmentation(enable_lso);

    if tx_metadata.vlan.is_some() {
        assert_eq!(
            tx_metadata.l2_len as usize + tx_metadata.l3_len as usize + tx_metadata.l4_len as usize,
            IPV4_VLAN_HEADER_LENGTH
        );
    } else {
        assert_eq!(
            tx_metadata.l2_len as usize + tx_metadata.l3_len as usize + tx_metadata.l4_len as usize,
            IPV4_HEADER_LENGTH
        );
    }

    assert_eq!(packet_len % num_segments, 0);

    let mut gpa = pkt_builder.data_len();
    pkt_builder.push(TxSegment {
        ty: net_backend::TxSegmentType::Head(tx_metadata.clone()),
        gpa,
        len: segment_len as u32,
    });

    for _ in 0..(num_segments - 1) {
        gpa += segment_len as u64;
        pkt_builder.push(TxSegment {
            ty: net_backend::TxSegmentType::Tail,
            gpa,
            len: segment_len as u32,
        });
    }
}

fn build_tx_segments(
    packet_len: usize,
    num_segments: usize,
    enable_lso: bool,
    pkt_builder: &mut TxPacketBuilder,
) {
    build_tx_segments_internal(packet_len, num_segments, enable_lso, None, pkt_builder);
}

fn build_tx_segments_vlan(
    packet_len: usize,
    num_segments: usize,
    vlan_id: u16,
    vlan_priority: u8,
    vlan_dei: bool,
    pkt_builder: &mut TxPacketBuilder,
) {
    build_tx_segments_internal(
        packet_len,
        num_segments,
        false, // LSO doesn't make sense for VLAN-tagged packets in these tests.
        Some(
            VlanMetadata::new()
                .with_priority(vlan_priority)
                .with_drop_eligible_indicator(vlan_dei)
                .with_vlan_id(vlan_id),
        ),
        pkt_builder,
    );
}

async fn test_endpoint(
    driver: DefaultDriver,
    dma_mode: GuestDmaMode,
    pkt_builder: &TxPacketBuilder,
    expected_num_send_packets: usize,
    expected_num_received_packets: usize,
    test_configuration: ManaTestConfiguration,
) -> (QueueStats, Vec<Option<net_backend::RxMetadata>>) {
    let pages = 256; // 1MB
    let allow_dma = dma_mode == GuestDmaMode::DirectDma;
    let mem: DeviceTestMemory = DeviceTestMemory::new(pages * 2, allow_dma, "test_endpoint");
    let payload_mem = mem.payload_mem();
    let data_to_send = pkt_builder.packet_data();
    let tx_segments = pkt_builder.segments();

    let msi_conn = MsiConnection::new();
    let device = gdma::GdmaDevice::new(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        mem.guest_memory(),
        &msi_conn.target(),
        vec![VportConfig {
            mac_address: [1, 2, 3, 4, 5, 6].into(),
            endpoint: Box::new(LoopbackEndpoint::new()),
        }],
        &mut ExternallyManagedMmioIntercepts,
    );
    let device = EmulatedDevice::new(device, msi_conn, mem.dma_client());
    let dev_config = ManaQueryDeviceCfgResp {
        pf_cap_flags1: 0.into(),
        pf_cap_flags2: 0,
        pf_cap_flags3: 0,
        pf_cap_flags4: 0,
        max_num_vports: 1,
        reserved: 0,
        max_num_eqs: 64,
        adapter_mtu: 0,
        reserved2: 0,
        adapter_link_speed_mbps: 0,
    };
    let thing = ManaDevice::new(&driver, device, 1, 1, None).await.unwrap();
    let vport = thing.new_vport(0, None, &dev_config).await.unwrap();
    let mut endpoint = ManaEndpoint::new(driver.clone(), vport, dma_mode).await;
    endpoint.set_test_configuration(test_configuration);
    let mut queues = Vec::new();
    let mut pool = net_backend::tests::Bufs::new(payload_mem.clone());
    endpoint
        .get_queues(
            vec![QueueConfig {
                driver: Box::new(driver.clone()),
                enabled_rx_offloads: Default::default(),
            }],
            None,
            &mut queues,
        )
        .await
        .unwrap();

    // Post initial RX buffers.
    queues[0].rx_avail(&mut pool, &(1..128u32).map(RxId).collect::<Vec<_>>());

    payload_mem.write_at(0, &data_to_send).unwrap();

    queues[0].tx_avail(&mut pool, tx_segments).unwrap();

    // Poll for completion
    // Keep at least couple of elements in the Rx and Tx done vectors to
    // allow for zero packet tests.
    let mut rx_packets = (0..expected_num_received_packets.max(2))
        .map(|i| RxId(i as u32))
        .collect::<Vec<_>>();
    let mut rx_packets_n = 0;
    let mut tx_done = vec![TxId(0); expected_num_send_packets.max(2)];
    let mut tx_done_n = 0;

    // Wait until both expected RX and TX completions are satisfied.
    // When an expected count is 0, its condition is immediately true.
    let done = |rx_n: usize, tx_n: usize| -> bool {
        rx_n >= expected_num_received_packets && tx_n >= expected_num_send_packets
    };

    loop {
        let mut context = CancelContext::new().with_timeout(Duration::from_secs(1));
        match context
            .until_cancelled(poll_fn(|cx| queues[0].poll_ready(cx, &mut pool)))
            .await
        {
            Err(CancelReason::DeadlineExceeded) => break,
            Err(e) => {
                tracing::error!(error = ?e, "Failed to poll queue ready");
                break;
            }
            _ => {}
        }
        rx_packets_n += queues[0]
            .rx_poll(&mut pool, &mut rx_packets[rx_packets_n..])
            .unwrap();
        // GDMA Errors generate a TryReturn error, ignored here.
        tx_done_n += queues[0]
            .tx_poll(&mut pool, &mut tx_done[tx_done_n..])
            .unwrap_or(0);
        if done(rx_packets_n, tx_done_n) {
            break;
        }
    }
    assert_eq!(rx_packets_n, expected_num_received_packets);
    assert_eq!(tx_done_n, expected_num_send_packets);

    if expected_num_received_packets == 0 {
        // If no packets were received, exit.
        let stats = get_queue_stats(queues[0].queue_stats());
        drop(queues);
        endpoint.stop().await;
        return (stats, Vec::new());
    }

    // GDMA emulator always returns TxId(1) for completed packets.
    for done in tx_done.iter().take(expected_num_send_packets) {
        assert_eq!(done.0, 1);
    }

    // Check rx
    let mut offset = 0;
    for (i, rx_id) in rx_packets
        .iter()
        .enumerate()
        .take(expected_num_received_packets)
    {
        let this_pkt_len = pkt_builder.pkt_len[i] as usize;
        let mut received_data = vec![0; this_pkt_len];
        assert_eq!(rx_id.0, (i + 1) as u32);
        let buffer_size = pool.capacity(*rx_id) as u64;
        payload_mem
            .read_at(buffer_size * rx_id.0 as u64, &mut received_data)
            .unwrap();
        assert_eq!(received_data.len(), this_pkt_len);
        assert_eq!(
            &received_data,
            &data_to_send[offset..offset + this_pkt_len],
            "{:?}",
            rx_id
        );
        offset += this_pkt_len;
    }

    // Gather per-buffer RX metadata written by net_mana.
    let rx_meta: Vec<Option<net_backend::RxMetadata>> = rx_packets[..rx_packets_n]
        .iter()
        .map(|id| pool.rx_metadata(*id))
        .collect();

    let stats = get_queue_stats(queues[0].queue_stats());
    drop(queues);
    endpoint.stop().await;
    (stats, rx_meta)
}

fn get_queue_stats(queue_stats: Option<&dyn net_backend::BackendQueueStats>) -> QueueStats {
    let queue_stats = queue_stats.unwrap();
    QueueStats {
        rx_errors: queue_stats.rx_errors(),
        tx_errors: queue_stats.tx_errors(),
        rx_packets: queue_stats.rx_packets(),
        tx_packets: queue_stats.tx_packets(),
        tx_vlan_packets: queue_stats.tx_vlan_packets(),
        rx_vlan_packets: queue_stats.rx_vlan_packets(),
        ..Default::default()
    }
}

use crate::ManaQueue;
use gdma_defs::CqeParams;
use gdma_defs::bnic::ManaTxCompOob;
use mana_driver::mana::ResourceArena;
use page_pool_alloc::PagePoolAllocator;
use zerocopy::FromZeros;

type TestEmulatedDevice = EmulatedDevice<gdma::GdmaDevice, PagePoolAllocator>;

#[derive(Debug, PartialEq, Eq)]
struct TraceEvent {
    level: tracing::Level,
    fields: std::collections::BTreeMap<&'static str, String>,
}

impl tracing::field::Visit for TraceEvent {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.fields.insert(field.name(), format!("{value:?}"));
    }
}

#[derive(Clone)]
struct TraceCapture {
    message: &'static str,
    events: std::sync::mpsc::Sender<TraceEvent>,
}

impl TraceCapture {
    fn new(message: &'static str) -> (Self, std::sync::mpsc::Receiver<TraceEvent>) {
        let (events, receiver) = std::sync::mpsc::channel();
        (Self { message, events }, receiver)
    }
}

impl tracing::Subscriber for TraceCapture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut captured = TraceEvent {
            level: *event.metadata().level(),
            fields: Default::default(),
        };
        event.record(&mut captured);
        if captured.fields.remove("message").as_deref() == Some(self.message) {
            self.events.send(captured).unwrap();
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Sets up the full device stack and returns a [`ManaQueue`] ready for
/// direct `handle_tx_cqe` testing along with the resources needed for
/// teardown.
async fn new_test_queue(
    driver: &DefaultDriver,
) -> (
    ManaQueue<TestEmulatedDevice>,
    ResourceArena,
    ManaEndpoint<TestEmulatedDevice>,
) {
    let pages = 256;
    let mem = DeviceTestMemory::new(pages * 2, true, "test queue");
    let msi_conn = MsiConnection::new();
    let device = gdma::GdmaDevice::new(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        mem.guest_memory(),
        &msi_conn.target(),
        vec![VportConfig {
            mac_address: [1, 2, 3, 4, 5, 6].into(),
            endpoint: Box::new(LoopbackEndpoint::new()),
        }],
        &mut ExternallyManagedMmioIntercepts,
    );
    let device = EmulatedDevice::new(device, msi_conn, mem.dma_client());
    let dev_config = ManaQueryDeviceCfgResp {
        pf_cap_flags1: 0.into(),
        pf_cap_flags2: 0,
        pf_cap_flags3: 0,
        pf_cap_flags4: 0,
        max_num_vports: 1,
        reserved: 0,
        max_num_eqs: 64,
        adapter_mtu: 0,
        reserved2: 0,
        adapter_link_speed_mbps: 0,
    };
    let thing = ManaDevice::new(driver, device, 1, 1, None).await.unwrap();
    let vport = thing.new_vport(0, None, &dev_config).await.unwrap();
    let mut endpoint = ManaEndpoint::new(driver.clone(), vport, GuestDmaMode::DirectDma).await;
    let tx_config = endpoint.vport.config_tx().await.unwrap();

    let mut arena = ResourceArena::new();
    let (queue, _resources) = endpoint.new_queue(&tx_config, &mut arena, 0).await.unwrap();

    (queue, arena, endpoint)
}

#[async_test]
async fn tx_wqe_trace_reports_long_oob_fields(driver: DefaultDriver) {
    use gdma_defs::WQE_ALIGNMENT;
    use gdma_defs::WqeHeader;
    use gdma_defs::WqeParams;
    use gdma_defs::bnic::{MANA_LONG_PKT_FMT, MANA_SHORT_PKT_FMT, ManaTxOob};
    use mana_driver::queues::{DoorbellPage, Wq};
    use user_driver::DmaClient;
    use zerocopy::IntoBytes;

    let (mut queue, arena, mut endpoint) = new_test_queue(&driver).await;
    let mem = DeviceTestMemory::new(16, false, "tx_wqe_trace");
    let (capture, captured_events) = TraceCapture::new("tx l_oob");
    let mut results = Vec::new();

    for (offset, pkt_fmt) in [
        (0, MANA_LONG_PKT_FMT),
        (4096 - WQE_ALIGNMENT, MANA_LONG_PKT_FMT),
        (4096 - WQE_ALIGNMENT, MANA_SHORT_PKT_FMT),
    ] {
        let header = WqeHeader {
            params: WqeParams::new()
                .with_inline_client_oob_size(if pkt_fmt == MANA_LONG_PKT_FMT {
                    gdma_defs::CLIENT_OOB_24
                } else {
                    gdma_defs::CLIENT_OOB_8
                })
                .with_num_sgl_entries(1),
            ..FromZeros::new_zeroed()
        };
        let mut oob = ManaTxOob::new_zeroed();
        oob.s_oob.set_pkt_fmt(pkt_fmt);
        oob.l_oob.set_inject_vlan_pri_tag(true);
        oob.l_oob.set_vlan_id(0xabc);
        oob.l_oob.set_pcp(5);
        oob.l_oob.set_dei(true);
        oob.l_oob.set_long_vp_offset(0x789);
        let wq_mem = mem.dma_client().allocate_dma_buffer(4096).unwrap();
        wq_mem.write_at(offset, header.as_bytes());
        wq_mem.write_at(offset + size_of::<WqeHeader>(), oob.as_bytes());
        queue.tx_wq = Wq::new_sq(wq_mem, DoorbellPage::null(), 0);

        tracing::subscriber::with_default(capture.clone(), || {
            queue.trace_tx_wqe_from_offset(tracing::Level::WARN, (offset / WQE_ALIGNMENT) as u32);
        });
        results.push((pkt_fmt, captured_events.try_iter().collect::<Vec<_>>()));
    }

    drop(queue);
    endpoint.vport.destroy(arena).await;
    endpoint.stop().await;

    for (pkt_fmt, events) in results {
        let expected = (pkt_fmt == MANA_LONG_PKT_FMT)
            .then(|| TraceEvent {
                level: tracing::Level::WARN,
                fields: [
                    ("inject_vlan_pri_tag", "true"),
                    ("vlan_id", "2748"),
                    ("pcp", "5"),
                    ("dei", "true"),
                    ("long_vp_offset", "1929"),
                ]
                .map(|(name, value)| (name, value.to_owned()))
                .into(),
            })
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(events, expected);
    }
}

#[async_test]
#[should_panic(expected = "TX CQE arrived with no matching posted TX")]
async fn tx_spurious_cqe_panics(driver: DefaultDriver) {
    use gdma_defs::bnic::CQE_TX_OKAY;

    let (mut queue, _arena, _endpoint) = new_test_queue(&driver).await;

    assert!(queue.posted_tx.is_empty());
    let mut oob = ManaTxCompOob::new_zeroed();
    oob.cqe_hdr.set_cqe_type(CQE_TX_OKAY);

    let guest_memory = guestmem::GuestMemory::allocate(4096);
    let _ = queue.handle_tx_cqe(&oob, CqeParams::new(), 8, &guest_memory);
}

#[async_test]
async fn tx_cqe_gdma_err_returns_try_restart(driver: DefaultDriver) {
    use crate::PostedTx;
    use gdma_defs::bnic::CQE_TX_GDMA_ERR;
    use net_backend::TxError;

    let (mut queue, arena, mut endpoint) = new_test_queue(&driver).await;

    queue.posted_tx.push_back(PostedTx {
        id: TxId(42),
        wqe_len: 0,
        bounced_len_with_padding: 0,
        head_gpa: 0,
        head_len: 0,
    });

    let mut oob = ManaTxCompOob::new_zeroed();
    oob.cqe_hdr.set_cqe_type(CQE_TX_GDMA_ERR);

    // CQE_TX_GDMA_ERR returns TryRestart without popping posted_tx.
    let guest_memory = guestmem::GuestMemory::allocate(4096);
    let result = queue.handle_tx_cqe(&oob, CqeParams::new(), 8, &guest_memory);
    assert!(
        matches!(result, Err(TxError::TryRestart(_))),
        "expected TryRestart, got {result:?}"
    );
    assert_eq!(queue.stats.tx_errors.get(), 1);
    assert_eq!(queue.stats.tx_stuck.get(), 1);
    assert_eq!(queue.posted_tx.len(), 1);

    drop(queue);
    endpoint.vport.destroy(arena).await;
    endpoint.stop().await;
}

#[async_test]
async fn tx_cqe_sa_drop_traces_and_completes_packet(driver: DefaultDriver) {
    use crate::PostedTx;

    let (mut queue, arena, mut endpoint) = new_test_queue(&driver).await;
    queue.posted_tx.push_back(PostedTx {
        id: TxId(3301),
        wqe_len: 0,
        bounced_len_with_padding: 0,
        head_gpa: 0,
        head_len: 0,
    });
    let mut oob = ManaTxCompOob::new_zeroed();
    oob.cqe_hdr.set_cqe_type(33);
    oob.cqe_hdr.set_vendor_err(0xe00029);
    oob.tx_data_offset = 17;
    oob.offsets.set_tx_sgl_offset(2);
    oob.offsets.set_tx_wqe_offset(5);
    let mut params = CqeParams::new();
    params.set_wq_number(331);
    let guest_memory = guestmem::GuestMemory::allocate(4096);
    let (capture, captured_events) = TraceCapture::new("tx completion error");

    let result = tracing::subscriber::with_default(capture, || {
        queue.handle_tx_cqe(&oob, params, 8, &guest_memory)
    });
    let events: Vec<_> = captured_events.try_iter().collect();
    let state = (
        queue.stats.tx_errors.get(),
        queue.stats.tx_stuck.get(),
        queue.posted_tx.len(),
    );
    drop(queue);
    endpoint.vport.destroy(arena).await;
    endpoint.stop().await;

    assert!(
        matches!(result, Ok(TxId(3301))),
        "expected TxId(3301), got {result:?}"
    );
    assert_eq!(state, (1, 0, 0));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].level, tracing::Level::WARN);
    for (field, expected) in [
        ("cqe_type", "33"),
        ("vendor_err", "14680105"),
        ("wq_number", "331"),
        ("tx_data_offset", "17"),
        ("tx_sgl_offset", "2"),
        ("tx_wqe_offset", "5"),
        ("done_length", "8"),
        ("posted_tx_len", "1"),
    ] {
        assert_eq!(
            events[0].fields.get(field).map(String::as_str),
            Some(expected),
            "missing or incorrect detailed completion field {field}"
        );
    }
}

enum Bounce {
    None,
    Header,
    Tail,
}

struct TxTraceCase {
    cqe_type: u8,
    eth_bytes: [u8; 2],
    wq_number: u32,
    wqe_offset: u32,
    id: u32,
    gpa: u64,
    len: u32,
    expected_type: Option<&'static str>,
    bounce: Bounce,
}

async fn check_tx_cqe_trace(driver: &DefaultDriver, case: TxTraceCase) {
    use crate::PostedTx;
    use gdma_defs::bnic::ManaTxShortOob;
    use gdma_defs::{Sge, WQE_ALIGNMENT};

    let TxTraceCase {
        cqe_type,
        eth_bytes,
        wq_number,
        wqe_offset,
        id,
        gpa,
        len,
        expected_type,
        bounce,
    } = case;
    let (mut queue, arena, mut endpoint) = new_test_queue(driver).await;
    let guest_memory = guestmem::GuestMemory::allocate(4096);
    let (capture, captured_events) = TraceCapture::new("tx ethernet frame");
    let mut header = [0u8; 14];
    header[12..14].copy_from_slice(&eth_bytes);
    guest_memory.write_at(0, &header).unwrap();
    let (wqe_offset, wqe_len, bounced_len_with_padding) = match bounce {
        Bounce::None => (wqe_offset, 0, 0),
        Bounce::Header | Bounce::Tail => {
            assert!(queue.tx_bounce_buffer.gpa_to_offset(gpa).is_none());
            let mut allocation = queue.tx_bounce_buffer.start_allocation();
            let bounced = allocation.allocate(14).unwrap().reserve();
            let bounced_len = allocation.commit();
            // Distinct EtherTypes make selection of the wrong source observable.
            header[12..14].copy_from_slice(&[0x08, 0x06]);
            queue
                .tx_bounce_buffer
                .mem
                .write_at(bounced.offset as usize, &header);
            let mut sges = vec![Sge {
                address: bounced.gpa,
                mem_key: queue.mem_key,
                size: 14,
            }];
            if matches!(bounce, Bounce::Tail) {
                sges.insert(
                    0,
                    Sge {
                        address: gpa,
                        mem_key: queue.mem_key,
                        size: len,
                    },
                );
            }
            let offset = queue.tx_wq.get_tail() / WQE_ALIGNMENT as u32;
            let wqe_len = queue
                .tx_wq
                .push(ManaTxShortOob::new_zeroed(), sges)
                .unwrap();
            (offset, wqe_len, bounced_len)
        }
    };
    queue.posted_tx.push_back(PostedTx {
        id: TxId(id),
        wqe_len,
        bounced_len_with_padding,
        head_gpa: gpa,
        head_len: len,
    });
    let mut oob = ManaTxCompOob::new_zeroed();
    oob.cqe_hdr.set_cqe_type(cqe_type);
    oob.offsets.set_tx_wqe_offset(wqe_offset);
    let mut params = CqeParams::new();
    params.set_wq_number(wq_number);
    let previous_tail = queue.tx_bounce_buffer.tail;

    // Keep the thread-local subscriber out of the async executor.
    let result = tracing::subscriber::with_default(capture, || {
        queue.handle_tx_cqe(&oob, params, 8, &guest_memory)
    });
    let events: Vec<_> = captured_events.try_iter().collect();
    let errors = queue.stats.tx_errors.get();
    let stuck = queue.stats.tx_stuck.get();
    let posted = queue.posted_tx.len();
    let bounce_bytes_freed = queue.tx_bounce_buffer.tail.wrapping_sub(previous_tail);

    drop(queue);
    endpoint.vport.destroy(arena).await;
    endpoint.stop().await;

    let mut fields = std::collections::BTreeMap::from([
        ("cqe_type", cqe_type.to_string()),
        ("wq_number", wq_number.to_string()),
        ("tx_wqe_offset", wqe_offset.to_string()),
    ]);
    if let Some(eth_type) = expected_type {
        fields.insert("eth_type", eth_type.to_owned());
    }
    assert_eq!(
        events,
        [TraceEvent {
            level: tracing::Level::WARN,
            fields,
        }],
        "CQE {cqe_type:?}, packet {id}"
    );
    assert!(
        matches!(result, Ok(completed) if completed.0 == id),
        "expected TxId({id}), got {result:?}"
    );
    assert_eq!(errors, 1);
    assert_eq!(stuck, 0);
    assert_eq!(posted, 0);
    assert_eq!(bounce_bytes_freed, bounced_len_with_padding);
}

#[async_test]
async fn tx_cqe_errors_trace_eth_type(driver: DefaultDriver) {
    use gdma_defs::bnic::{CQE_TX_INVALID_ETH_TYPE, CQE_TX_INVALID_OOB};

    for case in [
        TxTraceCase {
            cqe_type: CQE_TX_INVALID_OOB,
            eth_bytes: [0x08, 0x06],
            wq_number: 71,
            wqe_offset: 3,
            id: 701,
            gpa: 0,
            len: 14,
            expected_type: Some("0x0806"),
            bounce: Bounce::None,
        },
        TxTraceCase {
            cqe_type: CQE_TX_INVALID_ETH_TYPE,
            eth_bytes: [0x88, 0xcc],
            wq_number: 82,
            wqe_offset: 5,
            id: 802,
            gpa: 0,
            len: 14,
            expected_type: Some("0x88cc"),
            bounce: Bounce::None,
        },
    ] {
        check_tx_cqe_trace(&driver, case).await;
    }
}

#[async_test]
async fn tx_cqe_errors_trace_without_eth_type(driver: DefaultDriver) {
    use gdma_defs::bnic::{CQE_TX_INVALID_ETH_TYPE, CQE_TX_INVALID_OOB};

    for case in [
        TxTraceCase {
            cqe_type: CQE_TX_INVALID_ETH_TYPE,
            eth_bytes: [0x88, 0xcc],
            wq_number: 115,
            wqe_offset: 11,
            id: 1105,
            gpa: 0,
            len: 4,
            expected_type: None,
            bounce: Bounce::None,
        },
        TxTraceCase {
            cqe_type: CQE_TX_INVALID_OOB,
            eth_bytes: [0x08, 0x06],
            wq_number: 93,
            wqe_offset: 7,
            id: 903,
            gpa: 0,
            len: 13,
            expected_type: None,
            bounce: Bounce::None,
        },
        TxTraceCase {
            cqe_type: CQE_TX_INVALID_OOB,
            eth_bytes: [0x08, 0x06],
            wq_number: 104,
            wqe_offset: 9,
            id: 1004,
            gpa: 4096,
            len: 14,
            expected_type: None,
            bounce: Bounce::None,
        },
    ] {
        check_tx_cqe_trace(&driver, case).await;
    }
}

#[async_test]
async fn tx_cqe_errors_trace_eth_type_from_correct_source(driver: DefaultDriver) {
    use gdma_defs::bnic::{CQE_TX_INVALID_ETH_TYPE, CQE_TX_INVALID_OOB};

    for case in [
        TxTraceCase {
            cqe_type: CQE_TX_INVALID_OOB,
            eth_bytes: [0x88, 0xcc],
            wq_number: 126,
            wqe_offset: 0,
            id: 1206,
            gpa: 0,
            len: 14,
            expected_type: Some("0x0806"),
            bounce: Bounce::Header,
        },
        TxTraceCase {
            cqe_type: CQE_TX_INVALID_ETH_TYPE,
            eth_bytes: [0x88, 0xcc],
            wq_number: 137,
            wqe_offset: 0,
            id: 1307,
            gpa: 0,
            len: 14,
            expected_type: Some("0x88cc"),
            bounce: Bounce::Tail,
        },
    ] {
        check_tx_cqe_trace(&driver, case).await;
    }
}

#[async_test]
async fn tx_cqe_okay_completes_packet(driver: DefaultDriver) {
    use crate::PostedTx;
    use gdma_defs::bnic::CQE_TX_OKAY;

    let (mut queue, arena, mut endpoint) = new_test_queue(&driver).await;

    queue.posted_tx.push_back(PostedTx {
        id: TxId(99),
        wqe_len: 0,
        bounced_len_with_padding: 0,
        head_gpa: 0,
        head_len: 0,
    });

    let mut oob = ManaTxCompOob::new_zeroed();
    oob.cqe_hdr.set_cqe_type(CQE_TX_OKAY);

    let guest_memory = guestmem::GuestMemory::allocate(4096);
    let result = queue.handle_tx_cqe(&oob, CqeParams::new(), 8, &guest_memory);
    assert_eq!(result.unwrap().0, 99);
    assert_eq!(queue.stats.tx_packets.get(), 1);
    assert!(queue.posted_tx.is_empty());

    drop(queue);
    endpoint.vport.destroy(arena).await;
    endpoint.stop().await;
}

// ---------------------------------------------------------------------------
// VLAN tests
// ---------------------------------------------------------------------------

/// Verify that a single VLAN-tagged packet round-trips through the MANA TX and
/// RX paths with the VLAN ID preserved.
#[async_test]
async fn test_vlan_tx_rx_roundtrip_direct_dma(driver: DefaultDriver) {
    let mut pkt_builder = TxPacketBuilder::new();
    build_tx_segments_vlan(1138, 1, 42, 0, false, &mut pkt_builder);

    let (stats, rx_meta) = test_endpoint(
        driver,
        GuestDmaMode::DirectDma,
        &pkt_builder,
        1, // expected TX
        1, // expected RX
        ManaTestConfiguration::default(),
    )
    .await;

    assert_eq!(stats.tx_packets.get(), 1);
    assert_eq!(stats.rx_packets.get(), 1);
    assert_eq!(stats.tx_vlan_packets.get(), 1);
    assert_eq!(stats.rx_vlan_packets.get(), 1);

    let rx_vlan = rx_meta[0]
        .expect("RX metadata should be present")
        .vlan
        .expect("RX metadata should carry VLAN");
    assert_eq!(rx_vlan.vlan_id(), 42);
    assert_eq!(rx_vlan.priority(), 0);
    assert_eq!(rx_vlan.drop_eligible_indicator(), false);
}

/// Same round-trip but with bounce-buffer DMA mode.
#[async_test]
async fn test_vlan_tx_rx_roundtrip_bounce_buffer(driver: DefaultDriver) {
    let mut pkt_builder = TxPacketBuilder::new();
    build_tx_segments_vlan(1138, 1, 99, 0, false, &mut pkt_builder);

    let (stats, rx_meta) = test_endpoint(
        driver,
        GuestDmaMode::BounceBuffer,
        &pkt_builder,
        1,
        1,
        ManaTestConfiguration::default(),
    )
    .await;

    assert_eq!(stats.tx_packets.get(), 1);
    assert_eq!(stats.rx_packets.get(), 1);
    assert_eq!(stats.tx_vlan_packets.get(), 1);
    assert_eq!(stats.rx_vlan_packets.get(), 1);

    let rx_vlan = rx_meta[0]
        .expect("RX metadata should be present")
        .vlan
        .expect("RX metadata should carry VLAN");
    assert_eq!(rx_vlan.vlan_id(), 99);
    assert_eq!(rx_vlan.priority(), 0);
    assert_eq!(rx_vlan.drop_eligible_indicator(), false);
}

/// Verify that a non-VLAN packet does NOT produce VLAN metadata.
#[async_test]
async fn test_no_vlan_rx_metadata_when_untagged(driver: DefaultDriver) {
    let mut pkt_builder = TxPacketBuilder::new();
    build_tx_segments(1138, 1, false, &mut pkt_builder);

    let (stats, rx_meta) = test_endpoint(
        driver,
        GuestDmaMode::DirectDma,
        &pkt_builder,
        1,
        1,
        ManaTestConfiguration::default(),
    )
    .await;

    assert_eq!(stats.tx_vlan_packets.get(), 0);
    assert_eq!(stats.rx_vlan_packets.get(), 0);

    let rx = rx_meta[0].expect("RX metadata should be present");
    assert!(
        rx.vlan.is_none(),
        "RX metadata must not carry VLAN for an untagged packet"
    );
}

/// Mix of VLAN-tagged and untagged packets in a single TX batch.
#[async_test]
async fn test_vlan_mixed_batch(driver: DefaultDriver) {
    let mut pkt_builder = TxPacketBuilder::new();

    // Packet 0: no VLAN
    build_tx_segments(550, 1, false, &mut pkt_builder);
    // Packet 1: VLAN 100
    build_tx_segments_vlan(550, 1, 100, 0, false, &mut pkt_builder);
    // Packet 2: no VLAN, multi-segment
    build_tx_segments(1130, 10, false, &mut pkt_builder);
    // Packet 3: VLAN 4094 (max 12-bit value)
    build_tx_segments_vlan(550, 1, 4094, 0, false, &mut pkt_builder);

    let (stats, rx_meta) = test_endpoint(
        driver,
        GuestDmaMode::DirectDma,
        &pkt_builder,
        4,
        4,
        ManaTestConfiguration::default(),
    )
    .await;

    assert_eq!(stats.tx_packets.get(), 4);
    assert_eq!(stats.rx_packets.get(), 4);
    assert_eq!(stats.tx_vlan_packets.get(), 2);
    assert_eq!(stats.rx_vlan_packets.get(), 2);

    // Packet 0: no VLAN
    assert!(
        rx_meta[0]
            .expect("RX metadata should be present")
            .vlan
            .is_none()
    );

    // Packet 1: VLAN 100
    assert_eq!(
        rx_meta[1]
            .expect("RX metadata should be present")
            .vlan
            .expect("RX should carry VLAN")
            .vlan_id(),
        100
    );
    assert_eq!(
        rx_meta[1]
            .expect("RX metadata should be present")
            .vlan
            .expect("RX should carry VLAN")
            .priority(),
        0
    );
    assert_eq!(
        rx_meta[1]
            .expect("RX metadata should be present")
            .vlan
            .expect("RX should carry VLAN")
            .drop_eligible_indicator(),
        false
    );

    // Packet 2: no VLAN
    assert!(
        rx_meta[2]
            .expect("RX metadata should be present")
            .vlan
            .is_none()
    );

    // Packet 3: VLAN 4094
    assert_eq!(
        rx_meta[3]
            .expect("RX metadata should be present")
            .vlan
            .expect("RX should carry VLAN")
            .vlan_id(),
        4094
    );
    assert_eq!(
        rx_meta[3]
            .expect("RX metadata should be present")
            .vlan
            .expect("RX should carry VLAN")
            .priority(),
        0
    );
    assert_eq!(
        rx_meta[3]
            .expect("RX metadata should be present")
            .vlan
            .expect("RX should carry VLAN")
            .drop_eligible_indicator(),
        false
    );
}

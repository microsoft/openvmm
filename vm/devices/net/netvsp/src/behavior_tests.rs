// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use hvdef::hypercall::HvGuestOsOpenSourceType;
use net_backend::ETHERNET_HEADER_LEN;
use net_backend::IPV4_MIN_HEADER_LEN;
use net_backend::IPV6_MIN_HEADER_LEN;
use rndisprot::Oid;
use test_with_tracing::test;

const IPV4_TCP_HEADER_OFFSET: u16 = ETHERNET_HEADER_LEN as u16 + IPV4_MIN_HEADER_LEN;
const IPV6_TCP_HEADER_OFFSET: u16 = ETHERNET_HEADER_LEN as u16 + IPV6_MIN_HEADER_LEN;
const OVERSIZED_OFFLOAD_HEADER_LEN: u16 = 200;

#[path = "save_restore_test.rs"]
mod save_restore_test;

/// Helper: build the standard adapter for guest control-protocol tests.
/// Use a fresh test endpoint and the common adapter identity.
fn network_device(driver: &DefaultDriver) -> Nic {
    network_device_with_endpoint(driver, TestNicEndpointState::new())
}

/// Helper: build the standard adapter with caller-owned backend state.
/// Let the caller observe traffic and control backend events through that state.
fn network_device_with_endpoint(
    driver: &DefaultDriver,
    state: Arc<parking_lot::Mutex<TestNicEndpointState>>,
) -> Nic {
    Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(TestNicEndpoint::new(Some(state))),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    )
}

/// Helper: create a standard NIC and its mock VMBus device.
/// Leave protocol negotiation to the test's channel setup.
async fn nic(driver: &DefaultDriver) -> TestNicDevice {
    TestNicDevice::new_with_nic(driver, network_device(driver)).await
}

/// Helper: create a mock NIC using the supplied backend state.
/// Keep traffic and backend controls observable to the caller.
async fn nic_with_endpoint(
    driver: &DefaultDriver,
    endpoint: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
) -> TestNicDevice {
    TestNicDevice::new_with_nic(
        driver,
        network_device_with_endpoint(driver, endpoint.clone()),
    )
    .await
}

/// Helper: attach a new NIC to an existing mock VMBus.
/// Reuse guest mappings while giving the new device its supplied backend.
async fn nic_with_endpoint_on_bus(
    driver: &DefaultDriver,
    bus: MockVmbus,
    endpoint: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
) -> TestNicDevice {
    TestNicDevice::new_with_nic_and_vmbus(
        driver,
        bus,
        network_device_with_endpoint(driver, endpoint.clone()),
    )
    .await
}

/// Helper: initialize a channel using Linux/FreeBSD negotiation order.
/// Omit setup acknowledgements and choose capabilities for the NVSP version.
async fn initialize_linux_freebsd_guest(channel: &mut TestNicChannel<'_>, version: Version) {
    channel.send_initialize_message_with_version(version).await;
    // Linux and FreeBSD do not request completions for these setup messages.
    if version >= Version::V2 {
        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE2_TYPE_SEND_NDIS_CONFIG,
            },
            data: protocol::Message2SendNdisConfig {
                mtu: channel.mtu,
                reserved: 0,
                capabilities: protocol::NdisConfigCapabilities::new()
                    .with_ieee_8021_q(true)
                    .with_sriov(version >= Version::V5)
                    .with_teaming(version >= Version::V5)
                    .with_rsc_over_vmbus(version >= Version::V61),
            },
            padding: &[],
        };
        channel
            .write(OutgoingPacket {
                transaction_id: 0,
                packet_type: OutgoingPacketType::InBandNoCompletion,
                payload: &message.payload(),
            })
            .await;
    }
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE1_TYPE_SEND_NDIS_VERSION,
        },
        data: protocol::Message1SendNdisVersion {
            ndis_major_version: 6,
            ndis_minor_version: if version <= Version::V4 { 1 } else { 30 },
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 0,
            packet_type: OutgoingPacketType::InBandNoCompletion,
            payload: &message.payload(),
        })
        .await;
    channel.send_receive_buffer_message(0).await;
    channel.send_send_buffer_message().await;
    initialize_rndis_control(channel).await;
}

/// Helper: send an RNDIS control request and collect its matching reply.
/// Handle interleaved offload indications and release guest reply buffers.
async fn control<T: IntoBytes + Immutable + KnownLayout>(
    channel: &mut TestNicChannel<'_>,
    message_type: u32,
    request: T,
    extra: &[u8],
    reply_type: u32,
) -> Vec<u8> {
    // Reuse the send buffer only after the previous request was acknowledged.
    channel.send_offset = 0;
    let request_transaction = channel.transaction_id;
    channel
        .send_rndis_control_message_no_completion(message_type, request, extra)
        .await;
    let parser = channel.rndis_message_parser();
    let mut acknowledged = false;
    let mut reply = None;
    while !acknowledged || reply.is_none() {
        let received = channel
            .read_with(|packet| match packet {
                IncomingPacket::Completion(completion) => {
                    assert_eq!(completion.transaction_id(), request_transaction);
                    let mut reader = completion.reader();
                    let header: protocol::MessageHeader = reader.read_plain().unwrap();
                    assert_eq!(
                        header.message_type,
                        protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE
                    );
                    let result: protocol::Message1SendRndisPacketComplete =
                        reader.read_plain().unwrap();
                    assert_eq!(result.status, protocol::Status::SUCCESS);
                    None
                }
                IncomingPacket::Data(data) => {
                    let (header, ranges) = parser.parse_control_message(data);
                    let mut reader = PagedRanges::new(ranges.iter()).reader(&parser.mem);
                    reader.skip(size_of::<rndisprot::MessageHeader>()).unwrap();
                    let mut body = vec![
                        0;
                        header.message_length as usize
                            - size_of::<rndisprot::MessageHeader>()
                    ];
                    reader.read(&mut body).unwrap();
                    Some((data.transaction_id(), header.message_type, body))
                }
            })
            .await
            .expect("control response timed out");
        if let Some((transaction_id, message_type, body)) = received {
            channel
                .write(OutgoingPacket {
                    transaction_id: transaction_id.expect("control buffer requires completion"),
                    packet_type: OutgoingPacketType::Completion,
                    payload: &NvspMessage {
                        header: protocol::MessageHeader {
                            message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                        },
                        data: protocol::Message1SendRndisPacketComplete {
                            status: protocol::Status::SUCCESS,
                        },
                        padding: &[],
                    }
                    .payload(),
                })
                .await;
            if message_type == reply_type {
                assert!(reply.replace(body).is_none());
            } else {
                assert_eq!(message_type, rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG);
                let indication = rndisprot::IndicateStatus::read_from_prefix(&body)
                    .unwrap()
                    .0;
                assert_eq!(
                    indication.status,
                    rndisprot::STATUS_TASK_OFFLOAD_CURRENT_CONFIG
                );
            }
        } else {
            assert!(!acknowledged);
            acknowledged = true;
        }
    }
    reply.unwrap()
}

/// Helper: query an OID through the guest RNDIS control path.
/// Validate the request ID and data bounds before returning status and payload.
async fn query(channel: &mut TestNicChannel<'_>, oid: Oid) -> (u32, Vec<u8>) {
    let body = control(
        channel,
        rndisprot::MESSAGE_TYPE_QUERY_MSG,
        rndisprot::QueryRequest {
            request_id: 0x1234,
            oid,
            information_buffer_length: 0,
            information_buffer_offset: 0,
            device_vc_handle: 0,
        },
        &[],
        rndisprot::MESSAGE_TYPE_QUERY_CMPLT,
    )
    .await;
    let response = rndisprot::QueryComplete::read_from_prefix(&body).unwrap().0;
    assert_eq!(response.request_id, 0x1234);
    let start = response.information_buffer_offset as usize;
    let end = start + response.information_buffer_length as usize;
    assert_eq!(end, body.len());
    (response.status, body[start..end].to_vec())
}

/// Helper: read an OID that the test expects the adapter to support.
/// Assert success and return only its information buffer.
async fn value(channel: &mut TestNicChannel<'_>, oid: Oid) -> Vec<u8> {
    let (status, data) = query(channel, oid).await;
    assert_eq!(status, rndisprot::STATUS_SUCCESS, "{oid:?}");
    data
}

/// Helper: submit an OID update through the guest RNDIS control path.
/// Validate the correlated completion and return its reported status.
async fn set(channel: &mut TestNicChannel<'_>, oid: Oid, data: &[u8]) -> u32 {
    let body = control(
        channel,
        rndisprot::MESSAGE_TYPE_SET_MSG,
        rndisprot::SetRequest {
            request_id: 0x5678,
            oid,
            information_buffer_length: data.len() as u32,
            information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
            device_vc_handle: 0,
        },
        data,
        rndisprot::MESSAGE_TYPE_SET_CMPLT,
    )
    .await;
    let response = rndisprot::SetComplete::read_from_bytes(&body).unwrap();
    assert_eq!(response.request_id, 0x5678);
    response.status
}

/// Helper: decode an offload OID reply into its wire-format structure.
/// Check the header and preserve zeroes for fields omitted by older layouts.
async fn offload(channel: &mut TestNicChannel<'_>, oid: Oid) -> rndisprot::NdisOffload {
    let data = value(channel, oid).await;
    let mut result = rndisprot::NdisOffload::new_zeroed();
    result.as_mut_bytes()[..data.len()].copy_from_slice(&data);
    assert_eq!(result.header.size as usize, data.len());
    assert_eq!(
        result.header.object_type,
        rndisprot::NdisObjectType::OFFLOAD
    );
    result
}

/// Helper: validate a successful transmit acknowledgement for one transaction.
/// Require the expected NVSP reply type, transaction ID and SUCCESS status.
fn assert_transmit_completion(packet: &IncomingPacket<'_, GpadlRingMem>, transaction_id: u64) {
    assert_transmit_status(packet, transaction_id, protocol::Status::SUCCESS);
}

/// Helper: wait for the backend to accept the expected number of frames.
/// Use bounded submission-event waits so stalled tests fail explicitly.
async fn wait_for_transmits(state: &Arc<parking_lot::Mutex<TestNicEndpointState>>, count: usize) {
    mesh::CancelContext::new()
        .with_timeout(Duration::from_millis(333))
        .until_cancelled(async {
            loop {
                let submitted = {
                    let state = state.lock();
                    if state.tx_packets.len() >= count {
                        break;
                    }
                    state.tx_submitted.listen()
                };
                submitted.await;
            }
        })
        .await
        .expect("backend must accept the submitted packets");
}

/// Helper: wrap a raw frame in an RNDIS transmit request.
/// Return its transaction ID without consuming the guest completion.
async fn send_guest_frame(channel: &mut TestNicChannel<'_>, frame: &[u8]) -> u64 {
    let transaction_id = channel.transaction_id;
    channel
        .send_rndis_control_message_no_completion(
            rndisprot::MESSAGE_TYPE_PACKET_MSG,
            rndisprot::Packet {
                data_offset: size_of::<rndisprot::Packet>() as u32,
                data_length: frame.len() as u32,
                ..rndisprot::Packet::new_zeroed()
            },
            frame,
        )
        .await;
    transaction_id
}

/// Helper: wait for the backend to release the expected transmit descriptors.
/// Use bounded completion-event waits so stalled tests fail explicitly.
async fn wait_for_transmit_completions(
    state: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    count: usize,
) {
    mesh::CancelContext::new()
        .with_timeout(Duration::from_millis(333))
        .until_cancelled(async {
            loop {
                let completed = {
                    let state = state.lock();
                    if state.tx_completed >= count {
                        break;
                    }
                    state.tx_completed_event.listen()
                };
                completed.await;
            }
        })
        .await
        .expect("backend must release the submitted packets");
}

/// Helper: acknowledge a receive delivery using its guest transaction ID.
/// Allow the device to recycle the buffers held by that delivery.
async fn complete_guest_receive(channel: &mut TestNicChannel<'_>, transaction_id: u64) {
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
        },
        data: protocol::Message1SendRndisPacketComplete {
            status: protocol::Status::SUCCESS,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &message.payload(),
        })
        .await;
}

/// Helper: inspect an RNDIS receive payload across its guest-memory ranges.
/// Verify both the declared length and every expected payload byte.
fn assert_receive_bytes(parser: &RndisMessageParser, ranges: &MultiPagedRangeBuf, expected: &[u8]) {
    let mut reader = PagedRanges::new(ranges.iter()).reader(&parser.mem);
    reader.skip(size_of::<rndisprot::MessageHeader>()).unwrap();
    let packet: rndisprot::Packet = reader.read_plain().unwrap();
    assert_eq!(packet.data_length as usize, expected.len());
    let mut reader = PagedRanges::new(ranges.iter()).reader(&parser.mem);
    reader
        .skip(size_of::<rndisprot::MessageHeader>() + packet.data_offset as usize)
        .unwrap();
    let mut actual = vec![0; expected.len()];
    reader.read(&mut actual).unwrap();
    assert_eq!(actual, expected);
}

/// Helper: read and verify a guest receive packet without acknowledging it.
/// Return its transaction ID and ranges so the test can retain buffer ownership.
async fn hold_guest_receive(
    channel: &mut TestNicChannel<'_>,
    expected: &[u8],
) -> (u64, MultiPagedRangeBuf) {
    let parser = channel.rndis_message_parser();
    channel
        .read_with(|packet| {
            let IncomingPacket::Data(data) = packet else {
                panic!("expected receive packet");
            };
            let (header, ranges) = parser.parse_data_message(data);
            assert_eq!(header.message_type, rndisprot::MESSAGE_TYPE_PACKET_MSG);
            assert_receive_bytes(&parser, &ranges, expected);
            (data.transaction_id().unwrap(), ranges)
        })
        .await
        .expect("receive packet")
}

/// Helper: build an adapter with a test backend and an associated VF.
/// Return the VF state so the caller can observe its readiness and lifecycle.
fn network_device_with_vf(
    driver: &DefaultDriver,
    endpoint: Arc<parking_lot::Mutex<TestNicEndpointState>>,
) -> (Nic, TestVirtualFunctionState) {
    let vf = Box::new(TestVirtualFunction::new(Some(123)));
    let state = vf.state();
    let nic = Nic::builder().virtual_function(vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(TestNicEndpoint::new(Some(endpoint))),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    (nic, state)
}

/// Helper: negotiate SR-IOV and acknowledge the advertised VF.
/// Leave callback completion to the caller so readiness can be held pending.
async fn advertise_guest_vf(channel: &mut TestNicChannel<'_>, vf: &TestVirtualFunctionState) {
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    initialize_rndis_control(channel).await;
    let transaction_id = channel
        .read_with(|packet| {
            let IncomingPacket::Data(data) = packet else {
                panic!("expected VF association");
            };
            let mut reader = data.reader();
            let header: protocol::MessageHeader = reader.read_plain().unwrap();
            assert_eq!(
                header.message_type,
                protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION
            );
            let association: protocol::Message4SendVfAssociation = reader.read_plain().unwrap();
            assert_eq!(association.vf_allocated, 1);
            assert_eq!(association.serial_number, vf.id().unwrap());
            data.transaction_id().unwrap()
        })
        .await
        .unwrap();
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;
}

/// Helper: initialize SR-IOV and complete the guest's VF association handshake.
/// Wait for the advertised VF to become ready before issuing data-path requests.
async fn initialize_guest_vf(channel: &mut TestNicChannel<'_>, vf: &TestVirtualFunctionState) {
    advertise_guest_vf(channel, vf).await;
    vf.await_ready(true, Duration::from_millis(333))
        .await
        .unwrap();
}

/// Helper: ask the adapter to select the synthetic or VF data path.
/// Preserve the supplied transaction ID for a separately checked completion.
async fn send_guest_data_path_request(
    channel: &mut TestNicChannel<'_>,
    path: protocol::DataPath,
    transaction_id: u64,
) {
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
        },
        data: protocol::Message4SwitchDataPath {
            active_data_path: path.0,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
}

/// Helper: validate the correlated, empty data-path request completion.
/// Treat it as acknowledgement, not proof that the backend switch succeeded.
async fn read_guest_data_path_completion(channel: &mut TestNicChannel<'_>, transaction_id: u64) {
    channel
        .read_with(|packet| {
            let IncomingPacket::Completion(completion) = packet else {
                panic!("expected data path request completion");
            };
            assert_eq!(completion.transaction_id(), transaction_id);
            assert_eq!(completion.reader().len(), 0);
        })
        .await
        .unwrap();
}

/// Helper: send a data-path request and consume its correlated acknowledgement.
/// Leave verification of the actual backend path to the calling test.
async fn switch_guest_data_path(
    channel: &mut TestNicChannel<'_>,
    path: protocol::DataPath,
    transaction_id: u64,
) {
    send_guest_data_path_request(channel, path, transaction_id).await;
    read_guest_data_path_completion(channel, transaction_id).await;
}

/// Helper: validate the host notification selecting the synthetic data path.
/// Acknowledge its fixed switch transaction so the guest handshake can continue.
async fn acknowledge_synthetic_data_path_notification(channel: &mut TestNicChannel<'_>) {
    let transaction_id = channel
        .read_with(|packet| {
            let IncomingPacket::Data(data) = packet else {
                panic!("expected synthetic data path notification");
            };
            let mut reader = data.reader();
            let header: protocol::MessageHeader = reader.read_plain().unwrap();
            assert_eq!(
                header.message_type,
                protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH
            );
            let path: protocol::Message4SwitchDataPath = reader.read_plain().unwrap();
            assert_eq!(path.active_data_path, protocol::DataPath::SYNTHETIC.0);
            assert_eq!(data.transaction_id(), Some(SWITCH_DATA_PATH_TRANSACTION_ID));
            data.transaction_id().unwrap()
        })
        .await
        .unwrap();
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;
}

/// Helper: verify that fatal protocol work prevents a later keepalive reply.
/// Then stop the channel through its public lifecycle interface.
async fn assert_protocol_request_stops_worker(channel: &mut TestNicChannel<'_>) {
    // A worker that only drops the malformed packet would still reply to this.
    channel
        .send_rndis_control_message_no_completion(
            rndisprot::MESSAGE_TYPE_KEEPALIVE_MSG,
            rndisprot::KeepaliveRequest { request_id: 0xd00 },
            &[],
        )
        .await;
    assert!(
        channel
            .read_with(|_| panic!("fatal protocol request must not be acknowledged"))
            .await
            .is_err()
    );
    channel.stop().await;
}

/// Helper: connect a channel and complete NVSP/RNDIS control initialization.
/// Return it ready for guest queries and transmit requests.
async fn ready_channel(device: &mut TestNicDevice) -> TestNicChannel<'_> {
    let mut channel = device.connect_vmbus_channel().await;
    channel.initialize(0, Default::default()).await;
    initialize_rndis_control(&mut channel).await;
    channel
}

/// Helper: connect and initialize a channel with guest reception enabled.
/// Allow frame injection without repeating packet-filter setup in each test.
async fn receive_ready_channel(device: &mut TestNicDevice) -> TestNicChannel<'_> {
    let mut channel = device.connect_vmbus_channel().await;
    channel.initialize(0, Default::default()).await;
    initialize_rndis_for_rx(&mut channel).await;
    channel
}

/// Helper: query the current MAC address through the operational control path.
/// Require the common test identity after initialization or restoration.
async fn assert_adapter_identity(channel: &mut TestNicChannel<'_>) {
    assert_eq!(
        value(channel, Oid::OID_802_3_CURRENT_ADDRESS).await,
        [1, 2, 3, 4, 5, 6]
    );
}

/// Helper: send an OID update and check its reported status.
/// Consume the full control exchange before the next request reuses its buffers.
async fn assert_set_status(channel: &mut TestNicChannel<'_>, oid: Oid, data: &[u8], expected: u32) {
    assert_eq!(set(channel, oid, data).await, expected);
}

/// Helper: send a typed NVSP request with a completion requested.
/// Preserve the supplied transaction ID for the caller's wire-level checks.
async fn send_nvsp_message<T: IntoBytes + Immutable + KnownLayout>(
    channel: &mut TestNicChannel<'_>,
    message_type: u32,
    data: T,
    transaction_id: u64,
) {
    let message = NvspMessage {
        header: protocol::MessageHeader { message_type },
        data,
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
}

/// Helper: consume one successful guest completion per submitted transaction.
/// Check order and correlation so missing or repeated acknowledgements fail.
async fn drain_transmit_completions(channel: &mut TestNicChannel<'_>, transactions: &[u64]) {
    for &transaction_id in transactions {
        channel
            .read_with(|packet| assert_transmit_completion(packet, transaction_id))
            .await
            .expect("every accepted transmit must complete");
    }
}

/// Helper: check Ethernet frame, buffer, media and adapter-limit OIDs.
/// Validate the advertised values through guest-facing control requests.
async fn assert_adapter_geometry(channel: &mut TestNicChannel<'_>) {
    for (oid, expected) in [
        (Oid::OID_GEN_HARDWARE_STATUS, 0),
        (Oid::OID_GEN_MEDIA_SUPPORTED, rndisprot::MEDIUM_802_3),
        (Oid::OID_GEN_MEDIA_IN_USE, rndisprot::MEDIUM_802_3),
        (Oid::OID_GEN_MAXIMUM_LOOKAHEAD, 1500),
        (Oid::OID_GEN_CURRENT_LOOKAHEAD, 1500),
        (Oid::OID_GEN_MAXIMUM_FRAME_SIZE, 1500),
        (Oid::OID_GEN_MAXIMUM_TOTAL_SIZE, 1514),
        (Oid::OID_GEN_TRANSMIT_BLOCK_SIZE, 1514),
        (Oid::OID_GEN_RECEIVE_BLOCK_SIZE, 1514),
        (Oid::OID_GEN_TRANSMIT_BUFFER_SPACE, 262144),
        (Oid::OID_GEN_RECEIVE_BUFFER_SPACE, 262144),
        (Oid::OID_GEN_VENDOR_ID, 0x155d),
        (Oid::OID_GEN_CURRENT_PACKET_FILTER, 0),
        (
            Oid::OID_GEN_MAC_OPTIONS,
            rndisprot::MacOptions::new()
                .with_copy_lookahead_data(true)
                .with_transfers_not_pend(true)
                .with_no_loopback(true)
                .with_priority_8021p(true)
                .with_vlan_8021q(true)
                .into_bits(),
        ),
        (
            Oid::OID_GEN_MEDIA_CONNECT_STATUS,
            rndisprot::MEDIA_STATE_CONNECTED,
        ),
        (Oid::OID_GEN_MAXIMUM_SEND_PACKETS, u32::MAX),
        (Oid::OID_802_3_MAXIMUM_LIST_SIZE, 0),
        (Oid::OID_802_3_RCV_ERROR_ALIGNMENT, 0),
        (Oid::OID_802_3_XMIT_ONE_COLLISION, 0),
        (Oid::OID_802_3_XMIT_MORE_COLLISIONS, 0),
    ] {
        assert_eq!(
            u32::read_from_bytes(&value(channel, oid).await).unwrap(),
            expected,
            "{oid:?}"
        );
    }
}

/// Helper: check MAC addresses, vendor identity, driver versions and friendly name.
/// Decode guest-visible strings and values before comparing their contents.
async fn assert_adapter_description(channel: &mut TestNicChannel<'_>) {
    for oid in [
        Oid::OID_802_3_PERMANENT_ADDRESS,
        Oid::OID_802_3_CURRENT_ADDRESS,
    ] {
        assert_eq!(value(channel, oid).await, [1, 2, 3, 4, 5, 6]);
    }
    assert_eq!(
        value(channel, Oid::OID_GEN_VENDOR_DESCRIPTION).await,
        b"Microsoft Corporation"
    );
    for oid in [
        Oid::OID_GEN_DRIVER_VERSION,
        Oid::OID_GEN_VENDOR_DRIVER_VERSION,
    ] {
        assert_eq!(value(channel, oid).await, 0x100u16.to_le_bytes());
    }
    let name = value(channel, Oid::OID_GEN_FRIENDLY_NAME).await;
    let name: Vec<_> = name
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .take_while(|c| *c != 0)
        .collect();
    assert_eq!(String::from_utf16(&name).unwrap(), "Network Device");
}

/// Helper: compare legacy link-speed and modern link-state OID replies.
/// Require a connected link with consistent, nonzero transmit and receive speeds.
async fn assert_adapter_link(channel: &mut TestNicChannel<'_>) {
    let speed =
        rndisprot::LinkSpeed::read_from_bytes(&value(channel, Oid::OID_GEN_MAX_LINK_SPEED).await)
            .unwrap();
    assert!(speed.xmit > 0);
    assert_eq!(speed.xmit, speed.rcv);
    let current = u32::read_from_bytes(&value(channel, Oid::OID_GEN_LINK_SPEED).await).unwrap();
    assert_eq!(u64::from(current) * 100, speed.xmit);
    let link =
        rndisprot::LinkState::read_from_bytes(&value(channel, Oid::OID_GEN_LINK_STATE).await)
            .unwrap();
    assert_eq!(link.media_connect_state, 1);
    assert_eq!(link.xmit_link_speed, speed.xmit);
    assert_eq!(link.rcv_link_speed, speed.rcv);
}

// Test: Query adapter identity, frame sizes, media and operational limits over RNDIS.
// Expected: Replies preserve request IDs and return consistent Ethernet geometry,
//       identity and link information in the documented wire formats.
#[async_test]
async fn queries_report_adapter_identity_and_geometry(driver: DefaultDriver) {
    let mut device = nic(&driver).await;
    let mut channel = ready_channel(&mut device).await;
    assert_adapter_geometry(&mut channel).await;
    assert_adapter_description(&mut channel).await;
    assert_adapter_link(&mut channel).await;
}

/// Helper: initialize a channel using the chosen NDIS major and minor version.
/// Finish buffer setup and RNDIS control negotiation so OID queries can run.
async fn negotiate_ndis_version(channel: &mut TestNicChannel<'_>, major: u32, minor: u32) {
    channel.send_initialize_message().await;
    channel.send_ndis_config_message(Default::default()).await;
    send_nvsp_message(
        channel,
        protocol::MESSAGE1_TYPE_SEND_NDIS_VERSION,
        protocol::Message1SendNdisVersion {
            ndis_major_version: major,
            ndis_minor_version: minor,
        },
        99,
    )
    .await;
    channel
        .read_with(|packet| assert!(matches!(packet, IncomingPacket::Completion(_))))
        .await
        .unwrap();
    channel.send_receive_buffer_message(0).await;
    channel.send_send_buffer_message().await;
    initialize_rndis_control(channel).await;
}

/// Helper: decode little-endian OID entries from a guest-visible list.
/// Reject a truncated final entry instead of ignoring leftover bytes.
fn parse_oids(bytes: &[u8]) -> Vec<Oid> {
    let (chunks, remainder) = bytes.as_chunks::<4>();
    assert!(remainder.is_empty());
    chunks
        .iter()
        .map(|bytes| Oid(u32::from_le_bytes(*bytes)))
        .collect()
}

/// Helper: check that supported OIDs match the negotiated NDIS version.
/// Require version-appropriate offload/RSS entries and reject duplicate OIDs.
fn assert_supported_oids(status: u32, bytes: &[u8], major: u32, minor: u32) {
    if major == 7 {
        assert_eq!(status, rndisprot::STATUS_BAD_VERSION);
        assert!(bytes.is_empty());
        return;
    }
    assert_eq!(status, rndisprot::STATUS_SUCCESS);
    let oids = parse_oids(bytes);
    assert!(oids.contains(&Oid::OID_802_3_CURRENT_ADDRESS));
    assert_eq!(
        oids.contains(&Oid::OID_TCP_OFFLOAD_CURRENT_CONFIG),
        major == 6
    );
    assert_eq!(
        oids.contains(&Oid::OID_GEN_RECEIVE_SCALE_CAPABILITIES),
        major == 6 && minor >= 30
    );
    let mut unique = oids.iter().map(|oid| oid.0).collect::<Vec<_>>();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), oids.len());
}

// Test: Negotiate legacy, modern and unsupported NDIS versions and query OID lists.
// Expected: NDIS 5 omits offloads, NDIS 6 advertises them, RSS starts at 6.30,
//       and unsupported major versions return BAD_VERSION without a payload.
#[async_test]
async fn supported_oid_lists_follow_negotiated_ndis_version(driver: DefaultDriver) {
    for (major, minor) in [(5, 0), (6, 20), (6, 30), (7, 0)] {
        let mut device = nic(&driver).await;
        let mut channel = device.connect_vmbus_channel().await;
        negotiate_ndis_version(&mut channel, major, minor).await;
        let (status, bytes) = query(&mut channel, Oid::OID_GEN_SUPPORTED_LIST).await;
        assert_supported_oids(status, &bytes, major, minor);
    }
}

/// Helper: compare hardware offload capabilities with initial current settings.
/// Require backend checksum support and usable IPv4/IPv6 LSO limits.
async fn assert_initial_backend_offloads(channel: &mut TestNicChannel<'_>) {
    let hardware = offload(channel, Oid::OID_TCP_OFFLOAD_HARDWARE_CAPABILITIES).await;
    let current = offload(channel, Oid::OID_TCP_OFFLOAD_CURRENT_CONFIG).await;
    assert_eq!(hardware.as_bytes(), current.as_bytes());
    assert_eq!(
        hardware.checksum.ipv4_tx_flags.tcp_checksum(),
        rndisprot::NDIS_OFFLOAD_SUPPORTED
    );
    assert_eq!(
        hardware.checksum.ipv6_rx_flags.udp_checksum(),
        rndisprot::NDIS_OFFLOAD_SUPPORTED
    );
    assert!(hardware.lso_v2.ipv4_max_offload_size > 1514);
    assert!(hardware.lso_v2.ipv6_max_offload_size > 1514);
}

/// Helper: query the configured IPv4 and IPv6 offload encapsulation.
/// Require Ethernet header sizes and the IPv4 802.3 encapsulation type.
async fn assert_ethernet_encapsulation(channel: &mut TestNicChannel<'_>) {
    let encap = rndisprot::NdisOffloadEncapsulation::read_from_bytes(
        &value(channel, Oid::OID_OFFLOAD_ENCAPSULATION).await,
    )
    .unwrap();
    assert_eq!(encap.ipv4_header_size, 14);
    assert_eq!(encap.ipv6_header_size, 14);
    assert_eq!(
        encap.ipv4_encapsulation_type,
        rndisprot::NDIS_ENCAPSULATION_IEEE_802_3
    );
}

/// Helper: validate the RSS capability header and guest-visible hash flags.
/// Require usable receive-queue and indirection-table limits.
async fn assert_rss_capabilities(channel: &mut TestNicChannel<'_>) {
    let data = value(channel, Oid::OID_GEN_RECEIVE_SCALE_CAPABILITIES).await;
    let mut rss = rndisprot::NdisReceiveScaleCapabilities::new_zeroed();
    rss.as_mut_bytes()[..data.len()].copy_from_slice(&data);
    assert_eq!(
        rss.header.object_type,
        rndisprot::NdisObjectType::RSS_CAPABILITIES
    );
    assert_eq!(rss.header.revision, 2);
    assert_eq!(rss.header.size as usize, data.len());
    assert_ne!(
        rss.capabilities_flags.hash_function() & rndisprot::NDIS_HASH_FUNCTION_TOEPLITZ,
        0
    );
    assert!(rss.capabilities_flags.hash_type_tcp_ipv4());
    assert!(rss.capabilities_flags.hash_type_tcp_ipv6());
    assert!(rss.number_of_receive_queues > 0);
    assert!(rss.number_of_indirection_table_entries > 0);
}

// Test: Query hardware/current offloads, encapsulation and RSS capabilities.
// Expected: Hardware and initial settings agree, Ethernet encapsulation is
//       reported and RSS exposes a valid header, usable hashes and queue limits.
#[async_test]
async fn capability_queries_report_backend_offloads(driver: DefaultDriver) {
    let mut device = nic(&driver).await;
    let mut channel = ready_channel(&mut device).await;
    assert_initial_backend_offloads(&mut channel).await;
    assert_ethernet_encapsulation(&mut channel).await;
    assert_rss_capabilities(&mut channel).await;
}

/// Helper: build offload parameters with a valid revision-1 NDIS header.
/// Leave settings at NO_CHANGE so each case specifies only its requested updates.
fn parameters() -> rndisprot::NdisOffloadParameters {
    let mut value = rndisprot::NdisOffloadParameters::new_zeroed();
    value.header = rndisprot::NdisObjectHeader {
        object_type: rndisprot::NdisObjectType::DEFAULT,
        revision: 1,
        size: rndisprot::NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_1 as u16,
    };
    value
}

/// Helper: build an offload update with common checksum and LSOv2 choices.
/// Apply those choices consistently across the supported IPv4 and IPv6 fields.
fn checksum_offload_parameters(
    checksum: rndisprot::OffloadParametersChecksum,
    lso: rndisprot::OffloadParametersSimple,
) -> rndisprot::NdisOffloadParameters {
    let mut params = parameters();
    params.ipv4_checksum = checksum;
    params.tcp4_checksum = checksum;
    params.udp4_checksum = checksum;
    params.tcp6_checksum = checksum;
    params.udp6_checksum = checksum;
    params.lsov2_ipv4 = lso;
    params.lsov2_ipv6 = lso;
    params
}

/// Helper: submit checksum and LSOv2 choices through the guest OID path.
/// Require a successful update before querying the resulting configuration.
async fn set_checksum_offloads(
    channel: &mut TestNicChannel<'_>,
    checksum: rndisprot::OffloadParametersChecksum,
    lso: rndisprot::OffloadParametersSimple,
) {
    let params = checksum_offload_parameters(checksum, lso);
    assert_set_status(
        channel,
        Oid::OID_TCP_OFFLOAD_PARAMETERS,
        params.as_bytes(),
        rndisprot::STATUS_SUCCESS,
    )
    .await;
}

/// Helper: query the current checksum and segmentation settings after an update.
/// Check the requested TX/RX directions and IPv4/IPv6 segmentation availability.
async fn assert_offload_directions(
    channel: &mut TestNicChannel<'_>,
    tx: u32,
    rx: u32,
    segmentation: bool,
) {
    let current = offload(channel, Oid::OID_TCP_OFFLOAD_CURRENT_CONFIG).await;
    assert_eq!(current.checksum.ipv4_tx_flags.ip_checksum(), tx);
    assert_eq!(current.checksum.ipv4_rx_flags.ip_checksum(), rx);
    assert_eq!(current.checksum.ipv4_tx_flags.tcp_checksum(), tx);
    assert_eq!(current.checksum.ipv4_rx_flags.udp_checksum(), rx);
    assert_eq!(current.checksum.ipv6_tx_flags.udp_checksum(), tx);
    assert_eq!(current.checksum.ipv6_rx_flags.tcp_checksum(), rx);
    assert_eq!(current.lso_v2.ipv4_max_offload_size != 0, segmentation);
    assert_eq!(current.lso_v2.ipv6_max_offload_size != 0, segmentation);
}

/// Helper: request unsupported LSOv1 alongside changes to other offloads.
/// Require NOT_SUPPORTED and byte-for-byte preservation of current settings.
async fn assert_lso_v1_rejection_preserves_offloads(channel: &mut TestNicChannel<'_>) {
    let before = value(channel, Oid::OID_TCP_OFFLOAD_CURRENT_CONFIG).await;
    let mut params = checksum_offload_parameters(
        rndisprot::OffloadParametersChecksum::TX_RX_DISABLED,
        rndisprot::OffloadParametersSimple::DISABLED,
    );
    params.lsov1 = rndisprot::OffloadParametersSimple::ENABLED;
    assert_set_status(
        channel,
        Oid::OID_TCP_OFFLOAD_PARAMETERS,
        params.as_bytes(),
        rndisprot::STATUS_NOT_SUPPORTED,
    )
    .await;
    assert_eq!(
        value(channel, Oid::OID_TCP_OFFLOAD_CURRENT_CONFIG).await,
        before
    );
}

// Test: Change checksum/segmentation offloads and query the resulting configuration.
// Expected: Disabled and directional settings are visible in guest replies;
//       enabling unsupported LSOv1 fails without changing those settings.
#[async_test]
async fn offload_settings_round_trip_through_guest_queries(driver: DefaultDriver) {
    use rndisprot::{OffloadParametersChecksum as Checksum, OffloadParametersSimple as Simple};
    let mut device = nic(&driver).await;
    let mut channel = ready_channel(&mut device).await;
    for (checksum, lso, tx, rx, segmentation) in [
        (Checksum::TX_RX_DISABLED, Simple::DISABLED, 0, 0, false),
        (
            Checksum::TX_ENABLED_RX_DISABLED,
            Simple::ENABLED,
            1,
            0,
            true,
        ),
        (
            Checksum::RX_ENABLED_TX_DISABLED,
            Simple::DISABLED,
            0,
            1,
            false,
        ),
        (Checksum::TX_RX_ENABLED, Simple::ENABLED, 1, 1, true),
    ] {
        set_checksum_offloads(&mut channel, checksum, lso).await;
        assert_offload_directions(&mut channel, tx, rx, segmentation).await;
    }
    assert_lso_v1_rejection_preserves_offloads(&mut channel).await;
}

/// Helper: exercise invalid, valid and unsupported OID control requests.
/// Verify that errors do not prevent later queries or keepalive completions.
async fn assert_oid_error_recovery(channel: &mut TestNicChannel<'_>) {
    for (oid, data, status) in [
        (
            Oid::OID_GEN_CURRENT_LOOKAHEAD,
            Vec::new(),
            rndisprot::STATUS_FAILURE,
        ),
        (
            Oid::OID_GEN_CURRENT_LOOKAHEAD,
            64u32.to_le_bytes().to_vec(),
            rndisprot::STATUS_SUCCESS,
        ),
        (
            Oid::OID_GEN_NETWORK_LAYER_ADDRESSES,
            Vec::new(),
            rndisprot::STATUS_SUCCESS,
        ),
        (Oid(0xffffeeee), Vec::new(), rndisprot::STATUS_NOT_SUPPORTED),
    ] {
        assert_set_status(channel, oid, &data, status).await;
    }
    let (status, data) = query(channel, Oid(0xffffeeee)).await;
    assert_eq!(status, rndisprot::STATUS_NOT_SUPPORTED);
    assert!(data.is_empty());
    let response = control(
        channel,
        rndisprot::MESSAGE_TYPE_KEEPALIVE_MSG,
        rndisprot::KeepaliveRequest { request_id: 99 },
        &[],
        rndisprot::MESSAGE_TYPE_KEEPALIVE_CMPLT,
    )
    .await;
    let response = rndisprot::KeepaliveComplete::read_from_bytes(&response).unwrap();
    assert_eq!(response.request_id, 99);
    assert_eq!(response.status, rndisprot::STATUS_SUCCESS);
}

#[derive(Clone, Copy)]
enum InvalidOffloadHeader {
    WrongObjectType,
    ZeroRevision,
    HeaderOnly,
    OversizedHeader,
}

impl InvalidOffloadHeader {
    const ALL: [Self; 4] = [
        Self::WrongObjectType,
        Self::ZeroRevision,
        Self::HeaderOnly,
        Self::OversizedHeader,
    ];
}

// Test: Send malformed NDIS headers and unsupported or truncated OID requests.
// Expected: Invalid headers fail with INVALID_DATA, short fields fail explicitly,
//       unknown OIDs fail as unsupported and the channel remains usable.
#[async_test]
async fn invalid_oid_requests_fail_without_breaking_control_channel(driver: DefaultDriver) {
    let mut device = nic(&driver).await;
    let mut channel = ready_channel(&mut device).await;
    for case in InvalidOffloadHeader::ALL {
        let mut params = parameters();
        match case {
            InvalidOffloadHeader::WrongObjectType => {
                params.header.object_type = rndisprot::NdisObjectType::OFFLOAD
            }
            InvalidOffloadHeader::ZeroRevision => params.header.revision = 0,
            InvalidOffloadHeader::HeaderOnly => {
                params.header.size = size_of::<rndisprot::NdisObjectHeader>() as u16
            }
            InvalidOffloadHeader::OversizedHeader => {
                params.header.size = OVERSIZED_OFFLOAD_HEADER_LEN
            }
        }
        assert_set_status(
            &mut channel,
            Oid::OID_TCP_OFFLOAD_PARAMETERS,
            params.as_bytes(),
            rndisprot::STATUS_INVALID_DATA,
        )
        .await;
    }
    assert_oid_error_recovery(&mut channel).await;
}

/// Helper: serialize a legacy string option from its UTF-16 name and value.
/// Set wire offsets and lengths to match the attached string bytes.
fn config(name: &[u16], value: &[u16]) -> Vec<u8> {
    let header = rndisprot::RndisConfigParameterInfo {
        name_offset: size_of::<rndisprot::RndisConfigParameterInfo>() as u32,
        name_length: size_of_val(name) as u32,
        parameter_type: rndisprot::NdisParameterType::STRING,
        value_offset: (size_of::<rndisprot::RndisConfigParameterInfo>() + size_of_val(name)) as u32,
        value_length: size_of_val(value) as u32,
    };
    [header.as_bytes(), name.as_bytes(), value.as_bytes()].concat()
}

#[derive(Clone, Copy)]
enum LegacyOffloadOption {
    Ipv4HeaderChecksum,
    Ipv4TcpChecksum,
    Ipv6TcpChecksum,
    Ipv4UdpChecksum,
    Ipv6UdpChecksum,
    Ipv4Lso,
    Ipv6Lso,
}

impl LegacyOffloadOption {
    const ALL: [Self; 7] = [
        Self::Ipv4HeaderChecksum,
        Self::Ipv4TcpChecksum,
        Self::Ipv6TcpChecksum,
        Self::Ipv4UdpChecksum,
        Self::Ipv6UdpChecksum,
        Self::Ipv4Lso,
        Self::Ipv6Lso,
    ];

    /// Helper: map an offload scenario to the guest's legacy option name.
    /// Keep that identifier paired with the flag checks for the same scenario.
    fn name(self) -> &'static str {
        match self {
            Self::Ipv4HeaderChecksum => "*IPChecksumOffloadIPv4",
            Self::Ipv4TcpChecksum => "*TCPChecksumOffloadIPv4",
            Self::Ipv6TcpChecksum => "*TCPChecksumOffloadIPv6",
            Self::Ipv4UdpChecksum => "*UDPChecksumOffloadIPv4",
            Self::Ipv6UdpChecksum => "*UDPChecksumOffloadIPv6",
            Self::Ipv4Lso => "*LsoV2IPv4",
            Self::Ipv6Lso => "*LsoV2IPv6",
        }
    }
}

/// Helper: select the advertised TX/RX flags for one legacy offload option.
/// Represent LSOv2 availability as boolean flags for the same comparison.
fn legacy_offload_flags(
    current: &rndisprot::NdisOffload,
    option: LegacyOffloadOption,
) -> (u32, u32) {
    match option {
        LegacyOffloadOption::Ipv4HeaderChecksum => (
            current.checksum.ipv4_tx_flags.ip_checksum(),
            current.checksum.ipv4_rx_flags.ip_checksum(),
        ),
        LegacyOffloadOption::Ipv4TcpChecksum => (
            current.checksum.ipv4_tx_flags.tcp_checksum(),
            current.checksum.ipv4_rx_flags.tcp_checksum(),
        ),
        LegacyOffloadOption::Ipv6TcpChecksum => (
            current.checksum.ipv6_tx_flags.tcp_checksum(),
            current.checksum.ipv6_rx_flags.tcp_checksum(),
        ),
        LegacyOffloadOption::Ipv4UdpChecksum => (
            current.checksum.ipv4_tx_flags.udp_checksum(),
            current.checksum.ipv4_rx_flags.udp_checksum(),
        ),
        LegacyOffloadOption::Ipv6UdpChecksum => (
            current.checksum.ipv6_tx_flags.udp_checksum(),
            current.checksum.ipv6_rx_flags.udp_checksum(),
        ),
        LegacyOffloadOption::Ipv4Lso => (
            u32::from(current.lso_v2.ipv4_max_offload_size != 0),
            u32::from(current.lso_v2.ipv4_max_offload_size != 0),
        ),
        LegacyOffloadOption::Ipv6Lso => (
            u32::from(current.lso_v2.ipv6_max_offload_size != 0),
            u32::from(current.lso_v2.ipv6_max_offload_size != 0),
        ),
    }
}

/// Helper: disable and then enable one legacy option through string configuration.
/// Verify its advertised setting against current offloads after each update.
async fn assert_legacy_config_option(
    channel: &mut TestNicChannel<'_>,
    option: LegacyOffloadOption,
) {
    let name: Vec<_> = option.name().encode_utf16().collect();
    for enabled in [false, true] {
        let data = config(&name, &[if enabled { b'3' } else { b'0' } as u16]);
        assert_set_status(
            channel,
            Oid::OID_GEN_RNDIS_CONFIG_PARAMETER,
            &data,
            rndisprot::STATUS_SUCCESS,
        )
        .await;
        let current = offload(channel, Oid::OID_TCP_OFFLOAD_CURRENT_CONFIG).await;
        assert_eq!(
            legacy_offload_flags(&current, option),
            (u32::from(enabled), u32::from(enabled))
        );
    }
}

/// Helper: send unknown string options and non-string legacy parameter forms.
/// Require explicit success replies for these intentionally tolerated inputs.
async fn assert_unknown_legacy_config_parameters(channel: &mut TestNicChannel<'_>) {
    let unknown: Vec<_> = "UnrecognizedOption".encode_utf16().collect();
    assert_eq!(
        set(
            channel,
            Oid::OID_GEN_RNDIS_CONFIG_PARAMETER,
            &config(&unknown, &[b'1' as u16])
        )
        .await,
        rndisprot::STATUS_SUCCESS
    );
    for parameter_type in [
        rndisprot::NdisParameterType::INTEGER,
        rndisprot::NdisParameterType::HEX_INTEGER,
    ] {
        let mut data = config(&unknown, &[0, 0]);
        let mut header = rndisprot::RndisConfigParameterInfo::read_from_prefix(&data)
            .unwrap()
            .0;
        header.parameter_type = parameter_type;
        data[..size_of_val(&header)].copy_from_slice(header.as_bytes());
        assert_eq!(
            set(channel, Oid::OID_GEN_RNDIS_CONFIG_PARAMETER, &data).await,
            rndisprot::STATUS_SUCCESS
        );
    }
}

// Test: Set each supported legacy string offload option and query current offloads.
// Expected: Disabling and enabling affects the corresponding advertised setting;
//       accepted unknown/integer options leave the adapter operational.
#[async_test]
async fn legacy_config_parameters_update_advertised_offloads(driver: DefaultDriver) {
    let mut device = nic(&driver).await;
    let mut channel = ready_channel(&mut device).await;
    for option in LegacyOffloadOption::ALL {
        assert_legacy_config_option(&mut channel, option).await;
    }
    assert_unknown_legacy_config_parameters(&mut channel).await;
}

enum LegacyConfigOffset {
    Name,
    Value,
}

/// Helper: place legacy name or value buffers beyond accessible request data.
/// Require FAILURE for each field rather than success or a missing reply.
async fn assert_inaccessible_legacy_parameter_offsets(channel: &mut TestNicChannel<'_>) {
    for field in [LegacyConfigOffset::Name, LegacyConfigOffset::Value] {
        let mut header = rndisprot::RndisConfigParameterInfo::new_zeroed();
        match field {
            LegacyConfigOffset::Name => {
                header.name_offset = u32::MAX;
                header.name_length = size_of::<u16>() as u32;
            }
            LegacyConfigOffset::Value => {
                header.value_offset = u32::MAX;
                header.value_length = size_of::<u32>() as u32;
            }
        }
        assert_set_status(
            channel,
            Oid::OID_GEN_RNDIS_CONFIG_PARAMETER,
            header.as_bytes(),
            rndisprot::STATUS_FAILURE,
        )
        .await;
    }
}

// Test: Send malformed legacy configuration strings, lengths and offsets.
// Expected: Invalid UTF-16, oversized names/values, missing digits and inaccessible
//       buffers produce explicit failure replies without terminating the channel.
#[async_test]
async fn malformed_legacy_parameters_return_precise_failures(driver: DefaultDriver) {
    let mut device = nic(&driver).await;
    let mut channel = ready_channel(&mut device).await;
    // An unrecognized keyword is accepted whatever its value is, so the cases
    // with no digit in the value name a keyword that is parsed as a number.
    let handled: Vec<_> = "*LsoV2IPv4".encode_utf16().collect();
    for data in [
        config(&vec![b'a' as u16; 128], &[b'0' as u16]),
        config(&[b'a' as u16], &vec![b'0' as u16; 128]),
        config(&[0xd800], &[b'0' as u16]),
        config(&[b'a' as u16], &[0xd800]),
        config(&handled, &[b'x' as u16]),
        config(&handled, &[]),
    ] {
        assert_set_status(
            &mut channel,
            Oid::OID_GEN_RNDIS_CONFIG_PARAMETER,
            &data,
            rndisprot::STATUS_INVALID_DATA,
        )
        .await;
    }
    assert_inaccessible_legacy_parameter_offsets(&mut channel).await;
}

/// Helper: build a valid revision-1 Ethernet offload-encapsulation request.
/// Enable both IP formats with standard 802.3 headers.
fn ethernet_encapsulation() -> rndisprot::NdisOffloadEncapsulation {
    rndisprot::NdisOffloadEncapsulation {
        header: rndisprot::NdisObjectHeader {
            object_type: rndisprot::NdisObjectType::OFFLOAD_ENCAPSULATION,
            revision: 1,
            size: rndisprot::NDIS_SIZEOF_OFFLOAD_ENCAPSULATION_REVISION_1 as u16,
        },
        ipv4_enabled: rndisprot::NDIS_OFFLOAD_SET_ON,
        ipv4_encapsulation_type: rndisprot::NDIS_ENCAPSULATION_IEEE_802_3,
        ipv4_header_size: ETHERNET_HEADER_LEN,
        ipv6_enabled: rndisprot::NDIS_OFFLOAD_SET_ON,
        ipv6_encapsulation_type: rndisprot::NDIS_ENCAPSULATION_IEEE_802_3,
        ipv6_header_size: ETHERNET_HEADER_LEN,
    }
}

#[derive(Clone, Copy)]
enum EncapsulationCase {
    Ethernet,
    UnsupportedIpv4Type,
    ShortIpv4Header,
    UnsupportedIpv6Type,
    ShortIpv6Header,
    DisabledIpFormats,
}

impl EncapsulationCase {
    const ALL: [Self; 6] = [
        Self::Ethernet,
        Self::UnsupportedIpv4Type,
        Self::ShortIpv4Header,
        Self::UnsupportedIpv6Type,
        Self::ShortIpv6Header,
        Self::DisabledIpFormats,
    ];
}

/// Helper: build a named encapsulation case and its expected reply status.
/// Vary the selected IP type, header length or enabled formats.
fn encapsulation_request(case: EncapsulationCase) -> (rndisprot::NdisOffloadEncapsulation, u32) {
    let mut request = ethernet_encapsulation();
    match case {
        EncapsulationCase::Ethernet => {}
        EncapsulationCase::UnsupportedIpv4Type => request.ipv4_encapsulation_type = 0,
        EncapsulationCase::ShortIpv4Header => request.ipv4_header_size = ETHERNET_HEADER_LEN - 1,
        EncapsulationCase::UnsupportedIpv6Type => request.ipv6_encapsulation_type = 0,
        EncapsulationCase::ShortIpv6Header => request.ipv6_header_size = ETHERNET_HEADER_LEN - 1,
        EncapsulationCase::DisabledIpFormats => {
            request.ipv4_enabled = rndisprot::NDIS_OFFLOAD_SET_OFF;
            request.ipv6_enabled = rndisprot::NDIS_OFFLOAD_SET_OFF;
            request.ipv4_header_size = 0;
            request.ipv6_header_size = 0;
        }
    }
    let expected = if matches!(
        case,
        EncapsulationCase::Ethernet | EncapsulationCase::DisabledIpFormats
    ) {
        rndisprot::STATUS_SUCCESS
    } else {
        rndisprot::STATUS_NOT_SUPPORTED
    };
    (request, expected)
}

// Test: Set Ethernet offload encapsulation, then change each enabled IP format.
// Expected: Supported Ethernet layouts succeed; incorrect IPv4/IPv6 types and
//       header sizes are rejected, while disabled formats need no valid layout.
#[async_test]
async fn encapsulation_requests_validate_enabled_ip_layouts(driver: DefaultDriver) {
    let mut device = nic(&driver).await;
    let mut channel = ready_channel(&mut device).await;
    for case in EncapsulationCase::ALL {
        let (request, expected) = encapsulation_request(case);
        assert_set_status(
            &mut channel,
            Oid::OID_OFFLOAD_ENCAPSULATION,
            request.as_bytes(),
            expected,
        )
        .await;
    }
}

#[derive(Clone, Copy)]
enum RssParameterCase {
    ShortHashKey,
    EmptyIndirectionTable,
    HalfIndirectionEntry,
    InaccessibleHashKey,
    InaccessibleIndirectionTable,
}

impl RssParameterCase {
    const ALL: [Self; 5] = [
        Self::ShortHashKey,
        Self::EmptyIndirectionTable,
        Self::HalfIndirectionEntry,
        Self::InaccessibleHashKey,
        Self::InaccessibleIndirectionTable,
    ];
}

/// Helper: corrupt the selected RSS key/table length or buffer reference.
/// Return the serialized request and the expected validation status.
fn malformed_rss_parameters(case: RssParameterCase) -> (Vec<u8>, u32) {
    let mut data = build_rss_enable_params();
    let mut params = rndisprot::NdisReceiveScaleParameters::read_from_prefix(&data)
        .unwrap()
        .0;
    match case {
        RssParameterCase::ShortHashKey => {
            params.hash_secret_key_size =
                u16::from(rndisprot::NDIS_RSS_HASH_SECRET_KEY_SIZE_REVISION_1) - 1
        }
        RssParameterCase::EmptyIndirectionTable => params.indirection_table_size = 0,
        RssParameterCase::HalfIndirectionEntry => {
            params.indirection_table_size = size_of::<u32>() as u16 / 2
        }
        RssParameterCase::InaccessibleHashKey => params.hash_secret_key_offset = u32::MAX,
        RssParameterCase::InaccessibleIndirectionTable => {
            params.indirection_table_offset = u32::MAX
        }
    }
    data[..size_of_val(&params)].copy_from_slice(params.as_bytes());
    let expected = match case {
        RssParameterCase::ShortHashKey
        | RssParameterCase::EmptyIndirectionTable
        | RssParameterCase::HalfIndirectionEntry => rndisprot::STATUS_INVALID_DATA,
        RssParameterCase::InaccessibleHashKey | RssParameterCase::InaccessibleIndirectionTable => {
            rndisprot::STATUS_FAILURE
        }
    };
    (data, expected)
}

// Test: Enable RSS, then supply invalid key/table lengths and out-of-range data.
// Expected: Invalid lengths return INVALID_DATA and inaccessible buffers fail;
//       each rejection preserves the RSS key/table and control queries still work.
#[async_test]
async fn malformed_rss_parameters_do_not_disable_control_queries(driver: DefaultDriver) {
    let mut device = nic(&driver).await;
    let mut channel = ready_channel(&mut device).await;
    let mut rss = build_rss_enable_params();
    let params = rndisprot::NdisReceiveScaleParameters::read_from_prefix(&rss)
        .unwrap()
        .0;
    let key_offset = params.hash_secret_key_offset as usize;
    rss[key_offset..key_offset + usize::from(params.hash_secret_key_size)].fill(0xa5);
    let table_offset = params.indirection_table_offset as usize;
    rss[table_offset..table_offset + size_of::<u32>()].copy_from_slice(&1u32.to_le_bytes());
    assert_set_status(
        &mut channel,
        Oid::OID_GEN_RECEIVE_SCALE_PARAMETERS,
        &rss,
        rndisprot::STATUS_SUCCESS,
    )
    .await;
    let initial = save_restore_test::stopped_saved_state(&mut channel).await;
    let initial_rss = save_restore_test::ready_state(&initial)
        .rss_state
        .as_ref()
        .expect("RSS must be enabled before testing rejected requests");
    assert_eq!(initial_rss.key, [0xa5; 40]);
    assert!(!initial_rss.indirection_table.is_empty());
    assert!(
        initial_rss
            .indirection_table
            .iter()
            .all(|&queue| queue == 1)
    );
    channel.start();
    for case in RssParameterCase::ALL {
        let (data, expected) = malformed_rss_parameters(case);
        assert_set_status(
            &mut channel,
            Oid::OID_GEN_RECEIVE_SCALE_PARAMETERS,
            &data,
            expected,
        )
        .await;
        let saved = save_restore_test::stopped_saved_state(&mut channel).await;
        let saved_rss = save_restore_test::ready_state(&saved)
            .rss_state
            .as_ref()
            .expect("rejected RSS parameters must not disable RSS");
        assert_eq!(saved_rss.key, initial_rss.key);
        assert_eq!(saved_rss.indirection_table, initial_rss.indirection_table);
        channel.start();
    }
    assert_adapter_identity(&mut channel).await;
}

/// Helper: read an RNDIS receive packet back from the buffer pool's guest mapping.
/// Check its declared payload length and bytes across scattered memory ranges.
fn assert_buffer_pool_packet_bytes(
    pool: &BufferPool,
    gpadl: &GpadlView,
    memory: &GuestMemory,
    data: &[u8],
) {
    let mut reader = PagedRanges::new(gpadl.iter()).reader(pool.guest_memory());
    let header: rndisprot::MessageHeader = reader.read_plain().unwrap();
    assert_eq!(header.message_type, rndisprot::MESSAGE_TYPE_PACKET_MSG);
    let packet: rndisprot::Packet = reader.read_plain().unwrap();
    assert_eq!(packet.data_length as usize, data.len());
    let range = gpadl.first().unwrap().subrange(
        size_of::<rndisprot::MessageHeader>() + packet.data_offset as usize,
        packet.data_length as usize,
    );
    let mut received = vec![0; data.len()];
    range.reader(memory).read(&mut received).unwrap();
    assert_eq!(received, data);
}

// Test: Write a segmented receive packet across noncontiguous guest pages.
// Expected: Backend-visible scatter/gather addresses describe the complete MTU,
//       and guest memory contains an intact RNDIS packet and payload.
#[test]
fn receive_buffer_segments_preserve_guest_packet_bytes() {
    let memory = GuestMemory::allocate(12288);
    let map = GpadlMap::new();
    map.add(
        GpadlId(1),
        MultiPagedRangeBuf::from_range_buffer(1, vec![12288, 2, 0, 1]).unwrap(),
    );
    let gpadl = map.view().map(GpadlId(1)).unwrap();
    let buffers = GuestBuffers::new(memory.clone(), gpadl.clone(), 9292, 9000).unwrap();
    let mut pool = BufferPool::new(Arc::new(buffers));
    let mut addresses = Vec::new();
    pool.push_guest_addresses(RxId(0), &mut addresses);
    assert_eq!(
        addresses.iter().map(|s| (s.gpa, s.len)).collect::<Vec<_>>(),
        [(8448, 3840), (0, 5160)]
    );
    assert_eq!(pool.capacity(RxId(0)), 9000);
    let data: Vec<_> = (0..5000).map(|i| (i % 251) as u8).collect();
    pool.write_packet_segments(
        RxId(0),
        &RxMetadata {
            len: data.len(),
            ..Default::default()
        },
        &[&data[..17], &[], &data[17..3000], &data[3000..]],
    );
    assert_buffer_pool_packet_bytes(&pool, &gpadl, &memory, &data);
}

/// Helper: validate the correlated NVSP extended-query completion.
/// Require an explicit unsupported-OID status and zero returned data bytes.
async fn read_extended_oid_completion(channel: &mut TestNicChannel<'_>, transaction_id: u64) {
    channel
        .read_with(|packet| {
            let IncomingPacket::Completion(completion) = packet else {
                panic!("expected completion")
            };
            assert_eq!(completion.transaction_id(), transaction_id);
            let mut reader = completion.reader();
            let header: protocol::MessageHeader = reader.read_plain().unwrap();
            assert_eq!(
                header.message_type,
                protocol::MESSAGE5_TYPE_OID_QUERY_EX_COMPLETE
            );
            let reply: protocol::Message5OidQueryExComplete = reader.read_plain().unwrap();
            assert_eq!(reply.status, rndisprot::STATUS_NOT_SUPPORTED);
            assert_eq!(reply.bytes, 0);
        })
        .await
        .unwrap();
}

// Test: Query an OID through NVSP's extended-query interface after initialization.
// Expected: The matching transaction completes with an explicit unsupported
//       status and no returned data; ordinary RNDIS queries still work.
#[async_test]
async fn extended_oid_queries_fail_explicitly_without_terminating_channel(driver: DefaultDriver) {
    let mut device = nic(&driver).await;
    let mut channel = ready_channel(&mut device).await;
    let mut data = protocol::Message5OidQueryEx::new_zeroed();
    data.oid = Oid::OID_802_3_CURRENT_ADDRESS;
    send_nvsp_message(
        &mut channel,
        protocol::MESSAGE5_TYPE_OID_QUERY_EX,
        data,
        0xabcdef,
    )
    .await;
    read_extended_oid_completion(&mut channel, 0xabcdef).await;
    assert_adapter_identity(&mut channel).await;
}

// Test: Retry unsupported NVSP negotiation with version 1 and omit NDIS config.
// Expected: Unsupported versions are declined, the legacy retry succeeds and
//       the adapter supplies default Ethernet MTU without a config message.
#[async_test]
async fn legacy_negotiation_recovers_after_unsupported_version(driver: DefaultDriver) {
    let mut device = nic(&driver).await;
    let mut channel = device.connect_vmbus_channel().await;
    send_nvsp_message(
        &mut channel,
        protocol::MESSAGE_TYPE_INIT,
        protocol::MessageInit {
            protocol_version: u32::MAX,
            protocol_version2: u32::MAX,
        },
        99,
    )
    .await;
    read_unsupported_init_completion(&mut channel).await;
    channel
        .send_initialize_message_with_version(Version::V1)
        .await;
    channel.send_ndis_version_message().await;
    channel.send_receive_buffer_message(0).await;
    channel.send_send_buffer_message().await;
    initialize_rndis_control(&mut channel).await;
    assert_eq!(
        value(&mut channel, Oid::OID_GEN_MAXIMUM_TOTAL_SIZE).await,
        1514u32.to_le_bytes()
    );
}

/// Helper: read the reply to unsupported NVSP version negotiation.
/// Require the rejection status before retrying with a supported version.
async fn read_unsupported_init_completion(channel: &mut TestNicChannel<'_>) {
    channel
        .read_with(|packet| {
            let IncomingPacket::Completion(completion) = packet else {
                panic!("expected completion")
            };
            let mut reader = completion.reader();
            let _: protocol::MessageHeader = reader.read_plain().unwrap();
            let reply: protocol::MessageInitComplete = reader.read_plain().unwrap();
            assert_eq!(reply.status, protocol::Status::NONE);
        })
        .await
        .unwrap();
}

// Test: Submit more asynchronous transmits than the descriptor pool can hold,
//       alternating short and full-size packets without restarting the adapter.
// Expected: Every payload reaches the backend exactly once and each transaction
//       completes successfully, allowing sustained reuse of transmit capacity.
#[async_test]
async fn asynchronous_transmit_completions_release_guest_requests(driver: DefaultDriver) {
    let state = TestNicEndpointState::new();
    {
        let mut endpoint = state.lock();
        endpoint.sync_tx = false;
        endpoint.complete_async_tx = true;
    }
    let mut device = nic_with_endpoint(&driver, &state).await;
    let mut channel = ready_channel(&mut device).await;
    let mut expected_packets = Vec::new();
    // Without recycling, this exceeds even a completely unused descriptor pool.
    for sequence in 0..2 * TX_PACKET_QUOTA + 1 {
        let length = [60, 1500][sequence % 2];
        let mut data = build_ipv4_tcp_packet();
        data.resize(length, 0xab);
        data[length - size_of::<u32>()..].copy_from_slice(&(sequence as u32).to_le_bytes());
        let transaction_id = channel.transaction_id;
        channel
            .send_rndis_packet_offload(&data, true, false, false)
            .await;
        drain_transmit_completions(&mut channel, &[transaction_id]).await;
        expected_packets.push(data);
    }
    let state = state.lock();
    assert_eq!(state.tx_packets, expected_packets);
    assert_eq!(state.tx_metadata.len(), expected_packets.len());
}

enum RingReceivePolicy {
    Immediate,
    Deferred,
}

// Expected occupancy limits for this fixture's one-page guest receive ring.
const OPTIMIZED_RING_LIMIT_BYTES: usize = 1024;
const LEGACY_RING_LIMIT_BYTES: usize = 2048;
const RING_PRELOAD_BYTES: usize = (OPTIMIZED_RING_LIMIT_BYTES + LEGACY_RING_LIMIT_BYTES) / 2;
const LINUX_3_11_VERSION_CODE: u32 = (3 << 16) | (11 << 8);
const FREEBSD_PENDING_SEND_FIX_VERSION: u32 = 1_400_097;
const RING_LIMIT_GUEST_CASES: [(HvGuestOsOpenSourceType, u32, RingReceivePolicy); 5] = [
    (
        HvGuestOsOpenSourceType::LINUX,
        LINUX_3_11_VERSION_CODE - 1,
        RingReceivePolicy::Immediate,
    ),
    (
        HvGuestOsOpenSourceType::LINUX,
        LINUX_3_11_VERSION_CODE,
        RingReceivePolicy::Deferred,
    ),
    (
        HvGuestOsOpenSourceType::FREEBSD,
        FREEBSD_PENDING_SEND_FIX_VERSION - 1,
        RingReceivePolicy::Immediate,
    ),
    (
        HvGuestOsOpenSourceType::FREEBSD,
        FREEBSD_PENDING_SEND_FIX_VERSION,
        RingReceivePolicy::Deferred,
    ),
    (HvGuestOsOpenSourceType::XEN, 1, RingReceivePolicy::Deferred),
];

/// Helper: create a ring-limited adapter reporting the chosen guest OS version.
/// Let receive-ordering tests exercise the legacy or optimized ring policy.
fn ring_limited_network_device(
    driver: &DefaultDriver,
    os_type: HvGuestOsOpenSourceType,
    version: u32,
    state: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
) -> Nic {
    use hvdef::hypercall::HvGuestOsOpenSource;
    let id = HvGuestOsId::from(u64::from(
        HvGuestOsOpenSource::new()
            .with_is_open_source(true)
            .with_os_type(os_type.0)
            .with_version(version),
    ));
    Nic::builder()
        .limit_ring_buffer(true)
        .get_guest_os_id(Box::new(move || id))
        .build(
            &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
            Guid::new_random(),
            Box::new(TestNicEndpoint::new(Some(state.clone()))),
            [1, 2, 3, 4, 5, 6].into(),
            0,
        )
}

/// Helper: load the guest ring between its legacy and optimized occupancy limits.
/// Retain transmit IDs and stop the worker before inspecting receive ordering.
async fn fill_guest_completion_ring(
    channel: &mut TestNicChannel<'_>,
    state: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    frame: &[u8],
) -> Vec<u64> {
    let completion_size =
        ring::PacketSize::completion(protocol::PACKET_SIZE_V1.next_multiple_of(8));
    let completion_count = RING_PRELOAD_BYTES / completion_size;
    assert!(
        (OPTIMIZED_RING_LIMIT_BYTES..LEGACY_RING_LIMIT_BYTES)
            .contains(&(completion_count * completion_size))
    );
    let mut transactions = Vec::new();
    for _ in 0..completion_count {
        transactions.push(channel.transaction_id);
        channel
            .send_rndis_packet_offload(frame, true, false, false)
            .await;
    }
    wait_for_transmits(state, completion_count).await;
    channel.stop().await;
    transactions
}

/// Helper: queue an injected receive behind a deliberately loaded guest ring.
/// Use an extra accepted transmit as a processing handshake, then stop the worker.
async fn queue_receive_behind_ring_load(
    channel: &mut TestNicChannel<'_>,
    state: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    frame: &[u8],
    received: &[u8],
) -> (Vec<u64>, u64) {
    let transactions = fill_guest_completion_ring(channel, state, frame).await;
    // A final transmit is a handshake proving the worker processed this load.
    state.lock().send_rx(0, received.to_vec());
    channel.start();
    let final_transaction = channel.transaction_id;
    channel
        .send_rndis_packet_offload(frame, true, false, false)
        .await;
    wait_for_transmits(state, transactions.len() + 1).await;
    channel.stop().await;
    (transactions, final_transaction)
}

/// Helper: check immediate legacy or deferred optimized receive delivery.
/// Drain remaining acknowledgements, resume the worker and return receive buffers.
async fn drain_ring_limited_receive(
    channel: &mut TestNicChannel<'_>,
    policy: RingReceivePolicy,
    final_transaction: u64,
    received: &[u8],
) {
    let received_transaction = match policy {
        RingReceivePolicy::Deferred => {
            drain_transmit_completions(channel, &[final_transaction]).await;
            assert!(matches!(
                channel.queue.split().0.try_read(),
                Err(queue::TryReadError::Empty)
            ));
            channel.start();
            hold_guest_receive(channel, received).await.0
        }
        RingReceivePolicy::Immediate => {
            let transaction = hold_guest_receive(channel, received).await.0;
            drain_transmit_completions(channel, &[final_transaction]).await;
            channel.start();
            transaction
        }
    };
    complete_guest_receive(channel, received_transaction).await;
}

// Test: Fill a limited adapter's guest ring between the modern and legacy limits
//       for Linux and FreeBSD versions on either side of their cutoffs and Xen.
// Expected: Modern guests defer receive delivery until the ring is drained;
//       legacy guests deliver immediately, and all payloads and completions survive.
#[async_test]
async fn ring_limited_adapters_support_legacy_and_modern_guest_ids(driver: DefaultDriver) {
    for (os_type, version, policy) in RING_LIMIT_GUEST_CASES {
        let state = TestNicEndpointState::new();
        let nic = ring_limited_network_device(&driver, os_type, version, &state);
        let mut device = TestNicDevice::new_with_nic(&driver, nic).await;
        let mut channel = receive_ready_channel(&mut device).await;
        let frame = build_ipv4_tcp_packet();
        let received = vec![0x5a; 60];
        let (transactions, final_id) =
            queue_receive_behind_ring_load(&mut channel, &state, &frame, &received).await;
        drain_transmit_completions(&mut channel, &transactions).await;
        drain_ring_limited_receive(&mut channel, policy, final_id, &received).await;
        assert_adapter_identity(&mut channel).await;
        assert_eq!(state.lock().tx_packets, vec![frame; transactions.len() + 1]);
        assert_eq!(state.lock().tx_metadata.len(), transactions.len() + 1);
    }
}

// Test: Negotiate MTUs below and above the supported Ethernet range.
// Expected: The guest-facing maximum frame size uses the default MTU and
//       subsequent RNDIS requests remain operational.
#[async_test]
async fn invalid_mtus_use_default_guest_frame_size(driver: DefaultDriver) {
    for mtu in [0, 9217] {
        let mut device = nic(&driver).await;
        let mut channel = device.connect_vmbus_channel().await;
        channel.mtu = mtu;
        channel.initialize(0, Default::default()).await;
        initialize_rndis_control(&mut channel).await;
        assert_eq!(
            value(&mut channel, Oid::OID_GEN_MAXIMUM_TOTAL_SIZE).await,
            1514u32.to_le_bytes()
        );
    }
}

/// Helper: change the guest's packet filter through an RNDIS OID update.
/// Require success before receive tests observe the new filter's effects.
async fn set_packet_filter(channel: &mut TestNicChannel<'_>, filter: rndisprot::NdisPacketFilter) {
    assert_set_status(
        channel,
        Oid::OID_GEN_CURRENT_PACKET_FILTER,
        &filter.into_bits().to_le_bytes(),
        rndisprot::STATUS_SUCCESS,
    )
    .await;
}

/// Helper: deliver a marked frame with no receive-offload metadata.
/// Use the shared RX parser to check guest-visible packet delivery.
async fn inject_plain_receive(
    channel: &mut TestNicChannel<'_>,
    endpoint: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    byte: u8,
) {
    let parser = channel.rndis_message_parser();
    inject_and_parse_rx(
        channel,
        endpoint,
        &parser,
        vec![byte; 60],
        RxMetadata {
            len: 60,
            ..Default::default()
        },
    )
    .await;
}

// Test: Submit truncated receive-filter updates while packet reception is enabled.
// Expected: Each update fails without stopping guest delivery, and complete
//       disable/enable requests still succeed after those errors.
#[async_test]
async fn truncated_packet_filters_preserve_receive_delivery(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let mut device = nic_with_endpoint(&driver, &endpoint_state).await;
    device.start_vmbus_channel();
    let mut channel = ready_channel(&mut device).await;
    set_packet_filter(&mut channel, rndisprot::NPROTO_PACKET_FILTER).await;
    for length in 0..4 {
        assert_eq!(
            set(
                &mut channel,
                Oid::OID_GEN_CURRENT_PACKET_FILTER,
                &[0; 4][..length]
            )
            .await,
            rndisprot::STATUS_FAILURE,
            "truncated filter length {length}"
        );
        inject_plain_receive(&mut channel, &endpoint_state, length as u8).await;
    }

    for filter in [
        rndisprot::NdisPacketFilter::new(),
        rndisprot::NPROTO_PACKET_FILTER,
    ] {
        set_packet_filter(&mut channel, filter).await;
    }
    inject_plain_receive(&mut channel, &endpoint_state, 0x5a).await;
}

/// Helper: query total-frame and payload limits for a negotiated NVSP version.
/// Check that the reported payload limit excludes the Ethernet header.
async fn assert_guest_frame_sizes(
    channel: &mut TestNicChannel<'_>,
    version: Version,
    total_size: u32,
) {
    assert_eq!(
        value(channel, Oid::OID_GEN_MAXIMUM_TOTAL_SIZE).await,
        total_size.to_le_bytes(),
        "{version:?}"
    );
    assert_eq!(
        value(channel, Oid::OID_GEN_MAXIMUM_FRAME_SIZE).await,
        (total_size - ETHERNET_HEADER_LEN).to_le_bytes(),
        "{version:?}"
    );
}

/// Helper: check the supported OID list after guest protocol negotiation.
/// Require offloads and the RSS entries appropriate to the selected NDIS support.
async fn assert_guest_offload_oids(
    channel: &mut TestNicChannel<'_>,
    version: Version,
    supports_rss: bool,
) {
    let bytes = value(channel, Oid::OID_GEN_SUPPORTED_LIST).await;
    let oids = parse_oids(&bytes);
    assert!(oids.contains(&Oid::OID_TCP_OFFLOAD_CURRENT_CONFIG));
    for oid in [
        Oid::OID_GEN_RECEIVE_SCALE_CAPABILITIES,
        Oid::OID_GEN_RECEIVE_SCALE_PARAMETERS,
    ] {
        assert_eq!(oids.contains(&oid), supports_rss, "{version:?}: {oid:?}");
    }
}

// Test: Initialize every supported NVSP version with Linux/FreeBSD setup ordering.
// Expected: Unacknowledged setup messages leave no stray completions; v1 uses
//       the default MTU, newer versions retain the requested MTU, and the
//       guest's NDIS 6.1/6.30 selection controls RSS advertisement.
#[async_test]
async fn linux_freebsd_protocol_versions_preserve_guest_configuration(driver: DefaultDriver) {
    for (version, total_size, supports_rss) in [
        (Version::V1, 1514u32, false),
        (Version::V2, 4014, false),
        (Version::V4, 4014, false),
        (Version::V5, 4014, true),
        (Version::V6, 4014, true),
        (Version::V61, 4014, true),
    ] {
        let mut device = nic(&driver).await;
        let mut channel = device.connect_vmbus_channel().await;
        channel.mtu = 4014;
        initialize_linux_freebsd_guest(&mut channel, version).await;
        assert_guest_frame_sizes(&mut channel, version, total_size).await;
        assert_guest_offload_oids(&mut channel, version, supports_rss).await;
    }
}

/// Helper: build the expected state after disabling only TCPv4 checksum offload.
/// Start from current settings so every NO_CHANGE field stays byte-exact.
async fn expected_tcp4_disabled_offloads(
    channel: &mut TestNicChannel<'_>,
) -> rndisprot::NdisOffload {
    let mut expected = offload(channel, Oid::OID_TCP_OFFLOAD_CURRENT_CONFIG).await;
    assert_eq!(expected.checksum.ipv4_tx_flags.tcp_checksum(), 1);
    assert_eq!(expected.checksum.ipv4_rx_flags.tcp_checksum(), 1);
    assert_eq!(expected.checksum.ipv4_tx_flags.udp_checksum(), 1);
    assert!(expected.lso_v2.ipv4_max_offload_size > 1514);
    expected.checksum.ipv4_tx_flags.set_tcp_checksum(0);
    expected.checksum.ipv4_rx_flags.set_tcp_checksum(0);
    expected.checksum.ipv4_tx_flags.set_tcp_options_supported(0);
    expected.checksum.ipv4_rx_flags.set_tcp_options_supported(0);
    expected
}

/// Helper: build a guest offload request with the chosen revision and wire size.
/// Disable TCPv4 checksum while leaving other parameter fields at NO_CHANGE.
fn guest_offload_parameter_bytes(revision: u8, size: usize) -> Vec<u8> {
    let mut params = parameters();
    params.header.revision = revision;
    params.header.size = size as u16;
    params.tcp4_checksum = rndisprot::OffloadParametersChecksum::TX_RX_DISABLED;
    let mut bytes = params.as_bytes().to_vec();
    bytes.resize(size, 0);
    bytes
}

// Test: Send Linux/FreeBSD offload parameter revisions with their actual wire sizes.
// Expected: Legacy 22-byte and modern 28-byte requests update only the selected
//       TCPv4 checksum setting, preserving every NO_CHANGE checksum and LSO field.
#[async_test]
async fn linux_freebsd_offload_parameter_layouts_preserve_no_change(driver: DefaultDriver) {
    // FreeBSD uses revision 2 for legacy NDIS; Linux uses revision 3 even
    // with the legacy 22-byte body. Both use revision 3 with 28 bytes later.
    for (version, revision, size) in [
        (Version::V4, 2, 22),
        (Version::V4, 3, 22),
        (Version::V5, 3, 28),
    ] {
        let mut device = nic(&driver).await;
        let mut channel = device.connect_vmbus_channel().await;
        initialize_linux_freebsd_guest(&mut channel, version).await;
        let expected = expected_tcp4_disabled_offloads(&mut channel).await;
        let bytes = guest_offload_parameter_bytes(revision, size);
        assert_eq!(
            set(&mut channel, Oid::OID_TCP_OFFLOAD_PARAMETERS, &bytes).await,
            rndisprot::STATUS_SUCCESS,
            "{version:?}, revision {revision}, size {size}"
        );
        let actual = offload(&mut channel, Oid::OID_TCP_OFFLOAD_CURRENT_CONFIG).await;
        assert_eq!(actual.as_bytes(), expected.as_bytes());
    }
}

// Test: Fail switches to VF and back to synthetic, then retry each request.
// Expected: Empty correlated completions never imply a successful backend switch;
//       failures preserve the old path, fallback notifications are acknowledged,
//       and the next request successfully selects the requested path.
#[async_test]
async fn failed_data_path_switches_preserve_path_and_allow_retry(driver: DefaultDriver) {
    for target in [protocol::DataPath::VF, protocol::DataPath::SYNTHETIC] {
        let endpoint = TestNicEndpointState::new();
        endpoint.lock().last_use_vf = Some(false);
        let (nic, vf) = network_device_with_vf(&driver, endpoint.clone());
        let mut device = TestNicDevice::new_with_nic(&driver, nic).await;
        let mut channel = device.connect_vmbus_channel().await;
        initialize_guest_vf(&mut channel, &vf).await;
        let old_path = target == protocol::DataPath::SYNTHETIC;
        if old_path {
            switch_guest_data_path(&mut channel, protocol::DataPath::VF, 0x800).await;
            assert_eq!(endpoint.lock().last_use_vf, Some(true));
        }
        endpoint.lock().fail_next_data_path = Some(target);
        switch_guest_data_path(&mut channel, target, 0x801).await;
        if target == protocol::DataPath::VF {
            acknowledge_synthetic_data_path_notification(&mut channel).await;
        }
        assert_eq!(endpoint.lock().last_use_vf, Some(old_path));
        assert_adapter_identity(&mut channel).await;
        switch_guest_data_path(&mut channel, target, 0x802).await;
        assert_eq!(
            endpoint.lock().last_use_vf,
            Some(target == protocol::DataPath::VF)
        );
        assert_adapter_identity(&mut channel).await;
    }
}

/// Helper: describe missing, truncated and unknown NVSP requests or completions.
/// Return owned wire payloads for public worker-stop and channel-reopen cases.
fn malformed_nvsp_frames() -> [(OutgoingPacketType<'static>, Vec<u8>); 6] {
    [
        (OutgoingPacketType::InBandWithCompletion, Vec::new()),
        (
            OutgoingPacketType::InBandWithCompletion,
            protocol::MESSAGE_TYPE_INIT.to_le_bytes().to_vec(),
        ),
        (
            OutgoingPacketType::InBandWithCompletion,
            protocol::MESSAGE2_TYPE_SEND_NDIS_CONFIG
                .to_le_bytes()
                .to_vec(),
        ),
        (
            OutgoingPacketType::InBandWithCompletion,
            0xffff_ffffu32.to_le_bytes().to_vec(),
        ),
        (OutgoingPacketType::Completion, Vec::new()),
        (
            OutgoingPacketType::Completion,
            0xffff_ffffu32.to_le_bytes().to_vec(),
        ),
    ]
}

// Test: Send missing, truncated and unknown NVSP data/completion messages.
// Expected: The malformed request receives no acknowledgement, the public stop
//       and close lifecycle completes, and a fresh channel negotiates normally.
#[async_test]
async fn malformed_nvsp_framing_rejects_requests_and_allows_reopen(driver: DefaultDriver) {
    for (packet_type, payload) in malformed_nvsp_frames() {
        let mut device = nic(&driver).await;
        let mut channel = ready_channel(&mut device).await;
        channel
            .write(OutgoingPacket {
                transaction_id: 0xa00,
                packet_type,
                payload: &[&payload],
            })
            .await;
        assert_protocol_request_stops_worker(&mut channel).await;
        drop(channel);
        let mut device = device.revoke_and_new().await;
        let mut channel = ready_channel(&mut device).await;
        assert_adapter_identity(&mut channel).await;
    }
}

enum SendBufferReference {
    MissingBuffer,
    PastEndSection,
    OversizedRange,
}

/// Helper: negotiate the setup needed for one invalid send-buffer reference.
/// Return the section index and length to use in the invalid request.
async fn initialize_send_buffer_reference(
    channel: &mut TestNicChannel<'_>,
    reference: SendBufferReference,
) -> (u32, u32) {
    if matches!(reference, SendBufferReference::MissingBuffer) {
        channel.send_initialize_message().await;
        channel.send_ndis_config_message(Default::default()).await;
        channel.send_ndis_version_message().await;
        channel.send_receive_buffer_message(1).await;
        let (id, pages) = channel.nic.add_guest_pages(1).await;
        channel
            .gpadl_map
            .add(id, MultiPagedRangeBuf::from_range_buffer(1, pages).unwrap());
        channel.send_buf_id = id;
    } else {
        channel.initialize(0, Default::default()).await;
    }
    initialize_rndis_control(channel).await;
    match reference {
        SendBufferReference::MissingBuffer => (0, 1),
        SendBufferReference::PastEndSection => (1, 1),
        SendBufferReference::OversizedRange => (0, PAGE_SIZE as u32 + 1),
    }
}

/// Helper: send an NVSP packet request referring to an indexed send-buffer section.
/// Leave its completion unread so valid and invalid replies can be checked later.
async fn send_indexed_buffer_request(
    channel: &mut TestNicChannel<'_>,
    section_index: u32,
    section_size: u32,
    transaction_id: u64,
) {
    send_nvsp_message(
        channel,
        protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET,
        protocol::Message1SendRndisPacket {
            channel_type: 0,
            send_buffer_section_index: section_index,
            send_buffer_section_size: section_size,
        },
        transaction_id,
    )
    .await;
}

/// Helper: write an RNDIS frame into the registered send buffer and reference it.
/// Require successful acknowledgement of the supplied guest transaction.
async fn send_indexed_buffer_frame(
    channel: &mut TestNicChannel<'_>,
    frame: &[u8],
    transaction_id: u64,
) {
    let packet = rndisprot::Packet {
        data_offset: size_of::<rndisprot::Packet>() as u32,
        data_length: frame.len() as u32,
        ..rndisprot::Packet::new_zeroed()
    };
    let header = rndisprot::MessageHeader {
        message_type: rndisprot::MESSAGE_TYPE_PACKET_MSG,
        message_length: (size_of::<rndisprot::MessageHeader>()
            + size_of::<rndisprot::Packet>()
            + frame.len()) as u32,
    };
    {
        let memory = channel.nic.mock_vmbus.memory.clone();
        let buffer = channel
            .gpadl_map
            .clone()
            .view()
            .map(channel.send_buf_id)
            .unwrap();
        let mut writer = PagedRanges::new(&*buffer).writer(&memory);
        writer.write(header.as_bytes()).unwrap();
        writer.write(packet.as_bytes()).unwrap();
        writer.write(frame).unwrap();
    }
    send_indexed_buffer_request(channel, 0, header.message_length, transaction_id).await;
    drain_transmit_completions(channel, &[transaction_id]).await;
}

// Test: Reference an absent send buffer, an out-of-range section or an oversized range.
// Expected: Invalid references are not acknowledged or delivered to the backend;
//       reopening permits a valid indexed-buffer transmit with exact payload.
#[async_test]
async fn invalid_send_buffer_references_reject_requests_and_allow_reopen(driver: DefaultDriver) {
    use SendBufferReference::{MissingBuffer, OversizedRange, PastEndSection};
    for reference in [MissingBuffer, PastEndSection, OversizedRange] {
        let endpoint = TestNicEndpointState::new();
        let mut device = nic_with_endpoint(&driver, &endpoint).await;
        let mut channel = device.connect_vmbus_channel().await;
        let (index, size) = initialize_send_buffer_reference(&mut channel, reference).await;
        send_indexed_buffer_request(&mut channel, index, size, 0xb00).await;
        assert_protocol_request_stops_worker(&mut channel).await;
        assert!(endpoint.lock().tx_packets.is_empty());
        drop(channel);
        let mut device = device.revoke_and_new().await;
        let mut channel = ready_channel(&mut device).await;
        let frame = vec![0x84; 60];
        send_indexed_buffer_frame(&mut channel, &frame, 0xb01).await;
        assert_eq!(endpoint.lock().tx_packets, [frame]);
        assert_adapter_identity(&mut channel).await;
    }
}

// Test: Revoke either registered shared buffer after RNDIS becomes operational.
// Expected: Revocation ends the affected worker without an acknowledgement;
//       public close/reopen allows new buffers and a complete RNDIS handshake.
#[async_test]
async fn operational_buffer_revocation_allows_channel_reopen(driver: DefaultDriver) {
    for message_type in [
        protocol::MESSAGE1_TYPE_REVOKE_RECEIVE_BUFFER,
        protocol::MESSAGE1_TYPE_REVOKE_SEND_BUFFER,
    ] {
        let mut device = nic(&driver).await;
        let mut channel = ready_channel(&mut device).await;
        send_nvsp_message(&mut channel, message_type, 0u16, 0xc00).await;
        assert_protocol_request_stops_worker(&mut channel).await;
        drop(channel);
        let mut device = device.revoke_and_new().await;
        let mut channel = ready_channel(&mut device).await;
        assert_adapter_identity(&mut channel).await;
    }
}

/// Helper: size guest transmit storage for the full descriptor quota.
/// Include wire framing, page references and ring bookkeeping in the page counts.
fn transmit_window_pages() -> (usize, usize) {
    let frame_size = build_ipv4_tcp_packet().len();
    let record_size =
        size_of::<rndisprot::MessageHeader>() + size_of::<rndisprot::Packet>() + frame_size;
    let send_pages = (TX_PACKET_QUOTA * record_size).div_ceil(PAGE_SIZE);
    // GPA-direct adds two u32 header fields and at most two guest page numbers.
    let request_size = ring::PacketSize::in_band(
        size_of::<protocol::MessageHeader>()
            + size_of::<protocol::Message1SendRndisPacket>()
            + 2 * size_of::<u32>()
            + size_of::<ring::gparange::GpaRange>()
            + 2 * size_of::<u64>(),
    );
    let tx_ring_pages = 1 + (TX_PACKET_QUOTA * request_size + size_of::<u64>()).div_ceil(PAGE_SIZE);
    (tx_ring_pages, send_pages)
}

/// Helper: create a mock NIC with enough memory for a full transmit window.
/// Attach the observable backend used by completion-backpressure tests.
async fn transmit_window_device(
    driver: &DefaultDriver,
    endpoint: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    tx_ring_pages: usize,
    send_pages: usize,
) -> TestNicDevice {
    let bus = MockVmbus::new_with_guest_pages(
        MockVmbus::AVAILABLE_GUEST_PAGES + tx_ring_pages + send_pages,
    );
    TestNicDevice::new_with_nic_and_vmbus(
        driver,
        bus,
        network_device_with_endpoint(driver, endpoint.clone()),
    )
    .await
}

/// Helper: map a larger guest data buffer for the preloaded transmit window.
/// Let GPA-direct requests reference all of the window's distinct packet data.
async fn register_transmit_pages(channel: &mut TestNicChannel<'_>, send_pages: usize) {
    let (send_buf_id, pages) = channel.nic.add_guest_pages(send_pages).await;
    channel.gpadl_map.add(
        send_buf_id,
        MultiPagedRangeBuf::from_range_buffer(1, pages).unwrap(),
    );
    channel.send_buf_id = send_buf_id;
}

/// Helper: compute how many NVSP completions fit in the one-page guest receive ring.
/// Reserve ring bookkeeping space when choosing the saturation batch size.
fn guest_completion_capacity() -> usize {
    let completion_size =
        ring::PacketSize::completion(protocol::PACKET_SIZE_V1.next_multiple_of(8));
    (PAGE_SIZE - size_of::<u64>()) / completion_size
}

/// Helper: build TCP/IPv4 frames with distinct test-sequence payloads.
/// Embed each sequence ID so exact-packet assertions detect loss or replay.
fn distinct_transmit_frames(first_sequence: usize, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            let mut frame = build_ipv4_tcp_packet();
            let sequence = u32::try_from(first_sequence + index).unwrap();
            let end = frame.len();
            frame[end - size_of::<u32>()..].copy_from_slice(&sequence.to_le_bytes());
            frame
        })
        .collect()
}

/// Helper: preload a full transmit request window while the worker is stopped.
/// Start it, verify backend acceptance and then release asynchronous completions.
async fn submit_transmit_window(
    channel: &mut TestNicChannel<'_>,
    endpoint: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    frames: &[Vec<u8>],
    previous_count: usize,
) -> Vec<u64> {
    channel.stop().await;
    channel.send_offset = 0;
    endpoint.lock().complete_async_tx = false;
    // Preload the full window so the adapter's wake threshold cannot limit it.
    let transactions = mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(1))
        .until_cancelled(async {
            let mut transactions = Vec::new();
            for frame in frames {
                transactions.push(send_guest_frame(channel, frame).await);
            }
            transactions
        })
        .await
        .expect("guest ring must hold the complete transmit window");
    channel.nic.start_vmbus_channel();
    wait_for_transmits(endpoint, previous_count + frames.len()).await;
    assert_eq!(endpoint.lock().tx_completed, previous_count);
    TestNicEndpointState::release_async_transmits(endpoint);
    wait_for_transmit_completions(endpoint, previous_count + frames.len()).await;
    transactions
}

/// Helper: stop and save the exact transmit completions blocked by the guest ring.
/// Resume the same worker, not a restored one, to retain owned transmit IDs.
async fn stop_save_and_resume_deferred_tx(
    channel: &mut TestNicChannel<'_>,
    transactions: &[u64],
    completion_capacity: usize,
) {
    channel.stop().await;
    let saved = channel.save().await.unwrap().unwrap();
    let state = saved.parse::<saved_state::SavedState>().unwrap();
    let saved_state::Primary::Ready(ready) = &state.open.as_ref().unwrap().primary else {
        panic!("expected operational snapshot");
    };
    assert_eq!(
        ready.channels[0].as_ref().unwrap().pending_tx_completions,
        transactions[completion_capacity..],
    );
    // Resume this worker, not a restored one, to retain owned TX IDs.
    channel.nic.start_vmbus_channel();
}

/// Helper: check the drained transmit window's exact packets, metadata and counts.
/// Require working keepalives and no extra guest completions afterward.
async fn assert_completed_transmit_window(
    channel: &mut TestNicChannel<'_>,
    endpoint: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    expected_packets: &[Vec<u8>],
) {
    channel.send_offset = 0;
    verify_keepalive_progress(channel).await;
    assert!(
        channel
            .read_with_timeout(Duration::from_millis(20), |_| panic!(
                "unexpected extra completion"
            ))
            .await
            .is_err()
    );
    let state = endpoint.lock();
    assert_eq!(state.tx_packets, expected_packets);
    assert_eq!(state.tx_metadata.len(), expected_packets.len());
    assert_eq!(state.tx_completed, expected_packets.len());
}

// Test: Complete a TX batch without draining the guest ring, then reuse the
//       entire descriptor pool on the same NIC after draining deferred replies.
// Expected: A full ring retains the exact completion suffix; every transaction
//       completes once, and all 1,024 descriptors accept fresh, distinct payloads.
#[async_test]
async fn deferred_transmit_completions_release_the_entire_descriptor_pool(driver: DefaultDriver) {
    let (tx_ring_pages, send_pages) = transmit_window_pages();
    let endpoint = TestNicEndpointState::new();
    endpoint.lock().sync_tx = false;
    endpoint.lock().complete_async_tx = false;
    let mut device = transmit_window_device(&driver, &endpoint, tx_ring_pages, send_pages).await;
    let mut channel = device
        .connect_vmbus_channel_with_tx_ring_pages(u32::try_from(tx_ring_pages).unwrap())
        .await;
    channel.initialize(0, Default::default()).await;
    initialize_rndis_control(&mut channel).await;
    register_transmit_pages(&mut channel, send_pages).await;
    let capacity = guest_completion_capacity();
    let mut expected_packets = Vec::new();
    for (phase, count) in [capacity + 1, TX_PACKET_QUOTA].into_iter().enumerate() {
        let frames = distinct_transmit_frames(expected_packets.len(), count);
        let transactions =
            submit_transmit_window(&mut channel, &endpoint, &frames, expected_packets.len()).await;
        if phase == 0 {
            stop_save_and_resume_deferred_tx(&mut channel, &transactions, capacity).await;
        }
        drain_transmit_completions(&mut channel, &transactions).await;
        expected_packets.extend(frames);
    }
    assert_completed_transmit_window(&mut channel, &endpoint, &expected_packets).await;
}

#[derive(Clone, Copy, Debug)]
enum PacketInfoCase {
    OobOffset,
    OobLength,
    OobElements,
    VcHandle,
    PpiOutsideMessage,
    ZeroPpiSize,
    PpiRecordOverrun,
    PpiPayloadOverrun,
    TruncatedChecksumInfo,
    ChecksumBeforeEthernetEnd,
    ChecksumBeforeIpv4End,
    ChecksumBeforeIpv6End,
    UnknownPpiAfterChecksum,
}

impl PacketInfoCase {
    const ALL: [Self; 13] = [
        Self::OobOffset,
        Self::OobLength,
        Self::OobElements,
        Self::VcHandle,
        Self::PpiOutsideMessage,
        Self::ZeroPpiSize,
        Self::PpiRecordOverrun,
        Self::PpiPayloadOverrun,
        Self::TruncatedChecksumInfo,
        Self::ChecksumBeforeEthernetEnd,
        Self::ChecksumBeforeIpv4End,
        Self::ChecksumBeforeIpv6End,
        Self::UnknownPpiAfterChecksum,
    ];

    /// Helper: select the completion status expected for this packet-info case.
    /// Accept an unknown record after valid checksum PPI; reject malformed cases.
    fn expected_status(self) -> protocol::Status {
        if matches!(self, Self::UnknownPpiAfterChecksum) {
            protocol::Status::SUCCESS
        } else {
            protocol::Status::FAILURE
        }
    }
}

/// Helper: build checksum PPI flags and offsets for the named packet case.
/// Use valid IPv4 defaults unless the case targets an Ethernet or IP boundary.
fn packet_checksum_info(case: PacketInfoCase) -> rndisprot::TxTcpIpChecksumInfo {
    let mut checksum = rndisprot::TxTcpIpChecksumInfo::new_zeroed()
        .set_is_ipv4(true)
        .set_tcp_checksum(true)
        .set_ip_header_checksum(true)
        .set_tcp_header_offset(IPV4_TCP_HEADER_OFFSET);
    match case {
        PacketInfoCase::ChecksumBeforeEthernetEnd => {
            checksum = checksum.set_tcp_header_offset((ETHERNET_HEADER_LEN - 1) as u16)
        }
        PacketInfoCase::ChecksumBeforeIpv4End => {
            checksum = checksum.set_tcp_header_offset(IPV4_TCP_HEADER_OFFSET - 1)
        }
        PacketInfoCase::ChecksumBeforeIpv6End => {
            checksum = checksum
                .set_is_ipv4(false)
                .set_is_ipv6(true)
                .set_ip_header_checksum(false)
                .set_tcp_header_offset(IPV6_TCP_HEADER_OFFSET - 1);
        }
        _ => {}
    }
    checksum
}

/// Helper: serialize checksum PPI with the selected size or offset corruption.
/// Append a valid unknown record for the forward-compatibility case.
fn packet_info_bytes(case: PacketInfoCase) -> Vec<u8> {
    let checksum = packet_checksum_info(case);
    let mut ppi_header = rndisprot::PerPacketInfo {
        size: (size_of::<rndisprot::PerPacketInfo>() + size_of::<rndisprot::TxTcpIpChecksumInfo>())
            as u32,
        typ: rndisprot::PPI_TCP_IP_CHECKSUM,
        per_packet_information_offset: size_of::<rndisprot::PerPacketInfo>() as u32,
    };
    match case {
        PacketInfoCase::ZeroPpiSize => ppi_header.size = 0,
        PacketInfoCase::PpiRecordOverrun => ppi_header.size += 1,
        PacketInfoCase::PpiPayloadOverrun => {
            ppi_header.per_packet_information_offset = ppi_header.size + 1
        }
        PacketInfoCase::TruncatedChecksumInfo => ppi_header.size -= 1,
        _ => {}
    }
    let mut ppi = [ppi_header.as_bytes(), checksum.as_bytes()].concat();
    match case {
        PacketInfoCase::OobOffset
        | PacketInfoCase::OobLength
        | PacketInfoCase::OobElements
        | PacketInfoCase::VcHandle => ppi.clear(),
        PacketInfoCase::TruncatedChecksumInfo => {
            ppi.pop();
        }
        PacketInfoCase::UnknownPpiAfterChecksum => {
            ppi.extend_from_slice(
                rndisprot::PerPacketInfo {
                    size: (size_of::<rndisprot::PerPacketInfo>() + size_of::<u32>()) as u32,
                    typ: u32::MAX,
                    per_packet_information_offset: size_of::<rndisprot::PerPacketInfo>() as u32,
                }
                .as_bytes(),
            );
            ppi.extend_from_slice(&0x12345678u32.to_le_bytes());
        }
        _ => {}
    }
    ppi
}

/// Helper: assemble RNDIS packet fields, PPI bytes and the frame for one case.
/// Return the original frame separately for backend-delivery assertions.
fn packet_info_request(case: PacketInfoCase) -> (rndisprot::Packet, Vec<u8>, Vec<u8>) {
    let frame = if matches!(case, PacketInfoCase::ChecksumBeforeIpv6End) {
        build_ipv6_tcp_packet()
    } else {
        build_ipv4_tcp_packet()
    };
    let ppi = packet_info_bytes(case);
    let packet = rndisprot::Packet {
        data_offset: (size_of::<rndisprot::Packet>() + ppi.len()) as u32,
        data_length: frame.len() as u32,
        oob_data_offset: u32::from(matches!(case, PacketInfoCase::OobOffset)),
        oob_data_length: u32::from(matches!(case, PacketInfoCase::OobLength)),
        num_oob_data_elements: u32::from(matches!(case, PacketInfoCase::OobElements)),
        vc_handle: u32::from(matches!(case, PacketInfoCase::VcHandle)),
        per_packet_info_offset: if matches!(case, PacketInfoCase::PpiOutsideMessage) {
            u32::MAX
        } else {
            size_of::<rndisprot::Packet>() as u32
        },
        per_packet_info_length: ppi.len() as u32,
        ..rndisprot::Packet::new_zeroed()
    };
    (packet, [ppi.as_slice(), frame.as_slice()].concat(), frame)
}

/// Helper: check whether the packet-info case was accepted by the backend.
/// Validate its bytes and checksum metadata, or require no new backend traffic.
fn assert_packet_info_delivery(
    state: &TestNicEndpointState,
    case: PacketInfoCase,
    previous_count: usize,
    frame: &[u8],
) {
    if matches!(case, PacketInfoCase::UnknownPpiAfterChecksum) {
        assert_eq!(state.tx_packets.len(), previous_count + 1);
        assert_eq!(state.tx_packets.last().unwrap(), frame);
        assert_eq!(state.tx_metadata.len(), previous_count + 1);
        let metadata = state.tx_metadata.last().unwrap();
        assert!(metadata.flags.offload_tcp_checksum());
        assert!(metadata.flags.offload_ip_header_checksum());
        assert!(metadata.flags.is_ipv4());
        assert!(!metadata.flags.is_ipv6());
        assert!(!metadata.flags.offload_udp_checksum());
        assert!(!metadata.flags.offload_tcp_segmentation());
        assert_eq!(metadata.len as usize, frame.len());
        assert_eq!(metadata.transport_header_offset, IPV4_TCP_HEADER_OFFSET);
        assert_eq!(metadata.l2_len, ETHERNET_HEADER_LEN as u8);
        assert_eq!(metadata.l3_len, IPV4_MIN_HEADER_LEN);
        assert!(metadata.vlan.is_none());
    } else {
        assert_eq!(state.tx_packets.len(), previous_count, "{case:?}");
        assert_eq!(state.tx_metadata.len(), previous_count, "{case:?}");
    }
}

/// Helper: check a healthy transmit after a packet-info error or unknown record.
/// Require exact frame bytes and plain metadata without stale offload flags.
fn assert_plain_transmit_recovery(
    state: &TestNicEndpointState,
    case: PacketInfoCase,
    previous_count: usize,
    healthy_frame: &[u8],
) {
    let additional = if matches!(case, PacketInfoCase::UnknownPpiAfterChecksum) {
        2
    } else {
        1
    };
    assert_eq!(state.tx_packets.len(), previous_count + additional);
    assert_eq!(state.tx_packets.last().unwrap(), healthy_frame);
    assert_eq!(state.tx_metadata.len(), previous_count + additional);
    let metadata = state.tx_metadata.last().unwrap();
    assert!(!metadata.flags.offload_tcp_checksum());
    assert!(!metadata.flags.offload_ip_header_checksum());
    assert!(!metadata.flags.offload_udp_checksum());
    assert!(!metadata.flags.offload_tcp_segmentation());
    assert!(!metadata.flags.is_ipv4());
    assert!(!metadata.flags.is_ipv6());
}

// Test: Send unsupported RNDIS fields, malformed PPI records and invalid checksum
//       offsets, followed by an unknown PPI after a recognized checksum record.
// Expected: Invalid requests fail without backend delivery; unknown PPI preserves
//       recognized metadata, and valid TX and keepalive traffic remain usable.
#[async_test]
async fn rndis_packet_info_boundaries_preserve_transmit_progress(driver: DefaultDriver) {
    let endpoint = TestNicEndpointState::new();
    let mut device = nic_with_endpoint(&driver, &endpoint).await;
    let mut channel = ready_channel(&mut device).await;
    let healthy_frame = build_ipv4_tcp_packet();
    for case in PacketInfoCase::ALL {
        let (packet, payload, frame) = packet_info_request(case);
        let previous_count = endpoint.lock().tx_packets.len();
        let transaction_id = channel.transaction_id;
        channel
            .send_rndis_control_message_no_completion(
                rndisprot::MESSAGE_TYPE_PACKET_MSG,
                packet,
                &payload,
            )
            .await;
        channel
            .read_with(|packet| {
                assert_transmit_status(packet, transaction_id, case.expected_status())
            })
            .await
            .expect("packet must receive its correlated completion");
        assert_packet_info_delivery(&endpoint.lock(), case, previous_count, &frame);
        let transaction_id = send_guest_frame(&mut channel, &healthy_frame).await;
        drain_transmit_completions(&mut channel, &[transaction_id]).await;
        assert_plain_transmit_recovery(&endpoint.lock(), case, previous_count, &healthy_frame);
        verify_keepalive_progress(&mut channel).await;
    }
}

// Test: Pause the VF readiness callback, then separately test stopping the
//       device and moving its channel to another virtual processor.
// Expected: Each operation waits for the callback to finish without cancelling
//       it, and guest traffic works after the device resumes.
#[async_test]
async fn guest_ready_callback_completes_before_stop_or_retarget(driver: DefaultDriver) {
    for stop_channel in [false, true] {
        let endpoint = TestNicEndpointState::new();
        let (nic, vf) = network_device_with_vf(&driver, endpoint);
        let (ready_send, ready_recv) = mesh::oneshot();
        *vf.oneshot_ready_callback.lock() = Some(ready_send);
        let mut device = TestNicDevice::new_with_nic(&driver, nic).await;
        device.start_vmbus_channel();
        let mut channel = device.connect_vmbus_channel().await;
        advertise_guest_vf(&mut channel, &vf).await;

        let ready = mesh::CancelContext::new()
            .with_timeout(Duration::from_millis(333))
            .until_cancelled(ready_recv)
            .await
            .expect("guest-ready callback must start")
            .unwrap();
        assert!(*ready.input());
        assert!(vf.is_ready_unchanged());

        {
            // A second poll confirms the stop request reached the held callback,
            // rather than merely queuing the VMBus operation before releasing it.
            let repolled = vf.ready_callback_polled.listen();
            let operation = async {
                if stop_channel {
                    channel.stop().await;
                } else {
                    channel.retarget_vp(1).await;
                }
            };
            let mut operation = std::pin::pin!(operation);
            let callback_still_pending = mesh::CancelContext::new()
                .with_timeout(Duration::from_millis(333))
                .until_cancelled((repolled.map(|_| true), operation.as_mut().map(|_| false)).race())
                .await
                .expect("control request must wake the coordinator");
            assert!(
                callback_still_pending,
                "stop_channel={stop_channel}: operation cancelled the guest-ready callback"
            );
            assert!(
                operation.as_mut().now_or_never().is_none(),
                "stop_channel={stop_channel}: operation completed before callback release"
            );

            ready.complete(());
            operation.await;
        }

        assert_eq!(
            vf.await_ready(true, Duration::from_millis(333))
                .now_or_never(),
            Some(Ok(())),
            "guest-ready callback must finish before the operation completes"
        );
        if stop_channel {
            channel.nic.start_vmbus_channel();
        }
        verify_keepalive_progress(&mut channel).await;
    }
}

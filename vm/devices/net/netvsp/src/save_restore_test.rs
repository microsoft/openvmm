// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

#[derive(Clone, Copy)]
enum InitializationStep {
    NvspInitialize,
    NdisConfig,
    NdisVersion,
    ReceiveBuffer,
    SendBuffer,
    RndisInitialize,
}

impl InitializationStep {
    const ALL: [Self; 6] = [
        Self::NvspInitialize,
        Self::NdisConfig,
        Self::NdisVersion,
        Self::ReceiveBuffer,
        Self::SendBuffer,
        Self::RndisInitialize,
    ];
}

const RECEIVE_BUFFER_INITIALIZATION_STEPS: [InitializationStep; 4] = [
    InitializationStep::NvspInitialize,
    InitializationStep::NdisConfig,
    InitializationStep::NdisVersion,
    InitializationStep::ReceiveBuffer,
];

/// Helper: perform one named step of guest protocol initialization.
/// Let save/restore cases stop at an exact negotiation boundary.
async fn run_initialization_step(channel: &mut TestNicChannel<'_>, step: InitializationStep) {
    match step {
        InitializationStep::NvspInitialize => channel.send_initialize_message().await,
        InitializationStep::NdisConfig => {
            channel.send_ndis_config_message(Default::default()).await
        }
        InitializationStep::NdisVersion => channel.send_ndis_version_message().await,
        InitializationStep::ReceiveBuffer => channel.send_receive_buffer_message(0).await,
        InitializationStep::SendBuffer => channel.send_send_buffer_message().await,
        InitializationStep::RndisInitialize => initialize_rndis_control(channel).await,
    }
}

/// Helper: stop the channel and parse its serialized device state.
/// Expose that state for ownership checks or deliberately corrupted restore cases.
pub(super) async fn stopped_saved_state(
    channel: &mut TestNicChannel<'_>,
) -> saved_state::SavedState {
    channel.stop().await;
    channel.save().await.unwrap().unwrap().parse().unwrap()
}

/// Helper: access the operational primary channel in saved device state.
/// Reject an unexpected initialization phase before checking pending work.
pub(super) fn ready_state(state: &saved_state::SavedState) -> &saved_state::ReadyPrimary {
    let saved_state::Primary::Ready(ready) = &state.open.as_ref().unwrap().primary else {
        panic!("expected operational saved state");
    };
    ready
}

/// Helper: access mutable operational state for an explicit restore fixture.
/// Reject an unexpected initialization phase before changing saved fields.
fn ready_state_mut(state: &mut saved_state::SavedState) -> &mut saved_state::ReadyPrimary {
    let saved_state::Primary::Ready(ready) = &mut state.open.as_mut().unwrap().primary else {
        panic!("expected operational saved state");
    };
    ready
}

/// Helper: restore a saved channel into a fresh device on the same mock bus.
/// Preserve the original shared-buffer IDs before starting the restored worker.
async fn restore_running_channel<'a>(
    channel: TestNicChannel<'_>,
    device: &'a mut TestNicDevice,
    saved: SavedStateBlob,
    buffer_ids: (GpadlId, GpadlId),
) -> TestNicChannel<'a> {
    let mut channel = channel.restore(device, saved).await.unwrap();
    channel.recv_buf_id = buffer_ids.0;
    channel.send_buf_id = buffer_ids.1;
    channel.start();
    channel
}

#[derive(Clone, Copy, Debug)]
enum PartialStateCorruption {
    UnknownProtocolVersion,
    MissingReceiveGpadl,
    ZeroReceiveSuballocation,
    OversizedReceiveSuballocation,
    MissingSendGpadl,
}

impl PartialStateCorruption {
    const ALL: [Self; 5] = [
        Self::UnknownProtocolVersion,
        Self::MissingReceiveGpadl,
        Self::ZeroReceiveSuballocation,
        Self::OversizedReceiveSuballocation,
        Self::MissingSendGpadl,
    ];
}

/// Helper: inject one invalid version or buffer field into partial saved state.
/// Keep the remaining negotiation state intact so restore isolates that failure.
fn corrupt_partial_state(state: &mut saved_state::SavedState, case: PartialStateCorruption) {
    let saved_state::Primary::Init(init) = &mut state.open.as_mut().unwrap().primary else {
        panic!("expected partially initialized saved state");
    };
    match case {
        PartialStateCorruption::UnknownProtocolVersion => init.version = u32::MAX,
        PartialStateCorruption::MissingReceiveGpadl => {
            init.receive_buffer.as_mut().unwrap().gpadl_id = GpadlId(u32::MAX)
        }
        PartialStateCorruption::ZeroReceiveSuballocation => {
            init.receive_buffer.as_mut().unwrap().sub_allocation_size = 0
        }
        PartialStateCorruption::OversizedReceiveSuballocation => {
            init.receive_buffer.as_mut().unwrap().sub_allocation_size = u32::MAX
        }
        PartialStateCorruption::MissingSendGpadl => {
            init.send_buffer = Some(saved_state::SendBuffer {
                gpadl_id: GpadlId(u32::MAX),
            })
        }
    }
}

// Test: Snapshot each negotiation boundary and resume on a fresh NIC.
// Expected: Initialization continues from every saved phase and guest queries
//       return the original adapter identity after restoration.
#[async_test]
async fn snapshots_resume_every_initialization_boundary(driver: DefaultDriver) {
    for boundary in 0..=InitializationStep::ALL.len() {
        let mut original = nic(&driver).await;
        let bus = original.mock_vmbus.clone();
        let mut channel = original.connect_vmbus_channel().await;
        for &before in &InitializationStep::ALL[..boundary] {
            run_initialization_step(&mut channel, before).await;
        }
        channel.stop().await;
        let saved = channel.save().await.unwrap().unwrap();
        let ids = (channel.recv_buf_id, channel.send_buf_id);
        let mut restored =
            TestNicDevice::new_with_nic_and_vmbus(&driver, bus, network_device(&driver)).await;
        let mut channel = restore_running_channel(channel, &mut restored, saved, ids).await;
        for &after in &InitializationStep::ALL[boundary..] {
            run_initialization_step(&mut channel, after).await;
        }
        assert_eq!(
            value(&mut channel, Oid::OID_802_3_CURRENT_ADDRESS).await,
            [1, 2, 3, 4, 5, 6]
        );
    }
}

// Test: Restore partial-initialization snapshots with invalid versions or buffers.
// Expected: Unsupported protocol versions, missing GPADLs and unusable receive
//       suballocations fail through the public restore operation.
#[async_test]
async fn partial_snapshots_reject_invalid_versions_and_buffers(driver: DefaultDriver) {
    for case in PartialStateCorruption::ALL {
        let mut original = nic(&driver).await;
        let bus = original.mock_vmbus.clone();
        let mut channel = original.connect_vmbus_channel().await;
        for step in RECEIVE_BUFFER_INITIALIZATION_STEPS {
            run_initialization_step(&mut channel, step).await;
        }
        let mut state = stopped_saved_state(&mut channel).await;
        corrupt_partial_state(&mut state, case);
        let mut restored =
            TestNicDevice::new_with_nic_and_vmbus(&driver, bus, network_device(&driver)).await;
        assert!(
            channel
                .restore(&mut restored, SavedStateBlob::new(state))
                .await
                .is_err(),
            "invalid partial saved state {case:?} was accepted"
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum ReadyStateCorruption {
    ShortRssKey,
    DuplicateReceiveOwnership,
    OutOfRangeReceiveId,
}

/// Helper: restore operational device state containing selected invalid fields.
/// Require rejection through public restore rather than a partially usable NIC.
async fn reject_ready_snapshots(driver: DefaultDriver, cases: &[ReadyStateCorruption]) {
    for &case in cases {
        let mut original = nic(&driver).await;
        let bus = original.mock_vmbus.clone();
        let mut channel = original.connect_vmbus_channel().await;
        channel.initialize(0, Default::default()).await;
        initialize_rndis_control(&mut channel).await;
        channel.stop().await;
        let mut state = channel
            .save()
            .await
            .unwrap()
            .unwrap()
            .parse::<saved_state::SavedState>()
            .unwrap();
        let saved_state::Primary::Ready(ready) = &mut state.open.as_mut().unwrap().primary else {
            panic!("expected operational snapshot");
        };
        match case {
            ReadyStateCorruption::ShortRssKey => {
                ready.rss_state = Some(saved_state::RssState {
                    key: vec![
                        0;
                        usize::from(rndisprot::NDIS_RSS_HASH_SECRET_KEY_SIZE_REVISION_1) - 1
                    ],
                    indirection_table: vec![
                        0;
                        usize::from(
                            rndisprot::NDIS_RSS_INDIRECTION_TABLE_SIZE_REVISION_1
                        )
                    ],
                })
            }
            ReadyStateCorruption::DuplicateReceiveOwnership => {
                ready.channels[0].as_mut().unwrap().in_use_rx = vec![
                    saved_state::Rx { buffers: vec![0] },
                    saved_state::Rx { buffers: vec![0] },
                ]
            }
            ReadyStateCorruption::OutOfRangeReceiveId => {
                ready.channels[0].as_mut().unwrap().in_use_rx = vec![saved_state::Rx {
                    buffers: vec![u32::MAX],
                }]
            }
        }
        let mut restored =
            TestNicDevice::new_with_nic_and_vmbus(&driver, bus, network_device(&driver)).await;
        assert!(
            channel
                .restore(&mut restored, SavedStateBlob::new(state))
                .await
                .is_err(),
            "invalid ready saved state {case:?} was accepted"
        );
    }
}

// Test: Restore operational snapshots with malformed RSS keys or receive ownership.
// Expected: Invalid RSS key lengths and duplicate receive buffers are rejected
//       rather than exposing a partially restored adapter.
#[async_test]
async fn ready_snapshots_reject_invalid_rss_and_receive_ownership(driver: DefaultDriver) {
    reject_ready_snapshots(
        driver,
        &[
            ReadyStateCorruption::ShortRssKey,
            ReadyStateCorruption::DuplicateReceiveOwnership,
        ],
    )
    .await;
}

// IGNORED: An out-of-range saved receive-buffer ID panics in RxBuffers::allocate.
//       Production validation is intentionally not changed by this test campaign.
//
// Test: Restore an operational snapshot containing receive-buffer ID u32::MAX.
// Expected: Restore returns an invalid-saved-state error instead of panicking.
#[async_test]
#[ignore = "product bug: out-of-range saved receive buffer panics during restore"]
async fn out_of_range_saved_receive_buffer_returns_an_error(driver: DefaultDriver) {
    reject_ready_snapshots(driver, &[ReadyStateCorruption::OutOfRangeReceiveId]).await;
}

// Test: Restore an operational snapshot with queued transmit completions.
// Expected: Every saved transaction receives a successful guest completion,
//       and subsequent control requests are processed normally.
#[async_test]
async fn restored_transmit_completions_preserve_guest_transactions(driver: DefaultDriver) {
    let mut original = nic(&driver).await;
    let bus = original.mock_vmbus.clone();
    let mut channel = ready_channel(&mut original).await;
    let ids = (channel.recv_buf_id, channel.send_buf_id);
    let mut state = stopped_saved_state(&mut channel).await;
    ready_state_mut(&mut state).channels[0]
        .as_mut()
        .unwrap()
        .pending_tx_completions = vec![0x400, 0x401, 0x402];
    let mut restored =
        TestNicDevice::new_with_nic_and_vmbus(&driver, bus, network_device(&driver)).await;
    let mut channel =
        restore_running_channel(channel, &mut restored, SavedStateBlob::new(state), ids).await;
    drain_transmit_completions(&mut channel, &[0x400, 0x401, 0x402]).await;
    assert_adapter_identity(&mut channel).await;
}

/// Helper: encode keepalives as queued control messages in saved device state.
/// Preserve the supplied request IDs for correlated replies after restoration.
fn queued_keepalives(request_ids: &[u32]) -> Vec<saved_state::IncomingControlMessage> {
    request_ids
        .iter()
        .map(|&request_id| saved_state::IncomingControlMessage {
            message_type: rndisprot::MESSAGE_TYPE_KEEPALIVE_MSG,
            data: rndisprot::KeepaliveRequest { request_id }
                .as_bytes()
                .to_vec(),
        })
        .collect()
}

/// Helper: read a restored keepalive reply from the guest control path.
/// Require the original request ID and a successful RNDIS status.
async fn assert_keepalive_reply(channel: &mut TestNicChannel<'_>, request_id: u32) {
    let reply: rndisprot::KeepaliveComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_KEEPALIVE_CMPLT)
        .await
        .unwrap();
    assert_eq!(reply.request_id, request_id);
    assert_eq!(reply.status, rndisprot::STATUS_SUCCESS);
}

// Test: Restore queued guest control requests, save again before starting and
//       restore that snapshot into a third adapter.
// Expected: Each queued keepalive is preserved through both migrations and
//       completes with its original request ID when the adapter starts.
#[async_test]
async fn queued_guest_control_requests_survive_repeated_snapshots(driver: DefaultDriver) {
    let mut original = nic(&driver).await;
    let bus = original.mock_vmbus.clone();
    let mut channel = ready_channel(&mut original).await;
    let ids = (channel.recv_buf_id, channel.send_buf_id);
    let mut state = stopped_saved_state(&mut channel).await;
    ready_state_mut(&mut state).control_messages = queued_keepalives(&[70, 71, 72]);
    let mut middle =
        TestNicDevice::new_with_nic_and_vmbus(&driver, bus.clone(), network_device(&driver)).await;
    let mut channel = channel
        .restore(&mut middle, SavedStateBlob::new(state))
        .await
        .unwrap();
    let state = channel.save().await.unwrap().unwrap();
    let mut final_device =
        TestNicDevice::new_with_nic_and_vmbus(&driver, bus, network_device(&driver)).await;
    let mut channel = restore_running_channel(channel, &mut final_device, state, ids).await;
    for request_id in [70, 71, 72] {
        assert_keepalive_reply(&mut channel, request_id).await;
    }
}

#[derive(Clone, Copy, Debug)]
enum InvalidInitializationCase {
    RepeatedNdisConfig,
    RepeatedNdisVersion,
    RepeatedReceiveBuffer,
    RepeatedSendBuffer,
    ReceiveBeforeConfig,
    UnknownReceiveGpadl,
}

impl InvalidInitializationCase {
    const ALL: [Self; 6] = [
        Self::RepeatedNdisConfig,
        Self::RepeatedNdisVersion,
        Self::RepeatedReceiveBuffer,
        Self::RepeatedSendBuffer,
        Self::ReceiveBeforeConfig,
        Self::UnknownReceiveGpadl,
    ];

    /// Helper: select valid negotiation steps preceding an invalid request.
    /// Stop before the repeated, out-of-order or unknown-buffer operation.
    fn setup_steps(self) -> &'static [InitializationStep] {
        use InitializationStep::*;
        match self {
            Self::RepeatedNdisConfig | Self::UnknownReceiveGpadl => &[NvspInitialize, NdisConfig],
            Self::RepeatedNdisVersion | Self::RepeatedSendBuffer => {
                &[NvspInitialize, NdisConfig, NdisVersion]
            }
            Self::RepeatedReceiveBuffer => &RECEIVE_BUFFER_INITIALIZATION_STEPS,
            Self::ReceiveBeforeConfig => &[NvspInitialize],
        }
    }
}

/// Helper: submit the selected invalid negotiation sequence to the device.
/// Request a completion so the test can detect an incorrect acknowledgement.
async fn send_invalid_initialization_message(
    channel: &mut TestNicChannel<'_>,
    case: InvalidInitializationCase,
) {
    let (message_type, payload) = match case {
        InvalidInitializationCase::RepeatedNdisConfig => (
            protocol::MESSAGE2_TYPE_SEND_NDIS_CONFIG,
            protocol::Message2SendNdisConfig {
                mtu: 1514,
                reserved: 0,
                capabilities: Default::default(),
            }
            .as_bytes()
            .to_vec(),
        ),
        InvalidInitializationCase::RepeatedNdisVersion => (
            protocol::MESSAGE1_TYPE_SEND_NDIS_VERSION,
            protocol::Message1SendNdisVersion {
                ndis_major_version: 6,
                ndis_minor_version: 30,
            }
            .as_bytes()
            .to_vec(),
        ),
        InvalidInitializationCase::RepeatedReceiveBuffer
        | InvalidInitializationCase::ReceiveBeforeConfig
        | InvalidInitializationCase::UnknownReceiveGpadl => (
            protocol::MESSAGE1_TYPE_SEND_RECEIVE_BUFFER,
            protocol::Message1SendReceiveBuffer {
                gpadl_handle: match case {
                    InvalidInitializationCase::ReceiveBeforeConfig => {
                        channel.prepare_receive_buffer_gpadl(0).await
                    }
                    InvalidInitializationCase::UnknownReceiveGpadl => GpadlId(u32::MAX),
                    _ => channel.recv_buf_id,
                },
                id: 0,
                reserved: 0,
            }
            .as_bytes()
            .to_vec(),
        ),
        InvalidInitializationCase::RepeatedSendBuffer => {
            channel.send_send_buffer_message().await;
            (
                protocol::MESSAGE1_TYPE_SEND_SEND_BUFFER,
                protocol::Message1SendSendBuffer {
                    gpadl_handle: channel.send_buf_id,
                    id: 0,
                    reserved: 0,
                }
                .as_bytes()
                .to_vec(),
            )
        }
    };
    let header = protocol::MessageHeader { message_type };
    channel
        .write(OutgoingPacket {
            transaction_id: 0xeeee,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &[header.as_bytes(), &payload],
        })
        .await;
}

// Test: Repeat negotiation fields, send receive buffers before MTU negotiation,
//       and reference an unknown receive GPADL.
// Expected: Invalid sequences receive no successful completion and the device
//       remains stoppable through its public lifecycle interface.
#[async_test]
async fn invalid_initialization_sequences_are_not_acknowledged(driver: DefaultDriver) {
    for case in InvalidInitializationCase::ALL {
        let mut device = nic(&driver).await;
        let mut channel = device.connect_vmbus_channel().await;
        for &step in case.setup_steps() {
            run_initialization_step(&mut channel, step).await;
        }
        send_invalid_initialization_message(&mut channel, case).await;
        assert!(
            channel.read_with(|_| ()).await.is_err(),
            "invalid initialization case {case:?} was acknowledged"
        );
        channel.stop().await;
    }
}

struct HeldReceive {
    id: u64,
    ranges: MultiPagedRangeBuf,
    bytes: Vec<u8>,
}

/// Helper: inject a frame and read it without returning its receive buffers.
/// Retain its bytes, ranges and transaction ID for post-restore ownership checks.
async fn inject_held_receive(
    channel: &mut TestNicChannel<'_>,
    endpoint: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    bytes: Vec<u8>,
) -> HeldReceive {
    endpoint.lock().send_rx(0, bytes.clone());
    let (id, ranges) = hold_guest_receive(channel, &bytes).await;
    HeldReceive { id, ranges, bytes }
}

/// Helper: submit frames and wait until the asynchronous backend accepts them.
/// Verify their bytes and retain transaction IDs while completions remain pending.
async fn submit_live_transmits(
    channel: &mut TestNicChannel<'_>,
    endpoint: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    frames: &[Vec<u8>],
) -> Vec<u64> {
    let mut transactions = Vec::new();
    for frame in frames {
        transactions.push(send_guest_frame(channel, frame).await);
    }
    wait_for_transmits(endpoint, frames.len()).await;
    assert_eq!(endpoint.lock().tx_packets, frames);
    transactions
}

/// Helper: inspect saved ownership of accepted transmits and one held receive.
/// Require the exact pending transaction list and the original receive-buffer ID.
fn assert_saved_live_work(saved: &SavedStateBlob, transactions: &[u64], receive_id: u64) {
    let state = saved.parse::<saved_state::SavedState>().unwrap();
    let ready = ready_state(&state);
    let queue = ready.channels[0].as_ref().unwrap();
    assert_eq!(queue.pending_tx_completions, transactions);
    assert_eq!(queue.in_use_rx.len(), 1);
    assert_eq!(
        queue.in_use_rx[0].buffers,
        [u32::try_from(receive_id).unwrap()]
    );
}

/// Helper: verify that a held receive remains intact and allocated after restore.
/// Deliver a fresh frame without reusing those buffers, then release both packets.
async fn assert_restored_receive_ownership(
    channel: &mut TestNicChannel<'_>,
    endpoint: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    held: &HeldReceive,
) {
    let parser = channel.rndis_message_parser();
    assert_receive_bytes(&parser, &held.ranges, &held.bytes);
    let fresh = inject_held_receive(channel, endpoint, vec![0x5a; 60]).await;
    assert_ne!(fresh.id, held.id);
    assert_receive_bytes(&parser, &held.ranges, &held.bytes);
    complete_guest_receive(channel, held.id).await;
    complete_guest_receive(channel, fresh.id).await;
}

/// Helper: transmit a fresh frame through the restored adapter.
/// Require its successful completion and no replay of previously accepted payloads.
async fn assert_fresh_transmit_after_restore(
    channel: &mut TestNicChannel<'_>,
    endpoint: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
) {
    let fresh_transmit = vec![0x91; 60];
    let transaction_id = send_guest_frame(channel, &fresh_transmit).await;
    drain_transmit_completions(channel, &[transaction_id]).await;
    assert_eq!(endpoint.lock().tx_packets, [fresh_transmit]);
}

/// Helper: flush queued receive completions with a transmit before saving.
/// Require no remaining receive ownership or deferred transmit completions.
async fn assert_saved_channel_idle(channel: &mut TestNicChannel<'_>) {
    let transaction_id = send_guest_frame(channel, &build_ipv4_tcp_packet()).await;
    drain_transmit_completions(channel, &[transaction_id]).await;
    let state = stopped_saved_state(channel).await;
    let queue = ready_state(&state).channels[0].as_ref().unwrap();
    assert!(queue.in_use_rx.is_empty());
    assert!(queue.pending_tx_completions.is_empty());
}

// Test: Save with accepted asynchronous transmits and an uncompleted guest receive.
// Expected: Restore completes each transmit once without replaying its payload,
//       preserves receive bytes/ownership, and accepts fresh traffic afterward.
#[async_test]
async fn live_transmit_and_receive_ownership_survive_snapshot(driver: DefaultDriver) {
    let endpoint = TestNicEndpointState::new();
    endpoint.lock().sync_tx = false;
    let mut original = nic_with_endpoint(&driver, &endpoint).await;
    let bus = original.mock_vmbus.clone();
    let mut channel = original.connect_vmbus_channel().await;
    channel.initialize(0, Default::default()).await;
    initialize_rndis_for_rx(&mut channel).await;
    let frames = [vec![0x31; 60], vec![0x72; 1500]];
    let transactions = submit_live_transmits(&mut channel, &endpoint, &frames).await;
    let held = inject_held_receive(&mut channel, &endpoint, vec![0xa5; 60]).await;
    channel.stop().await;
    let ids = (channel.recv_buf_id, channel.send_buf_id);
    let saved = channel.save().await.unwrap().unwrap();
    assert_saved_live_work(&saved, &transactions, held.id);
    let fresh_endpoint = TestNicEndpointState::new();
    let mut restored = nic_with_endpoint_on_bus(&driver, bus, &fresh_endpoint).await;
    let mut channel = restore_running_channel(channel, &mut restored, saved, ids).await;
    drain_transmit_completions(&mut channel, &transactions).await;
    assert_restored_receive_ownership(&mut channel, &fresh_endpoint, &held).await;
    assert_fresh_transmit_after_restore(&mut channel, &fresh_endpoint).await;
    assert_adapter_identity(&mut channel).await;
    assert_saved_channel_idle(&mut channel).await;
}

/// Helper: consume keepalive replies without acknowledging their receive buffers.
/// Exhaust the reserved control-buffer pool and retain each held transaction ID.
async fn hold_keepalive_replies(channel: &mut TestNicChannel<'_>) -> Vec<u64> {
    let parser = channel.rndis_message_parser();
    let mut held = Vec::new();
    for request_id in 0..RX_RESERVED_CONTROL_BUFFERS {
        channel
            .send_rndis_control_message(
                rndisprot::MESSAGE_TYPE_KEEPALIVE_MSG,
                rndisprot::KeepaliveRequest { request_id },
                &[],
            )
            .await;
        let transaction_id = channel
            .read_with(|packet| {
                let IncomingPacket::Data(data) = packet else {
                    panic!("expected keepalive reply");
                };
                let (header, ranges) = parser.parse_control_message(data);
                assert_eq!(header.message_type, rndisprot::MESSAGE_TYPE_KEEPALIVE_CMPLT);
                let reply: rndisprot::KeepaliveComplete = parser.get(&ranges);
                assert_eq!(reply.request_id, request_id);
                assert_eq!(reply.status, rndisprot::STATUS_SUCCESS);
                data.transaction_id().unwrap()
            })
            .await
            .unwrap();
        held.push(transaction_id);
    }
    held
}

/// Helper: submit a keepalive while earlier replies hold every control buffer.
/// Use a later accepted transmit to prove the queued request reached the worker.
async fn queue_keepalive_behind_held_responses(
    channel: &mut TestNicChannel<'_>,
    endpoint: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    request_id: u32,
) -> u64 {
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_KEEPALIVE_MSG,
            rndisprot::KeepaliveRequest { request_id },
            &[],
        )
        .await;
    // A later accepted transmit proves the preceding request reached the worker.
    let transmit_id = send_guest_frame(channel, &[0xbb; 60]).await;
    wait_for_transmits(endpoint, 1).await;
    transmit_id
}

/// Helper: inspect a saved keepalive blocked behind held response buffers.
/// Require its exact request bytes, receive ownership and pending transmit.
fn assert_saved_queued_control(
    saved: &SavedStateBlob,
    held: &[u64],
    transmit_id: u64,
    request_id: u32,
) {
    let state = saved.parse::<saved_state::SavedState>().unwrap();
    let ready = ready_state(&state);
    assert_eq!(ready.control_messages.len(), 1);
    assert_eq!(
        ready.control_messages[0].message_type,
        rndisprot::MESSAGE_TYPE_KEEPALIVE_MSG
    );
    assert_eq!(
        ready.control_messages[0].data,
        rndisprot::KeepaliveRequest { request_id }.as_bytes()
    );
    let queue = ready.channels[0].as_ref().unwrap();
    assert_eq!(queue.pending_tx_completions, [transmit_id]);
    let mut allocated: Vec<_> = queue
        .in_use_rx
        .iter()
        .flat_map(|rx| &rx.buffers)
        .copied()
        .collect();
    allocated.sort_unstable();
    let mut expected: Vec<_> = held.iter().map(|&id| u32::try_from(id).unwrap()).collect();
    expected.sort_unstable();
    assert_eq!(allocated, expected);
}

/// Helper: release one held response buffer so the queued keepalive can complete.
/// Check its correlated reply and then return the remaining held buffers.
async fn release_queued_keepalive(
    channel: &mut TestNicChannel<'_>,
    mut held: Vec<u64>,
    request_id: u32,
) {
    complete_guest_receive(channel, held.remove(0)).await;
    assert_keepalive_reply(channel, request_id).await;
    for transaction_id in held {
        complete_guest_receive(channel, transaction_id).await;
    }
}

/// Helper: construct saved wire state for an unfinished or failed VF switch.
/// Preserve the target and transaction without claiming to save a live switch.
async fn pending_switch_state(
    channel: &mut TestNicChannel<'_>,
    target: protocol::DataPath,
    transaction_id: u64,
    result: Option<bool>,
) -> SavedStateBlob {
    let mut state = stopped_saved_state(channel).await;
    // This models saved wire state, rather than saving a live pending switch.
    ready_state_mut(&mut state).guest_vf_state = saved_state::GuestVfState::DataPathSwitchPending {
        to_guest: target == protocol::DataPath::VF,
        id: Some(transaction_id),
        result,
    };
    SavedStateBlob::new(state)
}

/// Helper: create a synthetic backend for a restored pending-switch case.
/// Fail the VF attempt only when the saved state has no recorded switch result.
fn pending_switch_failure_endpoint(
    result: Option<bool>,
) -> Arc<parking_lot::Mutex<TestNicEndpointState>> {
    let endpoint = TestNicEndpointState::new();
    {
        let mut state = endpoint.lock();
        state.last_use_vf = Some(false);
        if result.is_none() {
            state.fail_next_data_path = Some(protocol::DataPath::VF);
        }
    }
    endpoint
}

// Test: Exhaust guest control buffers and save a genuinely queued keepalive.
// Expected: Held response buffers and the queued request survive restore;
//       releasing a buffer produces one response with the original request ID.
#[async_test]
async fn live_queued_control_request_survives_snapshot(driver: DefaultDriver) {
    let endpoint = TestNicEndpointState::new();
    endpoint.lock().sync_tx = false;
    let mut original = nic_with_endpoint(&driver, &endpoint).await;
    let bus = original.mock_vmbus.clone();
    let mut channel = ready_channel(&mut original).await;
    let held = hold_keepalive_replies(&mut channel).await;
    let request_id = 0xf00;
    let transmit_id =
        queue_keepalive_behind_held_responses(&mut channel, &endpoint, request_id).await;
    channel.stop().await;
    let ids = (channel.recv_buf_id, channel.send_buf_id);
    let saved = channel.save().await.unwrap().unwrap();
    assert_saved_queued_control(&saved, &held, transmit_id, request_id);
    let mut restored =
        TestNicDevice::new_with_nic_and_vmbus(&driver, bus, network_device(&driver)).await;
    let mut channel = restore_running_channel(channel, &mut restored, saved, ids).await;
    drain_transmit_completions(&mut channel, &[transmit_id]).await;
    release_queued_keepalive(&mut channel, held, request_id).await;
    assert_adapter_identity(&mut channel).await;
}

// Test: Restore wire snapshots containing an unfinished or already-failed VF switch.
// Expected: The unfinished switch attempts the backend and handles its failure;
//       an already-failed switch is not replayed, both complete the original
//       guest request while staying synthetic, and a subsequent retry succeeds.
#[async_test]
async fn restored_pending_vf_switch_failures_preserve_path_and_allow_retry(driver: DefaultDriver) {
    for result in [None, Some(false)] {
        let endpoint = TestNicEndpointState::new();
        endpoint.lock().last_use_vf = Some(false);
        let (nic, vf) = network_device_with_vf(&driver, endpoint);
        let mut original = TestNicDevice::new_with_nic(&driver, nic).await;
        let bus = original.mock_vmbus.clone();
        let mut channel = original.connect_vmbus_channel().await;
        initialize_guest_vf(&mut channel, &vf).await;
        let ids = (channel.recv_buf_id, channel.send_buf_id);
        let saved = pending_switch_state(&mut channel, protocol::DataPath::VF, 0x900, result).await;
        let endpoint = pending_switch_failure_endpoint(result);
        let (nic, _) = network_device_with_vf(&driver, endpoint.clone());
        let mut restored = TestNicDevice::new_with_nic_and_vmbus(&driver, bus, nic).await;
        let mut channel = restore_running_channel(channel, &mut restored, saved, ids).await;
        read_guest_data_path_completion(&mut channel, 0x900).await;
        acknowledge_synthetic_data_path_notification(&mut channel).await;
        assert_eq!(endpoint.lock().last_use_vf, Some(false));
        switch_guest_data_path(&mut channel, protocol::DataPath::VF, 0x901).await;
        assert_eq!(endpoint.lock().last_use_vf, Some(true));
        assert_adapter_identity(&mut channel).await;
    }
}

/// Helper: validate the host's VF disassociation notification after restore.
/// Acknowledge its fixed transaction so the guest can continue using the NIC.
async fn acknowledge_missing_vf(channel: &mut TestNicChannel<'_>) {
    let transaction_id = channel
        .read_with(|packet| {
            let IncomingPacket::Data(data) = packet else {
                panic!("expected VF disassociation");
            };
            let mut reader = data.reader();
            let header: protocol::MessageHeader = reader.read_plain().unwrap();
            assert_eq!(
                header.message_type,
                protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION
            );
            let association: protocol::Message4SendVfAssociation = reader.read_plain().unwrap();
            assert_eq!(association.vf_allocated, 0);
            assert_eq!(data.transaction_id(), Some(VF_ASSOCIATION_TRANSACTION_ID));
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

/// Helper: retry a missing VF and verify that the backend remains synthetic.
/// Require successful fresh traffic and the original adapter identity afterward.
async fn assert_missing_vf_keeps_synthetic_traffic(
    channel: &mut TestNicChannel<'_>,
    endpoint: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
) {
    assert_eq!(endpoint.lock().last_use_vf, Some(false));
    switch_guest_data_path(channel, protocol::DataPath::VF, 0xa02).await;
    assert_eq!(endpoint.lock().last_use_vf, Some(false));
    let frame = vec![0x69; 60];
    let transaction_id = send_guest_frame(channel, &frame).await;
    drain_transmit_completions(channel, &[transaction_id]).await;
    assert_eq!(endpoint.lock().tx_packets, [frame]);
    assert_adapter_identity(channel).await;
}

// Test: Restore a pending switch in either direction after the VF disappears.
// Expected: The original request completes, the guest learns that the VF is
//       unavailable, later VF requests cannot select it, and synthetic traffic
//       continues with the original adapter identity.
#[async_test]
async fn restored_pending_switch_with_missing_vf_preserves_synthetic_traffic(
    driver: DefaultDriver,
) {
    for target in [protocol::DataPath::SYNTHETIC, protocol::DataPath::VF] {
        let endpoint = TestNicEndpointState::new();
        endpoint.lock().last_use_vf = Some(false);
        let (nic, vf) = network_device_with_vf(&driver, endpoint);
        let mut original = TestNicDevice::new_with_nic(&driver, nic).await;
        let bus = original.mock_vmbus.clone();
        let mut channel = original.connect_vmbus_channel().await;
        initialize_guest_vf(&mut channel, &vf).await;
        if target == protocol::DataPath::SYNTHETIC {
            switch_guest_data_path(&mut channel, protocol::DataPath::VF, 0xa00).await;
        }
        let ids = (channel.recv_buf_id, channel.send_buf_id);
        let saved = pending_switch_state(&mut channel, target, 0xa01, None).await;
        let endpoint = TestNicEndpointState::new();
        endpoint.lock().last_use_vf = Some(target == protocol::DataPath::SYNTHETIC);
        let mut restored = nic_with_endpoint_on_bus(&driver, bus, &endpoint).await;
        let mut channel = restore_running_channel(channel, &mut restored, saved, ids).await;
        read_guest_data_path_completion(&mut channel, 0xa01).await;
        if target == protocol::DataPath::VF {
            acknowledge_synthetic_data_path_notification(&mut channel).await;
        }
        acknowledge_missing_vf(&mut channel).await;
        assert_missing_vf_keeps_synthetic_traffic(&mut channel, &endpoint).await;
    }
}

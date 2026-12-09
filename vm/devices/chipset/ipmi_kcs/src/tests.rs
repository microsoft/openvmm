// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for KCS protocol, SEL, and save/restore behavior.

use super::*;
use ipmi_protocol::*;
use pal_async::DefaultDriver;
use pal_async::async_test;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI64;
use std::sync::atomic::Ordering;
use test_with_tracing::test;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveRestore;
use vmcore::save_restore::SavedStateBlob;
use vmcore::vmtime::SavedState as VmTimeSavedState;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeAccess;
use vmcore::vmtime::VmTimeKeeper;

const APPLICATION_REQUEST: u8 = NETFN_APPLICATION << 2;
const STORAGE_REQUEST: u8 = NETFN_STORAGE << 2;

#[derive(Clone)]
struct FakeClock(Arc<AtomicI64>);

impl FakeClock {
    fn new(seconds: i64) -> Self {
        Self(Arc::new(AtomicI64::new(seconds)))
    }

    fn set(&self, seconds: i64) {
        self.0.store(seconds, Ordering::Relaxed);
    }
}

#[async_trait::async_trait]
impl WallClock for FakeClock {
    async fn unix_seconds(&mut self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

async fn stopped_vmtime(driver: &DefaultDriver) -> (VmTimeKeeper, VmTimeAccess) {
    let keeper = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
    let access = keeper
        .builder()
        .build(driver)
        .await
        .unwrap()
        .access("ipmi_kcs");
    (keeper, access)
}

#[derive(Default)]
struct SinkState {
    records: Vec<(u16, [u8; 16])>,
}

struct SharedSink {
    state: Arc<Mutex<SinkState>>,
    accept: Arc<AtomicBool>,
}

impl SelEventSink for SharedSink {
    fn try_send(&mut self, record_id: u16, record: SelRecord) -> bool {
        if !self.accept.load(Ordering::Relaxed) {
            return false;
        }
        self.state.lock().records.push((record_id, record));
        true
    }
}

fn device(seconds: i64) -> (FakeClock, IpmiKcs) {
    let clock = FakeClock::new(seconds);
    (clock.clone(), IpmiKcs::new(Box::new(clock)))
}

fn storage_request(command: u8, data: &[u8]) -> Vec<u8> {
    let mut request = vec![STORAGE_REQUEST, command];
    request.extend_from_slice(data);
    request
}

async fn submit_request(device: &mut IpmiKcs, request: &[u8]) {
    assert!(!request.is_empty());
    device.write_command(KCS_COMMAND_WRITE_START);
    assert_eq!(device.read_status().state(), KcsState::WRITE);
    assert_eq!(device.read_data(), 0);

    for byte in &request[..request.len() - 1] {
        device.write_data(*byte).await;
        assert_eq!(device.read_status().state(), KcsState::WRITE);
        assert_eq!(device.read_data(), 0);
    }

    device.write_command(KCS_COMMAND_WRITE_END);
    assert_eq!(device.read_data(), 0);
    device.write_data(request[request.len() - 1]).await;
}

async fn read_response(device: &mut IpmiKcs) -> Vec<u8> {
    let mut response = Vec::new();
    loop {
        assert_eq!(device.read_status().state(), KcsState::READ);
        assert!(device.read_status().obf());
        response.push(device.read_data());
        assert!(!device.read_status().obf());

        device.write_data(KCS_DATA_READ_NEXT).await;
        if device.read_status().state() == KcsState::IDLE {
            assert!(device.read_status().obf());
            assert_eq!(device.read_data(), 0);
            break;
        }
    }
    response
}

async fn transact(device: &mut IpmiKcs, request: &[u8]) -> Vec<u8> {
    submit_request(device, request).await;
    read_response(device).await
}

fn assert_completion(response: &[u8], request_netfn_lun: u8, command: u8, completion: u8) {
    assert_eq!(
        response.get(..3),
        Some([request_netfn_lun | 0x04, command, completion].as_slice())
    );
}

async fn add_record(device: &mut IpmiKcs, fill: u8) -> Vec<u8> {
    transact(device, &storage_request(COMMAND_ADD_SEL_ENTRY, &[fill; 16])).await
}

async fn clear(device: &mut IpmiKcs, reservation: u16, action: u8) -> Vec<u8> {
    let mut data = Vec::from(reservation.to_le_bytes());
    data.extend_from_slice(b"CLR");
    data.push(action);
    transact(device, &storage_request(COMMAND_CLEAR_SEL, &data)).await
}

#[async_test]
async fn kcs_transitions_and_get_device_id() {
    let (_, mut device) = device(100);
    assert_eq!(device.read_status(), KcsStatus::new());

    device.write_command(KCS_COMMAND_WRITE_START);
    let status = device.read_status();
    assert_eq!(status.state(), KcsState::WRITE);
    assert!(status.obf());
    assert!(status.cd());
    assert!(!status.ibf());
    assert_eq!(device.read_data(), 0);

    device.write_data(APPLICATION_REQUEST).await;
    let status = device.read_status();
    assert_eq!(status.state(), KcsState::WRITE);
    assert!(status.obf());
    assert!(!status.cd());
    assert_eq!(device.read_data(), 0);

    device.write_command(KCS_COMMAND_WRITE_END);
    assert_eq!(device.read_status().state(), KcsState::WRITE);
    assert!(device.read_status().cd());
    assert_eq!(device.read_data(), 0);

    device.write_data(COMMAND_GET_DEVICE_ID).await;
    assert_eq!(device.read_status().state(), KcsState::READ);
    assert!(!device.read_status().cd());
    let response = read_response(&mut device).await;
    assert_eq!(
        response,
        [
            APPLICATION_REQUEST | 0x04,
            COMMAND_GET_DEVICE_ID,
            COMPLETION_SUCCESS,
            0x20,
            0x01,
            0x02,
            0x00,
            0x02,
            0x04,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ]
    );
}

#[async_test]
async fn abort_exposes_status_byte_then_returns_idle() {
    let (_, mut device) = device(0);
    device.write_command(KCS_COMMAND_WRITE_START);
    assert_eq!(device.read_data(), 0);
    device.write_data(APPLICATION_REQUEST).await;
    assert_eq!(device.read_data(), 0);

    // IPMI v2.0 KCS error recovery: GET_STATUS/ABORT, clear OBF, write a
    // dummy 0x00 data byte, read the status byte, then READ_NEXT to IDLE.
    device.write_command(KCS_COMMAND_GET_STATUS_ABORT);
    assert_eq!(device.read_status().state(), KcsState::WRITE);
    assert!(device.read_status().cd());
    assert_eq!(device.read_data(), 0);
    assert!(!device.read_status().obf());

    device.write_data(0).await;
    assert_eq!(device.read_status().state(), KcsState::READ);
    assert!(device.read_status().obf());
    assert_eq!(device.read_data(), KCS_STATUS_ABORTED_BY_COMMAND);

    device.write_data(KCS_DATA_READ_NEXT).await;
    assert_eq!(device.read_status().state(), KcsState::IDLE);
    assert!(!device.read_status().cd());
    assert_eq!(device.read_data(), 0);

    let response = transact(&mut device, &[APPLICATION_REQUEST, COMMAND_GET_DEVICE_ID]).await;
    assert_completion(
        &response,
        APPLICATION_REQUEST,
        COMMAND_GET_DEVICE_ID,
        COMPLETION_SUCCESS,
    );
}

#[async_test]
async fn abort_recovers_from_read_and_error_states() {
    let (_, mut device) = device(0);

    for initial_state in [KcsState::READ, KcsState::ERROR] {
        submit_request(&mut device, &[APPLICATION_REQUEST, COMMAND_GET_DEVICE_ID]).await;
        assert_eq!(device.read_status().state(), KcsState::READ);
        if initial_state == KcsState::ERROR {
            device.write_data(0x69).await;
        }
        assert_eq!(device.read_status().state(), initial_state);

        device.read_data();
        device.write_command(KCS_COMMAND_GET_STATUS_ABORT);
        assert_eq!(device.read_status().state(), KcsState::WRITE);
        assert_eq!(device.read_data(), 0);
        device.write_data(0).await;
        assert_eq!(device.read_status().state(), KcsState::READ);
        assert_eq!(device.read_data(), KCS_STATUS_ABORTED_BY_COMMAND);
        device.write_data(KCS_DATA_READ_NEXT).await;
        assert_eq!(device.read_status().state(), KcsState::IDLE);
        assert_eq!(device.read_data(), 0);
    }
}

#[async_test]
async fn malformed_kcs_sequences_are_handled_without_panicking() {
    let (_, mut device) = device(0);

    device.write_data(0).await;
    assert_eq!(device.read_status().state(), KcsState::IDLE);

    device.reset();
    device.write_command(KCS_DATA_READ_NEXT);
    assert_eq!(device.read_status().state(), KcsState::IDLE);

    device.reset();
    device.write_command(0xff);
    assert_eq!(device.read_status().state(), KcsState::WRITE);
    assert_eq!(device.read_data(), 0);
    device.write_data(0).await;
    assert_eq!(device.read_status().state(), KcsState::READ);
    assert_eq!(device.read_data(), KCS_STATUS_ILLEGAL_CONTROL_CODE);

    device.reset();
    device.write_command(KCS_COMMAND_WRITE_END);
    assert_eq!(device.read_status().state(), KcsState::WRITE);
    assert_eq!(device.read_data(), 0);

    device.reset();
    submit_request(&mut device, &[APPLICATION_REQUEST]).await;
    assert_eq!(device.read_status().state(), KcsState::ERROR);

    device.reset();
    submit_request(&mut device, &[APPLICATION_REQUEST, COMMAND_GET_DEVICE_ID]).await;
    assert_eq!(device.read_data(), APPLICATION_REQUEST | 0x04);
    device.write_data(0x69).await;
    assert_eq!(device.read_status().state(), KcsState::ERROR);
    assert_eq!(device.read_data(), 0xff);
}

#[async_test]
async fn request_buffer_boundaries_are_safe() {
    let (_, mut device) = device(0);
    for length in [63, 64] {
        let response = transact(&mut device, &vec![0; length]).await;
        assert_completion(&response, 0, 0, COMPLETION_INVALID_COMMAND);
    }

    device.write_command(KCS_COMMAND_WRITE_START);
    assert_eq!(device.read_data(), 0);
    for _ in 0..64 {
        device.write_data(0).await;
        assert_eq!(device.read_status().state(), KcsState::WRITE);
        assert_eq!(device.read_data(), 0);
    }
    device.write_command(KCS_COMMAND_WRITE_END);
    assert_eq!(device.read_data(), 0);
    device.write_data(0).await;
    assert_eq!(device.read_status().state(), KcsState::READ);
    let response = read_response(&mut device).await;
    assert_completion(&response, 0, 0, COMPLETION_INVALID_COMMAND);
}

#[async_test]
async fn command_lengths_and_unknown_commands_return_completion_codes() {
    let (_, mut device) = device(0);

    let response = transact(&mut device, &[APPLICATION_REQUEST, 0xfe]).await;
    assert_completion(
        &response,
        APPLICATION_REQUEST,
        0xfe,
        COMPLETION_INVALID_COMMAND,
    );
    let response = transact(&mut device, &storage_request(0xfe, &[])).await;
    assert_completion(&response, STORAGE_REQUEST, 0xfe, COMPLETION_INVALID_COMMAND);
    let response = transact(
        &mut device,
        &[APPLICATION_REQUEST, COMMAND_GET_DEVICE_ID, 0],
    )
    .await;
    assert_completion(
        &response,
        APPLICATION_REQUEST,
        COMMAND_GET_DEVICE_ID,
        COMPLETION_SUCCESS,
    );

    for command in [
        COMMAND_GET_SEL_INFO,
        COMMAND_RESERVE_SEL,
        COMMAND_GET_SEL_TIME,
    ] {
        let response = transact(&mut device, &storage_request(command, &[0])).await;
        assert_completion(&response, STORAGE_REQUEST, command, COMPLETION_SUCCESS);
    }

    for (command, valid_length) in [
        (COMMAND_GET_SEL_ENTRY, 6),
        (COMMAND_ADD_SEL_ENTRY, 16),
        (COMMAND_CLEAR_SEL, 6),
        (COMMAND_SET_SEL_TIME, 4),
    ] {
        let response = transact(
            &mut device,
            &storage_request(command, &vec![0; valid_length - 1]),
        )
        .await;
        assert_completion(
            &response,
            STORAGE_REQUEST,
            command,
            COMPLETION_INVALID_REQUEST_LENGTH,
        );
    }

    let response = transact(
        &mut device,
        &storage_request(COMMAND_GET_SEL_ENTRY, &[0, 0, 0, 0, 0, 0, 0xff]),
    )
    .await;
    assert_completion(
        &response,
        STORAGE_REQUEST,
        COMMAND_GET_SEL_ENTRY,
        COMPLETION_RECORD_NOT_PRESENT,
    );

    for (command, data) in [
        (COMMAND_ADD_SEL_ENTRY, vec![0; 17]),
        (COMMAND_CLEAR_SEL, vec![0, 0, b'C', b'L', b'R', 0, 0xff]),
        (COMMAND_SET_SEL_TIME, vec![0; 5]),
    ] {
        let response = transact(&mut device, &storage_request(command, &data)).await;
        assert_completion(&response, STORAGE_REQUEST, command, COMPLETION_SUCCESS);
    }
}

#[async_test]
async fn sel_info_add_and_record_preservation() {
    let (_, mut device) = device(0x0102_0304);

    let info = transact(&mut device, &storage_request(COMMAND_GET_SEL_INFO, &[])).await;
    assert_eq!(
        info,
        [
            STORAGE_REQUEST | 0x04,
            COMMAND_GET_SEL_INFO,
            COMPLETION_SUCCESS,
            0x51,
            0,
            0,
            0,
            8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0x02,
        ]
    );

    let mut record = [0xa5; 16];
    record[2] = 0x02;
    record[7] = 0x77;
    let response = transact(
        &mut device,
        &storage_request(COMMAND_ADD_SEL_ENTRY, &record),
    )
    .await;
    assert_eq!(
        response,
        [
            STORAGE_REQUEST | 0x04,
            COMMAND_ADD_SEL_ENTRY,
            COMPLETION_SUCCESS,
            1,
            0,
        ]
    );

    let stored = device.sel_record(0).unwrap();
    assert_eq!(&stored[0..2], &1u16.to_le_bytes());
    assert_eq!(stored[2], 0x02);
    assert_eq!(&stored[3..7], &0x0102_0304u32.to_le_bytes());
    assert_eq!(stored[7], 0x77);
    assert_eq!(&stored[8..], &record[8..]);

    let info = transact(&mut device, &storage_request(COMMAND_GET_SEL_INFO, &[])).await;
    assert_eq!(u16::from_le_bytes([info[4], info[5]]), 1);
    assert_eq!(u16::from_le_bytes([info[6], info[7]]), 2032);
    assert_eq!(
        u32::from_le_bytes([info[8], info[9], info[10], info[11]]),
        0x0102_0304
    );
}

#[async_test]
async fn oem_non_timestamped_records_preserve_payload() {
    let (clock, mut device) = device(0x0102_0304);

    let mut record = [0; 16];
    record[2] = 0xe0;
    for (i, byte) in record[3..].iter_mut().enumerate() {
        *byte = 0x30 + i as u8;
    }
    let response = transact(
        &mut device,
        &storage_request(COMMAND_ADD_SEL_ENTRY, &record),
    )
    .await;
    assert_completion(
        &response,
        STORAGE_REQUEST,
        COMMAND_ADD_SEL_ENTRY,
        COMPLETION_SUCCESS,
    );

    let stored = device.sel_record(0).unwrap();
    assert_eq!(&stored[0..2], &1u16.to_le_bytes());
    assert_eq!(&stored[2..], &record[2..]);

    let info = transact(&mut device, &storage_request(COMMAND_GET_SEL_INFO, &[])).await;
    assert_eq!(
        u32::from_le_bytes([info[8], info[9], info[10], info[11]]),
        0x0102_0304
    );

    clock.set(0x0102_0400);
    let mut timestamped = [0; 16];
    timestamped[2] = 0xdf;
    add_record_bytes(&mut device, &timestamped).await;
    assert_eq!(
        &device.sel_record(1).unwrap()[3..7],
        &0x0102_0400u32.to_le_bytes()
    );
}

async fn add_record_bytes(device: &mut IpmiKcs, record: &[u8; 16]) {
    let response = transact(device, &storage_request(COMMAND_ADD_SEL_ENTRY, record)).await;
    assert_completion(
        &response,
        STORAGE_REQUEST,
        COMMAND_ADD_SEL_ENTRY,
        COMPLETION_SUCCESS,
    );
}

#[async_test]
async fn sel_entry_ids_sentinels_partial_reads_and_reservations() {
    let (_, mut device) = device(10);
    let empty = transact(
        &mut device,
        &storage_request(COMMAND_GET_SEL_ENTRY, &[0, 0, 0, 0, 0, 16]),
    )
    .await;
    assert_completion(
        &empty,
        STORAGE_REQUEST,
        COMMAND_GET_SEL_ENTRY,
        COMPLETION_RECORD_NOT_PRESENT,
    );

    assert_eq!(add_record(&mut device, 0x11).await[3..5], [1, 0]);
    assert_eq!(add_record(&mut device, 0x22).await[3..5], [2, 0]);

    let reserve_one = transact(&mut device, &storage_request(COMMAND_RESERVE_SEL, &[])).await;
    let reservation_one = u16::from_le_bytes([reserve_one[3], reserve_one[4]]);
    let reserve_two = transact(&mut device, &storage_request(COMMAND_RESERVE_SEL, &[])).await;
    let reservation_two = u16::from_le_bytes([reserve_two[3], reserve_two[4]]);
    assert_eq!(reservation_one, 1);
    assert_eq!(reservation_two, 2);

    let mut old_reservation = Vec::from(reservation_one.to_le_bytes());
    old_reservation.extend_from_slice(&[0, 0, 0, 16]);
    let response = transact(
        &mut device,
        &storage_request(COMMAND_GET_SEL_ENTRY, &old_reservation),
    )
    .await;
    assert_completion(
        &response,
        STORAGE_REQUEST,
        COMMAND_GET_SEL_ENTRY,
        COMPLETION_SUCCESS,
    );

    let mut first_partial = Vec::from(0u16.to_le_bytes());
    first_partial.extend_from_slice(&0u16.to_le_bytes());
    first_partial.extend_from_slice(&[7, 4]);
    let response = transact(
        &mut device,
        &storage_request(COMMAND_GET_SEL_ENTRY, &first_partial),
    )
    .await;
    assert_completion(
        &response,
        STORAGE_REQUEST,
        COMMAND_GET_SEL_ENTRY,
        COMPLETION_SUCCESS,
    );
    assert_eq!(&response[3..5], &2u16.to_le_bytes());
    assert_eq!(&response[5..], &[0x11; 4]);

    let mut last = Vec::from(reservation_two.to_le_bytes());
    last.extend_from_slice(&0xffffu16.to_le_bytes());
    last.extend_from_slice(&[0, 0xff]);
    let response = transact(&mut device, &storage_request(COMMAND_GET_SEL_ENTRY, &last)).await;
    assert_eq!(&response[3..5], &0xffffu16.to_le_bytes());
    assert_eq!(response.len(), 21);
    assert_eq!(&response[5..7], &2u16.to_le_bytes());

    let mut missing = Vec::from(0u16.to_le_bytes());
    missing.extend_from_slice(&999u16.to_le_bytes());
    missing.extend_from_slice(&[0, 16]);
    let response = transact(
        &mut device,
        &storage_request(COMMAND_GET_SEL_ENTRY, &missing),
    )
    .await;
    assert_completion(
        &response,
        STORAGE_REQUEST,
        COMMAND_GET_SEL_ENTRY,
        COMPLETION_RECORD_NOT_PRESENT,
    );

    let response = transact(
        &mut device,
        &storage_request(COMMAND_GET_SEL_ENTRY, &[0, 0, 0, 0, 16, 1]),
    )
    .await;
    assert_completion(
        &response,
        STORAGE_REQUEST,
        COMMAND_GET_SEL_ENTRY,
        COMPLETION_PARAMETER_OUT_OF_RANGE,
    );
}

#[async_test]
async fn sel_capacity_is_bounded_without_overwrite() {
    let (_, mut device) = device(1);
    for expected_id in 1..=128u16 {
        let response = add_record(&mut device, expected_id as u8).await;
        assert_completion(
            &response,
            STORAGE_REQUEST,
            COMMAND_ADD_SEL_ENTRY,
            COMPLETION_SUCCESS,
        );
        assert_eq!(u16::from_le_bytes([response[3], response[4]]), expected_id);
    }
    assert_eq!(device.sel_len(), 128);

    let response = add_record(&mut device, 0xff).await;
    assert_completion(
        &response,
        STORAGE_REQUEST,
        COMMAND_ADD_SEL_ENTRY,
        COMPLETION_SEL_FULL,
    );
    assert_eq!(device.sel_len(), 128);
    assert_eq!(device.sel_record(0).unwrap()[7], 1);
}

#[async_test]
async fn clear_sel_validates_fields_and_resets_store() {
    let clock = FakeClock::new(100);
    let mut device = IpmiKcs::new(Box::new(clock.clone()));
    add_record(&mut device, 0x33).await;

    let bad_signature = transact(
        &mut device,
        &storage_request(COMMAND_CLEAR_SEL, &[0, 0, b'X', b'L', b'R', 0xaa]),
    )
    .await;
    assert_completion(
        &bad_signature,
        STORAGE_REQUEST,
        COMMAND_CLEAR_SEL,
        COMPLETION_INVALID_DATA_FIELD,
    );
    let bad_action = clear(&mut device, 0, 1).await;
    assert_completion(
        &bad_action,
        STORAGE_REQUEST,
        COMMAND_CLEAR_SEL,
        COMPLETION_INVALID_DATA_FIELD,
    );

    assert_eq!(
        clear(&mut device, 0xdead, 0).await,
        [
            STORAGE_REQUEST | 0x04,
            COMMAND_CLEAR_SEL,
            COMPLETION_SUCCESS,
            1,
        ]
    );
    assert_eq!(device.sel_len(), 1);

    clock.set(120);
    assert_eq!(
        clear(&mut device, 0xbeef, 0xaa).await,
        [
            STORAGE_REQUEST | 0x04,
            COMMAND_CLEAR_SEL,
            COMPLETION_SUCCESS,
            1,
        ]
    );
    assert_eq!(device.sel_len(), 0);
    assert_eq!(add_record(&mut device, 0x44).await[3..5], [1, 0]);

    let info = transact(&mut device, &storage_request(COMMAND_GET_SEL_INFO, &[])).await;
    assert_eq!(
        u32::from_le_bytes([info[12], info[13], info[14], info[15]]),
        120
    );
}

#[async_test]
async fn sel_time_supports_positive_and_negative_offsets() {
    let clock = FakeClock::new(1000);
    let mut device = IpmiKcs::new(Box::new(clock.clone()));

    let time = transact(&mut device, &storage_request(COMMAND_GET_SEL_TIME, &[])).await;
    assert_eq!(u32::from_le_bytes(time[3..7].try_into().unwrap()), 1000);

    let response = transact(
        &mut device,
        &storage_request(COMMAND_SET_SEL_TIME, &1500u32.to_le_bytes()),
    )
    .await;
    assert_completion(
        &response,
        STORAGE_REQUEST,
        COMMAND_SET_SEL_TIME,
        COMPLETION_SUCCESS,
    );
    assert_eq!(device.sel_time_offset_seconds(), 500);
    clock.set(1100);
    let time = transact(&mut device, &storage_request(COMMAND_GET_SEL_TIME, &[])).await;
    assert_eq!(u32::from_le_bytes(time[3..7].try_into().unwrap()), 1600);

    clock.set(1000);
    transact(
        &mut device,
        &storage_request(COMMAND_SET_SEL_TIME, &100u32.to_le_bytes()),
    )
    .await;
    assert_eq!(device.sel_time_offset_seconds(), -900);
    clock.set(500);
    let time = transact(&mut device, &storage_request(COMMAND_GET_SEL_TIME, &[])).await;
    assert_eq!(u32::from_le_bytes(time[3..7].try_into().unwrap()), 0);
}

#[async_test]
async fn sink_results_do_not_change_committed_records(driver: DefaultDriver) {
    let clock = FakeClock::new(10);
    let (_keeper, vmtime) = stopped_vmtime(&driver).await;
    let sink_state = Arc::new(Mutex::new(SinkState::default()));
    let accept = Arc::new(AtomicBool::new(true));
    let sink = SharedSink {
        state: sink_state.clone(),
        accept: accept.clone(),
    };
    let mut device = IpmiKcs::with_event_sink(Box::new(clock), vmtime, Box::new(sink));

    add_record(&mut device, 0x11).await;
    accept.store(false, Ordering::Relaxed);
    add_record(&mut device, 0x22).await;

    assert_eq!(device.sel_len(), 2);
    assert_eq!(
        device.stats(),
        SelStats {
            committed: 2,
            forwarded: 1,
            rate_limited: 0,
            sink_dropped: 1,
        }
    );
    let state = sink_state.lock();
    assert_eq!(state.records.len(), 1);
    assert_eq!(state.records[0].0, 1);
    assert_eq!(state.records[0].1, *device.sel_record(0).unwrap());
}

#[async_test]
async fn sink_forwarding_is_limited_to_256_per_vmtime_second(driver: DefaultDriver) {
    let wall_clock = FakeClock::new(10);
    let (mut keeper, vmtime) = stopped_vmtime(&driver).await;
    let sink_state = Arc::new(Mutex::new(SinkState::default()));
    let sink = SharedSink {
        state: sink_state.clone(),
        accept: Arc::new(AtomicBool::new(true)),
    };
    let mut device = IpmiKcs::with_event_sink(Box::new(wall_clock.clone()), vmtime, Box::new(sink));

    for _ in 0..256 {
        assert_completion(
            &add_record(&mut device, 0x5a).await,
            STORAGE_REQUEST,
            COMMAND_ADD_SEL_ENTRY,
            COMPLETION_SUCCESS,
        );
        clear(&mut device, 0, 0xaa).await;
    }
    add_record(&mut device, 0x5b).await;

    assert_eq!(device.sel_len(), 1);
    assert_eq!(device.sel_record(0).unwrap()[7], 0x5b);
    assert_eq!(device.stats().committed, 257);
    assert_eq!(device.stats().forwarded, 256);
    assert_eq!(device.stats().rate_limited, 1);
    assert_eq!(sink_state.lock().records.len(), 256);

    // Guest-adjustable wall-clock changes must not replenish the budget.
    for wall_seconds in [11, 1000, 5] {
        wall_clock.set(wall_seconds);
        clear(&mut device, 0, 0xaa).await;
        add_record(&mut device, 0x5c).await;
    }
    assert_eq!(device.stats().forwarded, 256);
    assert_eq!(device.stats().rate_limited, 4);

    keeper
        .restore(VmTimeSavedState::from_vmtime(VmTime::from_100ns(
            10_000_000,
        )))
        .await;
    for _ in 0..256 {
        clear(&mut device, 0, 0xaa).await;
        add_record(&mut device, 0x5d).await;
    }
    assert_eq!(device.stats().forwarded, 512);
    clear(&mut device, 0, 0xaa).await;
    add_record(&mut device, 0x5e).await;
    assert_eq!(device.stats().forwarded, 512);
    assert_eq!(device.stats().rate_limited, 5);
}

#[async_test]
async fn reset_clears_transaction_and_preserves_sel() {
    let clock = FakeClock::new(100);
    let mut device = IpmiKcs::new(Box::new(clock));
    transact(
        &mut device,
        &storage_request(COMMAND_SET_SEL_TIME, &200u32.to_le_bytes()),
    )
    .await;
    add_record(&mut device, 0x42).await;

    device.write_command(KCS_COMMAND_WRITE_START);
    assert_eq!(device.read_data(), 0);
    device.write_data(APPLICATION_REQUEST).await;
    assert_eq!(device.read_status().state(), KcsState::WRITE);
    device.reset();

    assert_eq!(device.read_status(), KcsStatus::new());
    assert_eq!(device.sel_len(), 1);
    assert_eq!(device.sel_time_offset_seconds(), 100);
    assert_eq!(add_record(&mut device, 0x43).await[3..5], [2, 0]);
}

fn restore_target(seconds: i64, state: save_restore::SavedState) -> IpmiKcs {
    let (_, mut target) = device(seconds);
    target.restore(state).unwrap();
    target
}

#[async_test]
async fn save_restore_idle_write_and_read_transactions() {
    let (_, mut idle) = device(1);
    let idle_state = idle.save().unwrap();
    let idle = restore_target(1, idle_state);
    assert_eq!(idle.read_status(), KcsStatus::new());

    let (_, mut writing) = device(1);
    writing.write_command(KCS_COMMAND_WRITE_START);
    assert_eq!(writing.read_data(), 0);
    writing.write_data(APPLICATION_REQUEST).await;
    assert_eq!(writing.read_data(), 0);
    writing.write_command(KCS_COMMAND_WRITE_END);
    assert_eq!(writing.read_data(), 0);
    let write_state = writing.save().unwrap();
    let mut writing = restore_target(1, write_state);
    assert_eq!(writing.read_status().state(), KcsState::WRITE);
    writing.write_data(COMMAND_GET_DEVICE_ID).await;
    let response = read_response(&mut writing).await;
    assert_completion(
        &response,
        APPLICATION_REQUEST,
        COMMAND_GET_DEVICE_ID,
        COMPLETION_SUCCESS,
    );

    let (_, mut reading) = device(1);
    submit_request(&mut reading, &[APPLICATION_REQUEST, COMMAND_GET_DEVICE_ID]).await;
    let read_state = reading.save().unwrap();
    let mut reading = restore_target(1, read_state);
    assert_eq!(reading.read_status().state(), KcsState::READ);
    let response = read_response(&mut reading).await;
    assert_completion(
        &response,
        APPLICATION_REQUEST,
        COMMAND_GET_DEVICE_ID,
        COMPLETION_SUCCESS,
    );
}

#[async_test]
async fn save_restore_preserves_abort_phase() {
    let (_, mut source) = device(1);
    source.write_command(KCS_COMMAND_GET_STATUS_ABORT);
    assert_eq!(source.read_data(), 0);
    let state = source.save().unwrap();
    let state = SavedStateBlob::new(state)
        .parse::<save_restore::SavedState>()
        .unwrap();

    let mut restored = restore_target(1, state);
    assert_eq!(restored.read_status().state(), KcsState::WRITE);
    restored.write_data(0).await;
    assert_eq!(restored.read_status().state(), KcsState::READ);
    assert_eq!(restored.read_data(), KCS_STATUS_ABORTED_BY_COMMAND);
    restored.write_data(KCS_DATA_READ_NEXT).await;
    assert_eq!(restored.read_status().state(), KcsState::IDLE);
}

#[async_test]
async fn save_restore_preserves_sel_and_adjusted_time() {
    let clock = FakeClock::new(1000);
    let mut source = IpmiKcs::new(Box::new(clock.clone()));
    transact(
        &mut source,
        &storage_request(COMMAND_SET_SEL_TIME, &1500u32.to_le_bytes()),
    )
    .await;
    add_record(&mut source, 0x11).await;
    add_record(&mut source, 0x22).await;

    let state = source.save().unwrap();
    let state = SavedStateBlob::new(state)
        .parse::<save_restore::SavedState>()
        .unwrap();
    let mut restored = restore_target(1100, state);
    assert_eq!(restored.sel_len(), 2);
    assert_eq!(restored.sel_record(0).unwrap()[7], 0x11);
    assert_eq!(restored.sel_record(1).unwrap()[7], 0x22);
    assert_eq!(restored.sel_time_offset_seconds(), 500);
    let time = transact(&mut restored, &storage_request(COMMAND_GET_SEL_TIME, &[])).await;
    assert_eq!(u32::from_le_bytes(time[3..7].try_into().unwrap()), 1600);
    assert_eq!(add_record(&mut restored, 0x33).await[3..5], [3, 0]);
}

fn assert_invalid_state(state: save_restore::SavedState) {
    let (_, mut target) = device(0);
    assert!(matches!(
        target.restore(state),
        Err(RestoreError::InvalidSavedState(_))
    ));
}

#[test]
fn malformed_saved_state_is_rejected() {
    let (_, mut source) = device(0);
    let valid = source.save().unwrap();

    let mut state = valid.clone();
    state.status = 0x10;
    assert_invalid_state(state);

    let mut state = valid.clone();
    state.request = vec![0; 65];
    assert_invalid_state(state);

    let mut state = valid.clone();
    state.sel_count = 1;
    assert_invalid_state(state);

    let mut state = valid.clone();
    state.sel_records = vec![vec![0; 15]];
    state.sel_count = 1;
    assert_invalid_state(state);

    let mut state = valid.clone();
    let mut record = vec![0; 16];
    record[0..2].copy_from_slice(&1u16.to_le_bytes());
    state.sel_records = vec![record.clone(), record];
    state.sel_count = 2;
    state.next_record_id = 2;
    assert_invalid_state(state);

    let mut state = valid.clone();
    state.abort_pending = true;
    assert_invalid_state(state);

    let mut state = valid;
    state.next_record_id = 0;
    assert_invalid_state(state);
}

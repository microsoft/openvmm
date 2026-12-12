// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ScsiDisk basic tests.

use super::test_helpers::TestDisk;
use super::test_helpers::TestDiskOperation;
use super::test_helpers::TestDiskWriteBlocker;
use super::test_helpers::check_execute_scsi_failed_with_result;
use super::test_helpers::check_execute_scsi_pass;
use super::test_helpers::check_execute_scsi_pass_with_tx;
use super::test_helpers::check_guest_memory;
use super::test_helpers::make_cdb10_request;
use super::test_helpers::make_cdb16_request;
use super::test_helpers::make_guest_memory;
use super::test_helpers::make_repeat_data_buffer;
use super::test_helpers::new_atapi_disk;
use super::test_helpers::new_scsi_disk;
use super::test_helpers::new_scsi_dvd;
use crate::SimpleScsiDisk;
use crate::scsi;
use disk_backend::Disk;
use guestmem::GuestMemory;
use pal_async::async_test;
use parking_lot::Mutex;
use scsi::AdditionalSenseCode;
use scsi::ScsiOp;
use scsi::ScsiStatus;
use scsi::SenseKey;
use scsi::srb::SrbStatus;
use scsi_buffers::OwnedRequestBuffers;
use scsi_core::AsyncScsiDisk;
use scsi_core::Request;
use scsi_core::SRB_FLAGS_SEQUENTIAL_REQUIRED;
use scsi_core::ScsiResult;
use scsi_core::ScsiSaveRestore;
use scsi_core::save_restore::SavedSenseData;
use scsi_core::save_restore::ScsiDiskSavedState;
use scsi_core::save_restore::ScsiSavedState;
use std::mem::size_of;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

#[async_test]
async fn sequential_required_requests_execute_in_call_order() {
    let (mut backing, state) = TestDisk::new(512, 512, 64, false, true);
    let (entered_send, entered_recv) = mesh::oneshot();
    let (release_send, release_recv) = mesh::oneshot();
    backing.write_blocker = Some(Arc::new(TestDiskWriteBlocker {
        sector: 1,
        entered: Mutex::new(Some(entered_send)),
        release: Mutex::new(Some(release_recv)),
    }));
    let disk = SimpleScsiDisk::new(Disk::new(backing).unwrap(), Default::default());
    let memory = GuestMemory::allocate(1024);
    let first_range = OwnedRequestBuffers::linear(0, 512, true);
    let second_range = OwnedRequestBuffers::linear(512, 512, true);
    let first_buffer = first_range.buffer(&memory);
    let second_buffer = second_range.buffer(&memory);
    let mut first_request = make_cdb16_request(ScsiOp::WRITE16, false, 1, 1);
    first_request.srb_flags = SRB_FLAGS_SEQUENTIAL_REQUIRED;
    let mut second_request = make_cdb16_request(ScsiOp::WRITE16, false, 2, 1);
    second_request.srb_flags = SRB_FLAGS_SEQUENTIAL_REQUIRED;

    let first_token = disk.request_token(&first_request);
    let mut first = Box::pin(async {
        let _completion = first_token.wait().await;
        disk.execute_scsi(&first_buffer, &first_request).await
    });
    assert!(futures::poll!(first.as_mut()).is_pending());
    entered_recv.await.unwrap();

    let second_token = disk.request_token(&second_request);
    let mut second = Box::pin(async {
        let _completion = second_token.wait().await;
        disk.execute_scsi(&second_buffer, &second_request).await
    });
    assert!(futures::poll!(second.as_mut()).is_pending());
    assert!(state.lock().operations.is_empty());

    release_send.send(());
    assert_eq!(first.await.scsi_status, ScsiStatus::GOOD);
    assert_eq!(second.await.scsi_status, ScsiStatus::GOOD);
    assert_eq!(
        state.lock().operations,
        [
            TestDiskOperation::Write {
                sector: 1,
                bytes: 512,
                fua: false,
            },
            TestDiskOperation::Write {
                sector: 2,
                bytes: 512,
                fua: false,
            },
        ]
    );
}

#[async_test]
async fn sequential_required_request_cancellation_releases_successor() {
    let (mut backing, state) = TestDisk::new(512, 512, 64, false, true);
    let (entered_send, entered_recv) = mesh::oneshot();
    let (_release_send, release_recv) = mesh::oneshot();
    backing.write_blocker = Some(Arc::new(TestDiskWriteBlocker {
        sector: 1,
        entered: Mutex::new(Some(entered_send)),
        release: Mutex::new(Some(release_recv)),
    }));
    let disk = SimpleScsiDisk::new(Disk::new(backing).unwrap(), Default::default());
    let memory = GuestMemory::allocate(1024);
    let first_range = OwnedRequestBuffers::linear(0, 512, true);
    let second_range = OwnedRequestBuffers::linear(512, 512, true);
    let first_buffer = first_range.buffer(&memory);
    let second_buffer = second_range.buffer(&memory);
    let mut first_request = make_cdb16_request(ScsiOp::WRITE16, false, 1, 1);
    first_request.srb_flags = SRB_FLAGS_SEQUENTIAL_REQUIRED;
    let mut second_request = make_cdb16_request(ScsiOp::WRITE16, false, 2, 1);
    second_request.srb_flags = SRB_FLAGS_SEQUENTIAL_REQUIRED;

    let first_token = disk.request_token(&first_request);
    let mut first = Box::pin(async {
        let _completion = first_token.wait().await;
        disk.execute_scsi(&first_buffer, &first_request).await
    });
    assert!(futures::poll!(first.as_mut()).is_pending());
    entered_recv.await.unwrap();

    let second_token = disk.request_token(&second_request);
    let mut second = Box::pin(async {
        let _completion = second_token.wait().await;
        disk.execute_scsi(&second_buffer, &second_request).await
    });
    assert!(futures::poll!(second.as_mut()).is_pending());
    drop(first);

    assert_eq!(second.await.scsi_status, ScsiStatus::GOOD);
    assert_eq!(
        state.lock().operations,
        [TestDiskOperation::Write {
            sector: 2,
            bytes: 512,
            fua: false,
        }]
    );
}

#[async_test]
async fn logical_block_provisioning_threshold_boundaries() {
    let response_len =
        size_of::<scsi::VpdPageHeader>() + size_of::<scsi::VpdLogicalBlockProvisioningPage>();
    let inquiry = scsi::CdbInquiry {
        operation_code: ScsiOp::INQUIRY.0,
        flags: scsi::InquiryFlags::new().with_vpd(true),
        page_code: scsi::VPD_LOGICAL_BLOCK_PROVISIONING,
        allocation_length: (response_len as u16).into(),
        control: 0,
    };
    let mut cdb = [0; 16];
    cdb[..size_of_val(&inquiry)].copy_from_slice(inquiry.as_bytes());
    let request = Request { cdb, srb_flags: 0 };

    for (sector_count, expected) in [
        (0, 1),
        (1, 1),
        ((1 << 32) - 1, 1),
        (1 << 32, 1),
        ((2 << 32) - 1, 1),
        (2 << 32, 2),
        ((2 << 32) + 1, 2),
        (3 << 32, 2),
        ((4 << 32) - 1, 2),
        (4 << 32, 3),
        ((4 << 32) + 1, 3),
        (5 << 32, 3),
        (u64::MAX, 32),
    ] {
        let (mut disk, _) = new_scsi_disk(512, 512, sector_count, false, false, false);
        disk.scsi_parameters.support_unmap = true;
        let memory = GuestMemory::allocate(response_len);
        let buffers = OwnedRequestBuffers::linear(0, response_len, true);
        check_execute_scsi_pass_with_tx(&disk, &buffers.buffer(&memory), &request, response_len)
            .await;

        let mut response = vec![0; response_len];
        memory.read_at(0, &mut response).unwrap();
        let page = scsi::VpdLogicalBlockProvisioningPage::read_from_prefix(
            &response[size_of::<scsi::VpdPageHeader>()..],
        )
        .unwrap()
        .0;
        assert_eq!(page.threshold_exponent, expected, "{sector_count}");
        assert!(
            u128::from(sector_count) < (1u128 << (32 + page.threshold_exponent)),
            "{sector_count}"
        );
    }
}

fn save_scsi_disk(scsi_disk: &SimpleScsiDisk) -> ScsiDiskSavedState {
    let saved_state = if let Some(ScsiSavedState::ScsiDisk(saved_state)) = scsi_disk.save().unwrap()
    {
        saved_state
    } else {
        panic!("saved_state cannot be none")
    };
    assert_eq!(
        scsi_disk.get_and_update_sector_count(ScsiOp::READ),
        Ok(saved_state.sector_count),
    );
    let sense = scsi_disk.sense_data.get();
    let sense_data = sense.map(|sense| SavedSenseData {
        sense_key: sense.header.sense_key.0,
        additional_sense_code: sense.additional_sense_code.0,
        additional_sense_code_qualifier: sense.additional_sense_code_qualifier,
    });
    assert_eq!(saved_state.sense_data, sense_data);

    saved_state
}

fn restore_scsi_disk(
    scsi_disk: &SimpleScsiDisk,
    saved_state: ScsiDiskSavedState,
    size_change: bool,
) {
    let sector_size = scsi_disk.sector_size;
    let sector_count = scsi_disk.last_sector_count.load(Ordering::Relaxed);
    let sector_shift = scsi_disk.sector_shift;
    let physical_extra_shift = scsi_disk.physical_extra_shift;

    if scsi_disk
        .restore(&ScsiSavedState::ScsiDisk(saved_state))
        .is_err()
    {
        panic!("restore scsi disk failed. saved_state {:?}", saved_state);
    }

    let sense = scsi_disk.sense_data.get();
    let sense_data = sense.map(|sense| SavedSenseData {
        sense_key: sense.header.sense_key.0,
        additional_sense_code: sense.additional_sense_code.0,
        additional_sense_code_qualifier: sense.additional_sense_code_qualifier,
    });
    assert_eq!(saved_state.sense_data, sense_data);
    assert_eq!(sector_size, scsi_disk.sector_size);
    let r = scsi_disk.get_and_update_sector_count(ScsiOp::READ);
    if size_change {
        r.unwrap_err();
    } else {
        assert_eq!(r, Ok(sector_count));
    }
    assert_eq!(sector_shift, scsi_disk.sector_shift);
    assert_eq!(physical_extra_shift, scsi_disk.physical_extra_shift);
}

async fn check_report_pending_unit_attention(scsi_disk: &SimpleScsiDisk, report: bool) {
    let external_data = OwnedRequestBuffers::new(&[0]);
    let guest_mem = GuestMemory::allocate(4096);
    let result = scsi_disk
        .execute_scsi(
            &external_data.buffer(&guest_mem),
            &Request {
                cdb: scsi::Cdb16 {
                    operation_code: ScsiOp::READ16,
                    flags: scsi::Cdb16Flags::new(),
                    logical_block: 0.into(),
                    transfer_blocks: 1.into(),
                    reserved2: 0,
                    control: 0,
                }
                .as_bytes()
                .try_into()
                .unwrap(),
                srb_flags: 0,
            },
        )
        .await;
    if report {
        assert_eq!(result.scsi_status, ScsiStatus::CHECK_CONDITION);
        assert_eq!(
            result.sense_data.unwrap().header.sense_key,
            SenseKey::UNIT_ATTENTION
        );
    } else {
        assert_eq!(result.scsi_status, ScsiStatus::GOOD);
    }
}

async fn write_same(
    logical_sector_size: u32,
    physical_sector_size: u32,
    sector_count: u64,
    read_only: bool,
    fua: bool,
) {
    println!(
        "write_same test - read_only: {:?} fua: {:?}",
        read_only, fua
    );
    let (scsi_disk, state) = new_scsi_disk(
        logical_sector_size,
        physical_sector_size,
        sector_count,
        read_only,
        true,
        false,
    );
    let sector_size = scsi_disk
        .get_and_update_sector_count(ScsiOp::WRITE_SAME16)
        .unwrap() as usize;

    let data = make_repeat_data_buffer(1, sector_size);
    let guest_mem = make_guest_memory(&data);
    let external_data = OwnedRequestBuffers::linear(0, data.len(), true);
    println!("validate guest_mem and data ...");
    check_guest_memory(&guest_mem, 0, &data);

    let request = make_cdb16_request(ScsiOp::WRITE_SAME16, fua, 0, 4);
    println!("write same guest_mem to disk...");
    check_execute_scsi_pass(&scsi_disk, &external_data.buffer(&guest_mem), &request).await;
    assert_eq!(state.lock().is_fua_set, fua);

    let guest_mem2 = GuestMemory::allocate(4096);
    let request = make_cdb16_request(ScsiOp::READ16, fua, 0, 4);
    println!("read disk to guest_mem2 ...");
    check_execute_scsi_pass(&scsi_disk, &external_data.buffer(&guest_mem2), &request).await;
    assert_eq!(state.lock().is_fua_set, false);

    println!("validate guest_mem2 ...");
    check_guest_memory(&guest_mem2, 0, &data[..sector_size * 4].to_vec());
}

fn resize(new_sector_count: Option<u64>) {
    let (disk, state) = new_scsi_disk(512, 4096, 512, false, false, false);

    let old_sector_count = disk.get_and_update_sector_count(ScsiOp::READ).unwrap();
    if let Some(new_sector_count) = new_sector_count {
        state.lock().sector_count = new_sector_count;
    }
    let r = disk.get_and_update_sector_count(ScsiOp::READ);
    if let Some(new_sector_count) = new_sector_count {
        assert_eq!(r.unwrap_err(), new_sector_count);
    } else {
        assert_eq!(r.unwrap(), old_sector_count);
    }
}

#[test]
fn validate_new_scsi_disk() {
    let _disk = new_scsi_disk(512, 4096, 1024, false, false, false);
    let _disk = new_scsi_disk(512, 512, 1024, true, false, false);
    let _disk = new_scsi_disk(512, 4096, 1024, false, false, true);
    let _disk = new_scsi_disk(512, 512, 1024, true, false, true);
}

#[test]
fn validate_save_restore_scsi_disk_no_change() {
    let (scsi_disk, _state) = new_scsi_disk(512, 4096, 1024, false, false, false);
    let saved_state = save_scsi_disk(&scsi_disk);
    restore_scsi_disk(&scsi_disk, saved_state, false);
}

#[test]
fn validate_save_restore_scsi_disk_with_change() {
    let (disk, state) = new_scsi_disk(512, 4096, 1024, false, false, false);
    let saved_state = save_scsi_disk(&disk);
    restore_scsi_disk(&disk, saved_state, false);
    state.lock().sector_count = saved_state.sector_count + 1;
    restore_scsi_disk(&disk, saved_state, true);
}

#[test]
fn validate_save_restore_scsi_disk_with_sense_data() {
    let (disk, _state) = new_scsi_disk(512, 4096, 1024, false, false, false);
    let mut saved_state = save_scsi_disk(&disk);
    saved_state.sense_data = Some(SavedSenseData {
        sense_key: SenseKey::UNIT_ATTENTION.0,
        additional_sense_code: AdditionalSenseCode::OPERATING_CONDITIONS_CHANGED.0,
        additional_sense_code_qualifier: scsi::SCSI_SENSEQ_OPERATING_DEFINITION_CHANGED,
    });
    restore_scsi_disk(&disk, saved_state, false);
}

#[async_test]
async fn validate_report_pending_unit_attention() {
    let (disk, state) = new_scsi_disk(512, 4096, 1024, false, true, false);
    check_report_pending_unit_attention(&disk, false).await;
    state.lock().sector_count = 4096;
    check_report_pending_unit_attention(&disk, true).await;
    check_report_pending_unit_attention(&disk, false).await;
}

#[async_test]
async fn validate_async_write_same() {
    write_same(512, 4096, 512, false, false).await;
    write_same(512, 4096, 512, false, true).await;
}

/// UNMAP on a read-only disk fails with the same sense as a write.
#[async_test]
async fn unmap_read_only_disk() {
    let descriptor = scsi::UnmapBlockDescriptor {
        start_lba: 0.into(),
        lba_count: 8.into(),
        reserved: [0; 4],
    };
    let header = scsi::UnmapListHeader {
        data_length: ((size_of::<scsi::UnmapListHeader>() + size_of_val(&descriptor) - 2) as u16)
            .into(),
        block_descriptor_data_length: (size_of_val(&descriptor) as u16).into(),
        reserved: [0; 4],
    };
    let mut data = header.as_bytes().to_vec();
    data.extend_from_slice(descriptor.as_bytes());

    let cdb = scsi::Unmap {
        operation_code: ScsiOp::UNMAP,
        anchor: 0,
        reserved2: [0; 4],
        group_number: 0,
        allocation_length: (data.len() as u16).into(),
        control: 0,
    };
    let mut request = Request {
        cdb: [0; 16],
        srb_flags: 0,
    };
    request.cdb[..size_of_val(&cdb)].copy_from_slice(cdb.as_bytes());

    let guest_mem = make_guest_memory(&data);
    let external_data = OwnedRequestBuffers::linear(0, data.len(), false);

    let (mut disk, _) = new_scsi_disk(512, 512, 1024, false, false, false);
    disk.scsi_parameters.support_unmap = true;
    check_execute_scsi_pass(&disk, &external_data.buffer(&guest_mem), &request).await;

    let (mut disk, _) = new_scsi_disk(512, 512, 1024, true, false, false);
    disk.scsi_parameters.support_unmap = true;
    check_execute_scsi_failed_with_result(
        &disk,
        &external_data.buffer(&guest_mem),
        &request,
        &ScsiResult {
            scsi_status: ScsiStatus::CHECK_CONDITION,
            srb_status: SrbStatus::ERROR,
            tx: 0,
            sense_data: Some(scsi::SenseData::new(
                SenseKey::DATA_PROTECT,
                AdditionalSenseCode::WRITE_PROTECT,
                0,
            )),
        },
    )
    .await;
}

#[test]
fn validate_resize() {
    resize(Some(1024));
    resize(Some(4096));
    resize(None);
}

#[async_test]
async fn validate_atapi_disk_read() {
    let sector_size = 512_usize;
    let (disk, state) = new_scsi_dvd(sector_size.try_into().unwrap(), 4096, 1024, true);
    let atapi_disk = new_atapi_disk(Arc::new(disk));
    let data = make_repeat_data_buffer(1, sector_size);
    let external_data = OwnedRequestBuffers::linear(0, data.len(), true);
    let guest_mem = GuestMemory::allocate(sector_size * 4);
    let request = make_cdb10_request(ScsiOp::READ, false, 0, 2);
    println!("read disk to guest_mem ...");
    check_execute_scsi_pass(&atapi_disk, &external_data.buffer(&guest_mem), &request).await;
    println!("validate guest_mem ...");
    let state = state.lock();
    check_guest_memory(&guest_mem, 0, &state.storage[..sector_size * 4].to_vec());
}

fn make_read_track_information_request(
    number_type: u8,
    logical_track_number: u32,
    allocation_length: u16,
) -> Request {
    let mut cdb = [0u8; 16];
    cdb[0] = ScsiOp::READ_TRACK_INFORMATION.0;
    cdb[1] = number_type & 0x3; // number_type in bits [1:0]
    cdb[2..6].copy_from_slice(&logical_track_number.to_be_bytes());
    cdb[7..9].copy_from_slice(&allocation_length.to_be_bytes());
    Request { cdb, srb_flags: 0 }
}

#[async_test]
async fn validate_read_track_information_returns_correct_tx() {
    let sector_count = 1024u64;
    let (dvd, _state) = new_scsi_dvd(2048, 2048, sector_count, false);
    let track_info_size = size_of::<scsi::TrackInformation3>();

    // Test with allocation_length == full struct size (number_type=1, track 1).
    {
        let alloc_len = track_info_size as u16;
        let guest_mem = GuestMemory::allocate(track_info_size);
        let external_data = OwnedRequestBuffers::linear(0, track_info_size, true);
        let request = make_read_track_information_request(1, 1, alloc_len);
        check_execute_scsi_pass_with_tx(
            &dvd,
            &external_data.buffer(&guest_mem),
            &request,
            track_info_size,
        )
        .await;

        // Verify the returned TrackInformation3 header bytes.
        let mut buf = vec![0u8; track_info_size];
        guest_mem.read_at(0, &mut buf).unwrap();
        let info = scsi::TrackInformation3::read_from_prefix(&buf).unwrap().0;
        assert_eq!(info.length.get(), 0x002e);
        assert_eq!(info.track_number_lsb, 0x01);
        assert_eq!(info.session_number_lsb, 0x01);
    }

    // Test with allocation_length < struct size — tx should be clamped.
    {
        let alloc_len = 8u16;
        let guest_mem = GuestMemory::allocate(track_info_size);
        let external_data = OwnedRequestBuffers::linear(0, alloc_len as usize, true);
        let request = make_read_track_information_request(1, 1, alloc_len);
        check_execute_scsi_pass_with_tx(
            &dvd,
            &external_data.buffer(&guest_mem),
            &request,
            alloc_len as usize,
        )
        .await;
    }

    // Test with number_type=2 (session), session 1.
    {
        let alloc_len = track_info_size as u16;
        let guest_mem = GuestMemory::allocate(track_info_size);
        let external_data = OwnedRequestBuffers::linear(0, track_info_size, true);
        let request = make_read_track_information_request(2, 1, alloc_len);
        check_execute_scsi_pass_with_tx(
            &dvd,
            &external_data.buffer(&guest_mem),
            &request,
            track_info_size,
        )
        .await;
    }
}

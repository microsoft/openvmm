// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::test_helpers::TestDisk;
use super::test_helpers::TestDiskOperation;
use super::test_helpers::TestDiskStorageState;
use super::test_helpers::TestDiskWriteBlocker;
use crate::SimpleScsiDisk;
use crate::scsi;
use disk_backend::Disk;
use disk_backend::zoned::ZoneError;
use disk_backend_resources::ZoneEmulationParameters;
use disk_zone_emu::ZoneEmulationDisk;
use guestmem::GuestMemory;
use pal_async::async_test;
use parking_lot::Mutex;
use scsi_buffers::OwnedRequestBuffers;
use scsi_core::AsyncScsiDisk;
use scsi_core::Request;
use scsi_core::SRB_FLAGS_SEQUENTIAL_REQUIRED;
use scsi_core::ScsiSaveRestore;
use std::mem::size_of;
use std::sync::Arc;
use vmcore::save_restore::SaveError;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

const SECTOR_SIZE: u32 = 512;
const PHYSICAL_SECTOR_SIZE: u32 = 4096;
const ZONE_SIZE: u64 = 4096;
const SECTOR_COUNT: u64 = 128;
const DATA_START_LBA: u64 = 8;
const VISIBLE_SECTOR_COUNT: u64 = 88;
const METADATA_START_LBA: u64 = 96;
const METADATA_SLOT_SECTORS: u64 = 8;
const LARGE_DISK_SIZE_BYTES: u64 = 40 * 1024 * 1024 * 1024 * 1024;
const LARGE_ZONE_SIZE_BYTES: u64 = 256 * 1024 * 1024;

fn new_zoned_disk() -> SimpleScsiDisk {
    new_zoned_disk_with(ZONE_SIZE, 2)
}

#[async_test]
async fn zoned_request_cancellation_chain_preserves_predecessor() {
    let disk = new_zoned_disk();
    let mut request = write16_request(8, 8);
    request.srb_flags = SRB_FLAGS_SEQUENTIAL_REQUIRED;
    let first_token = disk.request_token(&request);
    let second_token = disk.request_token(&request);
    let third_token = disk.request_token(&request);
    let fourth_token = disk.request_token(&request);
    let (release_first, wait_for_release) = mesh::oneshot();

    let mut first = Box::pin(async move {
        let _completion = first_token.wait().await;
        let _ = wait_for_release.await;
        1
    });
    let mut second = Box::pin(async move {
        let _completion = second_token.wait().await;
        2
    });
    let mut third = Box::pin(async move {
        let _completion = third_token.wait().await;
        3
    });
    let mut fourth = Box::pin(async move {
        let _completion = fourth_token.wait().await;
        4
    });

    assert!(futures::poll!(first.as_mut()).is_pending());
    assert!(futures::poll!(second.as_mut()).is_pending());
    assert!(futures::poll!(third.as_mut()).is_pending());
    assert!(futures::poll!(fourth.as_mut()).is_pending());
    drop(second);
    assert!(futures::poll!(third.as_mut()).is_pending());
    drop(third);
    assert!(futures::poll!(fourth.as_mut()).is_pending());

    release_first.send(());
    assert_eq!(first.await, 1);
    assert_eq!(fourth.await, 4);
}

#[test]
fn zoned_disk_rejects_saved_state() {
    assert!(matches!(
        new_zoned_disk().save(),
        Err(SaveError::NotSupported)
    ));
}

fn new_zoned_disk_with(zone_size_bytes: u64, max_open_zones: u32) -> SimpleScsiDisk {
    new_zoned_disk_with_state(zone_size_bytes, max_open_zones).0
}

fn zoned_parameters(zone_size_bytes: u64, max_open_zones: u32) -> ZoneEmulationParameters {
    ZoneEmulationParameters {
        zone_size_bytes,
        conventional_zone_count: 1,
        max_open_zones,
        unrestricted_read: true,
    }
}

fn new_scsi_zoned_disk(disk: Disk, zone_size_bytes: u64, max_open_zones: u32) -> SimpleScsiDisk {
    new_scsi_zoned_disk_with_parameters(disk, zoned_parameters(zone_size_bytes, max_open_zones))
}

fn new_scsi_zoned_disk_with_parameters(
    disk: Disk,
    parameters: ZoneEmulationParameters,
) -> SimpleScsiDisk {
    let disk = ZoneEmulationDisk::new(disk, parameters).unwrap();
    SimpleScsiDisk::new(Disk::new(disk).unwrap(), Default::default())
}

fn new_zoned_disk_with_state(
    zone_size_bytes: u64,
    max_open_zones: u32,
) -> (SimpleScsiDisk, Arc<Mutex<TestDiskStorageState>>) {
    new_zoned_disk_with_backing_sector_count(SECTOR_COUNT, zone_size_bytes, max_open_zones)
}

fn new_zoned_disk_with_backing_sector_count(
    backing_sector_count: u64,
    zone_size_bytes: u64,
    max_open_zones: u32,
) -> (SimpleScsiDisk, Arc<Mutex<TestDiskStorageState>>) {
    let (disk, state) = TestDisk::new(
        SECTOR_SIZE,
        PHYSICAL_SECTOR_SIZE,
        backing_sector_count,
        false,
        true,
    );
    (
        new_scsi_zoned_disk(Disk::new(disk).unwrap(), zone_size_bytes, max_open_zones),
        state,
    )
}

#[async_test]
async fn zoned_disk_exposes_only_complete_zones_before_metadata() {
    let backing_sector_count = SECTOR_COUNT + 2;
    let (disk, state) =
        new_zoned_disk_with_backing_sector_count(backing_sector_count, ZONE_SIZE, 2);

    assert_eq!(disk.disk.sector_count(), VISIBLE_SECTOR_COUNT);
    for index in 0..(VISIBLE_SECTOR_COUNT / (ZONE_SIZE / u64::from(SECTOR_SIZE))) as usize {
        assert_eq!(
            zone_descriptor(&disk, index).await.zone_length.get(),
            ZONE_SIZE / u64::from(SECTOR_SIZE)
        );
    }

    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    let result = disk
        .execute_scsi(
            &range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, 8),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let state = state.lock();
    let locator_end = (DATA_START_LBA * u64::from(SECTOR_SIZE)) as usize;
    let data_start = locator_end;
    let data_end = ((DATA_START_LBA + VISIBLE_SECTOR_COUNT) * u64::from(SECTOR_SIZE)) as usize;
    let metadata_start = (METADATA_START_LBA * u64::from(SECTOR_SIZE)) as usize;
    let metadata_end_lba = backing_sector_count / DATA_START_LBA * DATA_START_LBA;
    assert_eq!(metadata_start % PHYSICAL_SECTOR_SIZE as usize, 0);
    assert!(state.storage[..locator_end].iter().any(|byte| *byte != 0));
    assert!(
        state.storage[data_start..data_end]
            .iter()
            .all(|byte| *byte == 0)
    );
    assert!(
        state.storage[metadata_start..metadata_start + PHYSICAL_SECTOR_SIZE as usize]
            .iter()
            .any(|byte| *byte != 0)
    );
    assert!(
        state.storage[metadata_start + PHYSICAL_SECTOR_SIZE as usize
            ..metadata_start + (PHYSICAL_SECTOR_SIZE * 2) as usize]
            .iter()
            .any(|byte| *byte != 0)
    );
    assert!(
        state.storage[metadata_start + (PHYSICAL_SECTOR_SIZE * 2) as usize
            ..metadata_start + (PHYSICAL_SECTOR_SIZE * 4) as usize]
            .iter()
            .all(|byte| *byte == 0)
    );
    assert!(
        state.storage[(metadata_end_lba * u64::from(SECTOR_SIZE)) as usize..]
            .iter()
            .all(|byte| *byte == 0)
    );
}

#[test]
fn zoned_disk_rejects_zone_size_not_aligned_to_physical_sector() {
    let (disk, _) = TestDisk::new(
        SECTOR_SIZE,
        PHYSICAL_SECTOR_SIZE,
        SECTOR_COUNT,
        false,
        false,
    );
    assert!(
        ZoneEmulationDisk::new(
            Disk::new(disk).unwrap(),
            zoned_parameters(u64::from(PHYSICAL_SECTOR_SIZE) + u64::from(SECTOR_SIZE), 2),
        )
        .is_err()
    );
}

#[test]
fn zoned_disk_rejects_impractical_zone_count() {
    let zone_size_sectors = ZONE_SIZE / u64::from(SECTOR_SIZE);
    let backing_sector_count = (disk_zone_emu::MAX_ZONE_COUNT + 1) * zone_size_sectors + 50_000;
    let (disk, _) = TestDisk::new(
        SECTOR_SIZE,
        PHYSICAL_SECTOR_SIZE,
        backing_sector_count,
        false,
        false,
    );
    assert!(
        ZoneEmulationDisk::new(Disk::new(disk).unwrap(), zoned_parameters(ZONE_SIZE, 2)).is_err()
    );
}

#[async_test]
async fn zoned_disk_reports_40tb_capacity_without_backing_allocation() {
    let backing_sector_count = LARGE_DISK_SIZE_BYTES / u64::from(SECTOR_SIZE);
    let (disk, _) = TestDisk::new(
        SECTOR_SIZE,
        PHYSICAL_SECTOR_SIZE,
        backing_sector_count,
        false,
        false,
    );
    let disk = new_scsi_zoned_disk(Disk::new(disk).unwrap(), LARGE_ZONE_SIZE_BYTES, 32);
    let visible_sector_count = disk.disk.sector_count();
    let zone_size_sectors = LARGE_ZONE_SIZE_BYTES / u64::from(SECTOR_SIZE);

    assert!(visible_sector_count > u64::from(u32::MAX));
    assert_eq!(visible_sector_count % zone_size_sectors, 0);
    assert_eq!(
        visible_sector_count / zone_size_sectors,
        backing_sector_count / zone_size_sectors - 1
    );

    let bytes = execute_to_bytes(
        &disk,
        &read_capacity16_request(size_of::<scsi::ReadCapacity16Data>() as u32),
    )
    .await;
    let capacity = scsi::ReadCapacity16Data::read_from_prefix(&bytes)
        .unwrap()
        .0;
    assert_eq!(
        capacity.ex.logical_block_address.get(),
        visible_sector_count - 1
    );
    assert_eq!(capacity.ex.bytes_per_block.get(), SECTOR_SIZE);
}

fn reopen_zoned_disk(
    state: Arc<Mutex<TestDiskStorageState>>,
    zone_size_bytes: u64,
    max_open_zones: u32,
) -> SimpleScsiDisk {
    let disk = TestDisk {
        sector_size: SECTOR_SIZE,
        physical_sector_size: PHYSICAL_SECTOR_SIZE,
        read_only: false,
        state,
        write_blocker: None,
    };
    new_scsi_zoned_disk(Disk::new(disk).unwrap(), zone_size_bytes, max_open_zones)
}

fn request_from_bytes(bytes: &[u8]) -> Request {
    let mut cdb = [0; 16];
    cdb[..bytes.len()].copy_from_slice(bytes);
    Request { cdb, srb_flags: 0 }
}

fn inquiry_request(vpd: bool, page_code: u8, allocation_length: u16) -> Request {
    let cdb = scsi::CdbInquiry {
        operation_code: scsi::ScsiOp::INQUIRY.0,
        flags: scsi::InquiryFlags::new().with_vpd(vpd),
        page_code,
        allocation_length: allocation_length.into(),
        control: 0,
    };
    request_from_bytes(cdb.as_bytes())
}

fn report_zones_request() -> Request {
    let cdb = scsi::ReportZones {
        operation_code: scsi::ScsiOp::ZBC_IN,
        service_action: scsi::SERVICE_ACTION_REPORT_ZONES,
        zone_start_lba: 0u64.into(),
        allocation_length: 4096u32.into(),
        flags: scsi::REPORT_ZONES_OPTION_ALL,
        control: 0,
    };
    request_from_bytes(cdb.as_bytes())
}

fn zbc_out_request(service_action: u8, zone_id: u64) -> Request {
    let cdb = scsi::ZbcOut {
        operation_code: scsi::ScsiOp::ZBC_OUT,
        service_action,
        zone_id: zone_id.into(),
        reserved: [0; 4],
        flags: 0,
        control: 0,
    };
    request_from_bytes(cdb.as_bytes())
}

fn zbc_out_all_request(service_action: u8) -> Request {
    let cdb = scsi::ZbcOut {
        operation_code: scsi::ScsiOp::ZBC_OUT,
        service_action,
        zone_id: 0u64.into(),
        reserved: [0; 4],
        flags: scsi::ZBC_OUT_ALL,
        control: 0,
    };
    request_from_bytes(cdb.as_bytes())
}

fn read_capacity16_request(allocation_length: u32) -> Request {
    let cdb = scsi::ServiceActionIn16 {
        operation_code: scsi::ScsiOp::READ_CAPACITY16,
        service_action: scsi::SERVICE_ACTION_READ_CAPACITY16,
        logical_block: [0; 8],
        allocation_length: allocation_length.to_be_bytes(),
        flags: 0,
        control: 0,
    };
    request_from_bytes(cdb.as_bytes())
}

fn request_sense_request(descriptor_format: bool, allocation_length: u8) -> Request {
    let cdb = scsi::CdbRequestSense {
        operation_code: scsi::ScsiOp::REQUEST_SENSE,
        desc: descriptor_format.into(),
        reserved: [0; 2],
        allocation_length,
        control: 0,
    };
    request_from_bytes(cdb.as_bytes())
}

fn write16_request(start_lba: u64, sectors: u32) -> Request {
    let cdb = scsi::Cdb16 {
        operation_code: scsi::ScsiOp::WRITE16,
        flags: scsi::Cdb16Flags::new(),
        logical_block: start_lba.into(),
        transfer_blocks: sectors.into(),
        reserved2: 0,
        control: 0,
    };
    request_from_bytes(cdb.as_bytes())
}

fn write_same16_request(start_lba: u64, sectors: u32) -> Request {
    let cdb = scsi::Cdb16 {
        operation_code: scsi::ScsiOp::WRITE_SAME16,
        flags: scsi::Cdb16Flags::new(),
        logical_block: start_lba.into(),
        transfer_blocks: sectors.into(),
        reserved2: 0,
        control: 0,
    };
    request_from_bytes(cdb.as_bytes())
}

fn read16_request(start_lba: u64, sectors: u32) -> Request {
    let cdb = scsi::Cdb16 {
        operation_code: scsi::ScsiOp::READ16,
        flags: scsi::Cdb16Flags::new(),
        logical_block: start_lba.into(),
        transfer_blocks: sectors.into(),
        reserved2: 0,
        control: 0,
    };
    request_from_bytes(cdb.as_bytes())
}

async fn execute_to_bytes(disk: &SimpleScsiDisk, request: &Request) -> Vec<u8> {
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    let result = disk.execute_scsi(&range.buffer(&memory), request).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    let mut bytes = vec![0; result.tx];
    memory.read_at(0, &mut bytes).unwrap();
    bytes
}

fn descriptor(bytes: &[u8], index: usize) -> scsi::ZoneDescriptor {
    let offset = size_of::<scsi::ReportZonesData>() + index * size_of::<scsi::ZoneDescriptor>();
    scsi::ZoneDescriptor::read_from_prefix(&bytes[offset..])
        .unwrap()
        .0
}

async fn zone_descriptor(disk: &SimpleScsiDisk, index: usize) -> scsi::ZoneDescriptor {
    descriptor(
        &execute_to_bytes(disk, &report_zones_request()).await,
        index,
    )
}

#[async_test]
async fn zoned_disk_reports_host_managed_identity_and_geometry() {
    let disk = new_zoned_disk();
    assert!(disk.is_zoned());

    let inquiry = execute_to_bytes(&disk, &inquiry_request(false, 0, 104)).await;
    assert_eq!(inquiry[0] & 0x1f, scsi::HOST_MANAGED_ZONED_BLOCK_DEVICE);

    let supported = execute_to_bytes(
        &disk,
        &inquiry_request(true, scsi::VPD_SUPPORTED_PAGES, 255),
    )
    .await;
    assert!(supported[4..].contains(&scsi::VPD_ZONED_BLOCK_DEVICE_CHARACTERISTICS));

    let characteristics = execute_to_bytes(
        &disk,
        &inquiry_request(true, scsi::VPD_ZONED_BLOCK_DEVICE_CHARACTERISTICS, 64),
    )
    .await;
    assert_eq!(
        characteristics[1],
        scsi::VPD_ZONED_BLOCK_DEVICE_CHARACTERISTICS
    );
    assert_eq!(
        u16::from_be_bytes([characteristics[2], characteristics[3]]),
        60
    );
    assert_eq!(characteristics[4] & scsi::VPD_ZONED_URSWRZ, 1);
    assert_eq!(
        u32::from_be_bytes(characteristics[16..20].try_into().unwrap()),
        2
    );

    let zones = execute_to_bytes(&disk, &report_zones_request()).await;
    let header = scsi::ReportZonesData::read_from_prefix(&zones).unwrap().0;
    assert_eq!(header.zone_list_length.get(), 11 * 64);
    assert_eq!(header.max_lba.get(), VISIBLE_SECTOR_COUNT - 1);

    let conventional = descriptor(&zones, 0);
    assert_eq!(
        conventional.zone_type & scsi::ZONE_TYPE_MASK,
        scsi::ZONE_TYPE_CONVENTIONAL
    );
    assert_eq!(
        conventional.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_NOT_WRITE_POINTER
    );

    let sequential = descriptor(&zones, 1);
    assert_eq!(
        sequential.zone_type & scsi::ZONE_TYPE_MASK,
        scsi::ZONE_TYPE_SEQUENTIAL_WRITE_REQUIRED
    );
    assert_eq!(
        sequential.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
    assert_eq!(sequential.zone_start_lba.get(), 8);
    assert_eq!(sequential.zone_length.get(), 8);
    assert_eq!(sequential.write_pointer_lba.get(), 8);
}

#[async_test]
async fn zoned_disk_enforces_write_pointer_and_reset_masks_old_data() {
    let disk = new_zoned_disk();
    assert!(!disk.scsi_parameters.support_unmap);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let zones = execute_to_bytes(&disk, &report_zones_request()).await;
    let full = descriptor(&zones, 1);
    assert_eq!(
        full.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_FULL
    );
    assert_eq!(full.write_pointer_lba.get(), u64::MAX);

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    let sense = result.sense_data.unwrap();
    assert_eq!(
        sense.additional_sense_code,
        scsi::AdditionalSenseCode::ILLEGAL_BLOCK
    );
    assert_eq!(
        sense.additional_sense_code_qualifier,
        scsi::SCSI_SENSEQ_UNALIGNED_WRITE
    );

    let result = disk
        .execute_scsi(
            &range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_RESET_WRITE_POINTER, 8),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    memory.write_at(0, &vec![0xff; 4096]).unwrap();
    let result = disk
        .execute_scsi(&range.buffer(&memory), &read16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    let mut bytes = vec![0xff; 4096];
    memory.read_at(0, &mut bytes).unwrap();
    assert!(bytes.iter().all(|value| *value == 0));
}

#[async_test]
async fn zoned_disk_read_inside_unwritten_zone_returns_zeroes() {
    let disk = new_zoned_disk();
    let memory = GuestMemory::allocate(2048);
    let range = OwnedRequestBuffers::linear(0, 2048, true);
    memory.write_at(0, &vec![0xff; 2048]).unwrap();

    let result = disk
        .execute_scsi(&range.buffer(&memory), &read16_request(12, 4))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let mut bytes = vec![0xff; 2048];
    memory.read_at(0, &mut bytes).unwrap();
    assert!(bytes.iter().all(|value| *value == 0));
}

#[async_test]
async fn zoned_disk_open_close_and_reset_transitions() {
    let disk = new_zoned_disk();
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    for (action, expected_condition) in [
        (
            scsi::SERVICE_ACTION_OPEN_ZONE,
            scsi::ZONE_CONDITION_EXPLICITLY_OPENED,
        ),
        (scsi::SERVICE_ACTION_CLOSE_ZONE, scsi::ZONE_CONDITION_EMPTY),
        (
            scsi::SERVICE_ACTION_RESET_WRITE_POINTER,
            scsi::ZONE_CONDITION_EMPTY,
        ),
    ] {
        let result = disk
            .execute_scsi(&range.buffer(&memory), &zbc_out_request(action, 8))
            .await;
        assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
        assert_eq!(
            zone_descriptor(&disk, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
            expected_condition
        );
    }

    let zone = zone_descriptor(&disk, 1).await;
    assert_eq!(
        zone.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
    assert_eq!(zone.write_pointer_lba.get(), 8);
}

#[async_test]
async fn zoned_disk_closes_partially_written_zone() {
    let disk = new_zoned_disk_with(8192, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(16, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let result = disk
        .execute_scsi(
            &range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_CLOSE_ZONE, 16),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    let zone = zone_descriptor(&disk, 1).await;
    assert_eq!(
        zone.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_CLOSED
    );
    assert_eq!(zone.write_pointer_lba.get(), 24);
}

#[async_test]
async fn zoned_disk_rejects_cross_zone_and_misordered_writes() {
    let disk = new_zoned_disk();
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(12, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    let sense = result.sense_data.unwrap();
    assert_eq!(
        sense.additional_sense_code_qualifier,
        scsi::SCSI_SENSEQ_WRITE_BOUNDARY_VIOLATION
    );
    assert_eq!(sense.information(), Some(8));

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(12, 4))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    let sense = result.sense_data.unwrap();
    assert_eq!(
        sense.additional_sense_code_qualifier,
        scsi::SCSI_SENSEQ_UNALIGNED_WRITE
    );
    assert_eq!(sense.information(), Some(8));

    let zone = zone_descriptor(&disk, 1).await;
    assert_eq!(
        zone.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
    assert_eq!(zone.write_pointer_lba.get(), 8);
}

#[test]
fn zoned_disk_preserves_64_bit_write_pointer_in_sense_information() {
    let write_pointer = u64::from(u32::MAX) + 0x1234;
    assert!(write_pointer > u64::from(u32::MAX));
    let result = crate::zoned::error_result(
        ZoneError::UnalignedWrite { write_pointer },
        scsi::ScsiOp::WRITE16,
    );
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    let sense = result.sense_data.unwrap();
    assert_eq!(sense.information(), Some(write_pointer));
    let descriptor = sense.descriptor_bytes();
    assert_eq!(
        u64::from_be_bytes(descriptor[12..20].try_into().unwrap()),
        write_pointer
    );
}

#[async_test]
async fn zoned_disk_returns_64_bit_write_pointer_from_descriptor_request_sense() {
    let disk = new_zoned_disk();
    let write_pointer = u64::from(u32::MAX) + 0x1234;
    let sense = crate::zoned::error_result(
        ZoneError::UnalignedWrite { write_pointer },
        scsi::ScsiOp::WRITE16,
    )
    .sense_data
    .unwrap();
    disk.sense_data.set(Some(&sense));

    let bytes = execute_to_bytes(&disk, &request_sense_request(true, 20)).await;
    assert_eq!(bytes.len(), 20);
    assert_eq!(bytes[0], scsi::SenseDataErrorCode::DESCRIPTOR_CURRENT.0);
    assert_eq!(
        u64::from_be_bytes(bytes[12..20].try_into().unwrap()),
        write_pointer
    );
}

#[async_test]
async fn zoned_disk_allows_writes_across_conventional_zones() {
    let (backing, _) = TestDisk::new(SECTOR_SIZE, PHYSICAL_SECTOR_SIZE, SECTOR_COUNT, false, true);
    let disk = new_scsi_zoned_disk_with_parameters(
        Disk::new(backing).unwrap(),
        ZoneEmulationParameters {
            zone_size_bytes: ZONE_SIZE,
            conventional_zone_count: 2,
            max_open_zones: 2,
            unrestricted_read: true,
        },
    );
    let memory = GuestMemory::allocate(4096);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(4, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let pattern_memory = GuestMemory::allocate(512);
    pattern_memory.write_at(0, &vec![0x5a; 512]).unwrap();
    let pattern = OwnedRequestBuffers::linear(0, 512, true);
    let result = disk
        .execute_scsi(
            &pattern.buffer(&pattern_memory),
            &write_same16_request(4, 8),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    memory.write_at(0, &vec![0; 4096]).unwrap();
    let result = disk
        .execute_scsi(&range.buffer(&memory), &read16_request(4, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    let mut bytes = vec![0; 4096];
    memory.read_at(0, &mut bytes).unwrap();
    assert!(bytes.iter().all(|byte| *byte == 0x5a));
}

#[async_test]
async fn zoned_disk_enforces_open_zone_limit_and_releases_closed_zone() {
    let disk = new_zoned_disk();
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    for zone_id in [8, 16] {
        let result = disk
            .execute_scsi(
                &range.buffer(&memory),
                &zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, zone_id),
            )
            .await;
        assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    }

    let result = disk
        .execute_scsi(
            &range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, 24),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    let sense = result.sense_data.unwrap();
    assert_eq!(
        sense.additional_sense_code,
        scsi::AdditionalSenseCode::RESOURCE_FAILURE
    );
    assert_eq!(
        sense.additional_sense_code_qualifier,
        scsi::SCSI_SENSEQ_INSUFFICIENT_ZONE_RESOURCES
    );

    let result = disk
        .execute_scsi(
            &range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_CLOSE_ZONE, 8),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let result = disk
        .execute_scsi(
            &range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, 24),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
}

#[async_test]
async fn zoned_disk_open_all_uses_initial_closed_zone_set() {
    for closed_zone_index in [1usize, 3] {
        let disk = new_zoned_disk_with(8192, 2);
        let memory = GuestMemory::allocate(4096);
        memory.write_at(0, &[0xa5; 4096]).unwrap();
        let range = OwnedRequestBuffers::linear(0, 4096, true);

        let closed_zone_lba = closed_zone_index as u64 * 16;
        let result = disk
            .execute_scsi(&range.buffer(&memory), &write16_request(closed_zone_lba, 8))
            .await;
        assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
        let result = disk
            .execute_scsi(
                &range.buffer(&memory),
                &zbc_out_request(scsi::SERVICE_ACTION_CLOSE_ZONE, closed_zone_lba),
            )
            .await;
        assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

        for zone_index in [1, 2, 3] {
            if zone_index == closed_zone_index {
                continue;
            }
            let result = disk
                .execute_scsi(
                    &range.buffer(&memory),
                    &write16_request(zone_index as u64 * 16, 8),
                )
                .await;
            assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
        }

        let result = disk
            .execute_scsi(
                &range.buffer(&memory),
                &zbc_out_all_request(scsi::SERVICE_ACTION_OPEN_ZONE),
            )
            .await;
        assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

        let conditions = futures::future::join_all(
            [1, 2, 3]
                .into_iter()
                .map(|index| zone_descriptor(&disk, index)),
        )
        .await
        .into_iter()
        .map(|zone| zone.condition >> scsi::ZONE_CONDITION_SHIFT)
        .collect::<Vec<_>>();
        assert_eq!(
            conditions
                .iter()
                .filter(|&&condition| condition == scsi::ZONE_CONDITION_EXPLICITLY_OPENED)
                .count(),
            1
        );
        assert_eq!(
            conditions
                .iter()
                .filter(|&&condition| condition == scsi::ZONE_CONDITION_IMPLICITLY_OPENED)
                .count(),
            1
        );
        assert_eq!(
            conditions
                .iter()
                .filter(|&&condition| condition == scsi::ZONE_CONDITION_CLOSED)
                .count(),
            1
        );
    }
}

#[async_test]
async fn zoned_disk_implicitly_closes_zone_at_open_limit() {
    let disk = new_zoned_disk_with(8192, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    for zone_id in [16, 32] {
        let result = disk
            .execute_scsi(&range.buffer(&memory), &write16_request(zone_id, 8))
            .await;
        assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    }

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(48, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let closed = zone_descriptor(&disk, 1).await;
    assert_eq!(
        closed.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_CLOSED
    );
    assert_eq!(closed.write_pointer_lba.get(), 24);
    for index in [2, 3] {
        assert_eq!(
            zone_descriptor(&disk, index).await.condition >> scsi::ZONE_CONDITION_SHIFT,
            scsi::ZONE_CONDITION_IMPLICITLY_OPENED
        );
    }

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(24, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    assert_eq!(
        zone_descriptor(&disk, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_FULL
    );
    assert_eq!(
        zone_descriptor(&disk, 2).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_CLOSED
    );
}

#[async_test]
async fn zoned_disk_closes_implicit_zone_before_explicit_open() {
    let disk = new_zoned_disk_with(8192, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    let result = disk
        .execute_scsi(
            &range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, 16),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(32, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let result = disk
        .execute_scsi(
            &range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, 48),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    assert_eq!(
        zone_descriptor(&disk, 2).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_CLOSED
    );

    let result = disk
        .execute_scsi(
            &range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, 64),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    let sense = result.sense_data.unwrap();
    assert_eq!(sense.header.sense_key, scsi::SenseKey::DATA_PROTECT);
    assert_eq!(
        sense.additional_sense_code,
        scsi::AdditionalSenseCode::RESOURCE_FAILURE
    );
    assert_eq!(
        sense.additional_sense_code_qualifier,
        scsi::SCSI_SENSEQ_INSUFFICIENT_ZONE_RESOURCES
    );
}

#[async_test]
async fn zoned_disk_finish_preserves_written_data_and_masks_unwritten_tail() {
    let disk = new_zoned_disk_with(8192, 1);
    let memory = GuestMemory::allocate(8192);
    let write_range = OwnedRequestBuffers::linear(0, 4096, true);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    let result = disk
        .execute_scsi(&write_range.buffer(&memory), &write16_request(16, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let result = disk
        .execute_scsi(
            &write_range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_FINISH_ZONE, 16),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let zone = zone_descriptor(&disk, 1).await;
    assert_eq!(
        zone.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_FULL
    );
    assert_eq!(zone.write_pointer_lba.get(), u64::MAX);

    memory.write_at(0, &vec![0xff; 8192]).unwrap();
    let read_range = OwnedRequestBuffers::linear(0, 8192, true);
    let result = disk
        .execute_scsi(&read_range.buffer(&memory), &read16_request(16, 16))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let mut bytes = vec![0; 8192];
    memory.read_at(0, &mut bytes).unwrap();
    assert!(bytes[..4096].iter().all(|value| *value == 0xa5));
    assert!(bytes[4096..].iter().all(|value| *value == 0));
}

#[async_test]
async fn zoned_disk_recovers_zone_state_and_data_after_reopen() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    assert_eq!(state.lock().sync_count, 4);
    drop(disk);

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    let zone = zone_descriptor(&reopened, 1).await;
    assert_eq!(
        zone.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_FULL
    );
    assert_eq!(zone.write_pointer_lba.get(), u64::MAX);

    memory.write_at(0, &vec![0; 4096]).unwrap();
    let result = reopened
        .execute_scsi(&range.buffer(&memory), &read16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    let mut bytes = vec![0; 4096];
    memory.read_at(0, &mut bytes).unwrap();
    assert!(bytes.iter().all(|value| *value == 0xa5));
}

#[async_test]
async fn zoned_disk_rejects_backing_growth_after_initialization() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    drop(disk);

    {
        let mut state = state.lock();
        state.sector_count *= 2;
        let new_size = state.sector_count as usize * SECTOR_SIZE as usize;
        state.storage.resize(new_size, 0);
    }

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    let result = reopened
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    assert_eq!(
        result.sense_data.unwrap().additional_sense_code,
        scsi::AdditionalSenseCode::INTERNAL_TARGET_FAILURE
    );
}

#[async_test]
async fn zoned_disk_recovers_initial_checkpoint_after_torn_first_delta() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    let result = disk
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    assert_eq!(state.lock().sync_count, 2);
    drop(disk);

    let log_offset =
        ((METADATA_START_LBA + METADATA_SLOT_SECTORS) * u64::from(SECTOR_SIZE)) as usize;
    state.lock().storage[log_offset] = 0xff;

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    let zone = zone_descriptor(&reopened, 1).await;
    assert_eq!(
        zone.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
    assert_eq!(zone.write_pointer_lba.get(), 8);
}

#[async_test]
async fn zoned_disk_recovers_initial_checkpoint_before_locator_commit() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    let result = disk
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    drop(disk);

    state.lock().storage[..PHYSICAL_SECTOR_SIZE as usize].fill(0);

    let reopened = reopen_zoned_disk(state.clone(), ZONE_SIZE, 2);
    let zone = zone_descriptor(&reopened, 1).await;
    assert_eq!(
        zone.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
    assert!(
        state.lock().storage[..PHYSICAL_SECTOR_SIZE as usize]
            .iter()
            .any(|byte| *byte != 0)
    );
}

#[async_test]
async fn zoned_disk_rejects_missing_metadata_with_valid_locator() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    let result = disk
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    drop(disk);

    state.lock().storage[(METADATA_START_LBA * u64::from(SECTOR_SIZE)) as usize..].fill(0);

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    let result = reopened
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    assert_eq!(
        result.sense_data.unwrap().additional_sense_code,
        scsi::AdditionalSenseCode::INTERNAL_TARGET_FAILURE
    );
}

#[async_test]
async fn zoned_disk_stops_io_after_uncertain_metadata_flush() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    let result = disk
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    state.lock().fail_sync_on_count = Some(4);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);

    let result = disk
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    assert_eq!(
        result.sense_data.unwrap().additional_sense_code,
        scsi::AdditionalSenseCode::INTERNAL_TARGET_FAILURE
    );
    drop(disk);

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    let zone = zone_descriptor(&reopened, 1).await;
    assert_eq!(
        zone.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_FULL
    );
}

#[async_test]
async fn zoned_disk_rechecks_failure_after_waiting_for_mutation_lock() {
    let (mut backing, state) =
        TestDisk::new(SECTOR_SIZE, PHYSICAL_SECTOR_SIZE, SECTOR_COUNT, false, true);
    let (entered_send, entered_recv) = mesh::oneshot();
    let (release_send, release_recv) = mesh::oneshot();
    backing.write_blocker = Some(Arc::new(TestDiskWriteBlocker {
        sector: METADATA_START_LBA + METADATA_SLOT_SECTORS,
        entered: Mutex::new(Some(entered_send)),
        release: Mutex::new(Some(release_recv)),
    }));
    let disk = new_scsi_zoned_disk(Disk::new(backing).unwrap(), ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    let result = disk
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    state.lock().fail_sync_on_count = Some(4);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    let write_request = write16_request(8, 8);
    let reset_request = zbc_out_request(scsi::SERVICE_ACTION_RESET_WRITE_POINTER, 8);
    let buffer = range.buffer(&memory);
    let mut write = std::pin::pin!(disk.execute_scsi(&buffer, &write_request));
    assert!(futures::poll!(write.as_mut()).is_pending());
    entered_recv.await.unwrap();

    let mut reset = std::pin::pin!(disk.execute_scsi(&buffer, &reset_request));
    assert!(futures::poll!(reset.as_mut()).is_pending());

    release_send.send(());
    assert_eq!(write.await.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    assert_eq!(reset.await.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
}

#[async_test]
async fn zoned_disk_stops_after_partial_delta_write() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    let result = disk
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    state.lock().partial_write_once = Some((METADATA_START_LBA + METADATA_SLOT_SECTORS, 512));

    let open = zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, 8);
    let result = disk.execute_scsi(&range.buffer(&memory), &open).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    let result = disk
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    drop(disk);

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    assert_eq!(
        zone_descriptor(&reopened, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EXPLICITLY_OPENED
    );
}

#[async_test]
async fn zoned_disk_stops_after_partial_checkpoint_write() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    let open = zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, 8);
    let result = disk.execute_scsi(&range.buffer(&memory), &open).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    state.lock().partial_write_once = Some((METADATA_START_LBA + METADATA_SLOT_SECTORS * 2, 512));

    let close = zbc_out_request(scsi::SERVICE_ACTION_CLOSE_ZONE, 8);
    let result = disk.execute_scsi(&range.buffer(&memory), &close).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    let result = disk
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    drop(disk);

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    assert_eq!(
        zone_descriptor(&reopened, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
}

#[async_test]
async fn zoned_disk_does_not_replay_stale_log_after_checkpoint_fallback() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    let reset = zbc_out_request(scsi::SERVICE_ACTION_RESET_WRITE_POINTER, 8);
    let result = disk.execute_scsi(&range.buffer(&memory), &reset).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    drop(disk);

    let newer_checkpoint =
        ((METADATA_START_LBA + METADATA_SLOT_SECTORS * 2) * u64::from(SECTOR_SIZE)) as usize;
    state.lock().storage[newer_checkpoint] ^= 0xff;

    let fallback = reopen_zoned_disk(state.clone(), ZONE_SIZE, 2);
    assert_eq!(
        zone_descriptor(&fallback, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_FULL
    );
    let result = fallback.execute_scsi(&range.buffer(&memory), &reset).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    drop(fallback);

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    let zone = zone_descriptor(&reopened, 1).await;
    assert_eq!(
        zone.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
    assert_eq!(zone.write_pointer_lba.get(), 8);
}

#[async_test]
async fn zoned_disk_rotates_after_discarding_corrupt_log_suffix() {
    let (disk, state) = new_zoned_disk_with_backing_sector_count(4096, ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    let open = zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, 8);
    let reset = zbc_out_request(scsi::SERVICE_ACTION_RESET_WRITE_POINTER, 8);
    assert_eq!(
        disk.execute_scsi(&range.buffer(&memory), &open)
            .await
            .scsi_status,
        scsi::ScsiStatus::GOOD
    );
    assert_eq!(
        disk.execute_scsi(&range.buffer(&memory), &reset)
            .await
            .scsi_status,
        scsi::ScsiStatus::GOOD
    );
    drop(disk);

    let first_delta_sector = state
        .lock()
        .operations
        .iter()
        .filter_map(|operation| match operation {
            TestDiskOperation::Write { sector, .. } => Some(*sector),
            TestDiskOperation::Sync => None,
        })
        .nth(2)
        .unwrap();
    let first_delta_offset = (first_delta_sector * u64::from(SECTOR_SIZE)) as usize;
    state.lock().storage[first_delta_offset..first_delta_offset + PHYSICAL_SECTOR_SIZE as usize]
        .fill(0);

    let reopened = reopen_zoned_disk(state.clone(), ZONE_SIZE, 2);
    assert_eq!(
        zone_descriptor(&reopened, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();
    let result = reopened
        .execute_scsi(&range.buffer(&memory), &write16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    drop(reopened);

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    assert_eq!(
        zone_descriptor(&reopened, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_FULL
    );
    memory.write_at(0, &vec![0; 4096]).unwrap();
    let result = reopened
        .execute_scsi(&range.buffer(&memory), &read16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    let mut bytes = vec![0; 4096];
    memory.read_at(0, &mut bytes).unwrap();
    assert!(bytes.iter().all(|byte| *byte == 0xa5));
}

#[async_test]
async fn zoned_disk_flushes_data_before_committing_metadata() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    assert_eq!(
        state.lock().operations,
        vec![
            TestDiskOperation::Write {
                sector: METADATA_START_LBA,
                bytes: PHYSICAL_SECTOR_SIZE as usize,
                fua: false,
            },
            TestDiskOperation::Sync,
            TestDiskOperation::Write {
                sector: 0,
                bytes: PHYSICAL_SECTOR_SIZE as usize,
                fua: false,
            },
            TestDiskOperation::Sync,
            TestDiskOperation::Write {
                sector: DATA_START_LBA + 8,
                bytes: 4096,
                fua: false,
            },
            TestDiskOperation::Sync,
            TestDiskOperation::Write {
                sector: METADATA_START_LBA + METADATA_SLOT_SECTORS,
                bytes: PHYSICAL_SECTOR_SIZE as usize,
                fua: false,
            },
            TestDiskOperation::Sync,
        ]
    );
}

#[async_test]
async fn zoned_disk_rolls_back_cancelled_write_before_metadata_commit() {
    let (mut backing, state) =
        TestDisk::new(SECTOR_SIZE, PHYSICAL_SECTOR_SIZE, SECTOR_COUNT, false, true);
    let (entered_send, entered_recv) = mesh::oneshot();
    let (_release_send, release_recv) = mesh::oneshot();
    backing.write_blocker = Some(Arc::new(TestDiskWriteBlocker {
        sector: DATA_START_LBA + 8,
        entered: Mutex::new(Some(entered_send)),
        release: Mutex::new(Some(release_recv)),
    }));
    let disk = new_scsi_zoned_disk(Disk::new(backing).unwrap(), ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    let buffer = range.buffer(&memory);

    let result = disk.execute_scsi(&buffer, &report_zones_request()).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let request = write16_request(8, 8);
    let mut write = Box::pin(disk.execute_scsi(&buffer, &request));
    assert!(futures::poll!(write.as_mut()).is_pending());
    entered_recv.await.unwrap();
    drop(write);

    let zone = zone_descriptor(&disk, 1).await;
    assert_eq!(
        zone.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
    drop(disk);

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    assert_eq!(
        zone_descriptor(&reopened, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
}

#[async_test]
async fn zoned_disk_fail_stops_after_cancelled_write_metadata_commit() {
    let (mut backing, state) =
        TestDisk::new(SECTOR_SIZE, PHYSICAL_SECTOR_SIZE, SECTOR_COUNT, false, true);
    let (entered_send, entered_recv) = mesh::oneshot();
    let (_release_send, release_recv) = mesh::oneshot();
    backing.write_blocker = Some(Arc::new(TestDiskWriteBlocker {
        sector: METADATA_START_LBA + METADATA_SLOT_SECTORS,
        entered: Mutex::new(Some(entered_send)),
        release: Mutex::new(Some(release_recv)),
    }));
    let disk = new_scsi_zoned_disk(Disk::new(backing).unwrap(), ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    let result = disk
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let buffer = range.buffer(&memory);
    let request = write16_request(8, 8);
    let mut write = Box::pin(disk.execute_scsi(&buffer, &request));
    assert!(futures::poll!(write.as_mut()).is_pending());
    entered_recv.await.unwrap();
    drop(write);

    let finish = zbc_out_request(scsi::SERVICE_ACTION_FINISH_ZONE, 8);
    let result = disk.execute_scsi(&buffer, &finish).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    assert_eq!(
        result.sense_data.unwrap().additional_sense_code,
        scsi::AdditionalSenseCode::INTERNAL_TARGET_FAILURE
    );
    drop(disk);

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    assert_eq!(
        zone_descriptor(&reopened, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
}

#[async_test]
async fn zoned_disk_fail_stops_after_cancelled_write_same_metadata_commit() {
    let (mut backing, state) =
        TestDisk::new(SECTOR_SIZE, PHYSICAL_SECTOR_SIZE, SECTOR_COUNT, false, true);
    let (entered_send, entered_recv) = mesh::oneshot();
    let (_release_send, release_recv) = mesh::oneshot();
    backing.write_blocker = Some(Arc::new(TestDiskWriteBlocker {
        sector: METADATA_START_LBA + METADATA_SLOT_SECTORS,
        entered: Mutex::new(Some(entered_send)),
        release: Mutex::new(Some(release_recv)),
    }));
    let disk = new_scsi_zoned_disk(Disk::new(backing).unwrap(), ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    memory.write_at(0, &vec![0x5a; 512]).unwrap();
    let report_range = OwnedRequestBuffers::linear(0, 4096, true);
    let range = OwnedRequestBuffers::linear(0, 512, true);

    let result = disk
        .execute_scsi(&report_range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let buffer = range.buffer(&memory);
    let request = write_same16_request(8, 8);
    let mut write = Box::pin(disk.execute_scsi(&buffer, &request));
    assert!(futures::poll!(write.as_mut()).is_pending());
    entered_recv.await.unwrap();
    drop(write);

    let finish = zbc_out_request(scsi::SERVICE_ACTION_FINISH_ZONE, 8);
    let result = disk.execute_scsi(&buffer, &finish).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    assert_eq!(
        result.sense_data.unwrap().additional_sense_code,
        scsi::AdditionalSenseCode::INTERNAL_TARGET_FAILURE
    );
    drop(disk);

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    assert_eq!(
        zone_descriptor(&reopened, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
}

#[async_test]
async fn zoned_disk_fail_stops_after_cancelled_checkpoint_rotation() {
    let (mut backing, state) =
        TestDisk::new(SECTOR_SIZE, PHYSICAL_SECTOR_SIZE, SECTOR_COUNT, false, true);
    let (entered_send, entered_recv) = mesh::oneshot();
    let (_release_send, release_recv) = mesh::oneshot();
    backing.write_blocker = Some(Arc::new(TestDiskWriteBlocker {
        sector: METADATA_START_LBA + METADATA_SLOT_SECTORS * 3,
        entered: Mutex::new(Some(entered_send)),
        release: Mutex::new(Some(release_recv)),
    }));
    let disk = new_scsi_zoned_disk(Disk::new(backing).unwrap(), ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    let buffer = range.buffer(&memory);

    let result = disk.execute_scsi(&buffer, &report_zones_request()).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    let open = zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, 8);
    let result = disk.execute_scsi(&buffer, &open).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    let close = zbc_out_request(scsi::SERVICE_ACTION_CLOSE_ZONE, 8);
    let mut close_request = Box::pin(disk.execute_scsi(&buffer, &close));
    assert!(futures::poll!(close_request.as_mut()).is_pending());
    entered_recv.await.unwrap();
    drop(close_request);

    let finish = zbc_out_request(scsi::SERVICE_ACTION_FINISH_ZONE, 8);
    let result = disk.execute_scsi(&buffer, &finish).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    assert_eq!(
        result.sense_data.unwrap().additional_sense_code,
        scsi::AdditionalSenseCode::INTERNAL_TARGET_FAILURE
    );
    drop(disk);

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    assert_eq!(
        zone_descriptor(&reopened, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EXPLICITLY_OPENED
    );
}

#[async_test]
async fn zoned_disk_retries_management_action_after_metadata_write_failure() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();

    let result = disk
        .execute_scsi(&range.buffer(&memory), &write16_request(8, 8))
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");

    state.lock().fail_next_write_once = true;

    let reset = zbc_out_request(scsi::SERVICE_ACTION_RESET_WRITE_POINTER, 8);
    let result = disk.execute_scsi(&range.buffer(&memory), &reset).await;
    let failure_state = state.lock();
    assert_eq!(
        result.scsi_status,
        scsi::ScsiStatus::CHECK_CONDITION,
        "fail_next_write_once={}, operations={:?}",
        failure_state.fail_next_write_once,
        failure_state.operations
    );
    drop(failure_state);
    assert_eq!(
        zone_descriptor(&disk, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_FULL
    );

    let result = disk.execute_scsi(&range.buffer(&memory), &reset).await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    drop(disk);

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    let zone = zone_descriptor(&reopened, 1).await;
    assert_eq!(
        zone.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EMPTY
    );
    assert_eq!(zone.write_pointer_lba.get(), 8);
}

#[async_test]
async fn zoned_disk_serializes_zone_transitions_with_metadata_snapshot() {
    let (mut backing, state) =
        TestDisk::new(SECTOR_SIZE, PHYSICAL_SECTOR_SIZE, SECTOR_COUNT, false, true);
    let (entered_send, entered_recv) = mesh::oneshot();
    let (release_send, release_recv) = mesh::oneshot();
    backing.write_blocker = Some(Arc::new(TestDiskWriteBlocker {
        sector: METADATA_START_LBA + METADATA_SLOT_SECTORS,
        entered: Mutex::new(Some(entered_send)),
        release: Mutex::new(Some(release_recv)),
    }));
    let disk = new_scsi_zoned_disk(Disk::new(backing).unwrap(), 8192, 1);

    let memory = GuestMemory::allocate(4096);
    memory.write_at(0, &vec![0xa5; 4096]).unwrap();
    let first_range = OwnedRequestBuffers::linear(0, 4096, true);
    let second_range = OwnedRequestBuffers::linear(0, 4096, true);
    let first_buffer = first_range.buffer(&memory);
    let second_buffer = second_range.buffer(&memory);
    let first_request = write16_request(16, 8);
    let second_request = write16_request(32, 8);
    let mut first = std::pin::pin!(disk.execute_scsi(&first_buffer, &first_request));
    assert!(futures::poll!(first.as_mut()).is_pending());
    entered_recv.await.unwrap();

    let operations_before_second = state.lock().operations.clone();
    let mut second = std::pin::pin!(disk.execute_scsi(&second_buffer, &second_request));
    assert!(futures::poll!(second.as_mut()).is_pending());
    assert_eq!(state.lock().operations, operations_before_second);

    release_send.send(());
    let first_result = first.await;
    assert_eq!(
        first_result.scsi_status,
        scsi::ScsiStatus::GOOD,
        "{first_result:?}"
    );
    let second_result = second.await;
    assert_eq!(
        second_result.scsi_status,
        scsi::ScsiStatus::GOOD,
        "{second_result:?}"
    );

    let reopened = reopen_zoned_disk(state, 8192, 1);
    assert_eq!(
        zone_descriptor(&reopened, 1).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_CLOSED
    );
    assert_eq!(
        zone_descriptor(&reopened, 2).await.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_IMPLICITLY_OPENED
    );
}

#[async_test]
async fn zoned_disk_recovers_previous_slot_when_newest_metadata_is_corrupt() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    let result = disk
        .execute_scsi(
            &range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, 8),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    let result = disk
        .execute_scsi(
            &range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_CLOSE_ZONE, 8),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    assert_eq!(state.lock().sync_count, 5);
    drop(disk);

    let newest_slot_offset =
        ((METADATA_START_LBA + METADATA_SLOT_SECTORS * 2) * u64::from(SECTOR_SIZE)) as usize;
    state.lock().storage[newest_slot_offset] ^= 0xff;

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    let zone = zone_descriptor(&reopened, 1).await;
    assert_eq!(
        zone.condition >> scsi::ZONE_CONDITION_SHIFT,
        scsi::ZONE_CONDITION_EXPLICITLY_OPENED
    );
}

#[async_test]
async fn zoned_disk_rejects_backing_with_only_corrupt_metadata() {
    let (disk, state) = new_zoned_disk_with_state(ZONE_SIZE, 2);
    let memory = GuestMemory::allocate(4096);
    let range = OwnedRequestBuffers::linear(0, 4096, true);

    let result = disk
        .execute_scsi(
            &range.buffer(&memory),
            &zbc_out_request(scsi::SERVICE_ACTION_OPEN_ZONE, 8),
        )
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::GOOD, "{result:?}");
    drop(disk);

    let metadata_offset = (METADATA_START_LBA * u64::from(SECTOR_SIZE)) as usize;
    state.lock().storage[metadata_offset] ^= 0xff;

    let reopened = reopen_zoned_disk(state, ZONE_SIZE, 2);
    let result = reopened
        .execute_scsi(&range.buffer(&memory), &report_zones_request())
        .await;
    assert_eq!(result.scsi_status, scsi::ScsiStatus::CHECK_CONDITION);
    let sense = result.sense_data.unwrap();
    assert_eq!(sense.header.sense_key, scsi::SenseKey::HARDWARE_ERROR);
    assert_eq!(
        sense.additional_sense_code,
        scsi::AdditionalSenseCode::INTERNAL_TARGET_FAILURE
    );
}

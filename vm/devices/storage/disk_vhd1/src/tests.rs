// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Behavioral tests for fixed VHD1 images, footer validation, and resolver.

use super::*;
use disk_backend::Disk;
use guestmem::GuestMemory;
use pal_async::DefaultDriver;
use pal_async::async_test;
use scsi_buffers::OwnedRequestBuffers;
use std::io::Write;
use std::ops::Range;
use std::path::Path;
use test_with_tracing::test;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::IntoBytes;

const FOOTER_LEN: usize = 512;
const VHD_SPEC_COOKIE: &[u8; 8] = b"conectix";
const VHD_SPEC_FEATURES: u32 = 0x0000_0002;
const VHD_SPEC_VERSION: u32 = 0x0001_0000;
const VHD_SPEC_FIXED_DATA_OFFSET: u64 = u64::MAX;
const VHD_SPEC_DISK_TYPE_FIXED: u32 = 2;
const TEST_SECTOR_LEN: usize = DEFAULT_SECTOR_SIZE as usize;
const TEST_PAYLOAD_LEN: usize = TEST_SECTOR_LEN * 2;
const GUEST_MEM_LEN: usize = 4096;
const PAYLOAD_MODULUS: usize = 251;
const INITIAL_SECTOR_BYTE: u8 = 0x61;
const UPDATED_SECTOR_BYTE: u8 = 0x29;
const UNALIGNED_FILE_SIZES: [u64; 3] = [0, 511, 513];
const UNALIGNED_MAKE_FIXED_LEN: u64 = 513;

const FOOTER_COOKIE_RANGE: Range<usize> = 0..8;
const FOOTER_FEATURES_RANGE: Range<usize> = 8..12;
const FOOTER_VERSION_RANGE: Range<usize> = 12..16;
const FOOTER_DATA_OFFSET_RANGE: Range<usize> = 16..24;
const FOOTER_ORIGINAL_SIZE_RANGE: Range<usize> = 40..48;
const FOOTER_CURRENT_SIZE_RANGE: Range<usize> = 48..56;
const FOOTER_DISK_TYPE_RANGE: Range<usize> = 60..64;
const FOOTER_CHECKSUM_RANGE: Range<usize> = 64..68;
const FOOTER_UUID_RANGE: Range<usize> = 68..84;

const TEST_UUID: [u8; 16] = [
    0x91, 0x02, 0x83, 0x74, 0x65, 0x56, 0x47, 0x38, 0x29, 0x1a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0,
];

#[derive(Copy, Clone)]
enum FooterViolation {
    Cookie,
    Version,
    DiskType,
    DiskSize,
    Checksum,
}

const CORRUPT_FOOTER_CASES: [(usize, u8, FooterViolation); 6] = [
    (0, 0x00, FooterViolation::Cookie),
    (12, 0xff, FooterViolation::Version),
    (60, 0xff, FooterViolation::DiskType),
    (54, 0x03, FooterViolation::DiskSize),
    (54, 0x10, FooterViolation::DiskSize),
    (100, 0x01, FooterViolation::Checksum),
];

fn write_footer_checksum(footer: &mut [u8; FOOTER_LEN]) {
    footer[FOOTER_CHECKSUM_RANGE].fill(0);
    let sum = footer.iter().map(|&byte| u32::from(byte)).sum::<u32>();
    footer[FOOTER_CHECKSUM_RANGE].copy_from_slice(&(!sum).to_be_bytes());
}

fn encode_fixed_footer(disk_size: u64, uuid: [u8; 16]) -> [u8; FOOTER_LEN] {
    let mut bytes = [0u8; FOOTER_LEN];
    bytes[FOOTER_COOKIE_RANGE].copy_from_slice(VHD_SPEC_COOKIE);
    bytes[FOOTER_FEATURES_RANGE].copy_from_slice(&VHD_SPEC_FEATURES.to_be_bytes());
    bytes[FOOTER_VERSION_RANGE].copy_from_slice(&VHD_SPEC_VERSION.to_be_bytes());
    bytes[FOOTER_DATA_OFFSET_RANGE].copy_from_slice(&VHD_SPEC_FIXED_DATA_OFFSET.to_be_bytes());
    bytes[FOOTER_ORIGINAL_SIZE_RANGE].copy_from_slice(&disk_size.to_be_bytes());
    bytes[FOOTER_CURRENT_SIZE_RANGE].copy_from_slice(&disk_size.to_be_bytes());
    bytes[FOOTER_DISK_TYPE_RANGE].copy_from_slice(&VHD_SPEC_DISK_TYPE_FIXED.to_be_bytes());
    bytes[FOOTER_UUID_RANGE].copy_from_slice(&uuid);
    write_footer_checksum(&mut bytes);
    bytes
}

fn create_rw_file(path: &Path) -> File {
    File::options()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .unwrap()
}

fn write_vhd_image(
    file: &mut File,
    payload_byte: u8,
    payload_len: usize,
    footer: &[u8; FOOTER_LEN],
) {
    file.write_all(&vec![payload_byte; payload_len]).unwrap();
    file.write_all(footer).unwrap();
}

fn read_all(file: &mut File) -> Vec<u8> {
    file.rewind().unwrap();
    let mut data = Vec::new();
    file.read_to_end(&mut data).unwrap();
    data
}

fn assert_fixed_footer(footer: &[u8], expected_size: u64) {
    let size_bytes = expected_size.to_be_bytes();
    assert_eq!(&footer[FOOTER_COOKIE_RANGE], VHD_SPEC_COOKIE);
    assert_eq!(
        &footer[FOOTER_FEATURES_RANGE],
        &VHD_SPEC_FEATURES.to_be_bytes()
    );
    assert_eq!(
        &footer[FOOTER_VERSION_RANGE],
        &VHD_SPEC_VERSION.to_be_bytes()
    );
    assert_eq!(
        &footer[FOOTER_DATA_OFFSET_RANGE],
        &VHD_SPEC_FIXED_DATA_OFFSET.to_be_bytes()
    );
    assert_eq!(&footer[FOOTER_ORIGINAL_SIZE_RANGE], &size_bytes);
    assert_eq!(&footer[FOOTER_CURRENT_SIZE_RANGE], &size_bytes);
    assert_eq!(
        &footer[FOOTER_DISK_TYPE_RANGE],
        &VHD_SPEC_DISK_TYPE_FIXED.to_be_bytes()
    );
    let mut expected = [0u8; FOOTER_LEN];
    expected.copy_from_slice(footer);
    write_footer_checksum(&mut expected);
    assert_eq!(
        &footer[FOOTER_CHECKSUM_RANGE],
        &expected[FOOTER_CHECKSUM_RANGE]
    );
}

fn resolve_fixed_vhd(path: &Path, driver: DefaultDriver, read_only: bool) -> disk_backend::Disk {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    Vhd1Resolver
        .resolve(
            FixedVhd1DiskHandle(File::open(path).unwrap()),
            ResolveDiskParameters {
                read_only,
                driver_source: &source,
            },
        )
        .unwrap()
        .0
}

// Test: Convert a raw image with nonuniform data into a fixed VHD.
// Expected: Every payload byte is retained, and the appended footer has the
//           independently specified fixed-disk fields and valid checksum.
#[test]
fn make_fixed_appends_interoperable_footer_without_changing_payload() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let mut file = create_rw_file(&dir.path().join("converted.vhd"));
    let payload: Vec<u8> = (0..TEST_PAYLOAD_LEN)
        .map(|i| (i % PAYLOAD_MODULUS) as u8)
        .collect();
    file.write_all(&payload).unwrap();

    Vhd1Disk::make_fixed(&file).unwrap();
    let image = read_all(&mut file);
    assert_eq!(image.len(), payload.len() + FOOTER_LEN);
    assert_eq!(&image[..payload.len()], payload.as_slice());
    assert_fixed_footer(&image[payload.len()..], payload.len() as u64);
}

// Test: Perform write, cache sync, and unmap on an open fixed VHD image.
// Expected: Disk UUID matches the footer, sector updates persist, and the
//           trailing footer remains unmodified.
#[async_test]
async fn fixed_image_io_preserves_footer_and_disk_id() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let mut file = create_rw_file(&dir.path().join("fixed_io.vhd"));
    let footer = encode_fixed_footer(TEST_PAYLOAD_LEN as u64, TEST_UUID);
    write_vhd_image(&mut file, INITIAL_SECTOR_BYTE, TEST_PAYLOAD_LEN, &footer);

    let disk = Vhd1Disk::open_fixed(file, false).unwrap();
    assert_eq!(disk.disk_id(), Some(TEST_UUID));
    let mem = GuestMemory::allocate(GUEST_MEM_LEN);
    mem.write_at(0, &[UPDATED_SECTOR_BYTE; TEST_SECTOR_LEN])
        .unwrap();
    let buffers = OwnedRequestBuffers::linear(0, TEST_SECTOR_LEN, false);
    disk.write_vectored(&buffers.buffer(&mem), 1, true)
        .await
        .unwrap();
    disk.sync_cache().await.unwrap();
    disk.unmap(0, 2, false).await.unwrap();

    let mut file = disk.into_inner();
    let actual = read_all(&mut file);
    assert_eq!(
        &actual[..TEST_SECTOR_LEN],
        [INITIAL_SECTOR_BYTE; TEST_SECTOR_LEN]
    );
    assert_eq!(
        &actual[TEST_SECTOR_LEN..TEST_PAYLOAD_LEN],
        [UPDATED_SECTOR_BYTE; TEST_SECTOR_LEN]
    );
    assert_eq!(&actual[TEST_PAYLOAD_LEN..], &footer);
}

// Test: Resolve a fixed VHD image as read-only through Vhd1Resolver.
// Expected: The resolved disk preserves the UUID, reports read-only mode, and
//           reads back the exact payload bytes.
#[async_test]
async fn resolver_opens_read_only_fixed_image_with_identity(driver: DefaultDriver) {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = dir.path().join("resolved.vhd");
    let mut file = create_rw_file(&path);
    let footer = encode_fixed_footer(TEST_PAYLOAD_LEN as u64, TEST_UUID);
    write_vhd_image(&mut file, INITIAL_SECTOR_BYTE, TEST_PAYLOAD_LEN, &footer);

    let resolved = resolve_fixed_vhd(&path, driver, true);
    assert_eq!(resolved.disk_id(), Some(TEST_UUID));
    assert!(resolved.is_read_only());

    let mem = GuestMemory::allocate(GUEST_MEM_LEN);
    let buffers = OwnedRequestBuffers::linear(0, TEST_PAYLOAD_LEN, true);
    resolved
        .read_vectored(&buffers.buffer(&mem), 0)
        .await
        .unwrap();
    let mut readback = [0u8; TEST_PAYLOAD_LEN];
    mem.read_at(0, &mut readback).unwrap();
    assert_eq!(readback, [INITIAL_SECTOR_BYTE; TEST_PAYLOAD_LEN]);
}

// Test: Open fixed VHD images with corrupted cookie, version, type, size, or
//       checksum bytes in the footer.
// Expected: Each structural violation is rejected with its matching OpenError.
#[test]
fn malformed_fixed_footers_are_rejected() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = dir.path().join("malformed.vhd");
    for (offset, value, kind) in CORRUPT_FOOTER_CASES {
        let mut bytes = encode_fixed_footer(TEST_PAYLOAD_LEN as u64, TEST_UUID);
        bytes[offset] = value;
        if !matches!(kind, FooterViolation::Checksum) {
            write_footer_checksum(&mut bytes);
        }
        let mut file = create_rw_file(&path);
        write_vhd_image(&mut file, INITIAL_SECTOR_BYTE, TEST_PAYLOAD_LEN, &bytes);
        let before = std::fs::read(&path).unwrap();
        let error = Vhd1Disk::open_fixed(file, false).unwrap_err();
        assert!(matches!(
            (kind, error),
            (FooterViolation::Cookie, OpenError::InvalidFooterCookie)
                | (FooterViolation::Version, OpenError::UnsupportedVersion(_))
                | (FooterViolation::DiskType, OpenError::NotFixed)
                | (FooterViolation::DiskSize, OpenError::InvalidDiskSize(_))
                | (FooterViolation::Checksum, OpenError::InvalidFooterChecksum)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}

// Test: Open images with unaligned file lengths and convert an unaligned raw
//       file with make_fixed.
// Expected: open_fixed reports InvalidFileSize and make_fixed rejects the
//           unaligned size without altering the raw file contents.
#[test]
fn invalid_file_sizes_and_unaligned_conversion_are_rejected() {
    let dir = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
    let path = dir.path().join("unaligned.vhd");
    for length in UNALIGNED_FILE_SIZES {
        let file = create_rw_file(&path);
        file.set_len(length).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(matches!(
            Vhd1Disk::open_fixed(file, false),
            Err(OpenError::InvalidFileSize(size)) if size == length
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    let file = create_rw_file(&path);
    file.set_len(UNALIGNED_MAKE_FIXED_LEN).unwrap();
    let before = std::fs::read(&path).unwrap();
    assert!(matches!(
        Vhd1Disk::make_fixed(&file),
        Err(OpenError::InvalidDiskSize(UNALIGNED_MAKE_FIXED_LEN))
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

const CONFORMANCE_DISK_SIZE: u64 = 1024 * 1024;

#[async_test]
async fn sector_range_conformance() {
    let file = tempfile::tempfile().unwrap();
    file.set_len(CONFORMANCE_DISK_SIZE).unwrap();
    Vhd1Disk::make_fixed(&file).unwrap();
    let disk = Disk::new(Vhd1Disk::open_fixed(file, false).unwrap()).unwrap();
    storage_tests::sector_range::test_disk_sector_range_conformance(&disk).await;
}

#[async_test]
async fn open_fixed() {
    let mut file = tempfile::tempfile().unwrap();
    let data = (0..0x100000_u32).collect::<Vec<_>>();
    file.write_all(data.as_bytes()).unwrap();
    Vhd1Disk::make_fixed(&file).unwrap();
    let vhd = Disk::new(Vhd1Disk::open_fixed(file, false).unwrap()).unwrap();

    let mem = GuestMemory::allocate(0x1000);

    let mut buf = [0_u32; 128];
    vhd.read_vectored(
        &OwnedRequestBuffers::linear(0, 512, true).buffer(&mem),
        1000,
    )
    .await
    .unwrap();
    mem.read_at(0, buf.as_mut_bytes()).unwrap();
    assert!(buf.iter().copied().eq(1000_u32 * 128..1001 * 128));
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for the blob disk backend.

mod http_server;

use crate::BlobDisk;
use crate::blob::file::FileBlob;
use crate::blob::http::HttpBlob;
use disk_backend::Disk;
use disk_backend::DiskError;
use disk_backend::DiskIo;
use disk_backend::UnmapBehavior;
use guestmem::GuestMemory;
use http_server::Behavior;
use http_server::REDIRECT_PATH;
use http_server::TestHttpServer;
use pal_async::async_test;
use scsi_buffers::OwnedRequestBuffers;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use vhd1_defs::VhdFooter;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

const SECTOR_SIZE: usize = 512;
const DISK_SIZE: u64 = 1024 * 1024;

/// A file whose length is exactly the disk size, so that the backing object's
/// bounds coincide with the disk's.
fn raw_file() -> std::fs::File {
    let file = tempfile::tempfile().unwrap();
    file.set_len(DISK_SIZE).unwrap();
    file
}

/// A fixed VHD1 image: `DISK_SIZE` bytes of data followed by a 512-byte footer,
/// so the blob is strictly larger than the disk it presents.
fn fixed_vhd1_file() -> std::fs::File {
    let file = raw_file();
    disk_vhd1::Vhd1Disk::make_fixed(&file).unwrap();
    file
}

fn read_all(mut file: std::fs::File) -> Vec<u8> {
    let mut buf = Vec::new();
    file.seek(SeekFrom::Start(0)).unwrap();
    file.read_to_end(&mut buf).unwrap();
    buf
}

#[async_test]
async fn sector_range_conformance() {
    let disk = Disk::new(BlobDisk::new(FileBlob::new(raw_file()).unwrap())).unwrap();
    storage_tests::sector_range::test_disk_sector_range_conformance(&disk).await;
}

#[async_test]
async fn sector_range_conformance_fixed_vhd1() {
    let disk = Disk::new(
        BlobDisk::new_fixed_vhd1(FileBlob::new(fixed_vhd1_file()).unwrap())
            .await
            .unwrap(),
    )
    .unwrap();
    storage_tests::sector_range::test_disk_sector_range_conformance(&disk).await;
}

/// Over HTTP, so that the `Blob` implementation under test is `HttpBlob` rather
/// than `FileBlob`. The two are not interchangeable: a defect in one says
/// nothing about the other.
#[async_test]
async fn sector_range_conformance_http() {
    let server = TestHttpServer::new(vec![0; DISK_SIZE as usize], Behavior::Correct);
    let disk = Disk::new(BlobDisk::new(HttpBlob::new(&server.url()).await.unwrap())).unwrap();
    storage_tests::sector_range::test_disk_sector_range_conformance(&disk).await;
}

#[async_test]
async fn sector_range_conformance_http_fixed_vhd1() {
    let server = TestHttpServer::new(read_all(fixed_vhd1_file()), Behavior::Correct);
    let disk = Disk::new(
        BlobDisk::new_fixed_vhd1(HttpBlob::new(&server.url()).await.unwrap())
            .await
            .unwrap(),
    )
    .unwrap();
    storage_tests::sector_range::test_disk_sector_range_conformance(&disk).await;
}

/// A blob larger than the disk it presents is the case where delegating the
/// range check to the backing object is not sufficient: a read one sector past
/// the end lands in the VHD footer and succeeds, returning data that is not
/// part of the disk at all.
#[async_test]
async fn read_past_end_does_not_return_footer() {
    let disk = Disk::new(
        BlobDisk::new_fixed_vhd1(FileBlob::new(fixed_vhd1_file()).unwrap())
            .await
            .unwrap(),
    )
    .unwrap();
    let mem = GuestMemory::allocate(SECTOR_SIZE);
    let r = disk
        .read_vectored(
            &OwnedRequestBuffers::linear(0, SECTOR_SIZE, true).buffer(&mem),
            disk.sector_count(),
        )
        .await;

    let mut buf = [0; SECTOR_SIZE];
    mem.read_at(0, &mut buf).unwrap();
    assert_ne!(&buf[..8], b"conectix", "read returned the VHD footer");
    assert!(matches!(r, Err(DiskError::IllegalBlock)), "{r:?}");
}

/// `BlobDisk` cannot tell a short read from a successful one by itself, so it
/// relies on the `Blob` contract requiring `UnexpectedEof` rather than partial
/// success. A misbehaving server must therefore surface as an error and never
/// as a read that quietly returns less, or the wrong, data.
///
/// These are responses a well-behaved server would not produce, which is why
/// they are worth testing: they are the cases the contract exists for.
#[async_test]
async fn misbehaving_server_never_reports_success() {
    let content = vec![0xab; DISK_SIZE as usize];
    for behavior in [
        Behavior::ShortBody,
        Behavior::IgnoreRange,
        Behavior::RangeNotSatisfiable,
        Behavior::CloseMidBody,
    ] {
        let server = TestHttpServer::new(content.clone(), behavior);
        let disk = Disk::new(BlobDisk::new(HttpBlob::new(&server.url()).await.unwrap())).unwrap();
        let mem = GuestMemory::allocate(SECTOR_SIZE);
        let r = disk
            .read_vectored(
                &OwnedRequestBuffers::linear(0, SECTOR_SIZE, true).buffer(&mem),
                0,
            )
            .await;

        match behavior {
            // The `Blob` documentation is specific about this one: a buffer
            // that is not completely filled must be reported as
            // `UnexpectedEof`, not as any kind of partial success. Assert the
            // documented error rather than merely that something went wrong,
            // since a short read succeeding is the failure mode that matters.
            Behavior::ShortBody => match r {
                Err(DiskError::Io(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => {}
                r => panic!("{behavior:?}: expected UnexpectedEof, got {r:?}"),
            },
            _ => assert!(r.is_err(), "{behavior:?}: reported success"),
        }
    }
}

const PATTERN_SECTOR_STRIDE: usize = 37;
const ERROR_BUFFER_SENTINEL: u8 = 0x7b;
const PAGE_GUARD_BYTE: u8 = 0xd3;
const PAGE_CROSSING_BUF_LEN: usize = 8192;
const PAGE_CROSSING_START: usize = 4090;
const PAGE_CROSSING_SECTORS: usize = 2;
const PAGE_CROSSING_START_SECTOR: usize = 3;
const REDIRECT_READ_SECTOR: usize = 2;
const INVALID_VHD_COOKIE: [u8; 8] = *b"badcooki";
const UNSUPPORTED_VHD_VERSION: u32 = 0x0002_0000;
const VHD_DISK_TYPE_DYNAMIC: u32 = 3;

fn vhd_file_with_mutated_footer(
    mutate: impl FnOnce(&mut VhdFooter),
    recompute_csum: bool,
) -> std::fs::File {
    let mut file = fixed_vhd1_file();
    let offset = DISK_SIZE;
    let mut raw = [0u8; VhdFooter::LEN as usize];
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.read_exact(&mut raw).unwrap();
    let mut footer = VhdFooter::read_from_bytes(&raw).unwrap();
    mutate(&mut footer);
    if recompute_csum {
        footer.checksum = footer.compute_checksum().into();
    }
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(footer.as_bytes()).unwrap();
    file
}

fn patterned_disk_content() -> Vec<u8> {
    (0..DISK_SIZE as usize)
        .map(|offset| ((offset / SECTOR_SIZE) * PATTERN_SECTOR_STRIDE + offset % SECTOR_SIZE) as u8)
        .collect()
}

// Test: Shrink a file after opening a disk and read a sector it still
//   advertises.
// Expected: The failure is an IO error, not a bounds error or partial guest
//   write.
#[async_test]
async fn shortened_backing_preserves_guest_buffer_on_error() {
    let file = raw_file();
    let blob = FileBlob::new(file.try_clone().unwrap()).unwrap();
    let disk = Disk::new(BlobDisk::new(blob)).unwrap();
    file.set_len(0).unwrap();
    let mem = GuestMemory::allocate(SECTOR_SIZE);
    mem.write_at(0, &[ERROR_BUFFER_SENTINEL; SECTOR_SIZE])
        .unwrap();
    let bufs = OwnedRequestBuffers::linear(0, SECTOR_SIZE, true);
    let err = disk.read_vectored(&bufs.buffer(&mem), 1).await.unwrap_err();
    assert!(matches!(
        err,
        DiskError::Io(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof
    ));
    let mut bytes = [0; SECTOR_SIZE];
    mem.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, [ERROR_BUFFER_SENTINEL; SECTOR_SIZE]);
}

// Test: Read distinct adjacent sectors over HTTP into a page-crossing guest
//   buffer.
// Expected: Exact requested bytes are transferred; neighboring guest bytes
//   stay intact.
#[async_test]
async fn positioned_read_crosses_guest_page_without_changing_neighbors() {
    const READ_LEN: usize = PAGE_CROSSING_SECTORS * SECTOR_SIZE;
    const SRC_START: usize = PAGE_CROSSING_START_SECTOR * SECTOR_SIZE;
    let content = patterned_disk_content();
    let server = TestHttpServer::new(content.clone(), Behavior::Correct);
    let disk = Disk::new(BlobDisk::new(HttpBlob::new(&server.url()).await.unwrap())).unwrap();
    let mem = GuestMemory::allocate(PAGE_CROSSING_BUF_LEN);
    mem.write_at(0, &[PAGE_GUARD_BYTE; PAGE_CROSSING_BUF_LEN])
        .unwrap();
    let bufs = OwnedRequestBuffers::new_unaligned(&[0, 1], PAGE_CROSSING_START, READ_LEN);
    disk.read_vectored(&bufs.buffer(&mem), PAGE_CROSSING_START_SECTOR as u64)
        .await
        .unwrap();
    let mut bytes = [0; PAGE_CROSSING_BUF_LEN];
    mem.read_at(0, &mut bytes).unwrap();
    assert_eq!(
        &bytes[..PAGE_CROSSING_START],
        &[PAGE_GUARD_BYTE; PAGE_CROSSING_START]
    );
    assert_eq!(
        &bytes[PAGE_CROSSING_START..PAGE_CROSSING_START + READ_LEN],
        &content[SRC_START..SRC_START + READ_LEN]
    );
    assert!(
        bytes[PAGE_CROSSING_START + READ_LEN..]
            .iter()
            .all(|&b| b == PAGE_GUARD_BYTE)
    );
}

// Test: Exercise read-only mutation paths and metadata accessors on BlobDisk.
// Expected: Write, sync, and unmap return ReadOnly; disk_type is "blob" and
//   unmap is Ignored.
#[async_test]
async fn read_only_mutations_fail_and_metadata_matches_blob_contract() {
    let blob_disk = BlobDisk::new(FileBlob::new(raw_file()).unwrap());
    assert_eq!(blob_disk.disk_type(), "blob");
    assert_eq!(blob_disk.unmap_behavior(), UnmapBehavior::Ignored);
    assert!(matches!(
        blob_disk.unmap(0, 1, false).await,
        Err(DiskError::ReadOnly)
    ));
    let disk = Disk::new(blob_disk).unwrap();
    let mem = GuestMemory::allocate(SECTOR_SIZE);
    let bufs = OwnedRequestBuffers::linear(0, SECTOR_SIZE, false);
    assert!(matches!(
        disk.write_vectored(&bufs.buffer(&mem), 0, false).await,
        Err(DiskError::ReadOnly)
    ));
    assert!(matches!(disk.sync_cache().await, Err(DiskError::ReadOnly)));
    assert_eq!(disk.unmap_behavior(), UnmapBehavior::Ignored);
}

// Test: Open fixed VHD1 blobs with undersized backing or invalid footers.
// Expected: Every invalid footer condition is rejected during
//   BlobDisk::new_fixed_vhd1.
#[async_test]
async fn fixed_vhd1_rejects_corrupted_or_invalid_footers() {
    let tiny = tempfile::tempfile().unwrap();
    tiny.set_len(VhdFooter::LEN - 1).unwrap();
    assert!(
        BlobDisk::new_fixed_vhd1(FileBlob::new(tiny).unwrap())
            .await
            .is_err()
    );
    let cases = [
        vhd_file_with_mutated_footer(|f| f.cookie = INVALID_VHD_COOKIE.into(), false),
        vhd_file_with_mutated_footer(|f| f.checksum = (!f.checksum.get()).into(), false),
        vhd_file_with_mutated_footer(
            |f| f.file_format_version = UNSUPPORTED_VHD_VERSION.into(),
            true,
        ),
        vhd_file_with_mutated_footer(|f| f.disk_type = VHD_DISK_TYPE_DYNAMIC.into(), true),
        vhd_file_with_mutated_footer(
            |f| f.current_size = (DISK_SIZE + SECTOR_SIZE as u64).into(),
            true,
        ),
        vhd_file_with_mutated_footer(|f| f.current_size = (DISK_SIZE - 1).into(), true),
    ];
    for file in cases {
        assert!(
            BlobDisk::new_fixed_vhd1(FileBlob::new(file).unwrap())
                .await
                .is_err()
        );
    }
}

// Test: Connect HttpBlob through an HTTP 302 redirect and read target bytes.
// Expected: Redirect is followed transparently and subsequent range reads
//   return target bytes.
#[async_test]
async fn http_blob_follows_redirect_and_reads_target() {
    const SRC_START: usize = REDIRECT_READ_SECTOR * SECTOR_SIZE;
    let content = patterned_disk_content();
    let server = TestHttpServer::new(content.clone(), Behavior::RedirectOnce);
    let blob = HttpBlob::new(&server.url_for(REDIRECT_PATH)).await.unwrap();
    let disk = Disk::new(BlobDisk::new(blob)).unwrap();
    let mem = GuestMemory::allocate(SECTOR_SIZE);
    let bufs = OwnedRequestBuffers::linear(0, SECTOR_SIZE, true);
    disk.read_vectored(&bufs.buffer(&mem), REDIRECT_READ_SECTOR as u64)
        .await
        .unwrap();
    let mut got = [0u8; SECTOR_SIZE];
    mem.read_at(0, &mut got).unwrap();
    assert_eq!(got, content[SRC_START..SRC_START + SECTOR_SIZE]);
}

// Test: Reject redirect loops (>5 hops), missing Location headers, and
//   non-200 HEAD responses.
// Expected: HttpBlob::new returns an error for each invalid HEAD/redirect
//   response.
#[async_test]
async fn http_blob_rejects_redirect_loops_missing_location_and_head_errors() {
    for (behavior, expected) in [
        (Behavior::RedirectLoop, "too many redirects"),
        (Behavior::MissingRedirectLocation, "missing redirect URL"),
        (Behavior::HeadNotFound, "404 Not Found"),
    ] {
        let server = TestHttpServer::new(vec![0; SECTOR_SIZE], behavior);
        let err = HttpBlob::new(&server.url_for(REDIRECT_PATH))
            .await
            .unwrap_err();
        assert!(err.to_string().contains(expected), "{behavior:?}: {err:#}");
    }
}

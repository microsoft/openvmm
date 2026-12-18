// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Disk resources, for use with [`vm_resource`].

#![forbid(unsafe_code)]

pub mod layer;

use mesh::Cell;
use mesh::MeshPayload;
use std::time::Duration;
use vm_resource::IntoResource;
use vm_resource::Resource;
use vm_resource::ResourceId;
use vm_resource::kind::DiskHandleKind;
use vm_resource::kind::DiskLayerHandleKind;

// Define config types here so that you don't have to pull in the individual
// crates just to describe the configuration.

/// File-backed disk handle.
#[derive(MeshPayload)]
pub struct FileDiskHandle(pub std::fs::File);

impl ResourceId<DiskHandleKind> for FileDiskHandle {
    const ID: &'static str = "file";
}

/// Block-device-backed disk handle (Linux).
///
/// Uses `io_uring` for async I/O.
#[derive(MeshPayload)]
pub struct BlockDeviceDiskHandle {
    /// The file handle for the block device or regular file.
    pub file: std::fs::File,
}

impl ResourceId<DiskHandleKind> for BlockDeviceDiskHandle {
    const ID: &'static str = "block";
}

/// Physical-disk-backed disk handle (Windows), such as `\\.\PhysicalDriveN`.
///
/// The handle must be opened for synchronous I/O. Size and sector geometry
/// are queried from the disk.
#[derive(MeshPayload)]
pub struct PhysicalDiskHandle(pub std::fs::File);

impl ResourceId<DiskHandleKind> for PhysicalDiskHandle {
    const ID: &'static str = "physical_disk";
}

/// Disk handle for a disk that emulates persistent reservation support.
#[derive(MeshPayload)]
pub struct DiskWithReservationsHandle(pub Resource<DiskHandleKind>);

impl ResourceId<DiskHandleKind> for DiskWithReservationsHandle {
    const ID: &'static str = "prwrap";
}

/// Disk handle for a delay disk.
#[derive(MeshPayload)]
pub struct DelayDiskHandle {
    /// The underlying disk resource.
    pub disk: Resource<DiskHandleKind>,
    /// The delay to add to each I/O operation.
    pub delay: Cell<Duration>,
}

impl ResourceId<DiskHandleKind> for DelayDiskHandle {
    const ID: &'static str = "delay";
}

/// Disk handle for a host-managed zoned disk emulator.
#[derive(MeshPayload)]
pub struct ZoneEmulationDiskHandle {
    /// The ordinary disk used to store guest data and emulated zone metadata.
    pub disk: Resource<DiskHandleKind>,
    /// Parameters controlling the emulated zoned media.
    pub parameters: ZoneEmulationParameters,
}

impl ResourceId<DiskHandleKind> for ZoneEmulationDiskHandle {
    const ID: &'static str = "zone_emu";
}

/// Parameters for a host-managed zoned block device emulator.
#[derive(Debug, Clone, MeshPayload)]
pub struct ZoneEmulationParameters {
    /// Zone size in bytes.
    pub zone_size_bytes: u64,
    /// Number of conventional zones at the beginning of the disk.
    pub conventional_zone_count: u32,
    /// Maximum number of sequential-write-required zones that may be open.
    pub max_open_zones: u32,
    /// Whether reads of unwritten blocks and reads across zone boundaries are supported.
    pub unrestricted_read: bool,
}

impl Default for ZoneEmulationParameters {
    fn default() -> Self {
        Self {
            zone_size_bytes: 256 * 1024 * 1024,
            conventional_zone_count: 1,
            max_open_zones: 32,
            unrestricted_read: true,
        }
    }
}

/// Disk handle for a fixed VHD1 disk.
#[derive(MeshPayload)]
pub struct FixedVhd1DiskHandle(pub std::fs::File);

impl ResourceId<DiskHandleKind> for FixedVhd1DiskHandle {
    const ID: &'static str = "fixed_vhd1";
}

/// Handle for a flat VMDK disk.
#[derive(MeshPayload)]
pub struct FlatVmdkDiskHandle {
    /// Open host files referenced by the descriptor.
    pub files: Vec<std::fs::File>,
    /// Ordered virtual-disk extents.
    pub extents: Vec<FlatVmdkExtent>,
}

impl ResourceId<DiskHandleKind> for FlatVmdkDiskHandle {
    const ID: &'static str = "vmdk_flat";
}

/// One flat VMDK extent.
#[derive(MeshPayload)]
pub struct FlatVmdkExtent {
    /// Index into [`FlatVmdkDiskHandle::files`].
    pub file_index: u32,
    /// Access mode declared by the descriptor.
    pub access: VmdkExtentAccess,
    /// Number of 512-byte sectors in this extent.
    pub sector_count: u64,
    /// First 512-byte sector read from the source file.
    pub source_start_sector: u64,
}

/// Access mode declared for a VMDK extent.
#[derive(MeshPayload)]
pub enum VmdkExtentAccess {
    /// The descriptor permits reads and writes.
    ReadWrite,
    /// The descriptor permits only reads.
    ReadOnly,
}

/// Disk configuration for a striped disk.
#[derive(MeshPayload)]
pub struct StripedDiskHandle {
    /// The underlying disks for the stripes.
    pub devices: Vec<Resource<DiskHandleKind>>,
    /// The size of each stripe.
    pub chunk_size_in_bytes: Option<u32>,
    /// The number of sectors to show for the disk.
    pub logic_sector_count: Option<u64>,
}

impl ResourceId<DiskHandleKind> for StripedDiskHandle {
    const ID: &'static str = "striped";
}

/// Configuration for a disk that is automatically formatted (if it is not
/// already formatted) while being resolved.
// DEVNOTE: this disk type supports a Azure-specific feature in Microsoft's
// closed-source OpenHCL. Due to the NTFS formatting library being used, the
// backing disk type and resolver are currently not able to be open-sourced.
//
// Unfortunately, this feature needs to "leak" into the open-source OpenVMM
// codebase, due to tight coupling in the code of Vtl2Settings.
#[derive(MeshPayload)]
pub struct AutoFormattedDiskHandle {
    /// The disk resource.
    pub disk: Resource<DiskHandleKind>,
    /// The GUID to check for.
    pub guid: [u8; 16],
}

impl ResourceId<DiskHandleKind> for AutoFormattedDiskHandle {
    const ID: &'static str = "ntfsfmt";
}

// blob

/// Handle for a read-only disk backed by a blob served over HTTP.
#[derive(MeshPayload)]
pub struct BlobDiskHandle {
    /// The URL to the disk.
    pub url: String,
    /// The format of the blob.
    pub format: BlobDiskFormat,
}

impl ResourceId<DiskHandleKind> for BlobDiskHandle {
    const ID: &'static str = "blob";
}

/// The format of a disk blob.
#[derive(MeshPayload)]
pub enum BlobDiskFormat {
    /// A flat blob, with no additional metadata.
    Flat,
    /// A fixed VHD1, with a VHD footer specifying disk metadata.
    FixedVhd1,
}

/// Handle for a disk that is backed by one or more layers.
#[derive(MeshPayload)]
pub struct LayeredDiskHandle {
    /// The layers that make up the disk. The first layer is the top-most layer.
    pub layers: Vec<DiskLayerDescription>,
}

impl LayeredDiskHandle {
    /// Create a new layered disk handle with a single layer.
    pub fn single_layer(layer: impl IntoResource<DiskLayerHandleKind>) -> Self {
        Self {
            layers: vec![layer.into_resource().into()],
        }
    }
}

impl ResourceId<DiskHandleKind> for LayeredDiskHandle {
    const ID: &'static str = "layered";
}

/// Description of a disk layer.
#[derive(MeshPayload)]
pub struct DiskLayerDescription {
    /// The layer resource.
    pub layer: Resource<DiskLayerHandleKind>,
    /// If true, reads that miss this layer are written back to this layer.
    pub read_cache: bool,
    /// If true, writes are written both to this layer and the next one.
    pub write_through: bool,
}

impl From<Resource<DiskLayerHandleKind>> for DiskLayerDescription {
    fn from(layer: Resource<DiskLayerHandleKind>) -> Self {
        Self {
            layer,
            read_cache: false,
            write_through: false,
        }
    }
}

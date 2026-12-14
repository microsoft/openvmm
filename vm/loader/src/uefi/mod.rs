// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! UEFI specific loader definitions and implementation.

pub mod config;
pub mod firmware_version;

cfg_select! {
    guest_arch = "aarch64" => {
        use aarch64 as arch;
    }
    guest_arch = "x86_64" => {
        use x86_64 as arch;
    }
}

pub use arch::CONFIG_BLOB_GPA_BASE;
pub use arch::IMAGE_SIZE;
pub use arch::image_layout;
pub use arch::load;

/// Where `load` places a UEFI image in guest memory and where it starts
/// executing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageLayout {
    /// The guest physical address the image is loaded at.
    pub base_gpa: u64,
    /// The offset of the entry point from `base_gpa`, or zero where the entry
    /// point is fixed (aarch64).
    pub entry_offset: u64,
}

/// Whether the guest is offered Hyper-V enlightenments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enlightenments {
    /// Hyper-V enlightenments are exposed to the guest.
    HyperV,
    /// No hypervisor enlightenments are exposed to the guest.
    Disabled,
}

/// How [`load`] treats a malformed or incompatible firmware version record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareVersionCheck {
    /// Reject the image.
    Enforce,
    /// Log a warning and load the image anyway.
    AllowIncompatible,
}

use thiserror::Error;
use uefi_specs::uefi::firmware_volume;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

// Constant defining the offset within the image where the SEC volume starts.
// TODO: Revisit this when we reorganize the firmware layout. One option
// would be to just put the SEC volume at the start of the image, so no need
// for this offset.
const SEC_FIRMWARE_VOLUME_OFFSET: u64 = 0x005E0000;

/// Expand a 3 byte sequence into little-endian integer.
fn expand_3byte_integer(size: [u8; 3]) -> u64 {
    ((size[2] as u64) << 16) + ((size[1] as u64) << 8) + size[0] as u64
}

const fn signature_16(v: &[u8; 2]) -> u16 {
    v[0] as u16 | (v[1] as u16) << 8
}

const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D; // MZ
const IMAGE_NT_SIGNATURE: u32 = 0x00004550; // PE00
const TE_IMAGE_HEADER_SIGNATURE: u16 = signature_16(b"VZ");

#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
struct ImageDosHeader {
    e_magic: u16,      // Magic number
    e_cblp: u16,       // Bytes on last page of file
    e_cp: u16,         // Pages in file
    e_crlc: u16,       // Relocations
    e_cparhdr: u16,    // Size of header in paragraphs
    e_minalloc: u16,   // Minimum extra paragraphs needed
    e_maxalloc: u16,   // Maximum extra paragraphs needed
    e_ss: u16,         // Initial (relative) SS value
    e_sp: u16,         // Initial SP value
    e_csum: u16,       // Checksum
    e_ip: u16,         // Initial IP value
    e_cs: u16,         // Initial (relative) CS value
    e_lfarlc: u16,     // File address of relocation table
    e_ovno: u16,       // Overlay number
    e_res: [u16; 4],   // Reserved words
    e_oemid: u16,      // OEM identifier (for e_oeminfo)
    e_oeminfo: u16,    // OEM information; e_oemid specific
    e_res2: [u16; 10], // Reserved words
    e_lfanew: i32,     // File address of new exe header
}

#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
struct TeImageHeader {
    signature: u16,
    machine: u16,
    number_of_sections: u8,
    subsystem: u8,
    stripped_size: u16,
    address_of_entry_point: u32,
    base_of_code: u32,
    image_base: u64,
    data_directory: [ImageDataDirectory; 2],
}

#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
struct ImageNtHeaders32 {
    signature: u32,
    file_header: ImageFileHeader,
    optional_header: ImageOptionalHeader32,
}

#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
struct ImageFileHeader {
    machine: u16,
    number_of_sections: u16,
    time_date_stamp: u32,
    pointer_to_symbol_table: u32,
    number_of_symbols: u32,
    size_of_optional_header: u16,
    characteristics: u16,
}

#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
struct ImageOptionalHeader32 {
    magic: u16,
    major_linker_version: u8,
    minor_linker_version: u8,
    size_of_code: u32,
    size_of_initialized_data: u32,
    size_of_uninitialized_data: u32,
    address_of_entry_point: u32,
    base_of_code: u32,
    base_of_data: u32,
    image_base: u32,
    section_alignment: u32,
    file_alignment: u32,
    major_operating_system_version: u16,
    minor_operating_system_version: u16,
    major_image_version: u16,
    minor_image_version: u16,
    major_subsystem_version: u16,
    minor_subsystem_version: u16,
    win32_version_value: u32,
    size_of_image: u32,
    size_of_headers: u32,
    check_sum: u32,
    subsystem: u16,
    dll_characteristics: u16,
    size_of_stack_reserve: u32,
    size_of_stack_commit: u32,
    size_of_heap_reserve: u32,
    size_of_heap_commit: u32,
    loader_flags: u32,
    number_of_rva_and_sizes: u32,
    data_directory: [ImageDataDirectory; 16],
}

#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
struct ImageDataDirectory {
    virtual_address: u32,
    size: u32,
}

fn pe_get_entry_point_offset(pe32_data: &[u8]) -> Option<u32> {
    let dos_header = ImageDosHeader::read_from_prefix(pe32_data).ok()?.0; // TODO: zerocopy: use-rest-of-range, option-to-error (https://github.com/microsoft/openvmm/issues/759)
    let nt_headers_offset = if dos_header.e_magic == IMAGE_DOS_SIGNATURE {
        // DOS image header is present, so read the PE header after the DOS image header.
        dos_header.e_lfanew as usize
    } else {
        // DOS image header is not present, so PE header is at the image base.
        0
    };

    let signature = u32::read_from_prefix(pe32_data.get(nt_headers_offset..)?)
        .ok()?
        .0; // TODO: zerocopy: use-rest-of-range, option-to-error (https://github.com/microsoft/openvmm/issues/759)

    // Calculate the entry point relative to the start of the image.
    // AddressOfEntryPoint is common for PE32 & PE32+
    if signature as u16 == TE_IMAGE_HEADER_SIGNATURE {
        let te = TeImageHeader::read_from_prefix(pe32_data.get(nt_headers_offset..)?)
            .ok()?
            .0; // TODO: zerocopy: use-rest-of-range, option-to-error (https://github.com/microsoft/openvmm/issues/759)
        te.address_of_entry_point
            .checked_add(size_of_val(&te) as u32)?
            .checked_sub(te.stripped_size as u32)
    } else if signature == IMAGE_NT_SIGNATURE {
        let pe = ImageNtHeaders32::read_from_prefix(pe32_data.get(nt_headers_offset..)?)
            .ok()?
            .0; // TODO: zerocopy: use-rest-of-range, option-to-error (https://github.com/microsoft/openvmm/issues/759)
        Some(pe.optional_header.address_of_entry_point)
    } else {
        None
    }
}

/// Get the SEC entry point offset from the firmware base, or `None` if the
/// image is malformed.
fn get_sec_entry_point_offset(image: &[u8]) -> Option<u64> {
    // Skip to SEC volume start.
    let mut image_offset = SEC_FIRMWARE_VOLUME_OFFSET;

    // Expect a firmware volume header for SEC volume.
    let fvh = firmware_volume::FirmwareVolumeHeader::read_from_prefix(
        image.get(image_offset as usize..)?,
    )
    .ok()?
    .0; // TODO: zerocopy: use-rest-of-range, option-to-error (https://github.com/microsoft/openvmm/issues/759)
    if fvh.signature != firmware_volume::FV_SIGNATURE {
        return None;
    }

    // Skip past firmware volume header to beginning of firmware volume.
    image_offset += fvh.header_length as u64;

    // Find the first SEC CORE file type.
    let mut sec_core_file_header = None;
    let mut volume_offset = 0;
    while volume_offset < fvh.fv_length {
        let new_volume_offset = (volume_offset + 7) & !7;
        if new_volume_offset > volume_offset {
            image_offset += new_volume_offset - volume_offset;
            volume_offset = new_volume_offset;
        }
        let fh =
            firmware_volume::FfsFileHeader::read_from_prefix(image.get(image_offset as usize..)?)
                .ok()?
                .0; // TODO: zerocopy: use-rest-of-range, option-to-error (https://github.com/microsoft/openvmm/issues/759)
        if fh.file_type == firmware_volume::FILETYPE_SECURITY_CORE {
            sec_core_file_header = Some(fh);
            break;
        }

        let file_size = expand_3byte_integer(fh.size);
        if file_size == 0 {
            return None;
        }
        image_offset += file_size;
        volume_offset += file_size;
    }

    // There should always be a Security Core file.
    let sec_core_file_header = sec_core_file_header?;
    let sec_core_file_size = expand_3byte_integer(sec_core_file_header.size);

    // Move past the firmware file header.
    image_offset += size_of::<firmware_volume::FfsFileHeader>() as u64;
    volume_offset += size_of::<firmware_volume::FfsFileHeader>() as u64;

    // Loop through the firmware file sections looking for PE section.
    let mut file_offset = volume_offset;
    while file_offset < sec_core_file_size {
        //
        // Section headers are 8 byte aligned with respect to the beginning of the file stream.
        //
        let new_file_offset = (file_offset + 3) & !3;
        if new_file_offset > file_offset {
            image_offset += new_file_offset - file_offset;
            file_offset += new_file_offset - file_offset;
        }

        let sh = firmware_volume::CommonSectionHeader::read_from_prefix(
            image.get(image_offset as usize..)?,
        )
        .ok()?
        .0; // TODO: zerocopy: use-rest-of-range, option-to-error (https://github.com/microsoft/openvmm/issues/759)
        if sh.section_type == firmware_volume::SECTION_PE32 {
            let pe_offset = pe_get_entry_point_offset(image.get(
                image_offset as usize + size_of::<firmware_volume::CommonSectionHeader>()..,
            )?)?;
            image_offset +=
                size_of::<firmware_volume::CommonSectionHeader>() as u64 + pe_offset as u64;
            return (image_offset < image.len() as u64).then_some(image_offset);
        }
        let section_size = expand_3byte_integer(sh.size);
        if section_size == 0 {
            return None;
        }
        image_offset += section_size;
        file_offset += section_size;
    }

    // The Security Core file has no PE section.
    None
}

const FIRMWARE_INTERFACE_MINIMUM_MAJOR: u16 = 1;
const FIRMWARE_INTERFACE_MAXIMUM_MAJOR: u16 = 2;
const FIRMWARE_INTERFACE_MINIMUM_MINOR: u16 = 0;

fn firmware_interface_is_compatible(major: u16, minor: u16) -> bool {
    (FIRMWARE_INTERFACE_MINIMUM_MAJOR..=FIRMWARE_INTERFACE_MAXIMUM_MAJOR).contains(&major)
        && minor
            .checked_sub(FIRMWARE_INTERFACE_MINIMUM_MINOR)
            .is_some()
}

/// Validates the image's firmware version record, located with `find` for the
/// image's architecture. A missing record only warns.
fn check_firmware_version(
    image: &[u8],
    find: fn(
        &[u8],
    )
        -> Result<Option<firmware_version::MsvmFirmwareVersion<'_>>, firmware_version::Error>,
    check: FirmwareVersionCheck,
) -> Result<(), Error> {
    let allow_incompatible = check == FirmwareVersionCheck::AllowIncompatible;
    let version = match find(image) {
        Ok(Some(version)) => version,
        Ok(None) => {
            tracing::warn!("UEFI firmware does not contain version information");
            return Ok(());
        }
        Err(error) if allow_incompatible => {
            tracing::warn!(
                error = &error as &dyn std::error::Error,
                "UEFI firmware version information is invalid; continuing because incompatible firmware is allowed"
            );
            return Ok(());
        }
        Err(error) => return Err(Error::FirmwareVersion(error)),
    };

    tracing::info!(
        release = version.base_version,
        interface = format_args!(
            "{}.{}",
            version.interface_version_major, version.interface_version_minor
        ),
        commit = format_args!(
            "{}{}",
            version.git_commit,
            if version.flags & uefi_specs::hyperv::firmware_version::FLAG_DIRTY != 0 {
                "-dirty"
            } else {
                ""
            },
        ),
        official = version.flags & uefi_specs::hyperv::firmware_version::FLAG_OFFICIAL != 0,
        "mu_msvm UEFI firmware version",
    );
    tracing::debug!(
        struct_version = version.struct_version,
        header_size = version.header_size,
        flags = version.flags,
        "UEFI firmware version record"
    );

    if !firmware_interface_is_compatible(
        version.interface_version_major,
        version.interface_version_minor,
    ) {
        if allow_incompatible {
            tracing::warn!(
                actual_interface = format_args!(
                    "{}.{}",
                    version.interface_version_major, version.interface_version_minor
                ),
                required_interface = format_args!(
                    "major {}..={}, minor {}+",
                    FIRMWARE_INTERFACE_MINIMUM_MAJOR,
                    FIRMWARE_INTERFACE_MAXIMUM_MAJOR,
                    FIRMWARE_INTERFACE_MINIMUM_MINOR
                ),
                "UEFI firmware interface is incompatible; continuing because incompatible firmware is allowed"
            );
        } else {
            return Err(Error::IncompatibleFirmwareVersion {
                actual_major: version.interface_version_major,
                actual_minor: version.interface_version_minor,
                minimum_major: FIRMWARE_INTERFACE_MINIMUM_MAJOR,
                maximum_major: FIRMWARE_INTERFACE_MAXIMUM_MAJOR,
                minimum_minor: FIRMWARE_INTERFACE_MINIMUM_MINOR,
            });
        }
    }
    Ok(())
}

/// Definitions shared by UEFI and the loader when loaded with parameters passed in IGVM format.
mod igvm {
    use zerocopy::FromBytes;

    use zerocopy::Immutable;
    use zerocopy::IntoBytes;
    use zerocopy::KnownLayout;

    /// The structure used to tell UEFI where the IGVM loaded parameters are.
    #[repr(C)]
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    pub struct UEFI_IGVM_PARAMETER_INFO {
        pub parameter_page_count: u32,
        pub cpuid_pages_offset: u32,
        pub vp_context_page_number: u64,
        pub loader_block_offset: u32,
        pub command_line_offset: u32,
        pub command_line_page_count: u32,
        pub memory_map_offset: u32,
        pub memory_map_page_count: u32,
        pub madt_offset: u32,
        pub madt_page_count: u32,
        pub srat_offset: u32,
        pub srat_page_count: u32,
        pub maximum_processor_count: u32,
        pub uefi_memory_map_offset: u32,
        pub uefi_memory_map_page_count: u32,
    }

    pub const UEFI_IGVM_LOADER_BLOCK_NUMBER_OF_PROCESSORS_FIELD_OFFSET: usize = 0;
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("Firmware size invalid")]
    InvalidImageSize,
    #[error("Unable to find SEC volume entry point")]
    NoSecEntryPoint,
    #[error("Invalid shared gpa boundary")]
    InvalidSharedGpaBoundary,
    #[error("Invalid config type")]
    InvalidConfigType(String),
    #[error("Importer error")]
    Importer(#[source] anyhow::Error),
    #[error("PageTableBuilder: {0}")]
    PageTableBuilder(#[from] page_table::Error),
    #[error("invalid UEFI firmware version information")]
    FirmwareVersion(#[source] firmware_version::Error),
    #[error(
        "incompatible UEFI firmware interface version {actual_major}.{actual_minor}; expected major {minimum_major} through {maximum_major}, minor {minimum_minor} or newer"
    )]
    IncompatibleFirmwareVersion {
        actual_major: u16,
        actual_minor: u16,
        minimum_major: u16,
        maximum_major: u16,
        minimum_minor: u16,
    },
}

#[derive(Debug)]
pub enum ConfigType {
    ConfigBlob(config::Blob),
    Igvm,
    None,
}

#[derive(Debug)]
pub struct LoadInfo {
    /// The GPA the firmware was loaded at.
    pub firmware_base: u64,
    /// The size of the firmware image loaded, in bytes.
    pub firmware_size: u64,
    /// The total size used by the loader starting at the firmware_base,
    /// including the firmware image and misc data, in bytes.
    pub total_size: u64,
}

pub mod x86_64 {
    use super::ConfigType;
    use super::Enlightenments;
    use super::Error;
    use super::FirmwareVersionCheck;
    use super::LoadInfo;
    use crate::common::DEFAULT_GDT_SIZE;
    use crate::common::import_default_gdt;
    use crate::cpuid::HV_PSP_CPUID_PAGE;
    use crate::importer::BootPageAcceptance;
    use crate::importer::IgvmParameterType;
    use crate::importer::ImageLoad;
    use crate::importer::IsolationType;
    use crate::importer::StartupMemoryType;
    use crate::importer::X86Register;
    use crate::uefi::SEC_FIRMWARE_VOLUME_OFFSET;
    use crate::uefi::firmware_version::find_in_x86_64_image;
    use crate::uefi::get_sec_entry_point_offset;
    use hvdef::HV_PAGE_SIZE;
    use page_table::IdentityMapSize;
    use page_table::x64::IdentityMapBuilder;
    use page_table::x64::PAGE_TABLE_MAX_BYTES;
    use page_table::x64::PAGE_TABLE_MAX_COUNT;
    use page_table::x64::PageTable;
    use page_table::x64::align_up_to_page_size;
    use zerocopy::FromZeros;
    use zerocopy::IntoBytes;

    pub const IMAGE_SIZE: u64 = 0x00600000; // 6 MB. See MsvmPkg\MsvmPkgX64.fdf
    const IMAGE_GPA_BASE: u64 = 0x100000; // 1MB
    const PAGE_TABLE_GPA_BASE: u64 = IMAGE_GPA_BASE + IMAGE_SIZE; // 7MB - 0x700000
    const PAGE_TABLE_SIZE: u64 = HV_PAGE_SIZE * 6;
    const GDT_GPA_BASE: u64 = PAGE_TABLE_GPA_BASE + PAGE_TABLE_SIZE; // 0x707000
    const MISC_PAGES_GPA_BASE: u64 = GDT_GPA_BASE + DEFAULT_GDT_SIZE; // 0x707000
    const MISC_PAGES_SIZE: u64 = HV_PAGE_SIZE * 2;
    pub const CONFIG_BLOB_GPA_BASE: u64 = MISC_PAGES_GPA_BASE + MISC_PAGES_SIZE; // 0x709000

    /// Returns where [`load`] places `image` and its entry point.
    pub fn image_layout(image: &[u8]) -> Result<super::ImageLayout, Error> {
        if image.len() != IMAGE_SIZE as usize {
            return Err(Error::InvalidImageSize);
        }
        super::check_firmware_version(image, find_in_x86_64_image, FirmwareVersionCheck::Enforce)?;
        let entry_offset = get_sec_entry_point_offset(image).ok_or(Error::NoSecEntryPoint)?;
        Ok(super::ImageLayout {
            base_gpa: IMAGE_GPA_BASE,
            entry_offset,
        })
    }

    /// Load a UEFI image with the provided config type.
    ///
    /// Hyper-V enlightenments do not affect the X64 SEC register handoff.
    /// Unenlightened firmware requires the corresponding configuration flags
    /// and timer information in the configuration blob.
    pub fn load(
        importer: &mut dyn ImageLoad<X86Register>,
        image: &[u8],
        config: ConfigType,
        _enlightenments: Enlightenments,
        version_check: FirmwareVersionCheck,
    ) -> Result<LoadInfo, Error> {
        if image.len() != IMAGE_SIZE as usize {
            return Err(Error::InvalidImageSize);
        }

        super::check_firmware_version(image, find_in_x86_64_image, version_check)?;

        let sec_entry_point = get_sec_entry_point_offset(image).ok_or(Error::NoSecEntryPoint)?;

        let isolation = importer.isolation_config();

        // Build the page tables. This depends on if we have a paravisor present or not:
        //      - If this is an SNP VM with no paravisor, then build a set of page tables
        //        to map the bottom 4GB of memory with shared visibility.
        //      - Otherwise, build the standard UEFI page tables. Bottom 4GB of address space,
        //        identity mapped with 2 MB pages.
        let mut page_table_work_buffer: Vec<PageTable> =
            vec![PageTable::new_zeroed(); PAGE_TABLE_MAX_COUNT];
        let mut page_tables: Vec<u8> = vec![0; PAGE_TABLE_MAX_BYTES];
        let page_table_builder = IdentityMapBuilder::new(
            PAGE_TABLE_GPA_BASE,
            IdentityMapSize::Size4Gb,
            page_table_work_buffer.as_mut_slice(),
            page_tables.as_mut_slice(),
        )?;
        let mut shared_vis_page_table_work_buffer: Vec<PageTable> = Vec::new();
        let mut shared_vis_page_tables: Vec<u8> = Vec::new();
        let (page_tables, shared_vis_page_tables) =
            if isolation.isolation_type == IsolationType::Snp && !isolation.paravisor_present {
                if let ConfigType::ConfigBlob(_) = config {
                    return Err(Error::InvalidConfigType(
                        "Enlightened UEFI must use IGVM parameters".into(),
                    ));
                }

                let shared_vis_page_table_gpa = CONFIG_BLOB_GPA_BASE + HV_PAGE_SIZE;
                let shared_gpa_boundary_bits = isolation
                    .shared_gpa_boundary_bits
                    .ok_or(Error::InvalidSharedGpaBoundary)?;
                let shared_gpa_boundary = 1 << shared_gpa_boundary_bits;

                shared_vis_page_table_work_buffer
                    .resize(PAGE_TABLE_MAX_COUNT, PageTable::new_zeroed());
                shared_vis_page_tables.resize(PAGE_TABLE_MAX_BYTES, 0);
                let shared_vis_builder = IdentityMapBuilder::new(
                    shared_vis_page_table_gpa,
                    IdentityMapSize::Size4Gb,
                    shared_vis_page_table_work_buffer.as_mut_slice(),
                    shared_vis_page_tables.as_mut_slice(),
                )?
                .with_address_bias(shared_gpa_boundary);

                // The extra page tables are placed after the first config blob
                // page.  They will be accounted for when the IGVM parameters are
                // built.
                let shared_vis_page_tables = shared_vis_builder.build();

                let page_tables = page_table_builder
                    .with_pml4e_link((shared_vis_page_table_gpa, shared_gpa_boundary))
                    .build();

                (page_tables, Some(shared_vis_page_tables))
            } else {
                let page_tables = page_table_builder.build();
                (page_tables, None)
            };

        // Size must match expected compiled constant
        assert_eq!(page_tables.len(), PAGE_TABLE_SIZE as usize);

        // Import image, page tables, GDT entries.
        let image_page_count = image.len() as u64 / HV_PAGE_SIZE;
        importer
            .import_pages(
                IMAGE_GPA_BASE / HV_PAGE_SIZE,
                image_page_count,
                "uefi-image",
                BootPageAcceptance::Exclusive,
                image,
            )
            .map_err(Error::Importer)?;

        let mut total_page_count = IMAGE_GPA_BASE / HV_PAGE_SIZE + image_page_count;

        importer
            .import_pages(
                PAGE_TABLE_GPA_BASE / HV_PAGE_SIZE,
                PAGE_TABLE_SIZE / HV_PAGE_SIZE,
                "uefi-page-tables",
                BootPageAcceptance::Exclusive,
                page_tables,
            )
            .map_err(Error::Importer)?;

        total_page_count += PAGE_TABLE_SIZE / HV_PAGE_SIZE;

        // The default GDT is used with a page count of one.
        assert_eq!(DEFAULT_GDT_SIZE, HV_PAGE_SIZE);
        import_default_gdt(importer, GDT_GPA_BASE / HV_PAGE_SIZE).map_err(Error::Importer)?;
        total_page_count += DEFAULT_GDT_SIZE / HV_PAGE_SIZE;

        // Reserve free pages. Currently these are only used by UEFI PEI for making hypercalls.
        importer
            .import_pages(
                MISC_PAGES_GPA_BASE / HV_PAGE_SIZE,
                MISC_PAGES_SIZE / HV_PAGE_SIZE,
                "uefi-misc-pages",
                BootPageAcceptance::Exclusive,
                &[],
            )
            .map_err(Error::Importer)?;

        total_page_count += MISC_PAGES_SIZE / HV_PAGE_SIZE;

        // Import the config blobg, if set. Some callers may not load UEFI
        // configuration at this time, such as if running with a paravisor.
        match config {
            ConfigType::Igvm => {
                total_page_count += set_igvm_parameters(
                    importer,
                    CONFIG_BLOB_GPA_BASE / HV_PAGE_SIZE,
                    match isolation.isolation_type {
                        IsolationType::Snp => shared_vis_page_tables
                            .as_ref()
                            .expect("should be shared vis page tables"),
                        _ => &[],
                    },
                )?
            }
            ConfigType::ConfigBlob(config) => {
                let data = config.complete();
                assert!(!data.is_empty());
                let config_blob_page_count = (data.len() as u64).div_ceil(HV_PAGE_SIZE);
                importer
                    .import_pages(
                        CONFIG_BLOB_GPA_BASE / HV_PAGE_SIZE,
                        config_blob_page_count,
                        "uefi-config-blob",
                        BootPageAcceptance::Exclusive,
                        &data,
                    )
                    .map_err(Error::Importer)?;

                total_page_count += config_blob_page_count;
            }
            ConfigType::None => {}
        }

        // UEFI expects that the memory from GPA 0 up until the end of the config
        // blob is present, at a minimum. Note that ImageGpaBase is not 0.
        importer
            .verify_startup_memory_available(0, total_page_count, StartupMemoryType::Ram)
            .map_err(Error::Importer)?;

        let mut import_reg = |register| {
            importer
                .import_vp_register(register)
                .map_err(Error::Importer)
        };

        // Set CR0
        import_reg(X86Register::Cr0(
            x86defs::Cr0::new()
                .with_pg(true)
                .with_ne(true)
                .with_mp(true)
                .with_pe(true)
                .into_bits(),
        ))?;

        // Set CR3 to point to page table which starts right after the image.
        import_reg(X86Register::Cr3(PAGE_TABLE_GPA_BASE))?;

        // Set CR4
        import_reg(X86Register::Cr4(
            x86defs::Cr4::new()
                .with_pae(true)
                .with_mce(true)
                .with_fxsr(true)
                .with_xmmexcpt(true)
                .into_bits(),
        ))?;

        // Set EFER to LME, LMA, and NXE for 64 bit mode.
        import_reg(X86Register::Efer(
            x86defs::Efer::new()
                .with_lma(true)
                .with_lme(true)
                .with_nxe(true)
                .into_bits(),
        ))?;

        // Set PAT
        import_reg(X86Register::Pat(x86defs::X86X_MSR_DEFAULT_PAT))?;

        // Set register state to values SEC entry point expects.
        // RBP - start of BFV (sec FV)
        import_reg(X86Register::Rbp(
            IMAGE_GPA_BASE + SEC_FIRMWARE_VOLUME_OFFSET,
        ))?;

        // Set RIP to SEC entry point.
        import_reg(X86Register::Rip(IMAGE_GPA_BASE + sec_entry_point))?;

        // Set R8-R11 to the hypervisor isolation CPUID leaf values.
        let isolation_cpuid = isolation.get_cpuid();

        import_reg(X86Register::R8(isolation_cpuid.eax as u64))?;
        import_reg(X86Register::R9(isolation_cpuid.ebx as u64))?;
        import_reg(X86Register::R10(isolation_cpuid.ecx as u64))?;
        import_reg(X86Register::R11(isolation_cpuid.edx as u64))?;

        // Enable MTRRs, default MTRR is uncached, and set lowest 640KB as WB
        import_reg(X86Register::MtrrDefType(0xc00))?;
        import_reg(X86Register::MtrrFix64k00000(0x0606060606060606))?;
        import_reg(X86Register::MtrrFix16k80000(0x0606060606060606))?;

        Ok(LoadInfo {
            firmware_base: IMAGE_GPA_BASE,
            firmware_size: image.len() as u64,
            total_size: total_page_count * HV_PAGE_SIZE,
        })
    }

    /// A simple page allocator that supports allocating pages counting up from a base page.
    struct PageAllocator {
        base: u32,
        total_count: u32,
    }

    impl PageAllocator {
        /// Create a `PageAllocator` starting at the given page `base`.
        fn new(base: u32) -> PageAllocator {
            PageAllocator {
                base,
                total_count: 0,
            }
        }

        /// Allocate `count` number of pages. Returns the base page number for the allocation.
        fn allocate(&mut self, count: u32) -> u32 {
            let allocation = self.base + self.total_count;
            self.total_count += count;

            allocation
        }

        /// Get the total number of pages allocated.
        fn total(&self) -> u32 {
            self.total_count
        }
    }

    /// Construct the UEFI parameter information in IGVM format. `config_area_base_page` specifies the GPA page number
    /// at the start of the config region. The number of pages used in the config region is returned.
    fn set_igvm_parameters(
        importer: &mut dyn ImageLoad<X86Register>,
        config_area_base_page: u64,
        shared_visibility_page_tables: &[u8],
    ) -> Result<u64, Error> {
        let mut parameter_info = super::igvm::UEFI_IGVM_PARAMETER_INFO::new_zeroed();

        // IGVM UEFI_IGVM_PARAMETER_INFO page offsets are relative to 1, as the first page is taken by the
        // UEFI_IGVM_PARAMETER_INFO structure. Allocate a page for the UEFI_IGVM_PARAMETER_INFO structure.
        let mut allocator = PageAllocator::new(0);
        allocator.allocate(1);

        // Set up the parameter info structure with offsets to each of the
        // additional parameters. Each table allocates a constant number of
        // pages.
        let table_page_count = 20;

        // The first structure is the loader block, which happens after the parameter info structure and shared
        // visibility page tables.
        let page_table_page_count =
            align_up_to_page_size(shared_visibility_page_tables.len() as u64) / HV_PAGE_SIZE;
        let page_table_offset = allocator.allocate(page_table_page_count as u32);
        parameter_info.loader_block_offset = allocator.allocate(1);

        let command_line_page_count = 1;
        parameter_info.command_line_offset = allocator.allocate(command_line_page_count);
        parameter_info.command_line_page_count = command_line_page_count;

        parameter_info.memory_map_offset = allocator.allocate(table_page_count);
        parameter_info.memory_map_page_count = table_page_count;

        parameter_info.madt_offset = allocator.allocate(table_page_count);
        parameter_info.madt_page_count = table_page_count;

        parameter_info.srat_offset = allocator.allocate(table_page_count);
        parameter_info.srat_page_count = table_page_count;

        // Reserve additional pre-accepted pages for UEFI to use to reconstruct
        // portions of the config blob.
        parameter_info.uefi_memory_map_offset = allocator.allocate(table_page_count);
        parameter_info.uefi_memory_map_page_count = table_page_count;

        // If this is an SNP image with no paravisor, then reserve additional pages as required.
        let isolation = importer.isolation_config();
        if isolation.isolation_type == IsolationType::Snp {
            // NOTE: Currently UEFI expects this parameter load style to have no paravisor. Disallow that here.
            if isolation.paravisor_present {
                return Err(Error::InvalidConfigType(
                    "IGVM ConfigType specified but paravisor is present.".into(),
                ));
            }

            // Supply the address of the parameter info block so it can be used
            // before PEI parses the config information.
            importer
                .import_vp_register(X86Register::R12(config_area_base_page * HV_PAGE_SIZE))
                .map_err(Error::Importer)?;

            // Reserve two pages to hold CPUID information. The first CPUID page
            // contains initialized data to query CPUID leaves. The second page
            // contains no data, as it will be populated by the host when the
            // image is loaded.
            parameter_info.cpuid_pages_offset = allocator.allocate(2);

            let cpuid_page = create_snp_cpuid_page();

            importer
                .import_pages(
                    config_area_base_page + parameter_info.cpuid_pages_offset as u64,
                    1,
                    "uefi-cpuid-page",
                    BootPageAcceptance::CpuidPage,
                    cpuid_page.as_bytes(),
                )
                .map_err(Error::Importer)?;

            importer
                .import_pages(
                    config_area_base_page + parameter_info.cpuid_pages_offset as u64 + 1,
                    1,
                    "uefi-cpuid-extended-page",
                    BootPageAcceptance::CpuidExtendedStatePage,
                    &[],
                )
                .map_err(Error::Importer)?;

            // Reserve a page to use to hold the VMSA.  This must be reported to
            // UEFI so that the page can be marked as a permanent firmware
            // allocation.
            //
            // Note that this page must not be counted within the size of the
            // config block, since it has different memory protection properties.
            // The first page following the config block is chosen for the
            // allocation.
            let vp_context_page_number = config_area_base_page + allocator.total() as u64;
            importer
                .set_vp_context_page(vp_context_page_number)
                .map_err(Error::Importer)?;

            parameter_info.vp_context_page_number = vp_context_page_number;
        } else {
            // If this is not an SNP image, then the VP context page does not
            // need to be reported to UEFI. Put in the TDX reset page value for
            // consistency with old code; this probably is unnecessary (or the
            // UEFI firmware should just be improved to not need this).
            parameter_info.vp_context_page_number = 0xfffff;
        }

        // Encode the total amount of pages used by all parameters.
        parameter_info.parameter_page_count = allocator.total();

        importer
            .import_pages(
                config_area_base_page,
                1,
                "uefi-config-base-page",
                BootPageAcceptance::Exclusive,
                parameter_info.as_bytes(),
            )
            .map_err(Error::Importer)?;

        importer
            .import_pages(
                config_area_base_page + parameter_info.uefi_memory_map_offset as u64,
                parameter_info.uefi_memory_map_page_count as u64,
                "uefi-memory-map-scratch",
                BootPageAcceptance::ExclusiveUnmeasured,
                &[],
            )
            .map_err(Error::Importer)?;

        let loader_block = importer
            .create_parameter_area(
                config_area_base_page + parameter_info.loader_block_offset as u64,
                1,
                "uefi-loader-block",
            )
            .map_err(Error::Importer)?;
        importer
            .import_parameter(
                loader_block,
                super::igvm::UEFI_IGVM_LOADER_BLOCK_NUMBER_OF_PROCESSORS_FIELD_OFFSET as u32,
                IgvmParameterType::VpCount,
            )
            .map_err(Error::Importer)?;

        let command_line = importer
            .create_parameter_area(
                config_area_base_page + parameter_info.command_line_offset as u64,
                parameter_info.command_line_page_count,
                "uefi-command-line",
            )
            .map_err(Error::Importer)?;
        importer
            .import_parameter(command_line, 0, IgvmParameterType::CommandLine)
            .map_err(Error::Importer)?;

        let memory_map = importer
            .create_parameter_area(
                config_area_base_page + parameter_info.memory_map_offset as u64,
                parameter_info.memory_map_page_count,
                "uefi-memory-map",
            )
            .map_err(Error::Importer)?;
        importer
            .import_parameter(memory_map, 0, IgvmParameterType::MemoryMap)
            .map_err(Error::Importer)?;

        let madt = importer
            .create_parameter_area(
                config_area_base_page + parameter_info.madt_offset as u64,
                parameter_info.madt_page_count,
                "uefi-madt",
            )
            .map_err(Error::Importer)?;
        importer
            .import_parameter(madt, 0, IgvmParameterType::Madt)
            .map_err(Error::Importer)?;

        let srat = importer
            .create_parameter_area(
                config_area_base_page + parameter_info.srat_offset as u64,
                parameter_info.srat_page_count,
                "uefi-srat",
            )
            .map_err(Error::Importer)?;
        importer
            .import_parameter(srat, 0, IgvmParameterType::Srat)
            .map_err(Error::Importer)?;

        if page_table_page_count != 0 {
            importer
                .import_pages(
                    config_area_base_page + page_table_offset as u64,
                    page_table_page_count,
                    "uefi-igvm-page-tables",
                    BootPageAcceptance::Exclusive,
                    shared_visibility_page_tables,
                )
                .map_err(Error::Importer)?;
        }

        Ok(allocator.total() as u64)
    }

    /// Create a hypervisor SNP CPUID page with the default values.
    fn create_snp_cpuid_page() -> HV_PSP_CPUID_PAGE {
        let mut cpuid_page = HV_PSP_CPUID_PAGE::new_zeroed();

        for (i, required_leaf) in crate::cpuid::SNP_REQUIRED_CPUID_LEAF_LIST_UEFI
            .iter()
            .enumerate()
        {
            cpuid_page.cpuid_leaf_info[i].eax_in = required_leaf.eax;
            cpuid_page.cpuid_leaf_info[i].ecx_in = required_leaf.ecx;
            cpuid_page.count += 1;
        }

        cpuid_page
    }
}

pub mod aarch64 {
    use super::ConfigType;
    use super::Enlightenments;
    use super::Error;
    use super::FirmwareVersionCheck;
    use super::LoadInfo;
    use super::firmware_version::find_in_aarch64_image;
    use crate::importer::Aarch64Register;
    use crate::importer::BootPageAcceptance;
    use crate::importer::ImageLoad;
    use aarch64defs::Cpsr64;
    use aarch64defs::Pte;
    use aarch64defs::SctlrEl1;
    use aarch64defs::TranslationControlEl1;
    use aarch64defs::TranslationGranule0;
    use hvdef::HV_PAGE_SIZE;

    use zerocopy::IntoBytes;

    pub const IMAGE_SIZE: u64 = 0x800000;
    pub const CONFIG_BLOB_GPA_BASE: u64 = 0x824000;

    /// Returns where [`load`] places `image` and its entry point.
    pub fn image_layout(image: &[u8]) -> Result<super::ImageLayout, Error> {
        if image.len() != IMAGE_SIZE as usize {
            return Err(Error::InvalidImageSize);
        }
        super::check_firmware_version(image, find_in_aarch64_image, FirmwareVersionCheck::Enforce)?;
        Ok(super::ImageLayout {
            base_gpa: 0,
            // TODO: report the 0x1000 entry offset once OpenHCL accepts a non-zero offset on aarch64.
            entry_offset: 0,
        })
    }

    /// Load a UEFI image with the provided config type.
    ///
    /// `enlightenments` selects the SEC platform type passed to the firmware in
    /// `x2`: Hyper-V when enlightenments are exposed, or generic when they are
    /// not.
    pub fn load(
        importer: &mut dyn ImageLoad<Aarch64Register>,
        image: &[u8],
        config: ConfigType,
        enlightenments: Enlightenments,
        version_check: FirmwareVersionCheck,
    ) -> Result<LoadInfo, Error> {
        if image.len() != IMAGE_SIZE as usize {
            return Err(Error::InvalidImageSize);
        }

        super::check_firmware_version(image, find_in_aarch64_image, version_check)?;

        const BYTES_2MB: u64 = 0x200000;

        let image_size = (image.len() as u64 + BYTES_2MB - 1) & !(BYTES_2MB - 1);
        importer
            .import_pages(
                0,
                image_size / HV_PAGE_SIZE,
                "uefi-image",
                BootPageAcceptance::Exclusive,
                image,
            )
            .map_err(Error::Importer)?;

        // The stack.
        let stack_offset = image_size;
        let stack_size = 32 * HV_PAGE_SIZE;
        let stack_end = stack_offset + stack_size;
        importer
            .import_pages(
                stack_offset / HV_PAGE_SIZE,
                stack_size / HV_PAGE_SIZE,
                "uefi-stack",
                BootPageAcceptance::Exclusive,
                &[],
            )
            .map_err(Error::Importer)?;

        // The page tables.
        let page_table_offset = stack_end;
        let page_tables = page_tables(page_table_offset, 1 << 30 /* TODO */);
        importer
            .import_pages(
                page_table_offset / HV_PAGE_SIZE,
                page_tables.as_bytes().len() as u64 / HV_PAGE_SIZE,
                "uefi-page-tables",
                BootPageAcceptance::Exclusive,
                page_tables.as_bytes(),
            )
            .map_err(Error::Importer)?;

        let blob_offset = CONFIG_BLOB_GPA_BASE;

        // The config blob.
        let blob_size = match config {
            ConfigType::ConfigBlob(blob) => {
                let blob = blob.complete();
                let blob_size = (blob.len() as u64 + HV_PAGE_SIZE - 1) & !(HV_PAGE_SIZE - 1);
                importer
                    .import_pages(
                        blob_offset / HV_PAGE_SIZE,
                        blob_size / HV_PAGE_SIZE,
                        "uefi-config-blob",
                        BootPageAcceptance::Exclusive,
                        &blob,
                    )
                    .map_err(Error::Importer)?;

                blob_size
            }
            ConfigType::None => 0,
            ConfigType::Igvm => {
                return Err(Error::InvalidConfigType("igvm not supported".to_owned()));
            }
        };

        let total_size = blob_offset + blob_size;

        let mut import_reg = |reg| importer.import_vp_register(reg).map_err(Error::Importer);

        import_reg(Aarch64Register::Cpsr(
            Cpsr64::new().with_sp(true).with_el(1).into(),
        ))?;
        import_reg(Aarch64Register::X0(0x1000))?;
        import_reg(Aarch64Register::Pc(0x1000))?;
        import_reg(Aarch64Register::X1(stack_end))?;
        let platform_type = match enlightenments {
            Enlightenments::HyperV => loader_defs::uefi::SecPlatformType::HYPERV,
            Enlightenments::Disabled => loader_defs::uefi::SecPlatformType::GENERIC,
        };
        import_reg(Aarch64Register::X2(platform_type.0))?;

        import_reg(Aarch64Register::Ttbr0El1(page_table_offset))?;

        // Memory attribute indirection register.
        const ARM64_MAIR_CACHE_WBWA: u64 = 0xff;
        const ARM64_MAIR_CACHE_NC: u64 = 0x00;
        const ARM64_MAIR_CACHE_WTNA: u64 = 0xaa;
        const ARM64_MAIR_CACHE_WC: u64 = 0x44;

        import_reg(Aarch64Register::MairEl1(
            ARM64_MAIR_CACHE_WBWA
                | (ARM64_MAIR_CACHE_NC << 8)
                | (ARM64_MAIR_CACHE_WTNA << 16)
                | (ARM64_MAIR_CACHE_WC << 24)
                | (ARM64_MAIR_CACHE_WBWA << 32)
                | (ARM64_MAIR_CACHE_NC << 40)
                | (ARM64_MAIR_CACHE_WTNA << 48)
                | (ARM64_MAIR_CACHE_WC << 56),
        ))?;

        // System control register.
        import_reg(Aarch64Register::SctlrEl1(
            SctlrEl1::new()
                .with_m(true)
                .with_c(true)
                .with_i(true)
                // Reserved flags, must be set
                .with_eos(true)
                .with_tscxt(true)
                .with_eis(true)
                .with_span(true)
                .with_n_tlsmd(true)
                .with_lsmaoe(true)
                .into(),
        ))?;

        // Translation control register.
        import_reg(Aarch64Register::TcrEl1(
            TranslationControlEl1::new()
                .with_t0sz(16)
                .with_irgn0(1)
                .with_orgn0(1)
                .with_sh0(3)
                .with_tg0(TranslationGranule0::TG_4KB)
                .with_t1sz(16)
                .with_epd1(1)
                .into(),
        ))?;

        Ok(LoadInfo {
            firmware_base: 0,
            firmware_size: image.len() as u64,
            total_size,
        })
    }

    const MAIR_INDEX_WB: u64 = 0;
    const MAIR_INDEX_UC: u64 = 1;
    const SHAREABILITY_INNER: u64 = 3;

    fn large_leaf_entry(normal: bool, address: u64) -> u64 {
        Pte::new()
            .with_valid(true)
            .with_access_flag(true)
            .with_shareability(SHAREABILITY_INNER)
            .with_user_no_execute(true)
            .with_attribute_index(if normal { MAIR_INDEX_WB } else { MAIR_INDEX_UC })
            .with_pfn(address >> 12)
            .into()
    }

    fn non_leaf_entry(address: u64) -> u64 {
        Pte::new()
            .with_valid(true)
            .with_not_large_page(true)
            .with_pfn(address >> 12)
            .into()
    }

    fn leaf_entry(normal: bool, address: u64) -> u64 {
        Pte::from(large_leaf_entry(normal, address))
            .with_not_large_page(true)
            .into()
    }

    fn table_index(va: u64, level: u32) -> usize {
        let index = va >> (9 * (3 - level) + 12);
        let index = index & ((1 << 9) - 1);
        index as usize
    }

    fn page_tables(address: u64, end_of_ram: u64) -> Vec<[u64; 512]> {
        const PT_SIZE: u64 = 4096;
        const VA_4GB: u64 = 1 << 32;
        const VA_1GB: u64 = 1 << 30;
        const VA_2MB: u64 = 2 << 20;
        const VA_4KB: u64 = 4 << 10;

        let mut buffer = vec![[0u64; PT_SIZE as usize / 8]; 4];
        let [level0, level1, level2, level3] = buffer.as_mut_slice() else {
            unreachable!()
        };

        // Allocate temporary buffer to hold page tables. We need 4 page tables:
        // - PML4 table (level 0 table in ARM terminology).
        // - PDP table (level 1 table).
        // - PD table (level 2 table) to map the 1 GB region that contains the
        //   split between normal and device memory.
        // - PT table (level 3 table) to map the 2 MB region that contains the
        //   split between normal and device memory.

        // Link level 1 translation table.
        level0[0] = non_leaf_entry(address + PT_SIZE);

        // Create an identity map for the address space from 0 to 4 GB.
        // The range [0, 4GB - MMIO Space Size) is mapped as normal memory, the
        // range [4 GB - MMIO Space Size, 4 GB) is mapped as device memory.

        let mut normal = true;
        let mut va = 0;
        let mut end_va = end_of_ram;
        while va < VA_4GB {
            //
            // Switch to device memory if we are are within the MMIO space.
            //
            if normal && va == end_va {
                normal = false;
                end_va = VA_4GB;
                continue;
            }

            // Try to use a 1 GB page (level 1 block entry) if possible.
            let level1_index = table_index(va, 1);
            if !Pte::from(level1[level1_index]).valid()
                && ((va & (VA_1GB - 1)) == 0)
                && (end_va - va >= VA_1GB)
            {
                level1[level1_index] = large_leaf_entry(normal, va);
                va += VA_1GB;
                continue;
            }

            //
            // Allocate and link level 2 translation table (PD) if it does not yet
            // exist.
            //
            if !Pte::from(level1[level1_index]).valid() {
                level1[level1_index] = non_leaf_entry(address + PT_SIZE * 2);
            }

            //
            // Try to use a 2 MB page (level 2 block entry) if possible.
            //
            let level2_index = table_index(va, 2);
            if !Pte::from(level2[level2_index]).valid()
                && ((va & (VA_2MB - 1)) == 0)
                && (end_va - va >= VA_2MB)
            {
                level2[level2_index] = large_leaf_entry(normal, va);
                va += VA_2MB;
                continue;
            }

            //
            // Allocate and link level 1 translation table (PT) if it does not yet
            // exist.
            //
            if !Pte::from(level2[level2_index]).valid() {
                level2[level2_index] = non_leaf_entry(address + PT_SIZE * 3);
            }

            let level3_index = table_index(va, 3);
            level3[level3_index] = leaf_entry(normal, va);
            va += VA_4KB;
        }

        buffer
    }
}

#[cfg(test)]
mod tests {
    use super::Error;
    use super::FirmwareVersionCheck;
    use super::FirmwareVersionCheck::AllowIncompatible;
    use super::FirmwareVersionCheck::Enforce;
    use super::SEC_FIRMWARE_VOLUME_OFFSET;
    use super::firmware_interface_is_compatible;
    use super::get_sec_entry_point_offset;
    use test_with_tracing::test;
    use uefi_specs::hyperv::firmware_version;
    use uefi_specs::uefi::firmware_volume;

    fn check_firmware_version(image: &[u8], check: FirmwareVersionCheck) -> Result<(), Error> {
        super::check_firmware_version(
            image,
            super::firmware_version::find_in_firmware_image,
            check,
        )
    }
    use zerocopy::IntoBytes;

    const IMAGE_SIZE: usize = 0x600000;
    const FV_HEADER_LENGTH: u16 = 56;

    /// An image whose SEC volume has one non-SEC file of `file_size` bytes.
    fn image_with_file(file_size: u32) -> Vec<u8> {
        let mut image = vec![0; IMAGE_SIZE];
        let fv = SEC_FIRMWARE_VOLUME_OFFSET as usize;
        image[fv + 32..fv + 40].copy_from_slice(&0x20000u64.to_le_bytes());
        image[fv + 40..fv + 44].copy_from_slice(&firmware_volume::FV_SIGNATURE.to_le_bytes());
        image[fv + 48..fv + 50].copy_from_slice(&FV_HEADER_LENGTH.to_le_bytes());
        let file = fv + FV_HEADER_LENGTH as usize;
        image[file + 18] = firmware_volume::FILETYPE_SECURITY_CORE.wrapping_add(1);
        image[file + 20..file + 23].copy_from_slice(&file_size.to_le_bytes()[..3]);
        image
    }

    #[test]
    fn sec_entry_point_rejects_file_past_image_end() {
        assert_eq!(get_sec_entry_point_offset(&image_with_file(0x1fff0)), None);
    }

    #[test]
    fn sec_entry_point_rejects_zero_size_file() {
        assert_eq!(get_sec_entry_point_offset(&image_with_file(0)), None);
    }

    const FIRMWARE_VOLUME_OFFSET: usize = cfg_select! {
        guest_arch = "x86_64" => 0,
        guest_arch = "aarch64" => 0x1000,
    };

    fn size24(value: usize) -> [u8; 3] {
        let value = (value as u32).to_le_bytes();
        [value[0], value[1], value[2]]
    }

    fn firmware_image(interface: Option<(u16, u16)>) -> Vec<u8> {
        let mut image = vec![0; FIRMWARE_VOLUME_OFFSET];
        let mut fv = vec![0xff; 0x1000];
        let fv_length = fv.len() as u64;
        fv[32..40].copy_from_slice(&fv_length.to_le_bytes());
        fv[40..44].copy_from_slice(b"_FVH");
        fv[48..50].copy_from_slice(
            &(size_of::<firmware_volume::FirmwareVolumeHeader>() as u16).to_le_bytes(),
        );

        if let Some((major, minor)) = interface {
            let mut record = [0; firmware_version::HEADER_SIZE];
            record[0..4].copy_from_slice(firmware_version::SIGNATURE);
            record[4..6].copy_from_slice(&firmware_version::STRUCT_VERSION.to_le_bytes());
            record[6..8].copy_from_slice(&(firmware_version::HEADER_SIZE as u16).to_le_bytes());
            record[12..14].copy_from_slice(&major.to_le_bytes());
            record[14..16].copy_from_slice(&minor.to_le_bytes());
            record[16] = 0;
            record[32] = 0;

            let section_size = size_of::<firmware_volume::CommonSectionHeader>() + record.len();
            let file_size = size_of::<firmware_volume::FfsFileHeader>() + section_size;
            let file_offset =
                size_of::<firmware_volume::FirmwareVolumeHeader>().next_multiple_of(8);
            fv[file_offset..file_offset + 16]
                .copy_from_slice(firmware_version::FILE_GUID.as_bytes());
            fv[file_offset + 20..file_offset + 23].copy_from_slice(&size24(file_size));
            let section_offset = file_offset + size_of::<firmware_volume::FfsFileHeader>();
            fv[section_offset..section_offset + 3].copy_from_slice(&size24(section_size));
            fv[section_offset + 3] = firmware_volume::SECTION_RAW;
            fv[section_offset + size_of::<firmware_volume::CommonSectionHeader>()
                ..file_offset + file_size]
                .copy_from_slice(&record);
        }

        image.extend_from_slice(&fv);
        image
    }

    #[test]
    fn firmware_interface_compatibility() {
        assert!(firmware_interface_is_compatible(1, 0));
        assert!(firmware_interface_is_compatible(1, 1));
        assert!(!firmware_interface_is_compatible(0, 0));
        assert!(firmware_interface_is_compatible(2, 0));
        assert!(firmware_interface_is_compatible(2, 1));
        assert!(firmware_interface_is_compatible(1, u16::MAX));
        assert!(firmware_interface_is_compatible(2, u16::MAX));
        assert!(!firmware_interface_is_compatible(3, 0));
        assert!(!firmware_interface_is_compatible(u16::MAX, 0));
    }

    #[test]
    fn firmware_version_validation_policy() {
        assert!(check_firmware_version(&firmware_image(Some((1, 0))), Enforce).is_ok());
        assert!(check_firmware_version(&firmware_image(Some((2, 0))), Enforce).is_ok());
        assert!(check_firmware_version(&firmware_image(Some((2, 1))), Enforce).is_ok());

        let incompatible = firmware_image(Some((3, 0)));
        assert!(matches!(
            check_firmware_version(&incompatible, Enforce),
            Err(Error::IncompatibleFirmwareVersion {
                actual_major: 3,
                actual_minor: 0,
                minimum_major: 1,
                maximum_major: 2,
                minimum_minor: 0,
            })
        ));
        assert!(check_firmware_version(&incompatible, AllowIncompatible).is_ok());

        let mut malformed = firmware_image(Some((1, 0)));
        let signature_offset = FIRMWARE_VOLUME_OFFSET
            + size_of::<firmware_volume::FirmwareVolumeHeader>().next_multiple_of(8)
            + size_of::<firmware_volume::FfsFileHeader>()
            + size_of::<firmware_volume::CommonSectionHeader>();
        malformed[signature_offset] = 0;
        assert!(matches!(
            check_firmware_version(&malformed, Enforce),
            Err(Error::FirmwareVersion(
                super::firmware_version::Error::InvalidSignature
            ))
        ));
        assert!(check_firmware_version(&malformed, AllowIncompatible).is_ok());

        let missing = firmware_image(None);
        assert!(check_firmware_version(&missing, Enforce).is_ok());
        assert!(check_firmware_version(&missing, AllowIncompatible).is_ok());
    }

    #[test]
    #[cfg(guest_arch = "aarch64")]
    fn firmware_version_validation_in_split_layout() {
        for (interface, compatible) in [(None, true), (Some((1, 0)), true), (Some((3, 0)), false)] {
            let mut image = firmware_image(None);
            image.resize(0x200000, 0xff);
            image[0x1000 + 32..0x1000 + 40].copy_from_slice(&0x1ff000_u64.to_le_bytes());
            image.extend_from_slice(&firmware_image(interface)[0x1000..]);
            let result = check_firmware_version(&image, Enforce);
            if compatible {
                assert!(result.is_ok(), "{result:?}");
            } else {
                assert!(matches!(
                    result,
                    Err(Error::IncompatibleFirmwareVersion { .. })
                ));
            }
            assert!(check_firmware_version(&image, AllowIncompatible).is_ok());
        }
    }
}

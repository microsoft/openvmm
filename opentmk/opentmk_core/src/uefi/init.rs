// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use uefi::CStr16;
use uefi::Status;
use uefi::boot::MemoryType;
use uefi::boot::exit_boot_services;
use uefi::guid;

use crate::uefi::acpi_wrap;

use super::alloc::ALLOCATOR;

const EFI_GUID: uefi::Guid = guid!("610b9e98-c6f6-47f8-8b47-2d2da0d52a91");
const OS_LOADER_INDICATIONS: &str = "OsLoaderIndications";

fn enable_uefi_vtl_protection() {
    let mut buf = vec![0u8; 1024];
    let mut str_buff = vec![0u16; 1024];
    let os_loader_indications_key =
        CStr16::from_str_with_buf(OS_LOADER_INDICATIONS, str_buff.as_mut_slice()).unwrap();

    let os_loader_indications_result = uefi::runtime::get_variable(
        os_loader_indications_key,
        &uefi::runtime::VariableVendor(EFI_GUID),
        buf.as_mut(),
    )
    .expect("Failed to get OsLoaderIndications");

    let mut os_loader_indications = u32::from_le_bytes(
        os_loader_indications_result.0[0..4]
            .try_into()
            .expect("error in output"),
    );
    os_loader_indications |= 0x1u32;

    let os_loader_indications = os_loader_indications.to_le_bytes();

    uefi::runtime::set_variable(
        os_loader_indications_key,
        &uefi::runtime::VariableVendor(EFI_GUID),
        os_loader_indications_result.1,
        &os_loader_indications,
    )
    .expect("Failed to set OsLoaderIndications");

    let _os_loader_indications_result = uefi::runtime::get_variable(
        os_loader_indications_key,
        &uefi::runtime::VariableVendor(EFI_GUID),
        buf.as_mut(),
    )
    .expect("Failed to get OsLoaderIndications");

    // SAFETY: OpenTMK holds no UEFI protocols here: the logger writes to the
    // serial port directly. `init` switched the global allocator to the capped
    // heap first, so no live allocation uses the pool allocator. The heap and
    // the ACPI tables stay in use; boot-services memory becomes free memory,
    // but OpenTMK is the only software that runs afterwards.
    let _memory_map = unsafe { exit_boot_services(Some(MemoryType::BOOT_SERVICES_DATA)) };
}

/// Prepares the UEFI environment for a test run.
///
/// Switches to a capped heap, installs the serial logger, captures the ACPI
/// tables while boot services are still available, then enables VTL protection
/// (which exits boot services).
pub fn init() -> Result<(), Status> {
    let r: bool = ALLOCATOR.switch_to_capped_heap(512);
    if !r {
        return Err(Status::ABORTED);
    }
    crate::tmk_logger::init().map_err(|_| Status::NOT_READY)?;
    // Initialize ACPI table context before exit_boot_services (called
    // within enable_uefi_vtl_protection) so that the UEFI system table
    // configuration entries are still accessible.
    acpi_wrap::AcpiTableContext::init().map_err(|err| {
        log::error!("Failed to initialize ACPI table context: {:?}", err);
        Status::ABORTED
    })?;
    enable_uefi_vtl_protection();
    Ok(())
}

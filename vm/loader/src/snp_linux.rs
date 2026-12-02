// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared payload layout for Linux boot through the SNP bootshim.

use crate::importer::BootPageAcceptance;
use crate::importer::ImageLoad;
use crate::importer::X86Register;
use anyhow::Context;
use anyhow::ensure;
use loader_defs::linux::*;
use std::ffi::CStr;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

const PAGE_SIZE: u64 = 4096;
const LOW_TABLES_END: u64 = 1 << 20;
const PAYLOAD_BASE: u64 = 1 << 20;
const BOOT_POOL_SLACK: u64 = 8 << 20;
pub const SMBIOS_TABLE_OFFSET: u64 = (crate::smbios::ENTRY_POINT_SIZE as u64).next_multiple_of(16);

pub struct Payload<'a> {
    pub kernel: &'a crate::pe::PeImage,
    pub kernel_init_size: u64,
    pub kernel_min_address: u64,
    pub initrd: Option<&'a [u8]>,
    pub command_line: &'a CStr,
}

/// The caller supplies the host device tree and omitted ranges before finishing.
pub struct Layout {
    pub platform: SnpBootShimPlatformParams,
    pub params_gpa: u64,
    pub platform_gpa: u64,
    pub ram_end: u64,
    pub shim_entry: u64,
}

impl Layout {
    pub fn import_platform(
        &self,
        importer: &mut impl ImageLoad<X86Register>,
    ) -> anyhow::Result<()> {
        importer.import_pages(
            self.platform_gpa / PAGE_SIZE,
            1,
            "snp-bootshim-platform",
            BootPageAcceptance::Exclusive,
            self.platform.as_bytes(),
        )
    }

    pub fn finish(
        &self,
        importer: &mut impl ImageLoad<X86Register>,
        ranges: &[SnpBootShimRange],
    ) -> anyhow::Result<()> {
        let mut params = build_bootshim_params(self.ram_end, ranges)?;
        params.platform_gpa = self.platform_gpa;
        importer
            .import_pages(
                self.params_gpa / PAGE_SIZE,
                1,
                "snp-bootshim-params",
                BootPageAcceptance::Exclusive,
                params.as_bytes(),
            )
            .context("importing SNP bootshim parameters")?;
        importer.import_vp_register(X86Register::Rip(self.shim_entry))?;
        importer.import_vp_register(X86Register::Rsi(self.params_gpa))?;
        Ok(())
    }
}

/// Loads the measured payload into a contiguous low RAM extent.
///
/// Work areas remain unimported so the shim can accept them after launch.
pub fn load<I: ImageLoad<X86Register>>(
    importer: &mut I,
    ram_end: u64,
    c_bit_position: u8,
    flags: SnpBootShimPlatformFlags,
    payload: &Payload<'_>,
    smbios: &crate::smbios::SmbiosTables<'_>,
    load_shim: impl FnOnce(&mut I, u64) -> anyhow::Result<crate::elf::LoadInfo>,
) -> anyhow::Result<Layout> {
    ensure!(
        ram_end != 0 && ram_end.is_multiple_of(PAGE_SIZE),
        "invalid SNP boot-memory extent"
    );
    let c_bit_mask = 1u64
        .checked_shl(c_bit_position.into())
        .context("invalid SNP C-bit")?;
    let mut platform = SnpBootShimPlatformParams {
        magic: SNP_BOOT_SHIM_PLATFORM_MAGIC,
        version: SNP_BOOT_SHIM_PLATFORM_VERSION,
        flags,
        c_bit_mask,
        ..FromZeros::new_zeroed()
    };
    let (snp_pages, low_end) = crate::linux::import_snp_boot_stage(
        importer,
        crate::linux::SnpBootConfig {
            c_bit: c_bit_position,
        },
    )
    .context("importing the SNP boot state")?;
    platform.secrets_gpa = snp_pages.secrets;
    platform.cpuid_gpa = snp_pages.cpuid;
    platform.cc_blob_gpa = snp_pages.cc_blob;

    let low_limit = LOW_TABLES_END.min(ram_end);
    let mut cursor = align_up(low_end, PAGE_SIZE)?;
    import_smbios(importer, &mut cursor, low_limit, smbios, &mut platform)?;
    platform.rsdp_gpa = reserve_region(&mut cursor, PAGE_SIZE, low_limit)?;
    platform.acpi_output_gpa = reserve_region(&mut cursor, SNP_BOOT_SHIM_ACPI_SIZE, low_limit)?;
    platform.acpi_output_size = SNP_BOOT_SHIM_ACPI_SIZE;
    importer.import_pages(
        platform.rsdp_gpa / PAGE_SIZE,
        1,
        "snp-rsdp",
        BootPageAcceptance::Exclusive,
        &[],
    )?;
    importer.import_pages(
        platform.acpi_output_gpa / PAGE_SIZE,
        SNP_BOOT_SHIM_ACPI_SIZE / PAGE_SIZE,
        "snp-acpi-tables",
        BootPageAcceptance::Exclusive,
        &[],
    )?;

    let mut cursor = align_up(PAYLOAD_BASE, payload.kernel.alignment.max(PAGE_SIZE))?;
    import_payload(importer, &mut cursor, ram_end, payload, &mut platform)?;
    let shim = load_shim(importer, align_up(cursor, PAGE_SIZE)?)?;
    ensure!(
        shim.minimum_address_used.is_multiple_of(PAGE_SIZE)
            && shim.minimum_address_used >= cursor
            && (shim.minimum_address_used..shim.next_available_address).contains(&shim.entrypoint),
        "invalid SNP bootshim range or entry point"
    );
    let mut cursor = align_up(shim.next_available_address, PAGE_SIZE)?;
    let params_gpa = reserve_region(&mut cursor, PAGE_SIZE, ram_end)?;
    let platform_gpa = reserve_region(&mut cursor, PAGE_SIZE, ram_end)?;
    platform.dt_gpa = reserve_region(&mut cursor, SNP_BOOT_SHIM_DT_SIZE, ram_end)?;
    platform.dt_size = SNP_BOOT_SHIM_DT_SIZE;
    platform.heap_gpa = reserve_region(&mut cursor, SNP_BOOT_SHIM_HEAP_SIZE, ram_end)?;
    platform.heap_size = SNP_BOOT_SHIM_HEAP_SIZE;
    platform.stack_gpa = reserve_region(&mut cursor, SNP_BOOT_SHIM_EFI_STACK_SIZE, ram_end)?;
    platform.stack_size = SNP_BOOT_SHIM_EFI_STACK_SIZE;

    let initrd_size = align_up(payload.initrd.map_or(0, |i| i.len() as u64), PAGE_SIZE)?;
    let pool_size = align_up(payload.kernel_init_size, x86defs::X64_LARGE_PAGE_SIZE)?
        .checked_add(initrd_size)
        .and_then(|size| size.checked_add(BOOT_POOL_SLACK))
        .context("boot pool size overflow")?;
    let mut pool_cursor = align_up(
        cursor.max(payload.kernel_min_address),
        x86defs::X64_LARGE_PAGE_SIZE,
    )?;
    platform.boot_pool_gpa = reserve_region(&mut pool_cursor, pool_size, ram_end)
        .context("the measured RAM is too small for the kernel's boot pool")?;
    platform.boot_pool_size = pool_size;
    Ok(Layout {
        platform,
        params_gpa,
        platform_gpa,
        ram_end,
        shim_entry: shim.entrypoint,
    })
}

fn import_smbios(
    importer: &mut impl ImageLoad<X86Register>,
    cursor: &mut u64,
    limit: u64,
    tables: &crate::smbios::SmbiosTables<'_>,
    platform: &mut SnpBootShimPlatformParams,
) -> anyhow::Result<()> {
    let smbios = crate::smbios::build(tables, *cursor + SMBIOS_TABLE_OFFSET);
    let mut bytes = vec![0; SMBIOS_TABLE_OFFSET as usize];
    bytes[..smbios.entry_point.len()].copy_from_slice(&smbios.entry_point);
    bytes.extend_from_slice(&smbios.structure_table);
    let size = align_up(bytes.len() as u64, PAGE_SIZE)?;
    platform.smbios_gpa = reserve_region(cursor, size, limit)?;
    platform.smbios_size = size;
    importer.import_pages(
        platform.smbios_gpa / PAGE_SIZE,
        size / PAGE_SIZE,
        "snp-smbios",
        BootPageAcceptance::Exclusive,
        &bytes,
    )?;
    Ok(())
}

fn import_payload(
    importer: &mut impl ImageLoad<X86Register>,
    cursor: &mut u64,
    ram_end: u64,
    payload: &Payload<'_>,
    platform: &mut SnpBootShimPlatformParams,
) -> anyhow::Result<()> {
    let kernel = payload.kernel;
    let kernel_size = kernel.image.len() as u64;
    platform.kernel_gpa = reserve_region(cursor, kernel_size, ram_end)
        .context("the measured RAM is too small for the kernel")?;
    platform.kernel_size = kernel_size;
    platform.kernel_entry = platform.kernel_gpa + kernel.entry_offset;
    importer.import_pages(
        platform.kernel_gpa / PAGE_SIZE,
        kernel_size / PAGE_SIZE,
        "linux-kernel-pe",
        BootPageAcceptance::Exclusive,
        &kernel.image,
    )?;
    if let Some(initrd) = payload.initrd.filter(|initrd| !initrd.is_empty()) {
        let size = align_up(initrd.len() as u64, PAGE_SIZE)?;
        platform.initrd_gpa = reserve_region(cursor, size, ram_end)
            .context("the measured RAM is too small for the initrd")?;
        platform.initrd_size = initrd.len() as u64;
        importer.import_pages(
            platform.initrd_gpa / PAGE_SIZE,
            size / PAGE_SIZE,
            "linux-initrd",
            BootPageAcceptance::Exclusive,
            initrd,
        )?;
    }
    let command_line = payload
        .command_line
        .to_str()
        .context("the kernel command line is not UTF-8")?
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<u8>>();
    let size = align_up(command_line.len() as u64, PAGE_SIZE)?;
    platform.cmdline_gpa = reserve_region(cursor, size, ram_end)?;
    platform.cmdline_size = command_line.len() as u64;
    importer.import_pages(
        platform.cmdline_gpa / PAGE_SIZE,
        size / PAGE_SIZE,
        "linux-commandline",
        BootPageAcceptance::Exclusive,
        &command_line,
    )?;
    Ok(())
}

fn align_up(value: u64, alignment: u64) -> anyhow::Result<u64> {
    value
        .checked_next_multiple_of(alignment)
        .context("alignment overflow")
}

fn reserve_region(cursor: &mut u64, size: u64, limit: u64) -> anyhow::Result<u64> {
    ensure!(
        cursor.is_multiple_of(PAGE_SIZE) && size.is_multiple_of(PAGE_SIZE),
        "unaligned SNP image region"
    );
    let start = *cursor;
    let end = start
        .checked_add(size)
        .context("SNP image region end overflow")?;
    ensure!(
        end <= limit,
        "SNP image region {start:#x}..{end:#x} lies above {limit:#x}"
    );
    *cursor = end;
    Ok(start)
}

pub fn build_bootshim_params(
    ram_end: u64,
    ranges: &[SnpBootShimRange],
) -> anyhow::Result<SnpBootShimParams> {
    ensure!(
        ranges.len() <= SNP_BOOT_SHIM_MAX_RANGES,
        "sparse SNP layout requires {} bootshim ranges, but the parameter page supports at most {}",
        ranges.len(),
        SNP_BOOT_SHIM_MAX_RANGES
    );
    let mut params = SnpBootShimParams::new_zeroed();
    params.magic = SNP_BOOT_SHIM_PARAMS_MAGIC;
    params.version = SNP_BOOT_SHIM_PARAMS_VERSION;
    params.range_count = ranges
        .len()
        .try_into()
        .context("SNP bootshim range count overflow")?;
    params.ram_end = ram_end;
    params.ranges[..ranges.len()].copy_from_slice(ranges);
    Ok(params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn rejects_region_overflow() {
        let mut cursor = !(PAGE_SIZE - 1);
        assert!(reserve_region(&mut cursor, PAGE_SIZE, u64::MAX).is_err());
        assert!(align_up(u64::MAX, PAGE_SIZE).is_err());
    }
}

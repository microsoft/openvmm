// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::worker::memory_layout::ChipsetMmioRanges;
use guestmem::GuestMemory;
use hvdef::HV_PAGE_SIZE;
use loader::importer::Register;
use loader::uefi::IMAGE_SIZE;
use loader::uefi::config;
use openvmm_defs::config::UefiConsoleMode;
use std::io::Read;
use std::io::Seek;
use thiserror::Error;
use vm_loader::Loader;
use vm_topology::memory::MemoryLayout;
use vm_topology::pcie::PcieHostBridge;
use vm_topology::processor::ProcessorTopology;
use zerocopy::IntoBytes;

#[derive(Debug, Error)]
pub enum Error {
    #[error("failed to read uefi firmware file")]
    Firmware(#[source] std::io::Error),
    #[error("uefi loader error")]
    Loader(#[source] loader::uefi::Error),
    #[error("invalid UEFI firmware version information")]
    FirmwareVersion(#[source] loader::uefi::firmware_version::Error),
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
    #[error("failed to build PCIe ACPI tables")]
    PcieAcpi(#[source] vmm_core::acpi_builder::PcieAcpiBuildError),
    #[error("SMBIOS field `{0}` cannot be configured on UEFI boot")]
    UnsupportedSmbiosField(&'static str),
    #[error(
        "UEFI CPU hotplug requires firmware interface 2.2 with external processor namespace support"
    )]
    CpuHotplugFirmware,
    #[cfg(guest_arch = "aarch64")]
    #[error("UEFI boot with GICv2 is not supported")]
    GicV2NotSupported,
    #[cfg(guest_arch = "x86_64")]
    #[error("invalid UEFI timer configuration: {0}")]
    TimerConfiguration(&'static str),
    #[cfg(guest_arch = "x86_64")]
    #[error("unenlightened X64 UEFI requires backend-reported TSC and local APIC frequencies")]
    TimerClocksUnavailable,
    #[error("loader-supplied timers require X64 firmware interface major 2, minor 1 or newer")]
    TimerInterface,
}

pub struct UefiLoadSettings {
    /// Boot CPU count when the VMM supplies a dynamic processor namespace.
    pub cpu_hotplug_boot_count: Option<u32>,
    pub debugging: bool,
    pub battery: bool,
    pub hibernation: bool,
    pub memory_protections: bool,
    pub frontpage: bool,
    pub tpm: bool,
    pub tpm_large_buffers: bool,
    pub guest_watchdog: bool,
    pub vpci_boot: bool,
    pub serial: bool,
    pub uefi_console_mode: Option<UefiConsoleMode>,
    pub default_boot_always_attempt: bool,
    /// SMBIOS (DMI) configuration. The system UUID is delivered as the VM's
    /// `BiosGuid`, and any set Type 1 (System Information) overrides are emitted
    /// as config blobs so the firmware reports the configured identity. Type 0
    /// (BIOS) overrides are rejected because the firmware self-describes the
    /// BIOS (see [`add_smbios_blobs`]).
    pub smbios: openvmm_defs::config::SmbiosConfig,
    /// Whether VMBus is present in this VM. When `false`, the firmware's
    /// `vmbus_disabled` flag is set; the `MmioRanges` blob is still provided
    /// but the high MMIO range will be empty. The firmware must support this
    /// mode.
    pub vmbus: bool,
    /// Force UEFI to bounce-buffer all DMA traffic.
    pub force_dma_bounce: bool,
    /// Whether the hypervisor (HV#1) enlightenments are exposed to the guest.
    pub hv: bool,
    /// Whether to disable the usage of SHA-1 PCRs.
    pub disable_sha1_pcr: bool,
    /// Continue loading firmware with malformed or incompatible version information.
    pub force_firmware_version: bool,
}

#[cfg(guest_arch = "x86_64")]
fn timer_information(
    hv: bool,
    frequencies: Option<virt::x86::ClockFrequencies>,
) -> Result<Option<config::X64TimerInformation>, Error> {
    if hv {
        return Ok(None);
    }
    let virt::x86::ClockFrequencies { tsc_hz, apic_hz } =
        frequencies.ok_or(Error::TimerClocksUnavailable)?;
    let apic_frequency = u32::try_from(apic_hz)
        .map_err(|_| Error::TimerConfiguration("local APIC frequency must fit in 32 bits"))?;
    if tsc_hz < 10_000_000 || apic_frequency == 0 {
        return Err(Error::TimerConfiguration(
            "TSC frequency must be at least 10 MHz and APIC frequency must be nonzero",
        ));
    }
    // Firmware converts TSC to 100 ns units using an integer divisor.
    // Quantize only its input, not the actual guest clock or backend caps.
    let tsc_frequency = tsc_hz
        .checked_add(5_000_000)
        .ok_or(Error::TimerConfiguration(
            "rounded TSC frequency exceeds 64 bits",
        ))?
        / 10_000_000
        * 10_000_000;
    if tsc_frequency != tsc_hz {
        tracing::debug!(
            tsc_hz,
            tsc_frequency,
            "rounded TSC frequency for UEFI timers"
        );
    }
    Ok(Some(config::X64TimerInformation {
        tsc_frequency,
        apic_frequency,
        reserved: 0,
    }))
}

fn check_timer_interface(image: &[u8]) -> Result<(), Error> {
    let version = loader::uefi::firmware_version::find_in_firmware_image(image)
        .map_err(Error::FirmwareVersion)?;
    if cfg!(guest_arch = "x86_64")
        && version.is_some_and(|v| v.interface_version_major == 2 && v.interface_version_minor >= 1)
    {
        Ok(())
    } else {
        Err(Error::TimerInterface)
    }
}

const FIRMWARE_INTERFACE_MINIMUM_MAJOR: u16 = 1;
const FIRMWARE_INTERFACE_MAXIMUM_MAJOR: u16 = 2;
const FIRMWARE_INTERFACE_MINIMUM_MINOR: u16 = 0;

fn check_cpu_hotplug_firmware(image: &[u8]) -> Result<(), Error> {
    let supported = loader::uefi::firmware_version::find_in_firmware_image(image)
        .map_err(Error::FirmwareVersion)?
        .is_some_and(|version| {
            version.interface_version_major == 2 && version.interface_version_minor >= 2
        });
    if !supported {
        return Err(Error::CpuHotplugFirmware);
    }
    Ok(())
}

fn firmware_interface_is_compatible(major: u16, minor: u16) -> bool {
    (FIRMWARE_INTERFACE_MINIMUM_MAJOR..=FIRMWARE_INTERFACE_MAXIMUM_MAJOR).contains(&major)
        && minor
            .checked_sub(FIRMWARE_INTERFACE_MINIMUM_MINOR)
            .is_some()
}

fn check_firmware_version(image: &[u8], force: bool) -> Result<(), Error> {
    let version = match loader::uefi::firmware_version::find_in_firmware_image(image) {
        Ok(Some(version)) => version,
        Ok(None) => {
            tracing::warn!("UEFI firmware does not contain version information");
            return Ok(());
        }
        Err(error) if force => {
            tracing::warn!(
                error = &error as &dyn std::error::Error,
                "UEFI firmware version information is invalid; continuing because force_firmware_version is set"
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
        if force {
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
                "UEFI firmware interface is incompatible; continuing because force_firmware_version is set"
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

/// All inputs needed by [`load_uefi`].
pub struct LoadUefiParams<'a> {
    pub firmware: &'a std::fs::File,
    pub caps: &'a virt::PartitionCapabilities,
    pub gm: &'a GuestMemory,
    pub processor_topology: &'a ProcessorTopology,
    pub mem_layout: &'a MemoryLayout,
    pub pcie_host_bridges: &'a [PcieHostBridge],
    pub pcie_hotplug_slots: &'a [acpi::ssdt::PcieHotplugSlot],
    pub settings: UefiLoadSettings,
    pub chipset_mmio: &'a ChipsetMmioRanges,
    pub acpi_tables: &'a [&'a [u8]],
}

/// Loads the UEFI firmware.
pub fn load_uefi(params: &LoadUefiParams<'_>) -> Result<Vec<Register>, Error> {
    let LoadUefiParams {
        firmware,
        caps,
        gm,
        processor_topology,
        mem_layout,
        pcie_host_bridges,
        pcie_hotplug_slots,
        ref settings,
        chipset_mmio,
        acpi_tables,
    } = *params;

    #[cfg(guest_arch = "x86_64")]
    let timer = timer_information(settings.hv, caps.clock_frequencies)?;
    #[cfg(guest_arch = "aarch64")]
    let timer = {
        let _ = caps;
        None::<config::X64TimerInformation>
    };

    let mut loaded_image;
    let mut firmware = firmware;
    let image = {
        loaded_image = Vec::new();
        firmware.rewind().map_err(Error::Firmware)?;
        firmware
            .read_to_end(&mut loaded_image)
            .map_err(Error::Firmware)?;
        loaded_image.as_slice()
    };

    check_firmware_version(image, settings.force_firmware_version)?;
    if timer.is_some() {
        check_timer_interface(image)?;
    }
    if settings.cpu_hotplug_boot_count.is_some() {
        check_cpu_hotplug_firmware(image)?;
    }

    let mut entropy = [0; 64];
    getrandom::fill(&mut entropy).expect("rng failure");

    let memory_map: Vec<_> = mem_layout
        .ram()
        .iter()
        .map(|range| config::MemoryRangeV5 {
            base_address: range.range.start(),
            length: range.range.len(),
            flags: 0,
            reserved: 0,
        })
        .collect();

    let flags = config::Flags::new()
        .with_hibernate_enabled(settings.hibernation)
        .with_serial_controllers_enabled(settings.serial)
        .with_vpci_boot_enabled(settings.vpci_boot)
        .with_debugger_enabled(settings.debugging)
        .with_virtual_battery_enabled(settings.battery)
        .with_disable_frontpage(!settings.frontpage)
        .with_tpm_enabled(settings.tpm)
        .with_measure_additional_pcrs(settings.tpm)
        .with_tpm_locality_regs_enabled(settings.tpm)
        .with_tpm_large_buffers_enabled(settings.tpm_large_buffers)
        .with_watchdog_enabled(settings.guest_watchdog)
        // OpenVMM pre-sets the MTRRs; tell the firmware
        .with_mtrrs_initialized_at_load(true)
        // TODO: plumb all 4 kinds of memory protection modes through
        .with_memory_protection(if settings.memory_protections {
            config::MemoryProtection::Default
        } else {
            config::MemoryProtection::Disabled
        })
        .with_console(
            match settings
                .uefi_console_mode
                .unwrap_or(UefiConsoleMode::Default)
            {
                UefiConsoleMode::Default => config::ConsolePort::Default,
                UefiConsoleMode::Com1 => config::ConsolePort::Com1,
                UefiConsoleMode::Com2 => config::ConsolePort::Com2,
                UefiConsoleMode::None => config::ConsolePort::None,
            },
        )
        .with_default_boot_always_attempt(settings.default_boot_always_attempt)
        .with_vmbus_disabled(!settings.vmbus)
        .with_pci_resources_pre_assigned(true)
        .with_force_dma_bounce_enabled(settings.force_dma_bounce)
        .with_hv_disabled(!settings.hv)
        .with_disable_sha1_pcr(settings.disable_sha1_pcr)
        .with_external_processor_namespace(settings.cpu_hotplug_boot_count.is_some());

    let mut cfg = config::Blob::new();
    cfg.add(&config::BiosInformation {
        bios_size_pages: (IMAGE_SIZE / HV_PAGE_SIZE) as u32,
        flags: 0,
    })
    .add_raw(config::BlobStructureType::MemoryMap, memory_map.as_bytes())
    .add(&config::Entropy(entropy))
    .add(&config::MmioRanges([
        config::Mmio {
            mmio_page_number_start: chipset_mmio.low.start() / HV_PAGE_SIZE,
            mmio_size_in_pages: chipset_mmio.low.len() / HV_PAGE_SIZE,
        },
        config::Mmio {
            mmio_page_number_start: chipset_mmio.high.start() / HV_PAGE_SIZE,
            mmio_size_in_pages: chipset_mmio.high.len() / HV_PAGE_SIZE,
        },
    ]))
    .add(&config::ProcessorInformation {
        max_processor_count: processor_topology.vp_count(),
        processor_count: settings
            .cpu_hotplug_boot_count
            .unwrap_or_else(|| processor_topology.vp_count()),
        processors_per_virtual_socket: processor_topology.reserved_vps_per_socket(),
        threads_per_processor: if processor_topology.smt_enabled() {
            2
        } else {
            1
        },
    })
    .add(&flags);

    if let Some(timer) = timer {
        cfg.add(&timer);
    }

    // Emit the SMBIOS configuration: the system UUID (as the VM's `BiosGuid`)
    // plus any overridden Type 1 strings. Rejects overrides the firmware can't
    // honor.
    add_smbios_blobs(&mut cfg, &settings.smbios)?;

    #[cfg(guest_arch = "aarch64")]
    {
        let redistributors_base = match processor_topology.gic_version() {
            vm_topology::processor::aarch64::GicVersion::V3 {
                redistributors_base,
            } => redistributors_base,
            vm_topology::processor::aarch64::GicVersion::V2 { .. } => {
                return Err(Error::GicV2NotSupported);
            }
        };
        cfg.add(&config::Gic {
            gic_distributor_base: processor_topology.gic_distributor_base(),
            gic_redistributors_base: redistributors_base,
        });
    }

    for table in acpi_tables {
        cfg.add_raw(config::BlobStructureType::AcpiTable, table);
    }

    if !pcie_host_bridges.is_empty() {
        let pcie_tables = vmm_core::acpi_builder::build_pcie_acpi_tables_with_hotplug(
            pcie_host_bridges,
            pcie_hotplug_slots,
        )
        .map_err(Error::PcieAcpi)?;
        cfg.add_raw(config::BlobStructureType::AcpiTable, &pcie_tables.ssdt);
        if let Some(cedt) = pcie_tables.cedt {
            cfg.add_raw(config::BlobStructureType::AcpiTable, &cedt);
        }
    }

    if !pcie_host_bridges.is_empty() {
        let entries: Vec<config::PcieBarApertureEntry> = pcie_host_bridges
            .iter()
            .map(|b| config::PcieBarApertureEntry {
                segment: b.segment,
                start_bus: b.start_bus,
                end_bus: b.end_bus,
                uid: b.index,
                low_mmio_base: b.low_mmio.start(),
                low_mmio_length: b.low_mmio.len(),
                high_mmio_base: b.high_mmio.start(),
                high_mmio_length: b.high_mmio.len(),
            })
            .collect();
        cfg.add_raw(
            config::BlobStructureType::PcieBarApertures,
            entries.as_bytes(),
        );
    }

    let mut loader = Loader::new(gm.clone(), mem_layout, hvdef::Vtl::Vtl0);

    loader::uefi::load(
        &mut loader,
        image,
        loader::uefi::ConfigType::ConfigBlob(cfg),
        settings.hv,
    )
    .map_err(Error::Loader)?;

    Ok(loader.initial_regs())
}

/// Adds the SMBIOS configuration to the UEFI config blob, failing closed on any
/// override the firmware can't honor.
///
/// On UEFI boot the firmware builds the SMBIOS tables itself, so only fields
/// with a corresponding config blob can be overridden. The entire
/// [`SmbiosConfig`](openvmm_defs::config::SmbiosConfig) is destructured here in
/// one place so every field must be explicitly handled — emitted as a blob, or
/// rejected with an error because the firmware self-describes it. Adding a field
/// to `SmbiosConfig` is therefore a compile error until its UEFI handling is
/// decided, rather than being silently dropped. As blobs are added for
/// currently-unsupported fields, the corresponding override simply stops
/// erroring.
fn add_smbios_blobs(
    cfg: &mut config::Blob,
    smbios: &openvmm_defs::config::SmbiosConfig,
) -> Result<(), Error> {
    use config::BlobStructureType;

    let openvmm_defs::config::SmbiosConfig {
        bios:
            openvmm_defs::config::SmbiosBiosOverrides {
                vendor,
                version: bios_version,
                release_date,
                release,
            },
        system:
            openvmm_defs::config::SmbiosSystemOverrides {
                manufacturer,
                product_name,
                version: system_version,
                serial_number,
                sku_number,
                family,
                uuid,
            },
    } = smbios;

    // Type 0 (BIOS Information) has no config blobs: the firmware self-describes
    // the BIOS, so reject any override rather than silently dropping it.
    if vendor.is_some() {
        return Err(Error::UnsupportedSmbiosField("BIOS vendor"));
    }
    if bios_version.is_some() {
        return Err(Error::UnsupportedSmbiosField("BIOS version"));
    }
    if release_date.is_some() {
        return Err(Error::UnsupportedSmbiosField("BIOS release date"));
    }
    if release.is_some() {
        return Err(Error::UnsupportedSmbiosField("BIOS release"));
    }

    // Type 1 (System Information): the UUID is always delivered as the VM's
    // `BiosGuid`; the string fields are emitted only when overridden (otherwise
    // the firmware uses its own default).
    cfg.add(&config::BiosGuid(*uuid));
    for (structure_type, value) in [
        (BlobStructureType::SmbiosSystemManufacturer, manufacturer),
        (BlobStructureType::SmbiosSystemProductName, product_name),
        (BlobStructureType::SmbiosSystemVersion, system_version),
        (BlobStructureType::SmbiosSystemSerialNumber, serial_number),
        (BlobStructureType::SmbiosSystemSkuNumber, sku_number),
        (BlobStructureType::SmbiosSystemFamily, family),
    ] {
        if let Some(value) = value {
            cfg.add_cstring(structure_type, value.as_bytes());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openvmm_defs::config::SmbiosBiosOverrides;
    use openvmm_defs::config::SmbiosConfig;
    use openvmm_defs::config::SmbiosSystemOverrides;
    use test_with_tracing::test;
    use uefi_specs::hyperv::firmware_version;
    use uefi_specs::uefi::firmware_volume;

    #[test]
    #[cfg(guest_arch = "x86_64")]
    fn timer_information_uses_backend_clocks_only_for_unenlightened_x64() {
        use zerocopy::FromBytes;

        assert!(timer_information(true, None).unwrap().is_none());
        assert!(matches!(
            timer_information(false, None),
            Err(Error::TimerClocksUnavailable)
        ));
        let frequencies = virt::x86::ClockFrequencies {
            tsc_hz: 1_000_000_000,
            apic_hz: 100_000_000,
        };
        assert!(
            timer_information(true, Some(frequencies))
                .unwrap()
                .is_none()
        );
        for (tsc_hz, apic_hz) in [
            (0, 1),
            (9_999_999, 1),
            (u64::MAX, 1),
            (1_000_000_000, 0),
            (1_000_000_000, u64::from(u32::MAX) + 1),
        ] {
            assert!(matches!(
                timer_information(false, Some(virt::x86::ClockFrequencies { tsc_hz, apic_hz })),
                Err(Error::TimerConfiguration(_))
            ));
        }
        for (tsc, rounded_tsc, apic) in [
            (2_400_000_000, 2_400_000_000, 100_000_000),
            (3_000_000_000, 3_000_000_000, 1_000_000_000),
            (2_444_999_999, 2_440_000_000, 1_000_000_000),
            (2_445_000_000, 2_450_000_000, 1_000_000_000),
            (2_445_428_000, 2_450_000_000, 1_000_000_000),
            (10_000_001, 10_000_000, 1),
        ] {
            let info = timer_information(
                false,
                Some(virt::x86::ClockFrequencies {
                    tsc_hz: tsc,
                    apic_hz: apic,
                }),
            )
            .unwrap()
            .unwrap();
            let mut blob = config::Blob::new();
            blob.add(&config::Flags::new().with_hv_disabled(true));
            blob.add(&info);
            let bytes = blob.complete();
            let (header, rest) = config::Header::read_from_prefix(&bytes[16..]).unwrap();
            assert_eq!(
                header.structure_type,
                config::BlobStructureType::Flags as u32
            );
            assert_eq!(header.length, 16);
            let (flags, rest) = config::Flags::read_from_prefix(rest).unwrap();
            assert!(flags.hv_disabled());
            assert!(!flags.tpm_large_buffers_enabled());
            assert_eq!(flags.as_bytes(), &(1u64 << 35).to_le_bytes());
            let (header, rest) = config::Header::read_from_prefix(rest).unwrap();
            assert_eq!(
                header.structure_type,
                config::BlobStructureType::X64TimerInformation as u32
            );
            assert_eq!(header.length, 24);
            let (decoded, _) = config::X64TimerInformation::read_from_prefix(rest).unwrap();
            assert_eq!(decoded.tsc_frequency, rounded_tsc);
            assert_eq!(u64::from(decoded.apic_frequency), apic);
            assert_eq!(decoded.reserved, 0);
        }
    }

    #[test]
    fn timer_profile_requires_an_advertised_interface() {
        for interface in [None, Some((1, 0)), Some((2, 0)), Some((3, 1))] {
            let image = firmware_image(interface);
            assert!(check_firmware_version(&image, true).is_ok());
            assert!(matches!(
                check_timer_interface(&image),
                Err(Error::TimerInterface)
            ));
        }
        for minor in [1, 2] {
            for flags in [
                0,
                firmware_version::FLAG_DIRTY | firmware_version::FLAG_OFFICIAL,
                0x8000_0000,
            ] {
                let result =
                    check_timer_interface(&firmware_image_with_flags(Some((2, minor)), flags));
                if cfg!(guest_arch = "x86_64") {
                    assert!(result.is_ok());
                } else {
                    assert!(matches!(result, Err(Error::TimerInterface)));
                }
            }
        }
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
        firmware_image_with_flags(interface, 0)
    }

    fn firmware_image_with_flags(interface: Option<(u16, u16)>, flags: u32) -> Vec<u8> {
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
            record[8..12].copy_from_slice(&flags.to_le_bytes());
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
    fn accepts_system_overrides() {
        let smbios = SmbiosConfig {
            bios: SmbiosBiosOverrides::default(),
            system: SmbiosSystemOverrides {
                manufacturer: Some("Acme".to_string()),
                family: Some("Widgets".to_string()),
                ..Default::default()
            },
        };
        let mut cfg = config::Blob::new();
        add_smbios_blobs(&mut cfg, &smbios).unwrap();
    }

    #[test]
    fn rejects_bios_overrides() {
        for bios in [
            SmbiosBiosOverrides {
                vendor: Some("Acme".to_string()),
                ..Default::default()
            },
            SmbiosBiosOverrides {
                version: Some("1.0".to_string()),
                ..Default::default()
            },
            SmbiosBiosOverrides {
                release_date: Some("01/01/2020".to_string()),
                ..Default::default()
            },
            SmbiosBiosOverrides {
                release: Some((4, 1)),
                ..Default::default()
            },
        ] {
            let smbios = SmbiosConfig {
                bios,
                system: SmbiosSystemOverrides::default(),
            };
            let mut cfg = config::Blob::new();
            assert!(matches!(
                add_smbios_blobs(&mut cfg, &smbios),
                Err(Error::UnsupportedSmbiosField(_))
            ));
        }
    }

    #[test]
    fn emits_uuid_and_only_set_string_overrides() {
        // The default config (no string overrides) still emits the `BiosGuid`.
        let mut cfg = config::Blob::new();
        add_smbios_blobs(&mut cfg, &SmbiosConfig::default()).unwrap();
        let baseline = cfg.complete().len();

        // Setting a Type 1 string override emits an additional blob.
        let mut cfg = config::Blob::new();
        add_smbios_blobs(
            &mut cfg,
            &SmbiosConfig {
                system: SmbiosSystemOverrides {
                    manufacturer: Some("Acme".to_string()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
        assert!(cfg.complete().len() > baseline);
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
    fn cpu_hotplug_requires_external_processor_namespace_firmware() {
        for interface in [None, Some((1, 1)), Some((2, 0)), Some((2, 1))] {
            assert!(matches!(
                check_cpu_hotplug_firmware(&firmware_image(interface)),
                Err(Error::CpuHotplugFirmware)
            ));
        }
        for interface in [(2, 2), (2, 3)] {
            check_cpu_hotplug_firmware(&firmware_image(Some(interface))).unwrap();
        }
    }

    #[test]
    fn firmware_version_validation_policy() {
        assert!(check_firmware_version(&firmware_image(Some((1, 0))), false).is_ok());
        assert!(check_firmware_version(&firmware_image(Some((2, 0))), false).is_ok());
        assert!(check_firmware_version(&firmware_image(Some((2, 1))), false).is_ok());

        let incompatible = firmware_image(Some((3, 0)));
        assert!(matches!(
            check_firmware_version(&incompatible, false),
            Err(Error::IncompatibleFirmwareVersion {
                actual_major: 3,
                actual_minor: 0,
                minimum_major: 1,
                maximum_major: 2,
                minimum_minor: 0,
            })
        ));
        assert!(check_firmware_version(&incompatible, true).is_ok());

        let mut malformed = firmware_image(Some((1, 0)));
        let signature_offset = FIRMWARE_VOLUME_OFFSET
            + size_of::<firmware_volume::FirmwareVolumeHeader>().next_multiple_of(8)
            + size_of::<firmware_volume::FfsFileHeader>()
            + size_of::<firmware_volume::CommonSectionHeader>();
        malformed[signature_offset] = 0;
        assert!(matches!(
            check_firmware_version(&malformed, false),
            Err(Error::FirmwareVersion(
                loader::uefi::firmware_version::Error::InvalidSignature
            ))
        ));
        assert!(check_firmware_version(&malformed, true).is_ok());

        let missing = firmware_image(None);
        assert!(check_firmware_version(&missing, false).is_ok());
        assert!(check_firmware_version(&missing, true).is_ok());
    }

    #[test]
    #[cfg(guest_arch = "aarch64")]
    fn firmware_version_validation_in_split_layout() {
        for (interface, compatible) in [(None, true), (Some((1, 0)), true), (Some((3, 0)), false)] {
            let mut image = firmware_image(None);
            image.resize(0x200000, 0xff);
            image[0x1000 + 32..0x1000 + 40].copy_from_slice(&0x1ff000_u64.to_le_bytes());
            image.extend_from_slice(&firmware_image(interface)[0x1000..]);
            let result = check_firmware_version(&image, false);
            if compatible {
                assert!(result.is_ok(), "{result:?}");
            } else {
                assert!(matches!(
                    result,
                    Err(Error::IncompatibleFirmwareVersion { .. })
                ));
            }
            assert!(check_firmware_version(&image, true).is_ok());
        }
    }
}

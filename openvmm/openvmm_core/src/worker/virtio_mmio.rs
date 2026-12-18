// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resources shared by virtio-MMIO device wiring and firmware enumeration.

use acpi::dsdt;
use hvdef::HV_PAGE_SIZE;

pub(crate) struct VirtioMmioResource {
    pub base: u64,
    /// ACPI GSI: a GIC INTID on ARM64, or an IOAPIC/PIC IRQ on x86.
    pub gsi: u32,
}

impl VirtioMmioResource {
    /// The IRQ line set uses SPI-relative indices on ARM64.
    pub fn irq_line(&self) -> u32 {
        cfg_select! {
            guest_arch = "aarch64" => self.gsi - *vmm_core::emuplat::gic::SPI_RANGE.start(),
            guest_arch = "x86_64" => self.gsi,
        }
    }

    pub fn acpi_device(&self, index: usize) -> dsdt::Device {
        // Keep existing names for the first 100 devices and use the remaining
        // four-character namespace for larger configurations.
        let name = if index < 100 {
            format!("\\_SB.VI{index:02}")
        } else {
            format!("\\_SB.V{index:03X}")
        };
        let mut device = dsdt::Device::new(name.as_bytes());
        device.add_object(&dsdt::NamedString::new(b"_HID", b"LNRO0005"));
        device.add_object(&dsdt::NamedInteger::new(b"_UID", index as u64));
        device.add_object(&dsdt::NamedInteger::new(b"_CCA", 1));
        let mut crs = dsdt::CurrentResourceSettings::new();
        crs.add_resource(&dsdt::QwordMemory::new(self.base, HV_PAGE_SIZE));
        let mut interrupt = dsdt::Interrupt::new(self.gsi);
        interrupt.is_edge_triggered = false;
        crs.add_resource(&interrupt);
        device.add_object(&crs);
        device
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acpi::dsdt::AmlObject;
    use test_with_tracing::test;

    #[test]
    fn acpi_resources_and_coherency() {
        let resource = VirtioMmioResource {
            base: 0xe000_0000,
            gsi: 988,
        };
        let aml = resource.acpi_device(1).to_bytes();
        assert!(aml.windows(9).any(|bytes| bytes == b"LNRO0005\0"));
        assert!(aml.windows(6).any(|bytes| bytes == b"\x08_UID\x01"));
        assert!(aml.windows(6).any(|bytes| bytes == b"\x08_CCA\x01"));

        let offset = aml
            .windows(3)
            .position(|bytes| bytes == [0x8a, 0x2b, 0])
            .unwrap();
        let memory = &aml[offset..offset + 46];
        assert_eq!(
            u64::from_le_bytes(memory[14..22].try_into().unwrap()),
            0xe000_0000
        );
        assert_eq!(
            u64::from_le_bytes(memory[22..30].try_into().unwrap()),
            0xe000_0fff
        );
        assert_eq!(
            u64::from_le_bytes(memory[38..46].try_into().unwrap()),
            0x1000
        );
        // Extended Interrupt: consumer, level-triggered, active-high, exclusive;
        // its value is the full INTID, not the SPI-relative IRQ line.
        assert_eq!(
            &aml[offset + 46..offset + 55],
            &[0x89, 6, 0, 1, 1, 0xdc, 3, 0, 0]
        );
        let expected_line = cfg_select! {
            guest_arch = "aarch64" => 956,
            guest_arch = "x86_64" => 988,
        };
        assert_eq!(resource.irq_line(), expected_line);
    }

    #[test]
    fn acpi_names_remain_unique_beyond_two_decimal_digits() {
        let resource = VirtioMmioResource {
            base: 0xe000_0000,
            gsi: 988,
        };
        for (index, name) in [(0, b"VI00"), (99, b"VI99"), (100, b"V064"), (4095, b"VFFF")] {
            let aml = resource.acpi_device(index).to_bytes();
            assert!(aml.windows(4).any(|bytes| bytes == name));
        }
    }
}

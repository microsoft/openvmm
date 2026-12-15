// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CPU slot descriptions and GED notifications for DSDT and SSDT consumers.

use crate::aml::*;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use zerocopy::IntoBytes;

/// Guest interface configuration for the CPU hotplug controller.
pub struct CpuHotplugConfig {
    /// Stable architectural IDs in VP index order.
    pub apic_ids: Vec<u32>,
    /// Number of initially enabled processors.
    pub boot_count: u32,
    /// Base of the controller's MMIO page.
    pub mmio_base: u32,
    /// GED interrupt.
    pub gsi: u32,
}

/// Builds CPU objects for UEFI, whose DSDT already describes the BSP as `\P001`.
pub fn ssdt(config: &CpuHotplugConfig) -> Vec<u8> {
    let mut table = crate::ssdt::Ssdt::new();
    for (index, &apic_id) in config.apic_ids.iter().enumerate().skip(1) {
        table.add_object(&processor(config, index as u32, apic_id));
    }
    table.add_object(&notification_device(
        config,
        1..config.apic_ids.len() as u32,
    ));
    table.to_bytes()
}

fn cpu_name(uid: u32) -> Vec<u8> {
    format!("{}{:03}", (b'P' + (uid / 1000) as u8) as char, uid % 1000).into_bytes()
}

/// Describes a CPU with stable UID/APIC identity and asynchronous host ejection.
pub fn processor(config: &CpuHotplugConfig, index: u32, apic_id: u32) -> Device {
    let uid = index + 1;
    let mut cpu = Device::new(&cpu_name(uid));
    cpu.add_object(&NamedString::new(b"_HID", b"ACPI0007"));
    cpu.add_object(&NamedInteger::new(b"_UID", uid.into()));
    let mat = acpi_spec::madt::MadtX2Apic {
        x2_apic_id: apic_id,
        acpi_processor_uid: uid,
        flags: acpi_spec::madt::MadtApicFlags::new()
            .with_enabled(true)
            .into_bits(),
        ..acpi_spec::madt::MadtX2Apic::new()
    };
    cpu.add_object(&NamedObject::new(b"_MAT", &Buffer(mat.as_bytes())));

    // OperationRegion(CREG, SystemMemory, slot_address, 16).
    let mut region = vec![0x5b, 0x80];
    region.extend(encode_name(b"CREG"));
    region.push(0);
    region.extend(encode_integer(
        u64::from(config.mmio_base) + u64::from(index) * 16,
    ));
    region.extend(encode_integer(16));
    cpu.add_object(&GenericObject(region));
    let mut field = encode_name(b"CREG");
    field.push(3); // DWordAcc, NoLock, Preserve.
    for name in [b"PSTA", b"NTFY", b"EJCT", b"OSTS"] {
        field.extend(name);
        field.push(32);
    }
    let mut encoded_field = vec![0x5b, 0x81];
    encoded_field.extend(encode_package_len(field.len()));
    encoded_field.extend(field);
    cpu.add_object(&GenericObject(encoded_field));

    let mut status = Method::new(b"_STA");
    status.add_operation(&ReturnOp {
        result: encode_name(b"PSTA"),
    });
    cpu.add_object(&status);
    if index != 0 {
        let mut eject = Method::new(b"_EJ0");
        eject.set_arg_count(1);
        eject.is_serialized = true;
        eject.add_operation(&StoreOp {
            source: encode_integer(1),
            destination: encode_name(b"EJCT"),
        });
        // The MMIO write itself must not wait on a processor: the issuing VP
        // must be able to finish its I/O even during a simultaneous VM stop.
        eject.add_operation(&WhileOp {
            predicate: encode_name(b"EJCT"),
            body: SleepOp { milliseconds: 10 }.to_bytes(),
        });
        cpu.add_object(&eject);
        let mut ost = Method::new(b"_OST");
        ost.set_arg_count(3);
        for source in [3, 0x103] {
            ost.add_operation(&IfOp {
                predicate: LEqualOp {
                    left: vec![0x68],
                    right: encode_integer(source),
                }
                .to_bytes(),
                body: StoreOp {
                    source: vec![0x69],
                    destination: encode_name(b"OSTS"),
                }
                .to_bytes(),
            });
        }
        cpu.add_object(&ost);
    }
    cpu
}

/// Describes the GED and scans the given CPU slots on an interrupt.
pub fn notification_device(config: &CpuHotplugConfig, slots: core::ops::Range<u32>) -> Device {
    let mut ged = Device::new(b"\\_SB.CPGD");
    ged.add_object(&NamedString::new(b"_HID", b"ACPI0013"));
    // Other ACPI0013 devices use numeric UIDs, so use a distinct string UID.
    ged.add_object(&NamedString::new(b"_UID", b"CPUS"));
    let mut crs = CurrentResourceSettings::new();
    crs.add_resource(&Interrupt::new(config.gsi));
    ged.add_object(&crs);

    let mut reserve = Device::new(b"MRES");
    reserve.add_object(&NamedObject::new(b"_HID", &EisaId(*b"PNP0C02")));
    let mut mmio = CurrentResourceSettings::new();
    mmio.add_resource(&Memory32Fixed::new(config.mmio_base, 0x1000, true));
    reserve.add_object(&mmio);
    ged.add_object(&reserve);

    let mut event = Method::new(b"_EVT");
    event.set_arg_count(1);
    event.is_serialized = true;
    for index in slots {
        let name = cpu_name(index + 1);
        let mut absolute = vec![b'\\'];
        absolute.extend(&name);
        let mut register = absolute.clone();
        register.extend(b".NTFY");
        for (bit, notification) in [(1, 1), (2, 3)] {
            event.add_operation(&AndOp {
                operand1: encode_name(&register),
                operand2: encode_integer(bit),
                target_name: vec![0x60],
            });
            let mut body = StoreOp {
                source: encode_integer(bit),
                destination: encode_name(&register),
            }
            .to_bytes();
            NotifyOp {
                object: encode_name(&absolute),
                value: encode_integer(notification),
            }
            .append_to_vec(&mut body);
            event.add_operation(&IfOp {
                predicate: vec![0x60],
                body,
            });
        }
    }
    ged.add_object(&event);
    ged
}

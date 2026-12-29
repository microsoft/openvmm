// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for HCS JSON parsing, config validation, and TTRPC request building.

use super::*;
use crate::context::tests::test_context;
use crate::error::ErrorChain;
use serde_json::Value;
use serde_json::json;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt as _;
use test_with_tracing::test;
use vmservice::uefi::initial_variables::SecureBootTemplate as WireTemplate;

// Host launch parameters.
const VM_ID: &str = "921FBD7E-0437-4136-A386-B25AC2F562FF";
const OPENVMM_PATH: &str = r"C:\test\openvmm.exe";
const FIRMWARE_PATH: &str = r"C:\test\MSVM.fd";
const LOG_DIRECTORY: &str = r"C:\test\logs";

// HCS schema version declared by the sample document.
const HCS_SCHEMA_MAJOR: u32 = 2;
const HCS_SCHEMA_MINOR: u32 = 5;

// Sample VM topology and SMBIOS identity.
const MEMORY_MB: u64 = 2048;
const PROCESSOR_COUNT: u32 = 2;
const SMBIOS_MANUFACTURER: &str = "Microsoft Corporation";
const SMBIOS_PRODUCT_NAME: &str = "Virtual Machine";
const SMBIOS_UUID: &str = "921fbd7e-0437-4136-a386-b25ac2f562ff";
const SYSTEM_SERIAL: &str = "system-serial";
const BIOS_GUID: &str = "e94c55c6-4154-4177-9d40-9c0c024fba4f";
const BIOS_SERIAL: &str = "bios-serial";

// Hyper-V Secure Boot template IDs. They are copied from Hyper-V, not from the
// production constants, so that a mistyped GUID in production code is caught.
const TEMPLATE_ID_WINDOWS: &str = "1734c6e8-3154-4dda-ba5f-a874cc483422";
const TEMPLATE_ID_UEFI_CA: &str = "272e7447-90a4-4563-a4b9-8e4ab00526ce";
const TEMPLATE_ID_SHIELDED_VM: &str = "4292ae2b-ee2c-42b5-a969-dd8f8689f6f3";
const TEMPLATE_ID_UNKNOWN: &str = "99999999-9999-9999-9999-999999999999";
const ZERO_GUID: &str = "00000000-0000-0000-0000-000000000000";

// Sample serial ports.
const COM1_PIPE: &str = r"\\.\pipe\Ubuntu-com1";
const COM2_PIPE: &str = r"\\.\pipe\Ubuntu-com2";

// Sample storage.
const DISK_VHDX: &str = r"C:\vhds\ubuntu\bionic.VHDX";
const DISK_VHD: &str = r"C:\vhds\ubuntu\data.vhd";
const ISO_IMAGE: &str = r"C:\isos\unattended.iso";
const KEYED_DISKS: [&str; 4] = [r"C:\a.vhdx", r"C:\b.vhdx", r"C:\c.vhdx", r"C:\d.vhdx"];

// Sample network adapters.
const NIC_ID: &str = "11111111-2222-3333-4444-555555555555";
const OTHER_NIC_ID: &str = "22222222-2222-3333-4444-555555555555";
const SWITCH_ID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const PORT_ID: &str = "66666666-7777-8888-9999-aaaaaaaaaaaa";
const OTHER_PORT_ID: &str = "77777777-7777-8888-9999-aaaaaaaaaaaa";
const MAC_RAW: &str = "00155d010203";
const MAC_CANONICAL: &str = "00-15-5D-01-02-03";
const OTHER_MAC: &str = "00-15-5D-01-02-04";

// A lone UTF-16 surrogate, which makes a Windows path invalid UTF-8.
const UNPAIRED_SURROGATE: u16 = 0xD800;

// Fragments of the error messages that the tests assert on.
const ERR_DISK_EXTENSION: &str = "unsupported disk image extension";
const ERR_MAC_LENGTH: &str = "12 hex characters or 17 characters";
const ERR_MAC_SEPARATOR: &str = "separator must be";
const ERR_MAC_MIXED_SEPARATORS: &str = "mixes separators";
const ERR_MAC_NON_HEX: &str = "non-hex";
const ERR_MAC_NON_ASCII: &str = "only ASCII";
const ERR_MAC_RESERVED: &str = "all-zero or broadcast";
const ERR_ZERO_GUID: &str = "GUID must not be all-zero";
const ERR_SECURE_BOOT_TEMPLATE: &str = "unsupported UEFI SecureBootTemplateId";
const ERR_VM_ID: &str = "vmId must be a GUID without braces";
const ERR_COM1_PIPE: &str = "invalid COM1 pipe path (ComPorts['0'].NamedPipe)";
const ERR_COM2_PIPE: &str = "invalid COM2 pipe path (ComPorts['1'].NamedPipe)";
const ERR_LOG_DIR_COMMA: &str = "logDirectory must not contain ','";
const ERR_LOG_DIR_UTF8: &str = "logDirectory must be valid UTF-8";
const ERR_FIRMWARE_UTF8: &str = "firmwarePath is not valid UTF-8";
const ERR_SCSI_PATH_UTF8: &str = "scsi_disks[0].host_path is not valid UTF-8";
const ERR_ZERO_MEMORY: &str = "ComputeTopology.Memory.SizeInMB must be greater than zero";
const ERR_ZERO_PROCESSORS: &str = "ComputeTopology.Processor.Count must be greater than zero";
const ERR_BAD_LUN_KEY: &str = "invalid SCSI LUN key";
const ERR_LUN_RANGE: &str = "SCSI LUN 256 at controller=0 exceeds 255";
const ERR_DUPLICATE_LUN: &str = "duplicate SCSI LUN 0";
const ERR_SCSI_CONTROLLER: &str = "SCSI disk at controller=1 lun=0 is not supported";
const ERR_SCSI_DISK_PATH: &str = "invalid SCSI disk path at controller=0 lun=0";
const ERR_DUPLICATE_NIC_ID: &str = "duplicate nics[1].nic_id";
const ERR_DUPLICATE_PORT: &str = "duplicate VMSwitch port";
const ERR_TOO_MANY_DISKS: &str = "SCSI disk count exceeds maximum";
const ERR_TOO_MANY_NICS: &str = "NIC count exceeds maximum";
const ERR_NIC_MISSING_MAC: &str = "is connected but missing MacAddress";
const ERR_NIC_BAD_MAC: &str = "'].MacAddress";
const ERR_NIC_BAD_INSTANCE_ID: &str = "'].InstanceId";

/// Host launch parameters that every test starts from.
fn sample_host() -> HostLaunchParams {
    HostLaunchParams {
        vm_id: VM_ID.to_owned(),
        openvmm_path: PathBuf::from(OPENVMM_PATH),
        firmware_path: PathBuf::from(FIRMWARE_PATH),
        log_directory: PathBuf::from(LOG_DIRECTORY),
        serial_pipe_mode: SerialPipeMode::Auto,
        worker_process_token: None,
    }
}

/// Parses `text` as a GUID.
fn guid(text: &str) -> Guid {
    text.parse().expect("valid GUID")
}

/// Wraps a `VirtualMachine` object in a schema 2 HCS document.
fn hcs_document(vm: Value) -> Vec<u8> {
    let document = json!({
        "SchemaVersion": { "Major": HCS_SCHEMA_MAJOR, "Minor": HCS_SCHEMA_MINOR },
        "VirtualMachine": vm,
    });

    serde_json::to_vec(&document).expect("serialize HCS document")
}

/// Parses `vm` with the sample host parameters. A `vm` without a
/// `ComputeTopology` gets the sample one, which HCS requires.
fn parse(mut vm: Value) -> Result<WorkerConfig, ConfigError> {
    if vm.get("ComputeTopology").is_none() {
        vm["ComputeTopology"] = sample_topology();
    }
    parse_exact(vm)
}

/// Parses `vm` unchanged with the sample host parameters.
fn parse_exact(vm: Value) -> Result<WorkerConfig, ConfigError> {
    WorkerConfig::from_hcs_json(&test_context(), sample_host(), &hcs_document(vm))
}

/// Parses the sample VM with the given host parameters.
fn parse_with_host(host: HostLaunchParams) -> Result<WorkerConfig, ConfigError> {
    WorkerConfig::from_hcs_json(&test_context(), host, &hcs_document(sample_vm()))
}

/// Parses `vm` and translates it into the `VmConfig` that the worker receives,
/// with both COM pipes opened as servers.
fn translate(vm: Value) -> vmservice::VmConfig {
    translate_with_roles(vm, SerialPipeRoles::default())
}

/// Like [`translate`], but opens the COM pipes with `roles`.
fn translate_with_roles(vm: Value, roles: SerialPipeRoles) -> vmservice::VmConfig {
    parse(vm)
        .expect("valid VM")
        .to_create_vm_request(roles)
        .expect("valid request")
        .config
        .expect("vm config")
}

/// Asserts that `result` failed and that its error chain contains `expected`.
#[track_caller]
fn assert_error_contains<T, E: std::error::Error + 'static>(result: Result<T, E>, expected: &str) {
    let message = match result {
        Ok(_) => panic!("expected an error containing {expected:?}, got success"),
        Err(err) => ErrorChain(&err).to_string(),
    };

    assert!(
        message.contains(expected),
        "expected {expected:?} in error: {message}"
    );
}

/// A VMMS-style `VirtualMachine` object with every section populated.
fn sample_vm() -> Value {
    json!({
        "StopOnReset": true,
        "ComputeTopology": sample_topology(),
        "Chipset": sample_chipset(),
        "Devices": sample_devices(),
    })
}

/// The sample memory size and processor count.
fn sample_topology() -> Value {
    json!({
        "Memory": { "SizeInMB": MEMORY_MB },
        "Processor": { "Count": PROCESSOR_COUNT },
    })
}

/// A Secure Boot template and an SMBIOS identity.
fn sample_chipset() -> Value {
    json!({
        "Uefi": { "SecureBootTemplateId": TEMPLATE_ID_WINDOWS },
        "SystemInformation": {
            "Manufacturer": SMBIOS_MANUFACTURER,
            "ProductName": SMBIOS_PRODUCT_NAME,
            "UUID": SMBIOS_UUID,
        },
    })
}

/// COM1, one SCSI controller (two virtual disks, an ISO, and an attachment
/// without a path), and one connected and one disconnected NIC.
fn sample_devices() -> Value {
    json!({
        "ComPorts": {
            "0": { "NamedPipe": COM1_PIPE },
            "1": { "NamedPipe": COM2_PIPE },
        },
        "Scsi": { "0": { "Attachments": {
            "0": { "Type": "VirtualDisk", "Path": DISK_VHDX },
            "1": { "Type": "VirtualDisk", "Path": DISK_VHD, "ReadOnly": true },
            "2": { "Type": "Iso", "Path": ISO_IMAGE },
            "3": { "Type": "VirtualDisk" },
        } } },
        "NetworkAdapters": {
            NIC_ID: nic_json(NIC_ID, MAC_RAW, PORT_ID, true),
            "disconnected": nic_json(OTHER_NIC_ID, OTHER_MAC, OTHER_PORT_ID, false),
        },
    })
}

/// One HCS network adapter on the sample VMSwitch.
fn nic_json(instance_id: &str, mac: &str, port_id: &str, connected: bool) -> Value {
    json!({
        "InstanceId": instance_id,
        "MacAddress": mac,
        "SwitchId": SWITCH_ID,
        "PortId": port_id,
        "IsConnected": connected,
    })
}

/// The sample connected adapter with `field` replaced by `value`.
fn adapter_with(field: &str, value: Value) -> Value {
    let mut adapter = nic_json(NIC_ID, MAC_RAW, PORT_ID, true);
    adapter[field] = value;
    adapter
}

/// A `VirtualMachine` object that holds only the given network adapters.
fn vm_with_adapters(adapters: Value) -> Value {
    json!({ "Devices": { "NetworkAdapters": adapters } })
}

/// A `VirtualMachine` object with `count` connected adapters, each with its
/// own instance ID and port.
fn vm_with_numbered_adapters(count: usize) -> Value {
    let adapters: serde_json::Map<String, Value> = (0..count)
        .map(|n| {
            let id = format!("{n:08x}-1111-2222-3333-444444444444");
            let adapter = nic_json(&id, MAC_RAW, &id, true);
            (id, adapter)
        })
        .collect();

    vm_with_adapters(Value::Object(adapters))
}

/// An SCSI controller with one virtual disk on `lun`.
fn scsi_controller(lun: u32, path: &str) -> Value {
    json!({ "Attachments": { lun.to_string(): { "Type": "VirtualDisk", "Path": path } } })
}

/// A `VirtualMachine` object with `count` virtual disks on one controller.
fn vm_with_disks(count: usize) -> Value {
    let attachments: serde_json::Map<String, Value> = (0..count)
        .map(|lun| {
            let disk = json!({ "Type": "VirtualDisk", "Path": DISK_VHDX });
            (lun.to_string(), disk)
        })
        .collect();

    json!({ "Devices": { "Scsi": { "0": { "Attachments": attachments } } } })
}

// Test: Disk type detection for `.vhd` and `.vhdx` paths in both letter cases.
// Expected: `.vhdx` maps to VHDX and `.vhd` maps to VHD1, ignoring case.
#[test]
fn detect_disk_type_maps_extensions_in_any_case() {
    let cases = [
        (r"C:\a\disk.vhdx", vmservice::DiskType::ScsiDiskTypeVhdx),
        (r"C:\a\disk.VHDX", vmservice::DiskType::ScsiDiskTypeVhdx),
        (r"C:\a\disk.vhd", vmservice::DiskType::ScsiDiskTypeVhd1),
        (r"C:\a\disk.VHD", vmservice::DiskType::ScsiDiskTypeVhd1),
    ];

    for (path, expected) in cases {
        let detected = ScsiDiskConfig::detect_disk_type(Path::new(path)).expect(path);
        assert_eq!(detected, expected, "{path}");
    }
}

// Test: Disk type detection for an ISO image and a path without an extension.
// Expected: Both fail with an "unsupported disk image extension" error.
#[test]
fn detect_disk_type_rejects_other_images() {
    for path in [r"C:\a\image.iso", r"C:\a\noext"] {
        assert_error_contains(
            ScsiDiskConfig::detect_disk_type(Path::new(path)),
            ERR_DISK_EXTENSION,
        );
    }
}

// Test: MAC address parsing of colon, hyphen, and raw hex input.
// Expected: Every form displays as upper-case, hyphen-separated hex.
#[test]
fn mac_address_displays_every_accepted_form_canonically() {
    for accepted in ["00:15:5d:01:02:03", MAC_CANONICAL, MAC_RAW] {
        let parsed = MacAddress::parse(accepted).expect(accepted);
        assert_eq!(parsed.to_string(), MAC_CANONICAL, "{accepted}");
    }
}

// Test: MAC addresses with one structural defect each.
// Expected: Each is rejected with the error for its defect.
#[test]
fn mac_address_parse_rejects_malformed_values() {
    let cases = [
        ("00-15:5D-01-02-03", ERR_MAC_MIXED_SEPARATORS),
        ("00_15_5D_01_02_03", ERR_MAC_SEPARATOR),
        ("00-15-5D-01-02", ERR_MAC_LENGTH),
        ("ZZ-15-5D-01-02-03", ERR_MAC_NON_HEX),
        ("00-00-00-00-00-00", ERR_MAC_RESERVED),
        ("000000000000", ERR_MAC_RESERVED),
        ("FF-FF-FF-FF-FF-FF", ERR_MAC_RESERVED),
        ("ffffffffffff", ERR_MAC_RESERVED),
    ];

    for (mac, expected) in cases {
        assert_error_contains(MacAddress::parse(mac), expected);
    }
}

// Test: MAC addresses with multi-byte characters or a signed octet.
// Expected: They are rejected without a panic. A multi-byte character never
// splits a slice, and a leading '+' is not accepted as part of an octet.
#[test]
fn mac_address_parse_rejects_non_ascii_and_signed_octets() {
    let cases = [
        // 12 bytes: slicing at byte 2 would split a multi-byte character.
        ("aéaéaéaé", ERR_MAC_NON_ASCII),
        // 17 bytes: the first octet is one multi-byte character.
        ("é:15:5D:AA:BB:CC", ERR_MAC_NON_ASCII),
        // `u8::from_str_radix` accepts a leading '+', so "+0" would read as 00.
        ("+0-15-5D-AA-BB-CC", ERR_MAC_NON_HEX),
        ("00-15-5D-AA-BB-+C", ERR_MAC_NON_HEX),
        ("+0155daabbcc", ERR_MAC_NON_HEX),
    ];

    for (mac, expected) in cases {
        assert_error_contains(MacAddress::parse(mac), expected);
    }
}

// Test: GUID parsing of a braced GUID and of the all-zero GUID.
// Expected: The braced GUID parses to its value and the all-zero GUID fails.
#[test]
fn parse_non_zero_guid_accepts_braces_and_rejects_all_zero() {
    let braced = format!("{{{NIC_ID}}}");

    assert_eq!(parse_non_zero_guid(&braced).expect("braced"), guid(NIC_ID));
    assert_error_contains(parse_non_zero_guid(ZERO_GUID), ERR_ZERO_GUID);
}

// Test: Parsing the sample document with the sample host parameters.
// Expected: The config carries the host values and the topology unchanged.
#[test]
fn config_carries_host_parameters_and_topology() {
    let cfg = parse(sample_vm()).expect("sample VM parses");

    assert_eq!(cfg.trace.vm_id, VM_ID);
    assert_eq!(cfg.openvmm_path, Path::new(OPENVMM_PATH));
    assert_eq!(cfg.firmware_path, Path::new(FIRMWARE_PATH));
    assert_eq!(cfg.log_directory, Path::new(LOG_DIRECTORY));
    assert_eq!(cfg.memory_mb, MEMORY_MB);
    assert_eq!(cfg.processor_count, PROCESSOR_COUNT);
}

// Test: Documents that omit or zero the memory size or the processor count.
// Expected: Each is rejected, as HCS and vmwp do; there are no defaults.
#[test]
fn missing_or_zero_topology_is_rejected() {
    let cases = [
        (json!({}), ERR_ZERO_MEMORY),
        (json!({ "Processor": { "Count": 1 } }), ERR_ZERO_MEMORY),
        (
            json!({ "Memory": { "SizeInMB": 0 }, "Processor": { "Count": 1 } }),
            ERR_ZERO_MEMORY,
        ),
        (json!({ "Memory": { "SizeInMB": 1 } }), ERR_ZERO_PROCESSORS),
        (
            json!({ "Memory": { "SizeInMB": 1 }, "Processor": { "Count": 0 } }),
            ERR_ZERO_PROCESSORS,
        ),
    ];

    assert_error_contains(parse_exact(json!({})), ERR_ZERO_MEMORY);
    for (topology, expected) in cases {
        assert_error_contains(
            parse_exact(json!({ "ComputeTopology": topology })),
            expected,
        );
    }
}

// Test: The create request built from the sample document.
// Expected: The log ID is the VM ID, and the memory size and processor count
// are the document's values.
#[test]
fn request_carries_log_id_memory_and_processors() {
    let request = parse(sample_vm())
        .expect("sample VM parses")
        .to_create_vm_request(SerialPipeRoles::default())
        .expect("valid request");
    let vm = request.config.expect("vm config");

    assert_eq!(request.log_id, VM_ID);
    assert_eq!(vm.memory_config.expect("memory").memory_mb, MEMORY_MB);
    let processors = vm.processor_config.expect("processors");
    assert_eq!(processors.processor_count, PROCESSOR_COUNT);
}

// Test: `StopOnReset` set to true and to false.
// Expected: True makes a guest reset halt the VM; false sends no power actions.
#[test]
fn stop_on_reset_selects_the_halt_reset_action() {
    let mut vm = sample_vm();

    let halting = translate(vm.clone());
    let actions = halting.guest_power_actions.expect("power actions");
    assert_eq!(
        actions.reset,
        vmservice::vm_config::GuestPowerAction::Halt as i32
    );

    vm["StopOnReset"] = json!(false);
    assert!(translate(vm).guest_power_actions.is_none());
}

// Test: SMBIOS identity from the sample document.
// Expected: The request carries the manufacturer, product name, and UUID.
#[test]
fn request_carries_smbios_system_identity() {
    let vm = translate(sample_vm());

    let system = vm.smbios_config.expect("smbios").system.expect("system");
    assert_eq!(system.manufacturer.as_deref(), Some(SMBIOS_MANUFACTURER));
    assert_eq!(system.product_name.as_deref(), Some(SMBIOS_PRODUCT_NAME));
    assert_eq!(system.uuid.as_deref(), Some(SMBIOS_UUID));
}

// Test: `BiosGUID` and `BiosSerialNumber`, alone, next to `SystemInformation`,
// and next to empty or unusable `SystemInformation` values.
// Expected: They fill in a missing, empty, all-zero, or malformed UUID and a
// missing or empty serial number, and `SystemInformation` takes precedence
// when it sets usable values.
#[test]
fn smbios_prefers_system_information_over_legacy_bios_fields() {
    let mut chipset = json!({ "BiosGUID": BIOS_GUID, "BiosSerialNumber": BIOS_SERIAL });

    let legacy = parse(json!({ "Chipset": chipset.clone() })).expect("legacy chipset");
    let smbios = legacy.smbios_system.expect("smbios");
    assert_eq!(smbios.uuid, Some(guid(BIOS_GUID)));
    assert_eq!(smbios.serial_number.as_deref(), Some(BIOS_SERIAL));

    chipset["SystemInformation"] = json!({ "UUID": SMBIOS_UUID, "SerialNumber": SYSTEM_SERIAL });
    let both = parse(json!({ "Chipset": chipset.clone() })).expect("both sources");
    let smbios = both.smbios_system.expect("smbios");
    assert_eq!(smbios.uuid, Some(guid(SMBIOS_UUID)));
    assert_eq!(smbios.serial_number.as_deref(), Some(SYSTEM_SERIAL));

    // Empty `SystemInformation` values do not hide the legacy fields.
    chipset["SystemInformation"] = json!({ "UUID": " ", "SerialNumber": "" });
    let empty = parse(json!({ "Chipset": chipset.clone() })).expect("empty system fields");
    let smbios = empty.smbios_system.expect("smbios");
    assert_eq!(smbios.uuid, Some(guid(BIOS_GUID)));
    assert_eq!(smbios.serial_number.as_deref(), Some(BIOS_SERIAL));

    // Neither does an all-zero or malformed `SystemInformation` UUID.
    for uuid in [ZERO_GUID, "not-a-guid"] {
        chipset["SystemInformation"] = json!({ "UUID": uuid });
        let unusable = parse(json!({ "Chipset": chipset.clone() })).expect(uuid);
        let smbios = unusable.smbios_system.expect("smbios");
        assert_eq!(smbios.uuid, Some(guid(BIOS_GUID)), "{uuid}");
    }
}

// Test: A malformed, all-zero, or blank SMBIOS UUID next to a manufacturer.
// Expected: The UUID is dropped without an error and the manufacturer is kept.
#[test]
fn unusable_smbios_uuid_is_dropped_and_other_fields_are_kept() {
    for uuid in ["not-a-guid", ZERO_GUID, "  "] {
        let system_information = json!({ "Manufacturer": SMBIOS_MANUFACTURER, "UUID": uuid });
        let vm = json!({ "Chipset": { "SystemInformation": system_information } });

        let smbios = parse(vm).expect(uuid).smbios_system.expect("kept");

        assert_eq!(smbios.manufacturer.as_deref(), Some(SMBIOS_MANUFACTURER));
        assert_eq!(smbios.uuid, None, "{uuid}");
    }
}

// Test: SMBIOS fields that are all empty strings.
// Expected: The config and the request carry no SMBIOS override.
#[test]
fn empty_smbios_fields_send_no_override() {
    let system_information = json!({ "Manufacturer": "", "ProductName": "", "UUID": "" });
    let vm = json!({ "Chipset": { "SystemInformation": system_information } });

    assert!(parse(vm.clone()).expect("empty").smbios_system.is_none());
    assert!(translate(vm).smbios_config.is_none());
}

// Test: Virtual disk, ISO, and path-less attachments on one SCSI controller.
// Expected: The request carries the two virtual disks with their image types
// and read-only flags. The ISO and the path-less attachment are skipped.
#[test]
fn request_carries_virtual_disks_and_skips_other_attachments() {
    let devices = translate(sample_vm()).devices_config.expect("devices");

    let summary: Vec<_> = devices
        .scsi_disks
        .iter()
        .map(|d| {
            (
                d.controller,
                d.lun,
                d.host_path.as_str(),
                d.r#type,
                d.read_only,
            )
        })
        .collect();
    let vhdx = vmservice::DiskType::ScsiDiskTypeVhdx as i32;
    let vhd1 = vmservice::DiskType::ScsiDiskTypeVhd1 as i32;
    assert_eq!(
        summary,
        [(0, 0, DISK_VHDX, vhdx, false), (0, 1, DISK_VHD, vhd1, true)]
    );
}

// Test: Controller keys "0" and "2" next to two GUID-like keys.
// Expected: The GUID-like keys take the unused indexes 1 and 3, in key order,
// so the first disk off controller 0 is the one on "guid-a", at controller 1.
// It is rejected, because the server has one SCSI controller.
#[test]
fn non_numeric_scsi_controller_keys_take_unused_indexes_in_key_order() {
    let [a, b, c, d] = KEYED_DISKS;
    let vm = json!({ "Devices": { "Scsi": {
        "0": scsi_controller(0, a),
        "2": scsi_controller(1, b),
        "guid-a": scsi_controller(2, c),
        "guid-b": scsi_controller(3, d),
    } } });

    assert_error_contains(
        parse(vm),
        "SCSI disk at controller=1 lun=2 is not supported",
    );
}

// Test: One SCSI controller with a GUID-like key, and one keyed "1".
// Expected: The GUID-keyed controller becomes controller 0 and is accepted.
// The controller keyed "1" is rejected rather than moved to controller 0,
// which would change the storage layout the guest sees.
#[test]
fn only_scsi_controller_zero_is_accepted() {
    let [a, ..] = KEYED_DISKS;
    let vm = json!({ "Devices": { "Scsi": { "guid-a": scsi_controller(1, a) } } });
    let cfg = parse(vm).expect("valid config");
    let slots: Vec<_> = cfg
        .scsi_disks
        .iter()
        .map(|disk| (disk.controller, disk.lun))
        .collect();
    assert_eq!(slots, [(0, 1)]);

    let vm = json!({ "Devices": { "Scsi": { "1": scsi_controller(0, a) } } });
    assert_error_contains(parse(vm), ERR_SCSI_CONTROLLER);
}

// Test: Two disks at LUN 0 on controller keys "0" and "00", which both mean
// index 0.
// Expected: The second disk is rejected.
#[test]
fn two_disks_at_one_scsi_lun_are_rejected() {
    let vm = json!({ "Devices": { "Scsi": {
        "0": scsi_controller(0, DISK_VHDX),
        "00": scsi_controller(0, DISK_VHD),
    } } });

    assert_error_contains(parse(vm), ERR_DUPLICATE_LUN);
}

// Test: A SCSI disk with a relative path.
// Expected: It is rejected, because `openvmm.exe` would resolve it in its own
// working directory rather than the host's.
#[test]
fn relative_scsi_disk_path_is_rejected() {
    let vm = json!({ "Devices": { "Scsi": { "0": scsi_controller(0, "disk.vhdx") } } });

    assert_error_contains(parse(vm), "scsi_disks[0].host_path must be absolute");
}

// Test: A disk at LUN 255 and a disk at LUN 256.
// Expected: LUN 255 is accepted and LUN 256 is rejected, because the server's
// LUN is 8 bits.
#[test]
fn scsi_lun_above_eight_bits_is_rejected() {
    let at_limit = json!({ "Devices": { "Scsi": { "0": scsi_controller(255, DISK_VHDX) } } });
    let cfg = parse(at_limit).expect("LUN 255");
    assert_eq!(cfg.scsi_disks[0].lun, 255);

    let over = json!({ "Devices": { "Scsi": { "0": scsi_controller(256, DISK_VHDX) } } });
    assert_error_contains(parse(over), ERR_LUN_RANGE);
}

// Test: A virtual disk attachment whose path is an ISO image.
// Expected: The document is rejected with an error that names the slot.
#[test]
fn virtual_disk_with_an_unsupported_image_is_rejected() {
    let vm = json!({ "Devices": { "Scsi": { "0": scsi_controller(0, ISO_IMAGE) } } });

    assert_error_contains(parse(vm.clone()), ERR_SCSI_DISK_PATH);
    assert_error_contains(parse(vm), ERR_DISK_EXTENSION);
}

// Test: A LUN key that is not a number.
// Expected: The document is rejected with an "invalid SCSI LUN key" error.
#[test]
fn non_numeric_scsi_lun_key_is_rejected() {
    let attachments = json!({ "lun-a": { "Type": "VirtualDisk", "Path": DISK_VHDX } });
    let vm = json!({ "Devices": { "Scsi": { "0": { "Attachments": attachments } } } });

    assert_error_contains(parse(vm), ERR_BAD_LUN_KEY);
}

// Test: SCSI disk counts at and one above the limit.
// Expected: The limit is accepted and one more disk is rejected.
#[test]
fn scsi_disk_count_over_the_limit_is_rejected() {
    let at_limit = parse(vm_with_disks(MAX_SCSI_DISKS)).expect("at the limit");

    assert_eq!(at_limit.scsi_disks.len(), MAX_SCSI_DISKS);
    assert_error_contains(parse(vm_with_disks(MAX_SCSI_DISKS + 1)), ERR_TOO_MANY_DISKS);
}

// Test: One connected and one disconnected adapter in the sample document.
// Expected: Only the connected adapter is sent, as a VMBus NIC on a DirectIO
// port with a canonical MAC address.
#[test]
fn request_carries_connected_nic_on_a_dio_port() {
    let devices = translate(sample_vm()).devices_config.expect("devices");
    let nics = devices.nic_config;

    assert_eq!(nics.len(), 1);
    assert_eq!(nics[0].nic_id, NIC_ID);
    assert_eq!(nics[0].mac_address, MAC_CANONICAL);
    assert_eq!(nics[0].frontend, vmservice::NicFrontend::Vmbus as i32);
    match nics[0].backend.as_ref().expect("backend") {
        vmservice::nic_config::Backend::Dio(dio) => {
            assert_eq!(dio.switch_id, SWITCH_ID);
            assert_eq!(dio.port_id, PORT_ID);
        }
        other => panic!("unexpected NIC backend: {other:?}"),
    }
}

// Test: Adapters that are disconnected, lack a switch, or name an all-zero
// switch or port.
// Expected: Each is skipped without an error.
#[test]
fn adapters_without_a_usable_switch_port_are_skipped() {
    let skipped = [
        adapter_with("IsConnected", json!(false)),
        adapter_with("SwitchId", json!(null)),
        adapter_with("SwitchId", json!(ZERO_GUID)),
        adapter_with("PortId", json!(ZERO_GUID)),
    ];

    for adapter in skipped {
        let vm = vm_with_adapters(json!({ NIC_ID: adapter.clone() }));

        let cfg = parse(vm).expect("skipped, not rejected");

        assert!(cfg.nics.is_empty(), "{adapter}");
    }
}

// Test: A connected adapter without an `InstanceId`.
// Expected: The adapter key becomes the NIC ID.
#[test]
fn nic_without_an_instance_id_uses_the_adapter_key() {
    let adapter = adapter_with("InstanceId", json!(null));

    let cfg = parse(vm_with_adapters(json!({ NIC_ID: adapter }))).expect("key is used");

    assert_eq!(cfg.nics[0].nic_id, guid(NIC_ID));
}

// Test: Connected adapters with a missing MAC address, a malformed MAC
// address, or an all-zero instance ID.
// Expected: Each is rejected with an error that names the field.
#[test]
fn connected_adapters_with_bad_fields_are_rejected() {
    let cases = [
        (adapter_with("MacAddress", json!(null)), ERR_NIC_MISSING_MAC),
        (
            adapter_with("MacAddress", json!("not-a-mac")),
            ERR_NIC_BAD_MAC,
        ),
        (
            adapter_with("InstanceId", json!(ZERO_GUID)),
            ERR_NIC_BAD_INSTANCE_ID,
        ),
    ];

    for (adapter, expected) in cases {
        let vm = vm_with_adapters(json!({ NIC_ID: adapter }));

        assert_error_contains(parse(vm), expected);
    }
}

// Test: Two adapters with different IDs on the same VMSwitch port.
// Expected: The document is rejected as a duplicate port.
#[test]
fn two_nics_on_one_switch_port_are_rejected() {
    let vm = vm_with_adapters(json!({
        "a": nic_json(NIC_ID, MAC_RAW, PORT_ID, true),
        "b": nic_json(OTHER_NIC_ID, OTHER_MAC, PORT_ID, true),
    }));

    assert_error_contains(parse(vm), ERR_DUPLICATE_PORT);
}

// Test: Two adapters with the same instance ID on different ports.
// Expected: The document is rejected as a duplicate NIC ID.
#[test]
fn two_nics_with_one_instance_id_are_rejected() {
    let vm = vm_with_adapters(json!({
        "a": nic_json(NIC_ID, MAC_RAW, PORT_ID, true),
        "b": nic_json(NIC_ID, OTHER_MAC, OTHER_PORT_ID, true),
    }));

    assert_error_contains(parse(vm), ERR_DUPLICATE_NIC_ID);
}

// Test: Adapter counts at and one above the limit.
// Expected: The limit is accepted and one more adapter is rejected.
#[test]
fn nic_count_over_the_limit_is_rejected() {
    let at_limit = parse(vm_with_numbered_adapters(MAX_NIC_COUNT)).expect("at the limit");

    assert_eq!(at_limit.nics.len(), MAX_NIC_COUNT);
    assert_error_contains(
        parse(vm_with_numbered_adapters(MAX_NIC_COUNT + 1)),
        ERR_TOO_MANY_NICS,
    );
}

// Test: Each known Secure Boot template ID, the all-zero ID, and an empty ID.
// Expected: Known IDs turn Secure Boot on with their template. The all-zero
// and empty IDs leave it off.
#[test]
fn secure_boot_template_ids_select_the_matching_template() {
    let uefi_ca = SecureBootTemplate::MicrosoftUefiCertificateAuthority;
    let cases = [
        (
            TEMPLATE_ID_WINDOWS,
            true,
            SecureBootTemplate::MicrosoftWindows,
        ),
        (TEMPLATE_ID_UEFI_CA, true, uefi_ca),
        (TEMPLATE_ID_SHIELDED_VM, true, uefi_ca),
        (ZERO_GUID, false, SecureBootTemplate::None),
        ("", false, SecureBootTemplate::None),
    ];

    for (id, enabled, template) in cases {
        let vm = json!({ "Chipset": { "Uefi": { "SecureBootTemplateId": id } } });

        let cfg = parse(vm).expect(id);

        let actual = (cfg.secure_boot_enabled, cfg.secure_boot_template);
        assert_eq!(actual, (enabled, template), "{id}");
    }
}

// Test: A Secure Boot template ID that Hyper-V does not define.
// Expected: The document is rejected, so a VM never starts with a weaker
// policy than the host asked for.
#[test]
fn unknown_secure_boot_template_is_rejected() {
    let vm = json!({ "Chipset": { "Uefi": { "SecureBootTemplateId": TEMPLATE_ID_UNKNOWN } } });

    assert_error_contains(parse(vm), ERR_SECURE_BOOT_TEMPLATE);
}

// Test: The boot configuration built for the sample document.
// Expected: UEFI boot with the firmware path, Secure Boot on, and the
// Microsoft Windows template.
#[test]
fn request_carries_the_uefi_boot_config() {
    match translate(sample_vm()).boot_config.expect("boot") {
        vmservice::vm_config::BootConfig::Uefi(uefi) => {
            assert_eq!(uefi.firmware_path, FIRMWARE_PATH);
            assert!(uefi.secure_boot_enabled);
            let variables = uefi.initial_variables.expect("initial variables");
            assert_eq!(
                variables.secure_boot_template,
                WireTemplate::MicrosoftWindows as i32
            );
        }
        other => panic!("unexpected boot config: {other:?}"),
    }
}

// Test: COM1 and COM2 from the sample document.
// Expected: COM1 is port 0 and COM2 is port 1, each on its document pipe.
// Neither connects as a client.
#[test]
fn request_carries_com1_and_com2_pipes() {
    let serial = translate(sample_vm()).serial_config.expect("serial");

    let summary: Vec<_> = serial
        .ports
        .iter()
        .map(|p| (p.port, p.socket_path.as_str(), p.connect))
        .collect();
    assert_eq!(summary, [(0, COM1_PIPE, false), (1, COM2_PIPE, false)]);
}

// Test: Requests where only one port connects as a client.
// Expected: Each port's role applies to that port only.
#[test]
fn client_role_applies_per_port() {
    let cases = [
        (
            SerialPipeRole::Client,
            SerialPipeRole::Server,
            [true, false],
        ),
        (
            SerialPipeRole::Server,
            SerialPipeRole::Client,
            [false, true],
        ),
    ];

    for (com1, com2, expected) in cases {
        let serial = translate_with_roles(sample_vm(), SerialPipeRoles { com1, com2 })
            .serial_config
            .expect("serial");

        let connects: Vec<_> = serial.ports.iter().map(|p| p.connect).collect();
        assert_eq!(connects, expected, "{com1:?} {com2:?}");
    }
}

// Test: A document that configures only COM2.
// Expected: The request has only port 1, on the document's pipe.
#[test]
fn com2_without_com1_yields_only_port_1() {
    let vm = json!({ "Devices": { "ComPorts": { "1": { "NamedPipe": COM2_PIPE } } } });
    let serial = translate(vm).serial_config.expect("serial");

    let summary: Vec<_> = serial
        .ports
        .iter()
        .map(|p| (p.port, p.socket_path.as_str()))
        .collect();
    assert_eq!(summary, [(1, COM2_PIPE)]);
}

// Test: A document without a `Devices` object.
// Expected: The request has no devices configuration and no serial ports.
#[test]
fn document_without_devices_yields_no_devices_or_serial_config() {
    let request = parse(json!({}))
        .expect("Devices is optional")
        .to_create_vm_request(SerialPipeRoles::default())
        .expect("valid request");
    let vm = request.config.expect("vm config");

    assert!(vm.devices_config.is_none());
    assert!(vm.serial_config.is_none());
}

// Test: `vm_id` values that could escape `log_directory` or break file and
// pipe names, an empty `vm_id`, and values that are not plain GUIDs.
// Expected: Each is rejected with the `vm_id` format error.
#[test]
fn vm_id_must_be_a_plain_guid() {
    let braced = format!("{{{VM_ID}}}");
    let bad_ids = [
        r"..\escape",
        "a/b",
        "vm id",
        "id\0null",
        "",
        "not-a-guid",
        &braced,
        // Right length, but a hyphen is moved.
        "921FBD7E0-437-4136-A386-B25AC2F562FF",
        // Right length, but one digit is not hex.
        "921FBD7E-0437-4136-A386-B25AC2F562FG",
    ];

    for bad_id in bad_ids {
        let mut host = sample_host();
        host.vm_id = bad_id.to_owned();

        assert_error_contains(parse_with_host(host), ERR_VM_ID);
    }
}

// Test: A `vm_id` in upper case and in lower case.
// Expected: Both are accepted.
#[test]
fn vm_id_accepts_either_case() {
    assert!(validate_vm_id(VM_ID).is_ok());
    assert!(validate_vm_id(&VM_ID.to_lowercase()).is_ok());
}

// Test: COM1 and COM2 pipe names outside the local `\\.\pipe\` namespace,
// including a remote pipe.
// Expected: Each is rejected with the error that names the port's path.
#[test]
fn com_pipe_validation_rejects_names_outside_the_pipe_namespace() {
    let bad_pipes = [
        r"C:\Windows\System32\drivers\etc\hosts",
        r"\\.\pipe\",
        r"\\.\pipe\..\escape",
        r"\\server\pipe\vmpipe",
    ];

    for (port, expected) in [("0", ERR_COM1_PIPE), ("1", ERR_COM2_PIPE)] {
        for bad_pipe in bad_pipes {
            let vm = json!({ "Devices": { "ComPorts": { port: { "NamedPipe": bad_pipe } } } });

            assert_error_contains(parse(vm), expected);
        }
    }
}

// Test: An empty `openvmm_path`, `firmware_path`, and `log_directory`.
// Expected: Each is rejected with an error that names the empty field.
#[test]
fn validate_rejects_empty_host_paths() {
    let clear_fields: [(&str, fn(&mut HostLaunchParams)); 3] = [
        ("openVmmPath", |host| host.openvmm_path = PathBuf::new()),
        ("firmwarePath", |host| host.firmware_path = PathBuf::new()),
        ("logDirectory", |host| host.log_directory = PathBuf::new()),
    ];

    for (field, clear) in clear_fields {
        let mut host = sample_host();
        clear(&mut host);

        let expected = format!("{field} must not be empty");
        assert_error_contains(parse_with_host(host), &expected);
    }
}

// Test: A relative `openvmm_path`, `firmware_path`, and `log_directory`.
// Expected: Each is rejected. The first two must name a fixed host file, and
// `openvmm.exe` would resolve a relative socket path under `log_directory` in
// its own working directory, not the host's.
#[test]
fn validate_rejects_relative_host_paths() {
    let mut host = sample_host();
    host.openvmm_path = PathBuf::from("openvmm.exe");
    assert_error_contains(parse_with_host(host), "openVmmPath must be absolute");

    let mut host = sample_host();
    host.firmware_path = PathBuf::from("MSVM.fd");
    assert_error_contains(parse_with_host(host), "firmwarePath must be absolute");

    let mut host = sample_host();
    host.log_directory = PathBuf::from("logs");
    assert_error_contains(parse_with_host(host), "logDirectory must be absolute");
}

// Test: A `log_directory` that contains a comma.
// Expected: It is rejected, because `openvmm.exe` splits its `--rpc` argument,
// which carries the socket path, at every comma.
#[test]
fn log_directory_with_a_comma_is_rejected() {
    let mut host = sample_host();
    host.log_directory = PathBuf::from(r"C:\logs,transport=grpc");

    assert_error_contains(parse_with_host(host), ERR_LOG_DIR_COMMA);
}

// Test: Host paths and a SCSI disk path that are not valid UTF-8.
// Expected: A bad `log_directory` or `firmware_path` is rejected while
// parsing. A bad disk path set after parsing is rejected when the request is
// built.
#[test]
fn non_utf8_paths_are_rejected() {
    // Absolute, so that only the UTF-8 check can fail.
    let mut wide: Vec<u16> = r"C:\".encode_utf16().collect();
    wide.push(UNPAIRED_SURROGATE);
    let bad_path = PathBuf::from(OsString::from_wide(&wide));

    let mut host = sample_host();
    host.log_directory = bad_path.clone();
    assert_error_contains(parse_with_host(host), ERR_LOG_DIR_UTF8);

    let mut host = sample_host();
    host.firmware_path = bad_path.clone();
    assert_error_contains(parse_with_host(host), ERR_FIRMWARE_UTF8);

    let mut cfg = parse(sample_vm()).expect("sample VM parses");
    cfg.scsi_disks[0].host_path = bad_path;
    assert_error_contains(
        cfg.to_create_vm_request(SerialPipeRoles::default()),
        ERR_SCSI_PATH_UTF8,
    );
}

// Test: A parsed config whose memory size or processor count is set to zero
// before the request is built.
// Expected: Building the request validates the config again and rejects it.
#[test]
fn building_a_request_revalidates_the_config() {
    let mut cfg = parse(sample_vm()).expect("sample VM parses");

    cfg.memory_mb = 0;
    assert_error_contains(
        cfg.to_create_vm_request(SerialPipeRoles::default()),
        ERR_ZERO_MEMORY,
    );

    cfg.memory_mb = MEMORY_MB;
    cfg.processor_count = 0;
    assert_error_contains(
        cfg.to_create_vm_request(SerialPipeRoles::default()),
        ERR_ZERO_PROCESSORS,
    );
}

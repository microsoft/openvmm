// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for `parse_hcs_virtual_machine`: field mapping, schema version
//! checks, the payload size limit, and the byte order mark.

use super::*;
use crate::error::ErrorChain;
use serde_json::Value;
use serde_json::json;
use test_with_tracing::test;

/// Schema major version that Windows emits (`SchemaVersion 2.x`).
const SPEC_SCHEMA_MAJOR: u32 = 2;
const SCHEMA_MINOR: u32 = 5;
/// A minor version that no Windows release has shipped.
const FUTURE_MINOR: u32 = 99;

/// UTF-8 byte order mark, as defined by Unicode.
const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

const MEMORY_MB: u64 = 2048;
const LOW_MMIO_GAP_MB: u64 = 1024;
const PROCESSOR_COUNT: u32 = 2;

const TEMPLATE_ID: &str = "1734c6e8-3154-4dda-ba5f-a874cc483422";
const SYSTEM_UUID: &str = "e94c55c6-4154-4177-9d40-9c0c024fba4f";
const SYSTEM_SERIAL: &str = "system-serial";
const SYSTEM_FAMILY: &str = "system-family";
const SYSTEM_MANUFACTURER: &str = "Microsoft Corporation";
const SYSTEM_PRODUCT: &str = "Virtual Machine";
const SYSTEM_SKU: &str = "system-sku";
const SYSTEM_VERSION: &str = "7.0";
const BIOS_SERIAL: &str = "bios-serial";
const BIOS_GUID: &str = "11111111-2222-3333-4444-555555555555";

const COM1_PIPE: &str = r"\\.\pipe\GuestBvtWin-com1";
const VIRTUAL_DISK: &str = "VirtualDisk";
const DISK_VHDX: &str = r"C:\TestVM\GuestBvtWin.vhdx";
const DISK_VHD: &str = r"C:\TestVM\data.vhd";
const NIC_ID: &str = "56074c8d-9524-450b-af92-88bc151de29b";
const MAC_ADDRESS: &str = "00-15-5D-C8-AF-02";
const SWITCH_ID: &str = "def182b5-07a4-40d1-945b-9cf05745f39c";
const PORT_ID: &str = "f604bcb3-6204-45dd-994a-b4d372800b66";

const ERR_EMPTY: &str = "vmConfigJson must not be empty";
const ERR_TOO_LARGE: &str = "exceeds maximum allowed";
const ERR_MALFORMED: &str = "failed to parse HCS ComputeSystem JSON";
const ERR_NO_VIRTUAL_MACHINE: &str = "missing required 'VirtualMachine' object";

/// Serializes `document` into the bytes that the adapter receives.
fn to_bytes(document: Value) -> Vec<u8> {
    serde_json::to_vec(&document).expect("serialize test document")
}

/// The smallest document that the parser accepts.
fn minimal_document() -> Vec<u8> {
    to_bytes(json!({ "VirtualMachine": {} }))
}

/// A document with the given schema version and an empty `VirtualMachine`.
fn document_with_schema(major: u32, minor: u32) -> Vec<u8> {
    to_bytes(json!({
        "SchemaVersion": { "Major": major, "Minor": minor },
        "VirtualMachine": {},
    }))
}

/// A document in the shape that the Hyper-V management service emits. It
/// also carries fields that the adapter does not model.
fn vmms_style_document() -> Value {
    json!({
        "Owner": "VMMS",
        "SchemaVersion": { "Major": SPEC_SCHEMA_MAJOR, "Minor": SCHEMA_MINOR },
        "VirtualMachine": {
            "StopOnReset": true,
            "DisplayName": "GuestBvtWin",
            "ComputeTopology": sample_topology(),
            "Chipset": sample_chipset(),
            "Devices": sample_devices(),
        },
    })
}

fn sample_topology() -> Value {
    json!({
        "Memory": { "SizeInMB": MEMORY_MB, "LowMmioGapInMB": LOW_MMIO_GAP_MB },
        "Processor": { "Count": PROCESSOR_COUNT, "ExposeVirtualizationExtensions": false },
    })
}

fn sample_chipset() -> Value {
    json!({
        "Uefi": { "SecureBootTemplateId": TEMPLATE_ID, "Console": "ComPort1" },
        "SystemInformation": {
            "UUID": SYSTEM_UUID,
            "SerialNumber": SYSTEM_SERIAL,
            "Family": SYSTEM_FAMILY,
            "Manufacturer": SYSTEM_MANUFACTURER,
            "ProductName": SYSTEM_PRODUCT,
            "SKUNumber": SYSTEM_SKU,
            "Version": SYSTEM_VERSION,
        },
        "BiosSerialNumber": BIOS_SERIAL,
        "BiosGUID": BIOS_GUID,
    })
}

fn sample_devices() -> Value {
    json!({
        "VideoMonitor": { "HorizontalResolution": 1024, "VerticalResolution": 768 },
        "ComPorts": { "0": { "NamedPipe": COM1_PIPE } },
        "Scsi": { "0": { "Attachments": {
            "0": { "Type": VIRTUAL_DISK, "Path": DISK_VHDX },
            "1": { "Type": VIRTUAL_DISK, "Path": DISK_VHD, "ReadOnly": true },
        } } },
        "NetworkAdapters": { NIC_ID: {
            "InstanceId": NIC_ID,
            "MacAddress": MAC_ADDRESS,
            "SwitchId": SWITCH_ID,
            "PortId": PORT_ID,
            "IsConnected": true,
        } },
    })
}

/// Parses [`vmms_style_document`] and returns its `VirtualMachine`.
fn sample_vm() -> HcsVirtualMachine {
    parse_hcs_virtual_machine(&to_bytes(vmms_style_document())).expect("sample document parses")
}

/// Asserts that parsing `json` fails with an error containing `expected`.
#[track_caller]
fn assert_parse_error(json: &[u8], expected: &str) {
    let message = match parse_hcs_virtual_machine(json) {
        Ok(_) => panic!("expected an error containing {expected:?}, got success"),
        Err(err) => ErrorChain(&err).to_string(),
    };

    assert!(
        message.contains(expected),
        "expected {expected:?} in error: {message}"
    );
}

// Test: Parsing a VMMS-style document for the reset policy, the memory
// size and the processor count.
// Expected: Each value is read from its HCS field.
#[test]
fn parse_reads_reset_policy_and_topology() {
    let vm = sample_vm();
    assert!(vm.stop_on_reset);

    let topology = vm.compute_topology.expect("ComputeTopology");
    assert_eq!(topology.memory.expect("Memory").size_in_mb, Some(MEMORY_MB));
    assert_eq!(
        topology.processor.expect("Processor").count,
        Some(PROCESSOR_COUNT)
    );
}

// Test: Parsing the chipset section of a VMMS-style document.
// Expected: The Secure Boot template, every SMBIOS system field and both
// legacy BIOS fields are read, including the renamed `UUID`, `SKUNumber`
// and `BiosGUID` fields.
#[test]
fn parse_reads_chipset_fields() {
    let chipset = sample_vm().chipset.expect("Chipset");

    let uefi = chipset.uefi.expect("Uefi");
    assert_eq!(uefi.secure_boot_template_id.as_deref(), Some(TEMPLATE_ID));

    let system = chipset.system_information.expect("SystemInformation");
    assert_eq!(system.uuid.as_deref(), Some(SYSTEM_UUID));
    assert_eq!(system.serial_number.as_deref(), Some(SYSTEM_SERIAL));
    assert_eq!(system.family.as_deref(), Some(SYSTEM_FAMILY));
    assert_eq!(system.manufacturer.as_deref(), Some(SYSTEM_MANUFACTURER));
    assert_eq!(system.product_name.as_deref(), Some(SYSTEM_PRODUCT));
    assert_eq!(system.sku_number.as_deref(), Some(SYSTEM_SKU));
    assert_eq!(system.version.as_deref(), Some(SYSTEM_VERSION));

    assert_eq!(chipset.bios_serial_number.as_deref(), Some(BIOS_SERIAL));
    assert_eq!(chipset.bios_guid.as_deref(), Some(BIOS_GUID));
}

// Test: Parsing the COM port and SCSI sections of a VMMS-style document.
// Expected: COM1 keeps its pipe path, and each SCSI attachment keeps its
// type, path and read-only flag.
#[test]
fn parse_reads_com_port_and_scsi_attachments() {
    let devices = sample_vm().devices.expect("Devices");
    assert_eq!(
        devices.com_ports["0"].named_pipe.as_deref(),
        Some(COM1_PIPE)
    );

    let attachments = &devices.scsi["0"].attachments;
    assert_eq!(attachments.len(), 2);

    let os_disk = &attachments["0"];
    assert_eq!(os_disk.attachment_type.as_deref(), Some(VIRTUAL_DISK));
    assert_eq!(os_disk.path.as_deref(), Some(DISK_VHDX));
    assert!(!os_disk.read_only);

    let data_disk = &attachments["1"];
    assert_eq!(data_disk.path.as_deref(), Some(DISK_VHD));
    assert!(data_disk.read_only);
}

// Test: Parsing the network adapter section of a VMMS-style document.
// Expected: The adapter keeps its instance ID, MAC address, VMSwitch,
// port and connection state.
#[test]
fn parse_reads_network_adapter_fields() {
    let devices = sample_vm().devices.expect("Devices");
    assert_eq!(devices.network_adapters.len(), 1);

    let nic = &devices.network_adapters[NIC_ID];
    assert_eq!(nic.instance_id.as_deref(), Some(NIC_ID));
    assert_eq!(nic.mac_address.as_deref(), Some(MAC_ADDRESS));
    assert_eq!(nic.switch_id.as_deref(), Some(SWITCH_ID));
    assert_eq!(nic.port_id.as_deref(), Some(PORT_ID));
    assert_eq!(nic.is_connected, Some(true));
}

// Test: A document that has unknown fields at several levels.
// Expected: The unknown fields are ignored and the known ones are read.
#[test]
fn unknown_fields_are_ignored() {
    let document = to_bytes(json!({
        "Owner": "VMMS",
        "FutureSection": { "Setting": 1 },
        "VirtualMachine": {
            "StopOnReset": true,
            "FutureSetting": "value",
            "ComputeTopology": { "Memory": { "SizeInMB": MEMORY_MB, "NewField": 1 } },
        },
    }));

    let vm = parse_hcs_virtual_machine(&document).expect("unknown fields are ignored");
    let memory = vm.compute_topology.expect("ComputeTopology").memory;

    assert!(vm.stop_on_reset);
    assert_eq!(memory.expect("Memory").size_in_mb, Some(MEMORY_MB));
}

// Test: A document that holds only an empty `VirtualMachine` object.
// Expected: It parses, and every optional section is unset.
#[test]
fn minimal_document_leaves_optional_fields_unset() {
    let vm = parse_hcs_virtual_machine(&minimal_document()).expect("minimal document parses");
    assert!(!vm.stop_on_reset);
    assert!(vm.compute_topology.is_none());
    assert!(vm.chipset.is_none());
    assert!(vm.devices.is_none());
}

// Test: Schema versions 2.0, 2.5 and a future 2.99.
// Expected: Every minor version of major version 2 is accepted.
#[test]
fn every_minor_version_of_schema_two_is_accepted() {
    for minor in [0, SCHEMA_MINOR, FUTURE_MINOR] {
        let document = document_with_schema(SPEC_SCHEMA_MAJOR, minor);

        parse_hcs_virtual_machine(&document).expect("schema 2.x is accepted");
    }
}

// Test: Schema versions with major version 1 and 3.
// Expected: Both are rejected with an error that names the version.
#[test]
fn other_schema_major_versions_are_rejected() {
    for major in [SPEC_SCHEMA_MAJOR - 1, SPEC_SCHEMA_MAJOR + 1] {
        let expected = format!("unsupported HCS SchemaVersion {major}.{SCHEMA_MINOR}");

        assert_parse_error(&document_with_schema(major, SCHEMA_MINOR), &expected);
    }
}

// Test: Documents without a `VirtualMachine` object.
// Expected: Each one is rejected, because `VirtualMachine` is required.
#[test]
fn document_without_a_virtual_machine_is_rejected() {
    let cases = [
        r#"{}"#,
        r#"{"SchemaVersion":{"Major":2,"Minor":5}}"#,
        r#"{"VirtualMachine":null}"#,
    ];

    for json in cases {
        assert_parse_error(json.as_bytes(), ERR_NO_VIRTUAL_MACHINE);
    }
}

// Test: An empty payload.
// Expected: It is rejected before any JSON parsing.
#[test]
fn empty_payload_is_rejected() {
    assert_parse_error(b"", ERR_EMPTY);
}

// Test: A payload of exactly the size limit and one of a single byte more.
// Expected: The payload at the limit parses and the larger one is rejected.
#[test]
fn payload_size_limit_is_inclusive() {
    let mut payload = minimal_document();
    payload.resize(MAX_HCS_JSON_BYTES, b' ');
    parse_hcs_virtual_machine(&payload).expect("payload at the limit parses");

    payload.push(b' ');
    assert_parse_error(&payload, ERR_TOO_LARGE);
}

// Test: A valid document that starts with a UTF-8 byte order mark.
// Expected: The byte order mark is skipped and the document parses.
#[test]
fn utf8_byte_order_mark_is_skipped() {
    let mut payload = BOM.to_vec();
    payload.extend_from_slice(&minimal_document());

    parse_hcs_virtual_machine(&payload).expect("document after the BOM parses");
}

// Test: Truncated JSON and a field of the wrong type.
// Expected: Both are rejected as unparsable.
#[test]
fn malformed_json_is_rejected() {
    let cases = [
        r#"{"VirtualMachine":"#,
        r#"{"VirtualMachine":{"StopOnReset":"yes"}}"#,
    ];

    for json in cases {
        assert_parse_error(json.as_bytes(), ERR_MALFORMED);
    }
}

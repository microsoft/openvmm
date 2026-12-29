// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Parser for the Windows HCS `ComputeSystem` JSON document that the host
//! passes to the adapter.
//!
//! The module has two parts:
//!
//! - Deserialization DTOs for the subset of the public HCS schema
//!   (`SchemaVersion 2.x`) that the adapter consumes. Unknown fields, such as
//!   `Owner`, `DisplayName`, `VideoMonitor`, `VMBus`, or future schema
//!   additions, are ignored so that newer Windows releases keep working.
//! - [`parse_hcs_virtual_machine`], which bounds the payload size, skips a
//!   UTF-8 byte order mark, checks the schema version, and returns the
//!   document's `VirtualMachine` object.
//!
//! The DTOs only describe the document. The `config` module turns them into
//! the worker configuration.

use serde::Deserialize;
use std::collections::BTreeMap;
use thiserror::Error;

/// Maximum accepted HCS JSON payload size (4 MiB).
pub const MAX_HCS_JSON_BYTES: usize = 4 * 1024 * 1024;

/// The only HCS schema major version that the adapter understands.
const HCS_SCHEMA_MAJOR: u32 = 2;

/// UTF-8 byte order mark that some JSON producers put at the start of a file.
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Top-level Windows HCS `ComputeSystem` JSON document.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct HcsComputeSystem {
    /// HCS schema version. Optional, but a present value must have major
    /// version 2.
    schema_version: Option<HcsSchemaVersion>,
    /// Virtual machine configuration payload. Required by
    /// [`parse_hcs_virtual_machine`].
    virtual_machine: Option<HcsVirtualMachine>,
}

/// HCS `SchemaVersion` (`Major.Minor`).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct HcsSchemaVersion {
    /// Major version. A document with any other major version is rejected.
    major: u32,
    /// Minor version. It only appears in error messages.
    minor: u32,
}

/// HCS `VirtualMachine` configuration object.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsVirtualMachine {
    /// When `true`, guest reset halts the VM instead of rebooting.
    pub stop_on_reset: bool,
    /// Processor and memory topology.
    pub compute_topology: Option<HcsComputeTopology>,
    /// Chipset, firmware/UEFI, and SMBIOS identity settings.
    pub chipset: Option<HcsChipset>,
    /// Virtual devices (SCSI, COM ports, synthetic network adapters, etc.).
    pub devices: Option<HcsDevices>,
}

/// HCS `ComputeTopology`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsComputeTopology {
    /// Guest memory settings.
    pub memory: Option<HcsMemory>,
    /// Virtual processor settings.
    pub processor: Option<HcsProcessor>,
}

/// HCS `ComputeTopology.Memory`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsMemory {
    /// Guest RAM size, in MB.
    #[serde(rename = "SizeInMB")]
    pub size_in_mb: Option<u64>,
}

/// HCS `ComputeTopology.Processor`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsProcessor {
    /// Number of virtual processors.
    pub count: Option<u32>,
}

/// HCS `VirtualMachine.Chipset`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsChipset {
    /// UEFI firmware settings.
    pub uefi: Option<HcsUefi>,
    /// SMBIOS system identity overrides.
    pub system_information: Option<HcsUefiSystemInformation>,
    /// Legacy BIOS serial number, used when `SystemInformation` has none.
    pub bios_serial_number: Option<String>,
    /// Legacy BIOS GUID, used as the SMBIOS UUID when `SystemInformation`
    /// has no `UUID`.
    #[serde(rename = "BiosGUID")]
    pub bios_guid: Option<String>,
}

/// HCS `Chipset.Uefi`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsUefi {
    /// Presence of a non-zero Secure Boot template GUID enables UEFI Secure
    /// Boot with the corresponding initial variable set.
    pub secure_boot_template_id: Option<String>,
}

/// HCS `Chipset.SystemInformation` (SMBIOS Type 1 identity overrides).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsUefiSystemInformation {
    /// SMBIOS system UUID.
    #[serde(rename = "UUID")]
    pub uuid: Option<String>,
    /// SMBIOS system serial number.
    pub serial_number: Option<String>,
    /// SMBIOS system family.
    pub family: Option<String>,
    /// SMBIOS system manufacturer.
    pub manufacturer: Option<String>,
    /// SMBIOS system product name.
    pub product_name: Option<String>,
    /// SMBIOS system SKU number.
    #[serde(rename = "SKUNumber")]
    pub sku_number: Option<String>,
    /// SMBIOS system version.
    pub version: Option<String>,
}

/// HCS `VirtualMachine.Devices`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsDevices {
    /// Map of SCSI controller key (index string or controller GUID) to
    /// controller config.
    pub scsi: BTreeMap<String, HcsScsiController>,
    /// Map of COM port index string (`"0"`, `"1"`, ...) to COM port config.
    /// The adapter uses ports `"0"` (COM1) and `"1"` (COM2).
    pub com_ports: BTreeMap<String, HcsComPort>,
    /// Map of adapter key (friendly name or GUID) to synthetic NIC config.
    pub network_adapters: BTreeMap<String, HcsNetworkAdapter>,
}

/// HCS `Devices.Scsi[controller]`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsScsiController {
    /// Map of LUN number string (`"0"`, `"1"`, ...) to disk attachment.
    pub attachments: BTreeMap<String, HcsScsiAttachment>,
}

/// HCS `Devices.Scsi[controller].Attachments[lun]`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsScsiAttachment {
    /// Attachment type. An absent type counts as `VirtualDisk`; any other type
    /// (such as `Iso`) is skipped.
    #[serde(rename = "Type")]
    pub attachment_type: Option<String>,
    /// Host path of the backing image file.
    pub path: Option<String>,
    /// Whether the guest sees the disk as read-only.
    pub read_only: bool,
}

/// HCS `Devices.ComPorts[port]`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsComPort {
    /// Named pipe path (`\\.\pipe\<name>`) that backs the serial port.
    pub named_pipe: Option<String>,
}

/// HCS `Devices.NetworkAdapters[name]`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HcsNetworkAdapter {
    /// Adapter instance GUID. The adapter key stands in when it is absent.
    pub instance_id: Option<String>,
    /// MAC address, as `XX-XX-XX-XX-XX-XX`, `XX:XX:XX:XX:XX:XX`, or
    /// `XXXXXXXXXXXX`.
    pub mac_address: Option<String>,
    /// GUID of the VMSwitch that the adapter connects to.
    pub switch_id: Option<String>,
    /// GUID of the adapter's port on that VMSwitch.
    pub port_id: Option<String>,
    /// When omitted (standard HCS callers), defaults to connected.
    pub is_connected: Option<bool>,
}

/// Error from [`parse_hcs_virtual_machine`].
#[derive(Debug, Error)]
pub enum HcsSchemaError {
    /// The payload is empty.
    #[error("vmConfigJson must not be empty")]
    Empty,
    /// The payload is larger than [`MAX_HCS_JSON_BYTES`].
    #[error("vmConfigJson size ({0} bytes) exceeds maximum allowed ({MAX_HCS_JSON_BYTES} bytes)")]
    TooLarge(usize),
    /// The payload is not a valid `ComputeSystem` JSON document.
    #[error("failed to parse HCS ComputeSystem JSON")]
    Parse(#[source] serde_json::Error),
    /// The document declares a schema major version other than 2.
    #[error(
        "unsupported HCS SchemaVersion {major}.{minor} (expected major version {HCS_SCHEMA_MAJOR})"
    )]
    UnsupportedVersion {
        /// Declared major version.
        major: u32,
        /// Declared minor version.
        minor: u32,
    },
    /// The document has no `VirtualMachine` object.
    #[error("HCS ComputeSystem JSON is missing required 'VirtualMachine' object")]
    MissingVirtualMachine,
}

/// Parses and validates a Windows HCS `ComputeSystem` JSON payload and returns
/// its `VirtualMachine` object.
///
/// This is the only check of the payload size: the payload must be non-empty
/// and at most [`MAX_HCS_JSON_BYTES`] bytes. A leading UTF-8 byte order mark
/// is skipped. A `SchemaVersion` is optional, but a present one must have
/// major version 2. The document must contain a `VirtualMachine` object.
pub fn parse_hcs_virtual_machine(json_bytes: &[u8]) -> Result<HcsVirtualMachine, HcsSchemaError> {
    if json_bytes.is_empty() {
        return Err(HcsSchemaError::Empty);
    }
    if json_bytes.len() > MAX_HCS_JSON_BYTES {
        return Err(HcsSchemaError::TooLarge(json_bytes.len()));
    }

    let json = json_bytes.strip_prefix(&UTF8_BOM).unwrap_or(json_bytes);
    let doc: HcsComputeSystem = serde_json::from_slice(json).map_err(HcsSchemaError::Parse)?;

    if let Some(version) = &doc.schema_version {
        if version.major != HCS_SCHEMA_MAJOR {
            return Err(HcsSchemaError::UnsupportedVersion {
                major: version.major,
                minor: version.minor,
            });
        }
    }
    doc.virtual_machine
        .ok_or(HcsSchemaError::MissingVirtualMachine)
}

#[cfg(test)]
mod tests;

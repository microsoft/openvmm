// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Adapter configuration for one OpenVMM worker.
//!
//! This module turns untrusted input into a launch plan. It has three jobs:
//!
//! - Define the host-controlled launch policy ([`HostLaunchParams`]) and the
//!   validated VM description ([`WorkerConfig`]).
//! - Build a [`WorkerConfig`] from a Windows HCS `ComputeSystem` JSON document
//!   ([`crate::hcs_schema`]) with [`WorkerConfig::from_hcs_json`]. Every value
//!   that reaches a file name, pipe name, or command line is validated here.
//! - Translate a [`WorkerConfig`] into the
//!   `openvmm_ttrpc_vmservice::CreateVmRequest` that the worker receives over
//!   TTRPC with [`WorkerConfig::to_create_vm_request`].

use crate::context::AdapterContext;
use crate::hcs_schema;
use crate::trace::VmTrace;
use crate::win32;
use crate::worker::WorkerEventCallback;
use guid::Guid;
use openvmm_ttrpc_vmservice as vmservice;
use std::collections::BTreeMap;
use std::collections::HashSet;
use std::io;
use std::num::ParseIntError;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;

/// Length of a GUID string without braces.
const PLAIN_GUID_LEN: usize = 36;
/// Most synthetic NICs accepted from one HCS document.
const MAX_NIC_COUNT: usize = 64;
/// Most SCSI disks accepted from one HCS document: one per 8-bit LUN, because
/// the OpenVMM server attaches every disk to one controller.
const MAX_SCSI_DISKS: usize = u8::MAX as usize + 1;

// Well-known Hyper-V UEFI Secure Boot template GUIDs (`Msvm_VirtualSystemSettingData`).
const SB_TEMPLATE_MICROSOFT_WINDOWS: Guid = guid::guid!("1734c6e8-3154-4dda-ba5f-a874cc483422");
const SB_TEMPLATE_MICROSOFT_UEFI_CA: Guid = guid::guid!("272e7447-90a4-4563-a4b9-8e4ab00526ce");
const SB_TEMPLATE_OPEN_SOURCE_SHIELDED_VM: Guid =
    guid::guid!("4292ae2b-ee2c-42b5-a969-dd8f8689f6f3");

/// Error from [`validate_vm_id`].
#[derive(Debug, Error)]
#[error("vmId must be a GUID without braces (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)")]
pub struct VmIdError;

/// Error from parsing a GUID string.
#[derive(Debug, Error)]
pub enum GuidError {
    /// The string is not a plain or braced GUID.
    #[error("invalid GUID string '{value}'")]
    Malformed {
        /// The rejected string.
        value: String,
        /// Why parsing failed.
        #[source]
        source: guid::ParseError,
    },
    /// The GUID is all-zero where a real ID is required.
    #[error("GUID must not be all-zero")]
    Zero,
}

/// Error from [`MacAddress::parse`].
#[derive(Debug, Error)]
pub enum MacAddressError {
    /// The address has the wrong length.
    #[error("MAC address must be 12 hex characters or 17 characters (XX-XX-XX-XX-XX-XX)")]
    Length,
    /// The address contains a non-ASCII character.
    #[error("MAC address must contain only ASCII characters")]
    NonAscii,
    /// The first separator is not `-` or `:`.
    #[error("MAC address separator must be '-' or ':'")]
    Separator,
    /// A later separator differs from the first one.
    #[error("MAC address mixes separators at position {0}")]
    MixedSeparators(usize),
    /// An octet is not two hex digits.
    #[error("MAC address contains non-hex byte '{0}'")]
    NonHex(String),
    /// The address is all-zero or broadcast.
    #[error("MAC address must not be all-zero or broadcast")]
    Reserved,
}

/// Error from [`ScsiDiskConfig::detect_disk_type`].
#[derive(Debug, Error)]
#[error("unsupported disk image extension {0:?} (expected .vhd or .vhdx)")]
pub struct UnsupportedDiskType(String);

/// Error from building or validating a [`WorkerConfig`].
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The HCS document cannot be parsed.
    #[error(transparent)]
    HcsSchema(#[from] hcs_schema::HcsSchemaError),
    /// The VM ID is not usable in file, pipe, and socket names.
    #[error(transparent)]
    VmId(#[from] VmIdError),
    /// `Chipset.Uefi.SecureBootTemplateId` is not a GUID.
    #[error("invalid Chipset.Uefi.SecureBootTemplateId")]
    SecureBootTemplateId(#[source] GuidError),
    /// `Chipset.Uefi.SecureBootTemplateId` names an unknown template.
    #[error("unsupported UEFI SecureBootTemplateId '{0}'")]
    UnsupportedSecureBootTemplate(Guid),
    /// A SCSI attachment key is not a LUN number.
    #[error("invalid SCSI LUN key '{lun}' on controller '{controller}'")]
    ScsiLunKey {
        /// Controller key.
        controller: String,
        /// Attachment key.
        lun: String,
        /// Parse failure.
        #[source]
        source: ParseIntError,
    },
    /// No free SCSI controller index is left.
    #[error("too many SCSI controllers")]
    TooManyScsiControllers,
    /// The document has more disks than the limit.
    #[error("SCSI disk count exceeds maximum supported ({MAX_SCSI_DISKS})")]
    TooManyScsiDisks,
    /// The document has more NICs than the limit.
    #[error("NIC count exceeds maximum supported ({MAX_NIC_COUNT})")]
    TooManyNics,
    /// A network adapter GUID field is malformed.
    #[error("invalid NetworkAdapters['{key}'].{field}")]
    NicGuid {
        /// Adapter key.
        key: String,
        /// Field name.
        field: &'static str,
        /// Parse failure.
        #[source]
        source: GuidError,
    },
    /// A connected network adapter has no MAC address.
    #[error("NetworkAdapters['{0}'] is connected but missing MacAddress")]
    NicMissingMac(String),
    /// A network adapter MAC address is malformed.
    #[error("invalid NetworkAdapters['{key}'].MacAddress")]
    NicMac {
        /// Adapter key.
        key: String,
        /// Parse failure.
        #[source]
        source: MacAddressError,
    },
    /// `openvmm_path` is empty.
    #[error("openVmmPath must not be empty")]
    EmptyOpenVmmPath,
    /// `openvmm_path` is relative.
    #[error("openVmmPath must be absolute")]
    RelativeOpenVmmPath,
    /// `firmware_path` is empty.
    #[error("firmwarePath must not be empty")]
    EmptyFirmwarePath,
    /// `firmware_path` is relative.
    #[error("firmwarePath must be absolute")]
    RelativeFirmwarePath,
    /// `firmware_path` is not UTF-8.
    #[error("firmwarePath is not valid UTF-8")]
    FirmwarePathNotUtf8,
    /// `log_directory` is empty.
    #[error("logDirectory must not be empty")]
    EmptyLogDirectory,
    /// `log_directory` is relative.
    #[error("logDirectory must be absolute")]
    RelativeLogDirectory,
    /// `log_directory` is not UTF-8.
    #[error("logDirectory must be valid UTF-8")]
    LogDirectoryNotUtf8,
    /// `log_directory` contains a comma.
    #[error("logDirectory must not contain ','")]
    LogDirectoryComma,
    /// `com1_pipe_path` is not a valid named pipe path.
    #[error("invalid COM1 pipe path (ComPorts['0'].NamedPipe)")]
    Com1Pipe(#[source] io::Error),
    /// `com2_pipe_path` is not a valid named pipe path.
    #[error("invalid COM2 pipe path (ComPorts['1'].NamedPipe)")]
    Com2Pipe(#[source] io::Error),
    /// `ComputeTopology.Memory.SizeInMB` is missing or zero.
    #[error("ComputeTopology.Memory.SizeInMB must be greater than zero")]
    ZeroMemory,
    /// `ComputeTopology.Processor.Count` is missing or zero.
    #[error("ComputeTopology.Processor.Count must be greater than zero")]
    ZeroProcessors,
    /// A SCSI disk image has an unsupported extension.
    #[error("invalid SCSI disk path at controller={controller} lun={lun}")]
    ScsiDiskType {
        /// Controller index.
        controller: u32,
        /// Logical unit number.
        lun: u32,
        /// Detection failure.
        #[source]
        source: UnsupportedDiskType,
    },
    /// A SCSI disk path is not UTF-8.
    #[error("scsi_disks[{idx}].host_path is not valid UTF-8")]
    ScsiDiskPathNotUtf8 {
        /// Disk index.
        idx: usize,
    },
    /// A SCSI disk path is relative.
    #[error("scsi_disks[{idx}].host_path must be absolute")]
    RelativeScsiDiskPath {
        /// Disk index.
        idx: usize,
    },
    /// A SCSI disk is on a controller other than 0.
    #[error(
        "SCSI disk at controller={controller} lun={lun} is not supported \
         (OpenVMM has one SCSI controller)"
    )]
    UnsupportedScsiController {
        /// Controller index.
        controller: u32,
        /// Logical unit number.
        lun: u32,
    },
    /// A SCSI LUN does not fit the server's 8-bit LUN.
    #[error("SCSI LUN {lun} at controller={controller} exceeds {max}", max = u8::MAX)]
    ScsiLunOutOfRange {
        /// Controller index.
        controller: u32,
        /// Logical unit number.
        lun: u32,
    },
    /// Two SCSI disks use the same LUN.
    #[error("duplicate SCSI LUN {lun} at controller={controller}")]
    DuplicateScsiLun {
        /// Controller index of the later disk.
        controller: u32,
        /// Logical unit number.
        lun: u32,
    },
    /// A NIC GUID is all-zero.
    #[error("nics[{idx}].{field} must not be all-zero GUID")]
    ZeroNicGuid {
        /// NIC index.
        idx: usize,
        /// Field name.
        field: &'static str,
    },
    /// Two NICs use the same instance ID.
    #[error("duplicate nics[{idx}].nic_id '{nic_id}'")]
    DuplicateNicId {
        /// NIC index.
        idx: usize,
        /// Repeated ID.
        nic_id: Guid,
    },
    /// Two NICs use the same VMSwitch port.
    #[error("duplicate VMSwitch port ({switch_id}, {port_id}) at nics[{idx}]")]
    DuplicateSwitchPort {
        /// NIC index.
        idx: usize,
        /// VMSwitch GUID.
        switch_id: Guid,
        /// Port GUID.
        port_id: Guid,
    },
}

/// Validates that `vm_id` is a GUID without braces.
///
/// The ID becomes part of socket, pipe, and log file names. A plain GUID
/// holds only hex digits and `-`, so it cannot traverse outside
/// `log_directory`.
fn validate_vm_id(vm_id: &str) -> Result<(), VmIdError> {
    // The length check rejects the braced form, which `Guid` also parses.
    if vm_id.len() != PLAIN_GUID_LEN || vm_id.parse::<Guid>().is_err() {
        return Err(VmIdError);
    }
    Ok(())
}

/// How `openvmm.exe` opens a COM port's named pipe.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum SerialPipeRole {
    /// Create the named pipe as a server.
    #[default]
    Server,
    /// Connect as a client to an existing named pipe server.
    Client,
}

/// How `openvmm.exe` opens the named pipe of each COM port.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub struct SerialPipeRoles {
    /// The role for COM1.
    pub com1: SerialPipeRole,
    /// The role for COM2.
    pub com2: SerialPipeRole,
}

/// Win32 named-pipe connection mode for COM1 and COM2.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum SerialPipeMode {
    /// Match Hyper-V's `CreateSerialNamedPipe`: connect as a client when the
    /// named pipe already exists (for example, when a host agent listens on
    /// it), otherwise create the named pipe server.
    #[default]
    Auto,
    /// Always create the named pipe as a server (`FILE_CREATE`).
    ServerOnly,
    /// Always connect as a client to an already-existing named pipe server.
    ClientOnly,
}

/// UEFI Secure Boot initial variable template.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum SecureBootTemplate {
    /// Do not pre-populate Secure Boot variables.
    #[default]
    None,
    /// Populate the Microsoft Windows certificate database (`PK`/`KEK`/`db`/`dbx`).
    MicrosoftWindows,
    /// Populate the Microsoft UEFI Certificate Authority database.
    MicrosoftUefiCertificateAuthority,
}

/// Guest power operation sent through the Hyper-V Shutdown Integration Component.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum GuestPowerOp {
    /// Cooperative guest OS power-off (`OPERATION_POWER_OFF`).
    PowerOff,
    /// Cooperative guest OS reboot (`OPERATION_REBOOT`).
    Reboot,
    /// Cooperative guest OS hibernate (`OPERATION_HIBERNATE`).
    Hibernate,
}

/// Host-controlled worker launch policy and OS handles passed separately from
/// VM configuration JSON.
pub struct HostLaunchParams {
    /// VM identifier string (plain GUID without braces).
    pub vm_id: String,
    /// Absolute host path to `openvmm.exe`, chosen by the host.
    pub openvmm_path: PathBuf,
    /// Absolute host path to UEFI firmware (`MSVM.fd`), chosen by the host.
    pub firmware_path: PathBuf,
    /// Directory where worker sockets and logs are written.
    pub log_directory: PathBuf,
    /// Named-pipe server/client negotiation mode for COM1 and COM2.
    pub serial_pipe_mode: SerialPipeMode,
    /// Optional per-VM Windows access token (e.g., Hyper-V's
    /// `NT VIRTUAL MACHINE\<VM-GUID>` token) used to launch `openvmm.exe` via
    /// `CreateProcessAsUserW`.
    pub worker_process_token: Option<OwnedHandle>,
}

/// Validated SCSI disk attachment.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ScsiDiskConfig {
    /// SCSI controller index (`0`, `1`, ...).
    pub controller: u32,
    /// Logical unit number on `controller`.
    pub lun: u32,
    /// Full host path to `.vhd` or `.vhdx` image.
    pub host_path: PathBuf,
    /// Image type, detected from the `host_path` extension.
    pub disk_type: vmservice::DiskType,
    /// Whether the disk is exposed read-only.
    pub read_only: bool,
}

/// Synthetic VMBus NIC attached to a Hyper-V VMSwitch DirectIO port.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NicConfig {
    /// VMBus channel instance GUID.
    pub nic_id: Guid,
    /// Validated MAC address.
    pub mac_address: MacAddress,
    /// Hyper-V VMSwitch GUID.
    pub switch_id: Guid,
    /// Hyper-V VMSwitch DIO port GUID (created and held by the adapter for the VM lifetime).
    pub port_id: Guid,
}

/// Optional SMBIOS Type 1 (System Information) overrides from HCS `Chipset`.
///
/// A `None` field keeps the OpenVMM default for that string.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct SmbiosSystemConfig {
    /// System manufacturer.
    pub manufacturer: Option<String>,
    /// Product name.
    pub product_name: Option<String>,
    /// Product version.
    pub version: Option<String>,
    /// System serial number.
    pub serial_number: Option<String>,
    /// SKU number.
    pub sku_number: Option<String>,
    /// Product family.
    pub family: Option<String>,
    /// System UUID. Never the all-zero GUID.
    pub uuid: Option<Guid>,
}

/// Validated configuration for launching an OpenVMM worker and creating its VM.
pub struct WorkerConfig {
    /// VM identity and its TraceLogging registration.
    pub trace: Arc<VmTrace>,
    /// Full host path to `openvmm.exe`.
    pub openvmm_path: PathBuf,
    /// Full host path to UEFI firmware (`MSVM.fd`).
    pub firmware_path: PathBuf,
    /// SCSI disk attachments (sorted deterministically by `(controller, lun)`).
    pub scsi_disks: Vec<ScsiDiskConfig>,
    /// Optional COM1 Win32 named pipe path (`\\.\pipe\...`).
    pub com1_pipe_path: Option<PathBuf>,
    /// Optional COM2 Win32 named pipe path (`\\.\pipe\...`).
    pub com2_pipe_path: Option<PathBuf>,
    /// Named-pipe server/client negotiation mode for COM1 and COM2.
    pub serial_pipe_mode: SerialPipeMode,
    /// Directory where worker sockets and logs are written.
    pub log_directory: PathBuf,
    /// Guest RAM in MiB.
    pub memory_mb: u64,
    /// Guest virtual processor count.
    pub processor_count: u32,
    /// Whether UEFI Secure Boot enforcement is enabled.
    pub secure_boot_enabled: bool,
    /// UEFI Secure Boot initial variable template.
    pub secure_boot_template: SecureBootTemplate,
    /// When `true`, guest reset halts the VM instead of rebooting.
    pub stop_on_reset: bool,
    /// Optional SMBIOS Type 1 identity overrides.
    pub smbios_system: Option<SmbiosSystemConfig>,
    /// Synthetic VMBus NICs attached to Hyper-V VMSwitch DIO ports.
    pub nics: Vec<NicConfig>,
    /// Optional per-VM Windows access token used to launch `openvmm.exe`.
    pub worker_process_token: Option<OwnedHandle>,
    /// Optional callback for unsolicited worker events (guest halt, worker
    /// exit). [`Self::from_hcs_json`] leaves it unset; the caller sets it so
    /// that the callback can share [`Self::trace`].
    pub on_event: Option<WorkerEventCallback>,
}

/// Trims `value` and treats an empty result as missing.
fn trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// Keeps `value` only when it is not an empty string.
fn non_empty_string(value: Option<String>) -> Option<String> {
    value.filter(|s| !s.is_empty())
}

/// Reads the guest memory size in MiB and the processor count.
///
/// There are no defaults. As in HCS, a missing value reads as `0`, which
/// [`WorkerConfig::validate`] rejects, just as vmwp rejects such a VM.
fn topology_from_hcs(topology: Option<&hcs_schema::HcsComputeTopology>) -> (u64, u32) {
    let memory_mb = topology
        .and_then(|t| t.memory.as_ref())
        .and_then(|m| m.size_in_mb)
        .unwrap_or(0);
    let processor_count = topology
        .and_then(|t| t.processor.as_ref())
        .and_then(|p| p.count)
        .unwrap_or(0);

    (memory_mb, processor_count)
}

impl SecureBootTemplate {
    /// Maps `Chipset.Uefi.SecureBootTemplateId` to the Secure Boot setting.
    ///
    /// A missing, empty, or all-zero ID turns Secure Boot off. An unknown ID
    /// is an error, so a VM never starts with a weaker policy than the host
    /// asked for.
    fn from_chipset(chipset: Option<&hcs_schema::HcsChipset>) -> Result<(bool, Self), ConfigError> {
        let template_id = chipset
            .and_then(|c| c.uefi.as_ref())
            .and_then(|u| u.secure_boot_template_id.as_deref());
        let Some(raw) = trimmed(template_id) else {
            return Ok((false, Self::None));
        };

        let parsed = parse_guid_allow_zero(raw).map_err(ConfigError::SecureBootTemplateId)?;
        if parsed == Guid::ZERO {
            Ok((false, Self::None))
        } else if parsed == SB_TEMPLATE_MICROSOFT_WINDOWS {
            Ok((true, Self::MicrosoftWindows))
        } else if parsed == SB_TEMPLATE_MICROSOFT_UEFI_CA
            || parsed == SB_TEMPLATE_OPEN_SOURCE_SHIELDED_VM
        {
            // OpenVMM has no Open Source Shielded VM template. That template
            // trusts the Microsoft UEFI CA, which signs the shims that Linux
            // guests boot through, so the UEFI CA template is the closest match.
            Ok((true, Self::MicrosoftUefiCertificateAuthority))
        } else {
            Err(ConfigError::UnsupportedSecureBootTemplate(parsed))
        }
    }
}

impl SmbiosSystemConfig {
    /// Collects the SMBIOS Type 1 overrides, or `None` when the chipset has
    /// none.
    ///
    /// A usable `SystemInformation` UUID or a non-empty serial number takes
    /// precedence over the older `BiosGUID` and `BiosSerialNumber` fields. An
    /// empty, all-zero, or malformed one does not hide them.
    fn from_chipset(trace: &VmTrace, chipset: hcs_schema::HcsChipset) -> Option<Self> {
        let sys = chipset.system_information.unwrap_or_default();
        let uuid = Self::parse_uuid(trace, sys.uuid.as_deref())
            .or_else(|| Self::parse_uuid(trace, chipset.bios_guid.as_deref()));
        let serial_number = non_empty_string(sys.serial_number)
            .or_else(|| non_empty_string(chipset.bios_serial_number));

        let cfg = Self {
            manufacturer: non_empty_string(sys.manufacturer),
            product_name: non_empty_string(sys.product_name),
            version: non_empty_string(sys.version),
            serial_number,
            sku_number: non_empty_string(sys.sku_number),
            family: non_empty_string(sys.family),
            uuid,
        };

        (!cfg.is_empty()).then_some(cfg)
    }

    /// Parses an SMBIOS UUID.
    ///
    /// A missing, empty, or all-zero value gives `None`. A malformed value
    /// also gives `None`, with a warning: the UUID only changes what the guest
    /// sees as its identity, so it does not justify failing the VM.
    fn parse_uuid(trace: &VmTrace, raw: Option<&str>) -> Option<Guid> {
        let raw = trimmed(raw)?;

        match parse_guid_allow_zero(raw) {
            Ok(guid) => Some(guid).filter(|&g| g != Guid::ZERO),
            Err(_) => {
                trace.warn("ignoring malformed SMBIOS system UUID");
                None
            }
        }
    }

    /// Returns `true` when no field is set, so no SMBIOS override is sent.
    fn is_empty(&self) -> bool {
        self.manufacturer.is_none()
            && self.product_name.is_none()
            && self.version.is_none()
            && self.serial_number.is_none()
            && self.sku_number.is_none()
            && self.family.is_none()
            && self.uuid.is_none()
    }
}

/// Reads the named pipe path of a COM port (`Devices.ComPorts[port]`). HCS
/// keys COM1 as `"0"` and COM2 as `"1"`.
fn com_pipe_from_hcs(devices: &hcs_schema::HcsDevices, port: &str) -> Option<PathBuf> {
    let pipe = devices.com_ports.get(port)?.named_pipe.as_deref();
    trimmed(pipe).map(PathBuf::from)
}

impl ScsiDiskConfig {
    /// Converts HCS SCSI controllers into disks sorted by `(controller, lun)`.
    ///
    /// A controller keyed by an index string keeps that index. A controller
    /// with any other key (such as a GUID) takes the lowest index that no
    /// numeric key claims, in key order.
    fn list_from_hcs(
        trace: &VmTrace,
        controllers: BTreeMap<String, hcs_schema::HcsScsiController>,
    ) -> Result<Vec<Self>, ConfigError> {
        let numeric_indexes: HashSet<u32> = controllers
            .keys()
            .filter_map(|key| key.parse().ok())
            .collect();
        let mut next_free_index = 0u32;
        let mut disks = Vec::new();

        for (ctrl_key, ctrl) in controllers {
            let controller = match ctrl_key.parse::<u32>() {
                Ok(index) => index,
                Err(_) => take_free_controller_index(&numeric_indexes, &mut next_free_index)?,
            };

            for (lun_key, attachment) in ctrl.attachments {
                let lun: u32 = lun_key.parse().map_err(|source| ConfigError::ScsiLunKey {
                    controller: ctrl_key.clone(),
                    lun: lun_key.clone(),
                    source,
                })?;
                let Some(disk) = Self::from_hcs(trace, controller, lun, attachment)? else {
                    continue;
                };

                if disks.len() >= MAX_SCSI_DISKS {
                    return Err(ConfigError::TooManyScsiDisks);
                }
                disks.push(disk);
            }
        }

        disks.sort_by_key(|d| (d.controller, d.lun));
        Ok(disks)
    }

    /// Converts one HCS SCSI attachment, or returns `None` when it is skipped.
    ///
    /// An attachment with no path is skipped silently. An attachment that is
    /// not a virtual disk (such as a DVD or ISO drive) is skipped with a
    /// warning, because the OpenVMM SCSI `DiskType` supports only VHD and VHDX
    /// images. A virtual disk whose path is not a `.vhd` or `.vhdx` image is
    /// an error.
    fn from_hcs(
        trace: &VmTrace,
        controller: u32,
        lun: u32,
        attachment: hcs_schema::HcsScsiAttachment,
    ) -> Result<Option<Self>, ConfigError> {
        let Some(path) = trimmed(attachment.path.as_deref()) else {
            return Ok(None);
        };

        if let Some(ty) = attachment.attachment_type.as_deref() {
            if !ty.eq_ignore_ascii_case("VirtualDisk") {
                trace.warn(format_args!(
                    "skipping unsupported HCS SCSI attachment type {ty} at {controller}:{lun}"
                ));
                return Ok(None);
            }
        }

        let host_path = PathBuf::from(path);
        let disk_type =
            Self::detect_disk_type(&host_path).map_err(|source| ConfigError::ScsiDiskType {
                controller,
                lun,
                source,
            })?;

        Ok(Some(Self {
            controller,
            lun,
            host_path,
            disk_type,
            read_only: attachment.read_only,
        }))
    }

    /// Detects the `vmservice::DiskType` from a supported disk image extension
    /// (`.vhd` or `.vhdx`), rejecting unsupported file types.
    fn detect_disk_type(path: &Path) -> Result<vmservice::DiskType, UnsupportedDiskType> {
        match path.extension().and_then(|ext| ext.to_str()) {
            Some(ext) if ext.eq_ignore_ascii_case("vhdx") => {
                Ok(vmservice::DiskType::ScsiDiskTypeVhdx)
            }
            Some(ext) if ext.eq_ignore_ascii_case("vhd") => {
                Ok(vmservice::DiskType::ScsiDiskTypeVhd1)
            }
            other => Err(UnsupportedDiskType(other.unwrap_or("<none>").to_owned())),
        }
    }
}

/// Returns the lowest controller index not in `used`, starting the search at
/// `*next_free_index`, and moves `*next_free_index` past the returned index.
fn take_free_controller_index(
    used: &HashSet<u32>,
    next_free_index: &mut u32,
) -> Result<u32, ConfigError> {
    while used.contains(next_free_index) {
        *next_free_index = next_free_index
            .checked_add(1)
            .ok_or(ConfigError::TooManyScsiControllers)?;
    }

    let assigned = *next_free_index;
    *next_free_index = assigned
        .checked_add(1)
        .ok_or(ConfigError::TooManyScsiControllers)?;
    Ok(assigned)
}

impl NicConfig {
    /// Converts the connected HCS network adapters into VMSwitch NICs.
    fn list_from_hcs(
        adapters: BTreeMap<String, hcs_schema::HcsNetworkAdapter>,
    ) -> Result<Vec<Self>, ConfigError> {
        let mut nics = Vec::new();

        for (key, adapter) in adapters {
            let Some(nic) = Self::from_hcs(&key, adapter)? else {
                continue;
            };

            if nics.len() >= MAX_NIC_COUNT {
                return Err(ConfigError::TooManyNics);
            }
            nics.push(nic);
        }

        Ok(nics)
    }

    /// Converts one HCS network adapter, or returns `None` when it is skipped.
    ///
    /// An adapter is skipped when it is explicitly disconnected, has no switch
    /// or port, or names an all-zero switch or port GUID. A connected adapter
    /// must carry a valid MAC address and instance ID.
    fn from_hcs(
        key: &str,
        adapter: hcs_schema::HcsNetworkAdapter,
    ) -> Result<Option<Self>, ConfigError> {
        if adapter.is_connected == Some(false) {
            return Ok(None);
        }
        let (Some(switch_raw), Some(port_raw)) = (
            trimmed(adapter.switch_id.as_deref()),
            trimmed(adapter.port_id.as_deref()),
        ) else {
            return Ok(None);
        };

        let nic_guid = |field: &'static str, source: GuidError| ConfigError::NicGuid {
            key: key.to_owned(),
            field,
            source,
        };
        let switch_id = parse_guid_allow_zero(switch_raw).map_err(|e| nic_guid("SwitchId", e))?;
        let port_id = parse_guid_allow_zero(port_raw).map_err(|e| nic_guid("PortId", e))?;
        if switch_id == Guid::ZERO || port_id == Guid::ZERO {
            return Ok(None);
        }

        let Some(mac_raw) = trimmed(adapter.mac_address.as_deref()) else {
            return Err(ConfigError::NicMissingMac(key.to_owned()));
        };
        let mac_address = MacAddress::parse(mac_raw).map_err(|source| ConfigError::NicMac {
            key: key.to_owned(),
            source,
        })?;

        // `InstanceId` is optional; the adapter key is the fallback.
        let nic_id_raw = trimmed(adapter.instance_id.as_deref()).unwrap_or(key);
        let nic_id = parse_non_zero_guid(nic_id_raw).map_err(|e| nic_guid("InstanceId", e))?;

        Ok(Some(Self {
            nic_id,
            mac_address,
            switch_id,
            port_id,
        }))
    }
}

impl WorkerConfig {
    /// Builds a validated [`WorkerConfig`] by combining host-controlled launch
    /// parameters with a UTF-8 Windows HCS `ComputeSystem` JSON document. The
    /// worker traces to `context`.
    pub fn from_hcs_json(
        context: &Arc<AdapterContext>,
        host: HostLaunchParams,
        hcs_json: &[u8],
    ) -> Result<Self, ConfigError> {
        let vm = hcs_schema::parse_hcs_virtual_machine(hcs_json)?;
        let config = Self::from_host_and_vm(context, host, vm)?;
        config.validate()?;
        Ok(config)
    }

    /// Combines the host launch parameters with the parsed VM description.
    ///
    /// The result is not validated yet; the caller must call [`Self::validate`].
    fn from_host_and_vm(
        context: &Arc<AdapterContext>,
        host: HostLaunchParams,
        vm: hcs_schema::HcsVirtualMachine,
    ) -> Result<Self, ConfigError> {
        let (memory_mb, processor_count) = topology_from_hcs(vm.compute_topology.as_ref());
        let (secure_boot_enabled, secure_boot_template) =
            SecureBootTemplate::from_chipset(vm.chipset.as_ref())?;
        validate_vm_id(&host.vm_id)?;
        let trace = Arc::new(VmTrace::new(context.clone(), host.vm_id));
        let smbios_system = vm
            .chipset
            .and_then(|chipset| SmbiosSystemConfig::from_chipset(&trace, chipset));

        // `Devices` is optional in HCS; a missing object means no devices.
        let devices = vm.devices.unwrap_or_default();
        let com1_pipe_path = com_pipe_from_hcs(&devices, "0");
        let com2_pipe_path = com_pipe_from_hcs(&devices, "1");
        let scsi_disks = ScsiDiskConfig::list_from_hcs(&trace, devices.scsi)?;
        let nics = NicConfig::list_from_hcs(devices.network_adapters)?;

        Ok(Self {
            trace,
            openvmm_path: host.openvmm_path,
            firmware_path: host.firmware_path,
            scsi_disks,
            com1_pipe_path,
            com2_pipe_path,
            serial_pipe_mode: host.serial_pipe_mode,
            log_directory: host.log_directory,
            memory_mb,
            processor_count,
            secure_boot_enabled,
            secure_boot_template,
            stop_on_reset: vm.stop_on_reset,
            smbios_system,
            nics,
            worker_process_token: host.worker_process_token,
            on_event: None,
        })
    }

    /// Validates required paths and parameters before launching a worker.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.openvmm_path.as_os_str().is_empty() {
            return Err(ConfigError::EmptyOpenVmmPath);
        }
        if !self.openvmm_path.is_absolute() {
            return Err(ConfigError::RelativeOpenVmmPath);
        }
        if self.firmware_path.as_os_str().is_empty() {
            return Err(ConfigError::EmptyFirmwarePath);
        }
        if !self.firmware_path.is_absolute() {
            return Err(ConfigError::RelativeFirmwarePath);
        }
        if self.firmware_path.to_str().is_none() {
            return Err(ConfigError::FirmwarePathNotUtf8);
        }
        if self.log_directory.as_os_str().is_empty() {
            return Err(ConfigError::EmptyLogDirectory);
        }
        if !self.log_directory.is_absolute() {
            return Err(ConfigError::RelativeLogDirectory);
        }
        self.validate_log_directory()?;

        self.validate_scsi_disks()?;
        // TODO: accept remote `\\server\pipe\...` paths, which Hyper-V allows,
        // once connecting to another machine cannot expose the host's
        // credentials.
        // This also rejects a path that is not UTF-8.
        if let Some(com1) = &self.com1_pipe_path {
            win32::validate_named_pipe_path(com1).map_err(ConfigError::Com1Pipe)?;
        }
        if let Some(com2) = &self.com2_pipe_path {
            win32::validate_named_pipe_path(com2).map_err(ConfigError::Com2Pipe)?;
        }
        if self.memory_mb == 0 {
            return Err(ConfigError::ZeroMemory);
        }
        if self.processor_count == 0 {
            return Err(ConfigError::ZeroProcessors);
        }

        self.validate_nics()
    }

    /// Rejects a `log_directory` that cannot be passed to the worker.
    ///
    /// The worker's TTRPC socket lives under this directory, and the adapter
    /// passes its path in the `--rpc` argument. `openvmm.exe` splits that
    /// argument at every comma and has no escape syntax, so a comma would
    /// inject extra `--rpc` options. A path that is not UTF-8 cannot be
    /// passed unchanged.
    fn validate_log_directory(&self) -> Result<(), ConfigError> {
        let Some(dir) = self.log_directory.to_str() else {
            return Err(ConfigError::LogDirectoryNotUtf8);
        };
        if dir.contains(',') {
            return Err(ConfigError::LogDirectoryComma);
        }

        Ok(())
    }

    /// Rejects disks that the OpenVMM server cannot attach.
    ///
    /// The server builds one SCSI controller and ignores `controller`, so
    /// every disk must be on controller 0, at a unique LUN that fits the
    /// 8-bit `lun` of `storvsp_resources::ScsiPath`. Paths travel as TTRPC
    /// strings, so they must be UTF-8, and `openvmm.exe` resolves them in its
    /// own working directory, so they must be absolute.
    fn validate_scsi_disks(&self) -> Result<(), ConfigError> {
        let mut seen_luns = HashSet::with_capacity(self.scsi_disks.len());

        for (idx, disk) in self.scsi_disks.iter().enumerate() {
            if disk.host_path.to_str().is_none() {
                return Err(ConfigError::ScsiDiskPathNotUtf8 { idx });
            }
            if !disk.host_path.is_absolute() {
                return Err(ConfigError::RelativeScsiDiskPath { idx });
            }
            let (controller, lun) = (disk.controller, disk.lun);
            if controller != 0 {
                return Err(ConfigError::UnsupportedScsiController { controller, lun });
            }
            if u8::try_from(lun).is_err() {
                return Err(ConfigError::ScsiLunOutOfRange { controller, lun });
            }
            if !seen_luns.insert(lun) {
                return Err(ConfigError::DuplicateScsiLun { controller, lun });
            }
        }

        Ok(())
    }

    /// Rejects all-zero GUIDs, repeated NIC IDs, and repeated VMSwitch ports.
    fn validate_nics(&self) -> Result<(), ConfigError> {
        let mut seen_nic_ids = HashSet::with_capacity(self.nics.len());
        let mut seen_switch_ports = HashSet::with_capacity(self.nics.len());

        for (idx, nic) in self.nics.iter().enumerate() {
            let guids = [
                ("nic_id", nic.nic_id),
                ("switch_id", nic.switch_id),
                ("port_id", nic.port_id),
            ];
            for (field, guid) in guids {
                if guid == Guid::ZERO {
                    return Err(ConfigError::ZeroNicGuid { idx, field });
                }
            }

            if !seen_nic_ids.insert(nic.nic_id) {
                return Err(ConfigError::DuplicateNicId {
                    idx,
                    nic_id: nic.nic_id,
                });
            }
            if !seen_switch_ports.insert((nic.switch_id, nic.port_id)) {
                return Err(ConfigError::DuplicateSwitchPort {
                    idx,
                    switch_id: nic.switch_id,
                    port_id: nic.port_id,
                });
            }
        }

        Ok(())
    }

    /// Translates this configuration into an `openvmm_ttrpc_vmservice::CreateVmRequest`.
    ///
    /// `roles` selects how `openvmm.exe` opens each COM port's pipe.
    pub fn to_create_vm_request(
        &self,
        roles: SerialPipeRoles,
    ) -> Result<vmservice::CreateVmRequest, ConfigError> {
        self.validate()?;

        Ok(vmservice::CreateVmRequest {
            config: Some(self.vm_config(roles)),
            log_id: self.trace.vm_id.clone(),
        })
    }

    /// Builds the TTRPC `VmConfig`. The caller must have validated `self`.
    fn vm_config(&self, roles: SerialPipeRoles) -> vmservice::VmConfig {
        vmservice::VmConfig {
            memory_config: Some(vmservice::MemoryConfig {
                memory_mb: self.memory_mb,
                ..Default::default()
            }),
            processor_config: Some(vmservice::ProcessorConfig {
                processor_count: self.processor_count,
                ..Default::default()
            }),
            devices_config: self.devices_config(),
            serial_config: self.serial_config(roles),
            boot_config: Some(vmservice::vm_config::BootConfig::Uefi(vmservice::Uefi {
                firmware_path: validated_utf8(&self.firmware_path),
                initial_variables: self.initial_variables(),
                secure_boot_enabled: self.secure_boot_enabled,
            })),
            guest_power_actions: self.guest_power_actions(),
            smbios_config: self.smbios_config(),
            ..Default::default()
        }
    }

    /// Builds the SCSI and NIC configuration, or `None` when the VM has neither.
    fn devices_config(&self) -> Option<vmservice::DevicesConfig> {
        let scsi_disks = self.scsi_disk_requests();
        let nic_config = self.nic_requests();

        if scsi_disks.is_empty() && nic_config.is_empty() {
            return None;
        }
        Some(vmservice::DevicesConfig {
            scsi_disks,
            nic_config,
            ..Default::default()
        })
    }

    /// Builds the TTRPC SCSI disks.
    fn scsi_disk_requests(&self) -> Vec<vmservice::ScsiDisk> {
        self.scsi_disks
            .iter()
            .map(|disk| vmservice::ScsiDisk {
                controller: disk.controller,
                lun: disk.lun,
                host_path: validated_utf8(&disk.host_path),
                r#type: disk.disk_type as i32,
                read_only: disk.read_only,
            })
            .collect()
    }

    /// Builds the TTRPC NICs, each backed by a VMSwitch DirectIO port.
    fn nic_requests(&self) -> Vec<vmservice::NicConfig> {
        self.nics
            .iter()
            .map(|nic| vmservice::NicConfig {
                nic_id: nic.nic_id.to_string(),
                mac_address: nic.mac_address.to_string(),
                legacy_switch_id: String::new(),
                nic_name: String::new(),
                backend: Some(vmservice::nic_config::Backend::Dio(vmservice::DioBackend {
                    switch_id: nic.switch_id.to_string(),
                    port_id: nic.port_id.to_string(),
                })),
                frontend: vmservice::NicFrontend::Vmbus as i32,
            })
            .collect()
    }

    /// Builds the COM1 and COM2 ports, or `None` when neither is configured.
    fn serial_config(&self, roles: SerialPipeRoles) -> Option<vmservice::SerialConfig> {
        // TODO: pass a Windows security descriptor for each pipe server that
        // `openvmm.exe` creates, once `SerialConfig` supports one. Until then
        // the COM1 and COM2 pipes get the default named-pipe DACL instead of
        // access limited to `LocalSystem` and the VM's account.
        let ports: Vec<_> = [
            (0, &self.com1_pipe_path, roles.com1),
            (1, &self.com2_pipe_path, roles.com2),
        ]
        .into_iter()
        .filter_map(|(port, path, role)| {
            Some(vmservice::serial_config::Config {
                port,
                socket_path: validated_utf8(path.as_ref()?),
                connect: role == SerialPipeRole::Client,
            })
        })
        .collect();

        (!ports.is_empty()).then_some(vmservice::SerialConfig { ports })
    }

    /// Maps the Secure Boot template to the TTRPC initial variable set.
    fn initial_variables(&self) -> Option<vmservice::uefi::InitialVariables> {
        use vmservice::uefi::initial_variables::SecureBootTemplate as Template;

        let template = match self.secure_boot_template {
            SecureBootTemplate::None => return None,
            SecureBootTemplate::MicrosoftWindows => Template::MicrosoftWindows,
            SecureBootTemplate::MicrosoftUefiCertificateAuthority => {
                Template::MicrosoftUefiCertificateAuthority
            }
        };

        Some(vmservice::uefi::InitialVariables {
            secure_boot_template: template as i32,
            custom_uefi_json_path: None,
        })
    }

    /// Halts the VM on guest reset when `stop_on_reset` is set.
    fn guest_power_actions(&self) -> Option<vmservice::vm_config::GuestPowerActions> {
        self.stop_on_reset
            .then_some(vmservice::vm_config::GuestPowerActions {
                reset: vmservice::vm_config::GuestPowerAction::Halt as i32,
                ..Default::default()
            })
    }

    /// Builds the SMBIOS Type 1 override, or `None` when no field is set.
    fn smbios_config(&self) -> Option<vmservice::SmbiosConfig> {
        let sys = self.smbios_system.as_ref().filter(|s| !s.is_empty())?;

        Some(vmservice::SmbiosConfig {
            bios: None,
            system: Some(vmservice::smbios_config::System {
                manufacturer: sys.manufacturer.clone(),
                product_name: sys.product_name.clone(),
                version: sys.version.clone(),
                serial_number: sys.serial_number.clone(),
                sku_number: sys.sku_number.clone(),
                family: sys.family.clone(),
                uuid: sys.uuid.map(|g| g.to_string()),
            }),
        })
    }
}

/// Parses a plain or braced GUID string, accepting the all-zero GUID.
fn parse_guid_allow_zero(value: &str) -> Result<Guid, GuidError> {
    value.parse().map_err(|source| GuidError::Malformed {
        value: value.to_owned(),
        source,
    })
}

/// Parses a canonical plain or braced GUID string
/// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`), rejecting the all-zero GUID.
fn parse_non_zero_guid(value: &str) -> Result<Guid, GuidError> {
    let parsed = parse_guid_allow_zero(value)?;
    if parsed == Guid::ZERO {
        return Err(GuidError::Zero);
    }
    Ok(parsed)
}

/// A MAC address that is neither all-zero nor broadcast.
///
/// It displays in canonical upper-case, hyphen-separated form
/// (`12-34-56-78-9A-BC`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Parses `XX-XX-XX-XX-XX-XX`, `XX:XX:XX:XX:XX:XX`, or 12 raw hex
    /// characters (`XXXXXXXXXXXX`), rejecting mixed separators, all-zero,
    /// and broadcast addresses.
    pub fn parse(value: &str) -> Result<Self, MacAddressError> {
        let octets = Self::parse_octets(value)?;

        if octets == [0u8; 6] || octets == [0xFFu8; 6] {
            return Err(MacAddressError::Reserved);
        }

        Ok(Self(octets))
    }

    /// Parses the six octets of a MAC address in raw or separated form.
    ///
    /// The input is checked to be ASCII first, so slicing it at fixed byte offsets
    /// cannot split a multi-byte character.
    fn parse_octets(value: &str) -> Result<[u8; 6], MacAddressError> {
        let bytes = value.as_bytes();

        // Octets start every 2 bytes without separators and every 3 bytes with them.
        let stride = match bytes.len() {
            12 => 2,
            17 => 3,
            _ => return Err(MacAddressError::Length),
        };
        if !value.is_ascii() {
            return Err(MacAddressError::NonAscii);
        }
        let separator = (stride == 3).then(|| bytes[2]);
        if matches!(separator, Some(sep) if sep != b'-' && sep != b':') {
            return Err(MacAddressError::Separator);
        }

        let mut octets = [0u8; 6];
        for (idx, octet) in octets.iter_mut().enumerate() {
            let start = idx * stride;
            if let Some(sep) = separator {
                if idx < 5 && bytes[start + 2] != sep {
                    return Err(MacAddressError::MixedSeparators(start + 2));
                }
            }
            *octet = Self::parse_hex_octet(&value[start..start + 2])?;
        }

        Ok(octets)
    }

    /// Parses exactly two hex digits.
    ///
    /// `u8::from_str_radix` also accepts a leading `+`, so the digits are checked
    /// separately.
    fn parse_hex_octet(pair: &str) -> Result<u8, MacAddressError> {
        match u8::from_str_radix(pair, 16) {
            Ok(octet) if pair.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(octet),
            _ => Err(MacAddressError::NonHex(pair.to_owned())),
        }
    }
}

impl std::fmt::Display for MacAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02X}-{b:02X}-{c:02X}-{d:02X}-{e:02X}-{g:02X}")
    }
}

/// Converts a path that [`WorkerConfig::validate`] has checked to be UTF-8.
///
/// The TTRPC messages carry paths as strings. The conversion is lossless
/// because `validate` rejects paths that are not UTF-8.
fn validated_utf8(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests;

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! microVM snapshot machine-contract types, construction, and validation.

use super::SnapshotManifest;
use super::format::SCRATCH_FILE_NAME;
use super::format::SNAPSHOT_CONFIG_ALL;
use super::format::SNAPSHOT_CONFIG_INVARIANTS;
use super::format::SNAPSHOT_RESTORE_POLICY_CLONE;
use super::format::SNAPSHOT_RESTORE_POLICY_RESUME;
use super::format::SNAPSHOT_TIER_INSTANCE_CHECKPOINT;
use super::format::SNAPSHOT_TIER_PLATFORM;
use super::format::SNAPSHOT_TIER_WORKLOAD_START;
use super::format::validate_sha256;
use super::format::verify_digest;
use anyhow::Context;
use mesh::payload::Protobuf;
use sha2::Digest;
use std::collections::HashSet;
use std::path::Path;

/// Capability version for the always-present dormant microVM virtio-fs slot.
pub const MICROVM_FILESYSTEM_SLOT_VERSION: u32 = 1;
/// Linux-direct MP-table boot layout with shared interrupt status.
pub const MICROVM_BOOT_LAYOUT_VERSION: u32 = 2;
/// Contract version for one-shot restore-time microVM memory expansion.
pub const MICROVM_MEMORY_EXPANSION_VERSION: u32 = 1;
/// Linux memory-block granularity used by the x86-64 microVM guest.
pub const MICROVM_MEMORY_BLOCK_SIZE_BYTES: u64 =
    openvmm_defs::microvm::MICROVM_MEMORY_BLOCK_SIZE_BYTES;
/// Snapshot contract name for shared-status edge interrupts.
pub const MICROVM_SHARED_STATUS_INTERRUPT_MODE: &str = "edge-shared-status";
/// Clock policy applied when a snapshot is restored.
pub const ADVANCE_BY_HOST_DOWNTIME: &str = "advance_by_host_downtime";
/// Identity of a bound sandbox block: the caller-authenticated immutable
/// storage generation that every bound block of a snapshot shares.
pub const SNAPSHOT_BLOCK_IDENTITY_GENERATION: &str = "generation";
/// The retired identity of a bound sandbox block, the SHA-256 of its content.
const RETIRED_BLOCK_IDENTITY_SHA256: &str = "sha256";
/// Independent private scratch materialization.
pub const SNAPSHOT_SCRATCH_RESTORE_PRIVATE_COPY: &str = "private-copy";
/// Filesystem copy-on-write scratch materialization.
pub const SNAPSHOT_SCRATCH_RESTORE_COPY_ON_WRITE: &str = "copy-on-write";
/// Direct scratch attachment after a single-use resume claim.
pub const SNAPSHOT_SCRATCH_RESTORE_DIRECT_CLAIMED: &str = "direct-claimed";
/// Byte length of a storage generation identity.
pub const SNAPSHOT_GENERATION_ID_SIZE: usize = 16;
const MAX_MEMORY_RANGES: usize = 128;
const MAX_DEVICES: usize = 64;
const MAX_DEVICE_RANGES: usize = 16;
const MAX_STATE_UNITS: usize = 512;
const MAX_ATTACHMENTS: usize = 64;
const MAX_ATTACHMENT_IDENTITY_BYTES: usize = 4096;

/// A guest RAM range and its corresponding offset in `memory.bin`.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotMemoryRange {
    /// Guest physical base address.
    #[mesh(1)]
    pub gpa_start: u64,
    /// Range length in bytes.
    #[mesh(2)]
    pub length: u64,
    /// Byte offset in `memory.bin`.
    #[mesh(3)]
    pub file_offset: u64,
}

/// A restore-attachable guest RAM range that is absent from `memory.bin`.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotMemoryExpansionRange {
    /// Guest physical base address.
    #[mesh(1)]
    pub gpa_start: u64,
    /// Range length in bytes.
    #[mesh(2)]
    pub length: u64,
}

/// Processor topology that must be reproduced during restore.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotProcessorTopology {
    /// Socket count.
    #[mesh(1)]
    pub sockets: u32,
    /// Dies per socket.
    #[mesh(2)]
    pub dies_per_socket: u32,
    /// Cores per die.
    #[mesh(3)]
    pub cores_per_die: u32,
    /// Threads per core.
    #[mesh(4)]
    pub threads_per_core: u32,
    /// APIC IDs in virtual-processor order.
    #[mesh(5)]
    pub apic_ids: Vec<u32>,
}

/// An address range owned by a saved device.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotDeviceRange {
    /// Address space (`pmio` or `mmio`).
    #[mesh(1)]
    pub address_space: String,
    /// Range base address.
    #[mesh(2)]
    pub start: u64,
    /// Range length in bytes.
    #[mesh(3)]
    pub length: u64,
}

/// Guest-visible device identity and placement.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotDevice {
    /// Stable device identity.
    #[mesh(1)]
    pub stable_id: String,
    /// State-unit identity, including units with no mutable state.
    #[mesh(2)]
    pub state_unit_name: String,
    /// Device kind.
    #[mesh(3)]
    pub kind: String,
    /// Stable device order.
    #[mesh(4)]
    pub order: u32,
    /// PMIO or MMIO ranges.
    #[mesh(5)]
    pub ranges: Vec<SnapshotDeviceRange>,
    /// Interrupt number, or `None` for devices without an interrupt.
    #[mesh(6)]
    pub irq: Option<u32>,
    /// Transport kind, empty for non-transport devices.
    #[mesh(7)]
    pub transport: String,
    /// Effective feature banks in bank order.
    #[mesh(8)]
    pub feature_banks: Vec<u32>,
    /// Queue count.
    #[mesh(9)]
    pub queue_count: u32,
    /// Maximum queue sizes in queue order.
    #[mesh(10)]
    pub queue_max_sizes: Vec<u32>,
}

/// Stable identity for a host resource required by a device.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotAttachment {
    /// Stable attachment ID.
    #[mesh(1)]
    pub stable_id: String,
    /// Attachment kind.
    #[mesh(2)]
    pub kind: String,
    /// Whether restore requires the attachment.
    #[mesh(3)]
    pub required: bool,
    /// Reconnection policy.
    #[mesh(4)]
    pub reconnect_policy: String,
    /// Immutable identity kind.
    #[mesh(5)]
    pub identity_kind: String,
    /// Provider identity or SHA-256 bytes.
    #[mesh(6)]
    pub identity: Vec<u8>,
    /// Attachment length when applicable.
    #[mesh(7)]
    pub length: u64,
    /// Bounded reconnect timeout. Zero for non-client policies.
    #[mesh(8)]
    pub reconnect_timeout_ms: u64,
}

/// Canonical guest-visible identity of the microVM network.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotMicrovmNetwork {
    /// Required cross-platform host-network implementation contract.
    #[mesh(9)]
    pub profile: String,
    /// Guest IPv4 address in network byte order.
    #[mesh(1)]
    pub guest_ipv4: u32,
    /// IPv4 subnet prefix length.
    #[mesh(2)]
    pub prefix_length: u32,
    /// Derived gateway IPv4 address in network byte order.
    #[mesh(3)]
    pub gateway_ipv4: u32,
    /// Deterministic guest MAC address.
    #[mesh(4)]
    pub guest_mac: Vec<u8>,
    /// Deterministic gateway MAC address.
    #[mesh(5)]
    pub gateway_mac: Vec<u8>,
    /// Canonical run-scoped egress policy mode.
    #[mesh(6)]
    pub egress_policy_mode: String,
    /// SHA-256 of the canonical run-scoped egress policy.
    #[mesh(7)]
    pub egress_policy_sha256: Vec<u8>,
    /// Whether restore must supply the same policy contract.
    #[mesh(8)]
    pub egress_policy_required: bool,
    /// Version of the canonical egress-policy digest encoding.
    #[mesh(10)]
    pub egress_policy_encoding_version: u32,
    /// Guest IPv6 address of the dual-stack NIC.
    #[mesh(11)]
    pub guest_ipv6: Vec<u8>,
    /// IPv6 subnet prefix length of the dual-stack NIC.
    #[mesh(12)]
    pub ipv6_prefix_length: u32,
    /// Derived gateway IPv6 address of the dual-stack NIC.
    #[mesh(13)]
    pub gateway_ipv6: Vec<u8>,
}

/// Canonical guest-visible policy of the microVM filesystem.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotMicrovmFilesystem {
    /// Absolute guest mount target.
    #[mesh(1)]
    pub guest_mount_target: String,
    /// Snapshot-authoritative `ro` or `rw` access mode.
    #[mesh(2)]
    pub access_mode: String,
    /// Host attachment policy.
    #[mesh(3)]
    pub restore_mode: String,
    /// Fixed virtio-fs tag.
    #[mesh(4)]
    pub tag: String,
    /// Number of high-priority queues.
    #[mesh(5)]
    pub high_priority_queue_count: u32,
    /// Number of request queues.
    #[mesh(6)]
    pub request_queue_count: u32,
    /// DAX/shared-memory window size.
    #[mesh(7)]
    pub shared_memory_size: u64,
    /// Whether all opened files use direct I/O.
    #[mesh(8)]
    pub direct_io: bool,
    /// Guest entry-cache lifetime in nanoseconds.
    #[mesh(9)]
    pub entry_cache_timeout_ns: u64,
    /// Guest attribute-cache lifetime in nanoseconds.
    #[mesh(10)]
    pub attribute_cache_timeout_ns: u64,
    /// Canonical absolute host export path.
    #[mesh(11)]
    pub canonical_host_path: String,
    /// Canonical host-relative paths hidden by the virtio-fs server.
    #[mesh(12)]
    pub denied_paths: Vec<String>,
    /// Host identity of guest operations: empty for the VMM, or `caller`.
    #[mesh(13)]
    pub owner_mode: String,
    /// Canonical host-relative paths inside denied paths that the virtio-fs
    /// server exposes again.
    #[mesh(14)]
    pub allowed_paths: Vec<String>,
    /// Canonical host-relative paths that are the only parts of a read-write
    /// filesystem that the guest can modify, or none when all of it is
    /// writable.
    #[mesh(15)]
    pub writable_paths: Vec<String>,
    /// The children of an aggregate filesystem, in the order in which its
    /// root lists them, which own its policy; none for a single directory.
    #[mesh(16)]
    pub children: Vec<SnapshotMicrovmFilesystemChild>,
}

/// Canonical policy and host root of one child of an aggregate microVM
/// filesystem.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotMicrovmFilesystemChild {
    /// Name of the child under the aggregate's root.
    #[mesh(1)]
    pub name: String,
    /// Canonical absolute host path of the child's root: the directory or
    /// regular file that the child exposes.
    #[mesh(2)]
    pub canonical_host_path: String,
    /// Kind of the root's identity, as an attachment records it.
    #[mesh(3)]
    pub identity_kind: String,
    /// Identity of the child's root.
    #[mesh(4)]
    pub identity: Vec<u8>,
    /// Snapshot-authoritative `ro` or `rw` access mode.
    #[mesh(5)]
    pub access_mode: String,
    /// Canonical child-relative paths hidden by the virtio-fs server.
    #[mesh(6)]
    pub denied_paths: Vec<String>,
    /// Canonical child-relative paths inside denied paths that the virtio-fs
    /// server exposes again.
    #[mesh(7)]
    pub allowed_paths: Vec<String>,
    /// Canonical child-relative paths that are the only parts of a
    /// read-write child that the guest can modify.
    #[mesh(8)]
    pub writable_paths: Vec<String>,
    /// What the child exposes: empty for a host directory, or `file` for a
    /// regular host file.
    #[mesh(9)]
    pub kind: String,
}

/// Authoritative identity and snapshot policy for a microVM sandbox block.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotMicrovmSandboxBlock {
    /// Stable role (`distro` or `scratch`).
    #[mesh(1)]
    pub role: String,
    /// Whether the guest sees the device as read-only.
    #[mesh(2)]
    pub read_only: bool,
    /// Logical device length in bytes.
    #[mesh(3)]
    pub length: u64,
    /// Kind of immutable identity carried in `identity`.
    #[mesh(4)]
    pub identity_kind: String,
    /// Immutable layer identity or paired-scratch digest.
    #[mesh(5)]
    pub identity: Vec<u8>,
    /// Fixed snapshot-relative artifact name; empty for external layers.
    #[mesh(6)]
    pub artifact: String,
    /// Guest-visible logical block size in bytes.
    #[mesh(7)]
    pub logical_block_size: u32,
    /// Guest-visible physical block size in bytes.
    #[mesh(8)]
    pub physical_block_size: u32,
    /// Restore-time materialization policy for paired scratch.
    #[mesh(9)]
    pub restore_mode: String,
}

impl SnapshotMicrovmFilesystem {
    /// Builds the snapshot policy of `config` with its live roots: the
    /// canonical host path of a single directory, or, for an aggregate, the
    /// canonical host path, identity kind, and identity of each child's root,
    /// in child order.
    fn new(
        config: &openvmm_defs::microvm::MicrovmFilesystemConfig,
        canonical_host_path: &str,
        slot: &openvmm_defs::microvm::MicrovmFilesystemSlot,
        child_roots: &[(&str, &str, &[u8])],
    ) -> Self {
        Self {
            guest_mount_target: config.guest_mount_target.clone(),
            access_mode: config.access.as_str().to_owned(),
            restore_mode: "live-revalidate".to_owned(),
            tag: slot.tag.to_owned(),
            high_priority_queue_count: 1,
            request_queue_count: 1,
            shared_memory_size: 0,
            direct_io: true,
            entry_cache_timeout_ns: 0,
            attribute_cache_timeout_ns: 0,
            canonical_host_path: canonical_host_path.to_owned(),
            denied_paths: config.denied_paths.clone(),
            owner_mode: match config.owner {
                openvmm_defs::microvm::MicrovmFilesystemOwner::Vmm => String::new(),
                openvmm_defs::microvm::MicrovmFilesystemOwner::Caller => {
                    openvmm_defs::microvm::MicrovmFilesystemOwner::Caller
                        .as_str()
                        .to_owned()
                }
            },
            allowed_paths: config.allowed_paths.clone(),
            writable_paths: config.writable_paths.clone(),
            children: config
                .children
                .iter()
                .zip(child_roots)
                .map(|(child, (canonical_host_path, identity_kind, identity))| {
                    SnapshotMicrovmFilesystemChild {
                        name: child.name.clone(),
                        canonical_host_path: (*canonical_host_path).to_owned(),
                        identity_kind: (*identity_kind).to_owned(),
                        identity: identity.to_vec(),
                        access_mode: child.access.as_str().to_owned(),
                        denied_paths: child.denied_paths.clone(),
                        allowed_paths: child.allowed_paths.clone(),
                        writable_paths: child.writable_paths.clone(),
                        kind: snapshot_microvm_filesystem_child_kind_str(child.kind).to_owned(),
                    }
                })
                .collect(),
        }
    }
}

/// Returns the spelling of `kind` that a snapshot records: empty for a
/// directory.
fn snapshot_microvm_filesystem_child_kind_str(
    kind: openvmm_defs::microvm::MicrovmFilesystemChildKind,
) -> &'static str {
    match kind {
        openvmm_defs::microvm::MicrovmFilesystemChildKind::Directory => "",
        openvmm_defs::microvm::MicrovmFilesystemChildKind::File => "file",
    }
}

/// Parses the `ro` or `rw` access mode recorded in a snapshot filesystem
/// policy.
fn snapshot_microvm_filesystem_access(
    access_mode: &str,
) -> anyhow::Result<openvmm_defs::microvm::MicrovmFilesystemAccess> {
    match access_mode {
        "ro" => Ok(openvmm_defs::microvm::MicrovmFilesystemAccess::ReadOnly),
        "rw" => Ok(openvmm_defs::microvm::MicrovmFilesystemAccess::ReadWrite),
        mode => anyhow::bail!("snapshot filesystem access mode '{mode}' is unsupported"),
    }
}

/// Parses the guest-visible configuration that a snapshot filesystem policy
/// records, whether a single directory or an aggregate.
pub fn snapshot_microvm_filesystem_config(
    filesystem: &SnapshotMicrovmFilesystem,
) -> anyhow::Result<openvmm_defs::microvm::MicrovmFilesystemConfig> {
    let config = if filesystem.children.is_empty() {
        openvmm_defs::microvm::MicrovmFilesystemConfig::new(
            filesystem.guest_mount_target.clone(),
            snapshot_microvm_filesystem_access(&filesystem.access_mode)?,
        )
        .and_then(|config| {
            config.with_access_policy(
                filesystem.denied_paths.clone(),
                filesystem.allowed_paths.clone(),
                filesystem.writable_paths.clone(),
            )
        })
    } else {
        let children = filesystem
            .children
            .iter()
            .map(|child| {
                let name = child.name.clone();
                let access = snapshot_microvm_filesystem_access(&child.access_mode)?;
                let config = match child.kind.as_str() {
                    "" => openvmm_defs::microvm::MicrovmFilesystemChildConfig::new(name, access)?,
                    "file" => {
                        openvmm_defs::microvm::MicrovmFilesystemChildConfig::new_file(name, access)?
                    }
                    kind => anyhow::bail!(
                        "snapshot filesystem child '{}' has the unsupported kind '{kind}'",
                        child.name
                    ),
                };
                anyhow::Ok(config.with_access_policy(
                    child.denied_paths.clone(),
                    child.allowed_paths.clone(),
                    child.writable_paths.clone(),
                )?)
            })
            .collect::<anyhow::Result<Vec<_>>>()
            .context("snapshot filesystem policy is invalid")?;
        openvmm_defs::microvm::MicrovmFilesystemConfig::new_aggregate(
            filesystem.guest_mount_target.clone(),
            children,
        )
    }
    .context("snapshot filesystem policy is invalid")?;
    Ok(config.with_owner(snapshot_microvm_filesystem_owner(&filesystem.owner_mode)?))
}

/// Parses the host identity of guest operations recorded in a snapshot
/// filesystem policy.
pub fn snapshot_microvm_filesystem_owner(
    owner_mode: &str,
) -> anyhow::Result<openvmm_defs::microvm::MicrovmFilesystemOwner> {
    match owner_mode {
        "" => Ok(openvmm_defs::microvm::MicrovmFilesystemOwner::Vmm),
        "caller" => Ok(openvmm_defs::microvm::MicrovmFilesystemOwner::Caller),
        mode => anyhow::bail!("snapshot filesystem owner mode '{mode}' is unsupported"),
    }
}

impl SnapshotMicrovmNetwork {
    fn new(
        config: &openvmm_defs::microvm::MicrovmNetworkConfig,
        egress_policy: &net_backend_resources::egress::EgressPolicy,
    ) -> Self {
        let (guest_ipv6, ipv6_prefix_length, gateway_ipv6) = snapshot_ipv6_identity(config);
        Self {
            profile: config.profile.as_str().to_owned(),
            guest_ipv4: u32::from(config.guest_ipv4),
            prefix_length: u32::from(config.prefix_length),
            gateway_ipv4: u32::from(config.derived_gateway_ipv4),
            guest_mac: config.guest_mac.to_bytes().to_vec(),
            gateway_mac: config.gateway_mac.to_bytes().to_vec(),
            egress_policy_mode: egress_policy.mode_name().to_owned(),
            egress_policy_sha256: sha2::Sha256::digest(egress_policy.canonical_bytes()).to_vec(),
            egress_policy_required: egress_policy.is_active(),
            egress_policy_encoding_version:
                net_backend_resources::egress::EGRESS_POLICY_ENCODING_VERSION,
            guest_ipv6,
            ipv6_prefix_length,
            gateway_ipv6,
        }
    }
}

/// Returns the snapshot fields that record the IPv6 identity of `config`: the
/// guest address, the prefix length, and the gateway address.
fn snapshot_ipv6_identity(
    config: &openvmm_defs::microvm::MicrovmNetworkConfig,
) -> (Vec<u8>, u32, Vec<u8>) {
    (
        config.ipv6.guest_ipv6.octets().to_vec(),
        u32::from(config.ipv6.prefix_length),
        config.ipv6.derived_gateway_ipv6.octets().to_vec(),
    )
}

/// Returns the canonical network identity that a snapshot records: the
/// identity that its IPv4 address and prefix derive.
pub fn microvm_network_config_from_snapshot(
    saved: &SnapshotMicrovmNetwork,
) -> anyhow::Result<openvmm_defs::microvm::MicrovmNetworkConfig> {
    let prefix_length =
        u8::try_from(saved.prefix_length).context("snapshot network prefix does not fit in u8")?;
    let config = format!(
        "{}/{}",
        std::net::Ipv4Addr::from(saved.guest_ipv4),
        prefix_length
    )
    .parse::<openvmm_defs::microvm::MicrovmNetworkConfig>()
    .context("snapshot static network identity is invalid")?;
    let saved_ipv6 = (
        saved.guest_ipv6.clone(),
        saved.ipv6_prefix_length,
        saved.gateway_ipv6.clone(),
    );
    anyhow::ensure!(
        saved.gateway_ipv4 == u32::from(config.derived_gateway_ipv4)
            && saved.guest_mac == config.guest_mac.to_bytes()
            && saved.gateway_mac == config.gateway_mac.to_bytes()
            && saved_ipv6 == snapshot_ipv6_identity(&config),
        "snapshot static network identity is not canonical"
    );
    Ok(config)
}

/// Validates a restore-time policy against the snapshot's canonical contract.
pub fn validate_microvm_network_policy(
    saved: &SnapshotMicrovmNetwork,
    policy: &net_backend_resources::egress::EgressPolicy,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        saved.egress_policy_encoding_version
            == net_backend_resources::egress::EGRESS_POLICY_ENCODING_VERSION,
        "snapshot egress policy encoding version {} is unsupported",
        saved.egress_policy_encoding_version
    );
    let digest = sha2::Sha256::digest(policy.canonical_bytes());
    anyhow::ensure!(
        saved.egress_policy_mode == policy.mode_name()
            && saved.egress_policy_sha256 == digest.as_slice()
            && saved.egress_policy_required == policy.is_active(),
        "restore-time egress policy does not match the snapshot contract"
    );
    Ok(())
}

/// Returns the complete deny-all policy of a NIC template bound to `config`:
/// it denies every guest frame, host loopback, and inbound access, and keeps
/// no proxy endpoint.
///
/// A capture with `--network-egress deny` and `--host-loopback deny`, without
/// rules, a proxy, or ingress, records this policy. Its guest learned no DNS
/// server and announces no listeners, and its endpoint held no flows,
/// listeners, or forwards, so nothing in the snapshot depends on the policy
/// beyond the NIC's identity.
pub fn microvm_network_template_policy(
    config: &openvmm_defs::microvm::MicrovmNetworkConfig,
) -> anyhow::Result<net_backend_resources::egress::EgressPolicy> {
    use net_backend_resources::egress::EgressAction;

    Ok(config
        .bind_egress_policy(net_backend_resources::egress::EgressPolicyMode::DenyAll)?
        .with_host_loopback(EgressAction::Deny, None)?
        .with_ingress(EgressAction::Deny)
        .with_host_loopback_ingress(EgressAction::Deny))
}

/// Validates that `saved` is a NIC template, whose restore may install a
/// policy, bound to the identity that `saved` records, in place of its own,
/// and returns the template's policy, which the snapshot's contract keeps.
///
/// `saved` must record the [complete deny-all policy](microvm_network_template_policy)
/// of its own identity.
pub fn validate_microvm_network_replacement(
    saved: &SnapshotMicrovmNetwork,
) -> anyhow::Result<net_backend_resources::egress::EgressPolicy> {
    let config = microvm_network_config_from_snapshot(saved)?;
    let template = microvm_network_template_policy(&config)?;
    anyhow::ensure!(
        SnapshotMicrovmNetwork::new(&config, &template) == *saved,
        "snapshot network policy is not a complete deny-all, so a restore cannot replace it; capture the template with --network-egress deny and --host-loopback deny, without egress rules, a proxy, or ingress"
    );
    Ok(template)
}

/// Machine composition that becomes authoritative after capture.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotMachineContract {
    /// Machine profile name.
    #[mesh(1)]
    pub machine_profile: String,
    /// microVM ABI version.
    #[mesh(2)]
    pub microvm_abi_version: u32,
    /// Source hypervisor kind.
    #[mesh(3)]
    pub source_hypervisor: String,
    /// Effective kernel command line.
    #[mesh(4)]
    pub effective_command_line: String,
    /// SHA-256 of the effective command line.
    #[mesh(5)]
    pub effective_command_line_sha256: Vec<u8>,
    /// Guest RAM ranges in stable order.
    #[mesh(6)]
    pub memory_ranges: Vec<SnapshotMemoryRange>,
    /// Processor topology.
    #[mesh(7)]
    pub topology: SnapshotProcessorTopology,
    /// Guest-visible devices in stable order.
    #[mesh(8)]
    pub devices: Vec<SnapshotDevice>,
    /// Complete state-unit inventory in stable order.
    #[mesh(9)]
    pub state_unit_names: Vec<String>,
    /// Required host attachments.
    #[mesh(10)]
    pub attachments: Vec<SnapshotAttachment>,
    /// The NVX time ABI time contract; required.
    #[mesh(11)]
    pub time: Option<openvmm_defs::time_abi::SnapshotTimeContract>,
    /// The NVX time ABI CPU profile record; required.
    #[mesh(12)]
    pub cpu_profile: Option<openvmm_defs::time_abi::SnapshotCpuProfile>,
    /// Version of the fixed cold-boot and memory layout.
    #[mesh(13)]
    pub boot_layout_version: u32,
    /// Static identity of the optional microVM virtio-net device.
    #[mesh(14)]
    pub microvm_network: Option<SnapshotMicrovmNetwork>,
    /// Guest-visible policy of the optional microVM virtio-fs device.
    #[mesh(15)]
    pub microvm_filesystem: Option<SnapshotMicrovmFilesystem>,
    /// Fixed-role sandbox blocks in guest-visible order.
    #[mesh(16)]
    pub microvm_sandbox_blocks: Vec<SnapshotMicrovmSandboxBlock>,
    /// Version of the reserved restore-attachable microVM virtio-fs slot.
    #[mesh(17)]
    pub microvm_filesystem_slot_version: u32,
    /// Virtual processors online at boot, or zero when restore activation is disabled.
    #[mesh(18)]
    pub boot_online_vp_count: u32,
    /// Virtio interrupt-delivery mode.
    #[mesh(19)]
    pub virtio_interrupt_mode: String,
    /// Guest-physical base of the shared interrupt-status page, or zero when absent.
    #[mesh(20)]
    pub virtio_shared_status_page_gpa: u64,
    /// Size of the shared interrupt-status page, or zero when absent.
    #[mesh(21)]
    pub virtio_shared_status_page_size: u64,
    /// Restore-time memory expansion capability version, or zero when absent.
    #[mesh(22)]
    pub memory_expansion_version: u32,
    /// Immutable maximum guest RAM size for restore-time expansion.
    #[mesh(23)]
    pub memory_capacity_bytes: u64,
    /// Required alignment of every restore-time memory target and range.
    #[mesh(24)]
    pub memory_block_size_bytes: u64,
    /// Canonical capacity ranges absent from the captured boot memory map.
    #[mesh(25)]
    pub memory_expansion_ranges: Vec<SnapshotMemoryExpansionRange>,
}

impl SnapshotMachineContract {
    /// Sets the effective command line and its digest together.
    pub fn set_effective_command_line(&mut self, command_line: String) {
        self.effective_command_line_sha256 = sha2::Sha256::digest(command_line.as_bytes()).to_vec();
        self.effective_command_line = command_line;
    }
}

/// The live host side of the microVM filesystem that a snapshot contract
/// records.
#[derive(Clone, Debug)]
pub struct MicrovmFilesystemSource<'a> {
    /// The guest-visible configuration.
    pub config: &'a openvmm_defs::microvm::MicrovmFilesystemConfig,
    /// The canonical host root of a single directory; empty for an aggregate.
    pub canonical_host_path: &'a Path,
    /// The live attachment of the filesystem's device.
    pub attachment: SnapshotAttachment,
    /// The canonical host roots and live root attachments of an aggregate's
    /// children, in child order; none for a single directory.
    pub children: Vec<(&'a Path, &'a SnapshotAttachment)>,
}

/// The identity kind of an aggregate filesystem's attachment: the SHA-256
/// digest of its children's names and root identities, in child order.
pub const MICROVM_FILESYSTEM_AGGREGATE_IDENTITY_KIND: &str = "aggregate-sha256-v1";

/// Returns the attachment `stable_id` of an aggregate filesystem whose
/// children, in order, have the given names and root identity kinds and
/// identities.
pub fn microvm_filesystem_aggregate_attachment<'a>(
    stable_id: &str,
    children: impl IntoIterator<Item = (&'a str, &'a str, &'a [u8])>,
) -> SnapshotAttachment {
    let mut digest = sha2::Sha256::new();
    for (name, identity_kind, identity) in children {
        for field in [name.as_bytes(), identity_kind.as_bytes(), identity] {
            digest.update((field.len() as u64).to_le_bytes());
            digest.update(field);
        }
    }
    SnapshotAttachment {
        stable_id: stable_id.to_owned(),
        kind: "virtio-fs".to_owned(),
        required: true,
        reconnect_policy: "live-revalidate".to_owned(),
        identity_kind: MICROVM_FILESYSTEM_AGGREGATE_IDENTITY_KIND.to_owned(),
        identity: digest.finalize().to_vec(),
        length: 0,
        reconnect_timeout_ms: 0,
    }
}

fn microvm_snapshot_topology(processor_count: u32) -> anyhow::Result<SnapshotProcessorTopology> {
    anyhow::ensure!(
        openvmm_defs::microvm::microvm_processor_count_supported(processor_count),
        "microVM does not support {processor_count} vCPUs"
    );
    Ok(SnapshotProcessorTopology {
        sockets: 1,
        dies_per_socket: 1,
        cores_per_die: processor_count,
        threads_per_core: 1,
        apic_ids: (0..processor_count).collect(),
    })
}

fn microvm_boot_online_vp_count(
    vp_capacity: u32,
    effective_command_line: &str,
) -> anyhow::Result<u32> {
    let mut boot_online_vp_count = None;
    for token in effective_command_line.split_ascii_whitespace() {
        let Some(value) = token.strip_prefix("maxcpus=") else {
            continue;
        };
        anyhow::ensure!(
            boot_online_vp_count.is_none(),
            "microVM command line contains multiple maxcpus values"
        );
        let count = value
            .parse::<u32>()
            .context("microVM maxcpus value is invalid")?;
        anyhow::ensure!(
            openvmm_defs::microvm::microvm_processor_count_supported(count),
            "microVM does not support a boot-online count of {count}"
        );
        anyhow::ensure!(
            count <= vp_capacity,
            "microVM boot-online count {count} exceeds VP capacity {vp_capacity}"
        );
        boot_online_vp_count = Some(count);
    }
    Ok(boot_online_vp_count.unwrap_or(0))
}

/// Validates a restore-time online VP target against an opt-in snapshot contract.
pub fn validate_restore_online_vp_count(
    manifest: &SnapshotManifest,
    restore_online_vp_count: u32,
) -> anyhow::Result<()> {
    let contract = manifest
        .machine_contract
        .as_ref()
        .context("snapshot is missing the authoritative machine contract")?;
    validate_supported_microvm_contract(contract)?;
    anyhow::ensure!(
        contract.boot_online_vp_count != 0,
        "snapshot does not declare restore-time VP activation support"
    );
    anyhow::ensure!(
        openvmm_defs::microvm::microvm_processor_count_supported(restore_online_vp_count),
        "restore-online VP count {restore_online_vp_count} is not supported"
    );
    anyhow::ensure!(
        restore_online_vp_count >= contract.boot_online_vp_count,
        "restore-online VP count {restore_online_vp_count} is below boot-online count {}",
        contract.boot_online_vp_count
    );
    anyhow::ensure!(
        restore_online_vp_count <= manifest.vp_count,
        "restore-online VP count {restore_online_vp_count} exceeds VP capacity {}",
        manifest.vp_count
    );
    Ok(())
}

/// Validates and selects the expansion ranges for a restore-time RAM target.
pub fn validate_restore_memory_target(
    manifest: &SnapshotManifest,
    restore_memory_size: u64,
) -> anyhow::Result<Vec<SnapshotMemoryExpansionRange>> {
    let contract = manifest
        .machine_contract
        .as_ref()
        .context("snapshot is missing the authoritative machine contract")?;
    validate_machine_contract_shape(contract, manifest.memory_size_bytes, manifest.vp_count)?;
    anyhow::ensure!(
        contract.memory_expansion_version == MICROVM_MEMORY_EXPANSION_VERSION,
        "snapshot does not declare restore-time memory expansion support"
    );
    anyhow::ensure!(
        restore_memory_size >= manifest.memory_size_bytes,
        "restore memory target {restore_memory_size} is below snapshot RAM {}",
        manifest.memory_size_bytes
    );
    anyhow::ensure!(
        restore_memory_size <= contract.memory_capacity_bytes,
        "restore memory target {restore_memory_size} exceeds RAM capacity {}",
        contract.memory_capacity_bytes
    );
    anyhow::ensure!(
        restore_memory_size.is_multiple_of(contract.memory_block_size_bytes),
        "restore memory target {restore_memory_size} is not aligned to the {}-byte memory block size",
        contract.memory_block_size_bytes
    );
    memory_expansion_prefix(
        &contract.memory_expansion_ranges,
        restore_memory_size - manifest.memory_size_bytes,
    )
}

fn canonical_microvm_memory_ranges(memory_size: u64) -> anyhow::Result<Vec<SnapshotMemoryRange>> {
    const LOW_RAM_END: u64 = 3 * 1024 * 1024 * 1024;
    const HIGH_RAM_START: u64 = 4 * 1024 * 1024 * 1024;
    anyhow::ensure!(memory_size != 0, "microVM RAM size must be nonzero");
    let low_length = memory_size.min(LOW_RAM_END);
    let mut ranges = vec![SnapshotMemoryRange {
        gpa_start: 0,
        length: low_length,
        file_offset: 0,
    }];
    if memory_size > LOW_RAM_END {
        let high_length = memory_size - LOW_RAM_END;
        HIGH_RAM_START
            .checked_add(high_length)
            .context("microVM RAM layout overflows GPA space")?;
        ranges.push(SnapshotMemoryRange {
            gpa_start: HIGH_RAM_START,
            length: high_length,
            file_offset: LOW_RAM_END,
        });
    }
    Ok(ranges)
}

fn canonical_memory_expansion_ranges(
    memory_size: u64,
    memory_capacity: u64,
) -> anyhow::Result<Vec<SnapshotMemoryExpansionRange>> {
    anyhow::ensure!(
        memory_capacity >= memory_size,
        "RAM capacity {memory_capacity} is below snapshot RAM {memory_size}"
    );
    let mut ranges = Vec::new();
    for capacity_range in canonical_microvm_memory_ranges(memory_capacity)? {
        let logical_start = capacity_range.file_offset.max(memory_size);
        let logical_end = capacity_range
            .file_offset
            .checked_add(capacity_range.length)
            .context("microVM capacity range overflows")?;
        if logical_start >= logical_end {
            continue;
        }
        ranges.push(SnapshotMemoryExpansionRange {
            // Offset into the range first: its end fits in a u64, but
            // `gpa_start + logical_start` may not.
            gpa_start: capacity_range.gpa_start + (logical_start - capacity_range.file_offset),
            length: logical_end - logical_start,
        });
    }
    Ok(ranges)
}

fn memory_expansion_prefix(
    ranges: &[SnapshotMemoryExpansionRange],
    size: u64,
) -> anyhow::Result<Vec<SnapshotMemoryExpansionRange>> {
    let mut remaining = size;
    let mut prefix = Vec::new();
    for range in ranges {
        if remaining == 0 {
            break;
        }
        let length = range.length.min(remaining);
        prefix.push(SnapshotMemoryExpansionRange {
            gpa_start: range.gpa_start,
            length,
        });
        remaining -= length;
    }
    anyhow::ensure!(
        remaining == 0,
        "memory expansion ranges do not cover target"
    );
    Ok(prefix)
}

/// Returns the feature banks of an exact virtio feature mask, in bank order.
fn feature_banks(features: u64) -> Vec<u32> {
    vec![features as u32, (features >> 32) as u32]
}

/// Returns the snapshot device of a fixed virtio-fs slot.
fn microvm_filesystem_device(
    slot: &openvmm_defs::microvm::MicrovmFilesystemSlot,
    order: usize,
) -> SnapshotDevice {
    SnapshotDevice {
        stable_id: slot.stable_id.to_owned(),
        state_unit_name: format!("virtiofs-{}", slot.mmio_base),
        kind: "virtio-fs".to_owned(),
        order: order as u32,
        ranges: vec![SnapshotDeviceRange {
            address_space: "mmio".to_owned(),
            start: slot.mmio_base,
            length: openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
        }],
        irq: Some(slot.irq),
        transport: "virtio-mmio".to_owned(),
        feature_banks: feature_banks(openvmm_defs::microvm::MICROVM_VIRTIO_FS_FEATURES),
        queue_count: 2,
        queue_max_sizes: vec![256, 256],
    }
}

/// Returns the identity kind of a filesystem root captured on
/// `source_hypervisor`'s host.
fn microvm_filesystem_root_identity_kind(source_hypervisor: &str) -> Option<&'static str> {
    match source_hypervisor {
        "kvm" | "mshv" => Some("unix-device-inode-v1"),
        "whp" => Some("windows-volume-file-id-v1"),
        _ => None,
    }
}

/// Validates the live attachment of `filesystem` in `slot` and returns its
/// snapshot policy.
fn microvm_filesystem_policy(
    source_hypervisor: &str,
    slot: &openvmm_defs::microvm::MicrovmFilesystemSlot,
    filesystem: &MicrovmFilesystemSource<'_>,
) -> anyhow::Result<SnapshotMicrovmFilesystem> {
    let root_identity_kind = microvm_filesystem_root_identity_kind(source_hypervisor);
    let attachment = &filesystem.attachment;
    let identity_kind = if filesystem.config.is_aggregate() {
        Some(MICROVM_FILESYSTEM_AGGREGATE_IDENTITY_KIND)
    } else {
        root_identity_kind
    };
    anyhow::ensure!(
        attachment.stable_id == slot.stable_id
            && attachment.kind == "virtio-fs"
            && attachment.required
            && attachment.reconnect_policy == "live-revalidate"
            && identity_kind == Some(attachment.identity_kind.as_str())
            && !attachment.identity.is_empty()
            && attachment.identity.len() <= MAX_ATTACHMENT_IDENTITY_BYTES
            && attachment.length == 0
            && attachment.reconnect_timeout_ms == 0,
        "microVM filesystem attachment has an unsupported live-revalidation policy"
    );
    if !filesystem.config.is_aggregate() {
        let canonical_host_path = filesystem
            .canonical_host_path
            .to_str()
            .context("microVM filesystem canonical host path is not valid UTF-8")?;
        anyhow::ensure!(
            !canonical_host_path.is_empty() && filesystem.children.is_empty(),
            "microVM filesystem canonical host path is empty"
        );
        return Ok(SnapshotMicrovmFilesystem::new(
            filesystem.config,
            canonical_host_path,
            slot,
            &[],
        ));
    }

    anyhow::ensure!(
        filesystem.canonical_host_path.as_os_str().is_empty()
            && filesystem.children.len() == filesystem.config.children.len(),
        "microVM aggregate filesystem roots do not match its children"
    );
    let mut child_roots = Vec::with_capacity(filesystem.children.len());
    for (child, (root_path, root)) in filesystem.config.children.iter().zip(&filesystem.children) {
        let root_path = root_path
            .to_str()
            .context("microVM aggregate child canonical host path is not valid UTF-8")?;
        anyhow::ensure!(
            !root_path.is_empty()
                && root_identity_kind == Some(root.identity_kind.as_str())
                && !root.identity.is_empty()
                && root.identity.len() <= MAX_ATTACHMENT_IDENTITY_BYTES,
            "microVM aggregate child '{}' has an unsupported host root",
            child.name
        );
        child_roots.push((
            root_path,
            root.identity_kind.as_str(),
            root.identity.as_slice(),
        ));
    }
    let expected = microvm_filesystem_aggregate_attachment(
        slot.stable_id,
        filesystem.config.children.iter().zip(&child_roots).map(
            |(child, (_, identity_kind, identity))| {
                (child.name.as_str(), *identity_kind, *identity)
            },
        ),
    );
    anyhow::ensure!(
        *attachment == expected,
        "microVM aggregate filesystem attachment does not match its children"
    );
    Ok(SnapshotMicrovmFilesystem::new(
        filesystem.config,
        "",
        slot,
        &child_roots,
    ))
}

/// Builds the authoritative microVM machine contract, with the time ABI
/// records `time` and `cpu_profile`.
///
/// The virtio-fs slot is always reserved, and `filesystem` occupies it.
pub fn microvm_machine_contract(
    source_hypervisor: &str,
    boot_layout_version: u32,
    effective_command_line: String,
    network: Option<(
        &openvmm_defs::microvm::MicrovmNetworkConfig,
        &net_backend_resources::egress::EgressPolicy,
        SnapshotAttachment,
    )>,
    filesystem_slot: bool,
    filesystem: Option<MicrovmFilesystemSource<'_>>,
    console_attachment: Option<SnapshotAttachment>,
    control_console_attachment: Option<SnapshotAttachment>,
    sandbox_blocks: Vec<SnapshotMicrovmSandboxBlock>,
    processor_count: u32,
    memory_size: u64,
    memory_capacity: Option<u64>,
    state_unit_names: Vec<String>,
    time: openvmm_defs::time_abi::SnapshotTimeContract,
    cpu_profile: openvmm_defs::time_abi::SnapshotCpuProfile,
) -> anyhow::Result<SnapshotMachineContract> {
    anyhow::ensure!(
        matches!(source_hypervisor, "kvm" | "mshv" | "whp"),
        "microVM snapshots require the KVM, MSHV, or WHP hypervisor"
    );
    let topology = microvm_snapshot_topology(processor_count)?;
    let boot_online_vp_count =
        microvm_boot_online_vp_count(processor_count, &effective_command_line)?;

    let memory_ranges = canonical_microvm_memory_ranges(memory_size)?;
    let (
        memory_expansion_version,
        memory_capacity_bytes,
        memory_block_size_bytes,
        memory_expansion_ranges,
    ) = if let Some(memory_capacity) = memory_capacity {
        anyhow::ensure!(
            memory_size.is_multiple_of(MICROVM_MEMORY_BLOCK_SIZE_BYTES),
            "snapshot RAM {memory_size} is not aligned to the {MICROVM_MEMORY_BLOCK_SIZE_BYTES}-byte memory block size"
        );
        anyhow::ensure!(
            memory_capacity.is_multiple_of(MICROVM_MEMORY_BLOCK_SIZE_BYTES),
            "RAM capacity {memory_capacity} is not aligned to the {MICROVM_MEMORY_BLOCK_SIZE_BYTES}-byte memory block size"
        );
        (
            MICROVM_MEMORY_EXPANSION_VERSION,
            memory_capacity,
            MICROVM_MEMORY_BLOCK_SIZE_BYTES,
            canonical_memory_expansion_ranges(memory_size, memory_capacity)?,
        )
    } else {
        (0, 0, 0, Vec::new())
    };

    let device = |stable_id: &str,
                  state_unit_name: &str,
                  kind: &str,
                  ranges: Vec<SnapshotDeviceRange>,
                  irq: Option<u32>,
                  order: u32| SnapshotDevice {
        stable_id: stable_id.to_owned(),
        state_unit_name: state_unit_name.to_owned(),
        kind: kind.to_owned(),
        order,
        ranges,
        irq,
        transport: String::new(),
        feature_banks: Vec::new(),
        queue_count: 0,
        queue_max_sizes: Vec::new(),
    };
    let pmio = |start, length| SnapshotDeviceRange {
        address_space: "pmio".to_owned(),
        start,
        length,
    };
    let mmio = |start, length| SnapshotDeviceRange {
        address_space: "mmio".to_owned(),
        start,
        length,
    };

    let mut devices = vec![
        device("partition", "partition", "partition", Vec::new(), None, 0),
        device("vp0", "partition", "vcpu", Vec::new(), None, 1),
        device("vmtime", "vmtime", "clock", Vec::new(), None, 2),
        device(
            "pic",
            "pic",
            "pic",
            vec![pmio(0x20, 2), pmio(0xa0, 2)],
            None,
            3,
        ),
        device(
            "ioapic",
            "ioapic",
            "ioapic",
            vec![mmio(0xfec0_0000, 0x1000)],
            None,
            4,
        ),
        device(
            "lapic",
            "partition",
            "lapic",
            vec![mmio(0xfee0_0000, 0x1000)],
            None,
            5,
        ),
        device("pit", "pit", "pit", vec![pmio(0x40, 4)], Some(0), 6),
        device("rtc", "rtc", "rtc", vec![pmio(0x70, 2)], Some(8), 7),
        device(
            "microvm-portb",
            "microvm-portb",
            "portb",
            vec![pmio(0xe9, 2)],
            None,
            8,
        ),
        device(
            "microvm-shutdown",
            "microvm-shutdown",
            "shutdown",
            vec![pmio(0x604, 1)],
            None,
            9,
        ),
        device(
            "microvm-snapshot-request",
            "microvm-snapshot-request",
            "snapshot-request",
            vec![pmio(0x605, 1)],
            None,
            10,
        ),
    ];
    let mut attachments = Vec::new();
    let microvm_network = if let Some((network, egress_policy, attachment)) = network {
        let policy_is_valid = matches!(source_hypervisor, "kvm" | "mshv" | "whp")
            && attachment.reconnect_policy == "recreate-endpoint"
            && !attachment.required
            && attachment.identity_kind == "user-mode-nat"
            && attachment.identity == b"consomme";
        anyhow::ensure!(
            attachment.stable_id == "net:microvm0"
                && attachment.kind == "virtio-net"
                && policy_is_valid
                && !attachment.identity.is_empty()
                && attachment.identity.len() <= MAX_ATTACHMENT_IDENTITY_BYTES
                && attachment.length == 0
                && attachment.reconnect_timeout_ms == 0,
            "microVM network attachment has an unsupported endpoint policy"
        );
        let irq = openvmm_defs::microvm::microvm_virtio_net_irq(Some(source_hypervisor))?;
        let discovery = format!(
            "virtio_mmio.device={:#x}@{:#x}:{irq}",
            openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
            openvmm_defs::microvm::MICROVM_VIRTIO_NET_MMIO_BASE,
        );
        let tokens = effective_command_line
            .split_ascii_whitespace()
            .collect::<HashSet<_>>();
        anyhow::ensure!(
            tokens.contains(discovery.as_str())
                && network
                    .command_line_fragment()
                    .split_ascii_whitespace()
                    .all(|token| tokens.contains(token)),
            "microVM network command line does not match its saved identity"
        );
        devices.push(SnapshotDevice {
            stable_id: "net:microvm0".to_owned(),
            state_unit_name: format!(
                "virtio-net-{}",
                openvmm_defs::microvm::MICROVM_VIRTIO_NET_MMIO_BASE
            ),
            kind: "virtio-net".to_owned(),
            order: devices.len() as u32,
            ranges: vec![mmio(
                openvmm_defs::microvm::MICROVM_VIRTIO_NET_MMIO_BASE,
                openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
            )],
            irq: Some(irq),
            transport: "virtio-mmio".to_owned(),
            feature_banks: feature_banks(openvmm_defs::microvm::MICROVM_VIRTIO_NET_FEATURES),
            queue_count: 2,
            queue_max_sizes: vec![256, 256],
        });
        attachments.push(attachment);
        Some(SnapshotMicrovmNetwork::new(network, egress_policy))
    } else {
        None
    };
    let slot = &openvmm_defs::microvm::MICROVM_FILESYSTEM_SLOTS[0];
    let tokens = effective_command_line
        .split_ascii_whitespace()
        .collect::<Vec<_>>();
    let discovery = slot.discovery_token();
    anyhow::ensure!(
        tokens.iter().filter(|token| **token == discovery).count() == 1,
        "microVM virtio-fs slot {} must be discovered once by the effective command line",
        slot.stable_id
    );
    // The bootstrap tokens of the attached filesystem, exactly.
    let bootstrap = tokens
        .iter()
        .copied()
        .filter(|token| {
            [
                "virtfs_dir=",
                "virtfs_tag=",
                "virtfs_mode=",
                "virtfs_aggregate=",
            ]
            .iter()
            .any(|prefix| token.starts_with(prefix))
        })
        .collect::<Vec<_>>();
    let expected_bootstrap = filesystem
        .as_ref()
        .map(|filesystem| filesystem.config.command_line_fragment(slot))
        .unwrap_or_default();
    anyhow::ensure!(
        bootstrap
            == expected_bootstrap
                .split_ascii_whitespace()
                .collect::<Vec<_>>(),
        "microVM filesystem command line does not match its saved policy"
    );
    devices.push(microvm_filesystem_device(slot, devices.len()));
    let microvm_filesystem = filesystem
        .map(|filesystem| {
            let policy = microvm_filesystem_policy(source_hypervisor, slot, &filesystem)?;
            attachments.push(filesystem.attachment);
            anyhow::Ok(policy)
        })
        .transpose()?;
    if let Some(attachment) = console_attachment {
        // A boot console never has a TCP endpoint, which a guest could reach
        // through the host-loopback mapping of its gateway.
        let policy_is_valid = match attachment.reconnect_policy.as_str() {
            "recreate-listener" => {
                !attachment.required
                    && attachment.reconnect_timeout_ms == 0
                    && matches!(
                        attachment.identity_kind.as_str(),
                        "unix-socket" | "named-pipe"
                    )
            }
            "reconnect-client" => {
                attachment.required
                    && attachment.reconnect_timeout_ms
                        == openvmm_defs::microvm::MICROVM_CONSOLE_RECONNECT_TIMEOUT_MS
                    && matches!(
                        attachment.identity_kind.as_str(),
                        "unix-socket" | "named-pipe"
                    )
            }
            "require-inherited-attachment" => {
                attachment.required
                    && attachment.reconnect_timeout_ms == 0
                    && attachment.identity_kind == "provider"
                    && attachment.identity == b"console"
            }
            "discard-while-disconnected" => {
                !attachment.required
                    && attachment.reconnect_timeout_ms == 0
                    && attachment.identity_kind == "disconnected"
                    && attachment.identity == b"discard"
            }
            _ => false,
        };
        anyhow::ensure!(
            attachment.stable_id == "console:microvm-virtio0"
                && attachment.kind == "virtio-console"
                && policy_is_valid
                && !attachment.identity.is_empty()
                && attachment.identity.len() <= MAX_ATTACHMENT_IDENTITY_BYTES
                && attachment.length == 0,
            "microVM console attachment has an unsupported reconnect policy"
        );
        devices.push(SnapshotDevice {
            stable_id: "console:microvm-virtio0".to_owned(),
            state_unit_name: format!(
                "virtio-console-{}",
                openvmm_defs::microvm::MICROVM_VIRTIO_CONSOLE_MMIO_BASE
            ),
            kind: "virtio-console".to_owned(),
            order: devices.len() as u32,
            ranges: vec![mmio(
                openvmm_defs::microvm::MICROVM_VIRTIO_CONSOLE_MMIO_BASE,
                openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
            )],
            irq: Some(openvmm_defs::microvm::MICROVM_VIRTIO_CONSOLE_IRQ),
            transport: "virtio-mmio".to_owned(),
            feature_banks: feature_banks(openvmm_defs::microvm::MICROVM_VIRTIO_CONSOLE_FEATURES),
            queue_count: 2,
            queue_max_sizes: vec![256, 256],
        });
        attachments.push(attachment);
    }

    for block in &sandbox_blocks {
        let role = match block.role.as_str() {
            "distro" => openvmm_defs::microvm::MicrovmSandboxBlockRole::Distro,
            "scratch" => openvmm_defs::microvm::MicrovmSandboxBlockRole::Scratch,
            role => anyhow::bail!("snapshot sandbox block role '{role}' is unsupported"),
        };
        let discovery = format!(
            "virtio_mmio.device={:#x}@{:#x}:{}",
            openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
            role.mmio_base(),
            role.irq(),
        );
        anyhow::ensure!(
            effective_command_line
                .split_ascii_whitespace()
                .any(|token| token == discovery),
            "microVM sandbox block '{}' is missing from the effective command line",
            block.role
        );
        devices.push(SnapshotDevice {
            stable_id: format!("blk:sandbox:{}", role.as_str()),
            state_unit_name: format!("virtio-blk-{}", role.mmio_base()),
            kind: "virtio-blk".to_owned(),
            order: devices.len() as u32,
            ranges: vec![mmio(
                role.mmio_base(),
                openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
            )],
            irq: Some(role.irq()),
            transport: "virtio-mmio".to_owned(),
            feature_banks: feature_banks(openvmm_defs::microvm::microvm_sandbox_block_features(
                role,
            )),
            queue_count: 1,
            queue_max_sizes: vec![256],
        });
    }
    if let Some(attachment) = control_console_attachment {
        let policy_is_valid = match attachment.reconnect_policy.as_str() {
            "broker-authenticated-listener" => {
                !attachment.required
                    && attachment.reconnect_timeout_ms == 0
                    && matches!(
                        attachment.identity_kind.as_str(),
                        "unix-socket" | "named-pipe"
                    )
            }
            "broker-disconnected" => {
                !attachment.required
                    && attachment.reconnect_timeout_ms == 0
                    && attachment.identity_kind == "disconnected"
                    && attachment.identity == b"discard"
            }
            _ => false,
        };
        anyhow::ensure!(
            attachment.stable_id == "console:microvm-control0"
                && attachment.kind == "virtio-control-console"
                && policy_is_valid
                && !attachment.identity.is_empty()
                && attachment.identity.len() <= MAX_ATTACHMENT_IDENTITY_BYTES
                && attachment.length == 0,
            "microVM control console attachment has an unsupported reconnect policy"
        );
        let discovery = format!(
            "virtio_mmio.device={:#x}@{:#x}:{}",
            openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
            openvmm_defs::microvm::MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE,
            openvmm_defs::microvm::MICROVM_VIRTIO_CONTROL_CONSOLE_IRQ,
        );
        let tokens = effective_command_line
            .split_ascii_whitespace()
            .collect::<HashSet<_>>();
        anyhow::ensure!(
            tokens.contains(discovery.as_str())
                && tokens.contains(openvmm_defs::microvm::MICROVM_CONTROL_TTY_COMMAND_LINE),
            "microVM control console command line does not match its saved identity"
        );
        devices.push(SnapshotDevice {
            stable_id: "console:microvm-control0".to_owned(),
            state_unit_name: format!(
                "virtio-control-console-{}",
                openvmm_defs::microvm::MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE
            ),
            kind: "virtio-control-console".to_owned(),
            order: devices.len() as u32,
            ranges: vec![mmio(
                openvmm_defs::microvm::MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE,
                openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
            )],
            irq: Some(openvmm_defs::microvm::MICROVM_VIRTIO_CONTROL_CONSOLE_IRQ),
            transport: "virtio-mmio".to_owned(),
            feature_banks: feature_banks(openvmm_defs::microvm::MICROVM_VIRTIO_CONSOLE_FEATURES),
            queue_count: 2,
            queue_max_sizes: vec![256, 256],
        });
        attachments.push(attachment);
    }

    let mut contract = SnapshotMachineContract {
        machine_profile: "microvm".to_owned(),
        microvm_abi_version: openvmm_defs::microvm::MICROVM_ABI_VERSION,
        source_hypervisor: source_hypervisor.to_owned(),
        effective_command_line: String::new(),
        effective_command_line_sha256: Vec::new(),
        memory_ranges,
        topology,
        devices,
        state_unit_names,
        attachments,
        boot_layout_version,
        microvm_network,
        microvm_filesystem,
        microvm_sandbox_blocks: sandbox_blocks,
        microvm_filesystem_slot_version: MICROVM_FILESYSTEM_SLOT_VERSION,
        boot_online_vp_count,
        virtio_interrupt_mode: MICROVM_SHARED_STATUS_INTERRUPT_MODE.to_owned(),
        virtio_shared_status_page_gpa: openvmm_defs::microvm::MICROVM_SHARED_STATUS_PAGE_GPA,
        virtio_shared_status_page_size: openvmm_defs::microvm::MICROVM_SHARED_STATUS_PAGE_SIZE,
        memory_expansion_version,
        memory_capacity_bytes,
        memory_block_size_bytes,
        memory_expansion_ranges,
        time: Some(time),
        cpu_profile: Some(cpu_profile),
    };
    contract.set_effective_command_line(effective_command_line);
    validate_machine_contract_shape(&contract, memory_size, processor_count)?;
    Ok(contract)
}

/// Returns whether restore must hold external device input until guest repair completes.
pub fn requires_post_restore_gate(manifest: &SnapshotManifest) -> bool {
    manifest.machine_contract.as_ref().is_some_and(|contract| {
        matches!(
            contract.microvm_abi_version,
            openvmm_defs::microvm::MICROVM_ABI_VERSION
        )
    }) && !manifest.snapshot_tier.is_empty()
}

pub(super) fn paired_scratch_block(
    manifest: &SnapshotManifest,
) -> Option<&SnapshotMicrovmSandboxBlock> {
    manifest
        .machine_contract
        .as_ref()?
        .microvm_sandbox_blocks
        .iter()
        .find(|block| block.artifact == SCRATCH_FILE_NAME)
}

/// Rejects a snapshot contract that does not use the supported persisted microVM identities.
pub fn validate_supported_microvm_contract(
    contract: &SnapshotMachineContract,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        contract.microvm_abi_version == openvmm_defs::microvm::MICROVM_ABI_VERSION,
        "snapshot microVM ABI version {} is unsupported; this OpenVMM supports version {}",
        contract.microvm_abi_version,
        openvmm_defs::microvm::MICROVM_ABI_VERSION,
    );
    anyhow::ensure!(
        contract.boot_layout_version == MICROVM_BOOT_LAYOUT_VERSION,
        "snapshot boot layout version {} is unsupported; this OpenVMM supports version {}",
        contract.boot_layout_version,
        MICROVM_BOOT_LAYOUT_VERSION,
    );
    Ok(())
}

/// Validate and exactly compare an authoritative microVM machine contract.
pub fn validate_microvm_machine_contract(
    manifest: &SnapshotManifest,
    expected: &SnapshotMachineContract,
) -> anyhow::Result<()> {
    let contract = manifest
        .machine_contract
        .as_ref()
        .context("snapshot is missing the authoritative machine contract")?;
    validate_machine_contract_shape(contract, manifest.memory_size_bytes, manifest.vp_count)?;

    anyhow::ensure!(
        contract.machine_profile == "microvm",
        "snapshot machine profile '{}' is not microvm",
        contract.machine_profile,
    );
    anyhow::ensure!(
        contract.machine_profile == expected.machine_profile,
        "snapshot machine profile doesn't match the requested machine"
    );
    anyhow::ensure!(
        contract.microvm_abi_version == expected.microvm_abi_version,
        "snapshot microVM ABI version {} doesn't match expected {}",
        contract.microvm_abi_version,
        expected.microvm_abi_version,
    );
    anyhow::ensure!(
        contract.microvm_filesystem_slot_version == expected.microvm_filesystem_slot_version,
        "snapshot microVM filesystem slot capability doesn't match the requested machine"
    );
    anyhow::ensure!(
        contract.source_hypervisor == expected.source_hypervisor,
        "snapshot source hypervisor '{}' doesn't match expected '{}'",
        contract.source_hypervisor,
        expected.source_hypervisor,
    );
    anyhow::ensure!(
        contract.boot_layout_version == expected.boot_layout_version,
        "snapshot boot layout version doesn't match the requested machine"
    );
    anyhow::ensure!(
        contract.virtio_interrupt_mode == expected.virtio_interrupt_mode
            && contract.virtio_shared_status_page_gpa == expected.virtio_shared_status_page_gpa
            && contract.virtio_shared_status_page_size == expected.virtio_shared_status_page_size,
        "snapshot virtio interrupt contract doesn't match the requested machine"
    );
    anyhow::ensure!(
        contract.effective_command_line == expected.effective_command_line,
        "snapshot effective command line doesn't match the requested machine"
    );
    anyhow::ensure!(
        contract.memory_ranges == expected.memory_ranges,
        "snapshot RAM layout doesn't match the requested machine"
    );
    anyhow::ensure!(
        contract.memory_expansion_version == expected.memory_expansion_version
            && contract.memory_capacity_bytes == expected.memory_capacity_bytes
            && contract.memory_block_size_bytes == expected.memory_block_size_bytes
            && contract.memory_expansion_ranges == expected.memory_expansion_ranges,
        "snapshot RAM capacity contract doesn't match the requested machine"
    );
    anyhow::ensure!(
        contract.topology == expected.topology,
        "snapshot processor topology doesn't match the requested machine"
    );
    anyhow::ensure!(
        contract.boot_online_vp_count == expected.boot_online_vp_count,
        "snapshot boot-online VP count doesn't match the requested machine"
    );
    anyhow::ensure!(
        contract.devices == expected.devices,
        "snapshot device inventory, order, or configuration doesn't match the requested machine"
    );
    anyhow::ensure!(
        contract.state_unit_names == expected.state_unit_names,
        "snapshot state-unit inventory or order doesn't match the requested machine"
    );
    anyhow::ensure!(
        contract.attachments == expected.attachments,
        "snapshot attachment inventory doesn't match the supplied attachments"
    );
    anyhow::ensure!(
        contract.microvm_network == expected.microvm_network,
        "snapshot static network identity doesn't match the requested machine"
    );
    anyhow::ensure!(
        contract.microvm_filesystem == expected.microvm_filesystem,
        "snapshot filesystem policy doesn't match the requested machine"
    );
    anyhow::ensure!(
        {
            let mut expected_blocks = expected.microvm_sandbox_blocks.clone();
            if manifest.snapshot_tier == SNAPSHOT_TIER_PLATFORM {
                for block in &mut expected_blocks {
                    if block.read_only {
                        block.identity_kind = "unbound".to_owned();
                        block.identity.clear();
                    }
                }
            }
            contract.microvm_sandbox_blocks == expected_blocks
        },
        "snapshot sandbox block topology or identity doesn't match the requested machine"
    );
    // The time ABI records are not compared: the restore preflight checks
    // them against this host's rates and CPU profile.
    Ok(())
}

pub(super) fn validate_machine_contract_shape(
    contract: &SnapshotMachineContract,
    memory_size: u64,
    vp_count: u32,
) -> anyhow::Result<()> {
    validate_supported_microvm_contract(contract)?;
    anyhow::ensure!(
        contract.virtio_interrupt_mode == MICROVM_SHARED_STATUS_INTERRUPT_MODE
            && contract.virtio_shared_status_page_gpa
                == openvmm_defs::microvm::MICROVM_SHARED_STATUS_PAGE_GPA
            && contract.virtio_shared_status_page_size
                == openvmm_defs::microvm::MICROVM_SHARED_STATUS_PAGE_SIZE,
        "snapshot microVM shared-status interrupt contract is invalid"
    );
    // A restore reuses the saved string verbatim, so it is checked as saved
    // and never rewritten to fit.
    openvmm_defs::microvm::check_microvm_command_line(&contract.effective_command_line)
        .context("snapshot effective command line is invalid")?;
    validate_sha256(
        &contract.effective_command_line_sha256,
        "effective command line",
    )?;
    verify_digest(
        contract.effective_command_line.as_bytes(),
        &contract.effective_command_line_sha256,
        "effective command line",
    )?;
    super::time::validate_time_abi_contract(contract)?;

    anyhow::ensure!(
        !contract.memory_ranges.is_empty() && contract.memory_ranges.len() <= MAX_MEMORY_RANGES,
        "snapshot RAM range count is invalid"
    );
    let mut total_memory = 0_u64;
    for (index, range) in contract.memory_ranges.iter().enumerate() {
        anyhow::ensure!(range.length != 0, "snapshot RAM range {index} is empty");
        let gpa_end = range
            .gpa_start
            .checked_add(range.length)
            .with_context(|| format!("snapshot RAM range {index} overflows GPA space"))?;
        let file_end = range
            .file_offset
            .checked_add(range.length)
            .with_context(|| format!("snapshot RAM range {index} overflows file space"))?;
        anyhow::ensure!(
            file_end <= memory_size,
            "snapshot RAM range {index} exceeds memory.bin"
        );
        total_memory = total_memory
            .checked_add(range.length)
            .context("snapshot total RAM size overflows")?;
        for previous in &contract.memory_ranges[..index] {
            let previous_gpa_end = previous.gpa_start + previous.length;
            let previous_file_end = previous.file_offset + previous.length;
            anyhow::ensure!(
                gpa_end <= previous.gpa_start || range.gpa_start >= previous_gpa_end,
                "snapshot RAM ranges overlap in GPA space"
            );
            anyhow::ensure!(
                file_end <= previous.file_offset || range.file_offset >= previous_file_end,
                "snapshot RAM ranges overlap in memory.bin"
            );
        }
    }
    anyhow::ensure!(
        total_memory == memory_size,
        "snapshot RAM ranges cover {total_memory} bytes, expected {memory_size}"
    );
    match contract.memory_expansion_version {
        0 => anyhow::ensure!(
            contract.memory_capacity_bytes == 0
                && contract.memory_block_size_bytes == 0
                && contract.memory_expansion_ranges.is_empty(),
            "snapshot without memory expansion has a RAM capacity contract"
        ),
        MICROVM_MEMORY_EXPANSION_VERSION => {
            anyhow::ensure!(
                memory_size.is_multiple_of(MICROVM_MEMORY_BLOCK_SIZE_BYTES),
                "snapshot RAM is not memory-block aligned"
            );
            anyhow::ensure!(
                contract.memory_block_size_bytes == MICROVM_MEMORY_BLOCK_SIZE_BYTES,
                "snapshot memory block size {} is unsupported",
                contract.memory_block_size_bytes
            );
            anyhow::ensure!(
                contract.memory_capacity_bytes >= memory_size
                    && contract
                        .memory_capacity_bytes
                        .is_multiple_of(MICROVM_MEMORY_BLOCK_SIZE_BYTES),
                "snapshot RAM capacity is invalid"
            );
            anyhow::ensure!(
                contract.memory_ranges == canonical_microvm_memory_ranges(memory_size)?,
                "snapshot base RAM ranges are not canonical"
            );
            anyhow::ensure!(
                contract.memory_expansion_ranges
                    == canonical_memory_expansion_ranges(
                        memory_size,
                        contract.memory_capacity_bytes,
                    )?,
                "snapshot memory expansion ranges are not canonical"
            );
        }
        version => {
            anyhow::bail!("snapshot memory expansion contract version {version} is unsupported")
        }
    }

    let topology = &contract.topology;
    let topology_vp_count = u64::from(topology.sockets)
        .checked_mul(u64::from(topology.dies_per_socket))
        .and_then(|count| count.checked_mul(u64::from(topology.cores_per_die)))
        .and_then(|count| count.checked_mul(u64::from(topology.threads_per_core)))
        .context("snapshot processor topology overflows")?;
    anyhow::ensure!(
        topology_vp_count == u64::from(vp_count) && topology.apic_ids.len() == vp_count as usize,
        "snapshot processor topology doesn't describe {vp_count} virtual processors"
    );
    ensure_unique(&topology.apic_ids, "APIC ID")?;
    anyhow::ensure!(
        *topology == microvm_snapshot_topology(vp_count)?,
        "snapshot processor topology is not canonical for the microVM"
    );
    anyhow::ensure!(
        contract.boot_online_vp_count
            == microvm_boot_online_vp_count(vp_count, &contract.effective_command_line)?,
        "snapshot boot-online VP count does not match the effective command line"
    );

    if let Some(network) = &contract.microvm_network {
        anyhow::ensure!(
            network.profile == openvmm_defs::microvm::MicrovmNetworkProfile::Portable.as_str(),
            "snapshot microVM network profile '{}' is unsupported",
            network.profile
        );
        microvm_network_config_from_snapshot(network)?;
        let valid_policy_requirement = match network.egress_policy_mode.as_str() {
            "allow-all" => !network.egress_policy_required,
            "deny-all" | "allow-list" | "block-list" | "endpoint" => network.egress_policy_required,
            "rules" => true,
            _ => false,
        };
        anyhow::ensure!(
            valid_policy_requirement,
            "snapshot egress policy requirement is invalid"
        );
        anyhow::ensure!(
            network.egress_policy_encoding_version
                == net_backend_resources::egress::EGRESS_POLICY_ENCODING_VERSION,
            "snapshot egress policy encoding version {} is unsupported",
            network.egress_policy_encoding_version
        );
        validate_sha256(&network.egress_policy_sha256, "egress policy")?;
    }
    let slot = &openvmm_defs::microvm::MICROVM_FILESYSTEM_SLOTS[0];
    // A snapshot of an earlier OpenVMM can record a second virtio-fs slot.
    anyhow::ensure!(
        contract
            .devices
            .iter()
            .filter(|device| device.kind == "virtio-fs")
            .all(|device| device.stable_id == slot.stable_id)
            && contract
                .attachments
                .iter()
                .filter(|attachment| attachment.kind == "virtio-fs")
                .all(|attachment| attachment.stable_id == slot.stable_id),
        "snapshot attaches a microVM virtio-fs slot other than {}; this OpenVMM has one virtio-fs slot, so a snapshot that attached a second share cannot be restored",
        slot.stable_id
    );
    if let Some(filesystem) = &contract.microvm_filesystem {
        let parsed = snapshot_microvm_filesystem_config(filesystem)?;
        if parsed.is_aggregate() {
            let root_identity_kind =
                microvm_filesystem_root_identity_kind(&contract.source_hypervisor);
            anyhow::ensure!(
                filesystem.canonical_host_path.is_empty(),
                "snapshot aggregate filesystem has a host path of its own"
            );
            for child in &filesystem.children {
                anyhow::ensure!(
                    !child.canonical_host_path.is_empty()
                        && root_identity_kind == Some(child.identity_kind.as_str())
                        && !child.identity.is_empty()
                        && child.identity.len() <= MAX_ATTACHMENT_IDENTITY_BYTES,
                    "snapshot aggregate filesystem child '{}' has an invalid host root",
                    child.name
                );
            }
            let expected = microvm_filesystem_aggregate_attachment(
                slot.stable_id,
                filesystem.children.iter().map(|child| {
                    (
                        child.name.as_str(),
                        child.identity_kind.as_str(),
                        child.identity.as_slice(),
                    )
                }),
            );
            anyhow::ensure!(
                contract
                    .attachments
                    .iter()
                    .filter(|attachment| attachment.stable_id == slot.stable_id)
                    .all(
                        |attachment| attachment.identity_kind == expected.identity_kind
                            && attachment.identity == expected.identity
                    ),
                "snapshot aggregate filesystem attachment does not match its children"
            );
        } else {
            anyhow::ensure!(
                !filesystem.canonical_host_path.is_empty(),
                "snapshot filesystem canonical host path is missing"
            );
        }
        let child_roots = filesystem
            .children
            .iter()
            .map(|child| {
                (
                    child.canonical_host_path.as_str(),
                    child.identity_kind.as_str(),
                    child.identity.as_slice(),
                )
            })
            .collect::<Vec<_>>();
        anyhow::ensure!(
            *filesystem
                == SnapshotMicrovmFilesystem::new(
                    &parsed,
                    &filesystem.canonical_host_path,
                    slot,
                    &child_roots,
                ),
            "snapshot filesystem policy is not canonical"
        );
    }

    let has_filesystem_device = contract
        .devices
        .iter()
        .any(|device| device.stable_id == slot.stable_id);
    let has_filesystem_attachment = contract
        .attachments
        .iter()
        .any(|attachment| attachment.stable_id == slot.stable_id);
    anyhow::ensure!(
        contract.microvm_filesystem_slot_version == MICROVM_FILESYSTEM_SLOT_VERSION,
        "snapshot microVM filesystem slot capability version {} is unsupported",
        contract.microvm_filesystem_slot_version
    );
    anyhow::ensure!(
        has_filesystem_device && has_filesystem_attachment == contract.microvm_filesystem.is_some(),
        "snapshot reserved microVM filesystem slot, policy, and attachment inventories disagree"
    );

    if !contract.microvm_sandbox_blocks.is_empty() {
        anyhow::ensure!(
            contract.microvm_sandbox_blocks.len() == 2,
            "microVM snapshot must contain a distro layer and scratch"
        );
        let mut previous_role = None;
        for block in &contract.microvm_sandbox_blocks {
            let role = match block.role.as_str() {
                "distro" => openvmm_defs::microvm::MicrovmSandboxBlockRole::Distro,
                "scratch" => openvmm_defs::microvm::MicrovmSandboxBlockRole::Scratch,
                role => anyhow::bail!("snapshot sandbox block role '{role}' is unsupported"),
            };
            anyhow::ensure!(
                previous_role.is_none_or(|previous| previous < role),
                "snapshot sandbox block roles are duplicated or out of order"
            );
            previous_role = Some(role);
            anyhow::ensure!(
                block.read_only == role.is_read_only(),
                "snapshot sandbox block '{}' has an invalid access mode",
                block.role
            );
            anyhow::ensure!(
                block.length != 0 && block.length % 512 == 0,
                "snapshot sandbox block '{}' has invalid geometry",
                block.role
            );
            anyhow::ensure!(
                block.logical_block_size >= 512
                    && block.logical_block_size.is_power_of_two()
                    && block.physical_block_size >= block.logical_block_size
                    && block.physical_block_size.is_power_of_two()
                    && block.length % u64::from(block.logical_block_size) == 0,
                "snapshot sandbox block '{}' has invalid block geometry",
                block.role
            );
            if role == openvmm_defs::microvm::MicrovmSandboxBlockRole::Scratch {
                anyhow::ensure!(
                    block.artifact.is_empty() || block.artifact == SCRATCH_FILE_NAME,
                    "snapshot scratch artifact name is invalid"
                );
                if block.artifact.is_empty() {
                    anyhow::ensure!(
                        block.identity_kind == "fresh" && block.identity.is_empty(),
                        "snapshot fresh scratch policy is invalid"
                    );
                } else {
                    reject_retired_block_identity(block)?;
                    anyhow::ensure!(
                        block.identity_kind == SNAPSHOT_BLOCK_IDENTITY_GENERATION,
                        "snapshot paired scratch has an unsupported identity kind"
                    );
                    anyhow::ensure!(
                        block.identity.len() == SNAPSHOT_GENERATION_ID_SIZE
                            && block.identity.iter().any(|byte| *byte != 0),
                        "snapshot scratch generation identity is invalid"
                    );
                }
            } else {
                reject_retired_block_identity(block)?;
                anyhow::ensure!(
                    block.artifact.is_empty()
                        && matches!(
                            block.identity_kind.as_str(),
                            SNAPSHOT_BLOCK_IDENTITY_GENERATION | "unbound"
                        ),
                    "snapshot read-only layer '{}' has an invalid identity policy",
                    block.role
                );
                match block.identity_kind.as_str() {
                    SNAPSHOT_BLOCK_IDENTITY_GENERATION => {
                        anyhow::ensure!(
                            block.identity.len() == SNAPSHOT_GENERATION_ID_SIZE
                                && block.identity.iter().any(|byte| *byte != 0),
                            "snapshot layer '{}' generation identity is invalid",
                            block.role
                        );
                    }
                    "unbound" => {
                        anyhow::ensure!(
                            block.identity.is_empty(),
                            "snapshot unbound layer '{}' carries an identity",
                            block.role
                        );
                    }
                    _ => unreachable!(),
                }
            }
            if role == openvmm_defs::microvm::MicrovmSandboxBlockRole::Scratch
                && !block.artifact.is_empty()
            {
                anyhow::ensure!(
                    matches!(
                        block.restore_mode.as_str(),
                        "" | SNAPSHOT_SCRATCH_RESTORE_PRIVATE_COPY
                            | SNAPSHOT_SCRATCH_RESTORE_COPY_ON_WRITE
                            | SNAPSHOT_SCRATCH_RESTORE_DIRECT_CLAIMED
                    ),
                    "snapshot scratch restore mode '{}' is unsupported",
                    block.restore_mode
                );
            } else {
                anyhow::ensure!(
                    block.restore_mode.is_empty(),
                    "snapshot block '{}' unexpectedly carries a restore mode",
                    block.role
                );
            }
        }
        anyhow::ensure!(
            previous_role == Some(openvmm_defs::microvm::MicrovmSandboxBlockRole::Scratch),
            "microVM snapshot is missing its scratch role"
        );
        let mut generations = contract
            .microvm_sandbox_blocks
            .iter()
            .filter(|block| block.identity_kind == SNAPSHOT_BLOCK_IDENTITY_GENERATION)
            .map(|block| &block.identity);
        if let Some(first) = generations.next() {
            anyhow::ensure!(
                generations.all(|generation| generation == first),
                "snapshot sandbox blocks do not share one storage generation"
            );
        }
    }

    anyhow::ensure!(
        contract.devices.len() <= MAX_DEVICES,
        "snapshot device inventory is too large"
    );
    let mut device_ids = HashSet::new();
    for (index, device) in contract.devices.iter().enumerate() {
        anyhow::ensure!(
            device.order == index as u32,
            "snapshot device order is not canonical"
        );
        anyhow::ensure!(
            !device.stable_id.is_empty() && device_ids.insert(device.stable_id.as_str()),
            "snapshot contains an empty or duplicate device ID"
        );
        anyhow::ensure!(
            !device.state_unit_name.is_empty(),
            "snapshot device '{}' has no state-unit name",
            device.stable_id,
        );
        anyhow::ensure!(
            device.ranges.len() <= MAX_DEVICE_RANGES,
            "snapshot device '{}' has too many address ranges",
            device.stable_id,
        );
        for range in &device.ranges {
            anyhow::ensure!(
                matches!(range.address_space.as_str(), "pmio" | "mmio") && range.length != 0,
                "snapshot device '{}' has an invalid address range",
                device.stable_id,
            );
            range.start.checked_add(range.length).with_context(|| {
                format!("snapshot device '{}' range overflows", device.stable_id)
            })?;
        }
        anyhow::ensure!(
            device.queue_count as usize == device.queue_max_sizes.len(),
            "snapshot device '{}' queue inventory is inconsistent",
            device.stable_id,
        );
    }

    anyhow::ensure!(
        !contract.state_unit_names.is_empty() && contract.state_unit_names.len() <= MAX_STATE_UNITS,
        "snapshot state-unit inventory size is invalid"
    );
    ensure_unique(&contract.state_unit_names, "state-unit name")?;
    let state_units = contract
        .state_unit_names
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>();
    for device in &contract.devices {
        anyhow::ensure!(
            state_units.contains(device.state_unit_name.as_str()),
            "snapshot device '{}' references an unknown state unit",
            device.stable_id,
        );
    }

    anyhow::ensure!(
        contract.attachments.len() <= MAX_ATTACHMENTS,
        "snapshot attachment inventory is too large"
    );
    let mut attachment_ids = HashSet::new();
    for attachment in &contract.attachments {
        anyhow::ensure!(
            !attachment.stable_id.is_empty()
                && attachment_ids.insert(attachment.stable_id.as_str()),
            "snapshot contains an empty or duplicate attachment ID"
        );
        anyhow::ensure!(
            !attachment.kind.is_empty()
                && !attachment.reconnect_policy.is_empty()
                && !attachment.identity_kind.is_empty()
                && !attachment.identity.is_empty()
                && attachment.identity.len() <= MAX_ATTACHMENT_IDENTITY_BYTES,
            "snapshot attachment '{}' has an incomplete identity",
            attachment.stable_id,
        );
        anyhow::ensure!(
            match attachment.reconnect_policy.as_str() {
                "recreate-listener" => {
                    !attachment.required && attachment.reconnect_timeout_ms == 0
                }
                "reconnect-client" => {
                    attachment.required && attachment.reconnect_timeout_ms != 0
                }
                "require-inherited-attachment" => {
                    attachment.required && attachment.reconnect_timeout_ms == 0
                }
                "discard-while-disconnected" => {
                    !attachment.required && attachment.reconnect_timeout_ms == 0
                }
                "broker-authenticated-listener" => {
                    !attachment.required
                        && attachment.reconnect_timeout_ms == 0
                        && matches!(
                            attachment.identity_kind.as_str(),
                            "unix-socket" | "named-pipe"
                        )
                }
                "broker-disconnected" => {
                    !attachment.required
                        && attachment.reconnect_timeout_ms == 0
                        && attachment.identity_kind == "disconnected"
                        && attachment.identity == b"discard"
                }
                "recreate-endpoint" => {
                    !attachment.required && attachment.reconnect_timeout_ms == 0
                }
                "live-revalidate" => {
                    attachment.required
                        && attachment.reconnect_timeout_ms == 0
                        && attachment.length == 0
                }
                _ => false,
            },
            "snapshot attachment '{}' has an invalid reconnect policy",
            attachment.stable_id,
        );
    }
    Ok(())
}

pub(super) fn validate_snapshot_tier(manifest: &SnapshotManifest) -> anyhow::Result<()> {
    let Some(contract) = manifest.machine_contract.as_ref() else {
        anyhow::ensure!(
            manifest.snapshot_tier.is_empty()
                && manifest.restore_policy.is_empty()
                && manifest.consumed_config_sections == 0,
            "snapshot tier metadata requires a microVM machine contract"
        );
        return Ok(());
    };
    if contract.microvm_sandbox_blocks.is_empty() {
        anyhow::ensure!(
            manifest.snapshot_tier.is_empty()
                && manifest.restore_policy.is_empty()
                && manifest.consumed_config_sections == 0,
            "snapshot tier metadata requires microVM sandbox blocks"
        );
        return Ok(());
    }

    let paired_scratch = paired_scratch_block(manifest).is_some();
    let expected_consumed_sections = match manifest.snapshot_tier.as_str() {
        SNAPSHOT_TIER_PLATFORM => SNAPSHOT_CONFIG_INVARIANTS,
        SNAPSHOT_TIER_WORKLOAD_START | SNAPSHOT_TIER_INSTANCE_CHECKPOINT => SNAPSHOT_CONFIG_ALL,
        _ => 0,
    };
    let valid = manifest.consumed_config_sections == expected_consumed_sections
        && matches!(
            (
                manifest.snapshot_tier.as_str(),
                manifest.restore_policy.as_str(),
                paired_scratch,
            ),
            (SNAPSHOT_TIER_PLATFORM, SNAPSHOT_RESTORE_POLICY_CLONE, false)
                | (
                    SNAPSHOT_TIER_WORKLOAD_START,
                    SNAPSHOT_RESTORE_POLICY_CLONE,
                    true
                )
                | (
                    SNAPSHOT_TIER_INSTANCE_CHECKPOINT,
                    SNAPSHOT_RESTORE_POLICY_RESUME,
                    true
                )
        );
    anyhow::ensure!(
        valid,
        "snapshot tier '{}', restore policy '{}', and scratch policy are not a canonical microVM combination",
        manifest.snapshot_tier,
        manifest.restore_policy,
    );
    let expected_tier_token = format!("nvx_snapshot_tier={}", manifest.snapshot_tier);
    let tier_tokens = contract
        .effective_command_line
        .split_ascii_whitespace()
        .filter(|token| token.starts_with("nvx_snapshot_tier="))
        .collect::<Vec<_>>();
    anyhow::ensure!(
        tier_tokens == [expected_tier_token.as_str()],
        "snapshot tier '{}' does not match its saved host policy",
        manifest.snapshot_tier,
    );
    let layers_are_unbound = contract
        .microvm_sandbox_blocks
        .iter()
        .filter(|block| block.read_only)
        .all(|block| block.identity_kind == "unbound" && block.identity.is_empty());
    anyhow::ensure!(
        layers_are_unbound == (manifest.snapshot_tier == SNAPSHOT_TIER_PLATFORM),
        "snapshot layer identity binding does not match tier '{}'",
        manifest.snapshot_tier,
    );
    if let Some(scratch) = paired_scratch_block(manifest) {
        match scratch.restore_mode.as_str() {
            "" | SNAPSHOT_SCRATCH_RESTORE_PRIVATE_COPY => {}
            SNAPSHOT_SCRATCH_RESTORE_COPY_ON_WRITE => anyhow::ensure!(
                manifest.restore_policy == SNAPSHOT_RESTORE_POLICY_CLONE,
                "copy-on-write scratch materialization requires clone restore policy"
            ),
            SNAPSHOT_SCRATCH_RESTORE_DIRECT_CLAIMED => anyhow::ensure!(
                manifest.restore_policy == SNAPSHOT_RESTORE_POLICY_RESUME,
                "direct-claimed scratch materialization requires resume restore policy"
            ),
            // Restore runs this check before the machine-contract shape check,
            // so refuse an unknown mode here, with that check's error.
            mode => anyhow::bail!("snapshot scratch restore mode '{mode}' is unsupported"),
        }
    }
    if manifest.snapshot_tier == SNAPSHOT_TIER_PLATFORM {
        let control_tty_count = contract
            .effective_command_line
            .split_ascii_whitespace()
            .filter(|token| *token == openvmm_defs::microvm::MICROVM_CONTROL_TTY_COMMAND_LINE)
            .count();
        anyhow::ensure!(
            control_tty_count <= 1,
            "platform snapshot command line contains duplicate control tty configuration"
        );
        let processor_limit_tokens = contract
            .effective_command_line
            .split_ascii_whitespace()
            .filter(|token| token.starts_with("nr_cpus="))
            .collect::<Vec<_>>();
        anyhow::ensure!(
            processor_limit_tokens.len() <= 1,
            "platform snapshot command line contains duplicate processor capacity"
        );
        if let Some(processor_limit) = processor_limit_tokens.first() {
            let expected = format!("nr_cpus={}", contract.topology.apic_ids.len());
            anyhow::ensure!(
                **processor_limit == expected,
                "platform snapshot command line processor capacity does not match its machine contract"
            );
        }
        // Like the capacity, the boot-online count of the restore-time VP
        // activation opt-in is the same for every clone. The shape check runs
        // later, so accept only the canonical token of a valid recorded count.
        let boot_online_tokens = contract
            .effective_command_line
            .split_ascii_whitespace()
            .filter(|token| token.starts_with("maxcpus="))
            .collect::<Vec<_>>();
        anyhow::ensure!(
            boot_online_tokens.len() <= 1,
            "platform snapshot command line contains duplicate boot-online processor counts"
        );
        if contract.boot_online_vp_count == 0 {
            anyhow::ensure!(
                boot_online_tokens.is_empty(),
                "platform snapshot command line boot-online processor count does not match its machine contract"
            );
        } else {
            let expected = format!("maxcpus={}", contract.boot_online_vp_count);
            anyhow::ensure!(
                boot_online_tokens == [expected.as_str()],
                "platform snapshot command line boot-online processor count does not match its machine contract"
            );
            microvm_boot_online_vp_count(manifest.vp_count, &contract.effective_command_line)
                .context("platform snapshot boot-online processor count is invalid")?;
        }
        // The kernel applies the last of a parameter's values, so a tuning
        // parameter may appear once.
        let mut tuning_parameters = HashSet::new();
        for token in contract
            .effective_command_line
            .split_ascii_whitespace()
            .filter(|token| PLATFORM_TUNING_TOKENS.contains(token))
        {
            let parameter = token.split_once('=').map_or(token, |(name, _)| name);
            anyhow::ensure!(
                tuning_parameters.insert(parameter),
                "platform snapshot command line contains duplicate kernel tuning parameter '{parameter}'"
            );
        }
        anyhow::ensure!(
            contract
                .effective_command_line
                .split_ascii_whitespace()
                .all(platform_command_line_token_is_invariant),
            "platform snapshot command line contains tenant or unsupported configuration"
        );
    }
    Ok(())
}

/// The guest kernel tuning parameters that a platform snapshot's command line
/// may carry, each parameter at most once. Like the other tokens that the
/// command line may carry, each is fixed when the guest kernel boots, is the
/// same for every clone, and carries no tenant data.
const PLATFORM_TUNING_TOKENS: [&str; 13] = [
    "mitigations=off",
    "mitigations=auto",
    "mitigations=auto,nosmt",
    "no_timer_check",
    "quiet",
    "loglevel=0",
    "loglevel=1",
    "loglevel=2",
    "loglevel=3",
    "loglevel=4",
    "loglevel=5",
    "loglevel=6",
    "loglevel=7",
];

fn platform_command_line_token_is_invariant(token: &str) -> bool {
    matches!(
        token,
        "earlycon=xe9"
            | "console=hvc0"
            | "console=hvc1"
            | "reboot=t"
            | "panic=-1"
            | "nvx_sandbox=1"
            | "nvx_config=0xd0010000,65536"
            | "nvx_snapshot_tier=platform"
    ) || token.starts_with("nr_cpus=")
        || token.starts_with("maxcpus=")
        || token == openvmm_defs::microvm::MICROVM_CONTROL_TTY_COMMAND_LINE
        || PLATFORM_TUNING_TOKENS.contains(&token)
        || [
            "virtio_mmio.device=",
            "virtnet_ip=",
            "virtnet_mask=",
            "virtnet_gw=",
            "virtnet_dns=",
            "virtnet_ip6=",
            "virtnet_gw6=",
        ]
        .iter()
        .any(|prefix| token.starts_with(prefix))
}

fn ensure_unique<T>(values: &[T], description: &str) -> anyhow::Result<()>
where
    T: Eq + std::hash::Hash,
{
    let mut unique = HashSet::with_capacity(values.len());
    anyhow::ensure!(
        values.iter().all(|value| unique.insert(value)),
        "snapshot contains a duplicate {description}"
    );
    Ok(())
}

/// Rejects `block` when it has the identity that earlier releases recorded by
/// default, the SHA-256 of the block's content, which no restore reads to
/// verify: such a snapshot must be recaptured with a storage generation.
fn reject_retired_block_identity(block: &SnapshotMicrovmSandboxBlock) -> anyhow::Result<()> {
    anyhow::ensure!(
        block.identity_kind != RETIRED_BLOCK_IDENTITY_SHA256,
        "snapshot sandbox block '{}' is identified by the SHA-256 of its content, which OpenVMM no longer verifies; recapture the snapshot with a storage generation",
        block.role
    );
    Ok(())
}

/// The storage generation of the test snapshots that bind their blocks.
#[cfg(test)]
const TEST_STORAGE_GENERATION: [u8; SNAPSHOT_GENERATION_ID_SIZE] =
    [0x11; SNAPSHOT_GENERATION_ID_SIZE];

#[cfg(test)]
pub(super) fn paired_scratch_manifest(scratch: &[u8]) -> SnapshotManifest {
    let mut manifest = super::tests::test_manifest();
    let mut contract = test_machine_contract();
    contract.microvm_sandbox_blocks = vec![
        SnapshotMicrovmSandboxBlock {
            role: "distro".to_owned(),
            read_only: true,
            length: 512,
            identity_kind: SNAPSHOT_BLOCK_IDENTITY_GENERATION.to_owned(),
            identity: TEST_STORAGE_GENERATION.to_vec(),
            artifact: String::new(),
            logical_block_size: 512,
            physical_block_size: 4096,
            restore_mode: String::new(),
        },
        SnapshotMicrovmSandboxBlock {
            role: "scratch".to_owned(),
            read_only: false,
            length: scratch.len() as u64,
            identity_kind: SNAPSHOT_BLOCK_IDENTITY_GENERATION.to_owned(),
            identity: TEST_STORAGE_GENERATION.to_vec(),
            artifact: SCRATCH_FILE_NAME.to_owned(),
            logical_block_size: 512,
            physical_block_size: 4096,
            restore_mode: SNAPSHOT_SCRATCH_RESTORE_PRIVATE_COPY.to_owned(),
        },
    ];
    contract.set_effective_command_line("console=hvc0 nvx_snapshot_tier=workload-start".to_owned());
    manifest.machine_contract = Some(contract);
    manifest.snapshot_tier = SNAPSHOT_TIER_WORKLOAD_START.to_owned();
    manifest.restore_policy = SNAPSHOT_RESTORE_POLICY_CLONE.to_owned();
    manifest.consumed_config_sections = SNAPSHOT_CONFIG_ALL;
    manifest
}

#[cfg(test)]
pub(super) fn test_machine_contract() -> SnapshotMachineContract {
    let mut contract = SnapshotMachineContract {
        machine_profile: "microvm".to_owned(),
        microvm_abi_version: openvmm_defs::microvm::MICROVM_ABI_VERSION,
        source_hypervisor: "whp".to_owned(),
        effective_command_line: String::new(),
        effective_command_line_sha256: Vec::new(),
        memory_ranges: vec![SnapshotMemoryRange {
            gpa_start: 0,
            length: 1024,
            file_offset: 0,
        }],
        topology: SnapshotProcessorTopology {
            sockets: 1,
            dies_per_socket: 1,
            cores_per_die: 2,
            threads_per_core: 1,
            apic_ids: vec![0, 1],
        },
        devices: vec![
            SnapshotDevice {
                stable_id: "portb".to_owned(),
                state_unit_name: "portb".to_owned(),
                kind: "portb".to_owned(),
                order: 0,
                ranges: vec![SnapshotDeviceRange {
                    address_space: "pmio".to_owned(),
                    start: 0xe9,
                    length: 2,
                }],
                irq: None,
                transport: String::new(),
                feature_banks: Vec::new(),
                queue_count: 0,
                queue_max_sizes: Vec::new(),
            },
            SnapshotDevice {
                stable_id: "shutdown".to_owned(),
                state_unit_name: "shutdown".to_owned(),
                kind: "shutdown".to_owned(),
                order: 1,
                ranges: vec![SnapshotDeviceRange {
                    address_space: "pmio".to_owned(),
                    start: 0x604,
                    length: 1,
                }],
                irq: None,
                transport: String::new(),
                feature_banks: Vec::new(),
                queue_count: 0,
                queue_max_sizes: Vec::new(),
            },
            microvm_filesystem_device(&openvmm_defs::microvm::MICROVM_FILESYSTEM_SLOTS[0], 2),
        ],
        state_unit_names: vec![
            "portb".to_owned(),
            "shutdown".to_owned(),
            format!(
                "virtiofs-{}",
                openvmm_defs::microvm::MICROVM_FILESYSTEM_SLOTS[0].mmio_base
            ),
        ],
        attachments: Vec::new(),
        boot_layout_version: MICROVM_BOOT_LAYOUT_VERSION,
        microvm_network: None,
        microvm_filesystem: None,
        microvm_sandbox_blocks: Vec::new(),
        microvm_filesystem_slot_version: MICROVM_FILESYSTEM_SLOT_VERSION,
        boot_online_vp_count: 0,
        virtio_interrupt_mode: MICROVM_SHARED_STATUS_INTERRUPT_MODE.to_owned(),
        virtio_shared_status_page_gpa: openvmm_defs::microvm::MICROVM_SHARED_STATUS_PAGE_GPA,
        virtio_shared_status_page_size: openvmm_defs::microvm::MICROVM_SHARED_STATUS_PAGE_SIZE,
        memory_expansion_version: 0,
        memory_capacity_bytes: 0,
        memory_block_size_bytes: 0,
        memory_expansion_ranges: Vec::new(),
        time: Some(super::time::tests::test_time_contract()),
        cpu_profile: Some(super::time::tests::test_cpu_profile()),
    };
    contract.set_effective_command_line("console=hvc0".to_owned());
    contract
}

#[cfg(test)]
mod tests {
    use super::super::format::validate_manifest_contents;
    use super::super::tests::test_manifest;
    use super::*;

    fn virtio_state_unit_name(kind: &str, mmio_base: u64) -> String {
        format!("{kind}-{mmio_base}")
    }

    #[test]
    fn restore_online_vp_count_is_bounded_by_template() {
        assert_eq!(
            microvm_boot_online_vp_count(8, "console=hvc0 maxcpus=1").unwrap(),
            1
        );
        assert_eq!(microvm_boot_online_vp_count(8, "console=hvc0").unwrap(), 0);
        assert!(microvm_boot_online_vp_count(8, "maxcpus=3").is_err());

        let mut manifest = test_manifest();
        manifest.vp_count = 8;
        let mut contract = test_machine_contract();
        contract.boot_online_vp_count = 2;
        manifest.machine_contract = Some(contract);

        for target in [2, 4, 8] {
            validate_restore_online_vp_count(&manifest, target).unwrap();
        }
        for target in [1, 3, 16] {
            assert!(validate_restore_online_vp_count(&manifest, target).is_err());
        }

        manifest.vp_count = 4;
        let error = validate_restore_online_vp_count(&manifest, 8).unwrap_err();
        assert!(error.to_string().contains("exceeds VP capacity 4"));
        manifest.vp_count = 8;

        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .boot_online_vp_count = 0;
        let error = validate_restore_online_vp_count(&manifest, 8).unwrap_err();
        assert!(error.to_string().contains("does not declare"));
    }

    fn microvm_console_attachment() -> SnapshotAttachment {
        SnapshotAttachment {
            stable_id: "console:microvm-virtio0".to_owned(),
            kind: "virtio-console".to_owned(),
            required: false,
            reconnect_policy: "recreate-listener".to_owned(),
            identity_kind: "unix-socket".to_owned(),
            identity: b"/run/nvx/console.sock".to_vec(),
            length: 0,
            reconnect_timeout_ms: 0,
        }
    }

    fn microvm_control_console_attachment() -> SnapshotAttachment {
        SnapshotAttachment {
            stable_id: "console:microvm-control0".to_owned(),
            kind: "virtio-control-console".to_owned(),
            required: false,
            reconnect_policy: "broker-disconnected".to_owned(),
            identity_kind: "disconnected".to_owned(),
            identity: b"discard".to_vec(),
            length: 0,
            reconnect_timeout_ms: 0,
        }
    }

    fn microvm_control_console_listener_attachment() -> SnapshotAttachment {
        SnapshotAttachment {
            stable_id: "console:microvm-control0".to_owned(),
            kind: "virtio-control-console".to_owned(),
            required: false,
            reconnect_policy: "broker-authenticated-listener".to_owned(),
            identity_kind: "unix-socket".to_owned(),
            identity: b"/run/nvx/control.sock".to_vec(),
            length: 0,
            reconnect_timeout_ms: 0,
        }
    }

    fn microvm_network_attachment(source_hypervisor: &str) -> SnapshotAttachment {
        assert!(matches!(source_hypervisor, "kvm" | "mshv" | "whp"));
        SnapshotAttachment {
            stable_id: "net:microvm0".to_owned(),
            kind: "virtio-net".to_owned(),
            required: false,
            reconnect_policy: "recreate-endpoint".to_owned(),
            identity_kind: "user-mode-nat".to_owned(),
            identity: b"consomme".to_vec(),
            length: 0,
            reconnect_timeout_ms: 0,
        }
    }

    fn microvm_filesystem_attachment(source_hypervisor: &str) -> SnapshotAttachment {
        SnapshotAttachment {
            stable_id: openvmm_defs::microvm::MICROVM_FILESYSTEM_SLOTS[0]
                .stable_id
                .to_owned(),
            kind: "virtio-fs".to_owned(),
            required: true,
            reconnect_policy: "live-revalidate".to_owned(),
            identity_kind: match source_hypervisor {
                "kvm" | "mshv" => "unix-device-inode-v1",
                "whp" => "windows-volume-file-id-v1",
                _ => unreachable!(),
            }
            .to_owned(),
            identity: b"root-object-v1".to_vec(),
            length: 0,
            reconnect_timeout_ms: 0,
        }
    }

    fn generated_network_contract(source_hypervisor: &str) -> SnapshotMachineContract {
        generated_network_contract_with_mode(
            source_hypervisor,
            net_backend_resources::egress::EgressPolicyMode::AllowList(vec![
                "192.0.2.0/24".parse().unwrap(),
            ]),
        )
    }

    fn generated_network_contract_with_mode(
        source_hypervisor: &str,
        mode: net_backend_resources::egress::EgressPolicyMode,
    ) -> SnapshotMachineContract {
        let network: openvmm_defs::microvm::MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        generated_network_contract_for(source_hypervisor, &network, mode)
    }

    fn generated_network_contract_for(
        source_hypervisor: &str,
        network: &openvmm_defs::microvm::MicrovmNetworkConfig,
        mode: net_backend_resources::egress::EgressPolicyMode,
    ) -> SnapshotMachineContract {
        let egress_policy = network.bind_egress_policy(mode).unwrap();
        let irq = openvmm_defs::microvm::microvm_virtio_net_irq(Some(source_hypervisor)).unwrap();
        let command_line = format!(
            "earlycon=xe9 console=hvc0 reboot=t panic=-1 virtio_mmio.device=0x1000@0xd0000000:{irq} {}",
            network.command_line_fragment_with_dns(egress_policy.gateway_dns_server())
        );
        microvm_machine_contract(
            source_hypervisor,
            MICROVM_BOOT_LAYOUT_VERSION,
            command_line,
            Some((
                network,
                &egress_policy,
                microvm_network_attachment(source_hypervisor),
            )),
            false,
            None,
            None,
            None,
            Vec::new(),
            1,
            1024,
            None,
            [
                "partition",
                "vmtime",
                "pic",
                "ioapic",
                "pit",
                "rtc",
                "microvm-portb",
                "microvm-shutdown",
                "microvm-snapshot-request",
                "virtio-net-3489660928",
            ]
            .map(str::to_owned)
            .to_vec(),
            crate::snapshot::time::tests::test_time_contract(),
            crate::snapshot::time::tests::test_cpu_profile(),
        )
        .unwrap()
    }

    fn generated_console_contract() -> SnapshotMachineContract {
        console_contract(microvm_console_attachment()).unwrap()
    }

    /// Returns the contract of a snapshot whose boot console has the
    /// attachment `console`.
    fn console_contract(console: SnapshotAttachment) -> anyhow::Result<SnapshotMachineContract> {
        microvm_machine_contract(
            "whp",
            MICROVM_BOOT_LAYOUT_VERSION,
            "earlycon=xe9 console=hvc1 reboot=t panic=-1 virtio_mmio.device=0x1000@0xd0002000:7"
                .to_owned(),
            None,
            false,
            None,
            Some(console),
            None,
            Vec::new(),
            1,
            1024,
            None,
            [
                "partition",
                "vmtime",
                "pic",
                "ioapic",
                "pit",
                "rtc",
                "microvm-portb",
                "microvm-shutdown",
                "microvm-snapshot-request",
                "virtio-console-3489669120",
            ]
            .map(str::to_owned)
            .to_vec(),
            crate::snapshot::time::tests::test_time_contract(),
            crate::snapshot::time::tests::test_cpu_profile(),
        )
    }

    fn generated_control_console_contract_with_attachment(
        control_console_attachment: SnapshotAttachment,
    ) -> SnapshotMachineContract {
        let command_line = format!(
            "{} \
             virtio_mmio.device={:#x}@{:#x}:{} \
             virtio_mmio.device={:#x}@{:#x}:{} \
             virtio_mmio.device={:#x}@{:#x}:{} \
             virtio_mmio.device={:#x}@{:#x}:{} \
             {}",
            openvmm_defs::microvm::MICROVM_CONSOLE_COMMAND_LINE,
            openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
            openvmm_defs::microvm::MICROVM_VIRTIO_CONSOLE_MMIO_BASE,
            openvmm_defs::microvm::MICROVM_VIRTIO_CONSOLE_IRQ,
            openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
            openvmm_defs::microvm::MICROVM_VIRTIO_BLK_MMIO_BASE,
            openvmm_defs::microvm::MICROVM_VIRTIO_BLK_IRQ,
            openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
            openvmm_defs::microvm::MICROVM_VIRTIO_SCRATCH_BLK_MMIO_BASE,
            openvmm_defs::microvm::MICROVM_VIRTIO_SCRATCH_BLK_IRQ,
            openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
            openvmm_defs::microvm::MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE,
            openvmm_defs::microvm::MICROVM_VIRTIO_CONTROL_CONSOLE_IRQ,
            openvmm_defs::microvm::MICROVM_CONTROL_TTY_COMMAND_LINE,
        );
        microvm_machine_contract(
            "whp",
            MICROVM_BOOT_LAYOUT_VERSION,
            command_line,
            None,
            false,
            None,
            Some(microvm_console_attachment()),
            Some(control_console_attachment),
            vec![
                SnapshotMicrovmSandboxBlock {
                    role: "distro".to_owned(),
                    read_only: true,
                    length: 512,
                    identity_kind: SNAPSHOT_BLOCK_IDENTITY_GENERATION.to_owned(),
                    identity: TEST_STORAGE_GENERATION.to_vec(),
                    artifact: String::new(),
                    logical_block_size: 512,
                    physical_block_size: 4096,
                    restore_mode: String::new(),
                },
                SnapshotMicrovmSandboxBlock {
                    role: "scratch".to_owned(),
                    read_only: false,
                    length: 512,
                    identity_kind: SNAPSHOT_BLOCK_IDENTITY_GENERATION.to_owned(),
                    identity: TEST_STORAGE_GENERATION.to_vec(),
                    artifact: SCRATCH_FILE_NAME.to_owned(),
                    logical_block_size: 512,
                    physical_block_size: 4096,
                    restore_mode: SNAPSHOT_SCRATCH_RESTORE_PRIVATE_COPY.to_owned(),
                },
            ],
            1,
            1024,
            None,
            vec![
                "partition".to_owned(),
                "vmtime".to_owned(),
                "pic".to_owned(),
                "ioapic".to_owned(),
                "pit".to_owned(),
                "rtc".to_owned(),
                "microvm-portb".to_owned(),
                "microvm-shutdown".to_owned(),
                "microvm-snapshot-request".to_owned(),
                virtio_state_unit_name(
                    "virtio-console",
                    openvmm_defs::microvm::MICROVM_VIRTIO_CONSOLE_MMIO_BASE,
                ),
                virtio_state_unit_name(
                    "virtio-blk",
                    openvmm_defs::microvm::MICROVM_VIRTIO_BLK_MMIO_BASE,
                ),
                virtio_state_unit_name(
                    "virtio-blk",
                    openvmm_defs::microvm::MICROVM_VIRTIO_SCRATCH_BLK_MMIO_BASE,
                ),
                virtio_state_unit_name(
                    "virtio-control-console",
                    openvmm_defs::microvm::MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE,
                ),
            ],
            crate::snapshot::time::tests::test_time_contract(),
            crate::snapshot::time::tests::test_cpu_profile(),
        )
        .unwrap()
    }

    fn generated_control_console_contract() -> SnapshotMachineContract {
        generated_control_console_contract_with_attachment(microvm_control_console_attachment())
    }

    fn generated_filesystem_contract(source_hypervisor: &str) -> SnapshotMachineContract {
        generated_filesystem_contract_with_owner(
            source_hypervisor,
            openvmm_defs::microvm::MicrovmFilesystemOwner::Vmm,
        )
    }

    fn generated_filesystem_contract_with_owner(
        source_hypervisor: &str,
        owner: openvmm_defs::microvm::MicrovmFilesystemOwner,
    ) -> SnapshotMachineContract {
        let filesystem = openvmm_defs::microvm::MicrovmFilesystemConfig::new(
            "/mnt/share".to_owned(),
            openvmm_defs::microvm::MicrovmFilesystemAccess::ReadOnly,
        )
        .and_then(|config| config.with_denied_paths(vec!["secrets".to_owned()]))
        .unwrap()
        .with_owner(owner);
        generated_filesystem_contract_with_config(source_hypervisor, &filesystem)
    }

    fn generated_filesystem_contract_with_config(
        source_hypervisor: &str,
        filesystem: &openvmm_defs::microvm::MicrovmFilesystemConfig,
    ) -> SnapshotMachineContract {
        let command_line = format!(
            "earlycon=xe9 console=hvc0 reboot=t panic=-1 virtio_mmio.device=0x1000@0xd0001000:6 {}",
            filesystem.command_line_fragment(&openvmm_defs::microvm::MICROVM_FILESYSTEM_SLOTS[0])
        );
        microvm_machine_contract(
            source_hypervisor,
            MICROVM_BOOT_LAYOUT_VERSION,
            command_line,
            None,
            true,
            Some(MicrovmFilesystemSource {
                config: filesystem,
                canonical_host_path: Path::new(if cfg!(windows) {
                    r"C:\microvm-share"
                } else {
                    "/microvm-share"
                }),
                attachment: microvm_filesystem_attachment(source_hypervisor),
                children: Vec::new(),
            }),
            None,
            None,
            Vec::new(),
            1,
            1024,
            None,
            [
                "partition",
                "vmtime",
                "pic",
                "ioapic",
                "pit",
                "rtc",
                "microvm-portb",
                "microvm-shutdown",
                "microvm-snapshot-request",
                "virtiofs-3489665024",
            ]
            .map(str::to_owned)
            .to_vec(),
            crate::snapshot::time::tests::test_time_contract(),
            crate::snapshot::time::tests::test_cpu_profile(),
        )
        .unwrap()
    }

    fn generated_dormant_filesystem_contract() -> SnapshotMachineContract {
        microvm_machine_contract(
            "whp",
            MICROVM_BOOT_LAYOUT_VERSION,
            "earlycon=xe9 console=hvc0 reboot=t panic=-1 virtio_mmio.device=0x1000@0xd0001000:6"
                .to_owned(),
            None,
            true,
            None,
            None,
            None,
            Vec::new(),
            1,
            1024,
            None,
            [
                "partition",
                "vmtime",
                "pic",
                "ioapic",
                "pit",
                "rtc",
                "microvm-portb",
                "microvm-shutdown",
                "microvm-snapshot-request",
                "virtiofs-3489665024",
            ]
            .map(str::to_owned)
            .to_vec(),
            crate::snapshot::time::tests::test_time_contract(),
            crate::snapshot::time::tests::test_cpu_profile(),
        )
        .unwrap()
    }

    fn microvm_share_path() -> &'static Path {
        Path::new(if cfg!(windows) {
            r"C:\workspace"
        } else {
            "/workspace"
        })
    }

    fn filesystem_contract(
        source_hypervisor: &str,
        command_line: String,
        filesystem_slot: bool,
        filesystem: Option<MicrovmFilesystemSource<'_>>,
    ) -> anyhow::Result<SnapshotMachineContract> {
        microvm_machine_contract(
            source_hypervisor,
            MICROVM_BOOT_LAYOUT_VERSION,
            command_line,
            None,
            filesystem_slot,
            filesystem,
            None,
            None,
            Vec::new(),
            1,
            1024,
            None,
            [
                "partition",
                "vmtime",
                "pic",
                "ioapic",
                "pit",
                "rtc",
                "microvm-portb",
                "microvm-shutdown",
                "microvm-snapshot-request",
                "virtiofs-3489665024",
            ]
            .map(str::to_owned)
            .to_vec(),
            crate::snapshot::time::tests::test_time_contract(),
            crate::snapshot::time::tests::test_cpu_profile(),
        )
    }

    fn filesystem_command_line(
        filesystem: &openvmm_defs::microvm::MicrovmFilesystemConfig,
    ) -> String {
        let mut command_line =
            openvmm_defs::microvm::build_microvm_command_line(&[], false).unwrap();
        openvmm_defs::microvm::append_microvm_virtio_discovery(
            &mut command_line,
            None,
            true,
            std::slice::from_ref(filesystem),
            false,
            false,
            &[],
        )
        .unwrap();
        command_line
    }

    fn workspace_filesystem() -> openvmm_defs::microvm::MicrovmFilesystemConfig {
        openvmm_defs::microvm::MicrovmFilesystemConfig::new(
            "/workspace".to_owned(),
            openvmm_defs::microvm::MicrovmFilesystemAccess::ReadWrite,
        )
        .and_then(|config| config.with_denied_paths(vec!["secrets".to_owned()]))
        .unwrap()
    }

    fn workspace_source(
        filesystem: &openvmm_defs::microvm::MicrovmFilesystemConfig,
    ) -> Option<MicrovmFilesystemSource<'_>> {
        Some(MicrovmFilesystemSource {
            config: filesystem,
            canonical_host_path: microvm_share_path(),
            attachment: microvm_filesystem_attachment("kvm"),
            children: Vec::new(),
        })
    }

    #[test]
    fn microvm_contract_rejects_a_second_virtio_fs_slot() {
        // A snapshot of an earlier OpenVMM that attached a second share
        // records a second virtio-fs device and attachment.
        let contract = generated_filesystem_contract("kvm");
        let mut two_slots = contract.clone();
        let mut device = two_slots
            .devices
            .iter()
            .find(|device| device.stable_id == "fs:microvm0")
            .unwrap()
            .clone();
        device.stable_id = "fs:microvm1".to_owned();
        device.state_unit_name = "virtiofs-3489693696".to_owned();
        device.ranges[0].start = 0xd000_8000;
        device.irq = Some(13);
        device.order = two_slots.devices.len() as u32;
        two_slots.devices.push(device);
        let mut attachment = microvm_filesystem_attachment("kvm");
        attachment.stable_id = "fs:microvm1".to_owned();
        two_slots.attachments.push(attachment);
        let error = validate_machine_contract_shape(&two_slots, 1024, 1).unwrap_err();
        assert!(
            error.to_string().contains("one virtio-fs slot"),
            "{error:#}"
        );

        let mut manifest = test_manifest();
        manifest.memory_size_bytes = 1024;
        manifest.vp_count = 1;
        manifest.machine_contract = Some(two_slots);
        let error = validate_microvm_machine_contract(&manifest, &contract).unwrap_err();
        assert!(
            error.to_string().contains("one virtio-fs slot"),
            "{error:#}"
        );
    }

    #[test]
    fn microvm_contract_builder_requires_the_exact_filesystem_bootstrap() {
        let filesystem = workspace_filesystem();
        let command_line = filesystem_command_line(&filesystem);
        let contract = filesystem_contract(
            "kvm",
            command_line.clone(),
            true,
            workspace_source(&filesystem),
        )
        .unwrap();
        assert_eq!(
            contract.microvm_filesystem.as_ref().unwrap().denied_paths,
            ["secrets"]
        );

        // The filesystem occupies the reserved slot.
        assert!(
            filesystem_contract(
                "kvm",
                command_line.clone(),
                false,
                workspace_source(&filesystem)
            )
            .is_err()
        );
        // The contract requires the slot's discovery token once and the
        // bootstrap tokens exactly.
        let discovery = " virtio_mmio.device=0x1000@0xd0001000:6";
        for invalid in [
            command_line.replace(discovery, ""),
            command_line.replace(discovery, &format!("{discovery}{discovery}")),
            format!("{command_line} virtfs_mode=ro"),
            format!("{command_line} virtfs_aggregate=1"),
        ] {
            assert!(
                filesystem_contract("kvm", invalid, true, workspace_source(&filesystem)).is_err()
            );
        }
        let error = filesystem_contract("kvm", command_line, true, None).unwrap_err();
        assert!(error.to_string().contains("saved policy"), "{error:#}");
    }

    fn aggregate_filesystem() -> openvmm_defs::microvm::MicrovmFilesystemConfig {
        use openvmm_defs::microvm::MicrovmFilesystemAccess;
        use openvmm_defs::microvm::MicrovmFilesystemChildConfig;

        openvmm_defs::microvm::MicrovmFilesystemConfig::new_aggregate(
            "/run/nvx/shares".to_owned(),
            vec![
                MicrovmFilesystemChildConfig::new(
                    "work".to_owned(),
                    MicrovmFilesystemAccess::ReadWrite,
                )
                .unwrap()
                .with_access_policy(
                    vec!["secrets".to_owned()],
                    Vec::new(),
                    vec!["out".to_owned()],
                )
                .unwrap(),
                MicrovmFilesystemChildConfig::new(
                    "tools".to_owned(),
                    MicrovmFilesystemAccess::ReadOnly,
                )
                .unwrap(),
            ],
        )
        .unwrap()
    }

    fn aggregate_roots(source_hypervisor: &str) -> Vec<(std::path::PathBuf, SnapshotAttachment)> {
        ["work", "tools"]
            .iter()
            .map(|name| {
                let mut attachment = microvm_filesystem_attachment(source_hypervisor);
                attachment.identity = format!("root-of-{name}").into_bytes();
                let path = if cfg!(windows) {
                    format!(r"C:\{name}")
                } else {
                    format!("/{name}")
                };
                (std::path::PathBuf::from(path), attachment)
            })
            .collect()
    }

    fn aggregate_source<'a>(
        config: &'a openvmm_defs::microvm::MicrovmFilesystemConfig,
        roots: &'a [(std::path::PathBuf, SnapshotAttachment)],
    ) -> Option<MicrovmFilesystemSource<'a>> {
        Some(MicrovmFilesystemSource {
            config,
            canonical_host_path: Path::new(""),
            attachment: microvm_filesystem_aggregate_attachment(
                "fs:microvm0",
                config.children.iter().zip(roots).map(|(child, (_, root))| {
                    (
                        child.name.as_str(),
                        root.identity_kind.as_str(),
                        root.identity.as_slice(),
                    )
                }),
            ),
            children: roots
                .iter()
                .map(|(path, root)| (path.as_path(), root))
                .collect(),
        })
    }

    #[test]
    fn generated_microvm_aggregate_contract_records_its_children() {
        let config = aggregate_filesystem();
        for source_hypervisor in ["kvm", "mshv", "whp"] {
            let roots = aggregate_roots(source_hypervisor);
            let contract = filesystem_contract(
                source_hypervisor,
                filesystem_command_line(&config),
                true,
                aggregate_source(&config, &roots),
            )
            .unwrap();
            let filesystem = contract.microvm_filesystem.as_ref().unwrap();
            assert_eq!(filesystem.guest_mount_target, "/run/nvx/shares");
            assert_eq!(filesystem.access_mode, "rw");
            assert_eq!(filesystem.tag, "microvm");
            assert!(filesystem.canonical_host_path.is_empty());
            assert!(filesystem.denied_paths.is_empty());
            assert_eq!(
                filesystem
                    .children
                    .iter()
                    .map(|child| (child.name.as_str(), child.access_mode.as_str()))
                    .collect::<Vec<_>>(),
                [("work", "rw"), ("tools", "ro")]
            );
            assert_eq!(filesystem.children[0].denied_paths, ["secrets"]);
            assert_eq!(filesystem.children[0].writable_paths, ["out"]);
            assert_eq!(
                filesystem.children[1].canonical_host_path,
                roots[1].0.to_str().unwrap()
            );
            assert_eq!(filesystem.children[1].identity, b"root-of-tools");
            assert_eq!(
                contract.attachments[0].identity_kind,
                MICROVM_FILESYSTEM_AGGREGATE_IDENTITY_KIND
            );
            assert_eq!(
                snapshot_microvm_filesystem_config(filesystem).unwrap(),
                config
            );
            let mut manifest = test_manifest();
            manifest.memory_size_bytes = 1024;
            manifest.vp_count = 1;
            manifest.machine_contract = Some(contract.clone());
            validate_microvm_machine_contract(&manifest, &contract).unwrap();
        }
    }

    #[test]
    fn microvm_aggregate_contract_records_file_children() {
        use openvmm_defs::microvm::MicrovmFilesystemAccess;
        use openvmm_defs::microvm::MicrovmFilesystemChildConfig;

        let config = openvmm_defs::microvm::MicrovmFilesystemConfig::new_aggregate(
            "/run/nvx/shares".to_owned(),
            vec![
                MicrovmFilesystemChildConfig::new(
                    "work".to_owned(),
                    MicrovmFilesystemAccess::ReadWrite,
                )
                .unwrap(),
                MicrovmFilesystemChildConfig::new_file(
                    "tools".to_owned(),
                    MicrovmFilesystemAccess::ReadOnly,
                )
                .unwrap(),
            ],
        )
        .unwrap();
        let roots = aggregate_roots("kvm");
        let contract = filesystem_contract(
            "kvm",
            filesystem_command_line(&config),
            true,
            aggregate_source(&config, &roots),
        )
        .unwrap();
        let filesystem = contract.microvm_filesystem.as_ref().unwrap();
        // A directory child records no kind, as snapshots that predate file
        // children do.
        assert_eq!(
            filesystem
                .children
                .iter()
                .map(|child| child.kind.as_str())
                .collect::<Vec<_>>(),
            ["", "file"]
        );
        assert_eq!(
            snapshot_microvm_filesystem_config(filesystem).unwrap(),
            config
        );
        let mut manifest = test_manifest();
        manifest.memory_size_bytes = 1024;
        manifest.vp_count = 1;
        manifest.machine_contract = Some(contract.clone());
        validate_microvm_machine_contract(&manifest, &contract).unwrap();

        for kind in ["", "directory", "socket"] {
            let mut tampered = filesystem.clone();
            tampered.children[1].kind = kind.to_owned();
            if kind.is_empty() {
                // The child becomes a directory, which the snapshot did not
                // attach.
                assert_ne!(
                    snapshot_microvm_filesystem_config(&tampered).unwrap(),
                    config
                );
            } else {
                let error = snapshot_microvm_filesystem_config(&tampered).unwrap_err();
                assert!(
                    format!("{error:#}").contains("unsupported kind"),
                    "{error:#}"
                );
            }
        }
        // A file has no policy paths.
        let mut tampered = filesystem.clone();
        tampered.children[1].denied_paths = vec!["x".to_owned()];
        assert!(snapshot_microvm_filesystem_config(&tampered).is_err());
    }

    #[test]
    fn microvm_aggregate_contract_rejects_changed_children() {
        let config = aggregate_filesystem();
        let roots = aggregate_roots("kvm");
        let contract = filesystem_contract(
            "kvm",
            filesystem_command_line(&config),
            true,
            aggregate_source(&config, &roots),
        )
        .unwrap();
        let manifest = |contract: &SnapshotMachineContract| {
            let mut manifest = test_manifest();
            manifest.memory_size_bytes = 1024;
            manifest.vp_count = 1;
            manifest.machine_contract = Some(contract.clone());
            manifest
        };
        let tampers: [fn(&mut SnapshotMicrovmFilesystem); 7] = [
            |filesystem| filesystem.children[1].identity = b"another-root".to_vec(),
            |filesystem| filesystem.children.swap(0, 1),
            |filesystem| filesystem.children[0].canonical_host_path.clear(),
            |filesystem| filesystem.canonical_host_path = "/elsewhere".to_owned(),
            |filesystem| filesystem.children[1].access_mode = "rw".to_owned(),
            |filesystem| filesystem.children[0].denied_paths.clear(),
            |filesystem| filesystem.children[1].kind = "file".to_owned(),
        ];
        for tamper in tampers {
            let mut tampered = contract.clone();
            tamper(tampered.microvm_filesystem.as_mut().unwrap());
            assert!(validate_microvm_machine_contract(&manifest(&tampered), &contract).is_err());
        }
        let mut wrong_attachment = contract.clone();
        wrong_attachment.attachments[0].identity = vec![0; 32];
        let error = validate_machine_contract_shape(&wrong_attachment, 1024, 1).unwrap_err();
        assert!(
            error.to_string().contains("does not match its children"),
            "{error:#}"
        );

        // The builder checks the attachment against the children's roots.
        let mut source = aggregate_source(&config, &roots).unwrap();
        source.attachment.identity = vec![0; 32];
        assert!(
            filesystem_contract("kvm", filesystem_command_line(&config), true, Some(source))
                .is_err()
        );
        let mut source = aggregate_source(&config, &roots).unwrap();
        source.children.pop();
        assert!(
            filesystem_contract("kvm", filesystem_command_line(&config), true, Some(source))
                .is_err()
        );
    }

    #[test]
    fn generated_microvm_console_contract_has_fixed_abi() {
        let contract = generated_console_contract();
        let console = contract.devices.last().unwrap();
        assert_eq!(console.stable_id, "console:microvm-virtio0");
        assert_eq!(console.state_unit_name, "virtio-console-3489669120");
        assert_eq!(console.ranges[0].start, 0xd000_2000);
        assert_eq!(console.ranges[0].length, 0x1000);
        assert_eq!(console.irq, Some(7));
        assert_eq!(console.transport, "virtio-mmio");
        // Indirect descriptors, event index, and virtio version 1: no console
        // size and no access-platform.
        assert_eq!(console.feature_banks, [0x3000_0000, 0x0000_0001]);
        assert_eq!(console.queue_max_sizes, [256, 256]);
        assert_eq!(contract.attachments, [microvm_console_attachment()]);
    }

    #[test]
    fn generated_microvm_console_contract_refuses_tcp_endpoints() {
        // A guest reaches loopback TCP through its gateway's host-loopback
        // mapping, so neither a listener nor a client console is on TCP.
        let listener = SnapshotAttachment {
            identity_kind: "tcp".to_owned(),
            identity: b"127.0.0.1:5555".to_vec(),
            ..microvm_console_attachment()
        };
        let client = SnapshotAttachment {
            required: true,
            reconnect_policy: "reconnect-client".to_owned(),
            reconnect_timeout_ms: openvmm_defs::microvm::MICROVM_CONSOLE_RECONNECT_TIMEOUT_MS,
            ..listener.clone()
        };
        for attachment in [listener, client] {
            let policy = attachment.reconnect_policy.clone();
            let error = console_contract(attachment).unwrap_err();
            assert!(
                error.to_string().contains("unsupported reconnect policy"),
                "{policy}: {error}"
            );
        }
    }

    #[test]
    fn generated_microvm_control_console_contract_has_distinct_fixed_abi() {
        let contract = generated_control_console_contract();
        let boot = contract
            .devices
            .iter()
            .find(|device| device.stable_id == "console:microvm-virtio0")
            .unwrap();
        let control = contract
            .devices
            .iter()
            .find(|device| device.stable_id == "console:microvm-control0")
            .unwrap();
        assert_eq!(boot.stable_id, "console:microvm-virtio0");
        assert_eq!(control.stable_id, "console:microvm-control0");
        assert_eq!(control.state_unit_name, "virtio-control-console-3489689600");
        assert_eq!(control.ranges[0].start, 0xd000_7000);
        assert_eq!(control.ranges[0].length, 0x1000);
        assert_eq!(control.irq, Some(3));
        assert_eq!(control.transport, "virtio-mmio");
        assert_eq!(control.feature_banks, boot.feature_banks);
        assert_eq!(control.queue_max_sizes, [256, 256]);
        // The sandbox blocks between the consoles offer the segment limit,
        // block size, flush, topology, the ring features, and virtio version
        // 1, and the distro layer is read-only: no access-platform.
        let blocks = contract
            .devices
            .iter()
            .filter(|device| device.kind == "virtio-blk")
            .map(|device| (device.stable_id.as_str(), device.feature_banks.as_slice()))
            .collect::<Vec<_>>();
        assert_eq!(
            blocks,
            [
                ("blk:sandbox:distro", &[0x3000_0664, 0x0000_0001][..]),
                ("blk:sandbox:scratch", &[0x3000_0644, 0x0000_0001][..]),
            ]
        );
        assert_eq!(
            contract.attachments,
            [
                microvm_console_attachment(),
                microvm_control_console_attachment()
            ]
        );
    }

    #[test]
    fn generated_microvm_control_console_contract_accepts_broker_listener() {
        let attachment = microvm_control_console_listener_attachment();
        let contract = generated_control_console_contract_with_attachment(attachment.clone());
        assert_eq!(contract.attachments[1], attachment);
        validate_machine_contract_shape(&contract, 1024, 1).unwrap();
    }

    #[test]
    fn generated_microvm_network_contract_has_backend_specific_fixed_abi() {
        for (source_hypervisor, irq) in [("kvm", 10), ("mshv", 10), ("whp", 5)] {
            let contract = generated_network_contract(source_hypervisor);
            let network_device = contract.devices.last().unwrap();
            assert_eq!(network_device.stable_id, "net:microvm0");
            assert_eq!(network_device.state_unit_name, "virtio-net-3489660928");
            assert_eq!(network_device.ranges[0].start, 0xd000_0000);
            assert_eq!(network_device.ranges[0].length, 0x1000);
            assert_eq!(network_device.irq, Some(irq));
            assert_eq!(network_device.transport, "virtio-mmio");
            assert_eq!(network_device.feature_banks, [0x20, 0x1]);
            assert_eq!(network_device.queue_count, 2);
            assert_eq!(network_device.queue_max_sizes, [256, 256]);
            assert_eq!(
                contract.attachments,
                [microvm_network_attachment(source_hypervisor)]
            );

            let network = contract.microvm_network.unwrap();
            assert_eq!(network.profile, "portable");
            assert_eq!(
                network.guest_ipv4,
                u32::from(std::net::Ipv4Addr::new(10, 0, 0, 2))
            );
            assert_eq!(network.prefix_length, 24);
            assert_eq!(
                network.gateway_ipv4,
                u32::from(std::net::Ipv4Addr::new(10, 0, 0, 1))
            );
            assert_eq!(network.guest_mac, [0x52, 0x54, 0, 0, 0, 2]);
            assert_eq!(network.gateway_mac, [0x52, 0x54, 0, 0, 0, 1]);
            assert_eq!(
                network.guest_ipv6,
                "fd00::a00:2"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
            );
            assert_eq!(network.ipv6_prefix_length, 120);
            assert_eq!(
                network.gateway_ipv6,
                "fd00::a00:1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
            );
            assert!(
                contract
                    .effective_command_line
                    .contains("virtnet_ip6=fd00::a00:2/120 virtnet_gw6=fd00::a00:1")
            );
            assert_eq!(network.egress_policy_mode, "allow-list");
            assert_eq!(network.egress_policy_sha256.len(), 32);
            assert!(network.egress_policy_required);
            assert_eq!(
                network.egress_policy_encoding_version,
                net_backend_resources::egress::EGRESS_POLICY_ENCODING_VERSION
            );
        }
    }

    #[test]
    fn snapshot_network_ipv6_identity_must_be_canonical() {
        let contract = generated_network_contract("whp");
        validate_machine_contract_shape(&contract, 1024, 1).unwrap();
        let saved = contract.microvm_network.as_ref().unwrap();
        assert_eq!(
            microvm_network_config_from_snapshot(saved).unwrap(),
            "10.0.0.2/24".parse().unwrap()
        );
        let mutations: [fn(&mut SnapshotMicrovmNetwork); 5] = [
            |network| network.guest_ipv6[15] ^= 1,
            |network| network.gateway_ipv6[0] ^= 1,
            |network| network.ipv6_prefix_length = 64,
            |network| network.gateway_ipv6.clear(),
            |network| network.guest_ipv6.truncate(4),
        ];
        for mutate in mutations {
            let mut contract = contract.clone();
            mutate(contract.microvm_network.as_mut().unwrap());
            assert!(validate_machine_contract_shape(&contract, 1024, 1).is_err());
        }
    }

    #[test]
    fn generated_microvm_network_contract_accepts_deny_all_egress() {
        let contract = generated_network_contract_with_mode(
            "whp",
            net_backend_resources::egress::EgressPolicyMode::DenyAll,
        );

        let network = contract.microvm_network.as_ref().unwrap();
        assert_eq!(network.egress_policy_mode, "deny-all");
        assert!(network.egress_policy_required);
        assert!(!contract.effective_command_line.contains("virtnet_dns="));
        validate_supported_microvm_contract(&contract).unwrap();
    }

    #[test]
    fn network_policy_digest_requires_its_encoding_version() {
        let network = "10.0.0.2/24"
            .parse::<openvmm_defs::microvm::MicrovmNetworkConfig>()
            .unwrap();
        let policy = network
            .bind_egress_policy(
                net_backend_resources::egress::EgressPolicyMode::TcpEndpoints(vec![
                    "10.0.0.9:443".parse().unwrap(),
                    "192.0.2.7:443".parse().unwrap(),
                ]),
            )
            .unwrap();
        let mut saved = SnapshotMicrovmNetwork::new(&network, &policy);
        validate_microvm_network_policy(&saved, &policy).unwrap();
        for version in [0, 2, u32::MAX] {
            saved.egress_policy_encoding_version = version;
            let error = validate_microvm_network_policy(&saved, &policy).unwrap_err();
            assert!(error.to_string().contains("is unsupported"), "{error:#}");
        }
    }

    #[test]
    fn only_a_complete_deny_all_network_is_a_template() {
        use net_backend_resources::egress::EgressAction;
        use net_backend_resources::egress::EgressPolicyMode;

        let dual_stack = "10.0.0.2/24"
            .parse::<openvmm_defs::microvm::MicrovmNetworkConfig>()
            .unwrap();
        let network = dual_stack.clone();
        let template = microvm_network_template_policy(&network).unwrap();
        assert_eq!(template.mode_name(), "deny-all");
        assert_eq!(template.host_loopback_action(), EgressAction::Deny);
        assert_eq!(template.proxy_endpoint(), None);
        assert_eq!(template.ingress_action(), EgressAction::Deny);
        assert_eq!(template.host_loopback_ingress_action(), EgressAction::Deny);
        let saved = SnapshotMicrovmNetwork::new(&network, &template);
        assert_eq!(
            saved.egress_policy_encoding_version,
            net_backend_resources::egress::EGRESS_POLICY_ENCODING_VERSION
        );

        // Whatever replaces the template's policy, its contract keeps it.
        assert_eq!(
            validate_microvm_network_replacement(&saved).unwrap(),
            template
        );

        let gateway_proxy = format!("{}:3128", network.derived_gateway_ipv4)
            .parse()
            .unwrap();
        for captured in [
            // Plain deny-all egress leaves host loopback allowed.
            network
                .bind_egress_policy(EgressPolicyMode::DenyAll)
                .unwrap(),
            network
                .bind_egress_policy(EgressPolicyMode::DenyAll)
                .unwrap()
                .with_host_loopback(EgressAction::Deny, Some(gateway_proxy))
                .unwrap(),
            template.clone().with_ingress(EgressAction::Allow),
            template
                .clone()
                .with_host_loopback_ingress(EgressAction::Allow),
            // Rules that deny every destination are not a deny-all.
            network
                .bind_egress_policy(EgressPolicyMode::Rules {
                    default_action: EgressAction::Deny,
                    allow: Vec::new(),
                    deny: vec!["0.0.0.0/0".parse().unwrap()],
                })
                .unwrap()
                .with_host_loopback(EgressAction::Deny, None)
                .unwrap(),
            network
                .bind_egress_policy(EgressPolicyMode::AllowAll)
                .unwrap()
                .with_host_loopback(EgressAction::Deny, None)
                .unwrap(),
        ] {
            let saved = SnapshotMicrovmNetwork::new(&network, &captured);
            let error = validate_microvm_network_replacement(&saved).unwrap_err();
            assert!(
                error.to_string().contains("not a complete deny-all"),
                "{error:#}"
            );
        }

        // The template's identity must be canonical.
        let template = microvm_network_template_policy(&dual_stack).unwrap();
        let mut saved = SnapshotMicrovmNetwork::new(&dual_stack, &template);
        saved.guest_mac[5] ^= 1;
        let error = validate_microvm_network_replacement(&saved).unwrap_err();
        assert!(error.to_string().contains("not canonical"), "{error:#}");
    }

    #[test]
    fn generated_microvm_filesystem_contract_has_fixed_abi() {
        for source_hypervisor in ["kvm", "mshv", "whp"] {
            let contract = generated_filesystem_contract(source_hypervisor);
            let filesystem_device = contract.devices.last().unwrap();
            assert_eq!(filesystem_device.stable_id, "fs:microvm0");
            assert_eq!(filesystem_device.state_unit_name, "virtiofs-3489665024");
            assert_eq!(filesystem_device.ranges[0].start, 0xd000_1000);
            assert_eq!(filesystem_device.ranges[0].length, 0x1000);
            assert_eq!(filesystem_device.irq, Some(6));
            assert_eq!(filesystem_device.transport, "virtio-mmio");
            assert_eq!(filesystem_device.feature_banks, [0x3000_0000, 0x0000_0001]);
            assert_eq!(filesystem_device.queue_count, 2);
            assert_eq!(filesystem_device.queue_max_sizes, [256, 256]);
            assert_eq!(
                contract.attachments,
                [microvm_filesystem_attachment(source_hypervisor)]
            );

            let filesystem = contract.microvm_filesystem.unwrap();
            assert_eq!(filesystem.guest_mount_target, "/mnt/share");
            assert_eq!(filesystem.access_mode, "ro");
            assert_eq!(
                filesystem.canonical_host_path,
                if cfg!(windows) {
                    r"C:\microvm-share"
                } else {
                    "/microvm-share"
                }
            );
            assert_eq!(filesystem.restore_mode, "live-revalidate");
            assert_eq!(filesystem.tag, "microvm");
            assert_eq!(filesystem.high_priority_queue_count, 1);
            assert_eq!(filesystem.request_queue_count, 1);
            assert_eq!(filesystem.shared_memory_size, 0);
            assert!(filesystem.direct_io);
            assert_eq!(filesystem.entry_cache_timeout_ns, 0);
            assert_eq!(filesystem.attribute_cache_timeout_ns, 0);
        }
    }

    #[test]
    fn generated_dormant_microvm_filesystem_contract_reserves_fixed_slot() {
        let contract = generated_dormant_filesystem_contract();
        assert_eq!(
            contract.microvm_filesystem_slot_version,
            MICROVM_FILESYSTEM_SLOT_VERSION
        );
        assert!(contract.microvm_filesystem.is_none());
        assert!(contract.attachments.is_empty());
        let filesystem = contract.devices.last().unwrap();
        assert_eq!(filesystem.stable_id, "fs:microvm0");
        assert_eq!(filesystem.state_unit_name, "virtiofs-3489665024");
        assert_eq!(filesystem.ranges[0].start, 0xd000_1000);
        assert_eq!(filesystem.irq, Some(6));
    }

    #[test]
    fn dormant_microvm_filesystem_capability_requires_fixed_device() {
        let mut contract = generated_dormant_filesystem_contract();
        contract.devices.pop();
        assert!(validate_machine_contract_shape(&contract, 1024, 1).is_err());
    }

    #[test]
    fn microvm_filesystem_owner_mode_is_canonical() {
        use openvmm_defs::microvm::MicrovmFilesystemOwner;
        assert_eq!(
            snapshot_microvm_filesystem_owner("").unwrap(),
            MicrovmFilesystemOwner::Vmm
        );
        assert_eq!(
            snapshot_microvm_filesystem_owner("caller").unwrap(),
            MicrovmFilesystemOwner::Caller
        );
        for mode in ["vmm", "root", "Caller"] {
            assert!(snapshot_microvm_filesystem_owner(mode).is_err());
        }
        // VMM ownership keeps the encoding of snapshots that predate the field.
        for (owner, mode) in [
            (MicrovmFilesystemOwner::Vmm, ""),
            (MicrovmFilesystemOwner::Caller, "caller"),
        ] {
            let contract = generated_filesystem_contract_with_owner("kvm", owner);
            assert_eq!(
                contract.microvm_filesystem.as_ref().unwrap().owner_mode,
                mode
            );
            validate_machine_contract_shape(&contract, 1024, 1).unwrap();
        }
        let mut contract = generated_filesystem_contract("kvm");
        contract.microvm_filesystem.as_mut().unwrap().owner_mode = "vmm".to_owned();
        let error = validate_machine_contract_shape(&contract, 1024, 1).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("owner mode 'vmm' is unsupported")
        );
    }

    #[test]
    fn microvm_filesystem_access_policy_is_recorded_and_validated() {
        let filesystem = openvmm_defs::microvm::MicrovmFilesystemConfig::new(
            "/mnt/share".to_owned(),
            openvmm_defs::microvm::MicrovmFilesystemAccess::ReadWrite,
        )
        .and_then(|config| {
            config.with_access_policy(
                vec!["logs".to_owned()],
                vec!["logs/payloads".to_owned()],
                vec!["out".to_owned()],
            )
        })
        .unwrap();
        let contract = generated_filesystem_contract_with_config("kvm", &filesystem);
        let saved = contract.microvm_filesystem.as_ref().unwrap();
        assert_eq!(saved.denied_paths, ["logs"]);
        assert_eq!(saved.allowed_paths, ["logs/payloads"]);
        assert_eq!(saved.writable_paths, ["out"]);
        validate_machine_contract_shape(&contract, 1024, 1).unwrap();

        // A policy that the configuration would reject is not a valid
        // contract either.
        let tampers: [fn(&mut SnapshotMicrovmFilesystem); 2] = [
            |filesystem| filesystem.allowed_paths = vec!["payloads".to_owned()],
            |filesystem| filesystem.writable_paths = vec!["logs/secret".to_owned()],
        ];
        for tamper in tampers {
            let mut contract = contract.clone();
            tamper(contract.microvm_filesystem.as_mut().unwrap());
            let error = validate_machine_contract_shape(&contract, 1024, 1).unwrap_err();
            assert!(
                format!("{error:#}").contains("snapshot filesystem policy is invalid"),
                "{error:#}"
            );
        }
    }

    #[test]
    fn validate_microvm_filesystem_contract_rejects_policy_change() {
        let contract = generated_filesystem_contract("whp");
        let mut manifest = test_manifest();
        manifest.memory_size_bytes = 1024;
        manifest.vp_count = 1;
        manifest.machine_contract = Some(contract.clone());
        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .microvm_filesystem
            .as_mut()
            .unwrap()
            .request_queue_count = 2;

        let error = validate_microvm_machine_contract(&manifest, &contract).unwrap_err();
        assert!(error.to_string().contains("not canonical"));
    }

    #[test]
    fn validate_microvm_network_contract_rejects_noncanonical_identity() {
        let contract = generated_network_contract("whp");
        let mut manifest = test_manifest();
        manifest.memory_size_bytes = 1024;
        manifest.vp_count = 1;
        manifest.machine_contract = Some(contract.clone());
        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .microvm_network
            .as_mut()
            .unwrap()
            .guest_mac[5] = 3;

        let error = validate_microvm_machine_contract(&manifest, &contract).unwrap_err();
        assert!(error.to_string().contains("not canonical"));
    }

    #[test]
    fn validate_microvm_network_contract_rejects_unsupported_profile() {
        let contract = generated_network_contract("whp");
        let mut manifest = test_manifest();
        manifest.memory_size_bytes = 1024;
        manifest.vp_count = 1;
        manifest.machine_contract = Some(contract.clone());
        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .microvm_network
            .as_mut()
            .unwrap()
            .profile = "other".to_owned();

        let error = validate_microvm_machine_contract(&manifest, &contract).unwrap_err();
        assert!(error.to_string().contains("profile"));
    }

    #[test]
    fn validate_microvm_network_contract_rejects_legacy_missing_profile() {
        let contract = generated_network_contract("whp");
        let mut manifest = test_manifest();
        manifest.memory_size_bytes = 1024;
        manifest.vp_count = 1;
        manifest.machine_contract = Some(contract.clone());
        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .microvm_network
            .as_mut()
            .unwrap()
            .profile
            .clear();

        let error = validate_microvm_machine_contract(&manifest, &contract).unwrap_err();
        assert!(error.to_string().contains("profile '' is unsupported"));
    }

    #[test]
    fn validate_microvm_console_contract_rejects_attachment_change() {
        let contract = generated_console_contract();
        let mut manifest = test_manifest();
        manifest.memory_size_bytes = 1024;
        manifest.vp_count = 1;
        manifest.machine_contract = Some(contract.clone());
        let mut expected = contract;
        expected.attachments[0].identity = b"/run/nvx/other-console.sock".to_vec();
        let error = validate_microvm_machine_contract(&manifest, &expected).unwrap_err();
        assert!(error.to_string().contains("attachment inventory"));
    }

    #[test]
    fn validate_microvm_control_console_contract_rejects_attachment_change() {
        let contract = generated_control_console_contract();
        let mut manifest = test_manifest();
        manifest.memory_size_bytes = 1024;
        manifest.vp_count = 1;
        manifest.machine_contract = Some(contract.clone());
        let mut expected = contract;
        expected
            .attachments
            .iter_mut()
            .find(|attachment| attachment.stable_id == "console:microvm-control0")
            .unwrap()
            .identity = b"unexpected".to_vec();
        let error = validate_microvm_machine_contract(&manifest, &expected).unwrap_err();
        assert!(error.to_string().contains("attachment inventory"));
    }

    #[test]
    fn validate_microvm_machine_contract_ok() {
        let mut manifest = test_manifest();
        let contract = test_machine_contract();
        manifest.machine_contract = Some(contract.clone());
        validate_microvm_machine_contract(&manifest, &contract).unwrap();
    }

    #[test]
    fn validate_microvm_machine_contract_rejects_abi() {
        let mut manifest = test_manifest();
        let expected = test_machine_contract();
        let mut contract = expected.clone();
        contract.microvm_abi_version = 1;
        manifest.machine_contract = Some(contract);
        let err = validate_microvm_machine_contract(&manifest, &expected).unwrap_err();
        assert!(err.to_string().contains("ABI version 1 is unsupported"));
    }

    #[test]
    fn abi_v2_contracts_are_refused_by_their_version() {
        // Version 2 offered access-platform on every device but the NIC, and
        // the console size, so a console of version 2 records other feature
        // banks than one of version 3. Restore refuses such a contract by its
        // version, before it compares the devices.
        const REFUSAL: &str =
            "snapshot microVM ABI version 2 is unsupported; this OpenVMM supports version 3";
        let mut contract = generated_console_contract();
        contract.microvm_abi_version = 2;
        contract.devices.last_mut().unwrap().feature_banks = vec![0x3000_0001, 0x0000_0003];
        let err = validate_supported_microvm_contract(&contract).unwrap_err();
        assert_eq!(err.to_string(), REFUSAL);

        let mut manifest = test_manifest();
        let expected = test_machine_contract();
        let mut contract = expected.clone();
        contract.microvm_abi_version = 2;
        manifest.machine_contract = Some(contract);
        let err = validate_microvm_machine_contract(&manifest, &expected).unwrap_err();
        assert_eq!(err.to_string(), REFUSAL);
    }

    #[test]
    fn validate_microvm_machine_contract_rejects_backend() {
        let mut manifest = test_manifest();
        let contract = test_machine_contract();
        manifest.machine_contract = Some(contract.clone());
        let mut expected = contract;
        expected.source_hypervisor = "kvm".to_owned();
        let err = validate_microvm_machine_contract(&manifest, &expected).unwrap_err();
        assert!(err.to_string().contains("source hypervisor"));
    }

    #[test]
    fn validate_microvm_machine_contract_rejects_command_line() {
        let mut manifest = test_manifest();
        let contract = test_machine_contract();
        manifest.machine_contract = Some(contract.clone());
        let mut expected = contract;
        expected.set_effective_command_line("console=other".to_owned());
        let err = validate_microvm_machine_contract(&manifest, &expected).unwrap_err();
        assert!(err.to_string().contains("command line"));
    }

    #[test]
    fn machine_contract_command_line_fits_the_guest_kernel_limit() {
        use openvmm_defs::microvm::MICROVM_COMMAND_LINE_MAX_SIZE;
        use openvmm_defs::microvm::check_microvm_command_line;

        // Text and its terminating NUL must fit in the guest kernel's buffer:
        // a saved line of 2,047 bytes passes, and one of 2,048 fails with the
        // shared check's error, whose text openvmm_defs tests.
        let prefix = "console=hvc0 ";
        let line = |length: usize| {
            let fill = length
                .checked_sub(prefix.len())
                .expect("the prefix fits within the limit");
            format!("{prefix}{}", "x".repeat(fill))
        };
        let mut contract = test_machine_contract();
        contract.set_effective_command_line(line(MICROVM_COMMAND_LINE_MAX_SIZE - 1));
        validate_machine_contract_shape(&contract, 1024, 2).unwrap();

        let over = line(MICROVM_COMMAND_LINE_MAX_SIZE);
        let expected = check_microvm_command_line(&over).unwrap_err();
        contract.set_effective_command_line(over);
        let error = validate_machine_contract_shape(&contract, 1024, 2).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            format!("snapshot effective command line is invalid: {expected}")
        );

        contract.set_effective_command_line("console=hvc0 \0".to_owned());
        let error = validate_machine_contract_shape(&contract, 1024, 2).unwrap_err();
        assert!(
            format!("{error:#}").contains("contains an embedded NUL"),
            "{error:#}"
        );
    }

    #[test]
    fn validate_microvm_machine_contract_rejects_unsupported_boot_layout() {
        let mut manifest = test_manifest();
        let expected = test_machine_contract();
        let mut contract = expected.clone();
        contract.boot_layout_version = 1;
        manifest.machine_contract = Some(contract);
        let err = validate_microvm_machine_contract(&manifest, &expected).unwrap_err();
        assert!(
            err.to_string()
                .contains("boot layout version 1 is unsupported")
        );
    }

    #[test]
    fn microvm_snapshot_topology_is_canonical() {
        for processor_count in [1, 2, 4, 8] {
            let topology = microvm_snapshot_topology(processor_count).unwrap();
            assert_eq!(topology.sockets, 1);
            assert_eq!(topology.dies_per_socket, 1);
            assert_eq!(topology.cores_per_die, processor_count);
            assert_eq!(topology.threads_per_core, 1);
            assert_eq!(topology.apic_ids, (0..processor_count).collect::<Vec<_>>());
            assert_eq!(MICROVM_BOOT_LAYOUT_VERSION, 2);
        }

        for processor_count in [0, 3, 5, 16] {
            assert!(microvm_snapshot_topology(processor_count).is_err());
        }
    }

    #[test]
    fn microvm_snapshot_identifies_shared_status_page() {
        let contract = test_machine_contract();
        let mut manifest = test_manifest();
        manifest.machine_contract = Some(contract.clone());

        validate_microvm_machine_contract(&manifest, &contract).unwrap();

        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .virtio_shared_status_page_gpa += 0x1000;
        let error = validate_microvm_machine_contract(&manifest, &contract).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("shared-status interrupt contract")
        );
    }

    #[test]
    fn validate_microvm_snapshot_rejects_noncanonical_apic_ids() {
        let mut manifest = test_manifest();
        let mut contract = test_machine_contract();
        contract.topology.apic_ids = vec![0, 2];
        manifest.machine_contract = Some(contract.clone());

        let error = validate_microvm_machine_contract(&manifest, &contract).unwrap_err();
        assert!(error.to_string().contains("not canonical"));
    }

    #[test]
    fn validate_microvm_machine_contract_rejects_topology() {
        let mut manifest = test_manifest();
        let contract = test_machine_contract();
        manifest.machine_contract = Some(contract.clone());
        let mut expected = contract;
        expected.topology.apic_ids.swap(0, 1);
        let err = validate_microvm_machine_contract(&manifest, &expected).unwrap_err();
        assert!(err.to_string().contains("processor topology"));
    }

    #[test]
    fn validate_microvm_machine_contract_rejects_device_order() {
        let mut manifest = test_manifest();
        let contract = test_machine_contract();
        manifest.machine_contract = Some(contract.clone());
        let mut expected = contract;
        expected.devices.reverse();
        let err = validate_microvm_machine_contract(&manifest, &expected).unwrap_err();
        assert!(err.to_string().contains("device inventory"));
    }

    #[test]
    fn validate_microvm_machine_contract_rejects_removed_device() {
        let mut manifest = test_manifest();
        let contract = test_machine_contract();
        manifest.machine_contract = Some(contract.clone());
        let mut expected = contract;
        expected.devices.pop();
        let err = validate_microvm_machine_contract(&manifest, &expected).unwrap_err();
        assert!(err.to_string().contains("device inventory"));
    }

    #[test]
    fn validate_microvm_machine_contract_rejects_state_unit_order() {
        let mut manifest = test_manifest();
        let contract = test_machine_contract();
        manifest.machine_contract = Some(contract.clone());
        let mut expected = contract;
        expected.state_unit_names.reverse();
        let err = validate_microvm_machine_contract(&manifest, &expected).unwrap_err();
        assert!(err.to_string().contains("state-unit inventory"));
    }

    #[test]
    fn validate_microvm_machine_contract_rejects_duplicate_state_unit() {
        let mut manifest = test_manifest();
        let mut contract = test_machine_contract();
        contract.state_unit_names.push("portb".to_owned());
        manifest.machine_contract = Some(contract.clone());
        let err = validate_microvm_machine_contract(&manifest, &contract).unwrap_err();
        assert!(err.to_string().contains("duplicate state-unit name"));
    }

    #[test]
    fn validate_microvm_machine_contract_rejects_overlapping_ram() {
        let mut manifest = test_manifest();
        let mut contract = test_machine_contract();
        contract.memory_ranges = vec![
            SnapshotMemoryRange {
                gpa_start: 0,
                length: 768,
                file_offset: 0,
            },
            SnapshotMemoryRange {
                gpa_start: 512,
                length: 256,
                file_offset: 768,
            },
        ];
        manifest.machine_contract = Some(contract.clone());
        let err = validate_microvm_machine_contract(&manifest, &contract).unwrap_err();
        assert!(err.to_string().contains("overlap in GPA space"));
    }

    fn expandable_memory_manifest(base_memory: u64, capacity: u64) -> SnapshotManifest {
        let mut manifest = test_manifest();
        manifest.memory_size_bytes = base_memory;
        let mut contract = test_machine_contract();
        contract.memory_ranges = canonical_microvm_memory_ranges(base_memory).unwrap();
        contract.memory_expansion_version = MICROVM_MEMORY_EXPANSION_VERSION;
        contract.memory_capacity_bytes = capacity;
        contract.memory_block_size_bytes = MICROVM_MEMORY_BLOCK_SIZE_BYTES;
        contract.memory_expansion_ranges =
            canonical_memory_expansion_ranges(base_memory, capacity).unwrap();
        manifest.machine_contract = Some(contract);
        manifest
    }

    #[test]
    fn restore_memory_targets_select_canonical_prefixes() {
        const MB: u64 = 1024 * 1024;
        const GB: u64 = 1024 * MB;
        let manifest = expandable_memory_manifest(512 * MB, 2 * GB);

        assert_eq!(
            validate_restore_memory_target(&manifest, 512 * MB).unwrap(),
            []
        );
        assert_eq!(
            validate_restore_memory_target(&manifest, GB).unwrap(),
            [SnapshotMemoryExpansionRange {
                gpa_start: 512 * MB,
                length: 512 * MB,
            }]
        );
        assert_eq!(
            validate_restore_memory_target(&manifest, 2 * GB).unwrap(),
            [SnapshotMemoryExpansionRange {
                gpa_start: 512 * MB,
                length: 1536 * MB,
            }]
        );
    }

    #[test]
    fn restore_memory_target_validation_rejects_invalid_requests() {
        const MB: u64 = 1024 * 1024;
        const GB: u64 = 1024 * MB;
        let manifest = expandable_memory_manifest(512 * MB, 2 * GB);

        assert!(
            validate_restore_memory_target(&manifest, 384 * MB)
                .unwrap_err()
                .to_string()
                .contains("below snapshot RAM")
        );
        assert!(
            validate_restore_memory_target(&manifest, 640 * MB + 1)
                .unwrap_err()
                .to_string()
                .contains("not aligned")
        );
        assert!(
            validate_restore_memory_target(&manifest, 2 * GB + 128 * MB)
                .unwrap_err()
                .to_string()
                .contains("exceeds RAM capacity")
        );
    }

    #[test]
    fn restore_memory_contract_rejects_malformed_and_legacy_snapshots() {
        const MB: u64 = 1024 * 1024;
        const GB: u64 = 1024 * MB;

        let mut overlap = expandable_memory_manifest(512 * MB, 2 * GB);
        overlap
            .machine_contract
            .as_mut()
            .unwrap()
            .memory_expansion_ranges[0]
            .gpa_start = 256 * MB;
        assert!(
            validate_restore_memory_target(&overlap, GB)
                .unwrap_err()
                .to_string()
                .contains("not canonical")
        );

        let mut version = expandable_memory_manifest(512 * MB, 2 * GB);
        version
            .machine_contract
            .as_mut()
            .unwrap()
            .memory_expansion_version += 1;
        assert!(
            validate_restore_memory_target(&version, GB)
                .unwrap_err()
                .to_string()
                .contains("unsupported")
        );

        let mut legacy = test_manifest();
        legacy.machine_contract = Some(test_machine_contract());
        assert!(
            validate_restore_memory_target(&legacy, 1024)
                .unwrap_err()
                .to_string()
                .contains("does not declare")
        );
    }

    #[test]
    fn memory_capacity_contract_rejects_alignment_and_overflow() {
        const MB: u64 = 1024 * 1024;
        assert!(canonical_memory_expansion_ranges(512 * MB, 512 * MB - 1).is_err());
        assert!(
            microvm_machine_contract(
                "whp",
                MICROVM_BOOT_LAYOUT_VERSION,
                "console=hvc0".to_owned(),
                None,
                false,
                None,
                None,
                None,
                Vec::new(),
                1,
                512 * MB,
                Some(512 * MB + 1),
                Vec::new(),
                crate::snapshot::time::tests::test_time_contract(),
                crate::snapshot::time::tests::test_cpu_profile(),
            )
            .is_err()
        );
        assert!(canonical_microvm_memory_ranges(u64::MAX).is_err());
    }

    #[test]
    fn memory_expansion_near_gpa_limit_does_not_overflow() {
        const GB: u64 = 1024 * 1024 * 1024;
        // RAM beyond 3 GiB resumes at 4 GiB, so base RAM of 2^64 - 4 GiB ends
        // at 2^64 - 3 GiB, where its expansion to a capacity of 2^64 - 2 GiB
        // begins.
        let memory_size = u64::MAX - 4 * GB + 1;
        let capacity = u64::MAX - 2 * GB + 1;
        let expansion = [SnapshotMemoryExpansionRange {
            gpa_start: u64::MAX - 3 * GB + 1,
            length: 2 * GB,
        }];
        assert_eq!(
            canonical_memory_expansion_ranges(memory_size, capacity).unwrap(),
            expansion
        );

        // Opening the snapshot checks the contract's shape, and a restore to
        // the capacity selects the whole expansion.
        let manifest = expandable_memory_manifest(memory_size, capacity);
        validate_machine_contract_shape(
            manifest.machine_contract.as_ref().unwrap(),
            memory_size,
            manifest.vp_count,
        )
        .unwrap();
        assert_eq!(
            validate_restore_memory_target(&manifest, capacity).unwrap(),
            expansion
        );
    }

    fn canonical_worker_platform_command_line(processor_count: u32) -> String {
        worker_platform_command_line(processor_count, &[])
    }

    /// Returns the worker's effective platform command line with the caller's
    /// `user_args`, such as `--cmdline maxcpus=1`, after the sandbox tokens.
    fn worker_platform_command_line(processor_count: u32, user_args: &[&str]) -> String {
        let mut args = vec![
            "nvx_sandbox=1".to_owned(),
            "nvx_config=0xd0010000,65536".to_owned(),
        ];
        args.extend(user_args.iter().map(|arg| (*arg).to_owned()));
        let mut command_line =
            openvmm_defs::microvm::build_microvm_control_command_line(&args, true).unwrap();
        openvmm_defs::microvm::append_microvm_processor_limit(&mut command_line, processor_count)
            .unwrap();
        command_line.push_str(" nvx_snapshot_tier=platform");
        openvmm_defs::microvm::append_microvm_virtio_discovery(
            &mut command_line,
            None,
            false,
            &[],
            true,
            true,
            &[
                openvmm_defs::microvm::MicrovmSandboxBlockConfig {
                    role: openvmm_defs::microvm::MicrovmSandboxBlockRole::Distro,
                    read_only: true,
                },
                openvmm_defs::microvm::MicrovmSandboxBlockConfig {
                    role: openvmm_defs::microvm::MicrovmSandboxBlockRole::Scratch,
                    read_only: false,
                },
            ],
        )
        .unwrap();
        command_line
    }

    fn make_platform_snapshot(manifest: &mut SnapshotManifest) {
        manifest.snapshot_tier = SNAPSHOT_TIER_PLATFORM.to_owned();
        manifest.restore_policy = SNAPSHOT_RESTORE_POLICY_CLONE.to_owned();
        manifest.consumed_config_sections = SNAPSHOT_CONFIG_INVARIANTS;
        let contract = manifest.machine_contract.as_mut().unwrap();
        for block in contract
            .microvm_sandbox_blocks
            .iter_mut()
            .filter(|block| block.read_only)
        {
            block.identity_kind = "unbound".to_owned();
            block.identity.clear();
        }
        let scratch = contract.microvm_sandbox_blocks.last_mut().unwrap();
        scratch.identity_kind = "fresh".to_owned();
        scratch.identity.clear();
        scratch.artifact.clear();
        let processor_count = u32::try_from(contract.topology.apic_ids.len()).unwrap();
        contract
            .set_effective_command_line(canonical_worker_platform_command_line(processor_count));
    }

    #[test]
    fn abi_v3_snapshot_tier_contract_is_canonical() {
        let scratch = vec![0x5a; 512];
        let mut manifest = paired_scratch_manifest(&scratch);
        validate_manifest_contents(&manifest).unwrap();

        manifest.snapshot_tier = SNAPSHOT_TIER_INSTANCE_CHECKPOINT.to_owned();
        manifest.restore_policy = SNAPSHOT_RESTORE_POLICY_RESUME.to_owned();
        manifest.consumed_config_sections = SNAPSHOT_CONFIG_ALL;
        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .set_effective_command_line(
                "console=hvc0 nvx_snapshot_tier=instance-checkpoint".to_owned(),
            );
        validate_manifest_contents(&manifest).unwrap();

        manifest.snapshot_tier = SNAPSHOT_TIER_WORKLOAD_START.to_owned();
        manifest.restore_policy = SNAPSHOT_RESTORE_POLICY_CLONE.to_owned();
        assert!(validate_manifest_contents(&manifest).is_err());

        manifest.snapshot_tier = SNAPSHOT_TIER_PLATFORM.to_owned();
        manifest.restore_policy = SNAPSHOT_RESTORE_POLICY_CLONE.to_owned();
        manifest.consumed_config_sections = SNAPSHOT_CONFIG_INVARIANTS;
        assert!(validate_manifest_contents(&manifest).is_err());

        make_platform_snapshot(&mut manifest);
        validate_manifest_contents(&manifest).unwrap();
    }

    #[test]
    fn generation_identity_and_scratch_restore_policy_are_canonical() {
        let mut manifest = paired_scratch_manifest(&[0x5a; 512]);
        let generation = vec![0x42; SNAPSHOT_GENERATION_ID_SIZE];
        for block in &mut manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .microvm_sandbox_blocks
        {
            block.identity_kind = SNAPSHOT_BLOCK_IDENTITY_GENERATION.to_owned();
            block.identity.clone_from(&generation);
        }
        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .microvm_sandbox_blocks
            .last_mut()
            .unwrap()
            .restore_mode = SNAPSHOT_SCRATCH_RESTORE_COPY_ON_WRITE.to_owned();
        validate_manifest_contents(&manifest).unwrap();

        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .microvm_sandbox_blocks
            .last_mut()
            .unwrap()
            .restore_mode = SNAPSHOT_SCRATCH_RESTORE_DIRECT_CLAIMED.to_owned();
        assert!(validate_manifest_contents(&manifest).is_err());

        manifest.snapshot_tier = SNAPSHOT_TIER_INSTANCE_CHECKPOINT.to_owned();
        manifest.restore_policy = SNAPSHOT_RESTORE_POLICY_RESUME.to_owned();
        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .set_effective_command_line(
                "console=hvc0 nvx_snapshot_tier=instance-checkpoint".to_owned(),
            );
        validate_manifest_contents(&manifest).unwrap();

        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .microvm_sandbox_blocks[0]
            .identity[0] ^= 1;
        assert!(
            validate_machine_contract_shape(
                manifest.machine_contract.as_ref().unwrap(),
                manifest.memory_size_bytes,
                manifest.vp_count,
            )
            .is_err()
        );
    }

    #[test]
    fn sha256_block_identities_ask_for_a_recapture() {
        // An earlier OpenVMM identified the bound blocks of a snapshot by the
        // SHA-256 of their content by default; one block is enough.
        for (retired, role) in [(&[0, 1][..], "distro"), (&[1][..], "scratch")] {
            let mut manifest = paired_scratch_manifest(&[0x5a; 512]);
            let contract = manifest.machine_contract.as_mut().unwrap();
            for &index in retired {
                let block = &mut contract.microvm_sandbox_blocks[index];
                block.identity_kind = "sha256".to_owned();
                block.identity = vec![0x22; 32];
            }
            let error = validate_machine_contract_shape(
                manifest.machine_contract.as_ref().unwrap(),
                manifest.memory_size_bytes,
                manifest.vp_count,
            )
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "snapshot sandbox block '{role}' is identified by the SHA-256 of its content, which OpenVMM no longer verifies; recapture the snapshot with a storage generation"
                )
            );
        }
    }

    #[test]
    fn platform_snapshot_rejects_tenant_command_line() {
        let scratch = vec![0x5a; 512];
        let mut manifest = paired_scratch_manifest(&scratch);
        make_platform_snapshot(&mut manifest);
        let contract = manifest.machine_contract.as_mut().unwrap();
        contract.set_effective_command_line(contract.effective_command_line.replace(
            "nvx_snapshot_tier=platform",
            "nvx_snapshot_tier=platform nvx_entrypoint=/tenant",
        ));

        assert!(
            validate_manifest_contents(&manifest)
                .unwrap_err()
                .to_string()
                .contains("contains tenant or unsupported configuration")
        );

        make_platform_snapshot(&mut manifest);
        validate_manifest_contents(&manifest).unwrap();

        let contract = manifest.machine_contract.as_mut().unwrap();
        contract.set_effective_command_line(
            contract
                .effective_command_line
                .replace("nvx_config=0xd0010000,65536", "nvx_config=tenant-data"),
        );
        assert!(
            validate_manifest_contents(&manifest)
                .unwrap_err()
                .to_string()
                .contains("contains tenant or unsupported configuration")
        );
    }

    #[test]
    fn platform_snapshot_accepts_the_dual_stack_network_command_line() {
        let scratch = vec![0x5a; 512];
        let mut manifest = paired_scratch_manifest(&scratch);
        make_platform_snapshot(&mut manifest);
        let network = "10.0.0.2/24"
            .parse::<openvmm_defs::microvm::MicrovmNetworkConfig>()
            .unwrap();
        // The portable profile's bootstrap tokens, its IPv6 identity included,
        // are platform configuration rather than tenant configuration.
        let fragment = network.command_line_fragment_with_dns(Some("fd00::a00:1".parse().unwrap()));
        assert!(fragment.contains("virtnet_ip6=fd00::a00:2/120 virtnet_gw6=fd00::a00:1"));
        let contract = manifest.machine_contract.as_mut().unwrap();
        contract
            .set_effective_command_line(format!("{} {fragment}", contract.effective_command_line));
        validate_manifest_contents(&manifest).unwrap();

        let contract = manifest.machine_contract.as_mut().unwrap();
        contract.set_effective_command_line(format!(
            "{} virtnet_probe=10.0.0.1",
            contract.effective_command_line
        ));
        assert!(
            validate_manifest_contents(&manifest)
                .unwrap_err()
                .to_string()
                .contains("contains tenant or unsupported configuration")
        );
    }

    #[test]
    fn platform_snapshot_rejects_mismatched_processor_limit() {
        let scratch = vec![0x5a; 512];
        let mut manifest = paired_scratch_manifest(&scratch);
        make_platform_snapshot(&mut manifest);
        let contract = manifest.machine_contract.as_mut().unwrap();
        contract.set_effective_command_line(
            contract
                .effective_command_line
                .replace("nr_cpus=2", "nr_cpus=1"),
        );

        assert!(
            validate_manifest_contents(&manifest)
                .unwrap_err()
                .to_string()
                .contains("processor capacity")
        );
    }

    /// Returns a platform snapshot with `capacity` VPs whose capture booted
    /// with `maxcpus={boot_online}`, as the capture records it.
    fn platform_snapshot_with_boot_online(capacity: u32, boot_online: u32) -> SnapshotManifest {
        let mut manifest = paired_scratch_manifest(&[0x5a; 512]);
        manifest.vp_count = capacity;
        manifest.machine_contract.as_mut().unwrap().topology =
            microvm_snapshot_topology(capacity).unwrap();
        make_platform_snapshot(&mut manifest);
        let contract = manifest.machine_contract.as_mut().unwrap();
        // A platform capture's fresh scratch carries no restore mode.
        contract
            .microvm_sandbox_blocks
            .last_mut()
            .unwrap()
            .restore_mode
            .clear();
        contract.set_effective_command_line(worker_platform_command_line(
            capacity,
            &[&format!("maxcpus={boot_online}")],
        ));
        contract.boot_online_vp_count = boot_online;
        manifest
    }

    #[test]
    fn platform_snapshot_accepts_restore_time_vp_activation() {
        assert!(platform_command_line_token_is_invariant("maxcpus=1"));
        let manifest = platform_snapshot_with_boot_online(4, 1);
        let contract = manifest.machine_contract.as_ref().unwrap();
        assert!(
            contract
                .effective_command_line
                .split_ascii_whitespace()
                .any(|token| token == "nr_cpus=4")
        );
        validate_manifest_contents(&manifest).unwrap();
        validate_machine_contract_shape(contract, manifest.memory_size_bytes, manifest.vp_count)
            .unwrap();
        assert_eq!(contract.boot_online_vp_count, 1);

        for target in [1, 2, 4] {
            validate_restore_online_vp_count(&manifest, target).unwrap();
        }
        for (target, expected) in [
            (0, "is not supported"),
            (3, "is not supported"),
            (8, "exceeds VP capacity 4"),
        ] {
            let error = validate_restore_online_vp_count(&manifest, target).unwrap_err();
            assert!(error.to_string().contains(expected), "{target}: {error:#}");
        }

        // A platform capture without the opt-in still refuses a target.
        let mut manifest = paired_scratch_manifest(&[0x5a; 512]);
        manifest.vp_count = 4;
        manifest.machine_contract.as_mut().unwrap().topology =
            microvm_snapshot_topology(4).unwrap();
        make_platform_snapshot(&mut manifest);
        validate_manifest_contents(&manifest).unwrap();
        let error = validate_restore_online_vp_count(&manifest, 4).unwrap_err();
        assert!(error.to_string().contains("does not declare"), "{error:#}");
    }

    #[test]
    fn platform_snapshot_rejects_noncanonical_boot_online_count() {
        const MISMATCH: &str = "boot-online processor count does not match its machine contract";
        let cases: [(&[&str], u32, &str); 8] = [
            (
                &["maxcpus=1", "maxcpus=1"],
                1,
                "duplicate boot-online processor counts",
            ),
            (&["maxcpus=01"], 1, MISMATCH),
            (&["maxcpus=+1"], 1, MISMATCH),
            (&["maxcpus=2"], 1, MISMATCH),
            (&["maxcpus=1"], 0, MISMATCH),
            (&[], 1, MISMATCH),
            (
                &["maxcpus=3"],
                3,
                "does not support a boot-online count of 3",
            ),
            (
                &["maxcpus=8"],
                8,
                "boot-online count 8 exceeds VP capacity 4",
            ),
        ];
        for (user_args, boot_online, expected) in cases {
            let mut manifest = platform_snapshot_with_boot_online(4, 1);
            let contract = manifest.machine_contract.as_mut().unwrap();
            contract.set_effective_command_line(worker_platform_command_line(4, user_args));
            contract.boot_online_vp_count = boot_online;
            let error = format!("{:#}", validate_manifest_contents(&manifest).unwrap_err());
            assert!(error.contains(expected), "{user_args:?}: {error}");
        }
    }

    #[test]
    fn platform_snapshot_accepts_worker_effective_canonical_command_line() {
        let scratch = vec![0x5a; 512];
        let mut manifest = paired_scratch_manifest(&scratch);
        make_platform_snapshot(&mut manifest);

        assert_eq!(
            manifest
                .machine_contract
                .as_ref()
                .unwrap()
                .effective_command_line,
            "earlycon=xe9 console=hvc1 reboot=t panic=-1 \
                  nvx_sandbox=1 nvx_config=0xd0010000,65536 nr_cpus=2 \
                 nvx_snapshot_tier=platform \
                 virtio_mmio.device=0x1000@0xd0002000:7 \
                 virtio_mmio.device=0x1000@0xd0003000:4 \
                 virtio_mmio.device=0x1000@0xd0006000:11 \
             virtio_mmio.device=0x1000@0xd0007000:3 \
             nvx_control_tty=hvc2"
        );
        validate_manifest_contents(&manifest).unwrap();
    }

    #[test]
    fn platform_snapshot_carries_no_clock_token() {
        let scratch = vec![0x5a; 512];
        let mut manifest = paired_scratch_manifest(&scratch);
        make_platform_snapshot(&mut manifest);
        validate_manifest_contents(&manifest).unwrap();
        let canonical = manifest
            .machine_contract
            .as_ref()
            .unwrap()
            .effective_command_line
            .clone();

        for token in ["tsc_early_khz=2100000", "lapic_timer_hz=200000000"] {
            manifest
                .machine_contract
                .as_mut()
                .unwrap()
                .set_effective_command_line(format!("{canonical} {token}"));
            let err = validate_manifest_contents(&manifest)
                .unwrap_err()
                .to_string();
            assert!(err.contains("[E_CMDLINE_CLOCK_TOKEN]"), "{err}");
            assert!(!platform_command_line_token_is_invariant(token));
        }
    }

    #[test]
    fn platform_snapshot_rejects_invalid_control_tokens() {
        let scratch = vec![0x5a; 512];
        let mut manifest = paired_scratch_manifest(&scratch);
        make_platform_snapshot(&mut manifest);
        let canonical = manifest
            .machine_contract
            .as_ref()
            .unwrap()
            .effective_command_line
            .clone();

        for invalid_control in [
            "nvx_control_tty=hvc9",
            "nvx_control_tty=hvc2 nvx_control_tty=hvc2",
        ] {
            manifest
                .machine_contract
                .as_mut()
                .unwrap()
                .set_effective_command_line(
                    canonical.replace("nvx_control_tty=hvc2", invalid_control),
                );
            assert!(validate_manifest_contents(&manifest).is_err());
        }
    }

    /// Returns a platform snapshot whose capture booted with `user_args`
    /// after the sandbox tokens, as the worker records its command line.
    fn platform_snapshot_with(user_args: &[&str]) -> SnapshotManifest {
        let mut manifest = paired_scratch_manifest(&[0x5a; 512]);
        make_platform_snapshot(&mut manifest);
        let contract = manifest.machine_contract.as_mut().unwrap();
        // A platform capture's fresh scratch carries no restore mode.
        contract
            .microvm_sandbox_blocks
            .last_mut()
            .unwrap()
            .restore_mode
            .clear();
        let processor_count = u32::try_from(contract.topology.apic_ids.len()).unwrap();
        contract
            .set_effective_command_line(worker_platform_command_line(processor_count, user_args));
        manifest
    }

    /// Publishes `manifest`, with zeroed memory, as the snapshot `snap` in
    /// `parent`, and returns its path.
    fn publish_in(
        parent: &Path,
        manifest: &SnapshotManifest,
    ) -> Result<std::path::PathBuf, super::super::publish::SnapshotWriteError> {
        let memory = parent.join("memory.bin");
        std::fs::write(&memory, vec![0_u8; manifest.memory_size_bytes as usize]).unwrap();
        let snap_dir = parent.join("snap");
        super::super::publish::write_snapshot(&snap_dir, manifest, b"state", &memory)?;
        Ok(snap_dir)
    }

    /// The kernel tuning parameters that a platform snapshot's command line
    /// may carry.
    fn kernel_tuning_parameters() -> Vec<String> {
        let mut parameters = [
            "mitigations=off",
            "mitigations=auto",
            "mitigations=auto,nosmt",
        ]
        .map(str::to_owned)
        .to_vec();
        parameters.extend(["no_timer_check", "quiet"].map(str::to_owned));
        parameters.extend((0..=7).map(|level| format!("loglevel={level}")));
        parameters
    }

    #[test]
    fn platform_snapshot_carries_kernel_tuning_parameters_through_publish_and_restore() {
        let parameters = kernel_tuning_parameters();
        for parameter in &parameters {
            assert!(
                platform_command_line_token_is_invariant(parameter),
                "{parameter}"
            );
        }
        // Each parameter alone, then one of each after the boot-online count,
        // as a template that boots as its cold sandboxes do passes them.
        let mut cases = parameters
            .iter()
            .map(|parameter| (vec![parameter.as_str()], 0))
            .collect::<Vec<_>>();
        cases.push((
            vec![
                "maxcpus=1",
                "mitigations=auto,nosmt",
                "no_timer_check",
                "quiet",
                "loglevel=0",
            ],
            1,
        ));
        for (user_args, boot_online) in cases {
            let mut manifest = platform_snapshot_with(&user_args);
            manifest
                .machine_contract
                .as_mut()
                .unwrap()
                .boot_online_vp_count = boot_online;
            let dir = tempfile::tempdir().unwrap();
            let snap_dir = publish_in(dir.path(), &manifest)
                .unwrap_or_else(|error| panic!("{user_args:?}: {error:#}"));
            let opened = super::super::restore::OpenedSnapshot::open(&snap_dir)
                .unwrap_or_else(|error| panic!("{user_args:?}: {error:#}"));
            let command_line = &opened
                .manifest()
                .machine_contract
                .as_ref()
                .unwrap()
                .effective_command_line;
            assert_eq!(
                command_line,
                &manifest
                    .machine_contract
                    .as_ref()
                    .unwrap()
                    .effective_command_line
            );
            let tokens = command_line.split_ascii_whitespace().collect::<Vec<_>>();
            for token in &user_args {
                assert_eq!(
                    tokens.iter().filter(|found| *found == token).count(),
                    1,
                    "{token} in {command_line}"
                );
            }
            super::super::restore::claim_snapshot_for_restore(&snap_dir, opened.manifest())
                .unwrap();
        }
    }

    #[test]
    fn platform_snapshot_refuses_repeated_or_other_kernel_tuning_at_publish_and_restore() {
        const DUPLICATE: &str = "platform snapshot command line contains duplicate kernel \
                                 tuning parameter";
        const UNSUPPORTED: &str =
            "platform snapshot command line contains tenant or unsupported configuration";
        let mut cases: Vec<(Vec<&str>, String)> = Vec::new();
        for (user_args, parameter) in [
            (&["quiet", "quiet"][..], "quiet"),
            (&["no_timer_check", "no_timer_check"][..], "no_timer_check"),
            (&["mitigations=off", "mitigations=off"][..], "mitigations"),
            (&["mitigations=off", "mitigations=auto"][..], "mitigations"),
            (
                &["mitigations=auto,nosmt", "mitigations=off"][..],
                "mitigations",
            ),
            (&["loglevel=0", "loglevel=7"][..], "loglevel"),
            (&["loglevel=3", "quiet", "loglevel=3"][..], "loglevel"),
        ] {
            cases.push((user_args.to_vec(), format!("{DUPLICATE} '{parameter}'")));
        }
        for token in [
            // `mitigations=` with another value.
            "mitigations=on",
            "mitigations=",
            "mitigations",
            "mitigations=Off",
            "mitigations=auto,nosmt,off",
            "mitigations=nosmt",
            // Log levels outside 0 to 7.
            "loglevel=8",
            "loglevel=-1",
            "loglevel=07",
            "loglevel=",
            "loglevel",
            // The parameters that take no value, with one.
            "quiet=1",
            "no_timer_check=1",
            // The kernel takes a dash in a name for an underscore, but the
            // command line holds the canonical spelling alone.
            "no-timer-check",
            // Unknown tokens.
            "nokaslr",
            "debug",
            "init=/bin/sh",
        ] {
            cases.push((vec![token], UNSUPPORTED.to_owned()));
        }
        // A token outside the set stays refused beside the admitted one.
        cases.push((
            vec!["mitigations=off", "mitigations=on"],
            UNSUPPORTED.to_owned(),
        ));
        for (user_args, expected) in cases {
            let manifest = platform_snapshot_with(&user_args);
            let error = format!("{:#}", validate_manifest_contents(&manifest).unwrap_err());
            assert_eq!(error, expected, "{user_args:?}");

            // Publication refuses it, and publishes nothing.
            let dir = tempfile::tempdir().unwrap();
            let error = publish_in(dir.path(), &manifest).unwrap_err();
            assert!(error.is_rollback_safe(), "{user_args:?}: {error:#}");
            assert_eq!(format!("{error:#}"), expected, "{user_args:?}");
            assert!(!dir.path().join("snap").exists(), "{user_args:?}");

            // Restore refuses it in a snapshot whose manifest records it, and
            // leaves the snapshot as it is.
            let snap_dir = publish_in(dir.path(), &platform_snapshot_with(&[])).unwrap();
            let mut recorded = super::super::restore::read_snapshot_manifest(&snap_dir).unwrap();
            recorded.machine_contract = manifest.machine_contract.clone();
            let encoded = mesh::payload::encode(recorded.clone());
            let manifest_path = snap_dir.join(super::super::format::MANIFEST_FILE_NAME);
            std::fs::write(&manifest_path, &encoded).unwrap();
            for error in [
                super::super::restore::OpenedSnapshot::open(&snap_dir)
                    .err()
                    .unwrap(),
                super::super::restore::read_snapshot_manifest(&snap_dir)
                    .err()
                    .unwrap(),
                super::super::restore::claim_snapshot_for_restore(&snap_dir, &recorded)
                    .unwrap_err(),
            ] {
                assert_eq!(format!("{error:#}"), expected, "{user_args:?}");
            }
            assert_eq!(std::fs::read(&manifest_path).unwrap(), encoded);
        }
    }

    #[test]
    fn abi_v3_contract_rejects_scratch_without_a_lower_layer() {
        let scratch = vec![0x5a_u8; 1024];
        let mut manifest = paired_scratch_manifest(&scratch);
        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .microvm_sandbox_blocks
            .remove(0);
        let contract = manifest.machine_contract.clone().unwrap();

        let error = validate_microvm_machine_contract(&manifest, &contract).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("must contain a distro layer and scratch")
        );
    }

    #[test]
    fn abi_v3_contract_rejects_the_retired_runtime_and_custom_layers() {
        let scratch = vec![0x5a_u8; 1024];
        for role in ["runtime", "custom"] {
            // In place of the distro layer.
            let mut manifest = paired_scratch_manifest(&scratch);
            manifest
                .machine_contract
                .as_mut()
                .unwrap()
                .microvm_sandbox_blocks[0]
                .role = role.to_owned();
            let contract = manifest.machine_contract.clone().unwrap();
            let error = validate_microvm_machine_contract(&manifest, &contract)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(&format!(
                    "snapshot sandbox block role '{role}' is unsupported"
                )),
                "{error}"
            );

            // Above the distro layer.
            let mut manifest = paired_scratch_manifest(&scratch);
            let blocks = &mut manifest
                .machine_contract
                .as_mut()
                .unwrap()
                .microvm_sandbox_blocks;
            let mut layer = blocks[0].clone();
            layer.role = role.to_owned();
            blocks.insert(1, layer);
            let contract = manifest.machine_contract.clone().unwrap();
            let error = validate_microvm_machine_contract(&manifest, &contract)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("must contain a distro layer and scratch"),
                "{error}"
            );
        }
    }
}

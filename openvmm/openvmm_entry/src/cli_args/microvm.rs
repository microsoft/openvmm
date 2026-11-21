// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Command-line options of the microVM machine profile.

use super::DiskCli;
use super::EndpointConfigCli;
use super::Options;
use super::SerialConfigCli;
use super::SmtConfigCli;
use anyhow::Context;
use clap::ValueEnum;
use openvmm_defs::config::DeviceVtl;
#[cfg(guest_arch = "x86_64")]
use openvmm_defs::config::X2ApicConfig;
use openvmm_defs::microvm::MachineProfile;
use openvmm_defs::microvm::MicrovmNetworkProfile;
use openvmm_defs::microvm::MicrovmSandboxBlockRole;
use std::path::PathBuf;
use std::str::FromStr;

/// Guest-visible machine profile.
#[derive(Debug, Copy, Clone, ValueEnum, PartialEq, Eq)]
pub enum MachineProfileCli {
    /// The standard OpenVMM machine.
    Standard,
    /// The microVM fixed-topology shared-status machine.
    Microvm,
}

/// Required host-network implementation contract for a microVM NIC.
#[derive(Debug, Copy, Clone, ValueEnum, PartialEq, Eq)]
pub enum MicrovmNetworkProfileCli {
    /// Use the cross-platform user-mode Consomme NAT implementation.
    Portable,
}

/// Default action for one direction of microVM network traffic.
#[derive(Debug, Copy, Clone, ValueEnum, PartialEq, Eq)]
pub enum MicrovmNetworkActionCli {
    /// Permit traffic in this direction.
    Allow,
    /// Deny traffic in this direction.
    Deny,
}

/// Fixed numeric identity for microVM workloads.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MicrovmWorkloadIdentityCli {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

impl FromStr for MicrovmWorkloadIdentityCli {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (uid, gid) = value
            .split_once(':')
            .filter(|(_, gid)| !gid.contains(':'))
            .context("expected <UID>:<GID>")?;
        let uid = uid.parse::<u32>().context("invalid workload UID")?;
        let gid = gid.parse::<u32>().context("invalid workload GID")?;
        anyhow::ensure!(uid != 0, "microVM workload UID must be nonzero");
        anyhow::ensure!(gid != 0, "microVM workload GID must be nonzero");
        Ok(Self { uid, gid })
    }
}

/// Guest workload lifecycle for a microVM.
#[derive(Debug, Copy, Clone, ValueEnum, PartialEq, Eq)]
pub enum MicrovmLifecycleCli {
    /// Start one workload and destroy the VM when it exits.
    OneShot,
    /// Keep the VM resident and accept multiple control-session workloads.
    Managed,
}

/// Host identity that performs the guest's operations on the microVM share.
#[derive(Debug, Copy, Clone, ValueEnum, PartialEq, Eq)]
pub enum MicrovmMountOwnerCli {
    /// Run every operation as OpenVMM, which owns the files the guest creates.
    Vmm,
    /// Run each operation as its guest caller's UID and GID, with root
    /// squashed to the owner of the export root (Linux only).
    Caller,
}

impl From<MicrovmMountOwnerCli> for openvmm_defs::microvm::MicrovmFilesystemOwner {
    fn from(owner: MicrovmMountOwnerCli) -> Self {
        match owner {
            MicrovmMountOwnerCli::Vmm => Self::Vmm,
            MicrovmMountOwnerCli::Caller => Self::Caller,
        }
    }
}

/// Protocol for a localhost-to-guest port forward.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum MicrovmLoopbackForwardProtocol {
    /// Forward a TCP listener.
    Tcp,
    /// Forward a UDP socket.
    Udp,
}

/// Explicit localhost port allowed to initiate traffic toward the guest.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MicrovmLoopbackForwardCli {
    pub(crate) protocol: MicrovmLoopbackForwardProtocol,
    pub(crate) host_port: u16,
    pub(crate) guest_port: u16,
}

impl FromStr for MicrovmLoopbackForwardCli {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let fields = value.split(':').collect::<Vec<_>>();
        let [protocol, host_port, guest_port] = fields.as_slice() else {
            anyhow::bail!("expected <tcp|udp>:<HOST-PORT>:<GUEST-PORT>");
        };
        let protocol = match *protocol {
            "tcp" => MicrovmLoopbackForwardProtocol::Tcp,
            "udp" => MicrovmLoopbackForwardProtocol::Udp,
            other => anyhow::bail!("invalid loopback-forward protocol '{other}'"),
        };
        let host_port = host_port
            .parse::<u16>()
            .context("invalid loopback-forward host port")?;
        let guest_port = guest_port
            .parse::<u16>()
            .context("invalid loopback-forward guest port")?;
        anyhow::ensure!(host_port != 0, "loopback-forward host port must be nonzero");
        anyhow::ensure!(
            guest_port != 0,
            "loopback-forward guest port must be nonzero"
        );
        Ok(Self {
            protocol,
            host_port,
            guest_port,
        })
    }
}

/// Capture tier for a microVM sandbox snapshot.
#[derive(Debug, Copy, Clone, ValueEnum, PartialEq, Eq)]
pub enum SnapshotTierCli {
    /// Fleet-wide clone point before image or sandbox configuration is consumed.
    Platform,
    /// Tenant-scoped reusable clone point at the workload handoff.
    WorkloadStart,
    /// Single-use continuation of one stopped instance.
    InstanceCheckpoint,
}

/// Restore-time materialization policy for paired scratch.
#[derive(Debug, Copy, Clone, Default, ValueEnum, PartialEq, Eq)]
pub enum SnapshotScratchRestoreModeCli {
    /// Create an independent private file, falling back to sparse copying.
    #[default]
    PrivateCopy,
    /// Require a filesystem copy-on-write clone.
    CopyOnWrite,
    /// Attach the paired scratch file after the resume snapshot is claimed.
    DirectClaimed,
}

impl SnapshotScratchRestoreModeCli {
    pub(crate) fn manifest_name(self) -> &'static str {
        match self {
            Self::PrivateCopy => {
                openvmm_helpers::snapshot::microvm::SNAPSHOT_SCRATCH_RESTORE_PRIVATE_COPY
            }
            Self::CopyOnWrite => {
                openvmm_helpers::snapshot::microvm::SNAPSHOT_SCRATCH_RESTORE_COPY_ON_WRITE
            }
            Self::DirectClaimed => {
                openvmm_helpers::snapshot::microvm::SNAPSHOT_SCRATCH_RESTORE_DIRECT_CLAIMED
            }
        }
    }
}

/// Caller-supplied immutable storage generation of microVM sandbox blocks.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SnapshotGenerationIdCli(pub(crate) [u8; 16]);

impl TryFrom<&[u8]> for SnapshotGenerationIdCli {
    type Error = anyhow::Error;

    /// Takes the generation's 16 bytes, which the management RPC supplies
    /// without the hexadecimal text of the command line.
    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let generation = <[u8; 16]>::try_from(value)
            .ok()
            .context("snapshot generation ID must be exactly 16 bytes")?;
        anyhow::ensure!(
            generation.iter().any(|byte| *byte != 0),
            "snapshot generation ID must be nonzero"
        );
        Ok(Self(generation))
    }
}

impl FromStr for SnapshotGenerationIdCli {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        anyhow::ensure!(
            value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "snapshot generation ID must be exactly 32 hexadecimal characters"
        );
        let mut generation = [0_u8; 16];
        for (index, byte) in generation.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .context("snapshot generation ID contains invalid hexadecimal")?;
        }
        Self::try_from(generation.as_slice())
    }
}

impl SnapshotTierCli {
    pub(crate) fn manifest_name(self) -> &'static str {
        match self {
            Self::Platform => openvmm_helpers::snapshot::format::SNAPSHOT_TIER_PLATFORM,
            Self::WorkloadStart => openvmm_helpers::snapshot::format::SNAPSHOT_TIER_WORKLOAD_START,
            Self::InstanceCheckpoint => {
                openvmm_helpers::snapshot::format::SNAPSHOT_TIER_INSTANCE_CHECKPOINT
            }
        }
    }

    pub(crate) fn restore_policy(self) -> &'static str {
        match self {
            Self::Platform | Self::WorkloadStart => {
                openvmm_helpers::snapshot::format::SNAPSHOT_RESTORE_POLICY_CLONE
            }
            Self::InstanceCheckpoint => {
                openvmm_helpers::snapshot::format::SNAPSHOT_RESTORE_POLICY_RESUME
            }
        }
    }

    pub(crate) fn requires_paired_scratch(self) -> bool {
        !matches!(self, Self::Platform)
    }

    /// Returns whether a snapshot of this tier binds its sandbox blocks to a
    /// storage generation: every tier but the platform tier, whose layers are
    /// unbound and whose scratch is fresh.
    pub(crate) fn binds_blocks(self) -> bool {
        !matches!(self, Self::Platform)
    }
}

impl From<MicrovmNetworkProfileCli> for MicrovmNetworkProfile {
    fn from(value: MicrovmNetworkProfileCli) -> Self {
        match value {
            MicrovmNetworkProfileCli::Portable => Self::Portable,
        }
    }
}

impl From<MicrovmNetworkActionCli> for net_backend_resources::egress::EgressAction {
    fn from(value: MicrovmNetworkActionCli) -> Self {
        match value {
            MicrovmNetworkActionCli::Allow => Self::Allow,
            MicrovmNetworkActionCli::Deny => Self::Deny,
        }
    }
}

impl From<MachineProfileCli> for MachineProfile {
    fn from(value: MachineProfileCli) -> Self {
        match value {
            MachineProfileCli::Standard => Self::Standard,
            MachineProfileCli::Microvm => Self::Microvm,
        }
    }
}

/// Options of the microVM machine profile.
#[derive(clap::Args)]
pub struct MicrovmCli {
    /// Have the guest's post-restore repair bring this contiguous prefix of
    /// capacity VPs online.
    #[clap(long, value_name = "COUNT", requires = "restore_snapshot")]
    pub restore_processors: Option<u32>,

    /// Restore a capable microVM snapshot with this total guest RAM size.
    #[clap(long, value_name = "SIZE", requires = "restore_snapshot")]
    pub restore_memory: Option<vmm_cli::MemorySize>,

    /// Attach a platform snapshot's fresh scratch with no file.
    ///
    /// The scratch device keeps the captured length and block sizes, and stays
    /// writable, as the guest negotiated it: reads return zeros, and writes
    /// fail with an I/O error. Do not pass a scratch block with it.
    #[clap(long, requires = "restore_snapshot")]
    pub restore_absent_scratch: bool,

    /// Install this restore's network policy in place of the complete
    /// deny-all policy that the NIC of a platform snapshot, or of a snapshot
    /// without a tier, was captured with.
    ///
    /// The NIC keeps its captured identity. The network policy options of
    /// this restore, which may include `--network-ingress allow`,
    /// `--host-loopback allow`, and `--host-loopback-forward`, are validated
    /// as at a cold boot, and the policy is installed before any vCPU runs.
    /// The snapshot must have been captured with `--network-egress deny` and
    /// `--host-loopback deny`, without egress rules, a proxy, or ingress.
    #[clap(long, requires = "restore_snapshot")]
    pub restore_network_policy: bool,

    /// Hand the guest of a platform snapshot's clone the bytes of this file,
    /// its activation record, at the end of its restore packet.
    ///
    /// The record holds 1 to 1024 bytes, which OpenVMM reads before any vCPU
    /// runs and passes to the guest without interpreting them, so they must
    /// carry no secret. The restore gates host input until the guest has
    /// read the packet and acknowledged the restore.
    #[clap(long, value_name = "PATH", requires = "restore_snapshot")]
    pub restore_activation_record: Option<PathBuf>,

    /// Immutable storage generation of the sandbox blocks of this restore.
    ///
    /// Required to restore a `workload-start` or `instance-checkpoint`
    /// snapshot, whose recorded generation it must match. A `platform`
    /// snapshot binds no block and checks none.
    #[clap(long, value_name = "HEX", requires = "restore_snapshot")]
    pub restore_generation_id: Option<SnapshotGenerationIdCli>,

    /// Maximum time allowed for a microVM guest to complete post-restore repair.
    #[clap(long, value_name = "MILLISECONDS", default_value_t = 60000)]
    pub restore_gate_timeout_ms: u64,

    /// Capture a microVM snapshot to this directory when the guest writes PMIO 0x605.
    #[clap(long, value_name = "DIR", conflicts_with = "restore_snapshot")]
    pub snapshot_destination: Option<PathBuf>,

    /// Reserve this immutable total RAM capacity in a captured microVM snapshot.
    #[clap(long, value_name = "SIZE", requires = "snapshot_destination")]
    pub memory_capacity: Option<vmm_cli::MemorySize>,

    /// Sandbox capture tier. Required for microVM snapshot capture with sandbox blocks.
    #[clap(
        long,
        value_enum,
        value_name = "TIER",
        requires = "snapshot_destination"
    )]
    pub snapshot_tier: Option<SnapshotTierCli>,

    /// Immutable storage generation of the sandbox blocks of this capture.
    ///
    /// Required for a `workload-start` or `instance-checkpoint` capture,
    /// which binds its read-only layers and paired scratch to the generation.
    /// A `platform` capture binds no block and records none. OpenVMM never
    /// reads a block to identify it, so the storage owner must keep the
    /// generation bound to the exact files.
    #[clap(long, value_name = "HEX", requires = "snapshot_destination")]
    pub snapshot_generation_id: Option<SnapshotGenerationIdCli>,

    /// Restore-time materialization policy recorded for paired scratch.
    #[clap(
        long,
        value_enum,
        value_name = "MODE",
        requires = "snapshot_destination"
    )]
    pub snapshot_scratch_restore_mode: Option<SnapshotScratchRestoreModeCli>,

    /// Attach a fixed-role microVM sandbox block device.
    ///
    /// The value is `<role>:<disk>`, where the role is `distro` or `scratch`.
    /// `distro` must use `,ro`; `scratch` must be writable. The profile assigns
    /// each role a fixed virtio-mmio address and IRQ independent of option
    /// order.
    #[clap(long, value_name = "ROLE:DISK")]
    pub microvm_sandbox_block: Vec<MicrovmSandboxBlockCli>,

    /// Run guest workloads under this fixed non-root numeric identity.
    ///
    /// The identity is part of the initial-boot command line and cannot be
    /// replaced when restoring a snapshot.
    #[clap(long, value_name = "UID:GID")]
    pub microvm_workload_identity: Option<MicrovmWorkloadIdentityCli>,

    /// Select one-shot or managed microVM workload lifecycle.
    #[clap(long, value_enum, value_name = "MODE")]
    pub microvm_lifecycle: Option<MicrovmLifecycleCli>,

    /// Write one bounded local JSON outcome report after microVM teardown.
    #[clap(long, value_name = "PATH")]
    pub microvm_report: Option<PathBuf>,

    /// Required host-network implementation contract for microVM `--net`.
    #[clap(long, value_enum, value_name = "PROFILE")]
    pub network_profile: Option<MicrovmNetworkProfileCli>,

    /// Default action for connections initiated by the microVM guest.
    #[clap(long, value_enum, value_name = "ACTION")]
    pub network_egress: Option<MicrovmNetworkActionCli>,

    /// Default action for new connections initiated toward the microVM guest.
    ///
    /// With `allow`, the guest announces the TCP and UDP ports on which it
    /// listens, and the portable profile listens on every host address at
    /// those port numbers for clients on the host's private networks, whose
    /// addresses are not globally reachable. Globally reachable clients are
    /// refused, and so is the host itself unless `--host-loopback allow`
    /// admits it. Replies to admitted traffic pass regardless of the egress
    /// policy. Snapshot capture does not support it, and a restore supports it
    /// only with `--restore-network-policy`.
    #[clap(long, value_enum, value_name = "ACTION")]
    pub network_ingress: Option<MicrovmNetworkActionCli>,

    /// Permit matching IPv4 or IPv6 destinations, optionally restricted to
    /// TCP, UDP, or ICMP, and for TCP or UDP optionally to one destination
    /// port or to an inclusive range of them. A rule matches only its own
    /// address family.
    #[clap(
        long = "network-egress-allow",
        value_name = "CIDR[:tcp[:PORT[-PORT]]|:udp[:PORT[-PORT]]|:icmp]"
    )]
    pub network_egress_allow: Vec<net_backend_resources::egress::EgressRule>,

    /// Deny matching IPv4 or IPv6 destinations before evaluating allow rules.
    #[clap(
        long = "network-egress-deny",
        value_name = "CIDR[:tcp[:PORT[-PORT]]|:udp[:PORT[-PORT]]|:icmp]"
    )]
    pub network_egress_deny: Vec<net_backend_resources::egress::EgressRule>,

    /// Deny or allow bidirectional host-loopback access.
    ///
    /// Explicit `allow` lets the guest reach host loopback services through
    /// its gateway, subject to the egress policy, and publishes every TCP and
    /// UDP port on which the guest listens on host loopback for the host
    /// alone, without a port list: the guest announces its listeners, and
    /// replies to the host pass regardless of the egress policy. With
    /// `--network-ingress allow`, the listeners published to the host's
    /// private networks admit the host instead. Explicit forwards may publish
    /// further ports. Explicit `allow` requires an IPv4 network of /29 or
    /// larger, whose subnet leaves addresses at which host peers reach the
    /// guest. Snapshot capture does not support explicit `allow`, and
    /// a restore supports it only with `--restore-network-policy`.
    #[clap(long, value_enum, value_name = "ACTION")]
    pub host_loopback: Option<MicrovmNetworkActionCli>,

    /// Exact guest-gateway TCP endpoint retained when host loopback is denied.
    #[clap(long, value_name = "IPv4:TCP-PORT")]
    pub network_proxy: Option<net_backend_resources::egress::TcpEndpoint>,

    /// Forward one localhost TCP/UDP port into the guest.
    #[clap(long, value_name = "tcp|udp:HOST-PORT:GUEST-PORT")]
    pub host_loopback_forward: Vec<MicrovmLoopbackForwardCli>,

    /// Select a preconfigured Linux TAP for a microVM NIC.
    ///
    /// This is incompatible with the portable microVM network profile.
    #[clap(long, value_name = "NAME")]
    pub net_tap: Option<String>,

    /// Permit only these IPv4 destinations or CIDRs from the microVM guest.
    #[clap(long, value_name = "IPv4[/PREFIX]", conflicts_with_all = ["block_host", "allow_endpoint"])]
    pub allow_host: Vec<net_backend_resources::egress::Ipv4Cidr>,

    /// Permit IPv4 except for these destinations or CIDRs from the microVM guest.
    #[clap(long, value_name = "IPv4[/PREFIX]", conflicts_with_all = ["allow_host", "allow_endpoint"])]
    pub block_host: Vec<net_backend_resources::egress::Ipv4Cidr>,

    /// Permit only these exact IPv4 TCP destinations from the microVM guest.
    #[clap(long, value_name = "IPv4:TCP-PORT", conflicts_with_all = ["allow_host", "block_host"])]
    pub allow_endpoint: Vec<net_backend_resources::egress::TcpEndpoint>,

    /// attach a host directory to the fixed microVM virtio-fs slot
    ///
    /// The directory uses the `microvm` tag. GUEST_TARGET ends at the first
    /// comma, and the optional mode follows the last comma, so HOST_PATH may
    /// contain commas when the mode is given. An active snapshot requires the
    /// same canonical host path, guest target, and mode. A dormant-slot
    /// snapshot may bind one new attachment on restore; the resumed guest
    /// must mount the `microvm` tag explicitly. To share several host
    /// directories, use `--mount-aggregate` and `--mount-child` instead.
    #[clap(
        long = "mount",
        value_name = "GUEST_TARGET,HOST_PATH[,ro|rw]",
        conflicts_with_all = ["virtio_fs", "virtio_fs_shmem"]
    )]
    pub microvm_mount: Option<MicrovmMountCli>,

    /// attach several host directories or files to the fixed microVM
    /// virtio-fs slot as one aggregate, mounted at GUEST_TARGET
    ///
    /// The aggregate's root is read-only, only the guest's root user may
    /// enter it, and it lists one directory or regular file per
    /// `--mount-child`, which has its own access mode. The guest mounts the
    /// `microvm` tag at GUEST_TARGET with `virtfs_aggregate=1` on its command
    /// line, and is expected to bind-mount each child where it is needed. A
    /// platform snapshot's dormant slot may bind an aggregate on restore,
    /// validated as at a cold boot; the resumed guest keeps its captured
    /// command line, so it must learn of the aggregate from its host and
    /// mount the `microvm` tag explicitly.
    #[clap(
        long = "mount-aggregate",
        value_name = "GUEST_TARGET",
        conflicts_with_all = ["microvm_mount", "virtio_fs", "virtio_fs_shmem"]
    )]
    pub microvm_mount_aggregate: Option<String>,

    /// expose a host directory or, with `file`, a regular host file as a
    /// named child of the `--mount-aggregate` root
    ///
    /// Repeat for each child; the guest lists the children in this order.
    /// NAME is 1 to 64 ASCII letters, digits, `.`, `_`, or `-`. The optional
    /// mode, and the optional `file` flag after it, follow the last commas,
    /// so HOST_PATH may contain commas when the mode is given. Without
    /// `file`, HOST_PATH must be a directory; with it, a regular file, which
    /// the child exposes alone, without anything else of its host directory.
    /// A file child's mode applies to the whole file, which no
    /// `--mount-deny`, `--mount-allow`, or `--mount-write` path may name.
    /// Host paths must not overlap: a file must not lie inside a directory
    /// child. A snapshot that attached an aggregate requires the same
    /// children, in the same order, on restore.
    #[clap(
        long = "mount-child",
        value_name = "NAME,HOST_PATH[,ro|rw][,file]",
        requires = "microvm_mount_aggregate"
    )]
    pub microvm_mount_child: Vec<MicrovmMountChildCli>,

    /// Hide an existing host path inside a microVM filesystem export.
    ///
    /// A relative path is relative to the host directory of `--mount`. With
    /// `--mount-aggregate`, the path must be absolute, and it is hidden in
    /// the `--mount-child` whose host directory contains it.
    #[clap(long = "mount-deny", value_name = "HOST_PATH")]
    pub microvm_mount_deny: Vec<PathBuf>,

    /// Expose an existing host path inside a `--mount-deny` path again
    ///
    /// The path and everything below it become visible in the export whose
    /// host directory contains it, subject to the export's write policy. The
    /// hidden directories on the way to it become traverse-only: the guest
    /// can look them up and list the entries that lead to allowed paths, but
    /// sees nothing else in them and cannot modify them. The nearest
    /// `--mount-deny` or `--mount-allow` path that contains the path must be a
    /// `--mount-deny` path, which may itself lie inside another
    /// `--mount-allow` path. A relative path is relative to the host
    /// directory of `--mount`; with `--mount-aggregate`, the path must be
    /// absolute.
    #[clap(long = "mount-allow", value_name = "HOST_PATH")]
    pub microvm_mount_allow: Vec<PathBuf>,

    /// Limit the guest's writes in a read-write export to an existing host
    /// path
    ///
    /// Repeat to declare more writable files or directories. With any, they
    /// and everything below them are the only parts of the read-write
    /// `--mount` or `--mount-child` whose host directory contains them that
    /// the guest can modify; the rest of it is read-only, and the guest's
    /// modifications there fail with EROFS. The paths must not overlap or be
    /// hidden by `--mount-deny`. A relative path is relative to the host
    /// directory of `--mount`; with `--mount-aggregate`, the path must be
    /// absolute.
    #[clap(long = "mount-write", value_name = "HOST_PATH")]
    pub microvm_mount_write: Vec<PathBuf>,

    /// Select the host identity of the guest's `--mount` operations
    ///
    /// `vmm` (the default) performs every operation as OpenVMM. `caller`
    /// performs each operation as the guest caller's UID and GID, without
    /// supplementary groups or capabilities, and squashes guest UID 0 and
    /// GID 0 to the owner of the export root, which must not be root.
    /// `caller` requires a Linux host. It also requires CAP_SETUID and
    /// CAP_SETGID unless every caller has OpenVMM's own UID and GID and
    /// OpenVMM has no other supplementary groups; an operation that cannot
    /// run as its caller fails with EPERM. The mode applies to every
    /// `--mount-child`, whose host directories and files must then have the
    /// same owner.
    #[clap(long = "mount-owner", value_enum, value_name = "OWNER")]
    pub microvm_mount_owner: Option<MicrovmMountOwnerCli>,

    /// dedicated microVM control console backed by a local serial endpoint
    ///
    /// Accepts listen=\<path\> or none. The boot
    /// virtio-console is required and remains the only kernel console.
    #[clap(long, value_name = "SERIAL")]
    pub microvm_control_console: Option<SerialConfigCli>,

    /// read the control-console capability from a prepared stdin pipe
    #[clap(
        long,
        hide = true,
        requires("microvm_control_console"),
        conflicts_with_all = ["rpc", "ttrpc", "grpc", "relay_console_path", "write_saved_state_proto", "cpu_fingerprint", "paused"]
    )]
    pub microvm_control_auth_stdin: bool,

    /// maximum time for a control-console client to authenticate, counted
    /// while host input is read
    #[clap(
        long = "microvm-control-auth-timeout-ms",
        value_name = "MILLISECONDS",
        default_value_t = 5000,
        hide = true
    )]
    pub microvm_control_auth_timeout_ms: u64,

    /// microVM CPU profile: a pinned profile ID, `auto` (the default) to
    /// select the host's profile, falling back with a warning to a development
    /// profile derived from this host where no pinned profile serves its CPU,
    /// or `host` to derive that development profile; a restore must name the
    /// snapshot's profile
    #[clap(long = "cpu-profile", value_name = "ID", hide = true)]
    pub cpu_profile: Option<String>,

    /// time ABI test hook (repeatable; testing only); ARM cold boot supports
    /// only host-rate-offset-ppm
    #[clap(long = "x-time-abi-test-hook", value_name = "HOOK", hide = true)]
    pub x_time_abi_test_hook: Vec<String>,

    /// build the partition and run the time ABI preflight without running
    /// the guest, print one `NVX-TIME-ABI-VERIFY:` line, and exit with status
    /// 0 or 1 (host qualification)
    #[clap(
        long = "x-time-abi-verify",
        hide = true,
        conflicts_with_all = ["restore_snapshot", "snapshot_destination"]
    )]
    pub x_time_abi_verify: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MicrovmMountCli {
    /// Absolute guest mount target.
    pub guest_target: String,
    /// Live host directory supplied for this run.
    pub host_path: PathBuf,
    /// Snapshot-authoritative access policy.
    pub access: openvmm_defs::microvm::MicrovmFilesystemAccess,
}

impl FromStr for MicrovmMountCli {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        const USAGE: &str = "expected <guest-target>,<host-path>[,ro|rw]";
        // The guest target ends at the first comma. With another comma, the
        // mode follows the last one, so a host path may contain commas when
        // the mode is given.
        let (guest_target, rest) = value.split_once(',').context(USAGE)?;
        let (host_path, mode) = rest.rsplit_once(',').unwrap_or((rest, "ro"));
        anyhow::ensure!(!guest_target.is_empty() && !host_path.is_empty(), USAGE);
        let access = match mode {
            "ro" => openvmm_defs::microvm::MicrovmFilesystemAccess::ReadOnly,
            "rw" => openvmm_defs::microvm::MicrovmFilesystemAccess::ReadWrite,
            mode => anyhow::bail!(
                "invalid microVM mount mode '{mode}'; expected ro or rw (if HOST_PATH \
                 contains commas, end the value with ,ro or ,rw)"
            ),
        };
        openvmm_defs::microvm::MicrovmFilesystemConfig::new(guest_target.to_owned(), access)?;
        Ok(Self {
            guest_target: guest_target.to_owned(),
            host_path: PathBuf::from(host_path),
            access,
        })
    }
}

/// A `--mount-child` argument: one host directory or regular file of the
/// aggregate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MicrovmMountChildCli {
    /// Name of the child under the aggregate's root.
    pub name: String,
    /// Live host directory or regular file supplied for this run.
    pub host_path: PathBuf,
    /// Snapshot-authoritative access policy.
    pub access: openvmm_defs::microvm::MicrovmFilesystemAccess,
    /// What `host_path` must be: a directory, or with the `file` flag a
    /// regular file.
    pub kind: openvmm_defs::microvm::MicrovmFilesystemChildKind,
}

impl FromStr for MicrovmMountChildCli {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        const USAGE: &str = "expected <name>,<host-path>[,ro|rw][,file]";
        let (name, rest) = value.split_once(',').context(USAGE)?;
        // The `file` flag ends the value, and the mode follows the last comma
        // before it, so a host path may contain commas.
        let (rest, kind) = match rest.rsplit_once(',') {
            Some((rest, "file")) => (
                rest,
                openvmm_defs::microvm::MicrovmFilesystemChildKind::File,
            ),
            _ => (
                rest,
                openvmm_defs::microvm::MicrovmFilesystemChildKind::Directory,
            ),
        };
        let (host_path, access) = match rest.rsplit_once(',') {
            Some((host_path, "ro")) => (
                host_path,
                openvmm_defs::microvm::MicrovmFilesystemAccess::ReadOnly,
            ),
            Some((host_path, "rw")) => (
                host_path,
                openvmm_defs::microvm::MicrovmFilesystemAccess::ReadWrite,
            ),
            _ => (
                rest,
                openvmm_defs::microvm::MicrovmFilesystemAccess::ReadOnly,
            ),
        };
        anyhow::ensure!(!host_path.is_empty(), USAGE);
        openvmm_defs::microvm::MicrovmFilesystemChildConfig::new(name.to_owned(), access)?;
        Ok(Self {
            name: name.to_owned(),
            host_path: PathBuf::from(host_path),
            access,
            kind,
        })
    }
}

/// A fixed-role microVM sandbox block-device CLI argument.
#[derive(Clone)]
pub struct MicrovmSandboxBlockCli {
    /// The stable guest-visible role.
    pub role: MicrovmSandboxBlockRole,
    /// The generic disk backend and access mode.
    pub disk: DiskCli,
}

impl FromStr for MicrovmSandboxBlockCli {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> anyhow::Result<Self> {
        let (role, disk) = value
            .split_once(':')
            .context("expected ROLE:DISK for --microvm-sandbox-block")?;
        let role = match role {
            "distro" => MicrovmSandboxBlockRole::Distro,
            "scratch" => MicrovmSandboxBlockRole::Scratch,
            _ => anyhow::bail!(
                "unknown microVM sandbox block role '{role}'; expected distro or scratch"
            ),
        };
        Ok(Self {
            role,
            disk: disk.parse()?,
        })
    }
}

/// Parses a bare `<IPv4>/<prefix>` `--net` endpoint into the microVM network
/// configuration.
pub(super) fn parse_endpoint(network: &str) -> Result<EndpointConfigCli, String> {
    network
        .parse()
        .map(EndpointConfigCli::Microvm)
        .map_err(|error| format!("invalid microVM network: {error}"))
}

/// Whether a Linux direct boot file is its default, which the environment can
/// set, rather than a file from the command line.
fn is_default_boot_file(file: &super::OptionalPathBuf, env: &str) -> bool {
    file.0 == super::OptionalPathBuf::from(super::default_value_from_arch_env(env).as_os_str()).0
}

/// Longest IPv4 prefix of a microVM network that explicit `--host-loopback
/// allow` accepts. Consomme presents host peers to the guest at addresses of
/// the guest's subnet, allocated downward from its last usable address, which
/// a /30, holding only the gateway and the guest, cannot spare.
const MICROVM_HOST_LOOPBACK_MAX_PREFIX_LENGTH: u8 = 29;

impl Options {
    /// Rejects unsupported microVM combinations before opening host resources.
    pub(crate) fn validate_microvm_host_loopback(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.machine != MachineProfileCli::Microvm
                || self.microvm.host_loopback != Some(MicrovmNetworkActionCli::Allow)
                || self.microvm_admits_live_network_attachments(),
            "microVM snapshots do not support --host-loopback allow, whose published guest listeners are live host attachments, except at a restore with --restore-network-policy"
        );
        Ok(())
    }

    /// Returns whether this launch may create live network attachments: the
    /// guest listeners that ingress and explicit host-loopback access publish,
    /// and host-loopback forwards. A snapshot cannot capture them, so a launch
    /// may create them unless it captures one, and a restore only when it
    /// installs a new policy with `--restore-network-policy`.
    fn microvm_admits_live_network_attachments(&self) -> bool {
        self.microvm.snapshot_destination.is_none()
            && (self.restore_snapshot.is_none() || self.microvm.restore_network_policy)
    }

    pub(crate) fn validate_microvm_options(&self) -> anyhow::Result<()> {
        self.validate_microvm_host_loopback()?;
        if self.machine != MachineProfileCli::Microvm {
            anyhow::ensure!(
                self.microvm.net_tap.is_none()
                    && self.microvm.network_profile.is_none()
                    && self.microvm.network_egress.is_none()
                    && self.microvm.network_ingress.is_none()
                    && self.microvm.network_egress_allow.is_empty()
                    && self.microvm.network_egress_deny.is_empty()
                    && self.microvm.host_loopback.is_none()
                    && self.microvm.network_proxy.is_none()
                    && self.microvm.host_loopback_forward.is_empty()
                    && self.microvm.allow_host.is_empty()
                    && self.microvm.block_host.is_empty()
                    && self.microvm.allow_endpoint.is_empty()
                    && self.microvm.microvm_mount.is_none()
                    && self.microvm.microvm_mount_aggregate.is_none()
                    && self.microvm.microvm_mount_child.is_empty()
                    && self.microvm.microvm_mount_deny.is_empty()
                    && self.microvm.microvm_mount_allow.is_empty()
                    && self.microvm.microvm_mount_write.is_empty()
                    && self.microvm.microvm_mount_owner.is_none()
                    && self.microvm.microvm_sandbox_block.is_empty()
                    && self.microvm.microvm_workload_identity.is_none()
                    && self.microvm.microvm_lifecycle.is_none()
                    && self.microvm.microvm_report.is_none()
                    && self.microvm.restore_processors.is_none()
                    && self.microvm.restore_memory.is_none()
                    && !self.microvm.restore_absent_scratch
                    && !self.microvm.restore_network_policy
                    && self.microvm.restore_activation_record.is_none()
                    && self.microvm.restore_generation_id.is_none()
                    && self.microvm.memory_capacity.is_none()
                    && self.microvm.snapshot_generation_id.is_none()
                    && self.microvm.snapshot_scratch_restore_mode.is_none()
                    && self.microvm.microvm_control_console.is_none()
                    && !self.microvm.microvm_control_auth_stdin,
                "--network-profile, --net-tap, --mount, --mount-aggregate, --microvm-sandbox-block, --microvm-workload-identity, --microvm-lifecycle, --microvm-control-console, --microvm-control-auth-stdin, --restore-processors, --restore-memory, --restore-absent-scratch, --restore-network-policy, --restore-activation-record, --restore-generation-id, --memory-capacity, snapshot block policy, and microVM network policy require a microVM machine"
            );
            return Ok(());
        }

        #[cfg(guest_arch = "aarch64")]
        {
            anyhow::ensure!(
                matches!(self.gic_msi, super::GicMsiCli::Auto),
                "ARM microVM does not support explicit --gic-msi its or v2m"
            );
            anyhow::ensure!(
                self.microvm.snapshot_destination.is_none() && self.restore_snapshot.is_none(),
                "ARM microVM supports cold boot only; snapshot capture and restore are unavailable"
            );
            anyhow::ensure!(
                self.memory_size() <= 63 * 1024 * 1024 * 1024,
                "ARM microVM requires at most 63 GiB logical RAM"
            );
            anyhow::ensure!(
                self.microvm.x_time_abi_test_hook.iter().all(|hook| {
                    hook.split_once('=')
                        .is_some_and(|(name, _)| name == "host-rate-offset-ppm")
                }),
                "ARM microVM supports only the host-rate-offset-ppm time ABI test hook"
            );
            virt::time_abi::TimeAbiTestHooks::parse(&self.microvm.x_time_abi_test_hook)?;
        }
        let ramfs_overlay =
            openvmm_defs::microvm::ramfs_overlay_requested(&self.cmdline.join(" "))?;
        if ramfs_overlay {
            anyhow::ensure!(
                self.microvm.snapshot_destination.is_none() && self.restore_snapshot.is_none(),
                "microVM RAM-backed overlay does not support snapshot or restore"
            );
        }
        anyhow::ensure!(
            openvmm_defs::microvm::microvm_processor_count_supported(self.processors),
            "microVM does not support {} vCPUs",
            self.processors
        );
        anyhow::ensure!(
            self.numa.is_none() && self.numa_distance.is_none(),
            "microVM does not support custom NUMA topology"
        );
        anyhow::ensure!(
            self.vps_per_socket.is_none() && self.smt == SmtConfigCli::Auto,
            "microVM owns CPU topology and APIC configuration"
        );
        #[cfg(guest_arch = "x86_64")]
        anyhow::ensure!(
            self.apic_id_offset == 0 && matches!(self.x2apic, X2ApicConfig::Auto),
            "microVM owns CPU topology and APIC configuration"
        );
        // A standard restore takes its kernel and initrd from the command
        // line, so they cannot conflict with --restore-snapshot in clap.
        anyhow::ensure!(
            self.restore_snapshot.is_none()
                || (is_default_boot_file(&self.kernel, "OPENVMM_LINUX_DIRECT_KERNEL")
                    && is_default_boot_file(&self.initrd, "OPENVMM_LINUX_DIRECT_INITRD")),
            "microVM restore boots the snapshot's kernel and initrd; do not pass --kernel or --initrd"
        );
        if self.microvm.snapshot_destination.is_some() {
            anyhow::ensure!(
                !self.private_memory(),
                "microVM snapshot capture requires shared file-backed RAM"
            );
            anyhow::ensure!(
                !self.memory.hugepages,
                "microVM snapshot capture does not support explicit hugepage backing"
            );
            anyhow::ensure!(
                self.microvm.snapshot_tier.is_some()
                    != self.microvm.microvm_sandbox_block.is_empty(),
                "--snapshot-tier is required exactly for microVM snapshot capture with sandbox blocks"
            );
            anyhow::ensure!(
                !self.microvm.microvm_sandbox_block.is_empty()
                    || self.microvm.snapshot_generation_id.is_none(),
                "--snapshot-generation-id requires microVM sandbox blocks"
            );
            if let Some(tier) = self.microvm.snapshot_tier
                && tier.binds_blocks()
            {
                anyhow::ensure!(
                    self.microvm.snapshot_generation_id.is_some(),
                    "--snapshot-tier {} binds the sandbox blocks and requires --snapshot-generation-id",
                    tier.manifest_name()
                );
            }
            if let Some(mode) = self.microvm.snapshot_scratch_restore_mode {
                let tier = self
                    .microvm
                    .snapshot_tier
                    .context("--snapshot-scratch-restore-mode requires --snapshot-tier")?;
                #[cfg(not(target_os = "linux"))]
                anyhow::ensure!(
                    mode != SnapshotScratchRestoreModeCli::CopyOnWrite,
                    "--snapshot-scratch-restore-mode copy-on-write is unsupported on this platform"
                );
                anyhow::ensure!(
                    tier.requires_paired_scratch(),
                    "--snapshot-scratch-restore-mode requires a paired-scratch snapshot tier"
                );
                anyhow::ensure!(
                    match mode {
                        SnapshotScratchRestoreModeCli::PrivateCopy => true,
                        SnapshotScratchRestoreModeCli::CopyOnWrite => {
                            tier == SnapshotTierCli::WorkloadStart
                        }
                        SnapshotScratchRestoreModeCli::DirectClaimed => {
                            tier == SnapshotTierCli::InstanceCheckpoint
                        }
                    },
                    "copy-on-write scratch requires workload-start clone semantics, and direct-claimed scratch requires instance-checkpoint resume semantics"
                );
            }
            if let Some(memory_capacity) = self.microvm.memory_capacity {
                anyhow::ensure!(
                    memory_capacity.0 >= self.memory_size(),
                    "--memory-capacity must be at least the base --memory size"
                );
                anyhow::ensure!(
                    self.memory_size().is_multiple_of(
                        openvmm_helpers::snapshot::microvm::MICROVM_MEMORY_BLOCK_SIZE_BYTES
                    ) && memory_capacity.0.is_multiple_of(
                        openvmm_helpers::snapshot::microvm::MICROVM_MEMORY_BLOCK_SIZE_BYTES
                    ),
                    "--memory and --memory-capacity must be aligned to the 128-MiB microVM memory block size"
                );
            }
        }
        // Clap's `requires` does not hold when an option that conflicts with
        // --restore-snapshot, such as --snapshot-destination, is present, so a
        // cold boot would otherwise ignore these declarations.
        anyhow::ensure!(
            self.restore_snapshot.is_some() || !self.microvm.restore_absent_scratch,
            "--restore-absent-scratch requires --restore-snapshot"
        );
        anyhow::ensure!(
            self.restore_snapshot.is_some() || !self.microvm.restore_network_policy,
            "--restore-network-policy requires --restore-snapshot"
        );
        anyhow::ensure!(
            self.restore_snapshot.is_some() || self.microvm.restore_activation_record.is_none(),
            "--restore-activation-record requires --restore-snapshot"
        );
        anyhow::ensure!(
            self.restore_snapshot.is_some() || self.microvm.restore_generation_id.is_none(),
            "--restore-generation-id requires --restore-snapshot"
        );
        if self.restore_snapshot.is_some() {
            anyhow::ensure!(
                self.microvm.microvm_workload_identity.is_none(),
                "--microvm-workload-identity is fixed by the captured microVM command line"
            );
            anyhow::ensure!(
                self.microvm.microvm_lifecycle.is_none(),
                "--microvm-lifecycle is fixed by the captured microVM command line"
            );
            anyhow::ensure!(
                self.net.is_empty(),
                "microVM restore takes network addressing from saved state; do not pass --net"
            );
            anyhow::ensure!(
                self.microvm.restore_gate_timeout_ms != 0,
                "microVM post-restore gate timeout must be nonzero"
            );
            if let Some(restore_processors) = self.microvm.restore_processors {
                anyhow::ensure!(
                    openvmm_defs::microvm::microvm_processor_count_supported(restore_processors,),
                    "microVM does not support a restore-online count of {restore_processors}"
                );
            }
        }
        anyhow::ensure!(
            self.uefi.is_none() && !self.pcat && self.igvm.is_none() && !self.device_tree,
            "microVM requires Linux direct boot"
        );
        anyhow::ensure!(
            self.deprecated_uefi_firmware.is_none()
                && !self.deprecated_uefi_debug
                && !self.deprecated_uefi_enable_memory_protections
                && !self.deprecated_uefi_force_dma_bounce
                && !self.deprecated_uefi_force_firmware_version
                && !self.deprecated_disable_frontpage
                && self.pcat_firmware.is_none()
                && self.pcat_boot_order.is_none()
                && self.vga_firmware.is_none()
                && !self.secure_boot
                && self.secure_boot_template.is_none()
                && self.custom_uefi_json.is_none()
                && self.deprecated_uefi_console_mode.is_none()
                && self.deprecated_efi_diagnostics_log_level.is_none()
                && !self.deprecated_default_boot_always_attempt,
            "microVM does not support firmware options"
        );
        anyhow::ensure!(
            !self.hv
                && !self.vtl2
                && self.isolation.is_none()
                && !self.nested_virt
                && !self.get
                && !self.vmbus_redirect
                && self.vmbus_vsock_path.is_none()
                && self.vmbus_vtl2_vsock_path.is_none()
                && self.openhcl_dump_path.is_none()
                && self.gdb.is_none(),
            "microVM does not support Hyper-V, VTL2, isolation, nested virtualization, GET, or VMBus"
        );
        if let Some(hypervisor) = self.hypervisor.as_deref() {
            let name = hypervisor.split(':').next().unwrap_or(hypervisor);
            anyhow::ensure!(
                (cfg!(target_os = "linux") && matches!(name, "kvm" | "mshv"))
                    || (cfg!(windows) && name == "whp"),
                "microVM requires KVM or MSHV on Linux, or WHP on Windows"
            );
        }

        anyhow::ensure!(
            self.com1.is_none()
                && self.com2.is_none()
                && self.com3.is_none()
                && self.com4.is_none()
                && self.vmbus_com1_serial.is_none()
                && self.vmbus_com2_serial.is_none()
                && self.debugcon.is_none()
                && !self.serial_tx_only,
            "microVM exposes only portb and virtio-console serial devices"
        );
        anyhow::ensure!(
            self.virtio_console_pcie_port.is_none(),
            "microVM requires virtio-console on its fixed MMIO transport"
        );
        if let Some(console) = &self.virtio_console {
            anyhow::ensure!(
                !matches!(
                    console,
                    SerialConfigCli::Tcp(_) | SerialConfigCli::ConnectTcp(_)
                ),
                "{}",
                crate::microvm::MICROVM_CONSOLE_TCP_REFUSED
            );
            anyhow::ensure!(
                matches!(
                    console,
                    SerialConfigCli::Pipe(_)
                        | SerialConfigCli::ConnectPipe(_)
                        | SerialConfigCli::Console
                        | SerialConfigCli::None
                ),
                "microVM virtio-console requires listen=PATH, connect=PATH, console, or none"
            );
        }
        anyhow::ensure!(
            self.virtio_console.is_some() || self.virtio_console_pcie_port.is_none(),
            "--virtio-console-pcie-port requires --virtio-console"
        );
        self.validate_control_stdin_console(self.virtio_console.as_ref())?;
        if let Some(control_console) = &self.microvm.microvm_control_console {
            anyhow::ensure!(
                self.virtio_console.is_some() || self.restore_snapshot.is_some(),
                "--microvm-control-console requires --virtio-console for a fresh boot"
            );
            anyhow::ensure!(
                matches!(
                    control_console,
                    SerialConfigCli::Pipe(_) | SerialConfigCli::None
                ),
                "microVM control console requires listen=... or none"
            );
            anyhow::ensure!(
                (1..=60_000).contains(&self.microvm.microvm_control_auth_timeout_ms),
                "--microvm-control-auth-timeout-ms must be between 1 and 60000"
            );
            if matches!(control_console, SerialConfigCli::None) {
                anyhow::ensure!(
                    !self.microvm.microvm_control_auth_stdin,
                    "--microvm-control-auth-stdin is not used with a disconnected control console"
                );
            } else {
                anyhow::ensure!(
                    cfg!(any(target_os = "linux", windows)),
                    "live microVM control consoles require Linux Unix sockets or Windows named pipes"
                );
                anyhow::ensure!(
                    self.microvm.microvm_control_auth_stdin,
                    "live microVM control console requires --microvm-control-auth-stdin"
                );
            }
        } else {
            anyhow::ensure!(
                !self.microvm.microvm_control_auth_stdin,
                "--microvm-control-auth-stdin requires --microvm-control-console"
            );
        }
        if self.microvm.microvm_lifecycle == Some(MicrovmLifecycleCli::Managed) {
            anyhow::ensure!(
                self.microvm.microvm_workload_identity.is_some(),
                "--microvm-lifecycle managed requires --microvm-workload-identity"
            );
            anyhow::ensure!(
                self.microvm
                    .microvm_control_console
                    .as_ref()
                    .is_some_and(|console| !matches!(console, SerialConfigCli::None)),
                "--microvm-lifecycle managed requires a live --microvm-control-console"
            );
            anyhow::ensure!(
                self.microvm.microvm_control_auth_stdin,
                "--microvm-lifecycle managed requires --microvm-control-auth-stdin"
            );
        }
        anyhow::ensure!(
            self.disk.is_empty()
                && self.nvme.is_empty()
                && self.nvme_pci.is_empty()
                && self.vmbus_scsi.is_empty()
                && self.openhcl_controller.is_empty()
                && self.ide.is_empty()
                && self.floppy.is_empty(),
            "microVM supports only its fixed MMIO storage devices"
        );
        anyhow::ensure!(
            self.virtio_blk.is_empty(),
            "microVM requires --microvm-sandbox-block instead of --virtio-blk"
        );
        let blk_options = virtio_resources::blk::VirtioBlkOptions::default();
        anyhow::ensure!(
            self.virtio_blk_queues == blk_options.queue_count
                && self.virtio_blk_io_depth == blk_options.io_depth,
            "microVM sandbox blocks have a fixed queue shape, which --virtio-blk-queues and --virtio-blk-io-depth cannot change"
        );
        anyhow::ensure!(
            self.microvm.microvm_sandbox_block.len() <= 2,
            "microVM permits at most one read-only distro layer and one writable scratch device"
        );
        let has_filesystem =
            self.microvm.microvm_mount.is_some() || self.microvm.microvm_mount_aggregate.is_some();
        anyhow::ensure!(
            has_filesystem
                || (self.microvm.microvm_mount_deny.is_empty()
                    && self.microvm.microvm_mount_allow.is_empty()
                    && self.microvm.microvm_mount_write.is_empty()
                    && self.microvm.microvm_mount_owner.is_none()),
            "--mount-deny, --mount-allow, --mount-write, and --mount-owner require --mount or --mount-aggregate"
        );
        // An aggregate's children each have these bounds, which their policy
        // validation enforces.
        if self.microvm.microvm_mount_aggregate.is_none() {
            anyhow::ensure!(
                self.microvm.microvm_mount_deny.len() <= 128,
                "microVM filesystem permits at most 128 denied paths"
            );
            anyhow::ensure!(
                self.microvm.microvm_mount_allow.len() <= 128,
                "microVM filesystem permits at most 128 allowed paths"
            );
            anyhow::ensure!(
                self.microvm.microvm_mount_write.len() <= 128,
                "microVM filesystem permits at most 128 writable paths"
            );
        }
        if let Some(mount) = &self.microvm.microvm_mount {
            openvmm_defs::microvm::MicrovmFilesystemConfig::new(
                mount.guest_target.clone(),
                mount.access,
            )
            .context("invalid --mount option")?;
        }
        if let Some(target) = &self.microvm.microvm_mount_aggregate {
            openvmm_defs::microvm::MicrovmFilesystemConfig::new_aggregate(
                target.clone(),
                self.microvm
                    .microvm_mount_child
                    .iter()
                    .map(|child| {
                        openvmm_defs::microvm::MicrovmFilesystemChildConfig::new(
                            child.name.clone(),
                            child.access,
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            )
            .context("invalid --mount-aggregate or --mount-child options")?;
        }
        anyhow::ensure!(
            cfg!(target_os = "linux")
                || self.microvm.microvm_mount_owner != Some(MicrovmMountOwnerCli::Caller),
            "--mount-owner caller requires a Linux host"
        );
        for (index, block) in self.microvm.microvm_sandbox_block.iter().enumerate() {
            anyhow::ensure!(
                block.disk.read_only == block.role.is_read_only(),
                "microVM sandbox block role {:?} must be {}",
                block.role,
                if block.role.is_read_only() {
                    "read-only"
                } else {
                    "writable"
                }
            );
            if let Some(previous) = index
                .checked_sub(1)
                .and_then(|index| self.microvm.microvm_sandbox_block.get(index))
            {
                anyhow::ensure!(
                    previous.role < block.role,
                    "microVM sandbox block roles must be unique and in fixed order"
                );
            }
        }
        if ramfs_overlay {
            anyhow::ensure!(
                self.microvm.microvm_sandbox_block.len() == 1
                    && self.microvm.microvm_sandbox_block[0].role
                        == MicrovmSandboxBlockRole::Distro
                    && self.microvm.microvm_sandbox_block[0].disk.read_only,
                "microVM RAM-backed overlay requires exactly one read-only distro block"
            );
        } else if !self.microvm.microvm_sandbox_block.is_empty() && self.restore_snapshot.is_none()
        {
            anyhow::ensure!(
                self.microvm
                    .microvm_sandbox_block
                    .last()
                    .is_some_and(|block| block.role == MicrovmSandboxBlockRole::Scratch),
                "microVM sandbox block topology requires a writable scratch device"
            );
        }
        anyhow::ensure!(
            self.virtio_9p.is_empty()
                && self.virtio_fs.is_empty()
                && self.virtio_fs_shmem.is_empty()
                && self.virtio_pmem.is_none()
                && !self.virtio_rng
                && self.virtio_vsock_path.is_none()
                && self.virtio_net.is_empty(),
            "microVM does not expose additional virtio devices"
        );
        #[cfg(target_os = "linux")]
        anyhow::ensure!(
            self.vhost_user.is_empty(),
            "microVM does not support vhost-user devices"
        );
        #[cfg(target_os = "linux")]
        anyhow::ensure!(
            self.virtio_vsock_vhost_cid.is_none(),
            "microVM does not support vhost-vsock"
        );
        anyhow::ensure!(
            !self.nic
                && self.mana.is_empty()
                && !self.gfx
                && !self.vtl2_gfx
                && !self.vnc.vnc
                && self.tpm.is_none()
                && !self.guest_watchdog
                && self.imc.is_none()
                && !self.battery
                && self.vmgs.is_none(),
            "microVM does not expose legacy NIC, MANA, graphics, TPM, watchdog, IMC, battery, or VMGS devices"
        );
        anyhow::ensure!(
            self.net.len() <= 1,
            "microVM permits at most one virtio-net device"
        );
        anyhow::ensure!(
            self.net.is_empty()
                || self.microvm.network_profile == Some(MicrovmNetworkProfileCli::Portable),
            "microVM --net requires --network-profile portable"
        );
        anyhow::ensure!(
            self.microvm.network_profile.is_none()
                || !self.net.is_empty()
                || self.restore_snapshot.is_some(),
            "--network-profile portable requires --net or --restore-snapshot"
        );
        anyhow::ensure!(
            self.net.iter().all(|network| {
                matches!(network.endpoint, EndpointConfigCli::Microvm(_))
                    && network.vtl == DeviceVtl::Vtl0
                    && network.max_queues.is_none()
                    && !network.underhill
                    && network.pcie_port.is_none()
            }),
            "microVM --net requires a bare IPv4/prefix and does not permit queue, VTL, Underhill, or PCIe modifiers"
        );
        if let [network] = self.net.as_slice()
            && let EndpointConfigCli::Microvm(config) = &network.endpoint
        {
            self.microvm_egress_policy(config)?;
        }
        anyhow::ensure!(
            self.microvm.net_tap.is_none(),
            "--net-tap is incompatible with the portable microVM network profile"
        );
        anyhow::ensure!(
            self.microvm.network_ingress != Some(MicrovmNetworkActionCli::Allow)
                || self.microvm_admits_live_network_attachments(),
            "microVM snapshots do not support --network-ingress allow, whose published guest listeners are live host attachments, except at a restore with --restore-network-policy"
        );
        anyhow::ensure!(
            self.microvm.network_egress_allow.len() <= 256
                && self.microvm.network_egress_deny.len() <= 256,
            "microVM egress policy permits at most 256 allow rules and 256 deny rules"
        );
        anyhow::ensure!(
            self.microvm.host_loopback_forward.len() <= 64,
            "microVM host loopback permits at most 64 explicit port forwards"
        );
        if !self.microvm.host_loopback_forward.is_empty() {
            anyhow::ensure!(
                self.microvm.host_loopback == Some(MicrovmNetworkActionCli::Allow),
                "--host-loopback-forward requires explicit --host-loopback allow"
            );
            anyhow::ensure!(
                self.microvm_admits_live_network_attachments(),
                "microVM snapshots do not support live host-loopback port forwards, except at a restore with --restore-network-policy"
            );
            let mut forwards = self.microvm.host_loopback_forward.clone();
            forwards.sort_unstable();
            forwards.dedup();
            anyhow::ensure!(
                forwards.len() == self.microvm.host_loopback_forward.len(),
                "microVM host-loopback port forwards must be unique"
            );
            anyhow::ensure!(
                forwards.windows(2).all(|pair| {
                    pair[0].protocol != pair[1].protocol || pair[0].host_port != pair[1].host_port
                }),
                "microVM host-loopback forwards cannot bind one protocol and host port more than once"
            );
        }
        anyhow::ensure!(
            self.microvm.network_egress_allow.is_empty()
                && self.microvm.network_egress_deny.is_empty()
                || self.microvm.network_egress.is_some(),
            "--network-egress is required with --network-egress-allow or --network-egress-deny"
        );
        anyhow::ensure!(
            (self.microvm.network_egress_allow.is_empty()
                && self.microvm.network_egress_deny.is_empty())
                || (self.microvm.allow_host.is_empty()
                    && self.microvm.block_host.is_empty()
                    && self.microvm.allow_endpoint.is_empty()),
            "L3/L4 egress rules cannot be combined with legacy --allow-host, --block-host, or --allow-endpoint policy"
        );
        anyhow::ensure!(
            !matches!(
                self.microvm.network_egress,
                Some(MicrovmNetworkActionCli::Allow)
            ) || (self.microvm.allow_host.is_empty() && self.microvm.allow_endpoint.is_empty()),
            "--network-egress allow conflicts with default-deny egress allow rules"
        );
        anyhow::ensure!(
            self.microvm.network_egress != Some(MicrovmNetworkActionCli::Deny)
                || self.microvm.block_host.is_empty(),
            "--network-egress deny conflicts with default-allow egress block rules"
        );
        anyhow::ensure!(
            (self.microvm.allow_host.is_empty()
                && self.microvm.block_host.is_empty()
                && self.microvm.allow_endpoint.is_empty()
                && self.microvm.network_egress_allow.is_empty()
                && self.microvm.network_egress_deny.is_empty()
                && self.microvm.host_loopback.is_none()
                && self.microvm.network_proxy.is_none()
                && self.microvm.host_loopback_forward.is_empty()
                && self.microvm.network_egress.is_none()
                && self.microvm.network_ingress.is_none())
                || !self.net.is_empty()
                || self.restore_snapshot.is_some(),
            "microVM network policy requires --net or a networked snapshot restore"
        );
        anyhow::ensure!(
            self.cxl_test.is_empty()
                && self.pcie_root_complex.is_empty()
                && self.pcie_root_port.is_empty()
                && self.pcie_switch.is_empty()
                && self.pcie_generic_initiator.is_empty()
                && self.pcie_remote.is_empty(),
            "microVM does not support PCIe or IOMMU devices"
        );
        #[cfg(guest_arch = "x86_64")]
        anyhow::ensure!(
            self.amd_iommu.is_empty() && self.intel_vtd.is_empty(),
            "microVM does not support PCIe or IOMMU devices"
        );
        #[cfg(windows)]
        anyhow::ensure!(
            self.device.is_empty() && self.kernel_vmnic.is_empty(),
            "microVM does not support assigned devices or kernel VM NICs"
        );
        #[cfg(target_os = "linux")]
        anyhow::ensure!(
            self.vfio.is_empty() && self.iommu.is_empty(),
            "microVM does not support VFIO or IOMMU devices"
        );

        Ok(())
    }

    pub(crate) fn validate_control_stdin_console(
        &self,
        boot_console: Option<&SerialConfigCli>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.microvm.microvm_control_auth_stdin
                || !matches!(boot_console, Some(SerialConfigCli::Console)),
            "--microvm-control-auth-stdin reserves stdin; use a socket or none for the boot console"
        );
        Ok(())
    }

    /// Binds the network policy of these options to `network`: the identity
    /// that `--net` names, or at a restore the one that the snapshot recorded.
    ///
    /// Refuses explicit `--host-loopback allow` on a network whose prefix is
    /// longer than [`MICROVM_HOST_LOOPBACK_MAX_PREFIX_LENGTH`], which leaves no
    /// address at which Consomme can present host peers to the guest.
    pub(crate) fn microvm_egress_policy(
        &self,
        network: &openvmm_defs::microvm::MicrovmNetworkConfig,
    ) -> anyhow::Result<net_backend_resources::egress::EgressPolicy> {
        use net_backend_resources::egress::EgressPolicyMode;

        let mode = if !self.microvm.network_egress_allow.is_empty()
            || !self.microvm.network_egress_deny.is_empty()
        {
            EgressPolicyMode::Rules {
                default_action: self
                    .microvm
                    .network_egress
                    .unwrap_or(MicrovmNetworkActionCli::Allow)
                    .into(),
                allow: self.microvm.network_egress_allow.clone(),
                deny: self.microvm.network_egress_deny.clone(),
            }
        } else if !self.microvm.allow_host.is_empty() {
            EgressPolicyMode::AllowList(self.microvm.allow_host.clone())
        } else if !self.microvm.block_host.is_empty() {
            EgressPolicyMode::BlockList(self.microvm.block_host.clone())
        } else if !self.microvm.allow_endpoint.is_empty() {
            EgressPolicyMode::TcpEndpoints(self.microvm.allow_endpoint.clone())
        } else if self.microvm.network_egress == Some(MicrovmNetworkActionCli::Deny) {
            EgressPolicyMode::DenyAll
        } else {
            EgressPolicyMode::AllowAll
        };
        let policy = network.bind_egress_policy(mode).and_then(|policy| {
            Ok(policy
                .with_host_loopback(
                    self.microvm
                        .host_loopback
                        .unwrap_or(MicrovmNetworkActionCli::Allow)
                        .into(),
                    self.microvm.network_proxy,
                )?
                .with_ingress(
                    self.microvm
                        .network_ingress
                        .unwrap_or(MicrovmNetworkActionCli::Deny)
                        .into(),
                )
                .with_host_loopback_ingress(
                    self.microvm
                        .host_loopback
                        .unwrap_or(MicrovmNetworkActionCli::Deny)
                        .into(),
                ))
        })?;
        // Binding the policy has checked the prefix, so a longer one is a /30.
        anyhow::ensure!(
            self.microvm.host_loopback != Some(MicrovmNetworkActionCli::Allow)
                || network.prefix_length <= MICROVM_HOST_LOOPBACK_MAX_PREFIX_LENGTH,
            "--host-loopback allow requires an IPv4 network of /{MICROVM_HOST_LOOPBACK_MAX_PREFIX_LENGTH} or larger: a /{} holds only the gateway and the guest, and leaves no address at which to present host peers to the guest",
            network.prefix_length
        );
        Ok(policy)
    }

    /// Returns the publication of the guest's listeners to the host's private
    /// networks that `--network-ingress allow` requests, which admits the
    /// host itself only with explicit `--host-loopback allow`.
    pub(crate) fn microvm_private_network_ingress(
        &self,
    ) -> Option<net_backend_resources::consomme::PrivateNetworkIngress> {
        (self.microvm.network_ingress == Some(MicrovmNetworkActionCli::Allow)).then_some(
            net_backend_resources::consomme::PrivateNetworkIngress {
                admit_host: self.microvm.host_loopback == Some(MicrovmNetworkActionCli::Allow),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use openvmm_defs::microvm::MICROVM_BASE_COMMAND_LINE;
    use openvmm_defs::microvm::MICROVM_COMMAND_LINE_MAX_SIZE;
    use openvmm_defs::microvm::MICROVM_CONSOLE_COMMAND_LINE;
    use openvmm_defs::microvm::append_microvm_virtio_discovery;
    use openvmm_defs::microvm::build_microvm_command_line;
    use openvmm_defs::microvm::build_microvm_control_command_line;
    use openvmm_defs::microvm::check_microvm_command_line;
    use test_with_tracing::test;

    #[test]
    fn test_machine_profile_option_parsed() {
        let opt = Options::try_parse_from(["openvmm"]).unwrap();
        assert_eq!(opt.machine, MachineProfileCli::Standard);
        assert_eq!(MachineProfile::from(opt.machine), MachineProfile::Standard);

        let opt = Options::try_parse_from(["openvmm", "--machine", "microvm"]).unwrap();
        assert_eq!(opt.machine, MachineProfileCli::Microvm);
        assert_eq!(MachineProfile::from(opt.machine), MachineProfile::Microvm);

        assert!(Options::try_parse_from(["openvmm", "--machine", "nvx"]).is_err());
        assert!(Options::try_parse_from(["openvmm", "--machine", "unknown"]).is_err());
    }

    #[cfg(guest_arch = "aarch64")]
    #[test]
    fn test_microvm_arm_rejects_explicit_gic_msi_before_topology_replacement() {
        for msi in ["auto", "its", "v2m"] {
            let standard = Options::try_parse_from(["openvmm", "--gic-msi", msi]).unwrap();
            standard.validate_microvm_options().unwrap();
            let microvm =
                Options::try_parse_from(["openvmm", "--machine", "microvm", "--gic-msi", msi])
                    .unwrap();
            let result = microvm.validate_microvm_options();
            if msi == "auto" {
                result.unwrap();
            } else {
                assert!(result.unwrap_err().to_string().contains("--gic-msi"));
            }
        }
        Options::try_parse_from(["openvmm", "--machine", "microvm"])
            .unwrap()
            .validate_microvm_options()
            .unwrap();
    }

    #[cfg(guest_arch = "aarch64")]
    #[test]
    fn test_microvm_arm_cold_boot_admission_is_not_an_x86_or_snapshot_bypass() {
        for profile in ["auto", "host"] {
            for count in ["1", "2", "4", "8"] {
                let options = Options::try_parse_from([
                    "openvmm",
                    "--machine",
                    "microvm",
                    "--cpu-profile",
                    profile,
                    "--processors",
                    count,
                ])
                .unwrap();
                options.validate_microvm_options().unwrap();
            }
        }
        for extra in [
            vec!["--processors", "3"],
            vec!["--memory", "64G"],
            vec!["--uefi"],
            vec!["--device-tree"],
        ] {
            let mut args = vec!["openvmm", "--machine", "microvm"];
            args.extend(extra);
            let options = Options::try_parse_from(args).unwrap();
            assert!(options.validate_microvm_options().is_err());
        }
        Options::try_parse_from(["openvmm", "--machine", "microvm", "--x-time-abi-verify"])
            .unwrap()
            .validate_microvm_options()
            .unwrap();
    }

    #[test]
    fn test_microvm_host_rate_hook_admission() {
        for ppm in ["-10000", "-250", "0", "250", "10000"] {
            for verify in [false, true] {
                let hook = format!("host-rate-offset-ppm={ppm}");
                let mut args = vec![
                    "openvmm",
                    "--machine",
                    "microvm",
                    "--x-time-abi-test-hook",
                    &hook,
                ];
                if verify {
                    args.push("--x-time-abi-verify");
                }
                let options = Options::try_parse_from(args).unwrap();
                options.validate_microvm_options().unwrap();
            }
        }
    }

    #[test]
    fn test_microvm_other_time_hooks_remain_architecture_gated() {
        for hook in [
            "force-utc-downtime",
            "boot-id-mismatch",
            "host-cpu-unknown",
            "dest-rate-offset-ppm=0",
            "dest-rate-offset-ppm=200",
            "downtime-add-s=0",
            "downtime-add-s=1",
            "utc-offset-ms=0",
            "utc-offset-ms=1",
            "sample-delay-us=0",
            "sample-delay-us=1",
        ] {
            for hooks in [
                vec![hook],
                vec![hook, "host-rate-offset-ppm=250"],
                vec!["host-rate-offset-ppm=250", hook],
            ] {
                let mut args = vec!["openvmm", "--machine", "microvm"];
                for hook in hooks {
                    args.extend(["--x-time-abi-test-hook", hook]);
                }
                let options = Options::try_parse_from(args).unwrap();
                let result = options.validate_microvm_options();
                #[cfg(guest_arch = "aarch64")]
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("only the host-rate-offset-ppm"),
                    "{hook}"
                );
                #[cfg(guest_arch = "x86_64")]
                result.unwrap();
            }
        }
    }

    #[cfg(guest_arch = "aarch64")]
    #[test]
    fn test_microvm_arm_rate_hook_rejects_invalid_values_and_duplicates() {
        for hooks in [
            vec!["host-rate-offset-ppm"],
            vec!["host-rate-offset-ppm="],
            vec!["host-rate-offset-ppm=x"],
            vec!["host-rate-offset-ppm=1=2"],
            vec!["host-rate-offset-ppm=-10001"],
            vec!["host-rate-offset-ppm=10001"],
            vec!["host-rate-offset-ppm=2147483648"],
            vec!["host-rate-offset-ppm=0", "host-rate-offset-ppm=250"],
            vec!["unknown=0"],
        ] {
            let mut args = vec!["openvmm", "--machine", "microvm"];
            for hook in &hooks {
                args.extend(["--x-time-abi-test-hook", hook]);
            }
            let options = Options::try_parse_from(args).unwrap();
            assert!(options.validate_microvm_options().is_err(), "{hooks:?}");
        }
    }

    #[cfg(guest_arch = "aarch64")]
    #[test]
    fn test_microvm_arm_rate_hook_does_not_admit_snapshots() {
        for snapshot in ["--snapshot-destination", "--restore-snapshot"] {
            let options = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--x-time-abi-test-hook",
                "host-rate-offset-ppm=250",
                snapshot,
                "snapshot",
            ])
            .unwrap();
            assert!(
                options
                    .validate_microvm_options()
                    .unwrap_err()
                    .to_string()
                    .contains("cold boot only")
            );
        }
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_processor_validation() {
        for processors in [1, 2, 4, 8] {
            let options = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--processors",
                &processors.to_string(),
            ])
            .unwrap();
            options.validate_microvm_options().unwrap();
        }

        for processors in [0, 3, 5, 16] {
            let options = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--processors",
                &processors.to_string(),
            ])
            .unwrap();
            assert!(options.validate_microvm_options().is_err());
        }

        for restore_processors in [1, 2, 4, 8] {
            let options = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--restore-snapshot",
                "snapshot",
                "--restore-processors",
                &restore_processors.to_string(),
            ])
            .unwrap();
            options.validate_microvm_options().unwrap();
        }
        let noncanonical_restore = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--restore-snapshot",
            "snapshot",
            "--restore-processors",
            "3",
        ])
        .unwrap();
        assert!(noncanonical_restore.validate_microvm_options().is_err());

        for args in [
            vec!["openvmm", "--machine", "microvm", "--vps-per-socket", "1"],
            vec!["openvmm", "--machine", "microvm", "--smt", "off"],
            vec!["openvmm", "--machine", "microvm", "--apic-id-offset", "1"],
            vec!["openvmm", "--machine", "microvm", "--x2apic", "on"],
            vec!["openvmm", "--machine", "microvm", "--numa", "size=128M"],
        ] {
            let options = Options::try_parse_from(args).unwrap();
            assert!(options.validate_microvm_options().is_err());
        }
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_memory_capacity_and_restore_target_parsing() {
        let capture = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--memory",
            "512M",
            "--snapshot-destination",
            "snapshot",
            "--memory-capacity",
            "2G",
        ])
        .unwrap();
        capture.validate_microvm_options().unwrap();
        assert_eq!(
            capture.microvm.memory_capacity.unwrap().0,
            2 * 1024 * 1024 * 1024
        );

        let restore = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--restore-snapshot",
            "snapshot",
            "--restore-memory",
            "512M",
        ])
        .unwrap();
        restore.validate_microvm_options().unwrap();
        assert_eq!(restore.microvm.restore_memory.unwrap().0, 512 * 1024 * 1024);

        assert!(
            Options::try_parse_from(
                ["openvmm", "--machine", "microvm", "--memory-capacity", "2G",]
            )
            .is_err()
        );
        assert!(
            Options::try_parse_from(["openvmm", "--machine", "microvm", "--restore-memory", "1G",])
                .is_err()
        );

        let unaligned = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--memory",
            "513M",
            "--snapshot-destination",
            "snapshot",
            "--memory-capacity",
            "2G",
        ])
        .unwrap();
        assert!(unaligned.validate_microvm_options().is_err());
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_snapshot_capture_takes_no_timeout() {
        let capture = |extra: &[&str]| {
            Options::try_parse_from(
                [
                    "openvmm",
                    "--machine",
                    "microvm",
                    "--snapshot-destination",
                    "snapshot",
                ]
                .iter()
                .chain(extra),
            )
        };

        capture(&[]).unwrap().validate_microvm_options().unwrap();

        // The capture has no deadline, so the options that bounded its
        // quiesce, and then its input gate and console flush, are gone.
        for option in [
            "--snapshot-quiesce-timeout-ms",
            "--snapshot-boundary-timeout-ms",
        ] {
            let Err(error) = capture(&[option, "250"]) else {
                panic!("{option} was accepted");
            };
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "{option}: {error}"
            );
        }
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_restore_rejects_kernel_and_initrd() {
        for boot_file in ["--kernel", "--initrd"] {
            let options = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--restore-snapshot",
                "snapshot",
                boot_file,
                "file",
            ])
            .unwrap();
            assert!(options.validate_microvm_options().is_err(), "{boot_file}");
        }

        // A standard restore still takes them from the command line.
        let standard = Options::try_parse_from([
            "openvmm",
            "--restore-snapshot",
            "snapshot",
            "--kernel",
            "file",
            "--initrd",
            "file",
        ])
        .unwrap();
        standard.validate_microvm_options().unwrap();
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_restore_absent_scratch_requires_a_microvm_restore() {
        let restore = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--restore-snapshot",
            "snapshot",
            "--restore-absent-scratch",
        ])
        .unwrap();
        restore.validate_microvm_options().unwrap();
        assert!(restore.microvm.restore_absent_scratch);

        // A cold boot has no captured scratch to declare absent.
        assert!(
            Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--restore-absent-scratch",
            ])
            .is_err()
        );
        // Clap accepts it when --snapshot-destination, which conflicts with
        // --restore-snapshot, lifts the requirement, so the validation refuses
        // it.
        let cold_boot = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--snapshot-destination",
            "snapshot",
            "--restore-absent-scratch",
        ])
        .unwrap();
        assert_eq!(
            cold_boot
                .validate_microvm_options()
                .unwrap_err()
                .to_string(),
            "--restore-absent-scratch requires --restore-snapshot"
        );
        // Nor does a standard machine.
        let standard = Options::try_parse_from([
            "openvmm",
            "--restore-snapshot",
            "snapshot",
            "--restore-absent-scratch",
        ])
        .unwrap();
        assert!(standard.validate_microvm_options().is_err());
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_restore_network_policy_requires_a_microvm_restore() {
        let restore = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--restore-snapshot",
            "snapshot",
            "--network-profile",
            "portable",
            "--restore-network-policy",
        ])
        .unwrap();
        restore.validate_microvm_options().unwrap();
        assert!(restore.microvm.restore_network_policy);

        // A cold boot has no captured policy to replace.
        assert!(
            Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--restore-network-policy",
            ])
            .is_err()
        );
        // Clap accepts it when --snapshot-destination, which conflicts with
        // --restore-snapshot, lifts the requirement, so the validation refuses
        // it.
        let cold_boot = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--snapshot-destination",
            "snapshot",
            "--net",
            "10.0.0.2/24",
            "--network-profile",
            "portable",
            "--restore-network-policy",
        ])
        .unwrap();
        assert_eq!(
            cold_boot
                .validate_microvm_options()
                .unwrap_err()
                .to_string(),
            "--restore-network-policy requires --restore-snapshot"
        );
        // Nor does a standard machine.
        let standard = Options::try_parse_from([
            "openvmm",
            "--restore-snapshot",
            "snapshot",
            "--restore-network-policy",
        ])
        .unwrap();
        assert!(standard.validate_microvm_options().is_err());
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_restore_activation_record_requires_a_microvm_restore() {
        let restore = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--restore-snapshot",
            "snapshot",
            "--restore-activation-record",
            "record",
        ])
        .unwrap();
        restore.validate_microvm_options().unwrap();
        assert_eq!(
            restore.microvm.restore_activation_record.as_deref(),
            Some(std::path::Path::new("record"))
        );

        // A cold boot has no restore packet.
        assert!(
            Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--restore-activation-record",
                "record",
            ])
            .is_err()
        );
        // Clap accepts it when --snapshot-destination, which conflicts with
        // --restore-snapshot, lifts the requirement, so the validation refuses
        // it.
        let cold_boot = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--snapshot-destination",
            "snapshot",
            "--restore-activation-record",
            "record",
        ])
        .unwrap();
        assert_eq!(
            cold_boot
                .validate_microvm_options()
                .unwrap_err()
                .to_string(),
            "--restore-activation-record requires --restore-snapshot"
        );
        // Nor does a standard machine.
        let standard = Options::try_parse_from([
            "openvmm",
            "--restore-snapshot",
            "snapshot",
            "--restore-activation-record",
            "record",
        ])
        .unwrap();
        assert!(standard.validate_microvm_options().is_err());
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_sandbox_block_parser_and_validation() {
        let valid = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--microvm-sandbox-block",
            "distro:mem:1M,ro",
            "--microvm-sandbox-block",
            "scratch:mem:1M",
        ])
        .unwrap();
        valid.validate_microvm_options().unwrap();

        // Unknown roles are rejected.
        for role in ["runtime", "custom"] {
            let block = format!("{role}:mem:1M,ro");
            let error = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
                "--microvm-sandbox-block",
                &block,
                "--microvm-sandbox-block",
                "scratch:mem:1M",
            ])
            .err()
            .unwrap()
            .to_string();
            assert!(
                error.contains(&format!(
                    "unknown microVM sandbox block role '{role}'; expected distro or scratch"
                )),
                "{error}"
            );
        }

        for args in [
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--microvm-sandbox-block",
                "distro:mem:1M",
                "--microvm-sandbox-block",
                "scratch:mem:1M",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
                "--microvm-sandbox-block",
                "scratch:mem:1M",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
                "--microvm-sandbox-block",
                "scratch:mem:1M",
                "--microvm-sandbox-block",
                "scratch:mem:1M",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--microvm-sandbox-block",
                "scratch:mem:1M,ro",
            ],
            vec!["openvmm", "--machine", "microvm", "--virtio-blk", "mem:1M"],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
                "--microvm-sandbox-block",
                "scratch:mem:1M",
                "--virtio-blk-queues",
                "2",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
                "--microvm-sandbox-block",
                "scratch:mem:1M",
                "--virtio-blk-io-depth",
                "16",
            ],
        ] {
            let options = Options::try_parse_from(args).unwrap();
            assert!(options.validate_microvm_options().is_err());
        }
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_ramfs_overlay_requires_one_distro_and_no_snapshot() {
        let valid = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--cmdline",
            "quiet nvx_overlay_upper=ramfs",
            "--microvm-sandbox-block",
            "distro:mem:1M,ro",
        ])
        .unwrap();
        valid.validate_microvm_options().unwrap();

        for args in [
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--cmdline",
                "nvx_overlay_upper=ramfs",
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
                "--microvm-sandbox-block",
                "scratch:mem:1M",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--cmdline",
                "nvx_overlay_upper=ramfs nvx_overlay_upper=ramfs",
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--cmdline",
                "nvx_overlay_upper=ramfs nvx_overlay_upper",
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--cmdline",
                "nvx_overlay_upper",
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
                "--microvm-sandbox-block",
                "scratch:mem:1M",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--cmdline",
                "nvx_overlay_upper=ramfs",
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
                "--snapshot-destination",
                "snapshot",
                "--snapshot-tier",
                "workload-start",
            ],
        ] {
            let options = Options::try_parse_from(args).unwrap();
            assert!(options.validate_microvm_options().is_err());
        }
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_snapshot_tier_is_explicit() {
        for tier in ["platform", "workload-start", "instance-checkpoint"] {
            let mut args = vec![
                "openvmm",
                "--machine",
                "microvm",
                "--snapshot-destination",
                "snapshot",
                "--snapshot-tier",
                tier,
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
                "--microvm-sandbox-block",
                "scratch:mem:1M",
            ];
            if tier != "platform" {
                args.extend([
                    "--snapshot-generation-id",
                    "00112233445566778899aabbccddeeff",
                ]);
            }
            let options = Options::try_parse_from(args).unwrap();
            assert_eq!(options.microvm.restore_gate_timeout_ms, 60_000);
            options.validate_microvm_options().unwrap();
        }

        let missing = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--snapshot-destination",
            "snapshot",
            "--microvm-sandbox-block",
            "distro:mem:1M,ro",
            "--microvm-sandbox-block",
            "scratch:mem:1M",
        ])
        .unwrap();
        assert!(missing.validate_microvm_options().is_err());

        let blockless = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--processors",
            "2",
            "--snapshot-destination",
            "snapshot",
        ])
        .unwrap();
        blockless.validate_microvm_options().unwrap();

        assert!(
            Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--snapshot-tier",
                "platform",
            ])
            .is_err()
        );

        let zero_timeout = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--restore-snapshot",
            "snapshot",
            "--restore-gate-timeout-ms",
            "0",
        ])
        .unwrap();
        assert!(zero_timeout.validate_microvm_options().is_err());
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_snapshot_generation_and_scratch_restore_modes_are_explicit() {
        const GENERATION: &str = "00112233445566778899aabbccddeeff";
        fn capture(tier: &'static str, extra: &[&'static str]) -> Vec<&'static str> {
            let mut args = vec![
                "openvmm",
                "--machine",
                "microvm",
                "--snapshot-destination",
                "snapshot",
                "--snapshot-tier",
                tier,
                "--microvm-sandbox-block",
                "distro:mem:1M,ro",
                "--microvm-sandbox-block",
                "scratch:mem:1M",
            ];
            args.extend_from_slice(extra);
            args
        }

        let generation = Options::try_parse_from(capture(
            "workload-start",
            &[
                "--snapshot-generation-id",
                GENERATION,
                "--snapshot-scratch-restore-mode",
                "copy-on-write",
            ],
        ))
        .unwrap();
        assert_eq!(
            generation.microvm.snapshot_generation_id,
            Some(SnapshotGenerationIdCli([
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ]))
        );
        #[cfg(target_os = "linux")]
        generation.validate_microvm_options().unwrap();
        #[cfg(not(target_os = "linux"))]
        assert!(
            generation
                .validate_microvm_options()
                .unwrap_err()
                .to_string()
                .contains("copy-on-write is unsupported on this platform")
        );

        // A tier that binds the blocks records a storage generation, which only
        // the caller can supply: OpenVMM never reads a block to identify it.
        for tier in ["workload-start", "instance-checkpoint"] {
            let missing_generation = Options::try_parse_from(capture(tier, &[])).unwrap();
            assert_eq!(
                missing_generation
                    .validate_microvm_options()
                    .unwrap_err()
                    .to_string(),
                format!(
                    "--snapshot-tier {tier} binds the sandbox blocks and requires --snapshot-generation-id"
                )
            );
        }
        // A platform capture binds no block, so it needs no generation, and
        // records none when the caller supplies one anyway.
        for extra in [&[][..], &["--snapshot-generation-id", GENERATION][..]] {
            Options::try_parse_from(capture("platform", extra))
                .unwrap()
                .validate_microvm_options()
                .unwrap();
        }
        // A blockless capture has no block to bind.
        let blockless = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--snapshot-destination",
            "snapshot",
            "--snapshot-generation-id",
            GENERATION,
        ])
        .unwrap();
        assert_eq!(
            blockless
                .validate_microvm_options()
                .unwrap_err()
                .to_string(),
            "--snapshot-generation-id requires microVM sandbox blocks"
        );
        // Neither a block identity other than the generation, nor a malformed
        // or zero generation, parses.
        for extra in [
            &["--snapshot-block-identity", "sha256"][..],
            &["--snapshot-generation-id", "00112233445566778899aabbccddee"],
            &[
                "--snapshot-generation-id",
                "00112233445566778899aabbccddeeffaa",
            ],
            &[
                "--snapshot-generation-id",
                "0011223344556677889g9aabbccddeef",
            ],
            &[
                "--snapshot-generation-id",
                "00000000000000000000000000000000",
            ],
        ] {
            assert!(
                Options::try_parse_from(capture("workload-start", extra)).is_err(),
                "{extra:?}"
            );
        }

        let direct_clone = Options::try_parse_from(capture(
            "workload-start",
            &[
                "--snapshot-generation-id",
                GENERATION,
                "--snapshot-scratch-restore-mode",
                "direct-claimed",
            ],
        ))
        .unwrap();
        assert!(direct_clone.validate_microvm_options().is_err());

        let resume = Options::try_parse_from(capture(
            "instance-checkpoint",
            &[
                "--snapshot-generation-id",
                GENERATION,
                "--snapshot-scratch-restore-mode",
                "direct-claimed",
            ],
        ))
        .unwrap();
        resume.validate_microvm_options().unwrap();
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_restore_generation_id_requires_a_microvm_restore() {
        const GENERATION: &str = "00112233445566778899aabbccddeeff";
        let restore = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--restore-snapshot",
            "snapshot",
            "--restore-generation-id",
            GENERATION,
        ])
        .unwrap();
        restore.validate_microvm_options().unwrap();
        assert_eq!(
            restore.microvm.restore_generation_id,
            GENERATION.parse::<SnapshotGenerationIdCli>().ok()
        );

        // A cold boot has no snapshot whose generation to check.
        assert!(
            Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--restore-generation-id",
                GENERATION,
            ])
            .is_err()
        );
        // Clap accepts it when --snapshot-destination, which conflicts with
        // --restore-snapshot, lifts the requirement, so the validation refuses
        // it.
        let cold_boot = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--snapshot-destination",
            "snapshot",
            "--restore-generation-id",
            GENERATION,
        ])
        .unwrap();
        assert_eq!(
            cold_boot
                .validate_microvm_options()
                .unwrap_err()
                .to_string(),
            "--restore-generation-id requires --restore-snapshot"
        );
        // Nor does a standard machine.
        let standard = Options::try_parse_from([
            "openvmm",
            "--restore-snapshot",
            "snapshot",
            "--restore-generation-id",
            GENERATION,
        ])
        .unwrap();
        assert!(standard.validate_microvm_options().is_err());
    }

    #[test]
    fn test_microvm_command_line_is_owned_and_bounded() {
        assert_eq!(
            build_microvm_command_line(&[], false).unwrap(),
            MICROVM_BASE_COMMAND_LINE
        );
        assert_eq!(
            build_microvm_command_line(&["foo=bar".into()], false).unwrap(),
            format!("{MICROVM_BASE_COMMAND_LINE} foo=bar")
        );
        assert_eq!(
            build_microvm_command_line(&[], true).unwrap(),
            MICROVM_CONSOLE_COMMAND_LINE
        );

        let mut with_devices = build_microvm_command_line(&[], true).unwrap();
        let blocks = [
            openvmm_defs::microvm::MicrovmSandboxBlockConfig {
                role: MicrovmSandboxBlockRole::Distro,
                read_only: true,
            },
            openvmm_defs::microvm::MicrovmSandboxBlockConfig {
                role: MicrovmSandboxBlockRole::Scratch,
                read_only: false,
            },
        ];
        append_microvm_virtio_discovery(&mut with_devices, None, &[], true, false, &blocks)
            .unwrap();
        assert_eq!(
            with_devices,
            format!(
                "{MICROVM_CONSOLE_COMMAND_LINE} virtio_mmio.device=0x1000@0xd0001000:17 virtio_mmio.device=0x1000@0xd0002000:18 virtio_mmio.device=0x1000@0xd0003000:19 virtio_mmio.device=0x1000@0xd0006000:22"
            )
        );
        let mut with_control_console = build_microvm_control_command_line(&[], true).unwrap();
        append_microvm_virtio_discovery(&mut with_control_console, None, &[], true, true, &[])
            .unwrap();
        assert_eq!(
            with_control_console,
            format!(
                "{MICROVM_CONSOLE_COMMAND_LINE} \
                 virtio_mmio.device=0x1000@0xd0001000:17 \
                 virtio_mmio.device=0x1000@0xd0002000:18 \
                 virtio_mmio.device=0x1000@0xd0007000:23 \
                 {}",
                openvmm_defs::microvm::MICROVM_CONTROL_TTY_COMMAND_LINE
            )
        );

        let network = "10.0.0.2/24".parse().unwrap();
        let mut with_network = build_microvm_command_line(&[], false).unwrap();
        append_microvm_virtio_discovery(
            &mut with_network,
            Some((&network, None, None)),
            &[],
            false,
            false,
            &[],
        )
        .unwrap();
        assert_eq!(
            with_network,
            format!(
                "{MICROVM_BASE_COMMAND_LINE} virtio_mmio.device=0x1000@0xd0000000:16 virtio_mmio.device=0x1000@0xd0001000:17 virtnet_ip=10.0.0.2 virtnet_mask=255.255.255.0 virtnet_gw=10.0.0.1 virtnet_ip6=fd00::a00:2/120 virtnet_gw6=fd00::a00:1"
            )
        );
        // The guest names either gateway as its DNS server.
        for (server, dns) in [("10.0.0.1", "10.0.0.1"), ("fd00::a00:1", "fd00::a00:1")] {
            let mut with_dns = build_microvm_command_line(&[], false).unwrap();
            append_microvm_virtio_discovery(
                &mut with_dns,
                Some((&network, Some(server.parse().unwrap()), None)),
                &[],
                false,
                false,
                &[],
            )
            .unwrap();
            assert!(
                with_dns.ends_with(&format!(
                    "virtnet_dns={dns} virtnet_ip6=fd00::a00:2/120 virtnet_gw6=fd00::a00:1"
                )),
                "{with_dns}"
            );
        }

        let filesystem = openvmm_defs::microvm::MicrovmFilesystemConfig::new(
            "/mnt/share".to_owned(),
            openvmm_defs::microvm::MicrovmFilesystemAccess::ReadOnly,
        )
        .unwrap();
        let mut with_filesystem = build_microvm_command_line(&[], false).unwrap();
        append_microvm_virtio_discovery(
            &mut with_filesystem,
            None,
            std::slice::from_ref(&filesystem),
            false,
            false,
            &[],
        )
        .unwrap();
        assert_eq!(
            with_filesystem,
            format!(
                "{MICROVM_BASE_COMMAND_LINE} virtio_mmio.device=0x1000@0xd0001000:17 virtfs_dir=/mnt/share virtfs_tag=microvm virtfs_mode=ro"
            )
        );

        for reserved in [
            "earlycon=uart",
            "console=ttyS0",
            "virtio_mmio.device=bad",
            "virtnet_ip=10.0.0.3",
            "virtnet_mask=255.255.255.0",
            "virtnet_gw=10.0.0.1",
            "virtnet_dns=10.0.0.1",
            "virtnet_ingress=allow",
            "nr_cpus=1",
            "virtfs_dir=/other",
            "virtfs_tag=other",
            "virtfs_mode=rw",
        ] {
            assert!(build_microvm_command_line(&[reserved.into()], false).is_err());
        }
        for reserved in [
            "nvx_control_tty=hvc9",
            "nvx-control-tty=hvc9",
            "driver_async_probe=virtio_console",
            "driver-async-probe=virtio_console",
            "virtio-mmio.device=0x1000@0xd0007000:23",
        ] {
            assert!(build_microvm_control_command_line(&[reserved.into()], false).is_err());
            assert!(build_microvm_command_line(&[reserved.into()], false).is_ok());
        }
        for delimiter in ["--", "\"driver-async-probe=virtio_console\""] {
            assert!(build_microvm_control_command_line(&[delimiter.into()], false).is_err());
            assert!(build_microvm_command_line(&[delimiter.into()], false).is_ok());
        }
        assert!(build_microvm_command_line(&["foo=bar\0baz".into()], false).is_err());
        // The text and its terminating NUL must fit in the guest kernel's
        // buffer: 2,047 bytes of text pass, and 2,048 fail with the shared
        // check's error for that line, whose text openvmm_defs tests.
        let line = |fill: usize| format!("{MICROVM_BASE_COMMAND_LINE} {}", "x".repeat(fill));
        let fill = (MICROVM_COMMAND_LINE_MAX_SIZE - 1)
            .checked_sub(MICROVM_BASE_COMMAND_LINE.len() + 1)
            .expect("the base command line leaves room for the caller's argument");
        let longest = build_microvm_command_line(&["x".repeat(fill)], false).unwrap();
        assert_eq!(longest, line(fill));
        assert_eq!(longest.len(), MICROVM_COMMAND_LINE_MAX_SIZE - 1);
        let error = build_microvm_command_line(&["x".repeat(fill + 1)], false).unwrap_err();
        let expected = check_microvm_command_line(&line(fill + 1)).unwrap_err();
        assert_eq!(error.to_string(), expected.to_string());
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_preflight_rejects_unsupported_combinations() {
        let valid = Options::try_parse_from(["openvmm", "--machine", "microvm"]).unwrap();
        valid.validate_microvm_options().unwrap();
        if cfg!(target_os = "linux") {
            let valid_mshv = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--hypervisor",
                "mshv",
            ])
            .unwrap();
            valid_mshv.validate_microvm_options().unwrap();
        }
        let console_endpoint = if cfg!(windows) {
            "listen=//./pipe/openvmm-microvm-console-test"
        } else {
            "listen=console.sock"
        };
        let valid_console = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--virtio-console",
            console_endpoint,
        ])
        .unwrap();
        valid_console.validate_microvm_options().unwrap();
        // Guests reach loopback TCP through their gateways, so the boot
        // console takes no TCP endpoint.
        for tcp in ["listen=tcp:127.0.0.1:5555", "connect=tcp:127.0.0.1:5555"] {
            let error = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--virtio-console",
                tcp,
            ])
            .unwrap()
            .validate_microvm_options()
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                crate::microvm::MICROVM_CONSOLE_TCP_REFUSED,
                "{tcp}"
            );
        }
        let valid_control_console = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--virtio-console",
            "none",
            "--microvm-control-console",
            "none",
        ])
        .unwrap();
        valid_control_console.validate_microvm_options().unwrap();
        assert!(
            Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--microvm-control-protocol-version",
                "1",
            ])
            .is_err()
        );
        let control_endpoint = if cfg!(windows) {
            "listen=//./pipe/openvmm-microvm-restore-test"
        } else {
            "listen=control.sock"
        };
        let valid_restore_control_console = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--restore-snapshot",
            "snapshot",
            "--microvm-control-console",
            control_endpoint,
            "--microvm-control-auth-stdin",
        ])
        .unwrap();
        if cfg!(any(target_os = "linux", windows)) {
            valid_restore_control_console
                .validate_microvm_options()
                .unwrap();
        } else {
            assert!(
                valid_restore_control_console
                    .validate_microvm_options()
                    .is_err()
            );
        }
        let valid_network = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--net",
            "10.0.0.2/24",
            "--network-profile",
            "portable",
        ])
        .unwrap();
        valid_network.validate_microvm_options().unwrap();
        match EndpointConfigCli::from_str("10.0.0.2/24").unwrap() {
            EndpointConfigCli::Microvm(network) => {
                assert_eq!(network.guest_ipv4, std::net::Ipv4Addr::new(10, 0, 0, 2));
                assert_eq!(network.prefix_length, 24);
                assert_eq!(network.netmask(), std::net::Ipv4Addr::new(255, 255, 255, 0));
                assert_eq!(
                    network.derived_gateway_ipv4,
                    std::net::Ipv4Addr::new(10, 0, 0, 1)
                );
                assert_eq!(network.guest_mac.to_bytes(), [0x52, 0x54, 0, 0, 0, 2]);
                assert_eq!(network.gateway_mac.to_bytes(), [0x52, 0x54, 0, 0, 0, 1]);
            }
            _ => panic!("Expected microVM network variant"),
        }
        for invalid in [
            "10.0.0.2",
            "10.0.0.2/0",
            "10.0.0.2/31",
            "10.0.0.0/24",
            "10.0.0.1/24",
            "10.0.0.255/24",
            "fd00::2/64",
        ] {
            assert!(EndpointConfigCli::from_str(invalid).is_err(), "{invalid}");
        }
        let valid_filesystem = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--mount",
            "/mnt/share,host,ro",
        ])
        .unwrap();
        valid_filesystem.validate_microvm_options().unwrap();

        for args in [
            vec!["openvmm", "--machine", "microvm", "--net", "10.0.0.2/24"],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--network-profile",
                "portable",
                "--net-tap",
                "tap0",
            ],
            vec!["openvmm", "--machine", "microvm", "--uefi"],
            vec!["openvmm", "--machine", "microvm", "--hypervisor", "unknown"],
            vec!["openvmm", "--machine", "microvm", "--virtio-rng"],
            vec!["openvmm", "--machine", "microvm", "--com1", "none"],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--virtio-console",
                "stderr",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--virtio-console",
                console_endpoint,
                "--virtio-console-pcie-port",
                "port0",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--microvm-control-console",
                "none",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--virtio-console",
                "none",
                "--microvm-control-console",
                "listen=tcp:127.0.0.1:5555",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--virtio-console",
                "none",
                "--microvm-control-console",
                "listen=control.sock",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--virtio-console",
                "none",
                "--microvm-control-console",
                "none",
                "--microvm-control-auth-stdin",
            ],
            vec!["openvmm", "--machine", "microvm", "--net", "consomme"],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--net",
                "10.0.0.2/24",
                "--net",
                "10.0.1.2/24",
            ],
            vec![
                "openvmm",
                "--machine",
                "microvm",
                "--net",
                "queues=1:10.0.0.2/24",
            ],
        ] {
            let options = Options::try_parse_from(args).unwrap();
            assert!(options.validate_microvm_options().is_err());
        }
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn control_auth_stdin_is_explicit_and_exclusive() {
        let endpoint = if cfg!(windows) {
            "listen=//./pipe/openvmm-microvm-test"
        } else {
            "listen=control.sock"
        };
        let args = [
            "openvmm",
            "--machine",
            "microvm",
            "--virtio-console",
            "none",
            "--microvm-control-console",
            endpoint,
            "--microvm-control-auth-stdin",
        ];
        let options = Options::try_parse_from(args).unwrap();
        assert!(options.microvm.microvm_control_auth_stdin);
        assert_eq!(
            options.validate_microvm_options().is_ok(),
            cfg!(any(target_os = "linux", windows))
        );
        assert!(
            options
                .validate_control_stdin_console(Some(&SerialConfigCli::Console))
                .unwrap_err()
                .to_string()
                .contains("reserves stdin")
        );
        for console in [
            SerialConfigCli::None,
            SerialConfigCli::Pipe("boot.sock".into()),
        ] {
            options
                .validate_control_stdin_console(Some(&console))
                .unwrap();
        }
        for extra in [
            vec!["--rpc", "path=management.sock"],
            vec!["--ttrpc", "management.sock"],
            vec!["--grpc", "management.sock"],
            vec!["--relay-console-path", "console.sock"],
            vec!["--write-saved-state-proto", "proto"],
            vec!["--paused"],
            vec!["--microvm-control-auth-handle", "0"],
        ] {
            assert!(Options::try_parse_from(args.into_iter().chain(extra)).is_err());
        }
        assert!(Options::try_parse_from(["openvmm", "--microvm-control-auth-stdin"]).is_err());
        assert!(
            Options::try_parse_from([
                "openvmm",
                "--microvm-control-console",
                "listen=control.sock",
                "--microvm-control-auth-stdin=0",
            ])
            .is_err()
        );
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_host_loopback_allow_publishes_guest_listeners() {
        use net_backend_resources::egress::EgressAction;

        let network: openvmm_defs::microvm::MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let common = [
            "openvmm",
            "--machine",
            "microvm",
            "--network-profile",
            "portable",
            "--host-loopback",
            "allow",
        ];
        // Explicit allow needs neither a forward nor private-network ingress.
        for extra in [
            vec!["--net", "10.0.0.2/24"],
            vec!["--net", "10.0.0.2/24", "--network-egress", "deny"],
            vec![
                "--net",
                "10.0.0.2/24",
                "--network-ingress",
                "deny",
                "--network-proxy",
                "10.0.0.1:3128",
            ],
        ] {
            let options = Options::try_parse_from(common.into_iter().chain(extra)).unwrap();
            options.validate_microvm_options().unwrap();
            let policy = options.microvm_egress_policy(&network).unwrap();
            assert_eq!(policy.ingress_action(), EgressAction::Deny);
            assert_eq!(policy.host_loopback_ingress_action(), EgressAction::Allow);
            assert_eq!(options.microvm_private_network_ingress(), None);
        }
        // Snapshots cannot carry published listeners: neither a capture nor a
        // restore that keeps the captured policy may publish them.
        for extra in [
            vec!["--net", "10.0.0.2/24", "--snapshot-destination", "snapshot"],
            vec!["--restore-snapshot", "snapshot"],
        ] {
            let options = Options::try_parse_from(common.into_iter().chain(extra)).unwrap();
            for error in [
                options.validate_microvm_host_loopback().unwrap_err(),
                options.validate_microvm_options().unwrap_err(),
            ] {
                assert!(
                    error.to_string().contains("--host-loopback allow"),
                    "{error}"
                );
            }
        }
        // A restore that installs a new policy may, as a cold boot may, with
        // forwards.
        let replacement = Options::try_parse_from(common.into_iter().chain([
            "--restore-snapshot",
            "snapshot",
            "--restore-network-policy",
            "--host-loopback-forward",
            "tcp:3000:8080",
        ]))
        .unwrap();
        replacement.validate_microvm_host_loopback().unwrap();
        replacement.validate_microvm_options().unwrap();
        let mut kept = replacement;
        kept.microvm.restore_network_policy = false;
        let error = kept.validate_microvm_options().unwrap_err();
        assert!(
            error.to_string().contains("--host-loopback allow"),
            "{error}"
        );
        // Omitted or denied host loopback publishes nothing.
        for host_loopback in [None, Some("deny")] {
            let options = Options::try_parse_from(
                [
                    "openvmm",
                    "--machine",
                    "microvm",
                    "--network-profile",
                    "portable",
                    "--net",
                    "10.0.0.2/24",
                ]
                .into_iter()
                .chain(
                    host_loopback
                        .into_iter()
                        .flat_map(|action| ["--host-loopback", action]),
                ),
            )
            .unwrap();
            options.validate_microvm_options().unwrap();
            assert_eq!(
                options
                    .microvm_egress_policy(&network)
                    .unwrap()
                    .host_loopback_ingress_action(),
                EgressAction::Deny
            );
        }
        let forwarded = Options::try_parse_from(common.into_iter().chain([
            "--net",
            "10.0.0.2/24",
            "--network-ingress",
            "deny",
            "--host-loopback-forward",
            "tcp:3000:8080",
            "--host-loopback-forward",
            "udp:3000:8080",
        ]))
        .unwrap();
        forwarded.validate_microvm_options().unwrap();
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_host_loopback_allow_needs_an_address_for_host_peers() {
        let parse = |arguments: &[&str]| {
            Options::try_parse_from(
                [
                    "openvmm",
                    "--machine",
                    "microvm",
                    "--network-profile",
                    "portable",
                ]
                .into_iter()
                .chain(arguments.iter().copied()),
            )
            .unwrap()
        };
        // Consomme presents host peers at addresses of the guest's subnet,
        // which a /30, holding only the gateway and the guest, cannot spare,
        // whether the host reaches the guest's listeners on loopback, through
        // private-network ingress, or through forwards.
        let slash_30: openvmm_defs::microvm::MicrovmNetworkConfig = "10.0.0.2/30".parse().unwrap();
        for extra in [
            &[][..],
            &["--network-egress", "deny"][..],
            &["--network-ingress", "allow"][..],
            &["--host-loopback-forward", "udp:3000:8080"][..],
        ] {
            let options = parse(
                &[
                    &["--net", "10.0.0.2/30", "--host-loopback", "allow"][..],
                    extra,
                ]
                .concat(),
            );
            for error in [
                options.validate_microvm_options().unwrap_err(),
                options.microvm_egress_policy(&slash_30).unwrap_err(),
            ] {
                assert!(
                    error.to_string().contains(
                        "--host-loopback allow requires an IPv4 network of /29 or larger"
                    ),
                    "{extra:?}: {error:#}"
                );
            }
        }
        // A /29 leaves four addresses for host peers.
        let options = parse(&["--net", "10.0.0.2/29", "--host-loopback", "allow"]);
        options.validate_microvm_options().unwrap();
        options
            .microvm_egress_policy(&"10.0.0.2/29".parse().unwrap())
            .unwrap();
        // Without explicit host-loopback access, no host peer reaches the
        // guest at a synthetic address, so a /30 serves every other policy.
        for extra in [
            &[][..],
            &["--host-loopback", "deny"][..],
            &["--network-ingress", "allow"][..],
            &["--network-ingress", "allow", "--host-loopback", "deny"][..],
        ] {
            let options = parse(&[&["--net", "10.0.0.2/30"][..], extra].concat());
            options.validate_microvm_options().unwrap();
            options.microvm_egress_policy(&slash_30).unwrap();
        }
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_egress_policy_is_typed_and_canonical() {
        let options = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--net",
            "10.0.0.2/24",
            "--network-profile",
            "portable",
            "--allow-host",
            "192.168.1.9/24",
            "--allow-host",
            "10.0.0.1",
            "--allow-host",
            "192.168.1.0/24",
        ])
        .unwrap();
        options.validate_microvm_options().unwrap();
        let network: openvmm_defs::microvm::MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let policy = options.microvm_egress_policy(&network).unwrap();
        let net_backend_resources::egress::EgressPolicyMode::AllowList(rules) = policy.mode()
        else {
            panic!("expected allow-list policy")
        };
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].network(), std::net::Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(rules[1].network(), std::net::Ipv4Addr::new(192, 168, 1, 0));
        assert!(policy.allows_gateway_dns());

        let endpoint = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--net",
            "10.0.0.2/24",
            "--network-profile",
            "portable",
            "--allow-endpoint",
            "10.0.0.9:8443",
            "--allow-endpoint",
            "192.0.2.7:443",
            "--allow-endpoint",
            "10.0.0.9:443",
        ])
        .unwrap();
        endpoint.validate_microvm_options().unwrap();
        let endpoint_policy = endpoint.microvm_egress_policy(&network).unwrap();
        assert_eq!(
            endpoint_policy.next_hops(),
            &[
                std::net::Ipv4Addr::new(10, 0, 0, 1),
                std::net::Ipv4Addr::new(10, 0, 0, 9),
            ]
        );

        assert!(
            Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--net",
                "10.0.0.2/24",
                "--allow-host",
                "192.0.2.0/24",
                "--block-host",
                "198.51.100.1",
            ])
            .is_err()
        );
        let missing_network = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--allow-host",
            "192.0.2.0/24",
        ])
        .unwrap();
        assert!(missing_network.validate_microvm_options().is_err());
        let standard =
            Options::try_parse_from(["openvmm", "--allow-endpoint", "192.0.2.7:443"]).unwrap();
        assert!(standard.validate_microvm_options().is_err());
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_l3_l4_rules_are_explicit_and_composable() {
        let options = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--net",
            "10.0.0.2/24",
            "--network-profile",
            "portable",
            "--network-egress",
            "deny",
            "--network-egress-allow",
            "192.0.2.0/24:tcp:443",
            "--network-egress-allow",
            "192.0.2.7:udp:53",
            "--network-egress-deny",
            "192.0.2.9:tcp:443",
        ])
        .unwrap();
        options.validate_microvm_options().unwrap();
        let network: openvmm_defs::microvm::MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let policy = options.microvm_egress_policy(&network).unwrap();
        let net_backend_resources::egress::EgressPolicyMode::Rules {
            default_action,
            allow,
            deny,
        } = policy.mode()
        else {
            panic!("expected rule-based egress policy")
        };
        assert_eq!(
            *default_action,
            net_backend_resources::egress::EgressAction::Deny
        );
        assert_eq!((allow.len(), deny.len()), (2, 1));

        let missing_default = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--net",
            "10.0.0.2/24",
            "--network-profile",
            "portable",
            "--network-egress-allow",
            "192.0.2.0/24",
        ])
        .unwrap();
        assert!(missing_default.validate_microvm_options().is_err());

        let mixed_legacy = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--net",
            "10.0.0.2/24",
            "--network-profile",
            "portable",
            "--network-egress",
            "deny",
            "--network-egress-allow",
            "192.0.2.0/24",
            "--allow-host",
            "192.0.2.0/24",
        ])
        .unwrap();
        assert!(mixed_legacy.validate_microvm_options().is_err());
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_protocol_wide_egress_rules_parse_before_resources() {
        use net_backend_resources::egress::EgressRule;
        use net_backend_resources::egress::EgressTransport;

        let network_options = [
            "openvmm",
            "--machine",
            "microvm",
            "--net",
            "10.0.0.2/24",
            "--network-profile",
            "portable",
            "--network-egress",
            "deny",
        ];
        let options = Options::try_parse_from(network_options.into_iter().chain([
            "--network-egress-allow",
            "198.51.100.0/24:udp",
            "--network-egress-allow",
            "198.51.100.0/24:tcp",
            "--network-egress-allow",
            "198.51.100.0/24:icmp",
            "--network-egress-deny",
            "198.51.100.7:tcp:443",
            "--network-egress-deny",
            "198.51.100.7:icmp",
        ]))
        .unwrap();
        options.validate_microvm_options().unwrap();
        let network: openvmm_defs::microvm::MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let policy = options.microvm_egress_policy(&network).unwrap();
        let net_backend_resources::egress::EgressPolicyMode::Rules { allow, deny, .. } =
            policy.mode()
        else {
            panic!("expected rule-based egress policy")
        };
        let selectors = |rules: &[EgressRule]| {
            rules
                .iter()
                .map(|rule| (rule.transport(), rule.port()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            selectors(allow),
            [
                (EgressTransport::Tcp, 0),
                (EgressTransport::Udp, 0),
                (EgressTransport::Icmp, 0),
            ]
        );
        assert_eq!(
            selectors(deny),
            [(EgressTransport::Tcp, 443), (EgressTransport::Icmp, 0)]
        );

        for rule in [
            "192.0.2.1:icmp:8",
            "192.0.2.1:any",
            "192.0.2.1:any:443",
            "192.0.2.1:tcp:0",
        ] {
            assert!(
                Options::try_parse_from(
                    network_options
                        .into_iter()
                        .chain(["--network-egress-allow", rule])
                )
                .is_err(),
                "{rule}"
            );
        }
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_egress_port_ranges_parse_before_resources() {
        use net_backend_resources::egress::EgressRule;
        use net_backend_resources::egress::EgressTransport;

        let network_options = [
            "openvmm",
            "--machine",
            "microvm",
            "--net",
            "10.0.0.2/24",
            "--network-profile",
            "portable",
            "--network-egress",
            "deny",
        ];
        let options = Options::try_parse_from(network_options.into_iter().chain([
            "--network-egress-allow",
            "198.51.100.0/24:udp:5000-5010",
            "--network-egress-allow",
            "198.51.100.0/24:tcp:8000-8010",
            "--network-egress-allow",
            "198.51.100.0/24:tcp:443-443",
            "--network-egress-deny",
            "198.51.100.7:tcp:8005",
        ]))
        .unwrap();
        options.validate_microvm_options().unwrap();
        let network: openvmm_defs::microvm::MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let policy = options.microvm_egress_policy(&network).unwrap();
        let net_backend_resources::egress::EgressPolicyMode::Rules { allow, deny, .. } =
            policy.mode()
        else {
            panic!("expected rule-based egress policy")
        };
        let selectors = |rules: &[EgressRule]| {
            rules
                .iter()
                .map(|rule| (rule.transport(), rule.port(), rule.end_port()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            selectors(allow),
            [
                (EgressTransport::Tcp, 443, 443),
                (EgressTransport::Tcp, 8000, 8010),
                (EgressTransport::Udp, 5000, 5010),
            ]
        );
        assert_eq!(selectors(deny), [(EgressTransport::Tcp, 8005, 8005)]);

        for rule in [
            "192.0.2.1:tcp:8010-8000",
            "192.0.2.1:tcp:-8010",
            "192.0.2.1:udp:8000-",
            "192.0.2.1:tcp:0-8010",
            "192.0.2.1:udp:8000-65536",
            "192.0.2.1:icmp:1-2",
        ] {
            assert!(
                Options::try_parse_from(
                    network_options
                        .into_iter()
                        .chain(["--network-egress-deny", rule])
                )
                .is_err(),
                "{rule}"
            );
        }
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_ipv6_egress_rules_bind_to_the_dual_stack_identity() {
        use net_backend_resources::egress::EgressDestination;

        let options = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--net",
            "10.0.0.2/24",
            "--network-profile",
            "portable",
            "--network-egress",
            "deny",
            "--network-egress-allow",
            "2001:db8:1::/64:tcp:443",
            "--network-egress-allow",
            "2001:db8:2::/48:udp:5000-5010",
            "--network-egress-allow",
            "0.0.0.0/0:udp:53",
            "--network-egress-deny",
            "2001:db8:1::123/128",
            "--network-egress-deny",
            "::/0:icmp",
        ])
        .unwrap();
        options.validate_microvm_options().unwrap();
        let network: openvmm_defs::microvm::MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let policy = options.microvm_egress_policy(&network).unwrap();
        let net_backend_resources::egress::EgressPolicyMode::Rules { allow, deny, .. } =
            policy.mode()
        else {
            panic!("expected rule-based egress policy")
        };
        let families = |rules: &[net_backend_resources::egress::EgressRule]| {
            rules
                .iter()
                .map(|rule| rule.destination().is_ipv6())
                .collect::<Vec<_>>()
        };
        assert_eq!(families(allow), [false, true, true]);
        assert_eq!(families(deny), [true, true]);
        assert!(
            allow.iter().any(|rule| rule.destination().is_ipv6()
                && (rule.port(), rule.end_port()) == (5000, 5010))
        );
        assert!(deny.iter().any(|rule| rule.destination()
            == EgressDestination::Ipv6("2001:db8:1::123/128".parse().unwrap())));
        let link = policy.ipv6_link().unwrap();
        assert_eq!(
            (link.guest(), link.prefix_length(), link.gateway()),
            (
                "fd00::a00:2".parse().unwrap(),
                120,
                "fd00::a00:1".parse().unwrap()
            )
        );
        assert_eq!(
            policy.canonical_bytes()[0],
            net_backend_resources::egress::EGRESS_POLICY_ENCODING_VERSION as u8
        );

        for rule in [
            "2001:db8::/64:sctp:443",
            "2001:db8::/129",
            "2001:db8::zz",
            "2001:db8::/64:tcp:443-80",
        ] {
            assert!(
                Options::try_parse_from([
                    "openvmm",
                    "--machine",
                    "microvm",
                    "--net",
                    "10.0.0.2/24",
                    "--network-profile",
                    "portable",
                    "--network-egress",
                    "deny",
                    "--network-egress-allow",
                    rule,
                ])
                .is_err(),
                "{rule}"
            );
        }
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_workload_identity_is_non_root_and_not_restorable() {
        for identity in ["0:1", "1:0", "root:1", "1:root", "1", "1:2:3"] {
            assert!(
                Options::try_parse_from([
                    "openvmm",
                    "--machine",
                    "microvm",
                    "--microvm-workload-identity",
                    identity,
                ])
                .is_err()
            );
        }

        fn check_microvm_host_loopback_policy_and_explicit_forwards() {
            let network: openvmm_defs::microvm::MicrovmNetworkConfig =
                "10.0.0.2/24".parse().unwrap();
            let denied = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--net",
                "10.0.0.2/24",
                "--network-profile",
                "portable",
                "--host-loopback",
                "deny",
                "--network-proxy",
                "10.0.0.1:8443",
            ])
            .unwrap();
            denied.validate_microvm_options().unwrap();
            let policy = denied.microvm_egress_policy(&network).unwrap();
            assert_eq!(
                policy.host_loopback_action(),
                net_backend_resources::egress::EgressAction::Deny
            );
            assert_eq!(policy.proxy_endpoint().unwrap().port(), 8443);

            let wrong_proxy = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--net",
                "10.0.0.2/24",
                "--network-profile",
                "portable",
                "--host-loopback",
                "deny",
                "--network-proxy",
                "192.0.2.1:8443",
            ])
            .unwrap();
            assert!(wrong_proxy.validate_microvm_options().is_err());

            let denied_forward = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--net",
                "10.0.0.2/24",
                "--network-profile",
                "portable",
                "--host-loopback",
                "deny",
                "--host-loopback-forward",
                "tcp:3000:8080",
            ])
            .unwrap();
            assert!(denied_forward.validate_microvm_options().is_err());

            let allowed_forward = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--net",
                "10.0.0.2/24",
                "--network-profile",
                "portable",
                "--host-loopback",
                "allow",
                "--host-loopback-forward",
                "tcp:3000:8080",
            ])
            .unwrap();
            allowed_forward.validate_microvm_options().unwrap();

            let duplicate_forward = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--net",
                "10.0.0.2/24",
                "--network-profile",
                "portable",
                "--host-loopback",
                "allow",
                "--host-loopback-forward",
                "tcp:3000:8080",
                "--host-loopback-forward",
                "tcp:3000:8081",
            ])
            .unwrap();
            assert!(duplicate_forward.validate_microvm_options().is_err());
        }
        check_microvm_host_loopback_policy_and_explicit_forwards();

        let options = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--microvm-workload-identity",
            "65534:65534",
        ])
        .unwrap();
        assert_eq!(
            options.microvm.microvm_workload_identity,
            Some(MicrovmWorkloadIdentityCli {
                uid: 65_534,
                gid: 65_534,
            })
        );
        options.validate_microvm_options().unwrap();

        let restore = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--restore-snapshot",
            "snapshot",
            "--microvm-workload-identity",
            "65534:65534",
        ])
        .unwrap();
        assert!(restore.validate_microvm_options().is_err());
    }

    #[test]
    fn test_managed_lifecycle_requires_authenticated_control() {
        let missing_control = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--microvm-workload-identity",
            "65534:65534",
            "--microvm-lifecycle",
            "managed",
        ])
        .unwrap();
        assert!(missing_control.validate_microvm_options().is_err());

        let disconnected_control = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--virtio-console",
            "none",
            "--microvm-control-console",
            "none",
            "--microvm-workload-identity",
            "65534:65534",
            "--microvm-lifecycle",
            "managed",
        ])
        .unwrap();
        assert!(disconnected_control.validate_microvm_options().is_err());
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_directional_network_policy_is_independent_and_fail_closed() {
        let network: openvmm_defs::microvm::MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        for (arguments, expected_mode) in [
            (
                ["--network-egress", "allow", "--network-ingress", "deny"].as_slice(),
                "allow-all",
            ),
            (
                ["--network-egress", "deny", "--network-ingress", "deny"].as_slice(),
                "deny-all",
            ),
            (["--network-egress", "deny"].as_slice(), "deny-all"),
            (["--network-ingress", "deny"].as_slice(), "allow-all"),
            (
                ["--network-egress", "allow", "--block-host", "192.0.2.1"].as_slice(),
                "block-list",
            ),
            (
                ["--network-egress", "deny", "--allow-host", "192.0.2.1"].as_slice(),
                "allow-list",
            ),
        ] {
            let options = Options::try_parse_from(
                [
                    "openvmm",
                    "--machine",
                    "microvm",
                    "--net",
                    "10.0.0.2/24",
                    "--network-profile",
                    "portable",
                ]
                .into_iter()
                .chain(arguments.iter().copied()),
            )
            .unwrap();
            options.validate_microvm_options().unwrap();
            assert_eq!(
                options.microvm_egress_policy(&network).unwrap().mode_name(),
                expected_mode
            );
        }

        for arguments in [
            ["--network-egress", "allow", "--allow-host", "192.0.2.1"].as_slice(),
            ["--network-egress", "deny", "--block-host", "192.0.2.1"].as_slice(),
        ] {
            let options = Options::try_parse_from(
                [
                    "openvmm",
                    "--machine",
                    "microvm",
                    "--net",
                    "10.0.0.2/24",
                    "--network-profile",
                    "portable",
                ]
                .into_iter()
                .chain(arguments.iter().copied()),
            )
            .unwrap();
            assert!(options.validate_microvm_options().is_err());
        }
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_private_network_ingress_publishes_guest_listeners() {
        use net_backend_resources::egress::EgressAction;

        let network: openvmm_defs::microvm::MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let parse = |arguments: &[&str]| {
            Options::try_parse_from(
                [
                    "openvmm",
                    "--machine",
                    "microvm",
                    "--network-profile",
                    "portable",
                ]
                .into_iter()
                .chain(arguments.iter().copied()),
            )
            .unwrap()
        };
        for (arguments, mode, admit_host) in [
            (
                ["--network-ingress", "allow"].as_slice(),
                "allow-all",
                false,
            ),
            (
                [
                    "--network-egress",
                    "deny",
                    "--network-ingress",
                    "allow",
                    "--host-loopback",
                    "deny",
                ]
                .as_slice(),
                "deny-all",
                false,
            ),
            // Published listeners provide generic host-to-guest connectivity,
            // so host-loopback allow needs no explicit forward.
            (
                [
                    "--network-egress",
                    "deny",
                    "--network-egress-allow",
                    "192.0.2.0/24:tcp:443",
                    "--network-ingress",
                    "allow",
                    "--host-loopback",
                    "allow",
                ]
                .as_slice(),
                "rules",
                true,
            ),
        ] {
            let options = parse(&[["--net", "10.0.0.2/24"].as_slice(), arguments].concat());
            options.validate_microvm_options().unwrap();
            let policy = options.microvm_egress_policy(&network).unwrap();
            assert_eq!(policy.mode_name(), mode);
            assert_eq!(policy.ingress_action(), EgressAction::Allow);
            assert_eq!(
                options.microvm_private_network_ingress(),
                Some(net_backend_resources::consomme::PrivateNetworkIngress { admit_host })
            );
        }

        let denied = parse(&["--net", "10.0.0.2/24", "--network-ingress", "deny"]);
        denied.validate_microvm_options().unwrap();
        assert_eq!(
            denied
                .microvm_egress_policy(&network)
                .unwrap()
                .ingress_action(),
            EgressAction::Deny
        );
        assert_eq!(denied.microvm_private_network_ingress(), None);

        // Snapshots cannot carry published listeners: neither a capture nor a
        // restore that keeps the captured policy may publish them.
        for arguments in [
            [
                "--net",
                "10.0.0.2/24",
                "--network-ingress",
                "allow",
                "--snapshot-destination",
                "snapshot",
            ]
            .as_slice(),
            [
                "--restore-snapshot",
                "snapshot",
                "--network-ingress",
                "allow",
            ]
            .as_slice(),
        ] {
            let error = parse(arguments).validate_microvm_options().unwrap_err();
            assert!(
                error.to_string().contains("--network-ingress allow"),
                "{error}"
            );
        }
        // A restore that installs a new policy may, as a cold boot may.
        parse(&[
            "--restore-snapshot",
            "snapshot",
            "--restore-network-policy",
            "--network-ingress",
            "allow",
            "--host-loopback",
            "allow",
        ])
        .validate_microvm_options()
        .unwrap();
    }

    #[test]
    fn test_microvm_endpoint_policy_rejects_invalid_identities_before_resources() {
        for address in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "240.0.0.1",
            "10.0.0.0",
            "10.0.0.2",
            "10.0.0.255",
        ] {
            let options = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--net",
                "10.0.0.2/24",
                "--network-profile",
                "portable",
                "--allow-endpoint",
                &format!("{address}:443"),
            ])
            .unwrap();
            assert!(
                options.validate_microvm_options().is_err(),
                "invalid endpoint address {address} was accepted"
            );
        }
    }

    #[test]
    fn test_microvm_mount_from_str() {
        let read_only = MicrovmMountCli::from_str("/mnt/share,host").unwrap();
        assert_eq!(read_only.guest_target, "/mnt/share");
        assert_eq!(read_only.host_path, PathBuf::from("host"));
        assert_eq!(
            read_only.access,
            openvmm_defs::microvm::MicrovmFilesystemAccess::ReadOnly
        );

        let read_write = MicrovmMountCli::from_str("/srv/data,host,rw").unwrap();
        assert_eq!(
            read_write.access,
            openvmm_defs::microvm::MicrovmFilesystemAccess::ReadWrite
        );
        assert!(MicrovmMountCli::from_str("relative,host").is_err());
        assert!(MicrovmMountCli::from_str("/mnt/../escape,host").is_err());
        assert!(MicrovmMountCli::from_str("/mnt/share,host,write").is_err());

        // The mode follows the last comma, so a host path may contain commas
        // when the mode is given.
        let commas = MicrovmMountCli::from_str("/mnt/share,/srv/alpha,beta,rw").unwrap();
        assert_eq!(commas.guest_target, "/mnt/share");
        assert_eq!(commas.host_path, PathBuf::from("/srv/alpha,beta"));
        assert_eq!(
            commas.access,
            openvmm_defs::microvm::MicrovmFilesystemAccess::ReadWrite
        );
        let spaced = MicrovmMountCli::from_str(r"/reports,C:\reports\2026, final,ro").unwrap();
        assert_eq!(spaced.host_path, PathBuf::from(r"C:\reports\2026, final"));
        assert_eq!(
            spaced.access,
            openvmm_defs::microvm::MicrovmFilesystemAccess::ReadOnly
        );
        // A host path that ends in a comma or in what looks like a mode keeps
        // it before the mode.
        let suffixed = MicrovmMountCli::from_str("/mnt/share,/srv/data,rw,ro").unwrap();
        assert_eq!(suffixed.host_path, PathBuf::from("/srv/data,rw"));
        assert_eq!(
            suffixed.access,
            openvmm_defs::microvm::MicrovmFilesystemAccess::ReadOnly
        );
        let trailing = MicrovmMountCli::from_str("/mnt/share,/srv/data,,rw").unwrap();
        assert_eq!(trailing.host_path, PathBuf::from("/srv/data,"));
        for invalid in [
            "",
            "/mnt/share",
            "/mnt/share,",
            ",host",
            ",host,rw",
            "/mnt/share,,rw",
            "/mnt/share,host,",
            // Without the mode, the text after the last comma is no mode.
            "/mnt/share,/srv/alpha,beta",
            "/mnt/share,host,rw,write",
        ] {
            assert!(MicrovmMountCli::from_str(invalid).is_err(), "{invalid}");
        }
        // The error for another mode suggests the mode for a host path with
        // commas.
        let error = MicrovmMountCli::from_str("/mnt/share,/srv/alpha,beta")
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("mode 'beta'") && error.contains("if HOST_PATH contains commas"),
            "{error}"
        );
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn test_microvm_mount_appears_once_and_aggregates_children() {
        let parse = |args: &[&str]| {
            Options::try_parse_from(
                ["openvmm", "--machine", "microvm"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
        };
        let options = parse(&["--mount", "/workspace,work,rw"]).unwrap();
        options.validate_microvm_options().unwrap();
        assert_eq!(
            options.microvm.microvm_mount.unwrap().access,
            openvmm_defs::microvm::MicrovmFilesystemAccess::ReadWrite
        );
        assert!(
            parse(&[
                "--mount",
                "/workspace,work,rw",
                "--mount",
                "/opt/tools,tools"
            ])
            .is_err()
        );

        let options = parse(&[
            "--mount-aggregate",
            "/run/nvx/shares",
            "--mount-child",
            "work,work,rw",
            "--mount-child",
            "tools,tools",
        ])
        .unwrap();
        options.validate_microvm_options().unwrap();
        let children = options
            .microvm
            .microvm_mount_child
            .iter()
            .map(|child| (child.name.as_str(), child.access))
            .collect::<Vec<_>>();
        assert_eq!(
            children,
            [
                (
                    "work",
                    openvmm_defs::microvm::MicrovmFilesystemAccess::ReadWrite
                ),
                (
                    "tools",
                    openvmm_defs::microvm::MicrovmFilesystemAccess::ReadOnly
                ),
            ]
        );

        // --mount-deny and --mount-owner still require a filesystem.
        for args in [&["--mount-deny", "x"][..], &["--mount-owner", "vmm"][..]] {
            let error = parse(args).unwrap().validate_microvm_options().unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("require --mount or --mount-aggregate"),
                "{error:#}"
            );
        }
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! MicroVM machine profile definitions.

use crate::config::ArchTopologyConfig;
use crate::config::Config;
use crate::config::LinuxDirectBootMode;
use crate::config::LinuxIsolationConfig;
use crate::config::LoadMode;
use crate::config::SmbiosBiosOverrides;
use crate::config::SmbiosConfig;
use crate::config::SmbiosSystemOverrides;
use crate::config::VirtioBus;
use crate::config::X2ApicConfig;
use crate::config::X86TopologyConfig;
use guid::Guid;
use memory_range::MemoryRange;
use mesh::MeshPayload;
use net_backend_resources::mac_address::MacAddress;
use std::fmt::Write as _;
use vmotherboard::options::BaseChipsetManifest;

/// The persisted microVM ABI version: the version of the machine, its fixed
/// devices, their exact feature masks, MMIO windows, and interrupts, which a
/// microVM snapshot records. Restore refuses a snapshot of any other version
/// before it compares the devices.
pub const MICROVM_ABI_VERSION: u32 = 1;
/// Linux memory-block granularity used for microVM restore-time expansion.
pub const MICROVM_MEMORY_BLOCK_SIZE_BYTES: u64 = 128 * 1024 * 1024;
/// ARM development binding's fixed GIC distributor base.
pub const MICROVM_ARM64_GIC_DISTRIBUTOR_BASE: u64 = 0xffff_0000;
/// ARM development binding's fixed GIC redistributor base.
pub const MICROVM_ARM64_GIC_REDISTRIBUTORS_BASE: u64 = 0xefff_0000;

/// Returns whether a processor count is valid for the microVM.
pub const fn microvm_processor_count_supported(processor_count: u32) -> bool {
    matches!(processor_count, 1 | 2 | 4 | 8)
}

/// Command line owned by the microVM profile.
pub const MICROVM_BASE_COMMAND_LINE: &str = "earlycon=xe9 console=hvc0 reboot=t panic=-1";
/// Command line when the microVM virtio console is present.
pub const MICROVM_CONSOLE_COMMAND_LINE: &str = "earlycon=xe9 console=hvc1 reboot=t panic=-1";
/// ARM microVM uses its existing platform byte channel, without a UART.
pub const MICROVM_ARM64_COMMAND_LINE: &str =
    "earlycon=nvx-mmio,0xd1000000 console=hvc0 reboot=t panic=-1";
/// ARM virtio boot console follows the platform's reserved hvc0.
pub const MICROVM_ARM64_CONSOLE_COMMAND_LINE: &str =
    "earlycon=nvx-mmio,0xd1000000 console=hvc1 reboot=t panic=-1";
/// Maximum size of the effective microVM kernel command line, including its
/// terminating NUL: the x86 guest kernel's `COMMAND_LINE_SIZE`.
///
/// The guest kernel silently truncates a longer command line, which would lose
/// the profile's own tokens first, because the profile appends them last.
pub const MICROVM_COMMAND_LINE_MAX_SIZE: usize = 2048;
/// Fixed distro virtio-blk MMIO base.
pub const MICROVM_VIRTIO_BLK_MMIO_BASE: u64 = 0xd000_3000;
/// Fixed scratch virtio-blk MMIO base.
pub const MICROVM_VIRTIO_SCRATCH_BLK_MMIO_BASE: u64 = 0xd000_6000;
/// Reserved microVM virtio-net MMIO base.
pub const MICROVM_VIRTIO_NET_MMIO_BASE: u64 = 0xd000_0000;
/// Reserved MMIO base of the microVM virtio-fs slot.
pub const MICROVM_VIRTIO_FS_MMIO_BASE: u64 = 0xd000_1000;
/// Reserved microVM virtio-console MMIO base.
pub const MICROVM_VIRTIO_CONSOLE_MMIO_BASE: u64 = 0xd000_2000;
/// Fixed microVM control virtio-console MMIO base.
pub const MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE: u64 = 0xd000_7000;
/// Fixed microVM virtio transport window length.
pub const MICROVM_VIRTIO_MMIO_LEN: u64 = 0x1000;
/// The IOAPIC input of the first virtio-mmio window, the first input past the
/// 16 ISA IRQs, which the PIC does not see: the window at
/// `0xd0000000 + n * 0x1000` interrupts on input `16 + n`, on every backend.
pub const MICROVM_VIRTIO_IRQ_BASE: u32 = 16;
/// Fixed distro virtio-blk interrupt: the input of window 3.
pub const MICROVM_VIRTIO_BLK_IRQ: u32 = 19;
/// Fixed virtio-blk interrupt for the writable scratch layer: the input of
/// window 6.
pub const MICROVM_VIRTIO_SCRATCH_BLK_IRQ: u32 = 22;
/// Fixed microVM virtio-console interrupt: the input of window 2.
pub const MICROVM_VIRTIO_CONSOLE_IRQ: u32 = 18;
/// Fixed microVM control virtio-console interrupt: the input of window 7.
pub const MICROVM_VIRTIO_CONTROL_CONSOLE_IRQ: u32 = 23;
/// Fixed interrupt of the microVM virtio-fs slot: the input of window 1.
pub const MICROVM_VIRTIO_FS_IRQ: u32 = 17;
/// Fixed microVM virtio-net interrupt: the input of window 0.
pub const MICROVM_VIRTIO_NET_IRQ: u32 = 16;
// The virtio 1.2 feature bits that the exact microVM feature masks name. The
// masks leave out `VIRTIO_F_ACCESS_PLATFORM` (bit 33), which the virtio
// transport offers every device, since the microVM has no IOMMU to translate a
// device's DMA, and the console size, `VIRTIO_CONSOLE_F_SIZE` (bit 0), which
// the virtio-console device offers with a size of 0 columns and 0 rows.
/// Indirect descriptors.
const VIRTIO_F_INDIRECT_DESC: u64 = 1 << 28;
/// Event-index notification suppression.
const VIRTIO_F_EVENT_IDX: u64 = 1 << 29;
/// A virtio 1.0 device.
const VIRTIO_F_VERSION_1: u64 = 1 << 32;
/// The NIC's MAC address.
const VIRTIO_NET_F_MAC: u64 = 1 << 5;
/// A per-request segment limit.
const VIRTIO_BLK_F_SEG_MAX: u64 = 1 << 2;
/// A read-only block device.
const VIRTIO_BLK_F_RO: u64 = 1 << 5;
/// The block device's logical block size.
const VIRTIO_BLK_F_BLK_SIZE: u64 = 1 << 6;
/// A write-back cache with explicit flush.
const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;
/// The block device's topology.
const VIRTIO_BLK_F_TOPOLOGY: u64 = 1 << 10;
/// The ring features of every microVM virtio device but the NIC: split
/// virtqueues with indirect descriptors and event-index notification
/// suppression, of a virtio 1.0 device.
const MICROVM_VIRTIO_SPLIT_RING_FEATURES: u64 =
    VIRTIO_F_INDIRECT_DESC | VIRTIO_F_EVENT_IDX | VIRTIO_F_VERSION_1;
/// Exact microVM virtio-net feature mask: MAC and virtio version 1.
pub const MICROVM_VIRTIO_NET_FEATURES: u64 = VIRTIO_NET_F_MAC | VIRTIO_F_VERSION_1;
/// Exact microVM virtio-fs feature mask: indirect descriptors, event index,
/// and virtio version 1.
pub const MICROVM_VIRTIO_FS_FEATURES: u64 = MICROVM_VIRTIO_SPLIT_RING_FEATURES;
/// Exact feature mask of both microVM virtio consoles, the boot console and
/// the control console: indirect descriptors, event index, and virtio version
/// 1.
pub const MICROVM_VIRTIO_CONSOLE_FEATURES: u64 = MICROVM_VIRTIO_SPLIT_RING_FEATURES;
/// Exact feature mask of the writable `scratch` virtio-blk role: the segment
/// limit, block size, flush, topology, indirect descriptors, event index, and
/// virtio version 1.
pub const MICROVM_VIRTIO_SCRATCH_BLK_FEATURES: u64 = VIRTIO_BLK_F_SEG_MAX
    | VIRTIO_BLK_F_BLK_SIZE
    | VIRTIO_BLK_F_FLUSH
    | VIRTIO_BLK_F_TOPOLOGY
    | MICROVM_VIRTIO_SPLIT_RING_FEATURES;
/// Exact feature mask of the read-only `distro` virtio-blk role: the
/// `scratch` role's features, and read-only.
pub const MICROVM_VIRTIO_DISTRO_BLK_FEATURES: u64 =
    MICROVM_VIRTIO_SCRATCH_BLK_FEATURES | VIRTIO_BLK_F_RO;
/// MicroVM client console reconnect timeout.
pub const MICROVM_CONSOLE_RECONNECT_TIMEOUT_MS: u64 = 5_000;
/// Resource identity of the microVM control virtio-console device.
pub const MICROVM_VIRTIO_CONTROL_CONSOLE_ID: &str = "virtio-control-console";
/// Host-owned kernel command-line token identifying the control tty.
pub const MICROVM_CONTROL_TTY_COMMAND_LINE: &str = "nvx_control_tty=hvc2";
/// Host-owned kernel command-line token asking the guest to announce its TCP
/// and UDP listeners for private-network ingress; see
/// [`net_backend_resources::ingress`].
pub const MICROVM_INGRESS_COMMAND_LINE_TOKEN: &str = "virtnet_ingress=allow";
/// Host-owned kernel command-line token asking the guest to announce its TCP
/// and UDP listeners for host-loopback ingress alone, which publishes them on
/// host loopback; see [`net_backend_resources::ingress`].
pub const MICROVM_HOST_LOOPBACK_INGRESS_COMMAND_LINE_TOKEN: &str = "virtnet_ingress=host-loopback";
/// MicroVM virtio MMIO reservations in stable device order.
///
/// Each slot keeps its place whether or not the slots before it are present.
/// The windows at `0xd0004000` and `0xd0005000` are unassigned, as are their
/// IOAPIC inputs 20 and 21 and the shared-status words at offsets `0x10` and
/// `0x14`.
pub const MICROVM_VIRTIO_MMIO_BASES: [u64; 6] = [
    MICROVM_VIRTIO_NET_MMIO_BASE,
    MICROVM_VIRTIO_FS_MMIO_BASE,
    MICROVM_VIRTIO_CONSOLE_MMIO_BASE,
    MICROVM_VIRTIO_BLK_MMIO_BASE,
    MICROVM_VIRTIO_SCRATCH_BLK_MMIO_BASE,
    MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE,
];

/// The fixed microVM virtio-fs slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MicrovmFilesystemSlot {
    /// Stable identity of the slot's device and host attachment.
    pub stable_id: &'static str,
    /// Guest-visible virtio-fs mount tag.
    pub tag: &'static str,
    /// Base of the slot's virtio-mmio transport window.
    pub mmio_base: u64,
    /// The slot's edge-triggered interrupt.
    pub irq: u32,
}

impl MicrovmFilesystemSlot {
    /// Returns the `virtio_mmio.device=` token that discovers this slot.
    pub fn discovery_token(&self) -> String {
        format!(
            "virtio_mmio.device={MICROVM_VIRTIO_MMIO_LEN:#x}@{:#x}:{}",
            self.mmio_base, self.irq
        )
    }
}

/// The fixed microVM virtio-fs slots: the microVM has one. A cold boot always
/// exposes it, dormant when no filesystem is attached. Several host
/// directories share it as the children of one aggregate filesystem.
pub const MICROVM_FILESYSTEM_SLOTS: [MicrovmFilesystemSlot; 1] = [MicrovmFilesystemSlot {
    stable_id: "fs:microvm0",
    tag: "microvm",
    mmio_base: MICROVM_VIRTIO_FS_MMIO_BASE,
    irq: MICROVM_VIRTIO_FS_IRQ,
}];
/// Fixed sandbox virtio-blk MMIO slots in role order.
pub const MICROVM_VIRTIO_SANDBOX_BLOCK_MMIO_BASES: [u64; 2] = [
    MICROVM_VIRTIO_BLK_MMIO_BASE,
    MICROVM_VIRTIO_SCRATCH_BLK_MMIO_BASE,
];
/// Guest-physical base of the shared virtio interrupt-status page.
pub const MICROVM_SHARED_STATUS_PAGE_GPA: u64 = 0x3_0000;
/// Size of the shared virtio interrupt-status page.
pub const MICROVM_SHARED_STATUS_PAGE_SIZE: u64 = 0x1000;
/// Shared-status offset for virtio-net.
pub const MICROVM_VIRTIO_NET_STATUS_OFFSET: u64 = 0x00;
/// Shared-status offset for virtio-fs.
pub const MICROVM_VIRTIO_FS_STATUS_OFFSET: u64 = 0x04;
/// Shared-status offset for virtio-console.
pub const MICROVM_VIRTIO_CONSOLE_STATUS_OFFSET: u64 = 0x08;
/// Shared-status offset for the distro virtio-blk slot.
pub const MICROVM_VIRTIO_DISTRO_BLK_STATUS_OFFSET: u64 = 0x0c;
/// Shared-status offset for the scratch virtio-blk slot.
pub const MICROVM_VIRTIO_SCRATCH_BLK_STATUS_OFFSET: u64 = 0x18;
/// Shared-status offset for the dedicated control virtio-console.
pub const MICROVM_VIRTIO_CONTROL_CONSOLE_STATUS_OFFSET: u64 = 0x1c;

/// Returns the shared interrupt-status word for a fixed virtio-mmio slot.
pub const fn microvm_virtio_status_gpa(mmio_base: u64) -> Option<u64> {
    let offset = match mmio_base {
        MICROVM_VIRTIO_NET_MMIO_BASE => MICROVM_VIRTIO_NET_STATUS_OFFSET,
        MICROVM_VIRTIO_FS_MMIO_BASE => MICROVM_VIRTIO_FS_STATUS_OFFSET,
        MICROVM_VIRTIO_CONSOLE_MMIO_BASE => MICROVM_VIRTIO_CONSOLE_STATUS_OFFSET,
        MICROVM_VIRTIO_BLK_MMIO_BASE => MICROVM_VIRTIO_DISTRO_BLK_STATUS_OFFSET,
        MICROVM_VIRTIO_SCRATCH_BLK_MMIO_BASE => MICROVM_VIRTIO_SCRATCH_BLK_STATUS_OFFSET,
        MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE => MICROVM_VIRTIO_CONTROL_CONSOLE_STATUS_OFFSET,
        _ => return None,
    };
    Some(MICROVM_SHARED_STATUS_PAGE_GPA + offset)
}

/// Returns the edge-triggered interrupt, the IOAPIC input, of a fixed
/// virtio-mmio slot.
pub const fn microvm_virtio_irq(mmio_base: u64) -> Option<u32> {
    Some(match mmio_base {
        MICROVM_VIRTIO_NET_MMIO_BASE => MICROVM_VIRTIO_NET_IRQ,
        MICROVM_VIRTIO_FS_MMIO_BASE => MICROVM_VIRTIO_FS_IRQ,
        MICROVM_VIRTIO_CONSOLE_MMIO_BASE => MICROVM_VIRTIO_CONSOLE_IRQ,
        MICROVM_VIRTIO_BLK_MMIO_BASE => MICROVM_VIRTIO_BLK_IRQ,
        MICROVM_VIRTIO_SCRATCH_BLK_MMIO_BASE => MICROVM_VIRTIO_SCRATCH_BLK_IRQ,
        MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE => MICROVM_VIRTIO_CONTROL_CONSOLE_IRQ,
        _ => return None,
    })
}

/// Fixed virtio slot/source index, before the ARM GIC bridge adds its SPI base.
pub const fn microvm_virtio_slot_index(mmio_base: u64) -> Option<u32> {
    match microvm_virtio_irq(mmio_base) {
        Some(irq) => Some(irq - MICROVM_VIRTIO_IRQ_BASE),
        None => None,
    }
}
/// The microVM publishes no level-triggered virtio IRQs in its MP table.
pub const MICROVM_LEVEL_TRIGGERED_IRQS: [u32; 0] = [];
/// The inputs of the microVM's IOAPIC, the generic IOAPIC of its chipset,
/// every one of which its MP table routes: the first 16 carry the ISA IRQs,
/// which the PIC also sees, and the IOAPIC alone sees inputs 16 through 23,
/// which the virtio-mmio slots use.
pub const MICROVM_IOAPIC_INPUTS: u8 = chipset_resources::ioapic::IOAPIC_NUM_ENTRIES;

/// The stable role of a microVM sandbox block device.
#[derive(MeshPayload, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MicrovmSandboxBlockRole {
    /// The read-only base operating-system layer.
    Distro,
    /// The writable overlayfs upper and work directories.
    Scratch,
}

impl MicrovmSandboxBlockRole {
    /// Returns the canonical manifest and CLI name of this role.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Distro => "distro",
            Self::Scratch => "scratch",
        }
    }

    /// Returns the role's fixed virtio-mmio address.
    pub const fn mmio_base(self) -> u64 {
        MICROVM_VIRTIO_SANDBOX_BLOCK_MMIO_BASES[self.index()]
    }

    /// Returns the role's fixed interrupt.
    pub const fn irq(self) -> u32 {
        match self {
            Self::Distro => MICROVM_VIRTIO_BLK_IRQ,
            Self::Scratch => MICROVM_VIRTIO_SCRATCH_BLK_IRQ,
        }
    }

    /// Returns whether the role must be read-only.
    pub const fn is_read_only(self) -> bool {
        !matches!(self, Self::Scratch)
    }

    const fn index(self) -> usize {
        match self {
            Self::Distro => 0,
            Self::Scratch => 1,
        }
    }
}

/// Returns the exact virtio-blk feature mask of a sandbox role.
pub const fn microvm_sandbox_block_features(role: MicrovmSandboxBlockRole) -> u64 {
    match role {
        MicrovmSandboxBlockRole::Distro => MICROVM_VIRTIO_DISTRO_BLK_FEATURES,
        MicrovmSandboxBlockRole::Scratch => MICROVM_VIRTIO_SCRATCH_BLK_FEATURES,
    }
}

/// The immutable role and access mode of a microVM sandbox block device.
#[derive(MeshPayload, Clone, Copy, Debug, PartialEq, Eq)]
pub struct MicrovmSandboxBlockConfig {
    /// The fixed guest-visible role and transport location.
    pub role: MicrovmSandboxBlockRole,
    /// Whether writes are rejected by the VMM.
    pub read_only: bool,
}

/// The peers to which a microVM publishes the listeners that its guest
/// announces, which selects the host-owned token that asks the guest to
/// announce them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MicrovmIngress {
    /// Clients on the host's private networks and, with host-loopback access,
    /// the host itself; see [`MICROVM_INGRESS_COMMAND_LINE_TOKEN`].
    PrivateNetworks,
    /// The host alone, on host loopback; see
    /// [`MICROVM_HOST_LOOPBACK_INGRESS_COMMAND_LINE_TOKEN`].
    HostLoopback,
}

impl MicrovmIngress {
    /// Returns the host-owned token that asks the guest to announce its
    /// listeners for this ingress.
    pub const fn command_line_token(self) -> &'static str {
        match self {
            Self::PrivateNetworks => MICROVM_INGRESS_COMMAND_LINE_TOKEN,
            Self::HostLoopback => MICROVM_HOST_LOOPBACK_INGRESS_COMMAND_LINE_TOKEN,
        }
    }
}

/// Static guest-visible network identity for the microVM NIC.
#[derive(MeshPayload, Clone, Debug, PartialEq, Eq)]
pub struct MicrovmNetworkConfig {
    /// Required cross-platform host-network implementation contract.
    pub profile: MicrovmNetworkProfile,
    pub guest_ipv4: std::net::Ipv4Addr,
    pub prefix_length: u8,
    pub derived_gateway_ipv4: std::net::Ipv4Addr,
    pub guest_mac: MacAddress,
    pub gateway_mac: MacAddress,
    /// IPv6 identity of the dual-stack NIC, derived from the IPv4 identity.
    pub ipv6: MicrovmIpv6Config,
}

/// Unique local prefix that embeds a microVM's IPv4 identity in its IPv6
/// identity: the IPv4 address forms the last 32 bits of the IPv6 address.
pub const MICROVM_IPV6_PREFIX: std::net::Ipv6Addr =
    std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0);

/// Length of [`MICROVM_IPV6_PREFIX`].
pub const MICROVM_IPV6_PREFIX_LENGTH: u8 = 96;

/// IPv6 identity of a dual-stack microVM NIC.
///
/// The guest and gateway addresses embed their IPv4 addresses in
/// [`MICROVM_IPV6_PREFIX`], and the subnet is the IPv4 subnet in the same
/// prefix, so `10.0.0.2/24` with gateway `10.0.0.1` becomes `fd00::a00:2/120`
/// with gateway `fd00::a00:1`.
#[derive(MeshPayload, Clone, Copy, Debug, PartialEq, Eq)]
pub struct MicrovmIpv6Config {
    pub guest_ipv6: std::net::Ipv6Addr,
    pub prefix_length: u8,
    pub derived_gateway_ipv6: std::net::Ipv6Addr,
}

impl MicrovmIpv6Config {
    fn embedding(
        guest_ipv4: std::net::Ipv4Addr,
        prefix_length: u8,
        gateway_ipv4: std::net::Ipv4Addr,
    ) -> Self {
        let embed = |address: std::net::Ipv4Addr| {
            std::net::Ipv6Addr::from(
                u128::from(MICROVM_IPV6_PREFIX) | u128::from(address.to_bits()),
            )
        };
        Self {
            guest_ipv6: embed(guest_ipv4),
            prefix_length: MICROVM_IPV6_PREFIX_LENGTH + prefix_length,
            derived_gateway_ipv6: embed(gateway_ipv4),
        }
    }
}

/// Required host-network implementation contract for a microVM NIC.
///
/// Profiles are explicit so snapshots never silently acquire different host
/// networking semantics on another supported hypervisor.
#[derive(MeshPayload, Clone, Copy, Debug, PartialEq, Eq)]
pub enum MicrovmNetworkProfile {
    /// User-mode Consomme NAT on every supported host backend.
    Portable,
}

impl MicrovmNetworkProfile {
    /// Returns the stable command-line and snapshot spelling of this profile.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Portable => "portable",
        }
    }
}

/// Access policy for the microVM host filesystem.
#[derive(MeshPayload, Clone, Copy, Debug, PartialEq, Eq)]
pub enum MicrovmFilesystemAccess {
    /// Reject guest mutations before invoking host filesystem operations.
    ReadOnly,
    /// Permit the common cross-platform mutation contract.
    ReadWrite,
}

impl MicrovmFilesystemAccess {
    /// Returns the command-line spelling of this policy.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "ro",
            Self::ReadWrite => "rw",
        }
    }

    /// Returns whether host filesystem mutations are allowed.
    pub fn is_read_only(self) -> bool {
        matches!(self, Self::ReadOnly)
    }
}

/// Host identity that performs the guest's operations on the microVM
/// filesystem.
#[derive(MeshPayload, Clone, Copy, Debug, PartialEq, Eq)]
pub enum MicrovmFilesystemOwner {
    /// Run every operation as the VMM process.
    Vmm,
    /// Run each operation as its guest caller's UID and GID, with UID 0 and
    /// GID 0 squashed to the owner of the export root. Linux only.
    Caller,
}

impl MicrovmFilesystemOwner {
    /// Returns the command-line and snapshot spelling of this mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vmm => "vmm",
            Self::Caller => "caller",
        }
    }

    /// Returns whether operations run as their guest callers.
    pub fn is_caller(self) -> bool {
        matches!(self, Self::Caller)
    }
}

/// Guest-visible configuration for the microVM virtio-fs device.
///
/// The filesystem is either a single host directory, with its own access
/// policy, or an aggregate whose synthetic, read-only root lists one named
/// directory or file per child, each with its own access mode. An aggregate
/// has no policy paths of its own, and it is read-write when any child is.
#[derive(MeshPayload, Clone, Debug, PartialEq, Eq)]
pub struct MicrovmFilesystemConfig {
    /// Absolute guest path at which the initramfs mounts the filesystem.
    pub guest_mount_target: String,
    /// Snapshot-authoritative access policy.
    pub access: MicrovmFilesystemAccess,
    /// Canonical host-relative paths hidden by the virtio-fs server.
    pub denied_paths: Vec<String>,
    /// Canonical host-relative paths inside denied paths that the virtio-fs
    /// server exposes again.
    pub allowed_paths: Vec<String>,
    /// Canonical host-relative paths that are the only parts of a read-write
    /// filesystem that the guest can modify; none makes all of it writable.
    pub writable_paths: Vec<String>,
    /// Snapshot-authoritative host identity of guest operations, which
    /// applies to every child of an aggregate.
    pub owner: MicrovmFilesystemOwner,
    /// The children of an aggregate, in order; empty for a single directory.
    pub children: Vec<MicrovmFilesystemChildConfig>,
}

/// The largest number of children of a microVM aggregate filesystem.
pub const MICROVM_FILESYSTEM_MAX_CHILDREN: usize = 256;
/// The longest name of a child of a microVM aggregate filesystem, in bytes.
pub const MICROVM_FILESYSTEM_MAX_CHILD_NAME: usize = 64;
/// The largest combined size of the policy paths of every child of a microVM
/// aggregate filesystem, in bytes, which bounds its snapshot contract.
pub const MICROVM_FILESYSTEM_MAX_AGGREGATE_POLICY_BYTES: usize = 128 * 1024;

/// What a child of a microVM aggregate filesystem exposes.
#[derive(MeshPayload, Clone, Copy, Debug, PartialEq, Eq)]
pub enum MicrovmFilesystemChildKind {
    /// A host directory, which the child's directory lists.
    Directory,
    /// A regular host file, which is the child itself. Nothing else in the
    /// file's host directory is exposed.
    File,
}

impl MicrovmFilesystemChildKind {
    /// Returns the spelling of this kind in messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::File => "file",
        }
    }
}

/// Guest-visible configuration of one host directory or regular file that a
/// microVM aggregate filesystem exposes as a named child of its synthetic
/// root.
#[derive(MeshPayload, Clone, Debug, PartialEq, Eq)]
pub struct MicrovmFilesystemChildConfig {
    /// Name of the child under the aggregate's root.
    pub name: String,
    /// Snapshot-authoritative kind of the child.
    pub kind: MicrovmFilesystemChildKind,
    /// Snapshot-authoritative access policy of the child.
    pub access: MicrovmFilesystemAccess,
    /// Canonical child-relative paths hidden by the virtio-fs server.
    pub denied_paths: Vec<String>,
    /// Canonical child-relative paths inside denied paths that the virtio-fs
    /// server exposes again.
    pub allowed_paths: Vec<String>,
    /// Canonical child-relative paths that are the only parts of a read-write
    /// child that the guest can modify; none makes all of it writable.
    pub writable_paths: Vec<String>,
}

impl MicrovmFilesystemChildConfig {
    /// Validates and constructs a child named `name`, which must be 1 to
    /// [`MICROVM_FILESYSTEM_MAX_CHILD_NAME`] ASCII letters, digits, `.`, `_`,
    /// or `-`, other than `.` and `..`.
    pub fn new(
        name: String,
        access: MicrovmFilesystemAccess,
    ) -> Result<Self, InvalidMicrovmFilesystemConfig> {
        if name.is_empty()
            || name.len() > MICROVM_FILESYSTEM_MAX_CHILD_NAME
            || matches!(name.as_str(), "." | "..")
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(InvalidMicrovmFilesystemConfig::InvalidChildName(name));
        }
        Ok(Self {
            name,
            kind: MicrovmFilesystemChildKind::Directory,
            access,
            denied_paths: Vec::new(),
            allowed_paths: Vec::new(),
            writable_paths: Vec::new(),
        })
    }

    /// Validates and constructs a child named `name`, like [`Self::new`],
    /// that exposes a regular host file rather than a directory. Its access
    /// mode applies to the file, which has no policy paths.
    pub fn new_file(
        name: String,
        access: MicrovmFilesystemAccess,
    ) -> Result<Self, InvalidMicrovmFilesystemConfig> {
        Ok(Self {
            kind: MicrovmFilesystemChildKind::File,
            ..Self::new(name, access)?
        })
    }

    /// Returns whether the child exposes a regular host file.
    pub fn is_file(&self) -> bool {
        matches!(self.kind, MicrovmFilesystemChildKind::File)
    }

    /// Adds the complete access policy of the child, with the rules of
    /// [`MicrovmFilesystemConfig::with_access_policy`]. A child that exposes
    /// a file has none.
    pub fn with_access_policy(
        mut self,
        denied_paths: Vec<String>,
        allowed_paths: Vec<String>,
        writable_paths: Vec<String>,
    ) -> Result<Self, InvalidMicrovmFilesystemConfig> {
        if self.is_file()
            && !(denied_paths.is_empty() && allowed_paths.is_empty() && writable_paths.is_empty())
        {
            return Err(InvalidMicrovmFilesystemConfig::FileChildPolicyPaths(
                self.name,
            ));
        }
        validate_microvm_filesystem_access_policy(
            self.access,
            &denied_paths,
            &allowed_paths,
            &writable_paths,
        )?;
        self.denied_paths = denied_paths;
        self.allowed_paths = allowed_paths;
        self.writable_paths = writable_paths;
        Ok(self)
    }
}

/// A kind of path in the access policy of a microVM filesystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MicrovmFilesystemPathKind {
    /// A path hidden from the guest.
    Denied,
    /// A path inside a denied path that the guest can reach again.
    Allowed,
    /// One of the only paths that the guest can modify.
    Writable,
}

impl std::fmt::Display for MicrovmFilesystemPathKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Denied => "denied",
            Self::Allowed => "allowed",
            Self::Writable => "writable",
        })
    }
}

/// Returns whether the canonical relative path `inner` equals or is inside the
/// canonical relative path `outer`. The empty path is the root, which contains
/// every path.
fn policy_path_contains(outer: &str, inner: &str) -> bool {
    outer.is_empty()
        || inner
            .strip_prefix(outer)
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'))
}

/// Returns whether the nearest denied or allowed path that contains `path` is
/// a denied path (`Some(true)`), an allowed path (`Some(false)`), or neither.
/// `path` itself counts only when `inclusive`.
fn nearest_policy_rule(
    path: &str,
    denied: &[String],
    allowed: &[String],
    inclusive: bool,
) -> Option<bool> {
    denied
        .iter()
        .map(|rule| (rule, true))
        .chain(allowed.iter().map(|rule| (rule, false)))
        .filter(|(rule, _)| (inclusive || *rule != path) && policy_path_contains(rule, path))
        .max_by_key(|(rule, _)| rule.len())
        .map(|(_, denied)| denied)
}

/// Validates one list of canonical, host-relative policy paths in lexical
/// order, without regard to the filesystem's other policy paths. A denied path
/// may be empty, which names the root.
pub fn validate_microvm_filesystem_policy_paths(
    kind: MicrovmFilesystemPathKind,
    paths: &[String],
) -> Result<(), InvalidMicrovmFilesystemConfig> {
    if paths.len() > 128 {
        return Err(InvalidMicrovmFilesystemConfig::TooManyPolicyPaths(kind));
    }
    let total_bytes = paths
        .iter()
        .try_fold(0usize, |total, path| total.checked_add(path.len()))
        .ok_or(InvalidMicrovmFilesystemConfig::PolicyPathsTooLarge(kind))?;
    if total_bytes > 16 * 1024 {
        return Err(InvalidMicrovmFilesystemConfig::PolicyPathsTooLarge(kind));
    }
    for path in paths {
        if path.is_empty() && kind == MicrovmFilesystemPathKind::Denied {
            continue;
        }
        // A name may contain spaces, but not begin or end with one.
        if path.is_empty()
            || path.len() > 4096
            || path.starts_with('/')
            || path.ends_with('/')
            || path.chars().any(|character| {
                (character.is_whitespace() && character != ' ')
                    || matches!(character, '\0' | '\\' | ':')
            })
            || path.split('/').any(|component| {
                component.is_empty()
                    || matches!(component, "." | "..")
                    || component.starts_with(' ')
                    || component.ends_with(' ')
            })
        {
            return Err(InvalidMicrovmFilesystemConfig::InvalidPolicyPath(
                kind,
                path.clone(),
            ));
        }
    }
    if paths.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(InvalidMicrovmFilesystemConfig::NonCanonicalPolicyPaths(
            kind,
        ));
    }
    Ok(())
}

/// Validates the complete access policy of a filesystem or aggregate child
/// with access mode `access`; see
/// [`MicrovmFilesystemConfig::with_access_policy`].
fn validate_microvm_filesystem_access_policy(
    access: MicrovmFilesystemAccess,
    denied_paths: &[String],
    allowed_paths: &[String],
    writable_paths: &[String],
) -> Result<(), InvalidMicrovmFilesystemConfig> {
    validate_microvm_filesystem_policy_paths(MicrovmFilesystemPathKind::Denied, denied_paths)?;
    validate_microvm_filesystem_policy_paths(MicrovmFilesystemPathKind::Allowed, allowed_paths)?;
    validate_microvm_filesystem_policy_paths(MicrovmFilesystemPathKind::Writable, writable_paths)?;
    if denied_paths.iter().any(String::is_empty) && allowed_paths.is_empty() {
        return Err(InvalidMicrovmFilesystemConfig::HiddenRootWithoutAllowedPaths);
    }
    for path in denied_paths {
        if nearest_policy_rule(path, denied_paths, allowed_paths, false) == Some(true) {
            return Err(InvalidMicrovmFilesystemConfig::OverlappingDeniedPaths);
        }
    }
    for path in allowed_paths {
        if denied_paths.contains(path)
            || nearest_policy_rule(path, denied_paths, allowed_paths, false) != Some(true)
        {
            return Err(InvalidMicrovmFilesystemConfig::MisplacedAllowedPath(
                path.clone(),
            ));
        }
    }
    if access.is_read_only() && !writable_paths.is_empty() {
        return Err(InvalidMicrovmFilesystemConfig::ReadOnlyWritablePaths);
    }
    for (index, path) in writable_paths.iter().enumerate() {
        if writable_paths
            .iter()
            .enumerate()
            .any(|(other_index, other)| other_index != index && policy_path_contains(other, path))
        {
            return Err(InvalidMicrovmFilesystemConfig::OverlappingWritablePaths);
        }
        if nearest_policy_rule(path, denied_paths, allowed_paths, true) == Some(true) {
            return Err(InvalidMicrovmFilesystemConfig::HiddenWritablePath(
                path.clone(),
            ));
        }
    }
    Ok(())
}

/// Validates a canonical absolute guest mount target.
fn validate_microvm_guest_mount_target(
    guest_mount_target: &str,
) -> Result<(), InvalidMicrovmFilesystemConfig> {
    if guest_mount_target.is_empty()
        || !guest_mount_target.starts_with('/')
        || guest_mount_target == "/"
        || guest_mount_target.len() > 4096
        || guest_mount_target
            .chars()
            .any(|character| character.is_whitespace() || matches!(character, '\0' | '\\' | '='))
        || guest_mount_target
            .split('/')
            .skip(1)
            .any(|component| component.is_empty() || matches!(component, "." | ".."))
    {
        return Err(InvalidMicrovmFilesystemConfig::InvalidGuestTarget(
            guest_mount_target.to_owned(),
        ));
    }
    Ok(())
}

impl MicrovmFilesystemConfig {
    /// Validates and constructs the microVM filesystem configuration.
    pub fn new(
        guest_mount_target: String,
        access: MicrovmFilesystemAccess,
    ) -> Result<Self, InvalidMicrovmFilesystemConfig> {
        validate_microvm_guest_mount_target(&guest_mount_target)?;
        Ok(Self {
            guest_mount_target,
            access,
            denied_paths: Vec::new(),
            allowed_paths: Vec::new(),
            writable_paths: Vec::new(),
            owner: MicrovmFilesystemOwner::Vmm,
            children: Vec::new(),
        })
    }

    /// Validates and constructs an aggregate filesystem with `children`, in
    /// the order in which the guest lists them. Their names must be unique,
    /// and their policy paths must not exceed
    /// [`MICROVM_FILESYSTEM_MAX_AGGREGATE_POLICY_BYTES`] in total.
    pub fn new_aggregate(
        guest_mount_target: String,
        children: Vec<MicrovmFilesystemChildConfig>,
    ) -> Result<Self, InvalidMicrovmFilesystemConfig> {
        validate_microvm_guest_mount_target(&guest_mount_target)?;
        if children.is_empty() || children.len() > MICROVM_FILESYSTEM_MAX_CHILDREN {
            return Err(InvalidMicrovmFilesystemConfig::InvalidChildCount);
        }
        let mut policy_bytes = 0usize;
        for (index, child) in children.iter().enumerate() {
            if children[..index]
                .iter()
                .any(|other| other.name == child.name)
            {
                return Err(InvalidMicrovmFilesystemConfig::DuplicateChildName(
                    child.name.clone(),
                ));
            }
            policy_bytes = child
                .denied_paths
                .iter()
                .chain(&child.allowed_paths)
                .chain(&child.writable_paths)
                .try_fold(policy_bytes, |total, path| total.checked_add(path.len()))
                .filter(|total| *total <= MICROVM_FILESYSTEM_MAX_AGGREGATE_POLICY_BYTES)
                .ok_or(InvalidMicrovmFilesystemConfig::AggregatePolicyPathsTooLarge)?;
        }
        Ok(Self {
            guest_mount_target,
            access: if children.iter().all(|child| child.access.is_read_only()) {
                MicrovmFilesystemAccess::ReadOnly
            } else {
                MicrovmFilesystemAccess::ReadWrite
            },
            denied_paths: Vec::new(),
            allowed_paths: Vec::new(),
            writable_paths: Vec::new(),
            owner: MicrovmFilesystemOwner::Vmm,
            children,
        })
    }

    /// Returns whether the filesystem is an aggregate.
    pub fn is_aggregate(&self) -> bool {
        !self.children.is_empty()
    }

    /// Selects the host identity that performs the guest's operations.
    pub fn with_owner(mut self, owner: MicrovmFilesystemOwner) -> Self {
        self.owner = owner;
        self
    }

    /// Adds a canonical, non-overlapping denied-path policy.
    pub fn with_denied_paths(
        self,
        denied_paths: Vec<String>,
    ) -> Result<Self, InvalidMicrovmFilesystemConfig> {
        self.with_access_policy(denied_paths, Vec::new(), Vec::new())
    }

    /// Adds the complete access policy of the filesystem, as canonical
    /// host-relative paths in lexical order.
    ///
    /// Denied paths hide subtrees, and allowed paths expose subtrees of denied
    /// paths again. The nearest denied or allowed path that contains a denied
    /// path must be an allowed path, if any, and the nearest one that contains
    /// an allowed path must be a denied path. Writable paths, when present, are
    /// the only parts of a read-write filesystem that the guest can modify; they
    /// must not overlap or be inside a denied path that no allowed path exposes.
    /// An aggregate's policy belongs to its children, so it has none.
    pub fn with_access_policy(
        mut self,
        denied_paths: Vec<String>,
        allowed_paths: Vec<String>,
        writable_paths: Vec<String>,
    ) -> Result<Self, InvalidMicrovmFilesystemConfig> {
        if self.is_aggregate()
            && !(denied_paths.is_empty() && allowed_paths.is_empty() && writable_paths.is_empty())
        {
            return Err(InvalidMicrovmFilesystemConfig::AggregatePolicyPaths);
        }
        validate_microvm_filesystem_access_policy(
            self.access,
            &denied_paths,
            &allowed_paths,
            &writable_paths,
        )?;
        self.denied_paths = denied_paths;
        self.allowed_paths = allowed_paths;
        self.writable_paths = writable_paths;
        Ok(self)
    }

    /// Returns the pinned guest bootstrap command-line tokens of this
    /// filesystem when it is attached to `slot`. An aggregate adds
    /// `virtfs_aggregate=1`, so the guest can tell its root, which lists the
    /// children, from a single shared directory.
    pub fn command_line_fragment(&self, slot: &MicrovmFilesystemSlot) -> String {
        format!(
            "virtfs_dir={} virtfs_tag={} virtfs_mode={}{}",
            self.guest_mount_target,
            slot.tag,
            self.access.as_str(),
            if self.is_aggregate() {
                " virtfs_aggregate=1"
            } else {
                ""
            }
        )
    }
}

/// Validates the filesystems attached to the microVM virtio-fs slot: at most
/// one, since several host directories share the slot as an aggregate.
pub fn validate_microvm_filesystems(
    filesystems: &[MicrovmFilesystemConfig],
) -> Result<(), InvalidMicrovmFilesystemConfig> {
    if filesystems.len() > MICROVM_FILESYSTEM_SLOTS.len() {
        return Err(InvalidMicrovmFilesystemConfig::TooManyFilesystems);
    }
    Ok(())
}

/// Error returned for an invalid microVM filesystem specification.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvalidMicrovmFilesystemConfig {
    /// The guest mount target is not a canonical absolute Linux path.
    #[error(
        "invalid guest mount target '{0}': expected an absolute non-root Linux path without empty, dot, parent, whitespace, backslash, or '=' components"
    )]
    InvalidGuestTarget(String),
    /// A policy path was not a canonical relative path.
    #[error(
        "invalid {0} path '{1}': expected a relative path without empty, dot, or parent components, backslashes, colons, or whitespace other than spaces inside names"
    )]
    InvalidPolicyPath(MicrovmFilesystemPathKind, String),
    /// A policy-path list exceeded its count bound.
    #[error("microVM filesystem permits at most 128 {0} paths")]
    TooManyPolicyPaths(MicrovmFilesystemPathKind),
    /// A policy-path list exceeded its aggregate byte bound.
    #[error("microVM filesystem {0} paths exceed the 16-KiB aggregate limit")]
    PolicyPathsTooLarge(MicrovmFilesystemPathKind),
    /// A policy-path list was not unique and in canonical lexical order.
    #[error("microVM filesystem {0} paths are not in canonical order")]
    NonCanonicalPolicyPaths(MicrovmFilesystemPathKind),
    /// A denied path was inside another denied path, with no allowed path
    /// between them.
    #[error("microVM filesystem denied paths overlap without an allowed path between them")]
    OverlappingDeniedPaths,
    /// An allowed path was not inside a denied path, or was inside another
    /// allowed path with no denied path between them.
    #[error(
        "microVM filesystem allowed path '{0}' must be inside a denied path, with no other allowed path between them"
    )]
    MisplacedAllowedPath(String),
    /// A read-only filesystem had writable paths.
    #[error("a read-only microVM filesystem cannot have writable paths")]
    ReadOnlyWritablePaths,
    /// One writable path contained another.
    #[error("microVM filesystem writable paths overlap")]
    OverlappingWritablePaths,
    /// A writable path was inside a denied path that no allowed path exposes.
    #[error("microVM filesystem writable path '{0}' is hidden by a denied path")]
    HiddenWritablePath(String),
    /// The root was a denied path, but no allowed path exposes part of it.
    #[error("a microVM filesystem can hide its root only to expose allowed paths inside it")]
    HiddenRootWithoutAllowedPaths,
    /// More than one filesystem was attached to the microVM's virtio-fs slot.
    #[error(
        "microVM permits one filesystem; attach several host directories as the children of an aggregate"
    )]
    TooManyFilesystems,
    /// An aggregate child's name was not a valid child name.
    #[error(
        "invalid microVM aggregate child name '{0}': expected 1 to {MICROVM_FILESYSTEM_MAX_CHILD_NAME} ASCII letters, digits, '.', '_', or '-', other than '.' and '..'"
    )]
    InvalidChildName(String),
    /// Two aggregate children had the same name.
    #[error("microVM aggregate child name '{0}' is not unique")]
    DuplicateChildName(String),
    /// An aggregate had no children or too many.
    #[error(
        "microVM aggregate filesystem requires 1 to {MICROVM_FILESYSTEM_MAX_CHILDREN} children"
    )]
    InvalidChildCount,
    /// The policy paths of an aggregate's children exceeded their combined
    /// byte bound.
    #[error(
        "microVM aggregate policy paths exceed the {MICROVM_FILESYSTEM_MAX_AGGREGATE_POLICY_BYTES}-byte aggregate limit"
    )]
    AggregatePolicyPathsTooLarge,
    /// An aggregate had policy paths of its own.
    #[error("a microVM aggregate filesystem has no policy paths of its own; its children do")]
    AggregatePolicyPaths,
    /// An aggregate child that exposes a file had policy paths.
    #[error(
        "microVM aggregate child '{0}' exposes a regular file, which takes no denied, allowed, or writable paths; its access mode applies to the whole file"
    )]
    FileChildPolicyPaths(String),
}

impl MicrovmNetworkConfig {
    /// Returns the subnet mask derived from `prefix_length`.
    pub fn netmask(&self) -> std::net::Ipv4Addr {
        std::net::Ipv4Addr::from(u32::MAX << (32 - self.prefix_length))
    }

    /// Returns whether `address` is one of this identity's gateway addresses.
    pub fn is_gateway(&self, address: std::net::IpAddr) -> bool {
        match address {
            std::net::IpAddr::V4(address) => address == self.derived_gateway_ipv4,
            std::net::IpAddr::V6(address) => address == self.ipv6.derived_gateway_ipv6,
        }
    }

    /// Binds `mode` to this identity: its IPv4 and IPv6 identities.
    pub fn bind_egress_policy(
        &self,
        mode: net_backend_resources::egress::EgressPolicyMode,
    ) -> Result<
        net_backend_resources::egress::EgressPolicy,
        net_backend_resources::egress::InvalidEgressPolicy,
    > {
        let policy = net_backend_resources::egress::EgressPolicy::bind(
            self.guest_ipv4,
            self.prefix_length,
            self.guest_mac,
            self.derived_gateway_ipv4,
            mode,
        )?;
        policy.with_ipv6(
            self.ipv6.guest_ipv6,
            self.ipv6.prefix_length,
            self.ipv6.derived_gateway_ipv6,
        )
    }

    /// Returns the pinned NVX guest-bootstrap command-line tokens.
    pub fn command_line_fragment(&self) -> String {
        self.command_line_fragment_with_dns(None)
    }

    /// Returns the pinned bootstrap tokens, naming `gateway_dns`, one of this
    /// identity's gateway addresses, as the guest's DNS server.
    pub fn command_line_fragment_with_dns(&self, gateway_dns: Option<std::net::IpAddr>) -> String {
        self.command_line_fragment_with(gateway_dns, None)
    }

    /// Returns the pinned bootstrap tokens, naming `gateway_dns`, one of this
    /// identity's gateway addresses, as the guest's DNS server and, with
    /// `ingress`, asking the guest to announce its listeners with
    /// [`MicrovmIngress::command_line_token`].
    pub fn command_line_fragment_with(
        &self,
        gateway_dns: Option<std::net::IpAddr>,
        ingress: Option<MicrovmIngress>,
    ) -> String {
        let dns = gateway_dns.map_or_else(String::new, |server| format!(" virtnet_dns={server}"));
        let ipv6 = format!(
            " virtnet_ip6={}/{} virtnet_gw6={}",
            self.ipv6.guest_ipv6, self.ipv6.prefix_length, self.ipv6.derived_gateway_ipv6
        );
        let ingress = ingress.map_or_else(String::new, |ingress| {
            format!(" {}", ingress.command_line_token())
        });
        format!(
            "virtnet_ip={} virtnet_mask={} virtnet_gw={}{}{}{}",
            self.guest_ipv4,
            self.netmask(),
            self.derived_gateway_ipv4,
            dns,
            ipv6,
            ingress,
        )
    }

    fn derive_mac(address: std::net::Ipv4Addr) -> MacAddress {
        let [_, second, third, fourth] = address.octets();
        MacAddress::new([0x52, 0x54, 0x00, second, third, fourth])
    }
}

/// Error returned for an invalid microVM static network specification.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvalidMicrovmNetworkConfig {
    #[error("expected <IPv4>/<prefix>, for example 10.0.0.2/24")]
    InvalidFormat,
    #[error("invalid IPv4 address '{0}'")]
    InvalidAddress(String),
    #[error("invalid IPv4 prefix '{0}'")]
    InvalidPrefix(String),
    #[error("IPv4 prefix /{0} is outside the supported range /1 through /30")]
    PrefixOutOfRange(u8),
    #[error("guest IPv4 address {0} is the subnet network address")]
    NetworkAddress(std::net::Ipv4Addr),
    #[error("guest IPv4 address {0} is the subnet broadcast address")]
    BroadcastAddress(std::net::Ipv4Addr),
    #[error("guest IPv4 address {0} collides with the derived gateway")]
    GatewayCollision(std::net::Ipv4Addr),
}

/// IPv4 prefix lengths of a microVM network identity: those that
/// [`MicrovmNetworkConfig`]'s `FromStr` accepts, and those that
/// [`validate_machine_config`] accepts in an identity that no parser checked.
const MICROVM_NETWORK_PREFIX_LENGTHS: std::ops::RangeInclusive<u8> = 1..=30;

impl std::str::FromStr for MicrovmNetworkConfig {
    type Err = InvalidMicrovmNetworkConfig;

    fn from_str(spec: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = spec
            .split_once('/')
            .filter(|(_, prefix)| !prefix.contains('/'))
            .ok_or(InvalidMicrovmNetworkConfig::InvalidFormat)?;
        let guest_ipv4 = address
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| InvalidMicrovmNetworkConfig::InvalidAddress(address.to_owned()))?;
        let prefix_length = prefix
            .parse::<u8>()
            .map_err(|_| InvalidMicrovmNetworkConfig::InvalidPrefix(prefix.to_owned()))?;
        if !MICROVM_NETWORK_PREFIX_LENGTHS.contains(&prefix_length) {
            return Err(InvalidMicrovmNetworkConfig::PrefixOutOfRange(prefix_length));
        }

        let mask = u32::MAX << (32 - prefix_length);
        let guest = u32::from(guest_ipv4);
        let network = guest & mask;
        let broadcast = network | !mask;
        if guest == network {
            return Err(InvalidMicrovmNetworkConfig::NetworkAddress(guest_ipv4));
        }
        if guest == broadcast {
            return Err(InvalidMicrovmNetworkConfig::BroadcastAddress(guest_ipv4));
        }

        let derived_gateway_ipv4 = std::net::Ipv4Addr::from(network + 1);
        if guest_ipv4 == derived_gateway_ipv4 {
            return Err(InvalidMicrovmNetworkConfig::GatewayCollision(guest_ipv4));
        }

        Ok(Self {
            profile: MicrovmNetworkProfile::Portable,
            guest_ipv4,
            prefix_length,
            derived_gateway_ipv4,
            guest_mac: Self::derive_mac(guest_ipv4),
            gateway_mac: Self::derive_mac(derived_gateway_ipv4),
            ipv6: MicrovmIpv6Config::embedding(guest_ipv4, prefix_length, derived_gateway_ipv4),
        })
    }
}

fn validate_microvm_virtio_reservations() -> anyhow::Result<()> {
    let bases = &MICROVM_VIRTIO_MMIO_BASES;
    for (index, base) in bases.iter().copied().enumerate() {
        let end = base
            .checked_add(MICROVM_VIRTIO_MMIO_LEN)
            .ok_or_else(|| anyhow::anyhow!("microVM virtio MMIO reservation overflows"))?;
        anyhow::ensure!(
            base >= 0xc000_0000 && end <= 0x1_0000_0000,
            "microVM virtio MMIO reservation {index} is outside the fixed aperture"
        );
        if let Some(next) = bases.get(index + 1) {
            anyhow::ensure!(end <= *next, "microVM virtio MMIO reservations overlap");
        }
    }
    let mut previous_status_gpa = None;
    for base in bases {
        let status_gpa = microvm_virtio_status_gpa(*base).ok_or_else(|| {
            anyhow::anyhow!("microVM virtio MMIO slot {base:#x} has no shared-status word")
        })?;
        anyhow::ensure!(
            status_gpa.is_multiple_of(size_of::<u32>() as u64)
                && status_gpa >= MICROVM_SHARED_STATUS_PAGE_GPA
                && status_gpa + size_of::<u32>() as u64
                    <= MICROVM_SHARED_STATUS_PAGE_GPA + MICROVM_SHARED_STATUS_PAGE_SIZE,
            "microVM shared-status word for slot {base:#x} is outside the reserved page"
        );
        anyhow::ensure!(
            previous_status_gpa.is_none_or(|previous| previous < status_gpa),
            "microVM shared-status words are duplicated or out of order"
        );
        previous_status_gpa = Some(status_gpa);
    }
    validate_microvm_virtio_irqs(
        bases
            .iter()
            .map(|&mmio_base| (mmio_base, microvm_virtio_irq(mmio_base))),
    )
}

/// Checks that each slot of `slots`, a window base and its interrupt in
/// window order, interrupts on an IOAPIC input of its own past the ISA IRQs,
/// which neither the PIC nor a chipset device shares.
fn validate_microvm_virtio_irqs(
    slots: impl IntoIterator<Item = (u64, Option<u32>)>,
) -> anyhow::Result<()> {
    let mut previous_irq = None;
    for (mmio_base, irq) in slots {
        let irq = irq.ok_or_else(|| {
            anyhow::anyhow!("microVM virtio MMIO slot {mmio_base:#x} has no interrupt")
        })?;
        anyhow::ensure!(
            (MICROVM_VIRTIO_IRQ_BASE..u32::from(MICROVM_IOAPIC_INPUTS)).contains(&irq),
            "microVM interrupt {irq} of slot {mmio_base:#x} is not an IOAPIC input past the ISA IRQs"
        );
        anyhow::ensure!(
            previous_irq.is_none_or(|previous| previous < irq),
            "microVM virtio interrupts are duplicated or out of order"
        );
        previous_irq = Some(irq);
    }
    Ok(())
}

/// Returns whether the guest explicitly requests a RAM-backed overlay upper.
/// The opt-in permits a read-only distro block without a writable scratch block.
pub fn ramfs_overlay_requested(cmdline: &str) -> anyhow::Result<bool> {
    // A bare key has no value, so it fails like any value other than ramfs.
    let mut values = cmdline.split_ascii_whitespace().filter_map(|token| {
        let (name, value) = token.split_once('=').unwrap_or((token, ""));
        (name == "nvx_overlay_upper").then_some(value)
    });
    match (values.next(), values.next()) {
        (None, None) => Ok(false),
        (Some("ramfs"), None) => Ok(true),
        _ => anyhow::bail!("microVM nvx_overlay_upper must appear once and equal ramfs"),
    }
}

fn validate_microvm_sandbox_blocks(
    blocks: &[MicrovmSandboxBlockConfig],
    ramfs_overlay: bool,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        blocks.len() <= MICROVM_VIRTIO_SANDBOX_BLOCK_MMIO_BASES.len(),
        "microVM permits at most one read-only distro layer and one writable scratch device"
    );
    for (index, block) in blocks.iter().enumerate() {
        anyhow::ensure!(
            block.read_only == block.role.is_read_only(),
            "microVM sandbox block role {:?} must be {}",
            block.role,
            if block.role.is_read_only() {
                "read-only"
            } else {
                "writable"
            }
        );
        if let Some(previous) = index.checked_sub(1).and_then(|index| blocks.get(index)) {
            anyhow::ensure!(
                previous.role < block.role,
                "microVM sandbox block roles must be unique and in fixed order"
            );
        }
    }
    if ramfs_overlay {
        anyhow::ensure!(
            blocks.len() == 1
                && blocks[0].role == MicrovmSandboxBlockRole::Distro
                && blocks[0].read_only,
            "microVM RAM-backed overlay requires exactly one read-only distro block"
        );
    } else if !blocks.is_empty() {
        anyhow::ensure!(
            blocks
                .last()
                .is_some_and(|block| block.role == MicrovmSandboxBlockRole::Scratch),
            "microVM sandbox block topology requires a writable scratch device"
        );
    }
    Ok(())
}

/// Appends sandbox virtio devices in fixed-address order.
///
/// The virtio-fs slot is always present, and `filesystems`, at most one,
/// occupies it. `network` carries the NIC's identity, the gateway
/// address, if any, that the guest names as its DNS server, and the ingress,
/// if any, for which the guest announces its listeners.
pub fn append_microvm_virtio_discovery(
    cmdline: &mut String,
    network: Option<(
        &MicrovmNetworkConfig,
        Option<std::net::IpAddr>,
        Option<MicrovmIngress>,
    )>,
    filesystems: &[MicrovmFilesystemConfig],
    has_console: bool,
    has_control_console: bool,
    blocks: &[MicrovmSandboxBlockConfig],
) -> anyhow::Result<()> {
    append_microvm_virtio_discovery_for_boot(
        cmdline,
        network,
        filesystems,
        has_console,
        has_control_console,
        blocks,
        LinuxDirectBootMode::MpTable,
    )
}

/// Uses the same policy/bootstrap fields with architecture-owned discovery.
pub fn append_microvm_virtio_discovery_for_boot(
    cmdline: &mut String,
    network: Option<(
        &MicrovmNetworkConfig,
        Option<std::net::IpAddr>,
        Option<MicrovmIngress>,
    )>,
    filesystems: &[MicrovmFilesystemConfig],
    has_console: bool,
    has_control_console: bool,
    blocks: &[MicrovmSandboxBlockConfig],
    boot_mode: LinuxDirectBootMode,
) -> anyhow::Result<()> {
    let device_tree = boot_mode == LinuxDirectBootMode::DeviceTree;
    validate_microvm_sandbox_blocks(blocks, ramfs_overlay_requested(cmdline)?)?;
    anyhow::ensure!(
        !cmdline.split_ascii_whitespace().any(|token| {
            if has_control_console {
                kernel_parameter_name_matches(token, "virtio_mmio.device")
            } else {
                token.starts_with("virtio_mmio.device=")
            }
        }),
        "microVM command line already contains virtio-mmio discovery"
    );
    validate_microvm_filesystems(filesystems)?;

    use std::fmt::Write as _;
    if network.is_some() && !device_tree {
        write!(
            cmdline,
            " virtio_mmio.device={MICROVM_VIRTIO_MMIO_LEN:#x}@{MICROVM_VIRTIO_NET_MMIO_BASE:#x}:{MICROVM_VIRTIO_NET_IRQ}"
        )?;
    }
    if !device_tree {
        write!(
            cmdline,
            " {}",
            MICROVM_FILESYSTEM_SLOTS[0].discovery_token()
        )?;
    }
    if has_console && !device_tree {
        write!(
            cmdline,
            " virtio_mmio.device={MICROVM_VIRTIO_MMIO_LEN:#x}@{MICROVM_VIRTIO_CONSOLE_MMIO_BASE:#x}:{MICROVM_VIRTIO_CONSOLE_IRQ}"
        )?;
    }
    for block in blocks.iter().filter(|_| !device_tree) {
        write!(
            cmdline,
            " virtio_mmio.device={MICROVM_VIRTIO_MMIO_LEN:#x}@{:#x}:{}",
            block.role.mmio_base(),
            block.role.irq()
        )?;
    }
    if has_control_console {
        anyhow::ensure!(
            has_console,
            "microVM control console requires the boot virtio-console"
        );
        if device_tree {
            write!(cmdline, " {MICROVM_CONTROL_TTY_COMMAND_LINE}")?;
        } else {
            write!(
                cmdline,
                " virtio_mmio.device={MICROVM_VIRTIO_MMIO_LEN:#x}@{MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE:#x}:{MICROVM_VIRTIO_CONTROL_CONSOLE_IRQ} {MICROVM_CONTROL_TTY_COMMAND_LINE}"
            )?;
        }
    }
    if let Some((network, gateway_dns, ingress)) = network {
        write!(
            cmdline,
            " {}",
            network.command_line_fragment_with(gateway_dns, ingress)
        )?;
    }
    for (filesystem, slot) in filesystems.iter().zip(&MICROVM_FILESYSTEM_SLOTS) {
        write!(cmdline, " {}", filesystem.command_line_fragment(slot))?;
    }
    check_microvm_command_line(cmdline)
}

/// Validates the virtio-fs device inventory against the attached filesystem
/// and returns the number of virtio-fs devices: the slot may be present
/// without a filesystem.
fn validate_microvm_filesystem_devices(config: &Config) -> anyhow::Result<usize> {
    let filesystem_count = config
        .virtio_devices
        .iter()
        .filter(|(_, device)| device.id() == "virtiofs")
        .count();
    let filesystems = &config.microvm.filesystems;
    anyhow::ensure!(
        filesystem_count <= MICROVM_FILESYSTEM_SLOTS.len(),
        "microVM permits one virtio-fs device"
    );
    anyhow::ensure!(
        filesystems.len() <= filesystem_count,
        "microVM filesystem policy requires a virtio-fs device"
    );
    validate_microvm_filesystems(filesystems)?;
    anyhow::ensure!(
        !config.microvm.filesystem_bootstrap || !filesystems.is_empty(),
        "microVM filesystem bootstrap requires an active filesystem policy"
    );
    Ok(filesystem_count)
}

/// Returns the DNS server that the command line's `virtnet_dns=` token names,
/// which must be one of `network`'s gateway addresses, spelled canonically.
fn microvm_command_line_dns_server(
    network: Option<&MicrovmNetworkConfig>,
    tokens: &[&str],
) -> anyhow::Result<Option<std::net::IpAddr>> {
    let dns_tokens = tokens
        .iter()
        .filter_map(|token| token.strip_prefix("virtnet_dns="))
        .collect::<Vec<_>>();
    anyhow::ensure!(
        dns_tokens.len() <= 1,
        "microVM command line has an invalid number of virtnet_dns= tokens"
    );
    let Some(dns) = dns_tokens.first() else {
        return Ok(None);
    };
    let network =
        network.ok_or_else(|| anyhow::anyhow!("microVM DNS bootstrap requires virtio-net"))?;
    let server = dns
        .parse::<std::net::IpAddr>()
        .ok()
        .filter(|server| network.is_gateway(*server) && server.to_string() == *dns);
    anyhow::ensure!(
        server.is_some(),
        "microVM DNS bootstrap does not match the portable gateway"
    );
    Ok(server)
}

/// Returns the ingress for which the command line asks the guest to announce
/// its listeners with [`MicrovmIngress::command_line_token`], which needs
/// `network`.
fn microvm_command_line_ingress(
    network: Option<&MicrovmNetworkConfig>,
    tokens: &[&str],
) -> anyhow::Result<Option<MicrovmIngress>> {
    let ingress_tokens = tokens
        .iter()
        .copied()
        .filter(|token| token.starts_with("virtnet_ingress="))
        .collect::<Vec<_>>();
    match ingress_tokens.as_slice() {
        [] => Ok(None),
        [token] => {
            let Some(ingress) = [
                MicrovmIngress::PrivateNetworks,
                MicrovmIngress::HostLoopback,
            ]
            .into_iter()
            .find(|ingress| ingress.command_line_token() == *token) else {
                anyhow::bail!("microVM command line has an invalid virtnet_ingress= token");
            };
            anyhow::ensure!(
                network.is_some(),
                "microVM ingress bootstrap requires virtio-net"
            );
            Ok(Some(ingress))
        }
        _ => anyhow::bail!("microVM command line has an invalid number of virtnet_ingress= tokens"),
    }
}

/// Checks that a network identity's IPv4 prefix is one that the CLI parser
/// accepts, /1 to /30. An identity decoded from a mesh message is not checked
/// by [`MicrovmNetworkConfig`]'s `FromStr`, and the command-line check derives
/// its netmask, which overflows for a prefix of 0 or above 32.
fn validate_microvm_network_prefix(network: &MicrovmNetworkConfig) -> anyhow::Result<()> {
    anyhow::ensure!(
        MICROVM_NETWORK_PREFIX_LENGTHS.contains(&network.prefix_length),
        "microVM static network prefix /{} is outside the supported range /1 through /30",
        network.prefix_length
    );
    Ok(())
}

/// Checks that a network identity is the one that [`MicrovmNetworkConfig`]'s
/// `FromStr` builds from its IPv4 address and prefix, as the CLI and the
/// snapshot restore do: a prefix from /1 to /30, an address that is not its
/// subnet's network, broadcast, or gateway address, and the gateway, MAC
/// addresses, and IPv6 identity that the address and prefix derive. An
/// identity decoded from a mesh message is not checked by `FromStr`, and the
/// command-line check builds the guest's network tokens from its fields.
fn validate_microvm_network_identity(network: &MicrovmNetworkConfig) -> anyhow::Result<()> {
    validate_microvm_network_prefix(network)?;
    let spec = format!("{}/{}", network.guest_ipv4, network.prefix_length);
    let derived = spec.parse::<MicrovmNetworkConfig>().map_err(|error| {
        anyhow::anyhow!("microVM static network identity {spec} is invalid: {error}")
    })?;
    anyhow::ensure!(
        *network == derived,
        "microVM static network identity is not the one that {spec} derives"
    );
    Ok(())
}

fn validate_microvm_command_line(config: &Config) -> anyhow::Result<()> {
    let MachineProfile::Microvm = config.machine_profile else {
        unreachable!("microVM command-line validation requires the microVM profile");
    };
    let cmdline = match &config.load_mode {
        LoadMode::Linux { cmdline, .. } => cmdline,
        _ => anyhow::bail!("microVM requires Linux direct boot"),
    };
    check_microvm_command_line(cmdline)?;

    let tokens = cmdline.split_ascii_whitespace().collect::<Vec<_>>();
    let has_console = config
        .virtio_devices
        .iter()
        .any(|(_, device)| device.id() == "virtio-console");
    let has_control_console = config
        .virtio_devices
        .iter()
        .any(|(_, device)| device.id() == MICROVM_VIRTIO_CONTROL_CONSOLE_ID);
    validate_microvm_control_console_command_line(&tokens, has_control_console)?;
    let block_count = config
        .virtio_devices
        .iter()
        .filter(|(_, device)| device.id() == "virtio-blk")
        .count();
    let has_network = config
        .virtio_devices
        .iter()
        .any(|(_, device)| device.id() == "virtio-net");
    let filesystem_count = validate_microvm_filesystem_devices(config)?;
    anyhow::ensure!(
        has_network == config.microvm.network.is_some(),
        "microVM virtio-net device and static network identity must be configured together"
    );
    validate_microvm_sandbox_blocks(
        &config.microvm.sandbox_blocks,
        ramfs_overlay_requested(cmdline)?,
    )?;
    anyhow::ensure!(
        block_count == config.microvm.sandbox_blocks.len(),
        "microVM sandbox block roles do not match the virtio-blk device inventory"
    );
    anyhow::ensure!(
        !has_control_console || has_console,
        "microVM control console requires the boot console"
    );
    let is_arm = matches!(
        &config.processor_topology.arch,
        Some(ArchTopologyConfig::Aarch64(_))
    );
    let base_tokens = if is_arm && has_console {
        MICROVM_ARM64_CONSOLE_COMMAND_LINE
    } else if is_arm {
        MICROVM_ARM64_COMMAND_LINE
    } else if has_console {
        MICROVM_CONSOLE_COMMAND_LINE
    } else {
        MICROVM_BASE_COMMAND_LINE
    }
    .split_ascii_whitespace()
    .collect::<Vec<_>>();
    anyhow::ensure!(
        tokens.starts_with(&base_tokens),
        "microVM command line does not begin with the ABI base tokens"
    );
    for prefix in [
        "earlycon=",
        "console=",
        "virtio_mmio.device=",
        "virtnet_ip=",
        "virtnet_mask=",
        "virtnet_gw=",
        "virtnet_ip6=",
        "virtnet_gw6=",
        "virtfs_dir=",
        "virtfs_tag=",
        "virtfs_mode=",
        "virtfs_aggregate=",
    ] {
        let count = if prefix == "virtio_mmio.device=" && has_control_console {
            tokens
                .iter()
                .filter(|token| kernel_parameter_name_matches(token, "virtio_mmio.device"))
                .count()
        } else {
            tokens
                .iter()
                .filter(|token| token.starts_with(prefix))
                .count()
        };
        let bootstrapped = if config.microvm.filesystem_bootstrap {
            config.microvm.filesystems.as_slice()
        } else {
            &[]
        };
        let expected = match prefix {
            "virtio_mmio.device=" if is_arm => 0,
            "virtio_mmio.device=" => config.virtio_devices.len(),
            "virtnet_ip=" | "virtnet_mask=" | "virtnet_gw=" => usize::from(has_network),
            "virtnet_ip6=" | "virtnet_gw6=" => usize::from(has_network),
            "virtfs_dir=" | "virtfs_tag=" | "virtfs_mode=" => bootstrapped.len(),
            "virtfs_aggregate=" => bootstrapped
                .iter()
                .filter(|filesystem| filesystem.is_aggregate())
                .count(),
            _ => 1,
        };
        anyhow::ensure!(
            count == expected,
            "microVM command line has an invalid number of {prefix} tokens"
        );
    }
    let dns_server = microvm_command_line_dns_server(config.microvm.network.as_ref(), &tokens)?;
    let ingress = microvm_command_line_ingress(config.microvm.network.as_ref(), &tokens)?;
    let mut expected_discovery = Vec::new();
    if has_network {
        expected_discovery.push(format!(
            "virtio_mmio.device={MICROVM_VIRTIO_MMIO_LEN:#x}@{MICROVM_VIRTIO_NET_MMIO_BASE:#x}:{MICROVM_VIRTIO_NET_IRQ}"
        ));
    }
    if filesystem_count > 0 {
        expected_discovery.push(MICROVM_FILESYSTEM_SLOTS[0].discovery_token());
    }
    if has_console {
        expected_discovery.push(format!(
            "virtio_mmio.device={MICROVM_VIRTIO_MMIO_LEN:#x}@{MICROVM_VIRTIO_CONSOLE_MMIO_BASE:#x}:{MICROVM_VIRTIO_CONSOLE_IRQ}"
        ));
    }
    expected_discovery.extend(config.microvm.sandbox_blocks.iter().map(|block| {
        format!(
            "virtio_mmio.device={MICROVM_VIRTIO_MMIO_LEN:#x}@{:#x}:{}",
            block.role.mmio_base(),
            block.role.irq()
        )
    }));
    if has_control_console {
        expected_discovery.push(format!(
            "virtio_mmio.device={MICROVM_VIRTIO_MMIO_LEN:#x}@{MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE:#x}:{MICROVM_VIRTIO_CONTROL_CONSOLE_IRQ}"
        ));
        expected_discovery.push(MICROVM_CONTROL_TTY_COMMAND_LINE.to_owned());
    }
    if is_arm {
        expected_discovery.retain(|token| !token.starts_with("virtio_mmio.device="));
    }
    if let Some(network) = &config.microvm.network {
        expected_discovery.extend(
            network
                .command_line_fragment_with(dns_server, ingress)
                .split_ascii_whitespace()
                .map(str::to_owned),
        );
    }
    if config.microvm.filesystem_bootstrap {
        for (filesystem, slot) in config
            .microvm
            .filesystems
            .iter()
            .zip(&MICROVM_FILESYSTEM_SLOTS)
        {
            expected_discovery.extend(
                filesystem
                    .command_line_fragment(slot)
                    .split_ascii_whitespace()
                    .map(str::to_owned),
            );
        }
    }
    check_microvm_discovery_tokens(&tokens, &expected_discovery)
}

/// Checks that the command line's `tokens` end with `expected`, the discovery
/// tokens of the machine's devices in fixed-address order, and names the
/// first token that differs, whether it is out of order or places its device
/// elsewhere, such as on the interrupt of another contract.
fn check_microvm_discovery_tokens(tokens: &[&str], expected: &[String]) -> anyhow::Result<()> {
    let tail = &tokens[tokens.len().saturating_sub(expected.len())..];
    anyhow::ensure!(
        tail.len() == expected.len(),
        "microVM command line lacks virtio discovery tokens"
    );
    if let Some((found, expected)) = tail
        .iter()
        .zip(expected)
        .find(|(found, expected)| **found != expected.as_str())
    {
        anyhow::bail!(
            "microVM virtio discovery tokens are not this machine's in fixed-address order: \
             found `{found}` where `{expected}` belongs"
        );
    }
    Ok(())
}

/// Checks that the guest kernel can receive `cmdline` whole: it contains no
/// NUL, and with its terminating NUL it fits in
/// [`MICROVM_COMMAND_LINE_MAX_SIZE`] bytes.
///
/// The profile applies this check after appending each of its tokens, and to
/// the effective command line of every cold boot and restore.
pub fn check_microvm_command_line(cmdline: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !cmdline.contains('\0'),
        "microVM kernel command line contains an embedded NUL"
    );
    anyhow::ensure!(
        cmdline.len() < MICROVM_COMMAND_LINE_MAX_SIZE,
        "microVM kernel command line is {} bytes; the limit is {} bytes plus the terminating NUL",
        cmdline.len(),
        MICROVM_COMMAND_LINE_MAX_SIZE - 1
    );
    Ok(())
}

/// Builds the microVM command line and rejects profile-owned user tokens.
pub fn build_microvm_command_line(
    user_args: &[String],
    has_console: bool,
) -> anyhow::Result<String> {
    build_microvm_command_line_for_boot(user_args, has_console, false, LinuxDirectBootMode::MpTable)
}

/// Builds the microVM command line with control-console tokens reserved.
pub fn build_microvm_control_command_line(
    user_args: &[String],
    has_console: bool,
) -> anyhow::Result<String> {
    build_microvm_command_line_for_boot(user_args, has_console, true, LinuxDirectBootMode::MpTable)
}

/// Appends the host-owned processor capacity to a microVM command line.
pub fn append_microvm_processor_limit(
    cmdline: &mut String,
    processor_count: u32,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        microvm_processor_count_supported(processor_count),
        "microVM does not support {processor_count} vCPUs"
    );
    write!(cmdline, " nr_cpus={processor_count}")?;
    check_microvm_command_line(cmdline)
}

/// Appends the host-owned fixed workload identity to a microVM command line.
pub fn append_microvm_workload_identity(
    cmdline: &mut String,
    uid: u32,
    gid: u32,
) -> anyhow::Result<()> {
    anyhow::ensure!(uid != 0, "microVM workload UID must be nonzero");
    anyhow::ensure!(gid != 0, "microVM workload GID must be nonzero");
    write!(cmdline, " nvx_workload_uid={uid} nvx_workload_gid={gid}")?;
    check_microvm_command_line(cmdline)
}

/// Appends the host-owned workload lifecycle to a microVM command line.
pub fn append_microvm_lifecycle(cmdline: &mut String, managed: bool) -> anyhow::Result<()> {
    let lifecycle = if managed { "managed" } else { "one-shot" };
    write!(cmdline, " nvx_lifecycle={lifecycle}")?;
    check_microvm_command_line(cmdline)
}

fn kernel_parameter_name_matches(token: &str, expected: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    name.len() == expected.len()
        && name
            .bytes()
            .zip(expected.bytes())
            .all(|(actual, expected)| actual == expected || (actual == b'-' && expected == b'_'))
}

fn validate_microvm_control_console_command_line(
    tokens: &[&str],
    has_control_console: bool,
) -> anyhow::Result<()> {
    if !has_control_console {
        return Ok(());
    }
    anyhow::ensure!(
        !tokens.iter().any(|token| token.contains('"')) && !tokens.contains(&"--"),
        "microVM control-console command line cannot contain quotes or the kernel argument delimiter"
    );
    anyhow::ensure!(
        !tokens
            .iter()
            .any(|token| kernel_parameter_name_matches(token, "driver_async_probe")),
        "microVM control-console command line cannot override driver probe ordering"
    );
    anyhow::ensure!(
        tokens
            .iter()
            .filter(|token| kernel_parameter_name_matches(token, "nvx_control_tty"))
            .count()
            == 1,
        "microVM command line must contain exactly one nvx_control_tty= token"
    );
    Ok(())
}

/// Builds the shared microVM policy command line for its boot description.
pub fn build_microvm_command_line_for_boot(
    user_args: &[String],
    has_console: bool,
    reserve_control_console: bool,
    boot_mode: LinuxDirectBootMode,
) -> anyhow::Result<String> {
    for arg in user_args {
        if arg.contains('\0') {
            anyhow::bail!("microVM kernel command line contains an embedded NUL");
        }
        if reserve_control_console
            && (arg.contains('"') || arg.split_ascii_whitespace().any(|token| token == "--"))
        {
            anyhow::bail!(
                "microVM control-console command line cannot contain quotes or the kernel argument delimiter"
            );
        }
        if arg.split_ascii_whitespace().any(|token| {
            [
                "earlycon=",
                "console=",
                "virtio_mmio.device=",
                "virtnet_ip=",
                "virtnet_mask=",
                "virtnet_gw=",
                "virtnet_dns=",
                "virtnet_ip6=",
                "virtnet_gw6=",
                "virtnet_ingress=",
                "virtfs_dir=",
                "virtfs_tag=",
                "virtfs_mode=",
                "virtfs_aggregate=",
                "nvx_snapshot_tier=",
                "nr_cpus=",
                "nvx_workload_uid=",
                "nvx_workload_gid=",
                "nvx_lifecycle=",
            ]
            .iter()
            .any(|reserved| token.starts_with(reserved))
                || (reserve_control_console
                    && (kernel_parameter_name_matches(token, "nvx_control_tty")
                        || kernel_parameter_name_matches(token, "driver_async_probe")
                        || kernel_parameter_name_matches(token, "virtio_mmio.device")))
        }) {
            anyhow::bail!(
                "microVM kernel command line cannot override profile-owned configuration"
            );
        }
    }

    let mut cmdline = if boot_mode == LinuxDirectBootMode::DeviceTree && has_console {
        MICROVM_ARM64_CONSOLE_COMMAND_LINE
    } else if boot_mode == LinuxDirectBootMode::DeviceTree {
        MICROVM_ARM64_COMMAND_LINE
    } else if has_console {
        MICROVM_CONSOLE_COMMAND_LINE
    } else {
        MICROVM_BASE_COMMAND_LINE
    }
    .to_owned();
    for arg in user_args.iter().filter(|arg| !arg.is_empty()) {
        cmdline.push(' ');
        cmdline.push_str(arg);
    }
    check_microvm_command_line(&cmdline)?;
    Ok(cmdline)
}

/// The guest-visible machine contract, independent of the hypervisor backend.
#[derive(MeshPayload, Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum MachineProfile {
    /// The standard OpenVMM machine.
    #[default]
    Standard,
    /// The microVM machine.
    Microvm,
}

/// VM configuration specific to the microVM machine profile
/// ([`MachineProfile::Microvm`]), held in [`Config::microvm`].
#[derive(MeshPayload, Debug, Default)]
pub struct MicrovmConfig {
    /// Static identity for the optional microVM virtio-net device.
    pub network: Option<MicrovmNetworkConfig>,
    /// Guest-visible policies of the attached microVM filesystems, in
    /// virtio-fs slot order.
    pub filesystems: Vec<MicrovmFilesystemConfig>,
    /// Stable sandbox block-device roles in virtio-blk device order.
    pub sandbox_blocks: Vec<MicrovmSandboxBlockConfig>,
    /// Whether the effective command line bootstraps every attached microVM
    /// filesystem.
    pub filesystem_bootstrap: bool,
    /// Immutable RAM capacity reserved by the microVM layout.
    pub memory_capacity: Option<u64>,
    /// Snapshot-backed GPA ranges restored from the base `memory.bin`.
    pub snapshot_memory_ranges: Vec<MemoryRange>,
    /// Fresh private GPA ranges selected for this restore launch.
    pub restore_memory_ranges: Vec<MemoryRange>,
    /// The NVX time ABI parameters. Every microVM uses the time ABI, so the
    /// microVM profile requires them.
    pub time_abi: Option<crate::time_abi::TimeAbiParameters>,
}

fn validate_machine_load_mode(
    machine_profile: MachineProfile,
    load_mode: &LoadMode,
) -> anyhow::Result<()> {
    validate_machine_load_mode_for_architecture(machine_profile, load_mode, false)
}

fn validate_machine_load_mode_for_architecture(
    machine_profile: MachineProfile,
    load_mode: &LoadMode,
    is_arm: bool,
) -> anyhow::Result<()> {
    if machine_profile == MachineProfile::Standard {
        anyhow::ensure!(
            !matches!(
                load_mode,
                LoadMode::Linux {
                    boot_mode: LinuxDirectBootMode::MpTable,
                    ..
                }
            ),
            "Linux MP-table boot mode requires the microVM profile"
        );
        return Ok(());
    }

    match load_mode {
        LoadMode::Linux {
            enable_serial,
            isolation,
            boot_mode,
            smbios,
            ..
        } => {
            anyhow::ensure!(
                *boot_mode
                    == if is_arm {
                        LinuxDirectBootMode::DeviceTree
                    } else {
                        LinuxDirectBootMode::MpTable
                    },
                "microVM Linux direct boot requires its architecture-owned boot mode"
            );
            anyhow::ensure!(
                *isolation == LinuxIsolationConfig::None,
                "microVM MP-table boot does not support isolation"
            );
            anyhow::ensure!(
                !enable_serial,
                "microVM MP-table boot does not support emulated serial"
            );
            let SmbiosConfig { bios, system } = &**smbios;
            let SmbiosBiosOverrides {
                vendor,
                version: bios_version,
                release_date,
                release,
            } = bios;
            let SmbiosSystemOverrides {
                manufacturer,
                product_name,
                version: system_version,
                serial_number,
                sku_number,
                family,
                uuid,
            } = system;
            anyhow::ensure!(
                vendor.is_none()
                    && bios_version.is_none()
                    && release_date.is_none()
                    && release.is_none()
                    && manufacturer.is_none()
                    && product_name.is_none()
                    && system_version.is_none()
                    && serial_number.is_none()
                    && sku_number.is_none()
                    && family.is_none()
                    && *uuid == Guid::ZERO,
                "microVM MP-table boot does not expose SMBIOS overrides"
            );
            Ok(())
        }
        _ => anyhow::bail!("microVM requires Linux MP-table load mode"),
    }
}

/// Checks that every snapshot and restore RAM range is one that
/// [`MemoryRange::new`] accepts: 4-KiB-aligned, and not ending before it
/// starts. A range decoded from a mesh message skips that constructor's
/// checks, and the worker's load merges adjacent ranges with it, which panics
/// when a merged range is malformed, and otherwise backs RAM with the ranges as
/// they are.
fn validate_microvm_snapshot_memory_ranges(config: &MicrovmConfig) -> anyhow::Result<()> {
    for range in config
        .snapshot_memory_ranges
        .iter()
        .chain(&config.restore_memory_ranges)
    {
        anyhow::ensure!(
            MemoryRange::try_new(range.start()..range.end()).is_ok(),
            "microVM snapshot RAM range {range} is not 4-KiB-aligned or ends before it starts"
        );
    }
    Ok(())
}

/// Rejects explicit MSI controllers that the fixed ARM microVM topology
/// cannot provide, before profile construction replaces topology overrides.
pub fn validate_machine_gic_msi(
    machine_profile: MachineProfile,
    arch: Option<&ArchTopologyConfig>,
) -> anyhow::Result<()> {
    if machine_profile == MachineProfile::Microvm
        && let Some(ArchTopologyConfig::Aarch64(arm)) = arch
    {
        anyhow::ensure!(
            matches!(arm.gic_msi, crate::config::GicMsiConfig::Auto),
            "ARM microVM does not support explicit GIC MSI controllers (ITS or GICv2m)"
        );
    }
    Ok(())
}

/// Validates the microVM machine contract. Standard-machine configurations are unchanged.
pub fn validate_machine_config(config: &Config, hypervisor_id: Option<&str>) -> anyhow::Result<()> {
    let MachineProfile::Microvm = config.machine_profile else {
        validate_machine_load_mode(config.machine_profile, &config.load_mode)?;
        anyhow::ensure!(
            config.microvm.network.is_none(),
            "static microVM network identity requires the microVM profile"
        );
        anyhow::ensure!(
            config.microvm.filesystems.is_empty(),
            "microVM filesystem policy requires the microVM profile"
        );
        anyhow::ensure!(
            config.microvm.sandbox_blocks.is_empty(),
            "microVM sandbox block roles require the microVM profile"
        );
        anyhow::ensure!(
            config.microvm.memory_capacity.is_none()
                && config.microvm.snapshot_memory_ranges.is_empty()
                && config.microvm.restore_memory_ranges.is_empty(),
            "microVM memory expansion configuration requires the microVM profile"
        );
        anyhow::ensure!(
            config.microvm.time_abi.is_none(),
            "the NVX time ABI requires the microVM profile"
        );
        return Ok(());
    };

    validate_machine_gic_msi(
        config.machine_profile,
        config.processor_topology.arch.as_ref(),
    )?;
    validate_microvm_virtio_reservations()?;
    if let Some(network) = &config.microvm.network {
        validate_microvm_network_identity(network)?;
    }
    validate_microvm_command_line(config)?;
    let is_arm = matches!(
        &config.processor_topology.arch,
        Some(ArchTopologyConfig::Aarch64(_))
    );
    validate_machine_load_mode_for_architecture(config.machine_profile, &config.load_mode, is_arm)?;
    anyhow::ensure!(
        config.microvm.time_abi.is_some(),
        "the microVM profile requires the NVX time ABI parameters"
    );
    if let Some(hypervisor_id) = hypervisor_id {
        anyhow::ensure!(
            matches!(hypervisor_id, "kvm" | "mshv" | "whp"),
            "microVM requires the KVM, MSHV, or WHP hypervisor"
        );
    }
    anyhow::ensure!(
        microvm_processor_count_supported(config.processor_topology.proc_count),
        "microVM does not support {} vCPUs",
        config.processor_topology.proc_count
    );
    let has_expected_arch = match &config.processor_topology.arch {
        Some(ArchTopologyConfig::X86(X86TopologyConfig {
            apic_id_offset: 0,
            x2apic: X2ApicConfig::Unsupported,
        })) => true,
        Some(ArchTopologyConfig::Aarch64(arm)) => {
            matches!(&arm.gic_config, Some(crate::config::GicConfig::V3(Some(gic)))
                if gic.gic_distributor_base == MICROVM_ARM64_GIC_DISTRIBUTOR_BASE
                    && gic.gic_redistributors_base == MICROVM_ARM64_GIC_REDISTRIBUTORS_BASE)
                && matches!(arm.pmu_gsiv, crate::config::PmuGsivConfig::Disabled)
        }
        _ => false,
    };
    let has_expected_topology = config.processor_topology.vps_per_socket
        == Some(config.processor_topology.proc_count)
        && config.processor_topology.enable_smt == Some(false)
        && has_expected_arch;
    anyhow::ensure!(
        has_expected_topology,
        "microVM requires its fixed architecture topology"
    );
    anyhow::ensure!(
        config.numa.nodes.len() == 1 && config.numa.distances.is_empty(),
        "microVM requires a single NUMA node"
    );
    let Some(memory) = config.numa.nodes[0].mem.as_ref() else {
        anyhow::bail!("microVM requires RAM");
    };
    let memory_size = memory.mem_size;
    anyhow::ensure!(
        !is_arm
            || (memory_size <= 63 * 1024 * 1024 * 1024 && config.microvm.memory_capacity.is_none()),
        "ARM microVM requires at most 63 GiB logical RAM and does not support snapshot capacity"
    );
    if let Some(memory_capacity) = config.microvm.memory_capacity {
        anyhow::ensure!(
            memory_size <= memory_capacity
                && memory_size.is_multiple_of(MICROVM_MEMORY_BLOCK_SIZE_BYTES)
                && memory_capacity.is_multiple_of(MICROVM_MEMORY_BLOCK_SIZE_BYTES),
            "microVM RAM size and capacity must be ordered and 128-MiB aligned"
        );
    } else {
        anyhow::ensure!(
            config.microvm.snapshot_memory_ranges.is_empty()
                && config.microvm.restore_memory_ranges.is_empty(),
            "microVM snapshot RAM ranges require a RAM capacity"
        );
    }
    validate_microvm_snapshot_memory_ranges(&config.microvm)?;
    anyhow::ensure!(
        !config.hypervisor.with_hv
            && config.hypervisor.with_vtl2.is_none()
            && config.hypervisor.with_isolation.is_none()
            && !config.hypervisor.nested_virt,
        "microVM does not support Hyper-V enlightenments, VTL2, isolation, or nested virtualization"
    );

    let expected_chipset = BaseChipsetManifest {
        with_generic_cmos_rtc: !is_arm,
        ..BaseChipsetManifest::empty()
    };
    anyhow::ensure!(
        config.chipset == expected_chipset,
        "microVM chipset is not the microVM allowlist"
    );
    anyhow::ensure!(
        config.chipset_capabilities.with_ioapic != is_arm
            && config.chipset_capabilities.with_pic != is_arm
            && config.chipset_capabilities.with_pit != is_arm
            && !config.chipset_capabilities.with_generic_isa_dma
            && !config.chipset_capabilities.with_psp
            && !config.chipset_capabilities.with_guest_watchdog
            && !config.chipset_capabilities.with_i440bx_host_pci_bridge,
        "microVM chipset capabilities do not match the fixed profile"
    );

    let mut chipset_ids = config
        .chipset_devices
        .iter()
        .map(|device| (device.name.as_str(), device.resource.id()))
        .collect::<Vec<_>>();
    chipset_ids.sort_unstable();
    let expected_devices: &[(&str, &str)] = if is_arm {
        &[("microvm-platform-control", "microvm-platform-control")]
    } else {
        &[
            ("ioapic", "generic-ioapic"),
            ("microvm-portb", "microvm-portb"),
            ("microvm-shutdown", "microvm-shutdown"),
            ("microvm-snapshot-request", "microvm-snapshot-request"),
            ("pic", "pic"),
            ("pit", "pit"),
        ]
    };
    anyhow::ensure!(
        chipset_ids == expected_devices,
        "microVM chipset-device inventory is not exact"
    );

    anyhow::ensure!(
        config.floppy_disks.is_empty() && config.ide_disks.is_empty(),
        "microVM does not support floppy or IDE devices"
    );
    anyhow::ensure!(
        config.pcie_root_complexes.is_empty()
            && config.pcie_devices.is_empty()
            && config.pcie_switches.is_empty()
            && config.pcie_generic_initiators.is_empty()
            && config.vpci_devices.is_empty()
            && config.pci_chipset_devices.is_empty()
            && config.isa_dma_controller.is_none(),
        "microVM does not support PCI, PCIe, VPCI, or ISA DMA"
    );
    anyhow::ensure!(
        config.vmbus.is_none() && config.vtl2_vmbus.is_none() && config.vmbus_devices.is_empty(),
        "microVM does not support VMBus"
    );
    anyhow::ensure!(
        config.framebuffer.is_none() && config.vga_firmware.is_none() && !config.vtl2_gfx,
        "microVM does not support graphics or VGA firmware"
    );
    anyhow::ensure!(config.vmgs.is_none(), "microVM does not support VMGS");
    anyhow::ensure!(
        config.firmware_event_send.is_none() && config.debugger_rpc.is_none(),
        "microVM does not support firmware or debugger resources"
    );
    anyhow::ensure!(
        config.rtc_delta_milliseconds == 0,
        "microVM RTC must be anchored directly to UTC"
    );
    #[cfg(windows)]
    anyhow::ensure!(
        config.kernel_vmnics.is_empty() && config.vpci_resources.is_empty(),
        "microVM does not support kernel NIC or VPCI resources"
    );

    anyhow::ensure!(
        config.virtio_devices.len() <= MICROVM_VIRTIO_MMIO_BASES.len(),
        "microVM has too many virtio devices"
    );
    let mut has_network = false;
    let mut has_console = false;
    let mut has_control_console = false;
    let mut block_count = 0;
    for (bus, device) in &config.virtio_devices {
        anyhow::ensure!(
            *bus == VirtioBus::Mmio,
            "microVM permits only virtio-mmio devices"
        );
        match device.id() {
            "virtio-net" => anyhow::ensure!(
                !std::mem::replace(&mut has_network, true),
                "microVM permits only one virtio-net device"
            ),
            // Counted against the fixed slots below.
            "virtiofs" => {}
            "virtio-console" => anyhow::ensure!(
                !std::mem::replace(&mut has_console, true),
                "microVM permits only one virtio-console device"
            ),
            MICROVM_VIRTIO_CONTROL_CONSOLE_ID => {
                anyhow::ensure!(
                    !std::mem::replace(&mut has_control_console, true),
                    "microVM permits only one control console"
                );
            }
            "virtio-blk" => block_count += 1,
            id => anyhow::bail!("microVM does not permit virtio device '{id}'"),
        }
    }
    anyhow::ensure!(
        !has_control_console || has_console,
        "microVM control console requires the boot console"
    );
    anyhow::ensure!(
        block_count == config.microvm.sandbox_blocks.len(),
        "microVM sandbox block roles do not match the virtio-blk device inventory"
    );
    anyhow::ensure!(
        has_network == config.microvm.network.is_some(),
        "microVM virtio-net device and static network identity must be configured together"
    );
    validate_microvm_filesystem_devices(config)?;
    anyhow::ensure!(
        config.layout.chipset_low_mmio_size == 1024 * 1024 * 1024
            && config.layout.chipset_high_mmio_size == 0
            && config.layout.vtl2_chipset_mmio_size == 0,
        "microVM requires the fixed 3-GiB/4-GiB RAM split"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn fixed_arm_microvm_rejects_msi_overrides_without_changing_standard_or_x86() {
        use crate::config::Aarch64TopologyConfig;
        use crate::config::GicMsiConfig;

        for gic_msi in [
            GicMsiConfig::Auto,
            GicMsiConfig::Its,
            GicMsiConfig::V2m { spi_count: None },
            GicMsiConfig::V2m {
                spi_count: Some(64),
            },
        ] {
            let explicit = !matches!(gic_msi, GicMsiConfig::Auto);
            let arch = ArchTopologyConfig::Aarch64(Aarch64TopologyConfig {
                gic_msi,
                ..Default::default()
            });
            validate_machine_gic_msi(MachineProfile::Standard, Some(&arch)).unwrap();
            let result = validate_machine_gic_msi(MachineProfile::Microvm, Some(&arch));
            if explicit {
                assert!(result.unwrap_err().to_string().contains("explicit GIC MSI"));
            } else {
                result.unwrap();
            }
        }
        validate_machine_gic_msi(MachineProfile::Microvm, None).unwrap();
        validate_machine_gic_msi(
            MachineProfile::Microvm,
            Some(&ArchTopologyConfig::X86(X86TopologyConfig {
                apic_id_offset: 0,
                x2apic: X2ApicConfig::Unsupported,
            })),
        )
        .unwrap();
    }

    fn linux_load_mode(
        boot_mode: LinuxDirectBootMode,
        isolation: LinuxIsolationConfig,
        enable_serial: bool,
        smbios: SmbiosConfig,
    ) -> LoadMode {
        LoadMode::Linux {
            kernel: File::open(std::env::current_exe().unwrap()).unwrap(),
            initrd: None,
            cmdline: MICROVM_BASE_COMMAND_LINE.to_owned(),
            enable_serial,
            isolation,
            boot_mode,
            smbios: Box::new(smbios),
        }
    }

    #[test]
    fn arm_boot_adapter_preserves_the_x86_validation_matrix() {
        let arm = linux_load_mode(
            LinuxDirectBootMode::DeviceTree,
            LinuxIsolationConfig::None,
            false,
            SmbiosConfig::default(),
        );
        validate_machine_load_mode_for_architecture(MachineProfile::Microvm, &arm, true).unwrap();
        assert!(validate_machine_load_mode(MachineProfile::Microvm, &arm).is_err());
        for mode in [LinuxDirectBootMode::MpTable, LinuxDirectBootMode::Acpi] {
            assert!(
                validate_machine_load_mode_for_architecture(
                    MachineProfile::Microvm,
                    &linux_load_mode(
                        mode,
                        LinuxIsolationConfig::None,
                        false,
                        SmbiosConfig::default()
                    ),
                    true
                )
                .is_err()
            );
        }
        assert!(
            validate_machine_load_mode_for_architecture(
                MachineProfile::Microvm,
                &linux_load_mode(
                    LinuxDirectBootMode::DeviceTree,
                    LinuxIsolationConfig::None,
                    true,
                    SmbiosConfig::default()
                ),
                true
            )
            .is_err()
        );
    }

    #[test]
    fn arm_uses_platform_then_virtio_console_and_dt_not_duplicate_discovery() {
        let mode = LinuxDirectBootMode::DeviceTree;
        let platform = build_microvm_command_line_for_boot(&[], false, false, mode).unwrap();
        assert_eq!(platform, MICROVM_ARM64_COMMAND_LINE);
        let mut console =
            build_microvm_command_line_for_boot(&["init=/init".into()], true, true, mode).unwrap();
        append_microvm_virtio_discovery_for_boot(&mut console, None, &[], true, true, &[], mode)
            .unwrap();
        assert_eq!(
            console,
            format!(
                "{MICROVM_ARM64_CONSOLE_COMMAND_LINE} init=/init {MICROVM_CONTROL_TTY_COMMAND_LINE}"
            )
        );
        assert!(!console.contains("virtio_mmio.device="));
        assert!(!console.contains("xe9"));
        assert!(!console.contains("pl011"));
        for token in [
            "console=hvc9",
            "earlycon=pl011,0x1000",
            "virtio_mmio.device=0x1000@0xd0000000:32",
        ] {
            assert!(
                build_microvm_command_line_for_boot(&[token.into()], true, true, mode).is_err()
            );
        }
    }

    #[test]
    fn validates_linux_direct_boot_mode_matrix() {
        validate_machine_load_mode(
            MachineProfile::Microvm,
            &linux_load_mode(
                LinuxDirectBootMode::MpTable,
                LinuxIsolationConfig::None,
                false,
                SmbiosConfig::default(),
            ),
        )
        .unwrap();
        validate_machine_load_mode(
            MachineProfile::Standard,
            &linux_load_mode(
                LinuxDirectBootMode::Acpi,
                LinuxIsolationConfig::None,
                true,
                SmbiosConfig::default(),
            ),
        )
        .unwrap();

        for boot_mode in [LinuxDirectBootMode::Acpi, LinuxDirectBootMode::DeviceTree] {
            assert!(
                validate_machine_load_mode(
                    MachineProfile::Microvm,
                    &linux_load_mode(
                        boot_mode,
                        LinuxIsolationConfig::None,
                        false,
                        SmbiosConfig::default(),
                    ),
                )
                .is_err()
            );
        }
        assert!(
            validate_machine_load_mode(
                MachineProfile::Standard,
                &linux_load_mode(
                    LinuxDirectBootMode::MpTable,
                    LinuxIsolationConfig::None,
                    false,
                    SmbiosConfig::default(),
                ),
            )
            .is_err()
        );
        assert!(
            validate_machine_load_mode(
                MachineProfile::Microvm,
                &linux_load_mode(
                    LinuxDirectBootMode::MpTable,
                    LinuxIsolationConfig::Snp {
                        restricted_injection: false,
                    },
                    false,
                    SmbiosConfig::default(),
                ),
            )
            .is_err()
        );
        assert!(
            validate_machine_load_mode(
                MachineProfile::Microvm,
                &linux_load_mode(
                    LinuxDirectBootMode::MpTable,
                    LinuxIsolationConfig::None,
                    true,
                    SmbiosConfig::default(),
                ),
            )
            .is_err()
        );
        let mut smbios = SmbiosConfig::default();
        smbios.system.product_name = Some("override".to_owned());
        assert!(
            validate_machine_load_mode(
                MachineProfile::Microvm,
                &linux_load_mode(
                    LinuxDirectBootMode::MpTable,
                    LinuxIsolationConfig::None,
                    false,
                    smbios,
                ),
            )
            .is_err()
        );
    }

    #[test]
    fn control_console_restrictions_preserve_existing_command_lines() {
        let user_args = [
            r#"note="left right""#.to_owned(),
            "--".to_owned(),
            "driver_async_probe=virtio_mmio".to_owned(),
            "nvx_control_tty=hvc9".to_owned(),
            "virtio-mmio.device=0x1000@0xc0000000:1".to_owned(),
        ];
        let cmdline = build_microvm_command_line(&user_args, true).unwrap();
        let tokens = cmdline.split_ascii_whitespace().collect::<Vec<_>>();
        validate_microvm_control_console_command_line(&tokens, false).unwrap();

        let mut cmdline = cmdline;
        append_microvm_virtio_discovery(&mut cmdline, None, &[], true, false, &[]).unwrap();

        assert!(build_microvm_control_command_line(&user_args, true).is_err());
    }

    #[test]
    fn control_console_rejects_ambiguous_or_overridden_discovery() {
        for cmdline in [
            r#"earlycon=xe9 console=hvc1 reboot=t panic=-1 note="left right" nvx_control_tty=hvc2"#,
            "earlycon=xe9 console=hvc1 reboot=t panic=-1 -- nvx_control_tty=hvc2",
            "earlycon=xe9 console=hvc1 reboot=t panic=-1 driver-async-probe=virtio_mmio nvx_control_tty=hvc2",
            "earlycon=xe9 console=hvc1 reboot=t panic=-1",
            "earlycon=xe9 console=hvc1 reboot=t panic=-1 nvx_control_tty=hvc2 nvx-control-tty=hvc2",
        ] {
            let tokens = cmdline.split_ascii_whitespace().collect::<Vec<_>>();
            assert!(validate_microvm_control_console_command_line(&tokens, true).is_err());
        }

        let mut cmdline = MICROVM_CONSOLE_COMMAND_LINE.to_owned();
        cmdline.push_str(" virtio-mmio.device=0x1000@0xc0000000:1");
        assert!(append_microvm_virtio_discovery(&mut cmdline, None, &[], true, true, &[]).is_err());
    }

    #[test]
    fn microvm_snapshot_tier_command_line_token_is_host_owned() {
        assert!(
            build_microvm_command_line(&["nvx_snapshot_tier=platform".to_owned()], false).is_err()
        );
    }

    #[test]
    fn microvm_processor_limit_is_host_owned() {
        let mut cmdline = build_microvm_command_line(&[], false).unwrap();
        append_microvm_processor_limit(&mut cmdline, 8).unwrap();
        assert_eq!(cmdline, format!("{MICROVM_BASE_COMMAND_LINE} nr_cpus=8"));
        assert!(append_microvm_processor_limit(&mut cmdline, 3).is_err());
        assert!(build_microvm_command_line(&["nr_cpus=1".to_owned()], false).is_err());
    }

    // The exact text of the limit error for a command line one byte over the
    // limit, which callers may match. The other crates' tests take it from
    // check_microvm_command_line.
    fn limit_error() -> String {
        format!(
            "microVM kernel command line is {} bytes; the limit is {} bytes plus the terminating NUL",
            MICROVM_COMMAND_LINE_MAX_SIZE,
            MICROVM_COMMAND_LINE_MAX_SIZE - 1
        )
    }

    #[test]
    fn microvm_command_line_fits_the_guest_kernel_limit() {
        // The limit is the x86 guest kernel's COMMAND_LINE_SIZE: 2,047 bytes
        // of text and the terminating NUL fill its 2,048-byte buffer.
        assert_eq!(MICROVM_COMMAND_LINE_MAX_SIZE, 2048);
        let max_text = MICROVM_COMMAND_LINE_MAX_SIZE - 1;
        check_microvm_command_line(&"x".repeat(max_text)).unwrap();
        assert_eq!(
            check_microvm_command_line(&"x".repeat(max_text + 1))
                .unwrap_err()
                .to_string(),
            limit_error()
        );
        assert_eq!(
            check_microvm_command_line("console=hvc0 \0")
                .unwrap_err()
                .to_string(),
            "microVM kernel command line contains an embedded NUL"
        );

        let fill = max_text
            .checked_sub(MICROVM_CONSOLE_COMMAND_LINE.len() + 1)
            .expect("the console command line leaves room for the caller's argument");
        let longest = build_microvm_command_line(&["x".repeat(fill)], true).unwrap();
        assert_eq!(longest.len(), max_text);
        assert_eq!(
            build_microvm_control_command_line(&["x".repeat(fill + 1)], true)
                .unwrap_err()
                .to_string(),
            limit_error()
        );
    }

    #[test]
    fn microvm_command_line_limit_includes_the_profile_tokens() {
        // Every token that the profile appends is checked with the line that
        // precedes it.
        type Append = fn(&mut String) -> anyhow::Result<()>;
        let appends: [(Append, &str); 3] = [
            (
                |cmdline| append_microvm_processor_limit(cmdline, 8),
                " nr_cpus=8",
            ),
            (
                |cmdline| append_microvm_workload_identity(cmdline, u32::MAX, u32::MAX),
                " nvx_workload_uid=4294967295 nvx_workload_gid=4294967295",
            ),
            (
                |cmdline| append_microvm_lifecycle(cmdline, false),
                " nvx_lifecycle=one-shot",
            ),
        ];
        let max_text = MICROVM_COMMAND_LINE_MAX_SIZE - 1;
        for (append, token) in appends {
            let fill = max_text
                .checked_sub(token.len())
                .expect("the token fits within the limit");
            let mut longest = "x".repeat(fill);
            append(&mut longest).unwrap();
            assert_eq!(longest.len(), max_text);
            assert!(longest.ends_with(token));
            let mut over = "x".repeat(fill + 1);
            assert_eq!(append(&mut over).unwrap_err().to_string(), limit_error());
        }

        // Device discovery and the network bootstrap come last, so the line
        // that they complete is the effective one. Padded to the limit, it
        // must join the base command line, the caller's argument, and the
        // tokens that discovery writes after an empty line, whose formats
        // microvm_discovery_bootstraps_one_filesystem pins, so that no token
        // is lost, and still end with the network bootstrap.
        let network: MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let discover = |cmdline: &mut String| {
            append_microvm_virtio_discovery(
                cmdline,
                Some((&network, None, None)),
                &[],
                false,
                false,
                &[],
            )
        };
        let mut discovery = String::new();
        discover(&mut discovery).unwrap();
        let fill = max_text
            .checked_sub(MICROVM_BASE_COMMAND_LINE.len() + 1 + discovery.len())
            .expect("the profile's tokens leave room for the caller's argument");
        let mut longest = build_microvm_command_line(&["x".repeat(fill)], false).unwrap();
        discover(&mut longest).unwrap();
        assert_eq!(
            longest,
            format!(
                "{MICROVM_BASE_COMMAND_LINE} {}{discovery}",
                "x".repeat(fill)
            )
        );
        assert_eq!(longest.len(), max_text);
        assert!(longest.ends_with(" virtnet_gw6=fd00::a00:1"));
        let mut over = build_microvm_command_line(&["x".repeat(fill + 1)], false).unwrap();
        assert_eq!(discover(&mut over).unwrap_err().to_string(), limit_error());
    }

    #[test]
    fn microvm_network_identity_has_portable_profile() {
        let network: MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        assert_eq!(network.profile, MicrovmNetworkProfile::Portable);
        assert_eq!(network.profile.as_str(), "portable");
    }

    /// Devices of configurations that are validated but never built.
    #[derive(MeshPayload)]
    struct TestVirtioNet;
    #[derive(MeshPayload)]
    struct TestVirtioFs;

    impl vm_resource::ResourceId<vm_resource::kind::VirtioDeviceHandle> for TestVirtioNet {
        const ID: &'static str = "virtio-net";
    }

    impl vm_resource::ResourceId<vm_resource::kind::VirtioDeviceHandle> for TestVirtioFs {
        const ID: &'static str = "virtiofs";
    }

    /// Returns a microVM configuration with `network`, its virtio-net device,
    /// the filesystem slot's virtio-fs device, and the command line that the
    /// controller builds for them.
    fn microvm_config_with_network(network: &MicrovmNetworkConfig) -> Config {
        let mut load_mode = linux_load_mode(
            LinuxDirectBootMode::MpTable,
            LinuxIsolationConfig::None,
            false,
            SmbiosConfig::default(),
        );
        let LoadMode::Linux { cmdline, .. } = &mut load_mode else {
            unreachable!("linux_load_mode returns a Linux load mode");
        };
        append_microvm_virtio_discovery(
            cmdline,
            Some((network, None, None)),
            &[],
            false,
            false,
            &[],
        )
        .unwrap();
        Config {
            load_mode,
            floppy_disks: Vec::new(),
            ide_disks: Vec::new(),
            pcie_root_complexes: Vec::new(),
            pcie_ecam_below_4gb: false,
            pcie_devices: Vec::new(),
            pcie_switches: Vec::new(),
            pcie_generic_initiators: Vec::new(),
            vpci_devices: Vec::new(),
            numa: crate::config::NumaTopology {
                nodes: Vec::new(),
                distances: Vec::new(),
            },
            processor_topology: crate::config::ProcessorTopologyConfig {
                proc_count: 1,
                vps_per_socket: None,
                enable_smt: None,
                arch: None,
            },
            hypervisor: Default::default(),
            disable_guest_memory_locking: false,
            chipset: BaseChipsetManifest::empty(),
            vmbus: None,
            vtl2_vmbus: None,
            #[cfg(windows)]
            kernel_vmnics: Vec::new(),
            input: mesh::Receiver::new(),
            framebuffer: None,
            vga_firmware: None,
            vtl2_gfx: false,
            virtio_devices: vec![
                (VirtioBus::Mmio, vm_resource::Resource::new(TestVirtioNet)),
                (VirtioBus::Mmio, vm_resource::Resource::new(TestVirtioFs)),
            ],
            #[cfg(windows)]
            vpci_resources: Vec::new(),
            vmgs: None,
            firmware_event_send: None,
            debugger_rpc: None,
            vmbus_devices: Vec::new(),
            chipset_devices: Vec::new(),
            pci_chipset_devices: Vec::new(),
            isa_dma_controller: None,
            chipset_capabilities: vmotherboard::options::VmChipsetCapabilities {
                with_ioapic: false,
                with_pic: false,
                with_pit: false,
                with_generic_isa_dma: false,
                with_psp: false,
                with_guest_watchdog: false,
                acpi_power_button_gsi: None,
                with_i440bx_host_pci_bridge: false,
                dt_com_ports: [false; 4],
                dt_pl011_uarts: false,
            },
            layout: vmm_core_defs::LayoutConfig {
                chipset_low_mmio_size: 0,
                chipset_high_mmio_size: 0,
                vtl2_chipset_mmio_size: 0,
            },
            rtc_delta_milliseconds: 0,
            machine_profile: MachineProfile::Microvm,
            microvm: MicrovmConfig {
                network: Some(network.clone()),
                ..Default::default()
            },
        }
    }

    #[test]
    fn a_network_prefix_outside_1_to_30_is_rejected_before_the_command_line() {
        // A launch message that no parser checked can carry any prefix.
        let parsed: MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let with_prefix = |prefix_length| MicrovmNetworkConfig {
            prefix_length,
            ..parsed.clone()
        };
        let mut configs = Vec::new();
        // A /31 or /32 identity has a netmask, so the command line built for
        // it passes the command-line check.
        for prefix_length in [31, 32] {
            let config = microvm_config_with_network(&with_prefix(prefix_length));
            validate_microvm_command_line(&config).unwrap();
            configs.push((prefix_length, config));
        }
        // Deriving the netmask of a /0 or of a prefix above 32 overflows,
        // which panics in a debug build, so these keep the /24 command line.
        for prefix_length in [0, 33, 255] {
            let mut config = microvm_config_with_network(&parsed);
            config.microvm.network = Some(with_prefix(prefix_length));
            configs.push((prefix_length, config));
        }
        for (prefix_length, config) in configs {
            assert_eq!(
                validate_machine_config(&config, None)
                    .unwrap_err()
                    .to_string(),
                format!(
                    "microVM static network prefix /{prefix_length} is outside the supported range /1 through /30"
                ),
            );
        }
        for prefix_length in 1..=30 {
            let network: MicrovmNetworkConfig =
                format!("10.0.0.2/{prefix_length}").parse().unwrap();
            validate_microvm_network_prefix(&network).unwrap();
            validate_microvm_command_line(&microvm_config_with_network(&network)).unwrap();
        }
    }

    #[test]
    fn a_network_identity_that_its_address_and_prefix_do_not_derive_is_rejected() {
        // `valid_microvm_config`'s configuration with `network` and the
        // command line that the controller builds for it, which the
        // command-line check accepts whatever the identity.
        let config_with = |network: MicrovmNetworkConfig| {
            let mut config = valid_microvm_config();
            config.load_mode = microvm_config_with_network(&network).load_mode;
            config.microvm.network = Some(network);
            validate_microvm_command_line(&config).unwrap();
            config
        };

        // A launch message that no parser checked can carry any identity.
        let parsed: MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let with_address = |address: &str, reason: &str| {
            (
                MicrovmNetworkConfig {
                    guest_ipv4: address.parse().unwrap(),
                    ..parsed.clone()
                },
                format!("microVM static network identity {address}/24 is invalid: {reason}"),
            )
        };
        let not_derived = |network| {
            (
                network,
                "microVM static network identity is not the one that 10.0.0.2/24 derives"
                    .to_owned(),
            )
        };
        let with_ipv6 = |ipv6| MicrovmNetworkConfig {
            ipv6,
            ..parsed.clone()
        };
        let other_mac = MacAddress::new([0x52, 0x54, 0x00, 0x00, 0x00, 0x03]);
        let mut cases = vec![
            with_address(
                "10.0.0.0",
                "guest IPv4 address 10.0.0.0 is the subnet network address",
            ),
            with_address(
                "10.0.0.255",
                "guest IPv4 address 10.0.0.255 is the subnet broadcast address",
            ),
            with_address(
                "10.0.0.1",
                "guest IPv4 address 10.0.0.1 collides with the derived gateway",
            ),
            not_derived(MicrovmNetworkConfig {
                derived_gateway_ipv4: "10.0.0.254".parse().unwrap(),
                ..parsed.clone()
            }),
            not_derived(MicrovmNetworkConfig {
                guest_mac: other_mac,
                ..parsed.clone()
            }),
            not_derived(MicrovmNetworkConfig {
                gateway_mac: other_mac,
                ..parsed.clone()
            }),
            not_derived(with_ipv6(MicrovmIpv6Config {
                guest_ipv6: "fd00::a00:3".parse().unwrap(),
                ..parsed.ipv6
            })),
            not_derived(with_ipv6(MicrovmIpv6Config {
                derived_gateway_ipv6: "fd00::a00:fe".parse().unwrap(),
                ..parsed.ipv6
            })),
        ];
        // /24 derives /120. The others include prefixes that a guest could
        // configure, up to /128, and ones that no IPv6 address can carry.
        for prefix_length in [0, 96, 119, 121, 126, 127, 128, 129, 255] {
            cases.push(not_derived(with_ipv6(MicrovmIpv6Config {
                prefix_length,
                ..parsed.ipv6
            })));
        }
        for (network, error) in cases {
            assert_eq!(
                validate_machine_config(&config_with(network), None)
                    .unwrap_err()
                    .to_string(),
                error
            );
        }

        // Every identity that the parser builds passes.
        for spec in (1..=30)
            .map(|prefix_length| format!("10.0.0.2/{prefix_length}"))
            .chain(["192.168.5.37/28".to_owned(), "172.16.0.9/12".to_owned()])
        {
            validate_machine_config(&config_with(spec.parse().unwrap()), None).unwrap();
        }
    }

    /// Chipset devices of configurations that are validated but never built,
    /// with the resource IDs of the microVM's chipset-device inventory.
    #[derive(MeshPayload)]
    struct TestIoApic;
    #[derive(MeshPayload)]
    struct TestPortb;
    #[derive(MeshPayload)]
    struct TestShutdown;
    #[derive(MeshPayload)]
    struct TestSnapshotRequest;
    #[derive(MeshPayload)]
    struct TestPic;
    #[derive(MeshPayload)]
    struct TestPit;

    impl vm_resource::ResourceId<vm_resource::kind::ChipsetDeviceHandleKind> for TestIoApic {
        const ID: &'static str = "generic-ioapic";
    }

    impl vm_resource::ResourceId<vm_resource::kind::ChipsetDeviceHandleKind> for TestPortb {
        const ID: &'static str = "microvm-portb";
    }

    impl vm_resource::ResourceId<vm_resource::kind::ChipsetDeviceHandleKind> for TestShutdown {
        const ID: &'static str = "microvm-shutdown";
    }

    impl vm_resource::ResourceId<vm_resource::kind::ChipsetDeviceHandleKind> for TestSnapshotRequest {
        const ID: &'static str = "microvm-snapshot-request";
    }

    impl vm_resource::ResourceId<vm_resource::kind::ChipsetDeviceHandleKind> for TestPic {
        const ID: &'static str = "pic";
    }

    impl vm_resource::ResourceId<vm_resource::kind::ChipsetDeviceHandleKind> for TestPit {
        const ID: &'static str = "pit";
    }

    /// Returns a microVM configuration that [`validate_machine_config`]
    /// accepts: [`microvm_config_with_network`]'s, with the fixed topology of
    /// one vCPU, the time ABI, the fixed chipset and RAM split, and two RAM
    /// blocks in a capacity of two blocks.
    fn valid_microvm_config() -> Config {
        let mut config = microvm_config_with_network(&"10.0.0.2/24".parse().unwrap());
        config.processor_topology = crate::config::ProcessorTopologyConfig {
            proc_count: 1,
            vps_per_socket: Some(1),
            enable_smt: Some(false),
            arch: Some(ArchTopologyConfig::X86(X86TopologyConfig {
                apic_id_offset: 0,
                x2apic: X2ApicConfig::Unsupported,
            })),
        };
        config.numa.nodes = vec![crate::config::NumaNode {
            mem: Some(crate::config::MemoryConfig {
                mem_size: 2 * MICROVM_MEMORY_BLOCK_SIZE_BYTES,
                prefetch_memory: false,
                private_memory: false,
                transparent_hugepages: false,
                hugepages: false,
                hugepage_size: None,
                host_numa_node: None,
            }),
            vps: crate::config::VpAssignment::FromTopology,
        }];
        config.microvm.memory_capacity = Some(2 * MICROVM_MEMORY_BLOCK_SIZE_BYTES);
        config.microvm.time_abi = Some(crate::time_abi::TimeAbiParameters {
            cpu_profile: "auto".to_owned(),
            generation: 0,
            hooks: Default::default(),
        });
        config.chipset = BaseChipsetManifest {
            with_generic_cmos_rtc: true,
            ..BaseChipsetManifest::empty()
        };
        config.chipset_capabilities.with_ioapic = true;
        config.chipset_capabilities.with_pic = true;
        config.chipset_capabilities.with_pit = true;
        let device = |name: &str, resource| vmotherboard::ChipsetDeviceHandle {
            name: name.to_owned(),
            resource,
        };
        config.chipset_devices = vec![
            device("ioapic", vm_resource::Resource::new(TestIoApic)),
            device("microvm-portb", vm_resource::Resource::new(TestPortb)),
            device("microvm-shutdown", vm_resource::Resource::new(TestShutdown)),
            device(
                "microvm-snapshot-request",
                vm_resource::Resource::new(TestSnapshotRequest),
            ),
            device("pic", vm_resource::Resource::new(TestPic)),
            device("pit", vm_resource::Resource::new(TestPit)),
        ];
        config.layout.chipset_low_mmio_size = 1024 * 1024 * 1024;
        config
    }

    /// Returns the `MemoryRange` that a mesh message carrying `start` and
    /// `end` decodes to, which no constructor checked.
    fn decoded_memory_range(start: u64, end: u64) -> MemoryRange {
        /// `MemoryRange`'s Protobuf representation.
        #[derive(mesh::payload::Protobuf)]
        struct EncodedMemoryRange {
            #[mesh(1)]
            start: u64,
            #[mesh(2)]
            end: u64,
        }

        let range: MemoryRange =
            mesh::payload::decode(&mesh::payload::encode(EncodedMemoryRange { start, end }))
                .unwrap();
        assert_eq!((range.start(), range.end()), (start, end));
        range
    }

    #[test]
    fn a_snapshot_ram_range_that_memory_range_refuses_is_rejected() {
        let block = MICROVM_MEMORY_BLOCK_SIZE_BYTES;
        let first = MemoryRange::new(0..block);
        let second = MemoryRange::new(block..2 * block);
        // The controller builds every range with `MemoryRange::new`: here, a
        // restore that expands a snapshot of the first block into the second.
        let mut config = valid_microvm_config();
        config.microvm.snapshot_memory_ranges = vec![first];
        config.microvm.restore_memory_ranges = vec![second];
        validate_machine_config(&config, None).unwrap();

        // A launch message that the controller did not build can carry any
        // range. The worker's load merges adjacent ranges with
        // `MemoryRange::new`.
        let page = MemoryRange::new(0..0x1000);
        let unaligned_end = decoded_memory_range(0x1000, 0x1800);
        let low = decoded_memory_range(0, block - 0x800);
        let high = decoded_memory_range(block - 0x800, block);
        let mut cases = vec![
            // Merged into 0..0x1800, which `MemoryRange::new` refuses, so the
            // load panics.
            (vec![page, unaligned_end], vec![], unaligned_end),
            (vec![page], vec![unaligned_end], unaligned_end),
            // Merged into the RAM layout's two blocks, so the load backs RAM
            // with the ranges as they are.
            (vec![low, high], vec![second], low),
        ];
        // An unaligned start, an unaligned end, and a reversed range, in
        // either list.
        for (start, end) in [(0x800, block), (0, block - 0x800), (block, 0)] {
            let range = decoded_memory_range(start, end);
            cases.push((vec![range], vec![], range));
            let range = decoded_memory_range(block + start, block + end);
            cases.push((vec![first], vec![range], range));
        }
        for (snapshot, restore, refused) in cases {
            let mut config = valid_microvm_config();
            config.microvm.snapshot_memory_ranges = snapshot;
            config.microvm.restore_memory_ranges = restore;
            assert_eq!(
                validate_machine_config(&config, None)
                    .unwrap_err()
                    .to_string(),
                format!(
                    "microVM snapshot RAM range {refused} is not 4-KiB-aligned or ends before it starts"
                ),
            );
        }
    }

    #[test]
    fn microvm_network_identity_embeds_ipv4_in_its_ipv6_identity() {
        for (spec, guest, prefix_length, gateway) in [
            ("10.0.0.2/24", "fd00::a00:2", 120, "fd00::a00:1"),
            ("192.168.5.37/28", "fd00::c0a8:525", 124, "fd00::c0a8:521"),
            ("172.16.0.9/12", "fd00::ac10:9", 108, "fd00::ac10:1"),
        ] {
            let network: MicrovmNetworkConfig = spec.parse().unwrap();
            assert_eq!(
                network.ipv6,
                MicrovmIpv6Config {
                    guest_ipv6: guest.parse().unwrap(),
                    prefix_length,
                    derived_gateway_ipv6: gateway.parse().unwrap(),
                },
                "{spec}"
            );
            assert!(
                network.command_line_fragment().ends_with(&format!(
                    " virtnet_ip6={guest}/{prefix_length} virtnet_gw6={gateway}"
                )),
                "{spec}"
            );
            let policy = network
                .bind_egress_policy(net_backend_resources::egress::EgressPolicyMode::AllowAll)
                .unwrap();
            let link = policy.ipv6_link().unwrap();
            assert_eq!(
                (link.guest(), link.prefix_length(), link.gateway()),
                (
                    guest.parse().unwrap(),
                    prefix_length,
                    gateway.parse().unwrap()
                )
            );
        }
        for reserved in ["virtnet_ip6=fd00::2/120", "virtnet_gw6=fd00::1"] {
            assert!(build_microvm_command_line(&[reserved.to_owned()], false).is_err());
        }
    }

    #[test]
    fn microvm_dns_bootstrap_names_either_gateway_canonically() {
        use net_backend_resources::egress::EgressAction;
        use net_backend_resources::egress::EgressPolicyMode;

        let network: MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let ipv4: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let ipv6: std::net::IpAddr = "fd00::a00:1".parse().unwrap();
        assert!(network.is_gateway(ipv4) && network.is_gateway(ipv6));
        assert!(!network.is_gateway("10.0.0.2".parse().unwrap()));
        assert!(!network.is_gateway("fd00::a00:2".parse().unwrap()));

        // A policy that permits DNS over IPv6 alone names the IPv6 gateway.
        let policy = |allow: &str| {
            network
                .bind_egress_policy(EgressPolicyMode::Rules {
                    default_action: EgressAction::Deny,
                    allow: vec![allow.parse().unwrap()],
                    deny: Vec::new(),
                })
                .unwrap()
                .gateway_dns_server()
        };
        assert_eq!(policy("10.0.0.1:udp:53"), Some(ipv4));
        assert_eq!(policy("fd00::a00:1:udp:53"), Some(ipv6));
        assert_eq!(policy("fd00::a00:1:tcp:443"), None);

        for (server, dns) in [
            (ipv4, "virtnet_dns=10.0.0.1"),
            (ipv6, "virtnet_dns=fd00::a00:1"),
        ] {
            let fragment = network.command_line_fragment_with_dns(Some(server));
            let tokens = fragment.split_ascii_whitespace().collect::<Vec<_>>();
            assert!(tokens.contains(&dns), "{fragment}");
            assert_eq!(
                microvm_command_line_dns_server(Some(&network), &tokens).unwrap(),
                Some(server)
            );
        }
        assert_eq!(
            microvm_command_line_dns_server(Some(&network), &[]).unwrap(),
            None
        );

        for (network, tokens) in [
            (Some(&network), &["virtnet_dns=fd00::a00:2"][..]),
            (Some(&network), &["virtnet_dns=fd00:0::a00:1"]),
            (Some(&network), &["virtnet_dns=010.0.0.1"]),
            (Some(&network), &["virtnet_dns=10.0.0.1,fd00::a00:1"]),
            (
                Some(&network),
                &["virtnet_dns=10.0.0.1", "virtnet_dns=fd00::a00:1"],
            ),
            (None, &["virtnet_dns=10.0.0.1"]),
        ] {
            assert!(
                microvm_command_line_dns_server(network, tokens).is_err(),
                "{tokens:?}"
            );
        }
    }

    #[test]
    fn microvm_ingress_bootstrap_is_host_owned() {
        let network: MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let dns = Some("10.0.0.1".parse().unwrap());
        for (ingress, token) in [
            (
                MicrovmIngress::PrivateNetworks,
                MICROVM_INGRESS_COMMAND_LINE_TOKEN,
            ),
            (
                MicrovmIngress::HostLoopback,
                MICROVM_HOST_LOOPBACK_INGRESS_COMMAND_LINE_TOKEN,
            ),
        ] {
            let fragment = network.command_line_fragment_with(dns, Some(ingress));
            assert_eq!(
                fragment,
                format!("{} {token}", network.command_line_fragment_with_dns(dns))
            );
            let tokens = fragment.split_ascii_whitespace().collect::<Vec<_>>();
            assert_eq!(
                microvm_command_line_ingress(Some(&network), &tokens).unwrap(),
                Some(ingress)
            );

            let mut cmdline = MICROVM_BASE_COMMAND_LINE.to_owned();
            append_microvm_virtio_discovery(
                &mut cmdline,
                Some((&network, dns, Some(ingress))),
                &[],
                false,
                false,
                &[],
            )
            .unwrap();
            assert!(cmdline.ends_with(&format!(
                "virtnet_dns=10.0.0.1 virtnet_ip6=fd00::a00:2/120 virtnet_gw6=fd00::a00:1 \
                 {token}"
            )));
            assert!(build_microvm_command_line(&[token.to_owned()], false).is_err());
        }
        assert_eq!(
            microvm_command_line_ingress(Some(&network), &[]).unwrap(),
            None
        );

        for (network, tokens) in [
            (Some(&network), &["virtnet_ingress=deny"][..]),
            (
                Some(&network),
                &[
                    MICROVM_INGRESS_COMMAND_LINE_TOKEN,
                    MICROVM_INGRESS_COMMAND_LINE_TOKEN,
                ],
            ),
            (
                Some(&network),
                &[
                    MICROVM_INGRESS_COMMAND_LINE_TOKEN,
                    MICROVM_HOST_LOOPBACK_INGRESS_COMMAND_LINE_TOKEN,
                ],
            ),
            (None, &[MICROVM_INGRESS_COMMAND_LINE_TOKEN]),
            (None, &[MICROVM_HOST_LOOPBACK_INGRESS_COMMAND_LINE_TOKEN]),
        ] {
            assert!(
                microvm_command_line_ingress(network, tokens).is_err(),
                "{tokens:?}"
            );
        }
    }

    #[test]
    fn microvm_sandbox_block_slots_are_stable() {
        let blocks = [
            MicrovmSandboxBlockConfig {
                role: MicrovmSandboxBlockRole::Distro,
                read_only: true,
            },
            MicrovmSandboxBlockConfig {
                role: MicrovmSandboxBlockRole::Scratch,
                read_only: false,
            },
        ];
        validate_microvm_sandbox_blocks(&blocks, false).unwrap();
        assert_eq!(
            MICROVM_VIRTIO_SANDBOX_BLOCK_MMIO_BASES,
            [0xd000_3000, 0xd000_6000]
        );

        let mut cmdline = MICROVM_BASE_COMMAND_LINE.to_owned();
        append_microvm_virtio_discovery(&mut cmdline, None, &[], false, false, &blocks).unwrap();
        assert_eq!(
            cmdline,
            format!(
                "{MICROVM_BASE_COMMAND_LINE} \
                 virtio_mmio.device=0x1000@0xd0001000:17 \
                 virtio_mmio.device=0x1000@0xd0003000:19 \
                 virtio_mmio.device=0x1000@0xd0006000:22"
            )
        );
    }

    #[test]
    fn microvm_control_console_slot_is_stable() {
        let mut cmdline = MICROVM_CONSOLE_COMMAND_LINE.to_owned();
        append_microvm_virtio_discovery(&mut cmdline, None, &[], true, true, &[]).unwrap();
        assert_eq!(
            cmdline,
            format!(
                "{MICROVM_CONSOLE_COMMAND_LINE} \
                 virtio_mmio.device=0x1000@0xd0001000:17 \
                 virtio_mmio.device=0x1000@0xd0002000:18 \
                 virtio_mmio.device=0x1000@0xd0007000:23 \
                 {MICROVM_CONTROL_TTY_COMMAND_LINE}"
            )
        );
    }

    #[test]
    fn microvm_virtio_slots_have_their_own_ioapic_inputs() {
        let irqs = [
            MICROVM_VIRTIO_NET_IRQ,
            MICROVM_VIRTIO_FS_IRQ,
            MICROVM_VIRTIO_CONSOLE_IRQ,
            MicrovmSandboxBlockRole::Distro.irq(),
            MicrovmSandboxBlockRole::Scratch.irq(),
            MICROVM_VIRTIO_CONTROL_CONSOLE_IRQ,
        ];
        assert_eq!(irqs, [16, 17, 18, 19, 22, 23]);
        assert_eq!(
            MICROVM_VIRTIO_MMIO_BASES.map(|mmio_base| microvm_virtio_irq(mmio_base).unwrap()),
            irqs
        );
        // The window at 0xd0000000 + n * 0x1000 interrupts on input 16 + n,
        // past the ISA IRQs, which the PIC also sees and the PIT and RTC use.
        for mmio_base in MICROVM_VIRTIO_MMIO_BASES {
            let window = (mmio_base - MICROVM_VIRTIO_NET_MMIO_BASE) / MICROVM_VIRTIO_MMIO_LEN;
            assert_eq!(
                microvm_virtio_irq(mmio_base),
                Some(MICROVM_VIRTIO_IRQ_BASE + window as u32)
            );
        }
        for (role, irq) in [
            (MicrovmSandboxBlockRole::Distro, 19),
            (MicrovmSandboxBlockRole::Scratch, 22),
        ] {
            assert_eq!(microvm_virtio_irq(role.mmio_base()), Some(irq));
        }
        // The unassigned windows keep inputs 20 and 21 free, and no window
        // past the last slot has an input.
        for mmio_base in [0xd000_4000, 0xd000_5000, 0xd000_8000] {
            assert_eq!(microvm_virtio_irq(mmio_base), None);
        }
        assert_eq!(
            u32::from(MICROVM_IOAPIC_INPUTS),
            MICROVM_VIRTIO_IRQ_BASE + 8
        );
        assert!(MICROVM_LEVEL_TRIGGERED_IRQS.is_empty());
    }

    #[test]
    fn microvm_virtio_irq_validation_rejects_collisions() {
        validate_microvm_virtio_reservations().unwrap();
        let slot = |window: u64, irq| {
            (
                MICROVM_VIRTIO_NET_MMIO_BASE + window * MICROVM_VIRTIO_MMIO_LEN,
                Some(irq),
            )
        };
        validate_microvm_virtio_irqs([slot(0, 16), slot(1, 17), slot(7, 23)]).unwrap();
        for slots in [
            // Two slots on one input.
            vec![slot(0, 16), slot(1, 16)],
            // ISA IRQs, which the PIC also sees: the RTC's and a free one.
            vec![slot(0, 8)],
            vec![slot(0, 15)],
            // Past the IOAPIC's last input.
            vec![slot(0, 24)],
            // No interrupt.
            vec![(MICROVM_VIRTIO_NET_MMIO_BASE, None)],
        ] {
            assert!(
                validate_microvm_virtio_irqs(slots.clone()).is_err(),
                "{slots:?}"
            );
        }
    }

    #[test]
    fn microvm_discovery_token_mismatch_names_the_token() {
        let expected = [
            format!("virtio_mmio.device=0x1000@0xd0000000:{MICROVM_VIRTIO_NET_IRQ}"),
            format!("virtio_mmio.device=0x1000@0xd0001000:{MICROVM_VIRTIO_FS_IRQ}"),
        ];
        check_microvm_discovery_tokens(
            &["quiet", expected[0].as_str(), expected[1].as_str()],
            &expected,
        )
        .unwrap();
        check_microvm_discovery_tokens(&["quiet"], &[]).unwrap();
        // A token that places its device on another interrupt, such as the
        // NIC's ISA IRQ before each slot had an IOAPIC input of its own, is
        // named, not only reported out of order.
        let error = check_microvm_discovery_tokens(
            &[
                "quiet",
                "virtio_mmio.device=0x1000@0xd0000000:10",
                expected[1].as_str(),
            ],
            &expected,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.ends_with(
                "found `virtio_mmio.device=0x1000@0xd0000000:10` where \
                 `virtio_mmio.device=0x1000@0xd0000000:16` belongs"
            ),
            "{error}"
        );
        let error = check_microvm_discovery_tokens(
            &[expected[1].as_str(), expected[0].as_str()],
            &expected,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.ends_with(&format!(
                "found `{}` where `{}` belongs",
                expected[1], expected[0]
            )),
            "{error}"
        );
        assert!(check_microvm_discovery_tokens(&[expected[1].as_str()], &expected).is_err());
    }

    #[test]
    fn microvm_ioapic_inputs_have_backend_routes() {
        // The MP table routes every input of the IOAPIC, and every backend
        // keeps a route for each: KVM claims a GSI, and MSHV and WHP a route.
        assert_eq!(MICROVM_IOAPIC_INPUTS, 24);
        assert_eq!(usize::from(MICROVM_IOAPIC_INPUTS), virt::irqcon::IRQ_LINES);
    }

    #[test]
    fn microvm_shared_status_slots_are_stable() {
        let slots = [
            (MICROVM_VIRTIO_NET_MMIO_BASE, 0x3_0000),
            (MICROVM_VIRTIO_FS_MMIO_BASE, 0x3_0004),
            (MICROVM_VIRTIO_CONSOLE_MMIO_BASE, 0x3_0008),
            (MICROVM_VIRTIO_BLK_MMIO_BASE, 0x3_000c),
            (MICROVM_VIRTIO_SCRATCH_BLK_MMIO_BASE, 0x3_0018),
            (MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE, 0x3_001c),
        ];
        assert_eq!(
            slots.map(|(mmio_base, _)| mmio_base),
            MICROVM_VIRTIO_MMIO_BASES
        );
        for (mmio_base, expected_gpa) in slots {
            assert_eq!(microvm_virtio_status_gpa(mmio_base), Some(expected_gpa));
            assert_eq!(expected_gpa % size_of::<u32>() as u64, 0);
            assert!(
                expected_gpa < MICROVM_SHARED_STATUS_PAGE_GPA + MICROVM_SHARED_STATUS_PAGE_SIZE
            );
        }
        // The unassigned windows have no status word, and neither does any
        // window past the last slot.
        assert_eq!(microvm_virtio_status_gpa(0xd000_4000), None);
        assert_eq!(microvm_virtio_status_gpa(0xd000_5000), None);
        assert_eq!(microvm_virtio_status_gpa(0xd000_8000), None);
        assert_eq!(microvm_virtio_status_gpa(0xd000_9000), None);
    }

    /// Returns the numbers of the feature bits that `features` sets.
    fn feature_bits(features: u64) -> Vec<u32> {
        (0..u64::BITS)
            .filter(|bit| features & (1 << bit) != 0)
            .collect()
    }

    #[test]
    fn microvm_virtio_feature_masks_are_exact() {
        let masks = [
            (MICROVM_VIRTIO_NET_FEATURES, vec![5, 32]),
            (MICROVM_VIRTIO_FS_FEATURES, vec![28, 29, 32]),
            (MICROVM_VIRTIO_CONSOLE_FEATURES, vec![28, 29, 32]),
            (
                microvm_sandbox_block_features(MicrovmSandboxBlockRole::Distro),
                vec![2, 5, 6, 9, 10, 28, 29, 32],
            ),
            (
                microvm_sandbox_block_features(MicrovmSandboxBlockRole::Scratch),
                vec![2, 6, 9, 10, 28, 29, 32],
            ),
        ];
        for (features, bits) in masks {
            assert_eq!(feature_bits(features), bits);
            // Every device is a virtio 1.0 device with split virtqueues, and
            // the microVM has no IOMMU.
            assert_ne!(features & VIRTIO_F_VERSION_1, 0);
            assert_eq!(features & (1 << 34), 0, "packed virtqueues are offered");
            assert_eq!(features & (1 << 33), 0, "access-platform is offered");
        }
        // The consoles report no size.
        assert_eq!(MICROVM_VIRTIO_CONSOLE_FEATURES & 1, 0);
        assert_eq!(
            microvm_sandbox_block_features(MicrovmSandboxBlockRole::Distro),
            MICROVM_VIRTIO_DISTRO_BLK_FEATURES
        );
        assert_eq!(
            microvm_sandbox_block_features(MicrovmSandboxBlockRole::Scratch),
            MICROVM_VIRTIO_SCRATCH_BLK_FEATURES
        );
    }

    #[test]
    fn microvm_filesystem_slot_is_stable() {
        assert_eq!(
            MICROVM_FILESYSTEM_SLOTS.map(|slot| (
                slot.stable_id,
                slot.tag,
                slot.mmio_base,
                slot.irq
            )),
            [("fs:microvm0", "microvm", 0xd000_1000, 17)]
        );
        assert_eq!(
            MICROVM_FILESYSTEM_SLOTS[0].discovery_token(),
            "virtio_mmio.device=0x1000@0xd0001000:17"
        );
        validate_microvm_virtio_reservations().unwrap();
        assert!(!MICROVM_VIRTIO_MMIO_BASES.contains(&0xd000_8000));
    }

    fn filesystem(target: &str, access: MicrovmFilesystemAccess) -> MicrovmFilesystemConfig {
        MicrovmFilesystemConfig::new(target.to_owned(), access).unwrap()
    }

    fn child(name: &str, access: MicrovmFilesystemAccess) -> MicrovmFilesystemChildConfig {
        MicrovmFilesystemChildConfig::new(name.to_owned(), access).unwrap()
    }

    #[test]
    fn microvm_filesystems_occupy_one_slot() {
        use MicrovmFilesystemAccess::ReadOnly;
        use MicrovmFilesystemAccess::ReadWrite;

        validate_microvm_filesystems(&[]).unwrap();
        validate_microvm_filesystems(&[filesystem("/workspace", ReadWrite)]).unwrap();
        assert_eq!(
            validate_microvm_filesystems(&[
                filesystem("/workspace", ReadWrite),
                filesystem("/opt/hostedtoolcache", ReadOnly),
            ]),
            Err(InvalidMicrovmFilesystemConfig::TooManyFilesystems)
        );
    }

    #[test]
    fn microvm_aggregate_filesystem_is_canonical_and_consistent() {
        use MicrovmFilesystemAccess::ReadOnly;
        use MicrovmFilesystemAccess::ReadWrite;

        let aggregate = MicrovmFilesystemConfig::new_aggregate(
            "/run/nvx/shares".to_owned(),
            vec![
                child("0", ReadOnly)
                    .with_access_policy(vec!["secret".to_owned()], Vec::new(), Vec::new())
                    .unwrap(),
                child("work-tree_1.x", ReadOnly),
            ],
        )
        .unwrap();
        assert!(aggregate.is_aggregate());
        assert_eq!(aggregate.access, ReadOnly);
        assert!(aggregate.denied_paths.is_empty());
        assert_eq!(aggregate.children[0].denied_paths, ["secret"]);
        assert!(!filesystem("/workspace", ReadOnly).is_aggregate());
        // The aggregate is read-write when any child is.
        assert_eq!(
            MicrovmFilesystemConfig::new_aggregate(
                "/run/nvx/shares".to_owned(),
                vec![child("0", ReadOnly), child("1", ReadWrite)],
            )
            .unwrap()
            .access,
            ReadWrite
        );
        // The policy belongs to the children.
        assert_eq!(
            aggregate
                .clone()
                .with_access_policy(vec!["x".to_owned()], Vec::new(), Vec::new()),
            Err(InvalidMicrovmFilesystemConfig::AggregatePolicyPaths)
        );
        assert_eq!(
            aggregate
                .with_access_policy(Vec::new(), Vec::new(), Vec::new())
                .unwrap()
                .children
                .len(),
            2
        );

        for name in ["", ".", "..", "a/b", "a b", "a,b", "a:b", &"x".repeat(65)] {
            assert_eq!(
                MicrovmFilesystemChildConfig::new(name.to_owned(), ReadOnly),
                Err(InvalidMicrovmFilesystemConfig::InvalidChildName(
                    name.to_owned()
                ))
            );
        }
        assert_eq!(
            child("0", ReadOnly).with_access_policy(Vec::new(), Vec::new(), vec!["out".to_owned()]),
            Err(InvalidMicrovmFilesystemConfig::ReadOnlyWritablePaths)
        );
        for (children, expected) in [
            (
                Vec::new(),
                InvalidMicrovmFilesystemConfig::InvalidChildCount,
            ),
            (
                (0..=MICROVM_FILESYSTEM_MAX_CHILDREN)
                    .map(|index| child(&index.to_string(), ReadOnly))
                    .collect(),
                InvalidMicrovmFilesystemConfig::InvalidChildCount,
            ),
            (
                vec![child("0", ReadOnly), child("0", ReadWrite)],
                InvalidMicrovmFilesystemConfig::DuplicateChildName("0".to_owned()),
            ),
            (
                (0..9)
                    .map(|index| {
                        child(&index.to_string(), ReadOnly)
                            .with_access_policy(
                                (0..4)
                                    .map(|path| format!("{path}{}", "x".repeat(4000)))
                                    .collect(),
                                Vec::new(),
                                Vec::new(),
                            )
                            .unwrap()
                    })
                    .collect(),
                InvalidMicrovmFilesystemConfig::AggregatePolicyPathsTooLarge,
            ),
        ] {
            assert_eq!(
                MicrovmFilesystemConfig::new_aggregate("/shares".to_owned(), children),
                Err(expected)
            );
        }
        assert!(
            MicrovmFilesystemConfig::new_aggregate(
                "relative".to_owned(),
                vec![child("0", ReadOnly)]
            )
            .is_err()
        );
    }

    #[test]
    fn microvm_aggregate_file_children_have_no_policy_paths() {
        use MicrovmFilesystemAccess::ReadOnly;
        use MicrovmFilesystemAccess::ReadWrite;

        let file = MicrovmFilesystemChildConfig::new_file("1".to_owned(), ReadWrite).unwrap();
        assert!(file.is_file());
        assert_eq!(file.kind, MicrovmFilesystemChildKind::File);
        assert!(!child("0", ReadOnly).is_file());
        // The mode applies to the whole file, which no policy path can narrow.
        for (denied, allowed, writable) in [
            (vec!["x".to_owned()], Vec::new(), Vec::new()),
            (Vec::new(), vec!["x".to_owned()], Vec::new()),
            (Vec::new(), Vec::new(), vec!["x".to_owned()]),
        ] {
            assert_eq!(
                file.clone().with_access_policy(denied, allowed, writable),
                Err(InvalidMicrovmFilesystemConfig::FileChildPolicyPaths(
                    "1".to_owned()
                ))
            );
        }
        let file = file
            .with_access_policy(Vec::new(), Vec::new(), Vec::new())
            .unwrap();
        assert_eq!(
            MicrovmFilesystemChildConfig::new_file("a/b".to_owned(), ReadOnly),
            Err(InvalidMicrovmFilesystemConfig::InvalidChildName(
                "a/b".to_owned()
            ))
        );
        // Files and directories share an aggregate.
        let aggregate = MicrovmFilesystemConfig::new_aggregate(
            "/run/nvx/shares".to_owned(),
            vec![child("0", ReadOnly), file],
        )
        .unwrap();
        assert_eq!(aggregate.access, ReadWrite);
        assert_eq!(
            aggregate
                .children
                .iter()
                .map(|child| child.kind.as_str())
                .collect::<Vec<_>>(),
            ["directory", "file"]
        );
    }

    #[test]
    fn microvm_filesystem_access_policy_is_canonical_and_consistent() {
        use MicrovmFilesystemAccess::ReadOnly;
        use MicrovmFilesystemAccess::ReadWrite;
        use MicrovmFilesystemPathKind::Allowed;
        use MicrovmFilesystemPathKind::Denied;
        use MicrovmFilesystemPathKind::Writable;

        fn owned(paths: &[&str]) -> Vec<String> {
            paths.iter().map(|path| (*path).to_owned()).collect()
        }
        let policy = |access, denied: &[&str], allowed: &[&str], writable: &[&str]| {
            filesystem("/workspace", access).with_access_policy(
                owned(denied),
                owned(allowed),
                owned(writable),
            )
        };

        // A denied path may nest inside an allowed path, and lexical order
        // puts `logs-old` before `logs/...`.
        let config = policy(
            ReadWrite,
            &["logs", "logs-old", "logs/payloads/private"],
            &["logs/payloads"],
            &["logs/payloads/out", "out"],
        )
        .unwrap();
        assert_eq!(config.allowed_paths, ["logs/payloads"]);
        assert_eq!(config.writable_paths, ["logs/payloads/out", "out"]);
        assert_eq!(
            config
                .clone()
                .with_owner(MicrovmFilesystemOwner::Caller)
                .owner,
            MicrovmFilesystemOwner::Caller
        );
        assert_eq!(
            filesystem("/workspace", ReadOnly)
                .with_denied_paths(owned(&["secrets"]))
                .unwrap()
                .denied_paths,
            ["secrets"]
        );

        for (access, denied, allowed, writable, expected) in [
            (
                ReadWrite,
                vec!["a", "a/b"],
                vec![],
                vec![],
                InvalidMicrovmFilesystemConfig::OverlappingDeniedPaths,
            ),
            (
                ReadWrite,
                vec!["b", "a"],
                vec![],
                vec![],
                InvalidMicrovmFilesystemConfig::NonCanonicalPolicyPaths(Denied),
            ),
            (
                ReadWrite,
                vec!["a"],
                vec!["a/c", "a/b"],
                vec![],
                InvalidMicrovmFilesystemConfig::NonCanonicalPolicyPaths(Allowed),
            ),
            (
                ReadWrite,
                vec![],
                vec![],
                vec!["out", "out"],
                InvalidMicrovmFilesystemConfig::NonCanonicalPolicyPaths(Writable),
            ),
            (
                ReadWrite,
                vec!["a"],
                vec!["a/../b"],
                vec![],
                InvalidMicrovmFilesystemConfig::InvalidPolicyPath(Allowed, "a/../b".to_owned()),
            ),
            (
                ReadWrite,
                vec![],
                vec![],
                vec!["/out"],
                InvalidMicrovmFilesystemConfig::InvalidPolicyPath(Writable, "/out".to_owned()),
            ),
            (
                ReadWrite,
                vec!["a"],
                vec!["b"],
                vec![],
                InvalidMicrovmFilesystemConfig::MisplacedAllowedPath("b".to_owned()),
            ),
            (
                ReadWrite,
                vec!["a"],
                vec!["a"],
                vec![],
                InvalidMicrovmFilesystemConfig::MisplacedAllowedPath("a".to_owned()),
            ),
            (
                ReadWrite,
                vec!["a"],
                vec!["a/b", "a/b/c"],
                vec![],
                InvalidMicrovmFilesystemConfig::MisplacedAllowedPath("a/b/c".to_owned()),
            ),
            (
                ReadOnly,
                vec![],
                vec![],
                vec!["out"],
                InvalidMicrovmFilesystemConfig::ReadOnlyWritablePaths,
            ),
            (
                ReadWrite,
                vec![],
                vec![],
                vec!["out", "out/cache"],
                InvalidMicrovmFilesystemConfig::OverlappingWritablePaths,
            ),
            (
                ReadWrite,
                vec!["a"],
                vec!["a/b/c"],
                vec!["a/b"],
                InvalidMicrovmFilesystemConfig::HiddenWritablePath("a/b".to_owned()),
            ),
        ] {
            assert_eq!(policy(access, &denied, &allowed, &writable), Err(expected));
        }
        assert_eq!(
            policy(ReadWrite, &[], &[], &vec!["out"; 129]),
            Err(InvalidMicrovmFilesystemConfig::TooManyPolicyPaths(Writable))
        );
    }

    #[test]
    fn microvm_filesystem_root_is_denied_only_with_allowed_paths() {
        use MicrovmFilesystemAccess::ReadWrite;

        fn owned(paths: &[&str]) -> Vec<String> {
            paths.iter().map(|path| (*path).to_owned()).collect()
        }
        let config = filesystem("/workspace", ReadWrite)
            .with_access_policy(
                owned(&["", "tools/bin/secret"]),
                owned(&["config.json", "tools/bin"]),
                owned(&["config.json"]),
            )
            .unwrap();
        assert_eq!(config.denied_paths, ["", "tools/bin/secret"]);
        let child = child("0", ReadWrite)
            .with_access_policy(owned(&[""]), owned(&["file"]), Vec::new())
            .unwrap();
        assert_eq!(child.denied_paths, [""]);

        for (denied, allowed, writable, expected) in [
            (
                vec![""],
                vec![],
                vec![],
                InvalidMicrovmFilesystemConfig::HiddenRootWithoutAllowedPaths,
            ),
            (
                vec!["", "secret"],
                vec!["file"],
                vec![],
                InvalidMicrovmFilesystemConfig::OverlappingDeniedPaths,
            ),
            (
                vec![""],
                vec!["file"],
                vec!["other"],
                InvalidMicrovmFilesystemConfig::HiddenWritablePath("other".to_owned()),
            ),
            (
                vec![],
                vec![""],
                vec![],
                InvalidMicrovmFilesystemConfig::InvalidPolicyPath(
                    MicrovmFilesystemPathKind::Allowed,
                    String::new(),
                ),
            ),
            (
                vec![],
                vec![],
                vec![""],
                InvalidMicrovmFilesystemConfig::InvalidPolicyPath(
                    MicrovmFilesystemPathKind::Writable,
                    String::new(),
                ),
            ),
        ] {
            assert_eq!(
                filesystem("/workspace", ReadWrite).with_access_policy(
                    owned(&denied),
                    owned(&allowed),
                    owned(&writable),
                ),
                Err(expected)
            );
        }
    }

    #[test]
    fn microvm_filesystem_policy_names_may_contain_spaces() {
        use MicrovmFilesystemAccess::ReadWrite;
        use MicrovmFilesystemPathKind::Denied;

        fn owned(paths: &[&str]) -> Vec<String> {
            paths.iter().map(|path| (*path).to_owned()).collect()
        }
        let config = filesystem("/workspace", ReadWrite)
            .with_access_policy(
                owned(&["Program Files"]),
                owned(&["Program Files/My Tool"]),
                owned(&["Program Files/My Tool/out dir"]),
            )
            .unwrap();
        assert_eq!(config.allowed_paths, ["Program Files/My Tool"]);
        for path in [
            " leading",
            "trailing ",
            "name/ leading",
            "name /x",
            "tab\tname",
            "line\nbreak",
            "no\u{a0}break",
        ] {
            assert_eq!(
                validate_microvm_filesystem_policy_paths(Denied, &[path.to_owned()]),
                Err(InvalidMicrovmFilesystemConfig::InvalidPolicyPath(
                    Denied,
                    path.to_owned()
                )),
                "{path:?}"
            );
        }
    }

    #[test]
    fn microvm_discovery_bootstraps_one_filesystem() {
        let network: MicrovmNetworkConfig = "10.0.0.2/24".parse().unwrap();
        let aggregate = MicrovmFilesystemConfig::new_aggregate(
            "/run/nvx/shares".to_owned(),
            vec![
                child("0", MicrovmFilesystemAccess::ReadWrite),
                child("1", MicrovmFilesystemAccess::ReadOnly),
            ],
        )
        .unwrap();
        let mut cmdline = MICROVM_CONSOLE_COMMAND_LINE.to_owned();
        append_microvm_virtio_discovery(
            &mut cmdline,
            Some((&network, None, None)),
            std::slice::from_ref(&aggregate),
            true,
            true,
            &[],
        )
        .unwrap();
        assert_eq!(
            cmdline,
            format!(
                "{MICROVM_CONSOLE_COMMAND_LINE} \
                 virtio_mmio.device=0x1000@0xd0000000:16 \
                 virtio_mmio.device=0x1000@0xd0001000:17 \
                 virtio_mmio.device=0x1000@0xd0002000:18 \
                 virtio_mmio.device=0x1000@0xd0007000:23 \
                 {MICROVM_CONTROL_TTY_COMMAND_LINE} \
                 virtnet_ip=10.0.0.2 virtnet_mask=255.255.255.0 virtnet_gw=10.0.0.1 \
                 virtnet_ip6=fd00::a00:2/120 virtnet_gw6=fd00::a00:1 \
                 virtfs_dir=/run/nvx/shares virtfs_tag=microvm virtfs_mode=rw virtfs_aggregate=1"
            )
        );

        // A single directory has no aggregate marker.
        let filesystems = [
            filesystem("/workspace", MicrovmFilesystemAccess::ReadWrite),
            filesystem("/opt/hostedtoolcache", MicrovmFilesystemAccess::ReadOnly),
        ];
        let mut cmdline = MICROVM_BASE_COMMAND_LINE.to_owned();
        append_microvm_virtio_discovery(&mut cmdline, None, &filesystems[..1], false, false, &[])
            .unwrap();
        assert_eq!(
            cmdline,
            format!(
                "{MICROVM_BASE_COMMAND_LINE} virtio_mmio.device=0x1000@0xd0001000:17 \
                 virtfs_dir=/workspace virtfs_tag=microvm virtfs_mode=rw"
            )
        );

        let mut cmdline = MICROVM_BASE_COMMAND_LINE.to_owned();
        assert!(
            append_microvm_virtio_discovery(&mut cmdline, None, &filesystems, false, false, &[])
                .is_err()
        );
        assert!(build_microvm_command_line(&["virtfs_aggregate=1".to_owned()], false).is_err());
    }

    #[test]
    fn microvm_sandbox_block_validation_rejects_invalid_layouts() {
        let distro = MicrovmSandboxBlockConfig {
            role: MicrovmSandboxBlockRole::Distro,
            read_only: true,
        };
        let scratch = MicrovmSandboxBlockConfig {
            role: MicrovmSandboxBlockRole::Scratch,
            read_only: false,
        };
        let read_only_scratch = MicrovmSandboxBlockConfig {
            read_only: true,
            ..scratch
        };
        for (blocks, error) in [
            (vec![read_only_scratch], "must be writable"),
            (vec![scratch, distro], "unique and in fixed order"),
            (vec![distro, distro], "unique and in fixed order"),
            (
                vec![distro, distro, scratch],
                "at most one read-only distro layer and one writable scratch device",
            ),
            (
                vec![distro, scratch, scratch],
                "at most one read-only distro layer and one writable scratch device",
            ),
        ] {
            let message = validate_microvm_sandbox_blocks(&blocks, false)
                .unwrap_err()
                .to_string();
            assert!(message.contains(error), "{blocks:?}: {message}");
        }
    }

    #[test]
    fn ramfs_overlay_allows_only_a_read_only_distro_without_scratch() {
        let distro = MicrovmSandboxBlockConfig {
            role: MicrovmSandboxBlockRole::Distro,
            read_only: true,
        };
        let scratch = MicrovmSandboxBlockConfig {
            role: MicrovmSandboxBlockRole::Scratch,
            read_only: false,
        };
        assert!(!ramfs_overlay_requested("quiet").unwrap());
        assert!(ramfs_overlay_requested("quiet nvx_overlay_upper=ramfs").unwrap());
        assert!(ramfs_overlay_requested("nvx_overlay_upper=disk").is_err());
        assert!(ramfs_overlay_requested("nvx_overlay_upper=").is_err());
        assert!(ramfs_overlay_requested("quiet nvx_overlay_upper").is_err());
        assert!(
            ramfs_overlay_requested("nvx_overlay_upper=ramfs nvx_overlay_upper=ramfs").is_err()
        );
        assert!(ramfs_overlay_requested("nvx_overlay_upper=ramfs nvx_overlay_upper").is_err());
        assert!(ramfs_overlay_requested("nvx_overlay_upper nvx_overlay_upper=ramfs").is_err());
        assert!(validate_microvm_sandbox_blocks(&[distro], false).is_err());
        validate_microvm_sandbox_blocks(&[distro], true).unwrap();
        assert!(validate_microvm_sandbox_blocks(&[], true).is_err());
        assert!(validate_microvm_sandbox_blocks(&[scratch], true).is_err());
        assert!(validate_microvm_sandbox_blocks(&[distro, scratch], true).is_err());

        let mut cmdline = format!("{MICROVM_BASE_COMMAND_LINE} nvx_overlay_upper=ramfs");
        append_microvm_virtio_discovery(&mut cmdline, None, &[], false, false, &[distro]).unwrap();
        assert!(cmdline.contains("virtio_mmio.device=0x1000@0xd0003000:19"));
        assert!(!cmdline.contains("virtio_mmio.device=0x1000@0xd0006000:22"));

        let mut cmdline = format!("{MICROVM_BASE_COMMAND_LINE} nvx_overlay_upper");
        assert!(
            append_microvm_virtio_discovery(
                &mut cmdline,
                None,
                &[],
                false,
                false,
                &[distro, scratch]
            )
            .is_err()
        );
    }
}

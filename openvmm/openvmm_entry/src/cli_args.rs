// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CLI argument parsing.
//!
//! Code in this module must not instantiate any complex VM objects!
//!
//! In other words, this module is only responsible for marshalling raw CLI
//! strings into typed Rust structs/enums, and should consist of entirely _pure
//! functions_.
//!
//! e.g: instead of opening a `File` directly, parse the specified file path
//! into a `PathBuf`, and allow later parts of the init flow to handle opening
//! the file.

// NOTE: This module itself is not pub, but the Options struct below is
//       re-exported as pub in main to make this lint fire. It won't fire on
//       anything else on this file though.
#![warn(missing_docs)]

use crate::usb::UsbBackend;
use anyhow::Context;
use clap::Parser;
use clap::ValueEnum;
use cxl_spec::CfmwsWindowRestrictions;
use guid::Guid;
use net_backend_resources::mac_address::MacAddress;
use openvmm_defs::config::DEFAULT_PCAT_BOOT_ORDER;
use openvmm_defs::config::DeviceVtl;
use openvmm_defs::config::PcatBootDevice;
use openvmm_defs::config::PcieHotplugMode;
use openvmm_defs::config::Vtl2BaseAddressType;
use openvmm_defs::config::X2ApicConfig;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use thiserror::Error;

/// Parse CLI options, using a thread with a larger stack on Windows to avoid
/// stack overflow in debug builds due to clap's deep stack usage.
/// See <https://github.com/clap-rs/clap/issues/5134>.
pub(crate) fn parse_options() -> Options {
    // In non-optimized builds, clap uses an embarrassing amount of stack space
    // to construct the `Command` instance for `Options`, more than the Windows
    // default of 1MB. This has been known since 2023:
    // <https://github.com/clap-rs/clap/issues/5134>, but no one has stepped up
    // to fix it.
    //
    // Work around this by running the code on a thread with lots of stack
    // space. This is easier and more reliable than configuring the PE binary to
    // have a larger stack.
    fn on_big_stack<R: Send>(f: impl Send + FnOnce() -> R) -> R {
        cfg_select! {
            windows => std::thread::scope(|s| {
                std::thread::Builder::new()
                    .stack_size(0x400000)
                    .spawn_scoped(s, f)
                    .unwrap()
                    .join()
                    .unwrap()
            }),
            _ => f(),
        }
    }

    on_big_stack(Options::parse)
}

const DEFAULT_MEMORY_SIZE: u64 = 1024 * 1024 * 1024;

/// Guest memory configuration parsed from `--memory` (and, flattened, from
/// `--numa`).
///
/// Fields are the raw parsed options; callers apply the defaults (`size`
/// defaults to [`DEFAULT_MEMORY_SIZE`]; `transparent_hugepages` defaults to
/// `!hugepages`). Cross-field validation lives in [`MemoryCli::validate`].
#[derive(Debug, Clone, Default, PartialEq, Eq, vmm_cli::KeyValueArgs)]
pub struct MemoryCli {
    /// Guest RAM size. Defaults to [`DEFAULT_MEMORY_SIZE`] when unset.
    pub size: Option<vmm_cli::MemorySize>,
    /// Maximum total guest RAM, including the startup size.
    pub max: Option<vmm_cli::MemorySize>,
    /// Whether shared file-backed memory was explicitly requested (tri-state:
    /// unset / `on` / `off`).
    #[kv(flag)]
    pub shared: Option<bool>,
    /// Whether to prefetch guest RAM.
    #[kv(flag)]
    pub prefetch: bool,
    /// Whether to use transparent huge pages. When unset, defaults to enabled
    /// unless `hugepages` is set.
    #[kv(flag, key = "thp")]
    pub transparent_hugepages: Option<bool>,
    /// Whether to use explicit hugetlb memfd backing for guest RAM.
    #[kv(flag)]
    pub hugepages: bool,
    /// Explicit hugetlb page size.
    pub hugepage_size: Option<vmm_cli::MemorySize>,
    /// File used to back guest RAM.
    pub file: Option<PathBuf>,
}

impl MemoryCli {
    /// Validate cross-field constraints shared by `--memory` and `--numa`.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.max
                .is_none_or(|max| max.0 >= self.size.map_or(DEFAULT_MEMORY_SIZE, |size| size.0)),
            "memory max must be at least size"
        );
        if self.hugepage_size.is_some() && !self.hugepages {
            anyhow::bail!("hugepage_size requires hugepages=on");
        }
        if self.hugepages {
            if self.shared == Some(false) {
                anyhow::bail!("hugepages=on conflicts with shared=off");
            }
            if self.file.is_some() {
                anyhow::bail!("hugepages=on conflicts with file=...");
            }
        }
        Ok(())
    }
}

/// NUMA node configuration parsed from `--numa`.
#[derive(Debug, Clone, PartialEq, Eq, vmm_cli::KeyValueArgs)]
pub struct NumaNodeCli {
    /// Memory configuration (size, shared, prefetch, hugepages, etc.).
    #[kv(flatten)]
    pub memory: MemoryCli,
    /// Host NUMA node to bind memory allocation to.
    pub host_numa_node: Option<u32>,
    /// Explicit VP indices for this node.
    pub vps: Option<vmm_cli::BracketRangeList>,
}

/// NUMA distance parsed from `--numa-distance`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumaDistanceCli {
    /// Source node index.
    pub src: u32,
    /// Destination node index.
    pub dst: u32,
    /// Distance value (10-255, 255 = unreachable).
    pub distance: u8,
}

/// OpenVMM virtual machine monitor.
///
/// This is not yet a stable interface and may change radically between
/// versions.
#[derive(Parser)]
#[command(
    name = "openvmm",
    version = openvmm_build_info::get().version(),
    long_version = openvmm_build_info::get().long_version(),
)]
pub struct Options {
    /// Disable persistent guest-RAM locking while keeping CPU copies available.
    ///
    /// Unsupported export operations fail when requested.
    /// VMBus rings and synthetic-page loans may be unavailable. Host-owned
    /// I/O buffers are not restricted. MSHV SNP uses non-lockable backing
    /// automatically, without this option.
    #[clap(long)]
    pub force_guest_memory_bounce: bool,

    /// processor count
    #[clap(short = 'p', long, value_name = "COUNT", default_value = "1")]
    pub processors: u32,

    /// guest RAM configuration (`SIZE` or `key=value[,key=value...]`)
    #[clap(
        short = 'm',
        long,
        value_name = "PARAMS",
        default_value = "1GB",
        value_parser = parse_memory_config,
        conflicts_with = "numa",
        long_help = r#"Configure guest RAM.

Syntax: SIZE | key=value[,key=value...]

Size suffixes accept K, M, G, and T, optionally followed by B.

Options:
    size=<SIZE>              guest RAM size, default 1GB
    max=<SIZE>               total RAM limit; growth requires an explicit --virtio-mem device
    shared[=on|off]          use shared file-backed RAM, default on
    prefetch[=on|off]        pre-populate guest RAM mappings
    thp[=on|off]             mark guest RAM as THP-eligible (Linux), default on
    hugepages[=on|off]       allocate RAM from hugetlb/large pages (Linux, Windows)
    hugepage_size=<SIZE>     hugepage size, default 2MB; requires hugepages=on
    file=<PATH>              use an existing file as guest RAM backing

Examples:
    --memory 4G
    --memory size=64GB,hugepages=on,hugepage_size=2MB
    --memory size=4G,file=path/to/memory.bin
    --memory size=4G,thp=off"#
    )]
    pub memory: MemoryCli,

    /// Attach virtio-mem (`node=<INDEX>,bus=pcie:<PORT>|mmio|pci|vpci|auto`).
    ///
    /// The node must have max greater than size. Declare exactly one device
    /// for each node with growth capacity and select its transport explicitly.
    /// PCIe attachments require an existing named port. The device starts with
    /// zero dynamic RAM requested.
    #[clap(long, value_name = "PARAMS")]
    pub virtio_mem: Vec<VirtioMemCli>,
    /// Attach one balloon: `size=<BYTES>,bus=pci|mmio|pcie:<PORT>`,
    /// `deflate_on_oom=on|off,free_page_reporting=on|off`.
    /// Linux hosts only; incompatible with RAM growth and reclaim-unsafe backing.
    #[clap(long, value_name = "PARAMS", num_args = 0..=1, default_missing_value = "")]
    pub virtio_balloon: Option<VirtioBalloonCli>,

    /// NUMA node configuration (repeatable, one per node).
    ///
    /// Each --numa specifies one guest NUMA node. Mutually exclusive with
    /// --memory.
    #[clap(
        long,
        value_name = "PARAMS",
        value_parser = parse_numa_node,
        conflicts_with = "memory",
        long_help = r#"Configure a guest NUMA node (repeatable, one per node).

Syntax: key=value[,key=value...]

Options:
    size=<SIZE>              RAM for this node (required)
    max=<SIZE>               total RAM limit for this node; defaults to size
    shared[=on|off]          use shared file-backed RAM, default on
    prefetch[=on|off]        pre-populate guest RAM mappings
    thp[=on|off]             mark node RAM as THP-eligible (Linux), default on
    hugepages[=on|off]       allocate RAM from hugetlb/large pages (Linux, Windows)
    hugepage_size=<SIZE>     hugepage size, default 2MB; requires hugepages=on
    host_numa_node=<N>       bind allocation to host NUMA node N
    vps=<LIST>               explicit VP indices (e.g. "[0,1,2,3]")

  VP lists use bracket syntax with comma-separated indices and dash
  ranges: vps=[0,1] or vps=[0-3] or vps=[0,1,4-5]. An empty list, vps=[],
  declares a CPU-less node (e.g. a generic-initiator target); unlike a
  non-empty list, it may be combined with nodes that omit vps.

Examples:
    --numa size=2G --numa size=2G
    --numa size=2G,host_numa_node=0 --numa size=2G,host_numa_node=1
    --numa size=2G,hugepages=on,vps=[0,1] --numa size=2G,vps=[2,3]
    --numa size=2G,vps=[0-3] --numa size=2G,vps=[4-7]
    --numa size=2G --numa size=0,vps=[]"#
    )]
    pub numa: Option<Vec<NumaNodeCli>>,

    /// NUMA distance (repeatable). Format: SRC:DST:DISTANCE.
    ///
    /// SRC and DST are 0-based node indices. DISTANCE is 10-255 (10 = local, 255 = unreachable).
    /// Specify each direction explicitly (not auto-symmetric).
    #[clap(long, value_name = "SRC:DST:DIST", value_parser = parse_numa_distance, conflicts_with = "memory", requires = "numa")]
    pub numa_distance: Option<Vec<NumaDistanceCli>>,

    /// use shared memory segment
    #[clap(short = 'M', long, hide = true)]
    pub shared_memory: bool,

    /// prefetch guest RAM
    #[clap(long = "prefetch", hide = true, conflicts_with = "numa")]
    pub deprecated_prefetch: bool,

    /// back guest RAM with a file instead of anonymous memory.
    /// The file is created/opened and sized to the guest RAM size.
    /// Enables snapshot save (fsync) and restore (open + mmap).
    #[clap(
        long = "memory-backing-file",
        value_name = "FILE",
        hide = true,
        conflicts_with_all = ["deprecated_private_memory", "numa"]
    )]
    pub deprecated_memory_backing_file: Option<PathBuf>,

    /// Restore VM from a snapshot directory (implies file-backed memory from
    /// the snapshot's memory.bin). Cannot be used with --memory-backing-file.
    /// The same boot and device flags used at save time must also be supplied.
    #[clap(
        long,
        value_name = "path=DIR,kind=same-vm|clone",
        conflicts_with_all = ["deprecated_memory_backing_file", "numa"]
    )]
    pub restore: Option<RestoreCli>,

    /// use private anonymous memory for guest RAM
    #[clap(long = "private-memory", hide = true, conflicts_with_all = ["deprecated_memory_backing_file", "restore", "numa"])]
    pub deprecated_private_memory: bool,

    /// enable transparent huge pages for guest RAM (Linux only; deprecated, THP is on by default)
    #[clap(long = "thp", hide = true, conflicts_with = "numa")]
    pub deprecated_thp: bool,

    /// start in paused state
    #[clap(short = 'P', long)]
    pub paused: bool,

    /// write structured ptrace syscall logs for each Mesh worker process (Linux debug builds only)
    #[cfg_attr(
        all(target_os = "linux", debug_assertions),
        clap(long, value_name = "DIR")
    )]
    #[cfg_attr(not(all(target_os = "linux", debug_assertions)), clap(skip))]
    pub trace_dir: Option<PathBuf>,

    /// kernel image (when using linux direct boot)
    #[clap(short = 'k', long, value_name = "FILE", default_value = default_value_from_arch_env("OPENVMM_LINUX_DIRECT_KERNEL"))]
    pub kernel: OptionalPathBuf,

    /// initrd image (when using linux direct boot)
    #[clap(short = 'r', long, value_name = "FILE", default_value = default_value_from_arch_env("OPENVMM_LINUX_DIRECT_INITRD"))]
    pub initrd: OptionalPathBuf,

    /// extra kernel command line args
    #[clap(short = 'c', long, value_name = "STRING")]
    pub cmdline: Vec<String>,

    /// enable HV#1 capabilities
    #[clap(long)]
    pub hv: bool,

    /// Boot UEFI without exposing hypervisor (HV#1) enlightenments. Requires
    /// `--no-vmbus` since VMBus depends on the hypervisor.
    #[clap(
        long,
        requires_all = ["uefi", "no_vmbus"],
        conflicts_with_all = ["hv", "vtl2", "get", "pcat", "igvm"]
    )]
    pub no_hv: bool,

    /// Use a full device tree instead of ACPI tables for ARM64 Linux direct
    /// boot. By default, ARM64 uses ACPI mode (stub DT + EFI + ACPI tables).
    /// This flag selects the legacy DT-only path. Rejected on x86.
    #[clap(long, conflicts_with_all = ["uefi", "pcat", "igvm", "smbios"])]
    pub device_tree: bool,

    /// SMBIOS (DMI) identity overrides (repeatable).
    #[clap(
        long,
        value_name = "PARAMS",
        value_parser = parse_smbios,
        long_help = r#"Override the guest's SMBIOS (DMI) identity.

Syntax: type=N,key=value[,key=value...]

`type` selects the SMBIOS structure and is required; there is no default.
Unset keys use the loader's built-in default identity. Repeat --smbios to set
fields across multiple structure types.

OpenVMM Linux direct boot supports all listed fields. OpenHCL Linux direct
boot and UEFI boot support Type 1 fields only. PCAT boot supports only Type 1
`serial` and `uuid`. Unsupported fields are rejected with an error.

Type 0 (BIOS Information):
    vendor=<STRING>          BIOS vendor
    version=<STRING>         BIOS version
    date=<STRING>            BIOS release date
    release=<MAJOR.MINOR>    System BIOS Major/Minor Release (e.g. 4.1)

Type 1 (System Information):
    manufacturer=<STRING>    system manufacturer (sys_vendor)
    product=<STRING>         product name (product_name)
    version=<STRING>         product version (product_version)
    serial=<STRING>          serial number (product_serial)
    uuid=<GUID|random>       system UUID (product_uuid); `random` generates a
                             fresh per-VM GUID. Unset => all-zero GUID.
    sku=<STRING>             SKU number (product_sku)
    family=<STRING>          product family (product_family)

Examples:
    --smbios type=1,manufacturer=Contoso,product="Virtual Machine"
    --smbios type=1,uuid=12345678-9abc-def0-1234-56789abcdef0
    --smbios type=1,uuid=random
    --smbios type=0,vendor=Contoso,version=1.0"#
    )]
    pub smbios: Vec<SmbiosCli>,

    /// enable vtl2 - only supported in WHP and simulated without hypervisor support currently
    ///
    /// Currently implies --get.
    #[clap(long, requires("hv"))]
    pub vtl2: bool,

    /// Add GET and related devices for using the OpenHCL paravisor to the
    /// highest enabled VTL.
    #[clap(long, requires("hv"))]
    pub get: bool,

    /// Disable GET and related devices for using the OpenHCL paravisor, even
    /// when --vtl2 is passed.
    #[clap(long, conflicts_with("get"))]
    pub no_get: bool,

    /// Run without VMBus, even if --hv or --uefi are specified.
    #[clap(
        long,
        conflicts_with_all = [
            "vmbus_vsock_path",
            "vmbus_vtl2_vsock_path",
            "vmbus_redirect",
            "vmbus_max_version",
            "vmbus_com1_serial",
            "vmbus_com2_serial",
            "vtl2",
            "get",
            "pcat",
        ],
    )]
    pub no_vmbus: bool,

    /// disable the VTL0 alias map presented to VTL2 by default
    #[clap(long, requires("vtl2"))]
    pub no_alias_map: bool,

    /// enable isolation
    #[clap(long)]
    pub isolation: Option<IsolationCli>,

    /// enable restricted interrupt injection for SNP Linux direct boot
    #[clap(long)]
    pub snp_restricted_injection: bool,

    /// the hybrid vsock listener path
    #[clap(long, value_name = "PATH", alias = "vsock-path")]
    pub vmbus_vsock_path: Option<String>,

    /// the VTL2 hybrid vsock listener path
    #[clap(long, value_name = "PATH", requires("vtl2"), alias = "vtl2-vsock-path")]
    pub vmbus_vtl2_vsock_path: Option<String>,

    /// the late map vtl0 ram access policy when vtl2 is enabled
    #[clap(long, requires("vtl2"), default_value = "halt")]
    pub late_map_vtl0_policy: Vtl0LateMapPolicyCli,

    /// attach a disk (can be passed multiple times)
    #[clap(long_help = r#"
e.g: --disk memdiff:file:/path/to/disk.vhd

syntax: <path> | kind:<arg>[,flag,opt=arg,...]

valid disk kinds:
    `mem:<len>`                    memory backed disk
        <len>: length of ramdisk, e.g.: `1G`
    `memdiff:<disk>`               memory backed diff disk
        <disk>: lower disk, e.g.: `file:base.img`
    `file:<path>[;direct][;create=<len>]`   file-backed disk
        <path>: path to file
        `;direct`: bypass the OS page cache
    `sql:<path>[;create=<len>]`    SQLite-backed disk (dev/test)
    `sqldiff:<path>[;create]:<disk>` SQLite diff layer on a backing disk
    `autocache:<key>:<disk>`       auto-cached SQLite layer (use `autocache::<disk>` to omit key; needs OPENVMM_AUTO_CACHE_PATH)
    `blob:<type>:<url>`            HTTP blob (read-only)
        <type>: `flat` or `vhd1`
    `crypt:<cipher>:<key_file>:<disk>` encrypted disk wrapper
        <cipher>: `xts-aes-256`
    `prwrap:<disk>`                persistent reservations wrapper

flags:
    `ro`                           open disk as read-only
    `dvd`                          specifies that device is cd/dvd and it is read_only
    `vtl2`                         assign this disk to VTL2
    `uh`                           relay this disk to VTL0 through SCSI-to-OpenHCL (show to VTL0 as SCSI)
    `uh-nvme`                      relay this disk to VTL0 through NVMe-to-OpenHCL (show to VTL0 as SCSI)

options:
    `pcie_port=<name>`             present the disk using pcie under the specified port, incompatible with `dvd`, `vtl2`, `uh`, and `uh-nvme`
    `on=<name>`                    attach to a named controller (NVMe or SCSI), incompatible with `pcie_port` and `vtl2`
    `nsid=<N>`                     NVMe namespace ID (1-based), requires `on`; auto-assigned if omitted
    `lun=<N>`                      SCSI LUN (0-based), requires `on`; auto-assigned if omitted
    `relay=<ctrl>[:<loc>]`         relay through OpenHCL to the named OpenHCL controller, with optional location (LUN or NSID)
"#)]
    #[clap(long, value_name = "FILE")]
    pub disk: Vec<DiskCli>,

    /// \[deprecated\] attach a disk via an NVMe controller
    ///
    /// Use --nvme-pci and --disk on=\<name\> instead.
    #[clap(long_help = r#"
e.g: --nvme memdiff:file:/path/to/disk.vhd

syntax: <path> | kind:<arg>[,flag,opt=arg,...]

valid disk kinds:
    `mem:<len>`                    memory backed disk
        <len>: length of ramdisk, e.g.: `1G`
    `memdiff:<disk>`               memory backed diff disk
        <disk>: lower disk, e.g.: `file:base.img`
    `file:<path>[;direct][;create=<len>]`   file-backed disk
        <path>: path to file
        `;direct`: bypass the OS page cache
    `sql:<path>[;create=<len>]`    SQLite-backed disk (dev/test)
    `sqldiff:<path>[;create]:<disk>` SQLite diff layer on a backing disk
    `autocache:<key>:<disk>`       auto-cached SQLite layer (use `autocache::<disk>` to omit key; needs OPENVMM_AUTO_CACHE_PATH)
    `blob:<type>:<url>`            HTTP blob (read-only)
        <type>: `flat` or `vhd1`
    `crypt:<cipher>:<key_file>:<disk>` encrypted disk wrapper
        <cipher>: `xts-aes-256`
    `prwrap:<disk>`                persistent reservations wrapper

flags:
    `ro`                           open disk as read-only
    `vtl2`                         assign this disk to VTL2
    `uh`                           relay this disk to VTL0 through SCSI-to-OpenHCL (show to VTL0 as NVMe)
    `uh-nvme`                      relay this disk to VTL0 through NVMe-to-OpenHCL (show to VTL0 as NVMe)

options:
    `pcie_port=<name>`             present the disk using pcie under the specified port, incompatible with `vtl2`, `uh`, and `uh-nvme`
"#)]
    #[clap(long)]
    pub nvme: Vec<DiskCli>,

    /// create a named NVMe controller
    #[clap(long_help = r#"
Create a named NVMe controller with an explicit transport.

syntax: id=<name>,pcie_port=<port> | id=<name>,vpci[=<guid>]

The controller name can be referenced by `--disk` with the `on=<name>`
option to attach namespaces to this controller.

options:
    `id=<name>`                    controller name (required)
    `pcie_port=<port>`             present on PCIe under the specified port
    `vpci[=<guid>]`                present via VPCI; optional instance GUID
    `vtl2`                         assign to VTL2 (default VTL0)

Exactly one of `pcie_port` or `vpci` must be specified.

Examples:
    --nvme-pci id=nvme0,pcie_port=p0
    --nvme-pci id=nvme1,vpci
    --nvme-pci id=nvme2,vpci=008091f6-9688-497d-9091-af347dc9173c
"#)]
    #[clap(long = "nvme-pci")]
    pub nvme_pci: Vec<NvmeControllerCli>,

    /// create a named VMBus SCSI controller
    #[clap(long_help = r#"
Create a named VMBus SCSI controller.

syntax: id=<name>[,sub_channels=<N>][,vtl2]

The controller name can be referenced by `--disk` with the `on=<name>`
option to attach disks to this controller.

options:
    `id=<name>`                    controller name (required)
    `sub_channels=<N>`             number of sub-channels (default 0)
    `vtl2`                         assign to VTL2 (default VTL0)

Examples:
    --vmbus-scsi id=scsi0
    --vmbus-scsi id=scsi1,sub_channels=4
"#)]
    #[clap(long = "vmbus-scsi")]
    pub vmbus_scsi: Vec<ScsiControllerCli>,

    /// register an OpenHCL-managed storage controller (relay target)
    #[clap(long_help = r#"
Register an OpenHCL-managed storage controller that can be used as a
relay target with `--disk ... relay=<name>`.

syntax: id=<name>,type=scsi|nvme[,guid=<guid>]

options:
    `id=<name>`                    controller name (required)
    `type=scsi|nvme`               controller protocol (required)
    `guid=<guid>`                  instance GUID (auto-derived from name if omitted)

Examples:
    --openhcl-controller id=vtl0-scsi,type=scsi
    --openhcl-controller id=vtl0-nvme,type=nvme,guid=09a59b81-...
"#)]
    #[clap(long = "openhcl-controller")]
    pub openhcl_controller: Vec<OpenhclControllerCli>,

    /// attach a CXL Type-3 test endpoint on a PCIe root port
    #[clap(long = "cxl-test", value_name = "mem:<len>,pcie_port=<name>")]
    pub cxl_test: Vec<CxlTestDeviceCli>,

    /// attach a disk via a virtio-blk controller
    #[clap(long_help = r#"
e.g: --virtio-blk memdiff:file:/path/to/disk.vhd

syntax: <path> | kind:<arg>[,flag,opt=arg,...]

valid disk kinds:
    `mem:<len>`                    memory backed disk
        <len>: length of ramdisk, e.g.: `1G`
    `memdiff:<disk>`               memory backed diff disk
        <disk>: lower disk, e.g.: `file:base.img`
    `file:<path>[;direct]`                  file-backed disk
        <path>: path to file
        `;direct`: bypass the OS page cache

flags:
    `ro`                           open disk as read-only

options:
    `pcie_port=<name>`             present the disk using pcie under the specified port
    `serial=<value>`               1-20 printable ASCII bytes except comma and brackets
    `num_queues=<count>`           request queues (1-256); overrides --virtio-blk-queues
"#)]
    #[clap(long = "virtio-blk")]
    pub virtio_blk: Vec<DiskCli>,

    /// Default request queues and dedicated workers per native virtio-blk disk (1-256).
    #[clap(long, default_value_t = 1, value_parser = clap::value_parser!(u16).range(1..=256))]
    pub virtio_blk_queues: u16,

    /// Maximum in-flight requests per native virtio-blk queue.
    #[clap(long, default_value_t = 64, value_parser = clap::value_parser!(u16).range(1..))]
    pub virtio_blk_io_depth: u16,

    /// Attach a vhost-user device via a Unix socket.
    ///
    /// The first positional argument is the socket path. Options:
    ///
    /// ```text
    ///   type=blk|fs                        — device type (shorthand)
    ///   device_id=N                        — numeric virtio device ID
    ///   tag=NAME                           — mount tag (required for type=fs)
    ///   num_queues=N                       — queue count (type=blk/fs only)
    ///   queue_size=N                       — per-queue size (type=blk/fs only)
    ///   queue_sizes=[N,N,N]                — per-queue sizes (device_id= only)
    ///   pcie_port=NAME                     — present on PCIe under the specified port
    /// ```
    ///
    /// Examples:
    ///
    /// ```text
    ///   --vhost-user /tmp/vhost.sock,type=blk
    ///   --vhost-user /tmp/vhost.sock,type=blk,num_queues=4,queue_size=512
    ///   --vhost-user /tmp/vhost.sock,device_id=2,queue_sizes=[128,128]
    ///   --vhost-user /tmp/vhost.sock,type=blk,pcie_port=port0
    ///   --vhost-user /tmp/virtiofsd.sock,type=fs,tag=myfs
    ///   --vhost-user /tmp/virtiofsd.sock,type=fs,tag=myfs,num_queues=2,queue_size=1024
    /// ```
    #[cfg(target_os = "linux")]
    #[clap(long = "vhost-user")]
    pub vhost_user: Vec<VhostUserCli>,

    /// number of sub-channels for the SCSI controller
    #[clap(long, value_name = "COUNT", default_value = "0")]
    pub scsi_sub_channels: u16,

    /// expose a virtual NIC
    #[clap(long)]
    pub nic: bool,

    /// expose a virtual NIC with the given backend (consomme | dio | tap | none)
    ///
    /// Prefix with `uh:` to add this NIC via Mana emulation through OpenHCL,
    /// `vtl2:` to assign this NIC to VTL2, or `pcie_port=<port_name>:` to
    /// expose the NIC over emulated PCIe at the specified port.
    /// Prefix with `mac=<XX-XX-XX-XX-XX-XX>:` to set the guest MAC address.
    /// Prefix a virtio NIC with `rx_gso:` to advertise guest TCP segmentation
    /// offload. This is disabled by default until mergeable receive buffers are
    /// supported.
    ///
    /// For consomme, forward host ports into the guest with `hostfwd=`:
    ///   --net consomme:hostfwd=tcp::3389-:3389
    ///   --net consomme:hostfwd=tcp:127.0.0.1:8080-:80
    ///   --net consomme:hostfwd=tcp:\[::1\]:8080-:80
    ///   --net consomme:10.0.0.0/24,hostfwd=tcp::22-:22,hostfwd=udp::5000-:5000
    #[clap(long)]
    pub net: Vec<NicConfigCli>,

    /// expose a virtual NIC using the Windows kernel-mode vmswitch.
    ///
    /// Specify the switch ID or "default" for the default switch.
    #[clap(long, value_name = "SWITCH_ID")]
    pub kernel_vmnic: Vec<String>,

    /// expose a graphics device
    #[clap(long)]
    pub gfx: bool,

    /// support a graphics device in vtl2
    #[clap(long, requires("vtl2"), conflicts_with("gfx"))]
    pub vtl2_gfx: bool,

    /// VNC server configuration (listen address, port, client limit, etc.).
    #[clap(flatten)]
    pub vnc: VncCli,

    /// set the APIC ID offset, for testing APIC IDs that don't match VP index
    #[cfg(guest_arch = "x86_64")]
    #[clap(long, default_value_t)]
    pub apic_id_offset: u32,

    /// the maximum number of VPs per socket
    #[clap(long)]
    pub vps_per_socket: Option<u32>,

    /// enable or disable SMT (hyperthreading) (auto | force | off)
    #[clap(long, default_value = "auto")]
    pub smt: SmtConfigCli,

    /// configure x2apic (auto | supported | off | on)
    #[cfg(guest_arch = "x86_64")]
    #[clap(long, default_value = "auto", value_parser = parse_x2apic)]
    pub x2apic: X2ApicConfig,

    /// configure PCIe MSI controller for aarch64 (auto | its | v2m)
    #[cfg(guest_arch = "aarch64")]
    #[clap(long, default_value = "auto")]
    pub gic_msi: GicMsiCli,

    /// configure SMMUv3 IOMMU for an aarch64 PCIe root complex (repeatable).
    ///
    /// Syntax: `rc=<name>[,accel][,oas=auto|N][,ssidsize=auto|N]`.
    #[cfg(guest_arch = "aarch64")]
    #[clap(long, value_name = "SMMU_CONFIG")]
    pub smmu: Vec<SmmuCli>,

    /// COM1 binding, optionally prefixed with `debugger-mode:` (see below)
    /// (console | stderr | listen=\<path\> | file=\<path\> (overwrites) | listen=tcp:\<ip\>:\<port\> | term[=\<program\>]\[,name=\<windowtitle\>\] | null | none)
    ///
    /// Prefix the binding with `debugger-mode:` to run this COM port in
    /// debugger mode for WinDbg kernel debugging over serial (KD), e.g.
    /// `--com1 debugger-mode:listen=<path>` or
    /// `--com1 debugger-mode:listen=tcp:<ip>:<port>`. In debugger mode OpenVMM
    /// keeps this port's backend drained and may drop bytes instead of applying
    /// backpressure, so the KD transport does not deadlock across guest
    /// resets/reboots (KD recovers dropped bytes via its own retransmission).
    /// Debugger mode is independent per COM port.
    #[clap(long, value_name = "SERIAL")]
    pub com1: Option<ComSerialConfigCli>,

    /// COM2 binding, optionally prefixed with `debugger-mode:` (see --com1)
    /// (console | stderr | listen=\<path\> | file=\<path\> (overwrites) | listen=tcp:\<ip\>:\<port\> | term[=\<program\>]\[,name=\<windowtitle\>\] | null | none)
    #[clap(long, value_name = "SERIAL")]
    pub com2: Option<ComSerialConfigCli>,

    /// COM3 binding, optionally prefixed with `debugger-mode:` (see --com1)
    /// (console | stderr | listen=\<path\> | file=\<path\> (overwrites) | listen=tcp:\<ip\>:\<port\> | term[=\<program\>]\[,name=\<windowtitle\>\] | null | none)
    #[clap(long, value_name = "SERIAL")]
    pub com3: Option<ComSerialConfigCli>,

    /// COM4 binding, optionally prefixed with `debugger-mode:` (see --com1)
    /// (console | stderr | listen=\<path\> | file=\<path\> (overwrites) | listen=tcp:\<ip\>:\<port\> | term[=\<program\>]\[,name=\<windowtitle\>\] | null | none)
    #[clap(long, value_name = "SERIAL")]
    pub com4: Option<ComSerialConfigCli>,

    /// vmbus com1 serial binding (console | stderr | listen=\<path\> | file=\<path\> (overwrites) | listen=tcp:\<ip\>:\<port\> | term[=\<program\>]\[,name=\<windowtitle\>\] | null | none)
    #[structopt(long, value_name = "SERIAL")]
    pub vmbus_com1_serial: Option<SerialConfigCli>,

    /// vmbus com2 serial binding (console | stderr | listen=\<path\> | file=\<path\> (overwrites) | listen=tcp:\<ip\>:\<port\> | term[=\<program\>]\[,name=\<windowtitle\>\] | null | none)
    #[structopt(long, value_name = "SERIAL")]
    pub vmbus_com2_serial: Option<SerialConfigCli>,

    /// Only allow guest to host serial traffic
    #[clap(long)]
    pub serial_tx_only: bool,

    /// debugcon binding (port:serial, where port is a u16, and serial is (console | stderr | listen=\<path\> | file=\<path\> (overwrites) | listen=tcp:\<ip\>:\<port\> | term[=\<program\>]\[,name=\<windowtitle\>\] | null | none))
    #[clap(long, value_name = "SERIAL")]
    pub debugcon: Option<DebugconSerialConfigCli>,

    /// boot UEFI firmware, optionally configured with comma-separated options
    #[clap(
        long,
        short = 'e',
        value_name = "OPTIONS",
        num_args = 0..=1,
        default_missing_value = ""
    )]
    pub uefi: Option<UefiCli>,

    /// UEFI firmware file (deprecated; use --uefi firmware=FILE)
    #[clap(
        long = "uefi-firmware",
        hide = true,
        requires("uefi"),
        conflicts_with("igvm"),
        value_name = "FILE"
    )]
    pub deprecated_uefi_firmware: Option<PathBuf>,

    /// enable UEFI debugging on COM1 (deprecated; use --uefi debug)
    #[clap(long = "uefi-debug", hide = true, requires("uefi"))]
    pub deprecated_uefi_debug: bool,

    /// enable memory protections in UEFI (deprecated; use --uefi enable_memory_protections)
    #[clap(long = "uefi-enable-memory-protections", hide = true, requires("uefi"))]
    pub deprecated_uefi_enable_memory_protections: bool,

    /// force UEFI to bounce-buffer all DMA traffic (deprecated; use --uefi force_dma_bounce)
    #[clap(long = "uefi-force-dma-bounce", hide = true, requires("uefi"))]
    pub deprecated_uefi_force_dma_bounce: bool,

    /// continue with invalid UEFI firmware version information (deprecated; use --uefi force_firmware_version)
    #[clap(long = "uefi-force-firmware-version", hide = true, requires("uefi"))]
    pub deprecated_uefi_force_firmware_version: bool,

    /// set PCAT boot order as comma-separated string of boot device types
    /// (e.g: floppy,hdd,optical,net).
    ///
    /// If less than 4 entries are added, entries are added according to their
    /// default boot order (optical,hdd,net,floppy)
    ///
    /// e.g: passing "floppy,optical" will result in a boot order equivalent to
    /// "floppy,optical,hdd,net".
    ///
    /// Passing duplicate types is an error.
    #[clap(long, requires("pcat"))]
    pub pcat_boot_order: Option<PcatBootOrderCli>,

    /// Boot with PCAT BIOS firmware and piix4 devices
    #[clap(long, conflicts_with("uefi"))]
    pub pcat: bool,

    /// PCAT firmware file
    #[clap(long, requires("pcat"), value_name = "FILE")]
    pub pcat_firmware: Option<PathBuf>,

    /// boot an IGVM with required firmware and personality options
    #[clap(
        long,
        conflicts_with_all = ["kernel", "pcat"],
        value_name = "OPTIONS",
        long_help = r#"Boot an IGVM file.

Syntax: --igvm firmware=<FILE>,personality=<openhcl|uefi|linux-direct>

Both firmware and personality are required; neither has a default.
The openhcl personality requires explicit --hv --vtl2."#
    )]
    pub igvm: Option<IgvmCli>,

    /// specify igvm vtl2 relocation type
    /// (absolute=\<addr\>, disable, auto=\<filesize,or memory size\>, vtl2=\<filesize,or memory size\>,)
    #[clap(long, requires("igvm"), default_value = "auto=filesize", value_parser = parse_vtl2_relocation)]
    pub igvm_vtl2_relocation_type: Vtl2BaseAddressType,

    /// add a virtio_9p device (e.g. myfs,C:\)
    ///
    /// Prefix with `pcie_port=<port_name>:` to expose the device over
    /// emulated PCIe at the specified port.
    #[clap(long, value_name = "[pcie_port=PORT:]tag,root_path")]
    pub virtio_9p: Vec<FsArgs>,

    /// output debug info from the 9p server
    #[clap(long)]
    pub virtio_9p_debug: bool,

    /// add a virtio_fs device (e.g. myfs,C:\,uid=1000,gid=2000)
    ///
    /// Prefix with `pcie_port=<port_name>:` to expose the device over
    /// emulated PCIe at the specified port. The `num_queues=<count>` option
    /// sets the number of request queues, each served by its own worker
    /// thread; other options are passed to the file system.
    #[clap(long, value_name = "[pcie_port=PORT:]tag,root_path,[options]")]
    pub virtio_fs: Vec<FsArgsWithOptions>,

    /// add a virtio_fs device for sharing memory (e.g. myfs,\SectionDirectoryPath)
    ///
    /// Prefix with `pcie_port=<port_name>:` to expose the device over
    /// emulated PCIe at the specified port.
    #[clap(long, value_name = "[pcie_port=PORT:]tag,root_path")]
    pub virtio_fs_shmem: Vec<FsArgs>,

    /// add a virtio_fs device under the selected bus (auto | mmio | pci | pcie:port | vpci)
    #[clap(long, value_name = "BUS", default_value = "auto")]
    pub virtio_fs_bus: VirtioBusCli,

    /// virtio PMEM device
    ///
    /// Prefix with `pcie_port=<port_name>:` to expose the device over
    /// emulated PCIe at the specified port.
    #[clap(long, value_name = "[pcie_port=PORT:]PATH")]
    pub virtio_pmem: Option<VirtioPmemArgs>,

    /// add a virtio entropy (RNG) device
    #[clap(long)]
    pub virtio_rng: bool,

    /// add a virtio-rng device under the selected bus (auto | mmio | pci | pcie:port | vpci)
    #[clap(long, value_name = "BUS", default_value = "auto")]
    pub virtio_rng_bus: VirtioBusCli,

    /// attach the virtio-rng device to the specified PCIe port (overrides --virtio-rng-bus)
    #[clap(long, value_name = "PORT", requires("virtio_rng"))]
    pub virtio_rng_pcie_port: Option<String>,

    /// add a virtio real-time clock device, optionally configured with
    /// comma-separated options (bus=auto|mmio|pci|pcie:PORT|vpci)
    #[clap(
        long,
        value_name = "OPTIONS",
        num_args = 0..=1,
        default_missing_value = ""
    )]
    pub virtio_rtc: Option<VirtioRtcCli>,

    /// virtio console device backed by a serial backend (/dev/hvc0 in guest)
    ///
    /// Accepts serial config (console | stderr | listen=\<path\> |
    /// file=\<path\> (overwrites) | listen=tcp:\<ip\>:\<port\> |
    /// term[=\<program\>]\[,name=\<windowtitle\>\] | null | none)
    #[clap(long)]
    pub virtio_console: Option<SerialConfigCli>,

    /// attach the virtio-console device to the specified PCIe port
    #[clap(long, value_name = "PORT", requires("virtio_console"))]
    pub virtio_console_pcie_port: Option<String>,

    /// select the bus for virtio vsock devices (pci | pcie\[:port\] | mmio)
    #[clap(long, value_name = "BUS", value_parser = parse_virtio_vsock_bus)]
    pub virtio_vsock_bus: Option<VirtioBusCli>,

    /// add a virtio vsock device with the given Unix socket base path
    #[clap(long, value_name = "PATH")]
    pub virtio_vsock_path: Option<String>,

    /// expose the guest in the host AF_VSOCK namespace using the Linux
    /// vhost_vsock kernel backend
    #[cfg(target_os = "linux")]
    #[clap(
        long,
        value_name = "CID",
        conflicts_with = "virtio_vsock_path",
        value_parser = parse_vhost_vsock_cid
    )]
    pub virtio_vsock_vhost_cid: Option<u32>,

    /// expose a virtio network with the given backend (dio | vmnic | tap |
    /// none)
    ///
    /// Prefix with `uh:` to add this NIC via Mana emulation through OpenHCL,
    /// `vtl2:` to assign this NIC to VTL2, or `pcie_port=<port_name>:` to
    /// expose the NIC over emulated PCIe at the specified port.
    /// Prefix with `mac=<XX-XX-XX-XX-XX-XX>:` to set the guest MAC address.
    #[clap(long)]
    pub virtio_net: Vec<NicConfigCli>,

    /// send log output from the worker process to a file instead of stderr. the file will be overwritten.
    #[clap(long, value_name = "PATH")]
    pub log_file: Option<PathBuf>,

    /// write the process ID to the specified file on startup, and remove it on
    /// exit. the file is not removed if the process is killed with SIGKILL or
    /// crashes. no file locking is performed.
    #[clap(long, value_name = "PATH")]
    pub pidfile: Option<PathBuf>,

    /// \[deprecated\] run as a ttrpc server on the specified Unix socket
    ///
    /// Use `--rpc path=<PATH>,transport=ttrpc` instead.
    #[clap(long, value_name = "SOCKETPATH")]
    pub ttrpc: Option<PathBuf>,

    /// \[deprecated\] run as a grpc server on the specified Unix socket
    ///
    /// Use `--rpc path=<PATH>,transport=grpc` instead.
    #[clap(long, value_name = "SOCKETPATH", conflicts_with("ttrpc"))]
    pub grpc: Option<PathBuf>,

    /// run as an RPC server on the specified Unix socket
    #[clap(long_help = r#"
Run as an RPC server on the specified Unix socket.

syntax: path=<PATH>[,transport=<TRANSPORT>]

options:
    `path=<PATH>`                  Unix socket path to listen on (required)
    `transport=<TRANSPORT>`        wire transport to accept (default: auto)

valid transports:
    `auto`                         auto-detect ttrpc vs. gRPC per connection
    `ttrpc`                        accept ttrpc clients only
    `grpc`                         accept gRPC clients only

Examples:
    --rpc path=/tmp/openvmm.sock
    --rpc path=/tmp/openvmm.sock,transport=ttrpc
"#)]
    #[clap(
        long,
        value_name = "path=PATH[,transport=TRANSPORT]",
        conflicts_with("ttrpc"),
        conflicts_with("grpc")
    )]
    pub rpc: Option<RpcCli>,

    /// do not launch child processes
    #[clap(long)]
    pub single_process: bool,

    /// launch workers in child processes (opt-in for RPC; the default for CLI execution)
    #[clap(long, conflicts_with = "single_process")]
    pub multi_process: bool,

    /// confine VM and TPM worker processes on Linux (RPC also requires --multi-process)
    #[clap(long, conflicts_with = "single_process")]
    pub sandbox: bool,

    /// device to assign (can be passed multiple times)
    #[cfg(windows)]
    #[clap(long, value_name = "PATH")]
    pub device: Vec<String>,

    /// instead of showing the frontpage the VM will shutdown instead (deprecated; use --uefi disable_frontpage)
    #[clap(long = "disable-frontpage", hide = true, requires("uefi"))]
    pub deprecated_disable_frontpage: bool,

    /// add a vtpm device, optionally selecting version 138 or 185 (default: 185)
    #[clap(
        long,
        value_name = "VERSION",
        num_args = 0..=1,
        default_missing_value = "185"
    )]
    pub tpm: Option<TpmVersionCli>,

    /// the mesh worker host name.
    ///
    /// Used internally for debugging and diagnostics.
    #[clap(long, default_value = "control", hide(true))]
    #[expect(clippy::option_option)]
    pub internal_worker: Option<Option<String>>,

    /// redirect the VTL 0 vmbus control plane to a proxy in VTL 2.
    #[clap(long, requires("vtl2"))]
    pub vmbus_redirect: bool,

    /// limit the maximum protocol version allowed by vmbus; used for testing purposes
    #[clap(long, value_parser = vmbus_core::parse_vmbus_version)]
    pub vmbus_max_version: Option<u32>,

    /// The disk to use for the VMGS.
    ///
    /// If this is not provided, guest state will be stored in memory.
    #[clap(long_help = r#"
e.g: --vmgs memdiff:file:/path/to/file.vmgs

syntax: <path> | kind:<arg>[,flag]

valid disk kinds:
    `mem:<len>`                     memory backed disk
        <len>: length of ramdisk, e.g.: `1G` or `VMGS_DEFAULT`
    `memdiff:<disk>[;create=<len>]` memory backed diff disk
        <disk>: lower disk, e.g.: `file:base.img`
    `file:<path>`                   file-backed disk
        <path>: path to file

flags:
    `fmt`                           reprovision the VMGS before boot
    `fmt-on-fail`                   reprovision the VMGS before boot if it is corrupted
"#)]
    #[clap(long)]
    pub vmgs: Option<VmgsCli>,

    /// Use GspById guest state encryption policy with a test seed
    #[clap(long, requires("vmgs"))]
    pub test_gsp_by_id: bool,

    /// VGA firmware file
    #[clap(long, requires("pcat"), value_name = "FILE")]
    pub vga_firmware: Option<PathBuf>,

    /// enable secure boot
    #[clap(long)]
    pub secure_boot: bool,

    /// use secure boot template
    #[clap(long)]
    pub secure_boot_template: Option<SecureBootTemplateCli>,

    /// custom uefi nvram json file
    #[clap(long, value_name = "PATH")]
    pub custom_uefi_json: Option<PathBuf>,

    /// the path to a named pipe (Windows) or Unix socket (Linux) to relay to the connected
    /// tty.
    ///
    /// This is a hidden argument used internally.
    #[clap(long, hide(true))]
    pub relay_console_path: Option<PathBuf>,

    /// the title of the console window spawned from the relay console.
    ///
    /// This is a hidden argument used internally.
    #[clap(long, hide(true))]
    pub relay_console_title: Option<String>,

    /// enable in-hypervisor gdb debugger
    #[clap(long, value_name = "PORT")]
    pub gdb: Option<u16>,

    /// enable emulated MANA devices with the given network backend (see --net)
    ///
    /// Prefix with `pcie_port=<port_name>:` to expose the nic over emulated PCIe
    /// at the specified port.
    /// Prefix with `mac=<XX-XX-XX-XX-XX-XX>:` to set the guest MAC address.
    #[clap(long)]
    pub mana: Vec<NicConfigCli>,

    /// use a specific hypervisor interface, with optional backend-specific
    /// parameters.
    ///
    /// Format: `name` or `name:key=val,key,...`
    ///
    /// WHP parameters (x86_64 guests only):
    ///   user_mode_apic       - use user-mode APIC emulator
    ///   no_enlightenments    - disable in-hypervisor enlightenments
    ///
    /// Examples:
    ///   --hypervisor whp
    ///   --hypervisor whp:user_mode_apic
    ///   --hypervisor whp:user_mode_apic,no_enlightenments
    ///   --hypervisor kvm
    #[clap(long)]
    pub hypervisor: Option<String>,

    /// expose hardware virtualization (VMX/SVM) to the guest so it can run its
    /// own hypervisor.
    ///
    /// Only supported on x86_64, and only by backends that support nested
    /// virtualization (currently WHP, KVM, and MSHV). Requires host support.
    #[clap(long)]
    pub nested_virt: bool,

    /// attach an ide drive (can be passed multiple times)
    ///
    /// Each ide controller has two channels. Each channel can have up to two
    /// attachments.
    ///
    /// If the `s` flag is not passed then the drive will we be attached to the
    /// primary ide channel if space is available. If two attachments have already
    /// been added to the primary channel then the drive will be attached to the
    /// secondary channel.
    #[clap(long_help = r#"
e.g: --ide memdiff:file:/path/to/disk.vhd

syntax: <path> | kind:<arg>[,flag,opt=arg,...]

valid disk kinds:
    `mem:<len>`                    memory backed disk
        <len>: length of ramdisk, e.g.: `1G`
    `memdiff:<disk>`               memory backed diff disk
        <disk>: lower disk, e.g.: `file:base.img`
    `file:<path>[;create=<len>]`   file-backed disk
        <path>: path to file
    `sql:<path>[;create=<len>]`    SQLite-backed disk (dev/test)
    `sqldiff:<path>[;create]:<disk>` SQLite diff layer on a backing disk
    `blob:<type>:<url>`            HTTP blob (read-only)
        <type>: `flat` or `vhd1`
    `crypt:<cipher>:<key_file>:<disk>` encrypted disk wrapper
        <cipher>: `xts-aes-256`

additional wrapper kinds (e.g., `autocache`, `prwrap`) are also supported;
this list is not exhaustive.

flags:
    `ro`                           open disk as read-only
    `s`                            attach drive to secondary ide channel
    `dvd`                          specifies that device is cd/dvd and it is read_only
"#)]
    #[clap(long, value_name = "FILE", requires("pcat"))]
    pub ide: Vec<IdeDiskCli>,

    /// attach a floppy drive (should be able to be passed multiple times). VM must be generation 1 (no UEFI)
    ///
    #[clap(long_help = r#"
e.g: --floppy memdiff:file:/path/to/disk.vfd,ro

syntax: <path> | kind:<arg>[,flag,opt=arg,...]

valid disk kinds:
    `mem:<len>`                    memory backed disk
        <len>: length of ramdisk, e.g.: `1G`
    `memdiff:<disk>`               memory backed diff disk
        <disk>: lower disk, e.g.: `file:base.img`
    `file:<path>[;create=<len>]`   file-backed disk
        <path>: path to file
    `sql:<path>[;create=<len>]`    SQLite-backed disk (dev/test)
    `sqldiff:<path>[;create]:<disk>` SQLite diff layer on a backing disk
    `blob:<type>:<url>`            HTTP blob (read-only)
        <type>: `flat` or `vhd1`
    `crypt:<cipher>:<key_file>:<disk>` encrypted disk wrapper
        <cipher>: `xts-aes-256`

flags:
    `ro`                           open disk as read-only
"#)]
    #[clap(long, value_name = "FILE", requires("pcat"))]
    pub floppy: Vec<FloppyDiskCli>,

    /// enable guest watchdog device
    #[clap(long)]
    pub guest_watchdog: bool,

    /// Enable OpenHCL's crash dump device, writing ELF core dumps of
    /// VTL2 user-mode components of OpenHCL in the given directory.
    #[clap(long)]
    pub openhcl_dump_path: Option<PathBuf>,

    /// what to do when the guest requests a reset: reset it (default), halt the
    /// VM for inspection, or exit the VMM process (use `exit:<code>` to set the
    /// exit status)
    #[clap(long, value_name = "ACTION", default_value = "reset", value_parser = parse_guest_power_action)]
    pub guest_reset_action: GuestPowerAction,

    /// what to do when the guest powers off or hibernates: halt the VM for
    /// inspection (default), reset it, or exit the VMM process (use
    /// `exit:<code>` to set the exit status)
    #[clap(long, value_name = "ACTION", default_value = "halt", value_parser = parse_guest_power_action)]
    pub guest_shutdown_action: GuestPowerAction,

    /// what to do when the guest triple-faults: halt the VM for inspection
    /// (default), reset it, or exit the VMM process (use `exit:<code>` to set
    /// the exit status)
    #[clap(long, value_name = "ACTION", default_value = "halt", value_parser = parse_guest_power_action)]
    pub guest_crash_action: GuestPowerAction,

    /// when the guest triple-faults, write a WinDbg-compatible `.vmrs` dump of
    /// the whole VM's VP state and guest memory to the specified path before
    /// applying the crash action
    ///
    /// This is a host-side, whole-VM dump triggered by a triple fault, distinct
    /// from `--openhcl-dump-path` (which captures an ELF core dump of user-mode
    /// components in OpenHCL).
    #[clap(long, value_name = "PATH")]
    pub crash_dump_path: Option<PathBuf>,

    /// what to do when the guest watchdog fires (the guest stopped petting it):
    /// reset the VM (default), halt it for inspection, or exit the VMM process
    /// (use `exit:<code>` to set the exit status). Requires `--guest-watchdog`.
    #[clap(long, value_name = "ACTION", default_value = "reset", value_parser = parse_guest_power_action, requires = "guest_watchdog")]
    pub guest_watchdog_action: GuestPowerAction,

    /// write saved state .proto files to the specified path
    #[clap(long)]
    pub write_saved_state_proto: Option<PathBuf>,

    /// specify the IMC hive file for booting Windows
    #[clap(long)]
    pub imc: Option<PathBuf>,

    /// expose a battery device
    #[clap(long)]
    pub battery: bool,

    /// enable guest hibernation
    #[clap(long)]
    pub hibernation: bool,

    /// set the UEFI console mode (deprecated; use --uefi console=MODE)
    #[clap(long = "uefi-console-mode", hide = true, requires("uefi"))]
    pub deprecated_uefi_console_mode: Option<UefiConsoleModeCli>,

    /// set the EFI diagnostics log level
    #[clap(long_help = r#"
Set the EFI diagnostics log level.

options:
    default                        default (ERROR and WARN only)
    info                           info (ERROR, WARN, and INFO)
    full                           full (all log levels)
"#)]
    #[clap(long = "efi-diagnostics-log-level", hide = true, requires("uefi"))]
    pub deprecated_efi_diagnostics_log_level: Option<EfiDiagnosticsLogLevelCli>,

    /// Perform a default boot even if boot entries exist and fail (deprecated; use --uefi default_boot_always_attempt)
    #[clap(long = "default-boot-always-attempt", hide = true)]
    pub deprecated_default_boot_always_attempt: bool,

    /// Enable AMD IOMMU (AMD-Vi) emulation on specified root complexes.
    /// Repeat for each root complex that should have an IOMMU, e.g.:
    ///   --amd-iommu rc0 --amd-iommu rc1
    /// The IOMMU appears at device 0 function 0 on each specified root
    /// complex. Requires --pcie-root-complex.
    #[cfg(guest_arch = "x86_64")]
    #[clap(long)]
    pub amd_iommu: Vec<String>,

    /// Enable Intel VT-d IOMMU emulation on specified root complexes.
    /// Repeat for each root complex that should have an IOMMU, e.g.:
    ///   --intel-vtd rc0 --intel-vtd rc1
    /// Mutually exclusive with --amd-iommu within the same VM.
    /// Requires --pcie-root-complex.
    #[cfg(guest_arch = "x86_64")]
    #[clap(long)]
    pub intel_vtd: Vec<String>,

    /// Attach a PCI Express root complex to the VM
    #[clap(long_help = r#"
Attach root complexes to the VM.

Examples:
    # Attach root complex rc0 on segment 0 with bus and MMIO ranges
    --pcie-root-complex rc0,segment=0,start_bus=0,end_bus=255,low_mmio=4M,high_mmio=1G

    # Configure HDM window size and restrictions (bitmask)
    --pcie-root-complex rc1,hdm=2G,hdm_window_restrictions=0x21

Syntax: <name>[,opt=arg,...]

Options:
    `segment=<value>`              configures the PCI Express segment, default 0
    `start_bus=<value>`            lowest valid bus number, default 0
    `end_bus=<value>`              highest valid bus number, default 255
    `low_mmio=<size>`              low MMIO window size, default 64M
    `high_mmio=<size>`             high MMIO window size, default 1G
    `low_mmio_base=<addr>`         pin low MMIO window base address (0x-prefixed hex)
    `high_mmio_base=<addr>`        pin high MMIO window base address (0x-prefixed hex)
    `hdm=<size>`                   HDM decoder MMIO window size (CFMWS window), default 1G
    `hdm_window_restrictions=<m>`  CFMWS window restriction bitmask (u16, decimal or 0x-prefixed hex),
                                   default DEVICE_COHERENT (bit 0, value 0x1)
    `preserve_bars`                keep pinned BARs at their assigned addresses
    `node=<value>`                 NUMA node the root complex is associated with
"#)]
    #[clap(long, conflicts_with("pcat"))]
    pub pcie_root_complex: Vec<PcieRootComplexCli>,

    /// Place PCIe ECAM below 4 GiB for guest kernels that cannot discover high ECAM
    #[clap(long, requires("pcie_root_complex"), conflicts_with("pcat"))]
    pub pcie_ecam_below_4gb: bool,

    /// Attach a PCI Express root port to the VM
    #[clap(long_help = r#"
Attach root ports to root complexes.

Examples:
    # Attach root port rc0rp0 to root complex rc0
    --pcie-root-port rc0:rc0rp0

    # Attach root port rc0rp1 to root complex rc0 with hotplug support
    --pcie-root-port rc0:rc0rp1,hotplug=native

    # Attach root port rc0rp2 at device 5, function 0
    --pcie-root-port rc0:rc0rp2,addr=5

    # Attach root port rc0rp3 at device 5, function 1
    --pcie-root-port rc0:rc0rp3,addr=5.1

Syntax: <root_complex_name>:<name>[,opt,opt=arg,...]

Options:
    `addr=<dev>[.<fn>]`            device/function to place this port at (default:
                                   lowest available); dev 0-31, fn 0-7
    `hotplug=<mode>`               enable hotplug support for this root port
        `<mode>`: `native` or `acpi`
    `acs=<mask>`                   ACS capability bitmask (u16, decimal or 0x-prefixed hex)
    `cxl`                          configure this root port as CXL-capable
    `pasid`                        configure this port to support PASID for downstream devices
"#)]
    #[clap(long, conflicts_with("pcat"))]
    pub pcie_root_port: Vec<PcieRootPortCli>,

    /// Attach a PCI Express switch to the VM
    #[clap(long_help = r#"
Attach switches to root ports or downstream switch ports to create PCIe hierarchies.

Examples:
    # Connect switch0 (with 4 downstream switch ports) directly to root port rp0
    --pcie-switch rp0:switch0,num_downstream_ports=4

    # Connect switch1 (with 2 downstream switch ports) to downstream port 0 of switch0
    --pcie-switch switch0-downstream-0:switch1,num_downstream_ports=2

    # Create a 3-level hierarchy: rp0 -> switch0 -> switch1 -> switch2
    --pcie-switch rp0:switch0
    --pcie-switch switch0-downstream-0:switch1
    --pcie-switch switch1-downstream-1:switch2

    # Enable hotplug on all downstream switch ports of switch0
    --pcie-switch rp0:switch0,hotplug=native

    # Enable PASID on all downstream switch ports of switch0
    --pcie-switch rp0:switch0,pasid

Syntax: <port_name>:<name>[,opt,opt=arg,...]

    port_name can be:
        - Root port name (e.g., "rp0") to connect directly to a root port
        - Downstream port name (e.g., "switch0-downstream-1") to connect to another switch

Options:
    `hotplug=native`                enable native hotplug for all downstream switch ports
    `num_downstream_ports=<value>`  number of downstream ports, default 4
    `acs=<mask>`                    ACS capability bitmask for downstream switch ports
    `pasid`                         configure this port to support PASID for downstream devices
"#)]
    #[clap(long, conflicts_with("pcat"))]
    pub pcie_switch: Vec<GenericPcieSwitchCli>,

    /// Declare the device behind a PCIe port as an SRAT generic initiator
    #[clap(long_help = r#"
Declare that the device directly behind a PCIe port is a generic initiator
(GI) for a NUMA node, generating an SRAT Generic Initiator Affinity structure.

The port may be a root port or a switch downstream port, so this works for
devices that sit behind a switch (e.g. a GPU placed under a switch shared
with a NIC for peer-to-peer DMA). The port is resolved by name against the
live topology after switch downstream ports are enumerated.

Examples:
    # The device behind switch downstream port sw1-downstream-0 is a generic
    # initiator for NUMA node 1
    --pcie-generic-initiator port=sw1-downstream-0,node=1

    # Also works for a root port name
    --pcie-generic-initiator port=rp0,node=2

Syntax: port=<port_name>,node=<node>
"#)]
    #[clap(
        long = "pcie-generic-initiator",
        value_name = "port=<name>,node=<node>",
        conflicts_with("pcat")
    )]
    pub pcie_generic_initiator: Vec<PcieGenericInitiatorCli>,

    /// Attach a PCIe remote device to a downstream port
    #[clap(long_help = r#"
Attach PCIe devices to root ports or downstream switch ports
which are implemented in a simulator running in a remote process.

Examples:
    # Attach to root port rc0rp0 with default socket
    --pcie-remote rc0rp0

    # Attach with custom socket address
    --pcie-remote rc0rp0,socket=0.0.0.0:48914

    # Specify HU and controller identifiers
    --pcie-remote rc0rp0,hu=1,controller=0

    # Multiple devices on different ports
    --pcie-remote rc0rp0,socket=0.0.0.0:48914
    --pcie-remote rc0rp1,socket=0.0.0.0:48915

Syntax: <port_name>[,opt=arg,...]

Options:
    `socket=<address>`              TCP socket (default: localhost:48914)
    `hu=<value>`                    Hardware unit identifier (default: 0)
    `controller=<value>`            Controller identifier (default: 0)
"#)]
    #[clap(long, conflicts_with("pcat"))]
    pub pcie_remote: Vec<PcieRemoteCli>,

    // TODO: Unhide both USB options once USB emulation is ready for use.
    /// Attach an emulated xHCI USB controller to a PCIe port (repeatable).
    #[clap(long, hide = true, value_name = "PORT_NAME", conflicts_with("pcat"))]
    pub usb_xhci: Vec<UsbXhciCli>,

    /// Attach a device backend to an xHCI USB controller (repeatable).
    #[clap(
        long,
        hide = true,
        value_name = "SPEC",
        requires("usb_xhci"),
        long_help = r#"Attach an initial USB device to a controller declared with --usb-xhci.

Syntax: KIND[,on=PCIE_PORT][,connector=N][,OPTION=VALUE,...]

With one controller, on defaults to its PCIe port; otherwise on is required.
Connectors are one-based and optional. Explicit numbers are reserved first;
omitted connectors use the first free number in command-line order.
An empty controller needs no --usb-device options.

Kinds: mock-loopback, mock-hid, mock-storage, mock-mutt, mock-supermutt,
       winusb, winusb-all.

The first four mocks accept vid=ID,pid=ID,serial=STRING overrides.
IDs accept decimal or 0x-prefixed hexadecimal values.
mock-storage also accepts blocks=N in 512-byte logical blocks.
mock-supermutt accepts no device-specific options.
winusb requires instance_id=ID, a Windows PnP instance ID.
winusb-all selects eligible present devices at startup and assigns free
connectors. It accepts optional on=PCIE_PORT, but no connector.

Examples:
    --usb-xhci rc0rp0 --usb-device mock-hid --usb-device mock-storage
    --usb-device mock-storage,on=rc0rp0,connector=2,blocks=65536
    --usb-device 'winusb,instance_id=USB\DEVICE\INSTANCE'
    --usb-device winusb-all"#
    )]
    pub usb_device: Vec<UsbDeviceCli>,

    /// Assign a host PCI device to the guest via VFIO (Linux only)
    #[clap(long_help = r#"
Assign a host PCI device to the guest via Linux VFIO.

The device must be bound to vfio-pci on the host before starting the VM.

Examples:
    --vfio host=0000:01:00.0,port=rp0
    --vfio host=0000:01:00.0,port=rp0,iommu=iommu0

Keys:
    host=<pci_bdf>    (required) PCI address on the host
    port=<name>       (required) Root port or downstream switch port name
    iommu=<id>        (optional) Reference to an --iommu object. When present,
                      uses VFIO cdev + iommufd instead of the legacy group path.
"#)]
    #[cfg(target_os = "linux")]
    #[clap(long, conflicts_with("pcat"))]
    pub vfio: Vec<VfioDeviceCli>,

    /// Create an iommufd context for VFIO cdev device assignment
    #[clap(long_help = r#"
Declare an iommufd context. Opens /dev/iommu so it can be referenced by
--vfio devices via the iommu=<id> key. The associated IOAS is allocated
the first time a --vfio device referring to this id is opened.

Requires Linux kernel >= 6.6 with iommufd support.

Examples:
    --iommu id=iommu0 --vfio host=0000:01:00.0,port=rp0,iommu=iommu0

Syntax: id=<name>
"#)]
    #[cfg(target_os = "linux")]
    #[clap(long, conflicts_with("pcat"))]
    pub iommu: Vec<IommuCli>,
}

#[derive(Debug, Clone, PartialEq, Eq, vmm_cli::KeyValueArgs)]
pub struct VirtioMemCli {
    pub node: u32,
    pub bus: VirtioBusCli,
}

#[derive(Debug, Clone, PartialEq, Eq, vmm_cli::KeyValueArgs)]
pub struct VirtioBalloonCli {
    #[kv(default = vmm_cli::MemorySize(0))]
    pub size: vmm_cli::MemorySize,
    #[kv(default = VirtioBusCli::Auto)]
    pub bus: VirtioBusCli,
    #[kv(flag)]
    pub deflate_on_oom: bool,
    #[kv(flag)]
    pub free_page_reporting: bool,
}

impl Options {
    /// Returns the structured UEFI configuration with deprecated options merged in.
    pub fn effective_uefi(&self) -> anyhow::Result<Option<UefiCli>> {
        let mut uefi = match &self.uefi {
            Some(uefi) => uefi.clone(),
            None => return Ok(None),
        };

        if let Some(firmware) = &self.deprecated_uefi_firmware {
            if uefi.firmware.is_some() {
                anyhow::bail!("--uefi firmware=... conflicts with --uefi-firmware");
            }
            uefi.firmware = Some(firmware.clone());
        }
        if let Some(console) = self.deprecated_uefi_console_mode {
            if uefi.console.is_some() {
                anyhow::bail!("--uefi console=... conflicts with --uefi-console-mode");
            }
            uefi.console = Some(console);
        }
        if let Some(diagnostics) = self.deprecated_efi_diagnostics_log_level {
            if uefi.diagnostics.is_some() {
                anyhow::bail!("--uefi diagnostics=... conflicts with --efi-diagnostics-log-level");
            }
            uefi.diagnostics = Some(diagnostics);
        }

        uefi.debug |= self.deprecated_uefi_debug;
        uefi.enable_memory_protections |= self.deprecated_uefi_enable_memory_protections;
        uefi.force_dma_bounce |= self.deprecated_uefi_force_dma_bounce;
        uefi.force_firmware_version |= self.deprecated_uefi_force_firmware_version;
        uefi.disable_frontpage |= self.deprecated_disable_frontpage;
        uefi.default_boot_always_attempt |= self.deprecated_default_boot_always_attempt;
        Ok(Some(uefi))
    }

    /// Returns the effective guest RAM size.
    pub fn memory_size(&self) -> u64 {
        self.memory.size.map(|m| m.0).unwrap_or(DEFAULT_MEMORY_SIZE)
    }

    /// Returns whether guest RAM should be prefetched.
    pub fn prefetch_memory(&self) -> bool {
        self.memory.prefetch || self.deprecated_prefetch
    }

    /// Returns whether guest RAM should use private anonymous backing.
    pub fn private_memory(&self) -> bool {
        self.memory.shared == Some(false) || self.deprecated_private_memory
    }

    /// Returns whether guest RAM should be marked THP-eligible.
    pub fn transparent_hugepages(&self) -> bool {
        self.memory
            .transparent_hugepages
            .unwrap_or(!self.memory.hugepages)
            || self.deprecated_thp
    }

    /// Returns the effective file backing path for guest RAM.
    pub fn memory_backing_file(&self) -> Option<&PathBuf> {
        self.memory
            .file
            .as_ref()
            .or(self.deprecated_memory_backing_file.as_ref())
    }

    /// Validates combinations that span the new `--memory` parser and legacy aliases.
    ///
    /// Only checks that cannot be expressed elsewhere live here. Conflicts
    /// within a single `--memory` string are enforced by the parser, and
    /// semantic constraints (platform support, private-vs-shared, huge pages
    /// vs. legacy RAM, etc.) are enforced by the membacking builder at VM
    /// build time; those are not duplicated here.
    pub fn validate_memory_options(&self) -> anyhow::Result<()> {
        if self.memory_backing_file().is_some() || self.restore.is_some() {
            anyhow::ensure!(
                !std::iter::once(&self.memory)
                    .chain(self.numa.iter().flatten().map(|n| &n.memory))
                    .any(|m| m.max.is_some_and(
                        |max| max.0 > m.size.map_or(DEFAULT_MEMORY_SIZE, |size| size.0)
                    )),
                "memory growth does not support existing RAM files or restore"
            );
        }
        if self.memory.file.is_some() && self.deprecated_memory_backing_file.is_some() {
            anyhow::bail!("--memory file=... conflicts with --memory-backing-file");
        }
        if self.memory.file.is_some() && self.restore.is_some() {
            anyhow::bail!("--memory file=... conflicts with --restore");
        }
        if self.memory.shared == Some(true) && self.deprecated_private_memory {
            anyhow::bail!("--memory shared=on conflicts with --private-memory");
        }
        Ok(())
    }

    /// Validates isolation-specific command-line option combinations.
    pub fn validate_isolation_options(&self) -> anyhow::Result<()> {
        if self.snp_restricted_injection && !matches!(self.isolation, Some(IsolationCli::Snp)) {
            anyhow::bail!("--snp-restricted-injection requires --isolation snp");
        }
        if self.snp_restricted_injection
            && self
                .hypervisor
                .as_deref()
                .and_then(|value| value.split(':').next())
                != Some("mshv")
        {
            anyhow::bail!("--snp-restricted-injection requires --hypervisor mshv");
        }
        if self.snp_restricted_injection
            && (self.uefi.is_some() || self.pcat || self.igvm.is_some() || self.restore.is_some())
        {
            anyhow::bail!("--snp-restricted-injection requires Linux direct boot");
        }
        if matches!(self.isolation, Some(IsolationCli::Snp)) {
            if self.uefi.is_some() {
                anyhow::bail!("SNP isolation currently only supports Linux direct boot");
            }
            if self.memory.hugepages
                || self
                    .numa
                    .as_ref()
                    .is_some_and(|nodes| nodes.iter().any(|node| node.memory.hugepages))
            {
                anyhow::bail!("SNP isolation currently does not support hugetlb memory");
            }
        }
        Ok(())
    }

    /// Validates VM options before resource construction or other side effects.
    pub fn validate_vm_options(&self) -> anyhow::Result<()> {
        self.worker_mode()?;
        self.validate_isolation_options()?;
        self.validate_igvm_options()?;
        Ok(())
    }

    pub(crate) fn worker_mode(&self) -> anyhow::Result<crate::meshworker::WorkerMode> {
        use crate::meshworker::WorkerMode;

        let rpc = self.rpc.is_some() || self.ttrpc.is_some() || self.grpc.is_some();
        anyhow::ensure!(
            !self.sandbox || !self.single_process,
            "--sandbox conflicts with --single-process"
        );
        anyhow::ensure!(
            !self.sandbox || !rpc || self.multi_process,
            "--sandbox with RPC requires --multi-process"
        );
        let mode = if self.sandbox {
            WorkerMode::Sandboxed
        } else if self.single_process || (rpc && !self.multi_process) {
            WorkerMode::SingleProcess
        } else {
            WorkerMode::MultiProcess
        };
        mode.validate(self.trace_dir.as_deref())?;
        Ok(mode)
    }

    /// Validates IGVM personality selection.
    pub fn validate_igvm_options(&self) -> anyhow::Result<()> {
        let Some(igvm) = &self.igvm else {
            return Ok(());
        };
        match igvm.personality {
            IgvmPersonalityCli::Openhcl => {
                anyhow::ensure!(
                    self.hv && self.vtl2,
                    "--igvm personality=openhcl requires --hv --vtl2"
                );
            }
            IgvmPersonalityCli::Uefi | IgvmPersonalityCli::LinuxDirect => {
                anyhow::ensure!(
                    !self.vtl2,
                    "--vtl2 requires --igvm personality=openhcl for IGVM boots"
                );
                anyhow::ensure!(
                    self.uefi.is_none(),
                    "--uefi is only supported with --igvm personality=openhcl"
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, vmm_cli::KeyValueArgs)]
pub struct IgvmCli {
    pub firmware: PathBuf,
    pub personality: IgvmPersonalityCli,
}

#[derive(Clone, Debug, Default, vmm_cli::KeyValueArgs)]
pub struct UefiCli {
    pub firmware: Option<PathBuf>,
    #[kv(flag)]
    pub debug: bool,
    #[kv(flag)]
    pub enable_memory_protections: bool,
    #[kv(flag)]
    pub force_dma_bounce: bool,
    #[kv(flag)]
    pub force_firmware_version: bool,
    #[kv(flag)]
    pub disable_frontpage: bool,
    pub console: Option<UefiConsoleModeCli>,
    pub diagnostics: Option<EfiDiagnosticsLogLevelCli>,
    #[kv(flag)]
    pub default_boot_always_attempt: bool,
}

/// Options for `--virtio-rtc`.
#[derive(Clone, Debug, PartialEq, Eq, vmm_cli::KeyValueArgs)]
pub struct VirtioRtcCli {
    /// Bus to attach the device to (auto | mmio | pci | pcie:PORT | vpci).
    #[kv(default = VirtioBusCli::Auto)]
    pub bus: VirtioBusCli,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FsArgs {
    pub tag: String,
    pub path: String,
    pub pcie_port: Option<String>,
}

impl FromStr for FsArgs {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (pcie_port, s) = parse_pcie_port_prefix(s);
        let mut s = s.split(',');
        let (Some(tag), Some(path), None) = (s.next(), s.next(), s.next()) else {
            anyhow::bail!("expected [pcie_port=<port>:]<tag>,<path>");
        };
        Ok(Self {
            tag: tag.to_owned(),
            path: path.to_owned(),
            pcie_port,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FsArgsWithOptions {
    /// The file system tag.
    pub tag: String,
    /// The root path.
    pub path: String,
    /// The extra options, joined with ';'.
    pub options: String,
    /// The number of request queues, from the `num_queues=<count>` option.
    pub num_queues: Option<u32>,
    /// Optional PCIe port name.
    pub pcie_port: Option<String>,
}

impl FromStr for FsArgsWithOptions {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (pcie_port, s) = parse_pcie_port_prefix(s);
        let mut s = s.split(',');
        let (Some(tag), Some(path)) = (s.next(), s.next()) else {
            anyhow::bail!("expected [pcie_port=<port>:]<tag>,<path>[,<options>]");
        };
        let mut options = Vec::new();
        let mut num_queues = None;
        for option in s {
            if let Some(count) = option.strip_prefix("num_queues=") {
                anyhow::ensure!(num_queues.is_none(), "num_queues specified more than once");
                num_queues = Some(
                    count
                        .parse()
                        .with_context(|| format!("invalid num_queues '{count}'"))?,
                );
            } else {
                options.push(option);
            }
        }
        Ok(Self {
            tag: tag.to_owned(),
            path: path.to_owned(),
            options: options.join(";"),
            num_queues,
            pcie_port,
        })
    }
}

/// What the VMM does on a guest power event (reset, power-off/hibernate,
/// triple-fault, or watchdog timeout). Parsed from `reset`, `halt`, `exit`, or
/// `exit:<code>`; a bare `exit` uses status 0.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GuestPowerAction {
    /// Restart the guest.
    Reset,
    /// Stop the VM but keep the VMM process, so it can be inspected or
    /// restarted from the REPL.
    Halt,
    /// Exit the VMM process with this status code.
    Exit(u8),
}

/// Parse a [`GuestPowerAction`] from `reset`, `halt`, `exit`, or `exit:<code>`.
/// A bare `exit` exits with status 0; `exit:<code>` exits with `<code>` (0-255).
fn parse_guest_power_action(s: &str) -> Result<GuestPowerAction, String> {
    match s {
        "reset" => Ok(GuestPowerAction::Reset),
        "halt" => Ok(GuestPowerAction::Halt),
        "exit" => Ok(GuestPowerAction::Exit(0)),
        _ => match s.strip_prefix("exit:") {
            Some(code) => code
                .parse::<u8>()
                .map(GuestPowerAction::Exit)
                .map_err(|err| format!("invalid exit code '{code}' (expected 0-255): {err}")),
            None => Err(format!(
                "expected reset, halt, exit, or exit:<code>, got '{s}'"
            )),
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VirtioBusCli {
    Auto,
    Mmio,
    Pci,
    Pcie(String),
    Vpci,
}

impl FromStr for VirtioBusCli {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_virtio_bus(value, false)
    }
}

fn parse_virtio_bus(value: &str, ignore_case: bool) -> Result<VirtioBusCli, String> {
    let eq = |value: &str, expected: &str| {
        if ignore_case {
            value.eq_ignore_ascii_case(expected)
        } else {
            value == expected
        }
    };

    match value.split_once(':') {
        None if eq(value, "auto") => Ok(VirtioBusCli::Auto),
        None if eq(value, "mmio") => Ok(VirtioBusCli::Mmio),
        None if eq(value, "pci") => Ok(VirtioBusCli::Pci),
        None if eq(value, "vpci") => Ok(VirtioBusCli::Vpci),
        Some((bus, port)) if eq(bus, "pcie") && !port.is_empty() && !port.contains(':') => {
            Ok(VirtioBusCli::Pcie(port.to_string()))
        }
        _ => Err("expected auto, mmio, pci, pcie:<port>, or vpci".to_string()),
    }
}

fn parse_virtio_vsock_bus(value: &str) -> Result<VirtioBusCli, String> {
    if value.eq_ignore_ascii_case("pcie") {
        return Ok(VirtioBusCli::Pcie("vsock".to_string()));
    }

    match parse_virtio_bus(value, true) {
        Ok(bus @ (VirtioBusCli::Mmio | VirtioBusCli::Pci | VirtioBusCli::Pcie(_))) => Ok(bus),
        _ => Err("expected mmio, pci, pcie, or pcie:<port>".to_string()),
    }
}

#[cfg(target_os = "linux")]
fn parse_vhost_vsock_cid(value: &str) -> Result<u32, String> {
    let cid = value
        .parse::<u32>()
        .map_err(|error| format!("invalid CID '{value}': {error}"))?;
    if !(3..u32::MAX).contains(&cid) {
        return Err(format!("CID must be between 3 and {}", u32::MAX - 1));
    }
    Ok(cid)
}

/// Parse an optional `pcie_port=<name>:` prefix from a CLI argument string.
///
/// Returns `(Some(port_name), rest)` if the prefix is present, or
/// `(None, original)` if not.
fn parse_pcie_port_prefix(s: &str) -> (Option<String>, &str) {
    if let Some(rest) = s.strip_prefix("pcie_port=") {
        if let Some((port, rest)) = rest.split_once(':') {
            if !port.is_empty() {
                return (Some(port.to_string()), rest);
            }
        }
    }
    (None, s)
}

#[derive(Clone, Debug, PartialEq)]
pub struct VirtioPmemArgs {
    pub path: String,
    pub pcie_port: Option<String>,
}

impl FromStr for VirtioPmemArgs {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (pcie_port, s) = parse_pcie_port_prefix(s);
        if s.is_empty() {
            anyhow::bail!("expected [pcie_port=<port>:]<path>");
        }
        Ok(Self {
            path: s.to_owned(),
            pcie_port,
        })
    }
}

#[derive(clap::ValueEnum, Clone, Copy)]
pub enum SecureBootTemplateCli {
    Windows,
    UefiCa,
}

/// Options for `--restore`.
#[derive(Clone, Debug, PartialEq, vmm_cli::KeyValueArgs)]
pub struct RestoreCli {
    /// Snapshot directory.
    pub path: PathBuf,
    /// Whether the restored VM is the saved VM (`same-vm`) or a new copy of it (`clone`).
    pub kind: RestoreKindCli,
}

/// Kind of snapshot restore selected by `--restore kind=...`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum RestoreKindCli {
    /// The VM that was saved, continuing where it left off.
    SameVm,
    /// A new copy of the saved VM.
    Clone,
}

impl FromStr for RestoreKindCli {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        ValueEnum::from_str(value, false)
    }
}

/// TPM reference implementation version selected by `--tpm`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum TpmVersionCli {
    /// TPM reference implementation version 1.38.
    #[value(name = "138", alias = "1.38")]
    V138,
    /// TPM reference implementation version 1.85.
    #[value(name = "185", alias = "1.85")]
    V185,
}

fn parse_memory(s: &str) -> anyhow::Result<u64> {
    if s == "VMGS_DEFAULT" {
        Ok(vmgs_format::VMGS_DEFAULT_CAPACITY)
    } else {
        || -> Option<u64> {
            let mut b = s.as_bytes();
            if s.ends_with('B') {
                b = &b[..b.len() - 1]
            }
            if b.is_empty() {
                return None;
            }
            let multi = match b[b.len() - 1] as char {
                'T' => Some(1024 * 1024 * 1024 * 1024),
                'G' => Some(1024 * 1024 * 1024),
                'M' => Some(1024 * 1024),
                'K' => Some(1024),
                _ => None,
            };
            if multi.is_some() {
                b = &b[..b.len() - 1]
            }
            let n: u64 = std::str::from_utf8(b).ok()?.parse().ok()?;
            n.checked_mul(multi.unwrap_or(1))
        }()
        .with_context(|| format!("invalid memory size '{0}'", s))
    }
}

/// Parses an address, which must be a `0x`-prefixed hexadecimal value.
fn parse_address(s: &str) -> anyhow::Result<u64> {
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .with_context(|| format!("invalid address '{s}', expected a 0x-prefixed hex value"))?;
    u64::from_str_radix(hex, 16).with_context(|| format!("invalid address '{s}'"))
}

fn parse_acs_capability_mask(value: &str) -> anyhow::Result<u16> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u16::from_str_radix(hex, 16).context("invalid ACS capability mask")
    } else {
        value.parse::<u16>().context("invalid ACS capability mask")
    }
}

/// A parsed SMBIOS `release=MAJOR.MINOR` value: exactly two `u8` components
/// separated by a dot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmbiosRelease(pub u8, pub u8);

impl FromStr for SmbiosRelease {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> anyhow::Result<Self> {
        let (major, minor) = value
            .split_once('.')
            .with_context(|| format!("invalid smbios release '{value}', expected MAJOR.MINOR"))?;
        let major = major
            .parse::<u8>()
            .with_context(|| format!("invalid smbios release major '{major}'"))?;
        let minor = minor
            .parse::<u8>()
            .with_context(|| format!("invalid smbios release minor '{minor}'"))?;
        Ok(SmbiosRelease(major, minor))
    }
}

/// A parsed SMBIOS `uuid=` value: either an explicit GUID or the literal
/// `random`, which requests a freshly generated per-VM GUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmbiosUuid {
    /// Generate a fresh random GUID when the VM is created.
    Random,
    /// Use this fixed GUID.
    Fixed(Guid),
}

impl FromStr for SmbiosUuid {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> anyhow::Result<Self> {
        if value == "random" {
            Ok(SmbiosUuid::Random)
        } else {
            let guid = value
                .parse::<Guid>()
                .with_context(|| format!("invalid smbios uuid '{value}'"))?;
            Ok(SmbiosUuid::Fixed(guid))
        }
    }
}

/// SMBIOS Type 0 (BIOS Information) overrides parsed from a `--smbios type=0,…`
/// argument. Field names mirror `SmbiosBiosOverrides`.
#[derive(Debug, Clone, Default, PartialEq, Eq, vmm_cli::KeyValueArgs)]
pub struct SmbiosBiosCli {
    /// BIOS vendor (`vendor`).
    pub vendor: Option<String>,
    /// BIOS version (`version`).
    pub version: Option<String>,
    /// BIOS release date (`date`).
    #[kv(key = "date")]
    pub release_date: Option<String>,
    /// System BIOS Major/Minor Release (`release=MAJOR.MINOR`).
    pub release: Option<SmbiosRelease>,
}

/// SMBIOS Type 1 (System Information) overrides parsed from a `--smbios type=1,…`
/// argument. Field names mirror `SmbiosSystemOverrides`.
#[derive(Debug, Clone, Default, PartialEq, Eq, vmm_cli::KeyValueArgs)]
pub struct SmbiosSystemCli {
    /// System manufacturer (`manufacturer`).
    pub manufacturer: Option<String>,
    /// System product name (`product`).
    #[kv(key = "product")]
    pub product_name: Option<String>,
    /// System version (`version`).
    pub version: Option<String>,
    /// System serial number (`serial`).
    #[kv(key = "serial")]
    pub serial_number: Option<String>,
    /// System SKU number (`sku`).
    #[kv(key = "sku")]
    pub sku_number: Option<String>,
    /// System family (`family`).
    pub family: Option<String>,
    /// System UUID (`uuid=GUID` or `uuid=random`).
    pub uuid: Option<SmbiosUuid>,
}

/// SMBIOS (DMI) identity overrides parsed from `--smbios` arguments, grouped by
/// SMBIOS structure type to mirror the required `type=N` CLI prefix and the
/// loader's `SmbiosConfig` layout.
///
/// Each `--smbios` argument targets exactly one type; multiple arguments are
/// merged with [`SmbiosCli::merge`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SmbiosCli {
    /// Type 0 (BIOS Information) overrides.
    pub bios: SmbiosBiosCli,
    /// Type 1 (System Information) overrides.
    pub system: SmbiosSystemCli,
}

/// Set an override slot, erroring if it is already set.
fn smbios_set_once<T>(slot: &mut Option<T>, key: &str, value: T) -> anyhow::Result<()> {
    anyhow::ensure!(slot.is_none(), "duplicate smbios option '{key}'");
    *slot = Some(value);
    Ok(())
}

impl SmbiosCli {
    /// Merge another parsed `--smbios` argument into this one, erroring if any
    /// field is set by both.
    pub fn merge(&mut self, other: SmbiosCli) -> anyhow::Result<()> {
        let SmbiosCli {
            bios:
                SmbiosBiosCli {
                    vendor,
                    version: bios_version,
                    release_date,
                    release,
                },
            system:
                SmbiosSystemCli {
                    manufacturer,
                    product_name,
                    version: system_version,
                    serial_number,
                    sku_number,
                    family,
                    uuid,
                },
        } = other;
        merge_smbios_field(&mut self.bios.vendor, vendor, 0, "vendor")?;
        merge_smbios_field(&mut self.bios.version, bios_version, 0, "version")?;
        merge_smbios_field(&mut self.bios.release_date, release_date, 0, "date")?;
        merge_smbios_field(&mut self.bios.release, release, 0, "release")?;
        merge_smbios_field(
            &mut self.system.manufacturer,
            manufacturer,
            1,
            "manufacturer",
        )?;
        merge_smbios_field(&mut self.system.product_name, product_name, 1, "product")?;
        merge_smbios_field(&mut self.system.version, system_version, 1, "version")?;
        merge_smbios_field(&mut self.system.serial_number, serial_number, 1, "serial")?;
        merge_smbios_field(&mut self.system.sku_number, sku_number, 1, "sku")?;
        merge_smbios_field(&mut self.system.family, family, 1, "family")?;
        merge_smbios_field(&mut self.system.uuid, uuid, 1, "uuid")?;
        Ok(())
    }
}

/// Merge a single override field, erroring if both sides are set. `typ` is the
/// SMBIOS structure type the field belongs to, included in the error message.
fn merge_smbios_field<T>(
    dst: &mut Option<T>,
    src: Option<T>,
    typ: u8,
    key: &str,
) -> anyhow::Result<()> {
    if let Some(value) = src {
        smbios_set_once(dst, &format!("type={typ} {key}"), value)?;
    }
    Ok(())
}

/// Parse a single `--smbios` argument: `type=N,key=value[,key=value...]`.
///
/// `type=N` is required (there is no default) and selects the key namespace;
/// the remaining `key=value` pairs are parsed by the matching per-type
/// `KeyValueArgs` struct. Unknown types and unknown keys are hard errors (no
/// silent drop).
fn parse_smbios(s: &str) -> anyhow::Result<SmbiosCli> {
    let mut typ: Option<u8> = None;
    let mut rest = Vec::new();
    for part in s.split(',') {
        let (key, value) = part
            .split_once('=')
            .with_context(|| format!("invalid smbios option '{part}', expected key=value"))?;
        if key.is_empty() || value.is_empty() {
            anyhow::bail!("invalid smbios option '{part}', expected key=value");
        }
        if key == "type" {
            anyhow::ensure!(typ.is_none(), "duplicate smbios option 'type'");
            typ = Some(
                value
                    .parse::<u8>()
                    .with_context(|| format!("invalid smbios type '{value}'"))?,
            );
        } else {
            rest.push(part);
        }
    }

    let typ = typ.context("smbios option requires 'type=N' (e.g. 'type=1')")?;
    let rest = rest.join(",");
    Ok(match typ {
        0 => SmbiosCli {
            bios: rest.parse()?,
            ..Default::default()
        },
        1 => SmbiosCli {
            system: rest.parse()?,
            ..Default::default()
        },
        other => anyhow::bail!("unsupported smbios type '{other}' (expected 0 or 1)"),
    })
}

fn parse_memory_config(s: &str) -> anyhow::Result<MemoryCli> {
    // Bare shortcut: `--memory 64G` sets only the size.
    let memory = if !s.contains('=') && !s.contains(',') {
        MemoryCli {
            size: Some(s.parse::<vmm_cli::MemorySize>()?),
            ..Default::default()
        }
    } else {
        s.parse::<MemoryCli>()?
    };
    memory.validate()?;
    Ok(memory)
}

fn parse_numa_node(s: &str) -> anyhow::Result<NumaNodeCli> {
    let node: NumaNodeCli = s.parse()?;
    anyhow::ensure!(
        node.memory.size.is_some(),
        "numa node requires 'size' option"
    );
    anyhow::ensure!(
        node.memory.file.is_none(),
        "'file' is not supported in --numa"
    );
    node.memory.validate()?;
    Ok(node)
}

fn parse_numa_distance(s: &str) -> anyhow::Result<NumaDistanceCli> {
    let parts: Vec<&str> = s.split(':').collect();
    anyhow::ensure!(
        parts.len() == 3,
        "expected SRC:DST:DISTANCE format, got '{s}'"
    );
    let src = parts[0].parse::<u32>().context("invalid source node")?;
    let dst = parts[1]
        .parse::<u32>()
        .context("invalid destination node")?;
    let distance = parts[2].parse::<u8>().context("invalid distance")?;
    anyhow::ensure!(
        distance >= 10,
        "distance must be >= 10 (10 = local), got {distance}"
    );
    Ok(NumaDistanceCli { src, dst, distance })
}

/// Parse a number from a string that could be prefixed with 0x to indicate hex.
fn parse_number(s: &str) -> Result<u64, std::num::ParseIntError> {
    match s.strip_prefix("0x") {
        Some(rest) => u64::from_str_radix(rest, 16),
        None => s.parse::<u64>(),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum DiskCliKind {
    // mem:<len>
    Memory(u64),
    // memdiff:<kind>
    MemoryDiff(Box<DiskCliKind>),
    // sql:<path>[;create=<len>]
    Sqlite {
        path: PathBuf,
        create_with_len: Option<u64>,
    },
    // sqldiff:<path>[;create]:<kind>
    SqliteDiff {
        path: PathBuf,
        create: bool,
        disk: Box<DiskCliKind>,
    },
    // autocache:[key]:<kind>
    AutoCacheSqlite {
        cache_path: String,
        key: Option<String>,
        disk: Box<DiskCliKind>,
    },
    // prwrap:<kind>
    PersistentReservationsWrapper(Box<DiskCliKind>),
    // file:<path>[;direct][;create=<len>]
    File {
        path: PathBuf,
        create_with_len: Option<u64>,
        direct: bool,
    },
    // blob:<type>:<url>
    Blob {
        kind: BlobKind,
        url: String,
    },
    // crypt:<cipher>:<key_file>:<kind>
    Crypt {
        cipher: DiskCipher,
        key_file: PathBuf,
        disk: Box<DiskCliKind>,
    },
    // delay:<delay_ms>:<kind>
    DelayDiskWrapper {
        delay_ms: u64,
        disk: Box<DiskCliKind>,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq)]
pub enum DiskCipher {
    #[clap(name = "xts-aes-256")]
    XtsAes256,
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub enum BlobKind {
    Flat,
    Vhd1,
}

struct FileOpts {
    path: PathBuf,
    create_with_len: Option<u64>,
    direct: bool,
}

fn parse_file_opts(arg: &str) -> anyhow::Result<FileOpts> {
    let mut path = arg;
    let mut create_with_len = None;
    let mut direct = false;

    // Parse semicolon-delimited options after the path.
    if let Some((p, rest)) = arg.split_once(';') {
        path = p;
        for opt in rest.split(';') {
            if let Some(len) = opt.strip_prefix("create=") {
                create_with_len = Some(parse_memory(len)?);
            } else if opt == "direct" {
                direct = true;
            } else {
                anyhow::bail!("invalid file option '{opt}', expected 'create=<len>' or 'direct'");
            }
        }
    }

    Ok(FileOpts {
        path: path.into(),
        create_with_len,
        direct,
    })
}

impl DiskCliKind {
    /// Parse an `autocache:[key]:<kind>` disk spec, given the cache path
    /// (normally read from `OPENVMM_AUTO_CACHE_PATH`).
    fn parse_autocache(
        arg: &str,
        cache_path: Result<String, std::env::VarError>,
    ) -> anyhow::Result<Self> {
        let (key, kind) = arg.split_once(':').context("expected [key]:kind")?;
        let cache_path = cache_path.context("must set cache path via OPENVMM_AUTO_CACHE_PATH")?;
        Ok(DiskCliKind::AutoCacheSqlite {
            cache_path,
            key: (!key.is_empty()).then(|| key.to_string()),
            disk: Box::new(kind.parse()?),
        })
    }
}

impl FromStr for DiskCliKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let disk = match s.split_once(':') {
            // convenience support for passing bare paths as file disks
            None => {
                let FileOpts {
                    path,
                    create_with_len,
                    direct,
                } = parse_file_opts(s)?;
                DiskCliKind::File {
                    path,
                    create_with_len,
                    direct,
                }
            }
            Some((kind, arg)) => match kind {
                "mem" => DiskCliKind::Memory(parse_memory(arg)?),
                "memdiff" => DiskCliKind::MemoryDiff(Box::new(arg.parse()?)),
                "sql" => {
                    let FileOpts {
                        path,
                        create_with_len,
                        direct,
                    } = parse_file_opts(arg)?;
                    if direct {
                        anyhow::bail!("'direct' is not supported for 'sql' disks");
                    }
                    DiskCliKind::Sqlite {
                        path,
                        create_with_len,
                    }
                }
                "sqldiff" => {
                    let (path_and_opts, kind) =
                        arg.split_once(':').context("expected path[;opts]:kind")?;
                    let disk = Box::new(kind.parse()?);
                    match path_and_opts.split_once(';') {
                        Some((path, create)) => {
                            if create != "create" {
                                anyhow::bail!("invalid syntax after ';', expected 'create'")
                            }
                            DiskCliKind::SqliteDiff {
                                path: path.into(),
                                create: true,
                                disk,
                            }
                        }
                        None => DiskCliKind::SqliteDiff {
                            path: path_and_opts.into(),
                            create: false,
                            disk,
                        },
                    }
                }
                "autocache" => {
                    Self::parse_autocache(arg, std::env::var("OPENVMM_AUTO_CACHE_PATH"))?
                }
                "prwrap" => DiskCliKind::PersistentReservationsWrapper(Box::new(arg.parse()?)),
                "delay" => {
                    let (delay_ms, kind) = arg.split_once(':').context("expected delay_ms:kind")?;
                    DiskCliKind::DelayDiskWrapper {
                        delay_ms: delay_ms.parse().context("invalid disk delay")?,
                        disk: Box::new(kind.parse()?),
                    }
                }
                "file" => {
                    let FileOpts {
                        path,
                        create_with_len,
                        direct,
                    } = parse_file_opts(arg)?;
                    DiskCliKind::File {
                        path,
                        create_with_len,
                        direct,
                    }
                }
                "blob" => {
                    let (blob_kind, url) = arg.split_once(':').context("expected kind:url")?;
                    let blob_kind = match blob_kind {
                        "flat" => BlobKind::Flat,
                        "vhd1" => BlobKind::Vhd1,
                        _ => anyhow::bail!("unknown blob kind {blob_kind}"),
                    };
                    DiskCliKind::Blob {
                        kind: blob_kind,
                        url: url.to_string(),
                    }
                }
                "crypt" => {
                    let (cipher, (key, kind)) = arg
                        .split_once(':')
                        .and_then(|(cipher, arg)| Some((cipher, arg.split_once(':')?)))
                        .context("expected cipher:key_file:kind")?;
                    DiskCliKind::Crypt {
                        cipher: ValueEnum::from_str(cipher, false)
                            .map_err(|err| anyhow::anyhow!("invalid cipher: {err}"))?,
                        key_file: PathBuf::from(key),
                        disk: Box::new(kind.parse()?),
                    }
                }
                kind => {
                    // here's a fun edge case: what if the user passes `--disk d:\path\to\disk.img`?
                    //
                    // in this case, we actually want to treat that leading `d:` as part of the
                    // path, rather than as a disk with `kind == 'd'`
                    let FileOpts {
                        path,
                        create_with_len,
                        direct,
                    } = parse_file_opts(s)?;
                    if path.has_root() {
                        DiskCliKind::File {
                            path,
                            create_with_len,
                            direct,
                        }
                    } else {
                        anyhow::bail!("invalid disk kind {kind}");
                    }
                }
            },
        };
        Ok(disk)
    }
}

/// Wire transport selection for `--rpc`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum RpcTransportCli {
    /// Auto-detect ttrpc vs. gRPC per connection, based on the first byte of
    /// the stream.
    #[default]
    Auto,
    /// Accept ttrpc clients only.
    Ttrpc,
    /// Accept gRPC clients only.
    Grpc,
}

/// RPC server configuration parsed from `--rpc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcCli {
    /// Unix socket path to listen on.
    pub path: PathBuf,
    /// Wire transport to accept.
    pub transport: RpcTransportCli,
}

impl FromStr for RpcCli {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let mut path = None;
        let mut transport = None;
        for part in s.split(',') {
            let (key, value) = part
                .split_once('=')
                .with_context(|| format!("invalid rpc option '{part}', expected key=value"))?;
            match key {
                "path" => {
                    anyhow::ensure!(path.is_none(), "duplicate option 'path'");
                    anyhow::ensure!(!value.is_empty(), "'path' requires a value");
                    path = Some(PathBuf::from(value));
                }
                "transport" => {
                    anyhow::ensure!(transport.is_none(), "duplicate option 'transport'");
                    transport = Some(match value {
                        "auto" => RpcTransportCli::Auto,
                        "ttrpc" => RpcTransportCli::Ttrpc,
                        "grpc" => RpcTransportCli::Grpc,
                        _ => anyhow::bail!(
                            "invalid transport '{value}', expected auto, ttrpc, or grpc"
                        ),
                    });
                }
                _ => anyhow::bail!("unknown rpc option '{key}'"),
            }
        }

        Ok(RpcCli {
            path: path.context("'path' is required")?,
            transport: transport.unwrap_or_default(),
        })
    }
}

#[derive(Clone)]
pub struct VmgsCli {
    pub kind: DiskCliKind,
    pub provision: ProvisionCondition,
}

#[derive(Copy, Clone)]
pub enum ProvisionCondition {
    OnEmpty,
    OnFailure,
    Single,
}

impl FromStr for VmgsCli {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let (kind, opt) = s
            .split_once(',')
            .map(|(k, o)| (k, Some(o)))
            .unwrap_or((s, None));
        let kind = kind.parse()?;

        let provision = match opt {
            None => ProvisionCondition::OnEmpty,
            Some("fmt-on-fail") => ProvisionCondition::OnFailure,
            Some("fmt") => ProvisionCondition::Single,
            Some(opt) => anyhow::bail!("unknown option: '{opt}'"),
        };

        Ok(VmgsCli { kind, provision })
    }
}

/// VNC server configuration options.
#[derive(clap::Args)]
pub struct VncCli {
    /// Listen for VNC connections. Implied by --gfx.
    #[clap(long)]
    pub vnc: bool,

    /// VNC port number
    #[clap(long, value_name = "PORT", default_value = "5900")]
    pub vnc_port: u16,

    /// VNC listen address (use 0.0.0.0 for all IPv4, :: for dual-stack IPv4+IPv6).
    /// Accepts a bare IP address (combined with --vnc-port) or a full socket
    /// address like [::1]:5900 (overrides --vnc-port).
    #[clap(long, value_name = "ADDRESS", default_value = "127.0.0.1")]
    pub vnc_listen: String,

    /// Maximum concurrent VNC clients (~8MB memory per client for framebuffer buffers)
    #[clap(long, value_name = "COUNT", default_value = "16")]
    pub vnc_max_clients: usize,

    /// When the client limit is reached, disconnect the oldest client
    /// instead of rejecting the new connection
    #[clap(long)]
    pub vnc_evict_oldest: bool,
}

// <kind>[,ro]
#[derive(Clone)]
pub struct DiskCli {
    pub vtl: DeviceVtl,
    pub kind: DiskCliKind,
    pub read_only: bool,
    pub is_dvd: bool,
    pub underhill: Option<UnderhillDiskSource>,
    pub pcie_port: Option<String>,
    pub serial: Option<String>,
    pub num_queues: Option<u16>,
    pub controller: Option<String>,
    pub nsid: Option<u32>,
    pub lun: Option<u8>,
    pub relay: Option<(String, Option<u32>)>,
}

#[derive(Copy, Clone)]
pub enum UnderhillDiskSource {
    Scsi,
    Nvme,
}

/// A `relay=<name>[:<location>]` target for an OpenHCL-managed controller.
struct RelayTarget {
    name: String,
    location: Option<u32>,
}

impl FromStr for RelayTarget {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        Ok(if let Some((name, loc)) = s.split_once(':') {
            RelayTarget {
                name: name.to_string(),
                location: Some(loc.parse::<u32>().context("invalid relay location")?),
            }
        } else {
            RelayTarget {
                name: s.to_string(),
                location: None,
            }
        })
    }
}

/// Raw `--disk`/`--nvme`/`--virtio-blk` options, resolved and validated into a
/// [`DiskCli`] by its `FromStr`.
#[derive(vmm_cli::KeyValueArgs)]
struct DiskArgs {
    #[kv(positional)]
    kind: DiskCliKind,
    #[kv(flag)]
    ro: bool,
    #[kv(flag)]
    dvd: bool,
    #[kv(flag, key = "vtl2", present = DeviceVtl::Vtl2, absent = DeviceVtl::Vtl0)]
    vtl: DeviceVtl,
    #[kv(flag)]
    uh: bool,
    #[kv(flag, key = "uh-nvme")]
    uh_nvme: bool,
    pcie_port: Option<String>,
    serial: Option<String>,
    num_queues: Option<u16>,
    #[kv(key = "on")]
    controller: Option<String>,
    nsid: Option<u32>,
    lun: Option<u8>,
    relay: Option<RelayTarget>,
}

impl FromStr for DiskCli {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let args: DiskArgs = s.parse()?;

        let underhill = match (args.uh, args.uh_nvme) {
            (false, false) => None,
            (true, false) => Some(UnderhillDiskSource::Scsi),
            (false, true) => Some(UnderhillDiskSource::Nvme),
            (true, true) => anyhow::bail!("`uh` and `uh-nvme` are mutually exclusive"),
        };
        let read_only = args.ro || args.dvd;
        let is_dvd = args.dvd;
        let vtl = args.vtl;
        let pcie_port = args.pcie_port;
        let serial = args.serial;
        let num_queues = args.num_queues;
        let controller = args.controller;
        let nsid = args.nsid;
        let lun = args.lun;
        let relay = args.relay.map(|r| (r.name, r.location));

        if num_queues.is_some_and(|count| !(1..=256).contains(&count)) {
            anyhow::bail!("`num_queues` must be between 1 and 256");
        }

        if serial.as_ref().is_some_and(|serial| {
            serial.bytes().any(|byte| {
                !(byte.is_ascii_graphic() || byte == b' ') || matches!(byte, b'[' | b']')
            })
        }) {
            anyhow::bail!("`serial` must contain only printable ASCII characters and no brackets");
        }

        if underhill.is_some() && vtl != DeviceVtl::Vtl0 {
            anyhow::bail!("`uh` or `uh-nvme` is incompatible with `vtl2`");
        }

        if pcie_port.is_some() && (underhill.is_some() || vtl != DeviceVtl::Vtl0 || is_dvd) {
            anyhow::bail!("`pcie_port` is incompatible with `uh`, `uh-nvme`, `vtl2`, and `dvd`");
        }

        if controller.is_some() && pcie_port.is_some() {
            anyhow::bail!("`on` is incompatible with `pcie_port`");
        }

        if controller.is_some() && vtl != DeviceVtl::Vtl0 {
            anyhow::bail!(
                "`vtl2` is incompatible with `on`; the controller's VTL determines placement"
            );
        }

        if controller.is_some() && underhill.is_some() {
            anyhow::bail!("`on` is incompatible with `uh` and `uh-nvme`; use `relay` instead");
        }

        if nsid.is_some() && controller.is_none() {
            anyhow::bail!("`nsid` requires `on`");
        }

        if lun.is_some() && controller.is_none() {
            anyhow::bail!("`lun` requires `on`");
        }

        if nsid.is_some() && lun.is_some() {
            anyhow::bail!("`nsid` and `lun` are mutually exclusive");
        }

        if relay.is_some() && controller.is_none() {
            anyhow::bail!("`relay` requires `on`");
        }

        if relay.is_some() && underhill.is_some() {
            anyhow::bail!("`relay` is incompatible with `uh` and `uh-nvme`");
        }

        Ok(DiskCli {
            vtl,
            kind: args.kind,
            read_only,
            is_dvd,
            underhill,
            pcie_port,
            serial,
            num_queues,
            controller,
            nsid,
            lun,
            relay,
        })
    }
}

/// The transport for a named NVMe controller.
#[derive(Clone, Debug, PartialEq, vmm_cli::KeyValueGroup)]
pub enum NvmeControllerTransport {
    /// Present via PCIe on the specified root port.
    #[kv(key = "pcie_port")]
    Pcie(String),
    /// Present via VPCI with an optional instance GUID.
    #[kv(key = "vpci")]
    Vpci(Option<Guid>),
}

/// CLI arguments for a named NVMe controller.
#[derive(Clone, Debug, vmm_cli::KeyValueArgs)]
pub struct NvmeControllerCli {
    /// Controller name, referenced by `--disk on=<name>`.
    pub id: String,
    /// Transport configuration.
    #[kv(flatten)]
    pub transport: NvmeControllerTransport,
    /// VTL assignment (default VTL0).
    #[kv(flag, key = "vtl2", present = DeviceVtl::Vtl2, absent = DeviceVtl::Vtl0)]
    pub vtl: DeviceVtl,
}

/// CLI arguments for a named VMBus SCSI controller.
#[derive(Clone, Debug, vmm_cli::KeyValueArgs)]
pub struct ScsiControllerCli {
    /// Controller name, referenced by `--disk on=<name>`.
    pub id: String,
    /// Number of sub-channels.
    #[kv(default)]
    pub sub_channels: u16,
    /// VTL assignment (default VTL0).
    #[kv(flag, key = "vtl2", present = DeviceVtl::Vtl2, absent = DeviceVtl::Vtl0)]
    pub vtl: DeviceVtl,
}

/// Protocol type for an OpenHCL-managed controller.
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum OpenhclControllerType {
    Scsi,
    Nvme,
}

/// CLI arguments for an OpenHCL-managed storage controller (relay target).
#[derive(Clone, Debug, vmm_cli::KeyValueArgs)]
pub struct OpenhclControllerCli {
    /// Controller name, referenced by `--disk ... relay=<name>`.
    pub id: String,
    /// Controller protocol.
    #[kv(key = "type")]
    pub controller_type: OpenhclControllerType,
    /// Instance GUID (auto-derived from name if omitted).
    pub guid: Option<Guid>,
}

impl FromStr for OpenhclControllerType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        Ok(match s {
            "scsi" => OpenhclControllerType::Scsi,
            "nvme" => OpenhclControllerType::Nvme,
            other => anyhow::bail!("unknown controller type: '{other}'"),
        })
    }
}

/// CLI arguments for a CXL Type-3 test endpoint.
#[derive(Clone, Debug, PartialEq)]
pub struct CxlTestDeviceCli {
    /// Size of HDM memory the test device should expose and back.
    pub hdm_size: u64,
    /// PCIe root port name where the device is attached.
    pub pcie_port: String,
}

impl FromStr for CxlTestDeviceCli {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let mut opts = s.split(',');
        let first = opts.next().context("expected CXL test device config")?;
        let (kind, arg) = first
            .split_once(':')
            .context("expected CXL test syntax: mem:<len>")?;

        if kind != "mem" {
            anyhow::bail!("unsupported CXL test backing kind '{kind}', expected 'mem'");
        }

        let hdm_size = parse_memory(arg).context("failed to parse CXL test HDM size")?;
        let mut pcie_port = None;

        for opt in opts {
            let mut kv = opt.split('=');
            let key = kv.next().unwrap_or_default();
            match key {
                "pcie_port" => {
                    let val = kv.next();
                    if val.is_none_or(|v| v.is_empty()) {
                        anyhow::bail!("`pcie_port` requires a port name");
                    }
                    pcie_port = Some(val.unwrap().to_string());
                }
                _ => anyhow::bail!("unknown option: '{opt}'"),
            }
        }

        let Some(pcie_port) = pcie_port else {
            anyhow::bail!("`pcie_port=<name>` is required for `--cxl-test`");
        };

        Ok(Self {
            hdm_size,
            pcie_port,
        })
    }
}

// <kind>[,ro,s]
#[derive(Clone)]
pub struct IdeDiskCli {
    pub kind: DiskCliKind,
    pub read_only: bool,
    pub channel: Option<u8>,
    pub device: Option<u8>,
    pub is_dvd: bool,
}

impl FromStr for IdeDiskCli {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let mut opts = s.split(',');
        let kind = opts.next().unwrap().parse()?;

        let mut read_only = false;
        let mut channel = None;
        let mut device = None;
        let mut is_dvd = false;
        for opt in opts {
            let mut s = opt.split('=');
            let opt = s.next().unwrap();
            match opt {
                "ro" => read_only = true,
                "p" => channel = Some(0),
                "s" => channel = Some(1),
                "0" => device = Some(0),
                "1" => device = Some(1),
                "dvd" => {
                    is_dvd = true;
                    read_only = true;
                }
                _ => anyhow::bail!("unknown option: '{opt}'"),
            }
        }

        Ok(IdeDiskCli {
            kind,
            read_only,
            channel,
            device,
            is_dvd,
        })
    }
}

// <kind>[,ro]
#[derive(Clone, Debug, PartialEq, vmm_cli::KeyValueArgs)]
pub struct FloppyDiskCli {
    #[kv(positional)]
    pub kind: DiskCliKind,
    #[kv(flag, key = "ro")]
    pub read_only: bool,
}

#[derive(Clone)]
pub struct DebugconSerialConfigCli {
    pub port: u16,
    pub serial: SerialConfigCli,
}

impl FromStr for DebugconSerialConfigCli {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let Some((port, serial)) = s.split_once(',') else {
            return Err("invalid format (missing comma between port and serial)".into());
        };

        let port: u16 = parse_number(port)
            .map_err(|_| "could not parse port".to_owned())?
            .try_into()
            .map_err(|_| "port must be 16-bit")?;
        let serial: SerialConfigCli = serial.parse()?;

        Ok(Self { port, serial })
    }
}

/// A COM port binding, optionally prefixed with `debugger-mode:` to run the
/// port in debugger mode for WinDbg / KD-over-serial.
#[derive(Clone, Debug, PartialEq)]
pub struct ComSerialConfigCli {
    /// Whether this COM port runs in debugger mode (for WinDbg / KD-over-serial).
    pub debugger_mode: bool,
    /// The serial backend for this COM port.
    pub backend: SerialConfigCli,
}

impl FromStr for ComSerialConfigCli {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.strip_prefix("debugger-mode:") {
            Some(rest) => Ok(Self {
                debugger_mode: true,
                backend: rest.parse()?,
            }),
            None => Ok(Self {
                debugger_mode: false,
                backend: s.parse()?,
            }),
        }
    }
}

/// (console | stderr | listen=\<path\> | file=\<path\> (overwrites) | listen=tcp:\<ip\>:\<port\> | term[=\<program\>]\[,name=\<windowtitle\>\] | null | none)
#[derive(Clone, Debug, PartialEq)]
pub enum SerialConfigCli {
    None,
    Null,
    Console,
    NewConsole(Option<PathBuf>, Option<String>),
    Stderr,
    Pipe(PathBuf),
    Tcp(SocketAddr),
    File(PathBuf),
}

impl FromStr for SerialConfigCli {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let keyvalues = SerialConfigCli::parse_keyvalues(s)?;

        let first_key = match keyvalues.first() {
            Some(first_pair) => first_pair.0.as_str(),
            None => Err("invalid serial configuration: no values supplied")?,
        };
        let first_value = keyvalues.first().unwrap().1.as_ref();

        let ret = match first_key {
            "none" => SerialConfigCli::None,
            "null" => SerialConfigCli::Null,
            "console" => SerialConfigCli::Console,
            "stderr" => SerialConfigCli::Stderr,
            "file" => match first_value {
                Some(path) => SerialConfigCli::File(path.into()),
                None => Err("invalid serial configuration: file requires a value")?,
            },
            "term" => {
                // If user supplies a name key, use it to title the window
                let window_name = keyvalues.iter().find(|(key, _)| key == "name");
                let window_name = match window_name {
                    Some((_, Some(name))) => Some(name.clone()),
                    _ => None,
                };

                SerialConfigCli::NewConsole(first_value.map(|p| p.into()), window_name)
            }
            "listen" => match first_value {
                Some(path) if let Some(tcp) = path.strip_prefix("tcp:") => {
                    let addr = tcp
                        .parse()
                        .map_err(|err| format!("invalid tcp address: {err}"))?;
                    SerialConfigCli::Tcp(addr)
                }
                Some(path) => SerialConfigCli::Pipe(path.into()),
                None => Err(
                    "invalid serial configuration: listen requires a value of tcp:addr or pipe",
                )?,
            },
            _ => {
                return Err(format!(
                    "invalid serial configuration: '{}' is not a known option",
                    first_key
                ));
            }
        };

        Ok(ret)
    }
}

impl SerialConfigCli {
    /// Parse a comma separated list of key=value options into a vector of
    /// key/value pairs.
    fn parse_keyvalues(s: &str) -> Result<Vec<(String, Option<String>)>, String> {
        let mut ret = Vec::new();

        // For each comma separated item in the supplied list
        for item in s.split(',') {
            // Split on the = for key and value
            // If no = is found, treat key as key and value as None
            let mut eqsplit = item.split('=');
            let key = eqsplit.next();
            let value = eqsplit.next();

            if let Some(key) = key {
                ret.push((key.to_owned(), value.map(|x| x.to_owned())));
            } else {
                // An empty key is invalid
                return Err("invalid key=value pair in serial config".into());
            }
        }
        Ok(ret)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum EndpointConfigCli {
    None,
    Consomme {
        cidr: Option<String>,
        host_fwd: Vec<HostPortConfigCli>,
    },
    Dio {
        id: Option<String>,
    },
    Tap {
        name: String,
    },
}

/// Parsed host port forwarding configuration from the CLI.
#[derive(Clone, Debug, PartialEq)]
pub struct HostPortConfigCli {
    pub protocol: HostPortProtocolCli,
    pub host_address: Option<std::net::IpAddr>,
    pub host_port: u16,
    pub guest_port: u16,
}

/// Protocol for host port forwarding.
#[derive(Clone, Debug, PartialEq)]
pub enum HostPortProtocolCli {
    Tcp,
    Udp,
}

fn parse_hostfwd(s: &str) -> Result<HostPortConfigCli, String> {
    // Format: protocol:[hostaddr]:hostport-[guestaddr]:guestport
    // Examples: "tcp::3389-:3389", "tcp:127.0.0.1:8080-:80", "tcp:[::1]:8080-:80"
    let (host_part, guest_part) = s.split_once('-').ok_or_else(|| {
        format!(
            "invalid hostfwd format '{s}', \
             expected 'proto:[hostaddr]:hostport-[guestaddr]:guestport'"
        )
    })?;

    // Extract protocol from host part (first colon-delimited field)
    let (proto, host_addr_port) = host_part.split_once(':').ok_or_else(|| {
        format!("invalid hostfwd host part '{host_part}', expected 'proto:[hostaddr]:hostport'")
    })?;
    let protocol = match proto {
        "tcp" => HostPortProtocolCli::Tcp,
        "udp" => HostPortProtocolCli::Udp,
        other => {
            return Err(format!(
                "unknown hostfwd protocol '{other}', expected 'tcp' or 'udp'"
            ));
        }
    };

    let (host_address, host_port) = parse_addr_port(host_addr_port)
        .map_err(|e| format!("invalid hostfwd host address/port: {e}"))?;
    let (_, guest_port) = parse_addr_port(guest_part)
        .map_err(|e| format!("invalid hostfwd guest address/port: {e}"))?;

    Ok(HostPortConfigCli {
        protocol,
        host_address,
        host_port,
        guest_port,
    })
}

/// Parse an address-port pair in one of these forms:
/// - `[ipv6addr]:port`
/// - `addr:port`
/// - `:port`  (empty address)
/// - `port`   (no address)
fn parse_addr_port(s: &str) -> Result<(Option<std::net::IpAddr>, u16), String> {
    if let Some(rest) = s.strip_prefix('[') {
        // Bracketed IPv6 address: [addr]:port
        let (addr, port) = rest
            .split_once("]:")
            .ok_or_else(|| format!("expected '[addr]:port', got '[{rest}'"))?;
        let port: u16 = port.parse().map_err(|_| format!("invalid port '{port}'"))?;
        let addr: std::net::IpAddr = addr
            .parse()
            .map_err(|e| format!("invalid address '{addr}': {e}"))?;
        Ok((Some(addr), port))
    } else {
        match s.rsplit_once(':') {
            Some((addr, port)) => {
                let port: u16 = port.parse().map_err(|_| format!("invalid port '{port}'"))?;
                let addr = if addr.is_empty() {
                    None
                } else {
                    let parsed: std::net::IpAddr = addr
                        .parse()
                        .map_err(|e| format!("invalid address '{addr}': {e}"))?;
                    Some(parsed)
                };
                Ok((addr, port))
            }
            None => {
                let port: u16 = s.parse().map_err(|_| format!("invalid port '{s}'"))?;
                Ok((None, port))
            }
        }
    }
}

impl FromStr for EndpointConfigCli {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ret = match s.split(':').collect::<Vec<_>>().as_slice() {
            ["none"] => EndpointConfigCli::None,
            ["consomme", rest @ ..] => {
                let remaining = rest.join(":");
                let mut cidr = None;
                let mut host_fwd = Vec::new();
                for opt in remaining.split(',').filter(|s| !s.is_empty()) {
                    if let Some(fwd) = opt.strip_prefix("hostfwd=") {
                        host_fwd.push(parse_hostfwd(fwd)?);
                    } else if cidr.is_none() {
                        cidr = Some(opt.to_owned());
                    } else {
                        return Err(format!("unexpected consomme option '{opt}'"));
                    }
                }
                EndpointConfigCli::Consomme { cidr, host_fwd }
            }
            ["dio", s @ ..] => EndpointConfigCli::Dio {
                id: s.first().map(|s| (*s).to_owned()),
            },
            ["tap", name] => EndpointConfigCli::Tap {
                name: (*name).to_owned(),
            },
            _ => return Err("invalid network backend".into()),
        };

        Ok(ret)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NicConfigCli {
    pub vtl: DeviceVtl,
    pub endpoint: EndpointConfigCli,
    /// MAC address to expose to the guest. A random address is used if omitted.
    pub mac_address: Option<MacAddress>,
    pub max_queues: Option<u16>,
    pub enable_rx_gso: bool,
    pub underhill: bool,
    pub pcie_port: Option<String>,
}

impl FromStr for NicConfigCli {
    type Err = String;

    fn from_str(mut s: &str) -> Result<Self, Self::Err> {
        let mut vtl = DeviceVtl::Vtl0;
        let mut mac_address = None;
        let mut max_queues = None;
        let mut enable_rx_gso = false;
        let mut underhill = false;
        let mut pcie_port = None;
        while let Some((opt, rest)) = s.split_once(':') {
            if let Some((opt, val)) = opt.split_once('=') {
                match opt {
                    "queues" => {
                        max_queues = Some(val.parse().map_err(|_| "failed to parse queue count")?);
                    }
                    "mac" => {
                        mac_address = Some(val.parse().map_err(|_| "failed to parse MAC address")?);
                    }
                    "pcie_port" => {
                        if val.is_empty() {
                            return Err("`pcie_port=` requires port name argument".into());
                        }
                        pcie_port = Some(val.to_string());
                    }
                    _ => break,
                }
            } else {
                match opt {
                    "vtl2" => {
                        vtl = DeviceVtl::Vtl2;
                    }
                    "uh" => underhill = true,
                    "rx_gso" => enable_rx_gso = true,
                    _ => break,
                }
            }
            s = rest;
        }

        if underhill && vtl != DeviceVtl::Vtl0 {
            return Err("`uh` is incompatible with `vtl2`".into());
        }

        if pcie_port.is_some() && (underhill || vtl != DeviceVtl::Vtl0) {
            return Err("`pcie_port` is incompatible with `uh` and `vtl2`".into());
        }

        let endpoint = s.parse()?;
        Ok(NicConfigCli {
            vtl,
            endpoint,
            mac_address,
            max_queues,
            enable_rx_gso,
            underhill,
            pcie_port,
        })
    }
}

#[derive(Debug, Error)]
#[error("unknown VTL2 relocation type: {0}")]
pub struct UnknownVtl2RelocationType(String);

fn parse_vtl2_relocation(s: &str) -> Result<Vtl2BaseAddressType, UnknownVtl2RelocationType> {
    match s {
        "disable" => Ok(Vtl2BaseAddressType::File),
        s if s.starts_with("auto=") => {
            let s = s.strip_prefix("auto=").unwrap_or_default();
            let size = if s == "filesize" {
                None
            } else {
                let size = parse_memory(s).map_err(|e| {
                    UnknownVtl2RelocationType(format!(
                        "unable to parse memory size from {} for 'auto=' type, {e}",
                        e
                    ))
                })?;
                Some(size)
            };
            Ok(Vtl2BaseAddressType::MemoryLayout { size })
        }
        s if s.starts_with("absolute=") => {
            let s = s.strip_prefix("absolute=");
            let addr = parse_number(s.unwrap_or_default()).map_err(|e| {
                UnknownVtl2RelocationType(format!(
                    "unable to parse number from {} for 'absolute=' type",
                    e
                ))
            })?;
            Ok(Vtl2BaseAddressType::Absolute(addr))
        }
        s if s.starts_with("vtl2=") => {
            let s = s.strip_prefix("vtl2=").unwrap_or_default();
            let size = if s == "filesize" {
                None
            } else {
                let size = parse_memory(s).map_err(|e| {
                    UnknownVtl2RelocationType(format!(
                        "unable to parse memory size from {} for 'vtl2=' type, {e}",
                        e
                    ))
                })?;
                Some(size)
            };
            Ok(Vtl2BaseAddressType::Vtl2Allocate { size })
        }
        _ => Err(UnknownVtl2RelocationType(s.to_owned())),
    }
}

#[derive(Debug, Copy, Clone, PartialEq)]
pub enum SmtConfigCli {
    Auto,
    Force,
    Off,
}

#[derive(Debug, Error)]
#[error("expected auto, force, or off")]
pub struct BadSmtConfig;

impl FromStr for SmtConfigCli {
    type Err = BadSmtConfig;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let r = match s {
            "auto" => Self::Auto,
            "force" => Self::Force,
            "off" => Self::Off,
            _ => return Err(BadSmtConfig),
        };
        Ok(r)
    }
}

#[cfg_attr(not(guest_arch = "x86_64"), expect(dead_code))]
fn parse_x2apic(s: &str) -> Result<X2ApicConfig, &'static str> {
    let r = match s {
        "auto" => X2ApicConfig::Auto,
        "supported" => X2ApicConfig::Supported,
        "off" => X2ApicConfig::Unsupported,
        "on" => X2ApicConfig::Enabled,
        _ => return Err("expected auto, supported, off, or on"),
    };
    Ok(r)
}

#[derive(Debug, Copy, Clone, ValueEnum)]
pub enum Vtl0LateMapPolicyCli {
    Off,
    Log,
    Halt,
    Exception,
}

/// PCIe MSI controller selection for aarch64.
#[derive(Debug, Copy, Clone, Default, ValueEnum)]
pub enum GicMsiCli {
    /// Use ITS when available, fall back to GICv2m.
    #[default]
    Auto,
    /// Force GICv3 ITS (LPI-based MSIs).
    Its,
    /// Force GICv2m (SPI-based MSIs).
    V2m,
}

#[derive(Debug, Copy, Clone, ValueEnum)]
pub enum IsolationCli {
    Vbs,
    Snp,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, ValueEnum)]
pub enum IgvmPersonalityCli {
    /// OpenHCL paravisor hosted in VTL2.
    Openhcl,
    /// UEFI firmware loaded directly from the IGVM.
    Uefi,
    /// Linux kernel loaded directly from the IGVM.
    LinuxDirect,
}

impl FromStr for IgvmPersonalityCli {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        ValueEnum::from_str(value, false)
    }
}

#[derive(Debug, Copy, Clone, PartialEq)]
pub struct PcatBootOrderCli(pub [PcatBootDevice; 4]);

impl FromStr for PcatBootOrderCli {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut default_order = DEFAULT_PCAT_BOOT_ORDER.map(Some);
        let mut order = Vec::new();

        for item in s.split(',') {
            let device = match item {
                "optical" => PcatBootDevice::Optical,
                "hdd" => PcatBootDevice::HardDrive,
                "net" => PcatBootDevice::Network,
                "floppy" => PcatBootDevice::Floppy,
                _ => return Err("unknown boot device type"),
            };

            let default_pos = default_order
                .iter()
                .position(|x| x == &Some(device))
                .ok_or("cannot pass duplicate boot devices")?;

            order.push(default_order[default_pos].take().unwrap());
        }

        order.extend(default_order.into_iter().flatten());
        assert_eq!(order.len(), 4);

        Ok(Self(order.try_into().unwrap()))
    }
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum UefiConsoleModeCli {
    Default,
    Com1,
    Com2,
    None,
}

impl FromStr for UefiConsoleModeCli {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        ValueEnum::from_str(value, false)
    }
}

#[derive(Copy, Clone, Debug, Default, ValueEnum)]
pub enum EfiDiagnosticsLogLevelCli {
    #[default]
    Default,
    Info,
    Full,
}

impl FromStr for EfiDiagnosticsLogLevelCli {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        ValueEnum::from_str(value, false)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PcieRootComplexCli {
    pub name: String,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
    pub low_mmio: u32,
    pub high_mmio: u64,
    pub low_mmio_base: Option<u64>,
    pub high_mmio_base: Option<u64>,
    pub preserve_bars: bool,
    pub hdm: u64,
    pub hdm_window_restrictions: CfmwsWindowRestrictions,
    pub vnode: Option<u32>,
}

/// A `0x`-prefixed hexadecimal address, used for MMIO base overrides.
struct HexAddress(u64);

impl FromStr for HexAddress {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        Ok(HexAddress(parse_address(s)?))
    }
}

/// A CFMWS window-restrictions bitmask (`0x21` or `33`).
struct CfmwsWindowRestrictionsCli(CfmwsWindowRestrictions);

impl FromStr for CfmwsWindowRestrictionsCli {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        Ok(CfmwsWindowRestrictionsCli(
            parse_cxl_cfmws_window_restriction_u16_bitmask(s)?,
        ))
    }
}

/// Raw `--pcie-root-complex` options, parsed declaratively. Validated and
/// mapped into the public [`PcieRootComplexCli`] by its `FromStr`.
#[derive(vmm_cli::KeyValueArgs)]
struct PcieRootComplexArgs {
    #[kv(positional)]
    name: String,
    #[kv(default)]
    segment: u16,
    #[kv(default)]
    start_bus: u8,
    #[kv(default = 255)]
    end_bus: u8,
    #[kv(default = vmm_cli::MemorySize(64 * 1024 * 1024))]
    low_mmio: vmm_cli::MemorySize,
    #[kv(default = vmm_cli::MemorySize(1024 * 1024 * 1024))]
    high_mmio: vmm_cli::MemorySize,
    low_mmio_base: Option<HexAddress>,
    high_mmio_base: Option<HexAddress>,
    #[kv(flag)]
    preserve_bars: bool,
    #[kv(default = vmm_cli::MemorySize(1024 * 1024 * 1024))]
    hdm: vmm_cli::MemorySize,
    #[kv(default = CfmwsWindowRestrictionsCli(CfmwsWindowRestrictions::DEVICE_COHERENT))]
    hdm_window_restrictions: CfmwsWindowRestrictionsCli,
    #[kv(key = "node")]
    vnode: Option<u32>,
}

impl FromStr for PcieRootComplexCli {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let args: PcieRootComplexArgs = s.parse()?;

        if args.start_bus > args.end_bus {
            anyhow::bail!("start_bus must be <= end_bus");
        }

        let low_mmio = u32::try_from(args.low_mmio.0).context("low MMIO size exceeds 32 bits")?;

        Ok(PcieRootComplexCli {
            name: args.name,
            segment: args.segment,
            start_bus: args.start_bus,
            end_bus: args.end_bus,
            low_mmio,
            high_mmio: args.high_mmio.0,
            low_mmio_base: args.low_mmio_base.map(|a| a.0),
            high_mmio_base: args.high_mmio_base.map(|a| a.0),
            preserve_bars: args.preserve_bars,
            hdm: args.hdm.0,
            hdm_window_restrictions: args.hdm_window_restrictions.0,
            vnode: args.vnode,
        })
    }
}

fn parse_cxl_cfmws_window_restriction_u16_bitmask(
    s: &str,
) -> anyhow::Result<CfmwsWindowRestrictions> {
    let bits = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).context("invalid hex bitmask")?
    } else {
        u16::from_str(s).context("invalid decimal bitmask")?
    };

    CfmwsWindowRestrictions::try_from_bits(bits)
        .context("bitmask includes reserved CFMWS window restriction bits")
}

#[derive(Clone, Debug, PartialEq)]
pub struct PcieRootPortCli {
    pub root_complex_name: String,
    pub name: String,
    pub devfn: Option<u8>,
    pub hotplug: Option<PcieHotplugMode>,
    pub acs_capabilities_supported: Option<u16>,
    pub cxl: bool,
    pub pasid: bool,
}

/// A colon-joined `parent:child` name pair used as the positional head of
/// `--pcie-root-port` and `--pcie-switch`.
struct PortNamePair {
    parent: String,
    child: String,
}

impl FromStr for PortNamePair {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let mut it = s.split(':');
        let parent = it
            .next()
            .filter(|x| !x.is_empty())
            .context("expected parent name")?;
        let child = it
            .next()
            .filter(|x| !x.is_empty())
            .context("expected child name")?;
        anyhow::ensure!(it.next().is_none(), "unexpected token in '{s}'");
        Ok(PortNamePair {
            parent: parent.to_string(),
            child: child.to_string(),
        })
    }
}

/// A PCIe device/function address (`XX[.Y]`) parsed into a devfn.
struct PcieAddr(u8);

impl FromStr for PcieAddr {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        Ok(PcieAddr(parse_pcie_addr(s)?))
    }
}

/// An ACS capability bitmask (hex `0x..` or decimal).
struct AcsMask(u16);

impl FromStr for AcsMask {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        Ok(AcsMask(parse_acs_capability_mask(s)?))
    }
}

struct PcieHotplug(PcieHotplugMode);

impl FromStr for PcieHotplug {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        Ok(match s {
            "native" => Self(PcieHotplugMode::Native),
            "acpi" => Self(PcieHotplugMode::Acpi),
            _ => anyhow::bail!("invalid hotplug mode '{s}'"),
        })
    }
}

/// Raw `--pcie-root-port` options, mapped into [`PcieRootPortCli`].
#[derive(vmm_cli::KeyValueArgs)]
struct RootPortArgs {
    #[kv(positional)]
    names: PortNamePair,
    addr: Option<PcieAddr>,
    hotplug: Option<PcieHotplug>,
    acs: Option<AcsMask>,
    #[kv(flag)]
    cxl: bool,
    #[kv(flag)]
    pasid: bool,
}

impl FromStr for PcieRootPortCli {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let args: RootPortArgs = s.parse()?;
        Ok(PcieRootPortCli {
            root_complex_name: args.names.parent,
            name: args.names.child,
            devfn: args.addr.map(|a| a.0),
            hotplug: args.hotplug.map(|h| h.0),
            acs_capabilities_supported: args.acs.map(|a| a.0),
            cxl: args.cxl,
            pasid: args.pasid,
        })
    }
}

/// Parses a PCIe address of the form `XX[.Y]`, where `XX` is the device number
/// (0-31) and the optional `Y` is the function number (0-7), into a devfn
/// (`device << 3 | function`).
fn parse_pcie_addr(s: &str) -> anyhow::Result<u8> {
    let parse_int = |v: &str| -> anyhow::Result<u8> {
        if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
            u8::from_str_radix(hex, 16).context("invalid hex number")
        } else {
            v.parse().context("invalid number")
        }
    };

    let mut parts = s.split('.');
    let device = parse_int(parts.next().context("expected device number")?)?;
    let function = match parts.next() {
        Some(f) => parse_int(f)?,
        None => 0,
    };
    if parts.next().is_some() {
        anyhow::bail!("unexpected token in addr '{s}'");
    }
    if device > 31 {
        anyhow::bail!("device number {device} out of range (0-31)");
    }
    if function > 7 {
        anyhow::bail!("function number {function} out of range (0-7)");
    }
    Ok((device << 3) | function)
}

#[derive(Clone, Debug, PartialEq)]
pub struct GenericPcieSwitchCli {
    pub port_name: String,
    pub name: String,
    pub num_downstream_ports: u8,
    pub hotplug: Option<PcieHotplugMode>,
    pub acs_capabilities_supported: Option<u16>,
    pub pasid: bool,
}

/// Raw `--pcie-switch` options, mapped into [`GenericPcieSwitchCli`].
#[derive(vmm_cli::KeyValueArgs)]
struct SwitchArgs {
    #[kv(positional)]
    names: PortNamePair,
    #[kv(default = 4)]
    num_downstream_ports: u8,
    hotplug: Option<PcieHotplug>,
    acs: Option<AcsMask>,
    #[kv(flag)]
    pasid: bool,
}

impl FromStr for GenericPcieSwitchCli {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let args: SwitchArgs = s.parse()?;
        anyhow::ensure!(
            args.hotplug.as_ref().map(|h| h.0) != Some(PcieHotplugMode::Acpi),
            "ACPI PCIe hotplug is only supported on root ports"
        );
        Ok(GenericPcieSwitchCli {
            port_name: args.names.parent,
            name: args.names.child,
            num_downstream_ports: args.num_downstream_ports,
            hotplug: args.hotplug.map(|h| h.0),
            acs_capabilities_supported: args.acs.map(|a| a.0),
            pasid: args.pasid,
        })
    }
}

/// CLI configuration mapping a PCIe port name to a generic-initiator NUMA node.
#[derive(Clone, Debug, PartialEq, vmm_cli::KeyValueArgs)]
pub struct PcieGenericInitiatorCli {
    /// Name of the PCIe port (root port or switch downstream port) behind
    /// which the generic-initiator device resides.
    #[kv(key = "port")]
    pub port_name: String,
    /// NUMA node the device is a generic initiator for.
    pub node: u32,
}

/// CLI configuration for an emulated xHCI controller.
#[derive(Clone, Debug, PartialEq, vmm_cli::KeyValueArgs)]
pub struct UsbXhciCli {
    /// Name of the PCIe port used by the controller.
    #[kv(positional)]
    pub port_name: String,
}

/// USB vendor or product ID in decimal or hexadecimal notation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbIdCli(pub u16);

impl FromStr for UsbIdCli {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self(
            if let Some(hex) = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
            {
                u16::from_str_radix(hex, 16).context("invalid hexadecimal USB ID")?
            } else {
                value.parse().context("invalid decimal USB ID")?
            },
        ))
    }
}

/// A validated, one-based physical USB connector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbConnectorCli(u8);

impl UsbConnectorCli {
    /// The user-supplied one-based connector number.
    pub fn number(self) -> u8 {
        self.0
    }
}

impl FromStr for UsbConnectorCli {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let connector = value.parse()?;
        anyhow::ensure!(connector != 0, "USB connector numbers are one-based");
        Ok(Self(connector))
    }
}

/// Optional placement overrides for a single USB device.
#[derive(Clone, Debug, vmm_cli::KeyValueArgs)]
pub struct UsbDeviceLocationCli {
    /// Controller's PCIe port; omitted when the sole controller should be selected.
    pub on: Option<String>,
    /// One-based USB connector; omitted to select the first free connector.
    pub connector: Option<UsbConnectorCli>,
}

/// A concrete attachment or an automatic device-discovery request.
#[derive(Clone, Debug)]
pub enum UsbDeviceCli {
    /// Attach one typed device with optional controller and connector overrides.
    Device {
        /// Controller and connector selection.
        location: UsbDeviceLocationCli,
        /// Backend-specific configuration.
        backend: UsbBackend,
    },
    /// Discover WinUSB devices and attach them to free connectors.
    WinUsbAll {
        /// Controller's PCIe port; omitted when the sole controller should be selected.
        on: Option<String>,
    },
}

impl UsbDeviceCli {
    /// Explicit controller PCIe port, or none when it should be inferred.
    pub fn controller_pcie_port(&self) -> Option<&str> {
        match self {
            Self::Device { location, .. } => location.on.as_deref(),
            Self::WinUsbAll { on } => on.as_deref(),
        }
    }
}

/// Connector selection and optional identity overrides shared by mock devices.
#[derive(vmm_cli::KeyValueArgs)]
struct UsbMockArgs {
    /// Optional controller PCIe port and USB connector overrides.
    #[kv(flatten)]
    location: UsbDeviceLocationCli,
    /// Optional USB vendor ID override.
    vid: Option<UsbIdCli>,
    /// Optional USB product ID override.
    pid: Option<UsbIdCli>,
    /// Optional serial-number override.
    serial: Option<String>,
}

impl UsbMockArgs {
    fn into_parts(
        self,
    ) -> (
        UsbDeviceLocationCli,
        usb_config_resources::UsbIdentityConfig,
    ) {
        (
            self.location,
            usb_config_resources::UsbIdentityConfig {
                vendor_id: self.vid.map(|id| id.0),
                product_id: self.pid.map(|id| id.0),
                serial_number: self.serial,
            },
        )
    }
}

/// Mock-storage arguments, including an optional capacity override.
#[derive(vmm_cli::KeyValueArgs)]
struct UsbStorageArgs {
    /// Connector selection and optional device identity overrides.
    #[kv(flatten)]
    mock: UsbMockArgs,
    /// Optional capacity in 512-byte logical blocks.
    blocks: Option<u64>,
}

/// Explicit host-device selection for the `winusb` kind.
#[derive(vmm_cli::KeyValueArgs)]
struct UsbWinUsbArgs {
    /// Optional controller PCIe port and USB connector overrides.
    #[kv(flatten)]
    location: UsbDeviceLocationCli,
    /// Windows PnP instance ID of the host device to select.
    instance_id: String,
}

/// Startup discovery arguments for the `winusb-all` kind.
#[derive(vmm_cli::KeyValueArgs)]
struct UsbWinUsbAllArgs {
    /// Controller's PCIe port; omitted when the sole controller should be selected.
    on: Option<String>,
}

impl FromStr for UsbDeviceCli {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        use usb_config_resources::*;
        let (kind, options) = value.split_once(',').unwrap_or((value, ""));
        let (location, backend) = match kind {
            "mock-loopback" => {
                let args: UsbMockArgs = options.parse()?;
                let (location, identity) = args.into_parts();
                (
                    location,
                    UsbBackend::Loopback(MockLoopbackConfig { identity }),
                )
            }
            "mock-hid" => {
                let args: UsbMockArgs = options.parse()?;
                let (location, identity) = args.into_parts();
                (location, UsbBackend::Hid(MockHidConfig { identity }))
            }
            "mock-storage" => {
                let args: UsbStorageArgs = options.parse()?;
                anyhow::ensure!(
                    args.blocks != Some(0),
                    "mock-storage blocks must be greater than zero"
                );
                let (location, identity) = args.mock.into_parts();
                (
                    location,
                    UsbBackend::Storage(MockStorageConfig {
                        identity,
                        block_count: args.blocks,
                    }),
                )
            }
            "mock-mutt" => {
                let args: UsbMockArgs = options.parse()?;
                let (location, identity) = args.into_parts();
                (location, UsbBackend::Mutt(MockMuttConfig { identity }))
            }
            "mock-supermutt" => (options.parse()?, UsbBackend::SuperMutt(MockSuperMuttConfig)),
            "winusb" => {
                let args: UsbWinUsbArgs = options.parse()?;
                anyhow::ensure!(
                    !args.instance_id.trim().is_empty() && !args.instance_id.contains('\0'),
                    "WinUSB instance IDs must be nonempty and contain no NUL characters"
                );
                (
                    args.location,
                    UsbBackend::WinUsb(WinUsbConfig {
                        instance_id: args.instance_id,
                    }),
                )
            }
            "winusb-all" => {
                let args: UsbWinUsbAllArgs = options.parse()?;
                return Ok(Self::WinUsbAll { on: args.on });
            }
            _ => anyhow::bail!("unknown USB device kind {kind:?}"),
        };
        Ok(Self::Device { location, backend })
    }
}

/// CLI configuration for a PCIe remote device.
#[derive(Clone, Debug, PartialEq, vmm_cli::KeyValueArgs)]
pub struct PcieRemoteCli {
    /// Name of the PCIe downstream port to attach to.
    #[kv(positional)]
    pub port_name: String,
    /// TCP socket address for the remote simulator.
    #[kv(key = "socket")]
    pub socket_addr: Option<String>,
    /// Hardware unit identifier for plug request.
    #[kv(default)]
    pub hu: u16,
    /// Controller identifier for plug request.
    #[kv(default)]
    pub controller: u16,
}

/// CLI configuration for a VFIO-assigned PCI device.
///
/// Syntax: `host=<bdf>,port=<name>[,iommu=<id>][,barN=host|barN=0x<addr>]`
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct VfioDeviceCli {
    /// Name of the PCIe downstream port to attach to.
    pub port_name: String,
    /// PCI BDF address of the device on the host (e.g., "0000:01:00.0").
    pub pci_id: String,
    /// Optional iommufd context ID. When set, uses VFIO cdev + iommufd
    /// instead of the legacy group/container path.
    pub iommu: Option<String>,
    /// Per-BAR pre-programming configuration.
    pub bar_addresses: [vfio_assigned_device_resources::BarAddressConfig; 6],
}

/// Per-BAR address configuration parsed from the CLI.
#[cfg(target_os = "linux")]
struct BarAddressCli(vfio_assigned_device_resources::BarAddressConfig);

#[cfg(target_os = "linux")]
impl FromStr for BarAddressCli {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let config = if s == "host" {
            vfio_assigned_device_resources::BarAddressConfig::HostAssigned
        } else if let Some(value) = s.strip_prefix("0x") {
            let address = u64::from_str_radix(value, 16).context("invalid BAR address")?;
            anyhow::ensure!(address != 0, "BAR address must be nonzero");
            vfio_assigned_device_resources::BarAddressConfig::Fixed(address)
        } else {
            anyhow::bail!("expected 'host' or a hexadecimal address starting with '0x'");
        };
        Ok(Self(config))
    }
}

/// Per-BAR address configuration, flattened into
/// [`VfioArgs`].
#[cfg(target_os = "linux")]
#[derive(vmm_cli::KeyValueArgs)]
struct BarFlags {
    bar0: Option<BarAddressCli>,
    bar1: Option<BarAddressCli>,
    bar2: Option<BarAddressCli>,
    bar3: Option<BarAddressCli>,
    bar4: Option<BarAddressCli>,
    bar5: Option<BarAddressCli>,
}

/// Raw `--vfio` options, resolved and validated into a [`VfioDeviceCli`].
#[cfg(target_os = "linux")]
#[derive(vmm_cli::KeyValueArgs)]
struct VfioArgs {
    host: String,
    port: String,
    iommu: Option<String>,
    #[kv(flatten)]
    bars: BarFlags,
}

#[cfg(target_os = "linux")]
impl FromStr for VfioDeviceCli {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let args: VfioArgs = s.parse()?;

        // Reject path separators to prevent sysfs path traversal via Path::join.
        if args.host.contains('/') || args.host.contains("..") {
            anyhow::bail!("PCI address must not contain path separators");
        }

        let bars = args.bars;
        let bar_addresses = [
            bars.bar0.map(|bar| bar.0).unwrap_or_default(),
            bars.bar1.map(|bar| bar.0).unwrap_or_default(),
            bars.bar2.map(|bar| bar.0).unwrap_or_default(),
            bars.bar3.map(|bar| bar.0).unwrap_or_default(),
            bars.bar4.map(|bar| bar.0).unwrap_or_default(),
            bars.bar5.map(|bar| bar.0).unwrap_or_default(),
        ];

        Ok(VfioDeviceCli {
            port_name: args.port,
            pci_id: args.host,
            iommu: args.iommu,
            bar_addresses,
        })
    }
}

cfg_select! {
    guest_arch = "aarch64" => {
        /// CLI configuration for an SMMUv3 instance.
        ///
        /// Syntax: `rc=<name>[,accel][,oas=auto|N][,ssidsize=auto|N]`.
        /// Both `oas` and `ssidsize` default to `auto`.
        #[derive(Clone, Debug, vmm_cli::KeyValueArgs)]
        pub struct SmmuCli {
            /// Name of the PCIe root complex this SMMU covers.
            #[kv(key = "rc")]
            pub rc_name: String,
            /// Enable HW-accelerated nested translation (iommufd).
            #[kv(flag)]
            pub accel: bool,
            /// Output address size policy.
            #[kv(default)]
            pub oas: SmmuOasCli,
            /// SubstreamID width policy.
            #[kv(default)]
            pub ssidsize: SmmuSsidSizeCli,
        }

        /// Output address size (OAS) policy parsed from `--smmu`.
        #[derive(Clone, Copy, Debug, Default)]
        pub enum SmmuOasCli {
            /// Advertise a fixed default OAS (see the `--smmu` docs for the sizing
            /// policy and when a larger fixed OAS is required).
            #[default]
            Auto,
            /// Fixed OAS in bits (one of 32, 36, 40, 42, 44, 48, 52).
            Fixed(u8),
        }

        impl FromStr for SmmuOasCli {
            type Err = anyhow::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ok(if s == "auto" {
                    SmmuOasCli::Auto
                } else {
                    SmmuOasCli::Fixed(s.parse().context("oas must be 'auto' or a number")?)
                })
            }
        }

        /// SubstreamID width (SSIDSIZE) policy parsed from `--smmu`.
        #[derive(Clone, Copy, Debug, Default)]
        pub enum SmmuSsidSizeCli {
            /// Disable substreams in software mode; under acceleration, adopt the
            /// host's width before device start freezes the capabilities.
            #[default]
            Auto,
            /// Fixed width in bits (0..=20). Zero disables substreams.
            Fixed(u8),
        }

        impl FromStr for SmmuSsidSizeCli {
            type Err = anyhow::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ok(if s == "auto" {
                    Self::Auto
                } else {
                    Self::Fixed(s.parse().context("ssidsize must be 'auto' or a number")?)
                })
            }
        }
    }
    _ => {}
}

/// CLI configuration for an iommufd context.
///
/// Syntax: `id=<name>`
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, vmm_cli::KeyValueArgs)]
pub struct IommuCli {
    /// Unique identifier for this iommufd context.
    pub id: String,
}

/// Read a environment variable that may / may-not have a target-specific
/// prefix. e.g: `default_value_from_arch_env("FOO")` would first try and read
/// from `FOO`, and if that's not found, it will try `X86_64_FOO`.
///
/// Must return an `OsString`, in order to be compatible with `clap`'s
/// default_value code. As such - to encode the absence of the env-var, an empty
/// OsString is returned.
fn default_value_from_arch_env(name: &str) -> OsString {
    let prefix = cfg_select! {
        guest_arch = "x86_64" => "X86_64",
        guest_arch = "aarch64" => "AARCH64",
    };
    let prefixed = format!("{}_{}", prefix, name);
    std::env::var_os(name)
        .or_else(|| std::env::var_os(prefixed))
        .unwrap_or_default()
}

pub fn default_uefi_firmware() -> Option<PathBuf> {
    OptionalPathBuf::from(default_value_from_arch_env("OPENVMM_UEFI_FIRMWARE").as_os_str()).0
}

/// Workaround to use `Option<PathBuf>` alongside [`default_value_from_arch_env`]
#[derive(Clone)]
pub struct OptionalPathBuf(pub Option<PathBuf>);

impl From<&std::ffi::OsStr> for OptionalPathBuf {
    fn from(s: &std::ffi::OsStr) -> Self {
        OptionalPathBuf(if s.is_empty() { None } else { Some(s.into()) })
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
pub enum VhostUserDeviceTypeCli {
    /// Block device — config from backend via GET_CONFIG, with num_queues
    /// patched by the frontend.
    Blk {
        num_queues: Option<u16>,
        queue_size: Option<u16>,
    },
    /// Filesystem device — frontend-owned config with mount tag.
    Fs {
        tag: String,
        num_queues: Option<u16>,
        queue_size: Option<u16>,
    },
    /// Generic device identified by numeric virtio device ID.
    Other {
        device_id: u16,
        queue_sizes: Vec<u16>,
    },
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct VhostUserCli {
    pub socket_path: String,
    pub device_type: VhostUserDeviceTypeCli,
    pub pcie_port: Option<String>,
}

/// Raw `--vhost-user` options, resolved into a [`VhostUserCli`] by its
/// `FromStr`.
#[cfg(target_os = "linux")]
#[derive(vmm_cli::KeyValueArgs)]
struct VhostUserArgs {
    #[kv(positional)]
    socket_path: String,
    #[kv(key = "type")]
    type_name: Option<String>,
    device_id: Option<u16>,
    tag: Option<String>,
    pcie_port: Option<String>,
    num_queues: Option<u16>,
    queue_size: Option<u16>,
    queue_sizes: Option<vmm_cli::BracketList<u16>>,
}

#[cfg(target_os = "linux")]
impl FromStr for VhostUserCli {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let mut args: VhostUserArgs = s.parse()?;
        let type_name = args.type_name.take();

        if type_name.is_some() == args.device_id.is_some() {
            anyhow::bail!("must specify type=<name> or device_id=<N>");
        }

        // Each variant consumes the options it accepts; whatever is left over
        // afterward was used with the wrong device type.
        let device_type = match type_name.as_deref() {
            Some("fs") => VhostUserDeviceTypeCli::Fs {
                tag: args.tag.take().context("type=fs requires tag=<name>")?,
                num_queues: args.num_queues.take(),
                queue_size: args.queue_size.take(),
            },
            Some("blk") => VhostUserDeviceTypeCli::Blk {
                num_queues: args.num_queues.take(),
                queue_size: args.queue_size.take(),
            },
            Some(ty) => anyhow::bail!("unknown vhost-user device type: '{ty}'"),
            None => {
                let queue_sizes = args
                    .queue_sizes
                    .take()
                    .context("device_id= requires queue_sizes=[N,N,...]")?
                    .0;
                anyhow::ensure!(!queue_sizes.is_empty(), "queue_sizes must be non-empty");
                VhostUserDeviceTypeCli::Other {
                    device_id: args.device_id.unwrap(),
                    queue_sizes,
                }
            }
        };

        if args.tag.is_some() {
            anyhow::bail!("tag= is only valid for type=fs");
        }
        if args.queue_sizes.is_some() {
            anyhow::bail!("queue_sizes= is only valid for device_id=");
        }
        if args.num_queues.is_some() || args.queue_size.is_some() {
            anyhow::bail!(
                "num_queues= and queue_size= are not valid for device_id=; use queue_sizes="
            );
        }

        Ok(VhostUserCli {
            socket_path: args.socket_path,
            device_type,
            pcie_port: args.pcie_port,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;
    use test_with_tracing::test;

    #[test]
    fn worker_process_modes() {
        use crate::meshworker::WorkerMode;

        for rpc_args in [
            vec![],
            vec!["--rpc", "path=rpc.sock"],
            vec!["--ttrpc", "rpc.sock"],
            vec!["--grpc", "rpc.sock"],
        ] {
            for (flags, expected) in [
                (
                    vec![],
                    if rpc_args.is_empty() {
                        WorkerMode::MultiProcess
                    } else {
                        WorkerMode::SingleProcess
                    },
                ),
                (vec!["--single-process"], WorkerMode::SingleProcess),
                (vec!["--multi-process"], WorkerMode::MultiProcess),
            ] {
                let options = Options::try_parse_from(
                    ["openvmm"]
                        .into_iter()
                        .chain(rpc_args.iter().copied())
                        .chain(flags),
                )
                .unwrap();
                assert_eq!(options.worker_mode().unwrap(), expected);
            }
        }
        assert!(
            Options::try_parse_from(["openvmm", "--single-process", "--multi-process"]).is_err()
        );
        assert!(Options::try_parse_from(["openvmm", "--single-process", "--sandbox"]).is_err());
    }

    #[test]
    fn sandbox_opt_in() {
        use crate::meshworker::WorkerMode;

        for rpc_args in [
            vec![],
            vec!["--rpc", "path=rpc.sock"],
            vec!["--ttrpc", "rpc.sock"],
            vec!["--grpc", "rpc.sock"],
        ] {
            for multi_process in [false, true] {
                let options = Options::try_parse_from(
                    ["openvmm", "--sandbox"]
                        .into_iter()
                        .chain(rpc_args.iter().copied())
                        .chain(multi_process.then_some("--multi-process")),
                )
                .unwrap();
                let result = options.worker_mode();
                if !rpc_args.is_empty() && !multi_process {
                    assert!(
                        result
                            .unwrap_err()
                            .to_string()
                            .contains("requires --multi-process")
                    );
                } else if cfg!(target_os = "linux") {
                    assert_eq!(result.unwrap(), WorkerMode::Sandboxed);
                } else {
                    assert!(
                        result
                            .unwrap_err()
                            .to_string()
                            .contains("only supported on Linux")
                    );
                }
            }
        }
    }

    #[cfg(all(target_os = "linux", debug_assertions))]
    #[test]
    fn sandbox_rejects_tracing() {
        let options =
            Options::try_parse_from(["openvmm", "--sandbox", "--trace-dir", "traces"]).unwrap();
        assert!(
            options
                .validate_vm_options()
                .unwrap_err()
                .to_string()
                .contains("cannot be combined with worker tracing")
        );
    }

    #[test]
    fn test_trace_build_gating() {
        assert!(
            Options::try_parse_from(["openvmm"])
                .unwrap()
                .trace_dir
                .is_none()
        );
        let result = Options::try_parse_from(["openvmm", "--trace-dir", "traces"]);
        if cfg!(all(target_os = "linux", debug_assertions)) {
            assert_eq!(result.unwrap().trace_dir, Some(PathBuf::from("traces")));
        } else {
            assert_eq!(
                result.err().unwrap().kind(),
                clap::error::ErrorKind::UnknownArgument
            );
        }
    }

    #[test]
    fn vmgs_provision_conditions() {
        for (option, expected) in [
            ("", ProvisionCondition::OnEmpty),
            (",fmt-on-fail", ProvisionCondition::OnFailure),
            (",fmt", ProvisionCondition::Single),
        ] {
            let vmgs: VmgsCli = format!("mem:VMGS_DEFAULT{option}").parse().unwrap();
            assert!(matches!(
                (vmgs.provision, expected),
                (ProvisionCondition::OnEmpty, ProvisionCondition::OnEmpty)
                    | (ProvisionCondition::OnFailure, ProvisionCondition::OnFailure)
                    | (ProvisionCondition::Single, ProvisionCondition::Single)
            ));
        }
    }

    /// Controller arguments contain one PCIe port name and no device-specific options.
    #[test]
    fn test_parse_usb_controller() {
        let controller = UsbXhciCli::from_str("rc0rp0").unwrap();
        assert_eq!(controller.port_name, "rc0rp0");
        assert!(UsbXhciCli::from_str("").is_err());
        assert!(UsbXhciCli::from_str("rc0rp0,connector=1").is_err());
    }

    /// Bare mock kinds select the right variant and leave optional fields unset.
    #[test]
    fn test_parse_usb_mock_defaults() {
        for kind in [
            "mock-loopback",
            "mock-hid",
            "mock-storage",
            "mock-mutt",
            "mock-supermutt",
        ] {
            let UsbDeviceCli::Device { location, backend } = UsbDeviceCli::from_str(kind).unwrap()
            else {
                panic!("expected a device for {kind}");
            };
            assert_eq!(location.on, None);
            assert_eq!(location.connector, None);
            let identity = match (kind, backend) {
                ("mock-loopback", UsbBackend::Loopback(config)) => config.identity,
                ("mock-hid", UsbBackend::Hid(config)) => config.identity,
                ("mock-storage", UsbBackend::Storage(config)) => {
                    assert_eq!(config.block_count, None);
                    config.identity
                }
                ("mock-mutt", UsbBackend::Mutt(config)) => config.identity,
                ("mock-supermutt", UsbBackend::SuperMutt(_)) => continue,
                _ => panic!("wrong backend variant for {kind}"),
            };
            assert_eq!(identity, usb_config_resources::UsbIdentityConfig::default());
        }
    }

    /// Mock placement and identity overrides retain their parsed values for each kind.
    #[test]
    fn test_parse_usb_mock_overrides() {
        for kind in ["mock-loopback", "mock-hid", "mock-storage", "mock-mutt"] {
            let capacity = if kind == "mock-storage" {
                ",blocks=4096"
            } else {
                ""
            };
            let selection = format!(
                "{kind},on=usb0,connector=7,vid=0x1234,pid=65535,serial=SERIAL42{capacity}"
            );
            let UsbDeviceCli::Device { location, backend } =
                UsbDeviceCli::from_str(&selection).unwrap()
            else {
                panic!("expected a device for {kind}");
            };
            assert_eq!(location.on.as_deref(), Some("usb0"));
            assert_eq!(location.connector.map(UsbConnectorCli::number), Some(7));
            let identity = match (kind, backend) {
                ("mock-loopback", UsbBackend::Loopback(config)) => config.identity,
                ("mock-hid", UsbBackend::Hid(config)) => config.identity,
                ("mock-storage", UsbBackend::Storage(config)) => {
                    assert_eq!(config.block_count, Some(4096));
                    config.identity
                }
                ("mock-mutt", UsbBackend::Mutt(config)) => config.identity,
                _ => panic!("wrong backend variant for {kind}"),
            };
            assert_eq!(identity.vendor_id, Some(0x1234));
            assert_eq!(identity.product_id, Some(65535));
            assert_eq!(identity.serial_number.as_deref(), Some("SERIAL42"));
        }
    }

    /// Host-device IDs and optional placement remain distinct from discovery requests.
    #[test]
    fn test_parse_usb_host_selections() {
        for (selection, expected_pcie_port, expected_connector) in [
            (r"winusb,instance_id=USB\A&B C", None, None),
            (
                r"winusb,on=usb0,connector=3,instance_id=USB\A&B C",
                Some("usb0"),
                Some(3),
            ),
        ] {
            let UsbDeviceCli::Device {
                location,
                backend: UsbBackend::WinUsb(config),
            } = UsbDeviceCli::from_str(selection).unwrap()
            else {
                panic!("expected explicit WinUSB selection");
            };
            assert_eq!(location.on.as_deref(), expected_pcie_port);
            assert_eq!(
                location.connector.map(UsbConnectorCli::number),
                expected_connector
            );
            assert_eq!(config.instance_id, r"USB\A&B C");
        }
        for (selection, expected_pcie_port) in
            [("winusb-all", None), ("winusb-all,on=usb1", Some("usb1"))]
        {
            let UsbDeviceCli::WinUsbAll { on } = UsbDeviceCli::from_str(selection).unwrap() else {
                panic!("expected WinUSB discovery request");
            };
            assert_eq!(on.as_deref(), expected_pcie_port);
        }
    }

    /// Reject malformed values, repeated fields, and options belonging to another kind.
    #[test]
    fn test_parse_usb_invalid_options() {
        for selection in [
            "",
            "unknown",
            "usb0:hid",
            "mock-hid,connector=0",
            "mock-hid,connector=256",
            "mock-hid,vid=0x10000",
            "mock-hid,pid=bad",
            "mock-hid,on=usb0,on=usb1",
            "mock-hid,blocks=1",
            "mock-hid,serial=",
            "mock-storage,blocks=0",
            "mock-supermutt,vid=1",
            "winusb",
            "winusb,instance_id=",
            "winusb,instance_id=USB\0INSTANCE",
            "winusb,instance_id=USB,serial=x",
            "winusb-all,connector=1",
        ] {
            assert!(
                UsbDeviceCli::from_str(selection).is_err(),
                "accepted {selection:?}"
            );
        }
    }

    #[test]
    fn force_guest_memory_bounce_is_vm_wide_and_defaults_off() {
        assert!(
            !Options::try_parse_from(["openvmm"])
                .unwrap()
                .force_guest_memory_bounce
        );
        assert!(
            Options::try_parse_from(["openvmm", "--force-guest-memory-bounce"])
                .unwrap()
                .force_guest_memory_bounce
        );
    }

    /// `--version` reports the resolved build identity rather than clap's
    /// default, which would be the parser crate's own name and version.
    #[test]
    fn version_reports_build_info() {
        let short = version_output(["openvmm", "-V"]);
        assert_eq!(
            short,
            format!("openvmm {}\n", openvmm_build_info::get().version())
        );

        let long = version_output(["openvmm", "--version"]);
        assert_eq!(
            long,
            format!("openvmm {}\n", openvmm_build_info::get().long_version())
        );
    }

    fn version_output(args: [&str; 2]) -> String {
        let Err(error) = Options::try_parse_from(args) else {
            panic!("{args:?} unexpectedly parsed as runtime options");
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayVersion);
        error.to_string()
    }

    #[test]
    fn test_parse_rpc() {
        // explicit path, default transport
        let rpc = RpcCli::from_str("path=/tmp/openvmm.sock").unwrap();
        assert_eq!(rpc.path, Path::new("/tmp/openvmm.sock"));
        assert_eq!(rpc.transport, RpcTransportCli::Auto);

        // explicit transport
        for (s, transport) in [
            ("auto", RpcTransportCli::Auto),
            ("ttrpc", RpcTransportCli::Ttrpc),
            ("grpc", RpcTransportCli::Grpc),
        ] {
            let rpc = RpcCli::from_str(&format!("path=/tmp/s.sock,transport={s}")).unwrap();
            assert_eq!(rpc.path, Path::new("/tmp/s.sock"));
            assert_eq!(rpc.transport, transport);
        }

        // errors
        assert!(RpcCli::from_str("").is_err());
        assert!(RpcCli::from_str("transport=ttrpc").is_err());
        assert!(RpcCli::from_str("path=").is_err());
        assert!(RpcCli::from_str("path=/tmp/s.sock,transport=bogus").is_err());
        assert!(RpcCli::from_str("path=/tmp/s.sock,bogus=1").is_err());
        assert!(RpcCli::from_str("path=/a,path=/b").is_err());
    }

    #[test]
    fn test_parse_file_opts() {
        // file: prefix with create
        let disk = DiskCliKind::from_str("file:test.vhd;create=1G").unwrap();
        assert!(matches!(
            &disk,
            DiskCliKind::File { path, create_with_len: Some(len), direct: false }
                if path == Path::new("test.vhd") && *len == 1024 * 1024 * 1024
        ));

        // bare path with create (no file: prefix)
        let disk = DiskCliKind::from_str("test.vhd;create=1G").unwrap();
        assert!(matches!(
            &disk,
            DiskCliKind::File { path, create_with_len: Some(len), direct: false }
                if path == Path::new("test.vhd") && *len == 1024 * 1024 * 1024
        ));

        // direct flag
        let disk = DiskCliKind::from_str("file:/dev/sdb;direct").unwrap();
        assert!(matches!(
            &disk,
            DiskCliKind::File { path, create_with_len: None, direct: true }
                if path == Path::new("/dev/sdb")
        ));

        // direct + create in either order
        let disk = DiskCliKind::from_str("file:disk.img;direct;create=1G").unwrap();
        assert!(matches!(
            &disk,
            DiskCliKind::File { path, create_with_len: Some(len), direct: true }
                if path == Path::new("disk.img") && *len == 1024 * 1024 * 1024
        ));

        let disk = DiskCliKind::from_str("file:disk.img;create=1G;direct").unwrap();
        assert!(matches!(
            &disk,
            DiskCliKind::File { path, create_with_len: Some(len), direct: true }
                if path == Path::new("disk.img") && *len == 1024 * 1024 * 1024
        ));

        // plain path, no options
        let disk = DiskCliKind::from_str("file:disk.img").unwrap();
        assert!(matches!(
            &disk,
            DiskCliKind::File { path, create_with_len: None, direct: false }
                if path == Path::new("disk.img")
        ));

        // invalid option rejected
        assert!(DiskCliKind::from_str("file:disk.img;bogus").is_err());

        // direct rejected for sql disks
        assert!(DiskCliKind::from_str("sql:db.sqlite;direct").is_err());
    }

    #[test]
    fn test_parse_memory_disk() {
        let s = "mem:1G";
        let disk = DiskCliKind::from_str(s).unwrap();
        match disk {
            DiskCliKind::Memory(size) => {
                assert_eq!(size, 1024 * 1024 * 1024); // 1G
            }
            _ => panic!("Expected Memory variant"),
        }
    }

    #[test]
    fn test_parse_pcie_disk() {
        assert_eq!(
            DiskCli::from_str("mem:1G,pcie_port=p0").unwrap().pcie_port,
            Some("p0".to_string())
        );
        assert_eq!(
            DiskCli::from_str("file:path.vhdx,pcie_port=p0")
                .unwrap()
                .pcie_port,
            Some("p0".to_string())
        );
        assert_eq!(
            DiskCli::from_str("memdiff:file:path.vhdx,pcie_port=p0")
                .unwrap()
                .pcie_port,
            Some("p0".to_string())
        );

        // Missing port name
        assert!(DiskCli::from_str("file:disk.vhd,pcie_port=").is_err());

        // Incompatible with various other disk fields
        assert!(DiskCli::from_str("file:disk.vhd,pcie_port=p0,vtl2").is_err());
        assert!(DiskCli::from_str("file:disk.vhd,pcie_port=p0,uh").is_err());
        assert!(DiskCli::from_str("file:disk.vhd,pcie_port=p0,uh-nvme").is_err());
    }

    #[test]
    fn test_parse_virtio_blk_queue_count() {
        assert_eq!(DiskCli::from_str("mem:1G").unwrap().num_queues, None);
        for count in [1, 2, 4, 256] {
            let disk = format!("mem:1G,ro,pcie_port=p0,num_queues={count}");
            assert_eq!(DiskCli::from_str(&disk).unwrap().num_queues, Some(count));
        }
        for count in ["0", "257", "65536", "-1", "", "many"] {
            let disk = format!("mem:1G,num_queues={count}");
            assert!(DiskCli::from_str(&disk).is_err(), "{disk}");
        }
    }

    #[test]
    fn test_virtio_blk_per_disk_queue_options() {
        let opt = Options::try_parse_from([
            "openvmm",
            "--virtio-blk-queues",
            "8",
            "--virtio-blk",
            "mem:1G,num_queues=4",
            "--virtio-blk",
            "mem:1G,num_queues=1",
            "--virtio-blk",
            "mem:1G",
        ])
        .unwrap();
        assert_eq!(opt.virtio_blk_queues, 8);
        assert_eq!(
            opt.virtio_blk
                .iter()
                .map(|disk| disk.num_queues)
                .collect::<Vec<_>>(),
            [Some(4), Some(1), None]
        );
    }

    #[test]
    fn test_parse_memory_diff_disk() {
        let s = "memdiff:file:base.img";
        let disk = DiskCliKind::from_str(s).unwrap();
        match disk {
            DiskCliKind::MemoryDiff(inner) => match *inner {
                DiskCliKind::File {
                    path,
                    create_with_len,
                    ..
                } => {
                    assert_eq!(path, PathBuf::from("base.img"));
                    assert_eq!(create_with_len, None);
                }
                _ => panic!("Expected File variant inside MemoryDiff"),
            },
            _ => panic!("Expected MemoryDiff variant"),
        }
    }

    #[test]
    fn test_parse_sqlite_disk() {
        let s = "sql:db.sqlite;create=2G";
        let disk = DiskCliKind::from_str(s).unwrap();
        match disk {
            DiskCliKind::Sqlite {
                path,
                create_with_len,
            } => {
                assert_eq!(path, PathBuf::from("db.sqlite"));
                assert_eq!(create_with_len, Some(2 * 1024 * 1024 * 1024));
            }
            _ => panic!("Expected Sqlite variant"),
        }

        // Test without create option
        let s = "sql:db.sqlite";
        let disk = DiskCliKind::from_str(s).unwrap();
        match disk {
            DiskCliKind::Sqlite {
                path,
                create_with_len,
            } => {
                assert_eq!(path, PathBuf::from("db.sqlite"));
                assert_eq!(create_with_len, None);
            }
            _ => panic!("Expected Sqlite variant"),
        }
    }

    #[test]
    fn test_parse_sqlite_diff_disk() {
        // Test with create option
        let s = "sqldiff:diff.sqlite;create:file:base.img";
        let disk = DiskCliKind::from_str(s).unwrap();
        match disk {
            DiskCliKind::SqliteDiff { path, create, disk } => {
                assert_eq!(path, PathBuf::from("diff.sqlite"));
                assert!(create);
                match *disk {
                    DiskCliKind::File {
                        path,
                        create_with_len,
                        ..
                    } => {
                        assert_eq!(path, PathBuf::from("base.img"));
                        assert_eq!(create_with_len, None);
                    }
                    _ => panic!("Expected File variant inside SqliteDiff"),
                }
            }
            _ => panic!("Expected SqliteDiff variant"),
        }

        // Test without create option
        let s = "sqldiff:diff.sqlite:file:base.img";
        let disk = DiskCliKind::from_str(s).unwrap();
        match disk {
            DiskCliKind::SqliteDiff { path, create, disk } => {
                assert_eq!(path, PathBuf::from("diff.sqlite"));
                assert!(!create);
                match *disk {
                    DiskCliKind::File {
                        path,
                        create_with_len,
                        ..
                    } => {
                        assert_eq!(path, PathBuf::from("base.img"));
                        assert_eq!(create_with_len, None);
                    }
                    _ => panic!("Expected File variant inside SqliteDiff"),
                }
            }
            _ => panic!("Expected SqliteDiff variant"),
        }
    }

    #[test]
    fn test_parse_autocache_sqlite_disk() {
        // Test with cache path provided
        let disk =
            DiskCliKind::parse_autocache(":file:disk.vhd", Ok("/tmp/cache".to_string())).unwrap();
        assert!(matches!(
            disk,
            DiskCliKind::AutoCacheSqlite {
                cache_path,
                key,
                disk: _disk,
            } if cache_path == "/tmp/cache" && key.is_none()
        ));

        // Test with key
        let disk =
            DiskCliKind::parse_autocache("mykey:file:disk.vhd", Ok("/tmp/cache".to_string()))
                .unwrap();
        assert!(matches!(
            disk,
            DiskCliKind::AutoCacheSqlite {
                cache_path,
                key: Some(key),
                disk: _disk,
            } if cache_path == "/tmp/cache" && key == "mykey"
        ));

        // Test without cache path
        assert!(
            DiskCliKind::parse_autocache(":file:disk.vhd", Err(std::env::VarError::NotPresent),)
                .is_err()
        );
    }

    #[test]
    fn test_parse_disk_errors() {
        assert!(DiskCliKind::from_str("invalid:").is_err());
        assert!(DiskCliKind::from_str("memory:extra").is_err());

        // Test sqlite: without environment variable
        assert!(DiskCliKind::from_str("sqlite:").is_err());
    }

    #[test]
    fn test_parse_errors() {
        // Invalid memory size
        assert!(DiskCliKind::from_str("mem:invalid").is_err());

        // Invalid syntax for SQLiteDiff
        assert!(DiskCliKind::from_str("sqldiff:path").is_err());

        // Missing OPENVMM_AUTO_CACHE_PATH for AutoCacheSqlite
        assert!(
            DiskCliKind::parse_autocache("key:file:disk.vhd", Err(std::env::VarError::NotPresent),)
                .is_err()
        );

        // Invalid blob kind
        assert!(DiskCliKind::from_str("blob:invalid:url").is_err());

        // Invalid cipher
        assert!(DiskCliKind::from_str("crypt:invalid:key.bin:file:disk.vhd").is_err());

        // Invalid format for crypt (missing parts)
        assert!(DiskCliKind::from_str("crypt:xts-aes-256:key.bin").is_err());

        // Invalid disk kind
        assert!(DiskCliKind::from_str("invalid:path").is_err());

        // Missing create size
        assert!(DiskCliKind::from_str("file:disk.vhd;create=").is_err());
    }

    #[test]
    fn test_fs_args_from_str() {
        let args = FsArgs::from_str("tag1,/path/to/fs").unwrap();
        assert_eq!(args.tag, "tag1");
        assert_eq!(args.path, "/path/to/fs");

        // Test error cases
        assert!(FsArgs::from_str("tag1").is_err());
        assert!(FsArgs::from_str("tag1,/path,extra").is_err());
    }

    #[test]
    fn test_fs_args_with_options_from_str() {
        let args = FsArgsWithOptions::from_str("tag1,/path/to/fs,opt1,opt2").unwrap();
        assert_eq!(args.tag, "tag1");
        assert_eq!(args.path, "/path/to/fs");
        assert_eq!(args.options, "opt1;opt2");

        // Test without options
        let args = FsArgsWithOptions::from_str("tag1,/path/to/fs").unwrap();
        assert_eq!(args.tag, "tag1");
        assert_eq!(args.path, "/path/to/fs");
        assert_eq!(args.options, "");
        assert_eq!(args.num_queues, None);

        // num_queues is taken out of the file system options.
        let args =
            FsArgsWithOptions::from_str("tag1,/path/to/fs,uid=1000,num_queues=4,ro").unwrap();
        assert_eq!(args.options, "uid=1000;ro");
        assert_eq!(args.num_queues, Some(4));

        // Test error case
        assert!(FsArgsWithOptions::from_str("tag1").is_err());
        assert!(FsArgsWithOptions::from_str("tag1,/path,num_queues=x").is_err());
        assert!(FsArgsWithOptions::from_str("tag1,/path,num_queues=1,num_queues=2").is_err());
    }

    #[test]
    fn test_serial_config_from_str() {
        assert_eq!(
            SerialConfigCli::from_str("none").unwrap(),
            SerialConfigCli::None
        );
        assert_eq!(
            SerialConfigCli::from_str("null").unwrap(),
            SerialConfigCli::Null
        );
        assert_eq!(
            SerialConfigCli::from_str("console").unwrap(),
            SerialConfigCli::Console
        );
        assert_eq!(
            SerialConfigCli::from_str("stderr").unwrap(),
            SerialConfigCli::Stderr
        );

        // Test file config
        let file_config = SerialConfigCli::from_str("file=/path/to/file").unwrap();
        if let SerialConfigCli::File(path) = file_config {
            assert_eq!(path.to_str().unwrap(), "/path/to/file");
        } else {
            panic!("Expected File variant");
        }

        // Test term config with name, but no specific path
        match SerialConfigCli::from_str("term,name=MyTerm").unwrap() {
            SerialConfigCli::NewConsole(None, Some(name)) => {
                assert_eq!(name, "MyTerm");
            }
            _ => panic!("Expected NewConsole variant with name"),
        }

        // Test term config without name, but no specific path
        match SerialConfigCli::from_str("term").unwrap() {
            SerialConfigCli::NewConsole(None, None) => (),
            _ => panic!("Expected NewConsole variant without name"),
        }

        // Test term config with name
        match SerialConfigCli::from_str("term=/dev/pts/0,name=MyTerm").unwrap() {
            SerialConfigCli::NewConsole(Some(path), Some(name)) => {
                assert_eq!(path.to_str().unwrap(), "/dev/pts/0");
                assert_eq!(name, "MyTerm");
            }
            _ => panic!("Expected NewConsole variant with name"),
        }

        // Test term config without name
        match SerialConfigCli::from_str("term=/dev/pts/0").unwrap() {
            SerialConfigCli::NewConsole(Some(path), None) => {
                assert_eq!(path.to_str().unwrap(), "/dev/pts/0");
            }
            _ => panic!("Expected NewConsole variant without name"),
        }

        // Test TCP config
        match SerialConfigCli::from_str("listen=tcp:127.0.0.1:1234").unwrap() {
            SerialConfigCli::Tcp(addr) => {
                assert_eq!(addr.to_string(), "127.0.0.1:1234");
            }
            _ => panic!("Expected Tcp variant"),
        }

        // Test pipe config
        match SerialConfigCli::from_str("listen=/path/to/pipe").unwrap() {
            SerialConfigCli::Pipe(path) => {
                assert_eq!(path.to_str().unwrap(), "/path/to/pipe");
            }
            _ => panic!("Expected Pipe variant"),
        }

        // Test error cases
        assert!(SerialConfigCli::from_str("").is_err());
        assert!(SerialConfigCli::from_str("unknown").is_err());
        assert!(SerialConfigCli::from_str("file").is_err());
        assert!(SerialConfigCli::from_str("listen").is_err());
        assert!(SerialConfigCli::from_str("listen=tcp:").is_err());
        assert!(SerialConfigCli::from_str("listen=tcp:invalid").is_err());
    }

    #[test]
    fn test_endpoint_config_from_str() {
        // Test none
        assert!(matches!(
            EndpointConfigCli::from_str("none").unwrap(),
            EndpointConfigCli::None
        ));

        // Test consomme without cidr
        match EndpointConfigCli::from_str("consomme").unwrap() {
            EndpointConfigCli::Consomme {
                cidr: None,
                host_fwd,
            } => assert!(host_fwd.is_empty()),
            _ => panic!("Expected Consomme variant without cidr"),
        }

        // Test consomme with cidr
        match EndpointConfigCli::from_str("consomme:192.168.0.0/24").unwrap() {
            EndpointConfigCli::Consomme {
                cidr: Some(cidr),
                host_fwd,
            } => {
                assert_eq!(cidr, "192.168.0.0/24");
                assert!(host_fwd.is_empty());
            }
            _ => panic!("Expected Consomme variant with cidr"),
        }

        // Test consomme with hostfwd
        match EndpointConfigCli::from_str("consomme:hostfwd=udp:127.0.0.1:5000-:5000").unwrap() {
            EndpointConfigCli::Consomme { cidr, host_fwd } => {
                assert!(cidr.is_none());
                assert_eq!(host_fwd.len(), 1);
                assert_eq!(host_fwd[0].protocol, HostPortProtocolCli::Udp);
                assert_eq!(
                    host_fwd[0].host_address,
                    Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)))
                );
                assert_eq!(host_fwd[0].host_port, 5000);
                assert_eq!(host_fwd[0].guest_port, 5000);
            }
            _ => panic!("Expected Consomme variant with hostfwd"),
        }

        // Test consomme with cidr and hostfwd
        match EndpointConfigCli::from_str("consomme:10.0.0.0/24,hostfwd=tcp::2222-:22").unwrap() {
            EndpointConfigCli::Consomme { cidr, host_fwd } => {
                assert_eq!(cidr.as_deref(), Some("10.0.0.0/24"));
                assert_eq!(host_fwd.len(), 1);
                assert_eq!(host_fwd[0].protocol, HostPortProtocolCli::Tcp);
                assert_eq!(host_fwd[0].host_port, 2222);
                assert_eq!(host_fwd[0].guest_port, 22);
            }
            _ => panic!("Expected Consomme variant with cidr and hostfwd"),
        }

        // Test consomme with multiple hostfwd
        match EndpointConfigCli::from_str("consomme:hostfwd=tcp::2222-:22,hostfwd=tcp::3389-:3389")
            .unwrap()
        {
            EndpointConfigCli::Consomme { cidr, host_fwd } => {
                assert!(cidr.is_none());
                assert_eq!(host_fwd.len(), 2);
                assert_eq!(host_fwd[0].host_port, 2222);
                assert_eq!(host_fwd[0].guest_port, 22);
                assert_eq!(host_fwd[1].host_port, 3389);
                assert_eq!(host_fwd[1].guest_port, 3389);
            }
            _ => panic!("Expected Consomme variant with multiple hostfwd"),
        }

        // Test consomme with different host and guest ports
        match EndpointConfigCli::from_str("consomme:hostfwd=tcp:127.0.0.1:8080-:80").unwrap() {
            EndpointConfigCli::Consomme { cidr, host_fwd } => {
                assert!(cidr.is_none());
                assert_eq!(host_fwd.len(), 1);
                assert_eq!(host_fwd[0].protocol, HostPortProtocolCli::Tcp);
                assert_eq!(
                    host_fwd[0].host_address,
                    Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)))
                );
                assert_eq!(host_fwd[0].host_port, 8080);
                assert_eq!(host_fwd[0].guest_port, 80);
            }
            _ => panic!("Expected Consomme variant with host/guest port mapping"),
        }

        // Test consomme with guest address (accepted but ignored by backend)
        match EndpointConfigCli::from_str("consomme:hostfwd=tcp::8080-10.0.0.2:80").unwrap() {
            EndpointConfigCli::Consomme { cidr, host_fwd } => {
                assert!(cidr.is_none());
                assert_eq!(host_fwd[0].host_port, 8080);
                assert_eq!(host_fwd[0].guest_port, 80);
            }
            _ => panic!("Expected Consomme variant with guest address"),
        }

        // Test consomme with IPv6 host address (bracketed)
        match EndpointConfigCli::from_str("consomme:hostfwd=tcp:[::1]:8080-:80").unwrap() {
            EndpointConfigCli::Consomme { cidr, host_fwd } => {
                assert!(cidr.is_none());
                assert_eq!(host_fwd.len(), 1);
                assert_eq!(host_fwd[0].protocol, HostPortProtocolCli::Tcp);
                assert_eq!(
                    host_fwd[0].host_address,
                    Some(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
                );
                assert_eq!(host_fwd[0].host_port, 8080);
                assert_eq!(host_fwd[0].guest_port, 80);
            }
            _ => panic!("Expected Consomme variant with IPv6 hostfwd"),
        }

        // Test consomme with IPv6 guest address (bracketed)
        match EndpointConfigCli::from_str("consomme:hostfwd=tcp::8080-[::1]:80").unwrap() {
            EndpointConfigCli::Consomme { cidr, host_fwd } => {
                assert!(cidr.is_none());
                assert_eq!(host_fwd[0].host_port, 8080);
                assert_eq!(host_fwd[0].guest_port, 80);
            }
            _ => panic!("Expected Consomme variant with IPv6 guest address"),
        }

        // Test dio without id
        match EndpointConfigCli::from_str("dio").unwrap() {
            EndpointConfigCli::Dio { id: None } => (),
            _ => panic!("Expected Dio variant without id"),
        }

        // Test dio with id
        match EndpointConfigCli::from_str("dio:test_id").unwrap() {
            EndpointConfigCli::Dio { id: Some(id) } => {
                assert_eq!(id, "test_id");
            }
            _ => panic!("Expected Dio variant with id"),
        }

        // Test tap
        match EndpointConfigCli::from_str("tap:tap0").unwrap() {
            EndpointConfigCli::Tap { name } => {
                assert_eq!(name, "tap0");
            }
            _ => panic!("Expected Tap variant"),
        }

        // Test error case
        assert!(EndpointConfigCli::from_str("invalid").is_err());
    }

    #[test]
    fn test_nic_config_from_str() {
        use openvmm_defs::config::DeviceVtl;

        // Test basic endpoint
        let config = NicConfigCli::from_str("none").unwrap();
        assert_eq!(config.vtl, DeviceVtl::Vtl0);
        assert!(config.mac_address.is_none());
        assert!(config.max_queues.is_none());
        assert!(!config.enable_rx_gso);
        assert!(!config.underhill);
        assert!(config.pcie_port.is_none());
        assert!(matches!(config.endpoint, EndpointConfigCli::None));

        let config = NicConfigCli::from_str("rx_gso:tap:tap0").unwrap();
        assert!(config.enable_rx_gso);
        assert!(matches!(
            config.endpoint,
            EndpointConfigCli::Tap { ref name } if name == "tap0"
        ));

        // Test with vtl2
        let config = NicConfigCli::from_str("vtl2:none").unwrap();
        assert_eq!(config.vtl, DeviceVtl::Vtl2);
        assert!(config.pcie_port.is_none());
        assert!(matches!(config.endpoint, EndpointConfigCli::None));

        // Test with queues
        let config = NicConfigCli::from_str("queues=4:none").unwrap();
        assert_eq!(config.max_queues, Some(4));
        assert!(config.pcie_port.is_none());
        assert!(matches!(config.endpoint, EndpointConfigCli::None));

        // Test with explicit MAC address
        let config = NicConfigCli::from_str("mac=00-15-5d-12-12-13:none").unwrap();
        assert_eq!(
            config.mac_address,
            Some(MacAddress::new([0x00, 0x15, 0x5d, 0x12, 0x12, 0x13]))
        );
        assert!(matches!(config.endpoint, EndpointConfigCli::None));

        // Test with underhill
        let config = NicConfigCli::from_str("uh:none").unwrap();
        assert!(config.underhill);
        assert!(config.pcie_port.is_none());
        assert!(matches!(config.endpoint, EndpointConfigCli::None));

        // Test with pcie_port
        let config = NicConfigCli::from_str("pcie_port=rp0:none").unwrap();
        assert_eq!(config.pcie_port.unwrap(), "rp0".to_string());
        assert!(matches!(config.endpoint, EndpointConfigCli::None));

        // Test error cases
        assert!(NicConfigCli::from_str("queues=invalid:none").is_err());
        assert!(NicConfigCli::from_str("mac=invalid:none").is_err());
        assert!(NicConfigCli::from_str("uh:vtl2:none").is_err()); // uh incompatible with vtl2
        assert!(NicConfigCli::from_str("pcie_port=rp0:vtl2:none").is_err());
        assert!(NicConfigCli::from_str("uh:pcie_port=rp0:none").is_err());
        assert!(NicConfigCli::from_str("pcie_port=:none").is_err());
        assert!(NicConfigCli::from_str("pcie_port:none").is_err());
    }

    #[test]
    fn test_parse_pcie_port_prefix() {
        // Successful prefix parsing
        let (port, rest) = parse_pcie_port_prefix("pcie_port=rp0:tag,path");
        assert_eq!(port.unwrap(), "rp0");
        assert_eq!(rest, "tag,path");

        // No prefix
        let (port, rest) = parse_pcie_port_prefix("tag,path");
        assert!(port.is_none());
        assert_eq!(rest, "tag,path");

        // Empty port name — not parsed as a prefix
        let (port, rest) = parse_pcie_port_prefix("pcie_port=:tag,path");
        assert!(port.is_none());
        assert_eq!(rest, "pcie_port=:tag,path");

        // Missing colon — not parsed as a prefix
        let (port, rest) = parse_pcie_port_prefix("pcie_port=rp0");
        assert!(port.is_none());
        assert_eq!(rest, "pcie_port=rp0");
    }

    #[test]
    fn test_cxl_test_device_cli_parse_valid() {
        let cfg = CxlTestDeviceCli::from_str("mem:1G,pcie_port=rp0").unwrap();
        assert_eq!(cfg.hdm_size, 1024 * 1024 * 1024);
        assert_eq!(cfg.pcie_port, "rp0");
    }

    #[test]
    fn test_cxl_test_device_cli_parse_invalid() {
        assert!(CxlTestDeviceCli::from_str("file:disk.img,pcie_port=rp0").is_err());
        assert!(CxlTestDeviceCli::from_str("mem:1G").is_err());
        assert!(CxlTestDeviceCli::from_str("mem:1G,pcie_port=").is_err());
    }

    #[test]
    fn test_fs_args_pcie_port() {
        // Without pcie_port
        let args = FsArgs::from_str("myfs,/path").unwrap();
        assert_eq!(args.tag, "myfs");
        assert_eq!(args.path, "/path");
        assert!(args.pcie_port.is_none());

        // With pcie_port
        let args = FsArgs::from_str("pcie_port=rp0:myfs,/path").unwrap();
        assert_eq!(args.pcie_port.unwrap(), "rp0");
        assert_eq!(args.tag, "myfs");
        assert_eq!(args.path, "/path");

        // Error: wrong number of fields
        assert!(FsArgs::from_str("myfs").is_err());
        assert!(FsArgs::from_str("pcie_port=rp0:myfs").is_err());
    }

    #[test]
    fn test_fs_args_with_options_pcie_port() {
        // Without pcie_port
        let args = FsArgsWithOptions::from_str("myfs,/path,uid=1000").unwrap();
        assert_eq!(args.tag, "myfs");
        assert_eq!(args.path, "/path");
        assert_eq!(args.options, "uid=1000");
        assert!(args.pcie_port.is_none());

        // With pcie_port
        let args = FsArgsWithOptions::from_str("pcie_port=rp0:myfs,/path,uid=1000").unwrap();
        assert_eq!(args.pcie_port.unwrap(), "rp0");
        assert_eq!(args.tag, "myfs");
        assert_eq!(args.path, "/path");
        assert_eq!(args.options, "uid=1000");

        // Error: missing path
        assert!(FsArgsWithOptions::from_str("myfs").is_err());
    }

    #[test]
    fn test_virtio_pmem_args_pcie_port() {
        // Without pcie_port
        let args = VirtioPmemArgs::from_str("/path/to/file").unwrap();
        assert_eq!(args.path, "/path/to/file");
        assert!(args.pcie_port.is_none());

        // With pcie_port
        let args = VirtioPmemArgs::from_str("pcie_port=rp0:/path/to/file").unwrap();
        assert_eq!(args.pcie_port.unwrap(), "rp0");
        assert_eq!(args.path, "/path/to/file");

        // Error: empty path
        assert!(VirtioPmemArgs::from_str("").is_err());
        assert!(VirtioPmemArgs::from_str("pcie_port=rp0:").is_err());
    }

    #[test]
    fn test_smt_config_from_str() {
        assert_eq!(SmtConfigCli::from_str("auto").unwrap(), SmtConfigCli::Auto);
        assert_eq!(
            SmtConfigCli::from_str("force").unwrap(),
            SmtConfigCli::Force
        );
        assert_eq!(SmtConfigCli::from_str("off").unwrap(), SmtConfigCli::Off);

        // Test error cases
        assert!(SmtConfigCli::from_str("invalid").is_err());
        assert!(SmtConfigCli::from_str("").is_err());
    }

    #[test]
    fn test_pcat_boot_order_from_str() {
        // Test single device
        let order = PcatBootOrderCli::from_str("optical").unwrap();
        assert_eq!(order.0[0], PcatBootDevice::Optical);

        // Test multiple devices
        let order = PcatBootOrderCli::from_str("hdd,net").unwrap();
        assert_eq!(order.0[0], PcatBootDevice::HardDrive);
        assert_eq!(order.0[1], PcatBootDevice::Network);

        // Test error cases
        assert!(PcatBootOrderCli::from_str("invalid").is_err());
        assert!(PcatBootOrderCli::from_str("optical,optical").is_err()); // duplicate device
    }

    #[test]
    fn test_floppy_disk_from_str() {
        // Test basic disk
        let disk = FloppyDiskCli::from_str("file:/path/to/floppy.img").unwrap();
        assert!(!disk.read_only);
        match disk.kind {
            DiskCliKind::File {
                path,
                create_with_len,
                ..
            } => {
                assert_eq!(path.to_str().unwrap(), "/path/to/floppy.img");
                assert_eq!(create_with_len, None);
            }
            _ => panic!("Expected File variant"),
        }

        // Test with read-only flag
        let disk = FloppyDiskCli::from_str("file:/path/to/floppy.img,ro").unwrap();
        assert!(disk.read_only);

        // Test error cases
        assert!(FloppyDiskCli::from_str("").is_err());
        assert!(FloppyDiskCli::from_str("file:/path/to/floppy.img,invalid").is_err());
    }

    #[test]
    fn test_pcie_root_complex_from_str() {
        const ONE_MB: u64 = 1024 * 1024;
        const ONE_GB: u64 = 1024 * ONE_MB;

        const DEFAULT_LOW_MMIO: u32 = (64 * ONE_MB) as u32;
        const DEFAULT_HIGH_MMIO: u64 = ONE_GB;
        const DEFAULT_HDM: u64 = ONE_GB;
        const DEFAULT_HDM_WINDOW_RESTRICTIONS: CfmwsWindowRestrictions =
            CfmwsWindowRestrictions::DEVICE_COHERENT;

        assert_eq!(
            PcieRootComplexCli::from_str("rc0").unwrap(),
            PcieRootComplexCli {
                name: "rc0".to_string(),
                segment: 0,
                start_bus: 0,
                end_bus: 255,
                low_mmio: DEFAULT_LOW_MMIO,
                high_mmio: DEFAULT_HIGH_MMIO,
                hdm: DEFAULT_HDM,
                hdm_window_restrictions: DEFAULT_HDM_WINDOW_RESTRICTIONS,
                vnode: None,
                low_mmio_base: None,
                high_mmio_base: None,
                preserve_bars: false,
            }
        );

        assert_eq!(
            PcieRootComplexCli::from_str("rc1,segment=1").unwrap(),
            PcieRootComplexCli {
                name: "rc1".to_string(),
                segment: 1,
                start_bus: 0,
                end_bus: 255,
                low_mmio: DEFAULT_LOW_MMIO,
                high_mmio: DEFAULT_HIGH_MMIO,
                hdm: DEFAULT_HDM,
                hdm_window_restrictions: DEFAULT_HDM_WINDOW_RESTRICTIONS,
                vnode: None,
                low_mmio_base: None,
                high_mmio_base: None,
                preserve_bars: false,
            }
        );

        assert_eq!(
            PcieRootComplexCli::from_str("rc2,start_bus=32").unwrap(),
            PcieRootComplexCli {
                name: "rc2".to_string(),
                segment: 0,
                start_bus: 32,
                end_bus: 255,
                low_mmio: DEFAULT_LOW_MMIO,
                high_mmio: DEFAULT_HIGH_MMIO,
                hdm: DEFAULT_HDM,
                hdm_window_restrictions: DEFAULT_HDM_WINDOW_RESTRICTIONS,
                vnode: None,
                low_mmio_base: None,
                high_mmio_base: None,
                preserve_bars: false,
            }
        );

        assert_eq!(
            PcieRootComplexCli::from_str("rc3,end_bus=31").unwrap(),
            PcieRootComplexCli {
                name: "rc3".to_string(),
                segment: 0,
                start_bus: 0,
                end_bus: 31,
                low_mmio: DEFAULT_LOW_MMIO,
                high_mmio: DEFAULT_HIGH_MMIO,
                hdm: DEFAULT_HDM,
                hdm_window_restrictions: DEFAULT_HDM_WINDOW_RESTRICTIONS,
                vnode: None,
                low_mmio_base: None,
                high_mmio_base: None,
                preserve_bars: false,
            }
        );

        assert_eq!(
            PcieRootComplexCli::from_str("rc4,start_bus=32,end_bus=127,high_mmio=2G").unwrap(),
            PcieRootComplexCli {
                name: "rc4".to_string(),
                segment: 0,
                start_bus: 32,
                end_bus: 127,
                low_mmio: DEFAULT_LOW_MMIO,
                high_mmio: 2 * ONE_GB,
                hdm: DEFAULT_HDM,
                hdm_window_restrictions: DEFAULT_HDM_WINDOW_RESTRICTIONS,
                vnode: None,
                low_mmio_base: None,
                high_mmio_base: None,
                preserve_bars: false,
            }
        );

        assert_eq!(
            PcieRootComplexCli::from_str("rc5,segment=2,start_bus=32,end_bus=127").unwrap(),
            PcieRootComplexCli {
                name: "rc5".to_string(),
                segment: 2,
                start_bus: 32,
                end_bus: 127,
                low_mmio: DEFAULT_LOW_MMIO,
                high_mmio: DEFAULT_HIGH_MMIO,
                hdm: DEFAULT_HDM,
                hdm_window_restrictions: DEFAULT_HDM_WINDOW_RESTRICTIONS,
                vnode: None,
                low_mmio_base: None,
                high_mmio_base: None,
                preserve_bars: false,
            }
        );

        assert_eq!(
            PcieRootComplexCli::from_str("rc6,low_mmio=1M,high_mmio=64G").unwrap(),
            PcieRootComplexCli {
                name: "rc6".to_string(),
                segment: 0,
                start_bus: 0,
                end_bus: 255,
                low_mmio: ONE_MB as u32,
                high_mmio: 64 * ONE_GB,
                hdm: DEFAULT_HDM,
                hdm_window_restrictions: DEFAULT_HDM_WINDOW_RESTRICTIONS,
                vnode: None,
                low_mmio_base: None,
                high_mmio_base: None,
                preserve_bars: false,
            }
        );

        assert_eq!(
            PcieRootComplexCli::from_str("rc7,hdm=2G").unwrap(),
            PcieRootComplexCli {
                name: "rc7".to_string(),
                segment: 0,
                start_bus: 0,
                end_bus: 255,
                low_mmio: DEFAULT_LOW_MMIO,
                high_mmio: DEFAULT_HIGH_MMIO,
                hdm: 2 * ONE_GB,
                hdm_window_restrictions: DEFAULT_HDM_WINDOW_RESTRICTIONS,
                vnode: None,
                low_mmio_base: None,
                high_mmio_base: None,
                preserve_bars: false,
            }
        );

        assert_eq!(
            PcieRootComplexCli::from_str("rc8,hdm_window_restrictions=0x21").unwrap(),
            PcieRootComplexCli {
                name: "rc8".to_string(),
                segment: 0,
                start_bus: 0,
                end_bus: 255,
                low_mmio: DEFAULT_LOW_MMIO,
                high_mmio: DEFAULT_HIGH_MMIO,
                hdm: DEFAULT_HDM,
                hdm_window_restrictions: CfmwsWindowRestrictions::try_from_bits(0x21).unwrap(),
                vnode: None,
                low_mmio_base: None,
                high_mmio_base: None,
                preserve_bars: false,
            }
        );

        // Error cases
        assert!(PcieRootComplexCli::from_str("").is_err());
        assert!(PcieRootComplexCli::from_str("poorly,").is_err());
        assert!(PcieRootComplexCli::from_str("configured,complex").is_err());
        assert!(PcieRootComplexCli::from_str("fails,start_bus=foo").is_err());
        assert!(PcieRootComplexCli::from_str("fails,start_bus=32,end_bus=31").is_err());
        assert!(PcieRootComplexCli::from_str("rc,start_bus=256").is_err());
        assert!(PcieRootComplexCli::from_str("rc,end_bus=256").is_err());
        assert!(PcieRootComplexCli::from_str("rc,low_mmio=5G").is_err());
        assert!(PcieRootComplexCli::from_str("rc,low_mmio=aG").is_err());
        assert!(PcieRootComplexCli::from_str("rc,high_mmio=bad").is_err());
        assert!(PcieRootComplexCli::from_str("rc,high_mmio").is_err());
        assert!(PcieRootComplexCli::from_str("rc,hdm=bad").is_err());
        assert!(PcieRootComplexCli::from_str("rc,hdm").is_err());
        assert!(PcieRootComplexCli::from_str("rc,hdm_window_restrictions=bad").is_err());
        assert!(PcieRootComplexCli::from_str("rc,hdm_window_restrictions").is_err());
        assert!(PcieRootComplexCli::from_str("rc,cxl").is_err());

        // node option
        assert_eq!(
            PcieRootComplexCli::from_str("rc9,node=1").unwrap(),
            PcieRootComplexCli {
                name: "rc9".to_string(),
                segment: 0,
                start_bus: 0,
                end_bus: 255,
                low_mmio: DEFAULT_LOW_MMIO,
                high_mmio: DEFAULT_HIGH_MMIO,
                hdm: DEFAULT_HDM,
                hdm_window_restrictions: DEFAULT_HDM_WINDOW_RESTRICTIONS,
                vnode: Some(1),
                low_mmio_base: None,
                high_mmio_base: None,
                preserve_bars: false,
            }
        );
    }

    #[test]
    fn test_pcie_root_port_from_str() {
        assert_eq!(
            PcieRootPortCli::from_str("rc0:rc0rp0").unwrap(),
            PcieRootPortCli {
                root_complex_name: "rc0".to_string(),
                name: "rc0rp0".to_string(),
                devfn: None,
                hotplug: None,
                acs_capabilities_supported: None,
                cxl: false,
                pasid: false,
            }
        );

        assert_eq!(
            PcieRootPortCli::from_str("my_rc:port2").unwrap(),
            PcieRootPortCli {
                root_complex_name: "my_rc".to_string(),
                name: "port2".to_string(),
                devfn: None,
                hotplug: None,
                acs_capabilities_supported: None,
                cxl: false,
                pasid: false,
            }
        );

        // Test with hotplug parameter
        assert_eq!(
            PcieRootPortCli::from_str("my_rc:port2,hotplug=native").unwrap(),
            PcieRootPortCli {
                root_complex_name: "my_rc".to_string(),
                name: "port2".to_string(),
                devfn: None,
                hotplug: Some(PcieHotplugMode::Native),
                acs_capabilities_supported: None,
                cxl: false,
                pasid: false,
            }
        );
        assert_eq!(
            PcieRootPortCli::from_str("my_rc:port2,hotplug=acpi").unwrap(),
            PcieRootPortCli {
                root_complex_name: "my_rc".to_string(),
                name: "port2".to_string(),
                devfn: None,
                hotplug: Some(PcieHotplugMode::Acpi),
                acs_capabilities_supported: None,
                cxl: false,
                pasid: false,
            }
        );

        assert_eq!(
            PcieRootPortCli::from_str("my_rc:port3,acs=0").unwrap(),
            PcieRootPortCli {
                root_complex_name: "my_rc".to_string(),
                name: "port3".to_string(),
                devfn: None,
                hotplug: None,
                acs_capabilities_supported: Some(0),
                cxl: false,
                pasid: false,
            }
        );

        assert_eq!(
            PcieRootPortCli::from_str("my_rc:port3,acs=0x5f").unwrap(),
            PcieRootPortCli {
                root_complex_name: "my_rc".to_string(),
                name: "port3".to_string(),
                devfn: None,
                hotplug: None,
                acs_capabilities_supported: Some(0x005f),
                cxl: false,
                pasid: false,
            }
        );

        assert_eq!(
            PcieRootPortCli::from_str("my_rc:port4,cxl").unwrap(),
            PcieRootPortCli {
                root_complex_name: "my_rc".to_string(),
                name: "port4".to_string(),
                devfn: None,
                hotplug: None,
                acs_capabilities_supported: None,
                cxl: true,
                pasid: false,
            }
        );

        // Test addr= (device only, and device.function)
        assert_eq!(
            PcieRootPortCli::from_str("my_rc:port5,addr=5").unwrap(),
            PcieRootPortCli {
                root_complex_name: "my_rc".to_string(),
                name: "port5".to_string(),
                devfn: Some(5 << 3),
                hotplug: None,
                acs_capabilities_supported: None,
                cxl: false,
                pasid: false,
            }
        );
        assert_eq!(
            PcieRootPortCli::from_str("my_rc:port6,addr=5.1").unwrap(),
            PcieRootPortCli {
                root_complex_name: "my_rc".to_string(),
                name: "port6".to_string(),
                devfn: Some((5 << 3) | 1),
                hotplug: None,
                acs_capabilities_supported: None,
                cxl: false,
                pasid: false,
            }
        );
        assert_eq!(
            PcieRootPortCli::from_str("my_rc:port7,addr=0x1f.7").unwrap(),
            PcieRootPortCli {
                root_complex_name: "my_rc".to_string(),
                name: "port7".to_string(),
                devfn: Some(0xff),
                hotplug: None,
                acs_capabilities_supported: None,
                cxl: false,
                pasid: false,
            }
        );

        assert_eq!(
            PcieRootPortCli::from_str("my_rc:port8,pasid").unwrap(),
            PcieRootPortCli {
                root_complex_name: "my_rc".to_string(),
                name: "port8".to_string(),
                devfn: None,
                hotplug: None,
                acs_capabilities_supported: None,
                cxl: false,
                pasid: true,
            }
        );

        // Error cases
        assert!(PcieRootPortCli::from_str("").is_err());
        assert!(PcieRootPortCli::from_str("rp0").is_err());
        assert!(PcieRootPortCli::from_str("rp0,opt").is_err());
        assert!(PcieRootPortCli::from_str("rc0:rp0:rp3").is_err());
        assert!(PcieRootPortCli::from_str("rc0:rp0,invalid_option").is_err());
        assert!(PcieRootPortCli::from_str("rc0:rp0,cxl=true").is_err());
        assert!(PcieRootPortCli::from_str("rc0:rp0,addr=32").is_err());
        assert!(PcieRootPortCli::from_str("rc0:rp0,addr=0.8").is_err());
        assert!(PcieRootPortCli::from_str("rc0:rp0,addr=1.2.3").is_err());
        assert!(PcieRootPortCli::from_str("rc0:rp0,addr").is_err());
        assert!(PcieRootPortCli::from_str("rc0:rp0,pasid=foo").is_err());
        assert!(PcieRootPortCli::from_str("rc0:rp0,hotplug=foo").is_err());
    }

    #[test]
    fn test_pcie_generic_initiator_from_str() {
        assert_eq!(
            PcieGenericInitiatorCli::from_str("port=rp0,node=1").unwrap(),
            PcieGenericInitiatorCli {
                port_name: "rp0".to_string(),
                node: 1,
            }
        );

        // Order should not matter.
        assert_eq!(
            PcieGenericInitiatorCli::from_str("node=2,port=sw0-downstream-1").unwrap(),
            PcieGenericInitiatorCli {
                port_name: "sw0-downstream-1".to_string(),
                node: 2,
            }
        );

        // Error cases
        assert!(PcieGenericInitiatorCli::from_str("").is_err());
        assert!(PcieGenericInitiatorCli::from_str("port=rp0").is_err());
        assert!(PcieGenericInitiatorCli::from_str("node=1").is_err());
        assert!(PcieGenericInitiatorCli::from_str("rp0=1").is_err());
        assert!(PcieGenericInitiatorCli::from_str("port=,node=1").is_err());
        assert!(PcieGenericInitiatorCli::from_str("port=rp0,node=x").is_err());
        assert!(PcieGenericInitiatorCli::from_str("port=rp0,node=1,extra").is_err());
    }

    #[test]
    fn test_pcie_switch_from_str() {
        assert_eq!(
            GenericPcieSwitchCli::from_str("rp0:switch0").unwrap(),
            GenericPcieSwitchCli {
                port_name: "rp0".to_string(),
                name: "switch0".to_string(),
                num_downstream_ports: 4,
                hotplug: None,
                acs_capabilities_supported: None,
                pasid: false,
            }
        );

        assert_eq!(
            GenericPcieSwitchCli::from_str("port1:my_switch,num_downstream_ports=4").unwrap(),
            GenericPcieSwitchCli {
                port_name: "port1".to_string(),
                name: "my_switch".to_string(),
                num_downstream_ports: 4,
                hotplug: None,
                acs_capabilities_supported: None,
                pasid: false,
            }
        );

        assert_eq!(
            GenericPcieSwitchCli::from_str("rp2:sw,num_downstream_ports=8").unwrap(),
            GenericPcieSwitchCli {
                port_name: "rp2".to_string(),
                name: "sw".to_string(),
                num_downstream_ports: 8,
                hotplug: None,
                acs_capabilities_supported: None,
                pasid: false,
            }
        );

        // Test hierarchical connections
        assert_eq!(
            GenericPcieSwitchCli::from_str("switch0-downstream-1:child_switch").unwrap(),
            GenericPcieSwitchCli {
                port_name: "switch0-downstream-1".to_string(),
                name: "child_switch".to_string(),
                num_downstream_ports: 4,
                hotplug: None,
                acs_capabilities_supported: None,
                pasid: false,
            }
        );

        // Test hotplug parameter
        assert_eq!(
            GenericPcieSwitchCli::from_str("rp0:switch0,hotplug=native").unwrap(),
            GenericPcieSwitchCli {
                port_name: "rp0".to_string(),
                name: "switch0".to_string(),
                num_downstream_ports: 4,
                hotplug: Some(PcieHotplugMode::Native),
                acs_capabilities_supported: None,
                pasid: false,
            }
        );
        // Test hotplug with num_downstream_ports
        assert_eq!(
            GenericPcieSwitchCli::from_str("rp0:switch0,num_downstream_ports=8,hotplug=native")
                .unwrap(),
            GenericPcieSwitchCli {
                port_name: "rp0".to_string(),
                name: "switch0".to_string(),
                num_downstream_ports: 8,
                hotplug: Some(PcieHotplugMode::Native),
                acs_capabilities_supported: None,
                pasid: false,
            }
        );

        assert_eq!(
            GenericPcieSwitchCli::from_str("rp0:switch0,acs=0").unwrap(),
            GenericPcieSwitchCli {
                port_name: "rp0".to_string(),
                name: "switch0".to_string(),
                num_downstream_ports: 4,
                hotplug: None,
                acs_capabilities_supported: Some(0),
                pasid: false,
            }
        );

        assert_eq!(
            GenericPcieSwitchCli::from_str("rp0:switch0,acs=95").unwrap(),
            GenericPcieSwitchCli {
                port_name: "rp0".to_string(),
                name: "switch0".to_string(),
                num_downstream_ports: 4,
                hotplug: None,
                acs_capabilities_supported: Some(95),
                pasid: false,
            }
        );

        assert_eq!(
            GenericPcieSwitchCli::from_str("rp0:switch0,pasid").unwrap(),
            GenericPcieSwitchCli {
                port_name: "rp0".to_string(),
                name: "switch0".to_string(),
                num_downstream_ports: 4,
                hotplug: None,
                acs_capabilities_supported: None,
                pasid: true,
            }
        );

        // Error cases
        assert!(GenericPcieSwitchCli::from_str("").is_err());
        assert!(GenericPcieSwitchCli::from_str("switch0").is_err());
        assert!(GenericPcieSwitchCli::from_str("rp0:switch0:extra").is_err());
        assert!(GenericPcieSwitchCli::from_str("rp0:switch0,invalid_opt=value").is_err());
        assert!(GenericPcieSwitchCli::from_str("rp0:switch0,num_downstream_ports=bad").is_err());
        assert!(GenericPcieSwitchCli::from_str("rp0:switch0,num_downstream_ports=").is_err());
        assert!(GenericPcieSwitchCli::from_str("rp0:switch0,invalid_flag").is_err());
        assert!(GenericPcieSwitchCli::from_str("rp0:switch0,pasid=bar").is_err());
        assert!(GenericPcieSwitchCli::from_str("rp0:switch0,hotplug=acpi").is_err());
    }

    #[test]
    fn test_pcie_remote_from_str() {
        // Basic port name only
        assert_eq!(
            PcieRemoteCli::from_str("rc0rp0").unwrap(),
            PcieRemoteCli {
                port_name: "rc0rp0".to_string(),
                socket_addr: None,
                hu: 0,
                controller: 0,
            }
        );

        // With socket address
        assert_eq!(
            PcieRemoteCli::from_str("rc0rp0,socket=localhost:22567").unwrap(),
            PcieRemoteCli {
                port_name: "rc0rp0".to_string(),
                socket_addr: Some("localhost:22567".to_string()),
                hu: 0,
                controller: 0,
            }
        );

        // With all options
        assert_eq!(
            PcieRemoteCli::from_str("myport,socket=localhost:22568,hu=1,controller=2").unwrap(),
            PcieRemoteCli {
                port_name: "myport".to_string(),
                socket_addr: Some("localhost:22568".to_string()),
                hu: 1,
                controller: 2,
            }
        );

        // Only hu and controller
        assert_eq!(
            PcieRemoteCli::from_str("port0,hu=5,controller=3").unwrap(),
            PcieRemoteCli {
                port_name: "port0".to_string(),
                socket_addr: None,
                hu: 5,
                controller: 3,
            }
        );

        // Error cases
        assert!(PcieRemoteCli::from_str("").is_err());
        assert!(PcieRemoteCli::from_str("port,socket=").is_err());
        assert!(PcieRemoteCli::from_str("port,hu=").is_err());
        assert!(PcieRemoteCli::from_str("port,hu=bad").is_err());
        assert!(PcieRemoteCli::from_str("port,controller=").is_err());
        assert!(PcieRemoteCli::from_str("port,controller=bad").is_err());
        assert!(PcieRemoteCli::from_str("port,unknown=value").is_err());
    }

    #[test]
    fn test_parse_memory_units() {
        assert_eq!(parse_memory("64G").unwrap(), 64 * 1024 * 1024 * 1024);
        assert_eq!(parse_memory("64GB").unwrap(), 64 * 1024 * 1024 * 1024);
        assert_eq!(parse_memory("3MB").unwrap(), 3 * 1024 * 1024);
        assert_eq!(parse_memory("512KB").unwrap(), 512 * 1024);
        assert!(parse_memory("3MiB").is_err());
    }

    #[test]
    fn test_memory_config_size_only() {
        assert_eq!(
            parse_memory_config("64G").unwrap(),
            MemoryCli {
                size: Some(vmm_cli::MemorySize(64 * 1024 * 1024 * 1024)),
                ..Default::default()
            }
        );
    }

    #[test]
    fn virtio_balloon_defaults_and_explicit_parameters() {
        assert!(
            Options::try_parse_from(["openvmm"])
                .unwrap()
                .virtio_balloon
                .is_none()
        );
        let defaults = Options::try_parse_from(["openvmm", "--virtio-balloon"])
            .unwrap()
            .virtio_balloon
            .unwrap();
        assert_eq!(defaults.size.0, 0);
        assert!(!defaults.deflate_on_oom && !defaults.free_page_reporting);
        let selected = Options::try_parse_from([
            "openvmm",
            "--virtio-balloon",
            "size=128M,bus=pcie:balloon0,deflate_on_oom=on,free_page_reporting=on",
        ])
        .unwrap()
        .virtio_balloon
        .unwrap();
        assert_eq!(selected.size.0, 128 * 1024 * 1024);
        assert_eq!(selected.bus, VirtioBusCli::Pcie("balloon0".into()));
        assert!(selected.deflate_on_oom && selected.free_page_reporting);
        for value in [
            "size=bad",
            "bus=unknown",
            "unknown=1",
            "free_page_reporting=bad",
        ] {
            assert!(Options::try_parse_from(["openvmm", "--virtio-balloon", value]).is_err());
        }
        assert!(
            Options::try_parse_from(["openvmm", "--virtio-balloon", "--virtio-balloon"]).is_err()
        );
    }

    #[test]
    fn virtio_mem_requires_explicit_node_and_bus() {
        let defaults = Options::try_parse_from(["openvmm", "--memory", "size=1G,max=2G"]).unwrap();
        assert!(defaults.virtio_mem.is_empty());
        let selected = Options::try_parse_from([
            "openvmm",
            "--virtio-mem",
            "node=0,bus=pcie:mem0",
            "--virtio-mem",
            "node=1,bus=mmio",
        ])
        .unwrap();
        assert_eq!(
            selected.virtio_mem,
            [
                VirtioMemCli {
                    node: 0,
                    bus: VirtioBusCli::Pcie("mem0".into())
                },
                VirtioMemCli {
                    node: 1,
                    bus: VirtioBusCli::Mmio
                },
            ]
        );
        for value in [
            "node=0",
            "bus=mmio",
            "node=bad,bus=mmio",
            "node=0,bus=pcie:",
            "node=0,bus=unknown",
            "node=0,port=mem0",
        ] {
            assert!(Options::try_parse_from(["openvmm", "--virtio-mem", value]).is_err());
        }
    }

    #[test]
    fn test_memory_config_key_value() {
        assert_eq!(
            parse_numa_node("size=0,max=1G,vps=[]")
                .unwrap()
                .memory
                .max
                .unwrap()
                .0,
            1 << 30
        );
        assert_eq!(
            parse_memory_config("size=1G,max=2G")
                .unwrap()
                .max
                .unwrap()
                .0,
            2 << 30
        );
        assert!(parse_memory_config("size=2G,max=1G").is_err());
        assert_eq!(
            parse_memory_config("size=2G,shared=off,prefetch=on,thp=on").unwrap(),
            MemoryCli {
                size: Some(vmm_cli::MemorySize(2 * 1024 * 1024 * 1024)),
                shared: Some(false),
                prefetch: true,
                transparent_hugepages: Some(true),
                ..Default::default()
            }
        );

        assert_eq!(
            parse_memory_config("size=4GB,hugepages=on,hugepage_size=2MB").unwrap(),
            MemoryCli {
                size: Some(vmm_cli::MemorySize(4 * 1024 * 1024 * 1024)),
                hugepages: true,
                hugepage_size: Some(vmm_cli::MemorySize(2 * 1024 * 1024)),
                ..Default::default()
            }
        );

        assert_eq!(
            parse_memory_config("file=/tmp/memory.bin").unwrap(),
            MemoryCli {
                file: Some(PathBuf::from("/tmp/memory.bin")),
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_memory_config_rejects_invalid_combinations() {
        assert!(parse_memory_config("size=1G,size=2G").is_err());
        assert!(parse_memory_config("hugepage_size=2M").is_err());
        assert!(parse_memory_config("hugepages=on,shared=off").is_err());
        assert!(parse_memory_config("hugepages=on,file=/tmp/memory.bin").is_err());

        // Semantic validation of the hugepage size happens in the memory
        // builder, not in CLI parsing.
        assert_eq!(
            parse_memory_config("hugepages=on,hugepage_size=3MB")
                .unwrap()
                .hugepage_size,
            Some(vmm_cli::MemorySize(3 * 1024 * 1024))
        );
    }

    #[test]
    fn test_smbios_requires_type() {
        // `type=` is mandatory; there is no default.
        assert!(parse_smbios("manufacturer=Contoso,family=Foo").is_err());
    }

    #[test]
    fn test_smbios_all_system_keys() {
        let parsed = parse_smbios(
            "type=1,manufacturer=M,product=P,version=V,serial=S,sku=K,family=F,\
             uuid=12345678-9abc-def0-1234-56789abcdef0",
        )
        .unwrap();
        assert_eq!(
            parsed,
            SmbiosCli {
                system: SmbiosSystemCli {
                    manufacturer: Some("M".to_string()),
                    product_name: Some("P".to_string()),
                    version: Some("V".to_string()),
                    serial_number: Some("S".to_string()),
                    sku_number: Some("K".to_string()),
                    family: Some("F".to_string()),
                    uuid: Some(SmbiosUuid::Fixed(
                        "12345678-9abc-def0-1234-56789abcdef0"
                            .parse::<Guid>()
                            .unwrap()
                    )),
                },
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_smbios_bios_keys() {
        let parsed =
            parse_smbios("type=0,vendor=Contoso,version=1.0,date=01/01/2026,release=4.1").unwrap();
        assert_eq!(
            parsed,
            SmbiosCli {
                bios: SmbiosBiosCli {
                    vendor: Some("Contoso".to_string()),
                    version: Some("1.0".to_string()),
                    release_date: Some("01/01/2026".to_string()),
                    release: Some(SmbiosRelease(4, 1)),
                },
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_smbios_release_parsing() {
        // Valid MAJOR.MINOR.
        assert_eq!(
            parse_smbios("type=0,release=4.1").unwrap().bios.release,
            Some(SmbiosRelease(4, 1))
        );
        assert_eq!(
            parse_smbios("type=0,release=255.0").unwrap().bios.release,
            Some(SmbiosRelease(255, 0))
        );
        // Missing the dot, extra components, out-of-range, and non-numeric all
        // error.
        assert!(parse_smbios("type=0,release=4").is_err());
        assert!(parse_smbios("type=0,release=4.1.0").is_err());
        assert!(parse_smbios("type=0,release=256.0").is_err());
        assert!(parse_smbios("type=0,release=x.y").is_err());
        // `release` is a type=0 key only.
        assert!(parse_smbios("type=1,release=4.1").is_err());
    }

    #[test]
    fn test_smbios_uuid() {
        // An explicit GUID parses to `Fixed`.
        assert_eq!(
            parse_smbios("type=1,uuid=12345678-9abc-def0-1234-56789abcdef0")
                .unwrap()
                .system
                .uuid,
            Some(SmbiosUuid::Fixed(
                "12345678-9abc-def0-1234-56789abcdef0"
                    .parse::<Guid>()
                    .unwrap()
            ))
        );
        // The literal `random` parses to `Random`.
        assert_eq!(
            parse_smbios("type=1,uuid=random").unwrap().system.uuid,
            Some(SmbiosUuid::Random)
        );
    }

    #[test]
    fn test_smbios_version_disambiguated_by_type() {
        // `version` belongs to BIOS under type=0 and System under type=1.
        let bios = parse_smbios("type=0,version=1.0").unwrap();
        assert_eq!(bios.bios.version.as_deref(), Some("1.0"));
        assert_eq!(bios.system.version, None);

        let system = parse_smbios("type=1,version=2.0").unwrap();
        assert_eq!(system.system.version.as_deref(), Some("2.0"));
        assert_eq!(system.bios.version, None);
    }

    #[test]
    fn test_smbios_rejects_invalid() {
        // Missing type.
        assert!(parse_smbios("manufacturer=M").is_err());
        // Unknown key for the type.
        assert!(parse_smbios("type=0,manufacturer=M").is_err());
        assert!(parse_smbios("type=1,nonsense=x").is_err());
        // Unknown / unsupported type.
        assert!(parse_smbios("type=2,vendor=M").is_err());
        assert!(parse_smbios("type=bad,vendor=M").is_err());
        // Malformed key=value.
        assert!(parse_smbios("type=1,manufacturer").is_err());
        assert!(parse_smbios("=value").is_err());
        assert!(parse_smbios("type=1,manufacturer=").is_err());
        // Duplicate key within one argument.
        assert!(parse_smbios("type=1,manufacturer=A,manufacturer=B").is_err());
        assert!(parse_smbios("type=0,type=1,vendor=M").is_err());
        // Invalid UUID.
        assert!(parse_smbios("type=1,uuid=not-a-guid").is_err());
    }

    #[test]
    fn test_smbios_merge_across_arguments() {
        let mut merged = SmbiosCli::default();
        merged
            .merge(parse_smbios("type=0,vendor=Contoso").unwrap())
            .unwrap();
        merged
            .merge(parse_smbios("type=1,manufacturer=M,family=F").unwrap())
            .unwrap();
        assert_eq!(
            merged,
            SmbiosCli {
                bios: SmbiosBiosCli {
                    vendor: Some("Contoso".to_string()),
                    ..Default::default()
                },
                system: SmbiosSystemCli {
                    manufacturer: Some("M".to_string()),
                    family: Some("F".to_string()),
                    ..Default::default()
                },
            }
        );
    }

    #[test]
    fn test_smbios_merge_rejects_conflicts() {
        let mut merged = SmbiosCli::default();
        merged
            .merge(parse_smbios("type=1,manufacturer=A").unwrap())
            .unwrap();
        // The same field set by a second argument is a hard error.
        assert!(
            merged
                .merge(parse_smbios("type=1,manufacturer=B").unwrap())
                .is_err()
        );
    }

    #[test]
    fn test_smbios_arg_repeatable() {
        let opt = Options::try_parse_from([
            "openvmm",
            "--smbios",
            "type=1,manufacturer=Contoso",
            "--smbios",
            "type=0,vendor=Acme",
        ])
        .unwrap();
        assert_eq!(opt.smbios.len(), 2);
        assert_eq!(
            opt.smbios[0].system.manufacturer.as_deref(),
            Some("Contoso")
        );
        assert_eq!(opt.smbios[1].bios.vendor.as_deref(), Some("Acme"));
    }

    #[test]
    fn test_memory_options_merge_legacy_aliases() {
        let opt = Options::try_parse_from([
            "openvmm",
            "--memory",
            "2G",
            "--prefetch",
            "--private-memory",
            "--thp",
        ])
        .unwrap();
        opt.validate_memory_options().unwrap();
        assert_eq!(opt.memory_size(), 2 * 1024 * 1024 * 1024);
        assert!(opt.prefetch_memory());
        assert!(opt.private_memory());
        assert!(opt.transparent_hugepages());
    }

    #[test]
    fn test_serial_debugger_mode_option_parsed() {
        // No COM port configured: no debugger mode.
        let opt = Options::try_parse_from(["openvmm"]).unwrap();
        assert!(opt.com1.is_none());

        // A plain backend is not in debugger mode.
        let opt = Options::try_parse_from(["openvmm", "--com1", "none"]).unwrap();
        let com1 = opt.com1.unwrap();
        assert!(!com1.debugger_mode);
        assert_eq!(com1.backend, SerialConfigCli::None);

        // The `debugger-mode:` prefix enables debugger mode for just that port,
        // and the remainder still parses as the backend.
        let opt = Options::try_parse_from([
            "openvmm",
            "--com1",
            "debugger-mode:listen=/tmp/kd",
            "--com2",
            "none",
        ])
        .unwrap();
        let com1 = opt.com1.unwrap();
        assert!(com1.debugger_mode);
        assert_eq!(com1.backend, SerialConfigCli::Pipe("/tmp/kd".into()));
        // Other ports remain independent (not in debugger mode).
        assert!(!opt.com2.unwrap().debugger_mode);

        // The prefix must not eat colons in the backend (e.g. a tcp address).
        let opt = Options::try_parse_from([
            "openvmm",
            "--com1",
            "debugger-mode:listen=tcp:127.0.0.1:5555",
        ])
        .unwrap();
        let com1 = opt.com1.unwrap();
        assert!(com1.debugger_mode);
        assert_eq!(
            com1.backend,
            SerialConfigCli::Tcp("127.0.0.1:5555".parse().unwrap())
        );
    }

    #[test]
    fn test_no_hv_requires_no_vmbus() {
        assert!(Options::try_parse_from(["openvmm", "--no-hv"]).is_err());

        let opt = Options::try_parse_from(["openvmm", "--uefi", "--no-hv", "--no-vmbus"]).unwrap();
        assert!(opt.no_hv);
        assert!(opt.no_vmbus);

        assert!(
            Options::try_parse_from(["openvmm", "--uefi", "--no-hv", "--no-vmbus", "--hv"])
                .is_err()
        );
    }

    #[test]
    fn test_memory_options_allow_legacy_thp_with_new_private_memory() {
        let opt = Options::try_parse_from(["openvmm", "--memory", "shared=off", "--thp"]).unwrap();
        opt.validate_memory_options().unwrap();
        assert!(opt.private_memory());
        assert!(opt.transparent_hugepages());
    }

    #[test]
    fn test_memory_options_reject_conflicting_legacy_aliases() {
        let opt = Options::try_parse_from(["openvmm", "--memory", "shared=on", "--private-memory"])
            .unwrap();
        assert!(opt.validate_memory_options().is_err());
    }

    #[test]
    fn test_isolation_options_reject_snp_uefi() {
        let opt = Options::try_parse_from(["openvmm", "--isolation", "snp", "--uefi"]).unwrap();

        assert_eq!(
            opt.validate_isolation_options().unwrap_err().to_string(),
            "SNP isolation currently only supports Linux direct boot"
        );
    }

    #[test]
    fn test_isolation_options_reject_snp_hugepages() {
        for args in [
            vec![
                "openvmm",
                "--isolation",
                "snp",
                "--memory",
                "size=1G,hugepages=on",
            ],
            vec![
                "openvmm",
                "--isolation",
                "snp",
                "--numa",
                "size=1G,hugepages=on",
            ],
        ] {
            let opt = Options::try_parse_from(args).unwrap();
            assert_eq!(
                opt.validate_isolation_options().unwrap_err().to_string(),
                "SNP isolation currently does not support hugetlb memory"
            );
        }
    }

    #[test]
    fn test_restricted_injection_requires_snp() {
        let opt = Options::try_parse_from(["openvmm", "--snp-restricted-injection"]).unwrap();

        assert_eq!(
            opt.validate_isolation_options().unwrap_err().to_string(),
            "--snp-restricted-injection requires --isolation snp"
        );

        let opt = Options::try_parse_from([
            "openvmm",
            "--isolation",
            "snp",
            "--snp-restricted-injection",
            "--memory",
            "thp=off",
        ])
        .unwrap();
        assert_eq!(
            opt.validate_isolation_options().unwrap_err().to_string(),
            "--snp-restricted-injection requires --hypervisor mshv"
        );

        let opt = Options::try_parse_from([
            "openvmm",
            "--hypervisor",
            "mshv",
            "--isolation",
            "snp",
            "--snp-restricted-injection",
            "--memory",
            "thp=off",
        ])
        .unwrap();
        opt.validate_isolation_options().unwrap();

        let opt = Options::try_parse_from([
            "openvmm",
            "--hypervisor",
            "mshv",
            "--isolation",
            "snp",
            "--snp-restricted-injection",
            "--pcat",
        ])
        .unwrap();
        assert_eq!(
            opt.validate_isolation_options().unwrap_err().to_string(),
            "--snp-restricted-injection requires Linux direct boot"
        );

        let opt = Options::try_parse_from([
            "openvmm",
            "--hypervisor",
            "mshv",
            "--isolation",
            "snp",
            "--snp-restricted-injection",
            "--restore",
            "path=snapshot,kind=same-vm",
        ])
        .unwrap();
        assert_eq!(
            opt.validate_isolation_options().unwrap_err().to_string(),
            "--snp-restricted-injection requires Linux direct boot"
        );
    }

    #[test]
    fn test_restore_requires_path_and_kind() {
        assert!(Options::try_parse_from(["openvmm", "--restore", "path=snapshot"]).is_err());
        assert!(Options::try_parse_from(["openvmm", "--restore", "kind=clone"]).is_err());

        let opt =
            Options::try_parse_from(["openvmm", "--restore", "path=snapshot,kind=clone"]).unwrap();
        assert_eq!(
            opt.restore,
            Some(RestoreCli {
                path: "snapshot".into(),
                kind: RestoreKindCli::Clone,
            })
        );
    }

    #[test]
    fn test_isolation_options_allow_vbs_uefi() {
        let opt = Options::try_parse_from(["openvmm", "--isolation", "vbs", "--uefi"]).unwrap();

        opt.validate_isolation_options().unwrap();
    }

    #[test]
    fn test_isolation_options_allow_vbs_hugepages() {
        let opt = Options::try_parse_from([
            "openvmm",
            "--isolation",
            "vbs",
            "--memory",
            "size=1G,hugepages=on",
        ])
        .unwrap();

        opt.validate_isolation_options().unwrap();
    }

    #[test]
    fn test_igvm_requires_firmware_and_personality() {
        for (options, missing) in [
            ("firmware=guest.igvm", "personality"),
            ("personality=openhcl", "firmware"),
        ] {
            for extra in [vec![], vec!["--hv", "--vtl2"]] {
                let mut args = vec!["openvmm", "--igvm", options];
                args.extend(extra);
                let err = Options::try_parse_from(args).err().unwrap();
                assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
                assert!(err.to_string().contains(missing));
                assert!(err.to_string().contains("required"));
            }
        }
        let opt = Options::try_parse_from(["openvmm"]).unwrap();
        opt.validate_igvm_options().unwrap();
    }

    #[test]
    fn test_igvm_personality_values() {
        for (value, expected) in [
            ("openhcl", IgvmPersonalityCli::Openhcl),
            ("uefi", IgvmPersonalityCli::Uefi),
            ("linux-direct", IgvmPersonalityCli::LinuxDirect),
        ] {
            let options = format!("firmware=guest.igvm,personality={value}");
            let mut args = vec!["openvmm", "--igvm", &options];
            if expected == IgvmPersonalityCli::Openhcl {
                args.extend(["--hv", "--vtl2"]);
            }
            let opt = Options::try_parse_from(args).unwrap();
            opt.validate_igvm_options().unwrap();
            assert_eq!(
                opt.igvm,
                Some(IgvmCli {
                    firmware: PathBuf::from("guest.igvm"),
                    personality: expected,
                })
            );
        }
    }

    #[test]
    fn test_igvm_options_accept_reordered_keys_and_windows_paths() {
        let opt = Options::try_parse_from([
            "openvmm",
            "--igvm",
            r"personality=uefi,firmware=C:\VM Images\guest=1.igvm",
        ])
        .unwrap();
        assert_eq!(
            opt.igvm,
            Some(IgvmCli {
                firmware: PathBuf::from(r"C:\VM Images\guest=1.igvm"),
                personality: IgvmPersonalityCli::Uefi,
            })
        );
    }

    #[test]
    fn test_igvm_options_reject_invalid_values() {
        for options in [
            "",
            "guest.igvm",
            "firmware=,personality=uefi",
            "firmware=guest.igvm,personality=",
            "firmware=guest.igvm,personality=pcat",
            "firmware=guest.igvm,personality=UEFI",
            "firmware=guest.igvm,personality=uefi,unknown=on",
            "firmware=guest.igvm,firmware=other.igvm,personality=uefi",
            "firmware=guest.igvm,personality=uefi,personality=linux-direct",
        ] {
            let err = Options::try_parse_from(["openvmm", "--igvm", options])
                .err()
                .unwrap();
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        }
    }

    #[test]
    fn test_igvm_rejects_separate_personality_flag() {
        let err = Options::try_parse_from([
            "openvmm",
            "--igvm",
            "firmware=guest.igvm,personality=uefi",
            "--igvm-personality",
            "uefi",
        ])
        .err()
        .unwrap();
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn test_openhcl_igvm_personality() {
        let opt = Options::try_parse_from([
            "openvmm",
            "--igvm",
            "firmware=guest.igvm,personality=openhcl",
            "--hv",
            "--vtl2",
        ])
        .unwrap();
        opt.validate_igvm_options().unwrap();
        assert_eq!(
            opt.igvm.as_ref().unwrap().personality,
            IgvmPersonalityCli::Openhcl
        );
        assert!(opt.effective_uefi().unwrap().is_none());
    }

    #[test]
    fn test_openhcl_igvm_requires_explicit_vtl2_and_hv() {
        for extra in [vec![], vec!["--hv"], vec!["--vtl2"]] {
            let mut args = vec![
                "openvmm",
                "--igvm",
                "firmware=guest.igvm,personality=openhcl",
            ];
            args.extend(extra);
            match Options::try_parse_from(args) {
                Ok(opt) => assert_eq!(
                    opt.validate_igvm_options().unwrap_err().to_string(),
                    "--igvm personality=openhcl requires --hv --vtl2"
                ),
                Err(err) => {
                    assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
                    assert!(err.to_string().contains("--hv"));
                }
            }
        }
    }

    #[test]
    fn test_non_openhcl_igvm_personalities_reject_vtl2_and_uefi() {
        for personality in ["uefi", "linux-direct"] {
            let options = format!("firmware=guest.igvm,personality={personality}");
            for extra in [vec!["--uefi"], vec!["--hv", "--vtl2"]] {
                let mut args = vec!["openvmm", "--igvm", &options];
                args.extend(extra);
                let opt = Options::try_parse_from(args).unwrap();
                assert!(opt.validate_igvm_options().is_err());
            }
        }
    }

    #[test]
    fn test_openhcl_igvm_accepts_uefi_settings() {
        let opt = Options::try_parse_from([
            "openvmm",
            "--igvm",
            "firmware=guest.igvm,personality=openhcl",
            "--hv",
            "--vtl2",
            "--uefi",
            "console=com1,disable_frontpage",
        ])
        .unwrap();
        opt.validate_igvm_options().unwrap();
        let uefi = opt.effective_uefi().unwrap().unwrap();
        assert!(matches!(uefi.console, Some(UefiConsoleModeCli::Com1)));
        assert!(uefi.disable_frontpage);
    }

    #[test]
    fn test_igvm_personality_conflicts_with_pcat() {
        for personality in ["openhcl", "uefi", "linux-direct"] {
            let options = format!("firmware=guest.igvm,personality={personality}");
            assert!(Options::try_parse_from(["openvmm", "--igvm", &options, "--pcat"]).is_err());
        }
    }

    #[test]
    fn test_pidfile_option_parsed() {
        let opt = Options::try_parse_from(["openvmm", "--pidfile", "/tmp/test.pid"]).unwrap();
        assert_eq!(opt.pidfile, Some(PathBuf::from("/tmp/test.pid")));
    }

    #[test]
    fn test_tpm_version_option() {
        let opt = Options::try_parse_from(["openvmm"]).unwrap();
        assert_eq!(opt.tpm, None);

        let opt = Options::try_parse_from(["openvmm", "--tpm"]).unwrap();
        assert_eq!(opt.tpm, Some(TpmVersionCli::V185));

        let opt = Options::try_parse_from(["openvmm", "--tpm", "--uefi"]).unwrap();
        assert_eq!(opt.tpm, Some(TpmVersionCli::V185));
        assert!(opt.uefi.is_some());

        let opt = Options::try_parse_from(["openvmm", "--tpm", "138"]).unwrap();
        assert_eq!(opt.tpm, Some(TpmVersionCli::V138));

        let opt = Options::try_parse_from(["openvmm", "--tpm=185"]).unwrap();
        assert_eq!(opt.tpm, Some(TpmVersionCli::V185));

        let opt = Options::try_parse_from(["openvmm", "--tpm", "1.38"]).unwrap();
        assert_eq!(opt.tpm, Some(TpmVersionCli::V138));

        assert!(Options::try_parse_from(["openvmm", "--tpm", "137"]).is_err());
    }

    #[test]
    fn test_uefi_options() {
        let options = Options::try_parse_from(["openvmm", "--uefi"]).unwrap();
        assert!(options.effective_uefi().unwrap().is_some());

        let options = Options::try_parse_from([
            "openvmm",
            "--uefi",
            "firmware=foo/bar,debug,force_firmware_version,console=com1,diagnostics=full",
        ])
        .unwrap();
        let uefi = options.effective_uefi().unwrap().unwrap();
        assert_eq!(uefi.firmware, Some("foo/bar".into()));
        assert!(uefi.debug);
        assert!(uefi.force_firmware_version);
        assert!(matches!(uefi.console, Some(UefiConsoleModeCli::Com1)));
        assert!(matches!(
            uefi.diagnostics,
            Some(EfiDiagnosticsLogLevelCli::Full)
        ));

        let options = Options::try_parse_from([
            "openvmm",
            "--uefi",
            "--uefi-firmware",
            "legacy.fd",
            "--uefi-debug",
        ])
        .unwrap();
        let uefi = options.effective_uefi().unwrap().unwrap();
        assert_eq!(uefi.firmware, Some("legacy.fd".into()));
        assert!(uefi.debug);

        assert!(Options::try_parse_from(["openvmm", "--uefi", "unknown"]).is_err());
        let options = Options::try_parse_from(["openvmm", "--uefi", "debug=on"]).unwrap();
        assert!(options.effective_uefi().unwrap().unwrap().debug);
        let options = Options::try_parse_from(["openvmm", "--uefi", "debug=off"]).unwrap();
        assert!(!options.effective_uefi().unwrap().unwrap().debug);
        assert!(Options::try_parse_from(["openvmm", "--uefi", "debug,debug"]).is_err());

        let options = Options::try_parse_from([
            "openvmm",
            "--uefi",
            "firmware=new.fd",
            "--uefi-firmware",
            "legacy.fd",
        ])
        .unwrap();
        assert!(options.effective_uefi().is_err());
    }

    #[test]
    fn test_guest_power_action_flags() {
        // Defaults preserve the historical behavior: reset and watchdog reboot,
        // power-off and crash keep the stopped VM.
        let opt = Options::try_parse_from(["openvmm"]).unwrap();
        assert_eq!(opt.guest_reset_action, GuestPowerAction::Reset);
        assert_eq!(opt.guest_shutdown_action, GuestPowerAction::Halt);
        assert_eq!(opt.guest_crash_action, GuestPowerAction::Halt);
        assert_eq!(opt.guest_watchdog_action, GuestPowerAction::Reset);
        // The CLI defaults must match the shared GuestPowerActions::default() the
        // ttrpc server uses, so the two launch paths never drift.
        assert_eq!(
            crate::vm_controller::GuestPowerActions {
                shutdown: opt.guest_shutdown_action,
                reset: opt.guest_reset_action,
                crash: opt.guest_crash_action,
                watchdog: opt.guest_watchdog_action,
            },
            crate::vm_controller::GuestPowerActions::default(),
        );

        let opt = Options::try_parse_from([
            "openvmm",
            "--guest-watchdog",
            "--guest-reset-action",
            "exit",
            "--guest-shutdown-action",
            "exit:5",
            "--guest-crash-action",
            "reset",
            "--guest-watchdog-action",
            "halt",
        ])
        .unwrap();
        // A bare `exit` is status 0; `exit:5` carries the code through.
        assert_eq!(opt.guest_reset_action, GuestPowerAction::Exit(0));
        assert_eq!(opt.guest_shutdown_action, GuestPowerAction::Exit(5));
        assert_eq!(opt.guest_crash_action, GuestPowerAction::Reset);
        assert_eq!(opt.guest_watchdog_action, GuestPowerAction::Halt);

        // Malformed and out-of-range exit codes are rejected (status is 0-255).
        assert!(Options::try_parse_from(["openvmm", "--guest-reset-action", "exit:nope"]).is_err());
        assert!(Options::try_parse_from(["openvmm", "--guest-reset-action", "exit:300"]).is_err());
        assert!(Options::try_parse_from(["openvmm", "--guest-reset-action", "exit:-1"]).is_err());

        // --guest-watchdog-action requires the watchdog device (--guest-watchdog).
        assert!(Options::try_parse_from(["openvmm", "--guest-watchdog-action", "halt"]).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_vfio_device_cli_parse() {
        use vfio_assigned_device_resources::BarAddressConfig;

        // Required keys only.
        let v = VfioDeviceCli::from_str("host=0000:01:00.0,port=rp0").unwrap();
        assert_eq!(v.pci_id, "0000:01:00.0");
        assert_eq!(v.port_name, "rp0");
        assert_eq!(v.iommu, None);

        // With optional iommu= key. Keys may appear in any order.
        let v = VfioDeviceCli::from_str("port=rp1,iommu=iommu0,host=0000:02:00.0").unwrap();
        assert_eq!(v.pci_id, "0000:02:00.0");
        assert_eq!(v.port_name, "rp1");
        assert_eq!(v.iommu.as_deref(), Some("iommu0"));

        let v = VfioDeviceCli::from_str(
            "host=0000:03:00.0,port=rp2,bar0=host,bar2=0x80000000,bar4=0x110000000000",
        )
        .unwrap();
        assert_eq!(v.bar_addresses[0], BarAddressConfig::HostAssigned);
        assert_eq!(v.bar_addresses[1], BarAddressConfig::GuestAssigned);
        assert_eq!(v.bar_addresses[2], BarAddressConfig::Fixed(0x80000000));
        assert_eq!(v.bar_addresses[4], BarAddressConfig::Fixed(0x110000000000));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_vfio_device_cli_errors() {
        // Missing required keys.
        assert!(VfioDeviceCli::from_str("port=rp0").is_err());
        assert!(VfioDeviceCli::from_str("host=0000:01:00.0").is_err());

        // Unknown key.
        assert!(VfioDeviceCli::from_str("host=0000:01:00.0,port=rp0,foo=bar").is_err());

        // Duplicate keys are rejected.
        assert!(VfioDeviceCli::from_str("host=0000:01:00.0,host=0000:02:00.0,port=rp0").is_err());
        assert!(VfioDeviceCli::from_str("host=0000:01:00.0,port=rp0,port=rp1").is_err());
        assert!(VfioDeviceCli::from_str("host=0000:01:00.0,port=rp0,iommu=a,iommu=b").is_err());

        // Empty values are rejected.
        assert!(VfioDeviceCli::from_str("host=,port=rp0").is_err());
        assert!(VfioDeviceCli::from_str("host=0000:01:00.0,port=").is_err());
        assert!(VfioDeviceCli::from_str("host=0000:01:00.0,port=rp0,iommu=").is_err());

        // Missing '=' separator.
        assert!(VfioDeviceCli::from_str("host").is_err());
        assert!(VfioDeviceCli::from_str("host=0000:01:00.0,port=rp0,iommu").is_err());

        // Path-traversal characters in the host BDF are rejected.
        assert!(VfioDeviceCli::from_str("host=../../etc/passwd,port=rp0").is_err());
        assert!(VfioDeviceCli::from_str("host=foo/bar,port=rp0").is_err());

        // Invalid and duplicate BAR configurations are rejected.
        assert!(VfioDeviceCli::from_str("host=0000:01:00.0,port=rp0,bar0=0").is_err());
        assert!(VfioDeviceCli::from_str("host=0000:01:00.0,port=rp0,bar0=0x0").is_err());
        assert!(VfioDeviceCli::from_str("host=0000:01:00.0,port=rp0,bar0=0xnope").is_err());
        assert!(VfioDeviceCli::from_str("host=0000:01:00.0,port=rp0,bar0=pt").is_err());
        assert!(
            VfioDeviceCli::from_str("host=0000:01:00.0,port=rp0,bar0=0x1000,bar0=host").is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_iommu_cli_parse() {
        let c = IommuCli::from_str("id=iommu0").unwrap();
        assert_eq!(c.id, "iommu0");

        // Wrong key.
        assert!(IommuCli::from_str("name=iommu0").is_err());

        // Missing '=' separator.
        assert!(IommuCli::from_str("iommu0").is_err());

        // Empty id.
        assert!(IommuCli::from_str("id=").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_vhost_user_cli() {
        // type=blk: socket is positional; num_queues/queue_size optional.
        let v = VhostUserCli::from_str("/run/blk.sock,type=blk,num_queues=2").unwrap();
        assert_eq!(v.socket_path, "/run/blk.sock");
        assert!(matches!(
            v.device_type,
            VhostUserDeviceTypeCli::Blk {
                num_queues: Some(2),
                queue_size: None
            }
        ));
        assert_eq!(v.pcie_port, None);

        // type=fs requires a tag.
        let v = VhostUserCli::from_str("/run/fs.sock,type=fs,tag=myfs,pcie_port=p0").unwrap();
        assert!(matches!(
            &v.device_type,
            VhostUserDeviceTypeCli::Fs { tag, .. } if tag == "myfs"
        ));
        assert_eq!(v.pcie_port.as_deref(), Some("p0"));

        // device_id with a bracketed queue_sizes list.
        let v = VhostUserCli::from_str("/run/x.sock,device_id=9,queue_sizes=[16,32]").unwrap();
        assert!(matches!(
            &v.device_type,
            VhostUserDeviceTypeCli::Other { device_id: 9, queue_sizes } if *queue_sizes == vec![16, 32]
        ));

        // Errors.
        assert!(VhostUserCli::from_str("/run/x.sock").is_err()); // neither type nor device_id
        assert!(VhostUserCli::from_str("/run/x.sock,type=blk,device_id=1").is_err()); // both
        assert!(VhostUserCli::from_str("/run/x.sock,type=fs").is_err()); // fs without tag
        assert!(VhostUserCli::from_str("/run/x.sock,type=zzz").is_err()); // unknown type
        assert!(VhostUserCli::from_str("/run/x.sock,type=blk,tag=t").is_err()); // tag on non-fs
        assert!(VhostUserCli::from_str("/run/x.sock,type=blk,queue_sizes=[1]").is_err()); // queue_sizes on non-device_id
        assert!(VhostUserCli::from_str("/run/x.sock,device_id=1,num_queues=2").is_err()); // num_queues on device_id
        assert!(VhostUserCli::from_str("/run/x.sock,device_id=1,queue_sizes=[]").is_err()); // empty list
        assert!(VhostUserCli::from_str("/run/x.sock,device_id=1").is_err()); // device_id without queue_sizes
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_vhost_vsock_cli() {
        let opt = Options::try_parse_from(["openvmm", "--virtio-vsock-vhost-cid", "3"]).unwrap();
        assert_eq!(opt.virtio_vsock_vhost_cid, Some(3));

        let opt =
            Options::try_parse_from(["openvmm", "--virtio-vsock-path", "/tmp/vsock"]).unwrap();
        assert_eq!(opt.virtio_vsock_path.as_deref(), Some("/tmp/vsock"));

        assert!(Options::try_parse_from(["openvmm", "--virtio-vsock-vhost-cid", "2"]).is_err());
        assert!(
            Options::try_parse_from([
                "openvmm",
                "--virtio-vsock-vhost-cid",
                "3",
                "--virtio-vsock-path",
                "/tmp/vsock",
            ])
            .is_err()
        );
    }

    #[test]
    fn test_virtio_vsock_bus_cli() {
        let opt = Options::try_parse_from(["openvmm", "--virtio-vsock-bus", "mmio"]).unwrap();
        assert_eq!(opt.virtio_vsock_bus, Some(VirtioBusCli::Mmio));

        let opt = Options::try_parse_from(["openvmm", "--virtio-vsock-bus", "pci"]).unwrap();
        assert_eq!(opt.virtio_vsock_bus, Some(VirtioBusCli::Pci));

        let opt = Options::try_parse_from(["openvmm", "--virtio-vsock-bus", "pcie"]).unwrap();
        assert_eq!(
            opt.virtio_vsock_bus,
            Some(VirtioBusCli::Pcie("vsock".to_string()))
        );

        let opt =
            Options::try_parse_from(["openvmm", "--virtio-vsock-bus", "pcie:custom"]).unwrap();
        assert_eq!(
            opt.virtio_vsock_bus,
            Some(VirtioBusCli::Pcie("custom".to_string()))
        );

        let opt =
            Options::try_parse_from(["openvmm", "--virtio-vsock-bus", "PCIE:custom"]).unwrap();
        assert_eq!(
            opt.virtio_vsock_bus,
            Some(VirtioBusCli::Pcie("custom".to_string()))
        );

        assert!(Options::try_parse_from(["openvmm", "--virtio-vsock-bus", "auto"]).is_err());
        assert!(Options::try_parse_from(["openvmm", "--virtio-vsock-bus", "vpci"]).is_err());
        assert!(Options::try_parse_from(["openvmm", "--virtio-vsock-bus", "pcie:"]).is_err());
        assert!(
            Options::try_parse_from(["openvmm", "--virtio-vsock-bus", "pcie:custom:extra"])
                .is_err()
        );

        let opt =
            Options::try_parse_from(["openvmm", "--virtio-rng", "--virtio-rng-bus", "pcie:custom"])
                .unwrap();
        assert_eq!(opt.virtio_rng_bus, VirtioBusCli::Pcie("custom".to_string()));
    }

    #[test]
    fn test_virtio_rtc_cli() {
        let opt = Options::try_parse_from(["openvmm"]).unwrap();
        assert!(opt.virtio_rtc.is_none());

        let opt =
            Options::try_parse_from(["openvmm", "--virtio-rtc", "--processors", "2"]).unwrap();
        assert_eq!(
            opt.virtio_rtc,
            Some(VirtioRtcCli {
                bus: VirtioBusCli::Auto
            })
        );

        let opt = Options::try_parse_from(["openvmm", "--virtio-rtc", "bus=pcie:rp0"]).unwrap();
        assert_eq!(
            opt.virtio_rtc,
            Some(VirtioRtcCli {
                bus: VirtioBusCli::Pcie("rp0".to_string())
            })
        );

        for value in ["mmio", "bus", "bus=", "bus=pcie:", "bus=pcie:rp0,bus=mmio"] {
            assert!(Options::try_parse_from(["openvmm", "--virtio-rtc", value]).is_err());
        }
    }

    #[test]
    fn test_nvme_controller_cli_pcie() {
        let c = NvmeControllerCli::from_str("id=nvme0,pcie_port=p0").unwrap();
        assert_eq!(c.id, "nvme0");
        assert_eq!(c.transport, NvmeControllerTransport::Pcie("p0".into()));
    }

    #[test]
    fn test_nvme_controller_cli_vpci_no_guid() {
        let c = NvmeControllerCli::from_str("id=nvme1,vpci").unwrap();
        assert_eq!(c.id, "nvme1");
        assert!(matches!(c.transport, NvmeControllerTransport::Vpci(None)));
        assert!(NvmeControllerCli::from_str("id=nvme1,vpci=").is_err());
    }

    #[test]
    fn test_nvme_controller_cli_vpci_with_guid() {
        let c = NvmeControllerCli::from_str("id=nvme2,vpci=008091f6-9688-497d-9091-af347dc9173c")
            .unwrap();
        assert_eq!(c.id, "nvme2");
        assert!(matches!(
            c.transport,
            NvmeControllerTransport::Vpci(Some(_))
        ));
    }

    #[test]
    fn test_nvme_controller_cli_errors() {
        // Missing id.
        assert!(NvmeControllerCli::from_str("pcie_port=p0").is_err());
        // Missing transport.
        assert!(NvmeControllerCli::from_str("id=nvme0").is_err());
        // Both transports.
        assert!(NvmeControllerCli::from_str("id=nvme0,pcie_port=p0,vpci").is_err());
        // Unknown option.
        assert!(NvmeControllerCli::from_str("id=nvme0,pcie_port=p0,foo=bar").is_err());
        // Empty id.
        assert!(NvmeControllerCli::from_str("id=,pcie_port=p0").is_err());
        // Empty pcie_port.
        assert!(NvmeControllerCli::from_str("id=nvme0,pcie_port=").is_err());
        // Invalid GUID.
        let err = NvmeControllerCli::from_str("id=nvme0,vpci=not-a-guid").unwrap_err();
        assert!(err.to_string().contains("invalid value for option 'vpci'"));
    }

    #[test]
    fn test_disk_cli_controller() {
        let d = DiskCli::from_str("file:disk.vhd,on=nvme0").unwrap();
        assert_eq!(d.controller.as_deref(), Some("nvme0"));
        assert_eq!(d.nsid, None);
    }

    #[test]
    fn test_disk_cli_serial() {
        let d = DiskCli::from_str("file:disk.vhd,serial=DATA-DISK").unwrap();
        assert_eq!(d.serial.as_deref(), Some("DATA-DISK"));
        assert!(DiskCli::from_str("file:disk.vhd,serial=").is_err());
        assert!(DiskCli::from_str("file:disk.vhd,serial=DATA[1]").is_err());
        assert!(DiskCli::from_str("file:disk.vhd,serial=DATA,DISK").is_err());
        assert!(DiskCli::from_str("file:disk.vhd,serial=DATA\u{1f}DISK").is_err());
        assert!(DiskCli::from_str("file:disk.vhd,serial=non-ascii-\u{e9}").is_err());
    }

    #[test]
    fn test_disk_cli_controller_with_nsid() {
        let d = DiskCli::from_str("file:disk.vhd,on=nvme0,nsid=3").unwrap();
        assert_eq!(d.controller.as_deref(), Some("nvme0"));
        assert_eq!(d.nsid, Some(3));
    }

    #[test]
    fn test_disk_cli_controller_errors() {
        // nsid without on.
        assert!(DiskCli::from_str("file:disk.vhd,nsid=1").is_err());
        // lun without on.
        assert!(DiskCli::from_str("file:disk.vhd,lun=0").is_err());
        // on with pcie_port.
        assert!(DiskCli::from_str("file:disk.vhd,on=nvme0,pcie_port=p0").is_err());
        // Empty controller name.
        assert!(DiskCli::from_str("file:disk.vhd,on=").is_err());
        // Invalid nsid.
        assert!(DiskCli::from_str("file:disk.vhd,on=nvme0,nsid=abc").is_err());
        // nsid and lun together.
        assert!(DiskCli::from_str("file:disk.vhd,on=c,nsid=1,lun=0").is_err());
    }

    #[test]
    fn test_disk_cli_controller_with_lun() {
        let d = DiskCli::from_str("file:disk.vhd,on=scsi0,lun=3").unwrap();
        assert_eq!(d.controller.as_deref(), Some("scsi0"));
        assert_eq!(d.lun, Some(3));
        assert_eq!(d.nsid, None);
    }

    #[test]
    fn test_scsi_controller_cli() {
        let c = ScsiControllerCli::from_str("id=scsi0").unwrap();
        assert_eq!(c.id, "scsi0");
        assert_eq!(c.sub_channels, 0);
    }

    #[test]
    fn test_scsi_controller_cli_with_sub_channels() {
        let c = ScsiControllerCli::from_str("id=scsi1,sub_channels=4").unwrap();
        assert_eq!(c.id, "scsi1");
        assert_eq!(c.sub_channels, 4);
    }

    #[test]
    fn test_scsi_controller_cli_errors() {
        // Missing id.
        assert!(ScsiControllerCli::from_str("sub_channels=4").is_err());
        // Empty id.
        assert!(ScsiControllerCli::from_str("id=").is_err());
        // Unknown option.
        assert!(ScsiControllerCli::from_str("id=scsi0,foo=bar").is_err());
        // Invalid sub_channels.
        assert!(ScsiControllerCli::from_str("id=scsi0,sub_channels=abc").is_err());
    }

    #[test]
    fn test_disk_cli_relay() {
        let d = DiskCli::from_str("file:disk.vhd,on=src,relay=tgt").unwrap();
        assert_eq!(d.relay.as_ref().unwrap().0, "tgt");
        assert_eq!(d.relay.as_ref().unwrap().1, None);
    }

    #[test]
    fn test_disk_cli_relay_with_location() {
        let d = DiskCli::from_str("file:disk.vhd,on=src,relay=tgt:3").unwrap();
        assert_eq!(d.relay.as_ref().unwrap().0, "tgt");
        assert_eq!(d.relay.as_ref().unwrap().1, Some(3));
    }

    #[test]
    fn test_disk_cli_relay_errors() {
        // relay without on.
        assert!(DiskCli::from_str("file:disk.vhd,relay=tgt").is_err());
        // relay with uh.
        assert!(DiskCli::from_str("file:disk.vhd,on=src,relay=tgt,uh").is_err());
        // relay with invalid location.
        assert!(DiskCli::from_str("file:disk.vhd,on=src,relay=tgt:abc").is_err());
        // empty relay.
        assert!(DiskCli::from_str("file:disk.vhd,on=src,relay=").is_err());
    }

    #[test]
    fn test_nvme_controller_cli_vtl2() {
        let c = NvmeControllerCli::from_str("id=nvme0,vpci,vtl2").unwrap();
        assert_eq!(c.vtl, DeviceVtl::Vtl2);
    }

    #[test]
    fn test_scsi_controller_cli_vtl2() {
        let c = ScsiControllerCli::from_str("id=scsi0,vtl2").unwrap();
        assert_eq!(c.vtl, DeviceVtl::Vtl2);
    }

    #[test]
    fn test_openhcl_controller_cli() {
        let c = OpenhclControllerCli::from_str("id=vtl0-scsi,type=scsi").unwrap();
        assert_eq!(c.id, "vtl0-scsi");
        assert_eq!(c.controller_type, OpenhclControllerType::Scsi);
        assert_eq!(c.guid, None);
    }

    #[test]
    fn test_openhcl_controller_cli_nvme_with_guid() {
        let c = OpenhclControllerCli::from_str(
            "id=vtl0-nvme,type=nvme,guid=09a59b81-2bf6-4164-81d7-3a0dc977ba65",
        )
        .unwrap();
        assert_eq!(c.controller_type, OpenhclControllerType::Nvme);
        assert!(c.guid.is_some());
    }

    #[test]
    fn test_openhcl_controller_cli_errors() {
        // Missing id.
        assert!(OpenhclControllerCli::from_str("type=scsi").is_err());
        // Missing type.
        assert!(OpenhclControllerCli::from_str("id=foo").is_err());
        // Invalid type.
        assert!(OpenhclControllerCli::from_str("id=foo,type=ide").is_err());
        // Invalid guid.
        assert!(OpenhclControllerCli::from_str("id=foo,type=scsi,guid=bad").is_err());
    }

    #[test]
    fn test_parse_vp_list() {
        use vmm_cli::BracketRangeList;

        let parse = |s: &str| {
            s.parse::<BracketRangeList>()
                .and_then(|v| v.expand_below(1024))
        };

        // Individual indices.
        assert_eq!(parse("[0,1,2,3]").unwrap(), vec![0, 1, 2, 3]);

        // Single index.
        assert_eq!(parse("[5]").unwrap(), vec![5]);

        // Dash range.
        assert_eq!(parse("[0-3]").unwrap(), vec![0, 1, 2, 3]);

        // Mixed indices and ranges.
        assert_eq!(parse("[0,1,4-6,10]").unwrap(), vec![0, 1, 4, 5, 6, 10]);

        // Whitespace tolerance.
        assert_eq!(parse("[0, 1, 2-4]").unwrap(), vec![0, 1, 2, 3, 4]);

        // Missing brackets.
        assert!(parse("0,1,2").is_err());
        assert!(parse("0-3").is_err());

        // Inverted range.
        assert!(parse("[3-0]").is_err());

        // Non-numeric.
        assert!(parse("[a,b]").is_err());
    }

    #[test]
    fn test_parse_numa_node() {
        use super::parse_numa_node;

        // Basic node with size only.
        let n = parse_numa_node("size=2G").unwrap();
        assert_eq!(
            n.memory.size,
            Some(vmm_cli::MemorySize(2 * 1024 * 1024 * 1024))
        );
        assert!(n.vps.is_none());
        assert!(n.host_numa_node.is_none());

        // Node with bracket VP list.
        let n = parse_numa_node("size=1G,vps=[0,1,2,3]").unwrap();
        assert_eq!(n.vps.unwrap().expand_below(1024).unwrap(), [0, 1, 2, 3]);

        // Node with VP range in brackets.
        let n = parse_numa_node("size=1G,vps=[0-3]").unwrap();
        assert_eq!(n.vps.unwrap().expand_below(1024).unwrap(), [0, 1, 2, 3]);

        // Node with host_numa_node.
        let n = parse_numa_node("size=1G,host_numa_node=1").unwrap();
        assert_eq!(n.host_numa_node, Some(1));

        // All options together.
        let n = parse_numa_node("size=1G,vps=[0,1],host_numa_node=0,hugepages=on").unwrap();
        assert_eq!(n.vps.unwrap().expand_below(1024).unwrap(), [0, 1]);
        assert_eq!(n.host_numa_node, Some(0));
        assert!(n.memory.hugepages);

        // Missing size.
        assert!(parse_numa_node("vps=[0,1]").is_err());

        // Bare vps without brackets.
        assert!(parse_numa_node("size=1G,vps=0,1").is_err());

        // Duplicate vps.
        assert!(parse_numa_node("size=1G,vps=[0],vps=[1]").is_err());

        // `file` is rejected for NUMA nodes.
        assert!(parse_numa_node("size=1G,file=/tmp/x").is_err());

        // Empty vps=[] for memory-only node.
        let n = parse_numa_node("size=1G,vps=[]").unwrap();
        assert!(n.vps.unwrap().0.is_empty());
    }

    #[test]
    fn test_parse_numa_distance() {
        use super::parse_numa_distance;

        let d = parse_numa_distance("0:1:20").unwrap();
        assert_eq!(d.src, 0);
        assert_eq!(d.dst, 1);
        assert_eq!(d.distance, 20);

        // Self-distance.
        let d = parse_numa_distance("0:0:10").unwrap();
        assert_eq!(d.distance, 10);

        // Distance below minimum.
        assert!(parse_numa_distance("0:1:5").is_err());

        // Wrong format.
        assert!(parse_numa_distance("0:1").is_err());
        assert!(parse_numa_distance("0:1:20:extra").is_err());
    }

    #[cfg(guest_arch = "aarch64")]
    #[test]
    fn test_smmu_cli_from_str() {
        // Minimal: only rc=, sizing policies default to auto, accel off.
        let s = SmmuCli::from_str("rc=pcie0").unwrap();
        assert_eq!(s.rc_name, "pcie0");
        assert!(!s.accel);
        assert!(matches!(s.oas, SmmuOasCli::Auto));
        assert!(matches!(s.ssidsize, SmmuSsidSizeCli::Auto));

        // accel flag.
        let s = SmmuCli::from_str("rc=pcie0,accel").unwrap();
        assert_eq!(s.rc_name, "pcie0");
        assert!(s.accel);
        assert!(matches!(s.oas, SmmuOasCli::Auto));
        assert!(matches!(s.ssidsize, SmmuSsidSizeCli::Auto));

        // Explicit oas=auto.
        let s = SmmuCli::from_str("rc=pcie0,oas=auto").unwrap();
        assert!(matches!(s.oas, SmmuOasCli::Auto));

        // Fixed oas.
        let s = SmmuCli::from_str("rc=pcie0,oas=52").unwrap();
        assert!(matches!(s.oas, SmmuOasCli::Fixed(52)));

        // All keys/flags together, order independent.
        let s = SmmuCli::from_str("ssidsize=12,oas=48,accel,rc=pcie1").unwrap();
        assert_eq!(s.rc_name, "pcie1");
        assert!(s.accel);
        assert!(matches!(s.oas, SmmuOasCli::Fixed(48)));
        assert!(matches!(s.ssidsize, SmmuSsidSizeCli::Fixed(12)));

        // Missing required rc=.
        assert!(SmmuCli::from_str("accel").is_err());
        assert!(SmmuCli::from_str("oas=52").is_err());

        // Empty rc= value.
        assert!(SmmuCli::from_str("rc=").is_err());

        // Duplicate rc= key.
        assert!(SmmuCli::from_str("rc=pcie0,rc=pcie1").is_err());

        // Non-numeric oas value.
        assert!(SmmuCli::from_str("rc=pcie0,oas=big").is_err());

        // Unknown key.
        assert!(SmmuCli::from_str("rc=pcie0,foo=bar").is_err());

        // Unknown flag.
        assert!(SmmuCli::from_str("rc=pcie0,turbo").is_err());
    }

    #[cfg(guest_arch = "aarch64")]
    #[test]
    fn test_smmu_cli_ssidsize() {
        for accel in ["", ",accel"] {
            let s = SmmuCli::from_str(&format!("rc=pcie0,ssidsize=auto{accel}")).unwrap();
            assert!(matches!(s.ssidsize, SmmuSsidSizeCli::Auto));

            // Device configuration validates supported widths, not the parser.
            for bits in [0, 14, 20, 21, 255] {
                let s = SmmuCli::from_str(&format!("rc=pcie0,ssidsize={bits}{accel}")).unwrap();
                assert!(matches!(s.ssidsize, SmmuSsidSizeCli::Fixed(n) if n == bits));
            }
        }

        for value in ["256", "-1", "1.5", "", "big", "AUTO"] {
            assert!(
                SmmuCli::from_str(&format!("rc=pcie0,ssidsize={value}")).is_err(),
                "accepted invalid ssidsize={value}"
            );
        }
        assert!(SmmuCli::from_str("ssidsize=12").is_err());
        assert!(SmmuCli::from_str("rc=pcie0,ssidsize=auto,ssidsize=12").is_err());
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Block I/O performance test via fio.
//!
//! Boots a minimal Linux VM (linux_direct, pipette as PID 1) with a data disk
//! and a read-only virtio-blk device carrying an erofs image with fio
//! pre-installed. Measures sequential/random read/write bandwidth (MiB/s) and
//! IOPS across multiple iterations. Uses warm mode: the VM is booted once and
//! reused for all iterations.
//!
//! Supports both virtio-blk and storvsc (synthetic SCSI) disk backends.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

use crate::report::MetricResult;
use anyhow::Context as _;
use petri::pipette::cmd;
use petri::qemu::devices::VirtioBlkBacking;
use petri_artifacts_common::tags::MachineArch;
use std::path::Path;
use std::path::PathBuf;
use vm_resource::IntoResource;

pub const GUEST_VPS: u32 = 2;
pub const GUEST_MEMORY_MIB: u64 = 1024;

/// Which disk backend to use for the fio test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum DiskBackend {
    /// Virtio-blk via PCIe (virtio-pci).
    #[value(name = "virtio-blk")]
    VirtioBlk,
    /// Synthetic SCSI (storvsc).
    Storvsc,
}

impl std::fmt::Display for DiskBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use clap::ValueEnum;
        f.write_str(self.to_possible_value().unwrap().get_name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum DiskWorkload {
    Read,
    Write,
    Randread,
    Randwrite,
}

impl DiskWorkload {
    fn fio_mode(self) -> (&'static str, &'static str) {
        match self {
            Self::Read => ("read", "read"),
            Self::Write => ("write", "write"),
            Self::Randread => ("randread", "read"),
            Self::Randwrite => ("randwrite", "write"),
        }
    }
}

impl std::fmt::Display for DiskWorkload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.fio_mode().0)
    }
}

fn validate_workloads(workloads: &[DiskWorkload]) -> anyhow::Result<()> {
    for (index, workload) in workloads.iter().enumerate() {
        anyhow::ensure!(
            !workloads[..index].contains(workload),
            "--disk-workloads contains duplicate workload '{}'",
            workload.fio_mode().0
        );
    }
    Ok(())
}

/// Options controlling host data disk preparation before booting the VM.
#[derive(Debug, Clone, Copy)]
struct PrepareOptions {
    size_bytes: u64,
    reuse: bool,
    direct: bool,
}

/// Strategy for preparing a host data disk before booting the VM.
trait PrepareDisk {
    fn ensure_direct_supported(&self, reuse: bool) -> anyhow::Result<()>;
    fn create(&self, path: &Path, size_bytes: u64) -> anyhow::Result<()>;
    fn validate_existing(&self, path: &Path, expected_size_bytes: u64) -> anyhow::Result<()>;

    fn prepare(&self, path: &Path, options: PrepareOptions) -> anyhow::Result<()> {
        if options.direct {
            self.ensure_direct_supported(options.reuse)?;
        }
        if options.reuse {
            self.validate_existing(path, options.size_bytes)
        } else {
            self.create(path, options.size_bytes)
        }
    }
}

struct RawDisk;

impl PrepareDisk for RawDisk {
    fn ensure_direct_supported(&self, _reuse: bool) -> anyhow::Result<()> {
        anyhow::ensure!(
            cfg!(target_os = "linux"),
            "direct I/O is only supported on Linux for raw data disks"
        );
        Ok(())
    }

    fn create(&self, path: &Path, size_bytes: u64) -> anyhow::Result<()> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .with_context(|| format!("failed to create data disk at {}", path.display()))?;
        file.set_len(size_bytes)
            .with_context(|| format!("failed to set data disk size to {size_bytes} bytes"))
    }

    fn validate_existing(&self, path: &Path, expected_size_bytes: u64) -> anyhow::Result<()> {
        let metadata = std::fs::metadata(path)
            .with_context(|| format!("failed to inspect data disk at {}", path.display()))?;
        anyhow::ensure!(
            metadata.is_file() && metadata.len() == expected_size_bytes,
            "reused data disk must be a regular file of {expected_size_bytes} bytes"
        );
        Ok(())
    }
}

/// Host data disk preparer selected from a file path to match
/// `openvmm_helpers::disk::open_disk_type`.
enum HostDisk {
    Raw(RawDisk),
    #[cfg(windows)]
    Virtual(windows::VirtualDisk),
    #[cfg(windows)]
    Physical(windows::PhysicalDisk),
    #[cfg(target_os = "linux")]
    BlockDevice(linux::BlockDevice),
}

#[cfg(not(any(windows, target_os = "linux")))]
impl HostDisk {
    fn from_raw_path(_path: &Path) -> anyhow::Result<Self> {
        Ok(Self::Raw(RawDisk))
    }
}

impl TryFrom<&Path> for HostDisk {
    type Error = anyhow::Error;

    fn try_from(path: &Path) -> anyhow::Result<Self> {
        use openvmm_helpers::disk::DiskFormat;

        match DiskFormat::from(path) {
            #[cfg(windows)]
            DiskFormat::Vhd => Ok(Self::Virtual(windows::VirtualDisk::vhd())),
            #[cfg(windows)]
            DiskFormat::Vhdx => Ok(Self::Virtual(windows::VirtualDisk::vhdx())),
            #[cfg(not(windows))]
            format @ (DiskFormat::Vhd | DiskFormat::Vhdx) => {
                let ext = match format {
                    DiskFormat::Vhd => "vhd",
                    DiskFormat::Vhdx => "vhdx",
                    _ => unreachable!(),
                };
                anyhow::bail!(
                    ".{ext} data disks are only supported on Windows (via Win32 CreateVirtualDisk / VHDMP)"
                );
            }
            DiskFormat::Vmdk | DiskFormat::Vmgs | DiskFormat::Iso => {
                anyhow::bail!("unsupported data disk format at {}", path.display());
            }
            DiskFormat::Raw => Self::from_raw_path(path),
        }
    }
}

impl HostDisk {
    fn as_preparer(&self) -> &dyn PrepareDisk {
        match self {
            Self::Raw(disk) => disk,
            #[cfg(windows)]
            Self::Virtual(disk) => disk,
            #[cfg(windows)]
            Self::Physical(disk) => disk,
            #[cfg(target_os = "linux")]
            Self::BlockDevice(disk) => disk,
        }
    }

    fn prepare(&self, path: &Path, options: PrepareOptions) -> anyhow::Result<()> {
        self.as_preparer().prepare(path, options)
    }
}

/// Block I/O test via fio.
pub struct DiskIoTest {
    /// Installed QEMU executable, or `None` for OpenVMM.
    pub qemu: Option<PathBuf>,
    /// Print guest diagnostics.
    pub diag: bool,
    /// Which disk backend to test.
    pub backend: DiskBackend,
    /// Path to a data disk file on the host (raw file, or `.vhdx`/`.vhd` on
    /// Windows), or `None` for a RAM-backed disk. File-backed gives realistic
    /// latency on fast storage; RAM-backed isolates the virtio/storvsc overhead
    /// without host filesystem noise.
    pub data_disk: Option<PathBuf>,
    /// Data disk size in GiB.
    pub data_disk_size_gib: u64,
    /// If set, record per-phase perf traces in this directory.
    pub perf_dir: Option<PathBuf>,
    pub io_depth: u32,
    pub block_size_kib: u32,
    pub direct: bool,
    pub runtime_secs: u32,
    pub ramp_secs: u32,
    /// Raw fio output, including latency distributions and achieved queue depth.
    pub fio_output_dir: PathBuf,
    pub workloads: Vec<DiskWorkload>,
    pub reuse: bool,
    pub cpu: Option<u32>,
}

/// State kept across warm iterations.
pub struct DiskIoTestState {
    vm: DiskIoVm,
    agent: petri::pipette::PipetteClient,
    /// Guest device path for the data disk (e.g. "/dev/vda" or "/dev/sdb").
    disk_device: String,
    iteration: u32,
}

enum DiskIoVm {
    OpenVmm(Box<petri::PetriVm<petri::openvmm::OpenVmmPetriBackend>>),
    Qemu(Box<petri::PetriVm<petri::qemu::QemuPetriBackend>>),
}

impl DiskIoTestState {
    pub fn qemu_command(&mut self) -> Option<Vec<String>> {
        match &mut self.vm {
            DiskIoVm::Qemu(vm) => Some(vm.backend().command().to_vec()),
            DiskIoVm::OpenVmm(_) => None,
        }
    }
}

fn build_firmware(resolver: &petri::ArtifactResolver<'_>) -> petri::Firmware {
    petri::Firmware::linux_direct(resolver, MachineArch::host(), None)
}

fn require_petritools_erofs(
    resolver: &petri::ArtifactResolver<'_>,
) -> petri_artifacts_core::ResolvedArtifact {
    use petri_artifacts_vmm_test::artifacts::petritools::*;
    match MachineArch::host() {
        MachineArch::X86_64 => resolver.require(PETRITOOLS_EROFS_X64).erase(),
        MachineArch::Aarch64 => resolver.require(PETRITOOLS_EROFS_AARCH64).erase(),
    }
}

/// Register artifacts needed by the disk I/O test.
pub fn register_artifacts(resolver: &petri::ArtifactResolver<'_>) {
    let firmware = build_firmware(resolver);
    petri::PetriVmArtifacts::<petri::openvmm::OpenVmmPetriBackend>::new(
        resolver,
        firmware,
        MachineArch::host(),
        true,
    );
    require_petritools_erofs(resolver);
}

fn build_qemu_firmware(resolver: &petri::ArtifactResolver<'_>) -> petri::Firmware {
    match MachineArch::host() {
        MachineArch::X86_64 => petri::Firmware::linux_direct_bzimage(resolver),
        MachineArch::Aarch64 => build_firmware(resolver),
    }
}

fn qemu_artifacts(
    resolver: &petri::ArtifactResolver<'_>,
    binary: &Path,
) -> Option<petri::PetriVmArtifacts<petri::qemu::QemuPetriBackend>> {
    petri::PetriVmArtifacts::new_with_backend(
        resolver,
        build_qemu_firmware(resolver),
        MachineArch::host(),
        true,
        petri::qemu::QemuPetriBackend::from_binary(binary.to_owned()),
    )
}

/// Register only guest artifacts; QEMU is supplied by the caller, not downloaded.
pub fn register_qemu_artifacts(resolver: &petri::ArtifactResolver<'_>) {
    build_qemu_firmware(resolver);
    petri::disk_image::AgentImage::new(petri_artifacts_common::tags::OsFlavor::Linux)
        .with_pipette(resolver, MachineArch::host());
    require_petritools_erofs(resolver);
}

fn qemu_tools_disk(path: PathBuf) -> petri::qemu::devices::DeviceConfig {
    qemu_disk_config(
        "tools",
        VirtioBlkBacking::File {
            path,
            read_only: true,
            direct: false,
        },
    )
}

fn qemu_data_disk(path: PathBuf, direct: bool) -> petri::qemu::devices::DeviceConfig {
    qemu_disk_config(
        "data",
        VirtioBlkBacking::File {
            path,
            read_only: false,
            direct,
        },
    )
}

fn qemu_disk_config(name: &str, backing: VirtioBlkBacking) -> petri::qemu::devices::DeviceConfig {
    use petri::qemu::devices::DeviceConfig;
    use petri::qemu::devices::VirtioBlkDeviceConfig;
    use petri::qemu::devices::VirtioBlkOptions;
    DeviceConfig::VirtioBlk(VirtioBlkDeviceConfig {
        name: name.into(),
        backing,
        vfio: false,
        options: VirtioBlkOptions {
            packed: Some(true),
            queue_size: Some(256),
            num_queues: Some(1),
            request_merging: Some(false),
            disable_legacy: Some(true),
            iommu_platform: Some(false),
            logical_block_size: Some(512),
            physical_block_size: Some(4096),
        },
    })
}

/// GUID for the data disk SCSI controller (used for storvsc backend).
const DATA_DISK_SCSI_CONTROLLER: guid::Guid = guid::guid!("f47ac10b-58cc-4372-a567-0e02b2c3d479");

impl crate::harness::WarmPerfTest for DiskIoTest {
    type State = DiskIoTestState;

    fn name(&self) -> &str {
        match self.backend {
            DiskBackend::VirtioBlk => "disk_io_virtioblk",
            DiskBackend::Storvsc => "disk_io_storvsc",
        }
    }

    fn warmup_iterations(&self) -> u32 {
        1
    }

    async fn setup(
        &self,
        resolver: &petri::ArtifactResolver<'_>,
        driver: &pal_async::DefaultDriver,
    ) -> anyhow::Result<DiskIoTestState> {
        anyhow::ensure!(
            self.data_disk_size_gib > 0,
            "data_disk_size_gib must be greater than 0"
        );
        let disk_size_bytes = self
            .data_disk_size_gib
            .checked_mul(1024 * 1024 * 1024)
            .context("data_disk_size_gib overflow")?;
        validate_workloads(&self.workloads)?;
        std::fs::create_dir_all(&self.fio_output_dir)?;

        // Prepare the data disk file if using file-backed storage.
        if let Some(path) = &self.data_disk {
            HostDisk::try_from(path.as_path())?.prepare(
                path,
                PrepareOptions {
                    size_bytes: disk_size_bytes,
                    reuse: self.reuse,
                    direct: self.direct,
                },
            )?;
        } else {
            tracing::info!(
                size_gib = self.data_disk_size_gib,
                "using RAM-backed data disk (numbers reflect virtio/storvsc overhead, not host I/O)"
            );
        }

        let (vm, agent) = if let Some(binary) = &self.qemu {
            let artifacts = qemu_artifacts(resolver, binary)
                .context("firmware/arch not compatible with QEMU backend")?;
            let tools = require_petritools_erofs(resolver).get().to_owned();
            let data = self
                .data_disk
                .clone()
                .context("QEMU requires a data file")?;
            let console = match MachineArch::host() {
                MachineArch::X86_64 => "ttyS0",
                MachineArch::Aarch64 => "ttyAMA0",
            };
            let kernel_args = format!("console={console} panic=-1 quiet");
            let direct = self.direct;
            let builder =
                petri::PetriVmBuilder::minimal("disk_io", &crate::log_source(), artifacts, driver)?
                    .with_processor_topology(petri::ProcessorTopology {
                        vp_count: GUEST_VPS,
                        ..Default::default()
                    })
                    .with_memory(petri::MemoryConfig {
                        startup_bytes: GUEST_MEMORY_MIB * petri::SIZE_1_MB,
                        ..Default::default()
                    })
                    .without_screenshots()
                    .modify_backend(move |config| {
                        config
                            .with_kvm()
                            .with_kernel_command_line(kernel_args)
                            .with_devices([qemu_tools_disk(tools), qemu_data_disk(data, direct)])
                    });
            let (mut vm, agent) = builder.run().await.context("failed to boot QEMU VM")?;
            std::fs::write(
                self.fio_output_dir.join("qemu-command.json"),
                serde_json::to_vec_pretty(vm.backend().command())?,
            )
            .context("failed to record QEMU command")?;
            (DiskIoVm::Qemu(Box::new(vm)), agent)
        } else {
            let firmware = build_firmware(resolver);

            let artifacts = petri::PetriVmArtifacts::<petri::openvmm::OpenVmmPetriBackend>::new(
                resolver,
                firmware,
                MachineArch::host(),
                true,
            )
            .context("firmware/arch not compatible with OpenVMM backend")?;

            let log_source = crate::log_source();

            // Open the perf rootfs erofs image for the virtio-blk device.
            let erofs_path = require_petritools_erofs(resolver);
            let erofs_file = fs_err::File::open(&erofs_path)?;

            let mut builder =
                petri::PetriVmBuilder::minimal("disk_io", &log_source, artifacts, driver)?
                    .with_processor_topology(petri::ProcessorTopology {
                        vp_count: GUEST_VPS,
                        ..Default::default()
                    })
                    .with_memory(petri::MemoryConfig {
                        startup_bytes: GUEST_MEMORY_MIB * petri::SIZE_1_MB,
                        ..Default::default()
                    });

            // Attach erofs + data disk and NIC. Only one modify_backend() call is
            // allowed, so combine all device setup in a single call. Open the data
            // disk via `open_disk_type` for both transports so virtio-blk and
            // storvsc mirror OpenVMM's disk configuration (including `--disk-direct`).
            let disk = make_disk_resource(&self.data_disk, disk_size_bytes, self.direct)
                .await
                .context("failed to create data disk resource")?;
            match self.backend {
                DiskBackend::VirtioBlk => {
                    builder = builder.modify_backend(move |b| {
                        b.with_nic()
                            .with_pcie_root_topology(1, 1, 2)
                            .with_custom_config(|c| {
                                use disk_backend_resources::FileDiskHandle;
                                use openvmm_defs::config::PcieDeviceConfig;

                                // erofs image on port 0
                                c.pcie_devices.push(PcieDeviceConfig {
                                    port_name: "s0rc0rp0".into(),
                                    resource: virtio_resources::VirtioPciDeviceHandle(
                                        virtio_resources::blk::VirtioBlkHandle {
                                            disk: FileDiskHandle(erofs_file.into()).into_resource(),
                                            read_only: true,
                                            serial: None,
                                            options: Default::default(),
                                        }
                                        .into_resource(),
                                    )
                                    .into_resource(),
                                });
                                // data disk on port 1
                                c.pcie_devices.push(PcieDeviceConfig {
                                    port_name: "s0rc0rp1".into(),
                                    resource: virtio_resources::VirtioPciDeviceHandle(
                                        virtio_resources::blk::VirtioBlkHandle {
                                            disk,
                                            read_only: false,
                                            serial: None,
                                            options: Default::default(),
                                        }
                                        .into_resource(),
                                    )
                                    .into_resource(),
                                });
                            })
                    });
                }
                DiskBackend::Storvsc => {
                    builder = builder.modify_backend(move |b| {
                        b.with_nic()
                            .with_pcie_root_topology(1, 1, 1)
                            .with_custom_config(|c| {
                                use disk_backend_resources::FileDiskHandle;
                                use openvmm_defs::config::DeviceVtl;
                                use openvmm_defs::config::PcieDeviceConfig;
                                use scsidisk_resources::SimpleScsiDiskHandle;
                                use storvsp_resources::ScsiControllerHandle;
                                use storvsp_resources::ScsiDeviceAndPath;
                                use storvsp_resources::ScsiPath;

                                // erofs image on a PCIe root port
                                c.pcie_devices.push(PcieDeviceConfig {
                                    port_name: "s0rc0rp0".into(),
                                    resource: virtio_resources::VirtioPciDeviceHandle(
                                        virtio_resources::blk::VirtioBlkHandle {
                                            disk: FileDiskHandle(erofs_file.into()).into_resource(),
                                            read_only: true,
                                            serial: None,
                                            options: Default::default(),
                                        }
                                        .into_resource(),
                                    )
                                    .into_resource(),
                                });

                                c.vmbus_devices.push((
                                    DeviceVtl::Vtl0,
                                    ScsiControllerHandle {
                                        instance_id: DATA_DISK_SCSI_CONTROLLER,
                                        max_sub_channel_count: 1,
                                        io_queue_depth: None,
                                        devices: vec![ScsiDeviceAndPath {
                                            path: ScsiPath {
                                                path: 0,
                                                target: 0,
                                                lun: 0,
                                            },
                                            device: SimpleScsiDiskHandle {
                                                disk,
                                                read_only: false,
                                                parameters: Default::default(),
                                            }
                                            .into_resource(),
                                        }],
                                        requests: None,
                                        poll_mode_queue_depth: None,
                                    }
                                    .into_resource(),
                                ));
                            })
                    });
                }
            }

            if !self.diag {
                builder = builder.without_screenshots();
            } else {
                builder = builder.with_serial_output();
            }

            let (vm, agent) = builder.run().await.context("failed to boot minimal VM")?;
            (DiskIoVm::OpenVmm(Box::new(vm)), agent)
        };

        // Mount the erofs image and prepare chroot (fio is pre-installed).
        agent
            .mount("/dev/vda", "/perf", "erofs", 1 /* MS_RDONLY */, true)
            .await
            .context("failed to mount erofs on /dev/vda")?;
        agent
            .prepare_chroot("/perf")
            .await
            .context("failed to prepare chroot at /perf")?;

        // Discover the data disk device.
        let disk_device = discover_data_disk(&agent, self.backend)
            .await
            .context("failed to discover data disk device")?;
        tracing::info!(disk_device = %disk_device, backend = ?self.backend, "discovered data disk");

        // Write the entire disk before reading it: sparse holes and unwritten
        // extents do not measure storage read performance.
        if !self.reuse {
            let mut sh = agent.unix_shell();
            sh.chroot("/perf");
            let json = cmd!(sh, "fio --name=initialize --filename={disk_device} --rw=write --bs=1m --ioengine=io_uring --direct=1 --iodepth=32 --end_fsync=1 --output-format=json")
                .read()
                .await
                .context("failed to initialize data disk")?;
            parse_fio_output(&json)?;
            std::fs::write(self.fio_output_dir.join("initialize.json"), &json)?;
        }
        tracing::info!(
            io_depth = self.io_depth,
            block_size_kib = self.block_size_kib,
            host_direct = self.direct,
            runtime_secs = self.runtime_secs,
            ramp_secs = self.ramp_secs,
            reuse = self.reuse,
            cpu = self.cpu,
            "prepared disk benchmark"
        );

        Ok(DiskIoTestState {
            vm,
            agent,
            disk_device,
            iteration: 0,
        })
    }

    async fn run_once(&self, state: &mut DiskIoTestState) -> anyhow::Result<Vec<MetricResult>> {
        let mut metrics = Vec::new();
        let label = self.backend;
        let pid = match &mut state.vm {
            DiskIoVm::OpenVmm(vm) => vm.backend().pid(),
            DiskIoVm::Qemu(vm) => vm.backend().pid(),
        };
        let mut recorder = crate::harness::PerfRecorder::new(self.perf_dir.as_deref(), pid)?;
        let dev = &state.disk_device;
        state.iteration += 1;

        // For sequential modes we only extract BW; for random modes we extract
        // both BW and IOPS from a single fio run to avoid redundant work.
        for workload in &self.workloads {
            let (rw_mode, field) = workload.fio_mode();
            let is_random = rw_mode.starts_with("rand");
            let phase = if is_random {
                rw_mode.strip_prefix("rand").unwrap()
            } else {
                rw_mode
            };
            let prefix = if is_random { "rand" } else { "seq" };

            let perf_label = format!("fio_{label}_{prefix}_{phase}_{}", state.iteration);
            recorder.start(&perf_label)?;

            let json = run_fio_job(&state.agent, dev, rw_mode, self)
                .await
                .with_context(|| format!("fio {rw_mode} failed"))?;

            recorder.stop()?;
            std::fs::write(
                self.fio_output_dir
                    .join(format!("{:03}-{rw_mode}.json", state.iteration)),
                &json,
            )?;
            let output = parse_fio_output(&json)?;

            let bw_name = format!("fio_{label}_{prefix}_{phase}_bw");
            metrics.push(parse_fio_bw(&json, &bw_name, field)?);
            for percentile in ["50.000000", "99.000000", "99.900000"] {
                metrics.push(MetricResult {
                    name: format!("fio_{label}_{prefix}_{phase}_p{percentile}_latency"),
                    unit: "us".into(),
                    value: parse_fio_latency(&output, field, percentile)?,
                });
            }

            if is_random {
                let iops_name = format!("fio_{label}_{prefix}_{phase}_iops");
                metrics.push(parse_fio_iops(&json, &iops_name, field)?);
            }
        }

        let sh = state.agent.unix_shell();
        let interrupts = cmd!(sh, "cat /proc/interrupts")
            .read()
            .await
            .context("failed to capture guest interrupt routing")?;
        std::fs::write(
            self.fio_output_dir
                .join(format!("{:03}-interrupts.txt", state.iteration)),
            interrupts,
        )?;
        Ok(metrics)
    }

    async fn teardown(&self, state: DiskIoTestState) -> anyhow::Result<()> {
        state.agent.power_off().await?;
        match state.vm {
            DiskIoVm::OpenVmm(vm) => (*vm).wait_for_clean_teardown().await?,
            DiskIoVm::Qemu(vm) => (*vm).wait_for_clean_teardown().await?,
        }
        Ok(())
    }
}

/// Create a disk resource from either a file path or a RAM-backed disk.
async fn make_disk_resource(
    path: &Option<PathBuf>,
    size_bytes: u64,
    direct: bool,
) -> anyhow::Result<vm_resource::Resource<vm_resource::kind::DiskHandleKind>> {
    match path {
        Some(p) => openvmm_helpers::disk::open_disk_type(
            p,
            openvmm_helpers::disk::OpenDiskOptions {
                read_only: false,
                direct,
            },
        )
        .await
        .with_context(|| format!("failed to open data disk at {}", p.display())),
        None => {
            use disk_backend_resources::LayeredDiskHandle;
            use disk_backend_resources::layer::RamDiskLayerHandle;
            Ok(LayeredDiskHandle::single_layer(RamDiskLayerHandle {
                len: Some(size_bytes),
                sector_size: None,
            })
            .into_resource())
        }
    }
}

/// Discover the data disk device path in the guest.
///
/// For virtio-blk, the device appears as /dev/vda (first virtio-blk device).
/// For storvsc, the device is located via the controller's VMBus instance GUID
/// in sysfs, which is stable regardless of device enumeration order.
async fn discover_data_disk(
    agent: &petri::pipette::PipetteClient,
    backend: DiskBackend,
) -> anyhow::Result<String> {
    let sh = agent.unix_shell();

    match backend {
        DiskBackend::VirtioBlk => {
            // /dev/vda is the erofs image, the data disk is /dev/vdb.
            let blocks = cmd!(sh, "ls /sys/block")
                .read()
                .await
                .context("failed to list /sys/block")?;

            tracing::debug!(blocks = %blocks, "guest block devices");

            // The data disk is the second virtio-blk device (vdb).
            if blocks.split_whitespace().any(|d| d == "vdb") {
                Ok("/dev/vdb".to_string())
            } else {
                anyhow::bail!("data disk /dev/vdb not found in guest; found: {blocks}")
            }
        }
        DiskBackend::Storvsc => {
            // Discover the data disk by controller GUID via sysfs, which is
            // stable regardless of device enumeration order.
            let guid = DATA_DISK_SCSI_CONTROLLER;
            let list_cmd =
                format!("ls -d /sys/bus/vmbus/devices/{guid}/host*/target*/*:0:0:0/block/sd*");
            let path = cmd!(sh, "sh -c {list_cmd}")
                .read()
                .await
                .with_context(|| format!("no SCSI data disk found for controller {guid}"))?;
            let dev = path
                .lines()
                .next()
                .and_then(|l| l.rsplit('/').next())
                .context("failed to parse device name from sysfs")?;
            Ok(format!("/dev/{dev}"))
        }
    }
}

/// Run a single fio job and return the raw JSON output.
async fn run_fio_job(
    agent: &petri::pipette::PipetteClient,
    device: &str,
    rw_mode: &str,
    config: &DiskIoTest,
) -> anyhow::Result<String> {
    let mut sh = agent.unix_shell();
    sh.chroot("/perf");
    let bs = format!("{}k", config.block_size_kib);
    let runtime = config.runtime_secs.to_string();
    let ramp = config.ramp_secs.to_string();
    let depth = config.io_depth.to_string();
    let mut command = cmd!(
        sh,
        "fio --name=test --filename={device} --rw={rw_mode} --bs={bs} --ioengine=io_uring --direct=1 --time_based=1 --runtime={runtime} --ramp_time={ramp} --iodepth={depth} --numjobs=1 --lat_percentiles=1 --output-format=json"
    );
    if let Some(cpu) = config.cpu {
        command = command.arg(format!("--cpus_allowed={cpu}"));
    }
    let output: String = command
        .read()
        .await
        .with_context(|| format!("fio {rw_mode} on {device} failed"))?;

    Ok(output)
}

fn parse_fio_output(json: &str) -> anyhow::Result<serde_json::Value> {
    let output: serde_json::Value =
        serde_json::from_str(json).context("failed to parse fio JSON")?;
    let jobs = output["jobs"].as_array().context("missing fio jobs")?;
    anyhow::ensure!(!jobs.is_empty(), "fio returned no jobs");
    for job in jobs {
        let error = job["error"].as_u64().context("missing fio job error")?;
        anyhow::ensure!(error == 0, "fio job failed with error {error}: {job}");
    }
    Ok(output)
}

fn parse_fio_latency(
    output: &serde_json::Value,
    field: &str,
    percentile: &str,
) -> anyhow::Result<f64> {
    let latency_ns = output["jobs"][0][field]["lat_ns"]["percentile"][percentile]
        .as_f64()
        .with_context(|| format!("missing {field} total latency percentile {percentile}"))?;
    Ok(latency_ns / 1000.0)
}

/// Parse bandwidth (MiB/s) from fio JSON output.
fn parse_fio_bw(json: &str, metric_name: &str, field: &str) -> anyhow::Result<MetricResult> {
    let v: serde_json::Value = serde_json::from_str(json).context("failed to parse fio JSON")?;

    let bw_bytes = v["jobs"][0][field]["bw_bytes"].as_f64().with_context(|| {
        tracing::error!(json = %json, "failed to find {field}.bw_bytes in fio output");
        format!("missing {field}.bw_bytes in fio output for {metric_name}")
    })?;

    let mib_s = bw_bytes / (1024.0 * 1024.0);
    Ok(MetricResult {
        name: metric_name.to_string(),
        unit: "MiB/s".to_string(),
        value: mib_s,
    })
}

/// Parse IOPS from fio JSON output.
fn parse_fio_iops(json: &str, metric_name: &str, field: &str) -> anyhow::Result<MetricResult> {
    let v: serde_json::Value = serde_json::from_str(json).context("failed to parse fio JSON")?;

    let iops = v["jobs"][0][field]["iops"].as_f64().with_context(|| {
        tracing::error!(json = %json, "failed to find {field}.iops in fio output");
        format!("missing {field}.iops in fio output for {metric_name}")
    })?;

    Ok(MetricResult {
        name: metric_name.to_string(),
        unit: "IOPS".to_string(),
        value: iops,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[cfg(target_os = "linux")]
    #[test]
    fn qemu_registers_guest_artifacts_without_a_vmm_executable() {
        let mut requirements = petri::TestArtifactRequirements::new();
        register_qemu_artifacts(&petri::ArtifactResolver::collector(&mut requirements));
        let pipette = match MachineArch::host() {
            MachineArch::X86_64 => {
                petri_artifacts_common::artifacts::PIPETTE_LINUX_X64_MUSL.erase()
            }
            MachineArch::Aarch64 => {
                petri_artifacts_common::artifacts::PIPETTE_LINUX_AARCH64_MUSL.erase()
            }
        };
        assert!(requirements.required_artifacts().any(|a| a == pipette));
        for artifact in requirements
            .required_artifacts()
            .chain(requirements.optional_artifacts())
        {
            assert_ne!(
                artifact,
                petri_artifacts_vmm_test::artifacts::OPENVMM_NATIVE.erase()
            );
            assert_ne!(
                artifact,
                petri_artifacts_vmm_test::artifacts::QEMU_SYSTEM_AARCH64_LINUX_X64.erase()
            );
        }
    }

    #[test]
    fn latency_percentiles_include_submission_time() -> anyhow::Result<()> {
        let output = parse_fio_output(
            r#"{"jobs":[{"error":0,
                "read":{
                    "clat_ns":{"percentile":{"99.000000":1000}},
                    "lat_ns":{"percentile":{"99.000000":3000}}
                },
                "write":{
                    "clat_ns":{"percentile":{"99.000000":2000}},
                    "lat_ns":{"percentile":{"99.000000":5000}}
                }
            }]}"#,
        )?;
        assert_eq!(parse_fio_latency(&output, "read", "99.000000")?, 3.0);
        assert_eq!(parse_fio_latency(&output, "write", "99.000000")?, 5.0);
        assert!(parse_fio_latency(&output, "read", "99.900000").is_err());
        let completion_only = parse_fio_output(
            r#"{"jobs":[{"error":0,"read":{"clat_ns":{"percentile":{"99.000000":1000}}}}]}"#,
        )?;
        assert!(parse_fio_latency(&completion_only, "read", "99.000000").is_err());
        Ok(())
    }

    #[test]
    fn duplicate_workloads_are_rejected() {
        use DiskWorkload::*;

        assert!(validate_workloads(&[Randwrite, Read, Write, Randread]).is_ok());
        for (workloads, duplicate) in [
            (&[Read, Write, Read][..], "read"),
            (&[Randread, Randread][..], "randread"),
        ] {
            let error = validate_workloads(workloads).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("--disk-workloads contains duplicate workload '{duplicate}'")
            );
        }
    }

    #[test]
    fn fio_errors_are_not_reported_as_measurements() {
        assert!(parse_fio_output(r#"{"jobs":[{"error":0}]}"#).is_ok());
        for json in [
            r#"{"jobs":[{"error":5}]}"#,
            r#"{"jobs":[{"error":0},{"error":22}]}"#,
            r#"{"jobs":[{}]}"#,
            r#"{"jobs":[]}"#,
            r#"{}"#,
            "not JSON",
        ] {
            assert!(parse_fio_output(json).is_err(), "{json}");
        }
    }
}

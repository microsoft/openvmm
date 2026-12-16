// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! OpenVMM performance test runner.
//!
//! This host-side CLI runs repeatable performance benchmarks against an
//! OpenVMM executable, or QEMU/KVM for disk I/O, using the Petri test framework.
//! It boots real test VMs, measures boot, scaling, memory, network, disk, and virtio-fs behavior, and
//! writes JSON reports that can be compared between builds.
//!
//! Burette is intended for direct developer use and can package its binaries
//! and guest artifacts for execution on another machine. The host must provide
//! a usable hypervisor and the OpenVMM/Pipette/test-image artifacts needed.
//!
//! # Usage
//!
//! ```bash
//! # Run all benchmarks
//! burette run -o report.json
//!
//! # Run only boot time test
//! burette run --test boot-time -o report.json
//!
//! # Run with custom iteration count
//! burette run --iterations 20 -o report.json
//!
//! # Compare two reports
//! burette compare baseline.json candidate.json
//! ```

// UNSAFETY: Calling libc for namespace and network setup, and Win32 platform APIs.
#![cfg_attr(any(windows, target_os = "linux"), expect(unsafe_code))]

#[cfg_attr(
    target_os = "linux",
    expect(
        dead_code,
        reason = "host adapter uses shared contracts but executes the payload in its guest"
    )
)]
mod filesystem;
mod harness;
mod iperf_helper;
mod report;
mod tests;

use anyhow::Context as _;
use clap::Parser;
use report::MetricStats;
use std::path::Path;
use std::path::PathBuf;
use std::sync::OnceLock;
use tests::boot_time::BootProfile;
use tests::disk_io::DiskBackend;
use tests::disk_io::DiskWorkload;
use tests::network::NetBackend;
use tests::network::NicBackend;

/// Available performance tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum TestName {
    /// Measures launch-to-pipette-connect time via Linux direct boot.
    BootTime,
    /// Measures boot time across concurrent VM counts.
    ScaleBoot,
    /// Measures VMM memory overhead.
    Memory,
    /// Network throughput via iperf3.
    Network,
    /// Block I/O throughput via fio (Alpine VM + data disk).
    DiskIo,
    /// virtio-fs file server throughput via fio.
    VirtioFs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Vmm {
    Openvmm,
    Qemu,
}

/// Global log source for petri, initialized once.
static LOG_SOURCE: OnceLock<petri::PetriLogSource> = OnceLock::new();

/// Get or initialize the global log source.
fn log_source() -> petri::PetriLogSource {
    LOG_SOURCE
        .get()
        .expect("log source not initialized")
        .clone()
}

#[derive(Parser)]
#[command(
    name = "burette",
    about = "OpenVMM and QEMU/KVM performance benchmarks"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Run performance benchmarks.
    Run(Box<RunArgs>),
    /// Compare two JSON performance reports.
    Compare(CompareArgs),
    /// Package binaries and artifacts into a self-contained tarball
    /// for running on a remote machine without the repo or Rust.
    Package(PackageArgs),
}

#[derive(clap::Args)]
struct RunArgs {
    /// VMM to benchmark. QEMU currently supports file-backed virtio-blk disk I/O only.
    #[arg(long, default_value = "openvmm")]
    vmm: Vmm,

    /// Installed QEMU executable. Defaults to `qemu-system-<arch>` on PATH.
    #[arg(long)]
    qemu_path: Option<PathBuf>,

    /// Installed OpenVMM executable for disk-io instead of the artifact binary.
    #[arg(long)]
    openvmm_path: Option<PathBuf>,

    /// Output JSON report file.
    #[arg(short, long, default_value = "perf_report.json")]
    output: PathBuf,

    /// Directory for petri logs.
    #[arg(long, default_value = "vmm_test_results/burette")]
    log_dir: PathBuf,

    /// Run only a specific test. Omit to run all.
    #[arg(long)]
    test: Option<TestName>,

    /// Override the number of iterations per test.
    #[arg(long)]
    iterations: Option<u32>,

    /// Boot time profile: defines the VM configuration to measure.
    #[arg(long, default_value = "minimal-private")]
    profile: BootProfile,

    /// Guest RAM in MiB. Default: 2048.
    #[arg(long, default_value = "2048")]
    mem_mb: u64,

    /// Virtual processors per guest for the boot-time benchmark.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    boot_vps: u32,

    /// Print guest dmesg and /proc/uptime after the first boot for
    /// diagnostics. Does not affect measurements.
    #[arg(long)]
    diag: bool,

    /// Number of concurrent VMs for scale_boot (e.g. "32" for single point,
    /// or "1,2,4,8,16" for explicit sweep). Omit for default geometric sweep.
    #[arg(long, value_delimiter = ',')]
    vms: Option<Vec<u32>>,

    /// Maximum number of concurrent VMs for scale_boot sweep.
    #[arg(long, default_value = "64")]
    max_vms: u32,

    /// NIC backend for the network test.
    #[arg(long, default_value = "vmbus")]
    nic: NicBackend,

    /// Network endpoint backend.
    #[arg(long, default_value = "consomme")]
    backend: NetBackend,

    /// Record `perf record -p <pid> -g` traces scoped to each test,
    /// saving per-test .data files in this directory. Linux only.
    #[arg(long)]
    perf_dir: Option<PathBuf>,

    /// Disk backend for the disk_io test.
    #[arg(long, default_value = "virtio-blk")]
    disk_backend: DiskBackend,

    /// Path to a raw or VHDX data disk file for the disk_io test.
    /// Must be on fast storage (e.g. NVMe) for meaningful results.
    /// If omitted, uses a RAM-backed disk (measures virtio/storvsc overhead
    /// without host filesystem noise).
    #[arg(long)]
    data_disk: Option<PathBuf>,

    /// Data disk size in GiB for the disk_io test.
    #[arg(long, default_value = "4")]
    data_disk_size_gib: u64,

    /// fio queue depth for the disk_io test.
    #[arg(long, default_value_t = 32, value_parser = clap::value_parser!(u32).range(1..))]
    disk_io_depth: u32,

    /// Number of fio jobs issuing I/O concurrently.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=256))]
    disk_num_jobs: u32,

    /// OpenVMM virtio-blk queues for the data disk.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u16).range(1..=256))]
    disk_virtio_queues: u16,

    /// OpenVMM in-flight request limit per virtio-blk data queue.
    #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u16).range(1..))]
    disk_virtio_io_depth: u16,

    /// fio block size in KiB for the disk_io test.
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u32).range(1..))]
    disk_block_size_kib: u32,

    /// Bypass the host page cache for file-backed disk_io tests (Linux only).
    #[arg(long, requires = "data_disk")]
    disk_direct: bool,

    /// Measurement duration per fio job, in seconds.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..))]
    disk_runtime_secs: u32,

    /// Unmeasured ramp duration per fio job, in seconds.
    #[arg(long, default_value_t = 5)]
    disk_ramp_secs: u32,

    /// fio workloads to run, in order.
    #[arg(
        long,
        value_delimiter = ',',
        default_value = "read,write,randread,randwrite"
    )]
    disk_workloads: Vec<DiskWorkload>,

    /// Reuse an existing, initialized data file without truncation or initialization.
    /// Selected write workloads still overwrite its contents.
    #[arg(long, requires = "data_disk")]
    disk_reuse: bool,

    /// Pin guest fio to this vCPU (the disk benchmark has two vCPUs).
    #[arg(long, value_parser = clap::value_parser!(u32).range(..i64::from(tests::disk_io::GUEST_VPS)))]
    disk_cpu: Option<u32>,

    /// Test file size in MiB for the virtio_fs test.
    #[arg(long, default_value = "512")]
    virtiofs_file_size_mib: u64,
    /// Profile selecting pinned filesystem fixture, expected output and file count.
    #[arg(long, requires = "filesystem_payload")]
    filesystem_profile: Option<PathBuf>,
    /// Linux fsbench executable, built for the guest architecture.
    #[arg(long, requires = "filesystem_profile")]
    filesystem_payload: Option<PathBuf>,
    /// Optional tar rootfs with git, rg and core utilities; otherwise use petritools.
    #[arg(long, requires = "filesystem_profile")]
    filesystem_tools: Option<PathBuf>,
    /// Local Git mirror used to prepare repository workload samples.
    #[arg(long, requires = "filesystem_profile")]
    filesystem_fixture: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "all")]
    filesystem_case: filesystem::Case,
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..))]
    filesystem_timeout_secs: u64,
    /// Existing directory on the host filesystem under test.
    #[arg(long)]
    virtiofs_root: Option<PathBuf>,
}

#[derive(clap::Args)]
struct CompareArgs {
    /// Baseline JSON report file.
    baseline: PathBuf,

    /// Candidate JSON report file.
    candidate: PathBuf,

    /// Output JSON diff file (optional).
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(clap::Args)]
struct PackageArgs {
    /// Output tarball path.
    #[arg(short, long, default_value = "burette_bundle.tar.gz")]
    output: PathBuf,

    /// Keep debug symbols in ELF binaries (larger bundle, but
    /// enables `perf report` symbol resolution).
    #[arg(long)]
    no_strip: bool,
    /// Include a Linux fsbench payload under filesystem/fsbench.
    #[arg(long)]
    filesystem_payload: Option<PathBuf>,
    /// Include an optional tools rootfs under filesystem/tools.tar.
    #[arg(long, requires = "filesystem_payload")]
    filesystem_tools: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    // Check for helper subprocess modes before any threads spawn.
    // The TAP helper must call unshare(CLONE_NEWUSER) while single-threaded.
    match std::env::args().nth(1).as_deref() {
        Some("iperf-helper") => {
            iperf_helper::run_helper();
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        Some("tap-ns-helper") => {
            iperf_helper::linux::run_tap_helper();
            return Ok(());
        }
        _ => {}
    }

    let cli = Cli::parse();

    match cli.command {
        Command::Run(args) => cmd_run(*args),
        Command::Compare(args) => cmd_compare(args),
        Command::Package(args) => cmd_package(args),
    }
}

/// Two-pass artifact resolution, following the petri-tool pattern.
///
/// `register` runs in both collector and resolver passes to record
/// artifact requirements. The returned `TestArtifacts` can then be
/// used to create a resolver for actual test execution.
fn resolve_artifacts(
    register: impl Fn(&petri::ArtifactResolver<'_>),
) -> anyhow::Result<petri::TestArtifacts> {
    let resolver =
        petri_artifact_resolver_openvmm_known_paths::OpenvmmKnownPathsTestArtifactResolver::new("");
    let mut requirements = petri::TestArtifactRequirements::new();

    // Pass 1: collect what artifacts are needed.
    register(&petri::ArtifactResolver::collector(&mut requirements));

    // Pass 2: resolve to actual paths.
    let artifacts = requirements
        .resolve(&resolver)
        .context("failed to resolve test artifacts")?;

    // Touch all artifacts so they're fully resolved.
    register(&petri::ArtifactResolver::resolver(&artifacts));

    Ok(artifacts)
}

fn cmd_run(args: RunArgs) -> anyhow::Result<()> {
    anyhow::ensure!(
        args.filesystem_profile.is_none() || args.test == Some(TestName::VirtioFs),
        "filesystem workloads require --test virtio-fs"
    );
    validate_vmm_args(&args)?;
    let mut vmm_info = resolve_vmm(&args)?;
    // Set up logging.
    std::fs::create_dir_all(&args.log_dir)
        .with_context(|| format!("failed to create log dir: {}", args.log_dir.display()))?;

    let default_level = if args.diag {
        tracing::level_filters::LevelFilter::DEBUG
    } else {
        tracing::level_filters::LevelFilter::INFO
    };

    let log_source = petri::try_init_tracing(&args.log_dir, default_level, None)
        .context("failed to initialize tracing")?;
    LOG_SOURCE
        .set(log_source)
        .ok()
        .context("log source already initialized")?;

    // Determine which tests to run.
    let all_tests = [
        TestName::BootTime,
        TestName::ScaleBoot,
        TestName::Memory,
        TestName::Network,
        TestName::DiskIo,
        TestName::VirtioFs,
    ];
    let tests_to_run: Vec<TestName> = if let Some(name) = args.test {
        vec![name]
    } else {
        all_tests.to_vec()
    };

    let mut all_stats: Vec<MetricStats> = Vec::new();

    for test_name in &tests_to_run {
        match test_name {
            TestName::BootTime => {
                let artifacts = resolve_artifacts(tests::boot_time::register_artifacts)?;
                let resolver = petri::ArtifactResolver::resolver(&artifacts);

                let test = tests::boot_time::BootTimeTest::new(
                    args.profile,
                    args.diag,
                    args.mem_mb,
                    args.boot_vps,
                    &resolver,
                )
                .context("boot_time prep")?;

                let stats = pal_async::DefaultPool::run_with(async |driver| {
                    harness::run_cold_test(&test, &resolver, &driver, args.iterations).await
                })
                .context("boot_time test failed")?;
                all_stats.extend(stats);
            }
            TestName::ScaleBoot => {
                let artifacts = resolve_artifacts(tests::scale_boot::register_artifacts)?;
                let resolver = petri::ArtifactResolver::resolver(&artifacts);

                let test = tests::scale_boot::ScaleBootTest::new(
                    args.profile,
                    args.mem_mb,
                    args.vms.clone(),
                    args.max_vms,
                    &resolver,
                )
                .context("scale_boot prep")?;

                let stats = pal_async::DefaultPool::run_with(async |driver| {
                    tests::scale_boot::run_scale_test(&test, &resolver, &driver).await
                })
                .context("scale_boot test failed")?;
                all_stats.extend(stats);
            }
            TestName::Memory => {
                let artifacts = resolve_artifacts(tests::memory::register_artifacts)?;
                let resolver = petri::ArtifactResolver::resolver(&artifacts);

                let test = tests::memory::MemoryTest::new(args.profile, args.mem_mb, &resolver)
                    .context("memory prep")?;

                let stats = pal_async::DefaultPool::run_with(async |driver| {
                    harness::run_cold_test(&test, &resolver, &driver, args.iterations).await
                })
                .context("memory test failed")?;
                all_stats.extend(stats);
            }
            TestName::Network => {
                let test = tests::network::NetworkTest {
                    diag: args.diag,
                    nic: args.nic,
                    backend: args.backend,
                    perf_dir: args.perf_dir.clone(),
                };

                let artifacts = resolve_artifacts(tests::network::register_artifacts)?;
                let resolver = petri::ArtifactResolver::resolver(&artifacts);

                let stats = pal_async::DefaultPool::run_with(async |driver| {
                    harness::run_warm_test(&test, &resolver, &driver, args.iterations).await
                })
                .context("network test failed")?;
                all_stats.extend(stats);
            }
            TestName::DiskIo => {
                let test = tests::disk_io::DiskIoTest {
                    qemu: (args.vmm == Vmm::Qemu).then(|| vmm_info.executable.clone()),
                    openvmm: args
                        .openvmm_path
                        .as_ref()
                        .map(|_| vmm_info.executable.clone()),
                    diag: args.diag,
                    backend: args.disk_backend,
                    data_disk: args.data_disk.clone(),
                    data_disk_size_gib: args.data_disk_size_gib,
                    perf_dir: args.perf_dir.clone(),
                    io_depth: args.disk_io_depth,
                    num_jobs: args.disk_num_jobs,
                    virtio_queues: args.disk_virtio_queues,
                    virtio_io_depth: args.disk_virtio_io_depth,
                    block_size_kib: args.disk_block_size_kib,
                    direct: args.disk_direct,
                    runtime_secs: args.disk_runtime_secs,
                    ramp_secs: args.disk_ramp_secs,
                    fio_output_dir: args.log_dir.join("fio"),
                    workloads: args.disk_workloads.clone(),
                    reuse: args.disk_reuse,
                    cpu: args.disk_cpu,
                };

                let artifacts = resolve_artifacts(|resolver| match &test.qemu {
                    Some(_) => tests::disk_io::register_qemu_artifacts(resolver),
                    None if test.openvmm.is_some() => {
                        tests::disk_io::register_openvmm_guest_artifacts(resolver)
                    }
                    None => tests::disk_io::register_artifacts(resolver),
                })?;
                let resolver = petri::ArtifactResolver::resolver(&artifacts);

                let (stats, command) = pal_async::DefaultPool::run_with(async |driver| {
                    harness::run_warm_test_with_metadata(
                        &test,
                        &resolver,
                        &driver,
                        args.iterations,
                        tests::disk_io::DiskIoTestState::qemu_command,
                    )
                    .await
                })
                .context("disk_io test failed")?;
                vmm_info.command = command;
                all_stats.extend(stats);
            }
            TestName::VirtioFs => {
                let filesystem_output = if args.filesystem_profile.is_some() {
                    tests::virtio_fs::developer::output_directory(&args.log_dir)?
                } else {
                    args.log_dir.join("filesystem")
                };
                let test = tests::virtio_fs::VirtioFsTest {
                    diag: args.diag,
                    perf_dir: args.perf_dir.clone(),
                    file_size_mib: args.virtiofs_file_size_mib,
                    developer: args.filesystem_profile.as_ref().map(|profile| {
                        tests::virtio_fs::developer::Config {
                            profile: profile.clone(),
                            payload: args
                                .filesystem_payload
                                .clone()
                                .expect("clap requires payload"),
                            tools: args.filesystem_tools.clone(),
                            fixture: args.filesystem_fixture.clone(),
                            case: args.filesystem_case,
                            timeout_secs: args.filesystem_timeout_secs,
                            output_dir: filesystem_output,
                        }
                    }),
                    export_parent: args.virtiofs_root.clone(),
                };
                if let Some(config) = &test.developer {
                    config.validate()?;
                }

                let artifacts = resolve_artifacts(tests::virtio_fs::register_artifacts)?;
                let resolver = petri::ArtifactResolver::resolver(&artifacts);

                let stats = pal_async::DefaultPool::run_with(async |driver| {
                    harness::run_warm_test(&test, &resolver, &driver, args.iterations).await
                })
                .context("virtio_fs test failed")?;
                all_stats.extend(stats);
            }
        }
    }

    // Build and write report.
    let mut report = report::PerfReport::new(all_stats)?;
    report.vmm = Some(vmm_info);
    if tests_to_run.contains(&TestName::DiskIo) {
        report.disk_io = Some(report::DiskIoParameters {
            backend: args.disk_backend.to_string(),
            data_disk: args.data_disk,
            data_disk_size_gib: args.data_disk_size_gib,
            host_direct: args.disk_direct,
            guest_direct: true,
            io_depth: args.disk_io_depth,
            num_jobs: args.disk_num_jobs,
            virtio_queues: args.disk_virtio_queues,
            virtio_io_depth: args.disk_virtio_io_depth,
            block_size_kib: args.disk_block_size_kib,
            runtime_secs: args.disk_runtime_secs,
            ramp_secs: args.disk_ramp_secs,
            workloads: args
                .disk_workloads
                .iter()
                .map(ToString::to_string)
                .collect(),
            cpu: args.disk_cpu,
            reuse: args.disk_reuse,
            guest_vps: tests::disk_io::GUEST_VPS,
            guest_memory_mib: tests::disk_io::GUEST_MEMORY_MIB,
        });
    }
    report.print_summary();

    let json = report.to_json()?;
    std::fs::write(&args.output, &json)
        .with_context(|| format!("failed to write report to {}", args.output.display()))?;
    println!("\nReport written to {}", args.output.display());

    Ok(())
}

fn validate_vmm_args(args: &RunArgs) -> anyhow::Result<()> {
    anyhow::ensure!(
        args.qemu_path.is_none() || args.vmm == Vmm::Qemu,
        "--qemu-path requires --vmm qemu"
    );
    anyhow::ensure!(
        args.openvmm_path.is_none()
            || (args.vmm == Vmm::Openvmm && args.test == Some(TestName::DiskIo)),
        "--openvmm-path requires --vmm openvmm and --test disk-io"
    );
    anyhow::ensure!(
        args.vmm != Vmm::Qemu || (args.disk_virtio_queues == 1 && args.disk_virtio_io_depth == 64),
        "OpenVMM virtio queue settings cannot be used with --vmm qemu"
    );
    anyhow::ensure!(
        args.disk_backend == DiskBackend::VirtioBlk
            || (args.disk_virtio_queues == 1 && args.disk_virtio_io_depth == 64),
        "virtio queue settings require --disk-backend virtio-blk"
    );
    if args.vmm == Vmm::Qemu {
        anyhow::ensure!(
            cfg!(target_os = "linux"),
            "QEMU benchmarks require Linux/KVM"
        );
        anyhow::ensure!(
            args.test == Some(TestName::DiskIo),
            "--vmm qemu currently requires --test disk-io"
        );
        anyhow::ensure!(
            args.disk_backend == DiskBackend::VirtioBlk,
            "--vmm qemu requires --disk-backend virtio-blk"
        );
        anyhow::ensure!(
            args.data_disk.is_some(),
            "--vmm qemu currently requires --data-disk"
        );
        anyhow::ensure!(
            !args
                .data_disk
                .as_deref()
                .map(tests::disk_io::is_vhdx)
                .transpose()?
                .unwrap_or(false),
            "--vmm qemu disk-io currently requires a raw disk"
        );
    }
    Ok(())
}

fn resolve_vmm(args: &RunArgs) -> anyhow::Result<report::VmmInfo> {
    let (name, executable, version) = match args.vmm {
        Vmm::Openvmm => {
            let executable = if let Some(path) = &args.openvmm_path {
                let executable = std::path::absolute(path)?;
                anyhow::ensure!(
                    executable.is_file(),
                    "OpenVMM executable does not exist: {}",
                    executable.display()
                );
                executable
            } else {
                let artifacts = resolve_artifacts(|resolver| {
                    resolver.require(petri_artifacts_vmm_test::artifacts::OPENVMM_NATIVE);
                })?;
                let resolver = petri::ArtifactResolver::resolver(&artifacts);
                resolver
                    .require(petri_artifacts_vmm_test::artifacts::OPENVMM_NATIVE)
                    .get()
                    .to_owned()
            };
            let version = if args.openvmm_path.is_some() {
                let output = std::process::Command::new(&executable)
                    .arg("--version")
                    .output()
                    .context("failed to query OpenVMM version")?;
                anyhow::ensure!(
                    output.status.success(),
                    "OpenVMM --version failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                Some(String::from_utf8(output.stdout)?.trim().to_owned())
            } else {
                None
            };
            ("openvmm", std::path::absolute(executable)?, version)
        }
        Vmm::Qemu => {
            let default = match petri_artifacts_common::tags::MachineArch::host() {
                petri_artifacts_common::tags::MachineArch::X86_64 => "qemu-system-x86_64",
                petri_artifacts_common::tags::MachineArch::Aarch64 => "qemu-system-aarch64",
            };
            let requested = args
                .qemu_path
                .as_deref()
                .unwrap_or_else(|| Path::new(default));
            let executable = which::which(requested).with_context(|| {
                format!(
                    "QEMU executable '{}' not found; install QEMU or pass --qemu-path",
                    requested.display()
                )
            })?;
            let executable = std::path::absolute(executable)?;
            let output = std::process::Command::new(&executable)
                .arg("--version")
                .output()
                .context("failed to query QEMU version")?;
            anyhow::ensure!(
                output.status.success(),
                "QEMU --version failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let version = String::from_utf8(output.stdout).context("QEMU version is not UTF-8")?;
            let version = version
                .trim()
                .lines()
                .next()
                .context("QEMU returned an empty version")?;
            ("qemu", executable, Some(version.to_owned()))
        }
    };
    Ok(report::VmmInfo {
        name: name.into(),
        executable,
        version,
        command: None,
    })
}

fn cmd_package(args: PackageArgs) -> anyhow::Result<()> {
    let resolver =
        petri_artifact_resolver_openvmm_known_paths::OpenvmmKnownPathsTestArtifactResolver::new("");

    // Collect the union of all artifacts needed by every test, using the
    // same register_artifacts functions that cmd_run uses. This avoids
    // duplicating artifact lists and automatically adapts to the host arch.
    let all_registers: &[fn(&petri::ArtifactResolver<'_>)] = &[
        tests::boot_time::register_artifacts,
        tests::scale_boot::register_artifacts,
        tests::memory::register_artifacts,
        tests::network::register_artifacts,
        tests::disk_io::register_artifacts,
        tests::virtio_fs::register_artifacts,
        |resolver| {
            if cfg!(target_os = "linux") {
                tests::disk_io::register_qemu_artifacts(resolver);
            }
        },
    ];

    let mut requirements = petri::TestArtifactRequirements::new();
    for register in all_registers {
        register(&petri::ArtifactResolver::collector(&mut requirements));
    }

    // Deduplicate: required_artifacts may contain repeats across tests.
    let artifact_ids: Vec<_> = {
        let mut seen: std::collections::HashSet<petri::ErasedArtifactHandle> =
            std::collections::HashSet::new();
        requirements
            .required_artifacts()
            .filter(|id| seen.insert(*id))
            .collect()
    };

    // Resolve all artifacts at once — reports every missing artifact in
    // a single error rather than failing on the first one.
    let artifacts = requirements
        .resolve(&resolver)
        .context("failed to resolve test artifacts")?;

    let mut files: Vec<(PathBuf, PathBuf)> = Vec::new();

    // Add burette itself (not an artifact — it's our own binary).
    let burette_path =
        petri_artifact_resolver_openvmm_known_paths::get_executable_path_relative("burette")
            .context("failed to find burette binary")?;
    files.push((burette_path, "burette".into()));
    if let Some(payload) = &args.filesystem_payload {
        files.push((payload.clone(), "filesystem/fsbench".into()));
    }
    if let Some(tools) = &args.filesystem_tools {
        files.push((tools.clone(), "filesystem/tools.tar".into()));
    }

    // Build the file list from resolved artifacts.
    for id in artifact_ids {
        let path = artifacts.get(id).to_path_buf();
        let dest = id.relative_path();
        files.push((path, dest));
    }

    // Stage files into a temporary directory.
    let staging = tempfile::tempdir().context("failed to create staging dir")?;
    let bundle = staging.path().join("burette_bundle");

    // Copy files into staging directory, stripping debug symbols from
    // ELF binaries to reduce tarball size.
    for (src, name) in &files {
        let dest = bundle.join(name);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create dir for {}", name.display()))?;
        }
        std::fs::copy(src, &dest).with_context(|| format!("failed to copy {}", name.display()))?;

        // Strip debug symbols from ELF executables to reduce tarball size.
        if !args.no_strip
            && matches!(
                name.iter().next_back().and_then(|n| n.to_str()),
                Some("burette") | Some("openvmm") | Some("pipette") | Some("fsbench")
            )
        {
            let _ = std::process::Command::new("strip").arg(&dest).status();
        }

        println!("  adding {} ({})", name.display(), human_size(&dest)?);
    }

    // Create tarball using system tar.
    let status = std::process::Command::new("tar")
        .args(["czf"])
        .arg(&args.output)
        .arg("-C")
        .arg(staging.path())
        .arg("burette_bundle")
        .status()
        .context("failed to run tar")?;

    anyhow::ensure!(status.success(), "tar exited with {status}");

    let output_size = human_size(&args.output)?;
    println!("\nCreated {} ({output_size})", args.output.display());
    println!("\nTo use on a remote machine:");
    println!("  scp {} remote:", args.output.display());
    println!("  ssh remote");
    println!("  tar xzf {}", args.output.file_name().unwrap().display());
    println!("  cd burette_bundle");
    println!("  VMM_TESTS_CONTENT_DIR=$PWD ./burette run -o report.json");

    Ok(())
}

fn human_size(path: &Path) -> anyhow::Result<String> {
    let size = std::fs::metadata(path)
        .with_context(|| format!("failed to stat {}", path.display()))?
        .len();
    Ok(if size >= 1024 * 1024 {
        format!("{:.1} MiB", size as f64 / (1024.0 * 1024.0))
    } else if size >= 1024 {
        format!("{:.1} KiB", size as f64 / 1024.0)
    } else {
        format!("{size} B")
    })
}

fn cmd_compare(args: CompareArgs) -> anyhow::Result<()> {
    let baseline_json = std::fs::read_to_string(&args.baseline)
        .with_context(|| format!("failed to read {}", args.baseline.display()))?;
    let candidate_json = std::fs::read_to_string(&args.candidate)
        .with_context(|| format!("failed to read {}", args.candidate.display()))?;

    let baseline = report::PerfReport::from_json(&baseline_json)?;
    let candidate = report::PerfReport::from_json(&candidate_json)?;

    let comparison = report::compare_reports(&baseline, &candidate);
    comparison.print_summary();

    if let Some(output) = args.output {
        let json = comparison.to_json()?;
        std::fs::write(&output, &json)
            .with_context(|| format!("failed to write comparison to {}", output.display()))?;
        println!("\nComparison written to {}", output.display());
    }

    Ok(())
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn fio_remains_default_and_payload_requires_profile() {
        let cli = Cli::try_parse_from(["burette", "run", "--test", "virtio-fs"]).unwrap();
        let Command::Run(args) = cli.command else {
            panic!("expected run")
        };
        assert!(args.filesystem_profile.is_none());
        assert!(args.filesystem_payload.is_none());
        assert_eq!(args.virtiofs_file_size_mib, 512);
        assert!(
            Cli::try_parse_from(["burette", "run", "--filesystem-payload", "fsbench"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["burette", "run", "--filesystem-profile", "profile.json"])
                .is_err()
        );
    }

    #[test]
    fn packaging_accepts_optional_portable_payload() {
        let cli = Cli::try_parse_from([
            "burette",
            "package",
            "--filesystem-payload",
            "fsbench",
            "--filesystem-tools",
            "runtime.tar",
        ])
        .unwrap();
        let Command::Package(args) = cli.command else {
            panic!("expected package")
        };
        assert_eq!(args.filesystem_payload.unwrap(), PathBuf::from("fsbench"));
        assert_eq!(args.filesystem_tools.unwrap(), PathBuf::from("runtime.tar"));
    }

    fn run_args(args: &[&str]) -> RunArgs {
        let cli = Cli::try_parse_from(["burette", "run"].into_iter().chain(args.iter().copied()))
            .unwrap();
        let Command::Run(args) = cli.command else {
            unreachable!()
        };
        *args
    }

    #[test]
    fn qemu_rejects_unsupported_benchmarks_and_disks() {
        for args in [
            vec!["--vmm", "qemu"],
            vec!["--vmm", "qemu", "--test", "network"],
            vec!["--vmm", "qemu", "--test", "disk-io"],
            vec![
                "--vmm",
                "qemu",
                "--test",
                "disk-io",
                "--data-disk",
                "data.raw",
                "--disk-backend",
                "storvsc",
            ],
            vec!["--qemu-path", "/installed/qemu"],
        ] {
            assert!(validate_vmm_args(&run_args(&args)).is_err(), "{args:?}");
        }
        assert!(validate_vmm_args(&run_args(&[])).is_ok());
        #[cfg(target_os = "linux")]
        assert!(
            validate_vmm_args(&run_args(&[
                "--vmm",
                "qemu",
                "--test",
                "disk-io",
                "--data-disk",
                "data.raw"
            ]))
            .is_ok()
        );
    }

    #[test]
    fn explicit_openvmm_is_restricted_to_disk_benchmark() {
        assert!(validate_vmm_args(&run_args(&["--openvmm-path", "openvmm"])).is_err());
        assert!(
            validate_vmm_args(&run_args(&[
                "--test",
                "disk-io",
                "--openvmm-path",
                "openvmm"
            ]))
            .is_ok()
        );
        assert!(
            validate_vmm_args(&run_args(&[
                "--test",
                "disk-io",
                "--disk-backend",
                "storvsc",
                "--disk-virtio-queues",
                "2"
            ]))
            .is_err()
        );
        assert!(
            validate_vmm_args(&run_args(&[
                "--test",
                "disk-io",
                "--disk-virtio-queues",
                "2",
                "--disk-num-jobs",
                "4"
            ]))
            .is_ok()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_qemu_is_an_error_not_an_artifact_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing-qemu");
        let args = run_args(&[
            "--vmm",
            "qemu",
            "--test",
            "disk-io",
            "--data-disk",
            "data.raw",
            "--qemu-path",
            missing.to_str().unwrap(),
        ]);
        let error = resolve_vmm(&args).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("install QEMU or pass --qemu-path"),
            "{error:#}"
        );
    }
}

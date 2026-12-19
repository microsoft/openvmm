// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for OpenVMM's TTRPC interface.

// Tests for the resource-passing protocols, which share the TTRPC socket. The
// UNIX fd-passing test resolves a tap `fd_name`, which is Linux-only; the
// Windows handle-passing tests resolve a virtio-fs user token, a virtual disk
// and a physical disk.
#[cfg(target_os = "linux")]
mod fd_passing;
#[cfg(windows)]
mod handle_passing;
#[cfg(target_os = "linux")]
mod snp;

use anyhow::Context;
use futures::AsyncBufReadExt;
use futures::AsyncReadExt;
use futures::AsyncWriteExt;
use guid::Guid;
use mesh::CancelContext;
use openvmm_ttrpc_vmservice as vmservice;
use pal_async::DefaultDriver;
use pal_async::pipe::PolledPipe;
use pal_async::process::PolledChild;
use pal_async::socket::PolledSocket;
use pal_async::task::Spawn;
use pal_async::task::Task;
use petri::ResolvedArtifact;
use petri::TestChild;
use petri::pipette::cmd;
use petri_artifacts_vmm_test::artifacts;
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use unix_socket::UnixListener;
use unix_socket::UnixStream;

const VIRTIO_BLK_SERIAL: &str = "ttrpc-blk";
const PMEM_SIZE: u64 = 4 * 1024 * 1024;
const PMEM_HOST_MARKER: &str = "ttrpc-pmem-host";
const PMEM_GUEST_MARKER: &str = "ttrpc-pmem-guest";
const PMEM_GUEST_OFFSET: usize = 4096;

petri::test!(test_ttrpc_interface, |resolver| {
    let openvmm = resolver.require(artifacts::OPENVMM_NATIVE);
    let kernel = resolver.require(artifacts::loadable::LINUX_DIRECT_TEST_KERNEL_NATIVE);
    let initrd = resolver.require(artifacts::loadable::LINUX_DIRECT_TEST_INITRD_NATIVE);
    let pipette = require_pipette(resolver);
    Some([openvmm.erase(), kernel.erase(), initrd.erase(), pipette])
});

petri::test!(test_ttrpc_shutdown, |resolver| {
    Some([
        resolver.require(artifacts::OPENVMM_NATIVE).erase(),
        resolver
            .require(artifacts::loadable::LINUX_DIRECT_TEST_KERNEL_NATIVE)
            .erase(),
        resolver
            .require(artifacts::loadable::LINUX_DIRECT_TEST_INITRD_NATIVE)
            .erase(),
    ])
});

async fn test_ttrpc_shutdown(
    params: petri::PetriTestParams<'_>,
    driver: DefaultDriver,
    [openvmm, kernel_path, initrd_path]: [ResolvedArtifact; 3],
) -> anyhow::Result<()> {
    use vmservice::shutdown_vm_request::Mechanism;

    let tempdir = tempfile::tempdir()?;
    let pidfile_path = tempdir.path().join("openvmm.pid");
    let (mut child, client, _stderr_task) = launch_openvmm(
        &driver,
        params.log_source,
        &openvmm,
        &tempdir.path().join("ttrpc.sock"),
        &pidfile_path,
    )
    .await?;

    // Supply the minimal initrd's OS shutdown helper so the kernel's IC handler
    // powers off through userspace, rather than relying on its emergency fallback.
    let initrd = std::fs::read(initrd_path.get())?;
    let initrd = initrd_cpio::inject_into_initrd(
        &initrd,
        "shutdown-test-init",
        br#"#!/bin/busybox sh
set -eu
/bin/busybox mount -t proc proc /proc
echo /shutdown-test-poweroff > /proc/sys/kernel/poweroff_cmd
echo shutdown-test-ready
exec /bin/busybox sleep 3600
"#,
        0o100755,
    )?;
    let initrd = initrd_cpio::inject_into_initrd(
        &initrd,
        "shutdown-test-poweroff",
        br#"#!/bin/busybox sh
echo shutdown-test-poweroff > /dev/console
exec /bin/busybox poweroff -f
"#,
        0o100755,
    )?;
    let mut initrd_file = tempfile::NamedTempFile::new_in(tempdir.path())?;
    initrd_file.write_all(&initrd)?;
    let console = match petri_artifacts_common::tags::MachineArch::host() {
        petri_artifacts_common::tags::MachineArch::X86_64 => "ttyS0",
        petri_artifacts_common::tags::MachineArch::Aarch64 => "ttyAMA0",
    };

    for (name, request) in [
        (
            "non-forced",
            vmservice::ShutdownVmRequest {
                mechanism: Mechanism::HypervIc as i32,
                force: false,
                operation: 0,
            },
        ),
        (
            "force",
            vmservice::ShutdownVmRequest {
                mechanism: Mechanism::HypervIc as i32,
                force: true,
                operation: 0,
            },
        ),
    ] {
        let com1_path = tempdir.path().join(format!("com1-{name}.sock"));
        client
            .call()
            .start(
                vmservice::Vm::CreateVm,
                vmservice::CreateVmRequest {
                    config: Some(vmservice::VmConfig {
                        memory_config: Some(vmservice::MemoryConfig {
                            memory_mb: 256,
                            ..Default::default()
                        }),
                        boot_config: Some(vmservice::vm_config::BootConfig::DirectBoot(
                            vmservice::DirectBoot {
                                kernel_path: kernel_path.get().to_string_lossy().into(),
                                initrd_path: initrd_file.path().to_string_lossy().into(),
                                kernel_cmdline: format!(
                                    "console={console} rdinit=/shutdown-test-init panic=-1"
                                ),
                            },
                        )),
                        serial_config: Some(vmservice::SerialConfig {
                            ports: vec![vmservice::serial_config::Config {
                                port: 0,
                                socket_path: com1_path.to_string_lossy().into(),
                                connect: false,
                            }],
                        }),
                        ..Default::default()
                    }),
                    log_id: String::new(),
                },
            )
            .await
            .unwrap();
        let (ready_send, ready_recv) = mesh::oneshot();
        let (poweroff_send, poweroff_recv) = mesh::oneshot();
        let _com1_task = driver.spawn(
            "com1",
            log_serial(
                params.log_source.log_file(&format!("shutdown-{name}"))?,
                PolledSocket::new(&driver, UnixStream::connect(&com1_path)?)?,
                [
                    ("shutdown-test-ready", ready_send),
                    ("shutdown-test-poweroff", poweroff_send),
                ],
            ),
        );
        client
            .call()
            .start(vmservice::Vm::ResumeVm, ())
            .await
            .unwrap();
        CancelContext::new()
            .with_timeout(Duration::from_mins(1))
            .until_cancelled(ready_recv)
            .await
            .context("timed out waiting for shutdown test guest to boot")?
            .context("serial connection closed before shutdown test guest booted")?;

        let waiter = client
            .call()
            .timeout(Some(Duration::from_mins(1)))
            .start(vmservice::Vm::WaitVm, ());
        CancelContext::new()
            .with_timeout(Duration::from_secs(10))
            .until_cancelled(async {
                let mut timer = pal_async::timer::PolledTimer::new(&driver);
                loop {
                    match client
                        .call()
                        .timeout(Some(Duration::from_secs(5)))
                        .start(vmservice::Vm::ShutdownVm, request.clone())
                        .await
                    {
                        Err(status)
                            if status.code
                                == mesh_rpc::service::Code::FailedPrecondition as i32
                                && status.message.contains("shutdown IC not ready") =>
                        {
                            timer.sleep(Duration::from_millis(100)).await;
                        }
                        result => break result,
                    }
                }
            })
            .await
            .context("timed out waiting for shutdown IC readiness")?
            .unwrap();
        waiter.await.unwrap();
        CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(poweroff_recv)
            .await
            .context("timed out waiting for the guest userspace shutdown helper")?
            .context("serial connection closed before the guest userspace shutdown helper ran")?;

        let props = client
            .call()
            .start(
                vmservice::Vm::PropertiesVm,
                vmservice::PropertiesVmRequest { types: Vec::new() },
            )
            .await
            .unwrap();
        assert_eq!(props.state, vmservice::VmState::Halted as i32);
        assert_eq!(props.halt_reason.as_deref(), Some("PowerOff"));

        client
            .call()
            .timeout(Some(Duration::from_secs(10)))
            .start(vmservice::Vm::TeardownVm, ())
            .await
            .unwrap();
        let props = client
            .call()
            .start(
                vmservice::Vm::PropertiesVm,
                vmservice::PropertiesVmRequest { types: Vec::new() },
            )
            .await
            .unwrap();
        assert_eq!(props.state, vmservice::VmState::Uninitialized as i32);
        assert!(props.halt_reason.is_none());
    }

    let _ = client.call().start(vmservice::Vm::Quit, ()).await;
    let status = child.wait().await?;
    anyhow::ensure!(status.success(), "OpenVMM exited with {status}");
    assert!(
        !pidfile_path.exists(),
        "pidfile should be removed after exit"
    );
    Ok(())
}

// Ignored by default because ttrpc requires a local Windows image, while
// `vmm-tests-run` defaults to streaming. Use --no-lazy-fetch for local images.
petri::multitest!(vec![
    petri::SimpleTest::new_async(
        "test_ttrpc_shutdown_windows_guest",
        |resolver| {
            if petri_artifacts_common::tags::MachineArch::host()
                != petri_artifacts_common::tags::MachineArch::X86_64
            {
                return None;
            }
            Some((
                resolver.require(artifacts::OPENVMM_NATIVE).erase(),
                resolver
                    .require(artifacts::loadable::UEFI_FIRMWARE_X64)
                    .erase(),
                resolver
                    .require_source(
                        artifacts::test_vhd::GEN2_WINDOWS_DATA_CENTER_CORE2022_X64,
                        petri::RemoteAccess::Allow,
                    )
                    .erase(),
            ))
        },
        test_ttrpc_shutdown_windows_guest,
    )
    .ignore()
    .remote_access(petri::RemoteAccess::Allow)
    .into()
]);

async fn test_ttrpc_shutdown_windows_guest(
    params: petri::PetriTestParams<'_>,
    driver: DefaultDriver,
    (openvmm, firmware, guest_disk): (
        ResolvedArtifact,
        ResolvedArtifact,
        petri::ResolvedArtifactSource,
    ),
) -> anyhow::Result<()> {
    let guest_disk = match guest_disk.get() {
        petri::ArtifactSource::Local(path) => path,
        petri::ArtifactSource::Remote { .. } => anyhow::bail!(
            "this test needs a local copy of the Windows Server 2022 image; run it with \
             `cargo xflowey vmm-tests-run --no-lazy-fetch`"
        ),
    };
    let tempdir = tempfile::tempdir()?;
    let disk_path = tempdir.path().join("windows.vhd");
    std::fs::copy(guest_disk, &disk_path).context("failed to copy the Windows guest disk")?;
    let pidfile_path = tempdir.path().join("openvmm.pid");
    let (mut child, client, _stderr_task) = launch_openvmm(
        &driver,
        params.log_source,
        &openvmm,
        &tempdir.path().join("ttrpc.sock"),
        &pidfile_path,
    )
    .await?;

    client
        .call()
        .start(
            vmservice::Vm::CreateVm,
            vmservice::CreateVmRequest {
                config: Some(vmservice::VmConfig {
                    memory_config: Some(vmservice::MemoryConfig {
                        memory_mb: 2048,
                        ..Default::default()
                    }),
                    boot_config: Some(vmservice::vm_config::BootConfig::Uefi(vmservice::Uefi {
                        firmware_path: firmware.get().to_string_lossy().into(),
                        initial_variables: Some(vmservice::uefi::InitialVariables {
                            secure_boot_template: vmservice::uefi::initial_variables::SecureBootTemplate::MicrosoftWindows as i32,
                            ..Default::default()
                        }),
                        secure_boot_enabled: true,
                    })),
                    devices_config: Some(vmservice::DevicesConfig {
                        scsi_disks: vec![vmservice::ScsiDisk {
                            host_path: disk_path.to_string_lossy().into(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                log_id: String::new(),
            },
        )
        .await
        .unwrap();
    client
        .call()
        .start(vmservice::Vm::ResumeVm, ())
        .await
        .unwrap();

    const WINDOWS_BOOT_TIMEOUT: Duration = Duration::from_mins(5);
    CancelContext::new()
        .with_timeout(WINDOWS_BOOT_TIMEOUT)
        .until_cancelled(async {
            let mut timer = pal_async::timer::PolledTimer::new(&driver);
            loop {
                let response = client
                    .call()
                    .timeout(Some(Duration::from_secs(5)))
                    .start(
                        inspect_proto::InspectService::Inspect,
                        inspect_proto::InspectRequest {
                            path: "vm/shutdown_ic:b6650ff7-33bc-4840-8048-e0676786f393/state"
                                .into(),
                            depth: 1,
                        },
                    )
                    .await
                    .map_err(|status| {
                        anyhow::anyhow!("shutdown IC inspection failed: {status:?}")
                    })?;
                match response.result {
                    inspect::Node::Dir(entries) => {
                        if entries.iter().any(|entry| entry.name == "ready") {
                            break Ok(());
                        }
                    }
                    inspect::Node::Failed(
                        inspect::Error::NotFound | inspect::Error::Unresolved,
                    )
                    | inspect::Node::Unevaluated => {}
                    state => {
                        anyhow::bail!("unexpected shutdown IC inspection result: {state}");
                    }
                }
                timer.sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .context("timed out waiting for Windows shutdown IC readiness")??;

    // Match Petri's send_enlightened_shutdown: guests can drop requests sent
    // immediately after IC readiness, so allow boot to settle first.
    pal_async::timer::PolledTimer::new(&driver)
        .sleep(Duration::from_secs(10))
        .await;
    client
        .call()
        .timeout(Some(Duration::from_secs(30)))
        .start(
            vmservice::Vm::ShutdownVm,
            vmservice::ShutdownVmRequest {
                mechanism: vmservice::shutdown_vm_request::Mechanism::HypervIc as i32,
                force: false,
                operation: 0,
            },
        )
        .await
        .unwrap();
    client
        .call()
        .timeout(Some(Duration::from_mins(2)))
        .start(vmservice::Vm::WaitVm, ())
        .await
        .unwrap();
    let props = client
        .call()
        .start(
            vmservice::Vm::PropertiesVm,
            vmservice::PropertiesVmRequest { types: Vec::new() },
        )
        .await
        .unwrap();
    assert_eq!(props.state, vmservice::VmState::Halted as i32);
    assert_eq!(props.halt_reason.as_deref(), Some("PowerOff"));
    client
        .call()
        .timeout(Some(Duration::from_secs(30)))
        .start(vmservice::Vm::TeardownVm, ())
        .await
        .unwrap();
    let _ = client.call().start(vmservice::Vm::Quit, ()).await;
    let status = child.wait().await?;
    anyhow::ensure!(status.success(), "OpenVMM exited with {status}");
    assert!(
        !pidfile_path.exists(),
        "pidfile should be removed after exit"
    );
    Ok(())
}

petri::test!(test_ttrpc_no_vmbus, |resolver| {
    // Restrict this test to aarch64 for now: without Hyper-V enlightenments,
    // x64 guests rely on legacy timer calibration. PIT calibration is unreliable
    // across backends and can stall boot before pipette starts.
    if petri_artifacts_common::tags::MachineArch::host()
        != petri_artifacts_common::tags::MachineArch::Aarch64
    {
        return None;
    }
    let pipette = require_pipette(resolver);
    Some([
        resolver.require(artifacts::OPENVMM_NATIVE).erase(),
        resolver
            .require(artifacts::loadable::LINUX_DIRECT_TEST_KERNEL_NATIVE)
            .erase(),
        resolver
            .require(artifacts::loadable::LINUX_DIRECT_TEST_INITRD_NATIVE)
            .erase(),
        pipette,
    ])
});

async fn test_ttrpc_no_vmbus(
    params: petri::PetriTestParams<'_>,
    driver: DefaultDriver,
    [openvmm, kernel_path, initrd_path, pipette_path]: [ResolvedArtifact; 4],
) -> anyhow::Result<()> {
    let tempdir = tempfile::tempdir()?;
    let (mut child, client, _stderr_task) = launch_openvmm(
        &driver,
        params.log_source,
        &openvmm,
        &tempdir.path().join("ttrpc.sock"),
        &tempdir.path().join("openvmm.pid"),
    )
    .await?;
    let initrd_file = pipette_initrd(tempdir.path(), &initrd_path, &pipette_path)?;
    let console = linux_console();
    for disable_hv in [false, true] {
        let vsock_path = tempdir.path().join(format!("vsock-{disable_hv}"));
        let mut pipette_listener = listen_for_pipette(&driver, &vsock_path)?;
        let com1_path = tempdir.path().join(format!("com1-{disable_hv}.sock"));
        client
            .call()
            .start(
                vmservice::Vm::CreateVm,
                vmservice::CreateVmRequest {
                    config: Some(vmservice::VmConfig {
                        disable_vmbus: true,
                        disable_hv,
                        pcie: Some(vmservice::PcieTopologyConfig {
                            root_complexes: vec![vmservice::PcieRootComplex {
                                name: "rc0".into(),
                                end_bus: 255,
                                low_mmio: 64 * 1024 * 1024,
                                high_mmio: 1024 * 1024 * 1024,
                                root_ports: vec![pcie_root_port(
                                    "vsock",
                                    false,
                                    Some(attachment_device(virtio_device(
                                        vmservice::virtio_device::Kind::Vsock(
                                            vmservice::VirtioVsock {
                                                socket_path: vsock_path.to_string_lossy().into(),
                                                guest_cid: Some(42),
                                            },
                                        ),
                                    ))),
                                )],
                                ..Default::default()
                            }],
                            ..Default::default()
                        }),
                        memory_config: Some(vmservice::MemoryConfig {
                            memory_mb: 256,
                            ..Default::default()
                        }),
                        boot_config: Some(vmservice::vm_config::BootConfig::DirectBoot(
                            vmservice::DirectBoot {
                                kernel_path: kernel_path.get().to_string_lossy().into(),
                                initrd_path: initrd_file.path().to_string_lossy().into(),
                                kernel_cmdline: format!(
                                    "console={console} rdinit=/pipette panic=-1 initcall_blacklist=hv_sock_init"
                                ),
                            },
                        )),
                        serial_config: Some(vmservice::SerialConfig {
                            ports: vec![vmservice::serial_config::Config {
                                port: 0,
                                socket_path: com1_path.to_string_lossy().into(),
                                connect: false,
                            }],
                        }),
                        ..Default::default()
                    }),
                    log_id: String::new(),
                },
            )
            .await
            .unwrap();
        let _com1_task = driver.spawn(
            "com1",
            petri::log_task(
                params
                    .log_source
                    .log_file(&format!("no-vmbus-disable-hv-{disable_hv}"))?,
                PolledSocket::new(&driver, UnixStream::connect(&com1_path)?)?,
                "linux com1",
            ),
        );
        let waiter = client.call().start(vmservice::Vm::WaitVm, ());
        client
            .call()
            .start(vmservice::Vm::ResumeVm, ())
            .await
            .unwrap();
        let agent = accept_pipette(
            &driver,
            &params,
            &mut pipette_listener,
            Duration::from_mins(1),
        )
        .await
        .context("connecting to pipette over virtio-vsock")?;
        assert_eq!(
            agent.local_vsock_cid(),
            Some(42),
            "guest did not observe the configured virtio-vsock CID"
        );
        let shell = agent.unix_shell();
        let acpi_devices = cmd!(shell, "ls /sys/bus/acpi/devices").read().await?;
        assert!(
            !acpi_devices.to_ascii_lowercase().contains("vmbus"),
            "guest ACPI advertised VMBus despite disable_vmbus:\n{acpi_devices}"
        );
        if disable_hv {
            let dmesg = cmd!(shell, "dmesg").read().await?;
            let hyperv_detection_lines: Vec<_> = dmesg
                .lines()
                .filter(|line| line.contains("Hyper-V:") || line.contains("Microsoft Hyper-V"))
                .collect();
            assert!(
                hyperv_detection_lines.is_empty(),
                "guest detected Hyper-V despite disable_hv:\n{}",
                hyperv_detection_lines.join("\n")
            );
        }
        agent.power_off().await?;
        CancelContext::new()
            .with_timeout(Duration::from_mins(1))
            .until_cancelled(waiter)
            .await
            .context("timed out waiting for guest poweroff")?
            .unwrap();
        client
            .call()
            .start(vmservice::Vm::TeardownVm, ())
            .await
            .unwrap();
    }
    let _ = client.call().start(vmservice::Vm::Quit, ()).await;
    assert!(child.wait().await?.success());
    Ok(())
}

petri::test!(test_ttrpc_acpi_pcie_removal, |resolver| {
    Some([
        resolver.require(artifacts::OPENVMM_NATIVE).erase(),
        resolver
            .require(artifacts::loadable::LINUX_DIRECT_TEST_KERNEL_NATIVE)
            .erase(),
        resolver
            .require(artifacts::loadable::LINUX_DIRECT_TEST_INITRD_NATIVE)
            .erase(),
    ])
});

async fn test_ttrpc_acpi_pcie_removal(
    params: petri::PetriTestParams<'_>,
    driver: DefaultDriver,
    [openvmm, kernel, initrd]: [ResolvedArtifact; 3],
) -> anyhow::Result<()> {
    use vmservice::get_pcie_removal_status_response::Outcome;

    let tempdir = tempfile::tempdir()?;
    let socket_path = tempdir.path().join("ttrpc.sock");
    let (mut child, mut client, _stderr_task) = launch_openvmm(
        &driver,
        params.log_source,
        &openvmm,
        &socket_path,
        &tempdir.path().join("openvmm.pid"),
    )
    .await?;
    client
        .call()
        .start(
            vmservice::Vm::CreateVm,
            vmservice::CreateVmRequest {
                config: Some(vmservice::VmConfig {
                    pcie: Some(vmservice::PcieTopologyConfig {
                        root_complexes: vec![vmservice::PcieRootComplex {
                            name: "rc0".into(),
                            end_bus: 255,
                            low_mmio: 64 << 20,
                            high_mmio: 1 << 30,
                            root_ports: vec![vmservice::PciePort {
                                name: "rp0".into(),
                                hotplug_mode: vmservice::PcieHotplugMode::Acpi as i32,
                                ..Default::default()
                            }],
                            ..Default::default()
                        }],
                        ..Default::default()
                    }),
                    memory_config: Some(vmservice::MemoryConfig {
                        memory_mb: 256,
                        ..Default::default()
                    }),
                    boot_config: Some(vmservice::vm_config::BootConfig::DirectBoot(
                        vmservice::DirectBoot {
                            kernel_path: kernel.get().to_string_lossy().into(),
                            initrd_path: initrd.get().to_string_lossy().into(),
                            kernel_cmdline: "acpiphp.disable=1 panic=-1".into(),
                        },
                    )),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client
        .call()
        .start(vmservice::Vm::ResumeVm, ())
        .await
        .unwrap();

    let disk = tempfile::NamedTempFile::new_in(tempdir.path())?;
    disk.as_file().set_len(1 << 20)?;
    let add = || vmservice::AddPcieDeviceRequest {
        port_name: "rp0".into(),
        device: Some(virtio_device(vmservice::virtio_device::Kind::Blk(
            vmservice::VirtioBlk {
                backend: Some(file_disk(disk.path())),
                ..Default::default()
            },
        ))),
    };
    let remove = |mode: vmservice::PcieRemovalMode| vmservice::RemovePcieDeviceRequest {
        port_name: "rp0".into(),
        mode: mode as i32,
        request_id: Guid::new_random().to_string(),
    };
    let wait = async |client: &mesh_rpc::Client, id: &str| {
        CancelContext::new()
            .with_timeout(Duration::from_secs(10))
            .until_cancelled(async {
                loop {
                    let response = client
                        .call()
                        .start(
                            vmservice::Vm::GetPcieRemovalStatus,
                            vmservice::GetPcieRemovalStatusRequest {
                                request_id: id.into(),
                            },
                        )
                        .await
                        .unwrap();
                    if response.outcome != Outcome::Pending as i32 {
                        break response;
                    }
                    pal_async::timer::PolledTimer::new(&driver)
                        .sleep(Duration::from_millis(10))
                        .await;
                }
            })
            .await
            .context("waiting for PCIe removal status")
    };
    for orderly in [false, true] {
        client
            .call()
            .start(vmservice::Vm::AddPcieDevice, add())
            .await
            .unwrap();
        let eject = if orderly {
            let eject = remove(vmservice::PcieRemovalMode::Orderly);
            client
                .call()
                .start(vmservice::Vm::RemovePcieDevice, eject.clone())
                .await
                .unwrap();
            drop(client);
            client = mesh_rpc::Client::new(
                &driver,
                mesh_rpc::client::UnixDialier::new(driver.clone(), socket_path.clone()),
            );
            client
                .call()
                .start(vmservice::Vm::RemovePcieDevice, eject.clone())
                .await
                .unwrap();
            let status = client
                .call()
                .start(
                    vmservice::Vm::GetPcieRemovalStatus,
                    vmservice::GetPcieRemovalStatusRequest {
                        request_id: eject.request_id.clone(),
                    },
                )
                .await
                .unwrap();
            assert_eq!(status.outcome, Outcome::Pending as i32);
            Some(eject)
        } else {
            None
        };
        let surprise = remove(vmservice::PcieRemovalMode::Surprise);
        client
            .call()
            .start(vmservice::Vm::RemovePcieDevice, surprise.clone())
            .await
            .unwrap();
        let response = wait(&client, &surprise.request_id).await?;
        assert_eq!(
            response.outcome,
            Outcome::Removed as i32,
            "{}",
            response.error
        );
        if let Some(eject) = eject {
            let response = wait(&client, &eject.request_id).await?;
            assert_eq!(response.outcome, Outcome::Failed as i32);
            assert!(response.error.contains("superseded by surprise removal"));
        }
    }

    let _ = client.call().start(vmservice::Vm::Quit, ()).await;
    assert!(child.wait().await?.success());
    Ok(())
}

async fn test_ttrpc_interface(
    params: petri::PetriTestParams<'_>,
    driver: DefaultDriver,
    [openvmm, kernel_path, initrd_path, pipette_path]: [ResolvedArtifact; 4],
) -> anyhow::Result<()> {
    // All temporary files for this test live under a single temp directory
    // that is cleaned up automatically when it is dropped at the end of the
    // test.
    let tempdir = tempfile::tempdir()?;
    let socket_path = tempdir.path().join("ttrpc.sock");
    let pidfile_path = tempdir.path().join("openvmm.pid");

    let pipette_initrd_file = pipette_initrd(tempdir.path(), &initrd_path, &pipette_path)?;
    let console = linux_console();

    let (mut child, mut client, mut stderr_task) = launch_openvmm(
        &driver,
        params.log_source,
        &openvmm,
        &socket_path,
        &pidfile_path,
    )
    .await?;

    macro_rules! query_props {
        () => {
            client.call().start(
                vmservice::Vm::PropertiesVm,
                vmservice::PropertiesVmRequest { types: Vec::new() },
            )
        };
    }

    let caps = client
        .call()
        .start(vmservice::Vm::CapabilitiesVm, ())
        .await
        .unwrap();
    assert!(
        caps.supported_resources.iter().any(|r| r.resource
            == vmservice::capabilities_vm_response::Resource::Scsi as i32
            && r.add),
        "SCSI add should be advertised as a supported resource"
    );
    assert!(
        caps.supported_resources.iter().any(|r| r.resource
            == vmservice::capabilities_vm_response::Resource::Vpci as i32
            && r.add
            && r.remove
            && !r.update),
        "vPCI add/remove should be advertised as supported"
    );
    assert_eq!(
        caps.supported_guest_os,
        vec![vmservice::capabilities_vm_response::SupportedGuestOs::Linux as i32],
        "only Linux direct boot is supported"
    );

    let props = query_props!().await.unwrap();
    assert_eq!(
        props.state,
        vmservice::VmState::Uninitialized as i32,
        "no VM created yet, expected UNINITIALIZED"
    );

    client
        .call()
        .start(
            vmservice::Vm::CreateVm,
            vmservice::CreateVmRequest {
                config: Some(vmservice::VmConfig::default()),
                log_id: String::new(),
            },
        )
        .await
        .unwrap_err();
    let props = query_props!().await.unwrap();
    assert_eq!(
        props.state,
        vmservice::VmState::Uninitialized as i32,
        "a failed CreateVm must leave state UNINITIALIZED"
    );

    // Backing files for the PCIe storage devices created on iteration 0
    // (virtio-blk and an NVMe namespace) and for the vmbus SCSI disk. They
    // are plain raw disks.
    let nvme_disk_path = tempdir.path().join("nvme.img");
    let blk_disk_path = tempdir.path().join("blk.img");
    let scsi_disk_path = tempdir.path().join("scsi.img");
    let console_file_path = tempdir.path().join("console.log");
    let append_console_path = tempdir.path().join("console-append.log");
    for path in [&nvme_disk_path, &blk_disk_path, &scsi_disk_path] {
        std::fs::File::create(path)?.set_len(1024 * 1024)?;
    }
    // Backing files for the boot-time and hot-added virtio-pmem devices.
    let pmem_path = tempdir.path().join("pmem.img");
    let hotplug_pmem_path = tempdir.path().join("pmem-hotplug.img");
    {
        let mut file = std::fs::File::create(&pmem_path)?;
        file.set_len(PMEM_SIZE)?;
        file.write_all(PMEM_HOST_MARKER.as_bytes())?;
    }
    std::fs::File::create(&hotplug_pmem_path)?.set_len(PMEM_SIZE)?;

    let console_markers = ["ttrpc-console-0-marker", "ttrpc-console-1-marker"];
    for i in 0..3 {
        let com1_path = tempdir.path().join(format!("com1-{i}.sock"));
        let console_path = if i == 2 {
            console_file_path.clone()
        } else {
            tempdir.path().join(format!("console-{i}.sock"))
        };
        let second_console_path = tempdir.path().join(format!("console-second-{i}.sock"));
        if i == 2 {
            std::fs::write(&console_path, b"stale console contents")?;
            std::fs::write(&append_console_path, b"stale append contents")?;
        }
        let snapshot_memory_path = tempdir.path().join(format!("snapshot-memory-{i}.bin"));
        let snapshot_path = tempdir.path().join(format!("snapshot-{i}"));
        let virtiofs_root = tempdir.path().join(format!("virtiofs-{i}"));
        let hotplug_virtiofs_root = tempdir.path().join(format!("hotplug-virtiofs-{i}"));
        let second_hotplug_virtiofs_root =
            tempdir.path().join(format!("hotplug-virtiofs-second-{i}"));
        std::fs::create_dir_all(&virtiofs_root)?;
        std::fs::create_dir_all(&hotplug_virtiofs_root)?;
        std::fs::create_dir_all(&second_hotplug_virtiofs_root)?;
        std::fs::write(virtiofs_root.join("content"), b"boot virtio-fs share")?;
        let hvsocket_path = tempdir.path().join(format!("hvsocket-{i}"));
        let pipette_listener = if i != 1 {
            let path = format!(
                "{}_{}",
                hvsocket_path.to_string_lossy(),
                pipette_client::PIPETTE_PORT
            );
            Some(UnixListener::bind(path)?)
        } else {
            None
        };

        let consomme_nic_id = Guid::new_random().to_string();
        let host_address = match i {
            0 => "127.0.0.1",
            1 => "::1",
            _ => "",
        };
        let probe_address = if host_address.is_empty() {
            "0.0.0.0"
        } else {
            host_address
        };
        let host_port = TcpListener::bind((probe_address, 0))?.local_addr()?.port();

        // On iteration 0, test `connect: true` for both serial and
        // virtio console by pre-creating listeners that the VM will
        // connect to. On other iterations, test the default
        // `connect: false` (VM creates the socket).
        let use_connect = i == 0;
        let com1_listener = if use_connect {
            Some(UnixListener::bind(&com1_path).unwrap())
        } else {
            None
        };
        // Iteration 1 has no virtio consoles because they do not support
        // save/restore. Iteration 2 uses file-backed consoles over PCIe.
        let console_paths = if i == 0 {
            vec![&console_path, &second_console_path]
        } else {
            Vec::new()
        };
        let console_listeners = console_paths
            .iter()
            .map(|path| {
                if use_connect {
                    UnixListener::bind(path).map(Some)
                } else {
                    Ok(None)
                }
            })
            .collect::<std::io::Result<Vec<_>>>()?;

        // On iteration 0, exercise the richer CreateVM surface: a NUMA
        // topology (replacing flat memory), an explicit processor topology,
        // and a PCIe topology with virtio + NVMe devices behind root ports
        // and a switch, plus an empty hotplug port used below for
        // AddPcieDevice/RemovePcieDevice. Other iterations use the simpler
        // flat-memory configuration so the flat path stays covered too.
        let (mut memory_config, numa_config, processor_config, pcie) = if i == 0 {
            let switch = vmservice::PcieSwitch {
                name: "sw0".to_string(),
                downstream_ports: vec![
                    vmservice::PciePort {
                        name: "sw0-dp0".to_string(),
                        hotplug: false,
                        hotplug_mode: 0,
                        attached: Some(attachment_device(virtio_device(
                            vmservice::virtio_device::Kind::Blk(vmservice::VirtioBlk {
                                backend: Some(file_disk(&blk_disk_path)),
                                read_only: false,
                                serial: Some(VIRTIO_BLK_SERIAL.to_string()),
                            }),
                        ))),
                        acs_capabilities_supported: Some(1),
                        devfn: None,
                        pasid: false,
                    },
                    vmservice::PciePort {
                        name: "sw0-dp1".to_string(),
                        hotplug: false,
                        hotplug_mode: 0,
                        attached: None,
                        devfn: None,
                        acs_capabilities_supported: None,
                        pasid: false,
                    },
                ],
            };
            let root_complex = vmservice::PcieRootComplex {
                name: "rc0".to_string(),
                segment: 0,
                start_bus: 0,
                end_bus: 255,
                low_mmio: 64 * 1024 * 1024,
                high_mmio: 1024 * 1024 * 1024,
                root_ports: vec![
                    // virtio-rng behind a root port.
                    pcie_root_port(
                        "rp0",
                        false,
                        Some(attachment_device(virtio_device(
                            vmservice::virtio_device::Kind::Rng(vmservice::VirtioRng {}),
                        ))),
                    ),
                    // NVMe controller with a file-backed namespace.
                    pcie_root_port(
                        "rp1",
                        false,
                        Some(attachment_device(vmservice::PcieDeviceKind {
                            kind: Some(vmservice::pcie_device_kind::Kind::Nvme(
                                vmservice::NvmeConfig {
                                    controller_id: "nvme0".to_string(),
                                    namespaces: vec![vmservice::NvmeNamespace {
                                        nsid: 1,
                                        backend: Some(file_disk(&nvme_disk_path)),
                                        read_only: false,
                                    }],
                                },
                            )),
                        })),
                    ),
                    // virtio-net (consomme) behind a root port.
                    pcie_root_port(
                        "rp2",
                        false,
                        Some(attachment_device(virtio_device(
                            vmservice::virtio_device::Kind::Net(vmservice::VirtioNet {
                                max_queues: None,
                                enable_rx_gso: false,
                                mac_address: "00-15-5D-12-12-13".to_string(),
                                backend: Some(vmservice::NicBackend {
                                    kind: Some(vmservice::nic_backend::Kind::Consomme(
                                        vmservice::ConsommeBackend {
                                            cidr: String::new(),
                                            ports: vec![],
                                            internal_dns: None,
                                            ..Default::default()
                                        },
                                    )),
                                }),
                            }),
                        ))),
                    ),
                    // A switch hosting a virtio-blk device on its first
                    // downstream port.
                    pcie_root_port("rp3", false, Some(attachment_switch(switch))),
                    // Empty hotplug-capable port for AddPcieDevice.
                    pcie_root_port("rphp", true, None),
                    // virtio-rtc behind a root port.
                    pcie_root_port(
                        "rp4",
                        false,
                        Some(attachment_device(virtio_device(
                            vmservice::virtio_device::Kind::Rtc(vmservice::VirtioRtc {}),
                        ))),
                    ),
                    // Writable file-backed virtio-pmem behind a root port.
                    pcie_root_port(
                        "rp5",
                        false,
                        Some(attachment_device(virtio_device(file_pmem(&pmem_path)))),
                    ),
                ],
                ..Default::default()
            };
            (
                None,
                Some(vmservice::NumaConfig {
                    nodes: vec![
                        vmservice::NumaNode {
                            memory: Some(vmservice::NodeMemoryConfig {
                                memory_mb: 128,
                                ..Default::default()
                            }),
                            vps: None,
                        },
                        vmservice::NumaNode {
                            memory: Some(vmservice::NodeMemoryConfig {
                                memory_mb: 128,
                                ..Default::default()
                            }),
                            vps: None,
                        },
                    ],
                    distances: vec![vmservice::NumaDistance {
                        src: 0,
                        dst: 1,
                        distance: 20,
                    }],
                }),
                Some(vmservice::ProcessorConfig {
                    processor_count: 2,
                    ..Default::default()
                }),
                Some(vmservice::PcieTopologyConfig {
                    root_complexes: vec![root_complex],
                    generic_initiators: vec![vmservice::PcieGenericInitiator {
                        port_name: "sw0-dp0".to_string(),
                        node: 1,
                    }],
                }),
            )
        } else if i == 2 {
            (
                Some(vmservice::MemoryConfig {
                    memory_mb: 256,
                    ..Default::default()
                }),
                None,
                Some(vmservice::ProcessorConfig {
                    processor_count: 2,
                    ..Default::default()
                }),
                Some(vmservice::PcieTopologyConfig {
                    root_complexes: vec![vmservice::PcieRootComplex {
                        name: "rc0".to_string(),
                        end_bus: 255,
                        low_mmio: 64 * 1024 * 1024,
                        high_mmio: 1024 * 1024 * 1024,
                        root_ports: vec![
                            virtio_console_file_port("console", &console_path, false),
                            virtio_console_file_port("console-append", &append_console_path, true),
                        ],
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
            )
        } else {
            (
                Some(vmservice::MemoryConfig {
                    memory_mb: 256,
                    ..Default::default()
                }),
                None,
                Some(vmservice::ProcessorConfig {
                    processor_count: 2,
                    ..Default::default()
                }),
                None,
            )
        };
        if i == 1 {
            memory_config.as_mut().unwrap().backing_file_path =
                Some(snapshot_memory_path.to_string_lossy().into_owned());
        }

        let (boot_initrd_path, kernel_cmdline) = if i != 1 {
            (
                pipette_initrd_file.path(),
                format!(
                    "console={console} rdinit=/pipette panic=-1 initcall_blacklist=virtio_vsock_init"
                ),
            )
        } else {
            // The save/restore iteration runs a shell on the serial port, so
            // the test can check that the guest keeps running across restore.
            (
                initrd_path.get(),
                format!("console={console} rdinit=/bin/busybox panic=-1 -- sh"),
            )
        };

        // Exercise SMBIOS identity overrides on iteration 0, where pipette
        // is available to read back the guest's DMI.
        let smbios_config = (i == 0).then(|| vmservice::SmbiosConfig {
            bios: Some(vmservice::smbios_config::Bios {
                vendor: Some(SMBIOS_BIOS_VENDOR.to_string()),
                version: Some(SMBIOS_BIOS_VERSION.to_string()),
                release_date: Some(SMBIOS_BIOS_DATE.to_string()),
                release: Some(vmservice::smbios_config::bios::Release {
                    major: SMBIOS_BIOS_RELEASE_MAJOR,
                    minor: SMBIOS_BIOS_RELEASE_MINOR,
                }),
            }),
            system: Some(vmservice::smbios_config::System {
                manufacturer: Some(SMBIOS_SYS_MANUFACTURER.to_string()),
                product_name: Some(SMBIOS_SYS_PRODUCT.to_string()),
                version: Some(SMBIOS_SYS_VERSION.to_string()),
                serial_number: Some(SMBIOS_SYS_SERIAL.to_string()),
                sku_number: Some(SMBIOS_SYS_SKU.to_string()),
                family: Some(SMBIOS_SYS_FAMILY.to_string()),
                uuid: Some(SMBIOS_SYS_UUID.to_string()),
            }),
        });

        let vm_config = vmservice::VmConfig {
            memory_config,
            numa_config,
            processor_config,
            pcie,
            boot_config: Some(vmservice::vm_config::BootConfig::DirectBoot(
                vmservice::DirectBoot {
                    kernel_path: kernel_path.get().to_string_lossy().to_string(),
                    initrd_path: boot_initrd_path.to_string_lossy().to_string(),
                    kernel_cmdline,
                },
            )),
            serial_config: Some(vmservice::SerialConfig {
                ports: vec![vmservice::serial_config::Config {
                    port: 0,
                    socket_path: com1_path.to_string_lossy().into(),
                    connect: use_connect,
                }],
            }),
            devices_config: Some(vmservice::DevicesConfig {
                nic_config: vec![vmservice::NicConfig {
                    nic_id: consomme_nic_id.clone(),
                    mac_address: "00-15-5D-12-12-12".to_string(),
                    frontend: if i == 1 {
                        vmservice::NicFrontend::Virtio as i32
                    } else {
                        vmservice::NicFrontend::Vmbus as i32
                    },
                    backend: Some(vmservice::nic_config::Backend::Consomme(
                        vmservice::ConsommeBackend {
                            cidr: String::new(),
                            ports: vec![vmservice::PortConfig {
                                host_port: host_port.into(),
                                guest_port: 80,
                                protocol: vmservice::IpProtocol::Tcp as i32,
                                host_address: host_address.to_string(),
                            }],
                            internal_dns: None,
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }],
                virtio_consoles: console_paths
                    .iter()
                    .map(|path| vmservice::VirtioConsoleConfig {
                        socket_path: path.to_string_lossy().into(),
                        connect: use_connect,
                    })
                    .collect(),
                virtiofs_config: if i == 1 {
                    vec![]
                } else {
                    vec![vmservice::VirtioFs {
                        tag: "testfs".to_string(),
                        root_path: virtiofs_root.to_string_lossy().into(),
                        mount_options: if i == 0 { "ro" } else { "" }.to_string(),
                        windows_options: None,
                        num_queues: None,
                    }]
                },
                // A SCSI controller keeps a request channel
                // alive for the lifetime of the VM, which used
                // to stop the VM worker from ever finishing its
                // stop. Attach a disk so that the teardown and
                // quit paths below cover that.
                scsi_disks: vec![vmservice::ScsiDisk {
                    controller: 0,
                    lun: 0,
                    host_path: scsi_disk_path.to_string_lossy().into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            hvsocket_config: (i != 1).then(|| vmservice::HvSocketConfig {
                path: hvsocket_path.to_string_lossy().to_string(),
            }),
            smbios_config,
            ..Default::default()
        };
        let restore_config = (i == 1).then(|| {
            let mut config = vm_config.clone();
            config.memory_config.as_mut().unwrap().backing_file_path = None;
            config
        });
        client
            .call()
            .start(
                vmservice::Vm::CreateVm,
                vmservice::CreateVmRequest {
                    config: Some(vm_config),
                    log_id: String::new(),
                },
            )
            .await
            .unwrap();

        assert_eq!(
            TcpListener::bind((probe_address, host_port))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AddrInUse,
            "CreateVm should bind the requested host address"
        );
        // An explicit loopback address must not become a wildcard bind.
        if host_address.is_empty() {
            #[cfg(not(windows))]
            assert_eq!(
                TcpListener::bind(("127.0.0.2", host_port))
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::AddrInUse,
                "an empty host address should retain the wildcard default"
            );
        } else {
            drop(
                TcpListener::bind(("127.0.0.2", host_port))
                    .context("port forward unexpectedly bound another address")?,
            );
        }

        let props = query_props!().await.unwrap();
        assert_eq!(
            props.state,
            vmservice::VmState::Paused as i32,
            "VM should be PAUSED immediately after CreateVm"
        );
        assert!(
            props.memory_stats.is_none() && props.processor_stats.is_none(),
            "memory/processor stats should be unset, not zeroed"
        );

        // Builds a Consomme port update or removal for the test NIC.
        let consomme_port_change =
            |modify_type: vmservice::ModifyType, protocol: i32, host_address: &str| {
                vmservice::ModifyResourceRequest {
                    r#type: modify_type as i32,
                    resource: Some(vmservice::modify_resource_request::Resource::NicConfig(
                        vmservice::NicConfig {
                            nic_id: consomme_nic_id.clone(),
                            mac_address: "00-15-5D-12-12-12".to_string(),
                            backend: Some(vmservice::nic_config::Backend::Consomme(
                                vmservice::ConsommeBackend {
                                    cidr: String::new(),
                                    ports: vec![vmservice::PortConfig {
                                        host_port: 8080,
                                        guest_port: 80,
                                        protocol,
                                        host_address: host_address.to_string(),
                                    }],
                                    internal_dns: None,
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                }
            };

        // Consomme port changes are serviced by the NIC's queue processing,
        // which doesn't run while the VM is paused, so they are rejected until
        // the VM runs. Port validation is exercised once the VM is running.
        for modify_type in [vmservice::ModifyType::Update, vmservice::ModifyType::Remove] {
            let err = client
                .call()
                .start(
                    vmservice::Vm::ModifyResource,
                    consomme_port_change(modify_type, vmservice::IpProtocol::Tcp as i32, ""),
                )
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                mesh_rpc::service::Code::FailedPrecondition as i32,
                "consomme port change while paused: {}",
                err.message
            );
        }

        // DNS record changes are serviced the same way, so they are rejected
        // while paused too.
        let err = client
            .call()
            .start(
                vmservice::Vm::ModifyResource,
                vmservice::ModifyResourceRequest {
                    r#type: vmservice::ModifyType::Update as i32,
                    resource: Some(vmservice::modify_resource_request::Resource::NicConfig(
                        vmservice::NicConfig {
                            nic_id: consomme_nic_id.clone(),
                            backend: Some(vmservice::nic_config::Backend::Consomme(
                                vmservice::ConsommeBackend {
                                    operation: Some(
                                        vmservice::consomme_backend::Operation::AddDnsRecord(
                                            vmservice::AddDnsRecordRequest {
                                                name: "host.example".to_string(),
                                                address: "192.0.2.1".to_string(),
                                            },
                                        ),
                                    ),
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    )),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            mesh_rpc::service::Code::FailedPrecondition as i32,
            "consomme DNS record change while paused: {}",
            err.message
        );

        // On iteration 0, exercise AddPcieDevice/RemovePcieDevice with
        // both a simple virtio device and one with a host backend.
        if i == 0 {
            client
                .call()
                .start(
                    vmservice::Vm::AddPcieDevice,
                    vmservice::AddPcieDeviceRequest {
                        port_name: "rphp".to_string(),
                        device: Some(virtio_device(vmservice::virtio_device::Kind::Rng(
                            vmservice::VirtioRng {},
                        ))),
                    },
                )
                .await
                .unwrap();

            client
                .call()
                .start(
                    vmservice::Vm::RemovePcieDevice,
                    vmservice::RemovePcieDeviceRequest {
                        port_name: "rphp".to_string(),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();

            client
                .call()
                .start(
                    vmservice::Vm::AddPcieDevice,
                    vmservice::AddPcieDeviceRequest {
                        port_name: "rphp".to_string(),
                        device: Some(virtio_device(vmservice::virtio_device::Kind::Rtc(
                            vmservice::VirtioRtc {},
                        ))),
                    },
                )
                .await
                .unwrap();

            client
                .call()
                .start(
                    vmservice::Vm::RemovePcieDevice,
                    vmservice::RemovePcieDeviceRequest {
                        port_name: "rphp".to_string(),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();

            let err = client
                .call()
                .start(
                    vmservice::Vm::AddPcieDevice,
                    vmservice::AddPcieDeviceRequest {
                        port_name: "rphp".to_string(),
                        device: Some(virtio_device(vmservice::virtio_device::Kind::Pmem(
                            vmservice::VirtioPmem {
                                backend: None,
                                read_only: false,
                            },
                        ))),
                    },
                )
                .await
                .unwrap_err();
            assert!(
                err.message.contains("missing pmem backend"),
                "unexpected error: {}",
                err.message
            );

            client
                .call()
                .start(
                    vmservice::Vm::AddPcieDevice,
                    vmservice::AddPcieDeviceRequest {
                        port_name: "rphp".to_string(),
                        device: Some(virtio_device(file_pmem(&hotplug_pmem_path))),
                    },
                )
                .await
                .unwrap();

            client
                .call()
                .start(
                    vmservice::Vm::RemovePcieDevice,
                    vmservice::RemovePcieDeviceRequest {
                        port_name: "rphp".to_string(),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();

            client
                .call()
                .start(
                    vmservice::Vm::AddPcieDevice,
                    vmservice::AddPcieDeviceRequest {
                        port_name: "rphp".to_string(),
                        device: Some(virtio_device(vmservice::virtio_device::Kind::Fs(
                            vmservice::VirtioFs {
                                tag: "hotplugfs".to_string(),
                                root_path: hotplug_virtiofs_root.to_string_lossy().into(),
                                mount_options: "ro".to_string(),
                                windows_options: None,
                                num_queues: None,
                            },
                        ))),
                    },
                )
                .await
                .unwrap();

            client
                .call()
                .start(
                    vmservice::Vm::RemovePcieDevice,
                    vmservice::RemovePcieDeviceRequest {
                        port_name: "rphp".to_string(),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            #[cfg(windows)]
            {
                let instance_id = Guid::new_random();
                client
                    .call()
                    .start(
                        vmservice::Vm::AddVpciDevice,
                        virtio_fs_vpci_request(
                            &instance_id,
                            "vpci-fs",
                            &hotplug_virtiofs_root,
                            false,
                        ),
                    )
                    .await
                    .unwrap();
                client
                    .call()
                    .start(
                        vmservice::Vm::RemoveVpciDevice,
                        vmservice::RemoveVpciDeviceRequest {
                            instance_id: instance_id.to_string(),
                        },
                    )
                    .await
                    .unwrap();
            }
        }

        // Get the serial connection - either by accepting on our listener
        // (connect: true) or connecting to the VM's socket (connect: false).
        let com1 = if let Some(listener) = com1_listener {
            let (stream, _) = listener.accept().unwrap();
            stream
        } else {
            UnixStream::connect(&com1_path).unwrap()
        };

        let mut consoles = Vec::new();
        for (path, listener) in console_paths.iter().zip(console_listeners) {
            let console = if let Some(listener) = listener {
                let (stream, _) = listener.accept()?;
                stream
            } else {
                UnixStream::connect(path)?
            };
            consoles.push(PolledSocket::new(&driver, console)?);
        }

        let com1 = PolledSocket::new(&driver, com1).unwrap();
        let com1_log = params.log_source.log_file("linux").unwrap();
        // The save/restore iteration drives a shell on COM1; the others only
        // log it.
        let (_com1_task, mut com1_shell) = if i == 1 {
            (None, Some(SerialShell::new(&driver, com1, com1_log)))
        } else {
            (
                Some(driver.spawn("com1", petri::log_task(com1_log, com1, "linux com1"))),
                None,
            )
        };

        assert_eq!(
            client
                .call()
                .timeout(Some(Duration::from_millis(100)))
                .start(vmservice::Vm::WaitVm, (),)
                .await
                .unwrap_err()
                .code,
            mesh_rpc::service::Code::DeadlineExceeded as i32
        );

        let waiter = client.call().start(vmservice::Vm::WaitVm, ());

        match i {
            0 | 2 => {
                client
                    .call()
                    .start(vmservice::Vm::ResumeVm, ())
                    .await
                    .unwrap();

                let props = query_props!().await.unwrap();
                assert_eq!(
                    props.state,
                    vmservice::VmState::Running as i32,
                    "after ResumeVm, expected RUNNING"
                );

                if let Some(listener) = pipette_listener {
                    let mut listener = PolledSocket::new(&driver, listener)?;
                    let (conn, _) = listener.accept().await?;
                    let conn = PolledSocket::new(&driver, conn)?;
                    let agent = pipette_client::PipetteClient::new(
                        &driver,
                        conn,
                        params.log_source.output_dir(),
                    )
                    .await?;
                    if i == 2 {
                        let sh = agent.unix_shell();
                        cmd!(sh, "sh -c 'printf ttrpc-console-file-marker > /dev/hvc0'")
                            .run()
                            .await?;
                        cmd!(sh, "sh -c 'printf ttrpc-console-append-marker > /dev/hvc1'")
                            .run()
                            .await?;
                    } else {
                        let sh = agent.unix_shell();
                        for (index, marker) in console_markers.iter().enumerate() {
                            let command = format!("printf {marker} > /dev/hvc{index}");
                            cmd!(sh, "sh -c {command}").run().await?;
                        }
                        validate_pcie_config(&agent).await?;
                        if i == 0 {
                            validate_pmem(&agent, &pmem_path, "pmem0").await?;
                        }
                        #[cfg(windows)]
                        {
                            validate_vpci_pmem_hotplug(&client, &agent, tempdir.path()).await?;
                            mount_virtio_fs(&agent, "testfs", "/mnt/testfs").await?;
                            validate_virtio_fs_access(&agent, "/mnt/testfs", &virtiofs_root, true)
                                .await?;
                            let sh = agent.unix_shell();
                            cmd!(sh, "umount /mnt/testfs").run().await?;
                            validate_vpci_virtio_fs_hotplug(
                                &client,
                                &agent,
                                &hotplug_virtiofs_root,
                                &second_hotplug_virtiofs_root,
                            )
                            .await?;
                        }
                        validate_smbios(&agent).await?;
                    }
                    agent.power_off().await?;
                }

                waiter.await.unwrap();

                let props = query_props!().await.unwrap();
                assert_eq!(
                    props.state,
                    vmservice::VmState::Halted as i32,
                    "guest powered off, expected HALTED"
                );
                assert!(
                    props.halt_reason.as_deref().is_some_and(|r| !r.is_empty()),
                    "HALTED state should carry a halt_reason"
                );

                if i == 0 {
                    if let Err(error) = client.call().start(vmservice::Vm::TeardownVm, ()).await {
                        return Err(openvmm_rpc_failure(
                            "TeardownVm",
                            error,
                            &mut child,
                            stderr_task,
                        )
                        .await);
                    }

                    CancelContext::new()
                        .with_timeout(Duration::from_mins(1))
                        .until_cancelled(async {
                            for (console, marker) in consoles.iter_mut().zip(console_markers) {
                                let mut output = Vec::new();
                                console.read_to_end(&mut output).await?;
                                assert_eq!(
                                    output,
                                    marker.as_bytes(),
                                    "virtio console output reached the wrong socket"
                                );
                            }
                            anyhow::Ok(())
                        })
                        .await
                        .context("timed out reading virtio console output")??;

                    let props = query_props!().await.unwrap();
                    assert_eq!(
                        props.state,
                        vmservice::VmState::Uninitialized as i32,
                        "after TeardownVm, expected UNINITIALIZED"
                    );
                    assert!(
                        props.halt_reason.is_none(),
                        "after TeardownVm, halt_reason should be cleared"
                    );

                    client
                        .call()
                        .start(vmservice::Vm::WaitVm, ())
                        .await
                        .unwrap_err();
                } else {
                    let _ = client.call().start(vmservice::Vm::Quit, ()).await;
                }
            }
            1 => {
                client
                    .call()
                    .start(vmservice::Vm::ResumeVm, ())
                    .await
                    .unwrap();

                let props = query_props!().await.unwrap();
                assert_eq!(
                    props.state,
                    vmservice::VmState::Running as i32,
                    "after ResumeVm, expected RUNNING"
                );

                let shell = com1_shell.as_mut().unwrap();
                shell
                    .wait_for("job control turned off", 0, SERIAL_BOOT_TIMEOUT)
                    .await?;

                // Invalid options exercise Consomme update/remove without
                // binding a port.
                for modify_type in [vmservice::ModifyType::Update, vmservice::ModifyType::Remove] {
                    for (protocol, host_address, expected_error) in [
                        (99, "", "invalid protocol"),
                        (
                            vmservice::IpProtocol::Tcp as i32,
                            "not-an-ip-address",
                            "invalid host address",
                        ),
                        (
                            vmservice::IpProtocol::Udp as i32,
                            "127.0.0.1:8080",
                            "invalid host address",
                        ),
                    ] {
                        let err = client
                            .call()
                            .start(
                                vmservice::Vm::ModifyResource,
                                consomme_port_change(modify_type, protocol, host_address),
                            )
                            .await
                            .unwrap_err();
                        assert!(
                            err.message.contains(expected_error),
                            "expected {expected_error}, got: {}",
                            err.message
                        );
                    }
                }

                client
                    .call()
                    .start(vmservice::Vm::PauseVm, ())
                    .await
                    .unwrap();
                let props = query_props!().await.unwrap();
                assert_eq!(
                    props.state,
                    vmservice::VmState::Paused as i32,
                    "after PauseVm, expected PAUSED"
                );
                client
                    .call()
                    .start(vmservice::Vm::ResumeVm, ())
                    .await
                    .unwrap();
                let props = query_props!().await.unwrap();
                assert_eq!(
                    props.state,
                    vmservice::VmState::Running as i32,
                    "after ResumeVm, expected RUNNING"
                );
                shell
                    .run("COW_MARKER=original; echo PRE-$((40+2))", "PRE-42")
                    .await?;

                // An existing destination is rejected before the VM is paused.
                std::fs::create_dir_all(&snapshot_path).unwrap();
                let err = client
                    .call()
                    .start(
                        vmservice::Vm::SaveVm,
                        vmservice::SaveVmRequest {
                            destination_dir: snapshot_path.to_string_lossy().into_owned(),
                        },
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.code,
                    mesh_rpc::service::Code::FailedPrecondition as i32,
                    "SaveVm into an existing directory: {}",
                    err.message
                );
                assert!(
                    std::fs::read_dir(&snapshot_path).unwrap().next().is_none(),
                    "a rejected SaveVm must not write into the existing directory"
                );
                let props = query_props!().await.unwrap();
                assert_eq!(
                    props.state,
                    vmservice::VmState::Running as i32,
                    "a rejected SaveVm should leave the VM running"
                );
                std::fs::remove_dir(&snapshot_path).unwrap();

                let save_result = client
                    .call()
                    .start(
                        vmservice::Vm::SaveVm,
                        vmservice::SaveVmRequest {
                            destination_dir: snapshot_path.to_string_lossy().into_owned(),
                        },
                    )
                    .await
                    .unwrap();
                let snapshot_id = save_result.snapshot_id;
                let parsed_id: Guid = snapshot_id
                    .parse()
                    .expect("SaveVm should return a GUID string");
                assert!(
                    !parsed_id.is_zero(),
                    "SaveVm should return a non-zero snapshot ID"
                );
                for name in ["manifest.bin", "state.bin", "memory.bin"] {
                    assert!(
                        snapshot_path.join(name).exists(),
                        "SaveVm should create {name}"
                    );
                }
                let props = query_props!().await.unwrap();
                assert_eq!(
                    props.state,
                    vmservice::VmState::Halted as i32,
                    "SaveVm should leave the VM terminal"
                );
                assert_eq!(
                    props.halt_reason.as_deref(),
                    Some("snapshot saved"),
                    "SaveVm should report why the VM is terminal"
                );
                client
                    .call()
                    .start(vmservice::Vm::ResumeVm, ())
                    .await
                    .unwrap_err();

                // A second save is rejected, even to a new directory, because
                // both snapshots would share the VM's memory backing file.
                let second_snapshot_path = tempdir.path().join(format!("snapshot-second-{i}"));
                let err = client
                    .call()
                    .start(
                        vmservice::Vm::SaveVm,
                        vmservice::SaveVmRequest {
                            destination_dir: second_snapshot_path.to_string_lossy().into_owned(),
                        },
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.code,
                    mesh_rpc::service::Code::FailedPrecondition as i32,
                    "second SaveVm: {}",
                    err.message
                );
                assert!(
                    !second_snapshot_path.exists(),
                    "a rejected second SaveVm must not create its destination"
                );
                client
                    .call()
                    .start(vmservice::Vm::ResumeVm, ())
                    .await
                    .unwrap_err();

                // The VM is terminal after the save, so changes fail at the
                // lifecycle gate rather than waiting on device state.
                let err = client
                    .call()
                    .start(
                        vmservice::Vm::ModifyResource,
                        consomme_port_change(
                            vmservice::ModifyType::Update,
                            vmservice::IpProtocol::Tcp as i32,
                            "",
                        ),
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.code,
                    mesh_rpc::service::Code::FailedPrecondition as i32,
                    "consomme port change after terminal SaveVm: {}",
                    err.message
                );

                let err = client
                    .call()
                    .start(vmservice::Vm::TeardownVm, ())
                    .await
                    .unwrap_err();
                assert_eq!(err.code, mesh_rpc::service::Code::FailedPrecondition as i32);
                let _ = client.call().start(vmservice::Vm::Quit, ()).await;
                waiter.await.unwrap();
                assert!(child.wait().await?.success());
                stderr_task
                    .await
                    .context("failed to drain OpenVMM stderr after saved-source Quit")?;
                (child, client, stderr_task) = launch_openvmm(
                    &driver,
                    params.log_source,
                    &openvmm,
                    &socket_path,
                    &pidfile_path,
                )
                .await?;

                for kind in [vmservice::RestoreKind::Unspecified as i32, 99] {
                    let err = client
                        .call()
                        .start(
                            vmservice::Vm::RestoreVm,
                            vmservice::RestoreVmRequest {
                                source_dir: snapshot_path.to_string_lossy().into_owned(),
                                config: restore_config.clone(),
                                expected_snapshot_id: None,
                                resume: false,
                                kind,
                            },
                        )
                        .await
                        .unwrap_err();
                    assert_eq!(
                        err.code,
                        mesh_rpc::service::Code::InvalidArgument as i32,
                        "RestoreVm with restore kind {kind}: {}",
                        err.message
                    );
                }

                let err = client
                    .call()
                    .start(
                        vmservice::Vm::RestoreVm,
                        vmservice::RestoreVmRequest {
                            source_dir: snapshot_path.to_string_lossy().into_owned(),
                            config: restore_config.clone(),
                            expected_snapshot_id: Some("not-a-guid".to_string()),
                            resume: false,
                            kind: vmservice::RestoreKind::SameVm as i32,
                        },
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.code,
                    mesh_rpc::service::Code::InvalidArgument as i32,
                    "RestoreVm with a malformed snapshot ID: {}",
                    err.message
                );

                let wrong_snapshot_id = Guid::new_random().to_string();
                let err = client
                    .call()
                    .start(
                        vmservice::Vm::RestoreVm,
                        vmservice::RestoreVmRequest {
                            source_dir: snapshot_path.to_string_lossy().into_owned(),
                            config: restore_config.clone(),
                            expected_snapshot_id: Some(wrong_snapshot_id),
                            resume: false,
                            kind: vmservice::RestoreKind::SameVm as i32,
                        },
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.code,
                    mesh_rpc::service::Code::FailedPrecondition as i32,
                    "RestoreVm with the wrong snapshot ID: {}",
                    err.message
                );

                let cow_config = || {
                    let mut config = restore_config.clone().unwrap();
                    let memory = config.memory_config.take().unwrap();
                    config.numa_config = Some(vmservice::NumaConfig {
                        nodes: vec![vmservice::NumaNode {
                            memory: Some(vmservice::NodeMemoryConfig {
                                memory_mb: memory.memory_mb,
                                source: Some(vmservice::MemorySource {
                                    kind: Some(vmservice::memory_source::Kind::Snapshot(
                                        vmservice::SnapshotMemorySource {
                                            population:
                                                vmservice::SnapshotMemoryPopulation::CopyOnWrite
                                                    as i32,
                                        },
                                    )),
                                }),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }],
                        ..Default::default()
                    });
                    config
                };
                let mut conflicting_config = cow_config();
                conflicting_config.memory_config =
                    restore_config.as_ref().unwrap().memory_config.clone();
                let err = client
                    .call()
                    .start(
                        vmservice::Vm::RestoreVm,
                        vmservice::RestoreVmRequest {
                            source_dir: snapshot_path.to_string_lossy().into_owned(),
                            config: Some(conflicting_config),
                            expected_snapshot_id: Some(snapshot_id.clone()),
                            resume: false,
                            kind: vmservice::RestoreKind::Clone as i32,
                        },
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.code,
                    mesh_rpc::service::Code::InvalidArgument as i32,
                    "CoW RestoreVm with both memory_config and numa_config: {}",
                    err.message
                );

                // Both clones must start from the saved shell state, not the
                // preceding clone's writes. The in-place restore below must
                // still start from the original snapshot too.
                for clone in 0..2 {
                    let restored = client
                        .call()
                        .start(
                            vmservice::Vm::RestoreVm,
                            vmservice::RestoreVmRequest {
                                source_dir: snapshot_path.to_string_lossy().into_owned(),
                                config: Some(cow_config()),
                                expected_snapshot_id: Some(snapshot_id.clone()),
                                resume: false,
                                kind: vmservice::RestoreKind::Clone as i32,
                            },
                        )
                        .await
                        .unwrap();
                    assert_eq!(restored.snapshot_id, snapshot_id);
                    assert_eq!(
                        query_props!().await.unwrap().state,
                        vmservice::VmState::Paused as i32
                    );
                    let cow_save_path = tempdir.path().join(format!("cow-save-{clone}"));
                    let err = client
                        .call()
                        .start(
                            vmservice::Vm::SaveVm,
                            vmservice::SaveVmRequest {
                                destination_dir: cow_save_path.to_string_lossy().into_owned(),
                            },
                        )
                        .await
                        .unwrap_err();
                    assert_eq!(
                        err.code,
                        mesh_rpc::service::Code::FailedPrecondition as i32,
                        "SaveVm after CoW restore: {}",
                        err.message
                    );
                    assert!(!cow_save_path.exists());
                    if petri_artifacts_common::tags::MachineArch::host()
                        == petri_artifacts_common::tags::MachineArch::X86_64
                    {
                        let mut shell = SerialShell::new(
                            &driver,
                            PolledSocket::new(&driver, UnixStream::connect(&com1_path)?)?,
                            params.log_source.log_file(&format!("linux-cow-{clone}"))?,
                        );
                        client
                            .call()
                            .start(vmservice::Vm::ResumeVm, ())
                            .await
                            .unwrap();
                        shell
                            .run(
                                "test \"$COW_MARKER\" = original && COW_MARKER=clone && echo COW-$COW_MARKER-$((40+7))",
                                "COW-clone-47",
                            )
                            .await?;
                        assert!(
                            !shell.output.contains("Linux version"),
                            "the CoW clone rebooted"
                        );
                    }
                    client
                        .call()
                        .start(vmservice::Vm::TeardownVm, ())
                        .await
                        .unwrap();
                }

                let restore_result = client
                    .call()
                    .start(
                        vmservice::Vm::RestoreVm,
                        vmservice::RestoreVmRequest {
                            source_dir: snapshot_path.to_string_lossy().into_owned(),
                            config: restore_config.clone(),
                            // The expected ID is compared as a GUID, so case
                            // doesn't matter.
                            expected_snapshot_id: Some(snapshot_id.to_uppercase()),
                            resume: false,
                            kind: vmservice::RestoreKind::Clone as i32,
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    restore_result.snapshot_id, snapshot_id,
                    "RestoreVm should return the snapshot ID from the manifest"
                );
                let props = query_props!().await.unwrap();
                assert_eq!(
                    props.state,
                    vmservice::VmState::Paused as i32,
                    "RestoreVm should leave the VM paused when resume is false"
                );

                // aarch64 saves only part of the processor state (for example,
                // not the GIC or timer state), so a restored aarch64 guest
                // can't run yet. The petri OpenVMM backend also skips its
                // save/restore check on aarch64.
                if petri_artifacts_common::tags::MachineArch::host()
                    == petri_artifacts_common::tags::MachineArch::X86_64
                {
                    // The restored guest continues where it was saved, without
                    // rebooting.
                    let mut shell = SerialShell::new(
                        &driver,
                        PolledSocket::new(&driver, UnixStream::connect(&com1_path)?)?,
                        params.log_source.log_file("linux-restored")?,
                    );
                    client
                        .call()
                        .start(vmservice::Vm::ResumeVm, ())
                        .await
                        .unwrap();
                    let props = query_props!().await.unwrap();
                    assert_eq!(
                        props.state,
                        vmservice::VmState::Running as i32,
                        "after resuming the restored VM, expected RUNNING"
                    );
                    shell
                        .run(
                            "test \"$COW_MARKER\" = original && echo POST-$((40+3))",
                            "POST-43",
                        )
                        .await?;
                    assert!(
                        !shell.output.contains("Linux version"),
                        "the restored guest rebooted"
                    );

                    // Save the restored VM to a new snapshot, and restore that one
                    // with `resume: true`. The first snapshot can't be restored
                    // again because restore uses its memory in place.
                    let save_result = client
                        .call()
                        .start(
                            vmservice::Vm::SaveVm,
                            vmservice::SaveVmRequest {
                                destination_dir: second_snapshot_path
                                    .to_string_lossy()
                                    .into_owned(),
                            },
                        )
                        .await
                        .unwrap();
                    let second_snapshot_id = save_result.snapshot_id;
                    assert_ne!(
                        second_snapshot_id, snapshot_id,
                        "each SaveVm should generate a new snapshot ID"
                    );
                    let _ = client.call().start(vmservice::Vm::Quit, ()).await;
                    assert!(child.wait().await?.success());
                    stderr_task
                        .await
                        .context("failed to drain OpenVMM stderr after second SaveVm Quit")?;
                    drop(shell);
                    (child, client, stderr_task) = launch_openvmm(
                        &driver,
                        params.log_source,
                        &openvmm,
                        &socket_path,
                        &pidfile_path,
                    )
                    .await?;

                    let restore_result = client
                        .call()
                        .start(
                            vmservice::Vm::RestoreVm,
                            vmservice::RestoreVmRequest {
                                source_dir: second_snapshot_path.to_string_lossy().into_owned(),
                                config: restore_config,
                                expected_snapshot_id: Some(second_snapshot_id.clone()),
                                resume: true,
                                kind: vmservice::RestoreKind::SameVm as i32,
                            },
                        )
                        .await
                        .unwrap();
                    assert_eq!(restore_result.snapshot_id, second_snapshot_id);
                    let props = query_props!().await.unwrap();
                    assert_eq!(
                        props.state,
                        vmservice::VmState::Running as i32,
                        "RestoreVm should leave the VM running when resume is true"
                    );
                    let mut shell = SerialShell::new(
                        &driver,
                        PolledSocket::new(&driver, UnixStream::connect(&com1_path)?)?,
                        params.log_source.log_file("linux-restored-resume")?,
                    );
                    shell.run("echo RESUME-$((40+4))", "RESUME-44").await?;
                    assert!(
                        !shell.output.contains("Linux version"),
                        "the guest restored with resume rebooted"
                    );
                }

                client
                    .call()
                    .start(vmservice::Vm::TeardownVm, ())
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }
    }

    let exit_status = child.wait().await?;

    // Wait until the stderr pump reaches EOF before evaluating the exit
    // status. Otherwise a process abort can lose its final panic diagnostics
    // when the test returns and drops the task.
    stderr_task
        .await
        .context("failed to drain openvmm stderr after process exit")?;

    // Surface the OpenVMM exit status so that abnormal exits (e.g. an abort
    // from a panic — the workspace uses `panic = 'abort'`) are visible in
    // test logs alongside any pidfile/cleanup assertion below.
    tracing::info!(?exit_status, "openvmm exited");
    assert!(
        exit_status.success(),
        "openvmm exited abnormally: {:?}",
        exit_status
    );
    validate_console_file(&console_file_path, "ttrpc-console-file-marker", None)?;
    validate_console_file(
        &append_console_path,
        "ttrpc-console-append-marker",
        Some("stale append contents"),
    )?;

    // Verify the pidfile was cleaned up on exit.
    assert!(
        !pidfile_path.exists(),
        "pidfile should be removed after exit"
    );

    Ok(())
}

/// Reports an RPC failure together with the OpenVMM process exit status.
///
/// A closed ttrpc channel can be the first observable sign that OpenVMM
/// aborted. Wait briefly for the process and drain stderr before constructing
/// the test error so the failure keeps the diagnostics that explain it.
async fn openvmm_rpc_failure(
    operation: &str,
    rpc_error: mesh_rpc::service::Status,
    child: &mut TestChild,
    stderr_task: Task<anyhow::Result<()>>,
) -> anyhow::Error {
    let wait_result = CancelContext::new()
        .with_timeout(Duration::from_secs(10))
        .until_cancelled(child.wait())
        .await;

    match wait_result {
        Ok(Ok(exit_status)) => {
            let stderr_result = stderr_task.await;
            match stderr_result {
                Ok(()) => anyhow::anyhow!(
                    "{operation} RPC failed: {rpc_error:?}; openvmm exited with {exit_status}"
                ),
                Err(stderr_error) => anyhow::anyhow!(
                    "{operation} RPC failed: {rpc_error:?}; openvmm exited with {exit_status}; \
                     failed to drain openvmm stderr: {stderr_error:#}"
                ),
            }
        }
        Ok(Err(wait_error)) => anyhow::anyhow!(
            "{operation} RPC failed: {rpc_error:?}; failed to wait for openvmm: {wait_error}"
        ),
        Err(timeout_error) => anyhow::anyhow!(
            "{operation} RPC failed: {rpc_error:?}; timed out waiting for openvmm to exit: \
             {timeout_error}"
        ),
    }
}

petri::multitest!(
    [
        ("test_ttrpc_uefi_boot", false),
        ("test_ttrpc_uefi_vmgs", true),
    ]
    .into_iter()
    .map(|(name, with_vmgs)| petri::SimpleTest::new_async(
        name,
        move |resolver| {
            let openvmm = resolver.require(artifacts::OPENVMM_NATIVE);
            let (firmware, guest_disk) = match petri_artifacts_common::tags::MachineArch::host() {
                petri_artifacts_common::tags::MachineArch::X86_64 => (
                    resolver
                        .require(artifacts::loadable::UEFI_FIRMWARE_X64)
                        .erase(),
                    resolver
                        .require(artifacts::test_vhd::GUEST_TEST_UEFI_X64)
                        .erase(),
                ),
                petri_artifacts_common::tags::MachineArch::Aarch64 => (
                    resolver
                        .require(artifacts::loadable::UEFI_FIRMWARE_AARCH64)
                        .erase(),
                    resolver
                        .require(artifacts::test_vhd::GUEST_TEST_UEFI_AARCH64)
                        .erase(),
                ),
            };
            Some(([openvmm.erase(), firmware, guest_disk], with_vmgs))
        },
        test_ttrpc_uefi_boot
    )
    .into())
    .collect()
);

/// Boots a VM with UEFI firmware over ttrpc, using the `guest_test_uefi` image
/// as the boot disk on a vmbus SCSI controller.
///
/// The `guest_test_uefi` EFI application prints its banner to the UEFI console,
/// which the firmware routes to COM1. Seeing that banner proves the firmware
/// loaded, enumerated the SCSI disk, and launched the application off of it --
/// rather than merely proving the firmware started.
async fn test_ttrpc_uefi_boot(
    params: petri::PetriTestParams<'_>,
    driver: DefaultDriver,
    ([openvmm, firmware_path, guest_disk_path], with_vmgs): ([ResolvedArtifact; 3], bool),
) -> anyhow::Result<()> {
    let tempdir = tempfile::tempdir()?;
    let socket_path = tempdir.path().join("ttrpc.sock");
    let pidfile_path = tempdir.path().join("openvmm.pid");
    let com1_path = tempdir.path().join("com1.sock");
    let vmgs_path = tempdir.path().join("guest.vmgs");

    let (mut child, client, _stderr_task) = launch_openvmm(
        &driver,
        params.log_source,
        &openvmm,
        &socket_path,
        &pidfile_path,
    )
    .await?;

    client
            .call()
            .start(
                vmservice::Vm::CreateVm,
                vmservice::CreateVmRequest {
                    config: Some(vmservice::VmConfig {
                        memory_config: Some(vmservice::MemoryConfig {
                            memory_mb: 512,
                            ..Default::default()
                        }),
                        processor_config: Some(vmservice::ProcessorConfig {
                            processor_count: 1,
                            ..Default::default()
                        }),
                        boot_config: Some(vmservice::vm_config::BootConfig::Uefi(
                            vmservice::Uefi {
                                firmware_path: firmware_path.get().to_string_lossy().to_string(),
                                initial_variables: Some(vmservice::uefi::InitialVariables {
                                    secure_boot_template: vmservice::uefi::initial_variables::SecureBootTemplate::MicrosoftWindows as i32,
                                    ..Default::default()
                                }),
                                secure_boot_enabled: false,
                            },
                        )),
                        vmgs: with_vmgs.then(|| vmservice::VmgsConfig {
                            backend: Some(vmservice::DiskBackend {
                                kind: Some(vmservice::disk_backend::Kind::File(
                                    vmservice::FileDisk {
                                        source: Some(vmservice::file_disk::Source::Path(vmgs_path.to_string_lossy().into())),
                                        create_size_bytes: Some(vmgs_format::VMGS_DEFAULT_CAPACITY),
                                        ..Default::default()
                                    },
                                )),
                            }),
                            provision_condition: vmservice::vmgs_config::ProvisionCondition::OnEmpty as i32,
                        }),
                        // The UEFI watchdog that ends `guest_test_uefi` reports
                        // a reset on aarch64 but a triple fault on x64, so halt
                        // on both rather than rebooting forever.
                        guest_power_actions: Some(vmservice::vm_config::GuestPowerActions {
                            reset: vmservice::vm_config::GuestPowerAction::Halt as i32,
                            watchdog: vmservice::vm_config::GuestPowerAction::Halt as i32,
                            ..Default::default()
                        }),
                        serial_config: Some(vmservice::SerialConfig {
                            ports: vec![vmservice::serial_config::Config {
                                port: 0,
                                socket_path: com1_path.to_string_lossy().into(),
                                connect: false,
                            }],
                        }),
                        devices_config: Some(vmservice::DevicesConfig {
                            scsi_disks: vec![vmservice::ScsiDisk {
                                controller: 0,
                                lun: 0,
                                host_path: guest_disk_path.get().to_string_lossy().to_string(),
                                read_only: true,
                                ..Default::default()
                            }],
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    log_id: String::new(),
                },
            )
            .await
            .unwrap();

    let com1 = PolledSocket::new(&driver, UnixStream::connect(&com1_path)?)?;

    // Drain COM1 for as long as the VM is alive, rather than stopping once
    // the banner shows up. The 16550 only reports its transmit holding
    // register empty once the backend has taken the data, so a guest that
    // keeps printing with nothing draining the socket stalls indefinitely.
    let (marker_send, marker_recv) = mesh::oneshot();
    let _com1_task = driver.spawn(
        "com1",
        log_serial(
            params.log_source.log_file("uefi")?,
            com1,
            [(UEFI_BANNER, marker_send)],
        ),
    );

    // Start waiting for the halt before resuming, so that a guest that
    // reaches the end of its run quickly cannot beat us to it.
    let waiter = client.call().start(vmservice::Vm::WaitVm, ());

    client
        .call()
        .start(vmservice::Vm::ResumeVm, ())
        .await
        .unwrap();

    // The firmware takes a while to initialize and enumerate the SCSI
    // controller before it can launch anything off of the disk.
    CancelContext::new()
        .with_timeout(Duration::from_mins(2))
        .until_cancelled(marker_recv)
        .await
        .context("timed out waiting for the guest UEFI application to run")?
        .context("com1 closed before the guest UEFI application ran")?;

    // `guest_test_uefi` deliberately halts once it has finished its run,
    // so waiting for the halt confirms the guest ran to completion rather
    // than just reaching its first line of output.
    CancelContext::new()
        .with_timeout(Duration::from_mins(2))
        .until_cancelled(waiter)
        .await
        .context("timed out waiting for the guest to halt")?
        .unwrap();

    let props = client
        .call()
        .start(
            vmservice::Vm::PropertiesVm,
            vmservice::PropertiesVmRequest { types: Vec::new() },
        )
        .await
        .unwrap();
    assert_eq!(
        props.state,
        vmservice::VmState::Halted as i32,
        "guest stopped, expected HALTED"
    );
    let halt_reason = props.halt_reason.unwrap_or_default();
    let expected_halt_reason = match petri_artifacts_common::tags::MachineArch::host() {
        petri_artifacts_common::tags::MachineArch::X86_64 => "TripleFault",
        petri_artifacts_common::tags::MachineArch::Aarch64 => "Reset",
    };
    assert!(
        halt_reason.contains(expected_halt_reason),
        "expected a {expected_halt_reason} halt, got {halt_reason:?}"
    );

    // Tearing down a VM that has a SCSI controller used to hang here, so
    // this also covers that: the teardown has to drop the controller's
    // request channel before waiting for the VM worker to stop.
    client
        .call()
        .start(vmservice::Vm::TeardownVm, ())
        .await
        .unwrap();

    if with_vmgs {
        let disk = disk_backend::Disk::new(disk_vhd1::Vhd1Disk::open_fixed(
            std::fs::File::open(&vmgs_path)?,
            true,
        )?)?;
        let mut vmgs = vmgs::Vmgs::open(disk, None).await?;
        let nvram = vmgs.read_file(vmgs::FileId::BIOS_NVRAM).await?;
        anyhow::ensure!(!nvram.is_empty(), "UEFI did not persist variables to VMGS");
    }

    let _ = client.call().start(vmservice::Vm::Quit, ()).await;

    let exit_status = child.wait().await?;
    tracing::info!(?exit_status, "openvmm exited");
    assert!(
        exit_status.success(),
        "openvmm exited abnormally: {:?}",
        exit_status
    );

    Ok(())
}

/// The first thing `guest_test_uefi` prints once the firmware hands off to it.
const UEFI_BANNER: &str = "UEFI vendor =";

/// How long to wait for the guest shell to start after the VM is resumed.
const SERIAL_BOOT_TIMEOUT: Duration = Duration::from_secs(300);

/// A busybox shell on a guest serial port.
///
/// The output is drained and logged in the background for the lifetime of the
/// connection, because the guest stalls if its serial output is not read.
struct SerialShell {
    writer: pal_async::socket::WriteHalf<UnixStream>,
    chunks: mesh::Receiver<String>,
    /// Everything read from the serial port so far.
    output: String,
    _reader: Task<()>,
}

impl SerialShell {
    fn new(
        driver: &DefaultDriver,
        socket: PolledSocket<UnixStream>,
        log_file: petri::PetriLogFile,
    ) -> Self {
        let (mut reader, writer) = socket.split();
        let (send, chunks) = mesh::channel();
        let reader = driver.spawn("serial-shell", async move {
            let mut buf = [0; 4096];
            let mut line = String::new();
            while let Ok(n @ 1..) = reader.read(&mut buf).await {
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                line.push_str(&text);
                while let Some(end) = line.find('\n') {
                    log_file.write_entry(line[..end].trim_end());
                    line.drain(..=end);
                }
                send.send(text);
            }
        });
        Self {
            writer,
            chunks,
            output: String::new(),
            _reader: reader,
        }
    }

    /// Waits until `marker` appears in the output after byte offset `start`.
    async fn wait_for(
        &mut self,
        marker: &str,
        start: usize,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let wait = async {
            while !self.output[start..].contains(marker) {
                let chunk = self
                    .chunks
                    .recv()
                    .await
                    .context("guest serial port closed")?;
                self.output.push_str(&chunk);
            }
            anyhow::Ok(())
        };
        CancelContext::new()
            .with_timeout(timeout)
            .until_cancelled(wait)
            .await
            .with_context(|| format!("timed out waiting for {marker:?} on the guest serial port"))?
    }

    /// Runs `command` in the shell and waits for `expected` in its output.
    async fn run(&mut self, command: &str, expected: &str) -> anyhow::Result<()> {
        let start = self.output.len();
        self.writer
            .write_all(format!("{command}\n").as_bytes())
            .await?;
        let timeout = Duration::from_secs(60);
        self.wait_for(expected, start, timeout).await?;
        // Also wait for the end of the line, so the reader has logged it.
        let end = start + self.output[start..].find(expected).unwrap();
        self.wait_for("\n", end, timeout).await
    }
}

/// Logs everything read from `reader` until the stream ends, signalling
/// `marker_send` the first time `marker` appears in the output.
///
/// This keeps running after the marker is seen: the guest stalls if its serial
/// output is not drained, so the reader has to stay attached for the lifetime
/// of the VM.
async fn log_serial<const N: usize>(
    log_file: petri::PetriLogFile,
    reader: impl futures::AsyncRead + Unpin,
    markers: [(&str, mesh::OneshotSender<()>); N],
) {
    let mut markers = markers.map(|(marker, send)| (marker.as_bytes(), Some(send)));
    let mut reader = futures::io::BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        match reader.read_until(b'\n', &mut line).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(
                    error = &err as &dyn std::error::Error,
                    "error reading from com1"
                );
                break;
            }
        }

        for (marker, send) in &mut markers {
            if line.windows(marker.len()).any(|window| window == *marker) {
                if let Some(send) = send.take() {
                    send.send(());
                }
            }
        }

        log_file.write_entry(String::from_utf8_lossy(&line).trim_end());
        line.clear();
    }
}

/// Wraps a `PcieDeviceKind` as a device attachment behind a PCIe port.
fn attachment_device(device: vmservice::PcieDeviceKind) -> vmservice::PcieAttachment {
    vmservice::PcieAttachment {
        kind: Some(vmservice::pcie_attachment::Kind::Device(device)),
    }
}

/// Wraps a `PcieSwitch` as a switch attachment behind a PCIe port.
fn attachment_switch(switch: vmservice::PcieSwitch) -> vmservice::PcieAttachment {
    vmservice::PcieAttachment {
        kind: Some(vmservice::pcie_attachment::Kind::Switch(switch)),
    }
}

/// Builds a PCIe root port with the given name, hotplug flag, and optional
/// attached device/switch.
fn pcie_root_port(
    name: &str,
    hotplug: bool,
    attached: Option<vmservice::PcieAttachment>,
) -> vmservice::PciePort {
    vmservice::PciePort {
        name: name.to_string(),
        hotplug,
        hotplug_mode: 0,
        attached,
        devfn: None,
        acs_capabilities_supported: None,
        pasid: false,
    }
}

fn virtio_console_file_port(name: &str, path: &Path, append: bool) -> vmservice::PciePort {
    pcie_root_port(
        name,
        false,
        Some(attachment_device(virtio_device(
            vmservice::virtio_device::Kind::Console(vmservice::VirtioConsole {
                backend: Some(vmservice::SerialBackend {
                    kind: Some(vmservice::serial_backend::Kind::File(
                        vmservice::SerialFile {
                            path: path.to_string_lossy().into_owned(),
                            append,
                        },
                    )),
                }),
            }),
        ))),
    )
}

/// Wraps a virtio device function kind as a `PcieDeviceKind`.
fn virtio_device(kind: vmservice::virtio_device::Kind) -> vmservice::PcieDeviceKind {
    vmservice::PcieDeviceKind {
        kind: Some(vmservice::pcie_device_kind::Kind::Virtio(
            vmservice::VirtioDevice { kind: Some(kind) },
        )),
    }
}

fn validate_console_file(path: &Path, marker: &str, preserved: Option<&str>) -> anyhow::Result<()> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read console file '{}'", path.display()))?;
    anyhow::ensure!(
        contents.contains(marker),
        "console file did not contain {marker:?}: {contents:?}"
    );
    match preserved {
        Some(preserved) => anyhow::ensure!(
            contents.contains(preserved),
            "console file did not preserve {preserved:?}: {contents:?}"
        ),
        None => anyhow::ensure!(
            !contents.contains("stale console contents"),
            "console file was not truncated: {contents:?}"
        ),
    }
    Ok(())
}

#[cfg(windows)]
fn virtio_fs_vpci_request(
    instance_id: &Guid,
    tag: &str,
    root_path: &Path,
    read_only: bool,
) -> vmservice::AddVpciDeviceRequest {
    vmservice::AddVpciDeviceRequest {
        instance_id: instance_id.to_string(),
        device: Some(virtio_device(vmservice::virtio_device::Kind::Fs(
            vmservice::VirtioFs {
                tag: tag.to_string(),
                root_path: root_path.to_string_lossy().into_owned(),
                mount_options: if read_only { "ro" } else { "" }.to_string(),
                windows_options: None,
                num_queues: None,
            },
        ))),
    }
}

#[cfg(windows)]
async fn validate_vpci_virtio_fs_hotplug(
    client: &mesh_rpc::Client,
    agent: &pipette_client::PipetteClient,
    first_root: &Path,
    second_root: &Path,
) -> anyhow::Result<()> {
    const FIRST_CONTENT: &[u8] = b"first VPCI virtio-fs share";
    const SECOND_CONTENT: &[u8] = b"second VPCI virtio-fs share";
    std::fs::write(first_root.join("content"), FIRST_CONTENT)?;
    std::fs::write(second_root.join("content"), SECOND_CONTENT)?;

    let first_instance_id = Guid::new_random();
    client
        .call()
        .start(
            vmservice::Vm::AddVpciDevice,
            virtio_fs_vpci_request(&first_instance_id, "vpci-fs-1", first_root, false),
        )
        .await
        .map_err(|err| anyhow::anyhow!(err.message))?;
    let second_instance_id = Guid::new_random();
    client
        .call()
        .start(
            vmservice::Vm::AddVpciDevice,
            virtio_fs_vpci_request(&second_instance_id, "vpci-fs-2", second_root, true),
        )
        .await
        .map_err(|err| anyhow::anyhow!(err.message))?;
    anyhow::ensure!(
        first_instance_id != second_instance_id,
        "VPCI instance IDs must be unique"
    );

    let first_mount = "/mnt/vpci-fs-1";
    let second_mount = "/mnt/vpci-fs-2";
    mount_virtio_fs(agent, "vpci-fs-1", first_mount).await?;
    mount_virtio_fs(agent, "vpci-fs-2", second_mount).await?;
    anyhow::ensure!(
        agent.read_file(format!("{first_mount}/content")).await? == FIRST_CONTENT,
        "first VPCI virtio-fs share returned unexpected contents"
    );
    anyhow::ensure!(
        agent.read_file(format!("{second_mount}/content")).await? == SECOND_CONTENT,
        "second VPCI virtio-fs share returned unexpected contents"
    );
    validate_virtio_fs_access(agent, first_mount, first_root, false).await?;
    validate_virtio_fs_access(agent, second_mount, second_root, true).await?;
    let sh = agent.unix_shell();
    cmd!(sh, "umount {second_mount}").run().await?;
    client
        .call()
        .start(
            vmservice::Vm::RemoveVpciDevice,
            vmservice::RemoveVpciDeviceRequest {
                instance_id: second_instance_id.to_string(),
            },
        )
        .await
        .map_err(|err| anyhow::anyhow!(err.message))?;
    anyhow::ensure!(
        agent.read_file(format!("{first_mount}/content")).await?
            == std::fs::read(first_root.join("content"))?,
        "first share stopped working after removing second share"
    );

    cmd!(sh, "umount {first_mount}").run().await?;
    client
        .call()
        .start(
            vmservice::Vm::RemoveVpciDevice,
            vmservice::RemoveVpciDeviceRequest {
                instance_id: first_instance_id.to_string(),
            },
        )
        .await
        .map_err(|err| anyhow::anyhow!(err.message))?;
    let err = client
        .call()
        .start(
            vmservice::Vm::RemoveVpciDevice,
            vmservice::RemoveVpciDeviceRequest {
                instance_id: first_instance_id.to_string(),
            },
        )
        .await
        .unwrap_err();
    anyhow::ensure!(
        err.message.contains("no dynamically added VPCI device"),
        "unexpected repeated-remove error: {}",
        err.message
    );
    Ok(())
}

#[cfg(windows)]
async fn validate_virtio_fs_access(
    agent: &pipette_client::PipetteClient,
    target: &str,
    root: &Path,
    read_only: bool,
) -> anyhow::Result<()> {
    let original = std::fs::read(root.join("content"))?;
    anyhow::ensure!(
        agent.read_file(format!("{target}/content")).await? == original,
        "virtio-fs share returned unexpected contents"
    );
    for name in ["content", "new-file"] {
        let path = format!("{target}/{name}");
        if read_only {
            // Do not mount with -o ro: the host backend must enforce the restriction.
            let sh = agent.unix_shell();
            let script = format!("printf modified > {path}");
            let output = cmd!(sh, "sh -c {script}")
                .env("LC_ALL", "C")
                .ignore_status()
                .output()
                .await?;
            anyhow::ensure!(
                !output.status.success()
                    && String::from_utf8_lossy(&output.stderr).contains("Read-only file system"),
                "expected a read-only filesystem error writing {path}, got {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        } else {
            agent.write_file(&path, &b"modified"[..]).await?;
            anyhow::ensure!(
                std::fs::read(root.join(name))? == b"modified",
                "writable share did not propagate guest writes to {name}"
            );
        }
    }
    if read_only {
        anyhow::ensure!(
            std::fs::read(root.join("content"))? == original && !root.join("new-file").exists(),
            "guest writes modified the read-only share"
        );
    }
    Ok(())
}

#[cfg(windows)]
async fn mount_virtio_fs(
    agent: &pipette_client::PipetteClient,
    tag: &str,
    target: &str,
) -> anyhow::Result<()> {
    let sh = agent.unix_shell();
    let script = format!(
        "mkdir -p {target}; i=0; while [ $i -lt 200 ]; do \
         mount -t virtiofs {tag} {target} && exit 0; \
         i=$((i + 1)); sleep 0.1; done; exit 1"
    );
    cmd!(sh, "sh -c {script}").run().await
}

/// Requires the Linux pipette agent for the host architecture.
fn require_pipette(resolver: &petri::ArtifactResolver<'_>) -> ResolvedArtifact {
    match petri_artifacts_common::tags::MachineArch::host() {
        petri_artifacts_common::tags::MachineArch::X86_64 => resolver
            .require(petri_artifacts_common::artifacts::PIPETTE_LINUX_X64_MUSL)
            .erase(),
        petri_artifacts_common::tags::MachineArch::Aarch64 => resolver
            .require(petri_artifacts_common::artifacts::PIPETTE_LINUX_AARCH64_MUSL)
            .erase(),
    }
}

/// Returns the Linux serial console device: x86 exposes a 16550 UART as
/// `ttyS0`, while aarch64 exposes a PL011 UART as `ttyAMA0`.
fn linux_console() -> &'static str {
    match petri_artifacts_common::tags::MachineArch::host() {
        petri_artifacts_common::tags::MachineArch::X86_64 => "ttyS0",
        petri_artifacts_common::tags::MachineArch::Aarch64 => "ttyAMA0",
    }
}

/// Writes `initrd` with `pipette` injected as `/pipette` to a temporary file
/// in `dir`.
fn pipette_initrd(
    dir: &Path,
    initrd: &ResolvedArtifact,
    pipette: &ResolvedArtifact,
) -> anyhow::Result<tempfile::NamedTempFile> {
    let initrd = std::fs::read(initrd.get()).context("failed to read test initrd")?;
    let pipette = std::fs::read(pipette.get()).context("failed to read pipette")?;
    let pipette_initrd = initrd_cpio::inject_into_initrd(&initrd, "pipette", &pipette, 0o100755)
        .context("failed to inject pipette into test initrd")?;
    let mut file =
        tempfile::NamedTempFile::new_in(dir).context("failed to create initrd temp file")?;
    file.write_all(&pipette_initrd)
        .context("failed to write initrd temp file")?;
    Ok(file)
}

/// Listens for pipette's connection on the hybrid vsock socket at
/// `hvsocket_path`.
fn listen_for_pipette(
    driver: &DefaultDriver,
    hvsocket_path: &Path,
) -> anyhow::Result<PolledSocket<UnixListener>> {
    Ok(PolledSocket::new(
        driver,
        UnixListener::bind(format!(
            "{}_{}",
            hvsocket_path.to_string_lossy(),
            pipette_client::PIPETTE_PORT
        ))?,
    )?)
}

/// Accepts pipette's connection on `listener`, failing after `timeout`.
async fn accept_pipette(
    driver: &DefaultDriver,
    params: &petri::PetriTestParams<'_>,
    listener: &mut PolledSocket<UnixListener>,
    timeout: Duration,
) -> anyhow::Result<pipette_client::PipetteClient> {
    CancelContext::new()
        .with_timeout(timeout)
        .until_cancelled(async {
            let (conn, _) = listener.accept().await?;
            pipette_client::PipetteClient::new(
                driver,
                PolledSocket::new(driver, conn)?,
                params.log_source.output_dir(),
            )
            .await
        })
        .await
        .context("timed out connecting to pipette")?
}

/// Builds a direct-boot `CreateVm` request with the devices in `config`.
#[cfg_attr(target_os = "macos", expect(dead_code))]
fn create_vm_request(
    kernel_path: &ResolvedArtifact,
    initrd_path: &Path,
    kernel_cmdline: String,
    config: vmservice::VmConfig,
) -> vmservice::CreateVmRequest {
    vmservice::CreateVmRequest {
        config: Some(vmservice::VmConfig {
            memory_config: Some(vmservice::MemoryConfig {
                memory_mb: 256,
                ..Default::default()
            }),
            processor_config: Some(vmservice::ProcessorConfig {
                processor_count: 1,
                ..Default::default()
            }),
            boot_config: Some(vmservice::vm_config::BootConfig::DirectBoot(
                vmservice::DirectBoot {
                    kernel_path: kernel_path.get().to_string_lossy().into_owned(),
                    initrd_path: initrd_path.to_string_lossy().into_owned(),
                    kernel_cmdline,
                },
            )),
            ..config
        }),
        log_id: String::new(),
    }
}

/// Waits up to 20 seconds for the guest block device `/dev/{name}`.
#[cfg_attr(target_os = "macos", expect(dead_code))]
async fn wait_for_block_device(
    agent: &pipette_client::PipetteClient,
    name: &str,
) -> anyhow::Result<()> {
    let sh = agent.unix_shell();
    let script = format!(
        "i=0; while [ $i -lt 200 ]; do \
         test -b /dev/{name} && exit 0; \
         i=$((i + 1)); sleep 0.1; done; exit 1"
    );
    cmd!(sh, "sh -c {script}")
        .run()
        .await
        .with_context(|| format!("waiting for /dev/{name}"))
}

/// Spawns `openvmm --rpc path=<socket_path>,transport=ttrpc --pidfile
/// <pidfile_path>`, waits for it to signal readiness (by closing stdout),
/// validates the pidfile, and connects a ttrpc client.
///
/// Returns the child process, a connected ttrpc client, and the stderr-pump
/// task (which must be kept alive for the child's lifetime).
async fn launch_openvmm(
    driver: &DefaultDriver,
    log_source: &petri::PetriLogSource,
    openvmm: &ResolvedArtifact,
    socket_path: &Path,
    pidfile_path: &Path,
) -> anyhow::Result<(TestChild, mesh_rpc::Client, Task<anyhow::Result<()>>)> {
    tracing::info!(socket_path = %socket_path.display(), "launching OpenVMM with ttrpc");

    let (stderr_read, stderr_write) = std::io::pipe()?;
    let (stdout_read, stdout_write) = std::io::pipe()?;
    let child = std::process::Command::new(openvmm)
        .arg("--rpc")
        .arg(format!("path={},transport=ttrpc", socket_path.display()))
        .arg("--pidfile")
        .arg(pidfile_path)
        .stdin(Stdio::null())
        .stdout(stdout_write)
        .stderr(stderr_write)
        .spawn()?;

    // Wrap the child immediately so that the error paths below (and any test
    // failure after this function returns) tear the process down.
    let mut child = TestChild::new(PolledChild::<std::process::Child>::new(driver, child)?);

    // Start pumping stderr immediately so the pipe buffer doesn't fill up and
    // block the child.
    let stderr_task = driver.spawn(
        "stderr",
        petri::log_task(
            log_source.log_file("stderr")?,
            PolledPipe::new(driver, stderr_read)?,
            "openvmm stderr",
        ),
    );

    // Wait for stdout to close (readiness signal). If the child crashes at
    // startup, stdout closes too and we detect the exit when the pidfile is
    // missing.
    let mut stdout = PolledPipe::new(driver, stdout_read)?;
    let mut buf = [0u8; 1];
    let n = stdout
        .read(&mut buf)
        .await
        .context("reading from openvmm stdout")?;
    anyhow::ensure!(n == 0, "openvmm wrote unexpected data to stdout");
    drop(stdout);

    // Verify the pidfile was created with the correct PID. If it's missing,
    // wait briefly for the child to exit (the PidfileGuard deletes it on drop)
    // and report the exit status.
    let pid_content = match std::fs::read_to_string(pidfile_path) {
        Ok(s) => s,
        Err(e) => {
            let wait_result = CancelContext::new()
                .with_timeout(Duration::from_secs(10))
                .until_cancelled(child.wait())
                .await;
            match wait_result {
                Ok(Ok(status)) => {
                    let _ = stderr_task.await;
                    anyhow::bail!("openvmm exited with {status} before pidfile was created");
                }
                _ => {
                    return Err(e).context("failed to read pidfile");
                }
            }
        }
    };
    assert_eq!(
        pid_content,
        format!("{}\n", child.get().id()),
        "pidfile should contain the child PID"
    );

    let client = mesh_rpc::Client::new(
        driver,
        mesh_rpc::client::UnixDialier::new(driver.clone(), socket_path.to_path_buf()),
    );

    Ok((child, client, stderr_task))
}

/// Sends a resource-passing client handshake with `magic` and validates the
/// server's reply. See `openvmm_ttrpc_vmservice/src/resource_passing.md`.
#[cfg(any(target_os = "linux", windows))]
async fn resource_passing_handshake(
    sock: &mut PolledSocket<UnixStream>,
    magic: [u8; 4],
) -> anyhow::Result<()> {
    use futures::AsyncWriteExt as _;

    let mut client_handshake = [0u8; 8];
    client_handshake[..4].copy_from_slice(&magic);
    sock.write_all(&client_handshake).await?;
    let mut server_handshake = [0u8; 8];
    sock.read_exact(&mut server_handshake).await?;
    anyhow::ensure!(
        server_handshake[..4] == magic,
        "bad server handshake magic: {:x?}",
        &server_handshake[..4]
    );
    Ok(())
}

/// Reads one resource-passing response frame: `status: u8`, `msg_len: u16`
/// (LE), `msg`.
#[cfg(any(target_os = "linux", windows))]
async fn read_resource_passing_response(
    sock: &mut PolledSocket<UnixStream>,
) -> anyhow::Result<(u8, String)> {
    let mut hdr = [0u8; 3];
    sock.read_exact(&mut hdr).await?;
    let status = hdr[0];
    let msg_len = u16::from_le_bytes([hdr[1], hdr[2]]) as usize;
    let mut msg = vec![0u8; msg_len];
    sock.read_exact(&mut msg).await?;
    Ok((status, String::from_utf8_lossy(&msg).into_owned()))
}

/// Builds a file-backed disk backend for the given path.
fn file_disk(path: &Path) -> vmservice::DiskBackend {
    vmservice::DiskBackend {
        kind: Some(vmservice::disk_backend::Kind::File(vmservice::FileDisk {
            source: Some(vmservice::file_disk::Source::Path(
                path.to_string_lossy().into(),
            )),
            direct: false,
            ..Default::default()
        })),
    }
}

const SMBIOS_BIOS_VENDOR: &str = "Contoso BIOS";
const SMBIOS_BIOS_VERSION: &str = "1.2.3";
const SMBIOS_BIOS_DATE: &str = "01/01/2026";
const SMBIOS_BIOS_RELEASE_MAJOR: u32 = 4;
const SMBIOS_BIOS_RELEASE_MINOR: u32 = 1;
const SMBIOS_SYS_MANUFACTURER: &str = "Contoso";
const SMBIOS_SYS_PRODUCT: &str = "Contoso Virtual Machine";
const SMBIOS_SYS_VERSION: &str = "9.8.7";
const SMBIOS_SYS_SERIAL: &str = "SN-0123456789";
const SMBIOS_SYS_SKU: &str = "SKU-CONTOSO-42";
const SMBIOS_SYS_FAMILY: &str = "Contoso VM Family";
const SMBIOS_SYS_UUID: &str = "12345678-9abc-def0-1234-56789abcdef0";

async fn validate_smbios(agent: &pipette_client::PipetteClient) -> anyhow::Result<()> {
    for (file, expected) in [
        ("bios_vendor", SMBIOS_BIOS_VENDOR),
        ("bios_version", SMBIOS_BIOS_VERSION),
        ("bios_date", SMBIOS_BIOS_DATE),
        ("sys_vendor", SMBIOS_SYS_MANUFACTURER),
        ("product_name", SMBIOS_SYS_PRODUCT),
        ("product_version", SMBIOS_SYS_VERSION),
        ("product_serial", SMBIOS_SYS_SERIAL),
        ("product_sku", SMBIOS_SYS_SKU),
        ("product_family", SMBIOS_SYS_FAMILY),
        ("product_uuid", SMBIOS_SYS_UUID),
    ] {
        let actual = String::from_utf8(agent.read_file(format!("/sys/class/dmi/id/{file}")).await?)
            .with_context(|| format!("dmi id {file} is not UTF-8"))?;
        anyhow::ensure!(
            actual.trim() == expected,
            "dmi id {file}: expected {expected:?}, got {:?}",
            actual.trim()
        );
    }

    let bios_release = String::from_utf8(agent.read_file("/sys/class/dmi/id/bios_release").await?)
        .context("dmi id bios_release is not UTF-8")?;
    let expected = format!("{SMBIOS_BIOS_RELEASE_MAJOR}.{SMBIOS_BIOS_RELEASE_MINOR}");
    anyhow::ensure!(
        bios_release.trim() == expected,
        "dmi id bios_release: expected {expected:?}, got {:?}",
        bios_release.trim()
    );

    Ok(())
}

/// Builds a virtio-pmem device backed by the host file at `path`.
fn file_pmem(path: &Path) -> vmservice::virtio_device::Kind {
    pmem(vmservice::pmem_backend::Kind::File(vmservice::PmemFile {
        path: path.to_string_lossy().into(),
    }))
}

fn pmem(backend: vmservice::pmem_backend::Kind) -> vmservice::virtio_device::Kind {
    vmservice::virtio_device::Kind::Pmem(vmservice::VirtioPmem {
        backend: Some(vmservice::PmemBackend {
            kind: Some(backend),
        }),
        read_only: false,
    })
}

/// Verifies a virtio-pmem device is visible to the guest and that
/// data flows between the guest and the host backing file in both directions.
async fn validate_pmem(
    agent: &pipette_client::PipetteClient,
    host_path: &Path,
    name: &str,
) -> anyhow::Result<()> {
    let sh = agent.unix_shell();
    let size_path = format!("/sys/block/{name}/size");
    let device_path = format!("/dev/{name}");
    let sectors = cmd!(sh, "cat {size_path}")
        .read()
        .await
        .with_context(|| format!("{device_path} not found"))?;
    let sectors: u64 = sectors
        .trim()
        .parse()
        .with_context(|| format!("parse {name} size"))?;
    anyhow::ensure!(
        sectors * 512 == PMEM_SIZE,
        "unexpected {name} size: {sectors} sectors"
    );

    let host_marker_len = PMEM_HOST_MARKER.len().to_string();
    let readback = cmd!(sh, "head -c {host_marker_len} {device_path}")
        .read()
        .await?;
    anyhow::ensure!(
        readback == PMEM_HOST_MARKER,
        "guest read {readback:?} from {name}, expected {PMEM_HOST_MARKER:?}"
    );

    let seek = (PMEM_GUEST_OFFSET / 4096).to_string();
    let command = format!(
        "printf {PMEM_GUEST_MARKER} | dd of={device_path} bs=4096 seek={seek} conv=notrunc,fsync 2>/dev/null"
    );
    cmd!(sh, "sh -c {command}").run().await?;

    let contents = std::fs::read(host_path)?;
    let written = contents
        .get(PMEM_GUEST_OFFSET..PMEM_GUEST_OFFSET + PMEM_GUEST_MARKER.len())
        .context("pmem backing file too small")?;
    anyhow::ensure!(
        written == PMEM_GUEST_MARKER.as_bytes(),
        "host backing file has {:?} at offset {PMEM_GUEST_OFFSET:#x}, expected {PMEM_GUEST_MARKER:?}",
        String::from_utf8_lossy(written)
    );
    Ok(())
}

#[cfg(windows)]
async fn validate_vpci_pmem_hotplug(
    client: &mesh_rpc::Client,
    agent: &pipette_client::PipetteClient,
    root: &Path,
) -> anyhow::Result<()> {
    let first_path = root.join("vpci-pmem-1.img");
    let second_path = root.join("vpci-pmem-2.img");
    let first_instance_id = Guid::new_random();
    let second_instance_id = Guid::new_random();
    let sh = agent.unix_shell();
    for (instance_id, path, name) in [
        (first_instance_id, &first_path, "pmem1"),
        (second_instance_id, &second_path, "pmem2"),
    ] {
        {
            let mut file = std::fs::File::create(path)?;
            file.set_len(PMEM_SIZE)?;
            file.write_all(PMEM_HOST_MARKER.as_bytes())?;
        }
        client
            .call()
            .start(
                vmservice::Vm::AddVpciDevice,
                vmservice::AddVpciDeviceRequest {
                    instance_id: instance_id.to_string(),
                    device: Some(virtio_device(file_pmem(path))),
                },
            )
            .await
            .map_err(|err| anyhow::anyhow!(err.message))?;

        wait_for_block_device(agent, name).await?;
        validate_pmem(agent, path, name).await?;
    }

    client
        .call()
        .start(
            vmservice::Vm::RemoveVpciDevice,
            vmservice::RemoveVpciDeviceRequest {
                instance_id: second_instance_id.to_string(),
            },
        )
        .await
        .map_err(|err| anyhow::anyhow!(err.message))?;
    let script = "i=0; while [ $i -lt 200 ]; do \
                  if [ ! -e /sys/block/pmem2 ] && [ ! -b /dev/pmem2 ]; then exit 0; fi; \
                  i=$((i + 1)); sleep 0.1; done; exit 1";
    cmd!(sh, "sh -c {script}")
        .run()
        .await
        .context("waiting for hot-removed pmem2 to disappear")?;

    // Keep the first device attached through guest shutdown and TeardownVm.
    validate_pmem(agent, &first_path, "pmem1").await?;
    Ok(())
}

async fn validate_pcie_config(agent: &pipette_client::PipetteClient) -> anyhow::Result<()> {
    let sh = agent.unix_shell();
    let serial = cmd!(sh, "cat /sys/block/vda/serial").read().await?;
    anyhow::ensure!(
        serial.trim() == VIRTIO_BLK_SERIAL,
        "expected serial {VIRTIO_BLK_SERIAL:?} but found {:?}",
        serial.trim()
    );

    let devices = cmd!(sh, "ls /sys/bus/pci/devices").read().await?;
    let mut device = None;
    for bdf in devices.split_whitespace() {
        let class = sh
            .read_file(format!("/sys/bus/pci/devices/{bdf}/class"))
            .await?;
        if class.trim() == "0x010000" {
            device = Some(bdf);
            break;
        }
    }
    let device = device.context("virtio-blk PCI device not found")?;

    let mut bdf = device.split([':', '.']);
    let segment = u16::from_str_radix(bdf.next().context("missing PCI segment")?, 16)?;
    let bus = u8::from_str_radix(bdf.next().context("missing PCI bus")?, 16)?;
    let device_number = u8::from_str_radix(bdf.next().context("missing PCI device")?, 16)?;
    let function = u8::from_str_radix(bdf.next().context("missing PCI function")?, 16)?;
    anyhow::ensure!(bdf.next().is_none(), "invalid PCI BDF {device}");

    let srat = agent.read_file("/sys/firmware/acpi/tables/SRAT").await?;
    anyhow::ensure!(
        srat.get(..4) == Some(b"SRAT"),
        "guest SRAT has an invalid signature"
    );
    let mut offset = 48;
    let mut found_generic_initiator = false;
    while offset + 2 <= srat.len() {
        let entry_len = srat[offset + 1] as usize;
        anyhow::ensure!(
            entry_len >= 2 && offset + entry_len <= srat.len(),
            "guest SRAT contains an invalid entry at offset {offset:#x}"
        );
        if srat[offset] == 5 && entry_len == 32 {
            let proximity_domain =
                u32::from_le_bytes(srat[offset + 4..offset + 8].try_into().unwrap());
            let entry_segment =
                u16::from_le_bytes(srat[offset + 8..offset + 10].try_into().unwrap());
            let entry_bus = srat[offset + 10];
            let entry_devfn = srat[offset + 11];
            let flags = u32::from_le_bytes(srat[offset + 24..offset + 28].try_into().unwrap());
            if srat[offset + 3] == 1
                && proximity_domain == 1
                && entry_segment == segment
                && entry_bus == bus
                && entry_devfn == (device_number << 3) | function
                && flags & 1 != 0
            {
                found_generic_initiator = true;
                break;
            }
        }
        offset += entry_len;
    }
    anyhow::ensure!(
        found_generic_initiator,
        "guest SRAT has no enabled Generic Initiator entry for {device} on NUMA node 1"
    );

    let device_path = cmd!(sh, "readlink -f /sys/bus/pci/devices/{device}")
        .read()
        .await?;
    let port_path = Path::new(device_path.trim())
        .parent()
        .and_then(Path::to_str)
        .context("PCI device has no parent port")?;
    let config = sh.read_file_raw(format!("{port_path}/config")).await?;
    let mut capability_offset = 0x100;
    let acs_offset = loop {
        let header = u32::from_le_bytes(
            config
                .get(capability_offset..capability_offset + 4)
                .context("invalid PCIe extended capability offset")?
                .try_into()
                .unwrap(),
        );
        let capability_id = header as u16;
        if capability_id == 0x000d {
            break capability_offset;
        }

        let next_offset = (header >> 20) as usize;
        anyhow::ensure!(
            next_offset > capability_offset && next_offset.is_multiple_of(4),
            "parent port has no ACS capability"
        );
        capability_offset = next_offset;
    };
    let acs_capabilities = u16::from_le_bytes(
        config
            .get(acs_offset + 4..acs_offset + 6)
            .context("parent port has no ACS capability register")?
            .try_into()
            .unwrap(),
    );
    anyhow::ensure!(
        acs_capabilities == 1,
        "expected ACS capability mask 0x0001, got {acs_capabilities:#06x}"
    );

    Ok(())
}

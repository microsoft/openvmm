// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for x86_64 guests.

mod ipmi;
mod openhcl_linux_direct;
mod openhcl_uefi;
#[cfg(target_os = "linux")]
mod snp_linux_direct;
mod storage;

use anyhow::Context;
use guid::Guid;
use mesh::CellUpdater;
use net_backend_resources::mac_address::MacAddress;
use net_backend_resources::null::NullHandle;
use nvme_resources::NvmeControllerHandle;
use nvme_resources::NvmeFaultControllerHandle;
use nvme_resources::fault::FaultConfiguration;
use openvmm_defs::config::DeviceVtl;
use openvmm_defs::config::VpciDeviceConfig;
use petri::ApicMode;
use petri::PetriHaltReason;
use petri::PetriVmBuilder;
use petri::PetriVmmBackend;
use petri::ProcessorTopology;
use petri::openvmm::OpenVmmPetriBackend;
use petri::pipette::cmd;
use petri_artifacts_common::tags::OsFlavor;
use petri_artifacts_vmm_test::artifacts::virtio_win::VIRTIO_WINDOWS_DRIVERS;
use virtio_resources::VirtioPciDeviceHandle;
use virtio_resources::net::VirtioNetHandle;
use vm_resource::IntoResource;
use vmm_test_macros::openvmm_test;
use vmm_test_macros::vmm_test;
use vmm_test_macros::vmm_test_with;

/// Basic boot test with the VTL 0 alias map.
// TODO: Remove once #73 is fixed.
#[openvmm_test(
    openhcl_linux_direct_x64,
    openhcl_uefi_x64(vhd(windows_datacenter_core_2022_x64)),
    openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))
)]
async fn boot_alias_map(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    let (vm, agent) = config
        .modify_backend(|b| b.with_vtl0_alias_map())
        .run()
        .await?;
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Boot the guest-test UEFI image, which purposefully triple-faults itself via
/// an expiring watchdog. Once the crash is observed, explicitly drive a state
/// dump via the `DumpState` RPC and verify that a well-formed `.vmrs` file is
/// written.
#[vmm_test_with(noagent, configs(openvmm_uefi_x64(guest_test_uefi_x64)))]
async fn crash_dump_on_triple_fault(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> anyhow::Result<()> {
    let dump_dir = tempfile::tempdir().context("failed to create temp dir for crash dump")?;
    let dump_path = dump_dir.path().join("crash.vmrs");

    // The template provides the `db` variable, which `test_dbdefault` needs
    // to pass before the image reaches its watchdog test.
    let mut vm = config
        .with_windows_secure_boot_template()
        .with_memory(petri::MemoryConfig {
            startup_bytes: 256 * 1024 * 1024,
            ..Default::default()
        })
        .run_without_agent()
        .await?;

    // Wait for the guest to triple-fault. The worker stays alive after
    // signaling the crash, so it can still service the dump request.
    let halt_reason = vm.wait_for_halt().await?;
    if halt_reason.reason != PetriHaltReason::TripleFault {
        anyhow::bail!("expected TripleFault, got {halt_reason:?}");
    }

    // The controlling process (this test) creates the dump file and drives the
    // dump via the `DumpState` RPC directly.
    vm.backend()
        .dump_state(&dump_path)
        .await
        .context("failed to dump VM state on crash")?;

    vm.teardown().await?;

    // Validate the dump is a well-formed Hyper-V saved-state file by reading a
    // required key back out of it.
    let file = std::fs::File::open(&dump_path)
        .with_context(|| format!("crash dump not found at {}", dump_path.display()))?;
    let reader =
        hvs_file::reader::HvsFileReader::open(file).context("failed to parse .vmrs crash dump")?;
    anyhow::ensure!(
        reader
            .read_int("/savedstate/VmVersion")
            .context("missing VmVersion")?
            != 0,
        "crash dump has an invalid VmVersion"
    );

    Ok(())
}

/// Boot with a battery and check the OS-reported capacity.
#[openvmm_test(
    openhcl_uefi_x64(vhd(ubuntu_2504_server_x64)),
    openhcl_uefi_x64(vhd(windows_datacenter_core_2022_x64)),
    uefi_x64(vhd(ubuntu_2504_server_x64)),
    uefi_x64(vhd(windows_datacenter_core_2022_x64))
)]
async fn battery_capacity(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> Result<(), anyhow::Error> {
    let os_flavor = config.os_flavor();
    let (vm, agent) = config.modify_backend(|b| b.with_battery()).run().await?;

    let output = match os_flavor {
        OsFlavor::Linux => {
            let sh = agent.unix_shell();
            cmd!(
                sh,
                "grep POWER_SUPPLY_CAPACITY= /sys/class/power_supply/BAT1/uevent"
            )
            .read()
            .await?
            .replace("POWER_SUPPLY_CAPACITY=", "")
        }
        OsFlavor::Windows => {
            let sh = agent.windows_shell();
            cmd!(
                sh,
                "powershell.exe -NoExit -Command (Get-WmiObject Win32_Battery).EstimatedChargeRemaining"
            )
            .read()
            .await?
            .replace("\r\nPS C:\\>", "")
            .trim()
            .to_string()
        }
        _ => unreachable!(),
    };

    let guest_capacity: i32 = output.parse().expect("Failed to parse battery capacity");
    assert_eq!(guest_capacity, 95, "Output did not match expected capacity");

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

fn configure_for_sidecar<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    proc_count: u32,
    node_count: u32,
) -> PetriVmBuilder<T> {
    config.with_processor_topology({
        ProcessorTopology {
            vp_count: proc_count,
            vps_per_socket: Some(proc_count / node_count),
            enable_smt: Some(false),
            // Sidecar currently requires x2APIC.
            apic_mode: Some(ApicMode::X2apicSupported),
        }
    })
}

// Use UEFI so that the guest doesn't access the other APs, causing hot adds
// into VTL2 Linux.
//
// Sidecar isn't supported on aarch64 yet.
#[vmm_test_with(
    noagent,
    configs(openvmm_openhcl_uefi_x64(none), hyperv_openhcl_uefi_x64(none))
)]
async fn sidecar_aps_unused<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
) -> Result<(), anyhow::Error> {
    let proc_count = 4;
    let mut vm = configure_for_sidecar(config, proc_count, 1)
        .with_uefi_frontpage(true)
        .run_without_agent()
        .await?;

    let agent = vm.wait_for_vtl2_agent().await?;
    let sh = agent.unix_shell();

    // Ensure the APs haven't been started into Linux.
    //
    // CPU 0 doesn't usually have an online file on x86_64.
    for cpu in 1..proc_count {
        let online = sh
            .read_file(format!("/sys/bus/cpu/devices/cpu{cpu}/online"))
            .await?
            .trim()
            .parse::<u8>()
            .context("failed to parse online file")?
            != 0;
        assert!(!online, "cpu {cpu} is online");
    }

    // No way to shut down cleanly, currently.
    tracing::info!("dropping VM");
    Ok(())
}

#[vmm_test(
    openvmm_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64)),
    hyperv_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))
)]
async fn sidecar_boot<T: PetriVmmBackend>(config: PetriVmBuilder<T>) -> Result<(), anyhow::Error> {
    let (vm, agent) = configure_for_sidecar(config, 8, 2)
        .with_openhcl_command_line("OPENHCL_SIDECAR=log")
        .run()
        .await?;

    let vps = vm.inspect_openhcl("vm/partition/vp", Some(3), None).await?;
    let vps: serde_json::Value = serde_json::from_str(&format!("{}", vps.json()))?;
    let vps = vps.as_object().unwrap();
    // A VP retains its sidecar exit reason after migrating into Linux.
    anyhow::ensure!(
        vps.values().any(|vp| {
            vp.get("sidecar").and_then(serde_json::Value::as_bool) == Some(true)
                || vp
                    .get("sidecar_exit_reason")
                    .and_then(|reason| reason.get("reason"))
                    .and_then(serde_json::Value::as_str)
                    .is_some()
        }),
        "no VP ran in sidecar: {vps:?}"
    );

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

#[openvmm_test(openhcl_linux_direct_x64)]
async fn vpci_filter(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    let nvme_guid = guid::guid!("78fc4861-29bf-408d-88b7-24199de560d1");
    let virtio_guid = guid::guid!("382a9da7-a7d8-44a5-9644-be3785bceda6");

    // Add an NVMe controller and a Virtio network controller. Only the NVMe
    // controller should be allowed by OpenHCL.
    let (vm, agent) = config
        .with_openhcl_command_line("OPENHCL_ENABLE_VPCI_RELAY=1")
        .with_vmbus_redirect(true)
        .modify_backend(move |b| {
            b.with_custom_config(|c| {
                c.vpci_devices.extend([
                    VpciDeviceConfig {
                        vtl: DeviceVtl::Vtl0,
                        instance_id: nvme_guid,
                        resource: NvmeControllerHandle {
                            subsystem_id: nvme_guid,
                            msix_count: 1,
                            max_io_queues: 1,
                            namespaces: Vec::new(),
                            requests: None,
                        }
                        .into_resource(),
                        vnode: None,
                    },
                    VpciDeviceConfig {
                        vtl: DeviceVtl::Vtl0,
                        instance_id: virtio_guid,
                        resource: VirtioPciDeviceHandle(
                            VirtioNetHandle {
                                max_queues: None,
                                enable_rx_gso: false,
                                mac_address: MacAddress::new([0x00, 0x15, 0x5D, 0x12, 0x12, 0x12]),
                                endpoint: NullHandle.into_resource(),
                            }
                            .into_resource(),
                        )
                        .into_resource(),
                        vnode: None,
                    },
                ])
            })
        })
        .run()
        .await?;

    let sh = agent.unix_shell();
    let lspci_output = cmd!(sh, "lspci").read().await?;
    let devices = lspci_output
        .lines()
        .map(|line| line.trim().split_once(' ').ok_or_else(|| line.trim()))
        .collect::<Vec<_>>();

    // The virtio device should not have made it through, but the NVMe
    // controller should be there.
    assert_eq!(devices, vec![Ok(("00:00.0", "Class 0108: 1414:c03e"))]);

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Removing the first relay device must leave the second device usable.
#[openvmm_test(openhcl_linux_direct_x64)]
async fn vpci_relay_hot_remove(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: pal_async::DefaultDriver,
) -> anyhow::Result<()> {
    use disk_backend_resources::LayeredDiskHandle;
    use disk_backend_resources::layer::RamDiskLayerHandle;
    use nvme_resources::NamespaceDefinition;

    let (mut vm, agent) = config
        .with_openhcl_command_line("OPENHCL_ENABLE_VPCI_RELAY=1")
        .with_vmbus_redirect(true)
        .run()
        .await?;
    let sh = agent.unix_shell();
    let mut timer = pal_async::timer::PolledTimer::new(&driver);
    let instance_ids = [
        guid::guid!("78fc4861-29bf-408d-88b7-24199de560d1"),
        guid::guid!("dce4ebad-182f-46c0-8d30-8446c1c62ab3"),
    ];
    let mut first_device = String::new();
    let mut second_device = String::new();

    // Wait after each add so the first device gets the lower relay slab key.
    for (index, instance_id) in instance_ids.into_iter().enumerate() {
        vm.backend()
            .add_vpci_device(
                instance_id,
                NvmeControllerHandle {
                    subsystem_id: instance_id,
                    msix_count: 1,
                    max_io_queues: 1,
                    namespaces: if index == 1 {
                        vec![NamespaceDefinition {
                            nsid: 1,
                            disk: LayeredDiskHandle::single_layer(RamDiskLayerHandle {
                                len: Some(8 * 1024 * 1024),
                                sector_size: None,
                            })
                            .into_resource(),
                            read_only: false,
                        }]
                    } else {
                        Vec::new()
                    },
                    requests: None,
                }
                .into_resource(),
            )
            .await?;

        let mut found = false;
        for _ in 0..60 {
            let output = cmd!(sh, "ls /sys/bus/pci/devices").read().await?;
            let devices: Vec<_> = output.lines().collect();
            if devices.len() == index + 1 {
                if index == 0 {
                    first_device = devices[0].to_owned();
                } else {
                    second_device = devices
                        .into_iter()
                        .find(|device| *device != first_device)
                        .context("second NVMe device has no distinct PCI address")?
                        .to_owned();
                }
                found = true;
                break;
            }
            timer.sleep(std::time::Duration::from_millis(500)).await;
        }
        anyhow::ensure!(found, "NVMe device {index} did not appear after hot-add");
    }

    let expected_data = [0x5a; 4096];
    let survivor_disk = mesh::CancelContext::new()
        .with_timeout(std::time::Duration::from_secs(30))
        .until_cancelled(async {
            let disk = loop {
                let blocks = cmd!(sh, "ls /sys/block").read().await?;
                let mut disk = None;
                for block in blocks.lines().filter(|block| block.starts_with("nvme")) {
                    let pci_path = cmd!(sh, "readlink -f /sys/block/{block}/device")
                        .read()
                        .await?;
                    if pci_path
                        .split('/')
                        .any(|component| component == second_device)
                    {
                        disk = Some(format!("/dev/{block}"));
                        break;
                    }
                }
                if let Some(disk) = disk {
                    break disk;
                }
                timer.sleep(std::time::Duration::from_millis(500)).await;
            };
            agent
                .write_file("/tmp/vpci_relay_expected", &expected_data[..])
                .await?;
            cmd!(
                sh,
                "dd if=/tmp/vpci_relay_expected of={disk} bs=4096 count=1 oflag=direct conv=fsync"
            )
            .run()
            .await
            .context("failed to write known data to the surviving NVMe namespace")?;
            anyhow::Ok(disk)
        })
        .await
        .context("timed out preparing the surviving NVMe namespace")??;

    mesh::CancelContext::new()
        .with_timeout(std::time::Duration::from_secs(30))
        .until_cancelled(vm.backend().remove_vpci_device(instance_ids[0]))
        .await
        .context("timed out hot-removing the first NVMe device")??;

    let mut removed = false;
    for _ in 0..60 {
        let output = cmd!(sh, "ls /sys/bus/pci/devices").read().await?;
        if output.lines().collect::<Vec<_>>() == vec![second_device.as_str()] {
            removed = true;
            break;
        }
        timer.sleep(std::time::Duration::from_millis(500)).await;
    }
    anyhow::ensure!(
        removed,
        "first NVMe device did not disappear with the second device still present"
    );
    mesh::CancelContext::new()
        .with_timeout(std::time::Duration::from_secs(30))
        .until_cancelled(async {
            cmd!(
                sh,
                "dd if={survivor_disk} of=/tmp/vpci_relay_actual bs=4096 count=1 iflag=direct,fullblock"
            )
            .run()
            .await
            .context("failed to read the surviving NVMe namespace after removal")?;
            let actual_data = agent.read_file("/tmp/vpci_relay_actual").await?;
            anyhow::ensure!(
                actual_data == expected_data,
                "surviving NVMe namespace returned incorrect data after removal"
            );
            anyhow::Ok(())
        })
        .await
        .context("timed out reading the surviving NVMe namespace after removal")??;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

#[openvmm_test(openhcl_linux_direct_x64)]
async fn vpci_relay_tdisp_device(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> anyhow::Result<()> {
    const NVME_INSTANCE: Guid = guid::guid!("dce4ebad-182f-46c0-8d30-8446c1c62ab3");

    // Create a VPCI device to relay to VTL0 and run basic TDISP end-to-end
    // tests on it.
    let (vm, agent) = config
        .with_openhcl_command_line("OPENHCL_ENABLE_VPCI_RELAY=1")
        // Tells VPCI relay that it should take the device through a mock TDISP
        // flow with the OpenVMM host.
        .with_openhcl_command_line("OPENHCL_TEST_CONFIG=TDISP_VPCI_FLOW_TEST")
        .with_vmbus_redirect(true)
        .modify_backend(move |b| {
            b.with_custom_config(|c| {
                c.vpci_devices.extend([VpciDeviceConfig {
                    vtl: DeviceVtl::Vtl0,
                    instance_id: NVME_INSTANCE,

                    // The NVMe fault controller device is a fake NVMe
                    // controller that is repurposed for use in the TDISP test
                    // flow.
                    resource: NvmeFaultControllerHandle {
                        subsystem_id: Guid::new_random(),
                        msix_count: 1,
                        max_io_queues: 1,
                        namespaces: Vec::new(),
                        fault_config: FaultConfiguration::new(CellUpdater::new(false).cell()),
                        enable_tdisp_tests: true,
                    }
                    .into_resource(),
                    vnode: None,
                }])
            })
        })
        .run()
        .await?;

    let sh = agent.unix_shell();
    let lspci_output = cmd!(sh, "lspci").read().await?;
    let devices = lspci_output
        .lines()
        .map(|line| line.trim().split_once(' ').ok_or_else(|| line.trim()))
        .collect::<Vec<_>>();

    // The NVMe controller should be present after the HCL performs its TDISP test.
    assert_eq!(devices, vec![Ok(("00:00.0", "Class 0108: 1414:c03e"))]);

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Boot with a virtio-blk disk via virtio-mmio and verify the device appears in the guest.
#[openvmm_test(linux_direct_x64)]
async fn virtio_blk_device(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    use disk_backend_resources::LayeredDiskHandle;
    use disk_backend_resources::layer::RamDiskLayerHandle;
    use openvmm_defs::config::VirtioBus;
    use virtio_resources::blk::VirtioBlkHandle;

    let disk_size: u64 = 8 * 1024 * 1024; // 8 MiB
    let disk_resource = LayeredDiskHandle::single_layer(RamDiskLayerHandle {
        len: Some(disk_size),
        sector_size: None,
    })
    .into_resource();

    let (mut vm, agent) = config
        .modify_backend(move |b| {
            b.with_custom_config(|c| {
                c.virtio_devices.push((
                    VirtioBus::Mmio,
                    VirtioBlkHandle {
                        disk: disk_resource,
                        read_only: false,
                        serial: None,
                        options: Default::default(),
                    }
                    .into_resource(),
                ));
            })
        })
        .run()
        .await?;

    let sh = agent.unix_shell();

    // Verify virtio-blk device appears as /dev/vda via sysfs
    let vda_size = cmd!(sh, "cat /sys/block/vda/size")
        .read()
        .await
        .context("virtio-blk device /dev/vda not found")?;
    let vda_sectors: u64 = vda_size.trim().parse().context("parse vda size")?;
    let expected_sectors = disk_size / 512;
    assert_eq!(
        vda_sectors, expected_sectors,
        "unexpected disk size in sectors"
    );

    // Verify we can write and read back data
    cmd!(
        sh,
        "sh -c 'echo hello_virtio_blk | dd of=/dev/vda bs=512 count=1 conv=notrunc 2>/dev/null'"
    )
    .read()
    .await
    .context("write to virtio-blk device")?;
    let readback = cmd!(
        sh,
        "sh -c 'dd if=/dev/vda bs=512 count=1 2>/dev/null | head -c 16'"
    )
    .read()
    .await
    .context("read from virtio-blk device")?;
    assert!(
        readback.starts_with("hello_virtio_blk"),
        "read back data mismatch: {readback}"
    );

    // Pulse save/restore with the device active and data on disk.
    // Drop the old agent — its vsock connection won't survive the pulse.
    drop(agent);
    vm.backend().verify_save_restore().await?;

    // Pipette automatically reconnects after the pulse. Accept the new connection.
    let agent = vm.backend().wait_for_agent(false).await?;
    let sh = agent.unix_shell();

    // Verify the device still works after save/restore.
    // Use iflag=direct to bypass the page cache and force a real device read.
    let readback = cmd!(
        sh,
        "sh -c 'dd if=/dev/vda iflag=direct bs=512 count=1 2>/dev/null | head -c 16'"
    )
    .read()
    .await
    .context("read from virtio-blk after save/restore")?;
    assert!(
        readback.starts_with("hello_virtio_blk"),
        "data mismatch after save/restore: {readback}"
    );

    // Write new data after restore to confirm writes work too.
    cmd!(
        sh,
        "sh -c 'echo post_restore_ok | dd of=/dev/vda oflag=direct bs=512 count=1 conv=sync,notrunc 2>/dev/null'"
    )
    .read()
    .await
    .context("write to virtio-blk after save/restore")?;
    let readback = cmd!(
        sh,
        "sh -c 'dd if=/dev/vda iflag=direct bs=512 count=1 2>/dev/null | head -c 15'"
    )
    .read()
    .await
    .context("read new data after save/restore")?;
    assert!(
        readback.starts_with("post_restore_ok"),
        "post-restore write/read mismatch: {readback}"
    );

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Create a Rust-VHDX file at `dir/name` with the given geometry and return a
/// virtio-blk-capable disk resource backed by it. When `read_only` is set the
/// disk is presented read-only to the guest.
async fn vhdx_blk_disk_resource(
    dir: &std::path::Path,
    name: &str,
    mut params: vhdx::CreateParams,
    read_only: bool,
) -> anyhow::Result<vm_resource::Resource<vm_resource::kind::DiskHandleKind>> {
    use disk_backend_resources::LayeredDiskHandle;
    use disk_backend_resources::layer::VhdxDiskLayerHandle;
    use disklayer_vhdx::io::BlockingFile;

    let path = dir.join(name);
    {
        let bf = BlockingFile::open(&path, false).context("create vhdx file")?;
        vhdx::create(&bf, &mut params)
            .await
            .context("write vhdx format")?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .context("open vhdx file")?;
    Ok(LayeredDiskHandle::single_layer(VhdxDiskLayerHandle { file, read_only }).into_resource())
}

/// Verify VHDX-backed virtio-blk production wiring, guest-visible metadata,
/// direct I/O, and continued operation across VM save/restore.
#[openvmm_test(unstable(
    reason = "virtio-blk over virtio-mmio boot test fails frequently in CI; root cause unknown",
    linux_direct_x64
))]
async fn virtio_blk_device_vhdx(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    use openvmm_defs::config::VirtioBus;
    use virtio_resources::blk::VirtioBlkHandle;

    let disk_size: u64 = 8 * 1024 * 1024;
    let page83: Guid = "d7e5f3a1-1234-5678-9abc-def012345678"
        .parse()
        .context("parse page83 guid")?;

    // GET_ID exposes the first 20 hex characters of the backend disk ID.
    let disk_id: [u8; 16] = page83.into();
    let expected_serial: String = disk_id[..10]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    let dir = tempfile::tempdir().context("create VHDX fixture directory")?;
    let disk = vhdx_blk_disk_resource(
        dir.path(),
        "disk.vhdx",
        vhdx::CreateParams {
            disk_size,
            logical_sector_size: 512,
            physical_sector_size: 512,
            disk_type: vhdx::DiskType::Dynamic,
            page_83_data: page83,
            ..Default::default()
        },
        false,
    )
    .await?;

    let (mut vm, agent) = config
        .modify_backend(move |b| {
            b.with_custom_config(move |c| {
                c.virtio_devices.push((
                    VirtioBus::Mmio,
                    VirtioBlkHandle {
                        disk,
                        read_only: false,
                        serial: None,
                        options: Default::default(),
                    }
                    .into_resource(),
                ));
            })
        })
        .run()
        .await?;

    let sh = agent.unix_shell();

    let sectors: u64 = cmd!(sh, "cat /sys/block/vda/size")
        .read()
        .await
        .context("discover VHDX-backed disk")?
        .trim()
        .parse()
        .context("parse disk capacity")?;
    assert_eq!(sectors, disk_size / 512, "unexpected disk capacity");

    assert_eq!(
        cmd!(sh, "blockdev --getss /dev/vda").read().await?.trim(),
        "512",
        "unexpected logical sector size"
    );
    assert_eq!(
        cmd!(sh, "cat /sys/block/vda/queue/physical_block_size")
            .read()
            .await?
            .trim(),
        "512",
        "unexpected physical sector size"
    );

    let serial = cmd!(sh, "cat /sys/block/vda/serial")
        .read()
        .await
        .context("read VHDX-derived serial")?;
    assert_eq!(
        serial.trim(),
        expected_serial,
        "guest serial does not match the VHDX Page-83 identifier"
    );

    let pattern: Vec<u8> = (0u8..=250).cycle().take(4096).collect();
    agent
        .write_file("/tmp/vhdx_expected", pattern.as_slice())
        .await
        .context("copy expected data to guest")?;

    let write_command = "dd if=/tmp/vhdx_expected of=/dev/vda bs=4096 count=1 \
         oflag=direct conv=fsync,notrunc";
    let verify_command = r#"set -eu
dd if=/dev/vda of=/tmp/vhdx_actual bs=4096 count=1 iflag=direct,fullblock

actual_bytes=$(wc -c < /tmp/vhdx_actual)
if [ "$actual_bytes" -ne 4096 ]; then
    printf 'Expected 4096 bytes, read %s\n' "$actual_bytes" >&2
    exit 1
fi

cmp /tmp/vhdx_expected /tmp/vhdx_actual
"#;

    cmd!(sh, "sh -c {write_command}")
        .run()
        .await
        .context("direct write and synchronization")?;
    cmd!(sh, "sh -c {verify_command}")
        .run()
        .await
        .context("compare complete direct-I/O readback")?;

    drop(agent);
    vm.backend().verify_save_restore().await?;

    let agent = vm.backend().wait_for_agent(false).await?;
    let sh = agent.unix_shell();

    cmd!(sh, "sh -c {verify_command}")
        .run()
        .await
        .context("verify original data after save/restore")?;

    let new_pattern: Vec<u8> = pattern.iter().map(|byte| byte ^ 0xA5).collect();
    agent
        .write_file("/tmp/vhdx_expected", new_pattern.as_slice())
        .await
        .context("copy post-restore expected data to guest")?;

    cmd!(sh, "sh -c {write_command}")
        .run()
        .await
        .context("direct write and synchronization after save/restore")?;
    cmd!(sh, "sh -c {verify_command}")
        .run()
        .await
        .context("compare complete post-restore readback")?;

    cmd!(sh, "rm /tmp/vhdx_expected /tmp/vhdx_actual")
        .run()
        .await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;

    dir.close().context("remove VHDX fixture directory")?;
    Ok(())
}

async fn run_windows_vhdx_checks(
    agent: &petri::pipette::PipetteClient,
    phase: &str,
) -> anyhow::Result<()> {
    let script = r#"
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('write', 'restore', 'discard')]
    [string]$Phase
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Raw, aligned I/O keeps guest filesystem caches out of the storage checks.
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public sealed class VhdxTestDisk : IDisposable
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFilePointerEx(SafeFileHandle file, long offset,
        out long position, uint method);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(SafeFileHandle file, IntPtr buffer, uint length,
        out uint transferred, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteFile(SafeFileHandle file, IntPtr buffer, uint length,
        out uint transferred, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FlushFileBuffers(SafeFileHandle file);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle file, uint code,
        byte[] input, uint inputLength, byte[] output, uint outputLength,
        out uint returned, IntPtr overlapped);

    private readonly SafeFileHandle file;
    private readonly int sectorSize;

    private static Win32Exception IoError(string operation)
    {
        var error = new Win32Exception(Marshal.GetLastWin32Error());
        return new Win32Exception(error.NativeErrorCode,
            operation + ": " + error.Message + " (" + error.NativeErrorCode + ")");
    }

    public VhdxTestDisk(int number, int logicalSectorSize, bool writable)
    {
        sectorSize = logicalSectorSize;
        // FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH.
        file = CreateFileW(@"\\.\PhysicalDrive" + number,
            writable ? 0xc0000000u : 0x80000000u, 3, IntPtr.Zero, 3,
            0xa0000000, IntPtr.Zero);
        if (file.IsInvalid)
            throw IoError("Open test disk");
    }

    public void Dispose() { file.Dispose(); }

    private byte[] Transfer(long offset, byte[] data, bool write)
    {
        if (offset < 0 || offset % sectorSize != 0 || data.Length % sectorSize != 0)
            throw new ArgumentException("Unaligned disk I/O");
        long position;
        if (!SetFilePointerEx(file, offset, out position, 0))
            throw IoError("Seek test disk");
        IntPtr allocation = Marshal.AllocHGlobal(checked(data.Length + 4095));
        IntPtr aligned = new IntPtr((allocation.ToInt64() + 4095) & ~4095L);
        try
        {
            Marshal.Copy(data, 0, aligned, data.Length);
            uint transferred;
            bool ok = write
                ? WriteFile(file, aligned, (uint)data.Length, out transferred, IntPtr.Zero)
                : ReadFile(file, aligned, (uint)data.Length, out transferred, IntPtr.Zero);
            if (!ok)
                throw IoError(write ? "Write test disk" : "Read test disk");
            if (transferred != data.Length)
                throw new IOException("Short disk I/O: " + transferred + "/" + data.Length);
            if (!write)
                Marshal.Copy(aligned, data, 0, data.Length);
            return data;
        }
        finally { Marshal.FreeHGlobal(allocation); }
    }

    public static byte[] Pattern(int length, int seed)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < data.Length; i++)
            data[i] = (byte)((i + seed) % 251 + 1);
        return data;
    }

    public void Write(long offset, byte[] data) { Transfer(offset, data, true); }

    public void Verify(long offset, byte[] expected)
    {
        byte[] actual = new byte[expected.Length];
        for (int i = 0; i < actual.Length; i++)
            actual[i] = (byte)(expected[i] ^ 0xff);

        Transfer(offset, actual, false);
        for (int i = 0; i < actual.Length; i++)
            if (actual[i] != expected[i])
                throw new IOException("Data mismatch at byte " + (offset + i) +
                    ": expected " + expected[i] + ", got " + actual[i]);
    }

    public void Flush()
    {
        if (!FlushFileBuffers(file))
            throw IoError("Flush test disk");
    }

    public void Trim(long offset, long length)
    {
        // StorageDeviceTrimProperty / PropertyStandardQuery.
        byte[] query = new byte[12];
        BitConverter.GetBytes(8u).CopyTo(query, 0);
        byte[] descriptor = new byte[12];
        uint returned;
        if (!DeviceIoControl(file, 0x2d1400, query, (uint)query.Length,
            descriptor, (uint)descriptor.Length, out returned, IntPtr.Zero))
            throw IoError("Query TRIM support");
        if (returned < 9 || descriptor[8] == 0)
            throw new IOException("viostor does not advertise TRIM support");

        // DEVICE_MANAGE_DATA_SET_ATTRIBUTES followed by one 8-byte-aligned range.
        byte[] request = new byte[48];
        BitConverter.GetBytes(28u).CopyTo(request, 0);
        BitConverter.GetBytes(1u).CopyTo(request, 4); // DeviceDsmAction_Trim.
        // The offline RAW disk has no filesystem-allocated ranges.
        BitConverter.GetBytes(0x80000000u).CopyTo(request, 8); // DEVICE_DSM_FLAG_TRIM_NOT_FS_ALLOCATED.
        BitConverter.GetBytes(32u).CopyTo(request, 20);
        BitConverter.GetBytes(16u).CopyTo(request, 24);
        BitConverter.GetBytes(offset).CopyTo(request, 32);
        BitConverter.GetBytes(length).CopyTo(request, 40);
        if (!DeviceIoControl(file, 0x2d9404, request, (uint)request.Length,
            null, 0, out returned, IntPtr.Zero))
            throw IoError("TRIM test disk");
    }

    public static void VerifyReadOnly(int number, int sectorSize)
    {
        try
        {
            using (var disk = new VhdxTestDisk(number, sectorSize, true))
                disk.Write(0, Pattern(sectorSize, 99));
        }
        catch (Win32Exception error)
        {
            // viostor reports write protection with the space-allocation-failed sense qualifier.
            if (error.NativeErrorCode == 19 || error.NativeErrorCode == 314)
                return;
            throw;
        }
        throw new IOException("Write to read-only disk unexpectedly succeeded");
    }
}
'@

$expected = Get-Content -Raw 'C:/vhdx-test/disks.json' | ConvertFrom-Json
$deadline = (Get-Date).AddSeconds(60)
do {
    $disks = @(Get-Disk)
    $missing = @($expected | Where-Object {
        $serial = $_.serial
        @($disks | Where-Object { ([string]$_.SerialNumber).Trim() -ceq $serial }).Count -ne 1
    })
    if ($missing.Count -eq 0) { break }
    if ((Get-Date) -ge $deadline) {
        throw "VHDX disks not found. Expected: $($expected | ConvertTo-Json -Compress); actual: $($disks | Select-Object Number,SerialNumber,Size,LogicalSectorSize,PhysicalSectorSize | ConvertTo-Json -Compress)"
    }
    Start-Sleep -Seconds 2
} while ($true)
# Each pinned VHDX identifier must match exactly one Windows disk serial.

$driver = Get-CimInstance Win32_SystemDriver -Filter "Name='viostor'"
if ($null -eq $driver -or $driver.State -ne 'Running') {
    throw 'viostor driver is not running'
}

foreach ($fixture in $expected) {
    $disk = @($disks | Where-Object { ([string]$_.SerialNumber).Trim() -ceq $fixture.serial })[0]
    if ($disk.IsBoot -or $disk.IsSystem -or $disk.PartitionStyle -ne 'RAW') {
        throw "Refusing raw I/O on boot, system, or partitioned disk $($disk.Number)"
    }
    if ($disk.Size -ne $fixture.size -or
        $disk.LogicalSectorSize -ne $fixture.logical -or
        $disk.PhysicalSectorSize -ne $fixture.physical) {
        throw "Geometry mismatch for $($fixture.name): $($disk | Select-Object Size,LogicalSectorSize,PhysicalSectorSize | ConvertTo-Json -Compress)"
    }
    # Windows must report the configured capacity and sector sizes.
    if (-not $disk.IsOffline) { Set-Disk -Number $disk.Number -IsOffline $true }
    Write-Output "$Phase $($fixture.name): disk $($disk.Number), serial $($fixture.serial)"

    if ($fixture.read_only) {
        if (-not $disk.IsReadOnly) { throw 'Windows did not report the read-only disk as read-only' }
        [VhdxTestDisk]::VerifyReadOnly($disk.Number, $fixture.logical)
        $raw = [VhdxTestDisk]::new($disk.Number, $fixture.logical, $false)
        try { $raw.Verify(0, [byte[]]::new($fixture.logical)) }
        finally { $raw.Dispose() }
        # Write protection must leave the original data unchanged.
        continue
    }
    if ($Phase -eq 'discard' -and $fixture.name -ne 'dynamic') { continue }

    $raw = [VhdxTestDisk]::new($disk.Number, $fixture.logical, $true)
    try {
        if ($Phase -eq 'discard') {
            $raw.Write(2MB, [VhdxTestDisk]::Pattern(2MB, 31))
            $neighbor_pattern = [VhdxTestDisk]::Pattern(512, 41)
            $raw.Write(4MB, $neighbor_pattern)
            $raw.Flush()
            $raw.Trim(2MB, 2MB)
            $raw.Verify(2MB, [byte[]]::new(2MB))
            # The discarded range must read as zero for this backend.
            $raw.Verify(4MB, $neighbor_pattern)
            # Discard must not modify data outside the requested range.
            $rewrite_pattern = [VhdxTestDisk]::Pattern(512, 51)
            $raw.Write(2MB, $rewrite_pattern)
            $raw.Flush()
            $raw.Verify(2MB, $rewrite_pattern)
            # A discarded range must remain writable.
        } else {
            $logical = [int]$fixture.logical
            $ranges = @(
                @{ Offset = 0L; Data = [VhdxTestDisk]::Pattern($logical, 11) }, # First logical sector.
                @{ Offset = $fixture.size - $logical; Data = [VhdxTestDisk]::Pattern($logical, 21) }, # Last valid logical sector.
                @{ Offset = 64KB; Data = [VhdxTestDisk]::Pattern(4 * $logical, 31) }, # Full multi-sector readback.
                @{ Offset = 2MB - $logical; Data = [VhdxTestDisk]::Pattern(2 * $logical, 41) } # One guest write crossing a VHDX block boundary.
            )
            foreach ($range in $ranges) {
                if ($Phase -eq 'write') { $raw.Write($range.Offset, $range.Data) }
                $raw.Verify($range.Offset, $range.Data)
            }
            $raw.Verify(1MB, [byte[]]::new($logical))
            # Unwritten space must read as zero.
            if ($fixture.name -eq '512e') {
                $block = [VhdxTestDisk]::Pattern(4096, 61)
                $sector = [VhdxTestDisk]::Pattern(512, 71)
                if ($Phase -eq 'write') {
                    $raw.Write(128KB, $block)
                    $raw.Write(128KB + 512, $sector)
                }
                [Array]::Copy($sector, 0, $block, 512, 512)
                $raw.Verify(128KB, $block)
                # Replacing one 512-byte sector must preserve the other seven.
            }
            if ($Phase -eq 'restore') {
                $newData = [VhdxTestDisk]::Pattern($logical, 81)
                $raw.Write(256KB, $newData)
                $raw.Verify(256KB, $newData)
                # Fresh I/O verifies that the restored device remains operational.
            }
            $raw.Flush()
        }
    } finally { $raw.Dispose() }

    $raw = [VhdxTestDisk]::new($disk.Number, $fixture.logical, $false)
    try {
        if ($Phase -eq 'discard') {
            $raw.Verify(2MB, [VhdxTestDisk]::Pattern(512, 51))
        } else {
            foreach ($range in $ranges) { $raw.Verify($range.Offset, $range.Data) }
        }
    } finally { $raw.Dispose() }
    # Verify through a new guest handle; this is not a crash-durability check.
}

Write-Output "VHDX_${Phase}_OK"
"#;
    let command = format!("& {{\n{script}\n}} -Phase '{phase}'");
    let sh = agent.windows_shell();
    let output = cmd!(sh, "powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &command])
        .read()
        .await
        .with_context(|| format!("Windows VHDX checks failed during {phase}"))?;
    anyhow::ensure!(
        output
            .lines()
            .any(|line| line.trim() == format!("VHDX_{phase}_OK")),
        "Windows VHDX checks did not report completion during {phase}: {output}"
    );
    Ok(())
}

async fn run_windows_vhdx(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    virtio_win: petri::ResolvedArtifact<VIRTIO_WINDOWS_DRIVERS>,
    discard: bool,
) -> anyhow::Result<()> {
    use disk_backend_resources::LayeredDiskHandle;
    use disk_backend_resources::layer::VhdxDiskLayerHandle;
    use disklayer_vhdx::io::BlockingFile;
    use openvmm_defs::config::PcieDeviceConfig;
    use serde::Serialize;
    use virtio_resources::blk::VirtioBlkHandle;

    const DISK_SIZE: u64 = 8 * 1024 * 1024;
    const BLOCK_SIZE: u32 = 2 * 1024 * 1024;

    #[derive(Serialize)]
    struct ExpectedDisk {
        name: &'static str,
        serial: String,
        size: u64,
        logical: u32,
        physical: u32,
        read_only: bool,
    }

    let driver_dir = virtio_win.get().join("viostor/2k22/amd64");
    let mut driver_files = Vec::new();
    for name in ["viostor.inf", "viostor.sys", "viostor.cat"] {
        let path = driver_dir.join(name);
        driver_files.push((
            name,
            fs_err::File::open(&path).with_context(|| {
                format!(
                    "missing viostor driver {}; use a virtio-win artifact containing the Server 2022 x64 storage driver",
                    path.display()
                )
            })?,
        ));
    }

    let dir = tempfile::tempdir().context("create VHDX fixture directory")?;
    let mut devices = Vec::new();
    let mut expected = Vec::new();
    for (index, (name, logical, physical, disk_type, read_only)) in [
        ("dynamic", 512, 512, vhdx::DiskType::Dynamic, false), // Baseline I/O with dynamic backing.
        ("fixed", 512, 512, vhdx::DiskType::Fixed, false),     // Same checks with fixed backing.
        ("4kn", 4096, 4096, vhdx::DiskType::Dynamic, false), // Native 4 KiB sector alignment and I/O.
        ("512e", 512, 4096, vhdx::DiskType::Dynamic, false), // 512-byte writes must preserve physical-sector neighbors.
        ("readonly", 512, 512, vhdx::DiskType::Dynamic, true), // Writes must be rejected without changing data.
    ]
    .into_iter()
    .enumerate()
    {
        let page83: Guid = format!("d7e5f3a{}-1234-5678-9abc-def012345678", index + 1)
            .parse()
            .context("parse fixture page-83 identifier")?;
        let id: [u8; 16] = page83.into();
        let serial = id[..10].iter().map(|byte| format!("{byte:02x}")).collect();
        expected.push(ExpectedDisk {
            name,
            serial,
            size: DISK_SIZE,
            logical,
            physical,
            read_only,
        });

        let path = dir.path().join(format!("{name}.vhdx"));
        {
            let file = BlockingFile::open(&path, false).context("create VHDX file")?;
            vhdx::create(
                &file,
                &mut vhdx::CreateParams {
                    disk_size: DISK_SIZE,
                    block_size: BLOCK_SIZE,
                    logical_sector_size: logical,
                    physical_sector_size: physical,
                    disk_type,
                    page_83_data: page83,
                    ..Default::default()
                },
            )
            .await
            .context("create VHDX image")?;
        }
        let file = fs_err::OpenOptions::new()
            .read(true)
            .write(!read_only)
            .open(&path)
            .context("open VHDX backing file")?;
        devices.push(PcieDeviceConfig {
            port_name: format!("s0rc0rp{index}"),
            resource: VirtioPciDeviceHandle(
                VirtioBlkHandle {
                    disk: LayeredDiskHandle::single_layer(VhdxDiskLayerHandle {
                        file: file.into(),
                        read_only,
                    })
                    .into_resource(),
                    read_only,
                    serial: None,
                    options: Default::default(),
                }
                .into_resource(),
            )
            .into_resource(),
        });
    }

    let (mut vm, agent) = config
        .modify_backend(move |b| {
            b.with_pcie_root_topology(1, 1, 5)
                .with_custom_config(move |c| c.pcie_devices.extend(devices))
        })
        .run()
        .await?;
    let sh = agent.windows_shell();
    cmd!(sh, "cmd.exe /c mkdir C:\\vhdx-test").run().await?;
    for (name, file) in driver_files {
        agent
            .write_file(
                &format!("C:/vhdx-test/{name}"),
                futures::io::AllowStdIo::new(file),
            )
            .await
            .context("copy viostor driver to guest")?;
    }
    cmd!(
        sh,
        "pnputil.exe /add-driver C:/vhdx-test/viostor.inf /install"
    )
    .run()
    .await
    .context("install viostor driver")?;
    let manifest = serde_json::to_vec(&expected)?;
    agent
        .write_file("C:/vhdx-test/disks.json", manifest.as_slice())
        .await?;

    run_windows_vhdx_checks(&agent, if discard { "discard" } else { "write" }).await?;
    if !discard {
        drop(agent);
        vm.backend().verify_save_restore().await?;
        let agent = vm.backend().wait_for_agent(false).await?;
        run_windows_vhdx_checks(&agent, "restore").await?;
        agent.power_off().await?;
    } else {
        agent.power_off().await?;
    }
    vm.wait_for_clean_teardown().await?;
    dir.close().context("remove VHDX fixtures")?;
    Ok(())
}

/// Verify Windows VHDX-backed virtio-blk I/O across save/restore.
#[vmm_test_with(
    openvmm,
    unstable(
        reason = "Windows virtio-blk VHDX guest coverage is pending CI stability validation"
    ),
    requires(windows_partition_reset),
    configs(uefi_x64(vhd(windows_datacenter_core_2022_x64))[VIRTIO_WINDOWS_DRIVERS])
)]
async fn virtio_blk_windows_vhdx(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    (virtio_win,): (petri::ResolvedArtifact<VIRTIO_WINDOWS_DRIVERS>,),
) -> anyhow::Result<()> {
    run_windows_vhdx(config, virtio_win, false).await
}

/// Verify Windows VHDX-backed virtio-blk discard and subsequent I/O.
#[openvmm_test(unstable(
    reason = "Windows virtio-blk VHDX guest coverage is pending CI stability validation",
    uefi_x64(vhd(windows_datacenter_core_2022_x64))[VIRTIO_WINDOWS_DRIVERS]
))]
async fn virtio_blk_windows_vhdx_discard(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    (virtio_win,): (petri::ResolvedArtifact<VIRTIO_WINDOWS_DRIVERS>,),
) -> anyhow::Result<()> {
    run_windows_vhdx(config, virtio_win, true).await
}

/// Boot with a virtio-rng device on a PCIe root port and verify the guest can
/// read entropy.
#[openvmm_test(linux_direct_x64)]
async fn virtio_rng_device(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    use openvmm_defs::config::PcieDeviceConfig;
    use virtio_resources::rng::VirtioRngHandle;

    let (vm, agent) = config
        .modify_backend(|b| {
            b.with_pcie_root_topology(1, 1, 1).with_custom_config(|c| {
                c.pcie_devices.push(PcieDeviceConfig {
                    port_name: "s0rc0rp0".to_string(),
                    resource: VirtioPciDeviceHandle(VirtioRngHandle.into_resource())
                        .into_resource(),
                });
            })
        })
        .run()
        .await?;

    let sh = agent.unix_shell();

    // Fail fast if the virtio-rng driver isn't available in the guest kernel
    cmd!(sh, "test -e /dev/hwrng")
        .run()
        .await
        .context("/dev/hwrng not found — guest kernel may lack CONFIG_HW_RANDOM_VIRTIO")?;

    // Verify virtio-rng driver bound to the device
    let rng_current = cmd!(sh, "cat /sys/class/misc/hw_random/rng_current")
        .read()
        .await
        .context("failed to read rng_current")?;
    let rng_current = rng_current.trim();
    assert!(
        rng_current.starts_with("virtio_rng"),
        "expected virtio_rng as current hwrng, got {rng_current:?}"
    );

    // Read 64 bytes of entropy with a timeout to avoid hanging if the device is broken
    let read_entropy = async {
        cmd!(
            sh,
            "sh -c 'dd if=/dev/hwrng bs=64 count=1 2>/dev/null | od -A n -t x1 | tr -d \" \\n\"'"
        )
        .read()
        .await
    };
    let hex_output = mesh::CancelContext::new()
        .with_timeout(std::time::Duration::from_secs(10))
        .until_cancelled(read_entropy)
        .await
        .context("timed out reading from /dev/hwrng — device may be broken")?
        .context("failed to read from /dev/hwrng")?;
    let hex = hex_output.trim();
    assert_eq!(
        hex.len(),
        128,
        "expected 128 hex chars (64 bytes), got {}",
        hex.len()
    );
    assert_ne!(
        hex,
        "0".repeat(128),
        "hwrng returned all zeros — device not producing entropy"
    );

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Boot with a writable virtio-pmem device on a PCIe root port and verify
/// data flows in both directions between the host file and the guest.
#[openvmm_test(linux_direct_x64)]
async fn virtio_pmem_device(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    use openvmm_defs::config::PcieDeviceConfig;
    use std::io::Read;
    use std::io::Seek;
    use std::io::Write;
    use virtio_resources::pmem::VirtioPmemHandle;

    const PMEM_SIZE: u64 = 4 * 1024 * 1024;
    const HOST_DATA: &[u8] = b"host_pmem_data";
    const GUEST_DATA: &str = "guest_pmem_data";
    const GUEST_OFFSET: u64 = 4096;

    let mut file = tempfile::NamedTempFile::new()?;
    file.as_file().set_len(PMEM_SIZE)?;
    file.write_all(HOST_DATA)?;
    file.flush()?;
    let backing_file = file.reopen()?;

    let (vm, agent) = config
        .modify_backend(move |b| {
            b.with_pcie_root_topology(1, 1, 1).with_custom_config(|c| {
                c.pcie_devices.push(PcieDeviceConfig {
                    port_name: "s0rc0rp0".to_string(),
                    resource: VirtioPciDeviceHandle(
                        VirtioPmemHandle {
                            file: backing_file,
                            read_only: false,
                        }
                        .into_resource(),
                    )
                    .into_resource(),
                });
            })
        })
        .run()
        .await?;

    let sh = agent.unix_shell();

    let sectors = cmd!(sh, "cat /sys/block/pmem0/size")
        .read()
        .await
        .context("/dev/pmem0 not found - guest kernel may lack CONFIG_VIRTIO_PMEM")?;
    let sectors: u64 = sectors.trim().parse().context("parse pmem0 size")?;
    assert_eq!(sectors * 512, PMEM_SIZE, "unexpected pmem0 size");

    // Data written by the host before boot must be visible to the guest.
    let readback = cmd!(
        sh,
        "sh -c 'dd if=/dev/pmem0 bs=4096 count=1 2>/dev/null | head -c 14'"
    )
    .read()
    .await
    .context("read from /dev/pmem0")?;
    assert_eq!(readback.as_bytes(), HOST_DATA, "guest read mismatch");

    // Data written and flushed by the guest must land in the host file.
    cmd!(
        sh,
        "sh -c 'echo -n guest_pmem_data | dd of=/dev/pmem0 bs=4096 seek=1 conv=notrunc,fsync 2>/dev/null'"
    )
    .run()
    .await
    .context("write to /dev/pmem0")?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;

    let mut buf = vec![0; GUEST_DATA.len()];
    let f = file.as_file_mut();
    f.seek(std::io::SeekFrom::Start(GUEST_OFFSET))?;
    f.read_exact(&mut buf)?;
    assert_eq!(buf, GUEST_DATA.as_bytes(), "host file mismatch");

    Ok(())
}

/// Boot Linux with guest memory backed by a file instead of anonymous RAM.
///
/// This validates that the file-backed memory plumbing through petri works
/// end-to-end: the VM should boot normally, and the backing file should
/// exist and be non-empty after boot.
#[openvmm_test(linux_direct_x64)]
async fn file_backed_memory_boot(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> Result<(), anyhow::Error> {
    let mem_dir = tempfile::tempdir().expect("failed to create temp dir");
    let mem_path: std::path::PathBuf = mem_dir.path().join("memory.bin");

    let (vm, agent) = config
        .modify_backend({
            let mem_path = mem_path.clone();
            move |b| b.with_memory_backing_file(mem_path)
        })
        .run()
        .await?;

    // Verify the backing file was created and is non-empty.
    let metadata = std::fs::metadata(&mem_path).expect("memory backing file should exist");
    assert!(
        metadata.len() > 0,
        "memory backing file should be non-empty"
    );

    agent.ping().await?;
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;

    Ok(())
}

/// Boot with file-backed memory, pause + save VM state, write the snapshot
/// artifacts to disk, read them back to verify the roundtrip, then resume
/// the VM and confirm it is still functional.
///
/// This exercises the full save-to-disk path with real VM state and validates
/// that the serialized state bytes survive a disk roundtrip unchanged.
#[openvmm_test(linux_direct_x64)]
async fn snapshot_save_to_disk(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> Result<(), anyhow::Error> {
    let work_dir = tempfile::tempdir().expect("failed to create temp dir");
    let mem_path: std::path::PathBuf = work_dir.path().join("memory.bin");
    let snap_dir = work_dir.path().join("snapshot");

    let (mut vm, agent) = config
        .modify_backend({
            let mem_path = mem_path.clone();
            move |b| b.with_memory_backing_file(mem_path)
        })
        .run()
        .await?;

    // Verify the guest is functional before saving.
    agent.ping().await?;

    // Pause the VM.
    vm.backend().pause().await?;

    // Save device + processor state.
    let saved_state_bytes = vm.backend().save_state().await?;
    assert!(
        !saved_state_bytes.is_empty(),
        "saved state should be non-empty"
    );

    // Get the size of the memory backing file. The VM is paused so dirty
    // pages have already been flushed by the hypervisor.
    let mem_size = std::fs::metadata(&mem_path)?.len();
    assert!(mem_size > 0, "memory file should be non-empty");

    // Build manifest and write snapshot to disk.
    //
    // vp_count and page_size are hardcoded to match the petri test defaults.
    // If those defaults change, update these values accordingly.
    let manifest = openvmm_helpers::snapshot::SnapshotManifest {
        created_at: std::time::SystemTime::now().into(),
        openvmm_version: env!("CARGO_PKG_VERSION").to_string(),
        memory_size_bytes: mem_size,
        vp_count: 2,
        page_size: 4096,
        architecture: "x86_64".to_string(),
        snapshot_id: Guid::new_random(),
        ..Default::default()
    };
    openvmm_helpers::snapshot::write_snapshot(&snap_dir, &manifest, &saved_state_bytes, &mem_path)?;

    // Verify all snapshot files exist and the saved state roundtrips.
    assert!(snap_dir.join("manifest.bin").exists());
    assert!(snap_dir.join("state.bin").exists());
    assert!(snap_dir.join("memory.bin").exists());
    let (read_manifest, read_state) = openvmm_helpers::snapshot::read_snapshot(&snap_dir)?;
    assert_eq!(
        read_state, saved_state_bytes,
        "state roundtrip through disk should match"
    );
    assert_eq!(read_manifest.memory_size_bytes, mem_size);

    // Resume the VM and verify it is still functional.
    vm.backend().resume().await?;
    agent.ping().await?;

    // Clean shutdown.
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;

    Ok(())
}

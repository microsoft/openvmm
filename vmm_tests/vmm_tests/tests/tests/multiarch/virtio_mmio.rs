// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#[cfg(target_os = "linux")]
use super::vm_host_emu;
use anyhow::Context;
use disk_backend_resources::LayeredDiskHandle;
use disk_backend_resources::layer::RamDiskLayerHandle;
use openvmm_defs::config::LinuxDirectBootMode;
use openvmm_defs::config::LoadMode;
use openvmm_defs::config::VirtioBus;
use petri::BootDeviceType;
use petri::PetriVmBuilder;
use petri::openvmm::OpenVmmPetriBackend;
use petri::pipette::cmd;
use petri_artifacts_common::tags::MachineArch;
#[cfg(target_os = "linux")]
use petri_artifacts_vmm_test::artifacts::host_tools::NEXTEST_VMM_TESTS_ARCHIVE_LINUX_AARCH64_MUSL;
#[cfg(target_os = "linux")]
use petri_artifacts_vmm_test::artifacts::loadable::LINUX_DIRECT_TEST_KERNEL_CCA_AARCH64;
use virtio_resources::blk::VirtioBlkHandle;
use vm_resource::IntoResource;
use vmm_test_macros::openvmm_test;

#[openvmm_test(
    linux_direct_x64,
    linux_direct_aarch64,
    uefi_x64(vhd(ubuntu_2404_server_x64)),
    uefi_aarch64(vhd(ubuntu_2404_server_aarch64)),
    nested(
        (vm_host_emu, qemu_linux_direct_aarch64[LINUX_DIRECT_TEST_KERNEL_CCA_AARCH64]),
        (NEXTEST_VMM_TESTS_ARCHIVE_LINUX_AARCH64_MUSL, "tests", "multiarch::virtio_mmio", linux_direct_aarch64),
    ),
    nested(
        (vm_host_emu, qemu_linux_direct_aarch64[LINUX_DIRECT_TEST_KERNEL_CCA_AARCH64]),
        (NEXTEST_VMM_TESTS_ARCHIVE_LINUX_AARCH64_MUSL, "tests", "multiarch::virtio_mmio", uefi_aarch64(vhd(ubuntu_2404_server_aarch64))),
    ),
)]
async fn virtio_mmio_devices(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    exercise_disks(config).await
}

#[openvmm_test(
    linux_direct_aarch64,
    nested(
        (vm_host_emu, qemu_linux_direct_aarch64[LINUX_DIRECT_TEST_KERNEL_CCA_AARCH64]),
        (NEXTEST_VMM_TESTS_ARCHIVE_LINUX_AARCH64_MUSL, "tests", "multiarch::virtio_mmio", linux_direct_aarch64),
    ),
)]
async fn virtio_mmio_devices_dt(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    exercise_disks(config.modify_backend(|backend| {
        backend.with_custom_config(|config| {
            let LoadMode::Linux { boot_mode, .. } = &mut config.load_mode else {
                unreachable!("Linux direct boot test");
            };
            *boot_mode = LinuxDirectBootMode::DeviceTree;
        })
    }))
    .await
}

async fn exercise_disks(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    // ARM64 KVM has no SynIC; x86 UEFI still needs Hyper-V enlightenments.
    let config = if config.arch() == MachineArch::Aarch64 {
        config.with_no_hv()
    } else {
        config.with_no_vmbus()
    };
    let (vm, agent) = config
        .with_boot_device_type(BootDeviceType::PcieNvme)
        .modify_backend(|backend| {
            backend
                .with_pcie_root_topology(1, 1, 3)
                .with_custom_config(|config| {
                    for index in 0..2 {
                        let disk = LayeredDiskHandle::single_layer(RamDiskLayerHandle {
                            len: Some((index + 1) * 8 * 1024 * 1024),
                            sector_size: None,
                        })
                        .into_resource();
                        config.virtio_devices.push((
                            VirtioBus::Mmio,
                            VirtioBlkHandle {
                                disk,
                                read_only: false,
                                serial: Some(format!("MMIO-DISK-{index}")),
                                options: Default::default(),
                            }
                            .into_resource(),
                        ));
                    }
                })
        })
        .run()
        .await?;

    let shell = agent.unix_shell();
    for (index, disk) in ["vda", "vdb"].into_iter().enumerate() {
        let serial = shell.read_file(format!("/sys/block/{disk}/serial")).await?;
        assert_eq!(serial.trim(), format!("MMIO-DISK-{index}"));
        let size = shell.read_file(format!("/sys/block/{disk}/size")).await?;
        assert_eq!(size.trim().parse::<usize>()?, (index + 1) * 16384);

        let input: Vec<u8> = (0..4096).map(|byte| (byte ^ (index * 37)) as u8).collect();
        agent
            .write_file("/tmp/mmio-input", input.as_slice())
            .await?;
        let path = format!("/dev/{disk}");
        cmd!(
            shell,
            "dd if=/tmp/mmio-input of={path} bs=4096 oflag=direct conv=notrunc"
        )
        .run()
        .await
        .with_context(|| format!("write through virtio-MMIO {disk}"))?;
        let readback = cmd!(shell, "dd if={path} bs=4096 count=1 iflag=direct")
            .output()
            .await
            .with_context(|| format!("read through virtio-MMIO {disk}"))?;
        assert_eq!(readback.stdout, input, "{disk} readback mismatch");
    }

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

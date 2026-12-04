// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Boot the SEV-SNP Linux IGVM with virtio-vsock Pipette on KVM and MSHV.

use petri::MemoryConfig;
use petri::PetriVmBuilder;
use petri::ProcessorTopology;
use petri::openvmm::OpenVmmPetriBackend;
use petri::pipette::cmd;
use petri::requirements::HostContext;
use petri::requirements::OpenVmmHypervisor;
use vmm_test_macros::vmm_test_with;

#[vmm_test_with(openvmm, configs(linux_direct_x64[snp]))]
async fn boot_1vp(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    boot_with_vps(config, 1).await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64[snp]))]
async fn boot_2vp(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    boot_with_vps(config, 2).await
}

async fn boot_with_vps(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    vp_count: u32,
) -> anyhow::Result<()> {
    let is_kvm = HostContext::new().await.openvmm_hypervisor == Some(OpenVmmHypervisor::Kvm);
    let config = if is_kvm { config.with_no_hv() } else { config };
    let (vm, agent) = config
        .with_processor_topology(ProcessorTopology {
            vp_count,
            vps_per_socket: Some(vp_count),
            ..Default::default()
        })
        .with_memory(MemoryConfig {
            startup_bytes: 2 * petri::SIZE_1_GB,
            private_memory: is_kvm.then_some(false),
            ..Default::default()
        })
        .modify_backend(|b| b.with_pcie_root_topology(1, 1, 1))
        .run()
        .await?;

    let shell = agent.unix_shell();
    let dmesg = cmd!(shell, "dmesg").read().await?;
    for marker in [
        "SEV: Status: SEV SEV-ES SEV-SNP".to_string(),
        "x2apic enabled".to_string(),
        format!("smp: Brought up 1 node, {vp_count} CPU"),
        // The shim's UEFI environment booted the kernel's EFI stub.
        "by OpenVMM".to_string(),
    ] {
        anyhow::ensure!(dmesg.contains(&marker), "guest dmesg missing {marker}");
    }
    // Linux logs "PCI: ECAM [mem 0x<start>-0x<end>] ...".
    let ecam_start = dmesg
        .lines()
        .find_map(|line| line.split_once("PCI: ECAM [mem 0x"))
        .and_then(|(_, rest)| rest.split_once('-'))
        .and_then(|(start, _)| u64::from_str_radix(start, 16).ok())
        .ok_or_else(|| anyhow::anyhow!("guest dmesg has no PCIe ECAM range"))?;
    anyhow::ensure!(
        ecam_start >= 4 * petri::SIZE_1_GB,
        "the PCIe ECAM starts below 4 GiB, at {ecam_start:#x}"
    );
    anyhow::ensure!(
        !dmesg.contains("above 4GB, ignored"),
        "guest ignored the PCIe ECAM above 4 GiB"
    );

    // The image leaves most RAM unaccepted, and Linux accepts it lazily.
    let meminfo = cmd!(shell, "cat /proc/meminfo").read().await?;
    let unaccepted_kb = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("Unaccepted:"))
        .and_then(|value| value.trim().strip_suffix("kB"))
        .and_then(|value| value.trim().parse::<u64>().ok())
        .ok_or_else(|| anyhow::anyhow!("guest does not report unaccepted memory"))?;
    anyhow::ensure!(
        unaccepted_kb > 0,
        "guest has no unaccepted memory, so acceptance was not lazy"
    );

    let output = cmd!(shell, "echo petri-snp-ok").read().await?;
    anyhow::ensure!(
        output.trim() == "petri-snp-ok",
        "unexpected shell output: {output:?}"
    );

    vm.teardown().await
}

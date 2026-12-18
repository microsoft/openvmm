// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Boot the SEV-SNP Linux IGVM with virtio-vsock pipette on MSHV.

use petri::MemoryConfig;
use petri::PetriVmBuilder;
use petri::ProcessorTopology;
use petri::openvmm::OpenVmmPetriBackend;
use petri::pipette::cmd;
use vmm_test_macros::vmm_test_with;
use x86defs::snp::SNP_REPORT_DATA_SIZE;
use x86defs::snp::SnpReport;
use zerocopy::FromBytes;

#[vmm_test_with(openvmm, configs(linux_direct_x64[snp]))]
async fn boot_1vp(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    boot_with_vps(config, 1).await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64[snp]))]
async fn boot_2vp(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    boot_with_vps(config, 2).await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64[snp]))]
async fn extended_guest_report(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    let (vm, agent) = config
        .with_memory(MemoryConfig {
            startup_bytes: 2 * petri::SIZE_1_GB,
            ..Default::default()
        })
        .run()
        .await?;

    let shell = agent.unix_shell();
    cmd!(shell, "mount -t configfs none /sys/kernel/config")
        .run()
        .await?;
    let path = "/sys/kernel/config/tsm/report/petri";
    cmd!(shell, "mkdir {path}").run().await?;

    // Linux uses an extended guest request even when only the report is read.
    let report_data = [0xa5; SNP_REPORT_DATA_SIZE];
    agent
        .write_file(format!("{path}/inblob"), report_data.as_slice())
        .await?;
    let bytes = agent.read_file(format!("{path}/outblob")).await?;
    let report = SnpReport::read_from_bytes(&bytes)
        .map_err(|_| anyhow::anyhow!("unexpected SNP report size: {}", bytes.len()))?;
    assert_eq!(report.report_data, report_data);

    vm.teardown().await
}

async fn boot_with_vps(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    vp_count: u32,
) -> anyhow::Result<()> {
    let (vm, agent) = config
        .with_processor_topology(ProcessorTopology {
            vp_count,
            vps_per_socket: Some(vp_count),
            ..Default::default()
        })
        .with_memory(MemoryConfig {
            startup_bytes: 2 * petri::SIZE_1_GB,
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

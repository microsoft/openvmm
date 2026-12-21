// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use anyhow::Context;
use net_backend_resources::consomme::ConsommeHandle;
use net_backend_resources::mac_address::MacAddress;
use openvmm_defs::config::VirtioBus;
use petri::PetriHaltReason;
use petri::PetriVmBuilder;
use petri::PetriVmRuntime;
use petri::openvmm::OpenVmmPetriBackend;
use petri::pipette::cmd;
use pipette_client::shell::UnixShell;
use virtio_resources::net::VirtioNetHandle;
use vm_resource::IntoResource;
use vmm_test_macros::vmm_test_with;

const MAC: MacAddress = MacAddress::new([0x00, 0x15, 0x5d, 0x88, 0x00, 0x02]);

#[vmm_test_with(
    openvmm,
    unstable(on = mshv, reason = "MSHV VP pause can hang"),
    configs(linux_direct_x64)
)]
async fn virtio_net_save_restore_pci(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> anyhow::Result<()> {
    save_restore(config, VirtioBus::Pci).await
}

#[vmm_test_with(
    openvmm,
    unstable(on = mshv, reason = "MSHV VP pause can hang"),
    configs(linux_direct_x64)
)]
async fn virtio_net_save_restore_mmio(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> anyhow::Result<()> {
    save_restore(config, VirtioBus::Mmio).await
}

async fn save_restore(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    bus: VirtioBus,
) -> anyhow::Result<()> {
    let config = config
        .prepare_openvmm_relaunch()?
        .modify_backend(move |backend| match bus {
            VirtioBus::Pci => backend
                .with_pcie_root_topology(1, 1, 1)
                .with_virtio_nic("s0rc0rp0", MAC),
            VirtioBus::Mmio => backend.with_custom_config(|config| {
                config.virtio_devices.push((
                    VirtioBus::Mmio,
                    VirtioNetHandle {
                        max_queues: None,
                        enable_rx_gso: false,
                        mac_address: MAC,
                        endpoint: ConsommeHandle {
                            cidr: None,
                            params: Default::default(),
                            ports: Vec::new(),
                            internal_dns: true,
                            recv: None,
                        }
                        .into_resource(),
                    }
                    .into_resource(),
                ));
            }),
        });
    let backing = tempfile::NamedTempFile::new()
        .context("creating virtio-net snapshot memory backing")?
        .into_temp_path();
    let mut vm = config.launch(backing.to_path_buf()).await?;
    let mut agent = vm.wait_for_agent(false).await?;
    let interface = configure_interface(&agent.unix_shell()).await?;
    verify_traffic(&agent.unix_shell(), &interface).await?;

    vm.pause().await?;
    vm.resume().await?;
    verify_traffic(&agent.unix_shell(), &interface)
        .await
        .context("virtio-net traffic after ordinary pause/resume")?;

    for iteration in 0..2 {
        drop(agent);
        vm.pulse_save_restore().await?;
        agent = vm.wait_for_agent(false).await?;
        verify_traffic(&agent.unix_shell(), &interface)
            .await
            .with_context(|| format!("virtio-net traffic after in-place restore {iteration}"))?;
    }

    for iteration in 0..2 {
        drop(agent);
        vm.pause().await?;
        let saved = vm.save_state().await?;
        vm.teardown().await?;
        vm = config.restore(backing.to_path_buf(), &saved).await?;
        agent = vm.wait_for_agent(false).await?;
        verify_traffic(&agent.unix_shell(), &interface)
            .await
            .with_context(|| {
                format!("virtio-net traffic after fresh-worker restore {iteration}")
            })?;
    }

    agent.power_off().await?;
    drop(agent);
    let halt = vm.wait_for_halt(false).await?;
    anyhow::ensure!(
        halt.reason == PetriHaltReason::PowerOff,
        "expected guest power off, got {halt:?}"
    );
    vm.teardown().await?;
    Ok(())
}

async fn configure_interface(shell: &UnixShell<'_>) -> anyhow::Result<String> {
    let interfaces = cmd!(shell, "ls /sys/class/net").read().await?;
    let expected_mac = MAC.to_string().replace('-', ":");
    let mut selected = None;
    for interface in interfaces.split_whitespace() {
        let address = shell
            .read_file(format!("/sys/class/net/{interface}/address"))
            .await?;
        if address.trim() == expected_mac {
            anyhow::ensure!(selected.is_none(), "duplicate virtio-net test MAC");
            selected = Some(interface.to_owned());
        }
    }
    let interface = selected.context("virtio-net test interface not found")?;
    let driver = cmd!(shell, "readlink /sys/class/net/{interface}/device/driver")
        .read()
        .await?;
    anyhow::ensure!(
        driver.trim().ends_with("/virtio_net"),
        "unexpected driver: {driver}"
    );
    cmd!(shell, "ip link set {interface} up").run().await?;
    cmd!(shell, "ip address replace 10.0.0.2/24 dev {interface}")
        .run()
        .await?;
    Ok(interface)
}

async fn verify_traffic(shell: &UnixShell<'_>, interface: &str) -> anyhow::Result<()> {
    let output = cmd!(shell, "ping -I {interface} -c 4 -W 2 -s 1024 10.0.0.1")
        .read()
        .await?;
    anyhow::ensure!(
        output.contains(", 0% packet loss"),
        "virtio-net round trip lost packets: {output}"
    );
    Ok(())
}

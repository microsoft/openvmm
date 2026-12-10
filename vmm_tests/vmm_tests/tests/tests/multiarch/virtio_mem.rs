// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use anyhow::Context;
use openvmm_defs::config::{NumaNode, VpAssignment};
use pal_async::{DefaultDriver, timer::PolledTimer};
use petri::openvmm::OpenVmmPetriBackend;
use petri::pipette::cmd;
use petri::{MemoryConfig, PetriVm, PetriVmBuilder};
use petri_artifacts_common::tags::MachineArch;
use std::time::{Duration, Instant};
use vmm_test_macros::vmm_test_with;

const MB: u64 = 1024 * 1024;
const TARGET: u64 = 128 * MB;

async fn plugged(vm: &PetriVm<OpenVmmPetriBackend>, transport: &str) -> anyhow::Result<u64> {
    inspect_unsigned(vm, &format!("{transport}/device/memory/plugged_size")).await
}

async fn inspect_unsigned(vm: &PetriVm<OpenVmmPetriBackend>, path: &str) -> anyhow::Result<u64> {
    match vm.inspect_vmm(path).await? {
        inspect::Node::Value(inspect::Value {
            kind: inspect::ValueKind::Unsigned(size),
            ..
        }) => Ok(size),
        node => anyhow::bail!("expected unsigned inspect value at {path}: {node}"),
    }
}

async fn resize(
    vm: &mut PetriVm<OpenVmmPetriBackend>,
    node: u32,
    startup: u64,
    size: u64,
    driver: &DefaultDriver,
) -> anyhow::Result<()> {
    vm.backend().resize_ram(node, startup + size).await?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut timer = PolledTimer::new(driver);
    loop {
        let states = vm.backend().query_memory().await?;
        let state = states
            .iter()
            .find(|state| state.node == node)
            .context("missing memory state")?;
        anyhow::ensure!(
            state.failure.is_none(),
            "memory backing failed: {:?}",
            state.failure
        );
        anyhow::ensure!(
            state.requested_bytes == startup + size,
            "memory target was not retained"
        );
        let actual = state.plugged_bytes.context("plugged size unavailable")?;
        if actual == startup + size {
            return Ok(());
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "virtio-mem did not converge: requested {size}, plugged {actual}"
        );
        timer.sleep(Duration::from_millis(100)).await;
    }
}

fn total_memory(meminfo: &str) -> anyhow::Result<u64> {
    let line = meminfo
        .lines()
        .find(|line| line.starts_with("MemTotal:"))
        .context("guest MemTotal is missing")?;
    Ok(line
        .split_whitespace()
        .nth(1)
        .context("guest MemTotal value is missing")?
        .parse::<u64>()?
        * 1024)
}

#[cfg(target_os = "linux")]
#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn virtio_mem_grow_shrink_reset(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    run_test(config, driver, false).await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64, linux_direct_aarch64))]
async fn virtio_mem_private(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    run_test(config, driver, true).await
}

#[cfg(target_os = "linux")]
async fn wait_for_node_memory(
    agent: &petri::pipette::PipetteClient,
    node: u32,
    minimum: u64,
    driver: &DefaultDriver,
) -> anyhow::Result<()> {
    let shell = agent.unix_shell();
    let probe = format!(
        "if [ -f /sys/devices/system/node/node{node}/meminfo ]; then printf present; else printf pending; fi"
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut timer = PolledTimer::new(driver);
    loop {
        if cmd!(shell, "sh -c {probe}").read().await? == "present"
            && super::numa::guest_node_mem_bytes(agent, node).await? >= minimum
        {
            return Ok(());
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "guest did not online RAM on node {node}"
        );
        timer.sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(target_os = "linux")]
#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn virtio_mem_multinode(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    use openvmm_defs::config::LoadMode;
    let (mut vm, agent) = config
        .with_memory(MemoryConfig {
            startup_bytes: 1024 * MB,
            private_memory: Some(false),
            ..Default::default()
        })
        .modify_backend(|backend| {
            backend.without_save_restore().with_custom_config(|config| {
                config.dynamic_memory =
                    Some(openvmm_defs::config::DynamicMemoryTechnology::VirtioMem);
                let boot = config.numa.nodes[0].mem.as_mut().unwrap();
                boot.max_mem_size = Some(boot.mem_size + 512 * MB);
                let growth = openvmm_defs::config::MemoryConfig {
                    mem_size: 0,
                    max_mem_size: Some(512 * MB),
                    private_memory: true,
                    ..*boot
                };
                config.numa.nodes.push(NumaNode {
                    mem: Some(growth),
                    vps: VpAssignment::Empty,
                });
                if let LoadMode::Linux { cmdline, .. } = &mut config.load_mode {
                    cmdline.push_str(" memhp_default_state=online_movable");
                }
            })
        })
        .run()
        .await?;
    let inspect::Node::Dir(entries) = vm.inspect_vmm("").await? else {
        anyhow::bail!("VMM inspect root is not a directory");
    };
    let mut paths = [None, None];
    for entry in entries
        .into_iter()
        .filter(|entry| entry.name.starts_with("virtio-mem-"))
    {
        let node =
            inspect_unsigned(&vm, &format!("{}/device/proximity_domain", entry.name)).await?;
        anyhow::ensure!(
            node < 2 && paths[node as usize].is_none(),
            "unexpected virtio-mem proximity domain {node}"
        );
        paths[node as usize] = Some(entry.name);
    }
    let first = paths[0].as_ref().context("missing node 0 memory device")?;
    let second = paths[1].as_ref().context("missing node 1 memory device")?;
    anyhow::ensure!(
        plugged(&vm, first).await? == 0 && plugged(&vm, second).await? == 0,
        "dynamic windows did not start unplugged"
    );
    let baseline = super::numa::guest_node_mem_bytes(&agent, 0).await?;
    resize(&mut vm, 0, 1024 * MB, TARGET, &driver).await?;
    wait_for_node_memory(&agent, 0, baseline + TARGET / 2, &driver).await?;
    resize(&mut vm, 1, 0, 2 * TARGET, &driver).await?;
    wait_for_node_memory(&agent, 1, TARGET, &driver).await?;
    let shell = agent.unix_shell();
    cmd!(shell, "mkdir -p /mnt/virtio-mem").run().await?;
    cmd!(shell, "mount -t tmpfs -o size=128m tmpfs /mnt/virtio-mem")
        .run()
        .await?;
    cmd!(
        shell,
        "dd if=/dev/urandom of=/mnt/virtio-mem/sentinel bs=1M count=64"
    )
    .run()
    .await?;
    let expected = cmd!(shell, "sha256sum /mnt/virtio-mem/sentinel")
        .read()
        .await?;
    resize(&mut vm, 1, 0, 0, &driver).await?;
    anyhow::ensure!(
        plugged(&vm, first).await? == TARGET,
        "node 1 shrink changed node 0"
    );
    resize(&mut vm, 1, 0, TARGET, &driver).await?;
    wait_for_node_memory(&agent, 1, TARGET / 2, &driver).await?;
    resize(&mut vm, 0, 1024 * MB, 0, &driver).await?;
    anyhow::ensure!(
        plugged(&vm, second).await? == TARGET,
        "node 0 shrink changed node 1"
    );
    anyhow::ensure!(
        cmd!(shell, "sha256sum /mnt/virtio-mem/sentinel")
            .read()
            .await?
            == expected,
        "guest data changed across multi-node resizing"
    );
    cmd!(shell, "umount /mnt/virtio-mem").run().await?;
    drop(shell);
    drop(agent);
    vm.backend().pause().await?;
    vm.backend().reset().await?;
    anyhow::ensure!(
        plugged(&vm, first).await? == 0 && plugged(&vm, second).await? == 0,
        "system reset retained a dynamic window"
    );
    vm.backend().resume().await?;
    let agent = vm.backend().wait_for_agent(false).await?;
    resize(&mut vm, 1, 0, TARGET, &driver).await?;
    wait_for_node_memory(&agent, 1, TARGET / 2, &driver).await?;
    anyhow::ensure!(
        plugged(&vm, first).await? == 0,
        "system reset changed node 0 target"
    );
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

async fn run_test(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    driver: DefaultDriver,
    private: bool,
) -> anyhow::Result<()> {
    let (mut vm, agent) = config
        .with_memory(MemoryConfig {
            startup_bytes: 1024 * MB,
            private_memory: Some(false),
            ..Default::default()
        })
        .modify_backend(move |backend| {
            backend
                .without_save_restore()
                .with_custom_config(move |config| {
                    config.dynamic_memory =
                        Some(openvmm_defs::config::DynamicMemoryTechnology::VirtioMem);
                    let boot = config.numa.nodes[0].mem.as_mut().unwrap();
                    boot.max_mem_size = Some(boot.mem_size + 1024 * MB);
                    boot.private_memory = private;
                    boot.transparent_hugepages = private;
                })
        })
        .run()
        .await?;
    let shell = agent.unix_shell();
    agent
        .write_file(
            "/sys/devices/system/memory/auto_online_blocks",
            b"online_movable".as_slice(),
        )
        .await
        .context("guest kernel requires memory-hotplug support")?;
    let inspect::Node::Dir(entries) = vm.inspect_vmm("").await? else {
        anyhow::bail!("VMM inspect root is not a directory");
    };
    let transport = entries
        .into_iter()
        .find(|entry| entry.name.starts_with("virtio-mem-"))
        .context("virtio-mem MMIO transport missing from inspect")?
        .name;
    anyhow::ensure!(
        plugged(&vm, &transport).await? == 0,
        "initial target should be empty"
    );
    let baseline = total_memory(&cmd!(shell, "cat /proc/meminfo").read().await?)?;
    for (node, size) in [
        (0, 1024 * MB - 1),
        (0, 2048 * MB + 2 * MB),
        (0, 1024 * MB + 1),
        (1, TARGET),
    ] {
        anyhow::ensure!(
            vm.backend().resize_ram(node, size).await.is_err(),
            "invalid target accepted"
        );
    }
    resize(&mut vm, 0, 1024 * MB, TARGET, &driver).await?;
    let dump = tempfile::NamedTempFile::new()?;
    let error = vm
        .backend()
        .dump_state(dump.path())
        .await
        .expect_err("dump-state accepted a VM with hotplug RAM");
    anyhow::ensure!(
        format!("{error:#}").contains("dump-state is not supported for VMs with hotplug RAM"),
        "unexpected dump-state error: {error:#}"
    );
    anyhow::ensure!(
        dump.as_file().metadata()?.len() == 0,
        "dump-state wrote VMRS data"
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut timer = PolledTimer::new(&driver);
    loop {
        if total_memory(&cmd!(shell, "cat /proc/meminfo").read().await?)? >= baseline + TARGET / 2 {
            break;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "guest did not online hotplugged RAM"
        );
        timer.sleep(Duration::from_millis(100)).await;
    }

    // Keep movable tmpfs pages live while Linux evacuates unplugged blocks.
    cmd!(shell, "mkdir -p /mnt/virtio-mem").run().await?;
    cmd!(shell, "mount -t tmpfs -o size=128m tmpfs /mnt/virtio-mem")
        .run()
        .await?;
    cmd!(
        shell,
        "dd if=/dev/urandom of=/mnt/virtio-mem/sentinel bs=1M count=64"
    )
    .run()
    .await?;
    let expected = cmd!(shell, "sha256sum /mnt/virtio-mem/sentinel")
        .read()
        .await?;
    for size in [2 * TARGET, TARGET, 0, TARGET, 0] {
        resize(&mut vm, 0, 1024 * MB, size, &driver).await?;
        let actual = cmd!(shell, "sha256sum /mnt/virtio-mem/sentinel")
            .read()
            .await?;
        anyhow::ensure!(
            actual == expected,
            "guest contents changed while resizing to {size}"
        );
    }

    // Rebind only after unplugging everything: Linux driver removal with live
    // online memory has separate unsupported teardown behavior.
    let devices = cmd!(shell, "ls -1 /sys/bus/virtio/drivers/virtio_mem")
        .read()
        .await?;
    let device = devices
        .lines()
        .find(|name| name.starts_with("virtio"))
        .context("guest virtio_mem driver is not bound")?;
    agent
        .write_file(
            "/sys/bus/virtio/drivers/virtio_mem/unbind",
            device.as_bytes(),
        )
        .await?;
    agent
        .write_file("/sys/bus/virtio/drivers/virtio_mem/bind", device.as_bytes())
        .await?;
    resize(&mut vm, 0, 1024 * MB, TARGET, &driver).await?;
    let actual = cmd!(shell, "sha256sum /mnt/virtio-mem/sentinel")
        .read()
        .await?;
    anyhow::ensure!(
        actual == expected,
        "guest contents changed across driver rebind"
    );
    cmd!(shell, "umount /mnt/virtio-mem").run().await?;
    drop(shell);

    // ARM64 KVM does not support partition reset.
    let agent = if vm.arch() == MachineArch::X86_64 {
        drop(agent);
        // Reset while paused so the guest cannot replug before observing
        // the memory owner's reset result. The host target is retained.
        vm.backend().pause().await?;
        vm.backend().reset().await?;
        anyhow::ensure!(
            plugged(&vm, &transport).await? == 0,
            "VM reset retained dynamic RAM"
        );
        vm.backend().resume().await?;
        let agent = vm.backend().wait_for_agent(false).await?;
        resize(&mut vm, 0, 1024 * MB, TARGET, &driver).await?;
        agent
    } else {
        agent
    };
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

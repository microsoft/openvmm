// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use anyhow::Context;
use openvmm_defs::config::BalloonAttachment;
use openvmm_defs::config::BalloonConfig;
use pal_async::DefaultDriver;
use pal_async::timer::PolledTimer;
use petri::MemoryConfig;
use petri::PetriVm;
use petri::PetriVmBuilder;
use petri::openvmm::OpenVmmPetriBackend;
use petri::pipette::cmd;
use std::time::Duration;
use std::time::Instant;
use vmm_test_macros::vmm_test_with;

const MB: u64 = 1024 * 1024;
const TARGET: u64 = 128 * MB;

async fn converge(
    vm: &mut PetriVm<OpenVmmPetriBackend>,
    driver: &DefaultDriver,
    target: u64,
) -> anyhow::Result<()> {
    vm.backend().set_balloon(target).await?;
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut timer = PolledTimer::new(driver);
    loop {
        let state = vm.backend().query_balloon(false).await?;
        anyhow::ensure!(state.target == target, "balloon lost host target");
        if state.actual == target {
            return Ok(());
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "balloon did not converge: target {target}, actual {}",
            state.actual
        );
        timer.sleep(Duration::from_millis(100)).await;
    }
}

fn memory_counter(meminfo: &str, name: &str) -> anyhow::Result<u64> {
    Ok(meminfo
        .lines()
        .find(|line| line.starts_with(name))
        .and_then(|line| line.split_whitespace().nth(1))
        .with_context(|| format!("guest {name} is missing"))?
        .parse::<u64>()?
        * 1024)
}

fn resident_bytes(pid: i32) -> anyhow::Result<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup"))?;
    memory_counter(&status, "Rss:")
}

#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn virtio_balloon_rejects_switch_port_behind_iommu(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    _: DefaultDriver,
) -> anyhow::Result<()> {
    let result = config
        .modify_backend(|backend| {
            backend
                .without_save_restore()
                .with_pcie_root_topology(2, 1, 1)
                .with_amd_iommu(&["s1rc0"])
                .with_pcie_switch("s1rc0rp0", "sw", 1, false)
                .with_custom_config(|config| {
                    config.balloon = Some(BalloonConfig {
                        attachment: BalloonAttachment::Pcie("sw-downstream-0".into()),
                        initial_size: 0,
                        deflate_on_oom: false,
                        free_page_reporting: false,
                    });
                })
        })
        .run_without_agent()
        .await;
    let Err(err) = result else {
        anyhow::bail!("balloon attached behind an IOMMU");
    };
    anyhow::ensure!(
        format!("{err:#}").contains("PCIe port 'sw-downstream-0' is behind an IOMMU"),
        "unexpected startup failure: {err:#}"
    );
    Ok(())
}

#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn virtio_balloon_shared_pcie(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    run(
        config,
        driver,
        false,
        BalloonAttachment::Pcie("s0rc0rp0".into()),
    )
    .await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn virtio_balloon_private_pcie(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    run(
        config,
        driver,
        true,
        BalloonAttachment::Pcie("s0rc0rp0".into()),
    )
    .await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn virtio_balloon_shared_mmio(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    run(config, driver, false, BalloonAttachment::Mmio).await
}

async fn run(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    driver: DefaultDriver,
    private: bool,
    attachment: BalloonAttachment,
) -> anyhow::Result<()> {
    let test_oom = !private && matches!(&attachment, BalloonAttachment::Pcie(_));
    let (mut vm, agent) = config
        .with_memory(MemoryConfig {
            startup_bytes: 1024 * MB,
            private_memory: Some(private),
            ..Default::default()
        })
        .modify_backend(move |backend| {
            backend
                .without_save_restore()
                .with_pcie_root_topology(1, 1, 1)
                .with_custom_config(move |config| {
                    config.balloon = Some(BalloonConfig {
                        initial_size: 0,
                        deflate_on_oom: true,
                        free_page_reporting: true,
                        attachment,
                    });
                })
        })
        .run()
        .await?;
    let shell = agent.unix_shell();
    cmd!(shell, "ls /sys/bus/virtio/drivers/virtio_balloon")
        .run()
        .await
        .context("guest kernel requires virtio-balloon")?;
    let baseline = memory_counter(&cmd!(shell, "cat /proc/meminfo").read().await?, "MemTotal:")?;
    let memory_before = vm.backend().query_memory().await?;
    cmd!(shell, "mkdir -p /mnt/balloon").run().await?;
    cmd!(shell, "mount -t tmpfs -o size=768m tmpfs /mnt/balloon")
        .run()
        .await?;
    cmd!(
        shell,
        "dd if=/dev/urandom of=/mnt/balloon/sentinel bs=1M count=64"
    )
    .run()
    .await?;
    let expected = cmd!(shell, "sha256sum /mnt/balloon/sentinel")
        .read()
        .await?;
    let available = memory_counter(
        &cmd!(shell, "cat /proc/meminfo").read().await?,
        "MemAvailable:",
    )?;
    for target in [TARGET, 2 * TARGET, TARGET, 0] {
        converge(&mut vm, &driver, target).await?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut timer = PolledTimer::new(&driver);
        loop {
            let meminfo = cmd!(shell, "cat /proc/meminfo").read().await?;
            anyhow::ensure!(
                memory_counter(&meminfo, "MemTotal:")? == baseline,
                "balloon changed installed guest RAM"
            );
            let guest_balloon = memory_counter(&meminfo, "Balloon:")?;
            let guest_available = memory_counter(&meminfo, "MemAvailable:")?;
            if guest_balloon.abs_diff(target) < MB
                && guest_available.abs_diff(available - target) < 32 * MB
            {
                break;
            }
            anyhow::ensure!(
                Instant::now() < deadline,
                "guest accounting did not settle: target {target}, balloon {guest_balloon}, available {guest_available}, baseline available {available}"
            );
            timer.sleep(Duration::from_millis(100)).await;
        }
        anyhow::ensure!(
            cmd!(shell, "sha256sum /mnt/balloon/sentinel")
                .read()
                .await?
                == expected,
            "balloon changed live guest data"
        );
    }
    let pid = vm.backend().pid();
    let before = resident_bytes(pid)?;
    cmd!(
        shell,
        "dd if=/dev/urandom of=/mnt/balloon/reporting bs=1M count=128"
    )
    .run()
    .await?;
    let peak = resident_bytes(pid)?;
    anyhow::ensure!(
        peak >= before + 64 * MB,
        "guest allocation did not populate backing: before {before}, peak {peak}"
    );
    cmd!(shell, "rm /mnt/balloon/reporting").run().await?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut timer = PolledTimer::new(&driver);
    loop {
        let current = resident_bytes(pid)?;
        if current + 64 * MB <= peak {
            break;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "free-page reporting did not reclaim backing: peak {peak}, current {current}"
        );
        timer.sleep(Duration::from_millis(100)).await;
    }
    anyhow::ensure!(
        vm.backend().query_balloon(false).await?.actual == 0,
        "reporting changed balloon occupancy"
    );
    anyhow::ensure!(
        cmd!(shell, "sha256sum /mnt/balloon/sentinel")
            .read()
            .await?
            == expected,
        "reporting changed live guest data"
    );
    if test_oom {
        converge(&mut vm, &driver, 2 * TARGET).await?;
        let allocate = async {
            cmd!(shell, "dd if=/dev/zero of=/mnt/balloon/oom bs=1M count=640")
                .run()
                .await
        };
        let observe = async {
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut timer = PolledTimer::new(&driver);
            loop {
                let state = vm.backend().query_balloon(false).await?;
                anyhow::ensure!(state.target == 2 * TARGET, "OOM changed host target");
                if state.actual < state.target {
                    return Ok::<_, anyhow::Error>(());
                }
                anyhow::ensure!(Instant::now() < deadline, "guest did not deflate on OOM");
                timer.sleep(Duration::from_millis(100)).await;
            }
        };
        let (allocation, observed) = futures::join!(allocate, observe);
        allocation?;
        observed?;
        cmd!(shell, "rm /mnt/balloon/oom").run().await?;
        converge(&mut vm, &driver, 0).await?;
        anyhow::ensure!(
            cmd!(shell, "sha256sum /mnt/balloon/sentinel")
                .read()
                .await?
                == expected,
            "OOM deflation changed live guest data"
        );
    }
    for _ in 0..5 {
        vm.backend().pause().await?;
        let paused = vm.backend().query_balloon(false).await?;
        vm.backend().resume().await?;
        anyhow::ensure!(
            vm.backend().query_balloon(false).await?.actual == paused.actual,
            "pause/resume changed balloon occupancy"
        );
        timer.sleep(Duration::from_millis(10)).await;
    }
    let first = vm.backend().query_balloon(true).await?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut timer = PolledTimer::new(&driver);
    loop {
        let state = vm.backend().query_balloon(true).await?;
        if state.last_update > first.last_update
            && state
                .statistics
                .iter()
                .any(|stat| stat.tag == 4 && stat.value != 0)
        {
            break;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "guest did not refresh balloon statistics"
        );
        timer.sleep(Duration::from_millis(100)).await;
    }
    let memory_after = vm.backend().query_memory().await?;
    anyhow::ensure!(
        memory_before.len() == memory_after.len(),
        "balloon changed memory node count"
    );
    for (before, after) in memory_before.iter().zip(memory_after) {
        anyhow::ensure!(
            before.node == after.node
                && before.startup_bytes == after.startup_bytes
                && before.maximum_bytes == after.maximum_bytes
                && before.requested_bytes == after.requested_bytes
                && before.plugged_bytes == after.plugged_bytes,
            "balloon changed RAM topology or plug accounting"
        );
    }
    cmd!(shell, "umount /mnt/balloon").run().await?;
    converge(&mut vm, &driver, TARGET).await?;
    drop(shell);
    drop(agent);
    vm.backend().pause().await?;
    vm.backend().reset().await?;
    let reset = vm.backend().query_balloon(false).await?;
    anyhow::ensure!(
        (reset.target, reset.actual, reset.last_update) == (TARGET, 0, 0),
        "reset did not retain target and clear guest state"
    );
    vm.backend().resume().await?;
    let agent = vm.backend().wait_for_agent(false).await?;
    converge(&mut vm, &driver, TARGET).await?;
    converge(&mut vm, &driver, 0).await?;
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

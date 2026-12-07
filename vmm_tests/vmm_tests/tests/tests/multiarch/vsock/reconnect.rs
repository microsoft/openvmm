// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Real guest connect/data checks using the same bound source port after restore.

use super::super::vsock_workload::BoundRelay;
use super::echo;
use anyhow::Context;
use mesh::CancelContext;
use pal_async::DefaultDriver;
use pal_async::socket::PolledSocket;
use pal_async::timer::PolledTimer;
use petri::PetriVmBuilder;
use petri::openvmm::OpenVmmPetriBackend;
use petri::pipette::PipetteClient;
use std::time::Duration;
use unix_socket::UnixStream;
use vmm_test_macros::openvmm_test;

const CLIENT_LOG: &str = "/tmp/vsock-bound-client.log";
const RESUME_FILE: &str = "/tmp/vsock-bound-client-resume";
const SOURCE_PORT: u32 = 10000;
const HOST_PORT: u32 = 5000;
const BEFORE: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
const AFTER: &[u8; 32] = b"fedcba9876543210fedcba9876543210";

#[openvmm_test(linux_direct_x64)]
async fn vsock_save_restore_same_port_reconnect_pci(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    same_port_reconnect(config, &driver, false).await
}

#[openvmm_test(linux_direct_x64)]
async fn vsock_save_restore_same_port_reconnect_mmio(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    same_port_reconnect(config, &driver, true).await
}

async fn wait_for_client_log(
    agent: &PipetteClient,
    driver: &DefaultDriver,
    expected: &str,
) -> anyhow::Result<()> {
    let mut last_log = Vec::new();
    CancelContext::new()
        .with_timeout(Duration::from_secs(30))
        .until_cancelled(async {
            loop {
                last_log = agent.read_file(CLIENT_LOG).await?;
                if std::str::from_utf8(&last_log)?
                    .lines()
                    .any(|line| line == expected)
                {
                    return Ok::<_, anyhow::Error>(());
                }
                PolledTimer::new(driver)
                    .sleep(Duration::from_millis(50))
                    .await;
            }
        })
        .await
        .with_context(|| {
            format!(
                "bound guest client did not report {expected:?}:\n{}",
                String::from_utf8_lossy(&last_log)
            )
        })?
}

async fn accept_guest(
    listener: &mut BoundRelay,
    driver: &DefaultDriver,
) -> anyhow::Result<PolledSocket<UnixStream>> {
    let (stream, _) = CancelContext::new()
        .with_timeout(Duration::from_secs(30))
        .until_cancelled(listener.socket.accept())
        .await
        .context("bound guest connection did not reach the host")??;
    Ok(PolledSocket::new(driver, stream)?)
}

async fn same_port_reconnect(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    driver: &DefaultDriver,
    mmio: bool,
) -> anyhow::Result<()> {
    let client_log = config.log_source().log_file("vsock-bound-client")?;
    let (mut vm, mut agent) = config
        .with_virtio_vsock(true)
        .modify_backend(move |backend| {
            let backend = backend.without_save_restore();
            if mmio {
                backend.with_virtio_vsock_mmio()
            } else {
                backend.with_pcie_root_topology(1, 1, 1)
            }
        })
        .run()
        .await?;
    let result = async {
        let cid = agent.local_vsock_cid().context("guest did not report a vsock CID")?;
        let boot_id = agent.read_file("/proc/sys/kernel/random/boot_id").await?;
        let relay = vm.backend().vtl0_vsock_path()?.to_path_buf();
        let mut listener = BoundRelay::bind(driver, &relay, HOST_PORT)?;
        agent.write_file(CLIENT_LOG, &[][..]).await?;
        let command = format!(
            "/pipette vsock-reconnect {SOURCE_PORT} {HOST_PORT} {RESUME_FILE} </dev/null >{CLIENT_LOG} 2>&1 & echo $!"
        );
        let output = agent.command("sh").args(["-c", &command]).output().await?;
        anyhow::ensure!(output.status.success(), "starting bound guest client failed");
        let pid: u32 = std::str::from_utf8(&output.stdout)?.trim().parse()?;
        let mut stream = accept_guest(&mut listener, driver).await?;
        echo(&mut stream, BEFORE).await?;
        wait_for_client_log(
            &agent,
            driver,
            &format!("connected 1 {pid} {cid} {SOURCE_PORT}"),
        )
        .await?;

        vm.backend().pulse_save_restore().await?;
        agent = CancelContext::new()
            .with_timeout(Duration::from_secs(30))
            .until_cancelled(vm.backend().wait_for_agent(false))
            .await
            .context("Pipette did not reconnect after restore")??;
        anyhow::ensure!(agent.local_vsock_cid() == Some(cid), "guest CID changed");
        anyhow::ensure!(
            agent.read_file("/proc/sys/kernel/random/boot_id").await? == boot_id,
            "guest rebooted instead of restoring"
        );
        wait_for_client_log(&agent, driver, &format!("reset {pid}")).await?;
        drop(stream);
        agent.write_file(RESUME_FILE, &b"resume"[..]).await?;

        let mut stream = accept_guest(&mut listener, driver).await?;
        echo(&mut stream, AFTER).await?;
        wait_for_client_log(
            &agent,
            driver,
            &format!("connected 2 {pid} {cid} {SOURCE_PORT}"),
        )
        .await?;
        wait_for_client_log(&agent, driver, &format!("complete {pid}")).await?;
        tracing::info!(
            cid,
            source_port = SOURCE_PORT,
            host_port = HOST_PORT,
            pid,
            "same guest process reconnected from the same bound port without retries"
        );
        Ok::<_, anyhow::Error>(())
    }
    .await;

    let log = agent.read_file(CLIENT_LOG).await;
    if let Ok(log) = &log {
        client_log.write_entry(String::from_utf8_lossy(log));
    } else if let Err(error) = &log {
        tracing::error!(error = &**error, "could not collect bound client log");
    }
    let power_off = CancelContext::new()
        .with_timeout(Duration::from_secs(30))
        .until_cancelled(agent.power_off())
        .await
        .context("guest power-off request timed out")
        .and_then(|result| result);
    if let Err(error) = &power_off {
        tracing::error!(error = &**error, "guest power-off failed");
    }
    let teardown = CancelContext::new()
        .with_timeout(Duration::from_secs(30))
        .until_cancelled(vm.wait_for_clean_teardown())
        .await
        .context("VM teardown timed out")
        .and_then(|result| result);
    if let Err(error) = &teardown {
        tracing::error!(error = &**error, "VM teardown failed");
    }
    result?;
    log?;
    power_off?;
    teardown
}

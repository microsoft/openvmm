// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use anyhow::Context;
use futures::io::BufReader;
use futures::{AsyncBufReadExt, AsyncWriteExt};
use mesh::CancelContext;
use openvmm_defs::config::DeviceVtl;
use pal_async::DefaultDriver;
use pal_async::timer::PolledTimer;
use petri::MemoryConfig;
use petri::PetriVm;
use petri::PetriVmBuilder;
use petri::SIZE_1_GB;
use petri::openvmm::OpenVmmPetriBackend;
use petri::openvmm::PetriVmOpenVmm;
use petri::pipette::PipetteClient;
use petri::pipette::process::Stdio;
use std::time::Duration;
use vm_resource::IntoResource;
use vmm_test_macros::vmm_test_with;

const STARTUP: u64 = 4 * SIZE_1_GB;
const MAXIMUM: u64 = 6 * SIZE_1_GB;
const GROWTH: u64 = SIZE_1_GB / 2;
const CONVERGENCE_TIMEOUT: Duration = Duration::from_secs(120);

async fn require_hot_add_remove(
    vm: &PetriVm<OpenVmmPetriBackend>,
    driver: &DefaultDriver,
) -> anyhow::Result<()> {
    CancelContext::new()
        .with_timeout(Duration::from_secs(30))
        .until_cancelled(async {
            let mut timer = PolledTimer::new(driver);
            loop {
                let path = "dynamic-memory:00000000-0000-0000-0000-000000000000/capabilities";
                let capabilities = match vm.inspect_vmm(path).await? {
                    inspect::Node::Value(inspect::Value {
                        kind: inspect::ValueKind::Unsigned(capabilities),
                        ..
                    }) => capabilities,
                    node => anyhow::bail!("invalid dynamic memory capability inspection: {node}"),
                };
                if capabilities != 0 {
                    // HotAddMemory (bit 1) and HotRemoveMemory (bit 6), not
                    // balloon support or the negotiated protocol version.
                    anyhow::ensure!(
                        capabilities & 0x42 == 0x42,
                        "Windows must advertise hot-add and true hot-remove; \
                         capabilities={capabilities:#x}. Check guest S4/nested-root restrictions"
                    );
                    return anyhow::Ok(());
                }
                timer.sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .context("Windows did not report dynamic memory capabilities within 30 seconds")?
}

async fn guest_memory(agent: &PipetteClient) -> anyhow::Result<u64> {
    let output = agent
        .windows_shell()
        .cmd("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference = 'Stop'; \
             [uint64](Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize * 1024",
        ])
        .read()
        .await?;
    output
        .trim()
        .parse()
        .with_context(|| format!("invalid Windows physical memory size: {output:?}"))
}

async fn resize(
    vm: &mut PetriVmOpenVmm,
    agent: &PipetteClient,
    target: u64,
    expected_guest: u64,
    driver: &DefaultDriver,
) -> anyhow::Result<()> {
    CancelContext::new()
        .with_timeout(CONVERGENCE_TIMEOUT)
        .until_cancelled(async {
            vm.resize_ram(0, target).await?;
            let mut timer = PolledTimer::new(driver);
            loop {
                let states = vm.query_memory().await?;
                let state = states
                    .iter()
                    .find(|state| state.node == 0)
                    .context("missing dynamic memory state for node 0")?;
                anyhow::ensure!(
                    state.startup_bytes == STARTUP && state.maximum_bytes == MAXIMUM,
                    "unexpected dynamic memory bounds: {state:?}"
                );
                anyhow::ensure!(
                    state.requested_bytes == target,
                    "dynamic memory target was not retained: {state:?}"
                );
                let guest = vm.wait_for_halt_or(guest_memory(agent)).await?;
                tracing::info!(
                    target,
                    plugged = state.plugged_bytes,
                    guest,
                    expected_guest,
                    "waiting for Windows physical memory convergence"
                );
                // Compare against the boot-time visible size, excluding firmware
                // reservations. Permit a small amount of hot-add bookkeeping.
                if state.plugged_bytes == target
                    && guest.abs_diff(expected_guest) <= 16 * 1024 * 1024
                {
                    return anyhow::Ok(());
                }
                timer.sleep(Duration::from_secs(1)).await;
            }
        })
        .await
        .with_context(|| {
            format!("Windows dynamic memory did not converge to {target} bytes within 120 seconds")
        })?
}

fn configure_dynamic_memory(config: &mut openvmm_defs::config::Config) {
    config.numa.nodes[0].mem.as_mut().unwrap().max_mem_size = Some(MAXIMUM);
    config.vmbus_devices.push((
        DeviceVtl::Vtl0,
        vmbus_dynmem_resources::DynamicMemoryHandle {
            memory: openvmm_defs::config::VmRamControlHandle.into_resource(),
        }
        .into_resource(),
    ));
}

async fn sentinel_digest(output: &mut BufReader<mesh::pipe::ReadPipe>) -> anyhow::Result<String> {
    let mut digest = String::new();
    CancelContext::new()
        .with_timeout(Duration::from_secs(30))
        .until_cancelled(output.read_line(&mut digest))
        .await
        .context("Windows memory sentinel stopped responding")??;
    let digest = digest.trim();
    anyhow::ensure!(
        digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid Windows memory sentinel digest: {digest:?}"
    );
    Ok(digest.to_owned())
}

#[vmm_test_with(
    openvmm,
    configs(
        uefi_x64(vhd(windows_datacenter_core_2025_x64)),
        uefi_aarch64(vhd(windows_11_enterprise_aarch64))
    )
)]
async fn dmvsc_grow_shrink_regrow(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    resize_scenario(
        config.with_memory(MemoryConfig {
            startup_bytes: STARTUP,
            private_memory: Some(false),
            ..Default::default()
        }),
        driver,
    )
    .await
}

#[vmm_test_with(
    openvmm,
    configs(
        uefi_x64(vhd(windows_datacenter_core_2025_x64)),
        uefi_aarch64(vhd(windows_11_enterprise_aarch64))
    )
)]
async fn dmvsc_private_grow_shrink_regrow(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    resize_scenario(
        config.with_memory(MemoryConfig {
            startup_bytes: STARTUP,
            private_memory: Some(true),
            ..Default::default()
        }),
        driver,
    )
    .await
}

async fn resize_scenario(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    let (mut vm, agent) = config
        // Allow Windows first-boot servicing and cold lazy-fetch initialization.
        .with_watchdog_timeout(Some(Duration::from_secs(1200)))
        // Windows does not advertise true hot-remove when S4 is available.
        .with_hibernation_enabled(false)
        .modify_backend(|backend| {
            backend
                .without_save_restore()
                .with_custom_config(configure_dynamic_memory)
        })
        .run()
        .await?;
    require_hot_add_remove(&vm, &driver).await?;
    let baseline = guest_memory(&agent).await?;
    anyhow::ensure!(
        baseline > STARTUP - SIZE_1_GB && baseline <= STARTUP,
        "unexpected Windows boot memory size: {baseline}"
    );
    let error = vm
        .backend()
        .verify_save_restore()
        .await
        .expect_err("growing VM accepted a checkpoint");
    anyhow::ensure!(
        format!("{error:#}").contains("max > size"),
        "unexpected checkpoint rejection: {error:#}"
    );
    CancelContext::new()
        .with_timeout(Duration::from_secs(30))
        .until_cancelled(agent.ping())
        .await
        .context("rejected checkpoint left the VM paused")??;
    vm.backend().pause().await?;
    let saved = vm.backend().save_state().await;
    vm.backend().resume().await?;
    let error = saved.expect_err("growing VM accepted a save");
    anyhow::ensure!(
        format!("{error:#}").contains("max > size"),
        "unexpected save rejection: {error:#}"
    );
    for target in [STARTUP - 2 * 1024 * 1024, MAXIMUM + 2 * 1024 * 1024] {
        anyhow::ensure!(
            vm.backend().resize_ram(0, target).await.is_err(),
            "dynamic memory accepted out-of-bounds target {target}"
        );
    }

    // Keep randomized anonymous memory in one live process, rather than a
    // sentinel file whose contents could be satisfied from disk after corruption.
    let mut sentinel = agent.command("powershell.exe").args([
        "-NoProfile", "-NonInteractive", "-Command",
        r#"$ErrorActionPreference = 'Stop'
        $data = New-Object byte[] (64 * 1024 * 1024)
        $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $random.GetBytes($data)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        while ($true) {
            [Console]::Out.WriteLine([BitConverter]::ToString($sha.ComputeHash($data)).Replace('-', ''))
            [Console]::Out.Flush()
            $request = [Console]::ReadLine()
            if ($null -eq $request -or $request -eq 'exit') { break }
            if ($request -ne 'check') { throw 'Unexpected sentinel request' }
        }"#,
    ]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().await?;
    let mut output = BufReader::new(sentinel.stdout.take().context("missing sentinel stdout")?);
    let expected_digest = sentinel_digest(&mut output).await?;
    let input = sentinel.stdin.as_mut().context("missing sentinel stdin")?;
    for growth in [GROWTH, 0, GROWTH] {
        resize(
            vm.backend(),
            &agent,
            STARTUP + growth,
            baseline + growth,
            &driver,
        )
        .await?;
        input.write_all(b"check\n").await?;
        input.flush().await?;
        anyhow::ensure!(
            sentinel_digest(&mut output).await? == expected_digest,
            "live Windows memory changed after resizing to {} bytes",
            STARTUP + growth
        );
    }
    input.write_all(b"exit\n").await?;
    input.flush().await?;
    let status = CancelContext::new()
        .with_timeout(Duration::from_secs(30))
        .until_cancelled(sentinel.wait())
        .await
        .context("Windows memory sentinel did not exit")??;
    anyhow::ensure!(status.success(), "Windows memory sentinel failed: {status}");
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

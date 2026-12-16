// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use anyhow::Context;
use mesh::CancelContext;
use openvmm_defs::config::DeviceVtl;
use pal_async::DefaultDriver;
use pal_async::timer::PolledTimer;
use petri::MemoryConfig;
use petri::PetriHaltReason;
use petri::PetriVm;
use petri::PetriVmBuilder;
use petri::PetriVmRuntime;
use petri::SIZE_1_GB;
use petri::openvmm::OpenVmmPetriBackend;
use petri::openvmm::PetriVmOpenVmm;
use petri::pipette::PipetteClient;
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
    if let openvmm_defs::config::LoadMode::Uefi { smbios, .. } = &mut config.load_mode {
        smbios.system.uuid = guid::guid!("5e47f0df-e38c-47ac-9008-766b609b26b5");
    }
    config.numa.nodes[0].mem.as_mut().unwrap().max_mem_size = Some(MAXIMUM);
    config.vmbus_devices.push((
        DeviceVtl::Vtl0,
        vmbus_dynmem_resources::DynamicMemoryHandle {
            memory: openvmm_defs::config::VmRamControlHandle.into_resource(),
        }
        .into_resource(),
    ));
}

async fn start_sentinel(agent: &PipetteClient) -> anyhow::Result<()> {
    // WMI owns the process so disconnecting Pipette for a checkpoint does not
    // terminate its live anonymous allocation or control pipe.
    agent.windows_shell().cmd("powershell.exe").args([
        "-NoProfile", "-NonInteractive", "-Command",
        r#"$ErrorActionPreference = 'Stop'
        $script = @'
        $ErrorActionPreference = 'Stop'
        $data = New-Object byte[] (64 * 1024 * 1024)
        $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $random.GetBytes($data)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $request = ''
        while ($request -ne 'exit') {
            $pipe = [System.IO.Pipes.NamedPipeServerStream]::new(
                'openvmm-dmvsc-integrity', [System.IO.Pipes.PipeDirection]::InOut, 1)
            try {
                $pipe.WaitForConnection()
                $reader = [System.IO.StreamReader]::new($pipe)
                $writer = [System.IO.StreamWriter]::new($pipe)
                $request = $reader.ReadLine()
                if ($request -ne 'check' -and $request -ne 'exit') { throw 'Unexpected request' }
                $writer.WriteLine([BitConverter]::ToString($sha.ComputeHash($data)).Replace('-', ''))
                $writer.Flush()
            } finally { $pipe.Dispose() }
        }
'@
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
        $result = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
            CommandLine = 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' + $encoded
        }
        if ($result.ReturnValue -ne 0) { throw "Sentinel launch failed: $($result.ReturnValue)" }"#,
    ]).read().await?;
    Ok(())
}

async fn sentinel_digest(agent: &PipetteClient, request: &str) -> anyhow::Result<String> {
    assert!(matches!(request, "check" | "exit"));
    let command = format!(
        r#"$ErrorActionPreference = 'Stop'
        $pipe = [System.IO.Pipes.NamedPipeClientStream]::new(
            '.', 'openvmm-dmvsc-integrity', [System.IO.Pipes.PipeDirection]::InOut)
        try {{
            $pipe.Connect(30000)
            $writer = [System.IO.StreamWriter]::new($pipe)
            $reader = [System.IO.StreamReader]::new($pipe)
            $writer.WriteLine('{request}')
            $writer.Flush()
            $reader.ReadLine()
        }} finally {{ $pipe.Dispose() }}"#
    );
    let digest = CancelContext::new()
        .with_timeout(Duration::from_secs(30))
        .until_cancelled(
            agent
                .windows_shell()
                .cmd("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &command])
                .read(),
        )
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
    resize_checkpoint_scenario(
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
    resize_checkpoint_scenario(
        config.with_memory(MemoryConfig {
            startup_bytes: STARTUP,
            private_memory: Some(true),
            ..Default::default()
        }),
        driver,
    )
    .await
}

async fn resize_checkpoint_scenario(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    let (mut vm, mut agent) = config
        // Allow Windows first-boot servicing and cold lazy-fetch initialization.
        .with_watchdog_timeout(Some(Duration::from_secs(1200)))
        // Windows does not advertise true hot-remove when S4 is available.
        .with_hibernation_enabled(false)
        .modify_backend(|backend| backend.with_custom_config(configure_dynamic_memory))
        .run()
        .await?;
    require_hot_add_remove(&vm, &driver).await?;
    let baseline = guest_memory(&agent).await?;
    anyhow::ensure!(
        baseline > STARTUP - SIZE_1_GB && baseline <= STARTUP,
        "unexpected Windows boot memory size: {baseline}"
    );
    for target in [STARTUP - 2 * 1024 * 1024, MAXIMUM + 2 * 1024 * 1024] {
        anyhow::ensure!(
            vm.backend().resize_ram(0, target).await.is_err(),
            "dynamic memory accepted out-of-bounds target {target}"
        );
    }

    // Keep randomized anonymous memory in one live process, rather than a
    // sentinel file whose contents could be satisfied from disk after corruption.
    start_sentinel(&agent).await?;
    let expected_digest = sentinel_digest(&agent, "check").await?;
    for growth in [GROWTH, 0, GROWTH] {
        resize(
            vm.backend(),
            &agent,
            STARTUP + growth,
            baseline + growth,
            &driver,
        )
        .await?;
        let guest_before = guest_memory(&agent).await?;
        drop(agent);
        vm.backend().verify_save_restore().await?;
        agent = vm.backend().wait_for_agent(false).await?;
        let states = vm.backend().query_memory().await?;
        let state = states
            .iter()
            .find(|state| state.node == 0)
            .context("missing dynamic memory state after restore")?;
        anyhow::ensure!(
            state.requested_bytes == STARTUP + growth && state.plugged_bytes == STARTUP + growth,
            "dynamic memory target or count changed across save/restore: {state:?}"
        );
        anyhow::ensure!(
            guest_memory(&agent).await? == guest_before,
            "guest-visible dynamic memory changed across save/restore"
        );
        anyhow::ensure!(
            sentinel_digest(&agent, "check").await? == expected_digest,
            "live Windows memory changed after resizing to {} bytes",
            STARTUP + growth
        );
    }
    anyhow::ensure!(
        sentinel_digest(&agent, "exit").await? == expected_digest,
        "live Windows memory changed before sentinel exit"
    );
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

#[vmm_test_with(openvmm, configs(uefi_x64(vhd(windows_datacenter_core_2025_x64))))]
async fn dmvsc_cross_process_restore(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    let recipe = config
        .with_watchdog_timeout(Some(Duration::from_secs(1200)))
        .with_memory(MemoryConfig {
            startup_bytes: STARTUP,
            private_memory: Some(false),
            ..Default::default()
        })
        .with_hibernation_enabled(false)
        .prepare_openvmm_relaunch()?
        .with_custom_config(configure_dynamic_memory);
    let backing = tempfile::NamedTempFile::new()?.into_temp_path();
    let mut vm = recipe.launch(backing.to_path_buf()).await?;
    // This Windows fixture always reboots once during initial provisioning.
    anyhow::ensure!(
        vm.wait_for_halt(true).await?.reason == PetriHaltReason::Reset,
        "Windows provisioning did not request its expected reset"
    );
    let mut agent = vm.wait_for_agent(false).await?;
    let baseline = guest_memory(&agent).await?;
    start_sentinel(&agent).await?;
    let expected = sentinel_digest(&agent, "check").await?;
    for growth in [GROWTH, 0] {
        resize(
            &mut vm,
            &agent,
            STARTUP + growth,
            baseline + growth,
            &driver,
        )
        .await?;
        drop(agent);
        vm.pause().await?;
        let saved = vm.save_state().await?;
        vm.teardown().await?;
        vm = recipe.restore(backing.to_path_buf(), &saved).await?;
        agent = vm.wait_for_agent(false).await?;
        let states = vm.query_memory().await?;
        let state = states
            .iter()
            .find(|state| state.node == 0)
            .context("missing dynamic memory state in restored worker")?;
        anyhow::ensure!(
            state.requested_bytes == STARTUP + growth && state.plugged_bytes == STARTUP + growth,
            "restored worker lost dynamic memory state: {state:?}"
        );
        anyhow::ensure!(
            sentinel_digest(&agent, "check").await? == expected,
            "restored worker corrupted live anonymous memory"
        );
    }
    resize(
        &mut vm,
        &agent,
        STARTUP + GROWTH,
        baseline + GROWTH,
        &driver,
    )
    .await?;
    anyhow::ensure!(
        sentinel_digest(&agent, "exit").await? == expected,
        "regrowth after cold restore corrupted live anonymous memory"
    );
    agent.power_off().await?;
    drop(agent);
    anyhow::ensure!(
        vm.wait_for_halt(true).await?.reason == PetriHaltReason::PowerOff,
        "Windows did not power off cleanly"
    );
    vm.teardown().await?;
    Ok(())
}

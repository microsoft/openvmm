// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Save/restore integration tests that exercise OpenVMM's snapshot machinery.

use crate::multiarch::cmd;
use anyhow::Context;
use openvmm_defs::worker::RestoreKind;
use pal_async::DefaultDriver;
use pal_async::timer::PolledTimer;
use petri::PetriHaltReason;
use petri::PetriVmBuilder;
use petri::PetriVmRuntime;
use petri::openvmm::OpenVmmPetriBackend;
use std::time::Duration;
use vmm_test_macros::vmm_test_with;

/// Verify that a boot snapshot restores in a new worker process.
// TODO: Fix the MSHV VP pause hang and remove the conditional unstable marker.
#[vmm_test_with(
    openvmm,
    unstable(on = mshv, reason = "MSHV VP pause can hang"),
    configs(linux_direct_x64, uefi_x64(vhd(alpine_3_23_x64)))
)]
async fn cross_process_restore(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    let config = config.prepare_openvmm_relaunch()?;

    // Shared backing file carries guest RAM across the process boundary.
    let backing =
        tempfile::NamedTempFile::new().context("failed to create guest memory backing file")?;
    let backing_path = backing.into_temp_path();

    // Worker #1: cold boot, reach steady state, save.
    tracing::info!("cross-process restore: booting worker #1");
    let mut vm1 = config.launch(backing_path.to_path_buf()).await?;

    let client = vm1.wait_for_agent(false).await?;
    client.ping().await?;
    drop(client);
    vm1.pause().await?;
    let saved_state = vm1.save_state().await?;
    vm1.teardown().await?;

    // Worker #2: fresh worker restoring the snapshot (the regression gate).
    tracing::info!("cross-process restore: launching worker #2 from saved state");
    let mut vm2 = config
        .restore(
            backing_path.to_path_buf(),
            &saved_state,
            RestoreKind::SameVm,
        )
        .await
        .context("restoring snapshot onto a fresh worker failed")?;

    let client = vm2.wait_for_agent(false).await?;
    client.ping().await?;

    // A guest reboot runs the configured boot loader again, which requires the
    // restore to have kept the original load mode.
    client.reboot().await?;
    drop(client);
    let halt_reason = vm2.wait_for_halt(true).await?;
    anyhow::ensure!(
        halt_reason.reason == PetriHaltReason::Reset,
        "expected reset after guest reboot, got {halt_reason:?}"
    );
    let client = vm2.wait_for_agent(false).await?;
    client.ping().await?;
    drop(client);

    // Save the restored worker and restore that state on another fresh worker.
    vm2.pause().await?;
    let saved_state = vm2.save_state().await?;
    vm2.teardown().await?;

    tracing::info!("cross-process restore: launching worker #3 from saved state");
    let mut vm3 = config
        .restore(
            backing_path.to_path_buf(),
            &saved_state,
            RestoreKind::SameVm,
        )
        .await
        .context("restoring a snapshot produced by a restored worker failed")?;

    let client = vm3.wait_for_agent(false).await?;
    client.ping().await?;
    drop(client);

    vm3.teardown().await?;
    Ok(())
}

/// Verify that the guest reseeds its random number generator when it is
/// restored as a clone (it gets a new VM generation ID), but not when it is
/// restored as the VM that was saved.
#[vmm_test_with(
    openvmm,
    unstable(on = mshv, reason = "MSHV VP pause can hang"),
    configs(uefi_x64(vhd(alpine_3_23_x64)))
)]
async fn generation_id_restore(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    const RESEED_MESSAGE: &str = "crng reseeded due to virtual machine fork";

    async fn reseed_count(sh: &pipette_client::shell::UnixShell<'_>) -> anyhow::Result<usize> {
        Ok(cmd!(sh, "dmesg")
            .read()
            .await?
            .matches(RESEED_MESSAGE)
            .count())
    }

    let config = config.prepare_openvmm_relaunch()?;
    let backing =
        tempfile::NamedTempFile::new().context("failed to create guest memory backing file")?;
    let backing_path = backing.into_temp_path();

    let mut vm = config.launch(backing_path.to_path_buf()).await?;
    let mut agent = vm.wait_for_agent(false).await?;
    let sh = agent.unix_shell();
    let bound = cmd!(sh, "ls /sys/bus/platform/drivers/vmgenid")
        .read()
        .await
        .context("the guest kernel has no vmgenid driver")?;
    anyhow::ensure!(
        bound.contains(':'),
        "the vmgenid driver is not bound to a device: {bound:?}"
    );

    for kind in [RestoreKind::SameVm, RestoreKind::Clone] {
        let before = reseed_count(&agent.unix_shell()).await?;
        let expected = before + usize::from(kind == RestoreKind::Clone);
        drop(agent);
        vm.pause().await?;
        let saved_state = vm.save_state().await?;
        vm.teardown().await?;
        vm = config
            .restore(backing_path.to_path_buf(), &saved_state, kind)
            .await?;

        agent = vm.wait_for_agent(false).await?;
        let sh = agent.unix_shell();
        // The guest handles the notification asynchronously.
        let mut timer = PolledTimer::new(&driver);
        let mut count = reseed_count(&sh).await?;
        for _ in 0..20 {
            if count >= expected {
                break;
            }
            timer.sleep(Duration::from_millis(500)).await;
            count = reseed_count(&sh).await?;
        }
        anyhow::ensure!(
            count == expected,
            "after a {kind:?} restore, the guest reseeded {} times, expected {}",
            count.saturating_sub(before),
            expected - before
        );
    }

    drop(agent);
    vm.teardown().await?;
    Ok(())
}

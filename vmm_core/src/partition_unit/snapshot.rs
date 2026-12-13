// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Partition unit support for snapshots: validating the instantiated VP prefix,
//! stopping VPs at a deferred I/O boundary for capture, the capture's check for
//! a VP's pending INIT or SIPI, and the NVX time ABI's LAPIC timer checks,
//! their count-down to a capture anchor, and their restore.

use super::Error;
use super::PartitionRequest;
use super::PartitionUnit;
use super::PartitionUnitParams;
use super::PartitionUnitRunner;
use super::StopGuard;
use mesh::rpc::FailableRpc;
use mesh::rpc::RpcSend;

/// Snapshot requests handled by the partition unit runner.
pub(super) enum SnapshotRequest {
    StopVpsAtIoBoundary(FailableRpc<(mesh::OneshotSender<()>, mesh::OneshotReceiver<()>), ()>),
    #[cfg(guest_arch = "x86_64")]
    CheckInitSipi(FailableRpc<(), ()>),
    #[cfg(guest_arch = "x86_64")]
    CheckTimers(FailableRpc<(), ()>),
    #[cfg(guest_arch = "x86_64")]
    AdvanceLapic(FailableRpc<virt::x86::vp::LapicRestoreClock, ()>),
    #[cfg(guest_arch = "x86_64")]
    RestoreAnchoredLapics(
        FailableRpc<
            (
                virt::x86::vp::LapicRestoreClock,
                Vec<(virt::VpIndex, virt::x86::vp::Apic)>,
            ),
            (),
        >,
    ),
    #[cfg(guest_arch = "x86_64")]
    PrepareTimeAbiRestore(mesh::rpc::Rpc<TimeAbiRestore, ()>),
}

/// How a time ABI restore restores the VPs' saved state.
#[cfg(guest_arch = "x86_64")]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TimeAbiRestore {
    /// The raw-TSC mode: the restore drops each VP's saved TSC, which the
    /// synchronized TSC set supersedes, and takes its LAPIC timer out, dated
    /// by that TSC.
    RawTsc,
    /// The reference-time mode on a backend whose time runs (KVM): the
    /// restore drops each VP's saved TSC, which the restart of reference time
    /// supersedes, and takes its LAPIC timer out undated, since the snapshot
    /// holds it as of the capture anchor.
    ReferenceTime,
}

/// The LAPIC timers that a time ABI restore took out of the VPs' saved state.
#[cfg(guest_arch = "x86_64")]
pub(super) type RestoredTimers = Vec<(virt::VpIndex, virt::x86::vp::SavedOneShotTimer)>;

/// Returns `data`, a VP's saved state, prepared for a time ABI restore of
/// `mode`: without its saved TSC, and with its LAPIC timer taken out, which
/// this returns.
#[cfg(guest_arch = "x86_64")]
pub(super) fn for_time_abi_restore(
    data: vmcore::save_restore::SavedStateBlob,
    mode: TimeAbiRestore,
) -> Result<
    (
        vmcore::save_restore::SavedStateBlob,
        Option<virt::x86::vp::SavedOneShotTimer>,
    ),
    vmcore::save_restore::RestoreError,
> {
    let mut state: virt::vp::VpSavedState = data.parse()?;
    let timer = match mode {
        TimeAbiRestore::RawTsc => state.take_one_shot_timer(),
        TimeAbiRestore::ReferenceTime => state.take_anchored_timer(),
    };
    state.clear_tsc();
    Ok((vmcore::save_restore::SavedStateBlob::new(state), timer))
}

/// Counts the LAPIC timer of every VP's saved state in `vps` down to the
/// capture anchor of `clock`, and returns each VP's APIC state as of the
/// anchor.
#[cfg(guest_arch = "x86_64")]
pub(super) fn count_down_saved_timers(
    vps: &mut [(virt::VpIndex, &mut vmcore::save_restore::SavedStateBlob)],
    clock: &virt::x86::vp::LapicAnchorClock,
) -> anyhow::Result<Vec<(virt::VpIndex, virt::x86::vp::Apic)>> {
    use anyhow::Context as _;
    let mut anchored = Vec::with_capacity(vps.len());
    for (vp_index, data) in vps {
        let mut state: virt::vp::VpSavedState = data
            .parse()
            .with_context(|| format!("failed to decode vp{}'s saved state", vp_index.index()))?;
        if let Some(apic) = state.count_down_to_anchor(clock)? {
            anchored.push((*vp_index, apic));
        }
        **data = vmcore::save_restore::SavedStateBlob::new(state);
    }
    Ok(anchored)
}

/// Returns the number of VPs to instantiate, validated against the topology's
/// VP count.
pub(super) fn active_vp_count(params: &PartitionUnitParams<'_>) -> Result<u32, Error> {
    let vp_capacity = params.processor_topology.vp_count();
    let active_vp_count = params.active_vp_count.unwrap_or(vp_capacity);
    if !(1..=vp_capacity).contains(&active_vp_count) {
        return Err(Error::InvalidActiveVpCount {
            active: active_vp_count,
            capacity: vp_capacity,
        });
    }
    Ok(active_vp_count)
}

impl PartitionUnit {
    /// Stops VPs after queuing stop events but before completing deferred I/O.
    ///
    /// Failure is terminal: the caller must tear down the partition instead of
    /// attempting to resume it. An I/O-completion error retains the stop reference.
    pub async fn temporarily_stop_vps_at_io_boundary(
        &mut self,
        release_io: mesh::OneshotSender<()>,
        io_completed: mesh::OneshotReceiver<()>,
    ) -> anyhow::Result<StopGuard> {
        self.req_send
            .call_failable(
                |rpc| PartitionRequest::Snapshot(SnapshotRequest::StopVpsAtIoBoundary(rpc)),
                (release_io, io_completed),
            )
            .await?;
        Ok(StopGuard(self.req_send.clone()))
    }

    /// Checks that no stopped vCPU has an INIT or a SIPI that it has not
    /// accepted yet, which a save would accept between reading the vCPU's
    /// registers and the rest of its state, or lose. A capture fails when one
    /// does, and the guest can request the snapshot again.
    #[cfg(guest_arch = "x86_64")]
    pub async fn check_no_pending_init_sipi(&mut self) -> anyhow::Result<()> {
        self.req_send
            .call_failable(
                |rpc| PartitionRequest::Snapshot(SnapshotRequest::CheckInitSipi(rpc)),
                (),
            )
            .await?;
        Ok(())
    }

    /// Checks the LAPIC timer of every stopped vCPU for the NVX time ABI
    /// (`E_LAPIC_PERIODIC`, `E_LAPIC_TSC_DEADLINE`).
    #[cfg(guest_arch = "x86_64")]
    pub async fn check_one_shot_timers(&mut self) -> anyhow::Result<()> {
        self.req_send
            .call_failable(
                |rpc| PartitionRequest::Snapshot(SnapshotRequest::CheckTimers(rpc)),
                (),
            )
            .await?;
        Ok(())
    }

    /// Advances the one-shot LAPIC timer of every stopped vCPU over the
    /// restore's `clock` and sets every vCPU's LAPIC state again, for the NVX
    /// time ABI. A timer that the restore took out of a vCPU's saved state is
    /// set again from that state.
    #[cfg(guest_arch = "x86_64")]
    pub async fn advance_lapic_timers(
        &mut self,
        clock: virt::x86::vp::LapicRestoreClock,
    ) -> anyhow::Result<()> {
        self.req_send
            .call_failable(
                |rpc| PartitionRequest::Snapshot(SnapshotRequest::AdvanceLapic(rpc)),
                clock,
            )
            .await?;
        Ok(())
    }

    /// Sets the LAPIC state of every stopped vCPU to its state as of the
    /// capture anchor, `states`, with its one-shot timer counted down by the
    /// time since reference time restarted, by `clock`, for a capture in the
    /// NVX time ABI's reference-time mode that rolls back from after its
    /// anchor on a backend whose time runs (KVM).
    #[cfg(guest_arch = "x86_64")]
    pub async fn restore_anchored_lapics(
        &mut self,
        clock: virt::x86::vp::LapicRestoreClock,
        states: Vec<(virt::VpIndex, virt::x86::vp::Apic)>,
    ) -> anyhow::Result<()> {
        self.req_send
            .call_failable(
                |rpc| PartitionRequest::Snapshot(SnapshotRequest::RestoreAnchoredLapics(rpc)),
                (clock, states),
            )
            .await?;
        Ok(())
    }

    /// Prepares every later restore for the NVX time ABI, as `mode` says:
    /// drops the VPs' saved TSC values, which the synchronized TSC set or the
    /// restart of reference time supersedes, so no backend applies a per-VP
    /// TSC write before it, and takes each VP's LAPIC timer out of its
    /// restored APIC state, so no backend runs the timer before
    /// [`Self::advance_lapic_timers`] sets it again.
    #[cfg(guest_arch = "x86_64")]
    pub async fn prepare_time_abi_restore(&mut self, mode: TimeAbiRestore) {
        self.req_send
            .call(
                |rpc| PartitionRequest::Snapshot(SnapshotRequest::PrepareTimeAbiRestore(rpc)),
                mode,
            )
            .await
            .unwrap();
    }

    /// Counts the LAPIC timer of every VP in `state`, the partition unit's
    /// saved state, down to the capture anchor of `clock`, for a capture in
    /// the NVX time ABI's reference-time mode whose time ran through the save
    /// (KVM), so that the snapshot holds every timer as of the anchor. Returns
    /// each VP's APIC state as of the anchor, which a rollback restores.
    #[cfg(guest_arch = "x86_64")]
    pub fn count_down_saved_timers(
        state: &mut vmcore::save_restore::SavedStateBlob,
        clock: &virt::x86::vp::LapicAnchorClock,
    ) -> anyhow::Result<Vec<(virt::VpIndex, virt::x86::vp::Apic)>> {
        super::save_restore::count_down_saved_timers(state, clock)
    }
}

impl PartitionUnitRunner {
    /// Handles a snapshot request from [`PartitionUnit`].
    pub(super) async fn handle_snapshot(&mut self, request: SnapshotRequest) {
        match request {
            SnapshotRequest::StopVpsAtIoBoundary(rpc) => {
                rpc.handle_failable(async |(release_io, io_completed)| {
                    // Keep the stop reference on failure too: a failed
                    // boundary must not be restarted before teardown.
                    self.vp_stop_count += 1;
                    self.vp_set
                        .stop_at_io_boundary(release_io, io_completed)
                        .await
                })
                .await
            }
            #[cfg(guest_arch = "x86_64")]
            SnapshotRequest::CheckInitSipi(rpc) => {
                rpc.handle_failable(async |()| self.vp_set.check_no_pending_init_sipi().await)
                    .await
            }
            #[cfg(guest_arch = "x86_64")]
            SnapshotRequest::CheckTimers(rpc) => {
                rpc.handle_failable(async |()| self.vp_set.check_one_shot_timers().await)
                    .await
            }
            #[cfg(guest_arch = "x86_64")]
            SnapshotRequest::AdvanceLapic(rpc) => {
                rpc.handle_failable(async |clock| {
                    let timers = std::mem::take(&mut self.restored_timers);
                    self.vp_set.advance_lapic_timers(clock, timers).await
                })
                .await
            }
            #[cfg(guest_arch = "x86_64")]
            SnapshotRequest::RestoreAnchoredLapics(rpc) => {
                rpc.handle_failable(async |(clock, states)| {
                    self.vp_set.restore_anchored_lapics(clock, states).await
                })
                .await
            }
            #[cfg(guest_arch = "x86_64")]
            SnapshotRequest::PrepareTimeAbiRestore(rpc) => rpc.handle_sync(|mode| {
                self.time_abi_restore = Some(mode);
            }),
        }
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The NVX time ABI in the VM worker, which every microVM uses: the partition
//! configuration, the backend preflight and rate policy, the `time-abi` state
//! unit, the guest TSC's offset from the host TSC, which the VM measures at
//! every start, the source of the host fields of time samples, the capture
//! records, and the restore clock. These belong to the raw-TSC mode; a microVM
//! in the experimental reference-time mode only runs the mode's preflight
//! ([`reference_time_preflight`]), publishes no time samples, and can neither
//! capture nor restore a snapshot.

#![cfg(guest_arch = "x86_64")]

use super::LoadedVm;
use super::cpu_profile::record_entries;
use crate::partition::HvlitePartition;
use anyhow::Context as _;
use chipset_resources::microvm_time::HostTimeFields;
use chipset_resources::microvm_time::ResolvedTimeSampleSource;
use chipset_resources::microvm_time::RestoreTimeRecord;
use chipset_resources::microvm_time::TimeSampleSource;
use chipset_resources::microvm_time::TimeSampleSourceKind;
use cpu_profile::EffectiveCpuid;
use cpu_profile::PartitionProfile;
use futures_concurrency::future::Join;
use inspect::Inspect;
use inspect::InspectMut;
use openvmm_defs::time_abi::RestoreTimeInput;
use openvmm_defs::time_abi::SnapshotCpuProfile;
use openvmm_defs::time_abi::SnapshotTimeContract;
use openvmm_defs::time_abi::TimeCapture;
use openvmm_defs::time_abi::encode_effective_cpuid;
use openvmm_defs::worker::SavedState;
use parking_lot::Mutex;
use state_unit::SpawnedUnit;
use state_unit::StateUnit;
use state_unit::StateUnits;
use std::sync::Arc;
use std::time::Duration;
use virt::time_abi::DeclaredRates;
use virt::time_abi::DowntimeSource;
use virt::time_abi::IdentityMsrRoute;
use virt::time_abi::RateCheck;
use virt::time_abi::TIME_ABI_VERSION;
use virt::time_abi::TimeAbiBackend;
use virt::time_abi::TimeAbiCode;
use virt::time_abi::TimeAbiConfig;
use virt::time_abi::TimeAbiError;
use virt::time_abi::TimeAbiMsrs;
use virt::time_abi::TimeAbiTestHooks;
use virt::time_abi::TscSetReport;
use virt::time_abi::TscSyncMethod;
use virt::time_abi::host::HostClockStatus;
use virt::time_abi::phase_us;
use virt::time_abi::publish::HostClockPublisher;
use virt::time_abi::publish::NativeRateBasis;
use virt::time_abi::publish::PublishedSample;
use virt::time_abi::publish::SampleRates;
use virt::time_abi::reftime::ReferenceTimeBackend;
use virt::time_abi::tsc::GuestTscOffset;
use vm_resource::PlatformResource;
use vm_resource::ResolveResource;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SavedStateBlob;

/// The name of the time ABI state unit.
pub(super) const TIME_ABI_UNIT: &str = "time-abi";

/// The time ABI state of a loaded VM.
pub(super) struct TimeAbiState {
    /// The `time-abi` state unit.
    pub _unit: SpawnedUnit<TimeAbiUnit>,
    /// The identity MSR handler, holding the declared rates.
    pub msrs: Arc<TimeAbiMsrs>,
    /// The CPU profile.
    pub profile: PartitionProfile,
    /// The effective CPUID of the partition.
    pub effective_cpuid: Arc<EffectiveCpuid>,
    /// The preflight report.
    pub report: TimeAbiReport,
    /// The time sample source, which uses the measured offset.
    pub clock: Arc<TimeAbiClock>,
    /// Measures the guest TSC's offset from the host TSC.
    pub guest_tsc_offset: MeasureOffset,
    /// The generation counter of this VM process.
    pub generation: u32,
    /// The active test hooks.
    pub hooks: TimeAbiTestHooks,
}

impl TimeAbiState {
    /// Measures the guest TSC's offset from the host TSC for the time samples.
    ///
    /// The VM measures it at every start, before it starts the state units:
    /// after the TSC writes of a cold boot, a restore, or a reset, and before
    /// any VP runs, so that a failed measurement fails the start.
    pub(super) fn measure_offset(&self) -> Result<(), TimeAbiError> {
        record_offset(&self.clock, &self.guest_tsc_offset)
    }
}

/// Measures the guest TSC's offset with `measure` and records it in `clock`.
fn record_offset(clock: &TimeAbiClock, measure: &MeasureOffset) -> Result<(), TimeAbiError> {
    clock.set_offset(measure()?);
    Ok(())
}

/// The time ABI of a new partition, set up before the partition is created.
pub(super) struct PartitionTimeAbi {
    /// The time ABI's mode.
    pub mode: PartitionTimeMode,
    /// The CPU profile.
    pub profile: PartitionProfile,
    /// The effective CPUID of the partition.
    pub effective_cpuid: Arc<EffectiveCpuid>,
}

/// The mode of the time ABI of a new partition.
pub(super) enum PartitionTimeMode {
    /// The raw-TSC mode, with its identity MSR handler.
    RawTsc(Arc<TimeAbiMsrs>),
    /// The reference-time mode, an experimental opt-in
    /// ([`TimeAbiParameters::reference_time`](openvmm_defs::time_abi::TimeAbiParameters::reference_time)).
    ReferenceTime,
}

/// Returns the identity MSR handler and the time ABI configuration of a new
/// partition in the raw-TSC mode.
pub(super) fn partition_config() -> (Arc<TimeAbiMsrs>, TimeAbiConfig) {
    let msrs = Arc::new(TimeAbiMsrs::new());
    let config = TimeAbiConfig::RawTsc { msrs: msrs.clone() };
    (msrs, config)
}

/// Returns the mode, the time ABI configuration, and the hypervisor CPUID
/// leaves of a new partition of `vp_count` VPs, in the reference-time mode if
/// `reference_time`, and otherwise in the raw-TSC mode.
pub(super) fn partition_mode(
    reference_time: bool,
    vp_count: u32,
) -> (PartitionTimeMode, TimeAbiConfig, Vec<virt::CpuidLeaf>) {
    if reference_time {
        (
            PartitionTimeMode::ReferenceTime,
            TimeAbiConfig::ReferenceTime,
            virt::time_abi::reftime::hypervisor_cpuid_leaves(vp_count),
        )
    } else {
        let (msrs, config) = partition_config();
        (
            PartitionTimeMode::RawTsc(msrs),
            config,
            virt::time_abi::identity::hypervisor_cpuid_leaves(vp_count),
        )
    }
}

/// Checks a new partition in the reference-time mode, whose reference-time
/// primitives are `backend`, before any VP runs: the mode cannot restore a
/// snapshot yet, so a restore (`restoring`) fails with
/// `E_REFTIME_UNSUPPORTED`, as does a backend without the mode; then the
/// backend's preflight runs.
pub(super) fn reference_time_preflight(
    backend: Option<&dyn ReferenceTimeBackend>,
    hypervisor: &str,
    restoring: bool,
) -> Result<(), TimeAbiError> {
    if restoring {
        return Err(TimeAbiError::new(
            TimeAbiCode::ReftimeUnsupported,
            "the reference-time mode cannot restore a snapshot yet",
        ));
    }
    let backend = backend.ok_or_else(|| {
        TimeAbiError::new(
            TimeAbiCode::ReftimeUnsupported,
            format!("the {hypervisor} backend does not implement the reference-time mode"),
        )
    })?;
    backend.preflight()?;
    tracing::info!(hypervisor, "time ABI reference-time preflight passed");
    Ok(())
}

/// Returns the failure of a snapshot capture in the reference-time mode,
/// which cannot capture one yet (`E_REFTIME_UNSUPPORTED`).
pub(super) fn reference_time_capture_unsupported() -> TimeAbiError {
    TimeAbiError::new(
        TimeAbiCode::ReftimeUnsupported,
        "the reference-time mode cannot capture a snapshot yet",
    )
}

/// Returns the partition's time ABI backend (`E_TSC_SYNC_UNSUPPORTED` if the
/// backend does not implement the time ABI).
fn backend<'a>(
    partition: &'a dyn HvlitePartition,
    hypervisor: &str,
) -> Result<&'a dyn TimeAbiBackend, TimeAbiError> {
    partition.time_abi().ok_or_else(|| {
        TimeAbiError::new(
            TimeAbiCode::TscSyncUnsupported,
            format!("the {hypervisor} backend does not implement the time ABI"),
        )
    })
}

/// Measures the guest TSC's offset from the host TSC, with every VP
/// stopped.
pub(super) fn guest_tsc_offset(
    partition: &dyn HvlitePartition,
    hypervisor: &str,
) -> Result<GuestTscOffset, TimeAbiError> {
    backend(partition, hypervisor)?.guest_tsc_offset()
}

/// What the time ABI preflight established for a VM process, exposed through
/// inspect at `time-abi` together with the declared rates.
#[derive(Debug, Clone, Inspect)]
pub(super) struct TimeAbiReport {
    /// The backend.
    pub hypervisor: String,
    /// The CPU profile.
    pub cpu_profile: String,
    /// The identity MSR route.
    #[inspect(debug)]
    pub msr_route: IdentityMsrRoute,
    /// The synchronized TSC set method.
    #[inspect(debug)]
    pub sync: TscSyncMethod,
    /// What the backend reports as the native TSC rate.
    #[inspect(debug)]
    pub native_rate: NativeRateBasis,
    /// The backend's native TSC rate `F_d`, after the rate test hook.
    pub native_tsc_hz: u64,
    /// On restore, the accepted rate check against the snapshot's rate.
    #[inspect(debug)]
    pub rate_check: Option<RateCheck>,
}

/// Runs the backend preflight and the rate policy, and declares the rates
/// to the guest, for a restore when `saved` holds the snapshot's rates, or
/// for a cold boot when it is `None`.
pub(super) fn declare_rates(
    partition: &dyn HvlitePartition,
    msrs: &TimeAbiMsrs,
    hypervisor: &str,
    cpu_profile: String,
    saved: Option<DeclaredRates>,
    hooks: &TimeAbiTestHooks,
) -> anyhow::Result<TimeAbiReport> {
    let backend = backend(partition, hypervisor)?;
    let preflight = backend.preflight()?;
    let rates = virt::time_abi::negotiate_rates(backend, hypervisor, saved, hooks)?;
    msrs.declare(rates.declared)?;
    tracing::info!(
        hypervisor,
        cpu_profile,
        msr_route = ?preflight.msr_route,
        sync = ?preflight.sync,
        native_tsc_hz = rates.native_tsc_hz,
        tsc_hz = rates.declared.tsc_hz,
        apic_hz = rates.declared.apic_hz,
        deviation_ppb = ?rates.check.map(|check| check.deviation_ppb),
        "time ABI rates declared"
    );
    Ok(TimeAbiReport {
        hypervisor: hypervisor.to_owned(),
        cpu_profile,
        msr_route: preflight.msr_route,
        sync: preflight.sync,
        native_rate: preflight.native_rate,
        native_tsc_hz: rates.native_tsc_hz,
        rate_check: rates.check,
    })
}

/// Takes the time ABI records of a capture: the capture anchor and host
/// identities, then the declared rates, the CPU profile record, and the
/// generation counter. The caller has stopped every VP and checked the LAPIC
/// timers first.
pub(super) fn capture_records(
    partition: &dyn HvlitePartition,
    state: &TimeAbiState,
) -> anyhow::Result<TimeCapture> {
    let backend = backend(partition, &state.report.hypervisor)?;
    let rates = state
        .msrs
        .declared()
        .context("the time ABI rates are not declared")?;
    let anchor = backend.capture_anchor()?;
    let identity = virt::time_abi::host::host_identity()?;
    let record = state.profile.record();
    tracing::info!(
        tsc = anchor.tsc,
        utc_ns = anchor.sample.utc_ns,
        pairing_ns = anchor.pairing_ns,
        generation = state.generation,
        "time ABI capture anchor"
    );
    Ok(TimeCapture {
        time: SnapshotTimeContract {
            time_abi_version: TIME_ABI_VERSION,
            tsc_frequency_hz: rates.tsc_hz,
            tsc_tolerance_ppm: virt::time_abi::rate::TSC_TOLERANCE_PPM,
            apic_frequency_hz: rates.apic_hz,
            capture_tsc: anchor.tsc,
            capture_utc_ns: anchor.sample.utc_ns,
            capture_monotonic_ns: anchor.sample.monotonic_ns,
            host_clock: identity.clock.as_str().to_owned(),
            host_id: identity.host_id.to_vec(),
            host_boot_id: identity.boot_id.to_vec(),
            capture_generation: state.generation,
            // Recorded once the saved state holds the VM-time cut.
            vm_time_cut_to_anchor_ns: 0,
            reference_time: None,
        },
        cpu_profile: SnapshotCpuProfile {
            id: record.id.to_owned(),
            sha256: record.digest.to_vec(),
            profile: record.encoding.to_vec(),
            effective_cpuid: encode_effective_cpuid(record_entries(&state.effective_cpuid)),
            capture_cpu_signature: virt::cpu_profile::surface::host_cpu_signature().unwrap_or(0),
        },
    })
}

/// Reads host monotonic time on the clock that the capture anchor samples,
/// for the VM time keeper to record when VM time stops.
pub(super) fn host_monotonic_ns() -> Option<u64> {
    virt::time_abi::host::sample_host_time()
        .ok()
        .map(|sample| sample.monotonic_ns)
}

fn vm_time_cut_to_anchor_ns(
    capture_monotonic_ns: u64,
    stop_monotonic_ns: u64,
) -> anyhow::Result<u64> {
    capture_monotonic_ns
        .checked_sub(stop_monotonic_ns)
        .context("time ABI capture anchor precedes the saved VM-time cut")
}

fn read_vm_time_cut(
    contract: &SnapshotTimeContract,
    saved_state: &SavedState,
) -> anyhow::Result<u64> {
    let unit = saved_state
        .units
        .iter()
        .find(|unit| unit.name == super::VMTIME_UNIT_NAME)
        .context("snapshot saved state is missing vmtime")?;
    let vmtime: vmcore::vmtime::SavedState = unit
        .state
        .parse()
        .context("failed to decode vmtime saved state")?;
    let stop_monotonic_ns = vmtime
        .stop_host_time()
        .context("snapshot vmtime state is missing its stop host-clock sample")?;
    let cut_to_anchor_ns =
        vm_time_cut_to_anchor_ns(contract.capture_monotonic_ns, stop_monotonic_ns)?;
    let mut candidate = contract.clone();
    candidate.vm_time_cut_to_anchor_ns = cut_to_anchor_ns;
    candidate.vm_time_downtime_ns(0)?;
    Ok(cut_to_anchor_ns)
}

/// Records how much earlier VM time stopped than the public capture anchor,
/// on the host monotonic clock that the anchor samples, so that a host
/// wall-clock step cannot enter the interval.
///
/// Fails, leaving `contract` unchanged, if the saved state does not recover
/// the cut, so that the capture fails rather than publish a snapshot whose
/// restore would misplace VM time.
pub(super) fn record_vm_time_cut(
    contract: &mut SnapshotTimeContract,
    saved_state: &SavedState,
) -> anyhow::Result<()> {
    contract.vm_time_cut_to_anchor_ns = read_vm_time_cut(contract, saved_state)
        .context("failed to record the snapshot's VM-time cut")?;
    Ok(())
}

/// Advances the guest time that the state units keep, VM time and the RTC,
/// by `downtime_ns`, from the snapshot's VM-time cut to the restore anchor.
/// VM time then runs from the instant at which the synchronized TSC set
/// `set` resumed the TSCs, rather than from the start of the state units,
/// so that the time until that start does not shift it relative to the TSCs.
async fn advance_restored_time(
    state_units: &mut StateUnits,
    downtime_ns: u64,
    set: &TscSetReport,
) -> anyhow::Result<()> {
    let resumed = host_instant(set.resumed.monotonic_ns)?;
    state_units
        .advance_time(Duration::from_nanos(downtime_ns), resumed)
        .await?;
    Ok(())
}

/// Pairings of the two host clocks that [`host_instant`] tries.
const INSTANT_PAIRING_ATTEMPTS: usize = 16;

/// A pairing this tight, in nanoseconds, ends [`host_instant`]'s attempts
/// early.
const INSTANT_PAIRING_TARGET_NS: u64 = 1_000;

/// Returns the [`pal_async::timer::Instant`], which VM time runs on, at which
/// the host monotonic clock that the time ABI samples read `monotonic_ns`,
/// an instant that has passed. The two clocks run at one rate from different
/// origins, which readings of both, taken back to back, relate
/// ([`ClockPairing::tightest`]).
fn host_instant(monotonic_ns: u64) -> Result<pal_async::timer::Instant, TimeAbiError> {
    let pairing = ClockPairing::tightest(|| {
        let before = pal_async::timer::Instant::now().as_nanos();
        let host = virt::time_abi::host::sample_host_time()?;
        let after = pal_async::timer::Instant::now().as_nanos();
        Ok(ClockPairing::new(before, host.monotonic_ns, after))
    })?;
    let since = pairing.host_ns.saturating_sub(monotonic_ns);
    Ok(pal_async::timer::Instant::from_nanos(
        pairing.instant_ns.saturating_sub(since),
    ))
}

/// A reading of the time ABI's host monotonic clock, `host_ns`, paired with
/// the midpoint, `instant_ns`, of two readings of VM time's clock around it,
/// `width_ns` apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClockPairing {
    instant_ns: u64,
    host_ns: u64,
    width_ns: u64,
}

impl ClockPairing {
    fn new(before_ns: u64, host_ns: u64, after_ns: u64) -> Self {
        let width_ns = after_ns.saturating_sub(before_ns);
        Self {
            instant_ns: before_ns + width_ns / 2,
            host_ns,
            width_ns,
        }
    }

    /// Returns the tightest of up to [`INSTANT_PAIRING_ATTEMPTS`] pairings
    /// that `pair` takes, so that a pairing that the host preempts cannot
    /// misplace the instant by half the preemption.
    fn tightest(
        mut pair: impl FnMut() -> Result<Self, TimeAbiError>,
    ) -> Result<Self, TimeAbiError> {
        let mut tightest = pair()?;
        for _ in 1..INSTANT_PAIRING_ATTEMPTS {
            if tightest.width_ns <= INSTANT_PAIRING_TARGET_NS {
                break;
            }
            let pairing = pair()?;
            if pairing.width_ns < tightest.width_ns {
                tightest = pairing;
            }
        }
        Ok(tightest)
    }
}

impl LoadedVm {
    /// Restores the guest clocks after the saved state is restored and before
    /// any restored VP runs.
    ///
    /// It performs the synchronized TSC set at the downtime selected at the
    /// restore anchor, then concurrently sets every LAPIC timer, which the
    /// restore held, to run as the TSCs do, and advances VM time and the RTC,
    /// and seals the time fields of the restore packet. VM time then runs
    /// from the instant at which the set resumed the TSCs, as the TSCs do,
    /// rather than from the start of the state units, so that the time until
    /// that start does not shift the emulated devices' timers relative to the
    /// TSCs. The LAPIC advance rejects a periodic or TSC-deadline timer, so
    /// restore needs no separate timer check, and the PIT checks itself when
    /// restored.
    pub(super) async fn time_abi_restore(&mut self, input: RestoreTimeInput) -> anyhow::Result<()> {
        let state = self
            .inner
            .time_abi
            .as_ref()
            .context("a time ABI restore requires a time ABI partition")?;
        let hypervisor = state.report.hypervisor.clone();
        let hooks = state.hooks.clone();
        let rate_deviation = state
            .report
            .rate_check
            .map_or(0, |check| check.rate_deviation);
        let native_tsc_hz = state.report.native_tsc_hz;
        let capture = input.contract.capture_record()?;
        let tsc_hz = input.contract.tsc_frequency_hz;
        let apic_hz = input.contract.apic_frequency_hz;

        let started = std::time::Instant::now();
        let partition = self.inner.partition.clone();
        let mut downtime = None;
        let set =
            backend(partition.as_ref(), &hypervisor)?.set_synchronized_tsc(&mut |sample| {
                let selected = virt::time_abi::downtime::select_downtime(
                    &capture,
                    &input.destination,
                    sample,
                    &hooks,
                )?;
                let target =
                    virt::time_abi::downtime::tsc_target(capture.tsc, selected.nanos, tsc_hz)?;
                downtime = Some(selected);
                Ok(target)
            })?;
        let downtime =
            downtime.context("the backend set the TSC without selecting the downtime")?;
        let vm_time_downtime_ns = input.contract.vm_time_downtime_ns(downtime.nanos)?;
        let tsc_set = started.elapsed();
        if let Some(step_ns) = downtime.host_wall_clock_step_ns {
            tracing::warn!(
                step_ns,
                "host wall clock was stepped since capture; the downtime uses host monotonic time"
            );
        }
        tracing::info!(
            downtime_ns = downtime.nanos,
            source = ?downtime.source,
            target = set.target,
            method = ?set.method,
            vps = set.readback.len(),
            resumed_after_anchor_ns = set
                .resumed
                .monotonic_ns
                .saturating_sub(set.sample.monotonic_ns),
            vm_time_cut_to_anchor_ns = input.contract.vm_time_cut_to_anchor_ns,
            vm_time_downtime_ns,
            "time ABI synchronized TSC set"
        );
        // The LAPIC advance and the VM-time and RTC advance touch disjoint
        // state, since no backend's LAPIC reads VM time under the time ABI, so
        // they run concurrently. Both run to completion, so a failure never
        // cancels a state unit operation midway.
        let lapic_clock = virt::x86::vp::LapicRestoreClock {
            capture_tsc: capture.tsc,
            declared_tsc_hz: tsc_hz,
            restore_tsc: set.target,
            native_tsc_hz,
            downtime_ns: downtime.nanos,
            apic_hz,
        };
        let partition_unit = &mut self.inner.partition_unit;
        let state_units = &mut self.state_units;
        let lapic_advance = async move {
            let result = partition_unit.advance_lapic_timers(lapic_clock).await;
            (result, started.elapsed())
        };
        let set = &set;
        let vm_time_advance = async move {
            let result = advance_restored_time(state_units, vm_time_downtime_ns, set).await;
            (result, started.elapsed())
        };
        let ((lapic_result, lapic_advanced), (vm_time_result, vm_time_advanced)) =
            (lapic_advance, vm_time_advance).join().await;
        lapic_result?;
        vm_time_result.context("failed to advance restored VM time")?;
        let finished = started.elapsed();
        // Per-phase durations attribute the restore.time_abi_clock profile
        // phase. The LAPIC and VM time phases overlap; each is measured from
        // the end of the TSC set.
        tracing::info!(
            tsc_set_us = tsc_set.as_micros() as u64,
            lapic_us = phase_us(tsc_set, lapic_advanced),
            vm_time_us = phase_us(tsc_set, vm_time_advanced),
            total_us = finished.as_micros() as u64,
            "time ABI restore clock"
        );

        input.restore_record.send(RestoreTimeRecord {
            downtime_ns: downtime.nanos,
            downtime_utc: downtime.source == DowntimeSource::Utc,
            rate_deviation,
            test_hooks: hooks.active(),
        });
        Ok(())
    }
}

/// The time ABI's source of the host fields of time samples.
///
/// It pairs host UTC with the guest TSC through the guest TSC's offset from
/// the host TSC, which the VM measures at every start, before any VP runs,
/// and publishes the discipline of host UTC.
pub(super) struct TimeAbiClock {
    /// The identity MSR handler, which holds the declared rates.
    msrs: Arc<TimeAbiMsrs>,
    /// The backend's native TSC rate `F_d`, after the rate test hook.
    native_hz: u64,
    /// What the backend reports as the native rate.
    native_rate: NativeRateBasis,
    /// The measured offset and the publisher.
    state: Mutex<ClockState>,
}

/// The mutable state of a [`TimeAbiClock`].
struct ClockState {
    /// The guest TSC's offset from the host TSC, once measured.
    offset: Option<GuestTscOffset>,
    /// The publisher of the host fields.
    publisher: HostClockPublisher,
}

impl TimeAbiClock {
    /// Returns the clock of a VM whose identity MSR handler is `msrs`, whose
    /// preflight reported `report`, with the test hooks `hooks`.
    pub(super) fn new(
        msrs: Arc<TimeAbiMsrs>,
        report: &TimeAbiReport,
        hooks: &TimeAbiTestHooks,
    ) -> Self {
        Self {
            msrs,
            native_hz: report.native_tsc_hz,
            native_rate: report.native_rate,
            state: Mutex::new(ClockState {
                offset: None,
                publisher: HostClockPublisher::new(virt::time_abi::host::host_clock_kind(), hooks),
            }),
        }
    }

    /// Records a measured guest TSC offset. An offset that cannot be the last
    /// one is a disruption.
    fn set_offset(&self, offset: GuestTscOffset) {
        let mut state = self.state.lock();
        if state.offset.is_some_and(|last| !last.agrees_with(&offset)) {
            state.publisher.disrupt();
        }
        state.offset = Some(offset);
    }
}

impl TimeSampleSource for TimeAbiClock {
    fn sample(&self) -> Option<HostTimeFields> {
        let declared = self.msrs.declared()?;
        let rates = SampleRates {
            declared_hz: declared.tsc_hz,
            native_hz: self.native_hz,
            native_basis: self.native_rate,
        };
        let mut state = self.state.lock();
        let offset = state.offset?;
        match state.publisher.sample(offset, rates) {
            Ok(sample) => Some(host_fields(&sample)),
            Err(error) => {
                tracelimit::error_ratelimited!(
                    error = &error as &dyn std::error::Error,
                    "time ABI time sample failed"
                );
                None
            }
        }
    }
}

/// Returns the time sample fields of a published sample, saturating the
/// values that the sample carries in 32 bits.
fn host_fields(sample: &PublishedSample) -> HostTimeFields {
    use chipset_resources::microvm_time::HostClockStatus as SampleStatus;

    let saturate = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
    HostTimeFields {
        utc_ns: sample.utc_ns,
        guest_clock: sample.guest_clock,
        pairing_ns: saturate(sample.pairing_ns),
        status: match sample.status {
            HostClockStatus::Unknown => SampleStatus::Unknown,
            HostClockStatus::Synchronized => SampleStatus::Synchronized,
            HostClockStatus::FreeRunning => SampleStatus::FreeRunning,
            HostClockStatus::Unreliable => SampleStatus::Unreliable,
        },
        disruption: sample.disruption,
        correction: sample.correction,
        correction_bound: sample.correction_bound.map(saturate),
        max_error_us: sample.max_error_us.map(saturate),
    }
}

/// Resolves the platform's time sample source, which the microVM portb device
/// uses, to the time ABI's clock.
pub(super) struct TimeSampleSourceResolver(pub Arc<TimeAbiClock>);

impl ResolveResource<TimeSampleSourceKind, PlatformResource> for TimeSampleSourceResolver {
    type Output = ResolvedTimeSampleSource;
    type Error = std::convert::Infallible;

    fn resolve(
        &self,
        _resource: PlatformResource,
        _input: (),
    ) -> Result<Self::Output, Self::Error> {
        Ok(ResolvedTimeSampleSource(self.0.clone()))
    }
}

/// The time sample source of the reference-time mode, which publishes no
/// samples yet: the mode's guest keeps time with the reference TSC page, and
/// its samples come with capture and restore.
struct NoTimeSamples;

impl TimeSampleSource for NoTimeSamples {
    fn sample(&self) -> Option<HostTimeFields> {
        None
    }
}

/// Resolves the platform's time sample source to [`NoTimeSamples`], for a
/// microVM in the reference-time mode.
pub(super) struct NoTimeSamplesResolver;

impl ResolveResource<TimeSampleSourceKind, PlatformResource> for NoTimeSamplesResolver {
    type Output = ResolvedTimeSampleSource;
    type Error = std::convert::Infallible;

    fn resolve(
        &self,
        _resource: PlatformResource,
        _input: (),
    ) -> Result<Self::Output, Self::Error> {
        Ok(ResolvedTimeSampleSource(Arc::new(NoTimeSamples)))
    }
}

/// Measures the guest TSC's offset from the host TSC.
pub(super) type MeasureOffset = Box<dyn Fn() -> Result<GuestTscOffset, TimeAbiError> + Send>;

/// The `time-abi` state unit. It saves and restores
/// `HV_X64_MSR_TSC_INVARIANT_CONTROL`, which is partition-wide guest state,
/// and inspects the declared rates and the preflight report.
pub(super) struct TimeAbiUnit {
    pub msrs: Arc<TimeAbiMsrs>,
    pub report: TimeAbiReport,
}

impl InspectMut for TimeAbiUnit {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        req.respond().merge(&*self.msrs).merge(&self.report);
    }
}

impl StateUnit for TimeAbiUnit {
    async fn start(&mut self) {}

    async fn stop(&mut self) {}

    async fn reset(&mut self) -> anyhow::Result<()> {
        self.msrs.reset();
        Ok(())
    }

    async fn save(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
        Ok(Some(SavedStateBlob::new(self.msrs.save())))
    }

    async fn restore(&mut self, state: SavedStateBlob) -> Result<(), RestoreError> {
        self.msrs.restore(state.parse()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;
    use virt::time_abi::BackendPreflight;
    use virt::time_abi::HostTimeSample;
    use virt::time_abi::TscAnchor;
    use virt::time_abi::msr::MSR_TSC_INVARIANT_CONTROL;
    use vm_topology::processor::VpIndex;

    fn test_report() -> TimeAbiReport {
        TimeAbiReport {
            hypervisor: "kvm".to_owned(),
            cpu_profile: "intel.icelake-sp.v1".to_owned(),
            msr_route: IdentityMsrRoute::ExitToVmm,
            sync: TscSyncMethod::CommonOffset,
            native_rate: NativeRateBasis::KernelKhz,
            native_tsc_hz: 2_100_000_000,
            rate_check: None,
        }
    }

    fn test_unit(msrs: Arc<TimeAbiMsrs>) -> TimeAbiUnit {
        TimeAbiUnit {
            msrs,
            report: test_report(),
        }
    }

    #[test]
    fn measuring_the_offset_sets_the_offset_that_samples_use() {
        let (msrs, _) = partition_config();
        msrs.declare(DeclaredRates::new(2_100_000_000, 1_000_000_000).unwrap())
            .unwrap();
        let clock = TimeAbiClock::new(msrs, &test_report(), &TimeAbiTestHooks::default());
        let offset = Arc::new(AtomicU64::new(1 << 40));
        let measure: MeasureOffset = Box::new({
            let offset = offset.clone();
            move || {
                Ok(GuestTscOffset {
                    offset: offset.load(Ordering::Relaxed),
                    uncertainty: 1_000,
                })
            }
        });
        // No sample before the first measurement.
        assert_eq!(clock.sample(), None);
        record_offset(&clock, &measure).unwrap();
        let first = clock.sample().unwrap();
        // The guest TSC is ahead of the host TSC by the offset, and the
        // offset's uncertainty of 1,000 cycles widens the pairing.
        assert!(first.guest_clock > 1 << 40, "{first:?}");
        assert!(first.pairing_ns >= 477, "{first:?}");
        assert_eq!(first.disruption, 0);

        // A measurement of the same offset is no disruption; one of another
        // is.
        offset.fetch_add(1_000, Ordering::Relaxed);
        record_offset(&clock, &measure).unwrap();
        assert_eq!(clock.sample().unwrap().disruption, 0);
        offset.fetch_add(2_001, Ordering::Relaxed);
        record_offset(&clock, &measure).unwrap();
        assert_eq!(clock.sample().unwrap().disruption, 1);
    }

    #[test]
    fn a_failed_measurement_keeps_the_last_offset() {
        let (msrs, _) = partition_config();
        msrs.declare(DeclaredRates::new(2_100_000_000, 1_000_000_000).unwrap())
            .unwrap();
        let clock = TimeAbiClock::new(msrs, &test_report(), &TimeAbiTestHooks::default());
        let failing: MeasureOffset = Box::new(|| {
            Err(TimeAbiError::new(
                TimeAbiCode::TscAnchor,
                "intentional measurement failure",
            ))
        });
        assert!(record_offset(&clock, &failing).is_err());
        assert_eq!(clock.sample(), None);
    }

    /// A reference-time partition takes the mode's identity leaves and serves
    /// no identity MSR; a raw-TSC one keeps its identity leaves and MSRs.
    #[test]
    fn the_mode_decides_the_partition_configuration() {
        let keyed = |leaves: &[virt::CpuidLeaf]| -> Vec<_> {
            leaves
                .iter()
                .map(|leaf| (leaf.function, leaf.index, leaf.result, leaf.mask))
                .collect()
        };
        let (mode, config, leaves) = partition_mode(true, 4);
        assert!(matches!(mode, PartitionTimeMode::ReferenceTime));
        assert!(matches!(config, TimeAbiConfig::ReferenceTime));
        assert_eq!(
            keyed(&leaves),
            keyed(&virt::time_abi::reftime::hypervisor_cpuid_leaves(4))
        );

        let (mode, config, leaves) = partition_mode(false, 4);
        let (PartitionTimeMode::RawTsc(msrs), TimeAbiConfig::RawTsc { msrs: configured }) =
            (&mode, &config)
        else {
            panic!("a raw-TSC partition")
        };
        assert!(Arc::ptr_eq(msrs, configured));
        assert_eq!(
            keyed(&leaves),
            keyed(&virt::time_abi::identity::hypervisor_cpuid_leaves(4))
        );
    }

    /// A reference-time backend whose preflight fails with `failure`, if any.
    struct ReferenceTimeStub(Option<TimeAbiCode>);

    impl ReferenceTimeBackend for ReferenceTimeStub {
        fn preflight(&self) -> Result<(), TimeAbiError> {
            self.0.map_or(Ok(()), |code| {
                Err(TimeAbiError::new(code, "intentional preflight failure"))
            })
        }

        fn freezes_time(&self) -> bool {
            true
        }
    }

    #[test]
    fn reference_time_preflight_refuses_restores_and_other_backends() {
        let passing = ReferenceTimeStub(None);
        reference_time_preflight(Some(&passing), "kvm", false).unwrap();
        // A restore fails before the backend's preflight.
        let failing = ReferenceTimeStub(Some(TimeAbiCode::ReftimeClockUnstable));
        let error = reference_time_preflight(Some(&failing), "kvm", true).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeUnsupported);
        assert!(error.message.contains("restore"), "{}", error.message);
        let error = reference_time_preflight(None, "kvm", false).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeUnsupported);
        assert!(error.message.contains("kvm backend"), "{}", error.message);
        let error = reference_time_preflight(Some(&failing), "kvm", false).unwrap_err();
        assert_eq!(error.code, TimeAbiCode::ReftimeClockUnstable);
    }

    #[test]
    fn reference_time_microvms_publish_no_time_samples() {
        let ResolvedTimeSampleSource(source) = NoTimeSamplesResolver
            .resolve(PlatformResource, ())
            .unwrap_or_else(|never| match never {});
        assert_eq!(source.sample(), None);
    }

    #[test]
    fn unit_saves_restores_and_resets_the_invariant_control() {
        futures::executor::block_on(async {
            let (msrs, config) = partition_config();
            let TimeAbiConfig::RawTsc { msrs: configured } = &config else {
                panic!("a raw-TSC configuration")
            };
            assert!(Arc::ptr_eq(&msrs, configured));
            msrs.write(VpIndex::BSP, MSR_TSC_INVARIANT_CONTROL, 1)
                .unwrap()
                .unwrap();
            let mut unit = test_unit(msrs.clone());
            let saved = unit.save().await.unwrap().unwrap();

            let (restored, _) = partition_config();
            let mut restored_unit = test_unit(restored.clone());
            restored_unit.restore(saved).await.unwrap();
            assert_eq!(restored.tsc_invariant_control(), 1);

            restored_unit.reset().await.unwrap();
            assert_eq!(restored.tsc_invariant_control(), 0);
        });
    }

    #[test]
    fn unit_inspects_the_report() {
        let (msrs, _) = partition_config();
        let mut unit = test_unit(msrs);
        let mut inspection = inspect::inspect("", &mut unit);
        futures::executor::block_on(inspection.resolve());
        let inspect::Node::Dir(entries) = inspection.results() else {
            panic!("the unit inspects as a directory");
        };
        let names: Vec<_> = entries.iter().map(|entry| entry.name.as_str()).collect();
        for name in [
            "tsc_invariant_control",
            "hypervisor",
            "cpu_profile",
            "msr_route",
            "sync",
            "native_rate",
            "native_tsc_hz",
        ] {
            assert!(names.contains(&name), "{names:?}");
        }
    }

    fn test_time_contract() -> SnapshotTimeContract {
        SnapshotTimeContract {
            time_abi_version: TIME_ABI_VERSION,
            tsc_frequency_hz: 2_000_000_000,
            tsc_tolerance_ppm: 250,
            apic_frequency_hz: 1_000_000_000,
            capture_tsc: 1000,
            capture_utc_ns: 2_000_000_000,
            capture_monotonic_ns: 2_000_000_000,
            host_clock: "linux-boottime".to_string(),
            host_id: vec![0; 16],
            host_boot_id: vec![0; 16],
            capture_generation: 1,
            vm_time_cut_to_anchor_ns: 0,
            reference_time: None,
        }
    }

    #[test]
    fn vm_time_cut_is_the_interval_to_the_capture_anchor() {
        assert_eq!(
            vm_time_cut_to_anchor_ns(2_000_000_000, 1_500_000_000).unwrap(),
            500_000_000
        );
        assert!(vm_time_cut_to_anchor_ns(2_000_000_000, 3_000_000_000).is_err());
    }

    #[test]
    fn missing_vm_time_stop_sample_fails_the_capture() {
        let mut contract = test_time_contract();
        let vmtime = vmcore::vmtime::SavedState::from_vmtime(vmcore::vmtime::VmTime::from_100ns(0));
        let saved_state = SavedState {
            units: vec![state_unit::SavedStateUnit {
                name: crate::worker::dispatch::VMTIME_UNIT_NAME.to_string(),
                state: SavedStateBlob::new(vmtime),
            }],
            inventory: vec![crate::worker::dispatch::VMTIME_UNIT_NAME.to_string()],
        };
        contract.vm_time_cut_to_anchor_ns = 1;
        record_vm_time_cut(&mut contract, &saved_state).unwrap_err();
        assert_eq!(contract.vm_time_cut_to_anchor_ns, 1);
    }

    #[pal_async::async_test]
    async fn vm_time_cut_ignores_a_host_wall_clock_step(driver: pal_async::DefaultDriver) {
        let mut keeper = vmcore::vmtime::VmTimeKeeper::with_stop_clock(
            &driver,
            vmcore::vmtime::VmTime::from_100ns(0),
            || Some(1_500_000_000),
        );
        keeper.start().await;
        keeper.stop().await;
        let saved_state = SavedState {
            units: vec![state_unit::SavedStateUnit {
                name: crate::worker::dispatch::VMTIME_UNIT_NAME.to_string(),
                state: SavedStateBlob::new(keeper.save()),
            }],
            inventory: vec![crate::worker::dispatch::VMTIME_UNIT_NAME.to_string()],
        };
        let mut contract = test_time_contract();
        // A host wall-clock step between the cut and the anchor moves UTC by
        // an hour but leaves the monotonic clock alone.
        contract.capture_utc_ns += 3_600_000_000_000;
        record_vm_time_cut(&mut contract, &saved_state).unwrap();
        assert_eq!(contract.vm_time_cut_to_anchor_ns, 500_000_000);
    }

    /// A backend whose guest TSC counts host monotonic nanoseconds, at 1 GHz,
    /// from an offset that the synchronized TSC set chooses, so that it runs
    /// through a capture, as KVM's does. Its set holds the TSCs at the target
    /// for `hold` after the anchor before they run, as MSHV's and WHP's
    /// frozen writes do until partition time resumes.
    struct MonotonicTsc {
        offset: AtomicU64,
        hold: Duration,
    }

    impl MonotonicTsc {
        const HZ: u64 = 1_000_000_000;

        fn tsc_at(&self, monotonic_ns: u64) -> u64 {
            monotonic_ns.wrapping_add(self.offset.load(Ordering::SeqCst))
        }
    }

    impl TimeAbiBackend for MonotonicTsc {
        fn native_tsc_hz(&self) -> Result<u64, TimeAbiError> {
            unreachable!()
        }

        fn lapic_hz(&self) -> Result<u64, TimeAbiError> {
            unreachable!()
        }

        fn preflight(&self) -> Result<BackendPreflight, TimeAbiError> {
            unreachable!()
        }

        fn capture_anchor(&self) -> Result<TscAnchor, TimeAbiError> {
            let sample = virt::time_abi::host::sample_host_time()?;
            Ok(TscAnchor {
                tsc: self.tsc_at(sample.monotonic_ns),
                sample,
                pairing_ns: 0,
            })
        }

        fn set_synchronized_tsc(
            &self,
            target: &mut dyn FnMut(&HostTimeSample) -> Result<u64, TimeAbiError>,
        ) -> Result<TscSetReport, TimeAbiError> {
            let sample = virt::time_abi::host::sample_host_time()?;
            let target = target(&sample)?;
            let (resumed, method) = if self.hold.is_zero() {
                (sample, TscSyncMethod::CommonOffset)
            } else {
                std::thread::sleep(self.hold);
                (
                    virt::time_abi::host::sample_host_time()?,
                    TscSyncMethod::FrozenWrite,
                )
            };
            self.offset
                .store(target.wrapping_sub(resumed.monotonic_ns), Ordering::SeqCst);
            Ok(TscSetReport {
                target,
                sample,
                resumed,
                readback: vec![(VpIndex::BSP, target)],
                method,
            })
        }

        fn guest_tsc_offset(&self) -> Result<GuestTscOffset, TimeAbiError> {
            unreachable!()
        }
    }

    /// Returns state units that hold only VM time, whose keeper reads the
    /// time ABI's host monotonic clock when it stops, as a time ABI VM's
    /// does, the unit, and an accessor of that VM time.
    async fn vm_time_units(
        driver: &pal_async::DefaultDriver,
    ) -> (
        StateUnits,
        SpawnedUnit<vmcore::vmtime::VmTimeKeeper>,
        vmcore::vmtime::VmTimeAccess,
    ) {
        let keeper = vmcore::vmtime::VmTimeKeeper::with_stop_clock(
            driver,
            vmcore::vmtime::VmTime::from_100ns(0),
            host_monotonic_ns,
        );
        let access = keeper.builder().build(driver).await.unwrap().access("test");
        let units = StateUnits::new();
        let unit = units
            .add(crate::worker::dispatch::VMTIME_UNIT_NAME)
            .advances_time()
            .spawn(driver, |recv| async move {
                let mut keeper = keeper;
                vmm_core::vmtime_unit::run_vmtime(&mut keeper, recv).await;
                keeper
            })
            .unwrap();
        (units, unit, access)
    }

    /// Returns TSC/F minus VM time, in nanoseconds, at one host instant: VM
    /// time read between two host clock readings at most 100 µs apart, and
    /// the TSC at their midpoint.
    fn tsc_minus_vm_time(backend: &MonotonicTsc, vmtime: &vmcore::vmtime::VmTimeAccess) -> i128 {
        for _ in 0..1000 {
            let before = host_monotonic_ns().unwrap();
            let now = vmtime.now();
            let after = host_monotonic_ns().unwrap();
            if after - before <= 100_000 {
                let tsc = backend.tsc_at(before + (after - before) / 2);
                return i128::from(tsc) - i128::from(now.as_100ns()) * 100;
            }
        }
        panic!("no two host clock readings within 100 µs");
    }

    /// A restore of a VM whose TSC runs through the capture, as KVM's does,
    /// keeps the relation of the TSC to VM time, the clock of the emulated
    /// devices' timers, that the capture recorded: VM time resumes when the
    /// synchronized TSC set resumes the TSCs, at the restore anchor or, after
    /// a frozen write, when partition time resumes, and not when the state
    /// units start, however much later that is.
    #[pal_async::async_test]
    async fn restore_keeps_the_relation_of_vm_time_to_the_tsc(driver: pal_async::DefaultDriver) {
        let mut timer = pal_async::timer::PolledTimer::new(&driver);
        let identity = virt::time_abi::HostIdentity {
            host_id: [1; 16],
            boot_id: [2; 16],
            clock: virt::time_abi::host::host_clock_kind(),
        };
        for hold in [Duration::ZERO, Duration::from_millis(10)] {
            let backend = MonotonicTsc {
                offset: AtomicU64::new(1 << 50),
                hold,
            };

            // The captured VM runs, then stops, and the capture anchor follows
            // its VM-time cut.
            let (mut units, _unit, vmtime) = vm_time_units(&driver).await;
            units.start().await.unwrap();
            timer.sleep(Duration::from_millis(5)).await;
            let captured = tsc_minus_vm_time(&backend, &vmtime);
            units.stop().await.unwrap();
            timer.sleep(Duration::from_millis(5)).await;
            let anchor = backend.capture_anchor().unwrap();
            let mut contract = SnapshotTimeContract {
                tsc_frequency_hz: MonotonicTsc::HZ,
                capture_tsc: anchor.tsc,
                capture_utc_ns: anchor.sample.utc_ns,
                capture_monotonic_ns: anchor.sample.monotonic_ns,
                host_clock: identity.clock.as_str().to_owned(),
                host_id: identity.host_id.to_vec(),
                host_boot_id: identity.boot_id.to_vec(),
                ..test_time_contract()
            };
            let saved_state = SavedState {
                units: units.save().await.unwrap(),
                inventory: Vec::new(),
            };
            record_vm_time_cut(&mut contract, &saved_state).unwrap();

            // After a downtime, a new VM restores the snapshot, sets the TSCs
            // at the restore anchor, and advances VM time, as
            // `time_abi_restore` does.
            timer.sleep(Duration::from_millis(10)).await;
            let (mut units, _unit, vmtime) = vm_time_units(&driver).await;
            units.restore(saved_state.units).await.unwrap();
            let capture = contract.capture_record().unwrap();
            let mut downtime_ns = None;
            let set = backend
                .set_synchronized_tsc(&mut |sample| {
                    let selected = virt::time_abi::downtime::select_downtime(
                        &capture,
                        &identity,
                        sample,
                        &TimeAbiTestHooks::default(),
                    )?;
                    downtime_ns = Some(selected.nanos);
                    virt::time_abi::downtime::tsc_target(
                        capture.tsc,
                        selected.nanos,
                        MonotonicTsc::HZ,
                    )
                })
                .unwrap();
            let vm_time_downtime_ns = contract.vm_time_downtime_ns(downtime_ns.unwrap()).unwrap();
            advance_restored_time(&mut units, vm_time_downtime_ns, &set)
                .await
                .unwrap();

            // The state units start well after the TSCs resume.
            timer.sleep(Duration::from_millis(30)).await;
            units.start().await.unwrap();
            let skew = tsc_minus_vm_time(&backend, &vmtime) - captured;
            assert!(
                skew.abs() < 2_000_000,
                "with the TSCs held for {hold:?}, TSC/F - VM time moved by {skew} ns"
            );
            units.stop().await.unwrap();
        }
    }

    #[test]
    fn host_instant_keeps_the_tightest_clock_pairing() {
        // A pairing that the host preempted gives way to a tight one, which
        // ends the attempts.
        let mut pairings = [
            ClockPairing::new(1_000, 50_000, 9_000),
            ClockPairing::new(20_000, 60_000, 20_400),
            ClockPairing::new(30_000, 70_000, 30_100),
        ]
        .into_iter();
        assert_eq!(
            ClockPairing::tightest(|| Ok(pairings.next().unwrap())).unwrap(),
            ClockPairing {
                instant_ns: 20_200,
                host_ns: 60_000,
                width_ns: 400,
            }
        );
        assert_eq!(pairings.len(), 1);

        // Without one that tight, every attempt runs and the tightest wins.
        let mut attempts = 0;
        let tightest = ClockPairing::tightest(|| {
            attempts += 1;
            Ok(ClockPairing::new(
                attempts * 100_000,
                attempts,
                attempts * 100_000 + 5_000 + attempts.abs_diff(7) * 100,
            ))
        })
        .unwrap();
        assert_eq!(attempts, INSTANT_PAIRING_ATTEMPTS as u64);
        assert_eq!((tightest.host_ns, tightest.width_ns), (7, 5_000));
    }
}

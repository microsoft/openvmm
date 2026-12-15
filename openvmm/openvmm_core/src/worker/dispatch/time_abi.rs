// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The NVX time ABI in the VM worker, which every microVM uses: the partition
//! configuration, whose guest keeps time on the Hyper-V reference TSC page,
//! the backend preflight, the `time-abi` state unit, the source of the host
//! fields of time samples, which pair reference time with host UTC, the
//! capture records, and the restore clock ([`ReferenceTimeState`]). A capture
//! takes its anchor once the processors' state is saved, and a restore or a
//! rollback restarts reference time from it.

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
use inspect::Inspect;
use inspect::InspectMut;
use openvmm_defs::time_abi::RestoreTimeInput;
use openvmm_defs::time_abi::SnapshotCpuProfile;
use openvmm_defs::time_abi::SnapshotTimeContract;
use openvmm_defs::time_abi::TimeAbiParameters;
use openvmm_defs::time_abi::TimeCapture;
use openvmm_defs::time_abi::encode_effective_cpuid;
use openvmm_defs::worker::SavedState;
use parking_lot::Mutex;
use state_unit::SpawnedUnit;
use state_unit::StateUnit;
use std::sync::Arc;
use virt::time_abi::DowntimeSource;
use virt::time_abi::TIME_ABI_VERSION;
use virt::time_abi::TimeAbiCode;
use virt::time_abi::TimeAbiConfig;
use virt::time_abi::TimeAbiError;
use virt::time_abi::TimeAbiTestHooks;
use virt::time_abi::host::HostClockStatus;
use virt::time_abi::publish::HostClockPublisher;
use virt::time_abi::publish::PublishedSample;
use virt::time_abi::reftime::ReferenceTimeAnchor;
use virt::time_abi::reftime::ReferenceTimeBackend;
use virt::time_abi::reftime::ReferenceTimeResumed;
use virt::time_abi::reftime::ResumeFrom;
use vm_resource::PlatformResource;
use vm_resource::ResolveResource;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SavedStateBlob;

/// The name of the time ABI state unit.
pub(super) const TIME_ABI_UNIT: &str = "time-abi";

/// The time ABI of a new partition, set up before the partition is created.
pub(super) struct PartitionTimeAbi {
    /// The CPU profile.
    pub profile: PartitionProfile,
    /// The effective CPUID of the partition.
    pub effective_cpuid: Arc<EffectiveCpuid>,
}

/// Returns the time ABI configuration and the hypervisor CPUID leaves of a
/// new partition of `vp_count` VPs, whose guest keeps time on the Hyper-V
/// reference TSC page.
pub(super) fn partition_config(vp_count: u32) -> (TimeAbiConfig, Vec<virt::CpuidLeaf>) {
    (
        TimeAbiConfig::ReferenceTime,
        virt::time_abi::reftime::hypervisor_cpuid_leaves(vp_count),
    )
}

/// Checks a new partition, whose reference-time primitives are `backend`,
/// before any VP runs: a backend without them fails with
/// `E_REFTIME_UNSUPPORTED`; then the backend's preflight runs.
pub(super) fn reference_time_preflight<'a>(
    backend: Option<&'a dyn ReferenceTimeBackend>,
    hypervisor: &str,
) -> Result<&'a dyn ReferenceTimeBackend, TimeAbiError> {
    let backend = backend.ok_or_else(|| {
        TimeAbiError::new(
            TimeAbiCode::ReftimeUnsupported,
            format!("the {hypervisor} backend does not implement reference time"),
        )
    })?;
    backend.preflight()?;
    tracing::info!(hypervisor, "time ABI reference-time preflight passed");
    Ok(backend)
}

/// The time ABI state of a loaded VM, whose guest keeps time on the Hyper-V
/// reference TSC page.
pub(super) struct ReferenceTimeState {
    /// The backend.
    pub hypervisor: String,
    /// The CPU profile.
    pub profile: PartitionProfile,
    /// The effective CPUID of the partition.
    pub effective_cpuid: Arc<EffectiveCpuid>,
    /// The TSC rate that the guest calibrated at its cold boot, in Hz: the
    /// partition's at a cold boot, and the snapshot's at a restore. A
    /// capture records it for diagnosis.
    pub lineage_tsc_hz: u64,
    /// The LAPIC timer rate, in Hz.
    pub apic_hz: u64,
    /// The source of time samples.
    pub clock: Arc<ReferenceTimeClock>,
    /// The generation counter of this VM process.
    pub generation: u32,
    /// The active test hooks.
    pub hooks: TimeAbiTestHooks,
    /// The capture anchor of the capture that holds the VM, once a capture
    /// took it, from which a rollback restarts reference time.
    pub anchor: Option<TakenAnchor>,
    /// What the preflight established, which the `time-abi` unit inspects.
    pub report: ReferenceTimeReport,
    /// The `time-abi` state unit, once the VM spawned it.
    pub unit: Option<SpawnedUnit<ReferenceTimeUnit>>,
}

/// A capture anchor that a capture took, with what a rollback from after it
/// restores.
pub(super) struct TakenAnchor {
    /// The anchor.
    pub anchor: ReferenceTimeAnchor,
    /// On a backend whose time runs through a capture (KVM), each VP's APIC
    /// state as of the anchor.
    pub lapics: Option<Vec<(virt::VpIndex, virt::x86::vp::Apic)>>,
}

impl ReferenceTimeState {
    /// Sets up the time ABI of a new partition, `partition`, whose backend is
    /// `hypervisor`, before any VP runs: runs the backend's preflight, and
    /// takes the rates, which a restore of `restore`, the snapshot's time
    /// contract, checks against the snapshot's (`E_LAPIC_RATE_MISMATCH`).
    pub(super) fn new(
        partition: &Arc<dyn HvlitePartition>,
        hypervisor: &str,
        profile: PartitionProfile,
        effective_cpuid: Arc<EffectiveCpuid>,
        restore: Option<&SnapshotTimeContract>,
        parameters: &TimeAbiParameters,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            restore.is_some() || !parameters.hooks.invalidate_reference_page,
            TimeAbiError::new(
                TimeAbiCode::TestHook,
                "invalidate-reference-page applies only to a restore",
            )
        );
        reference_time_preflight(partition.reference_time(), hypervisor)?;
        let rates = partition
            .caps()
            .clock_frequencies
            .context("the partition reports no clock rates")?;
        virt::time_abi::rate::check_lapic_hz(
            hypervisor,
            rates.apic_hz,
            restore.map(|contract| contract.apic_frequency_hz),
        )?;
        let lineage_tsc_hz = match restore {
            Some(contract) => {
                anyhow::ensure!(
                    contract.reference_time.is_some(),
                    TimeAbiError::new(
                        TimeAbiCode::ManifestTime,
                        "the snapshot was captured in the time ABI's raw-TSC mode",
                    )
                );
                contract.tsc_frequency_hz
            }
            None => rates.tsc_hz,
        };
        tracing::info!(
            hypervisor,
            cpu_profile = profile.id(),
            tsc_hz = rates.tsc_hz,
            lineage_tsc_hz,
            apic_hz = rates.apic_hz,
            "time ABI reference-time rates"
        );
        Ok(Self {
            hypervisor: hypervisor.to_owned(),
            report: ReferenceTimeReport {
                hypervisor: hypervisor.to_owned(),
                cpu_profile: profile.id().to_owned(),
                tsc_hz: rates.tsc_hz,
                lineage_tsc_hz,
                apic_hz: rates.apic_hz,
            },
            profile,
            effective_cpuid,
            lineage_tsc_hz,
            apic_hz: rates.apic_hz,
            clock: Arc::new(ReferenceTimeClock::new(
                partition.clone(),
                &parameters.hooks,
            )),
            generation: parameters.generation,
            hooks: parameters.hooks.clone(),
            anchor: None,
            unit: None,
        })
    }

    /// Takes the capture anchor from `backend`, and returns the time ABI
    /// records of the capture. On a backend whose time runs through a
    /// capture (KVM), `count_down` then counts each VP's saved LAPIC timer
    /// down to the anchor, and returns their APIC states as of it.
    ///
    /// The state holds the anchor until the VM rolls back or tears down, so
    /// that a rollback restarts reference time from it. On a backend whose
    /// time runs, it holds the anchor only once `count_down` succeeded: a
    /// capture that failed before then changed no clock, and rolls back as
    /// from before the anchor.
    fn capture(
        &mut self,
        backend: &dyn ReferenceTimeBackend,
        count_down: impl FnOnce(
            &ReferenceTimeAnchor,
        ) -> anyhow::Result<Vec<(virt::VpIndex, virt::x86::vp::Apic)>>,
    ) -> anyhow::Result<TimeCapture> {
        let anchor = backend.capture_anchor()?;
        let lapics = if backend.freezes_time() {
            None
        } else {
            Some(count_down(&anchor)?)
        };
        tracing::info!(
            reference_time = anchor.reading.reference_time,
            tsc = anchor.tsc,
            tsc_hz = anchor.tsc_hz,
            utc_ns = anchor.reading.host.utc_ns,
            pairing_ns = anchor.reading.pairing_ns,
            lapics = lapics.as_ref().map(Vec::len),
            generation = self.generation,
            "time ABI reference-time capture anchor"
        );
        let records = self.capture_records(&anchor);
        self.anchor = Some(TakenAnchor { anchor, lapics });
        records
    }

    /// Restarts guest time for a capture that rolls back: the time samples
    /// report a disruption, and if the capture took its anchor, `backend`
    /// restarts reference time and the TSCs from it. Returns the anchor and
    /// the restart, if any.
    fn roll_back(
        &mut self,
        backend: &dyn ReferenceTimeBackend,
    ) -> Result<Option<(TakenAnchor, ReferenceTimeResumed)>, TimeAbiError> {
        self.clock.disrupt();
        let Some(taken) = self.anchor.take() else {
            return Ok(None);
        };
        let resumed = backend.resume_time(&ResumeFrom {
            reference_time: taken.anchor.reading.reference_time,
            tsc: taken.anchor.tsc,
            tsc_rate_offset_ppm: 0,
            invalidate_page: false,
        })?;
        Ok(Some((taken, resumed)))
    }

    /// Returns the time ABI records of a capture whose anchor is `anchor`:
    /// the time contract, which records `R_c`, and the CPU profile record.
    fn capture_records(&self, anchor: &ReferenceTimeAnchor) -> anyhow::Result<TimeCapture> {
        let identity = virt::time_abi::host::host_identity()?;
        let record = self.profile.record();
        Ok(TimeCapture {
            time: SnapshotTimeContract {
                time_abi_version: TIME_ABI_VERSION,
                tsc_frequency_hz: self.lineage_tsc_hz,
                tsc_tolerance_ppm: 0,
                apic_frequency_hz: self.apic_hz,
                capture_tsc: anchor.tsc,
                capture_utc_ns: anchor.reading.host.utc_ns,
                capture_monotonic_ns: anchor.reading.host.monotonic_ns,
                host_clock: identity.clock.as_str().to_owned(),
                host_id: identity.host_id.to_vec(),
                host_boot_id: identity.boot_id.to_vec(),
                capture_generation: self.generation,
                vm_time_cut_to_anchor_ns: 0,
                reference_time: Some(anchor.reading.reference_time),
            },
            cpu_profile: SnapshotCpuProfile {
                id: record.id.to_owned(),
                sha256: record.digest.to_vec(),
                profile: record.encoding.to_vec(),
                effective_cpuid: encode_effective_cpuid(record_entries(&self.effective_cpuid)),
                capture_cpu_signature: virt::cpu_profile::surface::host_cpu_signature()
                    .unwrap_or(0),
            },
        })
    }
}

/// Returns the partition's reference-time primitives
/// (`E_REFTIME_UNSUPPORTED` if it has none).
fn reference_time_backend<'a>(
    partition: &'a dyn HvlitePartition,
    hypervisor: &str,
) -> Result<&'a dyn ReferenceTimeBackend, TimeAbiError> {
    partition.reference_time().ok_or_else(|| {
        TimeAbiError::new(
            TimeAbiCode::ReftimeUnsupported,
            format!("the {hypervisor} backend does not implement reference time"),
        )
    })
}

impl LoadedVm {
    /// Restores the guest clocks after the saved state is restored and before
    /// any restored VP runs.
    ///
    /// The backend restarts reference time from the snapshot's `R_c`, and
    /// each TSC from its value at the capture anchor; that restart is the
    /// restore anchor, at which the downtime is measured, with no bound. On a
    /// backend whose time runs (KVM), every LAPIC timer, which the restore
    /// took out undated, is then set again from its count at the capture
    /// anchor, counted down by the time since the restart; one whose time
    /// stood still restored them while it was frozen. VM time and the RTC do
    /// not advance. The restore packet carries `max(D, 0)`, and no rate
    /// deviation.
    pub(super) async fn time_abi_restore(&mut self, input: RestoreTimeInput) -> anyhow::Result<()> {
        let state = self
            .inner
            .reference_time
            .as_ref()
            .context("a reference-time restore requires a reference-time partition")?;
        let hooks = state.hooks.clone();
        let apic_hz = state.apic_hz;
        let backend = reference_time_backend(self.inner.partition.as_ref(), &state.hypervisor)?;
        let contract = &input.contract;
        let reference_time = contract.reference_time.ok_or_else(|| {
            TimeAbiError::new(
                TimeAbiCode::ManifestTime,
                "the snapshot was captured in the time ABI's raw-TSC mode",
            )
        })?;
        let capture = contract.capture_record()?;

        let started = std::time::Instant::now();
        let resumed = backend.resume_time(&ResumeFrom {
            reference_time,
            tsc: contract.capture_tsc,
            tsc_rate_offset_ppm: hooks.dest_rate_offset_ppm,
            invalidate_page: hooks.invalidate_reference_page,
        })?;
        let restarted = started.elapsed();
        let selected = virt::time_abi::downtime::select_reference_downtime(
            &capture,
            &input.destination,
            &resumed.host,
            &hooks,
        );
        if let Some(step_ns) = selected.downtime.host_wall_clock_step_ns {
            tracing::warn!(
                step_ns,
                "host wall clock was stepped since capture; the downtime uses host monotonic time"
            );
        }
        if !backend.freezes_time() {
            self.inner
                .partition_unit
                .advance_lapic_timers(virt::x86::vp::LapicRestoreClock {
                    capture_tsc: contract.capture_tsc,
                    declared_tsc_hz: resumed.tsc_hz,
                    restore_tsc: resumed.tsc,
                    native_tsc_hz: resumed.tsc_hz,
                    downtime_ns: 0,
                    apic_hz,
                })
                .await?;
        }
        tracing::info!(
            reference_time,
            capture_tsc = contract.capture_tsc,
            downtime_ns = selected.measured_ns,
            source = ?selected.downtime.source,
            pairing_ns = resumed.pairing_ns,
            resumed_tsc = resumed.tsc,
            tsc_hz = resumed.tsc_hz,
            lineage_tsc_hz = contract.tsc_frequency_hz,
            restart_us = restarted.as_micros() as u64,
            total_us = started.elapsed().as_micros() as u64,
            "time ABI reference-time restore clock"
        );
        input.restore_record.send(RestoreTimeRecord {
            downtime_ns: selected.downtime.nanos,
            downtime_utc: selected.downtime.source == DowntimeSource::Utc,
            rate_deviation: 0,
            test_hooks: hooks.active(),
        });
        Ok(())
    }

    /// Takes the time ABI records of a capture, once `saved_state` holds the
    /// processors' state, before the memory is saved: takes the capture
    /// anchor, and on a backend whose time ran through the save (KVM), counts
    /// each VP's saved LAPIC timer down to it, so that the snapshot holds
    /// every timer as of the anchor ([`ReferenceTimeState::capture`]).
    pub(super) fn capture_reference_time(
        &mut self,
        saved_state: &mut SavedState,
    ) -> anyhow::Result<TimeCapture> {
        let state = self
            .inner
            .reference_time
            .as_mut()
            .context("a reference-time capture requires a reference-time partition")?;
        let backend = reference_time_backend(self.inner.partition.as_ref(), &state.hypervisor)?;
        let apic_hz = state.apic_hz;
        state.capture(backend, |anchor| {
            let unit = saved_state
                .units
                .iter_mut()
                .find(|unit| unit.name == super::PARTITION_UNIT_NAME)
                .context("the saved state holds no partition state")?;
            vmm_core::partition_unit::PartitionUnit::count_down_saved_timers(
                &mut unit.state,
                &virt::x86::vp::LapicAnchorClock {
                    anchor_tsc: anchor.tsc,
                    tsc_hz: anchor.tsc_hz,
                    apic_hz,
                },
            )
        })
    }

    /// Restarts guest time for a capture that rolls back, before the state
    /// units start: from a capture anchor that the capture took, the backend
    /// restarts reference time and the TSCs, and on a backend whose time runs
    /// (KVM), every VP's LAPIC state returns to its state as of the anchor, so
    /// that the guest sees the capture as a pause. A capture without an anchor
    /// changed no clock. Either way, the time samples report a disruption
    /// ([`ReferenceTimeState::roll_back`]).
    pub(super) async fn roll_back_reference_time(&mut self) -> anyhow::Result<()> {
        let Some(state) = self.inner.reference_time.as_mut() else {
            return Ok(());
        };
        let apic_hz = state.apic_hz;
        let backend = reference_time_backend(self.inner.partition.as_ref(), &state.hypervisor)?;
        let Some((taken, resumed)) = state.roll_back(backend)? else {
            return Ok(());
        };
        if let Some(lapics) = taken.lapics {
            self.inner
                .partition_unit
                .restore_anchored_lapics(
                    virt::x86::vp::LapicRestoreClock {
                        capture_tsc: taken.anchor.tsc,
                        declared_tsc_hz: resumed.tsc_hz,
                        restore_tsc: resumed.tsc,
                        native_tsc_hz: resumed.tsc_hz,
                        downtime_ns: 0,
                        apic_hz,
                    },
                    lapics,
                )
                .await?;
        }
        tracing::info!(
            reference_time = taken.anchor.reading.reference_time,
            tsc = taken.anchor.tsc,
            "time ABI reference-time rollback restarted time from the capture anchor"
        );
        Ok(())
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
pub(super) struct TimeSampleSourceResolver(pub Arc<dyn TimeSampleSource>);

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

/// The time ABI's source of time samples, which pairs the partition's
/// reference time with host UTC, and publishes the discipline of host UTC.
pub(super) struct ReferenceTimeClock {
    /// The partition, whose reference-time primitives read reference time.
    partition: Arc<dyn crate::partition::microvm::MicrovmPartition>,
    /// The publisher of the host fields.
    publisher: Mutex<HostClockPublisher>,
}

impl ReferenceTimeClock {
    /// Returns the clock of `partition`, with the test hooks `hooks`.
    fn new(
        partition: Arc<dyn crate::partition::microvm::MicrovmPartition>,
        hooks: &TimeAbiTestHooks,
    ) -> Self {
        Self {
            partition,
            publisher: Mutex::new(HostClockPublisher::new(
                virt::time_abi::host::host_clock_kind(),
                hooks,
            )),
        }
    }

    /// Records a disruption that the host clock readings cannot show: a
    /// rollback, which restarts reference time from where a capture stopped
    /// it.
    pub(super) fn disrupt(&self) {
        self.publisher.lock().disrupt();
    }
}

impl TimeSampleSource for ReferenceTimeClock {
    fn sample(&self) -> Option<HostTimeFields> {
        let backend = self.partition.reference_time()?;
        match self.publisher.lock().sample_reference(backend) {
            Ok(sample) => Some(host_fields(&sample)),
            Err(error) => {
                tracelimit::error_ratelimited!(
                    error = &error as &dyn std::error::Error,
                    "time ABI reference-time sample failed"
                );
                None
            }
        }
    }
}

/// The `mode` that the `time-abi` unit inspects: the time ABI keeps time
/// on the reference TSC page.
pub(super) const REFERENCE_TIME_MODE: &str = "reference-time";

/// What the time ABI's preflight established for a VM process, exposed
/// through inspect at `time-abi`: the backend, the CPU profile, and the
/// rates.
#[derive(Debug, Clone, Inspect)]
pub(super) struct ReferenceTimeReport {
    /// The backend.
    pub hypervisor: String,
    /// The CPU profile.
    pub cpu_profile: String,
    /// The partition's TSC rate, in Hz, which the frequency MSR reports.
    pub tsc_hz: u64,
    /// The TSC rate that the guest calibrated at its cold boot, in Hz: the
    /// partition's at a cold boot, and the snapshot's at a restore.
    pub lineage_tsc_hz: u64,
    /// The LAPIC timer rate, in Hz.
    pub apic_hz: u64,
}

/// The `time-abi` state unit, which only inspects the
/// [`ReferenceTimeReport`], for `--x-time-abi-verify` among others: the
/// guest's clocks are partition state, which the partition unit saves.
pub(super) struct ReferenceTimeUnit {
    pub report: ReferenceTimeReport,
}

impl InspectMut for ReferenceTimeUnit {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        req.respond()
            .field("mode", REFERENCE_TIME_MODE)
            .merge(&self.report);
    }
}

impl StateUnit for ReferenceTimeUnit {
    async fn start(&mut self) {}

    async fn stop(&mut self) {}

    async fn reset(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    async fn save(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
        Ok(None)
    }

    async fn restore(&mut self, _state: SavedStateBlob) -> Result<(), RestoreError> {
        Err(RestoreError::SavedStateNotSupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use virt::time_abi::HostTimeSample;
    use vm_topology::processor::VpIndex;

    /// A reference-time backend whose preflight and reads of reference time
    /// fail with `failure`, if any, and which otherwise reads a fixed
    /// reference time.
    struct ReferenceTimeStub(Option<TimeAbiCode>);

    impl ReferenceTimeBackend for ReferenceTimeStub {
        fn preflight(&self) -> Result<(), TimeAbiError> {
            self.0.map_or(Ok(()), |code| {
                Err(TimeAbiError::new(code, "intentional preflight failure"))
            })
        }

        fn read_reference_time(
            &self,
        ) -> Result<virt::time_abi::reftime::ReferenceTimeReading, TimeAbiError> {
            self.0.map_or_else(
                || {
                    Ok(virt::time_abi::reftime::ReferenceTimeReading {
                        reference_time: 123_456_789,
                        host: virt::time_abi::host::sample_host_time()?,
                        pairing_ns: 100,
                    })
                },
                |code| Err(TimeAbiError::new(code, "intentional read failure")),
            )
        }

        fn reference_basis(
            &self,
        ) -> Result<virt::time_abi::reftime::ReferenceTimeBasis, TimeAbiError> {
            Ok(virt::time_abi::reftime::ReferenceTimeBasis::HostRaw)
        }

        fn freezes_time(&self) -> bool {
            true
        }
    }

    /// A partition whose only primitives are a reference-time backend.
    struct ReferenceTimePartition(ReferenceTimeStub);

    impl crate::partition::microvm::MicrovmPartition for ReferenceTimePartition {
        fn reference_time(&self) -> Option<&dyn ReferenceTimeBackend> {
            Some(&self.0)
        }

        fn cpu_profile(&self) -> Option<&dyn virt::cpu_profile::CpuProfileBackend> {
            None
        }
    }

    // Test: Run the reference-time preflight on a passing backend, on a
    //       partition without the mode, and on a backend whose preflight
    //       fails.
    // Expected: Only the passing backend passes; a partition without the mode
    //       fails with E_REFTIME_UNSUPPORTED, naming the backend, and the
    //       failing one with its preflight's code.
    #[test]
    fn reference_time_preflight_refuses_other_backends() {
        let passing = ReferenceTimeStub(None);
        assert!(reference_time_preflight(Some(&passing), "kvm").is_ok());
        let error = reference_time_preflight(None, "kvm").err().unwrap();
        assert_eq!(error.code, TimeAbiCode::ReftimeUnsupported);
        assert!(error.message.contains("kvm backend"), "{}", error.message);
        let failing = ReferenceTimeStub(Some(TimeAbiCode::ReftimeClockUnstable));
        let error = reference_time_preflight(Some(&failing), "kvm")
            .err()
            .unwrap();
        assert_eq!(error.code, TimeAbiCode::ReftimeClockUnstable);
    }

    // Test: Take time samples of a reference-time partition, through the
    //       platform's resolved sample source, before and after a rollback,
    //       and of a partition whose backend cannot read reference time.
    // Expected: A sample pairs host UTC with the partition's reference time
    //       and the backend's pairing; the rollback counts as a disruption; a
    //       failed read leaves the time window empty.
    #[test]
    fn reference_time_samples_pair_host_utc_with_reference_time() {
        let clock = Arc::new(ReferenceTimeClock::new(
            Arc::new(ReferenceTimePartition(ReferenceTimeStub(None))),
            &TimeAbiTestHooks::default(),
        ));
        let ResolvedTimeSampleSource(source) = TimeSampleSourceResolver(clock.clone())
            .resolve(PlatformResource, ())
            .unwrap_or_else(|never| match never {});
        let sample = source.sample().unwrap();
        assert_eq!(sample.guest_clock, 123_456_789);
        assert_eq!(sample.pairing_ns, 100);
        assert_eq!(sample.disruption, 0);
        clock.disrupt();
        assert_eq!(source.sample().unwrap().disruption, 1);

        let failing = ReferenceTimeClock::new(
            Arc::new(ReferenceTimePartition(ReferenceTimeStub(Some(
                TimeAbiCode::ReftimeSet,
            )))),
            &TimeAbiTestHooks::default(),
        );
        assert_eq!(failing.sample(), None);
    }

    /// Returns the reference-time state of a two-VP partition of
    /// `hypervisor`, whose guest calibrated its TSC at 2.1 GHz, before any
    /// capture.
    fn test_reference_time_state(hypervisor: &str) -> ReferenceTimeState {
        let profile = PartitionProfile::pinned("intel.icelake-sp.v1").unwrap();
        let effective_cpuid = Arc::new(
            virt::cpu_profile::cpuid::effective_cpuid(
                &profile,
                &vm_topology::processor::TopologyBuilder::new_x86()
                    .x2apic(vm_topology::processor::x86::X2ApicState::Supported)
                    .build(2)
                    .unwrap(),
                &virt::time_abi::reftime::hypervisor_cpuid_leaves(2),
            )
            .unwrap(),
        );
        ReferenceTimeState {
            hypervisor: hypervisor.to_owned(),
            profile,
            effective_cpuid,
            lineage_tsc_hz: 2_100_000_000,
            apic_hz: virt::time_abi::rate::LAPIC_HZ_HYPERV,
            clock: Arc::new(ReferenceTimeClock::new(
                Arc::new(ReferenceTimePartition(ReferenceTimeStub(None))),
                &TimeAbiTestHooks::default(),
            )),
            generation: 4,
            hooks: TimeAbiTestHooks::default(),
            anchor: None,
            report: ReferenceTimeReport {
                hypervisor: hypervisor.to_owned(),
                cpu_profile: "intel.icelake-sp.v1".to_owned(),
                tsc_hz: 2_100_000_000,
                lineage_tsc_hz: 2_100_000_000,
                apic_hz: virt::time_abi::rate::LAPIC_HZ_HYPERV,
            },
            unit: None,
        }
    }

    #[test]
    fn reference_time_unit_inspects_its_mode_and_report() {
        let mut unit = ReferenceTimeUnit {
            report: test_reference_time_state("kvm").report,
        };
        let mut inspection = inspect::inspect("", &mut unit);
        futures::executor::block_on(inspection.resolve());
        let inspect::Node::Dir(entries) = inspection.results() else {
            panic!("the unit inspects as a directory");
        };
        let mode = entries
            .iter()
            .find(|entry| entry.name == "mode")
            .map(|entry| &entry.node);
        assert!(
            matches!(mode, Some(inspect::Node::Value(value)) if value.to_string().contains(REFERENCE_TIME_MODE)),
            "{entries:?}"
        );
        let names: Vec<_> = entries.iter().map(|entry| entry.name.as_str()).collect();
        for name in [
            "hypervisor",
            "cpu_profile",
            "tsc_hz",
            "lineage_tsc_hz",
            "apic_hz",
        ] {
            assert!(names.contains(&name), "{names:?}");
        }
        let saved = futures::executor::block_on(unit.save()).unwrap();
        assert!(saved.is_none(), "the unit saves nothing");
    }

    /// Returns a capture anchor that read `R_c` with host time, and `T_c` at
    /// another TSC rate than the guest calibrated at.
    fn test_anchor() -> ReferenceTimeAnchor {
        ReferenceTimeAnchor {
            reading: virt::time_abi::reftime::ReferenceTimeReading {
                reference_time: 55_555,
                host: HostTimeSample {
                    utc_ns: 1_700_000_000_000_000_000,
                    monotonic_ns: 99_000_000_000,
                },
                pairing_ns: 3_000,
            },
            tsc: 777_777,
            tsc_hz: 2_000_000_000,
        }
    }

    // Test: Take the time ABI records of a reference-time capture whose
    //       anchor read R_c with host time, for a guest that calibrated its TSC
    //       at another rate than the capturing host's.
    // Expected: The contract records R_c, the anchor's TSC and host time,
    //       the lineage's TSC rate, and 0 in the TSC rate tolerance and the
    //       VM-time cut, which only the former raw-TSC mode used.
    #[test]
    fn reference_time_capture_records_r_c() {
        let records = test_reference_time_state("mshv")
            .capture_records(&test_anchor())
            .unwrap();
        let contract = &records.time;
        assert_eq!(contract.reference_time, Some(55_555));
        assert_eq!(contract.capture_tsc, 777_777);
        assert_eq!(contract.capture_utc_ns, 1_700_000_000_000_000_000);
        assert_eq!(contract.capture_monotonic_ns, 99_000_000_000);
        assert_eq!(contract.tsc_frequency_hz, 2_100_000_000);
        assert_eq!(
            contract.apic_frequency_hz,
            virt::time_abi::rate::LAPIC_HZ_HYPERV
        );
        assert_eq!(contract.tsc_tolerance_ppm, 0);
        assert_eq!(contract.vm_time_cut_to_anchor_ns, 0);
        assert_eq!(contract.capture_generation, 4);
        assert_eq!(records.cpu_profile.id, "intel.icelake-sp.v1");
    }

    /// A reference-time backend that takes [`test_anchor`] and records each
    /// restart of reference time, whose time stands still while the VPs are
    /// stopped if `freezes_time`.
    struct AnchoringStub {
        freezes_time: bool,
        resumed: Mutex<Vec<ResumeFrom>>,
    }

    impl AnchoringStub {
        fn new(freezes_time: bool) -> Self {
            Self {
                freezes_time,
                resumed: Mutex::new(Vec::new()),
            }
        }
    }

    impl ReferenceTimeBackend for AnchoringStub {
        fn preflight(&self) -> Result<(), TimeAbiError> {
            Ok(())
        }

        fn capture_anchor(&self) -> Result<ReferenceTimeAnchor, TimeAbiError> {
            Ok(test_anchor())
        }

        fn resume_time(&self, from: &ResumeFrom) -> Result<ReferenceTimeResumed, TimeAbiError> {
            self.resumed.lock().push(*from);
            Ok(ReferenceTimeResumed {
                host: virt::time_abi::host::sample_host_time()?,
                pairing_ns: 100,
                tsc: from.tsc + 1_000,
                tsc_hz: 2_000_000_000,
            })
        }

        fn freezes_time(&self) -> bool {
            self.freezes_time
        }
    }

    // Test: On a backend whose time runs through a capture (KVM), roll back a
    //       capture that failed before its anchor, one whose count-down of
    //       the saved LAPIC timers failed after the backend read the anchor,
    //       and one that took its anchor, twice; then take an anchor on a
    //       backend whose time stands still (MSHV and WHP), and roll back.
    // Expected: Only the first rollback of a capture that took its anchor
    //       restarts time, from R_c and T_c at the native rate, and returns
    //       the APIC states that the count-down took; every rollback reports
    //       a disruption to the time samples. A backend whose time stands
    //       still counts no timer down.
    #[test]
    fn rollback_restarts_time_only_from_a_taken_anchor() {
        let running = AnchoringStub::new(false);
        let mut state = test_reference_time_state("kvm");
        assert!(state.roll_back(&running).unwrap().is_none());
        state
            .capture(&running, |_| {
                anyhow::bail!("intentional count-down failure")
            })
            .unwrap_err();
        assert!(state.roll_back(&running).unwrap().is_none());
        assert!(running.resumed.lock().is_empty());

        let records = state
            .capture(&running, |anchor| {
                assert_eq!(*anchor, test_anchor());
                Ok(vec![(
                    VpIndex::BSP,
                    virt::x86::vp::Apic {
                        apic_base: 0xfee0_0900,
                        registers: [0; 64],
                        auto_eoi: [0; 8],
                    },
                )])
            })
            .unwrap();
        assert_eq!(records.time.reference_time, Some(55_555));
        let (taken, resumed) = state.roll_back(&running).unwrap().unwrap();
        assert_eq!(taken.anchor, test_anchor());
        assert_eq!(taken.lapics.map(|lapics| lapics.len()), Some(1));
        assert_eq!(resumed.tsc, 778_777);
        assert_eq!(
            *running.resumed.lock(),
            [ResumeFrom {
                reference_time: 55_555,
                tsc: 777_777,
                tsc_rate_offset_ppm: 0,
                invalidate_page: false,
            }]
        );
        assert!(state.roll_back(&running).unwrap().is_none());
        assert_eq!(running.resumed.lock().len(), 1);
        assert_eq!(state.clock.sample().unwrap().disruption, 4);

        let frozen = AnchoringStub::new(true);
        let mut state = test_reference_time_state("whp");
        state
            .capture(&frozen, |_| panic!("a frozen capture counts no timer down"))
            .unwrap();
        let (taken, _) = state.roll_back(&frozen).unwrap().unwrap();
        assert!(taken.lapics.is_none());
        assert_eq!(frozen.resumed.lock().len(), 1);
    }
}

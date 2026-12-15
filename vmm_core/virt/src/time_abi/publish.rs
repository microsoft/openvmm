// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The host's side of a time sample under the time ABI: host UTC paired with
//! the partition's reference time, and the discipline of host UTC, which the
//! VMM publishes so that the guest applies the host's clock correction
//! instead of estimating it.

use super::TimeAbiError;
use super::TimeAbiTestHooks;
use super::host::HostClockBasis;
use super::host::HostClockDiscipline;
use super::host::HostClockKind;
use super::host::HostClockStatus;
use super::host::HostTimeSample;
use super::host::SCALED_PPM;
use super::reftime::ReferenceTimeBackend;
use super::reftime::ReferenceTimeBasis;
use super::reftime::ReferenceTimeReading;

/// One, in parts per million scaled by 2^16.
const ONE: i128 = SCALED_PPM as i128 * 1_000_000;

/// A change of host UTC or of the host's suspended time at least this large,
/// in nanoseconds, beyond what the host's correction explains, is a
/// disruption.
pub const DISRUPTION_THRESHOLD_NS: u64 = 1_000_000;

/// How far the correction of a host clock that does not follow host UTC's
/// rate may change between two samples, in parts per million: Linux's limit
/// of a frequency correction.
const CORRECTION_CHANGE_PPM: i128 = 500;

/// The rounding of a published correction and of the host's conversion of
/// the TSC to time, in parts per million scaled by 2^16: one part per
/// billion.
pub const CORRECTION_ROUNDING: u64 = 66;

/// The host's fields of a time sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishedSample {
    /// Host UTC, in nanoseconds since the Unix epoch, after the test hooks.
    pub utc_ns: u64,
    /// The partition's reference time at the instant of `utc_ns`, in 100 ns
    /// units.
    pub guest_clock: u64,
    /// The most the instants of `guest_clock` and `utc_ns` can differ, in
    /// nanoseconds.
    pub pairing_ns: u64,
    /// The status of host UTC.
    pub status: HostClockStatus,
    /// A counter that changes when host UTC steps, when the host resumes
    /// from a suspension, and when reference time does not run on from the
    /// last sample, as when a rollback resumes it from where a capture
    /// stopped it.
    pub disruption: u32,
    /// How fast host UTC runs against reference time, minus one, in parts
    /// per million scaled by 2^16.
    pub correction: i64,
    /// A bound on the error of `correction`, in parts per million scaled by
    /// 2^16, unless the host's clock may not follow reference time.
    pub correction_bound: Option<u64>,
    /// The time service's bound on the error of host UTC, in microseconds.
    pub max_error_us: Option<u64>,
}

/// Returns how fast host UTC runs against reference time, minus one, in
/// parts per million scaled by 2^16, rounded to the nearest, for a host whose
/// UTC runs `host_correction` faster than its uncorrected clock, which
/// reference time counts, and whose published UTC the rate hook makes run
/// `rate_offset_ppm` faster still: `(1 + host_correction) * (1 +
/// rate_offset) - 1`.
pub fn sample_correction(host_correction: i64, rate_offset_ppm: i32) -> i64 {
    let million = 1_000_000;
    let numerator = (ONE + i128::from(host_correction)) * (million + i128::from(rate_offset_ppm))
        - ONE * million;
    let rounded = if numerator >= 0 {
        (numerator + million / 2) / million
    } else {
        (numerator - million / 2) / million
    };
    rounded.clamp(i64::MIN.into(), i64::MAX.into()) as i64
}

/// Returns a bound on the error of the correction of a time sample, in parts
/// per million scaled by 2^16, for a host that derives UTC from `host` and a
/// partition whose reference time counts `reference`, or `None` if the
/// host's clock may not follow reference time.
///
/// KVM's clock counts the clocksource of host UTC, so only the rounding
/// remains. The hypervisor's reference time counts the TSC at the
/// hypervisor's rate, which a host whose UTC the hypervisor's TSC rate drives
/// shares, and which a host kernel that calibrates the TSC itself knows to
/// the kHz.
pub fn reference_correction_bound(
    host: HostClockBasis,
    reference: ReferenceTimeBasis,
) -> Option<u64> {
    match (host, reference) {
        (HostClockBasis::Other, _) => None,
        (_, ReferenceTimeBasis::HostRaw)
        | (HostClockBasis::HypervisorTsc, ReferenceTimeBasis::Hypervisor { .. }) => {
            Some(CORRECTION_ROUNDING)
        }
        (HostClockBasis::KernelTsc, ReferenceTimeBasis::Hypervisor { tsc_hz }) => {
            let khz = (1_000 * ONE as u128).div_ceil(u128::from(tsc_hz.max(1)));
            Some(u64::try_from(khz).unwrap_or(u64::MAX) + CORRECTION_ROUNDING)
        }
    }
}

/// The host clock readings that the disruption check compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClockMarks {
    utc_ns: u64,
    monotonic_ns: u64,
    suspended_ns: u64,
    correction: i64,
}

/// Returns whether host UTC stepped, or the host was suspended, between the
/// readings `last` and `now` of a host whose monotonic clock is `clock`.
fn disrupted(last: &ClockMarks, now: &ClockMarks, clock: HostClockKind) -> bool {
    let threshold = i128::from(DISRUPTION_THRESHOLD_NS);
    if now.suspended_ns.abs_diff(last.suspended_ns) >= DISRUPTION_THRESHOLD_NS {
        return true;
    }
    let Some(elapsed) = now.monotonic_ns.checked_sub(last.monotonic_ns) else {
        return true;
    };
    let elapsed = i128::from(elapsed);
    let utc_elapsed = i128::from(now.utc_ns) - i128::from(last.utc_ns);
    let (expected, tolerance) = if clock.follows_utc_rate() {
        (elapsed, threshold)
    } else {
        // The host corrects UTC but not the monotonic clock, and the
        // correction may have changed since the last sample.
        (
            elapsed + elapsed * i128::from(now.correction) / ONE,
            threshold + elapsed * CORRECTION_CHANGE_PPM / 1_000_000,
        )
    };
    (utc_elapsed - expected).abs() >= tolerance
}

/// Publishes the host's side of the time samples of one VM process.
#[derive(Debug)]
pub struct HostClockPublisher {
    /// The host monotonic clock that the readings carry.
    clock: HostClockKind,
    /// The `utc-offset-ms` hook, in nanoseconds.
    utc_offset_ns: i128,
    /// The `host-rate-offset-ppm` hook.
    rate_offset_ppm: i32,
    /// The host UTC of the first sample, from which the rate hook skews
    /// published UTC.
    skew_origin_ns: Option<u64>,
    /// The readings of the last sample.
    last: Option<ClockMarks>,
    /// The disruption counter.
    disruption: u32,
}

impl HostClockPublisher {
    /// Returns a publisher for a host whose monotonic clock is `clock`, with
    /// the test hooks `hooks`.
    pub fn new(clock: HostClockKind, hooks: &TimeAbiTestHooks) -> Self {
        Self {
            clock,
            utc_offset_ns: i128::from(hooks.utc_offset_ms) * 1_000_000,
            rate_offset_ppm: hooks.host_rate_offset_ppm,
            skew_origin_ns: None,
            last: None,
            disruption: 0,
        }
    }

    /// Records a disruption that the host clock readings cannot show, such
    /// as a rollback, which resumes reference time from where a capture
    /// stopped it.
    pub fn disrupt(&mut self) {
        self.disruption = self.disruption.wrapping_add(1);
    }

    /// Returns the host's fields of a time sample from `reading`, reference
    /// time paired with host time, on a host whose
    /// UTC `discipline` disciplines and which has been suspended for
    /// `suspended_ns`, for a partition whose reference time counts `basis`.
    ///
    /// Reference time runs at the uncorrected rate of a clock that host UTC
    /// counts too, so the correction is the host's own, after the rate hook.
    pub fn publish_reference(
        &mut self,
        reading: &ReferenceTimeReading,
        discipline: &HostClockDiscipline,
        suspended_ns: u64,
        basis: ReferenceTimeBasis,
    ) -> PublishedSample {
        let utc_ns = self.publish_utc(&reading.host, suspended_ns, discipline);
        PublishedSample {
            utc_ns,
            guest_clock: reading.reference_time,
            pairing_ns: reading.pairing_ns,
            status: discipline.status,
            disruption: self.disruption,
            correction: sample_correction(discipline.correction, self.rate_offset_ppm),
            correction_bound: reference_correction_bound(discipline.basis, basis),
            max_error_us: discipline.max_error_us,
        }
    }

    /// Takes the host's fields of a time sample now: reads `backend`'s
    /// reference time with host time, and the discipline of host UTC.
    pub fn sample_reference(
        &mut self,
        backend: &dyn ReferenceTimeBackend,
    ) -> Result<PublishedSample, TimeAbiError> {
        let reading = backend.read_reference_time()?;
        let basis = backend.reference_basis()?;
        Ok(self.publish_reference(
            &reading,
            &super::host::host_clock_discipline(),
            super::host::host_suspended_ns()?,
            basis,
        ))
    }

    /// Returns host UTC of `time`, after the test hooks, for a sample, and
    /// records a disruption when host UTC stepped, or the host was suspended,
    /// since the last sample.
    fn publish_utc(
        &mut self,
        time: &HostTimeSample,
        suspended_ns: u64,
        discipline: &HostClockDiscipline,
    ) -> u64 {
        let marks = ClockMarks {
            utc_ns: time.utc_ns,
            monotonic_ns: time.monotonic_ns,
            suspended_ns,
            correction: discipline.correction,
        };
        if let Some(last) = self.last.replace(marks)
            && disrupted(&last, &marks, self.clock)
        {
            self.disrupt();
        }
        let utc_ns = time.utc_ns;
        let origin = *self.skew_origin_ns.get_or_insert(utc_ns);
        let skew = (i128::from(utc_ns) - i128::from(origin)) * i128::from(self.rate_offset_ppm)
            / 1_000_000;
        (i128::from(utc_ns) + skew + self.utc_offset_ns).clamp(1, u64::MAX.into()) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PPM: i64 = SCALED_PPM;

    fn discipline(correction: i64) -> HostClockDiscipline {
        HostClockDiscipline {
            status: HostClockStatus::Synchronized,
            correction,
            max_error_us: Some(1_500),
            basis: HostClockBasis::KernelTsc,
        }
    }

    #[test]
    fn corrections_fold_the_hook() {
        assert_eq!(sample_correction(0, 0), 0);
        assert_eq!(sample_correction(-12 * PPM, 0), -12 * PPM);
        // The hook multiplies: (1 + 100 ppm)(1 + 200 ppm) - 1.
        assert_eq!(sample_correction(100 * PPM, 200), 300 * PPM + 1_311);
        assert_eq!(sample_correction(0, -50), -50 * PPM);
        // Linux's widest tick and Windows' adjustments stay in range.
        assert_eq!(sample_correction(100_000 * PPM, 0), 100_000 * PPM);
    }

    fn reference_reading(utc_ns: u64, monotonic_ns: u64) -> ReferenceTimeReading {
        ReferenceTimeReading {
            reference_time: 12_345_678,
            host: HostTimeSample {
                utc_ns,
                monotonic_ns,
            },
            pairing_ns: 150,
        }
    }

    /// Publishes a sample of KVM's clock, which reference time counts, read
    /// at host UTC `utc_ns` and host monotonic time `monotonic_ns`, on a host
    /// whose UTC a time service corrects by `correction` and which has been
    /// suspended for `suspended_ns`.
    fn publish(
        publisher: &mut HostClockPublisher,
        utc_ns: u64,
        monotonic_ns: u64,
        correction: i64,
        suspended_ns: u64,
    ) -> PublishedSample {
        publisher.publish_reference(
            &reference_reading(utc_ns, monotonic_ns),
            &discipline(correction),
            suspended_ns,
            ReferenceTimeBasis::HostRaw,
        )
    }

    // Test: Publish samples on hosts whose UTC a time service corrects by 25
    //       ppm, with a rate hook of 100 ppm, for KVM's clock and for the
    //       hypervisor's reference time, then after a step of host UTC.
    // Expected: A sample pairs host UTC with the reading's reference time and
    //       pairing. Its correction is the host's own, after the hook,
    //       whatever the reference time counts, and its bound only the
    //       rounding unless the hypervisor's rate and the host kernel's TSC
    //       calibration differ, by up to one kHz. The step is a disruption.
    #[test]
    fn reference_samples_pair_utc_with_reference_time() {
        let hooks = TimeAbiTestHooks {
            host_rate_offset_ppm: 100,
            ..Default::default()
        };
        let mut publisher = HostClockPublisher::new(HostClockKind::LinuxBoottime, &hooks);
        let start = 1_700_000_000_000_000_000;
        let sample = publish(&mut publisher, start, 5_000, 25 * PPM, 0);
        assert_eq!(
            sample,
            PublishedSample {
                utc_ns: start,
                guest_clock: 12_345_678,
                pairing_ns: 150,
                status: HostClockStatus::Synchronized,
                disruption: 0,
                // (1 + 25 ppm)(1 + 100 ppm) - 1.
                correction: 125 * PPM + 164,
                correction_bound: Some(CORRECTION_ROUNDING),
                max_error_us: Some(1_500),
            }
        );

        let hypervisor = ReferenceTimeBasis::Hypervisor {
            tsc_hz: 2_621_440_000,
        };
        let sample = publisher.publish_reference(
            &reference_reading(start + 1_000_000_000, 1_000_005_000),
            &discipline(25 * PPM),
            0,
            hypervisor,
        );
        assert_eq!(sample.disruption, 0);
        // The host kernel's TSC calibration and the hypervisor's rate: one
        // kHz of 2.62144 GHz is 0.381... ppm, or 25,000 scaled units.
        assert_eq!(sample.correction_bound, Some(25_000 + CORRECTION_ROUNDING));
        assert_eq!(
            reference_correction_bound(HostClockBasis::HypervisorTsc, hypervisor),
            Some(CORRECTION_ROUNDING)
        );
        assert_eq!(
            reference_correction_bound(HostClockBasis::HypervisorTsc, ReferenceTimeBasis::HostRaw),
            Some(CORRECTION_ROUNDING)
        );
        assert_eq!(
            reference_correction_bound(HostClockBasis::Other, ReferenceTimeBasis::HostRaw),
            None
        );

        let stepped = publisher.publish_reference(
            &reference_reading(start + 3_000_000_000, 2_000_005_000),
            &discipline(25 * PPM),
            0,
            hypervisor,
        );
        assert_eq!(stepped.disruption, 1);
    }

    #[test]
    fn linux_steps_and_suspensions_are_disruptions() {
        fn disruption(
            publisher: &mut HostClockPublisher,
            utc_ns: u64,
            monotonic_ns: u64,
            suspended_ns: u64,
        ) -> u32 {
            publish(publisher, utc_ns, monotonic_ns, 25 * PPM, suspended_ns).disruption
        }

        let mut publisher =
            HostClockPublisher::new(HostClockKind::LinuxBoottime, &TimeAbiTestHooks::default());
        let p = &mut publisher;
        let start = 1_700_000_000_000_000_000;
        assert_eq!(disruption(p, start, 1_000_000_000, 0), 0);
        // Both clocks advance together, whatever the correction.
        assert_eq!(disruption(p, start + 64_000_000_000, 65_000_000_000, 0), 0);
        // A step just under the threshold, then one at it.
        assert_eq!(
            disruption(p, start + 128_000_999_999, 129_000_000_000, 0),
            0
        );
        assert_eq!(
            disruption(p, start + 192_001_999_999, 193_000_000_000, 0),
            1
        );
        // A suspension of 30 s advances both clocks and the suspended time.
        assert_eq!(
            disruption(p, start + 286_001_999_999, 287_000_000_000, 30_000_000_000),
            2
        );
        // A monotonic clock that goes backwards is a disruption too.
        assert_eq!(
            disruption(p, start + 286_001_999_999, 286_000_000_000, 30_000_000_000),
            3
        );
        p.disrupt();
        assert_eq!(
            disruption(p, start + 287_001_999_999, 287_000_000_000, 30_000_000_000),
            4
        );
    }

    #[test]
    fn windows_utc_may_run_at_its_correction() {
        let mut publisher = HostClockPublisher::new(
            HostClockKind::WindowsInterruptTime,
            &TimeAbiTestHooks::default(),
        );
        let start = 1_700_000_000_000_000_000;
        let mut disruption = |utc_ns, monotonic_ns, correction| {
            publish(&mut publisher, utc_ns, monotonic_ns, correction, 0).disruption
        };
        assert_eq!(disruption(start, 1_000_000_000, 100 * PPM), 0);
        // 64 s of interrupt time at a correction of 100 ppm: 6.4 ms more UTC.
        assert_eq!(
            disruption(start + 64_006_400_000, 65_000_000_000, 100 * PPM),
            0
        );
        // Within the 32 ms that a correction change could explain.
        assert_eq!(disruption(start + 128_030_000_000, 129_000_000_000, 0), 0);
        // A 40 ms step is not.
        assert_eq!(disruption(start + 192_070_000_000, 193_000_000_000, 0), 1);
    }

    #[test]
    fn hooks_offset_and_skew_published_utc() {
        let hooks = TimeAbiTestHooks {
            utc_offset_ms: -5,
            host_rate_offset_ppm: 250,
            ..Default::default()
        };
        let mut publisher = HostClockPublisher::new(HostClockKind::LinuxBoottime, &hooks);
        let start = 1_700_000_000_000_000_000;
        let first = publish(&mut publisher, start, 1_000_000_000, 0, 0);
        assert_eq!(first.utc_ns, start - 5_000_000);
        assert_eq!(first.correction, 250 * PPM);
        // 100 s later, published UTC is 25 ms further ahead, and the skew is
        // no disruption.
        let later = publish(
            &mut publisher,
            start + 100_000_000_000,
            101_000_000_000,
            0,
            0,
        );
        assert_eq!(
            later.utc_ns,
            start + 100_000_000_000 + 25_000_000 - 5_000_000
        );
        assert_eq!(later.disruption, 0);
    }

    #[test]
    fn published_utc_is_never_zero() {
        let hooks = TimeAbiTestHooks {
            utc_offset_ms: -10,
            ..Default::default()
        };
        let mut publisher = HostClockPublisher::new(HostClockKind::LinuxBoottime, &hooks);
        let sample = publish(&mut publisher, 1_000, 0, 0, 0);
        assert_eq!(sample.utc_ns, 1);
    }
}

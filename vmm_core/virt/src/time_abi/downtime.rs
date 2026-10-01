// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Downtime selection.

use super::HostIdentity;
use super::HostTimeSample;
use super::TimeAbiTestHooks;

/// The smallest disagreement between the UTC delta and a monotonic downtime
/// that is reported as a host wall-clock step.
pub const HOST_WALL_CLOCK_STEP_NS: u64 = 1_000_000_000;

/// What capture recorded at the capture anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureTimeRecord {
    /// `T_c`, the guest TSC of VP 0.
    pub tsc: u64,
    /// The host clocks.
    pub sample: HostTimeSample,
    /// The host and boot identities.
    pub identity: HostIdentity,
}

/// The source of a downtime measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DowntimeSource {
    /// Host monotonic time on the same host boot.
    HostMonotonic,
    /// The host UTC delta.
    Utc,
}

/// A selected downtime `D`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Downtime {
    /// `D`, in nanoseconds.
    pub nanos: u64,
    /// The source `D` came from.
    pub source: DowntimeSource,
    /// On the monotonic path, the UTC delta minus the monotonic delta when
    /// it exceeds [`HOST_WALL_CLOCK_STEP_NS`] in magnitude: the host
    /// wall clock was stepped. It is logged and does not change `D`.
    pub host_wall_clock_step_ns: Option<i64>,
}

/// The downtime of a restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceDowntime {
    /// `D`, in nanoseconds, which is negative when host UTC moved back between
    /// the hosts, saturated at the bounds of `i64`, almost 300 years.
    pub measured_ns: i64,
    /// The downtime that the restore packet carries: `max(D, 0)`, with its
    /// source.
    pub downtime: Downtime,
}

/// Selects the downtime of a restore, from the capture record to the
/// destination sample `now`, without bounds: `D` moves no clock that the VMM
/// keeps, so any `D` restores, and the guest adds `max(D, 0)` to its clocks.
///
/// Host monotonic time is used iff the host identity, boot identity, and
/// clock kind all match and no test hook forces UTC; otherwise the UTC delta
/// is used. Test hooks apply as specified: `utc_offset_ms` to the destination
/// UTC reading and `downtime_add_s` to `D`.
pub fn select_reference_downtime(
    capture: &CaptureTimeRecord,
    destination: &HostIdentity,
    now: &HostTimeSample,
    hooks: &TimeAbiTestHooks,
) -> ReferenceDowntime {
    let (source, downtime, host_wall_clock_step_ns) =
        measure_downtime(capture, destination, now, hooks);
    ReferenceDowntime {
        measured_ns: downtime.clamp(i64::MIN.into(), i64::MAX.into()) as i64,
        downtime: Downtime {
            nanos: downtime.clamp(0, u64::MAX.into()) as u64,
            source,
            host_wall_clock_step_ns,
        },
    }
}

/// Selects the downtime source and measures `D`, which can be negative, from
/// the capture record to the destination sample `now`, after the test hooks,
/// with the step of host UTC that the monotonic source reveals.
fn measure_downtime(
    capture: &CaptureTimeRecord,
    destination: &HostIdentity,
    now: &HostTimeSample,
    hooks: &TimeAbiTestHooks,
) -> (DowntimeSource, i128, Option<i64>) {
    let utc_now = i128::from(now.utc_ns) + i128::from(hooks.utc_offset_ms) * 1_000_000;
    let utc_delta = utc_now - i128::from(capture.sample.utc_ns);
    let same_boot = capture.identity.host_id == destination.host_id
        && capture.identity.boot_id == destination.boot_id
        && capture.identity.clock == destination.clock
        && !hooks.boot_id_mismatch;

    let (source, measured, host_wall_clock_step_ns) = if same_boot && !hooks.force_utc_downtime {
        let delta = i128::from(now.monotonic_ns) - i128::from(capture.sample.monotonic_ns);
        let step = utc_delta - delta;
        let step = (step.unsigned_abs() > u128::from(HOST_WALL_CLOCK_STEP_NS))
            .then(|| i64::try_from(step).unwrap_or(if step < 0 { i64::MIN } else { i64::MAX }));
        (DowntimeSource::HostMonotonic, delta, step)
    } else {
        (DowntimeSource::Utc, utc_delta, None)
    };

    let downtime = measured + i128::from(hooks.downtime_add_s) * 1_000_000_000;
    (source, downtime, host_wall_clock_step_ns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time_abi::HostClockKind;

    const SECOND: u64 = 1_000_000_000;

    fn identity(host: u8, boot: u8) -> HostIdentity {
        HostIdentity {
            host_id: [host; 16],
            boot_id: [boot; 16],
            clock: HostClockKind::LinuxBoottime,
        }
    }

    fn capture() -> CaptureTimeRecord {
        CaptureTimeRecord {
            tsc: 1_000,
            sample: HostTimeSample {
                utc_ns: 1_700_000_000 * SECOND,
                monotonic_ns: 100 * SECOND,
            },
            identity: identity(1, 1),
        }
    }

    fn after(seconds_utc: u64, seconds_monotonic: u64) -> HostTimeSample {
        let capture = capture();
        HostTimeSample {
            utc_ns: capture.sample.utc_ns + seconds_utc * SECOND,
            monotonic_ns: capture.sample.monotonic_ns + seconds_monotonic * SECOND,
        }
    }

    fn select(
        destination: &HostIdentity,
        now: &HostTimeSample,
        hooks: &TimeAbiTestHooks,
    ) -> Downtime {
        select_reference_downtime(&capture(), destination, now, hooks).downtime
    }

    #[test]
    fn same_boot_uses_host_monotonic_time() {
        let downtime = select(&identity(1, 1), &after(7, 5), &Default::default());
        assert_eq!(
            downtime,
            Downtime {
                nanos: 5 * SECOND,
                source: DowntimeSource::HostMonotonic,
                host_wall_clock_step_ns: Some(2 * SECOND as i64),
            }
        );
        let downtime = select(&identity(1, 1), &after(6, 5), &Default::default());
        assert_eq!(downtime.host_wall_clock_step_ns, None);
    }

    #[test]
    fn any_identity_difference_uses_utc() {
        let mut other_clock = identity(1, 1);
        other_clock.clock = HostClockKind::WindowsInterruptTime;
        for destination in [identity(2, 1), identity(1, 2), other_clock] {
            let downtime = select(&destination, &after(7, 0), &Default::default());
            assert_eq!(downtime.source, DowntimeSource::Utc);
            assert_eq!(downtime.nanos, 7 * SECOND);
            assert_eq!(downtime.host_wall_clock_step_ns, None);
        }
    }

    #[test]
    fn hooks_force_utc() {
        for hooks in [
            TimeAbiTestHooks {
                force_utc_downtime: true,
                ..Default::default()
            },
            TimeAbiTestHooks {
                boot_id_mismatch: true,
                ..Default::default()
            },
        ] {
            let downtime = select(&identity(1, 1), &after(7, 5), &hooks);
            assert_eq!(downtime.source, DowntimeSource::Utc);
            assert_eq!(downtime.nanos, 7 * SECOND);
        }
    }

    #[test]
    fn utc_offset_hook_applies_to_utc() {
        let hooks = TimeAbiTestHooks {
            utc_offset_ms: 1_500,
            ..Default::default()
        };
        let downtime = select(&identity(2, 2), &after(5, 0), &hooks);
        assert_eq!(downtime.nanos, 6_500_000_000);
    }

    // Test: Select the downtime where host UTC moved back between two hosts,
    //       or host monotonic time on one host boot, and where it exceeds 365
    //       days, also through the downtime-add-s hook.
    // Expected: No downtime fails. A negative one is measured as it is and
    //       carried as zero, and a long one as it is.
    #[test]
    fn downtime_has_no_bounds() {
        let mut now = after(0, 0);
        now.utc_ns -= 3 * SECOND;
        let downtime =
            select_reference_downtime(&capture(), &identity(2, 2), &now, &Default::default());
        assert_eq!(downtime.measured_ns, -3 * SECOND as i64);
        assert_eq!(
            downtime.downtime,
            Downtime {
                nanos: 0,
                source: DowntimeSource::Utc,
                host_wall_clock_step_ns: None,
            }
        );
        let mut now = after(0, 0);
        now.monotonic_ns -= 1;
        let downtime =
            select_reference_downtime(&capture(), &identity(1, 1), &now, &Default::default());
        assert_eq!(downtime.measured_ns, -1);
        assert_eq!(downtime.downtime.nanos, 0);

        let year = 400 * 24 * 60 * 60;
        let downtime = select_reference_downtime(
            &capture(),
            &identity(1, 1),
            &after(year, year),
            &Default::default(),
        );
        assert_eq!(downtime.measured_ns, (year * SECOND) as i64);
        assert_eq!(downtime.downtime.nanos, year * SECOND);
        assert_eq!(downtime.downtime.source, DowntimeSource::HostMonotonic);

        let hooks = TimeAbiTestHooks {
            downtime_add_s: year,
            ..Default::default()
        };
        assert_eq!(
            select(&identity(1, 1), &after(5, 5), &hooks).nanos,
            (year + 5) * SECOND
        );
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The plausible TSC rates and the LAPIC rate rule.

use super::TimeAbiCode;
use super::TimeAbiError;

/// The lowest plausible TSC rate.
pub const MIN_TSC_HZ: u64 = 500_000_000;
/// The highest plausible TSC rate.
pub const MAX_TSC_HZ: u64 = 10_000_000_000;
/// The LAPIC timer rate on KVM.
pub const LAPIC_HZ_KVM: u64 = 1_000_000_000;
/// The LAPIC timer rate on MSHV and WHP.
pub const LAPIC_HZ_HYPERV: u64 = 200_000_000;
/// The largest LAPIC divide-configuration value.
pub const MAX_LAPIC_DIVIDE: u32 = 128;

/// Returns the LAPIC timer rate of the backend with hypervisor ID
/// `hypervisor` (`kvm`, `mshv`, or `whp`).
pub fn backend_lapic_hz(hypervisor: &str) -> Result<u64, TimeAbiError> {
    match hypervisor {
        "kvm" => Ok(LAPIC_HZ_KVM),
        "mshv" | "whp" => Ok(LAPIC_HZ_HYPERV),
        _ => Err(TimeAbiError::new(
            TimeAbiCode::LapicRateUnavailable,
            format!("backend '{hypervisor}' has no time ABI LAPIC rate"),
        )),
    }
}

/// Checks a backend's reported LAPIC rate against its constant and, on
/// restore, against the saved rate.
pub fn check_lapic_hz(
    hypervisor: &str,
    actual: u64,
    saved: Option<u64>,
) -> Result<(), TimeAbiError> {
    let expected = backend_lapic_hz(hypervisor)?;
    if actual != expected {
        return Err(TimeAbiError::new(
            TimeAbiCode::LapicRateMismatch,
            format!(
                "backend '{hypervisor}' reports LAPIC rate {actual} Hz, expected {expected} Hz"
            ),
        ));
    }
    if let Some(saved) = saved {
        if saved != actual {
            return Err(TimeAbiError::new(
                TimeAbiCode::LapicRateMismatch,
                format!(
                    "snapshot LAPIC rate {saved} Hz differs from the destination's {actual} Hz"
                ),
            ));
        }
    }
    Ok(())
}

/// Returns the LAPIC ticks of a counting-mode one-shot timer over
/// `downtime_ns`: `floor(D * L / 1_000_000_000 / divide)`.
///
/// `divide` is the divide-configuration value, a power of two from 1 to
/// [`MAX_LAPIC_DIVIDE`]; other values return `None`.
pub fn lapic_ticks(downtime_ns: u64, apic_hz: u64, divide: u32) -> Option<u64> {
    if !divide.is_power_of_two() || divide > MAX_LAPIC_DIVIDE {
        return None;
    }
    let ticks =
        u128::from(downtime_ns) * u128::from(apic_hz) / (1_000_000_000 * u128::from(divide));
    u64::try_from(ticks).ok()
}

/// Returns the LAPIC ticks of a counting-mode one-shot timer over `cycles`
/// of a TSC at `tsc_hz`: `floor(cycles * L / tsc_hz / divide)`.
///
/// `divide` is checked as in [`lapic_ticks`]; a zero `tsc_hz` also returns
/// `None`.
pub fn lapic_ticks_in_tsc(cycles: u64, tsc_hz: u64, apic_hz: u64, divide: u32) -> Option<u64> {
    if !divide.is_power_of_two() || divide > MAX_LAPIC_DIVIDE || tsc_hz == 0 {
        return None;
    }
    let ticks =
        u128::from(cycles) * u128::from(apic_hz) / (u128::from(tsc_hz) * u128::from(divide));
    u64::try_from(ticks).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 365 days, the fixed duration of 31,536,000 seconds.
    const YEAR_NS: u64 = 31_536_000 * 1_000_000_000;

    #[test]
    fn lapic_rates() {
        assert_eq!(backend_lapic_hz("kvm").unwrap(), LAPIC_HZ_KVM);
        assert_eq!(backend_lapic_hz("mshv").unwrap(), LAPIC_HZ_HYPERV);
        assert_eq!(backend_lapic_hz("whp").unwrap(), LAPIC_HZ_HYPERV);
        assert_eq!(
            backend_lapic_hz("hvf").unwrap_err().code,
            TimeAbiCode::LapicRateUnavailable
        );
        check_lapic_hz("kvm", LAPIC_HZ_KVM, None).unwrap();
        check_lapic_hz("whp", LAPIC_HZ_HYPERV, Some(LAPIC_HZ_HYPERV)).unwrap();
        assert_eq!(
            check_lapic_hz("whp", LAPIC_HZ_KVM, None).unwrap_err().code,
            TimeAbiCode::LapicRateMismatch
        );
        assert_eq!(
            check_lapic_hz("mshv", LAPIC_HZ_HYPERV, Some(LAPIC_HZ_KVM))
                .unwrap_err()
                .code,
            TimeAbiCode::LapicRateMismatch
        );
    }

    #[test]
    fn lapic_tick_rule() {
        // One second at 200 MHz with divide 1 and 16.
        assert_eq!(
            lapic_ticks(1_000_000_000, LAPIC_HZ_HYPERV, 1),
            Some(200_000_000)
        );
        assert_eq!(
            lapic_ticks(1_000_000_000, LAPIC_HZ_HYPERV, 16),
            Some(12_500_000)
        );
        // Floors partial ticks.
        assert_eq!(lapic_ticks(4, LAPIC_HZ_HYPERV, 1), Some(0));
        assert_eq!(lapic_ticks(5, LAPIC_HZ_HYPERV, 1), Some(1));
        assert_eq!(lapic_ticks(1_999, LAPIC_HZ_KVM, 2), Some(999));
        // A year at both backend rates: 1 GHz counts one tick per
        // nanosecond, about 0.17% of the range of a u64.
        assert_eq!(lapic_ticks(YEAR_NS, LAPIC_HZ_KVM, 1), Some(YEAR_NS));
        assert_eq!(
            lapic_ticks(YEAR_NS, LAPIC_HZ_HYPERV, MAX_LAPIC_DIVIDE),
            Some(YEAR_NS / 5 / u64::from(MAX_LAPIC_DIVIDE))
        );
        assert_eq!(lapic_ticks(1, LAPIC_HZ_KVM, 3), None);
        assert_eq!(lapic_ticks(1, LAPIC_HZ_KVM, 256), None);
        assert_eq!(lapic_ticks(1, LAPIC_HZ_KVM, 0), None);
    }

    #[test]
    fn lapic_ticks_in_tsc_cycles() {
        // One second of a 2 GHz TSC at 200 MHz with divide 1 and 16.
        assert_eq!(
            lapic_ticks_in_tsc(2_000_000_000, 2_000_000_000, LAPIC_HZ_HYPERV, 1),
            Some(200_000_000)
        );
        assert_eq!(
            lapic_ticks_in_tsc(2_000_000_000, 2_000_000_000, LAPIC_HZ_HYPERV, 16),
            Some(12_500_000)
        );
        // Floors partial ticks: 9 cycles of a 2 GHz TSC are 4.5 ns.
        assert_eq!(
            lapic_ticks_in_tsc(9, 2_000_000_000, LAPIC_HZ_KVM, 1),
            Some(4)
        );
        // Thirty days of a 10 GHz TSC at 1 GHz.
        let thirty_days_s = 30 * 24 * 60 * 60;
        assert_eq!(
            lapic_ticks_in_tsc(
                thirty_days_s * 10_000_000_000,
                10_000_000_000,
                LAPIC_HZ_KVM,
                1
            ),
            Some(thirty_days_s * 1_000_000_000)
        );
        assert_eq!(lapic_ticks_in_tsc(1, 2_000_000_000, LAPIC_HZ_KVM, 3), None);
        assert_eq!(lapic_ticks_in_tsc(1, 0, LAPIC_HZ_KVM, 1), None);
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The CPU time bits: the CPUID bits about time that every CPU profile
//! satisfies, whatever the CPU it describes.

use crate::CpuidLeaf;
use crate::time_abi::TimeAbiCode;
use crate::time_abi::TimeAbiError;

/// The invariant-TSC bit in EDX of leaf `0x80000007`.
pub const INVARIANT_TSC_EDX: u32 = 1 << 8;

const LEAF_VERSION_AND_FEATURES: u32 = 0x1;
const LEAF_POWER_MANAGEMENT: u32 = 0x6;
const LEAF_EXTENDED_FEATURES: u32 = 0x7;
const LEAF_PERFORMANCE_MONITORING: u32 = 0xa;
const LEAF_CORE_CRYSTAL_CLOCK: u32 = 0x15;
const LEAF_PROCESSOR_FREQUENCY: u32 = 0x16;
const LEAF_EXTENDED_MAX: u32 = 0x8000_0000;
const LEAF_EXTENDED_FEATURES_1: u32 = 0x8000_0001;
const LEAF_ADVANCED_POWER_MANAGEMENT: u32 = 0x8000_0007;

pub(crate) const ECX1_PDCM: u32 = 1 << 15;
pub(crate) const ECX1_TSC_DEADLINE: u32 = 1 << 24;
pub(crate) const ECX1_HYPERVISOR: u32 = 1 << 31;
pub(crate) const EDX1_TSC: u32 = 1 << 4;
pub(crate) const EBX7_TSC_ADJUST: u32 = 1 << 1;
const EAX6_ARAT: u32 = 1 << 2;
pub(crate) const EDX80000001_RDTSCP: u32 = 1 << 27;

/// Returns CPUID results that enforce the CPU time bits over another CPUID
/// source. Bits outside the time bits keep that source's values.
///
/// `invariant_tsc` sets CPUID `0x80000007` EDX to the invariant-TSC bit, or to
/// zero when the backend must not expose it (TBD(whp)).
pub fn time_bits_cpuid_leaves(invariant_tsc: bool) -> Vec<CpuidLeaf> {
    vec![
        CpuidLeaf::new(LEAF_VERSION_AND_FEATURES, [0, 0, ECX1_HYPERVISOR, EDX1_TSC]).masked([
            0,
            0,
            ECX1_HYPERVISOR | ECX1_TSC_DEADLINE | ECX1_PDCM,
            EDX1_TSC,
        ]),
        CpuidLeaf::new(LEAF_POWER_MANAGEMENT, [EAX6_ARAT, 0, 0, 0]),
        CpuidLeaf::new(LEAF_EXTENDED_FEATURES, [0; 4])
            .indexed(0)
            .masked([0, EBX7_TSC_ADJUST, 0, 0]),
        CpuidLeaf::new(LEAF_PERFORMANCE_MONITORING, [0; 4]),
        CpuidLeaf::new(LEAF_CORE_CRYSTAL_CLOCK, [0; 4]),
        CpuidLeaf::new(LEAF_PROCESSOR_FREQUENCY, [0; 4]),
        CpuidLeaf::new(LEAF_EXTENDED_FEATURES_1, [0, 0, 0, EDX80000001_RDTSCP]).masked([
            0,
            0,
            0,
            EDX80000001_RDTSCP,
        ]),
        CpuidLeaf::new(
            LEAF_ADVANCED_POWER_MANAGEMENT,
            [0, 0, 0, if invariant_tsc { INVARIANT_TSC_EDX } else { 0 }],
        ),
    ]
}

/// Checks the CPU time bits of an effective CPUID.
///
/// With `invariant_tsc`, CPUID `0x80000007` EDX must be exactly the
/// invariant-TSC bit; without it, EDX may also be zero (TBD(whp)).
pub fn check_time_bits(
    cpuid: &mut dyn FnMut(u32, u32) -> [u32; 4],
    invariant_tsc: bool,
) -> Result<(), TimeAbiError> {
    fn violation(what: &str) -> TimeAbiError {
        TimeAbiError::new(
            TimeAbiCode::ProfileTimeBits,
            format!("CPU time bits violated: {what}"),
        )
    }

    let max_basic = cpuid(0, 0)[0];
    if max_basic < LEAF_VERSION_AND_FEATURES {
        return Err(violation("CPUID leaf 0x1 is missing"));
    }
    let [_, _, ecx, edx] = cpuid(LEAF_VERSION_AND_FEATURES, 0);
    if ecx & ECX1_HYPERVISOR == 0 {
        return Err(violation("CPUID.1:ECX[31] hypervisor present is clear"));
    }
    if ecx & ECX1_TSC_DEADLINE != 0 {
        return Err(violation("CPUID.1:ECX[24] TSC-deadline timer is set"));
    }
    if ecx & ECX1_PDCM != 0 {
        return Err(violation("CPUID.1:ECX[15] PDCM is set"));
    }
    if edx & EDX1_TSC == 0 {
        return Err(violation("CPUID.1:EDX[4] TSC is clear"));
    }
    if max_basic >= LEAF_POWER_MANAGEMENT && cpuid(LEAF_POWER_MANAGEMENT, 0) != [EAX6_ARAT, 0, 0, 0]
    {
        return Err(violation("CPUID.6 is not ARAT only"));
    }
    if max_basic >= LEAF_EXTENDED_FEATURES
        && cpuid(LEAF_EXTENDED_FEATURES, 0)[1] & EBX7_TSC_ADJUST != 0
    {
        return Err(violation("CPUID.7.0:EBX[1] IA32_TSC_ADJUST is set"));
    }
    for leaf in [
        LEAF_PERFORMANCE_MONITORING,
        LEAF_CORE_CRYSTAL_CLOCK,
        LEAF_PROCESSOR_FREQUENCY,
    ] {
        if max_basic >= leaf && cpuid(leaf, 0) != [0; 4] {
            return Err(violation(&format!("CPUID {leaf:#x} is not zero")));
        }
    }
    let max_extended = cpuid(LEAF_EXTENDED_MAX, 0)[0];
    if max_extended < LEAF_ADVANCED_POWER_MANAGEMENT {
        return Err(violation("CPUID leaf 0x80000007 is missing"));
    }
    if cpuid(LEAF_EXTENDED_FEATURES_1, 0)[3] & EDX80000001_RDTSCP == 0 {
        return Err(violation("CPUID.80000001:EDX[27] RDTSCP is clear"));
    }
    let apm = cpuid(LEAF_ADVANCED_POWER_MANAGEMENT, 0);
    let apm_valid = apm == [0, 0, 0, INVARIANT_TSC_EDX] || (!invariant_tsc && apm == [0; 4]);
    if !apm_valid {
        return Err(violation("CPUID.80000007 is not invariant TSC only"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CpuidLeafSet;

    /// A host CPUID with every time bit wrong.
    fn host_cpuid(leaf: u32, subleaf: u32) -> [u32; 4] {
        match (leaf, subleaf) {
            (0, _) => [0x1f, 0x756e_6547, 0x6c65_746e, 0x4965_6e69],
            (1, _) => [0x0005_0657, 0, 0x7ffa_fbff | ECX1_TSC_DEADLINE, 0xbfeb_fbff],
            (6, _) => [0x77, 2, 9, 0],
            (7, 0) => [0, 0xd19f_4fbb, 0, 0],
            (0xa, _) => [0x0740_4f04, 0, 0, 0x603],
            (0x15, _) => [2, 0xd4, 0x017d_7840, 0],
            (0x16, _) => [0x0bb8, 0x0e74, 0x64, 0],
            (0x8000_0000, _) => [0x8000_0008, 0, 0, 0],
            (0x8000_0001, _) => [0, 0, 0x121, 0x2c10_0800],
            (0x8000_0007, _) => [0, 0, 0, 0x100],
            _ => [0; 4],
        }
    }

    fn effective(leaf: u32, subleaf: u32, overlay: &CpuidLeafSet) -> [u32; 4] {
        overlay.result(leaf, subleaf, &host_cpuid(leaf, subleaf))
    }

    fn overlay(invariant_tsc: bool) -> CpuidLeafSet {
        CpuidLeafSet::new(time_bits_cpuid_leaves(invariant_tsc))
    }

    #[test]
    fn invariant_tsc_may_be_clear_only_when_allowed() {
        let overlay = overlay(false);
        let mut cpuid = |leaf, subleaf| effective(leaf, subleaf, &overlay);
        check_time_bits(&mut cpuid, false).unwrap();
        assert_eq!(
            check_time_bits(&mut cpuid, true).unwrap_err().code,
            TimeAbiCode::ProfileTimeBits
        );
    }

    #[test]
    fn time_bit_violations_are_rejected() {
        let mut host = host_cpuid;
        assert_eq!(
            check_time_bits(&mut host, true).unwrap_err().code,
            TimeAbiCode::ProfileTimeBits
        );
        let overlay = overlay(true);
        for (leaf, subleaf, register, bit) in [
            (1, 0, 2, ECX1_TSC_DEADLINE),
            (1, 0, 2, ECX1_PDCM),
            (6, 0, 1, 1),
            (7, 0, 1, EBX7_TSC_ADJUST),
            (0xa, 0, 0, 1),
            (0x15, 0, 2, 1),
            (0x8000_0007, 0, 3, 1),
        ] {
            let mut cpuid = |l, s| {
                let mut result = effective(l, s, &overlay);
                if (l, s) == (leaf, subleaf) {
                    result[register] |= bit;
                }
                result
            };
            assert_eq!(
                check_time_bits(&mut cpuid, true).unwrap_err().code,
                TimeAbiCode::ProfileTimeBits,
                "{leaf:#x}"
            );
        }
        for (leaf, register, bit) in [
            (1, 2, ECX1_HYPERVISOR),
            (1, 3, EDX1_TSC),
            (0x8000_0001, 3, EDX80000001_RDTSCP),
        ] {
            let mut cpuid = |l, s| {
                let mut result = effective(l, s, &overlay);
                if l == leaf {
                    result[register] &= !bit;
                }
                result
            };
            assert_eq!(
                check_time_bits(&mut cpuid, true).unwrap_err().code,
                TimeAbiCode::ProfileTimeBits,
                "{leaf:#x}"
            );
        }
    }
}

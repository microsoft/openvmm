// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::msr::read_msr;

pub fn reference_time() -> u64 {
    // SAFETY: Reading the reference time MSR has no side effects. If the
    // hypervisor does not implement it, `rdmsr` faults rather than returning.
    unsafe { read_msr(hvdef::HV_X64_MSR_TIME_REF_COUNT) }
}

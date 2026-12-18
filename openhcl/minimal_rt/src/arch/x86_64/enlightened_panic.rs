// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Enlightened panic registers for an x64 Hyper-V guest.

use crate::arch::x86_64::msr::write_msr;
use hvdef::HV_X64_MSR_GUEST_CRASH_CTL;
use hvdef::HV_X64_MSR_GUEST_CRASH_P0;
use hvdef::HV_X64_MSR_GUEST_CRASH_P1;
use hvdef::HV_X64_MSR_GUEST_CRASH_P2;
use hvdef::HV_X64_MSR_GUEST_CRASH_P3;
use hvdef::HV_X64_MSR_GUEST_CRASH_P4;

const REGS: [u32; 6] = [
    HV_X64_MSR_GUEST_CRASH_P0,
    HV_X64_MSR_GUEST_CRASH_P1,
    HV_X64_MSR_GUEST_CRASH_P2,
    HV_X64_MSR_GUEST_CRASH_P3,
    HV_X64_MSR_GUEST_CRASH_P4,
    HV_X64_MSR_GUEST_CRASH_CTL,
];

/// Writes guest crash register `index` (0-4 for P0-P4, 5 for the control
/// register).
///
/// Panics if `index` is out of range.
pub fn write_crash_reg(index: usize, value: u64) {
    // SAFETY: The guest crash MSRs only pass values to the hypervisor (the
    // message buffer, if any, is only read by the host). Writing them does not
    // modify memory or processor state that Rust code relies on. If the MSRs
    // are not implemented, `wrmsr` faults rather than continuing.
    unsafe {
        write_msr(REGS[index], value);
    }
}

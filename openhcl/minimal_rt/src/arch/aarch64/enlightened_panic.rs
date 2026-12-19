// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Enlightened panic registers for an ARM64 Hyper-V guest.

use super::hypercall::set_register_fast;
use hvdef::HvArm64RegisterName;

const REGS: [HvArm64RegisterName; 6] = [
    HvArm64RegisterName::GuestCrashP0,
    HvArm64RegisterName::GuestCrashP1,
    HvArm64RegisterName::GuestCrashP2,
    HvArm64RegisterName::GuestCrashP3,
    HvArm64RegisterName::GuestCrashP4,
    HvArm64RegisterName::GuestCrashCtl,
];

/// Writes guest crash register `index` (0-4 for P0-P4, 5 for the control
/// register).
///
/// Panics if `index` is out of range.
pub fn write_crash_reg(index: usize, value: u64) {
    // SAFETY: Only guest crash reporting registers are written.
    let _ = unsafe { set_register_fast(REGS[index].into(), value.into()) };
}

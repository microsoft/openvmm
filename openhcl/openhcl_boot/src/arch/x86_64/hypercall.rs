// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use hvdef::HV_PAGE_SIZE;
use hvdef::hypercall::HvGuestOsMicrosoft;
use minimal_rt::arch::hypercall::HYPERCALL_PAGE;
use minimal_rt::arch::msr::read_msr;
use minimal_rt::arch::msr::write_msr;

fn report_os_id(guest_os_id: HvGuestOsMicrosoft) {
    // SAFETY: The guest OS ID MSR only identifies the guest to the hypervisor;
    // writing it does not affect memory or processor state Rust relies on.
    unsafe {
        write_msr(hvdef::HV_X64_MSR_GUEST_OS_ID, guest_os_id.into());
    };
}

/// Writes an MSR to tell the hypervisor where the hypercall page is
fn write_hypercall_msr(enable: bool) {
    // SAFETY: Reading the hypercall MSR has no side effects.
    let hypercall_contents = hvdef::hypercall::MsrHypercallContents::from(unsafe {
        read_msr(hvdef::HV_X64_MSR_HYPERCALL)
    });

    let hypercall_page_num = (&raw const HYPERCALL_PAGE) as u64 / HV_PAGE_SIZE;

    assert!(
        !enable || !hypercall_contents.enable(),
        "{:?}",
        hypercall_contents
    );
    let new_hv_contents = hypercall_contents.with_enable(enable).with_gpn(if enable {
        hypercall_page_num
    } else {
        0
    });

    // SAFETY: Enabling the hypercall page makes the hypervisor overlay
    // `HYPERCALL_PAGE` (identity mapped, so its GPN is its VA page number) with
    // hypercall code. Rust code never reads or writes that page; it is only
    // called by `invoke_hypercall` after it is enabled. Disabling it removes
    // the overlay.
    unsafe { write_msr(hvdef::HV_X64_MSR_HYPERCALL, new_hv_contents.into()) };
}

/// Has to be called before using hypercalls.
pub(crate) fn initialize(guest_os_id: HvGuestOsMicrosoft) {
    // TODO: For now, we are assuming we are running under a Microsoft hypervisor, so there is
    // no need to check any cpuid leaves.
    report_os_id(guest_os_id);
    write_hypercall_msr(true);
}

/// Call before jumping to kernel.
pub(crate) fn uninitialize() {
    write_hypercall_msr(false);
    report_os_id(0.into());
}

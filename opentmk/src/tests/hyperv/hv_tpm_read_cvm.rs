// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use hvdef::Vtl;

use crate::tmk_assert;
use opentmk_core::arch::tpm::Tpm;
use opentmk_core::context::InterruptPlatformTrait;
use opentmk_core::context::SecureInterceptPlatformTrait;
use opentmk_core::context::StartVpFlags;
use opentmk_core::context::VirtualProcessorPlatformTrait;
use opentmk_core::context::VpExecToken;
use opentmk_core::context::VtlPlatformTrait;
use opentmk_core::devices::tpm::TpmDevice;
use opentmk_core::devices::tpm::TpmUtil;

/// Executes a series of tests to validate TPM read violation in a Hyper-V environment.
pub fn exec<T>(ctx: &mut T)
where
    T: InterruptPlatformTrait
        + SecureInterceptPlatformTrait
        + VtlPlatformTrait
        + VirtualProcessorPlatformTrait<T>,
{
    let mut _tpm = Tpm::new();
    let protocol_version = Tpm::get_tcg_protocol_version();
    log::warn!("TPM protocol version: 0x{:x}", protocol_version);

    let command_range = Tpm::get_command_buffer_range();
    let response_range = Tpm::get_response_buffer_range();
    log::warn!(
        "TPM CMD buffer from vTPM Device: 0x{:x}",
        command_range.start
    );
    assert!(
        command_range.start != 0 && response_range.start != 0,
        "vTPM command and response buffers should be mapped"
    );
    assert!(
        command_range.end <= response_range.start || response_range.end <= command_range.start,
        "vTPM command and response buffers should not overlap"
    );

    // SAFETY: The vTPM control area reports the non-null, disjoint (checked
    // above) guest physical ranges of the command and response buffers that
    // UEFI allocated for it. UEFI identity maps them and nothing else in
    // OpenTMK references them, so these slices are exclusive. The device
    // writes the response buffer only while a command executes.
    let tpm_command = unsafe {
        core::slice::from_raw_parts_mut(
            command_range.start as *mut u8,
            (command_range.end - command_range.start) as usize,
        )
    };
    // SAFETY: As above.
    let tpm_response = unsafe {
        core::slice::from_raw_parts_mut(
            response_range.start as *mut u8,
            (response_range.end - response_range.start) as usize,
        )
    };

    _tpm.set_command_buffer(tpm_command);
    _tpm.set_response_buffer(tpm_response);

    let result = TpmUtil::exec_self_test(&mut _tpm);

    log::warn!("TPM self test result: {:?}", result);
    tmk_assert!(result.is_ok(), "TPM self test is successful");

    let vp_count = ctx.get_vp_count();
    tmk_assert!(vp_count.is_ok(), "get_vp_count should succeed");
    let vp_count = vp_count.unwrap();
    tmk_assert!(vp_count == 4, "vp count should be 4");
    let r = ctx.setup_interrupt_handler();
    tmk_assert!(r.is_ok(), "setup_interrupt_handler should succeed");
    log::info!("set intercept handler successfully!");
    let r = ctx.setup_partition_vtl(Vtl::Vtl1, None);
    tmk_assert!(r.is_ok(), "setup_partition_vtl should succeed");

    let _r = ctx.start_on_vp(
        StartVpFlags::new(),
        VpExecToken::new(0, Vtl::Vtl1).command(move |ctx: &mut T| {
            log::info!("successfully started running VTL1 on vp0.");
            let r = ctx.setup_secure_intercept(0x30);
            tmk_assert!(r.is_ok(), "setup_secure_intercept should succeed");

            let r = ctx.setup_vtl_protection();
            tmk_assert!(r.is_ok(), "setup_vtl_protection should succeed");
            log::info!("enabled vtl protections for the partition.");
            ctx.switch_to_low_vtl();
        }),
    );

    let r = ctx.set_interrupt_idx(18, |_ctx| {
        log::warn!("successfully intercepted interrupt 18");
        panic!("MC should cause a system abort");
    });
    tmk_assert!(r.is_ok(), "set_interrupt_idx should succeed");

    let cmd = TpmUtil::get_self_test_cmd();
    _tpm.copy_to_command_buffer(&cmd);
    log::warn!("TPM self test command copied to buffer");

    let r = ctx.start_on_vp(
        StartVpFlags::new(),
        VpExecToken::new(0, Vtl::Vtl1).command(move |ctx: &mut T| {
            let r = ctx.apply_vtl_protection_for_memory(command_range, Vtl::Vtl1);
            tmk_assert!(r.is_ok(), "apply_vtl_protection_for_memory should succeed");

            ctx.switch_to_low_vtl();
        }),
    );
    tmk_assert!(r.is_ok(), "start_on_vp should succeed");

    log::warn!("about to execute TPM self test command..");
    Tpm::execute_command_no_check();
    log::warn!("TPM self test command executed");
}

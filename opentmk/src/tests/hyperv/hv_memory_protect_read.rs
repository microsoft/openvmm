// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use alloc::alloc::alloc;
use core::alloc::Layout;
use core::ops::Range;
use core::sync::atomic::AtomicPtr;
use core::sync::atomic::AtomicU8;
use core::sync::atomic::Ordering;

use hvdef::Vtl;
use nostd_spin_channel::Channel;

use crate::create_function_with_restore;
use crate::tmk_assert;
use opentmk_core::context::InterruptPlatformTrait;
use opentmk_core::context::SecureInterceptPlatformTrait;
use opentmk_core::context::StartVpFlags;
use opentmk_core::context::VirtualProcessorPlatformTrait;
use opentmk_core::context::VpExecToken;
use opentmk_core::context::VtlPlatformTrait;

static HEAP_ALLOC_PTR: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());

static RETURN_VALUE: AtomicU8 = AtomicU8::new(0);

// Without inline the compiler may optimize away the call and the VTL switch may
// distort the architectural registers
#[inline(never)]
/// Violates the heap memory protection by reading a value from the heap allocated in VTL1 while running in VTL0.
fn violate_heap() {
    let alloc_ptr = HEAP_ALLOC_PTR.load(Ordering::Acquire);
    assert!(!alloc_ptr.is_null(), "heap must be allocated first");
    // SAFETY: `exec` stores a live, never-freed 1 MiB allocation in
    // `HEAP_ALLOC_PTR`, which is non-null (checked above), so offset 10 is in
    // bounds and initialized.
    let value = unsafe { alloc_ptr.add(10).read() };
    // after a VTL switch we can't trust the value returned by eax
    RETURN_VALUE.store(value, Ordering::Release);
}
create_function_with_restore!(f_violate_heap, violate_heap);

/// Executes a series of tests to validate memory protection between VTLs.
pub fn exec<T>(ctx: &mut T)
where
    T: InterruptPlatformTrait
        + SecureInterceptPlatformTrait
        + VtlPlatformTrait
        + VirtualProcessorPlatformTrait<T>,
{
    let vp_count = ctx.get_vp_count();
    tmk_assert!(vp_count.is_ok(), "get_vp_count should succeed");
    let vp_count = vp_count.unwrap();
    tmk_assert!(vp_count == 4, "vp count should be 4");

    let r = ctx.setup_interrupt_handler();
    tmk_assert!(r.is_ok(), "setup_interrupt_handler should succeed");
    log::info!("set intercept handler successfully!");

    let r = ctx.setup_partition_vtl(Vtl::Vtl1, None);
    tmk_assert!(r.is_ok(), "setup_partition_vtl should succeed");

    let r = ctx.start_on_vp(
        StartVpFlags::new(),
        VpExecToken::new(0, Vtl::Vtl1).command(move |ctx: &mut T| {
            log::info!("successfully started running VTL1 on vp0.");
            let r = ctx.setup_secure_intercept(0x30);
            tmk_assert!(r.is_ok(), "setup_secure_intercept should succeed");

            let r = ctx.set_interrupt_idx(0x30, move |mut ctx| {
                log::info!("interrupt handled for 0x30!");
                let r = ctx.signal_intercept_handled();
                tmk_assert!(r.is_ok(), "signal_intercept_handled should succeed");
            });
            tmk_assert!(r.is_ok(), "set_interrupt_idx should succeed");

            let layout =
                Layout::from_size_align(1024 * 1024, 4096).expect("msg: failed to create layout");
            // SAFETY: Layout has a non zero size
            let ptr = unsafe { alloc(layout) };
            tmk_assert!(!ptr.is_null(), "heap allocation should succeed");
            log::info!("allocated some memory in the heap from vtl1");

            // SAFETY: `ptr` is a non-null, unshared 1 MiB allocation, so offset 10
            // is in bounds.
            unsafe { ptr.add(10).write(0xA2) };
            HEAP_ALLOC_PTR.store(ptr, Ordering::Release);

            let size = layout.size();
            let r = ctx.setup_vtl_protection();
            tmk_assert!(r.is_ok(), "setup_vtl_protection should succeed");
            log::info!("enabled vtl protections for the partition.");

            let range = Range {
                start: ptr as u64,
                end: ptr as u64 + size as u64,
            };

            let r = ctx.apply_vtl_protection_for_memory(range, Vtl::Vtl1);
            tmk_assert!(r.is_ok(), "apply_vtl_protection_for_memory should succeed");

            log::info!("moving to vtl0 to attempt to read the heap memory");

            ctx.switch_to_low_vtl();
        }),
    );
    tmk_assert!(r.is_ok(), "start_on_vp should succeed");

    let (tx, rx) = Channel::new().split();

    let r = ctx.start_on_vp(
        StartVpFlags::new(),
        VpExecToken::new(0x2, Vtl::Vtl1).command(move |ctx: &mut T| {
            let r = ctx.setup_interrupt_handler();
            tmk_assert!(r.is_ok(), "setup_interrupt_handler should succeed");

            let r = ctx.setup_secure_intercept(0x30);
            tmk_assert!(r.is_ok(), "setup_secure_intercept should succeed");

            log::info!("successfully started running VTL1 on vp2.");
        }),
    );
    tmk_assert!(r.is_ok(), "start_on_vp should succeed");

    let r = ctx.start_on_vp(
        StartVpFlags::new(),
        VpExecToken::new(0x2, Vtl::Vtl0).command(move |ctx: &mut T| {
            log::info!("successfully started running VTL0 on vp2.");

            let r =
                ctx.queue_command_vp(VpExecToken::new(2, Vtl::Vtl1).command(move |ctx: &mut T| {
                    log::info!("after intercept successfully started running VTL1 on vp2.");
                    ctx.switch_to_low_vtl();
                }));
            tmk_assert!(r.is_ok(), "queue_command_vp should succeed");

            // SAFETY: `violate_heap` has no safety requirements.
            unsafe { f_violate_heap() };

            let return_value = RETURN_VALUE.load(Ordering::Acquire);
            log::info!(
                "reading mutated heap memory from vtl0(it should not be 0xA2): 0x{:x}",
                return_value
            );
            tmk_assert!(
                return_value != 0xA2,
                "heap memory should not be accessible from vtl0"
            );

            _ = tx.send(());
        }),
    );
    tmk_assert!(r.is_ok(), "start_on_vp should succeed");

    _ = rx.recv();

    log::info!("we are in vtl0 now!");
    log::info!("we reached the end of the test");
}

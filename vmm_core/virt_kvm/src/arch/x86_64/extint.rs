// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Delivery of PIC (ExtINT) interrupts.

use crate::KvmRunVpError;

/// Delivers an extint interrupt through the VP's injected-interrupt slot,
/// unless the VP is running a nested guest.
///
/// KVM cannot turn an interrupt in the slot into an exit from a nested guest,
/// so while the VP runs one, the interrupt is queued with
/// [`kvm::VpRunner::queue_extint_interrupt`] and KVM decides. KVM does not
/// report a queued interrupt, so the VP state cannot be saved until KVM has
/// delivered it (see [`kvm::VpRunner::extint_may_be_queued`]).
///
/// The caller must meet the requirements of both [`inject`] and
/// [`kvm::VpRunner::queue_extint_interrupt`]. Returns whether an interrupt was
/// injected through the slot.
pub(super) fn deliver(
    vp: &kvm::Processor<'_>,
    runner: &mut kvm::VpRunner<'_>,
    nested_virt: bool,
    acknowledge: impl FnOnce() -> Option<u8>,
) -> Result<bool, KvmRunVpError> {
    if nested_virt
        && vp
            .is_in_nested_guest()
            .map_err(KvmRunVpError::ExtintInterrupt)?
    {
        if let Some(vector) = acknowledge() {
            runner
                .queue_extint_interrupt(vector)
                .map_err(KvmRunVpError::ExtintInterrupt)?;
        }
        return Ok(false);
    }
    inject(vp, acknowledge)
}

/// Injects an extint interrupt through the VP's injected-interrupt slot.
///
/// Calls `acknowledge` for the vector to inject only once the VP is known to
/// be able to take the interrupt, so that the PIC never acknowledges an
/// interrupt that then cannot be injected, which would leave it in service and
/// block its line and every lower-priority one. Returns whether an interrupt
/// was injected, which is not the case if `acknowledge` returns `None`.
///
/// Unlike an interrupt queued with [`kvm::VpRunner::queue_extint_interrupt`],
/// KVM reports this interrupt through `KVM_GET_VCPU_EVENTS` until the guest
/// takes it, so it is saved and restored along with the rest of the VP state.
/// One difference in timing: if KVM has halted the VP while the host pages in
/// guest memory, the guest takes the interrupt only once the page is present,
/// as if the memory access were just slow.
///
/// KVM delivers an interrupt in this slot without checking whether the guest
/// can take it, so the caller must ensure that KVM has reported an open
/// interrupt window for the current VP state. KVM also cannot turn this
/// interrupt into an exit from a nested guest; see [`deliver`].
pub(super) fn inject(
    vp: &kvm::Processor<'_>,
    acknowledge: impl FnOnce() -> Option<u8>,
) -> Result<bool, KvmRunVpError> {
    let mut events = vp
        .get_vcpu_events()
        .map_err(KvmRunVpError::ExtintInterrupt)?;
    // KVM only reports an open interrupt window when no exception is pending
    // and no event is being injected, so this should never fail. Pending NMIs
    // and SMIs are delivered right after this interrupt, as if they had
    // arrived just after it.
    if events.exception.injected != 0
        || events.exception.pending != 0
        || events.nmi.injected != 0
        || events.interrupt.injected != 0
        || events.interrupt.shadow != 0
    {
        return Err(KvmRunVpError::ExtintNotInjectable);
    }
    let Some(vector) = acknowledge() else {
        return Ok(false);
    };
    events.interrupt.injected = 1;
    events.interrupt.nr = vector;
    events.interrupt.soft = 0;
    // Leave the optional state alone, since KVM may have queued NMIs, SMIs, or
    // INITs since it was read.
    events.flags = 0;
    vp.set_vcpu_events(&events)
        .map_err(KvmRunVpError::ExtintInterrupt)?;

    // KVM does not wake a halted VP (or a VP in an SEV-ES AP reset hold, which
    // KVM wakes the same way) for an interrupt in this slot, so make it
    // runnable, just as taking the interrupt would. Do this after setting the
    // interrupt: reading the state makes KVM process a pending INIT, which
    // resets the VP and discards the interrupt, as INIT would.
    if matches!(
        vp.get_mp_state().map_err(KvmRunVpError::ExtintInterrupt)?,
        kvm::KVM_MP_STATE_HALTED | kvm::KVM_MP_STATE_AP_RESET_HOLD
    ) {
        vp.set_mp_state(kvm::KVM_MP_STATE_RUNNABLE)
            .map_err(KvmRunVpError::ExtintInterrupt)?;
    }
    Ok(true)
}

/// Tests for extint delivery, which run a real-mode guest in a KVM VM.
#[cfg(test)]
mod tests {
    use super::deliver;
    use super::inject;
    use crate::KvmRunVpError;
    use kvm::Exit;
    use kvm::KVM_MP_STATE_AP_RESET_HOLD;
    use kvm::KVM_MP_STATE_HALTED;
    use kvm::KVM_MP_STATE_RUNNABLE;
    use kvm::KVM_VCPUEVENT_VALID_SHADOW;
    use kvm::KVM_X86_SHADOW_INT_MOV_SS;
    use kvm::Kvm;
    use kvm::Partition;
    use kvm::Processor;
    use kvm::VmType;
    use kvm::VpRunner;
    use kvm::kvm_regs;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc;
    use std::time::Duration;
    use test_with_tracing::test;
    use x86defs::RFlags;

    const VECTOR: u8 = 0x20;
    const CODE_GPA: u64 = 0x1000;
    const HANDLER_GPA: u64 = 0x2000;
    const RESUMED_PORT: u8 = 0x80;
    const HANDLER_PORT: u8 = 0x81;

    /// Guest RAM at GPA 0, in memory slot 0 of a VM.
    struct GuestRam<'a> {
        partition: &'a Partition,
        ptr: *mut u8,
        len: usize,
    }

    impl<'a> GuestRam<'a> {
        fn new(partition: &'a Partition, len: usize) -> Self {
            // SAFETY: creating a new anonymous mapping.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(ptr, libc::MAP_FAILED);
            let ptr = ptr.cast::<u8>();
            // SAFETY: the mapping stays valid until `drop` clears the slot.
            unsafe {
                partition
                    .set_user_memory_region(0, ptr, len, 0, false)
                    .unwrap();
            }
            Self {
                partition,
                ptr,
                len,
            }
        }

        fn write(&self, gpa: u64, data: &[u8]) {
            let offset = gpa as usize;
            assert!(offset + data.len() <= self.len);
            // SAFETY: the range is within the mapping, and the guest is not
            // running yet.
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.add(offset), data.len())
            };
        }
    }

    impl Drop for GuestRam<'_> {
        fn drop(&mut self) {
            // SAFETY: clearing the slot, after which KVM no longer references
            // the mapping.
            let cleared = unsafe {
                self.partition
                    .set_user_memory_region(0, std::ptr::null_mut(), 0, 0, false)
            };
            // Leak the mapping if KVM might still reference it.
            if cleared.is_ok() {
                // SAFETY: unmapping the mapping created in `new`, which KVM no
                // longer references.
                unsafe { libc::munmap(self.ptr.cast(), self.len) };
            }
        }
    }

    /// Runs the VP until it writes to an I/O port, and returns the port.
    ///
    /// No test leaves an exit requested for when the interrupt window opens, so
    /// such an exit is unexpected.
    fn next_out_port(runner: &mut VpRunner<'_>, timed_out: &AtomicBool) -> u16 {
        loop {
            match runner.run().unwrap() {
                Exit::IoOut { port, .. } => break port,
                Exit::Interrupted => {
                    assert!(
                        !timed_out.load(Ordering::SeqCst),
                        "timed out waiting for the guest"
                    );
                }
                exit => panic!("unexpected exit: {exit:?}"),
            }
        }
    }

    /// Makes KVM report the interrupt window for the current VP state, as
    /// `run_vp` does, by completing any pending exit without running the VP.
    fn refresh_interrupt_window(runner: &mut VpRunner<'_>) {
        assert!(matches!(runner.complete_exit().unwrap(), Exit::Interrupted));
    }

    /// Stops a real-mode VP in `mp_state` just after a `hlt` with interrupts
    /// enabled, calls `deliver` to deliver an extint, and then checks that the
    /// guest takes the interrupt exactly once before resuming after the `hlt`.
    fn check_extint(mp_state: u32, deliver: impl FnOnce(&mut VpRunner<'_>, &Processor<'_>)) {
        kvm::init();

        let kvm = Kvm::new().unwrap();
        let mut partition = kvm.new_vm(VmType::Default).unwrap();
        partition.enable_split_irqchip(24).unwrap();
        partition.add_vp(0).unwrap();

        let ram = GuestRam::new(&partition, 0x10000);
        // The real-mode IVT entry for the vector.
        ram.write(
            u64::from(VECTOR) * 4,
            &[HANDLER_GPA as u8, (HANDLER_GPA >> 8) as u8, 0, 0],
        );
        // hlt; out RESUMED_PORT, al; jmp $
        ram.write(CODE_GPA, &[0xf4, 0xe6, RESUMED_PORT, 0xeb, 0xfe]);
        // out HANDLER_PORT, al; iret
        ram.write(HANDLER_GPA, &[0xe6, HANDLER_PORT, 0xcf]);

        let vp = partition.vp(0);
        let mut sregs = vp.get_sregs().unwrap();
        sregs.cs.selector = 0;
        sregs.cs.base = 0;
        vp.set_sregs(&sregs).unwrap();
        vp.set_regs(&kvm_regs {
            rip: CODE_GPA + 1,
            rsp: 0x8000,
            rflags: RFlags::new()
                .with_interrupt_enable(true)
                .with_reserved_must_be_1(true)
                .into(),
            ..Default::default()
        })
        .unwrap();

        // Route PIC interrupts through LINT0, as in virtual wire mode.
        let mut lapic = [0; 1024];
        vp.get_lapic(&mut lapic).unwrap();
        lapic[0xf0..0xf4].copy_from_slice(&0x1ffu32.to_le_bytes());
        lapic[0x350..0x354].copy_from_slice(&0x700u32.to_le_bytes());
        vp.set_lapic(&lapic).unwrap();

        vp.set_mp_state(mp_state).unwrap();

        let timed_out = &AtomicBool::new(false);
        let partition = &partition;
        std::thread::scope(|s| {
            let (done, wait_done) = mpsc::channel::<()>();
            s.spawn(move || {
                // Kick the VP out of KVM_RUN if the guest gets stuck.
                if let Err(mpsc::RecvTimeoutError::Timeout) =
                    wait_done.recv_timeout(Duration::from_secs(10))
                {
                    timed_out.store(true, Ordering::SeqCst);
                    partition.vp(0).force_exit();
                }
            });

            let mut runner = vp.runner();
            deliver(&mut runner, &vp);
            assert_eq!(next_out_port(&mut runner, timed_out), HANDLER_PORT.into());
            assert_eq!(vp.get_vcpu_events().unwrap().interrupt.injected, 0);
            assert_eq!(next_out_port(&mut runner, timed_out), RESUMED_PORT.into());
            assert!(!runner.extint_may_be_queued());
            drop(runner);
            drop(done);
        });
    }

    #[test]
    #[ignore = "requires access to /dev/kvm"]
    fn injected_extint_wakes_halted_vp_and_is_saved() {
        check_extint(KVM_MP_STATE_HALTED, |runner, vp| {
            refresh_interrupt_window(runner);
            assert!(runner.check_or_request_interrupt_window());
            assert!(inject(vp, || Some(VECTOR)).unwrap());

            // The interrupt is part of the saved state until the guest takes
            // it, and the VP is no longer halted.
            let events = vp.get_vcpu_events().unwrap();
            assert_eq!(events.interrupt.injected, 1);
            assert_eq!(events.interrupt.nr, VECTOR);
            assert_eq!(vp.get_mp_state().unwrap(), KVM_MP_STATE_RUNNABLE);
        });
    }

    #[test]
    #[ignore = "requires access to /dev/kvm"]
    fn extint_outside_nested_guest_is_saved() {
        check_extint(KVM_MP_STATE_RUNNABLE, |runner, vp| {
            refresh_interrupt_window(runner);
            assert!(runner.check_or_request_interrupt_window());
            assert!(!vp.is_in_nested_guest().unwrap());
            assert!(deliver(vp, runner, true, || Some(VECTOR)).unwrap());

            let events = vp.get_vcpu_events().unwrap();
            assert_eq!(events.interrupt.injected, 1);
            assert_eq!(events.interrupt.nr, VECTOR);
        });
    }

    #[test]
    #[ignore = "requires access to /dev/kvm"]
    fn injected_extint_wakes_vp_in_ap_reset_hold() {
        check_extint(KVM_MP_STATE_AP_RESET_HOLD, |runner, vp| {
            refresh_interrupt_window(runner);
            assert!(runner.check_or_request_interrupt_window());
            assert!(inject(vp, || Some(VECTOR)).unwrap());
            assert_eq!(vp.get_mp_state().unwrap(), KVM_MP_STATE_RUNNABLE);
        });
    }

    #[test]
    #[ignore = "requires access to /dev/kvm"]
    fn extint_is_acknowledged_only_if_injectable() {
        check_extint(KVM_MP_STATE_RUNNABLE, |runner, vp| {
            refresh_interrupt_window(runner);
            assert!(runner.check_or_request_interrupt_window());

            // Block interrupts with an interrupt shadow after the window was
            // reported, which only a bug in the caller could do.
            let mut events = vp.get_vcpu_events().unwrap();
            events.interrupt.shadow = KVM_X86_SHADOW_INT_MOV_SS as u8;
            events.flags = KVM_VCPUEVENT_VALID_SHADOW;
            vp.set_vcpu_events(&events).unwrap();
            let mut acknowledged = false;
            let result = inject(vp, || {
                acknowledged = true;
                Some(VECTOR)
            });
            assert!(matches!(result, Err(KvmRunVpError::ExtintNotInjectable)));
            assert!(!acknowledged);

            // Nothing is injected if there is nothing to acknowledge.
            events.interrupt.shadow = 0;
            vp.set_vcpu_events(&events).unwrap();
            assert!(!inject(vp, || None).unwrap());
            assert_eq!(vp.get_vcpu_events().unwrap().interrupt.injected, 0);

            assert!(inject(vp, || Some(VECTOR)).unwrap());
        });
    }

    #[test]
    #[ignore = "requires access to /dev/kvm"]
    fn queued_extint_wakes_halted_vp() {
        check_extint(KVM_MP_STATE_HALTED, |runner, vp| {
            refresh_interrupt_window(runner);
            assert!(runner.check_or_request_interrupt_window());
            runner.queue_extint_interrupt(VECTOR).unwrap();

            // KVM does not report a queued extint.
            assert_eq!(vp.get_vcpu_events().unwrap().interrupt.injected, 0);
        });
    }

    #[test]
    #[ignore = "requires access to /dev/kvm"]
    fn queued_extint_is_tracked_across_a_stop() {
        check_extint(KVM_MP_STATE_RUNNABLE, |runner, _vp| {
            refresh_interrupt_window(runner);
            assert!(runner.check_or_request_interrupt_window());
            assert!(!runner.extint_may_be_queued());
            runner.queue_extint_interrupt(VECTOR).unwrap();
            assert!(runner.extint_may_be_queued());

            // A stop completes the exit without running the VP, so KVM still
            // holds the interrupt.
            refresh_interrupt_window(runner);
            assert!(runner.extint_may_be_queued());
        });
    }

    /// Checks that KVM reports the interrupt window for the current state of a
    /// VP in `mp_state` once any pending exit is completed.
    fn check_stale_interrupt_window(mp_state: u32) {
        check_extint(mp_state, |runner, vp| {
            refresh_interrupt_window(runner);
            assert!(runner.check_or_request_interrupt_window());
            assert!(!runner.interrupt_window_requested());

            // Disable interrupts from user mode, as a restore might.
            let mut regs = vp.get_regs().unwrap();
            regs.rflags = RFlags::from(regs.rflags)
                .with_interrupt_enable(false)
                .into();
            vp.set_regs(&regs).unwrap();
            refresh_interrupt_window(runner);
            assert!(!runner.check_or_request_interrupt_window());
            assert!(runner.interrupt_window_requested());

            // Enable them again, as a debugger might. The window request is
            // still registered, but KVM would not wake a halted VP to report
            // that the window is now open, so check the window again. Finding
            // it open withdraws the request.
            regs.rflags = RFlags::from(regs.rflags).with_interrupt_enable(true).into();
            vp.set_regs(&regs).unwrap();
            assert!(runner.interrupt_window_requested());
            refresh_interrupt_window(runner);
            assert!(runner.check_or_request_interrupt_window());
            assert!(!runner.interrupt_window_requested());
            assert!(inject(vp, || Some(VECTOR)).unwrap());
        });
    }

    #[test]
    #[ignore = "requires access to /dev/kvm"]
    fn stale_interrupt_window_is_refreshed() {
        check_stale_interrupt_window(KVM_MP_STATE_RUNNABLE);
    }

    #[test]
    #[ignore = "requires access to /dev/kvm"]
    fn stale_interrupt_window_is_refreshed_while_halted() {
        check_stale_interrupt_window(KVM_MP_STATE_HALTED);
    }
}

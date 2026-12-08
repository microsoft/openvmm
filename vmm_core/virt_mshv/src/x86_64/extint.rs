// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PIC ExtINT delivery through LINT0 for non-isolated partitions.
//!
//! A LINT0 pulse from the userspace PIC marks the VP and kicks its run loop,
//! which requests an interrupt deliverability notification. Once the VP can
//! accept an interrupt, the PIC vector is injected as a pending ExtINT event.

use crate::MshvPartitionInner;
use crate::MshvProcessor;
use crate::VcpuFdExt;
use hvdef::HvDeliverabilityNotificationsRegister;
use hvdef::HvMessage;
use hvdef::HvX64RegisterName;
use hvdef::Vtl;
use hvdef::hypercall::HvRegisterAssoc;
use pal::unix::pthread::Pthread;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use virt::VpIndex;
use virt::io::CpuIo;

impl MshvPartitionInner {
    pub(super) fn pulse_lint(&self, vp_index: VpIndex, vtl: Vtl, lint: u8) {
        if self.isolation.snp().is_some() {
            // MSHV isolated VPs cannot receive PIC ExtINT through LINT0. The
            // legacy PIC/PIT are attached for direct-boot TSC calibration, but
            // the guest must route runtime interrupts through the IOAPIC/MSI
            // path; PIC-dependent isolated guests are not supported.
            tracelimit::warn_ratelimited!(?vp_index, ?vtl, lint, "ignored isolated lint pulse");
            return;
        }
        if vtl != Vtl::Vtl0 || lint != 0 {
            tracelimit::warn_ratelimited!(?vp_index, ?vtl, lint, "unsupported lint pulse");
            return;
        }
        let Some(vp) = self.vps.get(vp_index.index() as usize) else {
            tracelimit::warn_ratelimited!(?vp_index, "lint pulse for invalid VP");
            return;
        };
        vp.extint_pending.store(true, Ordering::Release);
        if let Some(waker) = &*vp.waker.read() {
            waker.wake_by_ref();
        }
        // The VP thread requests the notification before it next runs the VP,
        // so it needs no signal of its own.
        if let Some(thread) = *vp.thread.read() {
            if thread != Pthread::current() {
                thread
                    .signal(libc::SIGRTMIN())
                    .expect("thread cancel signal failed");
            }
        }
    }
}

impl MshvProcessor<'_> {
    /// Requests an interrupt deliverability notification while a LINT0
    /// ExtINT is pending.
    pub(crate) fn request_extint_notification(&mut self) {
        if let Some(notifications) = extint_notifications(
            &self.inner.extint_pending,
            self.deliverability_notifications,
        ) {
            self.partition
                .vmfd
                .register_deliverabilty_notifications(
                    self.vpindex.index(),
                    u64::from(notifications),
                )
                .expect("requesting deliverability is not a fallible operation");
            self.deliverability_notifications = notifications;
        }
    }

    pub(super) fn handle_interrupt_deliverable(&mut self, message: &HvMessage, dev: &impl CpuIo) {
        let message = message.as_message::<hvdef::HvX64InterruptionDeliverableMessage>();
        if message.deliverable_type != hvdef::HvX64PendingInterruptionType::HV_X64_PENDING_INTERRUPT
        {
            tracelimit::warn_ratelimited!(
                deliverable_type = ?message.deliverable_type,
                "unsupported interruption deliverability notification"
            );
            return;
        }

        let notifications = self
            .deliverability_notifications
            .with_interrupt_notification(false);
        self.partition
            .vmfd
            .register_deliverabilty_notifications(self.vpindex.index(), u64::from(notifications))
            .expect("requesting deliverability is not a fallible operation");
        self.deliverability_notifications = notifications;

        if let Some(vector) = take_extint(&self.inner.extint_pending, || {
            dev.acknowledge_pic_interrupt()
        }) {
            let event = hvdef::HvX64PendingExtIntEvent::new()
                .with_event_pending(true)
                .with_event_type(hvdef::HV_X64_PENDING_EVENT_EXT_INT)
                .with_vector(vector);
            self.runner
                .vcpufd
                .set_hvdef_regs(&[HvRegisterAssoc::from((
                    HvX64RegisterName::PendingEvent0,
                    u128::from(event),
                ))])
                .expect("setting a pending ExtINT event is not a fallible operation");
        }
    }
}

/// Returns `notifications` with an interrupt deliverability notification if a
/// LINT0 ExtINT is pending and `notifications` requests none yet.
fn extint_notifications(
    extint_pending: &AtomicBool,
    notifications: HvDeliverabilityNotificationsRegister,
) -> Option<HvDeliverabilityNotificationsRegister> {
    (extint_pending.load(Ordering::Acquire) && !notifications.interrupt_notification())
        .then(|| notifications.with_interrupt_notification(true))
}

/// Takes the pending LINT0 ExtINT, acknowledging the PIC with
/// `acknowledge_pic_interrupt`, and returns the vector to inject, if any.
///
/// The pending ExtINT is cleared first, because acknowledging the PIC can pulse
/// LINT0 again for its next interrupt, and that pulse must stay pending so
/// that the VP requests another notification.
fn take_extint(
    extint_pending: &AtomicBool,
    acknowledge_pic_interrupt: impl FnOnce() -> Option<u8>,
) -> Option<u8> {
    extint_pending.store(false, Ordering::Release);
    acknowledge_pic_interrupt()
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn pulse_during_pic_acknowledgement_requests_another_notification() {
        // A LINT0 pulse is pending, and the VP has cleared the notification
        // that reported that it can take it.
        let extint_pending = AtomicBool::new(true);
        let notifications = HvDeliverabilityNotificationsRegister::new();

        // The PIC holds a second interrupt, so acknowledging the first one
        // pulses LINT0 again.
        let vector = take_extint(&extint_pending, || {
            extint_pending.store(true, Ordering::Release);
            Some(0x30)
        });
        assert_eq!(vector, Some(0x30));
        assert_eq!(
            extint_notifications(&extint_pending, notifications),
            Some(notifications.with_interrupt_notification(true))
        );

        // Acknowledging the second interrupt pulses nothing, so nothing stays
        // pending.
        assert_eq!(take_extint(&extint_pending, || Some(0x31)), Some(0x31));
        assert_eq!(extint_notifications(&extint_pending, notifications), None);
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Types related to supporting an interrupt controller.

pub use vmcore::apic::ApicInterrupt;
pub use x86defs::apic::DeliveryMode;

use inspect::Inspect;
use parking_lot::Mutex;
use std::fmt::Debug;

/// Constructs the Microsoft hypervisor interrupt control for an APIC interrupt.
///
/// Unsupported delivery modes produce an invalid control for the hypervisor to
/// reject, just like other invalid interrupt parameters.
pub fn hv_interrupt_control(interrupt: ApicInterrupt) -> hvdef::HvInterruptControl {
    use hvdef::HvInterruptType;

    let ty = match interrupt.delivery_mode {
        DeliveryMode::FIXED => HvInterruptType::HvX64InterruptTypeFixed,
        DeliveryMode::LOWEST_PRIORITY => HvInterruptType::HvX64InterruptTypeLowestPriority,
        DeliveryMode::SMI => HvInterruptType::HvX64InterruptTypeSmi,
        DeliveryMode::REMOTE_READ => HvInterruptType::HvX64InterruptTypeRemoteRead,
        DeliveryMode::NMI => HvInterruptType::HvX64InterruptTypeNmi,
        DeliveryMode::INIT => HvInterruptType::HvX64InterruptTypeInit,
        DeliveryMode::SIPI => HvInterruptType::HvX64InterruptTypeSipi,
        _ => HvInterruptType(!0),
    };
    hvdef::HvInterruptControl::new()
        .with_interrupt_type(ty)
        .with_x86_level_triggered(interrupt.level_triggered)
        .with_x86_logical_destination_mode(interrupt.logical)
}

/// Backend routing for resolved APIC interrupts from an IO-APIC.
///
/// This is used to map line interrupts, which may be level triggered. Some
/// hypervisors (notably KVM) will not generate EOI exits for a
/// level-triggered interrupt request unless the request has been registered
/// as a route on one of the IO-APIC IRQs.
///
/// `irq` must be less than [`IRQ_LINES`] for both methods; callers (the
/// IO-APIC device) guarantee this, and implementations may panic otherwise.
pub trait IoApicRouting: Send + Sync {
    /// Sets the associated interrupt request for the given irq.
    fn set_irq_route(&self, irq: u8, request: Option<ApicInterrupt>);

    /// Asserts the given irq, using the route established by `set_irq_route`.
    fn assert_irq(&self, irq: u8);
}

/// Trait for controlling interrupt states on a GICv3 interrupt controller.
pub trait ControlGic: Send + Sync {
    /// Sets the assertion state of a GICv3 SPI.
    fn set_spi_irq(&self, irq_id: u32, high: bool);

    /// Pulse for a GICv3 SPI. This is equivalent to asserting and then deasserting the interrupt.
    fn pulse_spi_irq(&self, irq_id: u32) {
        self.set_spi_irq(irq_id, true);
        self.set_spi_irq(irq_id, false);
    }
}

// The number of IRQ lines for the interrupt controller.
pub const IRQ_LINES: usize = 24;

/// A set of IRQ routes.
///
/// This is used to implement [`IoApicRouting`] when the backing hypervisor does
/// not require such routes internally.
#[derive(Debug, Inspect)]
pub struct IrqRoutes {
    #[inspect(
        with = "|x| inspect::adhoc(|req| inspect::iter_by_index(x.lock().iter()).inspect(req))"
    )]
    routes: Mutex<Vec<Option<ApicInterrupt>>>,
}

impl Default for IrqRoutes {
    fn default() -> Self {
        Self::new()
    }
}

impl IrqRoutes {
    pub fn new() -> Self {
        let routes = vec![None; IRQ_LINES];
        Self {
            routes: Mutex::new(routes),
        }
    }

    /// Sets the associated interrupt request for the given irq.
    pub fn set_irq_route(&self, irq: u8, request: Option<ApicInterrupt>) {
        self.routes.lock()[irq as usize] = request;
    }

    /// Asserts the given irq, using the route established by `set_irq_route`.
    ///
    /// Calls `assert` to deliver the interrupt.
    pub fn assert_irq(&self, irq: u8, assert: impl FnOnce(ApicInterrupt)) {
        let request = self.routes.lock()[irq as usize];
        match request {
            Some(request) => {
                assert(request);
            }
            None => {
                tracelimit::warn_ratelimited!(irq, "irq for masked interrupt");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hvdef::HvInterruptType;
    use test_with_tracing::test;

    // Test: Convert MSI requests with each delivery mode to a Microsoft
    //       hypervisor interrupt control.
    // Expected: Each architectural delivery mode maps to the matching
    //       hypervisor interrupt type with the request's trigger and
    //       destination modes; ExtINT, which has no MSI meaning, maps to an
    //       invalid type so the hypervisor rejects it.
    #[test]
    fn hv_interrupt_control_maps_delivery_modes() {
        for (mode, expected) in [
            (
                DeliveryMode::FIXED,
                HvInterruptType::HvX64InterruptTypeFixed,
            ),
            (
                DeliveryMode::LOWEST_PRIORITY,
                HvInterruptType::HvX64InterruptTypeLowestPriority,
            ),
            (DeliveryMode::SMI, HvInterruptType::HvX64InterruptTypeSmi),
            (
                DeliveryMode::REMOTE_READ,
                HvInterruptType::HvX64InterruptTypeRemoteRead,
            ),
            (DeliveryMode::NMI, HvInterruptType::HvX64InterruptTypeNmi),
            (DeliveryMode::INIT, HvInterruptType::HvX64InterruptTypeInit),
            (DeliveryMode::SIPI, HvInterruptType::HvX64InterruptTypeSipi),
            (DeliveryMode::EXTINT, HvInterruptType(!0)),
        ] {
            let control = hv_interrupt_control(ApicInterrupt {
                delivery_mode: mode,
                destination: 3,
                logical: true,
                vector: 0x40,
                level_triggered: true,
                asserted: true,
            });

            assert_eq!(control.interrupt_type(), expected, "{mode:?}");
            assert!(control.x86_level_triggered(), "{mode:?}");
            assert!(control.x86_logical_destination_mode(), "{mode:?}");
        }

        let edge_physical = hv_interrupt_control(ApicInterrupt {
            delivery_mode: DeliveryMode::FIXED,
            destination: 3,
            logical: false,
            vector: 0x40,
            level_triggered: false,
            asserted: false,
        });
        assert!(!edge_physical.x86_level_triggered());
        assert!(!edge_physical.x86_logical_destination_mode());
    }

    // Test: Assert IRQs with no route, with a route, after replacing the
    //       route, and after removing it.
    // Expected: Only routed IRQs are delivered, using the most recently set
    //       route, and other IRQs are unaffected.
    #[test]
    fn irq_routes_deliver_only_the_current_route() {
        let routes = IrqRoutes::new();
        let first = ApicInterrupt {
            delivery_mode: DeliveryMode::FIXED,
            destination: 1,
            logical: false,
            vector: 0x30,
            level_triggered: true,
            asserted: true,
        };
        let second = ApicInterrupt {
            delivery_mode: DeliveryMode::FIXED,
            destination: 2,
            logical: false,
            vector: 0x31,
            level_triggered: true,
            asserted: true,
        };
        let assert_irq = |irq| {
            let mut delivered = None;
            routes.assert_irq(irq, |request| delivered = Some(request));
            delivered
        };

        assert_eq!(assert_irq(5), None);

        routes.set_irq_route(5, Some(first));
        assert_eq!(assert_irq(5), Some(first));
        assert_eq!(assert_irq(6), None);

        routes.set_irq_route(5, Some(second));
        assert_eq!(assert_irq(5), Some(second));

        routes.set_irq_route(5, None);
        assert_eq!(assert_irq(5), None);

        routes.set_irq_route((IRQ_LINES - 1) as u8, Some(first));
        assert_eq!(assert_irq((IRQ_LINES - 1) as u8), Some(first));
    }
}

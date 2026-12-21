// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resolved x86 APIC interrupts and delivery targets.

use inspect::Inspect;
use x86defs::apic::DeliveryMode;

/// A destination for resolved APIC interrupts, not guest MSI messages.
pub trait SignalApicInterrupt: Send + Sync {
    /// Delivers an interrupt whose destination and delivery fields are resolved.
    fn signal_apic_interrupt(&self, interrupt: ApicInterrupt);
}

/// An interrupt ready for APIC delivery, without an MSI address encoding.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Inspect)]
pub struct ApicInterrupt {
    /// The complete physical APIC ID or logical destination.
    #[inspect(hex)]
    pub destination: u32,
    /// Whether `destination` is a logical destination.
    pub logical: bool,
    /// The APIC delivery mode.
    #[inspect(with = "|x| x.0")]
    pub delivery_mode: DeliveryMode,
    /// The interrupt vector.
    pub vector: u8,
    /// Whether delivery is level triggered.
    pub level_triggered: bool,
    /// The interrupt level.
    pub asserted: bool,
}

impl ApicInterrupt {
    /// Creates a physical, edge-triggered APIC interrupt.
    pub fn new(delivery_mode: DeliveryMode, destination: u32, vector: u8) -> Self {
        Self {
            destination,
            logical: false,
            delivery_mode,
            vector,
            level_triggered: false,
            asserted: false,
        }
    }
}

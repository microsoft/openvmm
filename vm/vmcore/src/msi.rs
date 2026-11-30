// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Raw MSI messages and decoded x86 interrupt requests.

use hvdef::HvInterruptType;
use inspect::Inspect;
use x86defs::apic::DeliveryMode;
use x86defs::msi::MsiAddress;
use x86defs::msi::MsiData;

/// A guest-visible MSI message, before interrupt resolution.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Inspect)]
pub struct MsiMessage {
    /// The MSI address.
    #[inspect(hex)]
    pub address: u64,
    /// The MSI data.
    #[inspect(hex)]
    pub data: u32,
}

impl MsiMessage {
    /// Decodes a non-remapped x86 MSI after the remapping decision.
    pub fn decode_x86(self) -> Option<ApicInterrupt> {
        if MsiAddress::from(self.address as u32).address() != x86defs::msi::MSI_ADDRESS {
            tracelimit::warn_ratelimited!(?self, "invalid x86 MSI address");
            return None;
        }
        Some(ApicInterrupt::from_msi(self.address, self.data))
    }
}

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

    /// Decodes a non-remapped guest MSI, including the 15-bit virtualization
    /// extension. An IOMMU must consume remappable messages before this step.
    fn from_msi(address: u64, data: u32) -> Self {
        let address = MsiAddress::from(address as u32);
        let data = MsiData::from(data);
        Self {
            destination: address.virt_destination().into(),
            logical: address.destination_mode_logical(),
            delivery_mode: DeliveryMode(data.delivery_mode()),
            vector: data.vector(),
            level_triggered: data.trigger_mode_level(),
            asserted: data.assert(),
        }
    }

    /// Constructs the Microsoft hypervisor interrupt control.
    ///
    /// Unsupported delivery modes produce an invalid control for the
    /// hypervisor to reject, just like other invalid interrupt parameters.
    pub fn hv_interrupt_control(&self) -> hvdef::HvInterruptControl {
        let ty = match self.delivery_mode {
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
            .with_x86_level_triggered(self.level_triggered)
            .with_x86_logical_destination_mode(self.logical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn guest_msi_decoding_retains_the_virtualization_extension() {
        for destination in [0xff, 0x100, 0x7fff] {
            for logical in [false, true] {
                for (asserted, level_triggered) in
                    [(false, false), (true, false), (false, true), (true, true)]
                {
                    let address = MsiAddress::new()
                        .with_address(x86defs::msi::MSI_ADDRESS)
                        .with_virt_destination(destination)
                        .with_destination_mode_logical(logical);
                    let data = MsiData::new()
                        .with_vector(0x71)
                        .with_delivery_mode(DeliveryMode::LOWEST_PRIORITY.0)
                        .with_assert(asserted)
                        .with_trigger_mode_level(level_triggered);
                    let request = MsiMessage {
                        address: u64::from(address.into_bits()),
                        data: data.into_bits(),
                    };
                    assert_eq!(
                        request.decode_x86().unwrap(),
                        ApicInterrupt {
                            destination: destination.into(),
                            logical,
                            delivery_mode: DeliveryMode::LOWEST_PRIORITY,
                            vector: 0x71,
                            level_triggered,
                            asserted,
                        }
                    );
                }
            }
        }
    }
}

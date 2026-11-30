// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Raw MSI messages and decoded x86 interrupt requests.

use hvdef::HvInterruptType;
use inspect::Inspect;
use x86defs::apic::DeliveryMode;
use x86defs::msi::MsiAddress;
use x86defs::msi::MsiData;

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
    /// Decodes a non-remapped guest MSI, including the 15-bit virtualization
    /// extension. An IOMMU must consume remappable messages before this step.
    pub fn from_msi(address: u64, data: u32) -> Self {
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

/// An untranslated MSI or an already decoded x86 APIC interrupt.
///
/// Remapped APIC destinations must never be encoded using the guest MSI
/// virtualization extension, which cannot represent all x2APIC destinations.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Inspect)]
#[inspect(tag = "type")]
pub enum MsiRequest {
    /// Guest-visible MSI address and data, before interrupt remapping.
    Msi {
        /// The MSI address.
        #[inspect(hex)]
        address: u64,
        /// The MSI data.
        #[inspect(hex)]
        data: u32,
    },
    /// An interrupt whose destination and delivery fields are already resolved.
    X86(ApicInterrupt),
}

impl MsiRequest {
    /// Creates an x86 interrupt without encoding its destination as an MSI.
    pub fn new_x86(
        mode: DeliveryMode,
        destination: u32,
        is_logical_destination: bool,
        vector: u8,
        is_level_triggered: bool,
    ) -> Self {
        Self::X86(ApicInterrupt {
            destination,
            logical: is_logical_destination,
            delivery_mode: mode,
            vector,
            level_triggered: is_level_triggered,
            asserted: is_level_triggered,
        })
    }

    /// Resolves an x86 request after optional interrupt remapping.
    pub fn as_x86(&self) -> ApicInterrupt {
        match *self {
            Self::Msi { address, data } => ApicInterrupt::from_msi(address, data),
            Self::X86(interrupt) => interrupt,
        }
    }

    /// Constructs the Microsoft hypervisor interrupt control for this request.
    pub fn hv_x86_interrupt_control(&self) -> hvdef::HvInterruptControl {
        self.as_x86().hv_interrupt_control()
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
                    let request = MsiRequest::Msi {
                        address: u64::from(address.into_bits()),
                        data: data.into_bits(),
                    };
                    assert_eq!(
                        request.as_x86(),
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

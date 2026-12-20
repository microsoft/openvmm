// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Raw MSI messages and ordinary x86 MSI decoding.

use crate::apic::ApicInterrupt;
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
    /// Decodes a non-remapped x86 MSI after the remapping decision, including
    /// the guest 15-bit destination virtualization extension.
    pub fn decode_x86(self) -> Option<ApicInterrupt> {
        let address = MsiAddress::from(self.address as u32);
        if address.address() != x86defs::msi::MSI_ADDRESS {
            tracelimit::warn_ratelimited!(?self, "invalid x86 MSI address");
            return None;
        }
        let data = MsiData::from(self.data);
        Some(ApicInterrupt {
            destination: address.virt_destination().into(),
            logical: address.destination_mode_logical(),
            delivery_mode: DeliveryMode(data.delivery_mode()),
            vector: data.vector(),
            level_triggered: data.trigger_mode_level(),
            asserted: data.assert(),
        })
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

    const INVALID_PREFIX_DESTINATION: u16 = 0x123;
    const INVALID_PREFIX_VECTOR: u8 = 0x42;
    const MAX_ADDRESS_PREFIX: u16 = 0xfff;

    // Test: Decode x86 MSI messages whose 12-bit address prefix differs from
    //       MSI_ADDRESS while carrying otherwise valid destination and data.
    // Expected: decode_x86 returns None for every non-MSI address prefix.
    #[test]
    fn invalid_x86_msi_address_prefix_is_rejected() {
        let data = MsiData::new()
            .with_vector(INVALID_PREFIX_VECTOR)
            .with_delivery_mode(DeliveryMode::FIXED.0)
            .into_bits();
        let valid = x86defs::msi::MSI_ADDRESS;
        for prefix in [0, valid - 1, valid + 1, MAX_ADDRESS_PREFIX] {
            let address = MsiAddress::new()
                .with_address(prefix)
                .with_virt_destination(INVALID_PREFIX_DESTINATION)
                .into_bits();
            let request = MsiMessage {
                address: u64::from(address),
                data,
            };
            assert_eq!(request.decode_x86(), None);
        }
    }
}

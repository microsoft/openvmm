// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Code to bridge between the `vmotherboard` interrupt controller and a `virt`
//! partition APIC.

use hvdef::Vtl;
use pci_core::msi::SignalMsi;
use std::sync::Arc;
use virt::X86Partition;
use vm_topology::processor::VpIndex;
use vmcore::apic::SignalApicInterrupt;
use vmcore::line_interrupt::LineSetTarget;
use vmcore::msi::MsiMessage;

/// Decodes non-remapped guest MSIs before resolved APIC delivery.
pub struct ApicMsiTarget {
    target: Arc<dyn SignalApicInterrupt>,
}

impl ApicMsiTarget {
    pub fn new(target: Arc<dyn SignalApicInterrupt>) -> Self {
        Self { target }
    }
}

impl SignalMsi for ApicMsiTarget {
    fn signal_msi(&self, _devid: Option<u32>, address: u64, data: u32) {
        if let Some(interrupt) = (MsiMessage { address, data }).decode_x86() {
            self.target.signal_apic_interrupt(interrupt);
        }
    }
}

/// A [`LineSetTarget`] implementation that raises APIC local interrupt lines.
pub struct ApicLintLineTarget<T: X86Partition> {
    partition: Arc<T>,
    vtl: Vtl,
}

impl<T: X86Partition> ApicLintLineTarget<T> {
    /// Creates a new APIC LINT line set target.
    pub fn new(partition: Arc<T>, vtl: Vtl) -> Self {
        Self { partition, vtl }
    }
}

impl<T: X86Partition> LineSetTarget for ApicLintLineTarget<T> {
    fn set_irq(&self, vector: u32, high: bool) {
        if !high {
            return;
        }
        let vp_index = VpIndex::new(vector / 2);
        let lint = vector % 2;
        self.partition.pulse_lint(vp_index, self.vtl, lint as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use test_with_tracing::test;
    use vmcore::apic::ApicInterrupt;
    use x86defs::apic::DeliveryMode;
    use x86defs::msi::MsiAddress;
    use x86defs::msi::MsiData;

    #[derive(Default)]
    struct RecordInterrupts(Mutex<Vec<ApicInterrupt>>);

    impl SignalApicInterrupt for RecordInterrupts {
        fn signal_apic_interrupt(&self, interrupt: ApicInterrupt) {
            self.0.lock().push(interrupt);
        }
    }

    #[test]
    fn msi_target_decodes_guest_messages_and_rejects_invalid_addresses() {
        let target = Arc::new(RecordInterrupts::default());
        let ingress = ApicMsiTarget::new(target.clone());
        let address = MsiAddress::new()
            .with_address(x86defs::msi::MSI_ADDRESS)
            .with_virt_destination(0x7fff)
            .with_destination_mode_logical(true);
        let data = MsiData::new()
            .with_vector(0x71)
            .with_delivery_mode(DeliveryMode::LOWEST_PRIORITY.0)
            .with_trigger_mode_level(true)
            .with_assert(true);
        ingress.signal_msi(Some(0x1234), address.into_bits().into(), data.into_bits());
        ingress.signal_msi(None, 0, data.into_bits());

        assert_eq!(
            *target.0.lock(),
            [ApicInterrupt {
                destination: 0x7fff,
                logical: true,
                delivery_mode: DeliveryMode::LOWEST_PRIORITY,
                vector: 0x71,
                level_triggered: true,
                asserted: true,
            }]
        );
    }
}

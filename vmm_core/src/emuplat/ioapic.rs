// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::sync::Arc;

pub struct IoApicRouting<T: ?Sized>(pub Arc<T>);

impl<T: ?Sized + virt::irqcon::IoApicRouting> chipset_resources::ioapic::IoApicRouting
    for IoApicRouting<T>
{
    fn assert(&self, index: u8) {
        self.0.assert_irq(index);
    }

    fn set_route(&self, index: u8, request: Option<(u64, u32)>) {
        self.0.set_irq_route(
            index,
            request
                .and_then(|(address, data)| vmcore::msi::MsiMessage { address, data }.decode_x86()),
        )
    }
}

pub struct RawIoApicRouting<T: ?Sized>(pub Arc<T>);

impl<T: ?Sized + chipset_resources::ioapic::IoApicRouting> chipset_resources::ioapic::IoApicRouting
    for RawIoApicRouting<T>
{
    fn assert(&self, index: u8) {
        self.0.assert(index);
    }

    fn set_route(&self, index: u8, request: Option<(u64, u32)>) {
        self.0.set_route(index, request);
    }
}

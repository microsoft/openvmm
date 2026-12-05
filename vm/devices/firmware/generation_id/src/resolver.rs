// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource resolver for the standalone generation ID device.

use crate::GenerationIdRuntimeDeps;
use crate::device::GenerationIdDevice;
use chipset_device_resources::GPE0_LINE_SET;
use chipset_device_resources::IRQ_LINE_SET;
use chipset_device_resources::ResolveChipsetDeviceHandleParams;
use chipset_device_resources::ResolvedChipsetDevice;
use chipset_resources::generation_id::GenerationIdDeviceHandle;
use chipset_resources::generation_id::GenerationIdNotify;
use guestmem::GuestMemory;
use vm_resource::ResolveResource;
use vm_resource::kind::ChipsetDeviceHandleKind;

/// A resolver for standalone generation ID devices. The platform registers it
/// with the host view of the buffer it maps into the guest.
pub struct GenerationIdResolver {
    buffer: GuestMemory,
}

impl GenerationIdResolver {
    /// Creates a resolver whose devices write the generation ID at offset 0 of
    /// `buffer`.
    pub fn new(buffer: GuestMemory) -> Self {
        Self { buffer }
    }
}

impl ResolveResource<ChipsetDeviceHandleKind, GenerationIdDeviceHandle> for GenerationIdResolver {
    type Output = ResolvedChipsetDevice;
    type Error = std::convert::Infallible;

    fn resolve(
        &self,
        resource: GenerationIdDeviceHandle,
        input: ResolveChipsetDeviceHandleParams<'_>,
    ) -> Result<Self::Output, Self::Error> {
        let GenerationIdDeviceHandle {
            initial_generation_id,
            generation_id_recv,
            notify,
        } = resource;

        let notify_interrupt = match notify {
            GenerationIdNotify::Gpe0(bit) => input.configure.new_line(GPE0_LINE_SET, "genid", bit),
            GenerationIdNotify::Irq(line) => input.configure.new_line(IRQ_LINE_SET, "genid", line),
        };
        // Publish a new ID (e.g. after a snapshot restore) before guest code
        // runs.
        input.configure.start_before_processors();

        Ok(GenerationIdDevice::new(
            initial_generation_id,
            GenerationIdRuntimeDeps {
                gm: self.buffer.clone(),
                generation_id_recv,
                notify_interrupt,
            },
        )
        .into())
    }
}

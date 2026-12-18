// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A standalone VM Generation ID chipset device, for platforms where no
//! firmware hosts the generation ID (e.g. Linux direct boot). The platform
//! reserves the buffer in guest RAM and describes it to the guest in its ACPI
//! tables.

use crate::GenerationId;
use crate::GenerationIdRuntimeDeps;
use chipset_device::ChipsetDevice;
use chipset_device::poll_device::PollDevice;
use inspect::InspectMut;
use vmcore::device_state::ChangeDeviceState;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;

/// Standalone generation ID device with a platform-provided buffer.
#[derive(InspectMut)]
pub struct GenerationIdDevice {
    #[inspect(mut)]
    generation_id: GenerationId,
}

impl GenerationIdDevice {
    /// Creates a new device whose buffer is at `gpa` in `deps.gm`. The initial
    /// ID is written only for a fresh boot; a restored buffer is part of the
    /// restored guest RAM.
    pub fn new(
        initial_generation_id: [u8; 16],
        deps: GenerationIdRuntimeDeps,
        gpa: u64,
        is_restoring: bool,
    ) -> Self {
        let mut generation_id = GenerationId::new(initial_generation_id, deps);
        generation_id.set_fixed_address(gpa);
        if !is_restoring {
            generation_id.write_to_guest();
        }
        Self { generation_id }
    }
}

impl ChangeDeviceState for GenerationIdDevice {
    fn start(&mut self) {}

    async fn stop(&mut self) {}

    async fn reset(&mut self) {
        self.generation_id.reset();
    }
}

impl ChipsetDevice for GenerationIdDevice {
    fn supports_poll_device(&mut self) -> Option<&mut dyn PollDevice> {
        Some(self)
    }
}

impl PollDevice for GenerationIdDevice {
    fn poll_device(&mut self, cx: &mut std::task::Context<'_>) {
        self.generation_id.poll(cx);
    }
}

mod save_restore {
    use super::*;

    pub mod state {
        use crate::GenerationId;
        use mesh::payload::Protobuf;
        use vmcore::save_restore::SaveRestore;
        use vmcore::save_restore::SavedStateRoot;

        #[derive(Protobuf, SavedStateRoot)]
        #[mesh(package = "chipset.generation_id")]
        pub struct SavedState {
            #[mesh(1)]
            pub generation_id: <GenerationId as SaveRestore>::SavedState,
        }
    }

    impl SaveRestore for GenerationIdDevice {
        type SavedState = state::SavedState;

        fn save(&mut self) -> Result<Self::SavedState, SaveError> {
            Ok(state::SavedState {
                generation_id: self.generation_id.save()?,
            })
        }

        fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
            self.generation_id.restore(state.generation_id)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guestmem::GuestMemory;
    use vmcore::line_interrupt::LineInterrupt;

    const GPA: u64 = 0x1000;

    fn new_device(gm: &GuestMemory, is_restoring: bool) -> GenerationIdDevice {
        GenerationIdDevice::new(
            [1; 16],
            GenerationIdRuntimeDeps {
                gm: gm.clone(),
                generation_id_recv: mesh::channel().1,
                notify_interrupt: LineInterrupt::detached(),
            },
            GPA,
            is_restoring,
        )
    }

    fn guest_id(gm: &GuestMemory) -> [u8; 16] {
        let mut id = [0; 16];
        gm.read_at(GPA, &mut id).unwrap();
        id
    }

    #[test]
    fn only_fresh_boot_writes_initial_id() {
        let gm = GuestMemory::allocate(0x2000);
        gm.write_at(GPA, &[2; 16]).unwrap();

        // A restored buffer is part of guest RAM and must be left as is.
        let mut dev = new_device(&gm, true);
        dev.start();
        assert_eq!(guest_id(&gm), [2; 16]);

        new_device(&gm, false);
        assert_eq!(guest_id(&gm), [1; 16]);
    }
}

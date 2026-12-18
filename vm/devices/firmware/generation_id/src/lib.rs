// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Implementation of Generation ID services (shared across both PCAT and UEFI)

#![forbid(unsafe_code)]

pub mod device;
pub mod resolver;

use guestmem::GuestMemory;
use inspect::InspectMut;
use mesh::RecvError;
use std::task::Context;
use std::task::Poll;
use vmcore::line_interrupt::LineInterrupt;

/// Various runtime objects used by the GenerationId device.
#[expect(missing_docs)] // self-explanatory fields
pub struct GenerationIdRuntimeDeps {
    pub gm: GuestMemory,
    pub generation_id_recv: mesh::Receiver<[u8; 16]>,
    pub notify_interrupt: LineInterrupt,
}

/// Device providing initial and dynamic Generation ID update capabilities.
#[derive(InspectMut)]
#[inspect(extra = "GenerationId::inspect_extra")]
pub struct GenerationId {
    // Runtime glue
    #[inspect(skip)]
    rt: GenerationIdRuntimeDeps,

    // Static configuration
    /// Address, within `rt.gm`, of a buffer provided by the platform instead
    /// of reported by firmware (e.g. Linux direct boot).
    #[inspect(hex)]
    fixed_address: Option<u64>,

    // Volatile state
    id: [u8; 16],
    #[inspect(with = "ptr_to_opt_u64")]
    ptr: [Option<u32>; 2],
    /// A new ID that was received while the VM was stopped and saved before
    /// the guest was given it. It is applied when the VM next runs.
    pending: Option<[u8; 16]>,
}

impl GenerationId {
    fn inspect_extra(&mut self, resp: &mut inspect::Response<'_>) {
        resp.field_mut_with("force_update", |update| {
            let v = if let Some(update) = update {
                let update = update.parse()?;
                if update {
                    let mut id = [0; 16];
                    getrandom::fill(&mut id).unwrap();
                    self.set_and_update_generation_id(id);
                    tracing::info!("Force updated genid...");
                }
                update
            } else {
                false
            };
            Result::<_, std::str::ParseBoolError>::Ok(v.to_string())
        });
    }
}

impl GenerationId {
    /// Construct a new GenerationId device.
    pub fn new(initial_generation_id: [u8; 16], platform: GenerationIdRuntimeDeps) -> Self {
        Self {
            fixed_address: None,
            id: initial_generation_id,
            ptr: [None, None],
            pending: None,
            rt: platform,
        }
    }

    /// Use a platform-provided buffer at `address` within
    /// `GenerationIdRuntimeDeps::gm` instead of waiting for the firmware to
    /// report one. Call [`Self::write_to_guest`] to publish the current ID
    /// there.
    pub fn set_fixed_address(&mut self, address: u64) {
        self.fixed_address = Some(address);
        self.ptr = gpa_to_ptr(address);
    }

    /// Reset the GenerationId state back to what it was when first constructed.
    pub fn reset(&mut self) {
        // Just reset the pointer, not the ID. Since this is not a "time travel"
        // event, there is no need to change the ID.
        self.ptr = self.initial_ptr();
    }

    /// Writes the current generation ID to guest memory, if the buffer
    /// location is known.
    pub fn write_to_guest(&self) {
        self.update_generation_id();
    }

    /// Update the low bits of the generation id pointer.
    pub fn write_generation_id_low(&mut self, data: u32) {
        self.set_ptr(0, data)
    }

    /// Update the high bits of the generation id pointer.
    pub fn write_generation_id_high(&mut self, data: u32) {
        self.set_ptr(1, data)
    }

    /// Polls for new generation IDs.
    pub fn poll(&mut self, cx: &mut Context<'_>) {
        while let Poll::Ready(val) = self.rt.generation_id_recv.poll_recv(cx) {
            match val {
                Ok(val) => {
                    tracelimit::info_ratelimited!("new VM generation ID from host");
                    // A newer ID replaces one saved before the VM ran.
                    self.pending = None;
                    self.set_and_update_generation_id(val)
                }
                Err(RecvError::Closed) => break,
                Err(err) => {
                    tracing::error!(
                        error = &err as &dyn std::error::Error,
                        "Error receiving generation ID"
                    );
                    break;
                }
            }
        }
        if let Some(id) = self.pending.take() {
            self.set_and_update_generation_id(id);
        }
    }

    fn initial_ptr(&self) -> [Option<u32>; 2] {
        match self.fixed_address {
            Some(address) => gpa_to_ptr(address),
            None => [None; 2],
        }
    }

    /// Attempts to write the current generation ID into guest memory at
    /// the specified location by the BIOS (PCAT/UEFI).
    fn update_generation_id(&self) {
        if let Some(ptr) = ptr_to_opt_u64(&self.ptr) {
            if let Err(e) = self.rt.gm.write_at(ptr, &self.id) {
                tracelimit::error_ratelimited!(
                    error = &e as &dyn std::error::Error,
                    "failed to write generation ID"
                )
            }
        }
    }

    /// Sets and updates generation id
    fn set_and_update_generation_id(&mut self, val: [u8; 16]) {
        self.id = val;
        self.update_generation_id();

        // Pulse the interrupt line.
        //
        // Ideally there would be some notification from the firmware to clear
        // the interrupt line, but the current firmware DSDT implementations do
        // not do this.
        self.rt.notify_interrupt.set_level(true);
        self.rt.notify_interrupt.set_level(false);
    }

    fn set_ptr(&mut self, index: usize, data: u32) {
        self.ptr[index] = Some(data);
        self.update_generation_id();
    }
}

/// Convert the lo/hi pair of genid prt registers to a single u64, returning
/// `None` if either ho/lo register has yet to be set.
fn ptr_to_opt_u64(ptr: &[Option<u32>; 2]) -> Option<u64> {
    Some(((ptr[1]? as u64) << 32) | ptr[0]? as u64)
}

fn gpa_to_ptr(gpa: u64) -> [Option<u32>; 2] {
    [Some(gpa as u32), Some((gpa >> 32) as u32)]
}

mod save_restore {
    use super::*;
    use vmcore::save_restore::RestoreError;
    use vmcore::save_restore::SaveError;
    use vmcore::save_restore::SaveRestore;

    mod state {
        use mesh::payload::Protobuf;

        #[derive(Protobuf)]
        #[mesh(package = "firmware.generation_id")]
        pub struct SavedState {
            #[mesh(1)]
            pub id: [u8; 16],
            #[mesh(2)]
            pub ptr: [Option<u32>; 2],
            #[mesh(3)]
            pub pending: Option<[u8; 16]>,
        }
    }

    impl SaveRestore for GenerationId {
        type SavedState = state::SavedState;

        fn save(&mut self) -> Result<Self::SavedState, SaveError> {
            // An ID can still be queued if the VM is saved before it runs
            // (e.g. a clone saved right after restore). Keep it so it isn't
            // lost.
            while let Ok(id) = self.rt.generation_id_recv.try_recv() {
                self.pending = Some(id);
            }

            let Self {
                rt: _,
                fixed_address: _,
                id,
                ptr,
                pending,
            } = *self;

            let saved_state = state::SavedState { id, ptr, pending };
            Ok(saved_state)
        }

        fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
            let state::SavedState { id, ptr, pending } = state;

            self.id = id;
            self.ptr = ptr;
            self.pending = pending;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GPA: u64 = 0x1000;

    #[test]
    fn fixed_address_survives_reset() {
        let gm = GuestMemory::allocate(0x2000);
        let mut dev = GenerationId::new(
            [1; 16],
            GenerationIdRuntimeDeps {
                gm: gm.clone(),
                generation_id_recv: mesh::channel().1,
                notify_interrupt: LineInterrupt::detached(),
            },
        );
        dev.set_fixed_address(GPA);
        dev.reset();
        dev.write_to_guest();
        let mut id = [0; 16];
        gm.read_at(GPA, &mut id).unwrap();
        assert_eq!(id, [1; 16]);
    }

    #[test]
    fn id_queued_at_save_is_applied_when_restored_vm_runs() {
        use vmcore::save_restore::SaveRestore;

        let gm = GuestMemory::allocate(0x2000);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let new_device = |recv| {
            let mut dev = GenerationId::new(
                [1; 16],
                GenerationIdRuntimeDeps {
                    gm: gm.clone(),
                    generation_id_recv: recv,
                    notify_interrupt: LineInterrupt::detached(),
                },
            );
            dev.set_fixed_address(GPA);
            dev
        };
        let guest_id = || {
            let mut id = [0; 16];
            gm.read_at(GPA, &mut id).unwrap();
            id
        };

        // A clone is saved before it runs, with its new ID still queued.
        let (send, recv) = mesh::channel();
        let mut clone = new_device(recv);
        send.send([2; 16]);
        let saved = clone.save().unwrap();

        // Restored as the same VM, it gets that ID when it runs.
        let mut restored = new_device(mesh::channel().1);
        restored.restore(saved).unwrap();
        restored.poll(&mut cx);
        assert_eq!(guest_id(), [2; 16]);

        // Restored as a clone again, the newer ID replaces it.
        let (send, recv) = mesh::channel();
        let mut reclone = new_device(recv);
        reclone.restore(clone.save().unwrap()).unwrap();
        send.send([3; 16]);
        reclone.poll(&mut cx);
        assert_eq!(guest_id(), [3; 16]);
    }
}

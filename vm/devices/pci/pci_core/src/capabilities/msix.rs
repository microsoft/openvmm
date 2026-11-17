// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! MSI-X Capability.

use super::PciCapability;
use crate::msi::MsiRoute;
use crate::msi::MsiTarget;
use crate::spec::caps::CapabilityId;
use crate::spec::caps::msix::MsixCapabilityHeader;
use crate::spec::caps::msix::MsixTableEntryIdx;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use inspect::Inspect;
use inspect::InspectMut;
use pal_event::Event;
use parking_lot::Mutex;
use std::fmt::Debug;
use std::sync::Arc;
use vmcore::interrupt::Interrupt;
use vmcore::interrupt::InterruptTarget;

#[derive(Debug, Inspect)]
struct MsiTableLocation {
    #[inspect(hex)]
    // MSI-X table offsets are, per spec, no larger than 32 bits.
    offset: u32,
    bar: u8,
}

impl MsiTableLocation {
    fn new(bar: u8, offset: u32) -> Self {
        assert!(bar < 6);
        assert!(offset & 7 == 0);
        Self { offset, bar }
    }

    fn read_u32(&self) -> u32 {
        self.offset | self.bar as u32
    }
}

#[derive(Inspect)]
struct MsixCapability {
    count: u16,
    #[inspect(with = "|x| inspect::adhoc(|req| x.lock().inspect_mut(req))")]
    state: Arc<Mutex<MsixState>>,
    config_table_location: MsiTableLocation,
    pending_bits_location: MsiTableLocation,
}

impl PciCapability for MsixCapability {
    fn label(&self) -> &str {
        "msi-x"
    }

    fn capability_id(&self) -> CapabilityId {
        CapabilityId::MSIX
    }

    fn len(&self) -> usize {
        12
    }

    fn read(&self, offset: u16, mut value: ByteEnabledDwordRead<'_>) {
        match MsixCapabilityHeader(offset) {
            MsixCapabilityHeader::CONTROL_CAPS => {
                value.set_low_high(
                    CapabilityId::MSIX.0.into(),
                    (self.count - 1) | if self.state.lock().enabled { 0x8000 } else { 0 },
                );
            }
            MsixCapabilityHeader::OFFSET_TABLE => value.set(self.config_table_location.read_u32()),
            MsixCapabilityHeader::OFFSET_PBA => value.set(self.pending_bits_location.read_u32()),
            _ => panic!("Unreachable read offset {}", offset),
        }
    }

    fn write(&mut self, offset: u16, val: ByteEnabledDwordWrite) {
        match MsixCapabilityHeader(offset) {
            MsixCapabilityHeader::CONTROL_CAPS => {
                const MSIX_ENABLE_BIT_MASK: u32 = 0x8000_0000;
                if val.valid_mask() & MSIX_ENABLE_BIT_MASK != 0 {
                    let mut state = self.state.lock();
                    let was_enabled = state.enabled;
                    let new_enabled = (val.extract() & MSIX_ENABLE_BIT_MASK) != 0;

                    state.enabled = new_enabled;
                    if was_enabled && !new_enabled {
                        for entry in &mut state.vectors {
                            if entry.is_enabled(true) {
                                entry.msi.disable();
                            }
                        }
                    } else if new_enabled && !was_enabled {
                        for entry in &mut state.vectors {
                            if entry.is_enabled(true) {
                                entry.msi.enable(
                                    entry.state.address,
                                    entry.state.data,
                                    entry.state.is_pending,
                                );
                                entry.state.is_pending = false;
                            }
                        }
                    }
                }
            }
            MsixCapabilityHeader::OFFSET_TABLE | MsixCapabilityHeader::OFFSET_PBA => {
                tracelimit::warn_ratelimited!(
                    "Unexpected write offset {:?}",
                    MsixCapabilityHeader(offset)
                )
            }
            _ => panic!("Unreachable write offset {}", offset),
        }
    }

    fn reset(&mut self) {
        let mut state = self.state.lock();
        state.enabled = false;
        for vector in &mut state.vectors {
            vector.msi.disable();
            vector.state = EntryState::new();
        }
    }
}

#[derive(Clone, Inspect, Debug)]
pub(crate) struct MsiInterrupt(#[inspect(flatten)] Arc<Mutex<MsiInterruptInner>>);

#[derive(Inspect)]
struct MsiInterruptInner {
    #[inspect(skip)]
    target: MsiTarget,
    /// Optional kernel-mediated route for direct interrupt delivery.
    /// When present, `enable()`/`disable()` automatically program the
    /// kernel's MSI routing alongside the userspace `MsiTarget` path.
    #[inspect(skip)]
    route: Option<MsiRoute>,
    pending: bool,
    enabled: bool,
    #[inspect(hex)]
    address: u64,
    #[inspect(hex)]
    data: u32,
}

impl Debug for MsiInterruptInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MsiInterruptInner")
            .field("pending", &self.pending)
            .field("enabled", &self.enabled)
            .field("address", &self.address)
            .field("data", &self.data)
            .field("has_route", &self.route.is_some())
            .finish_non_exhaustive()
    }
}

impl MsiInterruptInner {
    fn signal_msi(&self) {
        self.target.signal_msi(self.address, self.data);
    }

    fn enable_route(&self, route: &MsiRoute) {
        route.enable(self.address, self.data);
    }
}

impl MsiInterrupt {
    pub fn new(target: MsiTarget) -> Self {
        Self(Arc::new(Mutex::new(MsiInterruptInner {
            target,
            route: None,
            pending: false,
            enabled: false,
            address: 0,
            data: 0,
        })))
    }

    pub fn enable(&self, address: u64, data: u32, set_pending: bool) {
        let mut state = self.0.lock();
        state.pending |= set_pending;
        state.address = address;
        state.data = data;
        state.enabled = true;

        // Program the kernel route if present.
        if let Some(route) = &state.route {
            state.enable_route(route);
        }

        if state.pending {
            state.signal_msi();
            state.pending = false;
        }
    }

    pub fn disable(&self) {
        let mut state = self.0.lock();
        state.enabled = false;
        if let Some(route) = &state.route {
            route.disable();
        }
    }

    pub fn drain_pending(&self) -> bool {
        let mut state = self.0.lock();
        if let Some(route) = &state.route {
            state.pending |= route.consume_pending();
        }
        let was_pending = state.pending;
        state.pending = false;
        was_pending
    }

    /// Returns whether an interrupt is pending, as
    /// [`drain_pending`](Self::drain_pending) does, but leaves it pending.
    pub fn holds_pending(&self) -> bool {
        let state = self.0.lock();
        if state.pending {
            return true;
        }
        match &state.route {
            Some(route) if route.consume_pending() => {
                // Put the interrupt back on the route's event, which the
                // route delivers once it is enabled again.
                route.event().signal();
                true
            }
            _ => false,
        }
    }

    pub fn interrupt(&self) -> Interrupt {
        Interrupt::from_target(MsiInterruptTarget(self.0.clone()))
    }
}

/// [`InterruptTarget`] for MSI-X vectors that lazily allocates an irqfd
/// route when [`event()`](InterruptTarget::event) is first called.
struct MsiInterruptTarget(Arc<Mutex<MsiInterruptInner>>);

impl InterruptTarget for MsiInterruptTarget {
    fn deliver(&self) {
        let mut state = self.0.lock();
        if state.enabled {
            state.signal_msi();
        } else {
            state.pending = true;
        }
    }

    fn event(&self) -> Option<Arc<Event>> {
        let mut state = self.0.lock();
        if let Some(route) = &state.route {
            return Some(Arc::new(route.event().clone()));
        }
        let route = match state.target.new_route() {
            Some(Ok(route)) => route,
            Some(Err(e)) => {
                tracelimit::warn_ratelimited!(error = ?e, "failed to allocate MSI route");
                return None;
            }
            None => return None,
        };
        if state.enabled {
            state.enable_route(&route);
        } else {
            route.disable();
        }
        let event = Arc::new(route.event().clone());
        state.route = Some(route);
        Some(event)
    }
}

struct MsixMessageTableEntry {
    msi: MsiInterrupt,
    state: EntryState,
}

impl InspectMut for MsixMessageTableEntry {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        req.respond()
            .hex("address", self.state.address)
            .hex("data", self.state.data)
            .hex("control", self.state.control)
            .field("enabled", self.state.control & 1 == 0)
            .field("is_pending", self.check_is_pending(true))
            // Delivery state, which can diverge from the table above (e.g. an
            // interrupt latched while masked).
            .field("msi", &self.msi);
    }
}

#[derive(Debug)]
struct EntryState {
    address: u64,
    data: u32,
    control: u32,
    is_pending: bool,
}

impl EntryState {
    fn new() -> Self {
        Self {
            address: 0,
            data: 0,
            control: 1,
            is_pending: false,
        }
    }
}

impl MsixMessageTableEntry {
    fn new(msi: MsiInterrupt) -> Self {
        Self {
            msi,
            state: EntryState::new(),
        }
    }

    fn read_u32(&self, offset: u64) -> u32 {
        match MsixTableEntryIdx(offset) {
            MsixTableEntryIdx::MSG_ADDR_LO => self.state.address as u32,
            MsixTableEntryIdx::MSG_ADDR_HI => (self.state.address >> 32) as u32,
            MsixTableEntryIdx::MSG_DATA => self.state.data,
            MsixTableEntryIdx::VECTOR_CTL => self.state.control,
            _ => panic!("Unexpected read offset {}", offset),
        }
    }

    fn write_u32(&mut self, offset: u64, val: u32) {
        match MsixTableEntryIdx(offset) {
            MsixTableEntryIdx::MSG_ADDR_LO => {
                self.state.address = (self.state.address & 0xffffffff00000000) | val as u64
            }
            MsixTableEntryIdx::MSG_ADDR_HI => {
                self.state.address = (val as u64) << 32 | self.state.address & 0xffffffff
            }
            MsixTableEntryIdx::MSG_DATA => self.state.data = val,
            MsixTableEntryIdx::VECTOR_CTL => self.state.control = val,
            _ => panic!("Unexpected write offset {}", offset),
        }
    }

    fn is_enabled(&self, global_enabled: bool) -> bool {
        global_enabled && self.state.control & 1 == 0
    }

    fn check_is_pending(&mut self, global_enabled: bool) -> bool {
        if !self.state.is_pending && !self.is_enabled(global_enabled) {
            self.state.is_pending = self.msi.drain_pending();
        }
        self.state.is_pending
    }
}

#[derive(InspectMut)]
struct MsixState {
    enabled: bool,
    #[inspect(mut, with = "inspect_entries")]
    vectors: Vec<MsixMessageTableEntry>,
}

fn inspect_entries(entries: &mut [MsixMessageTableEntry]) -> impl '_ + InspectMut {
    inspect::adhoc_mut(|req| {
        let mut resp = req.respond();
        for (i, entry) in entries.iter_mut().enumerate() {
            resp.field_mut(&i.to_string(), entry);
        }
    })
}

/// Emulator for the hardware-level interface required to configure and trigger
/// MSI-X interrupts on a PCI device.
#[derive(Clone)]
pub struct MsixEmulator {
    state: Arc<Mutex<MsixState>>,
    // PBA offsets, per spec, are no larger than 32 bits.
    pending_bits_offset: u32,
    pending_bits_dword_count: u16,
}

impl MsixEmulator {
    /// Create a new [`MsixEmulator`] instance, along with with its associated
    /// [`PciCapability`] structure.
    ///
    /// This implementation of MSI-X expects a dedicated BAR to store the vector
    /// and pending tables.
    ///
    /// * * *
    ///
    /// DEVNOTE: This current implementation of MSI-X isn't particularly
    /// "flexible" with respect to the various ways the PCI spec allows MSI-X to
    /// be implemented. e.g: it uses a shared BAR for the table and BPA, with
    /// fixed offsets into the BAR for both of those tables. It would be nice to
    /// re-visit this code and make it more flexible.
    pub fn new(bar: u8, count: u16, msi_target: &MsiTarget) -> (Self, impl PciCapability + use<>) {
        let state = MsixState {
            enabled: false,
            vectors: (0..count)
                .map(|_| MsixMessageTableEntry::new(MsiInterrupt::new(msi_target.clone())))
                .collect(),
        };
        let state = Arc::new(Mutex::new(state));
        let pending_bits_offset = count as u32 * 16;
        (
            Self {
                state: state.clone(),
                pending_bits_offset,
                pending_bits_dword_count: count.div_ceil(32),
            },
            MsixCapability {
                count,
                state,
                config_table_location: MsiTableLocation::new(bar, 0),
                pending_bits_location: MsiTableLocation::new(bar, pending_bits_offset),
            },
        )
    }

    /// Return the total length of the MSI-X BAR
    /// (Actually, the notion that there is an "MSI-X BAR" is an issue to fix sometime.
    /// MSI-X tables are often in the same bar as other things.)
    pub fn bar_len(&self) -> u64 {
        self.pending_bits_offset as u64 + self.pending_bits_dword_count as u64 * 4
    }

    /// Read a `u32` from the MSI-X BAR at the given offset.
    pub fn read_u32(&self, offset: u64) -> u32 {
        let mut state = self.state.lock();
        let state: &mut MsixState = &mut state;
        if offset < self.pending_bits_offset as u64 {
            let index = offset / 16;
            if let Some(entry) = state.vectors.get(index as usize) {
                return entry.read_u32(offset & 0xf);
            }
        } else {
            let dword = (offset - self.pending_bits_offset as u64) / 4;
            let start = dword as usize * 32;
            if start < state.vectors.len() {
                let end = (start + 32).min(state.vectors.len());
                let mut val = 0u32;
                for (i, entry) in state.vectors[start..end].iter_mut().enumerate() {
                    if entry.check_is_pending(state.enabled) {
                        val |= 1 << i;
                    }
                }
                return val;
            }
        }
        tracelimit::warn_ratelimited!(offset, "Unexpected read offset");
        0
    }

    /// Write a `u32` to the MSI-X BAR at the given offset.
    pub fn write_u32(&mut self, offset: u64, val: u32) {
        let mut state = self.state.lock();
        if offset < self.pending_bits_offset as u64 {
            let index = offset / 16;
            let global = state.enabled;
            if let Some(entry) = state.vectors.get_mut(index as usize) {
                let was_enabled = entry.is_enabled(global);
                entry.write_u32(offset & 0xf, val);
                let is_enabled = entry.is_enabled(global);
                if is_enabled && !was_enabled {
                    // Vector just unmasked.
                    entry.msi.enable(
                        entry.state.address,
                        entry.state.data,
                        entry.state.is_pending,
                    );
                    entry.state.is_pending = false;
                } else if was_enabled && !is_enabled {
                    // Vector just masked.
                    entry.msi.disable();
                } else if is_enabled {
                    // Still enabled. addr/data may have changed — enable()
                    // will update the route if present.
                    entry
                        .msi
                        .enable(entry.state.address, entry.state.data, false);
                }
                return;
            }
        } else if offset - (self.pending_bits_offset as u64)
            < self.pending_bits_dword_count as u64 * 4
        {
            return;
        }
        tracelimit::warn_ratelimited!(offset, "Unexpected write offset");
    }

    /// Return an [`Interrupt`] associated with the particular MSI-X vector, or
    /// `None` if the index is out of bounds.
    pub fn interrupt(&self, index: u16) -> Option<Interrupt> {
        Some(
            self.state
                .lock()
                .vectors
                .get_mut(index as usize)?
                .msi
                .interrupt(),
        )
    }

    #[cfg(test)]
    fn clear_pending_bit(&self, index: u8) {
        let mut state = self.state.lock();
        state.vectors[index as usize].state.is_pending = false;
    }

    /// Sets the pending bit for the given vector index.
    ///
    /// Used by device passthrough (e.g., VFIO with irqfd) to record that an
    /// interrupt arrived while the vector was masked, so PBA reads return
    /// the correct pending state.
    pub fn set_pending_bit(&self, index: u16) {
        let mut state = self.state.lock();
        if let Some(entry) = state.vectors.get_mut(index as usize) {
            entry.state.is_pending = true;
        } else {
            tracelimit::warn_ratelimited!(
                index,
                count = state.vectors.len(),
                "set_pending_bit: vector index out of range"
            );
        }
    }
}

mod save_restore {
    use super::*;
    use thiserror::Error;
    use vmcore::save_restore::RestoreError;
    use vmcore::save_restore::SaveError;
    use vmcore::save_restore::SaveRestore;

    mod state {
        use mesh::payload::Protobuf;
        use vmcore::save_restore::SavedStateRoot;

        #[derive(Debug, Protobuf)]
        #[mesh(package = "pci.caps.msix")]
        pub struct SavedMsixMessageTableEntryState {
            #[mesh(1)]
            pub address: u64,
            #[mesh(2)]
            pub data: u32,
            #[mesh(3)]
            pub control: u32,
            #[mesh(4)]
            pub is_pending: bool,
        }

        #[derive(Debug, Protobuf, SavedStateRoot)]
        #[mesh(package = "pci.caps.msix")]
        pub struct SavedState {
            #[mesh(2)]
            pub enabled: bool,
            #[mesh(3)]
            pub vectors: Vec<SavedMsixMessageTableEntryState>,
        }
    }

    #[derive(Debug, Error)]
    enum MsixRestoreError {
        #[error("mismatched vector lengths: current:{0}, saved:{1}")]
        MismatchedTableLengths(usize, usize),
    }

    impl SaveRestore for MsixCapability {
        type SavedState = state::SavedState;

        fn save(&mut self) -> Result<Self::SavedState, SaveError> {
            let state = self.state.lock();
            let enabled = state.enabled;
            let saved_state = state::SavedState {
                enabled,
                vectors: {
                    state
                        .vectors
                        .iter()
                        .map(|vec| {
                            let EntryState {
                                address,
                                data,
                                control,
                                is_pending,
                            } = vec.state;

                            state::SavedMsixMessageTableEntryState {
                                address,
                                data,
                                control,
                                // An interrupt that a masked vector received
                                // stays in its MSI interrupt until the guest
                                // reads the pending bits. Save the bit that
                                // the read returns, and leave the interrupt
                                // where it is, so that the save changes
                                // nothing that the guest sees.
                                is_pending: is_pending
                                    || (!vec.is_enabled(state.enabled) && vec.msi.holds_pending()),
                            }
                        })
                        .collect()
                },
            };
            Ok(saved_state)
        }

        fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
            let state::SavedState { enabled, vectors } = state;

            let mut state = self.state.lock();
            if vectors.len() != state.vectors.len() {
                return Err(RestoreError::InvalidSavedState(
                    MsixRestoreError::MismatchedTableLengths(vectors.len(), state.vectors.len())
                        .into(),
                ));
            }

            state.enabled = enabled;
            for (new_vec, vec) in vectors.into_iter().zip(state.vectors.iter_mut()) {
                vec.state = EntryState {
                    address: new_vec.address,
                    data: new_vec.data,
                    control: new_vec.control,
                    is_pending: new_vec.is_pending,
                };
                // Program the vector's delivery as the guest's writes of the
                // table did before the save, so that the restored vector
                // delivers to its message. Deliver nothing now: a vector that
                // the restore leaves masked keeps its pending bit for its
                // unmask, and an interrupt that the destination latched before
                // the restore is not part of the restored state.
                vec.msi.drain_pending();
                if vec.is_enabled(enabled) {
                    vec.msi.enable(vec.state.address, vec.state.data, false);
                } else {
                    vec.msi.disable();
                }
            }

            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msi::MsiConnection;
    use crate::test_helpers::TestPciInterruptController;
    use crate::test_helpers::read_cap_u32;
    use crate::test_helpers::write_cap_u32;
    use vmcore::save_restore::ProtobufSaveRestore;

    #[test]
    fn msix_check() {
        let msi_conn = MsiConnection::new();
        let (mut msix, mut cap) = MsixEmulator::new(2, 64, &msi_conn.target());
        let msi_controller = TestPciInterruptController::new();
        msi_conn.connect(msi_controller.signal_msi());
        // check capabilities
        assert_eq!(read_cap_u32(&cap, 0), 0x3f0011);
        assert_eq!(read_cap_u32(&cap, 4), 2);
        assert_eq!(read_cap_u32(&cap, 8), 0x402);
        write_cap_u32(&mut cap, 0, 0xffffffff);
        assert_eq!(read_cap_u32(&cap, 0), 0x803f0011);
        // check BAR
        // Vector[0]
        assert_eq!(msix.read_u32(0), 0);
        assert_eq!(msix.read_u32(4), 0);
        assert_eq!(msix.read_u32(8), 0);
        assert_eq!(msix.read_u32(12), 1);
        msix.write_u32(0, 0x12345678);
        msix.write_u32(4, 0x9abcdef0);
        msix.write_u32(8, 0x123);
        msix.write_u32(12, 0x456);
        assert_eq!(msix.read_u32(0), 0x12345678);
        assert_eq!(msix.read_u32(4), 0x9abcdef0);
        assert_eq!(msix.read_u32(8), 0x123);
        assert_eq!(msix.read_u32(12), 0x456);
        // Vector[63]
        assert_eq!(msix.read_u32(0x3f0), 0);
        assert_eq!(msix.read_u32(0x3f4), 0);
        assert_eq!(msix.read_u32(0x3f8), 0);
        assert_eq!(msix.read_u32(0x3fc), 1);
        msix.write_u32(0x3f0, 0x12345678);
        msix.write_u32(0x3f4, 0x9abcdef0);
        msix.write_u32(0x3f8, 0x123);
        msix.write_u32(0x3fc, 0x456);
        assert_eq!(msix.read_u32(0x3f0), 0x12345678);
        assert_eq!(msix.read_u32(0x3f4), 0x9abcdef0);
        assert_eq!(msix.read_u32(0x3f8), 0x123);
        assert_eq!(msix.read_u32(0x3fc), 0x456);
        // Pending Bit Array
        assert_eq!(msix.read_u32(0x400), 0);
        assert_eq!(msix.read_u32(0x404), 0);
        msix.set_pending_bit(1);
        assert_eq!(msix.read_u32(0x400), 2);
        assert_eq!(msix.read_u32(0x404), 0);
        msix.set_pending_bit(33);
        assert_eq!(msix.read_u32(0x400), 2);
        assert_eq!(msix.read_u32(0x404), 2);
        msix.set_pending_bit(63);
        msix.set_pending_bit(31);
        assert_eq!(msix.read_u32(0x400), 0x80000002);
        assert_eq!(msix.read_u32(0x404), 0x80000002);
        msix.clear_pending_bit(1);
        assert_eq!(msix.read_u32(0x400), 0x80000000);
        assert_eq!(msix.read_u32(0x404), 0x80000002);
    }

    #[test]
    fn msix_save_restore_delivery() {
        let msi_conn = MsiConnection::new();
        let (mut msix, mut cap) = MsixEmulator::new(2, 1, &msi_conn.target());
        let controller = TestPciInterruptController::new();
        msi_conn.connect(controller.signal_msi());
        let interrupt = msix.interrupt(0).unwrap();
        write_cap_u32(&mut cap, 0, 0x80000000);
        msix.write_u32(0, 0xfee00000);
        msix.write_u32(4, 1);
        msix.write_u32(8, 0x42);
        msix.write_u32(12, 0);

        for _ in 0..2 {
            let saved = cap.save().unwrap();
            cap.reset();
            cap.restore(saved).unwrap();

            // A resumed guest does not reprogram the vector.
            interrupt.deliver();
            assert_eq!(controller.get_next_interrupt(), Some((0x1fee00000, 0x42)));
            assert_eq!(controller.get_next_interrupt(), None);
        }
    }

    #[test]
    fn msix_save_restore_serialized_masked_pending() {
        for global_enabled in [false, true] {
            for use_irqfd in [false, true] {
                let msi_conn = MsiConnection::new();
                if use_irqfd {
                    let (irqfd, _) = mock_irqfd(1);
                    msi_conn.connect_irqfd(irqfd);
                }
                let (mut msix, mut cap) = MsixEmulator::new(2, 1, &msi_conn.target());
                let controller = TestPciInterruptController::new();
                msi_conn.connect(controller.signal_msi());
                write_cap_u32(&mut cap, 0, u32::from(global_enabled) << 31);
                msix.write_u32(0, 0xfee00000);
                msix.write_u32(8, 0x42);
                msix.write_u32(12, u32::from(global_enabled));

                if use_irqfd {
                    msix.interrupt(0).unwrap().event().unwrap();
                }
                msix.set_pending_bit(0);
                let saved = cap.save().unwrap();
                let (mut restored, mut restored_cap) = MsixEmulator::new(2, 1, &msi_conn.target());
                restored_cap.restore(saved).unwrap();
                assert_eq!(controller.get_next_interrupt(), None);
                assert_eq!(restored.read_u32(16), 1);

                if global_enabled {
                    restored.write_u32(12, 0);
                } else {
                    write_cap_u32(&mut restored_cap, 0, 0x80000000);
                }
                assert_eq!(controller.get_next_interrupt(), Some((0xfee00000, 0x42)));
                assert_eq!(controller.get_next_interrupt(), None);
                assert_eq!(restored.read_u32(16), 0);

                restored.write_u32(12, 1);
                restored.write_u32(12, 0);
                assert_eq!(controller.get_next_interrupt(), None);
            }
        }
    }

    #[test]
    fn msix_restore_rejects_wrong_vector_count_without_changes() {
        let msi_conn = MsiConnection::new();
        let (mut msix, mut cap) = MsixEmulator::new(2, 1, &msi_conn.target());
        let controller = TestPciInterruptController::new();
        msi_conn.connect(controller.signal_msi());
        write_cap_u32(&mut cap, 0, 0x80000000);
        msix.write_u32(0, 0xfee00000);
        msix.write_u32(8, 0x42);
        msix.write_u32(12, 0);
        let (_, mut other_cap) = MsixEmulator::new(2, 2, &msi_conn.target());
        let saved = other_cap.save().unwrap();

        assert!(cap.restore(saved).is_err());
        assert_eq!(read_cap_u32(&cap, 0), 0x80000011);
        assert_eq!(msix.read_u32(0), 0xfee00000);
        assert_eq!(msix.read_u32(8), 0x42);
        assert_eq!(msix.read_u32(12), 0);
        msix.interrupt(0).unwrap().deliver();
        assert_eq!(controller.get_next_interrupt(), Some((0xfee00000, 0x42)));
    }

    use pal_event::Event;
    use parking_lot::Mutex;

    /// Record of a call made to a mock route.
    #[derive(Debug, Clone, PartialEq)]
    enum RouteCall {
        SetMsi { address: u64, data: u32 },
        ClearMsi,
    }

    /// Mock IrqFdRoute implementation that records calls.
    struct MockIrqFdRoute {
        event: Event,
        calls: Arc<Mutex<Vec<RouteCall>>>,
    }

    impl vmcore::irqfd::IrqFdRoute for MockIrqFdRoute {
        fn event(&self) -> &Event {
            &self.event
        }

        fn enable(&self, address: u64, data: u32, _devid: Option<u32>) {
            self.calls.lock().push(RouteCall::SetMsi { address, data });
        }

        fn disable(&self) {
            self.calls.lock().push(RouteCall::ClearMsi);
        }
    }

    /// Build a mock IrqFd and shared call logs.
    fn mock_irqfd(
        count: usize,
    ) -> (
        Arc<dyn vmcore::irqfd::IrqFd>,
        Vec<Arc<Mutex<Vec<RouteCall>>>>,
    ) {
        let mut call_logs = Vec::new();
        let route_params = Arc::new(Mutex::new(Vec::new()));
        for _ in 0..count {
            let calls = Arc::new(Mutex::new(Vec::new()));
            call_logs.push(calls.clone());
            route_params.lock().push(calls);
        }

        struct MockIrqFd {
            routes: Mutex<Vec<Arc<Mutex<Vec<RouteCall>>>>>,
        }
        impl vmcore::irqfd::IrqFd for MockIrqFd {
            fn new_irqfd_route(&self) -> anyhow::Result<Box<dyn vmcore::irqfd::IrqFdRoute>> {
                let calls = self.routes.lock().remove(0);
                Ok(Box::new(MockIrqFdRoute {
                    event: Event::new(),
                    calls,
                }))
            }
        }

        (
            Arc::new(MockIrqFd {
                routes: Mutex::new(call_logs.clone()),
            }),
            call_logs,
        )
    }

    #[test]
    fn msix_restore_routes() {
        for global_enabled in [false, true] {
            let (irqfd, calls) = mock_irqfd(2);
            let msi_conn = MsiConnection::new();
            msi_conn.connect_irqfd(irqfd);
            let (mut msix, mut cap) = MsixEmulator::new(2, 2, &msi_conn.target());
            write_cap_u32(&mut cap, 0, u32::from(global_enabled) << 31);
            for v in 0..2 {
                msix.interrupt(v).unwrap().event().unwrap();
                msix.write_u32(u64::from(v) * 16, 0xfee00000);
                msix.write_u32(u64::from(v) * 16 + 8, 0x42 + u32::from(v));
            }
            msix.write_u32(12, 0);
            let saved = cap.save().unwrap();
            cap.reset();
            for log in &calls {
                log.lock().clear();
            }

            cap.restore(saved).unwrap();
            let log = calls[0].lock();
            if global_enabled {
                assert_eq!(
                    log.last(),
                    Some(&RouteCall::SetMsi {
                        address: 0xfee00000,
                        data: 0x42,
                    })
                );
            } else {
                assert!(
                    !log.iter()
                        .any(|call| matches!(call, RouteCall::SetMsi { .. }))
                );
            }
            assert!(
                !calls[1]
                    .lock()
                    .iter()
                    .any(|call| matches!(call, RouteCall::SetMsi { .. }))
            );
        }
    }

    #[test]
    fn route_set_msi_on_unmask() {
        let (irqfd, calls) = mock_irqfd(2);
        let msi_conn = MsiConnection::new();
        msi_conn.connect_irqfd(irqfd);
        let (mut msix, mut cap) = MsixEmulator::new(2, 2, &msi_conn.target());
        let msi_controller = TestPciInterruptController::new();
        msi_conn.connect(msi_controller.signal_msi());

        // Trigger lazy irqfd route creation for all vectors.
        for i in 0..2 {
            msix.interrupt(i).unwrap().event();
        }

        // Enable MSI-X globally.
        write_cap_u32(&mut cap, 0, 0x80000000);

        // Program vector 0 addr/data (still masked — control starts at 1).
        msix.write_u32(0, 0xFEE00000); // addr_lo
        msix.write_u32(4, 0); // addr_hi
        msix.write_u32(8, 0x42); // data

        // No set_msi yet because vector is still masked.
        assert!(
            !calls[0]
                .lock()
                .iter()
                .any(|c| matches!(c, RouteCall::SetMsi { .. }))
        );

        // Unmask vector 0 (write control = 0).
        calls[0].lock().clear();
        msix.write_u32(12, 0);

        // Should have called set_msi to re-establish the route.
        let log = calls[0].lock().clone();
        assert!(log.contains(&RouteCall::SetMsi {
            address: 0xFEE00000,
            data: 0x42
        }));
    }

    #[test]
    fn route_mask_on_vector_mask() {
        let (irqfd, calls) = mock_irqfd(2);
        let msi_conn = MsiConnection::new();
        msi_conn.connect_irqfd(irqfd);
        let (mut msix, mut cap) = MsixEmulator::new(2, 2, &msi_conn.target());
        let msi_controller = TestPciInterruptController::new();
        msi_conn.connect(msi_controller.signal_msi());

        // Trigger lazy irqfd route creation for all vectors.
        for i in 0..2 {
            msix.interrupt(i).unwrap().event();
        }

        // Enable MSI-X, program and unmask vector 0.
        write_cap_u32(&mut cap, 0, 0x80000000);
        msix.write_u32(0, 0xFEE00000);
        msix.write_u32(8, 0x42);
        msix.write_u32(12, 0); // unmask

        calls[0].lock().clear();

        // Mask vector 0 (write control = 1).
        msix.write_u32(12, 1);

        let log = calls[0].lock().clone();
        assert!(log.contains(&RouteCall::ClearMsi));
    }

    #[test]
    fn route_global_disable_masks_all() {
        let (irqfd, calls) = mock_irqfd(2);
        let msi_conn = MsiConnection::new();
        msi_conn.connect_irqfd(irqfd);
        let (mut msix, mut cap) = MsixEmulator::new(2, 2, &msi_conn.target());
        let msi_controller = TestPciInterruptController::new();
        msi_conn.connect(msi_controller.signal_msi());

        // Trigger lazy irqfd route creation for all vectors.
        for i in 0..2 {
            msix.interrupt(i).unwrap().event();
        }

        // Enable, program, and unmask both vectors.
        write_cap_u32(&mut cap, 0, 0x80000000);
        for v in 0..2u64 {
            msix.write_u32(v * 16, 0xFEE00000);
            msix.write_u32(v * 16 + 8, (v + 1) as u32);
            msix.write_u32(v * 16 + 12, 0); // unmask
        }
        calls[0].lock().clear();
        calls[1].lock().clear();

        // Disable MSI-X globally.
        write_cap_u32(&mut cap, 0, 0);

        // Both vectors should have been disabled.
        assert!(calls[0].lock().contains(&RouteCall::ClearMsi));
        assert!(calls[1].lock().contains(&RouteCall::ClearMsi));
    }

    #[test]
    fn route_consume_pending_on_pba_read() {
        let (irqfd, _calls) = mock_irqfd(2);
        let msi_conn = MsiConnection::new();
        msi_conn.connect_irqfd(irqfd);
        let (msix, mut cap) = MsixEmulator::new(2, 2, &msi_conn.target());
        let msi_controller = TestPciInterruptController::new();
        msi_conn.connect(msi_controller.signal_msi());

        // Trigger lazy irqfd route creation for all vectors.
        let events: Vec<_> = (0..2)
            .map(|i| msix.interrupt(i).unwrap().event().unwrap().clone())
            .collect();

        // Enable MSI-X but leave vectors masked (control = 1 by default).
        write_cap_u32(&mut cap, 0, 0x80000000);

        // Simulate a pending interrupt on vector 0 by signaling the event.
        events[0].signal();

        // PBA is at offset = vector_count * 16 = 32.
        let pba = msix.read_u32(32);

        // consume_pending drains the event; PBA bit 0 should be set.
        assert_eq!(pba & 1, 1);
    }

    #[test]
    fn route_set_msi_on_addr_data_change_while_unmasked() {
        let (irqfd, calls) = mock_irqfd(1);
        let msi_conn = MsiConnection::new();
        msi_conn.connect_irqfd(irqfd);
        let (mut msix, mut cap) = MsixEmulator::new(2, 1, &msi_conn.target());
        let msi_controller = TestPciInterruptController::new();
        msi_conn.connect(msi_controller.signal_msi());

        // Trigger lazy irqfd route creation.
        msix.interrupt(0).unwrap().event();

        // Enable, program, unmask.
        write_cap_u32(&mut cap, 0, 0x80000000);
        msix.write_u32(0, 0xFEE00000);
        msix.write_u32(8, 0x42);
        msix.write_u32(12, 0);
        calls[0].lock().clear();

        // Change data while still unmasked.
        msix.write_u32(8, 0x99);

        let log = calls[0].lock().clone();
        assert!(log.contains(&RouteCall::SetMsi {
            address: 0xFEE00000,
            data: 0x99
        }));
    }

    /// A restore programs each vector as the guest programmed it before the
    /// save, without a write of the table, and delivers nothing itself: an
    /// unmasked vector delivers its next interrupt to its message, and a
    /// masked one keeps the interrupt that it received before the save until
    /// the guest unmasks it, although the guest never read its pending bit.
    #[test]
    fn restore_programs_vectors_without_delivering() {
        use vmcore::save_restore::ProtobufSaveRestore;

        let source_conn = MsiConnection::new();
        let (mut source, mut source_cap) = MsixEmulator::new(2, 2, &source_conn.target());
        source_conn.connect(TestPciInterruptController::new().signal_msi());
        write_cap_u32(&mut source_cap, 0, 0x80000000);
        for vector in 0..2u64 {
            source.write_u32(vector * 16, 0xFEE00000);
            source.write_u32(vector * 16 + 8, 0x40 + vector as u32);
        }
        // Vector 0 is unmasked, and vector 1 stays masked with an interrupt
        // pending.
        source.write_u32(12, 0);
        source.interrupt(1).unwrap().deliver();
        let saved = source_cap.save().unwrap();

        let msi_conn = MsiConnection::new();
        let (mut msix, mut cap) = MsixEmulator::new(2, 2, &msi_conn.target());
        let msi_controller = TestPciInterruptController::new();
        msi_conn.connect(msi_controller.signal_msi());
        cap.restore(saved).unwrap();
        assert_eq!(msi_controller.get_next_interrupt(), None);
        assert_eq!(msix.read_u32(32), 2);

        msix.interrupt(0).unwrap().deliver();
        assert_eq!(
            msi_controller.get_next_interrupt(),
            Some((0xFEE00000, 0x40))
        );
        msix.write_u32(16 + 12, 0);
        assert_eq!(
            msi_controller.get_next_interrupt(),
            Some((0xFEE00000, 0x41))
        );
        assert_eq!(msi_controller.get_next_interrupt(), None);
        assert_eq!(msix.read_u32(32), 0);
    }

    /// A save records the interrupt that a masked vector holds, on its route's
    /// event or in its MSI interrupt, and leaves it there, so that the save
    /// changes nothing that the guest sees: the restored capability reports
    /// both pending bits, and the saved one delivers its route's interrupt
    /// once, on the route, when the guest unmasks the vector, although
    /// another interrupt arrived after the save.
    #[test]
    fn save_leaves_masked_interrupts_pending() {
        use vmcore::save_restore::ProtobufSaveRestore;

        let (irqfd, _calls) = mock_irqfd(1);
        let msi_conn = MsiConnection::new();
        msi_conn.connect_irqfd(irqfd);
        let (mut msix, mut cap) = MsixEmulator::new(2, 2, &msi_conn.target());
        let msi_controller = TestPciInterruptController::new();
        msi_conn.connect(msi_controller.signal_msi());
        // Vector 0 holds its interrupt on its route's event, and vector 1 in
        // its MSI interrupt.
        let event = msix.interrupt(0).unwrap().event().unwrap().clone();
        write_cap_u32(&mut cap, 0, 0x80000000);
        msix.write_u32(0, 0xFEE00000);
        msix.write_u32(8, 0x40);
        event.signal();
        msix.interrupt(1).unwrap().deliver();
        let saved = cap.save().unwrap();

        let restored_conn = MsiConnection::new();
        let (restored, mut restored_cap) = MsixEmulator::new(2, 2, &restored_conn.target());
        restored_conn.connect(TestPciInterruptController::new().signal_msi());
        restored_cap.restore(saved).unwrap();
        assert_eq!(restored.read_u32(32), 3);

        event.signal();
        msix.write_u32(12, 0);
        assert_eq!(msi_controller.get_next_interrupt(), None);
        assert!(event.try_wait());
    }
}

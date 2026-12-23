// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Data plane for the emulated GICv3 ITS.
//!
//! The ITS control plane in `gic_its` resolves `(DeviceID, EventID)` pairs to
//! `(vCPU, LPI INTID)` translations but delivers nothing. This module turns
//! those decisions into kernel GSI routing entries (`MSHV_SET_MSI_ROUTING`)
//! and hypervisor notifications so interrupts arrive in the guest.
//!
//! The `mshv` kernel driver owns hypervisor LPI claims for every routed GSI:
//! GSIs backed by a VFIO `irqbypass` producer are mapped as physical device
//! interrupts (`HVCALL_MAP_DEVICE_INTERRUPT`), while all other LPI GSIs —
//! whether signaled via a software `irqfd` (e.g. `vhost-user`) or asserted from
//! userspace via `MSHV_ASSERT_INTERRUPT` — are reserved as virtual interrupts
//! (`HVCALL_RESERVE_VIRTUAL_INTERRUPT`).

use crate::MshvPartitionInner;
use crate::irqfd::MshvIrqFdSlot;
use crate::irqfd::MsiRoute;
use hvdef::HvArm64RegisterName;
use hvdef::HypercallCode;
use hvdef::hypercall;
use hvdef::hypercall::HvRegisterAssoc;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use vmcore::its::ItsDataPlane;
use vmcore::its::ItsInvalidate;
use vmcore::its::ItsTranslation;

/// Offset of `GITS_TRANSLATER` within the ITS MMIO window: the second 64 KiB
/// frame, offset `0x40`.
const GITS_TRANSLATER_OFFSET: u64 = 0x1_0040;

/// Sentinel that turns an `ItsInv` register write from `INV` into `INVALL`.
const GIC_INVALID_INTID: u32 = !0;

/// Encodes an ITS translation as a kernel GSI routing entry.
///
/// On aarch64, `mshv_user_irq_entry` carries `vp_index` in `address_lo` for
/// LPIs (`data >= 8192`) and requires `address_hi == 0`.
fn lpi_route(translation: ItsTranslation) -> MsiRoute {
    MsiRoute {
        address_lo: translation.vp_index,
        address_hi: 0,
        data: translation.intid,
    }
}

struct AttachedSlot {
    slot: Arc<MshvIrqFdSlot>,
    /// Whether the guest MSI-X vector is currently unmasked (`IrqFdRoute::enable`
    /// has been called and not yet `disable`d).
    active: bool,
}

/// Per-`(DeviceID, EventID)` state tracked by [`MshvItsDataPlane`].
#[derive(Default)]
struct InterruptEntry {
    /// Latest translation reported by `GicItsDevice`, if mapped.
    translation: Option<ItsTranslation>,
    /// Standalone GSI allocated for pure in-process emulated devices that do
    /// not allocate an `irqfd` route. `Some` iff `translation.is_some()` and
    /// `slots` is empty.
    owned_gsi: Option<u32>,
    /// Attached `irqfd` slots (e.g. `vhost-user` or VFIO `map_msix`). Kept
    /// across mask/unmask cycles (`active = false` while masked) until the
    /// `IrqFdRoute` is dropped or rebound to a different `(DeviceID, EventID)`.
    slots: Vec<AttachedSlot>,
}

impl InterruptEntry {
    fn is_empty(&self) -> bool {
        self.owned_gsi.is_none() && self.slots.is_empty()
    }
}

#[derive(Default)]
struct State {
    entries: HashMap<(u32, u32), InterruptEntry>,
    /// Reverse index `gsi -> (device_id, event_id)` for O(1) disable/drop/rebind.
    slot_keys: HashMap<u32, (u32, u32)>,
}

impl State {
    fn detach_slot(&mut self, key: (u32, u32), gsi: u32) {
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.slots.retain(|a| a.slot.gsi != gsi);
            if entry.is_empty() {
                self.entries.remove(&key);
            }
        }
    }
}

/// Input for `HvCallSetVpRegisters` with a single register element.
///
/// `HvCallSetVpRegisters` is a rep hypercall: a fixed header followed by one
/// element per register.
#[repr(C)]
struct SetItsInv {
    header: hypercall::GetSetVpRegisters,
    element: HvRegisterAssoc,
}

/// Programs kernel MSI routes and LPI invalidations on behalf of the emulated ITS.
pub(crate) struct MshvItsDataPlane {
    partition: Arc<MshvPartitionInner>,
    translater_addr: u64,
    /// Serializes GSI bindings and `irqfd` slot updates. Always acquired before
    /// `MshvIrqFdSlot::armed` and `MshvPartitionInner::gsi_states`.
    state: Mutex<State>,
}

impl MshvItsDataPlane {
    pub(crate) fn new(partition: Arc<MshvPartitionInner>, its_base: u64) -> Self {
        Self {
            partition,
            translater_addr: its_base + GITS_TRANSLATER_OFFSET,
            state: Mutex::new(State::default()),
        }
    }

    /// Attaches or re-activates an `irqfd` slot on `(devid, event_id)` when its
    /// MSI-X vector is enabled.
    pub(crate) fn enable_irqfd(
        &self,
        devid: Option<u32>,
        address: u64,
        event_id: u32,
        slot: &Arc<MshvIrqFdSlot>,
    ) {
        let Some(device_id) = devid else {
            tracelimit::warn_ratelimited!(
                address,
                event_id,
                "its: irqfd enabled without a device ID"
            );
            self.detach_and_clear(slot);
            return;
        };

        if address != self.translater_addr {
            tracelimit::warn_ratelimited!(
                device_id,
                address,
                event_id,
                expected = self.translater_addr,
                "its: irqfd MSI address is not the ITS doorbell"
            );
            self.detach_and_clear(slot);
            return;
        };

        let key = (device_id, event_id);
        let mut state = self.state.lock();

        if let Some(old_key) = state.slot_keys.get(&slot.gsi).copied() {
            if old_key == key {
                if let Some(entry) = state.entries.get_mut(&key) {
                    if let Some(attached) = entry.slots.iter_mut().find(|a| a.slot.gsi == slot.gsi)
                    {
                        attached.active = true;
                    }
                    if let Some(t) = entry.translation {
                        slot.enable_route(lpi_route(t));
                    }
                }
                return;
            }
            state.detach_slot(old_key, slot.gsi);
            slot.clear_and_disarm();
        }

        state.slot_keys.insert(slot.gsi, key);
        let entry = state.entries.entry(key).or_default();
        entry.slots.push(AttachedSlot {
            slot: slot.clone(),
            active: true,
        });

        match (entry.owned_gsi.take(), entry.translation) {
            (Some(from_gsi), Some(t)) => slot.handoff_and_enable_route(from_gsi, lpi_route(t)),
            (Some(from_gsi), None) => {
                self.partition.free_gsi(from_gsi);
                slot.clear_and_disarm();
            }
            (None, Some(t)) => slot.enable_route(lpi_route(t)),
            (None, None) => slot.clear_and_disarm(),
        }
    }

    /// Marks an `irqfd` slot inactive and disarms its `eventfd` while keeping
    /// its GSI route registered across MSI-X mask/unmask cycles.
    pub(crate) fn disable_irqfd(&self, slot: &MshvIrqFdSlot) {
        let mut state = self.state.lock();
        if let Some(&key) = state.slot_keys.get(&slot.gsi) {
            if let Some(entry) = state.entries.get_mut(&key) {
                if let Some(attached) = entry.slots.iter_mut().find(|a| a.slot.gsi == slot.gsi) {
                    attached.active = false;
                }
            }
        }
        slot.disarm();
    }

    /// Detaches a dropping `irqfd` slot before `MshvIrqFdSlot::drop` clears and
    /// frees its GSI.
    pub(crate) fn drop_irqfd(&self, slot: &MshvIrqFdSlot) {
        let mut state = self.state.lock();
        if let Some(old_key) = state.slot_keys.remove(&slot.gsi) {
            state.detach_slot(old_key, slot.gsi);
        }
    }

    fn detach_and_clear(&self, slot: &MshvIrqFdSlot) {
        let mut state = self.state.lock();
        if let Some(old_key) = state.slot_keys.remove(&slot.gsi) {
            state.detach_slot(old_key, slot.gsi);
        }
        slot.clear_and_disarm();
    }

    /// Releases all ITS-managed GSI routes and disarms any attached `irqfd`
    /// slots. Idempotent so both partition reset (pre-scrub) and chipset device
    /// reset can call it regardless of ordering.
    pub(crate) fn reset(&self) {
        let state = std::mem::take(&mut *self.state.lock());
        if state.entries.is_empty() {
            return;
        }

        let mut free_gsis = Vec::new();
        let mut slots = Vec::new();
        for entry in state.entries.into_values() {
            if let Some(gsi) = entry.owned_gsi {
                free_gsis.push(gsi);
            }
            for attached in entry.slots {
                slots.push(attached.slot);
            }
        }

        let disable_gsis: Vec<u32> = slots.iter().map(|s| s.gsi).collect();

        // Clear all GSI routes in a single MSHV_SET_MSI_ROUTING ioctl while
        // any passthrough irqfds are still armed, so the kernel unmaps device
        // interrupts directly to UNMAPPED without bouncing through VIRTUAL.
        if let Err(err) = self.partition.clear_its_gsis(&free_gsis, &disable_gsis) {
            tracelimit::warn_ratelimited!(
                error = ?err,
                "its: failed to clear GSI routes during reset"
            );
        }

        for slot in slots {
            slot.disarm();
        }
    }
}

impl ItsDataPlane for MshvItsDataPlane {
    fn retarget(&self, device_id: u32, event_id: u32, translation: Option<ItsTranslation>) {
        let key = (device_id, event_id);
        let mut state = self.state.lock();

        if translation.is_none() && !state.entries.contains_key(&key) {
            return;
        }

        let entry = state.entries.entry(key).or_default();
        entry.translation = translation;

        if !entry.slots.is_empty() {
            if let Some(gsi) = entry.owned_gsi.take() {
                self.partition.free_gsi(gsi);
            }

            match translation {
                Some(t) => {
                    let route = lpi_route(t);
                    for attached in &entry.slots {
                        if attached.active {
                            attached.slot.enable_route(route);
                        } else {
                            attached.slot.set_route_disarmed(route);
                        }
                    }
                }
                None => {
                    for attached in &entry.slots {
                        attached.slot.clear_and_disarm();
                    }
                }
            }
        } else {
            match (entry.owned_gsi, translation) {
                (Some(gsi), Some(t)) => {
                    if let Err(err) = self.partition.set_gsi_route(gsi, Some(lpi_route(t))) {
                        tracelimit::error_ratelimited!(
                            device_id,
                            event_id,
                            gsi,
                            intid = t.intid,
                            vp_index = t.vp_index,
                            error = ?err,
                            "its: failed to update LPI GSI route"
                        );
                    }
                }
                (None, Some(t)) => match self.partition.alloc_gsi() {
                    Some(gsi) => match self.partition.set_gsi_route(gsi, Some(lpi_route(t))) {
                        Ok(()) => entry.owned_gsi = Some(gsi),
                        Err(err) => {
                            self.partition.free_gsi(gsi);
                            tracelimit::error_ratelimited!(
                                device_id,
                                event_id,
                                gsi,
                                intid = t.intid,
                                vp_index = t.vp_index,
                                error = ?err,
                                "its: failed to program LPI GSI route"
                            );
                        }
                    },
                    None => {
                        tracelimit::error_ratelimited!(
                            device_id,
                            event_id,
                            intid = t.intid,
                            "its: no free GSIs available for LPI route"
                        );
                    }
                },
                (Some(gsi), None) => {
                    entry.owned_gsi = None;
                    self.partition.free_gsi(gsi);
                }
                (None, None) => {}
            }
        }

        if entry.is_empty() {
            state.entries.remove(&key);
        }
    }

    fn invalidate(&self, vp_index: u32, target: ItsInvalidate) {
        let value = match target {
            ItsInvalidate::Interrupt(intid) => intid,
            ItsInvalidate::Collection(_) => GIC_INVALID_INTID,
        };

        // HvCallSetVpRegisters is a rep hypercall: a fixed header followed by
        // one element per register.
        let input = SetItsInv {
            header: hypercall::GetSetVpRegisters {
                partition_id: 0,
                vp_index,
                target_vtl: hypercall::HvInputVtl::new(),
                rsvd: [0; 3],
            },
            element: (HvArm64RegisterName::ItsInv, value as u64).into(),
        };

        let mut args = mshv_bindings::mshv_root_hvcall {
            code: HypercallCode::HvCallSetVpRegisters.0,
            reps: 1,
            in_sz: size_of::<SetItsInv>() as u16,
            in_ptr: std::ptr::from_ref(&input) as u64,
            ..Default::default()
        };

        if let Err(err) = self.partition.vmfd.hvcall(&mut args) {
            // The hypervisor re-reads the guest's LPI configuration table
            // through this processor's redistributor, so a failure means the
            // guest's change to an enable bit or priority has not taken effect.
            tracelimit::error_ratelimited!(
                vp_index,
                value,
                error = &err as &dyn std::error::Error,
                "its: failed to notify the hypervisor of an LPI config change"
            );
        }
    }

    fn assert(&self, device_id: u32, event_id: u32) {
        let intid = self
            .state
            .lock()
            .entries
            .get(&(device_id, event_id))
            .and_then(|entry| entry.translation)
            .map(|t| t.intid);

        let Some(intid) = intid else {
            // Reachable whenever a device signals an MSI for a vector the
            // guest has not mapped, which the guest controls.
            tracelimit::warn_ratelimited!(
                device_id,
                event_id,
                "its: interrupt signalled before it was mapped"
            );
            return;
        };

        if let Err(err) = self.partition.assert_interrupt(intid, true) {
            tracelimit::error_ratelimited!(
                device_id,
                event_id,
                intid,
                error = &err as &dyn std::error::Error,
                "its: failed to assert LPI"
            );
        }
    }

    fn reset(&self) {
        MshvItsDataPlane::reset(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lpi_route_encodes_vp_index_and_intid() {
        assert_eq!(
            lpi_route(ItsTranslation {
                intid: 8192,
                vp_index: 5,
            }),
            MsiRoute {
                address_lo: 5,
                address_hi: 0,
                data: 8192,
            }
        );
    }

    #[test]
    fn set_its_inv_matches_hypercall_layout() {
        // Header plus exactly one register element.
        assert_eq!(
            size_of::<SetItsInv>(),
            size_of::<hypercall::GetSetVpRegisters>() + size_of::<HvRegisterAssoc>()
        );
    }
}

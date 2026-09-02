// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Data plane for the emulated GICv3 ITS.
//!
//! The ITS control plane in `gic_its` resolves `(DeviceID, EventID)` pairs to
//! `(vCPU, LPI INTID)` translations but delivers nothing. This module turns
//! those decisions into kernel GSI routing entries (`MSHV_SET_MSI_ROUTING`)
//! and hypervisor notifications so interrupts arrive in the guest.
//!
//! The `mshv` kernel driver owns the hypervisor LPI reservation for each
//! routed GSI (`HVCALL_RESERVE_VIRTUAL_INTERRUPT` /
//! `HVCALL_SET_VIRTUAL_INTERRUPT_TARGET` / `HVCALL_RELEASE_VIRTUAL_INTERRUPT`),
//! and userspace asserts mapped LPIs via `MSHV_ASSERT_INTERRUPT`.

use crate::MshvPartitionInner;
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

/// Active GSI route owned for one `(DeviceID, EventID)` pair.
#[derive(Debug, Clone, Copy)]
struct Binding {
    gsi: u32,
    intid: u32,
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
    bindings: Mutex<HashMap<(u32, u32), Binding>>,
}

impl MshvItsDataPlane {
    pub(crate) fn new(partition: Arc<MshvPartitionInner>) -> Self {
        Self {
            partition,
            bindings: Mutex::new(HashMap::new()),
        }
    }

    /// Releases all ITS-managed GSI routes. Idempotent so both partition reset
    /// (pre-scrub) and chipset device reset can call it regardless of ordering.
    pub(crate) fn reset(&self) {
        let bindings = std::mem::take(&mut *self.bindings.lock());
        if bindings.is_empty() {
            return;
        }

        let gsis: Vec<u32> = bindings.into_values().map(|b| b.gsi).collect();
        if let Err(err) = self.partition.free_gsis(&gsis) {
            tracelimit::warn_ratelimited!(
                error = ?err,
                "its: failed to clear GSI routes during reset"
            );
        }
    }
}

impl ItsDataPlane for MshvItsDataPlane {
    fn retarget(&self, device_id: u32, event_id: u32, translation: Option<ItsTranslation>) {
        let key = (device_id, event_id);
        let mut bindings = self.bindings.lock();

        match (bindings.get_mut(&key), translation) {
            (Some(binding), Some(t)) => {
                match self
                    .partition
                    .set_gsi_route(binding.gsi, Some(lpi_route(t)))
                {
                    Ok(()) => binding.intid = t.intid,
                    Err(err) => {
                        tracelimit::error_ratelimited!(
                            device_id,
                            event_id,
                            gsi = binding.gsi,
                            intid = t.intid,
                            vp_index = t.vp_index,
                            error = ?err,
                            "its: failed to update LPI GSI route"
                        );
                    }
                }
            }
            (None, Some(t)) => match self.partition.alloc_gsi() {
                Some(gsi) => match self.partition.set_gsi_route(gsi, Some(lpi_route(t))) {
                    Ok(()) => {
                        bindings.insert(
                            key,
                            Binding {
                                gsi,
                                intid: t.intid,
                            },
                        );
                    }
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
            (Some(_), None) => {
                let binding = bindings.remove(&key).expect("checked Some above");
                self.partition.free_gsi(binding.gsi);
            }
            (None, None) => {}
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
            .bindings
            .lock()
            .get(&(device_id, event_id))
            .map(|b| b.intid);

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

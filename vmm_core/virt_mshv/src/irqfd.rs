// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! irqfd support for the mshv hypervisor backend.
//!
//! This module implements [`IrqFd`] and [`IrqFdRoute`] for mshv, allowing
//! eventfds to be registered with the mshv kernel module for direct MSI
//! injection into the guest without a userspace transition.
//!
//! On x86 the kernel MSI-routing ABI supports only 8-bit APIC destinations.
//! Wider destinations require direct interrupt injection; this module does not
//! provide a userspace event-delivery fallback.

// UNSAFETY: Calling mshv ioctls for irqfd and MSI routing.
#![expect(unsafe_code)]

use crate::MshvPartitionInner;
use anyhow::Context;
use headervec::HeaderVec;
use mshv_bindings::MSHV_IRQFD_BIT_DEASSIGN;
use mshv_bindings::mshv_user_irq_entry;
use mshv_bindings::mshv_user_irqfd;
use pal_event::Event;
use parking_lot::Mutex;
use std::os::fd::AsFd;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use virt::irqfd::IrqFd;
use virt::irqfd::IrqFdRoute;

/// Matches `MSHV_MAX_GUEST_IRQS` in the `mshv` kernel driver.
pub(crate) const NUM_GSIS: usize = 4096;

/// MSI routing state for a single GSI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GsiState {
    /// GSI slot is not allocated.
    Unallocated,
    /// GSI is allocated but has no active routing.
    Disabled,
    /// GSI is allocated with an active MSI route.
    Enabled(MsiRoute),
}

/// An MSI routing entry for a GSI.
///
/// On x86_64, `address_lo` and `address_hi` hold the MSI address. On aarch64,
/// `address_lo` carries `vp_index` for LPIs (`>= 8192`; ignored for SPIs
/// `< 8192`) and `address_hi` is MBZ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MsiRoute {
    pub(crate) address_lo: u32,
    pub(crate) address_hi: u32,
    pub(crate) data: u32,
}

#[cfg(guest_arch = "x86_64")]
fn kernel_supports_msi_address(address: u64) -> bool {
    address >> 32 == 0
        && (vmcore::msi::MsiMessage { address, data: 0 })
            .decode_x86()
            .is_some_and(|interrupt| interrupt.destination <= u32::from(u8::MAX))
}

impl MshvPartitionInner {
    /// Allocates an unused GSI.
    pub(crate) fn alloc_gsi(&self) -> Option<u32> {
        let mut states = self.gsi_states.lock();
        let gsi = states
            .iter()
            .position(|state| matches!(state, GsiState::Unallocated))?;
        states[gsi] = GsiState::Disabled;
        Some(gsi as u32)
    }

    /// Frees an allocated GSI, clearing its kernel route first if enabled.
    pub(crate) fn free_gsi(&self, gsi: u32) {
        let mut states = self.gsi_states.lock();
        let was_enabled = matches!(states[gsi as usize], GsiState::Enabled(_));
        states[gsi as usize] = GsiState::Unallocated;
        if was_enabled {
            if let Err(e) = Self::push_routing_table(&self.vmfd, &states) {
                tracelimit::warn_ratelimited!(
                    error = ?e,
                    gsi,
                    "failed to clear GSI route on free"
                );
            }
        }
    }

    /// Sets the MSI routing for a GSI and pushes the full routing table to the
    /// kernel. Rolls back the in-memory state on ioctl failure.
    pub(crate) fn set_gsi_route(&self, gsi: u32, route: Option<MsiRoute>) -> anyhow::Result<()> {
        let mut states = self.gsi_states.lock();
        let state = &mut states[gsi as usize];
        anyhow::ensure!(
            !matches!(state, GsiState::Unallocated),
            "cannot set route for unallocated GSI {gsi}"
        );
        let new_state = match route {
            Some(r) => GsiState::Enabled(r),
            None => GsiState::Disabled,
        };
        if *state == new_state {
            return Ok(());
        }
        let old_state = *state;
        *state = new_state;

        if let Err(e) = Self::push_routing_table(&self.vmfd, &states) {
            // Roll back to keep in-memory state consistent with the kernel.
            states[gsi as usize] = old_state;
            return Err(e);
        }
        Ok(())
    }

    /// Atomically frees `from_gsi` and installs `route` on `to_gsi` in a single
    /// `MSHV_SET_MSI_ROUTING` update.
    ///
    /// Used when an `irqfd` slot takes over an LPI previously held by a
    /// standalone GSI: the kernel's two-pass routing sync releases `from_gsi`
    /// before claiming `to_gsi` without an INTID collision.
    #[cfg(guest_arch = "aarch64")]
    pub(crate) fn move_gsi_route(
        &self,
        from_gsi: u32,
        to_gsi: u32,
        route: MsiRoute,
    ) -> anyhow::Result<()> {
        let mut states = self.gsi_states.lock();
        anyhow::ensure!(from_gsi != to_gsi, "cannot move GSI {from_gsi} to itself");
        anyhow::ensure!(
            !matches!(states[from_gsi as usize], GsiState::Unallocated),
            "cannot move from unallocated GSI {from_gsi}"
        );
        anyhow::ensure!(
            !matches!(states[to_gsi as usize], GsiState::Unallocated),
            "cannot move to unallocated GSI {to_gsi}"
        );
        let old_from = states[from_gsi as usize];
        let old_to = states[to_gsi as usize];
        states[from_gsi as usize] = GsiState::Unallocated;
        states[to_gsi as usize] = GsiState::Enabled(route);

        if let Err(e) = Self::push_routing_table(&self.vmfd, &states) {
            states[from_gsi as usize] = old_from;
            states[to_gsi as usize] = old_to;
            return Err(e);
        }
        Ok(())
    }

    /// Batch-clears ITS GSI routes in a single `MSHV_SET_MSI_ROUTING` update,
    /// freeing standalone GSIs in `free_gsis` and disabling `irqfd`-owned GSIs
    /// in `disable_gsis`.
    #[cfg(guest_arch = "aarch64")]
    pub(crate) fn clear_its_gsis(
        &self,
        free_gsis: &[u32],
        disable_gsis: &[u32],
    ) -> anyhow::Result<()> {
        let mut states = self.gsi_states.lock();
        let mut any_enabled = false;
        for &gsi in free_gsis {
            any_enabled |= matches!(states[gsi as usize], GsiState::Enabled(_));
            states[gsi as usize] = GsiState::Unallocated;
        }
        for &gsi in disable_gsis {
            if !matches!(states[gsi as usize], GsiState::Unallocated) {
                any_enabled |= matches!(states[gsi as usize], GsiState::Enabled(_));
                states[gsi as usize] = GsiState::Disabled;
            }
        }
        if any_enabled {
            Self::push_routing_table(&self.vmfd, &states)?;
        }
        Ok(())
    }

    /// Rebuilds and pushes the full routing table to the kernel.
    fn push_routing_table(
        vmfd: &mshv_ioctls::VmFd,
        states: &[GsiState; NUM_GSIS],
    ) -> anyhow::Result<()> {
        let entries: Vec<mshv_user_irq_entry> = states
            .iter()
            .enumerate()
            .filter_map(|(gsi, state)| match state {
                GsiState::Enabled(route) => Some(mshv_user_irq_entry {
                    gsi: gsi as u32,
                    address_lo: route.address_lo,
                    address_hi: route.address_hi,
                    data: route.data,
                }),
                _ => None,
            })
            .collect();

        set_msi_routing_ioctl(vmfd, &entries).context("failed to set MSI routing")
    }

    /// Registers an eventfd as an irqfd for the given GSI.
    ///
    /// # Safety
    /// The caller must ensure that `event` outlives the irqfd registration
    /// (i.e., until `unregister_irqfd` is called). The kernel holds a
    /// reference to the underlying eventfd file descriptor.
    unsafe fn register_irqfd(&self, event: &Event, gsi: u32) -> anyhow::Result<()> {
        let irqfd_arg = mshv_user_irqfd {
            fd: event.as_fd().as_raw_fd(),
            resamplefd: 0,
            gsi,
            flags: 0,
        };
        // SAFETY: `self.vmfd` is valid because it is owned by
        // `MshvPartitionInner` which outlives this call. The `irqfd_arg`
        // struct is properly initialized on the stack. The caller guarantees
        // `event` will outlive the registration.
        let ret = unsafe {
            libc::ioctl(
                self.vmfd.as_raw_fd(),
                mshv_ioctls::MSHV_IRQFD() as _,
                std::ptr::from_ref(&irqfd_arg),
            )
        };
        if ret < 0 {
            return Err(std::io::Error::last_os_error()).context("MSHV_IRQFD register failed");
        }
        Ok(())
    }

    /// Unregisters an eventfd from an irqfd for the given GSI.
    ///
    /// # Safety
    /// Must be called with the same `event` that was passed to
    /// `register_irqfd`. After this call returns successfully, the kernel
    /// no longer holds a reference to the eventfd.
    unsafe fn unregister_irqfd(&self, event: &Event, gsi: u32) -> anyhow::Result<()> {
        let irqfd_arg = mshv_user_irqfd {
            fd: event.as_fd().as_raw_fd(),
            resamplefd: 0,
            gsi,
            flags: 1 << MSHV_IRQFD_BIT_DEASSIGN,
        };
        // SAFETY: `self.vmfd` is valid because it is owned by
        // `MshvPartitionInner` which outlives this call. The caller guarantees
        // this is the same event passed to `register_irqfd`.
        let ret = unsafe {
            libc::ioctl(
                self.vmfd.as_raw_fd(),
                mshv_ioctls::MSHV_IRQFD() as _,
                std::ptr::from_ref(&irqfd_arg),
            )
        };
        if ret < 0 {
            return Err(std::io::Error::last_os_error()).context("MSHV_IRQFD unregister failed");
        }
        Ok(())
    }
}

/// irqfd routing interface for an mshv partition.
///
/// Wraps `Arc<MshvPartitionInner>` to implement the [`IrqFd`] trait.
/// Routes created via [`IrqFd::new_irqfd_route`] hold their own
/// `Arc<MshvPartitionInner>` reference for GSI management.
pub(crate) struct MshvIrqFd {
    partition: Arc<MshvPartitionInner>,
    #[cfg(guest_arch = "aarch64")]
    its: Option<Arc<crate::aarch64::its::MshvItsDataPlane>>,
}

impl MshvIrqFd {
    #[cfg(guest_arch = "x86_64")]
    pub fn new(partition: Arc<MshvPartitionInner>) -> Self {
        Self { partition }
    }

    #[cfg(guest_arch = "aarch64")]
    pub fn new(
        partition: Arc<MshvPartitionInner>,
        its: Option<Arc<crate::aarch64::its::MshvItsDataPlane>>,
    ) -> Self {
        Self { partition, its }
    }
}

impl IrqFd for MshvIrqFd {
    fn new_irqfd_route(&self) -> anyhow::Result<Box<dyn IrqFdRoute>> {
        let gsi = self
            .partition
            .alloc_gsi()
            .context("no free GSIs available for irqfd")?;

        // Defer MSHV_IRQFD registration until `enable()` installs a valid MSI
        // route for this GSI, so masked vectors keep signals pending on the
        // eventfd rather than registering before guest routing is known.
        let slot = Arc::new(MshvIrqFdSlot {
            partition: self.partition.clone(),
            gsi,
            event: Event::new(),
            armed: Mutex::new(false),
        });
        Ok(Box::new(MshvIrqFdRoute {
            slot,
            #[cfg(guest_arch = "aarch64")]
            its: self.its.clone(),
        }))
    }
}

/// Underlying GSI and eventfd state for a single irqfd route.
///
/// Shared via `Arc` with `MshvItsDataPlane` on aarch64 so ITS command queue
/// updates (`MAPTI`, `MOVI`, `MAPC`) can update or tear down routes directly.
pub(crate) struct MshvIrqFdSlot {
    partition: Arc<MshvPartitionInner>,
    pub(crate) gsi: u32,
    event: Event,
    /// Whether the irqfd is currently armed (registered with the kernel).
    /// Serializes route updates and arm/disarm ioctls to prevent races.
    armed: Mutex<bool>,
}

impl MshvIrqFdSlot {
    fn arm_locked(&self, armed: &mut bool) {
        if !*armed {
            // SAFETY: `self.event` is owned by `MshvIrqFdSlot` and outlives
            // the registration because `Drop` unregisters before `self.event`
            // is dropped.
            if let Err(e) = unsafe { self.partition.register_irqfd(&self.event, self.gsi) } {
                tracelimit::warn_ratelimited!(error = ?e, gsi = self.gsi, "failed to register irqfd");
                return;
            }
            *armed = true;
        }
    }

    /// Installs `route` in the partition's GSI table and arms the irqfd if not
    /// already armed.
    ///
    /// When already armed, updating the GSI route in place lets the kernel
    /// reconcile LPI and passthrough mappings without tearing down the irqfd.
    pub(crate) fn enable_route(&self, route: MsiRoute) {
        let mut armed = self.armed.lock();
        if let Err(e) = self.partition.set_gsi_route(self.gsi, Some(route)) {
            tracelimit::warn_ratelimited!(error = ?e, gsi = self.gsi, "failed to set GSI route");
            return;
        }
        self.arm_locked(&mut armed);
    }

    /// Updates `route` in the partition's GSI table without arming the irqfd.
    ///
    /// Used when an ITS command updates the translation of a currently masked
    /// MSI-X vector.
    #[cfg(guest_arch = "aarch64")]
    pub(crate) fn set_route_disarmed(&self, route: MsiRoute) {
        let _armed = self.armed.lock();
        if let Err(e) = self.partition.set_gsi_route(self.gsi, Some(route)) {
            tracelimit::warn_ratelimited!(error = ?e, gsi = self.gsi, "failed to set GSI route");
        }
    }

    /// Atomically moves an LPI route from standalone `from_gsi` onto this slot
    /// and arms the irqfd.
    #[cfg(guest_arch = "aarch64")]
    pub(crate) fn handoff_and_enable_route(&self, from_gsi: u32, route: MsiRoute) {
        let mut armed = self.armed.lock();
        if let Err(e) = self.partition.move_gsi_route(from_gsi, self.gsi, route) {
            tracelimit::warn_ratelimited!(
                error = ?e,
                from_gsi,
                to_gsi = self.gsi,
                "failed to hand off GSI route to irqfd"
            );
            self.partition.free_gsi(from_gsi);
            return;
        }
        self.arm_locked(&mut armed);
    }

    fn disarm_locked(&self, armed: &mut bool) {
        if *armed {
            // SAFETY: `self.event` is the same event passed to `register_irqfd`.
            if let Err(e) = unsafe { self.partition.unregister_irqfd(&self.event, self.gsi) } {
                tracelimit::warn_ratelimited!(error = ?e, gsi = self.gsi, "failed to unregister irqfd");
                return;
            }
            *armed = false;
        }
    }

    pub(crate) fn disarm(&self) {
        let mut armed = self.armed.lock();
        self.disarm_locked(&mut armed);
    }

    /// Clears the GSI routing entry before disarming the irqfd.
    ///
    /// On aarch64, clearing the route while the irqfd is still active lets the
    /// kernel mask the physical MSI-X vector and unmap any passthrough
    /// interrupt directly to `UNMAPPED` without transiently reserving a
    /// virtual LPI in `del_producer`.
    #[cfg(guest_arch = "aarch64")]
    pub(crate) fn clear_and_disarm(&self) {
        let mut armed = self.armed.lock();
        if let Err(e) = self.partition.set_gsi_route(self.gsi, None) {
            tracelimit::warn_ratelimited!(error = ?e, gsi = self.gsi, "failed to clear GSI route");
        }
        self.disarm_locked(&mut armed);
    }
}

impl Drop for MshvIrqFdSlot {
    fn drop(&mut self) {
        #[cfg(guest_arch = "x86_64")]
        {
            // On x86_64, `mshv_pthru_dev_irq_undo` in the kernel checks
            // `girq_entry_valid` during `MSHV_IRQFD` deassign, so disarm
            // before clearing the GSI route.
            self.disarm();
            self.partition.free_gsi(self.gsi);
        }

        #[cfg(guest_arch = "aarch64")]
        {
            // On aarch64, clearing the GSI route while the irqfd is still
            // active transitions passthrough GSIs directly from PASSTHROUGH to
            // UNMAPPED without transiently reserving a virtual LPI in
            // `del_producer`.
            let mut armed = self.armed.lock();
            self.partition.free_gsi(self.gsi);
            self.disarm_locked(&mut armed);
        }
    }
}

/// A registered irqfd route handle for a single GSI.
struct MshvIrqFdRoute {
    slot: Arc<MshvIrqFdSlot>,
    #[cfg(guest_arch = "aarch64")]
    its: Option<Arc<crate::aarch64::its::MshvItsDataPlane>>,
}

impl IrqFdRoute for MshvIrqFdRoute {
    fn event(&self) -> &Event {
        &self.slot.event
    }

    fn enable(&self, address: u64, data: u32, devid: Option<u32>) {
        #[cfg(guest_arch = "x86_64")]
        {
            let _ = devid;
            if !kernel_supports_msi_address(address) {
                self.disable();
                tracelimit::warn_ratelimited!(
                    address,
                    gsi = self.slot.gsi,
                    "MSHV kernel irqfd routing cannot represent this APIC destination"
                );
                return;
            }
            self.slot.enable_route(MsiRoute {
                address_lo: address as u32,
                address_hi: (address >> 32) as u32,
                data,
            });
        }
        #[cfg(guest_arch = "aarch64")]
        {
            if let Some(its) = &self.its {
                its.enable_irqfd(devid, address, data, &self.slot);
            } else {
                let _ = (address, devid);
                // GICv2m SPIs (< 8192): `address_hi` is MBZ and `address_lo`
                // (`vp_index`) is ignored by the kernel.
                self.slot.enable_route(MsiRoute {
                    address_lo: 0,
                    address_hi: 0,
                    data,
                });
            }
        }
    }

    fn disable(&self) {
        #[cfg(guest_arch = "aarch64")]
        if let Some(its) = &self.its {
            its.disable_irqfd(&self.slot);
            return;
        }
        // Just disarm the irqfd. The routing entry is inert without an
        // armed eventfd, so there's no need to remove it and trigger an
        // expensive MSHV_SET_MSI_ROUTING ioctl. On re-enable, if the
        // address/data haven't changed, set_gsi_route will be a no-op.
        self.slot.disarm();
    }
}

impl Drop for MshvIrqFdRoute {
    fn drop(&mut self) {
        #[cfg(guest_arch = "aarch64")]
        if let Some(its) = &self.its {
            its.drop_irqfd(&self.slot);
        }
    }
}

/// Header for the MSI routing ioctl buffer, matching the layout of
/// `mshv_user_irq_table` but implementing `Copy` (unlike the bindgen type
/// which contains an `__IncompleteArrayField`).
#[repr(C)]
#[derive(Debug, Copy, Clone)]
struct MsiRoutingHeader {
    nr: u32,
    rsvd: u32,
}

/// Pushes the full MSI routing table to the mshv kernel module.
///
/// This constructs the variable-length `mshv_user_irq_table` struct and calls
/// the `MSHV_SET_MSI_ROUTING` ioctl.
fn set_msi_routing_ioctl(
    vmfd: &mshv_ioctls::VmFd,
    entries: &[mshv_user_irq_entry],
) -> anyhow::Result<()> {
    let mut buf = HeaderVec::<MsiRoutingHeader, mshv_user_irq_entry, 0>::new(MsiRoutingHeader {
        nr: entries.len() as u32,
        rsvd: 0,
    });
    buf.extend_tail_from_slice(entries);

    // SAFETY: `vmfd` is valid (owned by `MshvPartitionInner`). `buf.as_ptr()`
    // points to a properly aligned buffer matching the layout of
    // `mshv_user_irq_table`: a header with `nr` and `rsvd` fields followed
    // by `nr` contiguous `mshv_user_irq_entry` values.
    let ret = unsafe {
        libc::ioctl(
            vmfd.as_raw_fd(),
            mshv_ioctls::MSHV_SET_MSI_ROUTING() as _,
            buf.as_ptr(),
        )
    };
    if ret < 0 {
        return Err(std::io::Error::last_os_error()).context("MSHV_SET_MSI_ROUTING ioctl failed");
    }

    Ok(())
}

#[cfg(all(test, guest_arch = "x86_64"))]
mod tests {
    use super::*;
    use test_with_tracing::test;
    use x86defs::msi::MsiAddress;

    #[test]
    fn kernel_irqfd_routing_rejects_unrepresentable_destinations() {
        for destination in [0, 0xff, 0x100, 0x7fff] {
            let address = u64::from(
                MsiAddress::new()
                    .with_address(x86defs::msi::MSI_ADDRESS)
                    .with_virt_destination(destination)
                    .into_bits(),
            );
            assert_eq!(kernel_supports_msi_address(address), destination <= 0xff);
            assert!(!kernel_supports_msi_address(address | (1 << 32)));
        }
    }
}

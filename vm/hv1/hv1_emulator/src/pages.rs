// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Overlay page management for synthetic registers backed by guest pages.

use crate::VtlProtectAccess;
use guestmem::AccessType;
use guestmem::GuestMemory;
use guestmem::UserLockedPages;
use hvdef::HvMapGpaFlags;
use inspect::Inspect;
use std::ops::Deref;

/// A single guest page locked into memory, tracked by its GPN.
pub struct LockedPage {
    page: UserLockedPages,
    /// The guest page number that backs this locked page.
    pub gpn: u64,
}

impl LockedPage {
    /// Creates a new locked page from a single-page [`UserLockedPages`] and its GPN.
    pub fn new(gpn: u64, page: UserLockedPages) -> Self {
        assert!(page.pages().len() == 1);
        Self { page, gpn }
    }
}

impl Deref for LockedPage {
    type Target = UserLockedPages;

    fn deref(&self) -> &Self::Target {
        &self.page
    }
}

/// A page that is either backed by a local (VMM-owned) buffer when no guest
/// page is mapped, or by a locked guest page when mapped. The logical page
/// contents follow the overlay: remapping or unmapping copies the current
/// contents to the new backing, matching hypervisor overlay semantics.
#[derive(Inspect)]
#[inspect(external_tag)]
pub enum OverlayPage {
    /// Backed by a VMM-owned buffer; no guest page is currently mapped.
    Local(#[inspect(skip)] UserLockedPages),
    /// Backed by a locked guest page.
    Mapped(#[inspect(skip)] LockedPage),
}

// FUTURE: Technically we should restore the prior contents of a mapped location when we
// remap/unmap it, but we don't know of any scenario that actually requires this.
impl OverlayPage {
    /// Synchronizes the overlay's mapping to the desired state.
    ///
    /// When `enabled` is true, maps the overlay at `gpn`, remapping if the
    /// overlay is currently mapped at a different GPN and doing nothing if it
    /// is already mapped there. When `enabled` is false, unmaps the overlay if
    /// it is currently mapped.
    ///
    /// This encapsulates the common "remap on enable/move, unmap on disable"
    /// flow shared by the synthetic registers that are backed by an overlay
    /// page, using the overlay's own mapped GPN as the source of truth.
    pub fn sync(
        &mut self,
        enabled: bool,
        gpn: u64,
        prot_access: &mut dyn VtlProtectAccess,
    ) -> Result<(), hvdef::HvError> {
        let mapped_gpn = match self {
            OverlayPage::Mapped(page) => Some(page.gpn),
            OverlayPage::Local(_) => None,
        };
        if enabled {
            if mapped_gpn != Some(gpn) {
                self.remap(gpn, prot_access)?;
            }
        } else if mapped_gpn.is_some() {
            self.unmap(prot_access);
        }
        Ok(())
    }

    /// Maps the overlay to `new_gpn`, copying the current overlay contents into
    /// the newly mapped guest page and releasing any previously mapped page.
    pub fn remap(
        &mut self,
        new_gpn: u64,
        prot_access: &mut dyn VtlProtectAccess,
    ) -> Result<(), hvdef::HvError> {
        let new_page = prot_access.check_modify_and_lock_overlay_page(
            new_gpn,
            HvMapGpaFlags::new().with_readable(true).with_writable(true),
            None,
        )?;
        let new_page = LockedPage::new(new_gpn, new_page);
        new_page.write_at(0, &self.save_page());

        self.unlock_prev_gpn(prot_access);

        *self = OverlayPage::Mapped(new_page);
        Ok(())
    }

    /// Unmaps the overlay, copying the current contents back into a
    /// VMM-owned buffer and releasing the previously mapped guest page.
    pub fn unmap(&mut self, prot_access: &mut dyn VtlProtectAccess) {
        let new_page = Self::default();
        new_page.restore_page(&self.save_page());

        self.unlock_prev_gpn(prot_access);

        *self = new_page;
    }

    /// Releases any mapped guest page and returns the overlay to its initial
    /// unmapped, zeroed state.
    ///
    /// Unlike [`unmap`](Self::unmap), the contents are discarded rather than
    /// carried into the VMM-owned buffer, since a reset clears them anyway.
    pub fn reset(&mut self, prot_access: &mut dyn VtlProtectAccess) {
        self.unlock_prev_gpn(prot_access);
        *self = Self::default();
    }

    fn unlock_prev_gpn(&mut self, prot_access: &mut dyn VtlProtectAccess) {
        if let Self::Mapped(page) = self {
            prot_access.unlock_overlay_page(page.gpn).unwrap();
        }
    }

    /// Reads the full 4096-byte logical contents of the overlay page.
    pub fn save_page(&self) -> [u8; 4096] {
        let mut data = [0; 4096];
        self.read_at(0, &mut data);
        data
    }

    /// Writes the full 4096-byte logical contents of the overlay page.
    pub fn restore_page(&self, data: &[u8; 4096]) {
        self.write_at(0, data);
    }
}

impl Deref for OverlayPage {
    type Target = UserLockedPages;

    fn deref(&self) -> &Self::Target {
        match self {
            OverlayPage::Local(page) => page,
            OverlayPage::Mapped(page) => page,
        }
    }
}

impl Default for OverlayPage {
    fn default() -> Self {
        let page = GuestMemory::allocate(4096)
            .lock_user_gpns(AccessType::Write, &[0])
            .expect("freshly allocated overlay page");
        OverlayPage::Local(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    struct Mapping(GuestMemory);

    impl VtlProtectAccess for Mapping {
        fn check_modify_and_lock_overlay_page(
            &mut self,
            gpn: u64,
            _: HvMapGpaFlags,
            _: Option<HvMapGpaFlags>,
        ) -> Result<UserLockedPages, hvdef::HvError> {
            Ok(self.0.lock_user_gpns(AccessType::Write, &[gpn]).unwrap())
        }

        fn unlock_overlay_page(&mut self, _: u64) -> Result<(), hvdef::HvError> {
            Ok(())
        }
    }

    #[test]
    fn overlay_contents_follow_remaps_and_unmap() {
        let mut mapping = Mapping(GuestMemory::allocate(8192));
        let mut overlay = OverlayPage::default();
        let mut expected = std::array::from_fn(|i| i as u8);
        overlay.restore_page(&expected);
        overlay.remap(1, &mut mapping).unwrap();
        assert_eq!(mapping.0.read_plain::<[u8; 4096]>(4096).unwrap(), expected);
        mapping.0.write_at(8191, &[42]).unwrap();
        expected[4095] = 42;
        overlay.remap(0, &mut mapping).unwrap();
        assert_eq!(mapping.0.read_plain::<[u8; 4096]>(0).unwrap(), expected);
        overlay.unmap(&mut mapping);
        mapping.0.fill_at(0, 0, 8192).unwrap();
        assert_eq!(overlay.save_page(), expected);
        overlay.reset(&mut mapping);
        assert_eq!(overlay.save_page(), [0; 4096]);
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn synthetic_msrs_initialize_only_their_guest_pages() {
        use crate::hv::GlobalHv;
        use crate::hv::GlobalHvParams;
        use vm_topology::processor::VpIndex;
        use vmcore::reference_time::GetReferenceTime;
        use vmcore::reference_time::ReferenceTimeResult;
        use vmcore::reference_time::ReferenceTimeSource;

        struct UnusedTime;
        impl GetReferenceTime for UnusedTime {
            fn now(&self) -> ReferenceTimeResult {
                unreachable!()
            }
        }

        let hv = GlobalHv::<1>::new(GlobalHvParams {
            max_vp_count: 1,
            vendor: x86defs::cpuid::Vendor::INTEL,
            tsc_frequency: 20_000_000,
            ref_time: ReferenceTimeSource::new(UnusedTime),
            is_ref_time_backed_by_tsc: true,
        });
        let mut vp = hv.add_vp(VpIndex::BSP, hvdef::Vtl::Vtl0);
        let mut mapping = Mapping(GuestMemory::allocate(3 * 4096));
        mapping.0.fill_at(0, 0xa5, 3 * 4096).unwrap();
        vp.msr_write(hvdef::HV_X64_MSR_REFERENCE_TSC, 0x1001, &mut mapping)
            .unwrap();
        let tsc: hvdef::HvReferenceTscPage = mapping.0.read_plain(4096).unwrap();
        assert_ne!(tsc.tsc_sequence, hvdef::HV_REFERENCE_TSC_SEQUENCE_INVALID);
        assert_eq!(tsc.tsc_scale, 1 << 63);
        assert_eq!(tsc.tsc_offset, 0);
        assert_eq!(tsc.reserved2, [0; 507]);
        vp.msr_write(hvdef::HV_X64_MSR_HYPERCALL, 0x2001, &mut mapping)
            .unwrap();
        assert_eq!(
            mapping.0.read_plain::<[u8; 4]>(8192).unwrap(),
            [0x0f, 0x01, 0xc1, 0xc3]
        );
        assert_eq!(mapping.0.read_plain::<u8>(3 * 4096 - 1).unwrap(), 0xcc);
        assert_eq!(mapping.0.read_plain::<u8>(4095).unwrap(), 0xa5);
        vp.msr_write_vp_assist_page(1, &mut mapping).unwrap();
        vp.set_return_reason(hvdef::HvVtlEntryReason::INTERRUPT);
        vp.set_vina_asserted(true);
        assert_eq!(mapping.0.read_plain::<u32>(8).unwrap(), 2);
        assert_eq!(mapping.0.read_plain::<u8>(12).unwrap(), 1);
        mapping.0.write_plain(12, &0u8).unwrap();
        assert!(!vp.vina_asserted());
        assert!(vp.set_lazy_eoi());
        assert_eq!(mapping.0.read_plain::<u32>(0).unwrap(), 1);
        mapping.0.write_plain(0, &0x81u32).unwrap();
        assert!(!vp.clear_lazy_eoi());
        assert_eq!(mapping.0.read_plain::<u32>(0).unwrap(), 0x80);
        assert!(vp.set_lazy_eoi());
        mapping.0.write_plain(0, &0u32).unwrap();
        assert!(vp.clear_lazy_eoi());
    }
}

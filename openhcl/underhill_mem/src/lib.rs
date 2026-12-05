// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Underhill VM memory management.

#![cfg(target_os = "linux")]

mod init;
mod mapping;
mod registrar;

pub use init::BootInit;
pub use init::Init;
pub use init::MemoryMappings;
pub use init::init;

use aarch64defs::rsi::CcaMemPermIndex;
use cvm_tracing::CVM_ALLOWED;
use guestmem::GuestMemoryBackingError;
use guestmem::PAGE_SIZE;
use guestmem::ranges::PagedRange;
use hcl::GuestVtl;
use hcl::ioctl::AcceptPagesError;
use hcl::ioctl::ApplyVtlProtectionsError;
use hcl::ioctl::Mshv;
use hcl::ioctl::MshvHvcall;
use hcl::ioctl::MshvVtl;
use hv1_structs::VtlArray;
use hvdef::HV_MAP_GPA_PERMISSIONS_ALL;
use hvdef::HV_MAP_GPA_PERMISSIONS_NONE;
use hvdef::HV_PAGE_SIZE;
use hvdef::HvError;
use hvdef::HvMapGpaFlags;
use hvdef::HypercallCode;
use hvdef::hypercall::AcceptMemoryType;
use hvdef::hypercall::HostVisibilityType;
use hvdef::hypercall::HvInputVtl;
use mapping::GuestMemoryMapping;
use mapping::GuestValidMemory;
use memory_range::AlignedSubranges;
use memory_range::MemoryRange;
use parking_lot::Mutex;
use parking_lot::MutexGuard;
use registrar::RegisterMemory;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use thiserror::Error;
use virt::IsolationType;
use virt_mshv_vtl::GpnSource;
use virt_mshv_vtl::ProtectIsolatedMemory;
use virt_mshv_vtl::TlbFlushLockAccess;
use vm_topology::memory::MemoryLayout;
use x86defs::snp::SevRmpAdjust;
use x86defs::tdx::GpaVmAttributes;
use x86defs::tdx::GpaVmAttributesMask;
use x86defs::tdx::TdgMemPageAttrWriteR8;
use x86defs::tdx::TdgMemPageGpaAttr;

#[derive(Debug)]
struct MshvVtlWithPolicy {
    mshv_vtl: MshvVtl,
    ignore_registration_failure: bool,
    shared: bool,
}

impl RegisterMemory for MshvVtlWithPolicy {
    fn register_range(&self, range: MemoryRange) -> Result<(), impl 'static + std::error::Error> {
        match self.mshv_vtl.add_vtl0_memory(range, self.shared) {
            Ok(()) => Ok(()),
            // TODO: remove this once the kernel driver tracks registration
            Err(err) if self.ignore_registration_failure => {
                tracing::warn!(
                    CVM_ALLOWED,
                    error = &err as &dyn std::error::Error,
                    "registration failure, could be expected"
                );
                Ok(())
            }
            Err(err) => Err(err),
        }
    }
}

#[derive(Debug, Error)]
#[error("failed to register memory with kernel")]
struct RegistrationError;

/// Currently built for hardware CVMs, which only define permissions for VTL
/// 0 and VTL 1 to express what those VTLs have access to. If this were to
/// extend to non-hardware CVMs, those would need to define permissions
/// instead for VTL 2 and VTL 1 to express what the lower VTLs have access
/// to.
///
/// Default VTL memory permissions applied to any mapped memory
struct DefaultVtlPermissions {
    vtl0: HvMapGpaFlags,
    vtl1: Option<HvMapGpaFlags>,
}

impl DefaultVtlPermissions {
    fn set(&mut self, vtl: GuestVtl, permissions: HvMapGpaFlags) {
        match vtl {
            GuestVtl::Vtl0 => self.vtl0 = permissions,
            GuestVtl::Vtl1 => self.vtl1 = Some(permissions),
        }
    }
}

/// Represents the vtl permissions on a page for a given isolation type
#[derive(Copy, Clone)]
enum GpaVtlPermissions {
    Vbs(HvMapGpaFlags),
    Snp(SevRmpAdjust),
    Tdx(TdgMemPageGpaAttr, TdgMemPageAttrWriteR8),
    // TODO: CCA: we need to use the 'vtl' and 'protections' below to get the correct index
    // This implies that we've set up the index list properly, and we just select the right one here
    Cca(CcaMemPermIndex),
}

impl GpaVtlPermissions {
    fn new(isolation: IsolationType, vtl: GuestVtl, protections: HvMapGpaFlags) -> Self {
        match isolation {
            IsolationType::None => unreachable!(),
            IsolationType::Vbs => GpaVtlPermissions::Vbs(protections),
            IsolationType::Snp => {
                let mut vtl_permissions = GpaVtlPermissions::Snp(SevRmpAdjust::new());
                vtl_permissions.set(vtl, protections);
                vtl_permissions
            }
            IsolationType::Tdx => {
                let mut vtl_permissions =
                    GpaVtlPermissions::Tdx(TdgMemPageGpaAttr::new(), TdgMemPageAttrWriteR8::new());
                vtl_permissions.set(vtl, protections);
                vtl_permissions
            }
            IsolationType::Cca => {
                let mut vtl_permissions = GpaVtlPermissions::Cca(CcaMemPermIndex::default());
                vtl_permissions.set(vtl, protections);
                vtl_permissions
            }
        }
    }

    fn set(&mut self, vtl: GuestVtl, protections: HvMapGpaFlags) {
        match self {
            GpaVtlPermissions::Vbs(flags) => *flags = protections,
            GpaVtlPermissions::Snp(rmpadjust) => {
                *rmpadjust = SevRmpAdjust::new()
                    .with_enable_read(protections.readable())
                    .with_enable_write(protections.writable())
                    .with_enable_user_execute(protections.user_executable())
                    .with_enable_kernel_execute(protections.kernel_executable())
                    .with_target_vmpl(match vtl {
                        GuestVtl::Vtl0 => x86defs::snp::Vmpl::Vmpl2.into(),
                        GuestVtl::Vtl1 => x86defs::snp::Vmpl::Vmpl1.into(),
                    });
            }
            GpaVtlPermissions::Tdx(attributes, mask) => {
                let vm_attributes = GpaVmAttributes::new()
                    .with_valid(true)
                    .with_read(protections.readable())
                    .with_write(protections.writable())
                    .with_kernel_execute(protections.kernel_executable())
                    .with_user_execute(protections.user_executable());

                let (new_attributes, new_mask) = match vtl {
                    GuestVtl::Vtl0 => {
                        let attributes = TdgMemPageGpaAttr::new().with_l2_vm1(vm_attributes);
                        let mask = TdgMemPageAttrWriteR8::new()
                            .with_l2_vm1(GpaVmAttributesMask::ALL_CHANGED);
                        (attributes, mask)
                    }
                    GuestVtl::Vtl1 => {
                        let attributes = TdgMemPageGpaAttr::new().with_l2_vm2(vm_attributes);
                        let mask = TdgMemPageAttrWriteR8::new()
                            .with_l2_vm2(GpaVmAttributesMask::ALL_CHANGED);
                        (attributes, mask)
                    }
                };

                *attributes = new_attributes;
                *mask = new_mask;
            }
            GpaVtlPermissions::Cca(_index) => {
                tracing::debug!("cca: GpaVtlPermissions::set is doing nothing now");
            }
        }
    }
}

/// Error returned when modifying gpa visibility.
#[derive(Debug, Error)]
#[error("failed to modify gpa visibility, elements successfully processed {processed}")]
pub struct ModifyGpaVisibilityError {
    source: HvError,
    processed: usize,
}

#[derive(Default)]
struct MemoryAcceptorFlags {
    tdx_page_release_required: bool,
}

/// Interface to accept and manipulate lower VTL memory acceptance and page
/// protections.
///
/// FUTURE: this should go away as a separate object once all the logic is moved
/// into this crate.
pub struct MemoryAcceptor {
    mshv_hvcall: MshvHvcall,
    mshv_vtl: MshvVtl,
    isolation: IsolationType,
    flags: MemoryAcceptorFlags,
}

impl MemoryAcceptor {
    /// Create a new instance.
    pub fn new(isolation: IsolationType) -> Result<Self, hcl::ioctl::Error> {
        let mshv = Mshv::new()?;
        let mshv_vtl = mshv.create_vtl()?;
        let mshv_hvcall = MshvHvcall::new()?;
        mshv_hvcall.set_allowed_hypercalls(&[
            HypercallCode::HvCallAcceptGpaPages,
            HypercallCode::HvCallModifySparseGpaPageHostVisibility,
            HypercallCode::HvCallModifyVtlProtectionMask,
        ]);

        let mut flags = MemoryAcceptorFlags::default();

        if isolation == IsolationType::Tdx {
            // Check if TDX Connect is enabled on this TD. If so, page release is required when
            // unaccepting pages.
            let config_flags = mshv_vtl.tdx_get_config_flags();
            if config_flags.tdx_connect() {
                assert!(
                    config_flags.page_release(),
                    "TDX Connect enabled but CONFIG_FLAGS.page_release is not set",
                );

                flags.tdx_page_release_required = true;
            }
        }

        // On boot, VTL 0 should have permissions.
        Ok(Self {
            mshv_hvcall,
            mshv_vtl,
            isolation,
            flags,
        })
    }

    /// Accept pages for lower VTLs.
    pub fn accept_lower_vtl_pages(&self, range: MemoryRange) -> Result<(), AcceptPagesError> {
        match self.isolation {
            IsolationType::None => unreachable!(),
            IsolationType::Vbs => self
                .mshv_hvcall
                .accept_gpa_pages(range, AcceptMemoryType::RAM),
            IsolationType::Snp => {
                self.mshv_vtl
                    .pvalidate_pages(range, true, false)
                    .map_err(|err| AcceptPagesError::Snp {
                        failed_operation: err,
                        range,
                    })
            }
            IsolationType::Tdx => {
                let attributes = TdgMemPageGpaAttr::new().with_l2_vm1(GpaVmAttributes::FULL_ACCESS);
                let mask =
                    TdgMemPageAttrWriteR8::new().with_l2_vm1(GpaVmAttributesMask::ALL_CHANGED);

                self.mshv_vtl
                    .tdx_accept_pages(range, Some((attributes, mask)))
                    .map_err(|err| AcceptPagesError::Tdx { error: err, range })
            }
            IsolationType::Cca => {
                // TODO: CCA: do we need to set RIPAS here?
                Ok(())
            }
        }
    }

    fn unaccept_lower_vtl_pages(&self, range: MemoryRange) {
        match self.isolation {
            IsolationType::None => unreachable!(),
            IsolationType::Vbs => {
                // TODO VBS: is there something to do here?
            }
            IsolationType::Snp => {
                // Revoke permissions before unaccepting pages. This is required
                // because a subsequent page acceptance is not guaranteed to
                // reset permissions unless the hypervisor executed RMPUPDATE,
                // which it cannot be trusted to do. We set new permissions
                // ourselves, but that still leaves open a tiny window where the
                // guest could access the pages with the old permissions.
                for lower_vtl in [GuestVtl::Vtl0, GuestVtl::Vtl1] {
                    self.apply_protections(range, lower_vtl, HV_MAP_GPA_PERMISSIONS_NONE)
                        .unwrap();
                }
                self.mshv_vtl.pvalidate_pages(range, false, false).unwrap()
            }

            IsolationType::Tdx => {
                if self.flags.tdx_page_release_required {
                    self.mshv_vtl
                        .tdx_release_pages(range)
                        .unwrap_or_else(|e| panic!("Failed to release memory range {range}: {e}"));
                }
            }
            IsolationType::Cca => {
                // TODO: CCA: anything to do here?
            }
        }
    }

    /// Tell the host to change the visibility of the given GPAs.
    pub fn modify_gpa_visibility(
        &self,
        host_visibility: HostVisibilityType,
        gpns: &[u64],
    ) -> Result<(), ModifyGpaVisibilityError> {
        self.mshv_hvcall
            .modify_gpa_visibility(host_visibility, gpns)
            .map_err(|(e, processed)| ModifyGpaVisibilityError {
                source: e,
                processed,
            })
    }

    /// Apply the initial protections on lower-vtl memory.
    ///
    /// After initialization, the default protections should be applied.
    pub fn apply_initial_lower_vtl_protections(
        &self,
        range: MemoryRange,
    ) -> Result<(), ApplyVtlProtectionsError> {
        self.apply_protections(range, GuestVtl::Vtl0, HV_MAP_GPA_PERMISSIONS_ALL)
    }

    fn apply_protections(
        &self,
        range: MemoryRange,
        vtl: GuestVtl,
        flags: HvMapGpaFlags,
    ) -> Result<(), ApplyVtlProtectionsError> {
        let permissions = GpaVtlPermissions::new(self.isolation, vtl, flags);

        match permissions {
            GpaVtlPermissions::Vbs(flags) => {
                // For VBS-isolated VMs, the permissions apply to all lower
                // VTLs. Therefore VTL 0 cannot set its own permissions.
                assert_ne!(vtl, GuestVtl::Vtl0);

                self.mshv_hvcall
                    .modify_vtl_protection_mask(range, flags, HvInputVtl::from(vtl))
            }
            GpaVtlPermissions::Snp(rmpadjust) => {
                // For SNP VMs, the permissions apply to the specified VTL.
                // Therefore VTL 2 cannot specify its own permissions.
                self.mshv_vtl
                    .rmpadjust_pages(range, rmpadjust, false)
                    .map_err(|err| ApplyVtlProtectionsError::Snp {
                        failed_operation: err,
                        range,
                        permissions: rmpadjust,
                        vtl: vtl.into(),
                    })
            }
            GpaVtlPermissions::Tdx(attributes, mask) => {
                // For TDX VMs, the permissions apply to the specified VTL.
                // Therefore VTL 2 cannot specify its own permissions.
                self.mshv_vtl
                    .tdx_set_page_attributes(range, attributes, mask)
                    .map_err(|err| ApplyVtlProtectionsError::Tdx {
                        error: err,
                        range,
                        permissions: attributes,
                        vtl: vtl.into(),
                    })
            }
            GpaVtlPermissions::Cca(_index) => {
                self.mshv_vtl.rsi_set_mem_perm(vtl, &range).map_err(|_err| {
                    ApplyVtlProtectionsError::Cca {
                        range,
                        vtl: vtl.into(),
                    }
                })
            }
        }
    }
}

/// An implementation of [`ProtectIsolatedMemory`] for Underhill VMs.
pub struct HardwareIsolatedMemoryProtector {
    // Serves as a lock for synchronizing visibility and page-protection changes.
    inner: Mutex<HardwareIsolatedMemoryProtectorInner>,
    layout: MemoryLayout,
    acceptor: Arc<MemoryAcceptor>,
    vtl0: Arc<GuestMemoryMapping>,
    vtl1_protections_enabled: AtomicBool,
    /// Number of VPs, used to parallelize long-running memory operations.
    vp_count: u32,
}

struct HardwareIsolatedMemoryProtectorInner {
    valid_encrypted: Arc<GuestValidMemory>,
    valid_shared: Arc<GuestValidMemory>,
    encrypted: Arc<GuestMemoryMapping>,
    default_vtl_permissions: DefaultVtlPermissions,
    overlay_pages: VtlArray<Vec<OverlayPage>, 2>,
    locked_pages: VtlArray<Vec<Box<[u64]>>, 2>,
}

struct OverlayPage {
    gpn: u64,
    previous_permissions: HvMapGpaFlags,
    overlay_permissions: HvMapGpaFlags,
    ref_count: u16,
    gpn_source: GpnSource,
}

/// Fails with [`HvError::OperationDenied`] if `gpn` is locked and is not an
/// overlay page.
fn check_page_not_locked(
    locked_pages: &[Box<[u64]>],
    overlay_pages: &[OverlayPage],
    gpn: u64,
) -> Result<(), HvError> {
    // Overlay pages have special handling, being locked does not prevent that.
    // TODO: When uh_mem implements the returning of overlay pages, rather than
    // requiring them to also be locked through guestmem, the check for overlay
    // pages can be removed, as locked and overlay pages will be mutually exclusive.
    if locked_pages.iter().flatten().any(|x| *x == gpn)
        && !overlay_pages.iter().any(|p| p.gpn == gpn)
    {
        return Err(HvError::OperationDenied);
    }
    Ok(())
}

/// Records `vtl_protections` as the default for `target_vtl` and returns the
/// accepted RAM ranges that the new default must be applied to.
///
/// Fails, leaving the recorded default unchanged, if `check_not_locked`
/// rejects an accepted page. Locked pages are not changed, so the whole update
/// is rejected.
fn prepare_default_vtl_protections(
    layout: &MemoryLayout,
    default_vtl_permissions: &mut DefaultVtlPermissions,
    target_vtl: GuestVtl,
    vtl_protections: HvMapGpaFlags,
    is_accepted: impl Fn(u64) -> bool,
    check_not_locked: impl Fn(u64) -> Result<(), HvError>,
) -> Result<Vec<MemoryRange>, HvError> {
    let mut ranges = Vec::new();
    for ram_range in layout.ram().iter() {
        let mut protect_start = ram_range.range.start();
        let mut page_count = 0;

        for gpn in
            ram_range.range.start() / PAGE_SIZE as u64..ram_range.range.end() / PAGE_SIZE as u64
        {
            // Also don't attempt to change the permissions of locked pages.
            if is_accepted(gpn) {
                check_not_locked(gpn)?;
                page_count += 1;
            } else {
                if page_count > 0 {
                    let end_address = protect_start + (page_count * PAGE_SIZE as u64);
                    ranges.push(MemoryRange::new(protect_start..end_address));
                }
                protect_start = (gpn + 1) * PAGE_SIZE as u64;
                page_count = 0;
            }
        }

        if page_count > 0 {
            let end_address = protect_start + (page_count * PAGE_SIZE as u64);
            ranges.push(MemoryRange::new(protect_start..end_address));
        }
    }

    // Only record the new default once every page has been validated, so a
    // rejected request does not leave a default that was never applied.
    default_vtl_permissions.set(target_vtl, vtl_protections);
    Ok(ranges)
}

impl HardwareIsolatedMemoryProtector {
    /// Returns a new instance.
    ///
    /// `shared` provides the mapping for shared memory. `vtl0` provides the
    /// mapping for encrypted memory.
    pub fn new(
        valid_encrypted: Arc<GuestValidMemory>,
        valid_shared: Arc<GuestValidMemory>,
        encrypted: Arc<GuestMemoryMapping>,
        vtl0: Arc<GuestMemoryMapping>,
        layout: MemoryLayout,
        acceptor: Arc<MemoryAcceptor>,
        vp_count: u32,
    ) -> Self {
        Self {
            inner: Mutex::new(HardwareIsolatedMemoryProtectorInner {
                valid_encrypted,
                valid_shared,
                encrypted,
                // Grant only VTL 0 all permissions. This will be altered
                // later by VTL 1 enablement and by VTL 1 itself.
                default_vtl_permissions: DefaultVtlPermissions {
                    vtl0: HV_MAP_GPA_PERMISSIONS_ALL,
                    vtl1: None,
                },
                overlay_pages: VtlArray::from_fn(|_| Vec::new()),
                locked_pages: VtlArray::from_fn(|_| Vec::new()),
            }),
            layout,
            acceptor,
            vtl0,
            vtl1_protections_enabled: AtomicBool::new(false),
            vp_count,
        }
    }

    /// Apply the given protections to the given range for the given VTL.
    /// Overlay page permissions are tracked separately; those permissions are
    /// not updated here.
    fn apply_protections(
        &self,
        range: MemoryRange,
        target_vtl: GuestVtl,
        protections: HvMapGpaFlags,
        gpn_source: GpnSource,
    ) -> Result<(), ApplyVtlProtectionsError> {
        if gpn_source == GpnSource::GuestMemory && target_vtl == GuestVtl::Vtl0 {
            // Only permissions imposed on VTL 0 guest memory are explicitly tracked
            self.vtl0.update_permission_bitmaps(range, protections);
        }

        self.acceptor
            .apply_protections(range, target_vtl, protections)
    }

    /// Get the permissions that the given VTL has to the given GPN.
    ///
    /// This function does not check for any protections applied by VTL 2,
    /// only those applied by lower VTLs.
    fn query_lower_vtl_permissions(
        &self,
        vtl: GuestVtl,
        gpn: u64,
    ) -> Result<HvMapGpaFlags, HvError> {
        if !Self::is_in_guest_memory(&self.layout, gpn) {
            return Err(HvError::OperationDenied);
        }

        let res = match vtl {
            GuestVtl::Vtl0 => self
                .vtl0
                .query_access_permission(gpn)
                .unwrap_or(HV_MAP_GPA_PERMISSIONS_ALL),
            GuestVtl::Vtl1 => HV_MAP_GPA_PERMISSIONS_ALL,
        };

        Ok(res)
    }

    fn check_gpn_not_locked(
        &self,
        inner: &MutexGuard<'_, HardwareIsolatedMemoryProtectorInner>,
        vtl: GuestVtl,
        gpn: u64,
    ) -> Result<(), HvError> {
        check_page_not_locked(&inner.locked_pages[vtl], &inner.overlay_pages[vtl], gpn)
    }

    /// Checks whether the given GPN is present in guest RAM.
    fn is_in_guest_memory(layout: &MemoryLayout, gpn: u64) -> bool {
        let Some(gpa) = gpn.checked_mul(HV_PAGE_SIZE) else {
            return false;
        };

        layout.ram().iter().any(|r| r.range.contains_addr(gpa))
    }
}

impl ProtectIsolatedMemory for HardwareIsolatedMemoryProtector {
    fn change_host_visibility(
        &self,
        vtl: GuestVtl,
        shared: bool,
        gpns: &[u64],
        tlb_access: &mut dyn TlbFlushLockAccess,
    ) -> Result<(), (HvError, usize)> {
        let inner = self.inner.lock();

        for &gpn in gpns {
            // Validate the ranges are RAM.
            if !Self::is_in_guest_memory(&self.layout, gpn) {
                return Err((HvError::OperationDenied, 0));
            }

            // Validate they're not locked.
            self.check_gpn_not_locked(&inner, vtl, gpn)
                .map_err(|x| (x, 0))?;

            // Don't allow overlay pages to be shared.
            if shared && inner.overlay_pages[vtl].iter().any(|p| p.gpn == gpn) {
                return Err((HvError::OperationDenied, 0));
            }
        }

        // Filter out the GPNs that are already in the correct state. If the
        // page is becoming shared, make sure the requesting VTL has read/write
        // vtl permissions to the page.
        let orig_gpns = gpns;
        let mut failed_vtl_permission_index = None;
        let gpns = gpns
            .iter()
            .copied()
            .enumerate()
            .take_while(|&(index, gpn)| {
                if vtl == GuestVtl::Vtl0 && shared && self.vtl1_protections_enabled() {
                    let permissions = self
                        .vtl0
                        .query_access_permission(gpn)
                        .expect("vtl 1 protections enabled, vtl permissions should be tracked");
                    if !permissions.readable() || !permissions.writable() {
                        failed_vtl_permission_index = Some(index);
                        false
                    } else {
                        true
                    }
                } else {
                    true
                }
            })
            .filter_map(|(_, gpn)| {
                if inner.valid_shared.check_valid(gpn) != shared {
                    Some(gpn)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();

        tracing::debug!(
            orig = orig_gpns.len(),
            len = gpns.len(),
            first = gpns.first(),
            shared,
            "change vis"
        );

        let ranges = PagedRange::new(0, gpns.len() * PagedRange::PAGE_SIZE, &gpns)
            .unwrap()
            .ranges()
            .map(|r| r.map(|r| MemoryRange::new(r.start..r.end)))
            .collect::<Result<Vec<_>, _>>()
            .unwrap(); // Ok to unwrap, we've validated the gpns above.

        // Prevent accesses via the wrong address.
        let clear_bitmap = if shared {
            &inner.valid_encrypted
        } else {
            &inner.valid_shared
        };

        for &range in &ranges {
            if shared && vtl == GuestVtl::Vtl0 {
                // Accessing these pages through the encrypted mapping is now
                // invalid. Make sure the VTL bitmaps reflect this. We could
                // call apply_protections here but that would result in an extra
                // hardware interaction that we don't need since we're about to
                // unaccept the pages anyways.
                self.vtl0
                    .update_permission_bitmaps(range, HV_MAP_GPA_PERMISSIONS_NONE);
            }

            clear_bitmap.update_valid(range, false);
        }

        // There may be other threads concurrently accessing these pages. We
        // cannot change the page visibility state until these threads have
        // stopped those accesses. Flush the RCU domain that `guestmem` uses in
        // order to flush any threads accessing the pages. After this, we are
        // guaranteed no threads are accessing these pages (unless the pages are
        // also locked), since no bitmap currently allows access.
        guestmem::rcu().synchronize_blocking();

        if let IsolationType::Snp = self.acceptor.isolation {
            // We need to ensure that the guest TLB has been fully flushed since
            // the unaccept operation is not guaranteed to do so in hardware,
            // and the hypervisor is also not trusted with TLB hygiene.
            tlb_access.flush_entire();
        }

        if shared {
            // Unaccept the pages so that the hypervisor can reclaim them.
            for &range in &ranges {
                self.acceptor.unaccept_lower_vtl_pages(range);
            }
        }

        // Ask the hypervisor to update visibility.
        let host_visibility = if shared {
            HostVisibilityType::SHARED
        } else {
            HostVisibilityType::PRIVATE
        };

        let (result, ranges) = match self.acceptor.modify_gpa_visibility(host_visibility, &gpns) {
            Ok(()) => {
                // All gpns succeeded, so the whole set of ranges should be
                // processed.
                (
                    match failed_vtl_permission_index {
                        Some(index) => Err((HvError::AccessDenied, index)),
                        None => Ok(()),
                    },
                    ranges,
                )
            }
            Err(err) => {
                if shared {
                    // A transition from private to shared should always
                    // succeed. There is no safe rollback path, so we must
                    // panic.
                    panic!(
                        "the hypervisor refused to transition pages to shared, we cannot safely roll back: {:?}",
                        err
                    );
                }

                // Only some ranges succeeded. Recreate ranges based on which
                // gpns succeeded, for further processing.
                let (successful_gpns, failed_gpns) = gpns.split_at(err.processed);
                let ranges = PagedRange::new(
                    0,
                    successful_gpns.len() * PagedRange::PAGE_SIZE,
                    successful_gpns,
                )
                .unwrap()
                .ranges()
                .map(|r| r.map(|r| MemoryRange::new(r.start..r.end)))
                .collect::<Result<Vec<_>, _>>()
                .expect("previous gpns was already checked");

                // Roll back the cleared bitmap for failed gpns, as they should
                // be still in their original state of shared.
                let rollback_ranges =
                    PagedRange::new(0, failed_gpns.len() * PagedRange::PAGE_SIZE, failed_gpns)
                        .unwrap()
                        .ranges()
                        .map(|r| r.map(|r| MemoryRange::new(r.start..r.end)))
                        .collect::<Result<Vec<_>, _>>()
                        .expect("previous gpns was already checked");

                for &range in &rollback_ranges {
                    clear_bitmap.update_valid(range, true);
                }

                // Figure out the index of the gpn that failed, in the
                // pre-filtered list that will be reported back to the caller.
                let failed_index = orig_gpns
                    .iter()
                    .position(|gpn| *gpn == failed_gpns[0])
                    .expect("failed gpn should be present in the list");

                (Err((err.source, failed_index)), ranges)
            }
        };

        if !shared {
            // Accept the pages so that the guest can use them.
            for &range in &ranges {
                self.acceptor
                    .accept_lower_vtl_pages(range)
                    .expect("everything should be in a state where we can accept VTL0 pages");

                // For SNP, zero the memory before allowing the guest to access
                // them. For TDX, this is done by the TDX module. For mshv, this is
                // done by the hypervisor.
                if self.acceptor.isolation == IsolationType::Snp {
                    inner.encrypted.zero_range(range).expect("VTL 2 should have access to lower VTL memory, the page should be accepted, there should be no vtl protections yet.")
                }
            }
        }

        // Allow accesses via the correct address.
        let set_bitmap = if shared {
            &inner.valid_shared
        } else {
            &inner.valid_encrypted
        };
        for &range in &ranges {
            set_bitmap.update_valid(range, true);
        }

        if !shared {
            // Apply vtl protections so that the guest can use them. Any
            // overlay pages won't be host visible, so just apply the default
            // protections directly without handling them.
            for &range in &ranges {
                // Make sure we reset the permissions bitmaps for VTL 0.
                self.apply_protections(
                    range,
                    GuestVtl::Vtl0,
                    inner.default_vtl_permissions.vtl0,
                    GpnSource::GuestMemory,
                )
                .expect("should be able to apply default protections");

                if let Some(vtl1_protections) = inner.default_vtl_permissions.vtl1 {
                    self.apply_protections(
                        range,
                        GuestVtl::Vtl1,
                        vtl1_protections,
                        GpnSource::GuestMemory,
                    )
                    .expect("everything should be in a state where we can apply VTL protections");
                }
            }
        }

        // Return the original result of the underlying page visibility
        // transition call to the caller.
        result
    }

    fn query_host_visibility(
        &self,
        gpns: &[u64],
        host_visibility: &mut [HostVisibilityType],
    ) -> Result<(), (HvError, usize)> {
        // Validate the ranges are RAM.
        for (i, &gpn) in gpns.iter().enumerate() {
            if !Self::is_in_guest_memory(&self.layout, gpn) {
                return Err((HvError::OperationDenied, i));
            }
        }

        let inner = self.inner.lock();

        // Set GPN sharing status in output.
        for (gpn, host_vis) in gpns.iter().zip(host_visibility.iter_mut()) {
            *host_vis = if inner.valid_shared.check_valid(*gpn) {
                HostVisibilityType::SHARED
            } else {
                HostVisibilityType::PRIVATE
            };
        }
        Ok(())
    }

    fn default_vtl0_protections(&self) -> HvMapGpaFlags {
        self.inner.lock().default_vtl_permissions.vtl0
    }

    fn change_default_vtl_protections(
        &self,
        target_vtl: GuestVtl,
        vtl_protections: HvMapGpaFlags,
        tlb_access: &mut dyn TlbFlushLockAccess,
    ) -> Result<(), HvError> {
        // Prevent visibility changes while VTL protections are being
        // applied.
        //
        // TODO: This does not need to be synchronized against other
        // threads performing VTL protection changes; whichever thread
        // finishes last will control the outcome.
        let mut inner = self.inner.lock();

        let HardwareIsolatedMemoryProtectorInner {
            valid_encrypted,
            default_vtl_permissions,
            overlay_pages,
            locked_pages,
            ..
        } = &mut *inner;
        // TODO GUEST VSM: for now, use the encrypted mapping to find all
        // accepted memory. When lazy acceptance exists, this should track all
        // pages that have been accepted and should be used instead.
        let ranges = prepare_default_vtl_protections(
            &self.layout,
            default_vtl_permissions,
            target_vtl,
            vtl_protections,
            |gpn| valid_encrypted.check_valid(gpn),
            |gpn| check_page_not_locked(&locked_pages[target_vtl], &overlay_pages[target_vtl], gpn),
        )?;

        tracing::trace!("Applying default vtl protections.");

        let protect_subrange = move |subrange: MemoryRange| {
            self.apply_protections(
                subrange,
                target_vtl,
                vtl_protections,
                GpnSource::GuestMemory,
            )
        };

        // Handle overlay pages first, collecting the ranges that don't contain
        // any so they can be protected in parallel below.
        let mut protect_ranges = Vec::new();
        for source_range in ranges {
            let mut range_queue = VecDeque::new();
            range_queue.push_back(source_range);

            'outer: while let Some(range) = range_queue.pop_front() {
                for overlay_page in inner.overlay_pages[target_vtl].iter_mut() {
                    let overlay_addr = overlay_page.gpn * HV_PAGE_SIZE;
                    if range.contains_addr(overlay_addr) {
                        // If the overlay page is within the range, update the
                        // permissions that will be restored when it is unlocked.
                        overlay_page.previous_permissions = vtl_protections;
                        // And split the range around it.
                        let (left, right_with_overlay) =
                            range.split_at_offset(range.offset_of(overlay_addr).unwrap());
                        let (overlay, right) = right_with_overlay.split_at_offset(HV_PAGE_SIZE);
                        debug_assert_eq!(overlay.start_4k_gpn(), overlay_page.gpn);
                        debug_assert_eq!(overlay.len(), HV_PAGE_SIZE);
                        if !left.is_empty() {
                            range_queue.push_back(left);
                        }
                        if !right.is_empty() {
                            range_queue.push_back(right);
                        }
                        continue 'outer;
                    }
                }

                // We can only reach here if the range does not contain any overlay
                // pages, so it can be protected in parallel.
                protect_ranges.push(range);
            }
        }

        parallelize_mem_op(&protect_ranges, self.vp_count, protect_subrange)
            .expect("applying default VTL protections should not fail");

        tracing::trace!("Finished applying default vtl protections.");

        // Flush any threads accessing pages that had their VTL protections
        // changed.
        guestmem::rcu().synchronize_blocking();

        // Invalidate the entire VTL 0 TLB to ensure that the new permissions
        // are observed.
        tlb_access.flush(GuestVtl::Vtl0);
        tlb_access.set_wait_for_tlb_locks(target_vtl);

        Ok(())
    }

    fn change_vtl_protections(
        &self,
        target_vtl: GuestVtl,
        gpns: &[u64],
        protections: HvMapGpaFlags,
        tlb_access: &mut dyn TlbFlushLockAccess,
    ) -> Result<(), (HvError, usize)> {
        // Prevent visibility changes while VTL protections are being
        // applied. This does not need to be synchronized against other
        // threads performing VTL protection changes; whichever thread
        // finishes last will control the outcome.
        let inner = self.inner.lock();

        // Validate the ranges are RAM.
        for &gpn in gpns {
            if !Self::is_in_guest_memory(&self.layout, gpn) {
                return Err((HvError::OperationDenied, 0));
            }

            // Validate they're not locked.
            self.check_gpn_not_locked(&inner, target_vtl, gpn)
                .map_err(|x| (x, 0))?;

            // Validate they're not overlay pages.
            if inner.overlay_pages[target_vtl].iter().any(|p| p.gpn == gpn) {
                return Err((HvError::OperationDenied, 0));
            }
        }

        // Protections cannot be applied to a host-visible page
        if gpns.iter().any(|&gpn| inner.valid_shared.check_valid(gpn)) {
            return Err((HvError::OperationDenied, 0));
        }

        let ranges = PagedRange::new(0, gpns.len() * PagedRange::PAGE_SIZE, gpns)
            .unwrap()
            .ranges()
            .map(|r| r.map(|r| MemoryRange::new(r.start..r.end)))
            .collect::<Result<Vec<_>, _>>()
            .unwrap(); // Ok to unwrap, we've validated the gpns above.

        for range in ranges {
            self.apply_protections(range, target_vtl, protections, GpnSource::GuestMemory)
                .unwrap();
        }

        // Flush any threads accessing pages that had their VTL protections
        // changed.
        guestmem::rcu().synchronize_blocking();

        // Since page protections were modified, we must invalidate the entire
        // VTL 0 TLB to ensure that the new permissions are observed, and wait for
        // other CPUs to release all guest mappings before declaring that the VTL
        // protection change has completed.
        tlb_access.flush(GuestVtl::Vtl0);
        tlb_access.set_wait_for_tlb_locks(target_vtl);

        Ok(())
    }

    fn register_overlay_page(
        &self,
        vtl: GuestVtl,
        gpn: u64,
        gpn_source: GpnSource,
        check_perms: HvMapGpaFlags,
        new_perms: Option<HvMapGpaFlags>,
        tlb_access: &mut dyn TlbFlushLockAccess,
    ) -> Result<(), HvError> {
        let mut inner = self.inner.lock();

        // If the page is already registered as an overlay page, just check
        // the permissions are adequate. If the permissions requested are
        // different from the ones already registered just do best effort,
        // there is no spec-guarantee of which one "wins".
        if let Some(registered) = inner.overlay_pages[vtl].iter_mut().find(|p| p.gpn == gpn) {
            let needed_perms = new_perms.unwrap_or(check_perms);
            if registered.overlay_permissions.into_bits() | needed_perms.into_bits()
                != registered.overlay_permissions.into_bits()
            {
                return Err(HvError::OperationDenied);
            }
            registered.ref_count += 1;
            return Ok(());
        }

        let current_perms = match gpn_source {
            GpnSource::GuestMemory => {
                // Check that the required permissions are present.
                let current_perms = self.query_lower_vtl_permissions(vtl, gpn)?;
                if current_perms.into_bits() | check_perms.into_bits() != current_perms.into_bits()
                {
                    return Err(HvError::OperationDenied);
                }

                // Protections cannot be applied to a host-visible page.
                if inner.valid_shared.check_valid(gpn) {
                    return Err(HvError::OperationDenied);
                }

                current_perms
            }
            GpnSource::Dma => {
                if Self::is_in_guest_memory(&self.layout, gpn) {
                    // DMA memory must not be in guest RAM.
                    return Err(HvError::OperationDenied);
                }

                HV_MAP_GPA_PERMISSIONS_NONE
            }
        };

        // Or a locked page.
        self.check_gpn_not_locked(&inner, vtl, gpn)?;

        // Everything's validated, change the permissions.
        if let Some(new_perms) = new_perms {
            self.apply_protections(
                MemoryRange::from_4k_gpn_range(gpn..gpn + 1),
                vtl,
                new_perms,
                gpn_source,
            )
            .map_err(|_| HvError::OperationDenied)?;
        }

        // Nothing from this point on can fail, so we can safely register the overlay page.
        inner.overlay_pages[vtl].push(OverlayPage {
            gpn,
            previous_permissions: current_perms,
            overlay_permissions: new_perms.unwrap_or(current_perms),
            ref_count: 1,
            gpn_source,
        });

        // Flush any threads accessing pages that had their VTL protections
        // changed.
        guestmem::rcu().synchronize_blocking();

        // Since page protections were modified, we must invalidate the TLB to
        // ensure that the new permissions are observed, and wait for other CPUs
        // to release all guest mappings before declaring that the VTL
        // protection change has completed.
        tlb_access.flush(vtl);
        tlb_access.set_wait_for_tlb_locks(vtl);

        Ok(())
    }

    fn unregister_overlay_page(
        &self,
        vtl: GuestVtl,
        gpn: u64,
        tlb_access: &mut dyn TlbFlushLockAccess,
    ) -> Result<(), HvError> {
        let mut inner = self.inner.lock();
        let overlay_pages = &mut inner.overlay_pages[vtl];

        // Find the overlay page.
        let index = overlay_pages
            .iter()
            .position(|p| p.gpn == gpn)
            .ok_or(HvError::OperationDenied)?;

        // If this overlay page has been registered multiple times, just
        // decrement the reference count and return. We don't implement
        // full handling of multiple registrations with different permissions,
        // since it's best effort anyways.
        if overlay_pages[index].ref_count > 1 {
            overlay_pages[index].ref_count -= 1;
            return Ok(());
        }

        // Restore its permissions.
        self.apply_protections(
            MemoryRange::from_4k_gpn_range(gpn..gpn + 1),
            vtl,
            overlay_pages[index].previous_permissions,
            overlay_pages[index].gpn_source,
        )
        .map_err(|_| HvError::OperationDenied)?;

        // Nothing from this point on can fail, so we can safely unregister the overlay page.
        overlay_pages.remove(index);

        // Flush any threads accessing pages that had their VTL protections
        // changed.
        guestmem::rcu().synchronize_blocking();

        // Since page protections were modified, we must invalidate the TLB to
        // ensure that the new permissions are observed, and wait for other CPUs
        // to release all guest mappings before declaring that the VTL
        // protection change has completed.
        tlb_access.flush(vtl);
        tlb_access.set_wait_for_tlb_locks(vtl);
        Ok(())
    }

    fn is_overlay_page(&self, vtl: GuestVtl, gpn: u64) -> bool {
        self.inner.lock().overlay_pages[vtl]
            .iter()
            .any(|p| p.gpn == gpn)
    }

    fn lock_gpns(&self, vtl: GuestVtl, gpns: &[u64]) -> Result<(), GuestMemoryBackingError> {
        // Locking a page multiple times is allowed, so no need to check
        // for duplicates.
        // We also need to allow locking overlay pages for now.
        // TODO: We probably don't want to allow locking overlay pages once
        // we return the pointer for them instead of going through guestmem::lock.
        // TODO: other preconditions?
        self.inner.lock().locked_pages[vtl].push(gpns.to_vec().into_boxed_slice());
        Ok(())
    }

    fn unlock_gpns(&self, vtl: GuestVtl, gpns: &[u64]) {
        let mut inner = self.inner.lock();
        let locked_pages = &mut inner.locked_pages[vtl];
        for (i, w) in locked_pages.iter().enumerate() {
            if **w == *gpns {
                locked_pages.swap_remove(i);
                return;
            }
        }

        // Don't change protections on locked pages to avoid conflicting
        // with unregister_overlay_page.
        // TODO: Is this the right decision even after we separate overlay and
        // locked pages?

        panic!("Tried to unlock pages that were not locked");
    }

    fn set_vtl1_protections_enabled(&self) {
        self.vtl1_protections_enabled.store(true, Ordering::Relaxed);
    }

    fn vtl1_protections_enabled(&self) -> bool {
        self.vtl1_protections_enabled.load(Ordering::Relaxed)
    }
}

pub(crate) fn parallelize_mem_op<E>(
    source_ranges: &[MemoryRange],
    vp_count: u32,
    op: impl Fn(MemoryRange) -> Result<(), E> + Send + Sync + Copy,
) -> Result<(), E>
where
    E: Send,
{
    const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
    // Cap the work unit size so that very large ranges are split across multiple
    // workers instead of being handled by a single one.
    const MAX_RANGE_LEN: u64 = 2 * 1024 * 1024 * 1024;

    let worker_count = vp_count.saturating_sub(1).max(1);

    let total_len = source_ranges
        .iter()
        .fold(0_u64, |len, range| len.saturating_add(range.len()));
    let target_range_len = total_len
        .div_ceil(u64::from(worker_count))
        .clamp(LARGE_PAGE_SIZE, MAX_RANGE_LEN)
        .next_multiple_of(LARGE_PAGE_SIZE)
        .min(MAX_RANGE_LEN);

    // Preserve large-page alignment while creating enough work to keep all
    // workers busy, with a ceiling to balance very large memory ranges.
    let ranges: Vec<_> = source_ranges
        .iter()
        .flat_map(|range| AlignedSubranges::new(*range).with_max_range_len(target_range_len))
        .collect();
    if ranges.is_empty() {
        return Ok(());
    }

    std::thread::scope(|scope| {
        // Divide the work up front so each worker owns a contiguous chunk of
        // ranges, avoiding shared state between workers.
        let chunk_len = ranges.len().div_ceil(worker_count as usize);
        let workers: Vec<_> = ranges
            .chunks(chunk_len)
            .map(|chunk| {
                scope.spawn(move || {
                    for &range in chunk {
                        op(range)?;
                    }
                    Ok::<(), E>(())
                })
            })
            .collect();

        for worker in workers {
            worker.join().expect("memory range worker panicked")?;
        }

        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use test_with_tracing::test;
    use vm_topology::memory::MemoryRangeWithNode;

    // Test: Validate RAM boundaries and a GPN whose byte address overflows.
    // Expected: Valid RAM passes; out-of-RAM and overflowing GPNs are rejected.
    #[test]
    fn is_in_guest_memory_rejects_overflowing_gpn() {
        let layout = MemoryLayout::new_from_ranges(
            &[MemoryRangeWithNode {
                range: MemoryRange::new(0x4000..0x8000),
                vnode: 0,
            }],
            &[],
        )
        .unwrap();

        assert!(HardwareIsolatedMemoryProtector::is_in_guest_memory(
            &layout, 4
        ));
        for gpn in [3, 8] {
            assert!(!HardwareIsolatedMemoryProtector::is_in_guest_memory(
                &layout, gpn
            ));
        }

        let malformed_gpn = (1_u64 << 52) | 4;
        assert!(
            !HardwareIsolatedMemoryProtector::is_in_guest_memory(&layout, malformed_gpn),
            "oversized GPN {malformed_gpn:#x} must not alias guest RAM"
        );
    }

    #[test]
    fn parallelize_mem_op_covers_source_ranges() {
        const MB: u64 = 1024 * 1024;

        let source_ranges = [
            MemoryRange::new(0x1000..7 * MB + 0x1000),
            MemoryRange::new(10 * MB..11 * MB),
        ];
        let completed = Mutex::new(Vec::new());

        parallelize_mem_op(&source_ranges, 5, |range| {
            completed.lock().push(range);
            Ok::<_, Infallible>(())
        })
        .unwrap();

        let mut completed = completed.into_inner();
        completed.sort_by_key(|range| range.start());

        // The exact subdivision doesn't matter, only that the subranges tile
        // the source ranges without gaps or overlaps.
        assert!(
            memory_range::flatten_ranges(completed).eq(memory_range::flatten_ranges(source_ranges))
        );
    }

    #[test]
    fn parallelize_mem_op_handles_empty_input() {
        parallelize_mem_op(&[], 0, |_| Ok::<_, Infallible>(())).unwrap();
    }

    #[test]
    fn parallelize_mem_op_fewer_workers_than_ranges() {
        const MB: u64 = 1024 * 1024;
        const PAGE: u64 = 0x1000;

        // A mix of ranges that exercise the 2MB boundary in different ways:
        // smaller and larger than 2MB, with aligned and unaligned starts/ends.
        let source_ranges = [
            // Sub-2MB, unaligned on both ends.
            MemoryRange::new(PAGE..3 * PAGE),
            // Sub-2MB, starts exactly on a 2MB boundary.
            MemoryRange::new(2 * MB..2 * MB + PAGE),
            // Sub-2MB, straddles a 2MB boundary.
            MemoryRange::new(4 * MB - PAGE..4 * MB + PAGE),
            // Exactly 2MB and fully aligned.
            MemoryRange::new(6 * MB..8 * MB),
            // Larger than 2MB, aligned start, unaligned end.
            MemoryRange::new(10 * MB..12 * MB + PAGE),
            // Larger than 2MB, unaligned start, aligned end, spanning boundaries.
            MemoryRange::new(14 * MB + PAGE..18 * MB),
        ];
        let completed = Mutex::new(Vec::new());

        // Fewer workers than ranges, so each worker processes multiple ranges.
        parallelize_mem_op(&source_ranges, 4, |range| {
            completed.lock().push(range);
            Ok::<_, Infallible>(())
        })
        .unwrap();

        let mut completed = completed.into_inner();
        completed.sort_by_key(|range| range.start());

        assert!(
            memory_range::flatten_ranges(completed).eq(memory_range::flatten_ranges(source_ranges))
        );
    }

    #[test]
    fn parallelize_mem_op_propagates_worker_error() {
        let error = parallelize_mem_op(&[MemoryRange::new(0..0x1000)], 2, |_| Err("failed"));

        assert_eq!(error, Err("failed"));
    }

    /// Eight pages of RAM. Page 5 is not accepted; page 2 is accepted.
    fn default_protection_layout() -> MemoryLayout {
        MemoryLayout::new_from_ranges(
            &[vm_topology::memory::MemoryRangeWithNode {
                range: MemoryRange::new(0..8 * HV_PAGE_SIZE),
                vnode: 0,
            }],
            &[],
        )
        .unwrap()
    }

    fn read_write() -> HvMapGpaFlags {
        HvMapGpaFlags::new().with_readable(true).with_writable(true)
    }

    // Test: Request a read/write-only VTL0 default while an accepted page is
    //       locked.
    // Expected: The request is rejected and the recorded default is still the
    //       previous one, so a later identical request is not mistaken for a
    //       no-op.
    #[test]
    fn rejected_default_vtl_protection_change_keeps_previous_default() {
        let layout = default_protection_layout();
        let mut defaults = DefaultVtlPermissions {
            vtl0: HV_MAP_GPA_PERMISSIONS_ALL,
            vtl1: None,
        };
        let locked_pages = [vec![2].into_boxed_slice()];

        let result = prepare_default_vtl_protections(
            &layout,
            &mut defaults,
            GuestVtl::Vtl0,
            read_write(),
            |gpn| gpn != 5,
            |gpn| check_page_not_locked(&locked_pages, &[], gpn),
        );

        assert_eq!(result, Err(HvError::OperationDenied));
        assert_eq!(
            defaults.vtl0, HV_MAP_GPA_PERMISSIONS_ALL,
            "rejected request changed the recorded default"
        );
        assert_eq!(defaults.vtl1, None);
    }

    // Test: Request a read/write-only VTL0 default with no locked pages.
    // Expected: The new default is recorded and the returned ranges cover
    //       exactly the accepted pages.
    #[test]
    fn default_vtl_protection_change_records_default_and_accepted_ranges() {
        let layout = default_protection_layout();
        let mut defaults = DefaultVtlPermissions {
            vtl0: HV_MAP_GPA_PERMISSIONS_ALL,
            vtl1: None,
        };

        let ranges = prepare_default_vtl_protections(
            &layout,
            &mut defaults,
            GuestVtl::Vtl0,
            read_write(),
            |gpn| gpn != 5,
            |gpn| check_page_not_locked(&[], &[], gpn),
        )
        .unwrap();

        assert_eq!(
            ranges,
            [
                MemoryRange::new(0..5 * HV_PAGE_SIZE),
                MemoryRange::new(6 * HV_PAGE_SIZE..8 * HV_PAGE_SIZE),
            ]
        );
        assert_eq!(defaults.vtl0, read_write());
        assert_eq!(defaults.vtl1, None);
    }

    fn initial_defaults() -> DefaultVtlPermissions {
        DefaultVtlPermissions {
            vtl0: HV_MAP_GPA_PERMISSIONS_ALL,
            vtl1: None,
        }
    }

    // Test: Request a new VTL0 default while page 2 is locked but is also an
    //       overlay page.
    // Expected: The overlay exemption applies, so the request succeeds and the
    //       new default is recorded.
    #[test]
    fn locked_overlay_page_does_not_block_default_vtl_protection_change() {
        let layout = default_protection_layout();
        let mut defaults = initial_defaults();
        let locked_pages = [vec![2].into_boxed_slice()];
        let overlay_pages = [OverlayPage {
            gpn: 2,
            previous_permissions: HV_MAP_GPA_PERMISSIONS_ALL,
            overlay_permissions: HV_MAP_GPA_PERMISSIONS_ALL,
            ref_count: 1,
            gpn_source: GpnSource::GuestMemory,
        }];

        let ranges = prepare_default_vtl_protections(
            &layout,
            &mut defaults,
            GuestVtl::Vtl0,
            read_write(),
            |gpn| gpn != 5,
            |gpn| check_page_not_locked(&locked_pages, &overlay_pages, gpn),
        )
        .unwrap();

        assert_eq!(
            ranges,
            [
                MemoryRange::new(0..5 * HV_PAGE_SIZE),
                MemoryRange::new(6 * HV_PAGE_SIZE..8 * HV_PAGE_SIZE),
            ]
        );
        assert_eq!(defaults.vtl0, read_write());
    }

    // Test: Request a new VTL0 default while only a non-accepted page (5) is
    //       locked.
    // Expected: Non-accepted pages are not protected or lock-checked, so the
    //       request succeeds and the new default is recorded.
    #[test]
    fn locked_unaccepted_page_does_not_block_default_vtl_protection_change() {
        let layout = default_protection_layout();
        let mut defaults = initial_defaults();
        let locked_pages = [vec![5].into_boxed_slice()];

        let ranges = prepare_default_vtl_protections(
            &layout,
            &mut defaults,
            GuestVtl::Vtl0,
            read_write(),
            |gpn| gpn != 5,
            |gpn| check_page_not_locked(&locked_pages, &[], gpn),
        )
        .unwrap();

        assert_eq!(
            ranges,
            [
                MemoryRange::new(0..5 * HV_PAGE_SIZE),
                MemoryRange::new(6 * HV_PAGE_SIZE..8 * HV_PAGE_SIZE),
            ]
        );
        assert_eq!(defaults.vtl0, read_write());
    }

    // Test: Collect ranges for two RAM ranges separated by a gap, where the
    //       last page of the first range is not accepted.
    // Expected: Ranges stay within their RAM range, never span the gap, and
    //       skip the non-accepted page.
    #[test]
    fn default_vtl_protection_ranges_follow_ram_layout() {
        let layout = MemoryLayout::new_from_ranges(
            &[
                vm_topology::memory::MemoryRangeWithNode {
                    range: MemoryRange::new(0..4 * HV_PAGE_SIZE),
                    vnode: 0,
                },
                vm_topology::memory::MemoryRangeWithNode {
                    range: MemoryRange::new(8 * HV_PAGE_SIZE..12 * HV_PAGE_SIZE),
                    vnode: 0,
                },
            ],
            &[],
        )
        .unwrap();
        let mut defaults = initial_defaults();

        let ranges = prepare_default_vtl_protections(
            &layout,
            &mut defaults,
            GuestVtl::Vtl0,
            read_write(),
            |gpn| gpn != 3,
            |gpn| check_page_not_locked(&[], &[], gpn),
        )
        .unwrap();

        assert_eq!(
            ranges,
            [
                MemoryRange::new(0..3 * HV_PAGE_SIZE),
                MemoryRange::new(8 * HV_PAGE_SIZE..12 * HV_PAGE_SIZE),
            ]
        );
    }

    // Test: Request a VTL1 default, first while an accepted page is locked and
    //       then with no locks.
    // Expected: The rejected request leaves both defaults unchanged; the
    //       accepted one records the VTL1 default and leaves VTL0 unchanged.
    #[test]
    fn vtl1_default_vtl_protection_change_leaves_vtl0_default() {
        let layout = default_protection_layout();
        let mut defaults = initial_defaults();
        let locked_pages = [vec![2].into_boxed_slice()];

        let result = prepare_default_vtl_protections(
            &layout,
            &mut defaults,
            GuestVtl::Vtl1,
            read_write(),
            |gpn| gpn != 5,
            |gpn| check_page_not_locked(&locked_pages, &[], gpn),
        );
        assert_eq!(result, Err(HvError::OperationDenied));
        assert_eq!(defaults.vtl0, HV_MAP_GPA_PERMISSIONS_ALL);
        assert_eq!(defaults.vtl1, None);

        prepare_default_vtl_protections(
            &layout,
            &mut defaults,
            GuestVtl::Vtl1,
            read_write(),
            |gpn| gpn != 5,
            |gpn| check_page_not_locked(&[], &[], gpn),
        )
        .unwrap();
        assert_eq!(defaults.vtl0, HV_MAP_GPA_PERMISSIONS_ALL);
        assert_eq!(defaults.vtl1, Some(read_write()));
    }
}

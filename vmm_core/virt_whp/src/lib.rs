// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! WHP implementation of the virt::generic interfaces.

#![cfg(all(windows, guest_is_native))]
#![expect(missing_docs)]
// UNSAFETY: Calling WHP APIs and manually managing memory.
#![expect(unsafe_code)]
#![expect(clippy::undocumented_unsafe_blocks, clippy::missing_safety_doc)]

#[cfg(guest_arch = "x86_64")]
mod cpu_profile;
pub mod device;
mod hypercalls;
mod memory;
#[cfg(guest_arch = "x86_64")]
mod native_cpuid;
#[cfg(guest_arch = "x86_64")]
mod profile_features;
#[cfg(guest_arch = "x86_64")]
mod reftime;
mod regs;
mod synic;
#[cfg(guest_arch = "x86_64")]
mod time_abi;
#[cfg(guest_arch = "x86_64")]
mod tsc;
mod vm_state;
mod vp;
mod vp_state;
mod vtl2;

cfg_select! {
    guest_arch = "x86_64" => {
        mod apic;
        mod cpu_contract;
        mod emu;
        mod fingerprint;
        pub use fingerprint::cpu_fingerprint;
        pub use fingerprint::profile_unlisted_cpuid;
        use x86defs::cpuid::Vendor;
        type InitialVpContext = hvdef::hypercall::InitialVpContextX64;
    }
    guest_arch = "aarch64" => {
        pub use aarch64::WHP_PMU_GSIV;
        use aarch64defs::Vendor;
        type InitialVpContext = hvdef::hypercall::InitialVpContextArm64;
    }
}

use crate::memory::vtl2_mapper::MappingState;
use crate::memory::vtl2_mapper::ResetMappingState;
use guestmem::DoorbellRegistration;
use guestmem::GuestMemory;
use hv1_emulator::hv::GlobalHv;
use hv1_emulator::hv::GlobalHvParams;
use hv1_emulator::hv::ProcessorVtlHv;
use hv1_emulator::message_queues::MessageQueues;
use hv1_structs::VtlSet;
use hvdef::HvDeliverabilityNotificationsRegister;
use hvdef::HvMessage;
use hvdef::HvMessageType;
use hvdef::Vtl;
use inspect::Inspect;
use inspect::InspectMut;
use memory::MemoryMapper;
use parking_lot::Mutex;
use parking_lot::RwLock;
use range_map_vec::RangeMap;
use std::convert::Infallible;
use std::ops::Index;
use std::ops::IndexMut;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Waker;
use thiserror::Error;
use virt::IsolationType;
use virt::NeedsYield;
use virt::PartitionAccessState;
use virt::PartitionConfig;
use virt::ProtoPartition;
use virt::ProtoPartitionConfig;
use virt::StopVp;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
#[cfg(guest_arch = "x86_64")]
use virt::irqcon::ApicInterrupt;
use virt::vm::AccessVmState;
use virt::vp::AccessVpState;
use vm_topology::memory::MemoryLayout;
use vm_topology::processor::TargetVpInfo;
use vmcore::monitor::MonitorPage;
use vmcore::reference_time::GetReferenceTime;
use vmcore::reference_time::ReferenceTimeResult;
use vmcore::reference_time::ReferenceTimeSource;
use vmcore::vmtime::VmTimeAccess;
use vmcore::vmtime::VmTimeSource;
use vp_state::WhpVpStateAccess;

#[derive(Debug)]
pub struct Whp {
    /// Use the user-mode APIC emulator instead of the in-hypervisor one.
    pub user_mode_apic: bool,
    /// Use the hypervisor's in-built enlightenment support if available.
    pub offload_enlightenments: bool,
}

#[derive(Inspect)]
#[inspect(transparent)]
pub struct WhpPartition {
    inner: Arc<WhpPartitionInner>,
    #[inspect(skip)]
    with_vtl0: Arc<WhpPartitionAndVtl>,
    #[inspect(skip)]
    with_vtl2: Option<Arc<WhpPartitionAndVtl>>,
    #[inspect(skip)]
    synic_ports: Arc<virt::synic::SynicPorts<WhpPartitionInner>>,
}

#[derive(Inspect)]
struct WhpPartitionInner {
    vtl0: VtlPartition,
    vtl2: Option<VtlPartition>,
    #[inspect(skip)]
    vps: Vec<WhpVp>,
    #[inspect(skip)]
    mem_layout: MemoryLayout,
    #[inspect(skip)]
    gm: GuestMemory,
    /// Resolves guest-memory-access faults on demand, letting the memory
    /// backing commit lazily-backed pages and opportunistically widen the
    /// mapped range to a soft large page. Set when the memory backing supplies
    /// one via [`virt::PartitionConfig::fault_resolver`].
    #[inspect(skip)]
    #[cfg_attr(guest_arch = "aarch64", expect(dead_code))]
    fault_resolver: Option<Arc<dyn virt::ResolveMemoryFault>>,
    vtl2_emulation: Option<vtl2::Vtl2Emulation>,
    #[cfg(guest_arch = "x86_64")]
    irq_routes: virt::irqcon::IrqRoutes,
    #[inspect(skip)]
    caps: virt::PartitionCapabilities,
    #[cfg(guest_arch = "x86_64")]
    cpuid: virt::CpuidLeafSet,
    #[cfg(guest_arch = "x86_64")]
    #[inspect(flatten)]
    cpuid_topology: cpu_contract::CpuidTopology,
    /// The CPU profile state, for a partition built with one.
    #[cfg(guest_arch = "x86_64")]
    cpu_profile: Option<cpu_profile::WhpCpuProfile>,
    /// The NVX time ABI state, for a partition built with it in its raw-TSC
    /// mode.
    #[cfg(guest_arch = "x86_64")]
    time_abi: Option<time_abi::WhpTimeAbi>,
    /// Whether the partition was built with the time ABI in its
    /// reference-time mode.
    #[cfg(guest_arch = "x86_64")]
    reference_time: bool,
    /// The partition unit's freeze of VTL0's time that holds, dated, which
    /// anchors a capture in the reference-time mode.
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    freeze_date: virt::time_abi::reftime::FreezeDate,
    vtl0_alias_map_offset: Option<u64>,
    monitor_page: MonitorPage,
    hvstate: Hv1State,
    isolation: IsolationType,
    #[cfg(guest_arch = "aarch64")]
    #[inspect(skip)]
    gic_msi: vm_topology::processor::aarch64::GicMsiController,
    synic_ports: virt::synic::SynicPortMap,
}

#[derive(Inspect)]
#[inspect(extra = "Self::inspect_extra")]
struct VtlPartition {
    #[inspect(skip)]
    whp: whp::Partition,
    time_frozen: Mutex<bool>,
    #[inspect(skip)]
    vplcs: Vec<Vplc>,
    #[inspect(with = "|x| inspect::adhoc(|req| inspect::iter_by_index(&*x.read()).inspect(req))")]
    ranges: RwLock<Vec<memory::MappedRange>>,

    /// Virtual PCI device interrupt remapping table. This is used instead of
    /// the hypervisor's implementation so that system-level privileges (needed
    /// to get a VPCIVSP handle) are not required for software VPCI devices.
    #[cfg(guest_arch = "x86_64")]
    software_devices: virt::x86::apic_software_device::ApicSoftwareDevices,

    /// Memory mapper implementation that supports either VTLs or overlays.
    mapper: Box<dyn MemoryMapper>,

    lapic: LocalApicKind,

    hypervisor_enlightened: bool,

    /// Set when WHP answers CPUID leaves 0 and 1 without exits.
    #[cfg(guest_arch = "x86_64")]
    #[inspect(with = "Option::is_some")]
    native_cpuid_leaves: Option<native_cpuid::NativeCpuidLeaves>,

    /// The CPU profile state this partition was configured with, until the
    /// partition build moves it to [`WhpPartitionInner`].
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    cpu_profile: Option<cpu_profile::WhpCpuProfile>,

    /// The NVX time ABI state this partition was configured with, until the
    /// partition build moves it to [`WhpPartitionInner`].
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    time_abi: Option<time_abi::WhpTimeAbi>,
}

impl VtlPartition {
    /// Adds the WHP partition's SLAT (nested page table) mapping counters to
    /// the inspection under `memory`, reporting how many guest pages the
    /// hypervisor has mapped at 4 KB, 2 MB, and 1 GB granularity.
    fn inspect_extra(&self, resp: &mut inspect::Response<'_>) {
        resp.field(
            "memory",
            inspect::adhoc(|req| {
                if let Ok(counters) = self.whp.memory_counters() {
                    req.respond()
                        .field("mapped_4k", counters.Mapped4KPageCount)
                        .field("mapped_2m", counters.Mapped2MPageCount)
                        .field("mapped_1g", counters.Mapped1GPageCount);
                }
            }),
        );
    }

    /// Query the default CPUID result for the given leaf/subleaf from VP0.
    #[cfg(guest_arch = "x86_64")]
    fn cpuid(&self, eax: u32, ecx: u32) -> [u32; 4] {
        let output = self
            .whp
            .vp(0)
            .get_cpuid_output(eax, ecx)
            .expect("cpuid should not fail");
        [output.Eax, output.Ebx, output.Ecx, output.Edx]
    }
}

#[derive(Inspect)]
#[inspect(external_tag)]
enum LocalApicKind {
    #[cfg(guest_arch = "x86_64")]
    #[inspect(transparent)]
    Emulated(virt_support_apic::LocalApicSet),
    Offloaded,
}

#[derive(Inspect)]
#[inspect(external_tag)]
enum Hv1State {
    Disabled,
    #[inspect(transparent)]
    Emulated(GlobalHv<3>),
    Offloaded,
}

#[derive(Debug)]
struct WhpVp {
    interrupt: NeedsYield,
    vtl2_wake: AtomicBool,
    /// Enable VTL2 at the next opportunity.
    vtl2_enable: AtomicBool,
    /// Set when the VMM writes this VP's offloaded VTL0 LAPIC state. The next
    /// VP run consumes it and asserts the highest pending edge-triggered
    /// vector again (see `WhpProcessor::assert_pending_interrupt`).
    #[cfg(guest_arch = "x86_64")]
    lapic_written: AtomicBool,
    vp_info: TargetVpInfo,
    waker: RwLock<Option<Waker>>,
}

#[derive(InspectMut)]
struct RunState {
    #[inspect(with = "|x| *x as u8")]
    active_vtl: Vtl,
    enabled_vtls: VtlSet,
    runnable_vtls: VtlSet,
    #[inspect(hex, with = "|&x| u64::from(x)")]
    vtl2_deliverability_notifications: HvDeliverabilityNotificationsRegister,
    vtl2_wakeup_vmtime: Option<VmTimeAccess>,
    crash_msg_address: Option<u64>,
    crash_msg_len: Option<usize>,
    #[inspect(flatten)]
    vtls: RunStateVtls,
    #[inspect(mut)]
    halted: bool,
    exits: vp::ExitStats,
    vmtime: VmTimeAccess,
}

#[derive(Inspect)]
struct RunStateVtls {
    vtl0: PerVtlRunState,
    vtl2: Option<PerVtlRunState>,
}

#[derive(Inspect)]
struct PerVtlRunState {
    #[cfg(guest_arch = "x86_64")]
    lapic: Option<apic::ApicState>,
    hv: Option<ProcessorVtlHv>,
    #[inspect(hex, with = "|&x| u64::from(x)")]
    deliverability_notifications: HvDeliverabilityNotificationsRegister,
    // Only used when `hv` is `None`.
    vp_assist_page: u64,
    /// The halt or idle suspend state that a restore of the VP's activity
    /// wrote, which the VP's next run establishes again (see
    /// `WhpProcessor::resuspend_restored_vp`). Dropped as soon as anything else
    /// sets the VP's activity. Only used with the hypervisor's APIC.
    #[cfg(guest_arch = "x86_64")]
    #[inspect(debug)]
    restored_suspend: Option<virt::x86::vp::MpState>,
}

impl PerVtlRunState {
    pub fn new(lapic: &LocalApicKind, hv: &Hv1State, vp_info: &TargetVpInfo, vtl: Vtl) -> Self {
        #[cfg(guest_arch = "aarch64")]
        let LocalApicKind::Offloaded = lapic;
        Self {
            #[cfg(guest_arch = "x86_64")]
            lapic: if let LocalApicKind::Emulated(lapic) = lapic {
                Some(apic::ApicState::new(lapic, vp_info))
            } else {
                None
            },
            hv: if let Hv1State::Emulated(hv) = hv {
                Some(hv.add_vp(vp_info.base.vp_index, vtl))
            } else {
                None
            },
            deliverability_notifications: 0.into(),
            vp_assist_page: 0,
            #[cfg(guest_arch = "x86_64")]
            restored_suspend: None,
        }
    }

    fn vp_assist_page(&self) -> Option<u64> {
        let val = if let Some(hv) = &self.hv {
            hv.vp_assist_page()
        } else {
            self.vp_assist_page
        };
        if val & 1 != 0 {
            Some(val & !0xfff)
        } else {
            None
        }
    }
}

impl RunStateVtls {
    #[cfg(guest_arch = "x86_64")]
    fn lapic(&mut self, vtl: Vtl) -> Option<&mut apic::ApicState> {
        self[vtl].lapic.as_mut()
    }
}

impl Index<Vtl> for RunStateVtls {
    type Output = PerVtlRunState;

    fn index(&self, vtl: Vtl) -> &Self::Output {
        match vtl {
            Vtl::Vtl0 => &self.vtl0,
            Vtl::Vtl1 => unreachable!(),
            Vtl::Vtl2 => self.vtl2.as_ref().unwrap(),
        }
    }
}

impl IndexMut<Vtl> for RunStateVtls {
    fn index_mut(&mut self, vtl: Vtl) -> &mut Self::Output {
        match vtl {
            Vtl::Vtl0 => &mut self.vtl0,
            Vtl::Vtl1 => unreachable!(),
            Vtl::Vtl2 => self.vtl2.as_mut().unwrap(),
        }
    }
}

impl RunState {
    fn reset(
        &mut self,
        vtl2_scrub: bool,
        is_bsp: bool,
        prot_access: &mut dyn hv1_emulator::VtlProtectAccess,
    ) {
        let &mut Self {
            ref mut active_vtl,
            ref mut runnable_vtls,
            ref mut vtl2_deliverability_notifications,
            enabled_vtls,
            ref mut crash_msg_address,
            ref mut crash_msg_len,
            ref mut vtls,
            ref mut halted,
            exits: _,
            vtl2_wakeup_vmtime: _,
            vmtime: _,
        } = self;

        *runnable_vtls = enabled_vtls;
        *active_vtl = runnable_vtls.highest_set().unwrap();
        *vtl2_deliverability_notifications = Default::default();
        *crash_msg_address = None;
        *crash_msg_len = None;
        if !vtl2_scrub {
            vtls.vtl0.reset(is_bsp, prot_access);
        }
        if let Some(vtl) = &mut vtls.vtl2 {
            vtl.reset(is_bsp, prot_access);
        }
        *halted = false;
    }
}

impl PerVtlRunState {
    fn reset(&mut self, is_bsp: bool, prot_access: &mut dyn hv1_emulator::VtlProtectAccess) {
        let Self {
            #[cfg(guest_arch = "x86_64")]
            lapic,
            hv,
            deliverability_notifications,
            vp_assist_page,
            #[cfg(guest_arch = "x86_64")]
            restored_suspend,
        } = self;

        #[cfg(guest_arch = "x86_64")]
        if let Some(lapic) = lapic {
            lapic.reset(is_bsp);
        }

        if let Some(hv) = hv {
            hv.reset(prot_access);
        }

        let _ = is_bsp;

        *deliverability_notifications = 0.into();
        *vp_assist_page = 0;
        #[cfg(guest_arch = "x86_64")]
        {
            *restored_suspend = None;
        }
    }
}

impl WhpVp {
    fn new(vp: TargetVpInfo, active_vtl: Vtl) -> Self {
        let vtl2_enabled = active_vtl >= Vtl::Vtl2;
        Self {
            interrupt: NeedsYield::new(),
            vtl2_wake: false.into(),
            vtl2_enable: vtl2_enabled.into(),
            #[cfg(guest_arch = "x86_64")]
            lapic_written: false.into(),
            vp_info: vp,
            waker: Default::default(),
        }
    }
}

/// Which hypercall is requesting that a VP's initial VTL context be set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(guest_arch = "aarch64", expect(dead_code))]
enum VpStartOperation {
    /// `HvCallEnableVpVtl`: install the VTL's initial register context, but do
    /// not change the active VTL (i.e. do not start the VP running the VTL).
    EnableVpVtl,
    /// `HvCallStartVirtualProcessor`: install the context and start the VP
    /// running the target VTL. This is the only way to start a VP in a
    /// non-zero VTL.
    StartVirtualProcessor,
}

/// A pending `HvCallEnableVpVtl` / `HvCallStartVirtualProcessor` request for a
/// VTL on a VP, set by the issuing VP and consumed by the target VP's run loop.
#[derive(Debug)]
#[cfg_attr(guest_arch = "aarch64", expect(dead_code))]
struct VpStartRequest {
    operation: VpStartOperation,
    context: Box<InitialVpContext>,
}

#[derive(Debug, Inspect)]
struct Vplc {
    message_queues: MessageQueues,
    check_queues: AtomicBool,
    extint_pending: AtomicBool,
    #[inspect(with = "|x| x.lock().is_some()")]
    start_vp_request: Mutex<Option<VpStartRequest>>,
    start_vp: AtomicBool,
    scan_irr: AtomicBool,
}

impl Vplc {
    fn new() -> Self {
        Self {
            message_queues: MessageQueues::new(),
            check_queues: false.into(),
            extint_pending: false.into(),
            start_vp: false.into(),
            start_vp_request: Default::default(),
            scan_irr: false.into(),
        }
    }

    /// Resets the pending per-VTL VP signals to the initial state from `Vplc::new`.
    ///
    /// This is used when resetting the partition or scrubbing a VTL, so that
    /// the freshly-reinitialized VTL does not observe stale events queued
    /// before the reset.
    fn reset(&self) {
        let Self {
            message_queues,
            check_queues,
            extint_pending,
            start_vp_request,
            start_vp,
            scan_irr,
        } = self;
        message_queues.clear();
        check_queues.store(false, Ordering::Relaxed);
        extint_pending.store(false, Ordering::Relaxed);
        *start_vp_request.lock() = None;
        start_vp.store(false, Ordering::Relaxed);
        scan_irr.store(false, Ordering::Relaxed);
    }
}

impl<'a> WhpVpRef<'a> {
    fn vp(&self) -> &'a WhpVp {
        &self.partition.vps[self.index.index() as usize]
    }

    fn vplc(&self, vtl: Vtl) -> &'a Vplc {
        match vtl {
            Vtl::Vtl0 => &self.partition.vtl0.vplcs[self.index.index() as usize],
            Vtl::Vtl1 => unreachable!(),
            Vtl::Vtl2 => &self.partition.vtl2.as_ref().unwrap().vplcs[self.index.index() as usize],
        }
    }

    fn whp(&self, vtl: Vtl) -> whp::Processor<'a> {
        match vtl {
            Vtl::Vtl0 => self.partition.vtl0.whp.vp(self.index.index()),
            Vtl::Vtl1 => unreachable!(),
            Vtl::Vtl2 => self
                .partition
                .vtl2
                .as_ref()
                .unwrap()
                .whp
                .vp(self.index.index()),
        }
    }

    fn ensure_vtl_runnable(&self, vtl: Vtl) {
        if vtl > Vtl::Vtl0 {
            if !self.vp().vtl2_wake.swap(true, Ordering::SeqCst) {
                self.whp(Vtl::Vtl0).cancel_run().expect("can't fail");
            }
        }
    }

    fn wake(&self) {
        if let Some(waker) = &*self.vp().waker.read() {
            waker.wake_by_ref();
        }
    }

    #[cfg(guest_arch = "x86_64")]
    fn wake_for_apic(&self, vtl: Vtl) {
        // Publish the staged IRR before the wake. The APIC only wakes on the
        // first transition to pending, so missing this publication can strand
        // an interrupt with no later wake to rescan it.
        self.vplc(vtl).scan_irr.store(true, Ordering::Release);
        self.wake();
    }

    // Enqueues a message to be posted when the associated message slot is free.
    fn post_message(&self, vtl: Vtl, sint: u8, message: &HvMessage) {
        let request_notification = self.vplc(vtl).message_queues.enqueue_message(sint, message);

        if request_notification {
            self.vplc(vtl).check_queues.store(true, Ordering::SeqCst);
            self.ensure_vtl_runnable(vtl);
            self.wake();
        }
    }
}

impl virt::ResetPartition for WhpPartition {
    type Error = Error;

    fn reset(&self) -> Result<(), Error> {
        // A reset freezes time without the partition unit, so no capture
        // can anchor on an earlier freeze.
        #[cfg(guest_arch = "x86_64")]
        self.inner.freeze_date.thawed();
        self.inner.vtl0.reset()?;
        self.validate_is_reset(Vtl::Vtl0);

        if let Some(vtl2) = self.inner.vtl2.as_ref() {
            vtl2.reset()?;
            self.validate_is_reset(Vtl::Vtl2);
            self.inner
                .vtl2_emulation
                .as_ref()
                .expect("should be set")
                .reset(true);
        }

        self.inner.hvstate.reset(&self.inner.gm);

        Ok(())
    }
}

impl virt::PartitionTimeControl for WhpPartition {
    fn freeze_time(&self) {
        for (vtl, vtlp) in self.inner.vtlps() {
            // The freeze of a reference-time partition anchors a capture
            // that follows it.
            #[cfg(guest_arch = "x86_64")]
            if self.inner.reference_time && vtl == Vtl::Vtl0 {
                if let Some(bracket) = vtlp.freeze_time_dated() {
                    self.inner.freeze_date.froze(bracket);
                }
                continue;
            }
            let _ = vtl;
            vtlp.set_time_frozen(true);
        }
    }

    fn thaw_time(&self) {
        #[cfg(guest_arch = "x86_64")]
        self.inner.freeze_date.thawed();
        for (_, vtlp) in self.inner.vtlps() {
            vtlp.set_time_frozen(false);
        }
    }
}

impl virt::ScrubVtl for WhpPartition {
    type Error = Error;

    fn scrub(&self, vtl: Vtl) -> Result<(), Error> {
        assert!(!self.inner.isolation.is_isolated());
        assert_eq!(vtl, Vtl::Vtl2);

        tracing::info!(?vtl, "scrubbing partition");

        let vtl2 = self.inner.vtl2.as_ref().ok_or(Error::NoVtl2)?;
        vtl2.set_time_frozen(true);

        // Preserve VTL2 reference time across the scrub to match hypervisor
        // behavior and so that the guest can determine how much time was lost.
        // This isn't exactly correct, because the time to reset the partition
        // is not included, but it's good enough for VTL2 simulation.
        #[cfg(guest_arch = "x86_64")]
        let reference_time = self.access_state(Vtl::Vtl2).reftime()?;

        // NOTE: Mapping state (and therefore VTL protections) is _not_ reset
        // across scrub. Thus only reset WHP state, but not VtlPartition state.
        vtl2.reset_whp()?;
        self.inner.vtl2_emulation.as_ref().unwrap().reset(false);
        self.validate_is_reset(Vtl::Vtl2);

        #[cfg(guest_arch = "x86_64")]
        {
            self.access_state(Vtl::Vtl2).set_reftime(&reference_time)?;
        }
        Ok(())
    }
}

impl virt::AcceptInitialPages for WhpPartition {
    type Error = Error;

    fn accept_initial_pages(&self, pages: &[virt::InitialPageImport]) -> Result<(), Error> {
        assert!(self.inner.isolation.is_isolated());

        for page in pages {
            self.inner
                .vtl0
                .accept_pages(&page.range, page.import_type.page_visibility())
                .map_err(Error::AcceptPages)?;

            if let Some(vtl2) = &self.inner.vtl2 {
                vtl2.accept_pages(&page.range, page.import_type.page_visibility())
                    .map_err(Error::AcceptPages)?;
            }
        }

        Ok(())
    }
}

impl virt::Partition for WhpPartition {
    fn initial_vp_state_source(&self) -> virt::InitialVpStateSource {
        virt::InitialVpStateSource::Registers
    }

    #[cfg(guest_arch = "x86_64")]
    fn time_abi(&self) -> Option<&dyn virt::time_abi::TimeAbiBackend> {
        self.inner.time_abi.as_ref().map(|_| &*self.inner as _)
    }

    #[cfg(guest_arch = "x86_64")]
    fn reference_time(&self) -> Option<&dyn virt::time_abi::reftime::ReferenceTimeBackend> {
        self.inner
            .reference_time
            .then_some(&*self.inner as &dyn virt::time_abi::reftime::ReferenceTimeBackend)
    }

    #[cfg(guest_arch = "x86_64")]
    fn cpu_profile(&self) -> Option<&dyn virt::cpu_profile::CpuProfileBackend> {
        self.inner.cpu_profile.as_ref().map(|_| &*self.inner as _)
    }

    fn supports_reset(&self) -> Option<&dyn virt::ResetPartition<Error = Error>> {
        if whp::capabilities::reset_partition() {
            Some(self)
        } else {
            None
        }
    }

    fn supports_time_control(&self) -> Option<&dyn virt::PartitionTimeControl> {
        Some(self)
    }

    fn supports_vtl_scrub(
        &self,
    ) -> Option<&dyn virt::ScrubVtl<Error = <Self as virt::Hv1>::Error>> {
        (!self.inner.isolation.is_isolated()).then_some(self)
    }

    fn supports_initial_page_acceptance(
        &self,
    ) -> Option<&dyn virt::AcceptInitialPages<Error = <Self as virt::Hv1>::Error>> {
        self.inner.isolation.is_isolated().then_some(self)
    }

    fn doorbell_registration(
        self: &Arc<Self>,
        minimum_vtl: Vtl,
    ) -> Option<Arc<dyn DoorbellRegistration>> {
        Some(self.with_vtl(minimum_vtl).clone())
    }

    fn caps(&self) -> &virt::PartitionCapabilities {
        &self.inner.caps
    }

    fn request_yield(&self, vp_index: VpIndex) {
        if self
            .inner
            .vp(vp_index)
            .unwrap()
            .vp()
            .interrupt
            .request_yield()
        {
            // For now, cancel both VTLs to ensure we stop.
            self.inner
                .vtl0
                .whp
                .vp(vp_index.index())
                .cancel_run()
                .expect("cancel should never fail");
            if let Some(vtl2) = &self.inner.vtl2 {
                vtl2.whp
                    .vp(vp_index.index())
                    .cancel_run()
                    .expect("cancel should never fail");
            }
        }
    }
}

#[cfg(guest_arch = "x86_64")]
impl virt::X86Partition for WhpPartition {
    fn request_apic_interrupt(&self, vtl: Vtl, request: ApicInterrupt) {
        if let Err(err) = self.inner.interrupt(vtl, request) {
            tracelimit::warn_ratelimited!(
                ?request,
                error = &err as &dyn std::error::Error,
                "failed to request APIC interrupt"
            );
        }
    }

    fn as_signal_apic(&self, vtl: Vtl) -> Arc<dyn vmcore::apic::SignalApicInterrupt> {
        self.with_vtl(vtl).clone()
    }

    fn ioapic_routing(&self) -> Arc<dyn virt::irqcon::IoApicRouting> {
        self.inner.clone()
    }

    fn pulse_lint(&self, vp_index: VpIndex, vtl: Vtl, lint: u8) {
        self.inner.lint(vp_index, vtl, lint.into());
    }
}

#[cfg(guest_arch = "aarch64")]
impl virt::Aarch64Partition for WhpPartition {
    fn as_signal_msi(&self, minimum_vtl: Vtl) -> Option<Arc<dyn pci_core::msi::SignalMsi>> {
        let v2m = match &self.inner.gic_msi {
            vm_topology::processor::aarch64::GicMsiController::V2m(v2m) => v2m,
            _ => return None,
        };
        let irqcon = self.with_vtl(minimum_vtl).clone() as Arc<dyn virt::irqcon::ControlGic>;
        Some(Arc::new(virt::aarch64::gic_v2m::GicV2mSignalMsi::new(
            v2m, irqcon,
        )))
    }

    fn control_gic(&self, vtl: Vtl) -> Arc<dyn virt::irqcon::ControlGic> {
        self.with_vtl(vtl).clone()
    }
}

pub struct WhpProcessorBinder {
    partition: Arc<WhpPartitionInner>,
    index: VpIndex,
    run_state: Option<RunState>,
}

impl virt::BindProcessor for WhpProcessorBinder {
    type Processor<'a> = WhpProcessor<'a>;
    type Error = Error;

    fn bind(&mut self) -> Result<Self::Processor<'_>, Self::Error> {
        let mut vp = WhpProcessor {
            vp: WhpVpRef {
                partition: &self.partition,
                index: self.index,
            },
            inner: &self.partition.vps[self.index.index() as usize],
            state: self.run_state.take().unwrap(),
            vplc0: &self.partition.vtl0.vplcs[self.index.index() as usize],
            vplc2: self
                .partition
                .vtl2
                .as_ref()
                .map(|vtl2| &vtl2.vplcs[self.index.index() as usize]),
        };

        let vp_info = &vp.inner.vp_info;

        for (vtl, vtlp) in self.partition.vtlps() {
            // Set the initial APIC ID.
            #[cfg(guest_arch = "x86_64")]
            if vp_info.apic_id != vp_info.base.vp_index.index() {
                if let LocalApicKind::Offloaded = vtlp.lapic {
                    vp.vp
                        .whp(vtl)
                        .set_register(whp::Register64::InitialApicId, vp_info.apic_id.into())
                        .for_op("set initial apic id")?;
                }
            }

            // WHP answers CPUID leaf 1, with this VP's initial APIC ID, without
            // an exit.
            #[cfg(guest_arch = "x86_64")]
            if let Some(native_cpuid_leaves) = &vtlp.native_cpuid_leaves {
                native_cpuid_leaves.verify_apic_id(
                    vp.vp.whp(vtl),
                    vp_info.base.vp_index.index(),
                    vp_info.apic_id,
                )?;
            }

            #[cfg(guest_arch = "aarch64")]
            {
                let _ = vtlp;
                vp.vp
                    .whp(vtl)
                    .set_register(whp::Register64::MpidrEl1, vp_info.mpidr.into())
                    .for_op("set mpidr")?;
                vp.vp
                    .whp(vtl)
                    .set_register(
                        whp::Register64::GicrBaseGpa,
                        vp_info.gicr.expect("WHP always uses GICv3"),
                    )
                    .for_op("set GICR base")?;
            }
        }

        // Apply initial arch fixups that WHP doesn't handle correctly
        // (CS register, TSC, APIC ID, x2apic).
        vp.finish_reset(Vtl::Vtl0);
        if vp.state.enabled_vtls.is_set(Vtl::Vtl2) {
            vp.finish_reset(Vtl::Vtl2);
        }

        Ok(vp)
    }
}

#[derive(InspectMut)]
pub struct WhpProcessor<'a> {
    #[inspect(skip)]
    vp: WhpVpRef<'a>,
    #[inspect(skip)]
    inner: &'a WhpVp,
    #[inspect(flatten, mut)]
    state: RunState,
    vplc0: &'a Vplc,
    vplc2: Option<&'a Vplc>,
}

#[derive(Copy, Clone)]
struct WhpVpRef<'a> {
    partition: &'a WhpPartitionInner,
    index: VpIndex,
}

// TODO: Chunk this up into smaller types.
#[derive(Error, Debug)]
pub enum Error {
    #[error("whp error, failed to {operation}")]
    Whp {
        operation: &'static str,
        #[source]
        source: whp::WHvError,
    },
    #[error("guest debugging not supported")]
    GuestDebuggingNotSupported,
    #[error(transparent)]
    State(#[from] Box<virt::state::StateError<Error>>),
    #[error("this operation requires vtl2 emulation")]
    NoVtl2,
    #[error("failed to create virtual device")]
    NewDevice(#[source] virt::x86::apic_software_device::DeviceIdInUse),
    #[error("resetting memory mappings failed")]
    ResetMemoryMapping(#[source] anyhow::Error),
    #[error("accepting pages failed")]
    AcceptPages(#[source] anyhow::Error),
    #[error("invalid apic base")]
    InvalidApicBase(#[source] virt_support_apic::InvalidApicBase),
    #[error("host does not support required cpu capabilities")]
    Capabilities(virt::PartitionCapabilitiesError),
    #[error("WHP does not support GICv2; only GICv3 is supported")]
    GicV2NotSupported,
    #[error("failed to compute topology cpuid")]
    TopologyCpuid(#[source] virt::x86::topology::UnknownVendor),
    #[cfg(guest_arch = "x86_64")]
    #[error(transparent)]
    TscFrequencyCpuid(#[from] virt::x86::tsc::TscFrequencyCpuidError),
    #[error("{0} is not supported on this architecture")]
    UnsupportedParameter(&'static str),
    #[cfg(guest_arch = "x86_64")]
    #[error("saving or restoring {0} is not supported by WHP")]
    UnsupportedState(&'static str),
    #[error("WHP does not support nested virtualization on this host")]
    NestedVirtUnsupported,
    #[error("nested_virt requires the in-hypervisor APIC")]
    NestedVirtIncompatibleWithUserModeApic,
    #[error("nested_virt is incompatible with VTL2")]
    NestedVirtIncompatibleWithVtl2,
    #[error("nested_virt is incompatible with isolation")]
    NestedVirtIncompatibleWithIsolation,
    #[error("WHP does not support {0:?} isolation")]
    IsolationNotSupported(IsolationType),
    #[cfg(guest_arch = "x86_64")]
    #[error(transparent)]
    TimeAbi(#[from] virt::time_abi::TimeAbiError),
    #[cfg(guest_arch = "x86_64")]
    #[error("CPUID leaf {0:#x} has a programmed result but does not exit")]
    NativeCpuidUnrouted(u32),
    #[cfg(guest_arch = "x86_64")]
    #[error(
        "WHP answers CPUID leaf {function:#x} with {native:08x?} without an exit, but the partition's result is {expected:08x?}"
    )]
    NativeCpuidMismatch {
        function: u32,
        native: [u32; 4],
        expected: [u32; 4],
    },
    #[cfg(guest_arch = "x86_64")]
    #[error(
        "WHP reports initial APIC ID {native:#x} in CPUID leaf 1 of VP {vp_index}, but its APIC ID is {apic_id:#x}"
    )]
    NativeCpuidApicId {
        vp_index: u32,
        native: u32,
        apic_id: u32,
    },
}

trait WhpResultExt<T> {
    fn for_op(self, op: &'static str) -> Result<T, Error>;
}

impl<T> WhpResultExt<T> for Result<T, whp::WHvError> {
    fn for_op(self, op: &'static str) -> Result<T, Error> {
        self.map_err(|err| Error::Whp {
            operation: op,
            source: err,
        })
    }
}

impl virt::Hypervisor for Whp {
    type ProtoPartition<'a> = WhpProtoPartition<'a>;
    type Partition = WhpPartition;
    type Error = Error;

    fn platform_info(&self) -> virt::PlatformInfo {
        cfg_select! {
            guest_arch = "x86_64" => virt::PlatformInfo {},
            guest_arch = "aarch64" => virt::PlatformInfo {
                platform_gsiv: Some(WHP_PMU_GSIV),
                supports_gic_v3: true,
                supports_its: false,
                device_assignment_msi_iova: virt::DeviceAssignmentMsiIova::Unsupported,
            },
        }
    }

    fn recognizes_nested_virt(&self) -> bool {
        cfg!(guest_arch = "x86_64")
    }

    fn new_partition<'a>(
        &mut self,
        config: ProtoPartitionConfig<'a>,
    ) -> Result<WhpProtoPartition<'a>, Error> {
        let isolation = config.isolation.isolation_type();
        if !matches!(isolation, IsolationType::None | IsolationType::Vbs) {
            return Err(Error::IsolationNotSupported(isolation));
        }

        let user_mode_apic = self.user_mode_apic;
        let offload_enlightenments = self.offload_enlightenments;
        let nested_virt = config.nested_virt;

        // Nested virt is x86-only.
        cfg_select! {
            guest_arch = "x86_64" => {
                if nested_virt && user_mode_apic {
                    return Err(Error::NestedVirtIncompatibleWithUserModeApic);
                }
            }
            _ => {
                if nested_virt {
                    return Err(Error::UnsupportedParameter("nested_virt"));
                }
            }
        }

        // The HV rejects the generic hypercall intercept on nested
        // partitions, which VTL2 and isolation both need.
        if nested_virt {
            if let Some(hv_config) = &config.hv_config {
                if hv_config.vtl2.is_some() {
                    return Err(Error::NestedVirtIncompatibleWithVtl2);
                }
            }
            if config.isolation.is_isolated() {
                return Err(Error::NestedVirtIncompatibleWithIsolation);
            }
        }

        #[cfg(guest_arch = "x86_64")]
        match &config.time_abi {
            Some(virt::time_abi::TimeAbiConfig::RawTsc { .. }) => {
                time_abi::validate_partition(
                    isolation,
                    config.hv_config.is_some(),
                    nested_virt,
                    user_mode_apic,
                )?;
            }
            Some(virt::time_abi::TimeAbiConfig::ReferenceTime) => {
                reftime::validate_partition(
                    isolation,
                    config.hv_config.as_ref(),
                    nested_virt,
                    user_mode_apic,
                    offload_enlightenments,
                )?;
            }
            None => {}
        }

        let vtl0 = VtlPartition::new(
            &config,
            Vtl::Vtl0,
            user_mode_apic,
            offload_enlightenments,
            nested_virt,
        )?;
        let vtl2 = if config
            .hv_config
            .as_ref()
            .is_some_and(|cfg| cfg.vtl2.is_some())
        {
            Some(VtlPartition::new(
                &config,
                Vtl::Vtl2,
                user_mode_apic,
                offload_enlightenments,
                nested_virt,
            )?)
        } else {
            None
        };

        Ok(WhpProtoPartition {
            vtl0,
            vtl2,
            config,
            user_mode_apic,
            offload_enlightenments,
            nested_virt,
        })
    }
}

/// Returns whether WHP is available on this machine.
pub fn is_available() -> Result<bool, Error> {
    whp::capabilities::hypervisor_present().for_op("query hypervisor presence")
}

/// Returns whether WHP can reset partitions with nested virtualization enabled.
#[cfg(guest_arch = "x86_64")]
pub fn is_nested_reset_available() -> bool {
    whp::capabilities::reset_partition()
}

/// The prototype partition.
pub struct WhpProtoPartition<'a> {
    vtl0: VtlPartition,
    vtl2: Option<VtlPartition>,
    config: ProtoPartitionConfig<'a>,
    user_mode_apic: bool,
    offload_enlightenments: bool,
    nested_virt: bool,
}

impl ProtoPartition for WhpProtoPartition<'_> {
    type Partition = WhpPartition;
    type ProcessorBinder = WhpProcessorBinder;
    type Error = Error;

    fn max_physical_address_size(&self) -> u8 {
        cfg_select! {
            guest_arch = "x86_64" => {
                virt::x86::max_physical_address_size_from_cpuid(&|eax, ecx| {
                    self.vtl0.cpuid(eax, ecx)
                })
            }
            _ => self
                .vtl0
                .whp
                .physical_address_width()
                .unwrap()
                .try_into()
                .unwrap(),
        }
    }

    fn supports_memory_fault_resolution(&self) -> bool {
        // On x86-64, WHP forwards guest memory-access faults back to the VMM, so
        // the memory backing can resolve them on demand (soft large pages, lazy
        // commit). WHP on aarch64 does not deliver these faults, so the backing
        // must not defer any commit or protection to a fault.
        // Pure COW restores intentionally leave these faults to WHP.
        cfg!(guest_arch = "x86_64") && self.config.user_mode_memory_faults
    }

    fn build(
        self,
        config: PartitionConfig<'_>,
    ) -> Result<(Self::Partition, Vec<Self::ProcessorBinder>), Self::Error> {
        #[cfg(guest_arch = "aarch64")]
        {
            use vm_topology::processor::aarch64::GicVersion;
            if matches!(
                self.config.processor_topology.gic_version(),
                GicVersion::V2 { .. }
            ) {
                return Err(Error::GicV2NotSupported);
            }
        }

        let inner = Arc::new(WhpPartitionInner::new(
            config,
            &self.config,
            self.vtl0,
            self.vtl2,
            self.user_mode_apic,
            self.offload_enlightenments,
            self.nested_virt,
        )?);

        let with_vtl0 = Arc::new(WhpPartitionAndVtl {
            partition: inner.clone(),
            vtl: Vtl::Vtl0,
        });
        let with_vtl2 = inner.vtl2.as_ref().map(|_| {
            Arc::new(WhpPartitionAndVtl {
                partition: inner.clone(),
                vtl: Vtl::Vtl2,
            })
        });

        let synic_ports = Arc::new(virt::synic::SynicPorts::new(inner.clone()));

        let partition = WhpPartition {
            inner,
            with_vtl0,
            with_vtl2,
            synic_ports,
        };
        partition.validate_is_reset(Vtl::Vtl0);
        if partition.inner.vtl2.is_some() {
            partition.validate_is_reset(Vtl::Vtl2);
        }
        let vps = partition
            .inner
            .vps()
            .map(|vp| {
                let mut enabled_vtls = VtlSet::new();
                enabled_vtls.set(Vtl::Vtl0);
                if vp.vp().vtl2_enable.load(Ordering::Relaxed) {
                    enabled_vtls.set(Vtl::Vtl2);
                }
                let vtl2_wakeup_vmtime = partition.inner.vtl2.is_some().then(|| {
                    self.config
                        .vmtime
                        .access(format!("vtl2-wakeup-{}", vp.index.index()))
                });
                WhpProcessorBinder {
                    partition: partition.inner.clone(),
                    index: vp.index,
                    run_state: Some(RunState {
                        active_vtl: enabled_vtls.highest_set().unwrap(),
                        enabled_vtls,
                        runnable_vtls: enabled_vtls,
                        vtl2_deliverability_notifications: Default::default(),
                        crash_msg_address: None,
                        crash_msg_len: None,
                        halted: false,
                        vtls: RunStateVtls {
                            vtl0: PerVtlRunState::new(
                                &partition.inner.vtl0.lapic,
                                &partition.inner.hvstate,
                                &vp.vp().vp_info,
                                Vtl::Vtl0,
                            ),
                            vtl2: partition.inner.vtl2.as_ref().map(|p| {
                                PerVtlRunState::new(
                                    &p.lapic,
                                    &partition.inner.hvstate,
                                    &vp.vp().vp_info,
                                    Vtl::Vtl2,
                                )
                            }),
                        },
                        vtl2_wakeup_vmtime,
                        vmtime: self
                            .config
                            .vmtime
                            .access(format!("vp-{}", vp.index.index())),
                        exits: Default::default(),
                    }),
                }
            })
            .collect::<Vec<_>>();

        Ok((partition, vps))
    }
}

impl WhpPartitionInner {
    fn new(
        config: PartitionConfig<'_>,
        proto_config: &ProtoPartitionConfig<'_>,
        vtl0: VtlPartition,
        vtl2: Option<VtlPartition>,
        user_mode_apic: bool,
        offload_enlightenments: bool,
        nested_virt: bool,
    ) -> Result<Self, Error> {
        // These are validated by VtlPartition::new and only consumed on x86_64.
        let _ = (user_mode_apic, offload_enlightenments, nested_virt);

        #[cfg(guest_arch = "x86_64")]
        let tsc_frequency = vtl0.whp.tsc_frequency().for_op("get tsc frequency")?;
        #[cfg(guest_arch = "x86_64")]
        let (vtl0, cpu_profile, time_abi) = {
            let mut vtl0 = vtl0;
            let cpu_profile = vtl0.cpu_profile.take();
            let time_abi = vtl0.time_abi.take();
            (vtl0, cpu_profile, time_abi)
        };

        // FUTURE: register cpuid results with the hypervisor, and register
        // appropriate per-VP results where necessary (or tell the hypervisor
        // the AMD topology information so that it can provide per-VP results
        // accurately). `native_cpuid` does so for leaves 0 and 1.
        #[cfg(guest_arch = "x86_64")]
        let cpuid = {
            use vm_topology::processor::x86::ApicMode;

            let mut cpuid = Vec::new();
            // Report x2apic support. When the APIC is in the hypervisor, the
            // hypervisor will do this automatically, but it doesn't hurt to do this
            // again.
            let apic_mode = proto_config.processor_topology.apic_mode();
            let use_apic_msrs = matches!(apic_mode, ApicMode::XApic);
            cpuid.push(native_cpuid::x2apic_leaf(apic_mode));

            // Add in the synthetic hv leaves if necessary.
            if proto_config.hv_config.is_some() {
                if !offload_enlightenments || user_mode_apic {
                    let enlightenments = hvdef::HvEnlightenmentInformation::new()
                        .with_deprecate_auto_eoi(true)
                        .with_use_relaxed_timing(true)
                        .with_use_ex_processor_masks(true)
                        .with_use_apic_msrs(use_apic_msrs)
                        .with_nested(nested_virt);
                    const MAX_CPUS: u32 = 2048;
                    cpuid.extend_from_slice(
                        &hv1_emulator::cpuid::make_hv_cpuid_leaves(
                            hv1_emulator::cpuid::SUPPORTED_FEATURES,
                            enlightenments,
                            MAX_CPUS,
                        )
                        .map(|(f, v)| virt::CpuidLeaf::new(f.0, [v.eax, v.ebx, v.ecx, v.edx])),
                    );
                    hv1_emulator::cpuid::process_hv_cpuid_leaves(&mut cpuid, false, [0; 4]);
                } else {
                    cpuid.push(cpu_contract::mask_gpa_pinning_enlightenment());
                }
            }

            if nested_virt {
                // WORKAROUND: The L0 hypervisor advertises the enlightened
                // guest-physical-address flush hypercall
                // (HvCallFlushGuestPhysicalAddressSpace / ...List) in the nested
                // features cpuid leaf whenever a partition is nested-capable,
                // but the hypercall is actually rejected at dispatch for exo
                // (WHP) partitions. Mask off the flush-GPA enlightenment bits so
                // that the guest hypervisor falls back to non-enlightened
                // NPT/EPT TLB invalidation instead of issuing a hypercall that
                // will fail.
                //
                // Both the Intel (flush_guest_physical_hypercall) and AMD
                // (enlightened_npt_tlb) bits are cleared unconditionally; only
                // the platform-relevant bit is ever set in the passthrough
                // value.
                let flush_gpa_mask = hvdef::HvNestedVirtFeaturesEax::new()
                    .with_flush_guest_physical_hypercall(true)
                    .with_enlightened_npt_tlb(true);
                cpuid.push(
                    virt::CpuidLeaf::new(hvdef::HV_CPUID_FUNCTION_MS_HV_NESTED_FEATURES, [0; 4])
                        .masked([u32::from(flush_gpa_mask), 0, 0, 0]),
                );
            }

            cpuid.extend(config.cpuid);

            // Add topology CPUID leaves.
            virt::x86::topology::topology_cpuid(
                proto_config.processor_topology,
                &|eax, ecx| vtl0.cpuid(eax, ecx),
                &mut cpuid,
            )
            .map_err(Error::TopologyCpuid)?;

            match &cpu_profile {
                // The effective CPUID governs leaves 0x15 and 0x16: the time
                // ABI declares the TSC rate through its identity MSRs, so leaf
                // 0x15 stays zero.
                Some(cpu_profile) => cpu_profile.partition_cpuid(cpuid)?,
                None => {
                    let cpuid = tsc::add_frequency_leaves(cpuid, tsc_frequency, &vtl0)?;
                    virt::CpuidLeafSet::new(cpuid)
                }
            }
        };

        #[cfg(guest_arch = "x86_64")]
        if let Some(native_cpuid_leaves) = &vtl0.native_cpuid_leaves {
            native_cpuid_leaves.verify(&cpuid, |eax, ecx| vtl0.cpuid(eax, ecx))?;
        }

        let mut vtl0_alias_map_offset = None;
        let vtl2_emulation = if let Some(vtl2_config) = proto_config
            .hv_config
            .as_ref()
            .and_then(|cfg| cfg.vtl2.as_ref())
        {
            vtl0_alias_map_offset = config.vtl0_alias_map;

            // TODO: Supporting the alias map with isolation requires additional
            // mapper changes that are not implemented yet.
            if vtl0_alias_map_offset.is_some() && proto_config.isolation.is_isolated() {
                todo!("alias map and isolation requires memory mapper changes")
            }

            if let Some(late_map_config) = vtl2_config.late_map_vtl0_memory.as_ref() {
                let mapper = vtl2.as_ref().expect("must be set").mapper.as_ref();
                match &late_map_config.allowed_ranges {
                    virt::LateMapVtl0AllowedRanges::MemoryLayout => {
                        let vtl2_range = config
                            .mem_layout
                            .vtl2_range()
                            .expect("no vtl2 range when expected");
                        mapper.add_allowed_range(vtl2_range);
                    }
                    virt::LateMapVtl0AllowedRanges::Ranges(ranges) => {
                        for range in ranges {
                            mapper.add_allowed_range(*range);
                        }
                    }
                }
            }

            Some(vtl2::Vtl2Emulation::new(
                vtl2_config
                    .late_map_vtl0_memory
                    .as_ref()
                    .map(|cfg| cfg.policy)
                    .unwrap_or(virt::LateMapVtl0MemoryPolicy::Log),
            ))
        } else {
            None
        };

        let vps = proto_config
            .processor_topology
            .vps_arch()
            .map(|vp| {
                WhpVp::new(
                    vp,
                    if vp.base.vp_index.is_bsp() && vtl2.is_some() {
                        Vtl::Vtl2
                    } else {
                        Vtl::Vtl0
                    },
                )
            })
            .collect();

        let processor_vendor =
            whp::capabilities::processor_vendor().for_op("get processor vendor")?;
        let vendor = cfg_select! {
            guest_arch = "x86_64" => match processor_vendor {
                whp::abi::WHvProcessorVendorIntel => Vendor::INTEL,
                whp::abi::WHvProcessorVendorAmd => Vendor::AMD,
                whp::abi::WHvProcessorVendorHygon => Vendor::HYGON,
                _ => panic!("unsupported processor vendor"),
            },
            guest_arch = "aarch64" => match processor_vendor {
                whp::abi::WHvProcessorVendorArm => Vendor::ARM,
                _ => panic!("unsupported processor vendor"),
            },
        };

        let caps = cfg_select! {
            guest_arch = "x86_64" => {{
                let mut lookup =
                    |function, index| cpuid.result(function, index, &vtl0.cpuid(function, index));
                let caps = if time_abi.is_some() {
                    // The raw-TSC mode's identity must not make the partition
                    // look like an hv1 or KVM-clock guest, so its capabilities
                    // ignore the hypervisor range. A reference-time partition
                    // is hv1.
                    virt::x86::X86PartitionCapabilities::from_cpuid(
                        proto_config.processor_topology,
                        &mut virt::time_abi::identity::capabilities_cpuid(&mut lookup),
                    )
                } else {
                    virt::x86::X86PartitionCapabilities::from_cpuid(
                        proto_config.processor_topology,
                        &mut lookup,
                    )
                };
                let mut caps = caps.map_err(Error::Capabilities)?;
                caps.clock_frequencies = Some(virt::x86::ClockFrequencies {
                    tsc_hz: vtl0.whp.tsc_frequency().for_op("get tsc frequency")?,
                    apic_hz: match &vtl0.lapic {
                        LocalApicKind::Emulated(lapic) => lapic.frequency(),
                        LocalApicKind::Offloaded => vtl0.whp.apic_frequency()
                            .for_op("get apic frequency")?,
                    },
                });
                caps.can_freeze_time = true;
                // A reference-time restore writes the page's sequence number
                // back.
                caps.hv1_reference_tsc_sequence = matches!(
                    proto_config.time_abi,
                    Some(virt::time_abi::TimeAbiConfig::ReferenceTime)
                );
                caps.tsc_deadline &= matches!(vtl0.lapic, LocalApicKind::Offloaded);
                // The hypervisor leaves a guest's accesses of AMD's OSVW MSRs to
                // the VMM, which reads them as 0 and refuses writes, so the VP
                // holds no OSVW state to save.
                caps.osvw = false;
                caps.xsaves_state_bv_broken = true;
                caps.dr6_tsx_broken = true;
                caps.nested_virt = nested_virt;
                if time_abi.is_some() && caps.hv1 {
                    return Err(virt::time_abi::TimeAbiError::new(
                        virt::time_abi::TimeAbiCode::IdentityRouting,
                        "the time ABI partition capabilities include hv1",
                    )
                    .into());
                }
                caps
            }}
            guest_arch = "aarch64" => {{
                let features =
                    whp::capabilities::processor_features().for_op("get processor features")?;
                virt::aarch64::Aarch64PartitionCapabilities {
                    isolation: IsolationType::None,
                    supports_aarch32_el0: features
                        .bank0
                        .is_set(whp::abi::WHV_PROCESSOR_FEATURES::El0Aarch32),
                    vendor,
                }
            }}
        };

        let hvstate = if proto_config.hv_config.is_some() {
            if vtl0.hypervisor_enlightened {
                Hv1State::Offloaded
            } else {
                // x86_64 already queried the TSC frequency for its CPUID
                // leaves.
                #[cfg(guest_arch = "aarch64")]
                let tsc_frequency = vtl0.whp.tsc_frequency().for_op("get tsc frequency")?;
                let ref_time = ReferenceTimeSource::new(VmTimeReferenceTimeSource::new(
                    proto_config.vmtime.clone(),
                ));
                Hv1State::Emulated(GlobalHv::new(GlobalHvParams {
                    max_vp_count: proto_config.processor_topology.vp_count(),
                    vendor,
                    tsc_frequency,
                    ref_time,
                    is_ref_time_backed_by_tsc: false,
                }))
            }
        } else {
            Hv1State::Disabled
        };

        let inner = Self {
            vtl0,
            vtl2,
            vps,
            mem_layout: config.mem_layout.clone(),
            gm: config.guest_memory.clone(),
            fault_resolver: config.fault_resolver.clone(),
            vtl2_emulation,
            #[cfg(guest_arch = "x86_64")]
            irq_routes: Default::default(),
            caps,
            #[cfg(guest_arch = "x86_64")]
            cpuid,
            #[cfg(guest_arch = "x86_64")]
            cpuid_topology: match &cpu_profile {
                Some(cpu_profile) => cpu_profile.cpuid_topology(proto_config.processor_topology),
                None => cpu_contract::CpuidTopology::new(proto_config.processor_topology),
            },
            #[cfg(guest_arch = "x86_64")]
            cpu_profile,
            #[cfg(guest_arch = "x86_64")]
            time_abi,
            #[cfg(guest_arch = "x86_64")]
            reference_time: matches!(
                proto_config.time_abi,
                Some(virt::time_abi::TimeAbiConfig::ReferenceTime)
            ),
            #[cfg(guest_arch = "x86_64")]
            freeze_date: Default::default(),
            vtl0_alias_map_offset,
            monitor_page: MonitorPage::new(),
            hvstate,
            isolation: proto_config.isolation.isolation_type(),
            #[cfg(guest_arch = "aarch64")]
            gic_msi: proto_config.processor_topology.gic_msi(),
            synic_ports: Default::default(),
        };

        Ok(inner)
    }

    fn vtlp(&self, vtl: Vtl) -> &VtlPartition {
        match vtl {
            Vtl::Vtl0 => &self.vtl0,
            Vtl::Vtl1 => unreachable!(),
            Vtl::Vtl2 => self.vtl2.as_ref().unwrap(),
        }
    }

    fn vtlps(&self) -> impl DoubleEndedIterator<Item = (Vtl, &VtlPartition)> {
        std::iter::once((Vtl::Vtl0, &self.vtl0)).chain(self.vtl2.as_ref().map(|p| (Vtl::Vtl2, p)))
    }

    fn bsp(&self) -> WhpVpRef<'_> {
        WhpVpRef {
            partition: self,
            index: VpIndex::BSP,
        }
    }

    fn vp(&self, index: VpIndex) -> Option<WhpVpRef<'_>> {
        if index.index() >= self.vps.len() as u32 {
            return None;
        }
        Some(WhpVpRef {
            partition: self,
            index,
        })
    }

    #[cfg(guest_arch = "x86_64")]
    fn vp_by_apic_id(&self, apic_id: u32) -> Option<WhpVpRef<'_>> {
        self.vps().find(|vp| vp.vp().vp_info.apic_id == apic_id)
    }

    fn vps(&self) -> impl Iterator<Item = WhpVpRef<'_>> {
        (0..self.vps.len() as u32).map(|i| WhpVpRef {
            partition: self,
            index: VpIndex::new(i),
        })
    }

    fn post_message(&self, vtl: Vtl, vp: VpIndex, sint: u8, typ: HvMessageType, payload: &[u8]) {
        let message = HvMessage::new(typ, 0, payload);
        let Some(vpref) = self.vp(vp) else {
            tracelimit::warn_ratelimited!(vp = vp.index(), "invalid vp for post message");
            return;
        };
        match &self.hvstate {
            Hv1State::Offloaded | Hv1State::Emulated(_) => {
                vpref.post_message(vtl, sint, &message);
            }
            Hv1State::Disabled => {
                tracelimit::warn_ratelimited!(
                    ?vtl,
                    vp = vp.index(),
                    sint,
                    ?typ,
                    "no synic configured, dropping message"
                );
            }
        }
    }
}

/// A time implementation based on VmTime.
impl GetReferenceTime for VmTimeReferenceTimeSource {
    fn now(&self) -> ReferenceTimeResult {
        ReferenceTimeResult {
            ref_time: self.vmtime.now().as_100ns(),
            system_time: None,
        }
    }
}

struct VmTimeReferenceTimeSource {
    vmtime: VmTimeAccess,
}

impl VmTimeReferenceTimeSource {
    fn new(vmtime: VmTimeSource) -> Self {
        VmTimeReferenceTimeSource {
            vmtime: vmtime.access("reftime"),
        }
    }
}

impl VtlPartition {
    fn new(
        config: &ProtoPartitionConfig<'_>,
        vtl: Vtl,
        user_mode_apic: bool,
        offload_enlightenments: bool,
        nested_virt: bool,
    ) -> Result<Self, Error> {
        #[cfg(not(guest_arch = "x86_64"))]
        {
            if user_mode_apic {
                return Err(Error::UnsupportedParameter("user_mode_apic"));
            }
            if !offload_enlightenments {
                return Err(Error::UnsupportedParameter("no_enlightenments"));
            }
            if nested_virt {
                return Err(Error::UnsupportedParameter("nested_virt"));
            }
        }

        let mut hypervisor_enlightened = false;
        #[cfg(guest_arch = "x86_64")]
        let mut native_cpuid_leaves = None;

        let mut extended_exits = whp::abi::WHV_EXTENDED_VM_EXITS(0);

        let user_mode_apic = user_mode_apic
            || config
                .hv_config
                .as_ref()
                .is_some_and(|_| !offload_enlightenments);

        let lapic = cfg_select! {
            guest_arch = "x86_64" => {
                if user_mode_apic {
                    let x2apic_capable = !matches!(
                        config.processor_topology.apic_mode(),
                        vm_topology::processor::x86::ApicMode::XApic
                    );
                    if x2apic_capable {
                        // Needed to set the x2apic bit.
                        extended_exits |= whp::abi::WHV_EXTENDED_VM_EXITS::X64CpuidExit;
                    }
                    let lapic = virt_support_apic::LocalApicSet::builder()
                        .x2apic_capable(x2apic_capable)
                        .hyperv_enlightenments(config.hv_config.is_some())
                        .build();
                    LocalApicKind::Emulated(lapic)
                } else {
                    LocalApicKind::Offloaded
                }
            }
            guest_arch = "aarch64" => LocalApicKind::Offloaded,
        };

        let mut whp_config = whp::PartitionConfig::new().for_op("create partition")?;

        whp_config
            .set_property(whp::PartitionProperty::ProcessorCount(
                config.processor_topology.vp_count(),
            ))
            .for_op("set processor count")?;

        #[cfg(guest_arch = "x86_64")]
        let reference_time = matches!(
            config.time_abi,
            Some(virt::time_abi::TimeAbiConfig::ReferenceTime)
        );
        #[cfg(guest_arch = "x86_64")]
        let cpu_profile = config
            .cpu_profile
            .as_ref()
            .map(|cpu_profile| {
                cpu_profile::WhpCpuProfile::configure(
                    cpu_profile,
                    &mut whp_config,
                    &mut extended_exits,
                    reference_time,
                )
            })
            .transpose()?;
        #[cfg(guest_arch = "x86_64")]
        let time_abi = match &config.time_abi {
            Some(virt::time_abi::TimeAbiConfig::RawTsc { msrs }) => Some(
                time_abi::WhpTimeAbi::configure(msrs, &mut whp_config, &mut extended_exits)?,
            ),
            Some(virt::time_abi::TimeAbiConfig::ReferenceTime) => {
                reftime::configure(&mut whp_config, &mut extended_exits)?;
                None
            }
            None => None,
        };

        #[cfg(guest_arch = "x86_64")]
        {
            use vm_topology::processor::x86::ApicMode;

            if nested_virt {
                match whp_config.set_property(whp::PartitionProperty::NestedVirtualization(true)) {
                    Ok(_) => {}
                    Err(whp::WHvError::WHV_E_UNKNOWN_PROPERTY) => {
                        return Err(Error::NestedVirtUnsupported);
                    }
                    Err(err) => {
                        return Err(err).for_op("enable nested virtualization");
                    }
                }
            }

            let apic_mode = if !user_mode_apic {
                match config.processor_topology.apic_mode() {
                    ApicMode::XApic => whp::abi::WHvX64LocalApicEmulationModeXApic,
                    ApicMode::X2ApicSupported | ApicMode::X2ApicEnabled => {
                        whp::abi::WHvX64LocalApicEmulationModeX2Apic
                    }
                }
            } else {
                whp::abi::WHvX64LocalApicEmulationModeNone
            };

            whp_config
                .set_property(whp::PartitionProperty::LocalApicEmulationMode(apic_mode))
                .for_op("set apic emulation mode")?;

            extended_exits |= whp::abi::WHV_EXTENDED_VM_EXITS::X64MsrExit;
            if user_mode_apic {
                whp_config
                    .set_property(whp::PartitionProperty::X64MsrExitBitmap(
                        whp::abi::WHV_X64_MSR_EXIT_BITMAP::ApicBaseMsrWrite
                            | whp::abi::WHV_X64_MSR_EXIT_BITMAP::UnhandledMsrs,
                    ))
                    .for_op("set msr exit bitmap")?;
                // Enable #GP faults to get synic MSR accesses, for which which the
                // hypervisor incorrectly fails to exit to the parent.
                extended_exits |= whp::abi::WHV_EXTENDED_VM_EXITS::ExceptionExit;
                whp_config
                    .set_property(whp::PartitionProperty::ExceptionExitBitmap(
                        1 << x86defs::Exception::GENERAL_PROTECTION_FAULT.0,
                    ))
                    .for_op("set exception exit bitmap")?;
            }
        }

        #[cfg(guest_arch = "aarch64")]
        {
            let gic_params = whp::abi::WHV_ARM64_IC_PARAMETERS {
                EmulationMode: whp::abi::WHV_ARM64_IC_EMULATION_MODE::GicV3,
                Reserved: 0,
                GicV3Parameters: whp::abi::WHV_ARM64_IC_GIC_V3_PARAMETERS {
                    GicdBaseAddress: config.processor_topology.gic_distributor_base(),
                    GitsTranslatorBaseAddress: 0,
                    Reserved: 0,
                    // When v2m is configured, disable LPI support
                    // (GICD_TYPER.LPIS=0) so Linux uses the GICv2m MSI frame
                    // instead of ITS for PCIe MSIs. Otherwise keep LPI
                    // enabled (1 ID bit minimum).
                    GicLpiIntIdBits: if matches!(
                        config.processor_topology.gic_msi(),
                        vm_topology::processor::aarch64::GicMsiController::V2m(_)
                    ) {
                        0
                    } else {
                        1
                    },
                    GicPpiOverflowInterruptFromCntv: config.processor_topology.virt_timer_ppi(),
                    GicPpiPerformanceMonitorsInterrupt: 0x17,
                    Reserved1: [0; 6],
                },
            };
            whp_config
                .set_property(whp::PartitionProperty::GicParameters(gic_params))
                .for_op("set gic parameters")?;
        }

        // Request GPA access fault exits here because WHP tries to handle these
        // for ROM regions, resulting in an extra syscall and C++ exception for
        // each such exit. We know locally whether memory is supposed to be
        // mapped writable, so we can avoid this.
        // Pure writable-COW microVM restores leave these faults to WHP instead,
        // avoiding one VP exit and populate call per first-touch page.
        // TODO-aarch64
        if cfg!(guest_arch = "x86_64") && config.user_mode_memory_faults {
            extended_exits |= whp::abi::WHV_EXTENDED_VM_EXITS::GpaAccessFaultExit;
        }

        let mut with_overlays = false;
        if let Some(hv_config) = &config.hv_config {
            // The HV rejects the generic hypercall intercept on nested
            // partitions. Skip it when nested_virt is enabled. In all other
            // cases, we need it for HvPostMessage at the very least
            // (HvSignalEvent is covered by the unknown synic connection exit).
            if !nested_virt {
                extended_exits |= whp::abi::WHV_EXTENDED_VM_EXITS::HypercallExit;
            }
            #[cfg(guest_arch = "x86_64")]
            {
                extended_exits |= whp::abi::WHV_EXTENDED_VM_EXITS::X64CpuidExit;
            }

            let supported_synth_features = whp::capabilities::synthetic_processor_features()
                .for_op("get synth processor features")?;
            if offload_enlightenments
                && !user_mode_apic
                && supported_synth_features
                    .bank0
                    .is_set(whp::abi::WHV_SYNTHETIC_PROCESSOR_FEATURES::HypervisorPresent)
            {
                hypervisor_enlightened = true;

                // TODO-aarch64: hypervisor bug
                #[cfg(guest_arch = "x86_64")]
                {
                    use whp::abi::WHV_EXTENDED_VM_EXITS as E;
                    extended_exits |= E::UnknownSynicConnection | E::RetargetUnknownVpciDevice;
                }

                let synth_features: whp::SyntheticProcessorFeatures = {
                    use whp::abi::WHV_SYNTHETIC_PROCESSOR_FEATURES as F;

                    let mut features = whp::SyntheticProcessorFeatures::default();
                    features.bank0 = F::HypervisorPresent
                        | F::Hv1
                        | F::AccessVpRunTimeReg
                        | F::AccessPartitionReferenceCounter
                        | F::AccessHypercallRegs
                        | F::AccessVpIndex
                        | F::AccessPartitionReferenceTsc
                        | F::AccessSynicRegs
                        | F::AccessSyntheticTimerRegs
                        | F::FastHypercallOutput
                        | F::ExtendedProcessorMasks
                        | F::SyntheticClusterIpi
                        | F::NotifyLongSpinWait
                        | F::QueryNumaDistance
                        | F::SignalEvents
                        | F::RetargetDeviceInterrupt;

                    cfg_select! {
                        guest_arch = "x86_64" => {
                            features.bank0 |= F::TbFlushHypercalls
                                | F::AccessGuestIdleReg
                                | F::AccessFrequencyRegs
                                | F::EnableExtendedGvaRangesForFlushVirtualAddressList;
                        }
                        guest_arch = "aarch64" => {
                            features.bank0 |=
                                F::AccessVpRegs | F::SyncContext | F::TbFlushHypercalls;

                            // Opt into delivery of the system-reset intercept family
                            // (PSCI SYSTEM_OFF2/hibernate, SYSTEM_RESET2) when the
                            // hypervisor advertises it.
                            if supported_synth_features
                                .bank0
                                .is_set(F::InterceptSystemReset)
                            {
                                features.bank0 |= F::InterceptSystemReset;
                            }
                        }
                    }

                    if vtl == Vtl::Vtl0 {
                        // We need to emulate the VP assist page for VTL2, so don't opt into the enlightenment.
                        features.bank0 |= F::AccessIntrCtrlRegs;

                        // BUG: this feature is required for running VTL2 w/ vmbus
                        // under OpenVMM to avoid timer/vmbus sint contention
                        features.bank0 |= F::DirectSyntheticTimers;
                    }

                    // On Intel, opt into enlightened VMCS and nested
                    // DebugCtl for nested virt. These are Intel-only;
                    // the HV rejects them on AMD.
                    #[cfg(guest_arch = "x86_64")]
                    if nested_virt
                        && whp::capabilities::processor_vendor().for_op("get processor vendor")?
                            == whp::abi::WHvProcessorVendorIntel
                    {
                        if supported_synth_features.bank0.is_set(F::EnlightenedVmcs) {
                            features.bank0 |= F::EnlightenedVmcs;
                        }
                        if supported_synth_features.bank0.is_set(F::NestedDebugCtl) {
                            features.bank0 |= F::NestedDebugCtl;
                        }
                    }

                    // Enable overlay emulation for offloading only if vtl2 is not present.
                    if hv_config.vtl2.is_none() {
                        with_overlays = true;
                    }

                    features
                };
                // A reference-time partition has exactly the features of its
                // profile's privileges.
                #[cfg(guest_arch = "x86_64")]
                let synth_features = if reference_time {
                    reftime::synthetic_features(supported_synth_features)?
                } else {
                    synth_features
                };

                whp_config
                    .set_property(whp::PartitionProperty::SyntheticProcessorFeatures(
                        synth_features,
                    ))
                    .for_op("set synthetic processor features")?;

                // Keep CPUID leaves 0 and 1, which guest interrupt handlers
                // can run, in the hypervisor (see `native_cpuid`). Other VTL
                // and isolation configurations route more leaves through the
                // exit handler.
                #[cfg(guest_arch = "x86_64")]
                if vtl == Vtl::Vtl0
                    && hv_config.vtl2.is_none()
                    && !nested_virt
                    && !config.isolation.is_isolated()
                    && cpu_profile.is_none()
                {
                    native_cpuid_leaves = native_cpuid::NativeCpuidLeaves::configure(
                        config.processor_topology,
                        &mut whp_config,
                    );
                }
            } else {
                // Without the hypervisor's enlightenments, OpenVMM would emulate
                // the interface, the reference counter included.
                #[cfg(guest_arch = "x86_64")]
                if reference_time {
                    return Err(reftime::unsupported(
                        "WHP does not offer the hypervisor's Hyper-V enlightenments",
                    )
                    .into());
                }
                with_overlays = hv_config.vtl2.is_none();
            }

            if hv_config.allow_device_assignment {
                whp_config
                    .set_property(whp::PartitionProperty::AllowDeviceAssignment(true))
                    .for_op("allow device assignment")?;
            }
        }

        whp_config
            .set_property(whp::PartitionProperty::ExtendedVmExits(extended_exits))
            .for_op("set extended vm exits")?;

        let whp = whp_config.create().for_op("set up partition")?;
        whp.suspend_time().for_op("suspend partition time")?;

        for vp in config.processor_topology.vps() {
            let index = vp.vp_index.index();
            whp.create_vp(index).create().for_op("create vp")?;
        }

        let vplcs = config
            .processor_topology
            .vps()
            .map(|_| Vplc::new())
            .collect();

        #[cfg(guest_arch = "x86_64")]
        let apic_id_map = config
            .processor_topology
            .vps_arch()
            .map(|vp| vp.apic_id)
            .collect();

        let mapper: Box<dyn MemoryMapper> = if config.isolation.is_isolated() {
            // VTL2 late map support is ignored, since memory acceptance
            // requires explicit calls from the guest in order to access
            // memory.

            assert!(!with_overlays);

            match config.isolation.isolation_type() {
                IsolationType::Vbs => {}
                ty => return Err(Error::IsolationNotSupported(ty)),
            }

            Box::new(memory::vtl2_mapper::VtlMemoryMapper::new(
                MappingState::EmulatedIsolation {
                    current_vis: RangeMap::new(),
                    mapped_ranges: RangeMap::new(),
                },
            ))
        } else if let Some(vtl_config) = config
            .hv_config
            .as_ref()
            .and_then(|hv_config| hv_config.vtl2.as_ref())
        {
            assert!(!with_overlays);

            let mapping_state = if vtl == Vtl::Vtl2 && vtl_config.late_map_vtl0_memory.is_some() {
                MappingState::Deferred {
                    allowed_ranges: vec![],
                    deferred: Vec::new(),
                    mapped_ranges: RangeMap::new(),
                }
            } else {
                MappingState::Mapped {
                    reset_state: ResetMappingState::Mapped,
                    mapped_ranges: RangeMap::new(),
                }
            };

            Box::new(memory::vtl2_mapper::VtlMemoryMapper::new(mapping_state))
        } else {
            Box::new(memory::WhpMemoryMapper::with_lazy_registration(
                with_overlays,
                config.lazy_memory_registration,
            ))
        };

        Ok(Self {
            whp,
            time_frozen: Mutex::new(true),
            vplcs,
            #[cfg(guest_arch = "x86_64")]
            software_devices: virt::x86::apic_software_device::ApicSoftwareDevices::new(
                apic_id_map,
            ),
            ranges: Default::default(),
            mapper,
            lapic,
            hypervisor_enlightened,
            #[cfg(guest_arch = "x86_64")]
            native_cpuid_leaves,
            #[cfg(guest_arch = "x86_64")]
            cpu_profile,
            #[cfg(guest_arch = "x86_64")]
            time_abi,
        })
    }

    /// Reset this partition back into the state before starting VPs.
    fn reset(&self) -> Result<(), Error> {
        self.reset_whp()?;
        self.reset_mappings().map_err(Error::ResetMemoryMapping)?;
        Ok(())
    }

    fn reset_whp(&self) -> Result<(), Error> {
        let mut time_frozen = self.time_frozen.lock();
        self.whp.reset().for_op("reset partition")?;
        // WHP reset freezes time until an explicit resume or the first VP run.
        *time_frozen = true;
        Ok(())
    }

    fn set_time_frozen(&self, frozen: bool) {
        let mut time_frozen = self.time_frozen.lock();
        if *time_frozen != frozen {
            if frozen {
                self.whp
                    .suspend_time()
                    .for_op("suspend partition time")
                    .expect("failed to freeze WHP partition time");
            } else {
                self.whp
                    .resume_time()
                    .for_op("resume partition time")
                    .expect("failed to thaw WHP partition time");
            }
            *time_frozen = frozen;
        }
    }

    /// Freezes partition time, as [`Self::set_time_frozen`] does, and returns
    /// the host clock reads around the call that froze it, unless it was
    /// frozen already.
    #[cfg(guest_arch = "x86_64")]
    fn freeze_time_dated(
        &self,
    ) -> Option<Result<virt::time_abi::reftime::HostBracket, virt::time_abi::TimeAbiError>> {
        let mut time_frozen = self.time_frozen.lock();
        if *time_frozen {
            return None;
        }
        let (result, bracket) =
            virt::time_abi::reftime::HostBracket::around(|| self.whp.suspend_time());
        result
            .for_op("suspend partition time")
            .expect("failed to freeze WHP partition time");
        *time_frozen = true;
        Some(bracket)
    }

    /// Thaws frozen partition time, and returns the host clock reads around
    /// the call that thawed it (`E_REFTIME_SET` if time runs, or the thaw
    /// fails, which leaves it frozen).
    #[cfg(guest_arch = "x86_64")]
    fn thaw_time_dated(
        &self,
    ) -> Result<virt::time_abi::reftime::HostBracket, virt::time_abi::TimeAbiError> {
        use virt::time_abi::reftime::set_error;
        let mut time_frozen = self.time_frozen.lock();
        if !*time_frozen {
            return Err(set_error("partition time is not frozen"));
        }
        let (result, bracket) =
            virt::time_abi::reftime::HostBracket::around(|| self.whp.resume_time());
        result.map_err(|err| set_error(format!("cannot resume partition time: {err}")))?;
        *time_frozen = false;
        bracket
    }
}

struct WhpNoVtlProtections<'a>(&'a GuestMemory);
impl<'a> hv1_emulator::VtlProtectAccess for WhpNoVtlProtections<'a> {
    fn check_modify_and_lock_overlay_page(
        &mut self,
        gpn: u64,
        _check_perms: hvdef::HvMapGpaFlags,
        _new_perms: Option<hvdef::HvMapGpaFlags>,
    ) -> Result<guestmem::UserLockedPages, hvdef::HvError> {
        // Overlay pages are written through the returned locked pages, so lock
        // them for write.
        self.0
            .lock_user_gpns(guestmem::AccessType::Write, &[gpn])
            .map_err(|_| hvdef::HvError::OperationDenied)
    }

    fn unlock_overlay_page(&mut self, _gpn: u64) -> Result<(), hvdef::HvError> {
        Ok(())
    }
}

impl Hv1State {
    fn reset(&self, guest_memory: &GuestMemory) {
        match self {
            Hv1State::Emulated(hv) => hv.reset(
                [
                    &mut WhpNoVtlProtections(guest_memory)
                        as &mut dyn hv1_emulator::VtlProtectAccess,
                    &mut WhpNoVtlProtections(guest_memory),
                    &mut WhpNoVtlProtections(guest_memory),
                ]
                .into(),
            ),
            Hv1State::Offloaded => {}
            Hv1State::Disabled => {}
        }
    }
}

impl Drop for WhpProcessor<'_> {
    fn drop(&mut self) {
        // Remove the waker to avoid keeping a reference to the VP run task.
        let _waker = self.inner.waker.write().take();
    }
}

impl<'p> virt::Processor for WhpProcessor<'p> {
    type StateAccess<'a>
        = WhpVpStateAccess<'a, 'p>
    where
        Self: 'a;

    fn set_debug_state(
        &mut self,
        _vtl: Vtl,
        _state: Option<&virt::x86::DebugState>,
    ) -> Result<(), <WhpVpStateAccess<'_, 'p> as AccessVpState>::Error> {
        Err(Error::GuestDebuggingNotSupported)
    }

    fn vtl_inspectable(&self, vtl: Vtl) -> bool {
        self.state.enabled_vtls.is_set(vtl)
    }

    // We guarantee elsewhere that there will be no concurrent calls to this function. Therefore it is ok to hold the
    // lock across an await point, as no lock contention means no possibility of deadlocks or long waits.
    async fn run_vp(
        &mut self,
        stop: StopVp<'_>,
        dev: &impl CpuIo,
    ) -> Result<Infallible, VpHaltReason> {
        self.run_vp(stop, dev).await
    }

    fn flush_async_requests(&mut self) {
        // TODO: flush more (e.g. HvStartVp context)
        self.flush_apic(Vtl::Vtl0);
        if self.state.vtls.vtl2.is_some() {
            self.flush_apic(Vtl::Vtl2);
        }
    }

    fn reset(&mut self) -> Result<(), impl std::error::Error + Send + Sync + 'static> {
        let is_bsp = self.inner.vp_info.base.is_bsp();
        let partition = self.vp.partition;
        self.state
            .reset(false, is_bsp, &mut WhpNoVtlProtections(&partition.gm));

        // For each enabled VTL: apply arch fixups that WHP doesn't handle (via
        // `finish_reset`), then clear stale pending per-VTL VP signal flags,
        // including any pending `start_vp_request` (via `Vplc::reset`).
        // VTL0 is always present.
        self.finish_reset(Vtl::Vtl0);
        self.vplc(Vtl::Vtl0).reset();
        if self.state.vtls.vtl2.is_some() {
            self.finish_reset(Vtl::Vtl2);
            self.vplc(Vtl::Vtl2).reset();
        }
        self.inner.vtl2_wake.store(false, Ordering::Relaxed);

        if cfg!(debug_assertions) {
            let vp_info = &self.inner.vp_info;
            self.access_state(Vtl::Vtl0).check_reset_all(vp_info);
            if self.state.enabled_vtls.is_set(Vtl::Vtl2) {
                self.access_state(Vtl::Vtl2).check_reset_all(vp_info);
            }
        }
        Ok::<(), Infallible>(())
    }

    fn scrub(&mut self, vtl: Vtl) -> Result<(), impl std::error::Error + Send + Sync + 'static> {
        assert_eq!(vtl, Vtl::Vtl2);
        let is_bsp = self.inner.vp_info.base.is_bsp();

        // VTL2 stays enabled across a scrub. `enabled_vtls` and `vtl2_enable`
        // are both left set, so `state.reset` keeps `active_vtl` at VTL2 and
        // each AP idles in VTL2 (in startup suspend) during the servicing window.
        let partition = self.vp.partition;
        self.state
            .reset(true, is_bsp, &mut WhpNoVtlProtections(&partition.gm));

        // Re-apply arch register fixups that WHP doesn't handle (`finish_reset`
        // must run after the partition-level WHP reset), then clear stale
        // pending per-VTL VP signals -- message queue notifications, external
        // interrupts, start-VP requests, etc. -- via `Vplc::reset`. The
        // hypervisor zeroes the equivalent per-VTL activity flags during a VTL
        // scrub.
        self.finish_reset(Vtl::Vtl2);
        self.vplc(Vtl::Vtl2).reset();

        // Clear any pending VTL2 wake signal, since VTL2 is now back in
        // startup suspend and any prior wake request is stale. Per-VP signals
        // that are not VTL2-specific are intentionally left intact, as they may
        // carry pending VTL0 work.
        self.inner.vtl2_wake.store(false, Ordering::Relaxed);

        if cfg!(debug_assertions) {
            let vp_info = &self.inner.vp_info;
            self.access_state(Vtl::Vtl2).check_reset_all(vp_info);
        }
        Ok::<(), Infallible>(())
    }

    fn access_state(&mut self, vtl: Vtl) -> Self::StateAccess<'_> {
        self.access_state(vtl)
    }
}

impl virt::Hv1 for WhpPartition {
    type Error = Error;
    cfg_select! {
        guest_arch = "x86_64" => {
            type Device = virt::x86::apic_software_device::ApicSoftwareDevice;
        }
        guest_arch = "aarch64" => {
            type Device = virt::aarch64::gic_software_device::GicSoftwareDevice;
        }
    }

    fn reference_time_source(&self) -> Option<ReferenceTimeSource> {
        match &self.inner.hvstate {
            Hv1State::Emulated(hv) => Some(hv.ref_time_source().clone()),
            Hv1State::Offloaded => Some(ReferenceTimeSource::from(self.inner.clone() as Arc<_>)),
            Hv1State::Disabled => None,
        }
    }

    fn new_virtual_device(
        &self,
    ) -> Option<&dyn virt::DeviceBuilder<Device = Self::Device, Error = Self::Error>> {
        Some(self)
    }

    fn synic(&self) -> anyhow::Result<Arc<dyn vmcore::synic::SynicPortAccess>> {
        #[cfg(guest_arch = "x86_64")]
        if self.inner.caps.nested_virt {
            anyhow::bail!("synic ports are not supported with nested virtualization on Windows");
        }
        Ok(self.synic_ports.clone())
    }
}

impl GetReferenceTime for WhpPartitionInner {
    fn now(&self) -> ReferenceTimeResult {
        ReferenceTimeResult {
            ref_time: self.vtl0.whp.reference_time().unwrap(),
            system_time: None,
        }
    }
}

impl WhpPartition {
    pub fn new_physical_device(
        &self,
        vtl: Vtl,
        device_id: u64,
        resource: whp::VpciResource,
    ) -> Result<device::Device, Error> {
        assert_eq!(
            vtl,
            Vtl::Vtl0,
            "cannot assign devices to VTL2 since there's no way to switch VTLs at interrupt time"
        );
        device::Device::new_physical(self.inner.clone(), vtl, device_id, resource)
            .for_op("assign physical device")
    }

    // Validate that everything is in the reset state.
    fn validate_is_reset(&self, vtl: Vtl) {
        if cfg!(debug_assertions) {
            self.access_state(vtl)
                .check_reset_all(&self.inner.bsp().vp().vp_info);
        }
    }

    fn with_vtl(&self, vtl: Vtl) -> &Arc<WhpPartitionAndVtl> {
        match vtl {
            Vtl::Vtl0 => &self.with_vtl0,
            Vtl::Vtl2 => self.with_vtl2.as_ref().unwrap(),
            _ => unimplemented!(),
        }
    }
}

#[derive(Clone)]
struct WhpPartitionAndVtl {
    partition: Arc<WhpPartitionInner>,
    vtl: Vtl,
}

impl WhpPartitionAndVtl {
    fn vtlp(&self) -> &VtlPartition {
        self.partition.vtlp(self.vtl)
    }
}

#[cfg(guest_arch = "x86_64")]
mod x86 {
    use crate::Error;
    use crate::LocalApicKind;
    use crate::WhpPartition;
    use crate::WhpPartitionInner;
    use hvdef::Vtl;
    use virt::VpIndex;
    use virt::irqcon::ApicInterrupt;

    impl WhpPartitionInner {
        pub(crate) fn synic_interrupt(
            &self,
            vp: VpIndex,
            vtl: Vtl,
        ) -> impl '_ + hv1_emulator::RequestInterrupt {
            move |vec: u32, auto_eoi| match &self.vtlp(vtl).lapic {
                LocalApicKind::Emulated(lapic) => {
                    lapic.synic_interrupt(vp, vec as u8, auto_eoi, |vp_index| {
                        self.vp(vp_index).unwrap().wake_for_apic(vtl);
                    });
                }
                LocalApicKind::Offloaded => unreachable!(),
            }
        }
    }

    impl virt::DeviceBuilder for WhpPartition {
        fn build(&self, vtl: Vtl, device_id: u64) -> Result<Self::Device, Self::Error> {
            self.inner
                .vtlp(vtl)
                .software_devices
                .new_device(self.with_vtl(vtl).clone(), device_id)
                .map_err(Error::NewDevice)
        }
    }

    impl virt::irqcon::IoApicRouting for WhpPartitionInner {
        fn set_irq_route(&self, irq: u8, request: Option<ApicInterrupt>) {
            self.irq_routes.set_irq_route(irq, request)
        }

        fn assert_irq(&self, irq: u8) {
            self.irq_routes.assert_irq(irq, |request| {
                if let Err(err) = self.interrupt(Vtl::Vtl0, request) {
                    tracelimit::warn_ratelimited!(
                        ?request,
                        error = &err as &dyn std::error::Error,
                        "failed to request io-apic interrupt"
                    );
                }
            });
        }
    }
}

#[cfg(guest_arch = "aarch64")]
mod aarch64 {

    use crate::WhpPartition;
    use crate::WhpPartitionAndVtl;
    use crate::WhpPartitionInner;
    use hvdef::Vtl;
    use virt::VpIndex;

    /// On aarch64, the platform configured GSIV value for the PMU.
    pub const WHP_PMU_GSIV: u32 = 0x17;

    impl WhpPartitionInner {
        pub(crate) fn synic_interrupt(
            &self,
            vp: VpIndex,
            vtl: Vtl,
        ) -> impl hv1_emulator::RequestInterrupt + use<> {
            let _ = (vp, vtl);
            move |_vec, _auto_eoi| todo!("TODO-aarch64")
        }
    }

    impl virt::DeviceBuilder for WhpPartition {
        fn build(&self, vtl: Vtl, device_id: u64) -> Result<Self::Device, Self::Error> {
            let _ = device_id;
            Ok(virt::aarch64::gic_software_device::GicSoftwareDevice::new(
                self.with_vtl(vtl).clone(),
            ))
        }
    }

    impl virt::irqcon::ControlGic for WhpPartitionAndVtl {
        fn set_spi_irq(&self, irq_id: u32, high: bool) {
            if let Err(err) = self.vtlp().whp.interrupt(irq_id, high) {
                tracelimit::warn_ratelimited!(
                    irq_id,
                    high,
                    error = &err as &dyn std::error::Error,
                    "failed to set interrupt state"
                );
            }
        }
    }
}

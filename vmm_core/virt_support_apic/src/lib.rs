// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Local APIC emulator.
//!
//! This emulates the local APIC, as documented by the Intel SDM. It supports
//! both legacy (MMIO) and X2APIC (MSR) modes.

#![forbid(unsafe_code)]

use bitfield_struct::bitfield;
use inspect::Inspect;
use inspect_counters::Counter;
use parking_lot::RwLock;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::time::Duration;
use thiserror::Error;
use virt::x86::MsrError;
use virt::x86::vp::ApicRegisters;
use vm_topology::processor::VpIndex;
use vm_topology::processor::x86::X86VpInfo;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeAccess;
use x86defs::X86X_MSR_APIC_BASE;
use x86defs::apic::APIC_BASE_PAGE;
use x86defs::apic::ApicBase;
use x86defs::apic::ApicRegister;
use x86defs::apic::Dcr;
use x86defs::apic::DeliveryMode;
use x86defs::apic::DestinationShorthand;
use x86defs::apic::Dfr;
use x86defs::apic::Icr;
use x86defs::apic::Lvt;
use x86defs::apic::Svr;
use x86defs::apic::TimerMode;
use x86defs::apic::X2APIC_MSR_BASE;
use x86defs::apic::X2APIC_MSR_END;
use x86defs::apic::X2ApicLogicalId;
use x86defs::apic::XApicClusterLogicalId;

const NANOS_PER_TICK: u64 = 5; // 200Mhz
/// The emulated LAPIC timer bus frequency in Hz, before its clock divider.
pub const TIMER_FREQUENCY: u64 = 1_000_000_000 / NANOS_PER_TICK;
const APIC_VERSION: u32 = 0x50014;

const ICR_LOW_MASK: Icr = Icr::new()
    .with_vector(!0)
    .with_delivery_mode(0b111)
    .with_destination_mode_logical(true)
    .with_level_assert(true)
    .with_trigger_mode_level(true)
    .with_destination_shorthand(0b11);

const ICR_XAPIC_MASK: Icr = ICR_LOW_MASK.with_xapic_mda(!0);
const ICR_X2APIC_MASK: Icr = ICR_LOW_MASK.with_x2apic_mda(!0);

/// An individual local APIC for a processor.
#[derive(Inspect)]
pub struct LocalApic {
    #[inspect(flatten)]
    shared: Arc<SharedState>,
    #[inspect(skip)]
    global: Arc<GlobalState>,

    #[inspect(hex)]
    apic_base: u64,
    #[inspect(hex)]
    base_address: Option<u64>,
    #[inspect(hex)]
    id: u32,
    #[inspect(hex)]
    version: u32,
    #[inspect(hex)]
    ldr: u32,
    cluster_mode: bool,
    #[inspect(hex)]
    svr: u32,
    #[inspect(hex, with = "|x| inspect::iter_by_index(x.to_bits())")]
    isr: IsrStack,
    #[inspect(hex, iter_by_index)]
    irr: [u32; 8],
    #[inspect(hex, iter_by_index)]
    tmr: [u32; 8],
    #[inspect(hex, iter_by_index)]
    auto_eoi: [u32; 8],
    next_irr: Option<u8>,
    #[inspect(hex)]
    esr: u32,
    #[inspect(hex)]
    icr: u64,
    #[inspect(hex)]
    lvt_timer: u32,
    #[inspect(hex)]
    lvt_thermal: u32,
    #[inspect(hex)]
    lvt_pmc: u32,
    #[inspect(hex, iter_by_index)]
    lvt_lint: [u32; 2],
    #[inspect(hex)]
    lvt_error: u32,
    #[inspect(hex)]
    timer_icr: u32,
    #[inspect(hex)]
    timer_ccr: u32,
    last_time: VmTime,
    next_timeout: Option<VmTime>,
    #[inspect(hex)]
    timer_dcr: u32,
    active_auto_eoi: bool,
    is_offloaded: bool,
    needs_offload_reeval: bool,
    scan_irr: bool,

    #[inspect(safe)]
    stats: Stats,
}

#[derive(Inspect, Default)]
struct Stats {
    #[inspect(safe)]
    eoi: Counter,
    #[inspect(safe)]
    eoi_level: Counter,
    #[inspect(safe)]
    spurious_eoi: Counter,
    #[inspect(safe)]
    lazy_eoi: Counter,
    #[inspect(safe)]
    interrupt: Counter,
    #[inspect(safe)]
    nmi: Counter,
    #[inspect(safe)]
    extint: Counter,
    #[inspect(safe)]
    init: Counter,
    #[inspect(safe)]
    sipi: Counter,
    #[inspect(safe)]
    self_ipi: Counter,
    #[inspect(safe)]
    broadcast_ipi: Counter,
    #[inspect(safe)]
    other_ipi: Counter,
    #[inspect(safe)]
    offload_push: Counter,
    #[inspect(safe)]
    offload_pull: Counter,
}

fn priority(v: u8) -> u8 {
    v >> 4
}

fn dcr_divider_shift(dcr: Dcr) -> u8 {
    let value = dcr.value_low() | (dcr.value_high() << 2);
    value.wrapping_add(1) & 0b111
}

fn bank_mask(vector: u8) -> (usize, u32) {
    (vector as usize / 32, 1 << (vector % 32))
}

/// Returns whether a DFR value selects cluster mode, or `None` if its model
/// field is reserved.
fn cluster_mode(value: u32) -> Option<bool> {
    match Dfr(value | 0x0fff_ffff) {
        Dfr::CLUSTERED_MODE => Some(true),
        Dfr::FLAT_MODE => Some(false),
        _ => None,
    }
}

#[derive(Debug)]
struct IsrStack(Vec<u8>);

impl IsrStack {
    fn new() -> Self {
        Self(Vec::with_capacity(16))
    }

    fn push(&mut self, v: u8) {
        assert!(v >= 16);
        assert!(self.0.len() < 16);
        assert!(priority(self.top().unwrap_or(0)) < priority(v));

        self.0.push(v);
    }

    fn to_bits(&self) -> [u32; 8] {
        let mut bits = [0; 8];
        for &v in &self.0 {
            bits[v as usize / 32] |= 1 << (v % 32);
        }
        bits
    }

    fn load_from_bits(&mut self, bits: [u32; 8]) {
        // Only restore at most one interrupt per priority level, skipping the
        // first (invalid) level.
        self.clear();
        let bits = bits.map(|v| [v as u16, (v >> 16) as u16]);
        for (pri, &v) in bits.iter().flatten().enumerate().skip(1) {
            if let Some(n) = v.highest_one() {
                self.push(pri as u8 * 16 + n as u8);
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn top(&self) -> Option<u8> {
        self.0.last().copied()
    }

    fn pop(&mut self) -> Option<u8> {
        self.0.pop()
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}

#[derive(Debug, Inspect)]
struct SharedState {
    vp_index: VpIndex,
    #[inspect(hex, iter_by_index)]
    tmr: [AtomicU32; 8],
    #[inspect(hex, iter_by_index)]
    new_irr: [AtomicU32; 8],
    #[inspect(hex, iter_by_index)]
    auto_eoi: [AtomicU32; 8],
    work: AtomicU32,
    software_enabled_on_reset: bool,
}

#[bitfield(u32)]
struct WorkFlags {
    init: bool,
    sipi: bool,
    sipi_vector: u8,
    extint: bool,
    nmi: bool,
    #[bits(20)]
    _rsvd: u32,
}

/// The interface to the local APIC for all processors.
#[derive(Inspect)]
pub struct LocalApicSet {
    #[inspect(flatten)]
    global: Arc<GlobalState>,
}

#[derive(Debug, Inspect)]
struct GlobalState {
    x2apic_capable: bool,
    hyperv_enlightenments: bool,
    #[inspect(flatten)]
    mutable: RwLock<MutableGlobalState>,
}

#[derive(Debug, Inspect)]
struct MutableGlobalState {
    x2apic_enabled: usize,
    logical_cluster_mode: usize,
    #[inspect(
        with = "|x| inspect::iter_by_key(x.iter().enumerate().filter(|x| x.1.shared.is_some()))"
    )]
    by_apic_id: Vec<ApicSlot>,
    #[inspect(iter_by_index)]
    by_index: Vec<u32>,
}

#[derive(Debug, Inspect)]
struct ApicSlot {
    logical_id: u8,
    hardware_enabled: bool,
    software_enabled: bool,
    cluster_mode: bool,
    x2apic_enabled: bool,
    #[inspect(skip)]
    lint: [Lvt; 2],
    #[inspect(skip)]
    shared: Option<Arc<SharedState>>,
}

/// Builder for [`LocalApicSet`].
pub struct LocalApicSetBuilder {
    /// Allow X2APIC mode.
    x2apic_capable: bool,
    /// Handle Hyper-V enlightenment MSRs.
    hyperv_enlightenments: bool,
}

impl LocalApicSetBuilder {
    fn new() -> Self {
        Self {
            x2apic_capable: false,
            hyperv_enlightenments: false,
        }
    }

    /// Sets whether X2APIC mode is allowed.
    pub fn x2apic_capable(&mut self, x2apic_capable: bool) -> &mut Self {
        self.x2apic_capable = x2apic_capable;
        self
    }

    /// Sets whether Hyper-V enlightenment MSRs are handled.
    pub fn hyperv_enlightenments(&mut self, hyperv_enlightenments: bool) -> &mut Self {
        self.hyperv_enlightenments = hyperv_enlightenments;
        self
    }

    /// Builds a new local APIC set.
    pub fn build(&self) -> LocalApicSet {
        LocalApicSet {
            global: Arc::new(GlobalState {
                x2apic_capable: self.x2apic_capable,
                hyperv_enlightenments: self.hyperv_enlightenments,
                mutable: RwLock::new(MutableGlobalState {
                    x2apic_enabled: 0,
                    logical_cluster_mode: 0,
                    by_apic_id: Vec::new(),
                    by_index: Vec::new(),
                }),
            }),
        }
    }
}

impl LocalApicSet {
    /// Creates a new builder for a local APIC set.
    pub fn builder() -> LocalApicSetBuilder {
        LocalApicSetBuilder::new()
    }

    /// Returns the frequency of the APIC timer clock.
    pub fn frequency(&self) -> u64 {
        TIMER_FREQUENCY
    }

    /// Adds an APIC for the specified VP to the set.
    pub fn add_apic(&self, vp: &X86VpInfo, software_enabled_on_reset: bool) -> LocalApic {
        let shared = Arc::new(SharedState {
            vp_index: vp.base.vp_index,
            tmr: Default::default(),
            new_irr: Default::default(),
            auto_eoi: Default::default(),
            work: 0.into(),
            software_enabled_on_reset,
        });

        {
            let mut mutable = self.global.mutable.write();
            if mutable.by_apic_id.len() <= vp.apic_id as usize {
                mutable
                    .by_apic_id
                    .resize_with(vp.apic_id as usize + 1, || ApicSlot {
                        logical_id: 0,
                        hardware_enabled: false,
                        software_enabled: false,
                        cluster_mode: false,
                        x2apic_enabled: false,
                        lint: [Lvt::new(); 2],
                        shared: None,
                    });
            }
            assert!(mutable.by_apic_id[vp.apic_id as usize].shared.is_none());
            mutable.by_apic_id[vp.apic_id as usize].shared = Some(shared.clone());
            if mutable.by_index.len() <= vp.base.vp_index.index() as usize {
                mutable
                    .by_index
                    .resize(vp.base.vp_index.index() as usize + 1, !0);
            }
            mutable.by_index[vp.base.vp_index.index() as usize] = vp.apic_id;
        }

        let mut apic = LocalApic {
            shared,
            global: self.global.clone(),
            apic_base: 0,
            base_address: None,
            id: vp.apic_id,
            version: APIC_VERSION,
            ldr: 0,
            cluster_mode: false,
            svr: 0,
            isr: IsrStack::new(),
            next_irr: None,
            irr: [0; 8],
            tmr: [0; 8],
            auto_eoi: [0; 8],
            esr: 0,
            icr: 0,
            lvt_timer: 0,
            lvt_thermal: 0,
            lvt_pmc: 0,
            lvt_lint: [0; 2],
            lvt_error: 0,
            timer_icr: 0,
            timer_ccr: 0,
            timer_dcr: 0,
            last_time: VmTime::from_100ns(0),
            next_timeout: None,
            active_auto_eoi: false,
            needs_offload_reeval: false,
            is_offloaded: false,
            scan_irr: false,
            stats: Stats::default(),
        };
        apic.reset();
        apic
    }

    /// Delivers an interrupt after its APIC destination has been resolved.
    /// Calls `wake` for each processor that should handle the interrupt.
    pub fn request_apic_interrupt(
        &self,
        interrupt: vmcore::apic::ApicInterrupt,
        wake: impl FnMut(VpIndex),
    ) {
        self.global.request_interrupt(
            Destination::from_external(
                interrupt.logical,
                interrupt.destination,
                self.global.x2apic_capable,
            ),
            interrupt.delivery_mode,
            interrupt.vector,
            interrupt.level_triggered,
            wake,
        );
    }

    /// Pulses the specified LINT.
    ///
    /// Typically LINT0 is programmed by the guest for EXTINT interrupts and
    /// LINT1 is programmed for NMIs.
    pub fn lint(&self, vp_index: VpIndex, lint_index: usize, wake: impl FnOnce(VpIndex)) {
        let mutable = self.global.mutable.read();
        if let Some(slot) = mutable
            .by_index
            .get(vp_index.index() as usize)
            .and_then(|&apic_id| mutable.by_apic_id.get(apic_id as usize))
        {
            let lvt = slot.lint[lint_index];
            if !lvt.masked() {
                if lvt.trigger_mode_level() {
                    // Don't know how to manage remote IRR.
                    return;
                }
                slot.request_interrupt(
                    DeliveryMode(lvt.delivery_mode()),
                    lvt.vector(),
                    lvt.trigger_mode_level(),
                    false,
                    wake,
                );
            }
        }
    }

    /// Asserts a synic interrupt to the specified virtual processor, optionally
    /// with auto EOI (meaning the corresponding ISR bit will not be set when
    /// the interrupt is delivered).
    pub fn synic_interrupt(
        &self,
        vp_index: VpIndex,
        vector: u8,
        auto_eoi: bool,
        wake: impl FnOnce(VpIndex),
    ) {
        let mutable = self.global.mutable.read();
        if let Some(slot) = mutable
            .by_index
            .get(vp_index.index() as usize)
            .and_then(|&apic_id| mutable.by_apic_id.get(apic_id as usize))
        {
            slot.request_interrupt(DeliveryMode::FIXED, vector, false, auto_eoi, wake);
        }
    }
}

impl GlobalState {
    fn request_interrupt(
        &self,
        destination: Destination,
        delivery_mode: DeliveryMode,
        vector: u8,
        level: bool,
        mut wake: impl FnMut(VpIndex),
    ) {
        let mutable = self.mutable.read();
        match destination {
            Destination::Physical(id) => {
                if let Some(slot) = mutable.by_apic_id.get(id as usize) {
                    slot.request_interrupt(delivery_mode, vector, level, false, &mut wake);
                }
            }
            Destination::Logical(id) => {
                if mutable.x2apic_enabled > 0 {
                    // X2APIC cluster mode.
                    if id == !0 {
                        mutable.request_broadcast_interrupt(
                            delivery_mode,
                            vector,
                            level,
                            &mut wake,
                        );
                    } else {
                        let lowest_priority = delivery_mode == DeliveryMode::LOWEST_PRIORITY;
                        let id = X2ApicLogicalId::from(id);
                        let base = (id.cluster_id() as u32) << 4;
                        for i in 0..16 {
                            if id.logical_id() & (1 << i) == 0 {
                                continue;
                            }
                            let phys_id = base | i;
                            if let Some(slot) = mutable.by_apic_id.get(phys_id as usize) {
                                // For now, just pick the first enabled APIC in the set for lowest priority.
                                if !lowest_priority || slot.software_enabled {
                                    slot.request_interrupt(
                                        delivery_mode,
                                        vector,
                                        level,
                                        false,
                                        &mut wake,
                                    );
                                    if lowest_priority {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                } else if mutable.logical_cluster_mode > 0 {
                    if id as u8 == !0 {
                        mutable.request_broadcast_interrupt(
                            delivery_mode,
                            vector,
                            level,
                            &mut wake,
                        );
                    } else {
                        // XAPIC cluster mode. Easy and fast to iterate through the APICs.
                        let id = XApicClusterLogicalId::from(id as u8);
                        mutable.request_set_interrupt(
                            delivery_mode,
                            vector,
                            level,
                            &mut wake,
                            |_, slot| {
                                let ldr = XApicClusterLogicalId::from(slot.logical_id);
                                ldr.cluster_id() == id.cluster_id()
                                    && ldr.logical_id() & id.logical_id() != 0
                            },
                        );
                    }
                } else {
                    // APIC flat mode. Just iterate through all the VPs.
                    mutable.request_set_interrupt(
                        delivery_mode,
                        vector,
                        level,
                        &mut wake,
                        |_, slot| slot.logical_id & id as u8 != 0,
                    );
                }
            }
            Destination::Broadcast => {
                mutable.request_broadcast_interrupt(delivery_mode, vector, level, &mut wake);
            }
            Destination::AllExcept(except) => {
                mutable.request_set_interrupt(
                    delivery_mode,
                    vector,
                    level,
                    &mut wake,
                    |apic_id, _| apic_id != except,
                );
            }
        }
    }
}

enum Destination {
    Physical(u32),
    Logical(u32),
    Broadcast,
    AllExcept(u32),
}

impl Destination {
    fn from_icr(icr: Icr, x2apic: bool) -> Self {
        if x2apic {
            if icr.destination_mode_logical() {
                Self::Logical(icr.x2apic_mda())
            } else if icr.x2apic_mda() == !0u32 {
                Self::Broadcast
            } else {
                Self::Physical(icr.x2apic_mda())
            }
        } else {
            if icr.destination_mode_logical() {
                Self::Logical(icr.xapic_mda().into())
            } else if icr.xapic_mda() == !0u8 {
                Self::Broadcast
            } else {
                Self::Physical(icr.xapic_mda().into())
            }
        }
    }

    fn from_external(
        logical_destination_mode: bool,
        destination: u32,
        x2apic_capable: bool,
    ) -> Self {
        if logical_destination_mode {
            Self::Logical(destination)
        } else if (x2apic_capable && destination == !0u32)
            || (!x2apic_capable && destination == 0xff)
        {
            Self::Broadcast
        } else {
            Self::Physical(destination)
        }
    }
}

/// Access to a local APIC.
pub struct LocalApicAccess<'a, T> {
    apic: &'a mut LocalApic,
    client: &'a mut T,
}

/// The client to pass to [`LocalApic::access`], to handle requests needed when
/// accessing the APIC.
pub trait ApicClient {
    /// Get the CR8 register.
    fn cr8(&mut self) -> u32;

    /// Set the CR8 register.
    fn set_cr8(&mut self, value: u32);

    /// Set the APIC base MSR.
    ///
    /// This is just to accelerate reads of the MSR. If apic base MSR reads
    /// always come to `msr_read`, then this can be a no-op.
    fn set_apic_base(&mut self, value: u64);

    /// Ensure the processor at `vp_index` calls `scan` soon.
    fn wake(&mut self, vp_index: VpIndex);

    /// Notify the IO-APIC of an EOI.
    fn eoi(&mut self, vector: u8);

    /// Returns the current time.
    fn now(&mut self) -> VmTime;

    /// Retrieve the offloaded IRR and ISR state, clearing them in the
    /// offloaded APIC.
    fn pull_offload(&mut self) -> ([u32; 8], [u32; 8]);
}

fn is_valid_apic_access(address: u64) -> bool {
    // Any aligned access is valid.
    if address & 0xf == 0 {
        return true;
    }
    // Allow high byte accesses for some registers. This isn't spec compliant
    // but some guests rely on this.
    if address & 0xf == 3 {
        return matches!(
            ApicRegister((address >> 4) as u8),
            ApicRegister::ID | ApicRegister::LDR | ApicRegister::DFR
        );
    }
    false
}

impl<T: ApicClient> LocalApicAccess<'_, T> {
    /// Performs an EOI that was signaled lazily, out of band from the normal
    /// APIC interfaces.
    pub fn lazy_eoi(&mut self) {
        debug_assert!(self.apic.is_lazy_eoi_pending());
        self.eoi(true);
    }

    fn eoi(&mut self, lazy: bool) {
        self.ensure_state_local();
        if let Some(vector) = self.apic.isr.pop() {
            tracing::trace!(vector, "eoi");
            if lazy {
                self.apic.stats.lazy_eoi.increment();
            } else {
                self.apic.stats.eoi.increment();
            }
            let (bank, mask) = bank_mask(vector);
            // If this was a level-triggered interrupt, notify IO-APIC of the EOI.
            if self.apic.tmr[bank] & mask != 0 {
                self.client.eoi(vector);
                self.apic.stats.eoi_level.increment();
            }
        } else {
            tracelimit::warn_ratelimited!(lazy, "eoi when no interrupts pending");
            self.apic.stats.spurious_eoi.increment();
        }
    }

    /// Reads from the legacy APIC MMIO page.
    pub fn mmio_read(&mut self, address: u64, data: &mut [u8]) {
        if !self.apic.xapic_enabled() || !is_valid_apic_access(address) {
            tracelimit::warn_ratelimited!(
                address,
                len = data.len(),
                enabled = self.apic.hardware_enabled(),
                x2apic = self.apic.x2apic_enabled(),
                "invalid apic read"
            );
            data.fill(!0);
            return;
        }

        let value = self
            .read_register(ApicRegister((address >> 4) as u8))
            .unwrap_or(0);

        let offset = address as usize & 3;
        data.fill(0);
        let len = data.len().min(4 - offset);
        let data = &mut data[..len];
        data.copy_from_slice(&value.to_ne_bytes()[offset..offset + data.len()]);
    }

    /// Writes to the legacy APIC MMIO page.
    pub fn mmio_write(&mut self, address: u64, data: &[u8]) {
        if !self.apic.xapic_enabled() || !is_valid_apic_access(address) {
            tracelimit::warn_ratelimited!(
                address,
                len = data.len(),
                enabled = self.apic.hardware_enabled(),
                x2apic = self.apic.x2apic_enabled(),
                "invalid apic write"
            );
            return;
        }

        let mut value = [0; 4];
        let offset = address as usize & 3;
        let data = &data[..data.len().min(4 - offset)];
        value[offset..offset + data.len()].copy_from_slice(data);

        self.write_register(
            ApicRegister((address >> 4) as u8),
            u32::from_ne_bytes(value),
        );
    }

    /// Reads from the APIC base MSR, X2APIC MSR, or Hyper-V enlightenment MSR.
    pub fn msr_read(&mut self, msr: u32) -> Result<u64, MsrError> {
        let v = match msr {
            X86X_MSR_APIC_BASE => self.apic.apic_base,
            X2APIC_MSR_BASE..=X2APIC_MSR_END if self.apic.x2apic_enabled() => {
                let register = ApicRegister((msr - X2APIC_MSR_BASE) as u8);
                if register == ApicRegister::ICR0 {
                    // ICR is a 64-bit register in X2APIC.
                    self.apic.icr
                } else {
                    self.read_register(register)
                        .ok_or(MsrError::InvalidAccess)?
                        .into()
                }
            }
            hvdef::HV_X64_MSR_APIC_FREQUENCY if self.apic.global.hyperv_enlightenments => {
                TIMER_FREQUENCY
            }
            hvdef::HV_X64_MSR_EOI if self.apic.global.hyperv_enlightenments => {
                return Err(MsrError::InvalidAccess);
            }
            hvdef::HV_X64_MSR_ICR if self.apic.global.hyperv_enlightenments => {
                if !self.apic.hardware_enabled() {
                    return Err(MsrError::InvalidAccess);
                }
                self.apic.icr
            }
            hvdef::HV_X64_MSR_TPR if self.apic.global.hyperv_enlightenments => {
                (self.client.cr8() << 4) as u64
            }
            _ => return Err(MsrError::Unknown),
        };
        Ok(v)
    }

    /// Writes to the APIC base MSR or an X2APIC MSR.
    pub fn msr_write(&mut self, msr: u32, value: u64) -> Result<(), MsrError> {
        match msr {
            X86X_MSR_APIC_BASE => {
                // The APIC may be disabled by this, so we need IRR/ISR local to
                // be reset.
                self.ensure_state_local();
                self.apic.set_apic_base_inner(value).map_err(|err| {
                    tracelimit::warn_ratelimited!(
                        error = &err as &dyn std::error::Error,
                        "invalid apic base write"
                    );
                    MsrError::InvalidAccess
                })?;
                self.client.set_apic_base(self.apic.apic_base);
            }
            X2APIC_MSR_BASE..=X2APIC_MSR_END if self.apic.x2apic_enabled() => {
                let register = ApicRegister((msr - X2APIC_MSR_BASE) as u8);
                // Hardware raises #GP(0) if any reserved TPR bit (63:8) is set.
                if register == ApicRegister::TPR && value > 0xff {
                    return Err(MsrError::InvalidAccess);
                }
                if register == ApicRegister::ICR0 {
                    // ICR is a 64-bit register in X2APIC.
                    self.apic.icr = value & u64::from(ICR_X2APIC_MASK);
                    self.handle_ipi(Icr::from(self.apic.icr));
                } else if !self.write_register(register, value as u32) {
                    return Err(MsrError::InvalidAccess);
                }
            }
            hvdef::HV_X64_MSR_APIC_FREQUENCY if self.apic.global.hyperv_enlightenments => {
                return Err(MsrError::InvalidAccess);
            }
            hvdef::HV_X64_MSR_EOI if self.apic.global.hyperv_enlightenments => {
                if !self.apic.hardware_enabled() {
                    return Err(MsrError::InvalidAccess);
                }
                self.eoi(false);
            }
            hvdef::HV_X64_MSR_ICR if self.apic.global.hyperv_enlightenments => {
                let mask = if self.apic.x2apic_enabled() {
                    ICR_X2APIC_MASK
                } else if self.apic.xapic_enabled() {
                    ICR_XAPIC_MASK
                } else {
                    return Err(MsrError::InvalidAccess);
                };
                self.apic.icr = value & u64::from(mask);
                self.handle_ipi(Icr::from(self.apic.icr));
            }
            hvdef::HV_X64_MSR_TPR if self.apic.global.hyperv_enlightenments => {
                if value > 0xff {
                    return Err(MsrError::InvalidAccess);
                }
                self.client.set_cr8((value as u32) >> 4);
            }
            _ => return Err(MsrError::Unknown),
        }
        Ok(())
    }

    fn read_register(&mut self, register: ApicRegister) -> Option<u32> {
        let value = match register {
            ApicRegister::ID => self.apic.id_register(),
            ApicRegister::VERSION => self.apic.version,
            ApicRegister::TPR => self.client.cr8() << 4,
            ApicRegister::PPR => self.get_ppr(),
            ApicRegister::LDR => self.apic.ldr_register(),
            ApicRegister::DFR if !self.apic.x2apic_enabled() => {
                if self.apic.cluster_mode {
                    Dfr::CLUSTERED_MODE.0
                } else {
                    Dfr::FLAT_MODE.0
                }
            }
            ApicRegister::SVR => self.apic.svr,
            reg if (ApicRegister::ISR0..=ApicRegister::ISR7).contains(&reg) => {
                self.ensure_state_local();
                let index = reg.0 - ApicRegister::ISR0.0;
                self.apic.isr.to_bits()[index as usize]
            }
            reg if (ApicRegister::TMR0..=ApicRegister::TMR7).contains(&reg) => {
                self.apic.pull_irr();
                let index = reg.0 - ApicRegister::TMR0.0;
                self.apic.tmr[index as usize]
            }
            reg if (ApicRegister::IRR0..=ApicRegister::IRR7).contains(&reg) => {
                self.ensure_state_local();
                self.apic.pull_irr();
                let index = reg.0 - ApicRegister::IRR0.0;
                self.apic.irr[index as usize]
            }
            ApicRegister::ESR => self.apic.esr,
            ApicRegister::ICR0 if !self.apic.x2apic_enabled() => self.apic.icr as u32,
            ApicRegister::ICR1 if !self.apic.x2apic_enabled() => (self.apic.icr >> 32) as u32,
            ApicRegister::LVT_TIMER => self.apic.lvt_timer,
            ApicRegister::LVT_THERMAL => self.apic.lvt_thermal,
            ApicRegister::LVT_PMC => self.apic.lvt_pmc,
            ApicRegister::LVT_LINT0 => self.apic.lvt_lint[0],
            ApicRegister::LVT_LINT1 => self.apic.lvt_lint[1],
            ApicRegister::LVT_ERROR => self.apic.lvt_error,
            ApicRegister::TIMER_ICR => self.apic.timer_icr,
            ApicRegister::TIMER_CCR => {
                self.apic.eval_time(self.client.now());
                self.apic.timer_ccr
            }
            ApicRegister::TIMER_DCR => self.apic.timer_dcr,
            register => {
                tracelimit::warn_ratelimited!(?register, "unimplemented apic register read");
                return None;
            }
        };
        Some(value)
    }

    fn write_register(&mut self, register: ApicRegister, value: u32) -> bool {
        match register {
            ApicRegister::TPR => {
                self.client.set_cr8((value >> 4) & 0xf);
            }
            ApicRegister::EOI => {
                if self.apic.x2apic_enabled() && value != 0 {
                    return false;
                }
                self.eoi(false);
            }
            ApicRegister::LDR if !self.apic.x2apic_enabled() => {
                self.apic.ldr = value & 0xff000000;
                self.apic.update_slot();
            }
            ApicRegister::DFR if !self.apic.x2apic_enabled() => {
                if let Some(cluster) = cluster_mode(value) {
                    self.apic.cluster_mode = cluster;
                    self.apic.update_slot();
                } else {
                    tracelimit::warn_ratelimited!(value, "ignoring dfr write with reserved model");
                }
            }
            ApicRegister::SVR => {
                // The APIC may be disabled by this, so we need to reevaluate
                // offloading.
                self.ensure_state_local();
                // Accumulate any requested interrupts before changing the
                // enable state. `pull_irr` holds them in the IRR regardless of
                // the enable state, so they survive a software enable/disable.
                self.apic.pull_irr();
                self.apic.svr = value & u32::from(Svr::new().with_vector(0xff).with_enable(true));
                if !self.apic.software_enabled() {
                    // Mask all the LVTs.
                    for lvt in [
                        &mut self.apic.lvt_timer,
                        &mut self.apic.lvt_thermal,
                        &mut self.apic.lvt_pmc,
                        &mut self.apic.lvt_error,
                    ]
                    .into_iter()
                    .chain(&mut self.apic.lvt_lint)
                    {
                        *lvt = Lvt::from(*lvt).with_masked(true).into();
                    }
                }
                self.apic.update_slot();
            }
            ApicRegister::ESR => {
                if self.apic.x2apic_enabled() && value != 0 {
                    return false;
                }
                // This would copy and zero the hidden error register, but we
                // never set that to a non-zero value and don't include it in
                // the saved-state format.
                self.apic.esr = 0;
            }
            ApicRegister::ICR0 if !self.apic.x2apic_enabled() => {
                self.apic.icr = (value as u64 | (self.apic.icr & 0xffffffff_00000000))
                    & u64::from(ICR_XAPIC_MASK);

                self.handle_ipi(self.apic.icr.into());
            }
            ApicRegister::ICR1 if !self.apic.x2apic_enabled() => {
                self.apic.icr = (((value as u64) << 32) | self.apic.icr & 0xffffffff)
                    & u64::from(ICR_XAPIC_MASK);
            }
            ApicRegister::LVT_TIMER => {
                self.apic.lvt_timer = self.apic.effective_lvt(
                    value
                        & u32::from(
                            Lvt::new()
                                .with_vector(0xff)
                                .with_masked(true)
                                .with_timer_mode(1), // no TSC deadline support
                        ),
                );
            }
            ApicRegister::LVT_THERMAL => {
                self.apic.lvt_thermal = self.apic.effective_lvt(
                    value
                        & u32::from(
                            Lvt::new()
                                .with_vector(0xff)
                                .with_delivery_mode(0b111)
                                .with_masked(true),
                        ),
                );
            }
            ApicRegister::LVT_PMC => {
                self.apic.lvt_pmc = self.apic.effective_lvt(
                    value
                        & u32::from(
                            Lvt::new()
                                .with_vector(0xff)
                                .with_delivery_mode(0b111)
                                .with_masked(true),
                        ),
                );
            }
            reg @ (ApicRegister::LVT_LINT0 | ApicRegister::LVT_LINT1) => {
                let index = if reg == ApicRegister::LVT_LINT0 { 0 } else { 1 };
                self.apic.lvt_lint[index] = self.apic.effective_lvt(
                    value
                        & u32::from(
                            Lvt::new()
                                .with_vector(0xff)
                                .with_input_pin_polarity(true)
                                .with_trigger_mode_level(true)
                                .with_delivery_mode(0b111)
                                .with_masked(true),
                        ),
                );
                self.apic.update_slot();
            }
            ApicRegister::LVT_ERROR => {
                self.apic.lvt_error = self.apic.effective_lvt(
                    value & u32::from(Lvt::new().with_vector(0xff).with_masked(true)),
                );
            }
            ApicRegister::TIMER_ICR => {
                let now = self.client.now();
                self.apic.timer_icr = value;
                self.apic.timer_ccr = value;
                self.apic.last_time = now;
                self.apic.update_timeout(now);
            }
            ApicRegister::TIMER_DCR => {
                let now = self.client.now();
                self.apic.eval_time(now);
                self.apic.timer_dcr =
                    value & u32::from(Dcr::new().with_value_low(0b11).with_value_high(0b1));
                self.apic.update_timeout(now);
            }
            ApicRegister::SELF_IPI if self.apic.x2apic_enabled() => {
                self.apic.stats.self_ipi.increment();
                self.apic.scan_irr |= self.apic.shared.request_interrupt(
                    self.apic.software_enabled(),
                    DeliveryMode::FIXED,
                    value as u8,
                    false,
                    false,
                );
            }
            register => {
                tracelimit::warn_ratelimited!(?register, "unimplemented apic register write");
                return false;
            }
        }
        true
    }

    /// Computes and returns the current effective PPR value.
    pub fn get_ppr(&mut self) -> u32 {
        self.ensure_state_local();
        let task_pri = self.client.cr8();
        let isr_pri = priority(self.apic.isr.top().unwrap_or(0));
        task_pri.max(isr_pri.into()) << 4
    }

    fn ensure_state_local(&mut self) {
        if self.apic.is_offloaded {
            let (irr, isr) = self.client.pull_offload();
            self.apic.accumulate_from_offload(&irr, &isr);
            self.apic.stats.offload_pull.increment();

            // Make sure that we commit any bits we read from the offloaded apic
            // before we dispatch back to the vp, since pull offload clears
            // corresponding bits in the offloaded apic state. Otherwise, we
            // could commit state bits which would result in the guest being in
            // a broken state.
            self.apic.needs_offload_reeval = true;
        }
    }

    fn handle_ipi(&mut self, icr: Icr) {
        let delivery_mode = DeliveryMode(icr.delivery_mode());
        match delivery_mode {
            DeliveryMode::FIXED => {}
            DeliveryMode::LOWEST_PRIORITY => {
                if self.apic.x2apic_enabled() {
                    // Don't allow lowest priority IPIs via x2apic.
                    return;
                }
            }
            DeliveryMode::NMI => {}
            DeliveryMode::INIT => {
                // Ignore INIT level deasserts here.
                if !icr.level_assert() {
                    return;
                }
            }
            DeliveryMode::SIPI => {}
            DeliveryMode::EXTINT => {
                // Not allowed as an IPI.
                return;
            }
            _ => return,
        }

        match DestinationShorthand(icr.destination_shorthand()) {
            DestinationShorthand::NONE => {
                let destination = Destination::from_icr(icr, self.apic.x2apic_enabled());
                match destination {
                    Destination::Physical(_) | Destination::Logical(_) => {
                        self.apic.stats.other_ipi.increment()
                    }
                    Destination::Broadcast | Destination::AllExcept(_) => {
                        self.apic.stats.broadcast_ipi.increment()
                    }
                }
                self.apic.global.request_interrupt(
                    destination,
                    delivery_mode,
                    icr.vector(),
                    false,
                    |vp| self.client.wake(vp),
                );
            }
            DestinationShorthand::SELF => {
                self.apic.stats.self_ipi.increment();
                self.apic.scan_irr |= self.apic.shared.request_interrupt(
                    self.apic.software_enabled(),
                    delivery_mode,
                    icr.vector(),
                    icr.trigger_mode_level(),
                    false,
                );
            }
            DestinationShorthand::ALL_INCLUDING_SELF => {
                self.apic.stats.broadcast_ipi.increment();
                self.apic.global.request_interrupt(
                    Destination::Broadcast,
                    delivery_mode,
                    icr.vector(),
                    false,
                    |vp| self.client.wake(vp),
                );
            }
            DestinationShorthand::ALL_EXCLUDING_SELF => {
                self.apic.stats.broadcast_ipi.increment();
                self.apic.global.request_interrupt(
                    Destination::AllExcept(self.apic.id),
                    delivery_mode,
                    icr.vector(),
                    false,
                    |vp| self.client.wake(vp),
                );
            }
            _ => unreachable!(),
        }
    }
}

impl SharedState {
    /// Returns true if the VP should be woken up to scan the APIC.
    #[must_use]
    fn request_interrupt(
        &self,
        software_enabled: bool,
        delivery_mode: DeliveryMode,
        vector: u8,
        level_triggered: bool,
        auto_eoi: bool,
    ) -> bool {
        match delivery_mode {
            DeliveryMode::FIXED | DeliveryMode::LOWEST_PRIORITY => {
                if !software_enabled || !(16..=255).contains(&vector) {
                    return false;
                }
                let (bank, mask) = bank_mask(vector);
                if (self.tmr[bank].load(Ordering::Relaxed) & mask != 0) != level_triggered {
                    if level_triggered {
                        self.tmr[bank].fetch_or(mask, Ordering::Relaxed);
                    } else {
                        self.tmr[bank].fetch_and(!mask, Ordering::Relaxed);
                    }
                }
                if (self.auto_eoi[bank].load(Ordering::Relaxed) & mask != 0) != auto_eoi {
                    if auto_eoi {
                        self.auto_eoi[bank].fetch_or(mask, Ordering::Relaxed);
                    } else {
                        self.auto_eoi[bank].fetch_and(!mask, Ordering::Relaxed);
                    }
                }
                if self.new_irr[bank].fetch_or(mask, Ordering::Release) & mask == 0 {
                    return true;
                }
                false
            }
            DeliveryMode::NMI => {
                let old = self.work.update(Ordering::Release, Ordering::Relaxed, |w| {
                    WorkFlags::from(w).with_nmi(true).into()
                });
                old == 0
            }
            DeliveryMode::INIT => {
                let old = self.work.update(Ordering::Release, Ordering::Relaxed, |w| {
                    WorkFlags::from(w).with_init(true).into()
                });
                old == 0
            }
            DeliveryMode::SIPI => {
                let old = self.work.update(Ordering::Release, Ordering::Relaxed, |w| {
                    WorkFlags::from(w)
                        .with_sipi(true)
                        .with_sipi_vector(vector)
                        .into()
                });
                old == 0
            }
            DeliveryMode::EXTINT => {
                let old = self.work.update(Ordering::Release, Ordering::Relaxed, |w| {
                    WorkFlags::from(w).with_extint(true).into()
                });
                old == 0
            }
            _ => false,
        }
    }
}

impl MutableGlobalState {
    fn request_broadcast_interrupt(
        &self,
        delivery_mode: DeliveryMode,
        vector: u8,
        level_triggered: bool,
        wake: impl FnMut(VpIndex),
    ) {
        self.request_set_interrupt(delivery_mode, vector, level_triggered, wake, |_, _| true);
    }

    fn request_set_interrupt(
        &self,
        delivery_mode: DeliveryMode,
        vector: u8,
        level_triggered: bool,
        mut wake: impl FnMut(VpIndex),
        mut filter: impl FnMut(u32, &ApicSlot) -> bool,
    ) {
        let lowest_priority = delivery_mode == DeliveryMode::LOWEST_PRIORITY;
        for (apic_id, slot) in self.by_apic_id.iter().enumerate() {
            if !filter(apic_id as u32, slot) {
                continue;
            }
            // For now, just pick the first enabled APIC in the set for lowest priority.
            if !lowest_priority || slot.software_enabled {
                slot.request_interrupt(delivery_mode, vector, level_triggered, false, &mut wake);
                if lowest_priority {
                    break;
                }
            }
        }
    }
}

impl ApicSlot {
    fn request_interrupt(
        &self,
        delivery_mode: DeliveryMode,
        vector: u8,
        level_triggered: bool,
        auto_eoi: bool,
        wake: impl FnOnce(VpIndex),
    ) {
        if let Some(shared) = &self.shared {
            if self.hardware_enabled
                && shared.request_interrupt(
                    self.software_enabled,
                    delivery_mode,
                    vector,
                    level_triggered,
                    auto_eoi,
                )
            {
                wake(shared.vp_index);
            }
        }
    }
}

/// Work to do as a result of [`LocalApic::scan`] or [`LocalApic::flush`].
#[derive(Debug, Default)]
pub struct ApicWork {
    /// An INIT interrupt was requested.
    ///
    /// Reset register state (including APIC state) as documented in the Intel
    /// manual.
    pub init: bool,
    /// A SIPI interrupt was requested with the given vector.
    ///
    /// Update the cs and rip to the appropriate values and clear the
    /// wait-for-SIPI state.
    pub sipi: Option<u8>,
    /// An extint interrupt was requested.
    ///
    /// When the processor is ready for extint injection, query the PIC for the
    /// vector and inject the interrupt.
    pub extint: bool,
    /// An NMI was requested.
    pub nmi: bool,
    /// A fixed interrupt was requested.
    ///
    /// Call [`LocalApic::acknowledge_interrupt`] after it has been injected.
    pub interrupt: Option<u8>,
}

/// An error writing the APIC base MSR.
#[derive(Debug, Error)]
pub enum InvalidApicBase {
    /// Reserved bits set.
    #[error("reserved bits set")]
    ReservedBits,
    /// Invalid x2apic state.
    #[error("invalid x2apic state")]
    InvalidX2Apic,
    /// Can't disable x2apic without reset.
    #[error("can't disable x2apic without reset")]
    CantDisableX2Apic,
}

/// APIC offload is not supported with the current request state, likely due to
/// auto EOI. The caller must disable offloads and scan the APIC again.
pub struct OffloadNotSupported;

impl LocalApic {
    /// Returns an object to access APIC registers.
    pub fn access<'a, T: ApicClient>(&'a mut self, client: &'a mut T) -> LocalApicAccess<'a, T> {
        LocalApicAccess { apic: self, client }
    }

    /// Fast path for updating IRR on the local processor.
    pub fn request_fixed_interrupts(&mut self, mut irr: [u32; 8]) {
        if self.hardware_enabled() && self.software_enabled() {
            // Don't allow setting invalid bits.
            irr[0] &= !0xffff;
            for (bank, &irr) in irr.iter().enumerate() {
                self.irr[bank] |= irr;
                self.tmr[bank] &= !irr;
                self.auto_eoi[bank] &= !irr;
            }
            self.needs_offload_reeval = true;
            self.recompute_next_irr();
        }
    }

    /// Gets the APIC base MSR.
    pub fn apic_base(&self) -> u64 {
        self.apic_base
    }

    /// Gets the APIC base address, if the APIC is enabled and in xapic mode.
    pub fn base_address(&self) -> Option<u64> {
        self.base_address
    }

    /// Sets the APIC base MSR.
    ///
    /// Returns false if the value is invalid.
    pub fn set_apic_base(&mut self, apic_base: u64) -> Result<(), InvalidApicBase> {
        assert!(
            !self.is_offloaded,
            "failed to onload before setting the APIC base"
        );
        self.set_apic_base_inner(apic_base)
    }

    /// The caller must ensure that the offloaded APIC state is local.
    fn set_apic_base_inner(&mut self, apic_base: u64) -> Result<(), InvalidApicBase> {
        let current = ApicBase::from(self.apic_base);

        let requested = ApicBase::from(apic_base);
        let allowed = ApicBase::new()
            .with_enable(true)
            .with_x2apic(true)
            .with_base_page(0xffffff)
            .with_bsp(true);
        if u64::from(requested) & !u64::from(allowed) != 0 {
            return Err(InvalidApicBase::ReservedBits);
        }

        // Ignore writes to the BSP bit.
        let new = requested.with_bsp(current.bsp());

        tracing::debug!(
            ?current,
            ?new,
            apic_base,
            vp = self.shared.vp_index.index(),
            "update apic base"
        );

        if new.x2apic() && (!new.enable() || !self.global.x2apic_capable) {
            // Invalid x2apic state.
            return Err(InvalidApicBase::InvalidX2Apic);
        }

        if current.x2apic() && new.enable() && !new.x2apic() {
            // Can't disable x2apic once it is enabled without going through a
            // reset or disable.
            return Err(InvalidApicBase::CantDisableX2Apic);
        }

        if current.enable() && !new.enable() {
            self.reset_registers();
        }

        self.apic_base = new.into();
        self.update_slot();
        Ok(())
    }

    fn hardware_enabled(&self) -> bool {
        ApicBase::from(self.apic_base).enable()
    }

    fn xapic_enabled(&self) -> bool {
        self.hardware_enabled() && !self.x2apic_enabled()
    }

    /// X2APIC is enabled on this local APIC
    pub fn x2apic_enabled(&self) -> bool {
        ApicBase::from(self.apic_base).x2apic()
    }

    fn software_enabled(&self) -> bool {
        Svr::from(self.svr).enable()
    }

    /// Sets the masked bit in an LVT if the APIC is software disabled.
    fn effective_lvt(&self, lvt: u32) -> u32 {
        let mut lvt = Lvt::from(lvt);
        if !self.software_enabled() {
            lvt.set_masked(true);
        }
        lvt.into()
    }

    /// Scans for pending interrupts.
    pub fn scan(&mut self, vmtime: &mut VmTimeAccess, scan_irr: bool) -> ApicWork {
        if !self.hardware_enabled() {
            return Default::default();
        }

        if let Some(next) = self.next_timeout {
            let now = vmtime.now();
            if now.is_after(next) {
                self.eval_time(now);
                self.update_timeout(now);
            }
            if let Some(next) = self.next_timeout {
                vmtime.set_timeout_if_before(next);
            }
        }

        let mut r = self.flush();
        if scan_irr || self.scan_irr {
            self.pull_irr();
        }
        if !self.is_offloaded {
            r.interrupt = self.next_irr();
        }

        r
    }

    /// Returns the next pending interrupt vector, if any.
    pub fn next_irr(&self) -> Option<u8> {
        if !self.software_enabled() {
            return None;
        }
        let vector = self.next_irr?;
        let pri = priority(vector);
        if self.isr.top().map_or(0, priority) < pri {
            Some(vector)
        } else {
            None
        }
    }

    /// Handles APIC offload, calling `update` with new bits in IRR, ISR, and
    /// the current value of TMR.
    ///
    /// `update` should accumulate IRR and ISR into the offload APIC page and
    /// update the EOI exit bitmap if TMR has changed since the last call.
    ///
    /// `update` will not be called if there are no changes (i.e. if IRR and ISR
    /// are both zero).
    pub fn push_to_offload(
        &mut self,
        update: impl FnOnce(&[u32; 8], &[u32; 8], &[u32; 8]),
    ) -> Result<(), OffloadNotSupported> {
        if self.needs_offload_reeval && self.is_offloaded && self.software_enabled() {
            if self.active_auto_eoi {
                return Err(OffloadNotSupported);
            }
            update(&self.irr, &self.isr.to_bits(), &self.tmr);
            self.irr = [0; 8];
            self.isr.clear();
            self.stats.offload_push.increment();
            self.needs_offload_reeval = false;
        }
        Ok(())
    }

    /// Returns whether APIC offload is enabled.
    pub fn is_offloaded(&self) -> bool {
        self.is_offloaded
    }

    /// Returns true if it is safe to set an IRR bit directly in offloaded APIC
    /// state.
    pub fn can_offload_irr(&self) -> bool {
        self.is_offloaded && self.software_enabled()
    }

    /// Enables APIC offload.
    pub fn enable_offload(&mut self) {
        self.is_offloaded = true;
        self.needs_offload_reeval = true;
    }

    /// Disables APIC offload, accumulating IRR and ISR from the offload APIC
    /// page.
    pub fn disable_offload(&mut self, irr: &[u32; 8], isr: &[u32; 8]) {
        self.accumulate_from_offload(irr, isr);
        self.is_offloaded = false;
    }

    fn accumulate_from_offload(&mut self, irr: &[u32; 8], isr: &[u32; 8]) {
        let mut local_isr = self.isr.to_bits();

        // TODO: We probably should instead not touch ISR at all unless we are
        // about to disable offload. Refactor this later.
        assert!(self.is_offloaded);

        for (((local_irr, &remote_irr), local_isr), &remote_isr) in
            self.irr.iter_mut().zip(irr).zip(&mut local_isr).zip(isr)
        {
            *local_irr |= remote_irr;
            *local_isr |= remote_isr;
        }
        self.isr.load_from_bits(local_isr);
        self.recompute_next_irr();
        self.needs_offload_reeval = true;
    }

    /// Flushes work as in [`Self::scan`], but does not poll timers or IRR.
    ///
    /// This must be called before [`Self::save`] to flush hidden state to
    /// registers.
    pub fn flush(&mut self) -> ApicWork {
        if self.shared.work.load(Ordering::Relaxed) == 0 {
            return Default::default();
        }

        let mut r = ApicWork::default();
        let work = WorkFlags::from(self.shared.work.swap(0, Ordering::SeqCst));
        if work.init() {
            self.stats.init.increment();
            r.init = true;
        }
        if work.sipi() {
            self.stats.sipi.increment();
            r.sipi = Some(work.sipi_vector());
        }
        if work.nmi() {
            self.stats.nmi.increment();
            r.nmi = true;
        }
        if work.extint() {
            self.stats.extint.increment();
            r.extint = true;
        }

        r
    }

    /// Acknowledges the interrupt returned by `scan`.
    pub fn acknowledge_interrupt(&mut self, vector: u8) {
        assert!(!self.is_offloaded);
        assert_eq!(Some(vector), self.next_irr);
        let (bank, mask) = bank_mask(vector);
        self.irr[bank] &= !mask;
        self.recompute_next_irr();
        if self.auto_eoi[bank] & mask == 0 {
            self.isr.push(vector);
        }
        self.stats.interrupt.increment();
    }

    /// Returns whether an EOI is pending that can be completed lazily, without
    /// intercepting the VP.
    pub fn is_lazy_eoi_pending(&self) -> bool {
        if self.is_offloaded {
            return false;
        }
        let eoi_vector = if let Some(next_irr) = self.next_irr {
            // There is at least one pending interrupt. Allow lazy EOI only if
            // there are no in-service interrupts:
            //
            // 1. If there are any in-service interrupts with a higher priority,
            //    then we need an EOI intercept to know when to inject the
            //    pending interrupt.
            //
            // 2. If there are any in-service interrupts with a lower priority,
            //    then the pending interrupt is pending injection, so it would
            //    be ambiguous whether the lazy EOI was for the in-service
            //    interrupt or the pending interrupt.
            if !self.isr.is_empty() {
                return false;
            }

            // Only allow lazy EOI if next_irr is the only irr
            let (bank, mask) = bank_mask(next_irr);
            let mut expected = [0; 8];
            expected[bank] = mask;
            if !expected.iter().eq(self.irr.iter()) {
                return false;
            }

            next_irr
        } else if let Some(vector) = self.isr.top() {
            // There are no pending interrupts. Allow lazy EOI for the top
            // in-service interrupt.
            vector
        } else {
            return false;
        };

        // Only allow lazy EOI if the interrupt is edge-triggered. Otherwise, we
        // need an intercept to check whether to reassert the interrupt.
        let (bank, mask) = bank_mask(eoi_vector);
        self.tmr[bank] & mask == 0
    }

    fn eval_time(&mut self, now: VmTime) {
        if self.timer_ccr == 0 {
            return;
        }

        let shift = dcr_divider_shift(Dcr::from(self.timer_dcr));

        let raw_nanos = now.checked_sub(self.last_time).unwrap().as_nanos() as u64;
        let counts = (raw_nanos / NANOS_PER_TICK) >> shift;

        let lvt = Lvt::from(self.lvt_timer);
        if counts >= self.timer_ccr as u64 {
            if !lvt.masked() {
                self.scan_irr |= self.shared.request_interrupt(
                    self.software_enabled(),
                    DeliveryMode::FIXED,
                    lvt.vector(),
                    false,
                    false,
                );
            }

            if TimerMode(lvt.timer_mode()) == TimerMode::ONE_SHOT {
                self.timer_ccr = 0;
                // Don't bother to update the last eval time.
                return;
            } else {
                let remaining = counts - self.timer_ccr as u64;
                // Avoid the divide in the common case.
                if remaining < self.timer_icr as u64 {
                    self.timer_ccr = self.timer_icr - remaining as u32;
                } else {
                    self.timer_ccr = self.timer_icr - (remaining % self.timer_icr as u64) as u32;
                }
            }
        } else {
            self.timer_ccr -= counts as u32;
        }

        let elapsed_nanos = (counts << shift) * NANOS_PER_TICK;

        self.last_time = self
            .last_time
            .wrapping_add(Duration::from_nanos(elapsed_nanos));
    }

    fn update_timeout(&mut self, now: VmTime) {
        self.next_timeout = (self.timer_ccr != 0).then(|| {
            let counts = self.timer_ccr;
            let ticks = (counts as u64) << dcr_divider_shift(Dcr::from(self.timer_dcr));
            now.wrapping_add(Duration::from_nanos(ticks * NANOS_PER_TICK))
        });
    }

    /// Resets the APIC state.
    pub fn reset(&mut self) {
        assert!(!self.is_offloaded);

        self.apic_base = ApicBase::new()
            .with_base_page(APIC_BASE_PAGE)
            .with_bsp(self.shared.vp_index.is_bsp())
            .with_enable(true)
            .into();

        self.reset_registers();
        // Drop any pending requests, including interrupts that were staged in
        // `new_irr` but not yet pulled into the local register state.
        self.shared.work.store(0, Ordering::Relaxed);
        for new_irr in &self.shared.new_irr {
            new_irr.store(0, Ordering::Relaxed);
        }
    }

    fn reset_registers(&mut self) {
        let Self {
            shared,
            global: _,
            apic_base: _,
            base_address: _,
            id: _,
            version: _,
            ldr,
            cluster_mode,
            svr,
            isr,
            next_irr,
            irr,
            tmr,
            auto_eoi,
            esr,
            icr,
            lvt_timer,
            lvt_thermal,
            lvt_pmc,
            lvt_lint,
            lvt_error,
            timer_icr,
            timer_ccr,
            last_time: _,
            next_timeout,
            timer_dcr,
            active_auto_eoi,
            needs_offload_reeval,
            scan_irr,
            is_offloaded: _,
            stats: _,
        } = self;

        *ldr = 0;
        *cluster_mode = false;
        *svr = u32::from(Svr::from(0xff).with_enable(shared.software_enabled_on_reset));
        isr.clear();
        *esr = 0;
        *icr = 0;
        *next_irr = None;
        // Leave any interrupts staged in `shared.new_irr` in place. On a
        // transient hardware disable they are held: the next `pull_irr`
        // accumulates them into the IRR, and they become deliverable once the
        // APIC is software-enabled. A full `reset` clears them separately.
        *irr = [0; 8];
        *needs_offload_reeval = false;
        *scan_irr = false;
        *tmr = [0; 8];
        *auto_eoi = [0; 8];
        *active_auto_eoi = false;
        for lvt in [lvt_timer, lvt_thermal, lvt_pmc, lvt_error]
            .into_iter()
            .chain(lvt_lint)
        {
            *lvt = Lvt::new().with_masked(true).into();
        }
        *timer_icr = 0;
        *timer_ccr = 0;
        *timer_dcr = 0;
        *next_timeout = None;
        self.update_slot();
    }

    fn update_slot(&mut self) {
        // Cache the base address, since `base_address()` is called in the
        // instruction emulator hot path.
        self.base_address = self
            .xapic_enabled()
            .then(|| (ApicBase::from(self.apic_base).base_page() as u64) << 12);

        let mut mutable = self.global.mutable.write();
        let mutable = &mut *mutable;
        let slot = &mut mutable.by_apic_id[self.id as usize];
        slot.lint = self.lvt_lint.map(Lvt::from);
        slot.logical_id = (self.ldr >> 24) as u8;
        slot.hardware_enabled = self.hardware_enabled();
        slot.software_enabled = self.software_enabled();

        mutable.x2apic_enabled -= slot.x2apic_enabled as usize;
        let apic_base = ApicBase::from(self.apic_base);
        slot.x2apic_enabled = apic_base.enable() && apic_base.x2apic();
        mutable.x2apic_enabled += slot.x2apic_enabled as usize;

        mutable.logical_cluster_mode -= slot.cluster_mode as usize;
        slot.cluster_mode = self.cluster_mode;
        mutable.logical_cluster_mode += slot.cluster_mode as usize;
    }

    /// Returns the APIC register state.
    pub fn save(&mut self) -> virt::x86::vp::Apic {
        assert!(!self.is_offloaded, "failed to disable offload before save");

        // Ensure any pending interrupt requests have been pulled into the local
        // state.
        self.pull_irr();

        let registers = ApicRegisters {
            reserved_0: [0; 2],
            id: self.id_register(),
            version: self.version,
            reserved_4: [0; 4],
            tpr: 0, // TODO
            apr: 0,
            ppr: 0,
            eoi: 0,
            rrd: 0,
            ldr: self.ldr_register(),
            dfr: if self.x2apic_enabled() {
                0
            } else if self.cluster_mode {
                Dfr::CLUSTERED_MODE.0
            } else {
                Dfr::FLAT_MODE.0
            },
            svr: self.svr,
            isr: self.isr.to_bits(),
            tmr: self.tmr,
            irr: self.irr,
            esr: self.esr,
            reserved_29: [0; 6],
            lvt_cmci: 0,
            icr: [self.icr as u32, (self.icr >> 32) as u32],
            lvt_timer: self.lvt_timer,
            lvt_thermal: self.lvt_thermal,
            lvt_pmc: self.lvt_pmc,
            lvt_lint0: self.lvt_lint[0],
            lvt_lint1: self.lvt_lint[1],
            lvt_error: self.lvt_error,
            timer_icr: self.timer_icr,
            timer_ccr: 0,
            reserved_3a: [0; 4],
            timer_dcr: self.timer_dcr,
            reserved_3f: 0,
        };
        virt::x86::vp::Apic::new(self.apic_base.into(), registers, self.auto_eoi)
    }

    /// Restores the APIC register state.
    pub fn restore(&mut self, state: &virt::x86::vp::Apic) -> Result<(), InvalidApicBase> {
        assert!(!self.is_offloaded);

        let virt::x86::vp::Apic {
            apic_base,
            registers: _,
            auto_eoi,
        } = state;

        self.set_apic_base_inner(*apic_base)?;

        // No register modifications allowed if the APIC is disabled.
        if !self.hardware_enabled() {
            return Ok(());
        }

        let ApicRegisters {
            reserved_0: _,
            id,
            version,
            reserved_4: _,
            tpr: _,
            apr: _,
            ppr: _,
            eoi: _,
            rrd: _,
            ldr,
            dfr,
            svr,
            isr,
            tmr,
            irr,
            esr,
            reserved_29: _,
            lvt_cmci: _,
            icr,
            lvt_timer,
            lvt_thermal,
            lvt_pmc,
            lvt_lint0,
            lvt_lint1,
            lvt_error,
            timer_icr,
            timer_ccr: _,
            reserved_3a: _,
            timer_dcr,
            reserved_3f: _,
        } = *state.registers();

        self.id = if self.x2apic_enabled() { id } else { id >> 24 };
        self.version = version;
        if !self.x2apic_enabled() {
            self.ldr = ldr & 0xff000000;
        }
        // `save` only produces flat, cluster, or (in x2APIC mode) zero, which
        // decodes as cluster, so a reserved model means the saved state is
        // malformed. Use flat, the architectural reset value, rather than
        // failing the whole restore over this one register.
        self.cluster_mode = cluster_mode(dfr).unwrap_or_else(|| {
            tracelimit::warn_ratelimited!(dfr, "restoring dfr with reserved model as flat");
            false
        });
        self.svr = svr;
        self.irr = irr;
        self.tmr = tmr;
        self.auto_eoi = *auto_eoi;
        self.recompute_next_irr();
        self.isr.clear();
        self.isr.load_from_bits(isr);
        self.esr = esr;
        self.icr = icr[0] as u64 | ((icr[1] as u64) << 32);
        self.lvt_timer = self.effective_lvt(lvt_timer);
        self.lvt_thermal = self.effective_lvt(lvt_thermal);
        self.lvt_pmc = self.effective_lvt(lvt_pmc);
        self.lvt_lint = [self.effective_lvt(lvt_lint0), self.effective_lvt(lvt_lint1)];
        self.lvt_error = self.effective_lvt(lvt_error);
        self.timer_icr = timer_icr;
        self.timer_dcr = timer_dcr;
        self.update_slot();
        self.needs_offload_reeval = true;
        Ok(())
    }

    fn recompute_next_irr(&mut self) {
        for (i, &v) in self.irr.iter().enumerate().rev() {
            if let Some(bit) = v.highest_one() {
                let vector = (i as u32) * 32 + bit;
                self.next_irr = Some(vector as u8);
                return;
            }
        }
        self.next_irr = None;
        self.active_auto_eoi = false;
    }

    /// Read all the remote IRR bits into the local IRR array. Having two arrays
    /// like this ensures that we don't miss an interrupt if a second instance
    /// of one arrives while the first instance is being injected into the
    /// processor.
    ///
    /// Hypervisor backends that acknowledge interrupts before running the VP
    /// would never hit this condition, because the VP would not have a chance
    /// to run code to act upon the interrupt, and the two interrupts could be
    /// merged.
    ///
    /// But hypervisor backends that acknowledge interrupts only after running
    /// the VP for some time (such as those backed by AMD SNP) could hit this,
    /// since the VP will act on the interrupt, which might cause a device or
    /// another processor to generate a second interrupt before the first VP
    /// exits and acknowledges the first interrupt.
    fn pull_irr(&mut self) {
        for (
            ((((local_irr, local_tmr), local_auto_eoi), remote_irr), remote_tmr),
            remote_auto_eoi,
        ) in self
            .irr
            .iter_mut()
            .zip(&mut self.tmr)
            .zip(&mut self.auto_eoi)
            .zip(&self.shared.new_irr)
            .zip(&self.shared.tmr)
            .zip(&self.shared.auto_eoi)
        {
            // Read `irr` first with acquire ordering so that the TMR bit
            // associated with each requested interrupt is correct.
            if remote_irr.load(Ordering::Relaxed) == 0 {
                continue;
            }
            let irr = remote_irr.swap(0, Ordering::Acquire);
            let tmr = remote_tmr.load(Ordering::Relaxed);
            let auto_eoi = remote_auto_eoi.load(Ordering::Relaxed);
            // Always accumulate staged interrupts into the IRR, even while the
            // APIC is software-disabled. Delivery is gated separately:
            // `next_irr` and `push_to_offload` both check the software-enable
            // state, so held interrupts only become deliverable once the APIC
            // is software-enabled again.
            *local_irr |= irr;
            *local_tmr &= !irr;
            *local_tmr |= tmr & irr;
            *local_auto_eoi &= !irr;
            *local_auto_eoi |= auto_eoi & irr;
            self.active_auto_eoi |= (auto_eoi & irr) != 0;
            self.needs_offload_reeval = true;
        }
        self.recompute_next_irr();
        self.scan_irr = false;
    }

    fn id_register(&self) -> u32 {
        if self.x2apic_enabled() {
            self.id
        } else {
            self.id << 24
        }
    }

    fn ldr_register(&self) -> u32 {
        if self.x2apic_enabled() {
            X2ApicLogicalId::new()
                .with_cluster_id((self.id >> 4) as u16)
                .with_logical_id(1 << (self.id & 0xf))
                .into()
        } else {
            self.ldr
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;
    use vm_topology::processor::VpInfo;
    use x86defs::msi::MsiAddress;
    use x86defs::msi::MsiData;

    /// Minimal [`ApicClient`] for driving register accesses in tests.
    #[derive(Default)]
    struct TestClient {
        cr8: u32,
        apic_base: u64,
        wakes: Vec<u32>,
        eois: Vec<u8>,
        now_100ns: u64,
        offload_irr: [u32; 8],
        offload_isr: [u32; 8],
    }

    impl ApicClient for TestClient {
        fn cr8(&mut self) -> u32 {
            self.cr8
        }

        fn set_cr8(&mut self, value: u32) {
            self.cr8 = value;
        }

        fn set_apic_base(&mut self, value: u64) {
            self.apic_base = value;
        }

        fn wake(&mut self, vp_index: VpIndex) {
            self.wakes.push(vp_index.index());
        }

        fn eoi(&mut self, vector: u8) {
            self.eois.push(vector);
        }

        fn now(&mut self) -> VmTime {
            VmTime::from_100ns(self.now_100ns)
        }

        fn pull_offload(&mut self) -> ([u32; 8], [u32; 8]) {
            (
                std::mem::take(&mut self.offload_irr),
                std::mem::take(&mut self.offload_isr),
            )
        }
    }

    // MMIO address of the spurious-interrupt-vector register (offset 0xf0).
    const SVR_ADDR: u64 = ((APIC_BASE_PAGE as u64) << 12) | 0xf0;
    // SVR value with the APIC software-enabled and spurious vector 0xff.
    const SVR_ENABLED: u32 = 0x1ff;
    const TEST_VECTOR: u8 = 0xd1;

    fn new_apic() -> (LocalApicSet, LocalApic) {
        let set = LocalApicSet::builder().build();
        let vp = X86VpInfo {
            base: VpInfo {
                vp_index: VpIndex::new(0),
                vnode: 0,
            },
            apic_id: 0,
        };
        let apic = set.add_apic(&vp, false);
        (set, apic)
    }

    fn apic_base(enable: bool) -> u64 {
        ApicBase::new()
            .with_base_page(APIC_BASE_PAGE)
            .with_enable(enable)
            .into()
    }

    fn software_enable(apic: &mut LocalApic, client: &mut TestClient) {
        apic.access(client)
            .mmio_write(SVR_ADDR, &SVR_ENABLED.to_le_bytes());
    }

    #[test]
    fn x2apic_logical_targets_follow_set_bit_order() {
        let set = LocalApicSet::builder().x2apic_capable(true).build();
        let mut client = TestClient::default();
        let mut apics = Vec::new();
        for (index, apic_id) in [0, 2, 15].into_iter().enumerate() {
            let mut apic = set.add_apic(
                &X86VpInfo {
                    base: VpInfo {
                        vp_index: VpIndex::new(index as u32),
                        vnode: 0,
                    },
                    apic_id,
                },
                false,
            );
            software_enable(&mut apic, &mut client);
            apic.set_apic_base(ApicBase::from(apic_base(true)).with_x2apic(true).into())
                .unwrap();
            apics.push(apic);
        }

        for (mask, mode, vector, expected) in [
            (0, DeliveryMode::FIXED, TEST_VECTOR, &[][..]),
            (
                (1 << 0) | (1 << 15),
                DeliveryMode::FIXED,
                TEST_VECTOR,
                &[0, 2][..],
            ),
            (
                (1 << 0) | (1 << 2) | (1 << 15),
                DeliveryMode::LOWEST_PRIORITY,
                TEST_VECTOR + 1,
                &[0][..],
            ),
        ] {
            let mut woken = Vec::new();
            set.global
                .request_interrupt(Destination::Logical(mask), mode, vector, false, |vp| {
                    woken.push(vp.index())
                });
            assert_eq!(woken, expected);
        }
    }

    #[test]
    fn isr_stack_restores_highest_bit_per_priority() {
        let mut stack = IsrStack::new();
        stack.load_from_bits([0; 8]);
        assert!(stack.is_empty());

        stack.load_from_bits([u32::MAX; 8]);
        assert_eq!(
            stack.0,
            (1..16).map(|pri| pri * 16 + 15).collect::<Vec<_>>()
        );
    }

    #[test]
    fn irr_selects_highest_vector_across_banks() {
        let (_, mut apic) = new_apic();
        apic.irr = [0; 8];
        apic.irr[0] = 1 << 16;
        apic.irr[7] = 1 | (1 << 31);
        apic.recompute_next_irr();
        assert_eq!(apic.next_irr, Some(255));

        apic.irr[7] &= !(1 << 31);
        apic.recompute_next_irr();
        assert_eq!(apic.next_irr, Some(224));

        apic.irr[7] = 0;
        apic.recompute_next_irr();
        assert_eq!(apic.next_irr, Some(16));

        apic.irr[0] = 0;
        apic.recompute_next_irr();
        assert_eq!(apic.next_irr, None);
    }

    #[test]
    fn work_interrupts_preserve_pending_work_and_wake_only_when_idle() {
        let (_set, apic) = new_apic();
        for (delivery_mode, flags) in [
            (DeliveryMode::NMI, WorkFlags::new().with_nmi(true)),
            (DeliveryMode::INIT, WorkFlags::new().with_init(true)),
            (
                DeliveryMode::SIPI,
                WorkFlags::new()
                    .with_sipi(true)
                    .with_sipi_vector(TEST_VECTOR),
            ),
            (DeliveryMode::EXTINT, WorkFlags::new().with_extint(true)),
        ] {
            for pending in [0, 1 << 31] {
                apic.shared.work.store(pending, Ordering::Relaxed);
                assert_eq!(
                    apic.shared
                        .request_interrupt(false, delivery_mode, TEST_VECTOR, false, false),
                    pending == 0,
                );
                let expected = pending | u32::from(flags);
                assert_eq!(apic.shared.work.load(Ordering::Relaxed), expected);
                assert!(!apic.shared.request_interrupt(
                    false,
                    delivery_mode,
                    TEST_VECTOR,
                    false,
                    false,
                ));
                assert_eq!(apic.shared.work.load(Ordering::Relaxed), expected);
            }
        }
    }

    /// A FIXED interrupt that is requested before the guest transiently disables
    /// (and then re-enables) its APIC must still be delivered once the APIC is
    /// software-enabled again, rather than being silently discarded.
    ///
    /// Regression test for a lost-interrupt hang: the staged interrupt's
    /// `new_irr` bit survives a hardware disable, and re-enabling the APIC in
    /// software must accumulate it into the IRR rather than dropping it.
    #[test]
    fn irr_retained_across_transient_disable() {
        let (set, mut apic) = new_apic();
        let mut client = TestClient::default();

        apic.reset();
        software_enable(&mut apic, &mut client);

        // Stage an interrupt while the APIC is fully enabled.
        set.synic_interrupt(VpIndex::new(0), TEST_VECTOR, false, |_| {});

        // The guest hardware-disables and then re-enables the APIC. The staged
        // interrupt's `new_irr` bit is preserved across the disable.
        apic.access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(false))
            .unwrap();
        apic.access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(true))
            .unwrap();

        // Re-enabling in software must accumulate the staged interrupt.
        software_enable(&mut apic, &mut client);

        assert_eq!(apic.next_irr(), Some(TEST_VECTOR));
    }

    /// A full reset must discard interrupts that were staged before the reset,
    /// rather than redelivering them once the APIC is re-enabled.
    #[test]
    fn reset_discards_staged_irr() {
        let (set, mut apic) = new_apic();
        let mut client = TestClient::default();

        apic.reset();
        software_enable(&mut apic, &mut client);
        set.synic_interrupt(VpIndex::new(0), TEST_VECTOR, false, |_| {});

        // A full reset clears the staged interrupt.
        apic.reset();
        software_enable(&mut apic, &mut client);

        assert_eq!(apic.next_irr(), None);
    }

    /// `pull_irr` can run while the APIC is software-disabled via paths other
    /// than the `SVR` write (e.g. a guest reading the IRR, or `save`). Those
    /// paths must also hold staged interrupts rather than discarding them.
    #[test]
    fn staged_irr_survives_pull_while_software_disabled() {
        let (set, mut apic) = new_apic();
        let mut client = TestClient::default();

        apic.reset();
        software_enable(&mut apic, &mut client);
        set.synic_interrupt(VpIndex::new(0), TEST_VECTOR, false, |_| {});

        // Hardware-disable then re-enable, leaving the APIC software-disabled
        // with the interrupt still staged in `new_irr`.
        apic.access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(false))
            .unwrap();
        apic.access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(true))
            .unwrap();

        // A guest read of the IRR pulls staged interrupts while the APIC is
        // still software-disabled; this must not drop the staged interrupt.
        let irr_bank = u64::from(TEST_VECTOR) / 32;
        let irr_addr = ((APIC_BASE_PAGE as u64) << 12) | (0x200 + irr_bank * 0x10);
        let mut buf = [0u8; 4];
        apic.access(&mut client).mmio_read(irr_addr, &mut buf);

        // Re-enabling in software must still deliver the held interrupt.
        software_enable(&mut apic, &mut client);
        assert_eq!(apic.next_irr(), Some(TEST_VECTOR));
    }

    /// `active_auto_eoi` must reflect only the interrupts that were actually
    /// pulled, not stale auto-EOI configuration left in `shared.auto_eoi`.
    /// Otherwise a pending non-auto-EOI interrupt could spuriously block APIC
    /// offload (`push_to_offload` returning `OffloadNotSupported`).
    #[test]
    fn active_auto_eoi_tracks_only_pulled_interrupts() {
        // Reading an IRR register triggers `pull_irr` for all banks.
        fn pull(apic: &mut LocalApic, client: &mut TestClient) {
            let mut buf = [0u8; 4];
            apic.access(client)
                .mmio_read(((APIC_BASE_PAGE as u64) << 12) | 0x200, &mut buf);
        }

        const VEC_AUTO: u8 = 0xd0; // auto-EOI
        const VEC_NORMAL: u8 = 0xd1; // not auto-EOI, same IRR bank

        let (set, mut apic) = new_apic();
        let mut client = TestClient::default();

        apic.reset();
        software_enable(&mut apic, &mut client);

        // Request and deliver an auto-EOI interrupt. Its auto-EOI bit persists
        // in `shared.auto_eoi` even though no auto-EOI interrupt stays pending.
        set.synic_interrupt(VpIndex::new(0), VEC_AUTO, true, |_| {});
        pull(&mut apic, &mut client);
        assert_eq!(apic.next_irr(), Some(VEC_AUTO));
        apic.acknowledge_interrupt(VEC_AUTO);
        assert_eq!(apic.next_irr(), None);

        // Request a normal (non-auto-EOI) interrupt in the same bank and pull it.
        set.synic_interrupt(VpIndex::new(0), VEC_NORMAL, false, |_| {});
        pull(&mut apic, &mut client);

        // Only the non-auto-EOI interrupt is pending, so offload must still be
        // supported; the stale auto-EOI bit must not block it.
        apic.enable_offload();
        assert!(apic.push_to_offload(|_, _, _| {}).is_ok());
    }

    const LEVEL_VECTOR: u8 = 0x52;

    fn vp(vp_index: u32, apic_id: u32) -> X86VpInfo {
        X86VpInfo {
            base: VpInfo {
                vp_index: VpIndex::new(vp_index),
                vnode: 0,
            },
            apic_id,
        }
    }

    /// Adds a software-enabled xAPIC to `set`.
    fn add_enabled(
        set: &LocalApicSet,
        vp_index: u32,
        apic_id: u32,
        client: &mut TestClient,
    ) -> LocalApic {
        let mut apic = set.add_apic(&vp(vp_index, apic_id), false);
        software_enable(&mut apic, client);
        apic
    }

    fn enter_x2apic(apic: &mut LocalApic, client: &mut TestClient) {
        apic.access(client)
            .msr_write(
                X86X_MSR_APIC_BASE,
                ApicBase::from(apic_base(true)).with_x2apic(true).into(),
            )
            .unwrap();
    }

    fn mmio_addr(reg: ApicRegister) -> u64 {
        ((APIC_BASE_PAGE as u64) << 12) | ((reg.0 as u64) << 4)
    }

    fn mmio_read(apic: &mut LocalApic, client: &mut TestClient, address: u64) -> u32 {
        let mut data = [0; 4];
        apic.access(client).mmio_read(address, &mut data);
        u32::from_ne_bytes(data)
    }

    /// Reads a register through the guest interface for the APIC's mode.
    fn read_reg(apic: &mut LocalApic, client: &mut TestClient, reg: ApicRegister) -> u32 {
        if apic.x2apic_enabled() {
            apic.access(client)
                .msr_read(X2APIC_MSR_BASE + reg.0 as u32)
                .unwrap() as u32
        } else {
            mmio_read(apic, client, mmio_addr(reg))
        }
    }

    /// Writes a register through the guest interface for the APIC's mode.
    fn write_reg(apic: &mut LocalApic, client: &mut TestClient, reg: ApicRegister, value: u32) {
        if apic.x2apic_enabled() {
            apic.access(client)
                .msr_write(X2APIC_MSR_BASE + reg.0 as u32, value.into())
                .unwrap();
        } else {
            apic.access(client)
                .mmio_write(mmio_addr(reg), &value.to_ne_bytes());
        }
    }

    /// Returns the interrupt the APIC would deliver next. The guest-visible
    /// IRR read collects interrupts requested by other sources.
    fn pending(apic: &mut LocalApic, client: &mut TestClient) -> Option<u8> {
        read_reg(apic, client, ApicRegister::IRR0);
        apic.next_irr()
    }

    /// Delivers `vector` on each APIC that has it pending and completes it
    /// with an EOI, returning the indexes of those APICs.
    fn deliver(apics: &mut [LocalApic], client: &mut TestClient, vector: u8) -> Vec<usize> {
        let mut delivered = Vec::new();
        for (i, apic) in apics.iter_mut().enumerate() {
            if pending(apic, client) == Some(vector) {
                apic.acknowledge_interrupt(vector);
                write_reg(apic, client, ApicRegister::EOI, 0);
                delivered.push(i);
            }
        }
        delivered
    }

    fn msi(
        set: &LocalApicSet,
        destination: u8,
        logical: bool,
        vector: u8,
        mode: DeliveryMode,
        level: bool,
    ) -> Vec<u32> {
        let address = MsiAddress::new()
            .with_address(x86defs::msi::MSI_ADDRESS)
            .with_destination(destination)
            .with_destination_mode_logical(logical);
        let data = MsiData::new()
            .with_vector(vector)
            .with_delivery_mode(mode.0)
            .with_trigger_mode_level(level);
        let mut woken = Vec::new();
        let interrupt = vmcore::msi::MsiMessage {
            address: u32::from(address).into(),
            data: data.into(),
        }
        .decode_x86()
        .unwrap();
        set.request_apic_interrupt(interrupt, |vp| woken.push(vp.index()));
        woken
    }

    fn fixed_msi(set: &LocalApicSet, apic_id: u8, vector: u8, level: bool) -> Vec<u32> {
        msi(set, apic_id, false, vector, DeliveryMode::FIXED, level)
    }

    fn ipi(vector: u8, mode: DeliveryMode) -> Icr {
        Icr::new()
            .with_vector(vector)
            .with_delivery_mode(mode.0)
            .with_level_assert(true)
    }

    fn send_xapic_ipi(apic: &mut LocalApic, client: &mut TestClient, icr: Icr) {
        let icr = u64::from(icr);
        write_reg(apic, client, ApicRegister::ICR1, (icr >> 32) as u32);
        write_reg(apic, client, ApicRegister::ICR0, icr as u32);
    }

    fn send_x2apic_ipi(apic: &mut LocalApic, client: &mut TestClient, icr: Icr) {
        apic.access(client)
            .msr_write(ApicRegister::ICR0.x2apic_msr(), icr.into())
            .unwrap();
    }

    fn bit(vector: u8) -> (ApicRegister, u32) {
        (ApicRegister(vector / 32), 1 << (vector % 32))
    }

    fn isr_bit_set(apic: &mut LocalApic, client: &mut TestClient, vector: u8) -> bool {
        let (bank, mask) = bit(vector);
        read_reg(apic, client, ApicRegister(ApicRegister::ISR0.0 + bank.0)) & mask != 0
    }

    fn tmr_bit_set(apic: &mut LocalApic, client: &mut TestClient, vector: u8) -> bool {
        let (bank, mask) = bit(vector);
        read_reg(apic, client, ApicRegister(ApicRegister::TMR0.0 + bank.0)) & mask != 0
    }

    #[test]
    fn interrupts_are_delivered_by_priority_until_eoi() {
        // Test: fixed MSIs at several priorities, delivered and completed one
        // at a time, with one level-triggered vector.
        // Expected: the highest vector goes first, a pending vector of equal
        // or lower priority waits for EOI, a higher one preempts, and only the
        // level-triggered EOI is forwarded to the IO-APIC.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut apic = add_enabled(&set, 0, 0, &mut client);

        assert_eq!(fixed_msi(&set, 0, 0x55, false), [0]);
        assert_eq!(fixed_msi(&set, 0, 0x55, false), [] as [u32; 0]);
        fixed_msi(&set, 0, LEVEL_VECTOR, true);
        fixed_msi(&set, 0, 0x31, false);

        assert_eq!(pending(&mut apic, &mut client), Some(0x55));
        apic.acknowledge_interrupt(0x55);
        assert!(isr_bit_set(&mut apic, &mut client, 0x55));
        assert_eq!(read_reg(&mut apic, &mut client, ApicRegister::PPR), 0x50);
        assert_eq!(pending(&mut apic, &mut client), None);

        write_reg(&mut apic, &mut client, ApicRegister::EOI, 0);
        assert!(!isr_bit_set(&mut apic, &mut client, 0x55));
        assert_eq!(pending(&mut apic, &mut client), Some(LEVEL_VECTOR));
        apic.acknowledge_interrupt(LEVEL_VECTOR);
        assert!(tmr_bit_set(&mut apic, &mut client, LEVEL_VECTOR));

        fixed_msi(&set, 0, 0x80, false);
        assert_eq!(pending(&mut apic, &mut client), Some(0x80));
        apic.acknowledge_interrupt(0x80);
        write_reg(&mut apic, &mut client, ApicRegister::EOI, 0);
        assert!(client.eois.is_empty());

        write_reg(&mut apic, &mut client, ApicRegister::EOI, 0);
        assert_eq!(client.eois, [LEVEL_VECTOR]);
        assert_eq!(pending(&mut apic, &mut client), Some(0x31));
        apic.acknowledge_interrupt(0x31);
        write_reg(&mut apic, &mut client, ApicRegister::EOI, 0);

        write_reg(&mut apic, &mut client, ApicRegister::EOI, 0);
        assert_eq!(client.eois, [LEVEL_VECTOR]);
        assert_eq!(pending(&mut apic, &mut client), None);
    }

    #[test]
    fn software_disabled_apic_drops_fixed_interrupts_and_masks_lvts() {
        // Test: fixed interrupts sent while the APIC is software-disabled or
        // with reserved vectors, and LVT programming across an SVR disable.
        // Expected: those interrupts are dropped without waking the VP, SVR
        // keeps only its vector and enable bits, and every LVT reads masked
        // while the APIC is software-disabled.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut apic = set.add_apic(&vp(0, 0), false);

        assert_eq!(fixed_msi(&set, 0, 0x40, false), [] as [u32; 0]);
        software_enable(&mut apic, &mut client);
        assert_eq!(pending(&mut apic, &mut client), None);

        assert_eq!(fixed_msi(&set, 0, 15, false), [] as [u32; 0]);
        assert_eq!(pending(&mut apic, &mut client), None);
        fixed_msi(&set, 0, 16, false);
        assert_eq!(pending(&mut apic, &mut client), Some(16));

        write_reg(&mut apic, &mut client, ApicRegister::SVR, !0);
        assert_eq!(read_reg(&mut apic, &mut client, ApicRegister::SVR), 0x1ff);

        let lvts = [
            ApicRegister::LVT_TIMER,
            ApicRegister::LVT_THERMAL,
            ApicRegister::LVT_PMC,
            ApicRegister::LVT_LINT0,
            ApicRegister::LVT_LINT1,
            ApicRegister::LVT_ERROR,
        ];
        for reg in lvts {
            write_reg(&mut apic, &mut client, reg, 0x40);
            assert_eq!(read_reg(&mut apic, &mut client, reg), 0x40, "{reg:?}");
        }

        write_reg(&mut apic, &mut client, ApicRegister::SVR, 0xff);
        for reg in lvts {
            assert_eq!(
                read_reg(&mut apic, &mut client, reg),
                u32::from(Lvt::new().with_vector(0x40).with_masked(true)),
                "{reg:?}"
            );
        }
        write_reg(&mut apic, &mut client, ApicRegister::LVT_ERROR, 0x41);
        assert_eq!(
            read_reg(&mut apic, &mut client, ApicRegister::LVT_ERROR),
            u32::from(Lvt::new().with_vector(0x41).with_masked(true))
        );
        assert_eq!(fixed_msi(&set, 0, 0x60, false), [] as [u32; 0]);
    }

    #[test]
    fn xapic_ipis_reach_the_addressed_processors() {
        // Test: fixed IPIs sent through the xAPIC ICR with physical, flat
        // logical, cluster logical, broadcast, and shorthand destinations.
        // Expected: each IPI reaches exactly the addressed APICs, and a
        // physical IPI wakes only its target.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut apics: Vec<_> = (0..4)
            .map(|i| add_enabled(&set, i, i, &mut client))
            .collect();

        send_xapic_ipi(
            &mut apics[0],
            &mut client,
            ipi(0x60, DeliveryMode::FIXED).with_xapic_mda(2),
        );
        assert_eq!(client.wakes, [2]);
        assert_eq!(deliver(&mut apics, &mut client, 0x60), [2]);

        write_reg(&mut apics[1], &mut client, ApicRegister::LDR, 0x02 << 24);
        write_reg(&mut apics[3], &mut client, ApicRegister::LDR, 0x08 << 24);
        send_xapic_ipi(
            &mut apics[0],
            &mut client,
            ipi(0x61, DeliveryMode::FIXED)
                .with_destination_mode_logical(true)
                .with_xapic_mda(0x0a),
        );
        assert_eq!(deliver(&mut apics, &mut client, 0x61), [1, 3]);

        for (apic, ldr) in apics.iter_mut().zip([0x00, 0x11, 0x12, 0x21]) {
            write_reg(apic, &mut client, ApicRegister::DFR, 0x0fff_ffff);
            write_reg(apic, &mut client, ApicRegister::LDR, ldr << 24);
        }
        assert_eq!(
            read_reg(&mut apics[1], &mut client, ApicRegister::DFR),
            0x0fff_ffff
        );
        send_xapic_ipi(
            &mut apics[0],
            &mut client,
            ipi(0x62, DeliveryMode::FIXED)
                .with_destination_mode_logical(true)
                .with_xapic_mda(0x13),
        );
        assert_eq!(deliver(&mut apics, &mut client, 0x62), [1, 2]);

        send_xapic_ipi(
            &mut apics[0],
            &mut client,
            ipi(0x63, DeliveryMode::FIXED).with_xapic_mda(0xff),
        );
        assert_eq!(deliver(&mut apics, &mut client, 0x63), [0, 1, 2, 3]);

        for (shorthand, vector, expected) in [
            (DestinationShorthand::SELF, 0x64, &[0][..]),
            (
                DestinationShorthand::ALL_INCLUDING_SELF,
                0x65,
                &[0, 1, 2, 3][..],
            ),
            (
                DestinationShorthand::ALL_EXCLUDING_SELF,
                0x66,
                &[1, 2, 3][..],
            ),
        ] {
            send_xapic_ipi(
                &mut apics[0],
                &mut client,
                ipi(vector, DeliveryMode::FIXED)
                    .with_destination_shorthand(shorthand.0)
                    .with_xapic_mda(2),
            );
            assert_eq!(
                deliver(&mut apics, &mut client, vector),
                expected,
                "{shorthand:?}"
            );
        }
    }

    #[test]
    fn x2apic_ipis_use_32_bit_destinations() {
        // Test: IPIs sent through the 64-bit x2APIC ICR MSR and the self-IPI
        // MSR, including broadcast and lowest-priority delivery.
        // Expected: physical and broadcast IPIs reach the addressed APICs,
        // the ICR reads back whole, ICR1 is not accessible, and
        // lowest-priority IPIs are dropped.
        let set = LocalApicSet::builder().x2apic_capable(true).build();
        let mut client = TestClient::default();
        let mut apics: Vec<_> = [0, 1, 0x105]
            .into_iter()
            .enumerate()
            .map(|(i, id)| {
                let mut apic = add_enabled(&set, i as u32, id, &mut client);
                enter_x2apic(&mut apic, &mut client);
                apic
            })
            .collect();

        let icr = ipi(0x70, DeliveryMode::FIXED).with_x2apic_mda(0x105);
        send_x2apic_ipi(&mut apics[0], &mut client, icr);
        assert_eq!(
            apics[0]
                .access(&mut client)
                .msr_read(ApicRegister::ICR0.x2apic_msr())
                .unwrap(),
            u64::from(icr)
        );
        assert!(
            apics[0]
                .access(&mut client)
                .msr_read(ApicRegister::ICR1.x2apic_msr())
                .is_err()
        );
        assert_eq!(deliver(&mut apics, &mut client, 0x70), [2]);

        send_x2apic_ipi(
            &mut apics[0],
            &mut client,
            ipi(0x71, DeliveryMode::FIXED).with_x2apic_mda(!0),
        );
        assert_eq!(deliver(&mut apics, &mut client, 0x71), [0, 1, 2]);

        send_x2apic_ipi(
            &mut apics[0],
            &mut client,
            ipi(0x72, DeliveryMode::LOWEST_PRIORITY).with_x2apic_mda(1),
        );
        assert_eq!(deliver(&mut apics, &mut client, 0x72), [] as [usize; 0]);

        write_reg(&mut apics[1], &mut client, ApicRegister::SELF_IPI, 0x73);
        assert_eq!(deliver(&mut apics, &mut client, 0x73), [1]);
    }

    #[test]
    fn decoded_interrupts_preserve_x2apic_destinations() {
        let set = LocalApicSet::builder().x2apic_capable(true).build();
        let mut client = TestClient::default();
        let mut apics: Vec<_> = [1, 0x8001]
            .into_iter()
            .enumerate()
            .map(|(i, id)| {
                let mut apic = add_enabled(&set, i as u32, id, &mut client);
                enter_x2apic(&mut apic, &mut client);
                apic
            })
            .collect();
        let mut interrupt = vmcore::apic::ApicInterrupt {
            destination: 0x8001,
            logical: false,
            delivery_mode: DeliveryMode::FIXED,
            vector: 0x70,
            level_triggered: false,
            asserted: true,
        };
        let mut wakes = Vec::new();
        set.request_apic_interrupt(interrupt, |vp| wakes.push(vp.index()));
        assert_eq!(wakes, [1]);
        assert_eq!(deliver(&mut apics, &mut client, 0x70), [1]);

        interrupt.vector = 0x71;
        interrupt.logical = true;
        interrupt.destination = 0x0800_0002; // x2APIC cluster 0x800, APIC bit 1.
        set.request_apic_interrupt(interrupt, |_| {});
        assert_eq!(deliver(&mut apics, &mut client, 0x71), [1]);

        interrupt.vector = 0x72;
        interrupt.logical = false;
        interrupt.destination = u32::MAX;
        set.request_apic_interrupt(interrupt, |_| {});
        assert_eq!(deliver(&mut apics, &mut client, 0x72), [0, 1]);
    }

    #[test]
    fn special_delivery_modes_become_processor_work() {
        // Test: NMI, INIT assert, INIT de-assert, SIPI, and EXTINT IPIs, plus
        // LINT pulses with EXTINT, NMI, and masked LVT entries.
        // Expected: NMI, INIT, SIPI, and LINT-driven EXTINT/NMI are reported
        // once as work for the target and wake it; INIT de-assert, EXTINT
        // IPIs, and masked LINTs do nothing; no fixed interrupt is queued.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut sender = add_enabled(&set, 0, 0, &mut client);
        let mut target = add_enabled(&set, 1, 1, &mut client);

        send_xapic_ipi(
            &mut sender,
            &mut client,
            ipi(0, DeliveryMode::NMI).with_xapic_mda(1),
        );
        assert_eq!(client.wakes, [1]);
        let work = target.flush();
        assert!(work.nmi && !work.init && !work.extint && work.sipi.is_none());
        assert!(!target.flush().nmi);

        send_xapic_ipi(
            &mut sender,
            &mut client,
            ipi(0, DeliveryMode::INIT).with_xapic_mda(1),
        );
        assert!(target.flush().init);

        send_xapic_ipi(
            &mut sender,
            &mut client,
            ipi(0, DeliveryMode::INIT)
                .with_level_assert(false)
                .with_trigger_mode_level(true)
                .with_xapic_mda(1),
        );
        assert!(!target.flush().init);

        send_xapic_ipi(
            &mut sender,
            &mut client,
            ipi(0x9a, DeliveryMode::SIPI).with_xapic_mda(1),
        );
        assert_eq!(target.flush().sipi, Some(0x9a));

        send_xapic_ipi(
            &mut sender,
            &mut client,
            ipi(0x30, DeliveryMode::EXTINT).with_xapic_mda(1),
        );
        assert!(!target.flush().extint);
        assert_eq!(pending(&mut target, &mut client), None);

        write_reg(&mut target, &mut client, ApicRegister::LVT_LINT0, 0x700);
        write_reg(&mut target, &mut client, ApicRegister::LVT_LINT1, 0x400);
        let mut woken = Vec::new();
        set.lint(VpIndex::new(1), 0, |vp| woken.push(vp.index()));
        set.lint(VpIndex::new(1), 1, |vp| woken.push(vp.index()));
        assert_eq!(woken, [1]);
        let work = target.flush();
        assert!(work.extint && work.nmi);

        write_reg(
            &mut target,
            &mut client,
            ApicRegister::LVT_LINT1,
            Lvt::new()
                .with_delivery_mode(DeliveryMode::NMI.0)
                .with_masked(true)
                .into(),
        );
        set.lint(VpIndex::new(1), 1, |_| panic!("masked lint woke a VP"));
        assert!(!target.flush().nmi);
    }

    #[test]
    fn apic_base_msr_enforces_mode_transitions() {
        // Test: APIC base MSR writes with reserved bits, a cleared BSP bit, a
        // relocated base, disable and re-enable, and xAPIC/x2APIC changes.
        // Expected: invalid writes fault and change nothing, BSP is read-only,
        // disabling hides the MMIO page and resets registers, x2APIC needs the
        // capability, and leaving x2APIC requires a disable first.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut apic = add_enabled(&set, 0, 0, &mut client);
        let initial = apic.apic_base();
        assert!(ApicBase::from(initial).bsp());
        assert_eq!(
            apic.base_address(),
            Some(x86defs::apic::APIC_BASE_ADDRESS.into())
        );

        for bad in [
            initial | 1,
            ApicBase::from(initial).with_x2apic(true).into(),
        ] {
            assert!(matches!(
                apic.access(&mut client).msr_write(X86X_MSR_APIC_BASE, bad),
                Err(MsrError::InvalidAccess)
            ));
            assert_eq!(apic.apic_base(), initial);
        }

        let relocated = ApicBase::from(initial)
            .with_bsp(false)
            .with_base_page(0xfed00);
        apic.access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, relocated.into())
            .unwrap();
        assert!(ApicBase::from(apic.apic_base()).bsp());
        assert_eq!(apic.base_address(), Some(0xfed0_0000));
        assert_eq!(client.apic_base, apic.apic_base());
        apic.access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, initial)
            .unwrap();

        write_reg(&mut apic, &mut client, ApicRegister::LVT_TIMER, 0x40);
        write_reg(&mut apic, &mut client, ApicRegister::LDR, 0x0100_0000);
        apic.access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(false))
            .unwrap();
        assert_eq!(apic.base_address(), None);
        assert_eq!(mmio_read(&mut apic, &mut client, SVR_ADDR), !0);
        apic.access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(true))
            .unwrap();
        assert_eq!(read_reg(&mut apic, &mut client, ApicRegister::SVR), 0xff);
        assert_eq!(read_reg(&mut apic, &mut client, ApicRegister::LDR), 0);
        assert_eq!(
            read_reg(&mut apic, &mut client, ApicRegister::LVT_TIMER),
            u32::from(Lvt::new().with_masked(true))
        );

        let set = LocalApicSet::builder().x2apic_capable(true).build();
        let mut apic = set.add_apic(&vp(0, 0), false);
        let x2apic = ApicBase::from(apic_base(true)).with_x2apic(true);
        assert!(
            apic.access(&mut client)
                .msr_write(X86X_MSR_APIC_BASE, x2apic.with_enable(false).into())
                .is_err()
        );
        enter_x2apic(&mut apic, &mut client);
        assert!(apic.x2apic_enabled());
        assert_eq!(apic.base_address(), None);
        assert!(
            apic.access(&mut client)
                .msr_write(X86X_MSR_APIC_BASE, apic_base(true))
                .is_err()
        );
        assert!(apic.x2apic_enabled());
        apic.access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(false))
            .unwrap();
        apic.access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(true))
            .unwrap();
        assert!(!apic.x2apic_enabled());
    }

    #[test]
    fn mmio_access_rules() {
        // Test: xAPIC MMIO reads and writes of various sizes and alignments,
        // and MMIO access after switching to x2APIC or disabling the APIC.
        // Expected: aligned accesses and high-byte ID reads work, wide reads
        // are zero-extended, unaligned or out-of-mode accesses read all ones,
        // and writes to read-only registers have no effect.
        let set = LocalApicSet::builder().x2apic_capable(true).build();
        let mut client = TestClient::default();
        let mut apic = add_enabled(&set, 0, 3, &mut client);

        assert_eq!(read_reg(&mut apic, &mut client, ApicRegister::ID), 3 << 24);
        assert_eq!(
            read_reg(&mut apic, &mut client, ApicRegister::VERSION),
            APIC_VERSION
        );
        let mut byte = [0];
        apic.access(&mut client)
            .mmio_read(mmio_addr(ApicRegister::ID) + 3, &mut byte);
        assert_eq!(byte, [3]);
        let mut wide = [0xcc; 8];
        apic.access(&mut client)
            .mmio_read(mmio_addr(ApicRegister::VERSION), &mut wide);
        assert_eq!(wide[..4], APIC_VERSION.to_ne_bytes());
        assert_eq!(wide[4..], [0; 4]);

        for address in [
            mmio_addr(ApicRegister::VERSION) + 1,
            mmio_addr(ApicRegister::VERSION) + 3,
        ] {
            assert_eq!(mmio_read(&mut apic, &mut client, address), !0);
        }
        assert_eq!(
            mmio_read(&mut apic, &mut client, mmio_addr(ApicRegister(0x4))),
            0
        );

        write_reg(&mut apic, &mut client, ApicRegister::VERSION, 0);
        write_reg(&mut apic, &mut client, ApicRegister::ID, 7 << 24);
        assert_eq!(
            read_reg(&mut apic, &mut client, ApicRegister::VERSION),
            APIC_VERSION
        );
        assert_eq!(read_reg(&mut apic, &mut client, ApicRegister::ID), 3 << 24);

        enter_x2apic(&mut apic, &mut client);
        assert_eq!(mmio_read(&mut apic, &mut client, SVR_ADDR), !0);
        apic.access(&mut client).mmio_write(SVR_ADDR, &[0; 4]);
        assert_eq!(
            read_reg(&mut apic, &mut client, ApicRegister::SVR),
            SVR_ENABLED
        );
    }

    #[test]
    fn x2apic_msrs_follow_x2apic_rules() {
        // Test: x2APIC MSR access to ID, LDR, DFR, EOI, ESR, and TPR, and the
        // same MSRs while the APIC is still in xAPIC mode.
        // Expected: ID and LDR derive from the APIC ID and are read-only, DFR
        // is absent, non-zero EOI/ESR writes fault, TPR maps to CR8, and the
        // MSRs are unknown outside x2APIC mode.
        let set = LocalApicSet::builder().x2apic_capable(true).build();
        let mut client = TestClient::default();
        let mut apic = add_enabled(&set, 0, 0x23, &mut client);

        assert!(matches!(
            apic.access(&mut client)
                .msr_read(ApicRegister::ID.x2apic_msr()),
            Err(MsrError::Unknown)
        ));

        enter_x2apic(&mut apic, &mut client);
        assert_eq!(read_reg(&mut apic, &mut client, ApicRegister::ID), 0x23);
        assert_eq!(
            read_reg(&mut apic, &mut client, ApicRegister::LDR),
            (2 << 16) | (1 << 3)
        );

        let mut access = apic.access(&mut client);
        for (reg, value) in [
            (ApicRegister::LDR, 0),
            (ApicRegister::ID, 0),
            (ApicRegister::DFR, !0),
            (ApicRegister::EOI, 1),
            (ApicRegister::ESR, 1),
        ] {
            assert!(
                matches!(
                    access.msr_write(reg.x2apic_msr(), value),
                    Err(MsrError::InvalidAccess)
                ),
                "{reg:?}"
            );
        }
        assert!(access.msr_read(ApicRegister::DFR.x2apic_msr()).is_err());
        access.msr_write(ApicRegister::EOI.x2apic_msr(), 0).unwrap();
        access.msr_write(ApicRegister::ESR.x2apic_msr(), 0).unwrap();

        access
            .msr_write(ApicRegister::TPR.x2apic_msr(), 0x80)
            .unwrap();
        assert_eq!(
            access.msr_read(ApicRegister::TPR.x2apic_msr()).unwrap(),
            0x80
        );
        assert_eq!(client.cr8, 8);
    }

    #[test]
    fn timer_counts_down_and_fires() {
        // Test: one-shot, periodic, and masked timers advanced with a
        // controlled clock and observed through the current-count register.
        // Expected: the count falls at the configured divide rate, one-shot
        // fires once and stops, periodic fires and reloads (keeping the
        // remainder), and a masked timer runs out without an interrupt.
        // The APIC timer runs at 200 MHz, so one 100ns clock step is 20 ticks.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();

        let mut apic = add_enabled(&set, 0, 0, &mut client);
        write_reg(&mut apic, &mut client, ApicRegister::TIMER_DCR, !0);
        assert_eq!(
            read_reg(&mut apic, &mut client, ApicRegister::TIMER_DCR),
            0xb
        );
        write_reg(&mut apic, &mut client, ApicRegister::LVT_TIMER, 0x70);
        write_reg(&mut apic, &mut client, ApicRegister::TIMER_ICR, 1000);
        client.now_100ns = 10;
        assert_eq!(
            read_reg(&mut apic, &mut client, ApicRegister::TIMER_CCR),
            800
        );
        assert_eq!(pending(&mut apic, &mut client), None);
        client.now_100ns = 50;
        assert_eq!(read_reg(&mut apic, &mut client, ApicRegister::TIMER_CCR), 0);
        assert_eq!(
            deliver(std::slice::from_mut(&mut apic), &mut client, 0x70),
            [0]
        );
        client.now_100ns = 100;
        assert_eq!(read_reg(&mut apic, &mut client, ApicRegister::TIMER_CCR), 0);
        assert_eq!(pending(&mut apic, &mut client), None);
        assert_eq!(
            read_reg(&mut apic, &mut client, ApicRegister::TIMER_ICR),
            1000
        );

        let set = LocalApicSet::builder().build();
        let mut apic = add_enabled(&set, 0, 0, &mut client);
        write_reg(
            &mut apic,
            &mut client,
            ApicRegister::LVT_TIMER,
            Lvt::new()
                .with_vector(0x71)
                .with_timer_mode(TimerMode::PERIODIC.0)
                .into(),
        );
        write_reg(&mut apic, &mut client, ApicRegister::TIMER_DCR, 0);
        write_reg(&mut apic, &mut client, ApicRegister::TIMER_ICR, 100);
        client.now_100ns = 125;
        assert_eq!(
            read_reg(&mut apic, &mut client, ApicRegister::TIMER_CCR),
            50
        );
        assert_eq!(
            deliver(std::slice::from_mut(&mut apic), &mut client, 0x71),
            [0]
        );
        client.now_100ns = 130;
        assert_eq!(
            read_reg(&mut apic, &mut client, ApicRegister::TIMER_CCR),
            100
        );
        assert_eq!(
            deliver(std::slice::from_mut(&mut apic), &mut client, 0x71),
            [0]
        );

        let set = LocalApicSet::builder().build();
        let mut apic = add_enabled(&set, 0, 0, &mut client);
        write_reg(
            &mut apic,
            &mut client,
            ApicRegister::LVT_TIMER,
            Lvt::new().with_vector(0x72).with_masked(true).into(),
        );
        write_reg(&mut apic, &mut client, ApicRegister::TIMER_ICR, 10);
        client.now_100ns = 200;
        assert_eq!(read_reg(&mut apic, &mut client, ApicRegister::TIMER_CCR), 0);
        assert_eq!(pending(&mut apic, &mut client), None);
    }

    #[test]
    fn save_restore_round_trips_guest_visible_state() {
        // Test: save an APIC with programmed registers, in-service and pending
        // interrupts, then restore it into a fresh APIC, and restore a saved
        // state whose APIC base is disabled.
        // Expected: the restored APIC saves identically and delivers and
        // completes the same interrupts (including the level-triggered EOI);
        // a disabled restore keeps the reset register state.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut apic = add_enabled(&set, 0, 0, &mut client);
        for (reg, value) in [
            (ApicRegister::DFR, 0x0fff_ffff),
            (ApicRegister::LDR, 0x0500_0000),
            (
                ApicRegister::LVT_TIMER,
                Lvt::new()
                    .with_vector(0x40)
                    .with_timer_mode(TimerMode::PERIODIC.0)
                    .into(),
            ),
            (ApicRegister::LVT_LINT0, 0x700),
            (ApicRegister::TIMER_DCR, 0x3),
            (ApicRegister::TIMER_ICR, 500),
        ] {
            write_reg(&mut apic, &mut client, reg, value);
        }
        send_xapic_ipi(
            &mut apic,
            &mut client,
            ipi(0x30, DeliveryMode::FIXED).with_xapic_mda(9),
        );
        fixed_msi(&set, 0, 0x45, true);
        assert_eq!(pending(&mut apic, &mut client), Some(0x45));
        apic.acknowledge_interrupt(0x45);
        fixed_msi(&set, 0, 0x61, false);
        fixed_msi(&set, 0, 0x32, false);
        let saved = apic.save();

        let set = LocalApicSet::builder().build();
        let mut restored = set.add_apic(&vp(0, 0), false);
        restored.restore(&saved).unwrap();
        assert_eq!(restored.save(), saved);
        assert_eq!(
            read_reg(&mut restored, &mut client, ApicRegister::LVT_LINT0),
            0x700
        );
        assert_eq!(
            deliver(std::slice::from_mut(&mut restored), &mut client, 0x61),
            [0]
        );
        assert!(client.eois.is_empty());
        write_reg(&mut restored, &mut client, ApicRegister::EOI, 0);
        assert_eq!(client.eois, [0x45]);
        assert_eq!(pending(&mut restored, &mut client), Some(0x32));

        let mut disabled = saved.clone();
        disabled.apic_base = apic_base(false);
        let set = LocalApicSet::builder().build();
        let mut restored = set.add_apic(&vp(0, 0), false);
        restored.restore(&disabled).unwrap();
        assert_eq!(restored.base_address(), None);
        restored
            .access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(true))
            .unwrap();
        assert_eq!(
            read_reg(&mut restored, &mut client, ApicRegister::SVR),
            0xff
        );
        assert_eq!(
            read_reg(&mut restored, &mut client, ApicRegister::LVT_LINT0),
            u32::from(Lvt::new().with_masked(true))
        );
        assert_eq!(pending(&mut restored, &mut client), None);
    }

    #[test]
    fn hyperv_apic_msrs() {
        // Test: the Hyper-V frequency, TPR, EOI, and ICR MSRs with and without
        // enlightenments enabled, and with the APIC disabled.
        // Expected: with enlightenments they report the timer frequency, map
        // TPR to CR8 with a range check, perform EOI, and send IPIs; without
        // them, or when misused, they fault.
        let set = LocalApicSet::builder().hyperv_enlightenments(true).build();
        let mut client = TestClient::default();
        let mut apics: Vec<_> = (0..2)
            .map(|i| add_enabled(&set, i, i, &mut client))
            .collect();
        let apic = &mut apics[0];

        let mut access = apic.access(&mut client);
        assert_eq!(
            access.msr_read(hvdef::HV_X64_MSR_APIC_FREQUENCY).unwrap(),
            set.frequency()
        );
        assert!(
            access
                .msr_write(hvdef::HV_X64_MSR_APIC_FREQUENCY, 1)
                .is_err()
        );
        access.msr_write(hvdef::HV_X64_MSR_TPR, 0x50).unwrap();
        assert_eq!(access.msr_read(hvdef::HV_X64_MSR_TPR).unwrap(), 0x50);
        assert!(access.msr_write(hvdef::HV_X64_MSR_TPR, 0x100).is_err());
        assert!(access.msr_read(hvdef::HV_X64_MSR_EOI).is_err());
        assert_eq!(client.cr8, 5);
        client.cr8 = 0;

        fixed_msi(&set, 0, 0x81, false);
        fixed_msi(&set, 0, 0x41, false);
        assert_eq!(pending(apic, &mut client), Some(0x81));
        apic.acknowledge_interrupt(0x81);
        assert_eq!(pending(apic, &mut client), None);
        apic.access(&mut client)
            .msr_write(hvdef::HV_X64_MSR_EOI, 0)
            .unwrap();
        assert!(!isr_bit_set(apic, &mut client, 0x81));
        assert_eq!(pending(apic, &mut client), Some(0x41));

        let icr = u64::from(ipi(0x90, DeliveryMode::FIXED).with_xapic_mda(1));
        apic.access(&mut client)
            .msr_write(hvdef::HV_X64_MSR_ICR, icr)
            .unwrap();
        assert_eq!(
            apic.access(&mut client)
                .msr_read(hvdef::HV_X64_MSR_ICR)
                .unwrap(),
            icr
        );
        assert_eq!(deliver(&mut apics, &mut client, 0x90), [1]);

        apics[1]
            .access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(false))
            .unwrap();
        let mut access = apics[1].access(&mut client);
        assert!(access.msr_write(hvdef::HV_X64_MSR_EOI, 0).is_err());
        assert!(access.msr_write(hvdef::HV_X64_MSR_ICR, icr).is_err());
        assert!(access.msr_read(hvdef::HV_X64_MSR_ICR).is_err());

        let set = LocalApicSet::builder().build();
        let mut apic = add_enabled(&set, 0, 0, &mut client);
        let mut access = apic.access(&mut client);
        for msr in [
            hvdef::HV_X64_MSR_APIC_FREQUENCY,
            hvdef::HV_X64_MSR_EOI,
            hvdef::HV_X64_MSR_ICR,
            hvdef::HV_X64_MSR_TPR,
        ] {
            assert!(matches!(access.msr_read(msr), Err(MsrError::Unknown)));
            assert!(matches!(access.msr_write(msr, 0), Err(MsrError::Unknown)));
        }
    }

    #[test]
    fn dfr_write_with_unknown_model_does_not_panic() {
        // Test: a guest writes the DFR with a model value other than flat
        // (0xF) or cluster (0x0), then keeps using the APIC.
        // Expected: the write does not panic and the APIC keeps delivering
        // interrupts.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut apic = add_enabled(&set, 0, 0, &mut client);
        write_reg(&mut apic, &mut client, ApicRegister::DFR, 0x5fff_ffff);
        fixed_msi(&set, 0, TEST_VECTOR, false);
        assert_eq!(pending(&mut apic, &mut client), Some(TEST_VECTOR));
    }

    // Test: A guest writes TPR with bits above bit 7 set, through xAPIC MMIO
    //       and through the x2APIC TPR MSR, then writes valid x2APIC values.
    // Expected: MMIO ignores reserved bits; the x2APIC MSR write faults
    //       without changing CR8; valid writes update only the priority.
    #[test]
    fn tpr_writes_handle_reserved_bits_by_mode() {
        let set = LocalApicSet::builder().x2apic_capable(true).build();
        let mut client = TestClient::default();
        let mut apic = add_enabled(&set, 0, 0, &mut client);
        write_reg(&mut apic, &mut client, ApicRegister::TPR, 0xffff_ff35);
        assert_eq!(client.cr8, 3);
        assert_eq!(read_reg(&mut apic, &mut client, ApicRegister::TPR), 0x30);

        enter_x2apic(&mut apic, &mut client);
        for value in [0x100, 0xffff_ff46, 0x1_0000_0046, 0x8000_0000_0000_0046] {
            assert!(
                matches!(
                    apic.access(&mut client)
                        .msr_write(ApicRegister::TPR.x2apic_msr(), value),
                    Err(MsrError::InvalidAccess)
                ),
                "value: {value:#x}"
            );
            assert_eq!(client.cr8, 3, "value: {value:#x}");
        }

        for (value, priority) in [(0, 0), (0xf, 0), (0x10, 1), (0x46, 4), (0xff, 0xf)] {
            apic.access(&mut client)
                .msr_write(ApicRegister::TPR.x2apic_msr(), value)
                .unwrap();
            assert_eq!(client.cr8, priority, "value: {value:#x}");
            assert_eq!(
                apic.access(&mut client)
                    .msr_read(ApicRegister::TPR.x2apic_msr())
                    .unwrap(),
                u64::from(priority << 4),
                "value: {value:#x}"
            );
        }
    }

    fn vectors(list: &[u8]) -> [u32; 8] {
        let mut bits = [0; 8];
        for &v in list {
            bits[v as usize / 32] |= 1 << (v % 32);
        }
        bits
    }

    /// Asserts `vector` is the next interrupt and acknowledges it, as the
    /// processor does when it injects the interrupt.
    fn inject(apic: &mut LocalApic, client: &mut TestClient, vector: u8) {
        assert_eq!(pending(apic, client), Some(vector));
        apic.acknowledge_interrupt(vector);
    }

    fn eoi(apic: &mut LocalApic, client: &mut TestClient) {
        write_reg(apic, client, ApicRegister::EOI, 0);
    }

    #[test]
    fn offload_round_trip_preserves_interrupt_state() {
        // Test: enable offload with one in-service level-triggered and one
        // pending interrupt, let "hardware" deliver the pending one, read
        // state back through a guest register read, then disable offload with
        // a new interrupt pending on the offload page.
        // Expected: each push hands over exactly the new IRR/ISR/TMR state,
        // an unchanged APIC pushes nothing, offload-page state is visible to
        // the guest, and after disabling every interrupt is delivered and
        // completed in priority order with the level EOI forwarded.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut apic = add_enabled(&set, 0, 0, &mut client);
        fixed_msi(&set, 0, 0x45, true);
        inject(&mut apic, &mut client, 0x45);
        fixed_msi(&set, 0, 0x61, false);
        assert_eq!(pending(&mut apic, &mut client), Some(0x61));

        apic.enable_offload();
        assert!(apic.is_offloaded());
        assert!(apic.can_offload_irr());
        let mut pushed = None;
        assert!(
            apic.push_to_offload(|irr, isr, tmr| pushed = Some((*irr, *isr, *tmr)))
                .is_ok()
        );
        assert_eq!(
            pushed.take(),
            Some((vectors(&[0x61]), vectors(&[0x45]), vectors(&[0x45])))
        );
        assert!(
            apic.push_to_offload(|_, _, _| panic!("nothing changed"))
                .is_ok()
        );

        client.offload_isr = vectors(&[0x45, 0x61]);
        assert!(isr_bit_set(&mut apic, &mut client, 0x45));
        assert!(isr_bit_set(&mut apic, &mut client, 0x61));
        assert!(
            apic.push_to_offload(|irr, isr, tmr| pushed = Some((*irr, *isr, *tmr)))
                .is_ok()
        );
        assert_eq!(
            pushed,
            Some(([0; 8], vectors(&[0x45, 0x61]), vectors(&[0x45])))
        );

        apic.disable_offload(&vectors(&[0x70]), &vectors(&[0x45, 0x61]));
        assert!(!apic.is_offloaded());
        inject(&mut apic, &mut client, 0x70);
        eoi(&mut apic, &mut client);
        eoi(&mut apic, &mut client);
        assert!(client.eois.is_empty());
        eoi(&mut apic, &mut client);
        assert_eq!(client.eois, [0x45]);
        assert_eq!(pending(&mut apic, &mut client), None);
    }

    #[test]
    fn offload_is_refused_when_unsafe() {
        // Test: try to push to offload with an auto-EOI interrupt pending,
        // and with the APIC software-disabled.
        // Expected: the auto-EOI push is refused until that interrupt is
        // delivered, and a software-disabled APIC neither pushes nor allows
        // setting IRR bits directly in the offload page.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut apic = add_enabled(&set, 0, 0, &mut client);
        set.synic_interrupt(VpIndex::new(0), 0x50, true, |_| {});
        assert_eq!(pending(&mut apic, &mut client), Some(0x50));

        apic.enable_offload();
        assert!(
            apic.push_to_offload(|_, _, _| panic!("pushed auto-EOI state"))
                .is_err()
        );
        apic.disable_offload(&[0; 8], &[0; 8]);
        inject(&mut apic, &mut client, 0x50);
        apic.enable_offload();
        assert!(apic.push_to_offload(|_, _, _| {}).is_ok());

        write_reg(&mut apic, &mut client, ApicRegister::SVR, 0xff);
        assert!(!apic.can_offload_irr());
        assert!(
            apic.push_to_offload(|_, _, _| panic!("pushed while disabled"))
                .is_ok()
        );
    }

    #[test]
    fn lazy_eoi_allowed_only_when_unambiguous() {
        // Test: check whether a lazy EOI is allowed for combinations of
        // pending, in-service, edge, level, and offloaded interrupts.
        // Expected: allowed only for a single edge-triggered interrupt that
        // is either the only pending one or the only one in service.
        fn lazy(setup: impl FnOnce(&LocalApicSet, &mut LocalApic, &mut TestClient)) -> bool {
            let set = LocalApicSet::builder().build();
            let mut client = TestClient::default();
            let mut apic = add_enabled(&set, 0, 0, &mut client);
            setup(&set, &mut apic, &mut client);
            apic.is_lazy_eoi_pending()
        }

        assert!(!lazy(|_, _, _| {}), "nothing pending");
        assert!(
            lazy(|set, apic, client| {
                fixed_msi(set, 0, 0x60, false);
                pending(apic, client);
            }),
            "one pending edge"
        );
        assert!(
            lazy(|set, apic, client| {
                fixed_msi(set, 0, 0x60, false);
                inject(apic, client, 0x60);
            }),
            "one in-service edge"
        );
        assert!(
            !lazy(|set, apic, client| {
                fixed_msi(set, 0, 0x40, false);
                inject(apic, client, 0x40);
                fixed_msi(set, 0, 0x60, false);
                pending(apic, client);
            }),
            "higher pending over in-service"
        );
        assert!(
            !lazy(|set, apic, client| {
                fixed_msi(set, 0, 0x60, false);
                inject(apic, client, 0x60);
                fixed_msi(set, 0, 0x40, false);
                pending(apic, client);
            }),
            "lower pending under in-service"
        );
        assert!(
            !lazy(|set, apic, client| {
                fixed_msi(set, 0, 0x60, false);
                fixed_msi(set, 0, 0x40, false);
                pending(apic, client);
            }),
            "two pending"
        );
        assert!(
            !lazy(|set, apic, client| {
                fixed_msi(set, 0, 0x60, true);
                pending(apic, client);
            }),
            "pending level"
        );
        assert!(
            !lazy(|set, apic, client| {
                fixed_msi(set, 0, 0x60, true);
                inject(apic, client, 0x60);
            }),
            "in-service level"
        );
        assert!(
            !lazy(|set, apic, client| {
                fixed_msi(set, 0, 0x60, false);
                pending(apic, client);
                apic.enable_offload();
            }),
            "offloaded"
        );
    }

    #[test]
    fn lazy_eoi_completes_the_in_service_interrupt() {
        // Test: deliver an edge-triggered interrupt and complete it with a
        // lazy EOI instead of an EOI register write.
        // Expected: the interrupt leaves service without notifying the
        // IO-APIC, and a later lower-priority interrupt is deliverable.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut apic = add_enabled(&set, 0, 0, &mut client);
        fixed_msi(&set, 0, 0x60, false);
        inject(&mut apic, &mut client, 0x60);
        assert!(apic.is_lazy_eoi_pending());

        apic.access(&mut client).lazy_eoi();
        assert!(!isr_bit_set(&mut apic, &mut client, 0x60));
        assert!(client.eois.is_empty());
        fixed_msi(&set, 0, 0x50, false);
        assert_eq!(pending(&mut apic, &mut client), Some(0x50));
    }

    #[test]
    fn local_fixed_interrupt_fast_path() {
        // Test: request interrupts through the local fast path, including a
        // reserved vector and a vector last delivered as level-triggered, and
        // while the APIC is software- or hardware-disabled.
        // Expected: valid vectors become pending as edge-triggered (no IO-APIC
        // EOI), reserved vectors are ignored, and nothing is queued while the
        // APIC is disabled.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut apic = add_enabled(&set, 0, 0, &mut client);
        fixed_msi(&set, 0, 0x61, true);
        inject(&mut apic, &mut client, 0x61);
        eoi(&mut apic, &mut client);
        assert_eq!(client.eois, [0x61]);
        assert!(tmr_bit_set(&mut apic, &mut client, 0x61));

        apic.request_fixed_interrupts(vectors(&[5, 20, 0x61]));
        assert!(!tmr_bit_set(&mut apic, &mut client, 0x61));
        inject(&mut apic, &mut client, 0x61);
        eoi(&mut apic, &mut client);
        assert_eq!(client.eois, [0x61]);
        inject(&mut apic, &mut client, 20);
        eoi(&mut apic, &mut client);
        assert_eq!(pending(&mut apic, &mut client), None);

        write_reg(&mut apic, &mut client, ApicRegister::SVR, 0xff);
        apic.request_fixed_interrupts(vectors(&[0x70]));
        software_enable(&mut apic, &mut client);
        assert_eq!(pending(&mut apic, &mut client), None);

        apic.access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(false))
            .unwrap();
        apic.request_fixed_interrupts(vectors(&[0x71]));
        apic.access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(true))
            .unwrap();
        software_enable(&mut apic, &mut client);
        assert_eq!(pending(&mut apic, &mut client), None);
    }

    #[test]
    fn logical_and_msi_broadcasts_reach_all_apics() {
        // Test: logical-destination MSIs, physical broadcast MSIs, an xAPIC
        // cluster-mode logical broadcast IPI, and an x2APIC logical broadcast
        // IPI.
        // Expected: the logical MSI reaches the APICs whose logical IDs match,
        // and every broadcast reaches every APIC, including the sender.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut apics: Vec<_> = (0..3)
            .map(|i| add_enabled(&set, i, i, &mut client))
            .collect();
        for (apic, ldr) in apics.iter_mut().zip([0x01, 0x02, 0x04]) {
            write_reg(apic, &mut client, ApicRegister::LDR, ldr << 24);
        }
        assert_eq!(
            msi(&set, 0x05, true, 0x60, DeliveryMode::FIXED, false),
            [0, 2]
        );
        assert_eq!(deliver(&mut apics, &mut client, 0x60), [0, 2]);
        msi(&set, 0xff, false, 0x61, DeliveryMode::FIXED, false);
        assert_eq!(deliver(&mut apics, &mut client, 0x61), [0, 1, 2]);

        for apic in &mut apics {
            write_reg(apic, &mut client, ApicRegister::DFR, 0x0fff_ffff);
        }
        send_xapic_ipi(
            &mut apics[0],
            &mut client,
            ipi(0x62, DeliveryMode::FIXED)
                .with_destination_mode_logical(true)
                .with_xapic_mda(0xff),
        );
        assert_eq!(deliver(&mut apics, &mut client, 0x62), [0, 1, 2]);

        let set = LocalApicSet::builder().x2apic_capable(true).build();
        let mut apics: Vec<_> = (0..2)
            .map(|i| {
                let mut apic = add_enabled(&set, i, i, &mut client);
                enter_x2apic(&mut apic, &mut client);
                apic
            })
            .collect();
        send_x2apic_ipi(
            &mut apics[0],
            &mut client,
            ipi(0x63, DeliveryMode::FIXED)
                .with_destination_mode_logical(true)
                .with_x2apic_mda(!0),
        );
        assert_eq!(deliver(&mut apics, &mut client, 0x63), [0, 1]);
    }

    #[test]
    fn interrupt_delivery_edge_cases() {
        // Test: lowest-priority logical IPIs with all targets enabled and
        // with the first target software-disabled, SMI and remote-read IPIs,
        // a level-triggered LINT pulse, and synic interrupts with and without
        // auto-EOI.
        // Expected: lowest priority picks the first software-enabled target,
        // unsupported IPI modes and level LINT pulses are dropped, and an
        // auto-EOI interrupt never enters service.
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut apics: Vec<_> = (0..3)
            .map(|i| add_enabled(&set, i, i, &mut client))
            .collect();
        write_reg(&mut apics[1], &mut client, ApicRegister::LDR, 0x02 << 24);
        write_reg(&mut apics[2], &mut client, ApicRegister::LDR, 0x04 << 24);
        let lowest = |vector| {
            ipi(vector, DeliveryMode::LOWEST_PRIORITY)
                .with_destination_mode_logical(true)
                .with_xapic_mda(0x06)
        };
        send_xapic_ipi(&mut apics[0], &mut client, lowest(0x58));
        assert_eq!(deliver(&mut apics, &mut client, 0x58), [1]);
        write_reg(&mut apics[1], &mut client, ApicRegister::SVR, 0xff);
        send_xapic_ipi(&mut apics[0], &mut client, lowest(0x59));
        assert_eq!(deliver(&mut apics, &mut client, 0x59), [2]);

        client.wakes.clear();
        for mode in [DeliveryMode::SMI, DeliveryMode::REMOTE_READ] {
            send_xapic_ipi(
                &mut apics[0],
                &mut client,
                ipi(0x5a, mode).with_xapic_mda(2),
            );
        }
        assert!(client.wakes.is_empty());
        let work = apics[2].flush();
        assert!(!work.nmi && !work.init && !work.extint && work.sipi.is_none());
        assert_eq!(pending(&mut apics[2], &mut client), None);

        write_reg(
            &mut apics[2],
            &mut client,
            ApicRegister::LVT_LINT0,
            0x5b | (1 << 15),
        );
        set.lint(VpIndex::new(2), 0, |_| panic!("level lint woke a VP"));
        assert_eq!(pending(&mut apics[2], &mut client), None);

        set.synic_interrupt(VpIndex::new(2), 0x5c, true, |_| {});
        inject(&mut apics[2], &mut client, 0x5c);
        assert!(!isr_bit_set(&mut apics[2], &mut client, 0x5c));
        assert_eq!(read_reg(&mut apics[2], &mut client, ApicRegister::PPR), 0);
        set.synic_interrupt(VpIndex::new(2), 0x5d, false, |_| {});
        inject(&mut apics[2], &mut client, 0x5d);
        assert!(isr_bit_set(&mut apics[2], &mut client, 0x5d));
    }

    #[pal_async::async_test]
    async fn scan_reports_work_and_new_interrupts(driver: pal_async::DefaultDriver) {
        // Test: scan a disabled APIC, then an enabled one with INIT/NMI work,
        // an external MSI, a self-IPI, an armed timer, and offload enabled.
        // Expected: a disabled APIC reports nothing; work is reported once;
        // external interrupts are collected only when the caller asks to scan
        // IRR, while self-IPIs are always collected; the timer deadline is
        // handed to the VM time source; offload suppresses interrupt reports.
        let keeper = vmcore::vmtime::VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let mut vmtime = keeper
            .builder()
            .build(&driver)
            .await
            .unwrap()
            .access("apic");
        let set = LocalApicSet::builder().build();
        let mut client = TestClient::default();
        let mut sender = add_enabled(&set, 0, 0, &mut client);
        let mut target = add_enabled(&set, 1, 1, &mut client);

        target
            .access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(false))
            .unwrap();
        let work = target.scan(&mut vmtime, true);
        assert!(!work.nmi && !work.init && work.interrupt.is_none());
        target
            .access(&mut client)
            .msr_write(X86X_MSR_APIC_BASE, apic_base(true))
            .unwrap();
        software_enable(&mut target, &mut client);

        for mode in [DeliveryMode::INIT, DeliveryMode::NMI] {
            send_xapic_ipi(&mut sender, &mut client, ipi(0, mode).with_xapic_mda(1));
        }
        fixed_msi(&set, 1, 0x60, false);
        let work = target.scan(&mut vmtime, false);
        assert!(work.init && work.nmi);
        assert_eq!(work.interrupt, None);
        let work = target.scan(&mut vmtime, true);
        assert!(!work.init && !work.nmi);
        assert_eq!(work.interrupt, Some(0x60));

        send_xapic_ipi(
            &mut target,
            &mut client,
            ipi(0x70, DeliveryMode::FIXED).with_destination_shorthand(DestinationShorthand::SELF.0),
        );
        assert_eq!(target.scan(&mut vmtime, false).interrupt, Some(0x70));

        write_reg(&mut target, &mut client, ApicRegister::LVT_TIMER, 0x40);
        write_reg(&mut target, &mut client, ApicRegister::TIMER_ICR, 1000);
        target.scan(&mut vmtime, false);
        // 1000 counts at the default divide-by-2 is 2000 ticks of 5ns.
        assert_eq!(vmtime.get_timeout(), Some(VmTime::from_100ns(100)));

        target.enable_offload();
        fixed_msi(&set, 1, 0x80, false);
        assert_eq!(target.scan(&mut vmtime, true).interrupt, None);
    }

    #[test]
    fn dfr_with_reserved_model_is_ignored() {
        // Test: a guest writes the DFR with a reserved model value in flat and
        // in cluster mode, and a saved state with such a DFR is restored.
        // Expected: nothing panics; the guest write leaves the current mode in
        // place, and the restore falls back to flat mode.
        const DFR_ADDR: u64 = ((APIC_BASE_PAGE as u64) << 12) | 0xe0;
        fn read_dfr(apic: &mut LocalApic, client: &mut TestClient) -> u32 {
            let mut data = [0; 4];
            apic.access(client).mmio_read(DFR_ADDR, &mut data);
            u32::from_ne_bytes(data)
        }

        let (_set, mut apic) = new_apic();
        let mut client = TestClient::default();
        for mode in [Dfr::FLAT_MODE, Dfr::CLUSTERED_MODE] {
            apic.access(&mut client)
                .mmio_write(DFR_ADDR, &mode.0.to_ne_bytes());
            apic.access(&mut client)
                .mmio_write(DFR_ADDR, &0x5fff_ffffu32.to_ne_bytes());
            assert_eq!(read_dfr(&mut apic, &mut client), mode.0);
            // A high-byte write reaches the model field too.
            apic.access(&mut client).mmio_write(DFR_ADDR + 3, &[0x70]);
            assert_eq!(read_dfr(&mut apic, &mut client), mode.0);
        }

        let mut state = apic.save();
        state.registers[ApicRegister::DFR.0 as usize] = 0x5fff_ffff;
        let (_set, mut restored) = new_apic();
        restored.restore(&state).unwrap();
        assert_eq!(read_dfr(&mut restored, &mut client), Dfr::FLAT_MODE.0);
    }
}

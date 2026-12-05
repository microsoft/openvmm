// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A very incomplete implementation of ARM GICv3.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

pub use gicd::Distributor;
pub use gicr::Redistributor;

use aarch64defs::SystemReg;
use inspect::Inspect;

const IDLE_PRIORITY: u8 = 0xff;
const SPURIOUS_INTID: u32 = 1023;
/// INTIDs 1020..=1023 are special and are never activated or deactivated.
const FIRST_SPECIAL_INTID: u32 = 1020;

/// The number of implemented priority bits, reported via
/// `ICC_CTLR_EL1.PRIbits`. The low bits of every priority are RAZ/WI.
///
/// The guest can change one bit fewer; see [`priority_from_guest`].
const PRIORITY_BITS: u32 = 5;
const PRIORITY_MASK: u8 = !0 << (8 - PRIORITY_BITS);
/// The minimum binary point values for the implemented priority bits.
const MIN_BPR0: u8 = 7 - PRIORITY_BITS as u8;
const MIN_BPR1: u8 = MIN_BPR0 + 1;

/// Returns the INTIDs of the set bits of interrupt word `index`, highest first.
fn intids(index: usize, mut bits: u32) -> impl Iterator<Item = u32> {
    std::iter::from_fn(move || {
        let bit = bits.highest_one()?;
        bits &= !(1 << bit);
        Some(index as u32 * 32 + bit)
    })
}

/// Returns the highest-priority (numerically lowest) of `intids`, along with
/// its priority. Priority ties go to the first one yielded.
fn highest_priority(priority: &[u8], intids: impl IntoIterator<Item = u32>) -> Option<(u32, u8)> {
    intids
        .into_iter()
        .map(|intid| (intid, priority[intid as usize]))
        .min_by_key(|&(_, priority)| priority)
}

/// Converts a priority that the guest writes into the one the GIC holds.
///
/// The guest makes Non-secure accesses to a GIC with two Security states, so
/// it works with the Non-secure half of the priority range, shifted left by
/// one bit. Guests depend on the whole view being consistent: Linux writes
/// the lowest implemented bit to `ICC_PMR_EL1` and, if it reads back set,
/// takes the priority mask to be unshifted and shifts the priorities it
/// programs into the distributor to compensate.
const fn priority_from_guest(value: u8) -> u8 {
    (0x80 | (value >> 1)) & PRIORITY_MASK
}

/// The priority of an interrupt until the guest programs one: zero, the
/// highest priority, in the guest's view.
const RESET_PRIORITY: u8 = priority_from_guest(0);

/// Converts a priority that the GIC holds into the one the guest reads.
fn priority_to_guest(priority: u8) -> u8 {
    (priority & PRIORITY_MASK) << 1
}

/// Handles a byte or word read of `IPRIORITYR` starting at `first_intid`.
fn read_priorities(priority: &[u8], first_intid: usize, data: &mut [u8]) {
    match priority.get(first_intid..first_intid + data.len()) {
        Some(priority) => {
            for (data, &priority) in data.iter_mut().zip(priority) {
                *data = priority_to_guest(priority);
            }
        }
        None => data.fill(0),
    }
}

/// Handles a byte or word write of `IPRIORITYR` starting at `first_intid`.
fn write_priorities(priority: &mut [u8], first_intid: usize, data: &[u8]) {
    if let Some(priority) = priority.get_mut(first_intid..first_intid + data.len()) {
        for (priority, &value) in priority.iter_mut().zip(data) {
            *priority = priority_from_guest(value);
        }
    }
}

/// The GICv3 CPU interface (`ICC_*_EL1`) state of one VP.
///
/// Only the owning VP accesses this state, through system register traps.
/// Per-group state is indexed by `group1 as usize`. Priorities are the ones
/// the GIC holds, not the guest's view of them; see [`priority_from_guest`].
#[derive(Debug, Inspect)]
struct CpuInterface {
    #[inspect(hex)]
    pmr: u8,
    #[inspect(iter_by_index)]
    bpr: [u8; 2],
    cbpr: bool,
    eoi_mode: bool,
    #[inspect(iter_by_index)]
    igrpen: [bool; 2],
    /// The active priorities (`ICC_AP0R0_EL1` and `ICC_AP1R0_EL1`): bit `n`
    /// is set while group priority `n << (8 - PRIORITY_BITS)` is active.
    #[inspect(hex, iter_by_index)]
    apr: [u32; 2],
}

impl CpuInterface {
    fn new() -> Self {
        Self {
            // Leave interrupts unmasked and both groups enabled so that guests
            // that never program the CPU interface still receive interrupts.
            pmr: IDLE_PRIORITY,
            bpr: [MIN_BPR0, MIN_BPR1],
            cbpr: false,
            eoi_mode: false,
            igrpen: [true, true],
            apr: [0, 0],
        }
    }

    /// Returns the mask selecting the group priority field, which decides
    /// preemption, of the priority of an interrupt in `group1`'s group.
    fn group_priority_mask(&self, group1: bool) -> u8 {
        let shift = if group1 && !self.cbpr {
            self.bpr[1]
        } else {
            self.bpr[0] + 1
        };
        (!0u8).checked_shl(shift.into()).unwrap_or(0)
    }

    /// Returns the highest active group priority, if any.
    fn running_priority(&self) -> Option<u8> {
        let bit = (self.apr[0] | self.apr[1]).lowest_one()?;
        Some((bit << (8 - PRIORITY_BITS)) as u8)
    }

    /// Returns whether an interrupt of `priority` in `group1`'s group passes
    /// the priority mask and can preempt the running priority.
    fn can_signal(&self, group1: bool, priority: u8) -> bool {
        let mask = self.group_priority_mask(group1);
        priority < self.pmr
            && self
                .running_priority()
                .is_none_or(|rpr| priority & mask < rpr & mask)
    }

    /// Marks the group priority of an acknowledged interrupt as active.
    fn activate(&mut self, group1: bool, priority: u8) {
        let group_priority = priority & self.group_priority_mask(group1);
        self.apr[group1 as usize] |= 1 << (group_priority >> (8 - PRIORITY_BITS));
    }

    /// Drops the running priority of `group1`'s group, as an EOI does.
    fn drop_priority(&mut self, group1: bool) {
        let apr = &mut self.apr[group1 as usize];
        *apr &= apr.wrapping_sub(1);
    }

    fn read(&self, reg: SystemReg) -> Option<u64> {
        let v = match reg {
            SystemReg::ICC_RPR_EL1 => self
                .running_priority()
                .map_or(IDLE_PRIORITY, priority_to_guest)
                .into(),
            SystemReg::ICC_PMR_EL1 => priority_to_guest(self.pmr).into(),
            SystemReg::ICC_BPR0_EL1 => self.bpr[0].into(),
            SystemReg::ICC_BPR1_EL1 => u64::from(if self.cbpr {
                (self.bpr[0] + 1).min(7)
            } else {
                self.bpr[1]
            }),
            SystemReg::ICC_CTLR_EL1 => {
                // PRIbits, A3V = 1, EOImode, and CBPR.
                (u64::from(PRIORITY_BITS - 1) << 8)
                    | (1 << 15)
                    | (u64::from(self.eoi_mode) << 1)
                    | u64::from(self.cbpr)
            }
            SystemReg::ICC_IGRPEN0_EL1 => self.igrpen[0].into(),
            SystemReg::ICC_IGRPEN1_EL1 => self.igrpen[1].into(),
            SystemReg::ICC_AP0R0_EL1 => self.apr[0].into(),
            SystemReg::ICC_AP1R0_EL1 => self.apr[1].into(),
            SystemReg::ICC_SRE_EL1 => 0x7,
            _ => return None,
        };
        Some(v)
    }

    fn write(&mut self, reg: SystemReg, value: u64) -> bool {
        match reg {
            SystemReg::ICC_PMR_EL1 => self.pmr = priority_from_guest(value as u8),
            SystemReg::ICC_BPR0_EL1 => self.bpr[0] = (value as u8 & 7).max(MIN_BPR0),
            SystemReg::ICC_BPR1_EL1 => {
                // While CBPR is set, ICC_BPR0_EL1 controls both groups.
                if !self.cbpr {
                    self.bpr[1] = (value as u8 & 7).max(MIN_BPR1);
                }
            }
            SystemReg::ICC_CTLR_EL1 => {
                self.cbpr = value & 1 != 0;
                self.eoi_mode = value & 2 != 0;
            }
            SystemReg::ICC_IGRPEN0_EL1 => self.igrpen[0] = value & 1 != 0,
            SystemReg::ICC_IGRPEN1_EL1 => self.igrpen[1] = value & 1 != 0,
            SystemReg::ICC_AP0R0_EL1 => self.apr[0] = value as u32,
            SystemReg::ICC_AP1R0_EL1 => self.apr[1] = value as u32,
            SystemReg::ICC_SRE_EL1 => {}
            _ => return false,
        }
        true
    }
}

mod gicd {
    use super::FIRST_SPECIAL_INTID;
    use super::RESET_PRIORITY;
    use super::Redistributor;
    use super::SPURIOUS_INTID;
    use super::gicr::SharedState;
    use super::highest_priority;
    use super::intids;
    use super::read_priorities;
    use super::write_priorities;
    use aarch64defs::MpidrEl1;
    use aarch64defs::SystemReg;
    use aarch64defs::gic::GicdCtlr;
    use aarch64defs::gic::GicdRegister;
    use aarch64defs::gic::GicdTyper;
    use aarch64defs::gic::GicdTyper2;
    use aarch64defs::gic::GicrSgi;
    use inspect::Inspect;
    use memory_range::MemoryRange;
    use parking_lot::Mutex;
    use parking_lot::MutexGuard;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use vm_topology::processor::VpIndex;

    #[derive(Debug, Inspect)]
    pub struct Distributor {
        state: Mutex<DistributorState>,
        max_spi_intid: u32,
        #[inspect(skip)]
        gicr: Vec<Arc<SharedState>>,
        gicd_range: MemoryRange,
        gicr_range: MemoryRange,
    }

    #[derive(Debug, Inspect)]
    struct DistributorState {
        /// The pending latch of each SPI: set by an edge on its line or by
        /// the guest, and cleared when the SPI is acknowledged or by the
        /// guest.
        #[inspect(iter_by_index)]
        latch: Vec<u32>,
        /// The level of each SPI's interrupt line, as `set_pending` last set
        /// it.
        #[inspect(iter_by_index)]
        line: Vec<u32>,
        /// The level-triggered SPIs, decoded from `cfg`.
        #[inspect(iter_by_index)]
        level: Vec<u32>,
        #[inspect(iter_by_index)]
        active: Vec<u32>,
        #[inspect(iter_by_index)]
        enable: Vec<u32>,
        #[inspect(iter_by_index)]
        cfg: Vec<u32>,
        /// Indexed by INTID; the SGI and PPI entries are unused. As held by
        /// the GIC; see [`super::priority_from_guest`].
        #[inspect(iter_by_index)]
        priority: Vec<u8>,
        #[inspect(iter_by_index)]
        route: Vec<u64>,
        /// The VP index each SPI targets, decoded from `route`.
        #[inspect(iter_by_index)]
        target: Vec<u32>,
        enable_grp0: bool,
        enable_grp1: bool,
    }

    impl DistributorState {
        /// Returns the pending SPIs in word `i`: those whose latch is set,
        /// and the level-triggered ones whose line is asserted.
        fn pending(&self, i: usize) -> u32 {
            self.latch[i] | (self.line[i] & self.level[i])
        }

        /// Returns the pending, enabled, inactive SPIs in word `i`.
        fn deliverable(&self, i: usize) -> u32 {
            self.pending(i) & !self.active[i] & self.enable[i]
        }

        /// Returns the highest-priority pending, enabled, inactive SPI that
        /// targets VP `vp`.
        fn best_pending(&self, vp: usize) -> Option<(u32, u8)> {
            highest_priority(
                &self.priority,
                (1..self.latch.len())
                    .rev()
                    .flat_map(|i| intids(i, self.deliverable(i)))
                    .filter(|&intid| self.target[intid as usize] as usize == vp),
            )
        }
    }

    impl Distributor {
        /// Creates a distributor for `max_spis` SPIs, which follow the 32
        /// SGIs and PPIs: a multiple of 32 from 32 through 960, which keeps
        /// the SPIs below the special INTIDs.
        pub fn new(gicd_base: u64, gicr_range: MemoryRange, max_spis: u32) -> Self {
            assert!(
                max_spis.is_multiple_of(32) && (32..=960).contains(&max_spis),
                "invalid GIC SPI count {max_spis}"
            );
            let n = (32 + max_spis) as usize / 32;
            Self {
                state: Mutex::new(DistributorState {
                    latch: vec![0; n],
                    line: vec![0; n],
                    // Interrupts are level-triggered until configured.
                    level: vec![!0; n],
                    active: vec![0; n],
                    enable: vec![0; n],
                    cfg: vec![0; n * 2],
                    priority: vec![RESET_PRIORITY; n * 32],
                    route: vec![0; n * 64],
                    target: vec![0; n * 32],
                    enable_grp0: false,
                    enable_grp1: false,
                }),
                max_spi_intid: 32 + max_spis - 1,
                gicr: Default::default(),
                gicd_range: MemoryRange::new(
                    gicd_base..gicd_base + aarch64defs::GIC_DISTRIBUTOR_SIZE,
                ),
                gicr_range,
            }
        }

        pub fn add_redistributor(&mut self, mpidr: u64, last: bool) -> Redistributor {
            let mpidr = mpidr & u64::from(MpidrEl1::AFFINITY_MASK);
            let (gicr, state) = Redistributor::new(self.gicr.len(), mpidr, last);
            self.gicr.push(state);
            assert!(
                (self.gicr.len() as u64)
                    <= self.gicr_range.len() / aarch64defs::GIC_REDISTRIBUTOR_SIZE
            );
            gicr
        }

        pub fn raise_ppi(&self, vp: VpIndex, intid: u32) -> bool {
            if let Some(gicr) = self.gicr.get(vp.index() as usize) {
                gicr.raise(intid)
            } else {
                false
            }
        }

        /// Sets the level of SPI `intid`'s interrupt line: asserting it makes
        /// the SPI pending, and deasserting it makes a level-triggered SPI no
        /// longer pending unless the guest made it so. Returns the index of
        /// the VP to wake, if the SPI became deliverable.
        pub fn set_pending(&self, intid: u32, asserted: bool) -> Option<usize> {
            if !(32..=self.max_spi_intid).contains(&intid) {
                tracelimit::warn_ratelimited!(intid, "ignoring out-of-range SPI");
                return None;
            }
            let mut state = self.state.lock();
            let word = intid as usize / 32;
            let mask = 1 << (intid % 32);
            let was_pending = state.pending(word) & mask != 0;
            if asserted {
                state.line[word] |= mask;
                // Each assertion of an edge-triggered SPI is an edge.
                let edge = mask & !state.level[word];
                state.latch[word] |= edge;
            } else {
                state.line[word] &= !mask;
            }
            let pending = state.pending(word) & mask != 0;
            if was_pending != pending {
                tracing::debug!(intid, pending, "set pending");
            }
            if was_pending || !pending {
                // The target of an SPI that was already pending was notified
                // when it became deliverable.
                return None;
            }
            self.notify_if_deliverable(&state, intid)
        }

        /// Records that SPI `intid` may be deliverable to its target VP and
        /// returns that VP's index. Called with the distributor locked.
        fn notify(&self, state: &DistributorState, intid: u32) -> usize {
            let vp = state.target[intid as usize] as usize;
            self.gicr[vp].spi_hint.store(true, Ordering::Release);
            vp
        }

        /// Calls [`Self::notify`] for SPI `intid` if it is deliverable.
        fn notify_if_deliverable(&self, state: &DistributorState, intid: u32) -> Option<usize> {
            let deliverable = state.deliverable(intid as usize / 32) & (1 << (intid % 32)) != 0;
            deliverable.then(|| self.notify(state, intid))
        }

        /// Records every deliverable SPI with its target VP, and calls `wake`
        /// once for each of those VPs.
        fn notify_deliverable(&self, mut wake: impl FnMut(usize)) {
            let mut vps = Vec::new();
            {
                let state = self.state.lock();
                for i in 1..state.latch.len() {
                    for intid in intids(i, state.deliverable(i)) {
                        vps.push(self.notify(&state, intid));
                    }
                }
            }
            vps.sort_unstable();
            vps.dedup();
            vps.into_iter().for_each(&mut wake);
        }

        /// Returns the highest-priority SPI deliverable to `gicr`'s VP and
        /// its priority, along with the SPI state, still locked.
        ///
        /// The per-VP hint is only set and cleared with the distributor locked,
        /// so clearing it when no SPI targets the VP cannot lose one; VPs with
        /// no SPIs pending skip the lock entirely.
        fn best_spi(
            &self,
            gicr: &Redistributor,
        ) -> Option<(MutexGuard<'_, DistributorState>, (u32, u8))> {
            if !gicr.shared.spi_hint.load(Ordering::Acquire) {
                return None;
            }
            let state = self.state.lock();
            let Some(best) = state.best_pending(gicr.index) else {
                gicr.shared.spi_hint.store(false, Ordering::Relaxed);
                return None;
            };
            Some((state, best))
        }

        /// Returns the index of the VP whose affinity matches `route`, or VP 0
        /// if none does.
        fn route_target(&self, route: u64) -> u32 {
            self.gicr
                .iter()
                .position(|gicr| u64::from(gicr.mpidr) == route)
                .unwrap_or(0) as u32
        }

        /// Returns the highest-priority pending interrupt in `group1`'s group
        /// for `gicr`'s CPU interface, regardless of priority masking: either
        /// one of its SGIs and PPIs, or `spi`, the best SPI deliverable to it.
        ///
        /// The guest sees the Non-secure view of a GIC with two Security
        /// states, in which every interrupt it can configure is Group 1.
        fn highest_pending(
            gicr: &Redistributor,
            spi: Option<(u32, u8)>,
            group1: bool,
        ) -> Option<(u32, u8)> {
            if !group1 || !gicr.cpu.igrpen[1] {
                return None;
            }
            // `min_by_key` returns the first minimum, so SGIs and PPIs win
            // priority ties.
            [gicr.best_pending(), spi]
                .into_iter()
                .flatten()
                .min_by_key(|&(_, priority)| priority)
        }

        /// Returns whether to signal an IRQ to `gicr`'s VP.
        pub fn irq_pending(&self, gicr: &Redistributor) -> bool {
            let spi = self.best_spi(gicr).map(|(_, spi)| spi);
            Self::highest_pending(gicr, spi, true)
                .is_some_and(|(_, priority)| gicr.cpu.can_signal(true, priority))
        }

        fn ack(&self, gicr: &mut Redistributor, group1: bool) -> u32 {
            // Keep the SPI state locked until the acknowledged SPI is active.
            let mut spi = self.best_spi(gicr);
            let Some((intid, priority)) =
                Self::highest_pending(gicr, spi.as_ref().map(|&(_, spi)| spi), group1)
                    .filter(|&(_, priority)| gicr.cpu.can_signal(group1, priority))
            else {
                return SPURIOUS_INTID;
            };
            if intid < 32 {
                gicr.activate(intid);
            } else {
                let (state, _) = spi
                    .as_mut()
                    .expect("SPIs are only selected with the lock held");
                let word = intid as usize / 32;
                let mask = 1 << (intid % 32);
                // The acknowledge takes the latch. An asserted
                // level-triggered SPI stays pending, and so is signaled again
                // once it is deactivated.
                state.latch[word] &= !mask;
                state.active[word] |= mask;
                tracing::debug!(intid, "gicd ack");
            }
            gicr.cpu.activate(group1, priority);
            intid
        }

        fn hppir(&self, gicr: &Redistributor, group1: bool) -> u32 {
            let spi = self.best_spi(gicr).map(|(_, spi)| spi);
            Self::highest_pending(gicr, spi, group1).map_or(SPURIOUS_INTID, |(intid, _)| intid)
        }

        fn eoi(&self, gicr: &mut Redistributor, group1: bool, intid: u32) -> Option<usize> {
            if intid >= FIRST_SPECIAL_INTID {
                return None;
            }
            gicr.cpu.drop_priority(group1);
            if gicr.cpu.eoi_mode {
                return None;
            }
            self.deactivate(gicr, intid)
        }

        /// Deactivates `intid`. Any CPU interface may deactivate an SPI.
        ///
        /// Returns the VP to wake if the SPI is still pending and so becomes
        /// deliverable again.
        fn deactivate(&self, gicr: &Redistributor, intid: u32) -> Option<usize> {
            if intid >= FIRST_SPECIAL_INTID {
                return None;
            }
            if intid < 32 {
                gicr.deactivate(intid);
                return None;
            }
            if intid > self.max_spi_intid {
                return None;
            }
            tracing::debug!(intid, "gicd deactivate");
            let mut state = self.state.lock();
            state.active[intid as usize / 32] &= !(1 << (intid % 32));
            self.notify_if_deliverable(&state, intid)
        }

        pub fn write_sysreg(
            &self,
            gicr: &mut Redistributor,
            reg: SystemReg,
            value: u64,
            mut wake: impl FnMut(usize),
        ) -> bool {
            let woken = match reg {
                SystemReg::ICC_EOIR0_EL1 => self.eoi(gicr, false, value as u32),
                SystemReg::ICC_EOIR1_EL1 => self.eoi(gicr, true, value as u32),
                // DIR only deactivates when EOI is split from deactivation.
                SystemReg::ICC_DIR_EL1 if gicr.cpu.eoi_mode => self.deactivate(gicr, value as u32),
                SystemReg::ICC_DIR_EL1 => None,
                SystemReg::ICC_SGI0R_EL1 | SystemReg::ICC_SGI1R_EL1 => {
                    self.sgi(gicr, value, &mut wake);
                    None
                }
                _ => return gicr.cpu.write(reg, value),
            };
            if let Some(vp) = woken {
                wake(vp);
            }
            true
        }

        fn sgi(&self, this: &Redistributor, value: u64, mut wake: impl FnMut(usize)) {
            let value = GicrSgi::from(value);
            for (index, gicr) in self.gicr.iter().enumerate() {
                if (value.irm() && !Arc::ptr_eq(&this.shared, gicr))
                    || (!value.irm()
                        && gicr.mpidr.aff3() == value.aff3()
                        && gicr.mpidr.aff2() == value.aff2()
                        && gicr.mpidr.aff1() == value.aff1()
                        && (1 << gicr.mpidr.aff0()) & value.target_list() != 0)
                {
                    if gicr.raise(value.intid()) {
                        wake(index);
                    }
                }
            }
        }

        pub fn read_sysreg(&self, gicr: &mut Redistributor, reg: SystemReg) -> Option<u64> {
            let v = match reg {
                SystemReg::ICC_IAR0_EL1 => self.ack(gicr, false).into(),
                SystemReg::ICC_IAR1_EL1 => self.ack(gicr, true).into(),
                SystemReg::ICC_HPPIR0_EL1 => self.hppir(gicr, false).into(),
                SystemReg::ICC_HPPIR1_EL1 => self.hppir(gicr, true).into(),
                _ => return gicr.cpu.read(reg),
            };
            Some(v)
        }

        fn write32(&self, address: GicdRegister, value: u32) -> bool {
            assert!(address.0 & 3 == 0);
            match address {
                GicdRegister::CTLR => {
                    let ctlr = GicdCtlr::from(value);
                    let mut state = self.state.lock();
                    let state = &mut *state;
                    state.enable_grp0 = ctlr.enable_grp0();
                    state.enable_grp1 = ctlr.enable_grp1();
                }
                r if GicdRegister::IGROUPR.contains(&r.0) => {
                    // Secure-only register: RAZ/WI from the Non-secure view.
                }
                r if GicdRegister::ISENABLER.contains(&r.0) => {
                    let n = (r.0 & 0x7f) / 4;
                    if n != 0 {
                        if let Some(enable) = self.state.lock().enable.get_mut(n as usize) {
                            *enable |= value;
                        }
                    }
                }
                r if GicdRegister::ICENABLER.contains(&r.0) => {
                    let n = (r.0 & 0x7f) / 4;
                    if n != 0 {
                        if let Some(enable) = self.state.lock().enable.get_mut(n as usize) {
                            *enable &= !value;
                        }
                    }
                }
                r if GicdRegister::ISPENDR.contains(&r.0) => {
                    let n = (r.0 & 0x7f) / 4;
                    if n != 0 {
                        if let Some(latch) = self.state.lock().latch.get_mut(n as usize) {
                            *latch |= value;
                        }
                    }
                }
                r if GicdRegister::ICPENDR.contains(&r.0) => {
                    // This clears the latch: a level-triggered SPI whose line
                    // is asserted stays pending.
                    let n = (r.0 & 0x7f) / 4;
                    if n != 0 {
                        if let Some(latch) = self.state.lock().latch.get_mut(n as usize) {
                            *latch &= !value;
                        }
                    }
                }
                r if GicdRegister::ICFGR.contains(&r.0) => {
                    let n = usize::from((r.0 & 0xff) / 4);
                    let mut state = self.state.lock();
                    if n >= 2 && n < state.cfg.len() {
                        // The low bit of each bit pair is res0, and the upper
                        // one is set for edge-triggered.
                        state.cfg[n] = value & 0xaaaaaaaa;
                        // Each register configures half of a word of SPIs.
                        let level = (0..16)
                            .filter(|bit| value & (2 << (bit * 2)) == 0)
                            .fold(0, |level, bit| level | (1 << bit));
                        let shift = n % 2 * 16;
                        let word = &mut state.level[n / 2];
                        *word = *word & !(0xffff << shift) | level << shift;
                    }
                }
                r if GicdRegister::ISACTIVER.contains(&r.0) => {
                    let n = (r.0 & 0x7f) / 4;
                    if n != 0 {
                        if let Some(active) = self.state.lock().active.get_mut(n as usize) {
                            *active |= value;
                        }
                    }
                }
                r if GicdRegister::ICACTIVER.contains(&r.0) => {
                    let n = (r.0 & 0x7f) / 4;
                    if n != 0 {
                        if let Some(active) = self.state.lock().active.get_mut(n as usize) {
                            *active &= !value;
                        }
                    }
                }
                r if GicdRegister::IROUTER.contains(&r.0) => {
                    // A 32-bit access reaches one half of the register.
                    let shift = u32::from(r.0 & 4) * 8;
                    self.update_route(usize::from((r.0 & 0x1fff) / 8), |route| {
                        route & !(0xffff_ffff << shift) | u64::from(value) << shift
                    });
                }
                _ => return false,
            }
            true
        }

        fn read32(&self, address: GicdRegister) -> Option<u32> {
            assert!(address.0 & 3 == 0);
            let v = match address {
                GicdRegister::PIDR2 => {
                    // GICv3
                    3 << 4
                }
                GicdRegister::TYPER => GicdTyper::new()
                    .with_it_lines_number((self.max_spi_intid / 32) as u8)
                    .with_security_extn(true)
                    // INTIDs are 10 bits wide: enough for the SPIs and the
                    // special INTIDs.
                    .with_id_bits(9)
                    .into(),
                GicdRegister::IIDR => 0,
                GicdRegister::TYPER2 => GicdTyper2::new().into(),
                GicdRegister::CTLR => {
                    let state = self.state.lock();
                    GicdCtlr::new()
                        .with_enable_grp0(state.enable_grp0)
                        .with_enable_grp1(state.enable_grp1)
                        .with_are(true)
                        .into()
                }
                r if GicdRegister::IGROUPR.contains(&r.0) => {
                    // Secure-only register: RAZ/WI from the Non-secure view.
                    0
                }
                r if GicdRegister::ICENABLER.contains(&r.0)
                    || GicdRegister::ISENABLER.contains(&r.0) =>
                {
                    let n = (r.0 & 0x7f) / 4;
                    self.state
                        .lock()
                        .enable
                        .get(n as usize)
                        .copied()
                        .unwrap_or(0)
                }
                r if GicdRegister::ICFGR.contains(&r.0) => {
                    let n = (r.0 & 0xff) / 4;
                    self.state.lock().cfg.get(n as usize).copied().unwrap_or(0)
                }
                r if GicdRegister::ICACTIVER.contains(&r.0)
                    || GicdRegister::ISACTIVER.contains(&r.0) =>
                {
                    let n = (r.0 & 0x7f) / 4;
                    self.state
                        .lock()
                        .active
                        .get(n as usize)
                        .copied()
                        .unwrap_or(0)
                }
                r if GicdRegister::ICPENDR.contains(&r.0)
                    || GicdRegister::ISPENDR.contains(&r.0) =>
                {
                    let n = usize::from((r.0 & 0x7f) / 4);
                    let state = self.state.lock();
                    if n < state.latch.len() {
                        state.pending(n)
                    } else {
                        0
                    }
                }
                r if GicdRegister::IROUTER.contains(&r.0) => {
                    let route = self.route(usize::from((r.0 & 0x1fff) / 8));
                    (route >> (u32::from(r.0 & 4) * 8)) as u32
                }
                _ => return None,
            };
            Some(v)
        }

        /// Returns the value of `GICD_IROUTER<n>`.
        fn route(&self, n: usize) -> u64 {
            self.state.lock().route.get(n).copied().unwrap_or(0)
        }

        /// Sets `GICD_IROUTER<n>` to `update` of its value, as a write to all
        /// or half of the register does.
        fn update_route(&self, n: usize, update: impl FnOnce(u64) -> u64) {
            let mut state = self.state.lock();
            if n >= 32 && n < state.target.len() {
                // Only the affinity fields are kept: 1-of-N routing
                // (`Interrupt_Routing_Mode`) is RAZ/WI, as in KVM.
                let route = update(state.route[n]) & u64::from(MpidrEl1::AFFINITY_MASK);
                state.route[n] = route;
                state.target[n] = self.route_target(route);
            }
        }

        fn write64(&self, address: GicdRegister, value: u64) -> bool {
            assert!(address.0 & 7 == 0);
            match address {
                r if GicdRegister::IROUTER.contains(&r.0) => {
                    self.update_route(usize::from((r.0 & 0x1fff) / 8), |_| value);
                }
                _ => return false,
            }
            true
        }

        fn read64(&self, address: GicdRegister) -> Option<u64> {
            assert!(address.0 & 7 == 0);
            let v = match address {
                r if GicdRegister::IROUTER.contains(&r.0) => {
                    self.route(usize::from((r.0 & 0x1fff) / 8))
                }
                _ => return None,
            };
            Some(v)
        }

        pub fn read(&self, address: u64, data: &mut [u8]) -> bool {
            if self.gicd_range.contains_addr(address) {
                self.read_gicd(address - self.gicd_range.start(), data);
            } else if self.gicr_range.contains_addr(address) {
                let vp = (address - self.gicr_range.start()) / aarch64defs::GIC_REDISTRIBUTOR_SIZE;
                if let Some(gicr) = self.gicr.get(vp as usize) {
                    gicr.read(address - self.gicr_range.start(), data);
                } else {
                    tracelimit::warn_ratelimited!(
                        address,
                        ?data,
                        "gicr read unallocated redistributor"
                    );
                    data.fill(0);
                }
            } else {
                return false;
            }
            true
        }

        fn read_gicd(&self, address: u64, data: &mut [u8]) {
            if address & (data.len() as u64 - 1) != 0 {
                data.fill(!0);
                tracing::warn!(address, ?data, "gicd read unaligned access");
                return;
            }
            let address = GicdRegister(address as u16);
            let handled = match data.len() {
                1 | 4 if GicdRegister::IPRIORITYR.contains(&address.0) => {
                    let intid = (address.0 - GicdRegister::IPRIORITYR.start) as usize;
                    read_priorities(&self.state.lock().priority, intid, data);
                    true
                }
                4 => {
                    if let Some(v) = self.read32(address) {
                        data.copy_from_slice(&v.to_ne_bytes());
                        true
                    } else {
                        false
                    }
                }
                8 => {
                    if let Some(v) = self.read64(address) {
                        data.copy_from_slice(&v.to_ne_bytes());
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if !handled {
                data.fill(0);
                tracelimit::warn_ratelimited!(?address, ?data, "unsupported gicd register read");
            }
        }

        /// Handles an MMIO write, calling `wake` with the index of each VP whose
        /// interrupt state the write may have changed.
        pub fn write(&self, address: u64, data: &[u8], mut wake: impl FnMut(usize)) -> bool {
            if self.gicd_range.contains_addr(address) {
                self.write_gicd(address - self.gicd_range.start(), data);
                // The write may have enabled, retargeted, or deactivated a
                // pending SPI.
                self.notify_deliverable(&mut wake);
            } else if self.gicr_range.contains_addr(address) {
                let vp = (address - self.gicr_range.start()) / aarch64defs::GIC_REDISTRIBUTOR_SIZE;
                if let Some(gicr) = self.gicr.get(vp as usize) {
                    gicr.write(address - self.gicr_range.start(), data);
                    wake(vp as usize);
                } else {
                    tracelimit::warn_ratelimited!(
                        address,
                        ?data,
                        "gicr write unallocated redistributor"
                    );
                }
            } else {
                return false;
            }
            true
        }

        fn write_gicd(&self, address: u64, data: &[u8]) {
            if address & (data.len() as u64 - 1) != 0 {
                tracing::warn!(address, ?data, "gicd write unaligned access");
                return;
            }
            let address = GicdRegister(address as u16);
            let handled = match data.len() {
                1 | 4 if GicdRegister::IPRIORITYR.contains(&address.0) => {
                    let intid = (address.0 - GicdRegister::IPRIORITYR.start) as usize;
                    // SGI and PPI priorities live in the redistributors.
                    if intid >= 32 {
                        write_priorities(&mut self.state.lock().priority, intid, data);
                    }
                    true
                }
                4 => self.write32(address, u32::from_ne_bytes(data.try_into().unwrap())),
                8 => self.write64(address, u64::from_ne_bytes(data.try_into().unwrap())),
                _ => false,
            };
            if !handled {
                tracelimit::warn_ratelimited!(?address, ?data, "unsupported gicd register write");
            }
        }
    }
}

mod gicr {
    use super::CpuInterface;
    use super::RESET_PRIORITY;
    use super::highest_priority;
    use super::intids;
    use super::read_priorities;
    use super::write_priorities;
    use aarch64defs::MpidrEl1;
    use aarch64defs::gic::GicrCtlr;
    use aarch64defs::gic::GicrRdRegister;
    use aarch64defs::gic::GicrSgiRegister;
    use aarch64defs::gic::GicrTyper;
    use aarch64defs::gic::GicrWaker;
    use inspect::Inspect;
    use parking_lot::Mutex;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::Ordering;

    #[derive(Debug, Inspect)]
    pub struct Redistributor {
        #[inspect(flatten)]
        pub(super) shared: Arc<SharedState>,
        pub(super) index: usize,
        pub(super) cpu: CpuInterface,
    }

    #[derive(Debug, Inspect)]
    pub(crate) struct SharedState {
        pub(super) pending: AtomicU32,
        /// Set when an SPI may be deliverable to this VP; see
        /// `Distributor::best_spi`.
        pub(super) spi_hint: AtomicBool,
        #[inspect(with = "|&x| u64::from(x)")]
        pub(super) mpidr: MpidrEl1,
        last: bool,
        mutable: Mutex<SharedMutState>,
    }

    #[derive(Debug, Inspect)]
    struct SharedMutState {
        #[inspect(hex)]
        active: u32,
        #[inspect(hex)]
        enable: u32,
        #[inspect(hex)]
        ppi_cfg: u32,
        #[inspect(iter_by_index)]
        priority: [u8; 32],
        sleep: bool,
    }

    impl SharedState {
        /// Makes SGI or PPI `intid` pending, returning whether it was not
        /// already pending.
        pub fn raise(&self, intid: u32) -> bool {
            if intid >= 32 {
                tracelimit::warn_ratelimited!(intid, "ignoring out-of-range SGI or PPI");
                return false;
            }
            let mask = 1 << intid;
            self.pending.fetch_or(mask, Ordering::Relaxed) & mask == 0
        }

        pub fn read(&self, address: u64, data: &mut [u8]) {
            if address & (data.len() as u64 - 1) != 0 {
                data.fill(!0);
                tracing::warn!(address, ?data, "gicr read unaligned access");
                return;
            }

            if address & 0x10000 == 0 {
                let address = GicrRdRegister(address as u16);
                let handled = match data.len() {
                    4 => {
                        if let Some(v) = self.rd_read32(address) {
                            data.copy_from_slice(&v.to_ne_bytes());
                            true
                        } else {
                            false
                        }
                    }
                    8 => {
                        if let Some(v) = self.rd_read64(address) {
                            data.copy_from_slice(&v.to_ne_bytes());
                            true
                        } else {
                            false
                        }
                    }
                    _ => false,
                };
                if !handled {
                    data.fill(0);
                    tracelimit::warn_ratelimited!(?address, "unsupported gicr rd register read");
                }
            } else {
                let address = GicrSgiRegister(address as u16);
                let handled = match data.len() {
                    1 | 4 if GicrSgiRegister::IPRIORITYR.contains(&address.0) => {
                        let intid = (address.0 - GicrSgiRegister::IPRIORITYR.start) as usize;
                        read_priorities(&self.mutable.lock().priority, intid, data);
                        true
                    }
                    4 => {
                        if let Some(v) = self.sgi_read32(address) {
                            data.copy_from_slice(&v.to_ne_bytes());
                            true
                        } else {
                            false
                        }
                    }
                    _ => false,
                };
                if !handled {
                    data.fill(0);
                    tracelimit::warn_ratelimited!(
                        ?address,
                        ?data,
                        "unsupported gicr sgi register read"
                    );
                }
            }
        }

        pub fn write(&self, address: u64, data: &[u8]) {
            if address & (data.len() as u64 - 1) != 0 {
                tracing::warn!(address, ?data, "gicr write unaligned access");
                return;
            }

            if address & 0x10000 == 0 {
                let address = GicrRdRegister(address as u16);
                let handled = match data.len() {
                    4 => {
                        let data = u32::from_ne_bytes(data.try_into().unwrap());
                        self.rd_write32(address, data)
                    }
                    8 => {
                        let data = u64::from_ne_bytes(data.try_into().unwrap());
                        self.rd_write64(address, data)
                    }
                    _ => false,
                };
                if !handled {
                    tracelimit::warn_ratelimited!(
                        ?address,
                        ?data,
                        "unsupported gicr rd register write"
                    );
                }
            } else {
                let address = GicrSgiRegister(address as u16);
                let handled = match data.len() {
                    1 | 4 if GicrSgiRegister::IPRIORITYR.contains(&address.0) => {
                        let intid = (address.0 - GicrSgiRegister::IPRIORITYR.start) as usize;
                        write_priorities(&mut self.mutable.lock().priority, intid, data);
                        true
                    }
                    4 => {
                        let data = u32::from_ne_bytes(data.try_into().unwrap());
                        self.sgi_write32(address, data)
                    }
                    _ => false,
                };
                if !handled {
                    tracelimit::warn_ratelimited!(
                        ?address,
                        ?data,
                        "unsupported gicr sgi register write"
                    );
                }
            }
        }

        fn rd_read32(&self, address: GicrRdRegister) -> Option<u32> {
            let v = match address {
                GicrRdRegister::PIDR2 => {
                    // GICv3
                    3 << 4
                }
                GicrRdRegister::CTLR => GicrCtlr::new().into(),
                GicrRdRegister::WAKER => {
                    let sleep = self.mutable.lock().sleep;
                    GicrWaker::new()
                        .with_processor_sleep(sleep)
                        .with_children_asleep(sleep)
                        .into()
                }
                _ => return None,
            };
            tracing::debug!(?address, v, "gicr rd read32");
            Some(v)
        }

        fn rd_write32(&self, address: GicrRdRegister, data: u32) -> bool {
            match address {
                GicrRdRegister::CTLR => {}
                GicrRdRegister::WAKER => {
                    let v = GicrWaker::from(data);
                    self.mutable.lock().sleep = v.processor_sleep();
                }
                _ => return false,
            }
            tracing::debug!(?address, data, "gicr rd write32");
            true
        }

        fn rd_read64(&self, address: GicrRdRegister) -> Option<u64> {
            let v = match address {
                GicrRdRegister::TYPER => GicrTyper::new()
                    .with_aff0(self.mpidr.aff0())
                    .with_aff1(self.mpidr.aff1())
                    .with_aff2(self.mpidr.aff2())
                    .with_aff3(self.mpidr.aff3())
                    .with_last(self.last)
                    .into(),
                _ => return None,
            };
            Some(v)
        }

        fn rd_write64(&self, _address: GicrRdRegister, _data: u64) -> bool {
            false
        }

        fn sgi_read32(&self, address: GicrSgiRegister) -> Option<u32> {
            let v = match address {
                // Secure-only register: RAZ/WI from the Non-secure view.
                GicrSgiRegister::IGROUPR0 => 0,
                GicrSgiRegister::ICACTIVER0 | GicrSgiRegister::ISACTIVER0 => {
                    self.mutable.lock().active
                }
                GicrSgiRegister::ICENABLER0 | GicrSgiRegister::ISENABLER0 => {
                    self.mutable.lock().enable
                }
                GicrSgiRegister::ICPENDR0 | GicrSgiRegister::ISPENDR0 => {
                    self.pending.load(Ordering::Relaxed)
                }
                GicrSgiRegister::ICFGR0 => {
                    // SGIs are always edge triggered.
                    0xaaaaaaaa
                }
                GicrSgiRegister::ICFGR1 => self.mutable.lock().ppi_cfg,
                _ => return None,
            };
            tracing::debug!(?address, v, "gicr sgi read32");
            Some(v)
        }

        fn sgi_write32(&self, address: GicrSgiRegister, data: u32) -> bool {
            match address {
                GicrSgiRegister::IGROUPR0 => {}
                GicrSgiRegister::ISACTIVER0 => self.mutable.lock().active |= data,
                GicrSgiRegister::ICACTIVER0 => self.mutable.lock().active &= !data,
                GicrSgiRegister::ISENABLER0 => self.mutable.lock().enable |= data,
                GicrSgiRegister::ICENABLER0 => self.mutable.lock().enable &= !data,
                GicrSgiRegister::ISPENDR0 => {
                    self.pending.fetch_or(data, Ordering::Relaxed);
                }
                GicrSgiRegister::ICPENDR0 => {
                    self.pending.fetch_and(!data, Ordering::Relaxed);
                }
                GicrSgiRegister::ICFGR0 => {
                    // Cannot change trigger mode for SGIs.
                }
                GicrSgiRegister::ICFGR1 => self.mutable.lock().ppi_cfg = data,
                _ => return false,
            }
            tracing::debug!(?address, data, "gicr sgi write32");
            true
        }
    }

    impl Redistributor {
        pub(crate) fn new(index: usize, mpidr: u64, last: bool) -> (Self, Arc<SharedState>) {
            let shared = Arc::new(SharedState {
                pending: AtomicU32::new(0),
                spi_hint: AtomicBool::new(false),
                mpidr: mpidr.into(),
                last,
                mutable: Mutex::new(SharedMutState {
                    active: 0,
                    enable: 0,
                    ppi_cfg: 0,
                    priority: [RESET_PRIORITY; 32],
                    sleep: false,
                }),
            });
            (
                Self {
                    index,
                    shared: shared.clone(),
                    cpu: CpuInterface::new(),
                },
                shared,
            )
        }

        pub fn raise(&mut self, intid: u32) {
            self.shared.raise(intid);
        }

        pub fn is_pending_or_active(&self, intid: u32) -> bool {
            let state = self.shared.mutable.lock();
            (self.shared.pending.load(Ordering::Relaxed) | state.active) & (1 << intid) != 0
        }

        /// Returns the highest-priority pending, enabled, inactive SGI or PPI.
        pub(super) fn best_pending(&self) -> Option<(u32, u8)> {
            let pending = self.shared.pending.load(Ordering::Relaxed);
            if pending == 0 {
                return None;
            }
            let state = self.shared.mutable.lock();
            highest_priority(
                &state.priority,
                intids(0, pending & !state.active & state.enable),
            )
        }

        /// Marks SGI or PPI `intid` active and no longer pending.
        pub(super) fn activate(&self, intid: u32) {
            tracing::trace!(intid, "ack");
            let mask = 1 << intid;
            self.shared.pending.fetch_and(!mask, Ordering::Relaxed);
            self.shared.mutable.lock().active |= mask;
        }

        /// Deactivates SGI or PPI `intid`.
        pub(super) fn deactivate(&self, intid: u32) {
            tracing::trace!(intid, "deactivate");
            self.shared.mutable.lock().active &= !(1 << intid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aarch64defs::gic::GicdRegister;
    use aarch64defs::gic::GicrSgiRegister;
    use memory_range::MemoryRange;
    use test_with_tracing::test;

    const GICR_BASE: u64 = 0x20000;
    const GICR_SGI_BASE: u64 = GICR_BASE + 0x10000;

    fn distributor(vp_count: u64) -> (Distributor, Vec<Redistributor>) {
        let mut distributor = Distributor::new(
            0,
            MemoryRange::new(GICR_BASE..GICR_BASE + vp_count * aarch64defs::GIC_REDISTRIBUTOR_SIZE),
            160,
        );
        let redistributors = (0..vp_count)
            .map(|vp| distributor.add_redistributor(vp, vp + 1 == vp_count))
            .collect();
        (distributor, redistributors)
    }

    fn spi(intid: u32, edge: bool) -> (Distributor, Redistributor) {
        let (distributor, mut redistributors) = distributor(1);
        assert!(mmio_write(
            &distributor,
            u64::from(GicdRegister::ICFGR.start) + u64::from(intid / 16 * 4),
            &(u32::from(edge) << ((intid & 15) * 2 + 1)).to_le_bytes(),
        ));
        enable_spi(&distributor, intid);
        (distributor, redistributors.remove(0))
    }

    fn enable_spi(distributor: &Distributor, intid: u32) {
        assert!(mmio_write(
            distributor,
            u64::from(GicdRegister::ISENABLER.start) + u64::from(intid / 32 * 4),
            &(1u32 << (intid % 32)).to_le_bytes(),
        ));
    }

    fn enable_sgis(distributor: &Distributor, mask: u32) {
        assert!(mmio_write(
            distributor,
            sgi_reg(GicrSgiRegister::ISENABLER0),
            &mask.to_le_bytes(),
        ));
    }

    fn sgi_reg(reg: GicrSgiRegister) -> u64 {
        GICR_SGI_BASE + u64::from(reg.0)
    }

    fn sgi_priority(intid: u64) -> u64 {
        GICR_SGI_BASE + u64::from(GicrSgiRegister::IPRIORITYR.start) + intid
    }

    fn sysreg(distributor: &Distributor, gicr: &mut Redistributor, reg: SystemReg) -> u64 {
        distributor.read_sysreg(gicr, reg).unwrap()
    }

    fn set_sysreg(distributor: &Distributor, gicr: &mut Redistributor, reg: SystemReg, v: u64) {
        assert!(distributor.write_sysreg(gicr, reg, v, |_| {}));
    }

    fn ack(distributor: &Distributor, gicr: &mut Redistributor, group1: bool) -> u32 {
        let reg = if group1 {
            SystemReg::ICC_IAR1_EL1
        } else {
            SystemReg::ICC_IAR0_EL1
        };
        sysreg(distributor, gicr, reg) as u32
    }

    fn eoi(distributor: &Distributor, gicr: &mut Redistributor, intid: u32) {
        set_sysreg(distributor, gicr, SystemReg::ICC_EOIR1_EL1, intid.into());
    }

    fn mmio_write(distributor: &Distributor, address: u64, data: &[u8]) -> bool {
        distributor.write(address, data, |_| {})
    }

    #[test]
    fn edge_triggered_spi_pulse_stays_pending_until_acknowledged() {
        for intid in [32, 39, 47, 48, 63] {
            let (distributor, mut gicr) = spi(intid, true);
            for _ in 0..2 {
                assert_eq!(distributor.set_pending(intid, true), Some(0));
                // A second pulse before the acknowledge wakes no one again.
                assert_eq!(distributor.set_pending(intid, true), None);
                assert_eq!(distributor.set_pending(intid, false), None);
                assert!(distributor.irq_pending(&gicr));
                assert_eq!(ack(&distributor, &mut gicr, true), intid);
                assert!(!distributor.irq_pending(&gicr));
                eoi(&distributor, &mut gicr, intid);
                assert_eq!(ack(&distributor, &mut gicr, true), SPURIOUS_INTID);
            }
        }
    }

    #[test]
    fn level_triggered_spi_deassertion_clears_pending() {
        let (distributor, mut gicr) = spi(39, false);
        distributor.set_pending(39, true);
        assert!(distributor.irq_pending(&gicr));
        distributor.set_pending(39, false);
        assert!(!distributor.irq_pending(&gicr));
        assert_eq!(ack(&distributor, &mut gicr, true), SPURIOUS_INTID);
    }

    #[test]
    fn pending_register_writes_set_and_clear_spis() {
        let ispendr1 = u64::from(GicdRegister::ISPENDR.start) + 4;
        let icpendr1 = u64::from(GicdRegister::ICPENDR.start) + 4;
        let mut pending = [0; 4];

        // Setting an edge-triggered SPI pending wakes its target, as a guest
        // retriggering an interrupt that fired while it was masked expects.
        for intid in [40, 63] {
            let (distributor, mut gicr) = spi(intid, true);
            let bit = (1u32 << (intid & 31)).to_le_bytes();
            let mut woken = Vec::new();
            assert!(distributor.write(ispendr1, &bit, |vp| woken.push(vp)));
            assert_eq!(woken, [0]);
            assert!(distributor.read(ispendr1, &mut pending));
            assert_eq!(pending, bit);
            assert!(distributor.irq_pending(&gicr));

            assert!(mmio_write(&distributor, icpendr1, &bit));
            assert!(distributor.read(icpendr1, &mut pending));
            assert_eq!(pending, [0; 4]);
            assert!(!distributor.irq_pending(&gicr));
            assert_eq!(ack(&distributor, &mut gicr, true), SPURIOUS_INTID);

            assert!(mmio_write(&distributor, ispendr1, &bit));
            assert_eq!(ack(&distributor, &mut gicr, true), intid);
        }

        // A level-triggered SPI stays pending while its line is asserted.
        let (distributor, mut gicr) = spi(39, false);
        distributor.set_pending(39, true);
        assert!(mmio_write(&distributor, icpendr1, &u32::MAX.to_le_bytes()));
        assert!(distributor.irq_pending(&gicr));
        assert_eq!(ack(&distributor, &mut gicr, true), 39);

        // One that the guest made pending can be cleared, as its line is not
        // asserted.
        let (distributor, gicr) = spi(40, false);
        let bit = (1u32 << 8).to_le_bytes();
        assert!(mmio_write(&distributor, ispendr1, &bit));
        assert!(distributor.irq_pending(&gicr));
        assert!(mmio_write(&distributor, icpendr1, &bit));
        assert!(!distributor.irq_pending(&gicr));

        // One that the guest made pending while its line was asserted stays
        // pending when the line is deasserted, until it is acknowledged.
        let (distributor, mut gicr) = spi(40, false);
        distributor.set_pending(40, true);
        assert!(mmio_write(&distributor, ispendr1, &bit));
        distributor.set_pending(40, false);
        assert!(distributor.read(ispendr1, &mut pending));
        assert_eq!(pending, bit);
        assert!(distributor.irq_pending(&gicr));
        assert_eq!(ack(&distributor, &mut gicr, true), 40);
        eoi(&distributor, &mut gicr, 40);
        assert!(!distributor.irq_pending(&gicr));
        assert_eq!(ack(&distributor, &mut gicr, true), SPURIOUS_INTID);

        // SGIs and PPIs have their pending registers in the redistributors.
        let ispendr0 = u64::from(GicdRegister::ISPENDR.start);
        assert!(mmio_write(&distributor, ispendr0, &u32::MAX.to_le_bytes()));
        assert!(distributor.read(ispendr0, &mut pending));
        assert_eq!(pending, [0; 4]);
    }

    #[test]
    fn asserted_level_triggered_spi_is_signaled_again_after_eoi() {
        let (distributor, mut gicr) = spi(39, false);
        assert_eq!(distributor.set_pending(39, true), Some(0));
        assert_eq!(ack(&distributor, &mut gicr, true), 39);
        // It is active, so it is not signaled, but it is still pending.
        assert!(!distributor.irq_pending(&gicr));
        let mut woken = Vec::new();
        assert!(
            distributor.write_sysreg(&mut gicr, SystemReg::ICC_EOIR1_EL1, 39, |vp| woken.push(vp))
        );
        assert_eq!(woken, [0]);
        assert!(distributor.irq_pending(&gicr));
        assert_eq!(ack(&distributor, &mut gicr, true), 39);

        // Once its device deasserts the line, it is gone after the EOI.
        assert_eq!(distributor.set_pending(39, false), None);
        eoi(&distributor, &mut gicr, 39);
        assert!(!distributor.irq_pending(&gicr));
        assert_eq!(ack(&distributor, &mut gicr, true), SPURIOUS_INTID);

        // The acknowledge consumes an edge-triggered SPI, whatever its line
        // does afterwards.
        let (distributor, mut gicr) = spi(39, true);
        distributor.set_pending(39, true);
        assert_eq!(ack(&distributor, &mut gicr, true), 39);
        eoi(&distributor, &mut gicr, 39);
        assert_eq!(ack(&distributor, &mut gicr, true), SPURIOUS_INTID);
    }

    #[test]
    fn priority_write_preserves_level_triggered_spi_configuration() {
        let (distributor, mut gicr) = spi(130, false);
        let address = u64::from(GicdRegister::IPRIORITYR.start) + 8 * 4;
        assert!(mmio_write(
            &distributor,
            address,
            &0xa0a0a0a0u32.to_le_bytes()
        ));
        let mut priority = [0; 4];
        assert!(distributor.read(address, &mut priority));
        assert_eq!(u32::from_le_bytes(priority), 0xa0a0a0a0);

        distributor.set_pending(130, true);
        assert!(distributor.irq_pending(&gicr));
        distributor.set_pending(130, false);
        assert!(!distributor.irq_pending(&gicr));
        assert_eq!(ack(&distributor, &mut gicr, true), SPURIOUS_INTID);
    }

    #[test]
    fn byte_priority_access_updates_single_interrupt_lane() {
        let (distributor, _gicr) = spi(39, false);

        // Byte writes and reads on GICD_IPRIORITYR (SPIs 35 and 39).
        let gicd_word = u64::from(GicdRegister::IPRIORITYR.start) + 32;
        assert!(mmio_write(
            &distributor,
            gicd_word,
            &0x10203040u32.to_le_bytes()
        ));
        assert!(mmio_write(&distributor, gicd_word + 3, &[0x40]));
        assert!(mmio_write(&distributor, gicd_word + 7, &[0x50]));

        let mut word = [0u8; 4];
        assert!(distributor.read(gicd_word, &mut word));
        assert_eq!(u32::from_le_bytes(word), 0x40203040);

        let mut byte = [0u8; 1];
        assert!(distributor.read(gicd_word + 3, &mut byte));
        assert_eq!(byte, [0x40]);
        assert!(distributor.read(gicd_word + 7, &mut byte));
        assert_eq!(byte, [0x50]);

        // Byte writes and reads on GICR_IPRIORITYR (SGI 8 and PPI 27).
        assert!(mmio_write(
            &distributor,
            sgi_priority(8),
            &0xa0b0c0d0u32.to_le_bytes()
        ));
        assert!(mmio_write(&distributor, sgi_priority(8), &[0x30]));
        assert!(mmio_write(&distributor, sgi_priority(27), &[0x60]));

        assert!(distributor.read(sgi_priority(8), &mut word));
        assert_eq!(u32::from_le_bytes(word), 0xa0b0c030);
        assert!(distributor.read(sgi_priority(8), &mut byte));
        assert_eq!(byte, [0x30]);
        assert!(distributor.read(sgi_priority(27), &mut byte));
        assert_eq!(byte, [0x60]);
    }

    #[test]
    fn guest_sees_the_non_secure_view_of_five_priority_bits() {
        let (distributor, mut gicr) = spi(39, false);
        let mut byte = [0u8; 1];

        // The guest can change all the implemented bits but the lowest.
        assert!(mmio_write(&distributor, sgi_priority(3), &[0xff]));
        assert!(distributor.read(sgi_priority(3), &mut byte));
        assert_eq!(byte, [0xf0]);

        let spi_priority = u64::from(GicdRegister::IPRIORITYR.start) + 39;
        assert!(mmio_write(&distributor, spi_priority, &[0x27]));
        assert!(distributor.read(spi_priority, &mut byte));
        assert_eq!(byte, [0x20]);

        set_sysreg(&distributor, &mut gicr, SystemReg::ICC_PMR_EL1, 0xff);
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_PMR_EL1),
            0xf0
        );
        assert_eq!(
            (sysreg(&distributor, &mut gicr, SystemReg::ICC_CTLR_EL1) >> 8) & 7,
            u64::from(PRIORITY_BITS - 1)
        );

        // Linux writes the lowest implemented bit to the priority mask to
        // learn whether the mask uses the same view as the distributor.
        let lowest_bit = 1 << (8 - PRIORITY_BITS);
        set_sysreg(&distributor, &mut gicr, SystemReg::ICC_PMR_EL1, lowest_bit);
        assert_eq!(sysreg(&distributor, &mut gicr, SystemReg::ICC_PMR_EL1), 0);

        // The mask and the priorities compare as the guest wrote them.
        assert!(mmio_write(&distributor, spi_priority, &[0xc0]));
        distributor.set_pending(39, true);
        set_sysreg(&distributor, &mut gicr, SystemReg::ICC_PMR_EL1, 0xc0);
        assert!(!distributor.irq_pending(&gicr));
        set_sysreg(&distributor, &mut gicr, SystemReg::ICC_PMR_EL1, 0xd0);
        assert!(distributor.irq_pending(&gicr));
        set_sysreg(&distributor, &mut gicr, SystemReg::ICC_BPR1_EL1, 0);
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_BPR1_EL1),
            u64::from(MIN_BPR1)
        );
    }

    #[test]
    fn distributor_ack_skips_active_and_empty_bits() {
        let (distributor, mut gicrs) = distributor(1);
        let gicr = &mut gicrs[0];
        assert_eq!(ack(&distributor, gicr, true), SPURIOUS_INTID);

        distributor.set_pending(32, true);
        distributor.set_pending(63, true);
        assert_eq!(ack(&distributor, gicr, true), SPURIOUS_INTID);

        enable_spi(&distributor, 32);
        enable_spi(&distributor, 63);
        assert_eq!(ack(&distributor, gicr, true), 63);
        // Its device deasserts SPI 63 once it is serviced.
        distributor.set_pending(63, false);
        // Equal-priority SPI 32 cannot preempt active SPI 63 until EOI.
        assert_eq!(ack(&distributor, gicr, true), SPURIOUS_INTID);
        eoi(&distributor, gicr, 63);
        assert_eq!(ack(&distributor, gicr, true), 32);
        assert_eq!(ack(&distributor, gicr, true), SPURIOUS_INTID);

        // SPI 32 is still active, so it is not acknowledged again.
        distributor.set_pending(32, true);
        assert_eq!(ack(&distributor, gicr, true), SPURIOUS_INTID);
    }

    #[test]
    fn ack_selects_highest_pending_inactive_bit() {
        let (distributor, mut gicrs) = distributor(1);
        let gicr = &mut gicrs[0];
        assert_eq!(ack(&distributor, gicr, true), SPURIOUS_INTID);

        for intid in [0, 7, 27, 31] {
            gicr.raise(intid);
        }
        assert_eq!(ack(&distributor, gicr, true), SPURIOUS_INTID);

        enable_sgis(&distributor, (1u32 << 0) | (1 << 7) | (1 << 31));
        assert_eq!(ack(&distributor, gicr, true), 31);
        // Equal-priority interrupts wait until the active interrupt EOIs.
        assert_eq!(ack(&distributor, gicr, true), SPURIOUS_INTID);
        gicr.raise(31);
        assert_eq!(ack(&distributor, gicr, true), SPURIOUS_INTID);
        eoi(&distributor, gicr, 31);
        assert_eq!(ack(&distributor, gicr, true), 31);
        eoi(&distributor, gicr, 31);
        assert_eq!(ack(&distributor, gicr, true), 7);
        eoi(&distributor, gicr, 7);
        assert_eq!(ack(&distributor, gicr, true), 0);
        eoi(&distributor, gicr, 0);
        assert_eq!(ack(&distributor, gicr, true), SPURIOUS_INTID);
    }

    #[test]
    fn running_priority_and_pmr_prevent_lower_priority_preemption() {
        let (distributor, mut gicr) = spi(39, true);

        // Configure SGI 0 (prio 0x10), SGI 4 (prio 0x20), and SGI 8 (prio 0xb0).
        assert!(mmio_write(&distributor, sgi_priority(0), &[0x10]));
        assert!(mmio_write(&distributor, sgi_priority(4), &[0x20]));
        assert!(mmio_write(&distributor, sgi_priority(8), &[0xb0]));
        enable_sgis(&distributor, (1u32 << 0) | (1 << 4) | (1 << 8));

        // PMR = 0x80 masks SGI 8 (0xb0) while allowing SGI 4 (0x20).
        set_sysreg(&distributor, &mut gicr, SystemReg::ICC_PMR_EL1, 0x80);
        gicr.raise(8);
        assert!(!distributor.irq_pending(&gicr));
        assert_eq!(ack(&distributor, &mut gicr, true), SPURIOUS_INTID);

        // Unmask PMR, raise SGI 4 (0x20) alongside pending SGI 8 (0xb0):
        // SGI 4 must be acknowledged first, and while SGI 4 is active, SGI 8
        // must NOT preempt it.
        set_sysreg(&distributor, &mut gicr, SystemReg::ICC_PMR_EL1, 0xff);
        gicr.raise(4);
        assert_eq!(ack(&distributor, &mut gicr, true), 4);
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_RPR_EL1),
            0x20
        );
        assert!(!distributor.irq_pending(&gicr));
        assert_eq!(ack(&distributor, &mut gicr, true), SPURIOUS_INTID);

        // Higher-priority SGI 0 (0x10 < 0x20) CAN preempt SGI 4 with the
        // minimum binary point, but not when BPR1 = 7 disables preemption.
        gicr.raise(0);
        set_sysreg(&distributor, &mut gicr, SystemReg::ICC_BPR1_EL1, 7);
        assert!(!distributor.irq_pending(&gicr));
        set_sysreg(&distributor, &mut gicr, SystemReg::ICC_BPR1_EL1, 0);
        assert!(distributor.irq_pending(&gicr));
        assert_eq!(ack(&distributor, &mut gicr, true), 0);

        // EOI SGI 0 then SGI 4; deferred SGI 8 now becomes signalable.
        eoi(&distributor, &mut gicr, 0);
        assert!(!distributor.irq_pending(&gicr));
        eoi(&distributor, &mut gicr, 4);
        assert!(distributor.irq_pending(&gicr));
        assert_eq!(ack(&distributor, &mut gicr, true), 8);
        eoi(&distributor, &mut gicr, 8);
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_RPR_EL1),
            u64::from(IDLE_PRIORITY)
        );
    }

    #[test]
    fn hppir_ignores_priority_mask_and_running_priority() {
        let (distributor, mut gicr) = spi(39, true);
        assert!(mmio_write(&distributor, sgi_priority(4), &[0x20]));
        assert!(mmio_write(&distributor, sgi_priority(8), &[0xb0]));
        enable_sgis(&distributor, (1u32 << 4) | (1 << 8));

        set_sysreg(&distributor, &mut gicr, SystemReg::ICC_PMR_EL1, 0x80);
        gicr.raise(8);
        assert_eq!(ack(&distributor, &mut gicr, true), SPURIOUS_INTID);
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_HPPIR1_EL1),
            8
        );

        set_sysreg(&distributor, &mut gicr, SystemReg::ICC_PMR_EL1, 0xff);
        gicr.raise(4);
        assert_eq!(ack(&distributor, &mut gicr, true), 4);
        // SGI 8 cannot preempt SGI 4 but is still the highest pending.
        assert_eq!(ack(&distributor, &mut gicr, true), SPURIOUS_INTID);
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_HPPIR1_EL1),
            8
        );
        // Group 0 has nothing pending.
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_HPPIR0_EL1),
            u64::from(SPURIOUS_INTID)
        );
    }

    #[test]
    fn active_priority_registers_follow_ack_eoi_and_writes() {
        let (distributor, mut gicr) = spi(39, true);
        assert!(mmio_write(&distributor, sgi_priority(4), &[0x20]));
        enable_sgis(&distributor, 1u32 << 4);

        gicr.raise(4);
        assert_eq!(ack(&distributor, &mut gicr, true), 4);
        let active_bit = |priority| 1 << (priority_from_guest(priority) >> (8 - PRIORITY_BITS));
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_AP1R0_EL1),
            active_bit(0x20)
        );
        assert_eq!(sysreg(&distributor, &mut gicr, SystemReg::ICC_AP0R0_EL1), 0);

        // Clearing Group 0 active priorities leaves Group 1 in place.
        set_sysreg(&distributor, &mut gicr, SystemReg::ICC_AP0R0_EL1, 0);
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_RPR_EL1),
            0x20
        );

        // Restoring active priorities restores the running priority.
        set_sysreg(
            &distributor,
            &mut gicr,
            SystemReg::ICC_AP1R0_EL1,
            active_bit(0x10),
        );
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_RPR_EL1),
            0x10
        );
        set_sysreg(
            &distributor,
            &mut gicr,
            SystemReg::ICC_AP1R0_EL1,
            active_bit(0x20),
        );

        eoi(&distributor, &mut gicr, 4);
        assert_eq!(sysreg(&distributor, &mut gicr, SystemReg::ICC_AP1R0_EL1), 0);
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_RPR_EL1),
            u64::from(IDLE_PRIORITY)
        );
    }

    #[test]
    fn active_state_writes_do_not_change_running_priority() {
        let (distributor, mut gicr) = spi(39, true);
        assert!(mmio_write(&distributor, sgi_priority(4), &[0x20]));
        assert!(mmio_write(&distributor, sgi_priority(8), &[0x40]));
        enable_sgis(&distributor, (1u32 << 0) | (1 << 4) | (1 << 8));

        // Marking priority-0 SGI 0 active does not block other interrupts.
        assert!(mmio_write(
            &distributor,
            sgi_reg(GicrSgiRegister::ISACTIVER0),
            &1u32.to_le_bytes()
        ));
        let spi_active = u64::from(GicdRegister::ISACTIVER.start) + 4;
        assert!(mmio_write(
            &distributor,
            spi_active,
            &(1u32 << 7).to_le_bytes()
        ));
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_RPR_EL1),
            u64::from(IDLE_PRIORITY)
        );
        gicr.raise(4);
        assert_eq!(ack(&distributor, &mut gicr, true), 4);

        // Deactivating SGI 4 does not drop its priority before EOI.
        assert!(mmio_write(
            &distributor,
            sgi_reg(GicrSgiRegister::ICACTIVER0),
            &(1u32 << 4).to_le_bytes()
        ));
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_RPR_EL1),
            0x20
        );
        gicr.raise(8);
        assert_eq!(ack(&distributor, &mut gicr, true), SPURIOUS_INTID);
        eoi(&distributor, &mut gicr, 4);
        assert_eq!(ack(&distributor, &mut gicr, true), 8);
    }

    #[test]
    fn non_secure_view_keeps_interrupts_in_group1() {
        let (distributor, mut gicr) = spi(39, true);
        let mut word = [0u8; 4];

        // Two Security states, seen from the Non-secure side.
        assert!(distributor.read(u64::from(GicdRegister::TYPER.0), &mut word));
        assert!(aarch64defs::gic::GicdTyper::from(u32::from_le_bytes(word)).security_extn());
        assert!(distributor.read(u64::from(GicdRegister::CTLR.0), &mut word));
        assert!(!aarch64defs::gic::GicdCtlr::from(u32::from_le_bytes(word)).ds());

        // The group registers are RAZ/WI, and interrupts stay in Group 1.
        let gicd_igroupr1 = u64::from(GicdRegister::IGROUPR.start) + 4;
        assert!(mmio_write(&distributor, gicd_igroupr1, &0u32.to_le_bytes()));
        assert!(distributor.read(gicd_igroupr1, &mut word));
        assert_eq!(word, [0; 4]);
        assert!(mmio_write(
            &distributor,
            sgi_reg(GicrSgiRegister::IGROUPR0),
            &0u32.to_le_bytes()
        ));
        assert!(distributor.read(sgi_reg(GicrSgiRegister::IGROUPR0), &mut word));
        assert_eq!(word, [0; 4]);

        enable_sgis(&distributor, 1u32 << 2);
        gicr.raise(2);
        distributor.set_pending(39, true);
        assert!(distributor.irq_pending(&gicr));
        assert_eq!(ack(&distributor, &mut gicr, false), SPURIOUS_INTID);
        assert_eq!(
            sysreg(&distributor, &mut gicr, SystemReg::ICC_HPPIR0_EL1),
            u64::from(SPURIOUS_INTID)
        );
        assert_eq!(ack(&distributor, &mut gicr, true), 2);
        eoi(&distributor, &mut gicr, 2);
        assert_eq!(ack(&distributor, &mut gicr, true), 39);
    }

    #[test]
    fn mmio_writes_wake_the_affected_vp() {
        let (distributor, _gicrs) = distributor(2);
        let mut woken = Vec::new();

        let vp1_ispendr = sgi_reg(GicrSgiRegister::ISPENDR0) + aarch64defs::GIC_REDISTRIBUTOR_SIZE;
        assert!(
            distributor.write(vp1_ispendr, &(1u32 << 3).to_le_bytes(), |vp| {
                woken.push(vp)
            })
        );
        assert_eq!(woken, [1]);

        // A distributor write wakes only VPs that now have a deliverable SPI:
        // enabling pending SPI 40 wakes its target, VP 0.
        assert_eq!(distributor.set_pending(40, true), None);
        woken.clear();
        let gicd_isenabler1 = u64::from(GicdRegister::ISENABLER.start) + 4;
        assert!(
            distributor.write(gicd_isenabler1, &(1u32 << 8).to_le_bytes(), |vp| {
                woken.push(vp)
            })
        );
        assert_eq!(woken, [0]);

        // Retargeting it to VP 1 wakes VP 1.
        woken.clear();
        let irouter40 = u64::from(GicdRegister::IROUTER.start) + 40 * 8;
        assert!(distributor.write(irouter40, &1u64.to_le_bytes(), |vp| woken.push(vp)));
        assert_eq!(woken, [1]);
    }

    #[test]
    fn spis_follow_irouter() {
        let (distributor, mut gicrs) = distributor(2);
        enable_spi(&distributor, 40);

        // Route SPI 40 to VP 1 (Aff0 = 1). The 1-of-N mode bit reads as zero.
        let irouter40 = u64::from(GicdRegister::IROUTER.start) + 40 * 8;
        assert!(mmio_write(
            &distributor,
            irouter40,
            &(1u64 << 31 | 1).to_le_bytes()
        ));
        let mut route = [0u8; 8];
        assert!(distributor.read(irouter40, &mut route));
        assert_eq!(u64::from_le_bytes(route), 1);

        assert_eq!(distributor.set_pending(40, true), Some(1));
        let [vp0, vp1] = &mut gicrs[..] else {
            unreachable!()
        };
        assert!(!distributor.irq_pending(vp0));
        assert_eq!(ack(&distributor, vp0, true), SPURIOUS_INTID);
        assert!(distributor.irq_pending(vp1));
        assert_eq!(ack(&distributor, vp1, true), 40);
        distributor.set_pending(40, false);
        eoi(&distributor, vp1, 40);

        // An affinity that matches no VP falls back to VP 0.
        assert!(mmio_write(&distributor, irouter40, &0x77u64.to_le_bytes()));
        assert_eq!(distributor.set_pending(40, true), Some(0));
        assert_eq!(ack(&distributor, vp0, true), 40);
    }

    #[test]
    fn irouter_halves_can_be_accessed_separately() {
        let (distributor, _gicrs) = distributor(2);
        enable_spi(&distributor, 40);
        let irouter40 = u64::from(GicdRegister::IROUTER.start) + 40 * 8;

        // Route SPI 40 to VP 1 through the low half.
        assert!(mmio_write(&distributor, irouter40, &1u32.to_le_bytes()));
        assert_eq!(distributor.set_pending(40, true), Some(1));
        let mut half = [0u8; 4];
        assert!(distributor.read(irouter40, &mut half));
        assert_eq!(u32::from_le_bytes(half), 1);

        // Aff3 is in the high half. No VP has this one, so SPI 40 falls
        // back to VP 0.
        let mut woken = Vec::new();
        assert!(distributor.write(irouter40 + 4, &1u32.to_le_bytes(), |vp| woken.push(vp)));
        assert_eq!(woken, [0]);
        assert!(distributor.read(irouter40 + 4, &mut half));
        assert_eq!(u32::from_le_bytes(half), 1);
        let mut route = [0u8; 8];
        assert!(distributor.read(irouter40, &mut route));
        assert_eq!(u64::from_le_bytes(route), 1 << 32 | 1);
    }

    #[test]
    fn split_eoi_deactivates_spis_from_any_cpu() {
        let (distributor, mut gicrs) = distributor(2);
        enable_spi(&distributor, 40);
        for gicr in &mut gicrs {
            set_sysreg(&distributor, gicr, SystemReg::ICC_CTLR_EL1, 2);
        }
        let [vp0, vp1] = &mut gicrs[..] else {
            unreachable!()
        };

        distributor.set_pending(40, true);
        assert_eq!(ack(&distributor, vp0, true), 40);
        // Priority drop alone leaves SPI 40 active.
        eoi(&distributor, vp0, 40);
        distributor.set_pending(40, true);
        assert_eq!(ack(&distributor, vp0, true), SPURIOUS_INTID);

        set_sysreg(&distributor, vp1, SystemReg::ICC_DIR_EL1, 40);
        assert_eq!(ack(&distributor, vp0, true), 40);
    }

    #[test]
    fn spi_range_follows_the_interrupt_count() {
        let (distributor, _gicrs) = distributor(1);
        let mut word = [0u8; 4];
        assert!(distributor.read(u64::from(GicdRegister::TYPER.0), &mut word));
        let typer = aarch64defs::gic::GicdTyper::from(u32::from_le_bytes(word));
        assert_eq!(typer.it_lines_number(), 192 / 32 - 1);
        // INTIDs are 10 bits wide whatever the SPI count: the special INTIDs
        // need that many.
        assert_eq!(typer.id_bits(), 9);
        enable_spi(&distributor, 191);
        assert_eq!(distributor.set_pending(191, true), Some(0));
        assert_eq!(distributor.set_pending(192, true), None);
        assert_eq!(distributor.set_pending(1000, true), None);
        assert_eq!(distributor.set_pending(31, true), None);
    }

    #[test]
    fn raise_ignores_out_of_range_intids() {
        let (distributor, mut gicrs) = distributor(1);
        let gicr = &mut gicrs[0];
        gicr.raise(32);
        gicr.raise(255);
        assert!(!distributor.raise_ppi(vm_topology::processor::VpIndex::new(0), 64));
        assert!(!gicr.is_pending_or_active(0));
        assert!(!distributor.irq_pending(gicr));
    }
}

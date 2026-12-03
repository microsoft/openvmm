// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A very incomplete implementation of ARM GICv3.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

pub use gicd::Distributor;
pub use gicr::Redistributor;

/// Handles a byte or word read of `IPRIORITYR` starting at `first_intid`.
fn read_priorities(priority: &[u8], first_intid: usize, data: &mut [u8]) {
    match priority.get(first_intid..first_intid + data.len()) {
        Some(priority) => data.copy_from_slice(priority),
        None => data.fill(0),
    }
}

/// Handles a byte or word write of `IPRIORITYR` starting at `first_intid`.
fn write_priorities(priority: &mut [u8], first_intid: usize, data: &[u8]) {
    if let Some(priority) = priority.get_mut(first_intid..first_intid + data.len()) {
        priority.copy_from_slice(data);
    }
}

mod gicd {
    use super::Redistributor;
    use super::gicr::SharedState;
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
    use std::sync::Arc;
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
        #[inspect(iter_by_index)]
        pending: Vec<u32>,
        #[inspect(iter_by_index)]
        active: Vec<u32>,
        #[inspect(iter_by_index)]
        enable: Vec<u32>,
        #[inspect(iter_by_index)]
        cfg: Vec<u32>,
        /// Indexed by INTID; the SGI and PPI entries are unused.
        #[inspect(iter_by_index)]
        priority: Vec<u8>,
        #[inspect(iter_by_index)]
        route: Vec<u64>,
        enable_grp0: bool,
        enable_grp1: bool,
    }

    impl Distributor {
        pub fn new(gicd_base: u64, gicr_range: MemoryRange, max_spis: u32) -> Self {
            let n = (max_spis as usize + 1) / 32;
            Self {
                state: Mutex::new(DistributorState {
                    pending: vec![0; n],
                    active: vec![0; n],
                    enable: vec![0; n],
                    cfg: vec![0; n * 2],
                    priority: vec![0; n * 32],
                    route: vec![0; n * 64],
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

        pub fn set_pending(&self, intid: u32, pending: bool) -> Option<u32> {
            let mut state = self.state.lock();
            let edge_triggered = state.cfg[intid as usize / 16] & (2 << ((intid & 15) * 2)) != 0;
            if !pending && edge_triggered {
                return None;
            }
            let v = &mut state.pending[intid as usize / 32];
            let mask = 1 << (intid & 31);
            if (*v & mask != 0) != pending {
                tracing::debug!(intid, pending, "set pending");
            }
            if pending {
                *v |= mask;
                Some(0)
            } else {
                *v &= !mask;
                None
            }
        }

        pub fn irq_pending(&self, gicr: &Redistributor) -> bool {
            if gicr.irq_pending() {
                return true;
            }
            if gicr.index != 0 {
                return false;
            }
            let state = self.state.lock();
            state
                .pending
                .iter()
                .zip(&state.active)
                .zip(&state.enable)
                .any(|((&p, &a), e)| p & !a & e != 0)
        }

        pub fn ack(&self, gicr: &mut Redistributor, group1: bool) -> u32 {
            if let Some(intid) = gicr.ack(group1) {
                return intid;
            }
            if gicr.index != 0 {
                return 1023;
            }
            let mut state = self.state.lock();
            let state = &mut *state;
            if let Some((i, (p, a))) = state
                .pending
                .iter_mut()
                .zip(&mut state.active)
                .enumerate()
                .find(|(_, (p, a))| **p & !**a != 0)
            {
                let v = 31 - (*p & !*a).leading_zeros();
                *p &= !(1 << v);
                *a |= 1 << v;
                let intid = i as u32 * 32 + v;
                tracing::debug!(intid, "gicd ack");
                intid
            } else {
                1023
            }
        }

        pub fn write_sysreg(
            &self,
            gicr: &mut Redistributor,
            reg: SystemReg,
            value: u64,
            wake: impl FnMut(usize),
        ) -> bool {
            match reg {
                SystemReg::ICC_EOIR0_EL1 => self.eoi(gicr, false, value as u32),
                SystemReg::ICC_EOIR1_EL1 => self.eoi(gicr, true, value as u32),
                SystemReg::ICC_SGI0R_EL1 => self.sgi(gicr, false, value, wake),
                SystemReg::ICC_SGI1R_EL1 => self.sgi(gicr, true, value, wake),
                _ => return false,
            }
            true
        }

        fn sgi(
            &self,
            this: &mut Redistributor,
            _group1: bool,
            value: u64,
            mut wake: impl FnMut(usize),
        ) {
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
                _ => return None,
            };
            Some(v)
        }

        fn eoi(&self, gicr: &mut Redistributor, group1: bool, intid: u32) {
            if intid < 32 {
                gicr.eoi(group1, intid);
                return;
            }
            if gicr.index != 0 {
                return;
            }
            tracing::debug!(intid, "gicd eoi");
            let v = &mut self.state.lock().active[intid as usize / 32];
            *v &= !(1 << (intid & 31));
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
                r if GicdRegister::ICFGR.contains(&r.0) => {
                    let n = (r.0 & 0xff) / 4;
                    if n >= 2 {
                        if let Some(cfg) = self.state.lock().cfg.get_mut(n as usize) {
                            // The low bit of each bit pair is res0.
                            *cfg = value & 0xaaaaaaaa;
                        }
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
                    .with_it_lines_number(31)
                    .with_security_extn(true)
                    .with_id_bits(5)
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
                    let n = (r.0 & 0x7f) / 4;
                    self.state
                        .lock()
                        .pending
                        .get(n as usize)
                        .copied()
                        .unwrap_or(0)
                }
                _ => return None,
            };
            Some(v)
        }

        fn write64(&self, address: GicdRegister, value: u64) -> bool {
            assert!(address.0 & 7 == 0);
            match address {
                r if GicdRegister::IROUTER.contains(&r.0) => {
                    let n = (r.0 & 0x1fff) / 8;
                    if n >= 32 {
                        if let Some(route) = self.state.lock().route.get_mut(n as usize) {
                            *route = value;
                        }
                    }
                }
                _ => return false,
            }
            true
        }

        fn read64(&self, address: GicdRegister) -> Option<u64> {
            assert!(address.0 & 7 == 0);
            let v = match address {
                r if GicdRegister::IROUTER.contains(&r.0) => {
                    let n = (r.0 & 0x1fff) / 8;
                    self.state
                        .lock()
                        .route
                        .get(n as usize)
                        .copied()
                        .unwrap_or(0)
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

        pub fn write(&self, address: u64, data: &[u8]) -> bool {
            if self.gicd_range.contains_addr(address) {
                self.write_gicd(address - self.gicd_range.start(), data);
            } else if self.gicr_range.contains_addr(address) {
                let vp = (address - self.gicr_range.start()) / aarch64defs::GIC_REDISTRIBUTOR_SIZE;
                if let Some(gicr) = self.gicr.get(vp as usize) {
                    gicr.write(address - self.gicr_range.start(), data);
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
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::Ordering;

    #[derive(Debug, Inspect)]
    pub struct Redistributor {
        #[inspect(flatten)]
        pub(super) shared: Arc<SharedState>,
        pub(super) index: usize,
    }

    #[derive(Debug, Inspect)]
    pub(crate) struct SharedState {
        pub(super) pending: AtomicU32,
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
        pub fn raise(&self, intid: u32) -> bool {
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
                mpidr: mpidr.into(),
                last,
                mutable: Mutex::new(SharedMutState {
                    active: 0,
                    enable: 0,
                    ppi_cfg: 0,
                    priority: [0; 32],
                    sleep: false,
                }),
            });
            (
                Self {
                    index,
                    shared: shared.clone(),
                },
                shared,
            )
        }

        pub fn raise(&mut self, intid: u32) {
            self.shared.pending.fetch_or(1 << intid, Ordering::Relaxed);
        }

        pub(crate) fn irq_pending(&self) -> bool {
            let pending = self.shared.pending.load(Ordering::Relaxed);
            if pending == 0 {
                return false;
            }
            let state = self.shared.mutable.lock();
            (pending & !state.active & state.enable) != 0
        }

        pub fn is_pending_or_active(&self, intid: u32) -> bool {
            let state = self.shared.mutable.lock();
            (self.shared.pending.load(Ordering::Relaxed) | state.active) & (1 << intid) != 0
        }

        pub(crate) fn ack(&mut self, _group1: bool) -> Option<u32> {
            let pending = self.shared.pending.load(Ordering::Relaxed);
            if pending == 0 {
                None
            } else {
                let mut state = self.shared.mutable.lock();
                let intid = (pending & !state.active).highest_one()?;
                tracing::trace!(intid, "ack");
                self.shared
                    .pending
                    .fetch_and(!(1 << intid), Ordering::Relaxed);
                state.active |= 1 << intid;
                Some(intid)
            }
        }

        pub(crate) fn eoi(&mut self, _group1: bool, intid: u32) {
            assert!(intid < 32);
            tracing::trace!(intid, "eoi");
            self.shared.mutable.lock().active &= !(1 << intid);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use test_with_tracing::test;

        #[test]
        fn distributor_ack_skips_active_and_empty_bits() {
            let mut distributor = crate::Distributor::new(
                0,
                memory_range::MemoryRange::new(
                    0x100000..0x100000 + aarch64defs::GIC_REDISTRIBUTOR_SIZE,
                ),
                64,
            );
            let mut gicr = distributor.add_redistributor(0, true);
            assert_eq!(distributor.ack(&mut gicr, true), 1023);

            distributor.set_pending(32, true);
            distributor.set_pending(63, true);
            assert_eq!(distributor.ack(&mut gicr, true), 63);
            assert_eq!(distributor.ack(&mut gicr, true), 32);
            assert_eq!(distributor.ack(&mut gicr, true), 1023);

            distributor.set_pending(63, true);
            assert_eq!(distributor.ack(&mut gicr, true), 1023);
        }

        #[test]
        fn ack_selects_highest_pending_inactive_bit() {
            let (mut gicr, _) = Redistributor::new(0, 0, true);
            assert_eq!(gicr.ack(true), None);

            for intid in [0, 7, 31] {
                gicr.raise(intid);
            }
            assert_eq!(gicr.ack(true), Some(31));
            assert_eq!(gicr.ack(true), Some(7));
            assert_eq!(gicr.ack(true), Some(0));
            assert_eq!(gicr.ack(true), None);

            gicr.raise(31);
            assert_eq!(gicr.ack(true), None);
            gicr.eoi(true, 31);
            assert_eq!(gicr.ack(true), Some(31));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aarch64defs::SystemReg;
    use aarch64defs::gic::GicdRegister;
    use memory_range::MemoryRange;
    use test_with_tracing::test;

    fn spi(intid: u32, edge: bool) -> (Distributor, Redistributor) {
        let mut distributor = Distributor::new(
            0,
            MemoryRange::new(0x20000..0x20000 + aarch64defs::GIC_REDISTRIBUTOR_SIZE),
            160,
        );
        let redistributor = distributor.add_redistributor(0, true);
        assert!(distributor.write(
            u64::from(GicdRegister::ICFGR.start) + u64::from(intid / 16 * 4),
            &(u32::from(edge) << ((intid & 15) * 2 + 1)).to_le_bytes(),
        ));
        assert!(distributor.write(
            u64::from(GicdRegister::ISENABLER.start) + u64::from(intid / 32 * 4),
            &(1u32 << (intid & 31)).to_le_bytes(),
        ));
        (distributor, redistributor)
    }

    #[test]
    fn edge_triggered_spi_pulse_stays_pending_until_acknowledged() {
        for intid in [32, 39, 47, 48, 63] {
            let (distributor, mut redistributor) = spi(intid, true);
            for _ in 0..2 {
                assert_eq!(distributor.set_pending(intid, true), Some(0));
                assert_eq!(distributor.set_pending(intid, false), None);
                assert!(distributor.irq_pending(&redistributor));
                assert_eq!(distributor.ack(&mut redistributor, true), intid);
                assert!(!distributor.irq_pending(&redistributor));
                assert!(distributor.write_sysreg(
                    &mut redistributor,
                    SystemReg::ICC_EOIR1_EL1,
                    u64::from(intid),
                    |_| {},
                ));
                assert_eq!(distributor.ack(&mut redistributor, true), 1023);
            }
        }
    }

    #[test]
    fn non_secure_view_keeps_interrupts_in_group1() {
        let (distributor, redistributor) = spi(39, true);
        let mut word = [0u8; 4];

        // Two Security states, seen from the Non-secure side.
        assert!(distributor.read(u64::from(GicdRegister::TYPER.0), &mut word));
        assert!(aarch64defs::gic::GicdTyper::from(u32::from_le_bytes(word)).security_extn());
        assert!(distributor.read(u64::from(GicdRegister::CTLR.0), &mut word));
        assert!(!aarch64defs::gic::GicdCtlr::from(u32::from_le_bytes(word)).ds());

        // The group registers are RAZ/WI, and interrupts stay in Group 1, so an
        // SGI is delivered without the guest configuring its group.
        let gicd_igroupr1 = u64::from(GicdRegister::IGROUPR.start) + 4;
        assert!(distributor.write(gicd_igroupr1, &0u32.to_le_bytes()));
        assert!(distributor.read(gicd_igroupr1, &mut word));
        assert_eq!(word, [0; 4]);
        let sgi_base = 0x20000 + 0x10000;
        let igroupr0 = sgi_base + u64::from(aarch64defs::gic::GicrSgiRegister::IGROUPR0.0);
        assert!(distributor.write(igroupr0, &0u32.to_le_bytes()));
        assert!(distributor.read(igroupr0, &mut word));
        assert_eq!(word, [0; 4]);

        let isenabler0 = sgi_base + u64::from(aarch64defs::gic::GicrSgiRegister::ISENABLER0.0);
        assert!(distributor.write(isenabler0, &(1u32 << 2).to_le_bytes()));
        let mut redistributor = redistributor;
        redistributor.raise(2);
        assert!(distributor.irq_pending(&redistributor));
    }

    #[test]
    fn byte_priority_access_updates_single_interrupt_lane() {
        let (distributor, _redistributor) = spi(39, false);

        // Byte writes and reads on GICD_IPRIORITYR (SPIs 35 and 39).
        let gicd_word = u64::from(GicdRegister::IPRIORITYR.start) + 32;
        assert!(distributor.write(gicd_word, &0x10203048u32.to_le_bytes()));
        assert!(distributor.write(gicd_word + 3, &[0x40]));
        assert!(distributor.write(gicd_word + 7, &[0x50]));

        let mut word = [0u8; 4];
        assert!(distributor.read(gicd_word, &mut word));
        assert_eq!(u32::from_le_bytes(word), 0x40203048);

        let mut byte = [0u8; 1];
        assert!(distributor.read(gicd_word + 3, &mut byte));
        assert_eq!(byte, [0x40]);
        assert!(distributor.read(gicd_word + 7, &mut byte));
        assert_eq!(byte, [0x50]);

        // Byte writes and reads on GICR_IPRIORITYR (SGI 8 and PPI 27).
        let gicr_priority =
            0x20000 + 0x10000 + u64::from(aarch64defs::gic::GicrSgiRegister::IPRIORITYR.start);
        assert!(distributor.write(gicr_priority + 8, &0xa8b0c0d0u32.to_le_bytes()));
        assert!(distributor.write(gicr_priority + 8, &[0x30]));
        assert!(distributor.write(gicr_priority + 27, &[0x60]));

        assert!(distributor.read(gicr_priority + 8, &mut word));
        assert_eq!(u32::from_le_bytes(word), 0xa8b0c030);
        assert!(distributor.read(gicr_priority + 8, &mut byte));
        assert_eq!(byte, [0x30]);
        assert!(distributor.read(gicr_priority + 27, &mut byte));
        assert_eq!(byte, [0x60]);
    }

    #[test]
    fn level_triggered_spi_deassertion_clears_pending() {
        let (distributor, mut redistributor) = spi(39, false);
        distributor.set_pending(39, true);
        assert!(distributor.irq_pending(&redistributor));
        distributor.set_pending(39, false);
        assert!(!distributor.irq_pending(&redistributor));
        assert_eq!(distributor.ack(&mut redistributor, true), 1023);
    }

    #[test]
    fn priority_write_preserves_level_triggered_spi_configuration() {
        let (distributor, mut redistributor) = spi(130, false);
        let address = u64::from(GicdRegister::IPRIORITYR.start) + 8 * 4;
        assert!(distributor.write(address, &0xa0a0a0a0u32.to_le_bytes()));
        let mut priority = [0; 4];
        assert!(distributor.read(address, &mut priority));
        assert_eq!(u32::from_le_bytes(priority), 0xa0a0a0a0);

        distributor.set_pending(130, true);
        assert!(distributor.irq_pending(&redistributor));
        distributor.set_pending(130, false);
        assert!(!distributor.irq_pending(&redistributor));
        assert_eq!(distributor.ack(&mut redistributor, true), 1023);
    }
}

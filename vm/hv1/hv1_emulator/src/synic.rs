// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Synthetic interrupt controller emulation.

use crate::RequestInterrupt;
use crate::VtlProtectAccess;
use crate::pages::OverlayPage;
use hvdef::HV_MESSAGE_SIZE;
use hvdef::HV_PAGE_SIZE_USIZE;
use hvdef::HvAllArchRegisterName;
use hvdef::HvError;
use hvdef::HvMessage;
use hvdef::HvMessageHeader;
use hvdef::HvMessageType;
use hvdef::HvRegisterName;
use hvdef::HvRegisterValue;
use hvdef::HvRegisterVsmVina;
use hvdef::HvResult;
use hvdef::HvSynicSimpSiefp;
use hvdef::HvSynicStimerConfig;
use hvdef::NUM_SINTS;
use hvdef::TimerMessagePayload;
use inspect::Inspect;
use parking_lot::RwLock;
use std::array;
use std::mem::offset_of;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use virt::x86::MsrError;
use vm_topology::processor::VpIndex;
use zerocopy::IntoBytes;

/// The virtual processor synthetic interrupt controller state.
#[derive(Inspect)]
pub struct ProcessorSynic {
    #[inspect(flatten)]
    sints: SintState,
    #[inspect(iter_by_index)]
    timers: [Timer; hvdef::NUM_TIMERS],
    #[inspect(skip)]
    shared: Arc<RwLock<SharedProcessorState>>,
    #[inspect(debug)]
    vina: HvRegisterVsmVina,
}

#[derive(Inspect)]
struct SintState {
    #[inspect(hex, with = "|&x| u64::from(x)")]
    siefp: HvSynicSimpSiefp,
    #[inspect(hex, with = "|&x| u64::from(x)")]
    simp: HvSynicSimpSiefp,
    simp_page: OverlayPage,
    #[inspect(hex, with = "|&x| u64::from(x)")]
    scontrol: hvdef::HvSynicScontrol,
    #[inspect(
        hex,
        with = "|x| inspect::iter_by_index(x).map_value(|x| u64::from(*x))"
    )]
    sint: [hvdef::HvSynicSint; NUM_SINTS],
    pending_sints: u16,
    ready_sints: u16,
}

impl Default for SintState {
    fn default() -> Self {
        Self {
            siefp: HvSynicSimpSiefp::new(),
            simp: HvSynicSimpSiefp::new(),
            simp_page: OverlayPage::default(),
            scontrol: hvdef::HvSynicScontrol::new().with_enabled(true),
            sint: [hvdef::HvSynicSint::new().with_masked(true); NUM_SINTS],
            pending_sints: 0,
            ready_sints: 0,
        }
    }
}

#[derive(Default, Inspect)]
struct Timer {
    #[inspect(hex, with = "|&x| u64::from(x)")]
    config: HvSynicStimerConfig,
    count: u64,
    reevaluate: bool,
    due_time: Option<u64>,
}

#[derive(Inspect)]
struct SharedProcessorState {
    online: bool,
    enabled: bool,
    siefp_page: OverlayPage,
    #[inspect(
        hex,
        with = "|x| inspect::iter_by_index(x).map_value(|x| u64::from(*x))"
    )]
    sint: [hvdef::HvSynicSint; NUM_SINTS],
}

impl SharedProcessorState {
    fn new() -> Self {
        Self {
            online: false,
            enabled: false,
            siefp_page: OverlayPage::default(),
            sint: [hvdef::HvSynicSint::new(); NUM_SINTS],
        }
    }

    fn at_reset() -> Self {
        Self {
            online: true,
            enabled: true,
            siefp_page: OverlayPage::default(),
            sint: [hvdef::HvSynicSint::new().with_masked(true); NUM_SINTS],
        }
    }

    fn reset(&mut self, prot_access: &mut dyn VtlProtectAccess) {
        self.siefp_page.reset(prot_access);
        *self = Self::at_reset();
    }
}

/// A partition-wide synthetic interrupt controller.
#[derive(Inspect)]
pub struct GlobalSynic {
    #[inspect(iter_by_index)]
    vps: Vec<Arc<RwLock<SharedProcessorState>>>,
}

fn sint_interrupt(request: &mut dyn RequestInterrupt, sint: hvdef::HvSynicSint) {
    assert!(
        !sint.masked() && !sint.proxy(),
        "caller should have verified sint was ready"
    );
    if !sint.polling() {
        request.request_interrupt(sint.vector().into(), sint.auto_eoi());
    }
}

impl Timer {
    fn set_count(&mut self, v: u64) {
        self.count = v;
        if self.config.auto_enable() && self.count != 0 {
            self.config.set_enabled(true);
        }
        self.reevaluate = true;
    }

    fn set_count_at(&mut self, v: u64, ref_time: u64) {
        self.count = v;
        if self.config.auto_enable() && self.count != 0 {
            self.config.set_enabled(true);
        }
        self.reevaluate = false;
        self.due_time = if self.config.enabled() && self.count != 0 {
            Some(if self.config.periodic() {
                ref_time.wrapping_add(self.count)
            } else {
                self.count
            })
        } else {
            None
        };
    }

    fn evaluate(
        &mut self,
        timer_index: u32,
        sints: &mut SintState,
        ref_time_now: u64,
        interrupt: &mut dyn RequestInterrupt,
    ) -> Option<u64> {
        if self.reevaluate {
            self.reevaluate = false;
            self.due_time = if self.config.enabled() && self.count != 0 {
                Some(if self.config.periodic() {
                    ref_time_now.wrapping_add(self.count)
                } else {
                    self.count
                })
            } else {
                None
            };
        }

        let due_time = self.due_time?;
        let delta = due_time.wrapping_sub(ref_time_now);
        if delta.cast_signed() > 0 {
            return Some(due_time);
        }

        if self.config.direct_mode() {
            interrupt.request_interrupt(self.config.apic_vector().into(), false);
        } else {
            let sint_index = self.config.sint();
            let sint = sints.sint[sint_index as usize];
            if sint.proxy()
                || sint.masked()
                || sints.pending_sints & (1 << sint_index) != 0
                || !sints.check_sint_ready(sint_index)
            {
                return None;
            }

            let payload = TimerMessagePayload {
                timer_index,
                reserved: 0,
                expiration_time: due_time,
                delivery_time: ref_time_now,
            };

            let message = HvMessage::new(
                HvMessageType::HvMessageTypeTimerExpired,
                0,
                payload.as_bytes(),
            );

            sints.post_message(sint_index, &message, &mut *interrupt);
        }

        // One-shot timers must be disabled upon expiration.
        if !self.config.periodic() {
            self.config.set_enabled(false);
        }

        self.due_time = if self.config.periodic() {
            Some(ref_time_now.wrapping_add(self.count))
        } else {
            None
        };

        self.due_time
    }
}

/// Error returned when trying to wait for readiness or signal events to a
/// proxied SINT.
pub struct SintProxied;

impl GlobalSynic {
    /// Returns a new instance of the synthetic interrupt controller.
    pub fn new(max_vp_count: u32) -> Self {
        Self {
            vps: (0..max_vp_count)
                .map(|_| Arc::new(RwLock::new(SharedProcessorState::new())))
                .collect(),
        }
    }

    /// Signals an event to the specified virtual processor.
    ///
    /// `interrupt` is called with the target APIC vector while holding a lock
    /// preventing the synic state from changing.
    ///
    /// Returns `true` if the event flag is newly signaled.
    pub fn signal_event(
        &self,
        vp: VpIndex,
        sint_index: u8,
        flag: u16,
        interrupt: &mut dyn RequestInterrupt,
    ) -> Result<bool, SintProxied> {
        let Some(vp) = self.vps.get(vp.index() as usize) else {
            return Ok(false);
        };
        let vp = vp.read();
        let sint_index = sint_index as usize;
        if sint_index >= NUM_SINTS {
            return Ok(false);
        }
        let sint = vp.sint[sint_index];
        let flag = flag as usize;
        // Each SINT owns this many event flags in the SIEFP page
        if flag >= (HV_PAGE_SIZE_USIZE / NUM_SINTS) * 8 {
            return Ok(false);
        }
        if sint.proxy() {
            return Err(SintProxied);
        }
        if !vp.enabled || sint.masked() {
            return Ok(false);
        }
        let byte_offset = sint_index * (HV_PAGE_SIZE_USIZE / NUM_SINTS) + flag / 8;
        let mask = 1 << (flag % 8);
        if vp.siefp_page.pages()[0][byte_offset].fetch_or(mask, Ordering::SeqCst) & mask != 0 {
            return Ok(false);
        }
        sint_interrupt(interrupt, sint);
        Ok(true)
    }

    /// Adds a virtual processor to the synthetic interrupt controller state.
    pub fn add_vp(&self, vp_index: VpIndex) -> ProcessorSynic {
        let shared = self.vps[vp_index.index() as usize].clone();
        let old_shared = std::mem::replace(&mut *shared.write(), SharedProcessorState::at_reset());
        assert!(!old_shared.online);

        ProcessorSynic {
            sints: SintState::default(),
            timers: array::from_fn(|_| Timer::default()),
            shared,
            vina: HvRegisterVsmVina::new(),
        }
    }
}

impl ProcessorSynic {
    /// Resets the synic state back to its initial state.
    pub fn reset(&mut self, prot_access: &mut dyn VtlProtectAccess) {
        let Self {
            sints,
            timers,
            shared,
            vina,
        } = self;

        sints.reset(prot_access);
        *timers = array::from_fn(|_| Timer::default());
        shared.write().reset(prot_access);
        *vina = HvRegisterVsmVina::new();
    }

    /// Returns the event flags page register.
    pub fn siefp(&self) -> u64 {
        self.sints.siefp.into()
    }

    /// Returns the message page register.
    pub fn simp(&self) -> u64 {
        self.sints.simp.into()
    }

    /// Returns the `SCONTROL` register.
    pub fn scontrol(&self) -> u64 {
        self.sints.scontrol.into()
    }

    /// Returns the `SVERSION` register.
    pub fn sversion(&self) -> u64 {
        1
    }

    /// Returns the end-of-message register.
    pub fn eom(&self) -> u64 {
        0
    }

    /// Returns the specified `SINT` register.
    pub fn sint(&self, n: u8) -> u64 {
        self.sints.sint[n as usize].into()
    }

    /// Returns the set of SINTs that are proxied to the host.
    pub fn proxied_sints(&self) -> u16 {
        self.sints
            .sint
            .iter()
            .enumerate()
            .fold(0, |v, (i, s)| v | ((s.proxy() as u16) << i))
    }

    /// Returns the specified synthetic timer configuration register.
    pub fn stimer_config(&self, n: usize) -> u64 {
        self.timers[n].config.into()
    }

    /// Returns the specified synthetic timer count register.
    pub fn stimer_count(&self, n: usize) -> u64 {
        self.timers[n].count
    }

    /// Returns the value of the VINA register.
    pub fn vina(&self) -> HvRegisterVsmVina {
        self.vina
    }

    /// Sets the event flags page register.
    pub fn set_siefp(
        &mut self,
        v: u64,
        prot_access: &mut dyn VtlProtectAccess,
    ) -> Result<(), MsrError> {
        let siefp = HvSynicSimpSiefp::from(v);
        tracing::debug!(?siefp, "setting siefp");
        let mut shared = self.shared.write();
        shared
            .siefp_page
            .sync(siefp.enabled(), siefp.base_gpn(), prot_access)
            .map_err(|_| MsrError::InvalidAccess)?;
        self.sints.siefp = siefp;
        Ok(())
    }

    /// Sets the message page register.
    pub fn set_simp(
        &mut self,
        v: u64,
        prot_access: &mut dyn VtlProtectAccess,
    ) -> Result<(), MsrError> {
        let simp = HvSynicSimpSiefp::from(v);
        tracing::debug!(?simp, "setting simp");
        self.sints
            .simp_page
            .sync(simp.enabled(), simp.base_gpn(), prot_access)
            .map_err(|_| MsrError::InvalidAccess)?;
        self.sints.simp = simp;
        Ok(())
    }

    /// Sets the `SCONTROL` register.
    pub fn set_scontrol(&mut self, v: u64) {
        self.sints.scontrol = v.into();
        self.shared.write().enabled = self.sints.scontrol.enabled();
    }

    /// Performs an end-of-message operation.
    pub fn set_eom(&mut self, _v: u64) {
        // FUTURE: mark that the processor should scan message queues.
    }

    /// Sets the specified `SINT` register.
    pub fn set_sint(&mut self, n: usize, v: u64) {
        let sint = v.into();
        self.sints.sint[n] = sint;
        self.shared.write().sint[n] = sint;
    }

    /// Sets the specified synthetic timer configuration register.
    pub fn set_stimer_config(&mut self, n: usize, v: u64) {
        let config = v.into();
        self.timers[n].config = config;
        self.timers[n].reevaluate = true;
    }

    /// Sets the specified synthetic timer count register.
    pub fn set_stimer_count(&mut self, n: usize, v: u64) {
        self.timers[n].set_count(v);
    }

    /// Sets a synthetic timer count written at the given reference time.
    pub fn set_stimer_count_at(&mut self, n: usize, v: u64, ref_time: u64) {
        self.timers[n].set_count_at(v, ref_time);
    }

    /// Requests a notification when any of the requested sints has a free
    /// message slot.
    ///
    /// The free sints will be returned by [`Self::scan`].
    pub fn request_sint_readiness(&mut self, sints: u16) {
        self.sints.pending_sints = sints;
    }

    /// Writes a message to the message page.
    ///
    /// Returns `Err(HvError::ObjectInUse)` if the message slot is full.
    pub fn post_message(
        &mut self,
        sint_index: u8,
        message: &HvMessage,
        interrupt: &mut dyn RequestInterrupt,
    ) -> Result<(), HvError> {
        if sint_index as usize >= NUM_SINTS {
            return Err(HvError::InvalidSynicState);
        }
        let sint = &self.sints.sint[sint_index as usize];
        if sint.masked() || sint.proxy() {
            return Err(HvError::InvalidSynicState);
        }
        if self.sints.ready_sints & (1 << sint_index) == 0 {
            return Err(HvError::ObjectInUse);
        }

        self.sints.post_message(sint_index, message, interrupt);

        Ok(())
    }

    /// Writes an intercept message to the message page. Meant to be used on
    /// paths where the message can be written directly without using the
    /// message queues, as it marks the intercept sint as ready.
    ///
    /// Returns `Err(HvError::ObjectInUse)` if the message slot is full.
    pub fn post_intercept_message(
        &mut self,
        message: &HvMessage,
        interrupt: &mut dyn RequestInterrupt,
    ) -> Result<(), HvError> {
        if self
            .sints
            .check_sint_ready(hvdef::HV_SYNIC_INTERCEPTION_SINT_INDEX)
        {
            self.post_message(hvdef::HV_SYNIC_INTERCEPTION_SINT_INDEX, message, interrupt)
        } else {
            Err(HvError::ObjectInUse)
        }
    }

    fn reg_to_msr(reg: HvRegisterName) -> HvResult<u32> {
        Ok(match HvAllArchRegisterName(reg.0) {
            HvAllArchRegisterName::Sint0
            | HvAllArchRegisterName::Sint1
            | HvAllArchRegisterName::Sint2
            | HvAllArchRegisterName::Sint3
            | HvAllArchRegisterName::Sint4
            | HvAllArchRegisterName::Sint5
            | HvAllArchRegisterName::Sint6
            | HvAllArchRegisterName::Sint7
            | HvAllArchRegisterName::Sint8
            | HvAllArchRegisterName::Sint9
            | HvAllArchRegisterName::Sint10
            | HvAllArchRegisterName::Sint11
            | HvAllArchRegisterName::Sint12
            | HvAllArchRegisterName::Sint13
            | HvAllArchRegisterName::Sint14
            | HvAllArchRegisterName::Sint15 => {
                hvdef::HV_X64_MSR_SINT0 + (reg.0 - HvAllArchRegisterName::Sint0.0)
            }
            HvAllArchRegisterName::Scontrol => hvdef::HV_X64_MSR_SCONTROL,
            HvAllArchRegisterName::Sversion => hvdef::HV_X64_MSR_SVERSION,
            HvAllArchRegisterName::Sifp => hvdef::HV_X64_MSR_SIEFP,
            HvAllArchRegisterName::Sipp => hvdef::HV_X64_MSR_SIMP,
            HvAllArchRegisterName::Eom => hvdef::HV_X64_MSR_EOM,
            HvAllArchRegisterName::Stimer0Config
            | HvAllArchRegisterName::Stimer0Count
            | HvAllArchRegisterName::Stimer1Config
            | HvAllArchRegisterName::Stimer1Count
            | HvAllArchRegisterName::Stimer2Config
            | HvAllArchRegisterName::Stimer2Count
            | HvAllArchRegisterName::Stimer3Config
            | HvAllArchRegisterName::Stimer3Count => {
                hvdef::HV_X64_MSR_STIMER0_CONFIG + (reg.0 - HvAllArchRegisterName::Stimer0Config.0)
            }
            _ => {
                tracelimit::error_ratelimited!(?reg, "unknown synic register");
                return Err(HvError::UnknownRegisterName);
            }
        })
    }

    fn msrerr_to_hverr(err: MsrError) -> HvError {
        match err {
            MsrError::Unknown => HvError::UnknownRegisterName,
            MsrError::InvalidAccess => HvError::InvalidParameter,
        }
    }

    /// Writes a synthetic interrupt controller register.
    pub fn write_reg(
        &mut self,
        reg: HvRegisterName,
        v: HvRegisterValue,
        prot_access: &mut dyn VtlProtectAccess,
    ) -> HvResult<()> {
        match HvAllArchRegisterName(reg.0) {
            HvAllArchRegisterName::VsmVina => {
                let v = HvRegisterVsmVina::from(v.as_u64());
                if v.reserved() != 0 {
                    return Err(HvError::InvalidParameter);
                }
                self.vina = v;
            }
            _ => self
                .write_msr(Self::reg_to_msr(reg)?, v.as_u64(), prot_access)
                .map_err(Self::msrerr_to_hverr)?,
        }
        Ok(())
    }

    /// Writes an x64 MSR.
    pub fn write_msr(
        &mut self,
        msr: u32,
        v: u64,
        prot_access: &mut dyn VtlProtectAccess,
    ) -> Result<(), MsrError> {
        match msr {
            msr @ hvdef::HV_X64_MSR_STIMER0_CONFIG..=hvdef::HV_X64_MSR_STIMER3_COUNT => {
                let offset = msr - hvdef::HV_X64_MSR_STIMER0_CONFIG;
                let timer = (offset >> 1) as _;
                let is_count = offset & 1 != 0;
                if is_count {
                    self.set_stimer_count(timer, v);
                } else {
                    self.set_stimer_config(timer, v);
                }
            }
            _ => self.write_nontimer_msr(msr, v, prot_access)?,
        }
        Ok(())
    }

    /// Writes a non-synthetic-timer x64 MSR.
    pub fn write_nontimer_msr(
        &mut self,
        msr: u32,
        v: u64,
        prot_access: &mut dyn VtlProtectAccess,
    ) -> Result<(), MsrError> {
        match msr {
            hvdef::HV_X64_MSR_SCONTROL => self.set_scontrol(v),
            hvdef::HV_X64_MSR_SVERSION => return Err(MsrError::InvalidAccess),
            hvdef::HV_X64_MSR_SIEFP => self
                .set_siefp(v, prot_access)
                .map_err(|_| MsrError::InvalidAccess)?,
            hvdef::HV_X64_MSR_SIMP => self
                .set_simp(v, prot_access)
                .map_err(|_| MsrError::InvalidAccess)?,
            hvdef::HV_X64_MSR_EOM => self.set_eom(v),
            msr @ hvdef::HV_X64_MSR_SINT0..=hvdef::HV_X64_MSR_SINT15 => {
                self.set_sint((msr - hvdef::HV_X64_MSR_SINT0) as usize, v)
            }
            _ => return Err(MsrError::Unknown),
        }
        Ok(())
    }

    /// Reads a synthetic interrupt controller register.
    pub fn read_reg(&self, reg: HvRegisterName) -> HvResult<HvRegisterValue> {
        let v = match HvAllArchRegisterName(reg.0) {
            HvAllArchRegisterName::VsmVina => self.vina.into_bits(),
            _ => self
                .read_msr(Self::reg_to_msr(reg)?)
                .map_err(Self::msrerr_to_hverr)?,
        };
        Ok(v.into())
    }

    /// Reads an x64 MSR.
    pub fn read_msr(&self, msr: u32) -> Result<u64, MsrError> {
        let value = match msr {
            msr @ hvdef::HV_X64_MSR_STIMER0_CONFIG..=hvdef::HV_X64_MSR_STIMER3_COUNT => {
                let offset = msr - hvdef::HV_X64_MSR_STIMER0_CONFIG;
                let timer = (offset >> 1) as _;
                let is_count = offset & 1 != 0;
                if is_count {
                    self.stimer_count(timer)
                } else {
                    self.stimer_config(timer)
                }
            }
            _ => self.read_nontimer_msr(msr)?,
        };
        Ok(value)
    }

    /// Reads a non-synthetic-timer x64 MSR.
    pub fn read_nontimer_msr(&self, msr: u32) -> Result<u64, MsrError> {
        let value = match msr {
            hvdef::HV_X64_MSR_SCONTROL => self.scontrol(),
            hvdef::HV_X64_MSR_SVERSION => self.sversion(),
            hvdef::HV_X64_MSR_SIEFP => self.siefp(),
            hvdef::HV_X64_MSR_SIMP => self.simp(),
            hvdef::HV_X64_MSR_EOM => self.eom(),
            msr @ hvdef::HV_X64_MSR_SINT0..=hvdef::HV_X64_MSR_SINT15 => {
                self.sint((msr - hvdef::HV_X64_MSR_SINT0) as u8)
            }
            _ => return Err(MsrError::Unknown),
        };
        Ok(value)
    }

    /// Scans for pending messages and timers.
    ///
    /// Calls `interrupt` with the APIC vector to signal, possibly multiple
    /// times for different SINTs.
    ///
    /// Returns SINTs that are now deliverable after calls to
    /// [`Self::request_sint_readiness`].
    #[must_use]
    pub fn scan(
        &mut self,
        ref_time_now: u64,
        interrupt: &mut dyn RequestInterrupt,
    ) -> (u16, Option<u64>) {
        // Evaluate `ready_sints` for each pending SINT.
        if self.sints.pending_sints != 0 {
            for sint in 0..NUM_SINTS as u8 {
                if self.sints.pending_sints & (1 << sint) != 0 {
                    self.sints.check_sint_ready(sint);
                }
            }
        }

        // Scan for due timers.
        let mut next_ref_time: Option<u64> = None;
        if self
            .timers
            .iter()
            .any(|t| t.reevaluate || t.due_time.is_some())
        {
            for (timer_index, timer) in self.timers.iter_mut().enumerate() {
                if let Some(next) =
                    timer.evaluate(timer_index as u32, &mut self.sints, ref_time_now, interrupt)
                {
                    match next_ref_time.as_mut() {
                        Some(v) => *v = (*v).min(next),
                        None => next_ref_time = Some(next),
                    }
                }
            }
        }

        let ready_pending_sints = self.sints.ready_sints & self.sints.pending_sints;
        self.sints.pending_sints &= !ready_pending_sints;
        (ready_pending_sints, next_ref_time)
    }
}

impl SintState {
    fn post_message(
        &mut self,
        sint_index: u8,
        message: &HvMessage,
        interrupt: &mut dyn RequestInterrupt,
    ) {
        let sint = self.sint[sint_index as usize];

        assert!(
            !sint.masked() && !sint.proxy() && self.ready_sints & (1 << sint_index) != 0,
            "caller should have verified sint was ready"
        );

        let offset = sint_index as usize * HV_MESSAGE_SIZE;
        // The nonzero message type publishes the slot to the guest.
        let start = size_of::<HvMessageType>();
        self.simp_page
            .write_at(offset + start, &message.as_bytes()[start..]);
        self.simp_page.store_u32(offset, message.header.typ.0);
        self.ready_sints &= !(1 << sint_index);
        sint_interrupt(interrupt, sint);
    }

    fn check_sint_ready(&mut self, sint: u8) -> bool {
        if self.ready_sints & (1 << sint) != 0 {
            return true;
        }
        let offset = sint as usize * HV_MESSAGE_SIZE;
        if HvMessageType(self.simp_page.load_u32(offset)) != HvMessageType::HvMessageTypeNone {
            // Only set the pending bit. Rewriting a stale header could undo a
            // guest's concurrent clear of the type. Recheck in case it already
            // cleared the slot without seeing the pending bit.
            let flags = &self.simp_page.pages()[0][offset + offset_of!(HvMessageHeader, flags)];
            flags.fetch_or(
                hvdef::HvMessageFlags::new()
                    .with_message_pending(true)
                    .into(),
                Ordering::SeqCst,
            );
            if HvMessageType(self.simp_page.load_u32(offset)) != HvMessageType::HvMessageTypeNone {
                return false;
            }
        }
        self.ready_sints |= 1 << sint;
        true
    }

    fn reset(&mut self, prot_access: &mut dyn VtlProtectAccess) {
        self.simp_page.reset(prot_access);
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn occupied_message_slot_retains_payload_until_guest_clears_type() {
        let mut sints = SintState::default();
        sints.sint[3] = hvdef::HvSynicSint::new().with_vector(48);
        let offset = 3 * HV_MESSAGE_SIZE;
        let mut interrupts = Vec::new();
        let mut message = HvMessage::new(HvMessageType::HvMessageTypeTimerExpired, 42, &[1, 2, 3]);
        assert!(sints.check_sint_ready(3));
        sints.post_message(3, &message, &mut |vector, _| interrupts.push(vector));
        assert_eq!(interrupts, [48]);
        assert_eq!(
            &sints.simp_page.save_page()[offset..offset + HV_MESSAGE_SIZE],
            message.as_bytes()
        );
        assert!(!sints.check_sint_ready(3));
        message.header.flags.set_message_pending(true);
        assert_eq!(
            &sints.simp_page.save_page()[offset..offset + HV_MESSAGE_SIZE],
            message.as_bytes()
        );
        sints
            .simp_page
            .store_u32(offset, HvMessageType::HvMessageTypeNone.0);
        assert!(sints.check_sint_ready(3));
    }

    #[test]
    fn restored_periodic_timer_preserves_program_time() {
        let mut timer = Timer {
            config: HvSynicStimerConfig::new()
                .with_periodic(true)
                .with_auto_enable(true),
            ..Default::default()
        };

        timer.set_count_at(100, 1000);

        assert!(timer.config.enabled());
        assert_eq!(timer.due_time, Some(1100));
        assert!(!timer.reevaluate);
    }

    #[test]
    fn restored_oneshot_timer_preserves_absolute_deadline() {
        let mut timer = Timer {
            config: HvSynicStimerConfig::new().with_auto_enable(true),
            ..Default::default()
        };

        timer.set_count_at(2000, 1000);

        assert!(timer.config.enabled());
        assert_eq!(timer.due_time, Some(2000));
        assert!(!timer.reevaluate);
    }

    #[test]
    fn restored_expired_timer_is_evaluated() {
        let mut timer = Timer {
            config: HvSynicStimerConfig::new()
                .with_auto_enable(true)
                .with_direct_mode(true)
                .with_apic_vector(0x40),
            ..Default::default()
        };
        let mut sints = SintState::default();
        let mut requested = None;
        let mut interrupt = |vector, auto_eoi| requested = Some((vector, auto_eoi));

        timer.set_count_at(1000, 900);
        timer.evaluate(0, &mut sints, 1001, &mut interrupt);

        assert_eq!(requested, Some((0x40, false)));
        assert!(!timer.config.enabled());
        assert_eq!(timer.due_time, None);
    }
}

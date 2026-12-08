// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CMOS RTC device (MC146818 compatible), as found on PC (and PC compatible)
//! platforms.

#![warn(missing_docs)]

use self::spec::CmosReg;
use self::spec::ENABLE_OSCILLATOR_CONTROL;
use self::spec::StatusRegA;
use self::spec::StatusRegB;
use self::spec::StatusRegC;
use self::spec::StatusRegD;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::io::deferred::DeferredRead;
use chipset_device::io::deferred::defer_read;
use chipset_device::pio::PortIoIntercept;
use chipset_device::poll_device::PollDevice;
use inspect::Inspect;
use inspect::InspectMut;
use local_clock::InspectableLocalClock;
use local_clock::LocalClockTime;
use std::collections::VecDeque;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::task::ready;
use std::time::Duration;
use vmcore::device_state::ChangeDeviceState;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeAccess;
use vmcore::vmtime::VmTimeSource;
use vmcore::vmtime::VmTimerPeriodic;

mod spec {
    //! Definitions pulled directly from the CMOS RTC spec sheet.

    use bitfield_struct::bitfield;
    use inspect::Inspect;

    open_enum::open_enum! {
        /// Standardized set of CMOS registers
        #[derive(Inspect)]
        #[inspect(debug)]
        pub enum CmosReg: u8 {
            SECOND       = 0x00,
            SECOND_ALARM = 0x01,
            MINUTE       = 0x02,
            MINUTE_ALARM = 0x03,
            HOUR         = 0x04,
            HOUR_ALARM   = 0x05,
            DAY_OF_WEEK  = 0x06,
            DAY_OF_MONTH = 0x07,
            MONTH        = 0x08,
            YEAR         = 0x09,
            STATUS_A     = 0x0A,
            STATUS_B     = 0x0B,
            STATUS_C     = 0x0C,
            STATUS_D     = 0x0D,
        }
    }

    impl CmosReg {
        /// Returns true if the register's value is tied to the real time.
        pub fn depends_on_rtc(&self, century: CmosReg) -> bool {
            matches!(
                *self,
                CmosReg::SECOND
                    | CmosReg::MINUTE
                    | CmosReg::HOUR
                    | CmosReg::DAY_OF_WEEK
                    | CmosReg::DAY_OF_MONTH
                    | CmosReg::MONTH
                    | CmosReg::YEAR
            ) || *self == century
        }

        /// Returns true if the register's value is tied to the Alarm
        pub fn depends_on_alarm(&self) -> bool {
            matches!(
                *self,
                CmosReg::SECOND_ALARM | CmosReg::MINUTE_ALARM | CmosReg::HOUR_ALARM
            )
        }
    }

    pub const ENABLE_OSCILLATOR_CONTROL: u8 = 0b010;

    /// Corresponding values for periodic_timer_rate values in range
    /// `0b0001` to `0b1111`
    pub const PERIODIC_TIMER_RATE_HZ: [usize; 15] = [
        256, 128, 8192, 4096, 2048, 1024, 512, 256, 128, 64, 32, 16, 8, 4, 2,
    ];

    #[rustfmt::skip]
    #[bitfield(u8)]
    pub struct StatusRegA {
        #[bits(4)] pub periodic_timer_rate: u8,
        #[bits(3)] pub oscillator_control: u8,
        #[bits(1)] pub update: bool,
    }

    #[rustfmt::skip]
    #[bitfield(u8)]
    pub struct StatusRegB {
        pub dst: bool, // not used in PCs
        pub h24_mode: bool,
        pub disable_bcd: bool,
        pub square_wave_enable: bool, // not used in PCs
        pub irq_enable_update: bool,
        pub irq_enable_alarm: bool,
        pub irq_enable_periodic: bool,
        pub set: bool,
    }

    #[rustfmt::skip]
    #[bitfield(u8)]
    pub struct StatusRegC {
        #[bits(4)] _unused: u8,
        pub irq_update: bool,
        pub irq_alarm: bool,
        pub irq_periodic: bool,
        pub irq_combined: bool,
    }

    #[rustfmt::skip]
    #[bitfield(u8)]
    pub struct StatusRegD {
        #[bits(7)] _unused: u8,
        /// Valid Ram And Time. Always set to 1 in emulated systems (as it's not
        /// like there's a real battery backing our rtc lol)
        pub vrt: bool,
    }

    pub const ALARM_WILDCARD: u8 = 0xFF;
}

open_enum::open_enum! {
    /// x86 standard RTC IO ports
    enum RtcIoPort: u16 {
        ADDR = 0x70,
        DATA = 0x71,
    }
}

/// Newtype around `[u8; 256]` that only supports indexing via [`CmosReg`]
#[derive(Debug, Clone, Inspect)]
#[inspect(transparent)]
struct CmosData(#[inspect(hex, iter_by_index)] [u8; 256]);

impl CmosData {
    fn empty() -> CmosData {
        CmosData([0; 256])
    }
}

impl std::ops::Index<CmosReg> for CmosData {
    type Output = u8;

    fn index(&self, index: CmosReg) -> &Self::Output {
        &self.0[index.0 as usize]
    }
}

impl std::ops::IndexMut<CmosReg> for CmosData {
    fn index_mut(&mut self, index: CmosReg) -> &mut Self::Output {
        &mut self.0[index.0 as usize]
    }
}

/// CMOS RTC device
#[derive(InspectMut)]
pub struct Rtc {
    // Static configuration
    century_reg: CmosReg,
    initial_cmos: Option<[u8; 256]>,
    enlightened_interrupts: bool,

    // Runtime deps
    real_time_source: TimeSource,
    interrupt: LineInterrupt,
    vmtime_alarm: VmTimeAccess,
    vmtimer_periodic: VmTimerPeriodic,
    vmtimer_update: VmTimerPeriodic,

    // Runtime book-keeping
    #[inspect(debug)]
    last_update_bit_blip: LocalClockTime,
    /// Data port reads and alarms waiting for their turn to read the time, in
    /// arrival order.
    #[inspect(with = "VecDeque::len")]
    queued: VecDeque<Queued>,
    /// The time read for the I/O or alarm being run, which reads of the time
    /// return, so that it uses the time it waited for rather than waiting for
    /// the host again from `poll_device`.
    #[inspect(skip)]
    sampled_time: Option<LocalClockTime>,
    /// Wakes `poll_device` to run the queued work, while the device runs.
    #[inspect(skip)]
    waker: Option<Waker>,

    // Volatile state
    state: RtcState,
}

/// The time source, or a read of it, which owns it until the time is read.
enum TimeSource {
    Idle(Box<dyn InspectableLocalClock>),
    Reading(TimeRead),
    /// Only seen while moving between the two states above.
    Invalid,
}

type TimeRead =
    Pin<Box<dyn Future<Output = (Box<dyn InspectableLocalClock>, LocalClockTime)> + Send>>;

impl Inspect for TimeSource {
    fn inspect(&self, req: inspect::Request<'_>) {
        match self {
            TimeSource::Idle(clock) => clock.inspect(req),
            TimeSource::Reading(_) => req.value("reading"),
            TimeSource::Invalid => req.ignore(),
        }
    }
}

/// Work waiting for its turn to read the time.
enum Queued {
    /// A data port read, with the guest's buffer to complete it with.
    Read {
        addr: u8,
        data: Box<[u8]>,
        done: DeferredRead,
    },
    /// An alarm that expired.
    Alarm(VmTime),
}

#[derive(Debug, Inspect)]
struct RtcState {
    addr: u8,
    cmos: CmosData,
}

impl RtcState {
    fn new(initial_cmos: Option<[u8; 256]>) -> Self {
        let mut cmos = initial_cmos.map(CmosData).unwrap_or_else(CmosData::empty);

        cmos[CmosReg::STATUS_A] = {
            StatusRegA::new()
                .with_periodic_timer_rate(0b0110)
                .with_oscillator_control(ENABLE_OSCILLATOR_CONTROL)
                .into()
        };
        cmos[CmosReg::STATUS_B] = {
            StatusRegB::new()
                .with_disable_bcd(false)
                .with_h24_mode(true)
                .into()
        };
        cmos[CmosReg::STATUS_C] = StatusRegC::new().into();
        cmos[CmosReg::STATUS_D] = StatusRegD::new().with_vrt(true).into();

        Self {
            // technically, the default addr is undefined, but this is the
            // default Hyper-V used, so we'll stick with it
            addr: 0x80,
            cmos,
        }
    }
}

impl ChangeDeviceState for Rtc {
    fn start(&mut self) {}

    async fn stop(&mut self) {
        // Finish the queued work, and read the time as before until the device
        // is polled again.
        std::future::poll_fn(|cx| self.poll_queued(cx)).await;
        self.waker = None;
    }

    async fn reset(&mut self) {
        std::future::poll_fn(|cx| self.poll_queued(cx)).await;
        self.state = RtcState::new(self.initial_cmos);

        self.update_timers();
        self.sync_interrupt_line_level();
    }
}

impl ChipsetDevice for Rtc {
    fn supports_pio(&mut self) -> Option<&mut dyn PortIoIntercept> {
        Some(self)
    }

    fn supports_poll_device(&mut self) -> Option<&mut dyn PollDevice> {
        Some(self)
    }
}

fn to_bcd(n: u8) -> u8 {
    ((n / 10) << 4) | (n % 10)
}

fn from_bcd(n: u8) -> u8 {
    (n >> 4) * 10 + (n & 0xf)
}

/// Applies BCD + 24H time calculations on-top of HMS values fetched from CMOS.
fn canonical_hms(status_b: StatusRegB, mut hour: u8, mut min: u8, mut sec: u8) -> (u8, u8, u8) {
    if !status_b.disable_bcd() {
        sec = from_bcd(sec);
        min = from_bcd(min);

        if status_b.h24_mode() {
            hour = from_bcd(hour);
        } else {
            let mut hour_ampm = from_bcd(hour & 0x7F);
            if hour_ampm == 12 {
                hour_ampm = 0;
            }
            if hour & 0x80 != 0 {
                hour = hour_ampm + 12;
            } else {
                hour = hour_ampm
            }
        }
    } else {
        if !status_b.h24_mode() {
            let mut hour_ampm = hour & 0x7F;
            if hour_ampm == 12 {
                hour_ampm = 0;
            }
            hour = hour_ampm + if hour & 0x80 != 0 { 12 } else { 0 };
        }
    }

    (hour, min, sec)
}

impl Rtc {
    /// Create a new CMOS RTC device
    ///
    /// `century_reg_idx` sets which byte of CMOS RAM to use as the century
    /// byte. This index is not standard between different platforms. e.g: on
    /// modern x86 platforms, the presence / index of the century register is
    /// determined by an entry in the FADT ACPI table.
    ///
    /// If `enlightened_interrupts`, then whenever a timer expires and the
    /// interrupt line would be set, pulse the interrupt line low then high to
    /// ensure an interrupt is delivered. This is used by older Windows guests
    /// to allow them to skip an extra PIO exit to clear the status C register.
    /// This behavior is indicated to the guest via an appropriate flag is set
    /// in the WAET ACPI table. See [Windows ACPI Emulated Devices Table][].
    ///
    /// [Windows ACPI Emulated Devices Table]:
    ///     <https://download.microsoft.com/download/7/E/7/7E7662CF-CBEA-470B-A97E-CE7CE0D98DC2/WAET.docx>
    pub fn new(
        real_time_source: Box<dyn InspectableLocalClock>,
        interrupt: LineInterrupt,
        vmtime_source: &VmTimeSource,
        century_reg_idx: u8,
        initial_cmos: Option<[u8; 256]>,
        enlightened_interrupts: bool,
    ) -> Self {
        Rtc {
            century_reg: CmosReg(century_reg_idx),
            initial_cmos,
            enlightened_interrupts,

            real_time_source: TimeSource::Idle(real_time_source),
            interrupt,
            vmtime_alarm: vmtime_source.access("rtc-alarm"),
            vmtimer_periodic: VmTimerPeriodic::new(vmtime_source.access("rtc-periodic")),
            vmtimer_update: VmTimerPeriodic::new(vmtime_source.access("rtc-update")),

            last_update_bit_blip: LocalClockTime::from_millis_since_unix_epoch(0),
            queued: VecDeque::new(),
            sampled_time: None,
            waker: None,

            state: RtcState::new(initial_cmos),
        }
    }

    /// (for use by wrapper devices) reference to the raw underlying CMOS data
    pub fn raw_cmos(&mut self) -> &mut [u8; 256] {
        &mut self.state.cmos.0
    }

    /// Calculate the duration to the next strictly future matching alarm time.
    /// Raw alarm fields in 0xC0..=0xFF are wildcards; all other fields must
    /// match. Invalid decoded alarm fields are retried after one day.
    fn calculate_alarm_duration(&self) -> Duration {
        use self::spec::ALARM_WILDCARD;

        const SECONDS_PER_MINUTE: u32 = 60;
        const MINUTES_PER_HOUR: u32 = 60;
        const HOURS_PER_DAY: u32 = 24;
        const SECONDS_PER_HOUR: u32 = SECONDS_PER_MINUTE * MINUTES_PER_HOUR;
        const SECONDS_PER_DAY: u32 = SECONDS_PER_HOUR * HOURS_PER_DAY;

        let status_b = StatusRegB::from(self.state.cmos[CmosReg::STATUS_B]);
        let (now_hour, now_min, now_sec) = canonical_hms(
            status_b,
            self.state.cmos[CmosReg::HOUR],
            self.state.cmos[CmosReg::MINUTE],
            self.state.cmos[CmosReg::SECOND],
        );
        let [
            (hour_wildcard, hour),
            (min_wildcard, min),
            (sec_wildcard, sec),
        ] = [
            self.state.cmos[CmosReg::HOUR_ALARM],
            self.state.cmos[CmosReg::MINUTE_ALARM],
            self.state.cmos[CmosReg::SECOND_ALARM],
        ]
        .map(|value| {
            if value & 0xC0 == 0xC0 {
                (true, 0)
            } else {
                (false, value)
            }
        });
        let (hour, min, sec) = canonical_hms(status_b, hour, min, sec);
        let (alarm_hour, alarm_min, alarm_sec) = (
            if hour_wildcard { ALARM_WILDCARD } else { hour },
            if min_wildcard { ALARM_WILDCARD } else { min },
            if sec_wildcard { ALARM_WILDCARD } else { sec },
        );

        let fields = [
            (alarm_sec, 1, SECONDS_PER_MINUTE),
            (alarm_min, SECONDS_PER_MINUTE, MINUTES_PER_HOUR),
            (alarm_hour, SECONDS_PER_HOUR, HOURS_PER_DAY),
        ];
        if fields
            .iter()
            .any(|&(value, _, radix)| value != ALARM_WILDCARD && u32::from(value) >= radix)
        {
            return Duration::from_secs(u64::from(SECONDS_PER_DAY));
        }

        let now_seconds = (u32::from(now_hour) * SECONDS_PER_HOUR
            + u32::from(now_min) * SECONDS_PER_MINUTE
            + u32::from(now_sec))
            % SECONDS_PER_DAY;
        let mut next_seconds = now_seconds + 1;
        let mut lower_fields = 0;
        for (value, unit, radix) in fields {
            if value == ALARM_WILDCARD {
                continue;
            }
            let value = u32::from(value);
            let current = (next_seconds / unit) % radix;
            let advance = (value + radix - current) % radix;
            if advance != 0 {
                next_seconds = (next_seconds / unit + advance) * unit + lower_fields;
            }
            lower_fields += value * unit;
        }
        let alarm_duration = Duration::from_secs(u64::from(next_seconds - now_seconds));

        tracing::debug!(
            now = ?(now_hour, now_min, now_sec),
            alarm = ?(alarm_hour, alarm_min, alarm_sec),
            ?alarm_duration,
            "setting alarm"
        );

        alarm_duration
    }

    fn set_alarm_timer(&mut self, now: VmTime) {
        self.sync_clock_to_cmos();
        let alarm_duration = self.calculate_alarm_duration();

        self.vmtime_alarm
            .set_timeout(now.wrapping_add(alarm_duration));
    }

    fn on_alarm_timer(&mut self, now: VmTime) {
        let status_c = StatusRegC::from(self.state.cmos[CmosReg::STATUS_C]);
        self.state.cmos[CmosReg::STATUS_C] = status_c.with_irq_alarm(true).into();

        self.signal_interrupt();

        // re-arm the alarm timer
        self.set_alarm_timer(now)
    }

    fn set_periodic_timer(&mut self) {
        use self::spec::PERIODIC_TIMER_RATE_HZ;

        let status_a = StatusRegA::from(self.state.cmos[CmosReg::STATUS_A]);

        // 0b0000 means the periodic timer is off
        if status_a.periodic_timer_rate() == 0 {
            return;
        }

        let tick_hz = PERIODIC_TIMER_RATE_HZ[status_a.periodic_timer_rate() as usize - 1];
        let tick_period = Duration::from_secs_f32(1. / tick_hz as f32);

        tracing::debug!(
            periodic_timer_rate = ?status_a.periodic_timer_rate(),
            ?tick_hz,
            ?tick_period,
            "setting periodic timer"
        );

        self.vmtimer_periodic.start(tick_period);
    }

    fn on_periodic_timer(&mut self) {
        let status_c = StatusRegC::from(self.state.cmos[CmosReg::STATUS_C]);
        self.state.cmos[CmosReg::STATUS_C] = status_c.with_irq_periodic(true).into();

        self.signal_interrupt();
    }

    fn set_update_timer(&mut self) {
        self.vmtimer_update.start(Duration::from_secs(1));
    }

    fn on_update_timer(&mut self) {
        let status_c = StatusRegC::from(self.state.cmos[CmosReg::STATUS_C]);
        self.state.cmos[CmosReg::STATUS_C] = status_c.with_irq_update(true).into();

        self.signal_interrupt();
    }

    /// Signals an interrupt event, forcing an edge for enlightened interrupts.
    fn signal_interrupt(&mut self) {
        let irq_combined = self.update_irqf();
        if self.enlightened_interrupts && irq_combined {
            self.interrupt.set_level(false);
        }
        self.interrupt.set_level(irq_combined);
    }

    fn update_irqf(&mut self) -> bool {
        let status_b = StatusRegB::from(self.state.cmos[CmosReg::STATUS_B]);
        let status_c = StatusRegC::from(self.state.cmos[CmosReg::STATUS_C]);
        let irq_combined = (status_c.irq_update() && status_b.irq_enable_update())
            || (status_c.irq_periodic() && status_b.irq_enable_periodic())
            || (status_c.irq_alarm() && status_b.irq_enable_alarm());
        self.state.cmos[CmosReg::STATUS_C] = status_c.with_irq_combined(irq_combined).into();
        irq_combined
    }

    /// Recomputes interrupt status and publishes its level without forcing an edge.
    fn sync_interrupt_line_level(&mut self) {
        let irq_combined = self.update_irqf();
        self.interrupt.set_level(irq_combined);
    }

    /// Synchronize vmtime-backed timers with current timer / alarm register
    /// configuration.
    fn update_timers(&mut self) {
        let status_b = StatusRegB::from(self.state.cmos[CmosReg::STATUS_B]);

        if status_b.irq_enable_alarm() {
            if self.vmtime_alarm.get_timeout().is_none() {
                self.set_alarm_timer(self.vmtime_alarm.now())
            }
        } else {
            self.vmtime_alarm.cancel_timeout();
        }

        if status_b.irq_enable_periodic() {
            if !self.vmtimer_periodic.is_running() {
                self.set_periodic_timer()
            }
        } else {
            self.vmtimer_periodic.cancel();
        }

        if status_b.irq_enable_update() {
            if !self.vmtimer_update.is_running() {
                self.set_update_timer()
            }
        } else {
            self.vmtimer_update.cancel();
        }
    }

    /// Directly write a byte in the CMOS.
    ///
    /// This method is marked `pub` to in order to implement wrapper devices
    /// that inject platform-specific CMOS memory contents. e.g: the AMI RTC
    /// device.
    pub fn set_cmos_byte(&mut self, addr: u8, data: u8) {
        let addr = CmosReg(addr);

        tracing::trace!(?addr, ?data, "set_cmos_byte");

        if (CmosReg::STATUS_A..=CmosReg::STATUS_D).contains(&addr) {
            self.set_status_byte(addr, data);
        } else {
            let old_data = self.state.cmos[addr];

            if data != old_data || addr.depends_on_rtc(self.century_reg) {
                // make sure the cmos time is up-to-date
                if addr.depends_on_rtc(self.century_reg) {
                    self.sync_clock_to_cmos();
                }

                self.state.cmos[addr] = data;

                // update the skew after setting the time
                if addr.depends_on_rtc(self.century_reg) {
                    self.sync_cmos_to_clock();
                }

                if addr.depends_on_alarm() || addr.depends_on_rtc(self.century_reg) {
                    if self.vmtime_alarm.get_timeout().is_some() {
                        self.set_alarm_timer(self.vmtime_alarm.now());
                    }
                }
            }
        }
    }

    /// Directly read a byte in the CMOS.
    ///
    /// This method is marked `pub` to in order to implement wrapper devices
    /// that inject platform-specific CMOS memory contents. e.g: the AMI RTC
    /// device.
    pub fn get_cmos_byte(&mut self, addr: u8) -> u8 {
        let addr = CmosReg(addr);

        let data = if (CmosReg::STATUS_A..=CmosReg::STATUS_D).contains(&addr) {
            self.get_status_byte(addr)
        } else {
            if addr.depends_on_rtc(self.century_reg) {
                self.sync_clock_to_cmos();
            }

            self.state.cmos[addr]
        };

        tracing::trace!(?addr, ?data, "get_cmos_byte");

        data
    }

    fn set_status_byte(&mut self, addr: CmosReg, data: u8) {
        match addr {
            CmosReg::STATUS_A => {
                let new_reg = StatusRegA::from(data);
                let old_reg = StatusRegA::from(self.state.cmos[CmosReg::STATUS_A]);

                // Determine if the oscillator is being programmed
                if new_reg.oscillator_control() != old_reg.oscillator_control() {
                    // need to re-prime alarm timer
                    self.vmtime_alarm.cancel_timeout();
                }

                if new_reg.periodic_timer_rate() != old_reg.periodic_timer_rate() {
                    // need to re-prime the periodic timer
                    self.vmtimer_periodic.cancel();
                }

                // update bit is read-only
                self.state.cmos[CmosReg::STATUS_A] = data & 0x7F;

                self.update_timers();
            }
            CmosReg::STATUS_B => {
                let mut new_reg = StatusRegB::from(data);

                // When updates are disabled, update interrupts are also disabled
                if new_reg.set() {
                    tracing::debug!("disable timer update and interrupt");
                    new_reg.set_irq_enable_update(false)
                }

                self.state.cmos[CmosReg::STATUS_B] = new_reg.into();

                self.update_timers();
                self.sync_interrupt_line_level();
            }
            // The AMI BIOS, in all its great wisdom, writes to these read-only registers.
            // We'll just silently allow that to happen...
            CmosReg::STATUS_C | CmosReg::STATUS_D => {}
            _ => unreachable!("passed invalid status reg"),
        }
    }

    fn get_status_byte(&mut self, addr: CmosReg) -> u8 {
        match addr {
            CmosReg::STATUS_A => {
                let mut data = StatusRegA::from(self.state.cmos[CmosReg::STATUS_A]);

                // The high bit of status A indicates a time update is in progress.
                // On real HW, this bit blips to 1 for a brief interval each second.
                // Guest OSes tend to use this brief blip once per second to calibrate
                // the rate of other timers such as the TSC.  Guest OSes tend to spin
                // wait for a rising or falling transition of the bit (typically rising edge),
                // and then the guest OS will wait for another of the same transition.
                if !StatusRegB::from(self.state.cmos[CmosReg::STATUS_B]).set() {
                    let now = self.get_time();
                    let elapsed = now - self.last_update_bit_blip;

                    // check if the programmed time jumped backwards
                    if elapsed.as_millis().is_negative() {
                        tracing::debug!("clock jumped backwards between update bit blips");
                        self.last_update_bit_blip = LocalClockTime::from_millis_since_unix_epoch(0);
                    }

                    tracing::trace!(
                        ?self.last_update_bit_blip,
                        ?now,
                        ?elapsed,
                        "get_status_byte"
                    );

                    let elapsed_millis = elapsed.as_millis();
                    if elapsed_millis > 1000 {
                        // Update the date/time and note that we set the update bit now.
                        data.set_update(true);
                        self.sync_clock_to_cmos();
                        self.last_update_bit_blip = now;
                        tracing::trace!(
                            ?data,
                            ?elapsed,
                            cmos_date_time = ?self.read_cmos_date_time(),
                            "blip'd status a update bit"
                        );
                    }
                }

                data.into()
            }
            CmosReg::STATUS_B => self.state.cmos[CmosReg::STATUS_B],
            CmosReg::STATUS_C => {
                let data = StatusRegC::from(self.state.cmos[CmosReg::STATUS_C]);

                // clear pending interrupt flags.
                tracing::debug!("clearing rtc interrupts");
                self.state.cmos[CmosReg::STATUS_C] = StatusRegC::new().into();
                self.sync_interrupt_line_level();

                data.into()
            }
            CmosReg::STATUS_D => {
                // always report valid ram time
                StatusRegD::new().with_vrt(true).into()
            }
            _ => unreachable!("passed invalid status reg"),
        }
    }

    fn read_cmos_date_time(&self) -> Result<jiff::civil::DateTime, jiff::Error> {
        let mut sec = self.state.cmos[CmosReg::SECOND];
        let mut min = self.state.cmos[CmosReg::MINUTE];
        let mut hour = self.state.cmos[CmosReg::HOUR];
        let mut day = self.state.cmos[CmosReg::DAY_OF_MONTH];
        let mut month = self.state.cmos[CmosReg::MONTH];
        let mut year = self.state.cmos[CmosReg::YEAR];
        let mut century = self.state.cmos[self.century_reg];

        let status_b = StatusRegB::from(self.state.cmos[CmosReg::STATUS_B]);

        // factor in BCD, 24h time
        (hour, min, sec) = canonical_hms(status_b, hour, min, sec);
        if !status_b.disable_bcd() {
            (day, month, year, century) = (
                from_bcd(day),
                from_bcd(month),
                from_bcd(year),
                from_bcd(century),
            );
        }

        jiff::civil::DateTime::new(
            year as i16 + century as i16 * 100,
            month as i8,
            day as i8,
            hour as i8,
            min as i8,
            sec as i8,
            0,
        )
    }

    /// Update the CMOS RTC registers with the current time from the backing
    /// `real_time_source`.
    fn sync_clock_to_cmos(&mut self) {
        if !self.oscillator_enabled() {
            // Oscillator is disabled
            tracing::trace!(
                cmos_reg_status_a = self.state.cmos[CmosReg::STATUS_A],
                "sync_clock_to_cmos: Oscillator is disabled."
            );

            return;
        }

        let real_time = self.get_time();
        let Ok(clock_time): Result<jiff::Timestamp, _> = real_time.try_into() else {
            tracelimit::warn_ratelimited!(
                ?real_time,
                "invalid date/time in real_time_source, skipping sync"
            );
            return;
        };

        let clock_time = clock_time.to_zoned(jiff::tz::TimeZone::UTC).datetime();

        let status_b = StatusRegB::from(self.state.cmos[CmosReg::STATUS_B]);

        self.state.cmos[CmosReg::SECOND] = clock_time.second() as u8;
        self.state.cmos[CmosReg::MINUTE] = clock_time.minute() as u8;
        self.state.cmos[CmosReg::HOUR] = {
            let hour = clock_time.hour() as u8;
            if status_b.h24_mode() {
                hour
            } else {
                let hour_ampm = hour % 12;
                if hour_ampm == 0 { 12 } else { hour_ampm }
            }
        };
        self.state.cmos[CmosReg::DAY_OF_WEEK] =
            clock_time.date().weekday().to_sunday_one_offset() as u8;
        self.state.cmos[CmosReg::DAY_OF_MONTH] = clock_time.day() as u8;
        self.state.cmos[CmosReg::MONTH] = clock_time.month() as u8;
        self.state.cmos[CmosReg::YEAR] = (clock_time.year() % 100) as u8;
        self.state.cmos[self.century_reg] = (clock_time.year() / 100) as u8;

        if !status_b.disable_bcd() {
            let regs = [
                CmosReg::SECOND,
                CmosReg::MINUTE,
                CmosReg::HOUR,
                CmosReg::DAY_OF_WEEK,
                CmosReg::DAY_OF_MONTH,
                CmosReg::MONTH,
                CmosReg::YEAR,
                self.century_reg,
            ];

            for reg in regs {
                self.state.cmos[reg] = to_bcd(self.state.cmos[reg])
            }
        }

        if !status_b.h24_mode() {
            if clock_time.hour() >= 12 {
                self.state.cmos[CmosReg::HOUR] |= 0x80;
            }
        }

        tracing::trace!(
            cmos_reg_status_b = self.state.cmos[CmosReg::STATUS_B],
            use_bcd_encoding = ?!status_b.disable_bcd(),
            use_24h_time = ?status_b.h24_mode(),
            cmos_date_time = ?self.read_cmos_date_time(),
            "sync_clock_to_cmos"
        );
    }

    /// Write-back the current contents of the CMOS RTC registers into the
    /// backing `real_time_source`
    fn sync_cmos_to_clock(&mut self) {
        let cmos_time: jiff::Timestamp = match self
            .read_cmos_date_time()
            .and_then(|cmos_time| cmos_time.to_zoned(jiff::tz::TimeZone::UTC))
        {
            Ok(zoned) => zoned.timestamp(),
            Err(e) => {
                tracelimit::warn_ratelimited!(?e, "invalid date/time in RTC registers!");
                return;
            }
        };
        self.clock().set_time(cmos_time.into());
    }

    fn oscillator_enabled(&self) -> bool {
        StatusRegA::from(self.state.cmos[CmosReg::STATUS_A]).oscillator_control()
            == ENABLE_OSCILLATOR_CONTROL
    }

    /// Return whether reading CMOS byte `addr` reads the time.
    fn reads_time(&self, addr: CmosReg) -> bool {
        if addr == CmosReg::STATUS_A {
            !StatusRegB::from(self.state.cmos[CmosReg::STATUS_B]).set()
        } else {
            addr.depends_on_rtc(self.century_reg) && self.oscillator_enabled()
        }
    }

    /// Return `real_time_source`, once the queued work is done.
    fn clock(&mut self) -> &mut dyn InspectableLocalClock {
        self.finish_queued();
        match &mut self.real_time_source {
            TimeSource::Idle(clock) => clock.as_mut(),
            TimeSource::Reading(_) | TimeSource::Invalid => {
                unreachable!("the time source is idle once the queued work is done")
            }
        }
    }

    /// Return the time from `real_time_source`, waiting for it after the queued
    /// work, or the time already read for the I/O or alarm being run.
    fn get_time(&mut self) -> LocalClockTime {
        match self.sampled_time {
            Some(time) => time,
            None => pal_async::local::block_on(self.clock().get_time()),
        }
    }

    /// Poll for the time from `real_time_source`, starting a read of it unless
    /// one is in progress.
    fn poll_time(&mut self, cx: &mut Context<'_>) -> Poll<LocalClockTime> {
        let mut read: TimeRead =
            match std::mem::replace(&mut self.real_time_source, TimeSource::Invalid) {
                TimeSource::Idle(mut clock) => Box::pin(async move {
                    let time = clock.get_time().await;
                    (clock, time)
                }),
                TimeSource::Reading(read) => read,
                TimeSource::Invalid => unreachable!(),
            };
        match read.as_mut().poll(cx) {
            Poll::Ready((clock, time)) => {
                self.real_time_source = TimeSource::Idle(clock);
                Poll::Ready(time)
            }
            Poll::Pending => {
                self.real_time_source = TimeSource::Reading(read);
                Poll::Pending
            }
        }
    }

    /// Run `f`, with the time read for it first if `reads_time`, or return
    /// `Pending` rather than wait for the time.
    fn poll_with_time<T>(
        &mut self,
        cx: &mut Context<'_>,
        reads_time: bool,
        f: impl FnOnce(&mut Self) -> T,
    ) -> Poll<T> {
        if reads_time {
            self.sampled_time = Some(ready!(self.poll_time(cx)));
        }
        let result = f(self);
        self.sampled_time = None;
        Poll::Ready(result)
    }

    /// Run the queued work in order, until it waits for the time.
    fn poll_queued(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        while let Some(queued) = self.queued.front() {
            let reads_time = match *queued {
                Queued::Read { addr, .. } => self.reads_time(CmosReg(addr)),
                Queued::Alarm(_) => self.oscillator_enabled(),
            };
            ready!(self.poll_with_time(cx, reads_time, |this| {
                match this.queued.pop_front().unwrap() {
                    Queued::Read {
                        addr,
                        mut data,
                        done,
                    } => {
                        data[0] = this.get_cmos_byte(addr);
                        done.complete(&data);
                    }
                    Queued::Alarm(now) => this.on_alarm_timer(now),
                }
            }));
        }
        Poll::Ready(())
    }

    /// Run the queued work, waiting for the time.
    fn finish_queued(&mut self) {
        if !self.queued.is_empty() {
            pal_async::local::block_on(std::future::poll_fn(|cx| self.poll_queued(cx)));
        }
    }

    #[cfg(test)]
    fn get_cmos_date_time(&mut self) -> Result<jiff::civil::DateTime, jiff::Error> {
        self.sync_clock_to_cmos();
        self.read_cmos_date_time()
    }
}

impl PortIoIntercept for Rtc {
    fn io_read(&mut self, io_port: u16, data: &mut [u8]) -> IoResult {
        // We assume all accesses are one byte in size. Attempts to
        // access larger sizes will return a single byte of information
        // (zero-extended to the size of the access).
        data[0] = match RtcIoPort(io_port) {
            RtcIoPort::ADDR => self.state.addr,
            RtcIoPort::DATA => match self.waker.clone() {
                // While the device runs, don't wait for the time on the VP:
                // complete the read from `poll_device`, after the work queued
                // before it.
                Some(waker) => {
                    let addr = self.state.addr;
                    let reads_time = self.reads_time(CmosReg(addr));
                    if self.queued.is_empty()
                        && let Poll::Ready(data) = self.poll_with_time(
                            &mut Context::from_waker(&waker),
                            reads_time,
                            |this| this.get_cmos_byte(addr),
                        )
                    {
                        data
                    } else {
                        let (done, token) = defer_read();
                        self.queued.push_back(Queued::Read {
                            addr,
                            data: data.into(),
                            done,
                        });
                        return IoResult::Defer(token);
                    }
                }
                None => self.get_cmos_byte(self.state.addr),
            },
            _ => return IoResult::Err(IoError::InvalidRegister),
        };

        IoResult::Ok
    }

    fn io_write(&mut self, io_port: u16, data: &[u8]) -> IoResult {
        // We assume all accesses are one byte in size. Attempts to
        // access larger sizes will return a single byte of information
        // (zero-extended to the size of the access).
        match RtcIoPort(io_port) {
            RtcIoPort::ADDR => {
                if data[0] & 0x7F != data[0] {
                    tracing::debug!("guest tried to set high-bit in CMOS addr register")
                }

                self.state.addr = data[0] & 0x7F
            }
            RtcIoPort::DATA => {
                // A write waits for the work queued before it, as it waited for
                // the device lock before.
                self.finish_queued();
                self.set_cmos_byte(self.state.addr, data[0])
            }
            _ => return IoResult::Err(IoError::InvalidRegister),
        }

        IoResult::Ok
    }

    fn get_static_regions(&mut self) -> &[(&str, RangeInclusive<u16>)] {
        &[("io", (RtcIoPort::ADDR.0)..=(RtcIoPort::DATA.0))]
    }
}

impl PollDevice for Rtc {
    fn poll_device(&mut self, cx: &mut Context<'_>) {
        self.waker = Some(cx.waker().clone());

        // The alarm reads the time, so it takes its turn after the reads queued
        // before it.
        let _ = self.poll_queued(cx);
        while let Poll::Ready(now) = self.vmtime_alarm.poll_timeout(cx) {
            self.queued.push_back(Queued::Alarm(now));
            let _ = self.poll_queued(cx);
        }

        if let Poll::Ready(_now) = self.vmtimer_periodic.poll_timeout(cx) {
            self.on_periodic_timer()
        }

        if let Poll::Ready(_now) = self.vmtimer_update.poll_timeout(cx) {
            self.on_update_timer()
        }
    }
}

mod save_restore {
    use super::*;
    use vmcore::save_restore::RestoreError;
    use vmcore::save_restore::SaveError;
    use vmcore::save_restore::SaveRestore;

    mod state {
        use mesh::payload::Protobuf;
        use vmcore::save_restore::SavedStateRoot;

        /// RTC saved state.
        #[derive(Protobuf, SavedStateRoot)]
        #[mesh(package = "chipset.cmos_rtc")]
        pub struct SavedState {
            #[mesh(1)]
            pub addr: u8,
            #[mesh(2)]
            pub cmos: [u8; 256],
        }
    }

    impl SaveRestore for Rtc {
        type SavedState = state::SavedState;

        fn save(&mut self) -> Result<Self::SavedState, SaveError> {
            assert!(
                self.queued.is_empty(),
                "queued work is done before the device stops"
            );
            let RtcState { addr, ref cmos } = self.state;

            let saved_state = state::SavedState { addr, cmos: cmos.0 };

            Ok(saved_state)
        }

        fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
            assert!(
                self.queued.is_empty(),
                "queued work is done before the device stops"
            );
            let state::SavedState { addr, cmos } = state;

            self.state = RtcState {
                addr,
                cmos: CmosData(cmos),
            };

            self.update_timers();
            self.sync_interrupt_line_level();

            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chipset_device::io::deferred::DeferredToken;
    use local_clock::LocalClock;
    use local_clock::MockLocalClock;
    use local_clock::MockLocalClockAccessor;
    use parking_lot::Mutex;
    use std::sync::Arc;
    use test_with_tracing::test;
    use vmcore::line_interrupt::LineSetTarget;

    #[derive(Default)]
    struct RecordingTarget(Mutex<Vec<bool>>);

    impl LineSetTarget for RecordingTarget {
        fn set_irq(&self, _: u32, high: bool) {
            self.0.lock().push(high);
        }
    }

    #[test]
    fn test_interrupt_masking() {
        for enlightened in [false, true] {
            for (source, other_source) in [(0x10, 0x20), (0x20, 0x40), (0x40, 0x10)] {
                let (_, _, _, mut rtc) = new_test_rtc();
                rtc.enlightened_interrupts = enlightened;
                set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x06 | source);
                let target = Arc::new(RecordingTarget::default());
                rtc.interrupt = LineInterrupt::new_with_target("rtc", target.clone(), 0);
                target.0.lock().clear();

                let fire = |rtc: &mut Rtc| match source {
                    0x10 => rtc.on_update_timer(),
                    0x20 => rtc.on_alarm_timer(VmTime::from_100ns(0)),
                    0x40 => rtc.on_periodic_timer(),
                    _ => unreachable!(),
                };
                fire(&mut rtc);
                assert_eq!(rtc.state.cmos[CmosReg::STATUS_C], source | 0x80);
                assert_eq!(target.0.lock().last(), Some(&true));

                target.0.lock().clear();
                fire(&mut rtc);
                if enlightened {
                    assert_eq!(*target.0.lock(), [false, true]);
                } else {
                    assert!(!target.0.lock().contains(&false));
                }

                target.0.lock().clear();
                set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x06);
                assert_eq!(rtc.state.cmos[CmosReg::STATUS_C], source);
                assert_eq!(*target.0.lock(), [false]);

                target.0.lock().clear();
                set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x06 | other_source);
                assert_eq!(rtc.state.cmos[CmosReg::STATUS_C], source);
                assert!(!target.0.lock().contains(&true));

                set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x06 | source);
                assert_eq!(rtc.state.cmos[CmosReg::STATUS_C], source | 0x80);
                assert_eq!(target.0.lock().last(), Some(&true));

                target.0.lock().clear();
                set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x06 | source);
                assert!(!target.0.lock().contains(&false));
                assert_eq!(get_cmos_data(&mut rtc, CmosReg::STATUS_C), source | 0x80);
                assert_eq!(target.0.lock().last(), Some(&false));
                assert_eq!(get_cmos_data(&mut rtc, CmosReg::STATUS_C), 0);

                target.0.lock().clear();
                set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x06 | other_source);
                fire(&mut rtc);
                assert_eq!(rtc.state.cmos[CmosReg::STATUS_C], source);
                assert!(!target.0.lock().contains(&true));
                assert_eq!(get_cmos_data(&mut rtc, CmosReg::STATUS_C), source);
                assert_eq!(get_cmos_data(&mut rtc, CmosReg::STATUS_C), 0);
            }
        }
    }

    #[test]
    fn test_interrupt_mixed_sources() {
        for enlightened in [false, true] {
            let (_, _, _, mut rtc) = new_test_rtc();
            rtc.enlightened_interrupts = enlightened;
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x76);
            let target = Arc::new(RecordingTarget::default());
            rtc.interrupt = LineInterrupt::new_with_target("rtc", target.clone(), 0);
            rtc.on_periodic_timer();
            rtc.on_update_timer();
            assert_eq!(rtc.state.cmos[CmosReg::STATUS_C], 0xD0);

            target.0.lock().clear();
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x26);
            assert_eq!(rtc.state.cmos[CmosReg::STATUS_C], 0x50);
            assert_eq!(*target.0.lock(), [false]);

            target.0.lock().clear();
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x16);
            assert_eq!(rtc.state.cmos[CmosReg::STATUS_C], 0xD0);
            assert_eq!(*target.0.lock(), [true]);

            target.0.lock().clear();
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x46);
            assert_eq!(rtc.state.cmos[CmosReg::STATUS_C], 0xD0);
            assert!(!target.0.lock().contains(&false));
            assert_eq!(get_cmos_data(&mut rtc, CmosReg::STATUS_C), 0xD0);
            assert_eq!(target.0.lock().last(), Some(&false));
            assert_eq!(get_cmos_data(&mut rtc, CmosReg::STATUS_C), 0);
        }
    }

    #[test]
    fn restore_masked_pending_flag_clears_stale_irqf() {
        use vmcore::save_restore::SaveRestore;

        for enlightened in [false, true] {
            let (mut pool, _, _, mut rtc) = new_test_rtc();
            rtc.enlightened_interrupts = enlightened;
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x46);
            rtc.on_periodic_timer();
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x06);
            let mut state = SaveRestore::save(&mut rtc).unwrap();
            state.cmos[usize::from(CmosReg::STATUS_C.0)] = 0xC0;
            pool.run_until(rtc.reset());

            let target = Arc::new(RecordingTarget::default());
            rtc.interrupt = LineInterrupt::new_with_target("rtc", target.clone(), 0);
            rtc.interrupt.set_level(true);
            target.0.lock().clear();
            SaveRestore::restore(&mut rtc, state).unwrap();
            assert_eq!(rtc.state.cmos[CmosReg::STATUS_C], 0x40);
            assert_eq!(*target.0.lock(), [false]);

            target.0.lock().clear();
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x46);
            assert_eq!(*target.0.lock(), [true]);
            assert_eq!(get_cmos_data(&mut rtc, CmosReg::STATUS_C), 0xC0);
            assert_eq!(get_cmos_data(&mut rtc, CmosReg::STATUS_C), 0);
        }
    }

    #[test]
    fn restore_enlightened_rtc_publishes_level_without_a_pulse() {
        use vmcore::save_restore::SaveRestore;

        let (mut pool, _, _, mut rtc) = new_test_rtc();
        rtc.enlightened_interrupts = true;
        set_cmos_data(&mut rtc, CmosReg::STATUS_B, 0x46);
        rtc.on_periodic_timer();
        let state = SaveRestore::save(&mut rtc).unwrap();
        pool.run_until(rtc.reset());
        let target = Arc::new(RecordingTarget::default());
        rtc.interrupt = LineInterrupt::new_with_target("rtc", target.clone(), 0);
        target.0.lock().clear();
        SaveRestore::restore(&mut rtc, state).unwrap();
        assert_eq!(*target.0.lock(), [true]);

        target.0.lock().clear();
        rtc.on_periodic_timer();
        assert_eq!(*target.0.lock(), [false, true]);
    }

    fn new_test_rtc() -> (
        pal_async::DefaultPool,
        vmcore::vmtime::VmTimeKeeper,
        MockLocalClockAccessor,
        Rtc,
    ) {
        let mut pool = pal_async::DefaultPool::new();
        let driver = pool.driver();
        let vm_time_keeper =
            vmcore::vmtime::VmTimeKeeper::new(&pool.driver(), VmTime::from_100ns(0));
        let vm_time_source = pool
            .run_until(vm_time_keeper.builder().build(&driver))
            .unwrap();

        let time = MockLocalClock::new();
        let time_access = time.accessor();

        let rtc = Rtc::new(
            Box::new(time),
            LineInterrupt::detached(),
            &vm_time_source,
            0x32,
            None,
            false,
        );

        (pool, vm_time_keeper, time_access, rtc)
    }

    fn get_cmos_data(rtc: &mut Rtc, addr: CmosReg) -> u8 {
        let mut temp = [addr.0];
        rtc.io_write(RtcIoPort::ADDR.0, &temp).unwrap();
        rtc.io_read(RtcIoPort::DATA.0, &mut temp).unwrap();
        temp[0]
    }

    fn set_cmos_data(rtc: &mut Rtc, addr: CmosReg, data: u8) {
        let mut temp = [addr.0];
        rtc.io_write(RtcIoPort::ADDR.0, &temp).unwrap();
        temp[0] = data;
        rtc.io_write(RtcIoPort::DATA.0, &temp).unwrap();
    }

    /// A clock that has to wait for the time: `get_time` returns the next of
    /// `times` if there is one, or else waits for the test to `answer`.
    #[derive(Inspect)]
    struct SlowClock {
        #[inspect(skip)]
        state: Arc<Mutex<SlowClockState>>,
    }

    #[derive(Default)]
    struct SlowClockState {
        times: VecDeque<LocalClockTime>,
        waiting: VecDeque<mesh::OneshotSender<LocalClockTime>>,
        waits: usize,
    }

    impl SlowClockState {
        /// Answer the oldest wait for the time.
        fn answer(&mut self, time: LocalClockTime) {
            self.waiting
                .pop_front()
                .expect("no wait for the time")
                .send(time);
        }
    }

    #[async_trait::async_trait]
    impl LocalClock for SlowClock {
        async fn get_time(&mut self) -> LocalClockTime {
            let wait = {
                let mut state = self.state.lock();
                if let Some(time) = state.times.pop_front() {
                    return time;
                }
                let (send, recv) = mesh::oneshot();
                state.waiting.push_back(send);
                state.waits += 1;
                recv
            };
            wait.await.unwrap()
        }

        fn set_time(&mut self, _new_time: LocalClockTime) {}
    }

    /// Return 2026-01-01 at the given time, in UTC.
    fn time_on_test_day(hour: i64, min: i64, sec: i64) -> LocalClockTime {
        LocalClockTime::from_millis_since_unix_epoch(
            (1_767_225_600 + hour * 3600 + min * 60 + sec) * 1000,
        )
    }

    /// An RTC whose clock has to wait for the time.
    struct SlowRtc {
        pool: pal_async::DefaultPool,
        vm_time_keeper: vmcore::vmtime::VmTimeKeeper,
        rtc: Rtc,
        clock: Arc<Mutex<SlowClockState>>,
        wakes: Arc<WakeCount>,
    }

    /// Return an RTC whose clock has to wait for the time. If `running`, the
    /// device has been polled with a waker that counts its wakeups.
    fn new_slow_rtc(running: bool) -> SlowRtc {
        let (pool, vm_time_keeper, _, mut rtc) = new_test_rtc();
        let clock = Arc::new(Mutex::new(SlowClockState::default()));
        rtc.real_time_source = TimeSource::Idle(Box::new(SlowClock {
            state: clock.clone(),
        }));
        let mut slow = SlowRtc {
            pool,
            vm_time_keeper,
            rtc,
            clock,
            wakes: Arc::new(WakeCount::default()),
        };
        if running {
            slow.poll();
        }
        slow
    }

    impl SlowRtc {
        fn poll(&mut self) {
            let waker = Waker::from(self.wakes.clone());
            self.unblocked(|rtc| rtc.poll_device(&mut Context::from_waker(&waker)));
        }

        /// Run `f`. If it waits for the time in place for 10 seconds, the
        /// waits get a time, so that a test expecting it not to wait fails
        /// rather than hangs.
        fn unblocked<T>(&mut self, f: impl FnOnce(&mut Rtc) -> T) -> T {
            let (done, wait) = std::sync::mpsc::channel();
            let clock = self.clock.clone();
            std::thread::scope(|s| {
                s.spawn(move || {
                    if wait.recv_timeout(Duration::from_secs(10)).is_err() {
                        let mut clock = clock.lock();
                        while let Some(wait) = clock.waiting.pop_front() {
                            wait.send(time_on_test_day(0, 0, 0));
                        }
                    }
                });
                let result = f(&mut self.rtc);
                done.send(()).unwrap();
                result
            })
        }

        fn select(&mut self, addr: CmosReg) {
            self.rtc.io_write(RtcIoPort::ADDR.0, &[addr.0]).unwrap();
        }

        /// Start a two-byte read of `io_port`, with the high byte set.
        fn read(&mut self, io_port: RtcIoPort) -> IoResult {
            self.unblocked(|rtc| rtc.io_read(io_port.0, &mut [0, 0xee]))
        }

        fn read_deferred(&mut self, io_port: RtcIoPort) -> DeferredToken {
            match self.read(io_port) {
                IoResult::Defer(token) => token,
                result => panic!("read not deferred: {result:?}"),
            }
        }

        /// Enable the alarm, and make it due by moving the stopped VM time
        /// past it.
        fn set_alarm_due(&mut self) {
            self.clock
                .lock()
                .times
                .push_back(time_on_test_day(13, 0, 0));
            self.select(CmosReg::STATUS_B);
            self.rtc.io_write(RtcIoPort::DATA.0, &[0x22]).unwrap();
            self.rtc.vmtime_alarm.set_timeout(VmTime::from_100ns(0));
            self.pool.run_until(self.vm_time_keeper.restore(
                vmcore::vmtime::SavedState::from_vmtime(VmTime::from_100ns(10_000_000)),
            ));
        }

        fn alarm_flag(&self) -> bool {
            StatusRegC::from(self.rtc.state.cmos[CmosReg::STATUS_C]).irq_alarm()
        }
    }

    #[derive(Default)]
    struct WakeCount(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    impl WakeCount {
        fn count(&self) -> usize {
            self.0.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    /// Return what a two-byte deferred read completed with, if it has.
    fn deferred_read(token: &mut DeferredToken) -> Option<[u8; 2]> {
        let mut data = [0; 2];
        match token.poll_read(&mut Context::from_waker(Waker::noop()), &mut data) {
            Poll::Ready(result) => {
                result.unwrap();
                Some(data)
            }
            Poll::Pending => None,
        }
    }

    /// Answer the next wait for the time once there is one, giving up after
    /// 10 seconds.
    fn answer_when_waited(clock: &Mutex<SlowClockState>, time: LocalClockTime) {
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            let mut clock = clock.lock();
            if !clock.waiting.is_empty() {
                clock.answer(time);
                return;
            }
            drop(clock);
            std::thread::yield_now();
        }
    }

    #[test]
    fn read_waits_for_time_without_blocking() {
        let mut slow = new_slow_rtc(true);
        slow.select(CmosReg::SECOND);

        // The read is deferred rather than waiting for the time, and is
        // completed once the time is read, with the bytes the read didn't set
        // as they were.
        let mut token = slow.read_deferred(RtcIoPort::DATA);
        assert_eq!(deferred_read(&mut token), None);
        slow.clock.lock().answer(time_on_test_day(13, 0, 30));
        assert_eq!(slow.wakes.count(), 1);
        slow.poll();
        assert_eq!(deferred_read(&mut token), Some([0x30, 0xee]));

        // A read with the time available completes in place.
        slow.clock
            .lock()
            .times
            .push_back(time_on_test_day(13, 0, 31));
        let mut data = [0, 0xee];
        assert!(matches!(
            slow.rtc.io_read(RtcIoPort::DATA.0, &mut data),
            IoResult::Ok
        ));
        assert_eq!(data, [0x31, 0xee]);

        // A device that isn't running waits for the time in place.
        let mut slow = new_slow_rtc(false);
        slow.select(CmosReg::SECOND);
        let clock = slow.clock.clone();
        let mut data = [0, 0xee];
        let result = std::thread::scope(|s| {
            s.spawn(|| answer_when_waited(&clock, time_on_test_day(13, 0, 30)));
            slow.rtc.io_read(RtcIoPort::DATA.0, &mut data)
        });
        assert!(matches!(result, IoResult::Ok));
        assert_eq!(data, [0x30, 0xee]);
    }

    #[test]
    fn reads_without_the_time_complete_in_place() {
        let mut slow = new_slow_rtc(true);

        // None of these read the time, so they complete in place even though
        // the clock would wait.
        slow.select(CmosReg::STATUS_B);
        assert!(matches!(slow.read(RtcIoPort::DATA), IoResult::Ok));
        slow.rtc.io_write(RtcIoPort::DATA.0, &[0x82]).unwrap();
        slow.select(CmosReg::STATUS_A);
        assert!(matches!(slow.read(RtcIoPort::DATA), IoResult::Ok));
        slow.rtc.io_write(RtcIoPort::DATA.0, &[0x06]).unwrap();
        slow.select(CmosReg::SECOND);
        assert!(matches!(slow.read(RtcIoPort::DATA), IoResult::Ok));
        assert_eq!(slow.clock.lock().waits, 0);
        assert!(slow.rtc.queued.is_empty());
    }

    #[test]
    fn io_after_a_deferred_read_waits_behind_it() {
        let mut slow = new_slow_rtc(true);
        slow.select(CmosReg::SECOND);
        let mut seconds = slow.read_deferred(RtcIoPort::DATA);

        // Another VP reads the address, and the seconds again, which waits
        // behind the first read without reading the time yet. Selecting
        // another register doesn't change what the reads read.
        let mut addr = [0, 0xee];
        slow.rtc.io_read(RtcIoPort::ADDR.0, &mut addr).unwrap();
        assert_eq!(addr, [CmosReg::SECOND.0, 0xee]);
        let mut again = slow.read_deferred(RtcIoPort::DATA);
        assert_eq!(slow.clock.lock().waiting.len(), 1);
        slow.select(CmosReg(0x40));

        // Another VP writes a data byte. The write waits for the reads before
        // it, here rather than from `poll_device`, as it can wait for the time
        // and the store.
        let clock = slow.clock.clone();
        std::thread::scope(|s| {
            s.spawn(|| {
                // Have the second time ready before the first read completes,
                // so that the second read takes it rather than waiting.
                let mut clock = clock.lock();
                clock.times.push_back(time_on_test_day(13, 0, 31));
                clock.answer(time_on_test_day(13, 0, 30));
            });
            slow.rtc.io_write(RtcIoPort::DATA.0, &[0x55]).unwrap();
        });
        assert_eq!(deferred_read(&mut seconds), Some([0x30, 0xee]));
        assert_eq!(deferred_read(&mut again), Some([0x31, 0xee]));
        assert_eq!(slow.rtc.state.cmos[CmosReg(0x40)], 0x55);
        assert!(slow.rtc.queued.is_empty());
    }

    #[test]
    fn update_read_uses_the_time_it_waited_for() {
        let mut slow = new_slow_rtc(true);
        slow.select(CmosReg::STATUS_A);
        let mut token = slow.read_deferred(RtcIoPort::DATA);

        // The update bit is set, and the time registers are updated, from the
        // one time the read waited for.
        slow.clock.lock().answer(time_on_test_day(13, 0, 30));
        slow.poll();
        let deferred = deferred_read(&mut token).unwrap();
        assert!(slow.clock.lock().waiting.is_empty());
        let deferred_state = (
            slow.rtc.state.cmos[CmosReg::SECOND],
            slow.rtc.last_update_bit_blip,
        );

        // A read in place that reads the same time gives the same.
        let mut slow = new_slow_rtc(false);
        slow.select(CmosReg::STATUS_A);
        {
            let mut clock = slow.clock.lock();
            clock.times.push_back(time_on_test_day(13, 0, 30));
            clock.times.push_back(time_on_test_day(13, 0, 30));
        }
        let mut data = [0, 0xee];
        slow.unblocked(|rtc| rtc.io_read(RtcIoPort::DATA.0, &mut data))
            .unwrap();
        assert_eq!(data, deferred);
        assert_eq!(data[0] & 0x80, 0x80);
        assert_eq!(
            (
                slow.rtc.state.cmos[CmosReg::SECOND],
                slow.rtc.last_update_bit_blip
            ),
            deferred_state
        );
        assert_eq!(deferred_state, (0x30, time_on_test_day(13, 0, 30)));
    }

    #[test]
    fn alarm_waits_for_time_without_blocking() {
        let mut slow = new_slow_rtc(true);
        slow.set_alarm_due();

        // The alarm needs the time to be rearmed, so it waits for it rather
        // than blocking the poll, and a read waits behind it.
        slow.poll();
        assert!(!slow.alarm_flag());
        slow.select(CmosReg::STATUS_C);
        let mut status_c = slow.read_deferred(RtcIoPort::DATA);
        slow.clock.lock().answer(time_on_test_day(13, 0, 30));
        slow.poll();
        assert_eq!(deferred_read(&mut status_c), Some([0xa0, 0xee]));
        assert!(slow.rtc.vmtime_alarm.get_timeout().is_some());
    }

    #[test]
    fn alarm_takes_its_turn_between_reads() {
        let mut slow = new_slow_rtc(true);
        slow.set_alarm_due();

        // A read waits for the time, the device is polled for the due alarm,
        // and then another read waits behind the alarm.
        slow.select(CmosReg::SECOND);
        let mut first = slow.read_deferred(RtcIoPort::DATA);
        slow.poll();
        let mut second = slow.read_deferred(RtcIoPort::DATA);
        assert!(!slow.alarm_flag());

        // Once the first read completes, the alarm is taken, before the
        // second read, which still waits.
        {
            let mut clock = slow.clock.lock();
            clock.answer(time_on_test_day(13, 0, 30));
            clock.times.push_back(time_on_test_day(13, 0, 30));
        }
        slow.poll();
        assert_eq!(deferred_read(&mut first), Some([0x30, 0xee]));
        assert!(slow.alarm_flag());
        assert_eq!(deferred_read(&mut second), None);
        slow.clock.lock().answer(time_on_test_day(13, 0, 31));
        slow.poll();
        assert_eq!(deferred_read(&mut second), Some([0x31, 0xee]));

        // Reading status C takes the alarm.
        assert_eq!(get_cmos_data(&mut slow.rtc, CmosReg::STATUS_C), 0xa0);
        assert_eq!(get_cmos_data(&mut slow.rtc, CmosReg::STATUS_C), 0);
    }

    #[test]
    fn stop_completes_queued_work() {
        let mut slow = new_slow_rtc(true);
        slow.select(CmosReg::SECOND);
        let mut token = slow.read_deferred(RtcIoPort::DATA);
        let mut later = slow.read_deferred(RtcIoPort::DATA);

        // Stopping the device waits for the time, and completes the reads.
        let clock = slow.clock.clone();
        slow.pool.run_until(async {
            let mut stop = std::pin::pin!(slow.rtc.stop());
            assert!(futures::poll!(stop.as_mut()).is_pending());
            clock.lock().answer(time_on_test_day(13, 0, 30));
            assert!(futures::poll!(stop.as_mut()).is_pending());
            clock.lock().answer(time_on_test_day(13, 0, 31));
            stop.await;
        });
        assert_eq!(deferred_read(&mut token), Some([0x30, 0xee]));
        assert_eq!(deferred_read(&mut later), Some([0x31, 0xee]));

        // Stopped, the device waits for the time in place, and saves, and
        // restores into another device.
        use vmcore::save_restore::SaveRestore;
        let clock = slow.clock.clone();
        let result = std::thread::scope(|s| {
            s.spawn(|| answer_when_waited(&clock, time_on_test_day(13, 0, 32)));
            slow.rtc.io_read(RtcIoPort::DATA.0, &mut [0])
        });
        assert!(matches!(result, IoResult::Ok));
        let state = SaveRestore::save(&mut slow.rtc).unwrap();
        let mut slow = new_slow_rtc(false);
        SaveRestore::restore(&mut slow.rtc, state).unwrap();

        // Started, it defers.
        slow.rtc.start();
        slow.poll();
        slow.read_deferred(RtcIoPort::DATA);
    }

    #[test]
    fn stop_does_not_poll_the_alarm() {
        let mut slow = new_slow_rtc(true);
        slow.set_alarm_due();
        slow.select(CmosReg::SECOND);
        let mut token = slow.read_deferred(RtcIoPort::DATA);

        // The alarm is due, but the device isn't polled for it before it is
        // stopped, which completes the read and leaves the alarm for when the
        // device runs again.
        let clock = slow.clock.clone();
        slow.pool.run_until(async {
            let mut stop = std::pin::pin!(slow.rtc.stop());
            assert!(futures::poll!(stop.as_mut()).is_pending());
            clock.lock().answer(time_on_test_day(13, 0, 30));
            stop.await;
        });
        assert_eq!(deferred_read(&mut token), Some([0x30, 0xee]));
        assert!(!slow.alarm_flag());
        assert!(slow.clock.lock().waiting.is_empty());
    }

    #[test]
    fn reset_completes_queued_work() {
        let mut slow = new_slow_rtc(true);
        slow.select(CmosReg::SECOND);
        let mut token = slow.read_deferred(RtcIoPort::DATA);
        let clock = slow.clock.clone();
        slow.pool.run_until(async {
            let mut reset = std::pin::pin!(slow.rtc.reset());
            assert!(futures::poll!(reset.as_mut()).is_pending());
            clock.lock().answer(time_on_test_day(13, 0, 30));
            reset.await;
        });
        assert_eq!(deferred_read(&mut token), Some([0x30, 0xee]));
        assert_eq!(slow.rtc.state.addr, 0x80);
    }

    fn get_rtc_data(rtc: &mut Rtc, addr: CmosReg, bcd: bool, hour24: bool) -> u8 {
        let mut temp = [addr.0];
        rtc.io_write(RtcIoPort::ADDR.0, &temp).unwrap();
        rtc.io_read(RtcIoPort::DATA.0, &mut temp).unwrap();
        let mut data = temp[0];
        if addr == CmosReg::HOUR {
            let pm = if hour24 { false } else { (data & 0x80) != 0 };
            if pm {
                data &= 0x7f
            };
            if bcd {
                data = from_bcd(data)
            };
            if !hour24 && data == 12 {
                data = 0;
            }
            if pm {
                data += 12;
            }
        } else {
            if bcd {
                data = from_bcd(data)
            };
        }

        println!("get {0}({0:#x}) convert to {1}", temp[0], data);
        data
    }

    fn set_rtc_data(rtc: &mut Rtc, addr: CmosReg, data: u8, bcd: bool, hour24: bool) {
        let mut temp = [addr.0];
        rtc.io_write(RtcIoPort::ADDR.0, &temp).unwrap();
        let mut new_data = data;
        if addr == CmosReg::HOUR {
            let pm = !hour24 && new_data >= 12;
            if !hour24 {
                new_data %= 12;
                if new_data == 0 {
                    new_data = 12;
                }
            }
            if bcd {
                new_data = to_bcd(new_data);
            }
            if pm {
                new_data |= 0x80;
            }
        } else {
            if bcd {
                new_data = to_bcd(new_data)
            };
        }

        println!("set {0} convert to {1}({1:#x})", data, new_data);
        temp[0] = new_data;
        rtc.io_write(RtcIoPort::DATA.0, &temp).unwrap();
    }

    // Local support routine.
    // Wait for CMOS update strobed rising edge.
    fn wait_for_edge(rtc: &mut Rtc, high: bool, time: MockLocalClockAccessor) -> bool {
        let limit = 5; //seconds
        let stall_ms = 10; //10ms to pause

        for _i in 0..(limit * 1000 / stall_ms) {
            let value = get_cmos_data(rtc, CmosReg::STATUS_A);
            if high {
                if value & 0x80 != 0 {
                    return true;
                }
            } else {
                if value & 0x80 == 0 {
                    return true;
                }
            }

            time.tick(Duration::from_millis(stall_ms));
        }

        false
    }

    fn set_bcd(rtc: &mut Rtc) {
        let mut value = get_cmos_data(rtc, CmosReg::STATUS_B);
        value &= 0xFB;
        set_cmos_data(rtc, CmosReg::STATUS_B, value);
    }

    fn set_binary(rtc: &mut Rtc) {
        let mut value = get_cmos_data(rtc, CmosReg::STATUS_B);
        value |= 0x4;
        set_cmos_data(rtc, CmosReg::STATUS_B, value);
    }

    fn set_24hour(rtc: &mut Rtc) {
        let mut value = get_cmos_data(rtc, CmosReg::STATUS_B);
        value |= 0x2;
        set_cmos_data(rtc, CmosReg::STATUS_B, value);
    }

    fn set_12hour(rtc: &mut Rtc) {
        let mut value = get_cmos_data(rtc, CmosReg::STATUS_B);
        value &= 0xFD;
        set_cmos_data(rtc, CmosReg::STATUS_B, value);
    }

    #[test]
    fn test_setup() {
        let (_, _, _, _rtc) = new_test_rtc();
    }

    #[test]
    fn test_default() {
        let default_state = RtcState::new(None);

        let (_, _, _, mut rtc) = new_test_rtc();

        let mut data = [0];
        rtc.io_read(RtcIoPort::ADDR.0, &mut data).unwrap();
        assert_eq!(data[0], 0x80);
        assert_eq!(
            get_cmos_data(&mut rtc, CmosReg::STATUS_A),
            default_state.cmos[CmosReg::STATUS_A] | 0x80
        );
        assert_eq!(
            get_cmos_data(&mut rtc, CmosReg::STATUS_B),
            default_state.cmos[CmosReg::STATUS_B]
        );
        assert_eq!(
            get_cmos_data(&mut rtc, CmosReg::STATUS_C),
            default_state.cmos[CmosReg::STATUS_C]
        );
        assert_eq!(
            get_cmos_data(&mut rtc, CmosReg::STATUS_D),
            default_state.cmos[CmosReg::STATUS_D]
        );
    }

    fn test_time_move(rtc: &mut Rtc, is_move: bool, time: MockLocalClockAccessor) {
        if let Ok(before) = rtc.get_cmos_date_time() {
            time.tick(Duration::from_secs(2));
            if let Ok(after) = rtc.get_cmos_date_time() {
                if is_move {
                    assert_ne!(before, after);
                } else {
                    assert_eq!(before, after);
                }
            } else {
                panic!("get_cmos_date_time failed");
            }
        } else {
            panic!("get_cmos_date_time failed");
        }
    }

    #[test]
    fn test_oscillator() {
        let default_state = RtcState::new(None);

        let (_, _, time, mut rtc) = new_test_rtc();

        assert_eq!(
            get_cmos_data(&mut rtc, CmosReg::STATUS_A),
            default_state.cmos[CmosReg::STATUS_A] | 0x80
        );

        println!("RTC should move forward when oscillator is enabled (default control mask 010)");
        test_time_move(&mut rtc, true, time.clone());

        // Disable the oscillator
        set_cmos_data(&mut rtc, CmosReg::STATUS_A, 0x66);
        println!("RTC should not move forward when oscillator is disabled (control mask 110)");
        test_time_move(&mut rtc, false, time.clone());

        // Re-enable the oscillator
        set_cmos_data(&mut rtc, CmosReg::STATUS_A, 0x26);
        println!("RTC should move forward when oscillator is re-enabled (control mask 010)");
        test_time_move(&mut rtc, true, time);
    }

    #[test]
    fn test_uip() {
        let (_, _, time, mut rtc) = new_test_rtc();

        assert!(
            wait_for_edge(&mut rtc, false, time.clone())
                && wait_for_edge(&mut rtc, true, time.clone())
        );
        if let Ok(start) = rtc.get_cmos_date_time() {
            let seconds_to_wait: i64 = 65;
            for _i in 0..seconds_to_wait {
                assert!(
                    wait_for_edge(&mut rtc, false, time.clone())
                        && wait_for_edge(&mut rtc, true, time.clone())
                );
            }

            if let Ok(end) = rtc.get_cmos_date_time() {
                let elapsed_secs =
                    end.since(start).unwrap().total(jiff::Unit::Second).unwrap() as i64;
                let expected_secs = seconds_to_wait;
                let allowance_secs: i64 = 1;
                println!(
                    "Expected: {}s Start: {:?} End: {:?} Elapsed: {}s Allowance: {}s, RTC generates update strobe at expected rate.",
                    expected_secs, start, end, elapsed_secs, allowance_secs
                );
                assert!(
                    elapsed_secs <= (expected_secs + allowance_secs)
                        && elapsed_secs >= (expected_secs - allowance_secs)
                );
            } else {
                panic!("get_cmos_date_time failed");
            }
        } else {
            panic!("get_cmos_date_time failed");
        }
    }

    #[test]
    fn test_readonly() {
        let default_state = RtcState::new(None);

        let (_, _, _, mut rtc) = new_test_rtc();

        assert_eq!(
            get_cmos_data(&mut rtc, CmosReg::STATUS_D),
            default_state.cmos[CmosReg::STATUS_D]
        );

        //Status D bits are read-only
        for i in 0..=0xFF {
            set_cmos_data(&mut rtc, CmosReg::STATUS_D, i);
            assert_eq!(
                get_cmos_data(&mut rtc, CmosReg::STATUS_D),
                default_state.cmos[CmosReg::STATUS_D]
            );
        }
    }

    #[test]
    fn test_writeable() {
        let (_, _, _, mut rtc) = new_test_rtc();

        //Registers 0x0f..0x7f should be writable, skip 0x32 which is century field of RTC
        for i in (0x0F..=0x7F).map(CmosReg) {
            if i == rtc.century_reg {
                continue;
            }

            set_cmos_data(&mut rtc, i, 0xFF);
            assert_eq!(get_cmos_data(&mut rtc, i), 0xFF);
            set_cmos_data(&mut rtc, i, 0);
            assert_eq!(get_cmos_data(&mut rtc, i), 0);
        }
    }

    #[test]
    fn test_same_value_time_write_refreshes_stale_cmos() {
        let (_, _, time, mut rtc) = new_test_rtc();

        for (status, second, minute) in [(0x02, 0x10, 0x59), (0x06, 10, 59)] {
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, status);
            for (register, value, initial, current, expected) in [
                (
                    CmosReg::SECOND,
                    second,
                    "2026-01-01T12:34:10Z",
                    "2026-01-01T12:34:20Z",
                    "2026-01-01T12:34:10Z",
                ),
                (
                    CmosReg::MINUTE,
                    minute,
                    "2026-01-01T23:59:50Z",
                    "2026-01-02T00:00:20Z",
                    "2026-01-02T00:59:20Z",
                ),
            ] {
                let initial: jiff::Timestamp = initial.parse().unwrap();
                let current: jiff::Timestamp = current.parse().unwrap();
                let expected: jiff::Timestamp = expected.parse().unwrap();
                rtc.clock().set_time(initial.into());
                assert_eq!(get_cmos_data(&mut rtc, register), value);

                rtc.clock().set_time(current.into());
                set_cmos_data(&mut rtc, register, value);

                let actual: jiff::Timestamp = time.get_time().try_into().unwrap();
                assert_eq!(
                    actual, expected,
                    "status B {status:#04x}, register {register:?}"
                );
                assert_eq!(get_cmos_data(&mut rtc, register), value);
            }
        }
    }

    fn test_count(bcd: bool, hour24: bool) {
        let (_, _, time, mut rtc) = new_test_rtc();

        if bcd {
            set_bcd(&mut rtc);
        } else {
            set_binary(&mut rtc);
        }

        if hour24 {
            set_24hour(&mut rtc);
        } else {
            set_12hour(&mut rtc);
        }

        let init_ts: jiff::Timestamp = time.get_time().try_into().unwrap();
        let init = init_ts.to_zoned(jiff::tz::TimeZone::UTC).datetime();
        println!("init: {:?}", init);
        set_rtc_data(&mut rtc, CmosReg::HOUR, 11, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::MINUTE, 59, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::SECOND, 59, bcd, hour24);
        time.tick(Duration::from_secs(2));
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::SECOND, bcd, hour24), 1);
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::MINUTE, bcd, hour24), 0);
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::HOUR, bcd, hour24), 12);
        assert_eq!(
            get_rtc_data(&mut rtc, CmosReg::DAY_OF_MONTH, bcd, hour24),
            init.day() as u8
        );
        assert_eq!(
            get_rtc_data(&mut rtc, CmosReg::DAY_OF_WEEK, bcd, hour24),
            init.date().weekday().to_sunday_one_offset() as u8
        );

        set_rtc_data(&mut rtc, CmosReg::HOUR, 23, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::MINUTE, 59, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::SECOND, 59, bcd, hour24);
        time.tick(Duration::from_secs(2));
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::SECOND, bcd, hour24), 1);
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::MINUTE, bcd, hour24), 0);
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::HOUR, bcd, hour24), 0);
        let temp = init_ts
            .checked_add(jiff::SignedDuration::from_hours(24))
            .unwrap()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .datetime();
        assert_eq!(
            get_rtc_data(&mut rtc, CmosReg::DAY_OF_MONTH, bcd, hour24),
            temp.day() as u8
        );
        assert_eq!(
            get_rtc_data(&mut rtc, CmosReg::DAY_OF_WEEK, bcd, hour24),
            temp.date().weekday().to_sunday_one_offset() as u8
        );

        set_rtc_data(&mut rtc, CmosReg::MINUTE, 59, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::SECOND, 59, bcd, hour24);
        time.tick(Duration::from_secs(2));
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::SECOND, bcd, hour24), 1);
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::MINUTE, bcd, hour24), 0);
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::HOUR, bcd, hour24), 1);
    }

    #[test]
    fn test_bcd_binary() {
        println!("----Testing BCD mode...");
        test_count(true, true);
        println!("----Testing Binary mode...");
        test_count(false, true);
    }

    #[test]
    fn test_hour_encodings() {
        let (_, _, _, mut rtc) = new_test_rtc();
        let hours = [
            (0, 0x12, 0x0C),
            (1, 0x01, 0x01),
            (2, 0x02, 0x02),
            (3, 0x03, 0x03),
            (4, 0x04, 0x04),
            (5, 0x05, 0x05),
            (6, 0x06, 0x06),
            (7, 0x07, 0x07),
            (8, 0x08, 0x08),
            (9, 0x09, 0x09),
            (10, 0x10, 0x0A),
            (11, 0x11, 0x0B),
            (12, 0x92, 0x8C),
            (13, 0x81, 0x81),
            (14, 0x82, 0x82),
            (15, 0x83, 0x83),
            (16, 0x84, 0x84),
            (17, 0x85, 0x85),
            (18, 0x86, 0x86),
            (19, 0x87, 0x87),
            (20, 0x88, 0x88),
            (21, 0x89, 0x89),
            (22, 0x90, 0x8A),
            (23, 0x91, 0x8B),
        ];

        for status in [0x00, 0x02, 0x04, 0x06] {
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, status);
            for (hour, bcd_hour, binary_hour) in hours {
                let timestamp: jiff::Timestamp =
                    format!("2026-01-01T{hour:02}:00:00Z").parse().unwrap();
                rtc.clock().set_time(timestamp.into());
                let expected = match status {
                    0x00 => bcd_hour,
                    0x02 => to_bcd(hour),
                    0x04 => binary_hour,
                    0x06 => hour,
                    _ => unreachable!(),
                };
                assert_eq!(
                    get_cmos_data(&mut rtc, CmosReg::HOUR),
                    expected,
                    "hour {hour}, status B {status:#04x}"
                );
            }
        }
    }

    #[test]
    fn test_hour_encoding_transitions() {
        let (_, _, time, mut rtc) = new_test_rtc();

        for (mode, status) in [0x00, 0x02, 0x04, 0x06].into_iter().enumerate() {
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, status);
            for (start_hour, expected_hours, expected_day) in [
                (11, [0x92, 0x12, 0x8C, 0x0C], 1),
                (23, [0x12, 0x00, 0x0C, 0x00], 2),
            ] {
                let timestamp: jiff::Timestamp = format!("2026-01-01T{start_hour:02}:59:59Z")
                    .parse()
                    .unwrap();
                rtc.clock().set_time(timestamp.into());
                time.tick(Duration::from_secs(2));

                assert_eq!(
                    get_cmos_data(&mut rtc, CmosReg::HOUR),
                    expected_hours[mode],
                    "start hour {start_hour}, status B {status:#04x}"
                );
                assert_eq!(get_cmos_data(&mut rtc, CmosReg::DAY_OF_MONTH), expected_day);
                assert_eq!(get_cmos_data(&mut rtc, CmosReg::MINUTE), 0);
                assert_eq!(get_cmos_data(&mut rtc, CmosReg::SECOND), 1);
            }
        }
    }

    #[test]
    fn test_hour_inputs() {
        let (_, _, time, mut rtc) = new_test_rtc();

        for (status, midnight_hour) in [(0x00, 0x12), (0x04, 0x0C)] {
            for (pm_bit, expected_hour) in [(0x00, 0), (0x80, 12)] {
                set_cmos_data(&mut rtc, CmosReg::STATUS_B, status);
                let timestamp: jiff::Timestamp = "2026-01-01T06:00:00Z".parse().unwrap();
                rtc.clock().set_time(timestamp.into());
                rtc.sync_clock_to_cmos();
                set_cmos_data(&mut rtc, CmosReg::STATUS_A, 0x06);
                let encoded_hour = midnight_hour | pm_bit;
                set_cmos_data(&mut rtc, CmosReg::HOUR, encoded_hour);

                let timestamp: jiff::Timestamp = time.get_time().try_into().unwrap();
                assert_eq!(
                    timestamp.to_zoned(jiff::tz::TimeZone::UTC).hour(),
                    expected_hour,
                    "hour {encoded_hour:#04x}, status B {status:#04x}"
                );

                set_cmos_data(&mut rtc, CmosReg::STATUS_A, 0x26);
                time.tick(Duration::from_secs(2));
                assert_eq!(get_cmos_data(&mut rtc, CmosReg::HOUR), encoded_hour);
                assert_eq!(get_cmos_data(&mut rtc, CmosReg::SECOND), 2);
                time.tick(Duration::from_secs(3600));
                assert_eq!(get_cmos_data(&mut rtc, CmosReg::HOUR), 0x01 | pm_bit);
                assert_eq!(get_cmos_data(&mut rtc, CmosReg::DAY_OF_MONTH), 1);
            }
        }
    }

    #[test]
    fn test_hour_alarms() {
        let (_, _, _, mut rtc) = new_test_rtc();

        for (mode, status) in [0x00, 0x02, 0x04, 0x06].into_iter().enumerate() {
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, status);
            for (start_hour, alarm_hours) in [
                (11, [0x92, 0x12, 0x8C, 0x0C]),
                (23, [0x12, 0x00, 0x0C, 0x00]),
                (12, [0x81, 0x13, 0x81, 0x0D]),
                (0, [0x01, 0x01, 0x01, 0x01]),
            ] {
                let timestamp: jiff::Timestamp = format!("2026-01-01T{start_hour:02}:59:59Z")
                    .parse()
                    .unwrap();
                rtc.clock().set_time(timestamp.into());
                rtc.sync_clock_to_cmos();
                set_cmos_data(&mut rtc, CmosReg::HOUR_ALARM, alarm_hours[mode]);
                set_cmos_data(&mut rtc, CmosReg::MINUTE_ALARM, 0);
                set_cmos_data(&mut rtc, CmosReg::SECOND_ALARM, 0);

                assert_eq!(
                    rtc.calculate_alarm_duration(),
                    Duration::from_secs(1),
                    "start hour {start_hour}, status B {status:#04x}"
                );
            }
        }
    }

    #[test]
    fn test_hour_mode() {
        println!("----Testing Binary + 12 hour mode...");
        test_count(false, false);
        println!("----Testing Binary + 24 hour mode...");
        test_count(false, true);
        println!("----Testing BCD + 12 hour mode...");
        test_count(true, false);
        println!("----Testing BCD + 24 hour mode...");
        test_count(true, true);
    }

    fn test_day_of_month(bcd: bool, hour24: bool) {
        let century_reg_idx = 0x32;
        let century_reg = CmosReg(century_reg_idx);

        let (_, _, time, mut rtc) = new_test_rtc();

        if bcd {
            set_bcd(&mut rtc);
        } else {
            set_binary(&mut rtc);
        }

        if hour24 {
            set_24hour(&mut rtc);
        } else {
            set_12hour(&mut rtc);
        }

        for month in 1..=12 {
            let mut day;
            let mut year_check_count = 1;
            if month == 4 || month == 6 || month == 9 || month == 11 {
                day = 30;
            } else if month != 2 {
                day = 31;
            } else {
                day = 0;
                year_check_count = 4;
            }

            while year_check_count > 0 {
                let century = 30;
                let year = 4 + year_check_count;
                if month == 2 {
                    day = if (year & 3) > 0 { 28 } else { 29 };
                }

                println!(
                    "----Testing {:02}{:02}-{:02}-{:02}",
                    century, year, month, day
                );
                set_rtc_data(&mut rtc, century_reg, century, bcd, hour24);
                set_rtc_data(&mut rtc, CmosReg::YEAR, year, bcd, hour24);
                set_rtc_data(&mut rtc, CmosReg::MONTH, month, bcd, hour24);
                set_rtc_data(&mut rtc, CmosReg::DAY_OF_MONTH, day, bcd, hour24);
                set_rtc_data(&mut rtc, CmosReg::HOUR, 23, bcd, hour24);
                set_rtc_data(&mut rtc, CmosReg::MINUTE, 59, bcd, hour24);
                set_rtc_data(&mut rtc, CmosReg::SECOND, 59, bcd, hour24);
                time.tick(Duration::from_secs(2));
                assert_eq!(get_rtc_data(&mut rtc, CmosReg::SECOND, bcd, hour24), 1);
                assert_eq!(get_rtc_data(&mut rtc, CmosReg::MINUTE, bcd, hour24), 0);
                assert_eq!(get_rtc_data(&mut rtc, CmosReg::HOUR, bcd, hour24), 0);
                assert_eq!(
                    get_rtc_data(&mut rtc, CmosReg::DAY_OF_MONTH, bcd, hour24),
                    1
                );
                assert_eq!(
                    get_rtc_data(&mut rtc, CmosReg::MONTH, bcd, hour24),
                    if month == 12 { 1 } else { month + 1 }
                );
                assert_eq!(
                    get_rtc_data(&mut rtc, CmosReg::YEAR, bcd, hour24),
                    if month < 12 { year } else { year + 1 }
                );
                assert_eq!(get_rtc_data(&mut rtc, century_reg, bcd, hour24), century);
                year_check_count -= 1;
            }
        }
    }

    #[test]
    fn test_month() {
        println!("----Testing BCD mode...");
        test_day_of_month(true, true);
        println!("----Testing Binary mode...");
        test_day_of_month(false, true);
    }

    fn test_day_of_week(bcd: bool, hour24: bool) {
        let century_reg_idx = 0x32;
        let century_reg = CmosReg(century_reg_idx);

        let (_, _, time, mut rtc) = new_test_rtc();

        if bcd {
            set_bcd(&mut rtc);
        } else {
            set_binary(&mut rtc);
        }

        if hour24 {
            set_24hour(&mut rtc);
        } else {
            set_12hour(&mut rtc);
        }

        let century = 30;
        let year = 5;
        let month = 1;
        let day = 5;

        println!(
            "----Testing {:02}{:02}-{:02}-{:02}",
            century, year, month, day
        );
        set_rtc_data(&mut rtc, century_reg, century, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::YEAR, year, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::MONTH, month, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::DAY_OF_MONTH, day, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::DAY_OF_WEEK, 7, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::HOUR, 23, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::MINUTE, 59, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::SECOND, 59, bcd, hour24);
        time.tick(Duration::from_secs(2));
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::SECOND, bcd, hour24), 1);
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::MINUTE, bcd, hour24), 0);
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::HOUR, bcd, hour24), 0);
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::DAY_OF_WEEK, bcd, hour24), 1);

        set_rtc_data(&mut rtc, CmosReg::DAY_OF_MONTH, day - 1, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::DAY_OF_WEEK, 6, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::HOUR, 23, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::MINUTE, 59, bcd, hour24);
        set_rtc_data(&mut rtc, CmosReg::SECOND, 59, bcd, hour24);
        time.tick(Duration::from_secs(2));
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::SECOND, bcd, hour24), 1);
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::MINUTE, bcd, hour24), 0);
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::HOUR, bcd, hour24), 0);
        assert_eq!(get_rtc_data(&mut rtc, CmosReg::DAY_OF_WEEK, bcd, hour24), 7);
    }

    #[test]
    fn test_week() {
        println!("----Testing Binary mode...");
        test_day_of_week(false, true);
        println!("----Testing BCD mode...");
        test_day_of_week(true, true);
    }

    #[test]
    fn test_alarm_next_match() {
        let (_, _, _, mut rtc) = new_test_rtc();

        for status in [0x00, 0x02, 0x04, 0x06] {
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, status);
            for (time, alarm, delays) in [
                ("12:30:59", [12, 30, 0], [86341, 86400]),
                ("12:30:58", [12, 30, 0xFF], [1, 86341]),
                ("12:30:59", [12, 30, 0xFF], [86341, 1]),
                ("12:31:00", [12, 30, 0xFF], [86340, 1]),
                ("12:59:00", [12, 0xFF, 0], [82860, 60]),
                ("12:30:59", [0xFF, 30, 0], [3541, 3600]),
                ("12:30:59", [0xFF, 30, 0xFF], [3541, 1]),
                ("12:30:59", [0xFF, 0xFF, 0], [1, 60]),
                ("12:30:59", [0xFF, 0xFF, 0xFF], [1, 1]),
                ("12:59:59", [12, 0xFF, 0xFF], [82801, 1]),
                ("12:30:00", [12, 30, 0], [86400, 86400]),
                ("23:59:59", [0, 0, 0], [1, 86400]),
                ("11:59:59", [12, 0, 0], [1, 86400]),
                ("12:59:59", [13, 0, 0], [1, 86400]),
                ("12:30:59", [0xFF, 31, 59], [60, 3600]),
                ("12:22:33", [14, 0xFF, 0xFF], [5847, 1]),
                ("12:22:33", [0xFF, 23, 0xFF], [27, 1]),
                ("23:59:59", [23, 59, 59], [86400, 86400]),
            ] {
                let encode = |value: u8| {
                    if value == 0xFF || status & 4 != 0 {
                        value
                    } else {
                        (value / 10) * 16 + value % 10
                    }
                };
                let hour = if alarm[0] == 0xFF || status & 2 != 0 {
                    encode(alarm[0])
                } else {
                    let magnitude = match alarm[0] % 12 {
                        0 => 12,
                        magnitude => magnitude,
                    };
                    encode(magnitude) | if alarm[0] >= 12 { 0x80 } else { 0 }
                };
                set_cmos_data(&mut rtc, CmosReg::HOUR_ALARM, hour);
                set_cmos_data(&mut rtc, CmosReg::MINUTE_ALARM, encode(alarm[1]));
                set_cmos_data(&mut rtc, CmosReg::SECOND_ALARM, encode(alarm[2]));

                let mut timestamp: jiff::Timestamp = format!("2026-01-01T{time}Z").parse().unwrap();
                for expected_seconds in delays {
                    rtc.clock().set_time(timestamp.into());
                    rtc.sync_clock_to_cmos();
                    assert_eq!(
                        rtc.calculate_alarm_duration(),
                        Duration::from_secs(expected_seconds),
                        "status B {status:#04x}, now {timestamp}, alarm {alarm:?}"
                    );
                    timestamp = timestamp
                        .checked_add(Duration::from_secs(expected_seconds))
                        .unwrap();
                }
            }
        }
    }

    #[test]
    fn test_alarm_invalid_fields() {
        let (_, _, _, mut rtc) = new_test_rtc();
        for status in [0x00, 0x02, 0x04, 0x06] {
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, status);
            let timestamp: jiff::Timestamp = "2026-01-01T12:00:00Z".parse().unwrap();
            rtc.clock().set_time(timestamp.into());
            rtc.sync_clock_to_cmos();
            for invalid_field in 0..3 {
                for (field, register) in [
                    CmosReg::HOUR_ALARM,
                    CmosReg::MINUTE_ALARM,
                    CmosReg::SECOND_ALARM,
                ]
                .into_iter()
                .enumerate()
                {
                    set_cmos_data(
                        &mut rtc,
                        register,
                        if field == invalid_field { 0x7F } else { 0xFF },
                    );
                }
                assert_eq!(rtc.calculate_alarm_duration(), Duration::from_hours(24));
            }
        }
    }

    #[test]
    fn test_alarm_wildcards() {
        let (_, _, _, mut rtc) = new_test_rtc();

        for (status, hour, minute, second) in [
            (0x00, 0x82, 0x01, 0x01),
            (0x02, 0x14, 0x01, 0x01),
            (0x04, 0x82, 1, 1),
            (0x06, 14, 1, 1),
        ] {
            set_cmos_data(&mut rtc, CmosReg::STATUS_B, status);
            let timestamp: jiff::Timestamp = "2026-01-01T13:00:00Z".parse().unwrap();
            rtc.clock().set_time(timestamp.into());
            rtc.sync_clock_to_cmos();

            for wildcard in 0xC0..=0xFF {
                for (mask, expected_seconds) in [
                    (0, 3661),
                    (1, 3660),
                    (2, 3601),
                    (3, 3600),
                    (4, 61),
                    (5, 60),
                    (6, 1),
                    (7, 1),
                ] {
                    let alarm_hour = if mask & 4 != 0 { wildcard } else { hour };
                    let alarm_minute = if mask & 2 != 0 { wildcard } else { minute };
                    let alarm_second = if mask & 1 != 0 { wildcard } else { second };
                    set_cmos_data(&mut rtc, CmosReg::HOUR_ALARM, alarm_hour);
                    set_cmos_data(&mut rtc, CmosReg::MINUTE_ALARM, alarm_minute);
                    set_cmos_data(&mut rtc, CmosReg::SECOND_ALARM, alarm_second);

                    assert_eq!(
                        rtc.calculate_alarm_duration(),
                        Duration::from_secs(expected_seconds),
                        "status B {status:#04x}, wildcard {wildcard:#04x}, mask {mask:#05b}"
                    );
                    assert_eq!(get_cmos_data(&mut rtc, CmosReg::HOUR_ALARM), alarm_hour);
                    assert_eq!(get_cmos_data(&mut rtc, CmosReg::MINUTE_ALARM), alarm_minute);
                    assert_eq!(get_cmos_data(&mut rtc, CmosReg::SECOND_ALARM), alarm_second);
                }
            }
        }
    }

    #[test]
    fn test_alarm() {
        fn hms_to_duration(h: u8, m: u8, s: u8) -> Duration {
            Duration::from_secs(s as u64 + 60 * m as u64 + h as u64 * 60 * 60)
        }

        let (_, _, _time, mut rtc) = new_test_rtc();

        set_binary(&mut rtc);

        set_cmos_data(&mut rtc, CmosReg::HOUR, 2);
        set_cmos_data(&mut rtc, CmosReg::MINUTE, 2);
        set_cmos_data(&mut rtc, CmosReg::SECOND, 2);

        set_cmos_data(&mut rtc, CmosReg::HOUR_ALARM, 3);
        set_cmos_data(&mut rtc, CmosReg::MINUTE_ALARM, 3);
        set_cmos_data(&mut rtc, CmosReg::SECOND_ALARM, 3);

        assert_eq!(rtc.calculate_alarm_duration(), hms_to_duration(1, 1, 1));
        set_cmos_data(&mut rtc, CmosReg::HOUR_ALARM, 0xff);
        set_cmos_data(&mut rtc, CmosReg::MINUTE_ALARM, 0xff);
        set_cmos_data(&mut rtc, CmosReg::SECOND_ALARM, 0xff);
        assert_eq!(rtc.calculate_alarm_duration(), hms_to_duration(0, 0, 1));

        // TODO: test some more alarm scenarios
    }
}

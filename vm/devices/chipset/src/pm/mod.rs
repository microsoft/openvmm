// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Power Management Device (as found on the PIIX4 chipset - kinda)
//!
//! # What's with all this PIIX4 stuff?
//!
//! The current implementation of [`PowerManagementDevice`] is based off code in
//! Hyper-V, which happens to emulate the _specific_ PM device as found on the
//! PIIX4 chipset.
//!
//! ...well, kinda.
//!
//! This current implementation is only a _partial_ port of the PM device found
//! on the PIIX4 chipset, with a good chunk of the PIIX4 functionality having
//! been lifted into a wrapper device found under `chipset_legacy/piix4_pm.rs`.
//!
//! # So, what's next?
//!
//! Eventually, this device should be swapped out for a minimal "generic" PM /
//! ACPI device, with all remaining PIIX4 specific functionality being lifted
//! into the legacy piix4_pm device (which may or may not end up reusing the
//! generic PM device as part of its implementation).
//!
//! Of course, there's always the tricky issue that the current implementation
//! _works fine_, so when this work is going to happen... well, your guess is as
//! good as mine.

#![warn(missing_docs)]

pub mod resolver;

use bitfield_struct::bitfield;
use chipset_device::ChipsetDevice;
use chipset_device::interrupt::LineInterruptTarget;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::pio::ControlPortIoIntercept;
use chipset_device::pio::PortIoIntercept;
use chipset_device::pio::RegisterPortIoIntercept;
use chipset_device::poll_device::PollDevice;
use chipset_resources::acpi_power_button::PowerButtonRpc;
use futures::StreamExt;
use inspect::Inspect;
use inspect::InspectMut;
use open_enum::open_enum;
use vmcore::device_state::ChangeDeviceState;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::vmtime::VmTimeAccess;

open_enum! {
    /// Power management I/O offsets from base port address
    pub enum DynReg: u8 {
        #![expect(missing_docs)] // self explanatory constants
        STATUS             = acpi_spec::hyperv::PM_STATUS as u8, // two-byte value
        RESUME_ENABLE      = 0x02, // two-byte value
        CONTROL            = acpi_spec::hyperv::PM_CONTROL as u8, // two-byte value
        TIMER              = acpi_spec::hyperv::PM_TIMER as u8, // four-byte value (read only)
        GEN_PURPOSE_STATUS = acpi_spec::hyperv::PM_GPE0_STATUS as u8, // two-byte value
        GEN_PURPOSE_ENABLE = 0x0E, // two-byte value
        PROC_CONTROL       = 0x10, // four-byte value
        PROC_L2            = 0x14, // one-byte value
        PROC_L3            = 0x15, // one-byte value
        GLOBAL_STATUS      = 0x18, // two-byte value
        DEVICE_STATUS      = 0x1C, // four-byte value
        GLOBAL_ENABLE      = 0x20, // two-byte value
        GLOBAL_CONTROL     = 0x28, // four-byte value
        DEVICE_CONTROL     = 0x2C, // four-byte value
        GENERAL_INPUT1     = 0x30, // one-byte value (read only)
        GENERAL_INPUT2     = 0x31, // one-byte value (read only)
        GENERAL_INPUT3     = 0x32, // one-byte value (read only)
        RESET              = acpi_spec::hyperv::PM_RESET as u8, // one-byte value
        GENERAL_OUTPUT0    = 0x34, // one-byte value
        GENERAL_OUTPUT2    = 0x35, // one-byte value
        GENERAL_OUTPUT3    = 0x36, // one-byte value
        GENERAL_OUTPUT4    = 0x37, // one-byte value
    }
}

/// PM1 status register ([`DynReg::STATUS`])
#[bitfield(u16)]
struct Pm1Status {
    /// The PM timer overflowed
    timer_overflow: bool,
    #[bits(7)]
    _reserved: u16,
    power_button: bool,
    #[bits(7)]
    _reserved2: u16,
}

/// PM1 enable register ([`DynReg::RESUME_ENABLE`])
#[bitfield(u16)]
struct Pm1Enable {
    /// Timer overflow should interrupt
    timer_overflow: bool,
    #[bits(7)]
    _reserved: u16,
    power_button: bool,
    #[bits(7)]
    _reserved2: u16,
}

/// PM1 control register ([`DynReg::CONTROL`])
#[bitfield(u16)]
struct Pm1Control {
    /// Events should cause SCI, not SMI
    sci_enable: bool,
    #[bits(9)]
    _reserved: u16,
    #[bits(3)]
    suspend_type: SuspendType,
    /// Enable the specified suspend type
    suspend_enable: bool,
    #[bits(2)]
    _reserved2: u16,
}

open_enum! {
    /// Suspend types defined by our platform. The BIOS/firmware ACPI tables
    /// must reflect these values to the guest.
    enum SuspendType: u8 {
        POWER_OFF = 0,
        HIBERNATE = 1,
    }
}

impl SuspendType {
    const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    const fn into_bits(self) -> u8 {
        self.0
    }
}

/// Global status register ([`DynReg::GLOBAL_STATUS`])
#[bitfield(u16)]
struct GlobalStatus {
    #[bits(4)]
    _reserved: u16,
    /// One of the device event flags is set
    device: bool,
    _reserved2: bool,
    /// One of the PM event flags is set
    pm: bool,
    /// One of the GP event flags is set
    gp: bool,
    #[bits(8)]
    _reserved3: u16,
}

/// Global control register ([`DynReg::GLOBAL_CONTROL`])
#[bitfield(u32)]
struct GlobalControl {
    _reserved: bool,
    /// BIOS release (generate SCI)
    bios_release: bool,
    #[bits(30)]
    _reserved2: u32,
}

/// Value that initiates a system reset when written to [`DynReg::RESET`].
pub const RESET_VALUE: u8 = acpi_spec::hyperv::RESET_VALUE;

#[derive(Clone, Debug, Inspect)]
struct PmState {
    #[inspect(hex)]
    general_purpose_output: u32,

    // Power Management Dynamic I/O state
    #[inspect(hex)]
    status: u16,
    #[inspect(hex)]
    resume_enable: u16,
    #[inspect(hex)]
    control: u16,
    #[inspect(hex)]
    general_purpose_status: u16,
    #[inspect(hex)]
    general_purpose_enable: u16,
    #[inspect(hex)]
    processor_control: u32,
    #[inspect(hex)]
    device_status: u32,
    #[inspect(hex)]
    global_status: u16,
    #[inspect(hex)]
    global_enable: u16,
    #[inspect(hex)]
    global_control: u32,
    #[inspect(hex)]
    device_control: u32,
}

impl PmState {
    fn new() -> Self {
        Self {
            general_purpose_output: 0x7FFFBFFF,
            status: 0,
            resume_enable: 0,
            control: 0,
            general_purpose_status: 0,
            general_purpose_enable: 0,
            processor_control: 0,
            device_status: 0,
            global_status: 0,
            global_enable: 0,
            global_control: 0,
            device_control: 0,
        }
    }

    fn read_dynamic(&mut self, vmtime: &VmTimeAccess, offset: u8) -> u32 {
        match DynReg(offset) {
            // 0x00 - two-byte value
            // Indicate that no events have triggered a sticky flag.
            DynReg::STATUS => self.status.into(),
            // 0x02 - two-byte value
            DynReg::RESUME_ENABLE => (self.resume_enable & 0x0521).into(),
            // 0x04 - two-byte value
            DynReg::CONTROL => self.control.into(),
            // 0x08 - four-byte value (read only)
            // If the pmtimer_assist is set then the hypervisor will intercept
            // accesses to this port and return its own reference time.
            // Hypervisor reference time is different from our reference time,
            // but that's ok because nothing else needs to match. This is faster
            // than us doing this work, but not always available.
            DynReg::TIMER => {
                let now = vmtime.now();
                // Convert the 100ns-period VM time to the 3.579545MHz PM timer time.
                (now.as_100ns() as u128 * 3_579_545 / 10_000_000) as u32
            }
            // 0x0C - two-byte value
            DynReg::GEN_PURPOSE_STATUS => self.general_purpose_status.into(),
            // 0x0E - two-byte value
            DynReg::GEN_PURPOSE_ENABLE => self.general_purpose_enable.into(),
            // 0x10 - four-byte value
            DynReg::PROC_CONTROL => self.processor_control,
            // 0x14 - one-byte value
            DynReg::PROC_L2 => 0,
            // 0x15 - one-byte value
            DynReg::PROC_L3 => 0,
            // 0x18 - two-byte value
            DynReg::GLOBAL_STATUS => {
                let mut value = GlobalStatus::from(self.global_status);

                // Incorporate the summary status bits. It doesn't appear that
                // the timer overflow status is paid attention to in this case.
                if Pm1Status::from(self.status)
                    .with_timer_overflow(false)
                    .into_bits()
                    != 0
                {
                    value.set_pm(true);
                }

                if self.general_purpose_status != 0 {
                    value.set_gp(true);
                }

                if self.device_status != 0 {
                    value.set_device(true);
                }

                value.into_bits().into()
            }
            // 0x1C - four-byte value
            DynReg::DEVICE_STATUS => self.device_status,
            // 0x20 - two-byte value
            DynReg::GLOBAL_ENABLE => self.global_enable.into(),
            // 0x28 - four-byte value
            DynReg::GLOBAL_CONTROL => self.global_control,
            // 0x2C - four-byte value
            DynReg::DEVICE_CONTROL => self.device_control,
            // 0x30 - one-byte value (read only)
            DynReg::GENERAL_INPUT1 => 0,
            // 0x31 - one-byte value (read only)
            DynReg::GENERAL_INPUT2 => 0,
            // 0x32 - one-byte value (read only)
            DynReg::GENERAL_INPUT3 => 0,
            // 0x34 - one-byte value
            DynReg::GENERAL_OUTPUT0 => self.general_purpose_output,
            // 0x35 - one-byte value
            DynReg::GENERAL_OUTPUT2 => self.general_purpose_output >> 8,
            // 0x36 - one-byte value
            DynReg::GENERAL_OUTPUT3 => self.general_purpose_output >> 16,
            // 0x37 - one-byte value
            DynReg::GENERAL_OUTPUT4 => self.general_purpose_output >> 24,
            _ => {
                tracelimit::warn_ratelimited!(?offset, "unhandled register read");
                !0
            }
        }
    }

    fn write_dynamic(&mut self, action: &mut PowerActionFn, offset: u8, value: u32, mask: u32) {
        match DynReg(offset) {
            // 0x00 - two-byte value
            DynReg::STATUS => self.status &= !value as u16,
            // 0x02 - two-byte value
            DynReg::RESUME_ENABLE => {
                // 0x0521 represents the bits that are not marked as reserved in the PIIX4 manual.
                self.resume_enable &= !mask as u16;
                self.resume_enable |= value as u16 & 0x0521;
            }
            // 0x04 - two-byte value
            DynReg::CONTROL => {
                let value = value as u16;
                let control = Pm1Control::from(value);
                if control.suspend_enable() {
                    // Our platform defines a suspend type of 0 as power off(S5) and a suspend
                    // type of 1 as hibernate(S4); no other types are supported.
                    //
                    // Any other values will be ignored.
                    match control.suspend_type() {
                        SuspendType::POWER_OFF => (action)(PowerAction::PowerOff),
                        SuspendType::HIBERNATE => (action)(PowerAction::Hibernate),
                        _ => {}
                    }
                }

                self.control &= !mask as u16;
                self.control |= value;
            }
            DynReg::TIMER => {
                // Ignore writes.
            }
            // 0x0C - two-byte value
            DynReg::GEN_PURPOSE_STATUS => {
                self.general_purpose_status &= !value as u16;
            }
            // 0x0E - two-byte value
            DynReg::GEN_PURPOSE_ENABLE => {
                self.general_purpose_enable &= !mask as u16;
                self.general_purpose_enable |= value as u16 & 0x0f01;
            }
            // 0x10 - four-byte value
            DynReg::PROC_CONTROL => {
                self.processor_control &= !mask;
                self.processor_control |= value & 0x00023E1E;
            }
            // 0x14 - one-byte value
            DynReg::PROC_L2 => {} // Writes to this address do nothing.
            // 0x15 - one-byte value
            DynReg::PROC_L3 => {} // Writes to this address do nothing.
            // 0x18 - two-byte value
            DynReg::GLOBAL_STATUS => {
                // Writes of 1 clear the corresponding status bits. Some of
                // these bits can only be cleared when other registers are
                // cleared (i.e. they are "summary" status bits for other registers.
                self.global_status &= !(value & 0x0D25) as u16;
            }

            // 0x1C - four-byte value
            DynReg::DEVICE_STATUS => self.device_status = !value,
            // 0x20 - two-byte value
            DynReg::GLOBAL_ENABLE => {
                self.global_enable &= !mask as u16;
                self.global_enable |= (value & 0x8D13) as u16;
            }
            // 0x28 - four-byte value
            DynReg::GLOBAL_CONTROL => {
                // We don't support the BIOS release bit.
                let value = GlobalControl::from(value)
                    .with_bios_release(false)
                    .into_bits();
                self.global_control &= !mask;
                self.global_control |= value & 0x0701FFE7;
            }
            // 0x2C - four-byte value
            DynReg::DEVICE_CONTROL => {
                self.device_control &= !mask;
                self.device_control |= value;
            }
            // 0x33 - one-byte value
            DynReg::RESET => {
                if value as u8 == RESET_VALUE {
                    (action)(PowerAction::Reboot);
                }
            }
            // 0x34 - one-byte value
            DynReg::GENERAL_OUTPUT0 => {
                let mask = mask & 0xffff;
                self.general_purpose_output &= !mask;
                self.general_purpose_output |= value & mask;
            }
            // 0x35 - one-byte value
            DynReg::GENERAL_OUTPUT2 => {
                self.general_purpose_output &= !0xFF00;
                self.general_purpose_output |= (value << 8) & 0xFF00;
            }
            // 0x36 - one-byte value
            DynReg::GENERAL_OUTPUT3 => {
                let mask = mask & 0xffff;
                self.general_purpose_output &= !(mask << 16);
                self.general_purpose_output |= (value << 16) & mask;
            }
            // 0x37 - one-byte value
            DynReg::GENERAL_OUTPUT4 => {
                self.general_purpose_output &= !0xFF000000;
                self.general_purpose_output |= (value << 24) & 0x7F000000;
            }
            _ => tracelimit::warn_ratelimited!(?offset, ?value, "unhandled register write"),
        }
    }
}

/// Power action being requested
#[expect(missing_docs)] // self explanatory variants
#[derive(Debug, Copy, Clone)]
pub enum PowerAction {
    PowerOff,
    Hibernate,
    Reboot,
}

/// Callback invoked whenever a power action is requested
pub type PowerActionFn = Box<dyn FnMut(PowerAction) + Send + Sync>;

#[derive(Inspect)]
struct PowerManagementDeviceRt {
    /// 0x37-byte IO port corresponding to the dynamic register range
    pio_dynamic: Box<dyn ControlPortIoIntercept>,
    /// ACPI interrupt line
    acpi_interrupt: LineInterrupt,
    /// VM time access for the PM timer.
    vmtime: VmTimeAccess,
    /// Callback invoked whenever a power action is requested
    #[inspect(skip)]
    action: PowerActionFn,
    /// Enable / Disable hypervisor PM timer assist (when available)
    #[inspect(skip)]
    pm_timer_assist: Option<Box<dyn PmTimerAssist>>,
    #[inspect(skip)]
    power_button_recv: mesh::Receiver<PowerButtonRpc>,
}

/// This is used when running the UEFI BIOS. When passed via
/// `PowerManagementDevice::new`, the device will pre-populate various register
/// values + automatically map the dynamic memory regions at the specified port
/// io address.
///
/// NOTE: at some point, this device should be refactored into a "generic" power
/// management device, which will do away with all the PIIX4 cruft that
/// necessitates this extra "enable ACPI mode" call.
#[derive(Debug, Clone, Copy)]
pub struct EnableAcpiMode {
    /// Default base address for the dynamic register region.
    pub default_pio_dynamic: u16,
}

// Re-export the PmTimerAssist trait from chipset_resources.
pub use chipset_resources::pm::PmTimerAssist;

/// A power management + ACPI device.
///
/// See the module level docs for more details.
#[derive(InspectMut)]
pub struct PowerManagementDevice {
    // Static configuration
    #[inspect(skip)]
    enable_acpi_mode: Option<EnableAcpiMode>,

    // Runtime glue
    #[inspect(flatten)]
    rt: PowerManagementDeviceRt,

    // Volatile state
    #[inspect(flatten)]
    state: PmState,
}

impl PowerManagementDevice {
    /// Create a new [`PowerManagementDevice`].
    ///
    /// Most arguments to this constructor are self describing, though there are
    /// some that merit additional explanation:
    ///
    /// - `action`: a callback invoked whenever the PM initiates a power event
    /// - `pio_control` and `pio_status`: define where in the port IO space the
    ///   control/status registers get mapped to.
    /// - `enable_acpi_mode`: see the docs for [`EnableAcpiMode`]
    /// - `power_button_recv`: optional fixed power-button presses advertised by
    ///   the PCAT FADT.
    pub fn new(
        action: PowerActionFn,
        acpi_interrupt: LineInterrupt,
        register_pio: &mut dyn RegisterPortIoIntercept,
        vmtime: VmTimeAccess,
        enable_acpi_mode: Option<EnableAcpiMode>,
        pm_timer_assist: Option<Box<dyn PmTimerAssist>>,
        power_button_recv: Option<mesh::Receiver<PowerButtonRpc>>,
    ) -> Self {
        let pio_dynamic = register_pio.new_io_region("dynamic", 0x37);

        let mut this = PowerManagementDevice {
            enable_acpi_mode,
            rt: PowerManagementDeviceRt {
                pio_dynamic,
                action,
                acpi_interrupt,
                vmtime,
                pm_timer_assist,
                power_button_recv: power_button_recv.unwrap_or_default(),
            },
            state: PmState::new(),
        };

        // ensure timer assist is disabled
        if let Some(pm_timer_assist) = &this.rt.pm_timer_assist {
            pm_timer_assist.set(None)
        }

        if let Some(acpi_mode) = enable_acpi_mode {
            this.enable_acpi_mode(acpi_mode.default_pio_dynamic)
        }

        this
    }

    fn enable_acpi_mode(&mut self, default_pio_dynamic: u16) {
        tracing::debug!("ACPI mode enabled");
        self.update_dynamic_pio_mappings(Some(default_pio_dynamic));
        self.state.control = Pm1Control::new().with_sci_enable(true).into_bits();
    }

    /// (used by the PIIX4 wrapper device)
    // DEVNOTE: also used internally, but the PIIX4 wrapper device also uses it
    ///
    /// Evaluates whether the power management (ACPI) interrupt should be
    /// asserted or de-asserted
    ///
    /// If the state is out of sync with what it should be, this function will
    /// either assert or de-assert the interrupt. The logic for whether an ACPI
    /// interrupt should be sent is covered in various parts of Chapter 4 of any
    /// version of the ACPI spec.
    ///
    /// reSearch query: `CheckInterruptAssertion`
    pub fn check_interrupt_assertion(&self) {
        // Check if any power events should cause an interrupt to be asserted.
        let level = Pm1Control::from(self.state.control).sci_enable()
            && ((self.state.resume_enable & self.state.status != 0)
                || (self.state.general_purpose_status & self.state.general_purpose_enable != 0));

        self.rt.acpi_interrupt.set_level(level)
    }

    /// Remap dynamic registers based on config in the PCI config space
    #[inline(always)]
    pub fn update_dynamic_pio_mappings(&mut self, pio_dynamic_addr: Option<u16>) {
        match pio_dynamic_addr {
            Some(addr) => {
                self.rt.pio_dynamic.map(addr);
                if let Some(assist) = &self.rt.pm_timer_assist {
                    assist.set(Some(addr + DynReg::TIMER.0 as u16))
                }
            }
            None => {
                self.rt.pio_dynamic.unmap();
                if let Some(assist) = &self.rt.pm_timer_assist {
                    assist.set(None);
                }
            }
        }
    }

    /// (used by the PIIX4 wrapper device)
    ///
    /// See calling code in piix4_pm.rs for details on what this does.
    #[inline(always)]
    pub fn pcat_facp_acpi_enable(&mut self, enable: bool) {
        self.state.control = Pm1Control::from(self.state.control)
            .with_sci_enable(enable)
            .into_bits();
        self.state.resume_enable = Pm1Enable::from(self.state.resume_enable)
            .with_timer_overflow(enable)
            .into_bits();
        self.check_interrupt_assertion();
    }

    /// (used by the PIIX4 wrapper device)
    ///
    /// Get a mutable reference to the provided [`PowerActionFn`]
    pub fn power_action(&mut self) -> &mut PowerActionFn {
        &mut self.rt.action
    }
}

impl ChangeDeviceState for PowerManagementDevice {
    fn start(&mut self) {}

    async fn stop(&mut self) {}

    async fn reset(&mut self) {
        self.update_dynamic_pio_mappings(None);
        self.rt.acpi_interrupt.set_level(false);
        self.state = PmState::new();
        if let Some(acpi_mode) = self.enable_acpi_mode {
            self.enable_acpi_mode(acpi_mode.default_pio_dynamic)
        }
    }
}

impl ChipsetDevice for PowerManagementDevice {
    fn supports_pio(&mut self) -> Option<&mut dyn PortIoIntercept> {
        Some(self)
    }

    fn supports_line_interrupt_target(&mut self) -> Option<&mut dyn LineInterruptTarget> {
        Some(self)
    }

    fn supports_poll_device(&mut self) -> Option<&mut dyn PollDevice> {
        Some(self)
    }
}

impl PollDevice for PowerManagementDevice {
    fn poll_device(&mut self, cx: &mut std::task::Context<'_>) {
        while let std::task::Poll::Ready(Some(PowerButtonRpc::Press(rpc))) =
            self.rt.power_button_recv.poll_next_unpin(cx)
        {
            self.state.status = Pm1Status::from(self.state.status)
                .with_power_button(true)
                .into_bits();
            self.check_interrupt_assertion();
            rpc.complete(());
        }
    }
}

fn aligned_offset(offset: u8) -> Option<u8> {
    const TABLE: &[(DynReg, u8)] = &[
        (DynReg::STATUS, 2),             // 0x00 - two-byte value
        (DynReg::RESUME_ENABLE, 2),      // 0x02 - two-byte value
        (DynReg::CONTROL, 2),            // 0x04 - two-byte value
        (DynReg::TIMER, 4),              // 0x08 - four-byte value
        (DynReg::GEN_PURPOSE_STATUS, 2), // 0x0C - two-byte value
        (DynReg::GEN_PURPOSE_ENABLE, 2), // 0x0E - two-byte value
        (DynReg::PROC_CONTROL, 4),       // 0x10 - four-byte value
        (DynReg::PROC_L2, 1),            // 0x14 - one-byte value
        (DynReg::PROC_L3, 1),            // 0x15 - one-byte value
        (DynReg::GLOBAL_STATUS, 2),      // 0x18 - two-byte value
        (DynReg::DEVICE_STATUS, 4),      // 0x1C - four-byte value
        (DynReg::GLOBAL_ENABLE, 2),      // 0x20 - two-byte value
        (DynReg::GLOBAL_CONTROL, 4),     // 0x28 - four-byte value
        (DynReg::DEVICE_CONTROL, 4),     // 0x2C - four-byte value
        (DynReg::GENERAL_INPUT1, 1),     // 0x30 - one-byte value (read only)
        (DynReg::GENERAL_INPUT2, 1),     // 0x31 - one-byte value (read only)
        (DynReg::GENERAL_INPUT3, 1),     // 0x32 - one-byte value (read only)
        (DynReg::GENERAL_OUTPUT0, 1),    // 0x34 - one-byte value
        (DynReg::GENERAL_OUTPUT2, 1),    // 0x35 - one-byte value
        (DynReg::GENERAL_OUTPUT3, 1),    // 0x36 - one-byte value
        (DynReg::GENERAL_OUTPUT4, 1),    // 0x37 - one-byte value
        (DynReg::RESET, 1),              // 0x38 - one-byte value
    ];

    for (start, len) in TABLE.iter().copied() {
        if offset >= start.0 && offset < start.0 + len {
            return Some(start.0);
        }
    }
    None
}

impl PortIoIntercept for PowerManagementDevice {
    fn io_read(&mut self, io_port: u16, data: &mut [u8]) -> IoResult {
        if let Some(offset) = self.rt.pio_dynamic.offset_of(io_port) {
            let offset = offset as u8;
            let value = if let Some(aligned_offset) = aligned_offset(offset) {
                let value: u64 = self
                    .state
                    .read_dynamic(&self.rt.vmtime, aligned_offset)
                    .into();
                value >> ((offset - aligned_offset) * 8)
            } else {
                tracelimit::warn_ratelimited!(offset, "unknown read from relative offset");
                0
            };

            data.copy_from_slice(&value.to_ne_bytes()[..data.len()]);
            return IoResult::Ok;
        }

        IoResult::Err(IoError::InvalidRegister)
    }

    fn io_write(&mut self, io_port: u16, data: &[u8]) -> IoResult {
        if let Some(offset) = self.rt.pio_dynamic.offset_of(io_port) {
            let offset = offset as u8;
            let mut value = [0; 8];
            value[..data.len()].copy_from_slice(data);
            let value = u32::from_ne_bytes(value[..4].try_into().unwrap());
            if let Some(aligned_offset) = aligned_offset(offset) {
                let mask = !0u64 >> ((8 - data.len()) * 8) << ((offset - aligned_offset) * 8);
                let value = value << ((offset - aligned_offset) * 8);
                self.state
                    .write_dynamic(&mut self.rt.action, aligned_offset, value, mask as u32)
            } else {
                tracelimit::warn_ratelimited!(offset, value, "unknown write to relative offset");
            }

            self.check_interrupt_assertion();
            return IoResult::Ok;
        }

        IoResult::Err(IoError::InvalidRegister)
    }
}

/// Target for lines corresponding to bits in General Purpose Event Block 0.
///
/// For a full general description of this register, see the ACPI Spec. See
/// section 4.7.1 in the ACPI 2.0 spec.
impl LineInterruptTarget for PowerManagementDevice {
    fn set_irq(&mut self, vector: u32, high: bool) {
        // Latch the bit; it can only be cleared by the guest.
        self.state.general_purpose_status |= (high as u16) << vector;
        self.check_interrupt_assertion();
    }

    fn valid_lines(&self) -> &[std::ops::RangeInclusive<u32>] {
        &[0..=15]
    }
}

mod saved_state {
    use super::*;
    use vmcore::save_restore::RestoreError;
    use vmcore::save_restore::SaveError;
    use vmcore::save_restore::SaveRestore;

    mod state {
        use mesh::payload::Protobuf;
        use vmcore::save_restore::SavedStateRoot;

        #[derive(Protobuf, SavedStateRoot)]
        #[mesh(package = "chipset.pm")]
        pub struct SavedState {
            #[mesh(1)]
            pub general_purpose_output: u32,
            #[mesh(2)]
            pub status: u16,
            #[mesh(3)]
            pub resume_enable: u16,
            #[mesh(4)]
            pub control: u16,
            #[mesh(5)]
            pub general_purpose_status: u16,
            #[mesh(6)]
            pub general_purpose_enable: u16,
            #[mesh(7)]
            pub processor_control: u32,
            #[mesh(8)]
            pub device_status: u32,
            #[mesh(9)]
            pub global_status: u16,
            #[mesh(10)]
            pub global_enable: u16,
            #[mesh(11)]
            pub global_control: u32,
            #[mesh(12)]
            pub device_control: u32,
        }
    }

    impl SaveRestore for PowerManagementDevice {
        type SavedState = state::SavedState;

        fn save(&mut self) -> Result<Self::SavedState, SaveError> {
            let PmState {
                general_purpose_output,
                status,
                resume_enable,
                control,
                general_purpose_status,
                general_purpose_enable,
                processor_control,
                device_status,
                global_status,
                global_enable,
                global_control,
                device_control,
            } = self.state;

            let saved_state = state::SavedState {
                general_purpose_output,
                status,
                resume_enable,
                control,
                general_purpose_status,
                general_purpose_enable,
                processor_control,
                device_status,
                global_status,
                global_enable,
                global_control,
                device_control,
            };

            Ok(saved_state)
        }

        fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
            let state::SavedState {
                general_purpose_output,
                status,
                resume_enable,
                control,
                general_purpose_status,
                general_purpose_enable,
                processor_control,
                device_status,
                global_status,
                global_enable,
                global_control,
                device_control,
            } = state;

            self.state = PmState {
                general_purpose_output,
                status,
                resume_enable,
                control,
                general_purpose_status,
                general_purpose_enable,
                processor_control,
                device_status,
                global_status,
                global_enable,
                global_control,
                device_control,
            };

            self.check_interrupt_assertion();

            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use chipset_device::pio::ExternallyManagedPortIoIntercepts;
        use mesh::rpc::RpcSend;
        use pal_async::DefaultDriver;
        use pal_async::async_test;
        use vmcore::line_interrupt::test_helpers::TestLineInterruptTarget;
        use vmcore::vmtime::VmTime;
        use vmcore::vmtime::VmTimeKeeper;

        const BASE: u16 = 0x1000;

        struct PioRegion(Option<u16>);

        impl ControlPortIoIntercept for PioRegion {
            fn region_name(&self) -> &str {
                "pm"
            }
            fn map(&mut self, addr: u16) {
                self.0 = Some(addr);
            }
            fn unmap(&mut self) {
                self.0 = None;
            }
            fn addr(&self) -> Option<u16> {
                self.0
            }
            fn len(&self) -> u16 {
                0x37
            }
            fn offset_of(&self, addr: u16) -> Option<u16> {
                addr.checked_sub(self.0?)
                    .filter(|offset| *offset < self.len())
            }
        }

        async fn new_pm(
            driver: &DefaultDriver,
            line: LineInterrupt,
            power_button_recv: Option<mesh::Receiver<PowerButtonRpc>>,
        ) -> (VmTimeKeeper, PowerManagementDevice) {
            let time = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
            let access = time.builder().build(driver).await.unwrap();
            let mut pm = PowerManagementDevice::new(
                Box::new(|_| panic!("unexpected power action")),
                line,
                &mut ExternallyManagedPortIoIntercepts,
                access.access("pm"),
                Some(EnableAcpiMode {
                    default_pio_dynamic: BASE,
                }),
                None,
                power_button_recv,
            );
            pm.rt.pio_dynamic = Box::new(PioRegion(Some(BASE)));
            (time, pm)
        }

        fn write(pm: &mut PowerManagementDevice, reg: DynReg, value: u16) {
            pm.io_write(BASE + u16::from(reg.0), &value.to_le_bytes())
                .unwrap();
        }

        fn gpe_status(pm: &mut PowerManagementDevice) -> u16 {
            let mut data = [0; 2];
            pm.io_read(BASE + u16::from(DynReg::GEN_PURPOSE_STATUS.0), &mut data)
                .unwrap();
            u16::from_le_bytes(data)
        }

        #[async_test]
        async fn power_button_latches_until_cleared_and_obeys_sci_enable(driver: DefaultDriver) {
            let target = TestLineInterruptTarget::new_arc();
            let (send, recv) = mesh::channel();
            let (_time, mut pm) = new_pm(
                &driver,
                LineInterrupt::new_with_target("pm", target.clone(), 0),
                Some(recv),
            )
            .await;

            write(
                &mut pm,
                DynReg::RESUME_ENABLE,
                Pm1Enable::new().with_timer_overflow(true).into_bits(),
            );
            let mut response = std::pin::pin!(send.call(PowerButtonRpc::Press, ()));
            assert!(futures::poll!(&mut response).is_pending());
            futures::future::poll_fn(|cx| {
                pm.poll_device(cx);
                std::task::Poll::Ready(())
            })
            .await;
            response.await.unwrap();
            let mut status = [0; 2];
            pm.io_read(BASE + u16::from(DynReg::STATUS.0), &mut status)
                .unwrap();
            assert_eq!(
                u16::from_le_bytes(status),
                Pm1Status::new().with_power_button(true).into_bits()
            );
            assert!(
                !target.is_high(0),
                "timer enable must not enable the power button"
            );

            write(
                &mut pm,
                DynReg::RESUME_ENABLE,
                Pm1Enable::new().with_power_button(true).into_bits(),
            );
            assert!(target.is_high(0));
            write(&mut pm, DynReg::CONTROL, 0);
            assert!(!target.is_high(0));
            write(
                &mut pm,
                DynReg::CONTROL,
                Pm1Control::new().with_sci_enable(true).into_bits(),
            );
            assert!(target.is_high(0));

            let saved = pm.save().unwrap();
            pm.reset().await;
            assert!(!target.is_high(0));
            assert_eq!(pm.state.status, 0);
            pm.restore(saved).unwrap();
            assert!(target.is_high(0));
            pm.pcat_facp_acpi_enable(false);
            assert!(!target.is_high(0));
            pm.pcat_facp_acpi_enable(true);
            assert!(target.is_high(0));
            write(
                &mut pm,
                DynReg::STATUS,
                Pm1Status::new().with_power_button(true).into_bits(),
            );
            assert!(!target.is_high(0));
            assert!(!Pm1Status::from(pm.state.status).power_button());
        }

        #[async_test]
        async fn sci_requires_a_matching_enabled_gpe(driver: DefaultDriver) {
            let target = TestLineInterruptTarget::new_arc();
            let (_time, mut pm) = new_pm(
                &driver,
                LineInterrupt::new_with_target("pm", target.clone(), 0),
                None,
            )
            .await;
            write(&mut pm, DynReg::GEN_PURPOSE_ENABLE, 1);
            pm.set_irq(8, true);
            pm.set_irq(8, false);
            assert_eq!(gpe_status(&mut pm), 1 << 8);
            assert!(!target.is_high(0), "GPE0 enable must not enable GPE8");
            write(&mut pm, DynReg::GEN_PURPOSE_ENABLE, 1 << 8);
            assert!(target.is_high(0));
            write(&mut pm, DynReg::GEN_PURPOSE_STATUS, 1 << 8);
            assert!(!target.is_high(0));
        }

        #[async_test]
        async fn sci_requires_a_matching_enabled_pm_event(driver: DefaultDriver) {
            let target = TestLineInterruptTarget::new_arc();
            let (_time, mut pm) = new_pm(
                &driver,
                LineInterrupt::new_with_target("pm", target.clone(), 0),
                None,
            )
            .await;
            pm.state.status = 1 << 5;
            write(
                &mut pm,
                DynReg::RESUME_ENABLE,
                Pm1Enable::new().with_timer_overflow(true).into_bits(),
            );
            assert!(
                !target.is_high(0),
                "timer enable must not enable the global event"
            );
            write(&mut pm, DynReg::RESUME_ENABLE, 1 << 5);
            assert!(target.is_high(0));
            write(&mut pm, DynReg::STATUS, 1 << 5);
            assert!(!target.is_high(0));
        }
    }
}

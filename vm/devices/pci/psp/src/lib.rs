// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! AMD PSP PCI mailbox transport, independent of the command backend.

use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::mmio::MmioIntercept;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigSpace;
use chipset_device::poll_device::PollDevice;
use device_emulators::read_as_u32_chunks;
use pal_async::timer::Instant;
use pal_async::timer::PolledTimer;
use pci_core::capabilities::msi_cap::MsiCapability;
use pci_core::cfg_space_emu::BarMemoryKind;
use pci_core::cfg_space_emu::ConfigSpaceType0Emulator;
use pci_core::cfg_space_emu::DeviceBars;
use pci_core::cfg_space_emu::Prefetchability;
use pci_core::spec::hwid::ClassCode;
use pci_core::spec::hwid::HardwareIds;
use pci_core::spec::hwid::ProgrammingInterface;
use pci_core::spec::hwid::Subclass;
use pci_resources::ResolvePciDeviceHandleParams;
use pci_resources::ResolvedPciDevice;
use std::task::Context;
use std::task::Waker;
use std::time::Duration;
use vmcore::device_state::ChangeDeviceState;
use vmcore::interrupt::Interrupt;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;
use vmcore::save_restore::SavedStateNotSupported;

const BAR_SIZE: u64 = 0x20000;
const RESPONSE: u32 = 1 << 31;
// AMD 55766 rev. 3.24, Table 3: the command ID is bits 25:16;
// bit 26 is reserved, even though the Linux driver includes it in its mask.
const COMMAND_ID_MASK: u32 = 0x3ff;
const RESERVED_COMMAND_BIT: u32 = 1 << 26;
const IOC: u32 = 1;
const COMPLETE: u32 = 1 << 1;
const RING_BUFFER: u32 = 0xf;
// Security reporting is valid; hardware fuses, debug locks and protection
// mechanisms are all absent from this functional software device.
const FEATURES: u32 = 1 | (1 << 7);

/// Register state after the backend has published ring completion memory.
pub struct RingProgress {
    /// Command/response register, interpreted as ring control while active.
    pub control: u32,
    /// Firmware-owned queue heads, running flags and interrupt causes.
    pub head: u32,
    /// Whether subsequent accesses still use the ring register protocol.
    pub in_ring_mode: bool,
    /// Generate a completion interrupt, subject to the device's interrupt mask.
    pub interrupt: bool,
    /// Schedule another bounded poll without requiring a new doorbell.
    pub pending: bool,
}

/// Executes PSP commands for this VM. The backend owns address validation,
/// memory access, and command state; the device owns registers and interrupts.
pub trait CommandBackend: Send {
    /// Execute a command at a VM system physical address, completing all
    /// response writes before returning the firmware status. A hardware
    /// backend must not pass guest addresses or commands directly to the PSP.
    /// `None` retains the request for retry, without publishing completion.
    fn execute(&mut self, command: u32, address: u64) -> Option<u16>;

    /// Process bounded ring work, or retry on contention. A backend accepting
    /// RING_BUFFER must implement this and publish DMA status before its result.
    fn poll_ring(&mut self, _control: u32, _tail: u32) -> Option<RingProgress> {
        None
    }

    /// Reset this VM's command state, not the physical platform.
    fn reset(&mut self);
}

#[derive(inspect::Inspect)]
struct Mailbox {
    address: u64,
    #[inspect(hex)]
    response: u32,
    interrupt_enable: u32,
    interrupt_status: u32,
    pending: Option<Command>,
    ring: bool,
    ring_pending: bool,
}

impl Default for Mailbox {
    fn default() -> Self {
        Self {
            address: 0,
            response: RESPONSE,
            interrupt_enable: 0,
            interrupt_status: 0,
            pending: None,
            ring: false,
            ring_pending: false,
        }
    }
}

#[derive(inspect::Inspect)]
struct Command {
    id: u32,
    address: u64,
    ioc: bool,
    status: Option<u16>,
}

impl Mailbox {
    fn read(&self, offset: u64) -> u32 {
        match offset {
            0x10980 => self.response,
            0x109e0 => self.address as u32,
            0x109e4 => (self.address >> 32) as u32,
            0x109fc => FEATURES,
            0x10690 => self.interrupt_enable,
            0x10694 => self.interrupt_status,
            _ => u32::MAX,
        }
    }

    fn write(&mut self, offset: u64, value: u32, backend: &mut dyn CommandBackend) -> bool {
        match offset {
            0x109e0 if !self.ring => {
                self.address = (self.address & !u64::from(u32::MAX)) | u64::from(value)
            }
            0x109e4 => {
                // Publishing a tail does not restart an idle firmware queue.
                let value = if self.ring { value & 0x00ff00ff } else { value };
                self.address = (self.address & u64::from(u32::MAX)) | (u64::from(value) << 32);
            }
            0x10690 => {
                let previous = self.interrupt_enable;
                self.interrupt_enable = value & COMPLETE;
                return previous == 0 && self.interrupt_enable & self.interrupt_status != 0;
            }
            0x10694 => self.interrupt_status &= !value,
            0x10980 if self.ring => {
                self.response = value & 0xe0000303;
                return self.poll_ring(backend);
            }
            0x10980 if value & (RESPONSE | RESERVED_COMMAND_BIT) == 0 && self.pending.is_none() => {
                let command = (value >> 16) & COMMAND_ID_MASK;
                self.response = value;
                self.pending = Some(Command {
                    id: command,
                    address: self.address,
                    ioc: value & IOC != 0,
                    status: None,
                });
                return self.retry(backend);
            }
            _ => {}
        }
        false
    }

    fn retry(&mut self, backend: &mut dyn CommandBackend) -> bool {
        let Some(command) = &mut self.pending else {
            return false;
        };
        let status = match command.status {
            Some(status) => status,
            None => {
                let Some(status) = backend.execute(command.id, command.address) else {
                    return false;
                };
                command.status = Some(status);
                status
            }
        };
        self.response = RESPONSE | (command.id << 16) | u32::from(status);
        let ioc = command.ioc;
        let mut interrupt = ioc;
        if command.id == RING_BUFFER && status == 0 {
            let Some(progress) = backend.poll_ring(self.response, 0) else {
                self.response &= !RESPONSE;
                return false;
            };
            self.response = progress.control;
            self.address = u64::from(progress.head);
            self.ring = progress.in_ring_mode;
            self.ring_pending = progress.pending;
            interrupt |= progress.interrupt;
        }
        self.pending = None;
        if interrupt {
            self.interrupt_status |= COMPLETE;
        }
        interrupt && self.interrupt_enable & COMPLETE != 0
    }

    fn poll_ring(&mut self, backend: &mut dyn CommandBackend) -> bool {
        let Some(progress) = backend.poll_ring(self.response, (self.address >> 32) as u32) else {
            self.ring_pending = true;
            return false;
        };
        self.response = progress.control;
        self.address = (self.address & !u64::from(u32::MAX)) | u64::from(progress.head);
        self.ring = progress.in_ring_mode;
        self.ring_pending = progress.pending;
        if progress.interrupt {
            self.interrupt_status |= COMPLETE;
        }
        progress.interrupt && self.interrupt_enable & COMPLETE != 0
    }

    fn needs_poll(&self) -> bool {
        self.pending.is_some() || self.ring_pending
    }
}

#[derive(inspect::InspectMut)]
struct Psp {
    config: ConfigSpaceType0Emulator,
    mailbox: Mailbox,
    #[inspect(skip)]
    interrupt: Interrupt,
    #[inspect(skip)]
    backend: Box<dyn CommandBackend>,
    #[inspect(skip)]
    waker: Option<Waker>,
    #[inspect(skip)]
    retry_timer: PolledTimer,
    #[inspect(skip)]
    retry_at: Option<Instant>,
}

/// Attach a PSP using the caller's command backend.
pub fn new_device(
    input: ResolvePciDeviceHandleParams<'_>,
    backend: Box<dyn CommandBackend>,
) -> ResolvedPciDevice {
    let retry_timer = PolledTimer::new(&input.driver_source.simple());
    let capability = MsiCapability::new(0, true, false, input.dma_target.msi_target());
    let interrupt = capability.interrupt().expect("one MSI vector");
    let regs = input.register_mmio.new_io_region("psp", BAR_SIZE);
    let config = ConfigSpaceType0Emulator::new(
        HardwareIds {
            vendor_id: 0x1022,
            device_id: 0x1486,
            revision_id: 0,
            prog_if: ProgrammingInterface(0),
            sub_class: Subclass(0x80),
            base_class: ClassCode::ENCRYPTION_CONTROLLER,
            type0_sub_vendor_id: 0,
            type0_sub_system_id: 0,
        },
        vec![Box::new(capability)],
        Vec::new(),
        DeviceBars::new().bar32(
            2,
            BAR_SIZE as u32,
            Prefetchability::NonPrefetchable,
            BarMemoryKind::Intercept(regs),
        ),
    );
    Psp {
        config,
        mailbox: Mailbox::default(),
        interrupt,
        backend,
        waker: None,
        retry_timer,
        retry_at: None,
    }
    .into()
}

impl ChipsetDevice for Psp {
    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        Some(self)
    }

    fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
        Some(self)
    }

    fn supports_poll_device(&mut self) -> Option<&mut dyn PollDevice> {
        Some(self)
    }
}

impl PollDevice for Psp {
    fn poll_device(&mut self, cx: &mut Context<'_>) {
        self.waker = Some(cx.waker().clone());
        if !self.mailbox.needs_poll() {
            return;
        }
        if let Some(deadline) = self.retry_at
            && self.retry_timer.poll_until(cx, deadline).is_pending()
        {
            return;
        }
        self.retry_at = None;
        let interrupt = if self.mailbox.pending.is_some() {
            self.mailbox.retry(self.backend.as_mut())
        } else {
            self.mailbox.poll_ring(self.backend.as_mut())
        };
        if interrupt {
            self.interrupt.deliver();
        }
        if self.mailbox.needs_poll() {
            let deadline = Instant::now().saturating_add(Duration::from_millis(1));
            self.retry_at = Some(deadline);
            if self.retry_timer.poll_until(cx, deadline).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
    }
}

impl PciConfigSpace for Psp {
    fn pci_cfg_read(&mut self, offset: u16, value: ByteEnabledDwordRead<'_>) -> IoResult {
        self.config.read_byte_enabled(offset, value)
    }

    fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> IoResult {
        self.config.write_byte_enabled(offset, value)
    }
}

impl MmioIntercept for Psp {
    fn mmio_read(&mut self, addr: u64, data: &mut [u8]) -> IoResult {
        match self.config.find_bar(addr) {
            Some((2, offset)) => {
                read_as_u32_chunks(offset, data, |offset| self.mailbox.read(offset))
            }
            _ => return IoResult::Err(IoError::InvalidRegister),
        }
        IoResult::Ok
    }

    fn mmio_write(&mut self, addr: u64, data: &[u8]) -> IoResult {
        match self.config.find_bar(addr) {
            Some((2, offset)) => {
                if offset % 4 != 0 || data.len() != 4 {
                    return IoResult::Err(IoError::InvalidAccessSize);
                }
                if self.mailbox.write(
                    offset,
                    u32::from_le_bytes(data.try_into().unwrap()),
                    self.backend.as_mut(),
                ) {
                    self.interrupt.deliver();
                }
                if self.mailbox.needs_poll()
                    && let Some(waker) = &self.waker
                {
                    waker.wake_by_ref();
                }
            }
            _ => return IoResult::Err(IoError::InvalidRegister),
        }
        IoResult::Ok
    }
}

impl ChangeDeviceState for Psp {
    fn start(&mut self) {}

    async fn stop(&mut self) {}

    async fn reset(&mut self) {
        self.config.reset();
        self.mailbox = Mailbox::default();
        self.retry_at = None;
        self.backend.reset();
    }
}

impl SaveRestore for Psp {
    type SavedState = SavedStateNotSupported;

    fn save(&mut self) -> Result<Self::SavedState, SaveError> {
        Err(SaveError::NotSupported)
    }

    fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
        match state {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Backend(Vec<(u32, u64)>);

    impl CommandBackend for Backend {
        fn execute(&mut self, command: u32, address: u64) -> Option<u16> {
            self.0.push((command, address));
            Some(0x1a)
        }

        fn reset(&mut self) {
            self.0.clear();
        }
    }

    #[test]
    fn retries_captured_command_without_early_completion() {
        struct BusyBackend {
            ready: bool,
            calls: Vec<(u32, u64)>,
        }
        impl CommandBackend for BusyBackend {
            fn execute(&mut self, command: u32, address: u64) -> Option<u16> {
                self.calls.push((command, address));
                self.ready.then_some(0)
            }
            fn reset(&mut self) {}
        }
        let mut mailbox = Mailbox::default();
        let mut backend = BusyBackend {
            ready: false,
            calls: Vec::new(),
        };
        mailbox.write(0x10690, COMPLETE, &mut backend);
        mailbox.write(0x109e0, 0x1234, &mut backend);
        assert!(!mailbox.write(0x10980, (0xa1 << 16) | IOC, &mut backend));
        assert_eq!(mailbox.read(0x10980) & RESPONSE, 0);
        assert_eq!(mailbox.read(0x10694), 0);
        mailbox.write(0x109e0, 0x5678, &mut backend);
        assert!(!mailbox.write(0x10980, 0xa2 << 16, &mut backend));
        assert!(!mailbox.retry(&mut backend));
        backend.ready = true;
        assert!(mailbox.retry(&mut backend));
        assert_eq!(backend.calls, [(0xa1, 0x1234); 3]);
        assert_eq!(mailbox.read(0x10980), RESPONSE | (0xa1 << 16));
        assert_eq!(mailbox.read(0x10694), COMPLETE);
        assert!(!mailbox.retry(&mut backend));
        assert_eq!(backend.calls.len(), 3);
    }

    #[test]
    fn ring_initialization_retries_publication_then_updates_heads_before_interrupts() {
        struct RingBackend {
            ready: bool,
            commands: Vec<(u32, u64)>,
            head: u32,
            completion_published: bool,
            polls: usize,
        }
        impl CommandBackend for RingBackend {
            fn execute(&mut self, command: u32, address: u64) -> Option<u16> {
                self.commands.push((command, address));
                Some(0)
            }
            fn poll_ring(&mut self, control: u32, tail: u32) -> Option<RingProgress> {
                self.polls += 1;
                if !self.ready {
                    return None;
                }
                let active = control & (1 << 30) != 0;
                let completed = active && tail & 0xff != self.head & 0xff;
                if completed {
                    self.completion_published = true;
                    self.head = (self.head & !0xff) | (tail & 0xff);
                }
                let leaving = control == RESPONSE;
                Some(RingProgress {
                    control: if leaving { RESPONSE | 0x1f } else { control },
                    head: self.head,
                    in_ring_mode: !leaving,
                    interrupt: completed,
                    pending: false,
                })
            }
            fn reset(&mut self) {}
        }
        let mut backend = RingBackend {
            ready: false,
            commands: Vec::new(),
            head: (1 << 11) | (1 << 27),
            completion_published: false,
            polls: 0,
        };
        let mut mailbox = Mailbox::default();
        mailbox.write(0x109e0, 0x1234, &mut backend);
        assert!(!mailbox.write(0x10980, RING_BUFFER << 16, &mut backend));
        assert_eq!(mailbox.read(0x10980) & RESPONSE, 0);
        assert!(mailbox.needs_poll());
        backend.ready = true;
        assert!(!mailbox.retry(&mut backend));
        assert_eq!(backend.commands, [(RING_BUFFER, 0x1234)]);
        assert_eq!(mailbox.read(0x109e0), (1 << 11) | (1 << 27));
        assert_eq!(mailbox.read(0x109e4), 0);
        assert!(!mailbox.needs_poll());
        assert!(!mailbox.write(0x10980, 0xc0000000, &mut backend));
        mailbox.write(0x109e0, u32::MAX, &mut backend);
        assert_eq!(mailbox.read(0x109e0), (1 << 11) | (1 << 27));
        assert!(!mailbox.write(0x109e4, 0xff000001, &mut backend));
        assert!(!backend.completion_published);
        assert_eq!(mailbox.read(0x109e0), (1 << 11) | (1 << 27));
        assert!(!mailbox.write(0x10980, 0xc0000000, &mut backend));
        assert!(backend.completion_published);
        assert_eq!(mailbox.read(0x109e0) & 0xff, 1);
        assert_eq!(mailbox.read(0x109e4), 1);
        assert_eq!(mailbox.read(0x10694), COMPLETE);
        assert!(mailbox.write(0x10690, COMPLETE, &mut backend));
        let polls = backend.polls;
        assert!(!mailbox.write(0x10694, COMPLETE, &mut backend));
        assert_eq!(backend.polls, polls);
        assert_eq!(mailbox.read(0x10694), 0);
        assert!(!mailbox.write(0x10980, RESPONSE, &mut backend));
        assert!(!mailbox.ring);
        mailbox.write(0x109e0, 0x5678, &mut backend);
        assert_eq!(mailbox.read(0x109e0), 0x5678);
    }

    #[test]
    fn reserved_command_bit_does_not_dispatch_or_alias() {
        let mut mailbox = Mailbox::default();
        let mut backend = Backend::default();
        mailbox.write(0x10690, COMPLETE, &mut backend);

        assert!(!mailbox.write(0x10980, (0x7ff << 16) | IOC, &mut backend));
        assert!(backend.0.is_empty());
        assert_eq!(mailbox.read(0x10980), RESPONSE);
        assert_eq!(mailbox.read(0x10694), 0);

        assert!(mailbox.write(0x10980, (0x3ff << 16) | IOC, &mut backend));
        assert_eq!(backend.0, [(0x3ff, 0)]);
        assert_eq!(mailbox.read(0x10980), RESPONSE | (0x3ff << 16) | 0x1a);
    }

    #[test]
    fn dispatches_command_before_reporting_completion() {
        let mut mailbox = Mailbox::default();
        let mut backend = Backend::default();
        assert!(!mailbox.write(0x10690, u32::MAX, &mut backend));
        assert!(!mailbox.write(0x109e0, 0x1234, &mut backend));
        assert!(!mailbox.write(0x109e4, 0x5678, &mut backend));
        assert!(mailbox.write(0x10980, (0xa1 << 16) | IOC, &mut backend));
        assert_eq!(backend.0, [(0xa1, 0x5678_0000_1234)]);
        assert_eq!(mailbox.read(0x10980), RESPONSE | (0xa1 << 16) | 0x1a);
        assert_eq!(mailbox.read(0x10694), COMPLETE);
        assert!(!mailbox.write(0x10980, RESPONSE | IOC, &mut backend));
        assert_eq!(backend.0.len(), 1);
        assert!(!mailbox.write(0x10694, COMPLETE, &mut backend));
        assert_eq!(mailbox.read(0x10694), 0);
    }
}

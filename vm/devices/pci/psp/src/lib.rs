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
use std::task::Poll;
use std::task::Waker;
use vmcore::device_state::ChangeDeviceState;
use vmcore::interrupt::Interrupt;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;
use vmcore::save_restore::SavedStateNotSupported;
use zerocopy::FromBytes;
use zerocopy::little_endian::U32;

mod spec;
use spec::BAR;
use spec::BAR_SIZE;
use spec::CommandAddress;
use spec::CommandFlags;
use spec::CommandId;
use spec::CommandResponse;
use spec::CommandStatus;
use spec::Features;
use spec::InterruptBits;
use spec::RegisterOffset;
use spec::RingControl;
use spec::RingTail;

// Security reporting is valid; hardware fuses, debug locks and protection
// mechanisms are all absent from this functional software device.
const FEATURES: Features = Features::new()
    .with_sev(true)
    .with_security_reporting_valid(true);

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
    /// More work is runnable now, without requiring a new doorbell.
    pub pending: bool,
}

/// Executes PSP commands for this VM. The backend owns address validation,
/// memory access, and command state; the device owns registers and interrupts.
pub trait CommandBackend: Send {
    /// Execute a command at a VM system physical address, completing all
    /// response writes before returning the firmware status. A hardware
    /// backend must not pass guest addresses or commands directly to the PSP.
    /// On `Pending`, arrange to wake `cx.waker()` when the request can progress.
    fn poll_execute(&mut self, cx: &mut Context<'_>, command: u32, address: u64) -> Poll<u16>;

    /// Process bounded ring work and publish status memory before returning.
    /// A backend without ring support must reject RING_BUFFER in `poll_execute`.
    /// On `Pending`, arrange to wake `cx.waker()` when work can progress.
    fn poll_ring(
        &mut self,
        _cx: &mut Context<'_>,
        _control: u32,
        _tail: u32,
    ) -> Poll<RingProgress> {
        unreachable!("backend accepted RING_BUFFER without implementing ring processing")
    }

    /// Reset this VM's command state, not the physical platform.
    fn reset(&mut self);
}

#[derive(inspect::Inspect)]
struct Mailbox {
    address: CommandAddress,
    // CmdResp and RBCtl alias this register.
    #[inspect(hex)]
    command_register: u32,
    interrupt_enable: InterruptBits,
    interrupt_status: InterruptBits,
    pending: Option<Command>,
    ring: bool,
    ring_pending: bool,
}

impl Default for Mailbox {
    fn default() -> Self {
        Self {
            address: CommandAddress::new(),
            command_register: CommandResponse::new().with_response(true).into_bits(),
            interrupt_enable: InterruptBits::new(),
            interrupt_status: InterruptBits::new(),
            pending: None,
            ring: false,
            ring_pending: false,
        }
    }
}

#[derive(inspect::Inspect)]
struct Command {
    id: CommandId,
    address: u64,
    ioc: bool,
    status: Option<CommandStatus>,
}

enum WriteAction {
    None,
    Poll,
    Interrupt,
}

impl Mailbox {
    fn read(&self, offset: RegisterOffset) -> u32 {
        match offset {
            RegisterOffset::CMD_RESP => self.command_register,
            RegisterOffset::CMD_ADDR_LO => self.address.low(),
            RegisterOffset::CMD_ADDR_HI => self.address.high(),
            RegisterOffset::FEATURE => FEATURES.into_bits(),
            RegisterOffset::INT_ENABLE => self.interrupt_enable.into_bits(),
            RegisterOffset::INT_STATUS => self.interrupt_status.into_bits(),
            _ => u32::MAX,
        }
    }

    fn write(&mut self, offset: RegisterOffset, value: u32) -> WriteAction {
        match offset {
            RegisterOffset::CMD_ADDR_LO if !self.ring => self.address.set_low(value),
            RegisterOffset::CMD_ADDR_HI => {
                // Publishing a tail does not restart an idle firmware queue.
                let value = if self.ring {
                    RingTail::from_bits(value).clear_reserved().into_bits()
                } else {
                    value
                };
                self.address.set_high(value);
            }
            RegisterOffset::INT_ENABLE => {
                let was_enabled = self.interrupt_enable.complete();
                self.interrupt_enable
                    .set_complete(InterruptBits::from_bits(value).complete());
                if !was_enabled
                    && self.interrupt_enable.complete()
                    && self.interrupt_status.complete()
                {
                    return WriteAction::Interrupt;
                }
            }
            RegisterOffset::INT_STATUS => {
                if InterruptBits::from_bits(value).complete() {
                    self.interrupt_status.set_complete(false);
                }
            }
            RegisterOffset::CMD_RESP if self.ring => {
                self.command_register = RingControl::from_bits(value).clear_reserved().into_bits();
                self.ring_pending = true;
                return WriteAction::Poll;
            }
            RegisterOffset::CMD_RESP if self.pending.is_none() => {
                let command = CommandResponse::from_bits(value);
                if command.response() || command.reserved_bit_26() {
                    return WriteAction::None;
                }
                self.command_register = value;
                self.pending = Some(Command {
                    id: command.command_id(),
                    address: self.address.into_bits(),
                    ioc: CommandFlags::from_bits(command.payload()).interrupt_on_completion(),
                    status: None,
                });
                return WriteAction::Poll;
            }
            _ => {}
        }
        WriteAction::None
    }

    fn poll(&mut self, cx: &mut Context<'_>, backend: &mut dyn CommandBackend) -> bool {
        if self.pending.is_some() {
            self.poll_command(cx, backend)
        } else if self.ring_pending {
            self.poll_ring(cx, backend)
        } else {
            false
        }
    }

    fn poll_command(&mut self, cx: &mut Context<'_>, backend: &mut dyn CommandBackend) -> bool {
        let Some(command) = &mut self.pending else {
            return false;
        };
        let status = match command.status {
            Some(status) => status,
            None => {
                let Poll::Ready(status) =
                    backend.poll_execute(cx, u32::from(command.id.0), command.address)
                else {
                    return false;
                };
                let status = CommandStatus(status);
                command.status = Some(status);
                status
            }
        };
        let response = CommandResponse::new()
            .with_command_id(command.id)
            .with_response(true)
            .with_payload(status.0)
            .into_bits();
        let ioc = command.ioc;
        let mut interrupt = ioc;
        if command.id == CommandId::RING_BUFFER && status == CommandStatus::SUCCESS {
            let Poll::Ready(progress) = backend.poll_ring(cx, response, 0) else {
                return false;
            };
            self.command_register = progress.control;
            self.address = CommandAddress::new().with_low(progress.head);
            self.ring = progress.in_ring_mode;
            self.ring_pending = progress.pending;
            if progress.pending {
                cx.waker().wake_by_ref();
            }
            interrupt |= progress.interrupt;
        } else {
            self.command_register = response;
        }
        self.pending = None;
        if interrupt {
            self.interrupt_status.set_complete(true);
        }
        interrupt && self.interrupt_enable.complete()
    }

    fn poll_ring(&mut self, cx: &mut Context<'_>, backend: &mut dyn CommandBackend) -> bool {
        let Poll::Ready(progress) =
            backend.poll_ring(cx, self.command_register, self.address.high())
        else {
            return false;
        };
        self.command_register = progress.control;
        self.address.set_low(progress.head);
        self.ring = progress.in_ring_mode;
        self.ring_pending = progress.pending;
        if progress.pending {
            cx.waker().wake_by_ref();
        }
        if progress.interrupt {
            self.interrupt_status.set_complete(true);
        }
        progress.interrupt && self.interrupt_enable.complete()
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
}

/// Attach a PSP using the caller's command backend.
pub fn new_device(
    input: ResolvePciDeviceHandleParams<'_>,
    backend: Box<dyn CommandBackend>,
) -> ResolvedPciDevice {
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
            BAR,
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
        if let Some(waker) = &mut self.waker {
            waker.clone_from(cx.waker());
        } else {
            self.waker = Some(cx.waker().clone());
        }
        if self.mailbox.poll(cx, self.backend.as_mut()) {
            self.interrupt.deliver();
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
            Some((BAR, offset)) => read_as_u32_chunks(offset, data, |offset| {
                self.mailbox.read(RegisterOffset(offset)).to_le()
            }),
            _ => return IoResult::Err(IoError::InvalidRegister),
        }
        IoResult::Ok
    }

    fn mmio_write(&mut self, addr: u64, data: &[u8]) -> IoResult {
        match self.config.find_bar(addr) {
            Some((BAR, offset)) => {
                if offset % 4 != 0 {
                    return IoResult::Err(IoError::InvalidAccessSize);
                }
                let Ok(value) = U32::read_from_bytes(data) else {
                    return IoResult::Err(IoError::InvalidAccessSize);
                };
                match self.mailbox.write(RegisterOffset(offset), value.get()) {
                    WriteAction::None => {}
                    WriteAction::Interrupt => self.interrupt.deliver(),
                    WriteAction::Poll => {
                        // Preserve the immediate doorbell attempt once the
                        // device has a waker. The initial poll handles work
                        // submitted before then.
                        if let Some(waker) = &self.waker
                            && self
                                .mailbox
                                .poll(&mut Context::from_waker(waker), self.backend.as_mut())
                        {
                            self.interrupt.deliver();
                        }
                    }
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
    use super::RegisterOffset as Reg;
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::task::Wake;

    // Keep literal wire values here so the tests also check the encodings.
    const RESPONSE: u32 = 0x8000_0000;
    const IOC: u32 = 0x0000_0001;
    const COMPLETE: u32 = 0x0000_0002;

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Mailbox {
        fn write_and_poll(
            &mut self,
            offset: RegisterOffset,
            value: u32,
            backend: &mut dyn CommandBackend,
        ) -> bool {
            match self.write(offset, value) {
                WriteAction::None => false,
                WriteAction::Interrupt => true,
                WriteAction::Poll => self.poll(&mut Context::from_waker(Waker::noop()), backend),
            }
        }
    }

    #[derive(Default)]
    struct Backend(Vec<(u32, u64)>);

    impl CommandBackend for Backend {
        fn poll_execute(&mut self, _cx: &mut Context<'_>, command: u32, address: u64) -> Poll<u16> {
            self.0.push((command, address));
            Poll::Ready(0x1a)
        }

        fn reset(&mut self) {
            self.0.clear();
        }
    }

    #[test]
    fn backend_wake_completes_captured_command() {
        struct BusyBackend {
            ready: bool,
            calls: Vec<(u32, u64)>,
            waiter: Option<Waker>,
        }
        impl CommandBackend for BusyBackend {
            fn poll_execute(
                &mut self,
                cx: &mut Context<'_>,
                command: u32,
                address: u64,
            ) -> Poll<u16> {
                self.calls.push((command, address));
                if self.ready {
                    Poll::Ready(0)
                } else {
                    self.waiter = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
            fn reset(&mut self) {}
        }
        let mut mailbox = Mailbox::default();
        let mut backend = BusyBackend {
            ready: false,
            calls: Vec::new(),
            waiter: None,
        };
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        mailbox.write(Reg::INT_ENABLE, COMPLETE);
        mailbox.write(Reg::CMD_ADDR_LO, 0x1234);
        assert!(matches!(
            mailbox.write(Reg::CMD_RESP, (0xa1 << 16) | IOC),
            WriteAction::Poll
        ));
        assert!(backend.calls.is_empty());
        assert!(!mailbox.poll(&mut cx, &mut backend));
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        assert_eq!(mailbox.read(Reg::CMD_RESP) & RESPONSE, 0);
        assert_eq!(mailbox.read(Reg::INT_STATUS), 0);
        mailbox.write(Reg::CMD_ADDR_LO, 0x5678);
        assert!(matches!(
            mailbox.write(Reg::CMD_RESP, 0xa2 << 16),
            WriteAction::None
        ));
        backend.ready = true;
        backend.waiter.take().unwrap().wake();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(mailbox.poll(&mut cx, &mut backend));
        assert_eq!(backend.calls, [(0xa1, 0x1234); 2]);
        assert_eq!(mailbox.read(Reg::CMD_RESP), RESPONSE | (0xa1 << 16));
        assert_eq!(mailbox.read(Reg::INT_STATUS), COMPLETE);
        assert!(!mailbox.poll(&mut cx, &mut backend));
        assert_eq!(backend.calls.len(), 2);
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
            fn poll_execute(
                &mut self,
                _cx: &mut Context<'_>,
                command: u32,
                address: u64,
            ) -> Poll<u16> {
                self.commands.push((command, address));
                Poll::Ready(0)
            }
            fn poll_ring(
                &mut self,
                _cx: &mut Context<'_>,
                control: u32,
                tail: u32,
            ) -> Poll<RingProgress> {
                self.polls += 1;
                if !self.ready {
                    return Poll::Pending;
                }
                let active = control & (1 << 30) != 0;
                let completed = active && tail & 0xff != self.head & 0xff;
                if completed {
                    self.completion_published = true;
                    self.head = (self.head & !0xff) | ((self.head + 1) & 0xff);
                }
                let leaving = control == RESPONSE;
                Poll::Ready(RingProgress {
                    control: if leaving { RESPONSE | 0x1f } else { control },
                    head: self.head,
                    in_ring_mode: !leaving,
                    interrupt: completed,
                    pending: completed && tail & 0xff != self.head & 0xff,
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
        mailbox.write_and_poll(Reg::CMD_ADDR_LO, 0x1234, &mut backend);
        assert!(!mailbox.write_and_poll(Reg::CMD_RESP, 0x000f_0000, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_RESP) & RESPONSE, 0);
        assert!(mailbox.pending.is_some());
        backend.ready = true;
        assert!(!mailbox.poll(&mut Context::from_waker(Waker::noop()), &mut backend));
        assert_eq!(backend.commands, [(0x000f, 0x1234)]);
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO), (1 << 11) | (1 << 27));
        assert_eq!(mailbox.read(Reg::CMD_ADDR_HI), 0);
        assert!(mailbox.pending.is_none() && !mailbox.ring_pending);
        assert!(!mailbox.write_and_poll(Reg::CMD_RESP, 0xd000_0404, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_RESP), 0xc000_0000);
        mailbox.write_and_poll(Reg::CMD_ADDR_LO, u32::MAX, &mut backend);
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO), (1 << 11) | (1 << 27));
        assert!(!mailbox.write_and_poll(Reg::CMD_ADDR_HI, 0xff000002, &mut backend));
        assert!(!backend.completion_published);
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO), (1 << 11) | (1 << 27));
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(
            mailbox.write(Reg::CMD_RESP, 0xc0000000),
            WriteAction::Poll
        ));
        assert!(!mailbox.poll(&mut cx, &mut backend));
        assert!(backend.completion_published);
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0xff, 1);
        assert_eq!(mailbox.read(Reg::CMD_ADDR_HI), 2);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(!mailbox.poll(&mut cx, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0xff, 2);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert_eq!(mailbox.read(Reg::INT_STATUS), COMPLETE);
        assert!(mailbox.write_and_poll(Reg::INT_ENABLE, COMPLETE, &mut backend));
        let polls = backend.polls;
        assert!(!mailbox.write_and_poll(Reg::INT_STATUS, COMPLETE, &mut backend));
        assert_eq!(backend.polls, polls);
        assert_eq!(mailbox.read(Reg::INT_STATUS), 0);
        assert!(!mailbox.write_and_poll(Reg::CMD_RESP, RESPONSE, &mut backend));
        assert!(!mailbox.ring);
        mailbox.write_and_poll(Reg::CMD_ADDR_LO, 0x5678, &mut backend);
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO), 0x5678);
    }

    #[test]
    fn reserved_command_bit_does_not_dispatch_or_alias() {
        let mut mailbox = Mailbox::default();
        let mut backend = Backend::default();
        mailbox.write_and_poll(Reg::INT_ENABLE, COMPLETE, &mut backend);

        assert!(!mailbox.write_and_poll(Reg::CMD_RESP, (0x7ff << 16) | IOC, &mut backend));
        assert!(backend.0.is_empty());
        assert_eq!(mailbox.read(Reg::CMD_RESP), RESPONSE);
        assert_eq!(mailbox.read(Reg::INT_STATUS), 0);

        assert!(mailbox.write_and_poll(Reg::CMD_RESP, (0x3ff << 16) | IOC, &mut backend));
        assert_eq!(backend.0, [(0x3ff, 0)]);
        assert_eq!(mailbox.read(Reg::CMD_RESP), RESPONSE | (0x3ff << 16) | 0x1a);
    }

    #[test]
    fn dispatches_command_before_reporting_completion() {
        let mut mailbox = Mailbox::default();
        let mut backend = Backend::default();
        assert!(!mailbox.write_and_poll(Reg::INT_ENABLE, u32::MAX, &mut backend));
        assert!(!mailbox.write_and_poll(Reg::CMD_ADDR_LO, 0x1234, &mut backend));
        assert!(!mailbox.write_and_poll(Reg::CMD_ADDR_HI, 0x5678, &mut backend));
        assert!(mailbox.write_and_poll(Reg::CMD_RESP, (0xa1 << 16) | IOC, &mut backend));
        assert_eq!(backend.0, [(0xa1, 0x5678_0000_1234)]);
        assert_eq!(mailbox.read(Reg::CMD_RESP), RESPONSE | (0xa1 << 16) | 0x1a);
        assert_eq!(mailbox.read(Reg::INT_STATUS), COMPLETE);
        assert!(!mailbox.write_and_poll(Reg::CMD_RESP, RESPONSE | IOC, &mut backend));
        assert_eq!(backend.0.len(), 1);
        assert!(!mailbox.write_and_poll(Reg::INT_STATUS, COMPLETE, &mut backend));
        assert_eq!(mailbox.read(Reg::INT_STATUS), 0);
    }
}

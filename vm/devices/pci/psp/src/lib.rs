// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! AMD PSP PCI mailbox transport, independent of the command backend.

use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::mmio::MmioIntercept;
use chipset_device::mmio::RegisterMmioIntercept;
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
use pci_core::msi::MsiTarget;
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

pub mod resolver;
mod ring;
mod spec;
use ring::Ring;
use ring::RingExit;
use ring::RingSetup;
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

/// Queues in a PSP ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RingQueue {
    /// Mandatory low-priority queue.
    Low,
    /// Optional high-priority queue.
    High,
}

/// System physical addresses of the two 4 KiB pages for one queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueuePages {
    /// Descriptor page read by the PSP.
    pub commands: u64,
    /// Completion page written by the PSP.
    pub status: u64,
}

/// A lease on ring pages. `Pending` always requires arranging a wake.
/// Dropping the lease releases its reservations without changing page ownership.
pub trait RingMemory: Send {
    /// Read one 16-byte command descriptor from the authorized page.
    /// A pending read can be abandoned on ring exit without dispatching it.
    fn poll_read_descriptor(
        &mut self,
        cx: &mut Context<'_>,
        queue: RingQueue,
        index: u8,
    ) -> Poll<Result<[u8; 16], u16>>;

    /// Publish one 16-byte status entry to the authorized page.
    fn poll_write_status(
        &mut self,
        cx: &mut Context<'_>,
        queue: RingQueue,
        index: u8,
        status: &[u8; 16],
    ) -> Poll<Result<(), u16>>;
}

/// Executes PSP commands for this VM. The backend owns address validation,
/// memory access, and command state; the device owns registers and interrupts.
pub trait CommandBackend: Send {
    /// Execute a command at a VM system physical address, completing all
    /// response writes before returning the firmware status. A hardware
    /// backend must not pass guest addresses or commands directly to the PSP.
    /// On `Pending`, arrange to wake `cx.waker()` when the request can progress.
    fn poll_execute(&mut self, cx: &mut Context<'_>, command: u32, address: u64) -> Poll<u16>;

    /// Check platform state and read the RING_BUFFER parameter block at a
    /// system physical address. The device decodes the captured bytes.
    /// On `Pending`, arrange to wake `cx.waker()` when the read can progress.
    fn poll_read_ring_buffer(
        &mut self,
        _cx: &mut Context<'_>,
        _address: u64,
    ) -> Poll<Result<[u8; 40], u16>> {
        Poll::Ready(Err(CommandStatus::INVALID_COMMAND.0))
    }

    /// Authorize and reserve both pages of each enabled queue as a unit.
    /// On `Pending`, arrange to wake `cx.waker()` when acquisition can progress.
    fn poll_acquire_ring(
        &mut self,
        _cx: &mut Context<'_>,
        _low: QueuePages,
        _high: Option<QueuePages>,
    ) -> Poll<Result<Box<dyn RingMemory>, u16>> {
        Poll::Ready(Err(CommandStatus::INVALID_COMMAND.0))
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
    #[inspect(skip)]
    ring: Option<Ring>,
}

impl Default for Mailbox {
    fn default() -> Self {
        Self {
            address: CommandAddress::new(),
            command_register: CommandResponse::new().with_response(true).into_bits(),
            interrupt_enable: InterruptBits::new(),
            interrupt_status: InterruptBits::new(),
            pending: None,
            ring: None,
        }
    }
}

#[derive(inspect::Inspect)]
struct Command {
    id: CommandId,
    address: u64,
    ioc: bool,
    #[inspect(skip)]
    setup: Option<RingSetup>,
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
            RegisterOffset::CMD_ADDR_LO => {
                self.ring.as_ref().map_or(self.address.low(), Ring::head)
            }
            RegisterOffset::CMD_ADDR_HI => {
                self.ring.as_ref().map_or(self.address.high(), Ring::tail)
            }
            RegisterOffset::FEATURE => FEATURES.into_bits(),
            RegisterOffset::INT_ENABLE => self.interrupt_enable.into_bits(),
            RegisterOffset::INT_STATUS => self.interrupt_status.into_bits(),
            _ => u32::MAX,
        }
    }

    fn write(&mut self, offset: RegisterOffset, value: u32) -> WriteAction {
        match offset {
            RegisterOffset::CMD_ADDR_LO if self.ring.is_none() => self.address.set_low(value),
            RegisterOffset::CMD_ADDR_HI => {
                if let Some(ring) = &mut self.ring {
                    ring.write_tail(RingTail::from_bits(value).clear_reserved());
                } else {
                    self.address.set_high(value);
                }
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
            RegisterOffset::CMD_RESP if self.pending.is_none() => {
                if let Some(ring) = &mut self.ring {
                    let control = RingControl::from_bits(value);
                    if !ring.write_control(control) {
                        return WriteAction::None;
                    }
                    if control.is_valid() || !control.host_owned() {
                        self.command_register = value;
                    }
                    return WriteAction::Poll;
                }
                let command = CommandResponse::from_bits(value);
                let flags = CommandFlags::from_bits(command.payload());
                if command.response() || command.reserved() != 0 || flags.reserved() != 0 {
                    return WriteAction::None;
                }
                self.command_register = value;
                self.pending = Some(Command {
                    id: command.command_id(),
                    address: self.address.into_bits(),
                    ioc: flags.interrupt_on_completion(),
                    setup: None,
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
        } else if let Some(ring) = &mut self.ring {
            let mut result = ring.poll(cx, backend);
            if let Some(exit) = result.exit {
                let ready = CommandResponse::new().with_response(true);
                self.command_register = match exit {
                    RingExit::Mailbox { id, ioc } => {
                        result.interrupt |= ioc;
                        ready
                            .with_command_id(id)
                            .with_payload(CommandStatus::RB_MODE_EXITED.0)
                    }
                    RingExit::Control | RingExit::Shutdown => ready,
                    // The ABI specifies no completion for inaccessible ring
                    // memory. Report the provider error without advancing the head.
                    RingExit::MemoryError(status) => {
                        result.interrupt = true;
                        ready.with_payload(status.0)
                    }
                }
                .into_bits();
                self.address = CommandAddress::new()
                    .with_low(ring.head())
                    .with_high(ring.tail());
                self.ring = None;
            }
            self.complete(result.interrupt)
        } else {
            false
        }
    }

    fn poll_command(&mut self, cx: &mut Context<'_>, backend: &mut dyn CommandBackend) -> bool {
        let Some(command) = &mut self.pending else {
            return false;
        };
        let status = if command.id == CommandId::RING_BUFFER {
            match Ring::poll_setup(cx, backend, command.address, &mut command.setup) {
                Poll::Pending => return false,
                Poll::Ready(Ok(ring)) => {
                    self.ring = Some(ring);
                    CommandStatus::SUCCESS
                }
                Poll::Ready(Err(status)) => status,
            }
        } else {
            let Poll::Ready(status) =
                backend.poll_execute(cx, u32::from(command.id.0), command.address)
            else {
                return false;
            };
            CommandStatus(status)
        };
        self.command_register = CommandResponse::new()
            .with_command_id(command.id)
            .with_response(true)
            .with_payload(status.0)
            .into_bits();
        let ioc = command.ioc;
        self.pending = None;
        self.complete(ioc)
    }

    fn complete(&mut self, interrupt: bool) -> bool {
        if interrupt {
            self.interrupt_status.set_complete(true);
        }
        interrupt && self.interrupt_enable.complete()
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

fn new_device(
    input: ResolvePciDeviceHandleParams<'_>,
    backend: Box<dyn CommandBackend>,
) -> ResolvedPciDevice {
    Psp::new(input.dma_target.msi_target(), input.register_mmio, backend).into()
}

impl Psp {
    fn new(
        msi: &MsiTarget,
        register_mmio: &mut dyn RegisterMmioIntercept,
        backend: Box<dyn CommandBackend>,
    ) -> Self {
        let capability = MsiCapability::new(0, true, false, msi);
        let interrupt = capability.interrupt().expect("one MSI vector");
        let regs = register_mmio.new_io_region("psp", BAR_SIZE);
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
    }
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

    async fn stop(&mut self) {
        self.waker = None;
    }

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
    use chipset_device::mmio::ExternallyManagedMmioIntercepts;
    use parking_lot::Mutex;
    use pci_core::msi::MsiConnection;
    use pci_core::msi::SignalMsi;
    use std::collections::BTreeMap;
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

    #[derive(Default)]
    struct TestRingMemory {
        descriptors: BTreeMap<(u8, u8), [u8; 16]>,
        statuses: BTreeMap<(u8, u8), [u8; 16]>,
        status_waiter: Option<Waker>,
        read_waiter: Option<Waker>,
        block_read: bool,
        fail_read: bool,
        block_status: bool,
        fail_status: bool,
        released: bool,
    }

    impl TestRingMemory {
        fn post(&mut self, queue: RingQueue, index: u8, id: u16, flags: u16, address: u64) {
            let mut descriptor = [0; 16];
            descriptor[..2].copy_from_slice(&id.to_le_bytes());
            descriptor[2..4].copy_from_slice(&flags.to_le_bytes());
            descriptor[8..].copy_from_slice(&address.to_le_bytes());
            self.descriptors.insert((queue as u8, index), descriptor);
        }
    }

    struct TestRingLease(Arc<Mutex<TestRingMemory>>);

    impl Drop for TestRingLease {
        fn drop(&mut self) {
            self.0.lock().released = true;
        }
    }

    impl RingMemory for TestRingLease {
        fn poll_read_descriptor(
            &mut self,
            cx: &mut Context<'_>,
            queue: RingQueue,
            index: u8,
        ) -> Poll<Result<[u8; 16], u16>> {
            let mut state = self.0.lock();
            if state.block_read {
                state.read_waiter = Some(cx.waker().clone());
                return Poll::Pending;
            }
            if state.fail_read {
                return Poll::Ready(Err(9));
            }
            Poll::Ready(Ok(state.descriptors[&(queue as u8, index)]))
        }

        fn poll_write_status(
            &mut self,
            cx: &mut Context<'_>,
            queue: RingQueue,
            index: u8,
            status: &[u8; 16],
        ) -> Poll<Result<(), u16>> {
            let mut state = self.0.lock();
            if state.block_status {
                state.status_waiter = Some(cx.waker().clone());
                return Poll::Pending;
            }
            if state.fail_status {
                return Poll::Ready(Err(9));
            }
            state.statuses.insert((queue as u8, index), *status);
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Default)]
    struct RingBackend {
        calls: Vec<(u32, u64)>,
        memory: Arc<Mutex<TestRingMemory>>,
        block_execute: bool,
        shutdown_error: Option<u16>,
        execute_waiter: Option<Waker>,
        config: Option<[u8; 40]>,
        reads: usize,
        acquire_waiter: Option<Waker>,
        block_acquire: bool,
        requested: Option<(QueuePages, Option<QueuePages>)>,
    }

    impl CommandBackend for RingBackend {
        fn poll_execute(&mut self, cx: &mut Context<'_>, command: u32, address: u64) -> Poll<u16> {
            self.calls.push((command, address));
            if self.block_execute {
                self.execute_waiter = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(match command {
                0x3ff => 0x11,
                2 => self.shutdown_error.unwrap_or(0),
                _ => 0,
            })
        }

        fn poll_read_ring_buffer(
            &mut self,
            _cx: &mut Context<'_>,
            address: u64,
        ) -> Poll<Result<[u8; 40], u16>> {
            assert_eq!(address, 0x1234);
            self.reads += 1;
            Poll::Ready(Ok(self.config.unwrap_or_else(ring_config)))
        }

        fn poll_acquire_ring(
            &mut self,
            cx: &mut Context<'_>,
            low: QueuePages,
            high: Option<QueuePages>,
        ) -> Poll<Result<Box<dyn RingMemory>, u16>> {
            self.requested = Some((low, high));
            if self.block_acquire {
                self.acquire_waiter = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Ok(Box::new(TestRingLease(self.memory.clone()))))
        }

        fn reset(&mut self) {}
    }

    fn ring_config() -> [u8; 40] {
        let mut bytes = [0; 40];
        for (index, page) in [0x4000u64, 0x5000, 0x6000, 0x7000].into_iter().enumerate() {
            bytes[index * 8..][..8].copy_from_slice(&page.to_le_bytes());
        }
        bytes[32..].copy_from_slice(&[1, 1, 2, 0, 2, 0, 1, 0]);
        bytes
    }

    #[test]
    fn invalid_ring_setup_fails_before_leasing_pages() {
        for (offset, value, status) in [
            (32, 0, 0x16),
            (32, 2, 0x16),
            (33, 2, 0x16),
            (38, 2, 0x16),
            (39, 1, 0x16),
            (0, 1, 9),
            (8, 1, 9),
            (16, 1, 9),
            (24, 1, 9),
        ] {
            let mut bytes = ring_config();
            bytes[offset] = value;
            let mut backend = RingBackend {
                config: Some(bytes),
                ..Default::default()
            };
            let mut mailbox = Mailbox::default();
            mailbox.write(Reg::CMD_ADDR_LO, 0x1234);
            mailbox.write_and_poll(Reg::CMD_RESP, 0x000f_0000, &mut backend);
            assert_eq!(mailbox.read(Reg::CMD_RESP), 0x800f_0000 | status);
            assert!(backend.requested.is_none());
            assert!(mailbox.ring.is_none());
        }
    }

    #[test]
    fn ring_setup_ignores_disabled_high_queue_and_retains_snapshot_across_wait() {
        let mut bytes = ring_config();
        bytes[33] = 0;
        bytes[16..32].fill(0xff);
        bytes[36..38].fill(0xff);
        let mut backend = RingBackend {
            config: Some(bytes),
            block_acquire: true,
            ..Default::default()
        };
        let mut mailbox = Mailbox::default();
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        mailbox.write(Reg::CMD_ADDR_LO, 0x1234);
        mailbox.write(Reg::CMD_RESP, 0x000f_0001);
        assert!(!mailbox.poll(&mut cx, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_RESP), 0x000f_0001);
        assert_eq!(mailbox.read(Reg::INT_STATUS), 0);
        backend.config = Some([0; 40]);
        backend.block_acquire = false;
        backend.acquire_waiter.take().unwrap().wake();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(!mailbox.poll(&mut cx, &mut backend));
        assert_eq!(backend.reads, 1);
        assert_eq!(
            backend.requested,
            Some((
                QueuePages {
                    commands: 0x4000,
                    status: 0x5000
                },
                None
            ))
        );
        assert_eq!(mailbox.read(Reg::CMD_RESP), 0x800f_0000);
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO), 0x800);
        assert_eq!(mailbox.read(Reg::INT_STATUS), COMPLETE);
    }

    fn configured_ring(backend: &mut RingBackend) -> Mailbox {
        let mut mailbox = Mailbox::default();
        mailbox.write(Reg::CMD_ADDR_LO, 0x1234);
        mailbox.write_and_poll(Reg::CMD_RESP, 0x000f_0000, backend);
        assert_eq!(mailbox.read(Reg::CMD_RESP), 0x800f_0000);
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO), 0x0800_0800);
        assert_eq!(mailbox.read(Reg::CMD_ADDR_HI), 0);
        mailbox
    }

    #[test]
    fn invalid_control_exits_without_submitting_or_signalling_a_command() {
        for active in [false, true] {
            for value in [0x8000_0000, 0xc000_0004, 0xc000_0400, 0xd000_0000] {
                let mut backend = RingBackend::default();
                let mut mailbox = configured_ring(&mut backend);
                mailbox.write(Reg::INT_ENABLE, COMPLETE);
                if active {
                    mailbox.write_and_poll(Reg::CMD_RESP, 0xc000_0000, &mut backend);
                }
                mailbox.write(Reg::CMD_ADDR_HI, 1);
                assert!(!mailbox.write_and_poll(Reg::CMD_RESP, value, &mut backend));
                assert_eq!(mailbox.read(Reg::CMD_RESP), RESPONSE);
                assert_eq!(mailbox.read(Reg::INT_STATUS), 0);
                assert!(backend.memory.lock().released);
                assert!(backend.calls.is_empty());
            }
        }
    }

    #[test]
    fn mailbox_collision_exits_and_ignores_the_command_until_reissued() {
        for ioc in [0, IOC] {
            let mut backend = RingBackend::default();
            let mut mailbox = configured_ring(&mut backend);
            mailbox.write(Reg::INT_ENABLE, COMPLETE);
            mailbox.write_and_poll(Reg::CMD_RESP, 0xc000_0000, &mut backend);
            assert_eq!(
                mailbox.write_and_poll(Reg::CMD_RESP, 0x000e_0000 | ioc, &mut backend),
                ioc != 0
            );
            assert_eq!(mailbox.read(Reg::CMD_RESP), 0x800e_001f);
            assert_eq!(
                mailbox.read(Reg::INT_STATUS),
                if ioc != 0 { COMPLETE } else { 0 }
            );
            assert!(backend.calls.is_empty());
            assert!(backend.memory.lock().released);
            mailbox.write_and_poll(Reg::CMD_RESP, 0x000e_0000, &mut backend);
            assert_eq!(mailbox.read(Reg::CMD_RESP), 0x800e_0000);
            assert_eq!(backend.calls.len(), 1);
        }
    }

    #[test]
    fn exit_abandons_an_unread_descriptor_but_read_failure_reports_the_provider_error() {
        for blocked in [true, false] {
            let mut backend = RingBackend::default();
            let mut mailbox = configured_ring(&mut backend);
            backend.memory.lock().block_read = blocked;
            backend.memory.lock().fail_read = !blocked;
            mailbox.write(Reg::INT_ENABLE, COMPLETE);
            mailbox.write(Reg::CMD_ADDR_HI, 1);
            assert_eq!(
                mailbox.write_and_poll(Reg::CMD_RESP, 0xc000_0000, &mut backend),
                !blocked
            );
            if blocked {
                let waiter = backend.memory.lock().read_waiter.take().unwrap();
                backend.memory.lock().block_read = false;
                assert!(!mailbox.write_and_poll(Reg::CMD_RESP, 0x000e_0000, &mut backend));
                waiter.wake();
                assert!(!mailbox.poll(&mut Context::from_waker(Waker::noop()), &mut backend));
                assert_eq!(mailbox.read(Reg::CMD_RESP), 0x800e_001f);
            } else {
                assert_eq!(mailbox.read(Reg::CMD_RESP), 0x8000_0009);
            }
            assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0xff, 0);
            assert!(backend.calls.is_empty());
            assert!(backend.memory.lock().released);
        }
    }

    #[test]
    fn exit_finishes_accepted_work_before_releasing_the_ring() {
        for during_execute in [true, false] {
            let mut backend = RingBackend {
                block_execute: during_execute,
                ..Default::default()
            };
            let mut mailbox = configured_ring(&mut backend);
            backend
                .memory
                .lock()
                .post(RingQueue::Low, 0, 0x0e, 0, 0x1234);
            backend.memory.lock().block_status = true;
            mailbox.write(Reg::INT_ENABLE, COMPLETE);
            mailbox.write(Reg::CMD_ADDR_HI, 2);
            assert!(!mailbox.write_and_poll(Reg::CMD_RESP, 0xc000_0000, &mut backend));
            assert!(!mailbox.write_and_poll(Reg::CMD_RESP, 0x000e_0001, &mut backend));
            assert_eq!(mailbox.read(Reg::CMD_RESP), 0x000e_0001);
            assert_eq!(mailbox.read(Reg::INT_STATUS), 0);
            assert!(!backend.memory.lock().released);
            let mut cx = Context::from_waker(Waker::noop());
            if during_execute {
                backend.block_execute = false;
                backend.execute_waiter.take().unwrap().wake();
                assert!(!mailbox.poll(&mut cx, &mut backend));
            }
            let calls = backend.calls.len();
            assert!(matches!(
                mailbox.write(Reg::CMD_RESP, 0xc000_0000),
                WriteAction::None
            ));
            backend.memory.lock().block_status = false;
            backend.memory.lock().status_waiter.take().unwrap().wake();
            assert!(mailbox.poll(&mut cx, &mut backend));
            assert_eq!(backend.calls.len(), calls);
            assert_eq!(
                backend.memory.lock().statuses[&(RingQueue::Low as u8, 0)],
                [0; 16]
            );
            assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0xff, 1);
            assert_eq!(mailbox.read(Reg::CMD_RESP), 0x800e_001f);
            assert!(backend.memory.lock().released);
        }
    }

    #[test]
    fn shutdown_publishes_its_status_then_exits_without_a_mailbox_collision() {
        let mut backend = RingBackend::default();
        let mut mailbox = configured_ring(&mut backend);
        backend.memory.lock().post(RingQueue::Low, 0, 2, 0, 0);
        mailbox.write(Reg::INT_ENABLE, COMPLETE);
        mailbox.write(Reg::CMD_ADDR_HI, 2);
        assert!(!mailbox.write_and_poll(Reg::CMD_RESP, 0xc000_0000, &mut backend));
        assert_eq!(backend.calls, [(2, 0)]);
        assert_eq!(
            backend.memory.lock().statuses[&(RingQueue::Low as u8, 0)],
            [0; 16]
        );
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0xff, 1);
        assert_eq!(mailbox.read(Reg::CMD_RESP), RESPONSE);
        assert_eq!(mailbox.read(Reg::INT_STATUS), 0);
        assert!(backend.memory.lock().released);
    }

    #[test]
    fn failed_shutdown_obeys_continue_on_error_instead_of_exiting() {
        let mut backend = RingBackend {
            shutdown_error: Some(0x13),
            ..Default::default()
        };
        let mut mailbox = configured_ring(&mut backend);
        backend.memory.lock().post(RingQueue::Low, 0, 2, 2, 0);
        backend.memory.lock().post(RingQueue::Low, 1, 0x0e, 0, 0);
        mailbox.write(Reg::CMD_ADDR_HI, 2);
        mailbox.write_and_poll(Reg::CMD_RESP, 0xc000_0000, &mut backend);
        assert_eq!(
            backend.memory.lock().statuses[&(RingQueue::Low as u8, 0)][0],
            0x13
        );
        mailbox.poll(&mut Context::from_waker(Waker::noop()), &mut backend);
        assert_eq!(backend.calls, [(2, 0), (0x0e, 0)]);
        assert!(!backend.memory.lock().released);
    }

    #[test]
    fn failing_last_command_latches_all_four_interrupt_causes() {
        let mut backend = RingBackend::default();
        let mut mailbox = configured_ring(&mut backend);
        backend.memory.lock().post(RingQueue::Low, 0, 0x3ff, 1, 0);
        mailbox.write(Reg::INT_ENABLE, COMPLETE);
        mailbox.write(Reg::CMD_ADDR_HI, 1);
        assert!(mailbox.write_and_poll(Reg::CMD_RESP, 0xc000_0001, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO), 0xf800_0001);
        assert!(!mailbox.poll(&mut Context::from_waker(Waker::noop()), &mut backend));
    }

    #[test]
    fn processing_ring_samples_live_tails_but_idle_ring_waits_for_control() {
        let mut backend = RingBackend::default();
        {
            let mut memory = backend.memory.lock();
            memory.post(RingQueue::Low, 0, 0x0e, 0, 0x1000);
            memory.post(RingQueue::High, 0, 0x0e, 1, 0x2000);
            memory.post(RingQueue::High, 1, 0x0e, 0, 0x3000);
        }
        let mut mailbox = configured_ring(&mut backend);
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        mailbox.write(Reg::INT_ENABLE, COMPLETE);
        assert!(matches!(
            mailbox.write(Reg::CMD_ADDR_HI, 0xff01_ff01),
            WriteAction::None
        ));
        assert!(!mailbox.poll(&mut cx, &mut backend));
        assert!(backend.calls.is_empty());
        assert_eq!(mailbox.read(Reg::CMD_ADDR_HI), 0x0001_0001);

        mailbox.write(Reg::CMD_RESP, 0xc000_0000);
        assert!(mailbox.poll(&mut cx, &mut backend));
        assert_eq!(backend.calls, [(0x0e, 0x2000)]);
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0x00ff_00ff, 0x0001_0000);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert_eq!(
            backend.memory.lock().statuses[&(RingQueue::High as u8, 0)],
            [0; 16]
        );

        assert!(matches!(
            mailbox.write(Reg::CMD_ADDR_HI, 0x0002_0001),
            WriteAction::None
        ));
        assert!(!mailbox.poll(&mut cx, &mut backend));
        assert!(mailbox.poll(&mut cx, &mut backend));
        assert_eq!(
            backend.calls,
            [(0x0e, 0x2000), (0x0e, 0x3000), (0x0e, 0x1000)]
        );
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0x00ff_00ff, 0x0002_0001);
        let wake_count = wakes.0.load(Ordering::Relaxed);

        backend
            .memory
            .lock()
            .post(RingQueue::Low, 1, 0x0e, 0, 0x4000);
        assert!(matches!(
            mailbox.write(Reg::CMD_ADDR_HI, 0x0002_0002),
            WriteAction::None
        ));
        assert_eq!(mailbox.read(Reg::CMD_ADDR_HI), 0x0002_0002);
        mailbox.write(Reg::INT_STATUS, COMPLETE);
        // Even a stale backend wake must not start a new scan.
        assert!(!mailbox.poll(&mut cx, &mut backend));
        assert_eq!(backend.calls.len(), 3);
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0x00ff_00ff, 0x0002_0001);
        assert_eq!(mailbox.read(Reg::INT_STATUS), 0);
        assert_eq!(wakes.0.load(Ordering::Relaxed), wake_count);
        assert!(matches!(
            mailbox.write(Reg::CMD_RESP, 0xc000_0000),
            WriteAction::Poll
        ));
        assert!(mailbox.poll(&mut cx, &mut backend));
        assert_eq!(backend.calls.last(), Some(&(0x0e, 0x4000)));
        assert!(!mailbox.poll(&mut cx, &mut backend));
    }

    #[test]
    fn paused_queue_waits_for_resume_handshake_and_wraps() {
        let mut backend = RingBackend::default();
        {
            let mut memory = backend.memory.lock();
            memory.post(RingQueue::Low, 0, 0x3ff, 0, 0);
            for index in 1..=255 {
                memory.post(RingQueue::Low, index, 0x0e, 2, 0);
            }
        }
        let mut mailbox = configured_ring(&mut backend);
        mailbox.write(Reg::INT_ENABLE, COMPLETE);
        mailbox.write(Reg::CMD_ADDR_HI, 1);
        assert!(mailbox.write_and_poll(Reg::CMD_RESP, 0xc000_0000, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0x4000_08ff, 0x4000_0001);
        assert!(matches!(
            mailbox.write(Reg::CMD_ADDR_HI, 0),
            WriteAction::None
        ));
        assert_eq!(backend.calls.len(), 1);
        assert!(mailbox.write_and_poll(Reg::CMD_RESP, 0xe000_0100, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0x8ff, 0x801);
        assert_eq!(backend.calls.len(), 1);
        assert!(!mailbox.write_and_poll(Reg::CMD_RESP, 0xe000_0001, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0x4000_00ff, 2);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 2..255 {
            mailbox.poll(&mut cx, &mut backend);
        }
        assert!(mailbox.poll(&mut cx, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0x9000_08ff, 0x9000_0800);
        assert_eq!(backend.calls.len(), 256);
        assert!(!mailbox.write_and_poll(Reg::CMD_RESP, 0xe000_0001, &mut backend));
        assert_eq!(backend.calls.len(), 256);
        assert!(!mailbox.write_and_poll(Reg::CMD_RESP, RESPONSE, &mut backend));
        assert!(backend.memory.lock().released);
        assert_eq!(mailbox.read(Reg::CMD_RESP), RESPONSE);
    }

    #[test]
    fn deferred_ring_work_captures_the_descriptor_and_does_not_reexecute_on_status_retry() {
        let mut backend = RingBackend {
            block_execute: true,
            ..Default::default()
        };
        {
            let mut memory = backend.memory.lock();
            memory.post(RingQueue::Low, 0, 0x0e, 1, 0x1000);
            memory.post(RingQueue::Low, 1, 0x0e, 1, 0x2000);
            memory.block_status = true;
        }
        let mut mailbox = configured_ring(&mut backend);
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        mailbox.write(Reg::INT_ENABLE, COMPLETE);
        mailbox.write(Reg::CMD_ADDR_HI, 1);
        mailbox.write(Reg::CMD_RESP, 0xc000_0000);
        assert!(!mailbox.poll(&mut cx, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0xff, 0);
        assert_eq!(mailbox.read(Reg::INT_STATUS), 0);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        backend.memory.lock().post(RingQueue::Low, 0, 0x3ff, 0, 0);
        assert!(matches!(
            mailbox.write(Reg::CMD_ADDR_HI, 2),
            WriteAction::None
        ));
        backend.block_execute = false;
        backend.execute_waiter.take().unwrap().wake();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert!(!mailbox.poll(&mut cx, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0xff, 0);
        assert_eq!(mailbox.read(Reg::INT_STATUS), 0);
        let waiter = {
            let mut memory = backend.memory.lock();
            assert!(memory.statuses.is_empty());
            memory.block_status = false;
            memory.status_waiter.take().unwrap()
        };
        waiter.wake();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
        assert!(mailbox.poll(&mut cx, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0xff, 1);
        assert_eq!(backend.calls, [(0x0e, 0x1000); 2]);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 3);

        backend.memory.lock().fail_status = true;
        assert!(mailbox.poll(&mut cx, &mut backend));
        assert_eq!(mailbox.read(Reg::CMD_RESP), 0x8000_0009);
        assert_eq!(mailbox.read(Reg::CMD_ADDR_LO) & 0xff, 1);
        assert!(backend.memory.lock().released);
        assert!(!mailbox.poll(&mut cx, &mut backend));
        assert_eq!(
            backend.calls,
            [(0x0e, 0x1000), (0x0e, 0x1000), (0x0e, 0x2000)]
        );
    }

    #[test]
    fn device_polls_bar_commands_and_delivers_one_msi_after_wake() {
        #[derive(Default)]
        struct State {
            command: Option<(u32, u64)>,
            waiter: Option<Waker>,
            ready: bool,
        }

        struct Deferred(Arc<Mutex<State>>);
        impl CommandBackend for Deferred {
            fn poll_execute(&mut self, cx: &mut Context<'_>, id: u32, address: u64) -> Poll<u16> {
                let mut state = self.0.lock();
                if state.ready {
                    assert_eq!(state.command, Some((id, address)));
                    return Poll::Ready(0);
                }
                state.command = Some((id, address));
                state.waiter = Some(cx.waker().clone());
                Poll::Pending
            }

            fn reset(&mut self) {}
        }

        #[derive(Default)]
        struct Interrupts(Mutex<Vec<(u64, u32)>>);
        impl SignalMsi for Interrupts {
            fn signal_msi(&self, _devid: Option<u32>, address: u64, data: u32) {
                self.0.lock().push((address, data));
            }
        }

        const BASE: u64 = 0x4000_0000;
        fn mmio_write(psp: &mut Psp, reg: RegisterOffset, value: u32) {
            assert!(matches!(
                psp.mmio_write(BASE + reg.0, &value.to_le_bytes()),
                IoResult::Ok
            ));
        }
        fn mmio_read(psp: &mut Psp, reg: RegisterOffset) -> u32 {
            let mut bytes = [0; 4];
            assert!(matches!(
                psp.mmio_read(BASE + reg.0, &mut bytes),
                IoResult::Ok
            ));
            u32::from_le_bytes(bytes)
        }
        fn cfg_write(psp: &mut Psp, reg: u16, value: u32) {
            assert!(matches!(
                psp.pci_cfg_write(reg, ByteEnabledDwordWrite::with_all_bytes_enabled(value)),
                IoResult::Ok
            ));
        }

        let state = Arc::new(Mutex::new(State::default()));
        let interrupts = Arc::new(Interrupts::default());
        let msi = MsiConnection::new();
        msi.connect(interrupts.clone());
        let mut psp = Psp::new(
            &msi.target(),
            &mut ExternallyManagedMmioIntercepts,
            Box::new(Deferred(state.clone())),
        );
        cfg_write(&mut psp, 0x18, BASE as u32);
        cfg_write(&mut psp, 0x04, 2);
        let mut caps = 0;
        assert!(matches!(
            psp.pci_cfg_read(
                0x34,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut caps)
            ),
            IoResult::Ok
        ));
        let msi_offset = (caps & 0xff) as u16;
        assert_ne!(msi_offset, 0);
        cfg_write(&mut psp, msi_offset + 4, 0xfee0_0000);
        cfg_write(&mut psp, msi_offset + 12, 0x50);
        cfg_write(&mut psp, msi_offset, 0x0001_0000);

        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        psp.start();
        psp.poll_device(&mut cx);
        mmio_write(&mut psp, Reg::INT_ENABLE, COMPLETE);
        mmio_write(&mut psp, Reg::CMD_ADDR_LO, 0x1234);
        mmio_write(&mut psp, Reg::CMD_RESP, 0x00a1_0001);
        assert_eq!(state.lock().command, Some((0xa1, 0x1234)));
        assert_eq!(mmio_read(&mut psp, Reg::CMD_RESP), 0x00a1_0001);
        assert_eq!(mmio_read(&mut psp, Reg::INT_STATUS), 0);
        assert!(interrupts.0.lock().is_empty());

        let waiter = {
            let mut state = state.lock();
            state.ready = true;
            state.waiter.take().unwrap()
        };
        waiter.wake();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        psp.poll_device(&mut cx);
        psp.poll_device(&mut cx);
        assert_eq!(mmio_read(&mut psp, Reg::CMD_RESP), 0x80a1_0000);
        assert_eq!(mmio_read(&mut psp, Reg::INT_STATUS), COMPLETE);
        assert_eq!(*interrupts.0.lock(), [(0xfee0_0000, 0x50)]);

        // A completion while MSI is disabled must not survive a device reset.
        cfg_write(&mut psp, msi_offset, 0);
        mmio_write(&mut psp, Reg::INT_STATUS, COMPLETE);
        mmio_write(&mut psp, Reg::CMD_RESP, 0x00a1_0001);
        assert_eq!(mmio_read(&mut psp, Reg::INT_STATUS), COMPLETE);
        assert!(std::pin::pin!(psp.stop()).poll(&mut cx).is_ready());
        assert!(std::pin::pin!(psp.reset()).poll(&mut cx).is_ready());
        cfg_write(&mut psp, 0x18, BASE as u32);
        cfg_write(&mut psp, 0x04, 2);
        cfg_write(&mut psp, msi_offset + 4, 0xfee0_0000);
        cfg_write(&mut psp, msi_offset + 12, 0x51);
        cfg_write(&mut psp, msi_offset, 0x0001_0000);
        assert_eq!(mmio_read(&mut psp, Reg::INT_STATUS), 0);
        assert_eq!(*interrupts.0.lock(), [(0xfee0_0000, 0x50)]);
        psp.start();
        psp.poll_device(&mut cx);
        mmio_write(&mut psp, Reg::CMD_ADDR_LO, 0x1234);

        assert!(std::pin::pin!(psp.stop()).poll(&mut cx).is_ready());
        *state.lock() = State::default();
        mmio_write(&mut psp, Reg::CMD_RESP, 0x00a2_0001);
        assert!(state.lock().command.is_none());
        psp.start();
        psp.poll_device(&mut cx);
        assert_eq!(state.lock().command, Some((0xa2, 0x1234)));
    }

    #[test]
    fn reserved_command_bit_does_not_dispatch_or_alias() {
        let mut mailbox = Mailbox::default();
        let mut backend = Backend::default();
        mailbox.write_and_poll(Reg::INT_ENABLE, COMPLETE, &mut backend);

        for bit in (1..=15).chain(26..=30) {
            assert!(!mailbox.write_and_poll(
                Reg::CMD_RESP,
                (0x3ff << 16) | IOC | (1 << bit),
                &mut backend
            ));
        }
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

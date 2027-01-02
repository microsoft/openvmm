// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests which exercise TDISP functionality of a relayed VPCI device.
//! These tests ensure at least basic smoke test of TDISP machinery driven by
//! the guest with VPCI. This ensures that a TDISP device behaves correctly in a
//! relayed VPCI environment.

#![cfg(test)]

use super::RelayedVpciDevice;
use super::TdispOperationCount;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoResult;
use chipset_device::io::deferred::DeferredToken;
use chipset_device::mmio::ExternallyManagedMmioIntercepts;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigByteEnable;
use chipset_device::pci::PciConfigSpace;
use chipset_device::poll_device::PollDevice;
use closeable_mutex::CloseableMutex;
use guestmem::GuestMemory;
use guid::Guid;
use hvdef::Vtl;
use openhcl_tdisp::noop::TdispNoopResourceValidator;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::task::Spawn;
use parking_lot::Mutex;
use pci_core::spec::cfg_space::Command;
use pci_core::spec::cfg_space::HeaderType00;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::future::Future;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::task::Waker;
use task_control::StopTask;
use tdisp::TdispHostDeviceTargetEmulator;
use tdisp::TdispIsolationReport;
use tdisp::TdispResourceIsolation;
use tdisp::TdispTdiState;
use tdisp::test_helpers::new_null_tdisp_interface;
use test_with_tracing::test;
use virt::IsolationType;
use vmbus_channel::simple::SimpleVmbusDevice;
use vmcore::vpci_msi::VpciInterruptMapper;
use vpci::bus::VpciBusConfig;
use vpci::bus::VpciBusDevice;
use vpci::test_helpers::TestVpciInterruptController;
use vpci_client::MemoryAccess;
use vpci_client::VpciClient;
use vpci_client::VpciDevice;

/// A config space register unrelated to TDISP, used to check that writes that
/// would otherwise pass straight through still wait their turn.
const SCRATCH_OFFSET: u16 = 0x40;

/// The VTOM most SNP platforms report, which TDISP setup expects to be present.
const TEST_VTOM: u64 = 0x400000000000;

/// The size of the emulated host device's only BAR, BAR0.
const BAR0_SIZE: u32 = 0x1000;

/// The config space the emulated host device presents, plus a log of everything
/// the relay has pushed through to it.
#[derive(Default)]
struct HostConfigSpace {
    /// Every write that reached the device, in the order it arrived, as
    /// (offset, value) pairs.
    writes: Vec<(u16, u32)>,
    /// The registers written so far, keyed by DWORD-aligned offset.
    registers: HashMap<u16, u32>,
}

/// The device on the far side of the relayed VPCI bus. It answers config space
/// accesses out of a plain register map and records every write, so a test can
/// tell exactly what reached the device and when.
struct TestHostDevice {
    /// The device's TDISP host interface. Without one, the host answers every
    /// TDISP command with `NOT_SUPPORTED`.
    tdisp_interface: Option<TdispHostDeviceTargetEmulator>,
    cfg: Arc<Mutex<HostConfigSpace>>,
}

impl ChipsetDevice for TestHostDevice {
    fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
        Some(self)
    }

    fn supports_tdisp_host(&mut self) -> Option<&mut dyn tdisp::TdispHostDeviceTarget> {
        self.tdisp_interface
            .as_mut()
            .map(|t| t as &mut dyn tdisp::TdispHostDeviceTarget)
    }
}

impl PciConfigSpace for TestHostDevice {
    fn pci_cfg_read(&mut self, offset: u16, mut value: ByteEnabledDwordRead<'_>) -> IoResult {
        value.set(self.cfg.lock().registers.get(&offset).copied().unwrap_or(0));
        IoResult::Ok
    }

    fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> IoResult {
        let mut cfg = self.cfg.lock();
        cfg.writes.push((offset, value.extract()));
        let current = cfg.registers.get(&offset).copied().unwrap_or(0);
        if offset == HeaderType00::BAR0.0 {
            // BAR0 is a 32-bit memory BAR whose low address bits read back as
            // zero, which is how the client's size probe learns its size.
            cfg.registers
                .insert(offset, value.merge(current) & !(BAR0_SIZE - 1));
        } else if !(HeaderType00::BAR0.0..HeaderType00::BAR5.0 + 4).contains(&offset) {
            // The other BARs aren't implemented, so writes to them are dropped
            // and they keep reading back as zero.
            cfg.registers.insert(offset, value.merge(current));
        }
        IoResult::Ok
    }
}

/// Bridges the client's MMIO window onto the bus device directly, with no
/// address space in between.
struct BusWrapper(VpciBusDevice);

impl MemoryAccess for BusWrapper {
    fn gpa(&mut self) -> u64 {
        0x123456780000
    }

    fn read(&mut self, addr: u64, value: &mut [u8]) {
        self.0
            .supports_mmio()
            .unwrap()
            .mmio_read(addr, value)
            .unwrap();
    }

    fn write(&mut self, addr: u64, value: &[u8]) {
        self.0
            .supports_mmio()
            .unwrap()
            .mmio_write(addr, value)
            .unwrap();
    }
}

/// Everything a test needs to drive one relayed device.
struct TestRelay {
    /// The device under test, behind the same kind of lock the chipset uses.
    relay: Mutex<RelayedVpciDevice>,
    /// The client's handle to the same device, for checking TDI state.
    device: Arc<VpciDevice>,
    /// The device's resource validator, for checking whether DMA is unblocked.
    validator: Arc<TdispNoopResourceValidator>,
    /// The emulated host device's config space and write log.
    cfg: Arc<Mutex<HostConfigSpace>>,
    /// Keeps the VPCI channel server running for the lifetime of the test.
    _server: pal_async::task::Task<()>,
    /// The client for the bus the device is on.
    client: VpciClient,
}

/// How the emulated host behaves.
struct TestHost {
    /// Whether the host device implements TDISP. Without it, the host answers
    /// every TDISP command with `NOT_SUPPORTED`.
    offers_tdisp: bool,
    /// Whether the host accepts VPCI protocol version `RB`. When it does not,
    /// the bus falls back to `VB`.
    accepts_rb: bool,
}

/// How the relay under test decides whether the device is TDISP capable.
enum RelayTdisp {
    /// Treat the device as TDISP capable or not, without asking the host.
    Assume(bool),
    /// Probe the device, as the relay does when the host offers it.
    Probe,
    /// Probe the device with unattested devices allowed, as the SIVM policy
    /// does.
    ProbeUnattested,
}

/// Brings up a VPCI bus with an emulated TDISP-capable device on it and wraps
/// the resulting client device in the relay under test.
///
/// `tdisp_capable` sets whether the relay treats the device as TDISP capable,
/// which the relay normally decides by probing the device when the host offers
/// it.
async fn connect_relay(driver: &DefaultDriver, tdisp_capable: bool) -> TestRelay {
    connect_relay_with(
        driver,
        TestHost {
            offers_tdisp: true,
            accepts_rb: true,
        },
        RelayTdisp::Assume(tdisp_capable),
    )
    .await
}

/// Brings up a VPCI bus with an emulated device on it and wraps the resulting
/// client device in the relay under test.
///
/// * `driver` - Runs the VPCI channel server.
/// * `test_host` - How the emulated host behaves.
/// * `relay_tdisp` - How the relay decides whether the device is TDISP
///   capable.
async fn connect_relay_with(
    driver: &DefaultDriver,
    test_host: TestHost,
    relay_tdisp: RelayTdisp,
) -> TestRelay {
    let cfg = Arc::new(Mutex::new(HostConfigSpace::default()));
    let host_device = Arc::new(CloseableMutex::new(TestHostDevice {
        tdisp_interface: test_host
            .offers_tdisp
            .then(|| new_null_tdisp_interface("vpci-relay-unit-test")),
        cfg: cfg.clone(),
    }));

    let (bus, mut channel) = VpciBusDevice::new(
        VpciBusConfig {
            instance_id: Guid::new_random(),
            vtom: Some(TEST_VTOM),
            vnode: None,
        },
        host_device,
        &mut ExternallyManagedMmioIntercepts,
        VpciInterruptMapper::new(TestVpciInterruptController::new()),
    )
    .unwrap();
    if !test_host.accepts_rb {
        channel.set_max_protocol_version(vpci_protocol::ProtocolVersion::VB);
    }

    let (host, guest) = vmbus_channel::connected_async_channels(32768);
    let mut runner = channel.open(host, GuestMemory::empty()).unwrap();
    let server = driver.spawn("vpci-server", async move {
        StopTask::run_unstoppable(async |stop| {
            let _ = channel.run(stop, &mut runner).await;
        })
        .await
    });

    let (client, devices) =
        VpciClient::connect(driver, guest, Box::new(BusWrapper(bus)), mesh::channel().0)
            .await
            .unwrap();

    // Only VBS may allow unattested devices.
    let allow_unattested_devices = matches!(relay_tdisp, RelayTdisp::ProbeUnattested);
    let isolation_type = if allow_unattested_devices {
        IsolationType::Vbs
    } else {
        IsolationType::Snp
    };
    let validator = Arc::new(TdispNoopResourceValidator::new());
    let (device, _removed) = devices
        .into_iter()
        .next()
        .unwrap()
        .init(
            validator.clone(),
            isolation_type,
            Vtl::Vtl0,
            allow_unattested_devices,
        )
        .await
        .unwrap();
    let device = Arc::new(device);

    let tdisp_operations = TdispOperationCount::default();
    let tdisp_capable = match relay_tdisp {
        RelayTdisp::Assume(tdisp_capable) => tdisp_capable,
        RelayTdisp::Probe | RelayTdisp::ProbeUnattested => {
            super::probe_tdisp_capable(
                &client,
                &device,
                Guid::new_random(),
                &tdisp_operations,
                allow_unattested_devices,
            )
            .await
        }
    };

    // Drop everything the client did while bringing the device up so that each
    // test sees only its own writes.
    cfg.lock().writes.clear();

    TestRelay {
        relay: Mutex::new(RelayedVpciDevice {
            device: device.clone(),
            pending: None,
            queued: VecDeque::new(),
            waker: Waker::noop().clone(),
            tdisp_capable,
            tdisp_operations,
        }),
        device,
        validator,
        cfg,
        _server: server,
        client,
    }
}

impl TestRelay {
    /// Issues a config space write and returns its result, holding the device
    /// lock only for the duration of the call, as the chipset does.
    fn write(&self, offset: u16, value: u32, byte_enable: PciConfigByteEnable) -> IoResult {
        self.relay
            .lock()
            .pci_cfg_write(offset, ByteEnabledDwordWrite::new(value, byte_enable))
    }

    /// Issues a config space write that is expected to be deferred, and returns
    /// the token to wait on.
    fn deferred_write(
        &self,
        offset: u16,
        value: u32,
        byte_enable: PciConfigByteEnable,
    ) -> DeferredToken {
        match self.write(offset, value, byte_enable) {
            IoResult::Defer(token) => token,
            other => panic!("expected offset {offset:#x} to defer, got {other:?}"),
        }
    }

    /// Issues a config space read and returns the value.
    fn read(&self, offset: u16) -> u32 {
        let mut value = 0;
        self.relay
            .lock()
            .pci_cfg_read(
                offset,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
            )
            .unwrap();
        value
    }

    /// Runs `fut` to completion while polling the relay, standing in for the
    /// chipset device unit that would otherwise drive it.
    async fn drive<T>(&self, fut: impl Future<Output = T>) -> T {
        let mut fut = pin!(fut);
        poll_fn(|cx| {
            self.relay.lock().poll_device(cx);
            fut.as_mut().poll(cx)
        })
        .await
    }

    /// The offsets written to the host device so far, in order.
    fn written_offsets(&self) -> Vec<u16> {
        self.cfg.lock().writes.iter().map(|&(o, _)| o).collect()
    }
}

/// A command register value with MMIO enabled or disabled, ready to write to
/// the low word of the status/command DWORD.
fn command(mmio_enabled: bool) -> u32 {
    Command::new().with_mmio_enabled(mmio_enabled).into_bits() as u32
}

/// Enabling MMIO starts an attestation that takes several round trips, so a
/// write arriving in the meantime has to wait rather than trample the operation
/// already in flight.
#[async_test]
async fn write_during_tdisp_operation_waits_its_turn(driver: DefaultDriver) {
    let relay = connect_relay(&driver, true).await;

    let activate = relay.deferred_write(
        HeaderType00::STATUS_COMMAND.0,
        command(true),
        PciConfigByteEnable::LOW_WORD,
    );

    // An unrelated write that would normally pass straight through to the
    // device. It must defer instead, and must not reach the device yet.
    let scratch = relay.deferred_write(SCRATCH_OFFSET, 0xabcd_0000, PciConfigByteEnable::FULL);
    assert!(!relay.written_offsets().contains(&SCRATCH_OFFSET));

    relay.drive(activate.write_future()).await.unwrap();
    relay.drive(scratch.write_future()).await.unwrap();

    // Attestation ran to completion and enabled the device...
    assert_eq!(relay.device.tdisp().tdi_state().await, TdispTdiState::Run);
    // ...and only then did the queued write land.
    let offsets = relay.written_offsets();
    let command_index = offsets
        .iter()
        .position(|&o| o == HeaderType00::STATUS_COMMAND.0)
        .expect("activation writes the command register");
    let scratch_index = offsets
        .iter()
        .position(|&o| o == SCRATCH_OFFSET)
        .expect("the queued write reaches the device");
    assert!(
        command_index < scratch_index,
        "queued write reached the device before the operation finished: {offsets:#x?}"
    );
    assert_eq!(relay.read(SCRATCH_OFFSET), 0xabcd_0000);
}

/// Writes that pile up behind an operation are applied in the order they
/// arrived, and each caller sees its own write complete.
#[async_test]
async fn queued_writes_are_applied_in_arrival_order(driver: DefaultDriver) {
    let relay = connect_relay(&driver, true).await;

    let activate = relay.deferred_write(
        HeaderType00::STATUS_COMMAND.0,
        command(true),
        PciConfigByteEnable::LOW_WORD,
    );
    let first = relay.deferred_write(SCRATCH_OFFSET, 0x1111_0000, PciConfigByteEnable::FULL);
    let second = relay.deferred_write(SCRATCH_OFFSET, 0x2222_0000, PciConfigByteEnable::FULL);
    let third = relay.deferred_write(SCRATCH_OFFSET, 0x3333_0000, PciConfigByteEnable::FULL);

    relay.drive(activate.write_future()).await.unwrap();
    relay.drive(first.write_future()).await.unwrap();
    relay.drive(second.write_future()).await.unwrap();
    relay.drive(third.write_future()).await.unwrap();

    let scratch_writes: Vec<u32> = relay
        .cfg
        .lock()
        .writes
        .iter()
        .filter(|&&(o, _)| o == SCRATCH_OFFSET)
        .map(|&(_, v)| v)
        .collect();
    assert_eq!(scratch_writes, vec![0x1111_0000, 0x2222_0000, 0x3333_0000]);
}

/// A queued write can itself cross an MMIO-enable edge. It has to start a fresh
/// operation when its turn comes rather than be applied on top of the one that
/// was already running.
#[async_test]
async fn queued_write_starts_the_next_tdisp_operation(driver: DefaultDriver) {
    let relay = connect_relay(&driver, true).await;

    let activate = relay.deferred_write(
        HeaderType00::STATUS_COMMAND.0,
        command(true),
        PciConfigByteEnable::LOW_WORD,
    );
    let deactivate = relay.deferred_write(
        HeaderType00::STATUS_COMMAND.0,
        command(false),
        PciConfigByteEnable::LOW_WORD,
    );

    relay.drive(activate.write_future()).await.unwrap();
    relay.drive(deactivate.write_future()).await.unwrap();

    // The second write saw the state the first one left behind, recognized the
    // MMIO-disable edge, and unbound the TDI.
    assert_eq!(
        relay.device.tdisp().tdi_state().await,
        TdispTdiState::Unlocked
    );
    assert_eq!(
        relay.read(HeaderType00::STATUS_COMMAND.0) & command(true),
        0
    );
}

/// Reads are not part of the TDISP flow and keep being answered on the spot.
#[async_test]
async fn reads_are_not_held_off(driver: DefaultDriver) {
    let relay = connect_relay(&driver, true).await;

    let activate = relay.deferred_write(
        HeaderType00::STATUS_COMMAND.0,
        command(true),
        PciConfigByteEnable::LOW_WORD,
    );

    // Still reads the pre-activation command register, synchronously.
    assert_eq!(
        relay.read(HeaderType00::STATUS_COMMAND.0) & command(true),
        0
    );

    relay.drive(activate.write_future()).await.unwrap();
}

/// With nothing in flight, a write that needs no TDISP work is passed straight
/// through, as it was before writes could queue.
#[async_test]
async fn writes_pass_through_when_nothing_is_in_flight(driver: DefaultDriver) {
    let relay = connect_relay(&driver, true).await;

    relay
        .write(SCRATCH_OFFSET, 0x5555_0000, PciConfigByteEnable::FULL)
        .unwrap();
    assert_eq!(relay.read(SCRATCH_OFFSET), 0x5555_0000);

    // A device the host did not offer as TDISP capable never defers at all.
    let plain = connect_relay(&driver, false).await;
    plain
        .write(
            HeaderType00::STATUS_COMMAND.0,
            command(true),
            PciConfigByteEnable::LOW_WORD,
        )
        .unwrap();
}

/// Ensures that a host that returns NOT_SUPPORTED for TdispCommand is handled
/// gracefully by turning off TDISP support for this device.
#[async_test]
async fn not_supported_initial_probe_is_non_tdisp(driver: DefaultDriver) {
    let t = connect_relay_with(
        &driver,
        TestHost {
            offers_tdisp: false,
            accepts_rb: true,
        },
        RelayTdisp::Probe,
    )
    .await;

    assert!(!t.relay.lock().tdisp_capable);
    assert_eq!(t.device.tdisp().tdi_state().await, TdispTdiState::Unlocked);

    // With no TDISP operation to run, the write completes immediately and
    // reaches the device.
    let offset = HeaderType00::STATUS_COMMAND.0;
    assert!(matches!(
        t.write(offset, command(true), PciConfigByteEnable::LOW_WORD),
        IoResult::Ok
    ));
    assert_eq!(t.written_offsets().last(), Some(&offset));
    assert_eq!(t.read(offset) & 0xffff, command(true));
}

/// Ensures that when the host only negotiates VPCI protocol `VB`, the relay
/// never sends the device a TDISP command: probing does not reach the host, and
/// enabling MMIO completes without any TDISP work.
#[async_test]
async fn downlevel_host_never_sees_tdisp_commands(driver: DefaultDriver) {
    // The host device implements TDISP, so only the protocol version keeps the
    // relay from probing it.
    let t = connect_relay_with(
        &driver,
        TestHost {
            offers_tdisp: true,
            accepts_rb: false,
        },
        RelayTdisp::Probe,
    )
    .await;

    assert_eq!(
        t.client.protocol_version(),
        vpci_protocol::ProtocolVersion::VB
    );
    assert!(!t.relay.lock().tdisp_capable);
    assert_eq!(t.relay.lock().tdisp_operations.get(), 0);

    // With no TDISP operation to run, the write completes immediately and
    // reaches the device.
    let offset = HeaderType00::STATUS_COMMAND.0;
    assert!(matches!(
        t.write(offset, command(true), PciConfigByteEnable::LOW_WORD),
        IoResult::Ok
    ));
    assert_eq!(t.written_offsets().last(), Some(&offset));
    assert_eq!(t.read(offset) & 0xffff, command(true));

    assert_eq!(t.relay.lock().tdisp_operations.get(), 0);
    assert_eq!(t.device.tdisp().tdi_state().await, TdispTdiState::Unlocked);
}

/// Ensures that with unattested devices allowed, a device on a host that only
/// negotiates VPCI protocol `VB` and implements no TDISP still goes through the
/// TDISP flow: probing marks it TDISP capable, and enabling MMIO with a BAR
/// placed brings the TDI to Run and unblocks DMA. The host would reject any
/// TDISP command, so neither step may need one.
#[async_test]
async fn unattested_device_on_downlevel_host_unblocks_dma(driver: DefaultDriver) {
    let t = connect_relay_with(
        &driver,
        TestHost {
            offers_tdisp: false,
            accepts_rb: false,
        },
        RelayTdisp::ProbeUnattested,
    )
    .await;

    assert_eq!(
        t.client.protocol_version(),
        vpci_protocol::ProtocolVersion::VB
    );
    assert!(t.relay.lock().tdisp_capable);

    // Place BAR0, so that enabling MMIO activates it.
    assert!(matches!(
        t.write(HeaderType00::BAR0.0, 0x1000_0000, PciConfigByteEnable::FULL),
        IoResult::Ok
    ));
    assert!(!t.validator.dma_unblocked());

    let offset = HeaderType00::STATUS_COMMAND.0;
    let activate = t.deferred_write(offset, command(true), PciConfigByteEnable::LOW_WORD);
    t.drive(activate.write_future()).await.unwrap();

    assert_eq!(t.device.tdisp().tdi_state().await, TdispTdiState::Run);
    assert_eq!(t.read(offset) & 0xffff, command(true));
    assert!(t.validator.dma_unblocked());
}

/// Reads the MMIO-enable bit through the relay.
fn mmio_enabled(relay: &TestRelay) -> bool {
    Command::from((relay.read(HeaderType00::STATUS_COMMAND.0) & 0xffff) as u16).mmio_enabled()
}

/// Reads the MMIO-enable bit straight from the host device's registers.
fn host_mmio_enabled(relay: &TestRelay) -> bool {
    let cfg = relay.cfg.lock();
    let value = cfg
        .registers
        .get(&HeaderType00::STATUS_COMMAND.0)
        .copied()
        .unwrap_or(0);
    Command::from((value & 0xffff) as u16).mmio_enabled()
}

/// A reset turns MMIO off, as closing the VPCI channel would have, and tears
/// down a TDISP device that was activated with a mapped BAR.
#[async_test]
async fn reset_turns_mmio_off(driver: DefaultDriver) {
    const BAR0_ADDRESS: u32 = 0x1000_0000;

    for tdisp_capable in [false, true] {
        let mut relay = connect_relay(&driver, tdisp_capable).await;

        // Place BAR0, so that enabling MMIO activates it.
        relay
            .write(
                HeaderType00::BAR0.0,
                BAR0_ADDRESS,
                PciConfigByteEnable::FULL,
            )
            .unwrap();
        if tdisp_capable {
            let token = relay.deferred_write(
                HeaderType00::STATUS_COMMAND.0,
                command(true),
                PciConfigByteEnable::LOW_WORD,
            );
            relay.drive(token.write_future()).await.unwrap();
        } else {
            relay
                .write(
                    HeaderType00::STATUS_COMMAND.0,
                    command(true),
                    PciConfigByteEnable::LOW_WORD,
                )
                .unwrap();
        }
        assert!(mmio_enabled(&relay), "tdisp_capable={tdisp_capable}");
        assert!(host_mmio_enabled(&relay), "tdisp_capable={tdisp_capable}");
        assert_eq!(
            relay.cfg.lock().registers.get(&HeaderType00::BAR0.0),
            Some(&BAR0_ADDRESS),
            "tdisp_capable={tdisp_capable}"
        );
        if tdisp_capable {
            assert_eq!(relay.device.tdisp().tdi_state().await, TdispTdiState::Run);
            assert!(matches!(
                relay.device.tdisp().isolation_snapshot().await,
                TdispIsolationReport::Ready { bars, .. }
                    if bars[0] == TdispResourceIsolation::Shared
            ));
        }

        relay.cfg.lock().writes.clear();
        vmcore::device_state::ChangeDeviceState::reset(relay.relay.get_mut()).await;

        assert!(!mmio_enabled(&relay), "tdisp_capable={tdisp_capable}");
        assert!(!host_mmio_enabled(&relay), "tdisp_capable={tdisp_capable}");
        assert!(
            relay
                .written_offsets()
                .contains(&HeaderType00::STATUS_COMMAND.0),
            "tdisp_capable={tdisp_capable}"
        );
        if tdisp_capable {
            assert_eq!(
                relay.device.tdisp().tdi_state().await,
                TdispTdiState::Unlocked
            );
            assert!(matches!(
                relay.device.tdisp().isolation_snapshot().await,
                TdispIsolationReport::NotReady
            ));
        }
    }
}

/// A channel close can turn MMIO off after the device was stopped and before it
/// is reset. Nothing polls a stopped device, so the reset finishes that write
/// and everything queued behind it.
#[async_test]
async fn reset_finishes_writes_issued_after_stop(driver: DefaultDriver) {
    let mut relay = connect_relay(&driver, true).await;
    let activate = relay.deferred_write(
        HeaderType00::STATUS_COMMAND.0,
        command(true),
        PciConfigByteEnable::LOW_WORD,
    );
    relay.drive(activate.write_future()).await.unwrap();
    assert!(mmio_enabled(&relay));

    vmcore::device_state::ChangeDeviceState::stop(relay.relay.get_mut()).await;
    let deactivate = relay.deferred_write(
        HeaderType00::STATUS_COMMAND.0,
        command(false),
        PciConfigByteEnable::LOW_WORD,
    );
    let scratch = relay.deferred_write(SCRATCH_OFFSET, 0xabcd_0000, PciConfigByteEnable::FULL);

    vmcore::device_state::ChangeDeviceState::reset(relay.relay.get_mut()).await;

    deactivate.write_future().await.unwrap();
    scratch.write_future().await.unwrap();
    assert!(!mmio_enabled(&relay));
    assert_ne!(relay.device.tdisp().tdi_state().await, TdispTdiState::Run);
    assert_eq!(relay.read(SCRATCH_OFFSET), 0xabcd_0000);
}

/// The guest closes the VPCI channel while the VM pauses: the close waits for
/// the device's stop, which finishes an activation, and then turns MMIO off.
/// That starts a deactivation, and nothing polls the stopped device, so the
/// close must finish without waiting for it. The deactivation runs once the
/// device runs again.
#[async_test]
async fn channel_close_finishes_while_the_device_is_stopped(driver: DefaultDriver) {
    let TestRelay {
        relay,
        device: vpci_device,
        _server,
        client: _client,
        ..
    } = connect_relay(&driver, true).await;
    let device = Arc::new(CloseableMutex::new(relay.into_inner()));
    let (_bus, mut channel) = VpciBusDevice::new(
        VpciBusConfig {
            instance_id: Guid::new_random(),
            vtom: Some(TEST_VTOM),
            vnode: None,
        },
        device.clone(),
        &mut ExternallyManagedMmioIntercepts,
        VpciInterruptMapper::new(TestVpciInterruptController::new()),
    )
    .unwrap();
    let command_mmio_enabled = |device: &CloseableMutex<RelayedVpciDevice>| {
        let mut value = 0;
        device
            .lock()
            .pci_cfg_read(
                HeaderType00::STATUS_COMMAND.0,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
            )
            .unwrap();
        Command::from((value & 0xffff) as u16).mmio_enabled()
    };

    let IoResult::Defer(activate) = device.lock().pci_cfg_write(
        HeaderType00::STATUS_COMMAND.0,
        ByteEnabledDwordWrite::new(command(true), PciConfigByteEnable::LOW_WORD),
    ) else {
        panic!("enabling MMIO did not start an activation");
    };

    // The device's state unit holds the device closed while it stops it.
    let mut owner = device.clone().close();
    let mut close = pin!(<_ as SimpleVmbusDevice>::close(&mut channel));
    assert!(futures::poll!(close.as_mut()).is_pending());
    vmcore::device_state::ChangeDeviceState::stop(&mut *owner).await;
    activate.write_future().await.unwrap();
    drop(owner);

    assert!(
        futures::poll!(close.as_mut()).is_ready(),
        "the close waited for the stopped device"
    );
    assert!(device.lock().pending.is_some());
    assert_eq!(vpci_device.tdisp().tdi_state().await, TdispTdiState::Run);

    // The device runs again and finishes the deactivation and the BAR writes
    // queued behind it.
    vmcore::device_state::ChangeDeviceState::start(&mut *device.lock());
    poll_fn(|cx| {
        let mut device = device.lock();
        device.poll_device(cx);
        if device.pending.is_none() && device.queued.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    assert!(!command_mmio_enabled(&device));
    assert_ne!(vpci_device.tdisp().tdi_state().await, TdispTdiState::Run);
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

pub mod resolver;

use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::pio::ControlPortIoIntercept;
use chipset_device::pio::PortIoIntercept;
use chipset_device::poll_device::PollDevice;
use inspect::Inspect;
use inspect::InspectMut;
use std::task::Context;
use vmcore::device_state::ChangeDeviceState;
use vmcore::vmtime::VmTimeAccess;
use watchdog_core::WatchdogServices;
use watchdog_core::platform::WatchdogPlatform;

open_enum::open_enum! {
    enum WatchdogPort: u16 {
        ADDRESS          = 0x0,
        DATA             = 0x4,
    }
}

pub struct GuestwatchdogRt {
    pio_static_wdat_port: Box<dyn ControlPortIoIntercept>,
}

#[derive(Debug, Inspect)]
pub struct GuestWatchdogState {
    watchdog_reg: u32,
}

#[derive(InspectMut)]
pub struct GuestWatchdogServices {
    // Runtime glue
    #[inspect(skip)]
    rt: GuestwatchdogRt,

    // Sub-emulators
    watchdog: WatchdogServices,

    // Volatile state
    state: GuestWatchdogState,
}

impl GuestWatchdogServices {
    pub async fn new(
        vmtime: VmTimeAccess,
        watchdog_platform: Box<dyn WatchdogPlatform>,
        pio_static_wdat_port: Box<dyn ControlPortIoIntercept>,
        is_restoring: bool,
    ) -> GuestWatchdogServices {
        GuestWatchdogServices {
            watchdog: WatchdogServices::new(
                "guest-watchdog",
                vmtime,
                watchdog_platform,
                is_restoring,
            )
            .await,
            state: GuestWatchdogState { watchdog_reg: 0 },
            rt: GuestwatchdogRt {
                pio_static_wdat_port,
            },
        }
    }

    fn read_data(&mut self, addr: u32) -> u32 {
        match WatchdogRegister(addr) {
            WatchdogRegister::WATCHDOG_RESOLUTION
            | WatchdogRegister::WATCHDOG_CONFIG
            | WatchdogRegister::WATCHDOG_COUNT => {
                let reg = bios_cmd_to_watchdog_register(WatchdogRegister(addr)).unwrap();
                match self.watchdog.read(reg) {
                    Ok(val) => val,
                    Err(err) => {
                        tracelimit::warn_ratelimited!(
                            error = &err as &dyn std::error::Error,
                            "Error while reading from watchdog device"
                        );
                        !0
                    }
                }
            }
            _ => {
                tracelimit::warn_ratelimited!(?addr, "unknown bios read");
                !0
            }
        }
    }

    fn write_data(&mut self, addr: u32, data: u32) {
        match WatchdogRegister(addr) {
            WatchdogRegister::WATCHDOG_RESOLUTION
            | WatchdogRegister::WATCHDOG_CONFIG
            | WatchdogRegister::WATCHDOG_COUNT => {
                let reg = bios_cmd_to_watchdog_register(WatchdogRegister(addr)).unwrap();
                match self.watchdog.write(reg, data) {
                    Ok(()) => (),
                    Err(err) => {
                        tracelimit::warn_ratelimited!(
                            error = &err as &dyn std::error::Error,
                            "Error while writing to watchdog device"
                        );
                    }
                }
            }
            _ => tracelimit::warn_ratelimited!(addr, data, "unknown bios write"),
        }
    }
}

fn bios_cmd_to_watchdog_register(cmd: WatchdogRegister) -> Option<watchdog_core::Register> {
    let res = match cmd {
        WatchdogRegister::WATCHDOG_RESOLUTION => watchdog_core::Register::Resolution,
        WatchdogRegister::WATCHDOG_CONFIG => watchdog_core::Register::Config,
        WatchdogRegister::WATCHDOG_COUNT => watchdog_core::Register::Count,
        _ => return None,
    };
    Some(res)
}

impl PollDevice for GuestWatchdogServices {
    fn poll_device(&mut self, cx: &mut Context<'_>) {
        self.watchdog.poll(cx);
    }
}

impl ChangeDeviceState for GuestWatchdogServices {
    fn start(&mut self) {}

    async fn stop(&mut self) {
        self.watchdog.finish_timeout_action().await;
    }

    async fn reset(&mut self) {
        self.watchdog.reset();
        self.state.watchdog_reg = 0;
    }
}

impl ChipsetDevice for GuestWatchdogServices {
    fn supports_pio(&mut self) -> Option<&mut dyn PortIoIntercept> {
        Some(self)
    }

    fn supports_poll_device(&mut self) -> Option<&mut dyn PollDevice> {
        Some(self)
    }
}

impl PortIoIntercept for GuestWatchdogServices {
    fn io_read(&mut self, io_port: u16, data: &mut [u8]) -> IoResult {
        if data.len() != 4 {
            return IoResult::Err(IoError::InvalidAccessSize);
        }

        if let Some(offset) = self.rt.pio_static_wdat_port.offset_of(io_port) {
            let v = match WatchdogPort(offset) {
                WatchdogPort::ADDRESS => self.state.watchdog_reg,
                WatchdogPort::DATA => self.read_data(self.state.watchdog_reg),
                _ => return IoResult::Err(IoError::InvalidRegister),
            };

            data.copy_from_slice(&v.to_ne_bytes());
            return IoResult::Ok;
        }
        IoResult::Err(IoError::InvalidRegister)
    }

    fn io_write(&mut self, io_port: u16, data: &[u8]) -> IoResult {
        if data.len() != 4 {
            return IoResult::Err(IoError::InvalidAccessSize);
        }

        if let Some(offset) = self.rt.pio_static_wdat_port.offset_of(io_port) {
            let v = u32::from_ne_bytes(data.try_into().unwrap());
            match WatchdogPort(offset) {
                WatchdogPort::ADDRESS => self.state.watchdog_reg = v,
                WatchdogPort::DATA => self.write_data(self.state.watchdog_reg, v),
                _ => return IoResult::Err(IoError::InvalidRegister),
            };
            return IoResult::Ok;
        }
        IoResult::Err(IoError::InvalidRegister)
    }
}

open_enum::open_enum! {
    pub enum WatchdogRegister: u32 {
        WATCHDOG_CONFIG              = 0x27,
        WATCHDOG_RESOLUTION          = 0x28,
        WATCHDOG_COUNT               = 0x29,
    }
}

mod save_restore {
    use super::*;
    use vmcore::save_restore::RestoreError;
    use vmcore::save_restore::SaveError;
    use vmcore::save_restore::SaveRestore;

    mod state {
        use mesh::payload::Protobuf;
        use vmcore::save_restore::SaveRestore;
        use vmcore::save_restore::SavedStateRoot;

        #[derive(Protobuf, SavedStateRoot)]
        #[mesh(package = "chipset.watchdog.guest")]
        pub struct SavedState {
            #[mesh(1)]
            pub watchdog_reg: u32,
            #[mesh(2)]
            pub inner: <watchdog_core::WatchdogServices as SaveRestore>::SavedState,
        }
    }

    impl SaveRestore for GuestWatchdogServices {
        type SavedState = state::SavedState;

        fn save(&mut self) -> Result<Self::SavedState, SaveError> {
            let GuestWatchdogState { watchdog_reg } = self.state;
            let saved_state = state::SavedState {
                watchdog_reg,
                inner: self.watchdog.save()?,
            };

            Ok(saved_state)
        }

        fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
            let state::SavedState {
                watchdog_reg,
                inner,
            } = state;
            self.state = GuestWatchdogState { watchdog_reg };
            self.watchdog.restore(inner)?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::GuestWatchdogServices;
    use super::WatchdogPort;
    use super::WatchdogRegister;
    use chipset_device::ChipsetDevice;
    use chipset_device::io::IoError;
    use chipset_device::io::IoResult;
    use chipset_device::pio::ControlPortIoIntercept;
    use chipset_device::pio::PortIoIntercept;
    use chipset_device::poll_device::PollDevice;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use std::future::Future;
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::task::Context;
    use std::task::Waker;
    use test_with_tracing::test;
    use vmcore::device_state::ChangeDeviceState;
    use vmcore::save_restore::SaveRestore;
    use vmcore::vmtime::SavedState as VmTimeSavedState;
    use vmcore::vmtime::VmTime;
    use vmcore::vmtime::VmTimeKeeper;
    use watchdog_core::platform::WatchdogCallback;
    use watchdog_core::platform::WatchdogPlatform;

    /// A platform whose timeout action waits for a permit.
    struct GatedPlatform {
        permit: mesh::Receiver<()>,
        completed: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl WatchdogPlatform for GatedPlatform {
        async fn on_timeout(&mut self) {
            self.permit.recv().await.unwrap();
            self.completed.fetch_add(1, Ordering::SeqCst);
        }

        async fn read_and_clear_boot_status(&mut self) -> bool {
            false
        }

        fn add_callback(&mut self, _callback: Box<dyn WatchdogCallback>) {}
    }

    struct TestPorts(Option<u16>);

    impl ControlPortIoIntercept for TestPorts {
        fn region_name(&self) -> &str {
            "watchdog-test"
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
            8
        }

        fn offset_of(&self, addr: u16) -> Option<u16> {
            let offset = addr.checked_sub(self.0?)?;
            (offset < self.len()).then_some(offset)
        }
    }

    async fn new_device(
        driver: &DefaultDriver,
        platform: Box<dyn WatchdogPlatform>,
        is_restoring: bool,
    ) -> (GuestWatchdogServices, VmTimeKeeper) {
        let keeper = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
        let vmtime = keeper.builder().build(driver).await.unwrap();
        let device = GuestWatchdogServices::new(
            vmtime.access("guest-watchdog"),
            platform,
            Box::new(TestPorts(Some(0x1000))),
            is_restoring,
        )
        .await;
        (device, keeper)
    }

    fn write_register(device: &mut GuestWatchdogServices, reg: WatchdogRegister, value: u32) {
        device.io_write(0x1000, &reg.0.to_ne_bytes()).unwrap();
        device.io_write(0x1004, &value.to_ne_bytes()).unwrap();
    }

    fn read_register(device: &mut GuestWatchdogServices, reg: WatchdogRegister) -> u32 {
        device.io_write(0x1000, &reg.0.to_ne_bytes()).unwrap();
        let mut data = [0; 4];
        device.io_read(0x1004, &mut data).unwrap();
        u32::from_ne_bytes(data)
    }

    async fn advance_to(keeper: &mut VmTimeKeeper, secs: u64) {
        keeper
            .restore(VmTimeSavedState::from_vmtime(VmTime::from_100ns(
                secs * 10_000_000,
            )))
            .await;
    }

    #[async_test]
    async fn stopped_timeout_restores_without_replay_and_can_be_rearmed(driver: DefaultDriver) {
        let (permit, permit_recv) = mesh::channel();
        let completed = Arc::new(AtomicUsize::new(0));
        let (mut device, mut keeper) = new_device(
            &driver,
            Box::new(GatedPlatform {
                permit: permit_recv,
                completed: completed.clone(),
            }),
            false,
        )
        .await;
        device.start();
        write_register(&mut device, WatchdogRegister::WATCHDOG_COUNT, 3);
        write_register(&mut device, WatchdogRegister::WATCHDOG_CONFIG, 0b11);
        advance_to(&mut keeper, 4).await;
        device.poll_device(&mut Context::from_waker(Waker::noop()));
        assert_eq!(
            read_register(&mut device, WatchdogRegister::WATCHDOG_CONFIG) & 0b11,
            0
        );
        assert_eq!(completed.load(Ordering::SeqCst), 0);

        {
            let mut stop = pin!(device.stop());
            assert!(
                stop.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert_eq!(completed.load(Ordering::SeqCst), 0);
            permit.send(());
            stop.await;
        }
        assert_eq!(completed.load(Ordering::SeqCst), 1);
        let saved = device.save().unwrap();
        device.reset().await;
        assert_eq!(
            read_register(&mut device, WatchdogRegister::WATCHDOG_CONFIG) & 0b11,
            0
        );
        drop(device);
        drop(keeper);

        let (permit, permit_recv) = mesh::channel();
        let (mut restored, mut keeper) = new_device(
            &driver,
            Box::new(GatedPlatform {
                permit: permit_recv,
                completed: completed.clone(),
            }),
            true,
        )
        .await;
        restored.restore(saved).unwrap();
        restored.start();
        advance_to(&mut keeper, 20).await;
        restored.poll_device(&mut Context::from_waker(Waker::noop()));
        assert_eq!(completed.load(Ordering::SeqCst), 1);
        assert_eq!(
            read_register(&mut restored, WatchdogRegister::WATCHDOG_CONFIG) & 0b11,
            0
        );
        assert_eq!(
            read_register(&mut restored, WatchdogRegister::WATCHDOG_COUNT),
            3
        );

        permit.send(());
        write_register(&mut restored, WatchdogRegister::WATCHDOG_CONFIG, 0b11);
        assert_eq!(
            read_register(&mut restored, WatchdogRegister::WATCHDOG_COUNT),
            3
        );
        advance_to(&mut keeper, 22).await;
        restored.poll_device(&mut Context::from_waker(Waker::noop()));
        assert_eq!(completed.load(Ordering::SeqCst), 1);
        assert_eq!(
            read_register(&mut restored, WatchdogRegister::WATCHDOG_CONFIG) & 0b11,
            0b11
        );
        advance_to(&mut keeper, 24).await;
        restored.poll_device(&mut Context::from_waker(Waker::noop()));
        assert_eq!(completed.load(Ordering::SeqCst), 2);
        assert_eq!(
            read_register(&mut restored, WatchdogRegister::WATCHDOG_CONFIG) & 0b11,
            0
        );
        advance_to(&mut keeper, 40).await;
        restored.poll_device(&mut Context::from_waker(Waker::noop()));
        assert_eq!(completed.load(Ordering::SeqCst), 2);
        restored.stop().await;
    }

    const TEST_BASE_PORT: u16 = 0x1000;
    const ADDRESS_PORT: u16 = TEST_BASE_PORT + WatchdogPort::ADDRESS.0;
    const DATA_PORT: u16 = TEST_BASE_PORT + WatchdogPort::DATA.0;
    const SENTINEL_BYTE: u8 = 0xa5;
    const INVALID_ACCESS_SIZES: &[usize] = &[0, 1, 2, 3, 5, 8];
    const UNMAPPED_PORTS: &[u16] = &[
        0x0fff, 0x1001, 0x1002, 0x1003, 0x1005, 0x1006, 0x1007, 0x1008,
    ];
    const INITIAL_COUNT: u32 = 17;
    const UPDATED_COUNT: u32 = 23;
    const SAVED_COUNT: u32 = 19;
    const OVERWRITTEN_COUNT: u32 = 70;
    const REJECTED_WRITE_VALUE: u32 = 99;
    const RESOLUTION_ONE_SEC: u32 = 1;
    const UNSUPPORTED_CONFIG_BITS: u32 = 0x8000_0003;
    const ENABLE_AND_STOP_BITS: u32 = 0b11;
    const TIMEOUT_SECS: u32 = 3;
    const REJECTED_WRITE_CASES: &[(WatchdogRegister, u32, u32)] = &[
        (
            WatchdogRegister::WATCHDOG_RESOLUTION,
            REJECTED_WRITE_VALUE,
            RESOLUTION_ONE_SEC,
        ),
        (
            WatchdogRegister::WATCHDOG_CONFIG,
            UNSUPPORTED_CONFIG_BITS,
            0,
        ),
        (WatchdogRegister(u32::MAX), REJECTED_WRITE_VALUE, u32::MAX),
    ];

    async fn new_gated_device(
        driver: &DefaultDriver,
    ) -> (
        GuestWatchdogServices,
        VmTimeKeeper,
        mesh::Sender<()>,
        Arc<AtomicUsize>,
    ) {
        let (permit, receiver) = mesh::channel();
        let completed = Arc::new(AtomicUsize::new(0));
        let platform = Box::new(GatedPlatform {
            permit: receiver,
            completed: completed.clone(),
        });
        let (device, keeper) = new_device(driver, platform, false).await;
        (device, keeper, permit, completed)
    }

    fn read_port_u32(device: &mut GuestWatchdogServices, port: u16) -> u32 {
        let mut data = [0; 4];
        device.io_read(port, &mut data).unwrap();
        u32::from_ne_bytes(data)
    }

    fn assert_port_rejected(
        device: &mut GuestWatchdogServices,
        port: u16,
        size: usize,
        expected: IoError,
    ) {
        let mut data = vec![SENTINEL_BYTE; size];
        let want = std::mem::discriminant(&expected);
        assert!(matches!(
            device.io_read(port, &mut data),
            IoResult::Err(err) if std::mem::discriminant(&err) == want
        ));
        assert_eq!(data, vec![SENTINEL_BYTE; size]);
        assert!(matches!(
            device.io_write(port, &data),
            IoResult::Err(err) if std::mem::discriminant(&err) == want
        ));
    }

    fn write_pio_reg(
        pio: &mut dyn PortIoIntercept,
        addr_port: u16,
        data_port: u16,
        reg: WatchdogRegister,
        value: u32,
    ) {
        pio.io_write(addr_port, &reg.0.to_ne_bytes()).unwrap();
        pio.io_write(data_port, &value.to_ne_bytes()).unwrap();
    }

    fn poll_chipset(device: &mut GuestWatchdogServices) {
        device
            .supports_poll_device()
            .unwrap()
            .poll_device(&mut Context::from_waker(Waker::noop()));
    }

    // Test: Access watchdog ports with unsupported widths and unmapped offsets.
    // Expected: Reads leave buffers unchanged and rejected writes preserve the
    //           selected register and its countdown.
    #[async_test]
    async fn invalid_port_accesses_preserve_guest_state(driver: DefaultDriver) {
        let (mut device, _keeper, _permit, _completed) = new_gated_device(&driver).await;
        write_register(&mut device, WatchdogRegister::WATCHDOG_COUNT, INITIAL_COUNT);
        for &size in INVALID_ACCESS_SIZES {
            for port in [ADDRESS_PORT, DATA_PORT] {
                assert_port_rejected(&mut device, port, size, IoError::InvalidAccessSize);
            }
        }
        for &port in UNMAPPED_PORTS {
            assert_port_rejected(&mut device, port, 4, IoError::InvalidRegister);
        }
        assert_eq!(
            read_port_u32(&mut device, ADDRESS_PORT),
            WatchdogRegister::WATCHDOG_COUNT.0
        );
        assert_eq!(
            read_register(&mut device, WatchdogRegister::WATCHDOG_COUNT),
            INITIAL_COUNT
        );
    }

    // Test: Write read-only resolution, unsupported config bits, and an unknown
    //       watchdog selector before accessing valid registers again.
    // Expected: Invalid operations do not change valid register values; unknown
    //           reads return the protocol's all-ones sentinel.
    #[async_test]
    async fn rejected_register_writes_leave_valid_registers_usable(driver: DefaultDriver) {
        let (mut device, _keeper, _permit, _completed) = new_gated_device(&driver).await;
        write_register(&mut device, WatchdogRegister::WATCHDOG_COUNT, INITIAL_COUNT);
        for &(reg, value, expected) in REJECTED_WRITE_CASES {
            write_register(&mut device, reg, value);
            assert_eq!(read_register(&mut device, reg), expected);
        }
        assert_eq!(
            read_register(&mut device, WatchdogRegister::WATCHDOG_COUNT),
            INITIAL_COUNT
        );
        write_register(&mut device, WatchdogRegister::WATCHDOG_COUNT, UPDATED_COUNT);
        assert_eq!(
            read_register(&mut device, WatchdogRegister::WATCHDOG_COUNT),
            UPDATED_COUNT
        );
    }

    // Test: Save a selected countdown, overwrite it, reset, and restore state.
    // Expected: Reset clears the selector, while restore recovers both the
    //           selected address and the saved countdown via guest port reads.
    #[async_test]
    async fn reset_and_restore_preserve_the_saved_register_selection(driver: DefaultDriver) {
        let (mut device, _keeper, _permit, _completed) = new_gated_device(&driver).await;
        write_register(&mut device, WatchdogRegister::WATCHDOG_COUNT, SAVED_COUNT);
        let saved = device.save().unwrap();
        write_register(
            &mut device,
            WatchdogRegister::WATCHDOG_COUNT,
            OVERWRITTEN_COUNT,
        );
        read_register(&mut device, WatchdogRegister::WATCHDOG_RESOLUTION);
        device.reset().await;
        assert_eq!(read_port_u32(&mut device, ADDRESS_PORT), 0);

        device.restore(saved).unwrap();
        assert_eq!(
            read_port_u32(&mut device, ADDRESS_PORT),
            WatchdogRegister::WATCHDOG_COUNT.0
        );
        assert_eq!(read_port_u32(&mut device, DATA_PORT), SAVED_COUNT);
    }

    // Test: Arm the watchdog through its advertised chipset port interface and
    //       dispatch its deadline through the advertised polling interface.
    // Expected: The platform timeout action runs once after, and not before,
    //           the guest-programmed deadline.
    #[async_test]
    async fn chipset_interfaces_deliver_the_guest_programmed_timeout(driver: DefaultDriver) {
        let (mut device, mut keeper, permit, completed) = new_gated_device(&driver).await;
        let pio = device.supports_pio().unwrap();
        write_pio_reg(
            pio,
            ADDRESS_PORT,
            DATA_PORT,
            WatchdogRegister::WATCHDOG_COUNT,
            TIMEOUT_SECS,
        );
        write_pio_reg(
            pio,
            ADDRESS_PORT,
            DATA_PORT,
            WatchdogRegister::WATCHDOG_CONFIG,
            ENABLE_AND_STOP_BITS,
        );
        permit.send(());
        advance_to(&mut keeper, 2).await;
        poll_chipset(&mut device);
        assert_eq!(completed.load(Ordering::SeqCst), 0);
        advance_to(&mut keeper, 4).await;
        poll_chipset(&mut device);
        assert_eq!(completed.load(Ordering::SeqCst), 1);
        permit.send(());
        advance_to(&mut keeper, 10).await;
        poll_chipset(&mut device);
        assert_eq!(completed.load(Ordering::SeqCst), 1);
    }
}

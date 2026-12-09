// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Chipset adapters for the IPMI KCS PIO and MMIO interfaces.

use crate::IpmiKcs;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::io::deferred::DeferredRunner;
use chipset_device::mmio::MmioIntercept;
use chipset_device::pio::PortIoIntercept;
use chipset_device::poll_device::PollDevice;
use chipset_resources::ipmi_kcs::IPMI_KCS_DATA_PORT;
use chipset_resources::ipmi_kcs::IPMI_KCS_MMIO_BASE_ADDRESS_AARCH64;
use chipset_resources::ipmi_kcs::IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64;
use chipset_resources::ipmi_kcs::IPMI_KCS_MMIO_REGION_SIZE_AARCH64;
use chipset_resources::ipmi_kcs::IPMI_KCS_MMIO_STATUS_COMMAND_ADDRESS_AARCH64;
use chipset_resources::ipmi_kcs::IPMI_KCS_STATUS_COMMAND_PORT;
use inspect::InspectMut;
use std::ops::RangeInclusive;
use vmcore::device_state::ChangeDeviceState;
use vmcore::save_restore::AsyncSaveRestore;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;

const PIO_REGIONS: [(&str, RangeInclusive<u16>); 1] = [(
    "ipmi-kcs",
    IPMI_KCS_DATA_PORT..=IPMI_KCS_STATUS_COMMAND_PORT,
)];
const MMIO_REGIONS: [(&str, RangeInclusive<u64>); 1] = [(
    "ipmi-kcs",
    IPMI_KCS_MMIO_BASE_ADDRESS_AARCH64
        ..=IPMI_KCS_MMIO_BASE_ADDRESS_AARCH64 + IPMI_KCS_MMIO_REGION_SIZE_AARCH64 - 1,
)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Pio,
    Mmio,
}

/// Transport adapter for a virtual IPMI KCS interface.
#[derive(InspectMut)]
#[inspect(transparent)]
pub struct IpmiKcsDevice {
    #[inspect(mut)]
    core: DeferredRunner<IpmiKcs>,
    #[inspect(skip)]
    transport: Transport,
}

impl IpmiKcsDevice {
    /// Creates an AMD64 port-I/O device around the transport-independent KCS core.
    pub fn new_pio(core: IpmiKcs) -> Self {
        Self {
            core: DeferredRunner::new(core),
            transport: Transport::Pio,
        }
    }

    /// Creates an ARM64 MMIO device around the transport-independent KCS core.
    pub fn new_mmio(core: IpmiKcs) -> Self {
        Self {
            core: DeferredRunner::new(core),
            transport: Transport::Mmio,
        }
    }
}

impl ChangeDeviceState for IpmiKcsDevice {
    fn start(&mut self) {}

    async fn stop(&mut self) {
        self.core.finish().await;
    }

    async fn reset(&mut self) {
        self.core.finish().await.reset();
    }
}

impl ChipsetDevice for IpmiKcsDevice {
    fn supports_pio(&mut self) -> Option<&mut dyn PortIoIntercept> {
        match self.transport {
            Transport::Pio => Some(self),
            Transport::Mmio => None,
        }
    }

    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        match self.transport {
            Transport::Pio => None,
            Transport::Mmio => Some(self),
        }
    }

    fn supports_poll_device(&mut self) -> Option<&mut dyn PollDevice> {
        Some(self)
    }
}

impl PollDevice for IpmiKcsDevice {
    fn poll_device(&mut self, cx: &mut std::task::Context<'_>) {
        self.core.poll(cx);
    }
}

impl PortIoIntercept for IpmiKcsDevice {
    fn io_read(&mut self, io_port: u16, data: &mut [u8]) -> IoResult {
        if data.len() != 1 {
            return IoResult::Err(IoError::InvalidAccessSize);
        }

        self.core
            .try_run_read(data, move |mut core, mut buf| async move {
                buf[0] = match io_port {
                    IPMI_KCS_DATA_PORT => core.read_data(),
                    IPMI_KCS_STATUS_COMMAND_PORT => core.read_status().into_bits(),
                    _ => return (core, Err(IoError::InvalidRegister)),
                };
                (core, Ok(buf))
            })
    }

    fn io_write(&mut self, io_port: u16, data: &[u8]) -> IoResult {
        let &[value] = data else {
            return IoResult::Err(IoError::InvalidAccessSize);
        };

        self.core.try_run_write(move |mut core| async move {
            match io_port {
                IPMI_KCS_DATA_PORT => core.write_data(value).await,
                IPMI_KCS_STATUS_COMMAND_PORT => core.write_command(value),
                _ => return (core, Err(IoError::InvalidRegister)),
            }
            (core, Ok(()))
        })
    }

    fn get_static_regions(&mut self) -> &[(&str, RangeInclusive<u16>)] {
        &PIO_REGIONS
    }
}

impl MmioIntercept for IpmiKcsDevice {
    fn mmio_read(&mut self, address: u64, data: &mut [u8]) -> IoResult {
        if data.len() != 1 {
            return IoResult::Err(IoError::InvalidAccessSize);
        }

        self.core
            .try_run_read(data, move |mut core, mut buf| async move {
                buf[0] = match address {
                    IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64 => core.read_data(),
                    IPMI_KCS_MMIO_STATUS_COMMAND_ADDRESS_AARCH64 => core.read_status().into_bits(),
                    _ => return (core, Err(IoError::InvalidRegister)),
                };
                (core, Ok(buf))
            })
    }

    fn mmio_write(&mut self, address: u64, data: &[u8]) -> IoResult {
        let &[value] = data else {
            return IoResult::Err(IoError::InvalidAccessSize);
        };

        self.core.try_run_write(move |mut core| async move {
            match address {
                IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64 => core.write_data(value).await,
                IPMI_KCS_MMIO_STATUS_COMMAND_ADDRESS_AARCH64 => core.write_command(value),
                _ => return (core, Err(IoError::InvalidRegister)),
            }
            (core, Ok(()))
        })
    }

    fn get_static_regions(&mut self) -> &[(&str, RangeInclusive<u64>)] {
        &MMIO_REGIONS
    }
}

impl AsyncSaveRestore for IpmiKcsDevice {
    type SavedState = <IpmiKcs as SaveRestore>::SavedState;

    async fn save(&mut self) -> Result<Self::SavedState, SaveError> {
        SaveRestore::save(self.core.finish().await)
    }

    async fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
        SaveRestore::restore(self.core.finish().await, state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KCS_COMMAND_WRITE_END;
    use crate::KCS_COMMAND_WRITE_START;
    use crate::KCS_DATA_READ_NEXT;
    use crate::KcsState;
    use crate::KcsStatus;
    use crate::WallClock;
    use ipmi_protocol::COMMAND_GET_DEVICE_ID;
    use ipmi_protocol::NETFN_APPLICATION;
    use std::sync::Arc;
    use std::sync::atomic::AtomicI64;
    use std::sync::atomic::Ordering;
    use test_with_tracing::test;

    #[derive(Clone)]
    struct FakeClock(Arc<AtomicI64>);

    impl FakeClock {
        fn new(seconds: i64) -> Self {
            Self(Arc::new(AtomicI64::new(seconds)))
        }
    }

    #[async_trait::async_trait]
    impl WallClock for FakeClock {
        async fn unix_seconds(&mut self) -> i64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    fn device() -> IpmiKcsDevice {
        IpmiKcsDevice::new_pio(IpmiKcs::new(Box::new(FakeClock::new(100))))
    }

    fn mmio_device() -> IpmiKcsDevice {
        IpmiKcsDevice::new_mmio(IpmiKcs::new(Box::new(FakeClock::new(100))))
    }

    fn read(device: &mut IpmiKcsDevice, port: u16) -> u8 {
        let mut data = [0];
        device.io_read(port, &mut data).unwrap();
        data[0]
    }

    fn write(device: &mut IpmiKcsDevice, port: u16, value: u8) {
        device.io_write(port, &[value]).unwrap();
    }

    fn transact(device: &mut IpmiKcsDevice, request: &[u8]) -> Vec<u8> {
        write(
            device,
            IPMI_KCS_STATUS_COMMAND_PORT,
            KCS_COMMAND_WRITE_START,
        );
        assert_eq!(read(device, IPMI_KCS_DATA_PORT), 0);

        for byte in &request[..request.len() - 1] {
            write(device, IPMI_KCS_DATA_PORT, *byte);
            assert_eq!(read(device, IPMI_KCS_DATA_PORT), 0);
        }

        write(device, IPMI_KCS_STATUS_COMMAND_PORT, KCS_COMMAND_WRITE_END);
        assert_eq!(read(device, IPMI_KCS_DATA_PORT), 0);
        write(device, IPMI_KCS_DATA_PORT, request[request.len() - 1]);

        let mut response = Vec::new();
        while KcsStatus::from(read(device, IPMI_KCS_STATUS_COMMAND_PORT)).state() == KcsState::READ
        {
            response.push(read(device, IPMI_KCS_DATA_PORT));
            write(device, IPMI_KCS_DATA_PORT, KCS_DATA_READ_NEXT);
        }
        assert_eq!(
            KcsStatus::from(read(device, IPMI_KCS_STATUS_COMMAND_PORT)).state(),
            KcsState::IDLE
        );
        assert_eq!(read(device, IPMI_KCS_DATA_PORT), 0);
        response
    }

    #[test]
    fn pio_device_maps_ports_and_dispatches() {
        let mut device = device();
        assert!(device.supports_pio().is_some());
        assert!(device.supports_mmio().is_none());
        assert_eq!(
            PortIoIntercept::get_static_regions(&mut device),
            &[(
                "ipmi-kcs",
                IPMI_KCS_DATA_PORT..=IPMI_KCS_STATUS_COMMAND_PORT
            )]
        );

        assert!(matches!(
            device.io_read(IPMI_KCS_DATA_PORT, &mut [0; 2]),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
        assert!(matches!(
            device.io_write(IPMI_KCS_DATA_PORT, &[0; 2]),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
        assert!(matches!(
            device.io_read(IPMI_KCS_DATA_PORT - 1, &mut [0]),
            IoResult::Err(IoError::InvalidRegister)
        ));
        assert!(matches!(
            device.io_write(IPMI_KCS_STATUS_COMMAND_PORT + 1, &[0]),
            IoResult::Err(IoError::InvalidRegister)
        ));

        let response = transact(
            &mut device,
            &[NETFN_APPLICATION << 2, COMMAND_GET_DEVICE_ID],
        );

        assert_eq!(
            response,
            [
                (NETFN_APPLICATION << 2) | 0x04,
                COMMAND_GET_DEVICE_ID,
                0x00,
                0x20,
                0x01,
                0x02,
                0x00,
                0x02,
                0x04,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
            ]
        );
    }

    #[test]
    fn mmio_device_maps_region_and_dispatches() {
        let mut device = mmio_device();
        assert!(device.supports_pio().is_none());
        assert!(device.supports_mmio().is_some());
        assert_eq!(
            MmioIntercept::get_static_regions(&mut device),
            &[(
                "ipmi-kcs",
                IPMI_KCS_MMIO_BASE_ADDRESS_AARCH64
                    ..=IPMI_KCS_MMIO_BASE_ADDRESS_AARCH64 + IPMI_KCS_MMIO_REGION_SIZE_AARCH64 - 1
            )]
        );

        assert!(matches!(
            device.mmio_read(IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64, &mut [0; 4]),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
        assert!(matches!(
            device.mmio_write(IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64, &[0; 4]),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
        assert!(matches!(
            device.mmio_read(IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64 + 1, &mut [0]),
            IoResult::Err(IoError::InvalidRegister)
        ));
        assert!(matches!(
            device.mmio_write(IPMI_KCS_MMIO_STATUS_COMMAND_ADDRESS_AARCH64 + 1, &[0]),
            IoResult::Err(IoError::InvalidRegister)
        ));

        device
            .mmio_write(
                IPMI_KCS_MMIO_STATUS_COMMAND_ADDRESS_AARCH64,
                &[KCS_COMMAND_WRITE_START],
            )
            .unwrap();
        let mut value = [0];
        device
            .mmio_read(IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64, &mut value)
            .unwrap();
        assert_eq!(value[0], 0);

        device
            .mmio_write(
                IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64,
                &[NETFN_APPLICATION << 2],
            )
            .unwrap();
        device
            .mmio_read(IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64, &mut value)
            .unwrap();
        assert_eq!(value[0], 0);

        device
            .mmio_write(
                IPMI_KCS_MMIO_STATUS_COMMAND_ADDRESS_AARCH64,
                &[KCS_COMMAND_WRITE_END],
            )
            .unwrap();
        device
            .mmio_read(IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64, &mut value)
            .unwrap();
        assert_eq!(value[0], 0);
        device
            .mmio_write(IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64, &[COMMAND_GET_DEVICE_ID])
            .unwrap();

        let mut response = Vec::new();
        loop {
            device
                .mmio_read(IPMI_KCS_MMIO_STATUS_COMMAND_ADDRESS_AARCH64, &mut value)
                .unwrap();
            if KcsStatus::from(value[0]).state() != KcsState::READ {
                break;
            }
            device
                .mmio_read(IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64, &mut value)
                .unwrap();
            response.push(value[0]);
            device
                .mmio_write(IPMI_KCS_MMIO_DATA_ADDRESS_AARCH64, &[KCS_DATA_READ_NEXT])
                .unwrap();
        }

        assert_eq!(response[0], (NETFN_APPLICATION << 2) | 0x04);
        assert_eq!(response[1], COMMAND_GET_DEVICE_ID);
        assert_eq!(response[2], 0x00);
    }

    struct GatedClock {
        seconds: i64,
        permits: mesh::Receiver<()>,
    }

    #[async_trait::async_trait]
    impl WallClock for GatedClock {
        async fn unix_seconds(&mut self) -> i64 {
            self.permits.recv().await.unwrap();
            self.seconds
        }
    }

    #[pal_async::async_test]
    async fn sel_time_defers_queues_followup_and_finishes_on_stop() {
        use ipmi_protocol::COMMAND_GET_SEL_TIME;
        use ipmi_protocol::NETFN_STORAGE;
        use std::future::Future;
        use std::task::Context;
        use std::task::Waker;

        let (permits, permits_recv) = mesh::channel();
        let mut device = IpmiKcsDevice::new_pio(IpmiKcs::new(Box::new(GatedClock {
            seconds: 0x1234_5678,
            permits: permits_recv,
        })));
        device.poll_device(&mut Context::from_waker(Waker::noop()));

        write(
            &mut device,
            IPMI_KCS_STATUS_COMMAND_PORT,
            KCS_COMMAND_WRITE_START,
        );
        assert_eq!(read(&mut device, IPMI_KCS_DATA_PORT), 0);
        write(&mut device, IPMI_KCS_DATA_PORT, NETFN_STORAGE << 2);
        assert_eq!(read(&mut device, IPMI_KCS_DATA_PORT), 0);
        write(
            &mut device,
            IPMI_KCS_STATUS_COMMAND_PORT,
            KCS_COMMAND_WRITE_END,
        );
        assert_eq!(read(&mut device, IPMI_KCS_DATA_PORT), 0);

        let IoResult::Defer(mut write_tok) =
            device.io_write(IPMI_KCS_DATA_PORT, &[COMMAND_GET_SEL_TIME])
        else {
            panic!("expected GET_SEL_TIME write to defer");
        };
        let mut status_buf = [0u8; 1];
        let IoResult::Defer(mut status_tok) =
            device.io_read(IPMI_KCS_STATUS_COMMAND_PORT, &mut status_buf)
        else {
            panic!("expected queued status read to defer");
        };

        let mut stop = Box::pin(device.stop());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(stop.as_mut().poll(&mut cx).is_pending());
        assert!(write_tok.poll_write(&mut cx).is_pending());
        assert!(status_tok.poll_read(&mut cx, &mut status_buf).is_pending());

        permits.send(());
        stop.await;
        write_tok.write_future().await.unwrap();
        status_tok.read_future(&mut status_buf).await.unwrap();
        assert_eq!(KcsStatus::from(status_buf[0]).state(), KcsState::READ);
    }
}

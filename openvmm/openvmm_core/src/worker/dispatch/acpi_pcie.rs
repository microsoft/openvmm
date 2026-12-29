// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use acpi::ssdt::PcieHotplugSlot;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::mmio::MmioIntercept;
use closeable_mutex::CloseableMutex;
use inspect::InspectMut;
use mesh::error::RemoteError;
use mesh::rpc::FailableRpc;
use nvme_resources::NvmeFaultControllerHandle;
use pcie::root::GenericPcieRootComplex;
use std::ops::RangeInclusive;
use std::sync::Arc;
use vm_resource::ResourceId;
use vmcore::device_state::ChangeDeviceState;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;
use vmotherboard::MmioRevoker;

pub(super) type EjectCompletion = (u32, FailableRpc<(), ()>);

#[cfg(guest_arch = "x86_64")]
pub(super) fn ioapic_gsis(power_button_gsi: Option<u32>) -> impl Iterator<Item = u32> {
    // Leave ISA interrupts and the PCI and virtio MMIO lines 16 and 17 alone.
    (18..u32::from(chipset_resources::ioapic::IOAPIC_NUM_ENTRIES))
        .filter(move |&gsi| Some(gsi) != power_button_gsi)
}

pub(super) fn validate_endpoint(resource_id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        resource_id != NvmeFaultControllerHandle::ID,
        "Fault injection NVMe is not supported on ACPI PCIe slots because eject cannot wait for its teardown"
    );
    Ok(())
}

pub(super) struct AcpiPcieHotplug {
    pub port: String,
    pub slot: PcieHotplugSlot,
    pub device: Arc<CloseableMutex<AcpiPcieEventDevice>>,
}

#[derive(InspectMut)]
pub(super) struct AcpiPcieEventDevice {
    #[inspect(skip)]
    root: Arc<CloseableMutex<GenericPcieRootComplex>>,
    port_devfn: u8,
    slot_index: u32,
    #[inspect(skip)]
    registers: [(&'static str, RangeInclusive<u64>); 1],
    interrupt: LineInterrupt,
    events: u32,
    supports_forced_removal: bool,
    #[inspect(skip)]
    pending_eject: Option<FailableRpc<(), ()>>,
    #[inspect(skip)]
    endpoint: Option<MmioRevoker>,
    #[inspect(skip)]
    ejected: mesh::Sender<EjectCompletion>,
}

impl AcpiPcieEventDevice {
    pub fn new(
        root: Arc<CloseableMutex<GenericPcieRootComplex>>,
        slot: PcieHotplugSlot,
        interrupt: LineInterrupt,
        ejected: mesh::Sender<EjectCompletion>,
    ) -> Self {
        let base = u64::from(slot.mmio_base);
        Self {
            root,
            port_devfn: slot.port_devfn,
            slot_index: slot.index,
            registers: [(
                "registers",
                base..=base + u64::from(PcieHotplugSlot::REGISTER_LEN) - 1,
            )],
            interrupt,
            events: 0,
            supports_forced_removal: false,
            pending_eject: None,
            endpoint: None,
            ejected,
        }
    }

    pub fn attach(
        &mut self,
        endpoint: Box<dyn pci_bus::GenericPciBusDevice>,
        mmio: MmioRevoker,
        supports_forced_removal: bool,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(self.endpoint.is_none(), "ACPI PCIe slot is occupied");
        self.root
            .lock()
            .add_pcie_device(self.port_devfn, "hotplug-device", endpoint)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        self.endpoint = Some(mmio);
        self.supports_forced_removal = supports_forced_removal;
        self.set_events(PcieHotplugSlot::BUS_CHECK);
        Ok(())
    }

    pub fn request_eject(&mut self, response: FailableRpc<(), ()>) {
        let result = (|| {
            anyhow::ensure!(self.endpoint.is_some(), "ACPI PCIe slot is empty");
            anyhow::ensure!(
                self.pending_eject.is_none(),
                "ACPI PCIe eject is already pending"
            );
            anyhow::Ok(())
        })();
        if let Err(error) = result {
            response.complete(Err(RemoteError::new(error)));
            return;
        }

        self.pending_eject = Some(response);
        self.set_events(self.events | PcieHotplugSlot::EJECT_REQUEST);
    }

    pub fn force_remove(&mut self, response: FailableRpc<(), ()>) {
        let result = (|| {
            anyhow::ensure!(self.endpoint.is_some(), "ACPI PCIe slot is empty");
            anyhow::ensure!(
                self.supports_forced_removal,
                "forced removal is not supported for this ACPI PCIe endpoint"
            );
            self.disconnect()
        })();
        match result {
            Ok(()) => {
                if let Some(pending) = self.pending_eject.take() {
                    pending.complete(Err(RemoteError::new(anyhow::anyhow!(
                        "orderly ACPI PCIe eject was superseded by surprise removal"
                    ))));
                }
                self.ejected.send((self.slot_index, response));
            }
            Err(error) => response.complete(Err(RemoteError::new(error))),
        }
    }

    fn eject(&mut self) -> IoResult {
        // _EJ0 identifies the slot, not the attachment that prompted it.
        let Some(response) = self.pending_eject.take() else {
            return IoResult::Ok;
        };
        if let Err(error) = self.disconnect() {
            tracelimit::warn_ratelimited!(%error, "ACPI PCIe eject command failed");
            response.complete(Err(RemoteError::new(error)));
            return IoResult::Err(IoError::NoResponse);
        }
        self.ejected.send((self.slot_index, response));
        IoResult::Ok
    }

    fn disconnect(&mut self) -> anyhow::Result<()> {
        let endpoint = self
            .endpoint
            .take()
            .ok_or_else(|| anyhow::anyhow!("slot is empty"))?;
        if let Err(error) = self.root.lock().remove_pcie_device(self.port_devfn) {
            self.endpoint = Some(endpoint);
            return Err(error);
        }
        endpoint.revoke();
        self.set_events(0);
        Ok(())
    }

    fn set_events(&mut self, events: u32) {
        self.events = events;
        self.interrupt.set_level(events != 0);
    }

    fn register_offset(&self, address: u64, len: usize) -> Result<u64, IoError> {
        if len != size_of::<u32>() {
            return Err(IoError::InvalidAccessSize);
        }
        let offset = address
            .checked_sub(*self.registers[0].1.start())
            .ok_or(IoError::InvalidRegister)?;
        if !offset.is_multiple_of(4) {
            return Err(IoError::UnalignedAccess);
        }
        Ok(offset)
    }
}

impl ChipsetDevice for AcpiPcieEventDevice {
    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chipset_device::pci::ByteEnabledDwordRead;
    use chipset_device::pci::ByteEnabledDwordWrite;
    use futures::FutureExt;
    use guestmem::GuestMemory;
    use memory_range::MemoryRange;
    use mesh::rpc::RpcSend;
    use pal_async::DefaultDriver;
    use pci_core::msi::MsiTarget;
    use state_unit::StateUnits;
    use test_with_tracing::test;
    use vm_resource::ResourceResolver;
    use vmcore::line_interrupt::test_helpers::TestLineInterruptTarget;
    use vmcore::vm_task::SingleDriverBackend;
    use vmcore::vm_task::VmTaskDriverSource;
    use vmcore::vmtime::VmTime;
    use vmcore::vmtime::VmTimeKeeper;
    use vmotherboard::BaseChipsetBuilder;
    use vmotherboard::options::BaseChipsetDevices;
    use vmotherboard::options::BaseChipsetFoundation;

    struct UnexpectedEvent;

    impl vmotherboard::PowerEventHandler for UnexpectedEvent {
        fn on_power_event(&self, _: vmotherboard::PowerEvent) {
            panic!("unexpected power event");
        }
    }

    impl vmotherboard::DebugEventHandler for UnexpectedEvent {
        fn on_debug_break(&self, _: Option<u32>) {
            panic!("unexpected debug break");
        }
    }

    struct TestEndpoint;

    impl pci_bus::GenericPciBusDevice for TestEndpoint {
        fn pci_cfg_read(
            &mut self,
            _: u16,
            mut value: ByteEnabledDwordRead<'_>,
        ) -> Option<IoResult> {
            value.set(0x5678_1234);
            Some(IoResult::Ok)
        }

        fn pci_cfg_write(&mut self, _: u16, _: ByteEnabledDwordWrite) -> Option<IoResult> {
            Some(IoResult::Ok)
        }
    }

    #[cfg(guest_arch = "x86_64")]
    #[test]
    fn ioapic_gsi_avoids_the_power_button() {
        assert_eq!(
            ioapic_gsis(None).collect::<Vec<_>>(),
            [18, 19, 20, 21, 22, 23]
        );
        assert_eq!(
            ioapic_gsis(Some(20)).collect::<Vec<_>>(),
            [18, 19, 21, 22, 23]
        );
    }

    #[test]
    fn acpi_slot_rejects_endpoints_without_awaited_teardown() {
        assert!(validate_endpoint(NvmeFaultControllerHandle::ID).is_err());
        validate_endpoint("virtio").unwrap();
    }

    #[pal_async::async_test]
    async fn eject_disconnects_before_host_cleanup(driver: DefaultDriver) {
        check_disconnect_before_host_cleanup(driver, Removal::GuestEject).await;
    }

    #[pal_async::async_test]
    async fn force_remove_allows_reuse_and_ignores_stale_eject(driver: DefaultDriver) {
        check_disconnect_before_host_cleanup(driver, Removal::Force).await;
    }

    #[pal_async::async_test]
    async fn force_remove_rejects_unsupported_endpoint(driver: DefaultDriver) {
        check_disconnect_before_host_cleanup(driver, Removal::RejectForce).await;
    }

    #[derive(Clone, Copy)]
    enum Removal {
        GuestEject,
        Force,
        RejectForce,
    }

    async fn check_disconnect_before_host_cleanup(driver: DefaultDriver, removal: Removal) {
        const BASE: u32 = 0xfed8_1000;
        const IRQ: u32 = 18;
        const ECAM: u64 = 0xe000_0000;
        const ENDPOINT_MMIO: u32 = BASE + 0x1000;
        const DEVFN: u8 = 8;

        let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
        let units = StateUnits::new();
        let (time_send, _time_recv) = mesh::channel();
        let time_unit = units.add("vmtime").build(time_send).unwrap();
        let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let time = keeper.builder().build(&driver).await.unwrap();
        let builder = BaseChipsetBuilder::new(
            BaseChipsetFoundation {
                is_restoring: false,
                untrusted_dma_memory: GuestMemory::empty(),
                trusted_vtl0_dma_memory: GuestMemory::empty(),
                power_event_handler: Arc::new(UnexpectedEvent),
                debug_event_handler: Arc::new(UnexpectedEvent),
                vmtime: &time,
                vmtime_unit: &time_unit,
                doorbell_registration: None,
            },
            BaseChipsetDevices::empty(),
        )
        .build(&source, &units, &ResourceResolver::new())
        .await
        .unwrap()
        .chipset_builder;
        let root = builder
            .arc_mutex_device("root")
            .try_add(|services| {
                GenericPcieRootComplex::builder(
                    &mut services.register_mmio(),
                    &mut services.register_pio(),
                    0..=1,
                    MemoryRange::new(ECAM..ECAM + 0x20_0000),
                )
                .root_ports(
                    vec![pcie::GenericPciePortDefinition {
                        name: "rp0".into(),
                        devfn: Some(DEVFN),
                        hotplug: false,
                        settings: Default::default(),
                    }],
                    &MsiTarget::disconnected(),
                )
                .build()
            })
            .unwrap();
        let (chipset, devices) = builder.build().unwrap();
        let slot = PcieHotplugSlot {
            index: 1,
            bridge_index: 0,
            port_devfn: DEVFN,
            gsi: IRQ,
            mmio_base: BASE,
        };
        let (ejected, mut cleanup) = mesh::channel();
        let irq = TestLineInterruptTarget::new_arc();
        let interrupt = LineInterrupt::new_with_target("pcie-eject", irq.clone(), IRQ);
        let mut ged = AcpiPcieEventDevice::new(root.clone(), slot, interrupt, ejected);
        let add_endpoint = async || {
            let mut region = None;
            let (unit, endpoint, revoker) = devices
                .add_dyn_device_with_revocable_mmio(&source, &units, "endpoint", async |mmio| {
                    let mut control =
                        mmio.new_io_region("endpoint", u64::from(PcieHotplugSlot::REGISTER_LEN));
                    control.map(u64::from(ENDPOINT_MMIO));
                    region = Some(control);
                    Ok(AcpiPcieEventDevice::new(
                        root.clone(),
                        PcieHotplugSlot {
                            mmio_base: ENDPOINT_MMIO,
                            ..slot
                        },
                        LineInterrupt::detached(),
                        mesh::channel().0,
                    ))
                })
                .await
                .unwrap();
            (unit, endpoint, revoker, region)
        };
        let (unit, endpoint, revoker, region) = add_endpoint().await;
        ged.attach(
            Box::new(TestEndpoint),
            revoker,
            !matches!(removal, Removal::RejectForce),
        )
        .unwrap();
        assert!(matches!(
            ged.save(),
            Err(SaveError::Other(error)) if error.to_string().contains("occupied ACPI PCIe slot")
        ));
        chipset
            .mmio_write(
                0,
                ECAM + (u64::from(DEVFN) << 12) + 0x18,
                &0x0001_0100u32.to_le_bytes(),
            )
            .await;
        let endpoint_ecam = ECAM + 0x10_0000;
        let mut data = [0; 4];
        chipset.mmio_read(0, endpoint_ecam, &mut data).await;
        assert_eq!(u32::from_le_bytes(data), 0x5678_1234);
        chipset.mmio_read(0, ENDPOINT_MMIO.into(), &mut data).await;
        assert_eq!(data, [0; 4]);

        let (send, mut recv) = mesh::channel();
        let mut orderly = send.call_failable(std::convert::identity, ());
        ged.request_eject(recv.recv().await.unwrap());
        ged.mmio_read(BASE.into(), &mut data).unwrap();
        assert_ne!(u32::from_le_bytes(data) & PcieHotplugSlot::EJECT_REQUEST, 0);
        ged.mmio_write(0, BASE.into(), &data).unwrap();
        assert!((&mut orderly).now_or_never().is_none());
        assert!(cleanup.recv().now_or_never().is_none());

        if matches!(removal, Removal::RejectForce) {
            let caller = send.call_failable(std::convert::identity, ());
            ged.force_remove(recv.recv().await.unwrap());
            assert!(cleanup.recv().now_or_never().is_none());
            let error = caller.await.unwrap_err();
            assert!(
                format!("{error:#}")
                    .contains("forced removal is not supported for this ACPI PCIe endpoint")
            );
            chipset.mmio_read(0, endpoint_ecam, &mut data).await;
            assert_eq!(u32::from_le_bytes(data), 0x5678_1234);
            chipset.mmio_read(0, ENDPOINT_MMIO.into(), &mut data).await;
            assert_eq!(data, [0; 4]);
        }

        let caller = match removal {
            Removal::GuestEject | Removal::RejectForce => {
                ged.mmio_write(0, u64::from(BASE) + 8, &1u32.to_le_bytes())
                    .unwrap();
                orderly
            }
            Removal::Force => {
                let caller = send.call_failable(std::convert::identity, ());
                ged.force_remove(recv.recv().await.unwrap());
                let error = orderly.now_or_never().unwrap().unwrap_err();
                assert!(format!("{error:#}").contains("superseded by surprise removal"));
                caller
            }
        };
        let mut caller = std::pin::pin!(caller);
        ged.mmio_read(BASE.into(), &mut data).unwrap();
        assert_eq!(data, [0; 4]);

        chipset.mmio_read(0, endpoint_ecam, &mut data).await;
        assert_eq!(data, [0xff; 4]);
        assert!(chipset.is_mmio(ENDPOINT_MMIO.into()));
        chipset.mmio_read(0, ENDPOINT_MMIO.into(), &mut data).await;
        assert_eq!(data, [0xff; 4]);
        assert!(caller.as_mut().now_or_never().is_none());

        let (index, response) = cleanup.recv().await.unwrap();
        assert_eq!(index, slot.index);
        unit.remove().await;
        drop(endpoint);
        drop(region);
        response.complete(Ok(()));
        caller.await.unwrap();

        if matches!(removal, Removal::Force) {
            let (unit, endpoint, revoker, region) = add_endpoint().await;
            ged.attach(Box::new(TestEndpoint), revoker, true).unwrap();
            ged.mmio_write(0, u64::from(BASE) + 8, &1u32.to_le_bytes())
                .unwrap();
            assert!(cleanup.recv().now_or_never().is_none());
            chipset.mmio_read(0, endpoint_ecam, &mut data).await;
            assert_eq!(u32::from_le_bytes(data), 0x5678_1234);
            chipset.mmio_read(0, ENDPOINT_MMIO.into(), &mut data).await;
            assert_eq!(data, [0; 4]);

            let caller = send.call_failable(std::convert::identity, ());
            ged.request_eject(recv.recv().await.unwrap());
            ged.mmio_write(0, u64::from(BASE) + 8, &1u32.to_le_bytes())
                .unwrap();
            let (index, response) = cleanup.recv().await.unwrap();
            assert_eq!(index, slot.index);
            chipset.mmio_read(0, endpoint_ecam, &mut data).await;
            assert_eq!(data, [0xff; 4]);
            unit.remove().await;
            drop(endpoint);
            drop(region);
            response.complete(Ok(()));
            caller.await.unwrap();
        }
        let saved = ged.save().unwrap();
        ged.set_events(PcieHotplugSlot::BUS_CHECK);
        assert!(irq.is_high(IRQ));
        ged.restore(saved).unwrap();
        ged.mmio_read(BASE.into(), &mut data).unwrap();
        assert_eq!(data, [0; 4]);
        ged.mmio_read(u64::from(BASE) + 4, &mut data).unwrap();
        assert_eq!(data, [0; 4]);
        assert!(!irq.is_high(IRQ));
    }
}

impl MmioIntercept for AcpiPcieEventDevice {
    fn mmio_read(&mut self, address: u64, data: &mut [u8]) -> IoResult {
        let value = match self.register_offset(address, data.len()) {
            Ok(0) => self.events,
            Ok(4) => {
                if self.endpoint.is_some() {
                    0xf
                } else {
                    0
                }
            }
            Ok(_) => return IoResult::Err(IoError::InvalidRegister),
            Err(error) => return IoResult::Err(error),
        };
        data.copy_from_slice(&value.to_le_bytes());
        IoResult::Ok
    }

    fn mmio_write(&mut self, _vp_index: u32, address: u64, data: &[u8]) -> IoResult {
        let offset = match self.register_offset(address, data.len()) {
            Ok(offset) => offset,
            Err(error) => return IoResult::Err(error),
        };
        let Ok(bytes) = data.try_into() else {
            return IoResult::Err(IoError::InvalidAccessSize);
        };
        match (offset, u32::from_le_bytes(bytes)) {
            (0, mask) => self.set_events(self.events & !mask),
            (8, 1) => return self.eject(),
            _ => return IoResult::Err(IoError::InvalidRegister),
        }
        IoResult::Ok
    }

    fn get_static_regions(&mut self) -> &[(&str, RangeInclusive<u64>)] {
        &self.registers
    }
}

impl ChangeDeviceState for AcpiPcieEventDevice {
    fn start(&mut self) {}

    async fn stop(&mut self) {}

    async fn reset(&mut self) {
        if let Some(response) = self.pending_eject.take() {
            response.complete(Err(RemoteError::new(anyhow::anyhow!(
                "VM reset while waiting for guest ACPI PCIe eject"
            ))));
        }
        self.set_events(0);
    }
}

#[derive(mesh::payload::Protobuf, vmcore::save_restore::SavedStateRoot)]
#[mesh(package = "openvmm.acpi_pcie")]
pub struct SavedState {}

impl SaveRestore for AcpiPcieEventDevice {
    type SavedState = SavedState;

    fn save(&mut self) -> Result<Self::SavedState, SaveError> {
        if self.endpoint.is_some() {
            return Err(SaveError::Other(anyhow::anyhow!(
                "cannot save an occupied ACPI PCIe slot"
            )));
        }
        Ok(SavedState {})
    }

    fn restore(&mut self, _state: Self::SavedState) -> Result<(), RestoreError> {
        self.set_events(0);
        Ok(())
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Software implementation of a VPCI-compatible device. Avoids using the
//! hypervisor device interface.

use hvdef::HvError;
use hvdef::HvResult;
use inspect::Inspect;
use parking_lot::Mutex;
use pci_core::msi::SignalMsi;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::btree_map;
use std::collections::hash_map;
use std::sync::Arc;
use thiserror::Error;
use vmcore::apic::ApicInterrupt;
use vmcore::apic::SignalApicInterrupt;
use vmcore::vpci_msi::MapVpciInterrupt;
use vmcore::vpci_msi::MsiAddressData;
use vmcore::vpci_msi::RegisterInterruptError;
use vmcore::vpci_msi::VpciInterruptParameters;
use vmcore::vpci_msi::VpciInterruptState;
use x86defs::apic::DeliveryMode;

/// A set of software devices that can be used to implement VPCI devices on an
/// APIC (x86) platform.
///
/// This is used to provide an indirection between the guest-specified device
/// interrupt map and the actual MSIs that should be injected into the guest's
/// APICs.
#[derive(Inspect)]
pub struct ApicSoftwareDevices {
    #[inspect(flatten)]
    inner: Arc<DevicesInner>,
}

#[derive(Inspect)]
struct DevicesInner {
    #[inspect(flatten, with = "inspect_tables")]
    tables: Mutex<HashMap<u64, Arc<Mutex<InterruptTable>>>>,
    #[inspect(skip)]
    apic_id_map: Vec<u32>,
}

fn inspect_tables(tables: &Mutex<HashMap<u64, Arc<Mutex<InterruptTable>>>>) -> impl '_ + Inspect {
    inspect::adhoc(|req| {
        let mut resp = req.respond();
        for (device_id, table) in &*tables.lock() {
            resp.field(&device_id.to_string(), &*table.lock());
        }
    })
}

#[derive(Debug, Error)]
#[error("device id {0} is already in use")]
pub struct DeviceIdInUse(u64);

impl ApicSoftwareDevices {
    pub fn new(apic_id_map: Vec<u32>) -> Self {
        Self {
            inner: Arc::new(DevicesInner {
                tables: Default::default(),
                apic_id_map,
            }),
        }
    }

    /// Creates a new device with the given ID.
    pub fn new_device(
        &self,
        target: Arc<dyn SignalApicInterrupt>,
        device_id: u64,
    ) -> Result<ApicSoftwareDevice, DeviceIdInUse> {
        let table = Arc::new(Mutex::new(InterruptTable::new()));
        {
            let mut tables = self.inner.tables.lock();
            let entry = match tables.entry(device_id) {
                hash_map::Entry::Occupied(_) => return Err(DeviceIdInUse(device_id)),
                hash_map::Entry::Vacant(e) => e,
            };
            entry.insert(table.clone());
        }
        Ok(ApicSoftwareDevice {
            devices: self.inner.clone(),
            target,
            table,
            id: device_id,
        })
    }

    /// Retargets the interrupt for the given device.
    pub fn retarget_interrupt(
        &self,
        device_id: u64,
        address: u64,
        data: u32,
        params: &VpciInterruptParameters<'_>,
    ) -> HvResult<()> {
        let table = self
            .inner
            .tables
            .lock()
            .get(&device_id)
            .cloned()
            .ok_or(HvError::InvalidDeviceId)?;

        if let Err(err) =
            table
                .lock()
                .retarget_interrupt(&self.inner.apic_id_map, address, data, params)
        {
            tracing::warn!(
                error = &err as &dyn std::error::Error,
                "retarget interrupt failure"
            );
            return Err(HvError::InvalidParameter);
        }

        Ok(())
    }
}

/// The software implementation of a VPCI-compatible device.
pub struct ApicSoftwareDevice {
    devices: Arc<DevicesInner>,
    table: Arc<Mutex<InterruptTable>>,
    target: Arc<dyn SignalApicInterrupt>,
    id: u64,
}

impl Drop for ApicSoftwareDevice {
    fn drop(&mut self) {
        let _table = self.devices.tables.lock().remove(&self.id);
    }
}

/// The table of interrupts for a device.
#[derive(Inspect)]
struct InterruptTable {
    /// Keyed by the index encoded in the interrupt's address.
    #[inspect(iter_by_key)]
    entries: BTreeMap<u16, InterruptEntry>,
}

/// State for an individual VPCI interrupt for a device.
#[derive(Debug, Inspect)]
struct InterruptEntry {
    base_vector: u32,
    vector_count: u32,
    multicast: bool,
    /// The target processors as VP indexes. Never empty.
    #[inspect(iter_by_index)]
    target_processors: Vec<u32>,
    /// The APIC ID of the first target processor, which receives the
    /// interrupt.
    target_apic_id: u32,
}

impl InterruptEntry {
    fn interrupt(&self) -> ApicInterrupt {
        ApicInterrupt::new(
            DeliveryMode::FIXED,
            self.target_apic_id,
            self.base_vector as u8,
        )
    }
}

#[derive(Debug, Error)]
enum InvalidInterruptParams {
    #[error("invalid interrupt parameters")]
    InvalidHypercallInput,
    #[error("invalid virtual processor index {0}")]
    InvalidVirtualProcessor(u32),
    #[error("no free interrupt index")]
    TableFull,
    #[error("invalid interrupt address {address:#x} or data {data:#x}")]
    InvalidAddress { address: u64, data: u32 },
    #[error("interrupt index {0} is already in use")]
    IndexInUse(u16),
}

#[derive(Debug, Error)]
enum InvalidRetargetParams {
    #[error("invalid interrupt address {0:#x}")]
    InvalidAddress(u64),
    #[error("invalid virtual processor index {0}")]
    InvalidVirtualProcessor(u32),
}

impl InterruptTable {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    fn interrupt_address_from_index(index: u16) -> u64 {
        // Per Intel spec, set the upper bits to FEE.
        // Set lower bits to the specified index, shifted to avoid the bits
        // that actually mean something (redirection hint / destination mode).
        0xFEE00000 | ((index as u64) << 2)
    }

    fn interrupt_index_from_address(address: u64) -> u16 {
        (address >> 2) as u16
    }

    /// Returns the index `msi` names, if `msi` has the exact form
    /// [`Self::register_interrupt`] hands out.
    fn index_from_msi(msi: MsiAddressData) -> Option<u16> {
        let index = Self::interrupt_index_from_address(msi.address);
        (msi.address == Self::interrupt_address_from_index(index) && msi.data == 0).then_some(index)
    }

    fn retarget_interrupt(
        &mut self,
        apic_id_map: &[u32],
        address: u64,
        _data: u32,
        params: &VpciInterruptParameters<'_>,
    ) -> Result<(), InvalidRetargetParams> {
        let index = Self::interrupt_index_from_address(address);

        let interrupt = self
            .entries
            .get_mut(&index)
            .ok_or(InvalidRetargetParams::InvalidAddress(address))?;

        let mut iter = params.target_processors.iter().map(|&vp_index| {
            apic_id_map
                .get(vp_index as usize)
                .copied()
                .ok_or(InvalidRetargetParams::InvalidVirtualProcessor(vp_index))
        });
        let target_apic_id = iter.next().transpose()?;

        // Check the rest of the VPs.
        for target in iter {
            target?;
        }

        interrupt.base_vector = params.vector;
        interrupt.multicast = params.multicast;
        if let Some(target_apic_id) = target_apic_id {
            interrupt.target_apic_id = target_apic_id;
            interrupt.target_processors = params.target_processors.to_vec();
        }

        Ok(())
    }

    fn new_entry(
        apic_id_map: &[u32],
        vector_count: u32,
        params: &VpciInterruptParameters<'_>,
    ) -> Result<InterruptEntry, InvalidInterruptParams> {
        let &[vp, ..] = params.target_processors else {
            return Err(InvalidInterruptParams::InvalidHypercallInput);
        };
        if vector_count == 0 {
            return Err(InvalidInterruptParams::InvalidHypercallInput);
        }
        Ok(InterruptEntry {
            base_vector: params.vector,
            vector_count,
            multicast: params.multicast,
            target_processors: params.target_processors.to_vec(),
            target_apic_id: *apic_id_map
                .get(vp as usize)
                .ok_or(InvalidInterruptParams::InvalidVirtualProcessor(vp))?,
        })
    }

    fn register_interrupt(
        &mut self,
        apic_id_map: &[u32],
        vector_count: u32,
        params: &VpciInterruptParameters<'_>,
    ) -> Result<MsiAddressData, InvalidInterruptParams> {
        let entry = Self::new_entry(apic_id_map, vector_count, params)?;
        let index = (0..=u16::MAX)
            .find(|i| !self.entries.contains_key(i))
            .ok_or(InvalidInterruptParams::TableFull)?;
        self.entries.insert(index, entry);
        let address = Self::interrupt_address_from_index(index);
        Ok(MsiAddressData { address, data: 0 })
    }

    fn restore_interrupt(
        &mut self,
        apic_id_map: &[u32],
        msi: MsiAddressData,
        vector_count: u32,
        params: &VpciInterruptParameters<'_>,
    ) -> Result<(), InvalidInterruptParams> {
        let entry = Self::new_entry(apic_id_map, vector_count, params)?;
        let index = Self::index_from_msi(msi).ok_or(InvalidInterruptParams::InvalidAddress {
            address: msi.address,
            data: msi.data,
        })?;
        match self.entries.entry(index) {
            btree_map::Entry::Vacant(e) => {
                e.insert(entry);
                Ok(())
            }
            btree_map::Entry::Occupied(_) => Err(InvalidInterruptParams::IndexInUse(index)),
        }
    }

    fn interrupt_state(&self, msi: MsiAddressData) -> Option<VpciInterruptState> {
        let interrupt = self.entries.get(&Self::index_from_msi(msi)?)?;
        Some(VpciInterruptState {
            vector: interrupt.base_vector,
            multicast: interrupt.multicast,
            target_processors: interrupt.target_processors.clone(),
        })
    }

    fn unregister_interrupt(&mut self, address: u64, _data: u32) {
        let index = Self::interrupt_index_from_address(address);
        self.entries.remove(&index);
    }
}

impl SignalMsi for ApicSoftwareDevice {
    fn signal_msi(&self, _devid: Option<u32>, address: u64, _data: u32) {
        let mut table = self.table.lock();
        let table = &mut *table;
        let index = InterruptTable::interrupt_index_from_address(address);
        if let Some(interrupt) = table.entries.get(&index) {
            self.target.signal_apic_interrupt(interrupt.interrupt())
        } else {
            // A dropped MSI might leave the guest waiting forever for a device
            // notification, so make it visible.
            tracelimit::warn_ratelimited!(
                address,
                index,
                "dropping MSI for unregistered interrupt"
            );
        }
    }
}

impl MapVpciInterrupt for ApicSoftwareDevice {
    async fn register_interrupt(
        &self,
        vector_count: u32,
        params: &VpciInterruptParameters<'_>,
    ) -> Result<MsiAddressData, RegisterInterruptError> {
        self.table
            .lock()
            .register_interrupt(&self.devices.apic_id_map, vector_count, params)
            .map_err(RegisterInterruptError::new)
    }

    async fn unregister_interrupt(&self, address: u64, data: u32) {
        self.table.lock().unregister_interrupt(address, data)
    }

    async fn interrupt_state(
        &self,
        msi: MsiAddressData,
    ) -> Result<VpciInterruptState, RegisterInterruptError> {
        self.table
            .lock()
            .interrupt_state(msi)
            .ok_or_else(|| RegisterInterruptError::new("interrupt not registered"))
    }

    async fn restore_interrupt(
        &self,
        msi: MsiAddressData,
        vector_count: u32,
        params: &VpciInterruptParameters<'_>,
    ) -> Result<(), RegisterInterruptError> {
        self.table
            .lock()
            .restore_interrupt(&self.devices.apic_id_map, msi, vector_count, params)
            .map_err(RegisterInterruptError::new)
    }

    fn supports_save_restore(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pal_async::async_test;
    use test_with_tracing::test;

    /// Records every MSI delivered to the APICs.
    #[derive(Default)]
    struct RecordMsi(Mutex<Vec<ApicInterrupt>>);

    impl SignalApicInterrupt for RecordMsi {
        fn signal_apic_interrupt(&self, request: ApicInterrupt) {
            self.0.lock().push(request);
        }
    }

    impl RecordMsi {
        /// Returns the destination APIC ID and vector of each delivered MSI.
        fn take(&self) -> Vec<(u32, u8)> {
            std::mem::take(&mut *self.0.lock())
                .into_iter()
                .map(|request| {
                    let interrupt = request;
                    (interrupt.destination, interrupt.vector)
                })
                .collect()
        }
    }

    /// VPs 0 through 3 include an APIC ID outside the guest MSI encoding.
    fn devices() -> ApicSoftwareDevices {
        ApicSoftwareDevices::new(vec![0, 2, 4, 0x1234_8000])
    }

    fn params(vector: u32, target_processors: &[u32]) -> VpciInterruptParameters<'_> {
        VpciInterruptParameters {
            vector,
            multicast: false,
            target_processors,
        }
    }

    // Test: Register two interrupts for a device, targeting VPs 2 and 3, and
    //       signal each through the address it was given.
    // Expected: The addresses are distinct and in the 0xfee00000 MSI range;
    //       each signal is delivered to the APIC ID of its target VP
    //       (including one above 255) with its vector.
    #[async_test]
    async fn registered_interrupts_reach_their_target_apic() {
        let msi = Arc::new(RecordMsi::default());
        let device = devices().new_device(msi.clone(), 1).unwrap();

        let a = device
            .register_interrupt(1, &params(0x41, &[2]))
            .await
            .unwrap();
        let b = device
            .register_interrupt(1, &params(0x52, &[3, 0]))
            .await
            .unwrap();
        assert_ne!(a.address, b.address);
        assert_eq!(a.address & !0xf_ffff, 0xfee0_0000);

        device.signal_msi(None, a.address, a.data);
        device.signal_msi(None, b.address, b.data);
        assert_eq!(msi.take(), [(4, 0x41), (0x1234_8000, 0x52)]);
    }

    // Test: Register interrupts with no vectors, with no target VPs, and with
    //       a target VP that doesn't exist, then register a valid one.
    // Expected: Each invalid request fails without using a table slot, so the
    //       valid one gets the first interrupt address.
    #[async_test]
    async fn invalid_registrations_are_rejected() {
        let device = devices()
            .new_device(Arc::new(RecordMsi::default()), 1)
            .unwrap();

        assert!(
            device
                .register_interrupt(0, &params(0x41, &[0]))
                .await
                .is_err()
        );
        assert!(
            device
                .register_interrupt(1, &params(0x41, &[]))
                .await
                .is_err()
        );
        assert!(
            device
                .register_interrupt(1, &params(0x41, &[9]))
                .await
                .is_err()
        );

        let valid = device
            .register_interrupt(1, &params(0x41, &[0]))
            .await
            .unwrap();
        assert_eq!(valid.address, 0xfee0_0000);
    }

    // Test: Retarget a registered interrupt to VP 1 with a new vector, then
    //       retarget for an unknown device, an unknown interrupt address, and
    //       a target VP that doesn't exist.
    // Expected: The successful retarget changes where and how the interrupt
    //       is delivered; the others fail with invalid device ID, invalid
    //       parameter, and invalid parameter.
    #[async_test]
    async fn retarget_moves_interrupt_and_rejects_bad_input() {
        let devices = devices();
        let msi = Arc::new(RecordMsi::default());
        let device = devices.new_device(msi.clone(), 7).unwrap();
        let interrupt = device
            .register_interrupt(1, &params(0x41, &[0]))
            .await
            .unwrap();

        devices
            .retarget_interrupt(7, interrupt.address, 0, &params(0x60, &[1, 3]))
            .unwrap();
        device.signal_msi(None, interrupt.address, 0);
        assert_eq!(msi.take(), [(2, 0x60)]);

        assert_eq!(
            devices.retarget_interrupt(8, interrupt.address, 0, &params(0x60, &[1])),
            Err(HvError::InvalidDeviceId)
        );
        assert_eq!(
            devices.retarget_interrupt(7, interrupt.address + 4, 0, &params(0x60, &[1])),
            Err(HvError::InvalidParameter)
        );
        assert_eq!(
            devices.retarget_interrupt(7, interrupt.address, 0, &params(0x60, &[1, 9])),
            Err(HvError::InvalidParameter)
        );

        devices
            .retarget_interrupt(7, interrupt.address, 0, &params(0x70, &[]))
            .unwrap();
        device.signal_msi(None, interrupt.address, 0);
        assert_eq!(msi.take(), [(2, 0x70)]);
    }

    // Test: Retarget with an invalid first VP, then with a valid first VP
    //       followed by an invalid VP, signaling after each failed request.
    // Expected: Each failure preserves the original APIC, vector, and multicast flag.
    #[async_test]
    async fn failed_retarget_leaves_interrupt_unchanged() {
        let devices = devices();
        let msi = Arc::new(RecordMsi::default());
        let device = devices.new_device(msi.clone(), 7).unwrap();
        let interrupt = device
            .register_interrupt(1, &params(0x41, &[2]))
            .await
            .unwrap();
        let index = InterruptTable::interrupt_index_from_address(interrupt.address);

        for targets in [&[9][..], &[1, 9][..]] {
            let mut request = params(0x60, targets);
            request.multicast = true;
            assert_eq!(
                devices.retarget_interrupt(7, interrupt.address, 0, &request),
                Err(HvError::InvalidParameter),
                "targets: {targets:?}"
            );
            device.signal_msi(None, interrupt.address, 0);
            assert_eq!(msi.take(), [(4, 0x41)], "targets: {targets:?}");
            assert!(
                !device.table.lock().entries[&index].multicast,
                "targets: {targets:?}"
            );
        }
    }

    // Test: Unregister an interrupt and signal it, and signal an address that
    //       was never registered.
    // Expected: Neither signal is delivered.
    #[async_test]
    async fn unregistered_interrupts_are_dropped() {
        let msi = Arc::new(RecordMsi::default());
        let device = devices().new_device(msi.clone(), 1).unwrap();
        let interrupt = device
            .register_interrupt(1, &params(0x41, &[0]))
            .await
            .unwrap();

        device.unregister_interrupt(interrupt.address, 0).await;
        device.signal_msi(None, interrupt.address, 0);
        device.signal_msi(None, 0xfee0_0010, 0);

        assert!(msi.take().is_empty());
    }

    // Test: Create a device, create another with the same ID, signal an
    //       interrupt, then drop the first device and reuse its ID.
    // Expected: The duplicate ID is rejected while the first device exists
    //       and its interrupt still works; after the drop, retargeting its interrupts
    //       fails with an invalid device ID and the ID can be used again.
    #[async_test]
    async fn device_ids_are_unique_until_dropped() {
        let devices = devices();
        let msi = Arc::new(RecordMsi::default());
        let device = devices.new_device(msi.clone(), 5).unwrap();
        let interrupt = device
            .register_interrupt(1, &params(0x41, &[0]))
            .await
            .unwrap();

        let err = devices.new_device(msi.clone(), 5).err().unwrap();
        assert_eq!(err.to_string(), "device id 5 is already in use");
        device.signal_msi(None, interrupt.address, interrupt.data);
        assert_eq!(msi.take(), [(0, 0x41)]);

        drop(device);
        assert_eq!(
            devices.retarget_interrupt(5, interrupt.address, 0, &params(0x41, &[0])),
            Err(HvError::InvalidDeviceId)
        );
        devices.new_device(msi, 5).unwrap();
    }

    const DEVICE_ID: u64 = 7;

    /// A device for the save/restore tests.
    struct TestDevice {
        devices: ApicSoftwareDevices,
        device: ApicSoftwareDevice,
        msi: Arc<RecordMsi>,
    }

    impl TestDevice {
        fn new() -> Self {
            let devices = devices();
            let msi = Arc::new(RecordMsi::default());
            let device = devices.new_device(msi.clone(), DEVICE_ID).unwrap();
            Self {
                devices,
                device,
                msi,
            }
        }

        /// Signals `msi` and returns what reached the APIC, if anything.
        fn deliver(&self, msi: MsiAddressData) -> Option<(u32, u8)> {
            self.device.signal_msi(None, msi.address, msi.data);
            let mut delivered = self.msi.take();
            assert!(delivered.len() <= 1);
            delivered.pop()
        }

        async fn register(&self, vector: u32, target_processors: &[u32]) -> MsiAddressData {
            self.device
                .register_interrupt(1, &params(vector, target_processors))
                .await
                .unwrap()
        }

        async fn restore(&self, msi: MsiAddressData, state: &VpciInterruptState) {
            self.device
                .restore_interrupt(
                    msi,
                    1,
                    &VpciInterruptParameters {
                        vector: state.vector,
                        multicast: state.multicast,
                        target_processors: &state.target_processors,
                    },
                )
                .await
                .unwrap()
        }
    }

    fn index_address(index: u64) -> MsiAddressData {
        MsiAddressData {
            address: 0xfee00000 | (index << 2),
            data: 0,
        }
    }

    #[async_test]
    async fn apic_supports_save_restore() {
        assert!(TestDevice::new().device.supports_save_restore());
    }

    #[async_test]
    async fn apic_interrupt_state_reports_retarget() {
        let dev = TestDevice::new();
        let msi = dev.register(0x30, &[0]).await;
        assert_eq!(
            dev.device.interrupt_state(msi).await.unwrap(),
            VpciInterruptState {
                vector: 0x30,
                multicast: false,
                target_processors: vec![0],
            }
        );

        dev.devices
            .retarget_interrupt(
                DEVICE_ID,
                msi.address,
                msi.data,
                &VpciInterruptParameters {
                    vector: 0x50,
                    multicast: true,
                    target_processors: &[3, 1],
                },
            )
            .unwrap();
        assert_eq!(
            dev.device.interrupt_state(msi).await.unwrap(),
            VpciInterruptState {
                vector: 0x50,
                multicast: true,
                target_processors: vec![3, 1],
            }
        );

        // A retarget with no processors keeps the current targets.
        dev.devices
            .retarget_interrupt(DEVICE_ID, msi.address, msi.data, &params(0x51, &[]))
            .unwrap();
        assert_eq!(
            dev.device.interrupt_state(msi).await.unwrap(),
            VpciInterruptState {
                vector: 0x51,
                multicast: false,
                target_processors: vec![3, 1],
            }
        );

        dev.device.unregister_interrupt(msi.address, msi.data).await;
        assert!(dev.device.interrupt_state(msi).await.is_err());
    }

    #[async_test]
    async fn apic_table_restore_at_index() {
        let old = TestDevice::new();
        let msis = [
            old.register(0x30, &[0]).await,
            old.register(0x31, &[1]).await,
            old.register(0x32, &[2]).await,
        ];
        old.devices
            .retarget_interrupt(
                DEVICE_ID,
                msis[1].address,
                msis[1].data,
                &params(0x41, &[3]),
            )
            .unwrap();
        old.device
            .unregister_interrupt(msis[0].address, msis[0].data)
            .await;

        let mut saved = Vec::new();
        for &msi in &msis[1..] {
            saved.push((msi, old.device.interrupt_state(msi).await.unwrap()));
        }

        let new = TestDevice::new();
        for (msi, state) in &saved {
            new.restore(*msi, state).await;
        }

        for &msi in &msis {
            assert_eq!(new.deliver(msi), old.deliver(msi));
        }
        assert_eq!(new.deliver(msis[0]), None);
        assert_eq!(new.deliver(msis[1]), Some((0x1234_8000, 0x41)));
        assert_eq!(new.deliver(msis[2]), Some((4, 0x32)));
        for (msi, state) in &saved {
            assert_eq!(&new.device.interrupt_state(*msi).await.unwrap(), state);
        }
    }

    #[async_test]
    async fn apic_restore_refuses_bad_input() {
        let dev = TestDevice::new();
        let msi = dev.register(0x30, &[0]).await;
        let good = params(0x31, &[1]);
        let free = index_address(5);

        let refused = [
            // Occupied index.
            (msi, 1, &good),
            // Data must be zero.
            (MsiAddressData { data: 1, ..free }, 1, &good),
            // Not an address register_interrupt hands out.
            (
                MsiAddressData {
                    address: free.address | 1,
                    ..free
                },
                1,
                &good,
            ),
            (
                MsiAddressData {
                    address: free.address | (1 << 32),
                    ..free
                },
                1,
                &good,
            ),
            (
                MsiAddressData {
                    address: free.address & !0xfff00000,
                    ..free
                },
                1,
                &good,
            ),
            // No vectors.
            (free, 0, &good),
            // No target, or an unknown target.
            (free, 1, &params(0x31, &[])),
            (free, 1, &params(0x31, &[4])),
        ];
        for (bad_msi, vector_count, params) in refused {
            assert!(
                dev.device
                    .restore_interrupt(bad_msi, vector_count, params)
                    .await
                    .is_err(),
                "{bad_msi:x?} {vector_count} {:?}",
                params.target_processors
            );
        }

        // The refusals changed nothing.
        assert_eq!(dev.deliver(msi), Some((0, 0x30)));
        assert_eq!(dev.deliver(free), None);
        dev.device.restore_interrupt(free, 1, &good).await.unwrap();
        assert_eq!(dev.deliver(free), Some((2, 0x31)));
    }

    #[async_test]
    async fn apic_allocation_skips_restored_indexes() {
        let dev = TestDevice::new();
        let state = VpciInterruptState {
            vector: 0x30,
            multicast: false,
            target_processors: vec![0],
        };
        dev.restore(index_address(0), &state).await;
        dev.restore(index_address(2), &state).await;
        assert_eq!(dev.register(0x31, &[0]).await, index_address(1));
        assert_eq!(dev.register(0x32, &[0]).await, index_address(3));
    }

    #[async_test]
    async fn apic_unregister_twice_is_harmless() {
        let dev = TestDevice::new();
        let msi = dev.register(0x30, &[0]).await;
        dev.device.unregister_interrupt(msi.address, msi.data).await;
        dev.device.unregister_interrupt(msi.address, msi.data).await;
        assert_eq!(dev.deliver(msi), None);
    }
}

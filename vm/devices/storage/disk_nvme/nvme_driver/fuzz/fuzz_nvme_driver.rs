// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! An interface to fuzz the nvme driver with arbitrary actions
use crate::fuzz_emulated_device::FuzzEmulatedDevice;

use arbitrary::Arbitrary;
use arbitrary::Unstructured;
use chipset_device::mmio::ExternallyManagedMmioIntercepts;
use guestmem::GuestMemory;
use guid::Guid;
use nvme::NvmeController;
use nvme::NvmeControllerCaps;
use nvme_driver::NamespaceHandle;
use nvme_driver::NvmeDriver;
use nvme_spec::nvm;
use nvme_spec::nvm::DsmRange;
use page_pool_alloc::PagePoolAllocator;
use pal_async::DefaultDriver;
use pci_core::bus_range::AssignedBusRange;
use pci_core::dma::DmaTarget;
use pci_core::msi::MsiConnection;
use scsi_buffers::OwnedRequestBuffers;
use std::convert::TryFrom;
use user_driver_emulated_mock::DeviceTestMemory;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;

/// Nvme driver fuzzer
pub struct FuzzNvmeDriver {
    driver: Option<NvmeDriver<FuzzEmulatedDevice<NvmeController, PagePoolAllocator>>>,
    namespace: NamespaceHandle,
    payload_mem: GuestMemory,
    cpu_count: u32,
}

impl FuzzNvmeDriver {
    /// Setup a new nvme driver with a fuzz-enabled backend device.
    pub async fn new(
        driver: DefaultDriver,
        u: &mut Unstructured<'_>,
    ) -> Result<Self, anyhow::Error> {
        let cpu_count = 64; // TODO: [use-arbitrary-input]
        let pages = 512; // 2MB
        let mem = DeviceTestMemory::new(pages, false, "fuzz_nvme_driver");

        // Transfer buffer
        let payload_mem = mem.payload_mem();

        // Nvme device and driver setup
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
        let msi_conn = MsiConnection::new();

        let guid = arbitrary_guid(u)?;
        let dma_target = DmaTarget::new(
            AssignedBusRange::new(),
            0,
            mem.guest_memory().clone(),
            &msi_conn,
        );
        let nvme = NvmeController::new(
            &driver_source,
            &dma_target,
            &mut ExternallyManagedMmioIntercepts,
            NvmeControllerCaps {
                msix_count: 2,
                max_io_queues: 64,
                subsystem_id: guid,
            },
        );

        nvme.client()
            .add_namespace(1, disklayer_ram::ram_disk(2 << 20, false).unwrap())
            .await
            .unwrap();

        let device = FuzzEmulatedDevice::new(nvme, msi_conn, mem.dma_client());
        let fused_keepalive_device: bool = u.arbitrary()?;
        let mut nvme_driver = NvmeDriver::new(
            &driver_source,
            cpu_count,
            device,
            false,
            fused_keepalive_device,
            false,
        )
        .await?;
        let namespace = nvme_driver.namespace(1).await?;

        Ok(Self {
            driver: Some(nvme_driver),
            namespace,
            payload_mem,
            cpu_count,
        })
    }

    /// Clean up fuzzing infrastructure.
    pub async fn shutdown(&mut self) {
        self.driver.take().unwrap().shutdown().await;
    }

    /// Generates and executes an arbitrary NvmeDriverAction. `NvmeDriver` is not intended to be an interface
    /// consumed by anything ther than `NvmeDisk`, yet the fuzzer targets the driver directly.
    /// In addition, the `NvmeDriver` is not at any trust boundary. This is done to allow
    /// for providing arbitrary data in more places. However, you'll notice that many
    /// of these actions do sanitize the arbitrary data to some degree, to get past
    /// contract-checking `assert!`s in the driver. This does not break the goal of fuzzing,
    /// since these contract checks imply programmer error and the primary goal of this is
    /// to drive actions to get invalid data back from the underlying PCI & NVMe emulators.
    ///
    /// All that being said, be careful when deciding to sanitize inputs here: consider
    /// and explicitly rule out adding graceful error handling in the `NvmeDriver` itself.
    pub async fn execute_arbitrary_action(
        &mut self,
        u: &mut Unstructured<'_>,
    ) -> Result<(), anyhow::Error> {
        let action = u.arbitrary::<NvmeDriverAction>()?;

        match action {
            NvmeDriverAction::Read {
                lba,
                block_count,
                target_cpu,
            } => {
                let buf_range = OwnedRequestBuffers::linear(0, 16384, true); // TODO: [use-arbitrary-input]
                self.namespace
                    .read(
                        // TODO: [panic-or-bail-on-fuzz]
                        target_cpu % self.cpu_count,
                        lba,
                        // TODO: [panic-or-bail-on-fuzz]
                        block_count
                            % (u32::try_from(buf_range.len()).unwrap()
                                >> self.namespace.block_size().trailing_zeros())
                            % self.namespace.max_transfer_block_count(),
                        &self.payload_mem,
                        buf_range.buffer(&self.payload_mem).range(),
                    )
                    .await?;
            }

            NvmeDriverAction::Write {
                lba,
                block_count,
                target_cpu,
            } => {
                let buf_range = OwnedRequestBuffers::linear(0, 16384, true); // TODO: [use-arbitrary-input]
                self.namespace
                    .write(
                        // TODO: [panic-or-bail-on-fuzz]
                        target_cpu % self.cpu_count,
                        lba,
                        // TODO: [panic-or-bail-on-fuzz]
                        block_count
                            % (u32::try_from(buf_range.len()).unwrap()
                                >> self.namespace.block_size().trailing_zeros())
                            % self.namespace.max_transfer_block_count(),
                        false,
                        &self.payload_mem,
                        buf_range.buffer(&self.payload_mem).range(),
                    )
                    .await?;
            }

            NvmeDriverAction::Flush { target_cpu } => {
                self.namespace.flush(target_cpu % self.cpu_count).await?; // TODO: [panic-or-bail-on-fuzz]
            }

            NvmeDriverAction::Deallocate {
                target_cpu,
                context_attributes,
                starting_lba,
                lba_count,
            } => {
                self.namespace
                    .deallocate(
                        target_cpu % self.cpu_count,
                        &[DsmRange {
                            context_attributes,
                            starting_lba,
                            lba_count,
                        }],
                    )
                    .await?;
            }

            NvmeDriverAction::UpdateServicingFlags { nvme_keepalive } => {
                self.driver
                    .as_mut()
                    .unwrap()
                    .update_servicing_flags(nvme_keepalive);
            }

            NvmeDriverAction::ReservationReport { target_cpu } => {
                let _ = self
                    .namespace
                    .reservation_report_extended(target_cpu % self.cpu_count)
                    .await;
            }

            NvmeDriverAction::ReservationAcquire {
                target_cpu,
                action,
                crkey,
                prkey,
                reservation_type,
            } => {
                let _ = self
                    .namespace
                    .reservation_acquire(
                        target_cpu % self.cpu_count,
                        nvm::ReservationAcquireAction(action),
                        crkey,
                        prkey,
                        nvm::ReservationType(reservation_type),
                    )
                    .await;
            }

            NvmeDriverAction::ReservationRelease {
                target_cpu,
                action,
                crkey,
                reservation_type,
            } => {
                let _ = self
                    .namespace
                    .reservation_release(
                        target_cpu % self.cpu_count,
                        nvm::ReservationReleaseAction(action),
                        crkey,
                        nvm::ReservationType(reservation_type),
                    )
                    .await;
            }

            NvmeDriverAction::ReservationRegister {
                target_cpu,
                action,
                crkey,
                nrkey,
                ptpl,
            } => {
                let _ = self
                    .namespace
                    .reservation_register(
                        target_cpu % self.cpu_count,
                        nvm::ReservationRegisterAction(action),
                        crkey,
                        nrkey,
                        ptpl,
                    )
                    .await;
            }
        }

        Ok(())
    }
}

fn arbitrary_guid(u: &mut Unstructured<'_>) -> Result<Guid, arbitrary::Error> {
    let bytes: [u8; 16] = u.arbitrary()?;
    Ok(Guid::from_slice(&bytes))
}

#[derive(Debug, Arbitrary)]
pub enum NvmeDriverAction {
    Read {
        lba: u64,
        block_count: u32,
        target_cpu: u32,
    },
    Write {
        lba: u64,
        block_count: u32,
        target_cpu: u32,
    },
    Flush {
        target_cpu: u32,
    },
    Deallocate {
        target_cpu: u32,
        context_attributes: u32,
        starting_lba: u64,
        lba_count: u32,
    },
    UpdateServicingFlags {
        nvme_keepalive: bool,
    },
    ReservationReport {
        target_cpu: u32,
    },
    ReservationAcquire {
        target_cpu: u32,
        #[arbitrary(with = |u: &mut Unstructured<'_>| {
            u.int_in_range(0..=nvm::RESERVATION_ACTION_MAX)
        })]
        action: u8,
        crkey: u64,
        prkey: u64,
        reservation_type: u8,
    },
    ReservationRelease {
        target_cpu: u32,
        #[arbitrary(with = |u: &mut Unstructured<'_>| {
            u.int_in_range(0..=nvm::RESERVATION_ACTION_MAX)
        })]
        action: u8,
        crkey: u64,
        reservation_type: u8,
    },
    ReservationRegister {
        target_cpu: u32,
        #[arbitrary(with = |u: &mut Unstructured<'_>| {
            u.int_in_range(0..=nvm::RESERVATION_ACTION_MAX)
        })]
        action: u8,
        crkey: Option<u64>,
        nrkey: u64,
        ptpl: Option<bool>,
    },
}

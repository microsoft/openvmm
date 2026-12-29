// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PCIe MSI routing and DMA wiring helpers.
//!
//! This module provides layered MSI routing and DMA translation for PCIe
//! entities (root complexes, switches, and devices).
//!
//! [`PcieMsiPlatform`] captures platform-specific context (ITS on aarch64,
//! IOMMU interrupt remapping on x86_64) and wraps `SignalMsi`/`IrqFd` via
//! [`PcieMsiPlatform::wrap_msi`] → [`PcieMsiRouting`].
//!
//! [`build_device_wiring`] extends this with IOMMU DMA translation
//! (SMMU on aarch64, AMD/Intel IOMMU on x86_64) → [`PcieDeviceWiring`].

use crate::partition::HvlitePartition;
use guestmem::GuestMemory;
use hvdef::Vtl;
use pci_core::dma::DmaTarget;
use std::sync::Arc;
use vm_topology::processor::ProcessorTopology;

/// Platform-specific MSI wrapping context for PCIe entities.
///
/// Encapsulates ITS device ID composition (aarch64) and IOMMU interrupt
/// remapping (x86_64). Construct one of these and call [`wrap_msi`] to
/// get correctly-wrapped `SignalMsi` and `IrqFd` for any PCIe entity —
/// root complexes, switches, and devices alike.
///
/// [`wrap_msi`]: PcieMsiPlatform::wrap_msi
pub(super) struct PcieMsiPlatform<'a> {
    /// The partition providing interrupt delivery and `IrqFd`.
    pub partition: &'a dyn HvlitePartition,
    /// PCIe segment number (for ITS device ID composition on aarch64).
    #[cfg_attr(not(guest_arch = "aarch64"), expect(dead_code))]
    pub segment: u16,
    /// Processor topology (determines ITS wrapping on aarch64).
    #[cfg_attr(not(guest_arch = "aarch64"), expect(dead_code))]
    pub processor_topology: &'a ProcessorTopology,
    /// MSI target for the emulated ITS, when one is present. Takes the place
    /// of the partition's own `SignalMsi`, which cannot reach the ITS device.
    #[cfg(guest_arch = "aarch64")]
    pub its_signal_msi: Option<Arc<dyn pci_core::msi::SignalMsi>>,
    /// x86 IOMMU shared state for interrupt remapping, or `None` if this
    /// entity is not behind an IOMMU.
    #[cfg(guest_arch = "x86_64")]
    pub iommu: Option<X86IommuSharedState<'a>>,
}

/// Enum dispatching between AMD IOMMU and Intel VT-d shared state on x86_64.
#[cfg(guest_arch = "x86_64")]
pub(super) enum X86IommuSharedState<'a> {
    AmdVi(&'a Arc<amd_iommu::IommuSharedState>),
    IntelVtd(&'a Arc<intel_vtd::VtdSharedState>),
}

/// Wrapped `SignalMsi` and `IrqFd` for a PCIe entity.
///
/// Produced by [`PcieMsiPlatform::wrap_msi`]. Use [`connect_to`] to
/// wire these into an [`MsiConnection`].
///
/// [`connect_to`]: PcieMsiRouting::connect_to
/// [`MsiConnection`]: pci_core::msi::MsiConnection
pub(super) struct PcieMsiRouting {
    /// MSI signaling target with platform wrapping applied. `None` if
    /// the partition does not provide MSI support.
    pub signal_msi: Option<Arc<dyn pci_core::msi::SignalMsi>>,
    /// IrqFd for kernel-accelerated MSI delivery with platform wrapping
    /// applied. `None` if the partition does not provide irqfd support,
    /// or if IOMMU interrupt remapping is active (irqfd is not yet
    /// supported through the emulated IOMMU).
    pub irqfd: Option<Arc<dyn vmcore::irqfd::IrqFd>>,
}

impl PcieMsiRouting {
    /// Connect the signal_msi and irqfd to an [`MsiConnection`].
    pub fn connect_to(self, msi_conn: &pci_core::msi::MsiConnection) {
        if let Some(target) = self.signal_msi {
            msi_conn.connect(target);
        }
        if let Some(fd) = self.irqfd {
            msi_conn.connect_irqfd(fd);
        }
    }
}

impl PcieMsiPlatform<'_> {
    /// Resolve guest MSIs using platform-specific controller translation
    /// and optional IOMMU interrupt remapping.
    ///
    /// On aarch64 with ITS: wraps with segment-based device ID composition.
    /// On x86_64 with an IOMMU: wraps with interrupt remapping; irqfd
    /// is disabled because kernel-mediated MSI routes bypass emulated
    /// interrupt remapping.
    pub fn wrap_msi(&self) -> PcieMsiRouting {
        let mut irqfd: Option<Arc<dyn vmcore::irqfd::IrqFd>> = self.partition.irqfd();

        #[cfg(guest_arch = "aarch64")]
        let mut signal_msi = self
            .its_signal_msi
            .clone()
            .or_else(|| self.partition.as_signal_msi(Vtl::Vtl0));

        // aarch64 ITS: wrap with segment-based device ID composition.
        #[cfg(guest_arch = "aarch64")]
        if matches!(
            self.processor_topology.gic_msi(),
            vm_topology::processor::aarch64::GicMsiController::Its(_)
        ) {
            signal_msi =
                signal_msi.map(|s| Arc::new(pcie::its::ItsSignalMsi::new(s, self.segment)) as _);
            irqfd = irqfd.map(|fd| Arc::new(pcie::its::ItsIrqFd::new(fd, self.segment)) as _);
        }

        // x86_64 IOMMU: wrap with interrupt remapping.
        //
        // TODO: irqfd is disabled because kernel-mediated MSI routes
        // bypass our emulated interrupt remapping. We could support
        // irqfd by wrapping IrqFdRoute::enable() to do the IRTE lookup
        // and push the remapped address/data to the kernel, then
        // re-pushing on INVALIDATE_INTERRUPT_TABLE commands.
        #[cfg(guest_arch = "x86_64")]
        let signal_msi = {
            let target = self.partition.as_signal_apic(Vtl::Vtl0);
            let signal_msi: Arc<dyn pci_core::msi::SignalMsi> = match &self.iommu {
                Some(X86IommuSharedState::AmdVi(shared)) => {
                    irqfd = None;
                    shared.wrap_signal_msi(target)
                }
                Some(X86IommuSharedState::IntelVtd(shared)) => {
                    irqfd = None;
                    shared.wrap_signal_msi(target)
                }
                None => Arc::new(vmm_core::emuplat::apic::ApicMsiTarget::new(target)),
            };
            Some(signal_msi)
        };

        PcieMsiRouting { signal_msi, irqfd }
    }
}

/// Input parameters for [`build_device_wiring`].
pub(super) struct PcieDeviceWiringParams<'a> {
    /// Platform MSI context (ITS, IOMMU interrupt remapping).
    pub msi_platform: PcieMsiPlatform<'a>,
    /// Raw guest memory (wrapped with IOMMU DMA translation when applicable).
    pub guest_memory: &'a GuestMemory,
    /// The device's assigned bus range (for IOMMU stream/device ID and the
    /// MSI/DMA requester identity).
    pub bus_range: &'a pci_core::bus_range::AssignedBusRange,
    /// The device's MSI connection, providing the late-bound MSI backend.
    pub msi: &'a pci_core::msi::MsiConnection,
    /// SMMU shared state if this device is behind an SMMU, or `None`.
    #[cfg(guest_arch = "aarch64")]
    pub smmu: Option<&'a Arc<smmu::SmmuSharedState>>,
}

/// The layered DMA target and MSI routing for a PCIe device.
///
/// Produced by [`build_device_wiring`]. Pairs a [`DmaTarget`] (guest memory
/// + MSI identity + optional IOMMU) with the wrapped [`PcieMsiRouting`].
pub(super) struct PcieDeviceWiring {
    /// DMA and MSI target for the device, including any IOMMU translation.
    pub dma_target: DmaTarget,
    /// Wrapped MSI routing for the device.
    pub msi: PcieMsiRouting,
}

impl PcieDeviceWiring {
    /// Connect the MSI routing to an [`MsiConnection`].
    pub fn connect_to(self, msi_conn: &pci_core::msi::MsiConnection) {
        self.msi.connect_to(msi_conn);
    }
}

/// Build the layered DMA target and MSI routing for a PCIe device.
///
/// Calls [`PcieMsiPlatform::wrap_msi`] for MSI/IrqFd wrapping, then
/// adds IOMMU DMA translation (SMMU on aarch64, AMD/Intel IOMMU on x86_64)
/// to produce the device's [`DmaTarget`].
pub(super) fn build_device_wiring(params: PcieDeviceWiringParams<'_>) -> PcieDeviceWiring {
    let msi = params.msi_platform.wrap_msi();

    // aarch64 SMMU: wrap GuestMemory and SignalMsi/IrqFd with SMMU
    // translation. stream_id_base is 0 because each SMMU is 1:1 with
    // its root complex — stream IDs are plain BDFs.
    //
    // The translating GuestMemory is created unconditionally when an
    // SMMU is present — DMA translation must not depend on MSI
    // availability.
    #[cfg(guest_arch = "aarch64")]
    if let Some(shared) = params.smmu {
        // Accel SMMUs program the host IOMMU for nested stage-1 translation,
        // so they permit VFIO passthrough: build a hardware-nestable DMA
        // target carrying an opaque nesting context the VFIO resolver
        // downcasts to wire the device into this SMMU. Non-accel SMMUs use a
        // software-blocked translating target, so the resolver rejects
        // passthrough (host IOMMU can't honor the emulated S1 tables).
        let dma_target = if shared.is_accel() {
            iommu_common::new_nestable_dma_target(
                "smmu",
                shared.translator(0),
                params.bus_range.clone(),
                0,
                params.guest_memory.clone(),
                Arc::new(smmu::SmmuNestingContext {
                    shared: shared.clone(),
                    stream_id_base: 0,
                }),
                params.msi,
            )
        } else {
            iommu_common::new_dma_target(
                "smmu",
                shared.translator(0),
                params.bus_range.clone(),
                0,
                params.guest_memory.clone(),
                params.msi,
            )
        };
        let smmu_msi = msi.signal_msi.map(|inner_msi| {
            Arc::new(smmu::SmmuSignalMsi::new(shared.clone(), 0, inner_msi))
                as Arc<dyn pci_core::msi::SignalMsi>
        });
        let irqfd = msi
            .irqfd
            .map(|fd| shared.wrap_irqfd(0, fd) as Arc<dyn vmcore::irqfd::IrqFd>);
        return PcieDeviceWiring {
            dma_target,
            msi: PcieMsiRouting {
                signal_msi: smmu_msi,
                irqfd,
            },
        };
    }

    // x86_64 IOMMU: wrap GuestMemory with DMA translation.
    // MSI interrupt remapping was already applied by wrap_msi().
    #[cfg(guest_arch = "x86_64")]
    if let Some(iommu_state) = &params.msi_platform.iommu {
        let dma_target = match iommu_state {
            X86IommuSharedState::AmdVi(shared) => iommu_common::new_dma_target(
                "amd-iommu",
                shared.translator(),
                params.bus_range.clone(),
                0,
                params.guest_memory.clone(),
                params.msi,
            ),
            X86IommuSharedState::IntelVtd(shared) => iommu_common::new_dma_target(
                "intel-vtd",
                shared.translator(),
                params.bus_range.clone(),
                0,
                params.guest_memory.clone(),
                params.msi,
            ),
        };
        return PcieDeviceWiring { dma_target, msi };
    }

    PcieDeviceWiring {
        dma_target: DmaTarget::new(
            params.bus_range.clone(),
            0,
            params.guest_memory.clone(),
            params.msi,
        ),
        msi,
    }
}

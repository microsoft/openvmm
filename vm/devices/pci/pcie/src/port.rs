// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Common PCIe port implementation shared between different port types.

use anyhow::bail;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::mmio::RegisterMmioIntercept;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigAccessType;
use chipset_device::pci::PciConfigAddress;
use chipset_device::pci::PciConfigByteEnable;
use cxl::CxlComponentRegisters;
use cxl::CxlFlexBusPortDvsecExtendedCapability;
use cxl::CxlPortDvsecExtendedCapability;
use cxl::CxlRegisterLocatorDvsecExtendedCapability;
use cxl_spec::CXL_COMPONENT_REGISTERS_SIZE_BYTES;
use cxl_spec::pci_registers::flex_bus_port_dvsec::CxlFlexBusPortDvsecCapability;
use cxl_spec::pci_registers::register_locator_dvsec::CxlRegisterLocatorRegisterBir;
use cxl_spec::pci_registers::register_locator_dvsec::CxlRegisterLocatorRegisterBlockIdentifier;
use inspect::Inspect;
use pci_bus::GenericPciBusDevice;
use pci_core::bus_range::AssignedBusRange;
use pci_core::capabilities::extended::PciExtendedCapability;
use pci_core::capabilities::extended::acs::AcsExtendedCapability;
use pci_core::capabilities::msi_cap::MsiCapability;
use pci_core::capabilities::pci_express::HotplugNotifyCause;
use pci_core::capabilities::pci_express::PciExpressCapability;
use pci_core::cfg_space_emu::BarMemoryKind;
use pci_core::cfg_space_emu::ConfigSpaceType1Emulator;
use pci_core::cfg_space_emu::DeviceBars;
use pci_core::msi::MsiTarget;
use pci_core::spec::caps::CapabilityHeader;
use pci_core::spec::caps::CapabilityId;
use pci_core::spec::caps::pci_express::DevicePortType;
use pci_core::spec::caps::pci_express::MaxEndEndTlpPrefixes;
use pci_core::spec::cfg_space::Command;
use pci_core::spec::cfg_space::HeaderType00;
use pci_core::spec::hwid::HardwareIds;
use std::sync::Arc;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;

const ACS_CAPABILITY_IMPLEMENTED_MASK: u16 = 0x00df;
const ACS_CAPABILITY_ALLOWED_ROOT_OR_DSP_MASK: u16 = 0x00ff;
const ACS_CAPABILITY_ALLOWED_USP_MASK: u16 = 0x0000;

type CxlComponentRegistersSavedState = <CxlComponentRegisters as SaveRestore>::SavedState;
const CXL_COMPONENT_ALLOWED_ACCESS_SIZES: [usize; 2] = [4, 8];

fn validate_cxl_component_register_access(offset: u64, len: usize) -> Result<(), IoError> {
    if !CXL_COMPONENT_ALLOWED_ACCESS_SIZES.contains(&len) {
        return Err(IoError::InvalidAccessSize);
    }

    if !offset.is_multiple_of(len as u64) {
        return Err(IoError::UnalignedAccess);
    }

    Ok(())
}

/// Express-level settings for a PCIe port.
///
/// Collects feature flags that apply uniformly to a port so that adding new
/// capabilities does not require changing every constructor signature.
#[derive(Debug, Default, Clone)]
pub struct PciePortSettings {
    /// Enables attention button ejection on a hotplug port: Attention Button, Power
    /// Controller and Power Indicator are advertised, and the port supports orderly removal
    /// through `PcieDownstreamPort::request_hotplug_remove_device`. Ignored without hotplug.
    pub attention_button: bool,
    /// ACS capability bits to advertise on this port. `0` means the ACS
    /// extended capability is not present.
    pub acs_capabilities_supported: u16,

    /// Flex Bus Port capability bits used to advertise CXL support on ports.
    ///
    /// CXL DVSECs are added only when this is `Some` and either `cache_capable`
    /// or `mem_capable` is set.
    pub cxl_flex_bus_port_capability: Option<CxlFlexBusPortDvsecCapability>,

    /// Whether End-to-End TLP prefixing is supported for this port.
    ///
    /// If supported, the max number of TLP prefixes to advertise.
    pub tlp_prefixing_supported: Option<MaxEndEndTlpPrefixes>,
}

/// A description of a generic PCIe port (a root-complex root port or a switch
/// downstream port).
pub struct GenericPciePortDefinition {
    /// The name of the port.
    pub name: Arc<str>,
    /// The device/function (`device << 3 | function`) to place this port at.
    ///
    /// When `None`, the port is assigned the lowest available devfn at or
    /// above the builder's first-port device number. Ports are assigned in
    /// order; an explicit devfn that collides with an already-assigned port
    /// is an error. Honored for both root-complex root ports and switch
    /// downstream ports.
    pub devfn: Option<u8>,
    /// Whether hotplug is enabled for this port.
    pub hotplug: bool,
    /// Express-level port settings (ACS, etc.).
    pub settings: PciePortSettings,
}

/// Generic PCIe port BAR definition.
#[derive(Clone)]
pub struct PortBarDefinition {
    /// BAR index (Type-1 headers currently support BAR0/BAR1 only).
    pub index: u8,
    /// Total BAR size in bytes.
    pub size_bytes: u64,
    /// BAR subregions used to dispatch MMIO accesses.
    pub subregions: Vec<PortBarSubregionDefinition>,
}

/// Generic PCIe port BAR subregion definition.
#[derive(Clone)]
pub struct PortBarSubregionDefinition {
    /// Subregion semantic kind.
    pub kind: PortBarSubregionKind,
    /// Subregion offset within BAR aperture.
    pub offset: u64,
    /// Subregion length in bytes.
    pub size_bytes: u64,
}

/// Generic PCIe port BAR subregion kind.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum PortBarSubregionKind {
    /// CXL component register space.
    CxlComponentRegisters,
    /// MSI-X table subregion.
    MsiXTable,
    /// MSI-X pending bit array subregion.
    MsiXPba,
}

pub(crate) fn build_cxl_register_locator_extended_capability(
    register_bir: CxlRegisterLocatorRegisterBir,
    register_block_offset: u64,
) -> Option<Box<dyn PciExtendedCapability>> {
    // Build the single-block CXL Register Locator DVSEC and drop invalid layouts.
    let locator = CxlRegisterLocatorDvsecExtendedCapability::new()
        .with_register_block(
            register_bir,
            CxlRegisterLocatorRegisterBlockIdentifier::COMPONENT_REGISTERS,
            register_block_offset,
        )
        .ok()?;

    Some(Box::new(locator))
}

/// Maps a Type-1 BAR index to the corresponding CXL Register Locator BIR enum.
///
/// Returns `None` for unsupported BAR numbers.
fn register_bir_from_bar_index(index: u8) -> Option<CxlRegisterLocatorRegisterBir> {
    match index {
        0 => Some(CxlRegisterLocatorRegisterBir::BAR_10H),
        1 => Some(CxlRegisterLocatorRegisterBir::BAR_14H),
        2 => Some(CxlRegisterLocatorRegisterBir::BAR_18H),
        3 => Some(CxlRegisterLocatorRegisterBir::BAR_1CH),
        4 => Some(CxlRegisterLocatorRegisterBir::BAR_20H),
        5 => Some(CxlRegisterLocatorRegisterBir::BAR_24H),
        _ => None,
    }
}

/// Extracts CXL Register Locator settings from the configured BAR layout.
///
/// The locator is only emitted when a CXL component-register subregion exists and
/// the BAR index can be represented in CXL BIR encoding.
fn cxl_register_locator_from_bar(
    bar: Option<&PortBarDefinition>,
) -> Option<(CxlRegisterLocatorRegisterBir, u64)> {
    let bar_cfg = bar?;
    let component_subregion = bar_cfg
        .subregions
        .iter()
        .find(|region| region.kind == PortBarSubregionKind::CxlComponentRegisters)?;

    let Some(register_bir) = register_bir_from_bar_index(bar_cfg.index) else {
        tracelimit::warn_ratelimited!(
            bar_index = bar_cfg.index,
            "unsupported BAR index for CXL Register Locator"
        );
        return None;
    };

    Some((register_bir, component_subregion.offset))
}

fn has_cxl_component_register_subregion(bar: Option<&PortBarDefinition>) -> bool {
    bar.is_some_and(|bar_cfg| {
        bar_cfg
            .subregions
            .iter()
            .any(|region| region.kind == PortBarSubregionKind::CxlComponentRegisters)
    })
}

fn drop_cxl_component_register_subregions(bar: &mut Option<PortBarDefinition>) {
    if let Some(bar_cfg) = bar {
        bar_cfg
            .subregions
            .retain(|region| region.kind != PortBarSubregionKind::CxlComponentRegisters);

        if bar_cfg.subregions.is_empty() {
            *bar = None;
        }
    }
}

fn default_bar_from_settings(settings: &PciePortSettings) -> Option<PortBarDefinition> {
    let cxl_requested = settings
        .cxl_flex_bus_port_capability
        .is_some_and(|capability| capability.cache_capable() || capability.mem_capable());

    cxl_requested.then_some(PortBarDefinition {
        index: 0,
        size_bytes: CXL_COMPONENT_REGISTERS_SIZE_BYTES,
        subregions: vec![PortBarSubregionDefinition {
            kind: PortBarSubregionKind::CxlComponentRegisters,
            offset: 0,
            size_bytes: CXL_COMPONENT_REGISTERS_SIZE_BYTES,
        }],
    })
}

/// Filters requested ACS bits by both implementation support and port-type policy.
pub(crate) fn filter_acs_capabilities_for_bridge(
    port_type: &DevicePortType,
    requested: u16,
) -> u16 {
    let type_mask = match *port_type {
        DevicePortType::RootPort | DevicePortType::DownstreamSwitchPort => {
            ACS_CAPABILITY_ALLOWED_ROOT_OR_DSP_MASK
        }
        DevicePortType::UpstreamSwitchPort => ACS_CAPABILITY_ALLOWED_USP_MASK,
        DevicePortType::Endpoint => 0,
        _ => 0,
    };

    requested & ACS_CAPABILITY_IMPLEMENTED_MASK & type_mask
}

/// The low two bytes of a configuration dword: Command in the Status/Command dword.
const LOW_WORD: PciConfigByteEnable = PciConfigByteEnable::new(0b0011).unwrap();
/// The high two bytes of a configuration dword: Message Control in a capability header.
const HIGH_WORD: PciConfigByteEnable = PciConfigByteEnable::new(0b1100).unwrap();

/// One function on a bus behind a port, reached without passing the port's slot-power
/// gate: by Type 0 requests on the port's secondary bus, by Type 1 requests below it.
///
/// The header offsets used are the same in a Type 1 header, so the bridges of a switch are
/// handled like endpoints.
struct CardFunction<'a> {
    card: &'a mut dyn GenericPciBusDevice,
    access: PciConfigAccessType,
    bus: u8,
    devfn: u8,
}

impl CardFunction<'_> {
    /// One configuration dword; a request the function does not complete reads all-ones.
    fn read(&mut self, offset: u16) -> u32 {
        let mut value = !0;
        let Some(addr) = PciConfigAddress::new(self.bus, self.devfn, offset / 4) else {
            return !0;
        };
        match self.card.pci_cfg_read_with_routing(
            self.access,
            addr,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
        ) {
            Some(IoResult::Ok) => value,
            _ => !0,
        }
    }

    /// The `bytes` of one configuration dword.
    fn write(&mut self, offset: u16, bytes: PciConfigByteEnable, value: u32) {
        let Some(addr) = PciConfigAddress::new(self.bus, self.devfn, offset / 4) else {
            return;
        };
        // The write models power loss, which the card cannot refuse, so the result is ignored.
        let _ = self.card.pci_cfg_write_with_routing(
            self.access,
            addr,
            ByteEnabledDwordWrite::new(value, bytes),
        );
    }

    /// Command to its reset value and MSI/MSI-X Enable off; see
    /// [`PcieDownstreamPort::reset_card_for_slot_power`].
    fn power_cycle_reset(&mut self) {
        // Command only: Status in the upper half is RW1C, so writing it would clear events.
        self.write(
            HeaderType00::STATUS_COMMAND.0,
            LOW_WORD,
            Command::new().into_bits().into(),
        );
        // Bits 1:0 of a capability pointer are reserved.
        const POINTER_MASK: u8 = !0b11;
        let mut offset = self.read(HeaderType00::RESERVED_CAP_PTR.0) as u8 & POINTER_MASK;
        // A well-formed list in 0x40..0x100 has at most 48 entries; the bound stops a loop.
        for _ in 0..48 {
            if offset == 0 {
                break;
            }
            let header = CapabilityHeader::from(self.read(offset.into()));
            let id = CapabilityId(header.capability_id());
            if id == CapabilityId::MSI || id == CapabilityId::MSIX {
                // Message Control is the upper half of the header dword; 0 is its reset
                // value, with MSI-X Enable (bit 15) and MSI Enable (bit 0) clear.
                self.write(offset.into(), HIGH_WORD, 0);
            }
            offset = header.next_pointer() & POINTER_MASK;
        }
    }
}

/// Applies [`CardFunction::power_cycle_reset`] to every function on one bus.
///
/// Every devfn is probed, not device numbers with the Multi-Function bit: an ARI device's
/// functions run past 7 and need not be contiguous (PCIe Base 6.13), and slot power reaches
/// a function whether or not ARI Forwarding is enabled above it.
fn power_cycle_reset_bus(card: &mut dyn GenericPciBusDevice, access: PciConfigAccessType, bus: u8) {
    for devfn in 0..=u8::MAX {
        let mut target = CardFunction {
            card: &mut *card,
            access,
            bus,
            devfn,
        };
        // Vendor ID all-ones: no function at this number.
        if target.read(HeaderType00::DEVICE_VENDOR.0) & 0xffff == 0xffff {
            continue;
        }
        target.power_cycle_reset();
    }
}

/// A common PCIe downstream facing port implementation that handles device connections and configuration forwarding.
///
/// This struct contains the common functionality shared between RootPort and DownstreamSwitchPort,
/// including device connection management and configuration space forwarding logic.
#[derive(Inspect)]
pub struct PcieDownstreamPort {
    /// The name of this port.
    pub name: String,

    /// The configuration space emulator for this port.
    pub cfg_space: ConfigSpaceType1Emulator,

    /// The connected device, if any.
    #[inspect(skip)]
    pub link: Option<(Arc<str>, Box<dyn GenericPciBusDevice>)>,

    /// Optional BAR layout for this port.
    #[inspect(skip)]
    bar: Option<PortBarDefinition>,

    /// Optional CXL component-register backing for CXL BAR subregion emulation.
    #[inspect(skip)]
    cxl_component_registers: Option<CxlComponentRegisters>,
}

impl PcieDownstreamPort {
    /// Creates a new PCIe port with the specified hardware configuration and optional multi-function flag.
    ///
    /// # Arguments
    /// * `name` - The name for this port
    /// * `hardware_ids` - Hardware identifiers for the port
    /// * `port_type` - The PCIe port type (root port, downstream switch port, etc.)
    /// * `multi_function` - Whether this port should have the multi-function flag set
    /// * `hotplug_slot_number` - The slot number for hotplug support. `Some(slot_number)` enables hotplug, `None` disables it
    /// * `msi_target` - MSI target for interrupt delivery
    /// * `settings` - Express-level port settings (ACS, etc.)
    pub fn new(
        name: impl Into<String>,
        hardware_ids: HardwareIds,
        port_type: DevicePortType,
        multi_function: bool,
        hotplug_slot_number: Option<u32>,
        msi_target: &MsiTarget,
        settings: PciePortSettings,
        register_mmio: Option<&mut dyn RegisterMmioIntercept>,
        mut bar: Option<PortBarDefinition>,
    ) -> Self {
        let port_name = name.into();
        let mut bars = DeviceBars::new();
        let mut cxl_component_registers = None;
        let mut cxl_locator_capability = None;
        if bar.is_none() {
            bar = default_bar_from_settings(&settings);
        }

        // CXL DVSECs are exposed only when the port advertises cache/mem capability.
        let mut cxl_enabled = settings
            .cxl_flex_bus_port_capability
            .is_some_and(|capability| capability.cache_capable() || capability.mem_capable());

        let requested_cxl_component_subregion = has_cxl_component_register_subregion(bar.as_ref());

        if cxl_enabled && requested_cxl_component_subregion {
            if let Some((register_bir, register_block_offset)) =
                cxl_register_locator_from_bar(bar.as_ref())
            {
                if let Some(locator_capability) = build_cxl_register_locator_extended_capability(
                    register_bir,
                    register_block_offset,
                ) {
                    cxl_locator_capability = Some(locator_capability);
                    cxl_component_registers = Some(CxlComponentRegisters::new());
                } else {
                    tracelimit::warn_ratelimited!(
                        offset = register_block_offset,
                        "invalid CXL Register Locator settings; disabling CXL BAR subregion"
                    );
                    drop_cxl_component_register_subregions(&mut bar);
                    cxl_enabled = false;
                }
            } else {
                tracelimit::warn_ratelimited!(
                    "invalid CXL Register Locator BAR configuration; disabling CXL BAR subregion"
                );
                drop_cxl_component_register_subregions(&mut bar);
                cxl_enabled = false;
            }
        }

        // Materialize BAR intercept plumbing only when the caller provides BAR metadata.
        if let Some(bar_cfg) = &bar {
            if bar_cfg.index != 0 {
                tracelimit::warn_ratelimited!(
                    bar_index = bar_cfg.index,
                    "ignoring unsupported BAR index; only BAR0 is supported"
                );
                bar = None;
            } else if let Some(register_mmio) = register_mmio {
                let region_name = format!("{}-bar{}", port_name, bar_cfg.index);
                bars = bars.bar0(
                    bar_cfg.size_bytes,
                    BarMemoryKind::Intercept(
                        register_mmio.new_io_region(&region_name, bar_cfg.size_bytes),
                    ),
                );
            } else {
                tracelimit::warn_ratelimited!(
                    "ignoring BAR configuration because MMIO register context is missing"
                );
                bar = None;
            }
        }

        // If CXL component-register emulation was requested but BAR MMIO interception could
        // not be materialized, disable CXL DVSECs so config space matches emulation behavior.
        if cxl_enabled && requested_cxl_component_subregion && bar.is_none() {
            tracelimit::warn_ratelimited!(
                "dropping CXL DVSECs because BAR MMIO interception is unavailable"
            );
            cxl_enabled = false;
            cxl_locator_capability = None;
            cxl_component_registers = None;
        }

        let (hotplug, slot_number) = match hotplug_slot_number {
            Some(slot) => (true, Some(slot)),
            None => (false, None),
        };

        let msi_capability = MsiCapability::new(0, true, false, msi_target);
        let acs_supported =
            filter_acs_capabilities_for_bridge(&port_type, settings.acs_capabilities_supported);

        let mut pcie_cap = PciExpressCapability::new(port_type, None);
        if hotplug {
            let slot_num = slot_number.unwrap_or(0);
            pcie_cap = pcie_cap.with_hotplug_support(slot_num);
            if settings.attention_button {
                pcie_cap = pcie_cap.with_attention_button();
            }
        }

        if let Some(max_prefixes) = settings.tlp_prefixing_supported {
            pcie_cap = pcie_cap.with_tlp_prefixing_supported(max_prefixes);
        }

        let extended_capabilities = if acs_supported != 0 {
            vec![
                Box::new(AcsExtendedCapability::with_capabilities(acs_supported))
                    as Box<dyn PciExtendedCapability>,
            ]
        } else {
            vec![]
        };

        let mut extended_capabilities = extended_capabilities;

        if cxl_enabled {
            // CXL Spec mandates that a CXL root port or downstream switch port must have CXL Port DVSEC
            // and CXL Flex Bus Port DVSEC.
            extended_capabilities.push(Box::new(CxlPortDvsecExtendedCapability::new()));
            let mut flex_bus_dvsec = CxlFlexBusPortDvsecExtendedCapability::new();
            if let Some(capability) = settings.cxl_flex_bus_port_capability {
                flex_bus_dvsec = flex_bus_dvsec
                    .with_cache_capable(capability.cache_capable())
                    .with_mem_capable(capability.mem_capable())
                    .with_optional_capabilities(
                        capability.cache_capable(),
                        capability.cxl_68b_flit_and_vh_capable(),
                        capability.cxl_multi_logical_device_capable(),
                        capability.cxl_latency_optimized_256b_flit_capable(),
                        capability.cxl_pbr_flit_capable(),
                    );
            }
            extended_capabilities.push(Box::new(flex_bus_dvsec));

            if let Some(locator_capability) = cxl_locator_capability {
                extended_capabilities.push(locator_capability);
            }
        }

        let cfg_space = ConfigSpaceType1Emulator::new_with_bars(
            hardware_ids,
            vec![Box::new(pcie_cap), Box::new(msi_capability)],
            extended_capabilities,
            bars,
        )
        .with_multi_function_bit(multi_function);

        Self {
            name: port_name,
            cfg_space,
            link: None,
            bar,
            cxl_component_registers,
        }
    }

    /// Resolves a guest physical address to a BAR index + BAR-relative offset.
    pub(crate) fn find_bar(&self, addr: u64) -> Option<(u8, u64)> {
        self.cfg_space.find_bar(addr)
    }

    /// Saves optional per-port CXL component-register state.
    ///
    /// Ports without CXL component-register backing return `None`.
    pub(crate) fn save_cxl_component_registers_state(
        &mut self,
    ) -> Result<Option<CxlComponentRegistersSavedState>, SaveError> {
        self.cxl_component_registers
            .as_mut()
            .map(|regs| regs.save())
            .transpose()
    }

    /// Restores optional per-port CXL component-register state.
    ///
    /// State presence must match the current port topology, otherwise restore fails
    /// with an invalid-saved-state error.
    pub(crate) fn restore_cxl_component_registers_state(
        &mut self,
        state: Option<CxlComponentRegistersSavedState>,
    ) -> Result<(), RestoreError> {
        match (&mut self.cxl_component_registers, state) {
            (Some(current), Some(saved)) => current.restore(saved)?,
            (None, None) => {}
            (Some(_), None) => {
                return Err(RestoreError::InvalidSavedState(anyhow::anyhow!(
                    "missing CXL component-register state"
                )));
            }
            (None, Some(_)) => {
                return Err(RestoreError::InvalidSavedState(anyhow::anyhow!(
                    "unexpected CXL component-register state"
                )));
            }
        }

        Ok(())
    }

    /// Handles BAR reads for this port using subregion semantics.
    ///
    /// CXL component-register accesses are redirected into `CxlComponentRegisters`;
    /// unsupported or out-of-window accesses are handled as reserved reads.
    pub(crate) fn bar_mmio_read(&mut self, bar: u8, bar_offset: u64, data: &mut [u8]) -> IoResult {
        if bar != 0 {
            tracelimit::warn_ratelimited!(bar, "unsupported port BAR read");
            data.fill(0xff);
            return IoResult::Ok;
        }

        let Some(bar_cfg) = &self.bar else {
            tracelimit::warn_ratelimited!(bar, "BAR read without BAR configuration");
            data.fill(0xff);
            return IoResult::Ok;
        };

        let access_end = match bar_offset.checked_add(data.len() as u64) {
            Some(end) => end,
            None => {
                data.fill(0xff);
                return IoResult::Ok;
            }
        };

        let Some(subregion) = bar_cfg.subregions.iter().find(|subregion| {
            let Some(subregion_end) = subregion.offset.checked_add(subregion.size_bytes) else {
                return false;
            };

            bar_offset >= subregion.offset && access_end <= subregion_end
        }) else {
            tracelimit::warn_ratelimited!(
                offset = bar_offset,
                size = data.len(),
                "BAR read outside configured subregions"
            );
            data.fill(0);
            return IoResult::Ok;
        };

        match subregion.kind {
            PortBarSubregionKind::CxlComponentRegisters => {
                let Some(component_registers) = self.cxl_component_registers.as_ref() else {
                    tracelimit::warn_ratelimited!(
                        "CXL component register BAR read without component-register backing"
                    );
                    data.fill(0);
                    return IoResult::Ok;
                };

                let Some(relative_offset) = bar_offset.checked_sub(subregion.offset) else {
                    data.fill(0);
                    return IoResult::Ok;
                };

                if let Err(err) =
                    validate_cxl_component_register_access(relative_offset, data.len())
                {
                    return IoResult::Err(err);
                }

                let Ok(relative_offset) = u16::try_from(relative_offset) else {
                    data.fill(0);
                    return IoResult::Ok;
                };

                match component_registers.read(relative_offset, data) {
                    IoResult::Err(IoError::InvalidRegister) => {
                        data.fill(0);
                        IoResult::Ok
                    }
                    res => res,
                }
            }
            PortBarSubregionKind::MsiXTable | PortBarSubregionKind::MsiXPba => {
                // MSI-X BAR subregions are not emulated by this port yet.
                tracelimit::warn_ratelimited!(
                    "read BAR subregion of kind {:?}, offset 0x{:x}, size 0x{:x}",
                    subregion.kind,
                    subregion.offset,
                    subregion.size_bytes
                );
                data.fill(0);
                IoResult::Ok
            }
        }
    }

    /// Handles BAR writes for this port using subregion semantics.
    ///
    /// CXL component-register accesses are redirected into `CxlComponentRegisters`;
    /// unsupported or out-of-window accesses are treated as handled writes.
    pub(crate) fn bar_mmio_write(&mut self, bar: u8, bar_offset: u64, data: &[u8]) -> IoResult {
        if bar != 0 {
            tracelimit::warn_ratelimited!(bar, "unsupported port BAR write");
            return IoResult::Ok;
        }

        let Some(bar_cfg) = &self.bar else {
            tracelimit::warn_ratelimited!(bar, "BAR write without BAR configuration");
            return IoResult::Ok;
        };

        let access_end = match bar_offset.checked_add(data.len() as u64) {
            Some(end) => end,
            None => {
                return IoResult::Ok;
            }
        };

        let Some(subregion) = bar_cfg.subregions.iter().find(|subregion| {
            let Some(subregion_end) = subregion.offset.checked_add(subregion.size_bytes) else {
                return false;
            };

            bar_offset >= subregion.offset && access_end <= subregion_end
        }) else {
            tracelimit::warn_ratelimited!(
                offset = bar_offset,
                size = data.len(),
                "BAR write outside configured subregions"
            );
            return IoResult::Ok;
        };

        match subregion.kind {
            PortBarSubregionKind::CxlComponentRegisters => {
                let Some(component_registers) = self.cxl_component_registers.as_mut() else {
                    tracelimit::warn_ratelimited!(
                        "CXL component register BAR write without component-register backing"
                    );
                    return IoResult::Ok;
                };

                let Some(relative_offset) = bar_offset.checked_sub(subregion.offset) else {
                    return IoResult::Ok;
                };

                if let Err(err) =
                    validate_cxl_component_register_access(relative_offset, data.len())
                {
                    return IoResult::Err(err);
                }

                let Ok(relative_offset) = u16::try_from(relative_offset) else {
                    return IoResult::Ok;
                };

                match component_registers.write(relative_offset, data) {
                    IoResult::Err(IoError::InvalidRegister) => IoResult::Ok,
                    res => res,
                }
            }
            PortBarSubregionKind::MsiXTable | PortBarSubregionKind::MsiXPba => {
                // MSI-X BAR subregions are not emulated by this port yet.
                tracelimit::warn_ratelimited!(
                    "write BAR subregion of kind {:?}, offset 0x{:x}, size 0x{:x}",
                    subregion.kind,
                    subregion.offset,
                    subregion.size_bytes
                );
                IoResult::Ok
            }
        }
    }

    /// Returns a clone of the config space emulator's shared bus range.
    ///
    /// The returned handle shares the same underlying atomic as the
    /// emulator — writes, resets, and restores are reflected automatically.
    pub fn bus_range(&self) -> AssignedBusRange {
        self.cfg_space.bus_range()
    }

    /// Send the hot-plug MSI if the hot-plug interrupt condition just became true.
    ///
    /// See [`PciExpressCapability::update_hotplug_notify`]. Runs after hot-plug events and
    /// after guest writes, so an event that arrived while the interrupt was off is signalled
    /// when the guest enables it.
    fn notify_hotplug(&self, cause: HotplugNotifyCause) {
        let due = self
            .cfg_space
            .capabilities()
            .iter()
            .find_map(|cap| cap.as_pci_express())
            .is_some_and(|pcie| pcie.update_hotplug_notify(cause));

        if due {
            if let Some(interrupt) = self
                .cfg_space
                .capabilities()
                .iter()
                .find_map(|cap| cap.as_msi_cap())
                .and_then(|msi| msi.interrupt())
            {
                interrupt.deliver();
            }
        }
    }

    /// Write this port's own configuration space on behalf of the guest.
    ///
    /// Guest writes must come through here rather than go straight to `cfg_space`, so that a
    /// write enabling the hot-plug interrupt while an event is pending sends that event's MSI.
    ///
    /// A write that turns slot power off or on also puts the attached card into the state
    /// power loss leaves it in; see [`Self::reset_card_for_slot_power`].
    pub fn cfg_write(&mut self, addr: PciConfigAddress, value: ByteEnabledDwordWrite) -> IoResult {
        let power_was_off = self.slot_power_off();
        let result = self.cfg_space.write(addr, value);
        if self.slot_power_off() != power_was_off {
            self.reset_card_for_slot_power();
        }
        self.notify_hotplug(HotplugNotifyCause::GuestWrite);
        result
    }

    /// Whether the guest has this slot's power off (Power Controller Control set, PCIe Base
    /// 7.5.3.10).
    ///
    /// While it is, the card stays attached but answers no configuration request: an
    /// unpowered slot has no link, and a Downstream Port in DL_Down completes a configuration
    /// request for its secondary side with Unsupported Request (PCIe Base 2.9.1), which the
    /// CPU reads as all-ones. The card is detached only once the power indicator is off too
    /// (see [`PciExpressCapability::hotplug_eject_complete`]).
    ///
    /// Derived from Slot Control, so a VM saved with the slot off restores with the gate in
    /// place.
    fn slot_power_off(&self) -> bool {
        self.cfg_space
            .capabilities()
            .iter()
            .find_map(|cap| cap.as_pci_express())
            .is_some_and(|pcie| pcie.slot_power_off())
    }

    /// Put the attached card into the state a slot power cycle leaves it in, as far as its
    /// configuration space reaches: Command at its reset value 0 (memory and I/O decode and
    /// Bus Master off) and MSI and MSI-X disabled, on every function.
    ///
    /// Runs on both power transitions. With decode off the card unmaps its BARs, and with
    /// MSI and MSI-X off it raises no interrupt.
    ///
    /// Three limits:
    /// * DMA continues. No openvmm device consults Bus Master, so a card with work queued
    ///   can still write guest memory while the slot is off.
    /// * Functions behind a switch are reached through the bus numbers the guest programmed.
    ///   A guest that narrows or clears them first leaves the hidden functions enabled.
    /// * Power-on restores only Command and MSI/MSI-X. BAR addresses and the card's internal
    ///   state are not reset, because a card's reset is asynchronous and cannot run from a
    ///   configuration write. A guest powering the slot on re-enumerates the card.
    ///
    /// The writes bypass the slot-power gate and reach every function on every bus behind
    /// the port, up to the subordinate bus the guest programmed, a switch's downstream
    /// devices and ARI functions above 7 included.
    fn reset_card_for_slot_power(&mut self) {
        let buses = self.cfg_space.assigned_bus_range();
        let (secondary, subordinate) = (*buses.start(), *buses.end());
        let Some((_, card)) = &mut self.link else {
            return;
        };
        // All-ones: nothing answered, or the card defers config reads, which this synchronous
        // path cannot wait for. Such a card is still gated but keeps its decode and interrupts.
        let function0 = CardFunction {
            card: card.as_mut(),
            access: PciConfigAccessType::Type0,
            bus: secondary,
            devfn: 0,
        }
        .read(HeaderType00::DEVICE_VENDOR.0);
        if function0 & 0xffff == 0xffff {
            tracing::debug!("slot power change: card header unreadable, card state not reset");
            return;
        }
        // Only the card sits on the secondary bus; the buses below it are behind the card's
        // own bridges and take Type 1 requests.
        power_cycle_reset_bus(card.as_mut(), PciConfigAccessType::Type0, secondary);
        for bus in (secondary..=subordinate).skip(1) {
            power_cycle_reset_bus(card.as_mut(), PciConfigAccessType::Type1, bus);
        }
    }

    /// Forward a configuration space read to the connected device.
    /// Supports routing components for multi-level hierarchies.
    pub fn forward_cfg_read_with_routing(
        &mut self,
        addr: PciConfigAddress,
        mut value: ByteEnabledDwordRead<'_>,
    ) -> IoResult {
        let bus_range = self.cfg_space.assigned_bus_range();

        // If the bus range is 0..=0, this indicates invalid/uninitialized bus configuration,
        // and the access should not have been routed to this port.
        if bus_range == (0..=0) {
            tracelimit::warn_ratelimited!("invalid access: port bus number range not configured");
            value.set(!0);
            return IoResult::Ok;
        }

        // If the bus number is not within the port's bus range, the access should not have been
        // routed to this port.
        if !bus_range.contains(&addr.bus) {
            tracelimit::warn_ratelimited!(
                "bus number to access not within port's bus number range"
            );
            value.set(!0);
            return IoResult::Ok;
        }

        // Read whether ARI Forwarding is enabled on this port before borrowing the
        // connected device, to avoid overlapping borrows of `self`.
        let ari_forwarding_enabled = self
            .cfg_space
            .capabilities()
            .iter()
            .find_map(|cap| cap.as_pci_express())
            .is_some_and(|pcie| pcie.ari_forwarding_enable());

        let slot_power_off = self.slot_power_off();

        // If there is no device connected to the port, then we should return all-1s.
        let Some((_, device)) = &mut self.link else {
            tracing::trace!("no device connected to port");
            value.set(!0);
            return IoResult::Ok;
        };

        // An unpowered card answers nothing; see `slot_power_off`.
        if slot_power_off {
            tracing::trace!("config read below a powered-off slot");
            value.set(!0);
            return IoResult::Ok;
        }

        // Determine how to route the request. If the target bus is this port's secondary
        // bus, the Type 1 access must be turned into a Type 0 access to the connected
        // device. Per PCIe Base Spec 7.0 §7.3.3, a downstream port only decodes Device
        // Number 0, so a request to a non-zero device number is an Unsupported Request --
        // unless ARI Forwarding is enabled (§6.13), in which case the full 8-bit devfn
        // carries an ARI function number and must be forwarded. Without this gate, an
        // ARI endpoint's functions numbered > 7 are aliased under phantom device numbers.
        let new_access_type = if addr.bus == *bus_range.start() {
            if addr.device() == 0 || ari_forwarding_enabled {
                PciConfigAccessType::Type0
            } else {
                tracing::trace!(
                    device = addr.device(),
                    "config read to non-zero device below downstream port without ARI forwarding; unsupported request"
                );
                value.set(!0);
                return IoResult::Ok;
            }
        } else {
            PciConfigAccessType::Type1
        };

        device
            .pci_cfg_read_with_routing(new_access_type, addr, value.reborrow())
            .unwrap_or_else(|| {
                tracelimit::warn_ratelimited!("failed to read from connected device");
                value.set(!0);
                IoResult::Ok
            })
    }

    /// Forward a configuration space write to the connected device.
    /// Supports routing components for multi-level hierarchies.
    pub fn forward_cfg_write_with_routing(
        &mut self,
        addr: PciConfigAddress,
        value: ByteEnabledDwordWrite,
    ) -> IoResult {
        let bus_range = self.cfg_space.assigned_bus_range();

        // If the bus range is 0..=0, this indicates invalid/uninitialized bus configuration,
        // and the access should not have been routed to this port.
        if bus_range == (0..=0) {
            tracelimit::warn_ratelimited!("invalid access: port bus number range not configured");
            return IoResult::Ok;
        }

        // If the bus number is not within the port's bus range, the access should not have been
        // routed to this port.
        if !bus_range.contains(&addr.bus) {
            tracelimit::warn_ratelimited!(
                "bus number to access not within port's bus number range"
            );
            return IoResult::Ok;
        }

        // Read whether ARI Forwarding is enabled on this port before borrowing the
        // connected device, to avoid overlapping borrows of `self`.
        let ari_forwarding_enabled = self
            .cfg_space
            .capabilities()
            .iter()
            .find_map(|cap| cap.as_pci_express())
            .is_some_and(|pcie| pcie.ari_forwarding_enable());

        let slot_power_off = self.slot_power_off();

        // If there is no device connected to the port, then we should just drop the access.
        let Some((_, device)) = &mut self.link else {
            tracelimit::warn_ratelimited!("no device connected to port");
            return IoResult::Ok;
        };

        // An unpowered card takes no write; see `slot_power_off`.
        if slot_power_off {
            tracing::trace!("config write below a powered-off slot dropped");
            return IoResult::Ok;
        }

        // Determine how to route the request. If the target bus is this port's secondary
        // bus, the Type 1 access must be turned into a Type 0 access to the connected
        // device. Per PCIe Base Spec 7.0 §7.3.3, a downstream port only decodes Device
        // Number 0, so a request to a non-zero device number is an Unsupported Request --
        // unless ARI Forwarding is enabled (§6.13), in which case the full 8-bit devfn
        // carries an ARI function number and must be forwarded. Without this gate, an
        // ARI endpoint's functions numbered > 7 are aliased under phantom device numbers.
        let new_access_type = if addr.bus == *bus_range.start() {
            if addr.device() == 0 || ari_forwarding_enabled {
                PciConfigAccessType::Type0
            } else {
                tracing::trace!(
                    device = addr.device(),
                    "config write to non-zero device below downstream port without ARI forwarding; unsupported request"
                );
                return IoResult::Ok;
            }
        } else {
            PciConfigAccessType::Type1
        };

        device
            .pci_cfg_write_with_routing(new_access_type, addr, value)
            .unwrap_or_else(|| {
                tracelimit::warn_ratelimited!("failed to write to connected device");
                IoResult::Ok
            })
    }

    /// Connect a device to this specific port by exact name match.
    pub fn add_pcie_device(
        &mut self,
        port_name: &str,
        device_name: &str,
        device: Box<dyn GenericPciBusDevice>,
    ) -> anyhow::Result<()> {
        // Only connect if the name exactly matches this port's name
        if port_name == self.name.as_str() {
            // Check if there's already a device connected
            if self.link.is_some() {
                bail!("port is already occupied");
            }

            // Connect the device to this port
            self.link = Some((device_name.into(), device));

            // Set presence detect state to true when a device is connected
            self.cfg_space.set_presence_detect_state(true);

            return Ok(());
        }

        // If the name doesn't match, fail immediately (no forwarding)
        bail!("port name does not match")
    }

    /// Disconnect the device previously attached with [`Self::add_pcie_device`].
    pub fn remove_pcie_device(&mut self) -> anyhow::Result<()> {
        if self.link.is_none() {
            bail!("port '{}' is empty", self.name);
        }

        self.link = None;
        self.cfg_space.set_presence_detect_state(false);
        Ok(())
    }

    /// Hot-add a device to this port at runtime.
    ///
    /// Unlike `add_pcie_device`, this method verifies the port is hotplug-capable
    /// and fires MSI to notify the guest's pciehp driver.
    pub fn hotplug_add_device(
        &mut self,
        device_name: &str,
        device: Box<dyn GenericPciBusDevice>,
    ) -> anyhow::Result<()> {
        let is_hotplug_capable = self
            .cfg_space
            .capabilities()
            .iter()
            .find_map(|cap| cap.as_pci_express())
            .is_some_and(|pcie| pcie.slot_capabilities().hot_plug_capable());

        if !is_hotplug_capable {
            bail!("port '{}' is not hotplug capable", self.name);
        }
        if self.link.is_some() {
            bail!("port '{}' is already occupied", self.name);
        }

        self.link = Some((device_name.into(), device));

        // Atomically set presence + link active + changed bits, then fire MSI
        for cap in self.cfg_space.capabilities().iter() {
            if let Some(pcie) = cap.as_pci_express() {
                pcie.set_hotplug_state(true);
            }
        }
        self.notify_hotplug(HotplugNotifyCause::Event);
        Ok(())
    }

    /// Ask the guest to release the device on this port, keeping the endpoint reachable.
    ///
    /// Presses the attention button unless the guest still holds or is acting on an earlier
    /// press (see [`PciExpressCapability::request_hotplug_eject`] for the decision), and
    /// sends the hot-plug MSI if that raised the interrupt condition. The device stays
    /// attached so that a guest driver whose teardown still talks to it (Linux virtio_pci's
    /// reset polls the device status) can finish. Detach with
    /// [`Self::hotplug_remove_device`] once the returned receiver fires.
    ///
    /// # Errors
    ///
    /// Fails if the port is empty, lacks a PCIe capability, or cannot start ejection
    /// (see [`pci_core::capabilities::pci_express::PcieEjectError`]).
    pub fn request_hotplug_remove_device(&mut self) -> anyhow::Result<mesh::OneshotReceiver<()>> {
        if self.link.is_none() {
            bail!("port '{}' is empty", self.name);
        }
        let completion = self
            .cfg_space
            .capabilities()
            .iter()
            .find_map(|cap| cap.as_pci_express())
            .ok_or_else(|| anyhow::anyhow!("port '{}' has no PCIe capability", self.name))?
            .request_hotplug_eject()?;
        // A press while another event is still unacknowledged raises no second MSI, and a
        // press while the guest has the interrupt masked is delivered when it unmasks.
        self.notify_hotplug(HotplugNotifyCause::Event);
        Ok(completion)
    }

    /// Hot-remove the device from this port at runtime.
    ///
    /// With `orderly`, the caller has waited for the receiver from
    /// [`Self::request_hotplug_remove_device`]; slot power and the power indicator are
    /// checked again here, under the same lock that disconnects the endpoint, because the
    /// guest can power the slot back on after signalling (a reboot, or a removal it
    /// cancelled). A slot found powered again leaves the device attached and fails.
    /// Without `orderly` this is a surprise removal, whatever state the slot is in.
    pub fn hotplug_remove_device(&mut self, orderly: bool) -> anyhow::Result<()> {
        let pcie = self
            .cfg_space
            .capabilities()
            .iter()
            .find_map(|cap| cap.as_pci_express());

        if !pcie.is_some_and(|pcie| pcie.slot_capabilities().hot_plug_capable()) {
            bail!("port '{}' is not hotplug capable", self.name);
        }
        if self.link.is_none() {
            bail!("port '{}' is empty", self.name);
        }
        if orderly && !pcie.is_some_and(|pcie| pcie.hotplug_eject_complete()) {
            bail!(
                "PCIe slot controls changed before removal on port '{}'; device remains attached",
                self.name
            );
        }

        self.link = None;

        // Atomically clear presence + link active + set changed bits, then fire MSI
        for cap in self.cfg_space.capabilities().iter() {
            if let Some(pcie) = cap.as_pci_express() {
                pcie.set_hotplug_state(false);
            }
        }
        self.notify_hotplug(HotplugNotifyCause::Event);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::TestPciDevice;
    use crate::test_helpers::TestPcieMmioRegistration;
    use chipset_device::io::IoResult;
    use cxl_spec::pci_registers::flex_bus_port_dvsec::CxlFlexBusPortDvsecCapability;
    use parking_lot::Mutex;
    use pci_bus::GenericPciBusDevice;
    use pci_core::spec::hwid::HardwareIds;
    use pci_core::test_helpers::TestCfgAccess;
    use std::sync::Arc;

    fn make_cxl_bar_port() -> PcieDownstreamPort {
        use pci_core::spec::hwid::{ClassCode, ProgrammingInterface, Subclass};

        let hardware_ids = HardwareIds {
            vendor_id: 0x1234,
            device_id: 0x5678,
            revision_id: 0,
            prog_if: ProgrammingInterface::NONE,
            sub_class: Subclass::BRIDGE_PCI_TO_PCI,
            base_class: ClassCode::BRIDGE,
            type0_sub_vendor_id: 0,
            type0_sub_system_id: 0,
        };

        let mut mmio = TestPcieMmioRegistration {};
        let msi_target = MsiTarget::disconnected();
        PcieDownstreamPort::new(
            "cxl-bar-port",
            hardware_ids,
            DevicePortType::RootPort,
            false,
            None,
            &msi_target,
            PciePortSettings {
                attention_button: false,
                acs_capabilities_supported: 0,
                cxl_flex_bus_port_capability: Some(
                    CxlFlexBusPortDvsecCapability::new().with_mem_capable(true),
                ),
                tlp_prefixing_supported: None,
            },
            Some(&mut mmio),
            Some(PortBarDefinition {
                index: 0,
                size_bytes: 0x1000,
                subregions: vec![PortBarSubregionDefinition {
                    kind: PortBarSubregionKind::CxlComponentRegisters,
                    offset: 0,
                    size_bytes: 0x1000,
                }],
            }),
        )
    }

    #[derive(Default, Debug, Clone, PartialEq, Eq)]
    struct RoutingStats {
        direct_reads: usize,
        direct_writes: usize,
        type0_reads: Vec<PciConfigAddress>,
        type0_writes: Vec<PciConfigAddress>,
        type1_reads: Vec<PciConfigAddress>,
        type1_writes: Vec<PciConfigAddress>,
    }

    struct MultiFunctionMockDevice {
        stats: Arc<Mutex<RoutingStats>>,
    }

    impl GenericPciBusDevice for MultiFunctionMockDevice {
        fn pci_cfg_read(
            &mut self,
            _offset: u16,
            _value: ByteEnabledDwordRead<'_>,
        ) -> Option<IoResult> {
            self.stats.lock().direct_reads += 1;
            Some(IoResult::Ok)
        }

        fn pci_cfg_write(
            &mut self,
            _offset: u16,
            _value: ByteEnabledDwordWrite,
        ) -> Option<IoResult> {
            self.stats.lock().direct_writes += 1;
            Some(IoResult::Ok)
        }

        fn pci_cfg_read_with_routing(
            &mut self,
            access_type: PciConfigAccessType,
            address: PciConfigAddress,
            mut value: ByteEnabledDwordRead<'_>,
        ) -> Option<IoResult> {
            let mut stats = self.stats.lock();
            match access_type {
                PciConfigAccessType::Type0 => stats.type0_reads.push(address),
                PciConfigAccessType::Type1 => stats.type1_reads.push(address),
            }
            value.set(0x1234_5678);
            Some(IoResult::Ok)
        }

        fn pci_cfg_write_with_routing(
            &mut self,
            access_type: PciConfigAccessType,
            address: PciConfigAddress,
            _value: ByteEnabledDwordWrite,
        ) -> Option<IoResult> {
            let mut stats = self.stats.lock();
            match access_type {
                PciConfigAccessType::Type0 => stats.type0_writes.push(address),
                PciConfigAccessType::Type1 => stats.type1_writes.push(address),
            }
            Some(IoResult::Ok)
        }
    }

    #[test]
    fn test_add_remove_pcie_device_updates_presence_detect_state() {
        use pci_core::spec::hwid::{ClassCode, ProgrammingInterface, Subclass};

        // Create a port with hotplug support
        let hardware_ids = HardwareIds {
            vendor_id: 0x1234,
            device_id: 0x5678,
            revision_id: 0,
            prog_if: ProgrammingInterface::NONE,
            sub_class: Subclass::BRIDGE_PCI_TO_PCI,
            base_class: ClassCode::BRIDGE,
            type0_sub_vendor_id: 0,
            type0_sub_system_id: 0,
        };

        let msi_conn = pci_core::msi::MsiConnection::new();
        let mut port = PcieDownstreamPort::new(
            "test-port",
            hardware_ids,
            DevicePortType::RootPort,
            false,
            Some(1), // Enable hotplug with slot number 1
            &msi_conn.target(),
            PciePortSettings::default(),
            None,
            None,
        );

        // Initially, presence detect state should be 0
        let slot_status_val = port.cfg_space.read_u32(0x58); // 0x40 (cap start) + 0x18 (slot control/status)
        let initial_presence_detect = (slot_status_val >> 22) & 0x1; // presence_detect_state is bit 6 of slot status
        assert_eq!(
            initial_presence_detect, 0,
            "Initial presence detect state should be 0"
        );

        // Add a device to the port
        let mock_device = Box::new(TestPciDevice);
        let result = port.add_pcie_device("test-port", "mock-device", mock_device);
        assert!(result.is_ok(), "Adding device should succeed");

        // Check that presence detect state is now 1
        let slot_status_val = port.cfg_space.read_u32(0x58); // 0x40 (cap start) + 0x18 (slot control/status)
        let present_presence_detect = (slot_status_val >> 22) & 0x1;
        assert_eq!(
            present_presence_detect, 1,
            "Presence detect state should be 1 after adding device"
        );

        port.remove_pcie_device()
            .expect("removing the connected device should succeed");
        assert!(port.link.is_none());
        assert_eq!((port.cfg_space.read_u32(0x58) >> 22) & 0x1, 0);

        let error = port
            .remove_pcie_device()
            .expect_err("removing from an empty port should fail");
        assert_eq!(error.to_string(), "port 'test-port' is empty");
    }

    #[test]
    fn test_add_pcie_device_without_hotplug() {
        use pci_core::spec::hwid::{ClassCode, ProgrammingInterface, Subclass};

        // Create a port without hotplug support
        let hardware_ids = HardwareIds {
            vendor_id: 0x1234,
            device_id: 0x5678,
            revision_id: 0,
            prog_if: ProgrammingInterface::NONE,
            sub_class: Subclass::BRIDGE_PCI_TO_PCI,
            base_class: ClassCode::BRIDGE,
            type0_sub_vendor_id: 0,
            type0_sub_system_id: 0,
        };

        let msi_conn = pci_core::msi::MsiConnection::new();
        let mut port = PcieDownstreamPort::new(
            "test-port",
            hardware_ids,
            DevicePortType::RootPort,
            false,
            None, // No hotplug
            &msi_conn.target(),
            PciePortSettings::default(),
            None,
            None,
        );

        // Add a device to the port (should not panic even without hotplug support)
        let mock_device = Box::new(TestPciDevice);
        let result = port.add_pcie_device("test-port", "mock-device", mock_device);
        assert!(
            result.is_ok(),
            "Adding device should succeed even without hotplug support"
        );
    }

    #[test]
    fn test_direct_child_bus_reads_use_forward_for_multifunction_devices() {
        use pci_core::spec::hwid::{ClassCode, ProgrammingInterface, Subclass};

        let hardware_ids = HardwareIds {
            vendor_id: 0x1234,
            device_id: 0x5678,
            revision_id: 0,
            prog_if: ProgrammingInterface::NONE,
            sub_class: Subclass::BRIDGE_PCI_TO_PCI,
            base_class: ClassCode::BRIDGE,
            type0_sub_vendor_id: 0,
            type0_sub_system_id: 0,
        };

        let msi_target = MsiTarget::disconnected();
        let mut port = PcieDownstreamPort::new(
            "test-port",
            hardware_ids,
            DevicePortType::RootPort,
            false,
            None,
            &msi_target,
            PciePortSettings::default(),
            None,
            None,
        );

        port.cfg_space.write_u32(0x18, (1u32 << 16) | (1u32 << 8));

        let stats = Arc::new(Mutex::new(RoutingStats::default()));
        port.link = Some((
            "mf-device".into(),
            Box::new(MultiFunctionMockDevice {
                stats: Arc::clone(&stats),
            }),
        ));

        let mut value = 0;
        // All accesses on the secondary bus go through the linked device's
        // Type 0 routing hook, which is responsible for dispatching function 0
        // to its own config space.
        assert!(matches!(
            port.forward_cfg_read_with_routing(
                PciConfigAddress::new(1, 0, 0x10 / 4).unwrap(),
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value)
            ),
            IoResult::Ok
        ));
        assert!(matches!(
            port.forward_cfg_read_with_routing(
                PciConfigAddress::new(1, 3, 0x14 / 4).unwrap(),
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value)
            ),
            IoResult::Ok
        ));

        let stats = stats.lock().clone();
        assert_eq!(stats.direct_reads, 0);
        assert_eq!(
            stats.type0_reads,
            vec![
                PciConfigAddress::new(1, 0, 0x10 / 4).unwrap(),
                PciConfigAddress::new(1, 3, 0x14 / 4).unwrap()
            ]
        );
    }

    #[test]
    fn test_direct_child_bus_writes_use_forward_for_multifunction_devices() {
        use pci_core::spec::hwid::{ClassCode, ProgrammingInterface, Subclass};

        let hardware_ids = HardwareIds {
            vendor_id: 0x1234,
            device_id: 0x5678,
            revision_id: 0,
            prog_if: ProgrammingInterface::NONE,
            sub_class: Subclass::BRIDGE_PCI_TO_PCI,
            base_class: ClassCode::BRIDGE,
            type0_sub_vendor_id: 0,
            type0_sub_system_id: 0,
        };

        let msi_conn = pci_core::msi::MsiConnection::new();
        let mut port = PcieDownstreamPort::new(
            "test-port",
            hardware_ids,
            DevicePortType::RootPort,
            false,
            None,
            &msi_conn.target(),
            PciePortSettings::default(),
            None,
            None,
        );

        port.cfg_space.write_u32(0x18, (1u32 << 16) | (1u32 << 8));

        let stats = Arc::new(Mutex::new(RoutingStats::default()));
        port.link = Some((
            "mf-device".into(),
            Box::new(MultiFunctionMockDevice {
                stats: Arc::clone(&stats),
            }),
        ));

        // All accesses on the secondary bus go through the linked device's
        // Type 0 routing hook, which is responsible for dispatching function 0
        // to its own config space.
        assert!(matches!(
            port.forward_cfg_write_with_routing(
                PciConfigAddress::new(1, 0, 0x10 / 4).unwrap(),
                ByteEnabledDwordWrite::with_all_bytes_enabled(0xAAAA_0000)
            ),
            IoResult::Ok
        ));
        assert!(matches!(
            port.forward_cfg_write_with_routing(
                PciConfigAddress::new(1, 2, 0x14 / 4).unwrap(),
                ByteEnabledDwordWrite::with_all_bytes_enabled(0xBBBB_0000)
            ),
            IoResult::Ok
        ));

        let stats = stats.lock().clone();
        assert_eq!(stats.direct_writes, 0);
        assert_eq!(
            stats.type0_writes,
            vec![
                PciConfigAddress::new(1, 0, 0x10 / 4).unwrap(),
                PciConfigAddress::new(1, 2, 0x14 / 4).unwrap()
            ]
        );
    }

    /// Builds a root port with secondary bus 1 and a linked mock device, returning
    /// the port and a handle to the device's routing stats.
    fn make_root_port_with_linked_device() -> (PcieDownstreamPort, Arc<Mutex<RoutingStats>>) {
        use pci_core::spec::hwid::{ClassCode, ProgrammingInterface, Subclass};

        let hardware_ids = HardwareIds {
            vendor_id: 0x1234,
            device_id: 0x5678,
            revision_id: 0,
            prog_if: ProgrammingInterface::NONE,
            sub_class: Subclass::BRIDGE_PCI_TO_PCI,
            base_class: ClassCode::BRIDGE,
            type0_sub_vendor_id: 0,
            type0_sub_system_id: 0,
        };

        let msi_target = MsiTarget::disconnected();
        let mut port = PcieDownstreamPort::new(
            "test-port",
            hardware_ids,
            DevicePortType::RootPort,
            false,
            None,
            &msi_target,
            PciePortSettings::default(),
            None,
            None,
        );

        // Set the secondary and subordinate bus numbers to 1, giving the port an
        // assigned (secondary) bus range of 1..=1. Primary bus number stays 0.
        port.cfg_space.write_u32(0x18, (1u32 << 16) | (1u32 << 8));

        let stats = Arc::new(Mutex::new(RoutingStats::default()));
        port.link = Some((
            "mf-device".into(),
            Box::new(MultiFunctionMockDevice {
                stats: Arc::clone(&stats),
            }),
        ));

        (port, stats)
    }

    #[test]
    fn test_secondary_bus_nonzero_device_without_ari_is_unsupported_request() {
        let (mut port, stats) = make_root_port_with_linked_device();

        // Device 0 (devfn 0x00) on the secondary bus converts to Type 0 and forwards.
        let mut value = 0;
        assert!(matches!(
            port.forward_cfg_read_with_routing(
                PciConfigAddress::new(1, 0x00, 0x10 / 4).unwrap(),
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value)
            ),
            IoResult::Ok
        ));
        assert_eq!(value, 0x1234_5678);

        // Device 1 (devfn 0x08) without ARI Forwarding is an Unsupported Request:
        // all-ones is returned and the connected device is never reached.
        let mut value = 0;
        assert!(matches!(
            port.forward_cfg_read_with_routing(
                PciConfigAddress::new(1, 0x08, 0x14 / 4).unwrap(),
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value)
            ),
            IoResult::Ok
        ));
        assert_eq!(value, !0);

        // A write to the same non-zero device is silently dropped.
        assert!(matches!(
            port.forward_cfg_write_with_routing(
                PciConfigAddress::new(1, 0x08, 0x14 / 4).unwrap(),
                ByteEnabledDwordWrite::with_all_bytes_enabled(0xDEAD_BEEF)
            ),
            IoResult::Ok
        ));

        let stats = stats.lock().clone();
        // Only the device-0 read reached the device; the non-zero device accesses did not.
        assert_eq!(
            stats.type0_reads,
            vec![PciConfigAddress::new(1, 0x00, 0x10 / 4).unwrap()]
        );
        assert!(stats.type0_writes.is_empty());
        assert!(stats.type1_reads.is_empty());
        assert!(stats.type1_writes.is_empty());
    }

    #[test]
    fn test_secondary_bus_nonzero_device_with_ari_forwards_full_devfn() {
        let (mut port, stats) = make_root_port_with_linked_device();

        // Enable ARI Forwarding in Device Control 2 (PCIe cap base 0x40 + 0x28),
        // bit 5 (0x20).
        port.cfg_space.write_u32(0x68, 0x0000_0020);
        assert_eq!(
            port.cfg_space.read_u32(0x68) & 0x20,
            0x20,
            "ARI Forwarding Enable should be set"
        );

        // ARI function 8 arrives as devfn 0x08 (device bits non-zero) and must be
        // forwarded as a Type 0 access carrying the full 8-bit function number.
        let mut value = 0;
        assert!(matches!(
            port.forward_cfg_read_with_routing(
                PciConfigAddress::new(1, 0x08, 0x10 / 4).unwrap(),
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value)
            ),
            IoResult::Ok
        ));
        assert_eq!(value, 0x1234_5678);

        assert!(matches!(
            port.forward_cfg_write_with_routing(
                PciConfigAddress::new(1, 0x30, 0x14 / 4).unwrap(),
                ByteEnabledDwordWrite::with_all_bytes_enabled(0xCAFE_0000)
            ),
            IoResult::Ok
        ));

        let stats = stats.lock().clone();
        assert_eq!(
            stats.type0_reads,
            vec![PciConfigAddress::new(1, 0x08, 0x10 / 4).unwrap()]
        );
        assert_eq!(
            stats.type0_writes,
            vec![PciConfigAddress::new(1, 0x30, 0x14 / 4).unwrap()]
        );
        assert!(stats.type1_reads.is_empty());
        assert!(stats.type1_writes.is_empty());
    }

    #[test]
    fn test_port_cfg_space_save_restore() {
        use pci_core::spec::hwid::{ClassCode, ProgrammingInterface, Subclass};
        use vmcore::save_restore::SaveRestore;

        let hardware_ids = HardwareIds {
            vendor_id: 0x1234,
            device_id: 0x5678,
            revision_id: 0,
            prog_if: ProgrammingInterface::NONE,
            sub_class: Subclass::BRIDGE_PCI_TO_PCI,
            base_class: ClassCode::BRIDGE,
            type0_sub_vendor_id: 0,
            type0_sub_system_id: 0,
        };

        let msi_conn = pci_core::msi::MsiConnection::new();
        let mut port = PcieDownstreamPort::new(
            "test-port",
            hardware_ids,
            DevicePortType::RootPort,
            false,
            None,
            &msi_conn.target(),
            PciePortSettings::default(),
            None,
            None,
        );

        // Program bridge bus numbers (Type1 register at offset 0x18).
        port.cfg_space.write_u32(0x18, 0x0012_1000);
        assert_eq!(port.cfg_space.assigned_bus_range(), 0x10..=0x12);

        let saved = port.cfg_space.save().expect("save should succeed");

        // Change state away from saved values.
        port.cfg_space.write_u32(0x18, 0x0000_0000);
        assert_eq!(port.cfg_space.assigned_bus_range(), 0..=0);

        port.cfg_space
            .restore(saved)
            .expect("restore should succeed");
        assert_eq!(port.cfg_space.assigned_bus_range(), 0x10..=0x12);
    }

    #[test]
    fn test_filter_acs_capabilities_for_bridge_type() {
        assert_eq!(
            filter_acs_capabilities_for_bridge(&DevicePortType::RootPort, 0x00ff),
            0x00df
        );
        assert_eq!(
            filter_acs_capabilities_for_bridge(&DevicePortType::DownstreamSwitchPort, 0x00ff),
            0x00df
        );
        assert_eq!(
            filter_acs_capabilities_for_bridge(&DevicePortType::UpstreamSwitchPort, 0x00ff),
            0
        );
        assert_eq!(
            filter_acs_capabilities_for_bridge(&DevicePortType::Endpoint, 0x00ff),
            0
        );
    }

    #[test]
    fn test_root_port_adds_acs_only_when_non_zero() {
        use pci_core::spec::caps::ExtendedCapabilityId;
        use pci_core::spec::hwid::{ClassCode, ProgrammingInterface, Subclass};

        let hardware_ids = HardwareIds {
            vendor_id: 0x1234,
            device_id: 0x5678,
            revision_id: 0,
            prog_if: ProgrammingInterface::NONE,
            sub_class: Subclass::BRIDGE_PCI_TO_PCI,
            base_class: ClassCode::BRIDGE,
            type0_sub_vendor_id: 0,
            type0_sub_system_id: 0,
        };

        let msi_target = MsiTarget::disconnected();
        let with_acs = PcieDownstreamPort::new(
            "with-acs",
            hardware_ids,
            DevicePortType::RootPort,
            false,
            None,
            &msi_target,
            PciePortSettings {
                acs_capabilities_supported: 0x005f,
                ..Default::default()
            },
            None,
            None,
        );
        let value = with_acs.cfg_space.read_u32(0x100);
        assert_eq!(value & 0xffff, ExtendedCapabilityId::ACS.0 as u32);

        let without_acs = PcieDownstreamPort::new(
            "without-acs",
            hardware_ids,
            DevicePortType::RootPort,
            false,
            None,
            &msi_target,
            PciePortSettings::default(),
            None,
            None,
        );
        let value = without_acs.cfg_space.read_u32(0x100);
        assert_eq!(value, 0);
    }

    #[test]
    fn test_invalid_cxl_component_register_locator_disables_cxl_exposure() {
        use cxl_spec::pci_registers::flex_bus_port_dvsec::CxlFlexBusPortDvsecCapability;
        use pci_core::spec::hwid::{ClassCode, ProgrammingInterface, Subclass};

        let hardware_ids = HardwareIds {
            vendor_id: 0x1234,
            device_id: 0x5678,
            revision_id: 0,
            prog_if: ProgrammingInterface::NONE,
            sub_class: Subclass::BRIDGE_PCI_TO_PCI,
            base_class: ClassCode::BRIDGE,
            type0_sub_vendor_id: 0,
            type0_sub_system_id: 0,
        };

        let msi_target = MsiTarget::disconnected();
        let port = PcieDownstreamPort::new(
            "test-port",
            hardware_ids,
            DevicePortType::RootPort,
            false,
            None,
            &msi_target,
            PciePortSettings {
                attention_button: false,
                acs_capabilities_supported: 0,
                cxl_flex_bus_port_capability: Some(
                    CxlFlexBusPortDvsecCapability::new().with_mem_capable(true),
                ),
                tlp_prefixing_supported: None,
            },
            None,
            Some(PortBarDefinition {
                index: 0,
                size_bytes: 0x1000,
                subregions: vec![PortBarSubregionDefinition {
                    kind: PortBarSubregionKind::CxlComponentRegisters,
                    offset: 0,
                    size_bytes: 0x1000,
                }],
            }),
        );

        let value = port.cfg_space.read_u32(0x100);
        assert_eq!(
            value, 0,
            "CXL DVSECs should be absent when CXL component-register BAR backing is invalid"
        );
        assert!(
            port.cxl_component_registers.is_none(),
            "component-register backing should not be allocated"
        );
    }

    #[test]
    fn test_cxl_component_register_bar_rejects_1_or_2_byte_reads() {
        let mut port = make_cxl_bar_port();

        let mut read1 = [0u8; 1];
        assert!(matches!(
            port.bar_mmio_read(0, 0, &mut read1),
            IoResult::Err(IoError::InvalidAccessSize)
        ));

        let mut read2 = [0u8; 2];
        assert!(matches!(
            port.bar_mmio_read(0, 0, &mut read2),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
    }

    #[test]
    fn test_cxl_component_register_bar_rejects_1_or_2_byte_writes() {
        let mut port = make_cxl_bar_port();

        let write1 = [0u8; 1];
        assert!(matches!(
            port.bar_mmio_write(0, 0, &write1),
            IoResult::Err(IoError::InvalidAccessSize)
        ));

        let write2 = [0u8; 2];
        assert!(matches!(
            port.bar_mmio_write(0, 0, &write2),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
    }

    /// Slot Control/Status dword of the root port: the PCIe capability starts at 0x40.
    const SLOT_CTL_STS: u16 = 0x58;
    /// Slot Control: Presence Detect Changed Enable, Hot-Plug Interrupt Enable, Data Link Layer
    /// State Changed Enable.
    const PDCE: u32 = 1 << 3;
    const HPIE: u32 = 1 << 5;
    const DLLSCE: u32 = 1 << 12;
    /// Slot Status (high half): Presence Detect Changed and Data Link Layer State Changed, RW1C.
    const PDC: u32 = 1 << (16 + 3);
    const DLLSC: u32 = 1 << (16 + 8);

    /// A hot-plug capable root port whose MSI is enabled and lands in the returned controller.
    fn hotplug_port_with_msi() -> (
        PcieDownstreamPort,
        pci_core::test_helpers::TestPciInterruptController,
    ) {
        hotplug_port_with_msi_settings(PciePortSettings::default())
    }

    fn hotplug_port_with_msi_settings(
        settings: PciePortSettings,
    ) -> (
        PcieDownstreamPort,
        pci_core::test_helpers::TestPciInterruptController,
    ) {
        use pci_core::spec::hwid::{ClassCode, ProgrammingInterface, Subclass};
        let hardware_ids = HardwareIds {
            vendor_id: 0x1234,
            device_id: 0x5678,
            revision_id: 0,
            prog_if: ProgrammingInterface::NONE,
            sub_class: Subclass::BRIDGE_PCI_TO_PCI,
            base_class: ClassCode::BRIDGE,
            type0_sub_vendor_id: 0,
            type0_sub_system_id: 0,
        };
        let controller = pci_core::test_helpers::TestPciInterruptController::new();
        let msi_conn = pci_core::msi::MsiConnection::new();
        msi_conn.connect(controller.signal_msi());
        let mut port = PcieDownstreamPort::new(
            "test-port",
            hardware_ids,
            DevicePortType::RootPort,
            false,
            Some(1),
            &msi_conn.target(),
            settings,
            None,
            None,
        );
        // Walk the capability list for MSI (id 5) and enable it, as a guest driver would.
        let mut offset = (port.cfg_space.read_u32(0x34) & 0xfc) as u16;
        while offset != 0 && port.cfg_space.read_u32(offset) & 0xff != 0x05 {
            offset = ((port.cfg_space.read_u32(offset) >> 8) & 0xfc) as u16;
        }
        assert_ne!(offset, 0, "the root port must carry an MSI capability");
        port.cfg_space.write_u32(offset + 4, 0xfee0_0000);
        port.cfg_space.write_u32(offset + 8, 0);
        port.cfg_space.write_u32(offset + 12, 0x41);
        port.cfg_space.write_u32(offset, 1 << 16);
        (port, controller)
    }

    /// A guest write of the Slot Control/Status dword, through the guest path.
    fn guest_slot_write(port: &mut PcieDownstreamPort, value: u32) {
        let addr = PciConfigAddress::new(0, 0, SLOT_CTL_STS / 4).unwrap();
        let result = port.cfg_write(addr, ByteEnabledDwordWrite::with_all_bytes_enabled(value));
        assert!(matches!(result, IoResult::Ok));
    }

    fn msi_count(controller: &pci_core::test_helpers::TestPciInterruptController) -> usize {
        std::iter::from_fn(|| controller.get_next_interrupt()).count()
    }

    #[test]
    fn hot_add_while_the_interrupt_is_off_is_signalled_when_the_guest_turns_it_on() {
        let (mut port, controller) = hotplug_port_with_msi();
        port.hotplug_add_device("dev", Box::new(TestPciDevice))
            .unwrap();
        assert_eq!(
            msi_count(&controller),
            0,
            "no MSI while Hot-Plug Interrupt Enable is off"
        );

        guest_slot_write(&mut port, HPIE | PDCE | DLLSCE);
        assert_eq!(
            msi_count(&controller),
            1,
            "enabling the interrupt with the add still pending must send its MSI"
        );

        guest_slot_write(&mut port, HPIE | PDCE | DLLSCE);
        assert_eq!(
            msi_count(&controller),
            0,
            "a repeated write sends no second MSI"
        );
    }

    fn msi_cap_offset(port: &PcieDownstreamPort) -> u16 {
        let mut offset = (port.cfg_space.read_u32(0x34) & 0xfc) as u16;
        while offset != 0 && port.cfg_space.read_u32(offset) & 0xff != 0x05 {
            offset = ((port.cfg_space.read_u32(offset) >> 8) & 0xfc) as u16;
        }
        assert_ne!(offset, 0, "the root port must carry an MSI capability");
        offset
    }

    #[test]
    fn an_interrupt_held_while_msi_is_off_survives_a_restore_into_a_new_port() {
        let (mut saved_port, _controller) = hotplug_port_with_msi();
        let msi = msi_cap_offset(&saved_port);
        saved_port.cfg_space.write_u32(msi, 0);
        guest_slot_write(&mut saved_port, HPIE | PDCE | DLLSCE);
        saved_port
            .hotplug_add_device("dev", Box::new(TestPciDevice))
            .unwrap();
        let saved = saved_port.cfg_space.save().expect("save should succeed");

        let (mut port, controller) = hotplug_port_with_msi();
        port.cfg_space
            .restore(saved)
            .expect("restore should succeed");
        assert_eq!(msi_count(&controller), 0, "MSI is still off after restore");

        port.cfg_space.write_u32(msi, 1 << 16);
        assert_eq!(
            msi_count(&controller),
            1,
            "the interrupt raised before the save goes out once the guest enables MSI"
        );
    }

    #[test]
    fn an_event_counts_only_while_its_own_enable_bit_is_set() {
        let (mut port, controller) = hotplug_port_with_msi();
        guest_slot_write(&mut port, HPIE);
        port.hotplug_add_device("dev", Box::new(TestPciDevice))
            .unwrap();
        assert_eq!(
            msi_count(&controller),
            0,
            "Presence Detect Changed with its enable off raises no interrupt"
        );

        guest_slot_write(&mut port, HPIE | PDCE);
        assert_eq!(msi_count(&controller), 1);
    }

    #[test]
    fn one_msi_per_rise_of_the_condition() {
        let (mut port, controller) = hotplug_port_with_msi();
        guest_slot_write(&mut port, HPIE | PDCE | DLLSCE);
        assert_eq!(
            msi_count(&controller),
            0,
            "enabling with nothing pending sends nothing"
        );

        port.hotplug_add_device("dev", Box::new(TestPciDevice))
            .unwrap();
        assert_eq!(msi_count(&controller), 1);

        // The guest has not acknowledged the add yet, so the remove finds the condition high.
        port.hotplug_remove_device(false).unwrap();
        assert_eq!(
            msi_count(&controller),
            0,
            "no new rise while the add is still pending"
        );

        // Acknowledge both changed bits (RW1C): the condition falls without an interrupt.
        guest_slot_write(&mut port, HPIE | PDCE | DLLSCE | PDC | DLLSC);
        assert_eq!(msi_count(&controller), 0);

        port.hotplug_add_device("dev", Box::new(TestPciDevice))
            .unwrap();
        assert_eq!(
            msi_count(&controller),
            1,
            "the next event after an acknowledge rises again"
        );
    }

    #[test]
    fn restore_does_not_resend_a_pending_hotplug_interrupt() {
        let (mut port, controller) = hotplug_port_with_msi();
        guest_slot_write(&mut port, HPIE | PDCE | DLLSCE);
        port.hotplug_add_device("dev", Box::new(TestPciDevice))
            .unwrap();
        assert_eq!(msi_count(&controller), 1);

        let saved = port.cfg_space.save().expect("save should succeed");
        port.cfg_space
            .restore(saved)
            .expect("restore should succeed");
        guest_slot_write(&mut port, HPIE | PDCE | DLLSCE);
        assert_eq!(
            msi_count(&controller),
            0,
            "the interrupt for the pending add already went out before the save"
        );
    }

    // --- Orderly removal through the attention button ---

    /// Slot Control: Attention Button Pressed Enable; Power Indicator Control (bits 9:8) on
    /// and off; Power Controller Control (bit 10) set = power off.
    const ABPE: u32 = 1 << 0;
    const PWR_IND_ON: u32 = 0b01 << 8;
    const PWR_IND_OFF: u32 = 0b11 << 8;
    /// Power indicator blinking: Linux's five-second countdown after a press it acted on,
    /// and its power-on in board_added.
    const PWR_IND_BLINK: u32 = 0b10 << 8;
    const PWR_OFF: u32 = 1 << 10;
    /// Slot Status (high half): Attention Button Pressed, RW1C.
    const ABP: u32 = 1 << 16;

    /// What Linux pciehp enables on a port with an attention button (pciehp_hpc.c
    /// pcie_enable_notification): the button and link events, never presence.
    const LINUX_NOTIFY: u32 = HPIE | ABPE | DLLSCE;

    fn attention_port() -> (
        PcieDownstreamPort,
        pci_core::test_helpers::TestPciInterruptController,
    ) {
        hotplug_port_with_msi_settings(PciePortSettings {
            attention_button: true,
            ..Default::default()
        })
    }

    fn slot_dword(port: &PcieDownstreamPort) -> u32 {
        port.cfg_space.read_u32(SLOT_CTL_STS)
    }

    fn poll_ready(completion: &mut mesh::OneshotReceiver<()>) -> Option<bool> {
        match Future::poll(
            std::pin::Pin::new(completion),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        ) {
            std::task::Poll::Pending => None,
            std::task::Poll::Ready(r) => Some(r.is_ok()),
        }
    }

    /// Hot-add a card and play the guest through powering it on, as Linux does after the
    /// button press it gets for a card in a powered-off attention slot.
    fn attention_port_with_powered_card() -> (
        PcieDownstreamPort,
        pci_core::test_helpers::TestPciInterruptController,
    ) {
        let (mut port, controller) = attention_port();
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_OFF | PWR_IND_OFF);
        port.hotplug_add_device("dev", Box::new(TestPciDevice))
            .unwrap();
        assert_eq!(
            msi_count(&controller),
            1,
            "a card in a powered-off attention slot is announced by the button"
        );
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | ABP | PDC | DLLSC);
        // Powering on raised the link in the same write that acknowledged the press, so the
        // condition never fell and there is no new rise to signal; Linux's MSI handler
        // re-reads Slot Status and finds the DLLSC.
        assert_eq!(msi_count(&controller), 0);
        assert_eq!(
            slot_dword(&port) & DLLSC,
            DLLSC,
            "link up with power is reported"
        );
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | DLLSC);
        assert_eq!(msi_count(&controller), 0);
        (port, controller)
    }

    #[test]
    fn orderly_remove_keeps_the_device_until_the_guest_powers_the_slot_off() {
        let (mut port, controller) = attention_port_with_powered_card();
        let mut completion = port.request_hotplug_remove_device().unwrap();
        assert_eq!(
            msi_count(&controller),
            1,
            "the button press interrupts the guest"
        );
        assert!(
            port.link.is_some(),
            "the endpoint stays reachable for driver teardown"
        );
        assert_eq!(slot_dword(&port) & ABP, ABP);
        assert_eq!(slot_dword(&port) & PDC, 0, "presence did not change");
        assert_eq!(poll_ready(&mut completion), None);

        // Guest acknowledges the press, waits, unbinds its driver, powers off, then turns
        // the indicator off (Linux pciehp_ctrl.c remove_board).
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | ABP);
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | PWR_OFF);
        assert_eq!(
            msi_count(&controller),
            1,
            "the link going down with power is an enabled DLLSC event"
        );
        assert_eq!(
            poll_ready(&mut completion),
            None,
            "the indicator is still on"
        );
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_OFF | PWR_OFF | DLLSC);
        assert_eq!(poll_ready(&mut completion), Some(true));
        assert!(port.link.is_some(), "signalling is not detaching");

        port.hotplug_remove_device(true).unwrap();
        assert!(port.link.is_none());
        assert_eq!(
            slot_dword(&port) & PDC,
            PDC,
            "the physical removal is reported"
        );
    }

    #[test]
    fn orderly_detach_is_refused_when_the_guest_powered_the_slot_again() {
        let (mut port, _controller) = attention_port_with_powered_card();
        let mut completion = port.request_hotplug_remove_device().unwrap();
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_OFF | PWR_OFF | ABP);
        assert_eq!(poll_ready(&mut completion), Some(true));
        // The guest reboots or changes its mind before the host detaches.
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON);
        let err = port.hotplug_remove_device(true).unwrap_err();
        assert!(err.to_string().contains("device remains attached"), "{err}");
        assert!(port.link.is_some());
        // A surprise removal still works whatever the slot state.
        port.hotplug_remove_device(false).unwrap();
        assert!(port.link.is_none());
    }

    #[test]
    fn orderly_remove_retry_neither_presses_nor_interrupts_again() {
        let (mut port, controller) = attention_port_with_powered_card();
        drop(port.request_hotplug_remove_device().unwrap());
        assert_eq!(msi_count(&controller), 1);
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_BLINK | ABP);
        for _ in 0..3 {
            drop(port.request_hotplug_remove_device().unwrap());
        }
        assert_eq!(
            msi_count(&controller),
            0,
            "a second press would cancel the guest's pending power-off"
        );
        assert_eq!(slot_dword(&port) & ABP, 0);
    }

    #[test]
    fn orderly_remove_presses_again_after_the_guest_dropped_the_press() {
        let (mut port, controller) = attention_port_with_powered_card();
        drop(port.request_hotplug_remove_device().unwrap());
        assert_eq!(msi_count(&controller), 1);
        // The guest acknowledged the press but dropped it (Linux pciehp in POWERON or
        // POWEROFF): the indicator stays on and nothing will power the slot off.
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | ABP);
        drop(port.request_hotplug_remove_device().unwrap());
        assert_eq!(
            msi_count(&controller),
            1,
            "the new press interrupts the guest once"
        );
        assert_eq!(slot_dword(&port) & ABP, ABP);
    }

    #[test]
    fn orderly_remove_refuses_while_the_guest_powers_a_new_card_on() {
        let (mut port, controller) = attention_port();
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_OFF | PWR_IND_OFF);
        port.hotplug_add_device("dev", Box::new(TestPciDevice))
            .unwrap();
        assert_eq!(msi_count(&controller), 1);
        // Linux counts down five seconds before powering the new card on, blinking.
        guest_slot_write(
            &mut port,
            LINUX_NOTIFY | PWR_OFF | PWR_IND_BLINK | ABP | PDC,
        );
        let err = port.request_hotplug_remove_device().unwrap_err();
        assert!(err.to_string().contains("busy"), "{err}");
        assert_eq!(
            slot_dword(&port) & ABP,
            0,
            "a press would cancel the hot-add"
        );
        assert_eq!(msi_count(&controller), 0);
        assert!(port.link.is_some());
    }

    #[test]
    fn orderly_remove_refuses_a_guest_that_cannot_hear_the_button() {
        let (mut port, controller) = attention_port();
        port.hotplug_add_device("dev", Box::new(TestPciDevice))
            .unwrap();
        // A guest that powered the slot but never enabled hot-plug notification (firmware,
        // or an OS without native hotplug).
        guest_slot_write(&mut port, PWR_IND_ON | ABP | PDC);
        assert_eq!(msi_count(&controller), 0);
        let err = port.request_hotplug_remove_device().unwrap_err();
        assert!(err.to_string().contains("not enabled"), "{err}");
        assert_eq!(slot_dword(&port) & ABP, 0, "no press nobody can hear");
        assert!(port.link.is_some());
    }

    #[test]
    fn orderly_remove_on_a_port_without_a_button_is_refused_and_surprise_still_works() {
        let (mut port, _controller) = hotplug_port_with_msi();
        port.hotplug_add_device("dev", Box::new(TestPciDevice))
            .unwrap();
        let err = port.request_hotplug_remove_device().unwrap_err();
        assert!(err.to_string().contains("attention button"), "{err}");
        port.hotplug_remove_device(false).unwrap();
        assert!(port.link.is_none());
    }

    #[test]
    fn restore_mid_eject_does_not_press_again() {
        let (mut port, controller) = attention_port_with_powered_card();
        drop(port.request_hotplug_remove_device().unwrap());
        assert_eq!(msi_count(&controller), 1);
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_BLINK | ABP);

        let saved = port.cfg_space.save().expect("save should succeed");
        port.cfg_space
            .restore(saved)
            .expect("restore should succeed");
        let mut retry = port.request_hotplug_remove_device().unwrap();
        assert_eq!(msi_count(&controller), 0);
        assert_eq!(slot_dword(&port) & ABP, 0);
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_OFF | PWR_OFF);
        assert_eq!(poll_ready(&mut retry), Some(true));
        port.hotplug_remove_device(true).unwrap();
    }

    // --- Slot power reaches the card ---

    /// Vendor/Device ID of the recording card's functions.
    const CARD_ID: u32 = 0x07b0_15ad;
    /// Offset of function 0's only capability, MSI-X, in the default card.
    const CARD_MSIX_CAP: u16 = 0x40;
    /// Command/Status of a function the guest has set up: memory decode and bus mastering on.
    const CARD_COMMAND_ON: u32 = 0x0010_0006;
    /// Byte-enable masks of the two halves of a dword, as `valid_mask` reports them.
    const LOW_HALF: u32 = 0x0000_ffff;
    const HIGH_HALF: u32 = 0xffff_0000;

    /// One write a card was sent: function, byte offset, written-bit mask, value.
    type CardWrite = (u8, u16, u32, u32);

    /// A card answering a fixed configuration space per function and recording each write
    /// it is sent. A function missing from `functions` does not exist (reads all-ones); an
    /// offset missing from a present function reads zero.
    struct RecordingCard {
        functions: Vec<(u8, Vec<(u16, u32)>)>,
        writes: Arc<Mutex<Vec<CardWrite>>>,
    }

    impl RecordingCard {
        /// Single function, memory decode and bus mastering on, MSI-X enabled.
        fn single_function(writes: Arc<Mutex<Vec<CardWrite>>>) -> Self {
            Self {
                functions: vec![(
                    0,
                    vec![
                        (0x00, CARD_ID),
                        (0x04, CARD_COMMAND_ON),
                        (0x34, u32::from(CARD_MSIX_CAP)),
                        (CARD_MSIX_CAP, 0x8000_0011),
                    ],
                )],
                writes,
            }
        }

        fn read(&self, function: u8, offset: u16) -> u32 {
            let Some((_, space)) = self.functions.iter().find(|(f, _)| *f == function) else {
                return !0;
            };
            space
                .iter()
                .find(|(o, _)| *o == offset)
                .map_or(0, |(_, value)| *value)
        }
    }

    impl GenericPciBusDevice for RecordingCard {
        fn pci_cfg_read(
            &mut self,
            offset: u16,
            mut value: ByteEnabledDwordRead<'_>,
        ) -> Option<IoResult> {
            value.set(self.read(0, offset));
            Some(IoResult::Ok)
        }

        fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> Option<IoResult> {
            self.writes
                .lock()
                .push((0, offset, value.valid_mask(), value.merge(0)));
            Some(IoResult::Ok)
        }

        fn pci_cfg_read_with_routing(
            &mut self,
            access_type: PciConfigAccessType,
            address: PciConfigAddress,
            mut value: ByteEnabledDwordRead<'_>,
        ) -> Option<IoResult> {
            assert!(matches!(access_type, PciConfigAccessType::Type0));
            value.set(self.read(address.devfn, address.byte_offset()));
            Some(IoResult::Ok)
        }

        fn pci_cfg_write_with_routing(
            &mut self,
            access_type: PciConfigAccessType,
            address: PciConfigAddress,
            value: ByteEnabledDwordWrite,
        ) -> Option<IoResult> {
            assert!(matches!(access_type, PciConfigAccessType::Type0));
            self.writes.lock().push((
                address.devfn,
                address.byte_offset(),
                value.valid_mask(),
                value.merge(0),
            ));
            Some(IoResult::Ok)
        }
    }

    /// An attention-button port on secondary bus 1 whose slot the guest has powered off,
    /// as it stands after a removal.
    fn attention_port_powered_off() -> (
        PcieDownstreamPort,
        pci_core::test_helpers::TestPciInterruptController,
    ) {
        let (mut port, controller) = attention_port();
        port.cfg_space.write_u32(0x18, (1u32 << 16) | (1u32 << 8));
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_OFF | PWR_IND_OFF);
        (port, controller)
    }

    /// Play the guest through powering a hot-added card on, as Linux does after the button
    /// press it gets for a card in a powered-off attention slot, and clear the write log.
    fn power_on_hot_added_card(
        port: &mut PcieDownstreamPort,
        controller: &pci_core::test_helpers::TestPciInterruptController,
        writes: &Mutex<Vec<CardWrite>>,
    ) {
        guest_slot_write(port, LINUX_NOTIFY | PWR_IND_ON | ABP | PDC | DLLSC);
        guest_slot_write(port, LINUX_NOTIFY | PWR_IND_ON | DLLSC);
        msi_count(controller);
        writes.lock().clear();
    }

    /// An attention-button port on secondary bus 1 with `card` hot-added and powered on,
    /// the write log cleared.
    fn attention_port_with_card(
        card: RecordingCard,
    ) -> (
        PcieDownstreamPort,
        pci_core::test_helpers::TestPciInterruptController,
    ) {
        let writes = Arc::clone(&card.writes);
        let (mut port, controller) = attention_port_powered_off();
        port.hotplug_add_device("card", Box::new(card)).unwrap();
        power_on_hot_added_card(&mut port, &controller, &writes);
        (port, controller)
    }

    /// [`attention_port_with_card`] with the single-function card.
    fn attention_port_with_recording_card() -> (
        PcieDownstreamPort,
        pci_core::test_helpers::TestPciInterruptController,
        Arc<Mutex<Vec<CardWrite>>>,
    ) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let (port, controller) =
            attention_port_with_card(RecordingCard::single_function(Arc::clone(&writes)));
        (port, controller, writes)
    }

    fn card_read(port: &mut PcieDownstreamPort, offset: u16) -> u32 {
        bus_read(port, 1, offset)
    }

    /// A config read of function 0 on `bus` through the port.
    fn bus_read(port: &mut PcieDownstreamPort, bus: u8, offset: u16) -> u32 {
        let mut value = 0;
        let addr = PciConfigAddress::new(bus, 0, offset / 4).unwrap();
        let result = port.forward_cfg_read_with_routing(
            addr,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
        );
        assert!(matches!(result, IoResult::Ok));
        value
    }

    #[test]
    fn config_reads_below_a_powered_off_slot_return_all_ones() {
        let (mut port, _controller, writes) = attention_port_with_recording_card();
        assert_eq!(card_read(&mut port, 0), CARD_ID);

        // Windows powers the slot off with the indicator still on and turns the indicator
        // off one to three seconds later; only then is the card detached.
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | PWR_OFF);
        assert!(port.link.is_some(), "power off is not the detach");
        assert_eq!(
            card_read(&mut port, 0),
            !0,
            "an unpowered card answers no config read"
        );
        writes.lock().clear();
        let result = port.forward_cfg_write_with_routing(
            PciConfigAddress::new(1, 0, 1).unwrap(),
            ByteEnabledDwordWrite::with_all_bytes_enabled(0x6),
        );
        assert!(matches!(result, IoResult::Ok));
        assert!(writes.lock().is_empty(), "nor takes a config write");

        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON);
        assert_eq!(card_read(&mut port, 0), CARD_ID, "power on brings it back");
    }

    #[test]
    fn powering_the_slot_off_turns_off_the_cards_decode_and_msi() {
        let (mut port, _controller, writes) = attention_port_with_recording_card();
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | PWR_OFF);
        let sent = writes.lock().clone();
        assert!(
            sent.contains(&(0, 0x04, LOW_HALF, 0)),
            "Command: memory/IO decode and bus mastering off: {sent:x?}"
        );
        assert!(
            sent.contains(&(0, CARD_MSIX_CAP, HIGH_HALF, 0)),
            "MSI-X Enable off: {sent:x?}"
        );

        writes.lock().clear();
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_OFF | PWR_OFF | DLLSC);
        assert!(
            writes.lock().is_empty(),
            "a slot write that leaves power off sends the card nothing"
        );
    }

    #[test]
    fn powering_the_slot_on_leaves_the_card_as_it_comes_out_of_reset() {
        let (mut port, _controller, writes) = attention_port_with_recording_card();
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | PWR_OFF);
        writes.lock().clear();
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON);
        let sent = writes.lock().clone();
        assert!(sent.contains(&(0, 0x04, LOW_HALF, 0)), "{sent:x?}");
        assert!(
            sent.contains(&(0, CARD_MSIX_CAP, HIGH_HALF, 0)),
            "{sent:x?}"
        );
    }

    #[test]
    fn a_card_hot_added_into_a_powered_off_slot_answers_only_once_powered() {
        // A card plugged into a slot with Power Controller Control set starts gated.
        let (mut port, controller) = attention_port_powered_off();
        let writes = Arc::new(Mutex::new(Vec::new()));
        port.hotplug_add_device(
            "card",
            Box::new(RecordingCard::single_function(Arc::clone(&writes))),
        )
        .unwrap();
        assert_eq!(card_read(&mut port, 0), !0);
        assert!(writes.lock().is_empty(), "plugging sends the card nothing");
        power_on_hot_added_card(&mut port, &controller, &writes);
        assert_eq!(card_read(&mut port, 0), CARD_ID);
    }

    #[test]
    fn a_vm_saved_with_the_slot_off_restores_with_the_card_gated() {
        let (mut saved_port, _controller, _writes) = attention_port_with_recording_card();
        guest_slot_write(&mut saved_port, LINUX_NOTIFY | PWR_IND_ON | PWR_OFF);
        let saved = saved_port.cfg_space.save().expect("save should succeed");

        // The restore target starts with the slot powered, as a freshly built VM does.
        let (mut port, _controller, writes) = attention_port_with_recording_card();
        assert_eq!(card_read(&mut port, 0), CARD_ID);
        port.cfg_space
            .restore(saved)
            .expect("restore should succeed");
        assert_eq!(card_read(&mut port, 0), !0, "the gate comes back with PCC");
        assert!(
            writes.lock().is_empty(),
            "restore sends the card nothing: its own saved state carries Command and MSI"
        );
    }

    #[test]
    fn power_off_reaches_every_present_function_and_both_interrupt_capabilities() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let card = RecordingCard {
            functions: vec![
                (
                    0,
                    vec![
                        (0x00, CARD_ID),
                        (0x04, CARD_COMMAND_ON),
                        // Multi-function (Header Type bit 7).
                        (0x0c, 0x0080_0000),
                        (0x34, 0x50),
                        // MSI, then a vendor-specific capability, then MSI-X.
                        (0x50, 0x0081_6005),
                        (0x60, 0x0000_7009),
                        (0x70, 0x8000_0011),
                    ],
                ),
                // Function 1 is absent.
                (
                    2,
                    vec![
                        (0x00, CARD_ID),
                        (0x04, CARD_COMMAND_ON),
                        (0x34, 0x40),
                        (0x40, 0x0001_0005),
                    ],
                ),
            ],
            writes: Arc::clone(&writes),
        };
        let (mut port, _controller) = attention_port_with_card(card);
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | PWR_OFF);
        let mut sent = writes.lock().clone();
        sent.sort();
        assert_eq!(
            sent,
            [
                (0, 0x04, LOW_HALF, 0),
                (0, 0x50, HIGH_HALF, 0),
                (0, 0x70, HIGH_HALF, 0),
                (2, 0x04, LOW_HALF, 0),
                (2, 0x40, HIGH_HALF, 0),
            ]
        );
    }

    #[test]
    fn power_off_reaches_ari_functions_above_7() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let function = |extra: Vec<(u16, u32)>| {
            let mut space = vec![
                (0x00, CARD_ID),
                (0x04, CARD_COMMAND_ON),
                (0x34, u32::from(CARD_MSIX_CAP)),
                (CARD_MSIX_CAP, 0x8000_0011),
            ];
            space.extend(extra);
            space
        };
        // An ARI device: functions 0, 8 and 10, the last two out of reach of device numbers
        // and the Multi-Function bit.
        let card = RecordingCard {
            functions: vec![
                (0, function(vec![(0x0c, 0x0080_0000)])),
                (8, function(vec![])),
                (10, function(vec![])),
            ],
            writes: Arc::clone(&writes),
        };
        let (mut port, _controller) = attention_port_with_card(card);
        // ARI Forwarding Enable in Device Control 2, as the guest sets it for an ARI device.
        let result = port.cfg_write(
            PciConfigAddress::new(0, 0, 0x68 / 4).unwrap(),
            ByteEnabledDwordWrite::with_all_bytes_enabled(0x20),
        );
        assert!(matches!(result, IoResult::Ok));
        writes.lock().clear();

        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | PWR_OFF);
        let mut sent = writes.lock().clone();
        sent.sort();
        assert_eq!(
            sent,
            [
                (0, 0x04, LOW_HALF, 0),
                (0, CARD_MSIX_CAP, HIGH_HALF, 0),
                (8, 0x04, LOW_HALF, 0),
                (8, CARD_MSIX_CAP, HIGH_HALF, 0),
                (10, 0x04, LOW_HALF, 0),
                (10, CARD_MSIX_CAP, HIGH_HALF, 0),
            ]
        );
    }

    #[test]
    fn a_looping_capability_list_is_walked_a_bounded_number_of_times() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let card = RecordingCard {
            functions: vec![(
                0,
                vec![
                    (0x00, CARD_ID),
                    (0x34, 0x40),
                    // An MSI capability whose next pointer names itself.
                    (0x40, 0x0000_4005),
                ],
            )],
            writes: Arc::clone(&writes),
        };
        let (mut port, _controller) = attention_port_with_card(card);
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | PWR_OFF);
        let msi_writes = writes
            .lock()
            .iter()
            .filter(|(_, offset, _, _)| *offset == 0x40)
            .count();
        assert_eq!(msi_writes, 48);
    }

    /// Attaches a [`crate::switch::GenericPcieSwitch`] to a port as its card.
    struct SwitchCard(crate::switch::GenericPcieSwitch);

    impl GenericPciBusDevice for SwitchCard {
        fn pci_cfg_read(
            &mut self,
            offset: u16,
            value: ByteEnabledDwordRead<'_>,
        ) -> Option<IoResult> {
            Some(chipset_device::pci::PciConfigSpace::pci_cfg_read(
                &mut self.0,
                offset,
                value,
            ))
        }

        fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> Option<IoResult> {
            Some(chipset_device::pci::PciConfigSpace::pci_cfg_write(
                &mut self.0,
                offset,
                value,
            ))
        }

        fn pci_cfg_read_with_routing(
            &mut self,
            access_type: PciConfigAccessType,
            address: PciConfigAddress,
            value: ByteEnabledDwordRead<'_>,
        ) -> Option<IoResult> {
            Some(
                chipset_device::pci::PciConfigSpace::pci_cfg_read_with_routing(
                    &mut self.0,
                    access_type,
                    address,
                    value,
                ),
            )
        }

        fn pci_cfg_write_with_routing(
            &mut self,
            access_type: PciConfigAccessType,
            address: PciConfigAddress,
            value: ByteEnabledDwordWrite,
        ) -> Option<IoResult> {
            Some(
                chipset_device::pci::PciConfigSpace::pci_cfg_write_with_routing(
                    &mut self.0,
                    access_type,
                    address,
                    value,
                ),
            )
        }
    }

    /// An attention-button port, powered on, with a switch behind it whose downstream port
    /// `n` holds a single-function card recording into `writes[n]`. The guest has numbered
    /// the buses: the port's secondary bus 1 holds the switch's upstream port, bus 2 its
    /// downstream ports, and bus 3 + `n` the card behind downstream port `n`.
    fn attention_port_with_switch(
        writes: &[Arc<Mutex<Vec<CardWrite>>>],
    ) -> (
        PcieDownstreamPort,
        pci_core::test_helpers::TestPciInterruptController,
    ) {
        let count = writes.len() as u8;
        let mut switch =
            crate::switch::GenericPcieSwitch::new(crate::switch::GenericPcieSwitchDefinition {
                name: "sw".into(),
                downstream_ports: (0..count)
                    .map(|n| GenericPciePortDefinition {
                        name: format!("sw-dsp{n}").into(),
                        devfn: Some(n << 3),
                        hotplug: false,
                        settings: PciePortSettings::default(),
                    })
                    .collect(),
                msi_target: MsiTarget::disconnected(),
            })
            .unwrap();
        for (n, writes) in (0..count).zip(writes) {
            switch
                .add_pcie_device(
                    n << 3,
                    "endpoint",
                    Box::new(RecordingCard::single_function(Arc::clone(writes))),
                )
                .unwrap();
        }

        let last_bus = 2 + u32::from(count);
        let (mut port, controller) = attention_port_powered_off();
        port.cfg_space.write_u32(0x18, (last_bus << 16) | (1 << 8));
        port.hotplug_add_device("switch", Box::new(SwitchCard(switch)))
            .unwrap();
        power_on_hot_added_card(&mut port, &controller, &writes[0]);

        let mut bus_write = |bus: u8, devfn: u8, value: u32| {
            let result = port.forward_cfg_write_with_routing(
                PciConfigAddress::new(bus, devfn, 0x18 / 4).unwrap(),
                ByteEnabledDwordWrite::with_all_bytes_enabled(value),
            );
            assert!(matches!(result, IoResult::Ok));
        };
        bus_write(1, 0, (last_bus << 16) | (2 << 8) | 1);
        for n in 0..count {
            let bus = 3 + u32::from(n);
            bus_write(2, n << 3, (bus << 16) | (bus << 8) | 2);
        }
        for (n, writes) in (0..count).zip(writes) {
            assert_eq!(
                bus_read(&mut port, 3 + n, 0),
                CARD_ID,
                "card {n} is reachable behind the switch"
            );
            writes.lock().clear();
        }
        (port, controller)
    }

    fn assert_card_reset(writes: &Mutex<Vec<CardWrite>>, what: &str) {
        let sent = writes.lock().clone();
        assert!(
            sent.contains(&(0, 0x04, LOW_HALF, 0)),
            "Command off on {what}: {sent:x?}"
        );
        assert!(
            sent.contains(&(0, CARD_MSIX_CAP, HIGH_HALF, 0)),
            "MSI-X Enable off on {what}: {sent:x?}"
        );
    }

    #[test]
    fn powering_the_slot_off_turns_off_an_endpoint_behind_a_switch() {
        let writes = [Arc::new(Mutex::new(Vec::new()))];
        let (mut port, _controller) = attention_port_with_switch(&writes);
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | PWR_OFF);
        assert_eq!(
            bus_read(&mut port, 3, 0),
            !0,
            "the card behind the switch is gated"
        );
        assert_card_reset(&writes[0], "the card behind the switch");

        writes[0].lock().clear();
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON);
        assert_card_reset(&writes[0], "the card behind the switch at power on");
    }

    #[test]
    fn powering_the_slot_off_turns_off_every_endpoint_behind_a_switch() {
        let writes = [
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(Vec::new())),
        ];
        let (mut port, _controller) = attention_port_with_switch(&writes);
        guest_slot_write(&mut port, LINUX_NOTIFY | PWR_IND_ON | PWR_OFF);
        assert_card_reset(&writes[0], "the card behind downstream port 0");
        assert_card_reset(&writes[1], "the card behind downstream port 1");
    }
}

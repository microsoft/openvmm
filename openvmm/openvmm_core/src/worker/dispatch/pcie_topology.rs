// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PCIe topology construction and validation helpers.
//!
//! These turn the manifest's [`PcieRootComplexConfig`]/[`PciePortConfig`]
//! entries into runtime root-port definitions and validate that the configured
//! root complexes form a consistent bus-number topology before the VM is built.

use cxl_spec::pci_registers::flex_bus_port_dvsec::CxlFlexBusPortDvsecCapability;
use openvmm_defs::config::PciePortConfig;
use openvmm_defs::config::PcieRootComplexConfig;
use openvmm_defs::config::PcieSwitchConfig;
use pci_core::spec::caps::acs::DEFAULT_ACS_CAP_MASK;
use pci_core::spec::caps::pci_express::MaxEndEndTlpPrefixes;
use pcie::GenericPciePortDefinition;
use pcie::PciePortSettings;

/// Builds port PCIe settings from manifest flags.
///
/// When CXL is enabled, emit a default Flex Bus capability advertising both
/// cache and memory support.
///
/// When PASID is enabled, advertise support for up to four TLP prefixes to
/// work for both switch and root ports.
fn build_port_settings(port_cfg: &PciePortConfig) -> PciePortSettings {
    PciePortSettings {
        acs_capabilities_supported: port_cfg
            .acs_capabilities_supported
            .unwrap_or(DEFAULT_ACS_CAP_MASK),
        cxl_flex_bus_port_capability: port_cfg.cxl.then_some(
            CxlFlexBusPortDvsecCapability::new()
                .with_cache_capable(true)
                .with_mem_capable(true),
        ),
        tlp_prefixing_supported: port_cfg.pasid.then_some(MaxEndEndTlpPrefixes::Four),
    }
}

/// Converts a manifest port entry into the runtime port definition.
pub(super) fn build_port_definition(port_cfg: &PciePortConfig) -> GenericPciePortDefinition {
    let settings = build_port_settings(port_cfg);

    GenericPciePortDefinition {
        name: port_cfg.name.as_str().into(),
        devfn: port_cfg.devfn,
        hotplug: port_cfg.hotplug,
        settings,
    }
}

pub(super) fn has_acpi_hotplug_port(
    root_complexes: &[PcieRootComplexConfig],
    switches: &[PcieSwitchConfig],
) -> anyhow::Result<bool> {
    anyhow::ensure!(
        !switches
            .iter()
            .flat_map(|s| &s.ports)
            .any(|p| p.acpi_hotplug),
        "ACPI PCIe hotplug is only supported on root ports"
    );
    let mut ports = root_complexes
        .iter()
        .flat_map(|rc| &rc.ports)
        .filter(|port| port.acpi_hotplug);
    let enabled = ports.next().is_some();
    anyhow::ensure!(
        ports.next().is_none(),
        "only one ACPI PCIe hotplug root port is supported per VM"
    );
    Ok(enabled)
}

/// Validates that the configured PCIe root complexes form a consistent
/// topology: each bus range is well-formed (`start_bus <= end_bus`) and no two
/// root complexes on the same PCI segment have overlapping bus ranges.
pub(super) fn validate_pcie_root_complexes(
    root_complexes: &[PcieRootComplexConfig],
) -> anyhow::Result<()> {
    for (index, root_complex) in root_complexes.iter().enumerate() {
        if root_complex.start_bus > root_complex.end_bus {
            anyhow::bail!(
                "invalid PCIe root complex '{}': start_bus ({}) must be less than or equal to end_bus ({})",
                root_complex.name,
                root_complex.start_bus,
                root_complex.end_bus,
            );
        }

        for previous in &root_complexes[..index] {
            if root_complex.segment == previous.segment
                && root_complex.start_bus <= previous.end_bus
                && previous.start_bus <= root_complex.end_bus
            {
                anyhow::bail!(
                    "invalid PCIe root complex '{}': bus range {}..={} overlaps with '{}' bus range {}..={} on PCI segment {}",
                    root_complex.name,
                    root_complex.start_bus,
                    root_complex.end_bus,
                    previous.name,
                    previous.start_bus,
                    previous.end_bus,
                    root_complex.segment,
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openvmm_defs::config::PcieMmioRangeConfig;
    use test_with_tracing::test;

    fn rc(name: &str, segment: u16, start_bus: u8, end_bus: u8) -> PcieRootComplexConfig {
        PcieRootComplexConfig {
            index: 0,
            name: name.to_string(),
            segment,
            start_bus,
            end_bus,
            legacy_pci_config_io: false,
            low_mmio: PcieMmioRangeConfig::Dynamic { size: 0 },
            high_mmio: PcieMmioRangeConfig::Dynamic { size: 0 },
            ports: Vec::new(),
            cxl: None,
            iommu: None,
            vnode: None,
            preserve_bars: false,
        }
    }

    #[test]
    fn accepts_disjoint_ranges() {
        let rcs = [
            rc("rc0", 0, 0, 4),
            rc("rc1", 0, 5, 9),
            // Same bus range but a different segment is fine.
            rc("rc2", 1, 0, 4),
        ];
        validate_pcie_root_complexes(&rcs).unwrap();
    }

    #[test]
    fn rejects_inverted_bus_range() {
        let rcs = [rc("rc0", 0, 4, 0)];
        assert!(validate_pcie_root_complexes(&rcs).is_err());
    }

    #[test]
    fn rejects_overlapping_ranges_on_same_segment() {
        let rcs = [rc("rc0", 0, 0, 4), rc("rc1", 0, 4, 8)];
        assert!(validate_pcie_root_complexes(&rcs).is_err());
    }

    fn acpi_port(name: &str) -> PciePortConfig {
        PciePortConfig {
            name: name.into(),
            devfn: None,
            hotplug: true,
            acs_capabilities_supported: None,
            cxl: false,
            pasid: false,
            acpi_hotplug: true,
        }
    }

    #[test]
    fn selects_only_the_acpi_root_port() {
        let mut rcs = [rc("rc0", 0, 0, 4), rc("rc1", 0, 5, 9)];
        rcs[0].ports.push(PciePortConfig {
            acpi_hotplug: false,
            ..acpi_port("rp0")
        });
        assert!(!has_acpi_hotplug_port(&rcs, &[]).unwrap());

        rcs[1].ports.push(acpi_port("rp1"));
        assert!(has_acpi_hotplug_port(&rcs, &[]).unwrap());
    }

    #[test]
    fn rejects_acpi_root_ports_on_multiple_bridges() {
        let mut rcs = [rc("rc0", 0, 0, 4), rc("rc1", 0, 5, 9)];
        rcs[0].ports.push(acpi_port("rp0"));
        rcs[1].ports.push(acpi_port("rp1"));
        assert!(has_acpi_hotplug_port(&rcs, &[]).is_err());
    }

    #[test]
    fn rejects_acpi_switch_ports() {
        let switches = [PcieSwitchConfig {
            name: "switch0".into(),
            parent_port: "rp0".into(),
            ports: vec![acpi_port("downstream0")],
        }];
        assert!(has_acpi_hotplug_port(&[rc("rc0", 0, 0, 4)], &switches).is_err());
    }
}

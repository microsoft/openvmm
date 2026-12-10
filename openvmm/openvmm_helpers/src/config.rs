// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Helpers for constructing VM configurations.

use openvmm_defs::config::LinuxDirectBootMode;
use openvmm_defs::config::LoadMode;
use openvmm_defs::config::{
    DynamicMemoryTechnology, NumaRamControlHandle, NumaTopology, VirtioBus,
};
use vm_resource::kind::VirtioDeviceHandle;
use vm_resource::{IntoResource, Resource};

/// Declares devices for the VM's explicitly selected dynamic-memory technology.
pub fn dynamic_memory_devices(
    technology: Option<DynamicMemoryTechnology>,
    numa: &NumaTopology,
) -> anyhow::Result<Vec<(VirtioBus, Resource<VirtioDeviceHandle>)>> {
    let Some(technology) = technology else {
        return Ok(Vec::new());
    };
    match technology {
        DynamicMemoryTechnology::VirtioMem => virtio_mem_devices(numa),
    }
}

fn virtio_mem_devices(
    numa: &NumaTopology,
) -> anyhow::Result<Vec<(VirtioBus, Resource<VirtioDeviceHandle>)>> {
    let mut devices = Vec::new();
    for (vnode, node) in numa.nodes.iter().enumerate() {
        let Some(memory) = node.mem else { continue };
        if !memory.max_mem_size.is_some_and(|max| max > memory.mem_size) {
            continue;
        }
        let vnode = u32::try_from(vnode)
            .map_err(|_| anyhow::anyhow!("guest NUMA node index exceeds 32 bits"))?;
        devices.push((
            VirtioBus::Mmio,
            virtio_resources::mem::VirtioMemHandle {
                memory: NumaRamControlHandle { vnode }.into_resource(),
            }
            .into_resource(),
        ));
    }
    Ok(devices)
}

/// Whether this boot path exposes the host's ACPI power button to the guest.
///
/// IGVM images supply their own firmware tables, and device-tree-only Linux
/// boot has no ACPI button description. `None` carries no firmware information;
/// snapshot restore must reconstruct the original device configuration.
pub fn supports_acpi_power_button(load_mode: &LoadMode) -> bool {
    match load_mode {
        LoadMode::Linux { boot_mode, .. } => match boot_mode {
            LinuxDirectBootMode::Acpi => true,
            LinuxDirectBootMode::DeviceTree => false,
        },
        LoadMode::Uefi { .. } | LoadMode::Pcat { .. } => true,
        LoadMode::Igvm { .. } | LoadMode::None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openvmm_defs::config::{MemoryConfig, NumaNode, VpAssignment};
    use test_with_tracing::test;

    #[test]
    fn memory_headroom_does_not_select_a_technology() {
        let mut numa = NumaTopology {
            nodes: vec![NumaNode {
                mem: Some(MemoryConfig {
                    mem_size: 1 << 30,
                    max_mem_size: Some(2 << 30),
                    prefetch_memory: false,
                    private_memory: false,
                    transparent_hugepages: false,
                    hugepages: false,
                    hugepage_size: None,
                    host_numa_node: None,
                }),
                vps: VpAssignment::FromTopology,
            }],
            distances: vec![],
        };
        assert!(dynamic_memory_devices(None, &numa).unwrap().is_empty());
        let selected = Some(DynamicMemoryTechnology::VirtioMem);
        assert_eq!(dynamic_memory_devices(selected, &numa).unwrap().len(), 1);
        numa.nodes[0].mem.as_mut().unwrap().max_mem_size = Some(1 << 30);
        assert!(dynamic_memory_devices(selected, &numa).unwrap().is_empty());
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Helpers for constructing VM configurations.

use openvmm_defs::config::LinuxDirectBootMode;
use openvmm_defs::config::LoadMode;
use openvmm_defs::config::{NumaRamControlHandle, NumaTopology, VirtioBus};
use vm_resource::kind::VirtioDeviceHandle;
use vm_resource::{IntoResource, Resource};

/// Declares virtio-mem devices for nodes with capacity above their startup RAM.
pub fn virtio_mem_devices(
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

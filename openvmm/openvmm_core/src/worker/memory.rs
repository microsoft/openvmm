// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! RAM policy, backing construction, and resource resolution for the VM worker.

use super::memory_layout::HotplugRamRequest;
use anyhow::Context;
use membacking::DynamicRamClient;
use membacking::FileMappingMode;
use membacking::GuestMemoryBuilder;
use membacking::GuestMemoryManager;
use membacking::Mappable;
use membacking::RamBackingRequest;
use memory_range::MemoryRange;
use mesh::MeshPayload;
use openvmm_defs::config::HypervisorConfig;
use openvmm_defs::config::LinuxDirectBootMode;
use openvmm_defs::config::LoadMode;
use openvmm_defs::config::MemoryConfig;
use openvmm_defs::config::NumaRamControlHandle;
use openvmm_defs::config::NumaTopology;
use openvmm_defs::worker::GuestRamSource;
use vm_resource::ResolveResource;
use vm_resource::kind::RamControlHandleKind;
use vm_topology::memory::MemoryLayout;
use vm_topology::memory::MemoryRangeWithNode;
use vmcore::ram_control::ResolvedRamControl;

const RAM_PLUG_GRANULE: u64 = 2 * 1024 * 1024;
const LINUX_HOTPLUG_ALIGNMENT: u64 = 128 * 1024 * 1024;

struct HotplugRamPlan {
    request: HotplugRamRequest,
    max_plugged_size: u64,
}

pub(super) struct RamPlan<'a> {
    numa: &'a NumaTopology,
    windows: Vec<HotplugRamPlan>,
    with_acpi: bool,
    guest_ram: Option<GuestRamSource>,
}

pub(super) struct BuiltMemory {
    pub manager: GuestMemoryManager,
    pub ram_control: Option<NumaRamControlResolver>,
}

impl<'a> RamPlan<'a> {
    pub fn new(
        numa: &'a NumaTopology,
        hypervisor: &HypervisorConfig,
        load_mode: &LoadMode,
        guest_ram: Option<GuestRamSource>,
    ) -> anyhow::Result<Self> {
        let with_acpi = matches!(
            load_mode,
            LoadMode::Linux {
                boot_mode: LinuxDirectBootMode::Acpi,
                ..
            } | LoadMode::Uefi { .. }
        );
        let mut windows = Vec::new();
        for (vnode, node) in numa.nodes.iter().enumerate() {
            let Some(memory) = node.mem else { continue };
            let Some(max) = memory.max_mem_size else {
                continue;
            };
            let max_plugged_size = max
                .checked_sub(memory.mem_size)
                .with_context(|| format!("node {vnode}: maximum RAM is below startup RAM"))?;
            if max_plugged_size == 0 {
                continue;
            }
            anyhow::ensure!(
                hypervisor.with_isolation.is_none() && hypervisor.with_vtl2.is_none(),
                "memory growth does not support isolation or VTL2"
            );
            anyhow::ensure!(
                guest_ram.is_none(),
                "memory growth does not support existing RAM files or restore"
            );
            anyhow::ensure!(
                cfg!(target_os = "linux"),
                "memory growth requires a Linux host"
            );
            anyhow::ensure!(
                numa.nodes.len() == 1 || with_acpi,
                "multi-node memory growth requires ACPI Linux direct boot or UEFI"
            );
            anyhow::ensure!(
                max_plugged_size.is_multiple_of(RAM_PLUG_GRANULE),
                "node {vnode}: max minus size must be a multiple of {RAM_PLUG_GRANULE} bytes"
            );
            let size = max_plugged_size
                .checked_add(LINUX_HOTPLUG_ALIGNMENT - 1)
                .map(|size| size & !(LINUX_HOTPLUG_ALIGNMENT - 1))
                .with_context(|| format!("node {vnode}: hotplug RAM window size overflows"))?;
            windows.push(HotplugRamPlan {
                request: HotplugRamRequest {
                    vnode: vnode
                        .try_into()
                        .context("guest NUMA node index exceeds 32 bits")?,
                    size,
                    alignment: LINUX_HOTPLUG_ALIGNMENT,
                },
                max_plugged_size,
            });
        }
        Ok(Self {
            numa,
            windows,
            with_acpi,
            guest_ram,
        })
    }

    pub fn boot_ram_sizes(&self) -> Vec<u64> {
        self.numa
            .nodes
            .iter()
            .map(|node| node.mem.as_ref().map_or(0, |memory| memory.mem_size))
            .collect()
    }

    pub fn hotplug_requests(&self) -> Vec<HotplugRamRequest> {
        self.windows.iter().map(|window| window.request).collect()
    }

    pub async fn build(
        self,
        mut builder: GuestMemoryBuilder,
        layout: &MemoryLayout,
    ) -> anyhow::Result<BuiltMemory> {
        let Self {
            numa,
            windows,
            with_acpi,
            guest_ram,
        } = self;
        anyhow::ensure!(
            windows.len() == layout.hotplug_ram().len(),
            "resolved hotplug RAM does not match the RAM plan"
        );
        let windows = windows
            .iter()
            .map(|window| {
                let range = layout
                    .hotplug_ram()
                    .iter()
                    .find(|range| range.vnode == window.request.vnode)
                    .with_context(|| {
                        format!("no hotplug RAM placed for node {}", window.request.vnode)
                    })?;
                anyhow::ensure!(
                    range.range.len() == window.request.size
                        && range.range.start().is_multiple_of(window.request.alignment),
                    "hotplug RAM placement for node {} does not match its request",
                    range.vnode
                );
                Ok(RamWindow {
                    range: range.clone(),
                    block_size: RAM_PLUG_GRANULE,
                    max_plugged_size: window.max_plugged_size,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        let mut ranges_by_node = vec![Vec::new(); numa.nodes.len()];
        for range in layout.ram() {
            ranges_by_node[range.vnode as usize].push(range.range);
        }
        if let Some(range) = layout.vtl2_range() {
            let first_mem_node = numa
                .nodes
                .iter()
                .position(|node| node.mem.is_some())
                .unwrap_or(0);
            ranges_by_node[first_mem_node].push(range);
        }
        let nodes_with_ranges = ranges_by_node
            .iter()
            .filter(|ranges| !ranges.is_empty())
            .count();
        anyhow::ensure!(
            guest_ram.is_none() || nodes_with_ranges <= 1,
            "guest RAM source not supported with {nodes_with_ranges} memory nodes"
        );
        let mut existing_mappable = match guest_ram {
            None => None,
            Some(GuestRamSource::MapShared(fd)) => {
                Some((Mappable::from(fd), FileMappingMode::Shared))
            }
            Some(GuestRamSource::MapPrivate(fd)) => {
                Some((Mappable::from(fd), FileMappingMode::CopyOnWrite))
            }
        };
        for (vnode, ranges) in ranges_by_node.into_iter().enumerate() {
            if ranges.is_empty() {
                continue;
            }
            let memory = numa.nodes[vnode]
                .mem
                .as_ref()
                .with_context(|| format!("node {vnode} has RAM ranges but no memory config"))?;
            if let Some(size) = memory.hugepage_size
                && !memory.hugepages
            {
                anyhow::bail!("node {vnode}: hugepage_size={size} requires hugepages=on");
            }
            let mut backing = backing_request(memory, ranges).prefetch(memory.prefetch_memory);
            if let Some((mappable, mode)) = existing_mappable.take() {
                backing = backing.existing_mappable(mappable).file_mapping_mode(mode);
            }
            builder = builder.add_backing(backing);
        }
        if !windows.is_empty() {
            builder = builder.ram_reclaim(
                RAM_PLUG_GRANULE,
                windows.iter().map(|window| window.range.range).collect(),
            );
        }
        for window in &windows {
            let memory = numa.nodes[window.range.vnode as usize]
                .mem
                .as_ref()
                .context("hotplug RAM node has no memory config")?;
            builder = builder.add_backing(backing_request(memory, vec![window.range.range]));
        }
        let max_addr = layout
            .end_of_layout()
            .max(layout.vtl2_range().map_or(0, |range| range.end()));
        let manager = builder
            .build(max_addr)
            .await
            .context("failed to build guest memory")?;
        let ram_control = manager.dynamic_ram().map(|client| NumaRamControlResolver {
            client: client.clone(),
            windows,
            with_acpi,
        });
        Ok(BuiltMemory {
            manager,
            ram_control,
        })
    }
}

fn backing_request(memory: &MemoryConfig, ranges: Vec<MemoryRange>) -> RamBackingRequest {
    let mut backing = RamBackingRequest::new(ranges)
        .private_memory(memory.private_memory)
        .transparent_hugepages(memory.transparent_hugepages)
        .host_numa_node(memory.host_numa_node);
    if memory.hugepages {
        backing = backing.hugepages(memory.hugepage_size);
    }
    backing
}

pub(super) async fn reset(manager: &GuestMemoryManager) -> anyhow::Result<()> {
    manager.reset_dynamic_ram().await.map_err(|error| {
        let context = if matches!(error, membacking::RamError::Failed(_)) {
            "dynamic RAM backing failed; recreate the VM"
        } else {
            "failed to reset dynamic RAM"
        };
        anyhow::Error::new(error).context(context)
    })
}

#[derive(Clone, MeshPayload)]
struct RamWindow {
    range: MemoryRangeWithNode,
    block_size: u64,
    max_plugged_size: u64,
}

#[derive(Clone, MeshPayload)]
pub(super) struct NumaRamControlResolver {
    client: DynamicRamClient,
    windows: Vec<RamWindow>,
    with_acpi: bool,
}

impl ResolveResource<RamControlHandleKind, NumaRamControlHandle> for NumaRamControlResolver {
    type Output = ResolvedRamControl;
    type Error = anyhow::Error;

    fn resolve(&self, resource: NumaRamControlHandle, (): ()) -> anyhow::Result<Self::Output> {
        let window = self
            .windows
            .iter()
            .find(|window| window.range.vnode == resource.vnode)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no dynamic RAM window for guest NUMA node {}",
                    resource.vnode
                )
            })?;
        Ok(ResolvedRamControl {
            control: std::sync::Arc::new(
                self.client
                    .window_control(window.range.range, window.block_size)?,
            ),
            max_plugged_size: window.max_plugged_size,
            proximity_domain: self.with_acpi.then_some(window.range.vnode),
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use membacking::{GuestMemoryBuilder, RamBackingRequest};
    use memory_range::MemoryRange;
    use openvmm_defs::config::{LinuxIsolationConfig, NumaNode, VpAssignment};
    use pal_async::async_test;
    use std::os::unix::fs::FileExt;
    use vm_resource::{IntoResource, ResourceResolver};

    fn topology(memories: Vec<MemoryConfig>) -> NumaTopology {
        NumaTopology {
            nodes: memories
                .into_iter()
                .map(|mem| NumaNode {
                    mem: Some(mem),
                    vps: VpAssignment::FromTopology,
                })
                .collect(),
            distances: vec![],
        }
    }

    fn memory(size: u64, max: Option<u64>) -> MemoryConfig {
        MemoryConfig {
            mem_size: size,
            max_mem_size: max,
            prefetch_memory: false,
            private_memory: false,
            transparent_hugepages: false,
            hugepages: false,
            hugepage_size: None,
            host_numa_node: None,
        }
    }

    fn acpi_boot() -> LoadMode {
        LoadMode::Linux {
            kernel: std::fs::File::open("/dev/null").unwrap(),
            initrd: None,
            cmdline: String::new(),
            enable_serial: false,
            isolation: LinuxIsolationConfig::None,
            boot_mode: LinuxDirectBootMode::Acpi,
            smbios: Box::default(),
        }
    }

    fn source() -> GuestRamSource {
        GuestRamSource::MapShared(sparse_mmap::alloc_shared_memory(4096, "ram-plan").unwrap())
    }

    #[test_with_tracing::test]
    fn only_capacity_above_startup_creates_windows() {
        let mut numa = topology(vec![memory(RAM_PLUG_GRANULE, None)]);
        let hypervisor = HypervisorConfig::default();
        let plan = RamPlan::new(&numa, &hypervisor, &LoadMode::None, None).unwrap();
        assert_eq!(plan.boot_ram_sizes(), [RAM_PLUG_GRANULE]);
        assert!(plan.hotplug_requests().is_empty());
        numa.nodes[0].mem.as_mut().unwrap().max_mem_size = Some(RAM_PLUG_GRANULE);
        assert!(
            RamPlan::new(&numa, &hypervisor, &LoadMode::None, Some(source()))
                .unwrap()
                .hotplug_requests()
                .is_empty()
        );
        numa.nodes[0].mem.as_mut().unwrap().max_mem_size =
            Some(RAM_PLUG_GRANULE + 300 * 1024 * 1024);
        numa.nodes[0].mem.as_mut().unwrap().private_memory = true;
        let plan = RamPlan::new(&numa, &hypervisor, &LoadMode::None, None).unwrap();
        assert_eq!(plan.boot_ram_sizes(), [RAM_PLUG_GRANULE]);
        assert_eq!(plan.hotplug_requests()[0].size, 384 * 1024 * 1024);
        assert_eq!(plan.windows[0].max_plugged_size, 300 * 1024 * 1024);
        assert!(RamPlan::new(&numa, &hypervisor, &LoadMode::None, Some(source())).is_err());
        numa.nodes.push(NumaNode {
            mem: Some(memory(0, None)),
            vps: VpAssignment::Empty,
        });
        assert!(RamPlan::new(&numa, &hypervisor, &LoadMode::None, None).is_err());
    }

    #[test_with_tracing::test]
    fn invalid_headroom_and_window_overflow_are_rejected() {
        let hypervisor = HypervisorConfig::default();
        for max in [
            RAM_PLUG_GRANULE - 1,
            RAM_PLUG_GRANULE + 1,
            u64::MAX - (RAM_PLUG_GRANULE - 1),
        ] {
            let numa = topology(vec![memory(RAM_PLUG_GRANULE, Some(max))]);
            assert!(RamPlan::new(&numa, &hypervisor, &LoadMode::None, None).is_err());
        }
    }

    #[async_test]
    async fn mixed_ram_uses_node_identity_and_reset_preserves_boot_contents() {
        let block = RAM_PLUG_GRANULE;
        let mut numa = topology(vec![memory(block, Some(3 * block)), memory(0, Some(block))]);
        numa.nodes[1].mem.as_mut().unwrap().private_memory = true;
        let plan = RamPlan::new(&numa, &HypervisorConfig::default(), &acpi_boot(), None).unwrap();
        let first = MemoryRange::new(4 * LINUX_HOTPLUG_ALIGNMENT..5 * LINUX_HOTPLUG_ALIGNMENT);
        let second = MemoryRange::new(2 * LINUX_HOTPLUG_ALIGNMENT..3 * LINUX_HOTPLUG_ALIGNMENT);
        let layout = MemoryLayout::new_from_resolved_ranges(
            vec![MemoryRangeWithNode {
                range: MemoryRange::new(0..block),
                vnode: 0,
            }],
            vec![
                MemoryRangeWithNode {
                    range: second,
                    vnode: 1,
                },
                MemoryRangeWithNode {
                    range: first,
                    vnode: 0,
                },
            ],
            vec![],
            vec![],
            vec![],
            None,
        )
        .unwrap();
        let built = plan
            .build(GuestMemoryBuilder::new(), &layout)
            .await
            .unwrap();
        let resolver = built.ram_control.as_ref().unwrap();
        let first_control = resolver
            .resolve(NumaRamControlHandle { vnode: 0 }, ())
            .unwrap();
        let second_control = resolver
            .resolve(NumaRamControlHandle { vnode: 1 }, ())
            .unwrap();
        assert_eq!(first_control.control.base(), first.start());
        assert_eq!(first_control.max_plugged_size, 2 * block);
        assert_eq!(second_control.control.base(), second.start());
        assert_eq!(second_control.max_plugged_size, block);
        assert_eq!(second_control.proximity_domain, Some(1));
        assert_eq!(first_control.control.plugged_size().await.unwrap(), 0);
        assert_eq!(second_control.control.plugged_size().await.unwrap(), 0);
        let memory = built.manager.client().guest_memory().await.unwrap();
        memory.write_plain(0, &123u64).unwrap();
        first_control
            .control
            .plug(first.start(), block)
            .await
            .unwrap();
        second_control
            .control
            .plug(second.start(), block)
            .await
            .unwrap();
        memory.write_plain(first.start(), &456u64).unwrap();
        memory.write_plain(second.start(), &789u64).unwrap();
        reset(&built.manager).await.unwrap();
        assert_eq!(memory.read_plain::<u64>(0).unwrap(), 123);
        assert_eq!(first_control.control.plugged_size().await.unwrap(), 0);
        assert_eq!(second_control.control.plugged_size().await.unwrap(), 0);
        first_control
            .control
            .plug(first.start(), block)
            .await
            .unwrap();
        assert_eq!(memory.read_plain::<u64>(first.start()).unwrap(), 0);
    }

    #[async_test]
    async fn existing_ram_retains_shared_and_copy_on_write_modes() {
        let block = RAM_PLUG_GRANULE;
        let numa = topology(vec![memory(block, None)]);
        let layout = MemoryLayout::new(block, &[], &[], &[], None).unwrap();
        for private in [false, true] {
            let mappable = sparse_mmap::alloc_shared_memory(block as usize, "ram-plan").unwrap();
            let file = std::fs::File::from(mappable.try_clone().unwrap());
            file.write_all_at(&123u64.to_le_bytes(), 0).unwrap();
            let source = if private {
                GuestRamSource::MapPrivate(mappable)
            } else {
                GuestRamSource::MapShared(mappable)
            };
            let plan = RamPlan::new(
                &numa,
                &HypervisorConfig::default(),
                &LoadMode::None,
                Some(source),
            )
            .unwrap();
            let built = plan
                .build(GuestMemoryBuilder::new(), &layout)
                .await
                .unwrap();
            assert!(built.ram_control.is_none());
            let memory = built.manager.client().guest_memory().await.unwrap();
            assert_eq!(memory.read_plain::<u64>(0).unwrap(), 123);
            memory.write_plain(0, &456u64).unwrap();
            let mut bytes = [0; 8];
            file.read_exact_at(&mut bytes, 0).unwrap();
            assert_eq!(u64::from_le_bytes(bytes), if private { 123 } else { 456 });
            assert_eq!(built.manager.shared_memory_backing().is_some(), !private);
        }
    }

    #[async_test]
    async fn vtl2_backing_uses_the_first_memory_node() {
        let block = RAM_PLUG_GRANULE;
        let mut numa = topology(vec![memory(block, None)]);
        numa.nodes.insert(
            0,
            NumaNode {
                mem: None,
                vps: VpAssignment::FromTopology,
            },
        );
        let vtl2 = MemoryRange::new(4 * block..5 * block);
        let layout = MemoryLayout::new_from_resolved_ranges(
            vec![MemoryRangeWithNode {
                range: MemoryRange::new(0..block),
                vnode: 1,
            }],
            vec![],
            vec![],
            vec![],
            vec![],
            Some(vtl2),
        )
        .unwrap();
        let plan =
            RamPlan::new(&numa, &HypervisorConfig::default(), &LoadMode::None, None).unwrap();
        let built = plan
            .build(GuestMemoryBuilder::new(), &layout)
            .await
            .unwrap();
        let memory = built.manager.client().guest_memory().await.unwrap();
        memory.write_plain(0, &123u64).unwrap();
        memory.write_plain(vtl2.start(), &456u64).unwrap();
        assert_eq!(memory.read_plain::<u64>(0).unwrap(), 123);
        assert_eq!(memory.read_plain::<u64>(vtl2.start()).unwrap(), 456);
        assert!(built.ram_control.is_none());
    }

    #[async_test]
    async fn existing_ram_source_rejects_multiple_memory_nodes() {
        let block = RAM_PLUG_GRANULE;
        let numa = topology(vec![memory(block, None), memory(block, None)]);
        let layout = MemoryLayout::new_with_numa(&[block, block], &[], &[], &[], None).unwrap();
        let plan = RamPlan::new(
            &numa,
            &HypervisorConfig::default(),
            &LoadMode::None,
            Some(source()),
        )
        .unwrap();
        let error = plan
            .build(GuestMemoryBuilder::new(), &layout)
            .await
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("guest RAM source not supported with 2 memory nodes")
        );
    }

    #[async_test]
    async fn resolves_only_the_assigned_guest_node() {
        const BLOCK: u64 = 2 << 20;
        let range = MemoryRange::new(4 * BLOCK..6 * BLOCK);
        let manager = GuestMemoryBuilder::new()
            .ram_reclaim(BLOCK, vec![range])
            .add_backing(RamBackingRequest::new(vec![range]))
            .build(range.end())
            .await
            .unwrap();
        let mut resolver = ResourceResolver::new();
        let ram_resolver = NumaRamControlResolver {
            client: manager.dynamic_ram().unwrap().clone(),
            windows: vec![RamWindow {
                range: MemoryRangeWithNode { range, vnode: 3 },
                block_size: BLOCK,
                max_plugged_size: BLOCK,
            }],
            with_acpi: true,
        };
        resolver.add_resolver(ram_resolver.clone());
        let handle = |vnode| NumaRamControlHandle { vnode }.into_resource();
        assert!(resolver.resolve(handle(0), ()).await.is_err());
        let ram: ResolvedRamControl = resolver.resolve(handle(3), ()).await.unwrap();
        assert_eq!(ram.control.base(), range.start());
        assert_eq!(ram.control.size(), range.len());
        assert_eq!(ram.max_plugged_size, BLOCK);
        assert_eq!(ram.proximity_domain, Some(3));
        let without_acpi = NumaRamControlResolver {
            with_acpi: false,
            ..ram_resolver
        }
        .resolve(NumaRamControlHandle { vnode: 3 }, ())
        .unwrap();
        assert_eq!(without_acpi.proximity_domain, None);
        assert!(ram.control.plug(0, BLOCK).await.is_err());
        ram.control.plug(range.start(), BLOCK).await.unwrap();
        assert_eq!(ram.control.plugged_size().await.unwrap(), BLOCK);
    }
}

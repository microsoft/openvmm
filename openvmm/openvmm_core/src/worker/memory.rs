// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! RAM policy, backing construction, and resource resolution for the VM worker.

use super::memory_layout::HotplugRamRequest;
use anyhow::Context;
use futures::FutureExt;
use membacking::DynamicRamClient;
use membacking::FileMappingMode;
use membacking::GuestMemoryBuilder;
use membacking::GuestMemoryManager;
use membacking::Mappable;
use membacking::RamBackingRequest;
use memory_range::MemoryRange;
use mesh::MeshPayload;
use mesh::rpc::{FailableRpc, RpcSend};
use openvmm_defs::config::HypervisorConfig;
use openvmm_defs::config::LinuxDirectBootMode;
use openvmm_defs::config::LoadMode;
use openvmm_defs::config::MemoryConfig;
use openvmm_defs::config::NumaRamControlHandle;
use openvmm_defs::config::NumaTopology;
use openvmm_defs::rpc::NodeMemoryState;
use openvmm_defs::worker::GuestRamSource;
use pal_async::task::{Spawn, Task};
use vm_resource::AsyncResolveResource;
use vm_resource::ResourceResolver;
use vm_resource::kind::RamControlHandleKind;
use vm_topology::memory::MemoryLayout;
use vm_topology::memory::MemoryRangeWithNode;
use vmcore::ram_control::{RamNode, RamNodeTargetRequest, RamTargetState, ResolvedRamGroupControl};
use vmcore::ram_control::{RamTargetRequest, ResolvedRamControl};

const RAM_PLUG_GRANULE_2M: u64 = 2 * 1024 * 1024;
const LINUX_HOTPLUG_ALIGNMENT_128M: u64 = 128 * 1024 * 1024;

struct HotplugRamPlan {
    request: HotplugRamRequest,
    block_size: u64,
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
    pub resize: Option<RamResize>,
}

#[derive(MeshPayload)]
enum RamManagementRequest {
    Register(FailableRpc<(u32, mesh::Sender<RamTargetRequest>), ()>),
    RegisterVm(FailableRpc<mesh::Sender<RamNodeTargetRequest>, ()>),
    ValidateControllers(FailableRpc<(), ()>),
    Resize(FailableRpc<(u32, u64), ()>),
    Query(FailableRpc<(), Vec<NodeMemoryState>>),
    Reset(FailableRpc<(Vec<RamResetCount>, RamResetStatus), ()>),
}

#[derive(Clone, Copy, MeshPayload)]
enum RamResetStatus {
    Complete,
    Incomplete,
}

#[derive(MeshPayload)]
struct RamResetCount {
    node: u32,
    window_bytes: u64,
    total_bytes: u64,
}

enum NodeController {
    Window(mesh::Sender<RamTargetRequest>),
    Vm(mesh::Sender<RamNodeTargetRequest>),
}

impl NodeController {
    fn fail(&self, cause: String) {
        match self {
            Self::Window(sender) => sender.send(RamTargetRequest::Failed(cause)),
            Self::Vm(sender) => sender.send(RamNodeTargetRequest::Failed(cause)),
        }
    }

    async fn set(&self, node: u32, startup: u64, size: u64) -> anyhow::Result<()> {
        let dynamic = size
            .checked_sub(startup)
            .context("RAM target is below node startup memory")?;
        match self {
            Self::Window(sender) => sender.call_failable(RamTargetRequest::Set, dynamic).await?,
            Self::Vm(sender) => {
                sender
                    .call_failable(RamNodeTargetRequest::Set, (node, size))
                    .await?
            }
        }
        Ok(())
    }

    async fn query(&self, node: u32, startup: u64) -> anyhow::Result<RamTargetState> {
        match self {
            Self::Window(sender) => {
                let state = sender.call_failable(RamTargetRequest::Query, ()).await?;
                Ok(RamTargetState {
                    requested_size: startup + state.requested_size,
                    plugged_size: startup + state.plugged_size,
                })
            }
            Self::Vm(sender) => Ok(sender
                .call_failable(RamNodeTargetRequest::Query, node)
                .await?),
        }
    }

    async fn reset(&self, count: RamResetCount, status: RamResetStatus) -> anyhow::Result<()> {
        match (self, status) {
            (Self::Window(sender), _) => {
                sender
                    .call_failable(RamTargetRequest::Reset, count.window_bytes)
                    .await?
            }
            (Self::Vm(sender), RamResetStatus::Complete) => {
                sender
                    .call_failable(RamNodeTargetRequest::Reset, (count.node, count.total_bytes))
                    .await?
            }
            (Self::Vm(sender), RamResetStatus::Incomplete) => {
                sender
                    .call_failable(RamNodeTargetRequest::ResetIncomplete, ())
                    .await?
            }
        }
        Ok(())
    }
}

pub(super) struct RamResize {
    sender: mesh::Sender<RamManagementRequest>,
    _task: Task<()>,
}

impl RamResize {
    fn new(
        numa: &NumaTopology,
        driver: &impl Spawn,
        mut failure_events: mesh::Receiver<mesh::error::RemoteError>,
    ) -> Self {
        let mut nodes: Vec<_> = numa
            .nodes
            .iter()
            .map(|node| {
                (
                    node.mem.map_or(0, |memory| memory.mem_size),
                    node.mem
                        .map_or(0, |memory| memory.max_mem_size.unwrap_or(memory.mem_size)),
                    None::<NodeController>,
                )
            })
            .collect();
        let (sender, mut receiver) = mesh::channel();
        let task = driver.spawn("ram-management", async move {
            let mut failure_event = std::pin::pin!(async move { failure_events.recv().await }.fuse());
            let mut failure = None::<String>;
            loop {
                let request = futures::select! {
                    request = receiver.recv().fuse() => match request {
                        Ok(request) => request,
                        Err(_) => break,
                    },
                    event = &mut failure_event => {
                        let cause = match event {
                            Ok(error) => format!("{error:#}"),
                            Err(error) => format!("RAM owner unavailable: {error}"),
                        };
                        for (_, _, endpoint) in &nodes {
                            if let Some(endpoint) = endpoint {
                                endpoint.fail(cause.clone());
                            }
                        }
                        failure = Some(cause);
                        continue;
                    }
                };
                match request {
                    RamManagementRequest::Register(rpc) => rpc.handle_failable_sync(|(vnode, target)| {
                        let (_, _, endpoint) = nodes.get_mut(vnode as usize).context("unknown NUMA node")?;
                        anyhow::ensure!(endpoint.is_none(), "NUMA node already has a memory target controller");
                        if let Some(cause) = &failure {
                            target.send(RamTargetRequest::Failed(cause.clone()));
                        }
                        *endpoint = Some(NodeController::Window(target));
                        Ok::<_, anyhow::Error>(())
                    }),
                    RamManagementRequest::RegisterVm(rpc) => rpc.handle_failable_sync(|target| {
                        anyhow::ensure!(
                            nodes.iter().all(|(_, _, endpoint)| endpoint.is_none()),
                            "VM-wide dynamic memory conflicts with another memory controller"
                        );
                        if let Some(cause) = &failure {
                            target.send(RamNodeTargetRequest::Failed(cause.clone()));
                        }
                        for (_, _, endpoint) in &mut nodes {
                            *endpoint = Some(NodeController::Vm(target.clone()));
                        }
                        Ok::<_, anyhow::Error>(())
                    }),
                    RamManagementRequest::ValidateControllers(rpc) => rpc.handle_failable_sync(|()| {
                        for (vnode, (startup, maximum, endpoint)) in nodes.iter().enumerate() {
                            anyhow::ensure!(
                                startup == maximum || endpoint.is_some(),
                                "NUMA node {vnode} has RAM growth capacity but no explicit memory controller"
                            );
                        }
                        Ok::<_, anyhow::Error>(())
                    }),
                    RamManagementRequest::Resize(rpc) => {
                        rpc.handle_failable(async |(vnode, size)| {
                            let (floor, _, endpoint) = nodes.get(vnode as usize).context("unknown NUMA node")?;
                            let endpoint = endpoint.as_ref().context("NUMA node has no dynamic-memory controller")?;
                            endpoint.set(vnode, *floor, size).await?;
                            Ok::<_, anyhow::Error>(())
                        }).await;
                    }
                    RamManagementRequest::Query(rpc) => {
                        rpc.handle_failable(async |()| {
                            let mut result = Vec::new();
                            for (vnode, (startup, maximum, endpoint)) in nodes.iter().enumerate() {
                                let state = match endpoint {
                                    Some(endpoint) => {
                                        let state = endpoint.query(vnode as u32, *startup).await
                                            .with_context(|| format!("failed to query RAM for NUMA node {vnode}"))?;
                                        NodeMemoryState {
                                            node: vnode as u32,
                                            startup_bytes: *startup,
                                            maximum_bytes: *maximum,
                                            requested_bytes: state.requested_size,
                                            plugged_bytes: state.plugged_size,
                                        }
                                    }
                                    None => {
                                        anyhow::ensure!(startup == maximum, "NUMA node {vnode} dynamic-memory controller is not initialized");
                                        NodeMemoryState {
                                        node: vnode as u32,
                                        startup_bytes: *startup,
                                        maximum_bytes: *maximum,
                                        requested_bytes: *startup,
                                        plugged_bytes: *startup,
                                        }
                                    },
                                };
                                result.push(state);
                            }
                            Ok::<_, anyhow::Error>(result)
                        }).await;
                    }
                    RamManagementRequest::Reset(rpc) => {
                        rpc.handle_failable(async |(counts, status)| {
                            for count in counts {
                                let vnode = count.node;
                                let (startup, maximum, endpoint) = nodes.get(vnode as usize).context("unknown NUMA node")?;
                                if let Some(endpoint) = endpoint {
                                    endpoint.reset(count, status).await?;
                                } else {
                                    anyhow::ensure!(startup == maximum, "NUMA node {vnode} has no memory controller during reset");
                                }
                            }
                            Ok::<_, anyhow::Error>(())
                        }).await;
                    }
                }
            }
        });
        Self {
            sender,
            _task: task,
        }
    }

    pub async fn resize(&self, vnode: u32, size: u64) -> anyhow::Result<()> {
        self.sender
            .call_failable(RamManagementRequest::Resize, (vnode, size))
            .await?;
        Ok(())
    }

    pub async fn validate_controllers(&self) -> anyhow::Result<()> {
        self.sender
            .call_failable(RamManagementRequest::ValidateControllers, ())
            .await?;
        Ok(())
    }

    pub async fn query(&self) -> anyhow::Result<Vec<NodeMemoryState>> {
        Ok(self
            .sender
            .call_failable(RamManagementRequest::Query, ())
            .await?)
    }

    async fn reset_counts(
        &self,
        client: &DynamicRamClient,
        windows: &[MemoryRangeWithNode],
        boot_ram: &[MemoryRangeWithNode],
        status: RamResetStatus,
    ) -> anyhow::Result<()> {
        let mut counts = Vec::new();
        for window in windows {
            let size = client
                .plugged_size(window.range.start(), window.range.len())
                .await?;
            let mut total = size;
            for boot in boot_ram.iter().filter(|boot| boot.vnode == window.vnode) {
                total += client
                    .plugged_size(boot.range.start(), boot.range.len())
                    .await?;
            }
            counts.push(RamResetCount {
                node: window.vnode,
                window_bytes: size,
                total_bytes: total,
            });
        }
        for boot in boot_ram {
            if counts.iter().any(|count| count.node == boot.vnode) {
                continue;
            }
            let mut total = 0;
            for range in boot_ram.iter().filter(|range| range.vnode == boot.vnode) {
                total += client
                    .plugged_size(range.range.start(), range.range.len())
                    .await?;
            }
            counts.push(RamResetCount {
                node: boot.vnode,
                window_bytes: 0,
                total_bytes: total,
            });
        }
        self.sender
            .call_failable(RamManagementRequest::Reset, (counts, status))
            .await?;
        Ok(())
    }
}

pub(super) fn fixed_memory_state(numa: &NumaTopology) -> Vec<NodeMemoryState> {
    numa.nodes
        .iter()
        .enumerate()
        .map(|(node, config)| {
            let size = config.mem.map_or(0, |memory| memory.mem_size);
            NodeMemoryState {
                node: node as u32,
                startup_bytes: size,
                maximum_bytes: size,
                requested_bytes: size,
                plugged_bytes: size,
            }
        })
        .collect()
}

impl<'a> RamPlan<'a> {
    fn new(
        numa: &'a NumaTopology,
        guest_ram: Option<GuestRamSource>,
        with_acpi: bool,
    ) -> anyhow::Result<Self> {
        let mut windows = Vec::new();
        for (vnode, node) in numa.nodes.iter().enumerate() {
            let Some(memory) = node.mem else { continue };
            let max_plugged_size = memory
                .max_mem_size
                .unwrap_or(memory.mem_size)
                .checked_sub(memory.mem_size)
                .with_context(|| format!("node {vnode}: maximum RAM is below startup RAM"))?;
            if max_plugged_size == 0 {
                continue;
            }
            let block_size = ram_block_size(&memory);
            anyhow::ensure!(
                block_size.is_power_of_two(),
                "node {vnode}: RAM device block size must be a power of two"
            );
            anyhow::ensure!(
                max_plugged_size.is_multiple_of(block_size),
                "node {vnode}: max minus size must be a multiple of {block_size} bytes"
            );
            let alignment = LINUX_HOTPLUG_ALIGNMENT_128M.max(block_size);
            let size = max_plugged_size
                .checked_add(alignment - 1)
                .map(|size| size & !(alignment - 1))
                .with_context(|| format!("node {vnode}: hotplug RAM window size overflows"))?;
            windows.push(HotplugRamPlan {
                request: HotplugRamRequest {
                    vnode: vnode
                        .try_into()
                        .context("guest NUMA node index exceeds 32 bits")?,
                    size,
                    alignment,
                },
                block_size,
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
}

pub(super) fn prepare<'a>(
    numa: &'a NumaTopology,
    hypervisor: &HypervisorConfig,
    load_mode: &LoadMode,
    guest_ram: Option<GuestRamSource>,
) -> anyhow::Result<RamPlan<'a>> {
    let with_acpi = matches!(
        load_mode,
        LoadMode::Linux {
            boot_mode: LinuxDirectBootMode::Acpi,
            ..
        } | LoadMode::Uefi { .. }
    );
    validate_configuration(numa, hypervisor, with_acpi)?;
    RamPlan::new(numa, guest_ram, with_acpi)
}

fn has_growth(numa: &NumaTopology) -> bool {
    numa.nodes
        .iter()
        .filter_map(|node| node.mem)
        .any(|memory| memory.max_mem_size.is_some_and(|max| max > memory.mem_size))
}

pub(super) fn ensure_save_restore_supported(numa: &NumaTopology) -> anyhow::Result<()> {
    anyhow::ensure!(
        !has_growth(numa),
        "save/restore is not supported with RAM growth (max > size)"
    );
    Ok(())
}

fn validate_configuration(
    numa: &NumaTopology,
    hypervisor: &HypervisorConfig,
    with_acpi: bool,
) -> anyhow::Result<()> {
    if !has_growth(numa) {
        return Ok(());
    }
    anyhow::ensure!(
        hypervisor.with_isolation.is_none() && hypervisor.with_vtl2.is_none(),
        "dynamic RAM does not support isolation or VTL2"
    );
    anyhow::ensure!(
        numa.nodes.len() == 1 || with_acpi,
        "multi-node dynamic RAM requires ACPI Linux direct boot or UEFI"
    );
    Ok(())
}

impl RamPlan<'_> {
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
        driver: &impl Spawn,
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
                    block_size: window.block_size,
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
            let mut backing = backing_request(memory, ranges)
                .with_context(|| format!("invalid RAM backing for node {vnode}"))?;
            if let Some((mappable, mode)) = existing_mappable.take() {
                backing = backing.existing_mappable(mappable).file_mapping_mode(mode);
            }
            builder = builder.add_backing(backing);
        }
        if !windows.is_empty() {
            builder = builder.ram_reclaim(
                RAM_PLUG_GRANULE_2M,
                windows.iter().map(|window| window.range.range).collect(),
            );
        }
        for window in &windows {
            let memory = numa.nodes[window.range.vnode as usize]
                .mem
                .as_ref()
                .context("hotplug RAM node has no memory config")?;
            builder = builder.add_backing(
                backing_request(memory, vec![window.range.range]).with_context(|| {
                    format!("invalid RAM backing for node {}", window.range.vnode)
                })?,
            );
        }
        let max_addr = layout
            .end_of_layout()
            .max(layout.vtl2_range().map_or(0, |range| range.end()));
        let manager = builder
            .build(max_addr)
            .await
            .context("failed to build guest memory")?;
        let resize = match manager.dynamic_ram() {
            Some(client) => Some(RamResize::new(numa, driver, client.watch_failure().await?)),
            None => None,
        };
        let ram_control = manager
            .dynamic_ram()
            .zip(resize.as_ref())
            .map(|(client, resize)| NumaRamControlResolver {
                client: client.clone(),
                nodes: numa
                    .nodes
                    .iter()
                    .enumerate()
                    .map(|(index, node)| {
                        let startup_size = node.mem.map_or(0, |memory| memory.mem_size);
                        RamNode {
                            node: index as u32,
                            startup_size,
                            maximum_size: node
                                .mem
                                .map_or(0, |memory| memory.max_mem_size.unwrap_or(memory.mem_size)),
                            block_size: node
                                .mem
                                .as_ref()
                                .map_or(RAM_PLUG_GRANULE_2M, ram_block_size),
                            boot_ranges: layout
                                .ram()
                                .iter()
                                .filter(|range| range.vnode == index as u32)
                                .map(|range| range.range)
                                .collect(),
                            growth_range: windows
                                .iter()
                                .find(|window| window.range.vnode == index as u32)
                                .map(|window| window.range.range),
                        }
                    })
                    .collect(),
                windows,
                with_acpi,
                management: resize.sender.clone(),
            });
        Ok(BuiltMemory {
            manager,
            ram_control,
            resize,
        })
    }
}

fn ram_block_size(memory: &MemoryConfig) -> u64 {
    if memory.hugepages {
        memory.hugepage_size.unwrap_or(RAM_PLUG_GRANULE_2M)
    } else {
        RAM_PLUG_GRANULE_2M
    }
    .max(RAM_PLUG_GRANULE_2M)
}

fn backing_request(
    memory: &MemoryConfig,
    ranges: Vec<MemoryRange>,
) -> anyhow::Result<RamBackingRequest> {
    if let Some(size) = memory.hugepage_size
        && !memory.hugepages
    {
        anyhow::bail!("hugepage_size={size} requires hugepages=on");
    }
    let mut backing = RamBackingRequest::new(ranges)
        .prefetch(memory.prefetch_memory)
        .private_memory(memory.private_memory)
        .transparent_hugepages(memory.transparent_hugepages)
        .host_numa_node(memory.host_numa_node);
    if memory.hugepages {
        backing = backing.hugepages(memory.hugepage_size);
    }
    Ok(backing)
}

pub(super) async fn reset(
    manager: &GuestMemoryManager,
    resize: Option<&RamResize>,
    layout: &MemoryLayout,
) -> anyhow::Result<()> {
    let result = manager.reset_dynamic_ram().await;
    // A busy reset may have cleared an earlier window. Synchronize window counts,
    // but only a completed reset can clear a VM-wide controller's range ledger.
    if !matches!(&result, Err(membacking::RamError::Failed(_)))
        && let Some(resize) = resize
    {
        let client = manager
            .dynamic_ram()
            .context("RAM controller has no backing")?;
        resize
            .reset_counts(
                client,
                layout.hotplug_ram(),
                layout.ram(),
                if result.is_ok() {
                    RamResetStatus::Complete
                } else {
                    RamResetStatus::Incomplete
                },
            )
            .await?;
    }
    result.map_err(|error| {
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
    nodes: Vec<RamNode>,
    with_acpi: bool,
    management: mesh::Sender<RamManagementRequest>,
}

impl NumaRamControlResolver {
    pub fn register(self, resolver: &mut ResourceResolver) {
        resolver
            .add_async_resolver::<RamControlHandleKind, _, NumaRamControlHandle, _>(self.clone());
        resolver.add_async_resolver::<
            vm_resource::kind::RamGroupControlHandleKind,
            _,
            openvmm_defs::config::VmRamControlHandle,
            _,
        >(self);
    }
}

#[async_trait::async_trait]
impl
    AsyncResolveResource<
        vm_resource::kind::RamGroupControlHandleKind,
        openvmm_defs::config::VmRamControlHandle,
    > for NumaRamControlResolver
{
    type Output = ResolvedRamGroupControl;
    type Error = anyhow::Error;

    async fn resolve(
        &self,
        _: &ResourceResolver,
        _: openvmm_defs::config::VmRamControlHandle,
        input: <vm_resource::kind::RamGroupControlHandleKind as vm_resource::CanResolveTo<
            Self::Output,
        >>::Input<'_>,
    ) -> anyhow::Result<Self::Output> {
        anyhow::ensure!(
            cfg!(target_os = "linux"),
            "VM-wide dynamic RAM requires a Linux host"
        );
        anyhow::ensure!(self.with_acpi, "VM-wide dynamic RAM requires ACPI");
        self.management
            .call_failable(RamManagementRequest::RegisterVm, input.target)
            .await?;
        Ok(ResolvedRamGroupControl {
            nodes: self.nodes.clone(),
            control: std::sync::Arc::new(self.client.clone()),
            block_size: RAM_PLUG_GRANULE_2M,
        })
    }
}

#[async_trait::async_trait]
impl AsyncResolveResource<RamControlHandleKind, NumaRamControlHandle> for NumaRamControlResolver {
    type Output = ResolvedRamControl;
    type Error = anyhow::Error;

    async fn resolve(
        &self,
        _: &ResourceResolver,
        resource: NumaRamControlHandle,
        input: <RamControlHandleKind as vm_resource::CanResolveTo<Self::Output>>::Input<'_>,
    ) -> anyhow::Result<Self::Output> {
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
        self.management
            .call_failable(
                RamManagementRequest::Register,
                (resource.vnode, input.target),
            )
            .await?;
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
    use openvmm_defs::config::{NumaNode, VpAssignment};
    use pal_async::async_test;
    use std::os::unix::fs::FileExt;
    use vm_resource::{IntoResource, ResourceResolver};
    use vmcore::ram_control::RamControlInput;
    use vmcore::ram_control::RamGroupControlInput;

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

    fn source() -> GuestRamSource {
        GuestRamSource::MapShared(sparse_mmap::alloc_shared_memory(4096, "ram-plan").unwrap())
    }

    #[test_with_tracing::test]
    fn save_restore_requires_every_memory_node_to_have_fixed_capacity() {
        let block = RAM_PLUG_GRANULE_2M;
        for maximum in [None, Some(block)] {
            let numa = topology(vec![memory(block, maximum)]);
            ensure_save_restore_supported(&numa).unwrap();
        }
        let mut numa = topology(vec![memory(block, None), memory(block, Some(2 * block))]);
        let error = ensure_save_restore_supported(&numa).unwrap_err();
        assert!(error.to_string().contains("max > size"));
        numa.nodes[1].mem = None;
        ensure_save_restore_supported(&numa).unwrap();
    }

    #[test_with_tracing::test]
    fn only_capacity_above_startup_creates_windows() {
        let mut numa = topology(vec![memory(RAM_PLUG_GRANULE_2M, None)]);
        for maximum in [None, Some(RAM_PLUG_GRANULE_2M)] {
            numa.nodes[0].mem.as_mut().unwrap().max_mem_size = maximum;
            let plan = RamPlan::new(&numa, Some(source()), false).unwrap();
            assert_eq!(plan.boot_ram_sizes(), [RAM_PLUG_GRANULE_2M]);
            assert!(plan.hotplug_requests().is_empty());
        }
        numa.nodes[0].mem.as_mut().unwrap().max_mem_size =
            Some(RAM_PLUG_GRANULE_2M + 300 * 1024 * 1024);
        numa.nodes[0].mem.as_mut().unwrap().private_memory = true;
        let plan = RamPlan::new(&numa, None, false).unwrap();
        assert_eq!(plan.boot_ram_sizes(), [RAM_PLUG_GRANULE_2M]);
        assert_eq!(plan.hotplug_requests()[0].size, 384 * 1024 * 1024);
        assert_eq!(plan.windows[0].max_plugged_size, 300 * 1024 * 1024);
    }

    #[test_with_tracing::test]
    fn invalid_headroom_and_window_overflow_are_rejected() {
        for max in [
            RAM_PLUG_GRANULE_2M - 1,
            RAM_PLUG_GRANULE_2M + 1,
            u64::MAX - (RAM_PLUG_GRANULE_2M - 1),
        ] {
            let numa = topology(vec![memory(RAM_PLUG_GRANULE_2M, Some(max))]);
            assert!(RamPlan::new(&numa, None, false).is_err());
        }
    }

    #[test_with_tracing::test]
    fn growth_and_firmware_checks_are_configuration_policy() {
        let block = RAM_PLUG_GRANULE_2M;
        let numa = topology(vec![memory(block, Some(2 * block))]);
        let mut hypervisor = HypervisorConfig::default();
        validate_configuration(&numa, &hypervisor, true).unwrap();
        hypervisor.with_isolation = Some(openvmm_defs::config::IsolationType::Vbs);
        assert!(validate_configuration(&numa, &hypervisor, true).is_err());
        let numa = topology(vec![memory(block, None), memory(0, Some(block))]);
        let hypervisor = HypervisorConfig::default();
        assert!(validate_configuration(&numa, &hypervisor, false).is_err());
        validate_configuration(&numa, &hypervisor, true).unwrap();
        let fixed = topology(vec![memory(block, Some(block))]);
        validate_configuration(&fixed, &hypervisor, false).unwrap();
    }

    #[test_with_tracing::test]
    fn hotplug_geometry_respects_backing_page_size() {
        let hypervisor = HypervisorConfig::default();
        for page_size in [None, Some(RAM_PLUG_GRANULE_2M), Some(1 << 30)] {
            let block_size = page_size.unwrap_or(RAM_PLUG_GRANULE_2M);
            let alignment = LINUX_HOTPLUG_ALIGNMENT_128M.max(block_size);
            let mut numa = topology(vec![memory(0, Some(block_size))]);
            let memory = numa.nodes[0].mem.as_mut().unwrap();
            memory.hugepages = true;
            memory.hugepage_size = page_size;
            validate_configuration(&numa, &hypervisor, true).unwrap();
            let plan = RamPlan::new(&numa, None, true).unwrap();
            assert_eq!(plan.windows[0].block_size, block_size);
            assert_eq!(plan.hotplug_requests()[0].alignment, alignment);
            assert_eq!(plan.hotplug_requests()[0].size, alignment);

            numa.nodes[0].mem.as_mut().unwrap().max_mem_size = Some(block_size / 2);
            assert!(RamPlan::new(&numa, None, true).is_err());
        }
    }

    #[async_test]
    #[ignore = "requires Linux 1 GiB hugetlb memfd support; no pool pages needed"]
    async fn hugepage_window_resolves_with_its_backing_granularity(
        driver: pal_async::DefaultDriver,
    ) {
        let page = 1 << 30;
        let range = MemoryRange::new(page..2 * page);
        let mut numa = topology(vec![
            memory(RAM_PLUG_GRANULE_2M, None),
            memory(0, Some(page)),
        ]);
        let growth = numa.nodes[1].mem.as_mut().unwrap();
        growth.hugepages = true;
        growth.hugepage_size = Some(page);
        validate_configuration(&numa, &HypervisorConfig::default(), true).unwrap();
        let layout = MemoryLayout::new_from_resolved_ranges(
            vec![MemoryRangeWithNode {
                range: MemoryRange::new(0..RAM_PLUG_GRANULE_2M),
                vnode: 0,
            }],
            vec![MemoryRangeWithNode { range, vnode: 1 }],
            vec![],
            vec![],
            vec![],
            None,
        )
        .unwrap();
        let built = RamPlan::new(&numa, None, true)
            .unwrap()
            .build(GuestMemoryBuilder::new(), &layout, &driver)
            .await
            .unwrap();
        assert_eq!(
            built.ram_control.as_ref().unwrap().nodes[1].block_size,
            page
        );
        let control = built
            .ram_control
            .as_ref()
            .unwrap()
            .resolve(
                &ResourceResolver::new(),
                NumaRamControlHandle { vnode: 1 },
                target_input(),
            )
            .await
            .unwrap();
        assert_eq!(control.control.block_size(), page);
        assert_eq!(control.control.base(), range.start());
        assert_eq!(control.max_plugged_size, page);
        assert_eq!(control.control.plugged_size().await.unwrap(), 0);
        assert!(matches!(
            control
                .control
                .plug(range.start(), RAM_PLUG_GRANULE_2M)
                .await,
            Err(vmcore::ram_control::RamError::InvalidRange)
        ));
    }

    #[async_test]
    async fn resize_routes_total_targets_without_waiting_for_plugging(
        driver: pal_async::DefaultDriver,
    ) {
        let block = RAM_PLUG_GRANULE_2M;
        let numa = topology(vec![memory(block, Some(3 * block)), memory(block, None)]);
        let (failure, events) = mesh::channel();
        let resize = RamResize::new(&numa, &driver, events);
        assert!(
            format!("{:#}", resize.validate_controllers().await.unwrap_err())
                .contains("NUMA node 0 has RAM growth capacity but no explicit memory controller")
        );
        assert!(resize.resize(0, 2 * block).await.is_err());
        let (target, mut recv) = mesh::channel();
        resize
            .sender
            .call_failable(RamManagementRequest::Register, (0, target.clone()))
            .await
            .unwrap();
        resize.validate_controllers().await.unwrap();
        assert!(
            resize
                .sender
                .call_failable(RamManagementRequest::Register, (0, target))
                .await
                .is_err()
        );
        let (notified, notice) = mesh::oneshot();
        let device = driver.spawn("test-target", async move {
            let mut requested = 0;
            let mut failed = None::<String>;
            let mut notified = Some(notified);
            while let Ok(request) = recv.recv().await {
                match request {
                    RamTargetRequest::Set(rpc) => rpc.handle_failable_sync(|size| {
                        anyhow::ensure!(
                            size <= 2 * block && size.is_multiple_of(block),
                            "invalid target"
                        );
                        requested = size;
                        Ok::<_, anyhow::Error>(())
                    }),
                    RamTargetRequest::Query(rpc) => rpc.handle_failable_sync(|()| {
                        if let Some(cause) = &failed {
                            anyhow::bail!("{cause}");
                        }
                        Ok::<_, anyhow::Error>(RamTargetState {
                            requested_size: requested,
                            plugged_size: 0,
                        })
                    }),
                    RamTargetRequest::Reset(rpc) => rpc.complete(Ok(())),
                    RamTargetRequest::Failed(cause) => {
                        failed = Some(cause);
                        notified.take().unwrap().send(());
                    }
                }
            }
        });
        resize.resize(0, 2 * block).await.unwrap();
        for (node, size) in [
            (0, block - 1),
            (0, 4 * block),
            (0, block + 1),
            (1, 2 * block),
            (3, block),
        ] {
            assert!(resize.resize(node, size).await.is_err());
        }
        let nodes = resize.query().await.unwrap();
        assert_eq!(nodes[0].requested_bytes, 2 * block);
        assert_eq!(nodes[0].plugged_bytes, block);
        assert_eq!(nodes[0].maximum_bytes, 3 * block);
        assert_eq!(nodes[1].requested_bytes, block);
        assert_eq!(nodes[1].plugged_bytes, block);
        failure.send(mesh::error::RemoteError::new("RAM owner failed"));
        notice.await.unwrap();
        let error = format!("{:#}", resize.query().await.unwrap_err());
        assert!(error.contains("failed to query RAM for NUMA node 0"));
        assert!(error.contains("RAM owner failed"));
        drop(device);
        assert!(resize.query().await.is_err());
    }

    #[async_test]
    async fn owner_failure_reaches_idle_and_later_controllers(driver: pal_async::DefaultDriver) {
        let block = RAM_PLUG_GRANULE_2M;
        let numa = topology(vec![memory(0, Some(block)), memory(0, Some(block))]);
        let (failure, events) = mesh::channel();
        let resize = RamResize::new(&numa, &driver, events);
        let (target, mut recv) = mesh::channel();
        resize
            .sender
            .call_failable(RamManagementRequest::Register, (0, target))
            .await
            .unwrap();
        failure.send(mesh::error::RemoteError::new("RAM discard failed"));
        let RamTargetRequest::Failed(cause) = recv.recv().await.unwrap() else {
            panic!("expected owner failure");
        };
        assert!(cause.contains("RAM discard failed"));
        let (target, mut recv) = mesh::channel();
        resize
            .sender
            .call_failable(RamManagementRequest::Register, (1, target))
            .await
            .unwrap();
        let RamTargetRequest::Failed(cause) = recv.recv().await.unwrap() else {
            panic!("expected replayed owner failure");
        };
        assert!(cause.contains("RAM discard failed"));
    }

    #[async_test]
    async fn owner_failure_reaches_vm_controller_across_registration(
        driver: pal_async::DefaultDriver,
    ) {
        let numa = topology(vec![memory(0, Some(RAM_PLUG_GRANULE_2M))]);
        for fail_before_registration in [false, true] {
            let (failure, events) = mesh::channel();
            let resize = RamResize::new(&numa, &driver, events);
            if fail_before_registration {
                failure.send(mesh::error::RemoteError::new("RAM discard failed"));
            }
            let (target, mut recv) = mesh::channel();
            resize
                .sender
                .call_failable(RamManagementRequest::RegisterVm, target)
                .await
                .unwrap();
            if !fail_before_registration {
                failure.send(mesh::error::RemoteError::new("RAM discard failed"));
            }
            let RamNodeTargetRequest::Failed(cause) = recv.recv().await.unwrap() else {
                panic!("expected VM-wide owner failure");
            };
            assert!(cause.contains("RAM discard failed"));
        }
    }

    #[async_test]
    async fn mixed_ram_uses_node_identity_and_reset_preserves_boot_contents(
        driver: pal_async::DefaultDriver,
    ) {
        let block = RAM_PLUG_GRANULE_2M;
        let mut numa = topology(vec![memory(block, Some(3 * block)), memory(0, Some(block))]);
        numa.nodes[1].mem.as_mut().unwrap().private_memory = true;
        let plan = RamPlan::new(&numa, None, true).unwrap();
        let first =
            MemoryRange::new(4 * LINUX_HOTPLUG_ALIGNMENT_128M..5 * LINUX_HOTPLUG_ALIGNMENT_128M);
        let second =
            MemoryRange::new(2 * LINUX_HOTPLUG_ALIGNMENT_128M..3 * LINUX_HOTPLUG_ALIGNMENT_128M);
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
            .build(GuestMemoryBuilder::new(), &layout, &driver)
            .await
            .unwrap();
        let resolver = built.ram_control.as_ref().unwrap();
        let resize = built.resize.as_ref().unwrap();
        assert!(resize.validate_controllers().await.is_err());
        let (first_target, mut first_recv) = mesh::channel();
        let (second_target, mut second_recv) = mesh::channel();
        let first_control = resolver
            .resolve(
                &ResourceResolver::new(),
                NumaRamControlHandle { vnode: 0 },
                RamControlInput {
                    target: first_target,
                },
            )
            .await
            .unwrap();
        assert!(
            format!("{:#}", resize.validate_controllers().await.unwrap_err())
                .contains("NUMA node 1 has RAM growth capacity but no explicit memory controller")
        );
        let second_control = resolver
            .resolve(
                &ResourceResolver::new(),
                NumaRamControlHandle { vnode: 1 },
                RamControlInput {
                    target: second_target,
                },
            )
            .await
            .unwrap();
        resize.validate_controllers().await.unwrap();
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
        async fn acknowledge_reset(recv: &mut mesh::Receiver<RamTargetRequest>, expected: u64) {
            let RamTargetRequest::Reset(rpc) = recv.recv().await.unwrap() else {
                panic!("expected reset count");
            };
            let (size, response) = rpc.split();
            assert_eq!(size, expected);
            response.complete(Ok(()));
        }
        let held = memory
            .lock_user_gpns(guestmem::AccessType::Read, &[first.start() / 4096])
            .unwrap();
        let (result, ()) = futures::join!(reset(&built.manager, Some(resize), &layout), async {
            acknowledge_reset(&mut second_recv, 0).await;
            acknowledge_reset(&mut first_recv, block).await;
        });
        assert!(format!("{:#}", result.unwrap_err()).contains("busy"));
        assert_eq!(first_control.control.plugged_size().await.unwrap(), block);
        assert_eq!(second_control.control.plugged_size().await.unwrap(), 0);
        drop(held);
        let (result, ()) = futures::join!(reset(&built.manager, Some(resize), &layout), async {
            acknowledge_reset(&mut second_recv, 0).await;
            acknowledge_reset(&mut first_recv, 0).await;
        });
        result.unwrap();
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
    async fn existing_ram_retains_shared_and_copy_on_write_modes(driver: pal_async::DefaultDriver) {
        let block = RAM_PLUG_GRANULE_2M;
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
            let plan = RamPlan::new(&numa, Some(source), false).unwrap();
            let built = plan
                .build(GuestMemoryBuilder::new(), &layout, &driver)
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
    async fn vtl2_backing_uses_the_first_memory_node(driver: pal_async::DefaultDriver) {
        let block = RAM_PLUG_GRANULE_2M;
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
        let plan = RamPlan::new(&numa, None, false).unwrap();
        let built = plan
            .build(GuestMemoryBuilder::new(), &layout, &driver)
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
    async fn existing_ram_source_rejects_multiple_memory_nodes(driver: pal_async::DefaultDriver) {
        let block = RAM_PLUG_GRANULE_2M;
        let numa = topology(vec![memory(block, None), memory(block, None)]);
        let layout = MemoryLayout::new_with_numa(&[block, block], &[], &[], &[], None).unwrap();
        let plan = RamPlan::new(&numa, Some(source()), false).unwrap();
        let error = plan
            .build(GuestMemoryBuilder::new(), &layout, &driver)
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
    async fn resolves_only_the_assigned_guest_node(driver: pal_async::DefaultDriver) {
        const BLOCK: u64 = 2 << 20;
        let range = MemoryRange::new(4 * BLOCK..6 * BLOCK);
        let manager = GuestMemoryBuilder::new()
            .ram_reclaim(BLOCK, vec![range])
            .add_backing(RamBackingRequest::new(vec![range]))
            .build(range.end())
            .await
            .unwrap();
        let mut resolver = ResourceResolver::new();
        let (_failure, events) = mesh::channel();
        let resize = RamResize::new(&topology(vec![memory(0, None); 4]), &driver, events);
        let ram_resolver = NumaRamControlResolver {
            client: manager.dynamic_ram().unwrap().clone(),
            nodes: vec![],
            windows: vec![RamWindow {
                range: MemoryRangeWithNode { range, vnode: 3 },
                block_size: BLOCK,
                max_plugged_size: BLOCK,
            }],
            with_acpi: true,
            management: resize.sender.clone(),
        };
        ram_resolver.clone().register(&mut resolver);
        let handle = |vnode| NumaRamControlHandle { vnode }.into_resource();
        assert!(resolver.resolve(handle(0), target_input()).await.is_err());
        let ram: ResolvedRamControl = resolver.resolve(handle(3), target_input()).await.unwrap();
        assert_eq!(ram.control.base(), range.start());
        assert_eq!(ram.control.size(), range.len());
        assert_eq!(ram.max_plugged_size, BLOCK);
        assert_eq!(ram.proximity_domain, Some(3));
        let (_without_acpi_failure, events) = mesh::channel();
        let without_acpi_resize =
            RamResize::new(&topology(vec![memory(0, None); 4]), &driver, events);
        let without_acpi = NumaRamControlResolver {
            with_acpi: false,
            management: without_acpi_resize.sender.clone(),
            ..ram_resolver
        }
        .resolve(
            &ResourceResolver::new(),
            NumaRamControlHandle { vnode: 3 },
            target_input(),
        )
        .await
        .unwrap();
        assert_eq!(without_acpi.proximity_domain, None);
        assert!(ram.control.plug(0, BLOCK).await.is_err());
        ram.control.plug(range.start(), BLOCK).await.unwrap();
        assert_eq!(ram.control.plugged_size().await.unwrap(), BLOCK);
    }

    #[async_test]
    async fn backing_layer_rejects_existing_ram_with_growth(driver: pal_async::DefaultDriver) {
        let block = RAM_PLUG_GRANULE_2M;
        let numa = topology(vec![memory(block, Some(2 * block))]);
        let plan = RamPlan::new(&numa, Some(source()), false).unwrap();
        let layout = MemoryLayout::new_from_resolved_ranges(
            vec![MemoryRangeWithNode {
                range: MemoryRange::new(0..block),
                vnode: 0,
            }],
            vec![MemoryRangeWithNode {
                range: MemoryRange::new(
                    LINUX_HOTPLUG_ALIGNMENT_128M..2 * LINUX_HOTPLUG_ALIGNMENT_128M,
                ),
                vnode: 0,
            }],
            vec![],
            vec![],
            vec![],
            None,
        )
        .unwrap();
        let error = plan
            .build(GuestMemoryBuilder::new(), &layout, &driver)
            .await
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("RAM reclaim is VM-wide"));
    }

    fn growth_layout(vnode: u32) -> MemoryLayout {
        MemoryLayout::new_from_resolved_ranges(
            vec![MemoryRangeWithNode {
                range: MemoryRange::new(0..RAM_PLUG_GRANULE_2M),
                vnode: 0,
            }],
            vec![MemoryRangeWithNode {
                range: MemoryRange::new(
                    LINUX_HOTPLUG_ALIGNMENT_128M..2 * LINUX_HOTPLUG_ALIGNMENT_128M,
                ),
                vnode,
            }],
            vec![],
            vec![],
            vec![],
            None,
        )
        .unwrap()
    }

    #[async_test]
    async fn vm_controller_uses_total_counts_and_can_reclaim_startup_gpas(
        driver: pal_async::DefaultDriver,
    ) {
        let block = RAM_PLUG_GRANULE_2M;
        let numa = topology(vec![memory(block, Some(3 * block))]);
        let layout = growth_layout(0);
        let built = RamPlan::new(&numa, None, true)
            .unwrap()
            .build(GuestMemoryBuilder::new(), &layout, &driver)
            .await
            .unwrap();
        let resolver = built.ram_control.as_ref().unwrap();
        let resize = built.resize.as_ref().unwrap();
        let (target, mut recv) = mesh::channel();
        let ram: ResolvedRamGroupControl = resolver
            .resolve(
                &ResourceResolver::new(),
                openvmm_defs::config::VmRamControlHandle,
                RamGroupControlInput { target },
            )
            .await
            .unwrap();
        resize.validate_controllers().await.unwrap();
        assert!(
            resolver
                .resolve(
                    &ResourceResolver::new(),
                    NumaRamControlHandle { vnode: 0 },
                    target_input(),
                )
                .await
                .is_err()
        );
        assert!(resize.resize(0, block - 1).await.is_err());
        let (result, ()) = futures::join!(resize.resize(0, 3 * block), async {
            let RamNodeTargetRequest::Set(rpc) = recv.recv().await.unwrap() else {
                panic!("expected total target");
            };
            rpc.handle_failable_sync(|(node, size)| {
                assert_eq!((node, size), (0, 3 * block));
                Ok::<_, anyhow::Error>(())
            });
        });
        result.unwrap();

        let growth = ram.nodes[0].growth_range.unwrap().start();
        ram.control.plug(growth, block).await.unwrap();
        ram.control.unplug(0, block).await.unwrap();
        let (result, ()) = futures::join!(resize.query(), async {
            let RamNodeTargetRequest::Query(rpc) = recv.recv().await.unwrap() else {
                panic!("expected total query");
            };
            rpc.handle_failable_sync(|node| {
                assert_eq!(node, 0);
                Ok::<_, anyhow::Error>(RamTargetState {
                    requested_size: 3 * block,
                    plugged_size: block,
                })
            });
        });
        let states = result.unwrap();
        assert_eq!(states[0].plugged_bytes, block);
        assert_eq!(states[0].requested_bytes, 3 * block);

        let memory = built.manager.client().guest_memory().await.unwrap();
        let pin = memory
            .lock_user_gpns(guestmem::AccessType::Write, &[growth / 4096])
            .unwrap();
        let (result, ()) = futures::join!(reset(&built.manager, Some(resize), &layout), async {
            let RamNodeTargetRequest::ResetIncomplete(rpc) = recv.recv().await.unwrap() else {
                panic!("a busy reset must not report startup-layout restoration");
            };
            rpc.handle_failable_sync(|()| Ok::<_, anyhow::Error>(()));
        });
        assert!(format!("{:#}", result.unwrap_err()).contains("busy"));
        assert_eq!(
            ram.control.state(0, block).await.unwrap(),
            vmcore::ram_control::RamState::Unplugged
        );
        assert_eq!(
            ram.control.state(growth, block).await.unwrap(),
            vmcore::ram_control::RamState::Plugged
        );
        drop(pin);

        let (result, ()) = futures::join!(reset(&built.manager, Some(resize), &layout), async {
            let RamNodeTargetRequest::Reset(rpc) = recv.recv().await.unwrap() else {
                panic!("expected total reset");
            };
            rpc.handle_failable_sync(|(node, total)| {
                assert_eq!((node, total), (0, block));
                Ok::<_, anyhow::Error>(())
            });
        });
        result.unwrap();
        assert_eq!(
            ram.control.state(0, block).await.unwrap(),
            vmcore::ram_control::RamState::Plugged
        );
        assert_eq!(
            ram.control.state(growth, block).await.unwrap(),
            vmcore::ram_control::RamState::Unplugged
        );
    }

    #[async_test]
    async fn reclaim_rejects_prefetch_on_boot_growth_and_fixed_nodes(
        driver: pal_async::DefaultDriver,
    ) {
        for (growth_node, prefetch_node) in [(0, 0), (1, 1), (1, 0)] {
            let mut memories = vec![memory(RAM_PLUG_GRANULE_2M, None), memory(0, None)];
            memories[growth_node].max_mem_size =
                Some(memories[growth_node].mem_size + RAM_PLUG_GRANULE_2M);
            memories[prefetch_node].prefetch_memory = true;
            let numa = topology(memories);
            let plan = RamPlan::new(&numa, None, true).unwrap();
            let error = plan
                .build(
                    GuestMemoryBuilder::new(),
                    &growth_layout(growth_node as u32),
                    &driver,
                )
                .await
                .err()
                .expect("reclaim accepted prefetch");
            assert!(format!("{error:#}").contains("RAM reclaim is VM-wide"));
        }
    }

    #[async_test]
    async fn hugepage_size_requires_hugepages_on_boot_and_growth_only_nodes(
        driver: pal_async::DefaultDriver,
    ) {
        for vnode in [0, 1] {
            let mut memories = vec![memory(RAM_PLUG_GRANULE_2M, None), memory(0, None)];
            memories[vnode].max_mem_size = Some(memories[vnode].mem_size + RAM_PLUG_GRANULE_2M);
            memories[vnode].hugepage_size = Some(RAM_PLUG_GRANULE_2M);
            let numa = topology(memories);
            let plan = RamPlan::new(&numa, None, true).unwrap();
            let error = plan
                .build(
                    GuestMemoryBuilder::new(),
                    &growth_layout(vnode as u32),
                    &driver,
                )
                .await
                .err()
                .expect("accepted hugepage size without hugepages");
            assert!(format!("{error:#}").contains("requires hugepages=on"));
        }
    }

    fn target_input() -> RamControlInput {
        RamControlInput {
            target: mesh::channel().0,
        }
    }
}

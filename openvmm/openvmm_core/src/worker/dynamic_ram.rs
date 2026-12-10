// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use membacking::DynamicRamClient;
use mesh::MeshPayload;
use openvmm_defs::config::NumaRamControlHandle;
use vm_resource::ResolveResource;
use vm_resource::kind::RamControlHandleKind;
use vm_topology::memory::MemoryRangeWithNode;
use vmcore::ram_control::ResolvedRamControl;

#[derive(Clone, MeshPayload)]
pub(super) struct RamWindow {
    pub range: MemoryRangeWithNode,
    pub block_size: u64,
    pub max_plugged_size: u64,
}

#[derive(Clone, MeshPayload)]
pub(super) struct NumaRamControlResolver {
    pub client: DynamicRamClient,
    pub windows: Vec<RamWindow>,
    pub with_acpi: bool,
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
    use pal_async::async_test;
    use vm_resource::{IntoResource, ResourceResolver};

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

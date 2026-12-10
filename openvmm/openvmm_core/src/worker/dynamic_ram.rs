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
pub(super) struct NumaRamControlResolver {
    pub client: DynamicRamClient,
    pub windows: Vec<(MemoryRangeWithNode, u64)>,
}

impl ResolveResource<RamControlHandleKind, NumaRamControlHandle> for NumaRamControlResolver {
    type Output = ResolvedRamControl;
    type Error = anyhow::Error;

    fn resolve(&self, resource: NumaRamControlHandle, (): ()) -> anyhow::Result<Self::Output> {
        let (window, block_size) = self
            .windows
            .iter()
            .find(|(window, _)| window.vnode == resource.vnode)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no dynamic RAM window for guest NUMA node {}",
                    resource.vnode
                )
            })?;
        Ok(self
            .client
            .window_control(window.range, *block_size)?
            .into())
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
        resolver.add_resolver(NumaRamControlResolver {
            client: manager.dynamic_ram().unwrap().clone(),
            windows: vec![(MemoryRangeWithNode { range, vnode: 3 }, BLOCK)],
        });
        let handle = |vnode| NumaRamControlHandle { vnode }.into_resource();
        assert!(resolver.resolve(handle(0), ()).await.is_err());
        let ram: ResolvedRamControl = resolver.resolve(handle(3), ()).await.unwrap();
        assert_eq!(ram.0.base(), range.start());
        assert_eq!(ram.0.size(), range.len());
        assert!(ram.0.plug(0, BLOCK).await.is_err());
        ram.0.plug(range.start(), BLOCK).await.unwrap();
        assert_eq!(ram.0.plugged_size().await.unwrap(), BLOCK);
    }
}

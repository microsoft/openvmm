// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Independent memory allocations and legacy configuration normalization.

use super::{MemoryConfig, NumaTopology};
use crate::worker::SharedMemoryFd;
use mesh::MeshPayload;
use std::collections::BTreeSet;

/// How an allocation is presented to the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, MeshPayload)]
pub enum MemoryAllocationKind {
    /// Firmware-enumerated RAM present at boot.
    Boot,
}

/// One independently backed allocation, possibly split into several GPA ranges.
#[derive(Debug, MeshPayload)]
pub struct MemoryAllocationConfig {
    pub id: String,
    pub vnode: u32,
    pub kind: MemoryAllocationKind,
    pub memory: MemoryConfig,
    /// Already opened file/section backing, independent of the legacy VM-wide
    /// restore handle.
    pub file: Option<SharedMemoryFd>,
}

impl MemoryAllocationConfig {
    /// Normalizes legacy shorthands and validates references without allocating
    /// backing or assigning GPAs. Explicit and inline boot definitions conflict.
    pub fn normalize(allocations: &mut Vec<Self>, numa: &mut NumaTopology) -> anyhow::Result<()> {
        anyhow::ensure!(!numa.nodes.is_empty(), "VM requires a guest NUMA node");
        let inline = numa.nodes.iter().any(|node| node.mem.is_some());
        anyhow::ensure!(
            allocations.is_empty() || !inline,
            "explicit memory allocations conflict with inline NUMA memory"
        );
        if allocations.is_empty() {
            for (vnode, node) in numa.nodes.iter_mut().enumerate() {
                if let Some(memory) = node.mem.take()
                    && memory.mem_size != 0
                {
                    allocations.push(Self {
                        id: format!("boot{vnode}"),
                        vnode: vnode as u32,
                        kind: MemoryAllocationKind::Boot,
                        memory,
                        file: None,
                    });
                }
            }
        }
        let mut ids = BTreeSet::new();
        let mut boot_size = 0u64;
        for allocation in allocations.iter() {
            anyhow::ensure!(
                !allocation.id.is_empty() && ids.insert(&allocation.id),
                "memory allocation IDs must be nonempty and unique: {}",
                allocation.id
            );
            anyhow::ensure!(
                (allocation.vnode as usize) < numa.nodes.len(),
                "allocation {} references unknown guest NUMA node {}",
                allocation.id,
                allocation.vnode
            );
            anyhow::ensure!(
                allocation.memory.mem_size != 0 && allocation.memory.mem_size.is_multiple_of(4096),
                "allocation {} size must be nonzero and page-aligned",
                allocation.id
            );
            anyhow::ensure!(
                allocation.memory.hugepage_size.is_none() || allocation.memory.hugepages,
                "allocation {}: hugepage_size requires hugepages",
                allocation.id
            );
            anyhow::ensure!(
                !(allocation.memory.private_memory
                    && (allocation.file.is_some() || allocation.memory.hugepages))
                    && !(allocation.file.is_some() && allocation.memory.hugepages),
                "allocation {} has conflicting backing options",
                allocation.id
            );
            match allocation.kind {
                MemoryAllocationKind::Boot => {
                    boot_size = boot_size
                        .checked_add(allocation.memory.mem_size)
                        .ok_or_else(|| anyhow::anyhow!("total boot memory size overflow"))?;
                }
            }
        }
        anyhow::ensure!(boot_size != 0, "VM requires boot memory");
        Ok(())
    }

    /// Totals only boot allocations, not reserved dynamic capacity.
    pub fn boot_sizes(allocations: &[Self], num_nodes: usize) -> anyhow::Result<Vec<u64>> {
        let mut sizes = vec![0u64; num_nodes];
        for allocation in allocations
            .iter()
            .filter(|allocation| allocation.kind == MemoryAllocationKind::Boot)
        {
            let size = sizes
                .get_mut(allocation.vnode as usize)
                .ok_or_else(|| anyhow::anyhow!("unknown guest NUMA node"))?;
            *size = size
                .checked_add(allocation.memory.mem_size)
                .ok_or_else(|| anyhow::anyhow!("node memory size overflow"))?;
        }
        Ok(sizes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{NumaNode, VpAssignment};
    use test_with_tracing::test;

    fn memory(size: u64) -> MemoryConfig {
        MemoryConfig {
            mem_size: size,
            prefetch_memory: false,
            private_memory: false,
            transparent_hugepages: false,
            hugepages: false,
            hugepage_size: None,
            host_numa_node: None,
        }
    }

    fn topology() -> NumaTopology {
        NumaTopology {
            nodes: vec![NumaNode {
                mem: None,
                vps: VpAssignment::FromTopology,
            }],
            distances: vec![],
        }
    }

    fn allocation(id: &str, kind: MemoryAllocationKind) -> MemoryAllocationConfig {
        MemoryAllocationConfig {
            id: id.into(),
            vnode: 0,
            kind,
            memory: memory(128 << 20),
            file: None,
        }
    }

    #[test]
    fn independent_allocations_share_a_guest_node_not_backing_policy() {
        let mut numa = topology();
        let mut allocations = vec![
            allocation("boot", MemoryAllocationKind::Boot),
            allocation("other", MemoryAllocationKind::Boot),
        ];
        allocations[0].memory.private_memory = true;
        allocations[0].memory.host_numa_node = Some(3);
        MemoryAllocationConfig::normalize(&mut allocations, &mut numa).unwrap();
        assert_eq!(
            MemoryAllocationConfig::boot_sizes(&allocations, 1).unwrap(),
            [256 << 20]
        );
        assert!(!allocations[1].memory.private_memory);
        assert_eq!(allocations[1].memory.host_numa_node, None);
        MemoryAllocationConfig::normalize(&mut allocations, &mut numa).unwrap();
        assert_eq!(allocations.len(), 2);
    }

    #[test]
    fn allocations_reference_distinct_guest_nodes() {
        let mut numa = topology();
        numa.nodes.push(NumaNode {
            mem: None,
            vps: VpAssignment::Empty,
        });
        let mut allocations = vec![
            allocation("boot", MemoryAllocationKind::Boot),
            allocation("other", MemoryAllocationKind::Boot),
        ];
        allocations[1].vnode = 1;
        MemoryAllocationConfig::normalize(&mut allocations, &mut numa).unwrap();
        assert_eq!(
            MemoryAllocationConfig::boot_sizes(&allocations, 2).unwrap(),
            [128 << 20, 128 << 20]
        );
    }

    #[test]
    fn legacy_memory_normalizes_once_preserving_backing_policy() {
        let mut numa = topology();
        let mut boot = memory(256 << 20);
        boot.host_numa_node = Some(2);
        numa.nodes[0].mem = Some(boot);
        let mut allocations = vec![];
        MemoryAllocationConfig::normalize(&mut allocations, &mut numa).unwrap();
        assert!(numa.nodes[0].mem.is_none());
        assert_eq!(allocations[0].memory.host_numa_node, Some(2));
        MemoryAllocationConfig::normalize(&mut allocations, &mut numa).unwrap();
        assert_eq!(allocations.len(), 1);
    }

    #[test]
    fn ambiguous_allocations_and_bad_references_are_rejected() {
        for case in 0..3 {
            let mut numa = topology();
            let mut allocations = vec![allocation("boot", MemoryAllocationKind::Boot)];
            match case {
                0 => allocations.push(allocation("boot", MemoryAllocationKind::Boot)),
                1 => allocations[0].vnode = 1,
                2 => numa.nodes[0].mem = Some(memory(128 << 20)),
                _ => unreachable!(),
            }
            assert!(
                MemoryAllocationConfig::normalize(&mut allocations, &mut numa).is_err(),
                "case {case}"
            );
        }
    }
}

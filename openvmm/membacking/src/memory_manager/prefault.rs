// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::MemoryBuildError;
use memory_range::AlignedSubranges;
use memory_range::MemoryRange;
use pal::unix::affinity;
use pal::unix::affinity::CpuSet;
use std::collections::BTreeMap;
use std::io;
use std::sync::OnceLock;
use std::sync::mpsc;
use std::thread;

const MIN_BYTES_PER_WORKER: u64 = 4 << 30;
const WORK_UNIT: u64 = 2 << 30;

#[derive(Clone, Copy)]
pub(super) struct Region {
    pub range: MemoryRange,
    pub node: Option<u32>,
    pub hugetlb: bool,
    pub backing: &'static str,
}

impl Region {
    fn error(self, error: io::Error) -> MemoryBuildError {
        MemoryBuildError::RamPrefault {
            backing: self.backing,
            range: self.range,
            error,
        }
    }
}

struct Pool {
    regions: Vec<Region>,
    mask: Option<CpuSet>,
    bytes: u64,
    limit: usize,
}

struct Worker<'a> {
    regions: Vec<Region>,
    mask: Option<&'a CpuSet>,
}

fn useful_workers(bytes: u64) -> usize {
    (bytes / MIN_BYTES_PER_WORKER).max(1) as usize
}

// Give each item a worker when possible, then award additional slots in proportion
// to bytes, subject to each item's limit. Use exact ratios, not rounded percentages.
fn shares(items: &[(u64, usize)], budget: usize) -> Vec<usize> {
    let initial = usize::from(items.len() <= budget);
    let mut slots = vec![initial; items.len()];
    for _ in initial * items.len()..budget {
        let next = (0..items.len())
            .filter(|&i| slots[i] < items[i].1)
            .max_by(|&a, &b| {
                (u128::from(items[a].0) * (slots[b] + 1) as u128)
                    .cmp(&(u128::from(items[b].0) * (slots[a] + 1) as u128))
                    .then_with(|| b.cmp(&a))
            });
        let Some(i) = next else { break };
        slots[i] += 1;
    }
    slots
}

fn plan(pool: &Pool, budget: usize) -> Vec<Worker<'_>> {
    let weights: Vec<_> = pool
        .regions
        .iter()
        .map(|r| (r.range.len(), useful_workers(r.range.len())))
        .collect();
    let slots = shares(&weights, budget);
    let mut groups = Vec::new();
    let mut queued = Vec::new();
    let mut sizes = Vec::new();
    for (&region, n) in pool.regions.iter().zip(slots) {
        if n == 0 {
            queued.push(region);
            continue;
        }
        if n == 1 {
            groups.push(vec![region]);
            sizes.push(region.range.len());
            continue;
        }

        let units: Vec<_> = AlignedSubranges::new(region.range)
            .with_max_range_len(WORK_UNIT)
            .collect();
        let mut left = units.as_slice();
        for remaining in (1..=n).rev() {
            let (work, rest) = left.split_at(left.len().div_ceil(remaining));
            // These consecutive units tile one mapping. Prefault the slice in one
            // call so it need not reacquire mmap_lock while other workers exit.
            let range = MemoryRange::new(work[0].start()..work.last().unwrap().end());
            sizes.push(range.len());
            groups.push(vec![Region { range, ..region }]);
            left = rest;
        }
    }
    // More regions than workers: reuse the least-loaded worker in this NUMA pool.
    for region in queued {
        let i = (0..sizes.len()).min_by_key(|&i| sizes[i]).unwrap();
        sizes[i] += region.range.len();
        groups[i].push(region);
    }
    groups
        .into_iter()
        .map(|regions| Worker {
            regions,
            mask: pool.mask.as_ref(),
        })
        .collect()
}

fn node_mask(node: u32, allowed: &CpuSet) -> io::Result<CpuSet> {
    let list = std::fs::read_to_string(format!("/sys/devices/system/node/node{node}/cpulist"))?;
    let mut mask = CpuSet::new();
    if !list.trim().is_empty() {
        mask.set_mask_list(list.trim()).map_err(io::Error::other)?;
    }
    mask.intersect_with(allowed);
    Ok(mask)
}

pub(super) fn populate(
    regions: Vec<Region>,
    op: impl Fn(MemoryRange) -> io::Result<()> + Sync,
) -> Result<(), MemoryBuildError> {
    let mut by_node = BTreeMap::<_, Vec<Region>>::new();
    for region in regions {
        if region.hugetlb {
            op(region.range).map_err(|e| region.error(e))?;
        } else {
            by_node.entry(region.node).or_default().push(region);
        }
    }
    if by_node.is_empty() {
        return Ok(());
    }

    // available_parallelism accounts for CPU affinity and (where available) cgroup quotas.
    let budget = thread::available_parallelism().map_or_else(|e| {
        tracing::warn!(error = %e, "could not determine prefault parallelism; using one worker");
        1
    }, |n| n.get());
    let mut pools = Vec::new();
    for (node, regions) in by_node {
        let mask = node
            .map(|node| {
                let mut allowed = CpuSet::new();
                affinity::get_current_thread_affinity(&mut allowed)?;
                node_mask(node, &allowed)
            })
            .transpose()
            .map_err(|e| regions[0].error(e))?;
        let cpus = mask.as_ref().map_or(budget, CpuSet::count);
        if cpus == 0 {
            tracing::warn!(
                ?node,
                "no allowed CPU local to prefault memory; using calling thread"
            );
            for region in regions {
                op(region.range).map_err(|e| region.error(e))?;
            }
            continue;
        }
        let bytes = regions.iter().map(|r| r.range.len()).sum();
        let useful = regions.iter().map(|r| useful_workers(r.range.len())).sum();
        pools.push(Pool {
            regions,
            mask,
            bytes,
            limit: cpus.min(useful_workers(bytes)).min(useful),
        });
    }

    // If even one worker per distinct CPU pool would exceed the VM budget, run in waves.
    for wave in pools.chunks(budget) {
        let weights: Vec<_> = wave.iter().map(|p| (p.bytes, p.limit)).collect();
        let workers: Vec<_> = wave
            .iter()
            .zip(shares(&weights, budget))
            .flat_map(|(pool, n)| plan(pool, n))
            .collect();
        run_workers(&workers, &op, affinity::set_current_thread_affinity)?;
    }
    Ok(())
}

fn run_workers(
    workers: &[Worker<'_>],
    op: impl Fn(MemoryRange) -> io::Result<()> + Sync,
    bind: impl Fn(&CpuSet) -> io::Result<()> + Sync,
) -> Result<(), MemoryBuildError> {
    let populate = |regions: &[Region]| {
        for &r in regions {
            op(r.range).map_err(|e| r.error(e))?;
        }
        Ok(())
    };
    if let [worker] = workers
        && worker.mask.is_none()
    {
        return populate(&worker.regions);
    }
    let start = OnceLock::new();
    thread::scope(|scope| {
        let (ready, arrivals) = mpsc::channel();
        let mut handles = Vec::with_capacity(workers.len());
        let mut result = Ok(());
        for worker in workers {
            let (ready, start, bind, populate) = (ready.clone(), &start, &bind, &populate);
            let first = worker.regions[0];
            let task = thread::Builder::new().name("ram-prefault".into());
            match task.spawn_scoped(scope, move || {
                if let Some(mask) = worker.mask {
                    bind(mask).map_err(|e| first.error(e))?;
                }
                ready.send(()).expect("coordinator waits for all workers");
                drop(ready);
                if *start.wait() {
                    populate(&worker.regions)?;
                }
                Ok(())
            }) {
                Ok(handle) => handles.push((first, handle)),
                Err(e) => {
                    result = Err(first.error(e));
                    break;
                }
            }
        }
        // A failed setup drops its sender without arriving. Release peers without
        // populating rather than deadlocking on a missing barrier participant.
        drop(ready);
        let all_ready = arrivals.iter().count() == handles.len();
        start
            .set(result.is_ok() && all_ready)
            .expect("one coordinator");
        for (first, handle) in handles {
            let outcome = handle.join().unwrap_or_else(|_| {
                Err(first.error(io::Error::other("RAM prefault worker panicked")))
            });
            result = result.and(outcome);
        }
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    fn region(start: u64, size: u64) -> Region {
        Region {
            range: MemoryRange::new(start..start + size),
            node: None,
            hugetlb: false,
            backing: "anonymous",
        }
    }

    #[test]
    fn shared_budget_preserves_each_range_and_skips_holes() {
        const G: u64 = 1 << 30;
        for (lo, hi, budget, expected_workers, low_workers) in [
            (3 * G, 253 * G, 48, 48, 1),
            (128 * G, 128 * G, 48, 48, 24),
            (3 * G, 253 * G, 96, 64, 1),
            (3 * G, 39 * G, 32, 10, 1),
        ] {
            let pool = Pool {
                regions: vec![region(0, lo), region(lo + G, hi)],
                mask: None,
                bytes: lo + hi,
                limit: budget,
            };
            let workers = plan(&pool, budget);
            assert_eq!(workers.len(), expected_workers);
            assert_eq!(
                workers
                    .iter()
                    .filter(|w| w.regions[0].range.start() < lo)
                    .count(),
                low_workers
            );
            let mut covered: Vec<_> = workers
                .iter()
                .flat_map(|w| w.regions.iter().map(|r| r.range))
                .collect();
            covered.sort_unstable();
            assert_eq!(covered.iter().map(MemoryRange::len).sum::<u64>(), lo + hi);
            assert_eq!(
                memory_range::flatten_ranges(covered).collect::<Vec<_>>(),
                pool.regions.iter().map(|r| r.range).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn worker_budget_is_shared_across_nodes_and_small_regions() {
        // Two equally sized pools, but only two allowed CPUs in the first pool.
        assert_eq!(shares(&[(16, 2), (16, 16)], 8), [2, 6]);
        let pool = Pool {
            regions: (0..5)
                .map(|i| region(2 * i * WORK_UNIT, WORK_UNIT))
                .collect(),
            mask: None,
            bytes: 5 * WORK_UNIT,
            limit: 2,
        };
        let workers = plan(&pool, 2);
        assert_eq!(workers.len(), 2);
        let mut covered: Vec<_> = workers
            .iter()
            .flat_map(|w| w.regions.iter().map(|r| r.range))
            .collect();
        covered.sort_unstable();
        assert_eq!(
            covered,
            pool.regions.iter().map(|r| r.range).collect::<Vec<_>>()
        );
    }

    #[test]
    fn prefault_coalesces_only_units_from_one_region() {
        const G: u64 = 1 << 30;
        let pool = Pool {
            regions: vec![region(0, 42 * G), region(42 * G, G), region(45 * G, G)],
            mask: None,
            bytes: 44 * G,
            limit: 2,
        };
        let slices: Vec<Vec<_>> = plan(&pool, 2)
            .into_iter()
            .map(|w| w.regions.into_iter().map(|r| r.range).collect())
            .collect();
        assert_eq!(
            slices,
            [
                vec![MemoryRange::new(0..22 * G)],
                vec![
                    MemoryRange::new(22 * G..42 * G),
                    MemoryRange::new(42 * G..43 * G),
                    MemoryRange::new(45 * G..46 * G),
                ],
            ]
        );
    }

    #[test]
    fn affinity_setup_finishes_before_prefault_and_failure_cancels_the_batch() {
        let mask = CpuSet::new();
        let workers: Vec<_> = (0..3)
            .map(|i| Worker {
                regions: vec![region(i * WORK_UNIT, WORK_UNIT)],
                mask: Some(&mask),
            })
            .collect();
        for fail in [false, true] {
            let bound = AtomicUsize::new(0);
            let calls = AtomicUsize::new(0);
            let result = run_workers(
                &workers,
                |_| {
                    assert_eq!(bound.load(Ordering::SeqCst), workers.len());
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                |_| {
                    if bound.fetch_add(1, Ordering::SeqCst) == 1 && fail {
                        Err(io::Error::from(io::ErrorKind::PermissionDenied))
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(result.is_err(), fail);
            assert_eq!(calls.into_inner(), if fail { 0 } else { workers.len() });
        }
    }

    #[test]
    fn prefault_error_joins_other_workers() {
        let workers: Vec<_> = (0..2)
            .map(|i| Worker {
                regions: vec![region(i * WORK_UNIT, WORK_UNIT)],
                mask: None,
            })
            .collect();
        let barrier = std::sync::Barrier::new(2);
        let finished = AtomicUsize::new(0);
        let error = run_workers(
            &workers,
            |range| {
                barrier.wait();
                if range.start() == 0 {
                    Err(io::Error::from(io::ErrorKind::InvalidInput))
                } else {
                    finished.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
            },
            |_| unreachable!(),
        )
        .unwrap_err();
        assert!(
            matches!(error, MemoryBuildError::RamPrefault {range, error,..} if range.start()==0 && error.kind()==io::ErrorKind::InvalidInput)
        );
        assert_eq!(finished.into_inner(), 1);
    }

    #[test]
    fn explicit_hugepages_stay_inline_and_keep_the_original_range() {
        let caller = thread::current().id();
        let mut huge = region(0, 8 * WORK_UNIT);
        huge.hugetlb = true;
        let calls = AtomicUsize::new(0);
        populate(vec![huge], |range| {
            assert_eq!(thread::current().id(), caller);
            assert_eq!(range, huge.range);
            calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
        .unwrap();
        assert_eq!(calls.into_inner(), 1);
    }
}

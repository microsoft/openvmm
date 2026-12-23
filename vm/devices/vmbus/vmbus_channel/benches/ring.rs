// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Benchmarks for GPADL-backed VMBus ring buffers.

#![expect(missing_docs)] // Generated Criterion entry points.

use criterion::BenchmarkId;
use criterion::Criterion;
use criterion::Throughput;
use criterion::criterion_group;
use criterion::criterion_main;
use guestmem::GuestMemory;
use std::hint::black_box;
use vmbus_channel::gpadl::GpadlId;
use vmbus_channel::gpadl::GpadlMap;
use vmbus_channel::gpadl_ring::AlignedGpadlView;
use vmbus_channel::gpadl_ring::GpadlRingMem;
use vmbus_ring::PAGE_SIZE;
use vmbus_ring::RingMem;
use vmbus_ring::gparange::MultiPagedRangeBuf;

criterion_main!(benches);
criterion_group!(benches, paged_ring_mem);

fn paged_ring_mem(c: &mut Criterion) {
    let gm = GuestMemory::allocate(12 * PAGE_SIZE);
    let map = GpadlMap::new();
    let id = GpadlId(1);
    let mut buf = vec![12 * PAGE_SIZE as u64];
    buf.extend(0..12);
    map.add(id, MultiPagedRangeBuf::from_range_buffer(1, buf).unwrap());
    let gpadl = AlignedGpadlView::new(map.view().map(id).unwrap()).unwrap();
    let mem = GpadlRingMem::new(gpadl, &gm).unwrap();
    let mut data = [0; 8192];
    for (name, addr) in [("page", PAGE_SIZE - 8), ("wrap", mem.len() - 8)] {
        let mut group = c.benchmark_group(name);
        for size in [16, 40, 256, 8192] {
            group.throughput(Throughput::Bytes(size as u64));
            group.bench_function(BenchmarkId::new("read", size), |b| {
                b.iter(|| mem.read_at(black_box(addr), black_box(&mut data[..size])));
            });
            group.bench_function(BenchmarkId::new("write", size), |b| {
                b.iter(|| mem.write_at(black_box(addr), black_box(&data[..size])));
            });
        }
    }
}

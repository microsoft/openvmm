// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Virtio block device implementation.

#![forbid(unsafe_code)]

pub mod resolver;

#[cfg(test)]
mod integration_tests;

use anyhow::Context as _;
use disk_backend::Disk;
use disk_backend::inline_io::InlineIo;
use futures::StreamExt;
use guestmem::GuestMemory;
use guestmem::ranges::PagedRange;
use inspect::Inspect;
use inspect::InspectMut;
use inspect_counters::Counter;
use pal_async::wait::PolledWait;
use parking_lot::Mutex;
use scsi_buffers::RequestBuffers;
use std::future::Future;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use task_control::AsyncRun;
use task_control::InspectTaskMut;
use task_control::StopTask;
use task_control::TaskControl;
use unicycle::FuturesUnordered;
use virtio::ConfigRevision;
use virtio::DeviceTraits;
use virtio::DeviceTraitsSharedMemory;
use virtio::QueueResources;
use virtio::VirtioDevice;
use virtio::VirtioQueue;
use virtio::VirtioQueueCallbackWork;
use virtio::queue::QueueState;
use virtio::regions::DataRegion;
use virtio::regions::data_regions;
use virtio::regions::try_build_gpn_list;
use virtio::spec::VirtioDeviceFeatures;
use virtio::spec::blk::*;
use virtio_resources::blk::VirtioBlkOptions;
use vmcore::vm_task::VmTaskDriver;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

/// Maximum number of segments per request advertised via `seg_max` (spec §5.2.4).
///
/// This is the maximum number of data descriptors (excluding header and
/// status) in a single request. The virtio spec requires that a
/// descriptor chain is no longer than the queue size, and each block
/// request uses one descriptor for the header and one for the status
/// byte, so the data segment limit is `DEFAULT_QUEUE_SIZE - 2`.
const DEFAULT_SEG_MAX: u32 = virtio::DEFAULT_QUEUE_SIZE as u32 - 2;

/// The virtio-blk device.
pub struct VirtioBlkDevice {
    disk: Disk,
    workers: Vec<QueueWorker>,
    read_only: bool,
    supports_discard: bool,
    config: Arc<Mutex<VirtioBlkConfig>>,
    resize: TaskControl<ResizeWatcher, ()>,
}

impl InspectMut for VirtioBlkDevice {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        req.respond()
            .field("read_only", self.read_only)
            .field("supports_discard", self.supports_discard)
            .field("config", &self.config)
            .fields_mut("workers", self.workers.iter_mut().enumerate());
    }
}

#[derive(InspectMut)]
struct QueueWorker {
    #[inspect(flatten, mut)]
    worker: TaskControl<BlkWorker, BlkQueueState>,
    #[inspect(skip)]
    driver: VmTaskDriver,
}

/// Persistent worker state. Survives across enable/disable cycles.
///
/// Holds the disk backend, stats counters, and the
/// `FuturesUnordered` that tracks in-flight IOs. The IO futures
/// live here (not in `BlkQueueState`) so they survive when the
/// task is stopped — they're drained in `poll_disable()` before
/// the queue state is removed.
#[derive(InspectMut)]
struct BlkWorker {
    disk: Disk,
    read_only: bool,
    io_depth: u16,
    serial: Option<[u8; VIRTIO_BLK_ID_BYTES]>,
    stats: WorkerStats,
    #[inspect(with = "FuturesUnordered::len")]
    ios: FuturesUnordered<Pin<Box<dyn Future<Output = IoCompletion> + Send>>>,
    /// Polls `ios`. The queue's thread serves only this disk, so a backend
    /// whose I/O the host kernel serializes may run it inline there.
    inline_io: InlineIo,
}

/// Transient queue state, created in `enable()` and removed in `poll_disable()`.
#[derive(InspectMut)]
struct BlkQueueState {
    queue: VirtioQueue,
    memory: GuestMemory,
    write_cache_policy: WriteCachePolicy,
}

#[derive(Clone, Copy, Inspect)]
enum WriteCachePolicy {
    WriteBack,
    WriteThrough,
}

#[derive(Inspect, Default)]
struct WorkerStats {
    read_ops: Counter,
    write_ops: Counter,
    flush_ops: Counter,
    discard_ops: Counter,
    bounce_ops: Counter,
    errors: Counter,
}

impl InspectTaskMut<BlkQueueState> for BlkWorker {
    fn inspect_mut(&mut self, req: inspect::Request<'_>, state: Option<&mut BlkQueueState>) {
        req.respond().merge(self).merge(state);
    }
}

/// Result of a completed IO operation, returned from the spawned future
/// back to the main task for stats accumulation and descriptor completion.
struct IoCompletion {
    work: VirtioQueueCallbackWork,
    bytes_written: u32,
    stat: IoStat,
    bounced: bool,
}

/// Which stat counter to increment for a completed IO.
enum IoStat {
    Read,
    Write,
    Flush,
    Discard,
    Error,
    None,
}

impl BlkWorker {
    /// Complete a descriptor and accumulate stats.
    fn finish_io(&mut self, queue: &mut VirtioQueue, completion: IoCompletion) {
        queue.complete(completion.work, completion.bytes_written);
        match completion.stat {
            IoStat::Read => self.stats.read_ops.increment(),
            IoStat::Write => self.stats.write_ops.increment(),
            IoStat::Flush => self.stats.flush_ops.increment(),
            IoStat::Discard => self.stats.discard_ops.increment(),
            IoStat::Error => self.stats.errors.increment(),
            IoStat::None => {}
        }
        if completion.bounced {
            self.stats.bounce_ops.increment();
        }
    }

    /// Poll all in-flight IOs to completion.
    ///
    /// Called during `poll_disable()` after the worker task has been stopped.
    /// The `FuturesUnordered` still holds any IOs that were in flight when
    /// `until_stopped` returned. This drains them, ensuring all descriptor
    /// completions are written to the used ring before the queue is dropped.
    fn poll_drain(&mut self, queue: &mut VirtioQueue, cx: &mut Context<'_>) -> Poll<()> {
        loop {
            match self.poll_ios(cx) {
                Poll::Ready(Some(completion)) => self.finish_io(queue, completion),
                Poll::Ready(None) => return Poll::Ready(()),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// Polls the in-flight IOs under the queue's [`InlineIo`] grant.
    fn poll_ios(&mut self, cx: &mut Context<'_>) -> Poll<Option<IoCompletion>> {
        self.inline_io.enter(|| self.ios.poll_next_unpin(cx))
    }
}

impl AsyncRun<BlkQueueState> for BlkWorker {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        state: &mut BlkQueueState,
    ) -> Result<(), task_control::Cancelled> {
        let check = stop.check_handle()?;
        stop.until_stopped(async {
            // Set once the queue can no longer produce work, because the guest
            // violated the queue protocol. Fetching stops, but in-flight IOs
            // keep draining so their descriptors are still completed; the
            // worker exits once they are done.
            let mut queue_done = false;

            while !(queue_done && self.ios.is_empty()) {
                check.check()?;
                enum Event {
                    NewWork(Result<VirtioQueueCallbackWork, std::io::Error>),
                    Completed(IoCompletion),
                }

                let event = poll_fn(|cx| {
                    // Poll for completed IOs first to free up slots.
                    if let Poll::Ready(Some(completion)) = self.poll_ios(cx) {
                        return Poll::Ready(Event::Completed(completion));
                    }
                    // Accept new work if under the depth limit.
                    if !queue_done && self.ios.len() < usize::from(self.io_depth) {
                        if let Poll::Ready(item) = state.queue.poll_next_unpin(cx) {
                            let item = item.expect("virtio queue stream never ends");
                            return Poll::Ready(Event::NewWork(item));
                        }
                    }
                    Poll::Pending
                })
                .await;

                match event {
                    Event::NewWork(Ok(work)) => {
                        let disk = self.disk.clone();
                        let mem = state.memory.clone();
                        let read_only = self.read_only;
                        let write_cache_policy = state.write_cache_policy;
                        let serial = self.serial;
                        self.ios.push(Box::pin(async move {
                            process_request(
                                &disk,
                                &mem,
                                read_only,
                                write_cache_policy,
                                serial,
                                work,
                            )
                            .await
                        }));
                    }
                    Event::NewWork(Err(err)) => {
                        // The queue is retired: the rejected chain is never
                        // consumed, so retrying would fail identically forever.
                        tracelimit::error_ratelimited!(
                            error = &err as &dyn std::error::Error,
                            "error reading from virtio queue, stopping worker"
                        );
                        queue_done = true;
                    }
                    Event::Completed(completion) => {
                        self.finish_io(&mut state.queue, completion);
                    }
                }
            }
            Ok(())
        })
        .await?
    }
}

struct ResizeWatcher {
    disk: Disk,
    config: Arc<Mutex<VirtioBlkConfig>>,
    control: virtio::VirtioDeviceControl,
}

impl AsyncRun<()> for ResizeWatcher {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        _: &mut (),
    ) -> Result<(), task_control::Cancelled> {
        let mut sector_count = self.disk.sector_count();
        loop {
            if let Some(capacity) = capacity_in_512_sectors(sector_count, self.disk.sector_size()) {
                let previous = std::mem::replace(&mut self.config.lock().capacity, capacity);
                if previous != capacity {
                    self.control.notify_config();
                }
            } else {
                tracelimit::warn_ratelimited!("virtio-blk capacity exceeds u64");
            }
            sector_count = stop
                .until_stopped(self.disk.wait_resize(sector_count))
                .await?;
        }
    }
}

fn checked_capacity(disk: &Disk) -> Option<u64> {
    capacity_in_512_sectors(disk.sector_count(), disk.sector_size())
}

fn capacity_in_512_sectors(sector_count: u64, sector_size: u32) -> Option<u64> {
    sector_count.checked_mul(u64::from(sector_size) / 512)
}

fn current_capacity(disk: &Disk, last_valid: u64) -> u64 {
    checked_capacity(disk).unwrap_or_else(|| {
        tracelimit::warn_ratelimited!("virtio-blk capacity exceeds u64");
        last_valid
    })
}

impl VirtioBlkDevice {
    /// Creates a new virtio-blk device backed by the given disk.
    ///
    /// Pass the same control handle to the transport to receive config notifications.
    pub fn new(
        driver_source: &VmTaskDriverSource,
        disk: Disk,
        read_only: bool,
        serial: Option<String>,
        control: virtio::VirtioDeviceControl,
    ) -> anyhow::Result<Self> {
        Self::with_options(
            driver_source,
            disk,
            read_only,
            serial,
            VirtioBlkOptions::default(),
            control,
        )
    }

    /// Creates a device with explicit request queue concurrency.
    pub fn with_options(
        driver_source: &VmTaskDriverSource,
        disk: Disk,
        read_only: bool,
        serial: Option<String>,
        options: VirtioBlkOptions,
        control: virtio::VirtioDeviceControl,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            (1..=256).contains(&options.queue_count),
            "virtio-blk queue count must be between 1 and 256"
        );
        anyhow::ensure!(
            options.io_depth != 0,
            "virtio-blk I/O depth must be nonzero"
        );
        let serial = serial.map(parse_serial).transpose()?;
        let sector_size = disk.sector_size();
        let physical_sector_size = disk.physical_sector_size();

        let physical_block_exp = if physical_sector_size > sector_size {
            (physical_sector_size / sector_size).trailing_zeros() as u8
        } else {
            0
        };

        // Virtio block config space (spec §5.2.4).
        //
        // `capacity` is always present. Other fields are gated by feature bits
        // we advertise in `traits()`.
        let config = VirtioBlkConfig {
            // Capacity in 512-byte sectors (spec §5.2.4). The protocol always
            // uses 512-byte units regardless of the disk's native sector size.
            capacity: checked_capacity(&disk).context("virtio-blk capacity exceeds u64")?,
            // Maximum bytes in a single segment (VIRTIO_BLK_F_SIZE_MAX). Not
            // specified.
            size_max: 0,
            // Maximum segments per request (VIRTIO_BLK_F_SEG_MAX).
            seg_max: DEFAULT_SEG_MAX,
            // CHS geometry (VIRTIO_BLK_F_GEOMETRY) — not advertised, zeroed.
            geometry: VirtioBlkGeometry {
                cylinders: 0,
                heads: 0,
                sectors: 0,
            },
            // Native logical block size (VIRTIO_BLK_F_BLK_SIZE, spec §5.2.5).
            // Doesn't change protocol units but lets the driver align I/O.
            blk_size: sector_size,
            // Topology (VIRTIO_BLK_F_TOPOLOGY, spec §5.2.5 step 4).
            topology: VirtioBlkTopology {
                physical_block_exp,
                alignment_offset: 0,
                // Suggested minimum I/O size in logical blocks. 1 = no constraint.
                min_io_size: 1,
                // Optimal (max) I/O size in logical blocks. 0 = no hint.
                opt_io_size: 0,
            },
            // CONFIG_WCE is not advertised, so FLUSH negotiation sets the cache mode.
            writeback: 1,
            unused0: 0,
            num_queues: options.queue_count,
            // Discard fields (VIRTIO_BLK_F_DISCARD, spec §5.2.4).
            // u32::MAX × 512 bytes ≈ 2 TiB per segment; no practical limit.
            max_discard_sectors: u32::MAX,
            max_discard_seg: 1,
            // Alignment in 512-byte sectors for discard ranges. Uses the
            // backend's optimal unmap granularity (same as SCSI Optimal
            // Unmap Granularity), converted to 512-byte units.
            discard_sector_alignment: disk.optimal_unmap_sectors() * (sector_size / 512),
            // Write zeroes fields (VIRTIO_BLK_F_WRITE_ZEROES) — not advertised.
            max_write_zeroes_sectors: 0,
            max_write_zeroes_seg: 0,
            write_zeroes_may_unmap: 0,
            unused1: [0; 3],
            _padding: [0; 4],
        };

        let config = Arc::new(Mutex::new(config));
        let mut resize = TaskControl::new(ResizeWatcher {
            disk: disk.clone(),
            config: config.clone(),
            control,
        });
        resize.insert(driver_source.simple(), "virtio-blk-resize", ());
        let supports_discard = disk.unmap_behavior() != disk_backend::UnmapBehavior::Ignored;

        let workers = (0..options.queue_count)
            .map(|index| QueueWorker {
                worker: TaskControl::new(BlkWorker {
                    disk: disk.clone(),
                    read_only,
                    io_depth: options.io_depth,
                    serial,
                    stats: WorkerStats::default(),
                    ios: FuturesUnordered::new(),
                    inline_io: InlineIo::new(),
                }),
                driver: driver_source
                    .builder()
                    .target_vp(u32::from(index))
                    .build(format!("virtio-blk-{index}")),
            })
            .collect();

        Ok(Self {
            disk,
            workers,
            read_only,
            supports_discard,
            config,
            resize,
        })
    }
}

fn parse_serial(serial: String) -> anyhow::Result<[u8; VIRTIO_BLK_ID_BYTES]> {
    anyhow::ensure!(!serial.is_empty(), "serial must not be empty");
    anyhow::ensure!(
        serial.len() <= VIRTIO_BLK_ID_BYTES,
        "serial must be at most {VIRTIO_BLK_ID_BYTES} bytes"
    );
    anyhow::ensure!(
        serial.bytes().all(|byte| byte.is_ascii()),
        "serial must contain only ASCII characters"
    );
    let mut bytes = [0; VIRTIO_BLK_ID_BYTES];
    bytes[..serial.len()].copy_from_slice(serial.as_bytes());
    Ok(bytes)
}

impl VirtioDevice for VirtioBlkDevice {
    fn traits(&self) -> DeviceTraits {
        let num_queues = self.config.lock().num_queues;
        // FUTURE: investigate adding VIRTIO_BLK_F_WRITE_ZEROES support
        // by adding an explicit write_zeroes operation to the DiskIo
        // backend trait, rather than emulating it with bounce-buffer writes.
        let features = BlkFeatures::new()
            .with_seg_max(true)
            .with_blk_size(true)
            .with_flush(true)
            .with_topology(true)
            .with_ro(self.read_only)
            .with_mq(num_queues > 1)
            .with_discard(self.supports_discard);

        DeviceTraits {
            device_id: virtio::spec::VirtioDeviceType::BLK,
            device_features: VirtioDeviceFeatures::new()
                .with_device_specific_low(features.into_bits())
                .with_ring_event_idx(true)
                .with_ring_indirect_desc(true)
                .with_ring_packed(true),
            max_queues: num_queues,
            // Config space is 60 bytes (size_of minus 4 bytes of struct padding).
            device_register_length: (size_of::<VirtioBlkConfig>() - 4) as u32,
            shared_memory: DeviceTraitsSharedMemory::default(),
        }
    }

    fn config_revision(&self) -> ConfigRevision {
        let last_valid = self.config.lock().capacity;
        ConfigRevision::new(current_capacity(&self.disk, last_valid))
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> ConfigRevision {
        let mut config = self.config.lock().clone();
        // Reads must not consume a pending capacity notification.
        config.capacity = current_capacity(&self.disk, config.capacity);
        virtio::read_config_bytes(config.as_bytes(), offset, dst);
        ConfigRevision::new(config.capacity)
    }

    async fn write_registers_u32(&mut self, _offset: u16, _val: u32) {
        // Config space is read-only for virtio-blk.
    }

    fn start_device(&mut self) {
        self.resize.start();
    }

    async fn stop_device(&mut self) {
        self.resize.stop().await;
    }

    async fn start_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            idx == 0 || BlkFeatures::from(features.device_specific_low()).mq(),
            "virtio-blk multiqueue was not negotiated"
        );
        let worker = self
            .workers
            .get_mut(usize::from(idx))
            .context("invalid virtio-blk queue index")?;
        anyhow::ensure!(
            !worker.worker.has_state(),
            "virtio-blk queue already started"
        );
        let queue_event = PolledWait::new(&worker.driver, resources.event)
            .context("failed to create queue event")?;

        let queue = VirtioQueue::new(
            *features,
            resources.params,
            resources.guest_memory.clone(),
            resources.notify,
            queue_event,
            initial_state,
        )
        .context("failed to create virtio queue")?;

        worker.worker.insert(
            worker.driver.clone(),
            "virtio-blk-worker",
            BlkQueueState {
                queue,
                memory: resources.guest_memory,
                write_cache_policy: if !BlkFeatures::from(features.device_specific_low()).flush() {
                    WriteCachePolicy::WriteThrough
                } else {
                    WriteCachePolicy::WriteBack
                },
            },
        );
        worker.worker.start();
        Ok(())
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        let worker = self.workers.get_mut(usize::from(idx))?;
        if !worker.worker.has_state() {
            return None;
        }
        // Stop the worker task (cancels the run loop via until_stopped).
        worker.worker.stop().await;
        // Drain in-flight IOs to completion. The FuturesUnordered lives in
        // BlkWorker and survives the stop — its pending disk IO futures are
        // polled here until all descriptors are completed in the used ring.
        let (state, queue_state) = worker.worker.get_mut();
        let queue = &mut queue_state.expect("state exists after stop").queue;
        poll_fn(|cx| state.poll_drain(queue, cx)).await;
        // Remove the queue state (drops VirtioQueue).
        let state = worker.worker.remove().queue.queue_state();
        Some(state)
    }

    fn supports_save_restore(&self) -> bool {
        true
    }
}

/// Process a single virtio-blk request.
///
/// Returns the work item back with completion info so the caller can
/// write the used ring entry. This keeps completion in the main loop,
/// which simplifies future queue API changes.
async fn process_request(
    disk: &Disk,
    mem: &GuestMemory,
    read_only: bool,
    write_cache_policy: WriteCachePolicy,
    serial: Option<[u8; VIRTIO_BLK_ID_BYTES]>,
    work: VirtioQueueCallbackWork,
) -> IoCompletion {
    match process_request_inner(disk, mem, read_only, write_cache_policy, serial, &work).await {
        Ok((bytes_written, stat, bounced)) => {
            if let Err(err) = write_status_byte(mem, &work, VIRTIO_BLK_S_OK) {
                tracelimit::error_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    "failed to write status byte"
                );
            }
            IoCompletion {
                work,
                bytes_written: bytes_written + 1, // +1 for status byte
                stat,
                bounced,
            }
        }
        Err(status) => {
            // The trailing status byte does not initialize preceding read data.
            let bytes_written = match write_status_byte(mem, &work, status) {
                Ok(()) => u32::from(work.get_payload_length(true) == 1),
                Err(err) => {
                    tracelimit::error_ratelimited!(
                        error = &err as &dyn std::error::Error,
                        "failed to write error status byte"
                    );
                    0
                }
            };
            IoCompletion {
                work,
                bytes_written,
                stat: IoStat::Error,
                bounced: false,
            }
        }
    }
}

/// Inner request processing. Returns Ok((data_bytes_written, stat, bounced)) on
/// success, or Err(status_code) on failure.
async fn process_request_inner(
    disk: &Disk,
    mem: &GuestMemory,
    read_only: bool,
    write_cache_policy: WriteCachePolicy,
    serial: Option<[u8; VIRTIO_BLK_ID_BYTES]>,
    work: &VirtioQueueCallbackWork,
) -> Result<(u32, IoStat, bool), u8> {
    // Read the request header from the first (readable) descriptor.
    let mut header = VirtioBlkReqHeader::new_zeroed();
    let header_len = work
        .read(mem, header.as_mut_bytes())
        .map_err(|_| VIRTIO_BLK_S_IOERR)?;

    if header_len < size_of_val(&header) {
        return Err(VIRTIO_BLK_S_IOERR);
    }

    let request_type = header.request_type;
    // Shift to convert 512-byte virtio sectors to backend disk sectors.
    // Only meaningful for commands that use sector addressing (IN, OUT, DISCARD).
    let sector_shift = disk.sector_shift() - 9;
    let sector_mask = (1u64 << sector_shift) - 1; // alignment mask for validation

    match request_type {
        VIRTIO_BLK_T_IN => {
            let disk_sector = virtio_to_disk_sector(header.sector, sector_shift, sector_mask)?;
            let (bytes, bounced) = do_io(disk, mem, work, disk_sector, true).await?;
            Ok((bytes, IoStat::Read, bounced))
        }
        VIRTIO_BLK_T_OUT => {
            if read_only {
                return Err(VIRTIO_BLK_S_IOERR);
            }
            let disk_sector = virtio_to_disk_sector(header.sector, sector_shift, sector_mask)?;
            let (bytes, bounced) = match write_cache_policy {
                WriteCachePolicy::WriteBack => do_io(disk, mem, work, disk_sector, false).await?,
                WriteCachePolicy::WriteThrough => {
                    do_write_through(disk, mem, work, disk_sector).await?
                }
            };
            Ok((bytes, IoStat::Write, bounced))
        }
        VIRTIO_BLK_T_FLUSH => {
            disk.sync_cache().await.map_err(|_| VIRTIO_BLK_S_IOERR)?;
            Ok((0, IoStat::Flush, false))
        }
        VIRTIO_BLK_T_GET_ID => {
            let id = if let Some(serial) = serial {
                serial
            } else if let Some(disk_id) = disk.disk_id() {
                let mut id_str = [0u8; VIRTIO_BLK_ID_BYTES];
                let hex: String = disk_id.iter().map(|b| format!("{:02x}", b)).collect();
                let copy_len = hex.len().min(VIRTIO_BLK_ID_BYTES);
                id_str[..copy_len].copy_from_slice(&hex.as_bytes()[..copy_len]);
                id_str
            } else {
                *b"openvmm-virtio-blk\0\0"
            };
            work.write(mem, &id).map_err(|_| VIRTIO_BLK_S_IOERR)?;
            Ok((VIRTIO_BLK_ID_BYTES as u32, IoStat::None, false))
        }
        VIRTIO_BLK_T_DISCARD => {
            if read_only {
                return Err(VIRTIO_BLK_S_IOERR);
            }
            // Per spec §5.2.6.1: "The unmap bit MUST be zero for discard commands."
            // Per spec §5.2.6.2: "the device MAY deallocate the specified range."
            // Discard is a hint — no data-content guarantee.

            /// Combined header + discard/write-zeroes segment, used to read
            /// the full request in one `work.read()` call.
            #[repr(C)]
            #[derive(
                zerocopy::FromBytes, zerocopy::IntoBytes, zerocopy::Immutable, zerocopy::KnownLayout,
            )]
            struct VirtioBlkDiscardReq {
                header: VirtioBlkReqHeader,
                seg: VirtioBlkDiscardWriteZeroes,
            }

            let mut discard_req = VirtioBlkDiscardReq::new_zeroed();
            let read_len = work
                .read(mem, discard_req.as_mut_bytes())
                .map_err(|_| VIRTIO_BLK_S_IOERR)?;
            if read_len < size_of_val(&discard_req) {
                return Err(VIRTIO_BLK_S_IOERR);
            }
            let seg = discard_req.seg;
            // Spec §5.2.6.2: "the device MUST set the status byte to
            // VIRTIO_BLK_S_UNSUPP for discard commands if the unmap flag is set."
            if seg.flags != 0 {
                return Err(VIRTIO_BLK_S_UNSUPP);
            }
            // Discard segment has its own sector/count fields (in 512-byte units).
            let disk_sector = virtio_to_disk_sector(seg.sector, sector_shift, sector_mask)?;
            let num_sectors = seg.num_sectors as u64;
            if num_sectors & sector_mask != 0 {
                return Err(VIRTIO_BLK_S_IOERR);
            }
            let disk_count = num_sectors >> sector_shift;
            disk.unmap(disk_sector, disk_count, false)
                .await
                .map_err(|_| VIRTIO_BLK_S_IOERR)?;
            Ok((0, IoStat::Discard, false))
        }
        _ => Err(VIRTIO_BLK_S_UNSUPP),
    }
}

/// Convert a 512-byte virtio sector number to a backend disk sector,
/// validating alignment for disks with larger native sectors.
fn virtio_to_disk_sector(
    virtio_sector: u64,
    sector_shift: u32,
    sector_mask: u64,
) -> Result<u64, u8> {
    if virtio_sector & sector_mask != 0 {
        return Err(VIRTIO_BLK_S_IOERR);
    }
    Ok(virtio_sector >> sector_shift)
}

/// Owned data needed to construct a `PagedRange`.
///
/// `PagedRange` borrows its GPN slice, so we need to keep the `Vec` alive.
/// This struct holds the owned data alongside the offset and length.
struct OwnedPagedRange {
    gpns: Vec<u64>,
    offset: usize,
    len: usize,
}

/// Copy data between scattered guest regions and a contiguous bounce buffer.
///
/// When `to_bounce` is true (guest→bounce, before write IO), reads from
/// `guest_mem` at scattered `region.addr` addresses and writes
/// contiguously into `bounce_buf`.
///
/// When `to_bounce` is false (bounce→guest, after read IO), reads
/// contiguously from `bounce_buf` and writes to `guest_mem` at
/// scattered `region.addr` addresses.
fn copy_regions(
    bounce_buf: &mut [u8],
    guest_mem: &GuestMemory,
    regions: &[DataRegion],
    to_bounce: bool,
) -> Result<(), u8> {
    let mut linear_offset: usize = 0;
    for region in regions {
        let len = region.len as usize;
        let buf = &mut bounce_buf[linear_offset..linear_offset + len];
        if to_bounce {
            guest_mem
                .read_at(region.addr, buf)
                .map_err(|_| VIRTIO_BLK_S_IOERR)?;
        } else {
            guest_mem
                .write_at(region.addr, buf)
                .map_err(|_| VIRTIO_BLK_S_IOERR)?;
        }
        linear_offset += len;
    }
    Ok(())
}

/// Perform read or write I/O for a single request.
///
/// Issues a single `disk.read_vectored` / `disk.write_vectored` call
/// for the entire data payload. If the descriptor chain's memory
/// layout is compatible with [`PagedRange`] (all interior boundaries
/// page-aligned or GPA-contiguous), the IO targets guest memory
/// directly. Otherwise, a bounce buffer is allocated and data is
/// copied through it.
///
/// Returns `Ok((data_bytes_written_to_guest, bounced))` on success.
async fn do_io(
    disk: &Disk,
    mem: &GuestMemory,
    work: &VirtioQueueCallbackWork,
    start_disk_sector: u64,
    is_read: bool,
) -> Result<(u32, bool), u8> {
    let operation = if is_read {
        IoOperation::Read
    } else {
        IoOperation::Write(WriteCachePolicy::WriteBack)
    };
    do_io_with(disk, mem, work, start_disk_sector, operation).await
}

async fn do_write_through(
    disk: &Disk,
    mem: &GuestMemory,
    work: &VirtioQueueCallbackWork,
    start_disk_sector: u64,
) -> Result<(u32, bool), u8> {
    do_io_with(
        disk,
        mem,
        work,
        start_disk_sector,
        IoOperation::Write(WriteCachePolicy::WriteThrough),
    )
    .await
}

enum IoOperation {
    Read,
    Write(WriteCachePolicy),
}

async fn do_io_with(
    disk: &Disk,
    mem: &GuestMemory,
    work: &VirtioQueueCallbackWork,
    start_disk_sector: u64,
    operation: IoOperation,
) -> Result<(u32, bool), u8> {
    let is_read = matches!(operation, IoOperation::Read);
    let writable = is_read;
    let total_payload = work.get_payload_length(writable);
    let skip_bytes: u64 = if !is_read {
        size_of::<VirtioBlkReqHeader>() as u64
    } else {
        0
    };
    let data_len = if is_read {
        total_payload.saturating_sub(1)
    } else {
        total_payload.saturating_sub(skip_bytes)
    };

    if data_len == 0 {
        return Ok((0, false));
    }

    // Cap request size to prevent u32 overflow when reporting bytes_written
    // (the caller adds +1 for the status byte). No legitimate IO should be
    // anywhere near this limit.
    if data_len > u32::MAX as u64 - 1 {
        return Err(VIRTIO_BLK_S_IOERR);
    }

    // Validate that the data length is a whole number of backend sectors.
    // The disk backend may panic if given a non-sector-aligned buffer.
    let sector_size = disk.sector_size() as u64;
    if data_len & (sector_size - 1) != 0 {
        return Err(VIRTIO_BLK_S_IOERR);
    }

    let regions: Vec<_> = data_regions(&work.payload, writable, skip_bytes, data_len).collect();

    let (mut io_mem, io_range, bounced) =
        if let Some((gpns, offset, len)) = try_build_gpn_list(&regions) {
            // Fast path: descriptor chain is PagedRange-compatible.
            (None, OwnedPagedRange { gpns, offset, len }, false)
        } else {
            // Slow path: allocate a bounce buffer.
            // TODO: cap data_len to a reasonable maximum (e.g. seg_max * PAGE_SIZE)
            // to prevent a malicious guest from causing unbounded allocation.
            let data_len_usize = data_len as usize;
            let mut bounce_mem = GuestMemory::allocate(data_len_usize);
            let num_pages = data_len_usize.div_ceil(guestmem::PAGE_SIZE);
            let gpns: Vec<u64> = (0..num_pages as u64).collect();

            if !is_read {
                let buf = bounce_mem.inner_buf_mut().unwrap();
                copy_regions(buf, mem, &regions, true)?;
            }

            (
                Some(bounce_mem),
                OwnedPagedRange {
                    gpns,
                    offset: 0,
                    len: data_len_usize,
                },
                true,
            )
        };

    let effective_mem = io_mem.as_ref().unwrap_or(mem);
    let range =
        PagedRange::new(io_range.offset, io_range.len, &io_range.gpns).ok_or(VIRTIO_BLK_S_IOERR)?;
    let buffers = RequestBuffers::new(effective_mem, range, is_read);

    match operation {
        IoOperation::Read => disk
            .read_vectored(&buffers, start_disk_sector)
            .await
            .map_err(|_| VIRTIO_BLK_S_IOERR)?,
        IoOperation::Write(write_cache_policy) => {
            let write_through = matches!(write_cache_policy, WriteCachePolicy::WriteThrough);
            let fua = write_through && disk.is_fua_respected();
            disk.write_vectored(&buffers, start_disk_sector, fua)
                .await
                .map_err(|_| VIRTIO_BLK_S_IOERR)?;
            if write_through && !fua {
                disk.sync_cache().await.map_err(|_| VIRTIO_BLK_S_IOERR)?;
            }
        }
    }

    if bounced && is_read {
        let buf = io_mem.as_mut().unwrap().inner_buf_mut().unwrap();
        copy_regions(buf, mem, &regions, false)?;
    }

    Ok((if is_read { io_range.len as u32 } else { 0 }, bounced))
}

/// Write the status byte to the last writable byte in the descriptor chain.
fn write_status_byte(
    mem: &GuestMemory,
    work: &VirtioQueueCallbackWork,
    status: u8,
) -> Result<(), virtio::VirtioWriteError> {
    let writable_len = work.get_payload_length(true);
    if writable_len == 0 {
        return Err(virtio::VirtioWriteError::NotAllWritten(1));
    }
    work.write_at_offset(writable_len - 1, mem, &[status])
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    // ---- copy_regions tests ----

    #[test]
    fn copy_regions_roundtrip() {
        // End-to-end: scatter → linear → scatter should preserve data.
        let guest = GuestMemory::allocate(0x10000);
        let mut bounce = [0u8; 2048];

        let regions = vec![
            DataRegion {
                addr: 0x1000,
                len: 1000,
            },
            DataRegion {
                addr: 0x5000,
                len: 500,
            },
            DataRegion {
                addr: 0x9000,
                len: 548,
            },
        ];

        // Write distinct patterns at each guest region.
        guest.write_at(0x1000, &[0x11; 1000]).unwrap();
        guest.write_at(0x5000, &[0x22; 500]).unwrap();
        guest.write_at(0x9000, &[0x33; 548]).unwrap();

        // Scatter → linear.
        copy_regions(&mut bounce, &guest, &regions, true).unwrap();

        // Clear guest memory to prove the round-trip actually copies back.
        guest.write_at(0x1000, &[0x00; 1000]).unwrap();
        guest.write_at(0x5000, &[0x00; 500]).unwrap();
        guest.write_at(0x9000, &[0x00; 548]).unwrap();

        // Linear → scatter.
        copy_regions(&mut bounce, &guest, &regions, false).unwrap();

        // Verify data restored.
        let mut buf = [0u8; 1000];
        guest.read_at(0x1000, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0x11));

        let mut buf = [0u8; 500];
        guest.read_at(0x5000, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0x22));

        let mut buf = [0u8; 548];
        guest.read_at(0x9000, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0x33));
    }
}

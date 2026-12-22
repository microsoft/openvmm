// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Virtio balloon with manager-owned backing discard.

#![forbid(unsafe_code)]

pub mod resolver;

#[cfg(all(test, target_os = "linux"))]
mod tests;

use futures::FutureExt;
use futures::StreamExt;
use guestmem::GuestMemory;
use inspect::InspectMut;
use pal_async::task::Spawn;
use pal_async::task::Task;
use pal_async::wait::PolledWait;
use pal_event::Event;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;
use task_control::AsyncRun;
use task_control::Cancelled;
use task_control::InspectTaskMut;
use task_control::StopTask;
use task_control::TaskControl;
use virtio::ConfigRevision;
use virtio::DeviceTraits;
use virtio::QueueResources;
use virtio::VirtioDevice;
use virtio::VirtioDeviceControl;
use virtio::VirtioQueue;
use virtio::VirtioQueueCallbackWork;
use virtio::queue::QueueState;
use virtio::spec::VirtioDeviceFeatures;
use virtio::spec::VirtioDeviceType;
use vmcore::balloon_control::BalloonMemory;
use vmcore::balloon_control::BalloonRequest;
use vmcore::balloon_control::BalloonStat;
use vmcore::balloon_control::BalloonState;
use vmcore::balloon_control::ResolvedBalloonMemory;
use vmcore::ram_control::RamError;
use vmcore::vm_task::VmTaskDriver;
use vmcore::vm_task::VmTaskDriverSource;

const PAGE: u64 = 4096;
const STATS: u32 = 1 << 1;
const DEFLATE_ON_OOM: u32 = 1 << 2;
const REPORTING: u32 = 1 << 5;
const PFNS_PER_BATCH: usize = 1024;
const MAX_STATS_BYTES: u64 = 4096;

struct Policy {
    state: BalloonState,
    limit: u64,
    revision: u64,
    negotiated: u32,
    stats_active: bool,
    failed: Option<String>,
}

struct Shared {
    policy: Mutex<Policy>,
    control: VirtioDeviceControl,
    refresh: Event,
}

fn validate_target(size: u64, limit: u64) -> anyhow::Result<()> {
    anyhow::ensure!(
        size < limit && size.is_multiple_of(PAGE) && size / PAGE <= u64::from(u32::MAX),
        "balloon target must be 4 KiB aligned, smaller than usable RAM, and fit in 32 bits of pages"
    );
    Ok(())
}

impl Shared {
    fn set_target(&self, size: u64) -> anyhow::Result<()> {
        let mut policy = self.policy.lock();
        validate_target(size, policy.limit)?;
        anyhow::ensure!(
            policy.failed.is_none(),
            "balloon backing failed; recreate the VM"
        );
        if policy.state.target != size {
            policy.state.target = size;
            policy.revision = policy.revision.wrapping_add(1);
            self.control.notify_config();
        }
        Ok(())
    }

    fn fail(&self, error: impl std::fmt::Display) {
        let mut policy = self.policy.lock();
        if policy.failed.is_none() {
            tracelimit::error_ratelimited!(%error, "balloon backing failed; recreate the VM");
            policy.failed = Some(error.to_string());
        }
        self.control.request_reset();
    }
}

#[derive(Clone, Copy, Debug, inspect::Inspect)]
enum Role {
    Inflate,
    Deflate,
    Statistics,
    Reporting,
}

fn queue_role(index: u16, features: u32) -> anyhow::Result<Role> {
    match index {
        0 => Ok(Role::Inflate),
        1 => Ok(Role::Deflate),
        2 if features & STATS != 0 => Ok(Role::Statistics),
        n if n == 2 + u16::from(features & STATS != 0) && features & REPORTING != 0 => {
            Ok(Role::Reporting)
        }
        _ => anyhow::bail!("inactive balloon queue {index}"),
    }
}

/// A single boot-configured balloon, using the existing virtio transports.
pub struct Device {
    driver: VmTaskDriver,
    memory: Arc<dyn BalloonMemory>,
    shared: Arc<Shared>,
    offered: u32,
    queues: Vec<TaskControl<Worker, BalloonQueue>>,
    _management: Task<()>,
}

/// Boot-time balloon policy.
#[derive(Clone, Copy, Default)]
pub struct BalloonOptions {
    /// Initial occupied bytes.
    pub initial_size: u64,
    /// Permit guest OOM deflation.
    pub deflate_on_oom: bool,
    /// Offer transient free-page reporting.
    pub free_page_reporting: bool,
}

impl InspectMut for Device {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        req.respond()
            .field("offered_features", self.offered)
            .fields_mut("queues", self.queues.iter_mut().enumerate());
    }
}

impl Device {
    /// Constructs a device and its management endpoint.
    pub async fn new(
        source: &VmTaskDriverSource,
        control: VirtioDeviceControl,
        memory: ResolvedBalloonMemory,
        options: BalloonOptions,
        mut receiver: mesh::Receiver<BalloonRequest>,
    ) -> anyhow::Result<Self> {
        let BalloonOptions {
            initial_size,
            deflate_on_oom,
            free_page_reporting,
        } = options;
        validate_target(initial_size, memory.usable_size)?;
        anyhow::ensure!(
            memory.memory.page_size().is_power_of_two() && memory.memory.page_size() >= PAGE,
            "unsupported balloon host page size"
        );
        let mut failure = memory.memory.watch_failure().await?;
        let shared = Arc::new(Shared {
            policy: Mutex::new(Policy {
                state: BalloonState {
                    target: initial_size,
                    ..Default::default()
                },
                limit: memory.usable_size,
                revision: 0,
                negotiated: 0,
                stats_active: false,
                failed: None,
            }),
            control,
            refresh: Event::new(),
        });
        let driver = source.simple();
        let state = shared.clone();
        let management = driver.spawn("balloon-control", async move {
            let mut failed = std::pin::pin!(async move { failure.recv().await }.fuse());
            loop {
                let request = futures::select! {
                    error = &mut failed => {
                        match error {
                            Ok(error) => state.fail(error),
                            Err(error) => state.fail(format!("RAM owner unavailable: {error}")),
                        }
                        continue;
                    }
                    request = receiver.recv().fuse() => match request {
                        Ok(request) => request,
                        Err(_) => break,
                    },
                };
                match request {
                    BalloonRequest::Set(rpc) => {
                        rpc.handle_failable_sync(|size| state.set_target(size))
                    }
                    BalloonRequest::Query(rpc) => rpc.handle_failable_sync(|refresh| {
                        let policy = state.policy.lock();
                        anyhow::ensure!(
                            policy.failed.is_none(),
                            "balloon backing failed; recreate the VM"
                        );
                        if refresh {
                            anyhow::ensure!(
                                policy.negotiated & STATS != 0 && policy.stats_active,
                                "balloon statistics queue is not active"
                            );
                            state.refresh.signal();
                        }
                        Ok::<_, anyhow::Error>(policy.state.clone())
                    }),
                }
            }
        });
        let offered = STATS
            | if deflate_on_oom { DEFLATE_ON_OOM } else { 0 }
            | if free_page_reporting { REPORTING } else { 0 };
        Ok(Self {
            driver,
            memory: memory.memory,
            shared,
            offered,
            queues: Vec::new(),
            _management: management,
        })
    }
}

impl VirtioDevice for Device {
    fn traits(&self) -> DeviceTraits {
        DeviceTraits {
            device_id: VirtioDeviceType(5),
            device_features: VirtioDeviceFeatures::new().with_device_specific_low(self.offered),
            max_queues: 3 + u16::from(self.offered & REPORTING != 0),
            device_register_length: 8,
            ..Default::default()
        }
    }

    fn queue_size(&self, index: u16) -> u16 {
        if index < 2 { 128 } else { 32 }
    }

    async fn accept_features(&mut self, features: VirtioDeviceFeatures) -> anyhow::Result<()> {
        anyhow::ensure!(
            features.device_specific_low() & !self.offered == 0,
            "unsupported balloon features"
        );
        self.shared.policy.lock().negotiated = features.device_specific_low();
        Ok(())
    }

    fn config_revision(&self) -> ConfigRevision {
        ConfigRevision::new(self.shared.policy.lock().revision)
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> ConfigRevision {
        let policy = self.shared.policy.lock();
        let mut config = [0; 8];
        config[..4].copy_from_slice(&((policy.state.target / PAGE) as u32).to_le_bytes());
        config[4..].copy_from_slice(&((policy.state.actual / PAGE) as u32).to_le_bytes());
        virtio::read_config_bytes(&config, offset, dst);
        ConfigRevision::new(policy.revision)
    }

    async fn write_registers_u32(&mut self, offset: u16, value: u32) {
        if offset == 4 {
            let mut policy = self.shared.policy.lock();
            let actual = u64::from(value) * PAGE;
            if actual <= policy.limit {
                if policy.state.actual != actual {
                    policy.state.actual = actual;
                    policy.revision = policy.revision.wrapping_add(1);
                }
            } else {
                tracelimit::warn_ratelimited!(actual, "balloon actual exceeds usable RAM");
            }
        }
    }

    async fn start_queue(
        &mut self,
        index: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        let role = queue_role(index, features.device_specific_low())?;
        while self.queues.len() <= usize::from(index) {
            self.queues.push(TaskControl::new(Worker {
                memory: self.memory.clone(),
                shared: self.shared.clone(),
            }));
        }
        let task = &mut self.queues[usize::from(index)];
        anyhow::ensure!(!task.has_state(), "balloon queue already started");
        let event = PolledWait::new(&self.driver, resources.event)?;
        let queue = VirtioQueue::new(
            *features,
            resources.params,
            resources.guest_memory.clone(),
            resources.notify,
            event,
            initial_state,
        )?;
        let refresh = PolledWait::new(&self.driver, self.shared.refresh.clone())?;
        if matches!(role, Role::Statistics) {
            self.shared.policy.lock().stats_active = true;
        }
        task.insert(
            self.driver.clone(),
            "virtio-balloon",
            BalloonQueue {
                queue,
                memory: resources.guest_memory,
                role,
                refresh,
                held: None,
                pending: None,
            },
        );
        task.start();
        Ok(())
    }

    async fn stop_queue(&mut self, index: u16) -> Option<QueueState> {
        let task = self.queues.get_mut(usize::from(index))?;
        if !task.has_state() {
            return None;
        }
        task.stop().await;
        let mut state = task.remove();
        if let Some((work, _)) = state.pending.take() {
            // Reclaim is advisory; finish accepted ownership without further discard.
            tracelimit::info_ratelimited!("balloon reclaim interrupted by queue stop");
            state.queue.complete(work, 0);
        }
        if matches!(state.role, Role::Statistics) {
            self.shared.policy.lock().stats_active = false;
        }
        if let Some(work) = state.held.take() {
            state.queue.complete(work, 0);
        }
        Some(state.queue.queue_state())
    }

    async fn reset(&mut self) {
        let mut policy = self.shared.policy.lock();
        policy.state.actual = 0;
        policy.state.last_update = 0;
        policy.state.statistics.clear();
        policy.negotiated = 0;
        policy.revision = policy.revision.wrapping_add(1);
        self.shared.refresh.try_wait();
    }
}

struct Worker {
    memory: Arc<dyn BalloonMemory>,
    shared: Arc<Shared>,
}

#[derive(InspectMut)]
struct BalloonQueue {
    queue: VirtioQueue,
    memory: GuestMemory,
    role: Role,
    #[inspect(skip)]
    refresh: PolledWait<Event>,
    #[inspect(skip)]
    held: Option<VirtioQueueCallbackWork>,
    #[inspect(skip)]
    pending: Option<(VirtioQueueCallbackWork, u64)>,
}

impl InspectTaskMut<BalloonQueue> for Worker {
    fn inspect_mut(&mut self, req: inspect::Request<'_>, state: Option<&mut BalloonQueue>) {
        let policy = self.shared.policy.lock();
        req.respond()
            .field("target", policy.state.target)
            .field("actual", policy.state.actual)
            .field("last_update", policy.state.last_update)
            .field("failed", &policy.failed)
            .merge(state);
    }
}

#[derive(Debug, thiserror::Error)]
enum RequestError {
    #[error("invalid balloon descriptor")]
    InvalidDescriptor,
    #[error("failed to read balloon payload")]
    Memory(#[from] guestmem::GuestMemoryError),
    #[error(transparent)]
    Backing(#[from] RamError),
}

fn pfn_ranges(pfns: &mut [u64], page_size: u64) -> Vec<(u64, u64)> {
    pfns.sort_unstable();
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut previous = None;
    for &address in pfns.iter() {
        if previous == Some(address) {
            continue;
        }
        previous = Some(address);
        if let Some((start, len)) = ranges.last_mut()
            && *start + *len == address
        {
            *len += PAGE;
        } else {
            ranges.push((address, PAGE));
        }
    }
    ranges
        .into_iter()
        .filter_map(|(start, len)| {
            let aligned = start.div_ceil(page_size) * page_size;
            let end = (start + len) / page_size * page_size;
            (end > aligned).then_some((aligned, end.saturating_sub(aligned)))
        })
        .collect()
}

fn parse_stats(bytes: &[u8]) -> Result<Vec<BalloonStat>, RequestError> {
    if bytes.len() as u64 > MAX_STATS_BYTES || !bytes.len().is_multiple_of(10) {
        return Err(RequestError::InvalidDescriptor);
    }
    let mut counters = [None; 16];
    for entry in bytes.as_chunks::<10>().0 {
        let tag = u16::from_le_bytes([entry[0], entry[1]]);
        if let Some(counter) = counters.get_mut(usize::from(tag)) {
            let mut value = [0; 8];
            value.copy_from_slice(&entry[2..]);
            *counter = Some(u64::from_le_bytes(value));
        }
    }
    Ok(counters
        .into_iter()
        .enumerate()
        .filter_map(|(tag, value)| {
            value.map(|value| BalloonStat {
                tag: tag as u16,
                value,
            })
        })
        .collect())
}

impl Worker {
    async fn discard(&self, address: u64, len: u64) -> Result<(), RequestError> {
        match self.memory.discard(address, len).await {
            Ok(()) => Ok(()),
            Err(RamError::Busy) => {
                tracelimit::warn_ratelimited!(address, len, "balloon discard skipped pinned RAM");
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn handle_step(
        &self,
        state: &BalloonQueue,
        work: &VirtioQueueCallbackWork,
        offset: u64,
    ) -> Result<Option<u64>, RequestError> {
        if matches!(state.role, Role::Reporting) {
            let page = self.memory.page_size();
            let Some(payload) = work.payload.get(offset as usize) else {
                return Ok(None);
            };
            if !payload.writeable
                || payload.length == 0
                || !payload.address.is_multiple_of(page)
                || !u64::from(payload.length).is_multiple_of(page)
            {
                return Err(RequestError::InvalidDescriptor);
            }
            self.discard(payload.address, u64::from(payload.length))
                .await?;
            return Ok(Some(offset + 1));
        }
        if work.get_payload_length(true) != 0 {
            return Err(RequestError::InvalidDescriptor);
        }
        let len = work.get_payload_length(false);
        if matches!(state.role, Role::Statistics) {
            if len > MAX_STATS_BYTES {
                return Err(RequestError::InvalidDescriptor);
            }
            let mut bytes = vec![0; len as usize];
            work.read(&state.memory, &mut bytes)?;
            let counters = parse_stats(&bytes)?;
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| RequestError::InvalidDescriptor)?
                .as_millis() as u64;
            let mut policy = self.shared.policy.lock();
            policy.state.statistics = counters;
            policy.state.last_update = timestamp;
        } else {
            if !len.is_multiple_of(4) {
                return Err(RequestError::InvalidDescriptor);
            }
            if offset < len {
                let mut buffer = [0u8; PFNS_PER_BATCH * 4];
                let count = (len - offset).min(buffer.len() as u64) as usize;
                let bytes = &mut buffer[..count];
                work.read_at_offset(offset, &state.memory, bytes)?;
                if matches!(state.role, Role::Inflate) {
                    let mut addresses: Vec<_> = bytes
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|pfn| {
                            u64::from(u32::from_le_bytes([pfn[0], pfn[1], pfn[2], pfn[3]])) * PAGE
                        })
                        .collect();
                    for (address, len) in pfn_ranges(&mut addresses, self.memory.page_size()) {
                        self.discard(address, len).await?;
                    }
                }
                let next = offset + count as u64;
                return Ok((next < len).then_some(next));
            }
        }
        Ok(None)
    }
}

impl AsyncRun<BalloonQueue> for Worker {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        state: &mut BalloonQueue,
    ) -> Result<(), Cancelled> {
        loop {
            if state.held.is_some() {
                match stop.until_stopped(state.refresh.wait()).await? {
                    Ok(()) => {}
                    Err(error) => {
                        self.shared.fail(error);
                        return Ok(());
                    }
                }
                if let Some(work) = state.held.take() {
                    state.queue.complete(work, 0);
                }
            }
            stop.check()?;
            if state.pending.is_none() {
                let Some(work) = stop.until_stopped(state.queue.next()).await? else {
                    return Ok(());
                };
                let work = match work {
                    Ok(work) => work,
                    Err(error) => {
                        tracelimit::error_ratelimited!(%error, "virtio-balloon queue failed");
                        self.shared.control.request_reset();
                        return Ok(());
                    }
                };
                state.pending = Some((work, 0));
            }
            let (work, offset) = state.pending.as_ref().unwrap();
            let result = self.handle_step(state, work, *offset).await;
            if let Ok(Some(next)) = result {
                state.pending.as_mut().unwrap().1 = next;
                continue;
            }
            if let Err(error) = &result {
                tracelimit::warn_ratelimited!(%error, "balloon request failed");
                if matches!(error, RequestError::Backing(RamError::Failed(_))) {
                    self.shared.fail(error);
                }
            }
            let (work, _) = state.pending.take().unwrap();
            if matches!(state.role, Role::Statistics) && result.is_ok() {
                state.held = Some(work);
            } else {
                state.queue.complete(work, 0);
            }
        }
    }
}

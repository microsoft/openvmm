// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Virtio memory hotplug over a manager-owned dynamic RAM capability.

#![forbid(unsafe_code)]

pub mod resolver;

#[cfg(test)]
mod tests;

use anyhow::Context;
use futures::StreamExt;
use guestmem::GuestMemory;
use inspect::InspectMut;
use pal_async::task::Spawn;
use pal_async::task::Task;
use pal_async::wait::PolledWait;
use parking_lot::Mutex;
use std::sync::Arc;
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
use virtio::queue::QueueState;
use virtio::spec::VirtioDeviceFeatures;
use virtio::spec::VirtioDeviceType;
use virtio::spec::mem::ACK;
use virtio::spec::mem::ACPI_PXM;
use virtio::spec::mem::BUSY;
use virtio::spec::mem::Config;
use virtio::spec::mem::ERROR;
use virtio::spec::mem::NACK;
use virtio::spec::mem::Request;
use virtio::spec::mem::RequestType;
use virtio::spec::mem::Response;
use virtio::spec::mem::State;
use virtio::spec::mem::UNPLUGGED_INACCESSIBLE;
use vmcore::ram_control::RamControl;
use vmcore::ram_control::RamError;
use vmcore::ram_control::RamState;
use vmcore::ram_control::RamTargetRequest;
use vmcore::ram_control::RamTargetState;
use vmcore::ram_control::ResolvedRamControl;
use vmcore::vm_task::VmTaskDriver;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::IntoBytes;

struct Policy {
    max_plugged_size: u64,
    requested_size: u64,
    last_plugged_size: u64,
    revision: u64,
    failed: Option<String>,
    control: VirtioDeviceControl,
}

struct SharedConfig {
    policy: Mutex<Policy>,
    refresh: futures::lock::Mutex<()>,
}

impl SharedConfig {
    async fn refresh_plugged_size(&self, memory: &dyn RamControl) -> Result<(), RamError> {
        // The memory owner can also unplug the window on system reset. Sample
        // it once per read, and serialize read and worker samples through
        // publication so a late RPC completion cannot roll the count back.
        let _refresh = self.refresh.lock().await;
        let size = memory.plugged_size().await?;
        let mut policy = self.policy.lock();
        if policy.last_plugged_size != size {
            policy.last_plugged_size = size;
            policy.revision = policy.revision.wrapping_add(1);
        }
        Ok(())
    }
}

fn validate_target(block_size: u64, max_plugged_size: u64, size: u64) -> anyhow::Result<()> {
    anyhow::ensure!(
        size <= max_plugged_size && size.is_multiple_of(block_size),
        "target must be block-aligned and no larger than the virtio-mem plug limit of {max_plugged_size} bytes"
    );
    Ok(())
}

fn set_target(memory: &dyn RamControl, policy: &mut Policy, size: u64) -> anyhow::Result<()> {
    validate_target(memory.block_size(), policy.max_plugged_size, size)?;
    if let Some(cause) = &policy.failed {
        anyhow::bail!("virtio-mem backing failed; recreate the VM: {cause}");
    }
    if policy.requested_size != size {
        policy.requested_size = size;
        policy.revision = policy.revision.wrapping_add(1);
        policy.control.notify_config();
    }
    Ok(())
}

fn report_failure(policy: &Mutex<Policy>, error: RamError) {
    let mut policy = policy.lock();
    if policy.failed.is_none() {
        let cause = format!("{:#}", anyhow::Error::new(error));
        tracelimit::error_ratelimited!(%cause, "virtio-mem backing failed; recreate the VM");
        policy.failed = Some(cause);
    }
    // This notifies the guest of the failure; reset cannot repair the backing.
    policy.control.request_reset();
}

/// A single-queue virtio-mem device. RAM state remains in the memory owner.
#[derive(InspectMut)]
pub struct Device {
    driver: VmTaskDriver,
    memory: Arc<dyn RamControl>,
    proximity_domain: Option<u16>,
    #[inspect(skip)]
    config: Arc<SharedConfig>,
    #[inspect(mut)]
    worker: TaskControl<Worker, MemQueue>,
    #[inspect(skip)]
    target_task: Option<Task<()>>,
}

impl Device {
    /// Constructs a device from resolved RAM with an initially zero host target.
    pub async fn new(
        driver_source: &VmTaskDriverSource,
        control: VirtioDeviceControl,
        memory: ResolvedRamControl,
    ) -> anyhow::Result<Self> {
        let ResolvedRamControl {
            control: memory,
            max_plugged_size,
            proximity_domain,
        } = memory;
        let proximity_domain = proximity_domain
            .map(u16::try_from)
            .transpose()
            .context("virtio-mem proximity domain exceeds 16 bits")?;
        let block = memory.block_size();
        anyhow::ensure!(
            block.is_power_of_two()
                && block >= 4096
                && memory.base().is_multiple_of(block)
                && memory.size() != 0
                && memory.size().is_multiple_of(block)
                && memory.base().checked_add(memory.size()).is_some(),
            "invalid virtio-mem window"
        );
        anyhow::ensure!(
            max_plugged_size <= memory.size() && max_plugged_size.is_multiple_of(block),
            "invalid virtio-mem plug limit"
        );
        let plugged = memory.plugged_size().await?;
        anyhow::ensure!(
            plugged <= max_plugged_size && plugged.is_multiple_of(block),
            "invalid plugged size from memory owner"
        );
        let config = Arc::new(SharedConfig {
            policy: Mutex::new(Policy {
                max_plugged_size,
                requested_size: 0,
                last_plugged_size: plugged,
                revision: 0,
                failed: None,
                control,
            }),
            refresh: futures::lock::Mutex::new(()),
        });
        Ok(Self {
            driver: driver_source.simple(),
            worker: TaskControl::new(Worker {
                memory: memory.clone(),
                config: config.clone(),
            }),
            memory,
            config,
            proximity_domain,
            target_task: None,
        })
    }

    fn start_target_control(&mut self, mut receiver: mesh::Receiver<RamTargetRequest>) {
        let memory = self.memory.clone();
        let config = self.config.clone();
        self.target_task = Some(self.driver.spawn("virtio-mem-target", async move {
            while let Ok(request) = receiver.recv().await {
                match request {
                    RamTargetRequest::Set(rpc) => rpc.handle_failable_sync(|size| {
                        set_target(memory.as_ref(), &mut config.policy.lock(), size)
                    }),
                    RamTargetRequest::Query(rpc) => {
                        if let Err(error) = config.refresh_plugged_size(memory.as_ref()).await {
                            report_failure(&config.policy, error);
                        }
                        let policy = config.policy.lock();
                        rpc.complete(RamTargetState {
                            requested_size: policy.requested_size,
                            plugged_size: policy
                                .failed
                                .is_none()
                                .then_some(policy.last_plugged_size),
                            failure: policy.failed.clone(),
                        });
                    }
                }
            }
        }));
    }

    /// Updates the host-authoritative target, notifying the guest on change.
    pub fn set_requested_size(&mut self, size: u64) -> anyhow::Result<()> {
        set_target(self.memory.as_ref(), &mut self.config.policy.lock(), size)
    }
}

impl VirtioDevice for Device {
    async fn accept_features(&mut self, features: VirtioDeviceFeatures) -> anyhow::Result<()> {
        anyhow::ensure!(
            features.device_specific_low() & UNPLUGGED_INACCESSIBLE != 0,
            "virtio-mem requires UNPLUGGED_INACCESSIBLE"
        );
        Ok(())
    }

    fn config_revision(&self) -> ConfigRevision {
        ConfigRevision::new(self.config.policy.lock().revision)
    }

    fn traits(&self) -> DeviceTraits {
        DeviceTraits {
            device_id: VirtioDeviceType::MEM,
            device_features: VirtioDeviceFeatures::new()
                .with_device_specific_low(
                    UNPLUGGED_INACCESSIBLE
                        | if self.proximity_domain.is_some() {
                            ACPI_PXM
                        } else {
                            0
                        },
                )
                .with_ring_event_idx(true)
                .with_ring_indirect_desc(true)
                .with_ring_packed(true),
            max_queues: 1,
            device_register_length: size_of::<Config>() as u32,
            ..Default::default()
        }
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> ConfigRevision {
        if let Err(error) = self.config.refresh_plugged_size(self.memory.as_ref()).await {
            report_failure(&self.config.policy, error);
        }
        let policy = self.config.policy.lock();
        // On backing failure retain the last reported count and request reset;
        // never present a fabricated zero as a fresh successful observation.
        let config = Config {
            block_size: self.memory.block_size().into(),
            node_id: self.proximity_domain.unwrap_or(0).into(),
            padding: [0; 6],
            address: self.memory.base().into(),
            region_size: self.memory.size().into(),
            usable_region_size: self.memory.size().into(),
            plugged_size: policy.last_plugged_size.into(),
            requested_size: policy.requested_size.into(),
        };
        virtio::read_config_bytes(config.as_bytes(), offset, dst);
        ConfigRevision::new(policy.revision)
    }

    async fn write_registers_u32(&mut self, _offset: u16, _value: u32) {}

    async fn start_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            idx == 0 && !self.worker.has_state(),
            "invalid virtio-mem queue start"
        );
        anyhow::ensure!(
            features.device_specific_low() & UNPLUGGED_INACCESSIBLE != 0,
            "virtio-mem requires UNPLUGGED_INACCESSIBLE"
        );
        let event = PolledWait::new(&self.driver, resources.event)
            .context("failed to create virtio-mem queue wait")?;
        let queue = VirtioQueue::new(
            *features,
            resources.params,
            resources.guest_memory.clone(),
            resources.notify,
            event,
            initial_state,
        )
        .context("failed to create virtio-mem queue")?;
        self.worker.insert(
            self.driver.clone(),
            "virtio-mem",
            MemQueue {
                queue,
                memory: resources.guest_memory,
            },
        );
        self.worker.start();
        Ok(())
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        if idx != 0 || !self.worker.has_state() {
            return None;
        }
        self.worker.stop().await;
        Some(self.worker.remove().queue.queue_state())
    }
}

struct Worker {
    memory: Arc<dyn RamControl>,
    config: Arc<SharedConfig>,
}

#[derive(InspectMut)]
struct MemQueue {
    queue: VirtioQueue,
    memory: GuestMemory,
}

impl InspectTaskMut<MemQueue> for Worker {
    fn inspect_mut(&mut self, req: inspect::Request<'_>, state: Option<&mut MemQueue>) {
        let mut policy = self.config.policy.lock();
        req.respond()
            .field_mut_with("requested_size", |update| {
                if let Some(value) = update {
                    let size = value
                        .parse::<u64>()
                        .context("target must be decimal bytes")?;
                    set_target(self.memory.as_ref(), &mut policy, size)?;
                }
                Ok::<_, anyhow::Error>(policy.requested_size)
            })
            .field("capacity", self.memory.size())
            .field("max_plugged_size", policy.max_plugged_size)
            .field("last_config_plugged_size", policy.last_plugged_size)
            .field("failed", &policy.failed)
            .merge(state);
    }
}

impl Worker {
    async fn handle(&self, request: &Request) -> Response {
        {
            let policy = self.config.policy.lock();
            if policy.failed.is_some() {
                policy.control.request_reset();
                return Response::new(ERROR);
            }
        }
        let kind = RequestType(request.kind.get());
        if !matches!(
            kind,
            RequestType::PLUG | RequestType::UNPLUG | RequestType::UNPLUG_ALL | RequestType::STATE
        ) {
            return Response::new(ERROR);
        }
        let result = if kind == RequestType::UNPLUG_ALL {
            self.memory.unplug_all().await.map(|()| None)
        } else {
            let address = request.address.get();
            let Some(len) = self
                .memory
                .block_size()
                .checked_mul(u64::from(request.blocks.get()))
            else {
                return Response::new(ERROR);
            };
            if len == 0
                || !address.is_multiple_of(self.memory.block_size())
                || address < self.memory.base()
                || address
                    .checked_add(len)
                    .is_none_or(|end| end > self.memory.base() + self.memory.size())
            {
                return Response::new(ERROR);
            }
            match kind {
                RequestType::PLUG => {
                    match self.memory.state(address, len).await {
                        Ok(RamState::Unplugged) => {}
                        Ok(_) => return Response::new(ERROR),
                        Err(error) => return self.error(error),
                    }
                    let plugged = match self.memory.plugged_size().await {
                        Ok(size) => size,
                        Err(error) => return self.error(error),
                    };
                    // This check is the admission linearization point relative
                    // to host target changes; the guest may later need to shrink.
                    if plugged
                        .checked_add(len)
                        .is_none_or(|size| size > self.config.policy.lock().requested_size)
                    {
                        return Response::new(NACK);
                    }
                    self.memory.plug(address, len).await.map(|()| None)
                }
                RequestType::UNPLUG => self.memory.unplug(address, len).await.map(|()| None),
                RequestType::STATE => self.memory.state(address, len).await.map(Some),
                _ => return Response::new(ERROR),
            }
        };
        match result {
            Ok(state) => {
                if let Err(error) = self.config.refresh_plugged_size(self.memory.as_ref()).await {
                    return self.error(error);
                }
                let mut response = Response::new(ACK);
                response.state = match state {
                    Some(RamState::Plugged) => State::PLUGGED.0,
                    Some(RamState::Unplugged) => State::UNPLUGGED.0,
                    Some(RamState::Mixed) => State::MIXED.0,
                    None => 0,
                }
                .into();
                response
            }
            Err(error) => self.error(error),
        }
    }

    fn error(&self, error: RamError) -> Response {
        Response::new(match error {
            RamError::Busy => BUSY,
            RamError::InvalidRange | RamError::WrongState => ERROR,
            error @ RamError::Failed(_) => {
                report_failure(&self.config.policy, error);
                ERROR
            }
        })
    }
}

impl AsyncRun<MemQueue> for Worker {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        state: &mut MemQueue,
    ) -> Result<(), Cancelled> {
        loop {
            let Some(work) = stop.until_stopped(state.queue.next()).await? else {
                return Ok(());
            };
            let work = match work {
                Ok(work) => work,
                Err(error) => {
                    tracelimit::error_ratelimited!(%error, "virtio-mem queue failed");
                    self.config.policy.lock().control.request_reset();
                    return Ok(());
                }
            };
            let mut request = Request::default();
            let response = if work.get_payload_length(false) != size_of::<Request>() as u64
                || work.get_payload_length(true) < size_of::<Response>() as u64
            {
                tracelimit::warn_ratelimited!("invalid virtio-mem descriptor lengths");
                Response::new(ERROR)
            } else {
                match work.read(&state.memory, request.as_mut_bytes()) {
                    Ok(_) => self.handle(&request).await,
                    Err(error) => {
                        tracelimit::warn_ratelimited!(%error, "failed to read virtio-mem request");
                        Response::new(ERROR)
                    }
                }
            };
            let written = match work.write(&state.memory, response.as_bytes()) {
                Ok(()) => size_of::<Response>() as u32,
                Err(error) => {
                    tracelimit::warn_ratelimited!(%error, "failed to write virtio-mem response");
                    0
                }
            };
            // Accepted transitions and their completion finish before observing stop.
            state.queue.complete(work, written);
        }
    }
}

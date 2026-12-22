// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

pub mod resolver;

#[cfg(test)]
mod tests;

use anyhow::Context;
use futures::StreamExt;
use guestmem::GuestMemory;
use inspect::InspectMut;
use pal_async::wait::PolledWait;
use std::fs;
use std::sync::Arc;
use task_control::AsyncRun;
use task_control::Cancelled;
use task_control::InspectTaskMut;
use task_control::StopTask;
use task_control::TaskControl;
use virtio::ConfigRevision;
use virtio::DeviceTraits;
use virtio::DeviceTraitsSharedMemory;
use virtio::QueueResources;
use virtio::VirtioDevice;
use virtio::VirtioQueue;
use virtio::VirtioQueueCallbackWork;
use virtio::queue::QueueState;
use virtio::spec::VirtioDeviceFeatures;
use vmcore::vm_task::VmTaskDriver;
use vmcore::vm_task::VmTaskDriverSource;

#[derive(InspectMut)]
pub struct Device {
    driver: VmTaskDriver,
    #[inspect(skip)]
    mappable: sparse_mmap::Mappable,
    #[inspect(skip)]
    padding: Option<sparse_mmap::Mappable>,
    file_len: usize,
    len: usize,
    writable: bool,
    accepted_features: VirtioDeviceFeatures,
    #[inspect(hex)]
    shared_memory_address: Option<u64>,
    #[inspect(mut)]
    worker: TaskControl<PmemWorker, PmemQueue>,
}

impl Device {
    pub fn new(
        driver_source: &VmTaskDriverSource,
        file: fs::File,
        writable: bool,
    ) -> anyhow::Result<Self> {
        // Linux requires PMEM namespaces to satisfy memremap_pages' 2 MB
        // subsection alignment.
        const PMEM_ALIGNMENT: u64 = 0x200000;

        let metadata = file.metadata().context("failed to get metadata")?;
        let file_len = metadata.len();
        anyhow::ensure!(file_len != 0, "persistent memory file must not be empty");
        anyhow::ensure!(
            file_len.is_multiple_of(4096),
            "persistent memory file size must be a multiple of 4 KiB"
        );
        let len = file_len
            .checked_add(PMEM_ALIGNMENT - 1)
            .context("persistent memory file is too large")?
            & !(PMEM_ALIGNMENT - 1);
        let mut mapped_file_len = file_len;
        let padding = if file_len == len {
            None
        } else if writable {
            file.set_len(len)
                .context("failed to align persistent memory file")?;
            mapped_file_len = len;
            None
        } else {
            Some(
                sparse_mmap::alloc_shared_memory(
                    (len - file_len)
                        .try_into()
                        .context("persistent memory padding is too large")?,
                    "virtio-pmem-padding",
                )
                .context("failed to allocate persistent memory padding")?,
            )
        };
        let file_len = mapped_file_len
            .try_into()
            .context("persistent memory file is too large")?;
        let len = len
            .try_into()
            .context("persistent memory region is too large")?;
        let mappable = sparse_mmap::new_mappable_from_file(&file, writable, false)
            .context("failed to create file mapping")?;
        #[cfg(windows)]
        let flush_mapping = if writable {
            let mapping = sparse_mmap::SparseMapping::new(file_len)
                .context("failed to create flush mapping")?;
            mapping
                .map_file(0, file_len, &mappable, 0, true)
                .context("failed to map persistent memory for flushing")?;
            Some(Arc::new(mapping))
        } else {
            None
        };
        Ok(Self {
            driver: driver_source.simple(),
            worker: TaskControl::new(PmemWorker {
                writable,
                file: Arc::new(file),
                #[cfg(windows)]
                file_len,
                #[cfg(windows)]
                flush_mapping,
            }),
            mappable,
            padding,
            file_len,
            len,
            writable,
            accepted_features: VirtioDeviceFeatures::new(),
            shared_memory_address: None,
        })
    }

    fn presented_range(&self) -> PmemConfig {
        let Some(start) = self.shared_memory_address.filter(|_| {
            self.accepted_features.device_specific_low() & (1 << VIRTIO_PMEM_F_SHMEM_REGION) == 0
        }) else {
            return PmemConfig { start: 0, size: 0 };
        };
        PmemConfig {
            start,
            size: self.len as u64,
        }
    }
}

#[repr(C)]
struct PmemConfig {
    start: u64,
    size: u64,
}

impl PmemConfig {
    fn revision(&self) -> ConfigRevision {
        // The size is fixed. A BAR is aligned, so bit zero distinguishes a
        // valid range at GPA zero from the all-zero, unmapped configuration.
        ConfigRevision::new(if self.size == 0 { 0 } else { self.start | 1 })
    }
}

/// The driver can discover the memory range via the shared memory capability.
const VIRTIO_PMEM_F_SHMEM_REGION: u32 = 0;

/// Shared memory region ID used by virtio-pmem for its memory range.
const VIRTIO_PMEM_SHMEM_REGION_ID: u8 = 0;

impl VirtioDevice for Device {
    fn traits(&self) -> DeviceTraits {
        DeviceTraits {
            device_id: virtio::spec::VirtioDeviceType::PMEM,
            device_features: VirtioDeviceFeatures::new()
                .with_device_specific_low(1 << VIRTIO_PMEM_F_SHMEM_REGION)
                .with_ring_event_idx(true)
                .with_ring_indirect_desc(true)
                .with_ring_packed(true),
            max_queues: 1,
            device_register_length: size_of::<PmemConfig>() as u32,
            shared_memory: DeviceTraitsSharedMemory {
                id: VIRTIO_PMEM_SHMEM_REGION_ID,
                size: self.len as u64,
            },
        }
    }

    async fn accept_features(&mut self, features: VirtioDeviceFeatures) -> anyhow::Result<()> {
        self.accepted_features = features;
        Ok(())
    }

    async fn reset(&mut self) {
        if self.worker.has_state() {
            self.worker.remove();
        }
        self.accepted_features = VirtioDeviceFeatures::new();
    }

    fn set_shared_memory_address(&mut self, address: Option<u64>) {
        self.shared_memory_address = address;
    }

    fn config_revision(&self) -> ConfigRevision {
        self.presented_range().revision()
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> ConfigRevision {
        let range = self.presented_range();
        let fields = [range.start.to_le_bytes(), range.size.to_le_bytes()];
        virtio::read_config_bytes(fields.as_flattened(), offset, dst);
        range.revision()
    }

    async fn write_registers_u32(&mut self, _offset: u16, _val: u32) {}

    fn set_shared_memory_region(
        &mut self,
        region: &Arc<dyn guestmem::MappedMemoryRegion>,
    ) -> anyhow::Result<()> {
        region
            .map(0, &self.mappable, 0, self.file_len, self.writable)
            .context("failed to map persistent memory file")?;
        if let Some(padding) = &self.padding {
            region
                .map(
                    self.file_len,
                    padding,
                    0,
                    self.len - self.file_len,
                    self.writable,
                )
                .context("failed to map persistent memory padding")?;
        }

        Ok(())
    }

    async fn configure_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        assert_eq!(idx, 0);

        let queue_event = PolledWait::new(&self.driver, resources.event)
            .context("failed to create polled wait")?;
        let queue = VirtioQueue::new(
            *features,
            resources.params,
            resources.guest_memory.clone(),
            resources.notify,
            queue_event,
            initial_state,
        )
        .context("failed to create virtio queue")?;

        if self.worker.has_state() {
            self.worker.remove();
        }
        self.worker.insert(
            self.driver.clone(),
            "virtio-pmem-queue",
            PmemQueue {
                queue,
                mem: resources.guest_memory,
            },
        );
        Ok(())
    }

    async fn start_queue(&mut self, idx: u16) {
        assert_eq!(idx, 0);
        self.worker.start();
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        assert_eq!(idx, 0);
        if !self.worker.has_state() {
            return None;
        }
        self.worker.stop().await;
        let state = self.worker.state().unwrap().queue.queue_state();
        Some(state)
    }

    fn supports_save_restore(&self) -> bool {
        true
    }
}

#[derive(InspectMut)]
struct PmemWorker {
    writable: bool,
    file: Arc<fs::File>,
    #[cfg(windows)]
    file_len: usize,
    #[cfg(windows)]
    #[inspect(skip)]
    flush_mapping: Option<Arc<sparse_mmap::SparseMapping>>,
}

impl PmemWorker {
    async fn flush(&self) -> anyhow::Result<()> {
        let file = self.file.clone();
        #[cfg(windows)]
        let flush_mapping = self.flush_mapping.clone();
        #[cfg(windows)]
        let file_len = self.file_len;
        blocking::unblock(move || {
            #[cfg(windows)]
            flush_mapping
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("flush mapping was not created"))?
                .flush_view(0, file_len)
                .context("failed to flush mapped persistent memory")?;
            file.sync_all()
                .context("failed to flush persistent memory file")
        })
        .await
    }
}

impl InspectTaskMut<PmemQueue> for PmemWorker {
    fn inspect_mut(&mut self, req: inspect::Request<'_>, state: Option<&mut PmemQueue>) {
        req.respond().merge(self).merge(state);
    }
}

#[derive(InspectMut)]
struct PmemQueue {
    queue: VirtioQueue,
    mem: GuestMemory,
}

impl AsyncRun<PmemQueue> for PmemWorker {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        state: &mut PmemQueue,
    ) -> Result<(), Cancelled> {
        loop {
            let work = stop.until_stopped(state.queue.next()).await?;
            let Some(work) = work else { break };
            match work {
                Ok(work) => {
                    let bytes = process_pmem_request(self, &state.mem, &work).await;
                    state.queue.complete(work, bytes);
                }
                Err(err) => {
                    tracing::error!(error = &err as &dyn std::error::Error, "queue error");
                    break;
                }
            }
        }
        Ok(())
    }
}

async fn process_pmem_request(
    worker: &PmemWorker,
    mem: &GuestMemory,
    work: &VirtioQueueCallbackWork,
) -> u32 {
    let mut req = [0; 4];
    let err = match work.read(mem, &mut req) {
        Ok(_) => match u32::from_le_bytes(req) {
            0 if !worker.writable => {
                // Ignore the request for read-only devices.
                0
            }
            0 => match worker.flush().await {
                Ok(()) => 0,
                Err(err) => {
                    tracing::error!(
                        error = err.as_ref() as &dyn std::error::Error,
                        "flush error"
                    );
                    u32::MAX
                }
            },
            n => {
                tracing::error!(n, "unsupported request");
                u32::MAX
            }
        },
        Err(err) => {
            tracing::error!(error = &err as &dyn std::error::Error, "invalid descriptor");
            u32::MAX
        }
    };
    let _ = work.write(mem, &u32::to_le_bytes(err));
    4
}

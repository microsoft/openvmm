// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::VirtioFs;
use crate::microvm::MAX_FUSE_REQUEST_BYTES;
use crate::microvm::owner::CallerIdentity;
use crate::profile::MicroVmVirtioFsProfile;
use crate::virtio_util::VirtioPayloadReader;
use crate::virtio_util::VirtioPayloadWriter;
use anyhow::Context as _;
use futures::StreamExt;
use guestmem::GuestMemory;
use guestmem::MappedMemoryRegion;
use inspect::InspectMut;
use pal_async::wait::PolledWait;
use parking_lot::Mutex;
use std::io;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use task_control::AsyncRun;
use task_control::Cancelled;
use task_control::StopTask;
use task_control::TaskControl;
use virtio::DeviceTraits;
use virtio::DeviceTraitsSharedMemory;
use virtio::QueueResources;
use virtio::VirtioDevice;
use virtio::VirtioQueue;
use virtio::VirtioQueueCallbackWork;
use virtio::device::saved_state::DeviceStateValidator;
use virtio::queue::QueueState;
use virtio::spec::VirtioDeviceFeatures;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SavedStateBlob;
use vmcore::vm_task::VmTaskDriver;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

/// Default request queue count when the caller does not specify one. Two
/// queues let the guest's FUSE-request hashing send concurrent operations
/// on different inodes to different host workers, which is the whole
/// point of having more than one queue, while keeping the per-device
/// footprint (MSI-X vectors, kernel worker threads, host tasks) modest.
///
/// Callers that know the appropriate concurrency for their environment
/// (e.g., guest vCPU count for an in-VMM device, or host parallelism for
/// a host service like `wsldevicehost`) can set it in
/// [`VirtioFsDeviceOptions::num_request_queues`].
const DEFAULT_NUM_REQUEST_QUEUES: u32 = 2;

/// Upper bound for the request queue count. Past this, virtio-fs's
/// hash-based queue selection has diminishing returns, and each extra queue
/// costs a guest MSI-X vector plus a kernel worker thread.
const MAX_REQUEST_QUEUES: u32 = 8;

/// Static busy-poll duration before arming guest->host kick notifications and
/// sleeping.
const POLL_DURATION: Duration = Duration::from_micros(100);

/// PCI configuration space values for virtio-fs devices.
#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout)]
pub(crate) struct VirtioFsDeviceConfig {
    pub(crate) tag: [u8; 36],
    pub(crate) num_request_queues: u32,
}

/// Optional configuration for a [`VirtioFsDevice`].
#[derive(Default)]
pub struct VirtioFsDeviceOptions {
    /// Shared-memory size exposed by the device.
    pub shared_memory_size: u64,
    /// Callback invoked when a guest corrupts a FUSE request.
    pub notify_corruption: Option<Arc<dyn Fn() + Sync + Send>>,
    /// Number of FUSE request queues. Defaults to two and is clamped to the
    /// device-supported range.
    pub num_request_queues: Option<u32>,
}

/// A virtio-fs PCI device.
#[derive(InspectMut)]
pub struct VirtioFsDevice {
    task_name: Box<str>,
    /// The driver for each queue, indexed by queue number. Each queue has its
    /// own worker, so requests on different queues are served concurrently.
    #[inspect(iter_by_index)]
    drivers: Vec<VmTaskDriver>,
    #[inspect(skip)]
    pub(crate) config: VirtioFsDeviceConfig,
    #[inspect(skip)]
    pub(crate) fs: Arc<fuse::Session>,
    #[inspect(skip)]
    pub(crate) workers: Vec<TaskControl<VirtioFsWorker, VirtioFsQueue>>,
    shmem_size: u64,
    #[inspect(skip)]
    shared_memory_region: Option<Arc<dyn MappedMemoryRegion>>,
    #[inspect(skip)]
    notify_corruption: Arc<dyn Fn() + Sync + Send>,
    num_request_queues: u32,
    #[inspect(skip)]
    pub(crate) microvm_attachment_id: Option<String>,
    #[inspect(skip)]
    pub(crate) microvm_profile: Option<MicroVmVirtioFsProfile>,
    #[inspect(skip)]
    pub(crate) stateful_fs: Option<VirtioFs>,
    /// Set when requests run as their guest callers.
    #[inspect(skip)]
    pub(crate) caller_identity: Option<CallerIdentity>,
    #[inspect(skip)]
    pub(crate) admission: Arc<RequestAdmission>,
    #[inspect(skip)]
    pub(crate) save_error: Option<anyhow::Error>,
}

struct AdmissionState {
    accepting: bool,
    in_flight: u32,
}

pub(crate) struct RequestAdmission {
    state: Mutex<AdmissionState>,
    /// Notified when admission reopens.
    reopened: event_listener::Event,
}

struct RequestGuard {
    admission: Arc<RequestAdmission>,
}

impl RequestAdmission {
    fn new() -> Self {
        Self {
            state: Mutex::new(AdmissionState {
                accepting: true,
                in_flight: 0,
            }),
            reopened: event_listener::Event::new(),
        }
    }

    /// Admits one request, waiting while admission is closed for
    /// [`Self::resume`] to reopen it. Returns `None` if the in-flight count
    /// would overflow.
    ///
    /// Dropping the future cancels the wait and leaves nothing registered.
    async fn accept(self: &Arc<Self>) -> Option<RequestGuard> {
        loop {
            let reopened = {
                let mut state = self.state.lock();
                if state.accepting {
                    state.in_flight = state.in_flight.checked_add(1)?;
                    return Some(RequestGuard {
                        admission: Arc::clone(self),
                    });
                }
                // Listen before releasing the lock, so that no resume between
                // the check and the wait goes unnoticed.
                self.reopened.listen()
            };
            reopened.await;
        }
    }

    pub(crate) fn quiesce(&self) {
        let mut state = self.state.lock();
        state.accepting = false;
    }

    /// Reopens admission and wakes the requests that wait for it.
    pub(crate) fn resume(&self) {
        self.state.lock().accepting = true;
        self.reopened.notify(usize::MAX);
    }

    pub(crate) fn verify_drained(&self) -> anyhow::Result<()> {
        let state = self.state.lock();
        anyhow::ensure!(
            !state.accepting,
            "virtio-fs save was not preceded by input quiesce"
        );
        anyhow::ensure!(
            state.in_flight == 0,
            "virtio-fs has {} unrepresented in-flight request(s)",
            state.in_flight
        );
        Ok(())
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        let mut state = self.admission.state.lock();
        state.in_flight = state.in_flight.saturating_sub(1);
    }
}

impl VirtioFsDevice {
    /// Creates a new `VirtioFsDevice` with the specified mount tag and options.
    pub fn new<Fs>(
        driver_source: &VmTaskDriverSource,
        tag: &str,
        fs: Fs,
        options: VirtioFsDeviceOptions,
    ) -> Self
    where
        Fs: 'static + fuse::Fuse + Send + Sync,
    {
        let num_request_queues = options
            .num_request_queues
            .unwrap_or(DEFAULT_NUM_REQUEST_QUEUES)
            .clamp(1, MAX_REQUEST_QUEUES);
        let mut config = VirtioFsDeviceConfig {
            tag: [0; 36],
            num_request_queues,
        };

        let notify_corruption = if let Some(notify) = options.notify_corruption {
            notify
        } else {
            Arc::new(|| {})
        };

        // Copy the tag into the config space (truncate it for now if too long).
        let length = std::cmp::min(tag.len(), config.tag.len());
        config.tag[..length].copy_from_slice(&tag.as_bytes()[..length]);

        let task_name = format!("virtiofs-{}", tag);
        // One worker per queue, counting the high-priority queue.
        let drivers = (0..1 + num_request_queues)
            .map(|index| {
                driver_source
                    .builder()
                    .target_vp(index)
                    .build(format!("{task_name}-{index}"))
            })
            .collect();

        Self {
            task_name: task_name.into(),
            drivers,
            config,
            fs: Arc::new(fuse::Session::new(fs)),
            workers: Vec::new(),
            shmem_size: options.shared_memory_size,
            shared_memory_region: None,
            notify_corruption,
            num_request_queues,
            microvm_attachment_id: None,
            microvm_profile: None,
            stateful_fs: None,
            caller_identity: None,
            admission: Arc::new(RequestAdmission::new()),
            save_error: None,
        }
    }
}

impl VirtioDevice for VirtioFsDevice {
    fn traits(&self) -> DeviceTraits {
        DeviceTraits {
            device_id: virtio::spec::VirtioDeviceType::FS,
            device_features: crate::microvm::device::device_features(self),
            max_queues: 1 + self.num_request_queues as u16,
            device_register_length: self.config.as_bytes().len() as u32,
            shared_memory: DeviceTraitsSharedMemory {
                id: 0,
                size: self.shmem_size,
            },
        }
    }

    fn supports_accelerated_doorbells(&self) -> bool {
        crate::microvm::device::supports_accelerated_doorbells(self)
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> virtio::ConfigRevision {
        virtio::read_config_bytes(self.config.as_bytes(), offset, dst);
        virtio::ConfigRevision::FIXED
    }

    async fn write_registers_u32(&mut self, offset: u16, val: u32) {
        tracelimit::warn_ratelimited!(offset, val, "[virtiofs] Unknown write",);
    }

    fn set_shared_memory_region(
        &mut self,
        region: &Arc<dyn MappedMemoryRegion>,
    ) -> anyhow::Result<()> {
        crate::microvm::device::validate_shared_memory(self)?;
        self.shared_memory_region = Some(region.clone());
        Ok(())
    }

    async fn start_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        crate::microvm::device::validate_queue_features(self, features)?;
        let mut tc = TaskControl::new(VirtioFsWorker {
            fs: self.fs.clone(),
            shared_memory_region: self.shared_memory_region.clone(),
            shared_memory_size: self.shmem_size,
            notify_corruption: self.notify_corruption.clone(),
            admission: Arc::clone(&self.admission),
            caller_identity: self.caller_identity,
        });

        let driver = self
            .drivers
            .get(idx as usize)
            .context("virtio-fs queue index out of range")?
            .clone();
        let queue_event =
            PolledWait::new(&driver, resources.event).context("failed to create polled wait")?;
        let queue = VirtioQueue::new(
            *features,
            resources.params,
            resources.guest_memory.clone(),
            resources.notify,
            queue_event,
            initial_state,
        )
        .context("failed to create virtio queue")?;

        tc.insert(
            driver,
            &*self.task_name,
            VirtioFsQueue {
                queue,
                mem: resources.guest_memory,
            },
        );
        tc.start();

        let idx = idx as usize;
        if idx >= self.workers.len() {
            self.workers.resize_with(idx + 1, || {
                TaskControl::new(VirtioFsWorker {
                    fs: self.fs.clone(),
                    shared_memory_region: None,
                    shared_memory_size: 0,
                    notify_corruption: self.notify_corruption.clone(),
                    admission: Arc::clone(&self.admission),
                    caller_identity: self.caller_identity,
                })
            });
        }
        self.workers[idx] = tc;
        Ok(())
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        let idx = idx as usize;
        if idx >= self.workers.len() || !self.workers[idx].has_state() {
            return None;
        }
        self.workers[idx].stop().await;
        let state = self.workers[idx].remove().queue.queue_state();
        Some(state)
    }

    async fn reset(&mut self) {
        self.workers.clear();
        crate::microvm::device::reset(self);
        if let Some(region) = &self.shared_memory_region {
            if let Err(e) = region.unmap(0, self.shmem_size as usize) {
                tracing::error!(
                    error = &e as &dyn std::error::Error,
                    "failed to unmap DAX region on reset"
                );
            }
        }
        self.shared_memory_region = None;
        self.fs.destroy();
    }

    async fn quiesce_input(&mut self) -> anyhow::Result<()> {
        crate::microvm::device::quiesce_input(self);
        Ok(())
    }

    async fn resume_input(&mut self) -> anyhow::Result<()> {
        crate::microvm::device::resume_input(self);
        Ok(())
    }

    fn supports_save_restore(&self) -> bool {
        crate::microvm::device::supports_save_restore(self)
    }

    fn save_device(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
        crate::microvm::device::save_device(self)
    }

    fn restore_device(&mut self, state: Option<SavedStateBlob>) -> Result<(), RestoreError> {
        crate::microvm::device::restore_device(self, state)
    }

    fn device_state_validator(&self) -> DeviceStateValidator {
        crate::microvm::device::device_state_validator(self)
    }
}

pub(crate) struct VirtioFsWorker {
    fs: Arc<fuse::Session>,
    shared_memory_region: Option<Arc<dyn MappedMemoryRegion>>,
    shared_memory_size: u64,
    notify_corruption: Arc<dyn Fn() + Sync + Send>,
    admission: Arc<RequestAdmission>,
    caller_identity: Option<CallerIdentity>,
}

pub(crate) struct VirtioFsQueue {
    queue: VirtioQueue,
    mem: GuestMemory,
}

impl AsyncRun<VirtioFsQueue> for VirtioFsWorker {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        state: &mut VirtioFsQueue,
    ) -> Result<(), Cancelled> {
        let check = stop.check_handle()?;
        loop {
            check.check()?;
            // Admission must precede next_work(): after save closes the
            // gate, an unowned descriptor must remain on the virtqueue rather
            // than being dequeued and falsely completed with an empty reply.
            // While the gate is closed, wait for it to reopen rather than
            // end: a restore starts the queues behind its post-restore input
            // gate, and a worker that ended would not run again when input
            // resumes.
            let Some(request_guard) = stop.until_stopped(self.admission.accept()).await? else {
                break;
            };
            let work = next_work(stop, &check, &mut state.queue).await?;
            let Some(work) = work else { break };
            match work {
                Ok(work) => {
                    let bytes = process_virtiofs_request(self, &state.mem, &work, request_guard);
                    state.queue.complete(work, bytes);
                }
                Err(err) => {
                    tracelimit::error_ratelimited!(
                        error = &err as &dyn std::error::Error,
                        "Failed processing queue"
                    );
                    break;
                }
            }
        }
        Ok(())
    }
}

async fn next_work(
    stop: &mut StopTask<'_>,
    check: &task_control::StopCheck<'_>,
    queue: &mut VirtioQueue,
) -> Result<Option<io::Result<VirtioQueueCallbackWork>>, Cancelled> {
    if let Some(work) = queue.try_next().transpose() {
        return Ok(Some(work));
    }

    // Briefly poll the ring without arming guest->host kicks so bursts on
    // dedicated queue workers don't bounce into epoll_wait/IOCP on every op.
    let deadline = Instant::now() + POLL_DURATION;
    loop {
        check.check()?;
        if let Some(work) = queue.try_next().transpose() {
            return Ok(Some(work));
        }
        if Instant::now() >= deadline {
            break;
        }
        std::hint::spin_loop();
    }

    stop.until_stopped(queue.next()).await
}

fn process_virtiofs_request(
    worker: &VirtioFsWorker,
    mem: &GuestMemory,
    work: &VirtioQueueCallbackWork,
    _request_guard: RequestGuard,
) -> u32 {
    let readable_len = work.get_payload_length(false) as usize;
    if readable_len > MAX_FUSE_REQUEST_BYTES {
        tracelimit::error_ratelimited!(
            readable_len,
            max_request_bytes = MAX_FUSE_REQUEST_BYTES,
            "virtio-fs request exceeds the fixed maximum size"
        );
        (worker.notify_corruption)();
        return 0;
    }

    // Parse the request.
    let reader = VirtioPayloadReader::new(mem, work);
    let request = match fuse::Request::new(reader) {
        Ok(request) => request,
        Err(e) => {
            tracelimit::error_ratelimited!(
                error = &e as &dyn std::error::Error,
                "[virtiofs] Invalid FUSE message, error"
            );
            // Often this will result in the guest failing the device as there is no response to a request.
            (worker.notify_corruption)();
            // This only happens if even the header couldn't be parsed, so there's no way
            // to send an error reply since the request's unique ID isn't known.
            return 0;
        }
    };

    // Dispatch to the file system. The sender writes the reply into guest
    // memory but does not complete the descriptor—completion happens once,
    // after dispatch returns. For FUSE no-reply operations (Forget,
    // BatchForget, Destroy), send() is never called and bytes_written
    // stays 0.
    let mut sender = VirtioReplySender {
        work,
        mem,
        bytes_written: 0,
    };
    let mapper = worker
        .shared_memory_region
        .as_ref()
        .map(|shared_memory_region| VirtioMapper {
            region: shared_memory_region.as_ref(),
            size: worker.shared_memory_size,
        });
    crate::microvm::owner::dispatch(
        worker.caller_identity.as_ref(),
        &worker.fs,
        request,
        &mut sender,
        mapper.as_ref().map(|x| x as &dyn fuse::Mapper),
    );
    sender.bytes_written
}
/// An implementation of `ReplySender` for virtio payload.
///
/// Writes the FUSE reply into guest memory and records the byte count.
/// Does not complete the descriptor—the caller is responsible for that.
struct VirtioReplySender<'a> {
    work: &'a VirtioQueueCallbackWork,
    mem: &'a GuestMemory,
    bytes_written: u32,
}

impl fuse::ReplySender for VirtioReplySender<'_> {
    fn send(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<()> {
        let mut writer = VirtioPayloadWriter::new(self.mem, self.work);
        let mut size: usize = 0;

        // Write all the slices to the payload buffers.
        // N.B. write_vectored isn't used because it isn't guaranteed to write all the data.
        for buf in bufs {
            writer.write_all(buf)?;
            size = size
                .checked_add(buf.len())
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        }

        self.bytes_written = size
            .try_into()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        Ok(())
    }
}

struct VirtioMapper<'a> {
    region: &'a dyn MappedMemoryRegion,
    size: u64,
}

impl fuse::Mapper for VirtioMapper<'_> {
    fn map(
        &self,
        offset: u64,
        file: fuse::FileRef<'_>,
        file_offset: u64,
        len: u64,
        writable: bool,
    ) -> lx::Result<()> {
        let offset = offset.try_into().map_err(|_| lx::Error::EINVAL)?;
        let len = len.try_into().map_err(|_| lx::Error::EINVAL)?;
        self.region.map(offset, &file, file_offset, len, writable)?;
        Ok(())
    }

    fn unmap(&self, offset: u64, len: u64) -> lx::Result<()> {
        let offset = offset.try_into().map_err(|_| lx::Error::EINVAL)?;
        let len = len.try_into().map_err(|_| lx::Error::EINVAL)?;
        self.region.unmap(offset, len)?;
        Ok(())
    }

    fn clear(&self) {
        let result = self.region.unmap(0, self.size as usize);
        if let Err(result) = result {
            tracing::error!(
                error = &result as &dyn std::error::Error,
                "Failed to unmap shared memory"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VirtioFs;
    use futures::FutureExt;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use std::pin::pin;
    use test_with_tracing::test;
    use vmcore::vm_task::SingleDriverBackend;

    fn make_device(
        driver: &DefaultDriver,
        num_request_queues: Option<u32>,
    ) -> (VirtioFsDevice, tempfile::TempDir) {
        let tmpdir = tempfile::tempdir().unwrap();
        let fs = VirtioFs::new(tmpdir.path(), None).unwrap();
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
        let device = VirtioFsDevice::new(
            &driver_source,
            "testfs",
            fs,
            VirtioFsDeviceOptions {
                num_request_queues,
                ..Default::default()
            },
        );
        (device, tmpdir)
    }

    #[async_test]
    async fn new_uses_default_num_request_queues(driver: DefaultDriver) {
        let (device, _tmp) = make_device(&driver, None);
        assert_eq!(device.num_request_queues, DEFAULT_NUM_REQUEST_QUEUES);
        assert_eq!(device.config.num_request_queues, DEFAULT_NUM_REQUEST_QUEUES);
        assert_eq!(
            device.traits().max_queues,
            1 + DEFAULT_NUM_REQUEST_QUEUES as u16
        );
        assert!(device.supports_accelerated_doorbells());
    }

    #[async_test]
    async fn with_num_request_queues_clamps_above_max(driver: DefaultDriver) {
        let (device, _tmp) = make_device(&driver, Some(1000));
        assert_eq!(device.num_request_queues, MAX_REQUEST_QUEUES);
        assert_eq!(device.config.num_request_queues, MAX_REQUEST_QUEUES);
        assert_eq!(device.traits().max_queues, 1 + MAX_REQUEST_QUEUES as u16);
    }

    #[async_test]
    async fn with_num_request_queues_clamps_below_one(driver: DefaultDriver) {
        // A request for zero queues must be clamped up to one so the device
        // always exposes at least one request virtqueue.
        let (device, _tmp) = make_device(&driver, Some(0));
        assert_eq!(device.num_request_queues, 1);
        assert_eq!(device.config.num_request_queues, 1);
        // 1 hiprio queue + 1 request queue.
        assert_eq!(device.traits().max_queues, 2);
    }

    #[async_test]
    async fn with_num_request_queues_accepts_value_in_range(driver: DefaultDriver) {
        let (device, _tmp) = make_device(&driver, Some(3));
        assert_eq!(device.num_request_queues, 3);
        assert_eq!(device.config.num_request_queues, 3);
        assert_eq!(device.traits().max_queues, 4);
    }

    #[test]
    fn closed_admission_admits_nothing_and_drains_once_requests_complete() {
        let admission = Arc::new(RequestAdmission::new());
        let request = admission.accept().now_or_never().flatten().unwrap();
        admission.quiesce();
        assert!(admission.accept().now_or_never().is_none());
        assert!(admission.verify_drained().is_err());

        drop(request);
        admission.verify_drained().unwrap();
    }

    #[test]
    fn resume_admits_a_waiting_request_and_a_dropped_wait_stays_unregistered() {
        let admission = Arc::new(RequestAdmission::new());
        admission.quiesce();

        // A queue that stops while it waits drops its wait.
        assert!(admission.accept().now_or_never().is_none());
        assert_eq!(admission.reopened.total_listeners(), 0);

        let mut waiting = pin!(admission.accept());
        assert!(waiting.as_mut().now_or_never().is_none());
        assert_eq!(admission.reopened.total_listeners(), 1);
        admission.resume();
        assert!(waiting.now_or_never().flatten().is_some());
        assert_eq!(admission.reopened.total_listeners(), 0);
    }
}

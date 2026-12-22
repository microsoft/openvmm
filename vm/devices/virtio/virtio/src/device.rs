// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Per-queue virtio device trait (`VirtioDevice`) and object-safe wrapper
//! (`DynVirtioDevice`).

use crate::DEFAULT_QUEUE_SIZE;
use crate::DeviceTraits;
use crate::QueueResources;
use crate::queue::QueueState;
use crate::spec::VirtioDeviceFeatures;
use guestmem::MappedMemoryRegion;
use inspect::InspectMut;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// An equality token for a device's guest-visible configuration, not an ordered
/// counter. The default token denotes fixed configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigRevision(Option<u64>);

impl ConfigRevision {
    /// The device never presents versioned configuration.
    pub const FIXED: Self = Self(None);

    /// Create a versioned token from a device-defined value.
    pub const fn new(value: u64) -> Self {
        Self(Some(value))
    }

    /// Whether this token denotes fixed configuration.
    pub const fn is_fixed(self) -> bool {
        self.0.is_none()
    }
}

/// Copy a device configuration range, returning zero for bytes past its end.
pub fn read_config_bytes(image: &[u8], offset: u16, dst: &mut [u8]) {
    let bytes = image.get(usize::from(offset)..).unwrap_or_default();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
    dst[n..].fill(0);
}

/// Per-queue virtio device trait. Ergonomic async fn — not object-safe.
///
/// Devices implement this trait. The blanket impl converts any
/// `VirtioDevice` into a `DynVirtioDevice` for use behind `Box<dyn>`.
pub trait VirtioDevice: InspectMut + Send {
    /// Accept the driver's final feature selection before FEATURES_OK is
    /// acknowledged, independently of queue startup. On rejection leave the
    /// device in its pre-negotiation state. Reset clears accepted features.
    fn accept_features(
        &mut self,
        _features: VirtioDeviceFeatures,
    ) -> impl Future<Output = anyhow::Result<()>> + Send {
        async { Ok(()) }
    }

    /// The active guest address of the shared memory region changed. This is
    /// ordered with config accesses; a virtio status reset does not move a BAR.
    fn set_shared_memory_address(&mut self, _address: Option<u64>) {}

    /// Sample the revision of the current configuration without
    /// reading registers. Equal revisions must describe identical configuration
    /// bytes. Devices whose configuration can change must always return a
    /// versioned token, even before the first change. Revisions are local to
    /// this attachment; after restore, the transport advances generation on
    /// the first versioned config read without requesting a notification.
    fn config_revision(&self) -> ConfigRevision {
        ConfigRevision::FIXED
    }

    /// Read a range from one configuration publication and return its revision.
    /// The bytes and token must come from the same snapshot, using the same
    /// token as [`Self::config_revision`] for that snapshot. Devices with
    /// changing configuration must override both methods.
    fn read_config(
        &mut self,
        _offset: u16,
        dst: &mut [u8],
    ) -> impl Future<Output = ConfigRevision> + Send {
        async move {
            dst.fill(0);
            ConfigRevision::FIXED
        }
    }

    /// Device identity and capabilities.
    fn traits(&self) -> DeviceTraits;

    /// The queue size for the given queue index.
    ///
    /// This is the initial value the transport advertises to the guest
    /// (e.g. via `QUEUE_NUM_MAX` on MMIO, or `QUEUE_SIZE` on PCI). The
    /// transport does not enforce this as a per-device cap; the only hard
    /// limit is [`crate::MAX_QUEUE_SIZE`].
    ///
    /// Must be a power of two, >0, and ≤ [`crate::MAX_QUEUE_SIZE`]. The
    /// transport validates these invariants at construction time.
    ///
    /// `queue_index` must be less than `traits().max_queues`. The caller
    /// is responsible for bounds checking; implementations may panic on
    /// out-of-range indices.
    ///
    /// Override to provide per-device or per-queue sizes. The default
    /// returns [`DEFAULT_QUEUE_SIZE`] (256).
    fn queue_size(&self, _queue_index: u16) -> u16 {
        DEFAULT_QUEUE_SIZE
    }

    /// Write device-specific config registers.
    fn write_registers_u32(&mut self, offset: u16, val: u32) -> impl Future<Output = ()> + Send;

    /// Provide the shared memory region to the device.
    ///
    /// Called before `configure_queue` when the device advertises a shared
    /// memory region (e.g., virtio-pmem, virtio-fs with DAX). Corresponds
    /// to `VHOST_USER_GET_SHARED_MEMORY_REGIONS` in the vhost-user protocol.
    ///
    /// Default: no-op.
    fn set_shared_memory_region(
        &mut self,
        _region: &Arc<dyn MappedMemoryRegion>,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    /// Configure a stopped queue without processing guest requests.
    ///
    /// Called during guest enable, restore, or vhost-user queue configuration.
    /// Acquire resources and validate restored progress here, so configuration
    /// errors are reported before a later VM resume.
    ///
    /// `idx` is in `0..DeviceTraits::max_queues`. The caller will never
    /// pass an index outside that range.
    ///
    /// `initial_state` provides restored queue indices for save/restore
    /// or vhost-user `SET_VRING_BASE`. If `None`, the queue starts fresh
    /// (indices at 0).
    fn configure_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;

    /// Activate a configured queue without allocating or rebuilding it.
    ///
    /// Backend activation failures are runtime device failures, reported through
    /// device control rather than VM resume.
    fn start_queue(&mut self, _idx: u16) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// Pause all queues while retaining work for whole-device resume.
    ///
    /// Unlike a per-queue stop for reconfiguration, this need not release
    /// backend ownership of accepted work. Devices with shared workers may
    /// override this to retain their backend queues as well.
    fn pause_queues(&mut self) -> impl Future<Output = Vec<Option<QueueState>>> + Send {
        async {
            let mut states = Vec::new();
            for idx in 0..self.traits().max_queues {
                states.push(self.stop_queue(idx).await);
            }
            states
        }
    }

    /// Stop a single queue and return its state.
    ///
    /// `idx` is in `0..DeviceTraits::max_queues`. The caller will never
    /// pass an index outside that range.
    ///
    /// Returns the queue's `QueueState` on completion, or `None` if the
    /// queue has no progress to report. The caller configures it again before
    /// starting after a per-queue stop. Replacement must preserve other queues'
    /// configuration. Whole-device pause/resume uses [`Self::pause_queues`].
    /// Reset releases retained configuration.
    ///
    /// This must be idempotent, including for configured queues that have not
    /// yet started. An unconfigured queue returns `None`. Transports rely on
    /// this during reset/disable by iterating all queue indices.
    fn stop_queue(&mut self, idx: u16) -> impl Future<Output = Option<QueueState>> + Send;

    /// Start device activity that does not depend on enabled queues.
    ///
    /// Called when the transport activates or resumes the device, even if it
    /// starts no queues. Repeated calls must be harmless.
    fn start_device(&mut self) {}

    /// Quiesce device activity before stopping queues or resetting the device.
    ///
    /// May be called on an already stopped device or before the first start.
    fn stop_device(&mut self) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// Reset device-internal state to initial values.
    ///
    /// Called after all queues have been stopped on guest-initiated reset.
    /// Default: no-op.
    fn reset(&mut self) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// Whether the device supports save/restore.
    ///
    /// Devices that return `false` will cause the transport's `save()` to
    /// fail with `SaveError::NotSupported`. Devices with host-side session
    /// state that cannot be serialized (e.g., virtio-9p, virtiofs) should
    /// leave this as `false`.
    /// A device opting in must quiesce config producers for the stopped
    /// snapshot and restore its guest-visible data before resuming.
    fn supports_save_restore(&self) -> bool {
        false
    }
}

/// Object-safe wrapper for [`VirtioDevice`].
///
/// Uses boxed futures instead of `async fn` for object safety. The blanket
/// impl converts any `T: VirtioDevice` into a `DynVirtioDevice`.
///
/// The device task, backend server, and resolver hold `Box<dyn DynVirtioDevice>`.
pub trait DynVirtioDevice: InspectMut + Send {
    fn accept_features(
        &mut self,
        features: VirtioDeviceFeatures,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + '_>>;
    fn set_shared_memory_address(&mut self, address: Option<u64>);
    fn config_revision(&self) -> ConfigRevision;

    fn read_config<'a>(
        &'a mut self,
        offset: u16,
        dst: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = ConfigRevision> + Send + 'a>>;

    /// Device identity and capabilities.
    fn traits(&self) -> DeviceTraits;

    /// The queue size for the given queue index.
    fn queue_size(&self, queue_index: u16) -> u16;

    /// Write device-specific config registers.
    fn write_registers_u32(
        &mut self,
        offset: u16,
        val: u32,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Provide the shared memory region to the device.
    fn set_shared_memory_region(
        &mut self,
        region: &Arc<dyn MappedMemoryRegion>,
    ) -> anyhow::Result<()>;

    /// Configure a stopped queue.
    fn configure_queue<'a>(
        &'a mut self,
        idx: u16,
        resources: QueueResources,
        features: &'a VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>>;

    /// Activate a configured queue.
    fn start_queue(&mut self, idx: u16) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Pause the whole device, retaining accepted work for resume.
    fn pause_queues(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Vec<Option<QueueState>>> + Send + '_>>;

    /// Stop a single queue and return its state.
    fn stop_queue(
        &mut self,
        idx: u16,
    ) -> Pin<Box<dyn Future<Output = Option<QueueState>> + Send + '_>>;

    /// Start device activity that does not depend on enabled queues.
    fn start_device(&mut self);

    /// Quiesce device activity before stopping queues or resetting the device.
    fn stop_device(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Reset device-internal state.
    fn reset(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Whether the device supports save/restore.
    fn supports_save_restore(&self) -> bool;
}

impl<T: VirtioDevice> DynVirtioDevice for T {
    fn accept_features(
        &mut self,
        features: VirtioDeviceFeatures,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + '_>> {
        Box::pin(VirtioDevice::accept_features(self, features))
    }

    fn set_shared_memory_address(&mut self, address: Option<u64>) {
        VirtioDevice::set_shared_memory_address(self, address)
    }

    fn config_revision(&self) -> ConfigRevision {
        VirtioDevice::config_revision(self)
    }

    fn read_config<'a>(
        &'a mut self,
        offset: u16,
        dst: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = ConfigRevision> + Send + 'a>> {
        Box::pin(VirtioDevice::read_config(self, offset, dst))
    }

    fn traits(&self) -> DeviceTraits {
        VirtioDevice::traits(self)
    }

    fn queue_size(&self, queue_index: u16) -> u16 {
        VirtioDevice::queue_size(self, queue_index)
    }

    fn write_registers_u32(
        &mut self,
        offset: u16,
        val: u32,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(VirtioDevice::write_registers_u32(self, offset, val))
    }

    fn set_shared_memory_region(
        &mut self,
        region: &Arc<dyn MappedMemoryRegion>,
    ) -> anyhow::Result<()> {
        VirtioDevice::set_shared_memory_region(self, region)
    }

    fn configure_queue<'a>(
        &'a mut self,
        idx: u16,
        resources: QueueResources,
        features: &'a VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(VirtioDevice::configure_queue(
            self,
            idx,
            resources,
            features,
            initial_state,
        ))
    }

    fn stop_queue(
        &mut self,
        idx: u16,
    ) -> Pin<Box<dyn Future<Output = Option<QueueState>> + Send + '_>> {
        Box::pin(VirtioDevice::stop_queue(self, idx))
    }

    fn start_device(&mut self) {
        VirtioDevice::start_device(self);
    }

    fn stop_device(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(VirtioDevice::stop_device(self))
    }

    fn start_queue(&mut self, idx: u16) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(VirtioDevice::start_queue(self, idx))
    }

    fn pause_queues(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Vec<Option<QueueState>>> + Send + '_>> {
        Box::pin(VirtioDevice::pause_queues(self))
    }

    fn reset(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(VirtioDevice::reset(self))
    }

    fn supports_save_restore(&self) -> bool {
        VirtioDevice::supports_save_restore(self)
    }
}

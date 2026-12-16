// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use inspect::InspectMut;
use task_control::{AsyncRun, InspectTaskMut, TaskControl};
use vmbus_channel::bus::OpenRequest;
use vmbus_channel::channel::{
    DeviceResources, RestoreControl, SaveRestoreVmbusDevice, VmbusDevice,
};
use vmbus_channel::gpadl_ring::gpadl_channel;
use vmcore::save_restore::{RestoreError, SaveError, SavedStateBlob};
use vmcore::vm_task::VmTaskDriver;

/// VMBus lifecycle adapter. Device-wide RAM state survives a closed channel.
#[derive(InspectMut)]
pub struct DynamicMemoryDevice {
    driver: VmTaskDriver,
    #[inspect(skip)]
    resources: DeviceResources,
    #[inspect(flatten, mut)]
    worker: TaskControl<Device, Channel>,
    running: bool,
}

impl DynamicMemoryDevice {
    pub fn new(driver: VmTaskDriver, device: Device) -> Self {
        Self {
            driver,
            resources: Default::default(),
            worker: TaskControl::new(device),
            running: false,
        }
    }

    fn build_channel(
        &mut self,
        request: &OpenRequest,
    ) -> anyhow::Result<RawAsyncChannel<GpadlRingMem>> {
        self.driver
            .retarget_vp(request.open_data.target_vp.unwrap_or_default());
        Ok(gpadl_channel(&self.driver, &self.resources, request, 0)?)
    }

    fn insert(&mut self, channel: Channel) {
        self.worker.insert(&self.driver, "dynamic-memory", channel);
    }
}

impl AsyncRun<Channel> for Device {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        channel: &mut Channel,
    ) -> Result<(), Cancelled> {
        Device::run(self, stop, channel).await
    }
}

impl InspectTaskMut<Channel> for Device {
    fn inspect_mut(&mut self, req: inspect::Request<'_>, channel: Option<&mut Channel>) {
        self.inspect(req, channel);
    }
}

#[async_trait]
impl VmbusDevice for DynamicMemoryDevice {
    fn offer(&self) -> OfferParams {
        OfferParams {
            interface_name: "dynamic-memory".into(),
            interface_id: guid::guid!("525074dc-8985-46e2-8057-a307dc18a502"),
            instance_id: guid::guid!("00000000-0000-0000-0000-000000000000"),
            ..Default::default()
        }
    }

    fn install(&mut self, resources: DeviceResources) {
        self.resources = resources;
    }

    async fn open(
        &mut self,
        _channel_idx: u16,
        request: &OpenRequest,
    ) -> Result<(), ChannelOpenError> {
        let channel = self.build_channel(request)?;
        let memory = self.resources.offer_resources.guest_memory(request).clone();
        let channel = self.worker.task_mut().open(channel, memory)?;
        self.insert(channel);
        self.worker.start();
        Ok(())
    }

    async fn close(&mut self, _channel_idx: u16) {
        self.worker.stop().await;
        self.worker.remove();
        self.worker.task_mut().close().await;
    }

    async fn retarget_vp(&mut self, _channel_idx: u16, target_vp: u32) {
        self.driver.retarget_vp(target_vp);
    }

    fn start(&mut self) {
        assert!(!self.running);
        self.worker.start();
        self.running = true;
    }

    async fn stop(&mut self) {
        assert!(self.running);
        self.worker.stop().await;
        self.running = false;
    }

    fn supports_save_restore(&mut self) -> Option<&mut dyn SaveRestoreVmbusDevice> {
        Some(self)
    }
}

#[async_trait]
impl SaveRestoreVmbusDevice for DynamicMemoryDevice {
    async fn save(&mut self) -> Result<SavedStateBlob, SaveError> {
        assert!(!self.running);
        let (device, channel) = self.worker.get_mut();
        Ok(SavedStateBlob::new(device.save_state(channel.is_some())?))
    }

    async fn restore(
        &mut self,
        mut control: RestoreControl<'_>,
        state: SavedStateBlob,
    ) -> Result<(), RestoreError> {
        assert!(!self.running);
        let (open, state) = self
            .worker
            .task_mut()
            .restore_state(state.parse()?)
            .map_err(RestoreError::InvalidSavedState)?;
        self.worker
            .task_mut()
            .validate_backing(&state)
            .await
            .map_err(RestoreError::InvalidSavedState)?;
        let requests = control.restore(&[open]).await?;
        let channel = match &requests[0] {
            Some(request) => Some(Channel {
                pipe: MessagePipe::new_raw(
                    self.build_channel(request).map_err(RestoreError::Other)?,
                )
                .map_err(|error| RestoreError::Other(error.into()))?,
                buffer: vec![0; MAX_MESSAGE],
            }),
            None => None,
        };
        *self.worker.task_mut().shared.lock() = state;
        if let Some(channel) = channel {
            self.insert(channel);
        }
        Ok(())
    }
}

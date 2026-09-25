// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Saved-state tests: a device built for save and restore requires an endpoint
//! whose queues support quiesce, stopping the queues rewinds unused RX
//! descriptors, partial queue lifecycles are saved and validated, and an
//! inactive transport restores the device-private state before any queue
//! starts.

use super::MockEndpoint;
use super::QUEUE_SIZE;
use super::RX_AVAIL_ADDR;
use super::RX_DESC_ADDR;
use super::RX_USED_ADDR;
use super::TX_AVAIL_ADDR;
use super::TX_DESC_ADDR;
use super::TX_USED_ADDR;
use super::TestHarness;
use super::harness::build_save_restore;
use pal_async::DefaultDriver;
use pal_async::async_test;
use test_with_tracing::test;
use virtio::VirtioDevice;
use virtio::device::saved_state::DeviceQueueState;
use virtio::queue::QueueParams;
use virtio::spec::VirtioDeviceFeatures;
use virtio::transport::VirtioMmioDevice;
use vmcore::device_state::ChangeDeviceState;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::save_restore::AsyncSaveRestore;

/// Saving the device drains its endpoint queues by quiescing them, so a device
/// built for save and restore requires an endpoint whose queues support it.
#[async_test]
async fn save_restore_requires_queue_quiesce(driver: DefaultDriver) {
    let (queue_tx, _queue_rx) = mesh::channel();
    let (queue_config_tx, _queue_config_rx) = mesh::channel();
    let (_endpoint_action_tx, endpoint_action_rx) = mesh::channel();
    let endpoint = MockEndpoint {
        queue_tx,
        queue_config_tx,
        endpoint_action_rx,
        is_ordered: true,
    };
    let Err(err) = build_save_restore(&driver, Box::new(endpoint)) else {
        panic!("built a saved virtio-net device over an endpoint without queue quiesce");
    };
    assert!(err.to_string().contains("queue quiesce"), "{err:#}");
}

#[async_test]
async fn save_restore_rewinds_unused_rx_and_validates_private_state(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let mut handle = harness.enable_and_get_handle().await;
    harness.post_rx_buffer_and_signal(0, 1500);
    handle.wait_for_rx_pending().await;

    harness.device.quiesce_input().await.unwrap();
    let rx_state = harness.device.stop_queue(0).await.unwrap();
    let tx_state = harness.device.stop_queue(1).await.unwrap();
    assert_eq!(rx_state.avail_index, rx_state.used_index);
    assert_eq!(tx_state.avail_index, tx_state.used_index);
    let saved = harness.device.save_device().unwrap().unwrap();

    let queues = [
        DeviceQueueState {
            params: QueueParams {
                size: QUEUE_SIZE,
                enable: true,
                desc_addr: RX_DESC_ADDR,
                avail_addr: RX_AVAIL_ADDR,
                used_addr: RX_USED_ADDR,
            },
            queue_state: Some(rx_state),
        },
        DeviceQueueState {
            params: QueueParams {
                size: QUEUE_SIZE,
                enable: true,
                desc_addr: TX_DESC_ADDR,
                avail_addr: TX_AVAIL_ADDR,
                used_addr: TX_USED_ADDR,
            },
            queue_state: Some(tx_state),
        },
    ];
    let restored = TestHarness::new_save_restore(&driver);
    restored.device.device_state_validator()(
        Some(&saved),
        &VirtioDeviceFeatures::new(),
        &queues,
        &harness.mem,
    )
    .unwrap();
    let mut restored_device = restored.device;
    restored_device.restore_device(Some(saved)).unwrap();
    assert_eq!(restored_device.lifecycle.endpoint_generation, 1);
}

#[async_test]
async fn save_restore_preserves_partial_queue_lifecycle(driver: DefaultDriver) {
    let features = VirtioDeviceFeatures::new().with_bank(0, 1 << 5);
    let disabled_queues = [
        DeviceQueueState {
            params: QueueParams {
                size: QUEUE_SIZE,
                enable: false,
                desc_addr: RX_DESC_ADDR,
                avail_addr: RX_AVAIL_ADDR,
                used_addr: RX_USED_ADDR,
            },
            queue_state: None,
        },
        DeviceQueueState {
            params: QueueParams {
                size: QUEUE_SIZE,
                enable: false,
                desc_addr: TX_DESC_ADDR,
                avail_addr: TX_AVAIL_ADDR,
                used_addr: TX_USED_ADDR,
            },
            queue_state: None,
        },
    ];

    let mut unstarted = TestHarness::new_save_restore(&driver);
    let unstarted_state = unstarted.device.save_device().unwrap().unwrap();
    unstarted.device.device_state_validator()(
        Some(&unstarted_state),
        &features,
        &disabled_queues,
        &unstarted.mem,
    )
    .unwrap();
    let mut configured_queues = disabled_queues;
    configured_queues[0].params.enable = true;
    configured_queues[1].params.enable = true;
    unstarted.device.device_state_validator()(
        Some(&unstarted_state),
        &features,
        &configured_queues,
        &unstarted.mem,
    )
    .unwrap();

    let mut half_open = TestHarness::new_save_restore(&driver);
    half_open.start_rx_queue(&features).await;
    let rx_state = half_open.device.stop_queue(0).await.unwrap();
    let half_open_state = half_open.device.save_device().unwrap().unwrap();
    let mut partial_queues = disabled_queues;
    partial_queues[0].params.enable = true;
    partial_queues[0].queue_state = Some(rx_state);
    half_open.device.device_state_validator()(
        Some(&half_open_state),
        &features,
        &partial_queues,
        &half_open.mem,
    )
    .unwrap();
}

/// The validator accepts the queue sizes that the transport accepts from the
/// guest, which it bounds only by `MAX_QUEUE_SIZE`, not by the NIC's queue
/// size: queues that the guest makes ready before DRIVER_OK, with any size up
/// to that bound, even 0, and a queue that runs with a size above the NIC's.
#[async_test]
async fn save_restore_accepts_the_queue_sizes_that_the_transport_accepts(driver: DefaultDriver) {
    let features = VirtioDeviceFeatures::new().with_bank(0, 1 << 5);
    let queues = |size, rx_state| {
        [
            DeviceQueueState {
                params: QueueParams {
                    size,
                    enable: true,
                    desc_addr: RX_DESC_ADDR,
                    avail_addr: RX_AVAIL_ADDR,
                    used_addr: RX_USED_ADDR,
                },
                queue_state: rx_state,
            },
            DeviceQueueState {
                params: QueueParams {
                    size,
                    enable: rx_state.is_none(),
                    desc_addr: TX_DESC_ADDR,
                    avail_addr: TX_AVAIL_ADDR,
                    used_addr: TX_USED_ADDR,
                },
                queue_state: None,
            },
        ]
    };

    let mut unstarted = TestHarness::new_save_restore(&driver);
    let unstarted_state = unstarted.device.save_device().unwrap().unwrap();
    for size in [0, virtio::MAX_QUEUE_SIZE] {
        unstarted.device.device_state_validator()(
            Some(&unstarted_state),
            &features,
            &queues(size, None),
            &unstarted.mem,
        )
        .unwrap();
    }

    let mut half_open = TestHarness::new_save_restore(&driver);
    half_open.start_rx_queue(&features).await;
    let rx_state = half_open.device.stop_queue(0).await.unwrap();
    let half_open_state = half_open.device.save_device().unwrap().unwrap();
    half_open.device.device_state_validator()(
        Some(&half_open_state),
        &features,
        &queues(virtio::DEFAULT_QUEUE_SIZE * 2, Some(rx_state)),
        &half_open.mem,
    )
    .unwrap();
}

#[async_test]
async fn inactive_transport_restore_applies_net_private_state(driver: DefaultDriver) {
    let source_harness = TestHarness::new_save_restore(&driver);
    let mut source = VirtioMmioDevice::new(
        Box::new(source_harness.device),
        virtio::VirtioDeviceControl::new(),
        &driver,
        source_harness.mem,
        LineInterrupt::detached(),
        None,
        0,
        0x1000,
    )
    .unwrap();
    source.stop().await;
    let saved = source.save().await.unwrap();
    assert_eq!(
        saved
            .device_state
            .as_ref()
            .unwrap()
            .parse::<crate::saved_state::SavedState>()
            .unwrap()
            .endpoint_generation,
        0
    );

    let destination_harness = TestHarness::new_save_restore(&driver);
    let mut destination = VirtioMmioDevice::new(
        Box::new(destination_harness.device),
        virtio::VirtioDeviceControl::new(),
        &driver,
        destination_harness.mem,
        LineInterrupt::detached(),
        None,
        0,
        0x1000,
    )
    .unwrap();
    destination.restore(saved).await.unwrap();
    destination.start();
    destination.stop().await;
    // The restore gave the device a new endpoint generation, although no
    // queue has started.
    let restored = destination.save().await.unwrap();
    assert_eq!(
        restored
            .device_state
            .unwrap()
            .parse::<crate::saved_state::SavedState>()
            .unwrap()
            .endpoint_generation,
        1
    );
}

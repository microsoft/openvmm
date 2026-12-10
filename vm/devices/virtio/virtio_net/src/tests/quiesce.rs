// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Input quiesce tests: a quiesce requested before the queues start is latched,
//! the guest's reset of the device keeps it, quiesce drains the TX work that
//! the endpoint already accepted, the device posts no RX buffers to a quiesced
//! queue, even one that the endpoint restarts, until input resumes, and a
//! queue without quiesce support stays in normal operation.

use super::NET_HEADER_SIZE;
use super::TestHarness;
use net_backend::TxId;
use pal_async::DefaultDriver;
use pal_async::async_test;
use test_with_tracing::test;
use virtio::VirtioDevice;

#[async_test]
async fn input_gate_changes_do_not_start_retained_stopped_queues(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let _handle = harness.enable_and_get_handle().await;
    harness.device.stop_queue(0).await.unwrap();
    harness.device.stop_queue(1).await.unwrap();
    assert!(harness.device.coordinator.has_state());
    assert!(!harness.device.coordinator.is_running());
    harness.device.quiesce_input().await.unwrap();
    assert!(!harness.device.coordinator.is_running());
    harness.device.resume_input().await.unwrap();
    assert!(!harness.device.coordinator.is_running());
}

#[async_test]
async fn input_quiesce_latches_before_queue_start(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    harness.device.quiesce_input().await.unwrap();

    let mut handle = harness.enable_and_get_handle().await;
    handle.wait_for_quiesce().await;

    harness.device.resume_input().await.unwrap();
}

/// A guest that resets the device while input is quiesced, as a snapshot
/// boundary or a gated restore quiesces it, and starts its queues again gets
/// endpoint queues that are quiesced too, until input resumes.
#[async_test]
async fn input_quiesce_survives_guest_reset(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let mut handle = harness.enable_and_get_handle().await;
    harness.device.quiesce_input().await.unwrap();
    handle.wait_for_quiesce().await;

    // The guest's reset, as the transport makes it when the guest writes 0
    // to the device status.
    harness.disable().await;
    harness.reset_rings();
    let mut handle = harness.enable_and_get_handle().await;
    handle.wait_for_quiesce().await;

    harness.device.resume_input().await.unwrap();
}

#[async_test]
async fn snapshot_drains_accepted_pending_tx_exactly_once(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let mut handle = harness.enable_and_get_handle().await;
    handle.tx_avail_behavior.lock().sync = false;

    harness.post_tx_and_signal(0, 64);
    handle.wait_for_tx_avail().await;
    handle.tx_completions.lock().push_back(vec![TxId(0)]);

    harness.device.quiesce_input().await.unwrap();
    let rx_state = harness.device.stop_queue(0).await.unwrap();
    let tx_state = harness.device.stop_queue(1).await.unwrap();
    assert_eq!(rx_state.avail_index, rx_state.used_index);
    assert_eq!(tx_state.avail_index, tx_state.used_index);
    harness.device.save_device().unwrap().unwrap();
    assert!(handle.tx_completions.lock().is_empty());
}

/// While input is quiesced, the device posts no RX buffers to the endpoint
/// queue. Resuming input posts it both the buffer that the quiesce released
/// and the one that the guest made available meanwhile.
#[async_test]
async fn input_quiesce_keeps_rx_buffers_until_resume(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let mut handle = harness.enable_and_get_handle().await;
    harness.post_rx_buffer_and_signal(0, 1500);
    handle.wait_for_rx_pending().await;

    harness.device.quiesce_input().await.unwrap();
    handle.wait_for_quiesce().await;
    harness.post_rx_buffer_and_signal(1, 1500);
    harness.settle().await;
    assert!(handle.rx_avail_notify.try_recv().is_err());

    harness.device.resume_input().await.unwrap();
    handle.wait_for_rx_pending().await;
    handle.wait_for_rx_pending().await;
    assert_eq!(handle.rx_pending_ids(), [0, 1]);
    let payload = b"received after resume";
    handle.inject_rx_packet(payload);
    assert_eq!(
        harness.wait_for_rx_used().await,
        (0, NET_HEADER_SIZE + payload.len() as u32)
    );
}

/// When the endpoint restarts its queues while input is quiesced, the device
/// gates the new queue before it posts it any RX buffer.
#[async_test]
async fn input_gate_keeps_rx_buffers_from_restarted_queue(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let mut handle = harness.enable_and_get_handle().await;
    harness.post_rx_buffer_and_signal(0, 1500);
    handle.wait_for_rx_pending().await;
    harness.device.quiesce_input().await.unwrap();
    handle.wait_for_quiesce().await;

    harness.request_endpoint_restart();
    let mut handle = harness.wait_for_recreated_queue().await;
    handle.wait_for_quiesce().await;
    assert!(handle.rx_avail_notify.try_recv().is_err());

    harness.device.resume_input().await.unwrap();
    assert_eq!(handle.rx_pending_ids(), [0]);
}

/// A queue whose endpoint advertises quiesce support but that does not support
/// quiesce fails the quiesce and stays in normal operation, with the RX buffers
/// posted to it.
#[async_test]
async fn input_quiesce_keeps_queue_without_quiesce_support(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let mut handle = harness.enable_and_get_handle().await;
    handle.disable_quiesce();
    harness.post_rx_buffer_and_signal(0, 1500);
    handle.wait_for_rx_pending().await;

    harness.device.quiesce_input().await.unwrap_err();
    harness.device.resume_input().await.unwrap();
    assert_eq!(handle.rx_pending_ids(), [0]);
    let payload = b"received after failed quiesce";
    handle.inject_rx_packet(payload);
    assert_eq!(
        harness.wait_for_rx_used().await,
        (0, NET_HEADER_SIZE + payload.len() as u32)
    );
}

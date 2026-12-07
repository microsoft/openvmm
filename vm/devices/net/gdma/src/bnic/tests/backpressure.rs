// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

#[test]
fn rejected_sends_are_retried_in_order_without_premature_completions() {
    let mut pool = DefaultPool::new();
    let queues = helper::queues(&pool, None);
    let mut backend = backend();
    backend.synchronous_tx = false;
    let ready = backend.ready_hook.clone();
    let state = backend.state.clone();
    let task = task(queues.clone(), backend);
    let addresses = [0x5000, 0x6000, 0x7000];
    let mut tail = 0;
    for address in addresses {
        tail += helper::write_wqe(
            &queues,
            helper::SQ + u64::from(tail),
            ManaTxShortOob::new().as_bytes(),
            address,
            60,
        );
    }
    queues.doorbell_sq(WqDoorbellValue::new().with_id(task.sq_id).with_tail(tail));
    let control = Arc::new(Mutex::new(TaskControl::new(TxRxState)));
    control.lock().insert(pool.driver(), "gdma-tx", task);
    for completed in 1..=addresses.len() {
        let signal = ready.arm(&control);
        assert!(control.lock().start());
        helper::stopped(&mut pool, &control, signal);
        assert_eq!(
            state.lock().tx_accepted,
            addresses[..(completed + 1).min(addresses.len())]
        );
        for i in 0..=addresses.len() {
            assert_eq!(
                completion(&queues, i as u64).params.owner_count(),
                u8::from(i < completed),
            );
        }
    }
}

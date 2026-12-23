// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::vm_task::VmTaskDriverSource;
use crate::vm_task::thread::ThreadDriverBackend;
use crate::vm_task::thread::current_ideal_processor;
use pal_async::DefaultPool;
use pal_async::task::Spawn;

#[test_with_tracing::test]
fn target_vp_workers_follow_the_vp_thread_ideal_processor() {
    DefaultPool::run_with(async |default_driver| {
        let source = VmTaskDriverSource::new(ThreadDriverBackend::new(default_driver));
        let expected = current_ideal_processor().expect("get current thread's ideal processor");

        let first = source.builder().target_vp(0).build("placement-before-vp");
        let second = source.builder().target_vp(0).build("placement-before-vp-2");

        for worker in [&first, &second] {
            let (send, receive) = mesh::oneshot();
            worker
                .spawn("wait-until-registered", async move {
                    send.send(());
                })
                .detach();
            receive.await.unwrap();
        }

        source
            .set_target_vp_ideal_processor(0)
            .expect("record the VP's ideal processor");

        let third = source.builder().target_vp(0).build("placement-after-vp");

        for worker in [first, second, third] {
            let (send, receive) = mesh::oneshot();
            worker
                .spawn("read-ideal-processor", async move {
                    send.send(current_ideal_processor());
                })
                .detach();
            assert_eq!(
                receive.await.unwrap().unwrap(),
                expected,
                "every worker targeting the VP should prefer its ideal processor"
            );
        }
    });
}

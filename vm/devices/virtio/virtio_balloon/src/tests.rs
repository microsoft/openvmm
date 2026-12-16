// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

#[test]
fn target_validation_preserves_protocol_and_memory_bounds() {
    for size in [0, PAGE, 3 * PAGE] {
        validate_target(size, 4 * PAGE).unwrap();
    }
    for size in [1, PAGE + 1, 4 * PAGE, 5 * PAGE, u64::MAX] {
        assert!(validate_target(size, 4 * PAGE).is_err());
    }
    assert!(validate_target((u64::from(u32::MAX) + 1) * PAGE, 1 << 48).is_err());
}

#[test]
fn queue_roles_use_negotiated_not_enabled_statistics() {
    assert!(matches!(queue_role(2, REPORTING).unwrap(), Role::Reporting));
    assert!(matches!(
        queue_role(2, REPORTING | STATS).unwrap(),
        Role::Statistics
    ));
    assert!(matches!(
        queue_role(3, REPORTING | STATS).unwrap(),
        Role::Reporting
    ));
    assert!(queue_role(3, REPORTING).is_err());
    assert!(queue_role(2, 0).is_err());
}

#[test]
fn pfn_ranges_preserve_partial_host_pages_and_neighbors() {
    let mut pages = [7, 6, 5, 4, 3, 2, 1, 0, 0, 17, 18, 19, 20].map(|p| p * PAGE);
    assert_eq!(pfn_ranges(&mut pages, 4 * PAGE), vec![(0, 8 * PAGE)]);
    let mut pages = [2, 0, 1, 1].map(|p| p * PAGE);
    assert!(pfn_ranges(&mut pages, 4 * PAGE).is_empty());
}

#[test]
fn statistics_decode_all_counters_and_ignore_unknown_tags() {
    let mut bytes = Vec::new();
    for tag in (0u16..17).rev() {
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(&(u64::from(tag) + 100).to_le_bytes());
    }

    let statistics = parse_stats(&bytes).unwrap();
    assert_eq!(statistics.len(), 16);
    for (tag, stat) in statistics.iter().enumerate() {
        assert_eq!(stat.tag as usize, tag);
        assert_eq!(stat.value, tag as u64 + 100);
    }
    bytes.push(0);
    assert!(parse_stats(&bytes).is_err());
    assert!(parse_stats(&[0; 4100]).is_err());
}

#[cfg(target_os = "linux")]
mod reclaim {
    use super::*;
    use mesh::rpc::RpcSend;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use test_with_tracing::test;
    use virtio::queue::QueueParams;
    use virtio::spec::queue::DescriptorFlags;
    use virtio::test_helpers::*;
    use vmcore::interrupt::Interrupt;
    use vmcore::vm_task::SingleDriverBackend;

    const RAM_SIZE: u64 = 16 * 1024 * 1024;
    const DATA: u64 = 2 * 1024 * 1024;

    async fn build(
        driver: &DefaultDriver,
        private: bool,
    ) -> (
        membacking::GuestMemoryManager,
        GuestMemory,
        Device,
        mesh::Sender<BalloonRequest>,
    ) {
        let manager = membacking::GuestMemoryBuilder::new()
            .ram_reclaim(DATA, vec![])
            .add_backing(
                membacking::RamBackingRequest::new(vec![memory_range::MemoryRange::new(
                    0..RAM_SIZE,
                )])
                .private_memory(private),
            )
            .build(RAM_SIZE)
            .await
            .unwrap();
        let memory = manager.client().guest_memory().await.unwrap();
        let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
        let (sender, receiver) = mesh::channel();
        let device = Device::new(
            &source,
            VirtioDeviceControl::new(),
            ResolvedBalloonMemory {
                memory: Arc::new(manager.dynamic_ram().unwrap().clone()),
                usable_size: RAM_SIZE,
            },
            BalloonOptions {
                initial_size: 0,
                deflate_on_oom: true,
                free_page_reporting: true,
            },
            receiver,
        )
        .await
        .unwrap();
        (manager, memory, device, sender)
    }

    struct QueueGuest {
        memory: GuestMemory,
        kick: Event,
        interrupt: Event,
        avail: u16,
        used: u16,
    }

    impl QueueGuest {
        fn new(memory: GuestMemory) -> Self {
            init_avail_ring(&memory, 0x2000);
            init_used_ring(&memory, 0x3000);
            Self {
                memory,
                kick: Event::new(),
                interrupt: Event::new(),
                avail: 0,
                used: 0,
            }
        }

        fn resources(&self) -> QueueResources {
            QueueResources {
                params: QueueParams {
                    size: 8,
                    enable: true,
                    desc_addr: 0x1000,
                    avail_addr: 0x2000,
                    used_addr: 0x3000,
                },
                notify: Interrupt::from_event(self.interrupt.clone()),
                event: self.kick.clone(),
                guest_memory: self.memory.clone(),
            }
        }

        fn submit(&mut self, address: u64, len: u32, writable: bool) {
            write_descriptor(
                &self.memory,
                0x1000,
                0,
                address,
                len,
                DescriptorFlags::new().with_write(writable),
                0,
            );
            make_available(&self.memory, 0x2000, 8, 0, &mut self.avail);
            self.kick.signal();
        }

        async fn completion(&mut self, driver: &DefaultDriver) {
            let (_, len) = wait_for_used(
                driver,
                &self.interrupt,
                &self.memory,
                0x3000,
                8,
                &mut self.used,
            )
            .await;
            assert_eq!(len, 0);
        }
    }

    #[async_test]
    async fn malformed_queue_allows_management_after_reset(driver: DefaultDriver) {
        let (_manager, memory, mut device, control) = build(&driver, false).await;
        let transport = virtio::RemoteDeviceControl::new(device.shared.control.clone());
        let features = device.traits().device_features.with_version_1(true);
        device.accept_features(features).await.unwrap();
        let mut guest = QueueGuest::new(memory);
        let resources = guest.resources();
        let size = resources.params.size;
        let avail = resources.params.avail_addr;
        device
            .start_queue(0, resources, &features, None)
            .await
            .unwrap();

        // The first descriptor index outside the table is the queue size.
        make_available(&guest.memory, avail, size, size, &mut guest.avail);
        guest.kick.signal();
        let request = mesh::CancelContext::new()
            .with_timeout(std::time::Duration::from_secs(2))
            .until_cancelled(std::future::poll_fn(|cx| transport.poll_request(cx)))
            .await
            .expect("queue error did not request reset");
        assert!(matches!(request, virtio::DeviceControlRequest::NeedsReset));
        device.stop_queue(0).await.unwrap();
        device.reset().await;
        transport.reset();

        control
            .call_failable(BalloonRequest::Set, PAGE)
            .await
            .unwrap();
        let state = control
            .call_failable(BalloonRequest::Query, false)
            .await
            .unwrap();
        assert_eq!(state.target, PAGE);
    }

    #[async_test]
    async fn inflate_processes_batches_and_deflate_preserves_reused_contents(
        driver: DefaultDriver,
    ) {
        for private in [false, true] {
            let (manager, memory, mut device, _) = build(&driver, private).await;
            let features = device.traits().device_features.with_version_1(true);
            device.accept_features(features).await.unwrap();
            let mut guest = QueueGuest::new(memory.clone());
            device
                .start_queue(0, guest.resources(), &features, None)
                .await
                .unwrap();
            for count in [512u32, 513, 1024, 1025] {
                let mut pfns = Vec::new();
                for index in 0..=count {
                    let address = DATA + u64::from(index) * PAGE;
                    memory.write_plain(address, &99u64).unwrap();
                    if index < count {
                        pfns.extend_from_slice(&((address / PAGE) as u32).to_le_bytes());
                    }
                }
                memory.write_at(0x4000, &pfns).unwrap();
                guest.submit(0x4000, count * 4, false);
                guest.completion(&driver).await;
                let host_page = device.memory.page_size();
                for index in 0..count {
                    let address = DATA + u64::from(index) * PAGE;
                    let expected =
                        if address < (DATA + u64::from(count) * PAGE) / host_page * host_page {
                            0
                        } else {
                            99
                        };
                    assert_eq!(memory.read_plain::<u64>(address).unwrap(), expected);
                }
                assert_eq!(
                    memory
                        .read_plain::<u64>(DATA + u64::from(count) * PAGE)
                        .unwrap(),
                    99
                );
                assert_eq!(
                    manager
                        .dynamic_ram()
                        .unwrap()
                        .plugged_size(0, RAM_SIZE)
                        .await
                        .unwrap(),
                    RAM_SIZE
                );
            }
            device.stop_queue(0).await.unwrap();
            let mut guest = QueueGuest::new(memory.clone());
            device
                .start_queue(1, guest.resources(), &features, None)
                .await
                .unwrap();
            memory.write_plain(DATA, &77u64).unwrap();
            guest.submit(0x4000, 4, false);
            guest.completion(&driver).await;
            assert_eq!(memory.read_plain::<u64>(DATA).unwrap(), 77);
            device.stop_queue(1).await.unwrap();
        }
    }

    #[async_test]
    async fn reporting_uses_writable_ranges_and_its_transport_queue(driver: DefaultDriver) {
        let (_manager, memory, mut device, control) = build(&driver, false).await;
        let features = device.traits().device_features.with_version_1(true);
        device.accept_features(features).await.unwrap();
        let page = device.memory.page_size();
        let mut guest = QueueGuest::new(memory.clone());
        device
            .start_queue(3, guest.resources(), &features, None)
            .await
            .unwrap();
        memory.write_plain(DATA, &u64::MAX).unwrap();
        memory.write_plain(DATA + page, &123u64).unwrap();
        guest.submit(DATA, page as u32, true);
        guest.completion(&driver).await;
        assert_eq!(memory.read_plain::<u64>(DATA).unwrap(), 0);
        assert_eq!(memory.read_plain::<u64>(DATA + page).unwrap(), 123);
        let lock = memory
            .lock_user_gpns(guestmem::AccessType::Write, &[DATA / PAGE])
            .unwrap();
        drop(lock);
        memory.write_plain(DATA, &456u64).unwrap();
        assert_eq!(memory.read_plain::<u64>(DATA).unwrap(), 456);
        for (address, len, writable) in [
            (DATA, page as u32, false),
            (DATA + 1, page as u32, true),
            (RAM_SIZE, page as u32, true),
        ] {
            guest.submit(address, len, writable);
            guest.completion(&driver).await;
            assert_eq!(memory.read_plain::<u64>(DATA).unwrap(), 456);
        }
        let held = memory
            .lock_user_gpns(guestmem::AccessType::Read, &[DATA / PAGE])
            .unwrap();
        guest.submit(DATA, page as u32, true);
        guest.completion(&driver).await;
        assert_eq!(memory.read_plain::<u64>(DATA).unwrap(), 456);
        drop(held);
        let state = control
            .call_failable(BalloonRequest::Query, false)
            .await
            .unwrap();
        assert_eq!(state.target, 0);
        assert_eq!(state.actual, 0);
        assert!(
            control
                .call_failable(BalloonRequest::Query, true)
                .await
                .is_err()
        );
        device.stop_queue(3).await.unwrap();
        device.reset().await;
        let features = features.with_device_specific_low(REPORTING);
        device.accept_features(features).await.unwrap();
        let mut guest = QueueGuest::new(memory.clone());
        device
            .start_queue(2, guest.resources(), &features, None)
            .await
            .unwrap();
        guest.submit(DATA, page as u32, true);
        guest.completion(&driver).await;
        assert_eq!(memory.read_plain::<u64>(DATA).unwrap(), 0);
        device.stop_queue(2).await.unwrap();
    }

    #[async_test]
    async fn statistics_refresh_is_cached_and_malformed_samples_preserve_it(driver: DefaultDriver) {
        let (_manager, memory, mut device, control) = build(&driver, false).await;
        assert!(
            control
                .call_failable(BalloonRequest::Query, true)
                .await
                .is_err()
        );
        let features = device.traits().device_features.with_version_1(true);
        device.accept_features(features).await.unwrap();
        let mut guest = QueueGuest::new(memory.clone());
        device
            .start_queue(2, guest.resources(), &features, None)
            .await
            .unwrap();
        let mut sample = vec![0; 10];
        sample[..2].copy_from_slice(&4u16.to_le_bytes());
        sample[2..].copy_from_slice(&987654u64.to_le_bytes());
        memory.write_at(0x4000, &sample).unwrap();
        guest.submit(0x4000, 10, false);
        control
            .call_failable(BalloonRequest::Query, true)
            .await
            .unwrap();
        guest.completion(&driver).await;
        let first = control
            .call_failable(BalloonRequest::Query, false)
            .await
            .unwrap();
        assert_ne!(first.last_update, 0);
        assert_eq!(
            first.statistics,
            vec![BalloonStat {
                tag: 4,
                value: 987654
            }]
        );
        guest.submit(0x4000, 9, false);
        guest.completion(&driver).await;
        let second = control
            .call_failable(BalloonRequest::Query, false)
            .await
            .unwrap();
        assert_eq!(second.last_update, first.last_update);
        assert_eq!(second.statistics, first.statistics);
        assert_eq!(read_used_idx(&memory, 0x3000), 2);
        device.stop_queue(2).await.unwrap();
    }

    #[async_test]
    async fn management_config_and_reset_keep_target_separate_from_actual(driver: DefaultDriver) {
        let (_manager, _memory, mut device, control) = build(&driver, false).await;
        let revision = device.config_revision();
        control
            .call_failable(BalloonRequest::Set, PAGE)
            .await
            .unwrap();
        assert_ne!(device.config_revision(), revision);
        assert!(
            control
                .call_failable(BalloonRequest::Set, PAGE + 1)
                .await
                .is_err()
        );
        device.write_registers_u32(4, 0).await;
        let state = control
            .call_failable(BalloonRequest::Query, false)
            .await
            .unwrap();
        assert_eq!((state.target, state.actual), (PAGE, 0));
        device.write_registers_u32(4, 2).await;
        let mut config = [0; 8];
        device.read_config(0, &mut config).await;
        assert_eq!(config, [1, 0, 0, 0, 2, 0, 0, 0]);
        device.reset().await;
        let state = control
            .call_failable(BalloonRequest::Query, false)
            .await
            .unwrap();
        assert_eq!(
            (state.target, state.actual, state.last_update),
            (PAGE, 0, 0)
        );
        assert!(!device.supports_save_restore());
    }
}

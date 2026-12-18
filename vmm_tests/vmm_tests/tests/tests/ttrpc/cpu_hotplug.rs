// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CPU hotplug through the VM-service interface.

use super::*;

fn kvm_hotplug_supported() -> bool {
    let probe = || -> Result<bool, kvm::Error> {
        Ok(kvm::Kvm::new()?.supported_hv_cpuid()?.iter().any(|leaf| {
            leaf.function == hvdef::HV_CPUID_FUNCTION_MS_HV_FEATURES
                && hvdef::HvFeatures::from(u128::from(leaf.edx) << 96).direct_synthetic_timers()
        }))
    };
    // Probe errors must fail the test, rather than silently skip it.
    probe().unwrap_or(true)
}

fn hotplug_host_requirements() -> petri::requirements::TestCaseRequirements {
    use petri::requirements::OpenVmmHypervisor;
    use petri::requirements::TestCaseRequirements;
    use petri::requirements::TestRequirement;

    TestCaseRequirements::new(
        TestRequirement::OpenVmmHypervisor(OpenVmmHypervisor::Kvm)
            .and(TestRequirement::HostCapability(kvm_hotplug_supported))
            .or(
                TestRequirement::OpenVmmHypervisor(OpenVmmHypervisor::Mshv).and(
                    TestRequirement::HostCapability(virt_mshv::is_partition_scrub_available),
                ),
            ),
    )
}

petri::multitest!(vec![
    petri::SimpleTest::new_async(
        "test_ttrpc_cpu_hotplug",
        |resolver| {
            Some([
                resolver.require(artifacts::OPENVMM_NATIVE).erase(),
                resolver
                    .require(artifacts::loadable::LINUX_DIRECT_TEST_KERNEL_NATIVE)
                    .erase(),
                resolver
                    .require(artifacts::loadable::LINUX_DIRECT_TEST_INITRD_NATIVE)
                    .erase(),
            ])
        },
        test_ttrpc_cpu_hotplug,
    )
    .requirements(hotplug_host_requirements())
    .into(),
]);

async fn test_ttrpc_cpu_hotplug(
    params: petri::PetriTestParams<'_>,
    driver: DefaultDriver,
    [openvmm, kernel, initrd]: [ResolvedArtifact; 3],
) -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let socket = temp.path().join("rpc");
    let (mut child, client, _stderr) = launch_openvmm(
        &driver,
        params.log_source,
        &openvmm,
        &socket,
        &temp.path().join("pid"),
    )
    .await?;
    let call = || {
        let mut call = client.call();
        call.timeout(Some(Duration::from_secs(30)));
        call
    };
    let initrd = initrd_cpio::inject_into_initrd(
        &std::fs::read(initrd.get())?,
        "cpu-hotplug-test",
        br#"#!/bin/busybox sh
set -eu
export PATH=/bin:/sbin
busybox mount -t proc proc /proc
busybox mount -t sysfs sysfs /sys
busybox mount -t devtmpfs devtmpfs /dev
exec </dev/ttyS0 >/dev/ttyS0 2>&1
echo 1 > /proc/sys/kernel/printk
trap 'echo HOTPLUG_FAILED; busybox poweroff -f' EXIT
busybox mkdir /cpuset
busybox mount -t cgroup2 none /cpuset
echo +cpuset > /cpuset/cgroup.subtree_control
busybox mkdir /cpuset/work
echo 0 > /cpuset/work/cpuset.mems
cpu_ticks() {
    while read name user rest; do
        if test "$name" = "cpu$1"; then echo "$user"; return; fi
    done </proc/stat
    return 1
}
test "$(busybox cat /sys/devices/system/cpu/possible)" = 0-31
test "$(busybox cat /sys/devices/system/cpu/present)" = 0-1
test "$(busybox cat /sys/devices/system/cpu/online)" = 0-1
echo HOTPLUG_READY
for cycle in 0 1 2; do
    while test "$(busybox cat /sys/devices/system/cpu/present)" != 0-3; do busybox sleep 0.05; done
    echo 1 > /sys/devices/system/cpu/cpu2/online
    echo 1 > /sys/devices/system/cpu/cpu3/online
    test "$(busybox cat /sys/devices/system/cpu/online)" = 0-3
    for cpu in 2 3; do
        before=$(cpu_ticks "$cpu")
        echo "$cpu" > /cpuset/work/cpuset.cpus
        busybox sh -ec '
            echo $$ > /cpuset/work/cgroup.procs
            for round in 1 2 3 4; do
                i=0
                sum=0
                while test "$i" -lt 50000; do
                    i=$((i + 1))
                    sum=$((sum + i))
                done
                test "$sum" = 1250025000
            done
        '
        after=$(cpu_ticks "$cpu")
        echo "CPU $cpu pinned workload: user ticks $before -> $after"
        test "$after" -gt "$before"
    done
    echo HOTPLUG_ONLINE_$cycle
    while test "$(busybox cat /sys/devices/system/cpu/present)" != 0-1; do busybox sleep 0.05; done
    test "$(busybox cat /sys/devices/system/cpu/online)" = 0-1
    echo HOTPLUG_REMOVED_$cycle
done
while :; do busybox sleep 1; done
"#,
        0o100755,
    )?;
    let mut image = tempfile::NamedTempFile::new_in(temp.path())?;
    image.write_all(&initrd)?;
    let serial_path = temp.path().join("serial");
    let request = vmservice::CreateVmRequest {
        config: Some(vmservice::VmConfig {
            memory_config: Some(vmservice::MemoryConfig {
                memory_mb: 512,
                backing_file_path: Some(temp.path().join("memory").to_string_lossy().into()),
                ..Default::default()
            }),
            disable_vmbus: true,
            processor_config: Some(vmservice::ProcessorConfig {
                processor_count: 2,
                maximum_processor_count: Some(32),
                ..Default::default()
            }),
            boot_config: Some(vmservice::vm_config::BootConfig::DirectBoot(
                vmservice::DirectBoot {
                    kernel_path: kernel.get().to_string_lossy().into(),
                    initrd_path: image.path().to_string_lossy().into(),
                    kernel_cmdline: "console=ttyS0 rdinit=/cpu-hotplug-test panic=-1".into(),
                },
            )),
            serial_config: Some(vmservice::SerialConfig {
                ports: vec![vmservice::serial_config::Config {
                    port: 0,
                    socket_path: serial_path.to_string_lossy().into(),
                    connect: false,
                }],
            }),
            ..Default::default()
        }),
        log_id: "cpu-hotplug".into(),
    };
    call()
        .start(vmservice::Vm::CreateVm, request)
        .await
        .unwrap();
    let (reader, _writer) = PolledSocket::new(&driver, UnixStream::connect(&serial_path)?)?.split();
    let mut waits = Vec::new();
    let markers = [
        "HOTPLUG_READY",
        "HOTPLUG_ONLINE_0",
        "HOTPLUG_REMOVED_0",
        "HOTPLUG_ONLINE_1",
        "HOTPLUG_REMOVED_1",
        "HOTPLUG_ONLINE_2",
        "HOTPLUG_REMOVED_2",
    ]
    .map(|name| {
        let (send, recv) = mesh::oneshot();
        waits.push(recv);
        (name, send)
    });
    let _serial = driver.spawn(
        "cpu-hotplug-serial",
        log_serial(params.log_source.log_file("cpu-hotplug")?, reader, markers),
    );
    let mut waits = waits.into_iter();
    call().start(vmservice::Vm::ResumeVm, ()).await.unwrap();
    let mut next_marker = async || -> anyhow::Result<()> {
        CancelContext::new()
            .with_timeout(Duration::from_secs(60))
            .until_cancelled(waits.next().unwrap())
            .await??;
        Ok(())
    };
    next_marker().await?;
    let snapshot = temp.path().join("snapshot");
    let error = call()
        .start(
            vmservice::Vm::SaveVm,
            vmservice::SaveVmRequest {
                destination_dir: snapshot.to_string_lossy().into(),
            },
        )
        .await
        .unwrap_err();
    assert!(format!("{error:?}").contains("hotplug"));
    assert!(!snapshot.exists());
    call().start(vmservice::Vm::ResumeVm, ()).await.unwrap();
    for indices in [vec![], vec![32], vec![2, 2]] {
        assert!(
            call()
                .start(
                    vmservice::Vm::AddProcessors,
                    vmservice::ChangeProcessorsRequest {
                        processor_indices: indices
                    }
                )
                .await
                .is_err()
        );
    }
    for _ in 0..3 {
        let state = call()
            .start(
                vmservice::Vm::AddProcessors,
                vmservice::ChangeProcessorsRequest {
                    processor_indices: vec![3],
                },
            )
            .await
            .unwrap();
        assert_eq!(state.present_processors, [0, 1, 3]);
        let state = call()
            .start(
                vmservice::Vm::AddProcessors,
                vmservice::ChangeProcessorsRequest {
                    processor_indices: vec![2],
                },
            )
            .await
            .unwrap();
        assert_eq!(state.present_processors, [0, 1, 2, 3]);
        next_marker().await?;
        call().start(vmservice::Vm::PauseVm, ()).await.unwrap();
        let pending = call()
            .start(
                vmservice::Vm::RemoveProcessors,
                vmservice::ChangeProcessorsRequest {
                    processor_indices: vec![2, 3],
                },
            )
            .await
            .unwrap();
        assert_eq!(pending.pending_removal, [2, 3]);
        assert!(
            call()
                .start(
                    vmservice::Vm::AddProcessors,
                    vmservice::ChangeProcessorsRequest {
                        processor_indices: vec![2, 3]
                    }
                )
                .await
                .is_err()
        );
        call().start(vmservice::Vm::ResumeVm, ()).await.unwrap();
        next_marker().await?;
        CancelContext::new()
            .with_timeout(Duration::from_secs(15))
            .until_cancelled(async {
                let mut timer = pal_async::timer::PolledTimer::new(&driver);
                loop {
                    let state = call()
                        .start(vmservice::Vm::GetProcessorState, ())
                        .await
                        .unwrap();
                    anyhow::ensure!(
                        state.errors.is_empty(),
                        "ejection errors: {:?}",
                        state.errors
                    );
                    if state.pending_removal.is_empty() {
                        anyhow::ensure!(
                            state.present_processors == [0, 1],
                            "unexpected CPU presence"
                        );
                        break anyhow::Ok(());
                    }
                    timer.sleep(Duration::from_millis(20)).await;
                }
            })
            .await??;
    }
    // The paused guest cannot finish removal, but unrelated CPUs remain manageable.
    call().start(vmservice::Vm::PauseVm, ()).await.unwrap();
    call()
        .start(
            vmservice::Vm::RemoveProcessors,
            vmservice::ChangeProcessorsRequest {
                processor_indices: vec![1],
            },
        )
        .await
        .unwrap();
    let state = call()
        .start(
            vmservice::Vm::AddProcessors,
            vmservice::ChangeProcessorsRequest {
                processor_indices: vec![3],
            },
        )
        .await
        .unwrap();
    assert_eq!(state.present_processors, [0, 1, 3]);
    assert_eq!(state.pending_removal, [1]);
    call().start(vmservice::Vm::TeardownVm, ()).await.unwrap();
    let _ = call().start(vmservice::Vm::Quit, ()).await;
    anyhow::ensure!(
        child.wait().await?.success(),
        "OpenVMM failed after hotplug"
    );
    Ok(())
}

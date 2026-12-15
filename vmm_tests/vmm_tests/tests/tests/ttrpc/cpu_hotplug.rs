// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CPU hotplug over both VM-service transports, sharing one guest scenario.

use super::*;
use anyhow::Context as _;
use futures::AsyncRead;
use futures::AsyncWrite;
use mesh::MeshPayload;
use mesh::payload::DefaultEncoding;
use mesh::payload::MessageDecode;
use mesh::payload::NoResources;
use mesh::payload::Protobuf;
use mesh_rpc::service::ServiceRpc;
use mesh_rpc::service::Status;
use std::io::Cursor;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use std::task::ready;

#[derive(Clone, Copy)]
enum Transport {
    Ttrpc,
    Grpc,
}

impl Transport {
    fn name(self) -> &'static str {
        match self {
            Self::Ttrpc => "ttrpc",
            Self::Grpc => "grpc",
        }
    }
}

struct GrpcSocket(PolledSocket<UnixStream>);

impl tokio::io::AsyncRead for GrpcSocket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let n = ready!(Pin::new(&mut self.get_mut().0).poll_read(cx, buf.initialize_unfilled()))?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for GrpcSocket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_close(cx)
    }
}

enum Client {
    Ttrpc(mesh_rpc::Client),
    Grpc {
        requests: h2::client::SendRequest<Cursor<Vec<u8>>>,
        _connection: Task<()>,
    },
}

impl Client {
    async fn connect(
        driver: &DefaultDriver,
        socket: &Path,
        transport: Transport,
    ) -> anyhow::Result<Self> {
        match transport {
            Transport::Ttrpc => Ok(Self::Ttrpc(mesh_rpc::Client::new(
                driver,
                mesh_rpc::client::UnixDialier::new(driver.clone(), socket.to_path_buf()),
            ))),
            Transport::Grpc => {
                let socket = GrpcSocket(PolledSocket::new(driver, UnixStream::connect(socket)?)?);
                let (requests, connection) = h2::client::Builder::new().handshake(socket).await?;
                let connection = driver.spawn("hotplug-grpc", async move {
                    if let Err(error) = connection.await {
                        tracing::debug!(?error, "gRPC connection closed");
                    }
                });
                Ok(Self::Grpc {
                    requests,
                    _connection: connection,
                })
            }
        }
    }

    async fn call<T, U>(
        &mut self,
        rpc: impl FnOnce(T, mesh::OneshotSender<Result<U, Status>>) -> vmservice::Vm,
        input: T,
    ) -> anyhow::Result<U>
    where
        T: Protobuf + Clone,
        U: MeshPayload + Send + 'static,
        <U as DefaultEncoding>::Encoding: for<'a> MessageDecode<'a, U, NoResources>,
    {
        CancelContext::new()
            .with_timeout(Duration::from_secs(30))
            .until_cancelled(async {
                match self {
                    Self::Ttrpc(client) => client
                        .call()
                        .timeout(Some(Duration::from_secs(30)))
                        .start(rpc, input)
                        .await
                        .map_err(|status| anyhow::anyhow!("{status:?}")),
                    Self::Grpc { requests, .. } => {
                        let method = rpc(input.clone(), mesh::oneshot().0).method();
                        let payload = mesh::payload::encode(input);
                        let mut frame = vec![0];
                        frame.extend_from_slice(&u32::try_from(payload.len())?.to_be_bytes());
                        frame.extend_from_slice(&payload);
                        let request = http::Request::builder()
                            .method("POST")
                            .uri(format!("http://localhost/{}/{method}", vmservice::Vm::NAME))
                            .header("content-type", "application/grpc+proto")
                            .header("te", "trailers")
                            .header("grpc-timeout", "30S")
                            .body(())?;
                        let (response, mut send) = requests
                            .clone()
                            .ready()
                            .await?
                            .send_request(request, false)?;
                        send.send_data(Cursor::new(frame), true)?;
                        let response = response.await?;
                        anyhow::ensure!(
                            response.status() == http::StatusCode::OK,
                            "HTTP error: {}",
                            response.status()
                        );
                        let header_status = response.headers().get("grpc-status").cloned();
                        let mut body = response.into_body();
                        let mut data = Vec::new();
                        while let Some(chunk) = body.data().await {
                            let chunk = chunk?;
                            body.flow_control().release_capacity(chunk.len())?;
                            data.extend_from_slice(&chunk);
                        }
                        let trailers = body.trailers().await?;
                        let status = trailers
                            .as_ref()
                            .and_then(|t| t.get("grpc-status"))
                            .or(header_status.as_ref());
                        anyhow::ensure!(
                            status.context("missing gRPC status")?.to_str()? == "0",
                            "gRPC {method} failed: {trailers:?}"
                        );
                        anyhow::ensure!(data.len() >= 5 && data[0] == 0, "invalid gRPC message");
                        let len = u32::from_be_bytes(data[1..5].try_into()?) as usize;
                        anyhow::ensure!(len == data.len() - 5, "invalid gRPC message length");
                        Ok(mesh::payload::decode(&data[5..])?)
                    }
                }
            })
            .await?
    }
}

fn hotplug_host_requirements() -> petri::requirements::TestCaseRequirements {
    use petri::requirements::OpenVmmHypervisor;
    use petri::requirements::TestCaseRequirements;
    use petri::requirements::TestRequirement;

    TestCaseRequirements::new(
        TestRequirement::OpenVmmHypervisor(OpenVmmHypervisor::Kvm).or(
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
    petri::SimpleTest::new_async(
        "test_grpc_cpu_hotplug",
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
        test_grpc_cpu_hotplug,
    )
    .requirements(hotplug_host_requirements())
    .into(),
]);

async fn test_ttrpc_cpu_hotplug(
    params: petri::PetriTestParams<'_>,
    driver: DefaultDriver,
    artifacts: [ResolvedArtifact; 3],
) -> anyhow::Result<()> {
    test_cpu_hotplug(params, driver, artifacts, Transport::Ttrpc).await
}

async fn test_grpc_cpu_hotplug(
    params: petri::PetriTestParams<'_>,
    driver: DefaultDriver,
    artifacts: [ResolvedArtifact; 3],
) -> anyhow::Result<()> {
    test_cpu_hotplug(params, driver, artifacts, Transport::Grpc).await
}

async fn test_cpu_hotplug(
    params: petri::PetriTestParams<'_>,
    driver: DefaultDriver,
    [openvmm, kernel, initrd]: [ResolvedArtifact; 3],
    transport: Transport,
) -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let socket = temp.path().join("rpc");
    let (mut child, _stderr) = launch_openvmm_server(
        &driver,
        params.log_source,
        &openvmm,
        &socket,
        &temp.path().join("pid"),
        transport.name(),
    )
    .await?;
    let mut client = Client::connect(&driver, &socket, transport).await?;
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
read command
test "$command" = poweroff
trap - EXIT
busybox poweroff -f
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
    client.call(vmservice::Vm::CreateVm, request).await.unwrap();
    let (reader, mut writer) =
        PolledSocket::new(&driver, UnixStream::connect(&serial_path)?)?.split();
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
    client.call(vmservice::Vm::ResumeVm, ()).await.unwrap();
    let mut next_marker = async || -> anyhow::Result<()> {
        CancelContext::new()
            .with_timeout(Duration::from_secs(60))
            .until_cancelled(waits.next().unwrap())
            .await??;
        Ok(())
    };
    next_marker().await?;
    let snapshot = temp.path().join("snapshot");
    let error = client
        .call(
            vmservice::Vm::SaveVm,
            vmservice::SaveVmRequest {
                destination_dir: snapshot.to_string_lossy().into(),
            },
        )
        .await
        .unwrap_err();
    assert!(format!("{error:?}").contains("hotplug"));
    assert!(!snapshot.exists());
    client.call(vmservice::Vm::ResumeVm, ()).await.unwrap();
    for indices in [vec![], vec![32], vec![2, 2]] {
        assert!(
            client
                .call(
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
        let state = client
            .call(
                vmservice::Vm::AddProcessors,
                vmservice::ChangeProcessorsRequest {
                    processor_indices: vec![3],
                },
            )
            .await
            .unwrap();
        assert_eq!(state.present_processors, [0, 1, 3]);
        let state = client
            .call(
                vmservice::Vm::AddProcessors,
                vmservice::ChangeProcessorsRequest {
                    processor_indices: vec![2],
                },
            )
            .await
            .unwrap();
        assert_eq!(state.present_processors, [0, 1, 2, 3]);
        next_marker().await?;
        client.call(vmservice::Vm::PauseVm, ()).await.unwrap();
        let pending = client
            .call(
                vmservice::Vm::RemoveProcessors,
                vmservice::ChangeProcessorsRequest {
                    processor_indices: vec![2, 3],
                },
            )
            .await
            .unwrap();
        assert_eq!(pending.pending_removal, [2, 3]);
        assert!(
            client
                .call(
                    vmservice::Vm::AddProcessors,
                    vmservice::ChangeProcessorsRequest {
                        processor_indices: vec![2, 3]
                    }
                )
                .await
                .is_err()
        );
        client.call(vmservice::Vm::ResumeVm, ()).await.unwrap();
        next_marker().await?;
        CancelContext::new()
            .with_timeout(Duration::from_secs(15))
            .until_cancelled(async {
                let mut timer = pal_async::timer::PolledTimer::new(&driver);
                loop {
                    let state = client
                        .call(vmservice::Vm::GetProcessorState, ())
                        .await
                        .unwrap();
                    anyhow::ensure!(state.error.is_none(), "ejection error: {:?}", state.error);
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
    writer.write_all(b"poweroff\n").await?;
    client.call(vmservice::Vm::WaitVm, ()).await.unwrap();
    client.call(vmservice::Vm::TeardownVm, ()).await.unwrap();
    let _ = client.call(vmservice::Vm::Quit, ()).await;
    anyhow::ensure!(
        child.wait().await?.success(),
        "OpenVMM failed after hotplug"
    );
    Ok(())
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration test for OpenVMM's fd-passing protocol on the TTRPC endpoint.
//!
//! This boots a real `openvmm --rpc` process and drives the bespoke
//! fd-passing protocol (see `openvmm_ttrpc_vmservice/src/resource_passing.md`) over
//! the same Unix socket, then confirms that a descriptor registered on the
//! fd-passing connection is resolvable by name from a *separate* TTRPC
//! `CreateVm` connection via a `TapBackend { fd_name }` NIC.
//! It also boots a pmem device from a passed backing file and checks guest I/O
//! after deregistering the file.
//!
//! The feature is UNIX-only and tap `fd_name` resolution is Linux-only, so this
//! test is gated to `target_os = "linux"` where it is declared in the parent
//! `ttrpc` module.

use anyhow::Context;
use futures::AsyncWriteExt as _;
use guid::Guid;
use mesh::CancelContext;
use openvmm_ttrpc_vmservice as vmservice;
use pal_async::DefaultDriver;
use pal_async::interest::InterestSlot;
use pal_async::interest::PollEvents;
use pal_async::socket::AsSockRef;
use pal_async::socket::PolledSocket;
use pal_async::task::Spawn;
use petri::ResolvedArtifact;
use petri_artifacts_vmm_test::artifacts;
use std::future::poll_fn;
use std::io::IoSlice;
use std::io::Write;
use std::os::fd::AsFd;
use std::os::fd::BorrowedFd;
use std::time::Duration;
use unix_socket::UnixStream;

/// The 4-byte fd-passing handshake magic: `0xFD 'F' 'D' 0x01`.
const HANDSHAKE_MAGIC: [u8; 4] = [0xFD, b'F', b'D', 0x01];

const OPCODE_REGISTER: u8 = 1;
const OPCODE_DEREGISTER: u8 = 2;
const PMEM_NAME: &str = "pmem";

petri::test!(fd_passing_tap, |resolver| {
    let openvmm = resolver.require(artifacts::OPENVMM_NATIVE);
    let kernel = resolver.require(artifacts::loadable::LINUX_DIRECT_TEST_KERNEL_NATIVE);
    let initrd = resolver.require(artifacts::loadable::LINUX_DIRECT_TEST_INITRD_NATIVE);
    let pipette = super::require_pipette(resolver);
    Some([openvmm.erase(), kernel.erase(), initrd.erase(), pipette])
});

async fn fd_passing_tap(
    params: petri::PetriTestParams<'_>,
    driver: DefaultDriver,
    [openvmm, kernel_path, initrd_path, pipette_path]: [ResolvedArtifact; 4],
) -> anyhow::Result<()> {
    let tempdir = tempfile::tempdir()?;
    let socket_path = tempdir.path().join("ttrpc.sock");
    let pidfile_path = tempdir.path().join("openvmm.pid");
    let hvsocket_path = tempdir.path().join("hvsocket");
    let com1_path = tempdir.path().join("com1.sock");
    let pipette_initrd_file = super::pipette_initrd(tempdir.path(), &initrd_path, &pipette_path)?;

    let (mut child, client, stderr_task) = super::launch_openvmm(
        &driver,
        params.log_source,
        &openvmm,
        &socket_path,
        &pidfile_path,
    )
    .await?;

    // Open a dedicated fd-passing connection and exercise the wire protocol
    // against the live server. Async IO keeps the single-threaded executor
    // free to run co-scheduled tasks (e.g. the stderr pump).
    let mut fd_conn = PolledSocket::connect_unix(&driver, &socket_path)
        .await
        .context("connecting fd-passing socket")?;
    super::resource_passing_handshake(&mut fd_conn, HANDSHAKE_MAGIC)
        .await
        .context("fd-passing handshake")?;

    // A real (but non-tap) descriptor to register: one end of a socket
    // pair. The other end is held open so the fd stays valid.
    let (registered_fd, _keepalive) = UnixStream::pair()?;
    let registered_fd = registered_fd.as_fd();

    // Register succeeds.
    let (status, msg) = register(&mut fd_conn, "t0", registered_fd).await?;
    anyhow::ensure!(status == 0, "register 't0' failed: {msg}");
    // Registering the same name again fails; the connection stays usable.
    let (status, _) = register(&mut fd_conn, "t0", registered_fd).await?;
    anyhow::ensure!(status != 0, "duplicate register unexpectedly succeeded");
    // Registering without an attached descriptor fails.
    let (status, _) = register_without_fd(&mut fd_conn, "t2").await?;
    anyhow::ensure!(status != 0, "register without fd unexpectedly succeeded");
    // Deregistering an unknown name fails.
    let (status, _) = deregister(&mut fd_conn, "nope").await?;
    anyhow::ensure!(
        status != 0,
        "deregister of unknown name unexpectedly succeeded"
    );
    // Deregister then re-register so 't0' is available for CreateVm below.
    let (status, _) = deregister(&mut fd_conn, "t0").await?;
    anyhow::ensure!(status == 0, "deregister 't0' failed");
    let (status, msg) = register(&mut fd_conn, "t0", registered_fd).await?;
    anyhow::ensure!(status == 0, "re-register 't0' failed: {msg}");
    // Keep `fd_conn` open until the devices have resolved their resources:
    // names are dropped when the registering connection closes.

    // Negative case: an unregistered `fd_name` fails to resolve during
    // CreateVm, proving the proto -> registry resolution path is wired in.
    let err = client
        .call()
        .start(
            vmservice::Vm::CreateVm,
            create_vm_request(&kernel_path, &initrd_path, "does-not-exist"),
        )
        .await
        .unwrap_err();
    assert!(
        err.message.contains("failed to resolve tap fd"),
        "expected an fd resolution error, got: {}",
        err.message
    );

    // Positive case: a `fd_name` registered on the *fd-passing* connection
    // resolves from this *separate* TTRPC connection, proving both share one
    // global registry. The descriptor is a socket pair, not a real tap, so
    // VM bring-up still fails -- but past resolution, with a different
    // error (never the "failed to resolve" error above).
    let result = client
        .call()
        .start(
            vmservice::Vm::CreateVm,
            create_vm_request(&kernel_path, &initrd_path, "t0"),
        )
        .await;
    match result {
        // Resolution succeeded and the VM was created; tear it back down.
        Ok(()) => {
            let _ = client.call().start(vmservice::Vm::TeardownVm, ()).await;
        }
        Err(err) => assert!(
            !err.message.contains("failed to resolve tap fd"),
            "registered fd_name should have resolved, got: {}",
            err.message
        ),
    }

    let request = super::create_vm_request(
        &kernel_path,
        pipette_initrd_file.path(),
        format!(
            "console={} rdinit=/pipette panic=-1 initcall_blacklist=virtio_vsock_init",
            super::linux_console()
        ),
        vmservice::VmConfig {
            pcie: Some(vmservice::PcieTopologyConfig {
                root_complexes: vec![vmservice::PcieRootComplex {
                    name: "rc0".into(),
                    end_bus: 255,
                    low_mmio: 64 * 1024 * 1024,
                    high_mmio: 1024 * 1024 * 1024,
                    root_ports: vec![super::pcie_root_port(
                        "pmem",
                        false,
                        Some(super::attachment_device(super::virtio_device(super::pmem(
                            vmservice::pmem_backend::Kind::ResourceName(PMEM_NAME.into()),
                        )))),
                    )],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            serial_config: Some(vmservice::SerialConfig {
                ports: vec![vmservice::serial_config::Config {
                    port: 0,
                    socket_path: com1_path.to_string_lossy().into(),
                    connect: false,
                }],
            }),
            hvsocket_config: Some(vmservice::HvSocketConfig {
                path: hvsocket_path.to_string_lossy().into(),
            }),
            ..Default::default()
        },
    );
    let err = client
        .call()
        .start(vmservice::Vm::CreateVm, request.clone())
        .await
        .unwrap_err();
    anyhow::ensure!(
        err.message.contains("failed to resolve pmem backing file"),
        "expected resource lookup failure, got: {}",
        err.message
    );

    let pmem_path = tempdir.path().join("pmem.img");
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&pmem_path)?;
    file.set_len(super::PMEM_SIZE)?;
    file.write_all(super::PMEM_HOST_MARKER.as_bytes())?;
    let (status, msg) = register(&mut fd_conn, PMEM_NAME, file.as_fd()).await?;
    anyhow::ensure!(status == 0, "register '{PMEM_NAME}' failed: {msg}");
    drop(file);

    let mut pipette_listener = super::listen_for_pipette(&driver, &hvsocket_path)?;
    client
        .call()
        .start(vmservice::Vm::CreateVm, request)
        .await
        .map_err(|err| anyhow::anyhow!("CreateVm failed: {}", err.message))?;
    let (status, msg) = deregister(&mut fd_conn, PMEM_NAME).await?;
    anyhow::ensure!(status == 0, "deregister '{PMEM_NAME}' failed: {msg}");
    drop(fd_conn);

    let _com1_task = driver.spawn(
        "com1",
        petri::log_task(
            params.log_source.log_file("linux")?,
            PolledSocket::new(&driver, UnixStream::connect(&com1_path)?)?,
            "linux com1",
        ),
    );
    let waiter = client.call().start(vmservice::Vm::WaitVm, ());
    client
        .call()
        .start(vmservice::Vm::ResumeVm, ())
        .await
        .map_err(|err| anyhow::anyhow!("ResumeVm failed: {}", err.message))?;
    let agent = super::accept_pipette(
        &driver,
        &params,
        &mut pipette_listener,
        Duration::from_mins(2),
    )
    .await?;
    super::wait_for_block_device(&agent, "pmem0").await?;
    super::validate_pmem(&agent, &pmem_path, "pmem0").await?;
    agent.power_off().await?;
    CancelContext::new()
        .with_timeout(Duration::from_mins(1))
        .until_cancelled(waiter)
        .await
        .context("timed out waiting for guest poweroff")?
        .map_err(|err| anyhow::anyhow!("WaitVm failed: {}", err.message))?;
    client
        .call()
        .start(vmservice::Vm::TeardownVm, ())
        .await
        .map_err(|err| anyhow::anyhow!("TeardownVm failed: {}", err.message))?;

    // Shut down openvmm and confirm a clean exit.
    let _ = client.call().start(vmservice::Vm::Quit, ()).await;

    let exit_status = child.wait().await?;
    stderr_task.await?;
    tracing::info!(?exit_status, "openvmm exited");
    assert!(
        exit_status.success(),
        "openvmm exited abnormally: {exit_status:?}"
    );
    assert!(
        !pidfile_path.exists(),
        "pidfile should be removed after exit"
    );
    Ok(())
}

/// Sends a `Register` request carrying `fd` and returns the response.
async fn register(
    sock: &mut PolledSocket<UnixStream>,
    name: &str,
    fd: BorrowedFd<'_>,
) -> anyhow::Result<(u8, String)> {
    let mut frame = vec![OPCODE_REGISTER, name.len() as u8];
    frame.extend_from_slice(name.as_bytes());
    send_frame(sock, &frame, &[fd]).await?;
    super::read_resource_passing_response(sock).await
}

/// Sends a `Register` request with no attached descriptor (an error case).
async fn register_without_fd(
    sock: &mut PolledSocket<UnixStream>,
    name: &str,
) -> anyhow::Result<(u8, String)> {
    let mut frame = vec![OPCODE_REGISTER, name.len() as u8];
    frame.extend_from_slice(name.as_bytes());
    sock.write_all(&frame).await?;
    super::read_resource_passing_response(sock).await
}

/// Sends a `Deregister` request and returns the response.
async fn deregister(
    sock: &mut PolledSocket<UnixStream>,
    name: &str,
) -> anyhow::Result<(u8, String)> {
    let mut frame = vec![OPCODE_DEREGISTER, name.len() as u8];
    frame.extend_from_slice(name.as_bytes());
    sock.write_all(&frame).await?;
    super::read_resource_passing_response(sock).await
}

/// Sends `frame` with `fds` attached, awaiting write readiness so the executor
/// thread is never blocked.
///
/// The descriptors ride on the first `sendmsg` only: once any bytes are
/// accepted the kernel has taken the `SCM_RIGHTS`, so the remainder of a short
/// write is sent with no ancillary data. This both guarantees the whole frame
/// is written and that the fds are delivered exactly once.
async fn send_frame(
    sock: &mut PolledSocket<UnixStream>,
    frame: &[u8],
    fds: &[BorrowedFd<'_>],
) -> anyhow::Result<()> {
    let mut pos = 0;
    while pos < frame.len() {
        // Attach the fds only while nothing has been sent yet.
        let fds: &[BorrowedFd<'_>] = if pos == 0 { fds } else { &[] };
        let n = poll_fn(|cx| {
            sock.poll_io(cx, InterestSlot::Write, PollEvents::OUT, |this| {
                unix_socket::send_with_fds(
                    this.get().as_sock_ref().as_fd(),
                    &[IoSlice::new(&frame[pos..])],
                    fds.iter().copied(),
                )
            })
        })
        .await?;
        anyhow::ensure!(n > 0, "sendmsg accepted 0 bytes");
        pos += n;
    }
    Ok(())
}

/// Builds a minimal direct-boot `CreateVm` request with a single tap NIC whose
/// backing descriptor is resolved by `fd_name`.
fn create_vm_request(
    kernel_path: &ResolvedArtifact,
    initrd_path: &ResolvedArtifact,
    fd_name: &str,
) -> vmservice::CreateVmRequest {
    super::create_vm_request(
        kernel_path,
        initrd_path.get(),
        format!(
            "console={} rdinit=/bin/busybox panic=-1 -- poweroff -f",
            super::linux_console()
        ),
        vmservice::VmConfig {
            devices_config: Some(vmservice::DevicesConfig {
                nic_config: vec![vmservice::NicConfig {
                    nic_id: Guid::new_random().to_string(),
                    mac_address: "00-15-5D-12-12-14".to_string(),
                    backend: Some(vmservice::nic_config::Backend::Tap(vmservice::TapBackend {
                        source: Some(vmservice::tap_backend::Source::FdName(fd_name.to_string())),
                    })),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        },
    )
}

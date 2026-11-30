// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Exercises a passed pmem backing file after its registration is removed.

use anyhow::Context;
use mesh::CancelContext;
use openvmm_ttrpc_vmservice as vmservice;
use pal_async::DefaultDriver;
use pal_async::socket::PolledSocket;
use pal_async::task::Spawn;
use petri::ResolvedArtifact;
use petri_artifacts_vmm_test::artifacts;
use std::io::Write;
use std::time::Duration;
use unix_socket::UnixStream;

const RESOURCE_NAME: &str = "pmem";

petri::test!(resource_passing_pmem, |resolver| {
    Some([
        resolver.require(artifacts::OPENVMM_NATIVE).erase(),
        resolver
            .require(artifacts::loadable::LINUX_DIRECT_TEST_KERNEL_NATIVE)
            .erase(),
        resolver
            .require(artifacts::loadable::LINUX_DIRECT_TEST_INITRD_NATIVE)
            .erase(),
        super::require_pipette(resolver),
    ])
});

async fn resource_passing_pmem(
    params: petri::PetriTestParams<'_>,
    driver: DefaultDriver,
    [openvmm, kernel, initrd, pipette]: [ResolvedArtifact; 4],
) -> anyhow::Result<()> {
    let tempdir = tempfile::tempdir()?;
    let socket_path = tempdir.path().join("ttrpc.sock");
    let com1_path = tempdir.path().join("com1.sock");
    let hvsocket_path = tempdir.path().join("hvsocket");
    let pmem_path = tempdir.path().join("pmem.img");
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&pmem_path)?;
    file.set_len(super::PMEM_SIZE)?;
    file.write_all(super::PMEM_HOST_MARKER.as_bytes())?;
    let initrd = super::pipette_initrd(tempdir.path(), &initrd, &pipette)?;

    // Inheritance stands in for DuplicateHandle into the OpenVMM process.
    #[cfg(windows)]
    let inherited = {
        use pal::windows::BorrowedHandleExt;
        use std::os::windows::io::AsHandle;
        file.as_handle().duplicate(true, None)?
    };
    let (mut child, client, stderr_task) = super::launch_openvmm(
        &driver,
        &params,
        &openvmm,
        &socket_path,
        &tempdir.path().join("openvmm.pid"),
    )
    .await?;
    let mut conn = PolledSocket::connect_unix(&driver, &socket_path).await?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd;
        super::resource_passing_handshake(&mut conn, [0xFD, b'F', b'D', 1]).await?;
        let (status, msg) =
            super::fd_passing::register(&mut conn, RESOURCE_NAME, file.as_fd()).await?;
        anyhow::ensure!(status == 0, "register pmem failed: {msg}");
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let value = inherited.as_raw_handle() as u64;
        drop(inherited);
        super::resource_passing_handshake(&mut conn, [0xFD, b'H', b'P', 1]).await?;
        let (status, msg) =
            super::handle_passing::request(&mut conn, 1, RESOURCE_NAME, Some(value)).await?;
        anyhow::ensure!(status == 0, "register pmem failed: {msg}");
    }
    drop(file);

    let request = |name: &str| vmservice::CreateVmRequest {
        config: Some(vmservice::VmConfig {
            memory_config: Some(vmservice::MemoryConfig {
                memory_mb: 256,
                ..Default::default()
            }),
            boot_config: Some(vmservice::vm_config::BootConfig::DirectBoot(
                vmservice::DirectBoot {
                    kernel_path: kernel.get().to_string_lossy().into(),
                    initrd_path: initrd.path().to_string_lossy().into(),
                    kernel_cmdline: format!(
                        "console={} rdinit=/pipette panic=-1 initcall_blacklist=virtio_vsock_init",
                        super::linux_console()
                    ),
                },
            )),
            pcie: Some(vmservice::PcieTopologyConfig {
                root_complexes: vec![vmservice::PcieRootComplex {
                    name: "rc0".into(),
                    end_bus: 255,
                    low_mmio: 64 * 1024 * 1024,
                    high_mmio: 1024 * 1024 * 1024,
                    root_ports: vec![super::pcie_root_port(
                        "pmem",
                        false,
                        Some(super::attachment_device(super::virtio_device(
                            vmservice::virtio_device::Kind::Pmem(vmservice::VirtioPmem {
                                backend: Some(vmservice::PmemBackend {
                                    kind: Some(vmservice::pmem_backend::Kind::ResourceName(
                                        name.into(),
                                    )),
                                }),
                                read_only: false,
                            }),
                        ))),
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
        }),
        log_id: String::new(),
    };
    let err = client
        .call()
        .start(vmservice::Vm::CreateVm, request("missing"))
        .await
        .unwrap_err();
    anyhow::ensure!(
        err.message.contains("failed to resolve pmem backing file"),
        "expected resource lookup failure, got: {}",
        err.message
    );
    let mut listener = super::listen_for_pipette(&driver, &hvsocket_path)?;
    client
        .call()
        .start(vmservice::Vm::CreateVm, request(RESOURCE_NAME))
        .await
        .map_err(|err| anyhow::anyhow!("CreateVm failed: {}", err.message))?;

    #[cfg(target_os = "linux")]
    let (status, msg) = super::fd_passing::deregister(&mut conn, RESOURCE_NAME).await?;
    #[cfg(windows)]
    let (status, msg) = super::handle_passing::request(&mut conn, 2, RESOURCE_NAME, None).await?;
    anyhow::ensure!(status == 0, "deregister pmem failed: {msg}");
    drop(conn);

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
    let agent =
        super::accept_pipette(&driver, &params, &mut listener, Duration::from_mins(2)).await?;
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
    let _ = client.call().start(vmservice::Vm::Quit, ()).await;
    let status = child.wait().await?;
    stderr_task.await?;
    anyhow::ensure!(status.success(), "OpenVMM exited with {status}");
    Ok(())
}

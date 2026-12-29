// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Worker for the prototype gRPC/ttrpc management endpoint.

#![cfg(any(feature = "ttrpc", feature = "grpc"))]

// Clients pass OS resources to the server by name: file descriptors via the
// fd-passing protocol on unix (`SCM_RIGHTS`), and handles via the
// handle-passing protocol on Windows (`DuplicateHandle`). Both are built on the
// platform-independent core in `resource_passing`; each platform module
// provides only its `Connection` transport, selected here as
// `resource_transport`.
#[cfg(unix)]
mod fd_passing;
#[cfg(windows)]
mod handle_passing;
mod operation_gate;
mod resource_passing;

cfg_select! {
    unix => {
        use fd_passing as resource_transport;
    }
    windows => {
        use handle_passing as resource_transport;
    }
}
use operation_gate::VmOperation;
use operation_gate::VmOperationGate;
use operation_gate::VmOperationGuard;

/// The registry of OS resources (fds or handles) passed in by clients, keyed by
/// client-chosen name.
type ResourceRegistry = resource_passing::Registry<
    <resource_transport::Connection as resource_passing::Transport>::Resource,
>;

use crate::cli_args::DiskCliKind;
use crate::cli_args::GuestPowerAction;
use crate::cli_args::ProvisionCondition;
use crate::meshworker::VmmMesh;
use crate::meshworker::WorkerMode;
use crate::serial_io::bind_serial;
use crate::serial_io::connect_serial;
use crate::serial_io::file_serial;
use crate::vm_controller::GuestPowerActions;
use crate::vm_controller::InspectTarget;
use crate::vm_controller::VmController;
use crate::vm_controller::VmControllerEvent;
use crate::vm_controller::VmControllerRpc;
use anyhow::Context;
use anyhow::anyhow;
use anyhow::bail;
use chipset_resources::acpi_power_button::PowerButtonRpc;
use futures::FutureExt;
use futures::StreamExt;
use guid::Guid;
use hyperv_ic_resources::shutdown::ShutdownIcHandle;
use hyperv_ic_resources::shutdown::ShutdownParams;
use hyperv_ic_resources::shutdown::ShutdownResult;
use hyperv_ic_resources::shutdown::ShutdownRpc;
use hyperv_ic_resources::shutdown::ShutdownType;
use inspect::InspectionBuilder;
use inspect_proto::InspectResponse2;
use inspect_proto::InspectService;
use inspect_proto::UpdateResponse2;
use memory_range::MemoryRange;
use mesh::CancelReason;
use mesh::MeshPayload;
use mesh::error::RemoteError;
use mesh::rpc::RpcSend;
use mesh_rpc::service::Code;
use mesh_rpc::service::Status;
use mesh_worker::Worker;
use mesh_worker::WorkerId;
use mesh_worker::WorkerRpc;
use net_backend_resources::consomme::ConsommeRequest;
use net_backend_resources::consomme::DnsRecordConfig;
use net_backend_resources::consomme::HostPort;
use net_backend_resources::consomme::HostPortConfig;
use net_backend_resources::consomme::HostPortProtocol;
use net_backend_resources::mac_address::MacAddress;
use netvsp_resources::NetvspHandle;
use openvmm_defs::config::ArchTopologyConfig;
use openvmm_defs::config::Config;
use openvmm_defs::config::DEFAULT_ACPI_POWER_BUTTON_IRQ_X64;
use openvmm_defs::config::DEFAULT_ACPI_POWER_BUTTON_SPI_AARCH64;
use openvmm_defs::config::DeviceVtl;
use openvmm_defs::config::HypervisorConfig;
use openvmm_defs::config::IgvmPersonality;
use openvmm_defs::config::IsolationType;
use openvmm_defs::config::LoadMode;
use openvmm_defs::config::MemoryConfig;
use openvmm_defs::config::NumaDistance;
use openvmm_defs::config::NumaNode;
use openvmm_defs::config::NumaTopology;
use openvmm_defs::config::PcieDeviceConfig;
use openvmm_defs::config::PcieGenericInitiatorConfig;
use openvmm_defs::config::PcieHotplugMode;
use openvmm_defs::config::PcieMmioRangeConfig;
use openvmm_defs::config::PciePortConfig;
use openvmm_defs::config::PcieRootComplexConfig;
use openvmm_defs::config::PcieSwitchConfig;
use openvmm_defs::config::ProcessorTopologyConfig;
use openvmm_defs::config::UefiConsoleMode;
use openvmm_defs::config::VirtioBus;
use openvmm_defs::config::VmbusConfig;
use openvmm_defs::config::VpAssignment;
use openvmm_defs::config::VpciDeviceConfig;
use openvmm_defs::config::Vtl2BaseAddressType;
use openvmm_defs::rpc::PcieRemovalMode;
use openvmm_defs::rpc::VmRpc;
use openvmm_defs::worker::GuestRamSource;
use openvmm_defs::worker::VM_WORKER;
use openvmm_defs::worker::VmWorkerParameters;
use openvmm_helpers::config::supports_acpi_power_button;
use openvmm_helpers::disk::OpenDiskOptions;
use openvmm_helpers::disk::open_disk_type;
use openvmm_ttrpc_vmservice as vmservice;
use pal_async::DefaultDriver;
use pal_async::DefaultPool;
use pal_async::task::Spawn;
use pal_async::task::Task;
use sandbox::profiles::SandboxRole;
use scsidisk_resources::SimpleScsiDiskHandle;
use std::fs::File;
use std::future::Future;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use storvsp_resources::ScsiControllerHandle;
use storvsp_resources::ScsiControllerRequest;
use storvsp_resources::ScsiDeviceAndPath;
use unicycle::FuturesUnordered;
use unix_socket::UnixListener;
use virtio_resources::VirtioPciDeviceHandle;
use vm_manifest_builder::VmManifestBuilder;
use vm_resource::IntoResource;
use vm_resource::Resource;
use vm_resource::kind::DiskHandleKind;
use vm_resource::kind::NetEndpointHandleKind;
use vm_resource::kind::PciDeviceHandleKind;
use vm_resource::kind::SerialBackendHandle;
use vm_resource::kind::VirtioDeviceHandle;
use vm_resource::kind::VmbusDeviceHandleKind;
use vmgs_resources::GuestStateEncryptionPolicy;
use vmgs_resources::VmgsResource;
use vmservice::uefi::initial_variables::SecureBootTemplate;

#[cfg(guest_arch = "aarch64")]
fn parse_aarch64_topology_overrides(
    cfg: &vmservice::ProcessorAarch64Config,
) -> Result<ArchTopologyConfig, anyhow::Error> {
    use openvmm_defs::config as dc;
    use vmservice::processor_aarch64_config as pc;

    let mut topology_config = dc::Aarch64TopologyConfig::default();
    if let Some(gic_msi) = &cfg.gic_msi_config {
        match gic_msi {
            pc::GicMsiConfig::MsiIts(_) => topology_config.gic_msi = dc::GicMsiConfig::Its,
            pc::GicMsiConfig::MsiV2m(v2m) => {
                topology_config.gic_msi = dc::GicMsiConfig::V2m {
                    spi_count: v2m.spi_count,
                }
            }
        }
    }
    Ok(ArchTopologyConfig::Aarch64(topology_config))
}

fn parse_arch_topology_overrides(
    processor_cfg: Option<&vmservice::ProcessorConfig>,
) -> Result<Option<ArchTopologyConfig>, anyhow::Error> {
    use vmservice::processor_config::ArchConfig as ProtoArchConfig;

    match processor_cfg.and_then(|cfg| cfg.arch_config.as_ref()) {
        Some(ProtoArchConfig::X86(_)) => {
            cfg_select! {
                guest_arch = "x86_64" => Ok(None), // No overrides on type currently.
                _ => bail!("x86 topology overrides not supported on current arch"),
            }
        }
        Some(ProtoArchConfig::Aarch64(aarch64)) => {
            cfg_select! {
                guest_arch = "aarch64" => Ok(Some(parse_aarch64_topology_overrides(aarch64)?)),
                _ => {{
                    let _ = aarch64;
                    bail!("aarch64 topology overrides not supported on current arch")
                }},
            }
        }
        None => Ok(None),
    }
}

#[derive(mesh::MeshPayload)]
pub struct Parameters {
    pub listener: UnixListener,
    pub transport: RpcTransport,
    pub exit_code: mesh::OneshotSender<i32>,
    pub worker_mode: WorkerMode,
    pub trace_dir: Option<Vec<u8>>,
}

#[derive(Copy, Clone, mesh::MeshPayload)]
pub enum RpcTransport {
    Ttrpc,
    Grpc,
    /// Auto-detect ttrpc vs. gRPC per connection, based on the first byte of
    /// the stream.
    Auto,
}

impl std::fmt::Display for RpcTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(match self {
            RpcTransport::Ttrpc => "ttrpc",
            RpcTransport::Grpc => "grpc",
            RpcTransport::Auto => "auto",
        })
    }
}

#[derive(Copy, Clone)]
enum ResolvedTransport {
    #[cfg(feature = "ttrpc")]
    Ttrpc,
    #[cfg(feature = "grpc")]
    Grpc,
    Auto,
}

impl ResolvedTransport {
    /// Returns whether ttrpc connections are permitted in this mode.
    #[cfg(feature = "ttrpc")]
    fn allows_ttrpc(self) -> bool {
        match self {
            ResolvedTransport::Ttrpc => true,
            #[cfg(feature = "grpc")]
            ResolvedTransport::Grpc => false,
            ResolvedTransport::Auto => true,
        }
    }

    /// Returns whether gRPC connections are permitted in this mode.
    #[cfg(feature = "grpc")]
    fn allows_grpc(self) -> bool {
        match self {
            #[cfg(feature = "ttrpc")]
            ResolvedTransport::Ttrpc => false,
            ResolvedTransport::Grpc => true,
            ResolvedTransport::Auto => true,
        }
    }
}

/// The RPC server accept loop.
///
/// This owns the accept loop rather than delegating to
/// [`mesh_rpc::Server::run`], so that the protocol used for each connection can
/// be chosen based on the compiled-in features and the configured transport,
/// including auto-detecting ttrpc vs. gRPC from the first byte on the wire.
///
/// Neither ttrpc nor gRPC has an explicit negotiation phase, but their first
/// byte on the wire is distinct, so a single non-consuming peek is enough to
/// classify a connection:
///
/// * ttrpc frames begin with a big-endian `u32` length field whose most
///   significant byte is always zero (messages are capped well under 16 MiB),
///   so the first byte is `0x00`.
/// * gRPC uses HTTP/2 cleartext, whose client connection preface begins with
///   the ASCII bytes `"PRI "`, so the first byte is `b'P'`.
/// * The OpenVMM fd-passing (unix) and handle-passing (Windows) protocols begin
///   with a handshake whose first byte is `0xFD`, distinct from both of the
///   above.
mod dispatch {
    use super::ResolvedTransport;
    use super::ResourceRegistry;
    use futures::FutureExt;
    use pal_async::driver::Driver;
    use pal_async::socket::AsSockRef;
    use pal_async::socket::PolledSocket;
    use std::io::Read;
    use std::io::Write;
    use unicycle::FuturesUnordered;
    use unix_socket::UnixListener;
    use unix_socket::UnixStream;

    /// Runs the RPC server, listening on `listener` and servicing connections
    /// until `cancel`, dispatching each connection according to `transport`.
    pub(super) async fn run(
        server: &mesh_rpc::Server,
        driver: &(impl Driver + ?Sized),
        listener: UnixListener,
        cancel: mesh::OneshotReceiver<()>,
        transport: ResolvedTransport,
        registry: ResourceRegistry,
    ) -> anyhow::Result<()> {
        let mut listener = PolledSocket::new(driver, listener)?;
        let mut tasks = FuturesUnordered::new();
        let mut cancel = cancel.fuse();
        loop {
            let conn = futures::select! { // merge semantics
                r = listener.accept().fuse() => r,
                _ = tasks.next() => continue,
                _ = cancel => break,
            };
            if let Ok(conn) = conn.and_then(|(conn, _)| PolledSocket::new(driver, conn)) {
                let registry = registry.clone();
                tasks.push(async move {
                    let _ = serve(server, conn, transport, &registry)
                        .await
                        .map_err(|err| {
                            tracing::error!(
                                error = err.as_ref() as &dyn std::error::Error,
                                "connection error"
                            )
                        });
                });
            }
        }
        Ok(())
    }

    /// Services a single connection.
    ///
    /// The protocol is always determined by peeking the first byte of the
    /// stream; the configured `transport` only restricts which protocols are
    /// permitted (e.g. a ttrpc-only server rejects a gRPC client).
    async fn serve(
        server: &mesh_rpc::Server,
        mut conn: PolledSocket<UnixStream>,
        transport: ResolvedTransport,
        registry: &ResourceRegistry,
    ) -> anyhow::Result<()> {
        // Wait for the client to send data (returning early if it hangs up
        // first) and classify the protocol from its first byte.
        let Some(first_byte) = peek_first_byte(&mut conn).await? else {
            return Ok(());
        };

        // The fd-passing (UNIX) and handle-passing (Windows) protocols are
        // allowed in every transport mode; they share the socket with
        // ttrpc/gRPC and are selected by their common magic first byte.
        match first_byte {
            #[cfg(feature = "ttrpc")]
            0x00 if transport.allows_ttrpc() => server.serve_connection(conn).await,
            #[cfg(feature = "grpc")]
            b'P' if transport.allows_grpc() => server.serve_connection_grpc(conn).await,
            super::resource_passing::wire::MAGIC_FIRST_BYTE => {
                let mut conn = super::resource_transport::Connection::new(conn);
                super::resource_passing::serve(&mut conn, registry).await
            }
            byte => {
                anyhow::bail!("unrecognized or disallowed rpc protocol (first byte {byte:#04x})")
            }
        }
    }

    /// Waits for the first byte of the stream to be available and returns it
    /// without consuming it, so the chosen protocol handler sees a pristine
    /// stream.
    ///
    /// Returns `None` if the peer closed the connection before sending any data.
    async fn peek_first_byte(
        conn: &mut PolledSocket<impl AsSockRef + Read + Write>,
    ) -> std::io::Result<Option<u8>> {
        let mut buf = [0u8; 1];
        let n = conn.peek(&mut buf).await?;
        Ok((n != 0).then_some(buf[0]))
    }
}

pub struct TtrpcWorker {
    listener: UnixListener,
    transport: ResolvedTransport,
    exit_code: mesh::OneshotSender<i32>,
    worker_mode: WorkerMode,
    trace_dir: Option<PathBuf>,
}

pub const TTRPC_WORKER: WorkerId<Parameters> = WorkerId::new("TtrpcWorker");

impl Worker for TtrpcWorker {
    type Parameters = Parameters;
    type State = ();
    const ID: WorkerId<Self::Parameters> = TTRPC_WORKER;

    fn new(parameters: Self::Parameters) -> anyhow::Result<Self> {
        Ok(Self {
            listener: parameters.listener,
            exit_code: parameters.exit_code,
            transport: match parameters.transport {
                #[cfg(feature = "ttrpc")]
                RpcTransport::Ttrpc => ResolvedTransport::Ttrpc,
                #[cfg(feature = "grpc")]
                RpcTransport::Grpc => ResolvedTransport::Grpc,
                RpcTransport::Auto => ResolvedTransport::Auto,
                #[expect(clippy::allow_attributes)]
                #[allow(unreachable_patterns)]
                transport => bail!("unsupported transport {transport}"),
            },
            worker_mode: parameters.worker_mode,
            trace_dir: cfg_select! {
                target_os = "linux" => {{
                    use std::os::unix::ffi::OsStringExt;
                    parameters.trace_dir.map(|path| std::ffi::OsString::from_vec(path).into())
                }}
                _ => None,
            },
        })
    }

    fn restart(_state: Self::State) -> anyhow::Result<Self> {
        bail!("not yet supported");
    }

    fn run(self, recv: mesh::Receiver<WorkerRpc<Self::State>>) -> anyhow::Result<()> {
        DefaultPool::run_with(async |driver| {
            let (gated_cancel_ctx, gated_cancel) = mesh::CancelContext::new().with_cancel();
            let mut service = VmService {
                driver,
                vm: None,
                vm_controller: None,
                vm_controller_events: None,
                controller_task: None,
                wait_vm_response: None,
                lifecycle: VmLifecycle::Uninitialized,
                snapshot_saved: false,
                memory_backing_file: None,
                rpc_tasks: FuturesUnordered::new(),
                operation_gate: VmOperationGate::default(),
                save_guard: None,
                gated_tasks: Vec::new(),
                gated_cancel_ctx,
                gated_cancel,
                transport: self.transport,
                registry: ResourceRegistry::default(),
                worker_mode: self.worker_mode,
                trace_dir: self.trace_dir,
            };
            let code = service.run(self.listener, recv).await?;
            self.exit_code.send(code);
            Ok(())
        })
    }
}

impl VmService {
    async fn run(
        &mut self,
        listener: UnixListener,
        mut recv: mesh::Receiver<WorkerRpc<()>>,
    ) -> anyhow::Result<i32> {
        let mut server = mesh_rpc::Server::new();
        let mut vm_service_recv = server.add_service::<vmservice::Vm>();
        let mut inspect_service_recv = server.add_service::<InspectService>();

        let transport = self.transport;
        let registry = self.registry.clone();
        let (cancel_send, cancel_recv) = mesh::oneshot();
        let server_task = self.driver.spawn("ttrpc-server", {
            let driver = self.driver.clone();
            async move {
                let r = dispatch::run(&server, &driver, listener, cancel_recv, transport, registry)
                    .await;
                match &r {
                    Ok(()) => tracing::debug!("ttrpc server shutting down"),
                    Err(err) => tracing::error!(
                        error = err.as_ref() as &dyn std::error::Error,
                        "ttrpc server error"
                    ),
                }
                r
            }
        });

        let quit = loop {
            // Take the controller events receiver out of self so it can be
            // polled in the select without borrowing self.
            let mut ctrl_events = self.vm_controller_events.take();
            let ctrl_fut = async {
                match &mut ctrl_events {
                    Some(recv) => recv.next().await,
                    None => std::future::pending().await,
                }
            };

            // Clone the WaitVm cancel context so we can poll it without
            // borrowing self.
            let mut wait_cancel_ctx = self.wait_vm_response.as_mut().map(|(ctx, _)| ctx.clone());
            let wait_cancel_fut = async {
                match &mut wait_cancel_ctx {
                    Some(ctx) => Some(ctx.cancelled().await),
                    None => std::future::pending().await,
                }
            };

            enum Action {
                VmService(Box<Option<(mesh::CancelContext, vmservice::Vm)>>),
                InspectService(Option<(mesh::CancelContext, InspectService)>),
                WorkerRpc(Result<WorkerRpc<()>, mesh::RecvError>),
                ControllerEvent(Option<VmControllerEvent>),
                WaitVmCancelled(CancelReason),
                RpcCompleted,
            }

            let action = futures::select! { // merge semantics
                m = vm_service_recv.next() => Action::VmService(Box::new(m)),
                m = inspect_service_recv.next() => Action::InspectService(m),
                r = recv.recv().fuse() => Action::WorkerRpc(r),
                e = ctrl_fut.fuse() => Action::ControllerEvent(e),
                reason = wait_cancel_fut.fuse() => Action::WaitVmCancelled(reason.unwrap()),
                _ = self.rpc_tasks.next() => Action::RpcCompleted,
            };

            // Restore controller events (unless the channel closed).
            if let Action::ControllerEvent(None) = &action {
                tracing::debug!("controller event channel closed");
            } else {
                self.vm_controller_events = ctrl_events;
            }

            match action {
                Action::VmService(message) => match *message {
                    Some((ctx, message)) => match self.handle(ctx, message).await {
                        HandleAction::None => (),
                        HandleAction::Quit => break true,
                    },
                    None => {
                        tracing::debug!("no more ttrpc requests");
                        break false;
                    }
                },
                Action::InspectService(Some((ctx, message))) => {
                    self.handle_inspect(ctx, message).await;
                }
                Action::InspectService(None) => {
                    tracing::debug!("no more ttrpc requests");
                    break false;
                }
                Action::WorkerRpc(Ok(WorkerRpc::Restart(rpc))) => {
                    rpc.complete(Err(RemoteError::new(anyhow::anyhow!("not supported"))));
                }
                Action::WorkerRpc(Ok(WorkerRpc::Inspect(_))) => (),
                Action::WorkerRpc(Ok(WorkerRpc::Stop)) => {
                    tracing::info!("ttrpc worker stopping");
                    break false;
                }
                Action::WorkerRpc(Err(err)) => {
                    tracing::info!(
                        error = &err as &dyn std::error::Error,
                        "ttrpc worker tearing down"
                    );
                    break false;
                }
                Action::ControllerEvent(Some(event)) => {
                    if let Some(code) = self.handle_controller_event(event) {
                        // Like the CLI exit path, do not wait for parked VM
                        // workers or in-flight RPCs to finish teardown.
                        return Ok(code);
                    }
                }
                Action::ControllerEvent(None) => {} // handled above
                Action::WaitVmCancelled(reason) => {
                    tracing::debug!("WaitVm client cancelled");
                    if let Some((_, response)) = self.wait_vm_response.take() {
                        response.send(Err(grpc_error(anyhow::Error::new(reason))));
                    }
                }
                Action::RpcCompleted => {}
            }
        };

        // Cancel in-flight device and resource changes; see `cancel_gated_tasks`.
        self.cancel_gated_tasks().await;

        // If the controller is still alive (non-Quit exit), shut it down.
        if !quit {
            if let Some(controller) = self.vm_controller.take() {
                controller.send(VmControllerRpc::Quit);
            }
        }
        if let Some(task) = self.controller_task.take() {
            task.await;
        }

        // Complete any pending WaitVm with an error.
        if let Some((_, response)) = self.wait_vm_response.take() {
            response.send(Err(grpc_error(anyhow!("server shutting down"))));
        }

        // Drain any remaining RPCs.
        while self.rpc_tasks.next().await.is_some() {}
        if let Some(vm) = self.vm.take() {
            let _ = Arc::try_unwrap(vm).ok().expect("no more VM references");
        }
        drop(cancel_send);
        server_task.await?;
        Ok(0)
    }

    fn start_rpc<F, R>(
        &mut self,
        response: mesh::OneshotSender<Result<R, Status>>,
        r: anyhow::Result<F>,
    ) where
        F: 'static + Future<Output = anyhow::Result<R>> + Send,
        R: 'static + MeshPayload + Send,
    {
        match r {
            Ok(fut) => {
                let task = self.driver.spawn("ttrpc-rpc", async move {
                    response.send(map_grpc(fut.await));
                });
                self.rpc_tasks.push(task);
            }
            Err(err) => response.send(Err(grpc_error(err))),
        }
    }

    fn ensure_vm_mutation_allowed(&self, operation: &str) -> anyhow::Result<()> {
        if self.snapshot_saved {
            return Err(anyhow::Error::new(Code::FailedPrecondition).context(format!(
                "{operation} is not allowed after SaveVM; only PropertiesVM, WaitVM, and Quit are allowed"
            )));
        }
        Ok(())
    }

    fn complete_wait_vm(&mut self) {
        if let Some((_, response)) = self.wait_vm_response.take() {
            response.send(Ok(()));
        }
    }

    /// Like [`Self::start_rpc`], but admits the operation through the
    /// VM-mutation gate first. `build` runs only after admission, so a rejected
    /// operation has no side effects, and the gate is held until the operation
    /// completes or is cancelled by a terminal operation (see
    /// [`Self::cancel_gated_tasks`]).
    fn start_gated_rpc<F, R>(
        &mut self,
        operation: VmOperation,
        response: mesh::OneshotSender<Result<R, Status>>,
        build: impl FnOnce(&Self) -> anyhow::Result<F>,
    ) where
        F: 'static + Future<Output = anyhow::Result<R>> + Send,
        R: 'static + MeshPayload + Send,
    {
        if let Err(err) = self.ensure_vm_mutation_allowed("device or resource modification") {
            response.send(Err(grpc_error(err)));
            return;
        }
        let fut = match self
            .operation_gate
            .try_acquire(operation)
            .and_then(|guard| build(self).map(|fut| (guard, fut)))
        {
            Ok(v) => v,
            Err(err) => {
                response.send(Err(grpc_error(err)));
                return;
            }
        };
        let (guard, fut) = fut;
        let mut cancel = self.gated_cancel_ctx.clone();
        let task = self.driver.spawn("ttrpc-gated-rpc", async move {
            let r = match cancel.until_cancelled(fut).await {
                Ok(r) => r,
                Err(_) => Err(anyhow::Error::new(Code::Cancelled))
                    .context("cancelled because the VM is being torn down"),
            };
            drop(guard);
            response.send(map_grpc(r));
        });
        self.gated_tasks.retain(|task| !task.is_finished());
        self.gated_tasks.push(task);
    }

    /// Cancels every in-flight gated background operation and waits for it to
    /// finish, so it releases the gate and any device RPC channel it holds.
    ///
    /// Used by the terminal operations (teardown and quit), which must always
    /// make progress: an in-flight device or resource change has no meaning
    /// once the VM is destroyed, and one can otherwise wait forever (for
    /// example, a Consomme port change whose NIC is not processing its queue).
    /// The cancelled callers receive `CANCELLED`. Only the service-side wait
    /// is cancelled; a request already delivered to the VM is completed or
    /// discarded when the VM worker stops, and if the worker is blocked on it
    /// (for example, on an unresponsive device backend), stopping the worker
    /// waits for it.
    ///
    /// Cancellation drops the operation's future, so gated futures must be
    /// safe to drop at any await point. Today they await only RPC replies and
    /// blocking file I/O. They must not issue io_uring I/O on the service
    /// driver, whose in-flight futures abort the process if dropped.
    async fn cancel_gated_tasks(&mut self) {
        let (ctx, cancel) = mesh::CancelContext::new().with_cancel();
        self.gated_cancel_ctx = ctx;
        std::mem::replace(&mut self.gated_cancel, cancel).cancel();
        futures::future::join_all(self.gated_tasks.drain(..)).await;
    }
}

struct Vm {
    worker_rpc: mesh::Sender<VmRpc>,
    pcie_removals: parking_lot::Mutex<std::collections::HashMap<Guid, PcieRemoval>>,
    shutdown_rpc: Option<mesh::Sender<ShutdownRpc>>,
    acpi_power_button_rpc: Option<mesh::Sender<PowerButtonRpc>>,
    scsi_rpc: Option<mesh::Sender<ScsiControllerRequest>>,
    consomme_rpc: std::collections::HashMap<Guid, mesh::Sender<ConsommeRequest>>,
    iommufds: Arc<IommufdContexts>,
}

struct PcieRemoval {
    port_name: String,
    mode: PcieRemovalMode,
    state: PcieRemovalState,
}

enum PcieRemovalState {
    Pending(mesh::rpc::PendingFailableRpc<()>, VmOperationGuard),
    Complete(vmservice::GetPcieRemovalStatusResponse, std::time::Instant),
}

impl PcieRemoval {
    fn refresh(&mut self, now: std::time::Instant) {
        use vmservice::get_pcie_removal_status_response::Outcome;
        if let PcieRemovalState::Pending(future, _guard) = &mut self.state
            && let Some(result) = future.now_or_never()
        {
            let (outcome, error) = match result {
                Ok(()) => (Outcome::Removed, String::new()),
                Err(error) => (Outcome::Failed, format!("{error:#}")),
            };
            self.state = PcieRemovalState::Complete(
                vmservice::GetPcieRemovalStatusResponse {
                    outcome: outcome as i32,
                    error,
                },
                now,
            );
        }
    }
}

const PCIE_REMOVAL_RETENTION: Duration = Duration::from_secs(600);
const MAX_PCIE_REMOVALS: usize = 1024;

fn pcie_removal_request_id(id: &str) -> anyhow::Result<Guid> {
    id.parse().map_err(|_| {
        anyhow!(Code::InvalidArgument).context("PCIe removal request ID must be a GUID")
    })
}

impl Vm {
    fn pcie_removals(
        &self,
    ) -> parking_lot::MutexGuard<'_, std::collections::HashMap<Guid, PcieRemoval>> {
        let now = std::time::Instant::now();
        let mut operations = self.pcie_removals.lock();
        operations.retain(|_, operation| {
            operation.refresh(now);
            match &operation.state {
                PcieRemovalState::Pending(_, _) => true,
                PcieRemovalState::Complete(_, completed) => {
                    now.duration_since(*completed) < PCIE_REMOVAL_RETENTION
                }
            }
        });
        operations
    }

    fn consomme_rpc(&self, nic_id: Guid) -> anyhow::Result<mesh::Sender<ConsommeRequest>> {
        self.consomme_rpc
            .get(&nic_id)
            .cloned()
            .with_context(|| format!("no consomme NIC {nic_id}"))
    }
}

#[derive(Default)]
struct IommufdContexts {
    #[cfg(target_os = "linux")]
    files: std::collections::HashMap<String, File>,
}

impl IommufdContexts {
    fn new(configs: Vec<vmservice::IommufdConfig>) -> anyhow::Result<Self> {
        let mut ids = std::collections::HashSet::new();
        for config in &configs {
            anyhow::ensure!(
                !config.id.is_empty(),
                "iommufd context ID must not be empty"
            );
            anyhow::ensure!(
                ids.insert(&config.id),
                "duplicate iommufd context ID {}",
                config.id
            );
        }

        cfg_select! {
            target_os = "linux" => {{
                let files = configs
                    .into_iter()
                    .map(|config| {
                        let file = File::options()
                            .read(true)
                            .write(true)
                            .open("/dev/iommu")
                            .with_context(|| {
                                format!("failed to open /dev/iommu for {}", config.id)
                            })?;
                        Ok((config.id, file))
                    })
                    .collect::<anyhow::Result<_>>()?;
                Ok(Self { files })
            }}
            _ => {{
                anyhow::ensure!(configs.is_empty(), "iommufd is only supported on Linux");
                Ok(Self::default())
            }}
        }
    }

    #[cfg(target_os = "linux")]
    fn get(&self, id: &str) -> anyhow::Result<File> {
        anyhow::ensure!(!id.is_empty(), "iommufd context ID must not be empty");
        self.files
            .get(id)
            .with_context(|| format!("unknown iommufd context ID {id}"))?
            .try_clone()
            .with_context(|| format!("failed to duplicate iommufd context {id}"))
    }
}

fn validate_platform_config(config: &vmservice::VmConfig) -> anyhow::Result<()> {
    anyhow::ensure!(
        !config.disable_hv || config.disable_vmbus,
        "disable_hv requires disable_vmbus"
    );
    anyhow::ensure!(
        !(config.disable_hv
            && cfg!(guest_arch = "x86_64")
            && matches!(
                config.boot_config,
                Some(vmservice::vm_config::BootConfig::Uefi(_))
            )),
        "disabling Hyper-V enlightenments for UEFI boot is not supported on x86_64"
    );
    if config.disable_vmbus {
        anyhow::ensure!(
            config.hvsocket_config.is_none(),
            "HVSocket requires VMBus to be enabled"
        );
        if let Some(devices) = &config.devices_config {
            anyhow::ensure!(
                devices.scsi_disks.is_empty(),
                "SCSI disks require VMBus; use PCIe NVMe or virtio-blk instead"
            );
            anyhow::ensure!(
                devices
                    .nic_config
                    .iter()
                    .all(|nic| nic.frontend == vmservice::NicFrontend::Virtio as i32),
                "VMBus NICConfig requires VMBus; use the virtio frontend instead"
            );
            if cfg!(any(windows, target_os = "macos")) {
                anyhow::ensure!(
                    devices.virtiofs_config.is_empty()
                        && devices
                            .virtio_consoles
                            .iter()
                            .all(|console| console.socket_path.is_empty()),
                    "legacy virtio-fs and console configuration requires VMBus on this host; use PCIe devices instead"
                );
            }
        }
    }
    Ok(())
}

fn build_uefi_manifest(
    arch: vm_manifest_builder::MachineArch,
    uefi: vmservice::Uefi,
    with_vmgs: bool,
) -> anyhow::Result<vm_manifest_builder::UefiManifest> {
    let initial_variables = uefi.initial_variables.unwrap_or_default();
    let base_template = match (arch, initial_variables.secure_boot_template()) {
        (_, SecureBootTemplate::None) => None,
        (vm_manifest_builder::MachineArch::X86_64, SecureBootTemplate::MicrosoftWindows) => {
            Some(firmware_uefi_resources::x64_secure_boot_templates::microsoft_windows())
        }
        (vm_manifest_builder::MachineArch::Aarch64, SecureBootTemplate::MicrosoftWindows) => {
            Some(firmware_uefi_resources::aarch64_secure_boot_templates::microsoft_windows())
        }
        (
            vm_manifest_builder::MachineArch::X86_64,
            SecureBootTemplate::MicrosoftUefiCertificateAuthority,
        ) => Some(firmware_uefi_resources::x64_secure_boot_templates::microsoft_uefi_ca()),
        (
            vm_manifest_builder::MachineArch::Aarch64,
            SecureBootTemplate::MicrosoftUefiCertificateAuthority,
        ) => Some(firmware_uefi_resources::aarch64_secure_boot_templates::microsoft_uefi_ca()),
    };
    let custom_uefi_json = initial_variables
        .custom_uefi_json_path
        .map(|path| fs_err::read(&path).context("failed to read custom UEFI JSON file"))
        .transpose()?
        .map(Into::into);

    Ok(vm_manifest_builder::UefiManifest::new(
        arch,
        base_template,
        custom_uefi_json,
        uefi.secure_boot_enabled,
        firmware_uefi_resources::LogLevel::make_default(),
        None,
        crate::non_volatile_store_resource(with_vmgs, vmgs_format::FileId::BIOS_NVRAM),
        None,
    ))
}

enum VmLifecycle {
    Uninitialized,
    Running,
    Paused,
    Halted(String),
}

struct RestoreParameters {
    source_dir: PathBuf,
    /// The opened snapshot, whose manifest was already validated against the
    /// caller's expectations.
    snapshot: openvmm_helpers::snapshot::restore::OpenedSnapshot,
    kind: openvmm_defs::worker::RestoreKind,
    population: RestoreMemoryPopulation,
}

#[derive(Clone, Copy)]
enum RestoreMemoryPopulation {
    SharedInPlace,
    CopyOnWrite,
}

struct PreparedRestore {
    guest_ram: GuestRamSource,
    active_memory_backing_file: Option<PathBuf>,
    saved_state: mesh::payload::message::ProtobufMessage,
    snapshot_id: Guid,
}

/// Validates the snapshot against the VM configuration and prepares its memory.
/// The snapshot was opened, and its manifest checked against the caller's
/// expectations, by `restore_vm`.
fn prepare_snapshot_restore(
    restore: &RestoreParameters,
    expected_memory_size: u64,
    expected_vp_count: u32,
) -> anyhow::Result<PreparedRestore> {
    let snapshot = &restore.snapshot;
    let manifest = snapshot.manifest();
    openvmm_helpers::snapshot::validate_manifest(
        manifest,
        crate::GUEST_ARCH,
        expected_memory_size,
        expected_vp_count,
        crate::system_page_size(),
    )?;

    let memory_file = snapshot
        .duplicate_memory_file()
        .map_err(|err| anyhow!(Code::FailedPrecondition).context(format!("{err:#}")))?;
    let (guest_ram, active_memory_backing_file) = match restore.population {
        RestoreMemoryPopulation::SharedInPlace => (
            GuestRamSource::MapShared(openvmm_helpers::shared_memory::file_to_shared_memory_fd(
                memory_file,
            )?),
            Some(restore.source_dir.join("memory.bin")),
        ),
        RestoreMemoryPopulation::CopyOnWrite => (
            GuestRamSource::MapPrivate(
                openvmm_helpers::shared_memory::file_to_copy_on_write_memory_fd(memory_file)?,
            ),
            // memory.bin lacks the VM's private writes, so SaveVM can't use it.
            None,
        ),
    };
    let saved_state = mesh::payload::decode(snapshot.state_bytes())
        .context("failed to decode saved state from snapshot")?;
    Ok(PreparedRestore {
        guest_ram,
        active_memory_backing_file,
        saved_state,
        snapshot_id: manifest.snapshot_id,
    })
}

fn parse_restore_memory_population(
    config: &mut vmservice::VmConfig,
) -> anyhow::Result<RestoreMemoryPopulation> {
    let Some(numa) = &mut config.numa_config else {
        return Ok(RestoreMemoryPopulation::SharedInPlace);
    };
    if config.memory_config.is_some() {
        return Err(anyhow!(Code::InvalidArgument)
            .context("memory_config and numa_config are mutually exclusive"));
    }
    let mut memory_nodes = numa
        .nodes
        .iter_mut()
        .filter_map(|node| node.memory.as_mut())
        .filter(|memory| memory.memory_mb != 0 || memory.source.is_some());
    let Some(memory) = memory_nodes.next() else {
        return Ok(RestoreMemoryPopulation::SharedInPlace);
    };
    if memory_nodes.next().is_some() {
        return Err(anyhow!(Code::InvalidArgument)
            .context("snapshot restore supports only one memory-bearing NUMA node"));
    }
    if memory.memory_mb == 0 {
        return Err(anyhow!(Code::InvalidArgument)
            .context("snapshot memory source requires a non-zero node memory size"));
    }
    if memory.private_memory || memory.hugepages || memory.hugepage_size_bytes.is_some() {
        return Err(anyhow!(Code::InvalidArgument)
            .context("snapshot memory is incompatible with private memory or explicit hugepages"));
    }
    let Some(source) = memory.source.take() else {
        return Ok(RestoreMemoryPopulation::SharedInPlace);
    };
    let vmservice::memory_source::Kind::Snapshot(snapshot) = source
        .kind
        .ok_or_else(|| anyhow!(Code::InvalidArgument).context("missing memory source kind"))?;
    match snapshot.population {
        value if value == vmservice::SnapshotMemoryPopulation::SharedInPlace as i32 => {
            Ok(RestoreMemoryPopulation::SharedInPlace)
        }
        value if value == vmservice::SnapshotMemoryPopulation::CopyOnWrite as i32 => {
            Ok(RestoreMemoryPopulation::CopyOnWrite)
        }
        _ => Err(anyhow!(Code::InvalidArgument).context(format!(
            "invalid snapshot memory population {}",
            snapshot.population
        ))),
    }
}

impl From<&VmLifecycle> for vmservice::VmState {
    fn from(lifecycle: &VmLifecycle) -> Self {
        match lifecycle {
            VmLifecycle::Uninitialized => vmservice::VmState::Uninitialized,
            VmLifecycle::Running => vmservice::VmState::Running,
            VmLifecycle::Paused => vmservice::VmState::Paused,
            VmLifecycle::Halted(_) => vmservice::VmState::Halted,
        }
    }
}

struct VmService {
    driver: DefaultDriver,
    worker_mode: WorkerMode,
    trace_dir: Option<PathBuf>,
    vm: Option<Arc<Vm>>,
    vm_controller: Option<mesh::Sender<VmControllerRpc>>,
    vm_controller_events: Option<mesh::Receiver<VmControllerEvent>>,
    controller_task: Option<Task<()>>,
    wait_vm_response: Option<(mesh::CancelContext, mesh::OneshotSender<Result<(), Status>>)>,
    lifecycle: VmLifecycle,
    snapshot_saved: bool,
    /// The current VM's guest memory backing file, if any. SaveVM requires
    /// one.
    memory_backing_file: Option<PathBuf>,
    rpc_tasks: FuturesUnordered<Task<()>>,
    /// Rejects an operation that conflicts with one already in flight.
    operation_gate: VmOperationGate,
    /// The gate guard of a SaveVM whose controller request hasn't completed.
    /// Held by the service rather than the request, so a client that cancels
    /// SaveVM doesn't release the gate while the controller is still writing
    /// the snapshot. Released when the save completes, `Quit` terminates the
    /// service, or the worker stops.
    save_guard: Option<VmOperationGuard>,
    /// In-flight gated operations that run as background tasks (device and
    /// resource changes).
    gated_tasks: Vec<Task<()>>,
    /// Observed by every task in `gated_tasks`; cancelled by the terminal
    /// operations (teardown and quit) through `gated_cancel`.
    gated_cancel_ctx: mesh::CancelContext,
    gated_cancel: mesh::Cancel,
    transport: ResolvedTransport,
    /// Registry of OS resources passed in over the fd-passing or
    /// handle-passing protocol, resolvable by name (e.g. for tap NIC backends
    /// or virtio-fs user tokens).
    registry: ResourceRegistry,
}

fn grpc_error(err: anyhow::Error) -> Status {
    let root_cause = err.root_cause();
    let code = if let Some(code) = root_cause.downcast_ref::<Code>() {
        *code
    } else if let Some(reason) = root_cause.downcast_ref::<CancelReason>() {
        match reason {
            CancelReason::Cancelled => Code::Cancelled,
            CancelReason::DeadlineExceeded => Code::DeadlineExceeded,
        }
    } else {
        Code::Unknown
    };
    tracing::warn!(?code, error = format!("{:#}", err), "ttrpc request failed");
    Status {
        code: code.into(),
        message: format!("{:#}", err),
        details: vec![],
    }
}

fn map_grpc<T>(r: anyhow::Result<T>) -> Result<T, Status> {
    r.map_err(grpc_error)
}

enum HandleAction {
    None,
    Quit,
}

impl VmService {
    async fn handle(&mut self, ctx: mesh::CancelContext, request: vmservice::Vm) -> HandleAction {
        tracing::debug!(?request, "request");
        match request {
            vmservice::Vm::CreateVm(request, response) => {
                response.send(map_grpc(self.create_vm(request).await))
            }
            vmservice::Vm::TeardownVm((), response) => {
                response.send(map_grpc(self.teardown_vm().await))
            }
            vmservice::Vm::Quit((), response) => {
                // Quit is terminal. Cancel in-flight device and resource
                // changes first: each can hold a clone of a device RPC channel
                // (for example the SCSI controller's), and a live channel keeps
                // the worker from stopping, so the controller wait below could
                // otherwise hang.
                self.cancel_gated_tasks().await;
                // Shut down the controller (which stops and joins the worker).
                // Drop the VM's device RPC channels first; see `teardown_vm`.
                self.vm.take();
                if let Some(controller) = self.vm_controller.take() {
                    controller.send(VmControllerRpc::Quit);
                }
                if let Some(task) = self.controller_task.take() {
                    task.await;
                }
                self.vm_controller_events.take();
                if let Some((_, wait_response)) = self.wait_vm_response.take() {
                    wait_response.send(Err(grpc_error(anyhow!("VM quit"))));
                }
                response.send(Ok(()));
                return HandleAction::Quit;
            }
            vmservice::Vm::CapabilitiesVm((), response) => {
                response.send(Ok(self.build_capabilities()));
            }
            vmservice::Vm::PropertiesVm(request, response) => {
                let r = self.properties_vm(request);
                self.start_rpc(response, r);
            }
            vmservice::Vm::PauseVm((), response) => {
                response.send(map_grpc(self.pause_vm().await));
            }
            vmservice::Vm::ResumeVm((), response) => {
                response.send(map_grpc(self.resume_vm().await));
            }
            vmservice::Vm::SaveVm(request, response) => {
                // Stop waiting if the client cancels or its deadline expires.
                // `save_vm` leaves the service in a safe state if it is
                // dropped mid-await.
                let mut ctx = ctx;
                let r = ctx
                    .until_cancelled(self.save_vm(request))
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|r| r);
                if r.is_err() && self.snapshot_saved {
                    self.complete_wait_vm();
                }
                response.send(map_grpc(r));
            }
            vmservice::Vm::RestoreVm(request, response) => {
                // Restore the VM paused, and resume it only after it has been
                // committed to the service. A cancel can then only abandon the
                // restore before the guest runs and modifies the snapshot's
                // memory.bin.
                let resume = request.resume;
                let mut ctx = ctx;
                let r = ctx
                    .until_cancelled(self.restore_vm(request))
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|r| r);
                let r = match r {
                    Ok(result) if resume => self
                        .resume_vm()
                        .await
                        .context("failed to resume restored VM")
                        .map(|()| result),
                    r => r,
                };
                response.send(map_grpc(r));
            }
            vmservice::Vm::ShutdownVm(request, response) => {
                let r = self.shutdown_vm(ctx, request);
                self.start_rpc(response, r);
            }
            vmservice::Vm::WaitVm((), response) => {
                if matches!(self.lifecycle, VmLifecycle::Halted(_)) {
                    response.send(Ok(()));
                } else if self.vm.is_none() {
                    response.send(Err(grpc_error(anyhow!("VM not created yet"))));
                } else if self.wait_vm_response.is_some() {
                    response.send(Err(grpc_error(anyhow!("wait VM already in flight"))));
                } else {
                    self.wait_vm_response = Some((ctx.clone(), response));
                }
            }
            vmservice::Vm::ModifyResource(request, response) => {
                self.start_gated_rpc(VmOperation::Topology, response, |this| {
                    this.modify_resource(request)
                });
            }
            vmservice::Vm::AddPcieDevice(request, response) => {
                self.start_gated_rpc(VmOperation::Topology, response, |this| {
                    this.add_pcie_device(request)
                });
            }
            vmservice::Vm::RemovePcieDevice(request, response) => {
                use vmservice::PcieRemovalMode as Mode;
                let result = match Mode::from_i32(request.mode) {
                    Some(Mode::Unspecified) if request.request_id.is_empty() => {
                        self.start_gated_rpc(VmOperation::Topology, response, |this| {
                            this.remove_pcie_device(request.port_name)
                        });
                        return HandleAction::None;
                    }
                    Some(Mode::Unspecified) => Err(anyhow!(Code::InvalidArgument)
                        .context("PCIe removal mode is required with a request ID")),
                    Some(mode @ (Mode::Orderly | Mode::Surprise)) => self.start_pcie_removal(
                        ctx,
                        &request.request_id,
                        request.port_name,
                        if mode == Mode::Orderly {
                            PcieRemovalMode::Orderly
                        } else {
                            PcieRemovalMode::Surprise
                        },
                    ),
                    None => {
                        Err(anyhow!(Code::InvalidArgument).context("invalid PCIe removal mode"))
                    }
                };
                response.send(map_grpc(result));
            }
            vmservice::Vm::GetPcieRemovalStatus(request, response) => {
                response.send(map_grpc(self.get_pcie_removal_status(request)));
            }
            vmservice::Vm::AddVpciDevice(request, response) => {
                self.start_gated_rpc(VmOperation::Topology, response, |this| {
                    this.add_vpci_device(request)
                });
            }
            vmservice::Vm::RemoveVpciDevice(request, response) => {
                self.start_gated_rpc(VmOperation::Topology, response, |this| {
                    this.remove_vpci_device(request)
                });
            }
            vmservice::Vm::ResizeRam(request, response) => {
                self.start_gated_rpc(VmOperation::Topology, response, |this| {
                    this.resize_ram(ctx, request)
                });
            }
        }
        HandleAction::None
    }

    async fn handle_inspect(&mut self, ctx: mesh::CancelContext, request: InspectService) {
        match request {
            InspectService::Inspect(request, response) => {
                self.start_rpc(response, Ok(self.inspect(ctx, request)))
            }
            InspectService::Update(request, response) => {
                let r = self
                    .ensure_vm_mutation_allowed("inspect update")
                    .map(|()| self.update(ctx, request));
                self.start_rpc(response, r)
            }
        }
    }

    fn inspect(
        &self,
        ctx: mesh::CancelContext,
        request: inspect_proto::InspectRequest,
    ) -> impl Future<Output = anyhow::Result<InspectResponse2>> + use<> {
        let mut inspection = InspectionBuilder::new(&request.path)
            .depth(Some(request.depth as usize))
            .inspect(inspect::adhoc(|req| {
                if let Some(controller) = &self.vm_controller {
                    controller.send(VmControllerRpc::Inspect(InspectTarget::Host, req.defer()));
                }
            }));
        async move {
            let _ = ctx
                .with_timeout(Duration::from_secs(1))
                .until_cancelled(inspection.resolve())
                .await;
            let result = inspection.results();
            let response = InspectResponse2 { result };
            Ok(response)
        }
    }

    fn update(
        &self,
        ctx: mesh::CancelContext,
        request: inspect_proto::UpdateRequest,
    ) -> impl Future<Output = anyhow::Result<UpdateResponse2>> + use<> {
        let update = inspect::update(
            &request.path,
            &request.value,
            inspect::adhoc(|req| {
                if let Some(controller) = &self.vm_controller {
                    controller.send(VmControllerRpc::Inspect(InspectTarget::Host, req.defer()));
                }
            }),
        );
        async move {
            let new_value = ctx
                .with_timeout(Duration::from_secs(1))
                .until_cancelled(update)
                .await??;
            let response = UpdateResponse2 { new_value };
            Ok(response)
        }
    }

    async fn create_vm(&mut self, request: vmservice::CreateVmRequest) -> anyhow::Result<()> {
        self.ensure_vm_mutation_allowed("CreateVM")?;
        let req_config = request.config.context("missing configuration")?;
        self.create_vm_inner(req_config, None).await.map(drop)
    }

    async fn restore_vm(
        &mut self,
        request: vmservice::RestoreVmRequest,
    ) -> anyhow::Result<vmservice::RestoreVmResponse> {
        self.ensure_vm_mutation_allowed("RestoreVM")?;
        let kind = match request.kind() {
            vmservice::RestoreKind::Unspecified => {
                return Err(anyhow!(Code::InvalidArgument).context(format!(
                    "unspecified or invalid restore kind {}",
                    request.kind
                )));
            }
            vmservice::RestoreKind::SameVm => openvmm_defs::worker::RestoreKind::SameVm,
            vmservice::RestoreKind::Clone => openvmm_defs::worker::RestoreKind::Clone,
        };
        let source_dir = PathBuf::from(request.source_dir);
        if source_dir.as_os_str().is_empty() {
            return Err(anyhow!(Code::InvalidArgument).context("missing snapshot source directory"));
        }
        // An empty expected ID is treated as not provided, so the snapshot ID
        // check is skipped.
        let expected_snapshot_id = request
            .expected_snapshot_id
            .filter(|id| !id.is_empty())
            .map(|id| {
                id.parse::<Guid>().map_err(|err| {
                    anyhow!(Code::InvalidArgument)
                        .context(format!("invalid expected_snapshot_id: {err}"))
                })
            })
            .transpose()?;
        let mut config = request
            .config
            .ok_or_else(|| anyhow!(Code::InvalidArgument).context("missing configuration"))?;
        if self.vm.is_some() {
            return Err(anyhow!(Code::FailedPrecondition).context("VM already created"));
        }
        let population = parse_restore_memory_population(&mut config)?;

        // Open the snapshot and check its ID before doing any expensive VM
        // construction, so a wrong snapshot fails fast. The rest of the
        // manifest is validated against the VM configuration later.
        let snapshot = match population {
            RestoreMemoryPopulation::SharedInPlace => {
                openvmm_helpers::snapshot::restore::OpenedSnapshot::open(&source_dir)?
            }
            RestoreMemoryPopulation::CopyOnWrite => {
                openvmm_helpers::snapshot::restore::OpenedSnapshot::open_read_only(&source_dir)?
            }
        };
        openvmm_helpers::snapshot::validate_expectations(
            snapshot.manifest(),
            &openvmm_helpers::snapshot::SnapshotExpectations {
                snapshot_id: expected_snapshot_id,
            },
        )
        .map_err(|err| anyhow!(Code::FailedPrecondition).context(format!("{err:#}")))?;

        let snapshot_id = self
            .create_vm_inner(
                config,
                Some(RestoreParameters {
                    source_dir,
                    snapshot,
                    kind,
                    population,
                }),
            )
            .await?
            .context("restore did not produce a snapshot ID")?;
        Ok(vmservice::RestoreVmResponse {
            snapshot_id: snapshot_id.to_string(),
        })
    }

    /// Creates a VM, optionally restoring it from a snapshot. Returns the
    /// snapshot ID from the manifest when restoring.
    async fn create_vm_inner(
        &mut self,
        mut req_config: vmservice::VmConfig,
        restore: Option<RestoreParameters>,
    ) -> anyhow::Result<Option<Guid>> {
        self.ensure_vm_mutation_allowed("CreateVM or RestoreVM")?;
        if self.vm.is_some() {
            bail!("VM already created");
        }

        validate_platform_config(&req_config)?;

        // RestoreVM consumes the memory source before calling here.
        if req_config.numa_config.as_ref().is_some_and(|numa| {
            numa.nodes
                .iter()
                .filter_map(|node| node.memory.as_ref())
                .any(|memory| memory.source.is_some())
        }) {
            return Err(
                anyhow!(Code::InvalidArgument).context("memory source is only valid for RestoreVM")
            );
        }

        let vmgs = build_vmgs(req_config.vmgs.take()).await?;
        let iommufds = IommufdContexts::new(std::mem::take(&mut req_config.iommufds))?;

        // Snapshot the registry so devices can resolve resources passed in
        // over the fd-passing or handle-passing protocol.
        let registry = self.registry.clone();

        // Serial ports are set up before the boot configuration because UEFI
        // needs to know whether any are present to decide whether to enable its
        // serial console.
        let mut ports = [(); 4].map(|_| None);
        for port in req_config.serial_config.iter().flat_map(|c| &c.ports) {
            let pc = ports
                .get_mut(port.port as usize)
                .context("invalid serial port")?;
            let (serial_fn, action) = open_socket_backend(port.connect);
            *pc = Some(serial_fn(port.socket_path.as_ref()).with_context(|| {
                format!("failed to {} serial socket: {}", action, port.socket_path)
            })?);
        }
        let any_serial_configured = ports.iter().any(|port| port.is_some());
        let com1_configured = ports[0].is_some();

        let arch = cfg_select! {
            guest_arch = "x86_64" => vm_manifest_builder::MachineArch::X86_64,
            guest_arch = "aarch64" => vm_manifest_builder::MachineArch::Aarch64,
        };

        // Build SMBIOS identity for direct Linux or UEFI boot.
        let smbios_requested = req_config.smbios_config.is_some();
        let smbios = Box::new(smbios_config_from_proto(req_config.smbios_config.take())?);

        let isolation = match req_config.isolation_config.take() {
            // Unset isolation config defaults to no isolation
            None => None,
            Some(config) => match config
                .isolation_type
                .context("missing or unsupported isolation type")?
            {
                vmservice::isolation_config::IsolationType::None(_) => None,
                vmservice::isolation_config::IsolationType::Snp(config) => {
                    let host_data: Option<[u8; 32]> = if config.host_data.is_empty() {
                        None
                    } else {
                        Some(
                            config
                                .host_data
                                .as_slice()
                                .try_into()
                                .context("SNP host data must be exactly 32 bytes")?,
                        )
                    };
                    Some(IsolationType::Snp { host_data })
                }
            },
        };

        // The boot configuration also determines the base chipset, since the
        // firmware and the device model have to agree on the platform.
        let (load_mode, base_chipset_type, uefi_config, igvm_path) = match req_config
            .boot_config
            .take()
            .context("missing boot configuration")?
        {
            vmservice::vm_config::BootConfig::DirectBoot(boot) => {
                if isolation.is_some() {
                    bail!("VM-service SNP isolation currently supports only IGVM boot");
                }
                let kernel = File::open(boot.kernel_path).context("failed to open kernel")?;
                let initrd = if boot.initrd_path.is_empty() {
                    None
                } else {
                    Some(File::open(boot.initrd_path).context("failed to open initrd")?)
                };
                (
                    LoadMode::Linux {
                        kernel,
                        initrd,
                        cmdline: boot.kernel_cmdline,
                        enable_serial: true,
                        isolation: openvmm_defs::config::LinuxIsolationConfig::None,
                        boot_mode: openvmm_defs::config::LinuxDirectBootMode::Acpi,
                        smbios,
                    },
                    if req_config.disable_hv {
                        vm_manifest_builder::BaseChipsetType::UnenlightenedLinuxDirect
                    } else {
                        vm_manifest_builder::BaseChipsetType::HyperVGen2LinuxDirect
                    },
                    None,
                    None,
                )
            }
            vmservice::vm_config::BootConfig::Igvm(boot) => {
                if smbios_requested {
                    bail!("VM-service IGVM boot does not support SMBIOS overrides");
                }
                if !matches!(isolation, Some(IsolationType::Snp { .. })) {
                    bail!("VM-service IGVM boot currently supports only SNP isolation");
                }
                let base_chipset_type = match boot.personality() {
                    vmservice::igvm_boot::Personality::Unspecified => {
                        bail!(
                            "unspecified or invalid IGVM personality {}",
                            boot.personality
                        )
                    }
                    vmservice::igvm_boot::Personality::LinuxDirect => {
                        vm_manifest_builder::BaseChipsetType::EnlightenedLinuxDirect
                    }
                    vmservice::igvm_boot::Personality::Uefi => {
                        bail!("VM-service IGVM boot with UEFI personality is not yet supported");
                    }
                };
                let igvm_path = PathBuf::from(&boot.igvm_path);
                let file = File::open(&igvm_path)
                    .with_context(|| format!("failed to open IGVM {}", igvm_path.display()))?;
                (
                    LoadMode::Igvm {
                        file,
                        cmdline: String::new(),
                        vtl2_base_address: Vtl2BaseAddressType::File,
                        com_serial: None,
                        personality: IgvmPersonality::LinuxDirect,
                    },
                    base_chipset_type,
                    None,
                    Some(igvm_path),
                )
            }
            vmservice::vm_config::BootConfig::Uefi(uefi) => {
                if isolation.is_some() {
                    bail!("VM-service SNP isolation currently supports only IGVM boot");
                }
                let firmware = File::open(&uefi.firmware_path).with_context(|| {
                    format!("failed to open uefi firmware {}", uefi.firmware_path)
                })?;
                let uefi_manifest = build_uefi_manifest(arch, uefi, vmgs.is_some())?;
                (
                    LoadMode::Uefi {
                        firmware,
                        enable_serial: any_serial_configured,
                        // Route the firmware console to COM1 when it is
                        // available. The firmware's default console is the
                        // video device, so without this the firmware and
                        // anything it launches would have nowhere to write on a
                        // VM with no graphics adapter.
                        uefi_console_mode: com1_configured.then_some(UefiConsoleMode::Com1),
                        smbios,
                        enable_vmbus: !req_config.disable_vmbus,
                        enable_hv: !req_config.disable_hv,
                        // Everything below is fixed for now. The proto has no
                        // way to express these yet; fields will be added as
                        // callers need them.
                        //
                        // Note that memory protections match the CLI in
                        // defaulting to off, since Linux currently fails to
                        // boot with them enabled.
                        enable_memory_protections: false,
                        enable_debugging: false,
                        disable_frontpage: false,
                        tpm_version: None,
                        enable_battery: false,
                        enable_vpci_boot: false,
                        default_boot_always_attempt: false,
                        force_dma_bounce: false,
                        hibernation_enabled: true,
                        force_firmware_version: false,
                    },
                    vm_manifest_builder::BaseChipsetType::HypervGen2Uefi,
                    Some(uefi_manifest),
                    None,
                )
            }
        };

        // Build the PCIe topology before the chipset manifest so full-domain
        // legacy PCI configuration ownership can be coordinated.
        let pcie = if let Some(pcie) = req_config.pcie.take() {
            build_pcie_topology(
                pcie,
                &registry,
                &iommufds,
                arch == vm_manifest_builder::MachineArch::X86_64,
            )
            .await?
        } else {
            BuiltPcieTopology::default()
        };

        let mut chipset_builder =
            VmManifestBuilder::new(base_chipset_type, arch).with_serial(ports);
        let acpi_power_button_rpc = if supports_acpi_power_button(&load_mode) {
            let (send, recv) = mesh::channel();
            let irq = match arch {
                vm_manifest_builder::MachineArch::X86_64 => DEFAULT_ACPI_POWER_BUTTON_IRQ_X64,
                vm_manifest_builder::MachineArch::Aarch64 => DEFAULT_ACPI_POWER_BUTTON_SPI_AARCH64,
            };
            chipset_builder = chipset_builder.with_acpi_power_button(irq, recv);
            Some(send)
        } else {
            None
        };
        if req_config.guest_watchdog {
            chipset_builder = chipset_builder.with_guest_watchdog();
        }
        if req_config.disable_vmbus {
            chipset_builder = chipset_builder.without_vmbus();
        }
        if pcie.legacy_pci_config_io_for_pcie {
            chipset_builder = chipset_builder.with_legacy_pci_config_io_for_pcie();
        }
        if let Some(uefi_manifest) = uefi_config {
            // The UEFI helper device backs the firmware's variable store and
            // runtime services, so it is required for a UEFI boot.
            chipset_builder = chipset_builder.with_uefi(uefi_manifest);
        }
        let layout_config = chipset_builder.layout_config();
        let layout_config = apply_mmio_overrides(layout_config, req_config.memory_config.as_ref())?;
        let chipset = chipset_builder
            .build()
            .context("failed to build vm configuration")?;

        // Build the NUMA topology. A `MemoryConfig` and an explicit
        // `NumaConfig` are mutually exclusive (mirrors the CLI `--memory` vs
        // `--numa` conflict). `config_mem_size` is the total guest memory
        // reported to the `VmController`.
        let memory_backing_file = req_config
            .memory_config
            .as_ref()
            .and_then(|config| config.backing_file_path.as_deref())
            .filter(|path| !path.is_empty())
            .map(PathBuf::from);
        if restore.is_some() && memory_backing_file.is_some() {
            return Err(anyhow!(Code::InvalidArgument)
                .context("memory backing file cannot be specified when restoring a snapshot"));
        }

        let (numa, config_mem_size) = build_vm_memory(
            req_config.memory_config.as_ref(),
            req_config.numa_config.take(),
        )?;
        if restore.is_some() || memory_backing_file.is_some() {
            anyhow::ensure!(
                !numa
                    .nodes
                    .iter()
                    .filter_map(|n| n.mem)
                    .any(|m| m.max_mem_size.is_some_and(|max| max > m.mem_size)),
                "memory growth does not support existing RAM files or restore"
            );
        }

        let config_proc_count = req_config
            .processor_config
            .as_ref()
            .map(|c| c.processor_count)
            .unwrap_or(1);
        let arch = parse_arch_topology_overrides(req_config.processor_config.as_ref())?;

        let mut config = Config {
            // TODO: devices, other stuff
            load_mode,
            ide_disks: vec![],
            floppy_disks: vec![],
            pcie_root_complexes: pcie.root_complexes,
            pcie_ecam_below_4gb: false,
            pcie_devices: pcie.devices,
            pcie_switches: pcie.switches,
            pcie_generic_initiators: pcie.generic_initiators,
            vpci_devices: vec![],
            numa,
            disable_guest_memory_locking: false,
            chipset: chipset.chipset,
            processor_topology: ProcessorTopologyConfig {
                proc_count: config_proc_count,
                vps_per_socket: None,
                enable_smt: None,
                arch,
            },
            hypervisor: HypervisorConfig {
                with_hv: !req_config.disable_hv,
                with_isolation: isolation,
                nested_virt: req_config.nested_virt,
                ..Default::default()
            },
            #[cfg(windows)]
            kernel_vmnics: vec![],
            input: mesh::Receiver::new(),
            framebuffer: None,
            vga_firmware: None,
            vtl2_gfx: false,
            virtio_devices: vec![],
            vmbus: (!req_config.disable_vmbus).then(VmbusConfig::default),
            vtl2_vmbus: None,
            vmbus_devices: vec![],
            #[cfg(windows)]
            vpci_resources: vec![],
            vmgs,
            firmware_event_send: None,
            debugger_rpc: None,
            chipset_devices: chipset.chipset_devices,
            pci_chipset_devices: chipset.pci_chipset_devices,
            isa_dma_controller: chipset.isa_dma_controller,
            chipset_capabilities: chipset.capabilities,
            layout: layout_config,
            rtc_delta_milliseconds: 0,
        };

        let guest_power_actions = guest_power_actions_from_proto(req_config.guest_power_actions)?;

        let shutdown_rpc = if config.hypervisor.with_hv && config.vmbus.is_some() {
            let (send, recv) = mesh::channel();
            config
                .vmbus_devices
                .push((DeviceVtl::Vtl0, ShutdownIcHandle { recv }.into_resource()));
            Some(send)
        } else {
            None
        };

        let mut scsi_rpc = None;
        let mut consomme_rpc = std::collections::HashMap::new();
        if let Some(devices_config) = req_config.devices_config {
            if !devices_config.scsi_disks.is_empty() {
                let mut devices = Vec::new();
                for disk in devices_config.scsi_disks {
                    devices.push(make_disk_config(disk).await?);
                }
                let (send, recv) = mesh::channel();
                config.vmbus_devices.push((
                    DeviceVtl::Vtl0,
                    ScsiControllerHandle {
                        instance_id: guid::guid!("ba6163d9-04a1-4d29-b605-72e2ffb1dc7f"),
                        max_sub_channel_count: 0,
                        devices,
                        io_queue_depth: None,
                        requests: Some(recv),
                        poll_mode_queue_depth: None,
                    }
                    .into_resource(),
                ));
                scsi_rpc = Some(send);
            }

            for nic in devices_config.nic_config {
                let is_consomme = matches!(
                    &nic.backend,
                    Some(vmservice::nic_config::Backend::Consomme(_))
                );
                let recv = if is_consomme {
                    let nic_id: Guid = nic.nic_id.parse().context("invalid NIC ID")?;
                    let (send, recv) = mesh::channel();
                    if consomme_rpc.insert(nic_id, send).is_some() {
                        bail!("duplicate consomme NIC {nic_id}");
                    }
                    Some(recv)
                } else {
                    None
                };
                match parse_nic_config(nic, recv, &registry)? {
                    NicDevice::Vmbus(resource) => {
                        config.vmbus_devices.push((DeviceVtl::Vtl0, resource));
                    }
                    NicDevice::Virtio {
                        instance_id,
                        resource,
                    } => {
                        if !req_config.disable_vmbus && cfg!(any(windows, target_os = "macos")) {
                            config.vpci_devices.push(VpciDeviceConfig {
                                vtl: DeviceVtl::Vtl0,
                                instance_id,
                                resource: VirtioPciDeviceHandle(resource).into_resource(),
                                vnode: None,
                            });
                        } else {
                            config.virtio_devices.push((VirtioBus::Mmio, resource));
                        }
                    }
                }
            }

            for virtiofs in devices_config.virtiofs_config {
                let resource = build_virtio_fs(virtiofs, &registry)?.into_resource();
                // Use VPCI when possible (currently only on Windows and macOS due
                // to KVM backend limitations).
                if cfg!(any(windows, target_os = "macos")) {
                    config.vpci_devices.push(VpciDeviceConfig {
                        vtl: DeviceVtl::Vtl0,
                        instance_id: Guid::new_random(),
                        resource: VirtioPciDeviceHandle(resource).into_resource(),
                        vnode: None,
                    });
                } else {
                    config.virtio_devices.push((VirtioBus::Mmio, resource));
                }
            }

            for (index, virtio_console) in devices_config.virtio_consoles.into_iter().enumerate() {
                if !virtio_console.socket_path.is_empty() {
                    let (serial_fn, action) = open_socket_backend(virtio_console.connect);
                    let backend =
                        serial_fn(virtio_console.socket_path.as_ref()).with_context(|| {
                            format!(
                                "failed to {} virtio console socket: {}",
                                action, virtio_console.socket_path
                            )
                        })?;
                    let resource: Resource<VirtioDeviceHandle> =
                        virtio_resources::console::VirtioConsoleHandle { backend }.into_resource();
                    if cfg!(any(windows, target_os = "macos")) {
                        // VMBus sorts VPCI offers by instance ID, comparing data1 first.
                        let instance_id = Guid {
                            data1: u32::try_from(index).unwrap(),
                            ..Guid::new_random()
                        };
                        config.vpci_devices.push(VpciDeviceConfig {
                            vtl: DeviceVtl::Vtl0,
                            instance_id,
                            resource: VirtioPciDeviceHandle(resource).into_resource(),
                            vnode: None,
                        });
                    } else {
                        config.virtio_devices.push((VirtioBus::Mmio, resource));
                    }
                }
            }
        }

        if let Some(hvsocket_config) = req_config.hvsocket_config {
            let vmbus = config
                .vmbus
                .as_mut()
                .context("HVSocket requires VMBus to be enabled")?;
            crate::cleanup_socket(hvsocket_config.path.as_ref());
            let listener = UnixListener::bind(&hvsocket_config.path).with_context(|| {
                format!("failed to bind hvsocket path: {}", hvsocket_config.path)
            })?;
            vmbus.vsock_listener = Some(listener);
            vmbus.vsock_path = Some(hvsocket_config.path);
        }

        let (send, recv) = mesh::channel();
        let (notify_send, notify_recv) = mesh::channel();

        let mesh = VmmMesh::new(&self.driver, self.worker_mode, self.trace_dir.clone())?;
        let vm_host = mesh
            .make_worker_host(SandboxRole::Vm, None)
            .await
            .context("spawning vm process failed")?;

        let (guest_ram, worker_restore, active_memory_backing_file, snapshot_id) =
            if let Some(restore) = &restore {
                let prepared =
                    prepare_snapshot_restore(restore, config_mem_size, config_proc_count)?;
                (
                    Some(prepared.guest_ram),
                    Some(openvmm_defs::worker::RestoreParameters {
                        saved_state: prepared.saved_state,
                        kind: restore.kind,
                    }),
                    prepared.active_memory_backing_file,
                    Some(prepared.snapshot_id),
                )
            } else {
                let guest_ram = memory_backing_file
                    .as_ref()
                    .map(|path| {
                        openvmm_helpers::shared_memory::open_memory_backing_file(
                            path,
                            config_mem_size,
                        )
                        .map(GuestRamSource::MapShared)
                    })
                    .transpose()?;
                (guest_ram, None, memory_backing_file, None)
            };

        let worker = vm_host
            .launch_worker(
                VM_WORKER,
                VmWorkerParameters {
                    hypervisor: openvmm_helpers::hypervisor::choose_hypervisor()?,
                    cfg: config,
                    restore: worker_restore,
                    guest_ram,
                    rpc: recv,
                    notify: notify_send,
                },
            )
            .await?;

        let memory = config_mem_size;
        let processors = config_proc_count;

        // Create channels for VmController.
        let (vm_controller_send, vm_controller_recv) = mesh::channel();
        let (event_send, event_recv) = mesh::channel();

        // Build VmController with no paravisor-specific fields.
        let controller = VmController {
            mesh,
            vm_worker: worker,
            vnc_worker: None,
            gdb_worker: None,
            diag_inspector: None,
            vtl2_settings: None,
            ged_rpc: None,
            vm_rpc: send.clone(),
            paravisor_diag: None,
            igvm_path,
            memory_backing_file: active_memory_backing_file.clone(),
            memory,
            processors,
            log_file: None,
            crash_dump_path: req_config.crash_dump_path.map(Into::into),
            guest_power_actions,
        };

        // Spawn the controller task.
        let controller_task = self.driver.spawn(
            "vm-controller",
            controller.run(vm_controller_recv, event_send, notify_recv),
        );

        self.vm_controller = Some(vm_controller_send);
        self.vm_controller_events = Some(event_recv);
        self.controller_task = Some(controller_task);
        self.vm = Some(Arc::new(Vm {
            shutdown_rpc,
            acpi_power_button_rpc,
            scsi_rpc,
            consomme_rpc,
            worker_rpc: send,
            pcie_removals: Default::default(),
            iommufds: Arc::new(iommufds),
        }));
        self.snapshot_saved = false;
        self.memory_backing_file = active_memory_backing_file;
        self.lifecycle = VmLifecycle::Paused;
        Ok(snapshot_id)
    }

    /// Consomme NIC changes (port, DNS record, and virtual-address requests)
    /// are serviced only from the NIC's queue processing, which is stopped
    /// while the VM is not running. Such a request would never complete, and
    /// while waiting it would hold the gate, so `ResumeVM` would be rejected
    /// and the VM could not run again until teardown. Reject it up front.
    ///
    /// This is best effort: a running guest that stops processing traffic can
    /// still stall the request (teardown cancels it). The root fix is to
    /// service these requests outside queue processing (see the TODO in
    /// `net_consomme`'s `poll_ready`).
    fn require_running_for_consomme_changes(&self) -> anyhow::Result<()> {
        if !matches!(self.lifecycle, VmLifecycle::Running) {
            return Err(anyhow::Error::new(Code::FailedPrecondition))
                .context("consomme NIC changes require a running VM");
        }
        Ok(())
    }

    async fn teardown_vm(&mut self) -> anyhow::Result<()> {
        self.ensure_vm_mutation_allowed("TeardownVM")?;
        // Teardown is terminal: it cancels in-flight device and resource
        // changes rather than being rejected by them. Pause, resume, and save
        // run inline, so none can be in flight here. A cancelled save is
        // already terminal and was rejected above; only Quit can consume it.
        self.cancel_gated_tasks().await;
        let controller = self.vm_controller.take().context("vm not created")?;
        // Drop the VM's device RPC channels before waiting on the controller.
        // A live `ScsiControllerRequest` sender keeps the detached storvsp task
        // running, which in turn stops the VM worker from ever finishing its
        // stop, so waiting for the controller first would hang forever. The
        // REPL's quit path works around the same bug.
        self.vm.take();
        controller.send(VmControllerRpc::Quit);
        drop(controller);
        if let Some(task) = self.controller_task.take() {
            task.await;
        }
        self.vm_controller_events.take();
        self.lifecycle = VmLifecycle::Uninitialized;
        self.snapshot_saved = false;
        self.save_guard = None;
        self.memory_backing_file = None;
        if let Some((_, response)) = self.wait_vm_response.take() {
            response.send(Err(grpc_error(anyhow!("VM torn down"))));
        }
        Ok(())
    }

    fn properties_vm(
        &self,
        request: vmservice::PropertiesVmRequest,
    ) -> anyhow::Result<impl Future<Output = anyhow::Result<vmservice::PropertiesVmResponse>> + use<>>
    {
        let mut properties = self.build_properties();
        let memory = if request
            .types
            .contains(&(vmservice::properties_vm_request::PropertiesType::Memory as i32))
        {
            Some(
                self.vm
                    .as_ref()
                    .context("VM not created yet")?
                    .worker_rpc
                    .call_failable(VmRpc::QueryMemory, ()),
            )
        } else {
            None
        };
        Ok(async move {
            if let Some(memory) = memory {
                let nodes = memory
                    .await?
                    .into_iter()
                    .map(|state| vmservice::NodeMemoryState {
                        node: state.node,
                        startup_bytes: state.startup_bytes,
                        maximum_bytes: state.maximum_bytes,
                        requested_bytes: state.requested_bytes,
                        plugged_bytes: state.plugged_bytes,
                    })
                    .collect();
                properties.memory = nodes;
            }
            Ok(properties)
        })
    }

    fn build_properties(&self) -> vmservice::PropertiesVmResponse {
        let halt_reason = match &self.lifecycle {
            VmLifecycle::Halted(reason) => Some(reason.clone()),
            _ => None,
        };
        vmservice::PropertiesVmResponse {
            memory_stats: None,
            processor_stats: None,
            state: vmservice::VmState::from(&self.lifecycle) as i32,
            halt_reason,
            memory: vec![],
        }
    }

    fn build_capabilities(&self) -> vmservice::CapabilitiesVmResponse {
        use vmservice::capabilities_vm_response::Resource;
        use vmservice::capabilities_vm_response::SupportedGuestOs;
        use vmservice::capabilities_vm_response::SupportedResource;

        vmservice::CapabilitiesVmResponse {
            supported_resources: vec![
                SupportedResource {
                    resource: Resource::Scsi as i32,
                    add: true,
                    remove: true,
                    update: false,
                },
                SupportedResource {
                    resource: Resource::Vpci as i32,
                    add: true,
                    remove: true,
                    update: false,
                },
                SupportedResource {
                    resource: Resource::VmNic as i32,
                    add: true,
                    remove: true,
                    update: true,
                },
            ],
            supported_guest_os: vec![SupportedGuestOs::Linux as i32],
        }
    }

    fn shutdown_vm(
        &self,
        mut ctx: mesh::CancelContext,
        request: vmservice::ShutdownVmRequest,
    ) -> anyhow::Result<impl Future<Output = anyhow::Result<()>> + use<>> {
        self.ensure_vm_mutation_allowed("ShutdownVM")?;
        use vmservice::shutdown_vm_request::Mechanism;
        use vmservice::shutdown_vm_request::Operation;

        enum ShutdownSender {
            HypervIc(mesh::Sender<ShutdownRpc>),
            Acpi(mesh::Sender<PowerButtonRpc>),
        }

        let requested_mechanism = Mechanism::from_i32(request.mechanism)
            .ok_or_else(|| anyhow!(Code::InvalidArgument))
            .with_context(|| format!("unknown shutdown mechanism {}", request.mechanism))?;
        let operation = Operation::from_i32(request.operation)
            .ok_or_else(|| anyhow!(Code::InvalidArgument))
            .with_context(|| format!("unknown shutdown operation {}", request.operation))?;
        let shutdown_type = match operation {
            Operation::Unspecified | Operation::PowerOff => ShutdownType::PowerOff,
            Operation::Reboot => ShutdownType::Reboot,
            Operation::Hibernate => ShutdownType::Hibernate,
        };
        match requested_mechanism {
            Mechanism::Unspecified => {
                return Err(
                    anyhow!(Code::InvalidArgument).context("shutdown mechanism must be specified")
                );
            }
            Mechanism::HypervIc => {}
            Mechanism::Acpi => {
                anyhow::ensure!(
                    matches!(operation, Operation::Unspecified | Operation::PowerOff),
                    anyhow!(Code::InvalidArgument).context("ACPI shutdown supports only power-off")
                );
                anyhow::ensure!(
                    !request.force,
                    anyhow!(Code::InvalidArgument).context("ACPI shutdown does not support force")
                );
            }
        }
        let vm = self
            .vm
            .as_ref()
            .ok_or_else(|| anyhow!(Code::FailedPrecondition))
            .context("VM not created yet")?;
        anyhow::ensure!(
            matches!(self.lifecycle, VmLifecycle::Running),
            anyhow!(Code::FailedPrecondition).context("VM must be running to request shutdown")
        );
        let send = if requested_mechanism == Mechanism::Acpi {
            ShutdownSender::Acpi(
                vm.acpi_power_button_rpc
                    .as_ref()
                    .ok_or_else(|| anyhow!(Code::FailedPrecondition))
                    .context("ACPI shutdown requires direct ACPI or UEFI boot")?
                    .clone(),
            )
        } else {
            ShutdownSender::HypervIc(
                vm.shutdown_rpc
                    .as_ref()
                    .ok_or_else(|| anyhow!(Code::FailedPrecondition))
                    .context("Hyper-V IC shutdown requires Hyper-V enlightenments and VMBus")?
                    .clone(),
            )
        };
        Ok(async move {
            if let Some(reason) = ctx.cancelled().now_or_never() {
                return Err(
                    anyhow!(reason).context("guest shutdown request cancelled or timed out")
                );
            }
            match send {
                ShutdownSender::HypervIc(send) => {
                    let result = ctx
                        .until_cancelled(send.call(
                            ShutdownRpc::Shutdown,
                            ShutdownParams {
                                shutdown_type,
                                force: request.force,
                                message: Default::default(),
                            },
                        ))
                        .await
                        .context("guest shutdown request cancelled or timed out")?
                        .context("communication failure during guest shutdown")?;
                    match result {
                        ShutdownResult::Ok => Ok(()),
                        ShutdownResult::NotReady => {
                            Err(anyhow!(Code::FailedPrecondition).context("shutdown IC not ready"))
                        }
                        ShutdownResult::AlreadyInProgress => {
                            Err(anyhow!(Code::AlreadyExists)
                                .context("shutdown already in progress"))
                        }
                        ShutdownResult::Failed(status) => Err(anyhow!(Code::Internal)
                            .context(format!("guest rejected shutdown with status {status:#x}"))),
                    }
                }
                ShutdownSender::Acpi(send) => ctx
                    .until_cancelled(send.call(PowerButtonRpc::Press, ()))
                    .await
                    .context("guest shutdown request cancelled or timed out")?
                    .context("communication failure during ACPI power-button injection"),
            }
        })
    }

    async fn pause_vm(&mut self) -> anyhow::Result<()> {
        self.ensure_vm_mutation_allowed("PauseVM")?;
        let _gate = self.operation_gate.try_acquire(VmOperation::Pause)?;
        let vm = self.vm.clone().context("VM not created yet")?;
        vm.worker_rpc
            .call(VmRpc::Pause, ())
            .await
            .map(drop)
            .context("pause failed")?;
        if !matches!(self.lifecycle, VmLifecycle::Halted(_)) {
            self.lifecycle = VmLifecycle::Paused;
        }
        Ok(())
    }

    async fn resume_vm(&mut self) -> anyhow::Result<()> {
        self.ensure_vm_mutation_allowed("ResumeVM")?;
        let _gate = self.operation_gate.try_acquire(VmOperation::Resume)?;
        let vm = self.vm.clone().context("VM not created yet")?;
        vm.worker_rpc
            .call(VmRpc::Resume, ())
            .await
            .map(drop)
            .context("resume failed")?;
        if !matches!(self.lifecycle, VmLifecycle::Halted(_)) {
            self.lifecycle = VmLifecycle::Running;
        }
        Ok(())
    }

    async fn save_vm(
        &mut self,
        request: vmservice::SaveVmRequest,
    ) -> anyhow::Result<vmservice::SaveVmResponse> {
        if request.destination_dir.is_empty() {
            return Err(
                anyhow!(Code::InvalidArgument).context("missing snapshot destination directory")
            );
        }
        // The snapshot shares the VM's memory backing file, so only one
        // snapshot per VM is allowed.
        if self.snapshot_saved {
            return Err(anyhow!(Code::FailedPrecondition).context(
                "VM is terminal after SaveVM; only PropertiesVM, WaitVM, and Quit are allowed",
            ));
        }
        if !matches!(self.lifecycle, VmLifecycle::Running | VmLifecycle::Paused) {
            return Err(
                anyhow!(Code::FailedPrecondition).context("SaveVM requires a running or paused VM")
            );
        }
        let controller = self
            .vm_controller
            .clone()
            .ok_or_else(|| anyhow!(Code::FailedPrecondition).context("VM not created yet"))?;
        if self.memory_backing_file.is_none() {
            return Err(anyhow!(Code::FailedPrecondition)
                .context("SaveVM requires MemoryConfig.backing_file_path"));
        }
        // After the checks above, which a retry can't change, so a conflict is
        // the only reason to report `ABORTED`.
        let gate = self.operation_gate.try_acquire(VmOperation::Save)?;
        // Check the destination before the controller pauses the VM, so a
        // rejected destination leaves the VM untouched.
        openvmm_helpers::snapshot::check_snapshot_destination(Path::new(&request.destination_dir))
            .map_err(|err| anyhow!(Code::FailedPrecondition).context(format!("{err:#}")))?;

        // The controller pauses the VM and then writes the snapshot, which
        // hard-links the guest memory backing file. Record that before
        // awaiting: if this future is dropped (the client cancelled), the
        // controller still finishes the save, and resuming would then write
        // guest memory into the snapshot. For the same reason the service,
        // not this future, holds the gate: until the controller replies or,
        // if the client cancels, until Quit or worker failure.
        self.snapshot_saved = true;
        self.lifecycle =
            VmLifecycle::Halted("snapshot save in progress or committed; Quit the VM".into());
        self.save_guard = Some(gate);

        let result = controller
            .call(VmControllerRpc::SaveSnapshot, request.destination_dir)
            .await
            .map_err(anyhow::Error::from)
            .and_then(|r| r.map_err(anyhow::Error::from));
        self.save_guard = None;
        match result {
            Ok(snapshot_id) => {
                self.operation_gate.seal();
                self.lifecycle = VmLifecycle::Halted("snapshot saved".into());
                self.complete_wait_vm();
                Ok(vmservice::SaveVmResponse {
                    snapshot_id: snapshot_id.to_string(),
                })
            }
            Err(err) => {
                // On failure the controller removes the files it created, so
                // no snapshot references guest memory and the VM may be
                // resumed. The prechecks above ensure the controller paused
                // the VM before failing, so the VM stays paused.
                self.snapshot_saved = false;
                self.lifecycle = VmLifecycle::Paused;
                Err(err).context("snapshot failed")
            }
        }
    }

    fn handle_controller_event(&mut self, event: VmControllerEvent) -> Option<i32> {
        match event {
            VmControllerEvent::GuestHalt(reason) => {
                tracing::info!(%reason, "guest halted (via controller)");
                self.lifecycle = VmLifecycle::Halted(reason);
                if let Some((_, response)) = self.wait_vm_response.take() {
                    response.send(Ok(()));
                }
            }
            VmControllerEvent::ExitRequested { code } => {
                tracing::info!(code, "exiting on guest power event");
                return Some(code);
            }
            VmControllerEvent::WorkerStopped { error } => {
                if let Some(err) = &error {
                    tracing::error!(error = %err, "VM worker stopped with error");
                } else {
                    tracing::info!("VM worker stopped");
                }
                if self.snapshot_saved {
                    self.complete_wait_vm();
                } else if let Some((_, response)) = self.wait_vm_response.take() {
                    let status = if let Some(err) = &error {
                        grpc_error(anyhow!("VM worker stopped: {}", err))
                    } else {
                        grpc_error(anyhow!("VM worker stopped"))
                    };
                    response.send(Err(status));
                }
                // Clear VM state since the worker is gone. The controller
                // task will be awaited during final cleanup. A save whose
                // client cancelled can no longer be writing, so release its
                // gate too; snapshot_saved keeps subsequent operations terminal
                // until Quit rather than permitting a later VM in this process.
                self.vm.take();
                self.vm_controller.take();
                self.save_guard = None;
                if self.snapshot_saved {
                    self.operation_gate.seal();
                    self.lifecycle = VmLifecycle::Halted(
                        "snapshot save committed or outcome uncertain; Quit the VM".into(),
                    );
                } else {
                    self.lifecycle = VmLifecycle::Uninitialized;
                }
            }
            VmControllerEvent::VncWorkerStopped { error } => {
                if let Some(err) = &error {
                    tracing::error!(error = %err, "VNC worker stopped unexpectedly");
                }
            }
        }
        None
    }

    fn resize_ram(
        &self,
        mut ctx: mesh::CancelContext,
        request: vmservice::ResizeRamRequest,
    ) -> anyhow::Result<impl Future<Output = anyhow::Result<()>> + use<>> {
        let worker_rpc = &self.vm.as_ref().context("VM not created yet")?.worker_rpc;
        if let Some(reason) = ctx.cancelled().now_or_never() {
            return Err(anyhow!(reason).context("RAM resize request cancelled or timed out"));
        }
        let recv = worker_rpc.call_failable(VmRpc::ResizeRam, (request.node, request.memory_bytes));
        Ok(async move {
            ctx.until_cancelled(recv)
                .await
                .context("RAM resize request cancelled or timed out")?
                .map_err(anyhow::Error::from)
        })
    }

    fn add_pcie_device(
        &self,
        request: vmservice::AddPcieDeviceRequest,
    ) -> anyhow::Result<impl Future<Output = anyhow::Result<()>> + use<>> {
        let vm = self.vm.as_ref().context("VM not created yet")?;
        let worker_rpc = vm.worker_rpc.clone();
        let iommufds = vm.iommufds.clone();
        let registry = self.registry.clone();
        Ok(async move {
            let vmservice::AddPcieDeviceRequest { port_name, device } = request;
            let resource =
                build_pci_device(device.context("missing device")?, &registry, &iommufds).await?;
            worker_rpc
                .call_failable(VmRpc::AddPcieDevice, (port_name, resource))
                .await
                .map_err(anyhow::Error::from)
        })
    }

    fn remove_pcie_device(
        &self,
        port_name: String,
    ) -> anyhow::Result<impl Future<Output = anyhow::Result<()>> + use<>> {
        let recv = self
            .vm
            .as_ref()
            .context("VM not created yet")?
            .worker_rpc
            .call_failable(
                VmRpc::RemovePcieDevice,
                (port_name, PcieRemovalMode::Legacy),
            );
        Ok(async move { recv.await.map_err(anyhow::Error::from) })
    }

    fn start_pcie_removal(
        &self,
        mut ctx: mesh::CancelContext,
        request_id: &str,
        port_name: String,
        mode: PcieRemovalMode,
    ) -> anyhow::Result<()> {
        self.ensure_vm_mutation_allowed("RemovePcieDevice")?;
        anyhow::ensure!(
            !port_name.is_empty(),
            anyhow!(Code::InvalidArgument).context("PCIe port name must not be empty")
        );
        let id = pcie_removal_request_id(request_id)?;
        let vm = self.vm.as_ref().context("VM not created yet")?;
        let mut operations = vm.pcie_removals();
        if let Some(reason) = ctx.cancelled().now_or_never() {
            return Err(anyhow!(reason).context("PCIe removal request cancelled or timed out"));
        }
        if let Some(operation) = operations.get(&id) {
            anyhow::ensure!(
                operation.port_name == port_name && operation.mode == mode,
                anyhow!(Code::AlreadyExists)
                    .context("PCIe removal request ID has different arguments")
            );
            return Ok(());
        }
        anyhow::ensure!(
            operations.len() < MAX_PCIE_REMOVALS,
            anyhow!(Code::ResourceExhausted).context("too many retained PCIe removal requests")
        );
        let guard = self.operation_gate.try_acquire(VmOperation::Topology)?;
        let state = vm
            .worker_rpc
            .call_failable(VmRpc::RemovePcieDevice, (port_name.clone(), mode));
        operations.insert(
            id,
            PcieRemoval {
                port_name,
                mode,
                state: PcieRemovalState::Pending(state, guard),
            },
        );
        Ok(())
    }

    fn get_pcie_removal_status(
        &self,
        request: vmservice::GetPcieRemovalStatusRequest,
    ) -> anyhow::Result<vmservice::GetPcieRemovalStatusResponse> {
        use vmservice::get_pcie_removal_status_response::Outcome;
        let id = pcie_removal_request_id(&request.request_id)?;
        let vm = self.vm.as_ref().context("VM not created yet")?;
        let operations = vm.pcie_removals();
        let operation = operations
            .get(&id)
            .ok_or_else(|| anyhow!(Code::NotFound).context("PCIe removal request ID not found"))?;
        Ok(match &operation.state {
            PcieRemovalState::Pending(_, _) => vmservice::GetPcieRemovalStatusResponse {
                outcome: Outcome::Pending as i32,
                ..Default::default()
            },
            PcieRemovalState::Complete(response, _) => response.clone(),
        })
    }

    fn add_vpci_device(
        &self,
        request: vmservice::AddVpciDeviceRequest,
    ) -> anyhow::Result<impl Future<Output = anyhow::Result<()>> + use<>> {
        let vm = self.vm.as_ref().context("VM not created yet")?;
        let worker_rpc = vm.worker_rpc.clone();
        let iommufds = vm.iommufds.clone();
        let registry = self.registry.clone();
        Ok(async move {
            let instance_id = request
                .instance_id
                .parse()
                .context("invalid VPCI instance ID")?;
            let resource = build_pci_device(
                request.device.context("missing device")?,
                &registry,
                &iommufds,
            )
            .await?;
            worker_rpc
                .call_failable(VmRpc::AddVpciDevice, (instance_id, resource))
                .await
                .map_err(anyhow::Error::from)
        })
    }

    fn remove_vpci_device(
        &self,
        request: vmservice::RemoveVpciDeviceRequest,
    ) -> anyhow::Result<impl Future<Output = anyhow::Result<()>> + use<>> {
        let instance_id = request
            .instance_id
            .parse()
            .context("invalid VPCI instance ID")?;
        let recv = self
            .vm
            .as_ref()
            .context("VM not created yet")?
            .worker_rpc
            .call_failable(VmRpc::RemoveVpciDevice, instance_id);
        Ok(async move { recv.await.map_err(anyhow::Error::from) })
    }

    fn modify_resource(
        &self,
        request: vmservice::ModifyResourceRequest,
    ) -> anyhow::Result<
        impl Future<Output = anyhow::Result<vmservice::ModifyResourceResponse>> + use<>,
    > {
        use vmservice::modify_resource_request::Resource;
        let vm = self.vm.as_ref().context("VM not created yet")?;
        match request.resource.context("missing resource")? {
            Resource::ScsiDisk(disk) => {
                let scsi_path = storvsp_resources::ScsiPath {
                    path: 0,
                    target: 0,
                    lun: disk.lun.try_into().ok().context("lun value out of range")?,
                };

                if request.r#type == vmservice::ModifyType::Add as i32 {
                    if disk.controller != 0 {
                        anyhow::bail!("controller must be 0");
                    }
                    let scsi_rpc = vm.scsi_rpc.as_ref().context("no scsi controller")?.clone();
                    Ok(async move {
                        let config = make_disk_config(disk).await?;
                        scsi_rpc
                            .call_failable(ScsiControllerRequest::AddDevice, config)
                            .await
                            .map_err(anyhow::Error::from)?;
                        Ok(vmservice::ModifyResourceResponse::default())
                    }
                    .boxed())
                } else if request.r#type == vmservice::ModifyType::Remove as i32 {
                    let recv = vm
                        .scsi_rpc
                        .as_ref()
                        .context("no scsi controller")?
                        .call_failable(ScsiControllerRequest::RemoveDevice, scsi_path);
                    Ok(async move {
                        recv.await.map_err(anyhow::Error::from)?;
                        Ok(vmservice::ModifyResourceResponse::default())
                    }
                    .boxed())
                } else {
                    anyhow::bail!("unsupported request type {}", request.r#type);
                }
            }
            Resource::NicConfig(nic) => {
                if request.r#type == vmservice::ModifyType::Add as i32 {
                    if matches!(
                        &nic.backend,
                        Some(vmservice::nic_config::Backend::Consomme(_))
                    ) {
                        anyhow::bail!(
                            "adding a consomme NIC via ModifyResource is not supported; \
                             configure it at VM creation time"
                        );
                    }
                    let NicDevice::Vmbus(resource) = parse_nic_config(nic, None, &self.registry)?
                    else {
                        anyhow::bail!(
                            "adding a virtio NIC via ModifyResource is not supported; \
                             configure it at VM creation time"
                        );
                    };
                    let recv = vm
                        .worker_rpc
                        .call_failable(VmRpc::AddVmbusDevice, (DeviceVtl::Vtl0, resource));
                    Ok(async move {
                        recv.await.map_err(anyhow::Error::from)?;
                        Ok(vmservice::ModifyResourceResponse::default())
                    }
                    .boxed())
                } else if request.r#type == vmservice::ModifyType::Update as i32
                    || request.r#type == vmservice::ModifyType::Remove as i32
                {
                    // Check the VM state once the NIC is known to be a
                    // Consomme NIC, before validating the rest of the change:
                    // a paused VM fails fast with `FAILED_PRECONDITION`, and
                    // other backends still get `parse`'s backend error.
                    if matches!(
                        nic.backend,
                        Some(vmservice::nic_config::Backend::Consomme(_))
                    ) {
                        self.require_running_for_consomme_changes()?;
                    }
                    let modification = ConsommeNicModification::parse(nic, request.r#type)?;
                    Ok(modify_consomme_nic(vm, modification)?.boxed())
                } else {
                    anyhow::bail!("unsupported NIC modify type {}", request.r#type);
                }
            }
            Resource::HvsocketListener(listener) => {
                let service_id = parse_hvsocket_service(listener.service)?;
                if request.r#type == vmservice::ModifyType::Add as i32 {
                    let socket = UnixListener::bind(&listener.path).with_context(|| {
                        format!("failed to bind hvsocket listener path: {}", listener.path)
                    })?;
                    let recv = vm.worker_rpc.call_failable(
                        VmRpc::AddHvsockListener,
                        (DeviceVtl::Vtl0, service_id, socket),
                    );
                    Ok(async move {
                        recv.await.map_err(anyhow::Error::from)?;
                        Ok(vmservice::ModifyResourceResponse::default())
                    }
                    .boxed())
                } else if request.r#type == vmservice::ModifyType::Remove as i32 {
                    let recv = vm
                        .worker_rpc
                        .call_failable(VmRpc::RemoveHvsockListener, (DeviceVtl::Vtl0, service_id));
                    Ok(async move {
                        recv.await.map_err(anyhow::Error::from)?;
                        Ok(vmservice::ModifyResourceResponse::default())
                    }
                    .boxed())
                } else {
                    anyhow::bail!(
                        "unsupported hvsocket listener modify type {}",
                        request.r#type
                    );
                }
            }
            Resource::VpmemDisk(_) => anyhow::bail!("vpmem not supported"),
            Resource::WindowsDevice(_) => anyhow::bail!("device assignment not supported"),
            Resource::Processor(_) | Resource::ProcessorConfig(_) | Resource::Memory(_) => {
                anyhow::bail!("processor and memory resources not supported")
            }
        }
    }
}

fn parse_hvsocket_service(
    service: Option<vmservice::hv_socket_listener::Service>,
) -> anyhow::Result<Guid> {
    use vmservice::hv_socket_listener::Service;
    match service.context("missing hvsocket service")? {
        Service::ServiceId(id) => id.parse().context("invalid hvsocket service ID"),
        Service::VsockPort(port) => Ok(crate::new_hvsock_service_id(port)),
    }
}

/// A fully parsed modification to a running consomme NIC.
struct ConsommeNicModification {
    nic_id: Guid,
    action: ConsommeNicAction,
}

enum ConsommeNicAction {
    AddDnsRecord(DnsRecordConfig),
    CreateVirtualAddress(std::net::IpAddr),
    BindPorts(Vec<HostPortConfig>),
    UnbindPorts(Vec<HostPortConfig>),
}

impl ConsommeNicModification {
    /// Parses an UPDATE or REMOVE `NicConfig` (untrusted input) targeting a
    /// consomme backend into a modification that needs no further validation.
    fn parse(nic: vmservice::NicConfig, modify_type: i32) -> anyhow::Result<Self> {
        use vmservice::consomme_backend::Operation;

        let consomme = match nic.backend.context("missing backend")? {
            vmservice::nic_config::Backend::Consomme(c) => c,
            _ => anyhow::bail!("NIC update/remove only supported for consomme backend"),
        };
        let is_update = if modify_type == vmservice::ModifyType::Update as i32 {
            true
        } else if modify_type == vmservice::ModifyType::Remove as i32 {
            false
        } else {
            anyhow::bail!("unsupported NIC modify type {modify_type}");
        };
        let nic_id = nic.nic_id.parse().context("invalid NIC ID")?;
        let action = match consomme.operation {
            Some(operation) => {
                anyhow::ensure!(
                    is_update,
                    "DNS and virtual-address operations require NIC UPDATE"
                );
                anyhow::ensure!(
                    consomme.ports.is_empty(),
                    "cannot combine a consomme operation with port modifications"
                );
                match operation {
                    Operation::AddDnsRecord(request) => {
                        ConsommeNicAction::AddDnsRecord(DnsRecordConfig {
                            name: request.name,
                            address: request
                                .address
                                .parse()
                                .context("invalid IPv4 address for A record")?,
                        })
                    }
                    Operation::CreateVirtualAddress(request) => {
                        ConsommeNicAction::CreateVirtualAddress(
                            request
                                .destination
                                .parse()
                                .context("invalid destination address")?,
                        )
                    }
                }
            }
            None => {
                let ports = consomme
                    .ports
                    .into_iter()
                    .map(parse_port_config)
                    .collect::<anyhow::Result<_>>()?;
                if is_update {
                    ConsommeNicAction::BindPorts(ports)
                } else {
                    ConsommeNicAction::UnbindPorts(ports)
                }
            }
        };
        Ok(Self { nic_id, action })
    }
}

fn modify_consomme_nic(
    vm: &Vm,
    modification: ConsommeNicModification,
) -> anyhow::Result<impl Future<Output = anyhow::Result<vmservice::ModifyResourceResponse>> + use<>>
{
    let ConsommeNicModification { nic_id, action } = modification;
    let consomme_rpc = vm.consomme_rpc(nic_id)?;
    Ok(async move {
        let result = match action {
            ConsommeNicAction::AddDnsRecord(record) => {
                consomme_rpc
                    .call_failable(ConsommeRequest::AddDnsRecord, record)
                    .await?;
                None
            }
            ConsommeNicAction::CreateVirtualAddress(destination) => {
                let virtual_address = consomme_rpc
                    .call_failable(ConsommeRequest::CreateVirtualAddress, destination.into())
                    .await?;
                Some(vmservice::modify_resource_response::Result::VirtualAddress(
                    vmservice::CreateVirtualAddressResponse {
                        virtual_address: std::net::IpAddr::from(virtual_address).to_string(),
                    },
                ))
            }
            ConsommeNicAction::BindPorts(ports) => {
                for cfg in ports {
                    consomme_rpc
                        .call_failable(ConsommeRequest::Bind, cfg)
                        .await?;
                }
                None
            }
            ConsommeNicAction::UnbindPorts(ports) => {
                for cfg in ports {
                    consomme_rpc
                        .call_failable(ConsommeRequest::Unbind, cfg)
                        .await?;
                }
                None
            }
        };
        Ok(vmservice::ModifyResourceResponse { result })
    })
}

/// Returns the appropriate serial backend open function and a human-readable
/// action verb for error messages, based on whether we should connect to an
/// existing socket or bind a new listener.
fn open_socket_backend(
    connect: bool,
) -> (
    fn(&Path) -> std::io::Result<Resource<SerialBackendHandle>>,
    &'static str,
) {
    if connect {
        (connect_serial, "connect to")
    } else {
        (bind_serial, "bind")
    }
}

fn guest_power_actions_from_proto(
    requested: Option<vmservice::vm_config::GuestPowerActions>,
) -> anyhow::Result<GuestPowerActions> {
    use vmservice::vm_config::GuestPowerAction as ProtoAction;

    let requested = requested.unwrap_or_default();
    let defaults = GuestPowerActions::default();
    let action =
        |value: i32, exit_code: Option<u32>, default| -> anyhow::Result<GuestPowerAction> {
            Ok(match ProtoAction::from_i32(value) {
                Some(ProtoAction::Unspecified) => default,
                Some(ProtoAction::Restart) => GuestPowerAction::Reset,
                Some(ProtoAction::Halt) => GuestPowerAction::Halt,
                Some(ProtoAction::Exit) => GuestPowerAction::Exit(
                    u8::try_from(exit_code.unwrap_or(0))
                        .context("invalid guest power exit code (expected 0-255)")?,
                ),
                None => bail!("unknown guest power action {value}"),
            })
        };
    Ok(GuestPowerActions {
        shutdown: action(
            requested.shutdown,
            requested.shutdown_exit_code,
            defaults.shutdown,
        )?,
        reset: action(requested.reset, requested.reset_exit_code, defaults.reset)?,
        crash: action(requested.crash, requested.crash_exit_code, defaults.crash)?,
        watchdog: action(
            requested.watchdog,
            requested.watchdog_exit_code,
            defaults.watchdog,
        )?,
    })
}

/// Convert the proto `SMBIOSConfig` (untrusted input) into the loader's
/// [`SmbiosConfig`](openvmm_defs::config::SmbiosConfig).
///
/// An absent message or absent field falls through to the loader's built-in
/// default identity. The system UUID defaults to the all-zero GUID when unset.
fn smbios_config_from_proto(
    proto: Option<vmservice::SmbiosConfig>,
) -> anyhow::Result<openvmm_defs::config::SmbiosConfig> {
    let vmservice::SmbiosConfig { bios, system } = proto.unwrap_or_default();

    let vmservice::smbios_config::Bios {
        vendor,
        version: bios_version,
        release_date,
        release,
    } = bios.unwrap_or_default();
    let release = release
        .map(|r| {
            let major = u8::try_from(r.major).context("smbios bios release major out of range")?;
            let minor = u8::try_from(r.minor).context("smbios bios release minor out of range")?;
            anyhow::Ok((major, minor))
        })
        .transpose()?;

    let vmservice::smbios_config::System {
        manufacturer,
        product_name,
        version: system_version,
        serial_number,
        sku_number,
        family,
        uuid,
    } = system.unwrap_or_default();
    let uuid = match uuid {
        Some(uuid) => uuid.parse::<Guid>().context("invalid smbios system uuid")?,
        None => Guid::ZERO,
    };

    // Match the CLI parser, which rejects empty values. An explicitly provided
    // empty string is ambiguous — UEFI omits the blob while the direct loader
    // clears the field — so reject it rather than silently pick one behavior.
    fn reject_empty(field: &str, value: Option<String>) -> anyhow::Result<Option<String>> {
        if value.as_deref() == Some("") {
            anyhow::bail!("smbios {field} must not be empty if specified");
        }
        Ok(value)
    }

    Ok(openvmm_defs::config::SmbiosConfig {
        bios: openvmm_defs::config::SmbiosBiosOverrides {
            vendor: reject_empty("bios vendor", vendor)?,
            version: reject_empty("bios version", bios_version)?,
            release_date: reject_empty("bios release date", release_date)?,
            release,
        },
        system: openvmm_defs::config::SmbiosSystemOverrides {
            manufacturer: reject_empty("system manufacturer", manufacturer)?,
            product_name: reject_empty("system product", product_name)?,
            version: reject_empty("system version", system_version)?,
            serial_number: reject_empty("system serial", serial_number)?,
            sku_number: reject_empty("system sku", sku_number)?,
            family: reject_empty("system family", family)?,
            uuid,
        },
    })
}

/// Convert a ttrpc `PortConfig` (untrusted input) into a `HostPortConfig`,
/// validating the protocol and port ranges. The host port is always treated as
/// a fixed port; the unbind path ignores it.
fn parse_port_config(port: vmservice::PortConfig) -> anyhow::Result<HostPortConfig> {
    let vmservice::PortConfig {
        host_port,
        guest_port,
        protocol,
        host_address,
    } = port;
    let protocol = if protocol == vmservice::IpProtocol::Tcp as i32 {
        HostPortProtocol::Tcp
    } else if protocol == vmservice::IpProtocol::Udp as i32 {
        HostPortProtocol::Udp
    } else {
        anyhow::bail!("invalid protocol {protocol}");
    };
    Ok(HostPortConfig {
        protocol,
        host_address: if host_address.is_empty() {
            None
        } else {
            Some(
                host_address
                    .parse::<std::net::IpAddr>()
                    .context("invalid host address")?
                    .into(),
            )
        },
        host_port: HostPort::Fixed(host_port.try_into().context("host port out of range")?),
        guest_port: guest_port.try_into().context("guest port out of range")?,
    })
}

enum NicDevice {
    Vmbus(Resource<VmbusDeviceHandleKind>),
    Virtio {
        instance_id: Guid,
        resource: Resource<VirtioDeviceHandle>,
    },
}

fn parse_nic_config(
    nic: vmservice::NicConfig,
    recv: Option<mesh::Receiver<ConsommeRequest>>,
    registry: &ResourceRegistry,
) -> anyhow::Result<NicDevice> {
    use self::vmservice::nic_config::Backend;
    #[cfg(not(target_os = "linux"))]
    let _ = registry;
    let frontend = vmservice::NicFrontend::from_i32(nic.frontend)
        .with_context(|| format!("unknown NIC frontend {}", nic.frontend))?;
    let endpoint = match nic.backend.context("missing backend")? {
        #[cfg(windows)]
        Backend::LegacyPortId(port_id) => net_backend_resources::dio::WindowsDirectIoHandle {
            switch_port_id: net_backend_resources::dio::SwitchPortId {
                switch: nic.legacy_switch_id.parse().context("invalid switch ID")?,
                port: port_id.parse().context("invalid port ID")?,
            },
        }
        .into_resource(),
        #[cfg(windows)]
        Backend::Dio(dio) => net_backend_resources::dio::WindowsDirectIoHandle {
            switch_port_id: net_backend_resources::dio::SwitchPortId {
                switch: dio.switch_id.parse().context("invalid switch ID")?,
                port: dio.port_id.parse().context("invalid port ID")?,
            },
        }
        .into_resource(),
        #[cfg(target_os = "linux")]
        Backend::Tap(tap) => build_tap_backend(tap, registry)?,
        Backend::Consomme(consomme) => build_consomme_handle(consomme, recv)?.into_resource(),
        _ => anyhow::bail!("unsupported backend"),
    };
    let instance_id = nic.nic_id.parse().context("invalid instance ID")?;
    let mac_address = nic
        .mac_address
        .parse::<MacAddress>()
        .context("invalid mac address")?;
    Ok(match frontend {
        vmservice::NicFrontend::Vmbus => NicDevice::Vmbus(
            NetvspHandle {
                instance_id,
                mac_address,
                endpoint,
                max_queues: None,
            }
            .into_resource(),
        ),
        vmservice::NicFrontend::Virtio => NicDevice::Virtio {
            instance_id,
            resource: virtio_resources::net::VirtioNetHandle {
                max_queues: None,
                mac_address,
                endpoint,
                enable_rx_gso: false,
            }
            .into_resource(),
        },
    })
}

async fn make_disk_config(disk: vmservice::ScsiDisk) -> anyhow::Result<ScsiDeviceAndPath> {
    Ok(ScsiDeviceAndPath {
        path: storvsp_resources::ScsiPath {
            path: 0,
            target: 0,
            lun: disk.lun.try_into().ok().context("lun value out of range")?,
        },
        device: SimpleScsiDiskHandle {
            disk: open_disk_type(
                disk.host_path.as_ref(),
                OpenDiskOptions {
                    read_only: disk.read_only,
                    direct: false,
                },
            )
            .await
            .with_context(|| format!("failed to open {}", disk.host_path))?,
            read_only: disk.read_only,
            parameters: Default::default(),
        }
        .into_resource(),
    })
}

/// Applies the MMIO gap sizes from the request's `MemoryConfig` to the
/// chipset's default layout. A zero-sized request field leaves the chipset
/// default in place.
fn apply_mmio_overrides(
    mut layout: vmm_core_defs::LayoutConfig,
    memory_config: Option<&vmservice::MemoryConfig>,
) -> anyhow::Result<vmm_core_defs::LayoutConfig> {
    const MB: u64 = 0x100000;

    if let Some(memory_config) = memory_config {
        if memory_config.low_mmio_gap_in_mb != 0 {
            layout.chipset_low_mmio_size = memory_config
                .low_mmio_gap_in_mb
                .checked_mul(MB)
                .and_then(|v| u32::try_from(v).ok())
                .context("invalid low MMIO gap size")?;
        }
        if memory_config.high_mmio_gap_in_mb != 0 {
            layout.chipset_high_mmio_size = memory_config
                .high_mmio_gap_in_mb
                .checked_mul(MB)
                .context("invalid high MMIO gap size")?;
        }
    }

    Ok(layout)
}

fn build_vm_memory(
    memory: Option<&vmservice::MemoryConfig>,
    numa: Option<vmservice::NumaConfig>,
) -> anyhow::Result<(NumaTopology, u64)> {
    if let Some(numa) = numa {
        anyhow::ensure!(
            memory.is_none(),
            "memory_config and numa_config are mutually exclusive"
        );
        return build_numa_topology(numa);
    }
    let memory = memory.context("missing memory configuration")?;
    build_numa_topology(vmservice::NumaConfig {
        nodes: vec![vmservice::NumaNode {
            memory: Some(vmservice::NodeMemoryConfig {
                memory_mb: memory.memory_mb,
                ..Default::default()
            }),
            vps: None,
        }],
        distances: vec![],
    })
}

fn max_memory_bytes(startup_mb: u64, max_mb: Option<u64>) -> anyhow::Result<Option<u64>> {
    max_mb
        .map(|max| {
            anyhow::ensure!(
                max >= startup_mb,
                "max_memory_mb must be at least memory_mb"
            );
            max.checked_mul(0x100000)
                .context("maximum memory size overflows")
        })
        .transpose()
}

/// Builds a [`NumaTopology`] from the proto `NumaConfig`, returning the
/// topology and the total guest memory in bytes (summed across the nodes).
fn build_numa_topology(numa: vmservice::NumaConfig) -> anyhow::Result<(NumaTopology, u64)> {
    let vmservice::NumaConfig {
        nodes: proto_nodes,
        distances: proto_distances,
    } = numa;
    let mut total_mem = 0u64;
    let mut nodes = Vec::new();
    for node in proto_nodes {
        let vmservice::NumaNode { memory, vps } = node;
        let mem = if let Some(mem) = memory {
            let vmservice::NodeMemoryConfig {
                memory_mb,
                max_memory_mb,
                host_numa_node,
                prefetch,
                private_memory,
                transparent_hugepages,
                hugepages,
                hugepage_size_bytes,
                source,
            } = mem;
            if source.is_some() {
                return Err(anyhow!(Code::InvalidArgument)
                    .context("memory source is only valid for RestoreVM"));
            }
            let mem_size = memory_mb
                .checked_mul(0x100000)
                .context("invalid node memory size")?;
            total_mem = total_mem
                .checked_add(mem_size)
                .context("total memory overflow")?;
            Some(MemoryConfig {
                mem_size,
                max_mem_size: max_memory_bytes(memory_mb, max_memory_mb)?,
                prefetch_memory: prefetch,
                private_memory,
                transparent_hugepages: transparent_hugepages.unwrap_or(true),
                hugepages,
                hugepage_size: hugepage_size_bytes,
                host_numa_node,
            })
        } else {
            None
        };
        // Absent => `FromTopology`; present-but-empty => `Empty` (CPU-less);
        // present-and-non-empty => explicit VP indices.
        let vps = match vps {
            None => VpAssignment::FromTopology,
            Some(vmservice::VpAssignment { vp_index }) if vp_index.is_empty() => {
                VpAssignment::Empty
            }
            Some(vmservice::VpAssignment { vp_index }) => VpAssignment::Explicit(vp_index),
        };
        nodes.push(NumaNode { mem, vps });
    }

    let distances = proto_distances
        .into_iter()
        .map(|d| {
            let vmservice::NumaDistance { src, dst, distance } = d;
            Ok(NumaDistance {
                src,
                dst,
                distance: distance.try_into().context("distance out of range")?,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;

    Ok((NumaTopology { nodes, distances }, total_mem))
}

/// Converts a proto MMIO window (a size plus an optional pinned base) into a
/// [`PcieMmioRangeConfig`].
fn pcie_mmio_range_config(size: u64, base: Option<u64>) -> anyhow::Result<PcieMmioRangeConfig> {
    Ok(if let Some(base) = base {
        let end = base
            .checked_add(size)
            .context("MMIO base + size overflows")?;
        PcieMmioRangeConfig::Fixed(MemoryRange::try_new(base..end).context("invalid MMIO range")?)
    } else {
        PcieMmioRangeConfig::Dynamic { size }
    })
}

/// Flattens the nested proto PCIe topology into the flat config representation:
/// a list of root complexes (each carrying its root ports), a list of switches
/// (each referencing its parent port), and a list of devices (each referencing
/// the port it sits behind).
#[derive(Default)]
struct BuiltPcieTopology {
    root_complexes: Vec<PcieRootComplexConfig>,
    switches: Vec<PcieSwitchConfig>,
    devices: Vec<PcieDeviceConfig>,
    generic_initiators: Vec<PcieGenericInitiatorConfig>,
    legacy_pci_config_io_for_pcie: bool,
}

fn pcie_hotplug_mode(hotplug: bool, mode: i32) -> anyhow::Result<Option<PcieHotplugMode>> {
    use vmservice::PcieHotplugMode as Mode;
    Ok(
        match Mode::from_i32(mode).context("invalid PCIe hotplug mode")? {
            Mode::Unspecified => hotplug.then_some(PcieHotplugMode::Native),
            Mode::Disabled => None,
            Mode::Native => Some(PcieHotplugMode::Native),
            Mode::Acpi => Some(PcieHotplugMode::Acpi),
        },
    )
}

async fn build_pcie_topology(
    topology: vmservice::PcieTopologyConfig,
    registry: &ResourceRegistry,
    iommufds: &IommufdContexts,
    enable_legacy_pci_config_io: bool,
) -> anyhow::Result<BuiltPcieTopology> {
    let vmservice::PcieTopologyConfig {
        root_complexes: proto_root_complexes,
        generic_initiators,
    } = topology;
    let mut root_complexes = Vec::new();
    let mut legacy_pci_config_io_for_pcie = false;
    let mut switches = Vec::new();
    // Devices are built after the topology walk so that the (async) device
    // construction does not need to recurse.
    let mut pending_devices: Vec<(String, vmservice::PcieDeviceKind)> = Vec::new();

    for (index, rc) in proto_root_complexes.into_iter().enumerate() {
        let vmservice::PcieRootComplex {
            name,
            segment,
            start_bus,
            end_bus,
            low_mmio,
            high_mmio,
            low_mmio_base,
            high_mmio_base,
            preserve_bars,
            node,
            root_ports,
            iommu,
        } = rc;
        let mut ports = Vec::new();
        for root_port in root_ports {
            let vmservice::PciePort {
                name: port_name,
                hotplug: native_hotplug,
                attached,
                devfn,
                acs_capabilities_supported,
                pasid,
                hotplug_mode,
            } = root_port;
            let hotplug = pcie_hotplug_mode(native_hotplug, hotplug_mode)?;
            anyhow::ensure!(
                hotplug != Some(PcieHotplugMode::Acpi) || attached.is_none(),
                "ACPI PCIe hotplug port '{port_name}' must be empty at boot"
            );
            ports.push(PciePortConfig {
                name: port_name.clone(),
                devfn: devfn
                    .map(|d| d.try_into().context("devfn out of range"))
                    .transpose()?,
                hotplug,
                acs_capabilities_supported: acs_capabilities_supported
                    .map(|acs| acs.try_into().context("ACS capability mask out of range"))
                    .transpose()?,
                cxl: false,
                pasid,
            });
            if let Some(attached) = attached {
                walk_pcie_attachment(port_name, attached, &mut switches, &mut pending_devices)?;
            }
        }

        let legacy_pci_config_io = enable_legacy_pci_config_io
            && segment == 0
            && start_bus == 0
            && end_bus == u32::from(u8::MAX);
        legacy_pci_config_io_for_pcie |= legacy_pci_config_io;
        root_complexes.push(PcieRootComplexConfig {
            index: index as u32,
            name,
            segment: segment.try_into().context("segment out of range")?,
            start_bus: start_bus.try_into().context("start_bus out of range")?,
            end_bus: end_bus.try_into().context("end_bus out of range")?,
            legacy_pci_config_io,
            low_mmio: pcie_mmio_range_config(low_mmio, low_mmio_base)?,
            high_mmio: pcie_mmio_range_config(high_mmio, high_mmio_base)?,
            ports,
            cxl: None,
            iommu: iommu.map(parse_pcie_iommu).transpose()?,
            vnode: node,
            preserve_bars,
        });
    }

    // Clean initial paths before creating any listeners. Hot-adds must not
    // unlink a live device's socket.
    for (_, device) in &pending_devices {
        if let Some(vmservice::pcie_device_kind::Kind::Virtio(virtio)) = &device.kind
            && let Some(vmservice::virtio_device::Kind::Vsock(vsock)) = &virtio.kind
        {
            crate::cleanup_socket(vsock.socket_path.as_ref());
        }
    }

    let mut devices = Vec::new();
    for (port_name, device) in pending_devices {
        let resource = build_pci_device(device, registry, iommufds).await?;
        devices.push(PcieDeviceConfig {
            port_name,
            resource,
        });
    }

    let generic_initiators = generic_initiators
        .into_iter()
        .map(|initiator| PcieGenericInitiatorConfig {
            port_name: initiator.port_name,
            node: initiator.node,
        })
        .collect();

    Ok(BuiltPcieTopology {
        root_complexes,
        switches,
        devices,
        generic_initiators,
        legacy_pci_config_io_for_pcie,
    })
}

fn parse_pcie_iommu(
    config: vmservice::PcieIommuConfig,
) -> anyhow::Result<openvmm_defs::config::PcieIommuConfig> {
    use openvmm_defs::config::PcieIommuConfig;
    use openvmm_defs::config::SmmuOas;
    use openvmm_defs::config::SmmuSsidSize;
    use vmservice::pcie_iommu_config::Kind;

    match config.kind.context("missing PCIe IOMMU kind")? {
        Kind::Smmu(config) => {
            anyhow::ensure!(
                cfg!(guest_arch = "aarch64"),
                "SMMU is only supported for aarch64 guests"
            );
            let oas = match config.oas_bits {
                None => SmmuOas::Auto,
                Some(bits) => SmmuOas::Fixed(bits.try_into().context("SMMU OAS out of range")?),
            };
            let ssidsize = match config.ssid_bits {
                None => SmmuSsidSize::Auto,
                Some(bits) => {
                    SmmuSsidSize::Fixed(bits.try_into().context("SMMU SSID width out of range")?)
                }
            };
            Ok(PcieIommuConfig::Smmu {
                accel: config.accel,
                oas,
                ssidsize,
            })
        }
    }
}

/// Walks a single proto `PcieAttachment` (the thing behind one port): either an
/// endpoint device (queued in `pending_devices`) or a nested switch (appended
/// to `switches`, recursing into its downstream ports).
fn walk_pcie_attachment(
    port_name: String,
    attachment: vmservice::PcieAttachment,
    switches: &mut Vec<PcieSwitchConfig>,
    pending_devices: &mut Vec<(String, vmservice::PcieDeviceKind)>,
) -> anyhow::Result<()> {
    match attachment.kind.context("missing attachment kind")? {
        vmservice::pcie_attachment::Kind::Device(device) => {
            pending_devices.push((port_name, device));
        }
        vmservice::pcie_attachment::Kind::Switch(switch) => {
            let vmservice::PcieSwitch {
                name: switch_name,
                downstream_ports,
            } = switch;
            let mut ports = Vec::new();
            let mut children = Vec::new();
            for downstream in downstream_ports {
                let vmservice::PciePort {
                    name: downstream_name,
                    hotplug: native_hotplug,
                    attached,
                    devfn,
                    acs_capabilities_supported,
                    pasid,
                    hotplug_mode,
                } = downstream;
                let hotplug = pcie_hotplug_mode(native_hotplug, hotplug_mode)?;
                anyhow::ensure!(
                    hotplug != Some(PcieHotplugMode::Acpi),
                    "ACPI PCIe hotplug requires a root port, not switch port '{downstream_name}'"
                );
                ports.push(PciePortConfig {
                    name: downstream_name.clone(),
                    devfn: devfn
                        .map(|d| d.try_into().context("devfn out of range"))
                        .transpose()?,
                    hotplug,
                    acs_capabilities_supported: acs_capabilities_supported
                        .map(|acs| acs.try_into().context("ACS capability mask out of range"))
                        .transpose()?,
                    cxl: false,
                    pasid,
                });
                if let Some(attached) = attached {
                    children.push((downstream_name, attached));
                }
            }
            switches.push(PcieSwitchConfig {
                name: switch_name,
                parent_port: port_name,
                ports,
            });
            for (downstream_name, attached) in children {
                walk_pcie_attachment(downstream_name, attached, switches, pending_devices)?;
            }
        }
    }
    Ok(())
}

/// Builds the resource for a single endpoint PCIe device function (a virtio
/// function, an NVMe controller, or a VFIO-assigned host device).
async fn build_pci_device(
    device: vmservice::PcieDeviceKind,
    registry: &ResourceRegistry,
    iommufds: &IommufdContexts,
) -> anyhow::Result<Resource<PciDeviceHandleKind>> {
    use vmservice::pcie_device_kind::Kind;
    let vmservice::PcieDeviceKind { kind } = device;
    Ok(match kind.context("missing PCIe device kind")? {
        Kind::Virtio(virtio) => {
            let resource = build_virtio_device(virtio, registry).await?;
            VirtioPciDeviceHandle(resource).into_resource()
        }
        Kind::Nvme(nvme) => build_nvme_controller(nvme, registry).await?,
        Kind::Vfio(vfio) => build_vfio_device(vfio, iommufds)?,
    })
}

/// Builds a VFIO-assigned host PCI device resource from the proto `VfioDevice`.
///
/// Uses VFIO cdev assignment when an iommufd context is referenced, otherwise
/// the legacy group/container path. The device must be bound to `vfio-pci`.
#[cfg(target_os = "linux")]
fn build_vfio_device(
    vfio: vmservice::VfioDevice,
    iommufds: &IommufdContexts,
) -> anyhow::Result<Resource<PciDeviceHandleKind>> {
    let vmservice::VfioDevice {
        host_pci_address,
        bar_addresses,
        iommufd_id,
    } = vfio;
    let bar_addresses = parse_vfio_bar_addresses(bar_addresses)?;
    // The address is joined into a sysfs path below; reject path separators so
    // it cannot escape `/sys/bus/pci/devices` (an absolute path or `..` would
    // otherwise redirect the join).
    if host_pci_address.contains('/') || host_pci_address.contains("..") {
        anyhow::bail!("PCI address must not contain path separators");
    }
    let sysfs_path = Path::new("/sys/bus/pci/devices").join(&host_pci_address);
    if let Some(iommu_id) = iommufd_id {
        let iommufd = iommufds.get(&iommu_id)?;
        let vfio_dev_dir = sysfs_path.join("vfio-dev");
        let entry = std::fs::read_dir(&vfio_dev_dir)
            .with_context(|| {
                format!(
                    "failed to read {} (is the device bound to vfio-pci?)",
                    vfio_dev_dir.display()
                )
            })?
            .next()
            .context("no vfio-dev entry found")?
            .context("failed to read vfio-dev entry")?;
        let dev_path = Path::new("/dev/vfio/devices").join(entry.file_name());
        let cdev = File::options()
            .read(true)
            .write(true)
            .open(&dev_path)
            .with_context(|| format!("failed to open {}", dev_path.display()))?;
        return Ok(vfio_assigned_device_resources::VfioCdevDeviceHandle {
            pci_id: host_pci_address,
            cdev,
            iommufd,
            iommu_id,
            bar_addresses,
        }
        .into_resource());
    }
    let iommu_group_link =
        std::fs::read_link(sysfs_path.join("iommu_group")).with_context(|| {
            format!("failed to read IOMMU group for {host_pci_address} (is it bound to vfio-pci?)")
        })?;
    let group_id: u64 = iommu_group_link
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid iommu_group symlink")?
        .parse()
        .context("failed to parse IOMMU group ID")?;
    let group = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("/dev/vfio/{group_id}"))
        .with_context(|| format!("failed to open /dev/vfio/{group_id}"))?;
    Ok(vfio_assigned_device_resources::VfioDeviceHandle {
        pci_id: host_pci_address,
        group,
        bar_addresses,
    }
    .into_resource())
}

#[cfg(target_os = "linux")]
fn parse_vfio_bar_addresses(
    entries: Vec<vmservice::VfioBarAddress>,
) -> anyhow::Result<[vfio_assigned_device_resources::BarAddressConfig; 6]> {
    use vfio_assigned_device_resources::BarAddressConfig;
    use vmservice::vfio_bar_address::Source;

    let mut bar_addresses = [BarAddressConfig::GuestAssigned; 6];
    for entry in entries {
        let index =
            usize::try_from(entry.bar_index).context("VFIO BAR index does not fit usize")?;
        let config = bar_addresses
            .get_mut(index)
            .with_context(|| format!("VFIO BAR index {} is out of range", entry.bar_index))?;
        anyhow::ensure!(
            *config == BarAddressConfig::GuestAssigned,
            "duplicate VFIO BAR index {}",
            entry.bar_index
        );
        *config = match entry.source.context("missing VFIO BAR address source")? {
            Source::Host(()) => BarAddressConfig::HostAssigned,
            Source::Fixed(address) => {
                anyhow::ensure!(address != 0, "VFIO BAR fixed address must be nonzero");
                BarAddressConfig::Fixed(address)
            }
        };
    }
    Ok(bar_addresses)
}

#[cfg(not(target_os = "linux"))]
fn build_vfio_device(
    _vfio: vmservice::VfioDevice,
    _iommufds: &IommufdContexts,
) -> anyhow::Result<Resource<PciDeviceHandleKind>> {
    anyhow::bail!("VFIO device assignment is only supported on Linux")
}

/// Builds an NVMe controller resource from the proto `NvmeConfig`.
async fn build_nvme_controller(
    nvme: vmservice::NvmeConfig,
    registry: &ResourceRegistry,
) -> anyhow::Result<Resource<PciDeviceHandleKind>> {
    let vmservice::NvmeConfig {
        controller_id,
        namespaces: proto_namespaces,
    } = nvme;
    let mut namespaces = Vec::new();
    for ns in proto_namespaces {
        let vmservice::NvmeNamespace {
            nsid,
            backend,
            read_only,
        } = ns;
        let disk = DeviceDiskBackend::try_from(backend.context("missing namespace backend")?)?
            .into_resource(read_only, registry)
            .await?;
        namespaces.push(nvme_resources::NamespaceDefinition {
            nsid,
            read_only,
            disk,
        });
    }
    Ok(nvme_resources::NvmeControllerHandle {
        subsystem_id: crate::storage_builder::deterministic_guid(&controller_id),
        msix_count: 64,
        max_io_queues: 64,
        namespaces,
        requests: None,
    }
    .into_resource())
}

/// Builds a transport-independent virtio device function from the proto
/// `VirtioDevice`.
async fn build_virtio_device(
    device: vmservice::VirtioDevice,
    registry: &ResourceRegistry,
) -> anyhow::Result<Resource<VirtioDeviceHandle>> {
    use vmservice::virtio_device::Kind;
    let vmservice::VirtioDevice { kind } = device;
    Ok(match kind.context("missing virtio device kind")? {
        Kind::Blk(vmservice::VirtioBlk {
            backend,
            read_only,
            serial,
        }) => {
            let disk = DeviceDiskBackend::try_from(backend.context("missing blk backend")?)?
                .into_resource(read_only, registry)
                .await?;
            virtio_resources::blk::VirtioBlkHandle {
                disk,
                read_only,
                serial,
                options: Default::default(),
            }
            .into_resource()
        }
        Kind::Net(vmservice::VirtioNet {
            max_queues,
            backend,
            mac_address,
            enable_rx_gso,
        }) => {
            let endpoint = build_nic_backend(backend.context("missing net backend")?, registry)?;
            virtio_resources::net::VirtioNetHandle {
                max_queues: max_queues
                    .map(|q| q.try_into().context("max_queues out of range"))
                    .transpose()?,
                enable_rx_gso,
                mac_address: mac_address
                    .parse::<MacAddress>()
                    .context("invalid mac address")?,
                endpoint,
            }
            .into_resource()
        }
        Kind::Rng(vmservice::VirtioRng {}) => {
            virtio_resources::rng::VirtioRngHandle.into_resource()
        }
        Kind::Rtc(vmservice::VirtioRtc {}) => {
            virtio_resources::rtc::VirtioRtcHandle.into_resource()
        }
        Kind::Mem(vmservice::VirtioMem { node }) => virtio_resources::mem::VirtioMemHandle {
            memory: openvmm_defs::config::NumaRamControlHandle { vnode: node }.into_resource(),
        }
        .into_resource(),
        Kind::Vsock(vmservice::VirtioVsock {
            socket_path,
            guest_cid,
        }) => {
            let listener = UnixListener::bind(&socket_path)
                .with_context(|| format!("failed to bind virtio-vsock socket: {socket_path}"))?;
            virtio_resources::vsock::VirtioVsockHandle {
                guest_cid: guest_cid.unwrap_or(OPENVMM_DEFAULT_VSOCK_GUEST_CID),
                base_path: socket_path,
                listener,
            }
            .into_resource()
        }
        Kind::Console(vmservice::VirtioConsole { backend }) => {
            let backend = build_serial_backend(backend.context("missing console backend")?)?;
            virtio_resources::console::VirtioConsoleHandle { backend }.into_resource()
        }
        Kind::VhostUser(vhost_user) => build_vhost_user_device(vhost_user)?,
        Kind::Fs(config) => build_virtio_fs(config, registry)?.into_resource(),
        Kind::Pmem(config) => build_virtio_pmem(config, registry)?.into_resource(),
    })
}

fn build_virtio_pmem(
    config: vmservice::VirtioPmem,
    registry: &ResourceRegistry,
) -> anyhow::Result<virtio_resources::pmem::VirtioPmemHandle> {
    let vmservice::VirtioPmem { backend, read_only } = config;
    let file = match backend
        .and_then(|backend| backend.kind)
        .context("missing pmem backend")?
    {
        vmservice::pmem_backend::Kind::File(vmservice::PmemFile { path }) => {
            fs_err::OpenOptions::new()
                .read(true)
                .write(!read_only)
                .open(path)?
                .into()
        }
        vmservice::pmem_backend::Kind::ResourceName(name) => registry
            .resolve(&name)
            .with_context(|| format!("failed to resolve pmem backing file '{name}'"))?
            .into(),
    };
    Ok(virtio_resources::pmem::VirtioPmemHandle { file, read_only })
}

const OPENVMM_DEFAULT_VSOCK_GUEST_CID: u64 = 3;

fn build_virtio_fs(
    config: vmservice::VirtioFs,
    registry: &ResourceRegistry,
) -> anyhow::Result<virtio_resources::fs::VirtioFsHandle> {
    let vmservice::VirtioFs {
        tag,
        root_path,
        mount_options,
        windows_options,
        num_queues,
    } = config;
    let windows_options = windows_options
        .map(|options| build_virtio_fs_windows_options(options, registry))
        .transpose()?;
    Ok(virtio_resources::fs::VirtioFsHandle {
        tag,
        fs: virtio_resources::fs::VirtioFsBackend::HostFs {
            root_path,
            mount_options,
            windows_options,
        },
        num_request_queues: num_queues,
    })
}

/// Resolves the proto virtio-fs Windows options, looking up the user token
/// registered via the handle-passing protocol.
fn build_virtio_fs_windows_options(
    options: vmservice::virtio_fs::WindowsOptions,
    registry: &ResourceRegistry,
) -> anyhow::Result<virtio_resources::fs::VirtioFsWindowsOptions> {
    let vmservice::virtio_fs::WindowsOptions {
        user_token_name,
        shared_mem,
    } = options;
    cfg_select! {
        windows => {{
            let user_token = (!user_token_name.is_empty())
                .then(|| {
                    registry.resolve(&user_token_name).with_context(|| {
                        format!("failed to resolve virtio-fs user token '{user_token_name}'")
                    })
                })
                .transpose()?;
            Ok(virtio_resources::fs::VirtioFsWindowsOptions {
                user_token,
                shared_mem,
            })
        }}
        _ => {{
            let _ = registry;
            anyhow::ensure!(
                user_token_name.is_empty(),
                "virtio-fs user tokens are only supported on Windows"
            );
            Ok(virtio_resources::fs::VirtioFsWindowsOptions { shared_mem })
        }}
    }
}

/// The disk backend of a storage device, such as a virtio-blk device or an NVMe
/// namespace, parsed from the proto `DiskBackend`.
#[derive(Debug)]
enum DeviceDiskBackend {
    /// A disk that OpenVMM opens itself, as for the equivalent `--disk`
    /// argument.
    Open(DiskCliKind),
    /// The name of a disk resource registered with the resource-passing
    /// protocol.
    Registered(String),
}

impl TryFrom<vmservice::FileDisk> for DeviceDiskBackend {
    type Error = anyhow::Error;

    fn try_from(disk: vmservice::FileDisk) -> anyhow::Result<Self> {
        let vmservice::FileDisk {
            source,
            direct,
            create_size_bytes,
        } = disk;
        Ok(match source.context("missing file disk source")? {
            vmservice::file_disk::Source::Path(path) => Self::Open(DiskCliKind::File {
                path: path.into(),
                create_with_len: create_size_bytes,
                direct,
            }),
            vmservice::file_disk::Source::ResourceName(name) => {
                anyhow::ensure!(
                    !direct && create_size_bytes.is_none(),
                    "direct and create_size_bytes require a file disk path"
                );
                Self::Registered(name)
            }
        })
    }
}

impl TryFrom<vmservice::DiskBackend> for DeviceDiskBackend {
    type Error = anyhow::Error;

    fn try_from(backend: vmservice::DiskBackend) -> anyhow::Result<Self> {
        match backend.kind {
            Some(vmservice::disk_backend::Kind::File(disk)) => disk.try_into(),
            kind => Ok(Self::Open(vmservice::DiskBackend { kind }.try_into()?)),
        }
    }
}

/// Parses a disk backend that OpenVMM opens itself, such as a VMGS backend or
/// the lower disk of a memory diff overlay, which cannot name a disk resource.
impl TryFrom<vmservice::DiskBackend> for DiskCliKind {
    type Error = anyhow::Error;

    fn try_from(backend: vmservice::DiskBackend) -> anyhow::Result<Self> {
        use vmservice::disk_backend::Kind;
        Ok(match backend.kind.context("missing disk backend kind")? {
            Kind::File(disk) => match DeviceDiskBackend::try_from(disk)? {
                DeviceDiskBackend::Open(kind) => kind,
                DeviceDiskBackend::Registered(_) => {
                    anyhow::bail!("disk resources must be a storage device's own backend")
                }
            },
            Kind::Memory(vmservice::MemoryDisk { size_bytes }) => DiskCliKind::Memory(size_bytes),
            Kind::MemoryDiff(overlay) => DiskCliKind::MemoryDiff(Box::new(
                (*overlay.lower.context("missing memory diff lower disk")?).try_into()?,
            )),
        })
    }
}

impl DeviceDiskBackend {
    /// Builds the disk resource, opening the disk or resolving the registered
    /// disk resource.
    async fn into_resource(
        self,
        read_only: bool,
        registry: &ResourceRegistry,
    ) -> anyhow::Result<Resource<DiskHandleKind>> {
        match self {
            Self::Open(kind) => crate::disk_open(&kind, read_only).await,
            Self::Registered(name) => {
                let file: File = registry
                    .resolve(&name)
                    .with_context(|| format!("failed to resolve disk resource '{name}'"))?
                    .into();
                Self::identify_registered(file)
                    .with_context(|| format!("invalid disk resource '{name}'"))
            }
        }
    }

    /// Returns the disk resource for a registered disk resource's file.
    ///
    /// The file must be positively identified as a kind of disk; anything
    /// else, including a regular file, is rejected.
    fn identify_registered(file: File) -> anyhow::Result<Resource<DiskHandleKind>> {
        cfg_select! {
            windows => {{
                let file = match disk_vhdmp::Vhd::try_from(file) {
                    Ok(vhd) => return Ok(disk_vhdmp::OpenVhdmpDiskConfig(vhd).into_resource()),
                    Err(file) => file,
                };
                disk_physical::PhysicalDisk::ensure_physical_disk(&file)
                    .context("expected an attached virtual disk or a whole physical disk")?;
                Ok(disk_backend_resources::PhysicalDiskHandle(file).into_resource())
            }}
            target_os = "linux" => {{
                use std::os::unix::fs::FileTypeExt;
                let file_type = file
                    .metadata()
                    .context("failed to query file type")?
                    .file_type();
                anyhow::ensure!(file_type.is_block_device(), "expected a block device");
                Ok(disk_backend_resources::BlockDeviceDiskHandle { file }.into_resource())
            }}
            _ => {{
                let _ = file;
                anyhow::bail!("disk resources are only supported on Windows and Linux")
            }}
        }
    }
}

async fn build_vmgs(config: Option<vmservice::VmgsConfig>) -> anyhow::Result<Option<VmgsResource>> {
    let Some(config) = config else {
        return Ok(None);
    };
    let provision_condition =
        vmservice::vmgs_config::ProvisionCondition::from_i32(config.provision_condition)
            .with_context(|| {
                format!(
                    "unknown VMGS provision condition {}",
                    config.provision_condition
                )
            })?;
    let provision = match provision_condition {
        vmservice::vmgs_config::ProvisionCondition::Unspecified => ProvisionCondition::OnEmpty,
        vmservice::vmgs_config::ProvisionCondition::OnEmpty => ProvisionCondition::OnEmpty,
        vmservice::vmgs_config::ProvisionCondition::OnFailure => ProvisionCondition::OnFailure,
        vmservice::vmgs_config::ProvisionCondition::Single => ProvisionCondition::Single,
    };
    let kind = DiskCliKind::try_from(config.backend.context("missing VMGS backend")?)
        .context("failed to open VMGS disk")?;
    Ok(Some(
        crate::open_vmgs(&kind, provision, GuestStateEncryptionPolicy::None(true))
            .await
            .context("failed to open VMGS disk")?,
    ))
}

/// Builds a consomme endpoint handle from the proto `ConsommeBackend`.
fn build_consomme_handle(
    consomme: vmservice::ConsommeBackend,
    recv: Option<mesh::Receiver<ConsommeRequest>>,
) -> anyhow::Result<net_backend_resources::consomme::ConsommeHandle> {
    anyhow::ensure!(
        consomme.operation.is_none(),
        "consomme operations require NIC UPDATE via ModifyResource"
    );
    fn parse_optional<T: std::str::FromStr>(value: &str, name: &str) -> anyhow::Result<Option<T>>
    where
        T::Err: std::error::Error + Send + Sync + 'static,
    {
        (!value.is_empty())
            .then(|| value.parse())
            .transpose()
            .with_context(|| format!("invalid {name} '{value}'"))
    }

    Ok(net_backend_resources::consomme::ConsommeHandle {
        params: net_backend_resources::consomme::ConsommeParams {
            client_ip: parse_optional(&consomme.client_ip, "client IP")?,
            gateway_ip: parse_optional(&consomme.gateway_ip, "gateway IP")?,
            net_mask: parse_optional(&consomme.net_mask, "net mask")?,
            client_ip_ipv6: parse_optional(&consomme.client_ip_ipv6, "client IPv6")?,
            allow_host_local_access: consomme.allow_host_local_access,
        },
        cidr: (!consomme.cidr.is_empty()).then_some(consomme.cidr),
        internal_dns: consomme.internal_dns.unwrap_or(true),
        ports: consomme
            .ports
            .into_iter()
            .map(parse_port_config)
            .collect::<anyhow::Result<_>>()?,
        recv,
    })
}

/// Builds a host network endpoint resource from the proto `NicBackend`.
fn build_nic_backend(
    backend: vmservice::NicBackend,
    registry: &ResourceRegistry,
) -> anyhow::Result<Resource<NetEndpointHandleKind>> {
    use vmservice::nic_backend::Kind;
    #[cfg(not(target_os = "linux"))]
    let _ = registry;
    let vmservice::NicBackend { kind } = backend;
    Ok(match kind.context("missing network backend")? {
        Kind::Consomme(consomme) => build_consomme_handle(consomme, None)?.into_resource(),
        #[cfg(target_os = "linux")]
        Kind::Tap(tap) => build_tap_backend(tap, registry)?,
        #[cfg(windows)]
        Kind::Dio(vmservice::DioBackend { switch_id, port_id }) => {
            net_backend_resources::dio::WindowsDirectIoHandle {
                switch_port_id: net_backend_resources::dio::SwitchPortId {
                    switch: switch_id.parse().context("invalid switch ID")?,
                    port: port_id.parse().context("invalid port ID")?,
                },
            }
            .into_resource()
        }
        _ => anyhow::bail!("unsupported network backend"),
    })
}

/// Resolves a proto `TapBackend` into a tap NIC endpoint resource, either by
/// opening `/dev/net/tun` by device name or by resolving a descriptor
/// registered via the fd-passing protocol.
#[cfg(target_os = "linux")]
fn build_tap_backend(
    tap: vmservice::TapBackend,
    registry: &ResourceRegistry,
) -> anyhow::Result<Resource<NetEndpointHandleKind>> {
    use vmservice::tap_backend::Source;
    let fd = match tap.source.context("missing tap source")? {
        Source::Name(name) => net_tap::tap::open_tap(&name)
            .with_context(|| format!("failed to open TAP device '{name}'"))?,
        Source::FdName(fd_name) => registry
            .resolve(&fd_name)
            .with_context(|| format!("failed to resolve tap fd '{fd_name}'"))?,
    };
    Ok(net_backend_resources::tap::TapHandle { fd }.into_resource())
}

/// Builds a serial backend resource from the proto `SerialBackend`.
fn build_serial_backend(
    backend: vmservice::SerialBackend,
) -> anyhow::Result<Resource<SerialBackendHandle>> {
    let vmservice::SerialBackend { kind } = backend;
    match kind.context("missing serial backend kind")? {
        vmservice::serial_backend::Kind::Relay(vmservice::SerialRelay {
            socket_path,
            connect,
        }) => {
            let (serial_fn, action) = open_socket_backend(connect);
            serial_fn(socket_path.as_ref())
                .with_context(|| format!("failed to {action} serial socket: {socket_path}"))
        }
        vmservice::serial_backend::Kind::File(vmservice::SerialFile { path, append }) => {
            anyhow::ensure!(!path.is_empty(), "serial file path must not be empty");
            file_serial(path.as_ref(), append)
        }
    }
}

/// Builds a vhost-user-backed virtio device. Only supported on unix, where the
/// backend is reached over a Unix domain socket.
#[cfg(unix)]
fn build_vhost_user_device(
    vhost_user: vmservice::VhostUser,
) -> anyhow::Result<Resource<VirtioDeviceHandle>> {
    use vmservice::vhost_user_device::Kind;

    let vmservice::VhostUser {
        socket_path,
        device,
    } = vhost_user;
    let stream = unix_socket::UnixStream::connect(&socket_path)
        .with_context(|| format!("failed to connect to vhost-user socket: {socket_path}"))?;
    let vmservice::VhostUserDevice { kind } = device.context("missing vhost-user device")?;
    let to_u16 =
        |v: u32| -> anyhow::Result<u16> { v.try_into().context("queue value out of range") };
    Ok(match kind.context("missing vhost-user device kind")? {
        Kind::Blk(vmservice::VhostUserBlk {
            num_queues,
            queue_size,
        }) => virtio_resources::vhost_user::VhostUserBlkHandle {
            socket: stream.into(),
            num_queues: num_queues.map(to_u16).transpose()?,
            queue_size: queue_size.map(to_u16).transpose()?,
        }
        .into_resource(),
        Kind::Fs(vmservice::VhostUserFs {
            tag,
            num_queues,
            queue_size,
        }) => virtio_resources::vhost_user::VhostUserFsHandle {
            socket: stream.into(),
            tag,
            num_queues: num_queues.map(to_u16).transpose()?,
            queue_size: queue_size.map(to_u16).transpose()?,
        }
        .into_resource(),
        Kind::Other(vmservice::VhostUserGeneric {
            device_id,
            queue_sizes,
        }) => virtio_resources::vhost_user::VhostUserGenericHandle {
            socket: stream.into(),
            device_id: to_u16(device_id)?,
            queue_sizes: queue_sizes
                .into_iter()
                .map(to_u16)
                .collect::<anyhow::Result<Vec<_>>>()?,
        }
        .into_resource(),
    })
}

#[cfg(not(unix))]
fn build_vhost_user_device(
    _vhost_user: vmservice::VhostUser,
) -> anyhow::Result<Resource<VirtioDeviceHandle>> {
    anyhow::bail!("vhost-user is only supported on unix hosts")
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;
    #[cfg(target_os = "linux")]
    use vfio_assigned_device_resources::BarAddressConfig;
    #[cfg(target_os = "linux")]
    use vmservice::vfio_bar_address::Source;

    fn numa_restore_config(source: Option<vmservice::MemorySource>) -> vmservice::VmConfig {
        vmservice::VmConfig {
            numa_config: Some(vmservice::NumaConfig {
                nodes: vec![vmservice::NumaNode {
                    memory: Some(vmservice::NodeMemoryConfig {
                        memory_mb: 256,
                        source,
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn snapshot_memory_source(population: i32) -> vmservice::MemorySource {
        vmservice::MemorySource {
            kind: Some(vmservice::memory_source::Kind::Snapshot(
                vmservice::SnapshotMemorySource { population },
            )),
        }
    }

    #[test]
    fn restore_memory_population_uses_numa_source() {
        let mut flat = vmservice::VmConfig {
            memory_config: Some(vmservice::MemoryConfig::default()),
            ..Default::default()
        };
        assert!(matches!(
            parse_restore_memory_population(&mut flat).unwrap(),
            RestoreMemoryPopulation::SharedInPlace
        ));
        for (population, copy_on_write) in [
            (None, false),
            (
                Some(vmservice::SnapshotMemoryPopulation::SharedInPlace as i32),
                false,
            ),
            (
                Some(vmservice::SnapshotMemoryPopulation::CopyOnWrite as i32),
                true,
            ),
        ] {
            let mut config = numa_restore_config(population.map(snapshot_memory_source));
            // A CPU-only node must not be mistaken for the memory source.
            config
                .numa_config
                .as_mut()
                .unwrap()
                .nodes
                .insert(0, vmservice::NumaNode::default());
            assert_eq!(
                matches!(
                    parse_restore_memory_population(&mut config).unwrap(),
                    RestoreMemoryPopulation::CopyOnWrite
                ),
                copy_on_write
            );
            let (topology, size) = build_numa_topology(config.numa_config.unwrap()).unwrap();
            assert_eq!(size, 256 * 1024 * 1024);
            assert!(topology.nodes[0].mem.is_none());
            assert_eq!(topology.nodes[1].mem.as_ref().unwrap().mem_size, size);
        }
    }

    #[test]
    fn prepared_copy_on_write_restore_maps_snapshot_privately() {
        use openvmm_helpers::snapshot::restore::OpenedSnapshot;
        use sparse_mmap::SparseMapping;

        let dir = tempfile::tempdir().unwrap();
        let source_dir = dir.path().join("snapshot");
        let page_size = SparseMapping::page_size();
        let original = vec![0x5a; page_size];
        let memory_path = dir.path().join("memory.bin");
        std::fs::write(&memory_path, &original).unwrap();
        let manifest = openvmm_helpers::snapshot::SnapshotManifest {
            version: openvmm_helpers::snapshot::MANIFEST_VERSION,
            created_at: mesh::payload::Timestamp {
                seconds: 0,
                nanos: 0,
            },
            openvmm_version: "test".into(),
            memory_size_bytes: page_size as u64,
            vp_count: 1,
            page_size: crate::system_page_size(),
            architecture: crate::GUEST_ARCH.into(),
            snapshot_id: Guid::new_random(),
            ..Default::default()
        };
        let state = mesh::payload::encode(mesh::payload::message::ProtobufMessage::new(()));
        openvmm_helpers::snapshot::write_snapshot(&source_dir, &manifest, &state, &memory_path)
            .unwrap();

        let restore = RestoreParameters {
            snapshot: OpenedSnapshot::open_read_only(&source_dir).unwrap(),
            source_dir: source_dir.clone(),
            kind: openvmm_defs::worker::RestoreKind::Clone,
            population: RestoreMemoryPopulation::CopyOnWrite,
        };
        let prepared = prepare_snapshot_restore(&restore, page_size as u64, 1).unwrap();
        // SaveVM must not use memory.bin, which lacks the VM's writes.
        assert!(prepared.active_memory_backing_file.is_none());
        let GuestRamSource::MapPrivate(fd) = prepared.guest_ram else {
            panic!("expected copy-on-write guest RAM");
        };
        let mapping = SparseMapping::new(page_size).unwrap();
        mapping
            .map_file_copy_on_write(0, page_size, &fd, 0, true)
            .unwrap();
        let mut bytes = vec![0; page_size];
        mapping.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, original);
        mapping.fill_at(0, 0xa5, page_size).unwrap();
        assert_eq!(
            std::fs::read(source_dir.join("memory.bin")).unwrap(),
            original
        );
    }

    #[test]
    fn restore_rejects_invalid_snapshot_memory_source() {
        DefaultPool::run_with(async |driver| {
            let mut service = service(driver, None);
            service.vm = None;
            let dir = tempfile::tempdir().unwrap();
            // The source is validated before the snapshot is opened, so a
            // missing snapshot directory would fail differently if a malformed
            // source fell back to shared-in-place restore.
            for source in [
                vmservice::MemorySource::default(),
                snapshot_memory_source(vmservice::SnapshotMemoryPopulation::Unspecified as i32),
                snapshot_memory_source(3),
                snapshot_memory_source(-1),
            ] {
                let error = service
                    .restore_vm(vmservice::RestoreVmRequest {
                        source_dir: dir.path().join("missing").to_string_lossy().into_owned(),
                        config: Some(numa_restore_config(Some(source))),
                        kind: vmservice::RestoreKind::Clone as i32,
                        ..Default::default()
                    })
                    .await
                    .unwrap_err();
                assert_eq!(error.downcast_ref::<Code>(), Some(&Code::InvalidArgument));
            }
        });
    }

    #[test]
    fn restore_rejects_unsupported_numa_snapshot_configurations() {
        DefaultPool::run_with(async |driver| {
            let mut service = service(driver, None);
            service.vm = None;
            let dir = tempfile::tempdir().unwrap();
            let base = numa_restore_config(Some(snapshot_memory_source(
                vmservice::SnapshotMemoryPopulation::CopyOnWrite as i32,
            )));
            let mut multiple = base.clone();
            multiple
                .numa_config
                .as_mut()
                .unwrap()
                .nodes
                .push(vmservice::NumaNode {
                    memory: Some(vmservice::NodeMemoryConfig {
                        memory_mb: 256,
                        ..Default::default()
                    }),
                    ..Default::default()
                });
            let mut conflicting = base.clone();
            conflicting.memory_config = Some(vmservice::MemoryConfig::default());
            let mut invalid = vec![
                (multiple, "only one memory-bearing NUMA node"),
                (conflicting, "mutually exclusive"),
            ];
            for setting in 0..4 {
                let mut config = base.clone();
                let memory = config.numa_config.as_mut().unwrap().nodes[0]
                    .memory
                    .as_mut()
                    .unwrap();
                let expected = match setting {
                    0 => {
                        memory.private_memory = true;
                        "incompatible with private memory or explicit hugepages"
                    }
                    1 => {
                        memory.hugepages = true;
                        "incompatible with private memory or explicit hugepages"
                    }
                    2 => {
                        memory.hugepage_size_bytes = Some(2 * 1024 * 1024);
                        "incompatible with private memory or explicit hugepages"
                    }
                    _ => {
                        memory.memory_mb = 0;
                        "non-zero node memory size"
                    }
                };
                invalid.push((config, expected));
            }
            for (config, expected) in invalid {
                let error = service
                    .restore_vm(vmservice::RestoreVmRequest {
                        source_dir: dir.path().join("missing").to_string_lossy().into_owned(),
                        config: Some(config),
                        kind: vmservice::RestoreKind::Clone as i32,
                        ..Default::default()
                    })
                    .await
                    .unwrap_err();
                assert_eq!(error.downcast_ref::<Code>(), Some(&Code::InvalidArgument));
                assert!(format!("{error:#}").contains(expected), "{error:#}");
            }
        });
    }

    #[test]
    fn create_rejects_snapshot_source_on_any_numa_node() {
        DefaultPool::run_with(async |driver| {
            let mut service = service(driver, None);
            service.vm = None;
            let mut config = numa_restore_config(Some(snapshot_memory_source(
                vmservice::SnapshotMemoryPopulation::CopyOnWrite as i32,
            )));
            config
                .numa_config
                .as_mut()
                .unwrap()
                .nodes
                .insert(0, vmservice::NumaNode::default());
            let error = service
                .create_vm(vmservice::CreateVmRequest {
                    config: Some(config),
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert_eq!(error.downcast_ref::<Code>(), Some(&Code::InvalidArgument));
            assert!(format!("{error:#}").contains("memory source is only valid for RestoreVM"));
        });
    }

    fn pmem_config(kind: vmservice::pmem_backend::Kind, read_only: bool) -> vmservice::VirtioPmem {
        vmservice::VirtioPmem {
            backend: Some(vmservice::PmemBackend { kind: Some(kind) }),
            read_only,
        }
    }

    #[test]
    fn pmem_file_backends() {
        use std::io::{Read, Write};

        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"host data").unwrap();
        for read_only in [true, false] {
            let mut resource = build_virtio_pmem(
                pmem_config(
                    vmservice::pmem_backend::Kind::File(vmservice::PmemFile {
                        path: file.path().to_str().unwrap().into(),
                    }),
                    read_only,
                ),
                &ResourceRegistry::default(),
            )
            .unwrap();
            assert_eq!(resource.read_only, read_only);
            let mut contents = String::new();
            resource.file.read_to_string(&mut contents).unwrap();
            assert_eq!(contents, "host data");
            let result = resource.file.write_all(b"!");
            if read_only {
                assert!(result.is_err());
            } else {
                result.unwrap();
                assert_eq!(std::fs::read(file.path()).unwrap(), b"host data!");
            }
        }
    }

    #[test]
    fn maximum_ram_does_not_inflate_rpc_startup_memory() {
        let memory = vmservice::MemoryConfig {
            memory_mb: 512,
            ..Default::default()
        };
        let (topology, boot) = build_vm_memory(Some(&memory), None).unwrap();
        assert_eq!(boot, 512 << 20);
        assert_eq!(topology.nodes[0].mem.unwrap().max_mem_size, None);
        let node = |size, max| vmservice::NumaNode {
            memory: Some(vmservice::NodeMemoryConfig {
                memory_mb: size,
                max_memory_mb: max,
                ..Default::default()
            }),
            vps: None,
        };
        let numa = |nodes| vmservice::NumaConfig {
            nodes,
            distances: vec![],
        };
        let (topology, boot) =
            build_vm_memory(None, Some(numa(vec![node(512, None), node(0, Some(1024))]))).unwrap();
        assert_eq!(boot, 512 << 20);
        assert_eq!(topology.nodes[0].mem.unwrap().max_mem_size, None);
        assert_eq!(
            topology.nodes[1].mem.unwrap().max_mem_size,
            Some(1024 << 20)
        );
        for max in [511, u64::MAX] {
            assert!(build_vm_memory(None, Some(numa(vec![node(512, Some(max))]))).is_err());
        }
    }

    #[cfg(feature = "ttrpc")]
    #[test]
    fn resize_ram_deadline_over_ttrpc() {
        DefaultPool::run_with(async |driver| {
            mesh::CancelContext::new()
                .with_timeout(Duration::from_secs(5))
                .until_cancelled(async {
                    let (client_socket, server_socket) = unix_socket::UnixStream::pair().unwrap();
                    let mut server = mesh_rpc::Server::new();
                    let mut requests = server.add_service::<vmservice::Vm>();
                    let server_driver = driver.clone();
                    let server_task = driver.spawn("resize-test-server", async move {
                        server.run_single(&server_driver, server_socket).await
                    });
                    let client = mesh_rpc::Client::new(
                        &driver,
                        mesh_rpc::client::ExistingConnection::new(
                            pal_async::socket::PolledSocket::new(&driver, client_socket).unwrap(),
                        ),
                    );
                    let (send, mut recv) = mesh::channel();
                    let mut service = service(driver.clone(), None);
                    Arc::get_mut(service.vm.as_mut().unwrap())
                        .unwrap()
                        .worker_rpc = send;
                    let request = client.call().timeout(Some(Duration::from_secs(1))).start(
                        vmservice::Vm::ResizeRam,
                        vmservice::ResizeRamRequest {
                            node: 3,
                            memory_bytes: 4096,
                        },
                    );
                    let (ctx, rpc) = requests.next().await.unwrap();
                    service.handle(ctx, rpc).await;
                    let VmRpc::ResizeRam(rpc) = recv.recv().await.unwrap() else {
                        panic!("expected resize RPC");
                    };
                    let (input, response) = rpc.split();
                    assert_eq!(input, (3, 4096));

                    // Retain the worker reply so only the server deadline can
                    // finish the call.
                    service.gated_tasks.pop().unwrap().await;
                    let status = request.await.unwrap_err();
                    assert_eq!(status.code, Code::DeadlineExceeded as i32);
                    assert!(
                        status
                            .message
                            .contains("RAM resize request cancelled or timed out")
                    );
                    response.complete(Ok(()));
                    client.shutdown().await;
                    server_task.await.unwrap();
                })
                .await
                .expect("ResizeRAM did not honor the one-second RPC deadline");
        });
    }

    #[test]
    fn resize_ram_cancellation_does_not_retract_dispatched_request() {
        DefaultPool::run_with(async |driver| {
            let (send, mut recv) = mesh::channel();
            let mut service = service(driver, None);
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .worker_rpc = send;
            let (ctx, mut cancel) = mesh::CancelContext::new().with_cancel();
            let mut resize = std::pin::pin!(
                service
                    .resize_ram(
                        ctx,
                        vmservice::ResizeRamRequest {
                            node: 3,
                            memory_bytes: 4096,
                        }
                    )
                    .unwrap()
            );
            assert!(futures::poll!(&mut resize).is_pending());
            let VmRpc::ResizeRam(rpc) = recv.recv().await.unwrap() else {
                panic!("expected resize RPC");
            };
            let (input, response) = rpc.split();
            assert_eq!(input, (3, 4096));
            cancel.cancel();
            let error = mesh::CancelContext::new()
                .with_timeout(Duration::from_secs(5))
                .until_cancelled(resize)
                .await
                .expect("ResizeRAM did not honor cancellation")
                .unwrap_err();
            assert_eq!(grpc_error(error).code, Code::Cancelled as i32);
            response.complete(Ok(()));
            assert!(recv.next().now_or_never().is_none());
        });
    }

    #[test]
    fn resize_ram_cancelled_before_dispatch_does_not_send() {
        DefaultPool::run_with(async |driver| {
            let (send, mut recv) = mesh::channel();
            let mut service = service(driver, None);
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .worker_rpc = send;
            let (ctx, mut cancel) = mesh::CancelContext::new().with_cancel();
            cancel.cancel();
            for (ctx, code) in [
                (ctx, Code::Cancelled),
                (
                    mesh::CancelContext::new().with_timeout(Duration::ZERO),
                    Code::DeadlineExceeded,
                ),
            ] {
                let error = service
                    .resize_ram(ctx, vmservice::ResizeRamRequest::default())
                    .err()
                    .unwrap();
                assert_eq!(grpc_error(error).code, code as i32);
                assert!(recv.next().now_or_never().is_none());
            }
        });
    }

    #[test]
    fn node_memory_management_uses_typed_worker_rpcs() {
        DefaultPool::run_with(async |driver| {
            let mut service = service(driver, None);
            let (send, mut recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .worker_rpc = send;
            let resize = service
                .resize_ram(
                    mesh::CancelContext::new(),
                    vmservice::ResizeRamRequest {
                        node: 3,
                        memory_bytes: 4096,
                    },
                )
                .unwrap();
            let worker = async {
                let VmRpc::ResizeRam(rpc) = recv.recv().await.unwrap() else {
                    panic!("expected resize RPC")
                };
                let (input, response) = rpc.split();
                assert_eq!(input, (3, 4096));
                response.complete(Ok(()));
            };
            let (result, ()) = futures::join!(resize, worker);
            result.unwrap();

            let properties = service
                .properties_vm(vmservice::PropertiesVmRequest {
                    types: vec![vmservice::properties_vm_request::PropertiesType::Memory as i32],
                })
                .unwrap();
            let worker = async {
                let VmRpc::QueryMemory(rpc) = recv.recv().await.unwrap() else {
                    panic!("expected memory query RPC")
                };
                rpc.complete(Ok(vec![openvmm_defs::rpc::NodeMemoryState {
                    node: 3,
                    startup_bytes: 1024,
                    maximum_bytes: 8192,
                    requested_bytes: 4096,
                    plugged_bytes: 2048,
                }]));
            };
            let (result, ()) = futures::join!(properties, worker);
            let nodes = result.unwrap().memory;
            assert_eq!(nodes[0].requested_bytes, 4096);
            assert_eq!(nodes[0].plugged_bytes, 2048);

            let query = service
                .properties_vm(vmservice::PropertiesVmRequest {
                    types: vec![vmservice::properties_vm_request::PropertiesType::Memory as i32],
                })
                .unwrap();
            let worker = async {
                let VmRpc::QueryMemory(rpc) = recv.recv().await.unwrap() else {
                    panic!("expected memory query RPC")
                };
                rpc.complete(Err(RemoteError::new("backing service failed")));
            };
            let (result, ()) = futures::join!(query, worker);
            assert!(result.is_err());
            service.vm = None;
            assert!(
                service
                    .resize_ram(
                        mesh::CancelContext::new(),
                        vmservice::ResizeRamRequest::default()
                    )
                    .is_err()
            );
        });
    }

    #[test]
    fn pmem_registered_backends() {
        use std::io::{Read, Seek, Write};

        let registry = ResourceRegistry::default();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"passed file").unwrap();
        registry.register("pmem".into(), file.into()).unwrap();

        let mut resources = Vec::new();
        for read_only in [true, false] {
            let resource = build_virtio_pmem(
                pmem_config(
                    vmservice::pmem_backend::Kind::ResourceName("pmem".into()),
                    read_only,
                ),
                &registry,
            )
            .unwrap();
            assert_eq!(resource.read_only, read_only);
            resources.push(resource);
        }

        registry.deregister("pmem");
        let error = build_virtio_pmem(
            pmem_config(
                vmservice::pmem_backend::Kind::ResourceName("pmem".into()),
                false,
            ),
            &registry,
        )
        .err()
        .unwrap();
        assert!(format!("{error:#}").contains("failed to resolve pmem backing file 'pmem'"));
        for mut resource in resources {
            resource.file.rewind().unwrap();
            let mut contents = String::new();
            resource.file.read_to_string(&mut contents).unwrap();
            assert_eq!(contents, "passed file");
        }
    }

    #[test]
    fn pmem_rejects_missing_backends() {
        futures::executor::block_on(async {
            let dir = tempfile::tempdir().unwrap();
            for (config, expected) in [
                (vmservice::VirtioPmem::default(), "missing pmem backend"),
                (
                    vmservice::VirtioPmem {
                        backend: Some(vmservice::PmemBackend::default()),
                        read_only: false,
                    },
                    "missing pmem backend",
                ),
                (
                    pmem_config(
                        vmservice::pmem_backend::Kind::ResourceName(String::new()),
                        false,
                    ),
                    "failed to resolve pmem backing file ''",
                ),
                (
                    pmem_config(
                        vmservice::pmem_backend::Kind::File(vmservice::PmemFile {
                            path: dir.path().join("missing.img").to_str().unwrap().into(),
                        }),
                        false,
                    ),
                    "missing.img",
                ),
            ] {
                let error = build_virtio_device(
                    vmservice::VirtioDevice {
                        kind: Some(vmservice::virtio_device::Kind::Pmem(config)),
                    },
                    &ResourceRegistry::default(),
                )
                .await
                .unwrap_err();
                assert!(format!("{error:#}").contains(expected), "{error:#}");
            }
        });
    }

    #[test]
    fn virtio_fs_windows_options() {
        for shared_mem in [None, Some(false), Some(true)] {
            let resource = build_virtio_fs(
                vmservice::VirtioFs {
                    tag: "tag".into(),
                    root_path: "root".into(),
                    mount_options: String::new(),
                    windows_options: shared_mem.map(|shared_mem| {
                        vmservice::virtio_fs::WindowsOptions {
                            user_token_name: String::new(),
                            shared_mem,
                        }
                    }),
                    num_queues: None,
                },
                &ResourceRegistry::default(),
            )
            .unwrap();
            let virtio_resources::fs::VirtioFsBackend::HostFs {
                windows_options, ..
            } = resource.fs
            else {
                panic!("expected host filesystem backend");
            };
            assert_eq!(
                windows_options.map(|options| options.shared_mem),
                shared_mem,
            );
        }
    }

    #[test]
    fn virtio_fs_request_queue_count() {
        for num_queues in [None, Some(4)] {
            let resource = build_virtio_fs(
                vmservice::VirtioFs {
                    tag: "tag".into(),
                    root_path: "root".into(),
                    num_queues,
                    ..Default::default()
                },
                &ResourceRegistry::default(),
            )
            .unwrap();
            assert_eq!(resource.num_request_queues, num_queues);
        }
    }

    #[test]
    fn virtio_mem_uses_an_explicit_pcie_attachment() {
        DefaultPool::run_with(async |_| {
            let topology = build_pcie_topology(
                vmservice::PcieTopologyConfig {
                    root_complexes: vec![vmservice::PcieRootComplex {
                        name: "rc0".into(),
                        end_bus: 255,
                        root_ports: vec![vmservice::PciePort {
                            name: "mem0".into(),
                            attached: Some(vmservice::PcieAttachment {
                                kind: Some(vmservice::pcie_attachment::Kind::Device(virtio_pci(
                                    vmservice::virtio_device::Kind::Mem(vmservice::VirtioMem {
                                        node: 1,
                                    }),
                                ))),
                            }),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                &ResourceRegistry::default(),
                &IommufdContexts::default(),
                false,
            )
            .await
            .unwrap();
            assert_eq!(topology.devices.len(), 1);
            assert_eq!(topology.devices[0].port_name, "mem0");
            assert_eq!(topology.devices[0].resource.id(), "virtio");
        });
    }

    #[test]
    fn virtio_vsock_reuses_socket_path() {
        DefaultPool::run_with(async |_| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("vsock");
            let device = vmservice::VirtioDevice {
                kind: Some(vmservice::virtio_device::Kind::Vsock(
                    vmservice::VirtioVsock {
                        socket_path: path.to_str().unwrap().into(),
                        guest_cid: None,
                    },
                )),
            };
            let config = vmservice::PcieTopologyConfig {
                root_complexes: vec![vmservice::PcieRootComplex {
                    root_ports: vec![vmservice::PciePort {
                        attached: Some(vmservice::PcieAttachment {
                            kind: Some(vmservice::pcie_attachment::Kind::Device(
                                vmservice::PcieDeviceKind {
                                    kind: Some(vmservice::pcie_device_kind::Kind::Virtio(
                                        device.clone(),
                                    )),
                                },
                            )),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            };
            let registry = ResourceRegistry::default();
            let iommufds = IommufdContexts::default();
            for _ in 0..2 {
                let topology = build_pcie_topology(config.clone(), &registry, &iommufds, false)
                    .await
                    .unwrap();
                assert!(
                    build_virtio_device(device.clone(), &registry)
                        .await
                        .is_err()
                );
                let _connection = unix_socket::UnixStream::connect(&path).unwrap();
                drop(topology);
            }
        });
    }

    fn service(
        driver: DefaultDriver,
        shutdown_rpc: Option<mesh::Sender<ShutdownRpc>>,
    ) -> VmService {
        let (worker_rpc, _) = mesh::channel();
        let (gated_cancel_ctx, gated_cancel) = mesh::CancelContext::new().with_cancel();
        VmService {
            driver,
            vm: Some(Arc::new(Vm {
                worker_rpc,
                pcie_removals: Default::default(),
                shutdown_rpc,
                acpi_power_button_rpc: None,
                scsi_rpc: None,
                consomme_rpc: Default::default(),
                iommufds: Arc::new(IommufdContexts::default()),
            })),
            vm_controller: None,
            vm_controller_events: None,
            controller_task: None,
            wait_vm_response: None,
            lifecycle: VmLifecycle::Running,
            snapshot_saved: false,
            memory_backing_file: None,
            rpc_tasks: FuturesUnordered::new(),
            operation_gate: VmOperationGate::default(),
            save_guard: None,
            gated_tasks: Vec::new(),
            gated_cancel_ctx,
            gated_cancel,
            transport: ResolvedTransport::Auto,
            registry: ResourceRegistry::default(),
            worker_mode: WorkerMode::SingleProcess,
            trace_dir: None,
        }
    }

    #[test]
    fn properties_polling_tasks_are_reaped_without_cancelling_pending_replies() {
        DefaultPool::run_with(async |driver| {
            let (send, mut recv) = mesh::channel();
            let mut service = service(driver, Some(send));
            let (response, shutdown_result) = mesh::oneshot();
            service
                .handle(
                    mesh::CancelContext::new(),
                    vmservice::Vm::ShutdownVm(shutdown_request(), response),
                )
                .await;
            let ShutdownRpc::Shutdown(pending) = recv.next().await.unwrap() else {
                panic!("expected shutdown request");
            };
            for _ in 0..64 {
                let (response, result) = mesh::oneshot();
                service
                    .handle(
                        mesh::CancelContext::new(),
                        vmservice::Vm::PropertiesVm(
                            vmservice::PropertiesVmRequest::default(),
                            response,
                        ),
                    )
                    .await;
                assert_eq!(
                    result.await.unwrap().unwrap().state,
                    vmservice::VmState::Running as i32
                );
            }
            let dir = tempfile::tempdir().unwrap();
            let listener = UnixListener::bind(dir.path().join("rpc.sock")).unwrap();
            let (_send, worker_recv) = mesh::channel();
            {
                let run = std::pin::pin!(service.run(listener, worker_recv));
                assert!(futures::poll!(run).is_pending());
            }
            assert_eq!(
                service.rpc_tasks.len(),
                1,
                "completed status polls must be reaped while idle"
            );
            pending.complete(ShutdownResult::Ok);
            shutdown_result.await.unwrap().unwrap();
            let listener = UnixListener::bind(dir.path().join("idle.sock")).unwrap();
            let (_send, worker_recv) = mesh::channel();
            {
                let run = std::pin::pin!(service.run(listener, worker_recv));
                assert!(futures::poll!(run).is_pending());
            }
            assert!(service.rpc_tasks.is_empty());
        });
    }

    #[test]
    fn service_shutdown_drains_pending_rpc_replies() {
        DefaultPool::run_with(async |driver| {
            let mut service = service(driver, None);
            let (release, wait) = mesh::oneshot();
            let (response, mut result) = mesh::oneshot();
            service.start_rpc(
                response,
                Ok(async move {
                    wait.await?;
                    Ok::<_, anyhow::Error>(())
                }),
            );
            let dir = tempfile::tempdir().unwrap();
            let listener = UnixListener::bind(dir.path().join("rpc.sock")).unwrap();
            let (send, worker_recv) = mesh::channel();
            send.send(WorkerRpc::Stop);
            let (exit, reply) = {
                let mut run = std::pin::pin!(service.run(listener, worker_recv));
                assert!(futures::poll!(&mut run).is_pending());
                assert!(futures::poll!(&mut result).is_pending());
                release.send(());
                futures::join!(run, result)
            };
            assert_eq!(exit.unwrap(), 0);
            reply.unwrap().unwrap();
            assert!(service.rpc_tasks.is_empty());
        });
    }

    fn shutdown_request() -> vmservice::ShutdownVmRequest {
        vmservice::ShutdownVmRequest {
            mechanism: vmservice::shutdown_vm_request::Mechanism::HypervIc as i32,
            force: false,
            operation: 0,
        }
    }

    #[test]
    fn pcie_removal_rpc_retries_and_reports_worker_outcomes() {
        DefaultPool::run_with(async |driver| {
            use vmservice::get_pcie_removal_status_response::Outcome;

            let mut service = service(driver, None);
            let (send, mut recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .worker_rpc = send;

            for (mode, worker_mode) in [
                (
                    vmservice::PcieRemovalMode::Orderly,
                    PcieRemovalMode::Orderly,
                ),
                (
                    vmservice::PcieRemovalMode::Surprise,
                    PcieRemovalMode::Surprise,
                ),
            ] {
                let id = Guid::new_random().to_string();
                let (send, response) = mesh::oneshot();
                let request = vmservice::RemovePcieDeviceRequest {
                    port_name: "rp0".into(),
                    mode: mode as i32,
                    request_id: id.clone(),
                };
                drop(response);
                service
                    .handle(
                        mesh::CancelContext::new(),
                        vmservice::Vm::RemovePcieDevice(request.clone(), send),
                    )
                    .await;
                let (send, response) = mesh::oneshot();
                service
                    .handle(
                        mesh::CancelContext::new(),
                        vmservice::Vm::RemovePcieDevice(request, send),
                    )
                    .await;
                response.await.unwrap().unwrap();
                let error = service
                    .start_pcie_removal(mesh::CancelContext::new(), &id, "rp1".into(), worker_mode)
                    .unwrap_err();
                assert_eq!(grpc_error(error).code, Code::AlreadyExists as i32);
                let status = async |service: &mut VmService| {
                    let (send, response) = mesh::oneshot();
                    service
                        .handle(
                            mesh::CancelContext::new(),
                            vmservice::Vm::GetPcieRemovalStatus(
                                vmservice::GetPcieRemovalStatusRequest {
                                    request_id: id.clone(),
                                },
                                send,
                            ),
                        )
                        .await;
                    response.await.unwrap().unwrap().outcome
                };
                assert_eq!(status(&mut service).await, Outcome::Pending as i32);
                assert_eq!(
                    grpc_error(
                        service
                            .operation_gate
                            .try_acquire(VmOperation::Pause)
                            .err()
                            .expect("tracked removal should hold the topology gate"),
                    )
                    .code,
                    Code::Aborted as i32
                );
                let VmRpc::RemovePcieDevice(request) = recv.recv().await.unwrap() else {
                    panic!("unexpected worker request");
                };
                let (args, reply) = request.split();
                assert_eq!(args, ("rp0".into(), worker_mode));
                let expected = if worker_mode == PcieRemovalMode::Orderly {
                    reply.complete(Err(RemoteError::new(anyhow!("worker rejected eject"))));
                    Outcome::Failed
                } else {
                    reply.complete(Ok(()));
                    Outcome::Removed
                };
                assert_eq!(status(&mut service).await, expected as i32);
                assert_eq!(status(&mut service).await, expected as i32);
                drop(
                    service
                        .operation_gate
                        .try_acquire(VmOperation::Topology)
                        .expect("completed tracked removal should release the topology gate"),
                );
                assert!(futures::poll!(recv.next()).is_pending());
            }
        });
    }

    #[test]
    fn pcie_removal_rpc_honors_deadlines() {
        DefaultPool::run_with(async |driver| {
            let mut service = service(driver, None);
            let (send, mut recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .worker_rpc = send;

            for mode in [PcieRemovalMode::Orderly, PcieRemovalMode::Surprise] {
                let error = service
                    .start_pcie_removal(
                        mesh::CancelContext::new().with_timeout(Duration::ZERO),
                        &Guid::new_random().to_string(),
                        "rp0".into(),
                        mode,
                    )
                    .unwrap_err();
                assert_eq!(grpc_error(error).code, Code::DeadlineExceeded as i32);
                assert!(futures::poll!(recv.next()).is_pending());
            }
        });
    }

    #[test]
    fn pcie_removal_rpc_rejects_incomplete_or_unknown_mode() {
        DefaultPool::run_with(async |driver| {
            let mut service = service(driver, None);
            let (send, mut recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .worker_rpc = send;
            for (mode, request_id) in [
                (
                    vmservice::PcieRemovalMode::Unspecified as i32,
                    Guid::new_random().to_string(),
                ),
                (vmservice::PcieRemovalMode::Orderly as i32, String::new()),
                (i32::MAX, Guid::new_random().to_string()),
            ] {
                let (send, response) = mesh::oneshot();
                service
                    .handle(
                        mesh::CancelContext::new(),
                        vmservice::Vm::RemovePcieDevice(
                            vmservice::RemovePcieDeviceRequest {
                                port_name: "rp0".into(),
                                mode,
                                request_id,
                            },
                            send,
                        ),
                    )
                    .await;
                assert_eq!(
                    response.await.unwrap().unwrap_err().code,
                    Code::InvalidArgument as i32
                );
                assert!(futures::poll!(recv.next()).is_pending());
            }
        });
    }

    #[test]
    fn hvsocket_modify_resource_responses() {
        DefaultPool::run_with(async |driver| {
            let mut service = service(driver, None);
            let (send, mut recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .worker_rpc = send;
            let dir = tempfile::tempdir().unwrap();
            let service_id = guid::guid!("0000c351-facb-11e6-bd58-64006a7986d3");
            for modify_type in [vmservice::ModifyType::Add, vmservice::ModifyType::Remove] {
                let response = service
                    .modify_resource(vmservice::ModifyResourceRequest {
                        r#type: modify_type as i32,
                        resource: Some(
                            vmservice::modify_resource_request::Resource::HvsocketListener(
                                vmservice::HvSocketListener {
                                    path: dir.path().join("service").to_str().unwrap().into(),
                                    service: Some(
                                        vmservice::hv_socket_listener::Service::VsockPort(50001),
                                    ),
                                },
                            ),
                        ),
                    })
                    .unwrap();
                let worker = async {
                    match (modify_type, recv.next().await.unwrap()) {
                        (vmservice::ModifyType::Add, VmRpc::AddHvsockListener(rpc)) => {
                            let ((vtl, id, _listener), response) = rpc.split();
                            assert_eq!(vtl, DeviceVtl::Vtl0);
                            assert_eq!(id, service_id);
                            response.complete(Ok(()));
                        }
                        (vmservice::ModifyType::Remove, VmRpc::RemoveHvsockListener(rpc)) => {
                            let ((vtl, id), response) = rpc.split();
                            assert_eq!(vtl, DeviceVtl::Vtl0);
                            assert_eq!(id, service_id);
                            response.complete(Ok(()));
                        }
                        _ => panic!("unexpected worker RPC"),
                    }
                };
                let (response, ()) = futures::join!(response, worker);
                assert!(response.unwrap().result.is_none());
            }
        });
    }

    /// While the VM is paused, a Consomme NIC change fails on the VM state
    /// before the rest of the change is validated; a NIC with another backend
    /// still gets the backend error.
    #[test]
    fn consomme_change_while_paused_checks_backend_then_state() {
        DefaultPool::run_with(async |driver| {
            let mut service = service(driver, None);
            service.lifecycle = VmLifecycle::Paused;
            let nic_update = |backend| vmservice::ModifyResourceRequest {
                r#type: vmservice::ModifyType::Update as i32,
                resource: Some(vmservice::modify_resource_request::Resource::NicConfig(
                    vmservice::NicConfig {
                        nic_id: Guid::new_random().to_string(),
                        backend: Some(backend),
                        ..Default::default()
                    },
                )),
            };

            // The invalid protocol isn't reached: the state is checked first.
            let consomme = vmservice::nic_config::Backend::Consomme(vmservice::ConsommeBackend {
                ports: vec![vmservice::PortConfig {
                    host_port: 8080,
                    guest_port: 80,
                    protocol: 99,
                    host_address: String::new(),
                }],
                ..Default::default()
            });
            let status = grpc_error(service.modify_resource(nic_update(consomme)).err().unwrap());
            assert_eq!(
                status.code,
                i32::from(Code::FailedPrecondition),
                "{}",
                status.message
            );

            let tap = vmservice::nic_config::Backend::Tap(Default::default());
            let status = grpc_error(service.modify_resource(nic_update(tap)).err().unwrap());
            assert!(
                status
                    .message
                    .contains("only supported for consomme backend"),
                "{}",
                status.message
            );
        });
    }

    /// A terminal operation cancels a gated operation that is waiting on a
    /// device reply: the caller gets `CANCELLED`, the operation drops its clone
    /// of the device sender, the gate is released, and a gated operation started
    /// afterwards isn't affected by the cancellation.
    #[test]
    fn terminal_cancellation_releases_active_gated_task() {
        DefaultPool::run_with(async |driver| {
            let mut service = service(driver, None);
            let dir = tempfile::tempdir().unwrap();
            let disk_path = dir.path().join("disk.img");
            std::fs::write(&disk_path, vec![0; 0x100000]).unwrap();
            let add_disk = || vmservice::ModifyResourceRequest {
                r#type: vmservice::ModifyType::Add as i32,
                resource: Some(vmservice::modify_resource_request::Resource::ScsiDisk(
                    vmservice::ScsiDisk {
                        controller: 0,
                        lun: 0,
                        host_path: disk_path.to_str().unwrap().into(),
                        ..Default::default()
                    },
                )),
            };

            // Start a gated SCSI disk add and hold the controller's reply.
            let (scsi_send, mut scsi_recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap()).unwrap().scsi_rpc = Some(scsi_send);
            let (send, recv) = mesh::oneshot();
            service.start_gated_rpc(VmOperation::Topology, send, |this| {
                this.modify_resource(add_disk())
            });
            let ScsiControllerRequest::AddDevice(pending) = scsi_recv.next().await.unwrap() else {
                panic!("expected a SCSI AddDevice request");
            };
            let status = grpc_error(service.pause_vm().await.unwrap_err());
            assert_eq!(
                status.code,
                i32::from(Code::Aborted),
                "PauseVM is rejected while the change is in flight: {}",
                status.message
            );
            let (controller, _controller_recv) = mesh::channel();
            service.vm_controller = Some(controller);
            service.memory_backing_file = Some(dir.path().join("memory.bin"));
            let status = grpc_error(
                service
                    .save_vm(vmservice::SaveVmRequest {
                        destination_dir: dir.path().join("snapshot").to_str().unwrap().into(),
                    })
                    .await
                    .unwrap_err(),
            );
            assert_eq!(
                status.code,
                i32::from(Code::Aborted),
                "SaveVM is rejected while the change is in flight: {}",
                status.message
            );

            service.cancel_gated_tasks().await;
            let status = recv.await.unwrap().unwrap_err();
            assert_eq!(status.code, i32::from(Code::Cancelled));
            drop(
                service
                    .operation_gate
                    .try_acquire(VmOperation::Pause)
                    .expect("the gate is released after cancellation"),
            );

            // The cancelled operation no longer holds a controller sender: once
            // the VM's own sender is dropped, the controller sees its channel
            // close.
            drop(pending);
            Arc::get_mut(service.vm.as_mut().unwrap()).unwrap().scsi_rpc = None;
            assert!(scsi_recv.next().await.is_none());

            // A gated operation started after the cancellation completes
            // normally.
            let (scsi_send, mut scsi_recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap()).unwrap().scsi_rpc = Some(scsi_send);
            let (send, recv) = mesh::oneshot();
            service.start_gated_rpc(VmOperation::Topology, send, |this| {
                this.modify_resource(add_disk())
            });
            let ScsiControllerRequest::AddDevice(rpc) = scsi_recv.next().await.unwrap() else {
                panic!("expected a SCSI AddDevice request");
            };
            let (_config, response) = rpc.split();
            response.complete(Ok(()));
            recv.await.unwrap().unwrap();
        });
    }

    /// SaveVM holds the gate while the controller writes the snapshot. A
    /// completed save seals it; a save whose client cancelled remains
    /// terminal because the controller may still commit the snapshot.
    #[test]
    fn save_holds_the_gate_until_the_controller_replies() {
        DefaultPool::run_with(async |driver| {
            let dir = tempfile::tempdir().unwrap();
            let request = |name: &str| vmservice::SaveVmRequest {
                destination_dir: dir.path().join(name).to_str().unwrap().into(),
            };
            let with_controller = |service: &mut VmService| {
                let (send, recv) = mesh::channel();
                service.vm_controller = Some(send);
                service.memory_backing_file = Some(dir.path().join("memory.bin"));
                recv
            };

            // Completed save: the gate is sealed and the VM is terminal.
            let mut svc = service(driver.clone(), None);
            let mut controller = with_controller(&mut svc);
            let (wait_response, wait_result) = mesh::oneshot();
            svc.wait_vm_response = Some((mesh::CancelContext::new(), wait_response));
            let (result, ()) = futures::join!(svc.save_vm(request("completed")), async {
                let Some(VmControllerRpc::SaveSnapshot(rpc)) = controller.next().await else {
                    panic!("expected a SaveSnapshot request");
                };
                let (_dir, response) = rpc.split();
                response.complete(Ok(Guid::new_random()));
            });
            result.unwrap();
            wait_result.await.unwrap().unwrap();
            assert!(svc.wait_vm_response.is_none());
            let status = grpc_error(
                svc.operation_gate
                    .try_acquire(VmOperation::Topology)
                    .err()
                    .expect("a completed save seals the gate"),
            );
            assert_eq!(status.code, i32::from(Code::FailedPrecondition));
            assert!(matches!(
                svc.lifecycle,
                VmLifecycle::Halted(ref reason) if reason == "snapshot saved"
            ));
            let properties = svc.build_properties();
            assert_eq!(properties.state, vmservice::VmState::Halted as i32);
            assert_eq!(properties.halt_reason.as_deref(), Some("snapshot saved"));
            let (response, result) = mesh::oneshot();
            assert!(matches!(
                svc.handle(
                    mesh::CancelContext::new(),
                    vmservice::Vm::WaitVm((), response),
                )
                .await,
                HandleAction::None
            ));
            result.await.unwrap().unwrap();
            for operation in [
                svc.pause_vm().await,
                svc.resume_vm().await,
                svc.teardown_vm().await,
                svc.create_vm(Default::default()).await,
                svc.restore_vm(Default::default()).await.map(drop),
            ] {
                let status = grpc_error(operation.expect_err("operation must remain terminal"));
                assert_eq!(status.code, i32::from(Code::FailedPrecondition));
            }

            // Recoverable controller error: the service becomes retryable and
            // leaves an existing WaitVM pending.
            let mut svc = service(driver.clone(), None);
            let mut controller = with_controller(&mut svc);
            let (wait_response, wait_result) = mesh::oneshot();
            svc.wait_vm_response = Some((mesh::CancelContext::new(), wait_response));
            let (result, ()) = futures::join!(svc.save_vm(request("recoverable")), async {
                let Some(VmControllerRpc::SaveSnapshot(rpc)) = controller.next().await else {
                    panic!("expected a SaveSnapshot request");
                };
                let (_dir, response) = rpc.split();
                response.complete(Err(RemoteError::new(anyhow::anyhow!(
                    "controller save failed"
                ))));
            });
            let status = grpc_error(result.unwrap_err());
            assert_eq!(status.code, i32::from(Code::Unknown));
            assert!(matches!(svc.lifecycle, VmLifecycle::Paused));
            assert!(!svc.snapshot_saved);
            assert!(svc.save_guard.is_none());
            drop(
                svc.operation_gate
                    .try_acquire(VmOperation::Topology)
                    .expect("a recoverable save failure releases the gate"),
            );
            let mut wait_result = std::pin::pin!(wait_result);
            assert!(
                wait_result.as_mut().now_or_never().is_none(),
                "a recoverable save failure must leave WaitVM pending"
            );

            // A retry reaches the controller again rather than failing the
            // terminal lifecycle precondition. Keep the retry recoverable so
            // the test can inspect WaitVM's unchanged state afterwards.
            let (retry_result, ()) = futures::join!(svc.save_vm(request("retry")), async {
                let Some(VmControllerRpc::SaveSnapshot(rpc)) = controller.next().await else {
                    panic!("expected a retry SaveSnapshot request");
                };
                let (_dir, response) = rpc.split();
                response.complete(Err(RemoteError::new(anyhow::anyhow!(
                    "retry controller save failed"
                ))));
            });
            assert!(retry_result.is_err());
            assert!(
                wait_result.as_mut().now_or_never().is_none(),
                "a retry failure must also leave WaitVM pending"
            );

            // Cancelled save: the gate stays held and the service stays terminal.
            let mut svc = service(driver.clone(), None);
            let mut controller = with_controller(&mut svc);
            let rpc = match futures::future::select(
                std::pin::pin!(svc.save_vm(request("cancelled"))),
                controller.next(),
            )
            .await
            {
                futures::future::Either::Right((Some(VmControllerRpc::SaveSnapshot(rpc)), _)) => {
                    rpc
                }
                _ => panic!("expected a SaveSnapshot request"),
            };
            let status = grpc_error(
                svc.operation_gate
                    .try_acquire(VmOperation::Topology)
                    .err()
                    .expect("the gate stays held after the client cancels"),
            );
            assert_eq!(status.code, i32::from(Code::Aborted));
            assert!(
                status.message.contains("save in progress"),
                "{}",
                status.message
            );
            // A second save fails on its precondition, not the gate, so the
            // client doesn't retry it.
            let status = grpc_error(svc.save_vm(request("again")).await.unwrap_err());
            assert_eq!(
                status.code,
                i32::from(Code::FailedPrecondition),
                "{}",
                status.message
            );
            let (_dir, response) = rpc.split();
            response.complete(Ok(Guid::new_random()));
            let status = grpc_error(
                svc.teardown_vm()
                    .await
                    .expect_err("teardown is not allowed after save"),
            );
            assert_eq!(status.code, i32::from(Code::FailedPrecondition));

            let (response, result) = mesh::oneshot();
            assert!(matches!(
                svc.handle(
                    mesh::CancelContext::new(),
                    vmservice::Vm::Quit((), response),
                )
                .await,
                HandleAction::Quit
            ));
            result.await.unwrap().unwrap();

            // Cancelled save, then the worker stops: the service remains
            // terminal, so a later VM cannot reuse the process.
            let mut svc = service(driver, None);
            let mut controller = with_controller(&mut svc);
            let (wait_response, wait_result) = mesh::oneshot();
            svc.wait_vm_response = Some((mesh::CancelContext::new(), wait_response));
            drop(
                futures::future::select(
                    std::pin::pin!(svc.save_vm(request("worker-stopped"))),
                    controller.next(),
                )
                .await,
            );
            assert!(svc.save_guard.is_some());
            svc.handle_controller_event(VmControllerEvent::WorkerStopped { error: None });
            wait_result.await.unwrap().unwrap();
            assert!(svc.wait_vm_response.is_none());
            let status = grpc_error(
                svc.operation_gate
                    .try_acquire(VmOperation::Topology)
                    .err()
                    .expect("a stopped worker remains terminal"),
            );
            assert_eq!(status.code, i32::from(Code::FailedPrecondition));
            assert!(matches!(svc.lifecycle, VmLifecycle::Halted(_)));
            let (response, result) = mesh::oneshot();
            assert!(matches!(
                svc.handle(
                    mesh::CancelContext::new(),
                    vmservice::Vm::WaitVm((), response),
                )
                .await,
                HandleAction::None
            ));
            result.await.unwrap().unwrap();
        });
    }

    fn acpi_shutdown_request() -> vmservice::ShutdownVmRequest {
        vmservice::ShutdownVmRequest {
            mechanism: vmservice::shutdown_vm_request::Mechanism::Acpi as i32,
            force: false,
            operation: 0,
        }
    }

    fn memory_disk() -> vmservice::DiskBackend {
        vmservice::DiskBackend {
            kind: Some(vmservice::disk_backend::Kind::Memory(
                vmservice::MemoryDisk {
                    size_bytes: vmgs_format::VMGS_DEFAULT_CAPACITY,
                },
            )),
        }
    }

    #[test]
    fn vmgs_defaults_and_provisioning() {
        futures::executor::block_on(async {
            assert!(build_vmgs(None).await.unwrap().is_none());
            assert!(vmservice::VmConfig::default().vmgs.is_none());
            assert_eq!(
                vmservice::VmgsConfig::default().provision_condition,
                vmservice::vmgs_config::ProvisionCondition::Unspecified as i32
            );
            for (condition, value, name) in [
                (
                    vmservice::vmgs_config::ProvisionCondition::Unspecified,
                    0,
                    "PROVISION_CONDITION_UNSPECIFIED",
                ),
                (
                    vmservice::vmgs_config::ProvisionCondition::OnEmpty,
                    1,
                    "PROVISION_CONDITION_ON_EMPTY",
                ),
                (
                    vmservice::vmgs_config::ProvisionCondition::OnFailure,
                    2,
                    "PROVISION_CONDITION_ON_FAILURE",
                ),
                (
                    vmservice::vmgs_config::ProvisionCondition::Single,
                    3,
                    "PROVISION_CONDITION_SINGLE",
                ),
            ] {
                assert_eq!(condition as i32, value);
                assert_eq!(condition.as_str_name(), name);
            }
            for provision_condition in [
                vmservice::vmgs_config::ProvisionCondition::OnEmpty,
                vmservice::vmgs_config::ProvisionCondition::OnFailure,
                vmservice::vmgs_config::ProvisionCondition::Single,
            ] {
                let resource = build_vmgs(Some(vmservice::VmgsConfig {
                    backend: Some(memory_disk()),
                    provision_condition: provision_condition as i32,
                }))
                .await
                .unwrap()
                .unwrap();
                let disk = match (provision_condition, resource) {
                    (
                        vmservice::vmgs_config::ProvisionCondition::OnEmpty,
                        VmgsResource::Disk(disk),
                    )
                    | (
                        vmservice::vmgs_config::ProvisionCondition::OnFailure,
                        VmgsResource::ReprovisionOnFailure(disk),
                    )
                    | (
                        vmservice::vmgs_config::ProvisionCondition::Single,
                        VmgsResource::ReprovisionSingle(disk),
                    ) => disk,
                    other => panic!("incorrect VMGS provisioning: {other:?}"),
                };
                assert!(matches!(
                    disk.encryption_policy,
                    GuestStateEncryptionPolicy::None(true)
                ));
            }
        });
    }

    #[test]
    fn vmgs_rejects_invalid_configuration() {
        futures::executor::block_on(async {
            for (config, expected) in [
                (
                    vmservice::VmgsConfig {
                        provision_condition: vmservice::vmgs_config::ProvisionCondition::OnEmpty
                            as i32,
                        ..Default::default()
                    },
                    "missing VMGS backend",
                ),
                (
                    vmservice::VmgsConfig {
                        backend: Some(Default::default()),
                        provision_condition: vmservice::vmgs_config::ProvisionCondition::OnEmpty
                            as i32,
                    },
                    "missing disk backend kind",
                ),
                (
                    vmservice::VmgsConfig {
                        backend: Some(memory_disk()),
                        provision_condition: i32::MAX,
                    },
                    "unknown VMGS provision condition",
                ),
                (
                    vmservice::VmgsConfig {
                        backend: Some(vmservice::DiskBackend {
                            kind: Some(vmservice::disk_backend::Kind::MemoryDiff(Box::default())),
                        }),
                        provision_condition: vmservice::vmgs_config::ProvisionCondition::OnEmpty
                            as i32,
                    },
                    "missing memory diff lower disk",
                ),
                (
                    vmservice::VmgsConfig {
                        backend: Some(vmservice::DiskBackend {
                            kind: Some(vmservice::disk_backend::Kind::MemoryDiff(Box::new(
                                vmservice::MemoryDiffDisk {
                                    lower: Some(Box::default()),
                                },
                            ))),
                        }),
                        provision_condition: vmservice::vmgs_config::ProvisionCondition::OnEmpty
                            as i32,
                    },
                    "missing disk backend kind",
                ),
            ] {
                let error = build_vmgs(Some(config)).await.unwrap_err();
                assert!(
                    format!("{error:#}").contains(expected),
                    "expected {expected}, got {error:#}"
                );
            }
        });
    }

    #[test]
    fn vmgs_file_backend() {
        futures::executor::block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("guest.vmgs");
            let mut backend = vmservice::FileDisk {
                source: Some(vmservice::file_disk::Source::Path(
                    path.to_str().unwrap().into(),
                )),
                ..Default::default()
            };
            let config = |file| vmservice::VmgsConfig {
                backend: Some(vmservice::DiskBackend {
                    kind: Some(vmservice::disk_backend::Kind::File(file)),
                }),
                provision_condition: vmservice::vmgs_config::ProvisionCondition::OnEmpty as i32,
            };
            let error = build_vmgs(Some(config(backend.clone()))).await.unwrap_err();
            assert!(format!("{error:#}").contains("failed to open VMGS disk"));
            assert!(!path.exists());

            backend.create_size_bytes = Some(vmgs_format::VMGS_DEFAULT_CAPACITY);
            assert!(matches!(
                build_vmgs(Some(config(backend.clone()))).await.unwrap(),
                Some(VmgsResource::Disk(_))
            ));
            let original = std::fs::read(&path).unwrap();
            assert_eq!(
                original.len() as u64,
                vmgs_format::VMGS_DEFAULT_CAPACITY + 512
            );

            backend.create_size_bytes = None;
            assert!(matches!(
                build_vmgs(Some(config(backend.clone()))).await.unwrap(),
                Some(VmgsResource::Disk(_))
            ));
            assert_eq!(std::fs::read(&path).unwrap(), original);

            backend.direct = true;
            assert!(
                format!("{:#}", build_vmgs(Some(config(backend))).await.unwrap_err())
                    .contains("direct I/O is not supported")
            );
        });
    }

    #[test]
    fn disk_backends_match_cli() {
        use prost::Message;

        for (backend, cli) in [
            (memory_disk(), "mem:VMGS_DEFAULT".to_owned()),
            (
                vmservice::DiskBackend {
                    kind: Some(vmservice::disk_backend::Kind::MemoryDiff(Box::new(
                        vmservice::MemoryDiffDisk {
                            lower: Some(Box::new(vmservice::DiskBackend {
                                kind: Some(vmservice::disk_backend::Kind::File(
                                    vmservice::FileDisk {
                                        source: Some(vmservice::file_disk::Source::Path(
                                            "guest.vmgs".into(),
                                        )),
                                        create_size_bytes: Some(vmgs_format::VMGS_DEFAULT_CAPACITY),
                                        ..Default::default()
                                    },
                                )),
                            })),
                        },
                    ))),
                },
                "memdiff:file:guest.vmgs;create=VMGS_DEFAULT".to_owned(),
            ),
            (
                vmservice::DiskBackend {
                    kind: Some(vmservice::disk_backend::Kind::File(vmservice::FileDisk {
                        source: Some(vmservice::file_disk::Source::Path("disk.img".into())),
                        direct: true,
                        ..Default::default()
                    })),
                },
                "file:disk.img;direct".to_owned(),
            ),
        ] {
            let backend =
                vmservice::DiskBackend::decode(backend.encode_to_vec().as_slice()).unwrap();
            assert_eq!(
                DiskCliKind::try_from(backend).unwrap(),
                cli.parse::<DiskCliKind>().unwrap()
            );
        }
    }

    fn disk_resource(name: &str) -> vmservice::DiskBackend {
        vmservice::DiskBackend {
            kind: Some(vmservice::disk_backend::Kind::File(vmservice::FileDisk {
                source: Some(vmservice::file_disk::Source::ResourceName(name.into())),
                ..Default::default()
            })),
        }
    }

    async fn build_disk_resource(
        name: &str,
        registry: &ResourceRegistry,
    ) -> anyhow::Result<Resource<DiskHandleKind>> {
        DeviceDiskBackend::try_from(disk_resource(name))?
            .into_resource(false, registry)
            .await
    }

    /// A virtual disk handle is identified as a VHDMP disk, whether a device
    /// uses it as a virtio-blk or NVMe backend.
    #[cfg(windows)]
    #[test]
    fn disk_resource_identifies_virtual_disk() {
        DefaultPool::run_with(async |_driver| {
            let dir = tempfile::tempdir().unwrap();
            let vhd =
                disk_vhdmp::Vhd::create_dynamic(&dir.path().join("disk.vhdx"), 64, true).unwrap();
            let file = File::from(
                std::os::windows::io::AsHandle::as_handle(&vhd)
                    .try_clone_to_owned()
                    .unwrap(),
            );
            let registry = ResourceRegistry::default();
            registry.register("disk".into(), file.into()).unwrap();

            build_nvme_controller(
                vmservice::NvmeConfig {
                    namespaces: vec![vmservice::NvmeNamespace {
                        nsid: 1,
                        backend: Some(disk_resource("disk")),
                        read_only: true,
                    }],
                    ..Default::default()
                },
                &registry,
            )
            .await
            .unwrap();
            build_virtio_device(
                vmservice::VirtioDevice {
                    kind: Some(vmservice::virtio_device::Kind::Blk(vmservice::VirtioBlk {
                        backend: Some(disk_resource("disk")),
                        read_only: true,
                        ..Default::default()
                    })),
                },
                &registry,
            )
            .await
            .unwrap();
            let disk = build_disk_resource("disk", &registry).await.unwrap();
            assert_eq!(disk.id(), "vhdmp");

            // Names are resolved when the device is built, so a deregistered
            // name no longer resolves.
            registry.deregister("disk");
            let error = build_disk_resource("disk", &registry).await.unwrap_err();
            assert_eq!(
                format!("{error:#}"),
                "failed to resolve disk resource 'disk': no handle registered under name 'disk'"
            );
        });
    }

    /// A regular file is not a disk resource, so it is rejected rather than
    /// exposed as raw bytes, which for a VHDX would be its container format.
    #[test]
    fn disk_resource_rejects_regular_file() {
        DefaultPool::run_with(async |_driver| {
            let registry = ResourceRegistry::default();
            registry
                .register("disk".into(), tempfile::tempfile().unwrap().into())
                .unwrap();
            let error = build_disk_resource("disk", &registry).await.unwrap_err();
            let expected = cfg_select! {
                windows => {
                    "invalid disk resource 'disk': expected an attached virtual disk or a whole physical disk: handle is not a whole physical disk"
                }
                target_os = "linux" => "invalid disk resource 'disk': expected a block device",
                _ => {
                    "invalid disk resource 'disk': disk resources are only supported on Windows and Linux"
                }
            };
            assert_eq!(format!("{error:#}"), expected);
        });
    }

    /// Disk resources can only be a storage device's own backend, not, for
    /// example, a VMGS backend or the lower disk of a memory diff overlay, and
    /// they cannot be combined with options that apply to paths.
    #[test]
    fn disk_resource_must_be_used_directly() {
        let diff = vmservice::DiskBackend {
            kind: Some(vmservice::disk_backend::Kind::MemoryDiff(Box::new(
                vmservice::MemoryDiffDisk {
                    lower: Some(Box::new(disk_resource("disk"))),
                },
            ))),
        };
        for error in [
            DiskCliKind::try_from(disk_resource("disk")).unwrap_err(),
            DeviceDiskBackend::try_from(diff).unwrap_err(),
        ] {
            assert_eq!(
                error.to_string(),
                "disk resources must be a storage device's own backend"
            );
        }

        let with_path_option = |update: fn(&mut vmservice::FileDisk)| {
            let mut disk = vmservice::FileDisk {
                source: Some(vmservice::file_disk::Source::ResourceName("disk".into())),
                ..Default::default()
            };
            update(&mut disk);
            vmservice::DiskBackend {
                kind: Some(vmservice::disk_backend::Kind::File(disk)),
            }
        };
        for backend in [
            with_path_option(|disk| disk.direct = true),
            with_path_option(|disk| disk.create_size_bytes = Some(1024 * 1024)),
        ] {
            assert_eq!(
                DeviceDiskBackend::try_from(backend)
                    .unwrap_err()
                    .to_string(),
                "direct and create_size_bytes require a file disk path"
            );
        }
    }

    #[test]
    fn shutdown_request_acceptance_does_not_halt_or_teardown_vm() {
        DefaultPool::run_with(async |driver| {
            for force in [false, true] {
                let (send, mut recv) = mesh::channel();
                let mut service = service(driver.clone(), Some(send));
                let (response, result) = mesh::oneshot();
                service
                    .handle(
                        mesh::CancelContext::new(),
                        vmservice::Vm::ShutdownVm(
                            vmservice::ShutdownVmRequest {
                                force,
                                ..shutdown_request()
                            },
                            response,
                        ),
                    )
                    .await;
                assert_eq!(service.rpc_tasks.len(), 1);
                let ShutdownRpc::Shutdown(rpc) = recv.next().await.unwrap() else {
                    panic!("expected shutdown request");
                };
                assert!(matches!(rpc.input().shutdown_type, ShutdownType::PowerOff));
                assert_eq!(rpc.input().force, force);
                rpc.complete(ShutdownResult::Ok);
                result.await.unwrap().unwrap();
                assert!(matches!(service.lifecycle, VmLifecycle::Running));
                assert!(service.vm.is_some());
            }
        });
    }

    #[test]
    fn acpi_shutdown_injects_without_ic_and_does_not_halt_or_teardown() {
        DefaultPool::run_with(async |driver| {
            use prost::Message;
            use vmservice::shutdown_vm_request::Mechanism;

            assert_eq!(Mechanism::Acpi as i32, 2);
            assert_eq!(Mechanism::Acpi.as_str_name(), "MECHANISM_ACPI");
            let request = acpi_shutdown_request();
            let request =
                vmservice::ShutdownVmRequest::decode(request.encode_to_vec().as_slice()).unwrap();

            for with_ic in [false, true] {
                let (ic_send, mut ic_recv) = mesh::channel();
                let (send, mut recv) = mesh::channel();
                let mut service = service(driver.clone(), with_ic.then_some(ic_send));
                Arc::get_mut(service.vm.as_mut().unwrap())
                    .unwrap()
                    .acpi_power_button_rpc = Some(send);
                let (response, result) = mesh::oneshot();
                service
                    .handle(
                        mesh::CancelContext::new(),
                        vmservice::Vm::ShutdownVm(request.clone(), response),
                    )
                    .await;
                let PowerButtonRpc::Press(rpc) = recv.next().await.unwrap();
                let mut result = std::pin::pin!(result);
                assert!(futures::poll!(&mut result).is_pending());
                rpc.complete(());
                result.await.unwrap().unwrap();
                service.rpc_tasks.next().await.unwrap();
                assert!(matches!(service.lifecycle, VmLifecycle::Running));
                assert!(service.vm.is_some());
                if with_ic {
                    assert!(futures::poll!(ic_recv.next()).is_pending());
                }
            }
        });
    }

    #[test]
    fn shutdown_operations_preserve_wire_defaults_and_force() {
        DefaultPool::run_with(async |driver| {
            use prost::Message;
            use vmservice::shutdown_vm_request::Operation;
            for (operation, expected) in [
                (Operation::Unspecified, ShutdownType::PowerOff),
                (Operation::PowerOff, ShutdownType::PowerOff),
                (Operation::Reboot, ShutdownType::Reboot),
                (Operation::Hibernate, ShutdownType::Hibernate),
            ] {
                for force in [false, true] {
                    let request = vmservice::ShutdownVmRequest {
                        operation: operation as i32,
                        force,
                        ..shutdown_request()
                    };
                    let request =
                        vmservice::ShutdownVmRequest::decode(request.encode_to_vec().as_slice())
                            .unwrap();
                    let (send, mut recv) = mesh::channel();
                    let service = service(driver.clone(), Some(send));
                    let response = service
                        .shutdown_vm(mesh::CancelContext::new(), request)
                        .unwrap();
                    let (result, ()) = futures::join!(response, async {
                        let ShutdownRpc::Shutdown(rpc) = recv.next().await.unwrap() else {
                            panic!("expected shutdown request");
                        };
                        assert_eq!(
                            std::mem::discriminant(&rpc.input().shutdown_type),
                            std::mem::discriminant(&expected)
                        );
                        assert_eq!(rpc.input().force, force);
                        rpc.complete(ShutdownResult::Ok);
                    });
                    result.unwrap();
                    assert!(matches!(service.lifecycle, VmLifecycle::Running));
                }
            }
            let legacy =
                vmservice::ShutdownVmRequest::decode(&[0x08, 0x01, 0x10, 0x01][..]).unwrap();
            assert_eq!(legacy.operation, Operation::Unspecified as i32);
            assert_eq!(
                legacy,
                vmservice::ShutdownVmRequest {
                    force: true,
                    ..shutdown_request()
                }
            );
        });
    }

    #[test]
    fn shutdown_invalid_operations_do_not_send() {
        DefaultPool::run_with(async |driver| {
            use vmservice::shutdown_vm_request::{Mechanism, Operation};
            let (send, mut recv) = mesh::channel();
            let mut service = service(driver, Some(send));
            let (acpi_send, mut acpi_recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .acpi_power_button_rpc = Some(acpi_send);
            for mechanism in [Mechanism::HypervIc, Mechanism::Acpi] {
                for operation in [
                    -1,
                    4,
                    i32::MIN,
                    i32::MAX,
                    Operation::Reboot as i32,
                    Operation::Hibernate as i32,
                ] {
                    if mechanism == Mechanism::HypervIc
                        && matches!(
                            Operation::from_i32(operation),
                            Some(Operation::Reboot | Operation::Hibernate)
                        )
                    {
                        continue;
                    }
                    for force in [false, true] {
                        let error = service
                            .shutdown_vm(
                                mesh::CancelContext::new(),
                                vmservice::ShutdownVmRequest {
                                    mechanism: mechanism as i32,
                                    operation,
                                    force,
                                },
                            )
                            .err()
                            .unwrap();
                        assert_eq!(grpc_error(error).code, Code::InvalidArgument as i32);
                        assert!(futures::poll!(recv.next()).is_pending());
                        assert!(futures::poll!(acpi_recv.next()).is_pending());
                    }
                }
            }
            let response = service
                .shutdown_vm(
                    mesh::CancelContext::new(),
                    vmservice::ShutdownVmRequest {
                        operation: Operation::PowerOff as i32,
                        ..acpi_shutdown_request()
                    },
                )
                .unwrap();
            let (result, ()) = futures::join!(response, async {
                let PowerButtonRpc::Press(rpc) = acpi_recv.next().await.unwrap();
                rpc.complete(());
            });
            result.unwrap();
            assert!(futures::poll!(recv.next()).is_pending());
        });
    }

    #[test]
    fn acpi_shutdown_validates_force_lifecycle_and_device_without_fallback() {
        DefaultPool::run_with(async |driver| {
            let (ic_send, mut ic_recv) = mesh::channel();
            let mut service = service(driver, Some(ic_send));
            let vm = service.vm.take();
            let status = grpc_error(
                service
                    .shutdown_vm(mesh::CancelContext::new(), acpi_shutdown_request())
                    .err()
                    .unwrap(),
            );
            assert_eq!(status.code, Code::FailedPrecondition as i32);
            assert!(status.message.contains("VM not created"));
            service.vm = vm;
            let status = grpc_error(
                service
                    .shutdown_vm(mesh::CancelContext::new(), acpi_shutdown_request())
                    .err()
                    .unwrap(),
            );
            assert_eq!(status.code, Code::FailedPrecondition as i32);
            assert!(status.message.contains("direct ACPI or UEFI boot"));

            let (send, mut recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .acpi_power_button_rpc = Some(send);
            for lifecycle in [
                VmLifecycle::Paused,
                VmLifecycle::Halted("PowerOff".into()),
                VmLifecycle::Uninitialized,
                VmLifecycle::Running,
            ] {
                service.lifecycle = lifecycle;
                for force in [false, true] {
                    if !force && matches!(service.lifecycle, VmLifecycle::Running) {
                        continue;
                    }
                    let status = grpc_error(
                        service
                            .shutdown_vm(
                                mesh::CancelContext::new(),
                                vmservice::ShutdownVmRequest {
                                    force,
                                    ..acpi_shutdown_request()
                                },
                            )
                            .err()
                            .unwrap(),
                    );
                    assert_eq!(
                        status.code,
                        if force {
                            Code::InvalidArgument
                        } else {
                            Code::FailedPrecondition
                        } as i32
                    );
                    assert!(status.message.contains(if force {
                        "does not support force"
                    } else {
                        "VM must be running"
                    }));
                }
            }
            assert!(futures::poll!(recv.next()).is_pending());
            assert!(futures::poll!(ic_recv.next()).is_pending());
        });
    }

    #[test]
    fn acpi_shutdown_deadline_and_communication_failure() {
        DefaultPool::run_with(async |driver| {
            let (send, mut recv) = mesh::channel();
            let mut service = service(driver, None);
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .acpi_power_button_rpc = Some(send);

            let expired = mesh::CancelContext::new().with_timeout(Duration::ZERO);
            let error = service
                .shutdown_vm(expired, acpi_shutdown_request())
                .unwrap()
                .await
                .unwrap_err();
            assert_eq!(grpc_error(error).code, Code::DeadlineExceeded as i32);
            assert!(futures::poll!(recv.next()).is_pending());

            let ctx = mesh::CancelContext::new().with_timeout(Duration::from_millis(10));
            let mut request =
                std::pin::pin!(service.shutdown_vm(ctx, acpi_shutdown_request()).unwrap());
            assert!(futures::poll!(&mut request).is_pending());
            let pending_rpc = recv.next().await.unwrap();
            assert_eq!(
                grpc_error(request.await.unwrap_err()).code,
                Code::DeadlineExceeded as i32
            );
            drop(pending_rpc);
            drop(recv);
            let error = service
                .shutdown_vm(mesh::CancelContext::new(), acpi_shutdown_request())
                .unwrap()
                .await
                .unwrap_err();
            assert!(grpc_error(error).message.contains("communication failure"));
            assert!(matches!(service.lifecycle, VmLifecycle::Running));
        });
    }

    #[test]
    fn shutdown_request_defaults_and_unknown_mechanisms() {
        DefaultPool::run_with(async |driver| {
            use prost::Message;
            use vmservice::shutdown_vm_request::Mechanism;

            let defaults = vmservice::ShutdownVmRequest::decode(&[][..]).unwrap();
            assert_eq!(defaults.mechanism, Mechanism::Unspecified as i32);
            assert!(!defaults.force);
            assert_eq!(
                defaults.operation,
                vmservice::shutdown_vm_request::Operation::Unspecified as i32
            );
            assert_eq!(defaults, vmservice::ShutdownVmRequest::default());

            let (send, mut recv) = mesh::channel();
            let mut service = service(driver, Some(send));
            let (acpi_send, mut acpi_recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .acpi_power_button_rpc = Some(acpi_send);
            for mechanism in [-1, 3, i32::MIN, i32::MAX] {
                for force in [false, true] {
                    let request = vmservice::ShutdownVmRequest {
                        mechanism,
                        force,
                        ..Default::default()
                    };
                    let request =
                        vmservice::ShutdownVmRequest::decode(request.encode_to_vec().as_slice())
                            .unwrap();
                    let (response, result) = mesh::oneshot();
                    service
                        .handle(
                            mesh::CancelContext::new(),
                            vmservice::Vm::ShutdownVm(request, response),
                        )
                        .await;
                    let status = result.await.unwrap().unwrap_err();
                    assert_eq!(status.code, Code::InvalidArgument as i32);
                    assert!(
                        status
                            .message
                            .contains(&format!("unknown shutdown mechanism {mechanism}"))
                    );
                    assert!(service.rpc_tasks.is_empty());
                    assert!(futures::poll!(recv.next()).is_pending());
                    assert!(futures::poll!(acpi_recv.next()).is_pending());
                }
            }
        });
    }

    #[test]
    fn shutdown_guest_errors() {
        DefaultPool::run_with(async |driver| {
            for (reply, code, message) in [
                (
                    ShutdownResult::NotReady,
                    Code::FailedPrecondition,
                    "shutdown IC not ready",
                ),
                (
                    ShutdownResult::AlreadyInProgress,
                    Code::AlreadyExists,
                    "shutdown already in progress",
                ),
                (
                    ShutdownResult::Failed(0x80004005),
                    Code::Internal,
                    "0x80004005",
                ),
            ] {
                let (send, mut recv) = mesh::channel();
                let service = service(driver.clone(), Some(send));
                let request = service
                    .shutdown_vm(mesh::CancelContext::new(), shutdown_request())
                    .unwrap();
                let guest = async {
                    let ShutdownRpc::Shutdown(rpc) = recv.next().await.unwrap() else {
                        panic!("expected shutdown request");
                    };
                    rpc.complete(reply);
                };
                let (result, ()) = futures::join!(request, guest);
                let status = grpc_error(result.unwrap_err());
                assert_eq!(status.code, code as i32);
                assert!(status.message.contains(message));
            }
        });
    }

    #[test]
    fn shutdown_requires_running_vm_and_integration_component() {
        DefaultPool::run_with(async |driver| {
            let mut service = service(driver, None);
            let (acpi_send, mut acpi_recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .acpi_power_button_rpc = Some(acpi_send);
            let vm = service.vm.take();
            let status = grpc_error(
                service
                    .shutdown_vm(mesh::CancelContext::new(), shutdown_request())
                    .err()
                    .unwrap(),
            );
            assert_eq!(status.code, Code::FailedPrecondition as i32);
            assert!(status.message.contains("VM not created"));
            service.vm = vm;
            let status = grpc_error(
                service
                    .shutdown_vm(mesh::CancelContext::new(), shutdown_request())
                    .err()
                    .unwrap(),
            );
            assert_eq!(status.code, Code::FailedPrecondition as i32);
            assert!(status.message.contains("Hyper-V enlightenments and VMBus"));

            let (send, mut recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .shutdown_rpc = Some(send);
            for lifecycle in [
                VmLifecycle::Paused,
                VmLifecycle::Halted("power off".into()),
                VmLifecycle::Uninitialized,
            ] {
                service.lifecycle = lifecycle;
                let status = grpc_error(
                    service
                        .shutdown_vm(mesh::CancelContext::new(), shutdown_request())
                        .err()
                        .unwrap(),
                );
                assert_eq!(status.code, Code::FailedPrecondition as i32);
                assert!(status.message.contains("VM must be running"));
            }
            assert!(futures::poll!(recv.next()).is_pending());
            assert!(futures::poll!(acpi_recv.next()).is_pending());
        });
    }

    #[test]
    fn shutdown_unspecified_mechanism_does_not_send() {
        DefaultPool::run_with(async |driver| {
            use prost::Message;

            let (send, mut recv) = mesh::channel();
            let mut service = service(driver, Some(send));
            let (acpi_send, mut acpi_recv) = mesh::channel();
            Arc::get_mut(service.vm.as_mut().unwrap())
                .unwrap()
                .acpi_power_button_rpc = Some(acpi_send);
            for request in [
                vmservice::ShutdownVmRequest::default(),
                vmservice::ShutdownVmRequest::decode(&[][..]).unwrap(),
                vmservice::ShutdownVmRequest::decode(&[0x08, 0x00][..]).unwrap(),
                vmservice::ShutdownVmRequest {
                    mechanism: 0,
                    force: true,
                    operation: 0,
                },
            ] {
                let (response, result) = mesh::oneshot();
                service
                    .handle(
                        mesh::CancelContext::new(),
                        vmservice::Vm::ShutdownVm(request, response),
                    )
                    .await;
                let status = result.await.unwrap().unwrap_err();
                assert_eq!(status.code, Code::InvalidArgument as i32);
                assert!(
                    status
                        .message
                        .contains("shutdown mechanism must be specified")
                );
                assert!(service.rpc_tasks.is_empty());
                assert!(futures::poll!(recv.next()).is_pending());
                assert!(futures::poll!(acpi_recv.next()).is_pending());
                assert!(matches!(service.lifecycle, VmLifecycle::Running));
            }
        });
    }

    #[test]
    fn shutdown_without_caller_deadline_waits_for_acknowledgement() {
        DefaultPool::run_with(async |driver| {
            let (send, mut recv) = mesh::channel();
            let service = service(driver, Some(send));
            let ctx = mesh::CancelContext::new();
            assert!(ctx.deadline().is_none());
            let mut request = std::pin::pin!(service.shutdown_vm(ctx, shutdown_request()).unwrap());
            assert!(futures::poll!(&mut request).is_pending());
            let ShutdownRpc::Shutdown(rpc) = recv.next().await.unwrap() else {
                panic!("expected shutdown request");
            };
            assert!(futures::poll!(&mut request).is_pending());
            rpc.complete(ShutdownResult::Ok);
            request.await.unwrap();
        });
    }

    #[test]
    fn shutdown_expired_deadline_before_dispatch_does_not_send() {
        DefaultPool::run_with(async |driver| {
            let (send, mut recv) = mesh::channel();
            let service = service(driver, Some(send));
            let ctx = mesh::CancelContext::new().with_timeout(Duration::ZERO);
            let request = service.shutdown_vm(ctx, shutdown_request()).unwrap();
            let status = grpc_error(request.await.unwrap_err());
            assert_eq!(status.code, Code::DeadlineExceeded as i32);
            assert!(
                recv.next().now_or_never().is_none(),
                "expired shutdown must not enqueue an IC request"
            );
        });
    }

    #[cfg(feature = "ttrpc")]
    #[test]
    #[cfg(target_os = "linux")]
    fn single_process_worker_rejects_tracing_over_ttrpc() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("rpc.sock");
        let kernel = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        let (exit_code, _exit_recv) = mesh::oneshot();
        let mut worker = futures::executor::block_on(
            mesh_worker::launch_local_worker::<TtrpcWorker>(Parameters {
                listener: UnixListener::bind(&socket_path).unwrap(),
                transport: RpcTransport::Ttrpc,
                exit_code,
                worker_mode: WorkerMode::SingleProcess,
                trace_dir: Some(dir.path().as_os_str().as_encoded_bytes().to_vec()),
            }),
        )
        .unwrap();
        let status = DefaultPool::run_with(async |driver| {
            let socket = unix_socket::UnixStream::connect(&socket_path).unwrap();
            let client = mesh_rpc::Client::new(
                &driver,
                mesh_rpc::client::ExistingConnection::new(
                    pal_async::socket::PolledSocket::new(&driver, socket).unwrap(),
                ),
            );
            let status = client
                .call()
                .timeout(Some(Duration::from_secs(5)))
                .start(
                    vmservice::Vm::CreateVm,
                    vmservice::CreateVmRequest {
                        config: Some(vmservice::VmConfig {
                            disable_hv: true,
                            disable_vmbus: true,
                            boot_config: Some(vmservice::vm_config::BootConfig::DirectBoot(
                                vmservice::DirectBoot {
                                    kernel_path: kernel.path().to_str().unwrap().into(),
                                    ..Default::default()
                                },
                            )),
                            memory_config: Some(vmservice::MemoryConfig {
                                memory_mb: 64,
                                ..Default::default()
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                )
                .await
                .unwrap_err();
            client.shutdown().await;
            status
        });
        worker.stop();
        futures::executor::block_on(worker.join()).unwrap();
        assert!(
            status
                .message
                .contains("worker tracing requires separate worker processes"),
            "{status:?}"
        );
    }

    #[cfg(feature = "ttrpc")]
    #[test]
    fn shutdown_deadline_over_ttrpc() {
        DefaultPool::run_with(async |driver| {
            mesh::CancelContext::new()
                .with_timeout(Duration::from_secs(5))
                .until_cancelled(async {
                    let (client_socket, server_socket) = unix_socket::UnixStream::pair().unwrap();
                    let mut server = mesh_rpc::Server::new();
                    let mut requests = server.add_service::<vmservice::Vm>();
                    let server_driver = driver.clone();
                    let server_task = driver.spawn("shutdown-test-server", async move {
                        server.run_single(&server_driver, server_socket).await
                    });
                    let client = mesh_rpc::Client::new(
                        &driver,
                        mesh_rpc::client::ExistingConnection::new(
                            pal_async::socket::PolledSocket::new(&driver, client_socket).unwrap(),
                        ),
                    );
                    let (send, mut recv) = mesh::channel();
                    let mut service = service(driver.clone(), Some(send));
                    let request = client
                        .call()
                        .timeout(Some(Duration::from_secs(1)))
                        .start(vmservice::Vm::ShutdownVm, shutdown_request());
                    let (ctx, rpc) = requests.next().await.unwrap();
                    assert!(ctx.deadline().is_some());
                    service.handle(ctx, rpc).await;

                    // Keep the IC reply pending to exercise the server's deadline,
                    // rather than a client-side timeout or a closed IC channel.
                    let pending_rpc = recv.next().await.unwrap();
                    assert!(matches!(&pending_rpc, ShutdownRpc::Shutdown(_)));
                    service.rpc_tasks.next().await.unwrap();
                    let status = request.await.unwrap_err();
                    assert_eq!(status.code, Code::DeadlineExceeded as i32);
                    assert!(
                        status
                            .message
                            .contains("guest shutdown request cancelled or timed out")
                    );
                    assert!(matches!(service.lifecycle, VmLifecycle::Running));
                    drop(pending_rpc);
                    client.shutdown().await;
                    server_task.await.unwrap();
                })
                .await
                .expect("shutdown handler did not honor the one-second RPC deadline");
        });
    }

    #[test]
    fn shutdown_communication_failure() {
        DefaultPool::run_with(async |driver| {
            let (send, recv) = mesh::channel();
            let service = service(driver, Some(send));
            drop(recv);
            let result = service
                .shutdown_vm(mesh::CancelContext::new(), shutdown_request())
                .unwrap()
                .await;
            assert!(
                grpc_error(result.unwrap_err())
                    .message
                    .contains("communication failure")
            );
        });
    }
    #[test]
    fn guest_power_actions_defaults() {
        use vmservice::vm_config::GuestPowerAction as Action;

        for (action, value, name) in [
            (Action::Unspecified, 0, "GUEST_POWER_ACTION_UNSPECIFIED"),
            (Action::Restart, 1, "GUEST_POWER_ACTION_RESTART"),
            (Action::Halt, 2, "GUEST_POWER_ACTION_HALT"),
            (Action::Exit, 3, "GUEST_POWER_ACTION_EXIT"),
        ] {
            assert_eq!(action as i32, value);
            assert_eq!(action.as_str_name(), name);
        }
        assert_eq!(
            guest_power_actions_from_proto(None).unwrap(),
            GuestPowerActions::default()
        );
        assert_eq!(
            guest_power_actions_from_proto(Some(Default::default())).unwrap(),
            GuestPowerActions::default()
        );
    }

    #[test]
    fn guest_power_actions_exit_codes() {
        use prost::Message;
        use vmservice::vm_config::GuestPowerAction as Action;
        use vmservice::vm_config::GuestPowerActions as Actions;

        for code in [None, Some(0), Some(5), Some(255), Some(256), Some(u32::MAX)] {
            for event in 0..4 {
                let mut requested = Actions::default();
                let (action, exit_code) = match event {
                    0 => (&mut requested.shutdown, &mut requested.shutdown_exit_code),
                    1 => (&mut requested.reset, &mut requested.reset_exit_code),
                    2 => (&mut requested.crash, &mut requested.crash_exit_code),
                    _ => (&mut requested.watchdog, &mut requested.watchdog_exit_code),
                };
                *action = Action::Exit as i32;
                *exit_code = code;
                let requested = Actions::decode(requested.encode_to_vec().as_slice()).unwrap();
                let result = guest_power_actions_from_proto(Some(requested));
                if code.is_some_and(|code| code > 255) {
                    assert!(result.unwrap_err().to_string().contains("expected 0-255"));
                } else {
                    let mut expected = GuestPowerActions::default();
                    let action = GuestPowerAction::Exit(code.unwrap_or(0) as u8);
                    match event {
                        0 => expected.shutdown = action,
                        1 => expected.reset = action,
                        2 => expected.crash = action,
                        _ => expected.watchdog = action,
                    }
                    assert_eq!(result.unwrap(), expected);
                }
            }
        }

        assert_eq!(
            guest_power_actions_from_proto(Some(Actions {
                shutdown: Action::Exit as i32,
                reset: Action::Exit as i32,
                crash: Action::Exit as i32,
                watchdog: Action::Exit as i32,
                shutdown_exit_code: Some(1),
                reset_exit_code: Some(2),
                crash_exit_code: Some(3),
                watchdog_exit_code: Some(4),
            }))
            .unwrap(),
            GuestPowerActions {
                shutdown: GuestPowerAction::Exit(1),
                reset: GuestPowerAction::Exit(2),
                crash: GuestPowerAction::Exit(3),
                watchdog: GuestPowerAction::Exit(4),
            }
        );
    }

    #[test]
    fn guest_power_actions_existing_and_unknown_actions() {
        use vmservice::vm_config::GuestPowerAction as Action;
        use vmservice::vm_config::GuestPowerActions as Actions;

        for value in [
            Action::Unspecified as i32,
            Action::Restart as i32,
            Action::Halt as i32,
            -1,
            4,
        ] {
            for event in 0..4 {
                let mut requested = Actions::default();
                let action = match event {
                    0 => &mut requested.shutdown,
                    1 => &mut requested.reset,
                    2 => &mut requested.crash,
                    _ => &mut requested.watchdog,
                };
                *action = value;
                let result = guest_power_actions_from_proto(Some(requested));
                let expected = match Action::from_i32(value) {
                    Some(Action::Unspecified) => GuestPowerActions::default(),
                    Some(Action::Restart) => GuestPowerActions {
                        shutdown: if event == 0 {
                            GuestPowerAction::Reset
                        } else {
                            GuestPowerAction::Halt
                        },
                        crash: if event == 2 {
                            GuestPowerAction::Reset
                        } else {
                            GuestPowerAction::Halt
                        },
                        ..GuestPowerActions::default()
                    },
                    Some(Action::Halt) => GuestPowerActions {
                        reset: if event == 1 {
                            GuestPowerAction::Halt
                        } else {
                            GuestPowerAction::Reset
                        },
                        watchdog: if event == 3 {
                            GuestPowerAction::Halt
                        } else {
                            GuestPowerAction::Reset
                        },
                        ..GuestPowerActions::default()
                    },
                    _ => {
                        assert!(
                            result
                                .unwrap_err()
                                .to_string()
                                .contains("unknown guest power action")
                        );
                        continue;
                    }
                };
                assert_eq!(result.unwrap(), expected);
            }
        }
    }

    #[test]
    fn guest_power_exit_stops_rpc_server() {
        DefaultPool::run_with(async |driver| {
            for code in [0, 5, 255] {
                let dir = tempfile::tempdir().unwrap();
                let listener = UnixListener::bind(dir.path().join("rpc.sock")).unwrap();
                let (event_send, event_recv) = mesh::channel();
                let (_worker_send, worker_recv) = mesh::channel();
                let (gated_cancel_ctx, gated_cancel) = mesh::CancelContext::new().with_cancel();
                let mut service = VmService {
                    driver: driver.clone(),
                    vm: None,
                    vm_controller: None,
                    vm_controller_events: Some(event_recv),
                    controller_task: None,
                    wait_vm_response: None,
                    lifecycle: VmLifecycle::Running,
                    snapshot_saved: false,
                    memory_backing_file: None,
                    rpc_tasks: std::iter::once(driver.spawn("pending-rpc", std::future::pending()))
                        .collect(),
                    operation_gate: VmOperationGate::default(),
                    save_guard: None,
                    gated_tasks: Vec::new(),
                    gated_cancel_ctx,
                    gated_cancel,
                    transport: ResolvedTransport::Auto,
                    registry: ResourceRegistry::default(),
                    worker_mode: WorkerMode::SingleProcess,
                    trace_dir: None,
                };
                event_send.send(VmControllerEvent::ExitRequested { code });
                assert_eq!(service.run(listener, worker_recv).await.unwrap(), code);
            }
        });
    }

    fn snp_service_config() -> vmservice::VmConfig {
        vmservice::VmConfig {
            disable_vmbus: true,
            isolation_config: Some(vmservice::IsolationConfig {
                isolation_type: Some(vmservice::isolation_config::IsolationType::Snp(
                    Default::default(),
                )),
            }),
            ..Default::default()
        }
    }

    fn snp_pcie_config(device: vmservice::PcieDeviceKind) -> vmservice::VmConfig {
        vmservice::VmConfig {
            pcie: Some(vmservice::PcieTopologyConfig {
                root_complexes: vec![vmservice::PcieRootComplex {
                    root_ports: vec![vmservice::PciePort {
                        attached: Some(vmservice::PcieAttachment {
                            kind: Some(vmservice::pcie_attachment::Kind::Switch(
                                vmservice::PcieSwitch {
                                    downstream_ports: vec![vmservice::PciePort {
                                        attached: Some(vmservice::PcieAttachment {
                                            kind: Some(vmservice::pcie_attachment::Kind::Device(
                                                device,
                                            )),
                                        }),
                                        ..Default::default()
                                    }],
                                    ..Default::default()
                                },
                            )),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..snp_service_config()
        }
    }

    fn virtio_pci(kind: vmservice::virtio_device::Kind) -> vmservice::PcieDeviceKind {
        vmservice::PcieDeviceKind {
            kind: Some(vmservice::pcie_device_kind::Kind::Virtio(
                vmservice::VirtioDevice { kind: Some(kind) },
            )),
        }
    }

    fn file_blk(path: &str, direct: bool) -> vmservice::VirtioBlk {
        vmservice::VirtioBlk {
            backend: Some(vmservice::DiskBackend {
                kind: Some(vmservice::disk_backend::Kind::File(vmservice::FileDisk {
                    source: Some(vmservice::file_disk::Source::Path(path.into())),
                    direct,
                    create_size_bytes: None,
                })),
            }),
            read_only: true,
            serial: Some("snp-block".into()),
        }
    }

    #[test]
    fn snp_service_builds_supported_boot_and_hotplug_resources() {
        use vmservice::virtio_device::Kind;

        for hotplug in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let disk_path = directory.path().join("disk.raw");
            std::fs::write(&disk_path, [0; 512]).unwrap();
            for kind in [
                Kind::Blk(file_blk(disk_path.to_str().unwrap(), false)),
                Kind::Net(vmservice::VirtioNet {
                    backend: Some(vmservice::NicBackend {
                        kind: Some(vmservice::nic_backend::Kind::Consomme(Default::default())),
                    }),
                    mac_address: "00-15-5d-01-02-03".into(),
                    ..Default::default()
                }),
                Kind::Vsock(vmservice::VirtioVsock {
                    socket_path: directory.path().join("vsock").to_str().unwrap().into(),
                    guest_cid: None,
                }),
            ] {
                let device = virtio_pci(kind);
                let registry = ResourceRegistry::default();
                let iommufds = IommufdContexts::default();
                if hotplug {
                    let resource =
                        futures::executor::block_on(build_pci_device(device, &registry, &iommufds))
                            .unwrap();
                    assert_eq!(resource.id(), "virtio");
                } else {
                    let config = snp_pcie_config(device);
                    let topology = futures::executor::block_on(build_pcie_topology(
                        config.pcie.unwrap(),
                        &registry,
                        &iommufds,
                        true,
                    ))
                    .unwrap();
                    assert_eq!(topology.devices.len(), 1);
                    assert_eq!(topology.devices[0].resource.id(), "virtio");
                }
            }
        }
    }

    #[test]
    fn uefi_initial_variables_defaults() {
        for arch in [
            vm_manifest_builder::MachineArch::X86_64,
            vm_manifest_builder::MachineArch::Aarch64,
        ] {
            for initial_variables in [None, Some(Default::default())] {
                for with_vmgs in [false, true] {
                    let manifest = build_uefi_manifest(
                        arch,
                        vmservice::Uefi {
                            initial_variables: initial_variables.clone(),
                            ..Default::default()
                        },
                        with_vmgs,
                    )
                    .unwrap();
                    assert!(manifest.config.base_template.is_none());
                    assert!(manifest.config.custom_uefi_json.is_none());
                    assert!(!manifest.config.secure_boot);
                    assert_eq!(
                        manifest.nvram_storage.id(),
                        crate::non_volatile_store_resource(
                            with_vmgs,
                            vmgs_format::FileId::BIOS_NVRAM,
                        )
                        .id()
                    );
                }
            }
        }
    }

    #[test]
    fn uefi_custom_variables_are_deferred_and_preserved() {
        use prost::Message;
        use vmservice::uefi::initial_variables::SecureBootTemplate;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("custom-uefi.json");
        for json in [b"not valid JSON\n".as_slice(), b""] {
            fs_err::write(&path, json).unwrap();
            for arch in [
                vm_manifest_builder::MachineArch::X86_64,
                vm_manifest_builder::MachineArch::Aarch64,
            ] {
                for template in [
                    SecureBootTemplate::None,
                    SecureBootTemplate::MicrosoftWindows,
                    SecureBootTemplate::MicrosoftUefiCertificateAuthority,
                ] {
                    for secure_boot_enabled in [false, true] {
                        let uefi = vmservice::Uefi {
                            initial_variables: Some(vmservice::uefi::InitialVariables {
                                secure_boot_template: template as i32,
                                custom_uefi_json_path: Some(path.to_str().unwrap().into()),
                            }),
                            secure_boot_enabled,
                            ..Default::default()
                        };
                        let uefi =
                            vmservice::Uefi::decode(uefi.encode_to_vec().as_slice()).unwrap();
                        let manifest = build_uefi_manifest(arch, uefi, false).unwrap();
                        assert_eq!(
                            manifest.config.base_template.is_some(),
                            template != SecureBootTemplate::None
                        );
                        assert_eq!(manifest.config.custom_uefi_json.unwrap().as_bytes(), json);
                        assert_eq!(manifest.config.secure_boot, secure_boot_enabled);
                    }
                }
            }
        }
    }

    #[test]
    fn uefi_custom_variables_file_errors() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.json");
        for path in [Path::new(""), missing.as_path(), dir.path()] {
            let error = build_uefi_manifest(
                vm_manifest_builder::MachineArch::X86_64,
                vmservice::Uefi {
                    initial_variables: Some(vmservice::uefi::InitialVariables {
                        custom_uefi_json_path: Some(path.to_str().unwrap().into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                false,
            )
            .err()
            .unwrap();
            assert!(
                error
                    .to_string()
                    .contains("failed to read custom UEFI JSON file")
            );
            assert!(format!("{error:#}").contains(path.to_str().unwrap()));
        }
    }

    #[test]
    fn hvsocket_service_selection() {
        use vmservice::hv_socket_listener::Service;

        for (port, id) in [
            (0, guid::guid!("00000000-facb-11e6-bd58-64006a7986d3")),
            (50001, guid::guid!("0000c351-facb-11e6-bd58-64006a7986d3")),
            (
                u32::MAX,
                guid::guid!("ffffffff-facb-11e6-bd58-64006a7986d3"),
            ),
        ] {
            assert_eq!(
                parse_hvsocket_service(Some(Service::VsockPort(port))).unwrap(),
                id
            );
            assert_eq!(
                parse_hvsocket_service(Some(Service::ServiceId(id.to_string()))).unwrap(),
                id
            );
        }
        let id = Guid::new_random();
        assert_eq!(
            parse_hvsocket_service(Some(Service::ServiceId(id.to_string()))).unwrap(),
            id
        );
        assert!(
            parse_hvsocket_service(None)
                .unwrap_err()
                .to_string()
                .contains("missing")
        );
        for id in ["", "not-a-guid"] {
            assert!(
                parse_hvsocket_service(Some(Service::ServiceId(id.into())))
                    .unwrap_err()
                    .to_string()
                    .contains("invalid hvsocket service ID")
            );
        }
    }

    #[test]
    fn platform_config_flags() {
        for disable_vmbus in [false, true] {
            for disable_hv in [false, true] {
                for boot_config in [
                    vmservice::vm_config::BootConfig::DirectBoot(Default::default()),
                    vmservice::vm_config::BootConfig::Uefi(Default::default()),
                ] {
                    let is_uefi = matches!(boot_config, vmservice::vm_config::BootConfig::Uefi(_));
                    let config = vmservice::VmConfig {
                        disable_vmbus,
                        disable_hv,
                        boot_config: Some(boot_config),
                        ..Default::default()
                    };
                    let valid =
                        !disable_hv || (disable_vmbus && !(is_uefi && cfg!(guest_arch = "x86_64")));
                    assert_eq!(validate_platform_config(&config).is_ok(), valid);
                }
            }
        }
        let defaults = vmservice::VmConfig::default();
        assert!(!defaults.guest_watchdog);
        assert!(!defaults.disable_vmbus);
        assert!(!defaults.disable_hv);
        assert!(validate_platform_config(&defaults).is_ok());
    }

    #[test]
    fn platform_config_rejects_vmbus_devices() {
        for config in [
            vmservice::VmConfig {
                hvsocket_config: Some(Default::default()),
                ..Default::default()
            },
            vmservice::VmConfig {
                devices_config: Some(vmservice::DevicesConfig {
                    scsi_disks: vec![Default::default()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            vmservice::VmConfig {
                devices_config: Some(vmservice::DevicesConfig {
                    nic_config: vec![Default::default()],
                    ..Default::default()
                }),
                ..Default::default()
            },
        ] {
            assert!(validate_platform_config(&config).is_ok());
            assert!(
                validate_platform_config(&vmservice::VmConfig {
                    disable_vmbus: true,
                    ..config
                })
                .is_err()
            );
        }
    }

    #[test]
    fn validate_iommufd_contexts() {
        assert!(IommufdContexts::new(vec![]).is_ok());
        assert!(
            IommufdContexts::new(vec![vmservice::IommufdConfig { id: String::new() }])
                .err()
                .unwrap()
                .to_string()
                .contains("must not be empty")
        );
        assert!(
            IommufdContexts::new(vec![
                vmservice::IommufdConfig {
                    id: "shared".into()
                },
                vmservice::IommufdConfig {
                    id: "shared".into()
                },
            ])
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate")
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn iommufd_context_references_share_open_file() {
        use std::io::Seek;
        use std::io::SeekFrom;

        let contexts = IommufdContexts {
            files: [(
                "shared".into(),
                File::open(std::env::current_exe().unwrap()).unwrap(),
            )]
            .into(),
        };
        let mut first = contexts.get("shared").unwrap();
        let mut second = contexts.get("shared").unwrap();
        first.seek(SeekFrom::Start(17)).unwrap();
        assert_eq!(second.stream_position().unwrap(), 17);
        drop(first);
        drop(second);
        assert_eq!(
            contexts.get("shared").unwrap().stream_position().unwrap(),
            17
        );
        assert!(contexts.get("").is_err());
        assert!(contexts.get("undeclared").is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn vfio_rejects_invalid_iommufd_reference_without_fallback() {
        for id in ["", "undeclared"] {
            let error = build_vfio_device(
                vmservice::VfioDevice {
                    host_pci_address: "0000:01:00.0".into(),
                    iommufd_id: Some(id.into()),
                    ..Default::default()
                },
                &IommufdContexts::default(),
            )
            .err()
            .unwrap();
            assert!(error.to_string().contains("iommufd context ID"));
        }
    }

    #[test]
    fn parse_smmu_config() {
        use openvmm_defs::config::PcieIommuConfig;
        use openvmm_defs::config::SmmuOas;
        use vmservice::pcie_iommu_config::Kind;

        assert!(parse_pcie_iommu(vmservice::PcieIommuConfig::default()).is_err());
        for accel in [false, true] {
            for oas_bits in [
                None,
                Some(48),
                Some(0),
                Some(33),
                Some(u32::from(u8::MAX)),
                Some(256),
                Some(u32::MAX),
            ] {
                let result = parse_pcie_iommu(vmservice::PcieIommuConfig {
                    kind: Some(Kind::Smmu(vmservice::SmmuConfig {
                        accel,
                        oas_bits,
                        ssid_bits: None,
                    })),
                });
                if !cfg!(guest_arch = "aarch64") {
                    assert!(result.err().unwrap().to_string().contains("aarch64"));
                } else if oas_bits.is_none_or(|bits| u8::try_from(bits).is_ok()) {
                    let PcieIommuConfig::Smmu {
                        accel: actual_accel,
                        oas,
                        ssidsize,
                    } = result.unwrap()
                    else {
                        panic!("expected SMMU configuration");
                    };
                    assert_eq!(actual_accel, accel);
                    assert!(matches!(ssidsize, openvmm_defs::config::SmmuSsidSize::Auto));
                    match (oas, oas_bits) {
                        (SmmuOas::Auto, None) => {}
                        (SmmuOas::Fixed(actual), Some(expected)) => {
                            assert_eq!(u32::from(actual), expected)
                        }
                        _ => panic!("unexpected OAS policy"),
                    }
                } else {
                    assert!(
                        result
                            .err()
                            .unwrap()
                            .to_string()
                            .contains("SMMU OAS out of range")
                    );
                }
            }
        }
    }

    #[test]
    fn pcie_topology_iommu_selection() {
        use openvmm_defs::config::PcieIommuConfig;
        use openvmm_defs::config::SmmuSsidSize;
        use vmservice::pcie_iommu_config::Kind;

        for iommu in [
            None,
            Some(vmservice::PcieIommuConfig {
                kind: Some(Kind::Smmu(vmservice::SmmuConfig {
                    accel: true,
                    oas_bits: Some(48),
                    ssid_bits: Some(0),
                })),
            }),
        ] {
            let has_iommu = iommu.is_some();
            let result = futures::executor::block_on(build_pcie_topology(
                vmservice::PcieTopologyConfig {
                    root_complexes: vec![vmservice::PcieRootComplex {
                        name: "rc0".into(),
                        iommu,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                &ResourceRegistry::default(),
                &IommufdContexts::default(),
                false,
            ));
            if has_iommu && !cfg!(guest_arch = "aarch64") {
                assert!(result.is_err());
            } else {
                let topology = result.unwrap();
                let iommu = &topology.root_complexes[0].iommu;
                assert_eq!(iommu.is_some(), has_iommu);
                if has_iommu {
                    assert!(matches!(
                        iommu,
                        Some(PcieIommuConfig::Smmu {
                            ssidsize: SmmuSsidSize::Fixed(0),
                            ..
                        })
                    ));
                }
            }
        }
    }

    #[test]
    fn pcie_topology_assigns_legacy_pci_config_io() {
        let topology = vmservice::PcieTopologyConfig {
            root_complexes: vec![
                vmservice::PcieRootComplex {
                    name: "segment-zero".into(),
                    segment: 0,
                    start_bus: 0,
                    end_bus: u8::MAX.into(),
                    ..Default::default()
                },
                vmservice::PcieRootComplex {
                    name: "segment-one".into(),
                    segment: 1,
                    start_bus: 0,
                    end_bus: u8::MAX.into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let topology = futures::executor::block_on(build_pcie_topology(
            topology,
            &ResourceRegistry::default(),
            &IommufdContexts::default(),
            true,
        ))
        .unwrap();

        assert!(topology.legacy_pci_config_io_for_pcie);
        assert!(topology.root_complexes[0].legacy_pci_config_io);
        assert!(!topology.root_complexes[1].legacy_pci_config_io);
    }

    #[test]
    fn pcie_topology_acpi_hotplug_requires_empty_root_port() {
        let acpi_port = vmservice::PciePort {
            name: "rp0".into(),
            hotplug_mode: vmservice::PcieHotplugMode::Acpi as i32,
            ..Default::default()
        };
        let build = |port| {
            futures::executor::block_on(build_pcie_topology(
                vmservice::PcieTopologyConfig {
                    root_complexes: vec![vmservice::PcieRootComplex {
                        name: "rc0".into(),
                        root_ports: vec![port],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                &ResourceRegistry::default(),
                &IommufdContexts::default(),
                false,
            ))
        };
        let topology = build(acpi_port.clone()).unwrap();
        let port = &topology.root_complexes[0].ports[0];
        assert_eq!(port.hotplug, Some(PcieHotplugMode::Acpi));
        let legacy = build(vmservice::PciePort {
            name: "rp0".into(),
            hotplug: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            legacy.root_complexes[0].ports[0].hotplug,
            Some(PcieHotplugMode::Native)
        );

        let switch = vmservice::PcieAttachment {
            kind: Some(vmservice::pcie_attachment::Kind::Switch(
                vmservice::PcieSwitch {
                    name: "sw0".into(),
                    downstream_ports: vec![acpi_port.clone()],
                },
            )),
        };
        for (port, expected) in [
            (
                vmservice::PciePort {
                    attached: Some(switch.clone()),
                    ..acpi_port
                },
                "must be empty at boot",
            ),
            (
                vmservice::PciePort {
                    attached: Some(switch),
                    ..Default::default()
                },
                "requires a root port",
            ),
        ] {
            let error = build(port).err().unwrap();
            assert!(error.to_string().contains(expected), "{error:#}");
        }
    }

    #[test]
    fn pcie_topology_pasid() {
        for pasid in [None, Some(false), Some(true)] {
            let mut attached = None;
            for name in ["nested", "switch", "root"] {
                let mut port = vmservice::PciePort {
                    name: name.into(),
                    attached,
                    ..Default::default()
                };
                if let Some(pasid) = pasid {
                    port.pasid = pasid;
                }
                if name == "root" {
                    let topology = futures::executor::block_on(build_pcie_topology(
                        vmservice::PcieTopologyConfig {
                            root_complexes: vec![vmservice::PcieRootComplex {
                                name: "rc0".into(),
                                root_ports: vec![port],
                                ..Default::default()
                            }],
                            ..Default::default()
                        },
                        &ResourceRegistry::default(),
                        &IommufdContexts::default(),
                        false,
                    ))
                    .unwrap();
                    let expected = pasid.unwrap_or(false);
                    assert_eq!(topology.root_complexes[0].ports[0].pasid, expected);
                    assert_eq!(topology.switches.len(), 2);
                    for switch in topology.switches {
                        assert_eq!(switch.ports[0].pasid, expected);
                    }
                    break;
                }
                attached = Some(vmservice::PcieAttachment {
                    kind: Some(vmservice::pcie_attachment::Kind::Switch(
                        vmservice::PcieSwitch {
                            name: format!("{name}-switch"),
                            downstream_ports: vec![port],
                        },
                    )),
                });
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn vfio_bar_address(bar_index: u32, source: Option<Source>) -> vmservice::VfioBarAddress {
        vmservice::VfioBarAddress { bar_index, source }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn parse_vfio_bar_address_config() {
        let bars = parse_vfio_bar_addresses(vec![
            vfio_bar_address(0, Some(Source::Host(()))),
            vfio_bar_address(4, Some(Source::Fixed(0x11_0000_0000))),
        ])
        .unwrap();

        assert_eq!(bars[0], BarAddressConfig::HostAssigned);
        assert_eq!(bars[1], BarAddressConfig::GuestAssigned);
        assert_eq!(bars[4], BarAddressConfig::Fixed(0x11_0000_0000));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn reject_invalid_vfio_bar_address_config() {
        assert!(
            parse_vfio_bar_addresses(vec![vfio_bar_address(6, Some(Source::Host(())))]).is_err()
        );
        assert!(parse_vfio_bar_addresses(vec![vfio_bar_address(0, None)]).is_err());
        assert!(
            parse_vfio_bar_addresses(vec![vfio_bar_address(0, Some(Source::Fixed(0)))]).is_err()
        );
        assert!(
            parse_vfio_bar_addresses(vec![
                vfio_bar_address(0, Some(Source::Host(()))),
                vfio_bar_address(0, Some(Source::Fixed(0x1000))),
            ])
            .is_err()
        );
    }
}

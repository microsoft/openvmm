// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Infrastructure to create a multi-process mesh and spawn child processes
//! within it.
//!
//! Call [`Mesh::new()`] to create a process group. Workers launched on the mesh
//! can run in child processes connected by the platform IPC transport
//! (`mesh_remote`): Unix domain sockets on Linux, ALPC on Windows.
//!
//! The child process receives an invitation via an environment variable and
//! calls [`try_run_mesh_host()`] early in `main()` to join the mesh. Once
//! joined, ports (and the resources they carry) flow transparently between
//! parent and child.
//!
//! This crate is used by OpenVMM to launch worker processes and by OpenHCL to
//! run device emulators in isolated child processes.

// UNSAFETY: Needed to remove the invitation from the environment and to accept
// a raw Fd/Handle from our spawning process.
#![expect(unsafe_code)]

cfg_select! {
    windows => {
        use pal::windows::process;
        use std::os::windows::prelude::*;

        mod plat {
            pub type IpcNode = mesh_remote::windows::AlpcNode;
            pub type IpcNodeDriver = pal_async::windows::TpPool;
        }
    }
    unix => {
        use mesh_remote::InvitationAddress;
        use pal_async::DefaultPool;
        use std::os::unix::prelude::*;

        mod plat {
            pub type IpcNode = mesh_remote::unix::UnixNode;
            pub type IpcNodeDriver = pal_async::DefaultDriver;
        }
    }
}

use anyhow::Context;
use base64::Engine;
use debug_ptr::DebugPtr;
use futures::FutureExt;
use futures::Stream;
use futures::StreamExt;
use futures::executor::block_on;
use futures_concurrency::future::Race;
use inspect::Inspect;
use inspect::SensitivityLevel;
use mesh::MeshPayload;
use mesh::OneshotReceiver;
use mesh::local_node::Port;
use mesh::message::MeshField;
use mesh::payload::Protobuf;
use mesh::rpc::FailableRpc;
use mesh::rpc::RpcSend;
use pal_async::task::Spawn;
use pal_async::task::Task;
#[cfg(feature = "trace")]
use pal_tracer::TraceConfig;
use plat::IpcNode;
use plat::IpcNodeDriver;
use slab::Slab;
use std::borrow::Cow;
use std::ffi::OsString;
use std::fs::File;
use std::path::Path;
use std::path::PathBuf;
use std::pin::Pin;
use tracing::Instrument;
use tracing::instrument;
use unicycle::FuturesUnordered;

#[cfg(unix)]
const IPC_FD: i32 = 3;

/// The environment variable for passing the mesh IPC invitation information to
/// a child process. This is passed through the environment instead of a command
/// line argument so that other processes cannot steal the invitation details
/// and use it to break into the mesh.
const INVITATION_ENV_NAME: &str = "MESH_WORKER_INVITATION";

#[derive(Protobuf)]
struct Invitation {
    node_name: String,
    #[cfg(windows)]
    credentials: mesh_remote::windows::AlpcInvitationCredentials,
    #[cfg(unix)]
    address: InvitationAddress,
    #[cfg(windows)]
    directory_handle: usize,
    #[cfg(unix)]
    socket_fd: i32,
}

static PROCESS_NAME: DebugPtr<String> = DebugPtr::new();

/// Runs a mesh host in the current thread, then exits the process, if this
/// process was launched by [`Mesh::launch_host`].
///
/// The mesh invitation is provided via environment variables. If a mesh
/// invitation is not available this function will return immediately with `Ok`.
/// If a mesh invitation is available, this function joins the mesh and runs the
/// future returned by `f` until `f` returns or the parent process shuts down
/// the mesh.
///
/// This removes the invitation from the process environment, so it should be
/// called early in `main`, before any threads that might access the
/// environment (other than through `std::env`) are created.
pub fn try_run_mesh_host<U, F, T>(base_name: &str, f: F) -> anyhow::Result<()>
where
    U: 'static + MeshPayload + Send,
    F: AsyncFnOnce(U) -> anyhow::Result<T>,
{
    block_on(async {
        if let Some(r) = node_from_environment().await? {
            let NodeResult {
                node_name,
                node,
                initial_port,
            } = r;
            PROCESS_NAME.store(&node_name);
            set_program_name(&format!("{base_name}-{node_name}"));
            let init = OneshotReceiver::<InitialMessage<U>>::from(initial_port)
                .await
                .context("failed to receive initial message")?;
            let _drop = (
                f(init.init_message).map(Some),
                handle_host_requests(init.requests).map(|()| None),
            )
                .race()
                .await
                .transpose()?;

            tracing::debug!("waiting to shut down node");
            node.shutdown().await;
            drop(_drop);
            std::process::exit(0);
        }
        Ok(())
    })
}

async fn handle_host_requests(mut recv: mesh::Receiver<HostRequest>) {
    while let Some(req) = recv.next().await {
        match req {
            HostRequest::Inspect(deferred) => {
                deferred.respond(inspect_host);
            }
            HostRequest::Crash => panic!("explicit panic request"),
        }
    }
}

fn set_program_name(name: &str) {
    let _ = name;
    #[cfg(target_os = "linux")]
    {
        let _ = std::fs::write("/proc/self/comm", name);
    }
}

struct NodeResult {
    node_name: String,
    node: IpcNode,
    initial_port: Port,
}

/// Create an IPC node from an invitation provided via the process environment.
///
/// Returns `None` if the invitation is not present in the environment.
async fn node_from_environment() -> anyhow::Result<Option<NodeResult>> {
    // return early with no node if the invitation is not present in the environment.
    let invitation_str = match std::env::var(INVITATION_ENV_NAME) {
        Ok(str) => str,
        Err(_) => return Ok(None),
    };

    // Clear the string to avoid leaking the invitation information into child
    // processes.
    //
    // TODO: `remove_var` is unsafe because it can cause UB if non-Rust code
    // is concurrently accessing the environment in another thread. To be
    // completely sound, either this function and its callers need to become
    // `unsafe`, or we need to avoid using the environment to propagate the
    // invitation so that we can avoid this call.
    //
    // SAFETY: `remove_var` requires that no other thread concurrently accesses
    // the environment other than through `std::env` (which is internally
    // synchronized). This is NOT enforced: it relies on
    // `try_run_mesh_host` being called early in process startup, before
    // threads that might access the environment via libc are created (see the
    // TODO above).
    unsafe {
        std::env::remove_var(INVITATION_ENV_NAME);
    }

    let invitation: Invitation = mesh::payload::decode(
        &base64::engine::general_purpose::STANDARD
            .decode(invitation_str)
            .context("failed to base64 decode invitation")?,
    )
    .context("failed to protobuf decode invitation")?;

    let (left, right) = Port::new_pair();

    let node;
    #[cfg(windows)]
    {
        // SAFETY: the trusted launcher lists `directory` for inheritance and
        // records its handle value in the invitation. The inherited handle
        // belongs to the child, and startup consumes the invitation once,
        // before any other code takes ownership of that handle.
        let directory =
            unsafe { OwnedHandle::from_raw_handle(invitation.directory_handle as RawHandle) };

        let invitation =
            mesh_remote::windows::AlpcInvitation::new(invitation.credentials, directory);

        // join the node w/ the provided invitation and the send port of the channel.
        node = mesh_remote::windows::AlpcNode::join(
            pal_async::windows::TpPool::system(),
            invitation,
            left,
        )
        .context("failed to join mesh")?;
    }

    #[cfg(unix)]
    {
        // SAFETY: the trusted launcher duplicates the invitation socket to
        // IPC_FD in the child and records that number in the invitation.
        // Startup consumes the invitation once, before anything else takes
        // ownership of the inherited descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(invitation.socket_fd) };
        let invitation = mesh_remote::unix::UnixInvitation {
            address: invitation.address,
            fd,
        };

        // FUTURE: use pool provided by the caller.
        let (_, driver) = DefaultPool::spawn_on_thread("mesh-worker-pool");
        node = mesh_remote::unix::UnixNode::join(driver, invitation, left)
            .await
            .context("failed to join mesh")?;
    }

    Ok(Some(NodeResult {
        node_name: invitation.node_name,
        node,
        initial_port: right,
    }))
}

/// Represents a mesh::Node with the ability to spawn new processes that can
/// communicate with any other process belonging to the same mesh.
///
/// # Process creation
/// A `Mesh` instance can spawn new processes with an initial communication
/// channel associated with the mesh. All processes originating from the same
/// mesh can potentially communicate and exchange channels with each other.
///
/// Each spawned process can be configured differently via [`ProcessConfig`].
/// Processes are created with [`Mesh::launch_host`].
///
/// ```no_run
/// # use mesh_process::{Mesh, ProcessConfig};
/// # futures::executor::block_on(async {
/// let mesh = Mesh::new("remote_mesh".to_string()).unwrap();
/// let (send, recv) = mesh::channel();
/// mesh.launch_host(ProcessConfig::new("test"), recv).await.unwrap();
/// send.send(String::from("message for new process"));
/// # })
/// ```
#[derive(Inspect)]
pub struct Mesh {
    #[inspect(rename = "name")]
    mesh_name: String,
    #[inspect(flatten, send = "MeshRequest::Inspect")]
    request: mesh::Sender<MeshRequest>,
    #[inspect(skip)]
    task: Task<()>,
}

/// Configuration for launching a new process in the mesh.
pub struct ProcessConfig {
    name: String,
    process_name: Option<PathBuf>,
    process_args: Vec<OsString>,
    stderr: Option<File>,
    skip_worker_arg: bool,
    sandbox_profile: Option<Box<sandbox::Profile>>,
    env_vars: Vec<(OsString, OsString)>,
    #[cfg(feature = "trace")]
    trace_config: Option<Box<TraceConfig>>,
}

impl ProcessConfig {
    /// Returns new process configuration using the current process as the
    /// process name.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            process_name: None,
            process_args: Vec::new(),
            stderr: None,
            skip_worker_arg: false,
            sandbox_profile: None,
            env_vars: Vec::new(),
            #[cfg(feature = "trace")]
            trace_config: None,
        }
    }

    /// Returns a process configuration with sandbox launch preparation, using
    /// the current process as the process name.
    ///
    /// Mesh uses the profile to prepare PAL's launch restrictions. It does not
    /// send the profile to the child, call [`sandbox::apply`] in the child, or
    /// verify that the child applies the same profile.
    ///
    /// The consumer must arrange for the child to call [`sandbox::apply`] with
    /// the same profile before starting worker threads, joining Mesh, or
    /// processing untrusted input, and terminate if application fails. Without
    /// that call, only launch-time restrictions are established; worker-side
    /// confinement is not applied.
    pub fn new_with_sandbox(name: impl Into<String>, sandbox_profile: sandbox::Profile) -> Self {
        Self {
            name: name.into(),
            process_name: None,
            process_args: Vec::new(),
            stderr: None,
            skip_worker_arg: false,
            sandbox_profile: Some(Box::new(sandbox_profile)),
            env_vars: Vec::new(),
            #[cfg(feature = "trace")]
            trace_config: None,
        }
    }

    /// Sets the process name.
    pub fn process_name(mut self, name: impl Into<PathBuf>) -> Self {
        self.process_name = Some(name.into());
        self
    }

    /// Specifies whether to  appending `<node name>` to the process's command
    /// line.
    ///
    /// This is done by default to make it easier to identify the process in
    /// task lists, but if your process parses the command line then this may
    /// get in the way.
    pub fn skip_worker_arg(mut self, skip: bool) -> Self {
        self.skip_worker_arg = skip;
        self
    }

    /// Adds arguments to the process command line.
    pub fn args<I>(mut self, args: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<OsString>,
    {
        self.process_args.extend(args.into_iter().map(|x| x.into()));
        self
    }

    /// Adds environment variables when launching the process.
    pub fn env<I>(mut self, env_vars: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<(OsString, OsString)>,
    {
        self.env_vars.extend(env_vars.into_iter().map(|x| x.into()));
        self
    }

    /// Sets the process's stderr to `file`.
    pub fn stderr(mut self, file: Option<File>) -> Self {
        self.stderr = file;
        self
    }

    /// Enables structured syscall tracing for this process on Linux.
    #[cfg(feature = "trace")]
    pub fn trace(mut self, trace_config: TraceConfig) -> Self {
        self.trace_config = Some(Box::new(trace_config));
        self
    }
}

#[cfg(unix)]
enum UnixMeshChild {
    Normal(pal_async::process::PolledChild<pal::unix::process::Child>),
    #[cfg(all(target_os = "linux", feature = "trace"))]
    Traced(pal_tracer::TracedChild),
}

struct MeshInner {
    requests: mesh::Receiver<MeshRequest>,
    hosts: Slab<MeshHostInner>,
    /// Handles for spawned host processes.
    waiters: FuturesUnordered<Task<usize>>,
    /// Mesh node for host process communication.
    node: IpcNode,
    /// IO driver for the mesh node, used for listener accept loops,
    /// handshakes, and general async task spawning. This is the same
    /// driver that was passed to the node on creation.
    node_driver: IpcNodeDriver,
    /// Name for this mesh instance, used for tracing/debugging.
    mesh_name: String,
    /// Job object. When closed, it will terminate all the child processes. This
    /// is used to ensure the child processes don't outlive the parent.
    #[cfg(windows)]
    job: pal::windows::job::Job,
}

struct MeshHostInner {
    name: String,
    pid: i32,
    node_id: mesh::NodeId,
    send: mesh::Sender<HostRequest>,
}

enum MeshRequest {
    NewHost(FailableRpc<NewHostParams, i32>),
    Listen(FailableRpc<ListenParams, Task<()>>),
    Inspect(inspect::Deferred),
    Crash(i32),
}

struct ListenParams {
    path: PathBuf,
    port_factory: Box<dyn Fn() -> Port + Send>,
}

struct NewHostParams {
    config: ProcessConfig,
    recv: Port,
    request_send: mesh::Sender<HostRequest>,
}

impl Mesh {
    /// Creates a new mesh with the given name.
    pub fn new(mesh_name: String) -> anyhow::Result<Self> {
        #[cfg(windows)]
        let job = {
            let job = pal::windows::job::Job::new().context("failed to create job object")?;
            job.set_terminate_on_close()
                .context("failed to set job object terminate on close")?;
            job
        };

        let (node, node_driver) = cfg_select! {
            windows => {{
                let driver = pal_async::windows::TpPool::system();
                // Use new_named so that the ALPC directory has a path in the Ob
                // namespace. This is required for listen() — the listener handshake
                // creates named invitations, which need a named directory.
                let node = mesh_remote::windows::AlpcNode::new_named(driver.clone())
                    .context("AlpcNode creation failure")?;
                (node, driver)
            }}
            unix => {{
                // FUTURE: use pool provided by the caller.
                let (_, driver) = DefaultPool::spawn_on_thread("mesh-worker-pool");
                let node = mesh_remote::unix::UnixNode::new(driver.clone());
                (node, driver)
            }}
        };

        let (request, requests) = mesh::channel();

        let mut inner = MeshInner {
            requests,
            hosts: Default::default(),
            waiters: Default::default(),
            node,
            node_driver: node_driver.clone(),
            mesh_name: mesh_name.clone(),
            #[cfg(windows)]
            job,
        };

        let task = node_driver.spawn(
            format!("mesh-{}", mesh_name),
            async move { inner.run().await },
        );

        Ok(Self {
            request,
            mesh_name,
            task,
        })
    }

    /// Spawns a new host in the mesh with the provided configuration and
    /// initial message.
    ///
    /// The initial message will be provided to the closure passed to
    /// [`try_run_mesh_host()`].
    ///
    /// Returns the process ID of the launched host.
    pub async fn launch_host<T: 'static + MeshField + Send>(
        &self,
        config: ProcessConfig,
        initial_message: T,
    ) -> anyhow::Result<i32> {
        let (request_send, request_recv) = mesh::channel();

        let (init_send, init_recv) = mesh::oneshot::<InitialMessage<T>>();
        init_send.send(InitialMessage {
            requests: request_recv,
            init_message: initial_message,
        });

        self.request
            .call_failable(
                MeshRequest::NewHost,
                NewHostParams {
                    config,
                    recv: init_recv.into(),
                    request_send,
                },
            )
            .await
            .context("failed to launch new host")
    }

    /// Shutdown the mesh and wait for any spawned processes to exit.
    ///
    /// The `Mesh` instance is no longer usable after `shutdown`.
    pub async fn shutdown(self) {
        let span = tracing::span!(
            tracing::Level::INFO,
            "mesh_shutdown",
            name = self.mesh_name.as_str(),
        );

        async {
            drop(self.request);
            self.task.await;
        }
        .instrument(span)
        .await;
    }

    /// Crashes the child process with the given process ID.
    pub fn crash(&self, pid: i32) {
        self.request.send(MeshRequest::Crash(pid));
    }

    /// Listen for mesh connections on a Unix socket.
    ///
    /// Returns a [`Listener<T>`] that yields items from connecting clients.
    /// Each client gets a `Sender<T>` bridged to this listener's queue.
    /// Dropping the [`Listener`] stops accepting new connections.
    ///
    /// # Security
    ///
    /// The socket at `path` is an external entry point for other local
    /// processes to join the mesh. On Unix, `path` must reside in a
    /// directory accessible only to the intended user (e.g. mode `0700`).
    /// On Windows, the socket's parent directory should be ACL'd to
    /// restrict access. Any local user who can connect to the socket can
    /// join the mesh.
    pub async fn listen<T: 'static + MeshField + Send>(
        &self,
        path: &Path,
    ) -> anyhow::Result<Listener<T>> {
        let (send, recv) = mesh::channel::<T>();
        let port_factory: Box<dyn Fn() -> Port + Send> = Box::new(move || send.clone().into());

        let task = self
            .request
            .call_failable(
                MeshRequest::Listen,
                ListenParams {
                    path: path.to_owned(),
                    port_factory,
                },
            )
            .await
            .context("listen failed")?;

        Ok(Listener { recv, _task: task })
    }
}

/// A listener for incoming mesh connections.
///
/// Each connecting client gets a `Sender<T>` bridged into this listener's
/// queue. When the client sends a `T`, it appears in the stream.
///
/// Implements [`Stream`]`<Item = T>`. Dropping the listener stops accepting
/// new connections.
pub struct Listener<T> {
    recv: mesh::Receiver<T>,
    _task: Task<()>,
}

impl<T: 'static + MeshField + Send> Stream for Listener<T> {
    type Item = T;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.recv.poll_next_unpin(cx)
    }
}

/// Connect to a mesh listener at `path`.
///
/// Returns a [`mesh::Sender<T>`] for sending messages to the listener, and a
/// [`Connection`] that keeps the underlying IPC node alive. Drop
/// [`Connection`] to disconnect.
pub async fn connect<T: 'static + MeshField + Send>(
    driver: impl pal_async::driver::Driver + Spawn + Clone,
    path: &Path,
) -> anyhow::Result<(mesh::Sender<T>, Connection)> {
    let (send, recv) = mesh::channel::<T>();

    let node = cfg_select! {
        windows => mesh_remote::windows::AlpcNode::join_by_socket(driver, path, recv.into()).await,
        unix => mesh_remote::unix::UnixNode::join_by_path(driver, path, recv.into()).await,
    }
    .context("failed to connect to mesh listener")?;

    Ok((send, Connection { node }))
}

/// An active connection to a mesh listener.
///
/// Keeps the underlying IPC node alive. Drop to disconnect.
pub struct Connection {
    node: IpcNode,
}

impl Connection {
    /// Gracefully shut down the connection, waiting for pending messages to be
    /// delivered.
    pub async fn shutdown(self) {
        self.node.shutdown().await;
    }
}

#[derive(MeshPayload)]
struct InitialMessage<T> {
    requests: mesh::Receiver<HostRequest>,
    init_message: T,
}

#[derive(Debug, MeshPayload)]
enum HostRequest {
    #[mesh(transparent)]
    Inspect(inspect::Deferred),
    Crash,
}

fn inspect_host(resp: &mut inspect::Response<'_>) {
    resp.field("tasks", inspect_task::inspect_task_list());
}

#[derive(Inspect)]
struct HostInspect<'a> {
    #[inspect(safe)]
    name: &'a str,
    #[inspect(debug, safe)]
    node_id: mesh::NodeId,
    #[cfg(target_os = "linux")]
    #[inspect(safe)]
    rlimit: inspect_rlimit::InspectRlimit,
}

impl MeshInner {
    async fn run(&mut self) {
        enum Event {
            Request(MeshRequest),
            Done(usize),
        }

        loop {
            let event = futures::select! { // merge semantics
                request = self.requests.select_next_some() => Event::Request(request),
                n = self.waiters.select_next_some() => Event::Done(n),
                complete => break,
            };

            match event {
                Event::Request(request) => match request {
                    MeshRequest::NewHost(rpc) => {
                        rpc.handle_failable(async |params| self.spawn_process(params).await)
                            .await
                    }
                    MeshRequest::Listen(rpc) => {
                        rpc.handle_failable(async |params| self.start_listener(params))
                            .await
                    }
                    MeshRequest::Inspect(deferred) => {
                        deferred.respond(|resp| {
                            resp.sensitivity_child("hosts", SensitivityLevel::Safe, |req| {
                                let mut resp = req.respond();
                                for host in self.hosts.iter().map(|(_, host)| host) {
                                    resp.sensitivity_field_mut(
                                        &host.pid.to_string(),
                                        SensitivityLevel::Safe,
                                        &mut inspect::adhoc(|req| {
                                            req.respond()
                                                .merge(&HostInspect {
                                                    name: &host.name,
                                                    node_id: host.node_id,
                                                    #[cfg(target_os = "linux")]
                                                    rlimit: inspect_rlimit::InspectRlimit::for_pid(
                                                        host.pid,
                                                    ),
                                                })
                                                .merge(inspect::send(
                                                    &host.send,
                                                    HostRequest::Inspect,
                                                ));
                                        }),
                                    );
                                }
                            })
                            .sensitivity_field_mut(
                                &format!("hosts/{}", std::process::id()),
                                SensitivityLevel::Safe,
                                &mut inspect::adhoc(|req| {
                                    let mut resp = req.respond();
                                    resp.merge(&HostInspect {
                                        name: &self.mesh_name,
                                        node_id: self.node.id(),
                                        #[cfg(target_os = "linux")]
                                        rlimit: inspect_rlimit::InspectRlimit::new(),
                                    });
                                    inspect_host(&mut resp);
                                }),
                            );
                        });
                    }
                    MeshRequest::Crash(pid) => {
                        if pid == std::process::id() as i32 {
                            panic!("explicit panic request");
                        }

                        let mut found = false;
                        for (_, host) in &self.hosts {
                            if host.pid == pid {
                                host.send.send(HostRequest::Crash);
                                found = true;
                                break;
                            }
                        }

                        if !found {
                            tracing::error!("failed to crash process, pid {pid} not found");
                        }
                    }
                },
                Event::Done(id) => {
                    self.hosts.remove(id);
                }
            }
        }
    }

    fn start_listener(&self, params: ListenParams) -> anyhow::Result<Task<()>> {
        // Remove a stale socket file if one exists, so that bind doesn't fail.
        if let Ok(true) = Self::is_socket(&params.path) {
            let _ = std::fs::remove_file(&params.path);
        }

        let mut listener = self
            .node
            .listen(&self.node_driver, &params.path)
            .context("failed to bind mesh listener")?;

        let driver = self.node_driver.clone();
        let port_factory = params.port_factory;

        let task = self.node_driver.spawn("mesh-listener", async move {
            loop {
                match listener.accept(&driver).await {
                    Ok(pending) => {
                        let port = port_factory();
                        driver
                            .spawn("mesh-listener-handshake", async move {
                                if let Err(e) = pending.finish(port).await {
                                    tracing::warn!(
                                        error = &e as &dyn std::error::Error,
                                        "mesh listener handshake failed",
                                    );
                                }
                            })
                            .detach();
                    }
                    Err(e) => {
                        tracing::error!(
                            error = &e as &dyn std::error::Error,
                            "mesh listener accept failed",
                        );
                        break;
                    }
                }
            }
        });

        Ok(task)
    }

    /// Checks whether `path` is a socket file.
    fn is_socket(path: &Path) -> std::io::Result<bool> {
        cfg_select! {
            unix => {{
                use std::os::unix::fs::FileTypeExt;
                Ok(std::fs::symlink_metadata(path)?.file_type().is_socket())
            }}
            windows => pal::windows::fs::is_unix_socket(path),
        }
    }

    /// Spawns a new process with a mesh channel associated with this `Mesh` instance.
    #[instrument(name = "mesh_spawn_process", skip(self, params), fields(mesh_name = self.mesh_name.as_str(), pid = tracing::field::Empty))]
    async fn spawn_process(&mut self, params: NewHostParams) -> anyhow::Result<i32> {
        let NewHostParams {
            config,
            recv,
            request_send,
        } = params;

        let pid;
        let node_id;

        // If no process name was passed, use the current executable path to
        // ensure we get the right file, but set arg0 to match how this process
        // was launched.
        let (arg0, process_name) = if let Some(n) = &config.process_name {
            (None, Cow::Borrowed(n))
        } else {
            (
                std::env::args_os().next(),
                Cow::Owned(std::env::current_exe().context("failed to get current exe path")?),
            )
        };

        let name = config.name.clone();

        let child = cfg_select! {
            windows => {{
                let (invitation, handle) =
                    self.node.invite(recv).context("mesh node invite error")?;
                node_id = invitation.node_id();
                let (credentials, directory) = invitation.into_parts();

                let invitation_env = base64::engine::general_purpose::STANDARD.encode(
                    mesh::payload::encode(Invitation {
                        node_name: name.clone(),
                        credentials,
                        directory_handle: directory.as_raw_handle().addr(),
                    }),
                );

                let mut args = config.process_args;
                if !config.skip_worker_arg {
                    args.push(name.clone().into());
                }

                let mut builder = process::Builder::from_args(
                    arg0.as_ref()
                        .map_or_else(|| process_name.as_os_str(), |x| x.as_os_str()),
                    &args,
                );
                if arg0.is_some() {
                    builder.application_name(process_name.as_path());
                }
                builder
                    .stdin(process::Stdio::Null)
                    .stdout(process::Stdio::Null)
                    .handle(&directory)
                    .env(INVITATION_ENV_NAME, invitation_env)
                    .extend_env(config.env_vars)
                    .job(self.job.as_handle());

                if let Some(log_file) = config.stderr.as_ref() {
                    builder.stderr(process::Stdio::Handle(log_file.as_handle()));
                }

                if let Some(profile) = &config.sandbox_profile {
                    let preparation = sandbox::prepare(
                        profile,
                        &sandbox::Identity::default(),
                        &[sandbox::RawHandle(directory.as_raw_handle().addr() as u64)],
                    )
                    .context("failed to prepare sandboxed Mesh process")?;
                    builder
                        .configure_sandbox_launch(preparation)
                        .context("failed to configure sandboxed Mesh process")?;
                }

                // Launch the child process on a separate thread to isolate
                // the CreateProcess call from other IO pools.
                let child = std::thread::scope(|s| s.spawn(|| builder.spawn()).join().unwrap())
                    .context("failed to launch mesh process")?;
                // Wait for the child to connect to the mesh. TODO: timeout
                handle.await;
                pid = child.id() as i32;
                tracing::Span::current().record("pid", pid);

                pal_async::windows::PolledProcess::new(&self.node_driver, child)
                    .expect("failed to create process wait")
            }}
            unix => {{
                use pal::unix::process;

                let invitation = self
                    .node
                    .invite(recv)
                    .await
                    .context("mesh node invite error")?;

                node_id = invitation.address.local_addr.node;

                let invitation_env = base64::engine::general_purpose::STANDARD.encode(
                    mesh::payload::encode(Invitation {
                        node_name: name.clone(),
                        address: invitation.address,
                        socket_fd: IPC_FD,
                    }),
                );

                let mut command = process::Builder::new(process_name.into_owned());
                if let Some(arg0) = arg0 {
                    command.arg0(arg0);
                }
                command
                    .args(&config.process_args)
                    .stdin(process::Stdio::Null)
                    .stdout(process::Stdio::Null)
                    .dup_fd(invitation.fd.as_fd(), IPC_FD)
                    .env(INVITATION_ENV_NAME, invitation_env);

                for (key, value) in &config.env_vars {
                    command.env(key, value);
                }

                if !config.skip_worker_arg {
                    command.arg(&name);
                }

                if let Some(log_file) = config.stderr.as_ref() {
                    command.stderr(process::Stdio::Fd(log_file.as_fd()));
                }

                #[cfg(all(target_os = "linux", feature = "trace"))]
                if let Some(trace_config) = config.trace_config.as_ref() {
                    command.set_trace_seccomp_filter(
                        pal_tracer::build_seccomp_filter(trace_config)
                            .context("failed to build worker trace filter")?,
                    );
                }

                if let Some(profile) = &config.sandbox_profile {
                    let preparation = sandbox::prepare(
                        profile,
                        &sandbox::Identity::default(),
                        &[sandbox::RawHandle(IPC_FD as u64)],
                    )
                    .context("failed to prepare sandboxed Mesh process")?;
                    command
                        .configure_sandbox_launch(preparation)
                        .context("failed to configure sandboxed Mesh process")?;
                }

                // Launch the child process on a separate thread to isolate
                // the fork() call from other IO pools.
                let child = std::thread::scope(|s| s.spawn(|| command.spawn()).join().unwrap())
                    .context("failed to launch mesh process")?;
                pid = child.id();
                tracing::Span::current().record("pid", pid);

                #[cfg(all(target_os = "linux", feature = "trace"))]
                if let Some(trace_config) = config.trace_config {
                    UnixMeshChild::Traced(
                        pal_tracer::TracedChild::start(child, &name, *trace_config)
                            .context("failed to start worker tracer")?,
                    )
                } else {
                    UnixMeshChild::Normal(
                        pal_async::process::PolledChild::<process::Child>::new(
                            &self.node_driver,
                            child,
                        )
                        .expect("failed to create process wait"),
                    )
                }

                #[cfg(not(all(target_os = "linux", feature = "trace")))]
                {
                    UnixMeshChild::Normal(
                        pal_async::process::PolledChild::<process::Child>::new(
                            &self.node_driver,
                            child,
                        )
                        .expect("failed to create process wait"),
                    )
                }
            }}
        };

        let id = self.hosts.insert(MeshHostInner {
            name: config.name,
            pid,
            node_id,
            send: request_send,
        });

        let task = self
            .node_driver
            .spawn(format!("wait-mesh-child-{}", pid), async move {
                wait_mesh_child(child, &name, pid).await;
                id
            });

        self.waiters.push(task);
        Ok(pid)
    }
}

#[cfg(windows)]
async fn wait_mesh_child(mut child: pal_async::windows::PolledProcess, name: &str, pid: i32) {
    let result = child.wait().await;
    match result {
        Ok(0) => {
            tracing::info!(pid, name, "mesh child exited successfully");
        }
        Ok(code) => {
            tracing::error!(pid, name, code, "mesh child abnormal exit");
        }
        Err(e) => {
            tracing::error!(
                pid,
                name,
                error = &e as &dyn std::error::Error,
                "mesh child wait failed"
            );
        }
    }
}

#[cfg(unix)]
async fn wait_mesh_child(mut child: UnixMeshChild, name: &str, pid: i32) {
    let result = match &mut child {
        UnixMeshChild::Normal(child) => child.wait().await,
        #[cfg(all(target_os = "linux", feature = "trace"))]
        UnixMeshChild::Traced(child) => child.wait().await,
    };
    match result {
        Ok(status) if status.code() == Some(0) => {
            tracing::info!(pid, name, "mesh child exited successfully");
        }
        Ok(exit_status) => {
            tracing::error!(pid, name, %exit_status, "mesh child abnormal exit");
        }
        Err(e) => {
            tracing::error!(
                pid,
                name,
                error = &e as &dyn std::error::Error,
                "mesh child wait failed"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh::rpc::Rpc;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use pal_async::task::Spawn;
    use test_with_tracing::test;

    // Test: Connect a client and deliver a message through the public listener stream.
    // Expected: The complete payload arrives before the connection shuts down.
    #[async_test]
    async fn test_listen(driver: DefaultDriver) {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mesh-listen.sock");

        let mesh = Mesh::new("test-listen".to_string()).unwrap();
        let mut listener = mesh.listen::<String>(&sock_path).await.unwrap();

        // Spawn a client task that connects and sends a message.
        let client_driver = driver.clone();
        let client_path = sock_path.clone();
        let client_task = driver.spawn("client", async move {
            let (sender, conn) = connect::<String>(client_driver, &client_path)
                .await
                .unwrap();
            sender.send("hello from client".to_string());
            // Return the connection to keep the node alive until the server
            // has received the message. Shutting down immediately can race
            // with the server establishing a back-connection for port
            // bridging on Windows (ALPC).
            conn
        });

        // Receive the message via the listener stream.
        let msg = listener.next().await.unwrap();
        assert_eq!(msg, "hello from client");

        client_task.await.shutdown().await;

        // Drop the listener and verify the accept loop stops.
        drop(listener);

        mesh.shutdown().await;
    }

    const CHILD_TEST: &str = "tests::host_entry_without_invitation_does_not_run_worker";
    const VALUE_ENV: &str = "MESH_PROCESS_TEST_VALUE";
    const ERROR_ENV: &str = "MESH_PROCESS_TEST_EXPECT_ERROR";
    const STDERR_MARKER: &str = "mesh test child diagnostic";

    #[derive(MeshPayload)]
    struct ChildDetails {
        pid: u32,
        args: Vec<String>,
        value: Option<String>,
        invitation_cleared: bool,
        #[cfg(target_os = "linux")]
        namespace_ids: Vec<String>,
    }

    #[cfg(target_os = "linux")]
    fn namespace_ids() -> Vec<String> {
        ["user", "mnt", "ipc", "net"]
            .into_iter()
            .map(|name| {
                std::fs::read_link(format!("/proc/self/ns/{name}"))
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    #[derive(MeshPayload)]
    enum ChildRequest {
        Echo(Rpc<String, String>),
        WaitForCrash(mesh::OneshotSender<()>),
        RoundTrip(Rpc<(u64, Vec<u8>), (u64, Vec<u8>)>),
        Forward(Rpc<(mesh::Sender<ChildRequest>, u64, Vec<u8>), (u64, Vec<u8>)>),
        Delayed(Rpc<(mesh::OneshotSender<()>, OneshotReceiver<()>, String), String>),
        Stop(mesh::OneshotSender<()>),
    }

    type ChildInit = (
        mesh::OneshotSender<ChildDetails>,
        mesh::Receiver<ChildRequest>,
    );

    struct TestHost {
        pid: i32,
        details: ChildDetails,
        requests: mesh::Sender<ChildRequest>,
    }

    // Launch only this module's child entry point, not the surrounding test suite.
    fn child_config(name: &str) -> ProcessConfig {
        ProcessConfig::new(name).args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
    }

    // Wait for the worker's handshake so assertions never race process startup.
    async fn launch(mesh: &Mesh, config: ProcessConfig) -> TestHost {
        let (started, ready) = mesh::oneshot();
        let (requests, child_requests) = mesh::channel();
        let pid = mesh
            .launch_host(config, (started, child_requests))
            .await
            .unwrap();
        TestHost {
            pid,
            details: ready.await.unwrap(),
            requests,
        }
    }

    // Echo through the worker's public mesh channel.
    async fn echo(host: &TestHost, value: &str) -> String {
        host.requests
            .call(ChildRequest::Echo, value.to_owned())
            .await
            .unwrap()
    }

    // Test: Run the host entry without an invitation; subprocess callers also use this entry.
    // Expected: No worker runs without an invitation, and invited workers exchange real mesh RPCs.
    #[test]
    fn host_entry_without_invitation_does_not_run_worker() {
        let called = std::cell::Cell::new(false);
        let result = try_run_mesh_host("unit-mesh", async |(started, mut requests): ChildInit| {
            called.set(true);
            started.send(ChildDetails {
                pid: std::process::id(),
                args: std::env::args().skip(1).collect(),
                value: std::env::var(VALUE_ENV).ok(),
                invitation_cleared: std::env::var_os(INVITATION_ENV_NAME).is_none(),
                #[cfg(target_os = "linux")]
                namespace_ids: namespace_ids(),
            });
            eprintln!("{STDERR_MARKER}");
            while let Some(request) = requests.next().await {
                match request {
                    ChildRequest::Echo(request) => request.handle(async |value| value).await,
                    ChildRequest::WaitForCrash(ready) => {
                        ready.send(());
                        std::future::pending::<()>().await;
                    }
                    ChildRequest::RoundTrip(request) => request.handle_sync(|value| value),
                    ChildRequest::Forward(request) => {
                        request
                            .handle(async |(peer, id, bytes)| {
                                peer.call(ChildRequest::RoundTrip, (id, bytes))
                                    .await
                                    .unwrap()
                            })
                            .await;
                    }
                    ChildRequest::Delayed(request) => {
                        let ((ready, release, value), response) = request.split();
                        ready.send(());
                        release.await.unwrap();
                        response.complete(value);
                    }
                    ChildRequest::Stop(ready) => {
                        ready.send(());
                        break;
                    }
                }
            }
            Ok(())
        });

        if let Ok(expected) = std::env::var(ERROR_ENV) {
            let error = result.unwrap_err();
            assert!(
                error.chain().any(|e| e.to_string() == expected),
                "{error:#}"
            );
            assert!(!called.get());
            assert!(std::env::var_os(INVITATION_ENV_NAME).is_none());
        } else {
            result.unwrap();
            assert!(!called.get(), "an uninvited worker must not be called");
        }
    }

    // Test: Provide malformed invitations in isolated child-process environments.
    // Expected: Base64 and protobuf errors retain context, clear the secret, and never run a worker.
    #[test]
    fn malformed_invitations_are_rejected_before_starting_a_worker() {
        for (invitation, expected) in [
            ("%%%", "failed to base64 decode invitation"),
            ("/w==", "failed to protobuf decode invitation"),
        ] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
                .env(INVITATION_ENV_NAME, invitation)
                .env(ERROR_ENV, expected)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        }
    }

    // Test: Launch a worker using the current executable, extra environment, and redirected stderr.
    // Expected: The reported PID and arguments match the launch; RPCs and clean shutdown succeed.
    #[async_test]
    async fn launched_worker_receives_configuration_and_exchanges_messages() {
        let mesh = Mesh::new("worker-lifecycle".into()).unwrap();
        let log = tempfile::NamedTempFile::new().unwrap();
        let host = launch(
            &mesh,
            child_config("configured-worker")
                .env([(OsString::from(VALUE_ENV), OsString::from("configured"))])
                .stderr(Some(log.reopen().unwrap())),
        )
        .await;

        assert_eq!(host.pid as u32, host.details.pid);
        assert_ne!(host.details.pid, std::process::id());
        assert_eq!(host.details.value.as_deref(), Some("configured"));
        assert!(host.details.invitation_cleared);
        assert_eq!(
            host.details.args,
            [
                "--exact",
                CHILD_TEST,
                "--nocapture",
                "--test-threads=1",
                "configured-worker",
            ]
        );
        assert_eq!(echo(&host, "first message").await, "first message");
        assert_eq!(echo(&host, "second message").await, "second message");
        drop(host);
        mesh.shutdown().await;
        assert!(
            std::fs::read_to_string(log.path())
                .unwrap()
                .contains(STDERR_MARKER)
        );
    }

    // Test: Launch an explicit executable with no appended worker argument.
    // Expected: The environment and argument opt-out reach the child.
    #[async_test]
    async fn explicit_executable_configuration_reaches_the_child() {
        let mesh = Mesh::new("explicit-executable".into()).unwrap();
        let host = launch(
            &mesh,
            ProcessConfig::new("explicit-worker")
                .process_name(std::env::current_exe().unwrap())
                .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
                .env([(OsString::from(VALUE_ENV), OsString::from("configured"))])
                .skip_worker_arg(true),
        )
        .await;
        assert_eq!(host.details.value.as_deref(), Some("configured"));
        assert_eq!(
            host.details.args,
            ["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"]
        );
        assert_eq!(echo(&host, "explicit echo").await, "explicit echo");
        drop(host);
        mesh.shutdown().await;
    }

    #[cfg(target_os = "linux")]
    #[async_test]
    #[ignore = "requires user namespaces and UID/GID mapping permitted by host policy"]
    async fn sandbox_launch_creates_private_namespaces() {
        let mesh = Mesh::new("sandbox-lifecycle".into()).unwrap();
        let host = launch(
            &mesh,
            ProcessConfig::new_with_sandbox("sandbox-worker", sandbox::Profile::deny_all().build())
                .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"]),
        )
        .await;
        for (parent, child) in namespace_ids().iter().zip(&host.details.namespace_ids) {
            assert_ne!(parent, child);
        }
        assert_eq!(echo(&host, "sandbox echo").await, "sandbox echo");
        drop(host);
        mesh.shutdown().await;
    }

    // Test: Fail to launch an executable, then launch a valid worker on the same mesh.
    // Expected: The original OS error remains available and a failed launch does not poison the mesh.
    #[async_test]
    async fn failed_launch_retains_context_and_allows_retry() {
        let mesh = Mesh::new("failed-launch".into()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let error = mesh
            .launch_host(
                ProcessConfig::new("missing").process_name(dir.path().join("no-executable")),
                (),
            )
            .await
            .unwrap_err();
        assert!(
            error
                .chain()
                .any(|e| e.to_string() == "failed to launch mesh process"),
            "{error:#}"
        );
        assert!(error.chain().any(|e| {
            e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        }));
        let host = launch(&mesh, child_config("retry-worker")).await;
        assert_eq!(echo(&host, "retry").await, "retry");
        drop(host);
        mesh.shutdown().await;
    }

    // Test: Send a crash request to a live worker while its application channel remains open.
    // Expected: The worker panics and closes that channel; the parent can shut down cleanly.
    #[async_test]
    async fn crash_request_terminates_only_the_target_worker() {
        let mesh = Mesh::new("crash-lifecycle".into()).unwrap();
        let log = tempfile::NamedTempFile::new().unwrap();
        let crashed = launch(
            &mesh,
            child_config("crash-worker").stderr(Some(log.reopen().unwrap())),
        )
        .await;
        let survivor = launch(&mesh, child_config("surviving-worker")).await;
        let (ready, waiting) = mesh::oneshot();
        crashed.requests.send(ChildRequest::WaitForCrash(ready));
        waiting.await.unwrap();
        mesh.crash(crashed.pid);
        assert!(
            crashed
                .requests
                .call(ChildRequest::Echo, String::from("after crash"))
                .await
                .is_err()
        );
        assert_eq!(echo(&survivor, "still alive").await, "still alive");
        mesh.crash(-1);
        drop(crashed);
        drop(survivor);
        mesh.shutdown().await;
        assert!(
            std::fs::read_to_string(log.path())
                .unwrap()
                .contains("explicit panic request")
        );
    }

    // Test: Listen on a regular file and connect to a missing endpoint.
    // Expected: Both operations report their failure context and the existing file is unchanged.
    #[async_test]
    async fn invalid_endpoints_report_errors_without_removing_regular_files(driver: DefaultDriver) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not-a-socket");
        std::fs::write(&path, "preserve this file").unwrap();
        let mesh = Mesh::new("invalid-endpoints".into()).unwrap();
        let error = mesh.listen::<String>(&path).await.err().unwrap();
        assert!(
            error
                .chain()
                .any(|e| e.to_string() == "failed to bind mesh listener"),
            "{error:#}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "preserve this file"
        );
        let error = connect::<String>(driver, &dir.path().join("missing"))
            .await
            .err()
            .unwrap();
        assert!(
            error
                .chain()
                .any(|e| e.to_string() == "failed to connect to mesh listener"),
            "{error:#}"
        );
        mesh.shutdown().await;
    }

    // Test: Reuse a stale Unix socket for a listener with two independent clients.
    // Expected: Binding succeeds, each client's ordering is preserved, and one disconnect is isolated.
    #[cfg(unix)]
    #[async_test]
    async fn stale_socket_is_replaced_and_clients_remain_independent(driver: DefaultDriver) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stale.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let mesh = Mesh::new("stale-socket".into()).unwrap();
        let mut listener = mesh.listen::<String>(&path).await.unwrap();
        let (a, connection_a) = connect::<String>(driver.clone(), &path).await.unwrap();
        let (b, connection_b) = connect::<String>(driver, &path).await.unwrap();
        for i in 0..2 {
            a.send(format!("a{i}"));
            b.send(format!("b{i}"));
        }
        let mut messages = Vec::new();
        for _ in 0..4 {
            messages.push(listener.next().await.unwrap());
        }
        for prefix in ['a', 'b'] {
            assert_eq!(
                messages
                    .iter()
                    .filter(|s| s.starts_with(prefix))
                    .cloned()
                    .collect::<Vec<_>>(),
                [format!("{prefix}0"), format!("{prefix}1")]
            );
        }
        drop(a);
        connection_a.shutdown().await;
        b.send("b2".to_owned());
        assert_eq!(listener.next().await.as_deref(), Some("b2"));
        drop(b);
        connection_b.shutdown().await;
        drop(listener);
        mesh.shutdown().await;
    }

    // Test: Gracefully shut down a connected client immediately after queuing messages.
    // Expected: Every queued message reaches the listener in order while shutdown
    //       and reception complete without keeping the sender alive.
    #[async_test]
    async fn graceful_client_shutdown_delivers_queued_messages(driver: DefaultDriver) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("drain.sock");
        let mesh = Mesh::new("drain-client".into()).unwrap();
        let mut listener = mesh.listen::<u32>(&path).await.unwrap();
        let (sender, connection) = connect::<u32>(driver, &path).await.unwrap();

        // Establish the server's return bridge before shutdown, including on ALPC.
        sender.send(0);
        assert_eq!(listener.next().await, Some(0));
        for value in 1..=16 {
            sender.send(value);
        }
        drop(sender);
        let (_, received) = futures::join!(connection.shutdown(), async {
            let mut received = Vec::new();
            for _ in 1..=16 {
                received.push(listener.next().await.unwrap());
            }
            received
        });
        assert_eq!(received, (1..=16).collect::<Vec<_>>());
        drop(listener);
        mesh.shutdown().await;
    }

    // Test: Transfer a peer's request sender into another worker and queue two
    //       correlated, multi-page byte payloads before dropping local ownership.
    // Expected: Both replies preserve every byte and their request IDs after the
    //       parent's buffers are overwritten and its peer handle is dropped.
    #[async_test]
    async fn delegated_peer_channel_preserves_owned_payloads_and_correlation() {
        let mesh = Mesh::new("delegated-peer".into()).unwrap();
        let relay = launch(&mesh, child_config("relay")).await;
        let peer = launch(&mesh, child_config("peer")).await;
        let mut first: Vec<u8> = (0..8193).map(|i| (i * 37 + 11) as u8).collect();
        let mut second: Vec<u8> = (0..4097).map(|i| (i * 19 + 7) as u8).collect();
        let first_reply = relay.requests.call(
            ChildRequest::Forward,
            (peer.requests.clone(), 0x1_0000_0001, first.clone()),
        );
        let second_reply = relay.requests.call(
            ChildRequest::Forward,
            (peer.requests.clone(), 0xffff_ffff_0000_0002, second.clone()),
        );
        first.fill(0);
        second.fill(0);
        drop(peer);
        let (first_reply, second_reply) = futures::join!(first_reply, second_reply);
        assert_eq!(
            first_reply.unwrap(),
            (
                0x1_0000_0001,
                (0..8193).map(|i| (i * 37 + 11) as u8).collect::<Vec<_>>(),
            )
        );
        assert_eq!(
            second_reply.unwrap(),
            (
                0xffff_ffff_0000_0002,
                (0..4097).map(|i| (i * 19 + 7) as u8).collect::<Vec<_>>(),
            )
        );
        assert_eq!(
            echo(&relay, "relay remains usable").await,
            "relay remains usable"
        );
        drop(relay);
        mesh.shutdown().await;
    }

    // Test: Drop the reply receiver after a worker accepts a delayed request,
    //       then release that request and send another RPC on the same channel.
    // Expected: Completing an abandoned response does not poison the worker or
    //       another peer; subsequent replies retain their own payloads.
    #[async_test]
    async fn canceled_rpc_reply_does_not_block_worker_or_peer_progress() {
        let mesh = Mesh::new("canceled-reply".into()).unwrap();
        let worker = launch(&mesh, child_config("delayed-worker")).await;
        let peer = launch(&mesh, child_config("independent-peer")).await;
        let (accepted, ready) = mesh::oneshot();
        let (release, released) = mesh::oneshot();
        let abandoned = worker.requests.call(
            ChildRequest::Delayed,
            (accepted, released, "abandoned response".to_owned()),
        );
        ready.await.unwrap();
        drop(abandoned);
        assert_eq!(echo(&peer, "peer progresses").await, "peer progresses");
        release.send(());
        assert_eq!(
            echo(&worker, "after cancellation").await,
            "after cancellation"
        );
        drop(worker);
        drop(peer);
        mesh.shutdown().await;
    }

    // Test: Let a worker finish its application while the parent retains its
    //       request sender, then use a survivor and launch a replacement.
    // Expected: The exited worker's RPCs fail, while the other worker and a new
    //       worker continue exchanging messages and the mesh shuts down cleanly.
    #[async_test]
    async fn worker_exit_closes_only_its_channel_and_allows_replacement() {
        let mesh = Mesh::new("worker-exit".into()).unwrap();
        let exiting = launch(&mesh, child_config("exiting-worker")).await;
        let survivor = launch(&mesh, child_config("survivor")).await;
        let (stop, stopped) = mesh::oneshot();
        exiting.requests.send(ChildRequest::Stop(stop));
        stopped.await.unwrap();
        assert!(
            exiting
                .requests
                .call(ChildRequest::Echo, "after exit".to_owned())
                .await
                .is_err()
        );
        assert_eq!(echo(&survivor, "survivor reply").await, "survivor reply");
        let replacement = launch(&mesh, child_config("replacement")).await;
        assert_eq!(
            echo(&replacement, "replacement reply").await,
            "replacement reply"
        );
        drop(exiting);
        drop(survivor);
        drop(replacement);
        mesh.shutdown().await;
    }
}

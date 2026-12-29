// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Launching `openvmm.exe`: log and runtime directories, the process, and
//! its switch ports, up to the point where the actor takes ownership.

use super::WORKER_EXIT_WAIT;
use super::actor::ActorInit;
use super::actor::VM_FAILED_EXIT_CODE;
use super::endpoint::MAX_AF_UNIX_PATH_BYTES;
use super::endpoint::RpcEndpoint;
use crate::config::ConfigError;
use crate::config::SerialPipeMode;
use crate::config::SerialPipeRole;
use crate::config::SerialPipeRoles;
use crate::config::WorkerConfig;
use crate::runtime::start_vm_driver;
use crate::trace::VmTrace;
use crate::win32;
use guid::Guid;
use openvmm_ttrpc_vmservice as vmservice;
use pal::windows::Process;
use pal::windows::job::Job;
use pal_async::DefaultDriver;
use pal_async::wait::PolledWait;
use std::ffi::OsStr;
use std::io;
use std::os::windows::io::AsHandle as _;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;
use windows_sys::core::HRESULT;

/// Why [`OpenVmmWorker::spawn`](super::OpenVmmWorker::spawn) could not start a worker.
#[derive(Debug, Error)]
pub enum LaunchError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("CSPRNG failed generating IPC nonce")]
    Nonce(#[source] getrandom::Error),
    #[error("logDirectory must not be a reparse point")]
    LogDirectoryReparsePoint(#[source] io::Error),
    #[error("failed to create log directory '{}'", .path.display())]
    CreateLogDirectory {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to apply protected DACL to log directory '{}'", .path.display())]
    LogDirectoryDacl {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to read SID from workerProcessToken")]
    WorkerTokenSid(#[source] io::Error),
    #[error("run root must not be a reparse point")]
    RunRootReparsePoint(#[source] io::Error),
    #[error("failed to create runtime root directory '{}'", .path.display())]
    CreateRunRoot {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to create protected runtime directory '{}'", .path.display())]
    CreateRuntimeDirectory {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("socket path is not valid UTF-8")]
    SocketPathNotUtf8,
    #[error(
        "AF_UNIX socket path length ({0}) exceeds Win32 SUN_LEN limit ({max}); use a shorter logDirectory",
        max = MAX_AF_UNIX_PATH_BYTES
    )]
    SocketPathTooLong(usize),
    #[error("worker log file must not be a reparse point")]
    LogFileReparsePoint(#[source] io::Error),
    #[error("failed to start VM IOCP thread")]
    StartDriver(#[source] io::Error),
    #[error("failed to create worker stderr log '{}'", .path.display())]
    CreateStderrLog {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("'{}' is not a trusted openvmm.exe image", .path.display())]
    UntrustedWorkerImage {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to launch '{}'", .path.display())]
    Spawn {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("DuplicateHandle failed for newly spawned worker process")]
    DuplicateProcess(#[source] io::Error),
    #[error("failed to register async process wait for openvmm.exe")]
    ProcessWait(#[source] io::Error),
    #[error("DuplicateHandle failed for worker job")]
    DuplicateJob(#[source] io::Error),
    #[error("failed to create VMSwitch DIO port switch={switch} port={port} for nic[{index}]")]
    SwitchPort {
        switch: Guid,
        port: Guid,
        index: usize,
        #[source]
        source: io::Error,
    },
    #[error("failed to probe {port} named pipe '{}'", .path.display())]
    SerialPipeProbe {
        port: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl LaunchError {
    /// Returns the HRESULT reported to the host.
    pub fn hr(&self) -> HRESULT {
        win32::hr_from_error(self)
    }
}

/// Resolves how `openvmm.exe` opens one COM port's pipe. `port` names the
/// port in errors.
pub(super) fn resolve_serial_pipe_role(
    mode: SerialPipeMode,
    port: &'static str,
    pipe_path: Option<&Path>,
) -> Result<SerialPipeRole, LaunchError> {
    let Some(path) = pipe_path else {
        return Ok(SerialPipeRole::Server);
    };
    match mode {
        SerialPipeMode::ServerOnly => Ok(SerialPipeRole::Server),
        SerialPipeMode::ClientOnly => Ok(SerialPipeRole::Client),
        // TODO: confirm that the existing pipe server is trusted before
        // choosing client mode. A busy or access-denied probe shows only that
        // some process owns the name; an untrusted local process could have
        // claimed it first.
        SerialPipeMode::Auto => match win32::named_pipe_exists(path) {
            Ok(true) => Ok(SerialPipeRole::Client),
            Ok(false) => Ok(SerialPipeRole::Server),
            Err(source) => Err(LaunchError::SerialPipeProbe {
                port,
                path: path.to_owned(),
                source,
            }),
        },
    }
}

/// Returns 16 random bytes as 32 lowercase hexadecimal characters.
pub(super) fn generate_nonce_hex() -> Result<String, LaunchError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(LaunchError::Nonce)?;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// Owns a per-VM `run\<nonce>` directory and its RPC endpoint, and removes
/// both when dropped. The launch holds it until the worker actor takes it
/// over; the actor drops it after `openvmm.exe` has exited.
pub(super) struct RuntimeDirGuard {
    endpoint: RpcEndpoint,
    /// `None` for test connections, which have no runtime directory.
    dir: Option<PathBuf>,
    trace: Arc<VmTrace>,
}

impl RuntimeDirGuard {
    /// Creates `runtime_dir` with a protected DACL and returns a guard that
    /// removes it and `endpoint`.
    fn create(
        runtime_dir: &Path,
        endpoint: RpcEndpoint,
        vm_sid: Option<&str>,
        trace: Arc<VmTrace>,
    ) -> Result<Self, LaunchError> {
        win32::create_protected_directory(runtime_dir, vm_sid).map_err(|source| {
            LaunchError::CreateRuntimeDirectory {
                path: runtime_dir.to_owned(),
                source,
            }
        })?;
        Ok(Self {
            endpoint,
            dir: Some(runtime_dir.to_owned()),
            trace,
        })
    }

    /// Returns a guard for an endpoint that has no runtime directory.
    #[cfg(test)]
    pub(super) fn endpoint_only(endpoint: RpcEndpoint, trace: Arc<VmTrace>) -> Self {
        Self {
            endpoint,
            dir: None,
            trace,
        }
    }

    /// Returns the RPC endpoint `openvmm.exe` listens on.
    pub(super) fn endpoint(&self) -> &RpcEndpoint {
        &self.endpoint
    }
}

impl Drop for RuntimeDirGuard {
    fn drop(&mut self) {
        self.endpoint.remove();
        if let Some(dir) = &self.dir {
            // Nothing else removes old runtime directories, so a failure here
            // leaves one behind. It fails if a process still has the directory
            // open, for example as its current directory.
            if let Err(err) = std::fs::remove_dir(dir) {
                self.trace.warn(format_args!(
                    "failed to remove runtime directory '{}': {err}",
                    dir.display()
                ));
            }
        }
    }
}

/// Kills `openvmm.exe` unless it is disarmed first.
///
/// Created as soon as the process is spawned and moved, through the launch,
/// into the worker actor. The actor's `cleanup` disarms it after stopping the
/// child. It fires when a launch step fails, or when the actor is dropped
/// without running `cleanup`, as after a panic that `spawn_contained` caught.
///
/// Closing the job handle is not enough: `OpenVmmWorker` and the host can hold
/// duplicates of it, so `KILL_ON_JOB_CLOSE` would not fire. The guard instead
/// terminates the job and waits, bounded, for its processes to exit. That
/// keeps the switch ports and runtime directory, which owners drop after this
/// guard, in place until `openvmm.exe` has exited.
pub(super) struct ChildKillGuard {
    job: Option<Job>,
    trace: Arc<VmTrace>,
}

impl ChildKillGuard {
    pub(super) fn new(job: Option<Job>, trace: Arc<VmTrace>) -> Self {
        Self { job, trace }
    }

    /// Returns the guarded job, if it is still armed.
    fn job(&self) -> Option<&Job> {
        self.job.as_ref()
    }

    /// Returns the job without terminating it, once the child has been
    /// stopped.
    pub(super) fn disarm(&mut self) -> Option<Job> {
        self.job.take()
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let Some(job) = self.job.take() else {
            return;
        };
        self.trace
            .error("worker ended without cleanup; terminating openvmm.exe");
        match job.terminate(VM_FAILED_EXIT_CODE) {
            Ok(termination) => {
                match win32::wait_signaled(termination.as_handle(), WORKER_EXIT_WAIT) {
                    Ok(true) => {}
                    Ok(false) => self
                        .trace
                        .error("openvmm.exe did not exit after its job was terminated"),
                    Err(err) => self.trace.error(format_args!(
                        "waiting for the worker job to terminate failed: {err}"
                    )),
                }
            }
            Err(err) => self
                .trace
                .error(format_args!("failed to terminate the worker job: {err}")),
        }
    }
}

/// Owns a launched child's resources until the actor takes them over. If the
/// launch fails first, dropping it releases them in field order: the child is
/// terminated and waited for, then the switch ports are released, then the
/// runtime directory, which is the child's current directory, is removed.
struct ChildInitGuard {
    job: ChildKillGuard,
    switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    dir_guard: RuntimeDirGuard,
}

impl ChildInitGuard {
    /// Creates a VMSwitch DIO port for each NIC. The guard releases them if
    /// the launch fails.
    fn create_switch_ports(&mut self, config: &WorkerConfig) -> Result<(), LaunchError> {
        for (index, nic) in config.nics.iter().enumerate() {
            let port = vmswitch::kernel::SwitchPort::new(&vmswitch::kernel::SwitchPortId {
                switch: nic.switch_id,
                port: nic.port_id,
            })
            .map_err(|source| LaunchError::SwitchPort {
                switch: nic.switch_id,
                port: nic.port_id,
                index,
                source,
            })?;
            config.trace.info(format_args!(
                "  Created VMSwitch DIO port for nic[{index}]: switch={} port={}",
                nic.switch_id, nic.port_id
            ));
            self.switch_ports.push(port);
        }
        Ok(())
    }
}

/// The runtime directory, endpoint, and log path for one launch.
pub(super) struct WorkerLaunchPaths {
    vm_sid: Option<String>,
    log_suffix: String,
    runtime_dir: PathBuf,
    worker_log_path: PathBuf,
    dir_guard: RuntimeDirGuard,
}

/// The worker log path and its name suffix for one launch.
pub(super) struct WorkerLogPaths {
    pub(super) log_suffix: String,
    pub(super) worker_log_path: PathBuf,
}

/// A launched `openvmm.exe` and the IOCP driver that waits on it.
pub(super) struct SpawnedWorker {
    process_id: u32,
    process_handle: OwnedHandle,
    job: ChildKillGuard,
    process_wait: PolledWait<Process>,
    driver: DefaultDriver,
}

/// Inputs for starting the actor for a launched worker.
pub(super) struct ActorStart {
    pub(super) process_id: u32,
    pub(super) process_handle: OwnedHandle,
    pub(super) job_handle: Option<OwnedHandle>,
    pub(super) driver: DefaultDriver,
    pub(super) init: ActorInit,
    pub(super) log_suffix: String,
}

/// Creates the log directory. With a worker token, also protects its DACL and
/// returns the token's user SID.
pub(super) fn prepare_log_directory(config: &WorkerConfig) -> Result<Option<String>, LaunchError> {
    win32::reject_reparse_point(&config.log_directory)
        .map_err(LaunchError::LogDirectoryReparsePoint)?;
    std::fs::create_dir_all(&config.log_directory).map_err(|source| {
        LaunchError::CreateLogDirectory {
            path: config.log_directory.clone(),
            source,
        }
    })?;

    // TODO: apply the protected DACL even without a worker token. Until then
    // the directory keeps the ACL inherited from its parent, so the
    // check-then-use guard in `win32::reject_reparse_point` is not protected.
    if config.worker_process_token.is_none() {
        return Ok(None);
    }

    win32::set_protected_directory_dacl(&config.log_directory, None).map_err(|source| {
        LaunchError::LogDirectoryDacl {
            path: config.log_directory.clone(),
            source,
        }
    })?;
    config
        .worker_process_token
        .as_ref()
        .map(|token| win32::get_token_user_sid_string(token.as_handle()))
        .transpose()
        .map_err(LaunchError::WorkerTokenSid)
}

fn ensure_runtime_root(log_directory: &Path) -> Result<PathBuf, LaunchError> {
    let run_root = log_directory.join("run");
    win32::reject_reparse_point(&run_root).map_err(LaunchError::RunRootReparsePoint)?;
    std::fs::create_dir_all(&run_root).map_err(|source| LaunchError::CreateRunRoot {
        path: run_root.clone(),
        source,
    })?;
    Ok(run_root)
}

impl WorkerLogPaths {
    /// Names the worker log after the VM ID and run nonce.
    ///
    /// Each launch gets its own worker log, so a relaunch, even from a
    /// reloaded DLL, does not overwrite an earlier run's log.
    pub(super) fn new(log_directory: &Path, vm_id: &str, run_nonce: &str) -> Self {
        let log_suffix = format!("{vm_id}-{run_nonce}");
        Self {
            worker_log_path: log_directory.join(format!("openvmm-{log_suffix}.log")),
            log_suffix,
        }
    }
}

impl WorkerLaunchPaths {
    /// Creates the per-launch runtime directory and chooses the RPC endpoint
    /// and worker log paths.
    pub(super) fn new(config: &WorkerConfig, vm_sid: Option<String>) -> Result<Self, LaunchError> {
        let run_nonce = generate_nonce_hex()?;
        let logs = WorkerLogPaths::new(&config.log_directory, &config.trace.vm_id, &run_nonce);
        let run_root = ensure_runtime_root(&config.log_directory)?;
        let runtime_dir = run_root.join(&run_nonce);
        let endpoint = RpcEndpoint::new(&runtime_dir)?;
        let dir_guard = RuntimeDirGuard::create(
            &runtime_dir,
            endpoint,
            vm_sid.as_deref(),
            config.trace.clone(),
        )?;

        win32::reject_reparse_point(&logs.worker_log_path)
            .map_err(LaunchError::LogFileReparsePoint)?;

        Ok(Self {
            vm_sid,
            log_suffix: logs.log_suffix,
            runtime_dir,
            worker_log_path: logs.worker_log_path,
            dir_guard,
        })
    }

    /// Traces the launch configuration and paths.
    pub(super) fn log_summary(&self, config: &WorkerConfig) {
        self.log_identity(config);
        log_launch_resources(config);
        config
            .trace
            .info(format_args!("  SocketPath={}", self.dir_guard.endpoint()));
    }

    fn log_identity(&self, config: &WorkerConfig) {
        let trace = &config.trace;
        trace.info("CreateWorker: starting OpenVMM worker");
        trace.info(format_args!(
            "  OpenVmmPath={}",
            config.openvmm_path.display()
        ));
        trace.info(format_args!(
            "  FirmwarePath={}",
            config.firmware_path.display()
        ));
        if let Some(sid) = &self.vm_sid {
            trace.info(format_args!("  WorkerTokenSid={sid}"));
        }
        if let Some(com1) = &config.com1_pipe_path {
            trace.info(format_args!("  Com1PipePath={}", com1.display()));
        }
        if let Some(com2) = &config.com2_pipe_path {
            trace.info(format_args!("  Com2PipePath={}", com2.display()));
        }
    }
}

fn log_nic_launch_details(config: &WorkerConfig) {
    for (index, nic) in config.nics.iter().enumerate() {
        config.trace.info(format_args!(
            "  Nic[{index}]=id:{} mac:{} switch:{} port:{}",
            nic.nic_id, nic.mac_address, nic.switch_id, nic.port_id
        ));
    }
}

fn log_disk_details(config: &WorkerConfig) {
    for disk in &config.scsi_disks {
        config.trace.info(format_args!(
            "  ScsiDisk[{}:{}]={} (read_only={})",
            disk.controller,
            disk.lun,
            disk.host_path.display(),
            disk.read_only
        ));
    }
}

fn log_launch_resources(config: &WorkerConfig) {
    config.trace.info(format_args!(
        "  MemoryMB={} VCPUs={} SecureBoot={} Template={:?} StopOnReset={} \
         DiskCount={} NicCount={}",
        config.memory_mb,
        config.processor_count,
        config.secure_boot_enabled,
        config.secure_boot_template,
        config.stop_on_reset,
        config.scsi_disks.len(),
        config.nics.len()
    ));
    log_disk_details(config);
    log_nic_launch_details(config);
}

fn launch_worker_child(
    config: &WorkerConfig,
    paths: &WorkerLaunchPaths,
) -> Result<win32::SpawnedProcess, LaunchError> {
    let rpc_arg = paths.dir_guard.endpoint().rpc_arg();
    if win32::unsigned_worker_allowed() {
        config.trace.warn(format_args!(
            "{} is set: launching {} without signing checks",
            win32::ALLOW_UNSIGNED_WORKER_ENV,
            config.openvmm_path.display()
        ));
    }
    // Held until the spawn completes, so the checked image cannot change.
    let image = win32::open_worker_image(&config.openvmm_path).map_err(|source| {
        LaunchError::UntrustedWorkerImage {
            path: config.openvmm_path.clone(),
            source,
        }
    })?;
    let stderr_log = win32::create_worker_stderr_log(&paths.worker_log_path).map_err(|source| {
        LaunchError::CreateStderrLog {
            path: paths.worker_log_path.clone(),
            source,
        }
    })?;
    let spawned = win32::spawn_worker_process(
        &config.openvmm_path,
        &[OsStr::new("--rpc"), OsStr::new(&rpc_arg)],
        &paths.runtime_dir,
        config
            .worker_process_token
            .as_ref()
            .map(|token| token.as_handle()),
        stderr_log.as_handle(),
    )
    .map_err(|source| LaunchError::Spawn {
        path: config.openvmm_path.clone(),
        source,
    })?;
    drop(stderr_log);
    drop(image);
    Ok(spawned)
}

impl SpawnedWorker {
    /// Starts the VM's IOCP thread and launches `openvmm.exe` in its job.
    pub(super) fn launch(
        config: &WorkerConfig,
        paths: &WorkerLaunchPaths,
    ) -> Result<Self, LaunchError> {
        let driver = start_vm_driver(config.trace.clone()).map_err(LaunchError::StartDriver)?;
        let win32::SpawnedProcess {
            process_handle: spawned_process,
            process_id,
            job_handle,
        } = launch_worker_child(config, paths)?;
        // Kills the child if any later launch step fails.
        let job = ChildKillGuard::new(Some(job_handle), config.trace.clone());
        let process_handle = win32::duplicate_handle_owned(spawned_process.as_handle())
            .map_err(LaunchError::DuplicateProcess)?;
        config
            .trace
            .info(format_args!("Launched openvmm.exe PID={process_id}"));
        let process_wait = PolledWait::new(&driver, Process::from(spawned_process))
            .map_err(LaunchError::ProcessWait)?;
        Ok(Self {
            process_id,
            process_handle,
            job,
            process_wait,
            driver,
        })
    }
}

/// Resolves the serial pipe roles and builds the `CreateVM` request. Called
/// before `openvmm.exe` is launched, so that a failure here starts no process.
pub(super) fn build_vm_create_request(
    config: &WorkerConfig,
) -> Result<vmservice::CreateVmRequest, LaunchError> {
    let mode = config.serial_pipe_mode;
    let roles = SerialPipeRoles {
        com1: resolve_serial_pipe_role(mode, "COM1", config.com1_pipe_path.as_deref())?,
        com2: resolve_serial_pipe_role(mode, "COM2", config.com2_pipe_path.as_deref())?,
    };
    if config.com1_pipe_path.is_some() || config.com2_pipe_path.is_some() {
        config.trace.info(format_args!(
            "  SerialPipeMode={mode:?} -> COM1 {:?}, COM2 {:?}",
            roles.com1, roles.com2,
        ));
    }
    Ok(config.to_create_vm_request(roles)?)
}

impl ActorStart {
    /// Creates the VMSwitch ports and gathers everything the actor needs.
    pub(super) fn new(
        config: &WorkerConfig,
        paths: WorkerLaunchPaths,
        spawned: SpawnedWorker,
        create_req: vmservice::CreateVmRequest,
    ) -> Result<Self, LaunchError> {
        let mut init_guard = ChildInitGuard {
            job: spawned.job,
            switch_ports: Vec::with_capacity(config.nics.len()),
            dir_guard: paths.dir_guard,
        };
        // The host can hold the job independently of the adapter to keep the
        // worker contained, so fail the launch if the job cannot be duplicated.
        let host_job_handle = init_guard
            .job
            .job()
            .map(|job| win32::duplicate_handle_owned(job.as_handle()))
            .transpose()
            .map_err(LaunchError::DuplicateJob)?;
        init_guard.create_switch_ports(config)?;
        let ChildInitGuard {
            job,
            switch_ports,
            dir_guard: runtime,
        } = init_guard;

        Ok(Self {
            process_id: spawned.process_id,
            process_handle: spawned.process_handle,
            job_handle: host_job_handle,
            init: ActorInit {
                process_wait: Some(spawned.process_wait),
                job,
                switch_ports,
                create_req: Some(create_req),
                trace: config.trace.clone(),
                runtime,
            },
            driver: spawned.driver,
            log_suffix: paths.log_suffix,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::tests::test_trace;
    use test_with_tracing::test;

    // Test: A launch fails after `openvmm.exe` started, so the init guard is
    // dropped. The child runs in the runtime directory, and another handle to
    // its job is open, as the host can hold one.
    // Expected: By the time the drop returns, the child has exited and the
    // runtime directory has been removed. Windows does not delete a directory
    // that is still a process's current directory.
    #[test]
    fn failed_launch_kills_child_before_removing_runtime_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let trace = test_trace("init-guard");
        let runtime_dir = tmp.path().join("run");
        let endpoint = RpcEndpoint::new(&runtime_dir).expect("endpoint");
        let dir_guard = RuntimeDirGuard::create(&runtime_dir, endpoint, None, trace.clone())
            .expect("create runtime directory");

        let system_root = std::env::var_os("SystemRoot").expect("SystemRoot is set");
        let ping = PathBuf::from(system_root).join("System32").join("ping.exe");
        let args = ["-n", "120", "127.0.0.1"].map(OsStr::new);
        let log = win32::create_worker_stderr_log(&tmp.path().join("child-stderr.log"))
            .expect("create stderr log");
        let child = win32::spawn_worker_process(&ping, &args, &runtime_dir, None, log.as_handle())
            .expect("spawn child");
        drop(log);
        let _host_job =
            win32::duplicate_handle_owned(child.job_handle.as_handle()).expect("duplicate job");

        drop(ChildInitGuard {
            job: ChildKillGuard::new(Some(child.job_handle), trace),
            switch_ports: Vec::new(),
            dir_guard,
        });

        assert!(win32::is_signaled(child.process_handle.as_handle()).expect("query child"));
        assert!(!runtime_dir.exists(), "runtime directory was left behind");
    }
}

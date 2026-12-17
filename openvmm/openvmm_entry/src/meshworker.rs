// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Functions and types for running a mesh for OpenVMM and launching workers
//! within it.

use anyhow::Context;
use inspect::Inspect;
use mesh_process::Mesh;
use mesh_process::ProcessConfig;
use mesh_process::try_run_mesh_host;
use mesh_worker::RegisteredWorkers;
use mesh_worker::WorkerHost;
use openvmm_defs::entrypoint::MeshHostParams;
use pal_async::task::Spawn;
use pal_async::task::Task;
use pal_tracer::TraceConfig;
use sandbox::profiles::SandboxRole;
use std::ffi::OsString;
use std::path::PathBuf;

const SANDBOX_ROLE_ARG: &str = "--openvmm-sandbox-role=";

pub(crate) fn run_vmm_mesh_host() -> anyhow::Result<()> {
    try_run_mesh_host("openvmm", async |params: MeshHostParams| {
        params.runner.run(RegisteredWorkers).await;
        Ok(())
    })
}

pub(crate) fn apply_vmm_mesh_host_sandbox() -> anyhow::Result<()> {
    if let Some(role) = sandbox_role_from_args(std::env::args_os())? {
        sandbox::apply(&role.profile()).context("failed to apply worker host sandbox")?;
    }
    Ok(())
}

fn sandbox_role_from_args(
    args: impl IntoIterator<Item = OsString>,
) -> anyhow::Result<Option<SandboxRole>> {
    let mut role = None;
    for arg in args {
        let Some(value) = arg
            .as_encoded_bytes()
            .strip_prefix(SANDBOX_ROLE_ARG.as_bytes())
        else {
            continue;
        };
        let parsed = match value {
            b"vm" => SandboxRole::Vm,
            b"tpm" => SandboxRole::Tpm,
            _ => anyhow::bail!(
                "unknown OpenVMM sandbox role `{}`",
                String::from_utf8_lossy(value),
            ),
        };
        if role.replace(parsed).is_some() {
            anyhow::bail!("OpenVMM sandbox role specified more than once");
        }
    }

    Ok(role)
}

fn worker_trace_config(trace_dir: Option<PathBuf>) -> anyhow::Result<Option<TraceConfig>> {
    cfg_select! {
        all(target_os = "linux", debug_assertions) => {
            trace_dir
                .map(|output_dir| {
                    let syscalls = pal_tracer::get_syscalls_to_trace()?;
                    Ok::<_, anyhow::Error>(TraceConfig::new(output_dir, "worker", syscalls))
                })
                .transpose()
        }
        _ => {{
            let _ = trace_dir;
            Ok(None)
        }}
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, mesh::MeshPayload)]
pub enum WorkerMode {
    SingleProcess,
    MultiProcess,
    Sandboxed,
}

impl WorkerMode {
    pub(crate) fn validate(self, trace_dir: Option<&std::path::Path>) -> anyhow::Result<()> {
        anyhow::ensure!(
            self != Self::SingleProcess || trace_dir.is_none(),
            "worker tracing requires separate worker processes"
        );
        anyhow::ensure!(
            self != Self::Sandboxed || trace_dir.is_none(),
            "--sandbox cannot be combined with worker tracing"
        );
        anyhow::ensure!(
            self != Self::Sandboxed || cfg!(target_os = "linux"),
            "--sandbox is only supported on Linux"
        );
        Ok(())
    }
}

#[derive(Inspect)]
pub(crate) struct VmmMesh {
    #[inspect(flatten)]
    mesh: Option<Mesh>,
    #[inspect(skip)]
    local_host: WorkerHost,
    #[inspect(skip)]
    _task: Task<()>,
    #[inspect(skip)]
    worker_trace: Option<TraceConfig>,
    #[inspect(debug)]
    worker_mode: WorkerMode,
}

impl VmmMesh {
    pub fn new(
        spawn: &impl Spawn,
        worker_mode: WorkerMode,
        trace_dir: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        worker_mode.validate(trace_dir.as_deref())?;
        let mesh = if worker_mode == WorkerMode::SingleProcess {
            None
        } else {
            Some(Mesh::new("openvmm".to_string())?)
        };
        let (local_host, runner) = mesh_worker::worker_host();
        let task = spawn.spawn("worker-host", runner.run(RegisteredWorkers));
        let worker_trace = worker_trace_config(trace_dir)?;
        Ok(Self {
            mesh,
            local_host,
            _task: task,
            worker_trace,
            worker_mode,
        })
    }

    pub async fn make_host(
        &self,
        name: impl Into<String>,
        log_file: Option<PathBuf>,
    ) -> anyhow::Result<WorkerHost> {
        self.make_host_inner(name.into(), log_file, None).await
    }

    pub async fn make_worker_host(
        &self,
        role: SandboxRole,
        log_file: Option<PathBuf>,
    ) -> anyhow::Result<WorkerHost> {
        let sandbox_role = (self.worker_mode == WorkerMode::Sandboxed).then_some(role);
        self.make_host_inner(role.name().to_string(), log_file, sandbox_role)
            .await
    }

    async fn make_host_inner(
        &self,
        name: String,
        log_file: Option<PathBuf>,
        sandbox_role: Option<SandboxRole>,
    ) -> anyhow::Result<WorkerHost> {
        let log_file: Option<std::fs::File> = if let Some(file) = &log_file {
            Some(
                std::fs::File::create(file)
                    .with_context(|| format!("failed to create log file {}", file.display()))?,
            )
        } else {
            None
        };

        let host = if let Some(mesh) = &self.mesh {
            let (host, runner) = mesh_worker::worker_host();
            #[cfg(not(target_os = "linux"))]
            let _ = sandbox_role;
            #[cfg(target_os = "linux")]
            let process_config = match sandbox_role {
                Some(role) => ProcessConfig::new_with_sandbox(role.name(), role.profile())
                    .args([format!("{SANDBOX_ROLE_ARG}{}", role.name())])
                    .stderr(log_file),
                None => ProcessConfig::new(name).stderr(log_file),
            };
            #[cfg(not(target_os = "linux"))]
            let process_config = ProcessConfig::new(name).stderr(log_file);
            let process_config = if let Some(trace) = &self.worker_trace {
                process_config
                    .env([(OsString::from(sandbox::DISABLE_ENV), OsString::from("1"))])
                    .trace(trace.clone())
            } else {
                process_config
            };
            mesh.launch_host(process_config, MeshHostParams { runner })
                .await?;
            host
        } else {
            self.local_host.clone()
        };
        Ok(host)
    }

    pub async fn shutdown(self) {
        if let Some(mesh) = self.mesh {
            mesh.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn single_process_worker_host_selection() {
        pal_async::DefaultPool::run_with(async |driver| {
            for mode in [WorkerMode::MultiProcess, WorkerMode::SingleProcess] {
                let mesh = VmmMesh::new(&driver, mode, None).unwrap();
                assert_eq!(mesh.mesh.is_none(), mode == WorkerMode::SingleProcess);
                if mode == WorkerMode::SingleProcess {
                    for role in [SandboxRole::Vm, SandboxRole::Tpm] {
                        mesh.make_worker_host(role, None).await.unwrap();
                    }
                }
                mesh.shutdown().await;
            }
        });
    }

    #[test]
    fn worker_trace_build_gating() {
        assert!(worker_trace_config(None).unwrap().is_none());
        let output_dir = PathBuf::from("traces");
        let trace = worker_trace_config(Some(output_dir.clone())).unwrap();
        assert_eq!(
            trace.map(|trace| trace.output_dir),
            cfg!(all(target_os = "linux", debug_assertions)).then_some(output_dir)
        );
    }

    #[test]
    #[cfg(unix)]
    fn sandbox_role_ignores_non_utf8_paths() {
        use std::os::unix::ffi::OsStringExt;

        let path = OsString::from_vec(b"/tmp/kernel-\xff".to_vec());
        for expected in [None, Some("vm"), Some("tpm")] {
            let mut args = vec![OsString::from("openvmm")];
            if let Some(role) = expected {
                args.push(format!("{SANDBOX_ROLE_ARG}{role}").into());
            }
            args.extend(["--kernel".into(), path.clone()]);
            assert_eq!(
                sandbox_role_from_args(args)
                    .unwrap()
                    .map(|role| role.name()),
                expected,
            );
        }

        let mut invalid_role = SANDBOX_ROLE_ARG.as_bytes().to_vec();
        invalid_role.push(0xff);
        assert!(sandbox_role_from_args([OsString::from_vec(invalid_role)]).is_err());
    }

    #[test]
    fn sandbox_role_rejects_unknown_and_duplicate_roles() {
        for roles in [vec!["unknown"], vec!["vm", "vm"], vec!["vm", "tpm"]] {
            let args = roles
                .into_iter()
                .map(|role| OsString::from(format!("{SANDBOX_ROLE_ARG}{role}")));
            assert!(sandbox_role_from_args(args).is_err());
        }
    }
}

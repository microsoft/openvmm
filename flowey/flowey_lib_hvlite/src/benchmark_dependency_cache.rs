// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Orchestrate isolated, manual dependency-cache measurements with xtask.

use crate::dependency_cache::Mode;
use flowey::node::prelude::*;
use flowey_lib_common::run_cargo_build::{
    CargoBuildOutput, CargoBuildProfile, CargoCrateType, CargoFeatureSet,
};
use std::collections::BTreeMap;

flowey_request! {
    pub enum Request {
        Seed {
            runner: String,
            report_dir: ReadVar<PathBuf>,
            done: WriteVar<SideEffect>,
        },
        Pair {
            runner: String,
            cold_report_dir: ReadVar<PathBuf>,
            warm_report_dir: ReadVar<PathBuf>,
            done: WriteVar<SideEffect>,
        },
        Report {
            seed: ReadVar<PathBuf>,
            cold: ReadVar<PathBuf>,
            warm: ReadVar<PathBuf>,
            report_dir: ReadVar<PathBuf>,
            done: WriteVar<SideEffect>,
        },
    }
}

new_flow_node!(struct Node);

impl FlowNode for Node {
    type Request = Request;

    /// Declare the checkout, build tools, and host packages used by the benchmark.
    /// Flowey resolves these dependencies before executing the requested steps.
    fn imports(ctx: &mut ImportCtx<'_>) {
        ctx.import::<crate::git_checkout_openvmm_repo::Node>();
        ctx.import::<crate::install_openvmm_rust_build_essential::Node>();
        ctx.import::<flowey_lib_common::cfg_cargo_common_flags::Node>();
        ctx.import::<flowey_lib_common::install_dist_pkg::Node>();
        ctx.import::<flowey_lib_common::install_rust::Node>();
        ctx.import::<flowey_lib_common::run_cargo_build::Node>();
    }

    /// Wire seed, cold/warm, and reporting requests to the benchmark utility.
    /// Isolate tool outputs and explicitly sequence builds and cache operations.
    fn emit(requests: Vec<Request>, ctx: &mut NodeCtx<'_>) -> anyhow::Result<()> {
        anyhow::ensure!(
            matches!(ctx.backend(), FlowBackend::Github)
                && matches!(ctx.platform(), FlowPlatform::Linux(_))
                && matches!(ctx.arch(), FlowArch::X86_64),
            "dependency cache benchmarks require GitHub and Linux x64"
        );
        let repo = ctx.reqv(crate::git_checkout_openvmm_repo::req::GetRepoDir);
        let mut packages = crate::common::openssl_dev_packages(ctx.platform())?;
        packages.push("pkg-config".into());
        let prerequisites = vec![
            ctx.reqv(crate::install_openvmm_rust_build_essential::Request),
            ctx.reqv(
                |done| flowey_lib_common::install_dist_pkg::Request::Install {
                    package_names: packages,
                    done,
                },
            ),
        ];
        let tools_env = ctx.emit_rust_stepv("Isolate benchmark tool outputs", |ctx| {
            let repo = repo.clone().claim(ctx);
            move |rt| {
                let repo = rt.read(repo);
                let target = repo
                    .parent()
                    .context("benchmark checkout has no parent directory")?
                    .join("target-cache-benchmark-tools");
                Ok(BTreeMap::from([(
                    "CARGO_TARGET_DIR".into(),
                    target
                        .to_str()
                        .context("benchmark tool target is not UTF-8")?
                        .to_owned(),
                )]))
            }
        });
        let xtask = ctx.reqv(|output| flowey_lib_common::run_cargo_build::Request {
            in_folder: repo.clone(),
            crate_name: "xtask".into(),
            out_name: "xtask".into(),
            profile: CargoBuildProfile::Custom("light".into()),
            features: CargoFeatureSet::None,
            output_kind: CargoCrateType::Bin,
            target: Some(target_lexicon::triple!("x86_64-unknown-linux-gnu")),
            extra_env: Some(tools_env),
            config: Vec::new(),
            pre_build_deps: prerequisites.clone(),
            non_json_output: None,
            output,
        });
        let xtask = ctx.emit_rust_stepv("Resolve benchmark tool", |ctx| {
            let xtask = xtask.claim(ctx);
            move |rt| match rt.read(xtask) {
                CargoBuildOutput::ElfBin { bin } => Ok(bin),
                _ => anyhow::bail!("benchmark tool is not a Linux executable"),
            }
        });
        for request in requests {
            let (runner, cold_report_dir, report_dir, done, mode) = match request {
                Request::Seed {
                    runner,
                    report_dir,
                    done,
                } => (runner, None, report_dir, done, Mode::BenchmarkSeed),
                Request::Pair {
                    runner,
                    cold_report_dir,
                    warm_report_dir,
                    done,
                } => (
                    runner,
                    Some(cold_report_dir),
                    warm_report_dir,
                    done,
                    Mode::BenchmarkRestore,
                ),
                Request::Report {
                    seed,
                    cold,
                    warm,
                    report_dir,
                    done,
                } => {
                    let token = ctx.get_gh_context_var().global().token();
                    ctx.emit_rust_step("Report dependency cache savings", |ctx| {
                        done.claim(ctx);
                        let repo = repo.clone().claim(ctx);
                        let xtask = xtask.clone().claim(ctx);
                        let seed = seed.claim(ctx);
                        let cold = cold.claim(ctx);
                        let warm = warm.claim(ctx);
                        let report_dir = report_dir.claim(ctx);
                        let token = token.claim(ctx);
                        move |rt| {
                            let repo = rt.read(repo);
                            let xtask = rt.read(xtask);
                            let seed = rt.read(seed);
                            let cold = rt.read(cold);
                            let warm = rt.read(warm);
                            let report_dir = rt.read(report_dir);
                            let token = rt.read(token);
                            flowey::shell_cmd!(
                                rt,
                                "{xtask} --custom-root {repo} dependency-cache-benchmark report --seed {seed} --cold {cold} --warm {warm} --report-dir {report_dir}"
                            )
                            .env("GH_TOKEN", token)
                            .run()?;
                            Ok(())
                        }
                    });
                    continue;
                }
            };
            let flags = ctx.reqv(flowey_lib_common::cfg_cargo_common_flags::Request::GetFlags);
            let toolchain = ctx.reqv(flowey_lib_common::install_rust::Request::GetRustupToolchain);
            let clean = ctx.emit_rust_stepv("Require a fresh benchmark target", |ctx| {
                xtask.clone().claim(ctx);
                let repo = repo.clone().claim(ctx);
                move |rt| {
                    anyhow::ensure!(
                        !rt.read(repo).join("target").exists(),
                        "benchmark checkout already has a target directory; refusing contaminated measurements"
                    );
                    Ok(())
                }
            });
            let mut prerequisites = vec![clean.into_side_effect()];
            if let Some(cold_report_dir) = cold_report_dir {
                let cold = ctx.emit_rust_stepv("Measure uncached OpenVMM baseline", |ctx| {
                    prerequisites.clone().claim(ctx);
                    let repo = repo.clone().claim(ctx);
                    let xtask = xtask.clone().claim(ctx);
                    let toolchain = toolchain.clone().claim(ctx);
                    let flags = flags.clone().claim(ctx);
                    let runner = runner.clone();
                    let cold_report_dir = cold_report_dir.claim(ctx);
                    move |rt| {
                        let repo = rt.read(repo);
                        let xtask = rt.read(xtask);
                        let toolchain = rt.read(toolchain).context("benchmark requires a Rust toolchain")?;
                        let verbose = rt.read(flags).verbose;
                        let report_dir = rt.read(cold_report_dir);
                        let target = repo.parent()
                            .context("benchmark checkout has no parent directory")?
                            .join("target-cache-benchmark-cold");
                        anyhow::ensure!(
                            !target.exists(),
                            "cold benchmark target already exists; refusing contaminated measurements"
                        );
                        let mut command = flowey::shell_cmd!(
                            rt,
                            "{xtask} --custom-root {repo} dependency-cache-benchmark measure --runner {runner} --phase cold --toolchain {toolchain} --target-dir {target} --report-dir {report_dir}"
                        );
                        if verbose {
                            command = command.arg("--verbose");
                        }
                        command.run()?;
                        anyhow::ensure!(
                            !repo.join("target").exists(),
                            "cold build populated the warm target; refusing contaminated measurements"
                        );
                        fs_err::remove_dir_all(&target)?;
                        Ok(())
                    }
                });
                prerequisites.push(cold.into_side_effect());
            }
            let cache = crate::dependency_cache::emit(
                ctx,
                repo.clone(),
                prerequisites,
                format!("openvmm-cache-benchmark-{runner}"),
                mode,
            );
            ctx.emit_rust_step("Measure OpenVMM dependency reuse", |ctx| {
                done.claim(ctx);
                let repo = repo.clone().claim(ctx);
                let xtask = xtask.clone().claim(ctx);
                let toolchain = toolchain.clone().claim(ctx);
                let cache = cache.claim(ctx);
                let flags = flags.clone().claim(ctx);
                let report_dir = report_dir.claim(ctx);
                move |rt| {
                    let repo = rt.read(repo);
                    let xtask = rt.read(xtask);
                    let toolchain = rt.read(toolchain).context("benchmark requires a Rust toolchain")?;
                    let verbose = rt.read(flags).verbose;
                    let report_dir = rt.read(report_dir);
                    let target = repo.join("target");
                    let observation = rt.sh.current_dir().join("dependency-cache-observation.json");
                    fs_err::write(&observation, serde_json::to_vec(&rt.read(cache))?)?;
                    let phase = match mode {
                        Mode::BenchmarkSeed => "seed",
                        Mode::BenchmarkRestore => "warm",
                        Mode::WarmOnly => anyhow::bail!("warm-only caching is not a benchmark phase"),
                    };
                    let mut command = flowey::shell_cmd!(
                        rt,
                        "{xtask} --custom-root {repo} dependency-cache-benchmark measure --runner {runner} --phase {phase} --toolchain {toolchain} --target-dir {target} --report-dir {report_dir} --cache-observation {observation}"
                    );
                    if verbose {
                        command = command.arg("--verbose");
                    }
                    command.run()?;
                    Ok(())
                }
            });
        }
        Ok(())
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Manual cache experiments; never part of normal CI or PR qualification.

use crate::pipelines_shared::{cfg_common_params, gh_flowey_bootstrap_template, gh_pools};
use flowey::node::prelude::{FlowPlatformLinuxDistro, GhPermission, GhPermissionValue};
use flowey::pipeline::prelude::*;
use flowey_lib_common::git_checkout::RepoSource;
use flowey_lib_hvlite::benchmark_dependency_cache::Request;

#[derive(Clone, Copy, clap::ValueEnum)]
enum Runner {
    Github,
    OneEs,
}

#[derive(clap::Args)]
pub struct DependencyCacheBenchmarkCli {
    /// Runner environment to measure. 1ES requires access to the OpenVMM pool.
    #[clap(long)]
    runner: Runner,
}

impl IntoPipeline for DependencyCacheBenchmarkCli {
    /// Create the manual seed, paired-measurement, and reporting jobs.
    /// Select the requested runner pool while keeping reporting GitHub-hosted.
    fn into_pipeline(self, backend: PipelineBackendHint) -> anyhow::Result<Pipeline> {
        anyhow::ensure!(
            matches!(backend, PipelineBackendHint::Github),
            "cache benchmark requires GitHub"
        );
        let mut pipeline = Pipeline::new();
        let (tag, pool) = match self.runner {
            Runner::Github => ("github", gh_pools::linux_x64_gh().0),
            Runner::OneEs => ("1es", gh_pools::linux_amd_v7_1es().0),
        };
        pipeline.gh_set_name(format!("OpenVMM Dependency Cache Benchmark ({tag})"));
        pipeline.gh_set_flowey_bootstrap_template_fn(
            gh_flowey_bootstrap_template::get_template_for_platform,
        );
        let common = cfg_common_params::get_cfg_common_params(&mut pipeline, backend, None)?;
        pipeline.inject_all_jobs_with(move |job| {
            job.dep_on(&common)
                .dep_on(|_| flowey_lib_hvlite::_jobs::cfg_versions::Request::Init)
                .dep_on(|_| flowey_lib_hvlite::_jobs::cfg_hvlite_reposource::Params {
                    hvlite_repo_source: RepoSource::GithubSelf,
                })
                .gh_dangerous_override_if(
                    "github.event_name == 'workflow_dispatch' && !startsWith(github.ref, 'refs/heads/release/')",
                )
                .gh_grant_permissions::<flowey_lib_common::git_checkout::Node>([
                    (GhPermission::Contents, GhPermissionValue::Read),
                ])
        });
        let (publish_seed, use_seed) = pipeline.new_artifact("dependency-cache-seed");
        let (publish_cold, use_cold) = pipeline.new_artifact("dependency-cache-cold");
        let (publish_warm, use_warm) = pipeline.new_artifact("dependency-cache-warm");
        let (publish_report, _) = pipeline.new_artifact("dependency-cache-report");
        let seed = pipeline
            .new_job(
                FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                FlowArch::X86_64,
                "cache benchmark seed",
            )
            .gh_set_pool(pool.clone())
            .dep_on(|ctx| Request::Seed {
                runner: tag.into(),
                report_dir: ctx.publish_artifact(publish_seed),
                done: ctx.new_done_handle(),
            })
            .finish();
        let pair = pipeline
            .new_job(
                FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                FlowArch::X86_64,
                "cache benchmark pair",
            )
            .gh_set_pool(pool)
            .dep_on(|ctx| Request::Pair {
                runner: tag.into(),
                cold_report_dir: ctx.publish_artifact(publish_cold),
                warm_report_dir: ctx.publish_artifact(publish_warm),
                done: ctx.new_done_handle(),
            })
            .finish();
        pipeline.non_artifact_dep(&pair, &seed);
        pipeline
            .new_job(
                FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                FlowArch::X86_64,
                "cache benchmark report",
            )
            .gh_set_pool(gh_pools::linux_x64_gh().0)
            .gh_grant_permissions::<flowey_lib_hvlite::benchmark_dependency_cache::Node>([(
                GhPermission::Actions,
                GhPermissionValue::Read,
            )])
            .dep_on(|ctx| Request::Report {
                seed: ctx.use_artifact(&use_seed),
                cold: ctx.use_artifact(&use_cold),
                warm: ctx.use_artifact(&use_warm),
                report_dir: ctx.publish_artifact(publish_report),
                done: ctx.new_done_handle(),
            })
            .finish();
        Ok(pipeline)
    }
}

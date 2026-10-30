// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! See [`CheckinGatesCli`]

use crate::pipelines_shared::ado_pools;
use crate::pipelines_shared::gh_pools;
use anyhow::Context as _;
use flowey::node::prelude::AdoResourcesRepositoryId;
use flowey::node::prelude::FlowPlatformLinuxDistro;
use flowey::node::prelude::GhPermission;
use flowey::node::prelude::GhPermissionValue;
use flowey::node::prelude::ReadVar;
use flowey::pipeline::prelude::*;
use flowey_lib_common::git_checkout::RepoSource;
use flowey_lib_hvlite::_jobs::build_and_publish_openhcl_igvm_from_recipe::OpenhclIgvmBuildParams;
use flowey_lib_hvlite::_jobs::build_and_publish_openhcl_igvm_from_recipe::OpenhclIgvmOutputs;
use flowey_lib_hvlite::_jobs::check_openvmm_hcl_size::artifact_name_openhcl_baseline;
use flowey_lib_hvlite::_jobs::consume_and_test_nextest_vmm_tests_archive::TestContentConfig;
use flowey_lib_hvlite::build_nextest_vmm_tests::BuildNextestVmmTestsMode;
use flowey_lib_hvlite::build_openhcl_igvm_from_recipe::OpenhclIgvmRecipe;
use flowey_lib_hvlite::build_openvmm_hcl::OpenvmmHclBuildProfile;
use flowey_lib_hvlite::build_openvmm_hcl::OpenvmmHclFeature;
use flowey_lib_hvlite::common::CommonArch;
use flowey_lib_hvlite::common::CommonPlatform;
use flowey_lib_hvlite::common::CommonProfile;
use flowey_lib_hvlite::common::CommonTriple;
use flowey_lib_hvlite::download_uefi_mu_msvm::FirmwareFlavor;
use flowey_lib_hvlite::init_vmm_tests_content_dir::ResolveVmmTestsBuiltArtifacts;
use flowey_lib_hvlite::init_vmm_tests_content_dir::VmmTestsPreBuiltArtifactsSelections;
use flowey_lib_hvlite::init_vmm_tests_content_dir::vmm_tests_artifact_builders;
use flowey_lib_hvlite::init_vmm_tests_env::PetriParams;
use flowey_lib_hvlite::install_vmm_tests_external_deps::VmmTestsExternalDeps;
use flowey_lib_hvlite::install_vmm_tests_external_deps::VmmTestsExternalDepsLinux;
use flowey_lib_hvlite::install_vmm_tests_external_deps::VmmTestsExternalDepsWindows;
use flowey_lib_hvlite::run_cargo_nextest_run::NextestProfile;
use petri_artifacts_vmm_test::ErasedVmmTestImage;
use petri_artifacts_vmm_test::artifacts::test_iso;
use petri_artifacts_vmm_test::artifacts::test_vhd;
use petri_artifacts_vmm_test::artifacts::test_vmgs;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use target_lexicon::Triple;

// This is a cap for surplus 2 MiB hugetlb pages, not a reservation. Keep it
// generous enough for VMM tests without tying CI provisioning to one test's RAM.
const HUGETLB_2MB_OVERCOMMIT_PAGES: u64 = 4096;

// Build job label categories. Every artifact published by a `FOR_VMM_TESTS`
// or `SHARED_VMM_TESTS` job must be consumed by at least one VMM test job, and
// every artifact published by a `SHARED_VMM_TESTS` job must be consumed by VMM
// tests for more than one target. Artifacts needed by only one target belong
// in a `FOR_VMM_TESTS` job so that other test jobs don't wait on them. These
// rules apply per artifact kind: an artifact may go unused on one architecture
// if its equivalent for another architecture is used.
const FOR_VMM_TESTS: &str = "(for VMM tests)";
const SHARED_VMM_TESTS: &str = "(shared VMM tests)";
const NOT_FOR_VMM_TESTS: &str = "(not for VMM tests)";

#[derive(Copy, Clone, clap::ValueEnum)]
enum PipelineConfig {
    /// Run on all PRs targeting the OpenVMM GitHub repo.
    Pr,
    /// Run on all commits that land in a branch.
    ///
    /// The key difference between the CI and PR pipelines is whether things are
    /// being built in `release` mode.
    Ci,
    /// Release variant of the `Pr` pipeline.
    PrRelease,
    /// Nightly check-in gates with Patina ClangPDB firmware.
    PatinaNightly,
}

trait CheckinGatesJobExt {
    fn gh_set_pool_with_fork_gate(self, pool: GhRunner, config: PipelineConfig) -> Self;
}

impl CheckinGatesJobExt for PipelineJob<'_> {
    fn gh_set_pool_with_fork_gate(self, pool: GhRunner, config: PipelineConfig) -> Self {
        let is_upstream_only =
            matches!(pool, GhRunner::SelfHosted(_) | GhRunner::RunnerGroup { .. });
        let job = self.gh_set_pool(pool);

        let condition = match (config, is_upstream_only) {
            (PipelineConfig::Pr, true) => Some(
                "github.repository == 'microsoft/openvmm' && github.event.pull_request.draft == false",
            ),
            (PipelineConfig::Ci, true) => Some("github.repository == 'microsoft/openvmm'"),
            // Keep patina nightly scheduled/manual runs unconditional; PR runs require the label and a non-draft PR.
            (PipelineConfig::PatinaNightly, true) => Some(
                "github.repository == 'microsoft/openvmm' && (github.event_name != 'pull_request' || (contains(github.event.pull_request.labels.*.name, 'needs-patina') && github.event.pull_request.draft == false))",
            ),
            (PipelineConfig::PatinaNightly, false) => Some(
                "github.event_name != 'pull_request' || (contains(github.event.pull_request.labels.*.name, 'needs-patina') && github.event.pull_request.draft == false)",
            ),
            (PipelineConfig::PrRelease, true) => Some(
                "github.repository == 'microsoft/openvmm' && contains(github.event.pull_request.labels.*.name, 'release-ci-required') && github.event.pull_request.draft == false",
            ),
            (PipelineConfig::PrRelease, false) => Some(
                "contains(github.event.pull_request.labels.*.name, 'release-ci-required') && github.event.pull_request.draft == false",
            ),
            _ => None,
        };

        match condition {
            Some(condition) => job.gh_dangerous_override_if(condition),
            None => job,
        }
    }
}

/// A unified pipeline defining all checkin gates required to land a commit in
/// the OpenVMM repo.
#[derive(clap::Args)]
pub struct CheckinGatesCli {
    /// Which pipeline configuration to use.
    #[clap(long)]
    config: PipelineConfig,

    #[clap(flatten)]
    local_run_args: Option<crate::pipelines_shared::cfg_common_params::LocalRunArgs>,
}

impl IntoPipeline for CheckinGatesCli {
    fn into_pipeline(self, backend_hint: PipelineBackendHint) -> anyhow::Result<Pipeline> {
        let Self {
            config,
            local_run_args,
        } = self;

        let patina_nightly = matches!(config, PipelineConfig::PatinaNightly);
        if patina_nightly && !matches!(backend_hint, PipelineBackendHint::Github) {
            anyhow::bail!("Patina nightly requires the GitHub backend");
        }

        let release = match config {
            PipelineConfig::Ci | PipelineConfig::PrRelease | PipelineConfig::PatinaNightly => true,
            PipelineConfig::Pr => false,
        };

        let mut pipeline = Pipeline::new();

        let mut vmgstools = BTreeMap::new();

        // configure pr/ci branch triggers and add gh pipeline name
        {
            // `feature/microvm/**` covers the MicroVM branches in
            // microsoft/openvmm (`feature/microvm/dev` and
            // `feature/microvm/release/*`). `**` is required because `*` does
            // not match `/` in GitHub branch filters.
            let branches = vec![
                "main".into(),
                "release/*".into(),
                "feature/microvm/**".into(),
            ];

            // Paths that don't affect the Rust build or tests. Changes
            // to only these paths will not trigger the CI pipeline on push.
            //
            // NOTE: The PR pipeline intentionally does NOT use paths-ignore,
            // because the "openvmm checkin gates" job is a required status
            // check. If the workflow is skipped due to path filters, the
            // gate is never reported and the PR is blocked. The CI pipeline
            // can still use paths-ignore since it has no required checks.
            let ci_paths_ignore = vec!["Guide/**".into(), "petri/logview/**".into()];

            match config {
                PipelineConfig::Ci => {
                    pipeline
                        .gh_set_ci_triggers(GhCiTriggers {
                            branches,
                            paths_ignore: ci_paths_ignore.clone(),
                            ..Default::default()
                        })
                        .gh_set_name("OpenVMM CI")
                        // Keep recent CI artifacts available even when no code changes trigger a run.
                        .gh_add_schedule_trigger(GhScheduleTriggers {
                            cron: "0 19 1 * *".into(),
                            timezone: Some("America/Los_Angeles".into()),
                        });
                }
                PipelineConfig::Pr => {
                    pipeline
                        .gh_set_pr_triggers(GhPrTriggers {
                            branches,
                            ..GhPrTriggers::new_draftable()
                        })
                        .gh_set_name("OpenVMM PR")
                        .ado_set_pr_triggers(AdoPrTriggers {
                            branches: vec!["main".into(), "release/*".into(), "embargo/*".into()],
                            exclude_paths: ci_paths_ignore.clone(),
                            ..Default::default()
                        });
                }
                PipelineConfig::PrRelease => {
                    // This workflow is triggered when a specific label is present on a PR.
                    let mut triggers = GhPrTriggers::new_draftable();
                    triggers.branches = branches;
                    triggers.types.push("labeled".into());
                    pipeline
                        .gh_set_pr_triggers(triggers)
                        .gh_set_name("[Optional] OpenVMM Release PR");
                }
                PipelineConfig::PatinaNightly => {
                    let mut triggers = GhPrTriggers::new_draftable();
                    triggers.branches = branches;
                    triggers.types.push("labeled".into());
                    pipeline
                        .gh_set_name("OpenVMM Patina Nightly")
                        .gh_set_pr_triggers(triggers)
                        .gh_add_schedule_trigger(GhScheduleTriggers {
                            cron: "0 19 * * *".into(),
                            timezone: Some("America/Los_Angeles".into()),
                        });
                }
            }
        }

        let openvmm_repo_source = match backend_hint {
            PipelineBackendHint::Local => {
                RepoSource::ExistingClone(ReadVar::from_static(crate::repo_root()))
            }
            PipelineBackendHint::Github => RepoSource::GithubSelf,
            PipelineBackendHint::Ado => {
                RepoSource::AdoResource(AdoResourcesRepositoryId::new_self())
            }
        };

        if let RepoSource::GithubSelf = &openvmm_repo_source {
            pipeline.gh_set_flowey_bootstrap_template_fn(
                crate::pipelines_shared::gh_flowey_bootstrap_template::get_template_for_platform,
            );
        }

        if let RepoSource::AdoResource(source) = &openvmm_repo_source {
            let source = source.clone();
            pipeline.ado_set_flowey_bootstrap_template_fn(move |platform, arch| {
                crate::pipelines_shared::ado_flowey_bootstrap_template::get_template_for_platform(
                    platform, arch, &source,
                )
            });
        }

        let cfg_common_params = crate::pipelines_shared::cfg_common_params::get_cfg_common_params(
            &mut pipeline,
            backend_hint,
            local_run_args,
        )?;

        pipeline.inject_all_jobs_with(move |job| {
            job.dep_on(&cfg_common_params)
                .dep_on(|_| flowey_lib_hvlite::_jobs::cfg_versions::Request::Init)
                .dep_on(
                    |_| flowey_lib_hvlite::_jobs::cfg_hvlite_reposource::Params {
                        hvlite_repo_source: openvmm_repo_source.clone(),
                    },
                )
                .gh_grant_permissions::<flowey_lib_common::git_checkout::Node>([(
                    GhPermission::Contents,
                    GhPermissionValue::Read,
                )])
                .gh_grant_permissions::<flowey_lib_common::gh_task_azure_login::Node>([(
                    GhPermission::IdToken,
                    GhPermissionValue::Write,
                )])
        });

        let openhcl_musl_target = |arch: CommonArch| -> Triple {
            CommonTriple::Common {
                arch,
                platform: CommonPlatform::LinuxMusl,
            }
            .as_triple()
        };

        let (pub_vmfirmwareigvm_cvm_x64, use_vmfirmwareigvm_cvm_x64) =
            pipeline.new_typed_artifact("x64-vmfirmwareigvm-cvm");
        let (pub_vmfirmwareigvm_cvm_mi_secure_x64, use_vmfirmwareigvm_cvm_mi_secure_x64) =
            pipeline.new_typed_artifact("x64-vmfirmwareigvm-cvm-mi-secure");

        // initialize the various "VmmTestsArtifactsBuilder" containers, which
        // are used to "skim off" various artifacts that the VMM test jobs
        // require.
        let mut vmm_tests_artifacts_linux_x86 =
            vmm_tests_artifact_builders::VmmTestsArtifactsBuilderLinuxX86::default();
        let mut vmm_tests_artifacts_linux_musl_x86 =
            vmm_tests_artifact_builders::VmmTestsArtifactsBuilderLinuxMuslX86::default();
        let mut vmm_tests_artifacts_windows_x86 =
            vmm_tests_artifact_builders::VmmTestsArtifactsBuilderWindowsX86 {
                use_vmfirmwareigvm_cvm_x64: Some(use_vmfirmwareigvm_cvm_x64),
                ..Default::default()
            };
        let mut vmm_tests_artifacts_windows_aarch64 =
            vmm_tests_artifact_builders::VmmTestsArtifactsBuilderWindowsAarch64::default();

        // Run VMM.Perf after merge, or before merge through the opt-in release
        // PR pipeline.
        let enable_vmm_perf = matches!(
            (backend_hint, config),
            (
                PipelineBackendHint::Github,
                PipelineConfig::Ci | PipelineConfig::PrRelease
            )
        );
        let mut use_vmm_perf_runner_gnu_x64 = None;
        let mut use_vmm_perf_runner_musl_x64 = None;
        let mut use_vmm_perf_openvmm_gnu_x64 = None;
        let mut use_vmm_perf_openvmm_musl_x64 = None;
        let mut use_vmm_perf_runner_windows_x64 = None;
        let mut use_vmm_perf_openvmm_windows_x64 = None;
        let mut use_vmm_perf_runner_windows_aarch64 = None;
        let mut use_vmm_perf_openvmm_windows_aarch64 = None;

        // We need to maintain a list of all jobs, so we can hang the "all good"
        // job off of them. This is requires because github status checks only allow
        // specifying jobs, and not workflows.
        // There's more info in the following discussion:
        // <https://github.com/orgs/community/discussions/12395>
        let mut all_jobs = Vec::new();

        // Quick check gate
        //
        // Combined fmt + clippy on one GitHub-hosted linux machine so that it
        // can bootstrap the remaining fork-capable jobs.
        // Catches the most common failures quickly before fanning out expensive jobs.
        let quick_check_job = if matches!(config, PipelineConfig::Pr | PipelineConfig::PrRelease) {
            let job = pipeline
                .new_job(
                    FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                    FlowArch::X86_64,
                    "quick check [fmt, clippy x64-linux]",
                )
                .gh_set_pool_with_fork_gate(gh_pools::linux_x64_gh().0, config)
                .ado_set_pool(ado_pools::default_linux())
                // 1. xtask fmt (linux)
                .side_effect(|done| flowey_lib_hvlite::_jobs::check_xtask_fmt::Request {
                    target: CommonTriple::X86_64_LINUX_GNU,
                    done,
                })
                // 2. clippy for x64-linux-gnu
                .side_effect(|done| flowey_lib_hvlite::_jobs::check_clippy::Request {
                    target: target_lexicon::triple!("x86_64-unknown-linux-gnu"),
                    profile: CommonProfile::from_release(release),
                    done,
                    also_check_misc_nostd_crates: false,
                })
                .finish();

            Some(job)
        } else {
            // skip in CI
            None
        };

        // emit xtask fmt job
        {
            let windows_fmt_job = pipeline
                .new_job(
                    FlowPlatform::Windows,
                    FlowArch::X86_64,
                    "xtask fmt (windows)",
                )
                .gh_set_pool_with_fork_gate(gh_pools::windows_x64_gh().0, config)
                .ado_set_pool(ado_pools::default_windows())
                .side_effect(|done| flowey_lib_hvlite::_jobs::check_xtask_fmt::Request {
                    target: CommonTriple::X86_64_WINDOWS_MSVC,
                    done,
                })
                .finish();

            let linux_fmt_job = if let Some(ref qc) = quick_check_job {
                // PR/PrRelease: linux fmt is handled by the quick-check job
                qc.clone()
            } else {
                // CI mode: keep standalone linux fmt job
                let job = pipeline
                    .new_job(
                        FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                        FlowArch::X86_64,
                        "xtask fmt (linux)",
                    )
                    .gh_set_pool_with_fork_gate(gh_pools::linux_x64_gh().0, config)
                    .ado_set_pool(ado_pools::default_linux())
                    .side_effect(|done| flowey_lib_hvlite::_jobs::check_xtask_fmt::Request {
                        target: CommonTriple::X86_64_LINUX_GNU,
                        done,
                    })
                    .finish();
                all_jobs.push(job.clone());
                job
            };

            // cut down on extra noise by having the linux check run first, and
            // then if it passes, run the windows checks just in case there is a
            // difference between the two.
            pipeline.non_artifact_dep(&windows_fmt_job, &linux_fmt_job);

            all_jobs.push(windows_fmt_job);
        }

        let linux_cargo_hack_job = pipeline
            .new_job(
                FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                FlowArch::X86_64,
                "cargo hack (linux)",
            )
            .gh_set_pool_with_fork_gate(gh_pools::linux_x64_gh().0, config)
            .ado_set_pool(ado_pools::default_linux())
            .side_effect(|done| flowey_lib_hvlite::_jobs::check_cargo_hack::Request {
                profile: CommonProfile::from_release(release),
                done,
            })
            .finish();
        all_jobs.push(linux_cargo_hack_job);

        // emit shared dependencies jobs
        //
        // In order to ensure we start running VMM tests as soon as possible, we emit
        // a job for windows and linux building dependencies used by VMM tests on all platforms.
        // These jobs build dependencies for all architectures, as these dependencies are typically
        // small and fast to build.
        //
        // We have to create the per-arch artifacts up front so that we don't try
        // to mutably borrow `pipeline` while a job builder also holds a mutable borrow.
        let mut shared_win_pipette_artifacts = Vec::new();
        for arch in [CommonArch::Aarch64, CommonArch::X86_64] {
            let arch_tag = match arch {
                CommonArch::X86_64 => "x64",
                CommonArch::Aarch64 => "aarch64",
            };
            let (pub_pipette_windows, use_pipette_windows) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-pipette"));
            // filter off artifacts required by the VMM tests job
            match arch {
                CommonArch::X86_64 => {
                    vmm_tests_artifacts_linux_x86.use_pipette_windows_x64 =
                        Some(use_pipette_windows.clone());
                    vmm_tests_artifacts_linux_musl_x86.use_pipette_windows_x64 =
                        Some(use_pipette_windows.clone());
                    vmm_tests_artifacts_windows_x86.use_pipette_windows_x64 =
                        Some(use_pipette_windows.clone());
                }
                CommonArch::Aarch64 => {
                    vmm_tests_artifacts_windows_aarch64.use_pipette_windows_aarch64 =
                        Some(use_pipette_windows.clone());
                }
            }
            shared_win_pipette_artifacts.push((arch, pub_pipette_windows));
        }
        let mut shared_win_job = pipeline
            .new_job(
                FlowPlatform::Windows,
                FlowArch::X86_64,
                format!("build artifacts {SHARED_VMM_TESTS} [windows]"),
            )
            .gh_set_pool_with_fork_gate(gh_pools::default_windows().0, config)
            .ado_set_pool(ado_pools::default_windows());
        for (arch, pub_pipette_windows) in shared_win_pipette_artifacts {
            shared_win_job = shared_win_job.publish(pub_pipette_windows, |pipette| {
                flowey_lib_hvlite::build_pipette::Request {
                    target: CommonTriple::Common {
                        arch,
                        platform: CommonPlatform::WindowsMsvc,
                    },
                    profile: CommonProfile::from_release(release),
                    pipette,
                }
            });
        }
        all_jobs.push(shared_win_job.finish());

        // Now do linux
        //
        // Create the per-arch artifacts up front so that we don't try to
        // mutably borrow `pipeline` while the job builder also holds a
        // mutable borrow.
        let mut shared_linux_artifacts = Vec::new();
        for arch in [CommonArch::Aarch64, CommonArch::X86_64] {
            let arch_tag = match arch {
                CommonArch::X86_64 => "x64",
                CommonArch::Aarch64 => "aarch64",
            };

            let (pub_guest_test_uefi, use_guest_test_uefi) =
                pipeline.new_typed_artifact(format!("{arch_tag}-guest_test_uefi"));
            let (pub_pipette_linux_musl, use_pipette_linux_musl) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-musl-pipette"));
            let (pub_tmk_vmm, use_tmk_vmm) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-musl-tmk_vmm"));
            let (pub_tmks, use_tmks) = pipeline.new_typed_artifact(format!("{arch_tag}-tmks"));

            match arch {
                CommonArch::X86_64 => {
                    vmm_tests_artifacts_linux_x86.use_guest_test_uefi_x64 =
                        Some(use_guest_test_uefi.clone());
                    vmm_tests_artifacts_windows_x86.use_guest_test_uefi_x64 =
                        Some(use_guest_test_uefi.clone());
                    vmm_tests_artifacts_windows_x86.use_tmks_x64 = Some(use_tmks.clone());
                    vmm_tests_artifacts_linux_x86.use_tmks_x64 = Some(use_tmks.clone());
                    vmm_tests_artifacts_linux_musl_x86.use_guest_test_uefi_x64 =
                        Some(use_guest_test_uefi.clone());
                    vmm_tests_artifacts_linux_musl_x86.use_tmks_x64 = Some(use_tmks.clone());
                    vmm_tests_artifacts_windows_x86.use_pipette_linux_musl_x64 =
                        Some(use_pipette_linux_musl.clone());
                    vmm_tests_artifacts_linux_x86.use_pipette_linux_musl_x64 =
                        Some(use_pipette_linux_musl.clone());
                    vmm_tests_artifacts_linux_x86.use_tmk_vmm_linux_musl_x64 =
                        Some(use_tmk_vmm.clone());
                    vmm_tests_artifacts_windows_x86.use_tmk_vmm_linux_musl_x64 =
                        Some(use_tmk_vmm.clone());
                    vmm_tests_artifacts_linux_musl_x86.use_pipette_linux_musl_x64 =
                        Some(use_pipette_linux_musl.clone());
                    vmm_tests_artifacts_linux_musl_x86.use_tmk_vmm_linux_musl_x64 =
                        Some(use_tmk_vmm.clone());
                }
                CommonArch::Aarch64 => {
                    vmm_tests_artifacts_linux_x86.use_pipette_linux_musl_aarch64 =
                        Some(use_pipette_linux_musl.clone());
                    vmm_tests_artifacts_windows_aarch64.use_guest_test_uefi_aarch64 =
                        Some(use_guest_test_uefi.clone());
                    vmm_tests_artifacts_windows_aarch64.use_tmks_aarch64 = Some(use_tmks.clone());
                    vmm_tests_artifacts_windows_aarch64.use_pipette_linux_musl_aarch64 =
                        Some(use_pipette_linux_musl.clone());
                    vmm_tests_artifacts_windows_aarch64.use_tmk_vmm_linux_musl_aarch64 =
                        Some(use_tmk_vmm.clone());
                }
            }

            shared_linux_artifacts.push((
                arch,
                pub_guest_test_uefi,
                pub_pipette_linux_musl,
                pub_tmk_vmm,
                pub_tmks,
            ));
        }

        let mut shared_linux_job = pipeline
            .new_job(
                FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                FlowArch::X86_64,
                format!("build artifacts {SHARED_VMM_TESTS} [linux]"),
            )
            .gh_set_pool_with_fork_gate(gh_pools::linux_amd_v6_1es().0, config)
            .ado_set_pool(ado_pools::default_linux());
        for (arch, pub_guest_test_uefi, pub_pipette_linux_musl, pub_tmk_vmm, pub_tmks) in
            shared_linux_artifacts
        {
            shared_linux_job = shared_linux_job
                .publish(pub_guest_test_uefi, |guest_test_uefi| {
                    flowey_lib_hvlite::build_guest_test_uefi::Request {
                        arch,
                        profile: CommonProfile::from_release(release),
                        guest_test_uefi,
                    }
                })
                .publish(pub_tmks, |tmks| flowey_lib_hvlite::build_tmks::Request {
                    arch,
                    profile: CommonProfile::from_release(release),
                    tmks,
                })
                .publish(pub_pipette_linux_musl, |pipette| {
                    flowey_lib_hvlite::build_pipette::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::LinuxMusl,
                        },
                        profile: CommonProfile::from_release(release),
                        pipette,
                    }
                })
                .publish(pub_tmk_vmm, |tmk_vmm| {
                    flowey_lib_hvlite::build_tmk_vmm::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::LinuxMusl,
                        },
                        profile: CommonProfile::from_release(release),
                        tmk_vmm,
                    }
                });
        }

        all_jobs.push(shared_linux_job.finish());

        // emit windows build machine jobs
        //
        // In order to ensure we start running VMM tests as soon as possible, we emit
        // two separate windows job per arch - one for artifacts in the VMM tests
        // hotpath, and another for any auxiliary artifacts that aren't
        // required by VMM tests.
        for arch in [CommonArch::Aarch64, CommonArch::X86_64] {
            let arch_tag = match arch {
                CommonArch::X86_64 => "x64",
                CommonArch::Aarch64 => "aarch64",
            };

            // artifacts which _are_ in the VMM tests "hot path"
            let (pub_openvmm, use_openvmm) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-openvmm"));

            let (pub_tmk_vmm, use_tmk_vmm) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-tmk_vmm"));

            let (pub_prep_steps, use_prep_steps) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-prep_steps"));

            let (pub_vmgstool, use_vmgstool) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-vmgstool"));

            let (pub_vmgstool_dev, use_vmgstool_dev) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-vmgstool-dev"));

            let (pub_tpm_guest_tests, use_tpm_guest_tests_windows) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-tpm_guest_tests"));

            let (pub_test_igvm_agent_rpc_server, use_test_igvm_agent_rpc_server) = pipeline
                .new_typed_artifact(format!("{arch_tag}-windows-test_igvm_agent_rpc_server"));

            let (pub_vmm_tests_archive, use_vmm_tests_archive) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-vmm-tests-archive"));
            let (pub_vmm_perf, use_vmm_perf) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-vmm-perf-runner"));

            // filter off interesting artifacts required by the VMM tests job
            match arch {
                CommonArch::X86_64 => {
                    vmm_tests_artifacts_windows_x86.use_openvmm_windows_x64 =
                        Some(use_openvmm.clone());
                    vmm_tests_artifacts_windows_x86.use_tmk_vmm_windows_x64 =
                        Some(use_tmk_vmm.clone());
                    vmm_tests_artifacts_windows_x86.use_prep_steps_windows_x64 =
                        Some(use_prep_steps.clone());
                    vmm_tests_artifacts_windows_x86.use_vmgstool_windows_x64 =
                        Some(use_vmgstool.clone());
                    vmm_tests_artifacts_windows_x86.use_vmgstool_dev_windows_x64 =
                        Some(use_vmgstool_dev.clone());
                    vmm_tests_artifacts_windows_x86.use_tpm_guest_tests_windows_x64 =
                        Some(use_tpm_guest_tests_windows.clone());
                    vmm_tests_artifacts_windows_x86.use_test_igvm_agent_rpc_server_windows_x64 =
                        Some(use_test_igvm_agent_rpc_server.clone());
                    vmm_tests_artifacts_windows_x86.use_nextest_vmm_tests_archive_windows_x64 =
                        Some(use_vmm_tests_archive.clone());
                    use_vmm_perf_runner_windows_x64 = Some(use_vmm_perf);
                    use_vmm_perf_openvmm_windows_x64 = Some(use_openvmm.clone());
                }
                CommonArch::Aarch64 => {
                    vmm_tests_artifacts_windows_aarch64.use_openvmm_windows_aarch64 =
                        Some(use_openvmm.clone());
                    vmm_tests_artifacts_windows_aarch64.use_tmk_vmm_windows_aarch64 =
                        Some(use_tmk_vmm.clone());
                    vmm_tests_artifacts_windows_aarch64.use_vmgstool_windows_aarch64 =
                        Some(use_vmgstool.clone());
                    vmm_tests_artifacts_windows_aarch64.use_vmgstool_dev_windows_aarch64 =
                        Some(use_vmgstool_dev.clone());
                    vmm_tests_artifacts_windows_aarch64
                        .use_nextest_vmm_tests_archive_windows_aarch64 =
                        Some(use_vmm_tests_archive.clone());
                    use_vmm_perf_runner_windows_aarch64 = Some(use_vmm_perf);
                    use_vmm_perf_openvmm_windows_aarch64 = Some(use_openvmm.clone());
                }
            }
            // emit a job for artifacts which _are not_ in the VMM tests "hot
            // path"
            // artifacts which _are not_ in the VMM tests "hot path"
            let (pub_igvmfilegen, _use_igvmfilegen) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-igvmfilegen"));
            let (pub_vmgs_lib, _use_vmgs_lib) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-vmgs_lib"));
            let (pub_hypestv, _use_hypestv) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-hypestv"));
            let (pub_ohcldiag_dev, _use_ohcldiag_dev) =
                pipeline.new_typed_artifact(format!("{arch_tag}-windows-ohcldiag-dev"));

            let job = pipeline
                .new_job(
                    FlowPlatform::Windows,
                    FlowArch::X86_64,
                    format!("build artifacts {NOT_FOR_VMM_TESTS} [{arch_tag}-windows]"),
                )
                .gh_set_pool_with_fork_gate(gh_pools::default_windows().0, config)
                .ado_set_pool(ado_pools::default_windows())
                .publish(pub_hypestv, |hypestv| {
                    flowey_lib_hvlite::build_hypestv::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::WindowsMsvc,
                        },
                        profile: CommonProfile::from_release(release),
                        hypestv,
                    }
                })
                .publish(pub_vmgs_lib, |vmgs_lib| {
                    flowey_lib_hvlite::build_and_test_vmgs_lib::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::WindowsMsvc,
                        },
                        profile: CommonProfile::from_release(release),
                        vmgs_lib,
                    }
                })
                .publish(pub_igvmfilegen, |igvmfilegen| {
                    flowey_lib_hvlite::build_igvmfilegen::Request {
                        build_params:
                            flowey_lib_hvlite::build_igvmfilegen::IgvmfilegenBuildParams {
                                target: CommonTriple::Common {
                                    arch,
                                    platform: CommonPlatform::WindowsMsvc,
                                },
                                profile: CommonProfile::from_release(release).into(),
                            },
                        igvmfilegen,
                    }
                })
                .publish(pub_ohcldiag_dev, |ohcldiag_dev| {
                    flowey_lib_hvlite::build_ohcldiag_dev::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::WindowsMsvc,
                        },
                        profile: CommonProfile::from_release(release),
                        ohcldiag_dev,
                    }
                })
                .publish(pub_vmm_perf, |vmm_perf| {
                    flowey_lib_hvlite::build_vmm_perf::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::WindowsMsvc,
                        },
                        profile: CommonProfile::from_release(release),
                        vmm_perf,
                    }
                });

            all_jobs.push(job.finish());

            let vmgstool_target = CommonTriple::Common {
                arch,
                platform: CommonPlatform::WindowsMsvc,
            };
            if vmgstools
                .insert(vmgstool_target.to_string(), use_vmgstool.clone())
                .is_some()
            {
                anyhow::bail!("multiple vmgstools for the same target");
            }

            // emit a job for artifacts which _are_ in the VMM tests "hot path"
            let job = pipeline
                .new_job(
                    FlowPlatform::Windows,
                    FlowArch::X86_64,
                    format!("build artifacts {FOR_VMM_TESTS} [{arch_tag}-windows]"),
                )
                .gh_set_pool_with_fork_gate(gh_pools::default_windows().0, config)
                .ado_set_pool(ado_pools::default_windows())
                .publish(pub_openvmm, |openvmm| {
                    flowey_lib_hvlite::build_openvmm::Request {
                        params: flowey_lib_hvlite::build_openvmm::OpenvmmBuildParams {
                            target: CommonTriple::Common {
                                arch,
                                platform: CommonPlatform::WindowsMsvc,
                            },
                            profile: CommonProfile::from_release(release),
                            // FIXME: this relies on openvmm default features
                            features: [].into(),
                        },
                        openvmm,
                    }
                })
                .publish(pub_tmk_vmm, |tmk_vmm| {
                    flowey_lib_hvlite::build_tmk_vmm::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::WindowsMsvc,
                        },
                        profile: CommonProfile::from_release(release),
                        tmk_vmm,
                    }
                })
                .publish(pub_prep_steps, |prep_steps| {
                    flowey_lib_hvlite::build_prep_steps::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::WindowsMsvc,
                        },
                        profile: CommonProfile::from_release(release),
                        prep_steps,
                    }
                })
                .publish(pub_vmgstool, |vmgstool| {
                    flowey_lib_hvlite::build_vmgstool::Request {
                        target: vmgstool_target.clone(),
                        profile: CommonProfile::from_release(release),
                        with_crypto: true,
                        with_test_helpers: false,
                        vmgstool,
                    }
                })
                .publish(pub_vmgstool_dev, |vmgstool| {
                    flowey_lib_hvlite::build_vmgstool::Request {
                        target: vmgstool_target,
                        profile: CommonProfile::from_release(release),
                        with_crypto: true,
                        with_test_helpers: true,
                        vmgstool,
                    }
                })
                .publish(pub_tpm_guest_tests, |tpm_guest_tests| {
                    flowey_lib_hvlite::build_tpm_guest_tests::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::WindowsMsvc,
                        },
                        profile: CommonProfile::from_release(release),
                        tpm_guest_tests,
                    }
                })
                .publish(
                    pub_test_igvm_agent_rpc_server,
                    |test_igvm_agent_rpc_server| {
                        flowey_lib_hvlite::build_test_igvm_agent_rpc_server::Request {
                            target: CommonTriple::Common {
                                arch,
                                platform: CommonPlatform::WindowsMsvc,
                            },
                            profile: CommonProfile::from_release(release),
                            test_igvm_agent_rpc_server,
                        }
                    },
                )
                .publish(pub_vmm_tests_archive, |archive| {
                    flowey_lib_hvlite::build_nextest_vmm_tests::Request {
                        target: CommonTriple::Common {
                            arch,

                            platform: CommonPlatform::WindowsMsvc,
                        }
                        .as_triple(),
                        profile: CommonProfile::from_release(release),
                        build_mode: BuildNextestVmmTestsMode::Archive(archive),
                    }
                });

            all_jobs.push(job.finish());
        }

        // emit linux build machine jobs (without openhcl)
        for arch in [CommonArch::Aarch64, CommonArch::X86_64] {
            let arch_tag = match arch {
                CommonArch::X86_64 => "x64",
                CommonArch::Aarch64 => "aarch64",
            };

            let (pub_openvmm, use_openvmm) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-openvmm"));
            let (pub_openvmm_vhost, use_openvmm_vhost) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-openvmm_vhost"));
            let (pub_igvmfilegen, _) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-igvmfilegen"));
            let (pub_vmgs_lib, _) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-vmgs_lib"));
            let (pub_vmgstool, use_vmgstool) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-vmgstool"));
            let (pub_vmgstool_dev, _use_vmgstool_dev) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-vmgstool-dev"));
            let (pub_ohcldiag_dev, _) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-ohcldiag-dev"));
            // Also build openvmm and openvmm_vhost for musl on this job,
            // alongside pipette and tmk_vmm. This enables running VMM tests
            // on Azure Linux (MSHV) runners which have an older glibc.
            let (pub_openvmm_musl, use_openvmm_musl) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-musl-openvmm"));
            let (pub_openvmm_vhost_musl, use_openvmm_vhost_musl) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-musl-openvmm_vhost"));
            let (pub_prep_steps_musl, use_prep_steps_musl) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-musl-prep_steps"));
            let (pub_vmm_tests_archive, use_vmm_tests_archive) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-vmm-tests-archive"));
            let (pub_vmm_tests_archive_musl, use_vmm_tests_archive_musl) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-musl-vmm-tests-archive"));
            let (pub_vmm_perf_gnu, use_vmm_perf_gnu) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-vmm-perf-runner"));
            let (pub_vmm_perf_musl, use_vmm_perf_musl) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-musl-vmm-perf-runner"));
            let snp_igvm_artifact = matches!(arch, CommonArch::X86_64)
                .then(|| pipeline.new_typed_artifact("x64-linux-snp-linux-direct-igvm"));
            let mshv_host_boot_artifact = matches!(arch, CommonArch::X86_64)
                .then(|| pipeline.new_typed_artifact("x64-mshv-host-boot"));
            let mshv_payload_artifact = matches!(arch, CommonArch::X86_64)
                .then(|| pipeline.new_typed_artifact("x64-mshv-boot-artifacts"));
            let incubator_artifact = matches!(arch, CommonArch::X86_64)
                .then(|| pipeline.new_typed_artifact("x64-linux-incubator"));
            let (pub_tpm_guest_tests, use_tpm_guest_tests) =
                pipeline.new_typed_artifact(format!("{arch_tag}-linux-tpm_guest_tests"));

            // skim off interesting artifacts required by the VMM tests job
            match arch {
                CommonArch::X86_64 => {
                    vmm_tests_artifacts_linux_x86.use_openvmm_linux_x64 = Some(use_openvmm.clone());
                    vmm_tests_artifacts_windows_x86.use_tpm_guest_tests_linux_x64 =
                        Some(use_tpm_guest_tests.clone());
                    vmm_tests_artifacts_linux_x86.use_openvmm_vhost_linux_x64 =
                        Some(use_openvmm_vhost.clone());
                    vmm_tests_artifacts_linux_x86.use_prep_steps_linux_musl_x64 =
                        Some(use_prep_steps_musl.clone());
                    vmm_tests_artifacts_linux_x86.use_openvmm_linux_musl_x64 =
                        Some(use_openvmm_musl.clone());
                    vmm_tests_artifacts_linux_musl_x86.use_openvmm_linux_musl_x64 =
                        Some(use_openvmm_musl.clone());
                    vmm_tests_artifacts_linux_musl_x86.use_openvmm_vhost_linux_musl_x64 =
                        Some(use_openvmm_vhost_musl.clone());
                    vmm_tests_artifacts_linux_musl_x86.use_prep_steps_linux_musl_x64 =
                        Some(use_prep_steps_musl.clone());
                    vmm_tests_artifacts_linux_x86.use_nextest_vmm_tests_archive_linux_x64 =
                        Some(use_vmm_tests_archive.clone());
                    vmm_tests_artifacts_linux_x86.use_nextest_vmm_tests_archive_linux_musl_x64 =
                        Some(use_vmm_tests_archive_musl.clone());
                    vmm_tests_artifacts_linux_musl_x86
                        .use_nextest_vmm_tests_archive_linux_musl_x64 =
                        Some(use_vmm_tests_archive_musl.clone());
                    let (_, use_snp_igvm) = snp_igvm_artifact.as_ref().unwrap();
                    vmm_tests_artifacts_linux_x86.use_snp_linux_direct_igvm_x64 =
                        Some(use_snp_igvm.clone());
                    vmm_tests_artifacts_linux_musl_x86.use_snp_linux_direct_igvm_x64 =
                        Some(use_snp_igvm.clone());
                    let (_, use_mshv_host_boot) = mshv_host_boot_artifact.as_ref().unwrap();
                    vmm_tests_artifacts_linux_x86.use_mshv_host_boot_x64 =
                        Some(use_mshv_host_boot.clone());
                    vmm_tests_artifacts_windows_x86.use_mshv_host_boot_x64 =
                        Some(use_mshv_host_boot.clone());
                    let (_, use_mshv_payloads) = mshv_payload_artifact.as_ref().unwrap();
                    vmm_tests_artifacts_linux_x86.use_mshv_boot_artifacts_x64 =
                        Some(use_mshv_payloads.clone());
                    vmm_tests_artifacts_windows_x86.use_mshv_boot_artifacts_x64 =
                        Some(use_mshv_payloads.clone());
                    vmm_tests_artifacts_windows_x86.use_nextest_vmm_tests_archive_linux_musl_x64 =
                        Some(use_vmm_tests_archive_musl.clone());
                    vmm_tests_artifacts_windows_x86.use_openvmm_linux_musl_x64 =
                        Some(use_openvmm_musl.clone());
                    vmm_tests_artifacts_windows_x86.use_prep_steps_linux_musl_x64 =
                        Some(use_prep_steps_musl.clone());
                    use_vmm_perf_runner_gnu_x64 = Some(use_vmm_perf_gnu);
                    use_vmm_perf_runner_musl_x64 = Some(use_vmm_perf_musl);
                    use_vmm_perf_openvmm_gnu_x64 = Some(use_openvmm.clone());
                    use_vmm_perf_openvmm_musl_x64 = Some(use_openvmm_musl.clone());
                }
                CommonArch::Aarch64 => {
                    vmm_tests_artifacts_linux_x86.use_openvmm_linux_musl_aarch64 =
                        Some(use_openvmm_musl.clone());
                    vmm_tests_artifacts_linux_x86
                        .use_nextest_vmm_tests_archive_linux_musl_aarch64 =
                        Some(use_vmm_tests_archive_musl.clone());
                }
            }

            let vmgstool_target = CommonTriple::Common {
                arch,
                platform: CommonPlatform::LinuxGnu,
            };
            if vmgstools
                .insert(vmgstool_target.to_string(), use_vmgstool.clone())
                .is_some()
            {
                anyhow::bail!("multiple vmgstools for the same target");
            }

            // Emit a job for artifacts which _are not_ in the VMM tests "hot path"
            let job = pipeline
                .new_job(
                    FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                    FlowArch::X86_64,
                    format!("build artifacts {NOT_FOR_VMM_TESTS} [{arch_tag}-linux]"),
                )
                .gh_set_pool_with_fork_gate(gh_pools::default_linux().0, config)
                .ado_set_pool(ado_pools::default_linux())
                .publish(pub_vmgstool, |vmgstool| {
                    flowey_lib_hvlite::build_vmgstool::Request {
                        target: vmgstool_target.clone(),
                        profile: CommonProfile::from_release(release),
                        with_crypto: true,
                        with_test_helpers: false,
                        vmgstool,
                    }
                })
                .publish(pub_vmgstool_dev, |vmgstool| {
                    flowey_lib_hvlite::build_vmgstool::Request {
                        target: vmgstool_target,
                        profile: CommonProfile::from_release(release),
                        with_crypto: true,
                        with_test_helpers: true,
                        vmgstool,
                    }
                })
                .publish(pub_vmgs_lib, |vmgs_lib| {
                    flowey_lib_hvlite::build_and_test_vmgs_lib::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::LinuxGnu,
                        },
                        profile: CommonProfile::from_release(release),
                        vmgs_lib,
                    }
                })
                .publish(pub_igvmfilegen, |igvmfilegen| {
                    flowey_lib_hvlite::build_igvmfilegen::Request {
                        build_params:
                            flowey_lib_hvlite::build_igvmfilegen::IgvmfilegenBuildParams {
                                target: CommonTriple::Common {
                                    arch,
                                    platform: CommonPlatform::LinuxGnu,
                                },
                                profile: CommonProfile::from_release(release).into(),
                            },
                        igvmfilegen,
                    }
                })
                .publish(pub_ohcldiag_dev, |ohcldiag_dev| {
                    flowey_lib_hvlite::build_ohcldiag_dev::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::LinuxGnu,
                        },
                        profile: CommonProfile::from_release(release),
                        ohcldiag_dev,
                    }
                })
                .publish(pub_vmm_perf_gnu, |vmm_perf| {
                    flowey_lib_hvlite::build_vmm_perf::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::LinuxGnu,
                        },
                        profile: CommonProfile::from_release(release),
                        vmm_perf,
                    }
                })
                .publish(pub_vmm_perf_musl, |vmm_perf| {
                    flowey_lib_hvlite::build_vmm_perf::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::LinuxMusl,
                        },
                        profile: CommonProfile::from_release(release),
                        vmm_perf,
                    }
                });

            let job = if let Some((pub_incubator, _)) = incubator_artifact {
                // Build incubator binary (x86_64 Linux, for running TCG tests on CI hosts)
                job.publish(pub_incubator, |incubator| {
                    flowey_lib_hvlite::build_incubator::Request {
                        target: CommonTriple::X86_64_LINUX_GNU,
                        profile: CommonProfile::from_release(release).into(),
                        incubator,
                    }
                })
            } else {
                job
            };
            all_jobs.push(job.finish());

            // Emit a job for building dependencies used by just linux vmm tests
            let job = pipeline
                .new_job(
                    FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                    FlowArch::X86_64,
                    format!("build artifacts {FOR_VMM_TESTS} [{arch_tag}-linux]"),
                )
                .gh_set_pool_with_fork_gate(gh_pools::default_linux().0, config)
                .ado_set_pool(ado_pools::default_linux())
                .publish(pub_openvmm, |openvmm| {
                    flowey_lib_hvlite::build_openvmm::Request {
                        params: flowey_lib_hvlite::build_openvmm::OpenvmmBuildParams {
                            target: CommonTriple::Common {
                                arch,
                                platform: CommonPlatform::LinuxGnu,
                            },
                            profile: CommonProfile::from_release(release),
                            // FIXME: this relies on openvmm default features
                            features: [flowey_lib_hvlite::build_openvmm::OpenvmmFeature::Tpm]
                                .into(),
                        },
                        openvmm,
                    }
                })
                .publish(pub_openvmm_vhost, |openvmm_vhost| {
                    flowey_lib_hvlite::build_openvmm_vhost::Request {
                        params: flowey_lib_hvlite::build_openvmm_vhost::OpenvmmVhostBuildParams {
                            target: CommonTriple::Common {
                                arch,
                                platform: CommonPlatform::LinuxGnu,
                            },
                            profile: CommonProfile::from_release(release),
                        },
                        openvmm_vhost,
                    }
                })
                .publish(pub_tpm_guest_tests, |tpm_guest_tests| {
                    flowey_lib_hvlite::build_tpm_guest_tests::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::LinuxGnu,
                        },
                        profile: CommonProfile::from_release(release),
                        tpm_guest_tests,
                    }
                })
                .publish(pub_openvmm_musl, |openvmm| {
                    flowey_lib_hvlite::build_openvmm::Request {
                        params: flowey_lib_hvlite::build_openvmm::OpenvmmBuildParams {
                            target: CommonTriple::Common {
                                arch,
                                platform: CommonPlatform::LinuxMusl,
                            },
                            profile: CommonProfile::from_release(release),
                            features: [flowey_lib_hvlite::build_openvmm::OpenvmmFeature::Tpm]
                                .into(),
                        },
                        openvmm,
                    }
                })
                .publish(pub_openvmm_vhost_musl, |openvmm_vhost| {
                    flowey_lib_hvlite::build_openvmm_vhost::Request {
                        params: flowey_lib_hvlite::build_openvmm_vhost::OpenvmmVhostBuildParams {
                            target: CommonTriple::Common {
                                arch,
                                platform: CommonPlatform::LinuxMusl,
                            },
                            profile: CommonProfile::from_release(release),
                        },
                        openvmm_vhost,
                    }
                })
                .publish(pub_prep_steps_musl, |prep_steps| {
                    flowey_lib_hvlite::build_prep_steps::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::LinuxMusl,
                        },
                        profile: CommonProfile::from_release(release),
                        prep_steps,
                    }
                })
                .publish(pub_vmm_tests_archive, |archive| {
                    flowey_lib_hvlite::build_nextest_vmm_tests::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::LinuxGnu,
                        }
                        .as_triple(),
                        profile: CommonProfile::from_release(release),
                        build_mode: BuildNextestVmmTestsMode::Archive(archive),
                    }
                })
                .publish(pub_vmm_tests_archive_musl, |archive| {
                    flowey_lib_hvlite::build_nextest_vmm_tests::Request {
                        target: CommonTriple::Common {
                            arch,
                            platform: CommonPlatform::LinuxMusl,
                        }
                        .as_triple(),
                        profile: CommonProfile::from_release(release),
                        build_mode: BuildNextestVmmTestsMode::Archive(archive),
                    }
                });

            let job = if let Some((pub_snp_igvm, _)) = snp_igvm_artifact {
                job.publish(pub_snp_igvm, |snp_linux_direct_igvm| {
                    flowey_lib_hvlite::build_snp_linux_direct_igvm::Request {
                        snp_linux_direct_igvm,
                    }
                })
            } else {
                job
            };
            let job = if let Some((pub_host_boot, _)) = mshv_host_boot_artifact {
                job.publish(pub_host_boot, |host_boot| {
                    flowey_lib_hvlite::build_mshv_host_boot::Request {
                        profile: CommonProfile::from_release(release),
                        host_boot,
                    }
                })
            } else {
                job
            };
            let job = if let Some((publish, _)) = mshv_payload_artifact {
                job.publish(publish, |artifacts| {
                    flowey_lib_hvlite::resolve_mshv_boot_artifacts::Request {
                        arch: CommonArch::X86_64,
                        artifacts,
                    }
                })
            } else {
                job
            };
            all_jobs.push(job.finish());
        }

        let mut use_openhcl_igvm_files_mi_secure_x86 = BTreeMap::new();
        let mut pub_vmfirmwareigvm_cvm_x64 = Some(pub_vmfirmwareigvm_cvm_x64);
        let mut pub_vmfirmwareigvm_cvm_mi_secure_x64 = Some(pub_vmfirmwareigvm_cvm_mi_secure_x64);

        // emit openhcl build job
        for (arch, mi_secure) in [
            (CommonArch::Aarch64, false),
            (CommonArch::X86_64, false),
            (CommonArch::X86_64, true),
        ] {
            let arch_tag = match arch {
                CommonArch::X86_64 => "x64",
                CommonArch::Aarch64 => "aarch64",
            };

            let additional_tag = mi_secure.then_some("mi-secure");

            let openvmm_hcl_profile = if release {
                OpenvmmHclBuildProfile::OpenvmmHclShip
            } else {
                OpenvmmHclBuildProfile::Debug
            };

            let mut igvm_recipes = match (arch, mi_secure) {
                (CommonArch::X86_64, false) => vec![
                    OpenhclIgvmRecipe::X64,
                    OpenhclIgvmRecipe::X64Devkern,
                    OpenhclIgvmRecipe::X64TestLinuxDirect,
                    OpenhclIgvmRecipe::X64TestSivm,
                    OpenhclIgvmRecipe::X64TestLinuxDirectDevkern,
                    OpenhclIgvmRecipe::X64Cvm,
                ],
                (CommonArch::X86_64, true) => vec![
                    OpenhclIgvmRecipe::X64,
                    OpenhclIgvmRecipe::X64TestLinuxDirect,
                    OpenhclIgvmRecipe::X64Cvm,
                ],
                (CommonArch::Aarch64, false) => {
                    vec![
                        OpenhclIgvmRecipe::Aarch64,
                        OpenhclIgvmRecipe::Aarch64Devkern,
                    ]
                }
                _ => unreachable!(),
            };
            if flowey_lib_hvlite::_jobs::cfg_versions::OPENHCL_KERNEL_DEV_VERSION.is_none() {
                igvm_recipes.retain(|recipe| !recipe.uses_dev_kernel());
            }

            let (mut pub_openhcl_igvms, use_openhcl_igvms) =
                pipeline.new_typed_artifact_collection(igvm_recipes.clone(), additional_tag, None);
            let (mut pub_openhcl_igvms_extras, _use_openhcl_igvms_extras) = pipeline
                .new_typed_artifact_collection(
                    igvm_recipes.clone(),
                    additional_tag,
                    Some("extras"),
                );
            let (pub_openhcl_baseline, _use_openhcl_baseline) =
                (matches!(config, PipelineConfig::Ci) && !mi_secure)
                    .then(|| pipeline.new_typed_artifact(artifact_name_openhcl_baseline(arch)))
                    .unzip();
            // skim off interesting artifacts required by the VMM tests job
            match (arch, mi_secure) {
                (CommonArch::X86_64, false) => {
                    vmm_tests_artifacts_windows_x86.use_openhcl_standard_x64 =
                        use_openhcl_igvms.get(&OpenhclIgvmRecipe::X64).cloned();
                    vmm_tests_artifacts_windows_x86.use_openhcl_cvm_x64 =
                        use_openhcl_igvms.get(&OpenhclIgvmRecipe::X64Cvm).cloned();
                    vmm_tests_artifacts_windows_x86.use_openhcl_linux_direct_x64 =
                        use_openhcl_igvms
                            .get(&OpenhclIgvmRecipe::X64TestLinuxDirect)
                            .cloned();
                    vmm_tests_artifacts_windows_x86.use_openhcl_sivm_x64 = use_openhcl_igvms
                        .get(&OpenhclIgvmRecipe::X64TestSivm)
                        .cloned();
                }
                (CommonArch::X86_64, true) => {
                    // we'll skim these off later so we can reuse most of the
                    // standard x64 builder
                    use_openhcl_igvm_files_mi_secure_x86 = use_openhcl_igvms;
                }
                (CommonArch::Aarch64, false) => {
                    vmm_tests_artifacts_windows_aarch64.use_openhcl_standard_aarch64 =
                        use_openhcl_igvms.get(&OpenhclIgvmRecipe::Aarch64).cloned();
                }
                _ => unreachable!(),
            }

            let build_openhcl_job_tag = |arch_tag, mi_secure| {
                format!(
                    "build openhcl {}[{arch_tag}-linux]",
                    if mi_secure { "(mi-secure) " } else { "" }
                )
            };
            let job = pipeline
                .new_job(
                    FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                    FlowArch::X86_64,
                    build_openhcl_job_tag(arch_tag, mi_secure),
                )
                .gh_set_pool_with_fork_gate(gh_pools::linux_amd_v6_1es().0, config)
                .ado_set_pool(ado_pools::default_linux())
                .dep_on(|ctx| {
                    let mut pub_openhcl_baseline = pub_openhcl_baseline;

                    flowey_lib_hvlite::_jobs::build_and_publish_openhcl_igvm_from_recipe::Params {
                        igvm_files: igvm_recipes
                            .into_iter()
                            .map(|recipe| {
                                let pub_openhcl_igvm = pub_openhcl_igvms.remove(&recipe).unwrap();
                                let pub_openhcl_igvm_extras =
                                    pub_openhcl_igvms_extras.remove(&recipe).unwrap();
                                let vmfirmwareigvm_dll = if recipe == OpenhclIgvmRecipe::X64Cvm
                                    && arch == CommonArch::X86_64
                                {
                                    if mi_secure {
                                        pub_vmfirmwareigvm_cvm_mi_secure_x64.take()
                                    } else {
                                        pub_vmfirmwareigvm_cvm_x64.take()
                                    }
                                } else {
                                    None
                                };
                                // The size baseline always uses the standard recipe,
                                let baseline_artifact = match recipe {
                                    OpenhclIgvmRecipe::X64 | OpenhclIgvmRecipe::Aarch64 => {
                                        pub_openhcl_baseline.take()
                                    }
                                    _ => None,
                                };
                                (
                                    OpenhclIgvmBuildParams {
                                        profile: openvmm_hcl_profile,
                                        recipe,
                                        custom_target: Some(CommonTriple::Custom(
                                            openhcl_musl_target(arch),
                                        )),
                                        extra_features: if mi_secure {
                                            [OpenvmmHclFeature::MiSecure].into()
                                        } else {
                                            BTreeSet::new()
                                        },
                                        uefi_firmware_flavor: patina_nightly
                                            .then_some(FirmwareFlavor::PatinaClangPdb),
                                        // mi secure uses release_cfg=false to select dev manifests (with larger
                                        // VTL2 memory) since mi-secure adds overhead that may not fit in
                                        // the tighter release memory budget.
                                        release_cfg: release && !mi_secure,
                                        // Enable confidential diagnostics on the CVM IGVM
                                        // consumed by the VMM tests.
                                        confidential_debug: true,
                                    },
                                    OpenhclIgvmOutputs {
                                        openhcl_igvm: ctx.publish_typed_artifact(pub_openhcl_igvm),
                                        openhcl_igvm_extras: ctx
                                            .publish_typed_artifact(pub_openhcl_igvm_extras),
                                        vmfirmwareigvm_dll: vmfirmwareigvm_dll
                                            .map(|artifact| ctx.publish_typed_artifact(artifact)),
                                        artifact_openhcl_verify_size_baseline: baseline_artifact
                                            .map(|artifact| ctx.publish_typed_artifact(artifact)),
                                    },
                                )
                            })
                            .collect(),
                    }
                });

            all_jobs.push(job.finish());

            // TODO: Once we have a few runs of the openvmm-mirror PR pipeline, this job can be re-worked to use ADO artifacts instead of GH artifacts.
            if matches!(config, PipelineConfig::Pr)
                && !matches!(backend_hint, PipelineBackendHint::Ado)
                && !mi_secure
            {
                let job = pipeline
                    .new_job(
                        FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                        FlowArch::X86_64,
                        format!("verify openhcl binary size [{}]", arch_tag),
                    )
                    .gh_set_pool_with_fork_gate(gh_pools::linux_x64_gh().0, config)
                    .gh_dangerous_override_if(
                        "github.repository == 'microsoft/openvmm' && github.event.pull_request.draft == false",
                    )
                    .side_effect(|done| {
                        flowey_lib_hvlite::_jobs::check_openvmm_hcl_size::Request {
                            target: CommonTriple::Common {
                                arch,
                                platform: CommonPlatform::LinuxMusl,
                            },
                            done,
                            pipeline_name: "openvmm-ci.yaml".into(),
                            job_name: build_openhcl_job_tag(arch_tag, mi_secure),
                        }
                    });
                all_jobs.push(job.finish());
            }
        }

        // Emit clippy + unit-test jobs
        //
        // The only reason we bundle clippy and unit-tests together is to avoid
        // requiring another build agent.
        struct ClippyUnitTestJobParams<'a> {
            platform: FlowPlatform,
            arch: FlowArch,
            gh_pool: GhRunner,
            ado_pool: Option<AdoPool>,
            clippy_targets: Option<(&'a str, &'a [(Triple, bool)])>,
            unit_test_target: Option<(&'a str, Triple)>,
        }

        let macos_clippy_targets = [(target_lexicon::triple!("aarch64-apple-darwin"), false)];
        let x64_linux_macos_clippy_targets = [
            (target_lexicon::triple!("x86_64-unknown-linux-gnu"), false),
            (target_lexicon::triple!("aarch64-apple-darwin"), false),
        ];

        for ClippyUnitTestJobParams {
            platform,
            arch,
            gh_pool,
            ado_pool,
            clippy_targets,
            unit_test_target,
        } in [
            ClippyUnitTestJobParams {
                platform: FlowPlatform::Windows,
                arch: FlowArch::X86_64,
                gh_pool: gh_pools::windows_intel_v6_1es().0,
                ado_pool: Some(ado_pools::windows_amd_v6_1es()),
                clippy_targets: Some((
                    "x64-windows",
                    &[(target_lexicon::triple!("x86_64-pc-windows-msvc"), false)],
                )),
                unit_test_target: Some((
                    "x64-windows",
                    target_lexicon::triple!("x86_64-pc-windows-msvc"),
                )),
            },
            ClippyUnitTestJobParams {
                platform: FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                arch: FlowArch::X86_64,
                gh_pool: gh_pools::linux_amd_v6_1es().0,
                ado_pool: Some(ado_pools::linux_amd_v6_1es()),
                clippy_targets: if quick_check_job.is_some() {
                    // quick check already ran clippy for x64-linux;
                    // still need macos cross-clippy here.
                    Some(("macos", macos_clippy_targets.as_slice()))
                } else {
                    Some((
                        "x64-linux, macos",
                        x64_linux_macos_clippy_targets.as_slice(),
                    ))
                },
                unit_test_target: Some((
                    "x64-linux",
                    target_lexicon::triple!("x86_64-unknown-linux-gnu"),
                )),
            },
            ClippyUnitTestJobParams {
                platform: FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                arch: FlowArch::X86_64,
                gh_pool: gh_pools::linux_amd_v6_1es().0,
                ado_pool: Some(ado_pools::linux_amd_v6_1es()),
                clippy_targets: Some((
                    "x64-linux-musl, misc nostd",
                    &[(openhcl_musl_target(CommonArch::X86_64), true)],
                )),
                unit_test_target: Some(("x64-linux-musl", openhcl_musl_target(CommonArch::X86_64))),
            },
            ClippyUnitTestJobParams {
                platform: FlowPlatform::Windows,
                arch: FlowArch::Aarch64,
                gh_pool: gh_pools::windows_arm_v6_1es().0,
                ado_pool: None,
                clippy_targets: Some((
                    "aarch64-windows",
                    &[(target_lexicon::triple!("aarch64-pc-windows-msvc"), false)],
                )),
                unit_test_target: Some((
                    "aarch64-windows",
                    target_lexicon::triple!("aarch64-pc-windows-msvc"),
                )),
            },
            ClippyUnitTestJobParams {
                platform: FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                arch: FlowArch::Aarch64,
                gh_pool: gh_pools::linux_arm_v5_1es().0,
                ado_pool: None,
                clippy_targets: Some((
                    "aarch64-linux",
                    &[(target_lexicon::triple!("aarch64-unknown-linux-gnu"), false)],
                )),
                unit_test_target: Some((
                    "aarch64-linux",
                    target_lexicon::triple!("aarch64-unknown-linux-gnu"),
                )),
            },
            ClippyUnitTestJobParams {
                platform: FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                arch: FlowArch::Aarch64,
                gh_pool: gh_pools::linux_arm_v5_1es().0,
                ado_pool: None,
                clippy_targets: Some((
                    "aarch64-linux-musl, misc nostd",
                    &[(openhcl_musl_target(CommonArch::Aarch64), true)],
                )),
                unit_test_target: Some((
                    "aarch64-linux-musl",
                    openhcl_musl_target(CommonArch::Aarch64),
                )),
            },
        ] {
            // Skip unsupported jobs on ADO backend
            if matches!(backend_hint, PipelineBackendHint::Ado) && ado_pool.is_none() {
                continue;
            }

            let mut job_name = Vec::new();
            if let Some((label, _)) = &clippy_targets {
                job_name.push(format!("clippy [{label}]"));
            }
            if let Some((label, _)) = &unit_test_target {
                job_name.push(format!("unit tests [{label}]"));
            }
            let job_name = job_name.join(", ");

            let unit_test_target = unit_test_target.map(|(label, target)| {
                let test_label = format!("{label}-unit-tests");
                let pub_unit_test_junit_xml = if matches!(backend_hint, PipelineBackendHint::Local)
                {
                    Some(pipeline.new_artifact(&test_label).0)
                } else {
                    None
                };
                (test_label, target, pub_unit_test_junit_xml)
            });

            let mut clippy_unit_test_job = pipeline
                .new_job(platform, arch, job_name)
                .gh_set_pool_with_fork_gate(gh_pool, config);

            if let Some(pool) = ado_pool {
                clippy_unit_test_job = clippy_unit_test_job.ado_set_pool(pool);
            }

            if let Some((_, targets)) = clippy_targets {
                for (target, also_check_misc_nostd_crates) in targets {
                    clippy_unit_test_job = clippy_unit_test_job.side_effect(|done| {
                        flowey_lib_hvlite::_jobs::check_clippy::Request {
                            target: target.clone(),
                            profile: CommonProfile::from_release(release),
                            done,
                            also_check_misc_nostd_crates: *also_check_misc_nostd_crates,
                        }
                    });
                }
            }

            if let Some((test_label, target, pub_unit_test_junit_xml)) = unit_test_target {
                clippy_unit_test_job = clippy_unit_test_job
                    .dep_on(|ctx| {
                        flowey_lib_hvlite::_jobs::build_and_run_nextest_unit_tests::Params {
                            junit_test_label: test_label,
                            nextest_profile: NextestProfile::Ci,
                            fail_job_on_test_fail: true,
                            target: target.clone(),
                            profile: CommonProfile::from_release(release),
                            artifact_dir: pub_unit_test_junit_xml.map(|x| ctx.publish_artifact(x)),
                            done: ctx.new_done_handle(),
                        }
                    })
                    .side_effect(|done| {
                        flowey_lib_hvlite::_jobs::build_and_run_doc_tests::Params {
                            target,
                            profile: CommonProfile::from_release(release),
                            done,
                        }
                    });
            }

            all_jobs.push(clippy_unit_test_job.finish());
        }

        let vmm_tests_artifacts_windows_intel_x86 = vmm_tests_artifacts_windows_x86
            .clone()
            .finish()
            .map_err(|missing| {
                anyhow::anyhow!("missing required windows-intel vmm_tests artifact: {missing}")
            })?;
        let vmm_tests_artifacts_windows_intel_mi_secure_x86 = {
            let mut builder = vmm_tests_artifacts_windows_x86.clone();
            builder.use_vmfirmwareigvm_cvm_x64 = Some(use_vmfirmwareigvm_cvm_mi_secure_x64);
            builder.use_openhcl_standard_x64 = use_openhcl_igvm_files_mi_secure_x86
                .get(&OpenhclIgvmRecipe::X64)
                .cloned();
            builder.use_openhcl_cvm_x64 = use_openhcl_igvm_files_mi_secure_x86
                .get(&OpenhclIgvmRecipe::X64Cvm)
                .cloned();
            builder.use_openhcl_linux_direct_x64 = use_openhcl_igvm_files_mi_secure_x86
                .get(&OpenhclIgvmRecipe::X64TestLinuxDirect)
                .cloned();
            builder
        }
        .finish()
        .map_err(|missing| {
            anyhow::anyhow!(
                "missing required windows-intel-mi-secure vmm_tests artifact: {missing}"
            )
        })?;
        let vmm_tests_artifacts_windows_intel_tdx_x86 = vmm_tests_artifacts_windows_x86
            .clone()
            .finish()
            .map_err(|missing| {
                anyhow::anyhow!("missing required windows-intel-tdx vmm_tests artifact: {missing}")
            })?;
        let vmm_tests_artifacts_windows_amd_x86 = vmm_tests_artifacts_windows_x86
            .clone()
            .finish()
            .map_err(|missing| {
                anyhow::anyhow!("missing required windows-amd vmm_tests artifact: {missing}")
            })?;
        let vmm_tests_artifacts_windows_amd_snp_x86 = vmm_tests_artifacts_windows_x86
            .finish()
            .map_err(|missing| {
                anyhow::anyhow!("missing required windows-amd-snp vmm_tests artifact: {missing}")
            })?;
        let vmm_tests_artifacts_linux_snp_mshv_x86 = vmm_tests_artifacts_linux_musl_x86
            .clone()
            .finish()
            .map_err(|missing| {
                anyhow::anyhow!(
                    "missing required linux-snp-mshv (musl) vmm_tests artifact: {missing}"
                )
            })?;
        let vmm_tests_artifacts_linux_mshv_x86 = vmm_tests_artifacts_linux_musl_x86
            .finish()
            .map_err(|missing| {
                anyhow::anyhow!("missing required linux-mshv (musl) vmm_tests artifact: {missing}")
            })?;
        let vmm_tests_artifacts_linux_x86 =
            vmm_tests_artifacts_linux_x86.finish().map_err(|missing| {
                anyhow::anyhow!("missing required linux vmm_tests artifact: {missing}")
            })?;
        let vmm_tests_artifacts_windows_aarch64 = vmm_tests_artifacts_windows_aarch64
            .finish()
            .map_err(|missing| {
                anyhow::anyhow!("missing required windows-aarch64 vmm_tests artifact: {missing}")
            })?;

        // Emit VMM tests runner jobs
        struct VmmTestJobParams<'a> {
            platform: FlowPlatform,
            arch: FlowArch,
            gh_pool: (GhRunner, NextestProfile),
            ado_pool: Option<AdoPool>,
            label: &'a str,
            target: CommonTriple,
            resolve_vmm_tests_artifacts: ResolveVmmTestsBuiltArtifacts,
            nextest_filter_expr: String,
            downloaded_artifacts: Vec<ErasedVmmTestImage>,
            prep_steps_variants: Vec<String>,
            external_deps: VmmTestsExternalDeps,
            prebuilt_artifacts: VmmTestsPreBuiltArtifactsSelections,
        }

        let standard_filter = {
            // Standard VM-based CI machines should be able to run all tests except
            // those that require special hardware features (tdx/snp) or need to be
            // run on a baremetal host.
            let mut filter = "all()".to_string();

            // Run "very_heavy" tests that require lots of VPs on the self-hosted
            // CVM runners that have more cores.
            filter.push_str(" & !test(very_heavy)");

            // Even though VBS tests can run on standard CI machines, we exclude
            // them here to avoid needing to run prep_steps on non-self-hosted
            // runners. This saves several minutes of CI time that would be used
            // for very few tests. We need to run prep_steps on CVM runners
            // anyways, so we might as well run those tests there.
            //
            // Include other CVM flavors here so they show up in the inverse.
            filter.push_str(" & !test(vbs) & !test(snp) & !test(tdx)");

            // Run PCAT tests on CVM runners to avoid downloading the Gen1 VHDs
            filter.push_str(" & !test(pcat)");

            // Currently, we don't have a good way for ADO runners to authenticate in GitHub
            // (that don't involve PATs) which is a requirement to download GH Workflow Artifacts
            // required by the upgrade and downgrade servicing tests. For now,
            // we will exclude these tests from running in the internal mirror.
            if matches!(backend_hint, PipelineBackendHint::Ado) {
                filter.push_str(" & !(test(servicing) & (test(upgrade) + test(downgrade)))");
            }

            // Run these tests on the cvm runners where we don't
            // need to download the extra VHDs (since they are cached).
            filter.push_str(
                " & !test(ubuntu_2404_server_x64) & !test(windows_datacenter_core_2025_x64)",
            );

            filter
        };

        let windows_x64_host_test_artifacts = vec![
            test_vhd::ALPINE_3_23_X64.into(),
            test_vhd::GEN2_WINDOWS_DATA_CENTER_CORE2022_X64.into(),
            test_vhd::UBUNTU_2404_SERVER_X64.into(),
            test_vhd::UBUNTU_2504_SERVER_X64.into(),
            test_vmgs::VMGS_WITH_BOOT_ENTRY.into(),
            test_vmgs::VMGS_WITH_16K_TPM.into(),
        ];

        let linux_x64_host_test_artifacts = vec![
            test_vhd::ALPINE_3_23_X64.into(),
            test_vhd::GEN2_WINDOWS_DATA_CENTER_CORE2022_X64.into(),
            test_vhd::GEN2_WINDOWS_DATA_CENTER_CORE2025_X64.into(),
            test_vhd::UBUNTU_2404_SERVER_X64.into(),
            test_vhd::UBUNTU_2504_SERVER_X64.into(),
            test_vmgs::VMGS_WITH_BOOT_ENTRY.into(),
            test_vmgs::VMGS_WITH_16K_TPM.into(),
        ];

        let linux_x64_emu_host_test_artifacts = {
            let mut artifacts = linux_x64_host_test_artifacts.clone();
            artifacts.extend_from_slice(&[
                test_vhd::ALPINE_3_23_AARCH64.into(),
                test_vhd::UBUNTU_2404_SERVER_AARCH64.into(),
            ]);
            artifacts
        };
        let mut linux_x64_kvm_test_artifacts = linux_x64_emu_host_test_artifacts.clone();
        linux_x64_kvm_test_artifacts.push(test_vhd::GEN2_WINDOWS_DATA_CENTER_CORE2025_X64.into());

        // Prep variants needed by tests in the standard x64 filter
        // (e.g. boot_no_vmbus_windows needs the no-vmbus prepped VHD).
        let standard_x64_prep_variants: Vec<String> = vec!["no-vmbus".into()];

        // Run the OpenHCL subset of the standard tests against the mi-secure
        // builds. Exclude tests that check OpenHCL memory usage against fixed
        // baselines, since mi-secure's guard pages change the memory usage.
        let mi_secure_filter = format!(
            "({standard_filter}) & test(openhcl) & !test(memory_validation) & !test(heuristic)"
        );

        // Run everything that we didn't run in the standard filter
        let cvm_filter = format!("!({standard_filter})");

        let windows_x64_cvm_test_artifacts = vec![
            test_vhd::FREE_BSD_13_2_X64.into(),
            test_iso::FREE_BSD_13_2_X64.into(),
            test_vhd::GEN1_WINDOWS_DATA_CENTER_CORE2022_X64.into(),
            test_vhd::GEN2_WINDOWS_DATA_CENTER_CORE2022_X64.into(),
            test_vhd::GEN2_WINDOWS_DATA_CENTER_CORE2025_X64.into(),
            test_vhd::UBUNTU_2404_SERVER_X64.into(),
            test_vhd::UBUNTU_2504_SERVER_X64.into(),
            test_vmgs::VMGS_WITH_16K_TPM.into(),
        ];

        let standard_x64_prebuilt_artifacts = VmmTestsPreBuiltArtifactsSelections {
            test_linux_initrd_x64: true,
            test_linux_kernel_x64: true,
            test_linux_bzimage_x64: true,
            uefi_x64: true,
            release_openhcl_standard_x64: !matches!(backend_hint, PipelineBackendHint::Ado),
            release_openhcl_linux_direct_x64: !matches!(backend_hint, PipelineBackendHint::Ado),
            ..Default::default()
        };

        for VmmTestJobParams {
            platform,
            arch,
            gh_pool,
            ado_pool,
            label,
            target,
            resolve_vmm_tests_artifacts,
            nextest_filter_expr,
            downloaded_artifacts,
            prep_steps_variants,
            external_deps,
            prebuilt_artifacts,
        } in [
            VmmTestJobParams {
                platform: FlowPlatform::Windows,
                arch: FlowArch::X86_64,
                gh_pool: gh_pools::windows_intel_v6_1es(),
                ado_pool: Some(ado_pools::windows_intel_v6_1es()),
                label: "x64-windows-intel",
                target: CommonTriple::X86_64_WINDOWS_MSVC,
                resolve_vmm_tests_artifacts: vmm_tests_artifacts_windows_intel_x86,
                nextest_filter_expr: standard_filter.clone(),
                downloaded_artifacts: windows_x64_host_test_artifacts.clone(),
                prep_steps_variants: standard_x64_prep_variants.clone(),
                external_deps: VmmTestsExternalDeps::Windows(VmmTestsExternalDepsWindows {
                    hyperv: true,
                    whp: true,
                    hardware_isolation: false,
                }),
                prebuilt_artifacts: VmmTestsPreBuiltArtifactsSelections {
                    mshv_test_kernel_x64: true,
                    ..standard_x64_prebuilt_artifacts.clone()
                },
            },
            VmmTestJobParams {
                platform: FlowPlatform::Windows,
                arch: FlowArch::X86_64,
                gh_pool: gh_pools::windows_intel_v6_1es(),
                ado_pool: Some(ado_pools::windows_intel_v6_1es()),
                label: "x64-windows-intel-mi-secure",
                target: CommonTriple::X86_64_WINDOWS_MSVC,
                resolve_vmm_tests_artifacts: vmm_tests_artifacts_windows_intel_mi_secure_x86,
                nextest_filter_expr: mi_secure_filter,
                downloaded_artifacts: windows_x64_host_test_artifacts.clone(),
                prep_steps_variants: Vec::new(),
                external_deps: VmmTestsExternalDeps::Windows(VmmTestsExternalDepsWindows {
                    hyperv: true,
                    whp: true,
                    hardware_isolation: false,
                }),
                prebuilt_artifacts: standard_x64_prebuilt_artifacts.clone(),
            },
            VmmTestJobParams {
                platform: FlowPlatform::Windows,
                arch: FlowArch::X86_64,
                gh_pool: gh_pools::windows_tdx_gnr_self_hosted_baremetal(),
                ado_pool: None,
                label: "x64-windows-intel-tdx",
                target: CommonTriple::X86_64_WINDOWS_MSVC,
                resolve_vmm_tests_artifacts: vmm_tests_artifacts_windows_intel_tdx_x86,
                nextest_filter_expr: cvm_filter.clone(),
                downloaded_artifacts: windows_x64_cvm_test_artifacts.clone(),
                prep_steps_variants: vec!["standard".into()],
                external_deps: VmmTestsExternalDeps::Windows(VmmTestsExternalDepsWindows {
                    hyperv: true,
                    whp: true,
                    hardware_isolation: true,
                }),
                prebuilt_artifacts: VmmTestsPreBuiltArtifactsSelections {
                    release_openhcl_linux_direct_x64: false,
                    ..standard_x64_prebuilt_artifacts.clone()
                },
            },
            VmmTestJobParams {
                platform: FlowPlatform::Windows,
                arch: FlowArch::X86_64,
                // a Windows hypervisor bug causes VMM tests to crash
                // when running on v7, so use v6
                gh_pool: gh_pools::windows_amd_v6_1es(),
                ado_pool: Some(ado_pools::windows_amd_v6_1es()),
                label: "x64-windows-amd",
                target: CommonTriple::X86_64_WINDOWS_MSVC,
                resolve_vmm_tests_artifacts: vmm_tests_artifacts_windows_amd_x86,
                nextest_filter_expr: standard_filter.clone(),
                downloaded_artifacts: windows_x64_host_test_artifacts.clone(),
                prep_steps_variants: standard_x64_prep_variants.clone(),
                external_deps: VmmTestsExternalDeps::Windows(VmmTestsExternalDepsWindows {
                    hyperv: true,
                    whp: true,
                    hardware_isolation: false,
                }),
                prebuilt_artifacts: VmmTestsPreBuiltArtifactsSelections {
                    mshv_test_kernel_x64: true,
                    ..standard_x64_prebuilt_artifacts.clone()
                },
            },
            VmmTestJobParams {
                platform: FlowPlatform::Windows,
                arch: FlowArch::X86_64,
                gh_pool: gh_pools::windows_snp_self_hosted_baremetal(),
                ado_pool: None,
                label: "x64-windows-amd-snp",
                target: CommonTriple::X86_64_WINDOWS_MSVC,
                resolve_vmm_tests_artifacts: vmm_tests_artifacts_windows_amd_snp_x86,
                // - Hyper-V VBS VMs fail on AMD with recent prerelease builds
                // TODO: re-enable once fixed.
                nextest_filter_expr: format!("{cvm_filter} & !(test(hyperv) & test(vbs))"),
                downloaded_artifacts: windows_x64_cvm_test_artifacts,
                prep_steps_variants: vec!["standard".into()],
                external_deps: VmmTestsExternalDeps::Windows(VmmTestsExternalDepsWindows {
                    hyperv: true,
                    whp: true,
                    hardware_isolation: true,
                }),
                prebuilt_artifacts: VmmTestsPreBuiltArtifactsSelections {
                    release_openhcl_linux_direct_x64: false,
                    ..standard_x64_prebuilt_artifacts.clone()
                },
            },
            VmmTestJobParams {
                platform: FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                arch: FlowArch::X86_64,
                gh_pool: gh_pools::linux_amd_v7_1es(),
                ado_pool: Some(ado_pools::linux_amd_v6_1es()),
                label: "x64-linux-amd-kvm",
                target: CommonTriple::X86_64_LINUX_GNU,
                resolve_vmm_tests_artifacts: vmm_tests_artifacts_linux_x86,
                // - No legal way to obtain gen1 pcat blobs on non-msft linux machines
                nextest_filter_expr: "all() & !test(pcat)".into(),
                downloaded_artifacts: linux_x64_kvm_test_artifacts,
                prep_steps_variants: standard_x64_prep_variants.clone(),
                external_deps: VmmTestsExternalDeps::Linux(VmmTestsExternalDepsLinux {
                    hugetlb_2mb_overcommit_pages: Some(HUGETLB_2MB_OVERCOMMIT_PAGES),
                    prepare_vhost_vsock: true,
                }),
                prebuilt_artifacts: VmmTestsPreBuiltArtifactsSelections {
                    test_linux_kernel_aarch64: true,
                    test_linux_kernel_cca_aarch64: true,
                    test_linux_initrd_aarch64: true,
                    uefi_aarch64: true,
                    qemu_system_aarch64_linux_x64: true,
                    mshv_test_kernel_x64: true,
                    release_openhcl_standard_x64: false,
                    ..standard_x64_prebuilt_artifacts
                },
            },
            VmmTestJobParams {
                platform: FlowPlatform::Linux(FlowPlatformLinuxDistro::AzureLinux),
                arch: FlowArch::X86_64,
                // mshv image needs to be updated to use nvme for v6+ skus
                gh_pool: gh_pools::linux_mshv_intel_v5_1es(),
                ado_pool: None,
                label: "x64-linux-intel-mshv",
                target: CommonTriple::X86_64_LINUX_MUSL,
                resolve_vmm_tests_artifacts: vmm_tests_artifacts_linux_mshv_x86,
                // - No legal way to obtain gen1 pcat blobs on non-msft linux machines
                // - No additional coverage gained by running qemu tests on mshv
                //   runners as well as kvm, since it is emulated.
                // - Windows Server 2025 needs an initial reset, which MSHV rejects while
                //   restoring reset state. Keep its KVP test covered by KVM and Windows jobs.
                nextest_filter_expr: "all() & !test(pcat) & !test(qemu) & !test(windows_datacenter_core_2025_x64_kvp_ic)".into(),
                downloaded_artifacts: linux_x64_host_test_artifacts.clone(),
                prep_steps_variants: standard_x64_prep_variants.clone(),
                external_deps: VmmTestsExternalDeps::Linux(VmmTestsExternalDepsLinux {
                    hugetlb_2mb_overcommit_pages: None,
                    prepare_vhost_vsock: true,
                }),
                prebuilt_artifacts: VmmTestsPreBuiltArtifactsSelections {
                    release_openhcl_standard_x64: false,
                    ..standard_x64_prebuilt_artifacts.clone()
                },
            },
            VmmTestJobParams {
                platform: FlowPlatform::Linux(FlowPlatformLinuxDistro::AzureLinux),
                arch: FlowArch::X86_64,
                gh_pool: gh_pools::linux_snp_mshv_self_hosted(),
                ado_pool: None,
                label: "x64-linux-amd-snp-mshv",
                target: CommonTriple::X86_64_LINUX_MUSL,
                resolve_vmm_tests_artifacts: vmm_tests_artifacts_linux_snp_mshv_x86,
                nextest_filter_expr: "test(linux_x64_snp)".to_string(),
                downloaded_artifacts: Vec::new(),
                prep_steps_variants: Vec::new(),
                external_deps: VmmTestsExternalDeps::Linux(VmmTestsExternalDepsLinux {
                    hugetlb_2mb_overcommit_pages: None,
                    prepare_vhost_vsock: false,
                }),
                prebuilt_artifacts: VmmTestsPreBuiltArtifactsSelections {
                    test_linux_kernel_x64: true,
                    test_linux_initrd_x64: true,
                    ..Default::default()
                },
            },
            VmmTestJobParams {
                platform: FlowPlatform::Windows,
                arch: FlowArch::Aarch64,
                gh_pool: gh_pools::windows_arm_self_hosted_baremetal(),
                ado_pool: None,
                label: "aarch64-windows",
                target: CommonTriple::AARCH64_WINDOWS_MSVC,
                resolve_vmm_tests_artifacts: vmm_tests_artifacts_windows_aarch64,
                nextest_filter_expr: "all()".to_string(),
                downloaded_artifacts: vec![
                    test_vhd::ALPINE_3_23_AARCH64.into(),
                    test_vhd::UBUNTU_2404_SERVER_AARCH64.into(),
                    test_vhd::WINDOWS_11_ENTERPRISE_AARCH64.into(),
                    test_vmgs::VMGS_WITH_BOOT_ENTRY.into(),
                    test_vmgs::VMGS_WITH_16K_TPM.into(),
                ],
                prep_steps_variants: Vec::new(),
                external_deps: VmmTestsExternalDeps::Windows(VmmTestsExternalDepsWindows {
                    hyperv: true,
                    whp: true,
                    hardware_isolation: false,
                }),
                prebuilt_artifacts: VmmTestsPreBuiltArtifactsSelections {
                    test_linux_kernel_aarch64: true,
                    test_linux_initrd_aarch64: true,
                    uefi_aarch64: true,
                    release_openhcl_standard_aarch64: !matches!(
                        backend_hint,
                        PipelineBackendHint::Ado
                    ),
                    ..Default::default()
                },
            },
        ] {
            // Skip unsupported jobs on ADO backend
            if matches!(backend_hint, PipelineBackendHint::Ado) && ado_pool.is_none() {
                continue;
            }

            let test_label = format!("{label}-vmm-tests");

            let (gh_pool, nextest_profile) = gh_pool;

            let mut vmm_tests_run_job = pipeline
                .new_job(platform, arch, format!("run vmm-tests [{label}]"))
                .gh_set_pool_with_fork_gate(gh_pool, config);

            if let Some(pool) = ado_pool {
                vmm_tests_run_job = vmm_tests_run_job.ado_set_pool(pool);
            }

            // TODO: maybe this should be inferred
            let require_2mb_hugetlb = matches!(
                external_deps,
                VmmTestsExternalDeps::Linux(VmmTestsExternalDepsLinux {
                    hugetlb_2mb_overcommit_pages: Some(_),
                    ..
                })
            );

            vmm_tests_run_job = vmm_tests_run_job.dep_on(|ctx| {
                flowey_lib_hvlite::_jobs::consume_and_test_nextest_vmm_tests_archive::Params {
                    junit_test_label: test_label,
                    target: target.as_triple(),
                    nextest_profile,
                    nextest_filter_expr: Some(nextest_filter_expr),
                    test_content_config: TestContentConfig::Uninitialized {
                        test_content_dir: None,
                        built_artifacts: resolve_vmm_tests_artifacts(ctx),
                        prebuilt_artifacts,
                        uefi_firmware_flavor: patina_nightly
                            .then_some(FirmwareFlavor::PatinaClangPdb),
                        needs_virtio_win_drivers: true,
                    },
                    downloaded_artifacts,
                    prep_steps_variants,
                    external_deps,
                    upload_logs_on_success: true,
                    fail_job_on_test_fail: true,
                    repetitions: std::num::NonZeroU64::new(1).unwrap(),
                    petri_params: PetriParams {
                        disable_remote_artifacts: true,
                        reuse_prepped_vhds: false,
                        require_2mb_hugetlb,
                    },
                    test_content_dir_as_repo_root: false,
                    done: ctx.new_done_handle(),
                }
            });

            let vmm_tests_run_job = vmm_tests_run_job.finish();
            // The Windows SNP tests are unstable, so don't require them to pass before merging a PR.
            if label != "x64-windows-amd-snp" {
                all_jobs.push(vmm_tests_run_job);
            }
        }

        if enable_vmm_perf {
            let runner_gnu =
                use_vmm_perf_runner_gnu_x64.context("missing x64 Linux GNU VMM.Perf runner")?;
            let runner_musl =
                use_vmm_perf_runner_musl_x64.context("missing x64 Linux MUSL VMM.Perf runner")?;
            let openvmm_gnu = use_vmm_perf_openvmm_gnu_x64
                .context("missing x64 Linux GNU OpenVMM artifact for VMM.Perf")?;
            let openvmm_musl = use_vmm_perf_openvmm_musl_x64
                .context("missing x64 Linux MUSL OpenVMM artifact for VMM.Perf")?;
            let runner_windows =
                use_vmm_perf_runner_windows_x64.context("missing x64 Windows VMM.Perf runner")?;
            let openvmm_windows = use_vmm_perf_openvmm_windows_x64
                .context("missing x64 Windows OpenVMM artifact for VMM.Perf")?;
            let runner_windows_aarch64 = use_vmm_perf_runner_windows_aarch64
                .context("missing ARM64 Windows VMM.Perf runner")?;
            let openvmm_windows_aarch64 = use_vmm_perf_openvmm_windows_aarch64
                .context("missing ARM64 Windows OpenVMM artifact for VMM.Perf")?;
            for (label, platform, flow_arch, target, pool, openvmm, runner, hugetlb_pages) in [
                (
                    "x64-linux-amd-kvm",
                    FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                    FlowArch::X86_64,
                    CommonTriple::X86_64_LINUX_GNU,
                    gh_pools::linux_amd_v7_1es().0,
                    openvmm_gnu,
                    runner_gnu,
                    Some(HUGETLB_2MB_OVERCOMMIT_PAGES),
                ),
                (
                    "x64-linux-intel-mshv",
                    FlowPlatform::Linux(FlowPlatformLinuxDistro::AzureLinux),
                    FlowArch::X86_64,
                    CommonTriple::X86_64_LINUX_MUSL,
                    gh_pools::linux_mshv_intel_v5_1es().0,
                    openvmm_musl,
                    runner_musl,
                    None,
                ),
                (
                    "x64-windows-amd",
                    FlowPlatform::Windows,
                    FlowArch::X86_64,
                    CommonTriple::X86_64_WINDOWS_MSVC,
                    gh_pools::windows_amd_v6_1es().0,
                    openvmm_windows.clone(),
                    runner_windows.clone(),
                    None,
                ),
                (
                    "x64-windows-intel",
                    FlowPlatform::Windows,
                    FlowArch::X86_64,
                    CommonTriple::X86_64_WINDOWS_MSVC,
                    gh_pools::windows_intel_v6_1es().0,
                    openvmm_windows,
                    runner_windows,
                    None,
                ),
                (
                    "aarch64-windows",
                    FlowPlatform::Windows,
                    FlowArch::Aarch64,
                    CommonTriple::AARCH64_WINDOWS_MSVC,
                    gh_pools::windows_arm_self_hosted_baremetal().0,
                    openvmm_windows_aarch64,
                    runner_windows_aarch64,
                    None,
                ),
            ] {
                let job = pipeline
                    .new_job(platform, flow_arch, format!("run vmm-perf [{label}]"))
                    .gh_set_pool_with_fork_gate(pool, config)
                    .with_timeout_in_minutes(120)
                    .dep_on(|_| flowey_lib_hvlite::_jobs::cfg_versions::Request::Init)
                    .dep_on(
                        |ctx| flowey_lib_hvlite::_jobs::setup_and_run_vmm_perf::Params {
                            label: format!("{label}-vmm-perf"),
                            target: target.clone(),
                            runner: ctx.use_typed_artifact(&runner),
                            openvmm: ctx.use_typed_artifact(&openvmm),
                            profiles: flowey_lib_hvlite::run_vmm_perf::all_profiles(),
                            vm_sizes_json: None,
                            parameters_json: None,
                            runtime_archive: None,
                            root_dir: None,
                            hugetlb_2mb_overcommit_pages: hugetlb_pages,
                            done: ctx.new_done_handle(),
                        },
                    )
                    .finish();
                all_jobs.push(job);
            }
        }

        // test the flowey local backend by running cargo xflowey build-igvm on x64
        {
            if matches!(backend_hint, PipelineBackendHint::Github) {
                let job = pipeline
                    .new_job(
                        FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                        FlowArch::X86_64,
                        "test flowey local backend",
                    )
                    .gh_set_pool_with_fork_gate(gh_pools::linux_x64_gh().0, config)
                    .side_effect(|done| {
                        flowey_lib_hvlite::_jobs::test_local_flowey_build_igvm::Request {
                            base_recipe: OpenhclIgvmRecipe::X64,
                            done,
                        }
                    });
                all_jobs.push(job.finish());
            }
        }

        // Build the vendored source tree without the repository's
        // `.packages/` provisioning, as a Linux distribution would.
        {
            let distro_build_job = pipeline
                .new_job(
                    FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                    FlowArch::X86_64,
                    "build openvmm [distribution config, x64-linux-gnu]",
                )
                .gh_set_pool_with_fork_gate(gh_pools::linux_x64_gh().0, config)
                .ado_set_pool(ado_pools::default_linux())
                .side_effect(|done| {
                    flowey_lib_hvlite::_jobs::check_distro_build_from_checkout::Request { done }
                })
                .finish();

            all_jobs.push(distro_build_job);
        }

        // all jobs depend on the quick-check gate
        if let Some(ref quick_check) = quick_check_job {
            for job in all_jobs.iter() {
                pipeline.non_artifact_dep(job, quick_check);
            }
            all_jobs.push(quick_check.clone());
        }

        if matches!(config, PipelineConfig::Pr)
            && matches!(backend_hint, PipelineBackendHint::Github)
        {
            // Add a job that depends on all others as a workaround for
            // https://github.com/orgs/community/discussions/12395.
            //
            // This workaround then itself requires _another_ workaround, requiring
            // the use of `gh_dangerous_override_if`, and some additional custom job
            // logic, to deal with https://github.com/actions/runner/issues/2566.
            //
            // TODO: Add a way for this job to skip flowey setup and become a true
            // no-op.
            let all_good_job = pipeline
                .new_job(
                    FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                    FlowArch::X86_64,
                    "openvmm checkin gates",
                )
                .gh_set_pool_with_fork_gate(gh_pools::linux_x64_gh().0, config)
                // always run this job, regardless whether or not any previous jobs failed
                .gh_dangerous_override_if("always() && github.event.pull_request.draft == false")
                .gh_dangerous_global_env_var("ANY_JOBS_FAILED", "${{ contains(needs.*.result, 'cancelled') || contains(needs.*.result, 'failure') }}")
                .side_effect(|done| flowey_lib_hvlite::_jobs::all_good_job::Params {
                    did_fail_env_var: "ANY_JOBS_FAILED".into(),
                    done,
                })
                .finish();

            for job in all_jobs.iter() {
                pipeline.non_artifact_dep(&all_good_job, job);
            }
        }

        if matches!(config, PipelineConfig::Ci)
            && matches!(backend_hint, PipelineBackendHint::Github)
        {
            let publish_vmgstool_job = pipeline
                .new_job(
                    FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu),
                    FlowArch::X86_64,
                    "publish vmgstool",
                )
                .gh_grant_permissions::<flowey_lib_common::publish_gh_release::Node>([(
                    GhPermission::Contents,
                    GhPermissionValue::Write,
                )])
                .gh_set_pool_with_fork_gate(gh_pools::linux_x64_gh().0, config)
                .dep_on(
                    |ctx| flowey_lib_hvlite::_jobs::publish_vmgstool_gh_release::Request {
                        vmgstools: vmgstools
                            .into_iter()
                            .map(|(t, v)| (t, ctx.use_typed_artifact(&v)))
                            .collect(),
                        done: ctx.new_done_handle(),
                    },
                )
                .finish();

            // All other jobs must succeed in order to publish
            for job in all_jobs.iter() {
                pipeline.non_artifact_dep(&publish_vmgstool_job, job);
            }
        }

        Ok(pipeline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowey_core::node::NodeHandle;
    use flowey_core::pipeline::internal::PipelineFinalized;
    use flowey_lib_hvlite::_jobs::consume_and_test_nextest_vmm_tests_archive;
    use test_with_tracing::test;

    #[test]
    fn vmm_test_build_artifacts_are_placed_correctly() {
        let test_node = NodeHandle::from_type::<consume_and_test_nextest_vmm_tests_archive::Node>();
        let mut violations = Vec::new();
        for (name, config) in [
            ("pr", PipelineConfig::Pr),
            ("pr-release", PipelineConfig::PrRelease),
            ("ci", PipelineConfig::Ci),
            ("patina-nightly", PipelineConfig::PatinaNightly),
        ] {
            let pipeline = CheckinGatesCli {
                config,
                local_run_args: None,
            }
            .into_pipeline(PipelineBackendHint::Github)
            .unwrap();
            let pipeline = PipelineFinalized::from_pipeline(pipeline);

            // VMM test job index -> the target it tests.
            let test_targets: BTreeMap<_, _> = pipeline
                .jobs
                .iter()
                .enumerate()
                .filter_map(|(idx, job)| {
                    let requests = job.root_nodes.get(&test_node)?;
                    let params: consume_and_test_nextest_vmm_tests_archive::Params =
                        serde_json::from_slice(&requests[0]).unwrap();
                    Some((idx, params.target.to_string()))
                })
                .collect();
            assert!(!test_targets.is_empty(), "{name}: no VMM test jobs");

            // Artifact kind (name without the arch prefix) -> VMM test targets
            // that use any architecture's variant of it.
            let kind = |name: &str| {
                let kind = name.strip_prefix("x64-");
                kind.or_else(|| name.strip_prefix("aarch64-"))
                    .unwrap_or(name)
                    .to_owned()
            };
            let mut kind_targets = BTreeMap::<_, BTreeSet<_>>::new();
            for artifact in &pipeline.artifacts {
                kind_targets
                    .entry(kind(&artifact.name))
                    .or_default()
                    .extend(
                        artifact
                            .used_by_jobs
                            .iter()
                            .filter_map(|idx| test_targets.get(idx)),
                    );
            }

            for category in [FOR_VMM_TESTS, SHARED_VMM_TESTS] {
                let jobs: Vec<_> = pipeline
                    .jobs
                    .iter()
                    .enumerate()
                    .filter(|(_, job)| job.label.contains(category))
                    .collect();
                assert!(!jobs.is_empty(), "{name}: no {category} jobs");
                for (idx, job) in jobs {
                    let artifacts: Vec<_> = pipeline
                        .artifacts
                        .iter()
                        .filter(|artifact| artifact.published_by_job == Some(idx))
                        .collect();
                    assert!(
                        !artifacts.is_empty(),
                        "{name}: {} publishes nothing",
                        job.label
                    );
                    for artifact in artifacts {
                        let targets = &kind_targets[&kind(&artifact.name)];
                        if targets.is_empty() {
                            violations.push(format!(
                                "{name}: {} from {} is not used by any VMM test on any architecture",
                                artifact.name, job.label
                            ));
                        } else if category == SHARED_VMM_TESTS && targets.len() < 2 {
                            violations.push(format!(
                                "{name}: {} from {} is only used by VMM tests for {targets:?}; \
                                 move it to a {FOR_VMM_TESTS} job",
                                artifact.name, job.label
                            ));
                        }
                    }
                }
            }
        }
        assert!(
            violations.is_empty(),
            "misplaced VMM test artifacts:\n{}",
            violations.join("\n")
        );
    }

    #[test]
    fn release_pr_jobs_keep_the_release_label_gate() {
        let workflow = include_str!("../../../../.github/workflows/openvmm-pr-release.yaml");
        let conditions: Vec<_> = workflow
            .lines()
            .filter(|line| line.starts_with("    if: "))
            .collect();

        assert!(!conditions.is_empty());
        for condition in conditions {
            assert!(
                condition.contains("release-ci-required"),
                "release PR job is missing the release label gate: {condition}"
            );
        }
    }

    #[test]
    fn patina_nightly_jobs_keep_the_patina_label_gate() {
        let workflow = include_str!("../../../../.github/workflows/openvmm-patina-nightly.yaml");
        let conditions: Vec<_> = workflow
            .lines()
            .filter(|line| line.starts_with("    if: "))
            .collect();

        assert!(!conditions.is_empty());
        for condition in conditions {
            assert!(
                condition.contains("github.event_name != 'pull_request'")
                    && condition.contains("needs-patina"),
                "Patina nightly job is missing the Patina label gate: {condition}"
            );
        }
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use flowey::node::prelude::*;

#[derive(Serialize, Deserialize, Clone, Debug, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OpenhclReleaseVersion {
    Release2411,
    Release2505,
    Release2511,
    Release2607,
}

impl OpenhclReleaseVersion {
    pub fn branch_name(&self) -> String {
        match self {
            OpenhclReleaseVersion::Release2411 => "release/2411".to_string(),
            OpenhclReleaseVersion::Release2505 => "release/2505".to_string(),
            OpenhclReleaseVersion::Release2511 => "release/1.7.2511".to_string(),
            OpenhclReleaseVersion::Release2607 => "release/1.8.2607".to_string(),
        }
    }

    pub const ALL: [OpenhclReleaseVersion; 4] = [
        OpenhclReleaseVersion::Release2411,
        OpenhclReleaseVersion::Release2505,
        OpenhclReleaseVersion::Release2511,
        OpenhclReleaseVersion::Release2607,
    ];

    pub fn latest() -> Self {
        *Self::ALL.last().unwrap()
    }
}

impl std::fmt::Display for OpenhclReleaseVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            OpenhclReleaseVersion::Release2411 => "release-2411",
            OpenhclReleaseVersion::Release2505 => "release-2505",
            OpenhclReleaseVersion::Release2511 => "release-2511",
            OpenhclReleaseVersion::Release2607 => "release-2607",
        };
        f.write_str(s)
    }
}

pub mod resolve {
    use super::OpenhclReleaseVersion;
    use crate::build_openhcl_igvm_from_recipe::OpenhclIgvmOutput;
    use crate::build_openhcl_igvm_from_recipe::OpenhclIgvmRecipe;
    use crate::common::CommonArch;
    use flowey::node::prelude::*;
    use flowey_lib_common::_util::group_by;
    use flowey_lib_common::gh_workflow_id;

    flowey_request! {
        pub struct Request {
            pub igvm: WriteVar<OpenhclIgvmOutput>,
            pub release_version: OpenhclReleaseVersion,
            pub recipe: OpenhclIgvmRecipe,
        }
    }

    new_flow_node!(struct Node);

    impl FlowNode for Node {
        type Request = Request;

        fn imports(ctx: &mut ImportCtx<'_>) {
            ctx.import::<flowey_lib_common::download_gh_artifact::Node>();
            ctx.import::<gh_workflow_id::Node>();
            ctx.import::<resolve_artifact::Node>();
        }

        fn emit(requests: Vec<Self::Request>, ctx: &mut NodeCtx<'_>) -> anyhow::Result<()> {
            for (version, requests) in group_by(
                requests
                    .into_iter()
                    .map(|r| (r.release_version, (r.recipe, r.igvm))),
            ) {
                let legacy = version < OpenhclReleaseVersion::Release2607;
                let run = ctx.reqv(|v| gh_workflow_id::Request {
                    repo_owner: crate::common::OPENVMM_GITHUB_OWNER.into(),
                    repo_name: crate::common::OPENVMM_GITHUB_REPO.into(),
                    commit_or_branch: gh_workflow_id::GitCommitOrBranch::Branch(
                        ReadVar::from_static(version.branch_name()),
                    ),
                    pipeline_name: "openvmm-ci.yaml".into(),
                    require_run_status: Some(gh_workflow_id::GhRunStatus::Success),
                    require_successful_job_with_name: None,
                    gh_workflow: v,
                });
                let run_id = run.map(ctx, |r| r.id);

                let mut artifacts = Vec::new();
                for (recipe, output) in requests {
                    let name = if legacy {
                        // Validate before scheduling downloads for unsupported old recipes.
                        resolve_legacy_igvm(&recipe, Path::new(""))?;
                        let arch = match recipe.common_arch() {
                            CommonArch::X86_64 => "x64",
                            CommonArch::Aarch64 => "aarch64",
                        };
                        format!("{arch}-openhcl-igvm")
                    } else {
                        recipe.name(None, None)
                    };
                    artifacts.push((name, (recipe, output)));
                }

                for (name, requests) in group_by(artifacts) {
                    let downloaded_artifact =
                        ctx.reqv(|v| flowey_lib_common::download_gh_artifact::Request {
                            repo_owner: crate::common::OPENVMM_GITHUB_OWNER.into(),
                            repo_name: crate::common::OPENVMM_GITHUB_REPO.into(),
                            file_name: name,
                            path: v,
                            run_id: run_id.clone(),
                        });
                    for (recipe, output) in requests {
                        if legacy {
                            ctx.emit_rust_step("resolve legacy release IGVM", |ctx| {
                                let downloaded_artifact = downloaded_artifact.clone().claim(ctx);
                                let output = output.claim(ctx);
                                move |rt| {
                                    let igvm = resolve_legacy_igvm(
                                        &recipe,
                                        &rt.read(downloaded_artifact),
                                    )?;
                                    rt.write(output, &igvm);
                                    Ok(())
                                }
                            });
                        } else {
                            ctx.req(resolve_artifact::Request::new(
                                downloaded_artifact.clone(),
                                output,
                            ));
                        }
                    }
                }
            }
            Ok(())
        }
    }

    fn resolve_legacy_igvm(
        recipe: &OpenhclIgvmRecipe,
        dir: &Path,
    ) -> anyhow::Result<OpenhclIgvmOutput> {
        Ok(match recipe {
            OpenhclIgvmRecipe::X64 => OpenhclIgvmOutput::X64 {
                igvm_bin: dir.join("openhcl.bin"),
            },
            OpenhclIgvmRecipe::X64TestLinuxDirect => OpenhclIgvmOutput::X64TestLinuxDirect {
                igvm_bin: dir.join("openhcl-direct.bin"),
            },
            OpenhclIgvmRecipe::Aarch64 => OpenhclIgvmOutput::Aarch64 {
                igvm_bin: dir.join("openhcl-aarch64.bin"),
            },
            _ => anyhow::bail!("recipe {recipe:?} is not supported before release 2607"),
        })
    }
}

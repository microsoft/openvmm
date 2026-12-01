// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use flowey::node::prelude::*;

#[derive(Serialize, Deserialize)]
pub struct ReleaseOutput {
    // Individual artifact paths (may reside in different directories)
    pub openhcl_direct: Option<PathBuf>,
    pub openhcl: Option<PathBuf>,
    pub openhcl_aarch64: Option<PathBuf>,
}

impl Artifact for ReleaseOutput {}

#[derive(Serialize, Deserialize, Clone, Debug, Copy)]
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
    use super::ReleaseOutput;
    use crate::common::CommonArch;
    use flowey::node::prelude::*;
    use flowey_lib_common::gh_workflow_id;

    flowey_request! {
        pub struct Request {
            pub release_igvm_files: WriteVar<ReleaseOutput>,
            pub release_version: OpenhclReleaseVersion,
            pub arch: CommonArch,
        }
    }

    new_simple_flow_node!(struct Node);

    impl SimpleFlowNode for Node {
        type Request = Request;

        fn imports(ctx: &mut ImportCtx<'_>) {
            ctx.import::<flowey_lib_common::download_gh_artifact::Node>();
            ctx.import::<gh_workflow_id::Node>();
        }

        fn process_request(request: Self::Request, ctx: &mut NodeCtx<'_>) -> anyhow::Result<()> {
            let branch_name: ReadVar<String> =
                ReadVar::from_static(request.release_version.branch_name());

            let run = ctx.reqv(|v| gh_workflow_id::Request {
                repo_owner: crate::common::OPENVMM_GITHUB_OWNER.into(),
                repo_name: crate::common::OPENVMM_GITHUB_REPO.into(),
                commit_or_branch: gh_workflow_id::GitCommitOrBranch::Branch(branch_name),
                pipeline_name: "openvmm-ci.yaml".into(),
                require_run_status: Some(gh_workflow_id::GhRunStatus::Success),
                require_successful_job_with_name: None,
                gh_workflow: v,
            });
            let run_id = run.map(ctx, |r| r.id);

            let output = request.release_igvm_files;

            let arch_str = match request.arch {
                CommonArch::X86_64 => "x64",
                CommonArch::Aarch64 => "aarch64",
            };

            let downloaded_artifact =
                ctx.reqv(|v| flowey_lib_common::download_gh_artifact::Request {
                    repo_owner: crate::common::OPENVMM_GITHUB_OWNER.into(),
                    repo_name: crate::common::OPENVMM_GITHUB_REPO.into(),
                    file_name: format!("{arch_str}-openhcl-igvm"),
                    path: v,
                    run_id: run_id.clone(),
                });
            let downloaded_direct_artifact = match (request.release_version, request.arch) {
                (OpenhclReleaseVersion::Release2607, CommonArch::X86_64) => {
                    ctx.reqv(|v| flowey_lib_common::download_gh_artifact::Request {
                        repo_owner: crate::common::OPENVMM_GITHUB_OWNER.into(),
                        repo_name: crate::common::OPENVMM_GITHUB_REPO.into(),
                        file_name: "x64-openhcl-igvm-test-linux-direct".into(),
                        path: v,
                        run_id,
                    })
                }
                _ => downloaded_artifact.clone(),
            };
            let arch = request.arch;
            let release_version = request.release_version;

            ctx.emit_minor_rust_step("write to directory variables", |ctx| {
                let downloaded_artifact = downloaded_artifact.claim(ctx);
                let downloaded_direct_artifact = downloaded_direct_artifact.claim(ctx);
                let write_release_output = output.claim(ctx);

                move |rt| {
                    let downloaded_artifact = rt.read(downloaded_artifact);
                    let downloaded_direct_artifact = rt.read(downloaded_direct_artifact);
                    let mut openhcl_direct = None;
                    let mut openhcl = None;
                    let mut openhcl_aarch64 = None;

                    match arch {
                        CommonArch::X86_64 => {
                            let (standard_filename, direct_filename) = match release_version {
                                OpenhclReleaseVersion::Release2411
                                | OpenhclReleaseVersion::Release2505
                                | OpenhclReleaseVersion::Release2511 => {
                                    ("openhcl.bin", "openhcl-direct.bin")
                                }
                                OpenhclReleaseVersion::Release2607 => {
                                    ("openhcl-x64.bin", "openhcl-x64-test-linux-direct.bin")
                                }
                            };
                            openhcl_direct = Some(downloaded_direct_artifact.join(direct_filename));
                            openhcl = Some(downloaded_artifact.join(standard_filename));
                        }
                        CommonArch::Aarch64 => {
                            openhcl_aarch64 = Some(downloaded_artifact.join("openhcl-aarch64.bin"));
                        }
                    }

                    rt.write_not_secret(
                        write_release_output,
                        &ReleaseOutput {
                            openhcl_direct,
                            openhcl,
                            openhcl_aarch64,
                        },
                    );
                }
            });

            Ok(())
        }
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

pub mod resolve {
    use crate::common::CommonArch;
    use crate::download_release_igvm_files_from_gh;
    use flowey::node::prelude::new_simple_flow_node;
    use flowey::node::prelude::*;
    use petri_artifacts_core::ArtifactId;
    use petri_artifacts_vmm_test::artifacts::openhcl_igvm;

    new_simple_flow_node!(struct Node);

    flowey_request! {
        pub struct Request{
            pub arch: CommonArch,
            pub done: WriteVar<SideEffect>,
            pub release_artifact: ReadVar<PathBuf>,
            pub release_version: download_release_igvm_files_from_gh::OpenhclReleaseVersion
        }
    }

    impl SimpleFlowNode for Node {
        type Request = Request;

        fn imports(ctx: &mut ImportCtx<'_>) {
            ctx.import::<download_release_igvm_files_from_gh::resolve::Node>();
        }

        fn process_request(request: Self::Request, ctx: &mut NodeCtx<'_>) -> anyhow::Result<()> {
            let Request {
                arch,
                release_version,
                release_artifact,
                done,
            } = request;

            let latest_release_igvm_files =
                ctx.reqv(|v| download_release_igvm_files_from_gh::resolve::Request {
                    arch,
                    release_igvm_files: v,
                    release_version,
                });

            ctx.emit_rust_step(
                "copy downloaded release igvm files to artifact dir",
                move |ctx| {
                    let latest_release_igvm_files = latest_release_igvm_files.claim(ctx);
                    let latest_release_artifact = release_artifact.claim(ctx);
                    done.claim(ctx);

                    move |rt| {
                        let latest_release_igvm_files = rt.read(latest_release_igvm_files);
                        let latest_release_artifact = rt.read(latest_release_artifact);

                        match arch {
                            CommonArch::Aarch64 => {
                                if let Some(src) = &latest_release_igvm_files.openhcl_aarch64 {
                                    fs_err::copy(
                                        src,
                                        latest_release_artifact.join(
                                            openhcl_igvm::LATEST_RELEASE_STANDARD_AARCH64::FILENAME,
                                        ),
                                    )?;
                                }
                            }
                            CommonArch::X86_64 => {
                                if let Some(src) = &latest_release_igvm_files.openhcl {
                                    fs_err::copy(
                                        src,
                                        latest_release_artifact.join(
                                            openhcl_igvm::LATEST_RELEASE_STANDARD_X64::FILENAME,
                                        ),
                                    )?;
                                }
                                if let Some(src) = &latest_release_igvm_files.openhcl_direct {
                                    fs_err::copy(
                                        src,
                                        latest_release_artifact.join(
                                            openhcl_igvm::LATEST_RELEASE_LINUX_DIRECT_X64::FILENAME,
                                        ),
                                    )?;
                                }
                            }
                        }

                        Ok(())
                    }
                },
            );

            Ok(())
        }
    }
}

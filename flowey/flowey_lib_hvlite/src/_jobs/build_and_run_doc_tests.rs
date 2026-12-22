// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Build and run the `cargo test` based doc tests.
//!
//! `cargo-nextest` does not currently support running doctests, hence the need
//! for this separate job.

use crate::common::CommonArch;
use crate::common::CommonProfile;
use flowey::node::prelude::*;

flowey_request! {
    pub struct Params {
        /// Build and run doc tests for the specified target
        pub target: target_lexicon::Triple,
        /// Build and run doc tests with the specified cargo profile
        pub profile: CommonProfile,
        pub done: WriteVar<SideEffect>,
    }
}

new_simple_flow_node!(struct Node);

impl SimpleFlowNode for Node {
    type Request = Params;

    fn imports(ctx: &mut ImportCtx<'_>) {
        ctx.import::<crate::git_checkout_openvmm_repo::Node>();
        ctx.import::<crate::init_openvmm_magicpath_openhcl_sysroot::Node>();
        ctx.import::<crate::install_openvmm_rust_build_essential::Node>();
    }

    fn process_request(request: Self::Request, ctx: &mut NodeCtx<'_>) -> anyhow::Result<()> {
        let Params {
            target,
            profile,
            done,
        } = request;

        let rust_installed = ctx.reqv(crate::install_openvmm_rust_build_essential::Request);
        let openvmm_repo_path = ctx.reqv(crate::git_checkout_openvmm_repo::req::GetRepoDir);
        let sysroot_ready = if matches!(target.environment, target_lexicon::Environment::Musl) {
            let arch = CommonArch::from_architecture(target.architecture)?;
            Some(
                ctx.reqv(|v| crate::init_openvmm_magicpath_openhcl_sysroot::Request {
                    arch,
                    path: v,
                })
                .into_side_effect(),
            )
        } else {
            None
        };

        ctx.emit_rust_step(format!("run doctests for {target}"), |ctx| {
            done.claim(ctx);
            rust_installed.claim(ctx);
            if let Some(sysroot_ready) = sysroot_ready {
                sysroot_ready.claim(ctx);
            }
            let openvmm_repo_path = openvmm_repo_path.claim(ctx);
            move |rt| {
                let mut extra_args = Vec::new();
                // Build vtpm_util with all features. Its TPM 1.38 support
                // requires OpenSSL, which isn't set up for Windows and macOS
                // builds.
                if matches!(
                    target.operating_system,
                    target_lexicon::OperatingSystem::Windows
                        | target_lexicon::OperatingSystem::Darwin(_)
                ) {
                    extra_args.extend(["--exclude", "vtpm_util"]);
                } else {
                    extra_args.extend(["--features", "vtpm_util/tpm_1_38"]);
                }

                let target = target.to_string();
                let profile = match profile {
                    CommonProfile::Release => "release",
                    CommonProfile::Debug => "dev",
                };

                let path = rt.read(openvmm_repo_path);
                rt.sh.change_dir(path);
                flowey::shell_cmd!(rt, "cargo test --locked --doc --workspace --no-fail-fast --target {target} --profile {profile} {extra_args...}").run()?;

                Ok(())
            }
        });

        Ok(())
    }
}

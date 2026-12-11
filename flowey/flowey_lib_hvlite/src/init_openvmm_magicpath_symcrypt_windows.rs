// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Download and restore the static Windows SymCrypt library and headers
//! into the magicpath configured for `symcrypt-sys` in `.cargo/config.toml`.

use crate::common::CommonArch;
use flowey::node::prelude::*;
use std::collections::BTreeMap;

flowey_config! {
    pub struct Config {
        /// Version of the openvmm-deps GitHub release.
        pub version: Option<String>,
    }
}

flowey_request! {
    pub struct Request {
        pub arch: CommonArch,
        pub done: WriteVar<SideEffect>,
    }
}

new_flow_node_with_config!(struct Node);

impl FlowNodeWithConfig for Node {
    type Request = Request;
    type Config = Config;

    fn imports(ctx: &mut ImportCtx<'_>) {
        ctx.import::<crate::cfg_openvmm_magicpath::Node>();
        ctx.import::<flowey_lib_common::download_gh_release::Node>();
    }

    fn emit(
        config: Config,
        requests: Vec<Self::Request>,
        ctx: &mut NodeCtx<'_>,
    ) -> anyhow::Result<()> {
        if requests.is_empty() {
            return Ok(());
        }
        let version = config.version.context("missing Windows SymCrypt version")?;
        let magicpath = ctx.reqv(crate::cfg_openvmm_magicpath::Request);
        let persistent_dir = ctx.persistent_dir();
        let mut by_arch: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for Request { arch, done } in requests {
            by_arch.entry(arch).or_default().push(done);
        }

        for (arch, done) in by_arch {
            let arch = match arch {
                CommonArch::X86_64 => "x86_64",
                CommonArch::Aarch64 => "aarch64",
            };
            let archive = ctx.reqv(|path| flowey_lib_common::download_gh_release::Request {
                repo_owner: crate::common::OPENVMM_GITHUB_OWNER.into(),
                repo_name: crate::common::OPENVMM_DEPS_GITHUB_REPO.into(),
                needs_auth: false,
                tag: version.clone(),
                file_name: format!("symcrypt-windows.{arch}.{version}.tar.gz"),
                path,
            });

            ctx.emit_rust_step(format!("restore {arch} Windows SymCrypt"), |ctx| {
                let archive = archive.claim(ctx);
                let magicpath = magicpath.clone().claim(ctx);
                let persistent_dir = persistent_dir.clone().claim(ctx);
                done.claim(ctx);
                let version = version.clone();
                move |rt| {
                    let archive = rt.read(archive);
                    let magicpath = rt.read(magicpath);
                    let persistent_dir = persistent_dir.map(|dir| rt.read(dir));
                    let src = flowey_lib_common::_util::extract::extract_tar_gz_if_new(
                        rt,
                        persistent_dir.as_deref(),
                        &archive,
                        &version,
                    )?;
                    let dst = magicpath
                        .join("extracted")
                        .join(format!("{arch}-symcrypt-windows"));
                    flowey_lib_common::_util::copy_dir_all(&src, &dst)?;
                    Ok(())
                }
            });
        }
        Ok(())
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::common::CommonArch;
use flowey::node::prelude::*;
use std::collections::BTreeSet;

flowey_request! {
    pub struct Request{
        pub arches: Vec<CommonArch>,
        /// Also restore packages needed to cross compile Windows binaries
        /// from Linux (WSL2).
        pub windows_cross: bool,
        pub done: WriteVar<SideEffect>,
    }
}

new_simple_flow_node!(struct Node);

impl SimpleFlowNode for Node {
    type Request = Request;

    fn imports(ctx: &mut ImportCtx<'_>) {
        ctx.import::<crate::init_openvmm_magicpath_openhcl_sysroot::Node>();
        ctx.import::<crate::init_openvmm_magicpath_openvmm_deps::Node>();
        ctx.import::<crate::init_openvmm_magicpath_protoc::Node>();
        ctx.import::<crate::init_openvmm_magicpath_symcrypt_windows::Node>();
        ctx.import::<crate::init_openvmm_magicpath_uefi_mu_msvm::Node>();
        ctx.import::<crate::init_openvmm_magicpath_virtio_win::Node>();
    }

    fn process_request(request: Self::Request, ctx: &mut NodeCtx<'_>) -> anyhow::Result<()> {
        let Request {
            arches,
            windows_cross,
            done,
        } = request;

        let mut deps = vec![
            ctx.reqv(crate::init_openvmm_magicpath_protoc::Request),
            ctx.reqv(crate::init_openvmm_magicpath_virtio_win::Request),
        ];

        for arch in arches.into_iter().collect::<BTreeSet<_>>() {
            if matches!(ctx.platform(), FlowPlatform::Linux(_)) {
                deps.push(
                    ctx.reqv(|v| crate::init_openvmm_magicpath_openhcl_sysroot::Request {
                        arch,
                        path: v,
                    })
                    .into_side_effect(),
                );
            }
            if matches!(ctx.platform(), FlowPlatform::Windows) || windows_cross {
                deps.push(ctx.reqv(|done| {
                    crate::init_openvmm_magicpath_symcrypt_windows::Request { arch, done }
                }));
            }
            deps.extend([
                ctx.reqv(|done| crate::init_openvmm_magicpath_uefi_mu_msvm::Request { arch, done }),
                ctx.reqv(|done| crate::init_openvmm_magicpath_openvmm_deps::Request { arch, done }),
            ]);
        }

        ctx.emit_side_effect_step(deps, [done]);

        Ok(())
    }
}

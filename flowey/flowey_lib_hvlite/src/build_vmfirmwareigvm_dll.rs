// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Build an instance of `vmfirmwareigvm.dll`

use crate::build_openhcl_igvm_from_recipe::OpenhclIgvmOutput;
use crate::common::CommonArch;
use crate::common::CommonTriple;
use flowey::node::prelude::*;
use std::collections::BTreeMap;

pub const UNUSED_DLL_VERSION: (u16, u16, u16, u16) = (0, 0, 0, 0);
pub const OPENHCL_RESOURCE_ID: u32 = 1;
pub const SNP_RESOURCE_ID: u32 = 13515;

#[derive(Serialize, Deserialize)]
pub struct VmfirmwareigvmDllOutput {
    #[serde(rename = "vmfirmwareigvm.dll")]
    pub dll: PathBuf,
}

impl Artifact for VmfirmwareigvmDllOutput {}

flowey_request! {
    pub struct Request {
        pub arch: CommonArch,
        pub openhcl_igvm: ReadVar<OpenhclIgvmOutput>,
        /// ID to store the IGVM under within the `VMFW` resource type.
        pub resource_id: u32,
        /// (major, minor, patch, revision)
        pub dll_version: ReadVar<(u16, u16, u16, u16)>,
        pub internal_dll_name: String,
        pub vmfirmwareigvm_dll: WriteVar<VmfirmwareigvmDllOutput>,
    }
}

new_simple_flow_node!(struct Node);

impl SimpleFlowNode for Node {
    type Request = Request;

    fn imports(ctx: &mut ImportCtx<'_>) {
        ctx.import::<crate::run_cargo_build::Node>();
        ctx.import::<flowey_lib_common::install_dist_pkg::Node>();
    }

    fn process_request(request: Self::Request, ctx: &mut NodeCtx<'_>) -> anyhow::Result<()> {
        let Request {
            arch,
            openhcl_igvm,
            resource_id,
            internal_dll_name,
            dll_version,
            vmfirmwareigvm_dll,
        } = request;

        let igvm_bin = openhcl_igvm.map(ctx, |o| o.igvm_bin().to_path_buf());

        let mut pre_build_deps = Vec::new();
        let mut cross_env = BTreeMap::new();
        if let FlowPlatform::Linux(distro) = ctx.platform() {
            if distro != FlowPlatformLinuxDistro::Nix {
                pre_build_deps.push(ctx.reqv(|v| {
                    flowey_lib_common::install_dist_pkg::Request::Install {
                        package_names: vec!["clang".into(), "llvm".into(), "lld".into()],
                        done: v,
                    }
                }));
            }

            // Resource-only DLLs need no Windows SDK or runtime libraries.
            let target = CommonTriple::Common {
                arch,
                platform: crate::common::CommonPlatform::WindowsMsvc,
            }
            .as_triple()
            .to_string()
            .replace('-', "_");
            cross_env.insert(format!("CC_{target}"), "clang".into());
            cross_env.insert(format!("RC_{target}"), "llvm-rc".into());
            cross_env.insert(
                format!("CARGO_TARGET_{}_LINKER", target.to_uppercase()),
                "lld-link".into(),
            );
        }

        let extra_env = ctx.emit_rust_stepv("determine vmfirmwareigvm_dll env vars", |ctx| {
            let igvm_bin = igvm_bin.claim(ctx);
            let dll_version = dll_version.claim(ctx);
            move |rt| {
                let mut extra_env = cross_env;

                // set the various build-time env vars `vmfirmwareigvm_dll` expects
                {
                    extra_env.insert("UH_DLL_NAME".into(), internal_dll_name);
                    extra_env.insert(
                        "UH_IGVM_PATH".into(),
                        // rc.exe treats '\' in windows paths as escape sequences.
                        // there is likely a more robust solution to fix this, but
                        // a simple swap from '\' to '/' seems to work fine for now
                        rt.read(igvm_bin)
                            .absolute()
                            .context("Failed to make igvm bin path absolute")?
                            .display()
                            .to_string()
                            .replace('\\', "/"),
                    );
                    extra_env.insert("UH_RESOURCE_ID".into(), resource_id.to_string());
                    let (major, minor, patch, revision) = rt.read(dll_version);
                    extra_env.insert("UH_MAJOR".into(), major.to_string());
                    extra_env.insert("UH_MINOR".into(), minor.to_string());
                    extra_env.insert("UH_PATCH".into(), patch.to_string());
                    extra_env.insert("UH_REVISION".into(), revision.to_string());
                }

                // workaround for the fact that hvlite's root-level `.cargo/config.toml`
                // currently sets a bunch of extraneous linker flags via
                //
                // [target.'cfg(all(windows, target_env = "msvc"))']
                extra_env.insert("RUSTFLAGS".into(), "".into());

                Ok(extra_env)
            }
        });

        let output = ctx.reqv(|v| crate::run_cargo_build::Request {
            crate_name: "vmfirmwareigvm_dll".into(),
            out_name: "vmfirmwareigvm_dll".into(),
            crate_type: flowey_lib_common::run_cargo_build::CargoCrateType::DynamicLib,
            profile: crate::run_cargo_build::BuildProfile::Release,
            features: Default::default(),
            target: CommonTriple::Common {
                arch,
                platform: crate::common::CommonPlatform::WindowsMsvc,
            }
            .as_triple(),
            no_split_dbg_info: false,
            extra_env: Some(extra_env),
            pre_build_deps,
            output: v,
        });

        ctx.emit_minor_rust_step("report built vmfirmwareigvm_dll", |ctx| {
            let vmfirmwareigvm_dll = vmfirmwareigvm_dll.claim(ctx);
            let output = output.claim(ctx);
            move |rt| {
                let output = match rt.read(output) {
                    crate::run_cargo_build::CargoBuildOutput::WindowsDynamicLib {
                        dll,
                        // this is a resource dll, so these don't matter
                        dll_lib: _,
                        pdb: _,
                    } => VmfirmwareigvmDllOutput { dll },
                    _ => unreachable!(),
                };

                rt.write(vmfirmwareigvm_dll, &output);
            }
        });

        Ok(())
    }
}

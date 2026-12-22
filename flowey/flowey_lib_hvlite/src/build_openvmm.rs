// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Build `openvmm` binaries

use crate::common::CommonProfile;
use crate::common::CommonTriple;
use flowey::node::prelude::*;
use flowey_lib_common::_util::group_by;
use flowey_lib_common::run_cargo_build::CargoFeatureSet;
use std::collections::BTreeSet;

#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OpenvmmFeature {
    Gdb,
    /// All TPM versions.
    Tpm,
    Tpm138,
    Tpm185,
}

impl OpenvmmFeature {
    /// The TPM feature to build for the given target, if any.
    ///
    /// TPM 1.38 requires OpenSSL, which isn't set up for Windows builds, so
    /// Windows MSVC builds only include TPM 1.85 (backed by SymCrypt). The
    /// prebuilt SymCrypt library is MSVC-only, so other Windows builds don't
    /// include a TPM.
    pub fn tpm_for_target(target: &target_lexicon::Triple) -> Option<Self> {
        match (target.operating_system, target.environment) {
            (target_lexicon::OperatingSystem::Windows, target_lexicon::Environment::Msvc) => {
                Some(Self::Tpm185)
            }
            (target_lexicon::OperatingSystem::Windows, _) => None,
            _ => Some(Self::Tpm),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OpenvmmBuildParams {
    pub profile: CommonProfile,
    pub target: CommonTriple,
    pub features: BTreeSet<OpenvmmFeature>,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum OpenvmmOutput {
    WindowsBin {
        #[serde(rename = "openvmm.exe")]
        exe: PathBuf,
        #[serde(rename = "openvmm.pdb")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pdb: Option<PathBuf>,
    },
    LinuxBin {
        #[serde(rename = "openvmm")]
        bin: PathBuf,
        #[serde(rename = "openvmm.dbg")]
        dbg: Option<PathBuf>,
    },
}

impl Artifact for OpenvmmOutput {}

flowey_request! {
    pub struct Request {
        pub params: OpenvmmBuildParams,
        pub openvmm: WriteVar<OpenvmmOutput>,
    }
}

new_flow_node!(struct Node);

impl FlowNode for Node {
    type Request = Request;

    fn imports(ctx: &mut ImportCtx<'_>) {
        ctx.import::<crate::init_openvmm_magicpath_symcrypt_windows::Node>();
        ctx.import::<crate::run_cargo_build::Node>();
        ctx.import::<flowey_lib_common::install_dist_pkg::Node>();
    }

    fn emit(requests: Vec<Self::Request>, ctx: &mut NodeCtx<'_>) -> anyhow::Result<()> {
        let requests = group_by(requests.into_iter().map(|r| (r.params, r.openvmm)));
        if requests.is_empty() {
            return Ok(());
        }
        let mut pre_build_deps = Vec::new();

        // TODO: install build tools for other platforms
        if matches!(
            ctx.platform(),
            FlowPlatform::Linux(FlowPlatformLinuxDistro::Ubuntu)
        ) {
            let mut package_names = crate::common::openssl_dev_packages(ctx.platform())?;
            package_names.push("pkg-config".into());
            pre_build_deps.push(ctx.reqv(|v| {
                flowey_lib_common::install_dist_pkg::Request::Install {
                    package_names,
                    done: v,
                }
            }));
        }

        for (
            OpenvmmBuildParams {
                profile,
                target,
                features,
            },
            openvmm_bin,
        ) in requests
        {
            let target = target.as_triple();
            let mut pre_build_deps = pre_build_deps.clone();
            // On Windows, TPM 1.85 links against the static SymCrypt library.
            if matches!(
                target.operating_system,
                target_lexicon::OperatingSystem::Windows
            ) && features
                .iter()
                .any(|f| matches!(f, OpenvmmFeature::Tpm | OpenvmmFeature::Tpm185))
            {
                let arch = crate::common::CommonArch::from_architecture(target.architecture)?;
                pre_build_deps.push(ctx.reqv(|done| {
                    crate::init_openvmm_magicpath_symcrypt_windows::Request { arch, done }
                }));
            }

            let output = ctx.reqv(|v| crate::run_cargo_build::Request {
                crate_name: "openvmm".into(),
                out_name: "openvmm".into(),
                crate_type: flowey_lib_common::run_cargo_build::CargoCrateType::Bin,
                profile: profile.into(),
                features: CargoFeatureSet::Specific(
                    features
                        .into_iter()
                        .map(|f| {
                            match f {
                                OpenvmmFeature::Gdb => "gdb",
                                OpenvmmFeature::Tpm => "tpm",
                                OpenvmmFeature::Tpm138 => "tpm_1_38",
                                OpenvmmFeature::Tpm185 => "tpm_1_85",
                            }
                            .into()
                        })
                        .collect(),
                ),
                target,
                no_split_dbg_info: false,
                extra_env: None,
                pre_build_deps,
                output: v,
            });

            ctx.emit_minor_rust_step("report built openvmm", |ctx| {
                let openvmm_bin = openvmm_bin.claim(ctx);
                let output = output.claim(ctx);
                move |rt| {
                    let output = match rt.read(output) {
                        crate::run_cargo_build::CargoBuildOutput::WindowsBin { exe, pdb } => {
                            OpenvmmOutput::WindowsBin { exe, pdb }
                        }
                        crate::run_cargo_build::CargoBuildOutput::ElfBin { bin, dbg } => {
                            OpenvmmOutput::LinuxBin { bin, dbg }
                        }
                        _ => unreachable!(),
                    };

                    rt.write_all(openvmm_bin, &output);
                }
            });
        }

        Ok(())
    }
}

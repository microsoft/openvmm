// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared functionality for emitting a pipeline as ADO/GitHub YAML files

use crate::cli::FlowBackendCli;
use crate::cli::exec_snippet::FloweyPipelineStaticDb;
use crate::cli::exec_snippet::SerializedRequest;
use crate::cli::exec_snippet::construct_exec_snippet_cli;
use crate::cli::pipeline::CheckMode;
use crate::pipeline_resolver::generic::ResolvedPipelineJob;
use anyhow::Context;
use flowey_core::node::FlowArch;
use flowey_core::node::FlowPlatform;
use petgraph::visit::EdgeRef;
use serde::Serialize;
use serde_yaml::Value;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

const GITHUB_WORKFLOW_MAX_BYTES: usize = 500 * 1024;

fn check_generated_yaml_size(
    yaml: &str,
    backend: FlowBackendCli,
    pipeline_file: &Path,
) -> anyhow::Result<()> {
    if matches!(backend, FlowBackendCli::Github) && yaml.len() > GITHUB_WORKFLOW_MAX_BYTES {
        anyhow::bail!(
            "GitHub workflow '{}' is {} bytes, exceeding the 500 KB ({} byte) limit. Reduce the generated workflow size.",
            pipeline_file.display(),
            yaml.len(),
            GITHUB_WORKFLOW_MAX_BYTES,
        );
    }

    Ok(())
}

/// The output of resolving a flow into a sequence of YAML steps (shared by ADO
/// and GitHub resolvers).
pub(crate) struct ResolvedFlowSteps {
    /// The resolved YAML steps for this job.
    pub steps: Vec<Value>,
    /// The serialized request database, keyed by node module path.
    pub request_db: BTreeMap<String, Vec<SerializedRequest>>,
    /// The serialized config database, keyed by node module path.
    pub config_db: BTreeMap<String, Vec<SerializedRequest>>,
}

#[derive(Debug)]
pub(crate) enum FloweySource {
    // bool indicates if this node should publish the flowey it bootstraps for
    // other nodes to consume
    Bootstrap(String, bool),
    Consume(String),
}

/// each job has one of three "roles" when it comes to bootstrapping flowey:
///
/// 1. Build flowey
/// 2. Building _and_ publishing flowey
/// 3. Consuming a pre-built flowey
///
/// We _could_ just have every bootstrap job also publish flowey, but this
/// will spam the artifact feed with artifacts no one will consume, which is
/// wasteful.
///
/// META: why go through all this hassle anyways? i.e: why not just do
/// something dead simple like:
///
/// - discover which platforms exist in the graph
/// - have the first jobs of every pipeline be standalone "bootstrap flowey"
///   jobs, which all subsequent jobs of a certain platform can take a dep on
///
/// well... it turns out that provisioning job runners is _sloooooow_,
/// and having every single pipeline run these "bootstrap flowey" steps
/// gating the rest of the "interesting" stuff would really stink.
///
/// i.e: it's better to do redundant flowey bootstraps if it means that we
/// can avoid the extra time it takes to tear down + re-provision a worker.
pub(crate) fn job_flowey_bootstrap_source(
    graph: &petgraph::Graph<ResolvedPipelineJob, ()>,
    order: &Vec<petgraph::prelude::NodeIndex>,
) -> BTreeMap<petgraph::prelude::NodeIndex, FloweySource> {
    let mut bootstrapped_flowey = BTreeMap::new();

    // the first traversal builds a list of all ancestors of a give node
    let mut ancestors = BTreeMap::<
        petgraph::prelude::NodeIndex,
        BTreeSet<(petgraph::prelude::NodeIndex, FlowPlatform, FlowArch)>,
    >::new();
    for idx in order {
        for ancestor_idx in graph
            .edges_directed(*idx, petgraph::Direction::Incoming)
            .map(|e| e.source())
        {
            ancestors.entry(*idx).or_default().insert((
                ancestor_idx,
                graph[ancestor_idx].platform,
                graph[ancestor_idx].arch,
            ));

            if let Some(set) = ancestors.get(&ancestor_idx).cloned() {
                ancestors.get_mut(idx).unwrap().extend(&set);
            }
        }
    }

    // the second traversal assigns roles to each node
    let mut floweyno = 0;
    'outer: for idx in order {
        let ancestors = ancestors.remove(idx).unwrap_or_default();

        let mut elect_bootstrap = None;

        for (ancestor_idx, platform, arch) in ancestors {
            if platform != graph[*idx].platform || arch != graph[*idx].arch {
                continue;
            }

            let role =
                bootstrapped_flowey
                    .get_mut(&ancestor_idx)
                    .and_then(|existing| match existing {
                        FloweySource::Bootstrap(s, true) => Some(FloweySource::Consume(s.clone())),
                        FloweySource::Consume(s) => Some(FloweySource::Consume(s.clone())),
                        // there is an ancestor that is building, but not
                        // publishing. maybe they should get upgraded...
                        FloweySource::Bootstrap(_, false) => {
                            elect_bootstrap = Some(ancestor_idx);
                            None
                        }
                    });

            if let Some(role) = role {
                bootstrapped_flowey.insert(*idx, role);
                continue 'outer;
            }
        }

        // if we got here, that means we couldn't find a valid ancestor.
        //
        // check if we can upgrade an existing ancestor vs. bootstrapping
        // things ourselves
        if let Some(elect_bootstrap) = elect_bootstrap {
            let FloweySource::Bootstrap(s, publish) =
                bootstrapped_flowey.get_mut(&elect_bootstrap).unwrap()
            else {
                unreachable!()
            };

            *publish = true;
            let s = s.clone();

            bootstrapped_flowey.insert(*idx, FloweySource::Consume(s));
        } else {
            // Having this extra unique `floweyno` per bootstrap is
            // necessary since GitHub doesn't let you double-publish an
            // artifact with the same name
            floweyno += 1;
            let platform = graph[*idx].platform;
            let arch = graph[*idx].arch;
            bootstrapped_flowey.insert(
                *idx,
                FloweySource::Bootstrap(
                    format!("_internal-flowey-bootstrap-{arch}-{platform}-uid-{floweyno}"),
                    false,
                ),
            );
        }
    }

    bootstrapped_flowey
}

/// convert `pipeline` to YAML and `pipeline_static_db` to JSON.
/// if `check` is `Some`, then we will compare the generated YAML and JSON
/// against the contents of `check` and error if they don't match.
/// if `check` is `None`, then we will write the generated YAML and JSON to
/// `repo_root/pipeline_file.yaml` and `repo_root/pipeline_file.json` respectively.
fn check_or_write_generated_yaml_and_json<T>(
    pipeline: &T,
    pipeline_static_db: &FloweyPipelineStaticDb,
    mode: CheckMode,
    repo_root: &Path,
    pipeline_file: &Path,
    ado_post_process_yaml_cb: Option<Box<dyn FnOnce(Value) -> Value>>,
) -> anyhow::Result<()>
where
    T: Serialize,
{
    let generated_yaml =
        serde_yaml::to_value(pipeline).context("while serializing pipeline yaml")?;
    let generated_yaml = if let Some(ado_post_process_yaml_cb) = ado_post_process_yaml_cb {
        ado_post_process_yaml_cb(generated_yaml)
    } else {
        generated_yaml
    };

    let generated_yaml =
        serde_yaml::to_string(&generated_yaml).context("while emitting pipeline yaml")?;
    let generated_yaml = format!(
        r#"
##############################
# THIS FILE IS AUTOGENERATED #
#    DO NOT MANUALLY EDIT    #
##############################
{generated_yaml}"#
    );
    let generated_yaml = generated_yaml.trim_start();

    check_generated_yaml_size(
        generated_yaml,
        pipeline_static_db.flow_backend,
        pipeline_file,
    )?;

    let generated_json =
        serde_json::to_string_pretty(pipeline_static_db).context("while emitting pipeline json")?;

    match mode {
        CheckMode::Runtime(ref check_file) | CheckMode::Check(ref check_file) => {
            let existing_yaml = fs_err::read_to_string(check_file)
                .context("cannot check pipeline that doesn't exist!")?;

            let yaml_out_of_date = existing_yaml != generated_yaml;

            if yaml_out_of_date {
                println!(
                    "generated yaml {}:\n==========\n{generated_yaml}",
                    generated_yaml.len()
                );
                println!(
                    "existing yaml {}:\n==========\n{existing_yaml}",
                    existing_yaml.len()
                );
            }

            if yaml_out_of_date {
                anyhow::bail!("checked in pipeline YAML is out of date! run `cargo xflowey regen`")
            }

            // Only write the JSON if we're in runtime mode, not in check mode
            if let CheckMode::Runtime(_) = mode {
                let mut f = fs_err::File::create(check_file.with_extension("json"))?;
                f.write_all(generated_json.as_bytes())
                    .context("while emitting pipeline database json")?;
            }

            Ok(())
        }
        CheckMode::None => {
            let out_yaml_path = repo_root.join(pipeline_file);

            let mut f = fs_err::File::create(out_yaml_path)?;
            f.write_all(generated_yaml.as_bytes())
                .context("while emitting pipeline yaml")?;

            Ok(())
        }
    }
}

/// See [`check_or_write_generated_yaml_and_json`]
pub(crate) fn check_generated_yaml_and_json<T>(
    pipeline: &T,
    pipeline_static_db: &FloweyPipelineStaticDb,
    check: CheckMode,
    repo_root: &Path,
    pipeline_file: &Path,
    ado_post_process_yaml_cb: Option<Box<dyn FnOnce(Value) -> Value>>,
) -> anyhow::Result<()>
where
    T: Serialize,
{
    check_or_write_generated_yaml_and_json(
        pipeline,
        pipeline_static_db,
        check,
        repo_root,
        pipeline_file,
        ado_post_process_yaml_cb,
    )
}

/// See [`check_or_write_generated_yaml_and_json`]
pub(crate) fn write_generated_yaml_and_json<T>(
    pipeline: &T,
    pipeline_static_db: &FloweyPipelineStaticDb,
    repo_root: &Path,
    pipeline_file: &Path,
    ado_post_process_yaml_cb: Option<Box<dyn FnOnce(Value) -> Value>>,
) -> anyhow::Result<()>
where
    T: Serialize,
{
    check_or_write_generated_yaml_and_json(
        pipeline,
        pipeline_static_db,
        CheckMode::None,
        repo_root,
        pipeline_file,
        ado_post_process_yaml_cb,
    )
}

/// Merges a list of bash commands into a single YAML step.
pub(crate) struct BashCommands {
    commands: Vec<BashCommand>,
    env: BTreeMap<String, String>,
    label: Option<String>,
    can_merge: bool,
    github: bool,
}

enum BashCommand {
    Script(String),
    ExecSnippet {
        flowey_bin: String,
        node_modpath: String,
        snippet_idx: usize,
        job_idx: usize,
    },
}

impl BashCommands {
    pub fn new_github() -> Self {
        Self {
            commands: Vec::new(),
            env: BTreeMap::new(),
            label: None,
            can_merge: true,
            github: true,
        }
    }

    pub fn new_ado() -> Self {
        Self {
            commands: Vec::new(),
            env: BTreeMap::new(),
            label: None,
            can_merge: true,
            github: false,
        }
    }

    #[must_use]
    pub fn push(
        &mut self,
        label: Option<String>,
        can_merge: bool,
        mut cmd: String,
    ) -> Option<Value> {
        cmd.truncate(cmd.trim_end().len());
        self.push_command(label, can_merge, BashCommand::Script(cmd))
    }

    #[must_use]
    pub fn push_exec_snippet(
        &mut self,
        label: Option<String>,
        can_merge: bool,
        flowey_bin: &str,
        node_modpath: &str,
        snippet_idx: usize,
        job_idx: usize,
    ) -> Option<Value> {
        self.push_command(
            label,
            can_merge,
            BashCommand::ExecSnippet {
                flowey_bin: flowey_bin.into(),
                node_modpath: node_modpath.into(),
                snippet_idx,
                job_idx,
            },
        )
    }

    fn push_command(
        &mut self,
        label: Option<String>,
        can_merge: bool,
        cmd: BashCommand,
    ) -> Option<Value> {
        let val = if !can_merge && !self.can_merge {
            self.flush()
        } else {
            None
        };
        if !can_merge || self.label.is_none() {
            self.label = label;
        }
        self.commands.push(cmd);
        self.can_merge &= can_merge;
        val
    }

    pub fn push_minor(&mut self, cmd: String) {
        assert!(self.push(None, true, cmd).is_none());
    }

    /// Registers an expression in the current step's `env:` map and returns the
    /// allocated environment variable name.
    pub fn push_env(&mut self, value: String) -> String {
        if let Some((existing_key, _)) = self.env.iter().find(|(_, v)| **v == value) {
            return existing_key.clone();
        }
        let prefix = if self.github {
            "FLOWEY_GH_VAR"
        } else {
            "FLOWEY_ADO_VAR"
        };
        let name = format!("{prefix}_{}", self.env.len());
        self.env.insert(name.clone(), value);
        name
    }

    fn render_commands(&self) -> String {
        let mut commands: Vec<String> = Vec::new();
        let mut previous_snippet = None;

        for command in &self.commands {
            match command {
                BashCommand::Script(script) => {
                    commands.push(script.clone());
                    previous_snippet = None;
                }
                BashCommand::ExecSnippet {
                    flowey_bin,
                    node_modpath,
                    snippet_idx,
                    job_idx,
                } => {
                    if previous_snippet == Some((flowey_bin.as_str(), *job_idx)) {
                        let command = commands.last_mut().unwrap();
                        command.push_str(&format!(" {node_modpath} {snippet_idx}"));
                    } else {
                        commands.push(construct_exec_snippet_cli(
                            flowey_bin,
                            node_modpath,
                            *snippet_idx,
                            *job_idx,
                        ));
                    }
                    previous_snippet = Some((flowey_bin.as_str(), *job_idx));
                }
            }
        }

        commands.join("\n")
    }

    #[must_use]
    pub fn flush(&mut self) -> Option<Value> {
        if self.commands.is_empty() {
            assert!(self.env.is_empty());
            return None;
        }
        let label = if self.commands.len() == 1 || !self.can_merge {
            self.label.take()
        } else {
            None
        };
        let label = label.unwrap_or_else(|| "🦀 flowey rust steps".into());
        let commands = self.render_commands();
        let mut map = if self.github {
            serde_yaml::Mapping::from_iter([
                ("name".into(), label.into()),
                ("run".into(), commands.into()),
                ("shell".into(), "bash".into()),
            ])
        } else {
            let commands = if self.commands.len() == 1 {
                commands
            } else {
                // ADO doesn't automatically fail on error on multi-line scripts.
                format!("set -e\n{commands}")
            };
            serde_yaml::Mapping::from_iter([
                ("bash".into(), commands.into()),
                ("displayName".into(), label.into()),
            ])
        };
        if !self.env.is_empty() {
            let env_map = self
                .env
                .iter()
                .map(|(k, v)| (k.clone().into(), v.clone().into()))
                .collect::<serde_yaml::Mapping>();
            map.insert("env".into(), env_map.into());
        }
        self.commands.clear();
        self.env.clear();
        self.can_merge = true;
        Some(map.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bash_commands_emits_and_clears_gh_env() {
        let mut cmds = BashCommands::new_github();
        let v0 = cmds.push_env("${{ github.base_ref }}".into());
        let v0_dup = cmds.push_env("${{ github.base_ref }}".into());
        let v1 = cmds.push_env("${{ steps.cache.outputs.cache-hit }}".into());
        assert_eq!(v0, "FLOWEY_GH_VAR_0");
        assert_eq!(v0_dup, v0);
        assert_eq!(v1, "FLOWEY_GH_VAR_1");

        cmds.push_minor(format!("flowey v 0 'a' update --from-env {v0}"));
        cmds.push_minor(format!("flowey v 0 'b' update --from-env {v1}"));

        let step = cmds.flush().expect("step emitted");
        let mapping = step.as_mapping().expect("step is mapping");
        let env = mapping
            .get("env")
            .expect("env present")
            .as_mapping()
            .expect("env is mapping");
        assert_eq!(env.len(), 2);
        assert_eq!(env["FLOWEY_GH_VAR_0"], "${{ github.base_ref }}");
        assert_eq!(
            env["FLOWEY_GH_VAR_1"],
            "${{ steps.cache.outputs.cache-hit }}"
        );

        // Next step starts with clean env and omits `env` key when unused.
        cmds.push_minor("echo hi".into());
        let next = cmds.flush().expect("next step emitted");
        assert!(next.as_mapping().unwrap().get("env").is_none());
    }

    #[test]
    fn bash_commands_emits_and_clears_ado_env() {
        let mut cmds = BashCommands::new_ado();
        let v0 = cmds.push_env("$(Pipeline.Workspace)".into());
        let v0_dup = cmds.push_env("$(Pipeline.Workspace)".into());
        let v1 = cmds.push_env("$(FLOWEY_CACHE_HITVAR)".into());
        assert_eq!(v0, "FLOWEY_ADO_VAR_0");
        assert_eq!(v0_dup, v0);
        assert_eq!(v1, "FLOWEY_ADO_VAR_1");

        cmds.push_minor(format!("$FLOWEY_BIN v 0 'a' update --from-env {v0}"));
        cmds.push_minor(format!("$FLOWEY_BIN v 0 'b' update --from-env {v1}"));

        let step = cmds.flush().expect("step emitted");
        let mapping = step.as_mapping().expect("step is mapping");
        let env = mapping
            .get("env")
            .expect("env present")
            .as_mapping()
            .expect("env is mapping");
        assert_eq!(env.len(), 2);
        assert_eq!(env["FLOWEY_ADO_VAR_0"], "$(Pipeline.Workspace)");
        assert_eq!(env["FLOWEY_ADO_VAR_1"], "$(FLOWEY_CACHE_HITVAR)");

        cmds.push_minor("echo hi".into());
        let next = cmds.flush().expect("next step emitted");
        assert!(next.as_mapping().unwrap().get("env").is_none());
    }
}

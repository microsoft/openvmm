// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared cache policy for warm-only CI and isolated manual benchmarks.

use flowey::node::prelude::*;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::time::SystemTime;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) enum Mode {
    WarmOnly,
    BenchmarkSeed,
    BenchmarkRestore,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Observation {
    pub mode: Mode,
    pub enabled: bool,
    pub shared_key: String,
    pub exact_hit: Option<bool>,
    pub elapsed_seconds: f64,
}

#[derive(Serialize, Deserialize)]
struct Inputs {
    workspace: String,
    cmd_format: String,
    shared_key: String,
    save_allowed: String,
    enabled: bool,
    started: SystemTime,
}

/// Emit a policy-gated dependency-cache action after its build prerequisites.
/// Use the build's Rust toolchain for metadata and record lookup telemetry.
pub(crate) fn emit(
    ctx: &mut NodeCtx<'_>,
    repo: ReadVar<PathBuf>,
    prerequisites: Vec<ReadVar<SideEffect>>,
    shared_key: String,
    mode: Mode,
) -> ReadVar<Observation> {
    let rust_toolchain = ctx.reqv(flowey_lib_common::install_rust::Request::GetRustupToolchain);
    let inputs = ctx.emit_rust_stepv("Prepare Rust dependency cache", |ctx| {
        let repo = repo.claim(ctx);
        let rust_toolchain = rust_toolchain.claim(ctx);
        prerequisites.claim(ctx);
        move |rt| {
            let event = std::env::var("GITHUB_EVENT_NAME")?;
            let git_ref = std::env::var("GITHUB_REF")?;
            let (enabled, save_allowed) = policy(mode, &event, &git_ref);
            let repo = rt.read(repo);
            let rust_toolchain = rt.read(rust_toolchain);
            let _dir = rt.sh.push_dir(&repo);
            let paths = flowey::shell_cmd!(
                rt,
                "git ls-files -z -- build_support flowey/flowey_lib_hvlite/src/_jobs/cfg_versions.rs"
            )
            .read()?;
            let lane = if matches!(mode, Mode::WarmOnly) {
                shared_key
            } else {
                format!(
                    "{shared_key}-{}-{}",
                    std::env::var("GITHUB_RUN_ID")?,
                    std::env::var("GITHUB_RUN_ATTEMPT")?,
                )
            };
            Ok(Inputs {
                workspace: format!("{} -> target", repo.display()),
                cmd_format: match rust_toolchain {
                    Some(toolchain) => format!("rustup run {toolchain} {{0}}"),
                    None => "{0}".into(),
                },
                shared_key: format!("{lane}-{}", support_hash(&repo, &paths)?),
                save_allowed: save_allowed.to_string(),
                enabled,
                started: SystemTime::now(),
            })
        }
    });
    let (hit, write_hit) = ctx.new_var();
    let completed = ctx
        .emit_gh_step(
            "Rust dependency cache",
            "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0", // v2.9.3
        )
        .condition(inputs.clone().map(ctx, |x| x.enabled))
        .with("workspaces", inputs.clone().map(ctx, |x| x.workspace))
        .with("cmd-format", inputs.clone().map(ctx, |x| x.cmd_format))
        .with("shared-key", inputs.clone().map(ctx, |x| x.shared_key))
        .with(
            "lookup-only",
            (!matches!(mode, Mode::BenchmarkRestore)).to_string(),
        )
        .with("save-if", inputs.clone().map(ctx, |x| x.save_allowed))
        .with("cache-bin", "false")
        .output("cache-hit", write_hit)
        .finish(ctx);
    ctx.emit_rust_stepv("Report Rust dependency cache lookup", |ctx| {
        completed.claim(ctx);
        let inputs = inputs.claim(ctx);
        let hit = hit.claim(ctx);
        move |rt| {
            let inputs = rt.read(inputs);
            let observation = Observation {
                mode,
                enabled: inputs.enabled,
                shared_key: inputs.shared_key,
                exact_hit: if inputs.enabled {
                    Some(rt.read(hit).parse().context("invalid cache-hit output")?)
                } else {
                    None
                },
                elapsed_seconds: SystemTime::now()
                    .duration_since(inputs.started)?
                    .as_secs_f64(),
            };
            let summary = std::env::var("GITHUB_STEP_SUMMARY")?;
            writeln!(
                fs_err::OpenOptions::new().append(true).open(summary)?,
                "### Rust dependency cache\n\n```json\n{}\n```\n",
                serde_json::to_string_pretty(&observation)?
            )?;
            Ok(observation)
        }
    })
}

/// Fingerprint selected product sources using repository-relative paths.
/// Sort inputs so checkout location and listing order do not affect the key.
fn support_hash(repo: &Path, paths: &str) -> anyhow::Result<String> {
    use std::fmt::Write as _;
    let mut paths: Vec<_> = paths.split('\0').filter(|path| !path.is_empty()).collect();
    anyhow::ensure!(
        !paths.is_empty(),
        "no dependency-cache support inputs found"
    );
    paths.sort_unstable();
    let mut hash = Sha256::new();
    for path in paths {
        let bytes = fs_err::read(repo.join(path))?;
        hash.update(path.as_bytes());
        hash.update([0]);
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    }
    let mut result = String::with_capacity(64);
    for byte in hash.finalize() {
        write!(&mut result, "{byte:02x}")?;
    }
    Ok(result)
}

/// Return whether caching is enabled and whether this run may save a cache.
/// Exclude release branches and restrict writers to each mode's allowed events.
fn policy(mode: Mode, event: &str, git_ref: &str) -> (bool, bool) {
    if git_ref.starts_with("refs/heads/release/") {
        return (false, false);
    }
    match mode {
        Mode::WarmOnly => (true, event == "push" && git_ref == "refs/heads/main"),
        Mode::BenchmarkSeed => (event == "workflow_dispatch", event == "workflow_dispatch"),
        Mode::BenchmarkRestore => (event == "workflow_dispatch", false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    // Test: Support fingerprints depend on selected product files, not checkout placement.
    // Expected: Relocated checkouts match; unlisted files are ignored and source changes invalidate.
    #[test]
    fn dependency_cache_hashes_product_sources() {
        let left = tempfile::tempdir().unwrap();
        let right = tempfile::tempdir().unwrap();
        for repo in [left.path(), right.path()] {
            fs_err::create_dir(repo.join("build_support")).unwrap();
            fs_err::write(repo.join("build_support/input.rs"), "original").unwrap();
        }
        let paths = "build_support/input.rs\0";
        let original = support_hash(left.path(), paths).unwrap();
        assert_eq!(original, support_hash(right.path(), paths).unwrap());
        fs_err::write(right.path().join("build_support/untracked.rs"), "generated").unwrap();
        assert_eq!(original, support_hash(right.path(), paths).unwrap());
        fs_err::write(right.path().join("build_support/input.rs"), "changed").unwrap();
        assert_ne!(original, support_hash(right.path(), paths).unwrap());
    }

    // Test: Warm-only CI can populate caches only from main-branch pushes.
    // Expected: Other events cannot save, and release branches skip all caching.
    #[test]
    fn dependency_cache_restricts_writers() {
        for (event, git_ref, expected) in [
            ("push", "refs/heads/main", (true, true)),
            ("workflow_dispatch", "refs/heads/main", (true, false)),
            ("pull_request_target", "refs/heads/main", (true, false)),
            ("push", "refs/heads/user/sunilmut/cache", (true, false)),
            ("push", "refs/heads/release/1.8.2607", (false, false)),
            (
                "workflow_dispatch",
                "refs/heads/release/next/hotfix",
                (false, false),
            ),
            ("push", "refs/heads/release_candidate", (true, false)),
            ("push", "refs/tags/release/1.8.2607", (true, false)),
        ] {
            assert_eq!(policy(Mode::WarmOnly, event, git_ref), expected);
        }
    }

    // Test: Benchmark cache writes are isolated to manual seed runs.
    // Expected: Restore runs never save; automatic and release runs cannot seed.
    #[test]
    fn dependency_cache_isolates_benchmarks() {
        assert_eq!(
            policy(Mode::BenchmarkSeed, "workflow_dispatch", "refs/heads/main"),
            (true, true)
        );
        assert_eq!(
            policy(
                Mode::BenchmarkRestore,
                "workflow_dispatch",
                "refs/heads/main"
            ),
            (true, false)
        );
        for mode in [Mode::BenchmarkSeed, Mode::BenchmarkRestore] {
            assert_eq!(policy(mode, "push", "refs/heads/main"), (false, false));
            assert_eq!(
                policy(mode, "workflow_dispatch", "refs/heads/release/1.8"),
                (false, false)
            );
        }
    }
}

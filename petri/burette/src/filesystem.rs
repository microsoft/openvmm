// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Filesystem workloads shared by the standalone Linux payload and Burette.
//! Preparation, validation and scratch I/O are outside measured intervals.

use anyhow::Context as _;
use pal_async::DefaultDriver;
use pal_async::timer::PolledTimer;
use serde::Deserialize;
use serde::Serialize;
use sha2::Digest;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Component;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Case {
    All,
    SearchFirst,
    Search,
    Status,
    Worktree,
    Small,
}

impl Case {
    pub fn metrics(self) -> &'static [&'static str] {
        match self {
            Self::All => &[
                "small_create",
                "small_stat",
                "small_read",
                "small_delete",
                "status_first",
                "status_repeat",
                "worktree_add",
                "search_first",
                "search_repeat",
            ],
            Self::SearchFirst => &["search_first"],
            Self::Search => &["search_first", "search_repeat"],
            Self::Status => &["status_first", "status_repeat"],
            Self::Worktree => &["worktree_add"],
            Self::Small => &["small_create", "small_stat", "small_read", "small_delete"],
        }
    }

    pub fn needs(self, kind: &str) -> bool {
        self == Self::All
            || matches!(
                (self, kind),
                (Self::Search | Self::SearchFirst, "search")
                    | (Self::Status, "status")
                    | (Self::Worktree, "worktree")
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub fixture_commit: Option<String>,
    #[serde(default = "default_path")]
    pub search_path: String,
    pub search_pattern: Option<String>,
    pub search_lines: Option<u64>,
    pub search_digest: Option<String>,
    pub search_threads: Option<u32>,
    #[serde(default = "default_count")]
    pub small_files: u32,
}

fn default_path() -> String {
    ".".into()
}
fn default_count() -> u32 {
    10_000
}

impl Profile {
    pub fn read(path: &Path, case: Case) -> anyhow::Result<Self> {
        let mut profile: Self = serde_json::from_slice(&fs_err::read(path)?)
            .context("invalid filesystem workload profile")?;
        profile.validate(case)?;
        if let Some(commit) = &mut profile.fixture_commit {
            commit.make_ascii_lowercase();
        }
        Ok(profile)
    }

    pub fn validate(&self, case: Case) -> anyhow::Result<()> {
        anyhow::ensure!(self.small_files > 0, "small_files must be positive");
        anyhow::ensure!(
            self.search_threads != Some(0),
            "search_threads must be positive"
        );
        let path = Path::new(&self.search_path);
        anyhow::ensure!(
            self.search_path == "."
                || !self.search_path.is_empty()
                    && path.components().all(|c| matches!(c, Component::Normal(_))),
            "search_path must be a relative subtree without traversal"
        );
        if case != Case::Small {
            anyhow::ensure!(
                self.fixture_commit
                    .as_ref()
                    .is_some_and(|s| s.len() == 40 && s.bytes().all(|c| c.is_ascii_hexdigit())),
                "repository workloads require a full fixture_commit"
            );
        }
        if case.needs("search") {
            anyhow::ensure!(
                self.search_pattern.as_ref().is_some_and(|s| !s.is_empty()),
                "search workloads require search_pattern"
            );
            anyhow::ensure!(
                self.search_lines.is_some(),
                "search workloads require search_lines"
            );
            anyhow::ensure!(
                self.search_digest
                    .as_ref()
                    .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())),
                "search workloads require a SHA256 search_digest"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Phase {
    pub name: String,
    pub elapsed_ns: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RunReport {
    pub schema_version: u32,
    pub status: String,
    pub error: Option<String>,
    pub case: Case,
    pub profile: Profile,
    pub environment: BTreeMap<String, String>,
    pub input_sha256: BTreeMap<String, String>,
    pub phases: Vec<Phase>,
    pub metrics_ms: BTreeMap<String, f64>,
}

impl RunReport {
    pub fn validate(&self, case: Case) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.schema_version == 1
                && self.status == "passed"
                && self.error.is_none()
                && self.case == case,
            "filesystem payload did not pass"
        );
        let expected = case.metrics();
        anyhow::ensure!(
            self.metrics_ms.len() == expected.len() && self.phases.len() == expected.len(),
            "unexpected filesystem metrics"
        );
        for name in expected {
            let metric = self
                .metrics_ms
                .get(*name)
                .context("missing filesystem metric")?;
            anyhow::ensure!(
                metric.is_finite() && *metric >= 0.0,
                "invalid filesystem duration"
            );
            let phases = self
                .phases
                .iter()
                .filter(|p| p.name == *name)
                .collect::<Vec<_>>();
            anyhow::ensure!(
                phases.len() == 1 && (*metric - phases[0].elapsed_ns as f64 / 1e6).abs() < 1e-6,
                "inconsistent filesystem phase"
            );
        }
        Ok(())
    }
}

pub fn hash_file(path: &Path) -> anyhow::Result<String> {
    let mut file = fs_err::File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in digest.finalize() {
        write!(hex, "{byte:02x}")?;
    }
    Ok(hex)
}

#[cfg(unix)]
type OutputHandle = std::os::fd::OwnedFd;
#[cfg(windows)]
type OutputHandle = std::os::windows::io::OwnedHandle;

/// Runs `future`, giving up after `timeout`.
async fn with_timeout<F: Future>(
    timer: &mut PolledTimer,
    timeout: Duration,
    future: F,
) -> Option<F::Output> {
    match futures::future::select(std::pin::pin!(future), std::pin::pin!(timer.sleep(timeout)))
        .await
    {
        futures::future::Either::Left((output, _)) => Some(output),
        futures::future::Either::Right(_) => None,
    }
}

/// A command and every process it starts: a process group on Linux, or a job
/// on Windows.
///
/// Call [`ProcessTree::stop`] before using files the command may have open.
/// Dropping the tree kills it without waiting.
struct ProcessTree {
    #[cfg(target_os = "linux")]
    leader: pal_async::process::PolledChild<std::process::Child>,
    #[cfg(target_os = "linux")]
    stopped: bool,
    #[cfg(windows)]
    leader: pal_async::windows::PolledProcess,
    #[cfg(windows)]
    job: pal::windows::job::Job,
    #[cfg(not(any(target_os = "linux", windows)))]
    never: std::convert::Infallible,
}

impl ProcessTree {
    #[cfg(target_os = "linux")]
    fn spawn(
        driver: &DefaultDriver,
        command: &mut Command,
        stdout: OutputHandle,
        stderr: OutputHandle,
    ) -> anyhow::Result<Self> {
        use std::os::unix::process::CommandExt;
        let child = command
            .stdin(std::process::Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .process_group(0)
            .spawn()?;
        let pid = child.id();
        match pal_async::process::PolledChild::<std::process::Child>::new(driver, child) {
            Ok(leader) => Ok(Self {
                leader,
                stopped: false,
            }),
            Err(error) => {
                kill_group(pid)?;
                Err(error.into())
            }
        }
    }

    #[cfg(windows)]
    fn spawn(
        driver: &DefaultDriver,
        command: &mut Command,
        stdout: OutputHandle,
        stderr: OutputHandle,
    ) -> anyhow::Result<Self> {
        use pal::windows::process::Builder;
        use pal::windows::process::Stdio;
        use std::os::windows::io::AsHandle;

        let job = pal::windows::job::Job::new()?;
        job.set_terminate_on_close()?;
        let program = which::which(command.get_program())
            .with_context(|| format!("failed to find {}", command.get_program().display()))?;
        let mut builder = Builder::from_args(&program, command.get_args());
        // Create the process in the job so that its descendants are too.
        builder
            .stdin(Stdio::Null)
            .stdout(Stdio::Handle(stdout.as_handle()))
            .stderr(Stdio::Handle(stderr.as_handle()))
            .job(job.as_handle());
        if let Some(directory) = command.get_current_dir() {
            builder.current_directory(directory);
        }
        for (key, value) in command.get_envs() {
            match value {
                Some(value) => builder.env(key, value),
                None => builder.env_remove(key),
            };
        }
        let process = builder.spawn()?;
        Ok(Self {
            leader: pal_async::windows::PolledProcess::new(driver, process)?,
            job,
        })
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    fn spawn(
        _driver: &DefaultDriver,
        _command: &mut Command,
        _stdout: OutputHandle,
        _stderr: OutputHandle,
    ) -> anyhow::Result<Self> {
        anyhow::bail!("filesystem workloads support Linux and Windows hosts only")
    }

    /// Waits for the command's own process to exit.
    async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        #[cfg(target_os = "linux")]
        {
            self.leader.wait().await
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::ExitStatusExt;
            Ok(std::process::ExitStatus::from_raw(
                self.leader.wait().await?,
            ))
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        match self.never {}
    }

    /// Kills any processes left in the tree and reaps the command.
    #[cfg(target_os = "linux")]
    async fn stop(&mut self, _driver: &DefaultDriver) -> std::io::Result<()> {
        // Group members keep the group ID allocated even after the leader is
        // reaped, so this cannot signal an unrelated group.
        kill_group(self.leader.get().id())?;
        self.leader.wait().await?;
        self.stopped = true;
        Ok(())
    }

    /// Terminates any processes left in the job and waits for them to exit,
    /// which also closes their handles.
    #[cfg(windows)]
    async fn stop(&mut self, driver: &DefaultDriver) -> std::io::Result<()> {
        let mut timer = PolledTimer::new(driver);
        let deadline = Instant::now() + Duration::from_secs(5);
        // A process can start between listing and terminating the job, so
        // repeat until the job is empty.
        loop {
            let processes = self.job.processes()?;
            if processes.is_empty() {
                return Ok(());
            }
            self.job.terminate(1)?;
            for process in processes {
                let mut process = pal_async::windows::PolledProcess::new(driver, process)?;
                let remaining = deadline.saturating_duration_since(Instant::now());
                with_timeout(&mut timer, remaining, process.wait())
                    .await
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "benchmark process tree did not terminate",
                        )
                    })??;
            }
        }
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    async fn stop(&mut self, _driver: &DefaultDriver) -> std::io::Result<()> {
        match self.never {}
    }
}

#[cfg(target_os = "linux")]
impl Drop for ProcessTree {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        if let Err(error) = kill_group(self.leader.get().id()) {
            eprintln!("filesystem benchmark process group cleanup failed: {error}");
        }
        // The leader was just killed, so this does not block for long.
        if let Err(error) = self.leader.get_mut().wait() {
            eprintln!("filesystem benchmark child cleanup failed: {error}");
        }
    }
}

#[cfg(target_os = "linux")]
fn kill_group(pid: u32) -> std::io::Result<()> {
    // UNSAFETY: Sending SIGKILL to a command's process group.
    #[expect(unsafe_code)]
    // SAFETY: Sending a signal has no memory-safety requirements.
    let result = unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}

async fn execute(
    driver: &DefaultDriver,
    command: &mut Command,
    timeout: Duration,
    stdout: &Path,
    stderr: &Path,
) -> anyhow::Result<Duration> {
    execute_with_codes(driver, command, timeout, stdout, stderr, &[]).await
}

/// Runs `command` to completion and returns how long it took, killing it and
/// anything it started if it runs longer than `timeout`.
async fn execute_with_codes(
    driver: &DefaultDriver,
    command: &mut Command,
    timeout: Duration,
    stdout: &Path,
    stderr: &Path,
    accepted: &[i32],
) -> anyhow::Result<Duration> {
    let stdout_file = fs_err::File::create(stdout)?.into_file();
    let stderr_file = fs_err::File::create(stderr)?.into_file();
    let start = Instant::now();
    let mut tree = ProcessTree::spawn(driver, command, stdout_file.into(), stderr_file.into())
        .with_context(|| format!("spawn {command:?}"))?;
    let mut timer = PolledTimer::new(driver);
    let status = with_timeout(&mut timer, timeout, tree.wait()).await;
    let elapsed = start.elapsed();
    tree.stop(driver)
        .await
        .context("failed to clean up benchmark command tree")?;
    let status =
        status.with_context(|| format!("command {command:?} timed out after {timeout:?}"))??;
    anyhow::ensure!(
        status.success() || status.code().is_some_and(|code| accepted.contains(&code)),
        "command {command:?} exited {status}: {}",
        fs_err::read_to_string(stderr)?
    );
    Ok(elapsed)
}

pub async fn prepare(
    driver: &DefaultDriver,
    root: &Path,
    mirror: &Path,
    profile: &Profile,
    case: Case,
    timeout: Duration,
) -> anyhow::Result<()> {
    profile.validate(case)?;
    let scratch = tempfile::tempdir()?;
    for kind in ["search", "status", "worktree"] {
        if !case.needs(kind) {
            continue;
        }
        let destination = root.join(kind).join("repo");
        fs_err::create_dir_all(destination.parent().context("missing fixture parent")?)?;
        let git = if cfg!(windows) { "git.exe" } else { "git" };
        let mut clone = Command::new(git);
        configure(&mut clone, scratch.path());
        clone
            .args([
                "-c",
                "core.autocrlf=false",
                "-c",
                "core.symlinks=true",
                "-c",
                "core.longpaths=true",
                "clone",
                "--no-local",
                "--no-checkout",
                "--template=",
            ])
            .arg(mirror)
            .arg(&destination);
        execute(
            driver,
            &mut clone,
            timeout,
            &scratch.path().join("clone.stdout"),
            &scratch.path().join("clone.stderr"),
        )
        .await?;
        let mut checkout = Command::new(git);
        configure(&mut checkout, scratch.path());
        checkout
            .args([
                "-c",
                "core.autocrlf=false",
                "-c",
                "core.symlinks=true",
                "-c",
                "core.longpaths=true",
                "-C",
            ])
            .arg(&destination)
            .args(["checkout", "--detach"])
            .arg(profile.fixture_commit.as_ref().context("missing commit")?);
        execute(
            driver,
            &mut checkout,
            timeout,
            &scratch.path().join("checkout.stdout"),
            &scratch.path().join("checkout.stderr"),
        )
        .await?;
        if kind == "status" {
            // Separate index write time from checkout timestamps before the host refresh.
            PolledTimer::new(driver).sleep(Duration::from_secs(1)).await;
            let mut refresh = Command::new(git);
            configure(&mut refresh, scratch.path());
            refresh.arg("-C").arg(&destination).args([
                "update-index",
                "--really-refresh",
                "--force-write-index",
            ]);
            execute(
                driver,
                &mut refresh,
                timeout,
                &scratch.path().join("refresh.stdout"),
                &scratch.path().join("refresh.stderr"),
            )
            .await?;
        }
    }
    Ok(())
}

fn configure(command: &mut Command, scratch: &Path) {
    for (name, _) in std::env::vars_os() {
        if name
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            command.env_remove(name);
        }
    }
    let git_config = [
        ("core.autocrlf", "false"),
        ("core.eol", "lf"),
        ("core.checkStat", "minimal"),
        ("core.trustctime", "false"),
        ("core.ignorecase", "false"),
        ("core.filemode", "false"),
        ("core.symlinks", "true"),
        ("core.longpaths", "true"),
        ("core.fsmonitor", "false"),
        ("core.untrackedCache", "false"),
    ];
    command.env("GIT_CONFIG_COUNT", git_config.len().to_string());
    for (index, (key, value)) in git_config.iter().enumerate() {
        command
            .env(format!("GIT_CONFIG_KEY_{index}"), key)
            .env(format!("GIT_CONFIG_VALUE_{index}"), value);
    }
    command
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("HOME", scratch)
        .env("XDG_CONFIG_HOME", scratch);
}

#[cfg(target_os = "linux")]
pub mod payload {
    use super::*;
    use std::path::PathBuf;

    fn tool_path(name: &str) -> anyhow::Result<PathBuf> {
        let path = std::env::var_os("PATH").context("missing PATH")?;
        std::env::split_paths(&path)
            .map(|p| p.join(name))
            .find(|p| p.is_file())
            .with_context(|| format!("missing benchmark tool {name}"))
    }

    #[cfg(target_os = "linux")]
    pub async fn run(
        driver: &DefaultDriver,
        root: &Path,
        scratch: &Path,
        profile: Profile,
        case: Case,
        timeout: Duration,
        output: &Path,
    ) -> anyhow::Result<()> {
        profile.validate(case)?;
        anyhow::ensure!(!timeout.is_zero(), "timeout must be positive");
        let mut report = RunReport {
            schema_version: 1,
            status: "running".into(),
            error: None,
            case,
            profile,
            environment: BTreeMap::new(),
            input_sha256: BTreeMap::new(),
            phases: Vec::new(),
            metrics_ms: BTreeMap::new(),
        };
        let result = run_inner(driver, root, scratch, timeout, &mut report).await;
        match &result {
            Ok(()) => report.status = "passed".into(),
            Err(error) => {
                report.status = "failed".into();
                report.error = Some(format!("{error:#}"));
            }
        }
        if result.is_ok() {
            report.validate(case)?;
            report.status = "running".into();
        }
        fs_err::write(output, serde_json::to_vec_pretty(&report)?)?;
        result?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    async fn run_inner(
        driver: &DefaultDriver,
        root: &Path,
        scratch: &Path,
        timeout: Duration,
        report: &mut RunReport,
    ) -> anyhow::Result<()> {
        let mut tools = vec!["sh", "find", "stat", "cat", "uname"];
        if report.case != Case::Small {
            tools.push("git");
        }
        if report.case.needs("search") {
            tools.extend(["rg", "sort"]);
        }
        let mut paths = BTreeMap::new();
        for tool in tools {
            let path = tool_path(tool)?;
            report
                .input_sha256
                .insert(path.display().to_string(), hash_file(&path)?);
            paths.insert(tool, path);
        }
        let executable = std::env::current_exe()?;
        report
            .input_sha256
            .insert(executable.display().to_string(), hash_file(&executable)?);
        report.environment.insert(
            "cache_policy".into(),
            "fresh sample paths; no global cache drop; host cache unchanged".into(),
        );
        report
            .environment
            .insert("sample_root".into(), root.display().to_string());
        report
            .environment
            .insert("scratch".into(), scratch.display().to_string());
        report.environment.insert(
            "mountinfo".into(),
            fs_err::read_to_string("/proc/self/mountinfo")?,
        );
        report.environment.insert(
            "logical_cpus".into(),
            std::thread::available_parallelism()?.to_string(),
        );
        report
            .environment
            .insert("meminfo".into(), fs_err::read_to_string("/proc/meminfo")?);
        // UNSAFETY: Querying filesystem capacity with live C-string and statvfs buffers.
        #[expect(unsafe_code)]
        // SAFETY: Both pointers remain valid for the duration of statvfs.
        let scratch_capacity = unsafe {
            use std::os::unix::ffi::OsStrExt;
            let path = std::ffi::CString::new(scratch.as_os_str().as_bytes())?;
            let mut stats = std::mem::zeroed::<libc::statvfs>();
            anyhow::ensure!(
                libc::statvfs(path.as_ptr(), &mut stats) == 0,
                "statvfs scratch failed: {}",
                std::io::Error::last_os_error()
            );
            format!(
                "block_size={} blocks={} free={} available={}",
                stats.f_frsize, stats.f_blocks, stats.f_bfree, stats.f_bavail
            )
        };
        report
            .environment
            .insert("scratch_capacity".into(), scratch_capacity);
        report.environment.insert("git_policy".into(),
            "LF checkout; checkStat=minimal; trustctime=false; ignorecase=false; filemode=false; symlinks=true; fsmonitor/untrackedCache=false; host-refreshed status index".into());
        {
            let mut command = Command::new(&paths["uname"]);
            command.arg("-a");
            execute(
                driver,
                &mut command,
                timeout,
                &scratch.join("environment.stdout"),
                &scratch.join("environment.stderr"),
            )
            .await?;
            report.environment.insert(
                "uname".into(),
                fs_err::read_to_string(scratch.join("environment.stdout"))?,
            );
        }
        for tool in ["git", "rg"] {
            if let Some(path) = paths.get(tool) {
                let mut command = Command::new(path);
                command.arg("--version");
                execute(
                    driver,
                    &mut command,
                    timeout,
                    &scratch.join("version.stdout"),
                    &scratch.join("version.stderr"),
                )
                .await?;
                report.environment.insert(
                    tool.into(),
                    fs_err::read_to_string(scratch.join("version.stdout"))?,
                );
            }
        }
        let profile = report.profile.clone();
        let case = report.case;
        for kind in ["search", "status", "worktree"] {
            if !case.needs(kind) {
                continue;
            }
            let mut git = Command::new(&paths["git"]);
            configure(&mut git, scratch);
            let repo = root.join(kind).join("repo");
            git.arg("-c")
                .arg(format!("safe.directory={}", repo.display()))
                .arg("-C")
                .arg(&repo)
                .args(["rev-parse", "HEAD"]);
            execute(
                driver,
                &mut git,
                timeout,
                &scratch.join("revision.stdout"),
                &scratch.join("revision.stderr"),
            )
            .await?;
            anyhow::ensure!(
                fs_err::read_to_string(scratch.join("revision.stdout"))?.trim()
                    == profile
                        .fixture_commit
                        .as_deref()
                        .context("missing commit")?,
                "prepared fixture revision mismatch"
            );
        }
        let mut measure = async |name: &str, command: &mut Command| -> anyhow::Result<PathBuf> {
            configure(command, scratch);
            let stdout = scratch.join(format!("{name}.stdout"));
            let elapsed = execute_with_codes(
                driver,
                command,
                timeout,
                &stdout,
                &scratch.join(format!("{name}.stderr")),
                if matches!(name, "search_first" | "search_repeat") {
                    &[1]
                } else {
                    &[]
                },
            )
            .await?;
            let ns = u64::try_from(elapsed.as_nanos()).context("duration overflow")?;
            report.phases.push(Phase {
                name: name.into(),
                elapsed_ns: ns,
            });
            report.metrics_ms.insert(name.into(), ns as f64 / 1e6);
            Ok(stdout)
        };
        if matches!(case, Case::Small | Case::All) {
            let small = root.join("small");
            fs_err::create_dir(&small)?;
            let mut create = Command::new(&paths["sh"]);
            create.args(["-c", "i=1; while [ \"$i\" -le \"$2\" ]; do printf '%s\\n' \"$i\" > \"$1/f$i\" || exit; i=$((i+1)); done", "fsbench"])
            .arg(&small).arg(profile.small_files.to_string());
            measure("small_create", &mut create).await?;
            let mut stat = Command::new(&paths["find"]);
            stat.arg(&small)
                .args(["-type", "f", "-exec"])
                .arg(&paths["stat"])
                .args(["-c", "%s", "{}", "+"]);
            let sizes = measure("small_stat", &mut stat).await?;
            let mut sizes = fs_err::read_to_string(sizes)?
                .lines()
                .map(str::parse::<usize>)
                .collect::<Result<Vec<_>, _>>()?;
            sizes.sort_unstable();
            let mut expected = (1..=profile.small_files)
                .map(|i| i.to_string().len() + 1)
                .collect::<Vec<_>>();
            expected.sort_unstable();
            anyhow::ensure!(sizes == expected, "small-file stat sizes did not validate");
            let mut read = Command::new(&paths["find"]);
            read.arg(&small)
                .args(["-type", "f", "-exec"])
                .arg(&paths["cat"])
                .args(["{}", "+"]);
            let contents = measure("small_read", &mut read).await?;
            let data = fs_err::read(contents)?;
            let mut actual = data
                .split(|b| *b == b'\n')
                .filter(|s| !s.is_empty())
                .map(|s| {
                    std::str::from_utf8(s)?
                        .parse::<u32>()
                        .map_err(anyhow::Error::from)
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            actual.sort_unstable();
            anyhow::ensure!(
                actual == (1..=profile.small_files).collect::<Vec<_>>(),
                "small-file contents did not validate"
            );
            let mut delete = Command::new(&paths["find"]);
            delete.arg(&small).args(["-type", "f", "-delete"]);
            measure("small_delete", &mut delete).await?;
            anyhow::ensure!(
                fs_err::read_dir(&small)?.next().is_none(),
                "small-file deletion incomplete"
            );
        }
        if case.needs("status") {
            let repo = root.join("status/repo");
            for name in ["status_first", "status_repeat"] {
                let mut status = Command::new(&paths["git"]);
                status
                    .arg("-c")
                    .arg(format!("safe.directory={}", repo.display()))
                    .args([
                        "-c",
                        "core.fsmonitor=false",
                        "-c",
                        "core.untrackedCache=false",
                        "-C",
                    ])
                    .arg(&repo)
                    .args(["status", "--porcelain=v1", "--untracked-files=all"]);
                let output = measure(name, &mut status).await?;
                anyhow::ensure!(
                    fs_err::metadata(output)?.len() == 0,
                    "fixture status is not clean"
                );
            }
        }
        if case.needs("worktree") {
            let repo = root.join("worktree/repo");
            let copy = root.join("worktree/copy");
            let mut worktree = Command::new(&paths["git"]);
            worktree
                .arg("-c")
                .arg(format!("safe.directory={}", repo.display()))
                .arg("-C")
                .arg(&repo)
                .args(["worktree", "add", "--quiet", "--detach"])
                .arg(&copy)
                .arg(profile.fixture_commit.as_ref().context("missing commit")?);
            measure("worktree_add", &mut worktree).await?;
            let mut verify = Command::new(&paths["git"]);
            configure(&mut verify, scratch);
            verify
                .arg("-c")
                .arg(format!("safe.directory={}", copy.display()))
                .arg("-C")
                .arg(&copy)
                .args(["status", "--porcelain=v1", "--untracked-files=all"]);
            execute(
                driver,
                &mut verify,
                timeout,
                &scratch.join("worktree.stdout"),
                &scratch.join("worktree.stderr"),
            )
            .await?;
            anyhow::ensure!(
                fs_err::metadata(scratch.join("worktree.stdout"))?.len() == 0,
                "worktree is not clean"
            );
        }
        if case.needs("search") {
            let repo = root.join("search/repo");
            let names = if case == Case::SearchFirst {
                vec!["search_first"]
            } else {
                vec!["search_first", "search_repeat"]
            };
            let mut outputs = Vec::new();
            for name in names {
                let mut rg = Command::new(&paths["rg"]);
                rg.current_dir(repo.join(&profile.search_path)).args([
                    "--no-config",
                    "--no-ignore-parent",
                    "--hidden",
                    "--glob",
                    "!.git/**",
                    "--fixed-strings",
                ]);
                if let Some(threads) = profile.search_threads {
                    rg.args(["--threads", &threads.to_string()]);
                }
                rg.arg("--")
                    .arg(profile.search_pattern.as_ref().context("missing pattern")?)
                    .arg(".");
                outputs.push((name, measure(name, &mut rg).await?));
            }
            // Validate only after both runs so validation cannot warm the repeat.
            for (name, output) in outputs {
                let validation: anyhow::Result<()> = async {
                    let data = fs_err::read(&output)?;
                    anyhow::ensure!(
                        data.iter().filter(|b| **b == b'\n').count() as u64
                            == profile.search_lines.context("missing lines")?,
                        "search line count mismatch"
                    );
                    let mut file = fs_err::File::create(scratch.join("normalized.txt"))?;
                    use std::io::Write;
                    for line in data.split_inclusive(|b| *b == b'\n') {
                        let line = line.strip_suffix(b"\n").unwrap_or(line);
                        file.write_all(line.strip_suffix(b"\r").unwrap_or(line))?;
                        file.write_all(b"\n")?;
                    }
                    drop(file);
                    let mut sort = Command::new(&paths["sort"]);
                    configure(&mut sort, scratch);
                    sort.arg(scratch.join("normalized.txt"));
                    let sorted = scratch.join("sorted.txt");
                    execute(
                        driver,
                        &mut sort,
                        timeout,
                        &sorted,
                        &scratch.join("sort.stderr"),
                    )
                    .await?;
                    anyhow::ensure!(
                        hash_file(&sorted)?
                            == profile
                                .search_digest
                                .as_deref()
                                .context("missing digest")?
                                .to_ascii_lowercase(),
                        "search digest mismatch"
                    );
                    Ok(())
                }
                .await;
                validation.with_context(|| format!("{name} validation failed"))?;
            }
        }
        for (path, digest) in &report.input_sha256 {
            anyhow::ensure!(
                &hash_file(Path::new(path))? == digest,
                "benchmark tool changed during execution"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pal_async::DefaultPool;

    fn profile() -> Profile {
        Profile {
            fixture_commit: Some("a".repeat(40)),
            search_path: ".".into(),
            search_pattern: Some("needle".into()),
            search_lines: Some(1),
            search_digest: Some("b".repeat(64)),
            search_threads: None,
            small_files: 3,
        }
    }

    #[test]
    fn profiles_reject_traversal_and_missing_expectations() {
        let mut p = profile();
        p.search_path = "../outside".into();
        assert!(p.validate(Case::SearchFirst).is_err());
        p.search_path = ".".into();
        p.search_digest = None;
        assert!(p.validate(Case::SearchFirst).is_err());
        assert!(p.validate(Case::Small).is_ok());
    }

    #[test]
    fn results_reject_success_shaped_partial_metrics() {
        let report = RunReport {
            schema_version: 1,
            status: "passed".into(),
            error: None,
            case: Case::Small,
            profile: profile(),
            environment: BTreeMap::new(),
            input_sha256: BTreeMap::new(),
            phases: Vec::new(),
            metrics_ms: BTreeMap::new(),
        };
        assert!(report.validate(Case::Small).is_err());
    }

    #[test]
    fn fixture_checkout_uses_lf_even_with_text_attributes_and_host_crlf_config() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("source");
        fs_err::create_dir(&repo).unwrap();
        let git = if cfg!(windows) { "git.exe" } else { "git" };
        fs_err::write(repo.join(".gitattributes"), "*.txt text\n").unwrap();
        fs_err::write(repo.join("file.txt"), b"one\ntwo\n").unwrap();
        let long_path = Path::new("long-component-for-benchmark-fixture")
            .join("long-component-for-benchmark-fixture")
            .join("long-component-for-benchmark-fixture")
            .join("long-component-for-benchmark-fixture")
            .join("long-component-for-benchmark-fixture")
            .join("long-component-for-benchmark-fixture")
            .join("long-component-for-benchmark-fixture")
            .join("file.txt");
        fs_err::create_dir_all(repo.join(long_path.parent().unwrap())).unwrap();
        fs_err::write(repo.join(&long_path), b"long path\n").unwrap();
        for args in [
            vec!["init", "--quiet"],
            vec!["config", "core.eol", "crlf"],
            vec!["add", "."],
            vec![
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "fixture",
            ],
        ] {
            let mut command = Command::new(git);
            configure(&mut command, tmp.path());
            command.current_dir(&repo).args(args);
            DefaultPool::run_with(async |driver| {
                execute(
                    &driver,
                    &mut command,
                    Duration::from_secs(30),
                    &tmp.path().join("out"),
                    &tmp.path().join("err"),
                )
                .await
            })
            .unwrap();
        }
        let revision = Command::new(git)
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        let mut p = profile();
        p.fixture_commit = Some(
            String::from_utf8(revision.stdout)
                .unwrap()
                .trim()
                .to_owned(),
        );
        let destination = tmp.path().join("sample");
        fs_err::create_dir(&destination).unwrap();
        DefaultPool::run_with(async |driver| {
            prepare(
                &driver,
                &destination,
                &repo,
                &p,
                Case::Status,
                Duration::from_secs(30),
            )
            .await
        })
        .unwrap();
        assert_eq!(
            fs_err::read(destination.join("status/repo/file.txt")).unwrap(),
            b"one\ntwo\n"
        );
        assert_eq!(
            fs_err::read(destination.join("status/repo").join(long_path)).unwrap(),
            b"long path\n"
        );
        let checkout = destination.join("status/repo");
        assert!(
            fs_err::metadata(checkout.join(".git/index"))
                .unwrap()
                .modified()
                .unwrap()
                > fs_err::metadata(checkout.join("file.txt"))
                    .unwrap()
                    .modified()
                    .unwrap()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn timeout_terminates_the_owned_process_group() {
        let tmp = tempfile::tempdir().unwrap();
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 60 & wait"]);
        let error = DefaultPool::run_with(async |driver| {
            execute(
                &driver,
                &mut command,
                Duration::from_millis(30),
                &tmp.path().join("out"),
                &tmp.path().join("err"),
            )
            .await
        })
        .unwrap_err();
        assert!(format!("{error:#}").contains("timed out"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn immediately_exiting_commands_succeed() {
        let tmp = tempfile::tempdir().unwrap();
        DefaultPool::run_with(async |driver| {
            for _ in 0..10 {
                let mut command = Command::new("sh");
                command.args(["-c", "exit 0"]);
                execute(
                    &driver,
                    &mut command,
                    Duration::from_secs(2),
                    &tmp.path().join("out"),
                    &tmp.path().join("err"),
                )
                .await
                .unwrap();
            }
        });
    }

    #[cfg(windows)]
    mod windows_job {
        use super::*;
        use pal_async::DefaultDriver;
        use pal_async::timer::PolledTimer;
        use std::os::windows::fs::OpenOptionsExt;
        use std::process::Stdio;
        use test_with_tracing::test;
        use windows::Win32::Foundation::ERROR_SHARING_VIOLATION;

        const ROLE: &str = "BURETTE_TEST_WINDOWS_JOB_ROLE";
        const LOCK_PATH: &str = "BURETTE_TEST_WINDOWS_JOB_LOCK_PATH";
        const PARENT_EXITS: &str = "BURETTE_TEST_WINDOWS_JOB_PARENT_EXITS";

        fn helper_command(role: &str, locked: &Path, parent_exits: bool) -> Command {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "filesystem::tests::windows_job::process_tree_helper",
                    "--nocapture",
                ])
                .env(ROLE, role)
                .env(LOCK_PATH, locked)
                .env(PARENT_EXITS, parent_exits.to_string());
            command
        }

        fn wait_until_locked(locked: &Path) {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match std::fs::File::open(locked) {
                    Err(error)
                        if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0 as i32) =>
                    {
                        return;
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::NotFound
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("descendant did not lock the file: {error}"),
                    Ok(_) => panic!("descendant file is not locked"),
                }
            }
        }

        /// Acts as the parent or descendant process when the tests below run
        /// this binary as a child, and does nothing otherwise.
        #[test]
        fn process_tree_helper() {
            let Some(role) = std::env::var_os(ROLE) else {
                return;
            };
            let locked = std::env::var_os(LOCK_PATH).unwrap();
            if role == "descendant" {
                let _file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .share_mode(0)
                    .open(locked)
                    .unwrap();
                std::thread::sleep(Duration::from_secs(60));
            } else {
                assert_eq!(role, "parent");
                drop(
                    helper_command("descendant", Path::new(&locked), false)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .unwrap(),
                );
                wait_until_locked(Path::new(&locked));
                if std::env::var_os(PARENT_EXITS).is_none_or(|value| value != "true") {
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
        }

        /// Starts a parent in its own job and waits until its descendant holds
        /// `locked` open without sharing.
        async fn spawn_tree(
            driver: &DefaultDriver,
            tmp: &Path,
            locked: &Path,
            parent_exits: bool,
        ) -> ProcessTree {
            let mut command = helper_command("parent", locked, parent_exits);
            let stdout = fs_err::File::create(tmp.join("parent.stdout"))
                .unwrap()
                .into_file();
            let stderr = fs_err::File::create(tmp.join("parent.stderr"))
                .unwrap()
                .into_file();
            let tree =
                ProcessTree::spawn(driver, &mut command, stdout.into(), stderr.into()).unwrap();
            let mut timer = PolledTimer::new(driver);
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match std::fs::File::open(locked) {
                    Err(error)
                        if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0 as i32) =>
                    {
                        return tree;
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::NotFound
                            && Instant::now() < deadline =>
                    {
                        timer.sleep(Duration::from_millis(5)).await;
                    }
                    Err(error) => panic!("descendant did not lock the file: {error}"),
                    Ok(_) => panic!("descendant file is not locked"),
                }
            }
        }

        #[test]
        fn stop_releases_descendant_files_of_running_parent() {
            DefaultPool::run_with(async |driver| {
                let tmp = tempfile::tempdir().unwrap();
                let locked = tmp.path().join("locked");
                let mut tree = spawn_tree(&driver, tmp.path(), &locked, false).await;
                // This is the cleanup `execute` performs when a command times out.
                tree.stop(&driver).await.unwrap();
                fs_err::File::open(&locked).expect("job did not release the descendant's file");
                tmp.close().unwrap();
            });
        }

        #[test]
        fn stop_releases_descendant_files_after_parent_exit() {
            DefaultPool::run_with(async |driver| {
                let tmp = tempfile::tempdir().unwrap();
                let locked = tmp.path().join("locked");
                let mut tree = spawn_tree(&driver, tmp.path(), &locked, true).await;
                let mut timer = PolledTimer::new(&driver);
                let status = with_timeout(&mut timer, Duration::from_secs(5), tree.wait())
                    .await
                    .expect("parent did not exit")
                    .unwrap();
                assert!(status.success());
                // This is the cleanup `execute` performs after a command exits.
                tree.stop(&driver).await.unwrap();
                fs_err::File::open(&locked).expect("job did not release the descendant's file");
                tmp.close().unwrap();
            });
        }
    }
}

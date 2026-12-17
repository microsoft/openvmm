// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Filesystem workloads shared by the standalone Linux payload and Burette.
//! Preparation, validation and scratch I/O are outside measured intervals.

use anyhow::Context as _;
use serde::Deserialize;
use serde::Serialize;
use sha2::Digest;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Component;
use std::path::Path;
use std::process::Child;
use std::process::Command;
use std::process::Stdio;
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

struct OwnedProcess(Child, #[cfg(windows)] pal::windows::job::Job);

impl OwnedProcess {
    fn spawn(command: &mut Command) -> anyhow::Result<Self> {
        #[cfg(windows)]
        {
            use std::os::windows::io::{AsHandle, AsRawHandle};
            use std::os::windows::process::CommandExt;
            use windows::Win32::Foundation::HANDLE;
            use windows::Win32::System::JobObjects::AssignProcessToJobObject;
            let job = pal::windows::job::Job::new()?;
            job.set_terminate_on_close()?;
            command.creation_flags(windows::Win32::System::Threading::CREATE_SUSPENDED.0);
            let mut child = Self(command.spawn()?, job);
            // UNSAFETY: Assigning and resuming the suspended child process we own.
            #[expect(unsafe_code)]
            // SAFETY: Both handles are live; no child code runs before job assignment.
            let result = unsafe {
                AssignProcessToJobObject(
                    HANDLE(child.1.as_handle().as_raw_handle()),
                    HANDLE(child.0.as_raw_handle()),
                )
                .map_err(anyhow::Error::from)
                .and_then(|()| {
                    let status = ntapi::ntpsapi::NtResumeProcess(child.0.as_raw_handle().cast());
                    anyhow::ensure!(status >= 0, "NtResumeProcess failed: {status:#x}");
                    Ok(())
                })
            };
            if let Err(error) = result {
                child.0.kill()?;
                child.stop()?;
                return Err(error);
            }
            Ok(child)
        }
        #[cfg(not(windows))]
        Ok(Self(command.spawn()?))
    }

    fn stop(&mut self) -> std::io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            // UNSAFETY: Sending SIGKILL to the unreaped child's owned process group.
            #[expect(unsafe_code)]
            // SAFETY: The PID identifies the process group created for this child.
            let result = unsafe { libc::kill(-(self.0.id() as i32), libc::SIGKILL) };
            if result != 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
            use windows::Win32::Foundation::{
                ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, HANDLE, WAIT_OBJECT_0,
            };
            use windows::Win32::System::JobObjects::{
                IsProcessInJob, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
                JOBOBJECT_BASIC_PROCESS_ID_LIST, JobObjectBasicAccountingInformation,
                JobObjectBasicProcessIdList, QueryInformationJobObject, TerminateJobObject,
            };
            use windows::Win32::System::Threading::{
                OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
                WaitForSingleObject,
            };
            let job = HANDLE(self.1.as_handle().as_raw_handle());
            // UNSAFETY: Terminating and querying this command's private job object.
            #[expect(unsafe_code)]
            // SAFETY: The job handle and accounting output buffer remain valid throughout.
            unsafe {
                let mut ids = vec![0usize; 128];
                loop {
                    match QueryInformationJobObject(
                        Some(job),
                        JobObjectBasicProcessIdList,
                        ids.as_mut_ptr().cast(),
                        (ids.len() * size_of::<usize>()) as u32,
                        None,
                    ) {
                        Ok(()) => break,
                        Err(error)
                            if error.code() == ERROR_MORE_DATA.to_hresult()
                                && ids.len() < 65536 =>
                        {
                            ids.resize(ids.len() * 2, 0);
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                let list = &*ids.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
                let process_ids = std::slice::from_raw_parts(
                    list.ProcessIdList.as_ptr(),
                    list.NumberOfProcessIdsInList as usize,
                );
                let mut processes = Vec::new();
                for id in process_ids {
                    match OpenProcess(
                        PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                        false,
                        *id as u32,
                    ) {
                        Ok(handle) => {
                            let owned = OwnedHandle::from_raw_handle(handle.0);
                            let mut member = windows::core::BOOL::default();
                            IsProcessInJob(handle, Some(job), &mut member)?;
                            if member.as_bool() {
                                processes.push(owned);
                            }
                        }
                        Err(error) if error.code() == ERROR_INVALID_PARAMETER.to_hresult() => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                TerminateJobObject(job, 1)?;
                for process in processes {
                    if WaitForSingleObject(HANDLE(process.as_raw_handle()), 5000) != WAIT_OBJECT_0 {
                        return Err(std::io::Error::other("benchmark descendant did not exit"));
                    }
                }
                let start = Instant::now();
                loop {
                    let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
                    QueryInformationJobObject(
                        Some(job),
                        JobObjectBasicAccountingInformation,
                        std::ptr::from_mut(&mut info).cast(),
                        size_of_val(&info) as u32,
                        None,
                    )?;
                    if info.ActiveProcesses == 0 {
                        break;
                    }
                    if start.elapsed() >= Duration::from_secs(5) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "benchmark process tree did not terminate",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        self.0.wait()?;
        Ok(())
    }
}

impl Drop for OwnedProcess {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Err(error) = self.stop() {
            eprintln!("filesystem benchmark command-tree cleanup failed: {error}");
        }
        #[cfg(not(windows))]
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            if let Err(error) = self.stop() {
                eprintln!("filesystem benchmark child cleanup failed: {error}");
            }
        }
    }
}

fn execute(
    command: &mut Command,
    timeout: Duration,
    stdout: &Path,
    stderr: &Path,
) -> anyhow::Result<Duration> {
    execute_with_codes(command, timeout, stdout, stderr, &[])
}

fn execute_with_codes(
    command: &mut Command,
    timeout: Duration,
    stdout: &Path,
    stderr: &Path,
    accepted: &[i32],
) -> anyhow::Result<Duration> {
    anyhow::ensure!(
        cfg!(any(target_os = "linux", windows)),
        "filesystem workloads support Linux and Windows hosts only"
    );
    command
        .stdin(Stdio::null())
        .stdout(fs_err::File::create(stdout)?.into_file())
        .stderr(fs_err::File::create(stderr)?.into_file());
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(target_os = "linux")]
    let (finished, launch, timer) = {
        use parking_lot::{Condvar, Mutex};
        use std::sync::Arc;
        let finished = Arc::new((Mutex::new(false), Condvar::new()));
        let watchdog = Arc::clone(&finished);
        let (launch, ready) = std::sync::mpsc::channel::<(u32, Instant)>();
        let timer = std::thread::spawn(move || -> std::io::Result<bool> {
            let Ok((pid, start)) = ready.recv() else {
                return Ok(false);
            };
            let (lock, wake) = &*watchdog;
            let mut done = lock.lock();
            while !*done {
                let remaining = timeout.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    break;
                }
                wake.wait_for(&mut done, remaining);
            }
            if *done {
                return Ok(false);
            }
            // UNSAFETY: Sending SIGKILL to the benchmark child's owned process group.
            #[expect(unsafe_code)]
            // SAFETY: The PID identifies the process group created for this command.
            let result = unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
            if result != 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
            Ok(true)
        });
        (finished, launch, timer)
    };
    let start = Instant::now();
    let mut child = OwnedProcess::spawn(command).with_context(|| format!("spawn {command:?}"))?;
    #[cfg(target_os = "linux")]
    {
        let pid = child.0.id();
        launch
            .send((pid, start))
            .map_err(|_| anyhow::anyhow!("benchmark watchdog stopped before launch"))?;
        // Observe exit without reaping: the PID/PGID stays owned until the watchdog joins.
        // UNSAFETY: Waiting on this command's live child with a valid siginfo buffer.
        #[expect(unsafe_code)]
        // SAFETY: WNOWAIT preserves the child for the later Child::wait call.
        let exited = unsafe {
            loop {
                let mut info = std::mem::zeroed::<libc::siginfo_t>();
                if libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOWAIT) == 0 {
                    break Ok(());
                }
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    break Err(error);
                }
            }
        };
        let elapsed = start.elapsed();
        *finished.0.lock() = true;
        finished.1.notify_all();
        let timed_out = timer
            .join()
            .map_err(|_| anyhow::anyhow!("benchmark watchdog panicked"))??;
        exited?;
        // The unreaped leader still reserves the group ID while leftover helpers are killed.
        child
            .stop()
            .context("failed to clean benchmark process group")?;
        let status = child.0.wait()?;
        anyhow::ensure!(
            !timed_out,
            "command {command:?} timed out after {timeout:?}"
        );
        anyhow::ensure!(
            status.success() || status.code().is_some_and(|code| accepted.contains(&code)),
            "command {command:?} exited {status}: {}",
            fs_err::read_to_string(stderr)?
        );
        Ok(elapsed)
    }
    #[cfg(not(target_os = "linux"))]
    loop {
        if let Some(status) = child.0.try_wait()? {
            let elapsed = start.elapsed();
            child
                .stop()
                .context("failed to clean benchmark command tree")?;
            anyhow::ensure!(
                status.success() || status.code().is_some_and(|code| accepted.contains(&code)),
                "command {command:?} exited {status}: {}",
                fs_err::read_to_string(stderr)?
            );
            return Ok(elapsed);
        }
        if start.elapsed() >= timeout {
            child
                .stop()
                .context("failed to terminate timed-out benchmark")?;
            anyhow::bail!("command {command:?} timed out after {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

pub fn prepare(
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
            &mut clone,
            timeout,
            &scratch.path().join("clone.stdout"),
            &scratch.path().join("clone.stderr"),
        )?;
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
            &mut checkout,
            timeout,
            &scratch.path().join("checkout.stdout"),
            &scratch.path().join("checkout.stderr"),
        )?;
        if kind == "status" {
            // Separate index write time from checkout timestamps before the host refresh.
            std::thread::sleep(Duration::from_secs(1));
            let mut refresh = Command::new(git);
            configure(&mut refresh, scratch.path());
            refresh.arg("-C").arg(&destination).args([
                "update-index",
                "--really-refresh",
                "--force-write-index",
            ]);
            execute(
                &mut refresh,
                timeout,
                &scratch.path().join("refresh.stdout"),
                &scratch.path().join("refresh.stderr"),
            )?;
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
    pub fn run(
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
        let result = run_inner(root, scratch, timeout, &mut report);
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
    fn run_inner(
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
                &mut command,
                timeout,
                &scratch.join("environment.stdout"),
                &scratch.join("environment.stderr"),
            )?;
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
                    &mut command,
                    timeout,
                    &scratch.join("version.stdout"),
                    &scratch.join("version.stderr"),
                )?;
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
                &mut git,
                timeout,
                &scratch.join("revision.stdout"),
                &scratch.join("revision.stderr"),
            )?;
            anyhow::ensure!(
                fs_err::read_to_string(scratch.join("revision.stdout"))?.trim()
                    == profile
                        .fixture_commit
                        .as_deref()
                        .context("missing commit")?,
                "prepared fixture revision mismatch"
            );
        }
        let mut measure = |name: &str, command: &mut Command| -> anyhow::Result<PathBuf> {
            configure(command, scratch);
            let stdout = scratch.join(format!("{name}.stdout"));
            let elapsed = execute_with_codes(
                command,
                timeout,
                &stdout,
                &scratch.join(format!("{name}.stderr")),
                if matches!(name, "search_first" | "search_repeat") {
                    &[1]
                } else {
                    &[]
                },
            )?;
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
            measure("small_create", &mut create)?;
            let mut stat = Command::new(&paths["find"]);
            stat.arg(&small)
                .args(["-type", "f", "-exec"])
                .arg(&paths["stat"])
                .args(["-c", "%s", "{}", "+"]);
            let sizes = measure("small_stat", &mut stat)?;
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
            let contents = measure("small_read", &mut read)?;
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
            measure("small_delete", &mut delete)?;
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
                let output = measure(name, &mut status)?;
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
            measure("worktree_add", &mut worktree)?;
            let mut verify = Command::new(&paths["git"]);
            configure(&mut verify, scratch);
            verify
                .arg("-c")
                .arg(format!("safe.directory={}", copy.display()))
                .arg("-C")
                .arg(&copy)
                .args(["status", "--porcelain=v1", "--untracked-files=all"]);
            execute(
                &mut verify,
                timeout,
                &scratch.join("worktree.stdout"),
                &scratch.join("worktree.stderr"),
            )?;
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
                outputs.push((name, measure(name, &mut rg)?));
            }
            // Validate only after both runs so validation cannot warm the repeat.
            for (name, output) in outputs {
                (|| -> anyhow::Result<()> {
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
                    execute(&mut sort, timeout, &sorted, &scratch.join("sort.stderr"))?;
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
                })()
                .with_context(|| format!("{name} validation failed"))?;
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
            execute(
                &mut command,
                Duration::from_secs(30),
                &tmp.path().join("out"),
                &tmp.path().join("err"),
            )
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
        prepare(
            &destination,
            &repo,
            &p,
            Case::Status,
            Duration::from_secs(30),
        )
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
        let error = execute(
            &mut command,
            Duration::from_millis(30),
            &tmp.path().join("out"),
            &tmp.path().join("err"),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("timed out"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn immediate_child_exit_disarms_watchdog_before_reaping() {
        let tmp = tempfile::tempdir().unwrap();
        for _ in 0..10 {
            let mut command = Command::new("sh");
            command.args(["-c", "exit 0"]);
            execute(
                &mut command,
                Duration::from_secs(2),
                &tmp.path().join("out"),
                &tmp.path().join("err"),
            )
            .unwrap();
        }
    }

    #[cfg(windows)]
    mod windows_job {
        use super::*;
        use pal_async::DefaultDriver;
        use pal_async::DefaultPool;
        use pal_async::timer::PolledTimer;
        use pal_async::windows::PolledProcess;
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsHandle;
        use test_with_tracing::test;
        use windows::Win32::Foundation::ERROR_SHARING_VIOLATION;

        const ROLE: &str = "BURETTE_TEST_WINDOWS_JOB_ROLE";
        const LOCK_PATH: &str = "BURETTE_TEST_WINDOWS_JOB_LOCK_PATH";

        fn helper_command(role: &str, locked: &Path) -> Command {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "filesystem::tests::windows_job::process_tree_helper",
                    "--nocapture",
                ])
                .env(ROLE, role)
                .env(LOCK_PATH, locked)
                .stdout(Stdio::null());
            command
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
                    helper_command("descendant", Path::new(&locked))
                        .stdin(Stdio::null())
                        .spawn()
                        .unwrap(),
                );
                // Exit when the test closes stdin, leaving the descendant running.
                std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink()).unwrap();
            }
        }

        /// Starts a parent in its own job and waits until its descendant holds
        /// `locked` open without sharing.
        async fn spawn_tree(driver: &DefaultDriver, locked: &Path) -> OwnedProcess {
            let parent =
                OwnedProcess::spawn(helper_command("parent", locked).stdin(Stdio::piped()))
                    .unwrap();
            let mut timer = PolledTimer::new(driver);
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let error = std::fs::File::open(locked).expect_err("descendant file is not locked");
                if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0 as i32) {
                    return parent;
                }
                assert!(
                    error.kind() == std::io::ErrorKind::NotFound && Instant::now() < deadline,
                    "descendant did not lock the file: {error}"
                );
                timer.sleep(Duration::from_millis(5)).await;
            }
        }

        #[test]
        fn stop_releases_descendant_files_of_running_parent() {
            DefaultPool::run_with(async |driver| {
                let tmp = tempfile::tempdir().unwrap();
                let locked = tmp.path().join("locked");
                let mut parent = spawn_tree(&driver, &locked).await;
                // This is the cleanup `execute` performs when a command times out.
                parent.stop().unwrap();
                fs_err::File::open(&locked).expect("job did not release the descendant's file");
                tmp.close().unwrap();
            });
        }

        #[test]
        fn stop_releases_descendant_files_after_parent_exit() {
            DefaultPool::run_with(async |driver| {
                let tmp = tempfile::tempdir().unwrap();
                let locked = tmp.path().join("locked");
                let mut parent = spawn_tree(&driver, &locked).await;
                drop(parent.0.stdin.take());
                let handle = parent.0.as_handle().try_clone_to_owned().unwrap();
                let mut exit = PolledProcess::new(&driver, handle.into()).unwrap();
                let mut timer = PolledTimer::new(&driver);
                match futures::future::select(
                    exit.wait(),
                    std::pin::pin!(timer.sleep(Duration::from_secs(5))),
                )
                .await
                {
                    futures::future::Either::Left((code, _)) => assert_eq!(code.unwrap(), 0),
                    futures::future::Either::Right(_) => panic!("parent did not exit"),
                }
                // This is the cleanup `execute` performs after a command exits.
                parent.stop().unwrap();
                fs_err::File::open(&locked).expect("job did not release the descendant's file");
                tmp.close().unwrap();
            });
        }
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use anyhow::Context as _;
use anyhow::anyhow;
use std::io::IsTerminal;
use std::io::Write;
use tracing_subscriber::Layer as _;
use tracing_subscriber::filter::FilterFn;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::fmt::format::FmtSpan;
use tracing_subscriber::fmt::format::Format;
use tracing_subscriber::fmt::time::uptime;

const PERF_TARGET: &str = "openvmm::perf";
const PERF_TARGET_PREFIX: &str = "openvmm::perf::";

#[cfg(windows)]
const OPENVMM_PROVIDER_GUID: guid::Guid = guid::guid!("22bc55fe-2116-5adc-12fb-3fadfd7e360c");
#[cfg(windows)]
const OPENVMM_KEYWORD_TRACE_LEVEL: u64 = 0x1;

/// Keeps optional tracing exporters alive until process shutdown.
pub struct TracingGuard {
    #[cfg(feature = "otel")]
    _otel: Option<otel_tracing::TracerProviderGuard>,
}

/// Reads an environment variable, falling back to a legacy variable (replacing
/// "OPENVMM_" with "HVLITE_") if the original is not set.
fn legacy_openvmm_env(name: &str) -> Result<String, std::env::VarError> {
    std::env::var(name).or_else(|_| {
        std::env::var(format!(
            "HVLITE_{}",
            name.strip_prefix("OPENVMM_").unwrap_or(name)
        ))
    })
}

fn exclude_perf_targets() -> FilterFn<fn(&tracing::Metadata<'_>) -> bool> {
    fn enabled(metadata: &tracing::Metadata<'_>) -> bool {
        let target = metadata.target();

        target != PERF_TARGET && !target.starts_with(PERF_TARGET_PREFIX)
    }

    filter_fn(enabled)
}

/// Writes to stderr, dropping what stderr cannot take.
///
/// With `log_internal_errors`, the log layer reports a failed write with
/// `eprintln!` to the same stderr, whose failure panics, so writing to stderr
/// directly would abort the process at the next log event once stderr cannot be
/// written, such as when the disk of `--log-file` is full or the reader of a
/// pipe exits.
struct LossyStderr;

impl Write for LossyStderr {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stderr().write_all(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = std::io::stderr().flush();
        Ok(())
    }
}

/// Enables tracing output to stderr.
pub fn enable_tracing() -> anyhow::Result<TracingGuard> {
    use tracing_subscriber::fmt::writer::BoxMakeWriter;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    fn env_bool(result: Result<String, std::env::VarError>) -> bool {
        result.is_ok_and(|v| !v.is_empty() && v != "0")
    }

    // Enable tracing for paravisor_log by default since this is passed through
    // from the guest (but still allow it to be disabled via OPENVMM_LOG).
    let base = "paravisor_log=trace";
    let filter = if let Ok(filter) = legacy_openvmm_env("OPENVMM_LOG") {
        tracing_subscriber::EnvFilter::try_new(format!("{base},{filter}"))
            .context("invalid OPENVMM_LOG")?
    } else {
        tracing_subscriber::EnvFilter::default()
            .add_directive(tracing::metadata::LevelFilter::INFO.into())
            .add_directive(base.parse().unwrap())
    };

    if env_bool(legacy_openvmm_env("OPENVMM_DISABLE_TRACING_RATELIMITS")) {
        tracelimit::disable_rate_limiting(true);
    }

    let is_terminal = std::io::stderr().is_terminal();
    let writer = if is_terminal {
        // Convert LF to CRLF in logs since the output terminal may be in raw mode.
        BoxMakeWriter::new(|| tracing_helpers::formatter::CrlfWriter::new(LossyStderr))
    } else {
        BoxMakeWriter::new(|| LossyStderr)
    };

    let span_events = if env_bool(std::env::var("OPENVMM_LOG_SPANS")) {
        FmtSpan::NEW | FmtSpan::CLOSE
    } else {
        FmtSpan::NONE
    };

    let format = Format::default()
        .with_timer(uptime())
        .with_ansi(is_terminal);
    let fmt_layer = tracing_subscriber::fmt::layer()
        .event_format(format)
        .with_span_events(span_events)
        .fmt_fields(tracing_helpers::formatter::FieldFormatter)
        .log_internal_errors(true)
        .with_writer(writer)
        .with_filter(exclude_perf_targets());

    let sub = tracing_subscriber::Registry::default()
        .with(fmt_layer)
        .with(filter);

    #[cfg(feature = "otel")]
    let (sub, otel_guard) = {
        let (otel_layer, otel_guard) = if env_bool(std::env::var("OPENVMM_OTEL")) {
            let build_info = openvmm_build_info::get();
            let (layer, guard) = otel_tracing::init_native_layer("openvmm", build_info.version())
                .context("failed to initialize OpenTelemetry tracing")?;
            (Some(layer), Some(guard))
        } else {
            (None, None)
        };
        (sub.with(otel_layer), otel_guard)
    };

    // Enable an ETW layer on Windows.
    // TODO: include the process name and maybe a VM ID?
    #[cfg(windows)]
    let sub = {
        let mut etw =
            win_etw_tracing::TracelogSubscriber::new(OPENVMM_PROVIDER_GUID, "Microsoft.HvLite")
                .map_err(|e| anyhow!("failed to start ETW provider: {:?}", e))?;

        // Set a keyword for events at "trace" level to distinguish them from "debug" level events,
        // since both are logged at the ETW "Verbose" level.
        etw.set_trace_keyword(OPENVMM_KEYWORD_TRACE_LEVEL);
        sub.with(etw)
    };

    sub.try_init()
        .map_err(|e| anyhow!(e).context("failed to enable tracing"))?;

    Ok(TracingGuard {
        #[cfg(feature = "otel")]
        _otel: otel_guard,
    })
}

#[cfg(test)]
mod tests {
    // `enable_tracing` installs the process's global subscriber, so these tests
    // do not use `test_with_tracing`, and each case runs it in a child process.

    use std::process::Command;
    use std::process::Stdio;

    const CHILD_ENV: &str = "OPENVMM_TEST_TRACING_CHILD";
    const EVENT: &str = "tracing_init test event";

    /// Logs an event through `enable_tracing` and reports on stdout whether it
    /// returned. It does nothing unless a test below runs it.
    #[test]
    fn log_event_child() {
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        let _guard = super::enable_tracing().unwrap();
        match std::panic::catch_unwind(|| tracing::info!("{EVENT}")) {
            Ok(()) => println!("child: logged"),
            Err(panic) => {
                let message = panic
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap_or("a non-string payload");
                println!("child: panicked: {message}");
            }
        }
    }

    /// Runs `log_event_child` with `stderr`, checks that its event returned, and
    /// returns the child's output.
    fn run_log_event_child(stderr: Stdio) -> std::process::Output {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tracing_init::tests::log_event_child",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .env_remove("OPENVMM_LOG")
            .env_remove("HVLITE_LOG")
            .stderr(stderr)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("child: logged"),
            "child exited with {}:\n{stdout}",
            output.status
        );
        output
    }

    #[test]
    fn log_event_reaches_stderr() {
        let output = run_log_event_child(Stdio::piped());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(EVENT), "stderr: {stderr}");
    }

    #[test]
    fn log_event_returns_when_stderr_has_no_reader() {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        run_log_event_child(writer.into());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn log_event_returns_when_stderr_is_full() {
        let full = std::fs::File::options()
            .write(true)
            .open("/dev/full")
            .unwrap();
        run_log_event_child(full.into());
    }
}

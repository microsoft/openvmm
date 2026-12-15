// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The time ABI verification mode for host qualification
//! (`--x-time-abi-verify`): the VM worker builds the microVM partition and
//! runs the time ABI's preflight, and the controller prints one
//! `NVX-TIME-ABI-VERIFY:` line and exits without running the guest.

use anyhow::Context;
use inspect::Inspect;
use mesh::CancelContext;
use mesh_worker::WorkerHandle;
use std::time::Duration;

/// The prefix of the verification line.
const PREFIX: &str = "NVX-TIME-ABI-VERIFY:";
/// The longest failure detail the verification line carries.
const MAX_DETAIL_LEN: usize = 400;
/// How long the controller waits for the worker's time ABI report.
const REPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// Reports the outcome of a verification-mode worker launch: prints the
/// verification line and returns the process exit status, 0 when the time
/// ABI preflight passed and 1 when it failed.
pub(crate) async fn report_time_abi_verification(
    launched: anyhow::Result<WorkerHandle>,
    hypervisor: &str,
) -> anyhow::Result<i32> {
    let mut worker = match launched {
        Ok(worker) => worker,
        Err(err) => {
            tracing::error!(error = format!("{err:#}"), "time ABI verification failed");
            println!("{}", failure_line(hypervisor, &err));
            return Ok(1);
        }
    };
    let mut inspection = inspect::InspectionBuilder::new("time-abi")
        .depth(Some(1))
        .inspect(inspect::adhoc(|req| worker.inspect(req)));
    let _ = CancelContext::new()
        .with_timeout(REPORT_TIMEOUT)
        .until_cancelled(inspection.resolve())
        .await;
    let report = inspection.results();
    let line = success_line(hypervisor, &report)?;
    worker.stop();
    worker
        .join()
        .await
        .context("VM worker failed after time ABI verification")?;
    println!("{line}");
    Ok(0)
}

/// Returns the string value of `name` in the worker's `time-abi` inspect
/// node.
fn report_field(node: &inspect::Node, name: &str) -> anyhow::Result<String> {
    let inspect::Node::Dir(entries) = node else {
        anyhow::bail!("the VM worker returned no time ABI report: {node:?}");
    };
    let entry = entries
        .iter()
        .find(|entry| entry.name == name)
        .with_context(|| format!("the time ABI report lacks '{name}'"))?;
    match &entry.node {
        inspect::Node::Value(value) => Ok(match &value.kind {
            inspect::ValueKind::String(text) => text.clone(),
            _ => value.to_string(),
        }),
        node => anyhow::bail!("the time ABI report field '{name}' is {node:?}"),
    }
}

/// Formats the line of a passed verification from the worker's `time-abi`
/// inspect node: the time ABI's mode, which is reference time, the CPU
/// profile, and the rates.
fn success_line(hypervisor: &str, node: &inspect::Node) -> anyhow::Result<String> {
    let field = |name: &str| report_field(node, name);
    let mode = field("mode")?;
    anyhow::ensure!(
        mode == "reference-time",
        "the time ABI report has an unknown mode '{mode}'"
    );
    Ok(format!(
        "{PREFIX} v=1 status=ok backend={hypervisor} mode=reference-time cpu_profile={} tsc_hz={} lapic_hz={}",
        field("cpu_profile")?,
        field("tsc_hz")?,
        field("apic_hz")?,
    ))
}

/// Formats the line of a failed verification: the stable time ABI code in
/// the error chain, or `none`, and the escaped error chain.
fn failure_line(hypervisor: &str, err: &anyhow::Error) -> String {
    let detail = format!("{err:#}");
    let code = stable_code(&detail).unwrap_or("none");
    let mut escaped = String::new();
    for c in detail.chars() {
        if escaped.len() >= MAX_DETAIL_LEN {
            escaped.push_str("...");
            break;
        }
        match c {
            '"' | '\\' => {
                escaped.push('\\');
                escaped.push(c);
            }
            c if c.is_control() => escaped.push(' '),
            c => escaped.push(c),
        }
    }
    format!("{PREFIX} v=1 status=fail backend={hypervisor} code={code} detail=\"{escaped}\"")
}

/// Formats the process's fatal-error message. A failure with a stable code,
/// such as a time ABI failure or a port forward that cannot bind, leads with
/// its code wherever the error chain carries it, so callers can match the
/// start of the message.
pub(crate) fn fatal_error_message(err: &anyhow::Error) -> String {
    let chain = format!("{err:#}");
    match stable_code(&chain) {
        Some(code) if !chain.starts_with(&format!("[{code}]")) => {
            format!("fatal error: [{code}] {err:?}")
        }
        _ => format!("fatal error: {err:?}"),
    }
}

/// Returns the first bracketed stable code, such as `E_REFTIME_UNSUPPORTED`
/// or `E_PORT_FORWARD_BIND`, in an error chain.
fn stable_code(detail: &str) -> Option<&str> {
    let mut rest = detail;
    while let Some(start) = rest.find("[E_") {
        let candidate = &rest[start + 1..];
        if let Some(end) = candidate.find(']') {
            let code = &candidate[..end];
            if code
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                return Some(code);
            }
        }
        rest = candidate;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, value: impl Into<inspect::Value>) -> inspect::Entry {
        inspect::Entry {
            name: name.to_owned(),
            node: inspect::Node::Value(value.into()),
            sensitivity: Default::default(),
        }
    }

    #[test]
    fn success_line_reports_the_preflight() {
        let node = inspect::Node::Dir(vec![
            entry("mode", "reference-time".to_owned()),
            entry("hypervisor", "kvm".to_owned()),
            entry("cpu_profile", "amd.genoa.v1".to_owned()),
            entry("tsc_hz", 2_596_151_000_u64),
            entry("lineage_tsc_hz", 2_596_151_000_u64),
            entry("apic_hz", 1_000_000_000_u64),
        ]);
        assert_eq!(
            success_line("kvm", &node).unwrap(),
            "NVX-TIME-ABI-VERIFY: v=1 status=ok backend=kvm mode=reference-time cpu_profile=amd.genoa.v1 tsc_hz=2596151000 lapic_hz=1000000000"
        );
        let inspect::Node::Dir(mut entries) = node else {
            unreachable!()
        };
        entries.retain(|entry| entry.name != "apic_hz");
        let err = success_line("kvm", &inspect::Node::Dir(entries)).unwrap_err();
        assert!(err.to_string().contains("'apic_hz'"), "{err}");
        assert!(success_line("kvm", &inspect::Node::Unevaluated).is_err());
        // The raw-TSC mode's report is no longer one.
        for mode in ["raw-tsc", "other"] {
            let unknown = inspect::Node::Dir(vec![entry("mode", mode.to_owned())]);
            let err = success_line("kvm", &unknown).unwrap_err();
            assert!(err.to_string().contains(&format!("'{mode}'")), "{err}");
        }
        let modeless = inspect::Node::Dir(vec![entry("tsc_hz", 1_u64)]);
        let err = success_line("kvm", &modeless).unwrap_err();
        assert!(err.to_string().contains("'mode'"), "{err}");
    }

    #[test]
    fn failure_line_carries_the_code_and_escaped_detail() {
        let err = anyhow::anyhow!("[E_REFTIME_UNSUPPORTED] no \"reference\"\ntime")
            .context("failed to launch vm worker");
        assert_eq!(
            failure_line("kvm", &err),
            "NVX-TIME-ABI-VERIFY: v=1 status=fail backend=kvm code=E_REFTIME_UNSUPPORTED detail=\"failed to launch vm worker: [E_REFTIME_UNSUPPORTED] no \\\"reference\\\" time\""
        );
        let err = anyhow::anyhow!("kvm device unavailable [E_lower] x");
        assert!(failure_line("kvm", &err).contains(" code=none "));
        let long = anyhow::anyhow!("{}", "x".repeat(1000));
        assert!(failure_line("kvm", &long).ends_with("...\""));
    }

    #[test]
    fn fatal_error_message_leads_with_the_time_abi_code() {
        // `{err:?}` appends a backtrace when RUST_BACKTRACE or
        // RUST_LIB_BACKTRACE enables capture, so compare whole messages with
        // the same rendering and leading lines with literals.
        let err = anyhow::anyhow!("[E_REFTIME_CLOCK_UNSTABLE] no stable clock")
            .context("failed to create the partition")
            .context("failed to launch vm worker");
        let message = fatal_error_message(&err);
        assert_eq!(
            message,
            format!("fatal error: [E_REFTIME_CLOCK_UNSTABLE] {err:?}")
        );
        assert_eq!(
            message.lines().next(),
            Some("fatal error: [E_REFTIME_CLOCK_UNSTABLE] failed to launch vm worker")
        );

        let err = anyhow::anyhow!("[E_TEST_HOOK] unknown hook");
        let message = fatal_error_message(&err);
        assert_eq!(message, format!("fatal error: {err:?}"));
        assert_eq!(
            message.lines().next(),
            Some("fatal error: [E_TEST_HOOK] unknown hook")
        );

        let err = anyhow::anyhow!("no code here");
        let message = fatal_error_message(&err);
        assert_eq!(message, format!("fatal error: {err:?}"));
        assert_eq!(message.lines().next(), Some("fatal error: no code here"));
    }

    #[test]
    fn fatal_error_message_leads_with_the_code_of_a_port_forward_that_cannot_bind() {
        // The resolver of the VM's NIC fails the launch of the VM worker, as
        // at a restore that installs a new network policy.
        let err = anyhow::anyhow!(
            "[E_PORT_FORWARD_BIND] failed to create socket for port forward (Tcp 127.0.0.1:18080)"
        )
        .context("failed to resolve the network endpoint")
        .context("failed to launch vm worker");
        let message = fatal_error_message(&err);
        assert_eq!(
            message,
            format!("fatal error: [E_PORT_FORWARD_BIND] {err:?}")
        );
        assert_eq!(
            message.lines().next(),
            Some("fatal error: [E_PORT_FORWARD_BIND] failed to launch vm worker")
        );
    }
}

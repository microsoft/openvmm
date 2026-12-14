// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The NVX time ABI.
//!
//! The guest-visible time contract of the microVM: a minimal Hyper-V
//! frequency identity, the identity MSRs, the TSC rate policy, downtime
//! selection, the time samples that pair host UTC with the guest TSC and
//! publish the host's clock correction, and the backend primitives that
//! snapshot restore needs. A host, backend, or snapshot that cannot meet the
//! contract fails with a stable [`TimeAbiCode`], and nothing falls back to
//! another behavior.
//!
//! The time ABI has two modes ([`TimeAbiConfig`]): the raw-TSC mode, in which
//! the guest's only clock is the raw invariant TSC, and the reference-time
//! mode ([`reftime`]), in which it is the hypervisor's Hyper-V reference TSC
//! page.

#[cfg(guest_arch = "x86_64")]
pub mod backend;
pub mod downtime;
pub mod host;
#[cfg(guest_arch = "x86_64")]
pub mod identity;
#[cfg(guest_arch = "x86_64")]
pub mod msr;
#[cfg(guest_arch = "x86_64")]
pub mod publish;
pub mod rate;
#[cfg(guest_arch = "x86_64")]
pub mod reftime;
pub mod tsc;

#[cfg(guest_arch = "x86_64")]
pub use backend::BackendPreflight;
#[cfg(guest_arch = "x86_64")]
pub use backend::IdentityMsrRoute;
#[cfg(guest_arch = "x86_64")]
pub use backend::MAX_ANCHOR_PAIRING_NS;
#[cfg(guest_arch = "x86_64")]
pub use backend::NegotiatedRates;
#[cfg(guest_arch = "x86_64")]
pub use backend::TimeAbiBackend;
#[cfg(guest_arch = "x86_64")]
pub use backend::TscAnchor;
#[cfg(guest_arch = "x86_64")]
pub use backend::TscSetReport;
#[cfg(guest_arch = "x86_64")]
pub use backend::TscSyncMethod;
#[cfg(guest_arch = "x86_64")]
pub use backend::negotiate_rates;
#[cfg(guest_arch = "x86_64")]
pub use backend::tsc_restart;
pub use downtime::CaptureTimeRecord;
pub use downtime::Downtime;
pub use downtime::DowntimeSource;
pub use host::HostClockKind;
pub use host::HostIdentity;
pub use host::HostTimeSample;
#[cfg(guest_arch = "x86_64")]
pub use msr::TimeAbiMsrs;
pub use rate::RateCheck;

use mesh_protobuf::Protobuf;
use std::fmt;
use std::time::Duration;

/// The time ABI version this OpenVMM implements.
pub const TIME_ABI_VERSION: u32 = 1;

macro_rules! time_abi_codes {
    ($($(#[doc = $doc:literal])* $variant:ident => $name:literal,)*) => {
        /// A stable failure code of the time ABI.
        ///
        /// The spelling returned by [`TimeAbiCode::as_str`] is part of the
        /// ABI: tests and orchestrators match it.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum TimeAbiCode {
            $($(#[doc = $doc])* $variant,)*
        }

        impl TimeAbiCode {
            /// Every code, in declaration order.
            pub const ALL: &[TimeAbiCode] = &[$(TimeAbiCode::$variant,)*];

            /// Returns the stable name of the code, for example
            /// `E_TSC_RATE_TOLERANCE`.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(TimeAbiCode::$variant => $name,)*
                }
            }

            /// Returns the code with the stable name `name`, if any.
            pub fn from_name(name: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|code| code.as_str() == name)
            }
        }
    };
}

time_abi_codes! {
    /// The manifest version is not the supported one.
    SnapshotVersion => "E_SNAPSHOT_VERSION",
    /// The time contract is missing or malformed.
    ManifestTime => "E_MANIFEST_TIME",
    /// The snapshot was taken on another backend.
    BackendMismatch => "E_BACKEND_MISMATCH",
    /// The CPU profile is not pinned in this OpenVMM.
    ProfileUnknown => "E_PROFILE_UNKNOWN",
    /// A CPU profile or effective-CPUID digest does not verify.
    ProfileDigest => "E_PROFILE_DIGEST",
    /// `--cpu-profile auto` maps the host to no profile.
    ProfileHostUnknown => "E_PROFILE_HOST_UNKNOWN",
    /// The CPU profile violates the CPU time bits.
    ProfileTimeBits => "E_PROFILE_TIME_BITS",
    /// The host CPU generation is not in the profile.
    CpuGeneration => "E_CPU_GENERATION",
    /// The backend lacks a feature, limit, or value of the profile.
    ProfileUnsupported => "E_PROFILE_UNSUPPORTED",
    /// The recomputed effective CPUID differs from the recorded one.
    CpuSurface => "E_CPU_SURFACE",
    /// The hypervisor presents a non-zero CPUID entry outside the profile's
    /// tables, which would expose a host feature in a reserved entry.
    CpuUnlisted => "E_CPU_UNLISTED",
    /// The backend cannot deliver the identity CPUID or MSRs.
    IdentityRouting => "E_IDENTITY_ROUTING",
    /// The backend lacks the synchronized TSC set.
    TscSyncUnsupported => "E_TSC_SYNC_UNSUPPORTED",
    /// The guest TSC would be scaled.
    TscScalingActive => "E_TSC_SCALING_ACTIVE",
    /// The backend cannot report its native TSC rate.
    TscRateUnavailable => "E_TSC_RATE_UNAVAILABLE",
    /// A TSC rate is outside the plausible range.
    TscRateImplausible => "E_TSC_RATE_IMPLAUSIBLE",
    /// The destination TSC rate is outside the tolerance.
    TscRateTolerance => "E_TSC_RATE_TOLERANCE",
    /// The backend cannot report its LAPIC timer rate.
    LapicRateUnavailable => "E_LAPIC_RATE_UNAVAILABLE",
    /// The LAPIC timer rate is not the backend constant or the saved rate.
    LapicRateMismatch => "E_LAPIC_RATE_MISMATCH",
    /// The host identity, boot identity, or clocks are unavailable.
    HostIdentity => "E_HOST_IDENTITY",
    /// The downtime is negative.
    DowntimeNegative => "E_DOWNTIME_NEGATIVE",
    /// The downtime exceeds the maximum.
    DowntimeExcessive => "E_DOWNTIME_EXCESSIVE",
    /// The capture anchor is unavailable or not paired closely enough.
    TscAnchor => "E_TSC_ANCHOR",
    /// The restore TSC target exceeds 64 bits.
    TscTargetOverflow => "E_TSC_TARGET_OVERFLOW",
    /// A VP does not hold the synchronized TSC value.
    TscSyncReadback => "E_TSC_SYNC_READBACK",
    /// A VP was instantiated after the synchronized TSC set.
    VpLateCreation => "E_VP_LATE_CREATION",
    /// A periodic LAPIC timer is armed.
    LapicPeriodic => "E_LAPIC_PERIODIC",
    /// TSC-deadline LAPIC timer mode or state is present.
    LapicTscDeadline => "E_LAPIC_TSC_DEADLINE",
    /// PIT channel 0 is counting in a periodic mode.
    PitActive => "E_PIT_ACTIVE",
    /// The generation counter would overflow.
    GenerationExhausted => "E_GENERATION_EXHAUSTED",
    /// A clock token is present in the kernel command line.
    CmdlineClockToken => "E_CMDLINE_CLOCK_TOKEN",
    /// A test hook is malformed or unknown.
    TestHook => "E_TEST_HOOK",
    /// The backend cannot build a reference-time partition, or the worker
    /// cannot yet do what was asked of one.
    ReftimeUnsupported => "E_REFTIME_UNSUPPORTED",
    /// The hypervisor presents identity leaves other than the reference-time
    /// profile's.
    ReftimeIdentity => "E_REFTIME_IDENTITY",
    /// The hypervisor does not keep a stable reference time.
    ReftimeClockUnstable => "E_REFTIME_CLOCK_UNSTABLE",
    /// The backend cannot read or set the partition's reference time at a
    /// capture, a restore, or a rollback.
    ReftimeSet => "E_REFTIME_SET",
}

impl fmt::Display for TimeAbiCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A time ABI failure.
///
/// It displays as `[E_CODE] message`, so the code survives conversion to a
/// string across the worker boundary and error wrapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeAbiError {
    /// The stable code.
    pub code: TimeAbiCode,
    /// A human-readable description with the relevant values.
    pub message: String,
}

impl TimeAbiError {
    /// Returns a new error.
    pub fn new(code: TimeAbiCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for TimeAbiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for TimeAbiError {}

impl From<cpu_profile::ProfileError> for TimeAbiError {
    /// Keeps the code: every CPU profile code is a time ABI code.
    fn from(error: cpu_profile::ProfileError) -> Self {
        let code = TimeAbiCode::from_name(error.code.as_str())
            .expect("every CPU profile code is a time ABI code");
        Self::new(code, error.message)
    }
}

/// The rates the guest reads from MSRs `0x40000022` and `0x40000023`.
///
/// They are declared once per VM process: a cold boot declares the native TSC
/// rate and a restore declares the snapshot's rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Protobuf)]
#[mesh(package = "virt.time_abi")]
pub struct DeclaredRates {
    /// The declared TSC rate `F`, in Hz.
    #[mesh(1)]
    pub tsc_hz: u64,
    /// The LAPIC timer rate `L`, in Hz.
    #[mesh(2)]
    pub apic_hz: u64,
}

impl DeclaredRates {
    /// Returns validated rates: a plausible TSC rate and a LAPIC rate that is
    /// one of the backend constants.
    pub fn new(tsc_hz: u64, apic_hz: u64) -> Result<Self, TimeAbiError> {
        rate::check_plausible_tsc_hz(tsc_hz)?;
        if apic_hz != rate::LAPIC_HZ_KVM && apic_hz != rate::LAPIC_HZ_HYPERV {
            return Err(TimeAbiError::new(
                TimeAbiCode::LapicRateMismatch,
                format!("LAPIC timer rate {apic_hz} Hz is not a backend constant"),
            ));
        }
        Ok(Self { tsc_hz, apic_hz })
    }
}

/// Test hooks selected with the hidden `--x-time-abi-test-hook` option.
///
/// Every active hook is logged and sets the `TEST_HOOKS` flag in the restore
/// packet and in every time sample.
#[derive(Debug, Clone, Default, PartialEq, Eq, Protobuf)]
#[mesh(package = "virt.time_abi")]
pub struct TimeAbiTestHooks {
    /// Select the UTC downtime source even on the same host boot.
    #[mesh(1)]
    pub force_utc_downtime: bool,
    /// Treat the destination boot identity as different.
    #[mesh(2)]
    pub boot_id_mismatch: bool,
    /// Perturb the measured destination TSC rate by this many ppm.
    #[mesh(3)]
    pub dest_rate_offset_ppm: i32,
    /// Add this many seconds to the measured downtime.
    #[mesh(4)]
    pub downtime_add_s: u64,
    /// Add this many milliseconds to every destination UTC reading.
    #[mesh(5)]
    pub utc_offset_ms: i64,
    /// Delay the handling of time-sample selections by this many
    /// microseconds.
    #[mesh(6)]
    pub sample_delay_us: u32,
    /// On a cold boot with `--cpu-profile auto`, treat the host CPU as one
    /// that no pinned CPU profile serves, so that `auto` falls back to a host
    /// profile on a host that a pinned profile serves.
    #[mesh(7)]
    pub host_cpu_unknown: bool,
    /// Publish host UTC as running this many ppm faster than it does, from
    /// the VM process's first time sample on, with the correction to match.
    #[mesh(8)]
    pub host_rate_offset_ppm: i32,
    /// At a restore in the reference-time mode, invalidate the reference TSC
    /// page as reference time restarts, so that the restored guest's next
    /// clock read finds it invalid for good: MSHV and WHP invalidate the page
    /// when VP 0's TSC is written while partition time runs, and KVM stops
    /// maintaining the page, whose sequence number in guest RAM becomes 0, as
    /// KVM does when it marks the page broken.
    #[mesh(9)]
    pub invalidate_reference_page: bool,
}

/// The largest accepted `dest-rate-offset-ppm` magnitude.
pub const MAX_HOOK_RATE_OFFSET_PPM: i32 = 10_000;
/// The largest accepted `host-rate-offset-ppm` magnitude.
pub const MAX_HOOK_HOST_RATE_OFFSET_PPM: i32 = 10_000;
/// The largest accepted `downtime-add-s` value: ten years.
pub const MAX_HOOK_DOWNTIME_ADD_S: u64 = 10 * 365 * 24 * 60 * 60;
/// The largest accepted `utc-offset-ms` magnitude: ten years.
pub const MAX_HOOK_UTC_OFFSET_MS: i64 = 10 * 365 * 24 * 60 * 60 * 1000;
/// The largest accepted `sample-delay-us` value.
pub const MAX_HOOK_SAMPLE_DELAY_US: u32 = 100_000;

impl TimeAbiTestHooks {
    /// Parses hook values such as `force-utc-downtime` or
    /// `dest-rate-offset-ppm=-200`. A hook may appear at most once.
    pub fn parse<S: AsRef<str>>(values: &[S]) -> Result<Self, TimeAbiError> {
        fn invalid(value: &str, reason: &str) -> TimeAbiError {
            TimeAbiError::new(
                TimeAbiCode::TestHook,
                format!("invalid time ABI test hook '{value}': {reason}"),
            )
        }

        fn number<T: std::str::FromStr + PartialOrd>(
            value: &str,
            argument: Option<&str>,
            min: T,
            max: T,
        ) -> Result<T, TimeAbiError> {
            let argument = argument.ok_or_else(|| invalid(value, "missing value"))?;
            let parsed: T = argument
                .parse()
                .map_err(|_| invalid(value, "malformed number"))?;
            if parsed < min || parsed > max {
                return Err(invalid(value, "value out of range"));
            }
            Ok(parsed)
        }

        let mut hooks = Self::default();
        let mut seen = Vec::new();
        for value in values {
            let value = value.as_ref();
            let (name, argument) = match value.split_once('=') {
                Some((name, argument)) => (name, Some(argument)),
                None => (value, None),
            };
            if seen.contains(&name) {
                return Err(invalid(value, "repeated hook"));
            }
            seen.push(name);
            match name {
                "force-utc-downtime"
                | "boot-id-mismatch"
                | "host-cpu-unknown"
                | "invalidate-reference-page"
                    if argument.is_some() =>
                {
                    return Err(invalid(value, "the hook takes no value"));
                }
                "force-utc-downtime" => hooks.force_utc_downtime = true,
                "boot-id-mismatch" => hooks.boot_id_mismatch = true,
                "host-cpu-unknown" => hooks.host_cpu_unknown = true,
                "invalidate-reference-page" => hooks.invalidate_reference_page = true,
                "dest-rate-offset-ppm" => {
                    hooks.dest_rate_offset_ppm = number(
                        value,
                        argument,
                        -MAX_HOOK_RATE_OFFSET_PPM,
                        MAX_HOOK_RATE_OFFSET_PPM,
                    )?;
                }
                "host-rate-offset-ppm" => {
                    hooks.host_rate_offset_ppm = number(
                        value,
                        argument,
                        -MAX_HOOK_HOST_RATE_OFFSET_PPM,
                        MAX_HOOK_HOST_RATE_OFFSET_PPM,
                    )?;
                }
                "downtime-add-s" => {
                    hooks.downtime_add_s = number(value, argument, 0, MAX_HOOK_DOWNTIME_ADD_S)?;
                }
                "utc-offset-ms" => {
                    hooks.utc_offset_ms = number(
                        value,
                        argument,
                        -MAX_HOOK_UTC_OFFSET_MS,
                        MAX_HOOK_UTC_OFFSET_MS,
                    )?;
                }
                "sample-delay-us" => {
                    hooks.sample_delay_us = number(value, argument, 0, MAX_HOOK_SAMPLE_DELAY_US)?;
                }
                _ => return Err(invalid(value, "unknown hook")),
            }
        }
        Ok(hooks)
    }

    /// Returns whether any hook alters time ABI behavior.
    pub fn active(&self) -> bool {
        *self != Self::default()
    }
}

/// Kernel parameters that configure guest clocks and that the time ABI
/// forbids.
pub const CLOCK_TOKENS: [&str; 2] = ["tsc_early_khz", "lapic_timer_hz"];

/// Rejects a kernel command line that sets a [`CLOCK_TOKENS`] parameter
/// (`E_CMDLINE_CLOCK_TOKEN`).
///
/// It follows the kernel's parsing of the line's bytes, by `parse_args` and
/// `next_arg`: parameters are separated by unquoted whitespace, `-` and `_`
/// are equivalent in names, a parameter may be quoted as a whole, and
/// parsing stops at the `--` delimiter, after which arguments belong to
/// init. Whitespace is every byte that the kernel's `isspace` accepts: the
/// tab, newline, vertical tab, form feed, carriage return, space, and 0xa0,
/// Latin-1's no-break space, which is also a byte of the UTF-8 encoding of
/// many characters, such as the last of `à` (C3 A0), so the kernel can
/// split the line inside a character.
pub fn check_command_line_clock_tokens(cmdline: &str) -> Result<(), TimeAbiError> {
    /// Returns whether the kernel's `isspace` (`lib/ctype.c`) takes `byte`
    /// for whitespace.
    fn is_space(byte: u8) -> bool {
        matches!(byte, b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ' | 0xa0)
    }

    fn normalized(name: &[u8]) -> impl Iterator<Item = u8> + '_ {
        name.iter().map(|&b| if b == b'-' { b'_' } else { b })
    }

    let cmdline = cmdline.as_bytes();
    let mut tokens = Vec::new();
    let mut start = None;
    let mut in_quote = false;
    for (offset, &byte) in cmdline.iter().enumerate() {
        if byte == b'"' {
            in_quote = !in_quote;
        }
        if is_space(byte) && !in_quote {
            if let Some(start) = start.take() {
                tokens.push(&cmdline[start..offset]);
            }
        } else if start.is_none() {
            start = Some(offset);
        }
    }
    if let Some(start) = start {
        tokens.push(&cmdline[start..]);
    }

    for token in tokens {
        let unquoted = token
            .strip_prefix(b"\"")
            .map_or(token, |rest| rest.strip_suffix(b"\"").unwrap_or(rest));
        if unquoted == b"--" {
            break;
        }
        let name = unquoted
            .iter()
            .position(|&b| b == b'=')
            .map_or(unquoted, |equals| &unquoted[..equals]);
        if CLOCK_TOKENS
            .iter()
            .any(|clock| normalized(name).eq(normalized(clock.as_bytes())))
        {
            // A split at 0xa0 can end the token inside a character.
            return Err(TimeAbiError::new(
                TimeAbiCode::CmdlineClockToken,
                format!(
                    "kernel command line sets the clock parameter '{}'",
                    String::from_utf8_lossy(token)
                ),
            ));
        }
    }
    Ok(())
}

/// Time ABI configuration of a partition, set in
/// [`ProtoPartitionConfig::time_abi`](crate::ProtoPartitionConfig::time_abi).
///
/// A partition has it exactly when it has a
/// [`CpuProfileConfig`](crate::cpu_profile::CpuProfileConfig), whose
/// effective CPUID carries the mode's identity leaves.
#[cfg(guest_arch = "x86_64")]
#[derive(Debug, Clone)]
pub enum TimeAbiConfig {
    /// The raw-TSC mode: the guest's clock is the raw invariant TSC, behind
    /// an identity that OpenVMM serves itself
    /// ([`identity::hypervisor_cpuid_leaves`]).
    ///
    /// The partition has no
    /// [`hv_config`](crate::ProtoPartitionConfig::hv_config). A backend that
    /// receives it must remove every hypervisor-range leaf of its own, route
    /// the identity MSR range to `msrs`, derive its partition capabilities
    /// through [`identity::capabilities_cpuid`], and implement
    /// [`TimeAbiBackend`].
    RawTsc {
        /// The identity MSR handler, shared with the worker's `time-abi`
        /// state unit.
        msrs: std::sync::Arc<TimeAbiMsrs>,
    },
    /// The reference-time mode: the guest's clock is the hypervisor's
    /// reference TSC page, under the profile of [`reftime`], whose identity
    /// leaves ([`reftime::hypervisor_cpuid_leaves`]) the effective CPUID
    /// carries.
    ///
    /// The partition has an
    /// [`hv_config`](crate::ProtoPartitionConfig::hv_config). A backend that
    /// receives it must grant the guest exactly [`reftime::PRIVILEGES`],
    /// present the effective CPUID's identity leaves in place of its own,
    /// serve no identity MSR itself, derive its partition capabilities from
    /// the effective CPUID, so that `hv1` and `hv1_reference_tsc_page` are
    /// true, and implement [`reftime::ReferenceTimeBackend`]. A backend
    /// that cannot fails with `E_REFTIME_UNSUPPORTED`.
    ReferenceTime,
}

/// Returns the microseconds from `start` to `end`, two readings of the
/// [`Instant::elapsed`](std::time::Instant::elapsed) of one instant, `end`
/// read last, which a time ABI operation logs as the length of one of its
/// phases.
///
/// A faulty host can step its monotonic clock back between the readings, far
/// enough that `end` is the smaller one: the phase then lasts 0, rather than
/// panic and abort the operation over its log.
pub fn phase_us(start: Duration, end: Duration) -> u64 {
    end.saturating_sub(start).as_micros() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_errors_keep_their_codes() {
        for code in cpu_profile::ProfileErrorCode::ALL {
            let error = TimeAbiError::from(cpu_profile::ProfileError::new(code, "message"));
            assert_eq!(error.code.as_str(), code.as_str());
            assert_eq!(error.message, "message");
        }
    }

    #[test]
    fn codes_keep_their_names_and_order() {
        let names: Vec<_> = TimeAbiCode::ALL.iter().map(|code| code.as_str()).collect();
        assert_eq!(
            names,
            [
                "E_SNAPSHOT_VERSION",
                "E_MANIFEST_TIME",
                "E_BACKEND_MISMATCH",
                "E_PROFILE_UNKNOWN",
                "E_PROFILE_DIGEST",
                "E_PROFILE_HOST_UNKNOWN",
                "E_PROFILE_TIME_BITS",
                "E_CPU_GENERATION",
                "E_PROFILE_UNSUPPORTED",
                "E_CPU_SURFACE",
                "E_CPU_UNLISTED",
                "E_IDENTITY_ROUTING",
                "E_TSC_SYNC_UNSUPPORTED",
                "E_TSC_SCALING_ACTIVE",
                "E_TSC_RATE_UNAVAILABLE",
                "E_TSC_RATE_IMPLAUSIBLE",
                "E_TSC_RATE_TOLERANCE",
                "E_LAPIC_RATE_UNAVAILABLE",
                "E_LAPIC_RATE_MISMATCH",
                "E_HOST_IDENTITY",
                "E_DOWNTIME_NEGATIVE",
                "E_DOWNTIME_EXCESSIVE",
                "E_TSC_ANCHOR",
                "E_TSC_TARGET_OVERFLOW",
                "E_TSC_SYNC_READBACK",
                "E_VP_LATE_CREATION",
                "E_LAPIC_PERIODIC",
                "E_LAPIC_TSC_DEADLINE",
                "E_PIT_ACTIVE",
                "E_GENERATION_EXHAUSTED",
                "E_CMDLINE_CLOCK_TOKEN",
                "E_TEST_HOOK",
                "E_REFTIME_UNSUPPORTED",
                "E_REFTIME_IDENTITY",
                "E_REFTIME_CLOCK_UNSTABLE",
                "E_REFTIME_SET",
            ]
        );
    }

    #[test]
    fn codes_parse_from_their_names() {
        for &code in TimeAbiCode::ALL {
            assert_eq!(TimeAbiCode::from_name(code.as_str()), Some(code));
        }
        assert_eq!(TimeAbiCode::from_name("E_NOT_A_CODE"), None);
        assert_eq!(TimeAbiCode::from_name("e_test_hook"), None);
    }

    #[test]
    fn error_display_leads_with_the_code() {
        let error = TimeAbiError::new(TimeAbiCode::TscRateTolerance, "rate too far");
        assert_eq!(error.to_string(), "[E_TSC_RATE_TOLERANCE] rate too far");
        let wrapped = anyhow::Error::new(error).context("restore failed");
        assert!(format!("{wrapped:#}").contains("[E_TSC_RATE_TOLERANCE] rate too far"));
    }

    #[test]
    fn a_phase_lasts_zero_when_the_host_clock_steps_back_past_its_start() {
        let start = Duration::from_micros(1_500);
        assert_eq!(phase_us(start, Duration::from_micros(4_000)), 2_500);
        // The host's monotonic clock stepped back during the phase: to before
        // the operation started, which `elapsed` reads as 0, or to before the
        // phase started.
        assert_eq!(phase_us(start, Duration::ZERO), 0);
        assert_eq!(phase_us(start, Duration::from_micros(1_000)), 0);
    }

    #[test]
    fn declared_rates_are_validated() {
        DeclaredRates::new(2_000_000_000, rate::LAPIC_HZ_KVM).unwrap();
        DeclaredRates::new(2_000_000_000, rate::LAPIC_HZ_HYPERV).unwrap();
        assert_eq!(
            DeclaredRates::new(2_000_000_000, 100_000_000)
                .unwrap_err()
                .code,
            TimeAbiCode::LapicRateMismatch
        );
        assert_eq!(
            DeclaredRates::new(100, rate::LAPIC_HZ_KVM)
                .unwrap_err()
                .code,
            TimeAbiCode::TscRateImplausible
        );
    }

    #[test]
    fn clock_tokens_are_rejected() {
        for cmdline in [
            "console=hvc0 tsc_early_khz=2500000",
            "lapic_timer_hz=200000000 console=hvc0",
            "console=hvc0 tsc-early-khz=1",
            "console=hvc0 lapic-timer_hz",
            r#"console=hvc0 "tsc_early_khz=1""#,
            "console=hvc0\ttsc_early_khz=1\n",
        ] {
            assert_eq!(
                check_command_line_clock_tokens(cmdline).unwrap_err().code,
                TimeAbiCode::CmdlineClockToken,
                "{cmdline}"
            );
        }
    }

    #[test]
    fn clock_token_check_follows_kernel_parsing() {
        for cmdline in [
            "",
            "console=hvc0 clocksource=tsc",
            "console=hvc0 -- tsc_early_khz=1",
            r#"console=hvc0 "--" lapic_timer_hz=1"#,
            r#"console=hvc0 note="tsc_early_khz=1 lapic_timer_hz=1""#,
            "xtsc_early_khz=1 tsc_early_khzx=1",
        ] {
            check_command_line_clock_tokens(cmdline).unwrap();
        }
    }

    /// The kernel's `isspace` (`lib/ctype.c`) also takes the vertical tab
    /// and the byte 0xa0, which ends the UTF-8 encoding of characters such as
    /// U+00A0 (C2 A0), U+00E0 (`à`, C3 A0), U+0120 (C4 A0), and U+2020 (`†`,
    /// E2 80 A0), for whitespace, so the kernel finds a clock parameter after
    /// either (microsoft/nvx#1145).
    #[test]
    fn clock_tokens_after_kernel_whitespace_are_rejected() {
        for cmdline in [
            "console=hvc0\u{b}tsc_early_khz=1000000",
            "console=hvc0\u{a0}lapic_timer_hz=1",
            "console=hvc0\u{e0}lapic_timer_hz=1",
            "console=hvc0\u{120}tsc-early-khz",
            "console=hvc0\u{2020}\"tsc_early_khz=1\"",
        ] {
            assert_eq!(
                check_command_line_clock_tokens(cmdline).unwrap_err().code,
                TimeAbiCode::CmdlineClockToken,
                "{cmdline:?}"
            );
        }
        // The kernel reads no clock parameter in quotes, after `--`, glued
        // to the byte that follows 0xa0 inside a character, such as the 0x80
        // of U+2800 (E2 A0 80), or after a character without 0xa0, such as
        // U+00E9 (`é`, C3 A9).
        for cmdline in [
            "note=\"a\u{b}tsc_early_khz=1\"",
            "console=hvc0\u{b}--\u{b}tsc_early_khz=1",
            "console=hvc0\u{2800}tsc_early_khz=1",
            "console=hvc0\u{e9}tsc_early_khz=1",
        ] {
            check_command_line_clock_tokens(cmdline).unwrap();
        }
        // The message quotes the parameter even where a split ends it inside
        // a character.
        assert_eq!(
            check_command_line_clock_tokens("x\u{e0}tsc_early_khz=1\u{e0}x")
                .unwrap_err()
                .message,
            "kernel command line sets the clock parameter 'tsc_early_khz=1\u{fffd}'"
        );
    }

    /// A transcription of the C code with which Linux 6.18 finds the
    /// parameters of its command line, for the tests: `isspace` of
    /// `include/linux/ctype.h`, which reads the `_S` class of the `_ctype`
    /// table of `lib/ctype.c`; `skip_spaces` of `lib/string_helpers.c`;
    /// `next_arg` of `lib/cmdline.c`; the loop of `parse_args` and `parameq`
    /// of `kernel/params.c`; and `do_early_param` of `init/main.c`, which
    /// matches each parameter's name with those of the `early_param`
    /// handlers, such as `tsc_early_khz`'s, as the time ABI matches it with
    /// every clock token.
    mod kernel {
        use super::CLOCK_TOKENS;

        /// Returns whether `c` is in the `_S` class: bytes 9 to 13, 32, and
        /// 160.
        fn isspace(c: u8) -> bool {
            [9, 10, 11, 12, 13, 32, 160].contains(&c)
        }

        /// Returns where the first byte at or after `index` in `buffer`, a
        /// NUL-terminated string, that is not whitespace is.
        fn skip_spaces(buffer: &[u8], mut index: usize) -> usize {
            while isspace(buffer[index]) {
                index += 1;
            }
            index
        }

        /// Splits the parameter that starts at `args` off `buffer`, a
        /// NUL-terminated command line, in place: returns where the next
        /// parameter starts, where the parameter's NUL-terminated name
        /// starts, and whether it has a value.
        fn next_arg(buffer: &mut [u8], mut args: usize) -> (usize, usize, bool) {
            let mut equals = 0;
            let mut in_quote = false;
            let mut quoted = false;

            if buffer[args] == b'"' {
                args += 1;
                in_quote = true;
                quoted = true;
            }

            let mut i = 0;
            while buffer[args + i] != 0 {
                if isspace(buffer[args + i]) && !in_quote {
                    break;
                }
                if equals == 0 && buffer[args + i] == b'=' {
                    equals = i;
                }
                if buffer[args + i] == b'"' {
                    in_quote = !in_quote;
                }
                i += 1;
            }

            let has_value = equals != 0;
            if has_value {
                buffer[args + equals] = 0;
                // Don't include quotes in value.
                if buffer[args + equals + 1] == b'"' && buffer[args + i - 1] == b'"' {
                    buffer[args + i - 1] = 0;
                }
            }
            if quoted && i > 0 && buffer[args + i - 1] == b'"' {
                buffer[args + i - 1] = 0;
            }

            let next = if buffer[args + i] != 0 {
                buffer[args + i] = 0;
                args + i + 1
            } else {
                args + i
            };

            // Chew up trailing spaces.
            (skip_spaces(buffer, next), args, has_value)
        }

        /// Returns the names of the parameters that `parse_args` passes to
        /// their handlers, in order: up to a `--` without a value.
        fn parameter_names(cmdline: &str) -> Vec<Vec<u8>> {
            let mut buffer = cmdline.as_bytes().to_vec();
            buffer.push(0);
            let mut names = Vec::new();
            // Chew leading spaces
            let mut args = skip_spaces(&buffer, 0);
            while buffer[args] != 0 {
                let (next, param, has_value) = next_arg(&mut buffer, args);
                args = next;
                let name: Vec<u8> = buffer[param..]
                    .iter()
                    .take_while(|&&c| c != 0)
                    .copied()
                    .collect();
                // Stop at --
                if !has_value && name == b"--" {
                    break;
                }
                names.push(name);
            }
            names
        }

        /// Returns whether the names `a` and `b` match: byte for byte, with
        /// dashes and underscores alike.
        fn parameq(a: &[u8], b: &[u8]) -> bool {
            let dash2underscore = |c: u8| if c == b'-' { b'_' } else { c };
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|(&a, &b)| dash2underscore(a) == dash2underscore(b))
        }

        /// Returns whether the kernel passes a parameter named as a clock
        /// token to its handlers.
        pub(super) fn reads_clock_parameter(cmdline: &str) -> bool {
            parameter_names(cmdline).iter().any(|name| {
                CLOCK_TOKENS
                    .iter()
                    .any(|clock| parameq(name, clock.as_bytes()))
            })
        }
    }

    /// The check rejects a command line exactly when the kernel, as
    /// [`kernel`] transcribes it, reads a clock parameter in it: on every
    /// command line of up to four fragments of clock names, other text, `=`,
    /// quotes, whitespace, `--`, and characters whose UTF-8 encoding ends
    /// with 0xa0, holds it elsewhere, or lacks it; and on every line that
    /// puts a character of the Basic Multilingual Plane, or one of three
    /// beyond it, between other text and a clock parameter, or between a
    /// clock name and its value. The microVM profile refuses a command line
    /// with a NUL, which ends the kernel's reading, so none holds one.
    #[test]
    fn clock_token_check_reads_the_command_line_as_the_kernel_does() {
        const FRAGMENTS: [&str; 13] = [
            "tsc_early_khz",
            "tsc-early-khz",
            "lapic_timer_hz",
            "x",
            "=",
            "=1",
            "\"",
            " ",
            "\u{b}",
            "--",
            "\u{e0}",
            "\u{2800}",
            "\u{e9}",
        ];
        let check = |cmdline: &str| {
            let rejected = match check_command_line_clock_tokens(cmdline) {
                Ok(()) => false,
                Err(error) => {
                    assert_eq!(error.code, TimeAbiCode::CmdlineClockToken, "{cmdline:?}");
                    true
                }
            };
            assert_eq!(
                rejected,
                kernel::reads_clock_parameter(cmdline),
                "{cmdline:?}"
            );
            rejected
        };

        let (mut accepted, mut rejected) = (0, 0);
        let mut lines = vec![String::new()];
        for _ in 0..4 {
            lines = lines
                .iter()
                .flat_map(|line| {
                    FRAGMENTS
                        .iter()
                        .map(move |fragment| format!("{line}{fragment}"))
                })
                .collect();
            for line in &lines {
                if check(line) {
                    rejected += 1;
                } else {
                    accepted += 1;
                }
            }
        }
        assert!(accepted > 0 && rejected > 0, "{accepted} {rejected}");

        let characters = (1..=0xffff)
            .chain([0x1_0020, 0x1_0800, 0x10_ffff])
            .filter_map(char::from_u32);
        for c in characters {
            check(&format!("x{c}tsc_early_khz=1"));
            check(&format!("tsc_early_khz{c}=1"));
        }
    }

    #[test]
    fn test_hooks_parse() {
        let hooks = TimeAbiTestHooks::parse(&[
            "force-utc-downtime",
            "boot-id-mismatch",
            "dest-rate-offset-ppm=-200",
            "downtime-add-s=31536001",
            "utc-offset-ms=-5000",
            "sample-delay-us=3000",
            "host-cpu-unknown",
            "host-rate-offset-ppm=-750",
            "invalidate-reference-page",
        ])
        .unwrap();
        assert_eq!(
            hooks,
            TimeAbiTestHooks {
                force_utc_downtime: true,
                boot_id_mismatch: true,
                dest_rate_offset_ppm: -200,
                downtime_add_s: 31_536_001,
                utc_offset_ms: -5000,
                sample_delay_us: 3000,
                host_cpu_unknown: true,
                host_rate_offset_ppm: -750,
                invalidate_reference_page: true,
            }
        );
        assert!(hooks.active());
        assert!(!TimeAbiTestHooks::parse::<&str>(&[]).unwrap().active());
        // The CPU profile hook alone is a test hook too.
        let host_cpu_unknown = TimeAbiTestHooks::parse(&["host-cpu-unknown"]).unwrap();
        assert!(host_cpu_unknown.host_cpu_unknown);
        assert!(host_cpu_unknown.active());
        // So is the host rate hook.
        let host_rate = TimeAbiTestHooks::parse(&["host-rate-offset-ppm=10000"]).unwrap();
        assert_eq!(host_rate.host_rate_offset_ppm, 10_000);
        assert!(host_rate.active());
        // And the page hook.
        let invalidate = TimeAbiTestHooks::parse(&["invalidate-reference-page"]).unwrap();
        assert!(invalidate.invalidate_reference_page);
        assert!(invalidate.active());
    }

    #[test]
    fn test_hooks_reject_malformed_values() {
        for value in [
            "unknown",
            "force-utc-downtime=1",
            "host-cpu-unknown=1",
            "host-cpu-unknown=",
            "invalidate-reference-page=1",
            "dest-rate-offset-ppm",
            "dest-rate-offset-ppm=",
            "dest-rate-offset-ppm=x",
            "dest-rate-offset-ppm=10001",
            "host-rate-offset-ppm",
            "host-rate-offset-ppm=-10001",
            "downtime-add-s=-1",
            "downtime-add-s=315360001",
            "utc-offset-ms=315360000001",
            "sample-delay-us=100001",
        ] {
            assert_eq!(
                TimeAbiTestHooks::parse(&[value]).unwrap_err().code,
                TimeAbiCode::TestHook,
                "{value}"
            );
        }
        assert_eq!(
            TimeAbiTestHooks::parse(&["downtime-add-s=1", "downtime-add-s=2"])
                .unwrap_err()
                .code,
            TimeAbiCode::TestHook
        );
    }
}

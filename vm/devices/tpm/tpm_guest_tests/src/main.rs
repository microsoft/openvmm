// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! In-guest command-line probe for TPM and attestation integration tests.
//!
//! The utility sends TPM 2.0 commands through `/dev/tpmrm0` or `/dev/tpm0` on
//! Unix and TPM Base Services on Windows. Its subcommands read and verify the
//! AK certificate, submit guest input and decode an IGVM attestation report,
//! and define, write, or verify arbitrary owner-authorized NV indices.
//!
//! Petri normally copies this executable into a VM and invokes it through
//! Pipette to validate the guest-visible vTPM and OpenHCL attestation contract.
//! It can also be run manually inside a guest with `tpm_guest_tests <command>`;
//! failures and comparison mismatches produce a nonzero exit status.

mod report;
mod tpm;

use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use clap::Args;
use clap::Parser;
use clap::Subcommand;
use serde_json::Value;
use zerocopy::FromBytes;

use tpm_lib::TpmEngine;
use tpm_lib::TpmEngineHelper;
use tpm_protocol::tpm20proto::TPM20_RH_OWNER;

use report::ATTESTATION_REPORT_OFFSET;
use report::IGVM_ATTEST_REQUEST_VERSION_1;
use report::IGVM_ATTESTATION_SIGNATURE;
use report::IGVM_ATTESTATION_VERSION;
use report::IGVM_REPORT_TYPE_SNP_VM_REPORT;
use report::IGVM_REQUEST_BASE_SIZE;
use report::IGVM_REQUEST_DATA_OFFSET;
use report::IGVM_REQUEST_DATA_SIZE;
use report::IGVM_REQUEST_TYPE_AK_CERT;
use report::IgvmAttestRequestData;
use report::IgvmAttestRequestHeader;
use report::SNP_ID_KEY_DIGEST_OFFSET;
use report::SNP_ID_KEY_DIGEST_SIZE;
use tpm::Tpm;

const NV_INDEX_AK_CERT: u32 = tpm_protocol::TPM_NV_INDEX_AIK_CERT;
const NV_INDEX_ATTESTATION_REPORT: u32 = tpm_protocol::TPM_NV_INDEX_ATTESTATION_REPORT;
const NV_INDEX_GUEST_INPUT: u32 = tpm_protocol::TPM_NV_INDEX_GUEST_ATTESTATION_INPUT;

const MAX_NV_READ_SIZE: usize = 4096;
const MAX_ATTESTATION_READ_SIZE: usize = 2900;
const GUEST_INPUT_SIZE: u16 = 64;
const GUEST_INPUT_AUTH: u64 = 0;
const AK_CERT_RETRY_DELAY_MS: u64 = 1000;

#[derive(Debug, Default)]
struct Config {
    ak_cert: bool,
    ak_cert_expected: Option<Vec<u8>>,
    ak_cert_output_file: Option<PathBuf>,
    ak_cert_retry_attempts: u32,
    report: bool,
    report_output_file: Option<PathBuf>,
    user_data: Option<Vec<u8>>,
    show_runtime_claims: bool,
    nv_define: Option<NvDefineConfig>,
    nv_write: Option<NvWriteConfig>,
    nv_read: Option<NvReadConfig>,
}

#[derive(Debug)]
struct NvDefineConfig {
    index: u32,
    size: u16,
}

#[derive(Debug)]
struct NvWriteConfig {
    index: u32,
    data: Vec<u8>,
}

#[derive(Debug)]
struct NvReadConfig {
    index: u32,
    expected: Option<Vec<u8>>,
}

#[derive(Parser, Debug)]
#[command(
    name = "tpm_guest_tests",
    about = "Guest attestation TPM helper utility",
    version,
    long_about = None,
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Read the AK certificate NV index
    #[command(name = "ak_cert")]
    AkCert(AkCertArgs),
    /// Write guest input and read the attestation report
    #[command(name = "report")]
    Report(ReportArgs),
    /// Define an NV index with a given size
    #[command(name = "nv_define")]
    NvDefine(NvDefineArgs),
    /// Write data to an NV index
    #[command(name = "nv_write")]
    NvWrite(NvWriteArgs),
    /// Read data from an NV index
    #[command(name = "nv_read")]
    NvRead(NvReadArgs),
}

#[derive(Args, Debug, Default)]
struct AkCertArgs {
    /// Expected AK certificate contents (UTF-8)
    #[arg(long, value_name = "UTF8", conflicts_with = "expected_data_hex")]
    expected_data: Option<String>,

    /// Expected AK certificate contents (hex)
    #[arg(long, value_name = "HEX", conflicts_with = "expected_data")]
    expected_data_hex: Option<String>,

    /// Save the complete AK certificate NV contents, including padding
    #[arg(long, value_name = "PATH")]
    output_file: Option<PathBuf>,

    /// Retry AK certificate comparison up to COUNT times
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u32).range(1..))]
    retry: Option<u32>,
}

#[derive(Args, Debug, Default)]
struct ReportArgs {
    /// Save the complete guest attestation report NV contents
    #[arg(long, value_name = "PATH")]
    output_file: Option<PathBuf>,

    /// Guest attestation input payload (UTF-8)
    #[arg(long, value_name = "TEXT", conflicts_with = "user_data_hex")]
    user_data: Option<String>,

    /// Guest attestation input payload (hex)
    #[arg(long, value_name = "HEX", conflicts_with = "user_data")]
    user_data_hex: Option<String>,

    /// Decode and pretty-print runtime claims from attestation report
    #[arg(long)]
    show_runtime_claims: bool,
}

#[derive(Args, Debug)]
struct NvDefineArgs {
    /// NV index handle (hex, e.g. 0x1500016)
    #[arg(long, value_name = "HEX", value_parser = parse_nv_index)]
    index: u32,

    /// Size of the NV index in bytes
    #[arg(long, value_name = "BYTES")]
    size: u16,
}

#[derive(Args, Debug)]
struct NvWriteArgs {
    /// NV index handle (hex, e.g. 0x1500016)
    #[arg(long, value_name = "HEX", value_parser = parse_nv_index)]
    index: u32,

    /// Data to write (hex)
    #[arg(long, value_name = "HEX")]
    data_hex: String,
}

#[derive(Args, Debug)]
struct NvReadArgs {
    /// NV index handle (hex, e.g. 0x1500016)
    #[arg(long, value_name = "HEX", value_parser = parse_nv_index)]
    index: u32,

    /// Expected data contents (hex); if provided, verifies the read result
    #[arg(long, value_name = "HEX")]
    expected_data_hex: Option<String>,
}

fn parse_nv_index(s: &str) -> Result<u32, String> {
    let trimmed = s.trim();
    let hex = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    u32::from_str_radix(hex, 16).map_err(|e| format!("invalid NV index: {e}"))
}

fn main() {
    let cli = Cli::parse();
    let config = match config_from_cli(cli) {
        Ok(config) => config,
        Err(message) => {
            eprintln!("error: {message}");
            std::process::exit(1);
        }
    };

    if let Err(err) = run(&config) {
        eprintln!("error: {}", err);
        let mut source = err.source();
        while let Some(inner) = source {
            eprintln!("caused by: {}", inner);
            source = inner.source();
        }
        std::process::exit(1);
    }
}

fn run(config: &Config) -> Result<(), Box<dyn Error>> {
    println!("Connecting to physical TPM device…");

    let tpm = Tpm::open()?;
    let mut helper = tpm.into_engine_helper();

    if config.ak_cert {
        let data = handle_ak_cert(
            &mut helper,
            config.ak_cert_expected.as_deref(),
            config.ak_cert_retry_attempts,
        )?;
        if let Some(path) = &config.ak_cert_output_file {
            std::fs::write(path, data)?;
        }
    }

    if config.report {
        let payload = build_guest_input_payload(config.user_data.as_deref())?;
        let att_report = handle_report(&mut helper, &payload)?;
        print_snp_id_key_digest(&att_report)?;
        if let Some(path) = &config.report_output_file {
            std::fs::write(path, &att_report)?;
        }
        if config.show_runtime_claims {
            print_runtime_claims(&att_report)?;
        }
    }

    if let Some(nv_def) = &config.nv_define {
        handle_nv_define(&mut helper, nv_def.index, nv_def.size)?;
    }

    if let Some(nv_wr) = &config.nv_write {
        handle_nv_write(&mut helper, nv_wr.index, &nv_wr.data)?;
    }

    if let Some(nv_rd) = &config.nv_read {
        handle_nv_read(&mut helper, nv_rd.index, nv_rd.expected.as_deref())?;
    }

    Ok(())
}

fn handle_ak_cert<E: TpmEngine>(
    helper: &mut TpmEngineHelper<E>,
    expected: Option<&[u8]>,
    retry_attempts: u32,
) -> Result<Vec<u8>, Box<dyn Error>> {
    for attempt in 0..=retry_attempts {
        if attempt > 0 {
            println!(
                "AK certificate mismatch; retrying after {} ms ({}/{})…",
                AK_CERT_RETRY_DELAY_MS, attempt, retry_attempts
            );
            thread::sleep(Duration::from_millis(AK_CERT_RETRY_DELAY_MS));
        }

        println!("Reading AK certificate from NV index {NV_INDEX_AK_CERT:#x}…");
        let data = match read_nv_index(helper, NV_INDEX_AK_CERT) {
            Ok(data) => data,
            Err(err) => {
                if attempt == retry_attempts {
                    return Err(format!("Failed to read AK certificate: {err}").into());
                }
                // Allow retry on failure
                continue;
            }
        };

        if data.len() > MAX_NV_READ_SIZE {
            return Err(format!(
                "AK certificate size {} exceeds maximum {} bytes",
                data.len(),
                MAX_NV_READ_SIZE
            )
            .into());
        }

        print_nv_summary("AK certificate", &data);

        if let Some(expected) = expected {
            if data == expected {
                println!(
                    "AK certificate matches expected value ({} bytes).",
                    data.len()
                );
                return Ok(data);
            }

            if attempt == retry_attempts {
                return Err("AK certificate contents did not match expected value".into());
            }
        } else {
            return Ok(data);
        }
    }

    unreachable!("loop must exit via success or error");
}

fn config_from_cli(cli: Cli) -> Result<Config, String> {
    let mut config = Config::default();

    match cli.command {
        Command::AkCert(args) => {
            config.ak_cert = true;
            config.ak_cert_output_file = args.output_file;

            if let Some(data) = args.expected_data {
                config.ak_cert_expected = Some(data.into_bytes());
            }

            if let Some(hex) = args.expected_data_hex {
                let bytes =
                    parse_hex_bytes(&hex).map_err(|e| format!("--expected-data-hex: {e}"))?;
                config.ak_cert_expected = Some(bytes);
            }

            if let Some(retry) = args.retry {
                if config.ak_cert_expected.is_none() {
                    return Err("--retry requires expected AK certificate data".into());
                }
                config.ak_cert_retry_attempts = retry;
            }
        }
        Command::Report(args) => {
            config.report = true;
            config.report_output_file = args.output_file;
            config.show_runtime_claims = args.show_runtime_claims;

            if let Some(data) = args.user_data {
                config.user_data = Some(data.into_bytes());
            }

            if let Some(hex) = args.user_data_hex {
                let bytes = parse_hex_bytes(&hex).map_err(|e| format!("--user-data-hex: {e}"))?;
                config.user_data = Some(bytes);
            }
        }
        Command::NvDefine(args) => {
            config.nv_define = Some(NvDefineConfig {
                index: args.index,
                size: args.size,
            });
        }
        Command::NvWrite(args) => {
            let data = parse_hex_bytes(&args.data_hex).map_err(|e| format!("--data-hex: {e}"))?;
            config.nv_write = Some(NvWriteConfig {
                index: args.index,
                data,
            });
        }
        Command::NvRead(args) => {
            let expected = args
                .expected_data_hex
                .as_deref()
                .map(parse_hex_bytes)
                .transpose()
                .map_err(|e| format!("--expected-data-hex: {e}"))?;
            config.nv_read = Some(NvReadConfig {
                index: args.index,
                expected,
            });
        }
    }

    Ok(config)
}

fn handle_report<E: TpmEngine>(
    helper: &mut TpmEngineHelper<E>,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    ensure_guest_input_index(helper)?;

    println!(
        "Writing {} bytes of guest attestation input to NV index {NV_INDEX_GUEST_INPUT:#x}…",
        payload.len()
    );
    helper.nv_write(TPM20_RH_OWNER, None, NV_INDEX_GUEST_INPUT, payload)?;

    let guest_data = read_nv_index(helper, NV_INDEX_GUEST_INPUT)?;
    print_nv_summary("Guest attestation input", &guest_data);

    println!("Reading attestation report from NV index {NV_INDEX_ATTESTATION_REPORT:#x}…");
    let att_report = read_nv_index(helper, NV_INDEX_ATTESTATION_REPORT)?;

    if att_report.len() > MAX_ATTESTATION_READ_SIZE {
        return Err(format!(
            "attestation report size {} exceeds maximum {} bytes",
            att_report.len(),
            MAX_ATTESTATION_READ_SIZE
        )
        .into());
    }

    print_nv_summary("Attestation report", &att_report);

    Ok(att_report)
}

fn handle_nv_define<E: TpmEngine>(
    helper: &mut TpmEngineHelper<E>,
    nv_index: u32,
    size: u16,
) -> Result<(), Box<dyn Error>> {
    // Best-effort probe: if `nv_read_public` succeeds the index already exists
    // and must be undefined first. Any read error (including the TPM "handle
    // not found" response for an undefined index, whose exact code varies by
    // TPM backend) is treated as "not defined" and we fall through to define
    // it; a genuine TPM failure would then surface from `nv_define_space`.
    if helper.nv_read_public(nv_index).is_ok() {
        println!("NV index {nv_index:#x} already defined, undefining first…");
        helper
            .nv_undefine_space(TPM20_RH_OWNER, nv_index)
            .map_err(|e| -> Box<dyn Error> { Box::new(e) })?;
    }

    println!("Defining NV index {nv_index:#x} with {size} bytes…");
    helper
        .nv_define_space(TPM20_RH_OWNER, 0, nv_index, size)
        .map_err(|e| -> Box<dyn Error> { Box::new(e) })?;

    println!("NV index {nv_index:#x} defined successfully ({size} bytes).");
    Ok(())
}

fn handle_nv_write<E: TpmEngine>(
    helper: &mut TpmEngineHelper<E>,
    nv_index: u32,
    data: &[u8],
) -> Result<(), Box<dyn Error>> {
    println!("Writing {} bytes to NV index {nv_index:#x}…", data.len());
    helper.nv_write(TPM20_RH_OWNER, None, nv_index, data)?;
    println!(
        "NV write to {nv_index:#x} succeeded ({} bytes).",
        data.len()
    );
    Ok(())
}

fn handle_nv_read<E: TpmEngine>(
    helper: &mut TpmEngineHelper<E>,
    nv_index: u32,
    expected: Option<&[u8]>,
) -> Result<(), Box<dyn Error>> {
    println!("Reading NV index {nv_index:#x}…");
    let data = read_nv_index(helper, nv_index)?;
    print_nv_summary("NV read", &data);

    if let Some(expected) = expected {
        if data == expected {
            println!(
                "NV index {nv_index:#x} matches expected value ({} bytes).",
                data.len()
            );
        } else {
            return Err(format!(
                "NV index {nv_index:#x} contents did not match expected value (got {} bytes, expected {} bytes)",
                data.len(),
                expected.len()
            )
            .into());
        }
    }

    Ok(())
}

fn print_runtime_claims(attestation_report: &[u8]) -> Result<(), Box<dyn Error>> {
    match runtime_claims_json(attestation_report)? {
        Some(json) => {
            let pretty = serde_json::to_string_pretty(&json)?;
            println!("Runtime claims JSON:");
            println!("{pretty}");
        }
        None => println!("Runtime claims: <empty>"),
    }

    Ok(())
}

/// If the attestation report is an SNP report, print its `id_key_digest` field
/// as hex (line prefix `SNP ID key digest:`).
///
/// `id_key_digest` is the SHA-384 of the ID public key that signed the ID block
/// provided at `SNP_LAUNCH_FINISH`. It is non-zero only when the VM launched
/// with `id_block_en = 1`, so a consumer can use it to confirm an ID block was
/// accepted. The report type is read from the report itself, so no
/// platform-specific input is needed; non-SNP reports print nothing.
fn print_snp_id_key_digest(attestation_report: &[u8]) -> Result<(), Box<dyn Error>> {
    let request_data_end = IGVM_REQUEST_DATA_OFFSET + IGVM_REQUEST_DATA_SIZE;
    if request_data_end > attestation_report.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "attestation report truncated before request data",
        )
        .into());
    }

    let (request_data, _) = IgvmAttestRequestData::read_from_prefix(
        &attestation_report[IGVM_REQUEST_DATA_OFFSET..request_data_end],
    )
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "failed to read attestation request data",
        )
    })?;

    if request_data.report_type != IGVM_REPORT_TYPE_SNP_VM_REPORT {
        // Not an SNP report; `id_key_digest` is meaningless here.
        return Ok(());
    }

    let start = ATTESTATION_REPORT_OFFSET + SNP_ID_KEY_DIGEST_OFFSET;
    let end = start + SNP_ID_KEY_DIGEST_SIZE;
    if end > attestation_report.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "attestation report truncated before SNP id_key_digest",
        )
        .into());
    }

    let digest = &attestation_report[start..end];
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    println!("SNP ID key digest: {hex}");

    Ok(())
}

fn runtime_claims_json(attestation_report: &[u8]) -> Result<Option<Value>, Box<dyn Error>> {
    if attestation_report.len() < IGVM_REQUEST_BASE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "attestation report length {} is smaller than base request size {}",
                attestation_report.len(),
                IGVM_REQUEST_BASE_SIZE
            ),
        )
        .into());
    }

    let (header, _) =
        IgvmAttestRequestHeader::read_from_prefix(attestation_report).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "failed to read attestation report header",
            )
        })?;

    if header.version != IGVM_ATTESTATION_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected header version {}", header.version),
        )
        .into());
    }

    if header.signature != IGVM_ATTESTATION_SIGNATURE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected attestation signature {:#x}", header.signature),
        )
        .into());
    }

    if header.request_type != IGVM_REQUEST_TYPE_AK_CERT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected attestation request type {}",
                header.request_type
            ),
        )
        .into());
    }

    let report_size = usize::try_from(header.report_size).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "reported attestation size does not fit platform usize",
        )
    })?;
    if report_size < IGVM_REQUEST_BASE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "reported attestation size {report_size} smaller than base request {}",
                IGVM_REQUEST_BASE_SIZE
            ),
        )
        .into());
    }
    if report_size > attestation_report.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "attestation report claims {report_size} bytes but only {} bytes provided",
                attestation_report.len()
            ),
        )
        .into());
    }

    let request_data_end = IGVM_REQUEST_DATA_OFFSET + IGVM_REQUEST_DATA_SIZE;
    if request_data_end > attestation_report.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "attestation report truncated before request data",
        )
        .into());
    }

    let (request_data, _) = IgvmAttestRequestData::read_from_prefix(
        &attestation_report[IGVM_REQUEST_DATA_OFFSET..request_data_end],
    )
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "failed to read attestation request data",
        )
    })?;

    if request_data.version != IGVM_ATTEST_REQUEST_VERSION_1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected attestation request version {}",
                request_data.version
            ),
        )
        .into());
    }

    let runtime_claims_len = request_data.variable_data_size as usize;
    if runtime_claims_len == 0 {
        return Ok(None);
    }

    let expected_data_size = IGVM_REQUEST_DATA_SIZE + runtime_claims_len;
    if request_data.data_size as usize != expected_data_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "attestation request data size mismatch",
        )
        .into());
    }

    let runtime_start = IGVM_REQUEST_BASE_SIZE;
    if runtime_start + runtime_claims_len != report_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "runtime claims extend beyond attestation report",
        )
        .into());
    }

    if runtime_start + runtime_claims_len > attestation_report.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "attestation report buffer {} shorter than claimed runtime data {}",
                attestation_report.len(),
                runtime_claims_len
            ),
        )
        .into());
    }

    let runtime_bytes = &attestation_report[runtime_start..runtime_start + runtime_claims_len];
    if runtime_bytes.is_empty() {
        return Ok(None);
    }

    let json = serde_json::from_slice::<Value>(runtime_bytes).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to parse runtime claims JSON: {err}"),
        )
    })?;

    Ok(Some(json))
}

fn ensure_guest_input_index<E: TpmEngine>(
    helper: &mut TpmEngineHelper<E>,
) -> Result<(), Box<dyn Error>> {
    if helper.nv_read_public(NV_INDEX_GUEST_INPUT).is_ok() {
        return Ok(());
    };

    println!(
        "NV index {NV_INDEX_GUEST_INPUT:#x} not defined; allocating {} bytes…",
        GUEST_INPUT_SIZE
    );

    helper
        .nv_define_space(
            TPM20_RH_OWNER,
            GUEST_INPUT_AUTH,
            NV_INDEX_GUEST_INPUT,
            GUEST_INPUT_SIZE,
        )
        .map_err(|e| -> Box<dyn Error> { Box::new(e) })?;

    Ok(())
}

fn read_nv_index<E: TpmEngine>(
    helper: &mut TpmEngineHelper<E>,
    nv_index: u32,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let Ok(res) = helper.nv_read_public(nv_index) else {
        // nv index may not exist before guest makes a request
        return Err(format!("NV index {nv_index:#x} not found").into());
    };

    let nv_index_size = res.nv_public.nv_public.data_size.get();
    let mut buffer = vec![0u8; nv_index_size as usize];
    helper.nv_read(TPM20_RH_OWNER, nv_index, nv_index_size, &mut buffer)?;

    Ok(buffer)
}

fn build_guest_input_payload(user_data: Option<&[u8]>) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut payload = vec![0u8; GUEST_INPUT_SIZE as usize];

    if let Some(data) = user_data {
        if data.len() > payload.len() {
            return Err(format!(
                "user data length {} exceeds {} byte guest input size",
                data.len(),
                payload.len()
            )
            .into());
        }
        payload[..data.len()].copy_from_slice(data);
        Ok(payload)
    } else {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        let message = format!("tpm_guest_tests {:016x}", timestamp);
        let copy_len = message.len().min(payload.len());
        payload[..copy_len].copy_from_slice(&message.as_bytes()[..copy_len]);

        Ok(payload)
    }
}

fn parse_hex_bytes(value: &str) -> Result<Vec<u8>, String> {
    let trimmed = value.trim();
    let hex = trimmed.strip_prefix("0x").unwrap_or(trimmed);

    if !hex.len().is_multiple_of(2) {
        return Err("hex data must contain an even number of characters".into());
    }

    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let chars: Vec<char> = hex.chars().collect();
    for chunk in chars.chunks(2) {
        let hi = chunk[0]
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex character '{}'", chunk[0]))?;
        let lo = chunk[1]
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex character '{}'", chunk[1]))?;
        bytes.push(((hi << 4) | lo) as u8);
    }

    Ok(bytes)
}

fn print_nv_summary(label: &str, data: &[u8]) {
    println!("{label}");
    if data.is_empty() {
        println!("{label} data: <empty>");
        return;
    }

    println!("{label} data ({} bytes):", data.len());
    hexdump(data, 256);
    if data.len() > 256 {
        println!(
            "… {} additional bytes not shown (total {} bytes)",
            data.len() - 256,
            data.len()
        );
    }
}

fn hexdump(data: &[u8], limit: usize) {
    let max = data.len().min(limit);
    for (row, chunk) in data[..max].chunks(16).enumerate() {
        print!("{:04x}: ", row * 16);
        let mut ascii = String::new();
        for byte in chunk {
            print!("{:02x} ", byte);
            let ch = if (0x20..=0x7e).contains(byte) {
                *byte as char
            } else {
                '.'
            };
            ascii.push(ch);
        }
        for _ in chunk.len()..16 {
            print!("   ");
        }
        println!(" |{}|", ascii);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::IgvmAttestRequestBase;
    use clap::Parser;
    use serde_json::json;
    use zerocopy::FromZeros;
    use zerocopy::IntoBytes;

    #[test]
    fn runtime_claims_json_parses_version1() {
        let runtime_json = serde_json::to_vec(&json!({
            "keys": [],
            "vm-configuration": {
                "currentTime": 1_704_000_000,
                "rootCertThumbprint": "thumbprint",
                "consoleEnabled": true,
                "secureBoot": true,
                "tpmEnabled": true,
                "tpmPersisted": false,
                "filteredVpciDevicesAllowed": true,
                "vmUniqueId": "vm_id",
            },
            "user-data": "deadbeef",
        }))
        .expect("serialize runtime claims");

        let mut request = IgvmAttestRequestBase::new_zeroed();
        request.header.signature = IGVM_ATTESTATION_SIGNATURE;
        request.header.version = IGVM_ATTESTATION_VERSION;
        request.header.report_size = (IGVM_REQUEST_BASE_SIZE + runtime_json.len()) as u32;
        request.header.request_type = IGVM_REQUEST_TYPE_AK_CERT;
        request.request_data.data_size = (IGVM_REQUEST_DATA_SIZE + runtime_json.len()) as u32;
        request.request_data.version = IGVM_ATTEST_REQUEST_VERSION_1;
        request.request_data.variable_data_size = runtime_json.len() as u32;

        let mut buffer = Vec::from(request.as_bytes());
        buffer.extend_from_slice(&runtime_json);

        let parsed = runtime_claims_json(&buffer)
            .expect("parse runtime claims")
            .expect("claims present");

        assert_eq!(parsed["vm-configuration"]["vmUniqueId"], "vm_id");
        assert_eq!(parsed["user-data"], "deadbeef");
    }

    #[test]
    fn runtime_claims_json_parses_unsupported_version() {
        let mut runtime_json = serde_json::to_vec(&json!({
            "keys": [],
            "vm-configuration": {
                "currentTime": 1_704_000_000,
                "rootCertThumbprint": "thumbprint",
                "consoleEnabled": true,
                "secureBoot": true,
                "tpmEnabled": true,
                "tpmPersisted": false,
                "filteredVpciDevicesAllowed": true,
                "vmUniqueId": "vm_id",
            },
            "user-data": "deadbeef",
        }))
        .expect("serialize runtime claims");
        runtime_json.extend_from_slice(&[0, 0]);

        let mut request = IgvmAttestRequestBase::new_zeroed();
        request.header.signature = IGVM_ATTESTATION_SIGNATURE;
        request.header.version = IGVM_ATTESTATION_VERSION;
        request.header.report_size = (IGVM_REQUEST_BASE_SIZE + runtime_json.len()) as u32;
        request.header.request_type = IGVM_REQUEST_TYPE_AK_CERT;
        request.request_data.data_size = (IGVM_REQUEST_DATA_SIZE + runtime_json.len()) as u32;
        request.request_data.version = IGVM_ATTEST_REQUEST_VERSION_1 + 1;
        request.request_data.variable_data_size = runtime_json.len() as u32;

        let mut buffer = Vec::from(request.as_bytes());
        buffer.extend_from_slice(&runtime_json);

        runtime_claims_json(&buffer).expect_err("parsing unsupported version should fail");
    }

    #[test]
    fn cli_requires_action() {
        assert!(Cli::try_parse_from(["tpm_guest_tests"]).is_err());
    }

    #[test]
    fn cli_retry_requires_expected_data() {
        let cli =
            Cli::try_parse_from(["tpm_guest_tests", "ak_cert", "--retry", "2"]).expect("parse CLI");
        let err = config_from_cli(cli).expect_err("retry should require expected data");
        assert!(err.contains("--retry"));
    }

    #[test]
    fn cli_expected_data_hex_parses() {
        let cli = Cli::try_parse_from([
            "tpm_guest_tests",
            "ak_cert",
            "--expected-data-hex",
            "0x4142",
        ])
        .expect("parse CLI");
        let config = config_from_cli(cli).expect("build config");
        assert_eq!(config.ak_cert_expected.as_deref(), Some(&b"AB"[..]));
    }

    #[test]
    fn cli_ak_cert_output_file_parses() {
        let cli =
            Cli::try_parse_from(["tpm_guest_tests", "ak_cert", "--output-file", "ak-cert.bin"])
                .expect("parse CLI");
        let config = config_from_cli(cli).expect("build config");
        assert_eq!(
            config.ak_cert_output_file,
            Some(PathBuf::from("ak-cert.bin"))
        );
        assert!(config.ak_cert_expected.is_none());
    }

    #[test]
    fn cli_report_output_file_parses() {
        let cli = Cli::try_parse_from(["tpm_guest_tests", "report", "--output-file", "report.bin"])
            .expect("parse CLI");
        let config = config_from_cli(cli).expect("build config");
        assert_eq!(config.report_output_file, Some(PathBuf::from("report.bin")));
        assert!(config.report);
    }
}

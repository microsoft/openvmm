// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Fixed-source-port client for real-guest reconnect regressions.
//!
//! Echoes one 32-byte message, waits for a transport reset and the resume file,
//! then reconnects once from the same port and echoes a second 32-byte message.

use anyhow::Context;
use socket2::SockRef;
use std::io::Read;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;
use std::time::Instant;
use vmsocket::VmAddress;
use vmsocket::VmSocket;
use vmsocket::VmStream;

const TIMEOUT: Duration = Duration::from_secs(60);

struct Args {
    source_port: u32,
    host_port: u32,
    resume_file: PathBuf,
}

fn parse_port(value: Option<String>, name: &str) -> anyhow::Result<u32> {
    let port: u32 = value
        .with_context(|| format!("missing {name}"))?
        .parse()
        .with_context(|| format!("invalid {name}"))?;
    anyhow::ensure!((1..u32::MAX).contains(&port), "invalid {name}");
    Ok(port)
}

fn parse_args(mut args: impl Iterator<Item = String>) -> anyhow::Result<Args> {
    let source_port = parse_port(args.next(), "source port")?;
    let host_port = parse_port(args.next(), "host port")?;
    let resume_file = args.next().context("missing resume file")?;
    anyhow::ensure!(!resume_file.is_empty(), "resume file must not be empty");
    anyhow::ensure!(args.next().is_none(), "unexpected reconnect argument");
    Ok(Args {
        source_port,
        host_port,
        resume_file: resume_file.into(),
    })
}

fn connect(args: &Args, attempt: u32) -> anyhow::Result<VmStream> {
    let cid = vmsocket::local_vsock_cid().context("querying guest CID")?;
    let mut socket = VmSocket::new().context("creating guest socket")?;
    socket.set_connect_timeout(Duration::from_secs(10))?;
    socket
        .bind(VmAddress::vsock(cid, args.source_port))
        .context("binding the guest source port")?;
    let stream = socket
        .connect(VmAddress::vsock_host(args.host_port))
        .with_context(|| format!("connecting from the bound source port on attempt {attempt}"))?;
    let (bound_cid, bound_port) = {
        let socket = SockRef::from(&stream);
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        socket
            .local_addr()?
            .as_vsock_address()
            .context("connected socket has no vsock address")?
    };
    anyhow::ensure!(
        bound_cid == cid && bound_port == args.source_port,
        "connected socket did not retain the requested local address"
    );
    println!(
        "connected {attempt} {} {bound_cid} {bound_port}",
        std::process::id()
    );
    Ok(stream)
}

fn echo_message(stream: &mut VmStream) -> anyhow::Result<()> {
    let mut message = [0; 32];
    stream
        .read_exact(&mut message)
        .context("reading test message")?;
    stream.write_all(&message).context("echoing test message")
}

pub fn run(args: impl Iterator<Item = String>) -> anyhow::Result<()> {
    let args = parse_args(args)?;
    anyhow::ensure!(
        !args.resume_file.try_exists()?,
        "resume file already exists"
    );
    let mut stream = connect(&args, 1)?;
    echo_message(&mut stream)?;
    match stream.read(&mut [0]) {
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(error) => return Err(error).context("waiting for transport reset"),
        Ok(length) => anyhow::bail!("expected connection reset, received {length} bytes instead"),
    }
    drop(stream);
    println!("reset {}", std::process::id());

    // Let the host finish guest-driver recovery before testing the new connect().
    let start = Instant::now();
    while !args.resume_file.try_exists()? {
        anyhow::ensure!(
            start.elapsed() < TIMEOUT,
            "timed out waiting for resume file"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut stream = connect(&args, 2)?;
    echo_message(&mut stream)?;
    println!("complete {}", std::process::id());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn reconnect_arguments_preserve_full_port_range() {
        for port in [1, 10000, 65536, u32::MAX - 1] {
            let args =
                parse_args([port.to_string(), "5000".into(), "/tmp/resume".into()].into_iter())
                    .unwrap();
            assert_eq!(args.source_port, port);
            assert_eq!(args.host_port, 5000);
            assert_eq!(args.resume_file, PathBuf::from("/tmp/resume"));
        }
    }

    #[test]
    fn reconnect_arguments_reject_invalid_ports() {
        for value in ["0", "4294967295", "4294967296", "-1", "invalid"] {
            for arguments in [
                [value, "5000", "/tmp/resume"],
                ["10000", value, "/tmp/resume"],
            ] {
                assert!(parse_args(arguments.into_iter().map(str::to_owned)).is_err());
            }
        }
    }

    #[test]
    fn reconnect_arguments_require_exact_argument_count() {
        for arguments in [
            vec![],
            vec!["10000"],
            vec!["10000", "5000"],
            vec!["10000", "5000", ""],
            vec!["10000", "5000", "/tmp/resume", "extra"],
        ] {
            assert!(parse_args(arguments.into_iter().map(str::to_owned)).is_err());
        }
    }
}

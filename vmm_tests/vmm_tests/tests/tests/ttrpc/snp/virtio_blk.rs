// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Disposable file-backed disks and verified guest I/O for the SNP RPC test.

use anyhow::Context;
use pal_async::DefaultDriver;
use pal_async::timer::PolledTimer;
use pipette_client::PipetteClient;
use pipette_client::cmd;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::path::Path;
use std::time::Duration;

const DISK_SIZE: u64 = 64 * 1024 * 1024;
const PAYLOAD_OFFSET: u64 = 8 * 4096;

pub(crate) struct TestDisk {
    file: tempfile::NamedTempFile,
}

impl TestDisk {
    pub(crate) fn new() -> anyhow::Result<Self> {
        let file = tempfile::Builder::new()
            .prefix("petri-virtio-blk-")
            .tempfile_in(std::env::current_dir()?)
            .context("create owned virtio-blk backing file")?;
        file.as_file().set_len(DISK_SIZE)?;
        Ok(Self { file })
    }

    pub(crate) fn path(&self) -> &Path {
        self.file.path()
    }

    pub(crate) fn verify_backing(&self, expected: &[u8]) -> anyhow::Result<()> {
        let mut file = std::fs::File::open(self.file.path())?;
        file.seek(SeekFrom::Start(PAYLOAD_OFFSET))?;
        let mut actual = vec![0; expected.len()];
        file.read_exact(&mut actual)
            .context("read flushed payload from owned backing file")?;
        anyhow::ensure!(actual == expected, "host backing payload changed");
        Ok(())
    }
}

pub(crate) fn test_pattern(seed: u8) -> Vec<u8> {
    (0usize..1024 * 1024)
        .map(|index| (index.wrapping_mul(37) ^ (index / 4096)) as u8 ^ seed)
        .collect()
}

enum DiskScan {
    Complete(Option<String>),
    Pending,
}

impl DiskScan {
    fn require_disk(self, serial: &str) -> anyhow::Result<String> {
        match self {
            Self::Complete(name) => {
                name.with_context(|| format!("virtio-blk disk with serial {serial:?} not found"))
            }
            Self::Pending => anyhow::bail!("virtio-blk serial scan is pending for {serial:?}"),
        }
    }
}

async fn find_disk(agent: &PipetteClient, serial: &str) -> anyhow::Result<DiskScan> {
    let shell = agent.unix_shell();
    let script = r#"
for path in /sys/block/vd*/serial; do
    [ -e "$path" ] || continue
    name=${path%/serial}
    name=${name##*/}
    if value=$(cat "$path"); then
        printf '%s\t%s\n' "$name" "$value"
    else
        printf 'scan-pending\t%s\n' "$name"
    fi
done
echo scan-complete
"#;
    let output = cmd!(shell, "sh -c {script}")
        .read()
        .await
        .context("scan virtio-blk serials")?;
    let disks = output
        .strip_suffix("scan-complete")
        .context("incomplete virtio-blk serial scan")?;
    let mut found = None;
    let mut pending = false;
    for line in disks.lines() {
        if let Some(name) = line.strip_prefix("scan-pending\t") {
            tracing::debug!(
                disk = name,
                "virtio-blk serial read failed; scan is pending"
            );
            pending = true;
            continue;
        }
        let (name, actual_serial) = line
            .split_once('\t')
            .context("invalid virtio-blk serial scan entry")?;
        anyhow::ensure!(
            name.strip_prefix("vd").is_some_and(|suffix| {
                !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_lowercase())
            }),
            "unexpected virtio-blk basename: {name:?}"
        );
        if actual_serial == serial {
            anyhow::ensure!(
                found.is_none(),
                "multiple virtio-blk disks have serial {serial:?}"
            );
            found = Some(name.to_owned());
        }
    }
    Ok(if pending {
        DiskScan::Pending
    } else {
        DiskScan::Complete(found)
    })
}

pub(crate) async fn verify_io(
    agent: &PipetteClient,
    serial: &str,
    expected: &[u8],
    read_only: bool,
) -> anyhow::Result<()> {
    let shell = agent.unix_shell();
    let name = find_disk(agent, serial).await?.require_disk(serial)?;
    let sectors: u64 = cmd!(shell, "cat /sys/block/{name}/size")
        .read()
        .await?
        .trim()
        .parse()
        .context("parse virtio-blk capacity")?;
    anyhow::ensure!(
        sectors * 512 >= PAYLOAD_OFFSET + expected.len() as u64,
        "virtio-blk disk is too small"
    );
    let ro = cmd!(shell, "cat /sys/block/{name}/ro").read().await?;
    anyhow::ensure!(
        ro.trim() == if read_only { "1" } else { "0" },
        "unexpected virtio-blk read-only flag: {ro:?}"
    );
    anyhow::ensure!(
        !expected.is_empty() && expected.len().is_multiple_of(4096),
        "payload must contain complete 4096-byte blocks"
    );
    let mode = if read_only { "ro" } else { "rw" };
    let input = format!("/virtio-blk-{serial}-{mode}-input");
    let write_payload = if read_only {
        expected.iter().map(|byte| byte ^ 0xff).collect::<Vec<_>>()
    } else {
        expected.to_vec()
    };
    agent
        .write_file(&input, write_payload.as_slice())
        .await
        .context("stage virtio-blk write payload")?;
    if read_only {
        let script = format!(
            "if dd if={input} of=/dev/{name} bs=4096 seek=8 oflag=direct conv=notrunc,fsync; then echo write-succeeded; else echo write-rejected; fi"
        );
        let status = cmd!(shell, "sh -c {script}").read().await?;
        anyhow::ensure!(
            status.trim() == "write-rejected",
            "read-only disk accepted a write: {status:?}"
        );
    } else {
        cmd!(
            shell,
            "dd if={input} of=/dev/{name} bs=4096 seek=8 oflag=direct conv=notrunc,fsync"
        )
        .run()
        .await
        .context("write and flush virtio-blk payload")?;
    }
    verify_payload(agent, serial, expected).await?;
    cmd!(shell, "rm {input}").run().await?;
    Ok(())
}

pub(crate) async fn verify_payload(
    agent: &PipetteClient,
    serial: &str,
    expected: &[u8],
) -> anyhow::Result<()> {
    let shell = agent.unix_shell();
    let name = find_disk(agent, serial).await?.require_disk(serial)?;
    anyhow::ensure!(
        !expected.is_empty() && expected.len().is_multiple_of(4096),
        "payload must contain complete 4096-byte blocks"
    );
    let output = format!("/virtio-blk-{serial}-readback");
    let blocks = (expected.len() / 4096).to_string();
    cmd!(
        shell,
        "dd if=/dev/{name} of={output} bs=4096 skip=8 count={blocks} iflag=direct"
    )
    .run()
    .await
    .context("read virtio-blk payload with direct I/O")?;
    let actual = agent
        .read_file(&output)
        .await
        .context("retrieve virtio-blk read payload")?;
    anyhow::ensure!(actual == expected, "virtio-blk payload changed");
    cmd!(shell, "rm {output}").run().await?;
    Ok(())
}

pub(crate) async fn wait_for_disk(
    agent: &PipetteClient,
    serial: &str,
    present: bool,
    driver: &DefaultDriver,
) -> anyhow::Result<()> {
    let shell = agent.unix_shell();
    let mut timer = PolledTimer::new(driver);
    for _ in 0..60 {
        match find_disk(agent, serial).await? {
            DiskScan::Complete(None) if !present => return Ok(()),
            DiskScan::Complete(Some(name)) if present => {
                let script =
                    format!("if [ -b /dev/{name} ]; then echo present; else echo pending; fi");
                let state = cmd!(shell, "sh -c {script}")
                    .read()
                    .await
                    .context("query virtio-blk device node presence")?;
                match state.trim() {
                    "present" => return Ok(()),
                    "pending" => {}
                    _ => anyhow::bail!("unexpected virtio-blk presence response: {state:?}"),
                }
            }
            _ => {}
        }
        timer.sleep(Duration::from_millis(500)).await;
    }
    anyhow::bail!("timed out waiting for virtio-blk serial={serial:?} present={present}")
}

pub(crate) async fn quiesce_disk(agent: &PipetteClient, serial: &str) -> anyhow::Result<String> {
    let name = find_disk(agent, serial).await?.require_disk(serial)?;
    let shell = agent.unix_shell();
    let path = format!("/sys/block/{name}/device");
    let target = cmd!(shell, "readlink -f {path}").read().await?;
    let pci_path = Path::new(target.trim())
        .parent()
        .context("virtio device has no PCI parent")?;
    let bdf = pci_path
        .file_name()
        .and_then(|name| name.to_str())
        .context("virtio PCI parent has no UTF-8 device name")?;
    anyhow::ensure!(
        bdf.contains(':') && bdf.contains('.'),
        "unexpected virtio PCI parent: {}",
        pci_path.display()
    );
    // Reset the virtio device while its MMIO registers are still available.
    let script = "printf '%s' \"$1\" > /sys/bus/pci/drivers/virtio-pci/unbind";
    cmd!(shell, "sh -c {script} sh {bdf}")
        .run()
        .await
        .context("unbind guest virtio-pci driver before removal")?;
    Ok(pci_path.to_string_lossy().into_owned())
}

pub(crate) async fn wait_for_pci_removal(
    agent: &PipetteClient,
    path: &str,
    driver: &DefaultDriver,
) -> anyhow::Result<()> {
    let shell = agent.unix_shell();
    let mut timer = PolledTimer::new(driver);
    let script = "if [ -e \"$1\" ]; then echo present; else echo absent; fi";
    for _ in 0..60 {
        let state = cmd!(shell, "sh -c {script} sh {path}").read().await?;
        match state.trim() {
            "absent" => return Ok(()),
            "present" => {
                timer.sleep(Duration::from_millis(500)).await;
            }
            _ => anyhow::bail!("unexpected PCI removal response: {state:?}"),
        }
    }
    anyhow::bail!("timed out waiting for PCI device removal: {path}")
}

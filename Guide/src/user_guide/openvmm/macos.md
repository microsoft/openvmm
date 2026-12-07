# Running OpenVMM on macOS

This page shows how to build OpenVMM on an Apple silicon Mac and run Linux and
Windows Arm64 guests on the [HVF backend](../../reference/architecture/openvmm/hvf.md),
with and without Secure Boot, Hyper-V enlightenments, and VMBus.

## Requirements

- An Apple silicon Mac running macOS 13 or later. The backend uses
  Hypervisor.framework VM configuration APIs introduced in macOS 13.
- The Rust toolchain and the Xcode Command Line Tools, which provide the
  linker and `codesign`.
- Arm64 guests only. HVF cannot run x64 guests.

## Build and sign

From the repository root, download the build and runtime dependencies (the
`protoc` compiler, the [`mu_msvm` UEFI firmware](../../reference/devices/firmware/mu_msvm_uefi.md),
and a Linux kernel and initrd for direct boot) into `.packages/`, then build:

```bash
cargo xflowey restore-packages
cargo build --release --bin openvmm
codesign --entitlements build_support/macos/entitlements.xml -f -s - target/release/openvmm
```

Hypervisor.framework only runs VMs for binaries signed with the
`com.apple.security.hypervisor` entitlement, so sign the binary again after
every build. `cargo run` does this for you through the runner
`build_support/macos/sign_and_run.sh`, and also sets the default firmware,
kernel, and initrd paths from `.cargo/config.toml`. The examples below launch
`target/release/openvmm` directly, so they pass the firmware path explicitly:

```bash
FW=.packages/hyperv.uefi.mscoreuefi.AARCH64.RELEASE/MsvmAARCH64/RELEASE_CLANGPDB/FV/MSVM.fd
```

## Secure Boot

Secure Boot is a setting of the guest's UEFI firmware that you choose when you
start a VM; there is nothing to build. `--secure-boot` enables it, and
`--secure-boot-template` selects the certificates in the initial UEFI
variables:

| Template | Use for |
| --- | --- |
| `windows` | Windows guests. |
| `uefi-ca` | Linux distributions that boot through `shim`, which is signed by the Microsoft UEFI CA. |

Leave out both options to boot loaders that are not signed.

## Choosing a configuration

| Configuration | Windows 11 | Linux (Ubuntu, Fedora) |
| --- | --- | --- |
| Enlightenments and VMBus (the default for UEFI): VMBus SCSI, network, and video | Yes | Yes |
| Enlightenments without VMBus (`--no-vmbus`): NVMe and virtio-net on PCIe | Yes, with NetKVM | Not tested |
| No enlightenments (`--no-hv --no-vmbus`): NVMe and virtio-net on PCIe | Yes, with NetKVM | Yes |
| Linux direct boot (`--hv`, kernel and initrd) | No | Yes |

With VMBus you get synthetic video over VNC, the shutdown and time
synchronization integration components, and the fastest storage and network
paths. The PCIe configurations exercise the NVMe and virtio devices, and are
the only ones available without enlightenments.

```admonish warning title="VP count without enlightenments"
Without enlightenments (UEFI with `--no-hv`, or Linux direct boot without
`--hv`), OpenVMM refuses to start a VM with more VPs than the host has
performance cores (`sysctl hw.perflevel0.physicalcpu`), because Windows can
stall at boot in that configuration. With enlightenments, Windows and Linux
have been tested with up to 32 VPs on a 20-core M1 Ultra. See the
[HVF backend](../../reference/architecture/openvmm/hvf.md) for details.
```

Guest reboots end the OpenVMM process when you pass `--guest-reset-action
exit`, which every example below does: the backend cannot reset a partition in
place, so with the default `reset` action a reboot leaves the VM stopped. Start
the same command again to continue.

`memdiff:` keeps the guest's disk writes in memory and discards them when
OpenVMM exits. Use `file:path/to/disk` instead to keep them.

## Linux guests

### Direct boot

`cargo run` boots the kernel and initrd that `restore-packages` downloaded,
with the serial console in your terminal:

```bash
cargo run --release --bin openvmm -- --hv -p 8
```

To boot your own kernel, add `--kernel path/to/Image --initrd path/to/initrd`,
and `--cmdline` for extra kernel arguments.

### UEFI with VMBus

An installed Ubuntu or Fedora image, with its serial console in your
terminal and a NAT network:

```bash
target/release/openvmm \
  -p 8 -m size=4G,shared=off \
  --uefi firmware=$FW,console=com1,default_boot_always_attempt \
  --com1 console \
  --secure-boot --secure-boot-template uefi-ca \
  --vmbus-scsi id=scsi0 \
  --disk memdiff:file:path/to/linux.img,on=scsi0,lun=0 \
  --nic \
  --guest-reset-action exit
```

`console=com1` sends the firmware's output to the first serial port, and
`--com1 console` connects that port to your terminal; the guest kernel uses it
as `ttyAMA0`. Add `--gfx --vnc-port 5900` for a display.

### UEFI without enlightenments or VMBus

The same image on NVMe, with virtio-net and SSH forwarded to
`127.0.0.1:2222`:

```bash
target/release/openvmm \
  -p 4 -m size=4G,shared=off \
  --no-hv --no-vmbus --gic-msi v2m:128 \
  --uefi firmware=$FW,console=com1,default_boot_always_attempt \
  --com1 console \
  --secure-boot --secure-boot-template uefi-ca \
  --pcie-root-complex rc0 \
  --pcie-root-port rc0:rc0rp0 --pcie-root-port rc0:rc0rp1 \
  --nvme-pci id=nvme0,pcie_port=rc0rp0 \
  --disk memdiff:file:path/to/linux.img,on=nvme0 \
  --virtio-net pcie_port=rc0rp1:consomme:hostfwd=tcp:127.0.0.1:2222-:22 \
  --guest-reset-action exit
```

### Installing Linux

Create an empty disk with [`openvmm-img`](../openvmm-img.md) and attach the
installer ISO as a DVD:

```bash
cargo run -p openvmm-img -- create path/to/linux.vhdx --size 32G
target/release/openvmm \
  -p 8 -m size=4G,shared=off \
  --uefi firmware=$FW,console=com1,default_boot_always_attempt \
  --com1 console \
  --secure-boot --secure-boot-template uefi-ca \
  --vmbus-scsi id=scsi0 \
  --disk file:path/to/linux.vhdx,on=scsi0,lun=0 \
  --disk file:path/to/installer.iso,dvd,on=scsi0,lun=1 \
  --nic --gfx --vnc-port 5900 \
  --guest-reset-action exit
```

For an unattended install, attach a second ISO with the
distribution's answer file, for example a cloud-init `cidata` volume for
Ubuntu autoinstall or a kickstart on an `OEMDRV` volume for Fedora. On macOS,
`hdiutil makehybrid -iso -joliet -default-volume-name cidata -o cidata.iso
path/to/dir` builds such an ISO. When the installer reboots, start the VM
again without the installer ISO.

## Windows guests

### With VMBus

```bash
target/release/openvmm \
  -p 8 -m size=8G,shared=off \
  --uefi firmware=$FW,default_boot_always_attempt \
  --secure-boot --secure-boot-template windows \
  --vmbus-scsi id=scsi0 \
  --disk memdiff:file:path/to/windows11.vhdx,on=scsi0,lun=0 \
  --nic --gfx --vnc-port 5900 \
  --guest-reset-action exit
```

Connect a VNC client such as TigerVNC or RealVNC to `127.0.0.1:5900`. The
server uses no authentication, which the macOS Screen Sharing app does not
accept. To reach the guest over RDP instead, enable Remote Desktop in Windows
and replace `--nic` with
`--net consomme:hostfwd=tcp:127.0.0.1:13389-:3389`, then connect an RDP
client to `127.0.0.1:13389`.

### Installing Windows

Create a VHDX with [`openvmm-img`](../openvmm-img.md) and attach the Windows
11 Arm64 ISO, plus an optional ISO with an `autounattend.xml` for an
unattended install:

```bash
cargo run -p openvmm-img -- create path/to/windows11.vhdx --size 64G
target/release/openvmm \
  -p 8 -m size=8G,shared=off \
  --uefi firmware=$FW,default_boot_always_attempt \
  --secure-boot --secure-boot-template windows \
  --vmbus-scsi id=scsi0 \
  --disk file:path/to/windows11.vhdx,on=scsi0,lun=0 \
  --disk file:path/to/windows11_arm64.iso,dvd,on=scsi0,lun=1 \
  --disk file:path/to/autounattend.iso,dvd,on=scsi0,lun=2 \
  --nic --gfx --vnc-port 5900 \
  --guest-reset-action exit
```

Windows Setup reboots several times. Each reboot ends OpenVMM; start the same
command again until Setup finishes.

### Without enlightenments or VMBus

Without VMBus, Windows needs a driver for virtio-net and must keep its NVMe
driver enabled at boot. Prepare the image once, booted with VMBus as above but
with `file:path/to/windows11.vhdx` in place of
`memdiff:file:path/to/windows11.vhdx`, because `memdiff:` would discard what
these steps change:

1. Install NetKVM from the [virtio-win drivers](https://github.com/virtio-win/virtio-win-pkg-scripts)
   (`NetKVM/w11/ARM64`). Put its files in an ISO with `hdiutil makehybrid
   -iso -joliet -o netkvm.iso path/to/NetKVM/w11/ARM64`, attach it with
   `--disk file:path/to/netkvm.iso,dvd,on=scsi0,lun=1`, and in an elevated
   prompt run `pnputil /add-driver D:\netkvm.inf /install` (the drive letter
   may differ).
2. Enable Remote Desktop, since there is no display without VMBus.
3. Attach an NVMe disk for one boot so that Windows keeps `stornvme` enabled
   at boot: add `--pcie-root-complex rc0 --pcie-root-port rc0:rc0rp0
   --nvme-pci id=nvme0,pcie_port=rc0rp0 --disk mem:1G,on=nvme0`, let Windows
   start, and shut it down from inside the guest. An image that has only
   booted from VMBus SCSI can have `stornvme` disabled at boot, and booting
   it from NVMe then fails with bugcheck `0x7B` (`INACCESSIBLE_BOOT_DEVICE`).

Then boot it from NVMe and connect an RDP client to `127.0.0.1:13389`:

```bash
target/release/openvmm \
  -p 4 -m size=8G,shared=off \
  --no-hv --no-vmbus --gic-msi v2m:128 \
  --uefi firmware=$FW,default_boot_always_attempt \
  --secure-boot --secure-boot-template windows \
  --pcie-root-complex rc0 \
  --pcie-root-port rc0:rc0rp0 --pcie-root-port rc0:rc0rp1 \
  --nvme-pci id=nvme0,pcie_port=rc0rp0 \
  --disk memdiff:file:path/to/windows11.vhdx,on=nvme0 \
  --virtio-net pcie_port=rc0rp1:consomme:hostfwd=tcp:127.0.0.1:13389-:3389 \
  --guest-reset-action exit
```

Drop `--no-hv` to boot the same image with enlightenments but without VMBus.
`--gic-msi v2m:128` enlarges the pool of SPIs for PCIe MSIs: Windows reserves
all 64 MSI-X entries of the virtio-net NIC, which the default pool of 64
cannot hold alongside the NVMe controller and the root ports. Without VMBus
there is no shutdown integration component: shut the guest down from inside,
or type `quit` at the OpenVMM console (**Ctrl+Q**).

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `failed to create the partition`, `hypervisor framework error`: "The system didn't allow the requested operation." | The binary lacks the hypervisor entitlement. Sign it again (see [Build and sign](#build-and-sign)). |
| `openvmm` is killed at launch (`Killed: 9`). | The binary has no signature at all. Sign it as above. |
| `N VPs without Hyper-V enlightenments exceed the host's M performance cores` | Use at most that many VPs, or enable enlightenments: drop `--no-hv` for UEFI, or pass `--hv` for Linux direct boot. |
| A VHDX fails to open with "log replay required". | OpenVMM was killed with the disk open. Run `cargo run -p openvmm-img -- replay path/to/disk.vhdx`. |
| Windows stops with bugcheck `0x7B` when booted from NVMe. | Re-enable `stornvme` as in step 3 above. |
| The virtio-net adapter shows Code 12 in Device Manager. | Enlarge the MSI pool with `--gic-msi v2m:<count>`. |
| A guest reboot leaves the VM stopped. | Pass `--guest-reset-action exit` and start the VM again. |

```admonish note title="See also"
[HVF backend](../../reference/architecture/openvmm/hvf.md) for how the backend
emulates the interrupt controller, timers, and Hyper-V interfaces, and
[Running OpenVMM](./run.md) for options common to all platforms.
```

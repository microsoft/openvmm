# HVF Backend (macOS)

This page describes `virt_hvf`, the backend that runs Arm64 guests on Apple
silicon Macs through Apple's Hypervisor.framework (HVF), and the parts of the
platform it emulates in user mode.

HVF provides vCPUs, stage-2 memory mapping, and the Arm generic timers. It
does not provide an interrupt controller, Hyper-V enlightenments, or a PMU,
so OpenVMM emulates the GICv3 and the Hyper-V interfaces itself.

## Requirements and selection

- **Host**: macOS on Apple silicon. **Guest**: Arm64 only.
- **Partitions**: non-isolated only. The GIC must be GICv3; GICv2 is
  rejected. The guest physical address size is HVF's default IPA size.
- **Selection**: OpenVMM picks HVF automatically on macOS. Use
  `--hypervisor hvf` to request it explicitly.

The `openvmm` binary must carry the `com.apple.security.hypervisor`
entitlement, or HVF refuses to create the VM. `cargo run` signs the binary
for you: the `aarch64-apple-darwin` runner in `.cargo/config.toml` is
`build_support/macos/sign_and_run.sh`. If you build and launch the binary
directly, sign it after each build:

```bash
cargo build --release --bin openvmm
codesign --entitlements build_support/macos/entitlements.xml -f -s - target/release/openvmm
```

## Running guests

```admonish note title="See also"
[Running OpenVMM on macOS](../../../user_guide/openvmm/macos.md) for building
and signing, Secure Boot, installing guests, preparing Windows images for
NVMe and virtio-net, and tested Linux and Windows configurations.
```

UEFI guests use the [`mu_msvm` firmware](../../devices/firmware/mu_msvm_uefi.md)
that `cargo xflowey restore-packages` downloads. A Windows 11 Arm64 guest
with VMBus storage and networking:

```bash
target/release/openvmm \
  -p 8 -m size=8G,shared=off \
  --uefi firmware=.packages/hyperv.uefi.mscoreuefi.AARCH64.RELEASE/MsvmAARCH64/RELEASE_CLANGPDB/FV/MSVM.fd,default_boot_always_attempt \
  --secure-boot --secure-boot-template windows \
  --vmbus-scsi id=scsi0 \
  --disk memdiff:file:path/to/windows11.vhdx,on=scsi0,lun=0 \
  --nic --gfx --vnc-port 5900 \
  --guest-reset-action exit
```

For Linux distributions booted through `shim`, use
`--secure-boot-template uefi-ca`.

The same guests can also run without Hyper-V enlightenments or VMBus, with
NVMe storage and a virtio-net NIC on PCIe:

```bash
target/release/openvmm \
  -p 4 -m size=8G,shared=off \
  --no-hv --no-vmbus --gic-msi v2m:128 \
  --uefi firmware=.packages/hyperv.uefi.mscoreuefi.AARCH64.RELEASE/MsvmAARCH64/RELEASE_CLANGPDB/FV/MSVM.fd,default_boot_always_attempt \
  --secure-boot --secure-boot-template windows \
  --pcie-root-complex rc0 \
  --pcie-root-port rc0:rc0rp0 --pcie-root-port rc0:rc0rp1 \
  --nvme-pci id=nvme0,pcie_port=rc0rp0 \
  --disk memdiff:file:path/to/windows11.vhdx,on=nvme0 \
  --virtio-net pcie_port=rc0rp1:consomme:hostfwd=tcp:127.0.0.1:13389-:3389 \
  --guest-reset-action exit
```

Without VMBus there is no synthetic video or shutdown integration component.
Reach a Windows guest over RDP through the forwarded port, and stop it from
inside the guest or with `quit` on the OpenVMM console.

```admonish warning title="VP count without enlightenments"
Without Hyper-V enlightenments, the backend refuses to create a partition
with more VPs than the host has performance cores (`hw.perflevel0.physicalcpu`;
16 on an M1 Ultra). While loading boot drivers, Windows replaces pages under
an IPI rendezvous of every processor (`KeIpiGenericCall` from
`MiWritePteHighLevel`), which completes only when all VPs run at the same
time. With enlightenments, the waiting processors call `HvNotifyLongSpinWait`
and the backend backs off; without them they spin in the guest where HVF
cannot see it, and with VPs waiting for host cores each rendezvous costs
about a scheduling quantum, so the boot stalls. Linux guests rarely need
every processor at once, but the backend cannot tell which guest will run.
```

```admonish warning title="Windows guests without VMBus"
Windows needs the virtio-win NetKVM driver for virtio-net, and its NVMe
driver must still be enabled at boot. An image that has only booted from
VMBus SCSI can have `stornvme` disabled at boot, and then fails with bugcheck
`0x7B` (`INACCESSIBLE_BOOT_DEVICE`) when booted from NVMe. Booting it once
from VMBus SCSI with an NVMe disk attached re-enables the driver.
```

```admonish note title="Guest reboots"
The backend cannot reset a partition in place, so with the default
`--guest-reset-action reset` a guest reboot leaves the VM stopped. Use
`--guest-reset-action exit` and start OpenVMM again, or `halt` to keep the
VM for inspection.
```

## Interrupt controller

`virt_support_gic` emulates a GICv3 in user mode:

- **Distributor and redistributors** are MMIO regions, so their accesses
  arrive as data-abort exits.
- **CPU interface** registers (`ICC_*_EL1`) trap as system-register
  accesses. The backend signals a deliverable interrupt to HVF with
  `hv_vcpu_set_pending_interrupt`.
- The guest sees the Non-secure view of a GIC with two Security states
  (`GICD_CTLR.DS = 0`): every interrupt it can configure is Group 1. The
  GIC implements 5 priority bits, of which the guest can set the upper 4,
  in `ICC_PMR_EL1` as well as in the priority registers.
- **SPIs** go to the VP that `GICD_IROUTER<n>` selects. An affinity that
  matches no VP falls back to VP 0, and 1-of-N routing reads as zero.
- **SGIs** written through `ICC_SGI1R_EL1` reach the VPs whose affinity
  they target.

### MSIs

HVF has no ITS, so PCIe MSIs use a GICv2m frame: a device writes an SPI
number to the frame's `SETSPI_NS` doorbell, and the distributor raises that
SPI. The frame owns a block at the top of the SPI range, 64 SPIs by default.

Windows reserves every MSI-X entry a device advertises, and fails a device
with Code 12 (insufficient resources) when the pool runs out. A virtio
device advertises 64 entries, an NVMe controller asks for vectors in
proportion to the VP count (9 at 8 VPs), and each PCIe root port uses one.
Size the pool for the whole topology with `--gic-msi v2m:<count>`; for
example, `v2m:128` fits a virtio-net NIC, an NVMe controller, and two root
ports at 8 VPs.

```admonish note title="See also"
[PCIe overview](../../emulated/pcie/overview.md) for the MSI controller
options and the PCIe topology flags.
```

## Timers and counters

HVF owns the Arm virtual timer (`CNTV_*`) state. When the timer fires while
a VP runs, HVF exits with `VTIMER_ACTIVATED` and masks the timer; the
backend raises the virtual-timer PPI on the emulated GIC and unmasks the
timer once that PPI is no longer pending or active.

A VP that executes `WFI` leaves `hv_vcpu_run` and waits in OpenVMM. HVF only
reports the timer while the VP runs, so the backend converts the programmed
`CNTV_CVAL_EL0` deadline into a `VmTime` wakeup and re-enters HVF when it
expires.

OpenVMM sets each vCPU's virtual-timer offset to zero, so `CNTVCT_EL0`
reads `mach_absolute_time()` and `CNTPCT_EL0` reads the host counter. The
backend reports the same values when these registers trap.

Hyper-V reference time is derived from that counter and published through
a reference TSC page; see [HVF timekeeping](../timekeeping.md#hvf).

## Hyper-V enlightenments

With Hyper-V enlightenments enabled (the default for UEFI boot, where
`--no-hv` disables them; Linux direct boot enables them with `--hv`), the
backend emulates the Hyper-V interface for Arm64:

- **Hypercalls** arrive as `HVC #1`, or as SMCCC vendor-hypervisor calls
  through `HVC #0`, and are dispatched by `hv1_hypercall`:
  `HvGetVpRegisters`, `HvSetVpRegisters`, `HvPostMessage`, `HvSignalEvent`,
  `HvNotifyLongSpinWait`, and `HvSyncContext`.
- **Synthetic registers** include `VpIndex`, `VpRuntime` (the CPU time the
  VP's thread has used), `TimeRefCount`, `ReferenceTsc`, `GuestOsId`, the VP
  assist and partition info pages, `SyncContext`, the guest crash registers,
  and the SynIC registers.
- **SynIC and synthetic timers** come from `hv1_emulator`. SINT vectors are
  delivered as GIC PPIs; VMBus uses them for its messages and events.
- **Privileges** start from the `hv1_emulator` defaults and add access to
  the VP runtime, VP registers, message posting, and event signaling.
  Windows also requires the APIC-access privilege on Arm64, which has no
  APIC, and resets during boot without it.

`HvNotifyLongSpinWait` and spinning `WFE` sleep briefly only when the VPs
outnumber the host CPUs: otherwise the lock holder is already running on
another host CPU. `HvSyncContext` waits until the targeted VPs that are
running guest code have exited.

Without enlightenments, the backend answers neither the SMCCC call that
identifies the hypervisor nor Hyper-V hypercalls, so guests that probe for
Hyper-V that way, as Linux does, do not find it.

## VP execution

Each VP runs `hv_vcpu_run` on its own thread. The backend handles these
exits:

| Exit | Handling |
| --- | --- |
| Data abort | MMIO: emulated devices, and the GIC distributor and redistributors. |
| `HVC` / `SMC` | Hyper-V hypercalls, SMCCC, and PSCI (`CPU_ON`, `SYSTEM_OFF`, `SYSTEM_RESET`; `CPU_OFF` and `CPU_SUSPEND` are refused). |
| System register | GIC CPU interface, counters, and PMU registers. |
| `WFI` / `WFE` | Wait for an interrupt or timer, or back off a contended spin. |
| `VTIMER_ACTIVATED` | Raise the virtual-timer PPI. |
| Canceled | A forced exit requested by another thread. |

To interrupt a VP, the backend calls `hv_vcpus_exit` only when that VP is in
or about to enter `hv_vcpu_run`. HVF keeps an exit request for a VP that is
not running and makes its next `hv_vcpu_run` return immediately, so kicking
an idle VP would cost it a spurious exit.

HVF does not virtualize the PMU, and the ID registers hide it. The Windows
Arm64 boot manager reads `PMCCNTR_EL0` anyway to calibrate, so the backend
returns a count that advances at roughly 1 GHz. Other system registers the
backend does not model read as zero and ignore writes, with rate-limited
warnings.

## Diagnostics

The OpenVMM console (**Ctrl+Q**) can inspect the backend:

- `inspect -r -l 2 vm/partition/vp`: per-VP state, including
  `in_vcpu_run`, `vcpu_run_exits`, and the GIC CPU interface.
- `inspect -r vm/partition/vp/0/exits`: exits by reason, with hypercalls
  by kind and trapped system registers by register group.
- `inspect -r vm/partition/gicd`: distributor state, including SPI
  pending, enable, and routing state.
- `inspect vm/partition`: partition state, including `oversubscribed` and
  the reference clock's scale and offset.

## Limitations

- No in-place partition reset (see the note under
  [Running guests](#running-guests)).
- No ITS: MSIs are limited to the GICv2m SPI pool.
- No device assignment, and no isolated partitions.
- No PMU beyond the cycle-counter approximation.
- No backend time freeze: the Arm counters and Hyper-V reference time keep
  running while the VM is paused.
- Without Hyper-V enlightenments, no more VPs than host performance cores
  (see the warning under [Running guests](#running-guests)).

## Implementation map

- `vmm_core/virt_hvf/src/lib.rs`: partition, VP run loop, exits, timers,
  and the reference clock.
- `vmm_core/virt_hvf/src/hypercall.rs`: Hyper-V hypercalls and synthetic
  registers.
- `vmm_core/virt_hvf/src/abi.rs`: Hypervisor.framework bindings.
- `vmm_core/virt_support_gic/src/lib.rs`: the GICv3 emulation.
- `vmm_core/virt/src/aarch64/gic_v2m.rs`: GICv2m MSI delivery.
- `build_support/macos/`: entitlements and the signing runner.

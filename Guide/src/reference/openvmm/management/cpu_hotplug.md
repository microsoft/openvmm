# CPU Hotplug

CPU hotplug adds and removes CPUs from a running x86-64 Linux VM on KVM or MSHV.

## Requirements

- A non-isolated Linux direct-boot VM with an IOAPIC, one NUMA node, and SMT,
  VTL2 and VMBus disabled. UEFI support is pending firmware updates, and VMBus
  is not yet supported.
- On MSHV, a host driver with partition scrub (`MSHV_SCRUB_PARTITION`) support.
- On KVM with Hyper-V enlightenments, host support for direct synthetic timers.
- Guest CPU-hotplug support. Linux 6.9 and later only use hot-added CPUs when
  they detect a hypervisor, so enable Hyper-V enlightenments with VMBus off.

## Usage

Enable it with `--hv --no-vmbus --processors 2 --max-processors 8` to start with
two CPUs and allow up to eight. Without `--max-processors`, the CPU count stays
fixed.

Use the [interactive console](interactive_console.md) or [gRPC/ttrpc](grpc.md)
to select specific CPUs:

```text
add-processors 3
remove-processors 1
processor-state
```

The guest controls CPU onlining and must cooperate with removal. Check processor
state for pending removals and errors; accepting a request does not complete it.

CPU 0 cannot be removed. Reboot restores the initial CPU count.
Save/restore, migration, servicing and guest debugging are not supported with
hotplug enabled.

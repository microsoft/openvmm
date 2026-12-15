# CPU Hotplug

CPU hotplug adds and removes CPUs from a running x86-64 Linux VM on KVM or MSHV.
It requires firmware and guest support.

Enable it with `--processors 2 --max-processors 8` to start with two CPUs and allow
up to eight. Without `--max-processors`, the CPU count stays fixed.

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
Save/restore, migration and servicing are not supported with hotplug enabled.

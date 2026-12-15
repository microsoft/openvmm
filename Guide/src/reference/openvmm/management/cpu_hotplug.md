# CPU Hotplug

CPU hotplug adds specific virtual processors and cooperatively removes them
from a running Linux VM, through the console or gRPC/ttrpc.

## Configuration

Opt in when creating the VM. For two boot CPUs and eight possible identities,
add these options to a Linux direct-boot command:

```text
--processors 2 --max-processors 8 --no-vmbus
```

Over RPC, set `ProcessorConfig.processor_count` and
`maximum_processor_count` to the same values. Omit the maximum for static
CPU behavior. Setting it equal to the boot count still enables hotplug.
Capacity and CPU identities cannot change after creation.

Supported configurations are non-isolated x86-64 Linux guests on KVM or MSHV,
with an IOAPIC, one NUMA node, and SMT disabled. VTL2, the guest debugger,
and VM-worker servicing are unsupported. MSHV CPU hotplug requires a host driver
with `MSHV_SCRUB_PARTITION` support. Nested-capable MSHV hotplug also requires
read access to the hypervisor's `NestedGuestState` register. The guest must leave
VMX/SVM on an offlined CPU before re-admission; otherwise re-admission is rejected
until a whole-VM reset clears the active state.
These CPUs use architectural INIT on re-admission, not a full
power-on reset. Whole-VM reset still uses partition scrub.
Nested MSHV with VMBus remains unsupported.
Hosts without partition scrub remain supported for VMs without CPU hotplug.
KVM nested guests require host support for
nested-state initialization. KVM hotplug with Hyper-V
enlightenments additionally requires native direct synthetic timers; the legacy
VMBus clock-event handoff is not used for hotplug.

The counts must satisfy `1 <= boot <= maximum <= 256`; MSHV's maximum is 255.
Other host/backend limits may be lower.

```admonish warning title="Firmware and guest compatibility"
UEFI additionally requires matching mu_msvm firmware with external CPU
namespace support. Incompatible firmware is rejected.

VMBus requires a guest kernel that prepares SynIC resources for CPUs that
become present after boot and supports offlining CPUs carrying channels.
Validate the guest image with device traffic before enabling this combination;
otherwise use `--no-vmbus` (RPC: `disable_vmbus: true`). Disabling VMBus does
not disable all Hyper-V enlightenments.
```

## Add, remove, and observe

In the [interactive console](interactive_console.md), select VP indices:

```text
add-processors 3
processor-state
remove-processors 1
```

This adds CPU 3 without adding CPU 2, then requests removal of boot CPU 1.
CPU 0 cannot be removed. The [RPC equivalents](grpc.md) are
`AddProcessors(processor_indices = [3])`,
`RemoveProcessors(processor_indices = [1])`, and `GetProcessorState()`.
Lists must be nonempty, distinct, and within the configured capacity.

**Possible**, **present**, and **online** are different. OpenVMM publishes
presence; Linux decides when a CPU becomes schedulable. If needed, online the
added CPU inside the guest:

```sh
echo 1 > /sys/devices/system/cpu/cpu3/online
```

Removal requires guest cooperation. Poll until `pending_removal` is empty,
check `error`/per-CPU `errors`, and confirm `present_processors` matches
the requested change. Acceptance is not completion or guest online state.
Re-add is allowed only after guest and host cleanup complete.

Requests are accepted while running or paused; a paused guest cannot complete
ejection until resumed. Additions briefly pause a running VM for initialization.
Conflicting changes are rejected while removal is pending. Guest refusal
before detach leaves the CPU present and can be retried; cleanup or post-detach
failure requires reset. An unresponsive guest is never force-removed on timeout.

## Lifecycle and resources

Pause/resume preserves membership. Reboot/reset restores the boot count.
Save/restore, migration, and VM-worker servicing are unsupported when CPU
hotplug is configured, even before membership changes. Static VMs retain their
existing save/restore behavior. CPUs use the backend's host-derived capabilities
and native TSC frequency; explicit CPU profiles and custom TSC frequencies are
not part of CPU hotplug support.

Only admitted CPUs have execution threads. Removal joins those threads and
releases KVM run mappings. The tested drivers retain native VP objects until
VM teardown; re-add reuses the object for that ID rather than allocating
maximum CPUs at startup. Removal therefore does not free every backend resource.

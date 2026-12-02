# CPU Hotplug

CPU hotplug lets you add and cooperatively remove CPUs from a running Linux
VM through the interactive console or the gRPC/ttrpc management interface.

## Requirements and opt-in

CPU hotplug currently supports non-isolated x86-64 Linux direct boot on KVM
and MSHV, with one NUMA node, SMT disabled, and an IOAPIC. VMBus, nested
virtualization, VTL2, and the guest debugger must be disabled.

```admonish warning title="Supported configuration"
UEFI CPU hotplug is not supported. VMBus must be disabled because the tested
Linux VMBus drivers allocate synthetic-interrupt pages only for CPUs present
at driver initialization, not for newly added CPUs. Hyper-V enlightenments
can remain enabled; disabling VMBus is not the same as disabling them.
```

Configure two counts when creating the VM:

* **Boot count:** the CPUs initially present.
* **Maximum count:** the fixed set of possible CPU identities for this VM.
  This reserves topology and ACPI descriptions, not that many native
  hypervisor VPs or execution threads.

The counts must satisfy `1 <= boot <= maximum <= 256`. MSHV has a maximum
of 255. CPU identities stay stable during resizing.

Hotplug is opt-in. Omit the maximum to retain static CPU behavior; setting
the maximum equal to the boot count still enables hotplug. You cannot enable
it on an already-created static VM or increase its configured maximum.
The restrictions above apply only when hotplug is enabled.

## Configure and request a change

### Command line and interactive console

Add these options to your
[Linux direct-boot](../../devices/firmware/linux_direct.md) command to start
with two CPUs and allow growth to eight:

```bash
--processors 2 --max-processors 8 --no-vmbus
```

Enter the [interactive console](interactive_console.md) with Ctrl-Q and
request four CPUs:

```text
resize-processors 4
processor-state
```

Return to the guest console to online the new CPUs if its policy does not
do so automatically. See [Guest coordination](#guest-coordination).

### gRPC or ttrpc

Both [RPC transports](grpc.md) expose the same operations. In
`CreateVMRequest.config`, include this configuration alongside your Linux
`direct_boot`, memory, and device settings:

```text
processor_config {
  processor_count: 2
  maximum_processor_count: 8
}
disable_vmbus: true
```

`CreateVM` leaves the VM paused. The following sequence starts it and
requests four CPUs; these are RPC calls, not shell commands:

```text
ResumeVM()
ResizeProcessors(processor_count = 4)
GetProcessorState()
```

Resize requests are accepted for running or paused VMs. An addition briefly
pauses a running VM to initialize processors with synchronized clocks, then
restores its prior running state, including after an allocation failure.
An already-paused VM stays paused. This is not a reboot.

## Guest coordination

Distinguish three states:

| State | Meaning |
|---|---|
| Possible | The identity is part of the configured maximum topology. |
| Present | The host has made the CPU available to the guest. |
| Online | Linux has brought it online and can schedule work on it. |

OpenVMM creates and initializes added processors before publishing presence
and notifying Linux through ACPI. A successful resize does not mean Linux
has onlined them. For the two-to-four example, run as root in the guest:

```bash
echo 1 > /sys/devices/system/cpu/cpu2/online
echo 1 > /sys/devices/system/cpu/cpu3/online
cat /sys/devices/system/cpu/present
cat /sys/devices/system/cpu/online
```

To return to two CPUs, use `resize-processors 2` in the host console or
`ResizeProcessors(processor_count = 2)` over RPC. OpenVMM asks Linux to
offline and eject the highest-numbered CPUs. CPU 0 is never removed; boot
APs can be removed, so the minimum requested count is one.

Removal acceptance is not completion. The guest must detach the CPU, the
host must stop execution and join its thread, and the guest must complete
ejection before the slot can be reused.

## Observe completion and handle errors

`GetProcessorState` and the response to `ResizeProcessors` contain:

| RPC field | Meaning |
|---|---|
| `maximum_processor_count` | Immutable capacity. |
| `requested_processor_count` | Most recently accepted target count. |
| `present_processors` | Host-reported present CPU IDs, not Linux's online set. |
| `pending_removal` | CPUs awaiting guest cooperation, host cleanup, or guest completion; failed ejections can remain here. |
| `error` | Reported refusal or ejection failure. |

The interactive `processor-state` command displays the equivalent state.
Poll until `pending_removal` is empty, check `error`, and confirm the
expected present set. Also inspect the guest's online set when you need to
know which CPUs can run workloads.

Invalid counts are rejected. Conflicting requests are rejected while
removal is pending. An unresponsive guest leaves removal pending; OpenVMM
does not force-remove CPUs when a timeout expires. A paused guest cannot
process ejection until resumed.

A refusal before guest detach leaves the CPU present. Once other pending
ejections settle, you can retry; a newly accepted request clears that
reported refusal. Host cleanup failure or guest failure after detach is
quarantined until reset. Do not treat an error with no pending removals as
a successful resize.

## VM lifecycle and resource behavior

Pause/resume preserves CPU presence. Guest reboot or VM reset restores the
configured boot count, not the last requested count. Snapshots, restore,
and VM-worker restart/servicing are unsupported for hotplug-enabled VMs.

Only boot CPUs have native VPs and execution threads initially. Growth
beyond the previous allocation high-water mark creates native VPs at
runtime. Completed removal joins the execution threads rather than parking
them; KVM run mappings are also unmapped.

The tested Linux driver APIs retain native VP objects until partition
destruction. Their handles, and MSHV register-page mappings, remain allocated
up to the historical high-water mark and are reused on re-add. Removing
CPUs therefore does not reclaim every backend resource. VM teardown
releases the partition and its native VPs.

For MSHV hotplug VMs, OpenVMM disables the remote-flush hypercall
recommendation: the root scheduler can otherwise wait for an offline VP
whose execution thread has been removed. Linux uses architectural TLB
shootdowns instead. Other enlightenments remain enabled.

```admonish note title="See also"
[CLI](cli.md), [Interactive Console](interactive_console.md), and
[gRPC / ttrpc](grpc.md) describe their respective interfaces.
The [`openvmm_ttrpc_vmservice` API](https://openvmm.dev/rustdoc/linux/openvmm_ttrpc_vmservice/index.html)
documents the generated VM-service types.
```

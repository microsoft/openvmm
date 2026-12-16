# virtio-mem

Virtio-mem adds and removes guest RAM from a dedicated address window under
host control.

## Configuration

Set `max` on `--memory` or on an individual `--numa` entry, then explicitly
attach a virtio-mem device for that node with an explicit transport:

```bash
openvmm --kernel path/to/Image --initrd path/to/initrd \
  --memory size=2G,max=8G \
  --pcie-root-complex rc0 --pcie-root-port rc0:mem0 \
  --virtio-mem node=0,bus=pcie:mem0
```

This VM starts with 2 GiB and reserves a 6 GiB window. `max` is the
**total** limit and cannot be smaller than `size`. Omit `max` or set it equal
to `size` for fixed RAM with no device. Every node with additional capacity
requires exactly one explicit memory controller; capacity alone never creates
a device. Unknown nodes, nodes without growth capacity, duplicate controllers,
and missing controllers are configuration errors. `bus=pcie:<PORT>` attaches
through the existing PCIe topology. Use `--virtio-mem node=0,bus=mmio` for
an explicit virtio-MMIO device without a PCIe port. The standard virtio bus
choices `pci`, `vpci`, and `auto` are also accepted. Neither `node` nor `bus`
has a default; a PCIe attachment never silently falls back to MMIO.
Its window is not boot RAM; the initial target
and plugged size are both zero. The guest driver chooses which blocks to plug
after a target increase. Targets apply only to the window, so shrinking to
zero never removes startup RAM.

Private backing uses the existing single-VA-mapper restriction: it cannot be
copied into secondary or remote guest-memory mappers. Host NUMA placement and
optional THP apply to the node's memory. On Linux, nodes can use different
backing policies. Enabling growth on any node enables reclaim for the whole VM.
Prefetch and existing RAM backing files are therefore unsupported even on
fixed-size nodes.

On Linux, shared hugetlb backing is supported per node. Startup RAM consumes
pool pages during VM creation, while initially unplugged growth capacity
does not reserve them.
PLUG allocates pages before exposing RAM and UNPLUG returns them to the pool.
Pool pressure returns BUSY without changing the plugged count, allowing the
guest to retry. Private hugetlb backing is unsupported.

The window is separate from firmware-enumerated boot RAM and is not a PCI BAR.
The full window remains available for the guest to select blocks from; lowering
the target does not shrink the usable address extent.

The device block size is 2 MiB, or the backing hugepage size if larger.
Additional capacity (`max - size`) and runtime targets must be multiples of the
device block size. OpenVMM aligns the guest address window and rounds its length
up to the larger of 128 MiB and the device block size. The extra address space
does not increase the plug limit. A Linux guest with larger memory-hotplug
blocks may not be able to use the entire window or reach every target.
For example, 1 GiB hugetlb backing uses 1 GiB device blocks and target increments.
Backing extents must also satisfy the memory owner's alignment requirements.

Each node's boot RAM is followed by its aligned, contiguous growth window
before the next node is placed. Fixed address holes can split boot RAM or
force a growth window farther up. High MMIO is placed after all nodes' RAM.
Changing configured maxima can move later nodes and MMIO; runtime resize does
not change the reserved layout.

### Windows hosts

Use private anonymous RAM throughout the VM, for example
`--memory size=2G,max=8G,shared=off --virtio-mem node=0,bus=mmio`.
Windows reserves VA for the full capacity but commits only plugged RAM.
Unplug drains host accesses and decommits pages without releasing the
reservation. Replug commits zero-filled pages with the backing's host NUMA
preference. Commitment pressure returns BUSY after partial commitment is
rolled back.

With `thp=on`, hypervisors that resolve memory faults can promote plugged
2 MiB ranges on first write. Replug rearms promotion; unplugged pages cannot
trigger it. Shared sections and explicit large pages are unsupported with
Windows reclaim.

### Multiple windows and guest NUMA nodes

Set a maximum and attach a device for each node that should have a window:

```bash
openvmm --kernel path/to/Image --initrd path/to/initrd \
  --processors 4 --numa 'size=2G,max=6G,vps=[0-3]' \
  --numa 'size=0,max=4G,vps=[]' \
  --pcie-root-complex rc0 \
  --pcie-root-port rc0:mem0 --pcie-root-port rc0:mem1 \
  --virtio-mem node=0,bus=pcie:mem0 --virtio-mem node=1,bus=pcie:mem1
```

Node 1 has neither boot RAM nor CPUs: its memory is supplied only through
virtio-mem. Each device has its own target, state and runtime inspect path.
There is one growth window and one controller per node. Devices are attached
at VM creation; runtime resizing changes the target, not the PCI topology.

Multi-node virtio-mem requires ACPI Linux direct boot or UEFI. The device
advertises `VIRTIO_MEM_F_ACPI_PXM`, with `node_id` set to the allocation's ACPI
proximity domain, not its host NUMA binding. SRAT describes every dynamic
window as enabled and hot-pluggable, including dynamic-only nodes; those
affinities do not expose the window as usable boot RAM. The guest OS may
number its NUMA nodes differently from ACPI proximity domains.

Single-node non-ACPI boot retains the no-proximity-feature behavior. Proximity
domains advertised by virtio-mem must fit its 16-bit `node_id` field.

## Runtime resizing

RPC clients call `ResizeRAM` with a guest NUMA node index and `memory_bytes`,
the desired **total** RAM for that node, including its fixed startup RAM.
The total must be between startup RAM and the configured maximum, with the
dynamic portion aligned to the device block size. Unknown or fixed-only nodes
are rejected. Success means the target was accepted, not that the guest has
finished resizing; cancelling the RPC does not undo an accepted target.

Request `Memory` from `PropertiesVM` and read its `memory` list to observe each
node's startup, maximum, requested, and actually plugged byte counts. These
are not host RSS or guest-OS onlined-memory measurements. Nodes are sampled
separately, not as one atomic VM-wide snapshot. Successful queries always
return definite byte counts. Query failures are returned as RPC errors,
not encoded as another memory state.

Use the existing host inspection interface to change the target. Find the
virtio-mem transport with `inspect -r` in the OpenVMM interactive console.
PCIe transport nodes are named `pcie:<PORT>-virtio`; MMIO nodes are named
`virtio-mem-<BASE>`. Relative to the selected node,
update `device/worker/requested_size` with a
decimal byte count and read `device/memory/plugged_size` for the actual count:

```text
inspect <DEVICE_PATH>/device/worker/requested_size -u 1073741824
inspect <DEVICE_PATH>/device/memory/plugged_size
```

The target must remain block-aligned and at or below `max - size`. Invalid updates
leave the old target unchanged. Updates notify an initialized guest, including after
queue stop/resume; lowering the target does not forcibly unplug memory.
The plugged count reflects completed backing transitions, not host RSS.
Configuration reads and management queries do not wait for an in-flight
plug or unplug operation to finish.

## Guest behavior and limits

Use a Linux guest with `CONFIG_VIRTIO_MEM` and memory-hotplug support. The device
requires negotiation of `VIRTIO_MEM_F_UNPLUGGED_INACCESSIBLE`: the guest must not
access unplugged blocks.

Target changes are cooperative. Linux must evacuate pages before unplugging
blocks and may not immediately reach a lower target. Host-side page locks cause
BUSY responses rather than discarding memory still used by I/O.

```admonish warning
The Linux prototype retains VA and partition mappings. Shared backing is reclaimed
by punching file holes; private anonymous backing uses `MADV_DONTNEED` on its
owning mapper. Accessing unplugged blocks can allocate host memory again.
This is not a hard memory limit against a nonconforming guest.
```

Unplugged blocks cannot acquire new direct cached translations. Previously
admitted accesses finish before backing is reclaimed. Ordinary uncached access
may still succeed on Linux through the retained mapping.

Resetting or rebinding the virtio device preserves plugged memory and contents.
A full VM reset clears dynamic RAM after devices stop; ordinary boot RAM is
unaffected.

An unrecoverable backing failure disables further resizing. OpenVMM reports
the cause in host logs and device inspect. `DEVICE_NEEDS_RESET` notifies the
guest, but neither device nor VM reset clears the failure. Recreate the VM
to recover.

External RAM files and snapshot restore cannot be combined with growth.
Isolation/VTL2, assigned devices, external vhost-user memory sharing,
`dump-state`, save/restore, and servicing are not supported. Persistent suspend
is not advertised.
RPC clients attach `VirtioDevice.mem = VirtioMem { node: ... }` through
`VMConfig.pcie`, and set `max_memory_mb` alongside
`memory_mb` in `VMConfig.numa_config.nodes[].memory`. Both configuration
sizes are in MiB; runtime resize and query sizes are in bytes. Omitting the
maximum means fixed RAM. The legacy `VMConfig.memory_config` has no maximum
and does not support configuring memory growth.

## Integration testing

The packaged direct-boot test kernels enable memory hotplug/removal and
virtio-mem. Run the focused Linux guest scenarios with the normal artifacts:

```bash
cargo xflowey vmm-tests-run --filter "test(virtio_mem_)"
```

Custom kernel overrides must retain `CONFIG_MEMORY_HOTPLUG=y`,
`CONFIG_MEMORY_HOTREMOVE=y`, and `CONFIG_VIRTIO_MEM=y`.

For implementation interfaces, see
[`virtio_mem`](https://openvmm.dev/rustdoc/linux/virtio_mem/) and
[`RamControl`](https://openvmm.dev/rustdoc/linux/vmcore/ram_control/trait.RamControl.html).

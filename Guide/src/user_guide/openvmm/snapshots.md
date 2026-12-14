# Snapshots

OpenVMM supports saving and restoring VM snapshots, allowing you to capture
the complete state of a running VM and resume it later.

## Overview

A snapshot captures three required pieces of state and may pair writable
microVM scratch:

- **Guest RAM** — the full contents of guest memory
- **Device state** — the saved state of all emulated devices
- **Manifest** — metadata describing the snapshot (architecture, memory size,
  VP count, page size, etc.)
- **Scratch** — the exact microVM writable image when capture occurs after mount

These are stored as three required files and one optional paired file:

| File            | Contents                                    |
|-----------------|---------------------------------------------|
| `manifest.bin`  | Protobuf-encoded snapshot metadata          |
| `state.bin`     | Serialized device state                     |
| `memory.bin`    | Memory backing file                         |
| `scratch.img`   | Paired microVM scratch, when declared       |

MicroVM manifests also record the NVX time ABI contract: the declared TSC and
LAPIC rates, the capture anchor (VP 0's TSC paired with host UTC and host
monotonic time), the interval from the saved VM-time cut to that anchor, the
capture host's identity, and the CPU profile with the effective CPUID that the
guest observes. Every snapshot, microVM or standard machine, is manifest
version 1, and restore accepts only version 1 (`E_SNAPSHOT_VERSION`). See
[Time and CPU compatibility](#time-and-cpu-compatibility).

## Prerequisites

Host-driven snapshots require **file-backed guest memory**. Pass `file=<PATH>`
in the `--memory` option when launching a standard VM. A microVM launched with
`--snapshot-destination` automatically creates temporary file-backed RAM in
the destination's parent directory when no backing file was supplied. Capture
with sandbox blocks additionally requires
`--snapshot-tier platform|workload-start|instance-checkpoint`. Platform and
workload-start snapshots are reusable clones; instance checkpoints are
single-use resumes.

A workload-start or instance-checkpoint capture binds its read-only layers and
paired scratch to the storage generation that
`--snapshot-generation-id <32-HEX-DIGITS>` supplies, and each restore of the
snapshot states that generation again with `--restore-generation-id`. OpenVMM
never reads a block to identify it, and the generation does not authenticate
bytes by itself: the storage owner must keep it immutable and bound to the
exact files. A platform capture binds no block and needs no generation.
Paired scratch defaults to private copying; `--snapshot-scratch-restore-mode`
records `private-copy`, reflink-only `copy-on-write` for workload-start clones,
or `direct-claimed` for instance checkpoints.

```admonish note
OpenVMM copies a user-supplied memory backing file into `memory.bin`, using
file cloning when the filesystem supports it, so the backing file and the
snapshot directory can be on different filesystems. A host-driven save copies
whatever file is at the backing file's path, so don't move or replace that file
while the VM runs. Automatically allocated microVM RAM is created on the
snapshot destination's filesystem, so that OpenVMM can promote the exact RAM
file by hard link; a filesystem without hard-link support falls back to
copying. Keep the backing file outside the snapshot directory: the snapshot
directory must not exist before the save.
```

## Saving a snapshot

Start a VM with file-backed memory:

```bash
cargo run -- \
  --uefi \
  --uefi-firmware path/to/MSVM.fd \
  --vmbus-scsi id=scsi0 \
  --disk memdiff:file:path/to/disk.vhdx,on=scsi0 \
  --memory size=4096M,file=path/to/memory.bin \
  --processors 4
```

Once the VM is running, open the interactive console and issue a save command,
specifying the output directory:

```text
save-snapshot path/to/snapshot-dir
```

OpenVMM writes and flushes `manifest.bin`, `state.bin`, and `memory.bin` in a
uniquely named sibling staging directory, and then atomically renames the
completed directory to the specified path. Host-driven saves and user-supplied
microVM backing use an independent memory copy; automatic microVM backing uses
its exact RAM file when the filesystem supports hard links. The destination
must not already exist, so existing data is never overwritten, but its parent
directory must, since OpenVMM doesn't create missing directories; the save
checks both before it pauses the VM. It also fails rather than replace a
directory that appears at the destination while it runs, even an empty one.
The rename is the commit point: if saving fails before it, nothing is published
at the destination. If only flushing the destination's parent directory fails
after it, the save fails, but the snapshot is published, and the VM stays
paused as after a successful save.

On Windows, NTFS zero-fills a file below any write that starts past the file's
valid data length, and a newly created RAM backing file has none. Capture
therefore first marks every page of the writable guest RAM views modified,
without changing its contents and on up to eight threads for large ranges, and
then flushes the whole range with one ascending `FlushViewOfFile`. The flush
writes each page once, in large sequential writes, whatever the guest's
dirty-page layout, so a 128-MiB guest writes at most 128 MiB. Flushing disjoint
ranges concurrently instead let NTFS zero ranges that another range then wrote
again, and flushing scattered dirty pages serially issues one small,
latency-bound write per run. Pages of read-only views, such as deferred-protect
windows that the guest never wrote, are flushed as they are. Marking faults in
the pages of writable views that the guest never touched, so the file cache
holds the whole range after capture. An error prevents publication. The
subsequent file and directory durability barriers are unchanged.

The Windows-only `sparse_mmap` test `profile_fragmented_file_flush` reproduces
the fragmented writeback workload with alternating dirty 4-KiB pages in a new
128-MiB file. It compares the former policy, which flushed bounded-parallel
ranges without marking their pages, with the current flush, including the
subsequent file sync, and verifies the persisted bytes. Run it on an otherwise
idle host:

```text
cargo nextest run --profile agent --release -p sparse_mmap --run-ignored only -E "test(profile_fragmented_file_flush)" --success-output immediate
```

Timing output is diagnostic, not a portable assertion or proof that an
external storage-throttling condition has been eliminated.

```admonish warning
After a host-driven save, the VM remains **paused**. Guest-requested microVM
capture instead terminates the source process after publication commits.
If publication fails, OpenVMM removes the staging directory, its manifest
first, so that restore cannot open what a failed removal leaves behind. It
resumes the source only once it has proved the removal of any staged manifest
and, once automatic-RAM publication has tried to create its staging link, of
the complete directory; otherwise, it terminates the source instead.
```

A save fails, before it publishes anything, when a vCPU holds state that the
saved state cannot represent. A KVM vCPU of an AMD host whose global interrupt
flag (GIF) is clear is one: the saved state has no GIF, so a restore would run
the vCPU with GIF set, deliver at once the interrupts and NMIs that the guest
held off, and lose an INIT that KVM held latched behind the flag. Only a guest
with SVM can clear GIF, but a KVM that uses virtual GIF and predates Linux 7.1
also runs the `CLGI` of a guest without it. A save also fails for such a vCPU
whose GIF KVM cannot report, as a kernel without `KVM_GET_NESTED_STATE` cannot,
since it cannot tell whether the save would lose the flag. A guest-requested
capture that fails this way rolls back, so the guest continues, and where GIF
is clear it can request the capture again once it has executed `STGI`.

A guest-requested capture also fails before it commits, and the source resumes,
on KVM when a VP holds an INIT or a SIPI that it has not accepted yet. Saving
the VP would accept an event that another VP sent it after it stopped between
reading its registers and the rest of its state, so the snapshot would hold the
registers from before the event and the rest from after it. An INIT that SMM
blocks stays pending, as one behind a clear GIF does, and the saved state has no
place for it, so a restore would lose it. The guest can request the snapshot
again.

A save on KVM also fails for a vCPU that is in system management mode (SMM) or
has a system management interrupt (SMI) pending, which a guest can cause by
sending an interrupt with the SMI delivery mode: an IPI, an I/O APIC entry, or a
device's MSI. The saved state holds neither, so a restore would lose the SMI, or
run the registers of the SMM handler outside SMM and never return to the code
that the SMI interrupted. A guest-requested capture that fails this way rolls
back, so the guest continues and takes the SMI as it would have without the
capture.

Where KVM has SMM, OpenVMM maps guest RAM into both of KVM's address spaces, the
normal one and the one that a vCPU uses while in SMM, so that a guest that sends
itself an SMI takes it and runs its own handler, from RAM at SMBASE, until the
handler executes `RSM`. A vCPU that takes an SMI saves the state that it
interrupts at SMBASE through the SMM address space, and KVM marks the VM dead
when no RAM is there: `KVM_RUN` fails with `EIO`, and so does every later ioctl
of the vCPU, as observed on Linux 6.18.57. A VM with private memory, such as an
SEV-SNP VM, keeps its RAM in the normal address space alone, since KVM does not
support SMM with private memory. A capture that meets a vCPU in its handler
fails, and the guest can request it again once the handler has executed `RSM`.

A save on MSHV or WHP fails for a vCPU that the hypervisor stopped while it
delivered a software interrupt (`INT n`), a software exception (`INT3` or
`INTO`), or a privileged software exception (`INT1`): the hypervisor holds the
event with the length of the instruction that raised it, which the saved state
has no place for, so a restore would lose it. KVM holds no such event, and runs
the instruction again instead. A guest-requested capture that fails this way
rolls back, so the guest continues, takes the event, and can request the
capture again.

While a guest-requested snapshot boundary is held, VM-worker management RPCs
that can change VM state are rejected rather than queued. This includes memory
writes, pause/resume, reset, interrupt injection, hotplug, and state dumps.
Snapshot lifecycle RPCs and memory reads remain available. Mutating RPCs with
an error result, pause among them, report that the boundary is active;
clear-halt and NMI requests report a reply-channel error because their result
types cannot carry an application error. Retry a rejected operation after the
boundary is released; ordinary paused VMs are not subject to this restriction.

The snapshot lifecycle RPCs must follow the capture's order. The worker
rejects a snapshot quiesce outside a guest-requested boundary, without
stopping the VM, and refuses to release the boundary of a VM that it has
quiesced, which only the rollback of a failed capture runs again. It also
rejects a rollback outside a boundary without starting the VM, so a paused VM
runs again only through a resume.

## Restoring a snapshot

To restore, pass the snapshot directory with `--restore-snapshot`:

```bash
cargo run -- \
  --uefi \
  --uefi-firmware path/to/MSVM.fd \
  --vmbus-scsi id=scsi0 \
  --disk memdiff:file:path/to/disk.vhdx,on=scsi0 \
  --memory size=4096M \
  --processors 4 \
  --restore-snapshot path/to/snapshot-dir
```

`--restore-snapshot` verifies and opens `memory.bin` from the snapshot
directory, so `file=...` should not be specified in `--memory` (the two options
are mutually exclusive). Guest writes use a private copy-on-write mapping and
do not modify the snapshot artifact.

Saved virtio-console listener attachments may be rebound to fresh restore-time
listener paths. The replacement must retain the saved stable attachment ID,
attachment kind, backend kind, reconnect policy, required flag, length, and
timeout; only the listener endpoint identity may change. Restore callers use
`--virtio-console listen=<FRESH-ENDPOINT>` and, for an authenticated control
listener, `--microvm-control-console listen=<FRESH-ENDPOINT>` with
`--microvm-control-auth-stdin`. OpenVMM validates an approved replacement
without reopening or canonicalizing the captured listener path, so the source
generation's private directory need not survive until restore. Client and
inherited-provider attachments retain their stricter saved identity
requirements. A disconnected boot console, which `--virtio-console none`
captures, may take a listener at restore,
`--virtio-console listen=<FRESH-ENDPOINT>`: a Unix socket beside the snapshot
directory, or a named pipe in the `//./pipe/openvmm-microvm-<NAME>` namespace,
as a saved listener must be. The device is the one that the snapshot saved, so
the listener keeps discarding guest TX while no client is connected, and a
restored guest never waits for a client that went away. A disconnected console
takes no other attachment, and a disconnected control console stays
disconnected.

MicroVM orchestrators can add `--restore-ready-path <PATH>`. OpenVMM connects
to an existing Unix domain socket on Linux or named pipe on Windows and writes
`OPENVMM_RESTORE_READY_V1\n` after restore validation, attachment resolution,
and state-unit startup, and before it releases a restored vCPU. Gated microVM
restores publish it at the same point, with host input still gated: the
guest's post-restore repair and its acknowledgement follow the event, so the
event does not show that the guest has repaired its state or that host input
reaches it. The event is single-use and is not serialized.
Failure to write and flush it stops the started units and fails restore without
releasing gated input. The peer must accept and read while resume is in
progress; on Windows, flush completion waits until the named-pipe peer consumes
the complete frame.

Restore completes the restoration of every device before any vCPU runs, even
when the VM stays paused: invalid device state, or a host resource that a
device's state refers to and that OpenVMM cannot reacquire, fails the restore
itself. Restoring starts no virtqueue, and no virtio device drives its interrupt
line: one whose line holds a level, as a legacy virtio-mmio device's line or a
PCI device's INTx does, drives the line to the status that it restored only when
the VM first runs, once every device and interrupt controller has restored its
state. Each device starts its queues when the VM first runs, and the resume
waits for them before any vCPU runs. A queue that fails to start then, such as
one whose network backend cannot create its queues, fails the resume: OpenVMM
stops the devices that started again and logs the failure, no vCPU runs, and the
restore publishes no readiness event. The devices keep the state that this stop
leaves, which includes the progress of a queue that started and completed
pending requests before another failed, so a later resume starts their queues
again where they stopped, and a save of the paused VM saves that state.

A restore gives a KVM VP the NMIs that it held pending at capture, which can be
two: a second NMI that reached the VP before it ran, which KVM injects once the
guest's handler for the first returns. KVM reports both only from Linux 6.4 on;
an earlier kernel reports whether an NMI is pending, so a capture on it holds
one. A snapshot that an earlier OpenVMM captured holds no count, and
restoring it gives the VP the one pending NMI that it always did. An earlier
OpenVMM ignores the count in a later snapshot, so the guest loses an NMI,
silently. The snapshot has no version for this; see [Fields of an
element](../../dev_guide/snapshot_format.md#fields-of-an-element). A backend
that holds at most one pending NMI refuses a snapshot that holds two, which only
a damaged or crafted snapshot of another backend does, since a restore requires
the backend that captured the snapshot.

A KVM VP can also hold an exception that it has queued but not injected yet.
OpenVMM does not enable `KVM_CAP_EXCEPTION_PAYLOAD`, so KVM restores an
exception only as injected, which the VP delivers when it next runs, as it would
have delivered the queued one. A save therefore records an exception, queued or
injected, as the injected one alone, and a restore injects it. A snapshot that
an earlier OpenVMM captured records a queued exception as both pending and
injected, which restores the same way, so it restores as before, and an earlier
OpenVMM restores a later snapshot as it did. A restore refuses any other pending
exception, which KVM would silently drop, and an injected `#BP` or `#OF`, which
KVM never saves, before it changes the VP's activity. Only a damaged or crafted
snapshot holds one, since a restore requires the backend that captured the
snapshot.

A KVM VP on an Intel CPU can hold an interrupt shadow of either kind. A `MOV SS`
or `POP SS` leaves a shadow that also blocks NMIs and suppresses certain debug
exceptions at the next instruction boundary, and an `STI` that finds `IF` clear
leaves one that does not. A capture records the kind of an `STI` shadow only,
and a restore of a shadow that is given no kind sets a `MOV SS` shadow, as it
always did, so a snapshot that an earlier OpenVMM captured restores as it did.
An earlier OpenVMM ignores the kind in a later snapshot and sets a `MOV SS`
shadow, which holds an NMI off for one more instruction and loses an
instruction breakpoint at that instruction. The snapshot has no version for
this; see [Fields of an
element](../../dev_guide/snapshot_format.md#fields-of-an-element). KVM on an AMD
CPU, whose one kind of shadow has no kind to record, and MSHV and WHP, whose
interrupt state has one bit for both, record none. A backend that cannot hold
the kind refuses a snapshot that holds one, which only a damaged or crafted
snapshot of another backend does, since a restore requires the backend that
captured the snapshot.

A restore also refuses a saved VM or vCPU state that holds an element that the
partition does not have, such as SynIC state for a microVM, whose partition has
no Hyper-V enlightenments, or an MSR that the destination's KVM does not list
(see [VP state
elements](../../dev_guide/snapshot_format.md#vp-state-elements)). A save holds
only the elements that its partition has, so only a snapshot that was edited, or
that a host captured whose backend could access an MSR that the destination's
cannot, holds one. The restore of the VM state, and of each vCPU's state, checks
all of its elements before it sets any of them. OpenVMM does not abort: the
restore fails with an error in the phase `restore check` that names the first
element that the partition lacks, and no vCPU runs. The refused state is left as
it was, but the VM state and the other vCPUs' states may already be restored, so
the VM is reset or discarded, as after any failed restore.

For a tiered microVM restore, and for a restore that replaces the network
policy of a snapshot without a tier, OpenVMM starts device workers with
network, control, and filesystem input gated. The guest performs post-restore
repair and writes the existing snapshot port (`0x605`) to acknowledge
completion.
OpenVMM stops at that exact post-write boundary, completes the deferred write
while the vCPU is stopped, and then releases device input before resuming the
vCPU. Until then, the guest's virtio-fs requests wait on their virtqueues, so
repair must not wait for a virtio-fs reply. Resetting a device does not release
its input either: a device that the guest resets and starts again before the
acknowledgement stays gated until OpenVMM releases device input. The
acknowledgement is bounded by
`--restore-gate-timeout-ms` (60000 milliseconds by default), but the release
of device input that follows it is not. A control-console
host can connect while input is gated, but OpenVMM reads its authentication
only after the release, so its `--microvm-control-auth-timeout-ms` deadline
starts over when the gate releases. Platform manifests
leave read-only layer identities unbound, while later tiers bind every block
to the storage generation of their capture, which the restore must state with
`--restore-generation-id`. A platform restore also presents the captured
capacity of its
`distro` block before any vCPU runs, so one platform snapshot serves images of
any length up to that capacity. An image with the captured logical and
physical block sizes may be shorter, and reads past its end, including the tail
of a request that crosses it, return zeros. OpenVMM rejects a longer image and
never resizes, pads, or writes the image file. A platform restore may also
declare its fresh scratch absent with `--restore-absent-scratch`, for a clone
that never writes it, such as one that keeps its upper layer in RAM. OpenVMM
then attaches the scratch device with no file, at the captured length and
block sizes. The device stays writable, as the guest negotiated it, but reads
return zeros and writes fail with an I/O error: OpenVMM never drops a write or
keeps one in host memory. Only a platform snapshot's fresh scratch may be
absent, and a scratch file, when given, keeps the exact captured length. A
platform snapshot, or a snapshot without a tier, whose NIC was captured with a
complete deny-all policy, `--network-egress deny` and `--host-loopback deny`
without egress rules, a proxy, or ingress, is a NIC template: with
`--restore-network-policy`, each restore installs the policy of its own
restore options, which may publish its listeners and forward host ports,
instead of the captured one. OpenVMM validates that policy as at a cold boot
and installs it before any vCPU runs, and the NIC keeps its captured identity.
A snapshot without a tier may hold a workload that has already run, but under
the complete deny-all that workload had no connectivity, so nothing in the
snapshot depends on the policy, and such a restore grants the workload
connectivity that it never had. Every other networked restore requires the
captured policy. An instance-checkpoint restore attempt atomically creates
`resume.claim`; subsequent restores are rejected. The claim is committed after
artifact and configuration validation but before worker construction, so the
restore attempt remains consumed if later worker startup fails.

The no-ACPI microVM portb contract exposes a process-local 16-byte generation
ID. Status bit 5 advertises the feature; writing `0xa6` to status port `0xea`
and reading 16 bytes from data port `0xe9` returns the ID. It is repeatable
within one process and is never restored from snapshot state. A restore derives
the ID from the first 16 bytes of the restore packet's fresh entropy, so the
guest can reject an unchanged clone identity, reseed Linux, refresh runtime
identifiers, and acknowledge the input gate without another PMIO transfer.

Every microVM restore exposes a restore packet, version 1. Status bit 1
advertises it, and writing `0xa5` to the status port selects it for reading
from the data port. Its 24-byte little-endian header holds:

- the magic `OVR` and the version;
- flags: bit 0, the downtime came from host UTC; bit 1, a memory target;
  bit 2, the guest must acknowledge the restore through port `0x605`; bit 3,
  a test hook is active; bit 4, the packet carries network settings; bit 5,
  the packet ends with an activation record;
- the online-VP target (0 for none), the memory-range count, and the network
  byte;
- the generation counter (`u32`), which is 0 at cold boot and one more than
  the snapshot's at each restore;
- the TSC rate deviation (`i32`, ppm scaled by 2^16), which is 0 in the time
  ABI's reference-time mode; and
- the downtime in nanoseconds (`u64`).

The `(u64 GPA start, u64 length)` memory ranges, 64 bytes of fresh entropy, and
a 16-byte DNS server follow the header, and then, with flag bit 5, the
activation record: its length (`u32`), then its bytes. Status bits 2, 3, and 4
report an online-VP target, a memory target, and one or more memory ranges, so
a zero-range target can skip post-restore repair. The packet carries no host
UTC: the guest sets its clock from a time sample.

A restore whose `--restore-network-policy` replaces the network policy of a
snapshot without a tier sets flag bit 4: the packet carries the network
settings of the restore's policy, which a cold boot names on the command line
that the restore keeps, and which a NIC template's guest never learned. The
network byte's bits 0 and 1 give the family of the guest's DNS server, 0 for
none, 1 for IPv4, or 2 for IPv6, and bit 2 asks the guest to announce its
listeners, as `virtnet_dns=` and `virtnet_ingress=` do at a cold boot; the
other bits are zero. The DNS server is an IPv6 address, or an IPv4 address and
12 zero bytes, or zeros without a server. Such a restore requires the guest's
acknowledgement, which the guest gives once it has applied the settings. Every
other restore, a platform clone's included, leaves flag bit 4 clear and the
network byte and DNS server zero.

A platform restore with `--restore-activation-record <PATH>` sets flag bit 5:
the packet ends with the bytes of that file, 1 to 1024 of them, the clone's
activation record, which gives the clone the settings of its own launch.
OpenVMM reads the file before any vCPU runs, and passes its bytes to the guest
without interpreting them, so they must carry no secret. Such a restore
requires the guest's acknowledgement, which the guest gives once it has read
the packet. Every other restore leaves flag bit 5 clear, and its packet ends
with the DNS server, as before the flag. A guest that predates the flag
refuses a packet that sets it, whose bit 5 it reserves, rather than ignore its
record.

Status bit 6 advertises the time sample. Writing `0xa7` to the status port
latches a 48-byte little-endian sample, version 1:

- the version, flags (bit 3: a test hook is active), the status of host UTC
  (0 unknown, 1 synchronized, 2 free-running, 3 unreliable), and a reserved
  zero byte;
- the generation counter (`u32`);
- host UTC in nanoseconds since the Unix epoch (`u64`), and the guest clock
  at the same instant (`u64`), which OpenVMM pairs on the host: the guest
  TSC, or in the time ABI's reference-time mode, reference time in 100 ns
  units;
- the most those two instants can differ, in nanoseconds (`u32`);
- a disruption counter (`u32`), which changes when host UTC steps, the host
  resumes from a suspension, the guest TSC's offset from the host TSC
  changes, or, in the reference-time mode, a capture rolls back;
- the host's clock correction (`i64`): how fast host UTC runs against the
  guest clock, the guest TSC counted at the declared rate or reference time,
  minus one, in ppm scaled by 2^16; and
- a bound on the error of that correction (`u32`, ppm scaled by 2^16) and
  the time service's bound on the error of host UTC (`u32`, microseconds),
  each `0xffffffff` when unknown.

The guest reads it from window port `0xeb`, so samples never interleave with
console input on the data port. The selected packet and the window can be
read one, two, or four bytes at a time.

A microVM template may opt into restore-time vCPU activation by booting with an
explicit canonical `maxcpus=1`, `2`, `4`, or `8` value below or equal to its
configured VP capacity. The snapshot records that boot-online count while its
topology, APIC IDs, and saved VP inventory remain fixed at capacity.
`--restore-processors <COUNT>` requests the contiguous online prefix
`0..COUNT-1` and must satisfy `boot-online <= COUNT <= capacity`. The guest
onlines and verifies that prefix before acknowledging the restore gate.
On MSHV, an explicit target instantiates and binds only that VP prefix; saving
such a reduced-prefix runtime is unsupported. MSHV restores without an explicit
target, and all KVM and WHP restores, instantiate the full VP capacity.
Platform snapshots support the same opt-in. Their command line may carry one
`maxcpus=` token, which must be the canonical form of the recorded
boot-online count, so each clone of one platform capture can bring its own
prefix online, as each clone can expand its RAM with `--restore-memory`.
A microVM restore sets the TSC of every instantiated VP in one synchronized
operation before any VP runs: each TSC continues from the capture anchor,
advanced by the host downtime at the declared rate. KVM sets one common TSC
offset; MSHV and WHP freeze partition time, write the same TSC to every VP,
and resume partition time. Every backend reads each VP's TSC back and rejects
a restore whose values differ (`E_TSC_SYNC_READBACK`), and each one-shot LAPIC
timer, which the restore holds until then, continues from its count at the
capture anchor, advanced by the same downtime, and runs with the TSC. The guest
TSC is never scaled, and RDTSC is never trapped or emulated.
VM time and the RTC stop with the state units shortly before the public
capture anchor. Every snapshot records that cut-to-anchor interval, measured
on the host monotonic clock that the anchor samples, and a restore adds it to
the VM-time and RTC advancement; a capture that cannot recover the interval
fails. VM time then runs from the instant at which the TSCs run again, rather
than from the later start of the VM: the restore anchor on KVM, and on MSHV and
WHP, which write the TSCs with partition time frozen, the instant at which
partition time resumes. The time that the restore takes to start the VM thus
does not shift the emulated devices' timers relative to the TSC. The RTC
keeps its time at the cut, and its alarm, periodic, and update interrupts
keep their deadlines in VM time, so they keep their phase across a restore.
Snapshots without the explicit capture-time `maxcpus` opt-in reject a restore
target. This is not a runtime hotplug API and cannot add VPs absent from the
saved topology.

```admonish warning
Snapshots do not contain or validate checksums of `state.bin`, `memory.bin`,
`scratch.img`, or the read-only layers. Restore still requires regular files,
bounded manifest and state decoding, exact artifact and block lengths, and a
compatible machine contract, but same-length payload changes are not detected.
The layers and paired `scratch.img` that a snapshot binds share one
caller-authenticated storage generation, which OpenVMM never reads a block to
verify, so it relies on the storage owner to keep that generation immutable and
correctly bound. Protect snapshot directories with host access controls.
Integrity or authentication for export and transport must be supplied outside
the snapshot format.
```

Pass the same boot flags and files that were used at save time (for example
`--uefi` and `--uefi-firmware`, or `--kernel` and `--initrd`). Restore does
not run the firmware or kernel loader, but they are used if the restored VM is
later reset.

```admonish note
The `--memory` and `--processors` values must match the values recorded in
the snapshot manifest. If they do not match, OpenVMM will report a
validation error and refuse to start.
```

## Time and CPU compatibility

Every microVM uses the NVX time ABI 1. The guest sees a minimal Hyper-V
identity: CPUID leaves `0x40000000` through `0x40000005`, explicit zero leaves
`0x40000006` through `0x4000000f` and `0x40000080` through `0x40000082`, and
identity MSRs that return the declared TSC rate (`0x40000022`) and LAPIC rate
(`0x40000023`). Linux takes both rates from these MSRs, so a cold-boot kernel
command line must not set `tsc_early_khz=` or `lapic_timer_hz=`
(`E_CMDLINE_CLOCK_TOKEN`). The TSC is invariant, and the LAPIC timer runs in
one-shot mode at a fixed rate: 1 GHz on KVM and 200 MHz on MSHV and WHP.
TSC-deadline mode, `IA32_TSC_ADJUST`, and kvmclock are not exposed. Under an
AMD CPU profile, AMD's configuration MSRs read fixed values on every backend:
HWCR (`0xc0010015`) only `TscFreqSel`, so Linux takes the TSC to count at the
P0 frequency, and DE_CFG (`0xc0011029`) only `LFENCE` serialization. Writing
the value read back changes nothing; any other write raises #GP. Under an
Intel CPU profile, both MSRs raise #GP, as they do on an Intel CPU. On KVM, an
AMD profile's legacy performance counters (`PerfEvtSel0` through `PerfEvtSel3`
and `PerfCtr0` through `PerfCtr3`, `0xc0010000` through `0xc0010007`) raise
#GP, as the guest has no PMU: a KVM whose virtual PMU is on would serve them
whatever the CPUID says, and keep their state in the vCPU, which a snapshot
does not hold.

Each time sample pairs host UTC with the guest TSC on the host, so the guest
needs no tight bracket of its own around the port write: the guest TSC is the
host TSC plus an offset, which KVM reports, and which MSHV and WHP measure
from VP 0's TSC at every start, before any VP runs. Every sample until the
next start carries the measured offset's uncertainty, and a host stall can
slow every read while it lasts: on a nested host, tearing down another VM's
memory stalls every hypercall for milliseconds at a time, in bursts that can
span a second or more. So once its first 8 reads leave the offset wider than
50 µs, half the 100 µs within which the guest accepts a sample, the
measurement reads on until a read is within that bound, and the start waits
for it. If no read is within the bound after 10 seconds of the host TSC, the
start fails with `E_TSC_ANCHOR`, as a capture fails without an anchor within
its bound. Each sample also publishes the host's clock correction, which the
guest applies instead of estimating it. OpenVMM reads it from the host's time
service: on Linux, the frequency correction, tick, status, and maximum error
that `adjtimex` reports, and on Windows, the time adjustment that
`GetSystemTimeAdjustmentPrecise` reports, with an adjustment that Windows does
not apply reported as a free-running clock. The correction refers to the
declared rate, so on a restore it includes the deviation of the native rate. A
paravirtual clock is still not exposed: the samples only discipline the
guest's wall clock, and the TSC remains its clocksource.

The guest CPU is a pinned CPU profile: one per CPU generation, the same on
every backend. OpenVMM pins `intel.skylake-sp.v1` (Xeon Scalable, first
generation: family 6, model 85, steppings 0 to 4), `intel.icelake-sp.v1`
(Xeon Scalable, third generation: 6/106), `intel.emeraldrapids.v1` (Xeon
Scalable, fifth generation: 6/207), `intel.graniterapids.v1` (Xeon 6 with
P-cores: 6/173), `intel.alderlake.v1` and `intel.alderlake.v2` (Core,
twelfth generation: 6/151 and 6/154), `amd.milan.v1` (AMD EPYC, third
generation: 25/1), `amd.genoa.v1` and `amd.genoa.v2` (AMD EPYC, fourth
generation: 25/17), and `amd.turin.v1` and `amd.turin.v2` (AMD EPYC, fifth
generation: 26/2). `intel.alderlake.v2` gives the guest 39 physical address
bits instead of `intel.alderlake.v1`'s 46, which not every Alder Lake host's
hypervisor offers, and drops `TAA_NO` and `FB_CLEAR` from
`IA32_ARCH_CAPABILITIES`, which KVM does not present there: Linux's KVM
clears `TAA_NO` on every CPU without TSX.
`amd.genoa.v2` drops what `amd.genoa.v1` presents in `0x80000021`, `LFENCE`
serialization and the TSA immunities, which not every Genoa host's
hypervisor presents, and `amd.turin.v2` drops the same from
`amd.turin.v1`, with the StibpAlwaysOn and IBPB_RET enumerations of
`0x80000008`, which qualify controls that no AMD profile presents. No
profile presents AMX: its tile states need a
dynamic XSAVE permission that OpenVMM does not request from KVM, and every
backend presents the same profile. Nor does any present AVX10, whose leaf
`0x24` no profile keeps; the AVX-512 features enumerate every instruction
of AVX10.1. `--cpu-profile <ID>` selects one; the default,
`auto`, selects the latest revision of the host's generation's profile. An
earlier revision stays pinned, so its snapshots still restore. An Intel or
AMD host that no pinned profile serves boots on a host profile
instead: `auto` falls back to the profile that `--cpu-profile host`
selects, for which OpenVMM fingerprints the backend on this host, as
`--cpu-fingerprint` does, and applies the pinned profiles' derivation policy
to it. Every cold boot that falls back logs a warning at the default log
level that starts with `NVX-CPU-PROFILE-FALLBACK:`, names the CPU and the
host profile with its digest, says what that cold boot's fingerprint took,
and asks for the CPU's fingerprint so that a
pinned profile can serve it. A host of another vendor without a profile
fails (`E_PROFILE_HOST_UNKNOWN`). A host profile,
`intel.host.v1` or `amd.host.v1`, serves only the host's CPU model and
stepping, is not pinned, can change with the host's microcode, firmware,
or hypervisor, and costs a fingerprint of the backend at every cold boot.
Every profile, pinned or host, fixes the CPU time bits that the time ABI
requires: the hypervisor, TSC, RDTSCP, ARAT, and invariant-TSC bits set, and
no TSC-deadline timer, `IA32_TSC_ADJUST`, PDCM, performance monitoring leaf
`0xa`, or rate leaves `0x15` and `0x16`; OpenVMM refuses a profile that
violates them (`E_PROFILE_DIGEST`). Before a partition uses a pinned profile,
OpenVMM verifies the profile's built-in data, once per process: a valid
profile, CPU time bits included, whose built-in encoding, which snapshots
embed, is its canonical encoding (`E_PROFILE_DIGEST`).
Every boot checks that the backend
supports the profile (`E_PROFILE_UNSUPPORTED`) and that VP 0 observes its
effective CPUID (`E_CPU_SURFACE`); where `auto` fell back, such a failure
says so. On an Intel or AMD host, `auto`'s error names `--cpu-profile host`
where the backend does not support the pinned profile of the host's
generation, because a host profile derives from what the backend supports.
A snapshot records the profile and the
effective CPUID. Restore requires the same profile, pinned in this OpenVMM with
the same digest, or, for a host profile, the snapshot's own copy of it, which
must be a valid profile, its CPU time bits included, with the recorded digest,
and must follow the derivation policy of this OpenVMM (`E_PROFILE_DIGEST`);
a host of the profile's generation; and an identical effective CPUID.
The derivation policy decides which features a derived profile withholds from
the guest, virtualization (VMX and SVM) among them. OpenVMM applies the policy's
rules to a host profile's document and refuses a profile that they would change,
such as a document that someone edited to give the guest VMX or SVM and recorded
with its own digest; the error names at most eight of the differences. It
applies the rules of this build, whatever policy the profile's provenance names,
so a build whose policy differs from the capturing build's also refuses a host
profile that the capturing build derived and its own policy would change, such
as one with a feature that the newer policy withholds. A pinned profile needs no
such check, because OpenVMM holds it as a constant, and an earlier revision
stays pinned.
OpenVMM computes the effective CPUID, including its own leaves and the bits
it owns, such as the cache topology, so an OpenVMM build that computes it
differently rejects earlier snapshots with `E_CPU_SURFACE`. That error names
each entry in which the two effective CPUIDs differ, with every register in
which it differs, each entry that only one of them has, each entry that the
snapshot lists more than once, and a snapshot that does not list its entries
in order of leaf and subleaf.
These checks all run, even after one of them fails: on restore, the
comparison of the effective CPUID with the snapshot's, then, on every boot,
the check that VP 0 observes it and the check that the backend supports the
profile. Their error thus names every violation of each, leads with the code
of the first that fails, in that order, and goes on with the failures of the
others.

A snapshot also holds the guest's speculation controls, `IA32_SPEC_CTRL`, when
the profile's CPUID enumerates IBRS, STIBP, or SSBD, so that a restore gives
the guest the controls that it had enabled instead of clearing them until it
next writes the MSR. Of the pinned profiles only `intel.skylake-sp.v1`,
`intel.alderlake.v1`, and `intel.alderlake.v2` enumerate a control; the
others hide them, and a guest of
a profile that hides them has no such state. KVM, MSHV, and WHP save and restore
the MSR, KVM only on a host that has it. A snapshot that an earlier OpenVMM
captured holds no value, and an earlier OpenVMM ignores one in a later
snapshot: either way the restored guest starts with the controls clear, as
every restored guest did, until it writes the MSR again. The snapshot has no
version for this; see [VP state elements](../../dev_guide/snapshot_format.md#vp-state-elements).

Restore also requires:

- a snapshot of the same time ABI version (`E_MANIFEST_TIME`);
- the backend that captured the snapshot;
- a native TSC rate within 250 ppm of the snapshot's
  (`E_TSC_RATE_TOLERANCE`), and the identical LAPIC rate
  (`E_LAPIC_RATE_MISMATCH`); and
- a downtime between 0 and 365 days, both included, where 365 days is the
  fixed duration of 31,536,000 seconds rather than a calendar year
  (`E_DOWNTIME_NEGATIVE`, `E_DOWNTIME_EXCESSIVE`). The interval by which the
  restore advances VM time and the RTC, the downtime plus the time by which
  VM time stopped before the capture anchor, must not exceed 365 days either
  (`E_DOWNTIME_EXCESSIVE`).

The declared rates never change across a restore; the restore packet reports
the rate deviation, and every time sample's correction includes it, so the
guest can compensate. The downtime is host monotonic
time when capture and restore run on the same host boot, and host UTC
otherwise. Capture and restore reject an armed periodic or TSC-deadline LAPIC
timer and a periodically counting PIT channel 0 (`E_LAPIC_PERIODIC`,
`E_LAPIC_TSC_DEADLINE`, `E_PIT_ACTIVE`).

A time ABI error leads its message with a stable code in brackets, for
example `[E_TSC_RATE_TOLERANCE]`, and OpenVMM exits with status 1. OpenVMM's
fatal error leads with the first such code of its error chain, which may also
be `E_PORT_FORWARD_BIND`, the code of a port forward whose host socket OpenVMM
cannot bind, as at a restore that installs a new network policy. For host
qualification, `--x-time-abi-verify` builds the partition, runs these checks
without starting the guest, prints one `NVX-TIME-ABI-VERIFY:` line, and exits
with status 0 or 1.

### The reference-time mode

A microVM in the time ABI's experimental reference-time mode
(`--x-time-abi-reftime`) keeps time with the hypervisor's Hyper-V reference
TSC page. A guest write of `IA32_TSC` raises #GP on KVM and WHP, since KVM
would make the page's time jump, and WHP would invalidate the page for good.
MSHV's hypervisor offers no intercept of the write, so there the write
invalidates the page, and a guest whose only clock is the page fails at its
next clock read. The mode's snapshots follow other rules:

- **Capture.** The capture anchor is the instant at which guest time stops.
  On MSHV and WHP, it is the freeze of partition time that stops the VM,
  which OpenVMM dates with host clock reads around it. KVM cannot freeze
  time, so its anchor is a read of KVM's clock once every processor's state
  is saved, before the memory, and the capture counts each saved LAPIC timer
  down to it. The time contract records the reference time at the anchor,
  which marks the snapshot as the mode's, and 0 in the TSC rate tolerance
  and the VM-time cut, which only the raw-TSC mode uses, so an OpenVMM
  without the mode refuses the snapshot (`E_MANIFEST_TIME`).
- **Restore.** A snapshot restores only in the mode of its capture: a
  restore with `--x-time-abi-reftime` refuses a raw-TSC snapshot, and one
  without it a reference-time snapshot (`E_MANIFEST_TIME`). It requires the
  capture's backend, CPU profile, and LAPIC rate, as the raw-TSC mode does,
  but not its TSC rate, since the destination hypervisor scales the page for
  its own. The backend restarts reference time from the anchor's, and each
  TSC from its value at the anchor: MSHV and WHP restore the saved state
  while time is frozen, the page's sequence number included, and then thaw
  time; KVM writes one common TSC offset to every VP, and then sets its
  clock, which rewrites the page. That restart is the restore anchor. Each
  LAPIC timer resumes with its count at the capture anchor, and VM time and
  the RTC resume without advancing. A failure to restart reference time
  fails the restore before any VP runs (`E_REFTIME_SET`).
- **Downtime.** The downtime, from the capture anchor to the restore
  anchor, is host monotonic time or host UTC, as in the raw-TSC mode, but
  has no bounds, since it advances no clock that OpenVMM keeps. The restore
  packet reports it, or 0 for a negative downtime, and no rate deviation.
- **Rollback.** A capture that rolls back after its anchor restarts
  reference time from the anchor, so the guest sees the capture as a pause.
  A KVM capture that fails before its anchor, at the LAPIC or INIT and SIPI
  checks or in the processors' save, changed no clock, so the guest sees the
  quiesce as elapsed time.
- **Time samples.** Each time sample pairs host UTC with reference time
  instead of the guest TSC, and its correction is the host clock's alone.
  KVM reads the two together (`KVM_GET_CLOCK`); MSHV and WHP keep the
  tightest of up to 16 brackets of host clock reads around a read of
  reference time. A rollback reports a disruption.
- **Verification.** With `--x-time-abi-verify`, OpenVMM builds the partition
  and runs the mode's checks without starting the guest: the backend's
  support for the mode, the identity that the partition presents, and, on
  KVM, a TSC-stable clock. Its `NVX-TIME-ABI-VERIFY:` line reports
  `mode=reference-time`, the CPU profile, and the TSC and LAPIC timer rates.

## Device configuration on restore

For standard-machine snapshots, device flags must still be supplied on restore
and must reproduce the saved machine. For microVM snapshots, the manifest is
authoritative for RAM, topology, ABI, fixed devices, placement,
features, interrupts, and the effective Linux direct command line. Restore-time
guest-visible overrides are rejected. Restore reuses the saved command line
verbatim, and rejects one longer than the microVM limit of 2047 bytes plus the
terminating NUL instead of rewriting it.

Every snapshot records a complete state-unit inventory. Each emulated device
saves state under a unique name (for example `"pit"`, `"vmbus"`, or `"ide"`),
and restore requires the saved and current inventories to match exactly. A
microVM manifest additionally records and validates the exact device inventory
and order.

For a phase-3 virtio console, the manifest also records its stable attachment
ID, canonical endpoint identity, reconnect policy, requiredness, and timeout.
Native socket, pipe, terminal, and file handles are never serialized. Restore
recreates listeners, reconnects required clients, or requires an inherited
replacement before starting the partition. Accepted host input and a partial
guest transmit offset live in the device-private virtio payload, preserving
their order across a new-process restore. Host input is gated before the vCPU
snapshot boundary and resumed only if capture rolls back.

If establishing the snapshot boundary returns an error after vCPU stopping
begins, OpenVMM keeps host input gated and stops and tears down the VM instead
of attempting a live rollback. This applies to both capture and the
post-restore acknowledgement boundary. Teardown still depends on the affected
backends responding; it does not provide a bounded shutdown deadline.

For microVM virtio-fs, the manifest always records the fixed,
guest-discoverable slot. A dormant slot has no host attachment or
filesystem policy and carries explicit dormant device-private state. An active
slot also records the stable attachment ID, exact canonical host path, pinned
root identity, guest mount target, access mode, denied, allowed, and writable
paths, ownership mode, no-DAX queue
policy, and `live-revalidate` restore mode.
Its device-private payload records FUSE negotiation, namespace IDs and aliases,
lookup counts, reopenable handles, bounded directory-entry snapshots and
cookies, and queue progress. Native file descriptors and Windows handles are
never serialized. For an aggregate filesystem (`--mount-aggregate`), the
manifest records each child's name, kind (directory or file), canonical host
path, root identity, access mode, and denied, allowed, and writable paths, and
the device-private payload records the children and the inodes of each.

Restoring an active slot requires a fresh
`--mount <GUEST_TARGET,HOST_PATH[,ro|rw]>` attachment, or `--mount-aggregate`
and its `--mount-child` options in the same order, with the same canonical
host paths, kinds, target, and modes, the same
`--mount-deny`, `--mount-allow`, and `--mount-write` paths, and the same
`--mount-owner` mode. OpenVMM independently validates the roots and every
saved object identity before starting a vCPU. A dormant-slot snapshot may
restore without an attachment or bind one new `--mount` to the slot, and a
platform snapshot may instead bind a new `--mount-aggregate`, which OpenVMM
validates as at a cold boot.
For a new attachment, the resumed guest explicitly mounts tag `microvm`; the
cold-boot mount hook does not run again.

```admonish warning
Shared host directories and files are external live state, not snapshot
content. Host mutations after capture can change restored reads or make
restore fail. A read-write restore also changes the shared host data, and
restoring the same VM snapshot again does not roll those changes back.
```

The rules are:

| Scenario | Result |
|---|---|
| Device set matches exactly | Restore succeeds |
| Dormant microVM virtio-fs slot becomes attached | **Restore succeeds** — the only additive transition |
| Snapshot contains a device not in current config | **Restore fails** — unknown unit name |
| Current config has a device not in snapshot | **Restore fails** — inventory mismatch |

In practice this means:

- You must pass the **same device flags** on restore as you did on save.
  Removing a device that was present at save time will cause restore to
  fail.
- Adding a new device that was not present at save time fails inventory
  validation rather than starting an unenumerated device in its default state.

```admonish warning
Inventory errors identify the saved and current state-unit lists. Compare the
restore configuration with the capture configuration when restoring a standard
machine.
```

## Device save/restore support

Not all devices support save/restore. If a VM includes a device that does
not support saving, the `save-snapshot` command will fail with
`SaveError::NotSupported`.

The following table summarises support for the device types relevant to
OpenVMM snapshots:

| Device | Bus | Save/Restore |
|---|---|---|
| PIT, PIC, I/O APIC, DMA | Chipset (ISA) | Yes |
| CMOS RTC, Power Management | Chipset (ISA) | Yes |
| i8042 (PS/2 keyboard/mouse) | Chipset (ISA) | Yes |
| Serial 16550 | Chipset (ISA) / PCI | Yes |
| UEFI firmware | Chipset (MMIO) | Yes |
| Framebuffer | Chipset (MMIO) | Yes |
| TPM | Chipset (MMIO) | Yes |
| IDE controller | PCI | Yes |
| PIIX4 bridges, bus, PM, RTC | PCI | Yes |
| Generic PCI bus | PCI | Yes |
| StorVsp (SCSI) | VMBus | Yes |
| NetVsp (NIC) | VMBus | Yes |
| Shutdown / Timesync / KVP ICs | VMBus | Yes |
| VMBus Keyboard / Mouse / Video | VMBus | Yes |
| Guest Emulation Log | VMBus | Yes |
| virtio-blk | Virtio (PCI/MMIO) | Yes |
| virtio-net | Virtio (PCI/MMIO) | microVM only |
| virtio-pmem | Virtio (PCI/MMIO) | Yes |
| virtio-rng | Virtio (PCI/MMIO) | Yes |
| virtio-rtc | Virtio (PCI/MMIO) | Yes |
| virtio-console | Virtio (PCI/MMIO) | Yes |
| NVMe | PCI | **No** |
| VGA | PCI | **No** (`todo!()`) |
| GDMA (MANA network) | PCI | **No** (`todo!()`) |
| PCIe root complex / switch | PCIe | **No** |
| Assigned PCI (pass-through) | PCI | **No** |
| Relayed vPCI | PCI | **No** |
| PCAT BIOS firmware | Chipset (ISA) | **No** (see limitations) |
| virtio-fs | Virtio (MMIO) | microVM HostFs only |
| virtio-9p | Virtio (PCI/MMIO) | **No** |
| Guest Crash Device | VMBus | **No** |
| Guest Emulation Device (GED) | VMBus | **No** |
| VMBus serial (host) | VMBus | **No** |
| Vmbfs | VMBus | **No** |

```admonish tip
If you are unsure whether your VM configuration supports snapshots, try
issuing `save-snapshot` to a scratch directory. The save will fail
immediately with a clear error if any active device does not support it.
```

## Limitations

- Save and restore reject a `manifest.bin` larger than 1 MiB or a `state.bin`
  larger than 256 MiB. Neither limit applies to guest RAM (`memory.bin`).
- Snapshots are **not portable** across architectures (e.g., you cannot
  restore an x86_64 snapshot on aarch64)
- Restores use private copy-on-write RAM, so a clone-policy snapshot can be
  restored repeatedly without copying it or modifying `memory.bin`.
  Instance-checkpoint snapshots permit one restore attempt.
- VMs using VPCI or PCIe devices do not currently support save/restore
- OpenHCL-based VMs do not currently support this snapshot mechanism
- VMs using PCAT firmware do not support save/restore
- Standard-machine restore still requires matching `--memory` and
  `--processors`. MicroVM restore reads them authoritatively from the manifest
  and rejects overrides. Restore supports persisted microVM ABI value 1 and
  boot-layout value 1.
- MicroVM restore requires the backend, CPU generation, and CPU profile of
  the capture, and an OpenVMM build that computes the same effective CPUID.
  A host profile's snapshot, including one of a cold boot whose `auto` fell
  back to a host profile, restores only on a host of the capture host's CPU
  model and stepping whose backend supports the profile, and only on a build
  whose derivation policy leaves the recorded profile unchanged.
  Snapshots from a build that computes a different effective CPUID, or, for a
  host profile, whose policy differs in a way that changes the recorded
  profile, must be recaptured.
- A restore gives the guest back the guest-writable MSRs that the saved
  processor state holds, such as `IA32_SPEC_CTRL`, the machine-check banks, and
  `IA32_MISC_ENABLE`: see [VP state
  elements](../../dev_guide/snapshot_format.md#vp-state-elements) for the list.
  A snapshot from a build that predates one of them leaves that state as a new
  VP has it, and a build that predates it ignores it in a later snapshot, so
  neither restore fails, and neither keeps what the guest wrote. Only a backend
  that can access an MSR saves it: KVM where the host lists the MSR, or, for
  AMD's `VM_CR` and OSVW MSRs, which KVM does not list, where it keeps them, and
  MSHV and WHP only `IA32_SPEC_CTRL`, `IA32_UMWAIT_CONTROL`, and
  `IA32_BNDCFGS`, the only ones of these MSRs that their hypervisor keeps for a
  guest; a snapshot restores only on a host that can access every MSR that it
  holds: on another host, the restore is refused, with an error that names the
  element, before it changes the VP.

# Snapshot Format

This page documents the on-disk format used by OpenVMM snapshots, intended
for developers working on the save/restore subsystem.

## Directory layout

A snapshot is stored as a directory containing three required files and, for
a mounted microVM scratch capture, one paired scratch image:

```text
snapshot-dir/
├── manifest.bin   # Protobuf-encoded SnapshotManifest
├── state.bin      # Protobuf-encoded device saved state
├── memory.bin     # Exact automatic RAM file or independent supplied-RAM clone
└── scratch.img    # Optional paired microVM writable scratch image
```

The encoded `manifest.bin` can be at most 1 MiB and `state.bin` at most
256 MiB. Save checks both sizes before creating the snapshot directory.
Restore rejects larger files, including those written by earlier builds.
These limits do not apply to `memory.bin`.

## Manifest format

The manifest is a protobuf message defined as
[`SnapshotManifest`](https://openvmm.dev/rustdoc/linux/openvmm_helpers/snapshot/struct.SnapshotManifest.html)
in `openvmm/openvmm_helpers/src/snapshot.rs`, encoded using the `mesh`
crate's protobuf encoding.

Snapshots use manifest version 1. Its magic is `OPENVMM_SNAPSHOT_V1`
followed by a NUL byte. It identifies the `state.bin` protobuf root as
`openvmm.SavedState`, schema version 1, and records the file's exact byte
length. Restore accepts only this format: it rejects any other manifest
version or missing or different format identifiers before reading
`state.bin`, and rejects both truncated state and trailing bytes. It also
requires `memory.bin` to have the length that the manifest records. These
checks don't authenticate the files or detect same-length corruption.

Restore rejects any other version or magic with `E_SNAPSHOT_VERSION`, which
asks for a recapture. It decodes the version, field 1, and then the magic,
field 12, each alone before the rest of the manifest, since the manifests of
earlier microVM releases, of versions 2 to 6, give some fields other types.
A microVM snapshot's machine contract, field 9, carries the NVX time ABI
records (the time contract and the CPU profile record), and a host-driven
standard-machine snapshot has no machine contract. Tiered microVM snapshots
record capture tier, clone/resume policy, and consumed configuration sections
in fields 10, 11, and 15. Field 18 holds the snapshot ID that SaveVM and the
command line's `save-snapshot` generate, which RestoreVM can require; a
microVM capture records the zero ID, which stands for none. A manifest
without the field reads with the zero ID too, which RestoreVM refuses only
when it expects an ID. Restore decodes the ID alone, after the magic, and
refuses a manifest whose field 18 is not a GUID of 16 bytes as malformed
before it decodes the rest.

The format is a local machine-state contract, not an authenticated container.
Every snapshot receives the same regular-file, no-follow/no-reparse, bounded
decoding, exact-length, inventory, and machine-contract validation, but the
on-disk format does not authenticate same-length payload changes. A
`workload-start` or `instance-checkpoint` snapshot binds its sandbox blocks,
the read-only layers and the paired `scratch.img`, which guest RAM and a
mounted writable filesystem must restore as one exact pair, to one
`generation` identity: a caller-authenticated immutable storage generation,
not a byte digest. Neither capture nor restore reads a block to identify it:
OpenVMM validates role, size, geometry, and the shared generation, and a
restore requires the generation that the snapshot recorded. Restore rejects
the `sha256` block identity of earlier releases, whose snapshots must be
recaptured. Export or transport layers must provide broader integrity and
authentication outside this format.

The optional microVM network contract stores the SHA-256 digest of its bound
egress policy in encoding version 1, which covers the static IPv4 and IPv6
identities, guest MAC, policy rules, canonical ARP next-hop set, host-loopback
action and proxy endpoint, and ingress action. A platform snapshot, or a
snapshot without a tier, whose digest is that of the complete deny-all policy
bound to its identity is a NIC template, whose restore may install another
policy with `--restore-network-policy`, and the format records nothing else for
it.

## Device state (`state.bin`)

The device state contains every device's saved state, collected via the
`SaveRestore` trait and encoded as a `mesh` protobuf message. The
[Save State](contrib/save-state.md) compatibility rules (mesh tag stability,
default values, forward/backward compatibility) apply.

## Memory (`memory.bin`)

For automatically allocated microVM RAM, `memory.bin` is a hard link to the
exact OpenVMM-owned backing handle. State and manifest are written and flushed
first; OpenVMM then flushes the stopped guest's shared RAM mappings and exact
backing handle, creates the link last, and verifies the linked handle's file
identity and EOF before the staging directory is renamed into place. Linux
prefers `linkat(AT_EMPTY_PATH)` and can use a `/proc/self/fd` link with a
device/inode proof. Windows uses handle-relative `FileLinkInformation` and
verifies `FILE_ID_INFO`. Filesystems that cannot create the link fall back to
an independent sparse-aware copy.

Otherwise, `memory.bin` is an independent copy of the file-backed guest RAM, so
resuming or reusing the source VM cannot modify a published snapshot.
User-supplied RAM always uses the independent copy, never a hard link. Clone
support is used when available, with allocated-range or zero-scan copying as a
fallback on Linux; Windows uses a dense copy.

`write_snapshot()` opens the backing file's path once and copies through that
handle, so it copies whatever file the path names when the save starts.
OpenVMM's save, which both the REPL's `save-snapshot` and the ttrpc `SaveVM`
use, passes it the configured memory backing file, so that file must not be
moved or replaced while the VM runs. `write_snapshot_from_memory_file()`
instead copies from a handle that its caller supplies, so a caller that passes
the handle backing guest RAM doesn't depend on the path.

## Publication

`write_snapshot()` writes and flushes `state.bin`, `memory.bin`, and
`manifest.bin` in a uniquely named, private staging directory next to the
destination, and then renames it to the destination in one operation that never
replaces an existing path. The rename is the commit point. A failure before the
commit removes the staging directory and leaves the destination absent. The
destination must not already exist, but its parent must, and
`check_snapshot_destination()` checks both, so that callers can reject a
destination before they pause the VM. Staging and publication go through the
path of the destination's parent, so, as during a restore, nothing else may
rename or replace that parent, or a directory or symbolic link above it, while
a save is in progress. Whoever can do so could also replace the snapshot once
it is published.

On Unix, the staging directory is flushed before the rename, and the parent
directory after it, through the handle that the rename used. A failure to flush
the parent directory after the commit is reported as
`SnapshotWriteError::Committed`, since the snapshot is already published.
Windows has no directory flush: the files are flushed, but the file system
decides when the rename becomes durable.

Successful guest-requested capture is terminal for the source. If publication
fails, OpenVMM removes the private staging directory, its manifest first, and
allows rollback only once it has proved the removal of any staged manifest, so
that restore cannot open what remains, and, once it has tried to create the
automatic link, of the complete directory. On Linux, proving a removal
includes flushing its directory. Uncertain cleanup makes the source terminate
instead of resume.

Restore likewise opens the snapshot directory once and resolves its artifacts
relative to that handle. Windows uses read-only handles with `FILE_SHARE_READ`
only, rejects reparse points, compares `FILE_ID_INFO` and EOF before and after
creating the private COW section, and keeps the directory and artifact guards
in the VM worker until teardown. Linux opens each artifact with `O_NOFOLLOW`
and `O_NONBLOCK`, so that a FIFO without a writer, for which a blocking open
would wait, reaches the check of the opened file's type and is refused like
any other file that is not a regular file, and then makes a regular file's
descriptor blocking again. It keeps the exact directory and regular-file
descriptors, and before handoff rejects a change of the device, inode, length,
or modification time of the opened manifest, state, or memory file, so
renaming or replacing the original path cannot substitute another generation.
A change of their links, mode, or owner alone passes, which lets a restore
open a snapshot before the capture's source, as it tears down, removes its RAM
file's temporary name, the other link of an automatic `memory.bin`.
Linux file descriptors do not provide mandatory write exclusion; deployments
that need authenticated or write-proof local artifacts must add a stronger mode
such as a lease, fs-verity, or a verified artifact broker.

## Scratch (`scratch.img`)

The microVM block contract records every fixed role, access mode, geometry,
identity kind, identity, and paired-scratch restore mode. A paired capture
copies the exact opened writable scratch handle into the same staging
directory after device queues drain and publishes it atomically with VM state.
Every bound block carries the same nonzero caller-authenticated storage
generation, and publication and restore check `scratch.img` structurally and
by exact size, without reading it to verify its content. A platform capture
binds no block, so its read-only layers are `unbound`.

Paired scratch defaults to `private-copy`, which preserves existing behavior
and may use a reflink or sparse copy. `copy-on-write` requires a filesystem
reflink and is restricted to reusable clone snapshots. `direct-claimed`
attaches the paired file only for a single-use resume snapshot after its
durable claim; the claimed artifact is then continuation storage rather than
an available snapshot. A missing restore-mode field retains `private-copy`
behavior.

A pre-mount capture instead records the `fresh` scratch policy and geometry,
contains no `scratch.img`, and requires a new scratch file of that geometry on
restore, unless `--restore-absent-scratch` declares the scratch absent:
OpenVMM then attaches a writable scratch device of that geometry with no file,
which reads zeros and fails every write.

## Code references

- Manifest type and I/O: `openvmm/openvmm_helpers/src/snapshot.rs`
- Format validation, publication, restore-side access, file-system helpers,
  and the microVM machine contract: `openvmm/openvmm_helpers/src/snapshot/`
- Restore entry point: `prepare_snapshot_restore()` in
  `openvmm/openvmm_entry/src/snapshot_restore/prepare.rs`
- File-backed memory: `SharedMemoryFd` type alias in
  `openvmm/openvmm_defs/src/worker.rs`

## Device state architecture

Each VM component that participates in save/restore is registered as a
"state unit" with a unique string name via `StateUnits::add("name")`.
During save, every state unit receives a `StateRequest::Save`. Units that
have state return `Ok(Some(blob))`; units with no persistent state (e.g.
the input distributor) return `Ok(None)` and are omitted from `state.bin`.

The resulting `state.bin` contains a `Vec<SavedStateUnit>`, where each
entry pairs a unit name with its opaque protobuf-encoded state blob.

### Restore matching rules

During restore, `StateUnits::restore()` matches saved-state entries to
currently registered units **by name**:

| Scenario | Result |
|---|---|
| Names match exactly | State is dispatched to the unit |
| Saved entry has no matching unit | **Error** — `unknown unit name` |
| Unit exists with no saved entry | Unit is skipped (keeps default state) |
| Duplicate name in saved state | **Error** — `duplicate unit name` |

This means removing a device between save and restore will fail, but
adding a new device is allowed (it initialises to its power-on defaults).

### Unit naming conventions

- **Chipset devices** — registered via `arc_mutex_device("name")` in
  `vmotherboard`, e.g. `"pit"`, `"rtc"`, `"uefi"`, `"ide"`.
- **VMBus devices** — named `"{interface_name}:{instance_id}"`, e.g.
  `"StorageVsp:ba6163d9-..."`. The instance GUID makes each offer
  unique.
- **Infrastructure units** — `"vmtime"`, `"input"`, `"vmbus"`.

### Devices that do not support save/restore

Not all devices implement save/restore. Devices signal this in one of
two ways:

1. **`SaveError::NotSupported`** — the `save()` method returns this error.
   If any state unit does this, the entire save operation fails.
2. **`supports_save_restore() -> false`** (virtio) or
   `supports_save_restore() -> None` (VMBus) — transport-level check
   that causes the transport's `save()` to return
   `SaveError::NotSupported`.

Key unsupported categories:

- **PCIe** — `GenericPcieRootComplex`, `GenericPcieSwitch` return
  `SaveError::NotSupported`.
- **NVMe** — `NvmeController` returns `SaveError::NotSupported`.
- **Pass-through PCI** — `AssignedPciDevice`, `RelayedVpciDevice`.
- **VGA / GDMA** — marked `todo!()` (will panic on save).
- **Virtio devices** — the `VirtioDevice` trait defaults
  `supports_save_restore()` to `false`. `virtio-blk`, `virtio-console`,
  `virtio-pmem`, `virtio-rng`, and `virtio-rtc` override it to `true`.
  `virtio-net` enables it only for resources with an explicit static identity
  and feature contract, such as the microVM NIC, over an endpoint whose queues
  support quiesce; ordinary virtio-net resources remain disabled.
  The transport stores an opaque typed device-private payload in addition to
  common queue state. Devices with unsupported host-side session state, such
  as `virtio-9p`, leave save/restore disabled. `virtiofs` enables typed
  device-private state only for the constrained microVM HostFs profile;
  ordinary, aggregate, and SectionFs resources remain disabled.
- **Some VMBus devices** — `GuestCrashDevice`, `GuestEmulationDevice`,
  `VmbusSerialHost`, `Vmbfs` return `None` from
  `supports_save_restore()`.

## Extending the format

The manifest, `SnapshotManifest`, shares its field numbers with upstream
OpenVMM's manifest, version 1, as this table shows. The messages of the device
state in `state.bin`, such as the `virt.x86.VpSavedState` of
[VP state elements](#vp-state-elements), number their fields on their own.

| Fields | Holder |
| --- | --- |
| 1-7 | Upstream's manifest: `version`, `created_at`, `openvmm_version`, `memory_size_bytes`, `vp_count`, `page_size`, and `architecture` |
| 8-15 | This format: `state_size_bytes`, `machine_contract`, `format_magic`, `saved_state_schema_version`, `saved_state_root_type`, `snapshot_tier`, `restore_policy`, and `consumed_config_sections` |
| 16, 17 | Free |
| 18 | Upstream's `snapshot_id`, which its SaveVM API records |
| 19, 20 | Reserved by upstream for `compatibility_bundle_digest` and `memory_artifacts` |
| 21 and later | Free |

When adding new fields to `SnapshotManifest`, use the next free mesh tag
number, never 19 or 20.
The protobuf encoding is forward-compatible: older readers will
ignore unknown fields. However, removing or reordering existing fields is a
breaking change. See [Save State](contrib/save-state.md) for the full set of
compatibility rules.

```admonish warning
Changing the mesh tag numbers of existing fields will break compatibility
with previously saved snapshots.
```

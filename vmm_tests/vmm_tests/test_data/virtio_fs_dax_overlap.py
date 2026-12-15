# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Exercise overlapping virtio-fs DAX mappings (READ -> RW upgrades and concurrent access)."""

import mmap
import multiprocessing
import os
from pathlib import Path

SLOT_SIZE = 2 * 1024 * 1024
FILE_SIZE = 2 * SLOT_SIZE
PAGE_SIZE = 4096
CONCURRENT_ITERS = 8

MOUNT = Path("/mnt/dax")


def create_section_file(path: Path, size: int) -> int:
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.posix_fallocate(fd, 0, size)
    except Exception:
        os.close(fd)
        raise
    return fd


def concurrent_slot_reader(
    path_str: str,
    ready: multiprocessing.Event,
    stop: multiprocessing.Event,
    errors: multiprocessing.Queue,
) -> None:
    """Continuously read untouched page 0 in both 2 MiB DAX slots of `path_str`
    in a separate OS process (no GIL) while the parent upgrades those exact same
    DAX slots from read-only to read-write."""
    fd = os.open(path_str, os.O_RDONLY)
    try:
        with mmap.mmap(fd, FILE_SIZE, mmap.MAP_SHARED, mmap.PROT_READ) as ro:
            # Fault both 2 MiB slots read-only before signaling the writer.
            assert ro[0:16] == b"\x00" * 16
            assert ro[SLOT_SIZE : SLOT_SIZE + 16] == b"\x00" * 16
            ready.set()
            while not stop.is_set():
                assert ro[0:16] == b"\x00" * 16
                assert ro[SLOT_SIZE : SLOT_SIZE + 16] == b"\x00" * 16
    except BaseException as exc:  # noqa: BLE001
        ready.set()
        errors.put(repr(exc))
    finally:
        os.close(fd)


def main() -> None:
    file1 = MOUNT / "file1"

    fd1 = create_section_file(file1, FILE_SIZE)
    try:
        # Step 1: fault both 2 MiB slots of file1 via a read-only mmap so Linux
        # establishes read-only DAX mappings (FUSE_SETUPMAPPING without WRITE).
        with mmap.mmap(fd1, FILE_SIZE, mmap.MAP_SHARED, mmap.PROT_READ) as ro1:
            assert ro1[0:16] == b"\x00" * 16
            assert ro1[SLOT_SIZE : SLOT_SIZE + 16] == b"\x00" * 16

            # Step 2: write through a read-write mmap over the same slots to
            # trigger in-place overlapping FUSE_SETUPMAPPING (READ -> RW)
            # upgrades while the read-only view remains mapped.
            with mmap.mmap(
                fd1, FILE_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE
            ) as rw1:
                rw1[0:16] = b"dax_file1_slot0!"
                rw1[PAGE_SIZE : PAGE_SIZE + 16] = b"dax_file1_page1!"
                rw1[SLOT_SIZE : SLOT_SIZE + 16] = b"dax_file1_slot1!"

                assert ro1[0:16] == b"dax_file1_slot0!"
                assert ro1[PAGE_SIZE : PAGE_SIZE + 16] == b"dax_file1_page1!"
                assert ro1[SLOT_SIZE : SLOT_SIZE + 16] == b"dax_file1_slot1!"
    finally:
        os.close(fd1)

    # Step 3: across multiple fresh files, run a separate reader process (no
    # GIL, running concurrently on the second vCPU) reading untouched page 0 of
    # each 2 MiB DAX slot while the parent upgrades those exact same slots from
    # READ -> RW by writing to page 1 of each slot.
    concurrent_files: list[tuple[Path, bytes, bytes]] = []
    for i in range(CONCURRENT_ITERS):
        path = MOUNT / f"concurrent_{i}"
        marker0 = f"dax_c{i:02d}_slot0___".encode("ascii")
        marker1 = f"dax_c{i:02d}_slot1___".encode("ascii")
        assert len(marker0) == 16 and len(marker1) == 16

        fd = create_section_file(path, FILE_SIZE)
        try:
            ready = multiprocessing.Event()
            stop = multiprocessing.Event()
            errors: multiprocessing.Queue = multiprocessing.Queue()
            proc = multiprocessing.Process(
                target=concurrent_slot_reader,
                args=(str(path), ready, stop, errors),
                daemon=True,
            )
            proc.start()
            try:
                assert ready.wait(timeout=10), "reader process did not become ready"
                with mmap.mmap(
                    fd, FILE_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE
                ) as rw:
                    # Write to page 1 of each 2 MiB slot so page 0 remains
                    # all-zero for the concurrent reader while triggering
                    # overlapping READ -> RW upgrades on both slots.
                    rw[PAGE_SIZE : PAGE_SIZE + 16] = marker0
                    rw[SLOT_SIZE + PAGE_SIZE : SLOT_SIZE + PAGE_SIZE + 16] = marker1
                    assert rw[0:16] == b"\x00" * 16
                    assert rw[SLOT_SIZE : SLOT_SIZE + 16] == b"\x00" * 16
            finally:
                stop.set()
                proc.join(timeout=10)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=5)
                    raise AssertionError("reader process hung")
            if not errors.empty():
                raise AssertionError(f"concurrent reader failed: {errors.get()}")
            assert proc.exitcode == 0, f"reader exited with {proc.exitcode}"
        finally:
            os.close(fd)
        concurrent_files.append((path, marker0, marker1))

    # Step 4: re-open all files fresh and verify all markers persist.
    expected_files: list[tuple[Path, list[tuple[int, bytes]]]] = [
        (
            file1,
            [
                (0, b"dax_file1_slot0!"),
                (PAGE_SIZE, b"dax_file1_page1!"),
                (SLOT_SIZE, b"dax_file1_slot1!"),
            ],
        )
    ]
    for path, marker0, marker1 in concurrent_files:
        expected_files.append(
            (
                path,
                [
                    (0, b"\x00" * 16),
                    (PAGE_SIZE, marker0),
                    (SLOT_SIZE, b"\x00" * 16),
                    (SLOT_SIZE + PAGE_SIZE, marker1),
                ],
            )
        )

    for path, expected in expected_files:
        fd = os.open(path, os.O_RDONLY)
        try:
            with mmap.mmap(fd, FILE_SIZE, mmap.MAP_SHARED, mmap.PROT_READ) as view:
                for offset, marker in expected:
                    actual = view[offset : offset + len(marker)]
                    assert actual == marker, (
                        f"{path} at {offset:#x}: expected {marker!r}, got {actual!r}"
                    )
        finally:
            os.close(fd)


if __name__ == "__main__":
    main()

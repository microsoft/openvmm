# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('write', 'restore', 'discard')]
    [string]$Phase
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Raw, aligned I/O keeps guest filesystem caches out of the storage checks.
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public sealed class VhdxTestDisk : IDisposable
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFilePointerEx(SafeFileHandle file, long offset,
        out long position, uint method);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(SafeFileHandle file, IntPtr buffer, uint length,
        out uint transferred, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteFile(SafeFileHandle file, IntPtr buffer, uint length,
        out uint transferred, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FlushFileBuffers(SafeFileHandle file);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle file, uint code,
        byte[] input, uint inputLength, byte[] output, uint outputLength,
        out uint returned, IntPtr overlapped);

    private readonly SafeFileHandle file;
    private readonly int sectorSize;

    private static Win32Exception IoError(string operation)
    {
        var error = new Win32Exception(Marshal.GetLastWin32Error());
        return new Win32Exception(error.NativeErrorCode,
            operation + ": " + error.Message + " (" + error.NativeErrorCode + ")");
    }

    public VhdxTestDisk(int number, int logicalSectorSize, bool writable)
    {
        sectorSize = logicalSectorSize;
        // FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH.
        file = CreateFileW(@"\\.\PhysicalDrive" + number,
            writable ? 0xc0000000u : 0x80000000u, 3, IntPtr.Zero, 3,
            0xa0000000, IntPtr.Zero);
        if (file.IsInvalid)
            throw IoError("Open test disk");
    }

    public void Dispose() { file.Dispose(); }

    private byte[] Transfer(long offset, byte[] data, bool write)
    {
        if (offset < 0 || offset % sectorSize != 0 || data.Length % sectorSize != 0)
            throw new ArgumentException("Unaligned disk I/O");
        long position;
        if (!SetFilePointerEx(file, offset, out position, 0))
            throw IoError("Seek test disk");
        IntPtr allocation = Marshal.AllocHGlobal(checked(data.Length + 4095));
        IntPtr aligned = new IntPtr((allocation.ToInt64() + 4095) & ~4095L);
        try
        {
            Marshal.Copy(data, 0, aligned, data.Length);
            uint transferred;
            bool ok = write
                ? WriteFile(file, aligned, (uint)data.Length, out transferred, IntPtr.Zero)
                : ReadFile(file, aligned, (uint)data.Length, out transferred, IntPtr.Zero);
            if (!ok)
                throw IoError(write ? "Write test disk" : "Read test disk");
            if (transferred != data.Length)
                throw new IOException("Short disk I/O: " + transferred + "/" + data.Length);
            if (!write)
                Marshal.Copy(aligned, data, 0, data.Length);
            return data;
        }
        finally { Marshal.FreeHGlobal(allocation); }
    }

    public static byte[] Pattern(int length, int seed)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < data.Length; i++)
            data[i] = (byte)((i + seed) % 251 + 1);
        return data;
    }

    public void Write(long offset, byte[] data) { Transfer(offset, data, true); }

    public void Verify(long offset, byte[] expected)
    {
        byte[] actual = new byte[expected.Length];
        for (int i = 0; i < actual.Length; i++)
            actual[i] = (byte)(expected[i] ^ 0xff);

        Transfer(offset, actual, false);
        for (int i = 0; i < actual.Length; i++)
            if (actual[i] != expected[i])
                throw new IOException("Data mismatch at byte " + (offset + i) +
                    ": expected " + expected[i] + ", got " + actual[i]);
    }

    public void Flush()
    {
        if (!FlushFileBuffers(file))
            throw IoError("Flush test disk");
    }

    public void Trim(long offset, long length)
    {
        // StorageDeviceTrimProperty / PropertyStandardQuery.
        byte[] query = new byte[12];
        BitConverter.GetBytes(8u).CopyTo(query, 0);
        byte[] descriptor = new byte[12];
        uint returned;
        if (!DeviceIoControl(file, 0x2d1400, query, (uint)query.Length,
            descriptor, (uint)descriptor.Length, out returned, IntPtr.Zero))
            throw IoError("Query TRIM support");
        if (returned < 9 || descriptor[8] == 0)
            throw new IOException("viostor does not advertise TRIM support");

        // DEVICE_MANAGE_DATA_SET_ATTRIBUTES followed by one 8-byte-aligned range.
        byte[] request = new byte[48];
        BitConverter.GetBytes(28u).CopyTo(request, 0);
        BitConverter.GetBytes(1u).CopyTo(request, 4); // DeviceDsmAction_Trim.
        // The offline RAW disk has no filesystem-allocated ranges.
        BitConverter.GetBytes(0x80000000u).CopyTo(request, 8); // DEVICE_DSM_FLAG_TRIM_NOT_FS_ALLOCATED.
        BitConverter.GetBytes(32u).CopyTo(request, 20);
        BitConverter.GetBytes(16u).CopyTo(request, 24);
        BitConverter.GetBytes(offset).CopyTo(request, 32);
        BitConverter.GetBytes(length).CopyTo(request, 40);
        if (!DeviceIoControl(file, 0x2d9404, request, (uint)request.Length,
            null, 0, out returned, IntPtr.Zero))
            throw IoError("TRIM test disk");
    }

    public static void VerifyReadOnly(int number, int sectorSize)
    {
        try
        {
            using (var disk = new VhdxTestDisk(number, sectorSize, true))
                disk.Write(0, Pattern(sectorSize, 99));
        }
        catch (Win32Exception error)
        {
            // viostor reports write protection with the space-allocation-failed sense qualifier.
            if (error.NativeErrorCode == 19 || error.NativeErrorCode == 314)
                return;
            throw;
        }
        throw new IOException("Write to read-only disk unexpectedly succeeded");
    }
}
'@

$expected = Get-Content -Raw 'C:/vhdx-test/disks.json' | ConvertFrom-Json
$deadline = (Get-Date).AddSeconds(60)
do {
    $disks = @(Get-Disk)
    $missing = @($expected | Where-Object {
        $serial = $_.serial
        @($disks | Where-Object { ([string]$_.SerialNumber).Trim() -ceq $serial }).Count -ne 1
    })
    if ($missing.Count -eq 0) { break }
    if ((Get-Date) -ge $deadline) {
        throw "VHDX disks not found. Expected: $($expected | ConvertTo-Json -Compress); actual: $($disks | Select-Object Number,SerialNumber,Size,LogicalSectorSize,PhysicalSectorSize | ConvertTo-Json -Compress)"
    }
    Start-Sleep -Seconds 2
} while ($true)
# Each pinned VHDX identifier must match exactly one Windows disk serial.

$driver = Get-CimInstance Win32_SystemDriver -Filter "Name='viostor'"
if ($null -eq $driver -or $driver.State -ne 'Running') {
    throw 'viostor driver is not running'
}

foreach ($fixture in $expected) {
    $disk = @($disks | Where-Object { ([string]$_.SerialNumber).Trim() -ceq $fixture.serial })[0]
    if ($disk.IsBoot -or $disk.IsSystem -or $disk.PartitionStyle -ne 'RAW') {
        throw "Refusing raw I/O on boot, system, or partitioned disk $($disk.Number)"
    }
    if ($disk.Size -ne $fixture.size -or
        $disk.LogicalSectorSize -ne $fixture.logical -or
        $disk.PhysicalSectorSize -ne $fixture.physical) {
        throw "Geometry mismatch for $($fixture.name): $($disk | Select-Object Size,LogicalSectorSize,PhysicalSectorSize | ConvertTo-Json -Compress)"
    }
    # Windows must report the configured capacity and sector sizes.
    if (-not $disk.IsOffline) { Set-Disk -Number $disk.Number -IsOffline $true }
    Write-Output "$Phase $($fixture.name): disk $($disk.Number), serial $($fixture.serial)"

    if ($fixture.read_only) {
        if (-not $disk.IsReadOnly) { throw 'Windows did not report the read-only disk as read-only' }
        [VhdxTestDisk]::VerifyReadOnly($disk.Number, $fixture.logical)
        $raw = [VhdxTestDisk]::new($disk.Number, $fixture.logical, $false)
        try { $raw.Verify(0, [byte[]]::new($fixture.logical)) }
        finally { $raw.Dispose() }
        # Write protection must leave the original data unchanged.
        continue
    }
    if ($Phase -eq 'discard' -and $fixture.name -ne 'dynamic') { continue }

    $raw = [VhdxTestDisk]::new($disk.Number, $fixture.logical, $true)
    try {
        if ($Phase -eq 'discard') {
            $raw.Write(2MB, [VhdxTestDisk]::Pattern(2MB, 31))
            $neighbor_pattern = [VhdxTestDisk]::Pattern(512, 41)
            $raw.Write(4MB, $neighbor_pattern)
            $raw.Flush()
            $raw.Trim(2MB, 2MB)
            $raw.Verify(2MB, [byte[]]::new(2MB))
            # The discarded range must read as zero for this backend.
            $raw.Verify(4MB, $neighbor_pattern)
            # Discard must not modify data outside the requested range.
            $rewrite_pattern = [VhdxTestDisk]::Pattern(512, 51)
            $raw.Write(2MB, $rewrite_pattern)
            $raw.Flush()
            $raw.Verify(2MB, $rewrite_pattern)
            # A discarded range must remain writable.
        } else {
            $logical = [int]$fixture.logical
            $ranges = @(
                @{ Offset = 0L; Data = [VhdxTestDisk]::Pattern($logical, 11) }, # First logical sector.
                @{ Offset = $fixture.size - $logical; Data = [VhdxTestDisk]::Pattern($logical, 21) }, # Last valid logical sector.
                @{ Offset = 64KB; Data = [VhdxTestDisk]::Pattern(4 * $logical, 31) }, # Full multi-sector readback.
                @{ Offset = 2MB - $logical; Data = [VhdxTestDisk]::Pattern(2 * $logical, 41) } # One guest write crossing a VHDX block boundary.
            )
            foreach ($range in $ranges) {
                if ($Phase -eq 'write') { $raw.Write($range.Offset, $range.Data) }
                $raw.Verify($range.Offset, $range.Data)
            }
            $raw.Verify(1MB, [byte[]]::new($logical))
            # Unwritten space must read as zero.
            if ($fixture.name -eq '512e') {
                $block = [VhdxTestDisk]::Pattern(4096, 61)
                $sector = [VhdxTestDisk]::Pattern(512, 71)
                if ($Phase -eq 'write') {
                    $raw.Write(128KB, $block)
                    $raw.Write(128KB + 512, $sector)
                }
                [Array]::Copy($sector, 0, $block, 512, 512)
                $raw.Verify(128KB, $block)
                # Replacing one 512-byte sector must preserve the other seven.
            }
            if ($Phase -eq 'restore') {
                $newData = [VhdxTestDisk]::Pattern($logical, 81)
                $raw.Write(256KB, $newData)
                $raw.Verify(256KB, $newData)
                # Fresh I/O verifies that the restored device remains operational.
            }
            $raw.Flush()
        }
    } finally { $raw.Dispose() }

    $raw = [VhdxTestDisk]::new($disk.Number, $fixture.logical, $false)
    try {
        if ($Phase -eq 'discard') {
            $raw.Verify(2MB, [VhdxTestDisk]::Pattern(512, 51))
        } else {
            foreach ($range in $ranges) { $raw.Verify($range.Offset, $range.Data) }
        }
    } finally { $raw.Dispose() }
    # Verify through a new guest handle; this is not a crash-durability check.
}

Write-Output "VHDX_${Phase}_OK"

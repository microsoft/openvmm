// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CPIO newc archive builder and merger.
//!
//! Provides tools to inject files into an existing gzip-compressed CPIO
//! initrd, or append files as a separate gzip-compressed CPIO layer.

use anyhow::Context;

/// The CPIO newc magic number.
const CPIO_NEWC_MAGIC: &[u8] = b"070701";

/// The CPIO trailer filename.
const CPIO_TRAILER: &[u8] = b"TRAILER!!!";

/// Append a file as a gzip-compressed CPIO layer without modifying existing
/// initrd layers. Linux extracts the appended layer after the existing layers.
pub fn append_to_initrd(
    initrd: &mut Vec<u8>,
    file_name: &str,
    file_data: &[u8],
    mode: u32,
) -> anyhow::Result<()> {
    let mut layer = Vec::new();
    write_cpio_entry(&mut layer, file_name, file_data, mode);
    write_cpio_entry(&mut layer, "TRAILER!!!", &[], 0);
    let compressed = compress_gz(&layer).context("failed to compress appended initrd layer")?;
    initrd.extend_from_slice(&compressed);
    Ok(())
}

/// Inject a file into a gzip-compressed CPIO initrd.
///
/// Decompresses the initrd, inserts the file entry before the TRAILER!!!
/// marker, and recompresses as a single gzip stream. Returns the new
/// gzip-compressed initrd bytes.
///
/// If `file_name` already exists in the archive, this does not remove the
/// existing entry; the new entry is appended just before the trailer. Because
/// the kernel's initramfs extractor applies entries in order and later entries
/// overwrite earlier ones, the injected file wins. The original bytes remain
/// in the archive but are inert.
pub fn inject_into_initrd(
    initrd_gz: &[u8],
    file_name: &str,
    file_data: &[u8],
    mode: u32,
) -> anyhow::Result<Vec<u8>> {
    // Decompress the original initrd
    let decompressed = decompress_gz(initrd_gz).context("failed to decompress initrd")?;

    // Find the TRAILER!!! entry and insert our file before it
    let trailer_offset =
        find_trailer_offset(&decompressed).context("could not find TRAILER!!! in CPIO archive")?;

    let mut merged = Vec::with_capacity(decompressed.len() + file_data.len() + 256);
    // Everything before the trailer
    merged.extend_from_slice(&decompressed[..trailer_offset]);
    // Our new file entry
    write_cpio_entry(&mut merged, file_name, file_data, mode);
    // The trailer and everything after it
    merged.extend_from_slice(&decompressed[trailer_offset..]);

    // Recompress
    compress_gz(&merged).context("failed to recompress initrd")
}

/// Find the byte offset of the TRAILER!!! entry in a raw CPIO newc stream.
fn find_trailer_offset(data: &[u8]) -> Option<usize> {
    // The trailer entry starts with the magic "070701" followed by fixed
    // fields, then the filename "TRAILER!!!\0". We search for the magic
    // followed by the trailer name at the expected offset (110 bytes into
    // the header is where the filename starts).
    let mut pos = 0;
    while pos + 110 + CPIO_TRAILER.len() < data.len() {
        if &data[pos..pos + 6] == CPIO_NEWC_MAGIC {
            // Parse namesize from the header (bytes 94..102, 8 hex chars)
            let namesize_hex = &data[pos + 94..pos + 102];
            if let Ok(namesize_str) = std::str::from_utf8(namesize_hex) {
                if let Ok(namesize) = u32::from_str_radix(namesize_str, 16) {
                    let name_start = pos + 110;
                    let name_end = name_start + namesize as usize - 1; // exclude NUL
                    if name_end <= data.len() && &data[name_start..name_end] == CPIO_TRAILER {
                        return Some(pos);
                    }
                    // Skip past this entry to the next one
                    let filesize_hex = &data[pos + 54..pos + 62];
                    if let Ok(fs_str) = std::str::from_utf8(filesize_hex) {
                        if let Ok(filesize) = u32::from_str_radix(fs_str, 16) {
                            let header_plus_name = 110 + namesize as usize;
                            let name_padded = header_plus_name + (4 - (header_plus_name % 4)) % 4;
                            let data_padded = filesize as usize + (4 - (filesize as usize % 4)) % 4;
                            pos = pos + name_padded + data_padded;
                            continue;
                        }
                    }
                }
            }
            // If parsing failed, advance by 1 and keep searching
            pos += 1;
        } else {
            pos += 1;
        }
    }
    None
}

/// Decompress gzip data.
fn decompress_gz(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    use flate2::read::GzDecoder;
    use std::io::Read;

    let mut decoder = GzDecoder::new(data);
    let mut buf = Vec::new();
    decoder
        .read_to_end(&mut buf)
        .context("gzip decompression failed")?;
    Ok(buf)
}

/// Compress data with gzip.
fn compress_gz(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data).context("gzip compression failed")?;
    encoder.finish().context("gzip finish failed")
}

/// Write a single CPIO newc entry (header + filename + data).
fn write_cpio_entry(buf: &mut Vec<u8>, name: &str, data: &[u8], mode: u32) {
    // newc header is exactly 110 bytes of ASCII hex fields
    let name_with_nul = name.len() + 1; // include NUL terminator
    let header = format!(
        "070701\
         {:08X}\
         {:08X}\
         {:08X}\
         {:08X}\
         {:08X}\
         {:08X}\
         {:08X}\
         {:08X}\
         {:08X}\
         {:08X}\
         {:08X}\
         {:08X}\
         {:08X}",
        0u32,                                                          // ino
        mode,                                                          // mode
        0u32,                                                          // uid
        0u32,                                                          // gid
        1u32,                                                          // nlink
        0u32,                                                          // mtime
        u32::try_from(data.len()).expect("file too large for CPIO"),   // filesize
        0u32,                                                          // devmajor
        0u32,                                                          // devminor
        0u32,                                                          // rdevmajor
        0u32,                                                          // rdevminor
        u32::try_from(name_with_nul).expect("name too long for CPIO"), // namesize
        0u32,                                                          // check (unused in newc)
    );

    buf.extend_from_slice(header.as_bytes());
    buf.extend_from_slice(name.as_bytes());
    buf.push(0); // NUL terminator

    // Pad name to 4-byte boundary (header + name must be 4-byte aligned)
    let header_plus_name = 110 + name_with_nul;
    let name_padding = (4 - (header_plus_name % 4)) % 4;
    buf.extend(std::iter::repeat_n(0u8, name_padding));

    // File data
    buf.extend_from_slice(data);

    // Pad data to 4-byte boundary
    let data_padding = (4 - (data.len() % 4)) % 4;
    buf.extend(std::iter::repeat_n(0u8, data_padding));
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::MultiGzDecoder;
    use std::io::Read;
    use std::ops::Range;

    #[test]
    fn find_trailer_in_simple_archive() {
        let mut buf = Vec::new();
        write_cpio_entry(&mut buf, "hello", b"world", 0o100644);
        let trailer_pos = buf.len();
        write_cpio_entry(&mut buf, "TRAILER!!!", &[], 0);
        assert_eq!(find_trailer_offset(&buf), Some(trailer_pos));
    }

    #[test]
    fn inject_adds_file_before_trailer() {
        // Build a minimal uncompressed CPIO, gzip it, inject, decompress, verify
        let mut original = Vec::new();
        write_cpio_entry(&mut original, "existing", b"data", 0o100644);
        write_cpio_entry(&mut original, "TRAILER!!!", &[], 0);

        let gz = compress_gz(&original).unwrap();
        let merged_gz = inject_into_initrd(&gz, "pipette", b"binary", 0o100755).unwrap();
        let merged = decompress_gz(&merged_gz).unwrap();

        let s = String::from_utf8_lossy(&merged);
        // Both files should be present
        assert!(s.contains("existing"));
        assert!(s.contains("pipette"));
        assert!(s.contains("TRAILER!!!"));

        // pipette should appear before TRAILER
        let pipette_pos = s.find("pipette").unwrap();
        let trailer_pos = s.find("TRAILER!!!").unwrap();
        assert!(pipette_pos < trailer_pos);
    }

    const CPIO_NEWC_HEADER_LEN: usize = 110;
    const CPIO_ALIGN: usize = 4;
    const CPIO_MODE_FIELD: Range<usize> = 14..22;
    const CPIO_FILESIZE_FIELD: Range<usize> = 54..62;
    const CPIO_NAMESIZE_FIELD: Range<usize> = 94..102;
    const HEX_RADIX: u32 = 16;
    const TRAILER_NAME: &str = "TRAILER!!!";
    const FILE_MODE: u32 = 0o100644;
    const EXEC_MODE: u32 = 0o100755;
    const PRIVATE_FILE_MODE: u32 = 0o100600;
    const PRIVATE_EXEC_MODE: u32 = 0o100700;
    const ORIGINAL_PAYLOAD: &[u8] = &[0xff, 0, 0x71];
    const REPLACEMENT_PAYLOAD: &[u8] = &[0x83, 0, 0xff, 0x19, 0x27];
    const LAYER1_PAYLOAD: &[u8] = &[0, 0x91, 0xff];
    const LEADING_PAD_LEN: usize = 4;
    const INVALID_UTF8_FIELD: [u8; 8] = [0xff; 8];
    const INVALID_HEX_FIELD: &[u8] = b"ZZZZZZZZ";
    const SMALL_NAMESIZE_HEX: &[u8] = b"00000002";
    const RESYNC_PAYLOAD: &[u8] = b"injected";

    fn read_entries(data: &[u8]) -> Vec<(String, u32, Vec<u8>)> {
        let mut entries = Vec::new();
        let mut offset = 0;
        while offset < data.len() {
            let header = &data[offset..offset + CPIO_NEWC_HEADER_LEN];
            assert_eq!(&header[..CPIO_NEWC_MAGIC.len()], CPIO_NEWC_MAGIC);
            let field = |range: Range<usize>| {
                u32::from_str_radix(std::str::from_utf8(&header[range]).unwrap(), HEX_RADIX)
                    .unwrap()
            };
            let mode = field(CPIO_MODE_FIELD);
            let size = field(CPIO_FILESIZE_FIELD) as usize;
            let namesize = field(CPIO_NAMESIZE_FIELD) as usize;
            let name_start = offset + CPIO_NEWC_HEADER_LEN;
            let name = &data[name_start..name_start + namesize];
            assert_eq!(name.last(), Some(&0));
            let name = std::str::from_utf8(&name[..name.len() - 1])
                .unwrap()
                .to_owned();
            let payload = (name_start + namesize).next_multiple_of(CPIO_ALIGN);
            entries.push((name, mode, data[payload..payload + size].to_vec()));
            offset = (payload + size).next_multiple_of(CPIO_ALIGN);
        }
        entries
    }

    fn decode_gz_entries(gz: &[u8]) -> Vec<(String, u32, Vec<u8>)> {
        read_entries(&decompress_gz(gz).unwrap())
    }

    fn decode_multi_gz_entries(gz: &[u8]) -> Vec<(String, u32, Vec<u8>)> {
        let mut all = Vec::new();
        MultiGzDecoder::new(gz).read_to_end(&mut all).unwrap();
        read_entries(&all)
    }

    fn corrupt_header(patches: &[(Range<usize>, &[u8])]) -> Vec<u8> {
        let mut header = vec![b'0'; CPIO_NEWC_HEADER_LEN];
        header[..CPIO_NEWC_MAGIC.len()].copy_from_slice(CPIO_NEWC_MAGIC);
        for (range, bytes) in patches {
            header[range.clone()].copy_from_slice(bytes);
        }
        header
    }

    // Test: Inject a duplicate executable name when an earlier file payload
    //       contains a fake CPIO trailer.
    // Expected: Original payloads stay intact and the replacement entry and
    //           mode appear last before the real trailer.
    #[test]
    fn injection_preserves_payload_and_appends_replacement() {
        let mut fake = Vec::new();
        write_cpio_entry(&mut fake, TRAILER_NAME, &[], 0);
        let mut orig = Vec::new();
        write_cpio_entry(&mut orig, "nested/archive", &fake, FILE_MODE);
        write_cpio_entry(&mut orig, "pipette", ORIGINAL_PAYLOAD, PRIVATE_FILE_MODE);
        write_cpio_entry(&mut orig, TRAILER_NAME, &[], 0);
        let gz = compress_gz(&orig).unwrap();
        let merged = inject_into_initrd(&gz, "pipette", REPLACEMENT_PAYLOAD, EXEC_MODE).unwrap();
        let entries = decode_gz_entries(&merged);
        assert_eq!(
            entries,
            [
                ("nested/archive".into(), FILE_MODE, fake),
                (
                    "pipette".into(),
                    PRIVATE_FILE_MODE,
                    ORIGINAL_PAYLOAD.to_vec()
                ),
                ("pipette".into(), EXEC_MODE, REPLACEMENT_PAYLOAD.to_vec()),
                (TRAILER_NAME.into(), 0, vec![]),
            ]
        );
    }

    // Test: Append two independent gzip layers to an existing initrd,
    //       including binary bytes and an empty file.
    // Expected: Existing compressed prefix stays byte-identical, each appended
    //           layer decodes as a complete archive, and multi-member
    //           decompression yields all entries in order.
    #[test]
    fn appended_layers_preserve_existing_compressed_bytes() {
        let mut orig = Vec::new();
        write_cpio_entry(&mut orig, "init", b"original", EXEC_MODE);
        write_cpio_entry(&mut orig, TRAILER_NAME, &[], 0);
        let prefix = compress_gz(&orig).unwrap();
        let mut initrd = prefix.clone();
        append_to_initrd(&mut initrd, "bin/a", LAYER1_PAYLOAD, PRIVATE_EXEC_MODE).unwrap();
        let mid = initrd.len();
        append_to_initrd(&mut initrd, "empty", &[], FILE_MODE).unwrap();
        assert_eq!(&initrd[..prefix.len()], prefix);
        let layer1 = decode_gz_entries(&initrd[prefix.len()..mid]);
        assert_eq!(
            layer1,
            [
                ("bin/a".into(), PRIVATE_EXEC_MODE, LAYER1_PAYLOAD.to_vec()),
                (TRAILER_NAME.into(), 0, vec![]),
            ]
        );
        let layer2 = decode_gz_entries(&initrd[mid..]);
        assert_eq!(
            layer2,
            [
                ("empty".into(), FILE_MODE, vec![]),
                (TRAILER_NAME.into(), 0, vec![]),
            ]
        );
        let combined = [read_entries(&orig), layer1, layer2].concat();
        assert_eq!(decode_multi_gz_entries(&initrd), combined);
    }

    // Test: Attempt injection into invalid gzip bytes or a valid archive
    //       without a trailer.
    // Expected: Both unsupported inputs return errors rather than a fabricated
    //           initrd.
    #[test]
    fn injection_rejects_invalid_gzip_and_missing_trailer() {
        assert!(inject_into_initrd(b"not gzip", "init", b"data", EXEC_MODE).is_err());
        let mut orig = Vec::new();
        write_cpio_entry(&mut orig, "init", b"data", EXEC_MODE);
        let gz = compress_gz(&orig).unwrap();
        assert!(inject_into_initrd(&gz, "other", b"data", FILE_MODE).is_err());
    }

    // Test: Inject a file into archives whose real trailer follows leading NUL
    //       padding or headers with corrupt namesize/filesize hex fields.
    // Expected: Injection resyncs past padding and malformed headers and
    //           inserts the new entry directly before the real trailer.
    #[test]
    fn injection_resyncs_past_padding_and_corrupt_headers() {
        let mut padded = vec![0u8; LEADING_PAD_LEN];
        write_cpio_entry(&mut padded, "a", b"x", FILE_MODE);
        let prefixes = [
            padded,
            corrupt_header(&[(CPIO_NAMESIZE_FIELD, &INVALID_UTF8_FIELD)]),
            corrupt_header(&[
                (CPIO_FILESIZE_FIELD, INVALID_HEX_FIELD),
                (CPIO_NAMESIZE_FIELD, SMALL_NAMESIZE_HEX),
            ]),
        ];
        for prefix in prefixes {
            let mut archive = prefix.clone();
            write_cpio_entry(&mut archive, TRAILER_NAME, &[], 0);
            let gz = compress_gz(&archive).unwrap();
            let merged = inject_into_initrd(&gz, "added", RESYNC_PAYLOAD, FILE_MODE).unwrap();
            let decompressed = decompress_gz(&merged).unwrap();
            assert_eq!(&decompressed[..prefix.len()], prefix.as_slice());
            assert_eq!(
                read_entries(&decompressed[prefix.len()..]),
                vec![
                    ("added".into(), FILE_MODE, RESYNC_PAYLOAD.to_vec()),
                    (TRAILER_NAME.into(), 0, vec![]),
                ]
            );
        }
    }
}

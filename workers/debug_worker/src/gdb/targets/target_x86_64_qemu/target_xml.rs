// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::gdb::arch::x86::X86_64_QEMU;
use crate::gdb::targets::VmTarget;
use gdbstub::target;
use gdbstub::target::TargetError;
use gdbstub::target::TargetResult;
use std::io;
use std::io::Read;

/// Copy a range of `data` (start at `offset` with a size of `length`) to `buf`.
/// Return the size of data copied. Returns 0 if `offset >= data.len()`.
///
/// Mainly used by qXfer:_object_:read commands.
fn copy_range_to_buf(data: &[u8], offset: u64, length: usize, buf: &mut [u8]) -> io::Result<usize> {
    let Ok(offset) = usize::try_from(offset) else {
        return Ok(0);
    };
    let Some(data) = data.get(offset..) else {
        return Ok(0);
    };
    data.take(length as u64).read(buf)
}

impl target::ext::target_description_xml_override::TargetDescriptionXmlOverride
    for VmTarget<'_, X86_64_QEMU>
{
    fn target_description_xml(
        &self,
        annex: &[u8],
        offset: u64,
        length: usize,
        buf: &mut [u8],
    ) -> TargetResult<usize, Self> {
        let xml = match annex {
            b"target.xml" => TARGET_XML.trim(),
            // pulled from QEMU
            b"i386-64bit.xml" => include_str!("./i386-64bit.xml").trim(),
            _ => return Err(TargetError::NonFatal),
        };

        copy_range_to_buf(xml.trim().as_bytes(), offset, length, buf).map_err(TargetError::Io)
    }
}

/// ExdiGdbSrv doesn't parse XML with newlines in it.
const TARGET_XML: &str = r#"
<?xml version="1.0"?><!DOCTYPE target SYSTEM "gdb-target.dtd"><target><architecture>i386:x86-64</architecture><xi:include href="i386-64bit.xml"/></target>
"#;

#[cfg(test)]
mod tests {
    use super::copy_range_to_buf;
    use test_with_tracing::test;

    #[test]
    fn range_reads_clip_length_without_overflow() {
        for (offset, length, expected) in [
            (2, 3, b"cde".as_slice()),
            (6, usize::MAX, b"gh".as_slice()),
            (0, usize::MAX, b"abcde".as_slice()),
            (2, 0, b"".as_slice()),
        ] {
            let mut buf = [0xcc; 5];
            assert_eq!(
                copy_range_to_buf(b"abcdefgh", offset, length, &mut buf).unwrap(),
                expected.len()
            );
            assert_eq!(&buf[..expected.len()], expected);
            assert!(buf[expected.len()..].iter().all(|&b| b == 0xcc));
        }
    }

    #[test]
    fn range_reads_past_end_return_no_data() {
        for offset in [8, 9, u64::MAX] {
            let mut buf = [0xcc; 4];
            assert_eq!(
                copy_range_to_buf(b"abcdefgh", offset, usize::MAX, &mut buf).unwrap(),
                0
            );
            assert_eq!(buf, [0xcc; 4]);
        }
    }
}

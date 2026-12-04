// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for rejecting malformed FDT blobs and invalid property reads.
//!
//! Uses hand-built wire data to exercise header and block boundaries, structure
//! tokens, string encodings, and short integer payloads. Checks that failures
//! return errors with the expected context.

use super::*;
use test_with_tracing::test;

fn invalid_header_cases(blob_size: u32) -> [(HeaderField, u32, &'static str); 12] {
    let unaligned_structure_offset = (FDT_HEADER_SIZE + RESERVATION_ENTRY_SIZE + 1) as u32;
    let aligned_out_of_bounds_offset = u32::MAX - 3;
    [
        (HeaderField::Magic, 0, "magic"),
        (HeaderField::TotalSize, blob_size + 4, "total size"),
        (HeaderField::Version, FDT_LAST_COMPATIBLE_VERSION, "version"),
        (HeaderField::LastCompatibleVersion, FDT_VERSION, "version"),
        (
            HeaderField::ReservationsOffset,
            u32::MAX,
            "Memory reservation block",
        ),
        // Only half of the reservation-map terminator fits.
        (
            HeaderField::ReservationsOffset,
            blob_size - (RESERVATION_ENTRY_SIZE / 2) as u32,
            "empty entry",
        ),
        (
            HeaderField::StructureOffset,
            unaligned_structure_offset,
            "aligned",
        ),
        (
            HeaderField::StructureOffset,
            aligned_out_of_bounds_offset,
            "Structure block",
        ),
        (HeaderField::StructureSize, u32::MAX, "Structure block"),
        (HeaderField::StructureSize, 0, "FDT end token"),
        (HeaderField::StringsOffset, u32::MAX, "Strings block"),
        (HeaderField::StringsSize, u32::MAX, "Strings block"),
    ]
}

fn property_wire(data: &[u8], name_offset: u32, strings: &[u8]) -> Vec<u32> {
    let mut structure = words(&[
        FDT_BEGIN_NODE,
        0, // Empty root name, padded to four bytes.
        FDT_PROP,
        data.len() as u32,
        name_offset,
    ]);
    structure.extend_from_slice(data);
    structure.resize(structure.len().next_multiple_of(size_of::<u32>()), 0);
    structure.extend_from_slice(&words(&[FDT_END_NODE, FDT_END]));
    wire(&structure, strings)
}

// Test: Reject malformed fixed-header fields and block boundaries.
// Expected: Each error identifies the field or block that failed validation.
#[test]
fn invalid_headers_report_the_failed_boundary() {
    let base = wire(&words(&[FDT_BEGIN_NODE, 0, FDT_END_NODE, FDT_END]), b"p\0");
    for (field, value, expected) in invalid_header_cases(base.as_bytes().len() as u32) {
        let mut blob = base.clone();
        set_header_field(&mut blob, field, value);
        assert!(
            parse_error(blob.as_bytes()).contains(expected),
            "header field {field:?}: {expected}"
        );
    }
}

// Test: Read unaligned, truncated and invalid-magic headers.
// Expected: Parsing and header-only size reads reject invalid input explicitly.
#[test]
fn incomplete_and_unaligned_headers_are_rejected() {
    let base = wire(&words(&[FDT_BEGIN_NODE, 0, FDT_END_NODE, FDT_END]), b"p\0");
    let truncated_header_size = FDT_HEADER_SIZE - size_of::<u32>();
    assert!(parse_error(&base.as_bytes()[1..]).contains("aligned"));
    assert!(parse_error(&base.as_bytes()[..truncated_header_size]).contains("fixed FDT header"));
    assert!(
        Parser::read_total_size(&base.as_bytes()[..truncated_header_size])
            .unwrap_err()
            .to_string()
            .contains("fixed FDT header")
    );
    let mut invalid = base.clone();
    set_header_field(&mut invalid, HeaderField::Magic, 0);
    assert!(
        Parser::read_total_size(invalid.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("magic")
    );
}

const UNKNOWN_TOKEN: u32 = 0xdead_beef;
const UNTERMINATED_NODE_NAME: u32 = u32::from_be_bytes(*b"abcd");
const INVALID_UTF8_NODE_NAME: u32 = u32::from_be_bytes([0xff, 0, 0, 0]);
const MALFORMED_STRUCTURES: &[(&[u32], &str)] = &[
    (&[FDT_END], "No root"),
    (
        &[
            FDT_BEGIN_NODE,
            0,
            FDT_END_NODE,
            FDT_BEGIN_NODE,
            0,
            FDT_END_NODE,
            FDT_END,
        ],
        "More than one",
    ),
    (&[FDT_END_NODE, FDT_END], "begin node 2"),
    (&[FDT_PROP, 0, 0, FDT_END], "begin node 3"),
    (&[FDT_END, FDT_END], "begin node 9"),
    (
        &[FDT_BEGIN_NODE, 0, FDT_END, FDT_END_NODE, FDT_END],
        "node properties 9",
    ),
    (
        &[
            FDT_BEGIN_NODE,
            0,
            FDT_BEGIN_NODE,
            0,
            FDT_END,
            FDT_END_NODE,
            FDT_END_NODE,
            FDT_END,
        ],
        "children nodes 9",
    ),
    (&[UNKNOWN_TOKEN, FDT_END], "Unknown FDT token"),
    (&[FDT_BEGIN_NODE, 0, FDT_PROP, FDT_END], "property header"),
    // The property claims eight payload bytes, but the tree ends first.
    (
        &[FDT_BEGIN_NODE, 0, FDT_PROP, 8, 0, FDT_END_NODE, FDT_END],
        "property data",
    ),
    (
        &[FDT_BEGIN_NODE, UNTERMINATED_NODE_NAME, FDT_END],
        "No null terminator",
    ),
    (
        &[
            FDT_BEGIN_NODE,
            INVALID_UTF8_NODE_NAME,
            FDT_END_NODE,
            FDT_END,
        ],
        "utf8",
    ),
];

// Test: Parse invalid root/child tokens, property framing and node-name encodings.
// Expected: Every malformed structure returns its contextual parser error.
#[test]
fn malformed_structure_tokens_return_contextual_errors() {
    for (tokens, expected) in MALFORMED_STRUCTURES {
        let blob = wire(&words(tokens), b"p\0");
        let error = parse_error(blob.as_bytes());
        assert!(error.contains(expected), "{tokens:x?}: {error}");
    }
    for (mut structure, expected) in [
        (vec![0, 0, 0], "read token"),
        (
            [words(&[FDT_BEGIN_NODE]), vec![0]].concat(),
            "name alignment",
        ),
    ] {
        structure.extend_from_slice(&FDT_END.to_be_bytes());
        let blob = wire(&structure, b"");
        assert!(parse_error(blob.as_bytes()).contains(expected));
    }
}

// Test: Look up properties with invalid name offsets or string encodings.
// Expected: Each failure reports both property-name context and the exact cause.
#[test]
fn malformed_property_names_are_rejected() {
    let out_of_bounds_name_offset = 9;
    for (name_offset, strings, expected) in [
        (
            out_of_bounds_name_offset,
            &b"p\0"[..],
            "Invalid string block offset",
        ),
        (0, &b"p"[..], "No null terminator"),
        (0, &b"\xff\0"[..], "utf8"),
    ] {
        let blob = property_wire(&[], name_offset, strings);
        let parser = Parser::new(blob.as_bytes()).unwrap();
        let root = parser.root().unwrap();
        let error = match root.find_property("p") {
            Err(error) => error.to_string(),
            Ok(_) => panic!("malformed property name accepted"),
        };
        assert!(error.contains("Property name string"));
        assert!(error.contains(expected), "{error}");
    }
}

// Test: Read unterminated or invalid UTF-8 property data as a string.
// Expected: The public string reader returns the corresponding encoding error.
#[test]
fn malformed_property_strings_are_rejected() {
    for (data, expected) in [
        (&b"abc"[..], "No null terminator"),
        (&b"\xff\0"[..], "utf8"),
    ] {
        let blob = property_wire(data, 0, b"p\0");
        let parser = Parser::new(blob.as_bytes()).unwrap();
        let root = parser.root().unwrap();
        let property = root.find_property("p").unwrap().unwrap();
        assert!(
            property
                .read_str()
                .unwrap_err()
                .to_string()
                .contains(expected)
        );
    }
}

// Test: Read two- and three-byte properties as u32 values or u64 lists.
// Expected: Both readers reject short payloads with property-name context.
#[test]
fn short_property_values_reject_integer_reads() {
    for data in [&b"abc"[..], &b"\xff\0"[..]] {
        let blob = property_wire(data, 0, b"p\0");
        let parser = Parser::new(blob.as_bytes()).unwrap();
        let root = parser.root().unwrap();
        let property = root.find_property("p").unwrap().unwrap();
        assert!(
            property
                .read_u32(0)
                .unwrap_err()
                .to_string()
                .contains("Property p data buffer len")
        );
        let error = match property.as_64_list() {
            Err(error) => error.to_string(),
            Ok(_) => panic!("malformed u64 list accepted"),
        };
        assert!(error.contains("Property p data buffer len"));
    }
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

extern crate std;

use crate::builder::Builder;
use crate::builder::BuilderConfig;
use crate::builder::Error as BuildError;
use crate::parser::Parser;
use std::string::String;
use std::string::ToString;
use std::vec;
use std::vec::Vec;
use test_with_tracing::test;
use zerocopy::IntoBytes;

mod malformed;

// Keep these wire-format values independent of the production encoder and parser.
const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_VERSION: u32 = 17;
const FDT_LAST_COMPATIBLE_VERSION: u32 = 16;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;
const FDT_HEADER_SIZE: usize = 40;
const RESERVATION_ENTRY_SIZE: usize = 16;

#[derive(Clone, Copy, Debug)]
enum HeaderField {
    Magic = 0,
    TotalSize = 1,
    StructureOffset = 2,
    StringsOffset = 3,
    ReservationsOffset = 4,
    Version = 5,
    LastCompatibleVersion = 6,
    StringsSize = 8,
    StructureSize = 9,
}

// Encode wire words independently of the builder being tested.
fn words(values: &[u32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_be_bytes())
        .collect()
}

// Use u32 storage so malformed-wire tests still satisfy the parser's alignment contract.
fn wire(structure: &[u8], strings: &[u8]) -> Vec<u32> {
    let structure_offset = FDT_HEADER_SIZE + RESERVATION_ENTRY_SIZE;
    let strings_offset = structure_offset + structure.len();
    let total = (strings_offset + strings.len()).next_multiple_of(size_of::<u32>());
    let header = [
        FDT_MAGIC,
        total as u32,
        structure_offset as u32,
        strings_offset as u32,
        FDT_HEADER_SIZE as u32,
        FDT_VERSION,
        FDT_LAST_COMPATIBLE_VERSION,
        7, // Boot CPU ID.
        strings.len() as u32,
        structure.len() as u32,
    ];
    let mut bytes = words(&header);
    bytes.resize(structure_offset, 0); // Empty reservation-map terminator.
    bytes.extend_from_slice(structure);
    bytes.extend_from_slice(strings);
    bytes.resize(total, 0);
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|chunk| u32::from_ne_bytes(*chunk))
        .collect()
}

fn set_header_field(blob: &mut [u32], field: HeaderField, value: u32) {
    let offset = field as usize * size_of::<u32>();
    blob.as_mut_bytes()[offset..offset + size_of::<u32>()].copy_from_slice(&value.to_be_bytes());
}

fn parse_error(blob: &[u8]) -> String {
    match Parser::new(blob) {
        Err(error) => error.to_string(),
        Ok(parser) => match parser.root() {
            Err(error) => error.to_string(),
            Ok(_) => panic!("malformed FDT was accepted"),
        },
    }
}

const PROPERTY_NAMES: [&str; 7] = [
    "flag", "u32s", "u64s", "sequence", "strings", "binary", "empty",
];
const BOOT_CPU_ID: u32 = 7;

fn sample_reservations() -> [crate::ReserveEntry; 2] {
    [
        crate::ReserveEntry {
            address: 0x3000.into(),
            size: 0x1000.into(),
        },
        crate::ReserveEntry {
            address: 0x1000.into(),
            size: 0x1000.into(),
        },
    ]
}

fn build_property_tree(buffer: &mut [u32]) -> usize {
    let reservations = sample_reservations();
    let mut builder = Builder::new(BuilderConfig {
        blob_buffer: buffer.as_mut_bytes(),
        string_table_cap: 128,
        memory_reservations: &reservations,
    })
    .unwrap();
    let [
        flag_name,
        u32s_name,
        u64s_name,
        sequence_name,
        strings_name,
        binary_name,
        empty_name,
    ] = PROPERTY_NAMES.map(|name| builder.add_string(name).unwrap());
    builder
        .start_node("")
        .unwrap()
        .add_null(flag_name)
        .unwrap()
        .add_u32_array(u32s_name, &[0x0102_0304, u32::MAX])
        .unwrap()
        .add_u64_array(u64s_name, &[0x0102_0304_0506_0708, u64::MAX])
        .unwrap()
        .add_u64_list(sequence_name, (1..=3).map(|value| value << 32))
        .unwrap()
        .add_str_array(strings_name, &["alpha", "", "omega"])
        .unwrap()
        .add_prop_array(binary_name, &[&[0xaa, 0], &[0x7f]])
        .unwrap()
        .add_u32_array(empty_name, &[])
        .unwrap()
        .end_node()
        .unwrap()
        .build(BOOT_CPU_ID)
        .unwrap()
}

// Test: Round-trip header metadata, reservations and property ordering.
// Expected: Sizes, boot CPU, reservation order and property names are unchanged.
#[test]
fn property_tree_preserves_metadata_and_order() {
    let mut buffer = [0u32; 256];
    let len = build_property_tree(&mut buffer);
    let bytes = &buffer.as_bytes()[..len];
    assert_eq!(
        Parser::read_total_size(&bytes[..FDT_HEADER_SIZE]).unwrap(),
        len
    );
    let parser = Parser::new(bytes).unwrap();
    assert_eq!(parser.total_size, len);
    assert_eq!(parser.boot_cpuid_phys, BOOT_CPU_ID);
    assert_eq!(
        parser
            .memory_reservations()
            .map(Result::unwrap)
            .collect::<Vec<_>>(),
        sample_reservations()
    );
    let root = parser.root().unwrap();
    assert_eq!(
        root.properties()
            .map(|prop| prop.unwrap().name)
            .collect::<Vec<_>>(),
        PROPERTY_NAMES
    );
}

// Test: Round-trip integer arrays/lists and read indexes outside their bounds.
// Expected: Wire bytes and values are exact; invalid indexes return errors.
#[test]
fn integer_properties_preserve_wire_values_and_bounds() {
    let mut buffer = [0u32; 256];
    let len = build_property_tree(&mut buffer);
    let parser = Parser::new(&buffer.as_bytes()[..len]).unwrap();
    let root = parser.root().unwrap();
    let property = root.find_property("u32s").unwrap().unwrap();
    assert_eq!(property.data, &[1, 2, 3, 4, 0xff, 0xff, 0xff, 0xff]);
    assert_eq!(property.read_u32(1).unwrap(), u32::MAX);
    assert!(property.read_u32(2).is_err());
    assert!(property.read_u64(usize::MAX).is_err());
    let property = root.find_property("u64s").unwrap().unwrap();
    assert_eq!(
        property.as_64_list().unwrap().collect::<Vec<_>>(),
        [0x0102_0304_0506_0708, u64::MAX]
    );
    assert_eq!(
        root.find_property("sequence")
            .unwrap()
            .unwrap()
            .as_64_list()
            .unwrap()
            .collect::<Vec<_>>(),
        [1u64 << 32, 2u64 << 32, 3u64 << 32]
    );
}

// Test: Round-trip string, binary and empty properties, then find a missing name.
// Expected: Separators and bytes survive; empty and absent values stay distinct.
#[test]
fn string_binary_and_empty_properties_preserve_wire_values() {
    let mut buffer = [0u32; 256];
    let len = build_property_tree(&mut buffer);
    let parser = Parser::new(&buffer.as_bytes()[..len]).unwrap();
    let root = parser.root().unwrap();
    assert!(root.find_property("flag").unwrap().unwrap().data.is_empty());
    assert_eq!(
        root.find_property("strings").unwrap().unwrap().data,
        b"alpha\0\0omega\0"
    );
    assert_eq!(
        root.find_property("binary").unwrap().unwrap().data,
        &[0xaa, 0, 0x7f]
    );
    assert_eq!(
        root.find_property("empty")
            .unwrap()
            .unwrap()
            .as_64_list()
            .unwrap()
            .count(),
        0
    );
    assert!(root.find_property("absent").unwrap().is_none());
}

const NOP_PADDED_STRUCTURE: &[u32] = &[
    FDT_NOP,
    FDT_BEGIN_NODE,
    0, // Empty root name, padded to four bytes.
    FDT_NOP,
    FDT_PROP,
    4, // Property payload length in bytes.
    0, // Offset of "p" in the strings block.
    0x1234_5678,
    FDT_NOP,
    FDT_BEGIN_NODE,
    u32::from_be_bytes(*b"c\0\0\0"),
    FDT_NOP,
    FDT_END_NODE, // Child "c".
    FDT_NOP,
    FDT_END_NODE, // Root.
    FDT_NOP,
    FDT_END,
];

// Test: Parse NOP padding around properties, children and the root.
// Expected: Padding is invisible; names, payloads and counts are unchanged.
#[test]
fn nop_padding_is_skipped_at_every_tree_boundary() {
    let blob = wire(&words(NOP_PADDED_STRUCTURE), b"p\0");
    let parser = Parser::new(blob.as_bytes()).unwrap();
    let root = parser.root().unwrap();
    assert_eq!(
        root.find_property("p")
            .unwrap()
            .unwrap()
            .read_u32(0)
            .unwrap(),
        0x1234_5678
    );
    let children = root
        .children()
        .map(|node| node.unwrap().name)
        .collect::<Vec<_>>();
    assert_eq!(children, ["c"]);
    assert_eq!(root.properties().count(), 1);
}

// Test: Fill the strings block exactly and attempt to exceed its capacity.
// Expected: Oversized strings fail; the exact-fit property still builds and parses.
#[test]
fn builder_string_capacity_boundaries_return_out_of_space() {
    let mut buffer = [0u32; 64];
    let string_table_cap = b"abc\0".len();
    let mut builder = Builder::new(BuilderConfig {
        blob_buffer: buffer.as_mut_bytes(),
        string_table_cap,
        memory_reservations: &[],
    })
    .unwrap();
    assert_eq!(
        builder.add_string("abcd").unwrap_err(),
        BuildError::OutOfSpace
    );
    let id = builder.add_string("abc").unwrap();
    assert_eq!(builder.add_string("").unwrap_err(), BuildError::OutOfSpace);
    let len = builder
        .start_node("")
        .unwrap()
        .add_null(id)
        .unwrap()
        .end_node()
        .unwrap()
        .build(0)
        .unwrap();
    let parser = Parser::new(&buffer.as_bytes()[..len]).unwrap();
    let root = parser.root().unwrap();
    assert!(root.find_property("abc").unwrap().unwrap().data.is_empty());
}

// Test: Leave room for BEGIN_NODE and a name's NUL, but not its padding.
// Expected: Starting the root returns OutOfSpace.
#[test]
fn builder_requires_space_for_node_name_padding() {
    let string_table_cap = b"abc\0".len();
    let fixed_blocks_size = FDT_HEADER_SIZE + RESERVATION_ENTRY_SIZE + string_table_cap;
    let unpadded_root_start_size = size_of::<u32>() + 1; // BEGIN_NODE and the name's NUL.
    let mut buffer = [0u32; 32];
    let builder = Builder::new(BuilderConfig {
        blob_buffer: &mut buffer.as_mut_bytes()[..fixed_blocks_size + unpadded_root_start_size],
        string_table_cap,
        memory_reservations: &[],
    })
    .unwrap();
    assert!(matches!(
        builder.start_node(""),
        Err(BuildError::OutOfSpace)
    ));
}

// Test: Leave room for an empty root but not the final FDT_END token.
// Expected: The root completes, but finishing the blob returns OutOfSpace.
#[test]
fn builder_requires_space_for_final_end_token() {
    let string_table_cap = b"abc\0".len();
    let fixed_blocks_size = FDT_HEADER_SIZE + RESERVATION_ENTRY_SIZE + string_table_cap;
    let root_node_size = 3 * size_of::<u32>(); // BEGIN_NODE, padded name and END_NODE.
    let mut buffer = [0u32; 32];
    let builder = Builder::new(BuilderConfig {
        blob_buffer: &mut buffer.as_mut_bytes()[..fixed_blocks_size + root_node_size],
        string_table_cap,
        memory_reservations: &[],
    })
    .unwrap();
    assert_eq!(
        builder
            .start_node("")
            .unwrap()
            .end_node()
            .unwrap()
            .build(0)
            .unwrap_err(),
        BuildError::OutOfSpace
    );
}

const SHARED_NAME_STRUCTURE: &[u32] = &[
    FDT_BEGIN_NODE,
    0, // Empty root name, padded to four bytes.
    FDT_PROP,
    4, // Property payload length in bytes.
    0, // Offset of "linux,phandle".
    0x0102_0304,
    FDT_PROP,
    4,                      // Property payload length in bytes.
    b"linux,".len() as u32, // Offset of the suffix "phandle".
    0x0102_0304,
    FDT_END_NODE,
    FDT_END,
];

// Test: Parse phandle aliases whose names share storage in a compact strings
//       block: "phandle" starts inside the existing "linux,phandle" string.
// Expected: Both exact property names and their big-endian handle survive;
//       a name offset need not follow a NUL or begin a separately stored string.
#[test]
fn property_names_can_reference_shared_string_suffixes() {
    let blob = wire(&words(SHARED_NAME_STRUCTURE), b"linux,phandle\0");
    let parser = Parser::new(blob.as_bytes()).unwrap();
    let root = parser.root().unwrap();
    assert_eq!(
        root.properties()
            .map(|property| {
                let property = property.unwrap();
                (property.name, property.read_u32(0).unwrap())
            })
            .collect::<Vec<_>>(),
        [("linux,phandle", 0x0102_0304), ("phandle", 0x0102_0304)]
    );
    for name in ["linux,phandle", "phandle"] {
        assert_eq!(
            root.find_property(name).unwrap().unwrap().data,
            &[1, 2, 3, 4]
        );
    }
    assert!(root.find_property("handle").unwrap().is_none());
}

const EXPECTED_CPU_TREE_SIZE: usize = 132;
const EXPECTED_REBUILT_TREE_SIZE: usize = 104;
const GUARD_SIZE: usize = 16;
const GUARD_BYTE: u8 = 0xa5;
const CPU_A_ID: u32 = 0x0102_0304;
const CPU_B_ID: u32 = 0xa0b0_c0d0;
const CPU_NODES: [(&str, u32); 2] = [("a", CPU_A_ID), ("b", CPU_B_ID)];
const CPU_BUFFER_WORDS: usize = (EXPECTED_CPU_TREE_SIZE + GUARD_SIZE) / size_of::<u32>();

const CPU_TREE_HEADER: &[u32] = &[
    FDT_MAGIC,
    EXPECTED_CPU_TREE_SIZE as u32,
    60,                     // Structure block offset.
    56,                     // Strings block offset.
    FDT_HEADER_SIZE as u32, // Reservation-map offset.
    FDT_VERSION,
    FDT_LAST_COMPATIBLE_VERSION,
    CPU_A_ID, // Boot CPU ID.
    4,        // Strings block size: "reg\0".
    72,       // Structure block size.
];

const CPU_TREE_STRUCTURE: &[u32] = &[
    FDT_BEGIN_NODE,
    0, // Empty root name, padded to four bytes.
    FDT_BEGIN_NODE,
    u32::from_be_bytes(*b"a\0\0\0"),
    FDT_PROP,
    4, // Property payload length in bytes.
    0, // Offset of "reg" in the strings block.
    0x0102_0304,
    FDT_END_NODE, // CPU "a".
    FDT_BEGIN_NODE,
    u32::from_be_bytes(*b"b\0\0\0"),
    FDT_PROP,
    4, // Property payload length in bytes.
    0, // Offset of "reg" in the strings block.
    0xa0b0_c0d0,
    FDT_END_NODE, // CPU "b".
    FDT_END_NODE, // Root.
    FDT_END,
];

fn build_cpu_tree(buffer: &mut [u8], cpus: &[(&str, u32)], boot_cpu_id: u32) -> usize {
    let mut builder = Builder::new(BuilderConfig {
        blob_buffer: buffer,
        string_table_cap: b"reg\0".len(),
        memory_reservations: &[],
    })
    .unwrap();
    let reg = builder.add_string("reg").unwrap();
    let mut root = builder.start_node("").unwrap();
    for &(name, cpu_id) in cpus {
        root = root
            .start_node(name)
            .unwrap()
            .add_u32(reg, cpu_id)
            .unwrap()
            .end_node()
            .unwrap();
    }
    root.end_node().unwrap().build(boot_cpu_id).unwrap()
}

fn cpu_tree_buffer() -> ([u32; CPU_BUFFER_WORDS], usize) {
    let mut buffer = [0u32; CPU_BUFFER_WORDS];
    buffer.as_mut_bytes()[EXPECTED_CPU_TREE_SIZE..].fill(GUARD_BYTE);
    let len = build_cpu_tree(
        &mut buffer.as_mut_bytes()[..EXPECTED_CPU_TREE_SIZE],
        &CPU_NODES,
        CPU_A_ID,
    );
    (buffer, len)
}

// Test: Serialize sibling CPU nodes into an exactly sized destination.
// Expected: All bytes match independent FDT framing; trailing storage is intact.
#[test]
fn cpu_tree_matches_exact_wire_bytes_without_overwriting_guard() {
    let (buffer, len) = cpu_tree_buffer();
    let mut expected = words(CPU_TREE_HEADER);
    expected.extend_from_slice(&[0; RESERVATION_ENTRY_SIZE]);
    expected.extend_from_slice(b"reg\0");
    expected.extend_from_slice(&words(CPU_TREE_STRUCTURE));
    assert_eq!(len, expected.len());
    assert_eq!(&buffer.as_bytes()[..len], expected);
    assert_eq!(&buffer.as_bytes()[len..], &[GUARD_BYTE; GUARD_SIZE]);
}

// Test: Parse siblings sharing the same "reg" property name.
// Expected: Child order and each child's distinct CPU ID are preserved.
#[test]
fn sibling_cpu_nodes_keep_distinct_values() {
    let (buffer, len) = cpu_tree_buffer();
    let parser = Parser::new(&buffer.as_bytes()[..len]).unwrap();
    let root = parser.root().unwrap();
    assert_eq!(
        root.children()
            .map(|node| {
                let node = node.unwrap();
                (
                    node.name,
                    node.find_property("reg")
                        .unwrap()
                        .unwrap()
                        .read_u32(0)
                        .unwrap(),
                )
            })
            .collect::<Vec<_>>(),
        CPU_NODES
    );
}

// Test: Reset a two-CPU destination and build a smaller one-CPU tree in it.
// Expected: Metadata and CPU ID update; no stale child or trailing write remains.
#[test]
fn rebuilding_cpu_tree_preserves_guard_and_removes_stale_child() {
    let (mut buffer, len) = cpu_tree_buffer();
    buffer.as_mut_bytes()[..len].fill(0);
    let rebuilt_cpu_id = 7;
    let new_len = build_cpu_tree(
        &mut buffer.as_mut_bytes()[..len],
        &[("a", rebuilt_cpu_id)],
        rebuilt_cpu_id,
    );
    let parser = Parser::new(&buffer.as_bytes()[..new_len]).unwrap();
    assert_eq!(new_len, EXPECTED_REBUILT_TREE_SIZE);
    assert_eq!(parser.total_size, new_len);
    assert_eq!(parser.boot_cpuid_phys, rebuilt_cpu_id);
    let root = parser.root().unwrap();
    let mut children = root.children();
    let first = children.next().unwrap().unwrap();
    assert_eq!(first.name, "a");
    let property = first.find_property("reg").unwrap().unwrap();
    assert_eq!(property.read_u32(0).unwrap(), rebuilt_cpu_id);
    assert!(children.next().is_none());
    assert_eq!(&buffer.as_bytes()[len..], &[GUARD_BYTE; GUARD_SIZE]);
}

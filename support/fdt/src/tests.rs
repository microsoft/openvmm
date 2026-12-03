// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests for FDT construction and parsing.
//!
//! This module provides shared fixtures and wire-format helpers. Child modules
//! in tests/ group builder, parser, and malformed-input tests. Existing inline
//! tests were moved into these groups to keep the expanded suite organized.
//!
//! These remain crate-local unit tests, not separate integration tests.

extern crate std;

use crate::builder::Builder;
use crate::builder::BuilderConfig;
use crate::parser::Parser;
use std::string::String;
use std::string::ToString;
use std::vec;
use std::vec::Vec;
use zerocopy::IntoBytes;

mod builder;
mod malformed;
mod parser;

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

const EXPECTED_CPU_TREE_SIZE: usize = 132;
const EXPECTED_REBUILT_TREE_SIZE: usize = 104;
const GUARD_SIZE: usize = 16;
const GUARD_BYTE: u8 = 0xa5;
const CPU_A_ID: u32 = 0x0102_0304;
const CPU_B_ID: u32 = 0xa0b0_c0d0;
const CPU_NODES: [(&str, u32); 2] = [("a", CPU_A_ID), ("b", CPU_B_ID)];
const CPU_BUFFER_WORDS: usize = (EXPECTED_CPU_TREE_SIZE + GUARD_SIZE) / size_of::<u32>();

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

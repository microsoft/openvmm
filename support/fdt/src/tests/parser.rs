// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for valid FDT parsing and builder/parser round trips.
//!
//! Covers metadata, property values, tree traversal, NOP padding, and shared
//! string-table suffixes. Also checks exact wire encoding and buffer reuse
//! without overwriting unused capacity.

use super::*;
use crate::builder::StringId;
use crate::parser::Node;
use crate::spec::ReserveEntry;
use std::format;
use test_with_tracing::test;

#[derive(Debug, Clone, PartialEq, Eq)]
enum DtProp {
    PropA(u64),
    PropB(Vec<u8>),
    Reg(u32),
    SuperAwesomeProp(String),
    PropList(Vec<u64>),
}

#[derive(Debug, PartialEq, Eq)]
struct DtNode {
    name: String,
    children: Vec<DtNode>,
    properties: Vec<DtProp>,
}

#[derive(Debug, PartialEq, Eq)]
struct Dt {
    boot_cpuid_phys: u32,
    root: DtNode,
    memory_reservations: Vec<ReserveEntry>,
}

struct PropIds {
    propa: StringId,
    propb: StringId,
    reg: StringId,
    saprop: StringId,
    proplist: StringId,
}

macro_rules! build_fdt_props {
    ($ids:expr, $node:expr, $builder:expr) => {{
        let mut new_builder = $builder.start_node(&$node.name).unwrap();

        for prop in &$node.properties {
            new_builder = match &prop {
                DtProp::PropA(val) => new_builder.add_u64($ids.propa, *val).unwrap(),
                DtProp::PropB(val) => new_builder.add_prop_array($ids.propb, &[&val]).unwrap(),
                DtProp::Reg(val) => new_builder.add_u32($ids.reg, *val).unwrap(),
                DtProp::SuperAwesomeProp(val) => new_builder.add_str($ids.saprop, val).unwrap(),
                DtProp::PropList(val) => {
                    // convert to BE first, since the underlying routines require BE data
                    let big_endians = val
                        .iter()
                        .map(|v| {
                            zerocopy::byteorder::U64::<zerocopy::byteorder::BigEndian>::new(*v)
                        })
                        .collect::<Vec<_>>();

                    new_builder
                        .add_prop_array(
                            $ids.proplist,
                            big_endians
                                .iter()
                                .map(|v| v.as_bytes())
                                .collect::<Vec<_>>()
                                .as_slice(),
                        )
                        .unwrap()
                }
            };
        }

        new_builder
    }};
}

impl Dt {
    fn build_fdt(&self) -> Vec<u8> {
        let mut buf = vec![0; 4096 * 256];
        let memory_reservations = vec![ReserveEntry {
            address: 1024.into(),
            size: 2048.into(),
        }];
        let mut builder = Builder::new(BuilderConfig {
            blob_buffer: buf.as_mut_slice(),
            string_table_cap: 1024,
            memory_reservations: &memory_reservations,
        })
        .unwrap();

        let ids = PropIds {
            propa: builder.add_string("prop-a").unwrap(),
            propb: builder.add_string("test,prop-b").unwrap(),
            reg: builder.add_string("reg").unwrap(),
            saprop: builder.add_string("Awesome,super-prop").unwrap(),
            proplist: builder.add_string("prop-list").unwrap(),
        };

        // build root
        let root = &self.root;
        let mut root_builder = build_fdt_props!(&ids, root, builder);

        // build L1 nodes
        for child in &root.children {
            let mut child_builder = build_fdt_props!(&ids, child, root_builder);

            // Build L2 nodes
            for child_l2 in &child.children {
                child_builder = build_fdt_props!(&ids, child_l2, child_builder)
                    .end_node()
                    .unwrap();

                assert!(child_l2.children.is_empty());
            }

            root_builder = child_builder.end_node().unwrap();
        }

        let builder = root_builder.end_node().unwrap();

        let len = builder.build(self.boot_cpuid_phys).unwrap();
        buf.truncate(len);
        buf
    }

    fn from_fdt(buf: &[u8]) -> Self {
        let parser = Parser::new(buf).unwrap();

        let parse_props = |parser: &Node<'_>, node: &mut DtNode| {
            for prop in parser.properties() {
                let prop = prop.unwrap();
                let name = prop.name;

                let dt_prop = match name {
                    "prop-a" => DtProp::PropA(prop.read_u64(0).unwrap()),
                    "test,prop-b" => DtProp::PropB(prop.data.into()),
                    "reg" => DtProp::Reg(prop.read_u32(0).unwrap()),
                    "Awesome,super-prop" => {
                        DtProp::SuperAwesomeProp(prop.read_str().unwrap().into())
                    }
                    "prop-list" => {
                        let mut list = vec![];
                        for val in prop.as_64_list().unwrap() {
                            list.push(val);
                        }
                        DtProp::PropList(list)
                    }
                    _ => panic!("unexpected name {}", name),
                };

                node.properties.push(dt_prop);
            }
        };

        let root = parser.root().unwrap();
        let mut p_root = DtNode {
            name: root.name.into(),
            children: vec![],
            properties: vec![],
        };

        parse_props(&root, &mut p_root);

        for child in root.children() {
            let child = child.unwrap();

            let mut p_child = DtNode {
                name: child.name.into(),
                children: vec![],
                properties: vec![],
            };

            parse_props(&child, &mut p_child);

            for child_l2 in child.children() {
                let child_l2 = child_l2.unwrap();

                let mut p_child_l2 = DtNode {
                    name: child_l2.name.into(),
                    children: vec![],
                    properties: vec![],
                };

                parse_props(&child_l2, &mut p_child_l2);

                assert!(child_l2.children().next().is_none());

                p_child.children.push(p_child_l2);
            }

            p_root.children.push(p_child);
        }

        let mut memory_reservations = vec![];
        parser.memory_reservations().for_each(|entry| {
            memory_reservations.push(entry.unwrap());
        });

        Dt {
            boot_cpuid_phys: parser.boot_cpuid_phys,
            root: p_root,
            memory_reservations,
        }
    }
}

fn cpu_node(num: usize, apic_id: u32) -> DtNode {
    DtNode {
        name: format!("cpu@{}", num),
        properties: vec![DtProp::Reg(apic_id)],
        children: vec![],
    }
}

fn sample_dt() -> Dt {
    Dt {
        boot_cpuid_phys: 0,
        root: DtNode {
            name: "".into(),
            children: vec![DtNode {
                name: "cpus".into(),
                children: (0..10).map(|i| cpu_node(i, (i + 10) as u32)).collect(),
                properties: vec![DtProp::SuperAwesomeProp("super".into())],
            }],
            properties: vec![
                DtProp::PropA(0x123456789abcdef),
                DtProp::PropB(vec![]),
                DtProp::PropB(vec![1]),
                DtProp::Reg(0xabcdef),
                DtProp::SuperAwesomeProp("this is a string!".into()),
                DtProp::PropList(vec![1, 2, 3, 4, 5]),
                DtProp::PropA(0x223456789abcdef),
            ],
        },
        memory_reservations: vec![ReserveEntry {
            address: 1024.into(),
            size: 2048.into(),
        }],
    }
}

// Test: Round-trip a nested CPU tree with repeated and mixed-width properties.
// Expected: Node order, every value, the boot CPU and reservations survive.
#[test]
fn test_simple_dt() {
    let dt = sample_dt();
    let fdt = dt.build_fdt();
    let parsed_dt = Dt::from_fdt(&fdt);
    assert_eq!(dt, parsed_dt);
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

// Test: Serialize sibling CPU nodes into a buffer with extra writable capacity.
// Expected: The returned size excludes the untouched sentinel tail.
#[test]
fn cpu_tree_in_oversized_buffer_preserves_unused_capacity() {
    let mut buffer = [0u32; CPU_BUFFER_WORDS];
    buffer.as_mut_bytes()[EXPECTED_CPU_TREE_SIZE..].fill(GUARD_BYTE);
    let len = build_cpu_tree(buffer.as_mut_bytes(), &CPU_NODES, CPU_A_ID);
    assert_eq!(len, EXPECTED_CPU_TREE_SIZE);
    let parser = Parser::new(&buffer.as_bytes()[..len]).unwrap();
    assert_eq!(parser.total_size, len);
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
    buffer.as_mut_bytes()[EXPECTED_REBUILT_TREE_SIZE..len].fill(GUARD_BYTE);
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
    assert_eq!(
        &buffer.as_bytes()[new_len..len],
        &[GUARD_BYTE; EXPECTED_CPU_TREE_SIZE - EXPECTED_REBUILT_TREE_SIZE]
    );
    assert_eq!(&buffer.as_bytes()[len..], &[GUARD_BYTE; GUARD_SIZE]);
}

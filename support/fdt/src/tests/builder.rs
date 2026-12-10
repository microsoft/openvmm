// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for FDT builder validation and buffer-capacity boundaries.
//!
//! Covers memory-reservation validation, string-table limits, and space
//! required for node-name padding and the final token.

use super::*;
use crate::ReserveEntry;
use crate::builder::BubbleSortValidator;
use crate::builder::Error as BuildError;
use crate::builder::MemoryReservationValidator;
use test_with_tracing::test;

fn create_entry(address: u64, size: u64) -> ReserveEntry {
    ReserveEntry {
        address: address.into(),
        size: size.into(),
    }
}

// Test: Validate intersecting, nonidentical reserved address ranges.
// Expected: The overlap error identifies both conflicting reservations.
#[test]
fn test_overlapping_memory_reservations() {
    let entry1 = create_entry(100, 50);
    let entry2 = create_entry(120, 30);
    let reservations = [entry1, entry2];

    assert_eq!(
        BubbleSortValidator::validate_memory_reservations(&reservations),
        Err(BuildError::OverlappingMemoryReservations(entry1, entry2))
    );
}

// Test: Validate two identical reservations.
// Expected: The duplicate error identifies the repeated reservation.
#[test]
fn test_duplicate_memory_reservations() {
    let entry1 = create_entry(100, 50);
    let entry2 = create_entry(100, 50);
    let reservations = [entry1, entry2];

    assert_eq!(
        BubbleSortValidator::validate_memory_reservations(&reservations),
        Err(BuildError::DuplicateMemoryReservations(entry1))
    );
}

// Test: Validate the reserved (0, 0) sentinel as an ordinary reservation.
// Expected: Validation rejects it rather than terminating the map early.
#[test]
fn test_zero_memory_reservation() {
    let entry = create_entry(0, 0);
    let reservations = [entry];

    assert_eq!(
        BubbleSortValidator::validate_memory_reservations(&reservations),
        Err(BuildError::ZeroMemoryReservation)
    );
}

// Test: Validate separated nonempty reserved address ranges.
// Expected: Both reservations are accepted.
#[test]
fn test_valid_memory_reservations() {
    let entry1 = create_entry(100, 50);
    let entry2 = create_entry(200, 50);
    let reservations = [entry1, entry2];

    assert_eq!(
        BubbleSortValidator::validate_memory_reservations(&reservations),
        Ok(())
    );
}

// Test: Validate reservations that touch at an endpoint.
// Expected: Half-open adjacent ranges are accepted without overlap.
#[test]
fn test_valid_adjacent_memory_reservations() {
    let entry1 = create_entry(100, 50);
    let entry2 = create_entry(150, 50);
    let reservations = [entry1, entry2];

    assert_eq!(
        BubbleSortValidator::validate_memory_reservations(&reservations),
        Ok(())
    );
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

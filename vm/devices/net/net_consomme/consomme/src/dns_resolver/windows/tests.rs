// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

const QUERY: &[u8] = &[
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'f', b'o', b'o',
    0x00, 0x00, 0x01, 0x00, 0x01,
];

#[test]
fn invalid_name_character_returns_nxdomain() {
    let response = build_dns_error_response(DNS_ERROR_INVALID_NAME_CHAR as i32, QUERY);

    assert_eq!(response[3] & 0x0f, 3);
    assert_eq!(&response[12..], &QUERY[12..]);
}

#[test]
fn other_dns_errors_still_return_servfail() {
    let response = build_dns_error_response(NO_ERROR as i32 + 1, QUERY);

    assert_eq!(response[3] & 0x0f, 2);
}

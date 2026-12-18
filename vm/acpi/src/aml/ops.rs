// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Utilities for encoding procedural operations into ACPI
//! Machine Language (AML).

use super::helpers::encode_package_len;
use alloc::vec::Vec;

/// An AML operation.
pub trait OperationObject {
    fn append_to_vec(&self, byte_stream: &mut Vec<u8>);

    fn to_bytes(&self) -> Vec<u8> {
        let mut byte_stream = Vec::new();
        self.append_to_vec(&mut byte_stream);
        byte_stream
    }
}

/// An AML While operation.
pub struct WhileOp {
    pub predicate: Vec<u8>,
    pub body: Vec<u8>,
}

impl OperationObject for WhileOp {
    fn append_to_vec(&self, bytes: &mut Vec<u8>) {
        bytes.push(0xa2);
        bytes.extend(encode_package_len(self.predicate.len() + self.body.len()));
        bytes.extend(&self.predicate);
        bytes.extend(&self.body);
    }
}

/// Yields execution of an AML method for a number of milliseconds.
pub struct SleepOp {
    pub milliseconds: u64,
}

impl OperationObject for SleepOp {
    fn append_to_vec(&self, bytes: &mut Vec<u8>) {
        bytes.extend([0x5b, 0x22]);
        bytes.extend(super::helpers::encode_integer(self.milliseconds));
    }
}

/// A bitwise AND AML operation.
pub struct AndOp {
    pub operand1: Vec<u8>,
    pub operand2: Vec<u8>,
    pub target_name: Vec<u8>,
}

impl OperationObject for AndOp {
    fn append_to_vec(&self, byte_stream: &mut Vec<u8>) {
        byte_stream.push(0x7b);
        byte_stream.extend_from_slice(&self.operand1);
        byte_stream.extend_from_slice(&self.operand2);
        byte_stream.extend_from_slice(&self.target_name);
    }
}

/// A bitwise OR AML operation.
pub struct OrOp {
    pub operand1: Vec<u8>,
    pub operand2: Vec<u8>,
    pub target_name: Vec<u8>,
}

impl OperationObject for OrOp {
    fn append_to_vec(&self, byte_stream: &mut Vec<u8>) {
        byte_stream.push(0x7d);
        byte_stream.extend_from_slice(&self.operand1);
        byte_stream.extend_from_slice(&self.operand2);
        byte_stream.extend_from_slice(&self.target_name);
    }
}

/// An AML If conditional operation.
pub struct IfOp {
    /// Pre-serialized predicate expression.
    pub predicate: Vec<u8>,
    /// Pre-serialized body operations.
    pub body: Vec<u8>,
}

impl OperationObject for IfOp {
    fn append_to_vec(&self, byte_stream: &mut Vec<u8>) {
        byte_stream.push(0xa0); // IfOp
        let inner_len = self.predicate.len() + self.body.len();
        byte_stream.extend_from_slice(&encode_package_len(inner_len));
        byte_stream.extend_from_slice(&self.predicate);
        byte_stream.extend_from_slice(&self.body);
    }
}

/// An AML Else operation (must follow an IfOp).
pub struct ElseOp {
    /// Pre-serialized body operations.
    pub body: Vec<u8>,
}

impl OperationObject for ElseOp {
    fn append_to_vec(&self, byte_stream: &mut Vec<u8>) {
        byte_stream.push(0xa1); // ElseOp
        byte_stream.extend_from_slice(&encode_package_len(self.body.len()));
        byte_stream.extend_from_slice(&self.body);
    }
}

/// An AML Store operation (Store source to destination).
pub struct StoreOp {
    /// Pre-serialized source operand.
    pub source: Vec<u8>,
    /// Pre-serialized destination (must be a SuperName — name, local, arg, etc.).
    pub destination: Vec<u8>,
}

impl OperationObject for StoreOp {
    fn append_to_vec(&self, byte_stream: &mut Vec<u8>) {
        byte_stream.push(0x70); // StoreOp
        byte_stream.extend_from_slice(&self.source);
        byte_stream.extend_from_slice(&self.destination);
    }
}

/// An AML LEqual comparison.
pub struct LEqualOp {
    /// Pre-serialized left operand.
    pub left: Vec<u8>,
    /// Pre-serialized right operand.
    pub right: Vec<u8>,
}

impl OperationObject for LEqualOp {
    fn append_to_vec(&self, byte_stream: &mut Vec<u8>) {
        byte_stream.push(0x93); // LEqualOp
        byte_stream.extend_from_slice(&self.left);
        byte_stream.extend_from_slice(&self.right);
    }
}

/// An AML CreateDWordField operation.
pub struct CreateDWordFieldOp {
    /// Pre-serialized source buffer.
    pub source_buffer: Vec<u8>,
    /// Pre-serialized byte index.
    pub byte_index: Vec<u8>,
    /// 4-byte field name.
    pub field_name: [u8; 4],
}

impl OperationObject for CreateDWordFieldOp {
    fn append_to_vec(&self, byte_stream: &mut Vec<u8>) {
        byte_stream.push(0x8a); // CreateDWordFieldOp
        byte_stream.extend_from_slice(&self.source_buffer);
        byte_stream.extend_from_slice(&self.byte_index);
        byte_stream.extend_from_slice(&self.field_name);
    }
}

/// An AML device notification.
pub struct NotifyOp {
    /// Pre-serialized object receiving the notification.
    pub object: Vec<u8>,
    /// Pre-serialized notification value.
    pub value: Vec<u8>,
}

impl OperationObject for NotifyOp {
    fn append_to_vec(&self, byte_stream: &mut Vec<u8>) {
        byte_stream.push(0x86); // NotifyOp
        byte_stream.extend_from_slice(&self.object);
        byte_stream.extend_from_slice(&self.value);
    }
}

/// An AML operation to return from a procedure.
pub struct ReturnOp {
    pub result: Vec<u8>,
}

impl OperationObject for ReturnOp {
    fn append_to_vec(&self, byte_stream: &mut Vec<u8>) {
        byte_stream.push(0xa4);
        byte_stream.extend_from_slice(&self.result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aml::encode_integer;
    use crate::aml::test_helpers::verify_expected_bytes;
    use alloc::vec;
    use test_with_tracing::test;

    #[test]
    fn verify_notify_operation() {
        let op = NotifyOp {
            object: vec![b'P', b'B', b'T', b'N'],
            value: encode_integer(0x80),
        };
        verify_expected_bytes(&op.to_bytes(), &[0x86, b'P', b'B', b'T', b'N', 0x0a, 0x80]);
    }

    #[test]
    fn verify_and_operation() {
        let op = AndOp {
            operand1: vec![b'S', b'T', b'A', b'_'],
            operand2: encode_integer(13),
            target_name: vec![b'S', b'T', b'A', b'_'],
        };
        let bytes = op.to_bytes();
        verify_expected_bytes(
            &bytes,
            &[
                0x7b, b'S', b'T', b'A', b'_', 0x0a, 0x0d, b'S', b'T', b'A', b'_',
            ],
        );
    }

    #[test]
    fn verify_or_operation() {
        let op = OrOp {
            operand1: vec![b'S', b'T', b'A', b'_'],
            operand2: encode_integer(13),
            target_name: vec![b'S', b'T', b'A', b'_'],
        };
        let bytes = op.to_bytes();
        verify_expected_bytes(
            &bytes,
            &[
                0x7d, b'S', b'T', b'A', b'_', 0x0a, 0x0d, b'S', b'T', b'A', b'_',
            ],
        );
    }

    #[test]
    fn verify_return_operation() {
        let op = ReturnOp {
            result: vec![b'S', b'T', b'A', b'_'],
        };
        let bytes = op.to_bytes();
        verify_expected_bytes(&bytes, &[0xa4, b'S', b'T', b'A', b'_']);
    }

    #[test]
    fn verify_if_operation() {
        // If with a simple predicate (byte 0x01 = One) and empty body
        let op = IfOp {
            predicate: vec![0x01],
            body: vec![],
        };
        let bytes = op.to_bytes();
        // 0xa0 = IfOp, 0x02 = PkgLen (1 byte predicate + 0 body + 1 len byte), 0x01 = predicate
        verify_expected_bytes(&bytes, &[0xa0, 0x02, 0x01]);
    }

    #[test]
    fn verify_else_operation() {
        // Else with a Return(One) body
        let body = ReturnOp { result: vec![0x01] }.to_bytes();
        let op = ElseOp { body };
        let bytes = op.to_bytes();
        // 0xa1 = ElseOp, 0x03 = PkgLen, 0xa4 = Return, 0x01 = One
        verify_expected_bytes(&bytes, &[0xa1, 0x03, 0xa4, 0x01]);
    }

    #[test]
    fn verify_store_operation() {
        let op = StoreOp {
            source: encode_integer(0),
            destination: vec![b'S', b'T', b'S', b'0'],
        };
        let bytes = op.to_bytes();
        // 0x70 = StoreOp, 0x00 = Zero, STS0 = destination
        verify_expected_bytes(&bytes, &[0x70, 0x00, b'S', b'T', b'S', b'0']);
    }

    #[test]
    fn verify_lequal_operation() {
        let op = LEqualOp {
            left: vec![0x68],  // Arg0
            right: vec![0x01], // One
        };
        let bytes = op.to_bytes();
        // 0x93 = LEqualOp, 0x68 = Arg0, 0x01 = One
        verify_expected_bytes(&bytes, &[0x93, 0x68, 0x01]);
    }

    #[test]
    fn verify_create_dword_field_operation() {
        let op = CreateDWordFieldOp {
            source_buffer: vec![0x6b], // Arg3
            byte_index: encode_integer(0),
            field_name: *b"STS0",
        };
        let bytes = op.to_bytes();
        // 0x8a = CreateDWordFieldOp, 0x6b = Arg3, 0x00 = Zero (index), STS0 = name
        verify_expected_bytes(&bytes, &[0x8a, 0x6b, 0x00, b'S', b'T', b'S', b'0']);
    }
}

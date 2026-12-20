// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Type definitions for types that cannot cross a mesh process boundary.

#![forbid(unsafe_code)]

use mesh::payload::Error;
use mesh::payload::FieldDecode;
use mesh::payload::FieldEncode;
use mesh::payload::inplace::InplaceOption;
use mesh::payload::protobuf::FieldReader;
use mesh::payload::protobuf::FieldSizer;
use mesh::payload::protobuf::FieldWriter;
use thiserror::Error;

/// A wrapper type that skips serializing the type and fails deserialization.
/// This allows the type to be used in a MeshPayload derive but will fail when
/// sent across a process boundary at runtime.
#[derive(Debug, Clone)]
pub struct LocalOnly<T>(pub T);

impl<T> mesh::payload::DefaultEncoding for LocalOnly<T> {
    type Encoding = LocalOnlyField;
}

impl<T> From<T> for LocalOnly<T> {
    fn from(value: T) -> Self {
        LocalOnly(value)
    }
}

/// A field encoder for fields that should be ignored on write and fail on read.
///
/// This is useful for enum variants that can't be sent across processes.
pub struct LocalOnlyField;

/// Error when attempting to deserialize an instance of [`LocalOnly`].
#[derive(Debug, Error)]
#[error("decoding local-only type")]
pub struct LocalOnlyError;

impl<T, R> FieldEncode<T, R> for LocalOnlyField {
    fn write_field(_item: T, writer: FieldWriter<'_, '_, R>) {
        tracing::warn!(
            type_name = std::any::type_name::<T>(),
            "encoding local-only type"
        );
        writer.message(|_| ());
    }

    fn compute_field_size(_item: &mut T, sizer: FieldSizer<'_>) {
        sizer.message(|_| ());
    }
}

impl<T, R> FieldDecode<'_, T, R> for LocalOnlyField {
    fn read_field(
        _item: &mut InplaceOption<'_, T>,
        _reader: FieldReader<'_, '_, R>,
    ) -> Result<(), Error> {
        Err(Error::new(LocalOnlyError))
    }

    fn default_field(_item: &mut InplaceOption<'_, T>) -> Result<(), Error> {
        Err(Error::new(LocalOnlyError))
    }
}

#[cfg(test)]
mod tests {
    use super::LocalOnly;
    use super::LocalOnlyError;
    use mesh::payload::SerializedMessage;
    use std::sync::Arc;
    use test_with_tracing::test;

    const SAMPLE_VALUE: u32 = 0xfeed_beef;
    const SERIALIZED_VALUE: u32 = 7;

    #[derive(mesh::MeshPayload)]
    struct Envelope {
        value: LocalOnly<Arc<u32>>,
    }

    #[derive(mesh::MeshPayload)]
    struct WireEnvelope {
        value: Empty,
    }

    #[derive(mesh::MeshPayload)]
    struct Empty;

    fn contains_local_only_error(mut error: &(dyn std::error::Error + 'static)) -> bool {
        loop {
            if error.is::<LocalOnlyError>() {
                return true;
            }
            let Some(next) = error.source() else {
                return false;
            };
            error = next;
        }
    }

    // Test: Clone a local-only shared object and send it through an in-process
    //       mesh channel.
    // Expected: Cloning/conversion/channel delivery preserve Arc identity, not
    //           merely an equal copy of the value.
    #[test]
    fn local_mesh_delivery_preserves_shared_object_identity() {
        let value = Arc::new(SAMPLE_VALUE);
        let wrapped: LocalOnly<_> = value.clone().into();
        let cloned = wrapped.clone();
        assert!(Arc::ptr_eq(&value, &cloned.0));
        let (send, mut receive) = mesh::channel::<Envelope>();
        send.send(Envelope { value: cloned });
        let received = futures::executor::block_on(receive.recv()).unwrap();
        assert!(Arc::ptr_eq(&value, &received.value.0));
    }

    // Test: Serialize a local-only object or omit its field entirely before
    //       decoding the destination message.
    // Expected: Both explicit and default field decoding reject the
    //           process-bound object with LocalOnlyError in the error chain.
    #[test]
    fn serialized_and_missing_local_only_fields_fail_with_the_typed_boundary_error() {
        for serialized in [
            SerializedMessage::from_message(Envelope {
                value: Arc::new(SERIALIZED_VALUE).into(),
            }),
            SerializedMessage::from_message(Empty),
            SerializedMessage::from_message(WireEnvelope { value: Empty }),
        ] {
            let result: Result<Envelope, _> = serialized.into_message();
            let error = result
                .err()
                .expect("local-only message must not deserialize");
            assert!(
                contains_local_only_error(&error),
                "missing LocalOnlyError in {error:?}"
            );
        }
    }
}

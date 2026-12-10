// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A generic, read-only PCI Capability (backed by an [`IntoBytes`] type).

use super::PciCapability;
use crate::spec::caps::CapabilityId;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use inspect::Inspect;
use std::fmt::Debug;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

/// Helper to define a read-only [`PciCapability`] from an [`IntoBytes`] type.
#[derive(Debug, Inspect)]
#[inspect(bound = "T: Debug")]
pub struct ReadOnlyCapability<T> {
    label: String,
    #[inspect(with = "|x| format!(\"0x{:02X}\", x.0)")]
    capability_id: CapabilityId,
    #[inspect(debug)]
    data: T,
}

impl<T: IntoBytes + Immutable + KnownLayout> ReadOnlyCapability<T> {
    /// Create a new [`ReadOnlyCapability`] with VENDOR_SPECIFIC capability ID
    pub fn new(label: impl Into<String>, data: T) -> Self {
        Self {
            label: label.into(),
            capability_id: CapabilityId::VENDOR_SPECIFIC,
            data,
        }
    }

    /// Create a new [`ReadOnlyCapability`] with a specific capability ID
    pub fn new_with_capability_id(
        label: impl Into<String>,
        capability_id: CapabilityId,
        data: T,
    ) -> Self {
        Self {
            label: label.into(),
            capability_id,
            data,
        }
    }
}

impl<T> PciCapability for ReadOnlyCapability<T>
where
    T: IntoBytes + Send + Sync + Debug + Immutable + KnownLayout + 'static,
{
    fn label(&self) -> &str {
        &self.label
    }

    fn capability_id(&self) -> CapabilityId {
        self.capability_id
    }

    fn len(&self) -> usize {
        size_of::<T>()
    }

    fn read(&self, offset: u16, mut value: ByteEnabledDwordRead<'_>) {
        let dword_value = if offset as usize + 4 <= self.len() {
            let offset = offset.into();
            u32::from_ne_bytes(self.data.as_bytes()[offset..offset + 4].try_into().unwrap())
        } else {
            !0
        };
        value.set(dword_value);
    }

    fn write(&mut self, offset: u16, val: ByteEnabledDwordWrite) {
        tracelimit::warn_ratelimited!(
            label = ?self.label,
            ?offset,
            ?val,
            "write to read-only capability"
        );
    }

    fn reset(&mut self) {}
}

mod save_restore {
    use super::*;
    use vmcore::save_restore::NoSavedState;
    use vmcore::save_restore::RestoreError;
    use vmcore::save_restore::SaveError;
    use vmcore::save_restore::SaveRestore;

    // This is a noop impl, as the capability is (by definition) read only.
    impl<T> SaveRestore for ReadOnlyCapability<T> {
        type SavedState = NoSavedState;

        fn save(&mut self) -> Result<Self::SavedState, SaveError> {
            Ok(NoSavedState)
        }

        fn restore(&mut self, NoSavedState: Self::SavedState) -> Result<(), RestoreError> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inspect::Node;
    use inspect::SensitivityLevel;
    use inspect::Value;
    use test_with_tracing::test;

    #[repr(transparent)]
    #[derive(Debug, IntoBytes, Immutable, KnownLayout)]
    struct Payload(u32);

    #[test]
    fn inspection_preserves_capability_metadata() {
        let capability = ReadOnlyCapability::new_with_capability_id(
            "test capability",
            CapabilityId(0xab),
            Payload(4660),
        );
        let Node::Dir(entries) = inspect::inspect("", &capability).results() else {
            panic!("capability inspection must be a directory");
        };
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            ["capability_id", "data", "label"]
        );
        for (entry, expected) in entries
            .iter()
            .zip(["0xAB", "Payload(4660)", "test capability"])
        {
            assert_eq!(entry.node, Node::Value(Value::new(expected)));
            assert_eq!(entry.sensitivity, SensitivityLevel::Unspecified);
        }
    }
}

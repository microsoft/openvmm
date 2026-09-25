// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Snapshot manifest format identifiers.

use super::MANIFEST_VERSION;
use super::SnapshotManifest;
use mesh::payload::Timestamp;
use sha2::Digest;

const FORMAT_MAGIC: &[u8] = b"OPENVMM_SNAPSHOT_V1\0";
const SAVED_STATE_SCHEMA_VERSION: u32 = 1;
const SAVED_STATE_ROOT_TYPE: &str = "openvmm.SavedState";
pub(super) const SHA256_SIZE: usize = 32;
/// Fixed snapshot-relative name of a paired scratch image.
pub const SCRATCH_FILE_NAME: &str = "scratch.img";

/// An empty manifest with the current format identifiers. Capture supplies the
/// VM configuration and identity; `write_snapshot` sets the state length.
impl Default for SnapshotManifest {
    fn default() -> Self {
        Self {
            version: MANIFEST_VERSION,
            created_at: Timestamp {
                seconds: 0,
                nanos: 0,
            },
            openvmm_version: String::new(),
            memory_size_bytes: 0,
            vp_count: 0,
            page_size: 0,
            architecture: String::new(),
            state_size_bytes: 0,
            machine_contract: None,
            format_magic: FORMAT_MAGIC.to_vec(),
            saved_state_schema_version: SAVED_STATE_SCHEMA_VERSION,
            saved_state_root_type: SAVED_STATE_ROOT_TYPE.to_owned(),
            snapshot_id: guid::Guid::ZERO,
        }
    }
}

pub(super) fn validate_sha256(digest: &[u8], description: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        digest.len() == SHA256_SIZE,
        "{description} SHA-256 digest has invalid length {}",
        digest.len(),
    );
    Ok(())
}

pub(super) fn verify_digest(
    bytes: &[u8],
    expected: &[u8],
    description: &str,
) -> anyhow::Result<()> {
    let actual: [u8; 32] = sha2::Sha256::digest(bytes).into();
    anyhow::ensure!(
        actual.as_slice() == expected,
        "{description} SHA-256 digest mismatch",
    );
    Ok(())
}

/// Validates the format identifiers and returns the declared state size.
pub(super) fn validate_header(manifest: &SnapshotManifest) -> anyhow::Result<u64> {
    anyhow::ensure!(
        manifest.version == MANIFEST_VERSION,
        "snapshot manifest version {} is not supported (expected {MANIFEST_VERSION})",
        manifest.version
    );
    anyhow::ensure!(
        manifest.format_magic == FORMAT_MAGIC,
        "invalid snapshot format magic"
    );
    anyhow::ensure!(
        manifest.saved_state_schema_version == SAVED_STATE_SCHEMA_VERSION,
        "unsupported saved-state schema version {}",
        manifest.saved_state_schema_version
    );
    anyhow::ensure!(
        manifest.saved_state_root_type == SAVED_STATE_ROOT_TYPE,
        "unsupported saved-state root type '{}'",
        manifest.saved_state_root_type
    );
    Ok(manifest.state_size_bytes)
}

// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Snapshot manifest format identifiers, capture tiers, restore policies,
//! configuration sections, and artifact names.

use super::MANIFEST_VERSION;
use super::SnapshotManifest;
use super::microvm;
use mesh::payload::Timestamp;
use sha2::Digest;

const FORMAT_MAGIC: &[u8] = b"OPENVMM_SNAPSHOT_V1\0";
const SAVED_STATE_SCHEMA_VERSION: u32 = 1;
const SAVED_STATE_ROOT_TYPE: &str = "openvmm.SavedState";
pub(super) const SHA256_SIZE: usize = 32;
/// Fleet-wide snapshot captured before image and sandbox configuration is consumed.
pub const SNAPSHOT_TIER_PLATFORM: &str = "platform";
/// Tenant-scoped snapshot captured at a warm workload handoff point.
pub const SNAPSHOT_TIER_WORKLOAD_START: &str = "workload-start";
/// Single-instance checkpoint captured during a live workload.
pub const SNAPSHOT_TIER_INSTANCE_CHECKPOINT: &str = "instance-checkpoint";
/// Reusable restore policy for snapshots that create independent instances.
pub const SNAPSHOT_RESTORE_POLICY_CLONE: &str = "clone";
/// Single-use restore policy for snapshots that continue one instance.
pub const SNAPSHOT_RESTORE_POLICY_RESUME: &str = "resume";
/// The invariant configuration section was consumed before capture.
pub const SNAPSHOT_CONFIG_INVARIANTS: u32 = 1 << 0;
/// The image-binding configuration section was consumed before capture.
pub const SNAPSHOT_CONFIG_IMAGE_BINDING: u32 = 1 << 1;
/// The per-sandbox configuration section was consumed before capture.
pub const SNAPSHOT_CONFIG_SANDBOX: u32 = 1 << 2;
pub(super) const SNAPSHOT_CONFIG_ALL: u32 =
    SNAPSHOT_CONFIG_INVARIANTS | SNAPSHOT_CONFIG_IMAGE_BINDING | SNAPSHOT_CONFIG_SANDBOX;

pub(super) const RESUME_CLAIM_FILE_NAME: &str = "resume.claim";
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
            snapshot_tier: String::new(),
            restore_policy: String::new(),
            consumed_config_sections: 0,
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

/// Validates the manifest's capture tier, restore policy, and consumed
/// configuration sections against its machine contract, and the NVX time ABI
/// records of a machine contract that carries them.
pub(super) fn validate_manifest_contents(manifest: &SnapshotManifest) -> anyhow::Result<()> {
    microvm::validate_snapshot_tier(manifest)?;
    if let Some(contract) = manifest
        .machine_contract
        .as_ref()
        .filter(|contract| super::time::carries_time_abi_records(contract))
    {
        super::time::validate_time_abi_contract(contract)?;
    }
    Ok(())
}

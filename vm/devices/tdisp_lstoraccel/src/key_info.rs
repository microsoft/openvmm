// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Reading and writing the key information section, the first section of the
//! DEVICE_SPECIFIC_INFO field reported by a local storage accelerator.

use zerocopy::FromBytes;

/// Size of the SHA-384 digests reported in this section, which uses the same
/// hash the device negotiated as its SPDM MeasurementHashAlgo.
pub const SHA384_DIGEST_SIZE: usize = 48;

/// Size of one P-384 coordinate.
pub const P384_COORD_LEN: usize = 48;

/// Size of a raw P-384 public key, such as the reported wrapping key: the
/// big-endian Qx and Qy coordinates, without a SEC 1 tag.
pub const P384_PUB_KEY_LEN: usize = 2 * P384_COORD_LEN;

/// MEK present flag value reported when the device holds no key.
const MEK_NOT_LOADED: u8 = 0;

/// MEK present flag value reported when the device holds a key.
const MEK_LOADED: u8 = 1;

/// The state of the device's media encryption key.
///
/// The two forms correspond to the two reports the key provisioning flow reads.
/// Before a key is provisioned the device reports the wrapping key it has
/// generated, so that an auth credential can be wrapped for it. Once one is
/// provisioned the device reports a digest over the wrapped auth credential
/// and the CSP public key, which is what lets us confirm the device holds the
/// key we believe it holds.
///
/// Both forms begin at offset 1, immediately after the present flag.
///
/// The wrapping key and confirmation digest borrow from the report buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyInfo<'a> {
    /// The device holds no key, and reports the wrapping key to use when
    /// provisioning one.
    NotLoaded {
        /// The device's P-384 public key (tdi_pub) as big-endian Qx || Qy,
        /// called the authorization wrapping key in the MVNI command.
        ///
        /// The key is endorsed by the signature over DEVICE_SPECIFIC_INFO, not
        /// by a certificate. The device generates a new key whenever the TDI
        /// leaves the RUN state.
        wrapping_key: &'a [u8; P384_PUB_KEY_LEN],
    },

    /// The device holds a key, and reports its confirmation of that key.
    Loaded {
        /// SHA-384 binding the wrapped auth credential to the CSP public key.
        confirmation_digest: &'a [u8; SHA384_DIGEST_SIZE],
    },
}

/// Reads the key information section from the start of the DEVICE_SPECIFIC_INFO
/// field of a local storage accelerator's TDI interface report.
///
/// Returns the section along with the bytes that follow it, which are not
/// examined here.
///
/// * `data` - DEVICE_SPECIFIC_INFO, starting at the key information section.
pub fn deserialize_key_info(data: &[u8]) -> anyhow::Result<(KeyInfo<'_>, &[u8])> {
    let (mek_present, trailing_bytes) = u8::read_from_prefix(data)
        .map_err(|e| anyhow::anyhow!("failed to deserialize MEK present flag: {e:?}"))?;

    match mek_present {
        MEK_NOT_LOADED => {
            let (size, trailing_bytes) = <[u8; 2]>::read_from_prefix(trailing_bytes)
                .map_err(|e| anyhow::anyhow!("failed to deserialize wrapping key size: {e:?}"))?;

            let wrapping_key_size = u16::from_le_bytes(size);
            anyhow::ensure!(
                usize::from(wrapping_key_size) == P384_PUB_KEY_LEN,
                "wrapping key is {wrapping_key_size} bytes, expected {P384_PUB_KEY_LEN}"
            );

            let (wrapping_key, trailing_bytes) =
                <[u8; P384_PUB_KEY_LEN]>::ref_from_prefix(trailing_bytes)
                    .map_err(|e| anyhow::anyhow!("failed to deserialize wrapping key: {e:?}"))?;

            Ok((KeyInfo::NotLoaded { wrapping_key }, trailing_bytes))
        }
        MEK_LOADED => {
            let (confirmation_digest, trailing_bytes) =
                <[u8; SHA384_DIGEST_SIZE]>::ref_from_prefix(trailing_bytes).map_err(|e| {
                    anyhow::anyhow!("failed to deserialize confirmation digest: {e:?}")
                })?;

            Ok((
                KeyInfo::Loaded {
                    confirmation_digest,
                },
                trailing_bytes,
            ))
        }
        _ => Err(anyhow::anyhow!(
            "MEK present flag is {mek_present:#04x}, which has no defined meaning"
        )),
    }
}

/// Writes a key information section out in the form a device reports it, so
/// that an emulated local storage accelerator can describe its key state.
///
/// * `key_info` - The key state to write out.
pub fn serialize_key_info(key_info: &KeyInfo<'_>) -> Vec<u8> {
    let mut buffer = Vec::new();

    match key_info {
        KeyInfo::NotLoaded { wrapping_key } => {
            buffer.push(MEK_NOT_LOADED);
            buffer.extend_from_slice(&(P384_PUB_KEY_LEN as u16).to_le_bytes());
            buffer.extend_from_slice(*wrapping_key);
        }
        KeyInfo::Loaded {
            confirmation_digest,
        } => {
            buffer.push(MEK_LOADED);
            buffer.extend_from_slice(*confirmation_digest);
        }
    }

    buffer
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_WRAPPING_KEY: [u8; P384_PUB_KEY_LEN] = [0xee; P384_PUB_KEY_LEN];

    /// The DEVICE_SPECIFIC_INFO field of a device holding no key, with
    /// `trailing` bytes standing in for the rest of the field.
    fn not_loaded(trailing: usize) -> Vec<u8> {
        let mut buffer = serialize_key_info(&KeyInfo::NotLoaded {
            wrapping_key: &TEST_WRAPPING_KEY,
        });
        buffer.extend(std::iter::repeat_n(0x11, trailing));
        buffer
    }

    /// The DEVICE_SPECIFIC_INFO field of a device holding a key.
    fn loaded() -> Vec<u8> {
        serialize_key_info(&KeyInfo::Loaded {
            confirmation_digest: &[0x5a; SHA384_DIGEST_SIZE],
        })
    }

    #[test]
    fn key_info_survives_a_round_trip() {
        let digest = [0x5a; SHA384_DIGEST_SIZE];
        let trailing = [0x11; 128];
        for (key_info, prefix) in [
            (
                KeyInfo::NotLoaded {
                    wrapping_key: &TEST_WRAPPING_KEY,
                },
                &[MEK_NOT_LOADED, 0x60, 0x00][..],
            ),
            (
                KeyInfo::Loaded {
                    confirmation_digest: &digest,
                },
                &[MEK_LOADED][..],
            ),
        ] {
            let mut buffer = serialize_key_info(&key_info);
            assert_eq!(buffer[..prefix.len()], *prefix);
            buffer.extend_from_slice(&trailing);

            let (parsed, rest) = deserialize_key_info(&buffer).unwrap();
            assert_eq!(parsed, key_info);
            assert_eq!(rest, trailing);
        }
    }

    #[test]
    fn wrapping_key_of_another_size_is_rejected() {
        for claimed_size in [0_u16, 95, 97, 600, u16::MAX] {
            let mut buffer = not_loaded(1024);
            buffer[1..3].copy_from_slice(&claimed_size.to_le_bytes());
            assert!(deserialize_key_info(&buffer).is_err());
        }
    }

    #[test]
    fn undefined_mek_present_flag_is_rejected() {
        for mek_present in [2_u8, 0x7f, 0xff] {
            let mut buffer = vec![mek_present];
            buffer.extend_from_slice(&[0; SHA384_DIGEST_SIZE]);
            assert!(deserialize_key_info(&buffer).is_err());
        }
    }

    #[test]
    fn truncated_key_info_is_rejected() {
        for buffer in [not_loaded(0), loaded()] {
            for len in 0..buffer.len() {
                assert!(deserialize_key_info(&buffer[..len]).is_err());
            }
        }
    }
}

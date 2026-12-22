// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Serde de/serialization helpers. To use one of these helpers, use the `with`
//! serde attribute: `#[serde(with = "serde_helpers::foo")]`

#![expect(missing_docs)]
#![forbid(unsafe_code)]

use std::borrow::Cow;

#[derive(serde::Deserialize)]
#[serde(transparent)]
struct CowStr<'a>(#[serde(borrow)] Cow<'a, str>);

mod prelude {
    pub use serde::Deserialize;
    pub use serde::Deserializer;
    pub use serde::Serialize;
    pub use serde::Serializer;
}

/// de/serialize a `Vec<u8>` to/from a base64 encoded string.
pub mod base64_vec {
    use crate::CowStr;
    use crate::prelude::*;
    use base64::Engine;

    pub fn serialize<S: Serializer>(v: &Vec<u8>, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let CowStr(s) = Deserialize::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

/// de/serialize a `T: Display + FromStr`
pub mod as_string {
    use crate::CowStr;
    use crate::prelude::*;
    use std::fmt::Display;
    use std::str::FromStr;

    pub fn serialize<T: Display, S: Serializer>(value: &T, ser: S) -> Result<S::Ok, S::Error> {
        ser.collect_str(value)
    }

    pub fn deserialize<'de, T, D: Deserializer<'de>>(d: D) -> Result<T, D::Error>
    where
        T: FromStr,
        T::Err: std::error::Error,
    {
        let CowStr(s) = Deserialize::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// serialize a `T: Debug`
pub mod as_debug {
    use crate::prelude::*;
    use std::fmt::Debug;

    pub fn serialize<T: Debug, S: Serializer>(value: &T, ser: S) -> Result<S::Ok, S::Error> {
        ser.collect_str(&format_args!("{:?}", value))
    }
}

/// de/serialize an [`Option<Guid>`](guid::Guid) to/from a possibly-missing GUID
/// string. Make sure to also specify `#[serde(default)]`.
pub mod opt_guid_str {
    use crate::CowStr;
    use crate::prelude::*;
    use guid::Guid;

    pub fn serialize<S: Serializer>(guid: &Option<Guid>, ser: S) -> Result<S::Ok, S::Error> {
        match guid {
            Some(guid) => ser.serialize_some(&guid.to_string()),
            None => ser.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Guid>, D::Error> {
        let s: Option<CowStr<'_>> = Deserialize::deserialize(d)?;
        Ok(match s {
            None => None,
            Some(CowStr(s)) => Some(s.parse().map_err(serde::de::Error::custom)?),
        })
    }
}

/// de/serialize an `Option<T>` (where `T` implements is de/serializable)
/// to/from a `base64` encoded string containing a JSON payload.
/// Make sure to also specify `#[serde(default)]`.
pub mod opt_base64_json {
    use crate::CowStr;
    use crate::prelude::*;
    use base64::Engine;

    pub fn serialize<S: Serializer, T: Serialize>(
        t: &Option<T>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        match t {
            Some(t) => ser.serialize_str(
                &base64::engine::general_purpose::STANDARD
                    .encode(serde_json::to_string(t).map_err(serde::ser::Error::custom)?),
            ),
            None => ser.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>, T: serde::de::DeserializeOwned>(
        d: D,
    ) -> Result<Option<T>, D::Error> {
        let s: Option<CowStr<'_>> = Deserialize::deserialize(d)?;
        Ok(match s {
            None => None,
            Some(CowStr(s)) => {
                let s = base64::engine::general_purpose::STANDARD
                    .decode(s.as_bytes())
                    .map_err(serde::de::Error::custom)?;
                Some(serde_json::from_slice(&s).map_err(serde::de::Error::custom)?)
            }
        })
    }
}

pub mod opt_base64_vec {
    use crate::CowStr;
    use base64::Engine;
    use serde::*;

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, ser: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => ser.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v)),
            None => ser.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let s: Option<CowStr<'_>> = Deserialize::deserialize(d)?;
        Ok(match s {
            Some(CowStr(s)) => Some(
                base64::engine::general_purpose::STANDARD
                    .decode(s.as_bytes())
                    .map_err(de::Error::custom)?,
            ),
            None => None,
        })
    }
}

pub mod vec_base64_vec {
    use crate::CowStr;
    use base64::Engine;
    use ser::SerializeSeq;
    use serde::*;

    pub fn serialize<S: Serializer>(v: &Vec<Vec<u8>>, ser: S) -> Result<S::Ok, S::Error> {
        let mut seq = ser.serialize_seq(Some(v.len()))?;
        for element in v {
            seq.serialize_element(&base64::engine::general_purpose::STANDARD.encode(element))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        let ss: Vec<CowStr<'_>> = Deserialize::deserialize(d)?;
        let mut vs = Vec::new();
        for CowStr(s) in ss {
            vs.push(
                base64::engine::general_purpose::STANDARD
                    .decode(s.as_bytes())
                    .map_err(de::Error::custom)?,
            );
        }
        Ok(vs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guid::Guid;
    use serde::Deserialize;
    use serde::Serialize;
    use test_with_tracing::test;

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    struct Sample {
        #[serde(with = "base64_vec")]
        bytes: Vec<u8>,
        #[serde(with = "as_string")]
        number: u32,
        #[serde(default, with = "opt_guid_str")]
        guid: Option<Guid>,
        #[serde(default, with = "opt_base64_json")]
        json: Option<Vec<u32>>,
        #[serde(default, with = "opt_base64_vec")]
        optional_bytes: Option<Vec<u8>>,
        #[serde(with = "vec_base64_vec")]
        arrays: Vec<Vec<u8>>,
    }

    fn sample() -> Sample {
        Sample {
            bytes: b"foo".to_vec(),
            number: 42,
            guid: Some(guid::guid!("12345678-9abc-def0-1234-56789abcdef0")),
            json: Some(vec![1, 2]),
            optional_bytes: Some(b"bar".to_vec()),
            arrays: vec![b"hi".to_vec()],
        }
    }

    #[test]
    fn owned_strings() {
        let expected = sample();
        let value = serde_json::to_value(&expected).unwrap();
        assert_eq!(serde_json::from_value::<Sample>(value).unwrap(), expected);
    }

    #[test]
    fn reader_strings() {
        let expected = sample();
        let bytes = serde_json::to_vec(&expected).unwrap();
        assert_eq!(
            serde_json::from_reader::<_, Sample>(&bytes[..]).unwrap(),
            expected
        );
    }

    #[test]
    fn escaped_strings() {
        let json = r#"{
            "bytes": "\u005am9v",
            "number": "\u00342",
            "guid": "\u00312345678-9abc-def0-1234-56789abcdef0",
            "json": "\u0057zEsMl0=",
            "optional_bytes": "\u0059mFy",
            "arrays": ["\u0061Gk="]
        }"#;
        assert_eq!(serde_json::from_str::<Sample>(json).unwrap(), sample());
    }

    #[test]
    fn opt_guid() {
        #[derive(Deserialize)]
        struct OptGuidSample {
            field1: u32,
            #[serde(default)]
            #[serde(with = "opt_guid_str")]
            field2: Option<Guid>,
        }

        let json = r#"
        {
            "field1": 123,
            "field2": "12345678-9abc-def0-1234-56789abcdef0"
        }"#;
        let guid_sample: OptGuidSample = serde_json::from_str(json).expect("deserialization");
        assert_eq!(guid_sample.field1, 123);
        assert_eq!(
            guid_sample.field2.expect("field2 set"),
            guid::guid!("12345678-9abc-def0-1234-56789abcdef0")
        );

        let json = r#"
        {
            "field1": 123
        }"#;
        let guid_sample: OptGuidSample = serde_json::from_str(json).expect("deserialization");
        assert_eq!(guid_sample.field1, 123);
        assert!(guid_sample.field2.is_none());
    }

    const BINARY_WIRE_BYTES: [u8; 4] = [0x00, 0x01, 0x02, 0xff];
    const BINARY_WIRE_B64: &str = "AAEC/w==";
    const EMPTY_JSON_ARRAY_B64: &str = "W10=";
    const U32_MAX_STR: &str = "4294967295";
    const U32_OVERFLOW_STR: &str = "4294967296";
    const NOT_JSON_B64: &str = "bm90IGpzb24=";
    const WRONG_JSON_TYPE_B64: &str = "WzEsIngiXQ==";
    const VALID_HI_B64: &str = "aGk=";

    // Test: Deserialize absent and null optional fields, then re-encode them.
    // Expected: Neither representation invents a payload, and serialization
    //       emits null rather than an empty GUID or base64 string.
    #[test]
    fn absent_and_null_optional_payloads_remain_absent() {
        let expected = Sample {
            bytes: vec![],
            number: 0,
            guid: None,
            json: None,
            optional_bytes: None,
            arrays: vec![],
        };
        let encoded = serde_json::json!({
            "bytes": "", "number": "0", "arrays": [],
            "guid": null, "json": null, "optional_bytes": null
        });
        for input in [
            serde_json::json!({"bytes": "", "number": "0", "arrays": []}),
            encoded.clone(),
        ] {
            let decoded: Sample = serde_json::from_value(input).unwrap();
            assert_eq!(decoded, expected);
            assert_eq!(serde_json::to_value(&decoded).unwrap(), encoded);
        }
    }

    // Test: Round-trip present empty optional bytes and JSON arrays alongside
    //       binary data containing NUL and non-UTF-8 bytes.
    // Expected: Empty payloads stay present and the exact standard-base64 wire
    //       strings preserve all bytes and array elements.
    #[test]
    fn empty_optional_payloads_are_distinct_from_null() {
        let expected = Sample {
            bytes: BINARY_WIRE_BYTES.to_vec(),
            number: u32::MAX,
            guid: None,
            json: Some(vec![]),
            optional_bytes: Some(vec![]),
            arrays: vec![vec![], BINARY_WIRE_BYTES.to_vec()],
        };
        let encoded = serde_json::json!({
            "bytes": BINARY_WIRE_B64, "number": U32_MAX_STR, "guid": null,
            "json": EMPTY_JSON_ARRAY_B64, "optional_bytes": "",
            "arrays": ["", BINARY_WIRE_B64]
        });
        assert_eq!(serde_json::to_value(&expected).unwrap(), encoded);
        assert_eq!(serde_json::from_value::<Sample>(encoded).unwrap(), expected);
    }

    // Test: Supply malformed base64, invalid embedded JSON, a bad later array
    //       element, invalid GUIDs, and invalid or overflowing numeric text.
    // Expected: Each invalid field rejects the entire message without accepting
    //       a decoded prefix or silently replacing the field with a default.
    #[test]
    fn malformed_fields_reject_the_complete_payload() {
        for (field, invalid) in [
            ("bytes", serde_json::json!("!!!!")),
            ("bytes", serde_json::json!("Zh==")),
            ("optional_bytes", serde_json::json!("!!!!")),
            ("json", serde_json::json!("!!!!")),
            ("json", serde_json::json!(NOT_JSON_B64)),
            ("json", serde_json::json!(WRONG_JSON_TYPE_B64)),
            ("arrays", serde_json::json!([VALID_HI_B64, "!!!!"])),
            ("guid", serde_json::json!("not-a-guid")),
            ("number", serde_json::json!(U32_OVERFLOW_STR)),
            ("number", serde_json::json!("-1")),
            ("number", serde_json::json!("42x")),
            ("number", serde_json::json!(42)),
        ] {
            let mut input = serde_json::to_value(sample()).unwrap();
            input[field] = invalid;
            assert!(
                serde_json::from_value::<Sample>(input).is_err(),
                "invalid {field} was accepted"
            );
        }
        assert_eq!(
            serde_json::from_value::<Sample>(serde_json::to_value(sample()).unwrap()).unwrap(),
            sample()
        );
    }
}

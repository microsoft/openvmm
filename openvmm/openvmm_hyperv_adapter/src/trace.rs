// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TraceLogging diagnostics written to the host's ETW provider.
//!
//! The host passes its provider GUID, name, and keyword to `createContext`.
//! Each context registers that provider once and writes `OpenVmmAdapter`
//! events with two UTF-8 fields, `VmId` and `Message`, so adapter events
//! appear in the host's trace. Events that belong to no VM have an empty
//! `VmId`.
//!
//! The provider is known only at run time, so the adapter encodes the
//! TraceLogging metadata itself instead of using `win_etw_macros`. The
//! encoding is public: see "How to send a TraceLogging event to ETW", "How to
//! encode metadata", and the `TlgIn_t` and `TlgOut_t` enumerations in the
//! Windows SDK header `TraceLoggingProvider.h`, and
//! [Provider Traits](https://learn.microsoft.com/windows/win32/etw/provider-traits).
//! The event metadata is byte-identical to the `win_etw_macros` output for the
//! same event. `win_etw_provider` registers the provider and writes the
//! events.

use crate::context::AdapterContext;
use guid::Guid;
use std::fmt::Display;
use std::sync::Arc;
use win_etw_provider::EtwProvider;
use win_etw_provider::EventDataDescriptor;
use win_etw_provider::EventDescriptor;
use win_etw_provider::Level;
use win_etw_provider::Provider as _;
use windows_sys::Win32::System::Diagnostics::Etw::TDH_INTYPE_MANIFEST_COUNTEDANSISTRING;
use windows_sys::Win32::System::Diagnostics::Etw::TDH_OUTTYPE_UTF8;

/// Maximum length of a provider name in bytes, excluding the NUL terminator.
pub const MAX_PROVIDER_NAME_BYTES: usize = 32_767;

/// ETW provider supplied by the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProvider {
    /// Provider GUID.
    pub id: Guid,
    /// Nonempty UTF-8 provider name without NUL characters, at most
    /// [`MAX_PROVIDER_NAME_BYTES`] long.
    pub name: String,
    /// Keyword set on every event.
    pub keyword: u64,
}

/// Provider that unit tests write to.
#[cfg(test)]
pub fn test_host_provider() -> HostProvider {
    HostProvider {
        id: guid::guid!("26aa5241-4589-4781-a7d6-11fabb8debd0"),
        name: "OpenVmm.HyperVAdapter.Test".to_owned(),
        keyword: 0x1,
    }
}

/// `WINEVENT_CHANNEL_TRACELOGGING` (`winmeta.h`), the default channel of a
/// TraceLogging event.
const CHANNEL_TRACELOGGING: u8 = 11;

/// `_TlgInChain`: the field metadata includes an `OutType` byte.
const IN_CHAIN: u8 = 0x80;

/// `_TlgInTypeMask`: an `InType` uses the low 5 bits; the other bits are
/// flags.
const IN_TYPE_MASK: u8 = 31;

/// `TlgInCOUNTEDANSISTRING`, equal to `TDH_INTYPE_MANIFEST_COUNTEDANSISTRING`
/// (`tdh.h`): a `UINT16` byte count followed by the bytes.
const IN_COUNTED_ANSI_STRING: u8 = in_type(TDH_INTYPE_MANIFEST_COUNTEDANSISTRING);

/// `TlgOutUTF8`, equal to `TDH_OUTTYPE_UTF8` (`tdh.h`).
const OUT_UTF8: u8 = out_type(TDH_OUTTYPE_UTF8);

const fn in_type(value: i32) -> u8 {
    assert!(value > 0 && value <= IN_TYPE_MASK as i32);
    value as u8
}

// `OutType` uses the low 7 bits; the high bit (`_TlgOutChain`) is a flag.
const fn out_type(value: i32) -> u8 {
    assert!(value > 0 && value < 0x80);
    value as u8
}

const EVENT_NAME: &str = "OpenVmmAdapter";

/// Field names. Each field is a `TraceLoggingCountedUtf8String`.
const EVENT_FIELDS: [&str; 2] = ["VmId", "Message"];

/// `EventMetadata`, encoded at compile time.
static EVENT_METADATA: [u8; event_metadata_len(EVENT_NAME, &EVENT_FIELDS)] =
    event_metadata(EVENT_NAME, &EVENT_FIELDS);

/// Returns the size of `EventMetadata`: `UINT16 Size`, one `Extension` byte,
/// the NUL-terminated event name, and for each field the NUL-terminated name,
/// `InType`, and `OutType`.
const fn event_metadata_len(name: &str, fields: &[&str]) -> usize {
    let mut len = 2 + 1 + name.len() + 1;
    let mut i = 0;
    while i < fields.len() {
        len += fields[i].len() + 1 + 2;
        i += 1;
    }
    assert!(len <= u16::MAX as usize, "event metadata is too large");
    len
}

/// Encodes `EventMetadata` for an event whose fields are counted UTF-8
/// strings.
const fn event_metadata<const N: usize>(name: &str, fields: &[&str]) -> [u8; N] {
    assert!(N == event_metadata_len(name, fields));
    let mut metadata = [0; N];
    let size = (N as u16).to_le_bytes();
    metadata[0] = size[0];
    metadata[1] = size[1];
    // `metadata[2]` is the `Extension` byte. Zero means no event tags.
    let mut at = put_name(&mut metadata, 3, name);
    let mut i = 0;
    while i < fields.len() {
        at = put_name(&mut metadata, at, fields[i]);
        metadata[at] = IN_COUNTED_ANSI_STRING | IN_CHAIN;
        metadata[at + 1] = OUT_UTF8;
        at += 2;
        i += 1;
    }
    metadata
}

/// Writes `name` and a NUL terminator at `at`; returns the next offset.
const fn put_name<const N: usize>(metadata: &mut [u8; N], mut at: usize, name: &str) -> usize {
    let bytes = name.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        assert!(bytes[i] != 0, "names must not contain NUL");
        metadata[at] = bytes[i];
        at += 1;
        i += 1;
    }
    metadata[at] = 0;
    at + 1
}

/// The largest provider traits blob: the `UINT16` size, the longest name, and
/// its NUL.
const MAX_PROVIDER_TRAITS_BYTES: usize = 2 + MAX_PROVIDER_NAME_BYTES + 1;

// Provider traits store their total size in a `UINT16`.
const _: () = assert!(MAX_PROVIDER_TRAITS_BYTES <= u16::MAX as usize);

/// Encodes provider traits: `UINT16 TraitsSize`, the UTF-8 provider name, and
/// a NUL, with no other traits.
fn provider_traits(name: &str) -> Vec<u8> {
    assert!(!name.is_empty() && name.len() <= MAX_PROVIDER_NAME_BYTES);
    let size = 2 + name.len() + 1;
    let mut traits = Vec::with_capacity(size);
    traits.extend_from_slice(&(size as u16).to_le_bytes());
    traits.extend_from_slice(name.as_bytes());
    traits.push(0);
    traits
}

/// A context's registration of the host's provider.
pub struct HostEtw {
    // Declared first, so that the provider unregisters before `traits` is
    // freed.
    provider: Option<EtwProvider>,
    traits: Box<[u8]>,
    keyword: u64,
}

// Leave room for TraceLogging metadata, the VM ID, and ETW headers even
// when a diagnostic includes a long path or an error returned by the worker.
const MAX_MESSAGE_BYTES: usize = 32 * 1024;

// Field lengths are `UINT16` byte counts.
const _: () = assert!(MAX_MESSAGE_BYTES <= u16::MAX as usize);

/// ETW drops events larger than 64 KiB, headers included. The provider
/// traits, event metadata, and fields must fit in what the ETW headers and
/// extended data leave.
const MAX_EVENT_PAYLOAD_BYTES: usize = 60 * 1024;

fn bounded(message: &str, max: usize) -> &str {
    &message[..message.floor_char_boundary(max)]
}

/// Cuts the VM ID and then the message so that the event payload, with
/// `traits_len` bytes of provider traits, fits [`MAX_EVENT_PAYLOAD_BYTES`].
fn fit_event_fields<'a>(traits_len: usize, vm_id: &'a str, message: &'a str) -> (&'a str, &'a str) {
    let fixed = traits_len + EVENT_METADATA.len() + 2 * size_of::<u16>();
    let mut room = MAX_EVENT_PAYLOAD_BYTES.saturating_sub(fixed);
    let vm_id = bounded(vm_id, room.min(MAX_MESSAGE_BYTES));
    room -= vm_id.len();
    let message = bounded(message, room.min(MAX_MESSAGE_BYTES));
    (vm_id, message)
}

impl HostEtw {
    /// Registers the host's provider. This never fails: if registration
    /// fails, the context writes no events.
    pub fn new(host: &HostProvider) -> Self {
        let traits: Box<[u8]> = provider_traits(&host.name).into();
        let mut traits_error = None;
        // If registration fails, the context writes no diagnostics: the host's
        // provider is the only place the adapter writes them.
        let provider = EtwProvider::new(&host.id.into()).ok().map(|mut provider| {
            // Like `win_etw_macros`, keep writing events if this fails.
            traits_error = provider.set_provider_traits(&traits).err();
            provider
        });
        let etw = Self {
            provider,
            traits,
            keyword: host.keyword,
        };
        if let Some(err) = traits_error {
            etw.write(
                "",
                Level::WARN,
                format_args!("could not set the ETW provider traits: {err:?}"),
            );
        }
        etw
    }

    /// Writes an error event that belongs to no VM. Its `VmId` is empty.
    pub fn error(&self, message: impl Display) {
        self.write("", Level::ERROR, message);
    }

    fn write(&self, vm_id: &str, level: Level, message: impl Display) {
        let Some(provider) = &self.provider else {
            return;
        };
        if !provider.is_enabled(level.0, self.keyword) {
            return;
        }
        let message = message.to_string();
        let (vm_id, message) = fit_event_fields(self.traits.len(), vm_id, &message);
        let (vm_id_len, message_len) = (vm_id.len() as u16, message.len() as u16);
        let descriptor = EventDescriptor {
            id: 0,
            version: 0,
            channel: CHANNEL_TRACELOGGING,
            level,
            opcode: 0,
            task: 0,
            keyword: self.keyword,
        };
        provider.write(
            None,
            &descriptor,
            &[
                EventDataDescriptor::for_provider_metadata(&self.traits),
                EventDataDescriptor::for_event_metadata(&EVENT_METADATA),
                EventDataDescriptor::from(&vm_id_len),
                EventDataDescriptor::from(vm_id),
                EventDataDescriptor::from(&message_len),
                EventDataDescriptor::from(message),
            ],
        );
    }
}

/// Writes events for one VM to its context's provider.
pub struct VmTrace {
    /// The VM ID written with each event, or empty for events that belong to
    /// no VM.
    pub vm_id: String,
    context: Arc<AdapterContext>,
}

impl VmTrace {
    /// Creates a trace that writes events for `vm_id` to `context`'s provider.
    pub fn new(context: Arc<AdapterContext>, vm_id: String) -> Self {
        Self { vm_id, context }
    }

    /// Returns the context that this trace belongs to.
    pub fn context(&self) -> &Arc<AdapterContext> {
        &self.context
    }

    /// Writes an informational event.
    pub fn info(&self, message: impl Display) {
        self.context.etw.write(&self.vm_id, Level::INFO, message);
    }

    /// Writes a warning event.
    pub fn warn(&self, message: impl Display) {
        self.context.etw.write(&self.vm_id, Level::WARN, message);
    }

    /// Writes an error event.
    pub fn error(&self, message: impl Display) {
        self.context.etw.write(&self.vm_id, Level::ERROR, message);
    }
}

#[cfg(test)]
// UNSAFETY: Calls `TdhGetEventInformation` to decode the metadata the way
// trace consumers do.
#[expect(unsafe_code)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    // Test: A message one byte short of the cap, followed by a two-byte
    // character.
    // Expected: The message is cut before that character, not inside it.
    #[test]
    fn long_diagnostics_end_at_a_utf8_boundary() {
        let prefix = "a".repeat(MAX_MESSAGE_BYTES - 1);
        assert_eq!(
            bounded(&format!("{prefix}\u{e9}"), MAX_MESSAGE_BYTES),
            prefix
        );
    }

    // Test: The longest provider name with a VM ID and a message at the cap.
    // Expected: The payload fits the ETW event limit. A short provider name
    // leaves the VM ID and the message at the cap.
    #[test]
    fn longest_provider_name_keeps_event_within_etw_limit() {
        let long = "a".repeat(MAX_MESSAGE_BYTES + 1);
        let payload = |traits_len: usize| {
            let (vm_id, message) = fit_event_fields(traits_len, &long, &long);
            traits_len + EVENT_METADATA.len() + 4 + vm_id.len() + message.len()
        };
        assert!(payload(MAX_PROVIDER_TRAITS_BYTES) <= MAX_EVENT_PAYLOAD_BYTES);

        let (vm_id, message) = fit_event_fields(32, "vm", &long);
        assert_eq!((vm_id, message.len()), ("vm", MAX_MESSAGE_BYTES));
    }

    // Test: Encode the event metadata and the test provider's traits.
    // Expected: The bytes match those that `win_etw_macros` generated. The
    // traits are a `u16` size that counts itself, then the NUL-terminated
    // provider name.
    #[test]
    fn metadata_matches_win_etw_macros() {
        assert_eq!(
            EVENT_METADATA.as_slice(),
            b"\x23\x00\x00OpenVmmAdapter\0VmId\0\x97\x23Message\0\x97\x23"
        );
        assert_eq!(
            provider_traits(&test_host_provider().name),
            b"\x1d\x00OpenVmm.HyperVAdapter.Test\0"
        );
    }

    // Test: Decode the event metadata and provider traits with TDH, the way
    // trace consumers do.
    // Expected: TDH reports the provider name, the event name, and both
    // fields as UTF-8 counted strings.
    #[test]
    fn tdh_decodes_metadata() {
        use std::ptr::null;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Diagnostics::Etw::DecodingSourceTlg;
        use windows_sys::Win32::System::Diagnostics::Etw::EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL;
        use windows_sys::Win32::System::Diagnostics::Etw::EVENT_HEADER_EXT_TYPE_PROV_TRAITS;
        use windows_sys::Win32::System::Diagnostics::Etw::EVENT_HEADER_EXTENDED_DATA_ITEM;
        use windows_sys::Win32::System::Diagnostics::Etw::EVENT_PROPERTY_INFO;
        use windows_sys::Win32::System::Diagnostics::Etw::EVENT_RECORD;
        use windows_sys::Win32::System::Diagnostics::Etw::PropertyStruct;
        use windows_sys::Win32::System::Diagnostics::Etw::TDH_INTYPE_COUNTEDANSISTRING;
        use windows_sys::Win32::System::Diagnostics::Etw::TRACE_EVENT_INFO;
        use windows_sys::Win32::System::Diagnostics::Etw::TdhGetEventInformation;

        let provider = test_host_provider();
        let traits = provider_traits(&provider.name);
        let item = |ext_type: u32, data: &[u8]| EVENT_HEADER_EXTENDED_DATA_ITEM {
            ExtType: ext_type as u16,
            DataSize: data.len() as u16,
            DataPtr: data.as_ptr() as u64,
            ..Default::default()
        };
        let mut items = [
            item(EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL, &EVENT_METADATA),
            item(EVENT_HEADER_EXT_TYPE_PROV_TRAITS, &traits),
        ];
        let record = EVENT_RECORD {
            ExtendedDataCount: items.len() as u16,
            ExtendedData: items.as_mut_ptr(),
            ..Default::default()
        };

        let mut size = 0;
        // SAFETY: `record` points to `items`, which point to live buffers. A
        // null buffer asks for the required size.
        let status = unsafe { TdhGetEventInformation(&record, 0, null(), null_mut(), &mut size) };
        assert_eq!(status, ERROR_INSUFFICIENT_BUFFER);
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: As above, and `buffer` holds `size` bytes aligned for
        // `TRACE_EVENT_INFO`.
        let status = unsafe {
            TdhGetEventInformation(&record, 0, null(), buffer.as_mut_ptr().cast(), &mut size)
        };
        assert_eq!(status, ERROR_SUCCESS);

        let info = buffer.as_ptr().cast::<TRACE_EVENT_INFO>();
        // SAFETY: TDH wrote a `TRACE_EVENT_INFO` with `PropertyCount`
        // property entries to `buffer`.
        let (info, properties) = unsafe {
            let first =
                std::ptr::addr_of!((*info).EventPropertyInfoArray).cast::<EVENT_PROPERTY_INFO>();
            let count = (*info).PropertyCount as usize;
            (info.read(), std::slice::from_raw_parts(first, count))
        };
        // TDH stores NUL-terminated UTF-16 strings at byte offsets from the
        // start of `buffer`.
        let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_ne_bytes()).collect();
        let text = |offset: u32| {
            let (units, _) = bytes[offset as usize..].as_chunks::<2>();
            let units: Vec<u16> = units
                .iter()
                .map(|&unit| u16::from_ne_bytes(unit))
                .take_while(|&unit| unit != 0)
                .collect();
            String::from_utf16(&units).unwrap()
        };

        assert_eq!(info.DecodingSource, DecodingSourceTlg);
        assert_eq!(text(info.ProviderNameOffset), provider.name);
        // TDH reports the TraceLogging event name as the task name.
        assert_eq!(text(info.TaskNameOffset), EVENT_NAME);
        let fields: Vec<_> = properties
            .iter()
            .map(|property| {
                assert_eq!(property.Flags & PropertyStruct, 0);
                // SAFETY: A property that is not a structure uses
                // `nonStructType`.
                let field = unsafe { property.Anonymous1.nonStructType };
                (text(property.NameOffset), field.InType, field.OutType)
            })
            .collect();
        // TDH reports `TDH_INTYPE_MANIFEST_COUNTEDANSISTRING` as
        // `TDH_INTYPE_COUNTEDANSISTRING`.
        let expected = EVENT_FIELDS.map(|name| {
            (
                name.to_owned(),
                TDH_INTYPE_COUNTEDANSISTRING as u16,
                TDH_OUTTYPE_UTF8 as u16,
            )
        });
        assert_eq!(fields, expected);
    }
}

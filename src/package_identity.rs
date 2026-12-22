//! Reading the package full name Windows reports for one process
//! observation: an already-open startup process handle or one
//! Microsoft-Windows-Kernel-Process start event.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`
//! and nothing in the monitor, the commands or the output uses it. It is
//! self-contained, so a disposable controller can include it with `#[path]`
//! given the `windows` features `Win32_Foundation`,
//! `Win32_Storage_Packaging_Appx` and `Win32_System_Diagnostics_Etw`.
//!
//! Each result describes one observation only. A present name is the
//! identity Windows gave that process, which it may have inherited. It does
//! not establish who owns, registered, installed or launched the executable,
//! nor the file's version. Names are returned as Windows supplied them,
//! never repaired, completed or inferred, and nothing is retained between
//! calls: no caching, retries, queues, logging or persistence. Results that
//! can hold a name do not implement `Debug`.
//!
//! `basic_version` serves the consistency check in `package_match`. It has
//! Windows decode the version number inside a name, which says nothing about
//! whether such a package exists.
//!
//! Remaining limits: the startup reader never reopens a process by ID, and
//! the event reader accepts only start event versions 2 to 4. A later
//! consumer must keep each sighting's result before any repeat suppression
//! and must not reveal other users' package identities.

use std::ops::RangeInclusive;
use windows::{
    Win32::{
        Foundation::{APPMODEL_ERROR_NO_PACKAGE, ERROR_SUCCESS, HANDLE, WIN32_ERROR},
        Storage::Packaging::Appx::{
            GetPackageFullName, PACKAGE_ID, PACKAGE_INFORMATION_BASIC, PackageIdFromFullName,
            VerifyPackageFullName,
        },
        System::Diagnostics::Etw::{
            EVENT_HEADER, EVENT_RECORD, PROPERTY_DATA_DESCRIPTOR, TdhGetProperty,
            TdhGetPropertySize,
        },
    },
    core::{GUID, PCWSTR, PWSTR, w},
};

/// Microsoft-Windows-Kernel-Process.
const PROVIDER: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
/// Its ProcessStart event.
const PROCESS_START: u16 = 1;
/// The ProcessStart versions known to carry PackageFullName.
const VERSIONS: RangeInclusive<u8> = 2..=4;
/// Most UTF-16 units read, including the terminator.
pub(super) const UNITS: usize = 128;
/// Accepted sizes in bytes of the event field, including the terminator.
const FIELD_BYTES: RangeInclusive<u32> = 2..=(UNITS * 2) as u32;
/// Fills storage before each call, so a unit a call did not write can never
/// act as the terminator. It is not NUL, though it can still decode as part
/// of a surrogate pair.
const SENTINEL: u16 = 0xDC00;

/// Major, minor, build and revision, in that order.
pub type Version = [u16; 4];

/// Room for one decoded `PACKAGE_ID` and the strings Windows puts after it.
/// The 1 KiB is this module's own limit; a name needing more is not decoded.
type IdBuffer = [u64; 128];
/// Accepted sizes in bytes of a decoded `PACKAGE_ID` with its strings.
const ID_BYTES: RangeInclusive<usize> = size_of::<PACKAGE_ID>()..=size_of::<IdBuffer>();
const _: () = assert!(size_of::<PACKAGE_ID>() <= size_of::<IdBuffer>());
const _: () = assert!(align_of::<PACKAGE_ID>() <= align_of::<IdBuffer>());

/// Where an identity was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Startup,
    Event,
}

/// A package full name as Windows supplied it, at most 127 UTF-16 units.
pub struct FullName(String);

impl FullName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What one observation said about the process's package identity.
pub enum Outcome {
    /// A nonempty, terminated name that Windows accepts as a full name.
    Present(FullName),
    /// `GetPackageFullName`, or its token counterpart, returned
    /// `APPMODEL_ERROR_NO_PACKAGE`.
    NoPackage,
    /// A supported start event carried an empty name.
    EmptyEvent,
    /// The event is not a supported start event, its field is missing, or a
    /// call failed, including denied access and an insufficient buffer.
    Unavailable,
    /// A call succeeded with a malformed or oversized name.
    Invalid,
}

/// One observation's package identity, paired with where it was read.
pub struct Identity {
    pub source: Source,
    pub outcome: Outcome,
}

/// Reads the package full name of the process behind `process` with one
/// `GetPackageFullName` call into a 128-unit buffer.
///
/// # Safety
///
/// `process` must be a valid process handle opened with at least
/// `PROCESS_QUERY_LIMITED_INFORMATION` that stays open for the call. It is
/// borrowed and never closed.
pub unsafe fn from_startup(process: HANDLE) -> Identity {
    startup(|length, name| {
        // The caller keeps the handle valid; `name` holds `length` units.
        unsafe { GetPackageFullName(process, length, Some(PWSTR(name.as_mut_ptr()))) }
    })
}

fn startup(query: impl FnOnce(&mut u32, &mut [u16; UNITS]) -> WIN32_ERROR) -> Identity {
    Identity {
        source: Source::Startup,
        outcome: query_full_name(query),
    }
}

/// Decodes one call to `GetPackageFullName`, or to its token counterpart,
/// given a 128-unit buffer and its length.
pub(super) fn query_full_name(
    query: impl FnOnce(&mut u32, &mut [u16; UNITS]) -> WIN32_ERROR,
) -> Outcome {
    let mut name = [SENTINEL; UNITS];
    let mut length = UNITS as u32;
    match query(&mut length, &mut name) {
        // On success `length` counts the units written, terminator included.
        ERROR_SUCCESS => match name.get(..length as usize) {
            Some(field) => validate(field, Outcome::Invalid),
            None => Outcome::Invalid,
        },
        APPMODEL_ERROR_NO_PACKAGE => Outcome::NoPackage,
        _ => Outcome::Unavailable,
    }
}

/// Reads the PackageFullName field of a Kernel-Process start event, version
/// 2 to 4, with one `TdhGetPropertySize` and at most one `TdhGetProperty`
/// call. Other events are `Unavailable` without reading a property.
///
/// # Safety
///
/// `event` must be a valid reference. If its header names a supported start
/// event, the record must be complete and well formed for TDH, conforming to
/// the matching schema, with all data it references (payload, extended data)
/// valid and unchanged for the call: a record during its real ETW callback,
/// or equivalently well-formed generated data. For any other header only the
/// header is read; the payload is not touched and TDH is not called. Nothing
/// borrowed from the record outlives the call.
pub unsafe fn from_event(event: &EVENT_RECORD) -> Identity {
    let field = [PROPERTY_DATA_DESCRIPTOR {
        PropertyName: w!("PackageFullName").as_ptr() as u64,
        ArrayIndex: u32::MAX,
        ..Default::default()
    }];
    // The caller keeps the record live; the name is a static UTF-16 string.
    from_header(
        &event.EventHeader,
        |size| unsafe { TdhGetPropertySize(event, None, &field, size) },
        |buffer| unsafe { TdhGetProperty(event, None, &field, buffer) },
    )
}

fn from_header(
    header: &EVENT_HEADER,
    size: impl FnOnce(&mut u32) -> u32,
    fetch: impl FnOnce(&mut [u8]) -> u32,
) -> Identity {
    Identity {
        source: Source::Event,
        outcome: event_outcome(header, size, fetch),
    }
}

fn event_outcome(
    header: &EVENT_HEADER,
    size: impl FnOnce(&mut u32) -> u32,
    fetch: impl FnOnce(&mut [u8]) -> u32,
) -> Outcome {
    let descriptor = &header.EventDescriptor;
    if header.ProviderId != PROVIDER
        || descriptor.Id != PROCESS_START
        || !VERSIONS.contains(&descriptor.Version)
    {
        return Outcome::Unavailable;
    }
    let mut bytes = 0;
    if size(&mut bytes) != ERROR_SUCCESS.0 {
        return Outcome::Unavailable;
    }
    if bytes % 2 != 0 || !FIELD_BYTES.contains(&bytes) {
        return Outcome::Invalid;
    }
    let mut name = [SENTINEL; UNITS];
    // A u16 array is contiguous and every byte pattern is a valid u16, read
    // in the little-endian order TDH writes. The view covers only the first
    // `bytes` bytes and is not used after the fetch.
    let view =
        unsafe { std::slice::from_raw_parts_mut(name.as_mut_ptr().cast::<u8>(), bytes as usize) };
    if fetch(view) != ERROR_SUCCESS.0 {
        return Outcome::Unavailable;
    }
    validate(&name[..bytes as usize / 2], Outcome::EmptyEvent)
}

/// The nonempty full name in `field`, under the same checks as an observed
/// one. `field` includes its terminator.
pub(super) fn full_name(field: &[u16]) -> Option<FullName> {
    match validate(field, Outcome::Invalid) {
        Outcome::Present(name) => Some(name),
        _ => None,
    }
}

/// Accepts `field` only if it ends with its sole terminator, holds at most
/// 127 units of valid UTF-16 and, when nonempty, is a full name Windows
/// accepts. An empty name is `empty`.
fn validate(field: &[u16], empty: Outcome) -> Outcome {
    let Some((&0, content)) = field.split_last() else {
        return Outcome::Invalid;
    };
    if content.len() >= UNITS || content.contains(&0) {
        return Outcome::Invalid;
    }
    if content.is_empty() {
        return empty;
    }
    let Ok(name) = String::from_utf16(content) else {
        return Outcome::Invalid;
    };
    // `field` is terminated by its only NUL and borrowed for the call.
    if unsafe { VerifyPackageFullName(PCWSTR(field.as_ptr())) } != ERROR_SUCCESS {
        return Outcome::Invalid;
    }
    Outcome::Present(FullName(name))
}

/// The version number Windows decodes from the full name in `name`, up to
/// its first NUL, with one `PackageIdFromFullName` call. `None` if there is
/// no NUL or the call did not clearly succeed.
pub(super) fn basic_version(name: &[u16; UNITS]) -> Option<Version> {
    let mut id = [0; _];
    let (status, bytes) = basic_id(name, &mut id)?;
    accepted_version(status, bytes, &id)
}

/// Decodes `name` into `id` and returns the status and reported size in
/// bytes, or `None` without a call if `name` has no terminator.
fn basic_id(name: &[u16; UNITS], id: &mut IdBuffer) -> Option<(WIN32_ERROR, u32)> {
    if !name.contains(&0) {
        return None;
    }
    let mut bytes = size_of::<IdBuffer>() as u32;
    // SAFETY: `name` is terminated within its array and borrowed for the
    // call. `id` is writable for `bytes` bytes and aligned for PACKAGE_ID.
    let status = unsafe {
        PackageIdFromFullName(
            PCWSTR(name.as_ptr()),
            PACKAGE_INFORMATION_BASIC,
            &mut bytes,
            Some(id.as_mut_ptr().cast()),
        )
    };
    Some((status, bytes))
}

/// The version in `id`, read only after a success of a plausible size. The
/// reported size is never used to allocate, retry or index.
fn accepted_version(status: WIN32_ERROR, bytes: u32, id: &IdBuffer) -> Option<Version> {
    if status != ERROR_SUCCESS || !ID_BYTES.contains(&(bytes as usize)) {
        return None;
    }
    let id = id.as_ptr().cast::<PACKAGE_ID>();
    // SAFETY: the buffer is initialized and holds a whole PACKAGE_ID, whose
    // packed version is copied out without a reference to it. Any bits are
    // valid for its four integers. No pointer in the structure is read.
    let version = unsafe {
        (&raw const (*id).version)
            .read_unaligned()
            .Anonymous
            .Anonymous
    };
    Some([
        version.Major,
        version.Minor,
        version.Build,
        version.Revision,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER,
            ERROR_NOT_FOUND,
        },
        System::Threading::GetCurrentProcess,
    };

    const CALCULATOR_X64: &str = "Microsoft.WindowsCalculator_11.2405.2.0_x64__8wekyb3d8bbwe";
    const CALCULATOR_ARM64: &str = "Microsoft.WindowsCalculator_11.2502.2.0_arm64__8wekyb3d8bbwe";
    const CONTOSO_X86: &str = "Contoso.Example_1.2.3.4_x86__8wekyb3d8bbwe";

    /// A valid full name of exactly 127 units, the most accepted.
    fn longest() -> String {
        let name = format!(
            "Contoso.{}_65535.65535.65535.65535_neutral_{}_8wekyb3d8bbwe",
            "a".repeat(42),
            "r".repeat(30)
        );
        assert_eq!(name.encode_utf16().count(), 127);
        name
    }

    /// `name` in UTF-16 with one terminator.
    fn field(name: &str) -> Vec<u16> {
        name.encode_utf16().chain([0]).collect()
    }

    /// `name` in a decoder's input array, padded with NULs.
    fn padded(name: &str) -> [u16; UNITS] {
        let mut units = field(name);
        units.resize(UNITS, 0);
        units.try_into().expect("a name that fits")
    }

    fn present(identity: &Identity) -> Option<&str> {
        match &identity.outcome {
            Outcome::Present(name) => Some(name.as_str()),
            _ => None,
        }
    }

    fn header(version: u8) -> EVENT_HEADER {
        let mut header = EVENT_HEADER {
            ProviderId: PROVIDER,
            ..Default::default()
        };
        header.EventDescriptor.Id = PROCESS_START;
        header.EventDescriptor.Version = version;
        header
    }

    /// Reads an event with `header` whose size call reports `size` and whose
    /// fetch writes as much of `units` as fits, then returns `fetch_status`.
    /// Also returns how many size and fetch calls were made.
    fn event_with(
        header: &EVENT_HEADER,
        size: std::result::Result<u32, u32>,
        fetch_status: u32,
        units: &[u16],
    ) -> (Identity, (u32, u32)) {
        let payload: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        let (mut sizes, mut fetches) = (0, 0);
        let identity = from_header(
            header,
            |bytes| {
                sizes += 1;
                match size {
                    Ok(reported) => {
                        *bytes = reported;
                        ERROR_SUCCESS.0
                    }
                    Err(status) => status,
                }
            },
            |buffer| {
                fetches += 1;
                assert_eq!(Ok(buffer.len() as u32), size);
                let written = buffer.len().min(payload.len());
                buffer[..written].copy_from_slice(&payload[..written]);
                fetch_status
            },
        );
        (identity, (sizes, fetches))
    }

    /// Reads a version 2 event whose size call reports `reported` bytes.
    fn event(reported: u32, units: &[u16]) -> Identity {
        event_with(&header(2), Ok(reported), ERROR_SUCCESS.0, units).0
    }

    /// Reads a version 2 event reporting exactly the size of `units`.
    fn event_name(units: &[u16]) -> Identity {
        event(2 * units.len() as u32, units)
    }

    /// Reads a startup handle whose call returns `status`, writing `units`
    /// and reporting `count` on success. Also returns the number of calls.
    fn startup_with(status: WIN32_ERROR, count: u32, units: &[u16]) -> (Identity, u32) {
        let mut calls = 0;
        let identity = startup(|length, name| {
            calls += 1;
            assert_eq!(*length, UNITS as u32);
            name[..units.len()].copy_from_slice(units);
            if status == ERROR_SUCCESS {
                *length = count;
            }
            status
        });
        (identity, calls)
    }

    fn startup_name(units: &[u16]) -> Identity {
        startup_with(ERROR_SUCCESS, units.len() as u32, units).0
    }

    #[test]
    fn supported_events_report_the_full_name_with_one_read() {
        let units = field(CALCULATOR_X64);
        for version in VERSIONS {
            let (identity, calls) = event_with(
                &header(version),
                Ok(2 * units.len() as u32),
                ERROR_SUCCESS.0,
                &units,
            );
            assert_eq!(identity.source, Source::Event);
            assert!(
                present(&identity) == Some(CALCULATOR_X64),
                "version {version}"
            );
            assert_eq!(calls, (1, 1));
        }
    }

    #[test]
    fn other_events_are_unavailable_without_a_read() {
        let mut provider = header(2);
        provider.ProviderId = GUID::from_u128(PROVIDER.to_u128() ^ 1);
        let mut id = header(2);
        id.EventDescriptor.Id = 2;
        let mut headers = vec![provider, id];
        headers.extend([0, 1, 5, u8::MAX].map(header));
        let units = field(CALCULATOR_X64);
        for header in &headers {
            let (identity, calls) = event_with(header, Ok(84), ERROR_SUCCESS.0, &units);
            assert!(matches!(identity.outcome, Outcome::Unavailable));
            assert_eq!(calls, (0, 0));
            // The native reader rejects the same headers before calling TDH.
            let record = EVENT_RECORD {
                EventHeader: *header,
                ..Default::default()
            };
            // SAFETY: every header here is unsupported, so only the header
            // is read; the empty payload is never touched and TDH is not called.
            let identity = unsafe { from_event(&record) };
            assert_eq!(identity.source, Source::Event);
            assert!(matches!(identity.outcome, Outcome::Unavailable));
        }
    }

    #[test]
    fn failed_event_calls_are_unavailable_and_not_retried() {
        let units = field(CALCULATOR_X64);
        let bytes = 2 * units.len() as u32;
        for status in [ERROR_NOT_FOUND, ERROR_ACCESS_DENIED] {
            let (identity, calls) = event_with(&header(3), Err(status.0), 0, &units);
            assert!(matches!(identity.outcome, Outcome::Unavailable));
            assert_eq!(calls, (1, 0));
        }
        for status in [ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER] {
            let (identity, calls) = event_with(&header(4), Ok(bytes), status.0, &units);
            assert!(matches!(identity.outcome, Outcome::Unavailable));
            assert_eq!(calls, (1, 1));
        }
    }

    #[test]
    fn event_sizes_outside_the_field_are_invalid_without_a_fetch() {
        let units = field(CALCULATOR_X64);
        for reported in [0, 1, 3, 83, 255, 257, 258, u32::MAX] {
            let (identity, calls) = event_with(&header(2), Ok(reported), ERROR_SUCCESS.0, &units);
            assert!(
                matches!(identity.outcome, Outcome::Invalid),
                "{reported} bytes"
            );
            assert_eq!(calls, (1, 0));
        }
    }

    #[test]
    fn empty_names_are_distinct_from_missing_ones() {
        assert!(matches!(event(2, &[0]).outcome, Outcome::EmptyEvent));
        // A successful fetch that wrote nothing leaves no terminator.
        assert!(matches!(event(2, &[]).outcome, Outcome::Invalid));
        assert!(matches!(startup_name(&[0]).outcome, Outcome::Invalid));
        assert!(matches!(startup_name(&[]).outcome, Outcome::Invalid));
        let (identity, _) = startup_with(APPMODEL_ERROR_NO_PACKAGE, 0, &[]);
        assert_eq!(identity.source, Source::Startup);
        assert!(matches!(identity.outcome, Outcome::NoPackage));
    }

    #[test]
    fn failed_startup_calls_are_unavailable_and_not_retried() {
        // Only GetPackageFullName's explicit result means no package.
        for status in [
            ERROR_NOT_FOUND,
            ERROR_ACCESS_DENIED,
            ERROR_INSUFFICIENT_BUFFER,
        ] {
            let (identity, calls) = startup_with(status, 0, &[]);
            assert!(matches!(identity.outcome, Outcome::Unavailable));
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn startup_uses_the_reported_count() {
        let units = field(CALCULATOR_X64);
        let len = units.len() as u32;
        let (identity, calls) = startup_with(ERROR_SUCCESS, len, &units);
        assert!(present(&identity) == Some(CALCULATOR_X64));
        assert_eq!(calls, 1);
        // No count, one short of the terminator, or one past it into the
        // sentinel, or past the buffer.
        for count in [0, len - 1, len + 1, UNITS as u32 + 1] {
            let (identity, _) = startup_with(ERROR_SUCCESS, count, &units);
            assert!(
                matches!(identity.outcome, Outcome::Invalid),
                "{count} units"
            );
        }
    }

    #[test]
    fn the_longest_name_fits_and_a_longer_one_does_not() {
        let longest = longest();
        let units = field(&longest);
        assert_eq!(units.len(), UNITS);
        assert!(present(&startup_name(&units)) == Some(longest.as_str()));
        assert!(present(&event_name(&units)) == Some(longest.as_str()));
        // 128 units with no room for the terminator.
        let unterminated: Vec<u16> = longest.encode_utf16().chain([u16::from(b'x')]).collect();
        assert!(matches!(
            startup_name(&unterminated).outcome,
            Outcome::Invalid
        ));
        assert!(matches!(
            event_name(&unterminated).outcome,
            Outcome::Invalid
        ));
    }

    #[test]
    fn malformed_names_are_invalid_on_both_paths() {
        let name: Vec<u16> = CALCULATOR_X64.encode_utf16().collect();
        let with = |tail: &[u16]| -> Vec<u16> { name.iter().chain(tail).copied().collect() };
        let mut interior = field(CALCULATOR_X64);
        interior[9] = 0;
        let mut surrogate = field(CALCULATOR_X64);
        surrogate[9] = 0xD800;
        let cases = [
            with(&[]),
            with(&[0, 0]),
            interior,
            surrogate,
            field("Microsoft WindowsCalculator"),
            field("Microsoft.WindowsCalculator_11.2405.2.0_x64"),
            field("Microsoft.WindowsCalculator_8wekyb3d8bbwe"),
        ];
        for units in &cases {
            assert!(matches!(startup_name(units).outcome, Outcome::Invalid));
            assert!(matches!(event_name(units).outcome, Outcome::Invalid));
        }
    }

    #[test]
    fn each_observation_stands_alone() {
        // Different versions and architectures of one package, possibly the
        // same file, then a failed read: nothing carries over.
        for name in [CALCULATOR_X64, CALCULATOR_ARM64, CONTOSO_X86] {
            let units = field(name);
            assert!(present(&startup_name(&units)) == Some(name));
            assert!(present(&event_name(&units)) == Some(name));
        }
        let (identity, _) = startup_with(ERROR_ACCESS_DENIED, 0, &[]);
        assert!(matches!(identity.outcome, Outcome::Unavailable));
        let (identity, _) = event_with(&header(2), Err(ERROR_NOT_FOUND.0), 0, &[]);
        assert!(matches!(identity.outcome, Outcome::Unavailable));
    }

    #[test]
    fn windows_decodes_each_version_component_in_order() {
        // Four different numbers, as Windows stores them in reverse.
        for (version, expected) in [
            ("1.2.32768.65535", [1, 2, 32768, 65535]),
            ("0.0.0.0", [0; 4]),
        ] {
            let name = format!("Contoso.Example_{version}_x64__8wekyb3d8bbwe");
            assert_eq!(basic_version(&padded(&name)), Some(expected));
        }
        assert_eq!(basic_version(&padded(&longest())), Some([u16::MAX; 4]));
    }

    #[test]
    fn names_windows_cannot_decode_have_no_version() {
        for name in ["", "Contoso.Example", "Contoso.Example_1.2.3.4_x64"] {
            assert_eq!(basic_version(&padded(name)), None);
        }
        // A valid name that fills the array never reaches Windows.
        let mut unterminated = padded(&longest());
        unterminated[UNITS - 1] = u16::from(b'e');
        assert!(basic_id(&unterminated, &mut [0; _]).is_none());
        assert_eq!(basic_version(&unterminated), None);
    }

    #[test]
    fn a_decoded_version_needs_success_and_a_plausible_size() {
        let mut id = [0; _];
        let (status, bytes) = basic_id(&padded(CONTOSO_X86), &mut id).expect("a terminated name");
        let version = Some([1, 2, 3, 4]);
        assert_eq!(accepted_version(status, bytes, &id), version);
        // The same decoded data under other reported results.
        let (least, most) = (*ID_BYTES.start() as u32, *ID_BYTES.end() as u32);
        for bytes in [least, most] {
            assert_eq!(accepted_version(ERROR_SUCCESS, bytes, &id), version);
        }
        for bytes in [0, least - 1, most + 1, u32::MAX] {
            assert_eq!(accepted_version(ERROR_SUCCESS, bytes, &id), None);
        }
        for status in [ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER] {
            assert_eq!(accepted_version(status, bytes, &id), None);
        }
    }

    /// Depends on how the test process was started, so it is opt-in.
    #[test]
    #[ignore = "reads this process's own package identity"]
    fn own_process_identity_is_well_formed() {
        // The pseudo-handle has full access to this process and needs no closing.
        let identity = unsafe { from_startup(GetCurrentProcess()) };
        assert_eq!(identity.source, Source::Startup);
        assert!(matches!(
            identity.outcome,
            Outcome::NoPackage | Outcome::Present(_)
        ));
    }
}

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
//! Remaining limits: the startup reader never reopens a process by ID, and
//! the event reader accepts only start event versions 2 to 4. A later
//! consumer must keep each sighting's result before any repeat suppression
//! and must not reveal other users' package identities.

use std::ops::RangeInclusive;
use windows::{
    Win32::{
        Foundation::{APPMODEL_ERROR_NO_PACKAGE, ERROR_SUCCESS, HANDLE, WIN32_ERROR},
        Storage::Packaging::Appx::{GetPackageFullName, VerifyPackageFullName},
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
const UNITS: usize = 128;
/// Accepted sizes in bytes of the event field, including the terminator.
const FIELD_BYTES: RangeInclusive<u32> = 2..=(UNITS * 2) as u32;
/// Fills storage before each call, so a unit a call did not write can never
/// act as the terminator. It is not NUL, though it can still decode as part
/// of a surrogate pair.
const SENTINEL: u16 = 0xDC00;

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
    /// `GetPackageFullName` returned `APPMODEL_ERROR_NO_PACKAGE`.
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
    let mut name = [SENTINEL; UNITS];
    let mut length = UNITS as u32;
    let outcome = match query(&mut length, &mut name) {
        // On success `length` counts the units written, terminator included.
        ERROR_SUCCESS => match name.get(..length as usize) {
            Some(field) => validate(field, Outcome::Invalid),
            None => Outcome::Invalid,
        },
        APPMODEL_ERROR_NO_PACKAGE => Outcome::NoPackage,
        _ => Outcome::Unavailable,
    };
    Identity {
        source: Source::Startup,
        outcome,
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
    {
        // A u16 array is contiguous and every byte pattern is a valid u16,
        // read in the little-endian order TDH writes. The view covers only
        // the first `bytes` bytes and ends before `name` is read.
        let view = unsafe {
            std::slice::from_raw_parts_mut(name.as_mut_ptr().cast::<u8>(), bytes as usize)
        };
        if fetch(view) != ERROR_SUCCESS.0 {
            return Outcome::Unavailable;
        }
    }
    validate(&name[..bytes as usize / 2], Outcome::EmptyEvent)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use windows::Win32::{
        Foundation::{ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND},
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

    #[derive(Default)]
    struct Calls {
        size: Cell<u32>,
        fetch: Cell<u32>,
    }

    /// Reads a version 2 event whose size call reports `reported` bytes and
    /// whose fetch writes as much of `units` as fits.
    fn event(reported: u32, units: &[u16], calls: &Calls) -> Identity {
        event_with(&header(2), Ok(reported), ERROR_SUCCESS.0, units, calls)
    }

    fn event_with(
        header: &EVENT_HEADER,
        size: std::result::Result<u32, u32>,
        fetch_status: u32,
        units: &[u16],
        calls: &Calls,
    ) -> Identity {
        let payload: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        from_header(
            header,
            |bytes| {
                calls.size.set(calls.size.get() + 1);
                match size {
                    Ok(reported) => {
                        *bytes = reported;
                        ERROR_SUCCESS.0
                    }
                    Err(status) => status,
                }
            },
            |buffer| {
                calls.fetch.set(calls.fetch.get() + 1);
                assert_eq!(Ok(buffer.len() as u32), size);
                let written = buffer.len().min(payload.len());
                buffer[..written].copy_from_slice(&payload[..written]);
                fetch_status
            },
        )
    }

    /// Reads a startup handle whose call returns `status`, writing `units`
    /// and reporting `count` on success.
    fn startup_with(status: WIN32_ERROR, count: u32, units: &[u16], calls: &Cell<u32>) -> Identity {
        startup(|length, name| {
            calls.set(calls.get() + 1);
            assert_eq!(*length, UNITS as u32);
            name[..units.len()].copy_from_slice(units);
            if status == ERROR_SUCCESS {
                *length = count;
            }
            status
        })
    }

    fn startup_name(units: &[u16]) -> Identity {
        startup_with(ERROR_SUCCESS, units.len() as u32, units, &Cell::new(0))
    }

    #[test]
    fn supported_events_report_the_full_name_with_one_read() {
        for version in VERSIONS {
            let units = field(CALCULATOR_X64);
            let calls = Calls::default();
            let identity = event_with(
                &header(version),
                Ok(2 * units.len() as u32),
                ERROR_SUCCESS.0,
                &units,
                &calls,
            );
            assert_eq!(identity.source, Source::Event);
            assert!(
                present(&identity) == Some(CALCULATOR_X64),
                "version {version}"
            );
            assert_eq!((calls.size.get(), calls.fetch.get()), (1, 1));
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
            let calls = Calls::default();
            let identity = event_with(header, Ok(84), ERROR_SUCCESS.0, &units, &calls);
            assert!(matches!(identity.outcome, Outcome::Unavailable));
            assert_eq!((calls.size.get(), calls.fetch.get()), (0, 0));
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
            let calls = Calls::default();
            let identity = event_with(&header(3), Err(status.0), 0, &units, &calls);
            assert!(matches!(identity.outcome, Outcome::Unavailable));
            assert_eq!((calls.size.get(), calls.fetch.get()), (1, 0));
        }
        for status in [ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER] {
            let calls = Calls::default();
            let identity = event_with(&header(4), Ok(bytes), status.0, &units, &calls);
            assert!(matches!(identity.outcome, Outcome::Unavailable));
            assert_eq!((calls.size.get(), calls.fetch.get()), (1, 1));
        }
    }

    #[test]
    fn event_sizes_outside_the_field_are_invalid_without_a_fetch() {
        let units = field(CALCULATOR_X64);
        for reported in [0, 1, 3, 83, 255, 257, 258, u32::MAX] {
            let calls = Calls::default();
            let identity = event(reported, &units, &calls);
            assert!(
                matches!(identity.outcome, Outcome::Invalid),
                "{reported} bytes"
            );
            assert_eq!((calls.size.get(), calls.fetch.get()), (1, 0));
        }
    }

    #[test]
    fn empty_names_are_distinct_from_missing_ones() {
        let calls = Calls::default();
        assert!(matches!(
            event(2, &[0], &calls).outcome,
            Outcome::EmptyEvent
        ));
        // A successful fetch that wrote nothing leaves no terminator.
        assert!(matches!(event(2, &[], &calls).outcome, Outcome::Invalid));
        assert!(matches!(startup_name(&[0]).outcome, Outcome::Invalid));
        assert!(matches!(startup_name(&[]).outcome, Outcome::Invalid));
        let calls = Cell::new(0);
        let identity = startup_with(APPMODEL_ERROR_NO_PACKAGE, 0, &[], &calls);
        assert_eq!(identity.source, Source::Startup);
        assert!(matches!(identity.outcome, Outcome::NoPackage));
        // Only GetPackageFullName's explicit result means no package.
        let identity = startup_with(ERROR_NOT_FOUND, 0, &[], &calls);
        assert!(matches!(identity.outcome, Outcome::Unavailable));
    }

    #[test]
    fn failed_startup_calls_are_unavailable_and_not_retried() {
        for status in [ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER] {
            let calls = Cell::new(0);
            let identity = startup_with(status, 129, &field(CALCULATOR_X64), &calls);
            assert!(matches!(identity.outcome, Outcome::Unavailable));
            assert_eq!(calls.get(), 1);
        }
    }

    #[test]
    fn startup_uses_the_reported_count() {
        let units = field(CALCULATOR_X64);
        let calls = Cell::new(0);
        let identity = startup_with(ERROR_SUCCESS, units.len() as u32, &units, &calls);
        assert!(present(&identity) == Some(CALCULATOR_X64));
        assert_eq!(calls.get(), 1);
        // A count that stops short of the terminator, or none at all.
        for count in [0, units.len() as u32 - 1] {
            let identity = startup_with(ERROR_SUCCESS, count, &units, &Cell::new(0));
            assert!(
                matches!(identity.outcome, Outcome::Invalid),
                "{count} units"
            );
        }
        // A count past the written terminator reaches the sentinel.
        let identity = startup_with(ERROR_SUCCESS, units.len() as u32 + 1, &units, &Cell::new(0));
        assert!(matches!(identity.outcome, Outcome::Invalid));
        let identity = startup_with(ERROR_SUCCESS, UNITS as u32 + 1, &units, &Cell::new(0));
        assert!(matches!(identity.outcome, Outcome::Invalid));
    }

    #[test]
    fn the_longest_name_fits_and_a_longer_one_does_not() {
        let longest = longest();
        let units = field(&longest);
        assert_eq!(units.len(), UNITS);
        assert!(present(&startup_name(&units)) == Some(longest.as_str()));
        let calls = Calls::default();
        assert!(present(&event(256, &units, &calls)) == Some(longest.as_str()));
        // 128 units with no room for the terminator.
        let unterminated: Vec<u16> = longest.encode_utf16().chain([u16::from(b'x')]).collect();
        assert!(matches!(
            startup_name(&unterminated).outcome,
            Outcome::Invalid
        ));
        assert!(matches!(
            event(256, &unterminated, &calls).outcome,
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
            let calls = Calls::default();
            let identity = event(2 * units.len() as u32, units, &calls);
            assert!(matches!(identity.outcome, Outcome::Invalid));
        }
    }

    #[test]
    fn each_observation_stands_alone() {
        // Different versions and architectures of one package, possibly the
        // same file, then a failed read: nothing carries over.
        let names = [CALCULATOR_X64, CALCULATOR_ARM64, CONTOSO_X86];
        for name in names {
            let units = field(name);
            assert!(present(&startup_name(&units)) == Some(name));
            let calls = Calls::default();
            assert!(present(&event(2 * units.len() as u32, &units, &calls)) == Some(name));
        }
        let calls = Cell::new(0);
        let identity = startup_with(ERROR_ACCESS_DENIED, 0, &[], &calls);
        assert!(matches!(identity.outcome, Outcome::Unavailable));
        let calls = Calls::default();
        let identity = event_with(&header(2), Err(ERROR_NOT_FOUND.0), 0, &[], &calls);
        assert!(matches!(identity.outcome, Outcome::Unavailable));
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

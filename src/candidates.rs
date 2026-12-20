//! The standalone `--candidates` command: one pass that lists the names
//! ending in `.exe` directly in one folder on a local NTFS disk.
//!
//! Only the volume root, the folders on the way and the folder itself are
//! opened, one checked name at a time and never through a link. No name
//! found in the folder is opened, read or run: names and attributes come
//! from the folder's own listing, decoded here from checked bytes.

use crate::{
    cell::escape,
    inspect::{self, MAX_NAME_UNITS, Scope},
    native::{self, BATCH, Batch, Directory, Exposure, Open},
    permissions,
};
use std::{
    io::Write,
    mem::offset_of,
    os::windows::io::{AsHandle, BorrowedHandle},
};
use windows::{
    Wdk::Storage::FileSystem::FILE_DIRECTORY_INFORMATION,
    Win32::{
        Foundation::{
            NTSTATUS, STATUS_ACCESS_DENIED, STATUS_NO_MORE_FILES, STATUS_OBJECT_NAME_NOT_FOUND,
            STATUS_OBJECT_PATH_NOT_FOUND, STATUS_SUCCESS,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_VIRTUAL,
        },
        System::Console::SetConsoleCtrlHandler,
    },
};

const HEADER: &str = "candidate_name\n";

/// Written and flushed before anything on the path is opened.
const NOTICE: &str = "Stillwatch: candidate list. Only names visible in the folder are listed. \
    No file in it is opened, read or run, so a name proves neither a valid executable nor an \
    installed program. Opening and listing the folder can still reach a storage provider or \
    remote storage behind a local-looking path. Use only a folder you know is local.\n";

/// Bounds on one pass.
struct Limits {
    /// Directory records read, every kind included, before one more call
    /// checks for the end.
    records: usize,
    /// Bytes of data rows written, line breaks included.
    bytes: usize,
}

const LIMITS: Limits = Limits {
    records: 100_000,
    bytes: 8 << 20,
};

/// Attributes of an entry that is skipped and counted rather than listed:
/// linked, offline, recalled on open or data access, a device or virtual.
/// In a directory record the recall-on-open bit can also mean extended
/// attributes; such entries are skipped too.
const MARKED: u32 = FILE_ATTRIBUTE_REPARSE_POINT.0
    | FILE_ATTRIBUTE_OFFLINE.0
    | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0
    | FILE_ATTRIBUTE_DEVICE.0
    | FILE_ATTRIBUTE_VIRTUAL.0;

/// Layout of a FILE_DIRECTORY_INFORMATION record: the fixed part ends where
/// the name starts.
const FIXED: usize = offset_of!(FILE_DIRECTORY_INFORMATION, FileName);
const NEXT: usize = offset_of!(FILE_DIRECTORY_INFORMATION, NextEntryOffset);
const ATTRIBUTES: usize = offset_of!(FILE_DIRECTORY_INFORMATION, FileAttributes);
const NAME_LENGTH: usize = offset_of!(FILE_DIRECTORY_INFORMATION, FileNameLength);

/// Why a pass ended before the end of the folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// The drive letter does not map to a disk volume.
    Drive,
    /// The drive letter mapped elsewhere once the folder was open.
    Moved,
    /// A folder on the path could not be opened.
    Open(NTSTATUS),
    /// A folder's attributes could not be read.
    Attributes,
    /// A name on the path is a file, or a linked or marked folder.
    NotFolder,
    /// The volume is not reported as a local disk.
    NotLocal,
    /// The volume is not reported as NTFS.
    FileSystem,
    /// Listing failed with this status.
    Listing(NTSTATUS),
    /// Listing succeeded with no bytes or more than the batch holds.
    Reply,
    /// A record in a batch is malformed.
    Malformed,
    /// More records follow the record limit.
    Records,
    /// The next row would pass the output limit.
    Output,
    /// Output could not be written or flushed.
    Write,
}

/// What one pass listed, and why it stopped early, if it did. Holds counts
/// and codes only, never names.
#[derive(Debug, Default, PartialEq, Eq)]
struct Report {
    listed: u64,
    /// Entries left out as malformed or marked names.
    skipped: u64,
    stop: Option<Stop>,
}

/// Lists the `.exe` names in `scope` to `out` and summarizes on `err`.
/// Returns the exit code: 0 complete, 2 incomplete or refused, 1 setup or
/// output failure. Nothing is opened unless the notice was written.
pub fn run(scope: &Scope, out: &mut impl Write, err: &mut impl Write) -> u8 {
    // Restores default Ctrl+C handling, which ends the process, in case the
    // parent left it ignored, before any write can block. Only a process
    // flag changes.
    if unsafe { SetConsoleCtrlHandler(None, false) }.is_err() {
        let _ = err.write_all(b"Stillwatch: could not enable Ctrl+C for the candidate list.\n");
        return 1;
    }
    if err
        .write_all(NOTICE.as_bytes())
        .and_then(|()| err.flush())
        .is_err()
    {
        return 1;
    }
    pass(scope, out, err)
}

/// Opens and lists the folder with cloud placeholders exposed as reparse
/// points, then summarizes.
fn pass(scope: &Scope, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let Some(_exposed) = Exposure::new() else {
        let _ = err.write_all(b"Stillwatch: could not set up the candidate list.\n");
        return 1;
    };
    let report = match open(scope, inspect::dos_device) {
        Ok(directory) => list(out, &LIMITS, |batch| directory.list(batch)),
        Err(stop) => Report {
            stop: Some(stop),
            ..Report::default()
        },
    };
    finish(&report, err)
}

/// Opens the folder from its volume root, one name at a time, each folder
/// closed once the next is open, and checks every one. The root and the
/// folder must also be on NTFS. `map` gives the device the drive letter
/// maps to now; it must be a disk volume before the walk, and the same one
/// once the folder is open. Any other mapping is refused.
fn open(scope: &Scope, map: impl Fn(char) -> Option<String>) -> Result<Directory, Stop> {
    let volume = || map(scope.letter).filter(|device| inspect::is_disk_volume(device));
    let device = volume().ok_or(Stop::Drive)?;
    let (name, folders) = scope.names.split_last().ok_or(Stop::NotFolder)?;
    let mut parent =
        native::open(None, &format!("{device}\\"), Open::SyncFolder).map_err(Stop::Open)?;
    check(parent.as_handle(), true)?;
    for folder in folders {
        let next =
            native::open(Some(parent.as_handle()), folder, Open::SyncFolder).map_err(Stop::Open)?;
        check(next.as_handle(), false)?;
        parent = next;
    }
    let directory = Directory::open(parent.as_handle(), name).map_err(Stop::Open)?;
    drop(parent);
    check(directory.handle(), true)?;
    if volume().as_deref() != Some(device.as_str()) {
        return Err(Stop::Moved);
    }
    Ok(directory)
}

/// Accepts a synchronous handle to a plain folder on a local disk, also on
/// NTFS if `ntfs`.
fn check(handle: BorrowedHandle<'_>, ntfs: bool) -> Result<(), Stop> {
    let attributes = native::attributes(handle).map_err(|_| Stop::Attributes)?;
    if !inspect::plain_folder(attributes) {
        return Err(Stop::NotFolder);
    }
    if !permissions::local_disk(handle) {
        return Err(Stop::NotLocal);
    }
    if ntfs && !native::ntfs(handle) {
        return Err(Stop::FileSystem);
    }
    Ok(())
}

/// Writes the header, then a row for each candidate in the batches `next`
/// fills, in order, then flushes. A write or flush failure is reported over
/// any other stop.
fn list<W: Write>(
    out: &mut W,
    limits: &Limits,
    next: impl FnMut(&mut Batch) -> (NTSTATUS, usize),
) -> Report {
    let mut report = Report::default();
    let listed = scan(out, limits, next, &mut report);
    let flushed = out.flush().map_err(|_| Stop::Write);
    report.stop = match (listed, flushed) {
        (Err(Stop::Write), _) | (_, Err(Stop::Write)) => Some(Stop::Write),
        (listed, _) => listed.err(),
    };
    report
}

fn scan<W: Write>(
    out: &mut W,
    limits: &Limits,
    mut next: impl FnMut(&mut Batch) -> (NTSTATUS, usize),
    report: &mut Report,
) -> Result<(), Stop> {
    out.write_all(HEADER.as_bytes()).map_err(|_| Stop::Write)?;
    let mut batch = Box::new(Batch([0; BATCH]));
    let mut records = 0;
    let mut bytes = 0;
    loop {
        let (status, information) = next(&mut batch);
        let Some(len) = reply(status, information)? else {
            return Ok(());
        };
        let mut rest = Some(&batch.0[..len]);
        while let Some(remaining) = rest {
            // Checked before decoding, so a record past the limit is never
            // read, malformed or not.
            if records == limits.records {
                return Err(Stop::Records);
            }
            let (record, next) = record(remaining)?;
            rest = next;
            records += 1;
            match select(&record) {
                Pick::Ignore => {}
                Pick::Skip => report.skipped += 1,
                Pick::List(name) => {
                    let row = escape(&name) + "\n";
                    bytes += row.len();
                    if bytes > limits.bytes {
                        return Err(Stop::Output);
                    }
                    out.write_all(row.as_bytes()).map_err(|_| Stop::Write)?;
                    report.listed += 1;
                }
            }
        }
    }
}

/// The byte count of a successful batch, or `None` at the end of the
/// folder. Any other result stops the pass.
fn reply(status: NTSTATUS, information: usize) -> Result<Option<usize>, Stop> {
    match status {
        STATUS_SUCCESS if (1..=BATCH).contains(&information) => Ok(Some(information)),
        STATUS_SUCCESS => Err(Stop::Reply),
        STATUS_NO_MORE_FILES => Ok(None),
        status => Err(Stop::Listing(status)),
    }
}

/// One directory record: its attributes and name bytes, UTF-16LE.
#[derive(Debug, PartialEq, Eq)]
struct Record<'a> {
    attributes: u32,
    name: &'a [u8],
}

/// A little-endian u32 at `at` in `bytes`, if it fits.
fn field(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}

/// Reads the record at the start of `bytes` and finds the next one, if any.
/// The record must have a whole fixed part and a nonempty name of whole
/// UTF-16 units inside `bytes`. A next record must start 8-byte aligned at
/// or after the end of the name, with its whole fixed part in `bytes`; the
/// last may be followed by at most 7 bytes of padding.
fn record(bytes: &[u8]) -> Result<(Record<'_>, Option<&[u8]>), Stop> {
    let fixed = bytes.get(..FIXED).ok_or(Stop::Malformed)?;
    let read = |at| {
        field(fixed, at)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or(Stop::Malformed)
    };
    let next = read(NEXT)?;
    let length = read(NAME_LENGTH)?;
    let attributes = field(fixed, ATTRIBUTES).ok_or(Stop::Malformed)?;
    if length == 0 || length % 2 != 0 {
        return Err(Stop::Malformed);
    }
    let end = FIXED.checked_add(length).ok_or(Stop::Malformed)?;
    let name = bytes.get(FIXED..end).ok_or(Stop::Malformed)?;
    let rest = if next == 0 {
        if bytes.len() - end > 7 {
            return Err(Stop::Malformed);
        }
        None
    } else {
        let header_end = next.checked_add(FIXED).ok_or(Stop::Malformed)?;
        if next < end || next % 8 != 0 || header_end > bytes.len() {
            return Err(Stop::Malformed);
        }
        Some(&bytes[next..])
    };
    Ok((Record { attributes, name }, rest))
}

/// What happens to one record.
#[derive(Debug, PartialEq, Eq)]
enum Pick {
    /// A directory, a dot entry, or a valid name not ending in `.exe`.
    Ignore,
    /// A name too long, not valid UTF-16 or failing the name checks, or a
    /// marked `.exe` entry: counted as a gap.
    Skip,
    /// A candidate name.
    List(String),
}

fn select(record: &Record<'_>) -> Pick {
    if record.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
        || matches!(record.name, b".\0" | b".\0.\0")
    {
        return Pick::Ignore;
    }
    // Checked before the name is decoded, so a long name allocates nothing.
    if record.name.len() / 2 > MAX_NAME_UNITS {
        return Pick::Skip;
    }
    let units = record
        .name
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair));
    let Ok(name) = char::decode_utf16(units).collect::<Result<String, _>>() else {
        return Pick::Skip;
    };
    if !inspect::valid_name(&name) {
        return Pick::Skip;
    }
    if !exe(&name) {
        return Pick::Ignore;
    }
    if record.attributes & MARKED != 0 {
        return Pick::Skip;
    }
    Pick::List(name)
}

/// True for a name ending in `.exe`, ignoring ASCII case.
fn exe(name: &str) -> bool {
    name.len() >= 4 && name.as_bytes()[name.len() - 4..].eq_ignore_ascii_case(b".exe")
}

/// Writes the summary line and returns the exit code, 1 if the summary
/// could not be written or flushed.
fn finish(report: &Report, err: &mut impl Write) -> u8 {
    let (code, state) = match report.stop {
        Some(Stop::Write) => (1, "could not write the candidate list"),
        Some(_) => (2, "incomplete candidate list"),
        None if report.skipped > 0 => (2, "incomplete candidate list"),
        None => (0, "candidate list complete"),
    };
    let mut line = format!(
        "Stillwatch: {state}: {} listed, {} skipped",
        report.listed, report.skipped
    );
    if let Some(stop) = report.stop.filter(|&stop| stop != Stop::Write) {
        line.push_str(", stopped: ");
        line.push_str(&describe(stop));
    }
    line.push_str(".\n");
    match err.write_all(line.as_bytes()).and_then(|()| err.flush()) {
        Ok(()) => code,
        Err(_) => 1,
    }
}

fn describe(stop: Stop) -> String {
    match stop {
        Stop::Drive => "drive not mapped to a disk volume".into(),
        Stop::Moved => "drive mapping changed".into(),
        Stop::Open(code) => format!("folder open failed ({})", status(code)),
        Stop::Attributes => "folder attributes unreadable".into(),
        Stop::NotFolder => "not a plain folder".into(),
        Stop::NotLocal => "not a local disk".into(),
        Stop::FileSystem => "not NTFS".into(),
        Stop::Listing(code) => format!("listing failed ({})", status(code)),
        Stop::Reply => "unexpected listing reply".into(),
        Stop::Malformed => "malformed listing record".into(),
        Stop::Records => "record limit reached".into(),
        Stop::Output => "output limit reached".into(),
        Stop::Write => "output failed".into(),
    }
}

fn status(code: NTSTATUS) -> String {
    let text = format!("status 0x{:08X}", code.0 as u32);
    match code {
        STATUS_ACCESS_DENIED => text + ", access denied",
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND => text + ", not found",
        _ => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io, os::windows::fs::OpenOptionsExt, path::PathBuf};
    use windows::{
        Win32::{
            Foundation::{STATUS_BUFFER_OVERFLOW, STATUS_NO_SUCH_FILE},
            Storage::FileSystem::{
                FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
                FILE_ATTRIBUTE_SYSTEM, SetFileAttributesW,
            },
        },
        core::HSTRING,
    };

    const PLAIN: u32 = FILE_ATTRIBUTE_ARCHIVE.0;

    fn broken() -> io::Error {
        io::ErrorKind::BrokenPipe.into()
    }
    const FOLDER: u32 = FILE_ATTRIBUTE_DIRECTORY.0;

    fn utf16(name: &str) -> Vec<u16> {
        name.encode_utf16().collect()
    }

    /// One record with `name` in UTF-16 units, linked to a next record
    /// `next` bytes on if nonzero, padded to `next`.
    fn raw(attributes: u32, name: &[u16], next: u32) -> Vec<u8> {
        let mut bytes = vec![0; FIXED];
        bytes[NEXT..NEXT + 4].copy_from_slice(&next.to_le_bytes());
        bytes[ATTRIBUTES..ATTRIBUTES + 4].copy_from_slice(&attributes.to_le_bytes());
        let length = (name.len() * 2) as u32;
        bytes[NAME_LENGTH..NAME_LENGTH + 4].copy_from_slice(&length.to_le_bytes());
        bytes.extend(name.iter().flat_map(|unit| unit.to_le_bytes()));
        bytes.resize(bytes.len().max(next as usize), 0);
        bytes
    }

    /// A well-formed batch of the given entries, in order, the last
    /// unpadded.
    fn batch(entries: &[(u32, &[u16])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (at, (attributes, name)) in entries.iter().enumerate() {
            let next = if at + 1 == entries.len() {
                0
            } else {
                (FIXED + name.len() * 2).next_multiple_of(8) as u32
            };
            bytes.extend(raw(*attributes, name, next));
        }
        bytes
    }

    fn names(entries: &[(u32, &str)]) -> Vec<u8> {
        let units: Vec<(u32, Vec<u16>)> = entries
            .iter()
            .map(|(attributes, name)| (*attributes, utf16(name)))
            .collect();
        let borrowed: Vec<(u32, &[u16])> = units
            .iter()
            .map(|(attributes, name)| (*attributes, name.as_slice()))
            .collect();
        batch(&borrowed)
    }

    /// The records of one batch, up to and including the first malformed.
    fn decode(bytes: &[u8]) -> Vec<Result<(u32, Vec<u8>), Stop>> {
        let mut decoded = Vec::new();
        let mut rest = Some(bytes);
        while let Some(bytes) = rest {
            match record(bytes) {
                Ok((r, next)) => {
                    decoded.push(Ok((r.attributes, r.name.to_vec())));
                    rest = next;
                }
                Err(stop) => {
                    decoded.push(Err(stop));
                    break;
                }
            }
        }
        decoded
    }

    /// Answers listing calls with `batches` in turn, then the end.
    fn replies(batches: Vec<Vec<u8>>) -> impl FnMut(&mut Batch) -> (NTSTATUS, usize) {
        let mut batches = batches.into_iter();
        move |batch| match batches.next() {
            Some(bytes) => {
                batch.0[..bytes.len()].copy_from_slice(&bytes);
                (STATUS_SUCCESS, bytes.len())
            }
            None => (STATUS_NO_MORE_FILES, 0),
        }
    }

    fn listed(limits: &Limits, batches: Vec<Vec<u8>>) -> (String, Report) {
        let mut out = Vec::new();
        let report = list(&mut out, limits, replies(batches));
        (String::from_utf8(out).unwrap(), report)
    }

    const ROOMY: Limits = Limits {
        records: 1000,
        bytes: 1 << 20,
    };

    #[test]
    fn record_layout_matches_the_documented_offsets() {
        assert_eq!((NEXT, ATTRIBUTES, NAME_LENGTH, FIXED), (0, 56, 60, 64));
    }

    #[test]
    fn decodes_linked_records_and_final_padding() {
        let bytes = names(&[(FOLDER, "."), (PLAIN, "a.exe"), (PLAIN, "bc")]);
        let decoded = decode(&bytes);
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[1], Ok((PLAIN, b"a\0.\0e\0x\0e\0".to_vec())));
        // Up to 7 bytes may follow the last record, not 8.
        for padding in 0..8 {
            let mut padded = bytes.clone();
            padded.resize(bytes.len() + padding, 0);
            assert!(decode(&padded).iter().all(Result::is_ok), "{padding}");
        }
        let mut padded = bytes.clone();
        padded.resize(bytes.len() + 8, 0);
        assert_eq!(decode(&padded).last(), Some(&Err(Stop::Malformed)));
    }

    #[test]
    fn refuses_malformed_framing_without_reading_past_it() {
        let a = utf16("a.exe");
        let good = raw(PLAIN, &a, 0);
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", Vec::new()),
            ("short header", good[..FIXED - 1].to_vec()),
            ("name past end", good[..good.len() - 1].to_vec()),
            ("empty name", raw(PLAIN, &[], 0)),
        ];
        let mut odd = good.clone();
        odd[NAME_LENGTH] = 9;
        odd.push(0);
        cases.push(("odd name length", odd));
        let mut huge = good.clone();
        huge[NAME_LENGTH..NAME_LENGTH + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        cases.push(("huge name length", huge));
        let end = FIXED + a.len() * 2;
        let aligned = end.next_multiple_of(8);
        for (label, next) in [
            ("next inside the name", 8),
            ("next unaligned", aligned + 1),
            ("next past the end", u32::MAX as usize & !7),
        ] {
            let mut bytes = raw(PLAIN, &a, 0);
            bytes[NEXT..NEXT + 4].copy_from_slice(&(next as u32).to_le_bytes());
            bytes.resize(aligned + FIXED + 16, 0);
            cases.push((label, bytes));
        }
        // A next record whose fixed part is cut short.
        let mut cut = raw(PLAIN, &a, aligned as u32);
        cut.extend(vec![0; FIXED - 1]);
        cases.push(("next header cut", cut));
        for (label, bytes) in cases {
            let decoded = decode(&bytes);
            assert_eq!(decoded, [Err(Stop::Malformed)], "{label}");
        }
        // The record before a malformed one is still read.
        let mut bytes = batch(&[(PLAIN, &a), (PLAIN, &a)]);
        bytes[aligned + NAME_LENGTH] = 0;
        let decoded = decode(&bytes);
        assert_eq!(decoded.len(), 2);
        assert!(decoded[0].is_ok());
        assert_eq!(decoded[1], Err(Stop::Malformed));
        // A next record starting right at the end of an aligned name.
        let eight = utf16("abcd.exe");
        assert_eq!((FIXED + eight.len() * 2) % 8, 0);
        assert!(
            decode(&batch(&[(PLAIN, &eight), (PLAIN, &a)]))
                .iter()
                .all(Result::is_ok)
        );
    }

    #[test]
    fn trusts_only_successful_replies_within_the_batch() {
        assert_eq!(reply(STATUS_SUCCESS, 1), Ok(Some(1)));
        assert_eq!(reply(STATUS_SUCCESS, BATCH), Ok(Some(BATCH)));
        assert_eq!(reply(STATUS_SUCCESS, 0), Err(Stop::Reply));
        assert_eq!(reply(STATUS_SUCCESS, BATCH + 1), Err(Stop::Reply));
        assert_eq!(reply(STATUS_NO_MORE_FILES, 5), Ok(None));
        for status in [
            STATUS_BUFFER_OVERFLOW,
            STATUS_ACCESS_DENIED,
            STATUS_NO_SUCH_FILE,
        ] {
            assert_eq!(reply(status, 64), Err(Stop::Listing(status)));
        }
    }

    fn pick(attributes: u32, name: &[u16]) -> Pick {
        let bytes: Vec<u8> = name.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        select(&Record {
            attributes,
            name: &bytes,
        })
    }

    #[test]
    fn selects_plain_exe_names_and_counts_gaps() {
        let list = |name: &str| Pick::List(name.into());
        let hidden = FILE_ATTRIBUTE_HIDDEN.0 | FILE_ATTRIBUTE_SYSTEM.0;
        let long = format!("{}.exe", "x".repeat(MAX_NAME_UNITS - 4));
        for (attributes, name, expected) in [
            (PLAIN, "a.exe", list("a.exe")),
            (FILE_ATTRIBUTE_NORMAL.0, "B.EXE", list("B.EXE")),
            (hidden, "c.Exe", list("c.Exe")),
            (PLAIN, ".exe", list(".exe")),
            (PLAIN, "\u{e9}\u{540d}.exe", list("\u{e9}\u{540d}.exe")),
            (PLAIN, "=cmd.exe", list("=cmd.exe")),
            (PLAIN, long.as_str(), list(&long)),
            (PLAIN, "a.exe.txt", Pick::Ignore),
            (PLAIN, "a.ex", Pick::Ignore),
            (PLAIN, "exe", Pick::Ignore),
            (PLAIN, "a.lnk", Pick::Ignore),
            (FOLDER, "d.exe", Pick::Ignore),
            (FOLDER | MARKED, "d.exe", Pick::Ignore),
            (FOLDER, ".", Pick::Ignore),
            (FOLDER, "..", Pick::Ignore),
            // Names that fail the checks are gaps, whatever they end in.
            (PLAIN, "a.exe.", Pick::Skip),
            (PLAIN, "a.exe ", Pick::Skip),
            (PLAIN, "a:b.exe", Pick::Skip),
            (PLAIN, "a?.txt", Pick::Skip),
            (PLAIN, "a\u{7}.exe", Pick::Skip),
        ] {
            assert_eq!(pick(attributes, &utf16(name)), expected, "{name:?}");
        }
        let too_long = format!("{}.exe", "x".repeat(MAX_NAME_UNITS - 3));
        assert_eq!(pick(PLAIN, &utf16(&too_long)), Pick::Skip);
        // Lone surrogates are never repaired.
        let mut units = utf16("a.exe");
        units.insert(0, 0xd800);
        assert_eq!(pick(PLAIN, &units), Pick::Skip);
        assert_eq!(pick(PLAIN, &[0xdc00, 0x2e, 0x74]), Pick::Skip);
        // Every marker skips a matching name.
        for flag in [
            FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_ATTRIBUTE_OFFLINE,
            FILE_ATTRIBUTE_RECALL_ON_OPEN,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_DEVICE,
            FILE_ATTRIBUTE_VIRTUAL,
        ] {
            assert_eq!(
                pick(PLAIN | flag.0, &utf16("a.exe")),
                Pick::Skip,
                "{flag:?}"
            );
            assert_eq!(pick(PLAIN | flag.0, &utf16("a.txt")), Pick::Ignore);
        }
    }

    #[test]
    fn lists_rows_in_order_escaped_and_counts_records_of_every_kind() {
        let first = names(&[
            (FOLDER, "."),
            (FOLDER, ".."),
            (PLAIN, "b.exe"),
            (PLAIN, "-x.exe"),
            (PLAIN, "tab\t.exe"),
            (PLAIN, "notes.txt"),
        ]);
        let second = names(&[
            (PLAIN | FILE_ATTRIBUTE_OFFLINE.0, "c.exe"),
            (PLAIN, "a.exe"),
            (PLAIN, "a.exe"),
            (PLAIN, "\u{202e}.exe"),
        ]);
        let (out, report) = listed(&ROOMY, vec![first, second]);
        assert_eq!(
            out,
            "candidate_name\nb.exe\n\\u{2d}x.exe\na.exe\na.exe\n\\u{202e}.exe\n"
        );
        assert!(out.is_ascii());
        assert_eq!(
            report,
            Report {
                listed: 5,
                skipped: 2,
                stop: None
            }
        );
        // An empty folder lists only its header.
        let (out, report) = listed(&ROOMY, vec![names(&[(FOLDER, "."), (FOLDER, "..")])]);
        assert_eq!((out.as_str(), report), (HEADER, Report::default()));
    }

    #[test]
    fn stops_at_listing_failures_keeping_earlier_rows() {
        let rows = names(&[(PLAIN, "a.exe")]);
        let mut calls = 0;
        let mut out = Vec::new();
        let report = list(&mut out, &ROOMY, |batch| {
            calls += 1;
            if calls == 1 {
                batch.0[..rows.len()].copy_from_slice(&rows);
                (STATUS_SUCCESS, rows.len())
            } else {
                (STATUS_ACCESS_DENIED, 0)
            }
        });
        assert_eq!(out, b"candidate_name\na.exe\n");
        assert_eq!(report.stop, Some(Stop::Listing(STATUS_ACCESS_DENIED)));
        assert_eq!(calls, 2);
        // A success with nothing in it cannot loop.
        let mut out = Vec::new();
        let report = list(&mut out, &ROOMY, |_| (STATUS_SUCCESS, 0));
        assert_eq!(report.stop, Some(Stop::Reply));
        // A malformed batch stops after the records before it.
        let mut bad = names(&[(PLAIN, "a.exe"), (PLAIN, "b.exe")]);
        let at = (FIXED + 10).next_multiple_of(8);
        bad[at + NAME_LENGTH] = 3;
        let (out, report) = listed(&ROOMY, vec![bad, names(&[(PLAIN, "c.exe")])]);
        assert_eq!(out, "candidate_name\na.exe\n");
        assert_eq!(report.stop, Some(Stop::Malformed));
    }

    #[test]
    fn record_limit_allows_finding_the_end_but_no_extra_record() {
        let limits = Limits {
            records: 3,
            bytes: 1 << 20,
        };
        let three = names(&[(FOLDER, "."), (PLAIN, "a.exe"), (PLAIN, "b.exe")]);
        let (out, report) = listed(&limits, vec![three.clone()]);
        assert_eq!(out, "candidate_name\na.exe\nb.exe\n");
        assert_eq!(report.stop, None);
        // One more record, in the same or a later batch, is never processed.
        let four = names(&[
            (FOLDER, "."),
            (PLAIN, "a.exe"),
            (PLAIN, "b.exe"),
            (PLAIN, "c.exe"),
        ]);
        let one = names(&[(PLAIN, "c.exe")]);
        // A surplus record is not decoded, so a malformed one still stops
        // at the limit.
        let mut bad_four = four.clone();
        let at = four.len() - raw(PLAIN, &utf16("c.exe"), 0).len();
        bad_four[at + NAME_LENGTH] = 3;
        let mut bad_one = one.clone();
        bad_one[NAME_LENGTH] = 3;
        for batches in [
            vec![four],
            vec![three.clone(), one],
            vec![bad_four],
            vec![three, bad_one],
        ] {
            let (out, report) = listed(&limits, batches);
            assert_eq!(out, "candidate_name\na.exe\nb.exe\n");
            assert_eq!(report.stop, Some(Stop::Records));
            assert_eq!(report.listed, 2);
        }
    }

    #[test]
    fn output_limit_counts_escaped_rows_but_not_the_header() {
        let rows = || vec![names(&[(PLAIN, "a.exe"), (PLAIN, "\u{e9}.exe")])];
        // "a.exe\n" is 6 bytes and "\u{e9}.exe\n" 11 once escaped.
        let exact = Limits {
            records: 10,
            bytes: 17,
        };
        let (out, report) = listed(&exact, rows());
        assert_eq!(out, "candidate_name\na.exe\n\\u{e9}.exe\n");
        assert_eq!(report.stop, None);
        let short = Limits {
            records: 10,
            bytes: 16,
        };
        let (out, report) = listed(&short, rows());
        assert_eq!(out, "candidate_name\na.exe\n");
        assert_eq!(report.stop, Some(Stop::Output));
        assert_eq!(report.listed, 1);
    }

    /// Accepts `room` bytes, then fails; flushes fail if `flush_fails`.
    struct Failing {
        room: usize,
        flush_fails: bool,
        flushed: bool,
    }

    impl Write for Failing {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(broken());
            }
            let n = bytes.len().min(self.room);
            self.room -= n;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.flushed = true;
            if self.flush_fails {
                Err(broken())
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn output_failures_take_precedence_and_end_the_pass() {
        let batches = || {
            vec![
                names(&[(PLAIN, "a.exe"), (PLAIN, "b.exe")]),
                names(&[(PLAIN, "c.exe")]),
            ]
        };
        // A failed header or row ends the pass at once; a failed flush is
        // found after the end.
        for (room, flush_fails, listed, expected_calls) in [
            (0, false, 0, 0),
            (HEADER.len() + 6, false, 1, 1),
            (1000, true, 3, 3),
        ] {
            let mut out = Failing {
                room,
                flush_fails,
                flushed: false,
            };
            let mut calls = 0;
            let mut next = replies(batches());
            let report = list(&mut out, &ROOMY, |batch| {
                calls += 1;
                next(batch)
            });
            assert_eq!(report.stop, Some(Stop::Write), "{room}");
            assert_eq!(report.listed, listed);
            assert!(out.flushed);
            assert_eq!(calls, expected_calls, "{room}");
            assert_eq!(finish(&report, &mut Vec::new()), 1);
        }
        // A write failure is reported over a listing stop.
        let mut out = Failing {
            room: HEADER.len(),
            flush_fails: true,
            flushed: false,
        };
        let report = list(&mut out, &ROOMY, |_| (STATUS_ACCESS_DENIED, 0));
        assert_eq!(report.stop, Some(Stop::Write));
    }

    fn summary(report: Report) -> (u8, String) {
        let mut err = Vec::new();
        let code = finish(&report, &mut err);
        (code, String::from_utf8(err).unwrap())
    }

    #[test]
    fn summaries_hold_counts_and_codes_only() {
        let report = |listed, skipped, stop| Report {
            listed,
            skipped,
            stop,
        };
        assert_eq!(
            summary(report(0, 0, None)),
            (
                0,
                "Stillwatch: candidate list complete: 0 listed, 0 skipped.\n".into()
            )
        );
        assert_eq!(
            summary(report(4, 2, None)),
            (
                2,
                "Stillwatch: incomplete candidate list: 4 listed, 2 skipped.\n".into()
            )
        );
        assert_eq!(
            summary(report(1, 0, Some(Stop::Listing(STATUS_ACCESS_DENIED)))),
            (
                2,
                "Stillwatch: incomplete candidate list: 1 listed, 0 skipped, stopped: listing \
                 failed (status 0xC0000022, access denied).\n"
                    .into()
            )
        );
        assert_eq!(
            summary(report(0, 0, Some(Stop::Open(STATUS_OBJECT_NAME_NOT_FOUND)))).1,
            "Stillwatch: incomplete candidate list: 0 listed, 0 skipped, stopped: folder open \
             failed (status 0xC0000034, not found).\n"
        );
        assert_eq!(
            summary(report(3, 1, Some(Stop::Write))),
            (
                1,
                "Stillwatch: could not write the candidate list: 3 listed, 1 skipped.\n".into()
            )
        );
        for stop in [
            Stop::Drive,
            Stop::Moved,
            Stop::Attributes,
            Stop::NotFolder,
            Stop::NotLocal,
            Stop::FileSystem,
            Stop::Reply,
            Stop::Malformed,
            Stop::Records,
            Stop::Output,
        ] {
            let (code, line) = summary(report(0, 0, Some(stop)));
            assert_eq!(code, 2);
            assert!(line.is_ascii() && line.ends_with(".\n"), "{line}");
        }
        assert!(NOTICE.is_ascii() && NOTICE.ends_with(".\n"));
    }

    #[test]
    fn a_failed_summary_exits_with_1() {
        let complete = Report::default();
        let incomplete = Report {
            stop: Some(Stop::Records),
            ..Report::default()
        };
        for report in [&complete, &incomplete] {
            for (room, flush_fails) in [(0, false), (10, false), (usize::MAX, true)] {
                let mut err = Failing {
                    room,
                    flush_fails,
                    flushed: false,
                };
                assert_eq!(finish(report, &mut err), 1, "{report:?} {room}");
            }
        }
        // After a notice that was written, through a whole pass.
        let dir = Fixture::new("summary");
        let mut out = Vec::new();
        let mut err = Failing {
            room: NOTICE.len(),
            flush_fails: false,
            flushed: false,
        };
        assert_eq!(run(&dir.scope(), &mut out, &mut err), 1);
        assert_eq!(out, HEADER.as_bytes());
    }

    #[test]
    fn a_failed_notice_stops_before_any_open() {
        // A folder that would list if it were opened.
        let dir = Fixture::new("notice");
        let scope = dir.scope();
        let mut out = Vec::new();
        for flush_fails in [false, true] {
            let mut err = Failing {
                room: if flush_fails { usize::MAX } else { 10 },
                flush_fails,
                flushed: false,
            };
            assert_eq!(run(&scope, &mut out, &mut err), 1);
        }
        assert!(out.is_empty());
    }

    /// A new folder in the temp folder that this test alone owns, removed
    /// when dropped.
    struct Fixture(PathBuf);

    impl Fixture {
        fn new(label: &str) -> Self {
            let temp = std::env::temp_dir();
            let id = std::process::id();
            for n in 0..64 {
                let dir = temp.join(format!("stillwatch-candidates-{id}-{label}-{n}"));
                match std::fs::create_dir(&dir) {
                    Ok(()) => return Self(dir),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => panic!("could not create a fixture folder: {e}"),
                }
            }
            panic!("no free fixture folder name");
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        fn scope(&self) -> Scope {
            scope_of(&self.0)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scope_of(path: &std::path::Path) -> Scope {
        Scope::parse(path.to_str().unwrap()).expect("the temp folder needs a plain drive path")
    }

    fn passed(scope: &Scope) -> (u8, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = pass(scope, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    fn set_attributes(path: &std::path::Path, attributes: u32) {
        let path = HSTRING::from(path.as_os_str());
        unsafe {
            SetFileAttributesW(
                &path,
                windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(attributes),
            )
        }
        .unwrap();
    }

    /// Expects the temp folder on a local NTFS disk.
    #[test]
    fn lists_a_local_folder_without_opening_its_files() {
        let dir = Fixture::new("list");
        let long = format!("{}.exe", "l".repeat(MAX_NAME_UNITS - 4));
        for name in [
            "a.exe",
            "B.EXE",
            ".exe",
            "=cmd.exe",
            "\u{e9}\u{540d}.exe",
            long.as_str(),
            "notes.txt",
            "a.exe.txt",
            "hidden.exe",
        ] {
            std::fs::write(dir.path(name), b"").unwrap();
        }
        set_attributes(&dir.path("hidden.exe"), FILE_ATTRIBUTE_HIDDEN.0);
        std::fs::hard_link(dir.path("a.exe"), dir.path("link.exe")).unwrap();
        std::fs::create_dir(dir.path("d.exe")).unwrap();
        std::fs::write(dir.path("d.exe").join("nested.exe"), b"").unwrap();
        // A file held open with no sharing is still listed by name only.
        let _locked = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.path("a.exe"))
            .unwrap();
        let (code, out, err) = passed(&dir.scope());
        let mut rows: Vec<&str> = out.lines().collect();
        assert_eq!(rows.remove(0), "candidate_name");
        rows.sort_unstable();
        let mut expected = vec![
            ".exe",
            "B.EXE",
            "\\u{3d}cmd.exe",
            "\\u{e9}\\u{540d}.exe",
            "a.exe",
            "hidden.exe",
            "link.exe",
            long.as_str(),
        ];
        expected.sort_unstable();
        assert_eq!(rows, expected);
        assert_eq!(
            err,
            "Stillwatch: candidate list complete: 8 listed, 0 skipped.\n"
        );
        assert_eq!(code, 0);
        // A trailing backslash names the same folder.
        let mut path = dir.0.to_str().unwrap().to_owned();
        path.push('\\');
        assert_eq!(passed(&Scope::parse(&path).unwrap()).1, out);
    }

    #[test]
    fn empty_folders_list_only_the_header() {
        let dir = Fixture::new("empty");
        assert_eq!(
            passed(&dir.scope()),
            (
                0,
                HEADER.into(),
                "Stillwatch: candidate list complete: 0 listed, 0 skipped.\n".into()
            )
        );
    }

    #[test]
    fn marked_entries_are_skipped_and_counted() {
        let dir = Fixture::new("marked");
        std::fs::write(dir.path("a.exe"), b"").unwrap();
        std::fs::write(dir.path("offline.exe"), b"").unwrap();
        set_attributes(&dir.path("offline.exe"), FILE_ATTRIBUTE_OFFLINE.0);
        let (code, out, err) = passed(&dir.scope());
        assert_eq!(out, "candidate_name\na.exe\n");
        assert_eq!(
            err,
            "Stillwatch: incomplete candidate list: 1 listed, 1 skipped.\n"
        );
        assert_eq!(code, 2);
    }

    #[test]
    fn refuses_files_missing_and_marked_folders_before_listing() {
        let dir = Fixture::new("refused");
        std::fs::write(dir.path("file.exe"), b"").unwrap();
        std::fs::create_dir(dir.path("offline")).unwrap();
        std::fs::write(dir.path("offline").join("a.exe"), b"").unwrap();
        set_attributes(&dir.path("offline"), FOLDER | FILE_ATTRIBUTE_OFFLINE.0);
        for (path, stop) in [
            (dir.path("file.exe"), "not a plain folder"),
            (dir.path("offline"), "not a plain folder"),
            (dir.path("offline").join("deeper"), "not a plain folder"),
            (
                dir.path("missing"),
                "folder open failed (status 0xC0000034, not found)",
            ),
            (
                dir.path("missing").join("deeper"),
                "folder open failed (status 0xC0000034, not found)",
            ),
        ] {
            let (code, out, err) = passed(&scope_of(&path));
            assert_eq!(code, 2, "{path:?}");
            assert!(out.is_empty(), "{path:?}");
            assert_eq!(
                err,
                format!(
                    "Stillwatch: incomplete candidate list: 0 listed, 0 skipped, stopped: {stop}.\n"
                )
            );
        }
    }

    #[test]
    fn listing_keeps_the_folder_it_opened_after_a_rename() {
        let dir = Fixture::new("rename");
        std::fs::create_dir(dir.path("old")).unwrap();
        std::fs::write(dir.path("old").join("a.exe"), b"").unwrap();
        let _exposed = Exposure::new().unwrap();
        let directory = open(&scope_of(&dir.path("old")), inspect::dos_device).unwrap();
        std::fs::rename(dir.path("old"), dir.path("new")).unwrap();
        std::fs::create_dir(dir.path("old")).unwrap();
        std::fs::write(dir.path("old").join("b.exe"), b"").unwrap();
        let mut out = Vec::new();
        let report = list(&mut out, &LIMITS, |batch| directory.list(batch));
        assert_eq!(out, b"candidate_name\na.exe\n");
        assert_eq!(report.stop, None);
    }

    #[test]
    fn unsupported_mappings_are_refused_without_opening() {
        // A folder that would open under its real mapping.
        let dir = Fixture::new("mapping");
        let scope = dir.scope();
        let _exposed = Exposure::new().unwrap();
        for target in [
            None,
            Some("\\Device\\LanmanRedirector\\;Z:0000000000001234\\server\\share"),
            Some("\\Device\\Mup\\;WebDavRedirector\\server"),
            Some("\\??\\C:\\Tools"),
            Some("\\Device\\CdRom0"),
            Some("\\Device\\HarddiskVolume"),
            Some("\\Device\\HarddiskVolume1\\Tools"),
            Some("\\Device\\HarddiskVolumeShadowCopy1"),
        ] {
            let calls = std::cell::Cell::new(0);
            let result = open(&scope, |_| {
                calls.set(calls.get() + 1);
                target.map(Into::into)
            });
            assert_eq!(result.err(), Some(Stop::Drive), "{target:?}");
            assert_eq!(calls.get(), 1, "{target:?}");
        }
        // A mapping that changes while the folder is opened is refused.
        let device = inspect::dos_device(scope.letter).unwrap();
        let calls = std::cell::Cell::new(0);
        let result = open(&scope, |_| {
            calls.set(calls.get() + 1);
            Some(if calls.get() == 1 {
                device.clone()
            } else {
                "\\Device\\HarddiskVolume999".into()
            })
        });
        assert_eq!(result.err(), Some(Stop::Moved));
        assert_eq!(calls.get(), 2);
    }
}

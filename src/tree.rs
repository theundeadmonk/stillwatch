//! The standalone `--candidate-tree` command: one depth-first pass that
//! lists the names ending in `.exe` in one folder on a local NTFS disk and
//! in the folders below it, by relative path.
//!
//! The selected folder is reached and checked as in `--candidates`; a file
//! given by mistake there can be opened with read access before it is
//! refused. Each folder below it is opened by its single checked name
//! relative to its open parent, first for its attributes only, checked,
//! then opened again through that handle to list it, and checked again:
//! the second handle must name the same file on the same volume. A folder
//! replaced by a file before that first open is opened for its attributes
//! only, then refused. Entries listed as files are never opened to
//! identify them, read or run; names and attributes come from the
//! listings, decoded as in `--candidates`. Opens ask not to follow links,
//! which cannot guarantee that none is involved.

use crate::{
    candidates::{self, LIMITS, Limits, MARKED, Record, Stop},
    cell::escape,
    inspect::{self, Scope},
    native::{self, BATCH, Batch, Directory, Exposure, Open},
    permissions,
};
use std::{
    io::Write,
    os::windows::io::{AsHandle, BorrowedHandle, OwnedHandle},
};
use windows::Win32::{
    Foundation::NTSTATUS, Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY,
    System::Console::SetConsoleCtrlHandler,
};

const HEADER: &str = "root_number\tkind\trelative_path\n";

/// The ordinal of the one selected folder.
const ROOT: &str = "1";

/// Written and flushed before the drive is looked up.
const NOTICE: &str = "Stillwatch: candidate tree. The folder and the folders below it are \
    opened and listed, and the relative paths of candidate names and of gaps are printed; they \
    can be sensitive. Listed files are not opened, read or run, so a name proves neither a \
    valid executable nor an installed program. Opening and listing folders can still reach a \
    link, storage provider or remote storage behind a local-looking path. Use only a folder \
    tree you know is local.\n";

/// Most folders open for listing at once, the selected folder included.
const DEPTH: usize = 32;

/// The kind of one row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Candidate,
    /// A linked or marked file whose name ends in `.exe`.
    SkippedFile,
    /// A folder not listed, or not listed to its end.
    SkippedFolder,
    /// An entry with an unsafe or undecodable name, in the folder named.
    InvalidEntry,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Self::Candidate => "candidate",
            Self::SkippedFile => "skipped_file",
            Self::SkippedFolder => "skipped_folder",
            Self::InvalidEntry => "invalid_entry",
        }
    }
}

/// Why an entry or folder is a gap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    /// A name too long, not valid UTF-16 or failing the name checks.
    Name,
    /// A linked or marked entry.
    Marked,
    /// A folder below the deepest folder that may be listed.
    Depth,
    /// The listing handle could not be opened through the checked one.
    Reopen(NTSTATUS),
    /// A bad file ID, or a volume or file ID that differs between handles.
    Identity,
    /// A folder could not be opened, checked or listed to its end.
    Folder(Stop),
}

fn describe(reason: Reason) -> String {
    match reason {
        Reason::Name => "unsafe or undecodable name".into(),
        Reason::Marked => "linked or marked entry".into(),
        Reason::Depth => "folder depth limit reached".into(),
        Reason::Reopen(code) => format!("folder reopen failed ({})", candidates::status(code)),
        Reason::Identity => "folder identity changed or unusable".into(),
        Reason::Folder(stop) => candidates::describe(stop),
    }
}

/// What one pass listed and why it stopped early, if it did. Holds counts
/// and codes only, never names.
#[derive(Debug, Default, PartialEq, Eq)]
struct Report {
    candidates: u64,
    gaps: u64,
    first: Option<Reason>,
    stop: Option<Stop>,
}

/// Lists the candidates in and below `scope` to `out` and summarizes on
/// `err`. Returns the exit code: 0 complete, 2 incomplete or refused, 1
/// setup or output failure. Nothing is opened unless the notice was written.
pub fn run(scope: &Scope, out: &mut impl Write, err: &mut impl Write) -> u8 {
    // Restores default Ctrl+C handling, which ends the process, in case the
    // parent left it ignored, before any write can block. Only a process
    // flag changes.
    if unsafe { SetConsoleCtrlHandler(None, false) }.is_err() {
        let _ = err.write_all(b"Stillwatch: could not enable Ctrl+C for the candidate tree.\n");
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

/// Walks the tree with cloud placeholders exposed as reparse points, then
/// summarizes.
fn pass(scope: &Scope, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let Some(_exposed) = Exposure::new() else {
        let _ = err.write_all(b"Stillwatch: could not set up the candidate tree.\n");
        return 1;
    };
    let report = tree(scope, out, &LIMITS);
    finish(&report, err)
}

/// Writes the header, then the rows of the walk from `scope`, then flushes.
/// A write or flush failure is reported over any other stop.
fn tree<W: Write>(scope: &Scope, out: &mut W, limits: &Limits) -> Report {
    let mut walk = Walk {
        out,
        limits,
        records: 0,
        bytes: 0,
        path: String::new(),
        report: Report::default(),
    };
    let walked = walk.start(scope);
    let mut report = walk.report;
    // A failed flush is a write failure; a failed write already is one.
    report.stop = out.flush().err().map(|_| Stop::Write).or(walked.err());
    report
}

/// One pass in progress: the output, its budgets and the relative path of
/// the folder being listed, empty for the selected folder.
struct Walk<'a, W> {
    out: &'a mut W,
    limits: &'a Limits,
    records: usize,
    bytes: usize,
    path: String,
    report: Report,
}

/// A folder open for listing, its batch and where to cut the relative path
/// back to once it is done.
struct Frame {
    directory: Directory,
    cursor: Cursor,
    rollback: usize,
}

impl<W: Write> Walk<'_, W> {
    /// Writes the header, opens the selected folder and walks it. A folder
    /// that cannot be opened or checked is a gap at `.`; an `Err` is a stop
    /// for the whole pass.
    fn start(&mut self, scope: &Scope) -> Result<(), Stop> {
        self.out
            .write_all(HEADER.as_bytes())
            .map_err(|_| Stop::Write)?;
        let root = match candidates::open(scope, inspect::dos_device) {
            Ok(root) => root,
            Err(stop) => return self.gap(Kind::SkippedFolder, None, Reason::Folder(stop)),
        };
        let Ok(identity) = native::identity(root.handle()) else {
            return self.gap(Kind::SkippedFolder, None, Reason::Folder(Stop::Attributes));
        };
        self.walk(root, identity.volume)
    }

    /// Lists `root` and every folder below it that passes the checks,
    /// depth first, in listing order. A folder that fails is a gap; its
    /// parent continues with its next entry.
    fn walk(&mut self, root: Directory, volume: u32) -> Result<(), Stop> {
        let mut stack = Vec::with_capacity(DEPTH);
        stack.push(Frame {
            directory: root,
            cursor: Cursor::new(),
            rollback: 0,
        });
        while let Some(frame) = stack.last_mut() {
            let next = frame.cursor.next(
                |batch| frame.directory.list(batch),
                &mut self.records,
                self.limits.records,
            );
            let pick = match next {
                Ok(Some(record)) => classify(&record),
                Ok(None) => {
                    self.path.truncate(frame.rollback);
                    stack.pop();
                    continue;
                }
                Err(Stop::Records) => return Err(Stop::Records),
                // The folder is dropped and reported once, at its own path.
                Err(stop) => {
                    let rollback = frame.rollback;
                    stack.pop();
                    self.gap(Kind::SkippedFolder, None, Reason::Folder(stop))?;
                    self.path.truncate(rollback);
                    continue;
                }
            };
            match pick {
                Pick::Ignore => {}
                Pick::Invalid => self.gap(Kind::InvalidEntry, None, Reason::Name)?,
                Pick::Candidate(name) => {
                    self.row(Kind::Candidate, Some(&name))?;
                    self.report.candidates += 1;
                }
                Pick::MarkedFile(name) => {
                    self.gap(Kind::SkippedFile, Some(&name), Reason::Marked)?;
                }
                Pick::MarkedFolder(name) => {
                    self.gap(Kind::SkippedFolder, Some(&name), Reason::Marked)?;
                }
                Pick::Folder(name) if stack.len() == DEPTH => {
                    self.gap(Kind::SkippedFolder, Some(&name), Reason::Depth)?;
                }
                Pick::Folder(name) => {
                    // The parent is the last frame, its cursor already past
                    // this entry.
                    let parent = stack[stack.len() - 1].directory.handle();
                    match enter(parent, &name, volume) {
                        Ok(directory) => {
                            let rollback = self.path.len();
                            if rollback > 0 {
                                self.path.push('\\');
                            }
                            self.path.push_str(&name);
                            stack.push(Frame {
                                directory,
                                cursor: Cursor::new(),
                                rollback,
                            });
                        }
                        Err(reason) => self.gap(Kind::SkippedFolder, Some(&name), reason)?,
                    }
                }
            }
        }
        Ok(())
    }

    /// Writes one row for `child` of the current folder, or for the folder
    /// itself, if it fits the output budget.
    fn row(&mut self, kind: Kind, child: Option<&str>) -> Result<(), Stop> {
        let line = format!(
            "{ROOT}\t{}\t{}\n",
            kind.label(),
            escape(&relative(&self.path, child))
        );
        let bytes = self.bytes + line.len();
        if bytes > self.limits.bytes {
            return Err(Stop::Output);
        }
        self.out
            .write_all(line.as_bytes())
            .map_err(|_| Stop::Write)?;
        self.bytes = bytes;
        Ok(())
    }

    fn gap(&mut self, kind: Kind, child: Option<&str>, reason: Reason) -> Result<(), Stop> {
        self.row(kind, child)?;
        self.report.gaps += 1;
        self.report.first.get_or_insert(reason);
        Ok(())
    }
}

/// The relative path of `child` in the folder at `path`, or of the folder
/// itself: `.` for the selected folder.
fn relative(path: &str, child: Option<&str>) -> String {
    match (path, child) {
        ("", None) => ".".into(),
        (path, None) => path.into(),
        ("", Some(child)) => child.into(),
        (path, Some(child)) => format!("{path}\\{child}"),
    }
}

/// One folder's current batch and the offset of its next record, if the
/// batch has one.
struct Cursor {
    batch: Box<Batch>,
    len: usize,
    at: Option<usize>,
}

impl Cursor {
    fn new() -> Self {
        Self {
            batch: Box::new(Batch([0; BATCH])),
            len: 0,
            at: None,
        }
    }

    /// The next record, from this batch or the next one `list` fills, or
    /// `None` at the end of the folder. `records` counts every record read
    /// in the pass, a malformed one included, as other folders are listed
    /// after it; once it reaches `limit`, one more record stops the pass
    /// before it is decoded, but the end may still be found.
    fn next(
        &mut self,
        list: impl FnOnce(&mut Batch) -> (NTSTATUS, usize),
        records: &mut usize,
        limit: usize,
    ) -> Result<Option<Record<'_>>, Stop> {
        let at = match self.at {
            Some(at) => at,
            None => {
                let (status, information) = list(&mut self.batch);
                let Some(len) = candidates::reply(status, information)? else {
                    return Ok(None);
                };
                self.len = len;
                0
            }
        };
        if *records == limit {
            return Err(Stop::Records);
        }
        *records += 1;
        let bytes = &self.batch.0[..self.len];
        let (record, rest) = candidates::record(&bytes[at..])?;
        self.at = rest.map(|rest| self.len - rest.len());
        Ok(Some(record))
    }
}

/// What happens to one record.
#[derive(Debug, PartialEq, Eq)]
enum Pick {
    /// A dot entry, or a valid file name not ending in `.exe`.
    Ignore,
    /// A name too long, not valid UTF-16 or failing the name checks.
    Invalid,
    Candidate(String),
    /// A linked or marked file whose name ends in `.exe`.
    MarkedFile(String),
    /// A linked or marked folder, whatever its name.
    MarkedFolder(String),
    /// A folder to enter, whatever its name.
    Folder(String),
}

fn classify(record: &Record<'_>) -> Pick {
    if matches!(record.name, b".\0" | b".\0.\0") {
        return Pick::Ignore;
    }
    let Some(name) = candidates::name(record.name) else {
        return Pick::Invalid;
    };
    let marked = record.attributes & MARKED != 0;
    if record.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        return if marked {
            Pick::MarkedFolder(name)
        } else {
            Pick::Folder(name)
        };
    }
    match (candidates::exe(&name), marked) {
        (false, _) => Pick::Ignore,
        (true, true) => Pick::MarkedFile(name),
        (true, false) => Pick::Candidate(name),
    }
}

/// Opens the folder `name` in `parent` to list it: first for its attributes
/// only, checked, then again through that handle, checked again as the
/// same file on volume `volume`. No other way in is tried.
fn enter(parent: BorrowedHandle<'_>, name: &str, volume: u32) -> Result<Directory, Reason> {
    let (probe, id) = probe(parent, name, volume)?;
    let directory = reopen(probe.as_handle(), id, volume)?;
    drop(probe);
    Ok(directory)
}

/// Opens `name` in `parent` for its attributes, and returns the handle and
/// file ID if it is a plain folder on the volume.
fn probe(
    parent: BorrowedHandle<'_>,
    name: &str,
    volume: u32,
) -> Result<(OwnedHandle, u64), Reason> {
    let probe = native::open(Some(parent), name, Open::SyncFolder)
        .map_err(|code| Reason::Folder(Stop::Open(code)))?;
    let id = verify(probe.as_handle(), volume, None)?;
    Ok((probe, id))
}

/// Opens the folder `probe` holds again, to list it. The empty name names
/// the probe's own file and is never taken from input. The listing handle
/// must pass the same checks and name the same file, `id`.
fn reopen(probe: BorrowedHandle<'_>, id: u64, volume: u32) -> Result<Directory, Reason> {
    let directory = Directory::open(probe, "").map_err(Reason::Reopen)?;
    verify(directory.handle(), volume, Some(id))?;
    Ok(directory)
}

/// Checks an open folder below the selected one: a plain, unmarked folder
/// on a local NTFS disk, on volume `volume`, with a usable file ID equal
/// to `id` if given. Returns the file ID.
fn verify(handle: BorrowedHandle<'_>, volume: u32, id: Option<u64>) -> Result<u64, Reason> {
    let identity = native::identity(handle).map_err(|_| Reason::Folder(Stop::Attributes))?;
    if !plain(identity.attributes) {
        return Err(Reason::Folder(Stop::NotFolder));
    }
    if !permissions::local_disk(handle) {
        return Err(Reason::Folder(Stop::NotLocal));
    }
    if !native::ntfs(handle) {
        return Err(Reason::Folder(Stop::FileSystem));
    }
    same(&identity, volume, id)
}

/// True for the attributes of a folder below the selected one that may be
/// entered: stricter than for the selected folder, as recalled on open, a
/// device or virtual are refused too.
fn plain(attributes: u32) -> bool {
    inspect::plain_folder(attributes) && attributes & MARKED == 0
}

/// The file ID of `identity`, if it is on volume `volume`, neither zero nor
/// all ones, and equal to `id` if given.
fn same(identity: &native::Identity, volume: u32, id: Option<u64>) -> Result<u64, Reason> {
    let usable = identity.volume == volume
        && identity.id != 0
        && identity.id != u64::MAX
        && id.is_none_or(|id| id == identity.id);
    usable.then_some(identity.id).ok_or(Reason::Identity)
}

/// Writes the summary line and returns the exit code, 1 if the summary
/// could not be written or flushed. A write failure keeps the first gap
/// already recorded.
fn finish(report: &Report, err: &mut impl Write) -> u8 {
    let (code, state) = match report.stop {
        Some(Stop::Write) => (1, "could not write the candidate tree"),
        Some(_) => (2, "incomplete candidate tree"),
        None if report.gaps > 0 => (2, "incomplete candidate tree"),
        None => (0, "candidate tree complete"),
    };
    let mut line = format!(
        "Stillwatch: {state}: {}, {}",
        count(report.candidates, "candidate"),
        count(report.gaps, "gap")
    );
    if let Some(reason) = report.first {
        line.push_str(", first gap: ");
        line.push_str(&describe(reason));
    }
    if let Some(stop) = report.stop.filter(|&stop| stop != Stop::Write) {
        line.push_str(", stopped: ");
        line.push_str(&candidates::describe(stop));
    }
    line.push_str(".\n");
    match err.write_all(line.as_bytes()).and_then(|()| err.flush()) {
        Ok(()) => code,
        Err(_) => 1,
    }
}

/// `n` and `noun`, plural unless `n` is 1.
fn count(n: u64, noun: &str) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{n} {noun}{s}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        candidates::tests::{
            Failing, Fixture, names, raw, replies, scope_of, set_attributes, utf16,
        },
        inspect::MAX_NAME_UNITS,
    };
    use std::{os::windows::fs::OpenOptionsExt, path::Path};
    use windows::Win32::{
        Foundation::{
            STATUS_ACCESS_DENIED, STATUS_NO_MORE_FILES, STATUS_OBJECT_NAME_NOT_FOUND,
            STATUS_SHARING_VIOLATION, STATUS_SUCCESS,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_HIDDEN,
            FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM,
            FILE_ATTRIBUTE_VIRTUAL,
        },
    };

    const PLAIN: u32 = FILE_ATTRIBUTE_ARCHIVE.0;
    const FOLDER: u32 = FILE_ATTRIBUTE_DIRECTORY.0;
    const NOT_FOUND: Reason = Reason::Folder(Stop::Open(STATUS_OBJECT_NAME_NOT_FOUND));

    fn pick(attributes: u32, name: &[u16]) -> Pick {
        let bytes: Vec<u8> = name.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        classify(&Record {
            attributes,
            name: &bytes,
        })
    }

    #[test]
    fn classifies_files_folders_marked_and_invalid_names() {
        let s = String::from;
        let system = FOLDER | FILE_ATTRIBUTE_HIDDEN.0 | FILE_ATTRIBUTE_SYSTEM.0;
        for (attributes, name, expected) in [
            (PLAIN, "a.exe", Pick::Candidate(s("a.exe"))),
            (PLAIN, "B.EXE", Pick::Candidate(s("B.EXE"))),
            (PLAIN, "=x.exe", Pick::Candidate(s("=x.exe"))),
            (PLAIN, "notes.txt", Pick::Ignore),
            (PLAIN | MARKED, "notes.txt", Pick::Ignore),
            (FOLDER, "sub", Pick::Folder(s("sub"))),
            (system, "$hidden", Pick::Folder(s("$hidden"))),
            // A folder named like a candidate is entered, never listed.
            (FOLDER, "d.exe", Pick::Folder(s("d.exe"))),
            (FOLDER, ".", Pick::Ignore),
            (FOLDER, "..", Pick::Ignore),
            // Exact dot names are ignored whatever their attributes.
            (PLAIN, ".", Pick::Ignore),
            (PLAIN, "...", Pick::Invalid),
            (FOLDER, "...", Pick::Invalid),
            (FOLDER, "a.", Pick::Invalid),
            (FOLDER, "a ", Pick::Invalid),
            (PLAIN, "a.exe.", Pick::Invalid),
            (PLAIN, "a:b.txt", Pick::Invalid),
            (PLAIN, "a\u{7}.exe", Pick::Invalid),
            (FOLDER, "a\\b", Pick::Invalid),
        ] {
            assert_eq!(pick(attributes, &utf16(name)), expected, "{name:?}");
        }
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
                Pick::MarkedFile(s("a.exe")),
                "{flag:?}"
            );
            assert_eq!(
                pick(FOLDER | flag.0, &utf16("d")),
                Pick::MarkedFolder(s("d")),
                "{flag:?}"
            );
        }
        let long = "x".repeat(MAX_NAME_UNITS);
        assert_eq!(pick(FOLDER, &utf16(&long)), Pick::Folder(long.clone()));
        assert_eq!(pick(FOLDER, &utf16(&(long + "x"))), Pick::Invalid);
        let mut units = utf16("a.exe");
        units.insert(1, 0xd800);
        assert_eq!(pick(PLAIN, &units), Pick::Invalid);
        assert_eq!(pick(FOLDER, &[0xdc00]), Pick::Invalid);
    }

    /// The records a cursor reads from `batches`, as attributes, until the
    /// end or a stop.
    fn read(batches: Vec<Vec<u8>>, limit: usize) -> (Vec<u32>, Result<(), Stop>, usize) {
        let mut next = replies(batches);
        let mut cursor = Cursor::new();
        let mut records = 0;
        let mut seen = Vec::new();
        loop {
            match cursor.next(&mut next, &mut records, limit) {
                Ok(Some(record)) => seen.push(record.attributes),
                Ok(None) => return (seen, Ok(()), records),
                Err(stop) => return (seen, Err(stop), records),
            }
        }
    }

    #[test]
    fn cursor_reads_batches_in_order_within_the_record_budget() {
        let first = names(&[(FOLDER, "."), (1, "a"), (2, "b")]);
        let second = names(&[(3, "c")]);
        let batches = || vec![first.clone(), second.clone()];
        assert_eq!(read(batches(), 10), (vec![FOLDER, 1, 2, 3], Ok(()), 4));
        // Exactly at the limit, the end can still be found.
        assert_eq!(read(batches(), 4), (vec![FOLDER, 1, 2, 3], Ok(()), 4));
        // One record more, in this batch or the next, is never decoded.
        assert_eq!(
            read(batches(), 3),
            (vec![FOLDER, 1, 2], Err(Stop::Records), 3)
        );
        assert_eq!(read(batches(), 2), (vec![FOLDER, 1], Err(Stop::Records), 2));
        let mut bad = second.clone();
        bad[64 - 4] = 3;
        assert_eq!(
            read(vec![first.clone(), bad.clone()], 3),
            (vec![FOLDER, 1, 2], Err(Stop::Records), 3)
        );
        // A malformed record stops this folder after the records before it,
        // and is charged, as the pass goes on to other folders.
        assert_eq!(
            read(vec![first.clone(), bad.clone()], 10),
            (vec![FOLDER, 1, 2], Err(Stop::Malformed), 4)
        );
        // One budget across folders: a malformed first record in one
        // leaves one record for the next.
        let mut records = 0;
        let mut broken = Cursor::new();
        let result = broken.next(replies(vec![bad]), &mut records, 2);
        assert_eq!(result.map(|_| ()), Err(Stop::Malformed));
        assert_eq!(records, 1);
        let mut next = replies(vec![first.clone()]);
        let mut cursor = Cursor::new();
        let record = cursor.next(&mut next, &mut records, 2);
        assert_eq!(record.map(|r| r.map(|r| r.attributes)), Ok(Some(FOLDER)));
        let result = cursor.next(&mut next, &mut records, 2);
        assert_eq!(result.map(|_| ()), Err(Stop::Records));
        assert_eq!(records, 2);
        // Bad replies and listing failures stop the folder.
        let mut cursor = Cursor::new();
        let mut records = 0;
        for (reply, stop) in [
            ((STATUS_SUCCESS, 0), Stop::Reply),
            ((STATUS_SUCCESS, BATCH + 1), Stop::Reply),
            (
                (STATUS_ACCESS_DENIED, 64),
                Stop::Listing(STATUS_ACCESS_DENIED),
            ),
        ] {
            let result = cursor.next(|_| reply, &mut records, 10).map(|_| ());
            assert_eq!(result, Err(stop));
        }
        let end = cursor.next(|_| (STATUS_NO_MORE_FILES, 0), &mut records, 10);
        assert!(matches!(end, Ok(None)));
        assert_eq!(records, 0);
        assert_eq!(raw(PLAIN, &utf16("a"), 0).len(), 66);
    }

    #[test]
    fn identity_must_match_volume_and_file() {
        let identity = |volume, id| native::Identity {
            attributes: FOLDER,
            volume,
            id,
        };
        assert_eq!(same(&identity(7, 42), 7, None), Ok(42));
        assert_eq!(same(&identity(7, 42), 7, Some(42)), Ok(42));
        for (found, id) in [
            (identity(8, 42), None),
            (identity(7, 0), None),
            (identity(7, u64::MAX), None),
            (identity(7, 43), Some(42)),
            (identity(8, 42), Some(42)),
            (identity(7, 0), Some(0)),
        ] {
            assert_eq!(same(&found, 7, id), Err(Reason::Identity), "{found:?}");
        }
        // Below the selected folder, every marker refuses a folder.
        assert!(plain(
            FOLDER | FILE_ATTRIBUTE_HIDDEN.0 | FILE_ATTRIBUTE_SYSTEM.0
        ));
        assert!(!plain(PLAIN));
        for flag in [
            FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_ATTRIBUTE_OFFLINE,
            FILE_ATTRIBUTE_RECALL_ON_OPEN,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_DEVICE,
            FILE_ATTRIBUTE_VIRTUAL,
        ] {
            assert!(!plain(FOLDER | flag.0), "{flag:?}");
        }
    }

    #[test]
    fn bounds_hold_by_construction() {
        // At most 1 MiB of batches is live at once.
        assert_eq!(DEPTH * BATCH, 1 << 20);
        // The longest relative path: 31 folders below the selected one and
        // a file in the deepest, each name at most 255 units.
        let longest = vec!["n".repeat(MAX_NAME_UNITS); DEPTH].join("\\");
        assert_eq!(longest.encode_utf16().count(), 8191);
        // Escaping takes at most 10 bytes per character, so one row stays
        // far below the output budget.
        let row = format!("{ROOT}\tskipped_folder\t{}\n", "\\u{10ffff}".repeat(8191));
        assert!(row.len() < LIMITS.bytes / 64);
    }

    #[test]
    fn relative_paths_never_hold_the_folder_itself() {
        assert_eq!(relative("", None), ".");
        assert_eq!(relative("", Some("a.exe")), "a.exe");
        assert_eq!(relative("a\\b", None), "a\\b");
        assert_eq!(relative("a\\b", Some("c.exe")), "a\\b\\c.exe");
    }

    fn summary(report: Report) -> (u8, String) {
        let mut err = Vec::new();
        let code = finish(&report, &mut err);
        (code, String::from_utf8(err).unwrap())
    }

    #[test]
    fn summaries_hold_counts_and_reasons_only() {
        let report = |candidates, gaps, first, stop| Report {
            candidates,
            gaps,
            first,
            stop,
        };
        assert_eq!(
            summary(report(0, 0, None, None)),
            (
                0,
                "Stillwatch: candidate tree complete: 0 candidates, 0 gaps.\n".into()
            )
        );
        assert_eq!(
            summary(report(3, 2, Some(NOT_FOUND), None)),
            (
                2,
                "Stillwatch: incomplete candidate tree: 3 candidates, 2 gaps, first gap: folder \
                 open failed (status 0xC0000034, not found).\n"
                    .into()
            )
        );
        assert_eq!(
            summary(report(5, 1, Some(Reason::Depth), Some(Stop::Records))),
            (
                2,
                "Stillwatch: incomplete candidate tree: 5 candidates, 1 gap, first gap: folder \
                 depth limit reached, stopped: record limit reached.\n"
                    .into()
            )
        );
        assert_eq!(
            summary(report(1, 0, None, None)),
            (
                0,
                "Stillwatch: candidate tree complete: 1 candidate, 0 gaps.\n".into()
            )
        );
        assert_eq!(
            summary(report(5, 0, None, Some(Stop::Output))),
            (
                2,
                "Stillwatch: incomplete candidate tree: 5 candidates, 0 gaps, stopped: output \
                 limit reached.\n"
                    .into()
            )
        );
        // A write failure keeps the first gap and its own wording.
        assert_eq!(
            summary(report(1, 1, Some(Reason::Marked), Some(Stop::Write))),
            (
                1,
                "Stillwatch: could not write the candidate tree: 1 candidate, 1 gap, first gap: \
                 linked or marked entry.\n"
                    .into()
            )
        );
        assert_eq!(
            summary(report(2, 0, None, Some(Stop::Write))),
            (
                1,
                "Stillwatch: could not write the candidate tree: 2 candidates, 0 gaps.\n".into()
            )
        );
        for reason in [
            Reason::Name,
            Reason::Marked,
            Reason::Identity,
            Reason::Reopen(STATUS_ACCESS_DENIED),
            Reason::Folder(Stop::Malformed),
        ] {
            let (code, line) = summary(report(0, 1, Some(reason), None));
            assert_eq!(code, 2);
            assert!(line.is_ascii() && line.ends_with(".\n"), "{line}");
        }
        assert!(NOTICE.is_ascii() && NOTICE.ends_with(".\n"));
        assert_eq!(HEADER, "root_number\tkind\trelative_path\n");
        // A summary that cannot be written exits with 1.
        let mut err = Failing::new(10, false);
        assert_eq!(finish(&Report::default(), &mut err), 1);
    }

    /// The rows of a pass from `scope` with `limits`, the header checked
    /// and removed.
    fn walked(scope: &Scope, limits: &Limits) -> (Vec<String>, Report) {
        let mut out = Vec::new();
        let _exposed = Exposure::new().unwrap();
        let report = tree(scope, &mut out, limits);
        let out = String::from_utf8(out).unwrap();
        assert!(out.is_ascii());
        let rest = out.strip_prefix(HEADER).expect("header first");
        (rest.lines().map(Into::into).collect(), report)
    }

    fn sorted(mut rows: Vec<String>) -> Vec<String> {
        rows.sort_unstable();
        rows
    }

    fn rows(expected: &[(&str, &str)]) -> Vec<String> {
        sorted(
            expected
                .iter()
                .map(|(kind, path)| format!("1\t{kind}\t{path}"))
                .collect(),
        )
    }

    fn mkdir(path: &Path) {
        std::fs::create_dir_all(path).unwrap();
    }

    fn touch(path: &Path) {
        std::fs::write(path, b"").unwrap();
    }

    /// `path` as a verbatim name, so names Win32 would trim can be made.
    fn verbatim(path: &Path) -> String {
        format!("\\\\?\\{}", path.to_str().unwrap())
    }

    /// Expects the temp folder on a local NTFS disk.
    #[test]
    fn walks_a_local_tree_by_relative_path_without_opening_files() {
        let dir = Fixture::new("tree");
        for folder in ["a\\b\\c", "=f", "\u{e9}", "d.exe", "empty", "marked"] {
            mkdir(&dir.path(folder));
        }
        for file in [
            "top.exe",
            "notes.txt",
            "a\\one.EXE",
            "a\\b\\two.exe",
            "a\\b\\c\\three.exe",
            "=f\\-x.exe",
            "\u{e9}\\\u{540d}.exe",
            "d.exe\\inner.exe",
            "marked\\hidden.exe",
            "off.exe",
        ] {
            touch(&dir.path(file));
        }
        std::fs::hard_link(dir.path("top.exe"), dir.path("a\\link.exe")).unwrap();
        set_attributes(&dir.path("off.exe"), FILE_ATTRIBUTE_OFFLINE.0);
        set_attributes(&dir.path("marked"), FOLDER | FILE_ATTRIBUTE_OFFLINE.0);
        // A name Win32 would trim is reported by its folder only.
        touch(Path::new(&verbatim(&dir.path("a\\b\\secret.exe."))));
        // A file held with no sharing is still listed by name only.
        let _locked = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(dir.path("a\\one.EXE"))
            .unwrap();
        let (out, report) = walked(&dir.scope(), &LIMITS);
        assert_eq!(
            sorted(out.clone()),
            rows(&[
                ("candidate", "top.exe"),
                ("candidate", "a\\\\one.EXE"),
                ("candidate", "a\\\\link.exe"),
                ("candidate", "a\\\\b\\\\two.exe"),
                ("candidate", "a\\\\b\\\\c\\\\three.exe"),
                ("candidate", "\\u{3d}f\\\\-x.exe"),
                ("candidate", "\\u{e9}\\\\\\u{540d}.exe"),
                ("candidate", "d.exe\\\\inner.exe"),
                ("skipped_file", "off.exe"),
                ("skipped_folder", "marked"),
                ("invalid_entry", "a\\\\b"),
            ])
        );
        assert!(out.iter().all(|row| !row.contains("secret")));
        assert_eq!(
            report,
            Report {
                candidates: 8,
                gaps: 3,
                first: report.first,
                stop: None
            }
        );
        // Depth first, in listing order: a folder's rows come where it is
        // listed, before its later siblings.
        let at = |row: &str| out.iter().position(|r| r == row).unwrap();
        let order = [
            "1\tcandidate\ta\\\\b\\\\c\\\\three.exe",
            "1\tinvalid_entry\ta\\\\b",
            "1\tcandidate\ta\\\\b\\\\two.exe",
            "1\tcandidate\ta\\\\link.exe",
            "1\tcandidate\ta\\\\one.EXE",
        ];
        assert!(order.windows(2).all(|pair| at(pair[0]) < at(pair[1])));
        // Through run, with the notice and summary.
        let (mut stdout, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&dir.scope(), &mut stdout, &mut err), 2);
        let err = String::from_utf8(err).unwrap();
        assert_eq!(err.strip_prefix(NOTICE).unwrap().lines().count(), 1);
        assert!(err.contains(": 8 candidates, 3 gaps, first gap: "), "{err}");
        assert!(!err.contains("secret") && !err.contains("three"));
    }

    #[test]
    fn complete_trees_exit_with_0() {
        let dir = Fixture::new("tree-complete");
        mkdir(&dir.path("sub"));
        touch(&dir.path("sub\\a.exe"));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(pass(&dir.scope(), &mut out, &mut err), 0);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{HEADER}1\tcandidate\tsub\\\\a.exe\n")
        );
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "Stillwatch: candidate tree complete: 1 candidate, 0 gaps.\n"
        );
    }

    #[test]
    fn refused_selected_folders_are_one_gap_after_the_header() {
        let dir = Fixture::new("tree-refused");
        touch(&dir.path("file.exe"));
        for (path, reason) in [
            (dir.path("missing"), NOT_FOUND),
            (dir.path("file.exe"), Reason::Folder(Stop::NotFolder)),
        ] {
            let (out, report) = walked(&scope_of(&path), &LIMITS);
            assert_eq!(out, ["1\tskipped_folder\t."], "{path:?}");
            assert_eq!(
                report,
                Report {
                    candidates: 0,
                    gaps: 1,
                    first: Some(reason),
                    stop: None
                }
            );
        }
    }

    /// Opens `folder` for listing as the walk does for its selected folder.
    fn root(folder: &Path) -> (Directory, u32) {
        let directory = candidates::open(&scope_of(folder), inspect::dos_device).unwrap();
        let volume = native::identity(directory.handle()).unwrap().volume;
        (directory, volume)
    }

    /// The names a folder lists, dots excluded.
    fn listing(directory: &Directory) -> Vec<String> {
        let mut cursor = Cursor::new();
        let mut records = 0;
        let mut names = Vec::new();
        while let Some(record) = cursor
            .next(|batch| directory.list(batch), &mut records, usize::MAX)
            .unwrap()
        {
            if let Pick::Candidate(name) | Pick::Folder(name) = classify(&record) {
                names.push(name);
            }
        }
        names
    }

    #[test]
    fn children_are_checked_where_they_are_opened() {
        let dir = Fixture::new("tree-substitute");
        let _exposed = Exposure::new().unwrap();
        let (parent, volume) = root(&dir.0);
        let parent = parent.handle();
        // A folder replaced by a file after the listing is refused before
        // anything asks to list or read it.
        mkdir(&dir.path("swap"));
        std::fs::remove_dir(dir.path("swap")).unwrap();
        touch(&dir.path("swap"));
        assert_eq!(
            enter(parent, "swap", volume).err(),
            Some(Reason::Folder(Stop::NotFolder))
        );
        // A vanished folder is a gap.
        assert_eq!(enter(parent, "gone", volume).err(), Some(NOT_FOUND));
        // A marked folder is refused even if it was plain when listed.
        mkdir(&dir.path("late"));
        set_attributes(&dir.path("late"), FOLDER | FILE_ATTRIBUTE_OFFLINE.0);
        assert_eq!(
            enter(parent, "late", volume).err(),
            Some(Reason::Folder(Stop::NotFolder))
        );
        // A plain folder in place when probed is the live tree, checked anew.
        mkdir(&dir.path("new"));
        touch(&dir.path("new\\a.exe"));
        let directory = enter(parent, "new", volume).unwrap();
        assert_eq!(listing(&directory), ["a.exe"]);
        // The wrong volume is refused.
        assert_eq!(
            enter(parent, "new", volume.wrapping_add(1)).err(),
            Some(Reason::Identity)
        );
    }

    #[test]
    fn the_listing_handle_names_the_folder_that_was_checked() {
        let dir = Fixture::new("tree-reopen");
        let _exposed = Exposure::new().unwrap();
        let (parent, volume) = root(&dir.0);
        for replacement in ["folder", "file"] {
            mkdir(&dir.path("probe"));
            touch(&dir.path("probe\\original.exe"));
            let (held, id) = probe(parent.handle(), "probe", volume).unwrap();
            // Renamed after the check, its name taken by something else.
            std::fs::rename(dir.path("probe"), dir.path("moved")).unwrap();
            if replacement == "folder" {
                mkdir(&dir.path("probe"));
                touch(&dir.path("probe\\other.exe"));
            } else {
                touch(&dir.path("probe"));
            }
            let directory = reopen(held.as_handle(), id, volume).unwrap();
            assert_eq!(listing(&directory), ["original.exe"], "{replacement}");
            // A different expected file is refused.
            assert_eq!(
                reopen(held.as_handle(), id ^ 1, volume).err(),
                Some(Reason::Identity)
            );
            drop((directory, held));
            std::fs::remove_dir_all(dir.path("moved")).unwrap();
            let _ = std::fs::remove_dir_all(dir.path("probe"));
            let _ = std::fs::remove_file(dir.path("probe"));
        }
    }

    #[test]
    fn a_rejected_reopen_is_a_gap() {
        let dir = Fixture::new("tree-rejected");
        let _exposed = Exposure::new().unwrap();
        let (parent, volume) = root(&dir.0);
        mkdir(&dir.path("held"));
        let (held, id) = probe(parent.handle(), "held", volume).unwrap();
        // Then held by another opener that shares nothing: the probe asks
        // for attributes only, so does not prevent it, but listing access
        // is refused. No other way to list the folder is tried.
        let _locked = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS, to open a folder.
            .open(dir.path("held"))
            .unwrap();
        let rejected = reopen(held.as_handle(), id, volume).err();
        assert_eq!(rejected, Some(Reason::Reopen(STATUS_SHARING_VIOLATION)));
        assert_eq!(
            enter(parent.handle(), "held", volume).err(),
            Some(Reason::Reopen(STATUS_SHARING_VIOLATION))
        );
    }

    #[test]
    fn failed_folders_are_gaps_and_their_siblings_still_listed() {
        let dir = Fixture::new("tree-siblings");
        // Enough long names for several batches, with folders among them.
        let pad = "p".repeat(100);
        for n in 0..300 {
            touch(&dir.path(&format!("f{n:03}{pad}.exe")));
        }
        for folder in ["f100", "f200", "f250"] {
            mkdir(&dir.path(folder));
            touch(&dir.path(&format!("{folder}\\in.exe")));
        }
        // A folder held with no sharing cannot be listed.
        let _held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS, to open a folder.
            .open(dir.path("f200"))
            .unwrap();
        let (out, report) = walked(&dir.scope(), &LIMITS);
        let mut expected: Vec<String> = (0..300)
            .map(|n| format!("1\tcandidate\tf{n:03}{pad}.exe"))
            .collect();
        expected.extend([
            "1\tcandidate\tf100\\\\in.exe".into(),
            "1\tskipped_folder\tf200".into(),
            "1\tcandidate\tf250\\\\in.exe".into(),
        ]);
        assert_eq!(sorted(out.clone()), sorted(expected));
        // Each folder's rows come where it is listed, and its later
        // siblings follow, across batches.
        let at = |row: &str| out.iter().position(|r| r == row).unwrap();
        for (before, folder) in [
            ("f099", "1\tcandidate\tf100\\\\in.exe"),
            ("f199", "1\tskipped_folder\tf200"),
            ("f249", "1\tcandidate\tf250\\\\in.exe"),
        ] {
            assert_eq!(
                at(&format!("1\tcandidate\t{before}{pad}.exe")) + 1,
                at(folder)
            );
        }
        assert_eq!(report.candidates, 302);
        assert_eq!(report.gaps, 1);
        // The attribute probe opens; the listing access is refused.
        assert_eq!(report.first, Some(Reason::Reopen(STATUS_SHARING_VIOLATION)));
    }

    #[test]
    fn folders_past_the_depth_limit_are_gaps() {
        let dir = Fixture::new("tree-deep");
        // 32 folders below the selected one, a candidate in each.
        let mut path = dir.0.clone();
        let mut relative = String::new();
        let mut expected = vec![("candidate".to_string(), "a.exe".to_string())];
        touch(&path.join("a.exe"));
        for level in 1..=DEPTH {
            path.push("d");
            relative.push_str(if level == 1 { "d" } else { "\\\\d" });
            mkdir(&path);
            touch(&path.join("a.exe"));
            if level < DEPTH {
                expected.push(("candidate".into(), format!("{relative}\\\\a.exe")));
            } else {
                expected.push(("skipped_folder".into(), relative.clone()));
            }
        }
        let (out, report) = walked(&dir.scope(), &LIMITS);
        let expected: Vec<(&str, &str)> = expected
            .iter()
            .map(|(kind, path)| (kind.as_str(), path.as_str()))
            .collect();
        assert_eq!(sorted(out), rows(&expected));
        assert_eq!(report.candidates, DEPTH as u64);
        assert_eq!(report.first, Some(Reason::Depth));
        assert_eq!(report.stop, None);
    }

    #[test]
    fn a_selected_folder_at_the_path_limit_still_lists_below_it() {
        let dir = Fixture::new("tree-long");
        let base = dir.scope().names.len();
        let mut path = dir.0.clone();
        for _ in base..64 {
            path.push("n");
        }
        mkdir(&path.join("sub"));
        touch(&path.join("a.exe"));
        touch(&path.join("sub\\b.exe"));
        let scope = scope_of(&path);
        assert_eq!(scope.names.len(), 64);
        let (out, report) = walked(&scope, &LIMITS);
        assert_eq!(
            sorted(out),
            rows(&[("candidate", "a.exe"), ("candidate", "sub\\\\b.exe")])
        );
        assert_eq!(report.stop, None);
    }

    #[test]
    fn global_limits_stop_without_inventing_gaps() {
        let dir = Fixture::new("tree-limits");
        mkdir(&dir.path("a"));
        touch(&dir.path("a\\x.exe"));
        touch(&dir.path("b.exe"));
        // Records: the selected folder's ., .., a and b.exe, then a's .,
        // .. and x.exe.
        let limits = |records, bytes| Limits { records, bytes };
        let all = [
            "1\tcandidate\ta\\\\x.exe".to_string(),
            "1\tcandidate\tb.exe".into(),
        ];
        let (out, report) = walked(&dir.scope(), &limits(7, 1 << 20));
        assert_eq!(out, all);
        assert_eq!(report.stop, None);
        let (out, report) = walked(&dir.scope(), &limits(6, 1 << 20));
        assert_eq!(out, all[..1]);
        assert_eq!(report.stop, Some(Stop::Records));
        // Stopped as it enters a folder, which is not reported as a gap.
        let (out, report) = walked(&dir.scope(), &limits(3, 1 << 20));
        assert!(out.is_empty());
        assert_eq!(report.stop, Some(Stop::Records));
        assert_eq!(report.gaps, 0);
        // Output: each row counts its ordinal, tabs and line break.
        let bytes = all.iter().map(|row| row.len() + 1).sum::<usize>();
        let (out, report) = walked(&dir.scope(), &limits(100, bytes));
        assert_eq!((out, report.stop), (all.to_vec(), None));
        let (out, report) = walked(&dir.scope(), &limits(100, bytes - 1));
        assert_eq!(out, all[..1]);
        assert_eq!(report.stop, Some(Stop::Output));
        assert_eq!(report.candidates, 1);
    }

    #[test]
    fn output_failures_take_precedence_and_end_the_pass() {
        let dir = Fixture::new("tree-output");
        mkdir(&dir.path("a"));
        touch(&dir.path("a\\x.exe"));
        touch(&dir.path("b.exe"));
        let _exposed = Exposure::new().unwrap();
        for (room, flush_fails, candidates) in [
            (0, false, 0),
            (HEADER.len(), false, 0),
            (HEADER.len() + "1\tcandidate\ta\\\\x.exe\n".len(), false, 1),
            (1000, true, 2),
        ] {
            let mut out = Failing::new(room, flush_fails);
            let report = tree(&dir.scope(), &mut out, &LIMITS);
            assert_eq!(report.stop, Some(Stop::Write), "{room}");
            assert_eq!(report.candidates, candidates, "{room}");
            assert_eq!(finish(&report, &mut Vec::new()), 1);
        }
        // Over a refused folder too.
        let mut out = Failing::new(HEADER.len(), false);
        let report = tree(&scope_of(&dir.path("missing")), &mut out, &LIMITS);
        assert_eq!(report.stop, Some(Stop::Write));
        assert_eq!(report.gaps, 0);
        // A gap already written is kept in the summary of a failed flush.
        let mut out = Failing::new(1000, true);
        let report = tree(&scope_of(&dir.path("missing")), &mut out, &LIMITS);
        assert_eq!((report.gaps, report.first), (1, Some(NOT_FOUND)));
        assert_eq!(
            summary(report),
            (
                1,
                "Stillwatch: could not write the candidate tree: 0 candidates, 1 gap, first \
                 gap: folder open failed (status 0xC0000034, not found).\n"
                    .into()
            )
        );
        // A failed notice, or a failed flush of it, stops before anything
        // is opened or written.
        for mut err in [
            Failing::new(10, false),
            Failing::new(NOTICE.len() + 1000, true),
        ] {
            let mut stdout = Vec::new();
            assert_eq!(run(&dir.scope(), &mut stdout, &mut err), 1);
            assert!(stdout.is_empty());
        }
    }
}

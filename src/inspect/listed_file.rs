//! Test-only reader of one previously listed `.exe` entry in a held folder.
//!
//! Given a folder opened by `candidates::open` and a record observed in its
//! listing earlier (exact name, attributes and 64-bit file ID), it opens the
//! one checked name relative to that folder for attributes only, checks the
//! object against the record, reopens that same object for data through
//! the held probe and reads it from that one handle. Headers are screened
//! first; only program-like headers have their version details read. A
//! shared allowance bounds attempts and requested bytes across entries.
//!
//! Matching IDs attribute what was read to the earlier record; they prove
//! neither that the name still holds that object, nor which hard link was
//! listed, nor that the bytes are those present when it was listed. Equal
//! stamps cannot certify unchanged content. Filters and storage providers
//! can act before any local check here. Nothing is retried by name, by ID
//! alone or through an absolute path.
//!
//! Exercised only on generated files; no command or release build uses it.
//! Removal: at the next #12 consumer decision, or before closing #12 if
//! sooner, if a safe consumer is declined or abandoned, the producer cannot
//! supply trustworthy matching IDs, or locality rules a consumer out,
//! propose removing this module and its now-unused helpers, subject to
//! owner approval.

use super::{Stamp, plain_folder, valid_name};
use crate::{
    candidates::{self, MARKED},
    native::{self, Directory, Exposure, Open},
    pe::{
        self,
        classifier::{self, HeaderKind},
    },
    permissions,
};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    os::windows::io::{AsHandle, BorrowedHandle},
};
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;

/// A record observed earlier in the held folder's listing.
#[derive(Clone, Copy, Debug)]
struct Entry<'a> {
    /// The exact name as listed, never case-folded or trimmed.
    name: &'a str,
    attributes: u32,
    /// The 64-bit file ID from the same directory record.
    id: u64,
}

/// What may still be spent, shared by every entry it is passed with.
#[derive(Debug, PartialEq, Eq)]
struct Allowance {
    attempts: u32,
    /// Bytes that reads may still request.
    bytes: u64,
    /// Set once a read was refused; nothing more is attempted.
    blocked: bool,
}

impl Allowance {
    fn new(attempts: u32, bytes: u64) -> Self {
        Self {
            attempts,
            bytes,
            blocked: false,
        }
    }
}

/// Embedded version details of program-like headers.
#[derive(Debug, PartialEq, Eq)]
enum Details {
    /// Not program-like, so not read.
    NotRequested,
    /// Version data was malformed, unsupported or over a parser's budget.
    Incomplete,
    /// Untrusted embedded claims, all `None` without a version resource.
    Complete(pe::Version),
}

/// Why an entry yielded no assessment. None of them removes the listed name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    /// The record alone rules the entry out; no attempt is charged.
    Ineligible,
    /// The allowance cannot cover another attempt or read.
    Limit,
    /// An open, query or read failed.
    Unavailable,
    /// The folder or the held object failed a check: marked, a folder, an
    /// unusable folder ID, or not confirmed on a local NTFS disk, including
    /// when either yes-or-no query of locality or file system fails.
    Refused,
    /// The held object has another volume or ID than expected, or its stamp
    /// changed while it was read.
    Mismatch,
}

type Step<T> = Result<T, Failure>;

/// The held object a record must still name.
#[derive(Clone, Copy)]
struct Expected {
    volume: u32,
    id: u64,
}

/// True for attributes of a file that may be read: not a folder and no
/// `MARKED` attribute.
fn unmarked_file(attributes: u32) -> bool {
    attributes & (MARKED | FILE_ATTRIBUTE_DIRECTORY.0) == 0
}

/// Zero and all ones do not identify one object.
fn usable(id: u64) -> bool {
    id != 0 && id != u64::MAX
}

fn eligible(entry: &Entry<'_>) -> bool {
    valid_name(entry.name)
        && candidates::exe(entry.name)
        && unmarked_file(entry.attributes)
        && usable(entry.id)
}

/// Inspects `entry` in `parent`, charging `allowance`, and returns what the
/// held object's headers resemble, read from one handle with equal stamps
/// before and after. The borrowed `Exposure` keeps cloud placeholders
/// exposed on this thread throughout; the caller must also have checked the
/// folder's ancestors when opening it.
fn inspect(
    _exposed: &Exposure,
    parent: &Directory,
    entry: &Entry<'_>,
    allowance: &mut Allowance,
) -> Step<(HeaderKind, Details)> {
    if !eligible(entry) {
        return Err(Failure::Ineligible);
    }
    if allowance.blocked || allowance.attempts == 0 || allowance.bytes == 0 {
        return Err(Failure::Limit);
    }
    allowance.attempts -= 1;
    let expected = Expected {
        volume: folder(parent.handle())?,
        id: entry.id,
    };
    let held = probe(parent, entry.name, expected)?;
    let mut file = reopen(held, expected)?;
    examine(&mut file, expected, allowance)
}

/// Checks the held folder, unmarked and with a usable ID on a local NTFS
/// disk, and returns its volume serial number.
fn folder(handle: BorrowedHandle<'_>) -> Step<u32> {
    let found = native::identity(handle).map_err(|_| Failure::Unavailable)?;
    if !plain_folder(found.attributes)
        || found.attributes & MARKED != 0
        || !usable(found.id)
        || !permissions::local_disk(handle)
        || !native::ntfs(handle)
    {
        return Err(Failure::Refused);
    }
    Ok(found.volume)
}

/// Accepts a held, unmarked file on a local NTFS disk with the expected
/// volume and ID.
fn verify(handle: BorrowedHandle<'_>, expected: Expected) -> Step<()> {
    let found = native::identity(handle).map_err(|_| Failure::Unavailable)?;
    if !unmarked_file(found.attributes) {
        return Err(Failure::Refused);
    }
    if (found.volume, found.id) != (expected.volume, expected.id) {
        return Err(Failure::Mismatch);
    }
    if !permissions::local_disk(handle) || !native::ntfs(handle) {
        return Err(Failure::Refused);
    }
    Ok(())
}

/// Opens `name` in `parent` for attributes only and checks it, so a stale
/// record is refused before any data access is requested.
fn probe(parent: &Directory, name: &str, expected: Expected) -> Step<File> {
    let held =
        native::open(Some(parent.handle()), name, Open::Probe).map_err(|_| Failure::Unavailable)?;
    verify(held.as_handle(), expected)?;
    Ok(held.into())
}

/// Reopens the held probe's own object for data through an internal empty
/// name, then closes the probe. A failure is final: nothing is reopened by
/// name. Data opens share read and delete access, never write.
fn reopen(held: File, expected: Expected) -> Step<File> {
    let data =
        native::open(Some(held.as_handle()), "", Open::Data).map_err(|_| Failure::Unavailable)?;
    verify(data.as_handle(), expected)?;
    Ok(data.into())
}

/// Reads the held data file between two stamps. On a refused or failed read
/// the file is dropped with no final check, since no result survives.
fn examine(
    file: &mut File,
    expected: Expected,
    allowance: &mut Allowance,
) -> Step<(HeaderKind, Details)> {
    let before = Stamp::read(file).map_err(|_| Failure::Unavailable)?;
    let read = assess(&mut *file, before.size, allowance)?;
    finish(file, expected, before, read)
}

/// Returns what was read only if the held file's stamp still equals
/// `before` and the file then passes a final check.
fn finish(
    file: &File,
    expected: Expected,
    before: Stamp,
    read: (HeaderKind, Details),
) -> Step<(HeaderKind, Details)> {
    let after = Stamp::read(file).map_err(|_| Failure::Unavailable)?;
    if after != before {
        return Err(Failure::Mismatch);
    }
    verify(file.as_handle(), expected)?;
    Ok(read)
}

/// Screens the headers of `reader`, of recorded length `len`, then reads
/// version details only of program-like ones, all through one meter.
///
/// The parsers' own caps bound one attempt to 36 seeks (four header
/// regions, then at most 32 version regions) and 128 read calls.
fn assess(
    reader: impl Read + Seek,
    len: u64,
    allowance: &mut Allowance,
) -> Step<(HeaderKind, Details)> {
    let mut meter = Meter { reader, allowance };
    let kind = classifier::classify(&mut meter, len);
    // The latch is checked before any result, success included, is used.
    if meter.allowance.blocked {
        return Err(Failure::Limit);
    }
    let kind = kind.map_err(|_| Failure::Unavailable)?;
    if kind != HeaderKind::ProgramLike {
        return Ok((kind, Details::NotRequested));
    }
    let image = pe::read(&mut meter, len);
    if meter.allowance.blocked {
        return Err(Failure::Limit);
    }
    // The machine field is read again but not reported.
    let details = match image.map_err(|_| Failure::Unavailable)?.version {
        Some(version) => Details::Complete(version),
        None => Details::Incomplete,
    };
    Ok((kind, details))
}

/// An unbuffered reader that charges each read's whole buffer to the
/// allowance before forwarding it, whatever it returns. A buffer larger
/// than what is left is never forwarded: the allowance is emptied and
/// latched, and the read fails with a non-interrupted error.
struct Meter<'a, R> {
    reader: R,
    allowance: &'a mut Allowance,
}

impl<R: Read> Read for Meter<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let wanted = buf.len() as u64;
        if self.allowance.blocked || wanted > self.allowance.bytes {
            self.allowance.bytes = 0;
            self.allowance.blocked = true;
            return Err(io::Error::other("read allowance spent"));
        }
        self.allowance.bytes -= wanted;
        self.reader.read(buf)
    }
}

impl<R: Seek> Seek for Meter<'_, R> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.reader.seek(to)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        candidates::tests::{Fixture, set_attributes},
        inspect::dos_device,
        pe::{le32, listed_fixture},
    };
    use std::{io::Cursor, path::Path};
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_OFFLINE,
    };

    const ARCHIVE: u32 = FILE_ATTRIBUTE_ARCHIVE.0;
    const AMPLE: u64 = 1 << 20;
    /// Bytes the header screen requests of `listed_fixture` and its variants.
    const HEADER: u64 = 64 + 24 + 232 + 40;
    /// Bytes the version reader requests before any resource.
    const PRELUDE: u64 = 64 + 24 + 240;

    /// A generated folder held as `candidates::open` holds it, with
    /// placeholders exposed for its whole lifetime.
    struct Held {
        directory: Directory,
        exposed: Exposure,
        fixture: Fixture,
    }

    impl Held {
        fn new(label: &str) -> Self {
            let fixture = Fixture::new(&format!("listed-{label}"));
            let exposed = Exposure::new().unwrap();
            let directory = candidates::open(&fixture.scope(), dos_device).unwrap();
            Self {
                directory,
                exposed,
                fixture,
            }
        }

        fn path(&self, name: &str) -> std::path::PathBuf {
            self.fixture.path(name)
        }

        fn inspect(
            &self,
            entry: &Entry<'_>,
            allowance: &mut Allowance,
        ) -> Step<(HeaderKind, Details)> {
            inspect(&self.exposed, &self.directory, entry, allowance)
        }

        fn volume(&self) -> u32 {
            folder(self.directory.handle()).unwrap()
        }
    }

    /// The file ID read through an ordinary handle, closed at once. Stands
    /// in for the ID of an earlier directory record in tests only.
    fn id_of(path: &Path) -> u64 {
        let file = File::open(path).unwrap();
        native::identity(file.as_handle()).unwrap().id
    }

    fn entry(name: &str, id: u64) -> Entry<'_> {
        Entry {
            name,
            attributes: ARCHIVE,
            id,
        }
    }

    fn pe_at(bytes: &[u8]) -> usize {
        le32(bytes, 0x3c).unwrap() as usize
    }

    fn with_flags(flags: u16) -> Vec<u8> {
        let mut b = listed_fixture();
        let at = pe_at(&b) + 22;
        b[at..at + 2].copy_from_slice(&flags.to_le_bytes());
        b
    }

    /// The fixture with its resource directory RVA and size replaced.
    fn with_resources(rva: u32, size: u32) -> Vec<u8> {
        let mut b = listed_fixture();
        let at = pe_at(&b) + 24 + 112 + 16;
        b[at..at + 4].copy_from_slice(&rva.to_le_bytes());
        b[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
        b
    }

    fn versioned() -> Details {
        Details::Complete(pe::Version {
            product: Some("Contoso Tool".into()),
            company: Some("Contoso".into()),
            product_version: Some("1.2".into()),
            file_version: Some("1.2.3.4 (release)".into()),
            fixed: Some(pe::FixedVersions {
                file: [1, 2, 3, 4],
                product: [5, 6, 7, 8],
            }),
        })
    }

    fn program(details: Details) -> Step<(HeaderKind, Details)> {
        Ok((HeaderKind::ProgramLike, details))
    }

    fn header_only(kind: HeaderKind) -> Step<(HeaderKind, Details)> {
        Ok((kind, Details::NotRequested))
    }

    /// Bytes a full assessment of the fixture requests.
    fn full_cost() -> u64 {
        let bytes = listed_fixture();
        let mut allowance = Allowance::new(1, AMPLE);
        assess(Cursor::new(&bytes), bytes.len() as u64, &mut allowance).unwrap();
        AMPLE - allowance.bytes
    }

    #[test]
    fn preflight_refuses_untrusted_records_without_charging() {
        let held = Held::new("preflight");
        let mut allowance = Allowance::new(1, AMPLE);
        let long = format!("{}.exe", "l".repeat(252));
        let mut rejected = vec![
            entry("", 7),
            entry("a.txt", 7),
            entry("a.exe.", 7),
            entry("a.exe ", 7),
            entry("..", 7),
            entry("sub\\a.exe", 7),
            entry("sub/a.exe", 7),
            entry("a.exe:stream", 7),
            entry("a.exe::$DATA", 7),
            entry("*.exe", 7),
            entry("a\u{1}.exe", 7),
            entry(&long, 7),
            entry("a.exe", 0),
            entry("a.exe", u64::MAX),
        ];
        // Every marker bit, and a folder, on its own.
        for bit in (0..32).map(|b| 1u32 << b) {
            if bit & (MARKED | FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
                rejected.push(Entry {
                    attributes: bit | ARCHIVE,
                    ..entry("a.exe", 7)
                });
            }
        }
        // Nothing named or charged: the file below would open otherwise.
        std::fs::write(held.path("a.exe"), listed_fixture()).unwrap();
        for record in &rejected {
            assert_eq!(
                held.inspect(record, &mut allowance),
                Err(Failure::Ineligible)
            );
            assert_eq!(allowance, Allowance::new(1, AMPLE), "{record:?}");
        }
        // Ineligible takes precedence over a spent allowance.
        let mut spent = Allowance::new(0, 0);
        assert_eq!(
            held.inspect(&rejected[0], &mut spent),
            Err(Failure::Ineligible)
        );
        // The longest valid name and a case-differing extension are eligible.
        assert!(eligible(&entry(&long[1..], 7)));
        assert!(eligible(&entry("A.EXE", 7)));
    }

    #[test]
    fn assesses_generated_controls_from_one_handle() {
        let held = Held::new("controls");
        let mut not_mz = listed_fixture();
        not_mz[0] = b'X';
        let mut other = listed_fixture();
        let at = pe_at(&other) + 24 + 68;
        other[at] = 1;
        let full = full_cost();
        let cases = [
            (
                "versioned.exe",
                listed_fixture(),
                program(versioned()),
                full,
            ),
            (
                "blank.exe",
                with_resources(0, 0),
                program(Details::Complete(pe::Version::default())),
                HEADER + PRELUDE,
            ),
            (
                "damaged.exe",
                with_resources(0, 0x100),
                program(Details::Incomplete),
                HEADER + PRELUDE,
            ),
            (
                "dll.exe",
                with_flags(0x2002),
                header_only(HeaderKind::DllMarked),
                HEADER,
            ),
            (
                "other.exe",
                other,
                header_only(HeaderKind::OtherImage),
                HEADER,
            ),
            (
                "flagless.exe",
                with_flags(0),
                header_only(HeaderKind::Inconclusive),
                64 + 24,
            ),
            (
                "text.exe",
                not_mz,
                header_only(HeaderKind::SignatureMismatch),
                64,
            ),
        ];
        assert!(full > HEADER + PRELUDE);
        let mut allowance = Allowance::new(cases.len() as u32 + 2, AMPLE);
        for (name, bytes, expected, cost) in cases {
            std::fs::write(held.path(name), &bytes).unwrap();
            let before = allowance.bytes;
            let found = held.inspect(&entry(name, id_of(&held.path(name))), &mut allowance);
            assert_eq!(found, expected, "{name}");
            assert_eq!(before - allowance.bytes, cost, "{name}");
        }
        // Each hard link is its own attempt with its own charge.
        std::fs::hard_link(held.path("versioned.exe"), held.path("alias.exe")).unwrap();
        let id = id_of(&held.path("versioned.exe"));
        assert_eq!(id_of(&held.path("alias.exe")), id);
        for name in ["versioned.exe", "alias.exe"] {
            let before = allowance.bytes;
            assert_eq!(
                held.inspect(&entry(name, id), &mut allowance),
                program(versioned())
            );
            assert_eq!(before - allowance.bytes, full);
        }
        // No handle outlives an assessment: the file can be replaced.
        std::fs::write(held.path("versioned.exe"), b"").unwrap();
        std::fs::remove_file(held.path("versioned.exe")).unwrap();
    }

    #[test]
    fn stale_records_are_refused_before_any_content() {
        let held = Held::new("stale");
        let volume = held.volume();
        let dll = with_flags(0x2002);
        std::fs::write(held.path("tool.exe"), listed_fixture()).unwrap();
        let id = id_of(&held.path("tool.exe"));
        let record = entry("tool.exe", id);
        let expected = Expected { volume, id };
        let mut allowance = Allowance::new(16, AMPLE);
        // A held probe keeps the object it checked through a rename and
        // replacement before the data reopen.
        let probed = probe(&held.directory, "tool.exe", expected).unwrap();
        std::fs::rename(held.path("tool.exe"), held.path("old.tmp")).unwrap();
        std::fs::write(held.path("tool.exe"), &dll).unwrap();
        let mut file = reopen(probed, expected).unwrap();
        assert_eq!(
            examine(&mut file, expected, &mut allowance),
            program(versioned())
        );
        drop(file);
        // The renamed original stays, so the replacement has another ID.
        let fresh = id_of(&held.path("tool.exe"));
        assert_ne!(fresh, id);
        let spent = allowance.bytes;
        assert_eq!(
            held.inspect(&record, &mut allowance),
            Err(Failure::Mismatch)
        );
        assert_eq!(allowance.bytes, spent);
        assert_eq!(
            held.inspect(&entry("tool.exe", fresh), &mut allowance),
            header_only(HeaderKind::DllMarked)
        );
        // With a writer on the replacement the attributes-only probe still
        // refuses the stale ID before a data open could fail on sharing.
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(held.path("tool.exe"))
            .unwrap();
        let spent = allowance.bytes;
        assert_eq!(
            held.inspect(&record, &mut allowance),
            Err(Failure::Mismatch)
        );
        assert_eq!(
            held.inspect(&entry("tool.exe", fresh), &mut allowance),
            Err(Failure::Unavailable)
        );
        assert_eq!(allowance.bytes, spent);
        drop(writer);
        // A probe that no longer matches is refused at reopen too.
        let probed = probe(&held.directory, "tool.exe", Expected { volume, id: fresh }).unwrap();
        assert_eq!(reopen(probed, expected).err(), Some(Failure::Mismatch));
        // Same-ID writes before reading describe the new bytes.
        std::fs::write(held.path("old.tmp"), &dll).unwrap();
        std::fs::rename(held.path("old.tmp"), held.path("again.exe")).unwrap();
        assert_eq!(
            held.inspect(&entry("again.exe", id), &mut allowance),
            header_only(HeaderKind::DllMarked)
        );
    }

    #[test]
    fn unavailable_entries_charge_attempts_but_no_bytes() {
        let held = Held::new("unavailable");
        std::fs::write(held.path("tool.exe"), listed_fixture()).unwrap();
        let id = id_of(&held.path("tool.exe"));
        let mut allowance = Allowance::new(16, AMPLE);
        // Missing names.
        assert_eq!(
            held.inspect(&entry("missing.exe", id), &mut allowance),
            Err(Failure::Unavailable)
        );
        // A folder at a valid name is never opened as a file.
        std::fs::create_dir(held.path("dir.exe")).unwrap();
        let folder_id = native::open(Some(held.directory.handle()), "dir.exe", Open::Folder)
            .map(|h| native::identity(h.as_handle()).unwrap().id)
            .unwrap();
        assert_eq!(
            held.inspect(&entry("dir.exe", folder_id), &mut allowance),
            Err(Failure::Unavailable)
        );
        // A writer blocks the data open; nothing falls back.
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(held.path("tool.exe"))
            .unwrap();
        assert_eq!(
            held.inspect(&entry("tool.exe", id), &mut allowance),
            Err(Failure::Unavailable)
        );
        assert_eq!(allowance, Allowance::new(13, AMPLE));
        // Once released the same record is read.
        drop(writer);
        assert_eq!(
            held.inspect(&entry("tool.exe", id), &mut allowance),
            program(versioned())
        );
        assert_eq!(allowance.attempts, 12);
    }

    /// Clears a file's attributes when dropped. A failure is reported by
    /// the panic hook but does not unwind out of the drop.
    struct Restore<'a>(&'a Path);

    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            let _ = std::panic::catch_unwind(|| set_attributes(self.0, FILE_ATTRIBUTE_NORMAL.0));
        }
    }

    #[test]
    fn marked_files_are_refused_before_data() {
        let held = Held::new("offline");
        let path = held.path("tool.exe");
        std::fs::write(&path, listed_fixture()).unwrap();
        // Recorded clean, then marked offline.
        let record = entry("tool.exe", id_of(&path));
        set_attributes(&path, FILE_ATTRIBUTE_OFFLINE.0);
        let _restore = Restore(&path);
        // A writer would make any data open fail: refusal comes first.
        let _writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let mut allowance = Allowance::new(1, AMPLE);
        assert_eq!(held.inspect(&record, &mut allowance), Err(Failure::Refused));
        assert_eq!(allowance, Allowance::new(0, AMPLE));
    }

    #[test]
    fn results_are_withheld_unless_stamp_and_identity_still_match() {
        let held = Held::new("finish");
        std::fs::write(held.path("tool.exe"), listed_fixture()).unwrap();
        let expected = Expected {
            volume: held.volume(),
            id: id_of(&held.path("tool.exe")),
        };
        let probed = probe(&held.directory, "tool.exe", expected).unwrap();
        let file = reopen(probed, expected).unwrap();
        let before = Stamp::read(&file).unwrap();
        let read = || (HeaderKind::ProgramLike, versioned());
        assert_eq!(finish(&file, expected, before, read()), Ok(read()));
        // An earlier stamp of the same size with one other time.
        let earlier = Stamp {
            modified: before.modified - 1,
            ..before
        };
        assert_eq!(
            finish(&file, expected, earlier, read()),
            Err(Failure::Mismatch)
        );
        // Equal stamps with the right ID on another volume.
        let elsewhere = Expected {
            volume: expected.volume ^ 1,
            ..expected
        };
        assert_eq!(
            finish(&file, elsewhere, before, read()),
            Err(Failure::Mismatch)
        );
    }

    #[test]
    fn shared_allowances_stop_before_further_opens() {
        let held = Held::new("allowance");
        std::fs::write(held.path("tool.exe"), listed_fixture()).unwrap();
        std::fs::write(held.path("dll.exe"), with_flags(0x2002)).unwrap();
        let tool = entry("tool.exe", id_of(&held.path("tool.exe")));
        let dll = entry("dll.exe", id_of(&held.path("dll.exe")));
        let full = full_cost();
        // Attempts are spent by failures too, then nothing more is opened.
        let mut allowance = Allowance::new(2, AMPLE);
        let missing = entry("missing.exe", 7);
        assert_eq!(
            held.inspect(&missing, &mut allowance),
            Err(Failure::Unavailable)
        );
        assert_eq!(held.inspect(&tool, &mut allowance), program(versioned()));
        assert_eq!(held.inspect(&tool, &mut allowance), Err(Failure::Limit));
        // Exact fits in the header and version stages succeed and leave
        // nothing; one byte short is refused and latched.
        for (record, cost) in [(&dll, HEADER), (&tool, full)] {
            let mut exact = Allowance::new(9, cost);
            assert!(held.inspect(record, &mut exact).is_ok());
            assert_eq!(exact, Allowance::new(8, 0));
            assert_eq!(held.inspect(record, &mut exact), Err(Failure::Limit));
            assert_eq!(exact, Allowance::new(8, 0));
            let mut short = Allowance::new(9, cost - 1);
            assert_eq!(held.inspect(record, &mut short), Err(Failure::Limit));
            assert_eq!(
                short,
                Allowance {
                    attempts: 8,
                    bytes: 0,
                    blocked: true
                }
            );
        }
        // A latched allowance with room left for a small read stops too.
        let mut latched = Allowance::new(9, HEADER);
        assert_eq!(held.inspect(&tool, &mut latched), Err(Failure::Limit));
        latched.bytes = HEADER;
        assert_eq!(held.inspect(&dll, &mut latched), Err(Failure::Limit));
        assert_eq!(latched.attempts, 8);
        // Every cap below the full cost is refused without passing it.
        let bytes = listed_fixture();
        for cap in 0..=full {
            let mut allowance = Allowance::new(1, cap);
            let found = assess(Cursor::new(&bytes), bytes.len() as u64, &mut allowance);
            assert_eq!(found.is_ok(), cap == full, "{cap}");
            assert_eq!(allowance.blocked, cap < full, "{cap}");
        }
    }

    /// A reader that records every request, can fail its first read with
    /// `first`, and returns at most `chunk` bytes per read.
    struct Controlled<'a> {
        inner: Cursor<&'a [u8]>,
        first: Option<io::ErrorKind>,
        chunk: usize,
        requested: u64,
        reads: u32,
        seeks: u32,
    }

    impl<'a> Controlled<'a> {
        fn new(bytes: &'a [u8], first: Option<io::ErrorKind>, chunk: usize) -> Self {
            Self {
                inner: Cursor::new(bytes),
                first,
                chunk,
                requested: 0,
                reads: 0,
                seeks: 0,
            }
        }
    }

    impl Read for Controlled<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.requested += buf.len() as u64;
            self.reads += 1;
            if let Some(kind) = self.first.take() {
                return Err(kind.into());
            }
            let n = buf.len().min(self.chunk);
            self.inner.read(&mut buf[..n])
        }
    }

    impl Seek for Controlled<'_> {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            self.seeks += 1;
            self.inner.seek(to)
        }
    }

    #[test]
    fn every_forwarded_read_is_charged_in_full() {
        let bytes = listed_fixture();
        let len = bytes.len() as u64;
        let full = full_cost();
        let assess_with = |reader: &mut Controlled<'_>, cap| {
            let mut allowance = Allowance::new(1, cap);
            let found = assess(&mut *reader, len, &mut allowance);
            (found, cap - allowance.bytes, allowance.blocked)
        };
        // Whole reads: the charge is what was requested.
        let mut whole = Controlled::new(&bytes, None, usize::MAX);
        let (found, charged, _) = assess_with(&mut whole, AMPLE);
        assert_eq!(found, Ok((HeaderKind::ProgramLike, versioned())));
        assert_eq!(charged, whole.requested);
        // Short reads after an interruption: each call, the interrupted one
        // included, is charged in full, and the parsers' caps still hold.
        let mut short = Controlled::new(&bytes, Some(io::ErrorKind::Interrupted), 24);
        let (found, charged, blocked) = assess_with(&mut short, AMPLE);
        assert_eq!(found, Ok((HeaderKind::ProgramLike, versioned())));
        assert_eq!((charged, blocked), (short.requested, false));
        assert!(charged > full);
        assert!(short.reads <= 128);
        assert!(short.seeks <= 36);
        // The same pathological reader spends a reduced cap and stops
        // without forwarding the request that would pass it.
        let mut capped = Controlled::new(&bytes, Some(io::ErrorKind::Interrupted), 24);
        let (found, charged, blocked) = assess_with(&mut capped, full);
        assert_eq!((found, charged, blocked), (Err(Failure::Limit), full, true));
        assert!(capped.requested <= full);
        // A failed read is charged and drops the assessment.
        let mut failing = Controlled::new(&bytes, Some(io::ErrorKind::Other), usize::MAX);
        let (found, charged, blocked) = assess_with(&mut failing, AMPLE);
        assert_eq!(
            (found, charged, blocked),
            (Err(Failure::Unavailable), 64, false)
        );
        // A file that ends before its recorded length is unavailable.
        let mut allowance = Allowance::new(1, AMPLE);
        let cut = &bytes[..bytes.len() - 8];
        assert_eq!(
            assess(Cursor::new(cut), len, &mut allowance),
            Err(Failure::Unavailable)
        );
    }
}

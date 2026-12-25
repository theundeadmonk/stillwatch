//! Checking that a held data folder shows just one expected file, that no open
//! handle conflicts with holding it, and that it has no other data streams, telling
//! that apart from a folder that shows nothing, and removing that one file through the
//! handle it was checked by.
//!
//! Test-only like its parent. Only `remove_only_file` changes anything, and neither
//! the file's data nor any path is read. What is listed is only compared, never
//! opened, removed or returned: the one name opened is the caller's.
//!
//! This is not a snapshot. Windows may or may not show a change made while a
//! folder is being listed, and both the folder and the file's other streams can
//! change while the file is held and right after. The second listing only notices
//! an entry that was added after the first and is still there, or that is gone by then.

use super::plain_folder;
use crate::{
    candidates::{self, MARKED},
    native::{self, BATCH, Batch, Directory, Exposure, Open},
    pe::le32,
};
use std::{
    mem::{offset_of, replace},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle},
};
use windows::Win32::{
    Foundation::{HANDLE, NTSTATUS},
    Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_DISPOSITION_INFO, FILE_STREAM_INFO, FileDispositionInfo,
        FileStreamInfo, GetFileInformationByHandleEx, SetFileInformationByHandle,
    },
};

/// What a retired location's data folder showed. Neither says how it got that way, or
/// permits anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetiredContents {
    /// Only the expected file.
    File,
    /// Nothing. The file may have been removed, but also moved elsewhere.
    Empty,
}

/// Tries once to confirm that `folder` lists nothing but the plain file `leaf`,
/// before and after opening that file, and that it is the one with file ID `id`,
/// is accepted by `matched` and has only its unnamed data stream. `false` gives
/// no reason. Everything opened is closed again before this returns.
///
/// `folder` must be a held data folder that was already checked, on a local NTFS
/// disk. `leaf` must be a valid single name and `id` a usable ID, both from a
/// trusted source other than the folder. `matched` must check the owner, rules and
/// links of the file it is given, as `matches_data_file` does. None of that is
/// checked. The calls to Windows can block.
///
/// Meant only for a file that SQLite has closed, as opening it asks to share its
/// data with no one. For a trusted, elevated caller, which may also write the
/// file, an open that reads, writes or deletes it conflicts, whether it comes
/// first or while this holds the file. Windows may let a caller that can only read
/// the file share it with other readers all the same. Neither covers handles used
/// only for attributes, other streams, new links, or a mapping that outlived its
/// handle. So `true` does not show that nobody is using the file.
#[must_use]
pub fn only_file(
    folder: BorrowedHandle<'_>,
    leaf: &str,
    id: u64,
    matched: impl FnOnce(BorrowedHandle<'_>) -> bool,
) -> bool {
    // Covers every open, and ends before this returns.
    let Some(exposed) = Exposure::new() else {
        return false;
    };
    let mut batch = Box::new(Batch([0; BATCH]));
    let kind = Open::UnsharedData;
    hold_only_file(&exposed, folder, leaf, id, kind, matched, &mut batch).is_some()
}

/// Tries once to tell whether `folder` lists nothing but the plain file `leaf`, with all
/// that `only_file` confirms and the same demands and limits, or lists nothing at all,
/// twice in a row. In the second case no file is opened. `None` is anything else and
/// gives no reason. A file that cannot be opened or that does not suit is never taken
/// for a missing one. Everything opened is closed again before this returns.
#[must_use]
pub fn only_file_or_empty(
    folder: BorrowedHandle<'_>,
    leaf: &str,
    id: u64,
    matched: impl FnOnce(BorrowedHandle<'_>) -> bool,
) -> Option<RetiredContents> {
    // Covers every open, and ends before this returns.
    let exposed = Exposure::new()?;
    let mut batch = Box::new(Batch([0; BATCH]));
    observe_in_order(
        || lists_afresh(&exposed, folder, Some(leaf), &mut batch),
        || open_expected(&exposed, folder, leaf, id, Open::UnsharedData, matched),
        |file| only_unnamed_stream(file.as_handle()),
    )
}

/// Tries once to remove the plain file `leaf` from `folder`, after confirming all
/// that `only_file` does and with the same demands, and then to confirm that the
/// folder lists nothing. The very handle that was checked is kept to ask Windows for
/// the removal, so whatever has the name by then is never removed instead.
///
/// The caller must also be allowed to delete the file. A read-only one is refused
/// and stays read-only. Everything opened is closed again before this returns.
///
/// `false` gives no reason, and does not show that the file is still there or that it
/// will stay: Windows may have accepted the removal and carry it out only once some
/// other handle or mapping is gone. `true` shows only that the folder listed nothing
/// right after. The calls to Windows can block.
#[must_use = "on failure the file may or may not be removed, now or later"]
pub fn remove_only_file(
    folder: BorrowedHandle<'_>,
    leaf: &str,
    id: u64,
    matched: impl FnOnce(BorrowedHandle<'_>) -> bool,
) -> bool {
    // Covers every open, and ends before this returns.
    let Some(exposed) = Exposure::new() else {
        return false;
    };
    let mut batch = Box::new(Batch([0; BATCH]));
    let kind = Open::RemovableData;
    hold_only_file(&exposed, folder, leaf, id, kind, matched, &mut batch).is_some_and(|file| {
        remove_in_order(
            file,
            |file| request_removal(file.as_handle()),
            || lists_afresh(&exposed, folder, None, &mut batch) == Some(RetiredContents::Empty),
        )
    })
}

/// Opens `leaf` in `folder` as `kind`, which must not share its data, and returns it
/// if all that `only_file` describes was confirmed.
fn hold_only_file(
    exposed: &Exposure,
    folder: BorrowedHandle<'_>,
    leaf: &str,
    id: u64,
    kind: Open,
    matched: impl FnOnce(BorrowedHandle<'_>) -> bool,
    batch: &mut Batch,
) -> Option<OwnedHandle> {
    hold_in_order(
        || lists_afresh(exposed, folder, Some(leaf), batch),
        || open_expected(exposed, folder, leaf, id, kind, matched),
        |file| only_unnamed_stream(file.as_handle()),
    )
}

/// Runs the steps of `hold_only_file` in order, stopping at the first that fails. An
/// empty folder is refused by the first listing alone.
fn hold_in_order<F>(
    mut list: impl FnMut() -> Option<RetiredContents>,
    open: impl FnOnce() -> Option<F>,
    streams: impl FnOnce(&F) -> bool,
) -> Option<F> {
    match list()? {
        RetiredContents::File => hold_listed(list, open, streams),
        RetiredContents::Empty => None,
    }
}

/// Runs the steps of `only_file_or_empty` in order, stopping at the first that fails.
/// The first listing alone decides what the rest must confirm. The file is dropped
/// before this returns.
fn observe_in_order<F>(
    mut list: impl FnMut() -> Option<RetiredContents>,
    open: impl FnOnce() -> Option<F>,
    streams: impl FnOnce(&F) -> bool,
) -> Option<RetiredContents> {
    match list()? {
        RetiredContents::File => hold_listed(list, open, streams).map(|_| RetiredContents::File),
        RetiredContents::Empty => list().filter(|again| *again == RetiredContents::Empty),
    }
}

/// Runs the steps that follow a first listing of only the file, stopping at the first
/// that fails. What `open` returns is kept throughout the second listing, and returned
/// if that shows only the file too.
fn hold_listed<F>(
    list: impl FnOnce() -> Option<RetiredContents>,
    open: impl FnOnce() -> Option<F>,
    streams: impl FnOnce(&F) -> bool,
) -> Option<F> {
    open().filter(|file| streams(file) && list() == Some(RetiredContents::File))
}

/// Runs what `remove_only_file` does with the checked `file` in order, stopping if
/// `remove` fails. The file is dropped before `empty` runs, as Windows removes it
/// only then.
fn remove_in_order<F>(
    file: F,
    remove: impl FnOnce(&F) -> bool,
    empty: impl FnOnce() -> bool,
) -> bool {
    let requested = remove(&file);
    drop(file);
    requested && empty()
}

/// What a new listing of `folder` shows, as `lists_only` checks.
fn lists_afresh(
    _exposed: &Exposure,
    folder: BorrowedHandle<'_>,
    leaf: Option<&str>,
    batch: &mut Batch,
) -> Option<RetiredContents> {
    // Opened again each time, so that each listing starts afresh.
    let opened = Directory::reopen(folder).ok()?;
    lists_only(leaf, batch, |batch| opened.list(batch))
}

/// Whether the batches that `next` fills list the plain file `leaf`, compared
/// exactly, or no file, and nothing else up to a clean end of the folder. Without a
/// `leaf`, no file at all is accepted. `None` is anything else, as this stops at the
/// first entry or reply that does not suit.
///
/// Windows also lists the folder itself and its parent, as `.` and `..`. Each may
/// appear once, and only as a folder. As with the file, neither may be marked:
/// both were unmarked when they were held. One of the marks can also mean extended
/// attributes in a listing, so something with those is refused too.
fn lists_only(
    leaf: Option<&str>,
    batch: &mut Batch,
    mut next: impl FnMut(&mut Batch) -> (NTSTATUS, usize),
) -> Option<RetiredContents> {
    let leaf: Option<Vec<u8>> =
        leaf.map(|leaf| leaf.encode_utf16().flat_map(u16::to_le_bytes).collect());
    // Whether `.`, `..` and the file were listed.
    let mut listed = [false; 3];
    // Ends by the fourth call, or the third if no file is listed: each earlier one
    // lists at least one of those expected.
    loop {
        let (status, information) = next(batch);
        let Some(length) = candidates::reply(status, information).ok()? else {
            let shown = if listed[2] {
                RetiredContents::File
            } else {
                RetiredContents::Empty
            };
            return (information == 0).then_some(shown);
        };
        let mut rest = Some(&batch.0[..length]);
        while let Some(bytes) = rest {
            let (record, following) = candidates::record(bytes).ok()?;
            rest = following;
            let entry = match record.name {
                b".\0" if plain_folder(record.attributes) => 0,
                b".\0.\0" if plain_folder(record.attributes) => 1,
                name if Some(name) == leaf.as_deref()
                    && record.attributes & (FILE_ATTRIBUTE_DIRECTORY.0 | MARKED) == 0 =>
                {
                    2
                }
                _ => return None,
            };
            if replace(&mut listed[entry], true) {
                return None;
            }
        }
    }
}

/// Opens `leaf` in `folder` as `kind`, if it is the file with ID `id` on the folder's
/// volume and `matched` accepts it.
fn open_expected(
    _exposed: &Exposure,
    folder: BorrowedHandle<'_>,
    leaf: &str,
    id: u64,
    kind: Open,
    matched: impl FnOnce(BorrowedHandle<'_>) -> bool,
) -> Option<OwnedHandle> {
    let volume = native::identity(folder).ok()?.volume;
    let file = native::open(Some(folder), leaf, kind).ok()?;
    let found = native::identity(file.as_handle()).ok()?;
    ((found.volume, found.id) == (volume, id) && matched(file.as_handle())).then_some(file)
}

/// Room for what Windows reports about a file's streams, aligned for it. The
/// unnamed stream alone needs 38 bytes. More streams, or a long name, either fail
/// for lack of room or are seen and refused.
#[repr(C, align(8))]
struct Streams([u8; 256]);

/// The name of a file's unnamed data stream, `::$DATA` in UTF-16LE.
const UNNAMED: &[u8; 14] = b":\0:\0$\0D\0A\0T\0A\0";

/// Whether Windows reports the unnamed data stream as the only one of `file`,
/// which must be on a local NTFS disk and opened for synchronous I/O.
fn only_unnamed_stream(file: BorrowedHandle<'_>) -> bool {
    // The call does not say how many bytes it filled. Starting from zeros, all of
    // them can be read, and any it left alone cannot pass for a stream's name.
    let mut streams = Streams([0; 256]);
    // SAFETY: `streams` is a live local of the size passed, writable throughout and
    // aligned to 8 bytes as the records need. The call only writes plain integers
    // there, at most that many bytes, and keeps no pointer once it returns, as the
    // file was opened for synchronous I/O. The handle is borrowed open.
    let read = unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle()),
            FileStreamInfo,
            (&raw mut streams).cast(),
            size_of::<Streams>() as u32,
        )
    };
    read.is_ok() && names_only_unnamed(&streams)
}

/// Whether the first record is for the unnamed data stream and no other follows.
/// Its sizes and what comes after its name are not looked at.
fn names_only_unnamed(Streams(bytes): &Streams) -> bool {
    le32(bytes, offset_of!(FILE_STREAM_INFO, NextEntryOffset)) == Some(0)
        && le32(bytes, offset_of!(FILE_STREAM_INFO, StreamNameLength)) == Some(UNNAMED.len() as u32)
        && bytes[offset_of!(FILE_STREAM_INFO, StreamName)..].starts_with(UNNAMED)
}

/// Asks Windows once to remove `file`, opened as `Open::RemovableData`, when its last
/// handle is closed. Windows refuses a read-only file, or one that is mapped as a
/// program. This asks for neither to be ignored, nor to free the name any earlier.
fn request_removal(file: BorrowedHandle<'_>) -> bool {
    let removal = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: `removal` is a live local of the type that this class takes and of the
    // size passed. The call only reads it, and keeps no pointer once it returns, as
    // the file was opened for synchronous I/O. The handle is borrowed open.
    let requested = unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle()),
            FileDispositionInfo,
            (&raw const removal).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    requested.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        candidates::tests::{names, raw, replies},
        writer_directory::{
            Held, matches_data_file,
            tests::{Fixture, NAME, OTHER, SERVICE},
        },
    };
    use std::{
        cell::RefCell,
        fs::{self, File, OpenOptions},
        io,
        os::windows::fs::OpenOptionsExt,
        path::PathBuf,
    };
    use windows::Win32::{
        Foundation::{
            ERROR_SHARING_VIOLATION, STATUS_ACCESS_DENIED, STATUS_NO_MORE_FILES, STATUS_SUCCESS,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN, FILE_READ_ATTRIBUTES,
        },
    };

    const PLAIN: u32 = FILE_ATTRIBUTE_ARCHIVE.0;
    const FOLDER: u32 = FILE_ATTRIBUTE_DIRECTORY.0;
    const DOT: (u32, &str) = (FOLDER, ".");
    const DOTS: (u32, &str) = (FOLDER, "..");
    const FILE: (u32, &str) = (PLAIN, NAME);

    const ONLY_FILE: Option<RetiredContents> = Some(RetiredContents::File);
    const EMPTY: Option<RetiredContents> = Some(RetiredContents::Empty);

    /// Runs the real check of a listing for `NAME` on `batches` and then `end`. Also
    /// returns the number of calls.
    fn listed(batches: Vec<Vec<u8>>, end: (NTSTATUS, usize)) -> (Option<RetiredContents>, usize) {
        listed_for(Some(NAME), batches, end)
    }

    /// The same for `leaf`, or for a folder that must be empty.
    fn listed_for(
        leaf: Option<&str>,
        batches: Vec<Vec<u8>>,
        end: (NTSTATUS, usize),
    ) -> (Option<RetiredContents>, usize) {
        let mut calls = 0;
        let mut next = replies(batches);
        let shown = lists_only(leaf, &mut Batch([0; BATCH]), |batch| {
            calls += 1;
            match next(batch) {
                (STATUS_NO_MORE_FILES, _) => end,
                reply => reply,
            }
        });
        (shown, calls)
    }

    const END: (NTSTATUS, usize) = (STATUS_NO_MORE_FILES, 0);

    /// All `entries` in one batch, then a clean end.
    fn lists(entries: &[(u32, &str)]) -> Option<RetiredContents> {
        listed(vec![names(entries)], END).0
    }

    #[test]
    fn one_file_is_accepted_however_its_listing_is_split() {
        let split =
            |parts: &[&[(u32, &str)]]| listed(parts.iter().map(|part| names(part)).collect(), END);
        assert_eq!(split(&[&[DOT, DOTS, FILE]]), (ONLY_FILE, 2));
        assert_eq!(split(&[&[DOT, DOTS], &[FILE]]), (ONLY_FILE, 3));
        assert_eq!(split(&[&[DOT], &[DOTS], &[FILE]]), (ONLY_FILE, 4));
        // A fourth batch can only repeat an entry or add one.
        for extra in [DOT, DOTS, FILE, (PLAIN, OTHER)] {
            let parts = [&[DOT][..], &[DOTS], &[FILE], &[extra]];
            assert_eq!(split(&parts), (None, 4), "{extra:?}");
        }
        // Their order does not matter, nor whether the folders are listed.
        assert_eq!(lists(&[FILE, DOTS, DOT]), ONLY_FILE);
        assert_eq!(lists(&[FILE]), ONLY_FILE);
        assert_eq!(lists(&[(PLAIN | FILE_ATTRIBUTE_HIDDEN.0, NAME)]), ONLY_FILE);
    }

    #[test]
    fn any_other_listing_is_refused() {
        // Another name instead of the file or beside it. All but the first two are
        // close to an expected one.
        let long = "n".repeat(300);
        for other in [
            OTHER, &long, "Data", "data-wal", "data ", "dat", "...", ". ", "\u{FF0E}",
        ] {
            for attributes in [PLAIN, FOLDER] {
                let other = (attributes, other);
                assert_eq!(lists(&[DOT, DOTS, other]), None, "{other:?}");
                assert_eq!(lists(&[DOT, DOTS, FILE, other]), None, "{other:?}");
            }
        }
        for repeated in [DOT, DOTS, FILE] {
            assert_eq!(lists(&[DOT, DOTS, FILE, repeated]), None, "{repeated:?}");
        }
        // Not valid UTF-16.
        assert_eq!(
            listed(vec![names(&[FILE]), raw(PLAIN, &[0xD800], 0)], END).0,
            None
        );
        // It stops at the first, without another call.
        let batches = vec![names(&[(PLAIN, OTHER)]), names(&[FILE])];
        assert_eq!(listed(batches, END), (None, 1));
    }

    #[test]
    fn an_entry_of_the_wrong_kind_or_with_a_mark_is_refused() {
        assert_eq!(lists(&[DOT, DOTS, (FOLDER, NAME)]), None);
        assert_eq!(lists(&[(PLAIN, "."), DOTS, FILE]), None);
        assert_eq!(lists(&[DOT, (PLAIN, ".."), FILE]), None);
        for mark in (0..32).map(|bit| 1 << bit).filter(|bit| MARKED & bit != 0) {
            assert_eq!(lists(&[DOT, DOTS, (PLAIN | mark, NAME)]), None, "{mark:#x}");
            assert_eq!(
                lists(&[(FOLDER | mark, "."), DOTS, FILE]),
                None,
                "{mark:#x}"
            );
            assert_eq!(
                lists(&[DOT, (FOLDER | mark, ".."), FILE]),
                None,
                "{mark:#x}"
            );
        }
    }

    /// Whether a file could have been there, or none was allowed.
    #[test]
    fn an_empty_folder_lists_at_most_itself_and_its_parent() {
        for leaf in [Some(NAME), None] {
            let empty = |parts: &[&[(u32, &str)]]| {
                listed_for(leaf, parts.iter().map(|part| names(part)).collect(), END)
            };
            assert_eq!(empty(&[]), (EMPTY, 1));
            assert_eq!(empty(&[&[DOT, DOTS]]), (EMPTY, 2));
            assert_eq!(empty(&[&[DOTS], &[DOT]]), (EMPTY, 3));
            // Nothing else, not even without a name.
            for other in [DOT, DOTS, (PLAIN, OTHER), (FOLDER, OTHER), (PLAIN, "")] {
                assert_eq!(empty(&[&[DOT, DOTS, other]]), (None, 1), "{other:?}");
                assert_eq!(empty(&[&[DOT], &[DOTS], &[other]]), (None, 3), "{other:?}");
            }
            for wrong in [(PLAIN, "."), (FOLDER | MARKED, "..")] {
                assert_eq!(empty(&[&[wrong]]), (None, 1), "{wrong:?}");
            }
            let whole = names(&[DOT, DOTS]);
            let short = whole[..whole.len() - 1].to_vec();
            assert_eq!(listed_for(leaf, vec![short], END), (None, 1));
            for end in UNCLEAN {
                assert_eq!(listed_for(leaf, Vec::new(), end), (None, 1), "{end:?}");
                let ended = listed_for(leaf, vec![whole.clone()], end);
                assert_eq!(ended, (None, 2), "{end:?}");
            }
        }
        // The file that was removed is refused at once.
        let batches = vec![names(&[DOT, DOTS, FILE])];
        assert_eq!(listed_for(None, batches, END), (None, 1));
    }

    /// Replies that do not end a listing cleanly.
    const UNCLEAN: [(NTSTATUS, usize); 4] = [
        (STATUS_NO_MORE_FILES, 1),
        (STATUS_ACCESS_DENIED, 0),
        (STATUS_SUCCESS, 0),
        (STATUS_SUCCESS, BATCH + 1),
    ];

    /// The file was already listed as expected each time.
    #[test]
    fn a_malformed_listing_or_one_without_a_clean_end_is_refused() {
        let whole = names(&[DOT, DOTS, FILE]);
        assert_eq!(listed(vec![whole[..whole.len() - 1].to_vec()], END).0, None);
        assert_eq!(listed(vec![whole.clone(), vec![0; 8]], END).0, None);
        for end in UNCLEAN {
            assert_eq!(listed(vec![whole.clone()], end), (None, 2), "{end:?}");
        }
    }

    /// What Windows reports for the unnamed stream alone, with every byte that does
    /// not count set.
    fn unnamed() -> Streams {
        let mut bytes = [0xFF; 256];
        bytes[..8].copy_from_slice(&[0, 0, 0, 0, 14, 0, 0, 0]);
        let name: Vec<u8> = "::$DATA"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        bytes[24..38].copy_from_slice(&name);
        Streams(bytes)
    }

    #[test]
    fn only_a_single_record_for_the_unnamed_stream_is_accepted() {
        assert!(names_only_unnamed(&unnamed()));
        // Covers a next record, another length and another name.
        for bit in (0..8 * 8).chain(24 * 8..38 * 8) {
            let mut changed = unnamed();
            changed.0[bit / 8] ^= 1 << (bit % 8);
            assert!(!names_only_unnamed(&changed), "bit {bit}");
        }
        // Nothing was written, or not the name.
        assert!(!names_only_unnamed(&Streams([0; 256])));
        let mut nameless = unnamed();
        nameless.0[24..].fill(0);
        assert!(!names_only_unnamed(&nameless));
    }

    /// Notes when it is dropped.
    struct Noted<'a>(&'a RefCell<Vec<&'static str>>);

    impl Drop for Noted<'_> {
        fn drop(&mut self) {
            self.0.borrow_mut().push("release");
        }
    }

    /// Runs the real sequences with steps that only note that they ran, of which the
    /// one numbered `fails` fails. The two listings before any removal show `shows`.
    struct Steps {
        shows: [RetiredContents; 2],
        fails: usize,
        ran: RefCell<Vec<&'static str>>,
    }

    impl Steps {
        fn new(shows: [RetiredContents; 2], fails: usize) -> Self {
            Self {
                shows,
                fails,
                ran: RefCell::default(),
            }
        }

        fn step(&self, label: &'static str) -> bool {
            self.ran.borrow_mut().push(label);
            self.ran.borrow().len() - 1 != self.fails
        }

        fn list(&self) -> Option<RetiredContents> {
            let again = self.ran.borrow().contains(&"list");
            self.step("list").then(|| self.shows[usize::from(again)])
        }

        fn open(&self) -> Option<Noted<'_>> {
            self.step("open").then(|| Noted(&self.ran))
        }

        /// As `only_file` does, or also as `remove_only_file` does.
        fn held(self, removes: bool) -> (bool, Vec<&'static str>) {
            let held = hold_in_order(|| self.list(), || self.open(), |_| self.step("streams"));
            let done = held.is_some_and(|file| {
                !removes || remove_in_order(file, |_| self.step("remove"), || self.step("empty"))
            });
            (done, self.ran.into_inner())
        }

        /// As `only_file_or_empty` does.
        fn observed(self) -> (Option<RetiredContents>, Vec<&'static str>) {
            let shown = observe_in_order(|| self.list(), || self.open(), |_| self.step("streams"));
            (shown, self.ran.into_inner())
        }
    }

    /// Both listings show only the file.
    fn steps(fails: usize) -> Steps {
        Steps::new([RetiredContents::File; 2], fails)
    }

    /// The number of a step that no sequence has.
    const NEVER: usize = usize::MAX;

    #[test]
    fn the_file_is_held_from_its_checks_until_the_second_listing_is_done() {
        let all = ["list", "open", "streams", "list", "release"];
        for (fails, ran) in [
            (0, &all[..1]),
            // A file that cannot be opened is not looked for again.
            (1, &all[..2]),
            (2, &["list", "open", "streams", "release"]),
            // Only the second listing fails.
            (3, &all),
        ] {
            // Nothing is removed if any of this fails.
            for removes in [false, true] {
                assert_eq!(steps(fails).held(removes), (false, ran.to_vec()));
            }
            assert_eq!(steps(fails).observed(), (None, ran.to_vec()));
        }
        assert_eq!(steps(NEVER).held(false), (true, all.to_vec()));
        assert_eq!(steps(NEVER).observed(), (ONLY_FILE, all.to_vec()));
    }

    /// Only then can a folder be reported as empty, and nothing is opened.
    #[test]
    fn an_empty_folder_must_be_listed_as_empty_twice() {
        let empty = |fails| Steps::new([RetiredContents::Empty; 2], fails);
        assert_eq!(empty(NEVER).observed(), (EMPTY, vec!["list"; 2]));
        assert_eq!(empty(0).observed(), (None, vec!["list"]));
        assert_eq!(empty(1).observed(), (None, vec!["list"; 2]));
        // Whoever needs the file does not list again.
        for removes in [false, true] {
            assert_eq!(empty(NEVER).held(removes), (false, vec!["list"]));
        }
    }

    #[test]
    fn listings_that_disagree_are_refused_and_nothing_is_removed() {
        let gone = || Steps::new([RetiredContents::File, RetiredContents::Empty], NEVER);
        let all = vec!["list", "open", "streams", "list", "release"];
        for removes in [false, true] {
            assert_eq!(gone().held(removes), (false, all.clone()));
        }
        assert_eq!(gone().observed(), (None, all));
        // A file that appears is not opened.
        let added = Steps::new([RetiredContents::Empty, RetiredContents::File], NEVER);
        assert_eq!(added.observed(), (None, vec!["list"; 2]));
    }

    #[test]
    fn a_checked_file_is_removed_then_released_before_the_folder_must_be_empty() {
        let all = [
            "list", "open", "streams", "list", "remove", "release", "empty",
        ];
        assert_eq!(steps(4).held(true), (false, all[..6].to_vec()));
        // Only the last listing fails. The release is the step before it.
        assert_eq!(steps(6).held(true), (false, all.to_vec()));
        assert_eq!(steps(NEVER).held(true), (true, all.to_vec()));
    }

    /// What was observed, and whether the file was opened and had the right ID.
    type Observed = (Option<RetiredContents>, bool);

    /// A held folder with one closed file in it, both ordinary and named `NAME`.
    struct Data {
        // Closed before the fixture removes it.
        folder: OwnedHandle,
        id: u64,
        fixture: Fixture,
    }

    impl Data {
        fn new(label: &str) -> Self {
            let fixture = Fixture::new(label);
            let identity = fixture.create();
            let folder = fixture.hold(Held::Data, identity).unwrap();
            let file = File::create_new(fixture.path(NAME).join(NAME)).unwrap();
            let id = native::identity(file.as_handle()).unwrap().id;
            Self {
                folder,
                id,
                fixture,
            }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.fixture.path(NAME).join(name)
        }

        /// Everything `only_file` does, except that `meanwhile` runs instead of the
        /// check of the owner and rules, which only an administrator could set up as
        /// expected. Also returns whether it got that far.
        fn only(&self, leaf: &str, id: u64, meanwhile: impl FnOnce()) -> (bool, bool) {
            let mut opened = false;
            let only = only_file(self.folder.as_handle(), leaf, id, |_| {
                opened = true;
                meanwhile();
                true
            });
            // Nothing is left open, whatever the result.
            let alone = OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(self.path(NAME));
            assert!(alone.is_ok());
            (only, opened)
        }

        fn check(&self) -> (bool, bool) {
            self.only(NAME, self.id, || {})
        }

        /// Everything `only_file_or_empty` does, also as above.
        fn observe(&self, leaf: &str, id: u64, meanwhile: impl FnOnce()) -> Observed {
            let mut opened = false;
            let shown = only_file_or_empty(self.folder.as_handle(), leaf, id, |_| {
                opened = true;
                meanwhile();
                true
            });
            (shown, opened)
        }

        /// Everything `remove_only_file` does, except for `meanwhile` as above.
        fn remove(&self, id: u64, meanwhile: impl FnOnce()) -> bool {
            remove_only_file(self.folder.as_handle(), NAME, id, |_| {
                meanwhile();
                true
            })
        }
    }

    /// This user may also write the fixture's file, as an elevated caller may write
    /// a real one, which makes sharing nothing exclude every open of its data.
    #[test]
    fn a_closed_file_alone_is_accepted_and_held_meanwhile() {
        let data = Data::new("only");
        let conflicts = || {
            let error = |result: io::Result<()>| result.unwrap_err().raw_os_error();
            let path = data.path(NAME);
            for (read, write) in [(true, false), (false, true)] {
                let other = OpenOptions::new().read(read).write(write).open(&path);
                let violation = Some(ERROR_SHARING_VIOLATION.0 as i32);
                assert_eq!(error(other.map(drop)), violation);
                assert_eq!(error(fs::rename(&path, data.path(OTHER))), violation);
            }
        };
        assert_eq!(data.only(NAME, data.id, conflicts), (true, true));
        // One that is already open is a conflict too, however much it shares.
        let other = File::open(data.path(NAME)).unwrap();
        assert!(!only_file(data.folder.as_handle(), NAME, data.id, |_| true));
        drop(other);
        assert_eq!(data.check(), (true, true));
    }

    #[test]
    fn a_file_of_another_id_or_name_or_that_does_not_match_is_refused() {
        let data = Data::new("other");
        for id in [data.id ^ 1, data.id ^ 1 << 32] {
            assert_eq!(data.only(NAME, id, || {}), (false, false), "{id:#x}");
        }
        // Windows would open the file by the first of these.
        for leaf in ["Data", OTHER] {
            assert_eq!(data.only(leaf, data.id, || {}), (false, false), "{leaf}");
        }
        let folder = data.folder.as_handle();
        assert!(!only_file(folder, NAME, data.id, |_| false));
        // An ordinary file does not have the owner and rules of a data file.
        assert!(!only_file(folder, NAME, data.id, |file| {
            matches_data_file(file, &SERVICE)
        }));
        assert_eq!(data.check(), (true, true));
    }

    #[test]
    fn an_extra_file_or_folder_is_refused_even_if_added_after_the_first_listing() {
        let data = Data::new("extra");
        let path = data.path(OTHER);
        // The file is opened, so only the second listing can refuse what was added.
        let added = data.only(NAME, data.id, || fs::write(&path, b"").unwrap());
        assert_eq!(added, (false, true));
        assert_eq!(data.check(), (false, false));
        fs::remove_file(&path).unwrap();
        let added = data.only(NAME, data.id, || fs::create_dir(&path).unwrap());
        assert_eq!(added, (false, true));
        assert_eq!(data.check(), (false, false));
        fs::remove_dir(&path).unwrap();
        assert_eq!(data.check(), (true, true));
    }

    /// The listing does not show streams, so the file is still opened.
    #[test]
    fn an_extra_stream_is_refused() {
        let data = Data::new("stream");
        // One that fits in what is read beside the unnamed one, and one that does not.
        for name in ["extra", &"n".repeat(200)] {
            assert_eq!(data.check(), (true, true));
            let stream = data.path(&format!("{NAME}:{name}"));
            fs::write(&stream, b"kept").unwrap();
            assert_eq!(data.check(), (false, true), "{name}");
            assert_eq!(fs::read(&stream).unwrap(), b"kept");
            fs::remove_file(&stream).unwrap();
        }
    }

    /// Whatever is wrong with the file or beside it. Only a folder without any entry is
    /// empty.
    #[test]
    fn anything_but_the_expected_file_is_not_taken_for_an_empty_folder() {
        let data = Data::new("observe");
        let (path, other) = (data.path(NAME), data.path(OTHER));
        let observe = || data.observe(NAME, data.id, || {});
        assert_eq!(observe(), (ONLY_FILE, true));
        // Another ID, name, owner or rules.
        assert_eq!(data.observe(NAME, data.id ^ 1, || {}), (None, false));
        for leaf in ["Data", OTHER] {
            assert_eq!(data.observe(leaf, data.id, || {}), (None, false), "{leaf}");
        }
        let folder = data.folder.as_handle();
        let matched = |file: BorrowedHandle<'_>| matches_data_file(file, &SERVICE);
        assert_eq!(only_file_or_empty(folder, NAME, data.id, matched), None);
        // In use.
        let open = File::open(&path).unwrap();
        assert_eq!(observe(), (None, false));
        drop(open);
        let stream = data.path(&format!("{NAME}:extra"));
        fs::write(&stream, b"").unwrap();
        assert_eq!(observe(), (None, true));
        fs::remove_file(&stream).unwrap();
        // A file added after the first listing, then found at once, then alone.
        let added = data.observe(NAME, data.id, || fs::write(&other, b"").unwrap());
        assert_eq!(added, (None, true));
        assert_eq!(observe(), (None, false));
        fs::rename(&path, data.fixture.path(OTHER)).unwrap();
        assert_eq!(observe(), (None, false));
        fs::remove_file(&other).unwrap();
        // The file still exists elsewhere, which an empty folder does not show.
        assert_eq!(observe(), (EMPTY, false));
        fs::rename(data.fixture.path(OTHER), &path).unwrap();
        assert_eq!(observe(), (ONLY_FILE, true));
    }

    #[test]
    fn only_the_expected_file_is_removed() {
        let data = Data::new("remove");
        let (path, other) = (data.path(NAME), data.path(OTHER));
        fs::write(&path, b"kept").unwrap();
        // Another ID, or a file that was added after the first listing.
        assert!(!data.remove(data.id ^ 1, || {}));
        assert!(!data.remove(data.id, || fs::write(&other, b"added").unwrap()));
        assert_eq!(fs::read(&path).unwrap(), b"kept");
        assert_eq!(fs::read(&other).unwrap(), b"added");
        fs::remove_file(&other).unwrap();
        // Still the same file, and nothing was left to happen later.
        assert_eq!(data.check(), (true, true));
        assert!(data.remove(data.id, || {}));
        assert_eq!(fs::read_dir(data.fixture.path(NAME)).unwrap().count(), 0);
        assert_eq!(data.observe(NAME, data.id, || {}), (EMPTY, false));
        // Nothing is left to check or remove.
        assert!(!only_file(data.folder.as_handle(), NAME, data.id, |_| true));
        assert!(!data.remove(data.id, || {}));
        // A new file of that name is not the one that was expected.
        fs::write(&path, b"new").unwrap();
        assert_eq!(data.observe(NAME, data.id, || {}), (None, false));
        assert!(!data.remove(data.id, || {}));
        assert_eq!(fs::read(&path).unwrap(), b"new");
    }

    /// It passes every check here, so only Windows refuses it.
    #[test]
    fn a_read_only_file_is_not_removed_and_stays_read_only() {
        let data = Data::new("read-only");
        let path = data.path(NAME);
        let writable = fs::metadata(&path).unwrap().permissions();
        let mut read_only = writable.clone();
        read_only.set_readonly(true);
        fs::set_permissions(&path, read_only.clone()).unwrap();
        assert_eq!(data.check(), (true, true));
        assert_eq!(data.observe(NAME, data.id, || {}), (ONLY_FILE, true));
        assert!(!data.remove(data.id, || {}));
        assert_eq!(fs::metadata(&path).unwrap().permissions(), read_only);
        fs::set_permissions(&path, writable).unwrap();
        assert_eq!(data.check(), (true, true));
    }

    /// Such a handle does not conflict, but Windows keeps the file until it is closed.
    #[test]
    fn a_file_that_is_still_listed_after_its_removal_is_not_reported_as_removed() {
        let data = Data::new("pending");
        let attributes = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0)
            .open(data.path(NAME))
            .unwrap();
        assert!(!data.remove(data.id, || {}));
        // It cannot be opened any more, which does not make the folder empty.
        assert_eq!(data.observe(NAME, data.id, || {}), (None, false));
        drop(attributes);
        assert_eq!(data.observe(NAME, data.id, || {}), (EMPTY, false));
    }
}

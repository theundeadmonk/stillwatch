//! A worker whose sink commits each record to a temporary SQLite database.
//!
//! This shows that a worker can store what it takes, that a failed write ends it
//! with the earlier rows intact, and that a replacement can then store the files
//! that are seen again. The table is a small fixture, not the format of any real
//! inventory, and every value here is made up. The paths are too, or those of
//! generated files.
//!
//! Each row also keeps its place in the order of successful saves. Workers run
//! one after another here, so that is the order in which those were offered.
//! It is not when anything launched, nor a sign that no record is missing. The
//! tests reopen a database that was closed cleanly, never one left by a crash.
//!
//! A row holds the last check of its file and, apart from it, the versions of
//! the last complete one. An incomplete or failed check leaves those as they
//! were, under the order of the save they came from. They are what was once read
//! at that path, not proof that the same file is still there. The worker is told
//! of a failed check only by its route and path, so its row has no other facts.
//!
//! A database has two limits in pages. From the lower one on, the sink refuses
//! a record whose key has no row yet and goes on, so that the known rows can
//! still be refreshed. SQLite itself keeps the file from growing past the upper
//! one, where a write that needs more room fails and ends the worker. As the
//! worker takes a refused record as handled, its clean end does not say that
//! every record was saved. Only what the sink shows for each one does.
//!
//! The sink opens the database anew for each record, so a handle never leaves
//! the thread that opened it. Nothing here changes SQLite's process-wide
//! settings, which tests/sqlite_build.rs checks in a process of its own.

use super::{
    Offer, Worker,
    tests::{bare, next, reap, until},
};
use crate::{
    Inspected, Outcome, Route,
    candidates::tests::{Fixture, set_attributes},
    delivery::worker::tests::{bounded, wait},
    inspect::{FileFacts, Inspector, Mode},
    install,
    pe::{FixedVersions, listed_fixture},
    tests::{LISTED, LISTED_FIXED, sight, summary},
};
use libsqlite3_sys::*;
use std::{
    ffi::{CStr, CString, c_int},
    fs::{self, File},
    marker::PhantomData,
    os::windows::fs::MetadataExt,
    ptr::{null, null_mut},
    slice,
    sync::mpsc::{Receiver, TryRecvError, channel},
};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_OFFLINE};

/// The only `user_version` the sink writes to.
const FORMAT: i64 = 3;
/// The page size of every database here, in bytes. SQLite may choose a larger
/// one by itself, and it is fixed once the first table is made.
const PAGE: u32 = 4096;
const SET_PAGE: &CStr = c"PRAGMA page_size = 4096";
/// Each `_bits` column holds an unsigned value as the signed integer of the same
/// bits, so none of them sorts by value.
/// `saved` is the value `counter` had when the row was last written, and
/// `versions_saved` the one it had when the four columns after it were.
const CREATE: &CStr = c"BEGIN;
    CREATE TABLE file (
        scope INTEGER NOT NULL,
        live INTEGER NOT NULL CHECK (live IN (0, 1)),
        path TEXT NOT NULL,
        outcome TEXT NOT NULL,
        size_bits INTEGER,
        created_bits INTEGER,
        saved INTEGER NOT NULL CHECK (saved > 0),
        versions_saved INTEGER,
        file_version TEXT,
        product_version TEXT,
        fixed_file_bits INTEGER,
        fixed_product_bits INTEGER,
        PRIMARY KEY (scope, live, path)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE counter (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        last INTEGER NOT NULL CHECK (last >= 0)
    ) STRICT;
    INSERT INTO counter (id, last) VALUES (1, 0);
    PRAGMA user_version = 3;
    COMMIT";
/// Past the largest integer this fails, as the column takes no other number.
const ADVANCE: &CStr = c"UPDATE counter SET last = last + 1";
const INSERT: &CStr = c"INSERT INTO file (scope, live, path, outcome, size_bits, created_bits,
        saved, versions_saved,
        file_version, product_version, fixed_file_bits, fixed_product_bits)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6,
        (SELECT last FROM counter), iif(?4 = 'complete', (SELECT last FROM counter), NULL),
        ?7, ?8, ?9, ?10)";
/// The versions are replaced together, even by none, or not at all.
const UPSERT: &CStr = c"INSERT INTO file (scope, live, path, outcome, size_bits, created_bits,
        saved, versions_saved,
        file_version, product_version, fixed_file_bits, fixed_product_bits)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6,
        (SELECT last FROM counter), iif(?4 = 'complete', (SELECT last FROM counter), NULL),
        ?7, ?8, ?9, ?10)
    ON CONFLICT (scope, live, path)
    DO UPDATE SET outcome = excluded.outcome, size_bits = excluded.size_bits,
        created_bits = excluded.created_bits, saved = excluded.saved,
        versions_saved = iif(excluded.outcome = 'complete',
            excluded.versions_saved, file.versions_saved),
        file_version = iif(excluded.outcome = 'complete',
            excluded.file_version, file.file_version),
        product_version = iif(excluded.outcome = 'complete',
            excluded.product_version, file.product_version),
        fixed_file_bits = iif(excluded.outcome = 'complete',
            excluded.fixed_file_bits, file.fixed_file_bits),
        fixed_product_bits = iif(excluded.outcome = 'complete',
            excluded.fixed_product_bits, file.fixed_product_bits)";
const SELECT: &CStr = c"SELECT scope, live, path, outcome, size_bits, created_bits,
        saved, versions_saved,
        file_version, product_version, fixed_file_bits, fixed_product_bits
    FROM file ORDER BY scope, live, path";

/// Finds a row by its whole primary key.
const KNOWN: &CStr = c"SELECT 1 FROM file WHERE scope = ?1 AND live = ?2 AND path = ?3";

/// How large a database may get, in pages of `PAGE` bytes.
#[derive(Clone, Copy)]
struct Limits {
    /// From this size on, only keys that have a row are saved.
    pause: u32,
    /// The size that no write may exceed.
    max: u32,
}

/// 64 and 128 MiB.
const LIMITS: Limits = Limits {
    pause: (64 << 20) / PAGE,
    max: (128 << 20) / PAGE,
};

/// An open handle, or the handle that a failed open still has to close.
struct Database(*mut sqlite3);

impl Database {
    /// Opens an existing file. `access` never lets SQLite create one.
    fn open(file: &CStr, access: c_int) -> Self {
        let mut db = null_mut();
        let flags = access | SQLITE_OPEN_PRIVATECACHE | SQLITE_OPEN_EXRESCODE;
        // SAFETY: the name is a valid C string, `db` is a valid out pointer
        // and a null VFS name selects the default one.
        let status = unsafe { sqlite3_open_v2(file.as_ptr(), &mut db, flags, null()) };
        let database = Self(db);
        assert_eq!(status, SQLITE_OK, "open");
        database
    }

    fn run(&self, sql: &'static CStr) {
        // SAFETY: the connection is open, `sql` is a valid C string, and
        // SQLite accepts null for the callback, its context and the message.
        let status = unsafe { sqlite3_exec(self.0, sql.as_ptr(), None, null_mut(), null_mut()) };
        assert_eq!(status, SQLITE_OK, "{sql:?}");
    }

    fn prepare(&self, sql: &CStr) -> Statement<'_> {
        let mut statement = null_mut();
        // SAFETY: the connection is open, `sql` is a valid C string, read up
        // to its end, `statement` is a valid out pointer, and SQLite accepts
        // null for the tail.
        let status =
            unsafe { sqlite3_prepare_v2(self.0, sql.as_ptr(), -1, &mut statement, null_mut()) };
        let statement = Statement(statement, PhantomData);
        assert_eq!(status, SQLITE_OK, "prepare {sql:?}");
        statement
    }

    /// The integer in the first row that `sql` gives.
    fn number(&self, sql: &CStr) -> i64 {
        let mut statement = self.prepare(sql);
        assert_eq!(statement.step(), SQLITE_ROW, "{sql:?}");
        let number = statement.integer(0);
        assert_eq!(statement.finish(), SQLITE_OK);
        number
    }

    fn format(&self) -> i64 {
        self.number(c"PRAGMA user_version")
    }

    fn pages(&self) -> i64 {
        self.number(c"PRAGMA page_count")
    }

    /// Keeps this connection from growing the file past `max` pages. Fails if
    /// it is larger already, as SQLite then answers with its size instead.
    fn limit(&self, max: u32) {
        assert_eq!(self.number(c"PRAGMA page_size"), i64::from(PAGE));
        let sql = CString::new(format!("PRAGMA max_page_count = {max}")).unwrap();
        assert_eq!(self.number(&sql), i64::from(max), "page limit");
    }

    /// Whether exactly the scope, route and path of `row` have a row.
    fn knows(&self, row: &Row) -> bool {
        let mut statement = self.prepare(KNOWN);
        statement.bind_key(row);
        let code = statement.step();
        assert!(matches!(code, SQLITE_ROW | SQLITE_DONE), "find: {code}");
        assert_eq!(statement.finish(), SQLITE_OK);
        code == SQLITE_ROW
    }

    /// Runs `sql` with the values of `row` and returns the extended result
    /// code, `SQLITE_DONE` if it succeeded.
    fn write(&self, sql: &'static CStr, row: &Row) -> c_int {
        let mut statement = self.prepare(sql);
        statement.bind_key(row);
        let (outcome, facts, versions) = match &row.check {
            Check::Complete { facts, versions } => ("complete", Some(facts), Some(versions)),
            Check::Partial { facts } => ("partial", Some(facts), None),
            Check::Failed => ("failed", None, None),
        };
        statement.bind_text(4, outcome);
        // A parameter that is not bound is NULL.
        if let Some(facts) = facts {
            statement.bind_integer(5, facts.size.cast_signed());
            statement.bind_integer(6, facts.created.cast_signed());
        }
        if let Some(versions) = versions {
            if let Some(text) = &versions.file {
                statement.bind_text(7, text);
            }
            if let Some(text) = &versions.product {
                statement.bind_text(8, text);
            }
            if let Some(fixed) = versions.fixed {
                statement.bind_integer(9, pack(fixed.file));
                statement.bind_integer(10, pack(fixed.product));
            }
        }
        let code = statement.step();
        // Finalizing repeats the error of a failed step.
        let finished = if code == SQLITE_DONE { SQLITE_OK } else { code };
        assert_eq!(statement.finish(), finished);
        code
    }

    /// Every row, sorted by scope, then route, then the bytes of the path.
    fn rows(&self) -> Vec<Saved> {
        let mut statement = self.prepare(SELECT);
        let mut rows = Vec::new();
        loop {
            match statement.step() {
                SQLITE_ROW => rows.push(statement.saved()),
                code => {
                    assert_eq!(code, SQLITE_DONE);
                    break;
                }
            }
        }
        assert_eq!(statement.finish(), SQLITE_OK);
        rows
    }

    fn in_transaction(&self) -> bool {
        // SAFETY: the connection is open.
        unsafe { sqlite3_get_autocommit(self.0) == 0 }
    }

    /// Closes the file and fails if SQLite could not.
    fn close(mut self) {
        // SAFETY: the connection is open, and no statement can outlive it.
        let status = unsafe { sqlite3_close(self.0) };
        assert_eq!(status, SQLITE_OK, "close");
        self.0 = null_mut();
    }
}

impl Drop for Database {
    /// Only cleans up after a failed assertion, as `close` leaves null.
    fn drop(&mut self) {
        // SAFETY: this value owns the handle, and SQLite ignores a null one.
        unsafe { sqlite3_close(self.0) };
    }
}

/// A prepared statement, which has to go before its connection does.
struct Statement<'a>(*mut sqlite3_stmt, PhantomData<&'a Database>);

impl Statement<'_> {
    fn bind_integer(&mut self, index: c_int, value: i64) {
        // SAFETY: the statement is prepared.
        let status = unsafe { sqlite3_bind_int64(self.0, index, value) };
        assert_eq!(status, SQLITE_OK, "bind {index}");
    }

    fn bind_text(&mut self, index: c_int, text: &str) {
        let length = c_int::try_from(text.len()).unwrap();
        // SAFETY: the statement is prepared, `text` is valid for `length`
        // bytes, and SQLite makes its own copy before this returns.
        let status = unsafe {
            sqlite3_bind_text(
                self.0,
                index,
                text.as_ptr().cast(),
                length,
                SQLITE_TRANSIENT(),
            )
        };
        assert_eq!(status, SQLITE_OK, "bind {index}");
    }

    /// Binds the primary key of `row` to the first three parameters.
    fn bind_key(&mut self, row: &Row) {
        self.bind_integer(1, row.scope);
        self.bind_integer(2, i64::from(row.route == Route::Live));
        self.bind_text(3, &row.path);
    }

    fn step(&mut self) -> c_int {
        // SAFETY: the statement is prepared.
        unsafe { sqlite3_step(self.0) }
    }

    /// Fails unless the statement is on a row that has `column`, as SQLite
    /// leaves reading any other undefined.
    fn check(&self, column: c_int) {
        // SAFETY: the statement is prepared. Without a row the count is 0.
        let columns = unsafe { sqlite3_data_count(self.0) };
        assert!((0..columns).contains(&column), "no column {column}");
    }

    fn integer(&self, column: c_int) -> i64 {
        self.nullable(column).unwrap()
    }

    /// The integer, or `None` for NULL, which SQLite would read as 0.
    fn nullable(&self, column: c_int) -> Option<i64> {
        self.check(column);
        // SAFETY: the statement is on a row that has this column.
        match unsafe { sqlite3_column_type(self.0, column) } {
            SQLITE_NULL => None,
            // SAFETY: as above.
            SQLITE_INTEGER => Some(unsafe { sqlite3_column_int64(self.0, column) }),
            other => panic!("type {other} in column {column}"),
        }
    }

    /// The integers in `column` and the next one, or `None` if both are NULL.
    fn pair(&self, column: c_int) -> Option<(i64, i64)> {
        let (first, second) = (self.nullable(column), self.nullable(column + 1));
        assert_eq!(first.is_some(), second.is_some(), "half a pair");
        first.zip(second)
    }

    /// A copy of the text, or `None` for NULL.
    fn text(&self, column: c_int) -> Option<String> {
        self.check(column);
        // SAFETY: the statement is on a row that has this column. The length
        // is asked for after the text, as SQLite requires, and the text is
        // copied before any later call could make it invalid.
        let bytes = unsafe {
            if sqlite3_column_type(self.0, column) == SQLITE_NULL {
                return None;
            }
            let text = sqlite3_column_text(self.0, column);
            assert!(!text.is_null(), "out of memory");
            let length = sqlite3_column_bytes(self.0, column);
            slice::from_raw_parts(text, usize::try_from(length).unwrap()).to_vec()
        };
        Some(String::from_utf8(bytes).unwrap())
    }

    /// The current row of `SELECT`. Fails if its columns contradict each other.
    fn saved(&self) -> Saved {
        let saved = self.integer(6);
        let facts = self.pair(4).map(|(size, created)| Facts {
            size: size.cast_unsigned(),
            created: created.cast_unsigned(),
        });
        let versions = Versions {
            file: self.text(8),
            product: self.text(9),
            fixed: self.pair(10).map(|(file, product)| FixedVersions {
                file: unpack(file),
                product: unpack(product),
            }),
        };
        let versions_saved = self.nullable(7);
        assert!(
            versions_saved.is_some() || versions == Versions::default(),
            "versions without an order"
        );
        let versions = versions_saved.map(|order| (order, versions));
        let (check, previous) = match (self.text(3).unwrap().as_str(), facts, versions) {
            ("complete", Some(facts), Some((order, versions))) if order == saved => {
                (Check::Complete { facts, versions }, None)
            }
            ("partial", Some(facts), previous) => (Check::Partial { facts }, previous),
            ("failed", None, previous) => (Check::Failed, previous),
            other => panic!("contradictory row: {other:?}"),
        };
        if let Some((order, _)) = &previous {
            assert!((1..saved).contains(order), "previous versions not older");
        }
        Saved {
            saved,
            row: Row {
                scope: self.integer(0),
                route: match self.integer(1) {
                    0 => Route::Startup,
                    _ => Route::Live,
                },
                path: self.text(2).unwrap(),
                check,
            },
            previous,
        }
    }

    /// Finalizes the statement and returns the result code.
    fn finish(mut self) -> c_int {
        // SAFETY: the statement is prepared, and forgotten right after.
        let status = unsafe { sqlite3_finalize(self.0) };
        self.0 = null_mut();
        status
    }
}

impl Drop for Statement<'_> {
    /// Only cleans up after a failed assertion, as `finish` leaves null.
    fn drop(&mut self) {
        // SAFETY: this value owns the statement, and SQLite ignores a null one.
        unsafe { sqlite3_finalize(self.0) };
    }
}

/// The bits of a version number, its first part highest.
fn pack(parts: [u16; 4]) -> i64 {
    let bits = parts
        .iter()
        .fold(0, |bits, &part| bits << 16 | u64::from(part));
    bits.cast_signed()
}

fn unpack(bits: i64) -> [u16; 4] {
    [48, 32, 16, 0].map(|shift| (bits >> shift) as u16)
}

/// The facts of an inspected file that are kept.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Facts {
    size: u64,
    created: u64,
}

/// The versions one complete inspection found, where `None` is one the file
/// does not have. The texts say nothing about the numbers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Versions {
    file: Option<String>,
    product: Option<String>,
    fixed: Option<FixedVersions>,
}

/// How one check of a file went.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Check {
    Complete {
        facts: Facts,
        versions: Versions,
    },
    /// The versions could not be read completely.
    Partial {
        facts: Facts,
    },
    /// The file could not be inspected at all.
    Failed,
}

/// One check to save, under the scope of its worker.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Row {
    scope: i64,
    route: Route,
    path: String,
    check: Check,
}

impl Row {
    fn new(scope: i64, outcome: &Outcome<'_>) -> Self {
        match outcome {
            Outcome::Inspected(seen) => Self::of(scope, seen),
            Outcome::Failed { route, path } => Self {
                scope,
                route: *route,
                path: (*path).into(),
                check: Check::Failed,
            },
        }
    }

    fn of(scope: i64, seen: &Inspected<'_>) -> Self {
        let facts = Facts {
            size: seen.facts.size,
            created: seen.facts.created,
        };
        let check = if seen.incomplete {
            Check::Partial { facts }
        } else {
            let versions = Versions {
                file: seen.file_version.map(Into::into),
                product: seen.product_version.map(Into::into),
                fixed: seen.fixed,
            };
            Check::Complete { facts, versions }
        };
        Self {
            scope,
            route: seen.route,
            path: seen.path.into(),
            check,
        }
    }
}

/// A row as read back.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Saved {
    /// The save order of `row`.
    saved: i64,
    row: Row,
    /// The versions of the last complete check of this key and their own save
    /// order. `None` if there was none, or if `row` is that check.
    previous: Option<(i64, Versions)>,
}

/// The check saved last for exactly this scope and path, and its route. Leaves
/// out any previous versions, which may be older than those of the other route.
fn latest_check<'a>(rows: &'a [Saved], scope: i64, path: &str) -> Option<(Route, &'a Check)> {
    rows.iter()
        .filter(|kept| kept.row.scope == scope && kept.row.path == path)
        .max_by_key(|kept| kept.saved)
        .map(|kept| (kept.row.route, &kept.row.check))
}

/// Why the sink refused a record. Only made once its database is closed.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Format(i64),
    /// The key has no row, and the database is too large to take new ones.
    Paused,
    /// The extended result code of the failed write, and whether a transaction
    /// was open after it and after the rollback, which is left out if SQLite
    /// has already rolled back by itself.
    Write {
        code: c_int,
        open: bool,
        open_after_rollback: bool,
    },
}

/// Commits `row` with each of `writes` in one transaction, under one new save
/// order, or changes nothing.
/// Any other failure panics, so that it cannot pass for a refusal.
fn commit(file: &CStr, writes: &[&'static CStr], row: &Row) -> Result<(), Refusal> {
    commit_within(file, LIMITS, writes, row)
}

/// Like `commit`, for a database with other limits.
fn commit_within(
    file: &CStr,
    limits: Limits,
    writes: &[&'static CStr],
    row: &Row,
) -> Result<(), Refusal> {
    let db = Database::open(file, SQLITE_OPEN_READWRITE);
    let format = db.format();
    if format != FORMAT {
        db.close();
        return Err(Refusal::Format(format));
    }
    // Not kept in the file, so every connection that writes needs it.
    db.limit(limits.max);
    db.run(c"BEGIN IMMEDIATE");
    if db.pages() >= i64::from(limits.pause) && !db.knows(row) {
        db.run(c"ROLLBACK");
        assert!(!db.in_transaction());
        db.close();
        return Err(Refusal::Paused);
    }
    db.run(ADVANCE);
    for sql in writes {
        let code = db.write(sql, row);
        if code != SQLITE_DONE {
            let open = db.in_transaction();
            // SQLite may have rolled back already, and fails if told to again.
            if open {
                db.run(c"ROLLBACK");
            }
            let open_after_rollback = db.in_transaction();
            db.close();
            return Err(Refusal::Write {
                code,
                open,
                open_after_rollback,
            });
        }
        // The key is unique, so this check has replaced any earlier one.
        let staged = db.rows().iter().any(|kept| kept.row == *row);
        assert!(db.in_transaction() && staged, "not staged");
    }
    db.run(c"COMMIT");
    assert!(!db.in_transaction());
    db.close();
    Ok(())
}

/// A database in a folder of its own. Holds no handle to either.
struct Store {
    folder: Fixture,
    file: CString,
    /// What the workers started here keep to.
    limits: Limits,
}

impl Store {
    const NAME: &str = "store-\u{e9}\u{540d}.db";

    fn new(label: &str) -> Self {
        let folder = Fixture::new(label);
        let path = folder.path(Self::NAME);
        // SQLite takes an empty file for an empty database.
        File::create_new(&path).unwrap();
        let file = CString::new(path.to_str().unwrap()).unwrap();
        let db = Database::open(&file, SQLITE_OPEN_READWRITE);
        db.run(SET_PAGE);
        db.run(CREATE);
        db.close();
        Self {
            folder,
            file,
            limits: LIMITS,
        }
    }

    /// Starts a worker for `scope` that shows how each save went once its
    /// database is closed. It goes on after a pause, but no other refusal.
    fn start(
        &self,
        scope: i64,
        writes: &'static [&'static CStr],
    ) -> (Worker, Receiver<Result<(), Refusal>>) {
        let (file, limits) = (self.file.clone(), self.limits);
        let (show, saves) = channel();
        let worker = Worker::start(move |outcome| {
            let saved = commit_within(&file, limits, writes, &Row::new(scope, &outcome));
            // To the worker this means handled, which is not always saved.
            let handled = match &saved {
                Ok(()) | Err(Refusal::Paused) => Ok(()),
                Err(_) => Err(()),
            };
            show.send(saved).unwrap();
            handled
        });
        (worker.unwrap(), saves)
    }

    /// Offers `items` to a new worker for `scope`, which ends before this
    /// returns. Gives whether it ended clean, and what its sink refused.
    fn deliver(
        &self,
        scope: i64,
        writes: &'static [&'static CStr],
        items: &[Inspected<'_>],
    ) -> (bool, Vec<Refusal>) {
        let (mut worker, saves) = self.start(scope, writes);
        let offers: Vec<_> = items.iter().map(|item| worker.offer(item)).collect();
        let clean = reap(worker.close());
        // Checked only now, so that no failure leaves the file in use.
        assert!(offers.iter().all(|offer| *offer == Offer::Queued));
        (clean, saves.iter().filter_map(Result::err).collect())
    }

    /// Every row, read through a new connection that cannot write.
    fn rows(&self) -> Vec<Saved> {
        let db = Database::open(&self.file, SQLITE_OPEN_READONLY);
        assert_eq!(db.format(), FORMAT);
        let rows = db.rows();
        db.close();
        rows
    }

    /// What `sql` gives through a new connection that cannot write.
    fn number(&self, sql: &CStr) -> i64 {
        let db = Database::open(&self.file, SQLITE_OPEN_READONLY);
        let number = db.number(sql);
        db.close();
        number
    }

    fn pages(&self) -> u32 {
        self.number(c"PRAGMA page_count").try_into().unwrap()
    }

    /// Removes the folder, which fails while anything has the file open.
    fn remove(self) {
        let folder = self.folder.0.clone();
        drop(self);
        assert!(!folder.try_exists().unwrap(), "not removed");
    }
}

/// Facts that differ from those of `bare` only in the size.
fn sized(size: u64) -> FileFacts {
    FileFacts {
        size,
        ..*bare("").facts
    }
}

/// A row without previous versions.
fn alone(saved: i64, row: Row) -> Saved {
    Saved {
        saved,
        row,
        previous: None,
    }
}

#[test]
fn a_clean_drain_leaves_the_last_values_of_each_scope_route_and_path() {
    bounded(|| {
        let store = Store::new("store-clean");
        let (small, zero) = (sized(7), sized(0));
        // In the order of the rows: route first, then the bytes of the path.
        let first = [
            Inspected {
                route: Route::Startup,
                facts: &small,
                file_version: Some("1.0"),
                ..bare(r"C:\App\Tool.exe")
            },
            Inspected {
                facts: &small,
                file_version: Some("2.0 \u{1f600}"),
                ..bare(r"C:\App\Tool.exe")
            },
            Inspected {
                facts: &zero,
                ..bare(r"C:\App\tool.exe")
            },
            // The same letter in two forms, which must stay two paths.
            bare("C:\\e\u{301}\\\u{1f600}.exe"),
            bare("C:\\\u{e9}\\\u{1f600}.exe"),
        ];
        let other = [Inspected {
            facts: &zero,
            file_version: Some("3.0"),
            ..bare(r"C:\App\Tool.exe")
        }];
        assert_eq!(store.deliver(1, &[UPSERT], &first), (true, vec![]));
        assert_eq!(store.deliver(2, &[UPSERT], &other), (true, vec![]));
        // Spelled out, as `Row::of` is part of what is tested.
        let row = |scope, route, path: &str, size, version: Option<&str>| Row {
            scope,
            route,
            path: path.into(),
            check: Check::Complete {
                facts: Facts {
                    size,
                    created: 1 << 63,
                },
                versions: Versions {
                    file: version.map(Into::into),
                    ..Versions::default()
                },
            },
        };
        let (startup, live) = (Route::Startup, Route::Live);
        let mut rows = [
            alone(1, row(1, startup, r"C:\App\Tool.exe", 7, Some("1.0"))),
            alone(
                2,
                row(1, live, r"C:\App\Tool.exe", 7, Some("2.0 \u{1f600}")),
            ),
            alone(3, row(1, live, r"C:\App\tool.exe", 0, None)),
            alone(
                4,
                row(1, live, "C:\\e\u{301}\\\u{1f600}.exe", u64::MAX, None),
            ),
            alone(5, row(1, live, "C:\\\u{e9}\\\u{1f600}.exe", u64::MAX, None)),
            alone(6, row(2, live, r"C:\App\Tool.exe", 0, Some("3.0"))),
        ];
        assert_eq!(store.rows(), rows);

        // Another size and no version, for one key among similar ones.
        let last = [bare(r"C:\App\Tool.exe")];
        assert_eq!(store.deliver(1, &[UPSERT], &last), (true, vec![]));
        rows[1] = alone(7, row(1, live, r"C:\App\Tool.exe", u64::MAX, None));
        assert_eq!(store.rows(), rows);
        store.remove();
    });
}

#[test]
fn the_last_save_of_a_path_is_known_across_routes_after_a_clean_reopen() {
    bounded(|| {
        let store = Store::new("store-order");
        let path = r"C:\App\Tool.exe";
        // The startup record, then the live one.
        let seen = [
            Inspected {
                route: Route::Startup,
                file_version: Some("1.0"),
                ..bare(path)
            },
            Inspected {
                file_version: Some("2.0"),
                ..bare(path)
            },
        ];
        assert_eq!(store.deliver(1, &[UPSERT], &seen), (true, vec![]));
        let rows = store.rows();
        let expected = [
            alone(1, Row::of(1, &seen[0])),
            alone(2, Row::of(1, &seen[1])),
        ];
        assert_eq!(rows, expected);
        let live = Row::of(1, &seen[1]).check;
        assert_eq!(latest_check(&rows, 1, path), Some((Route::Live, &live)));

        // The same startup record again, which only its order can put last.
        assert_eq!(store.deliver(1, &[UPSERT], &seen[..1]), (true, vec![]));
        // Later saves of a path that differs in case, and in another scope.
        let case = [Inspected {
            file_version: Some("8.0"),
            ..bare(r"C:\App\tool.exe")
        }];
        let other = [Inspected {
            file_version: Some("9.0"),
            ..bare(path)
        }];
        assert_eq!(store.deliver(1, &[UPSERT], &case), (true, vec![]));
        assert_eq!(store.deliver(2, &[UPSERT], &other), (true, vec![]));
        let rows = store.rows();
        let expected = [
            alone(3, Row::of(1, &seen[0])),
            alone(2, Row::of(1, &seen[1])),
            alone(4, Row::of(1, &case[0])),
            alone(5, Row::of(2, &other[0])),
        ];
        assert_eq!(rows, expected);
        let startup = Row::of(1, &seen[0]).check;
        assert_eq!(
            latest_check(&rows, 1, path),
            Some((Route::Startup, &startup))
        );
        store.remove();
    });
}

#[test]
fn a_write_that_fails_after_a_staged_one_leaves_the_earlier_rows_and_order() {
    bounded(|| {
        let store = Store::new("store-failed");
        let small = sized(7);
        let old = Inspected {
            facts: &small,
            file_version: Some("1.0"),
            ..bare(r"C:\App\a.exe")
        };
        let earlier = [old, bare(r"C:\App\b.exe")];
        assert_eq!(store.deliver(1, &[UPSERT], &earlier), (true, vec![]));
        let [a, b] = earlier.each_ref().map(|seen| Row::of(1, seen));
        let mut rows = [alone(1, a), alone(2, b)];
        assert_eq!(store.rows(), rows);

        // The first write replaces the row, and the second repeats its key.
        let new = [Inspected {
            file_version: Some("2.0"),
            ..bare(r"C:\App\a.exe")
        }];
        let refusal = Refusal::Write {
            code: SQLITE_CONSTRAINT_PRIMARYKEY,
            open: true,
            open_after_rollback: false,
        };
        let outcome = store.deliver(1, &[UPSERT, INSERT], &new);
        assert_eq!(outcome, (false, vec![refusal]));
        assert_eq!(store.rows(), rows);

        // The next save takes the number that the failed one gave back.
        assert_eq!(store.deliver(1, &[UPSERT], &new), (true, vec![]));
        rows[0] = alone(3, Row::of(1, &new[0]));
        assert_eq!(store.rows(), rows);
        store.remove();
    });
}

#[test]
fn a_bad_check_keeps_only_the_versions_of_the_last_complete_one() {
    bounded(|| {
        let store = Store::new("store-previous");
        let path = r"C:\App\Tool.exe";
        let seen = |size, created| FileFacts {
            created,
            ..sized(size)
        };
        // Both spelled out, as `Row::of` is part of what is tested.
        let facts = |size, created| Facts { size, created };
        let row = |route, check| Row {
            scope: 1,
            route,
            path: path.into(),
            check,
        };
        let startup = Check::Complete {
            facts: facts(5, 6),
            versions: Versions {
                product: Some("1".into()),
                ..Versions::default()
            },
        };
        let startup = alone(1, row(Route::Startup, startup));
        // The live row is as given, comes last, and never changes the other.
        let expect = |saved, check: Check, previous| {
            let live = Saved {
                saved,
                row: row(Route::Live, check.clone()),
                previous,
            };
            let rows = store.rows();
            assert_eq!(rows, [startup.clone(), live]);
            assert_eq!(latest_check(&rows, 1, path), Some((Route::Live, &check)));
        };
        let deliver =
            |item: Inspected<'_>| assert_eq!(store.deliver(1, &[UPSERT], &[item]), (true, vec![]));
        // No worker is running when this is called.
        let fail = || {
            let failed = row(Route::Live, Check::Failed);
            assert_eq!(commit(&store.file, &[UPSERT], &failed), Ok(()));
        };

        deliver(Inspected {
            route: Route::Startup,
            facts: &seen(5, 6),
            product_version: Some("1"),
            ..bare(path)
        });
        assert_eq!(store.rows(), slice::from_ref(&startup));
        // The versions of the startup row do not count as previous ones.
        fail();
        expect(2, Check::Failed, None);

        let high = FixedVersions {
            file: [32769, 2, 3, 65535],
            product: [65534, 32768, 32767, 0],
        };
        deliver(Inspected {
            facts: &seen(7, 0x8000_0000_0000_0011),
            file_version: Some("9.1 (live)"),
            product_version: Some("2026 R1"),
            fixed: Some(high),
            ..bare(path)
        });
        let first = Versions {
            file: Some("9.1 (live)".into()),
            product: Some("2026 R1".into()),
            fixed: Some(high),
        };
        let complete = Check::Complete {
            facts: facts(7, 0x8000_0000_0000_0011),
            versions: first.clone(),
        };
        expect(3, complete.clone(), None);
        let db = Database::open(&store.file, SQLITE_OPEN_READONLY);
        let mut statement = db.prepare(
            c"SELECT created_bits, fixed_file_bits, fixed_product_bits FROM file WHERE saved = 3",
        );
        assert_eq!(statement.step(), SQLITE_ROW);
        let bits = [0, 1, 2].map(|column| statement.integer(column).cast_unsigned());
        assert_eq!(statement.finish(), SQLITE_OK);
        db.close();
        let expected = [
            0x8000_0000_0000_0011,
            0x8001_0002_0003_FFFF,
            0xFFFE_8000_7FFF_0000,
        ];
        assert_eq!(bits, expected);

        // The first write stages this check, and the second repeats its key.
        let empty = seen(0, 0);
        let partial = Inspected {
            facts: &empty,
            incomplete: true,
            ..bare(path)
        };
        let refusal = Refusal::Write {
            code: SQLITE_CONSTRAINT_PRIMARYKEY,
            open: true,
            open_after_rollback: false,
        };
        let outcome = store.deliver(1, &[UPSERT, INSERT], &[Inspected { ..partial }]);
        assert_eq!(outcome, (false, vec![refusal]));
        expect(3, complete, None);

        // Facts of zero are not missing ones, and the order is used again.
        deliver(Inspected { ..partial });
        let zero = Check::Partial { facts: facts(0, 0) };
        expect(4, zero.clone(), Some((3, first.clone())));
        fail();
        expect(5, Check::Failed, Some((3, first)));

        // Lower numbers replace higher ones like any others.
        let low = FixedVersions {
            file: [0; 4],
            product: [0; 4],
        };
        deliver(Inspected {
            facts: &seen(8, u64::MAX),
            file_version: Some("0.1"),
            product_version: Some("2025"),
            fixed: Some(low),
            ..bare(path)
        });
        let second = Check::Complete {
            facts: facts(8, u64::MAX),
            versions: Versions {
                file: Some("0.1".into()),
                product: Some("2025".into()),
                fixed: Some(low),
            },
        };
        expect(6, second, None);

        // A complete check that found no versions leaves none to keep.
        deliver(Inspected {
            facts: &seen(9, 10),
            ..bare(path)
        });
        let none = Check::Complete {
            facts: facts(9, 10),
            versions: Versions::default(),
        };
        expect(7, none, None);
        deliver(partial);
        expect(8, zero, Some((7, Versions::default())));
        store.remove();
    });
}

#[test]
fn a_database_of_another_format_is_refused_unchanged() {
    bounded(|| {
        let store = Store::new("store-format");
        // The tables still fit, so only the check keeps the sink from writing.
        let db = Database::open(&store.file, SQLITE_OPEN_READWRITE);
        db.run(c"PRAGMA user_version = 2");
        db.close();
        let read = || fs::read(store.folder.path(Store::NAME)).unwrap();
        let before = read();
        let outcome = store.deliver(1, &[UPSERT], &[bare(r"C:\App\a.exe")]);
        assert_eq!(outcome, (false, vec![Refusal::Format(2)]));
        assert!(read() == before, "changed");
        store.remove();
    });
}

#[test]
fn a_large_database_refuses_new_keys_and_a_full_one_keeps_its_rows() {
    bounded(|| {
        let mut store = Store::new("store-limits");
        let (a, b) = (r"C:\App\a.exe", r"C:\App\b.exe");
        assert_eq!(
            store.deliver(1, &[UPSERT], &[bare(a), bare(b)]),
            (true, vec![])
        );
        let start = store.pages();
        store.limits.pause = start;

        // The longest versions there can be, which need a page of their own.
        let text = "\u{1f600}".repeat(256);
        let grown = |path| Inspected {
            file_version: Some(&text),
            product_version: Some(&text),
            ..bare(path)
        };
        let small = |path| Inspected {
            file_version: Some("1.0"),
            ..bare(path)
        };
        let (mut worker, saves) = store.start(1, &[UPSERT]);
        // The worker is idle once it has shown the result.
        let mut save = |item: Inspected<'_>| {
            assert_eq!(worker.offer(&item), Offer::Queued);
            (next(&saves), store.pages())
        };
        // At the limit, neither another case nor another route is known.
        assert_eq!(save(small(a)), (Ok(()), start));
        let paused = || Err(Refusal::Paused);
        assert_eq!(save(bare(r"C:\App\A.exe")), (paused(), start));
        let startup = Inspected {
            route: Route::Startup,
            ..bare(a)
        };
        assert_eq!(save(startup), (paused(), start));
        // A known one may still grow past the limit.
        let (saved, full) = save(grown(a));
        assert_eq!(saved, Ok(()));
        assert!(full > start, "{full} pages");
        assert_eq!(save(bare(r"C:\App\c.exe")), (paused(), full));
        // Clean, though three records were not saved.
        assert!(!worker.lost());
        assert!(reap(worker.close()));
        assert_eq!(saves.iter().count(), 0);
        // The refused ones took no number.
        let mut rows = [
            alone(4, Row::of(1, &grown(a))),
            alone(2, Row::of(1, &bare(b))),
        ];
        assert_eq!(store.rows(), rows);

        // Without a free page, the other key cannot grow within this size.
        assert_eq!(store.number(c"PRAGMA freelist_count"), 0);
        store.limits.max = full;
        let (clean, refusals) = store.deliver(1, &[UPSERT], &[grown(b)]);
        assert!(!clean);
        // Whether SQLite rolls back by itself is up to it.
        assert!(
            matches!(
                refusals[..],
                [Refusal::Write {
                    code: SQLITE_FULL,
                    open_after_rollback: false,
                    ..
                }]
            ),
            "{refusals:?}"
        );
        assert_eq!(store.rows(), rows);
        assert_eq!(store.pages(), full);

        // A new worker still saves what fits, under the next number.
        assert_eq!(store.deliver(1, &[UPSERT], &[small(b)]), (true, vec![]));
        rows[1] = alone(5, Row::of(1, &small(b)));
        assert_eq!(store.rows(), rows);
        assert_eq!(store.pages(), full);
        store.remove();
    });
}

/// The versions that `listed_fixture` claims, as a complete check saves them.
fn listed_versions() -> Versions {
    let [_, _, file, product] = LISTED.map(|text| text.map(Into::into));
    Versions {
        file,
        product,
        fixed: Some(LISTED_FIXED),
    }
}

/// What a complete check by `route` of the generated file at `path` must save.
fn listed(route: Route, path: &str) -> Row {
    let disk = fs::metadata(path).unwrap();
    Row {
        scope: 1,
        route,
        path: path.into(),
        check: Check::Complete {
            facts: Facts {
                size: disk.file_size(),
                created: disk.creation_time(),
            },
            versions: listed_versions(),
        },
    }
}

fn failed(route: Route, path: &str) -> Row {
    Row {
        scope: 1,
        route,
        path: path.into(),
        check: Check::Failed,
    }
}

#[test]
fn an_unchanged_file_replaces_its_failed_check_when_it_can_be_read_again() {
    bounded(|| {
        assert!(install(Inspector::new(Mode::Full)));
        let store = Store::new("store-recovered");
        let folder = Fixture::new("recovered");
        let file = folder.path("a.exe");
        let path = file.to_str().unwrap();
        fs::write(&file, listed_fixture()).unwrap();
        let complete = listed(Route::Live, path);
        let (mut worker, saves) = store.start(1, &[UPSERT]);
        assert!(sight(&mut worker, Route::Live, path).ends_with("\tnew\n"));
        assert_eq!(next(&saves), Ok(()));
        assert_eq!(store.rows(), [alone(1, complete.clone())]);

        set_attributes(&folder.0, FILE_ATTRIBUTE_OFFLINE.0);
        assert_eq!(sight(&mut worker, Route::Live, path), "");
        assert_eq!(next(&saves), Ok(()));
        let unread = Saved {
            saved: 2,
            row: failed(Route::Live, path),
            previous: Some((1, listed_versions())),
        };
        assert_eq!(store.rows(), [unread]);
        let warned = summary().unwrap();
        assert!(warned.contains("checked safely = 1"), "{warned}");

        // A retry that fails too is silent, and does not use up the next one.
        set_attributes(&folder.0, FILE_ATTRIBUTE_NORMAL.0);
        let writer = File::options().write(true).open(&file).unwrap();
        assert_eq!(sight(&mut worker, Route::Live, path), "");
        drop(writer);
        // Had the file's stamp changed, this would print a row for the change.
        assert_eq!(sight(&mut worker, Route::Live, path), "");
        assert_eq!(next(&saves), Ok(()));
        assert_eq!(store.rows(), [alone(3, complete)]);

        // That was the only retry due, and nothing was refused.
        assert_eq!(sight(&mut worker, Route::Live, path), "");
        assert_eq!(summary().unwrap(), warned);
        assert!(!worker.lost());
        assert!(reap(worker.close()));
        assert_eq!(saves.try_recv(), Err(TryRecvError::Disconnected));
        store.remove();
    });
}

#[test]
fn a_first_failed_check_has_no_facts_and_only_its_own_key_ends_the_wait() {
    bounded(|| {
        assert!(install(Inspector::new(Mode::Full)));
        let store = Store::new("store-first");
        let folder = Fixture::new("first");
        let paths = ["A.EXE", "a.exe"].map(|name| folder.path(name));
        let [upper, path] = paths.each_ref().map(|path| path.to_str().unwrap());
        let mut image = listed_fixture();
        fs::write(path, &image).unwrap();
        let (mut worker, saves) = store.start(1, &[UPSERT]);
        set_attributes(&folder.0, FILE_ATTRIBUTE_OFFLINE.0);
        assert_eq!(sight(&mut worker, Route::Live, path), "");
        assert_eq!(next(&saves), Ok(()));
        let unread = alone(1, failed(Route::Live, path));
        assert_eq!(store.rows(), slice::from_ref(&unread));

        // The same file is inspected in another case, then by another route.
        set_attributes(&folder.0, FILE_ATTRIBUTE_NORMAL.0);
        assert!(sight(&mut worker, Route::Live, upper).ends_with("\tnew\n"));
        assert_eq!(next(&saves), Ok(()));
        let other_case = alone(2, listed(Route::Live, upper));
        image.push(0);
        fs::write(path, &image).unwrap();
        assert!(sight(&mut worker, Route::Startup, path).contains("\tchanged "));
        assert_eq!(next(&saves), Ok(()));
        let startup = alone(3, listed(Route::Startup, path));
        assert_eq!(store.rows(), [startup.clone(), other_case.clone(), unread]);

        // Neither of them is due again, but the failed one still is, once.
        for (route, path) in [
            (Route::Live, upper),
            (Route::Startup, path),
            (Route::Live, path),
            (Route::Live, path),
        ] {
            assert_eq!(sight(&mut worker, route, path), "");
        }
        assert!(reap(worker.close()));
        assert_eq!(saves.iter().collect::<Vec<_>>(), [Ok(())]);
        let live = alone(4, listed(Route::Live, path));
        assert_eq!(store.rows(), [startup, other_case, live]);
        store.remove();
    });
}

#[test]
fn a_replacement_saves_unchanged_files_seen_again_after_a_failed_save() {
    bounded(|| {
        assert!(install(Inspector::new(Mode::Full)));
        let store = Store::new("store-replaced");
        let folder = Fixture::new("replaced");
        let paths = ["A.EXE", "a.exe", "b.exe", "c.exe"].map(|name| folder.path(name));
        let [upper, path, queued, unsent] = paths.each_ref().map(|path| path.to_str().unwrap());
        let mut image = listed_fixture();
        fs::write(path, &image).unwrap();
        let first = alone(1, listed(Route::Live, path));

        // The sink holds each record until released. Every save after the first
        // fails once it has staged its row.
        let database = store.file.clone();
        let (take, taken) = channel();
        let (gate, held) = channel();
        let (show, saves) = channel();
        let mut writes: &[&CStr] = &[UPSERT];
        let mut old = Worker::start(move |outcome| {
            take.send(()).unwrap();
            wait(&held);
            let saved = commit(&database, writes, &Row::new(1, &outcome));
            writes = &[UPSERT, INSERT];
            let result = saved.as_ref().map(|_| ()).map_err(|_| ());
            show.send(saved).unwrap();
            result
        })
        .unwrap();
        assert!(sight(&mut old, Route::Live, path).ends_with("\tnew\n"));
        next(&taken);
        gate.send(()).unwrap();
        assert_eq!(next(&saves), Ok(()));

        // The second version is held while another file is queued behind it.
        image.push(0);
        for path in [path, queued, unsent] {
            fs::write(path, &image).unwrap();
        }
        assert!(sight(&mut old, Route::Live, path).contains("\tchanged "));
        next(&taken);
        assert!(sight(&mut old, Route::Live, queued).ends_with("\tnew\n"));
        // Both were accepted, so from here only the worker's end is a loss.
        assert!(!old.lost());
        gate.send(()).unwrap();
        let refusal = Refusal::Write {
            code: SQLITE_CONSTRAINT_PRIMARYKEY,
            open: true,
            open_after_rollback: false,
        };
        assert_eq!(next(&saves), Err(refusal));
        until(|| old.lost());
        assert!(sight(&mut old, Route::Live, unsent).ends_with("\tnew\n"));
        assert!(!reap(old.close()));
        // The sink never got the queued file.
        assert_eq!(taken.iter().count(), 0);
        assert_eq!(saves.iter().count(), 0);
        assert_eq!(store.rows(), [first]);

        // Each route and spelling is due once, though the inspector tracks both
        // spellings as one file that has not changed.
        let (worker, saves) = store.start(1, &[UPSERT]);
        let mut worker = worker.recovering();
        let due = [
            (Route::Startup, path),
            (Route::Live, upper),
            (Route::Live, path),
            (Route::Live, queued),
            (Route::Live, unsent),
        ];
        for (route, path) in due {
            assert_eq!(sight(&mut worker, route, path), "");
            assert_eq!(next(&saves), Ok(()));
        }
        for (route, path) in due {
            assert_eq!(sight(&mut worker, route, path), "");
        }
        assert_eq!(summary(), None);
        // This says nothing of the old worker, whose loss stands.
        assert!(reap(worker.close()));
        assert_eq!(saves.iter().count(), 0);
        // The order goes on from the only earlier save, whose row was replaced.
        let rows: Vec<_> = (2..)
            .zip(due)
            .map(|(saved, (route, path))| alone(saved, listed(route, path)))
            .collect();
        assert_eq!(store.rows(), rows);
        store.remove();
    });
}

#[test]
fn a_failure_without_room_is_lost_but_the_file_is_read_again_with_room() {
    bounded(|| {
        assert!(install(Inspector::new(Mode::Full)));
        let store = Store::new("store-full");
        let folder = Fixture::new("full");
        let file = folder.path("a.exe");
        let path = file.to_str().unwrap();
        fs::write(&file, listed_fixture()).unwrap();
        let complete = listed(Route::Live, path);
        // The sink holds each filler until released, and saves only the file.
        let filler = bare("C:\\a.exe");
        let held_path = filler.path;
        let database = store.file.clone();
        let (gate, held) = channel();
        let (show, sunk) = channel();
        let mut worker = Worker::start(move |outcome| {
            let row = Row::new(1, &outcome);
            let is_filler = row.path == held_path;
            if !is_filler {
                commit(&database, &[UPSERT], &row).map_err(|_| ())?;
            }
            show.send(row.path).unwrap();
            if is_filler {
                wait(&held);
            }
            Ok(())
        })
        .unwrap();
        assert!(sight(&mut worker, Route::Live, path).ends_with("\tnew\n"));
        assert!(next(&sunk) == path);
        assert_eq!(worker.offer(&filler), Offer::Queued);
        assert_eq!(next(&sunk), filler.path);
        for _ in 0..256 {
            assert_eq!(worker.offer(&filler), Offer::Queued);
        }
        assert!(!worker.has_room() && !worker.lost());

        set_attributes(&folder.0, FILE_ATTRIBUTE_OFFLINE.0);
        assert_eq!(sight(&mut worker, Route::Live, path), "");
        assert!(worker.lost());
        // Still without room, the file is a silent repeat.
        set_attributes(&folder.0, FILE_ATTRIBUTE_NORMAL.0);
        assert_eq!(sight(&mut worker, Route::Live, path), "");
        assert_eq!(store.rows(), [alone(1, complete.clone())]);

        drop(gate);
        for _ in 0..256 {
            assert_eq!(next(&sunk), filler.path);
        }
        for _ in 0..2 {
            assert_eq!(sight(&mut worker, Route::Live, path), "");
        }
        // Saved again once, which does not undo the loss.
        assert!(worker.lost());
        assert!(!reap(worker.close()));
        assert!(sunk.iter().eq([path]));
        assert_eq!(store.rows(), [alone(2, complete)]);
        store.remove();
    });
}

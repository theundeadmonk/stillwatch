//! A worker whose sink commits each record to a temporary SQLite database.
//!
//! This shows that a worker can store what it takes and that a failed write
//! ends it with the earlier rows intact. The table is a small fixture, not the
//! format of any real inventory, and every path and value here is made up.
//!
//! Each row also keeps its place in the order of successful saves. Workers run
//! one after another here, so that is the order in which records were offered.
//! It is not when anything launched, nor a sign that no record is missing. The
//! tests reopen a database that was closed cleanly, never one left by a crash.
//!
//! The sink opens the database anew for each record, so a handle never leaves
//! the thread that opened it. Nothing here changes SQLite's process-wide
//! settings, which tests/sqlite_build.rs checks in a process of its own.

use super::{
    Offer, Worker,
    tests::{bare, reap},
};
use crate::{
    Inspected, Route, candidates::tests::Fixture, delivery::worker::tests::bounded,
    inspect::FileFacts,
};
use libsqlite3_sys::*;
use std::{
    ffi::{CStr, CString, c_int},
    fs::{self, File},
    marker::PhantomData,
    ptr::{null, null_mut},
    slice,
    sync::mpsc::channel,
};

/// The only `user_version` the sink writes to.
const FORMAT: i64 = 2;
/// `size_bits` holds an unsigned size as the signed integer of the same bits.
/// `saved` is the value `counter` had when the row was last written.
const CREATE: &CStr = c"BEGIN;
    CREATE TABLE file (
        scope INTEGER NOT NULL,
        live INTEGER NOT NULL CHECK (live IN (0, 1)),
        path TEXT NOT NULL,
        size_bits INTEGER NOT NULL,
        version TEXT,
        saved INTEGER NOT NULL CHECK (saved > 0),
        PRIMARY KEY (scope, live, path)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE counter (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        last INTEGER NOT NULL CHECK (last >= 0)
    ) STRICT;
    INSERT INTO counter (id, last) VALUES (1, 0);
    PRAGMA user_version = 2;
    COMMIT";
/// Past the largest integer this fails, as the column takes no other number.
const ADVANCE: &CStr = c"UPDATE counter SET last = last + 1";
const INSERT: &CStr = c"INSERT INTO file (scope, live, path, size_bits, version, saved)
    VALUES (?1, ?2, ?3, ?4, ?5, (SELECT last FROM counter))";
const UPSERT: &CStr = c"INSERT INTO file (scope, live, path, size_bits, version, saved)
    VALUES (?1, ?2, ?3, ?4, ?5, (SELECT last FROM counter))
    ON CONFLICT (scope, live, path)
    DO UPDATE SET size_bits = excluded.size_bits, version = excluded.version,
        saved = excluded.saved";
const SELECT: &CStr = c"SELECT scope, live, path, size_bits, version, saved FROM file
    ORDER BY scope, live, path";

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

    fn prepare(&self, sql: &'static CStr) -> Statement<'_> {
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

    fn format(&self) -> i64 {
        let mut statement = self.prepare(c"PRAGMA user_version");
        assert_eq!(statement.step(), SQLITE_ROW);
        let format = statement.integer(0);
        assert_eq!(statement.finish(), SQLITE_OK);
        format
    }

    /// Runs `sql` with the values of `row` and returns the extended result
    /// code, `SQLITE_DONE` if it succeeded.
    fn write(&self, sql: &'static CStr, row: &Row) -> c_int {
        let mut statement = self.prepare(sql);
        statement.bind_integer(1, row.scope);
        statement.bind_integer(2, i64::from(row.route == Route::Live));
        statement.bind_text(3, &row.path);
        statement.bind_integer(4, row.size.cast_signed());
        // A parameter that is not bound is NULL.
        if let Some(version) = &row.version {
            statement.bind_text(5, version);
        }
        let code = statement.step();
        // Finalizing repeats the error of a failed step.
        let finished = if code == SQLITE_DONE { SQLITE_OK } else { code };
        assert_eq!(statement.finish(), finished);
        code
    }

    /// Every row after its save order, sorted by scope, then route, then the
    /// bytes of the path.
    fn rows(&self) -> Vec<(i64, Row)> {
        let mut statement = self.prepare(SELECT);
        let mut rows = Vec::new();
        loop {
            match statement.step() {
                SQLITE_ROW => {
                    let row = Row {
                        scope: statement.integer(0),
                        route: match statement.integer(1) {
                            0 => Route::Startup,
                            _ => Route::Live,
                        },
                        path: statement.text(2).unwrap(),
                        size: statement.integer(3).cast_unsigned(),
                        version: statement.text(4),
                    };
                    rows.push((statement.integer(5), row));
                }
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
        self.check(column);
        // SAFETY: the statement is on a row that has this column.
        unsafe { sqlite3_column_int64(self.0, column) }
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

/// The part of a record that is kept, under the scope of its worker.
#[derive(Debug, PartialEq, Eq)]
struct Row {
    scope: i64,
    route: Route,
    path: String,
    size: u64,
    version: Option<String>,
}

impl Row {
    fn of(scope: i64, seen: &Inspected<'_>) -> Self {
        Self {
            scope,
            route: seen.route,
            path: seen.path.into(),
            size: seen.facts.size,
            version: seen.file_version.map(Into::into),
        }
    }
}

/// The row saved last for exactly this scope and path, whatever its route.
fn last_known<'a>(rows: &'a [(i64, Row)], scope: i64, path: &str) -> Option<&'a Row> {
    rows.iter()
        .filter(|(_, row)| row.scope == scope && row.path == path)
        .max_by_key(|(saved, _)| saved)
        .map(|(_, row)| row)
}

/// Why the sink refused a record. Only made once its database is closed.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Format(i64),
    /// The extended result code of the failed write, and whether a transaction
    /// was open after it and after the rollback.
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
    let db = Database::open(file, SQLITE_OPEN_READWRITE);
    let format = db.format();
    if format != FORMAT {
        db.close();
        return Err(Refusal::Format(format));
    }
    db.run(c"BEGIN IMMEDIATE");
    db.run(ADVANCE);
    for sql in writes {
        let code = db.write(sql, row);
        if code != SQLITE_DONE {
            let open = db.in_transaction();
            db.run(c"ROLLBACK");
            let open_after_rollback = db.in_transaction();
            db.close();
            return Err(Refusal::Write {
                code,
                open,
                open_after_rollback,
            });
        }
        // The key is unique, so this row has replaced any earlier one.
        let staged = db.rows().iter().any(|(_, kept)| kept == row);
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
        db.run(CREATE);
        db.close();
        Self { folder, file }
    }

    /// Offers `items` to a new worker for `scope`, which ends before this
    /// returns. Gives whether it ended clean, and what its sink refused.
    fn deliver(
        &self,
        scope: i64,
        writes: &'static [&'static CStr],
        items: &[Inspected<'_>],
    ) -> (bool, Vec<Refusal>) {
        let file = self.file.clone();
        let (show, refused) = channel();
        let mut worker = Worker::start(move |seen| {
            commit(&file, writes, &Row::of(scope, &seen))
                .map_err(|refusal| show.send(refusal).unwrap())
        })
        .unwrap();
        let offers: Vec<_> = items.iter().map(|item| worker.offer(item)).collect();
        let clean = reap(worker.close());
        // Checked only now, so that no failure leaves the file in use.
        assert!(offers.iter().all(|offer| *offer == Offer::Queued));
        (clean, refused.iter().collect())
    }

    /// Every row after its save order, read through a new connection that
    /// cannot write.
    fn rows(&self) -> Vec<(i64, Row)> {
        let db = Database::open(&self.file, SQLITE_OPEN_READONLY);
        assert_eq!(db.format(), FORMAT);
        let rows = db.rows();
        db.close();
        rows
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
            size,
            version: version.map(Into::into),
        };
        let (startup, live) = (Route::Startup, Route::Live);
        let mut rows = [
            (1, row(1, startup, r"C:\App\Tool.exe", 7, Some("1.0"))),
            (
                2,
                row(1, live, r"C:\App\Tool.exe", 7, Some("2.0 \u{1f600}")),
            ),
            (3, row(1, live, r"C:\App\tool.exe", 0, None)),
            (
                4,
                row(1, live, "C:\\e\u{301}\\\u{1f600}.exe", u64::MAX, None),
            ),
            (5, row(1, live, "C:\\\u{e9}\\\u{1f600}.exe", u64::MAX, None)),
            (6, row(2, live, r"C:\App\Tool.exe", 0, Some("3.0"))),
        ];
        assert_eq!(store.rows(), rows);

        // Another size and no version, for one key among similar ones.
        let last = [bare(r"C:\App\Tool.exe")];
        assert_eq!(store.deliver(1, &[UPSERT], &last), (true, vec![]));
        rows[1] = (7, row(1, live, r"C:\App\Tool.exe", u64::MAX, None));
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
        let expected = [(1, Row::of(1, &seen[0])), (2, Row::of(1, &seen[1]))];
        assert_eq!(rows, expected);
        assert_eq!(last_known(&rows, 1, path), Some(&Row::of(1, &seen[1])));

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
            (3, Row::of(1, &seen[0])),
            (2, Row::of(1, &seen[1])),
            (4, Row::of(1, &case[0])),
            (5, Row::of(2, &other[0])),
        ];
        assert_eq!(rows, expected);
        assert_eq!(last_known(&rows, 1, path), Some(&Row::of(1, &seen[0])));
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
        let mut rows = [(1, a), (2, b)];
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
        rows[0] = (3, Row::of(1, &new[0]));
        assert_eq!(store.rows(), rows);
        store.remove();
    });
}

#[test]
fn a_database_of_another_format_is_refused_unchanged() {
    bounded(|| {
        let store = Store::new("store-format");
        // The tables still fit, so only the check keeps the sink from writing.
        let db = Database::open(&store.file, SQLITE_OPEN_READWRITE);
        db.run(c"PRAGMA user_version = 1");
        db.close();
        let read = || fs::read(store.folder.path(Store::NAME)).unwrap();
        let before = read();
        let outcome = store.deliver(1, &[UPSERT], &[bare(r"C:\App\a.exe")]);
        assert_eq!(outcome, (false, vec![Refusal::Format(1)]));
        assert!(read() == before, "changed");
        store.remove();
    });
}

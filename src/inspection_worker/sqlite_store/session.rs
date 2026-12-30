//! Saving checks of files in an SQLite database, one attempt after another.
//!
//! `begin` marks a new attempt as pending before anything can be saved. It then
//! gives its number, a `Saver` for the sink and a `Finisher` for the caller,
//! which alone can take the mark away, and only if nothing went unsaved. An
//! attempt that is abandoned, fails or lacks any assurance stays pending, and the
//! next one turns that into a sticky mark that something earlier may be missing.
//! Nothing here clears that mark, undoes a commit or tries anything again, but
//! for the start of `save_all_retrying` if its caller says so.
//!
//! The database names only its latest attempt, and `read` answers only for the
//! one it is asked about. A finished attempt means that its caller vouched for
//! it and each record that its saver got was saved. It never means that the
//! database is complete.
//!
//! The database numbers the attempts itself, each one higher than the latest that
//! was committed. So no two that began have the same number, but only within the
//! history of one database that is trusted. A file that was replaced or restored
//! may give a number again, and nothing here notices that.
//!
//! A `Completion` ties a finished attempt to its file and to the save order it
//! started from, which tells its own saves from earlier ones. It is only held in
//! memory, and is no more than what the finish itself means.
//!
//! One caller owns a database and must do what nothing here can. It remembers
//! monitoring that nothing saved, over failed starts and between attempts, until
//! a `begin` that is told of it succeeds. If its process ends before that, this
//! is lost with it.
//!
//! A `Saver` opens the file anew for each record, or for all of them at once if
//! it is used up by `save_all`. Only the latter needs a database in WAL mode,
//! which nothing here sets. It skips a record that meets a pause and goes on, so
//! its success does not say that every record was saved.
//!
//! `receive` saves an attempt from a stream of `Message`s, and finishes it only
//! if the stream says itself that it ended. One that just stops was cut off for
//! all that is known, even after rows that were committed.
//!
//! No SQLite error panics here, and none carries a path or other text.

use crate::{Inspected, Outcome, Route, inspect::Reason, pe::FixedVersions};
use libsqlite3_sys::*;
use std::{
    ffi::{CStr, CString, c_int},
    marker::PhantomData,
    ptr::{null, null_mut},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

/// The only `user_version` that is read or written.
pub const FORMAT: i64 = 6;
/// The page size of every database here, in bytes. SQLite may choose a larger
/// one by itself, and it is fixed once the first table is made.
pub const PAGE: u32 = 4096;
pub const SET_PAGE: &CStr = c"PRAGMA page_size = 4096";
/// Each `_bits` column holds an unsigned value as the signed integer of the same
/// bits, so none of them sorts by value.
/// `saved` is the value `last` had when the row was last written, and
/// `versions_saved` the one it had when the six columns after it were.
/// `reason` is the `token` of a failed check, and NULL for any other.
/// `attempt` is the latest one, `pending` says whether it has yet to finish, and
/// `prior` whether anything before it may be missing.
pub const CREATE: &CStr = c"BEGIN;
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
        product_name TEXT,
        company_name TEXT,
        reason TEXT CHECK ((outcome = 'failed') = (reason IS NOT NULL)),
        PRIMARY KEY (scope, live, path)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE counter (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        last INTEGER NOT NULL CHECK (last >= 0),
        attempt INTEGER CHECK (attempt > 0),
        pending INTEGER NOT NULL CHECK (pending IN (0, 1)),
        prior INTEGER NOT NULL CHECK (prior IN (0, 1))
    ) STRICT;
    INSERT INTO counter (id, last, attempt, pending, prior) VALUES (1, 0, NULL, 0, 0);
    PRAGMA user_version = 6;
    COMMIT";
/// A database without any attempt has NULL for its number. Past the largest
/// integer this fails, as the column takes no other number.
const BEGIN: &CStr = c"UPDATE counter
    SET prior = prior OR pending OR ?1, attempt = coalesce(attempt, 0) + 1, pending = 1
    WHERE id = 1";
/// What `BEGIN` made the latest attempt, within the same transaction.
const BEGUN: &CStr = c"SELECT attempt FROM counter WHERE id = 1";
/// The order of the latest save, or 0 before the first.
const LAST: &CStr = c"SELECT last FROM counter WHERE id = 1";
const FINISH: &CStr = c"UPDATE counter SET pending = 0
    WHERE id = 1 AND attempt = ?1 AND pending = 1";
const STATUS: &CStr = c"SELECT pending, prior FROM counter WHERE id = 1 AND attempt = ?1";
/// Past the largest integer this fails, as the column takes no other number.
const ADVANCE: &CStr = c"UPDATE counter SET last = last + 1
    WHERE id = 1 AND attempt = ?1 AND pending = 1";
/// The versions and names are replaced together, even by none, or not at all.
/// The reason is always replaced, as it says nothing but how the last check went.
const UPSERT: &CStr = c"INSERT INTO file (scope, live, path, outcome, size_bits, created_bits,
        saved, versions_saved,
        file_version, product_version, fixed_file_bits, fixed_product_bits,
        product_name, company_name, reason)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6,
        (SELECT last FROM counter), iif(?4 = 'complete', (SELECT last FROM counter), NULL),
        ?7, ?8, ?9, ?10, ?11, ?12, ?13)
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
            excluded.fixed_product_bits, file.fixed_product_bits),
        product_name = iif(excluded.outcome = 'complete',
            excluded.product_name, file.product_name),
        company_name = iif(excluded.outcome = 'complete',
            excluded.company_name, file.company_name),
        reason = excluded.reason";
/// Keeps every lock that the connection gets until it is closed. If this comes
/// before anything is read, the first access to a database in WAL mode locks out
/// all other connections, or fails if one has it in use.
const EXCLUSIVE: &CStr = c"PRAGMA locking_mode = EXCLUSIVE";
/// In WAL mode, syncs the log at each commit.
const SET_FULL: &CStr = c"PRAGMA synchronous = FULL";
/// Finds a row by its whole primary key.
const KNOWN: &CStr = c"SELECT 1 FROM file WHERE scope = ?1 AND live = ?2 AND path = ?3";

/// How large a database may get, in pages of `PAGE` bytes.
#[derive(Clone, Copy)]
pub struct Limits {
    /// From this size on, only keys that have a row are saved.
    pub pause: u32,
    /// The size that no write may exceed.
    pub max: u32,
}

/// 64 and 128 MiB.
pub const LIMITS: Limits = Limits {
    pause: (64 << 20) / PAGE,
    max: (128 << 20) / PAGE,
};

/// Why something was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The database has this other format.
    Format(i64),
    /// Its pages have another size, or are more than the limit already.
    Size,
    /// The key has no row, and the database is too large to take new ones.
    Paused,
    /// The attempt is not the latest one, or no longer pending.
    Stale,
    /// Something may be missing, so the attempt stays pending.
    Uncertain,
    /// The extended result code of a call other than those below, or
    /// `SQLITE_MISMATCH` if the database does not hold what it should.
    Sqlite(c_int),
    /// The extended result code of the commit.
    Commit(c_int),
    /// Only closing failed, so whatever was to be written is committed.
    Close,
}

impl From<c_int> for Cause {
    fn from(code: c_int) -> Self {
        Self::Sqlite(code)
    }
}

/// A refusal and what became of the connection, which is gone by then.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub cause: Cause,
    /// The extended result code of the rollback. `None` if no transaction was
    /// open, as SQLite may have rolled back by itself.
    pub rollback: Option<c_int>,
    /// The result code of closing the file.
    pub close: c_int,
}

/// What became of a row that `save_all` got past.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handled {
    /// It is committed.
    Saved,
    /// It met a pause and is not saved, and its transaction is rolled back.
    Skipped,
}

/// A refusal for which no database was opened.
impl From<Cause> for Refusal {
    fn from(cause: Cause) -> Self {
        Self {
            cause,
            rollback: None,
            close: SQLITE_OK,
        }
    }
}

fn ok(status: c_int) -> Result<(), c_int> {
    if status == SQLITE_OK {
        Ok(())
    } else {
        Err(status)
    }
}

/// An open handle, or the handle that a failed open still has to close.
pub struct Database(*mut sqlite3);

impl Database {
    /// Opens an existing file. `access` never lets SQLite create one.
    pub fn open(file: &CStr, access: c_int) -> Result<Self, Refusal> {
        let mut db = null_mut();
        let flags = access | SQLITE_OPEN_PRIVATECACHE | SQLITE_OPEN_EXRESCODE;
        // SAFETY: the name is a valid C string, `db` is a valid out pointer
        // and a null VFS name selects the default one.
        let status = unsafe { sqlite3_open_v2(file.as_ptr(), &mut db, flags, null()) };
        let database = Self(db);
        match ok(status) {
            Ok(()) => Ok(database),
            Err(code) => Err(Refusal {
                cause: code.into(),
                rollback: None,
                close: database.close(),
            }),
        }
    }

    pub fn run(&self, sql: &CStr) -> Result<(), c_int> {
        // SAFETY: the connection is open, `sql` is a valid C string, and
        // SQLite accepts null for the callback, its context and the message.
        ok(unsafe { sqlite3_exec(self.0, sql.as_ptr(), None, null_mut(), null_mut()) })
    }

    /// Whether a transaction is open. SQLite may have ended one by itself.
    fn in_transaction(&self) -> bool {
        // SAFETY: the connection is open.
        unsafe { sqlite3_get_autocommit(self.0) == 0 }
    }

    /// Rolls back the open transaction. Success means that none is open any more,
    /// so that this connection can go on.
    fn roll_back(&self) -> Result<(), c_int> {
        self.run(c"ROLLBACK")?;
        if self.in_transaction() {
            return Err(SQLITE_INTERNAL);
        }
        Ok(())
    }

    pub fn prepare(&self, sql: &CStr) -> Result<Statement<'_>, c_int> {
        let mut statement = null_mut();
        // SAFETY: the connection is open, `sql` is a valid C string, read up
        // to its end, `statement` is a valid out pointer, and SQLite accepts
        // null for the tail.
        let status =
            unsafe { sqlite3_prepare_v2(self.0, sql.as_ptr(), -1, &mut statement, null_mut()) };
        let statement = Statement(statement, PhantomData);
        ok(status)?;
        // SQLite prepares nothing from empty SQL or a mere comment.
        if statement.0.is_null() {
            return Err(SQLITE_MISUSE);
        }
        Ok(statement)
    }

    /// The integer in the first row that `sql` gives.
    pub fn number(&self, sql: &CStr) -> Result<i64, c_int> {
        let mut statement = self.prepare(sql)?;
        statement.step()?;
        // Fails if there is no row.
        let number = statement.integer(0)?.ok_or(SQLITE_MISMATCH)?;
        statement.finish()?;
        Ok(number)
    }

    /// Keeps this connection from growing the file past `max` pages. Fails if
    /// it is larger already, as SQLite then answers with its size instead.
    fn limit(&self, max: u32) -> Result<(), Cause> {
        let sql = format!("PRAGMA max_page_count = {max}");
        let sql = CString::new(sql).map_err(|_| SQLITE_MISUSE)?;
        let kept = self.number(c"PRAGMA page_size")? == i64::from(PAGE)
            && self.number(&sql)? == i64::from(max);
        kept.then_some(()).ok_or(Cause::Size)
    }

    /// What the database says of `attempt`, and of no other one.
    fn status(&self, attempt: Attempt) -> Result<Status, c_int> {
        let mut statement = self.prepare(STATUS)?;
        statement.bind_integer(1, attempt.0)?;
        let status = if statement.step()? {
            // Whatever is not a plain 0 is a doubt.
            let prior = statement.integer(1)? != Some(0);
            if statement.integer(0)? == Some(0) {
                Status::Finished { prior }
            } else {
                Status::Pending { prior }
            }
        } else {
            Status::Unknown
        };
        statement.finish()?;
        Ok(status)
    }

    /// Whether exactly the scope, route and path of `row` have a row.
    fn knows(&self, row: &Row) -> Result<bool, c_int> {
        let mut statement = self.prepare(KNOWN)?;
        statement.bind_key(row)?;
        let known = statement.step()?;
        statement.finish()?;
        Ok(known)
    }

    /// Runs `sql` with `values`, and fails with `cause` unless that changed
    /// exactly one row.
    fn change_one(&self, sql: &CStr, values: &[i64], cause: Cause) -> Result<(), Cause> {
        let mut statement = self.prepare(sql)?;
        for (index, value) in (1..).zip(values) {
            statement.bind_integer(index, *value)?;
        }
        statement.complete()?;
        // SAFETY: the connection is open.
        let changed = unsafe { sqlite3_changes(self.0) };
        (changed == 1).then_some(()).ok_or(cause)
    }

    /// Runs `sql` with the values of `row`.
    pub fn write(&self, sql: &CStr, row: &Row) -> Result<(), c_int> {
        let mut statement = self.prepare(sql)?;
        statement.bind_key(row)?;
        let (outcome, facts, versions, reason) = match &row.check {
            Check::Complete { facts, versions } => ("complete", Some(facts), Some(versions), None),
            Check::Partial { facts } => ("partial", Some(facts), None, None),
            Check::Failed { reason } => ("failed", None, None, token(*reason)),
        };
        statement.bind_text(4, outcome)?;
        // A parameter that is not bound is NULL.
        if let Some(facts) = facts {
            statement.bind_integer(5, facts.size.cast_signed())?;
            statement.bind_integer(6, facts.created.cast_signed())?;
        }
        if let Some(versions) = versions {
            if let Some(text) = &versions.file {
                statement.bind_text(7, text)?;
            }
            if let Some(text) = &versions.product {
                statement.bind_text(8, text)?;
            }
            if let Some(fixed) = versions.fixed {
                statement.bind_integer(9, pack(fixed.file))?;
                statement.bind_integer(10, pack(fixed.product))?;
            }
            if let Some(text) = &versions.product_name {
                statement.bind_text(11, text)?;
            }
            if let Some(text) = &versions.company_name {
                statement.bind_text(12, text)?;
            }
        }
        if let Some(reason) = reason {
            statement.bind_text(13, reason)?;
        }
        statement.complete()
    }

    /// Closes the file and returns the result code.
    pub fn close(mut self) -> c_int {
        // SAFETY: this value owns the handle, no statement can outlive it, and
        // SQLite ignores a null one.
        let status = unsafe { sqlite3_close(self.0) };
        // After a failure the handle is still open, and `drop` has it.
        if status == SQLITE_OK {
            self.0 = null_mut();
        }
        status
    }
}

impl Drop for Database {
    /// Only cleans up after a panic or a failed close.
    fn drop(&mut self) {
        // SAFETY: this value owns the handle, and SQLite ignores a null one.
        unsafe { sqlite3_close(self.0) };
    }
}

/// A prepared statement, which has to go before its connection does.
pub struct Statement<'a>(*mut sqlite3_stmt, PhantomData<&'a Database>);

impl Statement<'_> {
    /// The handle, which is valid for as long as `self` is.
    pub fn as_ptr(&self) -> *mut sqlite3_stmt {
        self.0
    }

    fn bind_integer(&mut self, index: c_int, value: i64) -> Result<(), c_int> {
        // SAFETY: the statement is prepared.
        ok(unsafe { sqlite3_bind_int64(self.0, index, value) })
    }

    fn bind_text(&mut self, index: c_int, text: &str) -> Result<(), c_int> {
        let length = c_int::try_from(text.len()).map_err(|_| SQLITE_TOOBIG)?;
        // SAFETY: the statement is prepared, `text` is valid for `length`
        // bytes, and SQLite makes its own copy before this returns.
        ok(unsafe {
            sqlite3_bind_text(
                self.0,
                index,
                text.as_ptr().cast(),
                length,
                SQLITE_TRANSIENT(),
            )
        })
    }

    /// Binds the primary key of `row` to the first three parameters.
    fn bind_key(&mut self, row: &Row) -> Result<(), c_int> {
        self.bind_integer(1, row.scope)?;
        self.bind_integer(2, i64::from(row.route == Route::Live))?;
        self.bind_text(3, &row.path)
    }

    /// Whether there is another row, which the statement is then on.
    pub fn step(&mut self) -> Result<bool, c_int> {
        // SAFETY: the statement is prepared.
        match unsafe { sqlite3_step(self.0) } {
            SQLITE_ROW => Ok(true),
            SQLITE_DONE => Ok(false),
            code => Err(code),
        }
    }

    /// The integer, or `None` for NULL, which SQLite would read as 0. Fails
    /// unless the statement is on a row that has `column`, as SQLite leaves
    /// reading any other undefined.
    pub fn integer(&self, column: c_int) -> Result<Option<i64>, c_int> {
        // SAFETY: the statement is prepared. Without a row the count is 0.
        let columns = unsafe { sqlite3_data_count(self.0) };
        if !(0..columns).contains(&column) {
            return Err(SQLITE_RANGE);
        }
        // SAFETY: the statement is on a row that has this column.
        match unsafe { sqlite3_column_type(self.0, column) } {
            SQLITE_NULL => Ok(None),
            // SAFETY: as above.
            SQLITE_INTEGER => Ok(Some(unsafe { sqlite3_column_int64(self.0, column) })),
            _ => Err(SQLITE_MISMATCH),
        }
    }

    /// Runs a statement that gives no rows.
    fn complete(mut self) -> Result<(), c_int> {
        if self.step()? {
            return Err(SQLITE_ROW);
        }
        self.finish()
    }

    /// Finalizes the statement.
    pub fn finish(mut self) -> Result<(), c_int> {
        // SAFETY: the statement is prepared, and forgotten right after.
        let status = unsafe { sqlite3_finalize(self.0) };
        self.0 = null_mut();
        ok(status)
    }
}

impl Drop for Statement<'_> {
    /// Only cleans up after an earlier failure, which finalizing would repeat.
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

/// What stands for `reason` in the `reason` column, whatever its label or place
/// in the enum. `None` if it is not that of a failed check, which the table then
/// refuses to take as one.
pub fn token(reason: Reason) -> Option<&'static str> {
    match reason {
        Reason::NotFound => Some("not-found"),
        Reason::AccessDenied => Some("access-denied"),
        Reason::InUse => Some("in-use"),
        Reason::Unreadable => Some("unreadable"),
        Reason::Header => Some("header"),
        Reason::Unsupported => Some("unsupported"),
        Reason::Changed => Some("changed"),
        Reason::Unknown => Some("unknown"),
        Reason::UnsafePath => Some("unsafe-path"),
        Reason::Incomplete => None,
    }
}

/// The facts of an inspected file that are kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub size: u64,
    pub created: u64,
}

/// The versions and names one complete inspection found, where `None` is one the
/// file does not have or, if a text, a blank one. The version texts say nothing
/// about the numbers. In a file saved by an earlier build, one that equals them
/// may have been made from them.
///
/// All of it is only what the file claims. The names do not show who made it,
/// and anything that displays them must treat them as untrusted text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Versions {
    pub file: Option<String>,
    pub product: Option<String>,
    pub fixed: Option<FixedVersions>,
    pub product_name: Option<String>,
    pub company_name: Option<String>,
}

/// How one check of a file went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    Complete {
        facts: Facts,
        versions: Versions,
    },
    /// The versions and names could not be read completely.
    Partial {
        facts: Facts,
    },
    /// The file could not be inspected at all.
    Failed {
        reason: Reason,
    },
}

/// One check to save, under the scope of its worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub scope: i64,
    pub route: Route,
    pub path: String,
    pub check: Check,
}

impl Row {
    pub fn new(scope: i64, outcome: &Outcome<'_>) -> Self {
        match outcome {
            Outcome::Inspected(seen) => Self::of(scope, seen),
            Outcome::Failed {
                route,
                path,
                reason,
            } => Self {
                scope,
                route: *route,
                path: (*path).into(),
                check: Check::Failed { reason: *reason },
            },
        }
    }

    pub fn of(scope: i64, seen: &Inspected<'_>) -> Self {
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
                product_name: seen.product.map(Into::into),
                company_name: seen.company.map(Into::into),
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

/// The number of one attempt, unique only within the history of one trusted
/// database. It says nothing of a file that was replaced or restored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt(i64);

impl Attempt {
    /// Only a positive number is one.
    pub fn new(number: i64) -> Option<Self> {
        (number > 0).then_some(Self(number))
    }
}

/// What a database says of one attempt. `prior` is whether anything before it
/// may be missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// It is not the latest one, and may never have begun.
    Unknown,
    /// It has not finished, so its own records may be missing too.
    Pending {
        prior: bool,
    },
    Finished {
        prior: bool,
    },
}

/// What the caller positively knows once an attempt is over.
#[derive(Clone, Copy)]
pub struct Handoff {
    /// The worker that had the saver was joined, and got and handled all that
    /// was offered to it. For a stream, there is explicit evidence instead that
    /// its sender was joined and delivered every offer in order without a gap.
    pub drained: bool,
    /// Every outcome lent to this attempt's observer, by `Observer::observe`, was
    /// offered, and the caller knows of none that this handoff omits. If one was
    /// omitted, for whatever reason, the caller must not claim this.
    ///
    /// It says nothing of what never got as far as `observe`: events that ETW
    /// lost, names declined before an inspection, repeats that were suppressed,
    /// even if an unchanged file was tried again and failed, and checks discarded
    /// at shutdown.
    pub covered: bool,
}

/// One item of a stream that `receive` saves.
pub enum Message {
    Row(Row),
    /// Claims both parts of a `Handoff` for all rows before it. It may be sent
    /// only after the reports have stopped, `Draining::finish` gave true and the
    /// caller knows that the attempt is covered. Otherwise the stream must close
    /// without it. It must never be sent on drop, and no row may follow it.
    End,
}

/// Checks the format of `db` and does `work` in one transaction started by
/// `begin`. Commits only if all of it succeeded, and otherwise may leave the
/// transaction open for `with` to roll back.
fn transact<T>(
    db: &Database,
    begin: &CStr,
    work: impl FnOnce(&Database) -> Result<T, Cause>,
) -> Result<T, Cause> {
    db.run(begin)?;
    let format = db.number(c"PRAGMA user_version")?;
    if format != FORMAT {
        return Err(Cause::Format(format));
    }
    let value = work(db)?;
    db.run(c"COMMIT").map_err(Cause::Commit)?;
    Ok(value)
}

/// Opens `file` for `work`. Rolls back what that left open, and closes the file
/// anyway.
fn with<T>(
    file: &CStr,
    access: c_int,
    work: impl FnOnce(&Database) -> Result<T, Cause>,
) -> Result<T, Refusal> {
    let db = Database::open(file, access)?;
    let done = work(&db);
    // SQLite may have rolled back already, and fails if told to again.
    let rollback = db
        .in_transaction()
        .then(|| db.run(c"ROLLBACK").err().unwrap_or(SQLITE_OK));
    let close = db.close();
    let cause = match done {
        Ok(value) if close == SQLITE_OK => return Ok(value),
        Ok(_) => Cause::Close,
        Err(cause) => cause,
    };
    Err(Refusal {
        cause,
        rollback,
        close,
    })
}

/// The status of `attempt` and what `rest` reads, both of the same moment. A
/// failure says nothing of the attempt.
pub fn read<T>(
    file: &CStr,
    attempt: Attempt,
    rest: impl FnOnce(&Database) -> Result<T, c_int>,
) -> Result<(Status, T), Refusal> {
    with(file, SQLITE_OPEN_READONLY, |db| {
        transact(db, c"BEGIN", |db| Ok((db.status(attempt)?, rest(db)?)))
    })
}

/// Does `work` in one transaction of `db` that can write, within the size of
/// `limits`.
fn change<T>(
    db: &Database,
    limits: Limits,
    work: impl FnOnce(&Database) -> Result<T, Cause>,
) -> Result<T, Cause> {
    transact(db, c"BEGIN IMMEDIATE", |db| {
        // Not kept in the file, so every connection that writes needs it.
        db.limit(limits.max)?;
        work(db)
    })
}

/// Like `change`, through a connection of its own.
fn write<T>(
    file: &CStr,
    limits: Limits,
    work: impl FnOnce(&Database) -> Result<T, Cause>,
) -> Result<T, Refusal> {
    with(file, SQLITE_OPEN_READWRITE, |db| change(db, limits, work))
}

/// Where one attempt writes.
#[derive(Clone)]
struct Target {
    file: CString,
    limits: Limits,
    attempt: Attempt,
}

impl Target {
    /// Commits `row` under one new save order in one transaction of `db`, with
    /// `then` as the last step before the commit.
    fn save(
        &self,
        db: &Database,
        row: &Row,
        then: impl FnOnce(&Database) -> Result<(), c_int>,
    ) -> Result<(), Cause> {
        let attempt = self.attempt;
        change(db, self.limits, |db| {
            // Checked first, as a pause would let the worker go on.
            if !matches!(db.status(attempt)?, Status::Pending { .. }) {
                return Err(Cause::Stale);
            }
            let paused = db.number(c"PRAGMA page_count")? >= i64::from(self.limits.pause);
            if paused && !db.knows(row)? {
                return Err(Cause::Paused);
            }
            db.change_one(ADVANCE, &[attempt.0], Cause::Stale)?;
            db.write(UPSERT, row)?;
            Ok(then(db)?)
        })
    }
}

/// Makes a new attempt the latest one of the database at `file`, and pending.
/// `known_gap` is whether the caller knows of monitoring that nothing saved.
/// Gives the number of the attempt once it is committed and the file closed.
///
/// After a refusal there is no number and nothing can be saved, and the caller
/// still has to remember the gap. A later attempt may get the number of one that
/// was rolled back, as nobody was told of it. If only closing failed, the attempt
/// is pending nevertheless.
pub fn begin(
    file: &CStr,
    limits: Limits,
    known_gap: bool,
) -> Result<(Attempt, Saver, Finisher), Refusal> {
    let mismatch = Cause::Sqlite(SQLITE_MISMATCH);
    let (attempt, start) = write(file, limits, |db| {
        db.change_one(BEGIN, &[known_gap.into()], mismatch)?;
        let attempt = Attempt::new(db.number(BEGUN)?).ok_or(mismatch)?;
        Ok((attempt, db.number(LAST)?))
    })?;
    let target = Target {
        file: file.into(),
        limits,
        attempt,
    };
    let unsaved = Arc::new(AtomicBool::new(false));
    let saver = Saver {
        target: target.clone(),
        unsaved: Arc::clone(&unsaved),
    };
    let finisher = Finisher {
        target,
        start,
        unsaved,
    };
    Ok((attempt, saver, finisher))
}

/// The only way to save records in one attempt.
pub struct Saver {
    target: Target,
    /// Whether any save was refused or skipped. Never reset.
    unsaved: Arc<AtomicBool>,
}

impl Saver {
    /// Commits `row` under one new save order, or changes nothing. Any refusal
    /// keeps the attempt from finishing, but not from saving other records. If
    /// only closing failed, the row is committed all the same.
    pub fn save(&mut self, row: &Row) -> Result<(), Refusal> {
        self.save_then(row, |_| Ok(()))
    }

    /// Like `save`, with one more step before the commit, by which a test can
    /// look at the staged row and fail.
    pub(super) fn save_then(
        &mut self,
        row: &Row,
        then: impl FnOnce(&Database) -> Result<(), c_int>,
    ) -> Result<(), Refusal> {
        let target = &self.target;
        let saved = with(&target.file, SQLITE_OPEN_READWRITE, |db| {
            target.save(db, row, then)
        });
        self.note(saved)
    }

    /// Commits each of `rows` in a transaction of its own, all through one
    /// connection that no other can read or write beside. The database must be
    /// in WAL mode already. The connection is open and has its lock before the
    /// first row is asked for, and is closed before this returns.
    ///
    /// A row that meets a pause is skipped, which keeps the attempt from
    /// finishing, and the same connection goes on with the next one once the
    /// transaction is rolled back. If that fails, it is a refusal like any other.
    /// Calls `handled` for each row in order, after its commit or that rollback,
    /// which says nothing of what comes later.
    ///
    /// Unlike with `save`, any refusal ends it all, and nothing is tried again.
    /// The rows not asked for by then are up to the caller, which are all of them
    /// if the start is refused. After a refused commit, the row may or may not be
    /// there.
    ///
    /// Success means that every row was committed or skipped and the handle is
    /// closed. Only `handled` tells which. It does not say that the log was copied
    /// into the database either, as SQLite does not report that, and `Limits` do
    /// not bound the size of the log.
    pub fn save_all(
        self,
        rows: impl Iterator<Item = Row>,
        handled: impl FnMut(Handled),
    ) -> Result<(), Refusal> {
        self.save_all_retrying(rows, handled, |_| false)
    }

    /// Like `save_all`, but asks `again` about each refusal that comes before the
    /// connection has its lock, and then starts over with a new connection if
    /// told to. No row was asked for by then. Once it has the lock, any refusal
    /// is final. No refusal but the final one keeps the attempt from finishing.
    pub fn save_all_retrying(
        self,
        mut rows: impl Iterator<Item = Row>,
        mut handled: impl FnMut(Handled),
        mut again: impl FnMut(&Refusal) -> bool,
    ) -> Result<(), Refusal> {
        let target = &self.target;
        let mut locked = false;
        let ended = loop {
            let ended = with(&target.file, SQLITE_OPEN_READWRITE, |db| {
                db.run(EXCLUSIVE)?;
                db.run(SET_FULL)?;
                if db.number(c"PRAGMA synchronous")? != 2 {
                    return Err(Cause::Sqlite(SQLITE_MISMATCH));
                }
                // Changes nothing, but gets the lock and checks the database.
                change(db, target.limits, |_| Ok(()))?;
                locked = true;
                for row in rows.by_ref() {
                    let done = match target.save(db, &row, |_| Ok(())) {
                        Ok(()) => Handled::Saved,
                        Err(Cause::Paused) => {
                            self.mark_unsaved();
                            db.roll_back()?;
                            Handled::Skipped
                        }
                        Err(cause) => return Err(cause),
                    };
                    handled(done);
                }
                Ok(())
            });
            match ended {
                Err(refusal) if !locked && again(&refusal) => {}
                ended => break ended,
            }
        };
        self.note(ended)
    }

    /// Keeps the attempt from finishing if `result` is a refusal.
    fn note(&self, result: Result<(), Refusal>) -> Result<(), Refusal> {
        if result.is_err() {
            self.mark_unsaved();
        }
        result
    }

    /// Keeps the attempt from finishing, for good.
    fn mark_unsaved(&self) {
        self.unsaved.store(true, Ordering::Relaxed);
    }
}

/// The only way to finish one attempt. Dropping it leaves the attempt pending.
#[must_use = "dropping this leaves the attempt pending"]
pub struct Finisher {
    target: Target,
    /// The order of the latest save when the attempt began.
    start: i64,
    unsaved: Arc<AtomicBool>,
}

impl Finisher {
    /// Ends the attempt as finished if its saver is gone, had no refusal and
    /// skipped nothing, and `handoff` leaves no doubt either. Otherwise it stays
    /// pending. If only closing failed, the database says finished, but the caller
    /// must not rely on that.
    pub fn finish(self, handoff: Handoff) -> Result<(), Refusal> {
        self.finish_with_receipt(handoff).map(drop)
    }

    /// Like `finish`, and gives the receipt for it. There is none after any
    /// refusal, even if only closing failed.
    pub fn finish_with_receipt(self, handoff: Handoff) -> Result<Completion, Refusal> {
        // Nothing while the saver exists. Taking the value also synchronizes
        // with the thread that dropped it.
        let saved = Arc::into_inner(self.unsaved).is_some_and(|unsaved| !unsaved.into_inner());
        if !(saved && handoff.drained && handoff.covered) {
            return Err(Cause::Uncertain.into());
        }
        let Target {
            file,
            limits,
            attempt,
        } = self.target;
        write(&file, limits, |db| {
            db.change_one(FINISH, &[attempt.0], Cause::Stale)
        })?;
        Ok(Completion {
            file,
            attempt,
            start: self.start,
        })
    }
}

/// Saves the rows of `messages` like `Saver::save_all`, and finishes the attempt
/// only if they lead to an `End`. Nothing is asked for after that.
///
/// The saver and the finisher must be the pair that one `begin` gave, which is
/// not checked. The stream must be trusted, in order and used only once. It must
/// stop if it is disconnected or cannot be read, which without an `End` leaves
/// the attempt pending.
///
/// A refused save is passed on as it is, and the finisher still refuses for any
/// reason of its own, such as a skipped row. After any refusal there is no
/// receipt, but the rows committed before it stay. If the last commit or close is
/// what failed, the database may say finished nevertheless.
pub fn receive(
    (saver, finisher): (Saver, Finisher),
    messages: impl Iterator<Item = Message>,
    handled: impl FnMut(Handled),
) -> Result<Completion, Refusal> {
    let mut ended = false;
    let rows = messages.map_while(|message| match message {
        Message::Row(row) => Some(row),
        Message::End => {
            ended = true;
            None
        }
    });
    saver.save_all(rows, handled)?;
    finisher.finish_with_receipt(Handoff {
        drained: ended,
        covered: ended,
    })
}

/// The receipt for one finished attempt, which only its `Finisher` gives.
///
/// It is good only while its database has an unbroken history that is trusted.
/// Once another attempt has begun there, it reads as `Unknown` by itself. The
/// caller must discard it if the history may have been broken, as when a later
/// start failed or the file was restored or replaced. Nothing here notices that.
pub struct Completion {
    file: CString,
    attempt: Attempt,
    start: i64,
}

impl Completion {
    /// Like `read`, for this attempt in its own file. Only if it still reads as
    /// finished, this also gives the save order it started from. Exactly the rows
    /// with a higher one in the same read were last saved by this attempt.
    pub fn read<T>(
        &self,
        rest: impl FnOnce(&Database) -> Result<T, c_int>,
    ) -> Result<(Status, Option<i64>, T), Refusal> {
        let (status, rest) = read(&self.file, self.attempt, rest)?;
        let finished = matches!(status, Status::Finished { .. });
        Ok((status, finished.then_some(self.start), rest))
    }
}

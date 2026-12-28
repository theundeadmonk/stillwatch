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
//! A row holds the last check of its file and, apart from it, the versions and
//! names of the last complete one. An incomplete or failed check leaves those as
//! they were, under the order of the save they came from. They are what was once
//! read at that path, not proof that the same file is still there. The worker is
//! told of a failed check only by its route, path and reason, so its row has no
//! facts of the file. The reason is that of the last failure the worker was given.
//! One that a retry then meets in a file found unchanged is silent, and changes
//! none.
//!
//! A database has two limits in pages. From the lower one on, the sink refuses
//! a record whose key has no row yet and goes on, so that the known rows can
//! still be refreshed. SQLite itself keeps the file from growing past the upper
//! one, where a write that needs more room fails and ends the worker. As the
//! worker takes a refused record as handled, its clean end does not say that
//! every record was saved. Only what the sink shows for each one does.
//!
//! Each worker here saves under an attempt of its own, as `session` describes.
//! The tests stand in for its caller: they vouch that every outcome lent to the
//! observer was offered, as `Handoff` defines it, and remember what was not. That
//! says nothing of what no observer was lent. The database numbers the attempts.
//!
//! The sink opens the database anew for each record, with one exception. The
//! worker of `exclusive` keeps one connection from before its first record until
//! after its last, which locks out all others. It needs a database in WAL mode,
//! which only `Store::in_wal_mode` makes, from a new one. There too a pause only
//! skips its record, and any other refusal ends the worker. So a clean end does
//! not say that every record was saved here either, and the attempt stays pending
//! if one was not. If the worker is refused at the start, all that was queued by
//! then is lost. The limits in pages are those of the database and do not bound
//! the log beside it.
//!
//! The worker of `patient` does the same, but begins its attempt itself and waits
//! if another connection is in the way before it has its lock. What is offered
//! meanwhile stays in the queue, within its bound. Closing it ends the wait with
//! one last try. If that fails too, all that was queued is lost. If the attempt
//! never began, the database does not even show that, and only the caller knows.
//!
//! Either way a handle never leaves the thread that opened it. Nothing here changes SQLite's process-wide
//! settings, which tests/sqlite_build.rs checks in a process of its own.

mod codec;
mod session;
mod stream;

use self::session::{
    Attempt, CREATE, Cause, Check, Completion, Database, Facts, Finisher, Handled, Handoff, LIMITS,
    Limits, Message, Refusal, Row, SET_PAGE, Saver, Statement, Status, Versions, token,
};
use super::{
    Draining, Offer, Worker,
    tests::{bare, next, reap, until},
};
use crate::{
    Inspected, Route,
    candidates::tests::{Fixture, set_attributes},
    delivery::worker::tests::{PATIENCE, bounded, wait},
    inspect::{FileFacts, Inspector, Mode, Reason},
    install,
    pe::{FixedVersions, listed_fixture},
    tests::{LISTED, LISTED_FIXED, sight, summary},
};
use libsqlite3_sys::*;
use std::{
    cell::Cell,
    ffi::{CStr, CString, c_int},
    fs::{self, File},
    iter,
    os::windows::fs::MetadataExt,
    slice,
    sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel, sync_channel},
    time::Duration,
};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_OFFLINE};

/// Adds a row like a save does, but fails if its key has one.
const INSERT: &CStr = c"INSERT INTO file (scope, live, path, outcome, size_bits, created_bits,
        saved, versions_saved,
        file_version, product_version, fixed_file_bits, fixed_product_bits,
        product_name, company_name, reason)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6,
        (SELECT last FROM counter), iif(?4 = 'complete', (SELECT last FROM counter), NULL),
        ?7, ?8, ?9, ?10, ?11, ?12, ?13)";
const SELECT: &CStr = c"SELECT scope, live, path, outcome, size_bits, created_bits,
        saved, versions_saved,
        file_version, product_version, fixed_file_bits, fixed_product_bits,
        product_name, company_name, reason
    FROM file ORDER BY scope, live, path";

/// Every row, sorted by scope, then route, then the bytes of the path.
fn rows(db: &Database) -> Vec<Saved> {
    let mut statement = db.prepare(SELECT).unwrap();
    let mut rows = Vec::new();
    while statement.step().unwrap() {
        rows.push(statement.saved());
    }
    statement.finish().unwrap();
    rows
}

/// Reading back, where anything unexpected fails the test.
impl Statement<'_> {
    fn nullable(&self, column: c_int) -> Option<i64> {
        self.integer(column).unwrap()
    }

    /// The integers in `column` and the next one, or `None` if both are NULL.
    fn pair(&self, column: c_int) -> Option<(i64, i64)> {
        let (first, second) = (self.nullable(column), self.nullable(column + 1));
        assert_eq!(first.is_some(), second.is_some(), "half a pair");
        first.zip(second)
    }

    /// A copy of the text, or `None` for NULL.
    fn text(&self, column: c_int) -> Option<String> {
        // SAFETY: the statement is prepared. Without a row the count is 0.
        let columns = unsafe { sqlite3_data_count(self.as_ptr()) };
        assert!((0..columns).contains(&column), "no column {column}");
        // SAFETY: the statement is on a row that has this column. The length
        // is asked for after the text, as SQLite requires, and the text is
        // copied before any later call could make it invalid.
        let bytes = unsafe {
            if sqlite3_column_type(self.as_ptr(), column) == SQLITE_NULL {
                return None;
            }
            let text = sqlite3_column_text(self.as_ptr(), column);
            assert!(!text.is_null(), "out of memory");
            let length = sqlite3_column_bytes(self.as_ptr(), column);
            slice::from_raw_parts(text, usize::try_from(length).unwrap()).to_vec()
        };
        Some(String::from_utf8(bytes).unwrap())
    }

    /// The current row of `SELECT`. Fails if its columns contradict each other.
    fn saved(&self) -> Saved {
        let saved = self.nullable(6).unwrap();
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
            product_name: self.text(12),
            company_name: self.text(13),
        };
        let versions_saved = self.nullable(7);
        assert!(
            versions_saved.is_some() || versions == Versions::default(),
            "versions without an order"
        );
        let versions = versions_saved.map(|order| (order, versions));
        let reason = self.text(14).map(|text| {
            let known = Reason::ALL.into_iter();
            let mut known = known.filter(|reason| token(*reason) == Some(&text));
            known.next().expect("an unknown reason")
        });
        let outcome = self.text(3).unwrap();
        let (check, previous) = match (outcome.as_str(), facts, versions, reason) {
            ("complete", Some(facts), Some((order, versions)), None) if order == saved => {
                (Check::Complete { facts, versions }, None)
            }
            ("partial", Some(facts), previous, None) => (Check::Partial { facts }, previous),
            ("failed", None, previous, Some(reason)) => (Check::Failed { reason }, previous),
            other => panic!("contradictory row: {other:?}"),
        };
        if let Some((order, _)) = &previous {
            assert!((1..saved).contains(order), "previous versions not older");
        }
        Saved {
            saved,
            row: Row {
                scope: self.nullable(0).unwrap(),
                route: match self.nullable(1).unwrap() {
                    0 => Route::Startup,
                    _ => Route::Live,
                },
                path: self.text(2).unwrap(),
                check,
            },
            previous,
        }
    }
}

fn unpack(bits: i64) -> [u16; 4] {
    [48, 32, 16, 0].map(|shift| (bits >> shift) as u16)
}

/// A row as read back.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Saved {
    /// The save order of `row`.
    saved: i64,
    row: Row,
    /// The versions and names of the last complete check of this key and their
    /// own save order. `None` if there was none, or if `row` is that check.
    previous: Option<(i64, Versions)>,
}

/// The row saved last for exactly this scope and path, by either route. Its
/// previous versions may be older than those of the other route.
fn latest_saved<'a>(rows: &'a [Saved], scope: i64, path: &str) -> Option<&'a Saved> {
    rows.iter()
        .filter(|kept| kept.row.scope == scope && kept.row.path == path)
        .max_by_key(|kept| kept.saved)
}

/// The check of `latest_saved` and its route, without any previous versions.
fn latest_check<'a>(rows: &'a [Saved], scope: i64, path: &str) -> Option<(Route, &'a Check)> {
    latest_saved(rows, scope, path).map(|kept| (kept.row.route, &kept.row.check))
}

/// What one read by a receipt gave, all of the same moment.
struct Snapshot {
    status: Status,
    /// The save order that the attempt started from, only if it is finished.
    start: Option<i64>,
    rows: Vec<Saved>,
}

impl Snapshot {
    /// Reads through a new connection that cannot write.
    fn of(completion: &Completion) -> Self {
        let (status, start, rows) = completion.read(|db| Ok(rows(db))).unwrap();
        Self {
            status,
            start,
            rows,
        }
    }

    /// The row of `latest_saved`, and whether it was rechecked. That means only
    /// that the latest saved check of this scope and path is complete and was
    /// saved in this finished attempt, whatever may be missing from before it.
    ///
    /// It does not say that the file is still there or installed, that all files
    /// were covered, or that no later check was tried. Without it, the file may
    /// have been checked all the same.
    fn latest(&self, scope: i64, path: &str) -> Option<(&Saved, bool)> {
        let kept = latest_saved(&self.rows, scope, path)?;
        let complete = matches!(kept.row.check, Check::Complete { .. });
        let rechecked = complete && self.start.is_some_and(|start| kept.saved > start);
        Some((kept, rechecked))
    }
}

/// How a sink saves one record.
type Save = fn(&mut Saver, &Row) -> Result<(), Refusal>;

/// Saves like `Saver::save`, but then fails by adding the same key again, once
/// the row is shown to be staged.
fn save_twice(saver: &mut Saver, row: &Row) -> Result<(), Refusal> {
    saver.save_then(row, |db| {
        // The key is unique, so this check has replaced any earlier one.
        assert!(rows(db).iter().any(|kept| kept.row == *row), "not staged");
        db.write(INSERT, row)
    })
}

/// A refusal within a transaction, which was rolled back.
fn refused(cause: Cause) -> Refusal {
    Refusal {
        rollback: Some(SQLITE_OK),
        ..cause.into()
    }
}

/// What `save_twice` ends with.
fn repeated() -> Refusal {
    refused(Cause::Sqlite(SQLITE_CONSTRAINT_PRIMARYKEY))
}

/// A caller that has no doubt.
const SURE: Handoff = Handoff {
    drained: true,
    covered: true,
};

/// A database in a folder of its own. Holds no handle to either.
struct Store {
    folder: Fixture,
    file: CString,
    /// What the workers started here keep to.
    limits: Limits,
    /// The number that the last successful `begin` gave. Never used to begin.
    latest: Cell<Option<Attempt>>,
}

impl Store {
    const NAME: &str = "store-\u{e9}\u{540d}.db";

    fn new(label: &str) -> Self {
        let folder = Fixture::new(label);
        let path = folder.path(Self::NAME);
        // SQLite takes an empty file for an empty database.
        File::create_new(&path).unwrap();
        let file = CString::new(path.to_str().unwrap()).unwrap();
        let db = Database::open(&file, SQLITE_OPEN_READWRITE).unwrap();
        db.run(SET_PAGE).unwrap();
        db.run(CREATE).unwrap();
        assert_eq!(db.close(), SQLITE_OK);
        Self {
            folder,
            file,
            limits: LIMITS,
            latest: Cell::new(None),
        }
    }

    /// Like `new`, but in WAL mode.
    fn in_wal_mode(label: &str) -> Self {
        let store = Self::new(label);
        let db = Database::open(&store.file, SQLITE_OPEN_READWRITE).unwrap();
        db.run(c"PRAGMA journal_mode = WAL").unwrap();
        assert_eq!(db.close(), SQLITE_OK);
        // The mode is kept in the file, as its versions for writing and reading.
        let header = fs::read(store.folder.path(Self::NAME)).unwrap();
        assert_eq!(header[18..20], [2, 2]);
        store
    }

    /// The latest attempt that began here. Fails if there is none.
    fn latest(&self) -> Attempt {
        self.latest.get().unwrap()
    }

    /// Begins an attempt and notes its number. A refusal leaves the last one.
    fn begin(&self, known_gap: bool) -> Result<(Saver, Finisher), Refusal> {
        let (attempt, saver, finisher) = session::begin(&self.file, self.limits, known_gap)?;
        self.latest.set(Some(attempt));
        Ok((saver, finisher))
    }

    /// Starts a worker for `scope`, in an attempt of its own, that shows how each
    /// save went once its database is closed. It goes on after a pause, but no
    /// other refusal.
    fn start(&self, scope: i64, save: Save) -> (Worker, Receiver<Result<(), Refusal>>, Finisher) {
        let (mut saver, finisher) = self.begin(false).unwrap();
        let (show, saves) = channel();
        let worker = Worker::start(move |outcome| {
            let saved = save(&mut saver, &Row::new(scope, &outcome));
            // To the worker this means handled, which is not always saved.
            let handled = match &saved {
                Ok(()) => Ok(()),
                Err(refusal) if *refusal == refused(Cause::Paused) => Ok(()),
                Err(_) => Err(()),
            };
            show.send(saved).unwrap();
            handled
        });
        (worker.unwrap(), saves, finisher)
    }

    /// Offers `items` to a new worker for `scope`, which ends before this
    /// returns. Gives whether it ended clean, and what its sink refused. Its
    /// attempt must finish exactly if both show no loss.
    fn deliver(&self, scope: i64, save: Save, items: &[Inspected<'_>]) -> (bool, Vec<Refusal>) {
        let (mut worker, saves, finisher) = self.start(scope, save);
        let offers: Vec<_> = items.iter().map(|item| worker.offer(item)).collect();
        let drained = reap(worker.close());
        // Checked only now, so that no failure leaves the file in use.
        assert!(offers.iter().all(|offer| *offer == Offer::Queued));
        let refusals: Vec<_> = saves.iter().filter_map(Result::err).collect();
        let finished = finisher.finish(Handoff { drained, ..SURE });
        let expected = if drained && refusals.is_empty() {
            Ok(())
        } else {
            Err(Cause::Uncertain.into())
        };
        assert_eq!(finished, expected);
        (drained, refusals)
    }

    /// What the database says of `attempt`, and every row, through a new
    /// connection that cannot write.
    fn read(&self, attempt: Attempt) -> (Status, Vec<Saved>) {
        session::read(&self.file, attempt, |db| Ok(rows(db))).unwrap()
    }

    /// What the database says of the latest attempt that began here.
    fn status(&self) -> Status {
        self.read(self.latest()).0
    }

    fn rows(&self) -> Vec<Saved> {
        self.read(self.latest()).1
    }

    /// What `sql` gives through a new connection that cannot write.
    fn number(&self, sql: &CStr) -> i64 {
        let db = Database::open(&self.file, SQLITE_OPEN_READONLY).unwrap();
        let number = db.number(sql).unwrap();
        assert_eq!(db.close(), SQLITE_OK);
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

/// Starts a worker for `scope` that saves through one connection of its own. It
/// shows each record saved or skipped while that is open, and a refusal once it is
/// closed.
fn exclusive(saver: Saver, scope: i64) -> (Worker, Receiver<Result<Handled, Refusal>>) {
    let (show, saves) = channel();
    let worker = Worker::run(move |items| {
        let rows = items.map(|item| Row::new(scope, &item.view()));
        let ended = saver.save_all(rows, |handled| show.send(Ok(handled)).unwrap());
        ended.map_err(|refusal| show.send(Err(refusal)).unwrap())
    });
    (worker.unwrap(), saves)
}

/// Whether `refusal` is only that another connection has the lock, and nothing
/// was left open.
fn is_busy(refusal: &Refusal) -> bool {
    matches!(refusal.cause, Cause::Sqlite(code) if code & 0xff == SQLITE_BUSY)
        && matches!(refusal.rollback, None | Some(SQLITE_OK))
        && refusal.close == SQLITE_OK
}

/// The first wait of a `Patient` worker, and the longest.
const DELAY: Duration = Duration::from_millis(50);
const LONGEST: Duration = Duration::from_millis(400);

/// When to try again to begin an attempt or to get its lock.
struct Retry {
    /// Disconnected once the worker is told to stop, and `None` once it saw that.
    stop: Option<Receiver<()>>,
    /// Gets one signal, before the first wait.
    warn: Option<Sender<()>>,
    delay: Duration,
}

impl Retry {
    /// Waits and returns true if `refusal` only says that the database is busy.
    /// A stop cuts the wait short, and from then on nothing is tried again.
    fn again(&mut self, refusal: &Refusal) -> bool {
        let Some(stop) = self.stop.as_ref().filter(|_| is_busy(refusal)) else {
            return false;
        };
        if let Some(warn) = self.warn.take() {
            // Nobody has to listen.
            let _ = warn.send(());
        }
        if stop.recv_timeout(self.delay) != Err(RecvTimeoutError::Timeout) {
            self.stop = None;
        }
        self.delay = (2 * self.delay).min(LONGEST);
        true
    }
}

/// A worker that waits for its database at the start. Dropping this detaches the
/// worker like any other, but also ends its wait.
struct Patient {
    worker: Worker,
    stop: Sender<()>,
}

impl Patient {
    /// Like `Worker::close`, and lets a waiting worker try one last time.
    fn close(self) -> Draining {
        let draining = self.worker.close();
        drop(self.stop);
        draining
    }
}

/// What the worker of a `Patient` shows. It goes on if any of these is dropped.
struct Shown {
    /// One signal if it has to wait at all.
    waiting: Receiver<()>,
    /// The attempt, once it began.
    begun: Receiver<(Attempt, Finisher)>,
    /// Each record saved or skipped, and then the refusal that ended it, if any.
    saves: Receiver<Result<Handled, Refusal>>,
}

/// Starts a worker for `scope` that begins its own attempt, told of `known_gap`,
/// and then saves like that of `exclusive`. While another connection keeps it
/// from either, it waits, first for `delay`.
fn patient(store: &Store, scope: i64, known_gap: bool, delay: Duration) -> (Patient, Shown) {
    let (file, limits) = (store.file.clone(), store.limits);
    let (stop, stopped) = channel();
    let (warn, waiting) = channel();
    let (hand, begun) = channel();
    let (show, saves) = channel();
    let worker = Worker::run(move |items| {
        let mut retry = Retry {
            stop: Some(stopped),
            warn: Some(warn),
            delay,
        };
        let started = loop {
            match session::begin(&file, limits, known_gap) {
                Err(refusal) if retry.again(&refusal) => {}
                started => break started,
            }
        };
        let ended = started.and_then(|(attempt, saver, finisher)| {
            let _ = hand.send((attempt, finisher));
            let rows = items.map(|item| Row::new(scope, &item.view()));
            let handled = |handled| {
                let _ = show.send(Ok(handled));
            };
            saver.save_all_retrying(rows, handled, |refusal| retry.again(refusal))
        });
        ended.map_err(|refusal| {
            let _ = show.send(Err(refusal));
        })
    });
    let worker = worker.unwrap();
    let shown = Shown {
        waiting,
        begun,
        saves,
    };
    (Patient { worker, stop }, shown)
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
        assert_eq!(store.deliver(1, Saver::save, &first), (true, vec![]));
        assert_eq!(store.deliver(2, Saver::save, &other), (true, vec![]));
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
        assert_eq!(store.deliver(1, Saver::save, &last), (true, vec![]));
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
        assert_eq!(store.deliver(1, Saver::save, &seen), (true, vec![]));
        let rows = store.rows();
        let expected = [
            alone(1, Row::of(1, &seen[0])),
            alone(2, Row::of(1, &seen[1])),
        ];
        assert_eq!(rows, expected);
        let live = Row::of(1, &seen[1]).check;
        assert_eq!(latest_check(&rows, 1, path), Some((Route::Live, &live)));

        // The same startup record again, which only its order can put last.
        assert_eq!(store.deliver(1, Saver::save, &seen[..1]), (true, vec![]));
        // Later saves of a path that differs in case, and in another scope.
        let case = [Inspected {
            file_version: Some("8.0"),
            ..bare(r"C:\App\tool.exe")
        }];
        let other = [Inspected {
            file_version: Some("9.0"),
            ..bare(path)
        }];
        assert_eq!(store.deliver(1, Saver::save, &case), (true, vec![]));
        assert_eq!(store.deliver(2, Saver::save, &other), (true, vec![]));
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
fn only_a_latest_complete_check_saved_in_the_finished_attempt_is_rechecked() {
    bounded(|| {
        let store = Store::new("store-rechecked");
        let [again, unseen, other_case, partial, unread, moved] =
            ["a", "b", "B", "c", "d", "e"].map(|name| format!(r"C:\App\{name}.exe"));
        let seen = |path| Inspected {
            file_version: Some("1.0"),
            ..bare(path)
        };
        let complete = |scope, path| Row::of(scope, &seen(path));
        let save = |rows: &[Row]| {
            let (mut saver, finisher) = store.begin(false).unwrap();
            for row in rows {
                assert_eq!(saver.save(row), Ok(()));
            }
            drop(saver);
            finisher.finish_with_receipt(SURE).unwrap()
        };
        // The unseen one has the very order that the next attempt starts from.
        save(&[complete(1, &again), complete(1, &unseen)]);
        let completion = save(&[
            // The same values as before, so only the order can tell.
            complete(1, &again),
            complete(1, &other_case),
            complete(2, &unseen),
            complete(1, &partial),
            Row::of(
                1,
                &Inspected {
                    incomplete: true,
                    ..seen(&partial)
                },
            ),
            complete(1, &unread),
            failed(Route::Live, &unread, Reason::InUse),
            Row {
                route: Route::Startup,
                ..complete(1, &moved)
            },
            failed(Route::Live, &moved, Reason::NotFound),
        ]);
        let snapshot = Snapshot::of(&completion);
        assert_eq!(snapshot.status, Status::Finished { prior: false });
        let versions = Versions {
            file: Some("1.0".into()),
            ..Versions::default()
        };
        for (scope, path, saved, previous, rechecked) in [
            (1, &again, 3, None, true),
            (1, &unseen, 2, None, false),
            (1, &other_case, 4, None, true),
            (2, &unseen, 5, None, true),
            // The versions kept from this attempt do not count.
            (1, &partial, 7, Some(6), false),
            (1, &unread, 9, Some(8), false),
            // Nor does the complete check by the other route.
            (1, &moved, 11, None, false),
        ] {
            let (kept, marked) = snapshot.latest(scope, path).unwrap();
            assert_eq!((kept.saved, marked), (saved, rechecked), "{scope} {path}");
            let previous = previous.map(|order| (order, versions.clone()));
            assert_eq!(kept.previous, previous, "{scope} {path}");
        }
        assert_eq!(snapshot.latest(2, &again), None);

        // From the next start on, the receipt says nothing of any row.
        let expect_stale = || {
            let snapshot = Snapshot::of(&completion);
            assert_eq!(snapshot.status, Status::Unknown);
            for Saved { row, .. } in &snapshot.rows {
                let (_, rechecked) = snapshot.latest(row.scope, &row.path).unwrap();
                assert!(!rechecked, "{row:?}");
            }
        };
        let (mut saver, finisher) = store.begin(false).unwrap();
        expect_stale();
        assert_eq!(saver.save(&complete(1, &again)), Ok(()));
        expect_stale();
        drop(saver);
        assert_eq!(finisher.finish(SURE), Ok(()));
        expect_stale();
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
        assert_eq!(store.deliver(1, Saver::save, &earlier), (true, vec![]));
        let [a, b] = earlier.each_ref().map(|seen| Row::of(1, seen));
        let mut rows = [alone(1, a), alone(2, b)];
        assert_eq!(store.rows(), rows);

        // The first write replaces the row, and the second repeats its key.
        let new = [Inspected {
            file_version: Some("2.0"),
            ..bare(r"C:\App\a.exe")
        }];
        let outcome = store.deliver(1, save_twice, &new);
        assert_eq!(outcome, (false, vec![repeated()]));
        let uncertain = Status::Pending { prior: false };
        assert_eq!(store.read(store.latest()), (uncertain, rows.to_vec()));

        // The next save takes the number that the failed one gave back. Its
        // clean end does not hide that something was missing before.
        assert_eq!(store.deliver(1, Saver::save, &new), (true, vec![]));
        rows[0] = alone(3, Row::of(1, &new[0]));
        let recovered = Status::Finished { prior: true };
        assert_eq!(store.read(store.latest()), (recovered, rows.to_vec()));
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
        let deliver = |item: Inspected<'_>| {
            assert_eq!(store.deliver(1, Saver::save, &[item]), (true, vec![]))
        };
        // No worker is running when this is called.
        let fail = |reason| {
            let failed = row(Route::Live, Check::Failed { reason });
            let (mut saver, finisher) = store.begin(false).unwrap();
            assert_eq!(saver.save(&failed), Ok(()));
            drop(saver);
            assert_eq!(finisher.finish(SURE), Ok(()));
            Check::Failed { reason }
        };

        deliver(Inspected {
            route: Route::Startup,
            facts: &seen(5, 6),
            product_version: Some("1"),
            ..bare(path)
        });
        assert_eq!(store.rows(), slice::from_ref(&startup));
        // The versions of the startup row do not count as previous ones.
        expect(2, fail(Reason::NotFound), None);

        let high = FixedVersions {
            file: [32769, 2, 3, 65535],
            product: [65534, 32768, 32767, 0],
        };
        deliver(Inspected {
            facts: &seen(7, 0x8000_0000_0000_0011),
            file_version: Some("9.1 (live)"),
            product_version: Some("2026 R1"),
            fixed: Some(high),
            product: Some("Tool \u{540d}"),
            company: Some("Contoso"),
            ..bare(path)
        });
        let first = Versions {
            file: Some("9.1 (live)".into()),
            product: Some("2026 R1".into()),
            fixed: Some(high),
            product_name: Some("Tool \u{540d}".into()),
            company_name: Some("Contoso".into()),
        };
        let complete = Check::Complete {
            facts: facts(7, 0x8000_0000_0000_0011),
            versions: first.clone(),
        };
        expect(3, complete.clone(), None);
        let bits = [
            c"SELECT created_bits FROM file WHERE saved = 3",
            c"SELECT fixed_file_bits FROM file WHERE saved = 3",
            c"SELECT fixed_product_bits FROM file WHERE saved = 3",
        ]
        .map(|sql| store.number(sql).cast_unsigned());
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
        let outcome = store.deliver(1, save_twice, &[Inspected { ..partial }]);
        assert_eq!(outcome, (false, vec![repeated()]));
        expect(3, complete, None);

        // Facts of zero are not missing ones, and the order is used again.
        deliver(Inspected { ..partial });
        let zero = Check::Partial { facts: facts(0, 0) };
        expect(4, zero.clone(), Some((3, first.clone())));
        // Only the last reason is kept, and none once the file was inspected.
        for (saved, reason) in [(5, Reason::AccessDenied), (6, Reason::InUse)] {
            expect(saved, fail(reason), Some((3, first.clone())));
        }
        deliver(Inspected { ..partial });
        expect(7, zero.clone(), Some((3, first)));

        // Lower numbers replace higher ones like any others, and a missing name
        // clears the one before it.
        let low = FixedVersions {
            file: [0; 4],
            product: [0; 4],
        };
        deliver(Inspected {
            facts: &seen(8, u64::MAX),
            file_version: Some("0.1"),
            product_version: Some("2025"),
            fixed: Some(low),
            product: Some("Tool 2"),
            ..bare(path)
        });
        let second = Check::Complete {
            facts: facts(8, u64::MAX),
            versions: Versions {
                file: Some("0.1".into()),
                product: Some("2025".into()),
                fixed: Some(low),
                product_name: Some("Tool 2".into()),
                company_name: None,
            },
        };
        expect(8, second, None);

        // A complete check that found no versions or names leaves none to keep.
        deliver(Inspected {
            facts: &seen(9, 10),
            ..bare(path)
        });
        let none = Check::Complete {
            facts: facts(9, 10),
            versions: Versions::default(),
        };
        expect(9, none, None);
        deliver(partial);
        expect(10, zero, Some((9, Versions::default())));
        store.remove();
    });
}

#[test]
fn each_reason_has_its_own_token_and_what_is_no_failure_is_refused() {
    bounded(|| {
        let store = Store::new("store-reasons");
        let path = r"C:\App\Tool.exe";
        // Spelled out, as a stored token must never change its meaning.
        let tokens = [
            (Reason::NotFound, "not-found"),
            (Reason::AccessDenied, "access-denied"),
            (Reason::InUse, "in-use"),
            (Reason::Unreadable, "unreadable"),
            (Reason::Header, "header"),
            (Reason::Unsupported, "unsupported"),
            (Reason::Changed, "changed"),
            (Reason::Unknown, "unknown"),
            (Reason::UnsafePath, "unsafe-path"),
        ];
        let failures = tokens.iter().map(|(reason, _)| *reason);
        assert!(failures.chain([Reason::Incomplete]).eq(Reason::ALL));
        // The token of the only row, and that row.
        let read = || {
            let read = session::read(&store.file, store.latest(), |db| {
                let mut statement = db.prepare(c"SELECT reason FROM file")?;
                assert!(statement.step()?);
                let token = statement.text(0).unwrap();
                statement.finish()?;
                Ok((token, rows(db)))
            });
            read.unwrap().1
        };
        let (mut saver, finisher) = store.begin(false).unwrap();
        for (saved, (reason, token)) in (1..).zip(tokens) {
            let row = failed(Route::Live, path, reason);
            assert_eq!(saver.save(&row), Ok(()));
            assert_eq!(read(), (token.into(), vec![alone(saved, row)]));
        }

        // Without a token this is no failed check, and takes no number either.
        let kept = read();
        let wrong = failed(Route::Live, path, Reason::Incomplete);
        let refusal = refused(Cause::Sqlite(SQLITE_CONSTRAINT_CHECK));
        assert_eq!(saver.save(&wrong), Err(refusal));
        assert_eq!(read(), kept);
        assert_eq!(store.number(c"SELECT last FROM counter"), 9);
        drop(saver);
        assert_eq!(finisher.finish(SURE), Err(Cause::Uncertain.into()));
        store.remove();
    });
}

#[test]
fn a_database_of_another_format_is_refused_unchanged() {
    bounded(|| {
        let store = Store::new("store-format");
        // The tables still fit, so only the check keeps an attempt from writing.
        let db = Database::open(&store.file, SQLITE_OPEN_READWRITE).unwrap();
        db.run(c"PRAGMA user_version = 5").unwrap();
        assert_eq!(db.close(), SQLITE_OK);
        let read = || fs::read(store.folder.path(Store::NAME)).unwrap();
        let before = read();
        // Refused before there is anything to give to a worker.
        let refusal = refused(Cause::Format(5));
        assert_eq!(store.begin(false).err(), Some(refusal));
        // Nor does it say anything of an attempt, here the first there could be.
        let first = Attempt::new(1).unwrap();
        let status = session::read(&store.file, first, |_| Ok(()));
        assert_eq!(status, Err(refused(Cause::Format(5))));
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
            store.deliver(1, Saver::save, &[bare(a), bare(b)]),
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
        let (mut worker, saves, finisher) = store.start(1, Saver::save);
        // The worker is idle once it has shown the result.
        let mut save = |item: Inspected<'_>| {
            assert_eq!(worker.offer(&item), Offer::Queued);
            (next(&saves), store.pages())
        };
        // At the limit, neither another case nor another route is known.
        assert_eq!(save(small(a)), (Ok(()), start));
        let paused = || Err(refused(Cause::Paused));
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
        // Clean, though three records were not saved, which the attempt knows.
        assert!(!worker.lost());
        assert!(reap(worker.close()));
        assert_eq!(saves.iter().count(), 0);
        assert_eq!(finisher.finish(SURE), Err(Cause::Uncertain.into()));
        assert_eq!(store.status(), Status::Pending { prior: false });
        // The refused ones took no number.
        let mut rows = [
            alone(4, Row::of(1, &grown(a))),
            alone(2, Row::of(1, &bare(b))),
        ];
        assert_eq!(store.rows(), rows);

        // Without a free page, the other key cannot grow within this size.
        assert_eq!(store.number(c"PRAGMA freelist_count"), 0);
        store.limits.max = full;
        let (clean, refusals) = store.deliver(1, Saver::save, &[grown(b)]);
        assert!(!clean);
        // Whether SQLite rolls back by itself is up to it.
        assert!(
            matches!(
                refusals[..],
                [Refusal {
                    cause: Cause::Sqlite(SQLITE_FULL),
                    rollback: None | Some(SQLITE_OK),
                    close: SQLITE_OK,
                }]
            ),
            "{refusals:?}"
        );
        assert_eq!(store.rows(), rows);
        assert_eq!(store.pages(), full);

        // A new worker still saves what fits, under the next number.
        assert_eq!(store.deliver(1, Saver::save, &[small(b)]), (true, vec![]));
        rows[1] = alone(5, Row::of(1, &small(b)));
        assert_eq!(store.rows(), rows);
        assert_eq!(store.pages(), full);
        store.remove();
    });
}

/// The versions and names that `listed_fixture` claims, as a complete check saves
/// them.
fn listed_versions() -> Versions {
    let [product_name, company_name, file, product] = LISTED.map(|text| text.map(Into::into));
    Versions {
        file,
        product,
        fixed: Some(LISTED_FIXED),
        product_name,
        company_name,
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

fn failed(route: Route, path: &str, reason: Reason) -> Row {
    Row {
        scope: 1,
        route,
        path: path.into(),
        check: Check::Failed { reason },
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
        let (mut worker, saves, finisher) = store.start(1, Saver::save);
        assert!(sight(&mut worker, Route::Live, path).ends_with("\tnew\n"));
        assert_eq!(next(&saves), Ok(()));
        assert_eq!(store.rows(), [alone(1, complete.clone())]);

        set_attributes(&folder.0, FILE_ATTRIBUTE_OFFLINE.0);
        assert_eq!(sight(&mut worker, Route::Live, path), "");
        assert_eq!(next(&saves), Ok(()));
        let unread = Saved {
            saved: 2,
            row: failed(Route::Live, path, Reason::UnsafePath),
            previous: Some((1, listed_versions())),
        };
        assert_eq!(store.rows(), slice::from_ref(&unread));
        let warned = summary().unwrap();
        assert!(warned.contains("checked safely = 1"), "{warned}");

        // A retry that fails too, for another reason, is silent. It leaves the row
        // as it was and does not use up the next one.
        set_attributes(&folder.0, FILE_ATTRIBUTE_NORMAL.0);
        let writer = File::options().write(true).open(&file).unwrap();
        assert_eq!(sight(&mut worker, Route::Live, path), "");
        drop(writer);
        assert_eq!(saves.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(store.rows(), [unread]);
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
        assert_eq!(finisher.finish(SURE), Ok(()));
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
        let (mut worker, saves, finisher) = store.start(1, Saver::save);
        set_attributes(&folder.0, FILE_ATTRIBUTE_OFFLINE.0);
        assert_eq!(sight(&mut worker, Route::Live, path), "");
        assert_eq!(next(&saves), Ok(()));
        let unread = alone(1, failed(Route::Live, path, Reason::UnsafePath));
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
        assert_eq!(finisher.finish(SURE), Ok(()));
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
        let (mut saver, finisher) = store.begin(false).unwrap();
        let (take, taken) = channel();
        let (gate, held) = channel();
        let (show, saves) = channel();
        let mut save: Save = Saver::save;
        let mut old = Worker::start(move |outcome| {
            take.send(()).unwrap();
            wait(&held);
            let saved = save(&mut saver, &Row::new(1, &outcome));
            save = save_twice;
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
        assert_eq!(next(&saves), Err(repeated()));
        until(|| old.lost());
        assert!(sight(&mut old, Route::Live, unsent).ends_with("\tnew\n"));
        assert!(!reap(old.close()));
        // The sink never got the queued file.
        assert_eq!(taken.iter().count(), 0);
        assert_eq!(saves.iter().count(), 0);
        let failed = Handoff {
            drained: false,
            ..SURE
        };
        let receipt = finisher.finish_with_receipt(failed);
        assert_eq!(receipt.err(), Some(Cause::Uncertain.into()));
        let uncertain = Status::Pending { prior: false };
        assert_eq!(store.read(store.latest()), (uncertain, vec![first]));

        // Each route and spelling is due once, though the inspector tracks both
        // spellings as one file that has not changed.
        let (worker, saves, finisher) = store.start(1, Saver::save);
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
        let completion = finisher.finish_with_receipt(SURE).unwrap();
        // The order goes on from the only earlier save, whose row was replaced.
        let rows: Vec<_> = (2..)
            .zip(due)
            .map(|(saved, (route, path))| alone(saved, listed(route, path)))
            .collect();
        let snapshot = Snapshot::of(&completion);
        assert_eq!(snapshot.status, Status::Finished { prior: true });
        assert_eq!(snapshot.rows, rows);
        // The older loss stands, and still each path was rechecked.
        for path in [upper, path, queued, unsent] {
            let (_, rechecked) = snapshot.latest(1, path).unwrap();
            assert!(rechecked, "{path}");
        }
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
        let (mut saver, finisher) = store.begin(false).unwrap();
        let (gate, held) = channel();
        let (show, sunk) = channel();
        let mut worker = Worker::start(move |outcome| {
            let row = Row::new(1, &outcome);
            let is_filler = row.path == held_path;
            if !is_filler {
                saver.save(&row).map_err(|_| ())?;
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
        // Every save went well, so only the worker's end tells.
        let lossy = Handoff {
            drained: false,
            ..SURE
        };
        assert_eq!(finisher.finish(lossy), Err(Cause::Uncertain.into()));
        let uncertain = Status::Pending { prior: false };
        let rows = vec![alone(2, complete)];
        assert_eq!(store.read(store.latest()), (uncertain, rows));
        store.remove();
    });
}

#[test]
fn only_a_covered_attempt_whose_saver_is_gone_finishes() {
    bounded(|| {
        let store = Store::new("store-doubt");
        let clean = [bare(r"C:\App\a.exe")];
        assert_eq!(store.deliver(1, Saver::save, &clean), (true, vec![]));
        assert_eq!(store.status(), Status::Finished { prior: false });
        // One that never began has nothing of the finished one before it.
        let unknown = Attempt::new(9).unwrap();
        assert_eq!(store.read(unknown).0, Status::Unknown);
        assert_eq!([0, -1, i64::MIN].map(Attempt::new), [None; 3]);

        // Abandoned without a record.
        drop(store.begin(false).unwrap());
        assert_eq!(store.status(), Status::Pending { prior: false });
        // The next one has no record either, and still shows it.
        assert_eq!(store.deliver(1, Saver::save, &[]), (true, vec![]));
        assert_eq!(store.status(), Status::Finished { prior: true });

        // The worker lost nothing, but its caller knows better.
        let (mut worker, saves, finisher) = store.start(1, Saver::save);
        let offer = worker.offer(&bare(r"C:\App\b.exe"));
        assert!(reap(worker.close()));
        assert_eq!(offer, Offer::Queued);
        assert_eq!(saves.iter().collect::<Vec<_>>(), [Ok(())]);
        let missed = Handoff {
            covered: false,
            ..SURE
        };
        assert_eq!(finisher.finish(missed), Err(Cause::Uncertain.into()));
        assert_eq!(store.status(), Status::Pending { prior: true });

        // More could still be saved, whatever the caller says.
        let (saver, finisher) = store.begin(false).unwrap();
        assert_eq!(finisher.finish(SURE), Err(Cause::Uncertain.into()));
        drop(saver);
        assert_eq!(store.status(), Status::Pending { prior: true });
        store.remove();
    });
}

#[test]
fn an_attempt_that_is_not_the_latest_changes_nothing() {
    bounded(|| {
        let mut store = Store::new("store-stale");
        let known = Row::of(1, &bare(r"C:\App\a.exe"));
        let new = Row::of(1, &bare(r"C:\App\b.exe"));
        // Its saver is gone, so only a later attempt keeps it from finishing.
        let (idle, finisher) = store.begin(false).unwrap();
        drop(idle);
        let first = store.latest();
        // At its limit from the start, so that a new key would only be a pause.
        store.limits.pause = 1;
        let (mut stale, _abandoned) = store.begin(false).unwrap();
        let second = store.latest();
        store.limits.pause = LIMITS.pause;
        let (mut saver, latest) = store.begin(false).unwrap();
        // Numbered by the database alone, each through a connection of its own.
        let third = store.latest();
        assert!(first != second && first != third && second != third);
        assert_eq!(saver.save(&known), Ok(()));

        let kept = (
            Status::Pending { prior: true },
            vec![alone(1, known.clone())],
        );
        for row in [&new, &known] {
            assert_eq!(stale.save(row), Err(refused(Cause::Stale)));
        }
        assert_eq!(finisher.finish(SURE), Err(refused(Cause::Stale)));
        assert_eq!(store.read(third), kept);
        for old in [first, second] {
            assert_eq!(store.read(old).0, Status::Unknown);
        }

        // None of that is a loss of the latest one, which goes on in order.
        assert_eq!(saver.save(&new), Ok(()));
        drop(saver);
        assert_eq!(latest.finish(SURE), Ok(()));
        let rows = vec![alone(1, known), alone(2, new)];
        let finished = Status::Finished { prior: true };
        assert_eq!(store.read(third), (finished, rows));
        store.remove();
    });
}

#[test]
fn a_commit_that_a_reader_blocks_neither_begins_nor_finishes_an_attempt() {
    bounded(|| {
        let store = Store::new("store-busy");
        let [a, b] = [r"C:\App\a.exe", r"C:\App\b.exe"].map(|path| Row::of(1, &bare(path)));
        // Reads within a transaction until closed. A writer can still stage its
        // changes, and fails at once when it has to replace what is read.
        let reader = || {
            let db = Database::open(&store.file, SQLITE_OPEN_READONLY).unwrap();
            db.run(c"BEGIN").unwrap();
            assert_eq!(db.number(c"SELECT count(*) FROM counter"), Ok(1));
            db
        };
        let blocked = || refused(Cause::Commit(SQLITE_BUSY));

        let (mut saver, finisher) = store.begin(false).unwrap();
        assert_eq!(saver.save(&a), Ok(()));
        drop(saver);
        assert_eq!(finisher.finish(SURE), Ok(()));
        let earlier = store.latest();

        // The caller notes what it saw without a saver until one attempt begins.
        let mut known_gap = false;
        let held = reader();
        for _ in 0..2 {
            assert_eq!(store.begin(known_gap).err(), Some(blocked()));
            known_gap = true;
        }
        assert_eq!(held.close(), SQLITE_OK);
        // Neither gave a number, and the earlier end is still there.
        assert_eq!(store.latest(), earlier);
        let rows = vec![alone(1, a.clone())];
        let finished = Status::Finished { prior: false };
        assert_eq!(store.read(earlier), (finished, rows));

        // Only the caller could tell this one of the gap.
        let (mut saver, finisher) = store.begin(known_gap).unwrap();
        assert_ne!(store.latest(), earlier);
        assert_eq!(saver.save(&b), Ok(()));
        drop(saver);
        assert_eq!(finisher.finish(SURE), Ok(()));
        let rows = vec![alone(1, a), alone(2, b)];
        let finished = Status::Finished { prior: true };
        assert_eq!(store.read(store.latest()), (finished, rows.clone()));

        // Without any loss, a failed end still leaves the attempt pending.
        let (saver, finisher) = store.begin(false).unwrap();
        drop(saver);
        let held = reader();
        assert_eq!(finisher.finish(SURE), Err(blocked()));
        assert_eq!(held.close(), SQLITE_OK);
        let uncertain = Status::Pending { prior: true };
        assert_eq!(store.read(store.latest()), (uncertain, rows));
        store.remove();
    });
}

#[test]
fn one_connection_saves_every_record_alone_or_fails_before_the_first() {
    bounded(|| {
        let store = Store::in_wal_mode("store-exclusive");
        let items = [bare(r"C:\App\a.exe"), bare(r"C:\App\b.exe")];
        let (saver, finisher) = store.begin(false).unwrap();
        let (mut worker, saves) = exclusive(saver, 1);
        let first = (worker.offer(&items[0]), next(&saves));
        // The worker has nothing to do, and still keeps everyone else out.
        let beside = session::read(&store.file, store.latest(), |_| Ok(()));
        let second = (worker.offer(&items[1]), next(&saves));
        let drained = reap(worker.close());
        let finished = finisher.finish(Handoff { drained, ..SURE });
        // Checked only now, so that no failure leaves the file in use.
        let saved = || (Offer::Queued, Ok(Handled::Saved));
        assert_eq!([first, second], [saved(), saved()]);
        assert!(beside.as_ref().is_err_and(is_busy), "{beside:?}");
        assert!(drained);
        assert_eq!(saves.iter().count(), 0);
        assert_eq!(finished, Ok(()));
        let rows = vec![
            alone(1, Row::of(1, &items[0])),
            alone(2, Row::of(1, &items[1])),
        ];
        let clean = Status::Finished { prior: false };
        assert_eq!(store.read(store.latest()), (clean, rows.clone()));

        // A reader that is on a row keeps the worker from its lock.
        let (saver, finisher) = store.begin(false).unwrap();
        let reader = Database::open(&store.file, SQLITE_OPEN_READONLY).unwrap();
        let mut held = reader.prepare(c"SELECT last FROM counter").unwrap();
        let reading = held.step();
        let (worker, saves) = exclusive(saver, 1);
        // It fails without any offer, or this would find nothing.
        let refusal = next(&saves);
        let drained = reap(worker.close());
        // The caller has no doubt, so only the refusal can tell.
        let finished = finisher.finish(SURE);
        let released = (held.finish(), reader.close());
        assert_eq!(reading, Ok(true));
        assert!(refusal.as_ref().is_err_and(is_busy), "{refusal:?}");
        assert!(!drained);
        assert_eq!(saves.iter().count(), 0);
        assert_eq!(finished, Err(Cause::Uncertain.into()));
        assert_eq!(released, (Ok(()), SQLITE_OK));
        let uncertain = Status::Pending { prior: false };
        assert_eq!(store.read(store.latest()), (uncertain, rows));
        store.remove();
    });
}

#[test]
fn a_stream_that_ends_finishes_its_attempt_and_is_read_no_further() {
    bounded(|| {
        let store = Store::in_wal_mode("store-stream-end");
        let path = r"C:\App\a.exe";
        let [first, last] = ["1.0", "2.0"].map(|version| {
            Row::of(
                1,
                &Inspected {
                    file_version: Some(version),
                    ..bare(path)
                },
            )
        });
        let messages = [
            Message::Row(first),
            Message::Row(last.clone()),
            Message::End,
        ];
        let beyond = iter::once_with(|| panic!("read past the end"));
        let mut handled = Vec::new();
        let completion = session::receive(
            store.begin(false).unwrap(),
            messages.into_iter().chain(beyond),
            |done| handled.push(done),
        );
        assert_eq!(handled, [Handled::Saved; 2]);
        let kept = alone(2, last);
        let clean = Status::Finished { prior: false };
        let read = Snapshot::of(&completion.unwrap());
        assert_eq!(read.status, clean);
        assert_eq!(read.rows, slice::from_ref(&kept));
        assert_eq!(read.latest(1, path), Some((&kept, true)));

        // An end is enough without any row, but then nothing was rechecked.
        let empty = iter::once(Message::End);
        let completion = session::receive(store.begin(false).unwrap(), empty, |_| ());
        let read = Snapshot::of(&completion.unwrap());
        assert_eq!(read.status, clean);
        assert_eq!(read.latest(1, path), Some((&kept, false)));
        store.remove();
    });
}

#[test]
fn a_stream_cut_off_after_a_committed_row_leaves_its_attempt_pending() {
    bounded(|| {
        let store = Store::in_wal_mode("store-stream-cut");
        let row = Row::of(1, &bare(r"C:\App\a.exe"));
        let mut handled = Vec::new();
        let cut = session::receive(
            store.begin(false).unwrap(),
            iter::once(Message::Row(row.clone())),
            |done| handled.push(done),
        );
        assert_eq!(cut.err(), Some(Cause::Uncertain.into()));
        assert_eq!(handled, [Handled::Saved]);
        let rows = vec![alone(1, row)];
        let uncertain = Status::Pending { prior: false };
        assert_eq!(store.read(store.latest()), (uncertain, rows.clone()));

        // The next attempt shows that. It gets nothing, not even an end.
        let cut = session::receive(store.begin(false).unwrap(), iter::empty(), |_| ());
        assert_eq!(cut.err(), Some(Cause::Uncertain.into()));
        let uncertain = Status::Pending { prior: true };
        assert_eq!(store.read(store.latest()), (uncertain, rows));
        store.remove();
    });
}

#[test]
fn a_stream_from_a_worker_ends_only_after_a_drain_without_a_gap() {
    bounded(|| {
        let store = Store::in_wal_mode("store-stream-worker");
        let valid = [bare(r"C:\App\a.exe"), bare(r"C:\App\b.exe")];
        for (gap, orders) in [(false, [1, 2]), (true, [3, 4])] {
            let pair = store.begin(false).unwrap();
            // Room for both rows and the end, as nothing is read until later.
            let (sender, messages) = sync_channel(3);
            let rows = sender.clone();
            let worker = Worker::start(move |outcome| {
                let row = Row::new(1, &outcome);
                rows.try_send(Message::Row(row)).map_err(drop)
            });
            let mut worker = worker.unwrap();
            let first = worker.offer(&valid[0]);
            let between = gap.then(|| worker.offer(&bare("")));
            let second = worker.offer(&valid[1]);
            let drained = reap(worker.close());
            // Every outcome was offered, so only the drain can withhold the end.
            if drained {
                sender.try_send(Message::End).unwrap();
            }
            // Or the stream would never stop without an end.
            drop(sender);
            let mut handled = Vec::new();
            let received = session::receive(pair, messages.into_iter(), |done| handled.push(done));

            assert_eq!([first, second], [Offer::Queued; 2]);
            assert_eq!(between, gap.then_some(Offer::Invalid));
            assert_eq!(drained, !gap);
            assert_eq!(handled, [Handled::Saved; 2]);
            let (refusal, status) = if gap {
                let uncertain = Status::Pending { prior: false };
                (Some(Cause::Uncertain.into()), uncertain)
            } else {
                (None, Status::Finished { prior: false })
            };
            assert_eq!(received.err(), refusal);
            let [a, b] = valid.each_ref().map(|item| Row::of(1, item));
            let rows = vec![alone(orders[0], a), alone(orders[1], b)];
            assert_eq!(store.read(store.latest()), (status, rows));
        }
        store.remove();
    });
}

/// Longer than any test may take, so that only a stop can end the wait.
const ENDLESS: Duration = PATIENCE.saturating_mul(7);
/// Keeps a worker from its lock, but not from its attempt, while on the row.
const HOLD: &CStr = c"SELECT last FROM counter";

#[test]
fn a_patient_worker_saves_what_was_queued_once_a_reader_is_gone() {
    bounded(|| {
        let store = Store::in_wal_mode("store-patient");
        let reader = Database::open(&store.file, SQLITE_OPEN_READONLY).unwrap();
        let mut held = reader.prepare(HOLD).unwrap();
        let reading = held.step();
        let (mut patient, shown) = patient(&store, 1, false, DELAY);
        let (attempt, finisher) = next(&shown.begun);
        next(&shown.waiting);
        // Not in the order of the rows.
        let items = [r"C:\App\c.exe", r"C:\App\a.exe", r"C:\App\b.exe"].map(bare);
        let offers = items.each_ref().map(|item| patient.worker.offer(item));
        let early = shown.saves.try_recv();
        let released = (held.finish(), reader.close());
        // It comes back by itself, as more could still be offered.
        let commits = items.each_ref().map(|_| next(&shown.saves));
        let drained = reap(patient.close());
        let finished = finisher.finish(Handoff { drained, ..SURE });
        // Checked only now, so that no failure leaves the file in use.
        assert_eq!(reading, Ok(true));
        assert_eq!(offers, [Offer::Queued; 3]);
        assert_eq!(early, Err(TryRecvError::Empty));
        assert_eq!(released, (Ok(()), SQLITE_OK));
        assert_eq!(commits, [Handled::Saved; 3].map(Ok));
        assert!(drained);
        assert_eq!(finished, Ok(()));
        // It warned once, however often it tried.
        assert_eq!(shown.waiting.iter().count(), 0);
        assert_eq!(shown.saves.iter().count(), 0);
        let [c, a, b] = items.each_ref().map(|item| Row::of(1, item));
        let rows = vec![alone(2, a), alone(3, b), alone(1, c)];
        let clean = Status::Finished { prior: false };
        assert_eq!(store.read(attempt), (clean, rows));
        assert_eq!(store.number(c"SELECT last FROM counter"), 3);
        store.remove();
    });
}

#[test]
fn a_patient_worker_that_is_stopped_while_blocked_leaves_its_attempt_pending() {
    bounded(|| {
        let store = Store::in_wal_mode("store-blocked");
        let reader = Database::open(&store.file, SQLITE_OPEN_READONLY).unwrap();
        let mut held = reader.prepare(HOLD).unwrap();
        let reading = held.step();
        let (mut closed, shown) = patient(&store, 1, false, ENDLESS);
        let (first, finisher) = next(&shown.begun);
        next(&shown.waiting);
        let offer = closed.worker.offer(&bare(r"C:\App\a.exe"));
        let drained = reap(closed.close());
        // The caller has no doubt, so only the refusal can tell.
        let finished = finisher.finish(SURE);
        let pending = store.read(first);

        // Dropping the next one does not leave it waiting either.
        let (dropped, abandoned) = patient(&store, 1, false, ENDLESS);
        let (second, _finisher) = next(&abandoned.begun);
        next(&abandoned.waiting);
        drop(dropped);
        let refusal = next(&abandoned.saves);
        let released = (held.finish(), reader.close());
        assert_eq!(reading, Ok(true));
        assert_eq!(offer, Offer::Queued);
        assert!(!drained);
        assert_eq!(finished, Err(Cause::Uncertain.into()));
        assert_eq!(shown.waiting.iter().count(), 0);
        let saves: Vec<_> = shown.saves.iter().collect();
        assert!(
            matches!(&saves[..], [Err(busy)] if is_busy(busy)),
            "{saves:?}"
        );
        assert_eq!(pending, (Status::Pending { prior: false }, vec![]));
        assert!(refusal.as_ref().is_err_and(is_busy), "{refusal:?}");
        assert_eq!(released, (Ok(()), SQLITE_OK));
        let uncertain = Status::Pending { prior: true };
        assert_eq!(store.read(second), (uncertain, vec![]));
        store.remove();
    });
}

#[test]
fn a_stop_gives_a_patient_worker_one_last_try_that_saves_everything() {
    bounded(|| {
        let store = Store::in_wal_mode("store-last-try");
        let reader = Database::open(&store.file, SQLITE_OPEN_READONLY).unwrap();
        let mut held = reader.prepare(HOLD).unwrap();
        let reading = held.step();
        let (mut patient, shown) = patient(&store, 1, false, ENDLESS);
        let (attempt, finisher) = next(&shown.begun);
        next(&shown.waiting);
        // That nobody listens any more must not keep it from saving.
        drop(shown);
        let items = [bare(r"C:\App\a.exe"), bare(r"C:\App\b.exe")];
        let offers = items.each_ref().map(|item| patient.worker.offer(item));
        let released = (held.finish(), reader.close());
        let drained = reap(patient.close());
        let finished = finisher.finish(Handoff { drained, ..SURE });
        assert_eq!(reading, Ok(true));
        assert_eq!(offers, [Offer::Queued; 2]);
        assert_eq!(released, (Ok(()), SQLITE_OK));
        assert!(drained);
        assert_eq!(finished, Ok(()));
        let [a, b] = items.each_ref().map(|item| Row::of(1, item));
        let rows = vec![alone(1, a), alone(2, b)];
        let clean = Status::Finished { prior: false };
        assert_eq!(store.read(attempt), (clean, rows));
        store.remove();
    });
}

#[test]
fn a_patient_worker_skips_a_new_key_at_the_pause_and_saves_the_known_ones() {
    bounded(|| {
        let mut store = Store::in_wal_mode("store-skipped");
        let (a, b) = (r"C:\App\a.exe", r"C:\App\b.exe");
        let seeded = store.deliver(1, Saver::save, &[bare(a), bare(b)]);
        assert_eq!(seeded, (true, vec![]));
        store.limits.pause = store.pages();
        let reader = Database::open(&store.file, SQLITE_OPEN_READONLY).unwrap();
        let mut held = reader.prepare(HOLD).unwrap();
        let reading = held.step();
        let (mut patient, shown) = patient(&store, 1, false, ENDLESS);
        let (attempt, finisher) = next(&shown.begun);
        next(&shown.waiting);
        let updated = |path, version| Inspected {
            file_version: Some(version),
            ..bare(path)
        };
        let items = [updated(a, "2.0"), bare(r"C:\App\c.exe"), updated(b, "3.0")];
        let offers = items.each_ref().map(|item| patient.worker.offer(item));
        let released = (held.finish(), reader.close());
        let drained = reap(patient.close());
        // The caller has no doubt, so only the skipped record can tell.
        let finished = finisher.finish(SURE);
        assert_eq!(reading, Ok(true));
        assert_eq!(offers, [Offer::Queued; 3]);
        assert_eq!(released, (Ok(()), SQLITE_OK));
        assert!(drained);
        let saves: Vec<_> = shown.saves.iter().collect();
        let expected = [Handled::Saved, Handled::Skipped, Handled::Saved];
        assert_eq!(saves, expected.map(Ok));
        assert_eq!(finished, Err(Cause::Uncertain.into()));
        // The skipped one took no number.
        let [a, _, b] = items.each_ref().map(|item| Row::of(1, item));
        let rows = vec![alone(3, a), alone(4, b)];
        let uncertain = Status::Pending { prior: false };
        assert_eq!(store.read(attempt), (uncertain, rows));
        assert_eq!(store.number(c"SELECT last FROM counter"), 4);

        // The next attempt shows the gap, though its caller tells of none.
        drop(store.begin(false).unwrap());
        assert_eq!(store.status(), Status::Pending { prior: true });
        store.remove();
    });
}

#[test]
fn files_are_still_reported_while_a_patient_worker_waits_and_after_it_is_full() {
    bounded(|| {
        assert!(install(Inspector::new(Mode::Full)));
        let folder = Fixture::new("reported");
        let paths = ["a.exe", "b.exe", "c.exe"].map(|name| folder.path(name));
        let [startup, live, late] = paths.each_ref().map(|path| path.to_str().unwrap());
        for path in &paths {
            fs::write(path, listed_fixture()).unwrap();
        }
        let mut store = Store::in_wal_mode("store-reported");
        let pages = store.pages();
        assert_eq!(store.number(c"PRAGMA freelist_count"), 0);
        // The pause stays above this on purpose, so that only SQLite's own limit
        // is met.
        store.limits.max = pages;

        let reader = Database::open(&store.file, SQLITE_OPEN_READONLY).unwrap();
        let mut held = reader.prepare(HOLD).unwrap();
        let reading = held.step();
        let (mut patient, shown) = patient(&store, 1, false, DELAY);
        let (attempt, finisher) = next(&shown.begun);
        next(&shown.waiting);
        let blocked = [(Route::Startup, startup), (Route::Live, live)]
            .map(|(route, path)| sight(&mut patient.worker, route, path));
        let early = shown.saves.try_recv();
        let released = (held.finish(), reader.close());
        let commits = [next(&shown.saves), next(&shown.saves)];
        let lost = patient.worker.lost();

        // The longest versions there can be, which need pages of their own.
        let text = "\u{1f600}".repeat(256);
        let offer = patient.worker.offer(&Inspected {
            file_version: Some(&text),
            product_version: Some(&text),
            ..bare(live)
        });
        let refusal = next(&shown.saves);
        // Nothing offered was refused, so this is the end of the thread.
        until(|| patient.worker.lost());
        let after = sight(&mut patient.worker, Route::Live, late);
        let drained = reap(patient.close());
        // The caller has no doubt, so only the refusal can tell.
        let finished = finisher.finish(SURE);

        // Checked only now, so that no failure leaves the file in use.
        assert_eq!(reading, Ok(true));
        for row in blocked.iter().chain([&after]) {
            assert!(row.ends_with("\tnew\n"), "{row:?}");
        }
        assert_eq!(early, Err(TryRecvError::Empty));
        assert_eq!(released, (Ok(()), SQLITE_OK));
        assert_eq!(commits, [Handled::Saved; 2].map(Ok));
        assert!(!lost);
        assert_eq!(offer, Offer::Queued);
        // Whether SQLite rolls back by itself is up to it.
        assert!(
            matches!(
                refusal,
                Err(Refusal {
                    cause: Cause::Sqlite(SQLITE_FULL),
                    rollback: None | Some(SQLITE_OK),
                    close: SQLITE_OK,
                })
            ),
            "{refusal:?}"
        );
        assert!(!drained);
        assert_eq!(finished, Err(Cause::Uncertain.into()));
        assert_eq!(shown.waiting.iter().count(), 0);
        assert_eq!(shown.saves.iter().count(), 0);
        // The refused update left the row as it was and took no number.
        let rows = vec![
            alone(1, listed(Route::Startup, startup)),
            alone(2, listed(Route::Live, live)),
        ];
        let uncertain = Status::Pending { prior: false };
        assert_eq!(store.read(attempt), (uncertain, rows));
        assert_eq!(store.number(c"SELECT last FROM counter"), 2);
        assert_eq!(store.pages(), pages);
        store.remove();
    });
}

#[test]
fn a_patient_worker_blocked_by_a_writer_begins_only_one_attempt() {
    bounded(|| {
        let store = Store::in_wal_mode("store-unbegun");
        let writer = Database::open(&store.file, SQLITE_OPEN_READWRITE).unwrap();
        let writing = writer.run(c"BEGIN IMMEDIATE");
        let (mut patient, shown) = patient(&store, 1, false, ENDLESS);
        next(&shown.waiting);
        let early = shown.begun.try_recv().err();
        let item = bare(r"C:\App\a.exe");
        let offer = patient.worker.offer(&item);
        let released = (writer.run(c"ROLLBACK"), writer.close());
        // The last try has to begin the attempt and get the lock as well.
        let drained = reap(patient.close());
        let (attempt, finisher) = next(&shown.begun);
        let finished = finisher.finish(Handoff { drained, ..SURE });
        assert_eq!(writing, Ok(()));
        assert_eq!(early, Some(TryRecvError::Empty));
        assert_eq!(offer, Offer::Queued);
        assert_eq!(released, (Ok(()), SQLITE_OK));
        assert!(drained);
        assert_eq!(finished, Ok(()));
        assert_eq!(shown.begun.iter().count(), 0);
        assert_eq!(shown.waiting.iter().count(), 0);
        let saves: Vec<_> = shown.saves.iter().collect();
        assert_eq!(saves, [Ok(Handled::Saved)]);
        assert_eq!(Some(attempt), Attempt::new(1));
        let rows = vec![alone(1, Row::of(1, &item))];
        let clean = Status::Finished { prior: false };
        assert_eq!(store.read(attempt), (clean, rows));
        store.remove();
    });
}

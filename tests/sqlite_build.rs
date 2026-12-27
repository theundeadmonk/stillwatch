//! Checks that the test-only SQLite build is the pinned version with its
//! restricted settings, using only a private in-memory database.
//!
//! SQLite settings are process-wide and must be made before it initializes, so
//! this file keeps a single test in its own process. scripts/check-sqlite.ps1
//! checks the build around it.

use std::{
    ffi::{CStr, c_int},
    ptr::{null, null_mut},
    thread,
};

use libsqlite3_sys::*;

/// An open handle, or the handle that a failed open still has to close.
struct Connection(*mut sqlite3);

impl Connection {
    fn open_in_memory() -> Self {
        let mut db = null_mut();
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_PRIVATECACHE | SQLITE_OPEN_EXRESCODE;
        // SAFETY: the name is a constant C string, `db` is a valid out
        // pointer and a null VFS name selects the default one.
        let status = unsafe { sqlite3_open_v2(c":memory:".as_ptr(), &mut db, flags, null()) };
        let connection = Self(db);
        assert_eq!(status, SQLITE_OK, "open");
        connection
    }

    /// Runs SQL and returns the extended result code.
    fn run(&self, sql: &CStr) -> c_int {
        // SAFETY: the connection is open, `sql` is a valid C string, and
        // SQLite accepts null for the callback, its context and the message.
        unsafe { sqlite3_exec(self.0, sql.as_ptr(), None, null_mut(), null_mut()) }
    }

    /// Returns the single integer that a query produces.
    fn integer(&self, sql: &CStr) -> c_int {
        let mut statement = null_mut();
        // SAFETY: the connection is open and `sql` is a valid C string, read
        // up to its end. The statement is used only once prepared, its column
        // is read only while on a row, and it is finalized exactly once.
        let (step, value, finalized) = unsafe {
            let prepared = sqlite3_prepare_v2(self.0, sql.as_ptr(), -1, &mut statement, null_mut());
            assert_eq!(prepared, SQLITE_OK, "prepare {sql:?}");
            let step = sqlite3_step(statement);
            let value = if step == SQLITE_ROW {
                sqlite3_column_int(statement, 0)
            } else {
                -1
            };
            (step, value, sqlite3_finalize(statement))
        };
        assert_eq!((step, finalized), (SQLITE_ROW, SQLITE_OK), "{sql:?}");
        value
    }

    fn in_transaction(&self) -> bool {
        // SAFETY: the connection is open.
        unsafe { sqlite3_get_autocommit(self.0) == 0 }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: the handle came from sqlite3_open_v2 and is owned by this
        // value. SQLite ignores a null one.
        let status = unsafe { sqlite3_close(self.0) };
        if !thread::panicking() {
            assert_eq!(status, SQLITE_OK, "close");
        }
    }
}

#[test]
fn bundled_sqlite_has_restricted_settings() {
    // SAFETY: these calls take no pointers, and SQLite returns a static C
    // string for its source ID.
    let (version, source_id, threadsafe) = unsafe {
        (
            sqlite3_libversion_number(),
            CStr::from_ptr(sqlite3_sourceid()),
            sqlite3_threadsafe(),
        )
    };
    assert_eq!(version, 3_055_000);
    assert_eq!(
        source_id,
        c"2026-12-07 14:18:39 c63252be05c68d554991a6c822b67595ea358916c16f2c27d1c611000e56a985"
    );
    assert_eq!(threadsafe, 1);

    for (option, expected) in [
        (c"OMIT_LOAD_EXTENSION", 1),
        (c"ENABLE_LOAD_EXTENSION", 0),
        (c"USE_URI", 0),
        (c"TEMP_STORE=3", 1),
        (c"DQS=0", 1),
        (c"THREADSAFE=1", 1),
        (c"ENABLE_API_ARMOR", 1),
        (c"DEFAULT_FOREIGN_KEYS", 1),
    ] {
        // SAFETY: the option name is a constant C string.
        let used = unsafe { sqlite3_compileoption_used(option.as_ptr()) };
        assert_eq!(
            used, expected,
            "compile option {option:?}: run Cargo from the repository root so that \
             .cargo/config.toml applies"
        );
    }

    // SAFETY: both options take one int. Nothing else in this process uses
    // SQLite, and SQLite refuses these calls if it is already initialized.
    unsafe {
        assert_eq!(sqlite3_config(SQLITE_CONFIG_URI, 0 as c_int), SQLITE_OK);
        // Keep statement journals in memory.
        assert_eq!(
            sqlite3_config(SQLITE_CONFIG_STMTJRNL_SPILL, -1 as c_int),
            SQLITE_OK
        );
        assert_eq!(sqlite3_initialize(), SQLITE_OK);
    }

    let db = Connection::open_in_memory();
    for (name, option, expected) in [
        ("trusted schema", SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0),
        ("DQS in DDL", SQLITE_DBCONFIG_DQS_DDL, 0),
        ("DQS in DML", SQLITE_DBCONFIG_DQS_DML, 0),
        ("C loader", SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0),
        ("foreign keys", SQLITE_DBCONFIG_ENABLE_FKEY, 1),
    ] {
        let mut value: c_int = -1;
        // SAFETY: the connection is open. Each option listed above takes an
        // int, where -1 means no change, and a pointer to an int, which
        // outlives the call.
        let status =
            unsafe { sqlite3_db_config(db.0, option, -1 as c_int, &mut value as *mut c_int) };
        assert_eq!(status, SQLITE_OK, "read {name}");
        assert_eq!(value, expected, "default for {name}");
    }

    // A misspelled quoted name must not turn into a string.
    assert_eq!(db.run(c"SELECT \"no such column\""), SQLITE_ERROR);
    // Finding abs shows that the list itself works.
    let abs = c"SELECT EXISTS (SELECT 1 FROM pragma_function_list WHERE name = 'abs')";
    assert_eq!(db.integer(abs), 1, "abs is missing");
    let loader =
        c"SELECT EXISTS (SELECT 1 FROM pragma_function_list WHERE name = 'load_extension')";
    assert_eq!(db.integer(loader), 0, "load_extension is present");

    let count = c"SELECT count(*) FROM item";
    assert_eq!(
        db.run(c"CREATE TABLE item (size INTEGER NOT NULL CHECK (size >= 0)) STRICT"),
        SQLITE_OK
    );
    assert_eq!(db.run(c"INSERT INTO item VALUES (1)"), SQLITE_OK);
    assert_eq!(
        db.run(c"INSERT INTO item VALUES ('text')"),
        SQLITE_CONSTRAINT_DATATYPE
    );

    // A failed CHECK leaves the transaction open until the rollback.
    assert_eq!(db.run(c"BEGIN; INSERT INTO item VALUES (2)"), SQLITE_OK);
    assert_eq!(
        db.run(c"INSERT INTO item VALUES (-1)"),
        SQLITE_CONSTRAINT_CHECK
    );
    assert!(db.in_transaction());
    assert_eq!(db.integer(count), 2);
    assert_eq!(db.run(c"ROLLBACK"), SQLITE_OK);
    assert!(!db.in_transaction());
    assert_eq!(db.integer(count), 1);

    let node_count = c"SELECT count(*) FROM node";
    assert_eq!(
        db.run(
            c"CREATE TABLE node (
                id INTEGER PRIMARY KEY,
                parent INTEGER REFERENCES node(id) DEFERRABLE INITIALLY DEFERRED
            ) STRICT;
            INSERT INTO node VALUES (1, NULL)"
        ),
        SQLITE_OK
    );

    // OR ROLLBACK ends the transaction and undoes its earlier valid insert.
    assert_eq!(db.run(c"BEGIN; INSERT INTO node VALUES (2, 1)"), SQLITE_OK);
    assert!(db.in_transaction());
    assert_eq!(db.integer(node_count), 2);
    assert_eq!(
        db.run(c"INSERT OR ROLLBACK INTO node VALUES (1, NULL)"),
        SQLITE_CONSTRAINT_PRIMARYKEY
    );
    assert!(!db.in_transaction());
    assert_eq!(db.integer(node_count), 1);

    // A deferred foreign key fails only at COMMIT, which leaves the
    // transaction open with its changes pending.
    assert_eq!(db.run(c"BEGIN; INSERT INTO node VALUES (2, 1)"), SQLITE_OK);
    assert_eq!(db.run(c"INSERT INTO node VALUES (3, 99)"), SQLITE_OK);
    assert_eq!(db.run(c"COMMIT"), SQLITE_CONSTRAINT_FOREIGNKEY);
    assert!(db.in_transaction());
    assert_eq!(db.integer(node_count), 3);
    assert_eq!(db.run(c"ROLLBACK"), SQLITE_OK);
    assert!(!db.in_transaction());
    assert_eq!(db.integer(node_count), 1);

    // The same connection can still commit.
    assert_eq!(
        db.run(c"BEGIN; INSERT INTO node VALUES (2, 1); COMMIT"),
        SQLITE_OK
    );
    assert!(!db.in_transaction());
    assert_eq!(db.integer(node_count), 2);
}

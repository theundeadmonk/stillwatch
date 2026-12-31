use super::{super::observations::run_with, *};
use crate::{
    registry::{Detail, Reason, Typed},
    software::inventory::follow,
};

/// `app` "A" with these typed values as well.
fn typed(version: &str, values: &[(&'static str, REG_VALUE_TYPE, &[u8])]) -> Child {
    let mut child = app("A", version);
    let values = values
        .iter()
        .map(|&(name, kind, data)| (name, kind, data.to_vec()));
    child.values.extend(values);
    child
}

/// `app` "A" 1 with this `Version` number.
fn numbered(version: u32) -> Child {
    typed("1", &[("Version", REG_DWORD, &version.to_le_bytes())])
}

/// The same, with a failed read of one value.
fn failing(version: u32, name: &'static str, status: WIN32_ERROR) -> Child {
    let mut child = numbered(version);
    child.fails = Some((name, status));
    child
}

/// The line for "A" 1 with this state and value of `Version`, and no other values.
fn seen(state: &str, version: &str) -> String {
    let absent = "\tabsent\t".repeat(3);
    format!("observed\tmachine\tregistry64\tA\t1\tsz\t{state}\t{version}{absent}")
}

const GONE: &str = "removed\tmachine\tregistry64\tA\t\t\t\t\t\t\t\t\t\t";

/// Reads "A" once more as `child`. Returns what is observed.
fn next(trial: &mut Trial, child: Child) -> Vec<String> {
    trial.fake.set(M64, &[child]);
    trial.settle();
    trial.observed()
}

#[test]
fn lines_have_fourteen_escaped_columns_and_name_their_source() {
    let mut full = typed(
        "=1",
        &[
            ("Version", REG_DWORD, &[0xff; 4]),
            ("VersionMajor", REG_EXPAND_SZ, b"%\0V\0%\0\t\0\0\0"),
            ("VersionMinor", REG_SZ, b""),
            ("WindowsInstaller", REG_BINARY, &[1]),
        ],
    );
    full.name = "{K\u{e9}}".encode_utf16().collect();
    let fake = Fake::new();
    fake.set(M64, &[full, child("Bare", &[])]);
    fake.set(M32, &[numbered(0)]);
    fake.set(USER, &[numbered(0)]);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut waits = 0;
    let code = run_with(&fake, &mut out, &mut err, |signals, timeout| {
        assert_eq!((signals.len(), timeout), (3, None));
        waits += 1;
        Ok(true)
    });
    assert_eq!((code, waits), (0, 1));
    let out = String::from_utf8(out).unwrap();
    assert_eq!(
        out,
        "event\tscope\tsource\tkey\tregistered_version\tregistered_version_state\t\
         version_state\tversion_value\tversion_major_state\tversion_major\t\
         version_minor_state\tversion_minor\twindows_installer_state\twindows_installer\n\
         observed\tmachine\tregistry64\tBare\t\tabsent\tabsent\t\tabsent\t\tabsent\t\t\
         absent\t\n\
         observed\tmachine\tregistry64\t{K\\u{e9}}\t\\u{3d}1\tsz\tdword\t4294967295\t\
         expand_sz\t%V%\\t\tsz\t\tinvalid\t\n\
         observed\tmachine\tregistry32\tA\t1\tsz\tdword\t0\tabsent\t\tabsent\t\tabsent\t\n\
         observed\tcurrent\tregistry-user\tA\t1\tsz\tdword\t0\tabsent\t\tabsent\t\tabsent\t\n"
    );
    assert!(
        out.lines()
            .chain([GONE])
            .all(|line| line.split('\t').count() == 14)
    );
    assert_eq!(
        String::from_utf8(err).unwrap(),
        format!(
            "{STARTED}Stillwatch: software baseline ready (machine/registry64).\n\
             Stillwatch: software baseline ready (machine/registry32).\n\
             Stillwatch: software baseline ready (current/registry-user).\n"
        )
    );
}

#[test]
fn only_an_accepted_first_list_is_observed() {
    let fake = Fake::new();
    let mut bad = malformed("Bad");
    bad.values.push(("Version", REG_DWORD, vec![1; 4]));
    fake.set(M64, &[numbered(1), bad]);
    fake.hives[M64].borrow_mut().end = ERROR_NO_SYSTEM_RESOURCES;
    let mut trial = Trial::unread(fake);
    trial.settle();
    assert_eq!(trial.observed(), NONE);
    trial.fake.hives[M64].borrow_mut().end = ERROR_NO_MORE_ITEMS;
    trial.run(Duration::from_secs(1));
    assert_eq!(trial.observed(), [seen("dword", "1")]);
    // A key first read later is observed then, although it has no row.
    let read = child("Bad", &[("DisplayVersion", "2")]);
    trial.fake.set(M64, &[numbered(1), read]);
    trial.settle();
    let absent = "\tabsent\t".repeat(4);
    assert_eq!(
        trial.observed(),
        [format!("observed\tmachine\tregistry64\tBad\t2\tsz{absent}")]
    );
    // One that was never read is not observed when it goes, unlike the others.
    trial.fake.set(M64, &[numbered(1), malformed("New")]);
    trial.settle();
    assert_eq!(trial.observed(), [GONE.replace("\tA\t", "\tBad\t")]);
    trial.rows();
    trial.fake.set(M64, &[]);
    trial.settle();
    assert_eq!(trial.rows().len(), 2);
    assert_eq!(trial.observed(), [GONE]);
}

#[test]
fn typed_values_are_observed_without_a_row_or_a_retry() {
    let mut trial = Trial::new(&[numbered(1)]);
    trial.notices();
    assert_eq!(trial.observed(), [seen("dword", "1")]);
    let version = |kind, data: &[u8]| typed("1", &[("Version", kind, data)]);
    for (child, state, value) in [
        // The same text with another type, and then none.
        (version(REG_SZ, b"1\0"), "sz", "1"),
        (version(REG_EXPAND_SZ, b"1\0"), "expand_sz", "1"),
        (version(REG_SZ, b""), "sz", ""),
        (app("A", "1"), "absent", ""),
        // What is known to be absent leaves nothing behind.
        (version(REG_BINARY, &[1]), "invalid", ""),
        (numbered(2), "dword", "2"),
    ] {
        assert_eq!(next(&mut trial, child.clone()), [seen(state, value)]);
        // The same reading again is no news.
        assert_eq!(next(&mut trial, child), NONE);
    }
    // The type of the registered version counts, but the name does not.
    let mut expand = numbered(2);
    expand.values[1].1 = REG_EXPAND_SZ;
    let line = seen("dword", "2").replace("\t1\tsz\t", "\t1\texpand_sz\t");
    assert_eq!(next(&mut trial, expand.clone()), [line]);
    assert_eq!(trial.rows(), NONE);
    expand.values[0].2 = vec![b'x', 0];
    assert_eq!(next(&mut trial, expand), NONE);
    assert_eq!(trial.rows().len(), 1);
    assert_eq!(trial.notices(), NONE);
    assert_eq!(trial.run(HOUR), [None]);
}

#[test]
fn a_failed_typed_value_is_stale_once_and_never_shown() {
    let mut trial = Trial::new(&[numbered(7)]);
    trial.notices();
    trial.observed();
    let denied = || failing(8, "Version", ERROR_ACCESS_DENIED);
    assert_eq!(next(&mut trial, denied()), [seen("unreadable_stale", "")]);
    for _ in 0..3 {
        assert_eq!(next(&mut trial, denied()), NONE);
    }
    // The earlier value is still there for another reason to fail.
    let long = failing(8, "Version", ERROR_MORE_DATA);
    assert_eq!(next(&mut trial, long), [seen("too_long_stale", "")]);
    // Nothing about this makes a row, a gap or a retry.
    assert_eq!((trial.rows(), trial.notices()), (vec![], vec![]));
    assert_eq!(trial.run(HOUR), [None]);
    // Reading the same value as before is a change of state.
    assert_eq!(next(&mut trial, numbered(7)), [seen("dword", "7")]);
    assert_eq!(next(&mut trial, denied()), [seen("unreadable_stale", "")]);
    // Absence ends it, and so does removal.
    assert_eq!(next(&mut trial, app("A", "1")), [seen("absent", "")]);
    assert_eq!(next(&mut trial, denied()), [seen("unreadable", "")]);
    next(&mut trial, numbered(7));
    trial.fake.set(M64, &[]);
    trial.settle();
    assert_eq!(trial.observed(), [GONE]);
    assert_eq!(next(&mut trial, denied()), [seen("unreadable", "")]);
}

#[test]
fn a_failure_keeps_one_earlier_value() {
    let failed = |reason, kept| Detail::Failed(reason, kept);
    let sz = |text: &str| Typed::Sz(text.into());
    let mut last = Detail::Read(sz("01"));
    for (reason, differs) in [
        (Reason::Unreadable, true),
        (Reason::Unreadable, false),
        (Reason::Unreadable, false),
        (Reason::Invalid, true),
    ] {
        let mut new = failed(reason, None);
        assert_eq!(follow(&mut new, last), differs);
        assert_eq!(new, failed(reason, Some(sz("01"))));
        last = new;
    }
    let mut new = Detail::Read(sz("01"));
    assert!(follow(&mut new, last));
    assert_eq!(new, Detail::Read(sz("01")));
}

#[test]
fn each_typed_value_fails_on_its_own_unless_the_key_is_deleted() {
    let both = |fails| {
        let mut child = typed(
            "1",
            &[
                ("Version", REG_DWORD, &[2, 0, 0, 0]),
                ("WindowsInstaller", REG_DWORD, &[1, 0, 0, 0]),
            ],
        );
        child.fails = fails;
        child
    };
    let mut trial = Trial::new(&[both(None)]);
    trial.notices();
    trial.observed();
    let line = |cells: &str| format!("observed\tmachine\tregistry64\tA\t1\tsz\t{cells}");
    assert_eq!(
        next(
            &mut trial,
            both(Some(("VersionMajor", ERROR_ACCESS_DENIED)))
        ),
        [line("dword\t2\tunreadable\t\tabsent\t\tdword\t1")]
    );
    // What was read of a deleted key does not count, but the rest of it does. The values
    // after the first one that differs are kept as well.
    assert_eq!(
        next(&mut trial, both(Some(("VersionMinor", ERROR_KEY_DELETED)))),
        [line(
            "unreadable_stale\t\tunreadable\t\tunreadable\t\tunreadable_stale\t"
        )]
    );
    assert_eq!((trial.rows(), trial.notices()), (vec![], vec![]));
}

#[test]
fn a_registration_that_cannot_be_read_keeps_its_typed_values() {
    let mut trial = Trial::new(&[numbered(1)]);
    trial.observed();
    let mut bad = numbered(2);
    bad.values[0].1 = REG_BINARY;
    assert_eq!(next(&mut trial, bad), NONE);
    assert_eq!(next(&mut trial, numbered(1)), NONE);
    // A pass over the limits is not a reading of anything either.
    let many = |i: u32| child(&format!("k{i}"), &[]);
    let over: Vec<Child> = (0..MAX_KEYS).map(many).chain([numbered(3)]).collect();
    trial.fake.set(M64, &over);
    trial.settle();
    assert_eq!(trial.observed(), NONE);
    assert_eq!(next(&mut trial, numbered(1)), NONE);
    // An incomplete list is one of what it does have, and removes nothing.
    trial.fake.change(M64, |hive| {
        hive.children = vec![numbered(4)];
        hive.end = ERROR_NO_SYSTEM_RESOURCES;
    });
    trial.settle();
    assert_eq!(trial.observed(), [seen("dword", "4")]);
    trial.fake.set(M64, &[]);
    trial.run(Duration::from_secs(2));
    assert_eq!((trial.observed(), trial.rows()), (vec![], vec![]));
}

#[test]
fn a_registered_version_that_fails_keeps_the_whole_reading() {
    let mut trial = Trial::new(&[numbered(1)]);
    trial.notices();
    trial.observed();
    // Another number too, which must not count while the version is unusable.
    let mut number = numbered(2);
    number.values[1] = ("DisplayVersion", REG_DWORD, vec![1, 0, 0, 0]);
    let denied = failing(2, "DisplayVersion", ERROR_ACCESS_DENIED);
    for (child, retried) in [(number, false), (denied, true)] {
        assert_eq!(next(&mut trial, child), NONE);
        assert_eq!(trial.notices(), [INCOMPLETE]);
        let lists = trial.fake.lists(M64);
        trial.run(Duration::from_secs(60));
        assert_eq!(trial.fake.lists(M64) > lists, retried);
        // The first reading again is no news, so all of it was kept.
        if retried {
            quietly(&trial, |children| children[0] = numbered(1));
            trial.run(Duration::from_secs(60));
        } else {
            trial.fake.set(M64, &[numbered(1)]);
            trial.settle();
        }
        assert_eq!((trial.rows(), trial.observed()), (vec![], vec![]));
        assert_eq!(trial.notices(), [RESTORED]);
    }
}

/// Accepts this many lines.
struct Lines(usize, Vec<u8>);

impl Write for Lines {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        self.0 = self.0.checked_sub(1).ok_or(io::ErrorKind::BrokenPipe)?;
        self.1.extend(line);
        Ok(line.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn closed_output_or_a_failed_wait_ends_the_command_with_an_error() {
    let failed = "Stillwatch: could not write the registration details.\n";
    let run = |room| {
        let fake = Fake::new();
        fake.set(M64, &[app("A", "1"), app("B", "1")]);
        let (mut out, mut err) = (Lines(room, Vec::new()), Vec::new());
        let code = run_with(&fake, &mut out, &mut err, |_, _| Err(Error::empty()));
        assert_eq!((code, fake.live.get()), (1, 0));
        let lists = [M64, M32].map(|at| fake.lists(at));
        (
            lists,
            out.1.iter().filter(|&&b| b == b'\n').count(),
            String::from_utf8(err).unwrap(),
        )
    };
    // Without even a header, nothing is read.
    assert_eq!(run(0), ([0, 0], 0, failed.to_owned()));
    // No other source is read after the line that failed.
    assert_eq!(run(2), ([1, 0], 2, format!("{STARTED}{failed}")));
    let (lists, lines, err) = run(3);
    assert_eq!((lists, lines), ([1, 1], 3));
    assert!(err.ends_with(STOPPED) && !err.contains(failed));
}

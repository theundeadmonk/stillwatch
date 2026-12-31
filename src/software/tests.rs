mod observations;
mod packages;

use super::{
    inventory::{Host, Inventory, Live},
    observations::Observation,
    *,
};
use crate::{
    lifecycle::tests::{Fake as NoEtw, calls, running},
    registry::{Field, MAX_KEYS, NAME_UNITS, Registry, SOURCES},
};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
    sync::mpsc::channel,
};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED, ERROR_MORE_DATA,
    ERROR_NO_MORE_ITEMS, ERROR_NO_SYSTEM_RESOURCES, ERROR_SUCCESS,
};

type Status<T> = std::result::Result<T, WIN32_ERROR>;

const M64: usize = 0;
const M32: usize = 1;
const USER: usize = 2;

/// A child key as the registry would hold it.
#[derive(Clone)]
struct Child {
    name: Vec<u16>,
    open: WIN32_ERROR,
    values: Vec<(&'static str, REG_VALUE_TYPE, Vec<u8>)>,
    /// Returned for every value instead.
    query: WIN32_ERROR,
    /// Returned for the value of this name instead.
    fails: Option<(&'static str, WIN32_ERROR)>,
}

fn child(name: &str, values: &[(&'static str, &str)]) -> Child {
    Child {
        name: name.encode_utf16().collect(),
        open: ERROR_SUCCESS,
        values: values
            .iter()
            .map(|&(name, text)| {
                let units = text.encode_utf16().flat_map(u16::to_le_bytes);
                (name, REG_SZ, units.collect())
            })
            .collect(),
        query: ERROR_SUCCESS,
        fails: None,
    }
}

/// A registration with a name and a version.
fn app(key: &str, version: &str) -> Child {
    child(key, &[("DisplayName", "App"), ("DisplayVersion", version)])
}

/// The same with a name of the wrong type.
fn malformed(key: &str) -> Child {
    let mut child = app(key, "9");
    child.values[0].1 = REG_BINARY;
    child
}

/// One source, whose changes set the signals armed before them.
struct Hive {
    children: Vec<Child>,
    /// Returned instead of opening the key of this name on the way.
    refused: Option<(&'static str, WIN32_ERROR)>,
    /// The key on the way that is a registry link.
    link: Option<&'static str>,
    arm: WIN32_ERROR,
    /// Returned after the last child.
    end: WIN32_ERROR,
    /// How many of the next lists something changes during.
    busy: u32,
    /// Something changes when a key that is gone is opened.
    stirred: bool,
    /// A child that opens although it is not listed.
    unlisted: Option<Child>,
    changes: u64,
    lists: u32,
    opens: u32,
}

struct Fake {
    hives: [RefCell<Hive>; 3],
    log: Rc<RefCell<Vec<&'static str>>>,
    live: Rc<Cell<i32>>,
}

/// Counts itself, and notes when it is dropped.
struct Held(&'static str, Rc<RefCell<Vec<&'static str>>>, Rc<Cell<i32>>);

impl Drop for Held {
    fn drop(&mut self) {
        self.1.borrow_mut().push(self.0);
        self.2.set(self.2.get() - 1);
    }
}

struct Key {
    hive: usize,
    child: Option<Child>,
    name: &'static str,
    _held: Held,
}

struct Signal {
    hive: usize,
    changes: u64,
    tree: bool,
    _held: Held,
}

impl Fake {
    fn new() -> Self {
        Self {
            hives: [(); 3].map(|()| {
                RefCell::new(Hive {
                    children: Vec::new(),
                    refused: None,
                    link: None,
                    arm: ERROR_SUCCESS,
                    end: ERROR_NO_MORE_ITEMS,
                    busy: 0,
                    stirred: false,
                    unlisted: None,
                    changes: 0,
                    lists: 0,
                    opens: 0,
                })
            }),
            log: Rc::default(),
            live: Rc::default(),
        }
    }

    /// Changes a source and sets its signal.
    fn change(&self, at: usize, change: impl FnOnce(&mut Hive)) {
        let hive = &mut *self.hives[at].borrow_mut();
        change(hive);
        hive.changes += 1;
    }

    /// Replaces all children of a source.
    fn set(&self, at: usize, children: &[Child]) {
        self.change(at, |hive| hive.children = children.to_vec());
    }

    fn lists(&self, at: usize) -> u32 {
        self.hives[at].borrow().lists
    }

    fn held(&self, what: &'static str) -> Held {
        self.live.set(self.live.get() + 1);
        Held(what, self.log.clone(), self.live.clone())
    }

    fn key(&self, hive: usize, name: &'static str, child: Option<Child>) -> Key {
        Key {
            hive,
            child,
            name,
            _held: self.held("key"),
        }
    }
}

fn position(source: &Source) -> usize {
    SOURCES.iter().position(|s| s == source).unwrap()
}

impl Registry for Fake {
    type Key = Key;

    fn open_root(&self, _: &Source) -> Status<Key> {
        panic!("opened by a path that Windows resolves");
    }

    fn open_child(&self, root: &Key, source: &Source, name: &[u16]) -> Status<Key> {
        assert_eq!((root.hive, root.name), (position(source), "Uninstall"));
        let hive = &mut *self.hives[root.hive].borrow_mut();
        hive.opens += 1;
        let name = String::from_utf16(name.strip_suffix(&[0]).unwrap()).unwrap();
        let same = |c: &&Child| {
            String::from_utf16(&c.name).is_ok_and(|other| other.eq_ignore_ascii_case(&name))
        };
        let found = hive.children.iter().chain(&hive.unlisted).find(same);
        match found.map(|child| (child.open, child)) {
            None => {
                hive.changes += u64::from(hive.stirred);
                Err(ERROR_FILE_NOT_FOUND)
            }
            Some((ERROR_SUCCESS, child)) => Ok(self.key(root.hive, "", Some(child.clone()))),
            Some((status, _)) => Err(status),
        }
    }

    fn enumerate(&self, root: &Key, index: u32, name: &mut [u16; NAME_UNITS]) -> Status<usize> {
        let hive = &mut *self.hives[root.hive].borrow_mut();
        if index == 0 {
            hive.lists += 1;
            if hive.busy > 0 {
                hive.busy -= 1;
                hive.changes += 1;
            }
        }
        let child = hive.children.get(index as usize).ok_or(hive.end)?;
        name[..child.name.len()].copy_from_slice(&child.name);
        Ok(child.name.len())
    }

    fn query(
        &self,
        key: &Key,
        field: &Field,
        data: &mut [u8],
    ) -> (WIN32_ERROR, REG_VALUE_TYPE, usize) {
        let absent = (ERROR_FILE_NOT_FOUND, REG_NONE, 0);
        let Some(child) = &key.child else {
            // Only whether a key on the way is a link is looked at.
            assert_eq!(field.label, "SymbolicLinkValue");
            let link = self.hives[key.hive].borrow().link == Some(key.name);
            return if link {
                (ERROR_MORE_DATA, REG_LINK, 90)
            } else {
                absent
            };
        };
        if child.query != ERROR_SUCCESS {
            return (child.query, REG_NONE, 0);
        }
        if let Some((name, status)) = child.fails
            && name == field.label
        {
            return (status, REG_NONE, 0);
        }
        match child.values.iter().find(|value| value.0 == field.label) {
            None => absent,
            Some((_, kind, bytes)) if bytes.len() > data.len() => {
                (ERROR_MORE_DATA, *kind, bytes.len())
            }
            Some((_, kind, bytes)) => {
                data[..bytes.len()].copy_from_slice(bytes);
                (ERROR_SUCCESS, *kind, bytes.len())
            }
        }
    }
}

impl Live for Fake {
    type Signal = Signal;

    fn open(
        &self,
        parent: Option<&Key>,
        source: &Source,
        name: &str,
        access: REG_SAM_FLAGS,
    ) -> Status<Key> {
        const NAMES: [&str; 5] = [
            "SOFTWARE",
            "Microsoft",
            "Windows",
            "CurrentVersion",
            "Uninstall",
        ];
        let at = position(source);
        // One step at a time, in order, and never through a link.
        let step = NAMES.iter().position(|n| *n == name).unwrap();
        assert_eq!(
            parent.map(|key| key.name),
            step.checked_sub(1).map(|n| NAMES[n])
        );
        assert!((access & KEY_QUERY_VALUE) == KEY_QUERY_VALUE);
        assert!((access & (KEY_SET_VALUE | KEY_CREATE_SUB_KEY)).0 == 0);
        let hive = self.hives[at].borrow();
        assert!(parent.is_none_or(|key| hive.link != Some(key.name)));
        match hive.refused {
            Some((refused, status)) if refused == name => Err(status),
            _ => Ok(self.key(at, NAMES[step], None)),
        }
    }

    fn arm(&self, key: &Key, tree: bool) -> Result<Signal> {
        let hive = self.hives[key.hive].borrow();
        assert_eq!(key.name, if tree { "Uninstall" } else { "CurrentVersion" });
        hive.arm.ok()?;
        Ok(Signal {
            hive: key.hive,
            changes: hive.changes,
            tree,
            _held: self.held("signal"),
        })
    }

    fn signaled(&self, signal: &Signal) -> bool {
        self.hives[signal.hive].borrow().changes != signal.changes
    }
}

/// Collects the output, on a clock that only the test moves.
struct Desk {
    now: Instant,
    rows: Vec<String>,
    notices: Vec<String>,
    observed: Vec<String>,
    /// Rows accepted before the output is closed.
    room: usize,
    closed: bool,
}

impl Host for Desk {
    fn now(&self) -> Instant {
        self.now
    }
    fn cancelled(&self) -> bool {
        self.closed
    }
    fn row(&mut self, line: &str) {
        assert!(!self.closed);
        if self.rows.len() == self.room {
            self.closed = true;
        } else {
            self.rows.push(line.strip_suffix('\n').unwrap().to_owned());
        }
    }
    fn notice(&mut self, line: &str) {
        let line = line.strip_prefix("Stillwatch: software ").unwrap();
        self.notices
            .push(line.strip_suffix(".\n").unwrap().to_owned());
    }
    fn observe(&mut self, observation: &Observation) {
        let line = observation.line();
        self.observed
            .push(line.strip_suffix('\n').unwrap().to_owned());
    }
}

const NO_PACKAGES: Option<&mut Packages<packages::Store>> = None;

/// A run over a fake registry.
struct Trial {
    fake: Fake,
    desk: Desk,
    inventory: Inventory<Fake>,
}

impl Trial {
    /// With these registrations in the 64-bit source, read once.
    fn new(children: &[Child]) -> Self {
        let mut trial = Self::unread(Fake::new());
        trial.fake.set(M64, children);
        trial.settle();
        trial
    }

    fn unread(fake: Fake) -> Self {
        let now = Instant::now();
        Self {
            fake,
            desk: Desk {
                now,
                rows: Vec::new(),
                notices: Vec::new(),
                observed: Vec::new(),
                room: usize::MAX,
                closed: false,
            },
            inventory: Inventory::new(now),
        }
    }

    /// Runs for `time` on the fake clock. Returns the waits asked for, each of which
    /// ends early only if a signal is already set.
    fn run(&mut self, time: Duration) -> Vec<Option<Duration>> {
        let clock = Cell::new(self.desk.now);
        let end = self.desk.now + time;
        let mut waits = Vec::new();
        loop {
            // One round at a time, so that the clock can move between them.
            let mut next = None;
            let fake = &self.fake;
            self.inventory
                .run(fake, NO_PACKAGES, &mut self.desk, |signals, _, timeout| {
                    waits.push(timeout);
                    assert!(waits.len() < 10_000, "a busy loop");
                    next = Some(if signals.iter().any(|signal| fake.signaled(signal)) {
                        Some(Duration::ZERO)
                    } else {
                        timeout
                    });
                    Ok(true)
                })
                .unwrap();
            let until = match next {
                Some(Some(time)) => clock.get() + time,
                _ => end,
            };
            if until > end || self.desk.closed || next == Some(None) {
                self.desk.now = end;
                return waits;
            }
            clock.set(until);
            self.desk.now = until;
        }
    }

    /// Runs long enough for ordinary changes, but not for a retry.
    fn settle(&mut self) {
        self.run(Duration::from_millis(500));
    }

    fn rows(&mut self) -> Vec<String> {
        std::mem::take(&mut self.desk.rows)
    }

    fn notices(&mut self) -> Vec<String> {
        std::mem::take(&mut self.desk.notices)
    }

    fn observed(&mut self) -> Vec<String> {
        std::mem::take(&mut self.desk.observed)
    }
}

const NONE: [String; 0] = [];
const INCOMPLETE: &str = "information incomplete (machine/registry64)";
const RESTORED: &str = "information restored (machine/registry64)";
const READY: &str = "baseline ready (machine/registry64)";
/// Longer than any planned retry.
const HOUR: Duration = Duration::from_secs(3600);

/// A 64-bit machine row of `app`.
fn row(kind: &str, old: &str, new: &str, versions: [&str; 2]) -> String {
    format!(
        "software\t{kind}\tmachine\tregistry64\t{old}\t{new}\tApp\t\t{}\t{}\t",
        versions[0], versions[1]
    )
}

#[test]
fn starts_silently_then_reports_each_change_once() {
    let mut trial = Trial::new(&[app("A", "1"), app("B", "1")]);
    assert_eq!(trial.rows(), NONE);
    assert_eq!(
        trial.notices(),
        [
            READY,
            "baseline ready (machine/registry32)",
            "baseline ready (current/registry-user)"
        ]
    );
    trial.fake.set(M64, &[app("B", "2"), app("C", "3")]);
    trial.settle();
    assert_eq!(
        trial.rows(),
        [
            row("removed", "A", "", ["1", ""]),
            row("changed", "B", "B", ["1", "2"]),
            row("added", "", "C", ["", "3"]),
        ]
    );
    // A change that leaves everything as it was has no row.
    trial.fake.set(M64, &[app("B", "2"), app("C", "3")]);
    trial.settle();
    assert_eq!((trial.rows(), trial.notices()), (vec![], vec![]));
}

#[test]
fn rows_have_eleven_escaped_columns_and_name_their_source() {
    let mut trial = Trial::new(&[]);
    let mut full = child(
        "{K\u{e9}}",
        &[
            ("DisplayName", "=A\tB"),
            ("Publisher", "P\nQ"),
            ("DisplayVersion", "1.0"),
        ],
    );
    full.values
        .push(("SystemComponent", REG_DWORD, vec![1, 0, 0, 0]));
    for at in [M64, M32, USER] {
        trial.fake.set(at, std::slice::from_ref(&full));
    }
    trial.settle();
    let text = "\t{K\\u{e9}}\t\\u{3d}A\\tB\tP\\nQ\t\t1.0\t1";
    let rows = trial.rows();
    assert_eq!(
        rows,
        [
            format!("software\tadded\tmachine\tregistry64\t{text}"),
            format!("software\tadded\tmachine\tregistry32\t{text}"),
            format!("software\tadded\tcurrent\tregistry-user\t{text}"),
        ]
    );
    assert!(
        rows.iter()
            .all(|row| row.split('\t').count() == 11 && row.is_ascii())
    );
    // Every value shown counts as a change.
    for at in 0..4 {
        full.values[at].2 = if at == 3 { vec![0; 4] } else { vec![b'x', 0] };
        trial.fake.set(USER, std::slice::from_ref(&full));
        trial.settle();
        assert_eq!(trial.rows().len(), 1, "{at}");
    }
    trial.fake.set(USER, &[]);
    trial.settle();
    assert_eq!(
        trial.rows(),
        ["software\tremoved\tcurrent\tregistry-user\t{K\\u{e9}}\t\tx\tx\tx\t\t0"]
    );
}

#[test]
fn a_key_may_be_added_before_its_values() {
    let mut trial = Trial::new(&[]);
    trial.fake.set(M64, &[child("A", &[])]);
    trial.settle();
    trial.fake.set(M64, &[app("A", "1")]);
    trial.settle();
    assert_eq!(
        trial.rows(),
        [
            "software\tadded\tmachine\tregistry64\t\tA\t\t\t\t\t".to_owned(),
            row("changed", "A", "A", ["", "1"])
        ]
    );
}

#[test]
fn an_unreadable_registration_at_first_is_filled_in_without_a_row() {
    let mut link = app("Link", "1");
    link.values
        .push(("SymbolicLinkValue", REG_LINK, Vec::new()));
    let gone = malformed("Gone");
    let mut trial = Trial::new(&[malformed("A"), gone, link, app("Z", "1")]);
    // The others are usable, but the source is not complete.
    assert_eq!(trial.notices()[0], INCOMPLETE);
    // Neither bad data nor a link is read again until something changes.
    assert_eq!(trial.run(HOUR), [None]);
    trial
        .fake
        .set(M64, &[app("A", "1"), app("Link", "1"), app("Z", "2")]);
    trial.settle();
    assert_eq!(
        trial.rows(),
        [
            // Never read, so only its key is known.
            "software\tremoved\tmachine\tregistry64\tGone\t\t\t\t\t\t".to_owned(),
            row("changed", "Z", "Z", ["1", "2"])
        ]
    );
    assert_eq!(trial.notices(), [READY]);
}

#[test]
fn bad_data_keeps_what_is_known_and_holds_up_nothing_else() {
    let mut trial = Trial::new(&[app("A", "1"), app("B", "1"), app("C", "1")]);
    trial.notices();
    trial.fake.set(
        M64,
        &[
            malformed("A"),
            app("B", "2"),
            malformed("New"),
            app("X", "1"),
        ],
    );
    trial.settle();
    assert_eq!(
        trial.rows(),
        [
            row("changed", "B", "B", ["1", "2"]),
            row("removed", "C", "", ["1", ""]),
            row("added", "", "X", ["", "1"]),
        ]
    );
    assert_eq!(trial.notices(), [INCOMPLETE]);
    // Nothing is read again until something changes.
    let lists = trial.fake.lists(M64);
    assert_eq!(trial.run(HOUR), [None]);
    assert_eq!(trial.fake.lists(M64), lists);
    // The last known values are compared, and the unread new key is filled in.
    trial.fake.set(
        M64,
        &[app("A", "2"), app("B", "2"), app("New", "1"), app("X", "1")],
    );
    trial.settle();
    assert_eq!(trial.rows(), [row("changed", "A", "A", ["1", "2"])]);
    assert_eq!(trial.notices(), [RESTORED]);
}

/// Changes what a source holds without setting its signal, as a changed ACL may.
fn quietly(trial: &Trial, change: impl FnOnce(&mut Vec<Child>)) {
    change(&mut trial.fake.hives[M64].borrow_mut().children);
}

#[test]
fn denied_access_is_retried_without_a_change_and_filled_in_without_a_row() {
    let mut key = app("Key", "1");
    key.open = ERROR_ACCESS_DENIED;
    let mut value = app("Value", "1");
    value.query = ERROR_ACCESS_DENIED;
    let mut trial = Trial::new(&[app("A", "1"), key, value]);
    assert_eq!(trial.notices()[0], INCOMPLETE);
    let waits = trial.run(Duration::from_secs(300));
    let seconds: Vec<u64> = waits.iter().flatten().map(Duration::as_secs).collect();
    // The first wait already began when the source was first read.
    assert_eq!(seconds, [0, 2, 4, 8, 16, 32, 60, 60, 60, 60]);
    assert_eq!((trial.rows(), trial.notices()), (vec![], vec![]));
    quietly(&trial, |children| {
        children[1].open = ERROR_SUCCESS;
        children[2].query = ERROR_SUCCESS;
    });
    trial.run(Duration::from_secs(60));
    // Both were there at first, so neither is reported as added.
    assert_eq!(
        (trial.rows(), trial.notices()),
        (vec![], vec![READY.to_owned()])
    );
    assert_eq!(trial.run(HOUR), [None]);
}

#[test]
fn denied_access_keeps_what_is_known_and_holds_up_nothing_else() {
    let mut trial = Trial::new(&[app("A", "1"), app("B", "1"), app("C", "1")]);
    trial.notices();
    let mut denied = app("A", "2");
    denied.query = ERROR_ACCESS_DENIED;
    trial.fake.set(
        M64,
        &[denied, app("B", "2"), malformed("New"), app("X", "1")],
    );
    trial.settle();
    assert_eq!(
        trial.rows(),
        [
            row("changed", "B", "B", ["1", "2"]),
            row("removed", "C", "", ["1", ""]),
            row("added", "", "X", ["", "1"]),
        ]
    );
    assert_eq!(trial.notices(), [INCOMPLETE]);
    // The malformed key was remembered meanwhile, so it is filled in without a row.
    quietly(&trial, |children| children[2] = app("New", "1"));
    trial.run(Duration::from_secs(1));
    assert_eq!((trial.rows(), trial.notices()), (vec![], vec![]));
    // The values last read are compared once access is back. What is still bad then is
    // not retried.
    quietly(&trial, |children| {
        children[0].query = ERROR_SUCCESS;
        children[3] = malformed("X");
    });
    trial.run(Duration::from_secs(2));
    assert_eq!(trial.rows(), [row("changed", "A", "A", ["1", "2"])]);
    assert_eq!(trial.notices(), NONE);
    assert_eq!(trial.run(HOUR), [None]);
}

#[test]
fn a_key_that_stays_denied_does_not_slow_down_the_others() {
    let mut denied = app("Denied", "1");
    denied.open = ERROR_ACCESS_DENIED;
    let mut trial = Trial::new(&[denied.clone(), app("A", "1")]);
    // Long enough for the longest delay between retries.
    trial.run(Duration::from_secs(300));
    trial.fake.set(M64, &[denied]);
    trial.fake.hives[M64].borrow_mut().busy = 1;
    trial.run(Duration::from_secs(2));
    assert_eq!(trial.rows(), [row("removed", "A", "", ["1", ""])]);
}

#[test]
fn a_component_other_than_0_or_1_is_bad_data() {
    let with = |value: u32| {
        let mut child = app("A", "1");
        let bytes = value.to_le_bytes().to_vec();
        child.values.push(("SystemComponent", REG_DWORD, bytes));
        child
    };
    let mut trial = Trial::new(&[with(1)]);
    trial.notices();
    for value in [2, u32::MAX] {
        trial.fake.set(M64, &[with(value)]);
        trial.settle();
        assert_eq!(trial.rows(), NONE);
        assert_eq!(trial.run(HOUR), [None]);
    }
    assert_eq!(trial.notices(), [INCOMPLETE]);
    // Compared with the value kept meanwhile.
    trial.fake.set(M64, &[with(0)]);
    trial.settle();
    assert_eq!(trial.rows(), [row("changed", "A", "A", ["1", "1"]) + "0"]);
    assert_eq!(trial.notices(), [RESTORED]);
}

#[test]
fn an_undecodable_name_defers_removals_only() {
    let mut unnamed = app("", "1");
    unnamed.name = vec![0x41, 0xd800];
    let mut trial = Trial::new(&[unnamed.clone(), app("A", "1"), app("B", "1")]);
    assert_eq!(trial.notices()[0], INCOMPLETE);
    trial
        .fake
        .set(M64, &[unnamed, app("B", "2"), app("C", "1")]);
    trial.settle();
    assert_eq!(
        trial.rows(),
        [
            row("changed", "B", "B", ["1", "2"]),
            row("added", "", "C", ["", "1"])
        ]
    );
    assert_eq!(trial.run(HOUR), [None]);
    trial.fake.set(M64, &[app("B", "2"), app("C", "1")]);
    trial.settle();
    assert_eq!(trial.rows(), [row("removed", "A", "", ["1", ""])]);
}

#[test]
fn a_new_spelling_is_the_same_registration() {
    let mut trial = Trial::new(&[app("\u{e9}Key", "1")]);
    trial.fake.set(M64, &[app("\u{c9}KEY", "1")]);
    trial.settle();
    assert_eq!(trial.rows(), NONE);
    trial.fake.set(M64, &[app("\u{e9}key", "2")]);
    trial.settle();
    assert_eq!(
        trial.rows(),
        [row("changed", "\\u{c9}KEY", "\\u{e9}key", ["1", "2"])]
    );
}

#[test]
fn a_failed_first_list_is_retried_and_stays_silent() {
    let fake = Fake::new();
    fake.set(M64, &[app("A", "1")]);
    fake.hives[M64].borrow_mut().end = ERROR_NO_SYSTEM_RESOURCES;
    let mut trial = Trial::unread(fake);
    trial.settle();
    assert_eq!(trial.notices()[0], INCOMPLETE);
    // The retry needs no change to happen.
    trial.fake.hives[M64].borrow_mut().end = ERROR_NO_MORE_ITEMS;
    trial.run(Duration::from_secs(1));
    assert_eq!(
        (trial.rows(), trial.notices()),
        (vec![], vec![READY.to_owned()])
    );
    trial.fake.set(M64, &[]);
    trial.settle();
    assert_eq!(trial.rows(), [row("removed", "A", "", ["1", ""])]);
}

#[test]
fn retries_slow_down_to_one_a_minute() {
    let mut trial = Trial::new(&[app("A", "1")]);
    trial.notices();
    trial.fake.change(M64, |hive| {
        hive.refused = Some(("Windows", ERROR_ACCESS_DENIED))
    });
    let waits = trial.run(Duration::from_secs(300));
    let seconds: Vec<u64> = waits.iter().flatten().map(Duration::as_secs).collect();
    assert_eq!(seconds, [0, 1, 2, 4, 8, 16, 32, 60, 60, 60, 60]);
    // Losing access removes nothing and is said once.
    assert_eq!(
        (trial.rows(), trial.notices()),
        (vec![], vec![INCOMPLETE.to_owned()])
    );
    trial.fake.hives[M64].borrow_mut().refused = None;
    trial.run(Duration::from_secs(60));
    assert_eq!(
        (trial.rows(), trial.notices()),
        (vec![], vec![RESTORED.to_owned()])
    );
    assert_eq!(trial.run(HOUR), [None]);
}

#[test]
fn a_change_speeds_up_a_retry_within_a_limit() {
    let mut trial = Trial::new(&[app("A", "1")]);
    trial
        .fake
        .change(M64, |hive| hive.end = ERROR_NO_SYSTEM_RESOURCES);
    trial.run(Duration::from_secs(100));
    let lists = trial.fake.lists(M64);
    // Healthy keys are still followed while the list never ends well.
    trial.fake.set(M64, &[app("A", "2")]);
    trial.run(Duration::from_millis(900));
    assert_eq!((trial.fake.lists(M64), trial.rows()), (lists, vec![]));
    trial.run(Duration::from_millis(200));
    assert_eq!(trial.fake.lists(M64), lists + 1);
    assert_eq!(trial.rows(), [row("changed", "A", "A", ["1", "2"])]);
    // A key it does not list may still be there.
    trial.fake.set(M64, &[]);
    trial.run(Duration::from_secs(2));
    assert_eq!(trial.rows(), NONE);
}

#[test]
fn an_overlapped_first_list_reports_nothing() {
    let fake = Fake::new();
    fake.set(M64, &[app("A", "1")]);
    fake.hives[M64].borrow_mut().busy = 2;
    let mut trial = Trial::unread(fake);
    trial.run(Duration::from_millis(100));
    assert!(!trial.notices().contains(&READY.to_owned()));
    trial.fake.hives[M64]
        .borrow_mut()
        .children
        .push(app("B", "1"));
    trial.settle();
    assert_eq!(
        (trial.rows(), trial.notices()),
        (vec![], vec![READY.to_owned()])
    );
    assert_eq!(trial.fake.lists(M64), 3);
}

#[test]
fn a_busy_source_adds_but_never_removes_and_backs_off() {
    let mut trial = Trial::new(&[app("A", "1"), app("B", "1")]);
    trial.notices();
    trial
        .fake
        .set(M64, &[app("B", "2"), app("C", "1"), malformed("D")]);
    trial.fake.hives[M64].borrow_mut().busy = u32::MAX;
    // Another source is still read at once.
    trial.fake.set(USER, &[app("U", "1")]);
    trial.settle();
    assert_eq!(
        trial.rows(),
        [
            row("changed", "B", "B", ["1", "2"]),
            row("added", "", "C", ["", "1"]),
            "software\tadded\tcurrent\tregistry-user\t\tU\tApp\t\t\t1\t".to_owned(),
        ]
    );
    assert_eq!(trial.notices(), [INCOMPLETE]);
    let lists = trial.fake.lists(M64);
    trial.run(Duration::from_secs(600));
    assert!(trial.fake.lists(M64) - lists <= 16);
    // Once it is quiet, the removal shows. The unread key was not remembered.
    trial.fake.hives[M64].borrow_mut().busy = 0;
    trial.fake.hives[M64].borrow_mut().children[2] = app("D", "1");
    trial.run(Duration::from_secs(61));
    assert_eq!(
        trial.rows(),
        [
            row("removed", "A", "", ["1", ""]),
            row("added", "", "D", ["", "1"])
        ]
    );
    assert_eq!(trial.notices(), [RESTORED]);
}

#[test]
fn a_key_that_still_opens_is_not_removed() {
    let mut trial = Trial::new(&[app("A", "1"), app("B", "1")]);
    trial.notices();
    for open in [ERROR_SUCCESS, ERROR_ACCESS_DENIED, ERROR_KEY_DELETED] {
        let mut unlisted = app("A", "1");
        unlisted.open = open;
        trial.fake.change(M64, |hive| {
            hive.children = vec![app("B", "1")];
            hive.unlisted = Some(unlisted);
        });
        trial.run(Duration::from_secs(2));
        assert_eq!(trial.rows(), NONE);
    }
    assert_eq!(trial.notices(), [INCOMPLETE]);
    trial.fake.change(M64, |hive| hive.unlisted = None);
    trial.run(Duration::from_secs(2));
    assert_eq!(trial.rows(), [row("removed", "A", "", ["1", ""])]);
    assert_eq!(trial.notices(), [RESTORED]);
}

#[test]
fn a_change_while_absence_is_checked_defers_the_removal() {
    let mut trial = Trial::new(&[app("A", "1"), app("B", "1")]);
    trial.fake.set(M64, &[app("B", "2")]);
    trial.fake.hives[M64].borrow_mut().stirred = true;
    trial.settle();
    assert_eq!(trial.rows(), [row("changed", "B", "B", ["1", "2"])]);
    trial.fake.hives[M64].borrow_mut().stirred = false;
    trial.run(Duration::from_secs(2));
    assert_eq!(trial.rows(), [row("removed", "A", "", ["1", ""])]);
}

#[test]
fn a_child_that_may_be_readable_later_is_retried_and_then_added() {
    let mut trial = Trial::new(&[]);
    trial.notices();
    let mut child = app("A", "1");
    child.query = ERROR_NO_SYSTEM_RESOURCES;
    trial.fake.set(M64, &[child]);
    trial.settle();
    assert_eq!(
        (trial.rows(), trial.notices()),
        (vec![], vec![INCOMPLETE.to_owned()])
    );
    trial.fake.hives[M64].borrow_mut().children[0].query = ERROR_SUCCESS;
    trial.run(Duration::from_secs(1));
    assert_eq!(trial.rows(), [row("added", "", "A", ["", "1"])]);
    assert_eq!(trial.notices(), [RESTORED]);
}

#[test]
fn a_child_that_may_be_readable_later_holds_up_no_other_unread_one() {
    let failing = |key, status| {
        let mut child = app(key, "1");
        child.query = status;
        child
    };
    let old = failing("Old", ERROR_NO_SYSTEM_RESOURCES);
    let mut trial = Trial::new(std::slice::from_ref(&old));
    trial.notices();
    trial.fake.set(
        M64,
        &[
            malformed("Bad"),
            failing("Denied", ERROR_ACCESS_DENIED),
            malformed("GoneBad"),
            failing("GoneDenied", ERROR_ACCESS_DENIED),
            failing("Later", ERROR_NO_SYSTEM_RESOURCES),
            old,
        ],
    );
    trial.run(Duration::from_secs(2));
    assert_eq!(trial.rows(), NONE);
    // The bad and denied keys were remembered although another one may be read later.
    let later = failing("Later", ERROR_NO_SYSTEM_RESOURCES);
    let read = [app("Bad", "1"), app("Denied", "1"), later, app("Old", "1")];
    trial.fake.set(M64, &read);
    trial.run(Duration::from_secs(2));
    let gone = |key| format!("software\tremoved\tmachine\tregistry64\t{key}\t\t\t\t\t\t");
    assert_eq!(trial.rows(), [gone("GoneBad"), gone("GoneDenied")]);
    assert_eq!(trial.notices(), NONE);
    // That one is still retried, and added once it is read.
    quietly(&trial, |children| children[2] = app("Later", "1"));
    trial.run(Duration::from_secs(60));
    assert_eq!(trial.rows(), [row("added", "", "Later", ["", "1"])]);
    assert_eq!(trial.notices(), [READY]);
    assert_eq!(trial.run(HOUR), [None]);
}

#[test]
fn a_missing_root_is_empty_only_below_its_parent() {
    let missing = |name| Some((name, ERROR_FILE_NOT_FOUND));
    let fake = Fake::new();
    fake.set(M64, &[app("A", "1")]);
    fake.hives[M64].borrow_mut().refused = missing("Uninstall");
    fake.hives[M32].borrow_mut().refused = missing("CurrentVersion");
    let mut trial = Trial::unread(fake);
    trial.settle();
    assert_eq!(
        trial.notices(),
        [
            READY,
            "information incomplete (machine/registry32)",
            "baseline ready (current/registry-user)"
        ]
    );
    // It was watched for, so what it holds is new.
    trial.fake.change(M64, |hive| hive.refused = None);
    trial.settle();
    assert_eq!(trial.rows(), [row("added", "", "A", ["", "1"])]);
    // An unknown source that appears later starts silently.
    trial.fake.set(M32, &[app("B", "1")]);
    trial.fake.hives[M32].borrow_mut().refused = None;
    trial.run(Duration::from_secs(2));
    assert_eq!(trial.rows(), NONE);
    assert_eq!(trial.notices(), ["baseline ready (machine/registry32)"]);
    // A lost parent proves nothing, a lost root removes everything.
    trial
        .fake
        .change(M64, |hive| hive.refused = missing("CurrentVersion"));
    trial.run(Duration::from_secs(2));
    assert_eq!(trial.rows(), NONE);
    trial.fake.hives[M64].borrow_mut().refused = missing("Uninstall");
    trial.run(Duration::from_secs(8));
    assert_eq!(trial.rows(), [row("removed", "A", "", ["1", ""])]);
    // And a new one is read again.
    trial.fake.change(M64, |hive| hive.refused = None);
    trial.settle();
    assert_eq!(trial.rows(), [row("added", "", "A", ["", "1"])]);
}

#[test]
fn a_root_that_appears_while_its_parent_is_armed_is_read_next() {
    /// Hides the root from the first open only.
    struct Late(Fake, Cell<bool>);
    impl Registry for Late {
        type Key = Key;
        fn open_root(&self, source: &Source) -> Status<Key> {
            self.0.open_root(source)
        }
        fn open_child(&self, root: &Key, source: &Source, name: &[u16]) -> Status<Key> {
            self.0.open_child(root, source, name)
        }
        fn enumerate(&self, root: &Key, index: u32, name: &mut [u16; NAME_UNITS]) -> Status<usize> {
            self.0.enumerate(root, index, name)
        }
        fn query(
            &self,
            key: &Key,
            field: &Field,
            data: &mut [u8],
        ) -> (WIN32_ERROR, REG_VALUE_TYPE, usize) {
            self.0.query(key, field, data)
        }
    }
    impl Live for Late {
        type Signal = Signal;
        fn open(
            &self,
            parent: Option<&Key>,
            source: &Source,
            name: &str,
            access: REG_SAM_FLAGS,
        ) -> Status<Key> {
            if name == "Uninstall" && position(source) == M64 && !self.1.replace(true) {
                return Err(ERROR_FILE_NOT_FOUND);
            }
            self.0.open(parent, source, name, access)
        }
        fn arm(&self, key: &Key, tree: bool) -> Result<Signal> {
            self.0.arm(key, tree)
        }
        fn signaled(&self, signal: &Signal) -> bool {
            self.0.signaled(signal)
        }
    }
    let late = Late(Fake::new(), Cell::new(false));
    late.0.set(M64, &[app("A", "1")]);
    let mut desk = Trial::unread(Fake::new()).desk;
    let mut inventory = Inventory::new(desk.now);
    let mut waits = VecDeque::new();
    let once = |waits: &mut VecDeque<_>, desk: &mut Desk, inventory: &mut Inventory<Late>| {
        let wait = |signals: &[&Signal], _, timeout| {
            waits.push_back((signals.iter().filter(|s| !s.tree).count(), timeout));
            Ok(true)
        };
        inventory.run(&late, NO_PACKAGES, desk, wait).unwrap();
    };
    once(&mut waits, &mut desk, &mut inventory);
    // Only its parent is watched yet, and the source is not taken as empty.
    assert_eq!(
        waits.pop_front(),
        Some((1, Some(Duration::from_millis(150))))
    );
    assert!(!desk.notices.contains(&READY.to_owned()));
    desk.now += Duration::from_millis(150);
    once(&mut waits, &mut desk, &mut inventory);
    assert_eq!(waits.pop_front(), Some((0, None)));
    assert!(desk.rows.is_empty() && desk.notices.contains(&READY.to_owned()));
}

#[test]
fn a_link_on_the_way_is_never_followed() {
    for name in [
        "SOFTWARE",
        "Microsoft",
        "Windows",
        "CurrentVersion",
        "Uninstall",
    ] {
        let mut trial = Trial::new(&[app("A", "1")]);
        let lists = trial.fake.lists(M64);
        // The fake also refuses any open below the link.
        trial.fake.change(M64, |hive| hive.link = Some(name));
        trial.run(Duration::from_secs(100));
        assert_eq!((trial.rows(), trial.fake.lists(M64)), (vec![], lists));
        assert_eq!(trial.notices().last().unwrap(), INCOMPLETE);
    }
}

#[test]
fn a_source_that_cannot_be_armed_is_not_read() {
    let mut trial = Trial::new(&[app("A", "1")]);
    let lists = trial.fake.lists(M64);
    trial.fake.set(M64, &[]);
    trial.fake.hives[M64].borrow_mut().arm = ERROR_NO_SYSTEM_RESOURCES;
    trial.run(Duration::from_secs(5));
    assert_eq!((trial.rows(), trial.fake.lists(M64)), (vec![], lists));
    trial.fake.hives[M64].borrow_mut().arm = ERROR_SUCCESS;
    trial.run(Duration::from_secs(8));
    assert_eq!(trial.rows(), [row("removed", "A", "", ["1", ""])]);
}

#[test]
fn a_source_past_its_limits_changes_nothing_until_it_changes() {
    let many = |count: u32| (0..count).map(|i| child(&format!("k{i}"), &[]));
    let full: Vec<Child> = many(MAX_KEYS).collect();
    let mut trial = Trial::new(&full);
    assert_eq!(trial.notices()[0], READY);
    let over: Vec<Child> = many(MAX_KEYS)
        .skip(1)
        .chain([app("x", "1"), app("y", "1")])
        .collect();
    trial.fake.set(M64, &over);
    trial.settle();
    assert_eq!(
        (trial.rows(), trial.notices()),
        (vec![], vec![INCOMPLETE.to_owned()])
    );
    assert_eq!(trial.run(HOUR), [None]);
    // The result counts too: a key that is not listed is still kept here.
    let mut unnamed = app("", "1");
    unnamed.name = vec![0xd800];
    let mixed: Vec<Child> = [unnamed].into_iter().chain(over[1..].to_vec()).collect();
    trial.fake.set(M64, &mixed[..MAX_KEYS as usize]);
    trial.settle();
    assert_eq!(trial.rows(), NONE);
    assert_eq!(trial.run(HOUR), [None]);
    trial.fake.set(M64, &full[1..]);
    trial.settle();
    assert_eq!(trial.rows().len(), 1);
    assert_eq!(trial.notices(), [RESTORED]);
}

#[test]
fn kept_text_is_limited() {
    // About 3 KiB each, as every unit takes three bytes.
    let long = "\u{4e00}".repeat(512);
    // The typed values would be too much together, but do not count.
    let typed = &long[..3 * 128];
    let big = |i: u32| {
        child(
            &format!("{i:04}"),
            &[
                ("DisplayName", &long),
                ("Publisher", &long),
                ("Version", typed),
                ("VersionMajor", typed),
            ],
        )
    };
    let mut trial = Trial::new(&(0..2700).map(big).collect::<Vec<_>>());
    assert_eq!(trial.notices()[0], READY);
    trial.fake.set(M64, &(1..2800).map(big).collect::<Vec<_>>());
    trial.settle();
    assert_eq!(
        (trial.rows(), trial.notices()),
        (vec![], vec![INCOMPLETE.to_owned()])
    );
    assert_eq!(trial.run(HOUR), [None]);
}

#[test]
fn quiet_sources_are_only_waited_for() {
    let mut trial = Trial::new(&[app("A", "1")]);
    let opens = trial.fake.hives[M64].borrow().opens;
    assert_eq!(trial.run(HOUR), [None]);
    assert_eq!([M64, M32, USER].map(|at| trial.fake.lists(at)), [1, 1, 1]);
    assert_eq!(trial.fake.hives[M64].borrow().opens, opens);
    // One armed key and its signal stay open per source.
    assert_eq!(trial.fake.live.get(), 6);
    // A burst is one pass, and a key closes before its signal.
    trial.fake.log.borrow_mut().clear();
    for version in ["2", "3", "4"] {
        trial.fake.set(M64, &[app("A", version)]);
    }
    // Once seen, both are released at once rather than with the pass that follows.
    trial.run(Duration::ZERO);
    assert_eq!((trial.fake.live.get(), trial.fake.lists(M64)), (4, 1));
    trial.settle();
    assert_eq!(trial.rows(), [row("changed", "A", "A", ["1", "4"])]);
    assert_eq!(trial.fake.lists(M64), 2);
    assert_eq!(trial.fake.log.borrow()[..2], ["key", "signal"]);
    drop(trial.inventory);
    assert_eq!(trial.fake.live.get(), 0);
}

#[test]
fn closed_output_ends_the_run_at_once() {
    let mut trial = Trial::new(&[]);
    trial.desk.room = 1;
    trial
        .fake
        .set(M64, &[app("A", "1"), app("B", "1"), app("C", "1")]);
    trial.fake.set(USER, &[app("D", "1")]);
    let lists = trial.fake.lists(USER);
    trial.settle();
    assert_eq!(trial.rows(), [row("added", "", "A", ["", "1"])]);
    assert_eq!(trial.fake.lists(USER), lists);
}

/// Accepts nothing.
struct Closed;

impl Write for Closed {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn only_a_failed_row_requests_shutdown_and_leaves_the_session() {
    let lifecycle = running(NoEtw::default());
    let mut console = Console {
        lifecycle: &lifecycle,
        out: Vec::new(),
        err: Closed,
    };
    console.notice("notice\n");
    console.row("row\n");
    assert!(!console.cancelled());
    assert_eq!(console.out, b"row\n");
    let mut console = Console {
        lifecycle: &lifecycle,
        out: Closed,
        err: Vec::new(),
    };
    console.row("row\n");
    assert!(console.cancelled());
    // The session itself is left to the main thread.
    assert!(calls(&lifecycle).1.is_empty());
}

/// Checks that nothing is reported.
fn silent(text: &str) {
    panic!("{text}");
}

#[test]
fn a_stop_wakes_the_thread_and_waits_for_it() {
    let (tell, told) = channel();
    let monitor = Monitor::spawn(silent, move |stop| {
        assert!(!wait(stop, &[], Some(Duration::from_millis(1)))?);
        let signal = event(true)?;
        // The event is open.
        unsafe { SetEvent(HANDLE(signal.as_raw_handle()))? };
        assert!(System.signaled(&signal) && !System.signaled(stop));
        assert!(!wait(stop, &[&signal], None)?);
        tell.send(()).unwrap();
        // Stopping counts first, even if something else is set too.
        while !System.signaled(stop) {
            std::thread::yield_now();
        }
        assert!(wait(stop, &[&signal], None)?);
        Ok(())
    });
    let monitor = monitor.unwrap();
    told.recv().unwrap();
    monitor.stop_within(Duration::from_secs(60), silent);
}

#[test]
fn a_failure_or_panic_is_reported_once_and_a_stuck_thread_is_left() {
    thread_local! {
        static STUCK_HERE: Cell<u32> = const { Cell::new(0) };
    }
    static STOPS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    fn stopped(text: &str) {
        assert_eq!(text, STOPPED);
        STOPS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    fn stuck(text: &str) {
        assert_eq!(text, STUCK);
        STUCK_HERE.set(STUCK_HERE.get() + 1);
    }
    let failing = Monitor::spawn(stopped, |_| Err(Error::empty())).unwrap();
    failing.stop_within(Duration::from_secs(60), silent);
    let panicking = Monitor::spawn(stopped, |_| panic!("expected by this test")).unwrap();
    panicking.stop_within(Duration::from_secs(60), silent);
    assert_eq!(STOPS.load(std::sync::atomic::Ordering::SeqCst), 2);

    let (release, held) = channel::<()>();
    let (tell, told) = channel();
    let blocked = Monitor::spawn(silent, move |stop| {
        let _ = held.recv();
        // What it owns is still valid after it was left behind.
        tell.send(System.signaled(stop)).unwrap();
        Ok(())
    });
    blocked
        .unwrap()
        .stop_within(Duration::from_millis(1), stuck);
    assert_eq!(STUCK_HERE.get(), 1);
    drop(release);
    assert!(told.recv().unwrap());
}

/// `CurrentControlSet` is a registry link on every Windows.
#[test]
#[ignore = "reads the registry of this machine"]
fn a_real_link_is_recognized() {
    let machine = &SOURCES[M64];
    let system = System
        .open(None, machine, "SYSTEM", KEY_QUERY_VALUE)
        .unwrap();
    let set = System.open(Some(&system), machine, "CurrentControlSet", KEY_QUERY_VALUE);
    assert_eq!(inventory::linked(&System, &system), Ok(false));
    // Its target never fits, which only a link that is there reports.
    assert_eq!(
        inventory::linked(&System, &set.unwrap()),
        Err(ERROR_MORE_DATA)
    );
}

/// Reads the real registry without writing to it, and never prints what it holds.
#[test]
#[ignore = "reads the desktop app registrations of this machine and account"]
fn the_real_sources_match_the_one_shot_roots() {
    /// The names of all direct children, or why they cannot all be listed.
    fn names(key: &Owned<HKEY>) -> Status<Vec<Vec<u16>>> {
        let mut names = Vec::new();
        let mut name = [0; NAME_UNITS];
        for index in 0..=MAX_KEYS {
            match System.enumerate(key, index, &mut name) {
                Ok(len) => names.push(name[..len].to_vec()),
                Err(ERROR_NO_MORE_ITEMS) => return Ok(names),
                Err(status) => return Err(status),
            }
        }
        Err(ERROR_MORE_DATA)
    }
    /// Whether both ways to a source lead to the same key, in the 32-bit view too, or
    /// `None` if it changed meanwhile.
    fn same(source: &Source) -> Option<bool> {
        let (key, exists) = inventory::locate(&System, source).expect("a source that opens");
        let signal = System.arm(&key, exists).unwrap();
        let root = System.open_root(source);
        let same = if exists {
            root.and_then(|root| Ok(names(&key)? == names(&root)?))
        } else {
            match root {
                Err(ERROR_FILE_NOT_FOUND) => Ok(true),
                other => other.map(|_| false),
            }
        };
        // A change explains a difference or an error, but nothing else does.
        (!System.signaled(&signal)).then(|| same.expect("a list without errors"))
    }
    for source in &SOURCES {
        // Another program may be changing it, but not for long.
        let same = (0..10).find_map(|_| {
            let same = same(source);
            if same.is_none() {
                std::thread::sleep(Duration::from_millis(500));
            }
            same
        });
        assert_eq!(same, Some(true));
    }
    // One whole read of all of them, stopped at the first wait.
    let mut desk = Trial::unread(Fake::new()).desk;
    let mut inventory = Inventory::new(desk.now);
    inventory
        .run(&System, NO_PACKAGES, &mut desk, |_, _, _| Ok(true))
        .unwrap();
    assert!(desk.rows.is_empty() && desk.notices.len() <= SOURCES.len());
}

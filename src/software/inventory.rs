//! What is known about each registry source, and how each pass over it changes that.
//!
//! Everything here runs on one thread and reaches Windows only through `Live` and
//! `Host`, so tests use an in-memory registry and their own clock.

use super::{
    observations::Observation,
    packages::{Deployment, Packages},
};
use crate::{
    cell::escape,
    registry::{
        COMPONENT, DATA_BYTES, DETAIL_FIELDS, Detail, Field, LINK, MAX_KEYS, NAME_UNITS, Problem,
        Reason, Registry, SOURCES, Source, TEXT_FIELDS, Typed, component_value, key_name,
        read_typed, text_value,
    },
};
use std::{
    cmp::Ordering,
    mem::{swap, take},
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED, ERROR_MORE_DATA,
            ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR,
        },
        Globalization::{CSTR_EQUAL, CSTR_GREATER_THAN, CSTR_LESS_THAN, CompareStringOrdinal},
        System::Registry::*,
    },
    core::Result,
};

/// The keys that lead to `ROOT`, opened one at a time.
const PARENTS: [&str; 4] = ["SOFTWARE", "Microsoft", "Windows", "CurrentVersion"];
const ROOT: &str = "Uninstall";

/// The scope and source shown for each of `SOURCES`.
const LABELS: [[&str; 2]; 3] = [
    ["machine", "registry64"],
    ["machine", "registry32"],
    ["current", "registry-user"],
];

/// Bytes of key names and `Details` kept per source. The typed values that come with them
/// are not counted: each has at most 128 UTF-16 units.
pub const MAX_TEXT: usize = 8 << 20;
/// From the first sign of a change to the pass that reads it.
const SETTLE: Duration = Duration::from_millis(150);
/// The same while passes fail, and the first delay before a retry.
pub const RETRY: Duration = Duration::from_secs(1);
pub const MAX_RETRY: Duration = Duration::from_secs(60);
/// Passes in a row that changes overlap before that is a gap.
pub const OVERLAPS: u32 = 3;

/// The registry calls that monitoring needs beyond those of the one-shot list.
pub trait Live: Registry {
    /// Set once, by the first change after it was armed.
    type Signal;
    /// Opens the direct child `name` of `parent`, or of the source's hive without one.
    /// A registry link is opened as the link itself.
    fn open(
        &self,
        parent: Option<&Self::Key>,
        source: &Source,
        name: &str,
        access: REG_SAM_FLAGS,
    ) -> std::result::Result<Self::Key, WIN32_ERROR>;
    /// Watches the names of the direct children of `key` or, with `tree`, all names and
    /// values below it.
    fn arm(&self, key: &Self::Key, tree: bool) -> Result<Self::Signal>;
    /// True also if this cannot be told.
    fn signaled(&self, signal: &Self::Signal) -> bool;
}

/// Where the output goes, the clock, and what may end the work.
pub trait Host {
    fn now(&self) -> Instant;
    fn cancelled(&self) -> bool;
    /// Writes one whole line. If that fails, `cancelled` is true from then on.
    fn row(&mut self, line: &str);
    fn notice(&mut self, line: &str);
    /// Takes note of an accepted reading that differs from the last one of its key, or of
    /// the end of a key that was read. Monitoring only keeps the readings.
    fn observe(&mut self, _: &Observation) {}
}

/// The values that are compared and shown, not yet escaped.
#[derive(PartialEq, Eq)]
struct Details {
    name: Box<str>,
    publisher: Box<str>,
    version: Box<str>,
    component: Box<str>,
}

/// What was last read of a registration, which may have changed since.
pub struct Reading {
    details: Details,
    /// The state of `details.version`.
    version_state: &'static str,
    /// For each of `DETAIL_FIELDS`. None of them makes a line of its own or a gap.
    typed: [Detail; 4],
}

impl Reading {
    /// The version and its state.
    pub fn version(&self) -> (&str, &'static str) {
        (&self.details.version, self.version_state)
    }

    pub fn typed(&self) -> &[Detail; 4] {
        &self.typed
    }

    /// Takes the place of `known`, the last reading of the same key. Returns whether
    /// anything that is observed differs.
    fn replace(&mut self, known: Self) -> bool {
        let mut differs = self.version() != known.version();
        // Each value is followed, also after one that differs.
        for (new, old) in self.typed.iter_mut().zip(known.typed) {
            differs |= follow(new, old);
        }
        differs
    }
}

/// Compares `new` with `old`, the last reading of the same value. If `new` failed, it then
/// takes over the value last read, if any. Returns whether the readings differ.
pub fn follow(new: &mut Detail, old: Detail) -> bool {
    let Detail::Failed(reason, kept) = new else {
        return *new != old;
    };
    let repeated = matches!(&old, Detail::Failed(before, _) if before == reason);
    *kept = match old {
        Detail::Absent => None,
        Detail::Read(value) => Some(value),
        Detail::Failed(_, value) => value,
    };
    !repeated
}

/// One registration.
struct Entry {
    /// A name that `key_name` accepts, with its final NUL.
    key: Vec<u16>,
    /// If a kept entry has none, it is known to exist but was never read.
    reading: std::result::Result<Reading, Unread>,
}

impl Entry {
    fn units(&self) -> &[u16] {
        &self.key[..self.key.len() - 1]
    }

    fn details(&self) -> Option<&Details> {
        self.reading.as_ref().ok().map(|reading| &reading.details)
    }

    /// Orders as registry names compare, ignoring case.
    fn order(&self, other: &Self) -> Ordering {
        // Both slices are valid for the call, which only reads them.
        match unsafe { CompareStringOrdinal(self.units(), other.units(), true) } {
            CSTR_LESS_THAN => Ordering::Less,
            CSTR_EQUAL => Ordering::Equal,
            CSTR_GREATER_THAN => Ordering::Greater,
            // Only for invalid parameters, which these are not.
            _ => self.key.cmp(&other.key),
        }
    }
}

/// Bytes of text kept for a key with these details.
fn size(key: &[u16], details: Option<&Details>) -> usize {
    size_of_val(key)
        + details.map_or(0, |d| {
            d.name.len() + d.publisher.len() + d.version.len() + d.component.len()
        })
}

/// One output line. The cells are the old and new identity, name, publisher, old and
/// new version, and component, not yet escaped.
pub fn line(labels: [&str; 2], kind: &str, cells: [&str; 7]) -> String {
    let [scope, source] = labels;
    format!(
        "software\t{kind}\t{scope}\t{source}\t{}\n",
        cells.map(escape).join("\t")
    )
}

/// The line for a key. `old` is `None` for an added one and `new` for a removed one.
fn row(labels: [&str; 2], old: Option<&Entry>, new: Option<&Entry>) -> String {
    let kind = match (old, new) {
        (None, _) => "added",
        (_, None) => "removed",
        _ => "changed",
    };
    let key = |entry: Option<&Entry>| {
        entry.map_or_else(String::new, |entry| String::from_utf16_lossy(entry.units()))
    };
    let details = |entry: Option<&Entry>, value: fn(&Details) -> &str| {
        let details = entry.and_then(Entry::details);
        details.map_or_else(String::new, |details| value(details).to_owned())
    };
    let last = new.or(old);
    line(
        labels,
        kind,
        [
            &key(old),
            &key(new),
            &details(last, |d| &d.name),
            &details(last, |d| &d.publisher),
            &details(old, |d| &d.version),
            &details(new, |d| &d.version),
            &details(last, |d| &d.component),
        ],
    )
}

/// What was last said about a source.
#[derive(Default)]
pub struct Standing {
    /// It was announced as ready.
    ready: bool,
    /// It was last announced as incomplete.
    incomplete: bool,
}

impl Standing {
    /// Prints a notice if the source became complete or incomplete.
    pub fn announce(&mut self, gap: bool, labels: [&str; 2], host: &mut impl Host) {
        let text = match (gap, self.ready) {
            (true, _) if !self.incomplete => "information incomplete",
            (false, false) => "baseline ready",
            (false, true) if self.incomplete => "information restored",
            _ => return,
        };
        self.incomplete = gap;
        self.ready |= !gap;
        let [scope, source] = labels;
        host.notice(&format!(
            "Stillwatch: software {text} ({scope}/{source}).\n"
        ));
    }
}

/// Why a listed key has no reading.
enum Unread {
    /// Malformed or a registry link: the same until it is changed.
    Bad,
    /// Access was denied. It may be granted later without setting a signal.
    Denied,
    /// Deleted meanwhile, or a failure that may pass.
    Missed,
}

impl From<WIN32_ERROR> for Unread {
    fn from(status: WIN32_ERROR) -> Self {
        match status {
            ERROR_MORE_DATA => Self::Bad,
            ERROR_ACCESS_DENIED => Self::Denied,
            _ => Self::Missed,
        }
    }
}

/// How listing a source ended.
#[derive(Default, PartialEq, Eq)]
enum End {
    #[default]
    Complete,
    /// It holds more than may be kept.
    Limit,
    Failed,
}

/// What one pass read.
#[derive(Default)]
struct Pass {
    /// In order, each key once.
    found: Vec<Entry>,
    end: End,
    /// A key was listed twice, or appeared where there was none.
    unstable: bool,
    /// A key name could not be decoded, so it is unknown which key that is.
    unnamed: bool,
    /// A key was `Unread::Bad`.
    bad: bool,
    /// A key was `Unread::Denied`.
    denied: bool,
    /// A key was `Unread::Missed`.
    missed: bool,
}

/// What to do about one key.
#[derive(Clone, Copy)]
enum Step {
    /// Known and not listed, but not shown to be gone.
    Keep,
    /// Known and gone.
    Remove,
    /// Known and listed.
    Update,
    /// New and read.
    Add,
    /// New but bad or denied: kept without a row, and filled in without one later.
    Remember,
    /// New and not read, but left to another pass, which may still add it.
    Skip,
}

/// What a pass means for the next one.
enum Next {
    /// Wait for a change.
    Wait { gap: bool },
    /// Something changed during the pass.
    Overlapped,
    /// Something failed that may work later.
    Failed,
}

/// An armed key. The key is closed first, since closing it can set the signal.
struct Watch<L: Live> {
    key: L::Key,
    signal: L::Signal,
}

struct State<L: Live> {
    /// `None` also once its signal was seen set, as it then says nothing more.
    watch: Option<Watch<L>>,
    /// When to read the source next, if that is planned.
    due: Option<Instant>,
    /// Passes that failed since the last one that did not, apart from overlapped ones.
    retries: u32,
    /// Passes in a row that were overlapped. Counted separately, so that a key that
    /// stays denied does not make an overlapped pass wait for long.
    overlaps: u32,
    /// In order. `None` until the source was read completely once.
    entries: Option<Vec<Entry>>,
    standing: Standing,
}

/// What is known about the three registry sources.
pub struct Inventory<L: Live>([State<L>; 3]);

impl<L: Live> Inventory<L> {
    /// Knows nothing yet and reads every source at `now`.
    pub fn new(now: Instant) -> Self {
        Self([(); 3].map(|()| State {
            watch: None,
            due: Some(now),
            retries: 0,
            overlaps: 0,
            entries: None,
            standing: Standing::default(),
        }))
    }

    /// Reads each source, then again only after it changed or a pass did not work out,
    /// until cancelled. In between, `packages`, if any, get their turn. `wait` returns
    /// true to stop, or false once one of the signals is set, there is a package hint,
    /// if it is told to wait for one, or the time, if any, is over.
    pub fn run<D: Deployment>(
        &mut self,
        live: &L,
        mut packages: Option<&mut Packages<D>>,
        host: &mut impl Host,
        mut wait: impl FnMut(&[&L::Signal], bool, Option<Duration>) -> Result<bool>,
    ) -> Result<()> {
        while !host.cancelled() {
            // Every signal is looked at, and every due source is read once, before any
            // source gets another turn.
            for state in &mut self.0 {
                state.notice_change(live, host.now());
            }
            for (at, state) in self.0.iter_mut().enumerate() {
                if state.due.is_some_and(|due| due <= host.now()) {
                    state.pass(live, at, host);
                }
                if host.cancelled() {
                    return Ok(());
                }
            }
            if let Some(packages) = &mut packages {
                packages.turn(host);
                if host.cancelled() {
                    return Ok(());
                }
            }
            let packages = packages.as_deref();
            let due = (self.0.iter().filter_map(|state| state.due))
                .chain(packages.map(Packages::due))
                .min();
            let armed: Vec<_> = (self.0.iter())
                .filter_map(|state| state.watch.as_ref())
                .map(|watch| &watch.signal)
                .collect();
            let timeout = due.map(|due| due.saturating_duration_since(host.now()));
            if wait(&armed, packages.is_some_and(Packages::listens), timeout)? {
                break;
            }
        }
        Ok(())
    }
}

impl<L: Live> State<L> {
    /// Plans a pass if the source changed since the last one.
    fn notice_change(&mut self, live: &L, now: Instant) {
        if let Some(watch) = &self.watch
            && live.signaled(&watch.signal)
        {
            self.watch = None;
            // Changes cannot speed up the passes over a failing source much.
            let failing = self.retries + self.overlaps > 0;
            let due = now + if failing { RETRY } else { SETTLE };
            self.due = Some(self.due.map_or(due, |planned| planned.min(due)));
        }
    }

    /// Reads the source, reports what changed and plans the next pass.
    fn pass(&mut self, live: &L, at: usize, host: &mut impl Host) {
        self.watch = None;
        self.due = None;
        let next = self.read(live, at, host);
        if host.cancelled() {
            return;
        }
        let delay = match next {
            Next::Wait { gap } => {
                (self.retries, self.overlaps) = (0, 0);
                self.standing.announce(gap, LABELS[at], host);
                return;
            }
            // At the longest delay, higher counts make no difference.
            Next::Overlapped => {
                self.overlaps = (self.overlaps + 1).min(16);
                (self.overlaps.checked_sub(OVERLAPS)).map_or(SETTLE, backoff)
            }
            Next::Failed => {
                self.overlaps = 0;
                self.retries = (self.retries + 1).min(16);
                backoff(self.retries - 1)
            }
        };
        if delay != SETTLE {
            self.standing.announce(true, LABELS[at], host);
        }
        self.due = Some(host.now() + delay);
    }

    /// Arms the source and only then reads it, so that no later change is missed.
    fn read(&mut self, live: &L, at: usize, host: &mut impl Host) -> Next {
        let source = &SOURCES[at];
        let Some((key, exists)) = locate(live, source) else {
            return Next::Failed;
        };
        let Ok(signal) = live.arm(&key, exists) else {
            return Next::Failed;
        };
        let watch = Watch { key, signal };
        let pass = if exists {
            list(live, source, &watch.key, host)
        } else {
            // The key may have been created before its parent was armed.
            match live.open(Some(&watch.key), source, ROOT, KEY_QUERY_VALUE) {
                Err(status) if missing(status) => Pass::default(),
                Ok(_) => Pass {
                    unstable: true,
                    ..Pass::default()
                },
                Err(_) => Pass {
                    end: End::Failed,
                    ..Pass::default()
                },
            }
        };
        self.apply(live, at, pass, watch, exists, host)
    }

    /// Reports how `pass` differs from what is known, and keeps the result and, unless
    /// it is spent, `watch`. Without `exists`, the pass found that the source has no
    /// `ROOT`.
    fn apply(
        &mut self,
        live: &L,
        at: usize,
        pass: Pass,
        watch: Watch<L>,
        exists: bool,
        host: &mut impl Host,
    ) -> Next {
        let stable = pass.end == End::Complete && !pass.unstable && !live.signaled(&watch.signal);
        let mut failed = pass.end == End::Failed || pass.missed || pass.denied;
        let mut steps = Vec::new();
        if let Some(entries) = &self.entries
            && pass.end != End::Limit
        {
            steps = compare(entries, &pass.found);
            let mut old = entries.iter();
            for step in &mut steps {
                match step {
                    Step::Remove => {
                        // Not listed, so it must not open either. Any other failure
                        // than its absence proves nothing.
                        let gone = old.next().is_some_and(|entry| {
                            stable
                                && !pass.unnamed
                                && !host.cancelled()
                                && (!exists || {
                                    let child =
                                        live.open_child(&watch.key, &SOURCES[at], &entry.key);
                                    let gone = child.is_err_and(missing);
                                    failed |= !gone;
                                    gone
                                })
                        });
                        if !gone {
                            *step = Step::Keep;
                        }
                    }
                    Step::Update => {
                        old.next();
                    }
                    _ => {}
                }
            }
        }
        // Looked at last, so that the keys not found above are gone for good. A change
        // also explains any failure, so it comes first.
        let spent = live.signaled(&watch.signal);
        self.watch = (!spent).then_some(watch);
        let next = if spent || pass.unstable {
            Next::Overlapped
        } else if failed {
            Next::Failed
        } else {
            let gap = pass.unnamed || pass.bad || pass.end == End::Limit;
            Next::Wait { gap }
        };
        if pass.end == End::Limit {
            return next;
        }
        let Some(entries) = &mut self.entries else {
            // What is there at first was not just installed, so it has no rows.
            if stable && !spent {
                for entry in &pass.found {
                    if host.cancelled() {
                        break;
                    }
                    observe(LABELS[at], entry, host);
                }
                self.entries = Some(pass.found);
            }
            return next;
        };
        if !stable || spent {
            for step in &mut steps {
                match step {
                    Step::Remove => *step = Step::Keep,
                    Step::Remember => *step = Step::Skip,
                    _ => {}
                }
            }
        }
        if !fits(entries, &pass.found, &steps) {
            return match next {
                Next::Wait { .. } => Next::Wait { gap: true },
                next => next,
            };
        }
        commit(entries, pass.found, &steps, LABELS[at], host);
        next
    }
}

/// The delay before a retry after `retries` others: 1, 2, 4 and up to 60 seconds.
pub fn backoff(retries: u32) -> Duration {
    (RETRY * (1 << retries.min(6))).min(MAX_RETRY)
}

fn missing(status: WIN32_ERROR) -> bool {
    matches!(status, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
}

/// Whether an open key is a registry link, whose target is never opened.
pub fn linked<L: Live>(live: &L, key: &L::Key) -> std::result::Result<bool, WIN32_ERROR> {
    match live.query(key, &LINK, &mut [0; 2]) {
        (ERROR_FILE_NOT_FOUND, ..) => Ok(false),
        (ERROR_SUCCESS, kind, _) => Ok(kind == REG_LINK),
        // Includes the target of a link, which does not fit.
        (status, ..) => Err(status),
    }
}

/// Opens the `ROOT` of a source, or the last of `PARENTS` and false if only `ROOT` does
/// not exist. `None` if any key on the way cannot be opened or could be a link.
pub fn locate<L: Live>(live: &L, source: &Source) -> Option<(L::Key, bool)> {
    let plain = |key: L::Key| matches!(linked(live, &key), Ok(false)).then_some(key);
    let mut parent = None;
    for name in PARENTS {
        // Only the last may have to be watched.
        let access = if name == PARENTS[PARENTS.len() - 1] {
            KEY_QUERY_VALUE | KEY_NOTIFY
        } else {
            KEY_QUERY_VALUE
        };
        let key = live.open(parent.as_ref(), source, name, access).ok()?;
        parent = Some(plain(key)?);
    }
    let access = KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_NOTIFY;
    match live.open(parent.as_ref(), source, ROOT, access) {
        Ok(root) => Some((plain(root)?, true)),
        Err(status) if missing(status) => Some((parent?, false)),
        Err(_) => None,
    }
}

/// Reads the direct children of `root`. Ends early once cancelled.
fn list<L: Live>(live: &L, source: &Source, root: &L::Key, host: &impl Host) -> Pass {
    let mut pass = Pass::default();
    let mut name = [0; NAME_UNITS];
    let mut text = 0;
    // The call at MAX_KEYS only checks for the end.
    for index in 0..=MAX_KEYS {
        name.fill(0);
        let len = match live.enumerate(root, index, &mut name) {
            Ok(len) if !host.cancelled() => len,
            Err(ERROR_NO_MORE_ITEMS) => break,
            _ => {
                pass.end = End::Failed;
                break;
            }
        };
        if index == MAX_KEYS {
            pass.end = End::Limit;
            break;
        }
        if key_name(&name, len).is_none() {
            pass.unnamed = true;
            continue;
        }
        let key = name[..=len].to_vec();
        let reading = describe(live, source, root, &key);
        match reading {
            Ok(_) => {}
            Err(Unread::Bad) => pass.bad = true,
            Err(Unread::Denied) => pass.denied = true,
            Err(Unread::Missed) => pass.missed = true,
        }
        let entry = Entry { key, reading };
        text += size(&entry.key, entry.details());
        if text > MAX_TEXT {
            pass.end = End::Limit;
            break;
        }
        pass.found.push(entry);
    }
    pass.found.sort_by(Entry::order);
    // Of a key that was listed twice, the later reading stays.
    pass.found.dedup_by(|later, kept| {
        let same = later.order(kept) == Ordering::Equal;
        if same {
            swap(later, kept);
            pass.unstable = true;
        }
        same
    });
    pass
}

/// Reads one registration. One unusable value of `Details` makes all of it unusable, so
/// that no value that is known is replaced with a blank. The others are read only after
/// those, and each may fail on its own.
fn describe<L: Live>(
    live: &L,
    source: &Source,
    root: &L::Key,
    key: &[u16],
) -> std::result::Result<Reading, Unread> {
    let child = live.open_child(root, source, key)?;
    if linked(live, &child)? {
        return Err(Unread::Bad);
    }
    let mut data = [0; DATA_BYTES];
    let mut text = |field: &Field| {
        let data = &mut data[..(field.limit + 1) * 2];
        data.fill(0);
        let (status, kind, len) = live.query(&child, field, data);
        usable(status, text_value(status, kind, len, data, field.limit))
    };
    let [name, publisher, version, _] = &TEXT_FIELDS;
    let (name, publisher) = (text(name)?, text(publisher)?);
    let (status, version) = read_typed(live, &child, version, &mut data);
    let version_state = version.state();
    let version = match version {
        Detail::Absent => "".into(),
        Detail::Read(Typed::Sz(text) | Typed::ExpandSz(text)) => text,
        // It is a number, or `status` tells why there is none.
        _ => return Err(unread(status)),
    };
    let mut number = [0; 4];
    let (status, kind, len) = live.query(&child, &COMPONENT, &mut number);
    let component = usable(status, component_value(status, kind, len, &number))?;
    // The one-shot list shows any number, but only these have a meaning.
    if !matches!(&*component, "" | "0" | "1") {
        return Err(Unread::Bad);
    }
    Ok(Reading {
        details: Details {
            name,
            publisher,
            version,
            component,
        },
        version_state,
        typed: describe_typed(live, &child, &mut data),
    })
}

/// Reads each of `DETAIL_FIELDS` once. If the key is deleted meanwhile, none counts.
fn describe_typed<L: Live>(live: &L, child: &L::Key, data: &mut [u8; DATA_BYTES]) -> [Detail; 4] {
    let unreadable = || [(); 4].map(|()| Detail::Failed(Reason::Unreadable, None));
    let mut typed = unreadable();
    for (detail, field) in typed.iter_mut().zip(&DETAIL_FIELDS) {
        let (status, read) = read_typed(live, child, field, data);
        if status == ERROR_KEY_DELETED {
            return unreadable();
        }
        *detail = read;
    }
    typed
}

/// A decoded value, or why there is none.
fn usable(
    status: WIN32_ERROR,
    value: std::result::Result<String, Problem>,
) -> std::result::Result<Box<str>, Unread> {
    value.map(Into::into).map_err(|_| unread(status))
}

/// Why a value that was queried with `status` is unusable.
fn unread(status: WIN32_ERROR) -> Unread {
    match status {
        // It was read, but holds something else.
        ERROR_SUCCESS => Unread::Bad,
        status => status.into(),
    }
}

/// Merges two ordered lists into one step per key, in order. It takes every key that is
/// not listed as removed, and skips only the new ones that the next pass may read.
fn compare(old: &[Entry], new: &[Entry]) -> Vec<Step> {
    let mut steps = Vec::with_capacity(old.len().max(new.len()));
    let (mut old, mut new) = (old.iter().peekable(), new.iter().peekable());
    loop {
        let order = match (old.peek(), new.peek()) {
            (None, None) => return steps,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some(old), Some(new)) => old.order(new),
        };
        let listed = if order.is_ge() { new.next() } else { None };
        if order.is_le() {
            old.next();
        }
        steps.push(match (order, listed.map(|entry| &entry.reading)) {
            (Ordering::Less, _) => Step::Remove,
            (Ordering::Equal, _) => Step::Update,
            (_, Some(Ok(_))) => Step::Add,
            (_, Some(Err(Unread::Missed))) => Step::Skip,
            _ => Step::Remember,
        });
    }
}

/// Whether the result of `steps` is within the limits of a source.
fn fits(old: &[Entry], new: &[Entry], steps: &[Step]) -> bool {
    let (mut old, mut new) = (old.iter(), new.iter());
    let (mut keys, mut text) = (0, 0);
    for step in steps {
        let (known, listed) = match step {
            Step::Keep => (old.next(), None),
            Step::Update => (old.next(), new.next()),
            Step::Add | Step::Remember => (None, new.next()),
            Step::Remove => {
                old.next();
                continue;
            }
            Step::Skip => {
                new.next();
                continue;
            }
        };
        let kept = [listed, known].into_iter().flatten();
        let kept = kept.filter_map(Entry::details).next();
        if let Some(entry) = listed.or(known) {
            keys += 1;
            text += size(&entry.key, kept);
        }
    }
    keys <= MAX_KEYS as usize && text <= MAX_TEXT
}

/// Lets `host` observe the reading of `entry`, if it has one.
fn observe(labels: [&str; 2], entry: &Entry, host: &mut impl Host) {
    if let Ok(reading) = &entry.reading {
        host.observe(&Observation {
            labels,
            key: entry.units(),
            reading: Some(reading),
        });
    }
}

/// Prints a row for each key added, changed or removed, in order, and keeps the result.
/// Ends early once cancelled, as nothing is compared after that.
fn commit(
    entries: &mut Vec<Entry>,
    found: Vec<Entry>,
    steps: &[Step],
    labels: [&str; 2],
    host: &mut impl Host,
) {
    let mut old = take(entries).into_iter();
    let mut new = found.into_iter();
    entries.reserve_exact(steps.len());
    for step in steps {
        if host.cancelled() {
            return;
        }
        match step {
            Step::Keep => entries.extend(old.next()),
            Step::Remove => {
                let entry = old.next();
                host.row(&row(labels, entry.as_ref(), None));
                if let Some(entry) = entry.filter(|entry| entry.reading.is_ok()) {
                    host.observe(&Observation {
                        labels,
                        key: entry.units(),
                        reading: None,
                    });
                }
            }
            Step::Update => {
                let (Some(old), Some(mut new)) = (old.next(), new.next()) else {
                    return;
                };
                if let (Some(known), Some(read)) = (old.details(), new.details())
                    && known != read
                {
                    host.row(&row(labels, Some(&old), Some(&new)));
                }
                let differs = match (&mut new.reading, old.reading) {
                    (Ok(read), Ok(known)) => read.replace(known),
                    (Ok(_), Err(_)) => true,
                    (kept, known) => {
                        *kept = known;
                        false
                    }
                };
                if differs {
                    observe(labels, &new, host);
                }
                entries.push(new);
            }
            Step::Add => {
                let entry = new.next();
                host.row(&row(labels, None, entry.as_ref()));
                if let Some(entry) = &entry {
                    observe(labels, entry, host);
                }
                entries.extend(entry);
            }
            Step::Remember => entries.extend(new.next()),
            Step::Skip => {
                new.next();
            }
        }
    }
}

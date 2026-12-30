//! What is known about the app packages of the running account, and how each pass over
//! them changes that.
//!
//! Windows only hints that some package may have changed, and may miss to do so. So the
//! packages are also read, and the hints subscribed to anew, once they are `AGE` old.
//! While there is no subscription, that is the only time they are read, as retries and
//! hints then have nothing to go by.
//! As in `inventory`, all of it runs on one thread, and tests use a list of their own.

use super::inventory::{Host, MAX_RETRY, MAX_TEXT, OVERLAPS, RETRY, Standing, backoff, line};
use crate::{
    packages::{Details, Group, LISTED_BYTES, Listed, Unusable},
    registry::MAX_KEYS,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const LABELS: [&str; 2] = ["current", "package"];

/// How long there must be no hint before the packages are read.
const QUIET: Duration = Duration::from_millis(350);
/// From the first hint to that at most.
const LONGEST: Duration = Duration::from_secs(2);
/// From a completed list to the next one if there is no hint.
const AGE: Duration = Duration::from_secs(15 * 60);
/// Retries in a row for packages that Windows lists but fails to describe. After that
/// they wait for a hint or `AGE`, like malformed ones.
const ROW_RETRIES: u32 = 7;

const MAX_PACKAGES: usize = MAX_KEYS as usize;
// So the number of packages also limits the text of a list.
const _: () = assert!(MAX_PACKAGES * LISTED_BYTES <= MAX_TEXT);

/// The Windows calls that monitoring packages needs.
pub trait Deployment {
    /// Counts hints until dropped.
    type Subscription;
    /// `None` also if hints are turned off or this cannot be told.
    fn subscribe(&self) -> Option<Self::Subscription>;
    /// Whether an error was reported for this subscription.
    fn failed(&self, subscription: &Self::Subscription) -> bool;
    /// The number of hints so far, which only ever grows.
    fn hints(&self) -> u64;
    /// Gives each package to `each` until it returns false. Returns whether the end of
    /// the list was reached without an error.
    fn list(&self, each: impl FnMut(Listed) -> bool) -> bool;
}

/// A list of packages by their exact full names, without details if they are unusable.
type Found = BTreeMap<String, Option<Details>>;

/// What is kept about a package.
enum Kept {
    Read(Details),
    /// There at first, or perhaps so, but never read.
    Unread,
    /// Appeared later and was not read yet, so there was no row for it either.
    New,
}

impl Kept {
    fn details(&self) -> Option<&Details> {
        match self {
            Self::Read(details) => Some(details),
            Self::Unread | Self::New => None,
        }
    }
}

type Known = BTreeMap<String, Kept>;

/// How a list ended.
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
    found: Found,
    end: End,
    /// A package was listed twice.
    unstable: bool,
    /// A package had no usable full name, so it is unknown which one that is.
    unnamed: bool,
    /// A package had no usable details.
    unread: bool,
    /// Either was due to an error that may pass.
    failed: bool,
}

/// The versions in one `Group`.
#[derive(Default)]
struct Versions<'a> {
    /// Known but not listed.
    gone: Vec<&'a str>,
    /// Known and listed.
    kept: usize,
    /// Listed but not known.
    new: usize,
}

/// A change of what is kept, by the names in the known and in the listed packages.
struct Change {
    old: Option<String>,
    new: Option<String>,
}

pub struct Packages<D: Deployment> {
    source: D,
    /// `None` if there is none that works.
    subscription: Option<D::Subscription>,
    /// When it was made.
    subscribed: Instant,
    /// Without one, when to try again.
    retry: Instant,
    /// Subscriptions in a row that failed or did not last.
    losses: u32,
    /// The hints that were taken into account.
    seen: u64,
    /// After a hint, when to read the packages unless there is another one. Like `due`,
    /// it only counts with a subscription.
    quiet: Option<Instant>,
    /// When to read the packages before they are `stale`, even if hints go on.
    due: Option<Instant>,
    /// When to read the packages in any case: `AGE` after the last pass began that was
    /// complete or was itself due by this time. Other passes do not put it off.
    stale: Instant,
    /// Passes in a row that failed at least in part.
    retries: u32,
    /// Passes in a row that hints overlapped.
    overlaps: u32,
    /// `None` until the packages were read completely once.
    known: Option<Known>,
    /// One of the packages there at first had no usable name, and no list since then had
    /// the names of all. It may be any that is new now.
    hidden: bool,
    /// The same for a package in any list, so also if `hidden`. Any new one may have been
    /// beside those that are gone now.
    nameless: bool,
    /// Windows listed a package before, even if it had no name or was not kept.
    populated: bool,
    standing: Standing,
}

impl<D: Deployment> Packages<D> {
    /// Knows nothing yet, and subscribes and reads the packages at `now`.
    pub fn new(source: D, now: Instant) -> Self {
        Self {
            source,
            subscription: None,
            subscribed: now,
            retry: now,
            losses: 0,
            seen: 0,
            quiet: None,
            due: None,
            stale: now,
            retries: 0,
            overlaps: 0,
            known: None,
            hidden: false,
            nameless: false,
            populated: false,
            standing: Standing::default(),
        }
    }

    /// When the next turn is needed at the latest.
    pub fn due(&self) -> Instant {
        let read_at = self.read_at();
        if self.subscription.is_some() {
            read_at
        } else {
            read_at.min(self.retry)
        }
    }

    fn read_at(&self) -> Instant {
        let sooner = [self.quiet, self.due].into_iter().flatten().min();
        match sooner {
            Some(sooner) if self.subscription.is_some() => sooner.min(self.stale),
            _ => self.stale,
        }
    }

    /// Whether a hint needs a turn at once. Those that follow the first one do not, so
    /// that a burst of them does not keep the thread busy.
    pub fn listens(&self) -> bool {
        self.quiet.is_none()
    }

    /// Does what is due, with at most one pass over the packages.
    pub fn turn(&mut self, host: &mut impl Host) {
        self.keep_subscribed(host);
        self.notice_hints(host.now());
        if self.read_at() <= host.now() {
            self.pass(host);
            self.notice_loss(host);
        }
    }

    fn works(&self) -> bool {
        (self.subscription.as_ref()).is_some_and(|working| !self.source.failed(working))
    }

    /// Gives up a subscription that failed.
    fn notice_loss(&mut self, host: &mut impl Host) {
        if self.subscription.is_none() || self.works() {
            return;
        }
        self.subscription = None;
        if host.now() - self.subscribed >= MAX_RETRY {
            self.losses = 0;
        }
        self.retry_later(host);
    }

    /// Plans to subscribe again after a delay that grows with each failure.
    fn retry_later(&mut self, host: &mut impl Host) {
        self.retry = host.now() + backoff(self.losses);
        // At the longest delay, higher counts make no difference.
        self.losses = (self.losses + 1).min(16);
        self.standing.announce(true, LABELS, host);
    }

    /// Replaces a subscription that failed, or any once the packages are `stale`, and
    /// has them read after that, as hints may have been missed.
    fn keep_subscribed(&mut self, host: &mut impl Host) {
        self.notice_loss(host);
        let now = host.now();
        let next = if self.subscription.is_some() {
            self.stale
        } else {
            self.retry
        };
        if now < next {
            return;
        }
        // Closed first, so there are never two.
        if self.subscription.take().is_some() && now - self.subscribed >= MAX_RETRY {
            self.losses = 0;
        }
        self.subscription = self.source.subscribe();
        // An error may already have been reported for it.
        if !self.works() {
            self.subscription = None;
            self.retry_later(host);
            return;
        }
        self.subscribed = now;
        (self.quiet, self.due) = (None, Some(now));
    }

    /// Plans a pass for once the hints pause.
    fn notice_hints(&mut self, now: Instant) {
        let hints = self.source.hints();
        // Without a subscription they are left over from an earlier one, and the
        // packages are read anyway once there is a new one.
        if hints == self.seen || self.subscription.is_none() {
            return;
        }
        match self.quiet {
            None => {
                // Hints cannot speed up the passes over a failing list much.
                let delay = if self.retries > 0 { RETRY } else { QUIET };
                self.quiet = Some(now + delay);
                let longest = now + LONGEST;
                self.due = Some(self.due.map_or(longest, |due| due.min(longest)));
            }
            Some(quiet) if quiet <= now => self.quiet = Some(now + QUIET),
            Some(_) => return,
        }
        self.seen = hints;
    }

    /// Reads the packages, reports what changed and plans the next pass.
    fn pass(&mut self, host: &mut impl Host) {
        let start = host.now();
        (self.quiet, self.due) = (None, None);
        // However it ends, so that one that fails is not repeated at once.
        if start >= self.stale {
            self.stale = start + AGE;
        }
        self.seen = self.source.hints();
        let pass = self.list(host);
        if host.cancelled() {
            return;
        }
        let empty = pass.found.is_empty() && !pass.unnamed;
        self.populated |= !empty;
        let now = host.now();
        let hints = self.source.hints();
        // A change also explains a failure, so it comes first. Nothing read is used.
        if hints != self.seen || pass.unstable {
            self.seen = hints;
            self.overlaps = (self.overlaps + 1).min(16);
            if let Some(more) = self.overlaps.checked_sub(OVERLAPS) {
                self.standing.announce(true, LABELS, host);
                // Further hints change nothing until then.
                self.due = Some(now + backoff(more));
                self.quiet = self.due;
            } else {
                self.due = Some(now + LONGEST);
                self.quiet = Some(now + QUIET);
            }
            return;
        }
        self.overlaps = 0;
        if pass.end == End::Failed {
            self.standing.announce(true, LABELS, host);
            self.due = Some(now + backoff(self.retries));
            self.retries = (self.retries + 1).min(16);
            return;
        }
        let works = self.works();
        // An account that had packages is not believed to have none left.
        let vanished = empty && self.populated;
        if !pass.failed && !vanished {
            self.retries = 0;
        } else if self.retries < ROW_RETRIES {
            self.due = Some(now + backoff(self.retries));
            self.retries += 1;
        }
        let gap = !works || pass.unnamed || pass.unread || vanished || pass.end == End::Limit;
        let kept = pass.end == End::Complete && !vanished && self.apply(pass, works, host);
        if kept && works {
            self.stale = start + AGE;
        }
        if !host.cancelled() {
            self.standing.announce(gap || !kept, LABELS, host);
        }
    }

    /// Lists the packages. Ends early once cancelled.
    fn list(&self, host: &impl Host) -> Pass {
        let mut pass = Pass::default();
        let mut count = 0;
        let ended = self.source.list(|listed| {
            count += 1;
            if count > MAX_PACKAGES {
                pass.end = End::Limit;
            }
            if pass.end == End::Limit || host.cancelled() {
                return false;
            }
            pass.failed |= listed.full_name == Err(Unusable::Failed)
                || listed.details == Err(Unusable::Failed);
            match listed.full_name {
                Ok(name) => {
                    pass.unread |= listed.details.is_err();
                    pass.unstable |= pass.found.insert(name, listed.details.ok()).is_some();
                }
                Err(_) => pass.unnamed = true,
            }
            true
        });
        if !ended && pass.end == End::Complete {
            pass.end = End::Failed;
        }
        pass
    }

    /// Reports how a complete `pass` differs from what is known and keeps the result.
    /// Returns false, having done nothing, if that is too much to keep. `works` tells
    /// whether hints would have shown a change during the pass.
    fn apply(&mut self, pass: Pass, works: bool, host: &mut impl Host) -> bool {
        let mut found = pass.found;
        let Some(known) = &mut self.known else {
            // What is there at first was not just installed, so it has no rows.
            (self.hidden, self.nameless) = (pass.unnamed, pass.unnamed);
            let first = found.into_iter();
            let first = first.map(|(name, read)| (name, read.map_or(Kept::Unread, Kept::Read)));
            self.known = Some(first.collect());
            return true;
        };
        // Whether a known package that is not listed is really not there.
        let named = works && !pass.unnamed;
        // Removals wait until everything could be read.
        let certain = named && !pass.unread;
        let changes = compare(known, &found, named, certain, self.nameless);
        let removed = changes.iter().filter(|change| change.old.is_some()).count();
        let added = (changes.iter().filter_map(|change| change.new.as_ref()))
            .filter(|name| !known.contains_key(*name))
            .count();
        if known.len() + added - removed > MAX_PACKAGES {
            return false;
        }
        for (name, kept) in known.iter_mut() {
            // A full name stands for the same details, so nothing is compared. A new one
            // is among the changes.
            if !matches!(kept, Kept::New)
                && let Some(Some(read)) = found.get_mut(name).map(Option::take)
            {
                *kept = Kept::Read(read);
            }
        }
        for Change { old, new } in changes {
            if host.cancelled() {
                return true;
            }
            let before = old.as_ref().and_then(|name| known.remove(name));
            let after = (new.as_ref()).and_then(|name| found.remove(name)).flatten();
            let shown = match &before {
                Some(before) => !matches!(before, Kept::New),
                None => after.is_some() && !self.hidden,
            };
            if shown {
                let before = before.as_ref().and_then(Kept::details);
                host.row(&row(&old, &new, before, after.as_ref()));
            }
            if let Some(name) = new {
                let unread = if self.hidden { Kept::Unread } else { Kept::New };
                known.insert(name, after.map_or(unread, Kept::Read));
            }
        }
        // With the names of all, each is known by now or gone, even if it was not read.
        self.hidden &= !named;
        self.nameless = !named && (self.nameless || pass.unnamed);
        true
    }
}

/// The changes from `known` to `found` that are beyond doubt: removals only if the list
/// is `certain`, and replacements only if all of it is at least `named`. If a list before
/// it was `nameless`, there are none, but all that is new is then recorded.
fn compare(
    known: &Known,
    found: &Found,
    named: bool,
    certain: bool,
    nameless: bool,
) -> Vec<Change> {
    let mut groups: BTreeMap<&Group, Versions> = BTreeMap::new();
    // Known or listed, but in an unknown group.
    let (mut lost, mut unplaced) = (Vec::new(), Vec::new());
    for (name, kept) in known {
        let listed = found.get(name);
        // One that was never read may have been read now.
        let details = kept.details().or(listed.and_then(Option::as_ref));
        match (details, listed) {
            (Some(details), Some(_)) => groups.entry(&details.group).or_default().kept += 1,
            (Some(details), None) => {
                let versions = groups.entry(&details.group).or_default();
                versions.gone.push(name);
            }
            (None, Some(_)) => unplaced.push(name),
            (None, None) => lost.push(name),
        }
    }
    let new = || found.iter().filter(|(name, _)| !known.contains_key(*name));
    for (name, details) in new() {
        match details {
            Some(details) => groups.entry(&details.group).or_default().new += 1,
            None => unplaced.push(name),
        }
    }
    let gone: Vec<&String> = known
        .keys()
        .filter(|name| !found.contains_key(*name))
        .collect();

    let mut replaced: BTreeMap<&str, &str> = BTreeMap::new();
    let mut added = Vec::new();
    for (name, details) in found {
        let related = |names: &[&String]| names.iter().any(|other| same_family(name, other));
        match (known.get(name), details) {
            (None, _) if named && nameless => added.push(name),
            (None, Some(details)) => {
                let versions = &groups[&details.group];
                match versions.gone[..] {
                    [] => added.push(name),
                    // It may replace one of these, which only a later pass can tell.
                    _ if !named || related(&unplaced) => {}
                    // Only one version before and after. Others exist side by side, which
                    // cannot be ruled out for one that was never read and is gone.
                    [gone] if versions.kept == 0 && versions.new == 1 && !related(&lost) => {
                        replaced.insert(gone, name);
                    }
                    _ => added.push(name),
                }
            }
            // Left out in the same way if it may replace one of those that are gone, but
            // not if there is another version beside it.
            (None, None) => {
                let mut others = found.keys().filter(|other| *other != name);
                if !related(&gone) || others.any(|other| same_family(name, other)) {
                    added.push(name);
                }
            }
            (Some(Kept::New), Some(_)) => added.push(name),
            _ => {}
        }
    }
    gone.into_iter()
        .map(|old| (old, replaced.get(old.as_str())))
        .filter(|(_, new)| certain || new.is_some())
        .map(|(old, new)| (Some(old.clone()), new.map(|new| (*new).to_owned())))
        .chain(added.into_iter().map(|new| (None, Some(new.clone()))))
        .map(|(old, new)| Change { old, new })
        .collect()
}

/// Whether two full names, `Name_Version_Architecture_ResourceId_PublisherId`, are of
/// the same family, `Name_PublisherId`. True also if either has another form.
fn same_family(one: &str, other: &str) -> bool {
    fn family(full_name: &str) -> Option<(&str, &str)> {
        let mut parts = full_name.split('_');
        let ends = (parts.next()?, parts.nth(3)?);
        parts.next().is_none().then_some(ends)
    }
    match (family(one), family(other)) {
        (Some(one), Some(other)) => {
            one.0.eq_ignore_ascii_case(other.0) && one.1.eq_ignore_ascii_case(other.1)
        }
        _ => true,
    }
}

/// The line for a package, with what is known about it before and after.
fn row(
    old: &Option<String>,
    new: &Option<String>,
    before: Option<&Details>,
    after: Option<&Details>,
) -> String {
    let kind = match (old, new) {
        (None, _) => "added",
        (_, None) => "removed",
        _ => "changed",
    };
    let last = after.or(before);
    line(
        LABELS,
        kind,
        [
            old.as_deref().unwrap_or_default(),
            new.as_deref().unwrap_or_default(),
            last.map_or("", |details| &details.name),
            last.map_or("", |details| &details.publisher_id),
            before.map_or("", |details| &details.version),
            after.map_or("", |details| &details.version),
            "",
        ],
    )
}

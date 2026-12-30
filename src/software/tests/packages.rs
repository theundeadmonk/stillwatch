//! Packages through the same loop as the registry sources, which stay quiet here.

use super::*;
use crate::{
    packages::{Details, Group, Listed, Unusable},
    software::packages::Deployment,
};

/// What Windows would report.
#[derive(Default)]
struct Shelf {
    packages: Vec<Listed>,
    /// The list ends with an error.
    broken: bool,
    /// How many of the next lists a hint arrives during.
    busy: u32,
    /// The subscription fails during the next list.
    unsteady: bool,
    disabled: bool,
    /// Subscriptions are returned, but an error was already reported for them.
    stillborn: bool,
    hints: u64,
    /// Set by a hint or error, and reset by the wait that it ends.
    wake: bool,
    /// The newest subscription that an error was reported for.
    failed: u32,
    lists: u32,
    attempts: u32,
    /// Subscriptions that were not dropped yet.
    open: u32,
}

#[derive(Clone, Default)]
pub struct Store(Rc<RefCell<Shelf>>);

pub struct Subscription(u32, Store);

impl Drop for Subscription {
    fn drop(&mut self) {
        self.1.0.borrow_mut().open -= 1;
    }
}

impl Store {
    /// Changes the packages without a hint.
    fn quietly(&self, packages: &[Listed]) {
        self.0.borrow_mut().packages = packages.to_vec();
    }

    fn hint(&self) {
        let shelf = &mut *self.0.borrow_mut();
        shelf.hints += 1;
        shelf.wake = true;
    }

    fn set(&self, packages: &[Listed]) {
        self.quietly(packages);
        self.hint();
    }

    /// Reports an error for the subscription made last.
    fn fail(&self) {
        let shelf = &mut *self.0.borrow_mut();
        shelf.failed = shelf.attempts;
        shelf.wake = true;
    }
}

impl Deployment for Store {
    type Subscription = Subscription;

    fn subscribe(&self) -> Option<Subscription> {
        let shelf = &mut *self.0.borrow_mut();
        assert_eq!(shelf.open, 0, "two subscriptions at once");
        shelf.attempts += 1;
        if shelf.disabled {
            return None;
        }
        if shelf.stillborn {
            shelf.failed = shelf.attempts;
            shelf.wake = true;
        }
        shelf.open = 1;
        Some(Subscription(shelf.attempts, self.clone()))
    }

    fn failed(&self, subscription: &Subscription) -> bool {
        self.0.borrow().failed >= subscription.0
    }

    fn hints(&self) -> u64 {
        self.0.borrow().hints
    }

    fn list(&self, mut each: impl FnMut(Listed) -> bool) -> bool {
        let (packages, broken) = {
            let shelf = &mut *self.0.borrow_mut();
            shelf.lists += 1;
            if shelf.busy > 0 {
                shelf.busy -= 1;
                shelf.hints += 1;
                shelf.wake = true;
            }
            if std::mem::take(&mut shelf.unsteady) {
                shelf.failed = shelf.attempts;
                shelf.wake = true;
            }
            (shelf.packages.clone(), shelf.broken)
        };
        packages.into_iter().all(&mut each) && !broken
    }
}

/// A main x64 package of a name and version.
fn package(name: &str, version: &str) -> Listed {
    Listed {
        full_name: Ok(format!("{name}_{version}_x64__pub")),
        details: Ok(Details {
            group: Group {
                family_name: format!("{name}_pub").into(),
                flags: [false; 4],
                architecture: 9,
                resource_id: "".into(),
            },
            name: name.into(),
            publisher_id: "pub".into(),
            version: version.into(),
        }),
    }
}

/// The same with details that cannot be used.
fn unread(name: &str, version: &str, why: Unusable) -> Listed {
    Listed {
        details: Err(why),
        ..package(name, version)
    }
}

fn unnamed(why: Unusable) -> Listed {
    Listed {
        full_name: Err(why),
        details: Err(why),
    }
}

fn added(name: &str, version: &str) -> String {
    format!(
        "software\tadded\tcurrent\tpackage\t\t{name}_{version}_x64__pub\t{name}\tpub\t\t{version}\t"
    )
}

fn removed(name: &str, version: &str) -> String {
    format!(
        "software\tremoved\tcurrent\tpackage\t{name}_{version}_x64__pub\t\t{name}\tpub\t{version}\t\t"
    )
}

fn changed(name: &str, old: &str, new: &str) -> String {
    format!(
        "software\tchanged\tcurrent\tpackage\t{name}_{old}_x64__pub\t{name}_{new}_x64__pub\t\
         {name}\tpub\t{old}\t{new}\t"
    )
}

const READY: &str = "baseline ready (current/package)";
const INCOMPLETE: &str = "information incomplete (current/package)";
const RESTORED: &str = "information restored (current/package)";
const MINUTE: Duration = Duration::from_secs(60);
const QUARTER: Duration = Duration::from_secs(15 * 60);

/// When something happened, in milliseconds since the run began.
#[derive(Debug, Default, PartialEq, Eq)]
struct Log {
    lists: Vec<u128>,
    attempts: Vec<u128>,
}

type Event = (Duration, fn(&Store));

struct Shop {
    registry: Fake,
    inventory: Inventory<Fake>,
    store: Store,
    packages: Packages<Store>,
    desk: Desk,
}

impl Shop {
    /// With these packages, read once.
    fn new(packages: &[Listed]) -> Self {
        let mut shop = Self::unread(packages);
        shop.settle();
        assert_eq!((shop.rows(), shop.notices()), (vec![], vec![READY.into()]));
        shop
    }

    fn unread(packages: &[Listed]) -> Self {
        let trial = Trial::unread(Fake::new());
        let store = Store::default();
        store.quietly(packages);
        Self {
            registry: trial.fake,
            inventory: trial.inventory,
            packages: Packages::new(store.clone(), trial.desk.now),
            store,
            desk: trial.desk,
        }
    }

    /// Runs for `time` on the fake clock, with `events` at their times.
    fn play(&mut self, time: Duration, events: &[Event]) -> Log {
        let start = self.desk.now;
        let mut events = events.iter().peekable();
        let mut log = Log::default();
        for _ in 0..1000 {
            let count = || {
                let shelf = self.store.0.borrow();
                (shelf.lists, shelf.attempts)
            };
            let before = count();
            let mut next = Duration::ZERO;
            let wait = |signals: &[&Signal], hints: bool, timeout: Option<Duration>| {
                assert!(!signals.iter().any(|signal| self.registry.signaled(signal)));
                let shelf = &mut *self.store.0.borrow_mut();
                // Without hints to wait for, a hint cannot end the wait.
                if !(hints && std::mem::take(&mut shelf.wake)) {
                    next = timeout.expect("no time for the next check");
                }
                Ok(true)
            };
            let packages = Some(&mut self.packages);
            (self.inventory)
                .run(&self.registry, packages, &mut self.desk, wait)
                .unwrap();
            let after = count();
            let now = (self.desk.now - start).as_millis();
            log.lists.extend((before.0..after.0).map(|_| now));
            log.attempts.extend((before.1..after.1).map(|_| now));
            let mut until = self.desk.now + next;
            if let Some((at, event)) = events.peek()
                && start + *at <= until
            {
                until = start + *at;
                event(&self.store);
                events.next();
            }
            if until > start + time || self.desk.closed {
                self.desk.now = start + time;
                return log;
            }
            self.desk.now = until;
        }
        panic!("a busy loop");
    }

    fn run(&mut self, time: Duration) -> Log {
        self.play(time, &[])
    }

    /// Runs long enough for ordinary changes, but not for a retry.
    fn settle(&mut self) {
        self.run(Duration::from_millis(500));
    }

    fn set(&mut self, packages: &[Listed]) {
        self.store.set(packages);
        self.settle();
    }

    fn rows(&mut self) -> Vec<String> {
        std::mem::take(&mut self.desk.rows)
    }

    /// Only those for packages.
    fn notices(&mut self) -> Vec<String> {
        let mut notices = std::mem::take(&mut self.desk.notices);
        notices.retain(|notice| notice.ends_with("(current/package)"));
        notices
    }
}

#[test]
fn starts_silently_then_reports_each_change_once() {
    let mut shop = Shop::new(&[package("A", "1"), package("B", "1")]);
    shop.set(&[package("B", "2"), package("C", "1")]);
    assert_eq!(
        shop.rows(),
        [removed("A", "1"), changed("B", "1", "2"), added("C", "1")]
    );
    // Most hints are about nothing that is shown.
    shop.set(&[package("C", "1"), package("B", "2")]);
    assert_eq!((shop.rows(), shop.notices()), (vec![], vec![]));
    let mut odd = package("=A\t", "1");
    odd.full_name = Ok("=A\t\u{e9}".into());
    shop.set(&[package("C", "1"), package("B", "2"), odd]);
    let rows = shop.rows();
    assert_eq!(
        rows,
        ["software\tadded\tcurrent\tpackage\t\t\\u{3d}A\\t\\u{e9}\t\\u{3d}A\\t\tpub\t\t1\t"]
    );
    assert_eq!(rows[0].split('\t').count(), 11);
}

#[test]
fn hints_are_read_once_they_pause_or_after_two_seconds() {
    let ms = Duration::from_millis;
    let mut shop = Shop::new(&[package("A", "1")]);
    // Each pause is measured from when the hints before it were looked at.
    let log = shop.play(
        ms(5000),
        &[
            (ms(100), Store::hint),
            (ms(200), Store::hint),
            (ms(300), Store::hint),
        ],
    );
    assert_eq!(log.lists, [800]);
    let burst: Vec<Event> = (0..30).map(|i| (ms(100 * i), Store::hint as _)).collect();
    let log = shop.play(ms(10_000), &burst);
    assert_eq!(log.lists[0], 2000);
    assert!(log.lists.len() == 2 && log.lists[1] <= 4000, "{log:?}");
    assert_eq!(log.attempts, [] as [u128; 0]);
}

#[test]
fn a_change_without_a_hint_shows_after_a_quarter_of_an_hour() {
    let mut shop = Shop::new(&[package("A", "1")]);
    let registry = [M64, M32, USER].map(|at| shop.registry.lists(at));
    shop.store.quietly(&[package("A", "2")]);
    let log = shop.run(QUARTER - Duration::from_secs(1));
    assert_eq!(log, Log::default());
    // The subscription is replaced each time, in case Windows dropped it.
    let log = shop.run(QUARTER * 4);
    assert_eq!((log.lists.len(), &log.lists), (4, &log.attempts));
    assert!(
        log.lists
            .windows(2)
            .all(|pair| pair[1] - pair[0] == QUARTER.as_millis())
    );
    assert_eq!(shop.rows(), [changed("A", "1", "2")]);
    assert_eq!((shop.notices(), shop.store.0.borrow().open), (vec![], 1));
    // A hint also starts the time anew. The registry is never read without a change.
    shop.set(&[package("A", "2")]);
    assert_eq!(shop.run(QUARTER - Duration::from_secs(1)), Log::default());
    assert_eq!([M64, M32, USER].map(|at| shop.registry.lists(at)), registry);
    let store = shop.store.clone();
    drop(shop);
    assert_eq!(store.0.borrow().open, 0);
}

#[test]
fn only_a_single_replacement_is_a_change() {
    let mut shop = Shop::new(&[package("A", "1"), package("A", "2")]);
    // Versions side by side.
    shop.set(&[package("A", "2"), package("A", "3")]);
    assert_eq!(shop.rows(), [removed("A", "1"), added("A", "3")]);
    shop.set(&[package("A", "4")]);
    assert_eq!(
        shop.rows(),
        [removed("A", "2"), removed("A", "3"), added("A", "4")]
    );
    shop.set(&[package("A", "5"), package("A", "6")]);
    assert_eq!(
        shop.rows(),
        [removed("A", "4"), added("A", "5"), added("A", "6")]
    );
    // Nor is one of another kind a replacement.
    let changes: [fn(&mut Group); 4] = [
        |group| group.family_name = "B_pub".into(),
        |group| group.flags[2] = true,
        |group| group.architecture = 0,
        |group| group.resource_id = "r".into(),
    ];
    for change in changes {
        shop.set(&[package("A", "7")]);
        shop.rows();
        let mut other = package("A", "8");
        change(&mut other.details.as_mut().unwrap().group);
        shop.set(&[other]);
        assert_eq!(shop.rows(), [removed("A", "7"), added("A", "8")]);
    }
}

#[test]
fn a_malformed_package_holds_up_only_removals() {
    let bad = unread("Bad", "1", Unusable::Malformed);
    let mut shop = Shop::unread(&[bad.clone(), package("A", "1"), package("B", "1")]);
    shop.settle();
    assert_eq!(
        (shop.rows(), shop.notices()),
        (vec![], vec![INCOMPLETE.into()])
    );
    shop.set(&[bad.clone(), package("A", "2"), package("C", "1")]);
    assert_eq!(shop.rows(), [changed("A", "1", "2"), added("C", "1")]);
    // It is read again only as often as if all was well.
    let log = shop.run(QUARTER * 2);
    assert_eq!(log.lists.len(), 2);
    // Once it is usable, it is filled in silently and what is gone shows.
    shop.set(&[package("Bad", "1"), package("A", "2"), package("C", "1")]);
    assert_eq!(shop.rows(), [removed("B", "1")]);
    assert_eq!(shop.notices(), [READY]);
    // What is known is kept while it is malformed again.
    shop.set(&[bad.clone(), package("A", "2"), package("C", "1")]);
    shop.set(&[package("Bad", "2"), package("A", "2"), package("C", "1")]);
    assert_eq!(shop.rows(), [changed("Bad", "1", "2")]);
    assert_eq!(shop.notices(), [INCOMPLETE, RESTORED]);
}

#[test]
fn a_malformed_package_of_the_same_family_leaves_a_version_change_open() {
    let mut shop = Shop::new(&[package("A", "1")]);
    let bad = unread("A", "3", Unusable::Malformed);
    shop.set(&[package("A", "2"), bad]);
    assert_eq!(shop.rows(), NONE);
    // Neither had a row, so both are still new.
    shop.set(&[package("A", "2"), package("A", "3")]);
    assert_eq!(
        shop.rows(),
        [removed("A", "1"), added("A", "2"), added("A", "3")]
    );
    shop.set(&[package("A", "4"), unread("A", "5", Unusable::Malformed)]);
    shop.set(&[package("A", "2"), package("A", "3")]);
    assert_eq!(shop.rows(), NONE);
}

#[test]
fn a_package_without_a_name_at_first_is_never_reported_as_added() {
    let nameless = unnamed(Unusable::Malformed);
    let first = [nameless.clone(), nameless.clone(), package("A", "1")];
    let mut shop = Shop::unread(&first);
    shop.settle();
    assert_eq!(
        (shop.rows(), shop.notices()),
        (vec![], vec![INCOMPLETE.into()])
    );
    // One of them has a name now. Which one is new cannot be told, not even by their
    // number, as there may be another one without a name.
    shop.set(&[
        nameless.clone(),
        nameless.clone(),
        package("Old", "1"),
        package("A", "1"),
    ]);
    assert_eq!(shop.rows(), NONE);
    // The old version may be the one that has no name now.
    shop.set(&[nameless, package("Old", "1"), package("A", "2")]);
    assert_eq!(shop.rows(), NONE);
    let all = [
        package("Old", "1"),
        package("Older", "1"),
        package("A", "2"),
    ];
    shop.set(&all);
    // The new version may have been there at first too, without a name.
    assert_eq!(shop.rows(), [removed("A", "1")]);
    assert_eq!(shop.notices(), [READY]);
    // Now all are known, so the next ones are new.
    shop.set(&[&all[..2], &[package("A", "3"), package("New", "1")]].concat());
    assert_eq!(shop.rows(), [changed("A", "2", "3"), added("New", "1")]);
}

#[test]
fn names_alone_settle_which_packages_were_there_at_first() {
    let bad = |name, version| unread(name, version, Unusable::Malformed);
    let start = |others: &[Listed]| {
        let mut shop = Shop::unread(&[&[unnamed(Unusable::Malformed)], others].concat());
        shop.settle();
        assert_eq!(shop.notices(), [INCOMPLETE]);
        shop
    };
    // It has a name now, but still no details. Others are followed from then on.
    let mut shop = start(&[package("C", "1")]);
    shop.set(&[bad("A", "1"), package("C", "1")]);
    assert_eq!(shop.rows(), NONE);
    shop.set(&[bad("A", "1"), package("B", "1"), package("C", "2")]);
    assert_eq!(shop.rows(), [changed("C", "1", "2"), added("B", "1")]);
    assert_eq!(shop.notices(), NONE);
    // It is filled in without a row, also while another one is added.
    shop.set(&[
        package("A", "1"),
        package("B", "1"),
        package("C", "2"),
        package("D", "1"),
    ]);
    assert_eq!(shop.rows(), [added("D", "1")]);
    assert_eq!(shop.notices(), [READY]);

    // It may be another version of one that is gone by then, whether it is read or not.
    for first in [bad("A", "2"), package("A", "2")] {
        let mut shop = start(&[package("A", "1")]);
        shop.set(&[first, bad("X", "1")]);
        assert_eq!(shop.rows(), NONE);
        shop.set(&[package("A", "2"), bad("X", "1")]);
        assert_eq!(shop.rows(), NONE);
        shop.set(&[package("A", "2"), package("X", "1")]);
        assert_eq!(shop.rows(), [removed("A", "1")]);
        shop.set(&[package("A", "3"), package("X", "1")]);
        assert_eq!(shop.rows(), [changed("A", "2", "3")]);
    }

    // A name seen before all have one may also be that of the first one.
    let mut shop = start(&[]);
    shop.set(&[bad("A", "1"), unnamed(Unusable::Malformed)]);
    shop.set(&[bad("A", "1")]);
    shop.set(&[package("A", "1")]);
    assert_eq!(shop.rows(), NONE);

    // Without a subscription, the list may lack one of them.
    let mut shop = start(&[package("C", "1")]);
    shop.store.0.borrow_mut().disabled = true;
    shop.store.quietly(&[package("C", "1")]);
    shop.store.fail();
    shop.run(QUARTER);
    shop.store.0.borrow_mut().disabled = false;
    shop.store.quietly(&[package("A", "1"), package("C", "1")]);
    shop.run(MINUTE);
    assert_eq!((shop.rows(), shop.notices()), (vec![], vec![READY.into()]));
}

#[test]
fn a_list_of_packages_without_names_that_turned_empty_is_not_believed() {
    let nameless = unnamed(Unusable::Malformed);
    let mut shop = Shop::unread(&[nameless]);
    shop.settle();
    shop.set(&[]);
    assert_eq!(
        (shop.rows(), shop.notices()),
        (vec![], vec![INCOMPLETE.into()])
    );
    // It was there at first.
    shop.set(&[package("A", "1")]);
    shop.run(Duration::from_secs(1));
    assert_eq!((shop.rows(), shop.notices()), (vec![], vec![READY.into()]));
    shop.set(&[package("A", "1"), package("B", "1")]);
    assert_eq!(shop.rows(), [added("B", "1")]);

    // Nor is an empty list the first complete one if others were not.
    let mut shop = Shop::unread(&[package("A", "1")]);
    shop.store.0.borrow_mut().broken = true;
    shop.settle();
    shop.store.0.borrow_mut().broken = false;
    shop.store.quietly(&[]);
    shop.run(Duration::from_secs(1));
    shop.store.set(&[package("A", "1")]);
    shop.run(Duration::from_secs(2));
    assert_eq!(
        (shop.rows(), shop.notices()),
        (vec![], vec![INCOMPLETE.into(), READY.into()])
    );
}

#[test]
fn a_package_that_was_not_read_at_first_may_be_another_version() {
    let first = [
        package("A", "1"),
        unread("A", "2", Unusable::Malformed),
        package("B", "1"),
    ];
    let start = || {
        let mut shop = Shop::unread(&first);
        shop.settle();
        assert_eq!(shop.notices(), [INCOMPLETE]);
        shop
    };
    let split = [removed("A", "1"), changed("B", "1", "2"), added("A", "3")];
    // Once it is read, it was there beside the old version. Others are not affected.
    let mut shop = start();
    shop.set(&[package("A", "2"), package("A", "3"), package("B", "2")]);
    assert_eq!(shop.rows(), split);
    assert_eq!(shop.notices(), [READY]);

    // The same if something else cannot be read, though the removal then waits.
    let mut shop = start();
    let bad = unread("Bad", "1", Unusable::Malformed);
    let rest = [package("A", "2"), package("A", "3"), package("B", "2")];
    shop.set(&[&rest[..], &[bad]].concat());
    assert_eq!(shop.rows(), split[1..]);
    shop.set(&rest);
    assert_eq!(shop.rows(), split[..1]);

    // If it is gone, nobody knows.
    let mut shop = start();
    shop.set(&[package("A", "3"), package("B", "2")]);
    let unknown = "software\tremoved\tcurrent\tpackage\tA_2_x64__pub\t\t\t\t\t\t".to_owned();
    let [old, other, new] = split;
    assert_eq!(shop.rows(), [old, unknown, other, new]);
    assert_eq!(shop.notices(), [READY]);
}

#[test]
fn a_version_that_was_not_read_beside_another_does_not_replace_it() {
    let bad = |version| unread("A", version, Unusable::Malformed);
    // Also if it had no name then.
    for beside in [bad("2"), unnamed(Unusable::Malformed)] {
        let mut shop = Shop::new(&[package("A", "1"), package("B", "1")]);
        shop.set(&[package("A", "1"), package("B", "1"), beside.clone()]);
        assert_eq!(shop.rows(), NONE);
        shop.set(&[package("A", "2"), package("B", "1")]);
        assert_eq!(shop.rows(), [removed("A", "1"), added("A", "2")]);
        // Now it is known like any other.
        shop.set(&[package("A", "3"), package("B", "1")]);
        assert_eq!(shop.rows(), [changed("A", "2", "3")]);
    }

    // Nor if it is gone, which has no row as nothing was said about it.
    let mut shop = Shop::new(&[package("A", "1")]);
    shop.set(&[package("A", "1"), bad("2")]);
    shop.set(&[package("A", "3")]);
    assert_eq!(shop.rows(), [removed("A", "1"), added("A", "3")]);
    shop.set(&[package("A", "3"), bad("4")]);
    shop.set(&[package("A", "3")]);
    assert_eq!(shop.rows(), NONE);
    shop.set(&[package("A", "5")]);
    assert_eq!(shop.rows(), [changed("A", "3", "5")]);

    // Beside each other, each may be the one that replaced the old one.
    shop.set(&[bad("6"), bad("7")]);
    shop.set(&[package("A", "6")]);
    assert_eq!(shop.rows(), [removed("A", "5"), added("A", "6")]);
}

#[test]
fn a_new_version_that_is_read_late_still_replaces_the_only_other() {
    let mut shop = Shop::new(&[package("A", "1")]);
    // The old one was gone when it appeared.
    shop.set(&[unread("A", "2", Unusable::Malformed)]);
    assert_eq!(shop.rows(), NONE);
    shop.set(&[package("A", "2")]);
    assert_eq!(shop.rows(), [changed("A", "1", "2")]);
}

#[test]
fn new_packages_that_were_not_read_count_towards_the_limit_once() {
    let many = |range: std::ops::Range<u32>| range.map(|i| package(&format!("P{i}"), "1"));
    let bad = || unread("New", "1", Unusable::Malformed);
    let first: Vec<_> = many(0..MAX_KEYS - 1).collect();
    let mut shop = Shop::new(&first);
    shop.set(&[&first[..], &[bad()]].concat());
    // Kept with the one that is gone, there is no room for another.
    let moved: Vec<_> = many(1..MAX_KEYS).chain([bad()]).collect();
    shop.set(&moved);
    assert_eq!(shop.rows(), NONE);
    // Read, it takes no more room than before.
    shop.set(&[&first[..], &[package("New", "1")]].concat());
    assert_eq!(shop.rows(), [added("New", "1")]);
    assert_eq!(shop.notices(), [INCOMPLETE, RESTORED]);
}

#[test]
fn a_new_package_that_cannot_be_read_is_added_once_it_can_be() {
    let mut shop = Shop::new(&[package("A", "1")]);
    for new in [
        unnamed(Unusable::Malformed),
        unread("B", "1", Unusable::Malformed),
    ] {
        shop.set(&[package("A", "1"), new]);
        assert_eq!(shop.rows(), NONE);
    }
    shop.set(&[package("A", "1"), package("B", "1")]);
    assert_eq!(shop.rows(), [added("B", "1")]);
    assert_eq!(shop.notices(), [INCOMPLETE, RESTORED]);
}

#[test]
fn a_package_that_fails_to_be_read_is_retried_for_two_minutes() {
    let mut shop = Shop::new(&[package("A", "1")]);
    let failing = unread("B", "1", Unusable::Failed);
    shop.store.set(&[package("A", "1"), failing]);
    let seconds = |log: Log| log.lists.iter().map(|ms| ms / 1000).collect::<Vec<_>>();
    // After 1, 2, 4, 8, 16, 32 and 60 seconds, then a quarter of an hour.
    let log = shop.run(MINUTE * 35);
    assert_eq!(seconds(log), [0, 1, 3, 7, 15, 31, 63, 123, 1023, 1923]);
    // A hint still counts.
    shop.store.set(&[package("A", "1"), package("B", "1")]);
    shop.run(Duration::from_secs(1));
    assert_eq!(shop.rows(), [added("B", "1")]);
    assert_eq!(shop.notices(), [INCOMPLETE, RESTORED]);
}

#[test]
fn a_list_that_ends_early_is_discarded_and_retried() {
    let mut shop = Shop::unread(&[package("A", "1")]);
    shop.store.0.borrow_mut().broken = true;
    let log = shop.run(Duration::from_secs(300));
    let seconds: Vec<_> = log.lists.iter().map(|ms| ms / 1000).collect();
    assert_eq!(seconds, [0, 1, 3, 7, 15, 31, 63, 123, 183, 243]);
    assert_eq!(
        (shop.rows(), shop.notices()),
        (vec![], vec![INCOMPLETE.into()])
    );
    shop.store.0.borrow_mut().broken = false;
    shop.run(MINUTE);
    assert_eq!((shop.rows(), shop.notices()), (vec![], vec![READY.into()]));
    shop.store.0.borrow_mut().broken = true;
    shop.set(&[package("B", "1")]);
    assert_eq!(
        (shop.rows(), shop.notices()),
        (vec![], vec![INCOMPLETE.into()])
    );
    // The failure is not shown again and does not count as a look at the packages.
    shop.store.0.borrow_mut().broken = false;
    shop.run(Duration::from_secs(1));
    assert_eq!(shop.rows(), [removed("A", "1"), added("B", "1")]);
    assert_eq!(shop.notices(), [RESTORED]);
}

#[test]
fn an_overlapped_list_is_discarded_and_backs_off_after_three() {
    let mut shop = Shop::unread(&[package("A", "1")]);
    shop.store.0.borrow_mut().busy = 1;
    shop.run(Duration::from_millis(100));
    assert_eq!(shop.notices(), NONE);
    // There at first too, as no list was complete yet.
    shop.store.quietly(&[package("A", "1"), package("B", "1")]);
    shop.settle();
    assert_eq!((shop.rows(), shop.notices()), (vec![], vec![READY.into()]));

    shop.store.0.borrow_mut().busy = u32::MAX;
    shop.store.set(&[package("A", "2"), package("C", "1")]);
    // Hints do not speed this up, however many there are.
    let hints: Vec<Event> = (0..100)
        .map(|i| (Duration::from_millis(1100 + 50 * i), Store::hint as _))
        .collect();
    let log = shop.play(Duration::from_secs(12), &hints);
    assert_eq!(log.lists, [350, 700, 1050, 2050, 4050, 8050]);
    assert_eq!(
        (shop.rows(), shop.notices()),
        (vec![], vec![INCOMPLETE.into()])
    );
    shop.store.0.borrow_mut().busy = 0;
    shop.run(Duration::from_secs(10));
    assert_eq!(
        shop.rows(),
        [changed("A", "1", "2"), removed("B", "1"), added("C", "1")]
    );
    assert_eq!(shop.notices(), [RESTORED]);
}

#[test]
fn a_package_that_is_listed_twice_makes_a_list_unstable() {
    let mut shop = Shop::new(&[package("A", "1")]);
    shop.set(&[package("B", "1"), package("B", "1")]);
    assert_eq!(shop.rows(), NONE);
    shop.store.quietly(&[package("B", "1")]);
    shop.settle();
    assert_eq!(shop.rows(), [removed("A", "1"), added("B", "1")]);
}

#[test]
fn a_disabled_log_is_retried_without_reading_the_packages() {
    let mut shop = Shop::unread(&[package("A", "1"), package("B", "1")]);
    shop.store.0.borrow_mut().disabled = true;
    let log = shop.run(QUARTER - Duration::from_secs(1));
    assert_eq!(log.lists, [0]);
    let seconds: Vec<_> = log.attempts.iter().map(|ms| ms / 1000).collect();
    assert_eq!(seconds[..10], [0, 1, 3, 7, 15, 31, 63, 123, 183, 243]);
    assert_eq!(seconds.len(), 7 + 13);
    assert_eq!(
        (shop.rows(), shop.notices()),
        (vec![], vec![INCOMPLETE.into()])
    );
    // Hints of an earlier subscription do not count either.
    shop.store.hint();
    assert_eq!(shop.run(Duration::from_millis(900)).lists, [] as [u128; 0]);
    // The packages are still read now and then. What is gone could be about to be
    // replaced, and no hint would tell.
    shop.store.quietly(&[package("A", "2"), package("C", "1")]);
    assert_eq!(shop.run(QUARTER / 2).lists.len(), 1);
    assert_eq!(shop.rows(), [added("C", "1")]);
    // They are read as soon as hints are back.
    shop.store.0.borrow_mut().disabled = false;
    let log = shop.run(MINUTE);
    assert_eq!((log.lists.len(), &log.lists), (1, &log.attempts));
    assert_eq!(shop.rows(), [changed("A", "1", "2"), removed("B", "1")]);
    assert_eq!(shop.notices(), [READY]);
    let log = shop.run(QUARTER - MINUTE);
    assert_eq!(log, Log::default());
}

#[test]
fn a_log_that_was_disabled_meanwhile_is_noticed_with_the_next_check() {
    let mut shop = Shop::new(&[package("A", "1")]);
    shop.store.0.borrow_mut().disabled = true;
    shop.run(QUARTER);
    assert_eq!(shop.notices(), [INCOMPLETE]);
    assert_eq!(shop.store.0.borrow().open, 0);
    shop.store.0.borrow_mut().disabled = false;
    shop.run(Duration::from_secs(2));
    assert_eq!(
        (shop.rows(), shop.notices()),
        (vec![], vec![RESTORED.into()])
    );
}

#[test]
fn a_failed_subscription_is_replaced_and_the_packages_read_again() {
    let mut shop = Shop::new(&[package("A", "1")]);
    shop.run(MINUTE);
    shop.store.quietly(&[package("A", "2")]);
    shop.store.fail();
    let log = shop.run(Duration::from_secs(10));
    assert_eq!((log.lists, log.attempts), (vec![1000], vec![1000]));
    assert_eq!(shop.rows(), [changed("A", "1", "2")]);
    assert_eq!(shop.notices(), [INCOMPLETE, RESTORED]);
    // One that fails again and again slows down, but the packages are read at once after
    // each one that works.
    let delays = [2, 4, 8, 16, 32, 60, 60];
    for (at, delay) in delays.into_iter().enumerate() {
        shop.store.quietly(&[package("A", &at.to_string())]);
        shop.store.fail();
        let log = shop.run(Duration::from_secs(delay));
        assert_eq!(log.lists, [u128::from(delay) * 1000]);
        assert_eq!(log.lists, log.attempts);
        assert_eq!(shop.rows().len(), 1);
        assert_eq!(shop.notices(), [INCOMPLETE, RESTORED]);
    }
    // Once one lasts, it starts over.
    shop.run(MINUTE);
    shop.store.fail();
    assert_eq!(shop.run(MINUTE).lists, [1000]);
}

/// Something that makes a list unusable.
type Trouble = fn(&mut Shelf);

const TROUBLES: [Trouble; 4] = [
    |shelf| shelf.broken = true,
    |shelf| shelf.busy = u32::MAX,
    |shelf| shelf.packages.clear(),
    |shelf| {
        let many = (0..=MAX_KEYS).map(|i| package(&format!("P{i}"), "1"));
        shelf.packages = many.collect();
    },
];

#[test]
fn an_unusable_list_does_not_put_off_the_next_check() {
    let quarter = QUARTER.as_millis();
    for trouble in TROUBLES {
        for lost in [false, true] {
            // Read completely when it began.
            let mut shop = Shop::unread(&[package("A", "1")]);
            shop.run(MINUTE * 14);
            trouble(&mut shop.store.0.borrow_mut());
            shop.store.0.borrow_mut().unsteady = lost;
            shop.store.hint();
            shop.run(Duration::from_millis(350));
            assert_eq!(shop.store.0.borrow().lists, 2);
            shop.store.0.borrow_mut().disabled = true;
            shop.store.fail();
            // It is still made 15 minutes after the first list, and the next one after
            // that although this one is of no use either.
            let log = shop.run(MINUTE * 32);
            let past = (MINUTE * 14).as_millis() + 350;
            let lists: Vec<_> = log.lists.iter().map(|ms| ms + past).collect();
            assert_eq!(lists, [quarter, quarter * 2, quarter * 3]);
            assert_eq!(shop.rows(), NONE);
            assert_eq!(shop.notices(), [READY, INCOMPLETE]);
        }
    }
}

#[test]
fn an_unusable_check_is_repeated_only_at_its_own_pace() {
    // How often the packages are read in the minute from when a check is due.
    for (trouble, lists) in TROUBLES.into_iter().zip([6, 8, 6, 1]) {
        let mut shop = Shop::unread(&[package("A", "1")]);
        shop.run(MINUTE * 14);
        trouble(&mut shop.store.0.borrow_mut());
        let log = shop.run(MINUTE * 2);
        assert_eq!(log.lists[0], MINUTE.as_millis());
        assert_eq!(log.attempts, [MINUTE.as_millis()]);
        assert_eq!(log.lists.len(), lists);
        // The next one is due as usual, with a new subscription.
        let log = shop.run(MINUTE * 14);
        assert_eq!(log.attempts, [(MINUTE * 14).as_millis()]);
        assert_eq!(log.lists.last(), log.attempts.last());
        assert_eq!(shop.rows(), NONE);
        assert_eq!(shop.notices(), [READY, INCOMPLETE]);
    }
}

#[test]
fn without_a_subscription_nothing_speeds_up_the_next_list() {
    let states: [fn(&mut Shelf); 2] = [
        |shelf| shelf.disabled = true,
        |shelf| {
            shelf.stillborn = true;
        },
    ];
    let troubles: [fn(&mut Shelf); 5] = [
        |_| {},
        |shelf| shelf.broken = true,
        |shelf| shelf.busy = u32::MAX,
        |shelf| shelf.packages.push(unread("B", "1", Unusable::Failed)),
        |shelf| shelf.packages.push(package("A", "1")),
    ];
    for (state, trouble) in states
        .iter()
        .flat_map(|state| troubles.iter().map(move |trouble| (state, trouble)))
    {
        let mut shop = Shop::unread(&[package("A", "1")]);
        state(&mut shop.store.0.borrow_mut());
        trouble(&mut shop.store.0.borrow_mut());
        let count = shop.store.0.borrow().packages.len();
        let log = shop.run(QUARTER * 2 + MINUTE / 2);
        let quarter = QUARTER.as_millis();
        assert_eq!(log.lists, [0, quarter, quarter * 2]);
        let seconds: Vec<_> = log.attempts.iter().map(|ms| ms / 1000).collect();
        assert_eq!(seconds[..8], [0, 1, 3, 7, 15, 31, 63, 123]);
        assert!(seconds[7..].windows(2).all(|pair| pair[1] - pair[0] == 60));
        assert_eq!(
            (shop.rows(), shop.notices()),
            (vec![], vec![INCOMPLETE.into()])
        );
        assert_eq!(shop.store.0.borrow().open, 0);
        // Once all is well again, the packages are read with the first subscription.
        {
            let shelf = &mut *shop.store.0.borrow_mut();
            (shelf.disabled, shelf.stillborn, shelf.broken) = (false, false, false);
            shelf.busy = 0;
            shelf.packages = vec![package("A", "1"), package("B", "1")];
            shelf.packages.truncate(count);
        }
        let log = shop.run(MINUTE);
        assert_eq!((log.lists.len(), &log.lists), (1, &log.attempts));
        assert_eq!((shop.rows(), shop.notices()), (vec![], vec![READY.into()]));
    }
}

#[test]
fn a_lost_subscription_cancels_the_lists_that_were_planned() {
    let ms = Duration::from_millis;
    let losses: [(Trouble, Duration); 4] = [
        // After a hint, a failed list, an overlapped one, and three of them.
        (|_| {}, ms(100)),
        (|shelf| shelf.broken = true, ms(500)),
        (|shelf| shelf.busy = u32::MAX, ms(400)),
        (|shelf| shelf.busy = u32::MAX, ms(1200)),
    ];
    for (trouble, time) in losses {
        let mut shop = Shop::new(&[package("A", "1")]);
        trouble(&mut shop.store.0.borrow_mut());
        shop.store.set(&[package("A", "2")]);
        shop.run(time);
        shop.store.0.borrow_mut().disabled = true;
        shop.store.fail();
        // Also hints that are delivered late do not count.
        let log = shop.play(MINUTE * 14, &[(MINUTE, Store::hint)]);
        assert_eq!(log.lists, [] as [u128; 0]);
        assert!(log.attempts.len() > 15);
        assert_eq!(
            (shop.rows(), shop.notices()),
            (vec![], vec![INCOMPLETE.into()])
        );
        // Neither does the old time for the next list once hints are back.
        {
            let shelf = &mut *shop.store.0.borrow_mut();
            (shelf.disabled, shelf.broken, shelf.busy) = (false, false, 0);
        }
        let log = shop.run(MINUTE * 10);
        assert_eq!((log.lists.len(), &log.lists), (1, &log.attempts));
        assert_eq!(shop.rows(), [changed("A", "1", "2")]);
        assert_eq!(shop.notices(), [RESTORED]);
    }
}

#[test]
fn a_late_error_of_an_earlier_subscription_does_not_count() {
    let mut shop = Shop::new(&[package("A", "1")]);
    shop.store.fail();
    shop.run(Duration::from_secs(2));
    assert_eq!(shop.notices(), [INCOMPLETE, RESTORED]);
    {
        let shelf = &mut *shop.store.0.borrow_mut();
        assert_eq!((shelf.failed, shelf.attempts), (1, 2));
        shelf.wake = true;
    }
    assert_eq!(shop.run(MINUTE), Log::default());
    shop.set(&[package("A", "2")]);
    assert_eq!(shop.rows(), [changed("A", "1", "2")]);
    assert_eq!(shop.notices(), NONE);
}

#[test]
fn a_subscription_that_fails_during_a_list_leaves_removals_open() {
    let mut shop = Shop::new(&[package("A", "1"), package("B", "1")]);
    shop.store.0.borrow_mut().unsteady = true;
    shop.set(&[package("B", "2"), package("C", "1")]);
    assert_eq!(shop.rows(), [added("C", "1")]);
    assert_eq!(shop.notices(), [INCOMPLETE]);
    shop.run(Duration::from_secs(1));
    assert_eq!(shop.rows(), [removed("A", "1"), changed("B", "1", "2")]);
    assert_eq!(shop.notices(), [RESTORED]);
}

#[test]
fn a_list_that_turned_empty_is_not_believed() {
    let mut shop = Shop::new(&[package("A", "1")]);
    shop.store.set(&[]);
    let log = shop.run(QUARTER);
    // Retried like a failure, but not for long. The last one is the ordinary check.
    assert_eq!(log.lists.len(), 9);
    assert_eq!(
        (shop.rows(), shop.notices()),
        (vec![], vec![INCOMPLETE.into()])
    );
    shop.store.set(&[package("A", "1"), package("B", "1")]);
    shop.run(Duration::from_secs(1));
    assert_eq!(
        (shop.rows(), shop.notices()),
        (vec![added("B", "1")], vec![RESTORED.into()])
    );
    // An account that has none yet is.
    let mut shop = Shop::new(&[]);
    shop.set(&[package("A", "1")]);
    assert_eq!(shop.rows(), [added("A", "1")]);
}

#[test]
fn more_packages_than_can_be_kept_change_nothing() {
    let many = |range: std::ops::Range<u32>| -> Vec<Listed> {
        range.map(|i| package(&format!("P{i}"), "1")).collect()
    };
    let mut shop = Shop::new(&many(0..MAX_KEYS));
    shop.set(&many(1..MAX_KEYS + 2));
    assert_eq!(
        (shop.rows(), shop.notices()),
        (vec![], vec![INCOMPLETE.into()])
    );
    assert_eq!(shop.run(QUARTER).lists.len(), 1);
    // What is kept without being listed counts too.
    let bad = unread("P1", "1", Unusable::Malformed);
    shop.set(&[vec![bad], many(2..MAX_KEYS + 1)].concat());
    assert_eq!(shop.rows(), NONE);
    shop.set(&many(1..MAX_KEYS + 1));
    assert_eq!(
        shop.rows(),
        [removed("P0", "1"), added(&format!("P{MAX_KEYS}"), "1")]
    );
    assert_eq!(shop.notices(), [RESTORED]);
}

#[test]
fn closed_output_ends_the_run_at_once() {
    let mut shop = Shop::new(&[]);
    shop.desk.room = 1;
    // The fake also refuses any row after that.
    shop.set(&[package("A", "1"), package("B", "1"), package("C", "1")]);
    assert_eq!(shop.rows(), [added("A", "1")]);
    let lists = shop.store.0.borrow().lists;
    shop.store.hint();
    shop.run(QUARTER);
    assert_eq!(shop.store.0.borrow().lists, lists);
}

/// Subscribes to real events and reads the real packages, but changes and prints nothing.
#[test]
#[ignore = "reads the app packages of this account and subscribes to their events"]
fn the_real_packages_can_be_read_and_watched() {
    // The callback test uses the same statics if both run in one process.
    let _statics = hints::tests::STATICS.lock();
    let mut desk = Trial::unread(Fake::new()).desk;
    let mut packages = Packages::new(Deployments::new(), desk.now);
    packages.turn(&mut desk);
    assert!(desk.rows.is_empty());
    // An event during the list would only delay this.
    assert_eq!(desk.notices, [READY]);
}

//! Handing the outcomes of inspections to one other thread, within a bound.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`. The
//! monitor still inspects and prints as usual, and its observer does nothing.
//! What takes the files here is a supplied sink. Only the one in `sqlite_store`
//! stores anything, and that in a temporary database.
//!
//! The reporting thread copies each `Outcome` it is lent and never waits for the
//! sink. The inspector suppresses a file it tracks while that is unchanged, so it
//! is told of an inspected file refused for lack of room. A later sighting of the
//! same version reads the file again if there is room by then, and offers what
//! that sighting showed. Nothing refused is kept or replayed.
//!
//! A failed inspection leaves the inspector's record as it was, so a file that
//! can be read again may look unchanged and be suppressed, with the failure as
//! the last thing the sink was told. The worker therefore remembers the route and
//! exact path of each failure, queued or refused for lack of room, and asks for
//! the file again until an inspection by that route and path is queued. One by
//! another route or in another case does not count. At most `PENDING` are
//! remembered, and further ones are refused rather than queued.
//!
//! A failure is queued with its one reason, which is not remembered here. If the
//! file is found unchanged when asked for again, but then cannot be inspected,
//! that is a silent repeat. So the reason the sink was last told may differ from
//! that of a later failure.
//!
//! Files left uncached by a full inventory are offered at every sighting anyway.
//! Another sighting may never come, so one refusal marks the whole session as
//! having a gap, apart from the queue and for good, and no later success clears
//! it. An offer that is queued is only pending, and this worker never makes it
//! again if the sink then fails. Neither it nor the absence of a gap says that
//! anything was stored, or that every process start was seen or inspected.
//!
//! What a failed worker had queued, or is offered after it ended, is lost, and
//! the inspector still suppresses those files while they are unchanged. A new
//! worker made `recovering` may take over on the same reporting thread. It knows
//! nothing of the old one, so it asks for every unchanged file that is seen while
//! there is room, until an inspection by that route and exact path, complete or
//! not, is queued to it. Nothing old is replayed, and a file that is not seen
//! again stays missing.
//!
//! The caller must have closed the old worker and had its answer before the new
//! one gets anything, which the types do not enforce. It must also keep that
//! answer: a clean end of the new worker does not repair the gap of the old one.
//!
//! To end in order, stop the reports, `close` the worker, then call `finish`
//! until it gives an answer. None of these waits for the sink, and nothing here
//! can interrupt one that is stuck. A caller that stops asking must treat the
//! outcome as uncertain, and may keep the `Draining` to ask again. Dropping a
//! `Worker` or a `Draining` instead detaches the thread, which loses the answer,
//! and what is still queued is lost if the process ends first, as it can when
//! its console is closed.

use crate::{
    Inspected, Observer, Outcome, Route,
    inspect::{FileFacts, Reason},
    pe::{FixedVersions, VersionEvidence},
};
use std::{
    collections::HashSet,
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc::{SyncSender, TryRecvError, TrySendError, sync_channel},
    },
    thread::{Builder, JoinHandle},
};

#[cfg(test)]
mod sqlite_store;

/// Most records waiting for the sink, besides the one it has.
const WAITING: usize = 256;
/// Most failures remembered until their file is inspected, over both routes.
const PENDING: usize = 256;
/// Most queued inspections a replacement remembers, over both routes.
const RECOVERED: usize = 10_000;
/// Longest path the inspector resolves, in UTF-16 units.
const PATH_UNITS: usize = 1024;
/// Longest architecture name, in ASCII bytes.
const ARCH_BYTES: usize = 7;
/// Longest cleaned name or version, in Unicode scalar values. The same limit as
/// `MAX_TEXT` in `pe`.
const TEXT_CHARS: usize = 256;

/// Whether `path` is one the inspector could have resolved.
fn valid_path(path: &str) -> bool {
    // The byte limit follows from the other. Checked first, it bounds the
    // counting.
    (1..=3 * PATH_UNITS).contains(&path.len()) && path.encode_utf16().count() <= PATH_UNITS
}

/// Whether `text` is a name or version the inspector could have cleaned.
fn valid_text(text: &str) -> bool {
    // The byte limit is checked first here too.
    (1..=4 * TEXT_CHARS).contains(&text.len()) && text.chars().count() <= TEXT_CHARS
}

/// An owned copy of one `Inspected`, each text in an allocation of its exact
/// length. Not `Debug`, as the text is untrusted.
struct Record {
    route: Route,
    path: Box<str>,
    facts: FileFacts,
    arch: Option<Box<str>>,
    incomplete: bool,
    product: Option<Box<str>>,
    company: Option<Box<str>>,
    file_version: Option<Box<str>>,
    product_version: Option<Box<str>>,
    fixed: Option<FixedVersions>,
}

impl Record {
    /// Copies `seen`, or nothing if any part breaks the inspector's limits.
    fn copy(seen: &Inspected<'_>) -> Option<Self> {
        let arch = seen
            .arch
            .is_none_or(|arch| (1..=ARCH_BYTES).contains(&arch.len()) && arch.is_ascii());
        let texts = [
            seen.product,
            seen.company,
            seen.file_version,
            seen.product_version,
        ]
        .into_iter()
        .flatten()
        .all(|text| !seen.incomplete && valid_text(text));
        // Any numbers are valid, but only of a complete inspection.
        let fixed = !seen.incomplete || seen.fixed.is_none();
        (valid_path(seen.path) && arch && texts && fixed).then(|| Self {
            route: seen.route,
            path: seen.path.into(),
            facts: *seen.facts,
            arch: seen.arch.map(Into::into),
            incomplete: seen.incomplete,
            product: seen.product.map(Into::into),
            company: seen.company.map(Into::into),
            file_version: seen.file_version.map(Into::into),
            product_version: seen.product_version.map(Into::into),
            fixed: seen.fixed,
        })
    }

    fn view(&self) -> Inspected<'_> {
        Inspected {
            route: self.route,
            path: &self.path,
            facts: &self.facts,
            arch: self.arch.as_deref(),
            incomplete: self.incomplete,
            product: self.product.as_deref(),
            company: self.company.as_deref(),
            file_version: self.file_version.as_deref(),
            product_version: self.product_version.as_deref(),
            fixed: self.fixed,
        }
    }
}

/// An owned copy of one `Outcome`.
enum Item {
    Inspected(Record),
    Failed {
        route: Route,
        path: Box<str>,
        reason: Reason,
    },
}

impl Item {
    fn view(&self) -> Outcome<'_> {
        match self {
            Self::Inspected(record) => Outcome::Inspected(record.view()),
            Self::Failed {
                route,
                path,
                reason,
            } => Outcome::Failed {
                route: *route,
                path,
                reason: *reason,
            },
        }
    }
}

/// What became of one offer. All but `Queued` leave a gap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    /// Waiting for the sink, which may still fail before or at this record.
    Queued,
    /// Outside the inspector's limits, and not copied.
    Invalid,
    Full,
    /// A failure that would be one more than are remembered. Not queued, even if
    /// there was room, as nothing would ask for the file again.
    Untracked,
    /// The worker has ended.
    Disconnected,
}

/// The only way to offer outcomes to one worker thread.
pub struct Worker {
    sender: SyncSender<Item>,
    /// Records queued so far, and those the thread has taken since. Both wrap.
    queued: usize,
    taken: Arc<AtomicUsize>,
    /// The exact paths whose last inspection by a route failed and was offered,
    /// with none queued since. Indexed by route, and `PENDING` at most together.
    pending: [HashSet<Box<str>>; 2],
    /// Only in a replacement: the exact paths of which an inspection by a route
    /// was queued here. Indexed by route, and `RECOVERED` at most together.
    recovered: Option<[HashSet<Box<str>>; 2]>,
    draining: Draining,
}

impl Worker {
    /// Starts a thread that lends `sink` one record at a time, in the order
    /// queued, and sleeps in between. The first failure or panic of `sink` ends
    /// it: records still queued are dropped and nothing is tried again.
    ///
    /// If this fails there is no delivery, and monitoring must go on without.
    pub fn start(
        mut sink: impl FnMut(Outcome<'_>) -> Result<(), ()> + Send + 'static,
    ) -> io::Result<Self> {
        Self::run(move |items| {
            for item in items {
                sink(item.view())?;
            }
            Ok(())
        })
    }

    /// Starts a thread that calls `work` once with all records, in the order
    /// queued, so that it can keep something of its own from one to the next.
    /// The iterator sleeps until there is a record and ends with the offers.
    ///
    /// Any end of `work` ends the thread, and records still queued are dropped,
    /// even all of them if it fails before it takes one. It only counts as clean
    /// if `work` succeeds after it took every record and the offers have ended.
    fn run(
        work: impl FnOnce(&mut dyn Iterator<Item = Item>) -> Result<(), ()> + Send + 'static,
    ) -> io::Result<Self> {
        let (sender, records) = sync_channel::<Item>(WAITING);
        let taken = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&taken);
        let thread = Builder::new().spawn(move || {
            // The place of a record is free before `work` has it.
            let mut items = records.iter().inspect(|_| {
                count.fetch_add(1, Ordering::Release);
            });
            work(&mut items)?;
            // Empty means that more could still be offered.
            match records.try_recv() {
                Err(TryRecvError::Disconnected) => Ok(()),
                Ok(_) | Err(TryRecvError::Empty) => Err(()),
            }
        })?;
        Ok(Self {
            sender,
            queued: 0,
            taken,
            pending: Default::default(),
            recovered: None,
            draining: Draining { thread, gap: false },
        })
    }

    /// Makes this new worker the replacement of one that has finished: `retry`
    /// also asks for each file of which no inspection was queued here yet.
    pub fn recovering(mut self) -> Self {
        self.recovered = Some(Default::default());
        self
    }

    /// Whether the queue seems to have room and the worker has not ended. Only a
    /// hint: it may miss room that was just made, and `offer` decides.
    pub fn has_room(&self) -> bool {
        let waiting = self.queued.wrapping_sub(self.taken.load(Ordering::Acquire));
        waiting < WAITING && !self.draining.thread.is_finished()
    }

    /// Copies `seen` into the queue if it is valid and there is room. Never
    /// waits for room, retries, does I/O or reports anything but the result.
    pub fn offer(&mut self, seen: &Inspected<'_>) -> Offer {
        let offer = match Record::copy(seen) {
            None => Offer::Invalid,
            Some(record) => self.send(Item::Inspected(record)),
        };
        if offer == Offer::Queued {
            self.pending[seen.route as usize].remove(seen.path);
            self.note_recovered(seen.route, seen.path);
        }
        self.draining.gap |= offer != Offer::Queued;
        offer
    }

    /// Like `offer`, but for a file at `path` that could not be inspected for
    /// `reason`. If it is queued or there was no room, `retry` asks for the file
    /// from then on.
    pub fn offer_failed(&mut self, route: Route, path: &str, reason: Reason) -> Offer {
        // Checked first, this bounds the hashing.
        if !valid_path(path) {
            self.draining.gap = true;
            return Offer::Invalid;
        }
        let known = self.pending[route as usize].contains(path);
        let offer = if !known && self.pending.iter().map(HashSet::len).sum::<usize>() >= PENDING {
            Offer::Untracked
        } else {
            let path = path.into();
            self.send(Item::Failed {
                route,
                path,
                reason,
            })
        };
        if !known && matches!(offer, Offer::Queued | Offer::Full) {
            self.pending[route as usize].insert(path.into());
        }
        self.draining.gap |= offer != Offer::Queued;
        offer
    }

    /// Ends the wait of a replacement for `path`, whose inspection was queued.
    fn note_recovered(&mut self, route: Route, path: &str) {
        if let Some(recovered) = &mut self.recovered
            && !recovered[route as usize].contains(path)
        {
            // Forgetting only makes files due again, which costs a read each.
            if recovered.iter().map(HashSet::len).sum::<usize>() >= RECOVERED {
                *recovered = Default::default();
            }
            recovered[route as usize].insert(path.into());
        }
    }

    fn send(&mut self, item: Item) -> Offer {
        match self.sender.try_send(item) {
            Ok(()) => {
                self.queued = self.queued.wrapping_add(1);
                Offer::Queued
            }
            Err(TrySendError::Full(_)) => Offer::Full,
            Err(TrySendError::Disconnected(_)) => Offer::Disconnected,
        }
    }

    /// Whether an offer was refused or the worker has ended, which it never
    /// should while this exists. False promises nothing about queued records.
    pub fn lost(&self) -> bool {
        self.draining.gap || self.draining.thread.is_finished()
    }

    /// Ends the offers and lets the worker finish what is queued, without
    /// waiting for it.
    pub fn close(self) -> Draining {
        drop(self.sender);
        self.draining
    }
}

/// All of a session's reports must go to the same worker, or from some point on
/// to a `recovering` one once the last has finished.
impl Observer for Worker {
    fn retry(&self, route: Route, path: &str, missed: bool) -> bool {
        // A path that cannot be queued would stay due for good.
        let unrecovered = |recovered: &[HashSet<Box<str>>; 2]| {
            valid_path(path) && !recovered[route as usize].contains(path)
        };
        self.has_room()
            && (missed
                || self.pending[route as usize].contains(path)
                || self.recovered.as_ref().is_some_and(unrecovered))
    }

    /// Takes only the bounded texts, and none of the evidence for them.
    fn observe(&mut self, outcome: Outcome<'_>, _: Option<&VersionEvidence>) -> bool {
        let offer = match outcome {
            Outcome::Inspected(seen) => self.offer(&seen),
            Outcome::Failed {
                route,
                path,
                reason,
            } => self.offer_failed(route, path, reason),
        };
        offer == Offer::Full
    }
}

/// A worker that gets no more records but may not have ended.
#[must_use = "dropping this detaches the worker and loses its outcome"]
pub struct Draining {
    thread: JoinHandle<Result<(), ()>>,
    gap: bool,
}

impl Draining {
    /// Gives itself back while the worker runs. Once it has ended, returns
    /// whether every offer was queued and the sink reported success for each.
    pub fn finish(self) -> Result<bool, Self> {
        if !self.thread.is_finished() {
            return Err(self);
        }
        // Waits at most for the thread's own exit. A panic counts as a failure,
        // and what it carried is not looked at.
        let drained = matches!(self.thread.join(), Ok(Ok(())));
        Ok(drained && !self.gap)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::delivery::worker::tests::{PATIENCE, bounded, wait};
    use std::{
        panic::resume_unwind,
        sync::mpsc::{Receiver, Sender, channel},
        thread::yield_now,
        time::Instant,
    };

    const FACTS: FileFacts = FileFacts {
        size: u64::MAX,
        created: 1 << 63,
        modified: 0,
        file: None,
    };

    const ZERO: FixedVersions = FixedVersions {
        file: [0; 4],
        product: [0; 4],
    };

    /// The reason of every failure here, as none of these tests depends on it.
    const REASON: Reason = Reason::NotFound;

    /// A valid inspection of `path` without anything optional.
    pub fn bare(path: &str) -> Inspected<'_> {
        Inspected {
            route: Route::Live,
            path,
            facts: &FACTS,
            arch: None,
            incomplete: false,
            product: None,
            company: None,
            file_version: None,
            product_version: None,
            fixed: None,
        }
    }

    /// Every field of `seen`, escaped, so that only equal ones look the same.
    pub fn snapshot(seen: &Inspected<'_>) -> String {
        format!("{seen:?}")
    }

    /// A worker whose sink shows each record, waits for a release and then ends
    /// as `end` does. Dropping the gate, as a failing test does, releases all.
    pub fn gated(
        end: impl Fn() -> Result<(), ()> + Send + 'static,
    ) -> (Worker, Sender<()>, Receiver<String>) {
        let (gate, held) = channel();
        let (show, sunk) = channel();
        let worker = Worker::start(move |seen| {
            let shown = match &seen {
                Outcome::Inspected(seen) => snapshot(seen),
                Outcome::Failed { .. } => format!("{seen:?}"),
            };
            show.send(shown).unwrap();
            wait(&held);
            end()
        });
        (worker.unwrap(), gate, sunk)
    }

    /// The next thing the sink showed.
    pub fn next<T>(sunk: &Receiver<T>) -> T {
        sunk.recv_timeout(PATIENCE).unwrap()
    }

    /// Waits until `done` holds.
    pub fn until(done: impl Fn() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < PATIENCE, "nothing came");
            yield_now();
        }
    }

    /// Joins a worker that nothing holds, and returns whether it ended clean.
    pub fn reap(draining: Draining) -> bool {
        until(|| draining.thread.is_finished());
        draining.finish().ok().unwrap()
    }

    #[test]
    fn every_field_arrives_unchanged_and_a_full_drain_is_clean() {
        bounded(|| {
            // Mixed case and pairs of surrogates, up to the last unit.
            let pairs = format!(r"C:\Aab{}", "\u{1f600}".repeat(509));
            assert_eq!(pairs.encode_utf16().count(), 1024);
            // The most bytes a path and any other text can have.
            let wide = "\u{20ac}".repeat(1024);
            let text = "\u{1f600}".repeat(256);
            let high = FileFacts {
                size: 0,
                created: 1,
                modified: u64::MAX,
                file: Some((1 << 63, [0xff; 16])),
            };
            let zero = FileFacts {
                file: Some((0, [0; 16])),
                ..FACTS
            };
            let items = [
                Inspected {
                    route: Route::Startup,
                    facts: &high,
                    arch: Some("ARM64EC"),
                    product: Some(&text),
                    company: Some("Contoso"),
                    file_version: Some(&text),
                    product_version: Some("1.2 (b)"),
                    fixed: Some(FixedVersions {
                        file: [32769, 2, 3, 65535],
                        product: [65534, 32768, 32767, 0],
                    }),
                    ..bare(&pairs)
                },
                bare("c"),
                Inspected {
                    facts: &zero,
                    arch: Some("x64"),
                    incomplete: true,
                    ..bare(&wide)
                },
                Inspected {
                    company: Some(&text),
                    product_version: Some(&text),
                    ..bare("C:\\A.exe")
                },
                Inspected {
                    product: Some("Contoso Tool"),
                    file_version: Some("1"),
                    fixed: Some(ZERO),
                    ..bare("C:\\a.EXE")
                },
            ];
            let (mut worker, gate, sunk) = gated(|| Ok(()));
            for item in &items {
                assert_eq!(worker.offer(item), Offer::Queued);
            }
            assert!(!worker.lost());
            // Being late does not make the outcome any less clean.
            let pending = worker.close().finish().expect_err("held");
            drop(gate);
            assert!(reap(pending));
            assert!(sunk.iter().eq(items.iter().map(snapshot)));

            // Without any offer there is nothing to lose.
            let (worker, _gate, sunk) = gated(|| Ok(()));
            assert!(!worker.lost());
            assert!(reap(worker.close()));
            assert_eq!(sunk.iter().count(), 0);
        });
    }

    #[test]
    fn anything_beyond_the_inspectors_limits_is_refused() {
        bounded(|| {
            let (mut worker, gate, sunk) = gated(|| Ok(()));
            drop(gate);
            let good = bare("C:\\a.exe");
            assert_eq!(worker.offer(&good), Offer::Queued);
            assert!(!worker.lost());

            let mut refuse = |bad: Inspected<'_>| {
                assert_eq!(worker.offer(&bad), Offer::Invalid, "{bad:?}");
            };
            // Too many units, in one byte each, in pairs, and in too many bytes.
            let long = [
                "a".repeat(1025),
                "\u{1f600}".repeat(513),
                "\u{20ac}".repeat(1025),
            ];
            for path in ["", &long[0], &long[1], &long[2]] {
                refuse(bare(path));
            }
            for arch in ["", "ARM64EC8", "\u{e9}"] {
                refuse(Inspected {
                    arch: Some(arch),
                    ..good
                });
            }
            // Too many characters, within the byte limit and beyond it.
            let long = ["1".repeat(257), "\u{1f600}".repeat(257)];
            for (text, incomplete) in [
                ("", false),
                (&long[0], false),
                (&long[1], false),
                ("1", true),
            ] {
                let (good, text) = (Inspected { incomplete, ..good }, Some(text));
                refuse(Inspected {
                    product: text,
                    ..good
                });
                refuse(Inspected {
                    company: text,
                    ..good
                });
                refuse(Inspected {
                    file_version: text,
                    ..good
                });
                refuse(Inspected {
                    product_version: text,
                    ..good
                });
            }
            // Even zeros are a claim that an incomplete inspection cannot make.
            refuse(Inspected {
                incomplete: true,
                fixed: Some(ZERO),
                ..good
            });

            // The paths are no better for a failure, which is not remembered.
            for path in ["", &"a".repeat(1025)] {
                assert_eq!(
                    worker.offer_failed(Route::Live, path, REASON),
                    Offer::Invalid
                );
                assert!(!worker.retry(Route::Live, path, false));
            }

            // Nothing was offered after them, and the sink took all it got.
            assert!(worker.lost());
            assert!(!reap(worker.close()));
            assert!(sunk.iter().eq([snapshot(&good)]));
        });
    }

    #[test]
    fn a_stuck_sink_costs_only_the_offers_beyond_the_bound() {
        bounded(|| {
            let (mut worker, gate, sunk) = gated(|| Ok(()));
            let path = |number: usize| format!(r"C:\{number}.exe");
            let offer = |worker: &mut Worker, number| worker.offer(&bare(&path(number)));
            assert_eq!(offer(&mut worker, 0), Offer::Queued);
            // The sink has the first, so the queue is empty.
            let first = next(&sunk);
            for number in 1..=256 {
                assert!(worker.has_room());
                assert_eq!(offer(&mut worker, number), Offer::Queued);
            }
            assert!(!worker.lost() && !worker.has_room());
            assert_eq!(offer(&mut worker, 257), Offer::Full);
            assert!(worker.lost());

            // Room is used again, but does not undo the loss.
            gate.send(()).unwrap();
            let second = next(&sunk);
            assert!(worker.has_room());
            assert_eq!(offer(&mut worker, 258), Offer::Queued);
            assert!(worker.lost() && !worker.has_room());
            // Nothing follows this refusal.
            assert_eq!(offer(&mut worker, 259), Offer::Full);

            // A caller that asks three times and gives up knows nothing yet.
            let mut draining = worker.close();
            for _check in 0..3 {
                draining = draining.finish().expect_err("held");
            }
            drop(gate);
            assert!(!reap(draining));
            let queued = (0..=256).chain([258]);
            let queued = queued.map(|number| snapshot(&bare(&path(number))));
            assert!([first, second].into_iter().chain(sunk).eq(queued));
        });
    }

    #[test]
    fn a_failure_beyond_those_remembered_is_refused_without_using_room() {
        bounded(|| {
            let (mut worker, gate, sunk) = gated(|| Ok(()));
            // As many failures as are remembered, over both routes.
            let paths: Vec<_> = (0..=128).map(|n| format!(r"C:\{n}.exe")).collect();
            for path in &paths[..128] {
                for route in [Route::Startup, Route::Live] {
                    assert_eq!(worker.offer_failed(route, path, REASON), Offer::Queued);
                }
            }
            // The sink has the first, which leaves one place.
            next(&sunk);
            assert!(worker.has_room() && !worker.lost());
            assert_eq!(
                worker.offer_failed(Route::Live, &paths[128], REASON),
                Offer::Untracked
            );
            assert!(worker.has_room() && worker.lost());
            assert!(!worker.retry(Route::Live, &paths[128], false));

            // One that is remembered still gets that place, and stays so without.
            assert!(worker.retry(Route::Live, &paths[0], false));
            assert_eq!(
                worker.offer_failed(Route::Live, &paths[0], REASON),
                Offer::Queued
            );
            assert!(!worker.retry(Route::Live, &paths[0], false));
            assert_eq!(
                worker.offer_failed(Route::Live, &paths[0], REASON),
                Offer::Full
            );

            // Its inspection makes way for the other, by that route only.
            gate.send(()).unwrap();
            next(&sunk);
            assert_eq!(worker.offer(&bare(&paths[0])), Offer::Queued);
            assert_eq!(
                worker.offer_failed(Route::Live, &paths[128], REASON),
                Offer::Full
            );
            drop(gate);
            until(|| worker.has_room());
            assert!(worker.retry(Route::Startup, &paths[0], false));
            assert!(!worker.retry(Route::Live, &paths[0], false));
            assert!(worker.retry(Route::Live, &paths[128], false));
            assert!(!reap(worker.close()));
            // The other 254 failures, the repeated one and the inspection.
            assert_eq!(sunk.iter().count(), 256);
        });
    }

    #[test]
    fn a_replacement_that_remembers_too_many_files_only_asks_for_them_again() {
        bounded(|| {
            let (worker, gate, _sunk) = gated(|| Ok(()));
            drop(gate);
            let mut worker = worker.recovering();
            let (old, last, new) = (r"C:\old.exe", r"C:\last.exe", r"C:\new.exe");
            // Over both routes, one less than are remembered.
            let [startup, live] = worker.recovered.as_mut().unwrap();
            startup.insert(old.into());
            live.extend((2..RECOVERED).map(|n| format!(r"C:\{n}.exe").into()));

            // The last to fit, and again, which takes no other place.
            for _ in 0..2 {
                assert_eq!(worker.offer(&bare(last)), Offer::Queued);
                assert!(!worker.retry(Route::Startup, old, false));
                assert!(!worker.retry(Route::Live, last, false));
            }
            assert!(worker.retry(Route::Live, new, false));
            assert_eq!(worker.offer(&bare(new)), Offer::Queued);
            assert!(!worker.retry(Route::Live, new, false));
            assert!(worker.retry(Route::Startup, old, false));
            assert!(worker.retry(Route::Live, last, false));
            assert!(reap(worker.close()));
        });
    }

    #[test]
    fn a_failed_or_panicked_sink_gets_nothing_more_and_is_never_clean() {
        bounded(|| {
            let ends: [fn() -> Result<(), ()>; 2] = [|| Err(()), || resume_unwind(Box::new(()))];
            for end in ends {
                for noticed in [false, true] {
                    let (mut worker, gate, sunk) = gated(end);
                    let item = bare("C:\\a.exe");
                    for _ in 0..3 {
                        assert_eq!(worker.offer(&item), Offer::Queued);
                    }
                    next(&sunk);
                    assert!(!worker.lost());
                    let draining = if noticed {
                        drop(gate);
                        // Seen without another offer, which then fails too.
                        until(|| worker.lost());
                        assert!(!worker.has_room());
                        assert_eq!(worker.offer(&item), Offer::Disconnected);
                        let failed = worker.offer_failed(item.route, item.path, REASON);
                        assert_eq!(failed, Offer::Disconnected);
                        assert!(worker.pending.iter().all(HashSet::is_empty));
                        worker.close()
                    } else {
                        // Every offer was queued, so only the end tells.
                        let draining = worker.close();
                        drop(gate);
                        draining
                    };
                    assert!(!reap(draining));
                    assert_eq!(sunk.iter().count(), 0);
                }
            }
        });
    }
}

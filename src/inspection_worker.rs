//! Handing copies of inspected files to one other thread, within a bound.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]` and
//! the monitor still observes nothing. What takes the files here is a supplied
//! sink that stores nothing.
//!
//! The reporting thread copies each `Inspected` it is lent and never waits for
//! the sink. An offer that is refused is gone: the inspector already remembers
//! the file and will not offer it again unchanged. So one refusal marks the
//! whole session as having a gap, apart from the queue and for good, and no
//! later success clears it. An offer that is queued is only pending. Neither it
//! nor the absence of a gap says that anything was stored, or that every
//! process start was seen or inspected.
//!
//! To end in order, stop the reports, `close` the worker, then call `finish`
//! until it gives an answer. None of these waits for the sink, and nothing here
//! can interrupt one that is stuck. A caller that stops asking must treat the
//! outcome as uncertain, and may keep the `Draining` to ask again. Dropping a
//! `Worker` or a `Draining` instead detaches the thread, which loses the answer,
//! and what is still queued is lost if the process ends first, as it can when
//! its console is closed.

use crate::{Inspected, Route, inspect::FileFacts};
use std::{
    io,
    sync::mpsc::{SyncSender, TrySendError, sync_channel},
    thread::{Builder, JoinHandle},
};

/// Most records waiting for the sink, besides the one it has.
const WAITING: usize = 256;
/// Longest path the inspector resolves, in UTF-16 units.
const PATH_UNITS: usize = 1024;
/// Longest architecture name, in ASCII bytes.
const ARCH_BYTES: usize = 7;
/// Longest cleaned version, in Unicode scalar values.
const VERSION_CHARS: usize = 256;

/// An owned copy of one `Inspected`, each text in an allocation of its exact
/// length. Not `Debug`, as the text is untrusted.
struct Record {
    route: Route,
    path: Box<str>,
    facts: FileFacts,
    arch: Option<Box<str>>,
    incomplete: bool,
    file_version: Option<Box<str>>,
    product_version: Option<Box<str>>,
}

impl Record {
    /// Copies `seen`, or nothing if any part breaks the inspector's limits.
    fn copy(seen: &Inspected<'_>) -> Option<Self> {
        // The byte limits follow from the others. Checked first, they bound
        // the counting.
        let path = (1..=3 * PATH_UNITS).contains(&seen.path.len())
            && seen.path.encode_utf16().count() <= PATH_UNITS;
        let arch = seen
            .arch
            .is_none_or(|arch| (1..=ARCH_BYTES).contains(&arch.len()) && arch.is_ascii());
        let versions = [seen.file_version, seen.product_version]
            .into_iter()
            .flatten()
            .all(|version| {
                !seen.incomplete
                    && (1..=4 * VERSION_CHARS).contains(&version.len())
                    && version.chars().count() <= VERSION_CHARS
            });
        (path && arch && versions).then(|| Self {
            route: seen.route,
            path: seen.path.into(),
            facts: *seen.facts,
            arch: seen.arch.map(Into::into),
            incomplete: seen.incomplete,
            file_version: seen.file_version.map(Into::into),
            product_version: seen.product_version.map(Into::into),
        })
    }

    fn view(&self) -> Inspected<'_> {
        Inspected {
            route: self.route,
            path: &self.path,
            facts: &self.facts,
            arch: self.arch.as_deref(),
            incomplete: self.incomplete,
            file_version: self.file_version.as_deref(),
            product_version: self.product_version.as_deref(),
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
    /// The worker has ended.
    Disconnected,
}

/// The only way to offer files to one worker thread.
pub struct Worker {
    sender: SyncSender<Record>,
    draining: Draining,
}

impl Worker {
    /// Starts a thread that lends `sink` one record at a time, in the order
    /// queued, and sleeps in between. The first failure or panic of `sink` ends
    /// it: records still queued are dropped and nothing is tried again.
    ///
    /// If this fails there is no delivery, and monitoring must go on without.
    pub fn start(
        mut sink: impl FnMut(Inspected<'_>) -> Result<(), ()> + Send + 'static,
    ) -> io::Result<Self> {
        let (sender, records) = sync_channel::<Record>(WAITING);
        let thread = Builder::new()
            .spawn(move || records.iter().try_for_each(|record| sink(record.view())))?;
        Ok(Self {
            sender,
            draining: Draining { thread, gap: false },
        })
    }

    /// Copies `seen` into the queue if it is valid and there is room. Never
    /// waits for room, retries, does I/O or reports anything but the result.
    pub fn offer(&mut self, seen: &Inspected<'_>) -> Offer {
        let offer = match Record::copy(seen) {
            None => Offer::Invalid,
            Some(record) => match self.sender.try_send(record) {
                Ok(()) => Offer::Queued,
                Err(TrySendError::Full(_)) => Offer::Full,
                Err(TrySendError::Disconnected(_)) => Offer::Disconnected,
            },
        };
        self.draining.gap |= offer != Offer::Queued;
        offer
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

    /// A valid inspection of `path` without anything optional.
    pub fn bare(path: &str) -> Inspected<'_> {
        Inspected {
            route: Route::Live,
            path,
            facts: &FACTS,
            arch: None,
            incomplete: false,
            file_version: None,
            product_version: None,
        }
    }

    /// Every field of `seen`, escaped, so that only equal ones look the same.
    pub fn shown(seen: &Inspected<'_>) -> String {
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
            show.send(shown(&seen)).unwrap();
            wait(&held);
            end()
        });
        (worker.unwrap(), gate, sunk)
    }

    /// The next record the sink was given.
    pub fn next(sunk: &Receiver<String>) -> String {
        sunk.recv_timeout(PATIENCE).unwrap()
    }

    /// Repeats `step` until it gives something.
    fn until<T>(mut step: impl FnMut() -> Option<T>) -> T {
        let start = Instant::now();
        loop {
            if let Some(done) = step() {
                return done;
            }
            assert!(start.elapsed() < PATIENCE, "nothing came");
            yield_now();
        }
    }

    /// Joins a worker that nothing holds, and returns whether it ended clean.
    pub fn reap(draining: Draining) -> bool {
        let mut left = Some(draining);
        until(|| match left.take()?.finish() {
            Ok(clean) => Some(clean),
            Err(pending) => {
                left = Some(pending);
                None
            }
        })
    }

    #[test]
    fn every_field_arrives_unchanged_and_a_full_drain_is_clean() {
        bounded(|| {
            // Mixed case and pairs of surrogates, up to the last unit.
            let pairs = format!(r"C:\Aab{}", "\u{1f600}".repeat(509));
            assert_eq!(pairs.encode_utf16().count(), 1024);
            // The most bytes a path and a version can have.
            let wide = "\u{20ac}".repeat(1024);
            let version = "\u{1f600}".repeat(256);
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
                    file_version: Some(&version),
                    product_version: Some("1.2 (b)"),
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
                    product_version: Some(&version),
                    ..bare("C:\\A.exe")
                },
                Inspected {
                    file_version: Some("1"),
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
            assert!(sunk.iter().eq(items.iter().map(shown)));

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
            for (version, incomplete) in [
                ("", false),
                (&long[0], false),
                (&long[1], false),
                ("1", true),
            ] {
                refuse(Inspected {
                    incomplete,
                    file_version: Some(version),
                    ..good
                });
                refuse(Inspected {
                    incomplete,
                    product_version: Some(version),
                    ..good
                });
            }

            // Nothing was offered after them, and the sink took all it got.
            assert!(worker.lost());
            assert!(!reap(worker.close()));
            assert!(sunk.iter().eq([shown(&good)]));
        });
    }

    #[test]
    fn a_stuck_sink_costs_only_the_offers_beyond_the_bound() {
        bounded(|| {
            let (mut worker, gate, sunk) = gated(|| Ok(()));
            let mut queued = Vec::new();
            // Every other record lacks what the one before it had.
            let mut offer = |worker: &mut Worker, number: usize| {
                let path = format!(r"C:\{number}.exe");
                let version = number.is_multiple_of(2).then_some(path.as_str());
                let item = Inspected {
                    arch: version.and(Some("x64")),
                    file_version: version,
                    product_version: version,
                    ..bare(&path)
                };
                let offer = worker.offer(&item);
                if offer == Offer::Queued {
                    queued.push(shown(&item));
                }
                offer
            };
            assert_eq!(offer(&mut worker, 0), Offer::Queued);
            // The sink has the first, so the queue is empty.
            let first = next(&sunk);
            for number in 1..=256 {
                assert_eq!(offer(&mut worker, number), Offer::Queued);
            }
            assert!(!worker.lost());
            assert_eq!(offer(&mut worker, 257), Offer::Full);
            assert!(worker.lost());

            // Room is used again, but does not undo the loss.
            gate.send(()).unwrap();
            let second = next(&sunk);
            assert_eq!(offer(&mut worker, 258), Offer::Queued);
            assert!(worker.lost());
            // Nothing follows this refusal.
            assert_eq!(offer(&mut worker, 259), Offer::Full);

            // A caller that asks three times and gives up knows nothing yet.
            let mut draining = worker.close();
            for _check in 0..3 {
                draining = draining.finish().expect_err("held");
            }
            drop(gate);
            assert!(!reap(draining));
            assert_eq!(queued.len(), 258);
            assert!([first, second].into_iter().chain(sunk).eq(queued));
        });
    }

    #[test]
    fn a_failed_or_panicked_sink_gets_nothing_more_and_is_never_clean() {
        bounded(|| {
            let fails: fn() -> Result<(), ()> = || Err(());
            let panics: fn() -> Result<(), ()> = || resume_unwind(Box::new(()));
            for end in [fails, panics] {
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
                        until(|| worker.lost().then_some(()));
                        assert_eq!(worker.offer(&item), Offer::Disconnected);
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

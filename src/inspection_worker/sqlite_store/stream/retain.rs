//! A worker that keeps what it accepted while its writer is replaced.
//!
//! It sends each row in the format of `stream` and waits for the `HANDLED` before
//! it takes the next one. So at most one row is in doubt, and the worker's bounded
//! queue still holds the others. If the connection fails before that reply, the
//! row is sent again, first of all, to the next writer that the caller supplies.
//! There is no other copy, and everything is lost with the process.
//!
//! The row may have been saved already, as only the reply may be missing. Saving
//! it again then uses up one more save order, but adds no entry and claims no newer
//! look at the file, as only one row per key is kept and nothing else was saved in
//! between. This holds for nothing that counts or appends.
//!
//! A `CAPACITY` settles that its row was skipped, even if nothing follows it. Such
//! a row is never sent again, and another writer is only asked for once there is
//! a later row. The gap stays, whatever is saved after it.
//!
//! This only saves. It never sends an end, so each attempt stays pending, and the
//! next one that begins has the mark that something earlier may be missing, which
//! nothing clears. Not even a clean end of the worker says that anything is stored
//! or complete, only that each row got its reply. No row saved here ever counts as
//! rechecked. New checks need an ordinary attempt, begun only once this worker and
//! its last writer are closed and reaped.
//!
//! The caller must see to all of this, as nothing here can check it:
//!
//! - Each writer runs `save` for an attempt of its own, on two streams used for
//!   nothing else. The attempt of a replacement is begun with a known gap.
//! - All of them use the same scope and the same database, whose history is trusted
//!   and unbroken. Nothing else writes to it from the first writer to the last.
//! - A replacement is supplied only once the writer before it is known to have
//!   exited and let go of the database and its streams.
//! - The number of replacements is bounded. A row that no writer survives is sent
//!   to each of them, and holds up all others until there is none left.
//! - The supplier gives up if a replacement would not be safe, and when the caller
//!   shuts down, as the worker cannot end while it waits there.
//!
//! `replace_once` makes a supplier that waits for as long as the caller cannot say
//! yet that the first writer is gone, and that keeps to the last two of these.
//!
//! A writer that is stuck but keeps its streams open holds up the worker for as
//! long as that lasts. Being slow is no reason to replace it, and nothing here
//! notices it. A writer that is gone is noticed only with the next row. A reply too
//! many is taken for one to the next row, or never read after the last one, so the
//! writers must be trusted.

use super::{super::super::Worker, CAPACITY, HANDLED, Message, Row, UNSENT, encode, send};
use std::{
    io::{self, PipeReader, PipeWriter, Read},
    sync::{Arc, Condvar, Mutex},
};

/// The worker's ends of the two streams of one writer: records, then replies.
pub type Ends = (PipeWriter, PipeReader);

/// One connected writer.
struct Peer {
    ends: Ends,
    /// Whether it sent its only `CAPACITY`.
    warned: bool,
}

/// What became of one row and of the writer it was sent to.
enum Fate {
    /// It was saved or skipped, and the writer can take the next one.
    Handled(Peer),
    /// It was skipped, and then the writer was gone.
    Skipped,
    /// It may have been saved or not, and the writer is gone.
    Lost,
}

impl Peer {
    fn new(ends: Ends) -> Self {
        Self {
            ends,
            warned: false,
        }
    }

    /// Sends `record` and waits for its reply. Both streams are closed once this
    /// returns, unless it gives them back. Fails if a reply is not valid.
    fn hand(mut self, record: &[u8]) -> Result<Fate, ()> {
        let (records, replies) = &mut self.ends;
        if send(records, record).is_err() {
            return Ok(Fate::Lost);
        }
        let mut skipped = false;
        loop {
            let mut reply = [0];
            if replies.read_exact(&mut reply).is_err() {
                return Ok(if skipped { Fate::Skipped } else { Fate::Lost });
            }
            match reply[0] {
                HANDLED => return Ok(Fate::Handled(self)),
                CAPACITY if !self.warned => {
                    self.warned = true;
                    skipped = true;
                }
                _ => return Err(()),
            }
        }
    }
}

/// Starts a worker that sends what it is offered to the writer behind `first`, and
/// calls `replace` for another one whenever a row needs it. The streams to the old
/// one are closed by then. Only the worker waits for that, so offers go on within
/// the bound of the queue.
///
/// The worker ends clean only if each row got its reply and none was known to be
/// skipped. It fails at once, and drops what is queued, if there is no replacement
/// or a row or reply is not valid. None of that is tried again.
pub fn retain(
    first: Ends,
    mut replace: impl FnMut() -> Option<Ends> + Send + 'static,
) -> io::Result<Worker> {
    Worker::run(move |items| {
        let mut connected = Some(Peer::new(first));
        let mut gap = false;
        for item in items {
            let record = encode(&Message::Row(Row::new(UNSENT, &item.view())))?;
            loop {
                let peer = match connected.take() {
                    Some(peer) => peer,
                    None => Peer::new(replace().ok_or(())?),
                };
                match peer.hand(&record)? {
                    Fate::Handled(peer) => {
                        gap |= peer.warned;
                        connected = Some(peer);
                        break;
                    }
                    Fate::Skipped => {
                        gap = true;
                        break;
                    }
                    Fate::Lost => {}
                }
            }
        }
        (!gap).then_some(()).ok_or(())
    })
}

/// What a `Controller` has said so far.
#[derive(PartialEq, Eq)]
enum Stage {
    Waiting,
    Permitted,
    Over,
}

/// Never locked while anything is started or dropped. A poisoned lock counts as
/// `Over`.
struct Gate {
    stage: Mutex<Stage>,
    /// Wakes the only supplier.
    changed: Condvar,
}

impl Gate {
    /// Sets `stage` and wakes the supplier, even if the lock is poisoned.
    fn set(&self, stage: Stage) {
        if let Ok(mut current) = self.stage.lock() {
            *current = stage;
        }
        self.changed.notify_one();
    }

    /// Sleeps while nothing is decided. Gives whether there is a permission that
    /// still holds.
    fn permitted(&self) -> bool {
        let Ok(stage) = self.stage.lock() else {
            return false;
        };
        self.changed
            .wait_while(stage, |stage| *stage == Stage::Waiting)
            .is_ok_and(|stage| *stage == Stage::Permitted)
    }
}

/// Decides whether the one writer it was made for may be replaced.
///
/// Dropping it is the shutdown, and the only one. That never waits for a start.
/// It ends the wait of the supplier and takes back a permission, so it must be
/// kept until the replacement is connected. It cannot stop a start that is
/// already running, but then the streams that this gives are closed unused. A
/// replacement that is connected already is no longer affected.
///
/// Without a permission the worker waits, and keeps its rows, until this is
/// dropped. So drop it too once it is clear that there never can be one.
#[must_use = "dropping this forbids the replacement"]
pub struct Controller(Arc<Gate>);

impl Controller {
    /// Permits the replacement, whether or not it was asked for yet. More calls
    /// change nothing.
    ///
    /// By this the caller vouches for all of the following, for good. Nothing here
    /// checks any of it, and no delay, timeout, broken stream or failed query
    /// shows it:
    ///
    /// - Exactly the writer that this was made for has exited, in a way that the
    ///   caller accepts, and any service it ran as says that it stopped.
    /// - Each call to stop it has returned, and there will be no other one, as that
    ///   could hit the replacement.
    /// - Its own ends of the streams are closed. Those of the worker are by the
    ///   time it asks for a replacement.
    /// - The caller still is the only owner of the database.
    pub fn permit(&self) {
        // Nothing but the drop ends it, so this cannot undo that.
        self.0.set(Stage::Permitted);
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        self.0.set(Stage::Over);
    }
}

/// Makes a supplier for `retain` that replaces its first writer at most once, and
/// what permits that. Both are only for that one writer.
///
/// When asked for a writer, the supplier waits for the permission and then calls
/// `start`, on the thread of the worker. It never calls it again, even if that
/// failed, and refuses any other writer at once.
///
/// `start` must check that the caller still is the only owner, and that this is
/// the same scope and the same database, whose history is trusted. It must begin
/// the attempt with a known gap, and give two new streams used for nothing else.
/// If any of this fails, it must reap what it started and give `None`.
///
/// It must also end by itself or be released by the caller, as nothing here can
/// interrupt it. The caller must reap the new writer in any case, even if its
/// streams were closed unused, and nothing here tells whether they were.
pub fn replace_once(
    start: impl FnOnce() -> Option<Ends> + Send + 'static,
) -> (Controller, impl FnMut() -> Option<Ends> + Send + 'static) {
    let gate = Arc::new(Gate {
        stage: Mutex::new(Stage::Waiting),
        changed: Condvar::new(),
    });
    let controller = Controller(Arc::clone(&gate));
    let mut start = Some(start);
    let supply = move || {
        let start = start.take()?;
        if !gate.permitted() {
            return None;
        }
        let ends = start()?;
        // The shutdown may have come since. Otherwise it comes too late.
        gate.permitted().then_some(ends)
    };
    (controller, supply)
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            super::{
                Limits, SURE, Saved, Snapshot, Store, alone, failed, is_busy,
                session::{self, Attempt, Cause, Refusal, Saver, Status, Versions},
            },
            FINISHED, next_frame, save,
        },
        *,
    };
    use crate::{
        Inspected, Route,
        delivery::worker::tests::{bounded, wait},
        inspect::Reason,
        inspection_worker::{
            Offer,
            tests::{bare, next, reap, until},
        },
    };
    use std::{
        collections::VecDeque,
        ffi::{CStr, CString},
        io::{Write, pipe},
        iter,
        panic::resume_unwind,
        slice,
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc::{Receiver, TryRecvError, channel},
        },
        thread::{self, JoinHandle},
    };

    const A: &str = r"C:\App\a.exe";
    const B: &str = r"C:\App\b.exe";
    const LAST: &CStr = c"SELECT last FROM counter";

    fn version<'a>(path: &'a str, text: &'a str) -> Inspected<'a> {
        Inspected {
            file_version: Some(text),
            ..bare(path)
        }
    }

    /// The bytes of the record of `seen`.
    fn record(seen: &Inspected<'_>) -> Vec<u8> {
        encode(&Message::Row(Row::of(UNSENT, seen))).unwrap()
    }

    /// How long a writer lives once its attempt has begun.
    #[derive(Clone, Copy, Debug)]
    enum Life {
        /// It does not even read.
        Begun,
        /// It takes one row, but does not save it.
        Taken,
        /// It dies instead of sending one more reply than these.
        Replies(usize),
    }

    const HEALTHY: Life = Life::Replies(usize::MAX);

    /// Replies whose writer dies in place of the first one beyond `left`. That is
    /// after the commit of a row that is saved.
    struct Dying {
        replies: PipeWriter,
        left: usize,
    }

    impl Write for Dying {
        fn write(&mut self, reply: &[u8]) -> io::Result<usize> {
            let Some(left) = self.left.checked_sub(reply.len()) else {
                resume_unwind(Box::new(()));
            };
            self.left = left;
            self.replies.write(reply)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Supplies one writer after another, each on a thread of its own.
    struct Writers {
        file: CString,
        limits: Limits,
        lives: VecDeque<Life>,
        /// Gives the refusal of an attempt that was not cut short.
        running: Option<JoinHandle<Option<Refusal>>>,
        latest: Option<Attempt>,
    }

    impl Writers {
        fn new(store: &Store, lives: &[Life]) -> Self {
            Self {
                file: store.file.clone(),
                limits: store.limits,
                lives: lives.iter().copied().collect(),
                running: None,
                latest: None,
            }
        }

        /// The next writer, once the last one is gone.
        fn next(&mut self) -> Option<Ends> {
            let replacing = self.running.take().map(JoinHandle::join).is_some();
            let life = self.lives.pop_front()?;
            let (attempt, saver, finisher) =
                session::begin(&self.file, self.limits, replacing).unwrap();
            self.latest = Some(attempt);
            let (mut records, sender) = pipe().unwrap();
            let (receiver, replies) = pipe().unwrap();
            self.running = Some(thread::spawn(move || match life {
                Life::Begun => None,
                Life::Taken => next_frame(&mut records).and(None),
                Life::Replies(left) => {
                    save((saver, finisher), 1, records, Dying { replies, left }).err()
                }
            }));
            Some((sender, receiver))
        }
    }

    /// Lends what `offer` does to a worker whose writers have these lives, and all
    /// of them must be needed. Gives whether the worker ended clean, and what is in
    /// the database once the last writer is gone, whose attempt must be pending.
    fn recover(
        store: &Store,
        lives: &[Life],
        offer: impl FnOnce(&mut Worker) -> Vec<Offer>,
    ) -> (bool, Status, Vec<Saved>) {
        let mut writers = Writers::new(store, lives);
        let first = writers.next().unwrap();
        let writers = Arc::new(Mutex::new(writers));
        let supply = Arc::clone(&writers);
        let mut worker = retain(first, move || supply.lock().unwrap().next()).unwrap();
        let offers = offer(&mut worker);
        let drained = reap(worker.close());
        let mut writers = writers.lock().unwrap();
        let last = writers.running.take().unwrap().join().unwrap();
        // Checked only now, so that no failure leaves the file in use.
        assert!(offers.iter().all(|offer| *offer == Offer::Queued));
        assert_eq!(last, Some(Cause::Uncertain.into()));
        assert!(writers.lives.is_empty());
        let (status, rows) = store.read(writers.latest.unwrap());
        (drained, status, rows)
    }

    #[test]
    fn a_row_in_doubt_is_saved_before_the_queue_and_never_as_a_new_check() {
        bounded(|| {
            // With the orders of the last complete checks of both files.
            for (life, a, b) in [
                (Life::Taken, 2, 4),
                // Saved twice, as the reply was lost.
                (Life::Replies(0), 3, 5),
                // Only the second row is. The first had its reply.
                (Life::Replies(1), 2, 5),
            ] {
                let store = Store::in_wal_mode("store-retain");
                let seeded = store.deliver(1, Saver::save, &[version(A, "1.0")]);
                assert_eq!(seeded, (true, vec![]));
                let partial = Inspected {
                    incomplete: true,
                    ..bare(B)
                };
                // The second writer dies before it asks for the row.
                let lives = [life, Life::Begun, HEALTHY];
                let (drained, status, rows) = recover(&store, &lives, |worker| {
                    vec![
                        worker.offer(&version(A, "2.0")),
                        worker.offer(&version(B, "1.0")),
                        worker.offer(&version(B, "2.0")),
                        worker.offer_failed(Route::Live, A, Reason::InUse),
                        worker.offer(&partial),
                    ]
                });
                assert!(drained, "{life:?}");
                assert_eq!(status, Status::Pending { prior: true }, "{life:?}");
                let newer = Versions {
                    file: Some("2.0".into()),
                    ..Versions::default()
                };
                let expected = [
                    Saved {
                        saved: b + 1,
                        row: failed(Route::Live, A, Reason::InUse),
                        previous: Some((a, newer.clone())),
                    },
                    Saved {
                        saved: b + 2,
                        row: Row::of(1, &partial),
                        previous: Some((b, newer)),
                    },
                ];
                assert_eq!(rows, expected, "{life:?}");
                assert_eq!(store.number(LAST), b + 2, "{life:?}");

                // Only an ordinary attempt can finish, and only its own row is new.
                let fresh = Row::of(1, &version(A, "3.0"));
                let (mut saver, finisher) = store.begin(false).unwrap();
                assert_eq!(saver.save(&fresh), Ok(()));
                drop(saver);
                let read = Snapshot::of(&finisher.finish_with_receipt(SURE).unwrap());
                assert_eq!(read.status, Status::Finished { prior: true });
                assert_eq!(read.start, Some(b + 2));
                assert_eq!(read.latest(1, A), Some((&alone(b + 3, fresh), true)));
                assert_eq!(read.latest(1, B), Some((&expected[1], false)));
                store.remove();
            }
        });
    }

    #[test]
    fn a_complete_row_that_was_sent_again_is_not_rechecked_later() {
        bounded(|| {
            let store = Store::in_wal_mode("store-retain-fresh");
            let (drained, _, rows) = recover(&store, &[Life::Replies(0), HEALTHY], |worker| {
                vec![worker.offer(&version(A, "1.0"))]
            });
            assert!(drained);
            let kept = alone(2, Row::of(1, &version(A, "1.0")));
            assert_eq!(rows, slice::from_ref(&kept));
            let (saver, finisher) = store.begin(false).unwrap();
            drop(saver);
            let read = Snapshot::of(&finisher.finish_with_receipt(SURE).unwrap());
            assert_eq!(read.status, Status::Finished { prior: true });
            assert_eq!(read.latest(1, A), Some((&kept, false)));
            store.remove();
        });
    }

    #[test]
    fn a_skip_stays_a_gap_while_known_files_are_saved_by_any_writer() {
        bounded(|| {
            for lives in [
                &[HEALTHY][..],
                // The warning is lost, and then only the reply after it.
                &[Life::Replies(0), HEALTHY],
                &[Life::Replies(1), HEALTHY],
            ] {
                let mut store = Store::in_wal_mode("store-retain-pause");
                let seeded = store.deliver(1, Saver::save, &[version(A, "1.0")]);
                assert_eq!(seeded, (true, vec![]));
                store.limits.pause = store.pages();
                let (drained, status, rows) = recover(&store, lives, |worker| {
                    [
                        bare(B),
                        version(A, "2.0"),
                        bare(r"C:\App\c.exe"),
                        version(A, "3.0"),
                    ]
                    .map(|seen| worker.offer(&seen))
                    .to_vec()
                });
                assert!(!drained, "{lives:?}");
                let prior = lives.len() > 1;
                assert_eq!(status, Status::Pending { prior }, "{lives:?}");
                let expected = [alone(3, Row::of(1, &version(A, "3.0")))];
                assert_eq!(rows, expected, "{lives:?}");
                assert_eq!(store.number(LAST), 3, "{lives:?}");
                store.remove();
            }
        });
    }

    /// The ends of a writer that has sent `replies` already and then closed them,
    /// and what it gets.
    fn scripted(replies: &[u8]) -> (Ends, PipeReader) {
        let (records, sender) = pipe().unwrap();
        let (receiver, mut replier) = pipe().unwrap();
        replier.write_all(replies).unwrap();
        ((sender, receiver), records)
    }

    #[test]
    fn only_a_row_without_a_reply_is_sent_again_and_bad_replies_end_it() {
        const C: u8 = CAPACITY;
        const H: u8 = HANDLED;
        const F: u8 = FINISHED;
        // How many rows there are, the replies of each writer, whether the worker
        // ends clean, how often it asks for another writer, and which rows each of
        // them gets. There is never an end.
        type Case = (
            usize,
            &'static [&'static [u8]],
            bool,
            usize,
            &'static [&'static [usize]],
        );
        const CASES: &[Case] = &[
            (2, &[&[H, H]], true, 0, &[&[0, 1]]),
            (2, &[&[], &[H, H]], true, 1, &[&[0], &[0, 1]]),
            (3, &[&[H], &[H, H]], true, 1, &[&[0, 1], &[1, 2]]),
            // A skip is settled without its reply, and needs no other writer.
            (1, &[&[C], &[H]], false, 0, &[&[0], &[]]),
            (2, &[&[C], &[H]], false, 1, &[&[0], &[1]]),
            // Each writer may warn once.
            (2, &[&[C], &[C, H]], false, 1, &[&[0], &[1]]),
            // There is no other writer, or none that lives.
            (2, &[&[]], false, 1, &[&[0]]),
            (2, &[&[C]], false, 1, &[&[0]]),
            (2, &[&[], &[], &[]], false, 3, &[&[0], &[0], &[0]]),
            // Another one would be there, but is not asked for.
            (2, &[&[0], &[H, H]], false, 0, &[&[0], &[]]),
            (2, &[&[F], &[H, H]], false, 0, &[&[0], &[]]),
            (2, &[&[C, C], &[H, H]], false, 0, &[&[0], &[]]),
            (2, &[&[C, F], &[H, H]], false, 0, &[&[0], &[]]),
            (3, &[&[H, F], &[H, H]], false, 0, &[&[0, 1], &[]]),
            (3, &[&[C, H, C], &[H, H]], false, 0, &[&[0, 1], &[]]),
        ];
        bounded(|| {
            for (rows, scripts, clean, asked, expected) in CASES {
                let (ends, records): (Vec<_>, Vec<_>) =
                    scripts.iter().map(|replies| scripted(replies)).unzip();
                let mut ends = ends.into_iter();
                let first = ends.next().unwrap();
                let (ask, asks) = channel();
                let mut worker = retain(first, move || {
                    ask.send(()).unwrap();
                    ends.next()
                })
                .unwrap();
                let texts = ["0", "1", "2"];
                for text in &texts[..*rows] {
                    // Refused if the worker has failed by then.
                    worker.offer(&version(A, text));
                }
                assert_eq!(reap(worker.close()), *clean, "{scripts:?}");
                assert_eq!(asks.iter().count(), *asked, "{scripts:?}");
                for (mut records, rows) in records.into_iter().zip(*expected) {
                    let mut sent = Vec::new();
                    records.read_to_end(&mut sent).unwrap();
                    let rows = rows.iter().map(|&row| record(&version(A, texts[row])));
                    assert_eq!(sent, rows.collect::<Vec<_>>().concat(), "{scripts:?}");
                }
            }
        });
    }

    #[test]
    fn a_row_that_cannot_be_sent_as_a_frame_is_not_tried_again() {
        bounded(|| {
            let (first, mut records) = scripted(&[HANDLED]);
            let (ask, asks) = channel();
            let mut worker = retain(first, move || {
                ask.send(()).unwrap();
                None
            })
            .unwrap();
            // Not the reason of a failed check, so it has no token.
            let offer = worker.offer_failed(Route::Live, A, Reason::Incomplete);
            assert_eq!(offer, Offer::Queued);
            assert!(!reap(worker.close()));
            assert_eq!(asks.iter().count(), 0);
            let mut sent = Vec::new();
            records.read_to_end(&mut sent).unwrap();
            assert_eq!(sent, []);
        });
    }

    #[test]
    fn both_streams_are_closed_before_another_writer_is_asked_for() {
        bounded(|| {
            for readable in [true, false] {
                let (mut records, sender) = pipe().unwrap();
                let (receiver, mut replies) = pipe().unwrap();
                // The other end is what the supplier looks at.
                let mut kept: Box<dyn FnMut() -> bool + Send> = if readable {
                    drop(replies);
                    Box::new(move || {
                        // Comes back only once the records are closed.
                        let mut sent = Vec::new();
                        records.read_to_end(&mut sent).unwrap();
                        sent == record(&version(A, "1.0"))
                    })
                } else {
                    drop(records);
                    Box::new(move || replies.write_all(&[HANDLED]).is_err())
                };
                let (tell, told) = channel();
                let mut worker = retain((sender, receiver), move || {
                    tell.send(kept()).unwrap();
                    None
                })
                .unwrap();
                assert_eq!(worker.offer(&version(A, "1.0")), Offer::Queued);
                assert!(!reap(worker.close()));
                assert_eq!(told.iter().collect::<Vec<_>>(), [true], "{readable}");
            }
        });
    }

    #[test]
    fn a_full_queue_is_taken_and_kept_while_another_writer_is_awaited() {
        bounded(|| {
            let (first, _) = scripted(&[]);
            let (mut records, sender) = pipe().unwrap();
            let (receiver, mut replies) = pipe().unwrap();
            let writer = thread::spawn(move || {
                let frames = iter::from_fn(|| next_frame(&mut records));
                let answered = frames.inspect(|_| replies.write_all(&[HANDLED]).unwrap());
                answered.collect::<Vec<_>>()
            });
            let (ask, asked) = channel();
            let (gate, held) = channel();
            let mut next = Some((sender, receiver));
            let mut worker = retain(first, move || {
                ask.send(()).unwrap();
                wait(&held);
                next.take()
            })
            .unwrap();
            let paths: Vec<_> = (0..=256).map(|n| format!(r"C:\{n}.exe")).collect();
            assert_eq!(worker.offer(&bare(&paths[0])), Offer::Queued);
            // From here on the worker has the first row, and the queue is empty.
            wait(&asked);
            for path in &paths[1..] {
                assert_eq!(worker.offer(&bare(path)), Offer::Queued);
            }
            assert!(!worker.has_room() && !worker.lost());
            gate.send(()).unwrap();
            assert!(reap(worker.close()));
            let taken = writer.join().unwrap();
            let rows = paths.iter().map(|path| record(&bare(path))[2..].to_vec());
            assert!(taken.into_iter().eq(rows));
        });
    }

    /// Replies that are closed in place of the first one, whose row is committed by
    /// then. The writer still has the database open, and lives on until `held`.
    struct Lingering {
        replies: Option<PipeWriter>,
        held: Receiver<()>,
    }

    impl Write for Lingering {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            drop(self.replies.take());
            wait(&self.held);
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_late_exit_keeps_all_rows_until_the_one_replacement_is_permitted() {
        const C: &str = r"C:\App\c.exe";
        bounded(|| {
            let store = Store::in_wal_mode("store-retain-late");
            let seeded = store.deliver(1, Saver::save, &[version(A, "1.0")]);
            assert_eq!(seeded, (true, vec![]));

            let pair = store.begin(false).unwrap();
            let (records, sender) = pipe().unwrap();
            let (receiver, replies) = pipe().unwrap();
            let (exit, held) = channel();
            let lingering = Lingering {
                replies: Some(replies),
                held,
            };
            let old = thread::spawn(move || save(pair, 1, records, lingering).err());

            // Stands for the call that stops the old writer, which may return late.
            let stopped = Arc::new(AtomicBool::new(false));
            let (tell, started) = channel();
            let (file, limits) = (store.file.clone(), store.limits);
            let settled = Arc::clone(&stopped);
            let (controller, mut supply) = replace_once(move || {
                let settled = settled.load(Ordering::SeqCst);
                // The gap is passed on as known, although the old attempt that is
                // still pending would show as one anyway.
                let (attempt, saver, finisher) = session::begin(&file, limits, true).ok()?;
                let (records, sender) = pipe().unwrap();
                let (receiver, replies) = pipe().unwrap();
                let writer =
                    thread::spawn(move || save((saver, finisher), 1, records, replies).err());
                tell.send((settled, attempt, writer)).unwrap();
                Some((sender, receiver))
            });
            let (ask, asked) = channel();
            let mut worker = retain((sender, receiver), move || {
                ask.send(()).unwrap();
                supply()
            })
            .unwrap();

            let mut offers = vec![worker.offer(&version(A, "2.0"))];
            wait(&asked);
            // The streams are gone, but the old writer is not.
            offers.push(worker.offer(&version(B, "1.0")));
            offers.push(worker.offer(&version(C, "1.0")));
            let beside = store.begin(true).err();
            exit.send(()).unwrap();
            let old = old.join().unwrap();
            // Now it is, but the call to stop it has yet to return.
            offers.push(worker.offer(&version(B, "2.0")));
            let early = started.try_recv().err();
            stopped.store(true, Ordering::SeqCst);
            controller.permit();
            // That is enough, without another offer or the end of them.
            let (settled, attempt, writer) = next(&started);
            let drained = reap(worker.close());
            let last = writer.join().unwrap();

            // Checked only now, so that no failure leaves the file in use.
            assert_eq!(offers, [Offer::Queued; 4]);
            assert!(beside.as_ref().is_some_and(is_busy), "{beside:?}");
            assert_eq!(early, Some(TryRecvError::Empty));
            assert!(settled);
            assert!(drained);
            assert_eq!(asked.iter().count(), 0);
            assert_eq!(started.iter().count(), 0);
            let uncertain = Some(Cause::Uncertain.into());
            assert_eq!((&old, &last), (&uncertain, &uncertain));
            // The first row was saved as 2 already, and is the first one again.
            let expected = [(3, A, "2.0"), (6, B, "2.0"), (5, C, "1.0")]
                .map(|(saved, path, text)| alone(saved, Row::of(1, &version(path, text))));
            let (status, rows) = store.read(attempt);
            assert_eq!(status, Status::Pending { prior: true });
            assert_eq!(rows, expected);
            assert_eq!(store.number(LAST), 6);
            store.remove();
        });
    }

    #[test]
    fn a_shutdown_ends_the_wait_for_a_permission_without_a_start() {
        bounded(|| {
            let (start, started) = channel();
            let (controller, mut supply) = replace_once(move || {
                start.send(()).unwrap();
                None
            });
            let (first, _) = scripted(&[]);
            let (ask, asked) = channel();
            let mut worker = retain(first, move || {
                ask.send(()).unwrap();
                supply()
            })
            .unwrap();
            assert_eq!(worker.offer(&version(A, "1.0")), Offer::Queued);
            wait(&asked);
            assert_eq!(worker.offer(&version(A, "2.0")), Offer::Queued);
            assert!(!worker.lost());
            drop(controller);
            // It ends by itself, although more could still be offered.
            until(|| worker.lost());
            assert!(!reap(worker.close()));
            assert_eq!(started.iter().count(), 0);
        });
    }

    #[test]
    fn a_shutdown_during_the_start_closes_both_new_streams_unused() {
        bounded(|| {
            let (mut records, sender) = pipe().unwrap();
            let (receiver, mut replies) = pipe().unwrap();
            let (start, started) = channel();
            let (gate, held) = channel();
            let (controller, supply) = replace_once(move || {
                start.send(()).unwrap();
                wait(&held);
                Some((sender, receiver))
            });
            let (first, _) = scripted(&[]);
            let mut worker = retain(first, supply).unwrap();
            assert_eq!(worker.offer(&version(A, "1.0")), Offer::Queued);
            controller.permit();
            wait(&started);
            // Returns although the start is held until after it.
            drop(controller);
            gate.send(()).unwrap();
            assert!(!reap(worker.close()));
            let mut sent = Vec::new();
            records.read_to_end(&mut sent).unwrap();
            assert_eq!(sent, []);
            assert!(replies.write_all(&[HANDLED]).is_err());
        });
    }

    #[test]
    fn an_early_permission_is_good_for_one_start_until_the_shutdown() {
        bounded(|| {
            for (shut, works, expected) in [(false, true, 1), (false, false, 1), (true, true, 0)] {
                let (ends, _records) = scripted(&[]);
                let (start, started) = channel();
                let (controller, mut supply) = replace_once(move || {
                    start.send(()).unwrap();
                    works.then_some(ends)
                });
                controller.permit();
                let kept = (!shut).then_some(controller);
                assert_eq!(supply().is_some(), works && !shut, "{shut}, {works}");
                // Not even another permission allows a second one.
                if let Some(controller) = &kept {
                    controller.permit();
                }
                assert!(supply().is_none(), "{shut}, {works}");
                assert_eq!(started.iter().count(), expected, "{shut}, {works}");
            }
        });
    }

    #[test]
    fn a_poisoned_lock_forbids_the_start_and_a_shutdown_still_ends_the_wait() {
        bounded(|| {
            let (start, started) = channel::<()>();
            let (controller, mut supply) = replace_once(move || {
                start.send(()).unwrap();
                None
            });
            let (ask, asked) = channel();
            let supplier = thread::spawn(move || {
                ask.send(()).unwrap();
                supply().is_none()
            });
            wait(&asked);
            let gate = Arc::clone(&controller.0);
            let poisoner = thread::spawn(move || {
                let _held = gate.stage.lock().unwrap();
                resume_unwind(Box::new(()));
            });
            assert!(poisoner.join().is_err());
            drop(controller);
            assert!(supplier.join().unwrap());
            assert_eq!(started.iter().count(), 0);
        });
    }
}

//! One attempt over two byte streams: records to the writer, replies back.
//!
//! This carries the frames of `codec` between a monitor and the writer that
//! `session::receive` stands for. It serves one attempt between two peers that
//! trust each other, over streams that are already connected, used for nothing
//! else and unbuffered, as nothing here flushes them. It does not say who the
//! other side is, tries nothing again and interrupts nothing: a peer that is stuck
//! but keeps its streams open holds up the other for as long as that lasts. Only a
//! monitor that is about to exit can stop waiting, by `Link::end_before_exit`,
//! which leaves what is stuck to the end of the process.
//!
//! Each record is the length of its frame as a little endian `u16`, and then the
//! frame. The records end with the frame of an end, and nothing behind that is
//! read. Records that just stop were cut off.
//!
//! A reply is one byte. The writer sends `CAPACITY` at most once, when it first
//! skips a row, and goes on. It sends `FINISHED` only once the attempt is. If it
//! refuses the attempt, its replies just stop. They also do if the last one is
//! lost, so an attempt that is not confirmed may have finished all the same.
//!
//! The monitor reads the replies while it sends. It takes an attempt as confirmed
//! only by a `FINISHED` that it processed after it was ready to send the end,
//! without any warning before. The byte itself may have been read before that. It
//! cannot tell a reply that was sent too early but processed late from one in time.

use super::{
    super::Worker,
    codec::{self, MAX},
    session::{self, Completion, Finisher, Handled, Handoff, Message, Refusal, Row, Saver},
};
use std::{
    io::{self, PipeWriter, Read, Write},
    iter,
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, Sender, channel},
    },
    thread::{Builder, JoinHandle, sleep},
    time::Duration,
};

const FINISHED: u8 = 1;
const CAPACITY: u8 = 2;

/// Stands for the scope on the side of the monitor, which never sends one.
const UNSENT: i64 = 0;

/// Writes one record at once. After a failure, part of it may have been sent, so
/// no other may follow.
fn send(records: &mut impl Write, message: &Message) -> Result<(), ()> {
    let frame = codec::encode(UNSENT, message).ok_or(())?;
    let length = u16::try_from(frame.len()).map_err(drop)?;
    let record = [&length.to_le_bytes(), &frame[..]].concat();
    records.write_all(&record).map_err(drop)
}

/// The next frame. `None` if there is no whole one or its length is not valid,
/// and then nothing more can be read from `records`.
fn next_frame(records: &mut impl Read) -> Option<Vec<u8>> {
    let mut length = [0; 2];
    records.read_exact(&mut length).ok()?;
    let length = u16::from_le_bytes(length).into();
    if !(1..=MAX).contains(&length) {
        return None;
    }
    let mut frame = vec![0; length];
    records.read_exact(&mut frame).ok()?;
    Some(frame)
}

/// Reads each message when it is asked for, and ends for good at the first one
/// that is cut off or refused.
fn messages(scope: i64, mut records: impl Read) -> impl Iterator<Item = Message> {
    codec::decode_all(scope, iter::from_fn(move || next_frame(&mut records)))
}

/// The writer's side: saves `records` under `scope` like `session::receive`, and
/// replies. A reply that cannot be sent changes nothing. Both streams are closed
/// once this returns.
pub fn save(
    pair: (Saver, Finisher),
    scope: i64,
    records: impl Read,
    mut replies: impl Write,
) -> Result<Completion, Refusal> {
    let mut warned = false;
    let received = session::receive(pair, messages(scope, records), |handled| {
        if handled == Handled::Skipped && !warned {
            warned = true;
            let _ = replies.write_all(&[CAPACITY]);
        }
    });
    if received.is_ok() {
        let _ = replies.write_all(&[FINISHED]);
    }
    received
}

/// How far the monitor's side has got. Never locked during I/O or a join.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// More rows may come, so no attempt can have finished yet.
    Open,
    /// The end may have been sent.
    Ending,
    /// The replies ended without a valid `FINISHED`, so no end may be sent.
    Failed,
}

/// The monitor's side, apart from the worker that sends the rows.
pub struct Link<W> {
    /// Only for the end.
    records: W,
    state: Arc<Mutex<State>>,
    /// Gives whether the attempt is confirmed, if its end was sent.
    reader: JoinHandle<bool>,
    /// Gets one signal at a warning, and is disconnected once the last reply was
    /// taken into account.
    pub warned: Receiver<()>,
}

/// Starts to read the replies, and then a worker that sends what it is offered.
/// Close and reap the worker before `Link::end`, or give it to
/// `Link::end_before_exit` with its link. After a failure there is no delivery,
/// both streams are closed and nothing was sent.
pub fn connect(
    records: PipeWriter,
    replies: impl Read + Send + 'static,
) -> io::Result<(Worker, Link<PipeWriter>)> {
    let link = Link::open(records, replies)?;
    let worker = link.records.try_clone().and_then(|mut rows| {
        Worker::start(move |outcome| send(&mut rows, &Message::Row(Row::new(UNSENT, &outcome))))
    });
    match worker {
        Ok(worker) => Ok((worker, link)),
        Err(error) => {
            link.end(Handoff {
                drained: false,
                covered: false,
            });
            Err(error)
        }
    }
}

impl<W: Write> Link<W> {
    /// Starts to read the replies. No row may be sent before that.
    fn open(records: W, replies: impl Read + Send + 'static) -> io::Result<Self> {
        let state = Arc::new(Mutex::new(State::Open));
        let shared = Arc::clone(&state);
        let (warn, warned) = channel();
        let reader = Builder::new().spawn(move || listen(replies, &shared, &warn))?;
        Ok(Self {
            records,
            state,
            reader,
            warned,
        })
    }

    /// Sends the end if `handoff` leaves no doubt and the replies have not failed.
    /// Closes the records either way and waits for the last reply. Gives whether
    /// the attempt is confirmed.
    ///
    /// The worker must be gone, or its records stay open and the writer waits for
    /// more of them.
    pub fn end(mut self, handoff: Handoff) -> bool {
        let ended = handoff.drained
            && handoff.covered
            && self.may_end()
            && send(&mut self.records, &Message::End).is_ok();
        drop(self.records);
        // A panic counts as a failure.
        let finished = self.reader.join().unwrap_or(false);
        ended && finished
    }

    /// From here on `FINISHED` is valid, unless the replies have failed.
    fn may_end(&self) -> bool {
        self.state.lock().is_ok_and(|mut state| {
            let open = *state == State::Open;
            if open {
                *state = State::Ending;
            }
            open
        })
    }
}

impl Link<PipeWriter> {
    /// Closes and drains `worker`, then ends like `end`, but waits at most about
    /// `budget` for all of that. Gives whether the attempt is confirmed.
    ///
    /// Only for a planned exit of the process right after this, whatever it gives.
    /// `worker` must be the one that `connect` gave with this link, the reports
    /// must have stopped and the trace must be released. `covered` is as in
    /// `Handoff`. This consumes `warned`, so look at that before.
    ///
    /// Without a confirmation the writer may still have saved everything, or yet
    /// do so. After a timeout, rows still queued may be lost when the process
    /// ends. Until then the threads and streams may stay in use, and even the end
    /// may still be sent. So this is no leave to start another attempt.
    pub fn end_before_exit(self, worker: Worker, covered: bool, budget: Duration) -> bool {
        let (tell, told) = channel();
        let helper = Builder::new().spawn(move || {
            // Even if not covered, the rows that are queued should get out.
            let mut draining = worker.close();
            let drained = loop {
                match draining.finish() {
                    Ok(drained) => break drained,
                    Err(running) => draining = running,
                }
                sleep(Duration::from_millis(1));
            };
            // Any doubt settles it, so there is no reply to wait for.
            let confirmed = drained && covered && self.end(Handoff { drained, covered });
            // Nobody listens after a timeout.
            let _ = tell.send(confirmed);
        });
        // A panic of the helper disconnects, which counts as a failure.
        helper.is_ok() && told.recv_timeout(budget) == Ok(true)
    }
}

/// Reads up to the first reply that settles the attempt, and gives whether that
/// was a valid `FINISHED` without a warning before it.
fn listen(mut replies: impl Read, state: &Mutex<State>, warn: &Sender<()>) -> bool {
    let mut warned = false;
    loop {
        let mut reply = [0];
        let reply = replies.read_exact(&mut reply).map(|()| reply[0]);
        if matches!(reply, Ok(CAPACITY)) && !warned {
            warned = true;
            // Nobody has to listen.
            let _ = warn.send(());
            continue;
        }
        let Ok(mut state) = state.lock() else {
            return false;
        };
        let finished = matches!(reply, Ok(FINISHED)) && *state == State::Ending;
        if !finished {
            *state = State::Failed;
        }
        return finished && !warned;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            SURE, Snapshot, Store, alone,
            session::{Cause, Status},
        },
        *,
    };
    use crate::{
        Inspected,
        delivery::worker::tests::{PATIENCE, bounded},
        inspection_worker::{
            Offer,
            tests::{bare, gated, next, reap},
        },
        pe::FixedVersions,
    };
    use std::{io::pipe, sync::mpsc::RecvTimeoutError, thread};

    const PATH: &str = r"C:\App\a.exe";
    /// For a wait that nothing can end sooner.
    const SHORT: Duration = Duration::from_millis(50);

    fn version(text: &str) -> Inspected<'_> {
        Inspected {
            file_version: Some(text),
            ..bare(PATH)
        }
    }

    /// The bytes of one record.
    fn record(message: &Message) -> Vec<u8> {
        let mut bytes = Vec::new();
        send(&mut bytes, message).unwrap();
        bytes
    }

    type Saving = JoinHandle<Result<Completion, Refusal>>;

    /// Both sides of a new attempt, with the writer on a thread of its own.
    fn linked(store: &Store) -> (Worker, Link<PipeWriter>, Saving) {
        let pair = store.begin(false).unwrap();
        let (records, sender) = pipe().unwrap();
        let (receiver, replies) = pipe().unwrap();
        let writer = thread::spawn(move || save(pair, 1, records, replies));
        let (worker, link) = connect(sender, receiver).unwrap();
        (worker, link, writer)
    }

    #[test]
    fn a_clean_attempt_is_saved_in_order_and_confirmed() {
        bounded(|| {
            let store = Store::in_wal_mode("store-link");
            let path = "\u{20ac}".repeat(1024);
            let text = "\u{1f600}".repeat(256);
            let company = "\u{1f601}".repeat(256);
            let longest = Inspected {
                product: Some(&text),
                company: Some(&company),
                file_version: Some(&text),
                product_version: Some(&text),
                fixed: Some(FixedVersions {
                    file: [1, 2, 3, 4],
                    product: [5, 6, 7, 8],
                }),
                ..bare(&path)
            };
            let row = Message::Row(Row::of(UNSENT, &longest));
            assert_eq!(record(&row).len(), 2 + MAX);

            let (mut worker, link, writer) = linked(&store);
            let items = [version("1.0"), longest, version("2.0")];
            let offers = items.each_ref().map(|item| worker.offer(item));
            let confirmed = link.end_before_exit(worker, true, PATIENCE);
            let completion = writer.join().unwrap();
            // Checked only now, so that no failure leaves the file in use.
            assert_eq!(offers, [Offer::Queued; 3]);
            assert!(confirmed);
            let read = Snapshot::of(&completion.unwrap());
            assert_eq!(read.status, Status::Finished { prior: false });
            let [_, longest, last] = items.each_ref().map(|item| Row::of(1, item));
            assert_eq!(read.rows, [alone(3, last), alone(2, longest)]);
            store.remove();
        });
    }

    #[test]
    fn a_record_cut_off_after_a_committed_row_leaves_the_attempt_pending() {
        bounded(|| {
            let store = Store::in_wal_mode("store-link-cut");
            let whole = record(&Message::Row(Row::of(UNSENT, &version("1.0"))));
            let (records, mut sender) = pipe().unwrap();
            let (mut receiver, replies) = pipe().unwrap();
            // Short enough to wait in the pipe until they are read.
            sender.write_all(&whole).unwrap();
            sender.write_all(&whole[..whole.len() - 1]).unwrap();
            drop(sender);
            let saved = save(store.begin(false).unwrap(), 1, records, replies);
            assert_eq!(saved.err(), Some(Cause::Uncertain.into()));
            let mut replied = Vec::new();
            receiver.read_to_end(&mut replied).unwrap();
            assert_eq!(replied, []);
            let uncertain = Status::Pending { prior: false };
            let rows = vec![alone(1, Row::of(1, &version("1.0")))];
            assert_eq!(store.read(store.latest()), (uncertain, rows));
            store.remove();
        });
    }

    #[test]
    fn a_warning_reaches_an_idle_monitor_and_known_files_are_still_saved() {
        bounded(|| {
            let mut store = Store::in_wal_mode("store-link-pause");
            let seeded = store.deliver(1, Saver::save, &[version("1.0")]);
            assert_eq!(seeded, (true, vec![]));
            store.limits.pause = store.pages();
            let (mut worker, link, writer) = linked(&store);
            let skipped = worker.offer(&bare(r"C:\App\b.exe"));
            // Nothing else is sent until the warning is here.
            next(&link.warned);
            let known = worker.offer(&version("2.0"));
            let drained = reap(worker.close());
            // The caller has no doubt, so only the warning can tell.
            let confirmed = link.end(SURE);
            let saved = writer.join().unwrap();
            assert_eq!([skipped, known], [Offer::Queued; 2]);
            assert!(drained);
            assert!(!confirmed);
            assert_eq!(saved.err(), Some(Cause::Uncertain.into()));
            let uncertain = Status::Pending { prior: false };
            let rows = vec![alone(2, Row::of(1, &version("2.0")))];
            assert_eq!(store.read(store.latest()), (uncertain, rows));
            store.remove();
        });
    }

    #[test]
    fn a_success_before_the_end_is_refused_and_withholds_it() {
        bounded(|| {
            let (mut records, sender) = pipe().unwrap();
            let (receiver, mut replies) = pipe().unwrap();
            let link = Link::open(sender, receiver).unwrap();
            replies.write_all(&[FINISHED]).unwrap();
            // The replies are still open, so only that one can have failed them.
            let settled = link.warned.recv_timeout(PATIENCE);
            assert_eq!(settled, Err(RecvTimeoutError::Disconnected));
            assert!(!link.end(SURE));
            let mut sent = Vec::new();
            records.read_to_end(&mut sent).unwrap();
            assert_eq!(sent, []);
        });
    }

    /// Records that answer the end with these replies and then take it or not.
    struct Answer {
        replies: PipeWriter,
        bytes: &'static [u8],
        taken: bool,
    }

    impl Write for Answer {
        fn write(&mut self, record: &[u8]) -> io::Result<usize> {
            self.replies.write_all(self.bytes)?;
            let taken = self.taken.then_some(record.len());
            taken.ok_or_else(|| io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn only_a_sent_end_and_a_success_without_a_warning_confirm() {
        bounded(|| {
            for (bytes, taken, expected) in [
                (&[FINISHED][..], true, true),
                (&[FINISHED], false, false),
                (&[CAPACITY, FINISHED], true, false),
                // The last reply was lost.
                (&[], true, false),
            ] {
                let (receiver, replies) = pipe().unwrap();
                let answer = Answer {
                    replies,
                    bytes,
                    taken,
                };
                let link = Link::open(answer, receiver).unwrap();
                assert_eq!(link.end(SURE), expected, "{bytes:?}, {taken}");
            }
        });
    }

    #[test]
    fn a_doubt_of_the_caller_alone_withholds_the_end() {
        bounded(|| {
            for (drained, covered) in [(true, true), (false, true), (true, false)] {
                let (mut records, sender) = pipe().unwrap();
                let (receiver, mut replies) = pipe().unwrap();
                let link = Link::open(sender, receiver).unwrap();
                // Claims a success whatever it got, once the records are closed.
                let peer = thread::spawn(move || {
                    let mut sent = Vec::new();
                    records.read_to_end(&mut sent).unwrap();
                    replies.write_all(&[FINISHED]).unwrap();
                    sent
                });
                let confirmed = link.end(Handoff { drained, covered });
                let sent = peer.join().unwrap();
                let sure = drained && covered;
                let expected = if sure { record(&Message::End) } else { vec![] };
                assert_eq!((confirmed, sent), (sure, expected), "{drained}, {covered}");
            }
        });
    }

    #[test]
    fn an_exit_does_not_wait_for_a_missing_reply() {
        bounded(|| {
            let (mut records, sender) = pipe().unwrap();
            let (receiver, replies) = pipe().unwrap();
            let (worker, link) = connect(sender, receiver).unwrap();
            assert!(!link.end_before_exit(worker, true, SHORT));
            // The end was sent or still is, so only the reply was missing.
            let mut sent = Vec::new();
            records.read_to_end(&mut sent).unwrap();
            assert_eq!(sent, record(&Message::End));
            drop(replies);
        });
    }

    #[test]
    fn an_exit_does_not_wait_for_a_stuck_worker_whose_row_still_counts() {
        bounded(|| {
            for covered in [true, false] {
                let (mut records, sender) = pipe().unwrap();
                let (receiver, replies) = pipe().unwrap();
                let rows = sender.try_clone().unwrap();
                let link = Link::open(sender, receiver).unwrap();
                let row = || Message::Row(Row::of(UNSENT, &version("1.0")));
                let (mut worker, gate, sunk) = gated(move || send(&mut &rows, &row()));
                assert_eq!(worker.offer(&version("1.0")), Offer::Queued);
                next(&sunk);
                // The worker is held, so nothing can be confirmed yet.
                assert!(!link.end_before_exit(worker, covered, SHORT), "{covered}");
                gate.send(()).unwrap();
                let mut sent = Vec::new();
                records.read_to_end(&mut sent).unwrap();
                let mut expected = record(&row());
                if covered {
                    expected.extend(record(&Message::End));
                }
                assert_eq!(sent, expected, "{covered}");
                // Only now, so that no lost reply can have ended the wait.
                drop(replies);
            }
        });
    }

    #[test]
    fn a_length_out_of_bounds_ends_the_records_before_its_frame() {
        let end = record(&Message::End);
        assert_eq!(end, [1, 0, 1]);
        for length in [0, MAX + 1] {
            let length = u16::try_from(length).unwrap().to_le_bytes();
            let bytes = [&length, &end[..]].concat();
            let mut left = &bytes[..];
            let mut messages = messages(1, &mut left);
            // Not even a valid end behind it counts.
            assert!(messages.next().is_none());
            assert!(messages.next().is_none());
            drop(messages);
            assert_eq!(left, end);
        }
    }
}

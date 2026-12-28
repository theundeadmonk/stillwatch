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
//! A reply is one byte. The writer sends `HANDLED` for each row that it saved or
//! skipped, and `CAPACITY` at most once, right before that of the first row it
//! skips. It sends `FINISHED` only once the attempt is. If it refuses the attempt,
//! its replies just stop. They also do if the last one is lost, so an attempt that
//! is not confirmed may have finished all the same.
//!
//! The monitor reads the replies while it sends. It takes an attempt as confirmed
//! only by a `FINISHED` that it processed after it was ready to send the end,
//! without any warning before and with a `HANDLED` for each row. The byte itself
//! may have been read before that. It cannot tell a reply that was sent too early
//! but processed late from one in time.
//!
//! Until it ends the attempt, the monitor can also wait for a `Notice`, such as
//! that no reply came for a while although a row is outstanding. That is only a
//! hint. The writer may be slow rather than stuck, the row may be saved already,
//! and the reply may arrive just as the hint is given. Time that the computer was
//! suspended may count or not. A `HANDLED` in turn does not say that its row was
//! saved. No silence is noticed before the first row is about to be written to the
//! stream, nor once the attempt is being ended, so not a stuck last commit either.
//!
//! `retain` is apart from all that. It sends the same records, but one at a time and
//! never an end, and keeps the rows while one writer is replaced by another.

mod retain;

use super::{
    super::Worker,
    codec::{self, MAX},
    session::{self, Completion, Finisher, Handled, Handoff, Message, Refusal, Row, Saver},
};
use std::{
    io::{self, PipeWriter, Read, Write},
    iter, mem,
    sync::{Arc, Condvar, Mutex, mpsc::channel},
    thread::{Builder, JoinHandle, sleep},
    time::{Duration, Instant},
};

const FINISHED: u8 = 1;
const CAPACITY: u8 = 2;
const HANDLED: u8 = 3;

/// Stands for the scope on the side of the monitor, which never sends one.
const UNSENT: i64 = 0;

/// The bytes of one record.
fn encode(message: &Message) -> Result<Vec<u8>, ()> {
    let frame = codec::encode(UNSENT, message).ok_or(())?;
    let length = u16::try_from(frame.len()).map_err(drop)?;
    Ok([&length.to_le_bytes(), &frame[..]].concat())
}

/// Writes one record at once. After a failure, part of it may have been sent, so
/// no other may follow.
fn send(records: &mut impl Write, record: &[u8]) -> Result<(), ()> {
    records.write_all(record).map_err(drop)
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
        let _ = replies.write_all(&[HANDLED]);
    });
    if received.is_ok() {
        let _ = replies.write_all(&[FINISHED]);
    }
    received
}

/// How far the monitor's side has got.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// More rows may come, so no attempt can have finished yet.
    Open,
    /// The end may have been sent.
    Ending,
    /// Something went wrong or a side is gone, so no end may be sent and no reply
    /// counts any more.
    Failed,
}

/// What the parts of the monitor's side know together.
struct Progress {
    state: State,
    /// Rows that were or are being written and have no `HANDLED` yet.
    outstanding: usize,
    /// When the last reply came, or the first outstanding row after an idle time.
    /// `None` if no row is outstanding or the `Watch` has reported this silence.
    silence: Option<Instant>,
    /// Whether the `Watch` has yet to report the first skip.
    skipped: bool,
    /// Whether the observation has ended, which alone says nothing of `state`.
    over: bool,
}

impl Progress {
    fn fail(&mut self) {
        self.state = State::Failed;
        self.over = true;
    }
}

/// Never locked during I/O or a join. A poisoned lock counts as a failure.
struct Shared {
    progress: Mutex<Progress>,
    /// Wakes the only `Watch`.
    changed: Condvar,
}

impl Shared {
    fn new() -> Self {
        Self {
            progress: Mutex::new(Progress {
                state: State::Open,
                outstanding: 0,
                silence: None,
                skipped: false,
                over: false,
            }),
            changed: Condvar::new(),
        }
    }

    /// Does `change` and wakes the `Watch`, even if the lock is poisoned.
    fn update(&self, change: impl FnOnce(&mut Progress)) {
        if let Ok(mut progress) = self.progress.lock() {
            change(&mut progress);
        }
        self.changed.notify_one();
    }

    /// Ends the observation, but not the attempt.
    fn stop_watching(&self) {
        self.update(|progress| progress.over = true);
    }

    /// Writes `row` to `records` and counts it as outstanding from right before
    /// that, as its reply may come before the write returns. Each worker must send
    /// its rows by this. A failure is final, but only one to encode or write is
    /// returned, so that rows are still saved if just the replies are gone.
    fn send_row(&self, records: &mut impl Write, row: Row) -> Result<(), ()> {
        let sent = encode(&Message::Row(row)).and_then(|record| {
            self.reserve();
            send(records, &record)
        });
        if sent.is_err() {
            self.update(Progress::fail);
        }
        sent
    }

    /// Counts one more row as outstanding, unless the attempt has failed.
    fn reserve(&self) {
        let Ok(mut progress) = self.progress.lock() else {
            return;
        };
        if progress.state == State::Failed {
            return;
        }
        match progress.outstanding.checked_add(1) {
            Some(1) => {
                progress.outstanding = 1;
                progress.silence = Some(Instant::now());
            }
            Some(outstanding) => {
                progress.outstanding = outstanding;
                return;
            }
            None => progress.fail(),
        }
        self.changed.notify_one();
    }
}

/// Fails the attempt once its holder is gone, by a panic too, so that no `Watch`
/// waits for nothing. That changes nothing if the attempt is settled by then.
struct FailOnDrop(Arc<Shared>);

impl Drop for FailOnDrop {
    fn drop(&mut self) {
        self.0.update(Progress::fail);
    }
}

/// What a `Watch` can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// The writer skipped a row, so the attempt cannot be confirmed. Given once.
    Skipped,
    /// The observation has ended, for good. It does not say how the attempt did.
    Over,
    /// A row is outstanding and no reply came for the time given. Given once until
    /// the next reply. This is no failure and no leave to start another attempt.
    Delayed,
}

/// The only observer of one attempt, up to its end.
pub struct Watch(Arc<Shared>);

impl Watch {
    /// Sleeps until there is something to tell, the first of `Notice` that holds.
    /// `limit` is how long a silence may last, even if it began before this call.
    pub fn wait(&mut self, limit: Duration) -> Notice {
        let Ok(mut progress) = self.0.progress.lock() else {
            return Notice::Over;
        };
        loop {
            if mem::take(&mut progress.skipped) {
                return Notice::Skipped;
            }
            if progress.over {
                return Notice::Over;
            }
            let left = progress
                .silence
                .map(|since| limit.saturating_sub(since.elapsed()));
            let woken = match left {
                None => self.0.changed.wait(progress).ok(),
                Some(Duration::ZERO) => {
                    progress.silence = None;
                    return Notice::Delayed;
                }
                Some(left) => {
                    let woken = self.0.changed.wait_timeout(progress, left);
                    woken.ok().map(|(progress, _)| progress)
                }
            };
            let Some(woken) = woken else {
                return Notice::Over;
            };
            progress = woken;
        }
    }
}

/// The monitor's side, apart from the worker that sends the rows.
pub struct Link<W> {
    /// Only for the end.
    records: W,
    /// Gives whether the attempt is confirmed, if its end was sent.
    reader: JoinHandle<bool>,
    shared: FailOnDrop,
}

/// Starts to read the replies, and then a worker that sends what it is offered.
/// Close and reap the worker before `Link::end`, or give it to
/// `Link::end_before_exit` with its link. After a failure there is no delivery,
/// both streams are closed and nothing was sent.
pub fn connect(
    records: PipeWriter,
    replies: impl Read + Send + 'static,
) -> io::Result<(Worker, Link<PipeWriter>, Watch)> {
    let (link, watch) = Link::open(records, replies)?;
    let worker = link.records.try_clone().and_then(|mut rows| {
        let shared = Arc::clone(&link.shared.0);
        Worker::start(move |outcome| shared.send_row(&mut rows, Row::new(UNSENT, &outcome)))
    });
    match worker {
        Ok(worker) => Ok((worker, link, watch)),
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
    fn open(records: W, replies: impl Read + Send + 'static) -> io::Result<(Self, Watch)> {
        let shared = Arc::new(Shared::new());
        let failing = FailOnDrop(Arc::clone(&shared));
        let reader = Builder::new().spawn(move || listen(replies, &failing))?;
        let link = Self {
            records,
            reader,
            shared: FailOnDrop(Arc::clone(&shared)),
        };
        Ok((link, Watch(shared)))
    }

    /// Sends the end if `handoff` leaves no doubt and the replies have not failed.
    /// Closes the records either way and waits for the last reply, however long
    /// that takes. Gives whether the attempt is confirmed. This ends the
    /// observation first.
    ///
    /// The worker must be gone, or its records stay open and the writer waits for
    /// more of them.
    pub fn end(mut self, handoff: Handoff) -> bool {
        self.shared.0.stop_watching();
        let ended = handoff.drained
            && handoff.covered
            && self.may_end()
            && encode(&Message::End)
                .and_then(|end| send(&mut self.records, &end))
                .is_ok();
        drop(self.records);
        // A panic counts as a failure.
        let finished = self.reader.join().unwrap_or(false);
        ended && finished
    }

    /// From here on `FINISHED` is valid, unless the replies have failed.
    fn may_end(&self) -> bool {
        self.shared.0.progress.lock().is_ok_and(|mut progress| {
            let open = progress.state == State::Open;
            if open {
                progress.state = State::Ending;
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
    /// `Handoff`. This ends the observation at once, even if the worker is stuck.
    ///
    /// Without a confirmation the writer may still have saved everything, or yet
    /// do so. After a timeout, rows still queued may be lost when the process
    /// ends. Until then the threads and streams may stay in use, and even the end
    /// may still be sent. So this is no leave to start another attempt.
    pub fn end_before_exit(self, worker: Worker, covered: bool, budget: Duration) -> bool {
        self.shared.0.stop_watching();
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
/// was a valid `FINISHED` without a warning before it. The warning counts even if
/// the `Watch` has reported it or never will.
fn listen(mut replies: impl Read, shared: &FailOnDrop) -> bool {
    let shared = &shared.0;
    let mut warned = false;
    loop {
        let mut reply = [0];
        let reply = replies.read_exact(&mut reply).map(|()| reply[0]);
        let Ok(mut progress) = shared.progress.lock() else {
            return false;
        };
        let wake = match reply {
            _ if progress.state == State::Failed => return false,
            Ok(CAPACITY) if !warned => {
                warned = true;
                progress.skipped = !progress.over;
                progress.skipped
            }
            Ok(HANDLED) if progress.outstanding > 0 => {
                progress.outstanding -= 1;
                let idle = progress.outstanding == 0;
                let next = (!idle).then(Instant::now);
                // Otherwise the `Watch` wakes in time by itself.
                mem::replace(&mut progress.silence, next).is_none() || idle
            }
            Ok(FINISHED) if progress.state == State::Ending && progress.outstanding == 0 => {
                return !warned;
            }
            _ => {
                progress.fail();
                shared.changed.notify_one();
                return false;
            }
        };
        if wake {
            shared.changed.notify_one();
        }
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
            tests::{bare, gated, next, reap, until},
        },
        pe::FixedVersions,
    };
    use std::{
        io::{PipeReader, pipe},
        panic::resume_unwind,
        sync::mpsc::{Receiver, RecvTimeoutError},
        thread,
    };

    const PATH: &str = r"C:\App\a.exe";
    /// For a wait that nothing can end sooner.
    const SHORT: Duration = Duration::from_millis(50);
    /// A limit that no silence here reaches.
    const LONG: Duration = Duration::from_secs(3600);

    fn version(text: &str) -> Inspected<'_> {
        Inspected {
            file_version: Some(text),
            ..bare(PATH)
        }
    }

    /// The bytes of one record.
    fn record(message: &Message) -> Vec<u8> {
        encode(message).unwrap()
    }

    fn row(text: &str) -> Row {
        Row::of(UNSENT, &version(text))
    }

    /// Takes one record out of `records`, which must be that of `row`.
    fn take(records: &mut PipeReader, row: Row) {
        let expected = record(&Message::Row(row));
        let mut taken = vec![0; expected.len()];
        records.read_exact(&mut taken).unwrap();
        assert_eq!(taken, expected);
    }

    /// Everything that `watch` tells, from a thread that waits all the time.
    fn watched(mut watch: Watch, limit: Duration) -> Receiver<Notice> {
        let (tell, told) = channel();
        thread::spawn(move || {
            loop {
                let notice = watch.wait(limit);
                if tell.send(notice).is_err() || notice == Notice::Over {
                    break;
                }
            }
        });
        told
    }

    type Saving = JoinHandle<Result<Completion, Refusal>>;

    /// Both sides of a new attempt, with the writer on a thread of its own.
    fn linked(store: &Store) -> (Worker, Link<PipeWriter>, Watch, Saving) {
        let pair = store.begin(false).unwrap();
        let (records, sender) = pipe().unwrap();
        let (receiver, replies) = pipe().unwrap();
        let writer = thread::spawn(move || save(pair, 1, records, replies));
        let (worker, link, watch) = connect(sender, receiver).unwrap();
        (worker, link, watch, writer)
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

            let (mut worker, link, mut watch, writer) = linked(&store);
            let items = [version("1.0"), longest, version("2.0")];
            let offers = items.each_ref().map(|item| worker.offer(item));
            let confirmed = link.end_before_exit(worker, true, PATIENCE);
            let completion = writer.join().unwrap();
            // Checked only now, so that no failure leaves the file in use.
            assert_eq!(offers, [Offer::Queued; 3]);
            assert!(confirmed);
            assert_eq!(watch.wait(Duration::ZERO), Notice::Over);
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
            assert_eq!(replied, [HANDLED]);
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
            let (mut worker, link, mut watch, writer) = linked(&store);
            let skipped = worker.offer(&bare(r"C:\App\b.exe"));
            // Nothing else is sent until the warning is here.
            let noticed = watch.wait(LONG);
            let known = worker.offer(&version("2.0"));
            let drained = reap(worker.close());
            // The caller has no doubt, so only the warning can tell, even though
            // it was taken note of.
            let confirmed = link.end(SURE);
            let saved = writer.join().unwrap();
            assert_eq!([skipped, known], [Offer::Queued; 2]);
            assert_eq!(noticed, Notice::Skipped);
            assert_eq!(watch.wait(LONG), Notice::Over);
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
            let (link, mut watch) = Link::open(sender, receiver).unwrap();
            replies.write_all(&[FINISHED]).unwrap();
            // The replies are still open, so only that one can have failed them.
            assert_eq!(watch.wait(LONG), Notice::Over);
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
            for (rows, bytes, taken, expected) in [
                (0, &[FINISHED][..], true, true),
                (0, &[FINISHED], false, false),
                (0, &[CAPACITY, FINISHED], true, false),
                (1, &[CAPACITY, HANDLED, FINISHED], true, false),
                // The last reply was lost.
                (0, &[], true, false),
                (2, &[HANDLED, HANDLED, FINISHED], true, true),
                // A receipt is missing, or there is one too many.
                (2, &[HANDLED, FINISHED], true, false),
                (1, &[HANDLED, HANDLED, FINISHED], true, false),
            ] {
                let (receiver, replies) = pipe().unwrap();
                let answer = Answer {
                    replies,
                    bytes,
                    taken,
                };
                let (link, mut watch) = Link::open(answer, receiver).unwrap();
                for _ in 0..rows {
                    link.shared.0.reserve();
                }
                assert_eq!(link.end(SURE), expected, "{rows}, {bytes:?}, {taken}");
                // Not even a skip is told of any more.
                assert_eq!(watch.wait(Duration::ZERO), Notice::Over);
            }
        });
    }

    #[test]
    fn a_doubt_of_the_caller_alone_withholds_the_end() {
        bounded(|| {
            for (drained, covered) in [(true, true), (false, true), (true, false)] {
                let (mut records, sender) = pipe().unwrap();
                let (receiver, mut replies) = pipe().unwrap();
                let (link, _) = Link::open(sender, receiver).unwrap();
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
            let (worker, link, _) = connect(sender, receiver).unwrap();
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
                let (link, mut watch) = Link::open(sender, receiver).unwrap();
                let shared = Arc::clone(&link.shared.0);
                let send_row = move || shared.send_row(&mut &rows, row("1.0"));
                let (mut worker, gate, sunk) = gated(send_row);
                assert_eq!(worker.offer(&version("1.0")), Offer::Queued);
                next(&sunk);
                // The worker is held, so nothing can be confirmed yet.
                assert!(!link.end_before_exit(worker, covered, SHORT), "{covered}");
                assert_eq!(watch.wait(LONG), Notice::Over);
                gate.send(()).unwrap();
                let mut sent = Vec::new();
                records.read_to_end(&mut sent).unwrap();
                let mut expected = record(&Message::Row(row("1.0")));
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
    fn each_silence_gives_one_hint_and_late_replies_still_confirm() {
        bounded(|| {
            let (mut records, sender) = pipe().unwrap();
            let (receiver, mut replies) = pipe().unwrap();
            let (mut worker, link, watch) = connect(sender, receiver).unwrap();
            // Without any patience, whatever may be told comes at once.
            let told = watched(watch, Duration::ZERO);
            let quiet = || assert_eq!(told.recv_timeout(SHORT), Err(RecvTimeoutError::Timeout));
            quiet();
            assert_eq!(worker.offer(&version("1.0")), Offer::Queued);
            // From here on nothing waits in the queue or the stream.
            take(&mut records, row("1.0"));
            assert_eq!(next(&told), Notice::Delayed);
            quiet();
            // One more row is no reply.
            assert_eq!(worker.offer(&version("2.0")), Offer::Queued);
            take(&mut records, row("2.0"));
            quiet();
            replies.write_all(&[HANDLED]).unwrap();
            assert_eq!(next(&told), Notice::Delayed);
            quiet();
            replies.write_all(&[HANDLED]).unwrap();
            quiet();

            let peer = thread::spawn(move || {
                let mut sent = Vec::new();
                records.read_to_end(&mut sent).unwrap();
                replies.write_all(&[FINISHED]).unwrap();
                sent
            });
            let drained = reap(worker.close());
            assert!(link.end(Handoff { drained, ..SURE }));
            assert_eq!(peer.join().unwrap(), record(&Message::End));
            assert_eq!(next(&told), Notice::Over);
        });
    }

    #[test]
    fn a_hint_comes_only_after_the_whole_silence() {
        bounded(|| {
            let (_records, sender) = pipe().unwrap();
            let (receiver, mut replies) = pipe().unwrap();
            let (link, mut watch) = Link::open(sender, receiver).unwrap();
            let start = Instant::now();
            link.shared.0.reserve();
            link.shared.0.reserve();
            assert_eq!(watch.wait(SHORT), Notice::Delayed);
            assert!(start.elapsed() >= SHORT);
            // The reply starts another one, as a row is still outstanding.
            let start = Instant::now();
            replies.write_all(&[HANDLED]).unwrap();
            assert_eq!(watch.wait(SHORT), Notice::Delayed);
            assert!(start.elapsed() >= SHORT);
        });
    }

    #[test]
    fn the_first_skip_warns_before_its_receipt_and_each_row_has_one() {
        let mut store = Store::in_wal_mode("store-link-receipts");
        let seeded = store.deliver(1, Saver::save, &[version("1.0")]);
        assert_eq!(seeded, (true, vec![]));
        store.limits.pause = store.pages();
        let new = |path| Row::of(UNSENT, &bare(path));
        let rows = [row("2.0"), new(r"C:\App\b.exe"), new(r"C:\App\c.exe")];
        let mut records = rows.map(|row| record(&Message::Row(row))).concat();
        records.extend(record(&Message::End));
        let mut replied = Vec::new();
        let saved = save(store.begin(false).unwrap(), 1, &records[..], &mut replied);
        assert_eq!(saved.err(), Some(Cause::Uncertain.into()));
        assert_eq!(replied, [HANDLED, CAPACITY, HANDLED, HANDLED]);
        store.remove();
    }

    #[test]
    fn a_pending_skip_is_told_before_the_end_of_the_observation() {
        bounded(|| {
            let (_records, sender) = pipe().unwrap();
            let (receiver, mut replies) = pipe().unwrap();
            let (link, mut watch) = Link::open(sender, receiver).unwrap();
            // The success comes too early, which is a failure.
            replies.write_all(&[CAPACITY, FINISHED]).unwrap();
            until(|| link.shared.0.progress.lock().unwrap().over);
            let told = [(); 3].map(|()| watch.wait(LONG));
            assert_eq!(told, [Notice::Skipped, Notice::Over, Notice::Over]);
            assert!(!link.end(SURE));
        });
    }

    #[test]
    fn lost_replies_end_the_observation_but_not_the_saves() {
        bounded(|| {
            let (mut records, sender) = pipe().unwrap();
            let (receiver, replies) = pipe().unwrap();
            let (mut worker, link, mut watch) = connect(sender, receiver).unwrap();
            drop(replies);
            assert_eq!(watch.wait(LONG), Notice::Over);
            assert_eq!(worker.offer(&version("1.0")), Offer::Queued);
            assert!(reap(worker.close()));
            assert!(!link.end(SURE));
            let mut sent = Vec::new();
            records.read_to_end(&mut sent).unwrap();
            assert_eq!(sent, record(&Message::Row(row("1.0"))));

            // The writer cannot reply either, and still finishes what it got.
            let store = Store::in_wal_mode("store-link-mute");
            sent.extend(record(&Message::End));
            let (receiver, replies) = pipe().unwrap();
            drop(receiver);
            let saved = save(store.begin(false).unwrap(), 1, &sent[..], replies);
            let read = Snapshot::of(&saved.unwrap());
            assert_eq!(read.status, Status::Finished { prior: false });
            assert_eq!(read.rows, [alone(1, Row::of(1, &version("1.0")))]);
            store.remove();
        });
    }

    #[test]
    fn a_row_that_cannot_be_sent_or_counted_ends_the_observation() {
        bounded(|| {
            // The replies stay open, so only the row can have failed them.
            let (receiver, _replies) = pipe().unwrap();
            let (link, mut watch) = Link::open(io::sink(), receiver).unwrap();
            // Not encoded, so never counted.
            let shared = &link.shared.0;
            let refused = shared.send_row(&mut io::sink(), Row::of(UNSENT, &bare("")));
            assert_eq!(refused, Err(()));
            assert_eq!(shared.progress.lock().unwrap().outstanding, 0);
            assert_eq!(watch.wait(LONG), Notice::Over);
            assert!(!link.may_end());

            let (receiver, _replies) = pipe().unwrap();
            let (link, mut watch) = Link::open(io::sink(), receiver).unwrap();
            let (records, mut sender) = pipe().unwrap();
            drop(records);
            // Counted before the write, which may block.
            let shared = &link.shared.0;
            assert_eq!(shared.send_row(&mut sender, row("1.0")), Err(()));
            assert_eq!(shared.progress.lock().unwrap().outstanding, 1);
            assert_eq!(watch.wait(LONG), Notice::Over);
            assert!(!link.may_end());

            let (receiver, _replies) = pipe().unwrap();
            let (link, mut watch) = Link::open(io::sink(), receiver).unwrap();
            let shared = &link.shared.0;
            shared.progress.lock().unwrap().outstanding = usize::MAX;
            shared.reserve();
            assert_eq!(watch.wait(LONG), Notice::Over);
            assert!(!link.may_end());
        });
    }

    /// Replies whose reader panics.
    struct Panicking;

    impl Read for Panicking {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            resume_unwind(Box::new(()))
        }
    }

    #[test]
    fn an_abandoned_link_or_a_panic_ends_the_observation() {
        bounded(|| {
            let (receiver, _replies) = pipe().unwrap();
            let (link, watch) = Link::open(io::sink(), receiver).unwrap();
            link.shared.0.reserve();
            let told = watched(watch, LONG);
            drop(link);
            assert_eq!(next(&told), Notice::Over);

            let (link, mut watch) = Link::open(io::sink(), Panicking).unwrap();
            assert_eq!(watch.wait(LONG), Notice::Over);
            assert!(!link.end(SURE));

            // A poisoned lock, with a `Watch` that only the link still wakes.
            let (receiver, _replies) = pipe().unwrap();
            let (link, watch) = Link::open(io::sink(), receiver).unwrap();
            let told = watched(watch, LONG);
            let shared = Arc::clone(&link.shared.0);
            let poisoner = thread::spawn(move || {
                let _held = shared.progress.lock();
                resume_unwind(Box::new(()))
            });
            assert!(poisoner.join().is_err());
            assert!(!link.may_end());
            drop(link);
            assert_eq!(next(&told), Notice::Over);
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

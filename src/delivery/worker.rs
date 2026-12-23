//! Checking written startup rows on one other thread.
//!
//! This module is test-only, like its parent, whose rules it keeps. It adds a
//! thread, one bounded channel into it and the order in which both end. The
//! listing thread never waits for the worker until the listing and the step
//! after it are done. An observation holds one permit from its admission to
//! its decision, so the channel needs no other bound and never fills.
//!
//! Decisions are made on the worker and nothing comes back but how it ended.
//! It sets up only for a first job that is still young and reads one pass.
//! Nothing here can interrupt a supplied step, so a blocked one delays the join
//! for as long as it blocks.
//!
//! By default that pass is never replaced. With a `Recovery`, a first pass that
//! is missing or lost may be replaced once, if two later or untouched jobs still
//! want it. Until then the worker holds at most those two, in `waiting`, and
//! sleeps between jobs and their deadlines. A second channel, which carries no
//! message, then lets the listing thread cut the last of those waits short.
//!
//! `Plan::with_notice` adds a last channel, out of the worker. It tells how the
//! worker ended and what its removal left, before the join that the `Outcome`
//! needs, and it changes nothing else.

use super::{
    Context, Envelope, Evidence, Job, Limits, Owner, Pass, Reads, Refusal, Shared, StopOnDrop,
    Visit,
    waiting::{self, Decision, Handoff, Waiting},
};
use crate::{
    inspect::Mode,
    package_schedule::{Outcome as Attempt, Policy, Sample, Schedule},
    package_scope::Qualification,
};
use std::{
    io, iter,
    num::NonZeroU64,
    sync::{
        Arc, Mutex, PoisonError,
        mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel},
    },
    thread::{self, Builder},
    time::{Duration, Instant},
};

/// What the worker checks with. It is made, used and removed on the worker,
/// so it need not be `Send`. Its steps must not reenter the run or keep an
/// object.
pub trait Backend {
    type Object;
    type Marker;
    /// Reads a new pass from its start, in place of any earlier one. Runs once,
    /// or at most twice with a `Recovery`.
    fn read(&mut self) -> Attempt;
    /// Whether an object that was not checked, as there is no usable pass, is a
    /// reason to read another. Only used with a `Recovery`.
    fn qualify(_object: &Self::Object) -> Qualification {
        Qualification::Skip
    }
    /// Checks one object against the last pass.
    fn check(&mut self, object: &Self::Object) -> Result<Self::Marker, Refusal>;
    /// Any slow validation of an answer, after its object was released.
    fn validate(&mut self, marker: &Self::Marker) -> Result<(), Refusal>;
    /// Undoes the setup and returns whether nothing is left of it. Also runs
    /// while a panic unwinds, so neither this nor a destructor may panic.
    fn remove(self) -> bool;
}

/// How optional work ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The mode, the limits or the recovery allow no worker.
    Bypassed,
    /// The thread could not be created.
    NotSpawned,
    /// The input was closed and every job was decided.
    Drained,
    /// The run was cancelled, or its clock, scope or pass was lost.
    Stopped,
    SetupFailed,
    /// The only read failed, or with a `Recovery` the replacement did.
    ReadFailed,
    /// With a `Recovery` only: the first pass was missing or lost, and there
    /// was no reason or no time left to read another.
    NoPass,
    Panicked,
}

/// What is left of the worker's setup, whatever ended the work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cleanup {
    /// Setup never began.
    NotNeeded,
    Clean,
    Incomplete,
    /// A panic in setup or removal hid the answer.
    Unknown,
}

/// The ordinary results, and separately those of the optional work.
pub struct Outcome<R, T> {
    pub listing: R,
    pub after_close: T,
    pub end: End,
    pub cleanup: Cleanup,
}

/// What one startup visit did, as in `Visit`.
pub struct Visited {
    pub keep_listing: bool,
    pub written: bool,
    pub id: Option<NonZeroU64>,
}

/// Visits listed processes and offers their objects to the worker.
pub struct Producer<'a, P> {
    owner: &'a Owner<'a>,
    /// The only sender. `None` once optional work was seen to have ended.
    sender: Option<SyncSender<Envelope<P>>>,
}

impl<P> Producer<'_, P> {
    /// `Owner::startup`, whose job goes to the worker or is dropped here. This
    /// never waits for the worker.
    pub fn startup(
        &mut self,
        pid: u32,
        open: impl FnOnce(u32) -> Option<P>,
        image: impl FnOnce(&P) -> Option<String>,
        report: impl FnOnce(u32, &str) -> bool,
        eligible: impl FnOnce(&str) -> bool,
    ) -> Visited {
        let Visit {
            keep_listing,
            written,
            id,
            job,
        } = self.owner.startup(pid, open, image, report, eligible);
        let shared = &self.owner.context.shared;
        if let (Some(job), Some(sender)) = (job, &self.sender) {
            match sender.try_send(job.envelope) {
                // Permits keep it from filling. If it does, only this is lost.
                Ok(()) | Err(TrySendError::Full(_)) => {}
                Err(TrySendError::Disconnected(_)) => shared.stop(),
            }
        }
        // Wakes an idle worker, which a flag alone cannot.
        if shared.stopped() {
            self.sender = None;
        }
        Visited {
            keep_listing,
            written,
            id,
        }
    }
}

/// The worker's setup, removed once when dropped, and where to report that.
struct Installed<'a, B: Backend> {
    backend: Option<B>,
    cleanup: &'a Mutex<Cleanup>,
}

impl<B: Backend> Installed<'_, B> {
    fn report(&self, cleanup: Cleanup) {
        *self.cleanup.lock().unwrap_or_else(PoisonError::into_inner) = cleanup;
    }
}

impl<B: Backend> Drop for Installed<'_, B> {
    fn drop(&mut self) {
        if let Some(backend) = self.backend.take() {
            let clean = backend.remove();
            self.report(if clean {
                Cleanup::Clean
            } else {
                Cleanup::Incomplete
            });
        }
    }
}

/// The longest wait that a `Recovery` may allow, in microseconds.
const LONGEST_WAIT: u64 = 1_000_000;

/// Allows one replacement of the first pass. Every tick of the run, those in
/// `Limits` included, is then one microsecond of a monotonic clock.
#[derive(Clone, Copy)]
pub struct Recovery {
    /// When two jobs lead to the replacement.
    pub policy: Policy,
    /// The longest timed wait the worker may ask for, at most one second. It
    /// must cover each of the policy's `pair`, `quiet` and `cooldown`. At the
    /// end of the input, a cancellation that the run finds right after
    /// `after_close` ends all but the last `RESERVE` of a wait. Any other may
    /// go unnoticed for the whole of it.
    pub max_wait: u64,
}

impl Recovery {
    fn is_valid(&self) -> bool {
        let Policy {
            pair,
            quiet,
            cooldown,
            ..
        } = self.policy;
        // A valid policy has no zero duration, so this also refuses no wait.
        Schedule::new(self.policy).is_some()
            && self.max_wait <= LONGEST_WAIT
            && pair.max(quiet).max(cooldown) <= self.max_wait
    }
}

/// The end of a closed input's last wait, which is slept and not interrupted. A
/// timed channel wait was seen to return up to about 17 ms late on Windows, too
/// late for a pair with little time to spare, unlike one sleep. This is tuned to
/// that and is no bound on how late either may return.
const RESERVE: Duration = Duration::from_millis(20);

/// The inputs of one run.
pub struct Plan<'a> {
    mode: Mode,
    limits: Limits,
    reads: &'a (dyn Reads + Sync),
    recovery: Option<Recovery>,
    /// The only sender of this run's notice.
    notice: Option<SyncSender<(End, Cleanup)>>,
    /// Simulates a failed thread creation. Only tests set it.
    fail_spawn: bool,
}

impl<'a> Plan<'a> {
    /// Both threads use `reads`, so its clock must be one stable clock for
    /// them. A worker needs an inspecting mode and positive limits, with at
    /// most 255 tickets.
    pub fn new(mode: Mode, limits: Limits, reads: &'a (dyn Reads + Sync)) -> Self {
        Self {
            mode,
            limits,
            reads,
            recovery: None,
            notice: None,
            fail_spawn: false,
        }
    }

    /// Sets whether the first pass may be replaced. There is no worker at all
    /// if `recovery` is not valid.
    pub fn with_recovery(self, recovery: Option<Recovery>) -> Self {
        Self { recovery, ..self }
    }

    /// Also returns where the worker tells once how it ended and what is left
    /// of its setup, the same as in the `Outcome` but before the join. It does
    /// so after the last `observe` and the removal, and never waits, so the
    /// receiver may be ignored or dropped. Another call replaces the channel
    /// and disconnects the earlier receiver.
    ///
    /// The channel closes without a notice if there is no worker, which shows
    /// before `listing` begins, or if the worker panics.
    ///
    /// A notice may come before or after `listing` ends. Never poll or wait for
    /// it on the listing or ETW thread. It promises no `Outcome`, as
    /// `after_close` may still panic. It is no proof of a complete listing, of
    /// authorization or of overall success: even `Drained` and `Clean` may come
    /// after the run was cancelled. The receiver must check cancellation and
    /// expiry itself.
    pub fn with_notice(self) -> (Self, Receiver<(End, Cleanup)>) {
        let (sender, receiver) = sync_channel(1);
        let notice = Some(sender);
        (Self { notice, ..self }, receiver)
    }

    /// Runs `listing` and then `after_close` on this thread, each once, and
    /// joins the worker after both. The input is closed between them. A panic
    /// in either ends optional work and is resumed after the join. With a
    /// `Recovery`, whether the run was cancelled is read once before the join.
    ///
    /// `listing` gets no producer if there can be no worker, and must then
    /// report without one. If only the thread is missing, it gets one that
    /// still numbers its rows.
    ///
    /// `setup` runs on the worker, at most once. If it fails, it says what it
    /// left behind. `observe` gets each accepted row's number and marker after
    /// the decision, on the worker, and must neither block nor panic.
    pub fn run<B: Backend<Object: Send>, R, T>(
        self,
        setup: impl FnOnce() -> Result<B, Cleanup> + Send,
        observe: impl FnMut(NonZeroU64, B::Marker) + Send,
        listing: impl FnOnce(Option<&mut Producer<'_, B::Object>>) -> R,
        after_close: impl FnOnce() -> T,
    ) -> Outcome<R, T> {
        let Self {
            mode,
            limits,
            reads,
            recovery,
            notice,
            fail_spawn,
        } = self;
        let valid = u8::try_from(limits.tickets).is_ok()
            && recovery.is_none_or(|recovery| recovery.is_valid());
        let Some(owner) = valid.then(|| Owner::new(mode, limits, reads)).flatten() else {
            drop(notice);
            let listing = listing(None);
            return Outcome {
                listing,
                after_close: after_close(),
                end: End::Bypassed,
                cleanup: Cleanup::NotNeeded,
            };
        };
        let shared = &owner.context.shared;
        let cleanup = Mutex::new(Cleanup::NotNeeded);
        let (listing, after_close, end) = thread::scope(|scope| {
            let (sender, receiver) = sync_channel(limits.tickets);
            // Nothing is ever sent. Dropping the sender before the join ends a
            // last wait of the worker, so it is otherwise kept until after it.
            let (mut wake, recovery) = recovery
                .map(|recovery| {
                    let (wake, woken) = sync_channel(0);
                    (wake, (recovery, woken))
                })
                .unzip();
            let work = {
                let (shared, cleanup) = (Arc::clone(shared), &cleanup);
                move || {
                    let context = Context::new(reads, limits, shared);
                    let end = serve(receiver, context, recovery, cleanup, setup, observe);
                    if let Some(notice) = notice {
                        let left = *cleanup.lock().unwrap_or_else(PoisonError::into_inner);
                        // The one place is free, so only a lost receiver fails.
                        _ = notice.try_send((end, left));
                    }
                    end
                }
            };
            let worker = if fail_spawn {
                // As a real failure does, with the receiver and any notice in it.
                drop(work);
                Err(io::Error::from(io::ErrorKind::OutOfMemory))
            } else {
                Builder::new().spawn_scoped(scope, work)
            };
            if worker.is_err() {
                shared.stop();
            }
            let mut producer = Producer {
                owner: &owner,
                sender: worker.is_ok().then_some(sender),
            };
            // Dropped before both senders if any step below panics, so that
            // the worker does not take the closed input for a normal end.
            let unwinding = StopOnDrop(shared);
            let listing = listing(Some(&mut producer));
            drop(producer);
            let after_close = after_close();
            if worker.is_ok() && wake.is_some() && owner.context.cancelled() {
                drop(wake.take());
            }
            std::mem::forget(unwinding);
            let end = match worker {
                Ok(worker) => worker.join().unwrap_or(End::Panicked),
                Err(_) => End::NotSpawned,
            };
            (listing, after_close, end)
        });
        Outcome {
            listing,
            after_close,
            end,
            cleanup: cleanup.into_inner().unwrap_or_else(PoisonError::into_inner),
        }
    }
}

impl From<Sample> for Pass {
    /// The pass of a read that began right after this sample.
    fn from(Sample { tick, changes }: Sample) -> Self {
        Self {
            start: tick,
            generation: changes,
        }
    }
}

impl Context<'_> {
    /// Takes over a received job. Its start is a tick of the same clock from
    /// before it was sent, so an earlier one here means the clock is unusable.
    fn bind<P>(&self, envelope: Envelope<P>) -> Job<'_, P> {
        let start = envelope.ticket.start;
        self.last_tick.set(self.last_tick.get().max(start));
        Job {
            envelope,
            context: self,
        }
    }

    /// How the work ended once the input is closed and empty.
    fn end(&self) -> End {
        if self.live() {
            End::Drained
        } else {
            End::Stopped
        }
    }
}

/// The worker. On every path, a panic included, it releases the current job,
/// stops the run, closes the channel and then removes the setup.
fn serve<B: Backend>(
    receiver: Receiver<Envelope<B::Object>>,
    context: Context,
    recovery: Option<(Recovery, Receiver<()>)>,
    cleanup: &Mutex<Cleanup>,
    setup: impl FnOnce() -> Result<B, Cleanup>,
    mut observe: impl FnMut(NonZeroU64, B::Marker),
) -> End {
    // Locals drop in reverse order, and before any parameter.
    let mut installed = Installed {
        backend: None,
        cleanup,
    };
    let receiver = receiver;
    let _stop = StopOnDrop(&context.shared);

    let first = loop {
        let Ok(envelope) = receiver.recv() else {
            return context.end();
        };
        let job = context.bind(envelope);
        if context.admits(job.envelope.ticket.start) {
            break job;
        }
        if !context.live() {
            return End::Stopped;
        }
    };

    installed.report(Cleanup::Unknown);
    let backend = match setup() {
        Ok(backend) => installed.backend.insert(backend),
        Err(left) => {
            installed.report(left);
            return End::SetupFailed;
        }
    };
    if let Some(recovery) = recovery {
        return serve_recovering(&context, &receiver, backend, recovery, first, &mut observe);
    }
    let Some(start) = context.sample() else {
        return End::Stopped;
    };
    let pass = Pass {
        start,
        generation: context.reads.generation(),
    };
    if !context.live() {
        return End::Stopped;
    }
    if backend.read() != Attempt::Success {
        return End::ReadFailed;
    }
    let jobs = iter::once(first).chain(arrivals(&context, &receiver));
    check_all(&context, backend, pass, jobs, &mut observe).unwrap_or(End::Stopped)
}

/// The jobs still to come, until the input is closed and empty.
fn arrivals<'a, P>(
    context: &'a Context<'a>,
    receiver: &Receiver<Envelope<P>>,
) -> impl Iterator<Item = Job<'a, P>> {
    receiver.iter().map(|envelope| context.bind(envelope))
}

/// Installs `pass`, the one `backend` read last, and decides `jobs` with it.
///
/// An error means that the pass was replaceable and is lost, but the run goes
/// on. It has the next job if that one was not touched yet.
fn check_all<'a, B: Backend>(
    context: &'a Context<'a>,
    backend: &mut B,
    pass: Pass,
    jobs: impl Iterator<Item = Job<'a, B::Object>>,
    observe: &mut impl FnMut(NonZeroU64, B::Marker),
) -> Result<End, Option<Job<'a, B::Object>>> {
    // Every evaluation, so also the first right below, starts by rechecking
    // the pass and whether the run goes on.
    context.pass.set(Some(pass));
    for job in jobs {
        // Before the evaluation, which would use the job up.
        if context.replaceable.get() && context.current().is_none() {
            return if context.live() {
                Err(Some(job))
            } else {
                Ok(End::Stopped)
            };
        }
        let completion = job.evaluate(|object| {
            Ok(Evidence {
                marker: backend.check(object)?,
                pass_start: pass.start,
                generation: pass.generation,
            })
        });
        let live = match completion {
            Some(completion) => {
                let decision = completion.accept(|evidence| backend.validate(&evidence.marker));
                if let Some((id, marker)) = decision {
                    observe(id, marker);
                }
                context.live()
            }
            // A lost job must not hide a reason to stop either.
            None => context.current().is_some(),
        };
        // Only a replaceable pass is ever removed.
        if context.pass.get().is_none() && context.live() {
            return Err(None);
        }
        if !live {
            return Ok(End::Stopped);
        }
    }
    Ok(context.end())
}

/// The rest of `serve` if the first pass may be replaced, from the first read.
fn serve_recovering<'a, B: Backend>(
    context: &'a Context<'a>,
    receiver: &Receiver<Envelope<B::Object>>,
    backend: &mut B,
    (recovery, woken): (Recovery, Receiver<()>),
    first: Job<'a, B::Object>,
    observe: &mut impl FnMut(NonZeroU64, B::Marker),
) -> End {
    let Some(start) = waiting::observe(context) else {
        return End::Stopped;
    };
    let outcome = backend.read();
    let Some(end) = waiting::observe(context) else {
        return End::Stopped;
    };
    // The age is rechecked before the first job.
    let job = if outcome == Attempt::Success && end.changes == start.changes {
        let jobs = iter::once(first).chain(arrivals(context, receiver));
        context.replaceable.set(true);
        match check_all(context, backend, start.into(), jobs, observe) {
            Ok(end) => return end,
            Err(job) => job,
        }
    } else {
        Some(first)
    };
    // From that first read, however long ago it was.
    let waiting = Waiting::new(context, recovery.policy, Some(start), Some(end), outcome);
    let Some(waiting) = waiting else {
        return End::Stopped;
    };
    let max_wait = recovery.max_wait;
    match replace(context, receiver, &woken, backend, max_wait, waiting, job) {
        Ok(Handoff { jobs, start, .. }) => {
            let jobs = jobs.into_iter().chain(arrivals(context, receiver));
            check_all(context, backend, start.into(), jobs, observe).unwrap_or(End::Stopped)
        }
        Err(end) => end,
    }
}

/// Reads one replacement once two jobs want it, starting with `job` if there is
/// one, or says how the work ended. The read is never repeated.
fn replace<'a, B: Backend>(
    context: &'a Context<'a>,
    receiver: &Receiver<Envelope<B::Object>>,
    woken: &Receiver<()>,
    backend: &mut B,
    max_wait: u64,
    mut waiting: Waiting<'a, B::Object>,
    mut job: Option<Job<'a, B::Object>>,
) -> Result<Handoff<'a, B::Object>, End> {
    // One place never holds two jobs.
    if context.limits.tickets < 2 {
        return Err(waiting::observe(context).map_or(End::Stopped, |_| End::NoPass));
    }
    // From a new sample, after which the run must still go on. A valid policy
    // asks for no longer wait, so one that is too long means that something is
    // wrong.
    let remaining = |until: u64| {
        let left = waiting::observe(context).map(|now| until.saturating_sub(now.tick));
        left.filter(|&left| left <= max_wait)
            .map(Duration::from_micros)
            .ok_or(End::Stopped)
    };
    let mut spent = false;
    let mut open = true;
    loop {
        let decision = waiting.step(job.take(), B::qualify, || {
            spent = true;
            backend.read()
        });
        let until = match decision {
            Decision::Ready(handoff) => return Ok(handoff),
            Decision::Stopped => return Err(End::Stopped),
            _ if spent => return Err(End::ReadFailed),
            // Nothing can pair any more, and a pair had its last wake.
            _ if !open => return Err(End::NoPass),
            Decision::Idle => {
                job = arrivals(context, receiver).next();
                open = job.is_some();
                continue;
            }
            Decision::WaitUntil(until) => until,
        };
        // Even with no time left, as only this shows that the input is closed.
        match receiver.recv_timeout(remaining(until)?) {
            Ok(envelope) => {
                job = Some(context.bind(envelope));
                continue;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                open = false;
                if !waiting.has_pair() {
                    continue;
                }
                // A closed channel no longer waits, so this must.
                let left = remaining(until)?;
                if !left.is_zero() && !wait_out(woken, left) {
                    return Err(End::Stopped);
                }
            }
        }
        // Waiting again could go on forever with a clock that stands still.
        if !remaining(until)?.is_zero() {
            return Err(End::Stopped);
        }
    }
}

/// Waits for `left`, or returns false once the other side of `woken` is gone,
/// which only the part before the `RESERVE` notices. The time measured here
/// only shortens the sleep and decides nothing else.
fn wait_out(woken: &Receiver<()>, left: Duration) -> bool {
    let mut rest = left;
    if left > RESERVE {
        let start = Instant::now();
        if woken.recv_timeout(left - RESERVE) != Err(RecvTimeoutError::Timeout) {
            return false;
        }
        rest = left.saturating_sub(start.elapsed()).min(RESERVE);
    }
    if !rest.is_zero() {
        thread::sleep(rest);
    }
    true
}

#[cfg(test)]
pub mod tests {
    use super::{super::Refusal::*, *};
    use std::{
        cell::Cell,
        panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
        rc::Rc,
        sync::{
            OnceLock,
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst},
            mpsc::{Sender, TryRecvError, channel},
        },
        thread::ThreadId,
    };

    /// Every generated process has this ID and image, so neither can tell two
    /// of them apart.
    const PID: u32 = 4244;
    const IMAGE: &str = r"\Device\HarddiskVolume3\Contoso\example.exe";

    const LIMITS: Limits = Limits {
        tickets: 2,
        observation_age: 100,
        pass_age: 1000,
    };
    /// The tick at which every test starts.
    const START: u64 = 1000;
    /// Longest wait for another thread. Only a failing test gets there.
    pub const PATIENCE: Duration = Duration::from_secs(10);

    /// Fails instead of hanging if `test` never returns.
    pub fn bounded(test: impl FnOnce() + Send + 'static) {
        let (done, finished) = channel::<()>();
        let thread = thread::spawn(move || {
            let _done = done;
            test();
        });
        // Disconnected when the test ends, also by a panic.
        let ended = finished.recv_timeout(6 * PATIENCE);
        assert_eq!(ended, Err(RecvTimeoutError::Disconnected), "hung");
        if let Err(panic) = thread.join() {
            resume_unwind(panic);
        }
    }

    /// Waits until the other side sends or is dropped.
    pub fn wait(signal: &Receiver<()>) {
        let ended = signal.recv_timeout(PATIENCE);
        assert_ne!(ended, Err(RecvTimeoutError::Timeout), "nothing came");
    }

    /// One supplied step or release, with the number of the object it used.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        /// On the listing thread, and not logged.
        Write(u32),
        Setup,
        Read,
        /// Any read after the first.
        Reread,
        /// Only with a `Recovery`.
        Qualify(u32),
        Check(u32),
        Validate(u32),
        Accept(u64, u32),
        Remove,
        /// `UntilStopped` saw the stop, which a later panic could hide.
        SawStop,
        /// Also how many places were still held.
        Close(u32, usize),
    }
    use Step::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Point {
        At(Step),
        /// The worker's next clock read after a step, or its first of all.
        Clock(Option<Step>),
    }
    use Point::*;

    #[derive(Debug)]
    enum Event {
        Tick(Option<u64>),
        Change,
        Cancel,
        /// The step refuses. Setup, the read and removal have only one way.
        Refuse(Refusal),
        /// The generation after which no pass can be used.
        Exhaust,
        /// Happens the next time the same point is reached.
        Defer(Box<Event>),
        Panic,
        Signal(Sender<()>),
        Wait(Receiver<()>),
        UntilStopped,
    }
    use Event::*;

    struct World {
        listing: ThreadId,
        tick: Mutex<Option<u64>>,
        /// How far each clock read of the worker moves the clock on.
        stride: u64,
        clocks: AtomicUsize,
        generation: AtomicU64,
        cancelled: AtomicBool,
        /// Each happens once, in order.
        events: Mutex<Vec<(Point, Event)>>,
        log: Mutex<Vec<Step>>,
        shared: OnceLock<Arc<Shared>>,
    }

    impl World {
        /// For runs listed on this thread.
        fn new() -> Self {
            Self {
                listing: thread::current().id(),
                tick: Mutex::new(Some(START)),
                stride: 0,
                clocks: AtomicUsize::new(0),
                generation: AtomicU64::new(0),
                cancelled: AtomicBool::new(false),
                events: Mutex::default(),
                log: Mutex::default(),
                shared: OnceLock::new(),
            }
        }

        fn on(&self, point: Point, event: Event) {
            self.events.lock().unwrap().push((point, event));
        }

        /// Receives once the worker gets to `point`.
        fn signal(&self, point: Point) -> Receiver<()> {
            let (sender, receiver) = channel();
            self.on(point, Signal(sender));
            receiver
        }

        /// Holds the worker at `point` until the result is dropped.
        fn hold(&self, point: Point) -> Sender<()> {
            let (sender, receiver) = channel();
            self.on(point, Wait(receiver));
            sender
        }

        fn set(&self, tick: u64) {
            *self.tick.lock().unwrap() = Some(tick);
        }

        fn shared(&self) -> &Shared {
            self.shared.get().expect("a visit")
        }

        fn fire(&self, point: Point) -> Option<Refusal> {
            let due: Vec<_> = {
                let mut events = self.events.lock().unwrap();
                events.extract_if(.., |(at, _)| *at == point).collect()
            };
            let mut refusal = None;
            for (_, event) in due {
                match event {
                    Tick(tick) => *self.tick.lock().unwrap() = tick,
                    Change => _ = self.generation.fetch_add(1, SeqCst),
                    Cancel => self.cancelled.store(true, SeqCst),
                    Refuse(kind) => refusal = Some(kind),
                    Exhaust => self.generation.store(u64::MAX, SeqCst),
                    Defer(event) => self.on(point, *event),
                    // Unwinds without the panic hook's message.
                    Panic => resume_unwind(Box::new(())),
                    Signal(sender) => _ = sender.send(()),
                    Wait(receiver) => wait(&receiver),
                    UntilStopped => {
                        let deadline = Instant::now() + PATIENCE;
                        while !self.shared().stopped() {
                            assert!(Instant::now() < deadline, "never stopped");
                            thread::yield_now();
                        }
                        self.log.lock().unwrap().push(SawStop);
                    }
                }
            }
            refusal
        }

        /// One step of the worker.
        fn reach(&self, step: Step) -> Option<Refusal> {
            self.log.lock().unwrap().push(step);
            self.fire(At(step))
        }

        fn steps(&self, wanted: impl Fn(&Step) -> bool) -> Vec<Step> {
            let log = self.log.lock().unwrap();
            log.iter().copied().filter(wanted).collect()
        }

        fn accepted(&self) -> Vec<Step> {
            self.steps(|step| matches!(step, Accept(..)))
        }

        /// Nothing of the run is left: no place, and no job that has one.
        fn assert_settled(&self) {
            assert_eq!(self.shared().held(), 0);
            assert_eq!(Arc::strong_count(self.shared.get().unwrap()), 1);
        }
    }

    impl Reads for World {
        fn tick(&self) -> Option<u64> {
            self.clocks.fetch_add(1, SeqCst);
            let worker = thread::current().id() != self.listing;
            if worker {
                // Its last step. The others are releases and notes.
                let last = self
                    .steps(|step| !matches!(step, Close(..) | SawStop))
                    .pop();
                self.fire(Clock(last));
            }
            let mut tick = self.tick.lock().unwrap();
            let now = *tick;
            if worker {
                *tick = now.map(|now| now + self.stride);
            }
            now
        }
        fn generation(&self) -> u64 {
            self.generation.load(SeqCst)
        }
        fn cancelled(&self) -> bool {
            self.cancelled.load(SeqCst)
        }
    }

    /// A generated process object that logs its own release.
    struct Object<'a> {
        number: u32,
        world: &'a World,
    }

    impl Drop for Object<'_> {
        fn drop(&mut self) {
            let held = self.world.shared().held();
            let mut log = self.world.log.lock().unwrap();
            log.push(Close(self.number, held));
        }
    }

    /// Answers with each object's own number.
    struct Fake<'a> {
        world: &'a World,
        /// Keeps it from being `Send`, and so on the thread that made it.
        _local: Rc<()>,
    }

    impl<'a> Fake<'a> {
        fn install(world: &'a World) -> Result<Self, Cleanup> {
            match world.reach(Setup) {
                Some(_) => Err(Cleanup::Incomplete),
                None => Ok(Self {
                    world,
                    _local: Rc::new(()),
                }),
            }
        }

        fn step(&self, step: Step) -> Option<Refusal> {
            assert_ne!(thread::current().id(), self.world.listing);
            self.world.reach(step)
        }
    }

    impl<'a> Backend for Fake<'a> {
        type Object = Object<'a>;
        type Marker = u32;
        fn read(&mut self) -> Attempt {
            let first = self.world.steps(|step| *step == Read).is_empty();
            match self.step(if first { Read } else { Reread }) {
                None => Attempt::Success,
                Some(Stop) => Attempt::Stop,
                Some(_) => Attempt::Failure,
            }
        }
        fn qualify(object: &Object<'a>) -> Qualification {
            match object.world.reach(Qualify(object.number)) {
                None => Qualification::Qualified,
                Some(Stop) => Qualification::Stop,
                Some(_) => Qualification::Skip,
            }
        }
        fn check(&mut self, object: &Object<'a>) -> Result<u32, Refusal> {
            self.step(Check(object.number))
                .map_or(Ok(object.number), Err)
        }
        fn validate(&mut self, &marker: &u32) -> Result<(), Refusal> {
            self.step(Validate(marker)).map_or(Ok(()), Err)
        }
        fn remove(self) -> bool {
            self.step(Remove).is_none()
        }
    }

    fn run_plan<'a, R, T>(
        plan: Plan,
        world: &'a World,
        listing: impl FnOnce(Option<&mut Producer<Object<'a>>>) -> R,
        after_close: impl FnOnce() -> T,
    ) -> Outcome<R, T> {
        plan.run(
            || Fake::install(world),
            |id, marker| _ = world.reach(Accept(id.get(), marker)),
            listing,
            after_close,
        )
    }

    fn run<'a, R, T>(
        world: &'a World,
        tickets: usize,
        listing: impl FnOnce(&mut Producer<Object<'a>>) -> R,
        after_close: impl FnOnce() -> T,
    ) -> Outcome<R, T> {
        run_plan(
            Plan::new(Mode::Full, Limits { tickets, ..LIMITS }, world),
            world,
            |producer| listing(producer.expect("an inspecting mode and good limits")),
            after_close,
        )
    }

    /// One visit to object `number`, whose row is written if `writes`.
    fn visit<'a>(
        producer: &mut Producer<Object<'a>>,
        world: &'a World,
        number: u32,
        writes: bool,
        eligible: bool,
    ) -> Visited {
        world
            .shared
            .get_or_init(|| Arc::clone(&producer.owner.context.shared));
        producer.startup(
            PID,
            |_| Some(Object { number, world }),
            |_| Some(IMAGE.to_owned()),
            |pid, image| {
                assert!(pid == PID && image == IMAGE);
                world.fire(At(Write(number)));
                writes
            },
            |_| eligible,
        )
    }

    /// The number of a row that must be written.
    fn row<'a>(producer: &mut Producer<Object<'a>>, world: &'a World, number: u32) -> u64 {
        let visited = visit(producer, world, number, true, true);
        assert!(visited.keep_listing && visited.written);
        visited.id.expect("a number").get()
    }

    #[test]
    fn a_run_that_cannot_have_a_worker_only_lists() {
        let limits = |tickets, observation_age, pass_age| Limits {
            tickets,
            observation_age,
            pass_age,
        };
        let recovery = |pair, quiet, cooldown, max_wait| {
            let policy = Policy {
                pair,
                lifetime: LONGEST_WAIT + 2,
                quiet,
                cooldown,
                cap: LONGEST_WAIT + 2,
            };
            Some(Recovery { policy, max_wait })
        };
        for (mode, limits, recovery) in [
            (Mode::PathsOnly, LIMITS, None),
            (Mode::PathsOnly, LIMITS, recovery(1, 1, 1, 1)),
            (Mode::Full, limits(0, 1, 1), None),
            (Mode::Full, limits(256, 1, 1), None),
            (Mode::Full, limits(1, 0, 1), None),
            (Mode::Full, limits(1, 1, 0), None),
            // The schedule refuses these, whatever the wait.
            (Mode::Full, LIMITS, recovery(0, 1, 1, 1)),
            (Mode::Full, LIMITS, recovery(0, 0, 0, 0)),
            // One wait too long for the bound, and too long a bound.
            (Mode::Full, LIMITS, recovery(1, 1, 1, 0)),
            (Mode::Full, LIMITS, recovery(6, 5, 5, 5)),
            (Mode::Full, LIMITS, recovery(5, 6, 5, 5)),
            (Mode::Full, LIMITS, recovery(5, 5, 6, 5)),
            (Mode::Full, LIMITS, recovery(1, 1, 1, LONGEST_WAIT + 1)),
        ] {
            let world = World::new();
            let plan = Plan::new(mode, limits, &world).with_recovery(recovery);
            let (plan, notice) = plan.with_notice();
            let listing = |producer: Option<&mut Producer<_>>| {
                assert_eq!(notice.try_recv(), Err(TryRecvError::Disconnected));
                producer.is_none()
            };
            let outcome = run_plan(plan, &world, listing, || 7);
            assert!(outcome.listing && outcome.after_close == 7);
            assert_eq!(outcome.end, End::Bypassed);
            assert_eq!(outcome.cleanup, Cleanup::NotNeeded);
            assert_eq!(world.steps(|_| true), []);
            assert_eq!(world.clocks.load(SeqCst), 0);
        }
    }

    #[test]
    fn a_run_without_a_job_sets_nothing_up() {
        bounded(|| {
            let world = World::new();
            let limits = Limits {
                tickets: 1,
                ..LIMITS
            };
            let (plan, notice) = Plan::new(Mode::Full, limits, &world).with_notice();
            let outcome = run_plan(
                plan,
                &world,
                |producer| {
                    let producer = producer.expect("a worker");
                    assert_eq!(visit(producer, &world, 1, false, true).id, None);
                    let ineligible = visit(producer, &world, 2, true, false);
                    assert_eq!(ineligible.id, Some(NonZeroU64::MIN));
                },
                || (),
            );
            assert_eq!(outcome.end, End::Drained);
            assert_eq!(outcome.cleanup, Cleanup::NotNeeded);
            // Nobody took it before.
            assert_eq!(notice.try_recv(), Ok((End::Drained, Cleanup::NotNeeded)));
            assert_eq!(world.steps(|_| true), [Close(1, 0), Close(2, 0)]);
            world.assert_settled();
        });
    }

    #[test]
    fn a_thread_that_cannot_be_created_costs_only_the_checks() {
        bounded(|| {
            let world = World::new();
            let (mut plan, notice) = Plan::new(Mode::Full, LIMITS, &world).with_notice();
            plan.fail_spawn = true;
            let outcome = run_plan(
                plan,
                &world,
                |producer| {
                    let producer = producer.expect("a producer without a worker");
                    assert_eq!(notice.try_recv(), Err(TryRecvError::Disconnected));
                    [1, 2, 3].map(|number| row(producer, &world, number))
                },
                || 7,
            );
            assert_eq!((outcome.listing, outcome.after_close), ([1, 2, 3], 7));
            assert_eq!(outcome.end, End::NotSpawned);
            assert_eq!(outcome.cleanup, Cleanup::NotNeeded);
            let closed = [Close(1, 0), Close(2, 0), Close(3, 0)];
            assert_eq!(world.steps(|_| true), closed);
            assert_eq!(world.clocks.load(SeqCst), 0);
            world.assert_settled();
        });
    }

    #[test]
    fn one_bound_covers_all_work_until_its_decision() {
        bounded(|| {
            for (tickets, held) in [(1, Setup), (1, Validate(1)), (2, Setup), (2, Validate(1))] {
                let world = World::new();
                let arrived = world.signal(At(held));
                let release = world.hold(At(held));
                let full = tickets as u32;
                let freed = world.signal(At(Accept(full.into(), full)));
                let outcome = run(
                    &world,
                    tickets,
                    |producer| {
                        let mut offer =
                            |number| assert_eq!(row(producer, &world, number), number.into());
                        offer(1);
                        wait(&arrived);
                        (2..=full).for_each(&mut offer);
                        offer(full + 1);
                        let log = world.steps(|_| true);
                        assert_eq!(log.last(), Some(&Close(full + 1, tickets)));
                        drop(release);
                        // Every place was given back before the observer ran.
                        wait(&freed);
                        offer(full + 2);
                    },
                    || (),
                );
                assert_eq!(outcome.end, End::Drained);
                let numbers = (1..=full).chain([full + 2]);
                let accepted: Vec<_> = numbers.map(|n| Accept(n.into(), n)).collect();
                assert_eq!(world.accepted(), accepted);
                world.assert_settled();
            }
        });
    }

    #[test]
    fn overlapping_runs_keep_their_own_rows() {
        bounded(|| {
            let [outer, inner] = [World::new(), World::new()];
            let arrived = outer.signal(At(Setup));
            let release = outer.hold(At(Setup));
            run(
                &outer,
                1,
                |producer| {
                    assert_eq!(row(producer, &outer, 10), 1);
                    wait(&arrived);
                    // The first run's worker is blocked throughout.
                    run(&inner, 1, |producer| row(producer, &inner, 20), || ());
                    assert_eq!(inner.accepted(), [Accept(1, 20)]);
                },
                || drop(release),
            );
            assert_eq!(outer.accepted(), [Accept(1, 10)]);
        });
    }

    /// Two jobs wait before the worker reads its clock for the first time.
    /// The second is ten ticks younger, so the pass starts then too.
    #[test]
    fn every_point_can_end_one_result_or_all_optional_work() {
        const ALL: [Step; 8] = [
            Setup,
            Read,
            Check(1),
            Validate(1),
            Accept(1, 1),
            Check(2),
            Validate(2),
            Accept(2, 2),
        ];
        const FIRST: &[Step] = &[Check(1), Validate(1), Accept(1, 1)];
        const DENIED: &[Step] = &[Validate(1), Accept(1, 1)];
        const LAST: &[Step] = &[Accept(1, 1)];
        let first_expires = || Tick(Some(START + LIMITS.observation_age));
        let both_expire = || Tick(Some(START + 10 + LIMITS.observation_age));
        let pass_expires = || Tick(Some(START + 10 + LIMITS.pass_age));
        let after = |step| Clock(Some(step));
        use {Cleanup::*, End::*};
        bounded(move || {
            // (events, how many of all steps are reached, but for these, end,
            // cleanup)
            let cases = [
                (vec![], 8, &[][..], Drained, Clean),
                // Before the first job is known to be viable.
                (
                    vec![(Clock(None), first_expires())],
                    8,
                    FIRST,
                    Drained,
                    Clean,
                ),
                (
                    vec![(Clock(None), both_expire())],
                    0,
                    &[],
                    Drained,
                    NotNeeded,
                ),
                (vec![(Clock(None), Tick(None))], 0, &[], Stopped, NotNeeded),
                (
                    // Earlier than the job itself.
                    vec![(Clock(None), Tick(Some(START - 1)))],
                    0,
                    &[],
                    Stopped,
                    NotNeeded,
                ),
                (vec![(Clock(None), Cancel)], 0, &[], Stopped, NotNeeded),
                // During setup and the read.
                (vec![(At(Setup), Change)], 8, &[], Drained, Clean),
                (vec![(At(Setup), Cancel)], 1, &[], Stopped, Clean),
                (
                    vec![(At(Setup), Refuse(Stop))],
                    1,
                    &[],
                    SetupFailed,
                    Incomplete,
                ),
                (vec![(At(Setup), Panic)], 1, &[], Panicked, Unknown),
                (vec![(after(Setup), Cancel)], 1, &[], Stopped, Clean),
                (vec![(At(Read), first_expires())], 8, FIRST, Drained, Clean),
                (vec![(At(Read), pass_expires())], 2, &[], Stopped, Clean),
                (vec![(At(Read), Change)], 2, &[], Stopped, Clean),
                (vec![(At(Read), Cancel)], 2, &[], Stopped, Clean),
                (vec![(At(Read), Refuse(Stop))], 2, &[], ReadFailed, Clean),
                (vec![(At(Read), Panic)], 2, &[], Panicked, Clean),
                (vec![(after(Read), Tick(None))], 2, &[], Stopped, Clean),
                // During a check, whose refusal hides nothing.
                (
                    vec![(At(Check(1)), first_expires())],
                    8,
                    LAST,
                    Drained,
                    Clean,
                ),
                (vec![(At(Check(1)), Cancel)], 3, &[], Stopped, Clean),
                (
                    vec![(At(Check(1)), Refuse(Discard))],
                    8,
                    DENIED,
                    Drained,
                    Clean,
                ),
                (vec![(At(Check(1)), Refuse(Stop))], 3, &[], Stopped, Clean),
                (
                    vec![(At(Check(1)), Refuse(PassLost))],
                    3,
                    &[],
                    Stopped,
                    Clean,
                ),
                (vec![(At(Check(1)), Panic)], 3, &[], Panicked, Clean),
                (
                    vec![
                        (At(Check(2)), Refuse(Discard)),
                        (after(Check(2)), Tick(None)),
                    ],
                    6,
                    &[],
                    Stopped,
                    Clean,
                ),
                // During validation and the final reads.
                (
                    vec![(At(Validate(1)), first_expires())],
                    8,
                    LAST,
                    Drained,
                    Clean,
                ),
                (
                    vec![(At(Validate(1)), Refuse(Discard))],
                    8,
                    LAST,
                    Drained,
                    Clean,
                ),
                (
                    vec![(At(Validate(1)), Refuse(Stop))],
                    4,
                    &[],
                    Stopped,
                    Clean,
                ),
                (vec![(At(Validate(1)), Panic)], 4, &[], Panicked, Clean),
                (
                    vec![(after(Validate(1)), pass_expires())],
                    4,
                    &[],
                    Stopped,
                    Clean,
                ),
                (
                    vec![(after(Validate(1)), Tick(None))],
                    4,
                    &[],
                    Stopped,
                    Clean,
                ),
                (vec![(after(Validate(1)), Change)], 4, &[], Stopped, Clean),
                (vec![(after(Validate(1)), Cancel)], 4, &[], Stopped, Clean),
                (
                    vec![
                        (At(Validate(1)), Refuse(Discard)),
                        (after(Validate(1)), Change),
                    ],
                    4,
                    &[],
                    Stopped,
                    Clean,
                ),
                // What was decided before stands.
                (vec![(after(Validate(2)), Cancel)], 7, &[], Stopped, Clean),
                // Failed removal shows whatever ended the work.
                (
                    vec![(At(Remove), Refuse(Stop))],
                    8,
                    &[],
                    Drained,
                    Incomplete,
                ),
                (
                    vec![(At(Check(1)), Cancel), (At(Remove), Refuse(Stop))],
                    3,
                    &[],
                    Stopped,
                    Incomplete,
                ),
                (
                    vec![(At(Check(1)), Panic), (At(Remove), Refuse(Stop))],
                    3,
                    &[],
                    Panicked,
                    Incomplete,
                ),
            ];
            for (events, reached, skipped, end, cleanup) in cases {
                let case = format!("{events:?}");
                let world = World::new();
                let release = world.hold(Clock(None));
                for (point, event) in events {
                    world.on(point, event);
                }
                let (plan, notice) = Plan::new(Mode::Full, LIMITS, &world).with_notice();
                let outcome = run_plan(
                    plan,
                    &world,
                    |producer| {
                        let producer = producer.expect("a worker");
                        let first = row(producer, &world, 1);
                        world.set(START + 10);
                        [first, row(producer, &world, 2)]
                    },
                    || {
                        drop(release);
                        notice.recv_timeout(PATIENCE)
                    },
                );
                assert_eq!(outcome.listing, [1, 2], "{case}");
                assert_eq!((outcome.end, outcome.cleanup), (end, cleanup), "{case}");
                let noticed = match end {
                    Panicked => Err(RecvTimeoutError::Disconnected),
                    _ => Ok((end, cleanup)),
                };
                assert_eq!(outcome.after_close, noticed, "{case}");
                let mut expected = ALL[..reached].to_vec();
                expected.retain(|step| !skipped.contains(step));
                // Everything is released before a finished setup is removed.
                let removed = reached > 0 && end != SetupFailed && cleanup != Unknown;
                if removed {
                    expected.push(Remove);
                    assert_eq!(world.steps(|_| true).last(), Some(&Remove), "{case}");
                }
                let steps = world.steps(|step| !matches!(step, Close(..)));
                assert_eq!(steps, expected, "{case}");
                // Each object goes once, just before its own place.
                let closed = world.steps(|step| matches!(step, Close(..)));
                assert_eq!(closed, [Close(1, 2), Close(2, 1)], "{case}");
                world.assert_settled();
            }
        });
    }

    /// What each clock read of a recovering worker adds.
    pub const STRIDE: u64 = 10;
    /// Jobs get 200 ticks apart, so all of them outlive the first pass.
    const AGES: Limits = Limits {
        tickets: 4,
        observation_age: 5000,
        pass_age: 1000,
    };

    /// After two demands one wait is due, which is over one clock read later.
    pub const RECOVERY: Recovery = Recovery {
        policy: Policy {
            pair: 50,
            lifetime: 100,
            quiet: 15,
            cooldown: 15,
            cap: 15,
        },
        max_wait: 50,
    };

    /// Later than the age of any pass from before it, but of no job.
    fn later() -> Event {
        Tick(Some(START + 2000))
    }

    /// Happens the third time its point is reached.
    fn third(event: Event) -> Event {
        Defer(Box::new(Defer(Box::new(event))))
    }

    /// Runs with a `Recovery` and gives all steps from the first read to the
    /// removal, and the end. All `jobs` are offered before the worker's first
    /// clock read. The input is closed then, or stays open until `open`.
    fn recover(
        world: &World,
        limits: Limits,
        jobs: u32,
        open: Option<Step>,
        events: Vec<(Point, Event)>,
    ) -> (Vec<Step>, End) {
        let release = Cell::new(Some(world.hold(Clock(None))));
        let reached = open.map(|step| world.signal(At(step)));
        for (point, event) in events {
            world.on(point, event);
        }
        let mut recovery = RECOVERY;
        if open.is_none() {
            // Finding the input closed takes one more clock read, and there
            // must be something left to wait for after it.
            recovery.policy.quiet += STRIDE;
        }
        let plan = Plan::new(Mode::Full, limits, world).with_recovery(Some(recovery));
        let outcome = run_plan(
            plan,
            world,
            |producer| {
                let producer = producer.expect("a valid recovery");
                for number in 1..=jobs {
                    world.set(START + 200 * u64::from(number - 1));
                    assert_eq!(row(producer, world, number), number.into());
                }
                if let Some(reached) = reached {
                    drop(release.take());
                    wait(&reached);
                }
            },
            || drop(release.take()),
        );
        assert_eq!(outcome.cleanup, Cleanup::Clean);
        // Every object is released once, and before the setup is removed.
        assert_eq!(world.steps(|_| true).last(), Some(&Remove));
        let closed = world.steps(|step| matches!(step, Close(..)));
        assert_eq!(closed.len(), jobs as usize);
        world.assert_settled();
        let steps = world.steps(|step| !matches!(step, Close(..) | Setup | Remove));
        (steps, outcome.end)
    }

    fn striding() -> World {
        World {
            stride: STRIDE,
            ..World::new()
        }
    }

    #[test]
    fn a_missing_or_lost_first_pass_is_replaced_for_the_next_two_jobs() {
        bounded(|| {
            const MISSING: &[Step] = &[Read];
            const BETWEEN: &[Step] = &[Read, Check(1), Validate(1), Accept(1, 1)];
            const CHECKED: &[Step] = &[Read, Check(1)];
            const VALIDATED: &[Step] = &[Read, Check(1), Validate(1)];
            // What happens, and the steps before the first demand.
            let cases = || {
                [
                    (vec![(At(Read), Refuse(Discard))], MISSING),
                    // The read says it succeeded.
                    (vec![(At(Read), Change)], MISSING),
                    (vec![(At(Read), later())], MISSING),
                    // Before a job is touched.
                    (vec![(Clock(Some(Accept(1, 1))), Change)], BETWEEN),
                    (vec![(Clock(Some(Accept(1, 1))), later())], BETWEEN),
                    // During its check, whose refusal hides nothing.
                    (vec![(At(Check(1)), Refuse(PassLost))], CHECKED),
                    (
                        vec![(At(Check(1)), Refuse(Discard)), (At(Check(1)), Change)],
                        CHECKED,
                    ),
                    (
                        vec![(At(Check(1)), Refuse(Discard)), (At(Check(1)), later())],
                        CHECKED,
                    ),
                    (vec![(At(Check(1)), Change)], VALIDATED),
                    // During its validation and the final reads.
                    (vec![(At(Validate(1)), Refuse(PassLost))], VALIDATED),
                    (
                        vec![
                            (At(Validate(1)), Refuse(Discard)),
                            (At(Validate(1)), Change),
                        ],
                        VALIDATED,
                    ),
                    (vec![(Clock(Some(Validate(1))), Change)], VALIDATED),
                    (vec![(Clock(Some(Validate(1))), later())], VALIDATED),
                ]
            };
            for closes in [true, false] {
                for (events, before) in cases() {
                    let case = format!("{events:?}, closes {closes}");
                    // The first job is no demand once it was touched.
                    let a = if before == MISSING { 1 } else { 2 };
                    let b = a + 1;
                    let last = Accept(b.into(), b);
                    let open = (!closes).then_some(last);
                    let (steps, end) = recover(&striding(), AGES, b, open, events);
                    let after = [
                        Qualify(a),
                        Qualify(b),
                        Reread,
                        Check(a),
                        Validate(a),
                        Accept(a.into(), a),
                        Check(b),
                        Validate(b),
                        last,
                    ];
                    assert_eq!(steps, [before, &after].concat(), "{case}");
                    assert_eq!(end, End::Drained, "{case}");
                }
            }
        });
    }

    #[test]
    fn a_recovering_worker_still_ends_for_good() {
        const LOST: (Point, Event) = (At(Check(1)), Change);
        const ALL: [Step; 8] = [
            Read,
            Check(1),
            Validate(1),
            Qualify(2),
            Qualify(3),
            Reread,
            Check(2),
            Validate(2),
        ];
        use End::*;
        bounded(|| {
            // The demand and the start of its wait read the clock before this.
            let in_wait = |event| (Clock(Some(Qualify(3))), third(event));
            // Events, how many of all steps are reached, and the end.
            let cases = || {
                vec![
                    (vec![(At(Setup), Exhaust)], 0, Stopped),
                    (vec![(At(Read), Refuse(Stop))], 1, Stopped),
                    (vec![(At(Read), Cancel)], 1, Stopped),
                    (vec![(At(Read), Exhaust)], 1, Stopped),
                    (vec![(Clock(Some(Read)), Tick(None))], 1, Stopped),
                    (vec![(At(Check(1)), Refuse(Stop))], 2, Stopped),
                    (
                        vec![(At(Check(1)), Refuse(PassLost)), (At(Check(1)), Exhaust)],
                        2,
                        Stopped,
                    ),
                    (vec![(At(Check(1)), Exhaust)], 3, Stopped),
                    (vec![(At(Check(1)), Cancel)], 2, Stopped),
                    // After the pass was only lost.
                    (
                        vec![(At(Check(1)), later()), (At(Qualify(2)), Tick(Some(START)))],
                        4,
                        Stopped,
                    ),
                    (vec![LOST, (At(Qualify(2)), Exhaust)], 4, Stopped),
                    (vec![LOST, (At(Qualify(2)), Refuse(Stop))], 4, Stopped),
                    (vec![LOST, (At(Qualify(2)), Cancel)], 4, Stopped),
                    (vec![LOST, (At(Qualify(2)), Panic)], 4, Panicked),
                    // Once the wait of the pair has begun.
                    (vec![LOST, in_wait(Cancel)], 5, Stopped),
                    (vec![LOST, in_wait(Exhaust)], 5, Stopped),
                    // No failure or change leads to a third read.
                    (vec![LOST, (At(Reread), Refuse(Discard))], 6, ReadFailed),
                    (vec![LOST, (At(Reread), Change)], 6, ReadFailed),
                    (vec![LOST, (At(Reread), Refuse(Stop))], 6, Stopped),
                    (vec![LOST, (At(Reread), Tick(None))], 6, Stopped),
                    (vec![LOST, (At(Reread), Cancel)], 6, Stopped),
                    (vec![LOST, (At(Reread), Panic)], 6, Panicked),
                    // Its age counts from before the read.
                    (vec![LOST, (At(Reread), later())], 6, Stopped),
                    (vec![LOST, (At(Check(2)), Refuse(PassLost))], 7, Stopped),
                    (vec![LOST, (At(Check(2)), Change)], 8, Stopped),
                ]
            };
            // An open input shows that the worker ends without it.
            for open in [None, Some(Remove)] {
                for (events, reached, expected) in cases() {
                    let case = format!("{events:?}, open until {open:?}");
                    let (steps, end) = recover(&striding(), AGES, 3, open, events);
                    assert_eq!(steps, ALL[..reached], "{case}");
                    assert_eq!(end, expected, "{case}");
                }
            }
        });
    }

    #[test]
    fn without_two_demands_nothing_is_read_again() {
        const MISSING: (Point, Event) = (At(Read), Refuse(Discard));
        use End::*;
        bounded(|| {
            let one = Limits { tickets: 1, ..AGES };
            let skip = |number| (At(Qualify(number)), Refuse(Discard));
            let change = || (Clock(Some(Qualify(2))), Defer(Box::new(Change)));
            let exhaust = (Clock(Some(Qualify(1))), Defer(Box::new(Exhaust)));
            // (limits, jobs, input open until, events, steps, end)
            let cases = vec![
                (
                    AGES,
                    1,
                    None,
                    vec![MISSING],
                    &[Read, Qualify(1)][..],
                    NoPass,
                ),
                (
                    AGES,
                    1,
                    None,
                    vec![MISSING, exhaust],
                    &[Read, Qualify(1)],
                    Stopped,
                ),
                (
                    AGES,
                    2,
                    None,
                    vec![MISSING, skip(1)],
                    &[Read, Qualify(1), Qualify(2)],
                    NoPass,
                ),
                (
                    AGES,
                    1,
                    None,
                    vec![(At(Check(1)), Refuse(PassLost))],
                    &[Read, Check(1)],
                    NoPass,
                ),
                // A change makes a pair wait longer, but only for an open input.
                (
                    AGES,
                    2,
                    None,
                    vec![MISSING, change()],
                    &[Read, Qualify(1), Qualify(2)],
                    NoPass,
                ),
                (
                    AGES,
                    2,
                    Some(Accept(2, 2)),
                    vec![MISSING, change()],
                    &[
                        Read,
                        Qualify(1),
                        Qualify(2),
                        Reread,
                        Check(1),
                        Validate(1),
                        Accept(1, 1),
                        Check(2),
                        Validate(2),
                        Accept(2, 2),
                    ],
                    Drained,
                ),
                // One place can use a first pass but never has a pair, so the
                // worker does not wait for the input.
                (
                    one,
                    1,
                    None,
                    vec![],
                    &[Read, Check(1), Validate(1), Accept(1, 1)],
                    Drained,
                ),
                (one, 1, Some(Remove), vec![MISSING], &[Read], NoPass),
                (
                    one,
                    1,
                    Some(Remove),
                    vec![(At(Check(1)), Refuse(PassLost))],
                    &[Read, Check(1)],
                    NoPass,
                ),
            ];
            for (limits, jobs, open, events, expected, end) in cases {
                let case = format!("{events:?}, {} places", limits.tickets);
                let ended = recover(&striding(), limits, jobs, open, events);
                assert_eq!(ended, (expected.to_vec(), end), "{case}");
            }
        });
    }

    /// With a closed input, the wait of the pair ends 295 ticks after the start,
    /// or 495 if a third job was offered. With an open one it ends 10 earlier.
    #[test]
    fn a_due_pair_still_finds_its_input_closed_or_takes_the_next_job() {
        const PAIRED: &[Step] = &[Read, Qualify(1), Qualify(2)];
        const REPLACED: &[Step] = &[
            Read,
            Qualify(1),
            Qualify(2),
            Reread,
            Check(1),
            Validate(1),
            Accept(1, 1),
            Check(2),
            Validate(2),
            Accept(2, 2),
        ];
        // As the worker first asks how long the pair must wait.
        let at = Clock(Some(Qualify(2)));
        let events = move |ticks, changes| {
            let mut events = vec![
                (At(Read), Refuse(Discard)),
                (at, Defer(Box::new(Tick(Some(START + ticks))))),
            ];
            if changes {
                events.push((at, Defer(Box::new(Change))));
            }
            events
        };
        bounded(move || {
            let last = Some(Accept(2, 2));
            for (jobs, open, ticks, changes, expected, end) in [
                // Just before, at and after the end of the wait.
                (2, None, 294, true, PAIRED, End::NoPass),
                (2, None, 295, true, PAIRED, End::NoPass),
                (2, None, 300, true, PAIRED, End::NoPass),
                (2, None, 300, false, REPLACED, End::Drained),
                (2, last, 300, true, REPLACED, End::Drained),
                // The third is released, as it is before the wait ends.
                (3, None, 500, false, REPLACED, End::Drained),
            ] {
                let case = format!("{jobs} jobs, {ticks}, {changes}, open until {open:?}");
                let ended = recover(&striding(), AGES, jobs, open, events(ticks, changes));
                assert_eq!(ended, (expected.to_vec(), end), "{case}");
            }
        });
    }

    #[test]
    fn a_run_that_ends_as_a_wait_is_measured_takes_no_other_job() {
        bounded(|| {
            for ends in [Cancel, Exhaust] {
                let case = format!("{ends:?}");
                let world = striding();
                let at = Clock(Some(Qualify(2)));
                let events = vec![(At(Read), Refuse(Discard)), (at, Defer(Box::new(ends)))];
                let (_, end) = recover(&world, AGES, 3, None, events);
                assert_eq!(end, End::Stopped, "{case}");
                // The held pair goes first, and the third with the channel.
                let closed = world.steps(|step| matches!(step, Close(..)));
                assert_eq!(closed, [Close(1, 3), Close(2, 2), Close(3, 1)], "{case}");
            }
        });
    }

    #[test]
    fn a_clock_that_stands_still_ends_the_wait_after_one_timeout() {
        bounded(|| {
            for open in [None, Some(Remove)] {
                let world = World::new();
                let missing = vec![(At(Read), Refuse(Discard))];
                let ended = recover(&world, AGES, 2, open, missing);
                let steps = vec![Read, Qualify(1), Qualify(2)];
                assert_eq!(ended, (steps, End::Stopped), "open until {open:?}");
            }
        });
    }

    #[test]
    fn a_long_wait_ends_early_only_if_the_other_side_goes() {
        bounded(|| {
            let (kept, woken) = sync_channel(0);
            assert!(wait_out(&woken, RESERVE + Duration::from_millis(1)));
            // Gone during the wait, or just before it if this thread is late.
            let (sender, started) = channel();
            let waiter = thread::spawn(move || {
                sender.send(()).unwrap();
                let whole = wait_out(&woken, PATIENCE);
                (whole, woken)
            });
            wait(&started);
            drop(kept);
            let (whole, woken) = waiter.join().unwrap();
            assert!(!whole);
            // Gone before it. The reserve alone is slept all the same.
            assert!(!wait_out(&woken, PATIENCE));
            assert!(wait_out(&woken, RESERVE));
        });
    }

    /// The clock stands still until the wait is over, so all of it is left when
    /// it starts, which is twice the reserve.
    #[test]
    fn the_long_last_wait_of_a_pair_outlives_the_input_but_not_the_run() {
        const WAIT: u64 = 2 * RESERVE.as_micros() as u64;
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Ends {
            Normally,
            Cancelled,
            Panicking,
        }
        use Ends::*;
        const PAIRED: &[Step] = &[Setup, Read, Qualify(1), Qualify(2)];
        const REPLACED: &[Step] = &[
            Reread,
            Check(1),
            Close(1, 2),
            Validate(1),
            Accept(1, 1),
            Check(2),
            Close(2, 1),
            Validate(2),
            Accept(2, 2),
            Remove,
        ];
        const RELEASED: &[Step] = &[Close(1, 2), Close(2, 1), Remove];
        bounded(|| {
            for (ends, expected, after) in [
                (Normally, Ok((End::Drained, Cleanup::Clean)), REPLACED),
                (Cancelled, Ok((End::Stopped, Cleanup::Clean)), RELEASED),
                (Panicking, Err(Some(Panicking)), RELEASED),
            ] {
                let world = World::new();
                world.on(At(Read), Refuse(Discard));
                let release = world.hold(Clock(None));
                // After the demand, the third read is the last before the wait
                // and the fourth is the first after it.
                let at = Clock(Some(Qualify(2)));
                let (sender, waits) = channel();
                world.on(at, third(Signal(sender)));
                if ends != Normally {
                    // However late the owner is, the clock goes on only after
                    // it stopped the run, never on its own.
                    world.on(at, third(Defer(Box::new(UntilStopped))));
                }
                world.on(at, third(Defer(Box::new(Tick(Some(START + WAIT))))));
                let limits = Limits {
                    observation_age: 2 * WAIT,
                    pass_age: 2 * WAIT,
                    ..LIMITS
                };
                let policy = Policy {
                    pair: WAIT,
                    lifetime: 2 * WAIT,
                    quiet: WAIT,
                    cooldown: WAIT,
                    cap: WAIT,
                };
                let max_wait = WAIT;
                let recovery = Recovery { policy, max_wait };
                let plan = Plan::new(Mode::Full, limits, &world).with_recovery(Some(recovery));
                let result = catch_unwind(AssertUnwindSafe(|| {
                    run_plan(
                        plan,
                        &world,
                        |producer| {
                            let producer = producer.expect("a valid recovery");
                            row(producer, &world, 1);
                            row(producer, &world, 2);
                        },
                        || {
                            drop(release);
                            wait(&waits);
                            match ends {
                                Normally => {}
                                Cancelled => world.cancelled.store(true, SeqCst),
                                Panicking => resume_unwind(Box::new(ends)),
                            }
                        },
                    )
                }));
                // Any other panic has another payload.
                let ended = result
                    .map(|outcome| (outcome.end, outcome.cleanup))
                    .map_err(|panic| panic.downcast_ref().copied());
                assert_eq!(ended, expected, "{ends:?}");
                // Only a wait that was over before the owner acted sees the stop.
                let steps = world.steps(|step| *step != SawStop);
                assert_eq!(steps, [PAIRED, after].concat(), "{ends:?}");
                world.assert_settled();
            }
        });
    }

    #[test]
    fn a_slow_replacement_still_serves_the_younger_job() {
        bounded(|| {
            let limits = Limits {
                observation_age: 500,
                ..AGES
            };
            let events = vec![
                (At(Read), Refuse(Discard)),
                (At(Reread), Tick(Some(START + 550))),
            ];
            let (steps, end) = recover(&striding(), limits, 2, None, events);
            assert_eq!(steps[3..], [Reread, Check(2), Validate(2), Accept(2, 2)]);
            assert_eq!(end, End::Drained);
        });
    }

    #[test]
    fn a_lone_demand_expires_and_a_later_pair_and_its_successors_are_served() {
        bounded(|| {
            let world = striding();
            world.on(At(Read), Refuse(Discard));
            let (sender, expired) = channel();
            // The demand, the start of its wait and then the end of that.
            world.on(Clock(Some(Qualify(1))), third(later()));
            world.on(Clock(Some(Qualify(1))), third(Signal(sender)));
            let release = world.hold(At(Qualify(2)));
            let replaced = world.signal(At(Accept(3, 3)));
            let outcome = run_plan(
                Plan::new(Mode::Full, AGES, &world).with_recovery(Some(RECOVERY)),
                &world,
                |producer| {
                    let producer = producer.expect("a valid recovery");
                    row(producer, &world, 1);
                    wait(&expired);
                    row(producer, &world, 2);
                    row(producer, &world, 3);
                    drop(release);
                    wait(&replaced);
                    row(producer, &world, 4);
                },
                || (),
            );
            assert_eq!(outcome.end, End::Drained);
            let accepted = [Accept(2, 2), Accept(3, 3), Accept(4, 4)];
            assert_eq!(world.accepted(), accepted);
            let reads = world.steps(|step| matches!(step, Read | Reread | Qualify(_)));
            let expected = [Read, Qualify(1), Qualify(2), Qualify(3), Reread];
            assert_eq!(reads, expected);
            world.assert_settled();
        });
    }

    /// Nothing may be decided, and the worker must be gone while the listing
    /// still goes on.
    #[test]
    fn optional_work_can_end_long_before_the_listing() {
        bounded(|| {
            for (point, event, end) in [
                (At(Write(2)), Tick(None), End::Stopped),
                (At(Write(2)), Cancel, End::Stopped),
                (At(Read), Refuse(Stop), End::ReadFailed),
                (At(Check(1)), Panic, End::Panicked),
            ] {
                let world = World::new();
                let by_listing = point == At(Write(2));
                let cancels = matches!(event, Cancel);
                world.on(point, event);
                let removed = world.signal(At(Remove));
                let checking = by_listing.then(|| {
                    let checking = world.signal(At(Check(1)));
                    world.on(At(Check(1)), UntilStopped);
                    checking
                });
                let outcome = run(
                    &world,
                    2,
                    |producer| {
                        assert_eq!(row(producer, &world, 1), 1);
                        if let Some(checking) = checking {
                            wait(&checking);
                            assert_eq!(row(producer, &world, 2), 2);
                            assert!(producer.sender.is_none());
                        }
                        wait(&removed);
                        // By the worker itself, before anything is offered to it.
                        assert!(world.shared().stopped());
                        let next = visit(producer, &world, 3, true, true);
                        assert_eq!((next.keep_listing, next.written), (!cancels, !cancels));
                        let id = if by_listing { 3 } else { 2 };
                        assert_eq!(next.id.map(NonZeroU64::get), (!cancels).then_some(id));
                        assert!(producer.sender.is_none());
                    },
                    || (),
                );
                assert_eq!((outcome.end, outcome.cleanup), (end, Cleanup::Clean));
                assert_eq!(world.accepted(), []);
                world.assert_settled();
            }
        });
    }

    #[test]
    fn an_offer_the_channel_refuses_is_dropped_without_waiting() {
        bounded(|| {
            // Nobody receives, or nobody can any more.
            for connected in [true, false] {
                let world = World::new();
                let owner = Owner::new(Mode::Full, LIMITS, &world).unwrap();
                let (sender, receiver) = sync_channel(0);
                let _receiver = connected.then_some(receiver);
                let mut producer = Producer {
                    owner: &owner,
                    sender: Some(sender),
                };
                assert_eq!(row(&mut producer, &world, 1), 1);
                assert_eq!(world.shared().stopped(), !connected);
                assert_eq!(producer.sender.is_some(), connected);
                assert_eq!(row(&mut producer, &world, 2), 2);
                let second = Close(2, usize::from(connected));
                assert_eq!(world.steps(|_| true), [Close(1, 1), second]);
                assert_eq!(world.shared().held(), 0);
            }
        });
    }

    #[test]
    fn an_idle_worker_ends_with_the_listing_and_not_with_the_run() {
        bounded(|| {
            for cancel in [false, true] {
                let world = World::new();
                let idle = world.signal(At(Accept(1, 1)));
                let removed = world.signal(At(Remove));
                let limits = Limits {
                    tickets: 1,
                    ..LIMITS
                };
                // Nobody is left to take the notice, which must not matter.
                let (plan, _) = Plan::new(Mode::Full, limits, &world).with_notice();
                let outcome = run_plan(
                    plan,
                    &world,
                    |producer| {
                        assert_eq!(row(producer.expect("a worker"), &world, 1), 1);
                        wait(&idle);
                        world.cancelled.store(cancel, SeqCst);
                    },
                    // Before the join, and without another visit.
                    || wait(&removed),
                );
                let end = if cancel { End::Stopped } else { End::Drained };
                assert_eq!((outcome.end, outcome.cleanup), (end, Cleanup::Clean));
                assert_eq!(world.accepted(), [Accept(1, 1)]);
                world.assert_settled();
            }
        });
    }

    /// The waits stand for another thread that reads the notice meanwhile.
    #[test]
    fn a_notice_follows_the_removal_but_not_the_join() {
        bounded(|| {
            let world = World::new();
            let removing = world.signal(At(Remove));
            let release = world.hold(At(Remove));
            let (plan, notice) = Plan::new(Mode::Full, LIMITS, &world).with_notice();
            let outcome = run_plan(
                plan,
                &world,
                |producer| row(producer.expect("a worker"), &world, 1),
                || {
                    wait(&removing);
                    // The last answer is long known, but not how the work ends.
                    assert_eq!(world.accepted(), [Accept(1, 1)]);
                    assert_eq!(notice.try_recv(), Err(TryRecvError::Empty));
                    // Too late to show in the notice, which so proves no success.
                    world.cancelled.store(true, SeqCst);
                    drop(release);
                    let noticed = notice.recv_timeout(PATIENCE);
                    let after = notice.recv_timeout(PATIENCE);
                    assert_eq!(after, Err(RecvTimeoutError::Disconnected));
                    noticed
                },
            );
            let ended = (End::Drained, Cleanup::Clean);
            assert_eq!(outcome.after_close, Ok(ended));
            assert_eq!((outcome.end, outcome.cleanup), ended);
            world.assert_settled();
        });
    }

    #[test]
    fn a_panic_on_the_listing_thread_stops_blocked_work_and_joins_it() {
        bounded(|| {
            for (panics, blocked) in [
                ("listing", Setup),
                ("listing", Check(1)),
                ("after close", Setup),
                ("after close", Check(1)),
            ] {
                let world = World::new();
                let arrived = world.signal(At(blocked));
                // Goes on only once the panic has stopped it.
                world.on(At(blocked), UntilStopped);
                let result = catch_unwind(AssertUnwindSafe(|| {
                    run(
                        &world,
                        2,
                        |producer| {
                            row(producer, &world, 1);
                            row(producer, &world, 2);
                            wait(&arrived);
                            if panics == "listing" {
                                resume_unwind(Box::new(panics));
                            }
                        },
                        || resume_unwind(Box::new(panics)),
                    )
                }));
                let panic = result.err().expect("the panic is resumed");
                assert_eq!(panic.downcast_ref(), Some(&panics));
                let steps = world.steps(|step| !matches!(step, Setup | Read | Check(1)));
                let expected = [SawStop, Close(1, 2), Close(2, 1), Remove];
                assert_eq!(steps, expected, "{panics} at {blocked:?}");
                world.assert_settled();
            }
        });
    }
}

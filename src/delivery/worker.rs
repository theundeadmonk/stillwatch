//! Checking written startup rows on one other thread.
//!
//! This module is test-only, like its parent, whose rules it keeps. It adds a
//! thread, one bounded channel into it and the order in which both end. The
//! listing thread never waits for the worker until the listing and the step
//! after it are done. An observation holds one permit from its admission to
//! its decision, so the channel needs no other bound and never fills.
//!
//! Decisions are made on the worker and nothing comes back but how it ended.
//! It sets up only for a first job that is still young, reads one pass and
//! never replaces it. Nothing here can interrupt a supplied step, so a blocked
//! one delays the join for as long as it blocks.

use super::{Context, Envelope, Evidence, Job, Limits, Owner, Pass, Reads, Refusal, Shared, Visit};
use crate::inspect::Mode;
use std::{
    io, iter,
    marker::PhantomData,
    num::NonZeroU64,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::Ordering::SeqCst,
        mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
    },
    thread::{self, Builder},
};

/// What the worker checks with. It is made, used and removed on the worker,
/// so it need not be `Send`. Its steps must not reenter the run or keep an
/// object.
pub trait Backend<P> {
    type Marker;
    /// Reads the one pass. False if it is not complete.
    fn read(&mut self) -> bool;
    /// Checks one object against that pass.
    fn check(&mut self, object: &P) -> Result<Self::Marker, Refusal>;
    /// Any slow validation of an answer, after its object was released.
    fn validate(&mut self, marker: &Self::Marker) -> Result<(), Refusal>;
    /// Undoes the setup and returns whether nothing is left of it. Also runs
    /// while a panic unwinds, so neither this nor a destructor may panic.
    fn remove(self) -> bool;
}

/// How optional work ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// The mode or the limits allow no worker.
    Bypassed,
    /// The thread could not be created.
    NotSpawned,
    /// The input was closed and every job was decided.
    Drained,
    /// The run was cancelled, or its clock, scope or pass was lost.
    Stopped,
    SetupFailed,
    ReadFailed,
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
        if shared.stopped.load(SeqCst) {
            self.sender = None;
        }
        Visited {
            keep_listing,
            written,
            id,
        }
    }
}

/// Ends optional work when dropped.
struct StopOnDrop<'a>(&'a Shared);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// The worker's setup, removed once when dropped, and where to report that.
struct Installed<'a, P, B: Backend<P>> {
    backend: Option<B>,
    cleanup: &'a Mutex<Cleanup>,
    objects: PhantomData<fn(&P)>,
}

impl<P, B: Backend<P>> Installed<'_, P, B> {
    fn report(&self, cleanup: Cleanup) {
        *self.cleanup.lock().unwrap_or_else(PoisonError::into_inner) = cleanup;
    }
}

impl<P, B: Backend<P>> Drop for Installed<'_, P, B> {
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

/// The inputs of one run.
pub struct Plan<'a> {
    mode: Mode,
    limits: Limits,
    reads: &'a (dyn Reads + Sync),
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
            fail_spawn: false,
        }
    }

    /// Runs `listing` and then `after_close` on this thread, each once, and
    /// joins the worker after both. The input is closed between them. A panic
    /// in either ends optional work and is resumed after the join.
    ///
    /// `listing` gets no producer if there can be no worker, and must then
    /// report without one. If only the thread is missing, it gets one that
    /// still numbers its rows.
    ///
    /// `setup` runs on the worker, at most once. If it fails, it says what it
    /// left behind. `observe` gets each accepted row's number and marker after
    /// the decision, on the worker, and must neither block nor panic.
    pub fn run<P: Send, B: Backend<P>, R, T>(
        self,
        setup: impl FnOnce() -> Result<B, Cleanup> + Send,
        observe: impl FnMut(NonZeroU64, B::Marker) + Send,
        listing: impl FnOnce(Option<&mut Producer<'_, P>>) -> R,
        after_close: impl FnOnce() -> T,
    ) -> Outcome<R, T> {
        let Self {
            mode,
            limits,
            reads,
            fail_spawn,
        } = self;
        let small = u8::try_from(limits.tickets).is_ok();
        let Some(owner) = small.then(|| Owner::new(mode, limits, reads)).flatten() else {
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
            let work = {
                let (shared, cleanup) = (Arc::clone(shared), &cleanup);
                move || {
                    let context = Context::new(reads, limits, shared);
                    serve(receiver, context, cleanup, setup, observe)
                }
            };
            let worker = if fail_spawn {
                // As a real failure does, with the receiver in it.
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
            // Dropped before the sender if either step below panics, so that
            // the worker does not take the closed input for a normal end.
            let unwinding = StopOnDrop(shared);
            let listing = listing(Some(&mut producer));
            drop(producer);
            let after_close = after_close();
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
fn serve<P, B: Backend<P>>(
    receiver: Receiver<Envelope<P>>,
    context: Context,
    cleanup: &Mutex<Cleanup>,
    setup: impl FnOnce() -> Result<B, Cleanup>,
    mut observe: impl FnMut(NonZeroU64, B::Marker),
) -> End {
    // Locals drop in reverse order, and before any parameter.
    let mut installed = Installed {
        backend: None,
        cleanup,
        objects: PhantomData,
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
    if !backend.read() {
        return End::ReadFailed;
    }
    // Every evaluation, so also the first right below, starts by rechecking
    // the pass and whether the run goes on.
    context.pass.set(Some(pass));

    let rest = receiver.iter().map(|envelope| context.bind(envelope));
    for job in iter::once(first).chain(rest) {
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
        if !live {
            return End::Stopped;
        }
    }
    context.end()
}

#[cfg(test)]
pub mod tests {
    use super::{super::Refusal::*, *};
    use std::{
        panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
        rc::Rc,
        sync::{
            OnceLock,
            atomic::{AtomicBool, AtomicU64, AtomicUsize},
            mpsc::{RecvTimeoutError, Sender, channel},
        },
        thread::ThreadId,
        time::{Duration, Instant},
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
    const PATIENCE: Duration = Duration::from_secs(10);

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
        Check(u32),
        Validate(u32),
        Accept(u64, u32),
        Remove,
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
        Panic,
        Signal(Sender<()>),
        Wait(Receiver<()>),
        UntilStopped,
    }
    use Event::*;

    struct World {
        listing: ThreadId,
        tick: Mutex<Option<u64>>,
        clocks: AtomicUsize,
        generation: AtomicU64,
        cancelled: AtomicBool,
        /// Each happens once, in order.
        events: Mutex<Vec<(Point, Event)>>,
        /// The worker's last step.
        last: Mutex<Option<Step>>,
        log: Mutex<Vec<Step>>,
        shared: OnceLock<Arc<Shared>>,
        /// Whether `UntilStopped` saw the stop, as a panic may hide that it
        /// did not.
        saw_stop: AtomicBool,
    }

    impl World {
        /// For runs listed on this thread.
        fn new() -> Self {
            Self {
                listing: thread::current().id(),
                tick: Mutex::new(Some(START)),
                clocks: AtomicUsize::new(0),
                generation: AtomicU64::new(0),
                cancelled: AtomicBool::new(false),
                events: Mutex::default(),
                last: Mutex::default(),
                log: Mutex::default(),
                shared: OnceLock::new(),
                saw_stop: AtomicBool::new(false),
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
                    // Unwinds without the panic hook's message.
                    Panic => resume_unwind(Box::new(())),
                    Signal(sender) => _ = sender.send(()),
                    Wait(receiver) => wait(&receiver),
                    UntilStopped => {
                        let deadline = Instant::now() + PATIENCE;
                        while !self.shared().stopped.load(SeqCst) {
                            assert!(Instant::now() < deadline, "never stopped");
                            thread::yield_now();
                        }
                        self.saw_stop.store(true, SeqCst);
                    }
                }
            }
            refusal
        }

        /// One step of the worker.
        fn reach(&self, step: Step) -> Option<Refusal> {
            *self.last.lock().unwrap() = Some(step);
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
            assert_eq!(self.shared().held.load(SeqCst), 0);
            assert_eq!(Arc::strong_count(self.shared.get().unwrap()), 1);
        }
    }

    impl Reads for World {
        fn tick(&self) -> Option<u64> {
            self.clocks.fetch_add(1, SeqCst);
            if thread::current().id() != self.listing {
                let last = *self.last.lock().unwrap();
                self.fire(Clock(last));
            }
            *self.tick.lock().unwrap()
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
            let held = self.world.shared().held.load(SeqCst);
            let mut log = self.world.log.lock().unwrap();
            log.push(Close(self.number, held));
        }
    }

    /// Answers with each object's own number.
    struct Fake<'a> {
        world: &'a World,
        thread: ThreadId,
        /// Keeps it from being `Send`.
        _local: Rc<()>,
    }

    impl<'a> Fake<'a> {
        fn install(world: &'a World) -> Result<Self, Cleanup> {
            match world.reach(Setup) {
                Some(_) => Err(Cleanup::Incomplete),
                None => Ok(Self {
                    world,
                    thread: thread::current().id(),
                    _local: Rc::new(()),
                }),
            }
        }

        fn step(&self, step: Step) -> Option<Refusal> {
            let current = thread::current().id();
            assert!(current == self.thread && current != self.world.listing);
            self.world.reach(step)
        }
    }

    impl<'a> Backend<Object<'a>> for Fake<'a> {
        type Marker = u32;
        fn read(&mut self) -> bool {
            self.step(Read).is_none()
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
        for (mode, limits) in [
            (Mode::PathsOnly, LIMITS),
            (Mode::Full, limits(0, 1, 1)),
            (Mode::Full, limits(256, 1, 1)),
            (Mode::Full, limits(1, 0, 1)),
            (Mode::Full, limits(1, 1, 0)),
        ] {
            let world = World::new();
            let plan = Plan::new(mode, limits, &world);
            let outcome = run_plan(plan, &world, |producer| producer.is_none(), || 7);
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
            let outcome = run(
                &world,
                1,
                |producer| {
                    assert_eq!(visit(producer, &world, 1, false, true).id, None);
                    let ineligible = visit(producer, &world, 2, true, false);
                    assert_eq!(ineligible.id, Some(NonZeroU64::MIN));
                },
                || (),
            );
            assert_eq!(outcome.end, End::Drained);
            assert_eq!(outcome.cleanup, Cleanup::NotNeeded);
            assert_eq!(world.steps(|_| true), [Close(1, 0), Close(2, 0)]);
            world.assert_settled();
        });
    }

    #[test]
    fn a_thread_that_cannot_be_created_costs_only_the_checks() {
        bounded(|| {
            let world = World::new();
            let mut plan = Plan::new(Mode::Full, LIMITS, &world);
            plan.fail_spawn = true;
            let outcome = run_plan(
                plan,
                &world,
                |producer| {
                    let producer = producer.expect("a producer without a worker");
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
                let outcome = run(
                    &world,
                    2,
                    |producer| {
                        let first = row(producer, &world, 1);
                        world.set(START + 10);
                        [first, row(producer, &world, 2)]
                    },
                    || drop(release),
                );
                assert_eq!(outcome.listing, [1, 2], "{case}");
                assert_eq!((outcome.end, outcome.cleanup), (end, cleanup), "{case}");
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
                        assert!(world.shared().stopped.load(SeqCst));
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
                assert_eq!(world.shared().stopped.load(SeqCst), !connected);
                assert_eq!(producer.sender.is_some(), connected);
                assert_eq!(row(&mut producer, &world, 2), 2);
                let second = Close(2, usize::from(connected));
                assert_eq!(world.steps(|_| true), [Close(1, 1), second]);
                assert_eq!(world.shared().held.load(SeqCst), 0);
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
                let outcome = run(
                    &world,
                    1,
                    |producer| {
                        assert_eq!(row(producer, &world, 1), 1);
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

    #[test]
    fn a_panic_on_the_listing_thread_stops_blocked_work_and_joins_it() {
        bounded(|| {
            for (panics_after, blocked) in [
                (false, Setup),
                (false, Check(1)),
                (true, Setup),
                (true, Check(1)),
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
                            if !panics_after {
                                resume_unwind(Box::new("listing"));
                            }
                        },
                        || resume_unwind(Box::new("after close")),
                    )
                }));
                let panic = result.err().expect("the panic is resumed");
                let expected = if panics_after {
                    "after close"
                } else {
                    "listing"
                };
                assert_eq!(panic.downcast_ref(), Some(&expected));
                assert!(world.saw_stop.load(SeqCst), "{expected} at {blocked:?}");
                let steps = world.steps(|step| !matches!(step, Setup | Read | Check(1)));
                assert_eq!(steps, [Close(1, 2), Close(2, 1), Remove]);
                world.assert_settled();
            }
        });
    }
}

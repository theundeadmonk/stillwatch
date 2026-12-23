//! Checking written startup rows against one real pass over the calling
//! account's packages, on the delivery worker.
//!
//! This module is test-only, as its parent is. Nothing in the monitor, the
//! commands or the output uses it, and it writes nothing itself.
//!
//! `Plan` decides when each step runs and what may be accepted. This supplies
//! the steps. The first viable row subscribes to the account's package changes
//! and only then lists its packages. A row whose process then has usable
//! evidence is accepted only while that same subscription has reported no
//! change. By default they are listed once, so a change ends optional work even
//! if later rows could have been checked again, and a failed listing ends it
//! too. With a `Recovery`, two rows that found no usable pass may lead to one
//! more listing under the same subscription. Doubt about the caller always
//! stops that subscription's signal for good. A row that is written stays
//! written whatever happens here.
//!
//! The subscription, the pass and every WinRT object stay on the worker. Only
//! process objects go to it. It shares no more than a generation, its thread ID
//! and its last tick. An accepted answer says what one check found when it ran.
//! It is no permission to publish it later.

/// Specifies the package fields an answer may disclose, by examples only.
mod fields;

use super::{Cleanup as Detached, Events, Watch};
use crate::{
    delivery::{
        Limits, Reads, Refusal,
        worker::{Backend, Cleanup, Outcome, Plan, Producer, Recovery, Visited},
    },
    inspect::Mode,
    package_freshness::{Correlation, Gate, Rejection, Signal},
    package_match::Evidence,
    package_schedule::Outcome as Attempt,
    package_scope::{Qualification, current_thread_token, no_thread_token},
    packages::reader::{Listing, ReadFailure, read_own},
    processes::Process,
};
use std::{
    num::NonZeroU64,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
    thread::{self, ThreadId},
};
use windows::core::Result as WinResult;

/// One stable monotonic clock for both threads, the gate and the worker. Like
/// `Cancelled`, it must not block, call back into the run or change the
/// thread's identity.
type Clock<'a> = &'a (dyn Fn() -> Option<u64> + Sync);
/// The same clock as `Inputs` checks it, for the gate.
type GateClock<'a> = Box<dyn FnMut() -> Option<u64> + 'a>;
/// Whether the monitoring run was cancelled, which is permanent.
type Cancelled<'a> = &'a (dyn Fn() -> bool + Sync);

/// The generation of a run whose signal is missing or stopped. No signal
/// counts this far without stopping.
const ENDED: u64 = u64::MAX;

/// What the threads of one run read. Each run needs new ones.
struct Inputs<'a> {
    clock: Clock<'a>,
    cancelled: Cancelled<'a>,
    /// Set once, by `install`.
    binding: OnceLock<Binding>,
}

/// The worker of one run and its only subscription.
struct Binding {
    /// `Reads` gives out no more than its generation.
    signal: Signal,
    worker: ThreadId,
    /// The latest tick the worker got, whether for the gate or for itself. Each
    /// also compares its own ticks, but neither sees the other's.
    last_tick: AtomicU64,
}

impl<'a> Inputs<'a> {
    fn new(clock: Clock<'a>, cancelled: Cancelled<'a>) -> Self {
        Self {
            clock,
            cancelled,
            binding: OnceLock::new(),
        }
    }

    fn gate_clock(&'a self) -> GateClock<'a> {
        Box::new(|| self.tick())
    }
}

impl Reads for Inputs<'_> {
    /// `None` also for a tick before the worker's last one, on the worker only.
    /// The listing thread reads the clock independently, so the order in which
    /// the two threads get here says nothing.
    fn tick(&self) -> Option<u64> {
        let tick = (self.clock)()?;
        let binding = self.binding.get();
        let own = binding.filter(|binding| binding.worker == thread::current().id());
        let last = own.map_or(0, |binding| binding.last_tick.fetch_max(tick, SeqCst));
        (tick >= last).then_some(tick)
    }
    fn generation(&self) -> u64 {
        self.binding
            .get()
            .and_then(|binding| binding.signal.generation().ok())
            .unwrap_or(ENDED)
    }
    fn cancelled(&self) -> bool {
        (self.cancelled)()
    }
}

/// The steps that read Windows, or a script in tests. All run on the worker.
trait Steps {
    type Object;
    /// Lists the packages of the calling account from the start, once.
    fn list(&mut self) -> Listing;
    /// Whether `object` could use a pass, without one. As `Process::qualify`.
    fn qualify(object: &Self::Object) -> Qualification;
    /// Checks `object` once against the pass in `gate`.
    fn correlate(
        &mut self,
        object: &Self::Object,
        gate: &mut Gate<GateClock>,
    ) -> Result<Correlation, Rejection>;
    /// Tries to open the token the thread has only while impersonating, and
    /// closes it again.
    fn thread_token(&mut self) -> WinResult<()>;
}

/// The real steps.
struct Own;

impl Steps for Own {
    type Object = Process;
    fn list(&mut self) -> Listing {
        read_own()
    }
    fn qualify(process: &Process) -> Qualification {
        process.qualify()
    }
    fn correlate(
        &mut self,
        process: &Process,
        gate: &mut Gate<GateClock>,
    ) -> Result<Correlation, Rejection> {
        process.correlate(gate)
    }
    fn thread_token(&mut self) -> WinResult<()> {
        current_thread_token().map(drop)
    }
}

/// `Correlation` for a target that was not withheld. Only `Unique` associates
/// a package, and only versions that agree come with a number. It does not
/// implement `Debug`, as it can hold a name.
enum Checked {
    Unique(Evidence),
    Ambiguous,
    NotListed,
    NoPackage,
}

/// A withheld target costs only its own answer. A rejection means that the pass
/// is gone or, if the gate stopped, that nothing more can be checked.
fn checked(result: Result<Correlation, Rejection>) -> Result<Checked, Refusal> {
    match result {
        Ok(Correlation::Unique(evidence)) => Ok(Checked::Unique(evidence)),
        Ok(Correlation::Ambiguous) => Ok(Checked::Ambiguous),
        Ok(Correlation::NotListed) => Ok(Checked::NotListed),
        Ok(Correlation::NoPackage) => Ok(Checked::NoPackage),
        Ok(Correlation::Withheld) => Err(Refusal::Discard),
        Err(Rejection::Unavailable) => Err(Refusal::PassLost),
        Err(Rejection::Stopped) => Err(Refusal::Stop),
    }
}

impl From<Detached> for Cleanup {
    fn from(detached: Detached) -> Self {
        match detached {
            Detached::Clean => Self::Clean,
            Detached::Incomplete => Self::Incomplete,
        }
    }
}

/// The worker's side of one run.
struct Adapter<'a, E: Events, S> {
    inputs: &'a Inputs<'a>,
    watch: Watch<GateClock<'a>, E>,
    steps: S,
}

impl<'a, E: Events, S> Adapter<'a, E, S> {
    /// Binds `inputs` to the new `watch`, whose clock is their `gate_clock`, and
    /// to this thread, the worker. If they already have a binding, the new watch
    /// is closed again and the error says what is left of it.
    fn install(
        inputs: &'a Inputs<'a>,
        watch: Watch<GateClock<'a>, E>,
        steps: S,
    ) -> Result<Self, Cleanup> {
        let binding = Binding {
            signal: watch.subscription.signal.clone(),
            worker: thread::current().id(),
            last_tick: AtomicU64::new(0),
        };
        if inputs.binding.set(binding).is_err() {
            return Err(watch.close().into());
        }
        Ok(Self {
            inputs,
            watch,
            steps,
        })
    }
}

impl<E: Events, S: Steps> Adapter<'_, E, S> {
    /// Replaces the pass with one new listing, or leaves none. `Unavailable`
    /// is no advice to try again. Doubt about the caller stops the gate for
    /// good. A missing or ended binding is `Stopped` without a listing.
    fn refresh(&mut self) -> Result<(), Rejection> {
        // The gate would refuse a stopped signal, but knows no missing one.
        if self.inputs.generation() == ENDED {
            return Err(Rejection::Stopped);
        }
        let signal = self.watch.subscription.signal.clone();
        self.watch.refresh(|| match self.steps.list() {
            Ok(index) => Some(index),
            Err(ReadFailure::Unavailable) => None,
            Err(ReadFailure::CallerUncertain) => {
                // The gate checks this before anything else about the listing.
                signal.stop();
                None
            }
        })
    }
}

impl<E: Events, S: Steps> Backend for Adapter<'_, E, S> {
    type Object = S::Object;
    type Marker = Checked;

    fn read(&mut self) -> Attempt {
        match self.refresh() {
            Ok(()) => Attempt::Success,
            Err(Rejection::Unavailable) => Attempt::Failure,
            Err(Rejection::Stopped) => Attempt::Stop,
        }
    }

    fn qualify(object: &S::Object) -> Qualification {
        S::qualify(object)
    }

    fn check(&mut self, object: &S::Object) -> Result<Checked, Refusal> {
        checked(self.steps.correlate(object, &mut self.watch.gate))
    }

    /// Requires again that the thread is not impersonating, whatever the
    /// answer was.
    fn validate(&mut self, _: &Checked) -> Result<(), Refusal> {
        if no_thread_token(self.steps.thread_token()) {
            Ok(())
        } else {
            Err(Refusal::Stop)
        }
    }

    fn remove(self) -> bool {
        self.watch.close() == Detached::Clean
    }
}

/// Visits listed processes, each opened and read only as a `Process`.
struct Starts<'a, 'run>(&'a mut Producer<'run, Process>);

impl Starts<'_, '_> {
    /// Opens process `pid` once and reports its image name before anything
    /// else happens with it. `report` returns whether it wrote a launch row
    /// and `eligible` whether that row may be checked.
    fn startup(
        &mut self,
        pid: u32,
        report: impl FnOnce(u32, &str) -> bool,
        eligible: impl FnOnce(&str) -> bool,
    ) -> Visited {
        self.0
            .startup(pid, Process::open, Process::image, report, eligible)
    }
}

/// `Plan::run` with one new real backend. Both ages in `limits` are in ticks
/// of `clock`.
///
/// Without `Starts`, `listing` must report as if this did not exist. `observe`
/// runs on the worker. It must not block, panic or call back into the run, and
/// must not log or keep a name.
///
/// This process's primary token must stay the same and no thread may
/// impersonate during the run. The checks for that are samples and cannot
/// prove it.
fn run<R, T>(
    mode: Mode,
    limits: Limits,
    clock: Clock,
    cancelled: Cancelled,
    observe: impl FnMut(NonZeroU64, Checked) + Send,
    listing: impl FnOnce(Option<Starts>) -> R,
    after_close: impl FnOnce() -> T,
) -> Outcome<R, T> {
    let inputs = Inputs::new(clock, cancelled);
    run_with(mode, limits, None, &inputs, observe, listing, after_close)
}

/// `run` with new `inputs`, whose pass may be replaced once with a `recovery`.
/// Their clock must then count microseconds.
fn run_with<R, T>(
    mode: Mode,
    limits: Limits,
    recovery: Option<Recovery>,
    inputs: &Inputs,
    observe: impl FnMut(NonZeroU64, Checked) + Send,
    listing: impl FnOnce(Option<Starts>) -> R,
    after_close: impl FnOnce() -> T,
) -> Outcome<R, T> {
    let plan = Plan::new(mode, limits, inputs).with_recovery(recovery);
    plan.run(
        || {
            let watch = Watch::open(limits.pass_age, inputs.gate_clock())?;
            Adapter::install(inputs, watch, Own)
        },
        observe,
        |producer| listing(producer.map(Starts)),
        after_close,
    )
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            Kind,
            tests::{key, no_token},
        },
        *,
    };
    use crate::{
        delivery::worker::{
            End,
            tests::{RECOVERY, STRIDE, bounded, wait},
        },
        package_freshness::Answer,
        package_match::{Index, Pass, Row, VersionCheck},
        package_scope::require_unelevated,
        processes::{Walk, for_each_pid},
    };
    use std::{
        collections::VecDeque,
        panic::resume_unwind,
        path::Path,
        process,
        sync::{Mutex, mpsc::channel},
        time::{Duration, Instant},
    };
    use windows::Win32::Foundation::ERROR_ACCESS_DENIED;

    /// The name in `key`.
    const NAME: &str = "Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe";
    const PID: u32 = 4244;
    const IMAGE: &str = "image";
    const LIMITS: Limits = Limits {
        tickets: 8,
        observation_age: 10,
        pass_age: 10,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        Setup,
        List,
        Check(u64),
        Token,
    }
    use Step::*;

    /// Something that happens once, given the signal the catalog got.
    type Event = Box<dyn FnOnce(&Signal) + Send>;
    /// What the check of one generated object finds.
    type Reply = fn() -> Result<Correlation, Rejection>;

    /// A generated catalog and generated steps.
    struct World {
        /// The kind whose registration fails.
        fails: Option<Kind>,
        removes: bool,
        token: fn() -> WinResult<()>,
        /// Why every listing fails while this is set.
        unlisted: Mutex<Option<ReadFailure>>,
        recovery: Option<Recovery>,
        limits: Limits,
        /// The worker's clock reads, the gate's among them. Any others are 1.
        ticks: Mutex<VecDeque<u64>>,
        /// Happens during the first such step.
        event: Mutex<Option<(Step, Event)>>,
        signal: OnceLock<Signal>,
        log: Mutex<Vec<Step>>,
    }

    /// What `World::run` accepted and how it ended.
    struct Run {
        accepted: Vec<(u64, Checked)>,
        end: End,
        cleanup: Cleanup,
    }

    impl World {
        fn new() -> Self {
            Self {
                fails: None,
                removes: true,
                token: no_token,
                unlisted: Mutex::default(),
                recovery: None,
                limits: LIMITS,
                ticks: Mutex::default(),
                event: Mutex::default(),
                signal: OnceLock::new(),
                log: Mutex::default(),
            }
        }

        fn on(step: Step, event: impl FnOnce(&Signal) + Send + 'static) -> Self {
            Self {
                event: Mutex::new(Some((step, Box::new(event)))),
                ..Self::new()
            }
        }

        /// The same world with a `Recovery`, a worker clock that moves on by
        /// `STRIDE` with each read, and ages that no job reaches.
        fn recovering(self) -> Self {
            Self {
                recovery: Some(RECOVERY),
                limits: Limits {
                    observation_age: 1000 * STRIDE,
                    pass_age: 1000 * STRIDE,
                    ..LIMITS
                },
                ticks: Mutex::new((0..1000).map(|read| 1 + read * STRIDE).collect()),
                ..self
            }
        }

        fn signal(&self) -> &Signal {
            self.signal.get().expect("a registration")
        }

        fn reach(&self, step: Step) {
            self.log.lock().unwrap().push(step);
            let due = self.event.lock().unwrap().take_if(|(at, _)| *at == step);
            if let Some((_, event)) = due {
                event(self.signal());
            }
        }

        fn log(&self) -> Vec<Step> {
            self.log.lock().unwrap().clone()
        }

        fn watch<'a>(
            &'a self,
            inputs: &'a Inputs<'a>,
        ) -> Result<Watch<GateClock<'a>, &'a Self>, Detached> {
            Watch::start(self.limits.pass_age, inputs.gate_clock(), no_token, || {
                Some(self)
            })
        }

        fn install<'a>(
            &'a self,
            inputs: &'a Inputs<'a>,
        ) -> Result<Adapter<'a, &'a Self, &'a Self>, Cleanup> {
            Adapter::install(inputs, self.watch(inputs)?, self)
        }

        /// Offers one object for each of `replies` through the real plan, and
        /// requires every row to be written. With a `Recovery`, the input is
        /// closed before the first pass is read.
        fn run(&self, replies: &[Reply]) -> Run {
            let listing = thread::current().id();
            let (close, closed) = channel::<()>();
            let clock = || {
                let worker = thread::current().id() != listing;
                let scripted = worker.then(|| self.ticks.lock().unwrap().pop_front());
                scripted.flatten().or(Some(1))
            };
            let inputs = Inputs::new(&clock, &|| false);
            let mut accepted = Vec::new();
            let plan = Plan::new(Mode::Full, self.limits, &inputs).with_recovery(self.recovery);
            let outcome = plan.run(
                || {
                    let closed = closed;
                    let adapter = self.install(&inputs)?;
                    self.reach(Setup);
                    if self.recovery.is_some() {
                        wait(&closed);
                    }
                    Ok(adapter)
                },
                |id, checked| accepted.push((id.get(), checked)),
                |producer| {
                    let producer = producer.expect("an inspecting mode and good limits");
                    let mut rows = Vec::new();
                    for (number, &reply) in (1..).zip(replies) {
                        let visited = producer.startup(
                            PID,
                            |_| Some((number, reply)),
                            |_| Some(IMAGE.to_owned()),
                            |_, _| {
                                rows.push(number);
                                true
                            },
                            |_| true,
                        );
                        assert!(visited.keep_listing && visited.written);
                        assert_eq!(visited.id.map(NonZeroU64::get), Some(number));
                    }
                    rows
                },
                || drop(close),
            );
            assert!(outcome.listing.into_iter().eq(1..=replies.len() as u64));
            Run {
                accepted,
                end: outcome.end,
                cleanup: outcome.cleanup,
            }
        }
    }

    impl Events for &World {
        fn register(&self, kind: Kind, signal: &Signal) -> Option<i64> {
            self.signal.get_or_init(|| signal.clone());
            (self.fails != Some(kind)).then_some(0)
        }
        fn remove(&self, _: Kind, _: i64) -> bool {
            self.removes
        }
    }

    impl Steps for &World {
        type Object = (u64, Reply);
        /// Lists `NAME` alone, unless listings fail.
        fn list(&mut self) -> Listing {
            self.reach(List);
            if let Some(failure) = *self.unlisted.lock().unwrap() {
                return Err(failure);
            }
            let name: Vec<u16> = NAME.encode_utf16().collect();
            let row = Row {
                full_name: Some(&name),
                version: None,
                flags: [None; 4],
            };
            Ok(Index::new(Pass::Finished, &[row]))
        }
        /// As the reply implies, whose own rejections play no part here.
        fn qualify((_, reply): &(u64, Reply)) -> Qualification {
            match reply() {
                Ok(Correlation::NoPackage | Correlation::Withheld) => Qualification::Skip,
                _ => Qualification::Qualified,
            }
        }
        /// Replies only after the gate itself found `NAME`.
        fn correlate(
            &mut self,
            &(number, reply): &(u64, Reply),
            gate: &mut Gate<GateClock>,
        ) -> Result<Correlation, Rejection> {
            self.reach(Check(number));
            assert_eq!(gate.lookup(&key())?, Answer::Unique);
            reply()
        }
        fn thread_token(&mut self) -> WinResult<()> {
            self.reach(Token);
            (self.token)()
        }
    }

    fn unique(version: VersionCheck) -> Result<Correlation, Rejection> {
        Ok(Correlation::Unique(Evidence {
            full_name: NAME.to_owned(),
            flags: [Some(false), None, Some(true), Some(false)],
            version,
        }))
    }

    fn agrees() -> Result<Correlation, Rejection> {
        unique(VersionCheck::Agrees([1, 2, 3, 4]))
    }

    /// Whether `checked` is all that `reply` found. Prints no names.
    fn keeps(checked: &Checked, reply: Reply) -> bool {
        match (checked, reply()) {
            (Checked::Unique(a), Ok(Correlation::Unique(b))) => {
                a.full_name == b.full_name && a.flags == b.flags && a.version == b.version
            }
            (Checked::Ambiguous, Ok(Correlation::Ambiguous))
            | (Checked::NotListed, Ok(Correlation::NotListed))
            | (Checked::NoPackage, Ok(Correlation::NoPackage)) => true,
            _ => false,
        }
    }

    /// The events go to the signal the catalog got, as real ones would. So a
    /// generation that is frozen or not that signal's fails here.
    #[test]
    fn only_the_runs_own_signal_ends_it_and_at_every_point() {
        const ALL: [Step; 6] = [Setup, List, Check(1), Token, Check(2), Token];
        bounded(|| {
            let earlier = World::new();
            assert_eq!(earlier.run(&[agrees]).end, End::Drained);
            let late = earlier.signal().clone();
            for (case, world, accepted, reached, end) in [
                ("nothing", World::new(), 2, 6, End::Drained),
                // The pass is read after this change.
                (
                    "a change in setup",
                    World::on(Setup, Signal::change),
                    2,
                    6,
                    End::Drained,
                ),
                (
                    "a stop in setup",
                    World::on(Setup, Signal::stop),
                    0,
                    1,
                    End::ReadFailed,
                ),
                (
                    "a change in the read",
                    World::on(List, Signal::change),
                    0,
                    2,
                    End::ReadFailed,
                ),
                // The lookup succeeded, and only the final reads see these.
                (
                    "a change after the lookup",
                    World::on(Token, Signal::change),
                    0,
                    4,
                    End::Stopped,
                ),
                (
                    "a stop after the lookup",
                    World::on(Token, Signal::stop),
                    0,
                    4,
                    End::Stopped,
                ),
                (
                    "an earlier run's signal",
                    World::on(Token, move |_| {
                        late.change();
                        late.stop();
                    }),
                    2,
                    6,
                    End::Drained,
                ),
            ] {
                let run = world.run(&[agrees as Reply; 2]);
                assert_eq!(world.log(), ALL[..reached], "{case}");
                assert_eq!((run.end, run.cleanup), (end, Cleanup::Clean), "{case}");
                let ids = run.accepted.iter().map(|(id, _)| *id);
                assert!(ids.eq(1..=accepted), "{case}");
                // Removal stopped it.
                assert_eq!(world.signal().generation(), Err(Rejection::Stopped));
            }
        });
    }

    /// Each reads for the first job, the pass before and after, the check, the
    /// lookup before and after, and the acceptance.
    #[test]
    fn a_clock_that_steps_back_between_the_gate_and_the_worker_ends_the_run() {
        bounded(|| {
            for (ticks, accepted, end) in [
                ([1, 1, 3, 3, 4, 4, 5, 5], 1, End::Drained),
                // Back at the acceptance, after the pass had expired for the
                // worker but not for the gate.
                ([1, 1, 3, 3, 4, 4, 11, 5], 0, End::Stopped),
                // Back at the lookup, but not behind the gate's own last read.
                ([1, 1, 3, 3, 4, 3, 3, 4], 0, End::Stopped),
            ] {
                let world = World {
                    ticks: Mutex::new(ticks.into()),
                    ..World::new()
                };
                let run = world.run(&[agrees]);
                assert_eq!((run.accepted.len(), run.end), (accepted, end), "{ticks:?}");
                assert_eq!(run.cleanup, Cleanup::Clean);
            }
        });
    }

    #[test]
    fn only_the_worker_must_not_read_an_earlier_tick() {
        let now = AtomicU64::new(5);
        let clock = || Some(now.load(SeqCst));
        let (inputs, world) = (Inputs::new(&clock, &|| false), World::new());
        let adapter = world.install(&inputs).expect("a first binding");
        let mut gate_clock = inputs.gate_clock();
        assert_eq!((inputs.tick(), gate_clock()), (Some(5), Some(5)));
        now.store(4, SeqCst);
        assert_eq!((inputs.tick(), gate_clock()), (None, None));
        // Another thread may be late, and does not move the worker's last tick.
        let other = |tick| {
            now.store(tick, SeqCst);
            thread::scope(|scope| scope.spawn(|| inputs.tick()).join().unwrap())
        };
        assert_eq!((other(4), other(9)), (Some(4), Some(9)));
        now.store(6, SeqCst);
        assert_eq!((gate_clock(), inputs.tick()), (Some(6), Some(6)));
        assert!(adapter.remove());
    }

    #[test]
    fn a_pass_needs_the_only_binding_of_its_run() {
        let (inputs, world) = (Inputs::new(&|| Some(1), &|| false), World::new());
        let mut unbound = Adapter {
            inputs: &inputs,
            watch: world.watch(&inputs).expect("a watch"),
            steps: &world,
        };
        assert_eq!(inputs.generation(), ENDED);
        assert_eq!(unbound.refresh(), Err(Rejection::Stopped));
        assert_eq!(unbound.read(), Attempt::Stop);
        assert_eq!(world.log(), []);
        assert!(unbound.remove());

        let world = World::new();
        let mut adapter = world.install(&inputs).expect("a first binding");
        for (removes, left) in [(true, Cleanup::Clean), (false, Cleanup::Incomplete)] {
            let second = World {
                removes,
                ..World::new()
            };
            assert_eq!(second.install(&inputs).err(), Some(left));
            assert_eq!(second.signal().generation(), Err(Rejection::Stopped));
        }
        // The first is still the one that is read. A change between the
        // worker's sample and the gate's leaves a good pass, but not one with
        // the generation the worker compares.
        assert_eq!(inputs.generation(), 0);
        world.signal().change();
        assert_eq!(adapter.read(), Attempt::Success);
        assert_eq!(inputs.generation(), 1);
        assert!(adapter.remove());
        assert_eq!(inputs.generation(), ENDED);
    }

    /// Asks the adapter directly, more often than a worker would. All of it is
    /// before the removal, which would stop the signal anyway.
    #[test]
    fn a_failed_replacement_leaves_no_answer_and_only_caller_doubt_stops_the_gate() {
        for (failure, changes) in [
            (ReadFailure::Unavailable, false),
            (ReadFailure::Unavailable, true),
            (ReadFailure::CallerUncertain, false),
            (ReadFailure::CallerUncertain, true),
        ] {
            let (rejection, generation) = match failure {
                ReadFailure::Unavailable => (Rejection::Unavailable, Ok(changes.into())),
                ReadFailure::CallerUncertain => (Rejection::Stopped, Err(Rejection::Stopped)),
            };
            let case = format!("{failure:?}, change {changes}");
            let (inputs, world) = (Inputs::new(&|| Some(1), &|| false), World::new());
            let mut adapter = world.install(&inputs).expect("a first binding");
            assert_eq!(adapter.refresh(), Ok(()), "{case}");
            assert_eq!(adapter.watch.lookup(&key()), Ok(Answer::Unique), "{case}");

            *world.unlisted.lock().unwrap() = Some(failure);
            if changes {
                *world.event.lock().unwrap() = Some((List, Box::new(Signal::change)));
            }
            assert_eq!(adapter.refresh(), Err(rejection), "{case}");
            assert_eq!(adapter.watch.lookup(&key()), Err(rejection), "{case}");
            assert_eq!(world.signal().generation(), generation, "{case}");
            assert_eq!(world.log(), [List; 2], "{case}");

            // Listings would succeed again, but only a live gate asks for one.
            *world.unlisted.lock().unwrap() = None;
            if generation.is_ok() {
                assert_eq!(adapter.refresh(), Ok(()), "{case}");
                assert_eq!(adapter.watch.lookup(&key()), Ok(Answer::Unique), "{case}");
            } else {
                assert_eq!(adapter.refresh(), Err(Rejection::Stopped), "{case}");
                let asked = adapter.watch.refresh(|| panic!("a listing after a stop"));
                assert_eq!(asked, Err(Rejection::Stopped), "{case}");
                assert_eq!(world.log(), [List; 2], "{case}");
            }
            assert!(adapter.remove(), "{case}");
        }
    }

    #[test]
    fn either_failed_listing_ends_the_run_after_one_attempt() {
        bounded(|| {
            for failure in [ReadFailure::Unavailable, ReadFailure::CallerUncertain] {
                let world = World {
                    unlisted: Mutex::new(Some(failure)),
                    ..World::new()
                };
                let run = world.run(&[agrees as Reply; 2]);
                assert_eq!(world.log(), [Setup, List], "{failure:?}");
                assert!(run.accepted.is_empty(), "{failure:?}");
                let ended = (run.end, run.cleanup);
                assert_eq!(ended, (End::ReadFailed, Cleanup::Clean), "{failure:?}");
            }
        });
    }

    /// The gate, the signal and the worker's own checks decide together whether
    /// a pass is only lost.
    #[test]
    fn a_recovering_run_lists_once_more_only_for_two_rows_and_a_live_signal() {
        const AGREES: Reply = agrees;
        const NO_PACKAGE: Reply = || Ok(Correlation::NoPackage);
        const NOT_LISTED: Reply = || Ok(Correlation::NotListed);
        const WITHHELD: Reply = || Ok(Correlation::Withheld);
        let unlisted = |failure| World {
            unlisted: Mutex::new(Some(failure)),
            ..World::new()
        };
        let change = |step| World::on(step, Signal::change);
        let stop = |step| World::on(step, Signal::stop);
        bounded(move || {
            /// A world, its replies, the steps after the setup, the accepted
            /// rows and the end.
            type Case = (
                World,
                &'static [Reply],
                &'static [Step],
                &'static [u64],
                End,
            );
            let cases: Vec<Case> = vec![
                // Answers without a package are no reason to list again.
                (
                    World::new(),
                    &[NOT_LISTED, NO_PACKAGE, WITHHELD],
                    &[List, Check(1), Token, Check(2), Token, Check(3)],
                    &[1, 2],
                    End::Drained,
                ),
                (
                    change(List),
                    &[AGREES, NOT_LISTED],
                    &[List, List, Check(1), Token, Check(2), Token],
                    &[1, 2],
                    End::Drained,
                ),
                // The gate finds this one, and the worker the next.
                (
                    change(Check(1)),
                    &[AGREES; 3],
                    &[List, Check(1), List, Check(2), Token, Check(3), Token],
                    &[2, 3],
                    End::Drained,
                ),
                (
                    change(Token),
                    &[AGREES; 3],
                    &[
                        List,
                        Check(1),
                        Token,
                        List,
                        Check(2),
                        Token,
                        Check(3),
                        Token,
                    ],
                    &[2, 3],
                    End::Drained,
                ),
                (
                    change(List),
                    &[NO_PACKAGE, AGREES, WITHHELD],
                    &[List],
                    &[],
                    End::NoPass,
                ),
                (
                    unlisted(ReadFailure::Unavailable),
                    &[AGREES; 2],
                    &[List, List],
                    &[],
                    End::ReadFailed,
                ),
                (
                    unlisted(ReadFailure::CallerUncertain),
                    &[AGREES; 2],
                    &[List],
                    &[],
                    End::Stopped,
                ),
                (stop(Setup), &[AGREES; 2], &[], &[], End::Stopped),
                (
                    stop(Check(1)),
                    &[AGREES; 3],
                    &[List, Check(1)],
                    &[],
                    End::Stopped,
                ),
            ];
            for (case, (world, replies, steps, accepted, end)) in cases.into_iter().enumerate() {
                let world = world.recovering();
                let run = world.run(replies);
                assert_eq!(world.log()[1..], *steps, "case {case}");
                let ids = run.accepted.iter().map(|(id, _)| id);
                assert!(ids.eq(accepted), "case {case}");
                assert_eq!((run.end, run.cleanup), (end, Cleanup::Clean), "case {case}");
            }
        });
    }

    #[test]
    fn what_is_left_of_the_subscription_is_reported_apart_from_the_end() {
        bounded(|| {
            for (removes, left) in [(true, Cleanup::Clean), (false, Cleanup::Incomplete)] {
                let ended = |world| {
                    let world = World { removes, ..world };
                    let run = world.run(&[agrees]);
                    assert_eq!(run.cleanup, left);
                    run.end
                };
                assert_eq!(ended(World::new()), End::Drained);
                let partial = World {
                    fails: Some(Kind::Staging),
                    ..World::new()
                };
                assert_eq!(ended(partial), End::SetupFailed);
                // Unwinds without the panic hook's message.
                let panics = World::on(List, |_| resume_unwind(Box::new(())));
                assert_eq!(ended(panics), End::Panicked);
            }
        });
    }

    #[test]
    fn each_answer_is_kept_whole_and_a_rejection_ends_the_run() {
        bounded(|| {
            let replies: [Reply; 8] = [
                || Ok(Correlation::Withheld),
                agrees,
                || unique(VersionCheck::Missing),
                || unique(VersionCheck::DecodeFailed),
                || unique(VersionCheck::Conflict),
                || Ok(Correlation::Ambiguous),
                || Ok(Correlation::NotListed),
                || Ok(Correlation::NoPackage),
            ];
            let run = World::new().run(&replies);
            assert_eq!(run.end, End::Drained);
            // Only the withheld target has no answer.
            assert!(run.accepted.iter().map(|(id, _)| *id).eq(2..=8));
            for ((id, checked), reply) in run.accepted.iter().zip(&replies[1..]) {
                assert!(keeps(checked, *reply), "row {id}");
            }

            let rejections: [Reply; 2] =
                [|| Err(Rejection::Unavailable), || Err(Rejection::Stopped)];
            for rejected in rejections {
                let world = World::new();
                let run = world.run(&[rejected, agrees]);
                assert_eq!(run.end, End::Stopped);
                assert!(run.accepted.is_empty());
                assert_eq!(world.log(), [Setup, List, Check(1)]);
            }
        });
    }

    #[test]
    fn only_an_explicitly_missing_thread_token_validates_an_answer() {
        bounded(|| {
            let replies: [Reply; 2] = [agrees, || Ok(Correlation::NoPackage)];
            let denied = || Err(ERROR_ACCESS_DENIED.to_hresult().into());
            let tokens: [(fn() -> _, _, _); 3] = [
                (no_token, 1, End::Drained),
                (|| Ok(()), 0, End::Stopped),
                (denied, 0, End::Stopped),
            ];
            for (token, accepted, end) in tokens {
                for reply in replies {
                    let world = World {
                        token,
                        ..World::new()
                    };
                    let run = world.run(&[reply]);
                    assert_eq!((run.accepted.len(), run.end), (accepted, end));
                    assert_eq!(world.log(), [Setup, List, Check(1), Token]);
                }
            }
        });
    }

    /// The real runner, which reads nothing of Windows here.
    #[test]
    fn a_run_that_is_bypassed_or_lists_nothing_opens_no_catalog() {
        bounded(|| {
            let no_tickets = Limits {
                tickets: 0,
                ..LIMITS
            };
            let no_wait = Recovery {
                max_wait: 0,
                ..RECOVERY
            };
            for (mode, limits, recovery, end) in [
                (Mode::PathsOnly, LIMITS, None, End::Bypassed),
                (Mode::Full, no_tickets, None, End::Bypassed),
                (Mode::Full, LIMITS, Some(no_wait), End::Bypassed),
                (Mode::Full, LIMITS, None, End::Drained),
                (Mode::Full, LIMITS, Some(RECOVERY), End::Drained),
            ] {
                let works = end == End::Drained;
                let cancelled = || {
                    assert!(works, "a cancellation read");
                    false
                };
                let outcome = run_with(
                    mode,
                    limits,
                    recovery,
                    &Inputs::new(&|| panic!("a clock read"), &cancelled),
                    |_, _| panic!("an answer"),
                    |starts| starts.is_some() == works,
                    || 7,
                );
                assert!(outcome.listing && outcome.after_close == 7);
                assert_eq!((outcome.end, outcome.cleanup), (end, Cleanup::NotNeeded));
            }
        });
    }

    #[test]
    fn a_row_that_is_not_viable_opens_no_catalog() {
        bounded(|| {
            for (cancelled, writes, eligible, end) in [
                (false, false, true, End::Drained),
                (false, true, false, End::Drained),
                (true, true, true, End::Stopped),
            ] {
                let world = World::new();
                let cancelled = || cancelled;
                let inputs = Inputs::new(&|| Some(1), &cancelled);
                let outcome = Plan::new(Mode::Full, LIMITS, &inputs).run(
                    || world.install(&inputs),
                    |_, _| panic!("an answer"),
                    |producer| {
                        producer.expect("a producer").startup(
                            PID,
                            |_| Some((1, agrees as Reply)),
                            |_| Some(IMAGE.to_owned()),
                            |_, _| writes,
                            |_| eligible,
                        )
                    },
                    || (),
                );
                let visited = outcome.listing;
                assert_eq!(visited.keep_listing, !cancelled());
                assert_eq!(visited.written, writes && !cancelled());
                assert_eq!((outcome.end, outcome.cleanup), (end, Cleanup::NotNeeded));
                assert!(world.signal.get().is_none());
            }
        });
    }

    /// The real runner and every real step, for this process alone. It is found
    /// by the monitor's own walk, and no other listed process is opened. A
    /// package change while it runs fails it, as nothing is then accepted.
    #[test]
    #[ignore = "subscribes to and lists the calling account's packages, unelevated and unpackaged only"]
    fn own_unpackaged_process_is_checked_against_one_real_pass() {
        bounded(|| {
            require_unelevated();
            let ticks = |time: Duration| u64::try_from(time.as_millis()).ok();
            let age = ticks(Duration::from_secs(30)).expect("a small limit");
            let origin = Instant::now();
            let exe = std::env::current_exe().expect("this executable's path");
            let file = exe.file_name().expect("its name");
            let own = process::id();
            let cancelled = || false;
            let mut rows = Vec::new();
            let mut answers = Vec::new();
            let outcome = run(
                Mode::Full,
                Limits {
                    tickets: 1,
                    observation_age: age,
                    pass_age: age,
                },
                &|| ticks(origin.elapsed()),
                &cancelled,
                |id, checked| answers.push((id, matches!(checked, Checked::NoPackage))),
                |starts| {
                    let mut starts = starts.expect("a producer");
                    let mut visited = None;
                    let walked = for_each_pid(cancelled, |pid| {
                        if pid != own {
                            return true;
                        }
                        let report = |pid, image: &str| {
                            let name = Path::new(image).file_name();
                            let same = name.is_some_and(|name| name.eq_ignore_ascii_case(file));
                            rows.push((pid, same));
                            true
                        };
                        visited = Some(starts.startup(pid, report, |_| true));
                        false
                    });
                    walked.map(|walk| (walk, visited))
                },
                || (),
            );
            let (walk, visited) = outcome.listing.expect("a list of process IDs");
            // The visit of this process ends the walk, wherever it is listed.
            assert_eq!(walk, Walk::Interrupted);
            let visited = visited.expect("this process in that list");
            assert_eq!(rows, [(own, true)]);
            assert!(visited.keep_listing && visited.written);
            assert_eq!(visited.id, Some(NonZeroU64::MIN));
            assert_eq!(
                (outcome.end, outcome.cleanup),
                (End::Drained, Cleanup::Clean)
            );
            assert_eq!(answers, [(NonZeroU64::MIN, true)]);
        });
    }
}

//! Holding up to two jobs until one attempt to read a pass.
//!
//! This module is test-only, like its parent, whose rules it keeps. Only a
//! `worker` that may replace its pass uses it. It adds no thread, queue, timer
//! or place.
//!
//! One holder covers one interval without a usable pass. `Schedule` alone
//! decides when an attempt is due. The holder keeps the jobs behind its
//! demands, each with its own object, number, age and place, and drops them as
//! soon as they can no longer reach an attempt.

use super::{Context, Job, StopOnDrop};
use crate::{
    package_schedule::{Event, Next, Outcome, Policy, Sample, Schedule},
    package_scope::Qualification,
};
use std::{mem, ptr};

/// What the caller should do after a step.
#[must_use]
pub(super) enum Decision<'a, P> {
    /// Nothing is held. Wait for the next job only.
    Idle,
    /// Also wake at this absolute tick, which replaces any earlier one.
    WaitUntil(u64),
    /// This holder is finished and holds nothing.
    Stopped,
    /// The attempt succeeded. This holder is finished, the run is not.
    Ready(Handoff<'a, P>),
}

/// Both jobs of a successful attempt, in the order they came. Neither was
/// checked, and either may already be too old. They are no new demands.
pub(super) struct Handoff<'a, P> {
    pub(super) jobs: [Job<'a, P>; 2],
    /// From just before the attempt and just after it. A later interval can
    /// start from both and `Outcome::Success`.
    pub(super) start: Sample,
    pub(super) end: Sample,
}

/// The jobs waiting on one thread. Dropping it releases them and does not end
/// optional work.
pub(super) struct Waiting<'a, P> {
    context: &'a Context<'a>,
    /// `None` once finished.
    interval: Option<Interval<'a, P>>,
}

struct Interval<'a, P> {
    schedule: Schedule,
    /// Held exactly while the schedule has one demand, or two with `second`.
    first: Option<Job<'a, P>>,
    second: Option<Job<'a, P>>,
    /// When the first of the held jobs is too old. `u64::MAX` without any.
    expiry: u64,
}

impl<'a, P> Waiting<'a, P> {
    /// A holder for a thread that already made one attempt, which ended with
    /// `outcome`. Both samples are from the clock and generation of `context`,
    /// as in [`Schedule::after_initial`]. No result of an earlier pass may
    /// still be undecided, which this cannot check.
    ///
    /// `None` if they give no schedule or a pass is still installed. Either
    /// ends optional work.
    pub(super) fn new(
        context: &'a Context<'a>,
        policy: Policy,
        start: Option<Sample>,
        end: Option<Sample>,
        outcome: Outcome,
    ) -> Option<Self> {
        let schedule = Schedule::after_initial(policy, start, end, outcome)
            .filter(|_| context.pass.get().is_none());
        if schedule.is_none() {
            context.shared.stop();
        }
        let interval = Interval {
            schedule: schedule?,
            first: None,
            second: None,
            expiry: u64::MAX,
        };
        Some(Self {
            context,
            interval: Some(interval),
        })
    }

    /// Whether two jobs wait for an attempt, which then needs no other job.
    pub(super) fn has_pair(&self) -> bool {
        let interval = self.interval.as_ref();
        interval.is_some_and(|interval| interval.second.is_some())
    }

    /// Takes one new job, or none for a wake, which may be early or late.
    ///
    /// `qualify` runs at most once, on the new job's own object, and `read` at
    /// most once, when an attempt is due. Neither may call back into the run.
    /// A panic in either, or any doubt about the run, ends optional work.
    pub(super) fn step(
        &mut self,
        job: Option<Job<'a, P>>,
        qualify: impl FnOnce(&P) -> Qualification,
        read: impl FnOnce() -> Outcome,
    ) -> Decision<'a, P> {
        // Put back only to go on, so a panic also finishes the holder.
        let Some(mut interval) = self.interval.take() else {
            return Decision::Stopped;
        };
        let stop = StopOnDrop(&self.context.shared);
        let Some(decision) = interval.advance(self.context, job, qualify, read) else {
            return Decision::Stopped;
        };
        mem::forget(stop);
        if !matches!(decision, Decision::Ready(_)) {
            self.interval = Some(interval);
        }
        decision
    }
}

/// In every method, `None` means that optional work must end.
impl<'a, P> Interval<'a, P> {
    fn advance(
        &mut self,
        context: &Context<'a>,
        job: Option<Job<'a, P>>,
        qualify: impl FnOnce(&P) -> Qualification,
        read: impl FnOnce() -> Outcome,
    ) -> Option<Decision<'a, P>> {
        let foreign = job
            .as_ref()
            .is_some_and(|job| !ptr::eq(job.context, context));
        if foreign || context.pass.get().is_some() || !context.live() {
            return None;
        }
        // A held job would take the place that its partner needs.
        if context.limits.tickets < 2 {
            return Some(Decision::Idle);
        }
        if self.second.is_some() {
            // Before the sample, as releasing it may take time.
            drop(job);
            return self.attempt(context, read);
        }

        let (mut sample, mut next) = self.wake(context)?;
        if let Some(job) = job {
            let start = job.envelope.ticket.start;
            let expiry = start.checked_add(context.limits.observation_age)?;
            let mut usable = sample.tick < expiry
                && match qualify(&job.envelope.object) {
                    Qualification::Qualified => true,
                    Qualification::Skip => false,
                    Qualification::Stop => return None,
                };
            if usable {
                (sample, _) = self.wake(context)?;
                usable = sample.tick < expiry;
            }
            if usable {
                self.hold(job, expiry);
                next = self.schedule.step(Event::Demand, Some(sample), no_attempt);
            } else {
                drop(job);
                (sample, next) = self.wake(context)?;
            }
        }
        self.settle(next, sample)
    }

    /// Wakes the schedule for a held pair, which makes the attempt if it is due.
    fn attempt(
        &mut self,
        context: &Context,
        read: impl FnOnce() -> Outcome,
    ) -> Option<Decision<'a, P>> {
        let start = self.sample(context)?;
        let mut succeeded = None;
        let next = self.schedule.step(Event::Wake, Some(start), || {
            let outcome = read();
            let end = observe(context);
            if outcome == Outcome::Success {
                succeeded = end;
            }
            (end, outcome)
        });
        // Idle also says that the schedule accepted the last sample.
        if next == Next::Idle
            && let Some(end) = succeeded
            && end.changes == start.changes
            && let (Some(first), Some(second)) = (self.first.take(), self.second.take())
        {
            let jobs = [first, second];
            return Some(Decision::Ready(Handoff { jobs, start, end }));
        }
        self.settle(next, start)
    }

    /// Wakes the schedule at a current sample. Only for less than a pair.
    fn wake(&mut self, context: &Context) -> Option<(Sample, Next)> {
        let sample = self.sample(context)?;
        let next = self.schedule.step(Event::Wake, Some(sample), no_attempt);
        (next != Next::Stopped).then_some((sample, next))
    }

    /// The current sample, for the schedule's next step. Held jobs that are too
    /// late by then are dropped first.
    fn sample(&mut self, context: &Context) -> Option<Sample> {
        let sample = observe(context)?;
        let until = self.schedule.pair_until().unwrap_or(u64::MAX);
        if sample.tick < until.min(self.expiry) {
            return Some(sample);
        }
        self.discard(sample)?;
        // Releasing them may have taken time.
        observe(context)
    }

    /// Keeps the held jobs only if they can still be used after the wait that
    /// `next`, from a step at `sample`, asks for.
    fn settle(&mut self, next: Next, sample: Sample) -> Option<Decision<'a, P>> {
        match next {
            Next::Stopped => return None,
            Next::WakeAt(due) if due < self.expiry => return Some(Decision::WaitUntil(due)),
            Next::WakeAt(_) => self.discard(sample)?,
            Next::Idle => match self.schedule.pair_until() {
                Some(until) => return Some(Decision::WaitUntil(until.min(self.expiry))),
                // Nothing waits any more, so there is nothing to discard.
                None => self.release(),
            },
        }
        Some(Decision::Idle)
    }

    fn hold(&mut self, job: Job<'a, P>, expiry: u64) {
        let place = if self.first.is_none() {
            &mut self.first
        } else {
            &mut self.second
        };
        *place = Some(job);
        self.expiry = self.expiry.min(expiry);
    }

    /// Withdraws every demand and releases the jobs behind them.
    fn discard(&mut self, sample: Sample) -> Option<()> {
        let next = self.schedule.step(Event::Discard, Some(sample), no_attempt);
        self.release();
        (next != Next::Stopped).then_some(())
    }

    fn release(&mut self) {
        self.first = None;
        self.second = None;
        self.expiry = u64::MAX;
    }
}

/// The tick and then the generation, if optional work may still go on.
pub(super) fn observe(context: &Context) -> Option<Sample> {
    let tick = context.sample()?;
    let changes = context.reads.generation();
    (changes != u64::MAX && context.live()).then_some(Sample { tick, changes })
}

/// For steps at which the schedule has no due pair. It would stop here.
fn no_attempt() -> (Option<Sample>, Outcome) {
    (None, Outcome::Stop)
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            Owner, Pass,
            tests::{Object, START, Step, World, accepted, answer, held, owner, row, stopped},
        },
        Outcome::*,
        Qualification::{Qualified, Skip},
        *,
    };
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

    /// Jobs are usable for 100 ticks. After `waiting`, no attempt can start in
    /// the first 20.
    const POLICY: Policy = Policy {
        pair: 30,
        lifetime: 60,
        quiet: 10,
        cooldown: 20,
        cap: 80,
    };

    /// Sets the clock to `ticks` after the start.
    fn set(world: &World, ticks: u64) {
        world.tick.set(Some(START + ticks));
    }

    fn now(world: &World) -> Option<Sample> {
        Some(Sample {
            tick: world.tick.get()?,
            changes: world.generation.get(),
        })
    }

    fn waiting<'a, P>(owner: &'a Owner<'a>, world: &World) -> Waiting<'a, P> {
        Waiting::new(&owner.context, POLICY, now(world), now(world), Success)
            .expect("a valid first attempt")
    }

    fn job<'a>(owner: &'a Owner<'a>, world: &'a World, number: u32) -> Job<'a, Object<'a>> {
        row(owner, world, number).1.expect("a free place")
    }

    fn no_qualify<P>(_: &P) -> Qualification {
        panic!("unexpected qualification")
    }

    fn no_read() -> Outcome {
        panic!("unexpected read")
    }

    /// Opens and offers a job at the current tick.
    fn offer<'a>(
        waiting: &mut Waiting<'a, Object<'a>>,
        owner: &'a Owner<'a>,
        world: &'a World,
        number: u32,
    ) -> Option<u64> {
        let job = job(owner, world, number);
        wait(waiting.step(Some(job), |_| Qualified, no_read))
    }

    /// A wake that must not read.
    fn wake<'a, P>(waiting: &mut Waiting<'a, P>) -> Decision<'a, P> {
        waiting.step(None, no_qualify, no_read)
    }

    /// How long after the start to wake, or `None` if idle.
    fn wait<P>(decision: Decision<P>) -> Option<u64> {
        match decision {
            Decision::Idle => None,
            Decision::WaitUntil(tick) => Some(tick - START),
            Decision::Stopped => panic!("stopped"),
            Decision::Ready(_) => panic!("an attempt succeeded"),
        }
    }

    fn ready<P>(decision: Decision<'_, P>) -> Handoff<'_, P> {
        match decision {
            Decision::Ready(handoff) => handoff,
            _ => panic!("no attempt succeeded"),
        }
    }

    /// The numbers and markers that both jobs still give.
    fn results(jobs: [Job<Object>; 2]) -> [Option<(u64, u32)>; 2] {
        jobs.map(|job| job.evaluate(answer).and_then(accepted))
    }

    #[test]
    fn success_returns_both_original_jobs_and_ends_only_the_holder() {
        let world = World::new();
        let owner = owner(&world, 3);
        let mut waiting = waiting(&owner, &world);
        assert_eq!(offer(&mut waiting, &owner, &world, 1), Some(30));
        set(&world, 25);
        // Past the end of the pairing window, which no longer matters.
        assert_eq!(offer(&mut waiting, &owner, &world, 2), Some(35));
        set(&world, 35);
        let third = job(&owner, &world, 3);
        world.steps();
        let decision = waiting.step(Some(third), no_qualify, || {
            // Released before the sample that allowed this read.
            assert_eq!(world.steps(), [Step::Close(3, 3), Step::Clock]);
            set(&world, 40);
            Success
        });
        let Handoff { jobs, start, end } = ready(decision);
        assert_eq!((start.tick, start.changes), (START + 35, 0));
        assert_eq!((end.tick, end.changes), (START + 40, 0));

        // With the new pass in place, a late offer does nothing at all.
        let (start, generation) = (end.tick, end.changes);
        owner.context.pass.set(Some(Pass { start, generation }));
        let late = job(&owner, &world, 4);
        world.steps();
        let decision = waiting.step(Some(late), no_qualify, no_read);
        assert!(matches!(decision, Decision::Stopped));
        assert_eq!(world.steps(), [Step::Close(4, 3)]);
        drop(waiting);
        assert!(!stopped(&owner));
        assert_eq!(held(&owner), 2);
        assert_eq!(results(jobs), [Some((1, 1)), Some((2, 2))]);
        assert_eq!(held(&owner), 0);
    }

    #[test]
    fn a_slow_read_can_leave_only_the_younger_job_usable() {
        let world = World::new();
        let owner = owner(&world, 2);
        let mut waiting = waiting(&owner, &world);
        offer(&mut waiting, &owner, &world, 1);
        set(&world, 25);
        offer(&mut waiting, &owner, &world, 2);
        set(&world, 35);
        let decision = waiting.step(None, no_qualify, || {
            set(&world, 100);
            Success
        });
        assert_eq!(results(ready(decision).jobs), [None, Some((2, 2))]);
    }

    #[test]
    fn a_single_place_is_never_held() {
        let world = World::new();
        let owner = owner(&world, 1);
        let mut waiting = waiting(&owner, &world);
        let job = job(&owner, &world, 1);
        world.steps();
        assert_eq!(wait(waiting.step(Some(job), no_qualify, no_read)), None);
        assert_eq!(world.steps(), [Step::Close(1, 1)]);
        assert!(!stopped(&owner));
    }

    #[test]
    fn a_lone_job_waits_for_the_earlier_of_its_deadlines() {
        // Opened at the start, so it is too old at 100.
        for (offered, until) in [(0, 30), (69, 99), (71, 100)] {
            let world = World::new();
            let owner = owner(&world, 2);
            let mut waiting = waiting(&owner, &world);
            let job = job(&owner, &world, 1);
            set(&world, offered);
            let decision = waiting.step(Some(job), |_| Qualified, no_read);
            assert_eq!(wait(decision), Some(until));
            set(&world, until - 1);
            assert_eq!(wait(wake(&mut waiting)), Some(until));
            assert_eq!(held(&owner), 1);
            set(&world, until);
            assert_eq!(wait(wake(&mut waiting)), None);
            assert_eq!(held(&owner), 0);
        }
    }

    #[test]
    fn a_qualification_is_followed_by_new_checks_of_both_jobs() {
        // (tick after it, its answer, next wake, jobs released in order)
        let cases = [
            (29, Skip, Some(30), &[2][..]),
            (30, Skip, None, &[2, 1]),
            (29, Qualified, Some(39), &[]),
            // The first is too late to pair, so the second is a new first.
            (30, Qualified, Some(60), &[1]),
            (110, Qualified, None, &[1, 2]),
        ];
        for (tick, answer, until, released) in cases {
            let world = World::new();
            let owner = owner(&world, 2);
            let mut waiting = waiting(&owner, &world);
            offer(&mut waiting, &owner, &world, 1);
            set(&world, 10);
            let second = job(&owner, &world, 2);
            world.steps();
            let decision = waiting.step(
                Some(second),
                |_| {
                    set(&world, tick);
                    answer
                },
                no_read,
            );
            let case = format!("{answer:?} at {tick}");
            assert_eq!(wait(decision), until, "{case}");
            let closed: Vec<_> = world
                .steps()
                .into_iter()
                .filter_map(|step| match step {
                    Step::Close(number, _) => Some(number),
                    _ => None,
                })
                .collect();
            assert_eq!(closed, released, "{case}");
            // Dropping the rest does not end optional work.
            drop(waiting);
            assert_eq!(held(&owner), 0, "{case}");
            assert!(!stopped(&owner), "{case}");
        }
    }

    #[test]
    fn a_new_job_is_checked_again_after_a_slow_release() {
        /// Its release lasts until this tick, if any.
        struct Slow<'a>(&'a World, Option<u64>);
        impl Drop for Slow<'_> {
            fn drop(&mut self) {
                if let Some(tick) = self.1 {
                    set(self.0, tick);
                }
            }
        }
        let world = World::new();
        let owner = owner(&world, 2);
        let mut waiting = waiting(&owner, &world);
        let [first, second] = [Some(100), None].map(|tick| {
            let open = |_| Some(Slow(&world, tick));
            let visit = owner.startup(1, open, |_| Some(String::new()), |_, _| true, |_| true);
            visit.job.expect("a free place")
        });
        let decision = waiting.step(Some(first), |_| Qualified, no_read);
        assert_eq!(wait(decision), Some(30));
        // Late for the first job only, until that one is gone.
        set(&world, 30);
        assert_eq!(wait(waiting.step(Some(second), no_qualify, no_read)), None);
        assert_eq!(held(&owner), 0);
    }

    #[test]
    fn a_pair_is_dropped_at_once_if_it_cannot_reach_its_attempt() {
        // The first job is too old at 100, however late the second one comes.
        for (offered, until) in [(89, Some(99)), (90, None)] {
            let world = World::new();
            let owner = owner(&world, 2);
            let mut waiting = waiting(&owner, &world);
            let first = job(&owner, &world, 1);
            set(&world, 75);
            let decision = waiting.step(Some(first), |_| Qualified, no_read);
            assert_eq!(wait(decision), Some(100));
            set(&world, offered);
            assert_eq!(offer(&mut waiting, &owner, &world, 2), until);
            if let Some(due) = until {
                assert_eq!(held(&owner), 2);
                // A change now asks for a wait past that age.
                set(&world, due);
                world.generation.set(1);
                assert_eq!(wait(wake(&mut waiting)), None);
            }
            assert_eq!(held(&owner), 0);
        }
    }

    #[test]
    fn a_late_wake_reads_only_while_the_pair_and_both_jobs_are_young() {
        // (first offered, second opened and offered, wake, whether it reads)
        for (first, second, late, reads) in [
            // The schedule gives the pair 60 ticks.
            (0, 25, 84, true),
            (0, 25, 85, false),
            // The first job is too old before that.
            (40, 65, 99, true),
            (40, 65, 100, false),
        ] {
            let world = World::new();
            let owner = owner(&world, 2);
            let mut waiting = waiting(&owner, &world);
            let job = job(&owner, &world, 1);
            set(&world, first);
            let decision = waiting.step(Some(job), |_| Qualified, no_read);
            assert!(wait(decision).is_some());
            set(&world, second);
            assert_eq!(offer(&mut waiting, &owner, &world, 2), Some(second + 10));
            set(&world, late);
            let mut read = false;
            let decision = waiting.step(None, no_qualify, || {
                read = true;
                Success
            });
            assert_eq!(read, reads, "{late}");
            assert_eq!(matches!(decision, Decision::Ready(_)), reads, "{late}");
            assert_eq!(held(&owner), if reads { 2 } else { 0 }, "{late}");
        }
    }

    #[test]
    fn a_failure_or_a_change_during_the_read_needs_two_new_jobs() {
        for changes in [false, true] {
            let world = World::new();
            let owner = owner(&world, 2);
            let mut waiting = waiting(&owner, &world);
            offer(&mut waiting, &owner, &world, 1);
            set(&world, 25);
            assert_eq!(offer(&mut waiting, &owner, &world, 2), Some(35));
            // A change before the read only delays it.
            set(&world, 35);
            world.generation.set(1);
            assert_eq!(wait(wake(&mut waiting)), Some(45));
            set(&world, 40);
            assert_eq!(wait(wake(&mut waiting)), Some(45));
            set(&world, 45);
            let decision = waiting.step(None, no_qualify, || {
                set(&world, 46);
                if changes {
                    world.generation.set(2);
                    Success
                } else {
                    Failure
                }
            });
            assert_eq!(wait(decision), None);
            assert_eq!(held(&owner), 0);
            assert!(!stopped(&owner));

            // The cooldown from the end of that read still applies.
            assert_eq!(offer(&mut waiting, &owner, &world, 3), Some(76));
            assert_eq!(offer(&mut waiting, &owner, &world, 4), Some(66));
            set(&world, 66);
            let decision = waiting.step(None, no_qualify, || Success);
            let jobs = ready(decision).jobs;
            assert_eq!(results(jobs), [Some((3, 3)), Some((4, 4))]);
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Doubt {
        NoTick,
        EarlierTick,
        EarlierGeneration,
        LastGeneration,
        Cancelled,
        /// The supplied step says so, even if every job is too old by then.
        Refused,
        Panicked,
    }
    use Doubt::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Point {
        /// Before a second job's first sample.
        Arriving,
        /// In its qualification, with the first job held.
        Qualifying,
        /// In the read, with both jobs held.
        Reading,
    }
    use Point::*;

    #[test]
    fn doubt_at_any_point_ends_optional_work_for_good() {
        let doubts = [
            NoTick,
            EarlierTick,
            EarlierGeneration,
            LastGeneration,
            Cancelled,
            Refused,
            Panicked,
        ];
        // The last two need a supplied step.
        let cases = [
            (Arriving, &doubts[..5]),
            (Qualifying, &doubts[..]),
            (Reading, &doubts[..]),
        ];
        for (point, doubt) in cases
            .into_iter()
            .flat_map(|(point, doubts)| doubts.iter().map(move |&doubt| (point, doubt)))
        {
            let case = format!("{doubt:?} at {point:?}");
            let world = World::new();
            world.generation.set(1);
            let owner = owner(&world, 2);
            let mut waiting = waiting(&owner, &world);
            offer(&mut waiting, &owner, &world, 1);
            let second = job(&owner, &world, 2);
            // Returns whether the supplied step at this point refuses.
            let at = |now| {
                if now != point {
                    return false;
                }
                match doubt {
                    NoTick => world.tick.set(None),
                    EarlierTick => world.tick.set(Some(START - 1)),
                    EarlierGeneration => world.generation.set(0),
                    LastGeneration => world.generation.set(u64::MAX),
                    Cancelled => world.cancelled.set(true),
                    Refused => set(&world, 200),
                    // Unwinds without the panic hook's message.
                    Panicked => resume_unwind(Box::new(())),
                }
                doubt == Refused
            };
            let run = catch_unwind(AssertUnwindSafe(|| {
                at(Arriving);
                let decision = waiting.step(
                    Some(second),
                    |_| {
                        assert_ne!(point, Arriving, "{case}");
                        if at(Qualifying) {
                            Qualification::Stop
                        } else {
                            Qualified
                        }
                    },
                    no_read,
                );
                if point != Reading {
                    return decision;
                }
                assert_eq!(wait(decision), Some(20), "{case}");
                set(&world, 20);
                let read = || if at(Reading) { Stop } else { Success };
                waiting.step(None, no_qualify, read)
            }));
            match run {
                Ok(decision) => {
                    assert!(matches!(decision, Decision::Stopped), "{case}");
                    assert_ne!(doubt, Panicked, "{case}");
                }
                Err(_) => assert_eq!(doubt, Panicked, "{case}"),
            }
            assert!(stopped(&owner), "{case}");
            assert_eq!(held(&owner), 0, "{case}");

            // Even if its cause goes away.
            set(&world, 200);
            world.generation.set(1);
            world.cancelled.set(false);
            world.steps();
            assert!(matches!(wake(&mut waiting), Decision::Stopped), "{case}");
            assert_eq!(world.steps(), [], "{case}");
        }
    }

    #[test]
    fn a_job_of_another_run_ends_only_the_run_that_was_given_it() {
        let world = World::new();
        let [own, other] = [owner(&world, 2), owner(&world, 2)];
        let mut waiting = waiting(&own, &world);
        offer(&mut waiting, &own, &world, 1);
        let foreign = job(&other, &world, 1);
        let decision = waiting.step(Some(foreign), no_qualify, no_read);
        assert!(matches!(decision, Decision::Stopped));
        assert_eq!((stopped(&own), stopped(&other)), (true, false));
        assert_eq!((held(&own), held(&other)), (0, 0));
    }

    #[test]
    fn a_holder_needs_a_valid_first_attempt_and_no_pass() {
        let world = World::new();
        let pass = Some(Pass {
            start: START,
            generation: 0,
        });
        for (end, pass) in [(None, None), (now(&world), pass)] {
            let owner = owner(&world, 2);
            owner.context.pass.set(pass);
            let made = Waiting::<Object>::new(&owner.context, POLICY, now(&world), end, Success);
            assert!(made.is_none() && stopped(&owner));
        }

        let owner = owner(&world, 2);
        let mut waiting = waiting(&owner, &world);
        offer(&mut waiting, &owner, &world, 1);
        owner.context.pass.set(pass);
        assert!(matches!(wake(&mut waiting), Decision::Stopped));
        assert!(stopped(&owner));
        assert_eq!(held(&owner), 0);
    }

    #[test]
    fn an_age_limit_past_the_last_tick_ends_optional_work() {
        let world = World::new();
        let owner = owner(&world, 2);
        let mut waiting = waiting(&owner, &world);
        // The pairing window still fits.
        world.tick.set(Some(u64::MAX - 99));
        let job = job(&owner, &world, 1);
        let decision = waiting.step(Some(job), no_qualify, no_read);
        assert!(matches!(decision, Decision::Stopped));
        assert!(stopped(&owner));
        assert_eq!(held(&owner), 0);
    }
}

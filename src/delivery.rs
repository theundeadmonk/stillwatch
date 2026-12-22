//! Tying a delayed check to the one startup row it is about.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`
//! and nothing in the monitor, the commands or the output uses it. It opens
//! no process, reads no package, account or system clock and writes nothing.
//! Every such step is supplied, and only generated ones are.
//!
//! One owner models the optional work of one monitoring run on one thread.
//! The ordinary report always comes first and never depends on that work. A
//! row that was written gets a number, and the process object it came from may
//! then move into one job with a ticket for that number. A job gives at most
//! one completion and a completion at most one result, each using up the last.
//! No result can be given for another number, object or owner, as nothing
//! accepts one.
//!
//! Supplied steps must not call back into the owner. A number is not part of
//! any output, and a result is only what a check said when it ran.

use crate::inspect::Mode;
use std::{cell::Cell, num::NonZeroU64};

/// State the owner reads but does not control. Any supplied step may change
/// it.
pub trait Reads {
    /// The current tick, the same clock for observations and passes. `None`
    /// or a decrease stops the owner.
    fn tick(&self) -> Option<u64>;
    /// The generation a pass must still have to be used.
    fn generation(&self) -> u64;
    /// Whether the monitoring run was cancelled, which is permanent.
    fn cancelled(&self) -> bool;
}

/// Bounds on optional work. All must be positive.
#[derive(Clone, Copy)]
pub struct Limits {
    /// Most tickets held at once, by jobs and completions together.
    pub tickets: usize,
    /// Ticks from before the open by which a result must be accepted.
    pub observation_age: u64,
    /// Ticks from before the pass was read by which a result must be accepted.
    pub pass_age: u64,
}

/// Why a supplied step gave nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Only this result is lost.
    Discard,
    /// The caller's scope is lost, so all optional work ends.
    Stop,
}

/// A provisional answer and the pass it came from.
pub struct Evidence<M> {
    pub marker: M,
    /// The tick from before the pass was read.
    pub pass_start: u64,
    pub generation: u64,
}

/// Optional work for one monitoring run. Tickets borrow it, so it outlives
/// them, and its cells keep it and them on one thread.
pub struct Owner<'a> {
    reads: &'a dyn Reads,
    limits: Limits,
    /// Never cleared once set.
    stopped: Cell<bool>,
    last_tick: Cell<u64>,
    /// The last number given to a written row, or zero.
    last_id: Cell<u64>,
    /// Tickets not yet dropped.
    held: Cell<usize>,
}

/// One row's number and one of the owner's places, given back when dropped.
struct Ticket<'a> {
    owner: &'a Owner<'a>,
    id: NonZeroU64,
    start: u64,
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        self.owner.held.set(self.owner.held.get() - 1);
    }
}

/// A process object waiting for its check. Fields drop in order, so the
/// object is released before its place is.
pub struct Job<'a, P> {
    object: P,
    ticket: Ticket<'a>,
}

/// A provisional answer waiting to be accepted, still holding its place.
pub struct Completion<'a, M> {
    evidence: Evidence<M>,
    ticket: Ticket<'a>,
}

/// What one startup visit did.
pub struct Visit<'a, P> {
    /// False once the run is cancelled. Optional work never clears it.
    pub keep_listing: bool,
    /// Whether the ordinary report wrote a launch row.
    pub written: bool,
    /// The written row's number, while numbers last.
    pub id: Option<NonZeroU64>,
    pub job: Option<Job<'a, P>>,
}

impl<'a> Owner<'a> {
    /// `None` for a zero limit or for paths-only mode, which has no optional
    /// work. Nothing is read yet.
    pub fn new(mode: Mode, limits: Limits, reads: &'a dyn Reads) -> Option<Self> {
        let inspects = match mode {
            Mode::Full | Mode::FilePermissions | Mode::Permissions => true,
            Mode::PathsOnly => false,
        };
        let positive = limits.tickets > 0 && limits.observation_age > 0 && limits.pass_age > 0;
        (inspects && positive).then_some(Self {
            reads,
            limits,
            stopped: Cell::new(false),
            last_tick: Cell::new(0),
            last_id: Cell::new(0),
            held: Cell::new(0),
        })
    }

    /// Visits one listed process. It is opened once, its image name is read
    /// through that object, and the name is reported once unless the run was
    /// cancelled. `report` returns whether it wrote a launch row.
    ///
    /// Only then may the object move into a job, if `eligible` accepts its
    /// image name and there is a place for it. Otherwise it is dropped here.
    /// Live starts have no such object and are reported without an owner.
    pub fn startup<P>(
        &self,
        pid: u32,
        open: impl FnOnce(u32) -> Option<P>,
        image: impl FnOnce(&P) -> Option<String>,
        report: impl FnOnce(u32, &str) -> bool,
        eligible: impl FnOnce(&str) -> bool,
    ) -> Visit<'_, P> {
        let mut visit = Visit {
            keep_listing: true,
            written: false,
            id: None,
            job: None,
        };
        // Before the open, so that a slow inspection or write counts as age.
        let start = self.sample();
        let Some(object) = open(pid) else {
            return visit;
        };
        let Some(image) = image(&object) else {
            return visit;
        };
        if self.cancelled() {
            visit.keep_listing = false;
            return visit;
        }
        visit.written = report(pid, &image);
        if !visit.written {
            return visit;
        }
        visit.id = self.number();
        if let (Some(id), Some(start)) = (visit.id, start)
            && self.live()
            && self.held.get() < self.limits.tickets
            && eligible(&image)
            && self.admits(start)
        {
            self.held.set(self.held.get() + 1);
            let owner = self;
            let ticket = Ticket { owner, id, start };
            visit.job = Some(Job { object, ticket });
        }
        visit
    }

    /// The next number, or `None` for good once they run out.
    fn number(&self) -> Option<NonZeroU64> {
        let id = NonZeroU64::MIN.checked_add(self.last_id.get())?;
        self.last_id.set(id.get());
        Some(id)
    }

    /// Reads whether the run was cancelled, which also stops optional work.
    fn cancelled(&self) -> bool {
        let cancelled = self.reads.cancelled();
        if cancelled {
            self.stopped.set(true);
        }
        cancelled
    }

    /// Whether optional work may go on. Every decision to go on reads this
    /// last, so a later change affects only the next one.
    fn live(&self) -> bool {
        !self.cancelled() && !self.stopped.get()
    }

    /// Reads the clock unless stopped. An unusable tick stops the owner.
    fn sample(&self) -> Option<u64> {
        if !self.live() {
            return None;
        }
        let tick = self.reads.tick().filter(|&t| t >= self.last_tick.get());
        match tick {
            Some(tick) => self.last_tick.set(tick),
            None => self.stopped.set(true),
        }
        tick
    }

    /// Whether an observation from `start` may take its next step now.
    fn admits(&self, start: u64) -> bool {
        let now = self.sample();
        let young = younger(now, start, self.limits.observation_age);
        self.live() && young
    }

    /// The value of a supplied step, stopping the owner if it says so.
    fn settle<T>(&self, result: Result<T, Refusal>) -> Option<T> {
        if matches!(result, Err(Refusal::Stop)) {
            self.stopped.set(true);
        }
        result.ok()
    }
}

/// Whether `start` is at most `now` and less than `limit` ticks before it.
fn younger(now: Option<u64>, start: u64, limit: u64) -> bool {
    now.and_then(|now| now.checked_sub(start))
        .is_some_and(|age| age < limit)
}

impl<'a, P> Job<'a, P> {
    /// Checks this job's own object once, unless it is too old or the owner
    /// has stopped. The object is dropped before this returns.
    pub fn evaluate<M>(
        self,
        check: impl FnOnce(&P) -> Result<Evidence<M>, Refusal>,
    ) -> Option<Completion<'a, M>> {
        let owner = self.ticket.owner;
        if !owner.admits(self.ticket.start) {
            return None;
        }
        // `self` stays whole during the check, so a panic also releases the
        // object first.
        let evidence = owner.settle(check(&self.object));
        drop(self.object);
        Some(Completion {
            evidence: evidence?,
            ticket: self.ticket,
        })
    }
}

impl<M> Completion<'_, M> {
    /// The row's number and marker, if everything still holds. `validate` may
    /// be slow, so it runs before the final reads. Nothing supplied runs
    /// between those and the decision, and each is the cutoff for its own
    /// condition only.
    pub fn accept(
        self,
        validate: impl FnOnce(&Evidence<M>) -> Result<(), Refusal>,
    ) -> Option<(NonZeroU64, M)> {
        let Self { evidence, ticket } = &self;
        let owner = ticket.owner;
        if !owner.live() {
            return None;
        }
        let valid = owner.settle(validate(evidence)).is_some();
        // Read even after a discard, which must not hide a reason to stop.
        let now = owner.sample();
        let young = younger(now, ticket.start, owner.limits.observation_age)
            && younger(now, evidence.pass_start, owner.limits.pass_age);
        let current = owner.reads.generation() == evidence.generation;
        let live = owner.live();
        (live && valid && young && current).then_some((self.ticket.id, self.evidence.marker))
    }
}

#[cfg(test)]
mod tests {
    use super::{Refusal::*, *};
    use std::{
        cell::RefCell,
        panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    };

    /// Every generated process has this ID and image, so neither can tell
    /// two of them apart.
    const PID: u32 = 4244;
    const IMAGE: &str = r"\Device\HarddiskVolume3\Contoso\example.exe";

    const LIMITS: Limits = Limits {
        tickets: 2,
        observation_age: 100,
        pass_age: 1000,
    };
    /// The tick at which every test starts.
    const START: u64 = 1000;

    /// One supplied step or release, with the number of the object it used.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        Clock,
        Open,
        Image(u32),
        Report,
        Eligible,
        Check(u32),
        Validate,
        /// Also how many places were still held.
        Close(u32, usize),
    }
    use Step::*;

    /// What happens at one point.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    enum Event {
        #[default]
        Quiet,
        Tick(Option<u64>),
        Change,
        Cancel,
        Panic,
    }
    use Event::*;

    struct World {
        tick: Cell<Option<u64>>,
        generation: Cell<u64>,
        cancelled: Cell<bool>,
        /// Happens during the next clock read.
        during: Cell<Event>,
        log: RefCell<Vec<Step>>,
    }

    impl World {
        fn new() -> Self {
            Self {
                tick: Cell::new(Some(START)),
                generation: Cell::new(0),
                cancelled: Cell::new(false),
                during: Cell::default(),
                log: RefCell::default(),
            }
        }

        fn apply(&self, event: Event) {
            match event {
                Quiet => {}
                Tick(tick) => self.tick.set(tick),
                Change => self.generation.set(self.generation.get() + 1),
                Cancel => self.cancelled.set(true),
                // Unwinds without the panic hook's message.
                Panic => resume_unwind(Box::new(())),
            }
        }

        fn log(&self, step: Step) {
            self.log.borrow_mut().push(step);
        }

        /// The steps since the last call.
        fn steps(&self) -> Vec<Step> {
            self.log.take()
        }
    }

    impl Reads for World {
        fn tick(&self) -> Option<u64> {
            self.log(Clock);
            self.apply(self.during.take());
            self.tick.get()
        }
        fn generation(&self) -> u64 {
            self.generation.get()
        }
        fn cancelled(&self) -> bool {
            self.cancelled.get()
        }
    }

    /// A generated process object that logs its own release.
    struct Object<'a> {
        number: u32,
        owner: &'a Owner<'a>,
        world: &'a World,
    }

    impl Drop for Object<'_> {
        fn drop(&mut self) {
            self.world.log(Close(self.number, self.owner.held.get()));
        }
    }

    fn owner(world: &World, tickets: usize) -> Owner<'_> {
        let limits = Limits { tickets, ..LIMITS };
        Owner::new(Mode::Full, limits, world).expect("an inspecting mode and positive limits")
    }

    /// One visit to object `number`, with `at` called as it is opened and
    /// reported.
    fn visit<'a>(
        owner: &'a Owner<'a>,
        world: &'a World,
        number: u32,
        at: impl Fn(Step),
    ) -> Visit<'a, Object<'a>> {
        owner.startup(
            PID,
            |pid| {
                assert_eq!(pid, PID);
                world.log(Open);
                let object = Object {
                    number,
                    owner,
                    world,
                };
                at(Open);
                Some(object)
            },
            |object| {
                world.log(Image(object.number));
                Some(IMAGE.to_owned())
            },
            |pid, image| {
                assert!(pid == PID && image == IMAGE);
                world.log(Report);
                at(Report);
                true
            },
            |image| {
                assert!(image == IMAGE);
                world.log(Eligible);
                true
            },
        )
    }

    /// A visit that must be written, and its number.
    fn row<'a>(
        owner: &'a Owner<'a>,
        world: &'a World,
        number: u32,
    ) -> (Option<u64>, Option<Job<'a, Object<'a>>>) {
        let visit = visit(owner, world, number, |_| {});
        assert!(visit.keep_listing && visit.written);
        (visit.id.map(NonZeroU64::get), visit.job)
    }

    /// Answers with the object's own number from a pass read just now.
    fn answer(world: &World, object: &Object) -> Result<Evidence<u32>, Refusal> {
        world.log(Check(object.number));
        Ok(Evidence {
            marker: object.number,
            pass_start: world.tick.get().expect("a working clock"),
            generation: world.generation.get(),
        })
    }

    fn accepted(completion: Completion<u32>) -> Option<(u64, u32)> {
        completion
            .accept(|_| Ok(()))
            .map(|(id, marker)| (id.get(), marker))
    }

    #[test]
    fn an_owner_needs_an_inspecting_mode_and_positive_limits() {
        let world = World::new();
        let made = |mode, limits| Owner::new(mode, limits, &world).is_some();
        for mode in [Mode::Full, Mode::FilePermissions, Mode::Permissions] {
            assert!(made(mode, LIMITS));
        }
        assert!(!made(Mode::PathsOnly, LIMITS));
        for limits in [
            Limits {
                tickets: 0,
                ..LIMITS
            },
            Limits {
                observation_age: 0,
                ..LIMITS
            },
            Limits {
                pass_age: 0,
                ..LIMITS
            },
        ] {
            assert!(!made(Mode::Full, limits));
        }
        assert_eq!(world.steps(), []);
    }

    #[test]
    fn a_row_is_reported_before_its_object_is_offered_and_checked_later() {
        let world = World::new();
        let owner = owner(&world, 1);
        let (id, job) = row(&owner, &world, 1);
        assert_eq!(id, Some(1));
        assert_eq!(
            world.steps(),
            [Clock, Open, Image(1), Report, Eligible, Clock]
        );
        let completion = job.unwrap().evaluate(|object| answer(&world, object));
        assert_eq!(world.steps(), [Clock, Check(1), Close(1, 1)]);
        let result = completion.unwrap().accept(|evidence| {
            assert_eq!(evidence.marker, 1);
            world.log(Validate);
            Ok(())
        });
        assert_eq!(result, Some((NonZeroU64::MIN, 1)));
        assert_eq!(world.steps(), [Validate, Clock]);
        assert_eq!(owner.held.get(), 0);
    }

    #[test]
    fn a_visit_without_a_written_row_or_an_eligible_image_has_no_job() {
        // (opens, image, writes, steps after the first clock read)
        let cases = [
            (false, None, true, &[Open][..]),
            (true, None, true, &[Open, Image(1), Close(1, 0)]),
            (
                true,
                Some(IMAGE),
                false,
                &[Open, Image(1), Report, Close(1, 0)],
            ),
            // The ordinary report still gets a name that a job would refuse.
            (
                true,
                Some(""),
                true,
                &[Open, Image(1), Report, Eligible, Close(1, 0)],
            ),
        ];
        for (opens, image, writes, steps) in cases {
            let world = World::new();
            let owner = owner(&world, 1);
            let visit = owner.startup(
                PID,
                |_| {
                    world.log(Open);
                    opens.then(|| Object {
                        number: 1,
                        owner: &owner,
                        world: &world,
                    })
                },
                |object| {
                    world.log(Image(object.number));
                    image.map(str::to_owned)
                },
                |_, name| {
                    assert_eq!(Some(name), image);
                    world.log(Report);
                    writes
                },
                |name| {
                    world.log(Eligible);
                    !name.is_empty()
                },
            );
            let written = image.is_some() && writes;
            assert!(visit.keep_listing && visit.job.is_none());
            assert_eq!(visit.written, written);
            assert_eq!(visit.id.is_some(), written);
            assert_eq!(world.steps().split_first(), Some((&Clock, steps)));
        }
    }

    /// Where an event happens while one object goes from its visit to an
    /// accepted result.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum Phase {
        Opening,
        Reporting,
        Queued,
        Checking,
        Completed,
        Validating,
        FinalClock,
    }
    use Phase::*;

    /// Takes one object all the way, with `event` at `phase`. The result is
    /// whether a row was written and what was accepted.
    fn trial<'a>(
        owner: &'a Owner<'a>,
        world: &'a World,
        phase: Phase,
        event: Event,
    ) -> (bool, Option<(u64, u32)>) {
        let at = |now| {
            if now == phase {
                world.apply(event);
            }
        };
        let visit = visit(owner, world, 1, |step| {
            at(if step == Open { Opening } else { Reporting });
        });
        assert_eq!(visit.keep_listing, visit.written);
        let number = visit.id.map(NonZeroU64::get);
        assert_eq!(number, visit.written.then_some(owner.last_id.get()));
        at(Queued);
        let completion = visit.job.and_then(|job| {
            job.evaluate(|object| {
                let evidence = answer(world, object);
                at(Checking);
                evidence
            })
        });
        at(Completed);
        let result = completion.and_then(|completion| {
            completion.accept(|_| {
                world.log(Validate);
                at(Validating);
                if phase == FinalClock {
                    world.during.set(event);
                }
                Ok(())
            })
        });
        (visit.written, result.map(|(id, marker)| (id.get(), marker)))
    }

    #[test]
    fn every_point_can_end_optional_work_but_only_cancelling_ends_rows() {
        let limit = START + LIMITS.observation_age;
        let phases = [
            Opening, Reporting, Queued, Checking, Completed, Validating, FinalClock,
        ];
        let events = [
            Quiet,
            Tick(Some(limit - 1)),
            Tick(Some(limit)),
            Tick(Some(START - 1)),
            Tick(None),
            Change,
            Cancel,
            Panic,
        ];
        for (phase, event) in phases
            .into_iter()
            .flat_map(|phase| events.map(|event| (phase, event)))
        {
            let case = format!("{event:?} at {phase:?}");
            let world = World::new();
            let owner = owner(&world, 1);
            let run = catch_unwind(AssertUnwindSafe(|| trial(&owner, &world, phase, event)));
            let good = match event {
                Quiet => true,
                Tick(tick) => tick == Some(limit - 1),
                // A pass read after the change is current.
                Change => phase < Checking,
                Cancel | Panic => false,
            };
            match run {
                Ok((written, result)) => {
                    assert_ne!(event, Panic, "{case}");
                    assert_eq!(written, (phase, event) != (Opening, Cancel), "{case}");
                    assert_eq!(result, good.then_some((1, 1)), "{case}");
                }
                Err(_) => assert_eq!(event, Panic, "{case}"),
            }
            // Nothing supplied runs once its condition is known to fail.
            let steps = world.steps();
            assert_eq!(
                steps.contains(&Check(1)),
                good || phase >= Checking || event == Change,
                "{case}"
            );
            let validated = match event {
                Cancel | Panic => phase >= Validating,
                _ => good || phase >= Checking,
            };
            assert_eq!(steps.contains(&Validate), validated, "{case}");
            // The object is released once, before any place it had.
            let closed: Vec<_> = steps
                .into_iter()
                .filter(|step| matches!(step, Close(..)))
                .collect();
            let admitted = good || phase > Reporting || event == Change;
            assert_eq!(closed, [Close(1, usize::from(admitted))], "{case}");
            assert_eq!(owner.held.get(), 0, "{case}");

            // A stop is for good, even if its cause goes away. Later rows are
            // written and numbered all the same, without another clock read.
            let stops = matches!(event, Tick(None) | Cancel) || event == Tick(Some(START - 1));
            assert_eq!(owner.stopped.get(), stops, "{case}");
            world.tick.set(Some(limit));
            world.cancelled.set(false);
            let next = owner.last_id.get() + 1;
            let (written, result) = trial(&owner, &world, Queued, Quiet);
            assert!(written, "{case}");
            assert_eq!(owner.last_id.get(), next, "{case}");
            assert_eq!(result, (!stops).then_some((next, 1)), "{case}");
            assert_eq!(world.steps().contains(&Clock), !stops, "{case}");
        }
    }

    #[test]
    fn a_clock_lost_before_the_open_leaves_only_the_row() {
        let world = World::new();
        world.tick.set(None);
        let owner = owner(&world, 1);
        let (id, job) = row(&owner, &world, 1);
        assert!(id == Some(1) && job.is_none());
        assert_eq!(world.steps(), [Clock, Open, Image(1), Report, Close(1, 0)]);
    }

    #[test]
    fn a_pass_expires_on_its_own_limit() {
        let now = START + 60;
        for (pass_start, good) in [
            (now, true),
            (now - 49, true),
            (now - 50, false),
            // Later than the final read, so not from before it.
            (now + 1, false),
        ] {
            let world = World::new();
            let limits = Limits {
                pass_age: 50,
                ..LIMITS
            };
            let owner = Owner::new(Mode::Full, limits, &world).unwrap();
            let (_, job) = row(&owner, &world, 1);
            let completion = job.unwrap().evaluate(|_| {
                Ok(Evidence {
                    marker: 7,
                    pass_start,
                    generation: 0,
                })
            });
            world.tick.set(Some(now));
            let result = accepted(completion.unwrap());
            assert_eq!(result, good.then_some((1, 7)), "{pass_start}");
            assert!(!owner.stopped.get());
        }
    }

    #[test]
    fn a_refusal_ends_one_result_or_all_optional_work() {
        for refusal in [Discard, Stop] {
            let stops = refusal == Stop;
            // The check of the second object refuses.
            let world = World::new();
            let checked = owner(&world, 2);
            let [first, second] = [1, 2].map(|number| row(&checked, &world, number).1.unwrap());
            let first = first.evaluate(|object| answer(&world, object)).unwrap();
            assert!(second.evaluate::<u32>(|_| Err(refusal)).is_none());
            // Released while both places were still held.
            assert_eq!(world.steps().last(), Some(&Close(2, 2)));
            assert_eq!(checked.stopped.get(), stops);
            let result = first.accept(|_| {
                assert!(!stops, "validated after a stop");
                Ok(())
            });
            assert_eq!(result.is_some(), !stops);

            // The validation of the first answer refuses.
            let validated = owner(&world, 2);
            let [first, second] = [1, 2].map(|number| row(&validated, &world, number).1.unwrap());
            let first = first.evaluate(|object| answer(&world, object)).unwrap();
            assert!(first.accept(|_| Err(refusal)).is_none());
            assert_eq!(validated.stopped.get(), stops);
            let second = second.evaluate(|object| {
                assert!(!stops, "checked after a stop");
                answer(&world, object)
            });
            assert_eq!(second.and_then(accepted), (!stops).then_some((2, 2)));
            assert_eq!((checked.held.get(), validated.held.get()), (0, 0));
        }
    }

    #[test]
    fn a_discarded_answer_does_not_hide_a_reason_to_stop() {
        for event in [Cancel, Tick(None), Tick(Some(START - 1))] {
            for during_clock in [false, true] {
                let world = World::new();
                let owner = owner(&world, 1);
                let (_, job) = row(&owner, &world, 1);
                let completion = job.unwrap().evaluate(|object| answer(&world, object));
                let result = completion.unwrap().accept(|_| {
                    if during_clock {
                        world.during.set(event);
                    } else {
                        world.apply(event);
                    }
                    Err(Discard)
                });
                assert_eq!(result, None);
                assert!(owner.stopped.get(), "{event:?}, {during_clock}");
            }
        }
    }

    #[test]
    fn results_keep_their_own_row_in_any_order() {
        let world = World::new();
        let owner = owner(&world, 2);
        let [first, second] = [10, 20].map(|number| {
            let (_, job) = row(&owner, &world, number);
            job.unwrap()
        });
        let second = second.evaluate(|object| answer(&world, object)).unwrap();
        let first = first.evaluate(|object| answer(&world, object)).unwrap();
        assert_eq!(accepted(second), Some((2, 20)));
        assert_eq!(accepted(first), Some((1, 10)));
    }

    #[test]
    fn one_bound_covers_jobs_and_completions_until_they_are_dropped() {
        for tickets in [1, 2] {
            let world = World::new();
            let owner = owner(&world, tickets);
            let mut jobs: Vec<_> = (0..tickets)
                .map(|_| row(&owner, &world, 1).1.unwrap())
                .collect();
            let mut last = tickets as u64;
            // One more row, which may get a job but always gets a number.
            let mut offer = || {
                last += 1;
                world.steps();
                let (id, job) = row(&owner, &world, 2);
                assert_eq!(id, Some(last));
                if job.is_none() {
                    // Refused before anything else was asked about it.
                    assert_eq!(
                        world.steps(),
                        [Clock, Open, Image(2), Report, Close(2, tickets)]
                    );
                }
                job
            };
            assert!(offer().is_none());
            let job = jobs.pop().unwrap();
            let completion = job.evaluate(|object| answer(&world, object));
            assert!(completion.is_some() && offer().is_none());
            // Growing too old gives nothing back while it is still held.
            world.tick.set(Some(START + LIMITS.observation_age));
            assert!(offer().is_none());
            // A lost completion does, and then a lost job.
            drop(completion);
            let job = offer();
            assert!(job.is_some() && offer().is_none());
            drop(job);
            assert_eq!(world.steps().last(), Some(&Close(2, tickets)));
            assert!(offer().is_some());
            drop(jobs);
            assert_eq!(owner.held.get(), 0);
        }
    }

    #[test]
    fn numbers_run_out_without_repeating_or_losing_rows() {
        let world = World::new();
        let owner = owner(&world, 2);
        owner.last_id.set(u64::MAX - 1);
        let (id, job) = row(&owner, &world, 1);
        assert_eq!(id, Some(u64::MAX));
        for number in [2, 3] {
            let (id, job) = row(&owner, &world, number);
            assert!(id.is_none() && job.is_none());
        }
        let completion = job.unwrap().evaluate(|object| answer(&world, object));
        assert_eq!(accepted(completion.unwrap()), Some((u64::MAX, 1)));
    }
}

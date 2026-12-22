//! Deciding when one owner should attempt to refresh a list of packages.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`
//! and nothing in the monitor, the commands or the output uses it. It reads
//! no packages, accounts or system clock and sets no timer.
//!
//! One schedule models one stable calling account and one subscription
//! lifetime. Its owner must stop it when either ends or is in doubt, and
//! start again from a new one. A quiet interval only paces reads. It never
//! proves that Windows finished an update, and no decision here says which
//! packages are installed.

use std::mem;

/// Durations in the caller's ticks. All must be positive.
#[derive(Clone, Copy)]
pub struct Policy {
    /// How long a first demand waits for the second one.
    pub pair: u64,
    /// How long after the second demand an attempt may still start.
    pub lifetime: u64,
    /// How long the change count must look unchanged before an attempt.
    /// Shorter than `lifetime`.
    pub quiet: u64,
    /// Least wait after any attempt completes. At most `cap`.
    pub cooldown: u64,
    /// Longest wait after consecutive failures.
    pub cap: u64,
}

/// Why the owner is taking a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// One new, independent observation, already scoped and matchable, that
    /// the gate could not answer because it had no usable pass. The schedule
    /// cannot check this, or tell a repeated observation from a new one.
    Demand,
    /// A request to reconsider the current state. It may be early, late or
    /// repeated.
    Wake,
}

/// The current tick and this lifetime's cumulative change count. Neither may
/// decrease, and a count of `u64::MAX` is terminal.
#[derive(Clone, Copy)]
pub struct Sample {
    pub tick: u64,
    pub changes: u64,
}

/// How an attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failure,
    /// The gate, scope or owner is finished.
    Stop,
}

/// What the owner should do after a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Nothing until the next demand.
    Idle,
    /// Keep a single wake, at this absolute tick.
    WakeAt(u64),
    /// This schedule is finished and needs a new one in its place.
    Stopped,
}

/// Two demands waiting for one attempt.
struct Batch {
    /// The change count the due check compares against.
    changes: u64,
    due: u64,
    deadline: u64,
}

enum State {
    Empty,
    /// One demand, forgotten at `until`.
    Interested {
        until: u64,
    },
    Pending(Batch),
    Stopped,
}

/// Paces attempts for one owner. Each takes two demands and starts at least
/// `cooldown` ticks after the previous one completed.
pub struct Schedule {
    policy: Policy,
    state: State,
    last: Sample,
    /// The earliest tick the previous attempt lets another one start.
    earliest: u64,
    /// The wait if the next attempt fails.
    failure_delay: u64,
}

impl Schedule {
    /// An empty schedule, or `None` for an invalid policy.
    pub fn new(policy: Policy) -> Option<Self> {
        let Policy {
            pair,
            lifetime,
            quiet,
            cooldown,
            cap,
        } = policy;
        let valid = pair > 0 && quiet > 0 && quiet < lifetime && cooldown > 0 && cooldown <= cap;
        valid.then_some(Self {
            policy,
            state: State::Empty,
            last: Sample {
                tick: 0,
                changes: 0,
            },
            earliest: 0,
            failure_delay: cooldown,
        })
    }

    /// Stops the schedule for good.
    pub fn stop(&mut self) {
        self.state = State::Stopped;
    }

    /// Takes one step at `sample`, calling `attempt` at most once and only
    /// when a refresh is due. `attempt` returns a sample from its completion.
    /// A missing or invalid sample, or a tick that does not fit in a `u64`,
    /// stops the schedule, as does a panic in `attempt`.
    pub fn step(
        &mut self,
        event: Event,
        sample: Option<Sample>,
        attempt: impl FnOnce() -> (Option<Sample>, Outcome),
    ) -> Next {
        // Stays stopped unless the step completes.
        let state = mem::replace(&mut self.state, State::Stopped);
        match self.advance(state, event, sample, attempt) {
            Some(state) => {
                let next = match &state {
                    State::Empty | State::Interested { .. } => Next::Idle,
                    State::Pending(batch) => Next::WakeAt(batch.due),
                    State::Stopped => Next::Stopped,
                };
                self.state = state;
                next
            }
            None => Next::Stopped,
        }
    }

    /// The state after one step, or `None` to stop.
    fn advance(
        &mut self,
        state: State,
        event: Event,
        sample: Option<Sample>,
        attempt: impl FnOnce() -> (Option<Sample>, Outcome),
    ) -> Option<State> {
        if matches!(state, State::Stopped) {
            return None;
        }
        let Sample { tick, changes } = self.accept(sample)?;
        let state = match state {
            State::Interested { until } if tick >= until => State::Empty,
            State::Pending(batch) if tick >= batch.deadline => State::Empty,
            state => state,
        };
        match (state, event) {
            (State::Empty, Event::Demand) => Some(State::Interested {
                until: tick.checked_add(self.policy.pair)?,
            }),
            (State::Interested { .. }, Event::Demand) => {
                let deadline = tick.checked_add(self.policy.lifetime)?;
                let quiet = tick.checked_add(self.policy.quiet)?;
                Some(pending(Batch {
                    changes,
                    due: quiet.max(self.earliest),
                    deadline,
                }))
            }
            (State::Pending(batch), _) if tick >= batch.due => {
                if changes == batch.changes {
                    self.run(attempt)?;
                    return Some(State::Empty);
                }
                Some(pending(Batch {
                    changes,
                    due: tick.checked_add(self.policy.quiet)?,
                    ..batch
                }))
            }
            // An early step, or a wake with nothing pending.
            (state, _) => Some(state),
        }
    }

    /// Records a sample, or returns `None` if it is missing or invalid.
    fn accept(&mut self, sample: Option<Sample>) -> Option<Sample> {
        let sample = sample.filter(|sample| {
            sample.tick >= self.last.tick
                && sample.changes >= self.last.changes
                && sample.changes != u64::MAX
        })?;
        self.last = sample;
        Some(sample)
    }

    /// Makes one attempt and sets the wait after it. `None` means stop.
    fn run(&mut self, attempt: impl FnOnce() -> (Option<Sample>, Outcome)) -> Option<()> {
        let before = self.last.changes;
        let (sample, outcome) = attempt();
        if outcome == Outcome::Stop {
            return None;
        }
        let Sample { tick, changes } = self.accept(sample)?;
        let delay = if outcome == Outcome::Success && changes == before {
            self.failure_delay = self.policy.cooldown;
            self.policy.cooldown
        } else {
            let doubled = self.failure_delay.saturating_mul(2).min(self.policy.cap);
            mem::replace(&mut self.failure_delay, doubled)
        };
        self.earliest = tick.checked_add(delay)?;
        Some(())
    }
}

/// Keeps `batch` only if its due check comes before its deadline.
fn pending(batch: Batch) -> State {
    if batch.due < batch.deadline {
        State::Pending(batch)
    } else {
        State::Empty
    }
}

#[cfg(test)]
mod tests {
    use super::{Event::*, Next::*, *};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    const POLICY: Policy = Policy {
        pair: 100,
        lifetime: 50,
        quiet: 10,
        cooldown: 20,
        cap: 70,
    };

    fn schedule(policy: Policy) -> Schedule {
        Schedule::new(policy).expect("the policy is valid")
    }

    fn at(tick: u64, changes: u64) -> Option<Sample> {
        Some(Sample { tick, changes })
    }

    /// One step that must not attempt anything.
    fn rest(schedule: &mut Schedule, event: Event, sample: Option<Sample>) -> Next {
        schedule.step(event, sample, || panic!("unexpected attempt"))
    }

    /// Two demands on one tick. The first must leave the schedule idle, which
    /// also shows that no earlier demand was still waiting.
    fn pair(schedule: &mut Schedule, tick: u64, changes: u64) -> Next {
        assert_eq!(rest(schedule, Demand, at(tick, changes)), Idle);
        rest(schedule, Demand, at(tick, changes))
    }

    /// One step that must make exactly one attempt.
    fn attempt(
        schedule: &mut Schedule,
        event: Event,
        start: Option<Sample>,
        end: Option<Sample>,
        outcome: Outcome,
    ) -> Next {
        let mut calls = 0;
        let next = schedule.step(event, start, || {
            calls += 1;
            (end, outcome)
        });
        assert_eq!(calls, 1);
        next
    }

    /// Shows it stays stopped, starting with a wake any live schedule accepts.
    fn assert_stopped(schedule: &mut Schedule) {
        for event in [Wake, Demand] {
            let sample = at(u64::MAX, u64::MAX - 1);
            assert_eq!(rest(schedule, event, sample), Stopped);
        }
    }

    #[test]
    fn a_policy_needs_positive_ordered_durations() {
        let cases = [
            (POLICY, true),
            (Policy { pair: 0, ..POLICY }, false),
            (
                Policy {
                    lifetime: 0,
                    ..POLICY
                },
                false,
            ),
            (Policy { quiet: 0, ..POLICY }, false),
            (
                Policy {
                    cooldown: 0,
                    ..POLICY
                },
                false,
            ),
            (Policy { cap: 0, ..POLICY }, false),
            (
                Policy {
                    quiet: 49,
                    ..POLICY
                },
                true,
            ),
            (
                Policy {
                    quiet: 50,
                    ..POLICY
                },
                false,
            ),
            (Policy { cap: 20, ..POLICY }, true),
            (Policy { cap: 19, ..POLICY }, false),
        ];
        for (case, (policy, valid)) in cases.into_iter().enumerate() {
            assert_eq!(Schedule::new(policy).is_some(), valid, "case {case}");
        }
    }

    #[test]
    fn an_attempt_needs_two_demands_inside_the_window() {
        let mut schedule = schedule(POLICY);
        assert_eq!(rest(&mut schedule, Wake, at(0, 0)), Idle);
        // Sparse demand never pairs, and each late one starts a new window.
        for tick in [0, 100, 200] {
            assert_eq!(rest(&mut schedule, Demand, at(tick, 0)), Idle);
            assert_eq!(rest(&mut schedule, Wake, at(tick + 99, 0)), Idle);
        }
        // A change does not disturb the marker or count as a demand.
        assert_eq!(rest(&mut schedule, Wake, at(299, 1)), Idle);
        assert_eq!(rest(&mut schedule, Demand, at(299, 1)), WakeAt(309));
    }

    #[test]
    fn demands_merge_into_one_attempt_without_moving_it() {
        let mut schedule = schedule(POLICY);
        assert_eq!(pair(&mut schedule, 0, 0), WakeAt(10));
        for (event, tick) in [(Wake, 0), (Demand, 5), (Wake, 9), (Wake, 9), (Demand, 9)] {
            assert_eq!(rest(&mut schedule, event, at(tick, 0)), WakeAt(10));
        }
        let end = at(12, 0);
        assert_eq!(
            attempt(&mut schedule, Demand, at(10, 0), end, Outcome::Success),
            Idle
        );
        // Neither the merged demands nor the old wake count for anything now.
        assert_eq!(rest(&mut schedule, Wake, at(12, 0)), Idle);
        assert_eq!(pair(&mut schedule, 40, 0), WakeAt(50));
    }

    #[test]
    fn an_expired_batch_never_starts() {
        // The last tick before the deadline still may.
        let mut overdue = schedule(POLICY);
        assert_eq!(pair(&mut overdue, 0, 0), WakeAt(10));
        let end = at(49, 0);
        assert_eq!(
            attempt(&mut overdue, Wake, end, end, Outcome::Success),
            Idle
        );

        for tick in [50, 1_000_000] {
            let mut woken = schedule(POLICY);
            assert_eq!(pair(&mut woken, 0, 0), WakeAt(10));
            assert_eq!(rest(&mut woken, Wake, at(tick, 0)), Idle);
            assert_eq!(pair(&mut woken, tick, 0), WakeAt(tick + 10));

            // A demand on that tick is the first of a new pair.
            let mut demanded = schedule(POLICY);
            assert_eq!(pair(&mut demanded, 0, 0), WakeAt(10));
            assert_eq!(rest(&mut demanded, Demand, at(tick, 0)), Idle);
            assert_eq!(rest(&mut demanded, Demand, at(tick, 0)), WakeAt(tick + 10));
        }
    }

    #[test]
    fn a_change_rearms_from_the_due_check_that_saw_it() {
        let mut schedule = schedule(POLICY);
        assert_eq!(pair(&mut schedule, 0, 3), WakeAt(10));
        // Seen early, a change moves neither the wake nor the baseline.
        assert_eq!(rest(&mut schedule, Demand, at(5, 4)), WakeAt(10));
        assert_eq!(rest(&mut schedule, Wake, at(17, 4)), WakeAt(27));
        assert_eq!(rest(&mut schedule, Wake, at(26, 4)), WakeAt(27));
        let end = at(28, 4);
        assert_eq!(
            attempt(&mut schedule, Wake, at(27, 4), end, Outcome::Success),
            Idle
        );
    }

    #[test]
    fn repeated_changes_cannot_extend_a_batch() {
        // (lifetime, due checks), where checks = (lifetime - 1) / quiet.
        for (lifetime, checks) in [(11, 1), (50, 4), (51, 5)] {
            let mut schedule = schedule(Policy { lifetime, ..POLICY });
            assert_eq!(pair(&mut schedule, 0, 0), WakeAt(10));
            for check in 1..checks {
                assert_eq!(
                    rest(&mut schedule, Wake, at(check * 10, check)),
                    WakeAt(check * 10 + 10)
                );
            }
            // The last one drops the batch along with the demand it came with.
            let tick = checks * 10;
            assert_eq!(rest(&mut schedule, Demand, at(tick, checks)), Idle);
            assert_eq!(pair(&mut schedule, tick, checks), WakeAt(tick + 10));
        }
    }

    #[test]
    fn waits_count_from_completion_and_only_success_resets_them() {
        use Outcome::{Failure, Success};
        let lifetime = 1_000;
        let mut schedule = schedule(Policy { lifetime, ..POLICY });
        let (mut tick, mut changes) = (0, 0);
        let mut due = 10;
        // (outcome, ticks taken, changes during the attempt, wait after it)
        let steps = [
            (Success, 5, 0, 20),
            (Success, 500, 0, 20),
            (Failure, 5, 0, 20),
            (Failure, 500, 0, 40),
            (Success, 5, 1, 70),
            (Failure, 5, 2, 70),
            // Completes exactly at its deadline.
            (Success, lifetime - 70, 0, 20),
            (Success, 5, 1, 20),
            (Failure, 5, 0, 40),
            // Completes long after it.
            (Success, lifetime * 5, 0, 20),
            (Failure, 5, 0, 20),
        ];
        for (step, (outcome, taken, changed, wait)) in steps.into_iter().enumerate() {
            assert_eq!(
                pair(&mut schedule, tick, changes),
                WakeAt(due),
                "step {step}"
            );
            let start = at(due, changes);
            tick = due + taken;
            changes += changed;
            let end = at(tick, changes);
            assert_eq!(
                attempt(&mut schedule, Wake, start, end, outcome),
                Idle,
                "step {step}"
            );
            // Nothing retries by itself, even once the wait is over.
            assert_eq!(rest(&mut schedule, Wake, end), Idle);
            due = tick + wait;
        }
        assert_eq!(rest(&mut schedule, Wake, at(due, changes)), Idle);
        assert_eq!(
            pair(&mut schedule, due, changes),
            WakeAt(due + 10),
            "a finished wait adds nothing"
        );
    }

    #[test]
    fn a_pair_the_cooldown_outlasts_is_dropped_whole() {
        let mut schedule = schedule(Policy {
            cooldown: 60,
            ..POLICY
        });
        assert_eq!(pair(&mut schedule, 0, 0), WakeAt(10));
        let end = at(10, 0);
        assert_eq!(
            attempt(&mut schedule, Wake, end, end, Outcome::Success),
            Idle
        );
        // Another attempt may start at 70, the second pair's deadline.
        assert_eq!(pair(&mut schedule, 10, 0), Idle);
        assert_eq!(pair(&mut schedule, 20, 0), Idle);
        assert_eq!(rest(&mut schedule, Wake, at(20, 0)), Idle);
        assert_eq!(pair(&mut schedule, 21, 0), WakeAt(70));
    }

    #[test]
    fn an_expired_batch_or_marker_keeps_the_failure_history() {
        let mut schedule = schedule(Policy { pair: 5, ..POLICY });
        assert_eq!(pair(&mut schedule, 0, 0), WakeAt(10));
        let end = at(10, 0);
        assert_eq!(
            attempt(&mut schedule, Wake, end, end, Outcome::Failure),
            Idle
        );
        // An expired marker does not end the cooldown.
        assert_eq!(rest(&mut schedule, Demand, at(10, 0)), Idle);
        assert_eq!(rest(&mut schedule, Wake, at(15, 0)), Idle);
        assert_eq!(pair(&mut schedule, 15, 0), WakeAt(30));
        assert_eq!(rest(&mut schedule, Wake, at(65, 0)), Idle);
        // An expired batch does not reset the doubled wait.
        assert_eq!(pair(&mut schedule, 65, 0), WakeAt(75));
        let end = at(75, 0);
        assert_eq!(
            attempt(&mut schedule, Wake, end, end, Outcome::Failure),
            Idle
        );
        assert_eq!(pair(&mut schedule, 75, 0), WakeAt(115));
    }

    #[test]
    fn a_tick_past_the_end_stops_the_schedule() {
        const MAX: u64 = u64::MAX;
        let policy = Policy {
            pair: 1,
            lifetime: 10,
            quiet: 3,
            cooldown: 5,
            cap: 5,
        };

        // The marker's end.
        let mut marker = schedule(policy);
        assert_eq!(rest(&mut marker, Wake, at(MAX, 0)), Idle);
        assert_eq!(rest(&mut marker, Demand, at(MAX, 0)), Stopped);
        assert_stopped(&mut marker);

        // The deadline alone, then the deadline and the due check.
        for tick in [MAX - 9, MAX - 2] {
            let mut admission = schedule(policy);
            assert_eq!(pair(&mut admission, tick, 0), Stopped);
            assert_stopped(&mut admission);
        }

        // Both fit, with the deadline exactly at the end, but a later check
        // may not.
        let mut expired = schedule(policy);
        assert_eq!(pair(&mut expired, MAX - 10, 0), WakeAt(MAX - 7));
        assert_eq!(rest(&mut expired, Wake, at(MAX, 0)), Idle);
        let mut dropped = schedule(policy);
        assert_eq!(pair(&mut dropped, MAX - 10, 0), WakeAt(MAX - 7));
        assert_eq!(rest(&mut dropped, Wake, at(MAX - 3, 1)), Idle);
        let mut changed = schedule(policy);
        assert_eq!(pair(&mut changed, MAX - 10, 0), WakeAt(MAX - 7));
        assert_eq!(rest(&mut changed, Wake, at(MAX - 2, 1)), Stopped);
        assert_stopped(&mut changed);

        // The wait after an attempt, which may end exactly at the end.
        for outcome in [Outcome::Success, Outcome::Failure] {
            for (tick, next) in [(MAX - 5, Idle), (MAX - 4, Stopped)] {
                let mut finished = schedule(policy);
                assert_eq!(pair(&mut finished, MAX - 10, 0), WakeAt(MAX - 7));
                let start = at(MAX - 7, 0);
                assert_eq!(
                    attempt(&mut finished, Wake, start, at(tick, 0), outcome),
                    next
                );
                // A deadline past the end stops even a pair the wait rules out.
                assert_eq!(rest(&mut finished, Demand, at(tick, 0)), next);
                assert_eq!(rest(&mut finished, Demand, at(tick, 0)), Stopped);
            }
        }
    }

    #[test]
    fn doubling_the_wait_cannot_overflow() {
        let cooldown = u64::MAX / 2 + 1;
        for cap in [u64::MAX, u64::MAX - 1] {
            let mut schedule = schedule(Policy {
                pair: 1,
                lifetime: u64::MAX - 1,
                quiet: 1,
                cooldown,
                cap,
            });
            assert_eq!(pair(&mut schedule, 0, 0), WakeAt(1));
            let end = at(1, 0);
            assert_eq!(
                attempt(&mut schedule, Wake, end, end, Outcome::Failure),
                Idle
            );
            assert_eq!(schedule.failure_delay, cap);
            let due = cooldown + 1;
            assert_eq!(pair(&mut schedule, 1, 0), WakeAt(due));
            let end = at(due, 0);
            assert_eq!(
                attempt(&mut schedule, Wake, end, end, Outcome::Failure),
                Stopped
            );
            assert_stopped(&mut schedule);
        }
    }

    /// Schedules in every resting state at tick 200 and count 5, the last one
    /// with a batch that is due at 210 and expires at 250.
    fn resting() -> [Schedule; 3] {
        let mut empty = schedule(POLICY);
        assert_eq!(rest(&mut empty, Wake, at(200, 5)), Idle);
        let mut interested = schedule(POLICY);
        assert_eq!(rest(&mut interested, Demand, at(200, 5)), Idle);
        let mut pending = schedule(POLICY);
        assert_eq!(pair(&mut pending, 200, 5), WakeAt(210));
        [empty, interested, pending]
    }

    #[test]
    fn an_invalid_sample_stops_any_step() {
        let samples = [
            None,
            at(199, 5),
            at(200, 4),
            // Due, then expired.
            at(210, 4),
            at(300, 4),
            at(200, u64::MAX),
            at(210, u64::MAX),
        ];
        for sample in samples {
            for event in [Demand, Wake] {
                for mut schedule in resting() {
                    assert_eq!(rest(&mut schedule, event, sample), Stopped);
                    assert_stopped(&mut schedule);
                }
            }
        }
    }

    #[test]
    fn an_explicit_stop_is_final() {
        for mut schedule in resting() {
            schedule.stop();
            schedule.stop();
            assert_stopped(&mut schedule);
        }
    }

    #[test]
    fn an_attempt_can_end_the_schedule() {
        use Outcome::{Failure, Stop, Success};
        let ends = [
            (at(210, 5), Stop),
            (None, Stop),
            (None, Success),
            (None, Failure),
            (at(209, 5), Success),
            (at(210, 4), Success),
            (at(210, u64::MAX), Success),
            (at(210, u64::MAX), Failure),
        ];
        for (end, outcome) in ends {
            let [.., mut schedule] = resting();
            assert_eq!(
                attempt(&mut schedule, Wake, at(210, 5), end, outcome),
                Stopped
            );
            assert_stopped(&mut schedule);
        }
    }

    #[test]
    fn a_panic_in_an_attempt_leaves_the_schedule_stopped() {
        let [.., mut schedule] = resting();
        let mut calls = 0;
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            schedule.step(Wake, at(210, 5), || {
                calls += 1;
                panic!("generated failure")
            })
        }));
        assert!(unwound.is_err());
        assert_eq!(calls, 1);
        assert_stopped(&mut schedule);
    }
}

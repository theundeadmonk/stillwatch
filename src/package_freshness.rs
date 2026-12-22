//! Deciding whether one earlier pass of package records may still answer a
//! membership question.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`
//! and nothing in the monitor, the commands or the output uses it. It reads
//! no packages, accounts or system clock and subscribes to nothing.
//!
//! One gate models one stable, non-impersonating caller and one fully
//! established subscription. Its owner must stop it when either ends or is in
//! doubt, and start again from an empty one. An answer describes one decision
//! about a past pass, never current registration. A missed or late signal can
//! leave a stale answer until the pass expires. This is a single-thread model
//! and is not suitable for real notification callbacks.

use super::{
    package_identity::Identity,
    package_match::{Finding, Index},
};
use std::{cell::Cell, rc::Rc};

/// The generation of a permanently stopped gate.
const STOPPED: u64 = u64::MAX;

/// Why there is no answer or no stored pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// No usable pass. Another refresh is allowed.
    Unavailable,
    /// This gate is finished and needs a new one in its place.
    Stopped,
}

/// Membership in the stored pass, without anything that identifies it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Unique,
    Ambiguous,
    NotListed,
    /// The pass is usable but the observation has no name to look up. The
    /// caller's own observation says why.
    Unmatchable,
}

/// Invalidates one gate's passes. It holds only that gate's generation.
#[derive(Clone)]
pub struct Signal(Rc<Cell<u64>>);

impl Signal {
    /// Reports a change. Running out of generations stops the gate.
    pub fn change(&self) {
        self.0.set(self.0.get().saturating_add(1));
    }

    /// Stops the gate for good.
    pub fn stop(&self) {
        self.0.set(STOPPED);
    }

    fn generation(&self) -> Result<u64, Rejection> {
        match self.0.get() {
            STOPPED => Err(Rejection::Stopped),
            generation => Ok(generation),
        }
    }
}

/// A complete pass and the tick and generation from before it was read.
struct View {
    index: Index,
    start: u64,
    generation: u64,
}

/// Holds at most one pass and answers from it only while it is unchanged and
/// younger than `max_age` ticks, counted from before it was read.
pub struct Gate<C> {
    clock: C,
    max_age: u64,
    last_tick: u64,
    signal: Signal,
    view: Option<View>,
}

impl<C: FnMut() -> Option<u64>> Gate<C> {
    /// An empty gate and its signal, or `None` for a zero `max_age`. A clock
    /// that returns `None` or goes backwards stops the gate.
    pub fn new(max_age: u64, clock: C) -> Option<(Self, Signal)> {
        if max_age == 0 {
            return None;
        }
        let signal = Signal(Rc::new(Cell::new(0)));
        let gate = Self {
            clock,
            max_age,
            last_tick: 0,
            signal: signal.clone(),
            view: None,
        };
        Some((gate, signal))
    }

    /// Discards any stored pass, then stores the one `supply` returns if it is
    /// complete and still usable. `supply` must read a new pass from its start
    /// within the call.
    pub fn refresh(&mut self, supply: impl FnOnce() -> Option<Index>) -> Result<(), Rejection> {
        self.view = None;
        let generation = self.signal.generation()?;
        let start = self.sample(generation)?;
        let index = supply();
        self.check(start, generation)?;
        let index = index
            .filter(Index::is_complete)
            .ok_or(Rejection::Unavailable)?;
        self.view = Some(View {
            index,
            start,
            generation,
        });
        Ok(())
    }

    /// Looks `identity` up in the stored pass, which must be usable both
    /// before and after. Any rejection discards the pass.
    pub fn lookup(&mut self, identity: &Identity) -> Result<Answer, Rejection> {
        // Put back only once the answer is accepted.
        let view = self.view.take();
        self.signal.generation()?;
        let view = view.ok_or(Rejection::Unavailable)?;
        self.check(view.start, view.generation)?;
        let answer = match view.index.find(identity).finding {
            Finding::Unique(_) => Ok(Answer::Unique),
            Finding::Ambiguous => Ok(Answer::Ambiguous),
            Finding::NotListed => Ok(Answer::NotListed),
            Finding::NoPackage | Finding::EmptyEvent | Finding::Unavailable | Finding::Invalid => {
                Ok(Answer::Unmatchable)
            }
            // Never stored, so not expected.
            Finding::Incomplete => Err(Rejection::Unavailable),
        };
        self.check(view.start, view.generation)?;
        let answer = answer?;
        self.view = Some(view);
        Ok(answer)
    }

    /// Requires a pass from `start` and `generation` to be usable now.
    fn check(&mut self, start: u64, generation: u64) -> Result<(), Rejection> {
        let age = self.sample(generation)?.checked_sub(start);
        if age.is_some_and(|age| age < self.max_age) {
            Ok(())
        } else {
            Err(Rejection::Unavailable)
        }
    }

    /// Reads the clock unless stopped, then requires `generation` to be
    /// current, as a signal can arrive during the read.
    fn sample(&mut self, generation: u64) -> Result<u64, Rejection> {
        self.signal.generation()?;
        match (self.clock)() {
            Some(tick) if tick >= self.last_tick => self.last_tick = tick,
            _ => self.signal.stop(),
        }
        if self.signal.generation()? == generation {
            Ok(self.last_tick)
        } else {
            Err(Rejection::Unavailable)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::package_identity::{Outcome, Source, full_name},
        super::package_match::{Pass, Row},
        Answer::*,
        Rejection::*,
        *,
    };
    use std::{cell::RefCell, collections::VecDeque, mem::discriminant};

    const X64: &str = "Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe";
    const X86: &str = "Contoso.Example_1.2.3.4_x86__8wekyb3d8bbwe";
    const NEWER: &str = "Contoso.Example_1.2.3.5_x64__8wekyb3d8bbwe";

    /// What arrives on the signal at one point.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Event {
        Quiet,
        Changes(usize),
        Stop,
    }
    use Event::*;

    impl Event {
        fn send(self, signal: &Signal) {
            match self {
                Quiet => {}
                Changes(count) => (0..count).for_each(|_| signal.change()),
                Stop => signal.stop(),
            }
        }
    }

    /// One clock read: what it returns and what arrives during it.
    type Step = (Option<u64>, Event);

    fn at(ticks: [u64; 2]) -> [Step; 2] {
        ticks.map(|tick| (Some(tick), Quiet))
    }

    /// What the supplier returns.
    #[derive(Clone, Copy)]
    enum Supply<'a> {
        Clean(&'a [&'a str]),
        Failed,
        Incomplete,
    }
    use Supply::*;

    fn units(name: &str) -> Vec<u16> {
        name.encode_utf16().collect()
    }

    /// Reads a new generated pass through the matcher's own reader.
    fn read(names: &[&str]) -> Option<Index> {
        let mut names = names.iter().map(|name| units(name));
        let next = Cell::new(None);
        Index::read(
            || {
                let name = names.next();
                let more = name.is_some();
                next.set(name);
                Some(more)
            },
            || next.take().map(|name| (name, [Some(false); 4])),
        )
    }

    fn identity(outcome: Outcome) -> Identity {
        Identity {
            source: Source::Event,
            outcome,
        }
    }

    fn present(name: &str) -> Identity {
        let field: Vec<u16> = name.encode_utf16().chain([0]).collect();
        identity(Outcome::Present(full_name(&field).expect("a valid name")))
    }

    /// A gate with a scripted clock. `reads` and `supplied` count the calls.
    struct Rig {
        gate: Gate<Box<dyn FnMut() -> Option<u64>>>,
        signal: Signal,
        script: Rc<RefCell<VecDeque<Step>>>,
        reads: Rc<Cell<usize>>,
        supplied: usize,
    }

    impl Rig {
        fn new(max_age: u64) -> Self {
            let script = Rc::new(RefCell::new(VecDeque::<Step>::new()));
            let reads = Rc::new(Cell::new(0));
            let slot = Rc::new(RefCell::new(None::<Signal>));
            let clock = {
                let (script, reads, slot) = (script.clone(), reads.clone(), slot.clone());
                move || {
                    reads.set(reads.get() + 1);
                    let (tick, event) = script.borrow_mut().pop_front().expect("a scripted read");
                    event.send(slot.borrow().as_ref().expect("a signal"));
                    tick
                }
            };
            let clock: Box<dyn FnMut() -> Option<u64>> = Box::new(clock);
            let (gate, signal) = Gate::new(max_age, clock).expect("a positive limit");
            *slot.borrow_mut() = Some(signal.clone());
            Self {
                gate,
                signal,
                script,
                reads,
                supplied: 0,
            }
        }

        /// A gate of age limit 10 that read `names` from 100 to 104.
        fn filled(names: &[&str]) -> Self {
            let mut rig = Self::new(10);
            assert_eq!(rig.refresh(at([100, 104]), Clean(names)), Ok(()));
            rig
        }

        fn refresh(&mut self, script: [Step; 2], supply: Supply) -> Result<(), Rejection> {
            self.refresh_during(script, supply, Quiet)
        }

        /// Refreshes while `event` arrives inside the supplier.
        fn refresh_during(
            &mut self,
            script: [Step; 2],
            supply: Supply,
            event: Event,
        ) -> Result<(), Rejection> {
            *self.script.borrow_mut() = script.into();
            let result = self.gate.refresh(|| {
                self.supplied += 1;
                event.send(&self.signal);
                match supply {
                    Clean(names) => read(names),
                    Failed => None,
                    Incomplete => Some(Index::new(
                        Pass::Finished,
                        &[Row {
                            full_name: None,
                            flags: [None; 4],
                        }],
                    )),
                }
            });
            assert_eq!(self.gate.view.is_some(), result.is_ok());
            result
        }

        fn lookup(&mut self, script: [Step; 2], identity: &Identity) -> Result<Answer, Rejection> {
            *self.script.borrow_mut() = script.into();
            let result = self.gate.lookup(identity);
            assert_eq!(self.gate.view.is_some(), result.is_ok());
            result
        }

        fn find(&mut self, ticks: [u64; 2], name: &str) -> Result<Answer, Rejection> {
            self.lookup(at(ticks), &present(name))
        }

        fn calls(&self) -> (usize, usize) {
            (self.reads.get(), self.supplied)
        }

        /// Requires `rejection` from both operations' next use, without a
        /// clock read from a lookup or any call at all once stopped.
        fn assert_rejects(&mut self, rejection: Rejection) {
            let calls = self.calls();
            assert_eq!(self.find([105, 105], X64), Err(rejection));
            assert_eq!(self.calls(), calls);
            if rejection == Stopped {
                self.signal.change();
                assert_eq!(self.refresh(at([105, 105]), Clean(&[X64])), Err(Stopped));
                assert_eq!(self.find([105, 105], X64), Err(Stopped));
                assert_eq!(self.calls(), calls);
            }
        }
    }

    #[test]
    fn a_new_gate_is_empty_and_needs_an_age_limit() {
        assert!(Gate::new(0, || Some(0)).is_none());
        let mut rig = Rig::new(1);
        rig.assert_rejects(Unavailable);
        // Without a pass, even an observation without a name says no more.
        let result = rig.lookup(at([0, 0]), &identity(Outcome::NoPackage));
        assert_eq!(result, Err(Unavailable));
        rig.signal.stop();
        rig.assert_rejects(Stopped);
        assert_eq!(rig.calls(), (0, 0));
    }

    #[test]
    fn a_usable_pass_answers_and_leaves_the_observation_alone() {
        let mut rig = Rig::filled(&[X86, X64, X86]);
        for outcome in [
            Outcome::NoPackage,
            Outcome::EmptyEvent,
            Outcome::Unavailable,
            Outcome::Invalid,
        ] {
            let kind = discriminant(&outcome);
            let observed = identity(outcome);
            assert_eq!(rig.lookup(at([105, 105]), &observed), Ok(Unmatchable));
            assert_eq!(observed.source, Source::Event);
            assert_eq!(discriminant(&observed.outcome), kind);
            // An observation without a name does not spoil the pass.
            assert_eq!(rig.find([105, 105], X64), Ok(Unique));
            assert_eq!(rig.find([105, 105], X86), Ok(Ambiguous));
            assert_eq!(rig.find([105, 105], NEWER), Ok(NotListed));
        }
        assert_eq!(rig.supplied, 1);
        assert_eq!(Rig::filled(&[]).find([104, 104], X64), Ok(NotListed));
    }

    #[test]
    fn a_refresh_replaces_the_pass_even_when_it_fails() {
        let mut rig = Rig::filled(&[X64]);
        assert_eq!(rig.find([104, 104], X64), Ok(Unique));
        assert_eq!(rig.refresh(at([105, 105]), Clean(&[NEWER])), Ok(()));
        assert_eq!(rig.find([105, 105], X64), Ok(NotListed));
        assert_eq!(rig.find([105, 105], NEWER), Ok(Unique));
        assert_eq!(rig.refresh(at([105, 105]), Clean(&[])), Ok(()));
        assert_eq!(rig.find([105, 105], NEWER), Ok(NotListed));

        for failure in [Failed, Incomplete] {
            let mut rig = Rig::filled(&[X64]);
            // The old pass would have been usable until 110.
            assert_eq!(rig.refresh(at([105, 105]), failure), Err(Unavailable));
            assert_eq!(rig.calls(), (4, 2));
            rig.assert_rejects(Unavailable);
            assert_eq!(rig.refresh(at([105, 105]), Clean(&[X64])), Ok(()));
            assert_eq!(rig.find([105, 105], X64), Ok(Unique));

            // A stop seen after a failed read comes first.
            let stopped = [(Some(105), Quiet), (None, Quiet)];
            assert_eq!(rig.refresh(stopped, failure), Err(Stopped));
            rig.assert_rejects(Stopped);
        }
    }

    #[test]
    fn a_signal_at_any_point_withholds_the_answer() {
        // For each point, the clock reads and supplier calls up to the
        // rejection after a change, then after a stop.
        let points = [
            ("opening a refresh", (1, 0), (1, 0)),
            ("in the supplier", (2, 1), (1, 1)),
            ("closing a refresh", (2, 1), (2, 1)),
            ("between the two", (3, 1), (2, 1)),
            ("opening a lookup", (3, 1), (3, 1)),
            ("closing a lookup", (4, 1), (4, 1)),
        ];
        for event in [Changes(1), Changes(2), Changes(100_000), Stop] {
            for (point, (name, changed, stopped)) in points.into_iter().enumerate() {
                let (rejection, calls) = match event {
                    Stop => (Stopped, stopped),
                    _ => (Unavailable, changed),
                };
                let on = |here| if here == point { event } else { Quiet };
                // Both a hit and a miss are withheld.
                for wanted in [X64, NEWER] {
                    let mut rig = Rig::new(10);
                    let script = [(Some(100), on(0)), (Some(104), on(2))];
                    let refreshed = rig.refresh_during(script, Clean(&[X64]), on(1));
                    if point < 3 {
                        assert_eq!(refreshed, Err(rejection), "{event:?} {name}");
                    } else {
                        assert_eq!(refreshed, Ok(()), "{event:?} {name}");
                        on(3).send(&rig.signal);
                        let script = [(Some(105), on(4)), (Some(105), on(5))];
                        let result = rig.lookup(script, &present(wanted));
                        assert_eq!(result, Err(rejection), "{event:?} {name}");
                    }
                    assert_eq!(rig.calls(), calls, "{event:?} {name}");
                    rig.assert_rejects(rejection);
                    if rejection == Unavailable {
                        assert_eq!(rig.refresh(at([106, 106]), Clean(&[X64])), Ok(()));
                        assert_eq!(rig.find([106, 106], X64), Ok(Unique));
                    }
                }
            }
        }
    }

    #[test]
    fn a_pass_expires_by_age_from_before_it_was_read() {
        const MAX: u64 = u64::MAX;
        // The limit, the refresh ticks, the lookup ticks and whether each
        // succeeds.
        let cases = [
            (10, [100, 104], [104, 109], true, true),
            (10, [100, 100], [100, 100], true, true),
            (10, [100, 109], [109, 109], true, true),
            (10, [100, 104], [109, 110], true, false),
            (10, [100, 104], [110, 110], true, false),
            (10, [100, 104], [500, 500], true, false),
            (10, [100, 110], [110, 110], false, false),
            (10, [100, 111], [111, 111], false, false),
            (1, [0, 0], [0, 0], true, true),
            (1, [0, 0], [0, 1], true, false),
            (10, [MAX - 5, MAX - 1], [MAX, MAX], true, true),
            (10, [MAX - 10, MAX - 1], [MAX - 1, MAX - 1], true, true),
            (10, [MAX - 10, MAX - 1], [MAX - 1, MAX], true, false),
            (MAX, [0, 0], [MAX - 1, MAX - 1], true, true),
            (MAX, [0, 0], [MAX - 1, MAX], true, false),
        ];
        for (max_age, refresh, lookup, stored, answered) in cases {
            for (name, answer) in [(X64, Unique), (NEWER, NotListed)] {
                let case = format!("{max_age} {refresh:?} {lookup:?}");
                let mut rig = Rig::new(max_age);
                let expected = if stored { Ok(()) } else { Err(Unavailable) };
                let result = rig.refresh(at(refresh), Clean(&[X64]));
                assert_eq!(result, expected, "{case}");
                let expected = if answered {
                    Ok(answer)
                } else {
                    Err(Unavailable)
                };
                assert_eq!(rig.find(lookup, name), expected, "{case}");
            }
        }

        // Use does not renew the age, and one read past it is enough.
        let mut rig = Rig::filled(&[X64]);
        for tick in 104..110 {
            assert_eq!(rig.find([tick, tick], X64), Ok(Unique));
        }
        let reads = rig.reads.get();
        assert_eq!(rig.find([110, 110], X64), Err(Unavailable));
        assert_eq!(rig.reads.get(), reads + 1);
        assert_eq!(rig.refresh(at([110, 110]), Clean(&[X64])), Ok(()));
        assert_eq!(rig.find([119, 119], X64), Ok(Unique));
    }

    #[test]
    fn a_missing_or_earlier_tick_stops_the_gate() {
        // The last good tick before each lookup is 108, after the pass's 100.
        for bad in [None, Some(107), Some(99)] {
            let bad = (bad, Quiet);
            let good = (Some(108), Quiet);
            for script in [[bad, good], [good, bad]] {
                let mut rig = Rig::filled(&[X64]);
                assert_eq!(rig.find([108, 108], X64), Ok(Unique));
                assert_eq!(rig.lookup(script, &present(X64)), Err(Stopped));
                rig.assert_rejects(Stopped);

                let mut rig = Rig::filled(&[X64]);
                assert_eq!(rig.find([108, 108], X64), Ok(Unique));
                assert_eq!(rig.refresh(script, Clean(&[X64])), Err(Stopped));
                rig.assert_rejects(Stopped);
            }
        }
        // It comes before a change seen by the same read.
        let mut rig = Rig::filled(&[X64]);
        let script = [(None, Changes(1)), (Some(105), Quiet)];
        assert_eq!(rig.lookup(script, &present(X64)), Err(Stopped));
    }

    #[test]
    fn running_out_of_generations_stops_the_gate() {
        let mut rig = Rig::new(10);
        rig.signal.0.set(u64::MAX - 1);
        assert_eq!(rig.refresh(at([100, 104]), Clean(&[X64])), Ok(()));
        assert_eq!(rig.find([105, 105], X64), Ok(Unique));
        rig.signal.change();
        rig.signal.change();
        rig.assert_rejects(Stopped);
    }

    #[test]
    fn a_late_signal_reaches_only_its_own_gate() {
        let mut old = Rig::filled(&[X64]);
        old.signal.stop();
        let mut new = Rig::new(10);
        new.assert_rejects(Unavailable);
        assert_eq!(new.refresh(at([100, 104]), Clean(&[NEWER])), Ok(()));
        old.signal.change();
        assert_eq!(new.find([105, 105], NEWER), Ok(Unique));
        old.assert_rejects(Stopped);

        // Neither does one that outlives its gate.
        let late = old.signal.clone();
        drop(old);
        late.change();
        late.stop();
        assert_eq!(new.find([105, 105], NEWER), Ok(Unique));
        assert_eq!(new.find([105, 105], X64), Ok(NotListed));
    }
}

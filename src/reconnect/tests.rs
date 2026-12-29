use super::*;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Weak},
    thread,
    time::{Duration, Instant},
};
use windows::Win32::Foundation::ERROR_ACCESS_DENIED;

const ID: GUID = GUID::from_u128(0x7d1c_0a52_93be_4c06_8f5a_21e4_b6d0_3978);
const OTHER: GUID = GUID::from_u128(0x7d1c_0a52_93be_4c06_8f5a_21e4_b6d0_3979);
const LOGGER: u16 = 40;
const CONSUMER: u64 = 9;
const CUTOFF: i64 = 1000;
const INSTALLATION: Installation = Installation {
    name: "Stillwatch Service",
    id: ID,
    clock: 1,
};

/// The adapter calls up to opening, and then up to processing.
const BEFORE: [&str; 2] = ["session", "rows"];
const OPENED: [&str; 6] = ["session", "rows", "now", "open", "session", "rows"];

const SESSION: Session = Session {
    mode: EVENT_TRACE_REAL_TIME_MODE,
    id: ID,
    handle: LOGGER as u64,
};

fn row(instance_flags: u32) -> Row {
    Row {
        instance_flags,
        enable: TRACE_ENABLE_INFO {
            IsEnabled: 1,
            Level: 4,
            LoggerId: LOGGER,
            MatchAnyKeyword: 0x10,
            ..Default::default()
        },
    }
}

fn changed(change: impl FnOnce(&mut TRACE_ENABLE_INFO)) -> Row {
    let mut row = row(0);
    change(&mut row.enable);
    row
}

type Observed = (Option<Session>, Option<Vec<Row>>);

fn seen() -> Observed {
    (Some(SESSION), Some(vec![row(0)]))
}

/// Observations that never match `INSTALLATION`.
fn refused() -> Vec<Observed> {
    let session = |session| (Some(session), Some(vec![row(0)]));
    let rows = |rows| (Some(SESSION), Some(rows));
    vec![
        (None, Some(vec![row(0)])),
        session(Session { mode: 0, ..SESSION }),
        // Real-time mode combined with another one.
        session(Session {
            mode: EVENT_TRACE_REAL_TIME_MODE | 1,
            ..SESSION
        }),
        session(Session {
            id: OTHER,
            ..SESSION
        }),
        session(Session {
            handle: 0,
            ..SESSION
        }),
        // The logger's ID if it were truncated.
        session(Session {
            handle: 0x1_0000 | u64::from(LOGGER),
            ..SESSION
        }),
        (Some(SESSION), None),
        rows(vec![]),
        rows(vec![changed(|row| row.LoggerId += 1)]),
        rows(vec![changed(|row| row.IsEnabled = 0)]),
        // No current registration.
        rows(vec![row(2), row(3)]),
        // One conflict among matching rows.
        rows(vec![row(0), changed(|row| row.IsEnabled = 2)]),
        rows(vec![row(0), changed(|row| row.Level = 5)]),
        rows(vec![row(0), changed(|row| row.MatchAnyKeyword = 0x30)]),
        rows(vec![row(0), changed(|row| row.MatchAllKeyword = 0x10)]),
        // One more than the count can hold.
        rows(vec![row(0); 0x1_0000]),
    ]
}

/// How processing gets its cancellation, if at all.
#[derive(Clone, Copy, PartialEq)]
enum Stop {
    Never,
    /// During the adapter call with this index.
    At(usize),
    /// From another thread, whose close outlasts processing.
    Thread,
}

struct Fake {
    attempt: Weak<Attempt<Fake>>,
    log: Mutex<Vec<&'static str>>,
    before: Observed,
    after: Observed,
    now: Option<i64>,
    /// The clock of the consumer, or `None` if opening fails.
    clock: Option<u32>,
    process: WIN32_ERROR,
    close: WIN32_ERROR,
    stop: Stop,
    panics: bool,
}

impl Fake {
    fn log(&self, call: &'static str) {
        self.log.lock().unwrap().push(call);
    }

    fn logged(&self, call: &str) -> bool {
        self.log.lock().unwrap().contains(&call)
    }

    fn wait_for(&self, call: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.logged(call) {
            assert!(Instant::now() < deadline, "{call}");
            thread::yield_now();
        }
    }

    /// Logs a call, then cancels if it is the chosen one.
    fn call(&self, call: &'static str) {
        self.log(call);
        if self.stop == Stop::At(self.log.lock().unwrap().len() - 1) {
            self.attempt.upgrade().unwrap().cancel();
        }
    }

    fn observed(&self) -> &Observed {
        if self.logged("open") {
            &self.after
        } else {
            &self.before
        }
    }
}

impl Adapter for Fake {
    fn session(&self, name: &str) -> Option<Session> {
        assert_eq!(name, INSTALLATION.name);
        self.call("session");
        self.observed().0
    }

    fn rows(&self) -> Option<Vec<Row>> {
        self.call("rows");
        self.observed().1.clone()
    }

    fn now(&self) -> Option<i64> {
        self.call("now");
        self.now
    }

    fn open(&self, name: &str) -> Option<Opened> {
        assert_eq!(name, INSTALLATION.name);
        self.call("open");
        self.clock.map(|clock| Opened {
            consumer: CONSUMER,
            clock,
        })
    }

    fn warn(&self, warning: &'static str) {
        assert_eq!(warning, ADMITTED);
        self.call("warn");
    }

    fn process(&self, consumer: u64) -> WIN32_ERROR {
        assert_eq!(consumer, CONSUMER);
        let attempt = self.attempt.upgrade().unwrap();
        if self.stop == Stop::Never {
            // Strictly later than the cutoff.
            for timestamp in [i64::MIN, -1, 0, CUTOFF - 1, CUTOFF] {
                assert!(!attempt.accepts_launch(timestamp), "{timestamp}");
            }
            assert!(attempt.accepts_launch(CUTOFF + 1));
        }
        self.call("process");
        assert!(!self.panics, "processing");
        if self.stop == Stop::Thread {
            // Not joined, like a stop request that is still being delivered.
            thread::spawn(move || attempt.cancel());
            self.wait_for("close");
        }
        if self.stop != Stop::Never {
            let attempt = self.attempt.upgrade().unwrap();
            assert!(!attempt.accepts_launch(i64::MAX));
        }
        self.log("processed");
        self.process
    }

    fn close(&self, consumer: u64) -> WIN32_ERROR {
        assert_eq!(consumer, CONSUMER);
        // The gate shuts before a requested close begins.
        if self.stop != Stop::Never {
            let attempt = self.attempt.upgrade().unwrap();
            assert!(attempt.cancelled.load(SeqCst));
        }
        self.log("close");
        if self.stop == Stop::Thread {
            self.wait_for("processed");
            // Gives an early release the time to show.
            thread::sleep(Duration::from_millis(50));
        }
        self.log("closed");
        self.close
    }
}

/// An attempt that is admitted and then ends by itself, unless changed.
fn attempt(change: impl FnOnce(&mut Fake)) -> Arc<Attempt<Fake>> {
    Arc::new_cyclic(|attempt| {
        let mut fake = Fake {
            attempt: attempt.clone(),
            log: Mutex::default(),
            before: seen(),
            after: seen(),
            now: Some(CUTOFF),
            clock: Some(1),
            process: ERROR_SUCCESS,
            close: ERROR_SUCCESS,
            stop: Stop::Never,
            panics: false,
        };
        change(&mut fake);
        Attempt::new(fake)
    })
}

/// Logs when it is released.
struct Guard<'a>(&'a Fake);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.log("released");
    }
}

fn run(attempt: &Attempt<Fake>) -> Outcome {
    attempt.run(Some(Guard(&attempt.adapter)), INSTALLATION)
}

/// Runs an attempt that must be refused after exactly these calls, with the
/// guard released last. Later launches and cancellations do nothing.
#[track_caller]
fn assert_refused(attempt: &Attempt<Fake>, refusal: Refusal, calls: &[&str]) {
    let outcome = run(attempt);
    assert_eq!(outcome, Outcome::Unconfirmed(refusal));
    assert_eq!(outcome.warning(), UNCONFIRMED);
    assert!(!attempt.accepts_launch(i64::MAX));
    attempt.cancel();
    let log = attempt.adapter.log.lock().unwrap();
    assert_eq!(*log, [calls, &["released"]].concat());
}

/// The calls of an attempt that opened a consumer, then closed it unprocessed.
fn closed_after(calls: &[&'static str]) -> Vec<&'static str> {
    [calls, &["close", "closed"]].concat()
}

#[test]
fn does_nothing_without_a_guard() {
    let attempt = attempt(|_| ());
    let outcome = attempt.run(None::<Guard>, INSTALLATION);
    assert_eq!(outcome, Outcome::Unavailable);
    assert_eq!(outcome.warning(), UNAVAILABLE);
    assert!(attempt.adapter.log.lock().unwrap().is_empty());
}

#[test]
fn refuses_an_unusable_installation() {
    for installation in [
        Installation {
            name: "",
            ..INSTALLATION
        },
        // Trace names ignore case.
        Installation {
            name: "stillwatch",
            ..INSTALLATION
        },
        Installation {
            id: GUID::zeroed(),
            ..INSTALLATION
        },
        // The default, system time and the processor's cycle counter.
        Installation {
            clock: 0,
            ..INSTALLATION
        },
        Installation {
            clock: 2,
            ..INSTALLATION
        },
        Installation {
            clock: 3,
            ..INSTALLATION
        },
    ] {
        let attempt = attempt(|_| ());
        assert_eq!(
            attempt.run(Some(()), installation),
            Outcome::Unconfirmed(Refusal::Installation)
        );
        assert!(attempt.adapter.log.lock().unwrap().is_empty());
    }
}

#[test]
fn refuses_wrong_or_missing_evidence_before_opening() {
    for before in refused() {
        let calls = if before.0.is_none() {
            &BEFORE[..1]
        } else {
            &BEFORE
        };
        let attempt = attempt(|fake| fake.before = before);
        assert_refused(&attempt, Refusal::Before, calls);
    }
}

#[test]
fn closes_unprocessed_after_wrong_or_changed_evidence() {
    let mut after = refused();
    // Acceptable alone, but not the same as before.
    after.push((Some(SESSION), Some(vec![row(0), row(0)])));
    after.push((Some(SESSION), Some(vec![row(0), row(2)])));
    let mut moved = row(0);
    moved.enable.LoggerId = LOGGER + 1;
    after.push((
        Some(Session {
            handle: u64::from(LOGGER + 1),
            ..SESSION
        }),
        Some(vec![moved]),
    ));
    for after in after {
        let calls = if after.0.is_none() {
            &OPENED[..5]
        } else {
            &OPENED
        };
        let attempt = attempt(|fake| fake.after = after);
        assert_refused(&attempt, Refusal::After, &closed_after(calls));
    }
}

#[test]
fn accepts_agreeing_rows_beside_unrelated_ones() {
    let rows = vec![
        // Other sessions and disabled rows may hold anything.
        changed(|row| {
            row.LoggerId += 1;
            row.IsEnabled = 7;
            row.Level = 9;
        }),
        changed(|row| {
            row.IsEnabled = 0;
            row.Level = 9;
        }),
        row(2),
        row(0),
        row(3),
        changed(|row| row.EnableProperty = 1),
    ];
    let evidence = Evidence::new(SESSION, ID, &rows).unwrap();
    assert_eq!((evidence.enabled, evidence.current), (4, 2));
    // The most the count and the logger's ID can hold.
    let rows = vec![changed(|row| row.LoggerId = u16::MAX); 0xffff];
    let session = Session {
        handle: 0xffff,
        ..SESSION
    };
    let evidence = Evidence::new(session, ID, &rows).unwrap();
    assert_eq!((evidence.enabled, evidence.current), (0xffff, 0xffff));
}

#[test]
fn refuses_without_a_cutoff_or_a_consumer() {
    for now in [None, Some(0), Some(-1)] {
        let attempt = attempt(|fake| fake.now = now);
        assert_refused(&attempt, Refusal::Cutoff, &OPENED[..3]);
    }
    // Nothing is left to close.
    let attempt = attempt(|fake| fake.clock = None);
    assert_refused(&attempt, Refusal::Open, &OPENED[..4]);
}

#[test]
fn closes_unprocessed_with_another_clock() {
    // The last two only contain the right one.
    for clock in [0, 2, 3, 5, 0x101] {
        let attempt = attempt(|fake| fake.clock = Some(clock));
        assert_refused(&attempt, Refusal::Clock, &closed_after(&OPENED[..4]));
    }
}

#[test]
fn reports_a_refused_consumer_that_did_not_close() {
    // Pending is not enough, as no processing is left to complete it.
    for close in [ERROR_CTX_CLOSE_PENDING, ERROR_INVALID_HANDLE] {
        let attempt = attempt(|fake| {
            fake.clock = Some(2);
            fake.close = close;
        });
        assert_refused(&attempt, Refusal::Close(close), &closed_after(&OPENED[..4]));
    }
}

#[test]
fn cancelling_before_processing_never_processes() {
    let early = attempt(|_| ());
    early.cancel();
    assert_refused(&early, Refusal::Cancelled, &BEFORE);
    // During the first observation.
    for call in 0..2 {
        let attempt = attempt(|fake| fake.stop = Stop::At(call));
        assert_refused(&attempt, Refusal::Cancelled, &BEFORE);
    }
    // While sampling the cutoff or opening, before there is a consumer to
    // close. The run then closes it.
    for call in 2..4 {
        let attempt = attempt(|fake| fake.stop = Stop::At(call));
        assert_refused(&attempt, Refusal::Cancelled, &closed_after(&OPENED));
    }
    // During the second observation, which closes the consumer at once.
    let attempt = attempt(|fake| fake.stop = Stop::At(4));
    let calls = [&OPENED[..5], &["close", "closed", "rows"]].concat();
    assert_refused(&attempt, Refusal::Cancelled, &calls);
}

#[test]
fn a_requested_end_is_clean_and_closes_once() {
    for process in [ERROR_SUCCESS, ERROR_CANCELLED, ERROR_INVALID_HANDLE] {
        for close in [ERROR_SUCCESS, ERROR_CTX_CLOSE_PENDING] {
            let attempt = attempt(|fake| {
                fake.process = process;
                fake.close = close;
                fake.stop = Stop::At(7);
            });
            let outcome = run(&attempt);
            assert_eq!(outcome, Outcome::Admitted(End::Requested));
            assert_eq!(outcome.warning(), ADMITTED);
            attempt.cancel();
            let end = [
                "warn",
                "process",
                "close",
                "closed",
                "processed",
                "released",
            ];
            let log = attempt.adapter.log.lock().unwrap();
            assert_eq!(*log, [&OPENED[..], &end].concat());
        }
    }
}

#[test]
fn an_unrequested_end_is_unavailable_even_if_successful() {
    for process in [ERROR_SUCCESS, ERROR_CANCELLED, ERROR_ACCESS_DENIED] {
        let attempt = attempt(|fake| fake.process = process);
        let outcome = run(&attempt);
        assert_eq!(
            outcome,
            Outcome::Admitted(End::Unavailable {
                process,
                close: ERROR_SUCCESS
            })
        );
        assert_eq!(outcome.warning(), ADMITTED);
        // A late request changes nothing and closes nothing again.
        attempt.cancel();
        let end = [
            "warn",
            "process",
            "processed",
            "close",
            "closed",
            "released",
        ];
        let log = attempt.adapter.log.lock().unwrap();
        assert_eq!(*log, [&OPENED[..], &end].concat());
    }
}

#[test]
fn a_requested_end_with_an_error_is_unavailable() {
    for (process, close) in [
        (ERROR_ACCESS_DENIED, ERROR_SUCCESS),
        (ERROR_SUCCESS, ERROR_INVALID_HANDLE),
    ] {
        let attempt = attempt(|fake| {
            fake.process = process;
            fake.close = close;
            fake.stop = Stop::At(7);
        });
        assert_eq!(
            run(&attempt),
            Outcome::Admitted(End::Unavailable { process, close })
        );
    }
}

#[test]
fn keeps_the_guard_until_another_threads_close_finishes() {
    let attempt = attempt(|fake| {
        fake.close = ERROR_CTX_CLOSE_PENDING;
        fake.stop = Stop::Thread;
    });
    assert_eq!(run(&attempt), Outcome::Admitted(End::Requested));
    let log = attempt.adapter.log.lock().unwrap();
    let end = [
        "warn",
        "process",
        "close",
        "processed",
        "closed",
        "released",
    ];
    assert_eq!(*log, [&OPENED[..], &end].concat());
}

#[test]
fn a_panic_closes_the_consumer_before_releasing_the_guard() {
    let attempt = attempt(|fake| fake.panics = true);
    assert!(catch_unwind(AssertUnwindSafe(|| run(&attempt))).is_err());
    let log = attempt.adapter.log.lock().unwrap();
    let end = ["warn", "process", "close", "closed", "released"];
    assert_eq!(*log, [&OPENED[..], &end].concat());
}

#[test]
fn runs_only_once() {
    let attempt = attempt(|_| ());
    run(&attempt);
    let calls = attempt.adapter.log.lock().unwrap().len();
    assert_eq!(run(&attempt), Outcome::Unconfirmed(Refusal::Spent));
    // Only the second guard's release.
    assert_eq!(attempt.adapter.log.lock().unwrap().len(), calls + 1);
}

#[test]
fn only_an_admission_mentions_cleanup() {
    for warning in [UNAVAILABLE, UNCONFIRMED] {
        assert!(!warning.to_lowercase().contains("clean"), "{warning}");
    }
    assert!(!UNAVAILABLE.contains("trace"));
    assert!(ADMITTED.starts_with("Some saves may be missing. The trace may remain"));
    assert!(ADMITTED.contains("only after independently confirming"));
    assert!(ADMITTED.ends_with("If in doubt, leave it."));
}

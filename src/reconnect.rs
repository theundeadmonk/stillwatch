//! Deciding whether a restarted monitor may read a trace an earlier one left.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`
//! and nothing in the monitor, the commands or the output uses it. It makes
//! no Windows call itself: an [`Adapter`] supplies observations and one
//! consumer. No operation here can start, stop or change a trace.
//!
//! The caller must supply what this module cannot check:
//! - An exclusive observation guard, granted independently and separate from
//!   the startup warning lock. Every cooperating version and all maintenance
//!   must respect it.
//! - A trusted [`Installation`].
//! - A process that opens no other ETW consumer during the whole attempt, so
//!   that its closed handle cannot come to mean another one.
//!
//! Windows opens a trace by name. The checks around that cannot exclude an
//! identical replacement, another privileged controller, a filter or a change
//! between them, so passing them proves neither identity nor full coverage.

use std::sync::{
    Mutex, MutexGuard, PoisonError,
    atomic::{AtomicBool, AtomicI64, Ordering::SeqCst},
};
use windows::{
    Win32::{
        Foundation::{
            ERROR_CANCELLED, ERROR_CTX_CLOSE_PENDING, ERROR_INVALID_HANDLE, ERROR_SUCCESS,
            WIN32_ERROR,
        },
        System::Diagnostics::Etw::{
            EVENT_TRACE_PERSIST_ON_HYBRID_SHUTDOWN, EVENT_TRACE_REAL_TIME_MODE, TRACE_ENABLE_INFO,
            TRACE_LEVEL_INFORMATION,
        },
    },
    core::GUID,
};

/// The clock type of `QueryPerformanceCounter`, both as a creator requests it
/// in `Wnode.ClientContext` and as an open trace reports it in
/// `TRACE_LOGFILE_HEADER.ReservedFlags`.
const QPC: u32 = 1;

/// The only accepted `LogFileMode`. A creator must request both flags, as
/// Windows otherwise chooses what a hybrid shutdown does to the trace.
const MODE: u32 = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_PERSIST_ON_HYBRID_SHUTDOWN;

/// The console's own trace, which is never reconnected to.
const CONSOLE: &str = "Stillwatch";

const UNAVAILABLE: &str = "Monitoring is unavailable.";
const UNCONFIRMED: &str = "Monitoring is unavailable because its trace could not be confirmed. \
                           Leave any existing trace alone.";
const ADMITTED: &str = "Some saves may be missing. The trace may remain, and Windows may buffer \
                        its events to disk until it is cleaned up manually or Windows restarts. \
                        Shutting down with Fast Startup is not a restart and may leave it \
                        recording. \
                        Clean it up only after independently confirming that it belongs to this \
                        installation and that no monitor remains. If in doubt, leave it.";

/// What a trusted source says about this installation's service trace.
#[derive(Clone, Copy)]
pub struct Installation<'a> {
    /// Its fixed name, distinct from the console's.
    pub name: &'a str,
    /// Its GUID, unique to this installation.
    pub id: GUID,
    /// The clock its creator explicitly set.
    pub clock: u32,
    /// All of the `LogFileMode` its creator explicitly set.
    pub mode: u32,
}

/// What Windows says about the trace that has the name now.
#[derive(Clone, Copy)]
pub struct Session {
    /// All of `LogFileMode`, unmasked.
    pub mode: u32,
    pub id: GUID,
    pub handle: u64,
}

/// One session enabled on one instance of the process provider.
#[derive(Clone, Copy)]
pub struct Row {
    /// `TRACE_PROVIDER_INSTANCE_INFO.Flags`, zero for a current registration.
    pub instance_flags: u32,
    pub enable: TRACE_ENABLE_INFO,
}

/// A consumer that was opened and not closed.
#[derive(Clone, Copy)]
pub struct Opened {
    pub consumer: u64,
    /// All of `TRACE_LOGFILE_HEADER.ReservedFlags`, unmasked.
    pub clock: u32,
}

/// The Windows operations, so tests can substitute fakes. `None` stands for
/// any error, and for output that is malformed or exceeds a fixed bound.
pub trait Adapter {
    /// Queries the trace with this name.
    fn session(&self, name: &str) -> Option<Session>;
    /// Lists the rows of the process provider, for any session.
    fn rows(&self) -> Option<Vec<Row>>;
    /// Reads `QueryPerformanceCounter`.
    fn now(&self) -> Option<i64>;
    /// Opens a real-time consumer with raw timestamps by this name. It must
    /// leave nothing open when it returns `None`.
    fn open(&self, name: &str) -> Option<Opened>;
    /// Passes on the warning due before processing. Nothing is processed if
    /// the attempt is cancelled by the time this returns.
    fn warn(&self, warning: &'static str);
    /// Processes events until `ProcessTrace` returns, and returns its status.
    /// The callback must ask [`Attempt::accepts_launch`] before it decodes
    /// or inspects a launch. This must also return if nobody cancels, so it
    /// must not wait for a stop request that may never come. It must not
    /// close the consumer except through [`Attempt::cancel`].
    fn process(&self, consumer: u64) -> WIN32_ERROR;
    /// Closes the consumer, as `CloseTrace` does. Called at most once, by
    /// whichever thread closes first, possibly while `process` runs. Must not
    /// panic or use the attempt.
    fn close(&self, consumer: u64) -> WIN32_ERROR;
}

/// Why a guarded attempt was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// This attempt already ran.
    Spent,
    Installation,
    /// The trace or its provider was wrong, or could not be read, before
    /// opening.
    Before,
    Cancelled,
    /// There was no valid cutoff.
    Cutoff,
    Open,
    /// The open trace uses another clock.
    Clock,
    /// The trace or its provider was wrong, different or could not be read
    /// after opening.
    After,
    /// The refused consumer did not close cleanly, whatever refused it.
    Close(WIN32_ERROR),
}

/// How an admitted attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// A cancellation was seen once processing had returned or was skipped,
    /// and everything closed as expected. If it came just as processing ended
    /// by itself, this does not say which of them ended it.
    Requested,
    /// It ended with no cancellation seen by then, even if successfully, or
    /// did not end cleanly.
    Unavailable {
        /// `None` if a cancellation during the warning left it unprocessed.
        process: Option<WIN32_ERROR>,
        close: WIN32_ERROR,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// There was no guard, so nothing is known or claimed about any trace.
    Unavailable,
    /// The guard was held, but the trace was not admitted. Leave it alone.
    Unconfirmed(Refusal),
    /// The trace was admitted, and read unless cancelled during the warning.
    /// Saves may be missing however that ended.
    Admitted(End),
}

impl Outcome {
    /// What may be said about this outcome. After an admission this repeats
    /// the warning given before processing.
    pub fn warning(self) -> &'static str {
        match self {
            Self::Unavailable => UNAVAILABLE,
            Self::Unconfirmed(_) => UNCONFIRMED,
            Self::Admitted(_) => ADMITTED,
        }
    }
}

/// An accepted observation, comparable with a later one.
#[derive(PartialEq, Eq)]
struct Evidence {
    logger: u16,
    /// The session's enabled rows, all with the expected settings.
    enabled: u16,
    /// Those of a current registration. At least one.
    current: u16,
}

impl Evidence {
    /// Accepts only the expected session and settings, without a conflict.
    fn new(session: Session, id: GUID, rows: &[Row]) -> Option<Self> {
        if session.mode != MODE || session.id != id || session.handle == 0 {
            return None;
        }
        let mut evidence = Self {
            logger: u16::try_from(session.handle).ok()?,
            enabled: 0,
            current: 0,
        };
        for Row {
            instance_flags,
            enable,
        } in rows
        {
            if enable.LoggerId != evidence.logger || enable.IsEnabled == 0 {
                continue;
            }
            if enable.IsEnabled != 1
                || u32::from(enable.Level) != TRACE_LEVEL_INFORMATION
                || enable.MatchAnyKeyword != crate::PROCESS
                || enable.MatchAllKeyword != 0
            {
                return None;
            }
            evidence.enabled = evidence.enabled.checked_add(1)?;
            // No more than `enabled`, so this cannot overflow.
            evidence.current += u16::from(*instance_flags == 0);
        }
        (evidence.current > 0).then_some(evidence)
    }
}

/// The one consumer an attempt may open.
#[derive(Clone, Copy)]
enum Consumer {
    Unopened,
    Open(u64),
    Closed(WIN32_ERROR),
}

/// One attempt to read an existing trace. Another thread may cancel it at any
/// time, before, during or after [`run`](Self::run).
pub struct Attempt<A> {
    adapter: A,
    started: AtomicBool,
    cancelled: AtomicBool,
    /// Launches up to this raw timestamp are skipped. All of them are until
    /// the trace is admitted.
    cutoff: AtomicI64,
    /// Locked while closing, so whoever comes second waits for the result.
    consumer: Mutex<Consumer>,
}

impl<A: Adapter> Attempt<A> {
    pub const fn new(adapter: A) -> Self {
        Self {
            adapter,
            started: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            cutoff: AtomicI64::new(i64::MAX),
            consumer: Mutex::new(Consumer::Unopened),
        }
    }

    /// Whether the callback may decode and inspect a launch with this raw
    /// timestamp. For launches only. Takes no lock.
    pub fn accepts_launch(&self, timestamp: i64) -> bool {
        !self.cancelled.load(SeqCst) && timestamp > self.cutoff.load(SeqCst)
    }

    /// Stops accepting launches, then closes an open consumer, which ends its
    /// processing. A consumer still being opened is left to `run`.
    pub fn cancel(&self) {
        self.cancelled.store(true, SeqCst);
        self.close();
    }

    fn consumer(&self) -> MutexGuard<'_, Consumer> {
        // The guarded value is plain and valid even after a panic.
        self.consumer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Closes an open consumer, or returns how it was closed. `None` if none
    /// was opened.
    fn close(&self) -> Option<WIN32_ERROR> {
        let mut consumer = self.consumer();
        if let Consumer::Open(handle) = *consumer {
            *consumer = Consumer::Closed(self.adapter.close(handle));
        }
        match *consumer {
            Consumer::Closed(status) => Some(status),
            _ => None,
        }
    }

    /// Checks the trace, reads it until it ends and closes the consumer, all
    /// on this thread. Never retries.
    ///
    /// `guard` is the observation guard, or `None` if it was missing, busy or
    /// untrusted. It is released last, once any close by another thread has
    /// finished as well. A guard that is only lent, as `with_guarded_monitor`
    /// does, stays held for the rest of the monitor's run.
    pub fn run<G>(&self, guard: Option<G>, installation: Installation) -> Outcome {
        let Some(guard) = guard else {
            return Outcome::Unavailable;
        };
        if self.started.swap(true, SeqCst) {
            return Outcome::Unconfirmed(Refusal::Spent);
        }
        let _held = Held {
            attempt: self,
            _guard: guard,
        };
        let (consumer, cutoff) = match self.admit(installation) {
            Ok(admitted) => admitted,
            Err(refusal) => {
                // Nothing was processed, so a pending close is an error too.
                return Outcome::Unconfirmed(match self.close() {
                    None | Some(ERROR_SUCCESS) => refusal,
                    Some(status) => Refusal::Close(status),
                });
            }
        };
        self.adapter.warn(ADMITTED);
        let process = (!self.cancelled.load(SeqCst)).then(|| {
            self.cutoff.store(cutoff, SeqCst);
            self.adapter.process(consumer)
        });
        // Only a request seen here counts, not one after this boundary. One
        // concurrent with the actual end may fall on either side.
        let requested = self.cancelled.load(SeqCst);
        let close = self.close().unwrap_or(ERROR_INVALID_HANDLE);
        let clean = requested
            && match process {
                // A close during processing is pending until ProcessTrace
                // returns, which it has. It returns an invalid handle if
                // closed just before.
                Some(ERROR_SUCCESS | ERROR_CANCELLED | ERROR_INVALID_HANDLE) => {
                    matches!(close, ERROR_SUCCESS | ERROR_CTX_CLOSE_PENDING)
                }
                Some(_) => false,
                // Nothing was processed that could complete a pending close.
                None => close == ERROR_SUCCESS,
            };
        Outcome::Admitted(if clean {
            End::Requested
        } else {
            End::Unavailable { process, close }
        })
    }

    /// Opens the consumer between two matching observations. Returns it with
    /// the cutoff, or leaves closing it to `run`.
    fn admit(&self, installation: Installation) -> Result<(u64, i64), Refusal> {
        let Installation {
            name,
            id,
            clock,
            mode,
        } = installation;
        // Windows would read a name only up to a NUL.
        if name.is_empty()
            || name.contains('\0')
            || name.eq_ignore_ascii_case(CONSOLE)
            || id == GUID::zeroed()
            || clock != QPC
            || mode != MODE
        {
            return Err(Refusal::Installation);
        }
        let before = self.observe(name, id).ok_or(Refusal::Before)?;
        let cutoff = self
            .adapter
            .now()
            .filter(|now| *now > 0)
            .ok_or(Refusal::Cutoff)?;
        if self.cancelled.load(SeqCst) {
            return Err(Refusal::Cancelled);
        }
        let opened = self.adapter.open(name).ok_or(Refusal::Open)?;
        // Published before the check below, so a cancellation either finds
        // the consumer or is seen there.
        *self.consumer() = Consumer::Open(opened.consumer);
        if opened.clock != QPC {
            return Err(Refusal::Clock);
        }
        if self.observe(name, id) != Some(before) {
            return Err(Refusal::After);
        }
        if self.cancelled.load(SeqCst) {
            return Err(Refusal::Cancelled);
        }
        Ok((opened.consumer, cutoff))
    }

    fn observe(&self, name: &str, id: GUID) -> Option<Evidence> {
        let session = self.adapter.session(name)?;
        Evidence::new(session, id, &self.adapter.rows()?)
    }
}

/// Closes the consumer before the guard is released, even after a panic.
struct Held<'a, A: Adapter, G> {
    attempt: &'a Attempt<A>,
    _guard: G,
}

impl<A: Adapter, G> Drop for Held<'_, A, G> {
    fn drop(&mut self) {
        self.attempt.close();
    }
}

#[cfg(test)]
mod tests;

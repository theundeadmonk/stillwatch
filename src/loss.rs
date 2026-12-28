//! Notices and totals of the events and buffers Windows says the ETW session
//! lost. Neither tells which events those were, so none is counted as a launch.

use crate::failures::EXAMPLE_INTERVAL;
use std::{
    cell::Cell,
    io::{self, Write},
    sync::atomic::{AtomicU32, Ordering::Relaxed},
    time::Instant,
};
use windows::{
    Win32::{
        Foundation::{ERROR_SUCCESS, WIN32_ERROR},
        System::Diagnostics::Etw::{EVENT_HEADER, EVENT_TRACE_PROPERTIES},
    },
    core::GUID,
};

/// The class of the notices ETW itself adds to a real-time session's events,
/// documented as `RT_LostEvent`.
const LOST_EVENT: GUID = GUID::from_u128(0x6a399ae0_4bc6_4de9_870b_3657f8947e7e);
/// Its opcodes for lost events and lost real-time buffers. Its third, 34, is
/// for a lost file and is left out.
const EVENTS: u8 = 32;
const BUFFERS: u8 = 33;

const WARNING: &str = "Stillwatch: Windows reported lost ETW events or buffers, so process \
                       launches may be missing. Monitoring continues. This warning is limited \
                       to one per 60 seconds.\n";

thread_local! {
    // Notices all arrive on the thread that calls ProcessTrace.
    static LAST_WARNING: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Whether an event is a notice that events or real-time buffers were lost.
pub fn is_notice(header: &EVENT_HEADER) -> bool {
    header.ProviderId == LOST_EVENT && matches!(header.EventDescriptor.Opcode, EVENTS | BUFFERS)
}

/// Warns about a notice unless a warning was tried too recently. A closed
/// stderr is ignored and never stops monitoring.
pub fn warn() {
    if LAST_WARNING.with(|last| due(last, Instant::now())) {
        let _ = io::stderr().write_all(WARNING.as_bytes());
    }
}

/// Whether to warn at monotonic time `now`: the first time, then at least
/// `EXAMPLE_INTERVAL` after `last`, which is then set to `now`.
fn due(last: &Cell<Option<Instant>>, now: Instant) -> bool {
    let due = last
        .get()
        .is_none_or(|last| now.saturating_duration_since(last) >= EXAMPLE_INTERVAL);
    if due {
        last.set(Some(now));
    }
    due
}

/// What Windows says one session lost, zero until it is stopped. Written under
/// the lifecycle's lock and read after `shutdown` took that lock, which orders
/// the two.
pub struct Totals {
    events: AtomicU32,
    buffers: AtomicU32,
}

impl Totals {
    pub const fn new() -> Self {
        Self {
            events: AtomicU32::new(0),
            buffers: AtomicU32::new(0),
        }
    }

    /// Keeps the totals of a session's final properties if `status` says that
    /// stopping it succeeded, as they may not be filled in otherwise. Runs in
    /// the console control handler, so it never allocates, prints or panics.
    pub fn record(&self, status: WIN32_ERROR, props: &EVENT_TRACE_PROPERTIES) {
        if status == ERROR_SUCCESS {
            self.events.store(props.EventsLost, Relaxed);
            self.buffers.store(props.RealTimeBuffersLost, Relaxed);
        }
    }

    /// A line with both totals, or `None` if both are zero.
    pub fn summary(&self) -> Option<String> {
        let (events, buffers) = (self.events.load(Relaxed), self.buffers.load(Relaxed));
        (events > 0 || buffers > 0).then(|| {
            format!(
                "Stillwatch: Windows reported ETW losses this session, possibly from shutdown \
                 and not a count of missed launches: events lost = {events}; real-time buffers \
                 lost = {buffers}.\n"
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use windows::Win32::{
        Foundation::{ERROR_ACCESS_DENIED, ERROR_MORE_DATA, ERROR_WMI_INSTANCE_NOT_FOUND},
        System::Diagnostics::Etw::EVENT_DESCRIPTOR,
    };

    #[test]
    fn only_lost_events_and_real_time_buffers_are_notices() {
        let notice = |provider, opcode| {
            is_notice(&EVENT_HEADER {
                ProviderId: provider,
                EventDescriptor: EVENT_DESCRIPTOR {
                    Opcode: opcode,
                    ..Default::default()
                },
                ..Default::default()
            })
        };
        assert!(notice(LOST_EVENT, 32));
        assert!(notice(LOST_EVENT, 33));
        for opcode in [0, 1, 31, 34, u8::MAX] {
            assert!(!notice(LOST_EVENT, opcode), "{opcode}");
        }
        for provider in [crate::PROVIDER, GUID::zeroed()] {
            assert!(!notice(provider, 32) && !notice(provider, 33));
        }
    }

    #[test]
    fn warns_at_once_then_once_per_interval() {
        // The interval the warning and README promise.
        let interval = Duration::from_secs(60);
        let last = Cell::new(None);
        let start = Instant::now();
        let almost = interval - Duration::from_millis(1);
        assert!(due(&last, start));
        assert!(!due(&last, start));
        assert!(!due(&last, start + almost));
        // The interval restarts from the last warning, not the last notice.
        let next = start + interval;
        assert!(due(&last, next));
        assert!(!due(&last, next + almost));
        assert!(due(&last, next + interval));
    }

    #[test]
    fn totals_need_a_successful_stop_and_a_loss() {
        let summary = |status, events, buffers| {
            let totals = Totals::new();
            let props = EVENT_TRACE_PROPERTIES {
                EventsLost: events,
                RealTimeBuffersLost: buffers,
                // Never reported, as the session writes no log.
                LogBuffersLost: 9,
                ..Default::default()
            };
            totals.record(status, &props);
            totals.summary()
        };
        for (events, buffers) in [(5, 0), (0, 2), (u32::MAX, 3)] {
            let line = summary(ERROR_SUCCESS, events, buffers).unwrap();
            let counts = format!(": events lost = {events}; real-time buffers lost = {buffers}.\n");
            assert!(line.ends_with(&counts), "{line}");
            assert_eq!(line.lines().count(), 1);
        }
        assert_eq!(summary(ERROR_SUCCESS, 0, 0), None);
        for status in [
            ERROR_MORE_DATA,
            ERROR_WMI_INSTANCE_NOT_FOUND,
            ERROR_ACCESS_DENIED,
        ] {
            assert_eq!(summary(status, 5, 2), None);
        }
        // Nothing was stopped by this process, as after an external stop.
        assert_eq!(Totals::new().summary(), None);
    }
}

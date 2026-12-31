//! Watches the desktop app registrations that `--registered` lists and the app packages
//! that `--packages` lists, on a thread of its own, and prints a row for each one added,
//! changed or removed.
//!
//! Of each registration it also keeps the version details that `--registered-details`
//! lists. Only `--watch-registered-details` prints them, from a run of its own.
//!
//! It only shares the output and the shutdown request with the ETW session, so
//! neither can hold up the other except through a stalled output. Registry and package
//! data is untrusted text: it is never expanded, resolved, followed, executed or
//! written back.

mod hints;
mod inventory;
pub mod observations;
mod packages;
#[cfg(test)]
mod tests;

use crate::{
    lifecycle::{Cleanup, Lifecycle},
    registry::{self, Source, System},
};
use hints::Deployments;
use inventory::{Host, Inventory, Live};
use packages::Packages;
use std::{
    io::{self, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    thread::{Builder, JoinHandle},
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, WIN32_ERROR},
        System::{
            Registry::*,
            Threading::{
                CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
            },
        },
    },
    core::{Error, Owned, PCWSTR, Result},
};

const STARTED: &str = "Stillwatch: watching software for the account running Stillwatch and \
                       machine-wide registrations.\n";
const UNAVAILABLE: &str = "Stillwatch: software monitoring unavailable.\n";
const STOPPED: &str = "Stillwatch: software monitoring stopped unexpectedly.\n";
const STUCK: &str = "Stillwatch: software monitoring did not stop within 5 seconds.\n";

/// How long shutdown waits for the thread.
const PATIENCE: Duration = Duration::from_secs(5);

/// The thread, which owns all it uses, so it can be left behind at exit.
pub struct Monitor {
    stop: Arc<OwnedHandle>,
    thread: JoinHandle<()>,
}

impl Monitor {
    /// Starts watching. `None`, after a notice, if that is not possible, which
    /// changes nothing else.
    pub fn start<C: Cleanup + Sync>(lifecycle: &'static Lifecycle<C>) -> Option<Self> {
        let monitor = hints::wake()
            .and_then(|wake| Self::spawn(notify, move |stop| Self::watch(lifecycle, stop, wake)));
        if monitor.is_err() {
            notify(UNAVAILABLE);
        }
        monitor.ok()
    }

    /// Watches everything until `stop` is set or shutdown is requested. Package hints
    /// set `wake`.
    fn watch<C: Cleanup>(
        lifecycle: &Lifecycle<C>,
        stop: &OwnedHandle,
        wake: &OwnedHandle,
    ) -> Result<()> {
        let mut console = Console {
            lifecycle,
            out: io::stdout(),
            err: io::stderr(),
        };
        console.notice(STARTED);
        let mut inventory = Inventory::new(console.now());
        let mut packages = Packages::new(Deployments::new(), console.now());
        inventory.run(
            &System,
            Some(&mut packages),
            &mut console,
            |signals, hints, timeout| {
                let signals = signals.iter().copied().chain(hints.then_some(wake));
                wait(stop, &signals.collect::<Vec<_>>(), timeout)
            },
        )
    }

    /// Runs `work` on a new thread, and `report`s there if it fails or panics. It is
    /// given the event that asks it to end.
    fn spawn(
        report: fn(&str),
        work: impl FnOnce(&OwnedHandle) -> Result<()> + Send + 'static,
    ) -> Result<Self> {
        let stop = Arc::new(event(true)?);
        let seen = stop.clone();
        let thread = Builder::new().name("software".to_owned()).spawn(move || {
            // Nothing `work` leaves behind is used after a panic.
            if !matches!(catch_unwind(AssertUnwindSafe(|| work(&seen))), Ok(Ok(()))) {
                report(STOPPED);
            }
        })?;
        Ok(Self { stop, thread })
    }

    /// Asks the thread to end and waits for that. Call it only after shutdown was
    /// requested, without holding anything the thread may need.
    pub fn stop(self) {
        self.stop_within(PATIENCE, notify);
    }

    fn stop_within(self, patience: Duration, report: fn(&str)) {
        // The event is open. If this fails, the wait below still ends.
        let _ = unsafe { SetEvent(HANDLE(self.stop.as_raw_handle())) };
        // Set only once the thread is gone, so joining it cannot block. The handle stays
        // open, as the thread is still borrowed here.
        let thread = HANDLE(self.thread.as_raw_handle());
        if unsafe { WaitForSingleObject(thread, millis(patience)) } == WAIT_OBJECT_0 {
            let _ = self.thread.join();
        } else {
            // Left behind until the process exits, with only what it owns.
            report(STUCK);
        }
    }
}

/// Prints a notice. A closed stderr is ignored.
fn notify(text: &str) {
    let _ = io::stderr().write_all(text.as_bytes());
}

/// Output shared with the launch rows, line by line, and the shared shutdown request.
struct Console<'a, C, O, E> {
    lifecycle: &'a Lifecycle<C>,
    out: O,
    err: E,
}

impl<C: Cleanup, O: Write, E: Write> Host for Console<'_, C, O, E> {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn cancelled(&self) -> bool {
        self.lifecycle.cancelled()
    }

    fn row(&mut self, line: &str) {
        // Stdout is locked for this one line only, so it is free again here.
        if self.out.write_all(line.as_bytes()).is_err() {
            self.lifecycle.cancel();
        }
    }

    fn notice(&mut self, line: &str) {
        let _ = self.err.write_all(line.as_bytes());
    }
}

/// A new event. Without `stays`, a wait that it ends resets it.
fn event(stays: bool) -> Result<OwnedHandle> {
    // A successful call returns a new handle, adopted exactly once.
    unsafe { CreateEventW(None, stays, false, PCWSTR::null()) }
        .map(|event| unsafe { OwnedHandle::from_raw_handle(event.0) })
}

/// Rounded up, so that a wait never ends just before the time is over.
fn millis(time: Duration) -> u32 {
    u32::try_from(time.as_millis() + 1).unwrap_or(INFINITE - 1)
}

/// Waits for `stop`, one of `signals` or the timeout. Returns whether it was `stop`.
fn wait(stop: &OwnedHandle, signals: &[&OwnedHandle], timeout: Option<Duration>) -> Result<bool> {
    let handles: Vec<HANDLE> = [stop]
        .iter()
        .chain(signals)
        .map(|event| HANDLE(event.as_raw_handle()))
        .collect();
    let timeout = timeout.map_or(INFINITE, millis);
    // All handles are borrowed open throughout. If several are set, the first counts.
    match unsafe { WaitForMultipleObjects(&handles, false, timeout) } {
        WAIT_FAILED => Err(Error::from_thread()),
        ended => Ok(ended == WAIT_OBJECT_0),
    }
}

impl Live for System {
    type Signal = OwnedHandle;

    fn open(
        &self,
        parent: Option<&Owned<HKEY>>,
        source: &Source,
        name: &str,
        access: REG_SAM_FLAGS,
    ) -> std::result::Result<Owned<HKEY>, WIN32_ERROR> {
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        registry::open_component(parent, source, &name, access)
    }

    fn arm(&self, key: &Owned<HKEY>, tree: bool) -> Result<OwnedHandle> {
        let signal = event(true)?;
        let changes = if tree {
            REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET
        } else {
            REG_NOTIFY_CHANGE_NAME
        };
        // Both handles are open. Windows keeps its own reference to the event, and
        // this thread, whose end would set it, outlives the watch.
        unsafe {
            RegNotifyChangeKeyValue(
                **key,
                tree,
                changes,
                Some(HANDLE(signal.as_raw_handle())),
                true,
            )
        }
        .ok()?;
        Ok(signal)
    }

    fn signaled(&self, signal: &OwnedHandle) -> bool {
        // The event is open, and the call does not wait.
        let state = unsafe { WaitForSingleObject(HANDLE(signal.as_raw_handle()), 0) };
        state != WAIT_TIMEOUT
    }
}

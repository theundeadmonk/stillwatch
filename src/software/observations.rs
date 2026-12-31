//! The standalone `--watch-registered-details` command: a line for each version detail of
//! a desktop app registration that monitoring reads and keeps without showing it.
//!
//! It watches on its own, with the same passes as monitoring, and never sees what another
//! running Stillwatch has read.

use super::{
    STARTED, STOPPED, UNAVAILABLE, event,
    hints::Deployments,
    inventory::{Host, Inventory, Live, Reading},
    packages::Packages,
    wait,
};
use crate::{
    cell::escape,
    registry::{Detail, System},
};
use std::{
    io::Write,
    time::{Duration, Instant},
};
use windows::{Win32::System::Console::SetConsoleCtrlHandler, core::Result};

const HEADER: &str = "event\tscope\tsource\tkey\t\
                      registered_version\tregistered_version_state\t\
                      version_state\tversion_value\t\
                      version_major_state\tversion_major\t\
                      version_minor_state\tversion_minor\t\
                      windows_installer_state\twindows_installer\n";

/// The columns of `HEADER` after the key, all blank for a removed one.
const VALUES: usize = 10;

const WRITE_FAILED: &str = "Stillwatch: could not write the registration details.\n";

/// One accepted reading of a key, or its end.
pub struct Observation<'a> {
    pub labels: [&'a str; 2],
    /// Without a final NUL.
    pub key: &'a [u16],
    /// `None` once the key is gone.
    pub reading: Option<&'a Reading>,
}

impl Observation<'_> {
    pub fn line(&self) -> String {
        let [scope, source] = self.labels;
        let key = escape(&String::from_utf16_lossy(self.key));
        let Some(reading) = self.reading else {
            return format!("removed\t{scope}\t{source}\t{key}{}\n", "\t".repeat(VALUES));
        };
        let (version, state) = reading.version();
        let mut line = format!(
            "observed\t{scope}\t{source}\t{key}\t{}\t{state}",
            escape(version)
        );
        for detail in reading.typed() {
            // That there is an earlier value is said, but not which.
            let stale = match detail {
                Detail::Failed(_, Some(_)) => "_stale",
                _ => "",
            };
            line += &format!("\t{}{stale}\t{}", detail.state(), escape(&detail.text()));
        }
        line + "\n"
    }
}

/// Prints observations instead of the usual rows, until a line cannot be written.
struct Feed<O, E> {
    out: O,
    err: E,
    failed: bool,
}

impl<O: Write, E: Write> Feed<O, E> {
    fn write(&mut self, line: &str) {
        self.failed |= self.out.write_all(line.as_bytes()).is_err();
    }
}

impl<O: Write, E: Write> Host for Feed<O, E> {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn cancelled(&self) -> bool {
        self.failed
    }

    fn row(&mut self, _: &str) {}

    fn notice(&mut self, line: &str) {
        let _ = self.err.write_all(line.as_bytes());
    }

    fn observe(&mut self, observation: &Observation) {
        self.write(&observation.line());
    }
}

/// Watches on this thread until the output fails or Windows ends the process, as it does
/// on Ctrl+C. Returns the exit code.
pub fn run(out: &mut impl Write, err: &mut impl Write) -> u8 {
    // Restores default Ctrl+C handling, which ends the process, in case the parent left it
    // ignored, before any write can block. Only a process flag changes.
    if unsafe { SetConsoleCtrlHandler(None, false) }.is_err() {
        let _ = err.write_all(b"Stillwatch: could not enable Ctrl+C for registration details.\n");
        return 1;
    }
    // Never set. It only takes the place of the request that ends monitoring.
    let Ok(stop) = event(true) else {
        let _ = err.write_all(UNAVAILABLE.as_bytes());
        return 1;
    };
    run_with(&System, out, err, |signals, timeout| {
        wait(&stop, signals, timeout)
    })
}

/// As `run`, with 0 once `wait` asks to stop.
pub fn run_with<L: Live>(
    live: &L,
    out: &mut impl Write,
    err: &mut impl Write,
    mut wait: impl FnMut(&[&L::Signal], Option<Duration>) -> Result<bool>,
) -> u8 {
    let mut feed = Feed {
        out,
        err,
        failed: false,
    };
    feed.write(HEADER);
    if !feed.failed {
        feed.notice(STARTED);
    }
    let packages = None::<&mut Packages<Deployments>>;
    let ended = Inventory::new(feed.now()).run(live, packages, &mut feed, |signals, _, timeout| {
        wait(signals, timeout)
    });
    let problem = match ended {
        _ if feed.failed => WRITE_FAILED,
        Err(_) => STOPPED,
        Ok(()) => return 0,
    };
    feed.notice(problem);
    1
}

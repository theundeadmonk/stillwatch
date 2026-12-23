//! Best-effort listing of running processes and their image names.
//!
//! Each process is opened only for limited query access and only to read its
//! image name. Exited, protected and inaccessible processes are skipped.

/// Reads one process's image name and package through one handle, test-only.
#[cfg(test)]
mod startup;
/// The owner of that handle, for a check on another thread.
#[cfg(test)]
pub use startup::Process;

use windows::{
    Win32::{
        Foundation::CloseHandle,
        System::{
            ProcessStatus::EnumProcesses,
            Threading::{
                OpenProcess, PROCESS_NAME_NATIVE, PROCESS_QUERY_LIMITED_INFORMATION,
                QueryFullProcessImageNameW,
            },
        },
    },
    core::{PWSTR, Result},
};

/// Most process IDs read in one listing, bounding its memory.
const MAX_PROCESSES: usize = 1 << 16;

/// How a walk over one list of process IDs ended.
///
/// It covers only the IDs that were listed. That list is cut at
/// `MAX_PROCESSES`, and processes come and go while it is walked. It does not
/// say whether a process could be queried or was reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Walk {
    /// Every listed ID was visited and every visit asked for more. If
    /// cancellation matters afterwards, check it separately. It may have been
    /// requested during the last visit.
    Exhausted,
    /// Cancellation was seen before a listing attempt or a visit, or a visit
    /// returned false, even for the last ID.
    Interrupted,
}

/// Returns the IDs of the processes running now, up to `MAX_PROCESSES`, or
/// `None` if `cancelled` is true before a listing attempt.
fn process_ids(cancelled: &impl Fn() -> bool) -> Result<Option<Vec<u32>>> {
    let mut ids = vec![0u32; 1024];
    loop {
        if cancelled() {
            return Ok(None);
        }
        let mut used = 0;
        let size = size_of_val(ids.as_slice()) as u32;
        // EnumProcesses writes at most `size` bytes into the buffer.
        unsafe { EnumProcesses(ids.as_mut_ptr(), size, &mut used)? };
        let count = used as usize / size_of::<u32>();
        // A completely filled buffer may have cut the list short.
        if count < ids.len() || ids.len() >= MAX_PROCESSES {
            ids.truncate(count);
            return Ok(Some(ids));
        }
        ids.resize(ids.len() * 2, 0);
    }
}

/// Returns a process's NT image name, such as `\Device\HarddiskVolume3\...`,
/// the form ETW reports. `None` if the process cannot be queried or the name
/// is too long or not valid UTF-16.
fn image_name(pid: u32) -> Option<String> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut name = [0u16; 1024];
    let mut len = name.len() as u32;
    // The buffer holds `len` units; the handle is closed before returning.
    let found = unsafe {
        let found = QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_NATIVE,
            PWSTR(name.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(process);
        found
    };
    found.ok()?;
    String::from_utf16(name.get(..len as usize)?).ok()
}

/// Calls `visit` with the ID of each running process, none of them opened yet,
/// until it returns false or `cancelled` returns true. `cancelled` is checked
/// before each listing attempt and each visit, and interrupts neither. Ending
/// early is not an error, but `Walk::Interrupted`.
pub fn for_each_pid(cancelled: impl Fn() -> bool, visit: impl FnMut(u32) -> bool) -> Result<Walk> {
    Ok(match process_ids(&cancelled)? {
        Some(ids) => walk(&ids, cancelled, visit),
        None => Walk::Interrupted,
    })
}

/// The visits of `for_each_pid`, for the IDs it listed.
fn walk(ids: &[u32], cancelled: impl Fn() -> bool, mut visit: impl FnMut(u32) -> bool) -> Walk {
    for &pid in ids {
        if cancelled() || !visit(pid) {
            return Walk::Interrupted;
        }
    }
    Walk::Exhausted
}

/// `for_each_pid` for the processes that can be queried, with their NT image
/// names. Shutdown may be requested during the query, so `visit` may still be
/// called once after that. An early end is not told apart from a full walk.
pub fn for_each_running(
    cancelled: impl Fn() -> bool,
    mut visit: impl FnMut(u32, &str) -> bool,
) -> Result<()> {
    for_each_pid(cancelled, |pid| {
        image_name(pid).is_none_or(|name| visit(pid, &name))
    })
    .map(|(Walk::Exhausted | Walk::Interrupted)| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::{CHECKS, Change, Inspector, Mode, Sighting};
    use std::cell::Cell;

    #[test]
    fn skips_processes_that_cannot_be_queried() {
        // The idle process and an ID that is never assigned (IDs are multiples of 4).
        assert_eq!(image_name(0), None);
        assert_eq!(image_name(u32::MAX), None);
    }

    #[test]
    fn running_processes_are_reported_once_alongside_later_events() {
        // The test process itself is a running process with a local executable.
        let own = std::process::id();
        let exe = std::env::current_exe().unwrap();
        for mode in [Mode::Full, Mode::PathsOnly] {
            let mut inspector = Inspector::new(mode);
            let mut found = None;
            let mut visits = 0;
            let checks = CHECKS.get();
            for_each_running(
                || false,
                |pid, native| {
                    visits += 1;
                    if pid == own {
                        found = Some((native.to_owned(), inspector.lookup(native)));
                    }
                    true
                },
            )
            .unwrap();
            let (native, sighting) = found.unwrap();
            assert!(native.starts_with("\\Device\\"));
            let path = match (mode, sighting.unwrap().unwrap()) {
                (Mode::Full, Sighting::Launch(launch)) => {
                    assert_eq!(launch.change, Change::New);
                    assert_eq!(CHECKS.get(), checks + 1);
                    launch.path
                }
                (Mode::PathsOnly, Sighting::Path { path, cached: true }) => {
                    assert_eq!(CHECKS.get(), checks);
                    path
                }
                other => panic!("{other:?}"),
            };
            assert!(path.eq_ignore_ascii_case(exe.to_str().unwrap()));
            assert!(visits > 1);
            // A later ETW start of the same unchanged file prints nothing.
            assert_eq!(inspector.lookup(&native), Ok(None));
        }
    }

    #[test]
    fn a_walk_is_exhausted_only_if_every_visit_asked_for_more() {
        use Walk::{Exhausted, Interrupted};
        const NEVER: usize = usize::MAX;
        // The visits after which cancellation is requested, the visit that
        // returns false, and what follows for the listed IDs.
        for (ids, cancel_after, stop_at, visits, end) in [
            (&[][..], NEVER, NEVER, 0, Exhausted),
            (&[4, 8, 12], NEVER, NEVER, 3, Exhausted),
            (&[4, 8, 12], NEVER, 1, 1, Interrupted),
            (&[4, 8, 12], NEVER, 3, 3, Interrupted),
            (&[4, 8, 12], 0, NEVER, 0, Interrupted),
            (&[4, 8, 12], 2, NEVER, 2, Interrupted),
            // Nothing is left to visit, so the request is not seen.
            (&[4, 8, 12], 3, NEVER, 3, Exhausted),
        ] {
            let visited = Cell::new(0);
            let walked = walk(
                ids,
                || visited.get() >= cancel_after,
                |pid| {
                    assert_eq!(pid, ids[visited.get()]);
                    visited.set(visited.get() + 1);
                    visited.get() != stop_at
                },
            );
            let case = (ids, cancel_after, stop_at);
            assert_eq!((visited.get(), walked), (visits, end), "{case:?}");
        }
    }

    #[test]
    fn a_walk_of_the_running_processes_is_exhausted() {
        let mut found = false;
        let walked = for_each_pid(
            || false,
            |pid| {
                found |= pid == std::process::id();
                true
            },
        );
        assert_eq!(walked, Ok(Walk::Exhausted));
        assert!(found);
    }

    #[test]
    fn stops_when_visit_returns_false() {
        let mut calls = 0;
        for_each_running(
            || false,
            |_, _| {
                calls += 1;
                false
            },
        )
        .unwrap();
        assert_eq!(calls, 1);
    }

    #[test]
    fn lists_and_visits_nothing_if_already_cancelled() {
        // No listing was made, unlike one that found nothing.
        assert_eq!(process_ids(&|| true), Ok(None));
        let walked = for_each_pid(|| true, |_| panic!("visited"));
        assert_eq!(walked, Ok(Walk::Interrupted));
        for_each_running(|| true, |_, _| panic!("visited")).unwrap();
    }

    #[test]
    fn cancellation_ends_the_walk_before_the_next_process() {
        // Every visit asks for more, as a skipped process or a report does.
        let cancelled = Cell::new(false);
        let mut visits = 0;
        let mut visit = || {
            visits += 1;
            cancelled.set(true);
            true
        };
        let walked = for_each_pid(|| cancelled.get(), |_| visit());
        assert_eq!(walked, Ok(Walk::Interrupted));
        cancelled.set(false);
        for_each_running(|| cancelled.get(), |_, _| visit()).unwrap();
        assert_eq!(visits, 2);
    }
}

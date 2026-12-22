//! Reading one listed process's image name and package through one handle.
//!
//! This module is test-only. Its parent declares it behind `#[cfg(test)]`
//! and nothing in the monitor, the commands or the output uses it. Its open
//! and image calls repeat those of `image_name`, which stays as it is until
//! the monitor uses this. Unlike `image_name`, it refuses a name that is
//! empty, contains a NUL or leaves no room for the terminator.
//!
//! A process ID only locates a process. Whatever process object the open
//! finds is the only one described, even if the ID was listed for an earlier
//! process. Holding its handle does not keep the process running or its token
//! unchanged, and the two reads are not simultaneous. A result records what
//! they said at the time. It proves nothing about the file on disk, ownership
//! or current registration, and its ID and name are not for a later lookup.
//!
//! `observe` makes both reads in one call, one after the other, and closes the
//! handle before it returns. A caller that checks the package later keeps the
//! `Process` itself until then, on whichever thread does it.
//!
//! `Process::qualify` needs no gate or package list. It says only whether the
//! object has this process's own account and one consistent package name.

use crate::{
    package_freshness::{Correlation, Gate, Rejection},
    package_scope::{Qualification, qualify},
};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows::{
    Win32::{
        Foundation::HANDLE,
        System::Threading::{
            OpenProcess, PROCESS_NAME_NATIVE, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        },
    },
    core::PWSTR,
};

/// Most UTF-16 units read of an image name, including the terminator.
const UNITS: usize = 1024;

/// One process object, as the only owner of the one handle opened for it. Only
/// `open` makes one, so the handle always has the access both reads need. It
/// is closed when this is dropped.
pub struct Process(OwnedHandle);

impl Process {
    /// Opens process `pid` once for limited query access, not inheritable.
    pub fn open(pid: u32) -> Option<Self> {
        // SAFETY: a successful open returns a new real handle that
        // `CloseHandle` closes, and only the `OwnedHandle` made here owns it.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            Some(Self(OwnedHandle::from_raw_handle(process.0)))
        }
    }

    /// Reads the NT image name once, or `None` if it is not usable.
    pub fn image(&self) -> Option<String> {
        let mut name = [0; UNITS];
        let mut len = UNITS as u32;
        // SAFETY: the borrow keeps the handle open for the call, `open` gave
        // it the access the call needs and `name` holds `len` units.
        unsafe {
            QueryFullProcessImageNameW(
                self.handle(),
                PROCESS_NAME_NATIVE,
                PWSTR(name.as_mut_ptr()),
                &mut len,
            )
        }
        .ok()?;
        decode(&name, len)
    }

    /// `Gate::correlate` for this object. The gate's owner must meet the same
    /// requirements as for `observe`.
    pub fn correlate<C: FnMut() -> Option<u64>>(
        &self,
        gate: &mut Gate<C>,
    ) -> Result<Correlation, Rejection> {
        // SAFETY: the borrow keeps the handle open for the call, and `open`
        // gave it PROCESS_QUERY_LIMITED_INFORMATION.
        unsafe { gate.correlate(self.handle()) }
    }

    /// Whether this object has this process's own account and one consistent
    /// package name. Uses only the held handle, which stays open.
    ///
    /// The caller must be stable and must not impersonate anyone during the
    /// call. An answer says nothing about whether the package is listed, and
    /// only `correlate` can tell that there is no package.
    pub fn qualify(&self) -> Qualification {
        // SAFETY: the borrow keeps the handle open for the call, and `open`
        // gave it PROCESS_QUERY_LIMITED_INFORMATION.
        unsafe { qualify(self.handle()) }
    }

    /// Only for a call made while `self` is borrowed.
    fn handle(&self) -> HANDLE {
        HANDLE(self.0.as_raw_handle())
    }
}

/// What one opened process object said. It does not implement `Debug`, as it
/// holds names.
pub struct Observation {
    pub pid: u32,
    /// The NT image name, unchanged.
    pub image: String,
    /// The gate's own answer or rejection. Neither affects the image.
    pub package: Result<Correlation, Rejection>,
}

/// Opens process `pid` once, then reads its image name and checks its package
/// against `gate`, each once and through that one handle. The handle is closed
/// before this returns.
///
/// `None` if the process cannot be opened or has no usable image name, and
/// then the gate is not used. An unusable gate still leaves the image.
///
/// This cannot verify the context that `Gate` requires. The gate's owner must
/// supply one stable, non-impersonating caller, passes that list its account,
/// an unbroken subscription and a trusted monotonic clock, and must stop and
/// replace the gate if any of them is in doubt.
pub fn observe<C: FnMut() -> Option<u64>>(pid: u32, gate: &mut Gate<C>) -> Option<Observation> {
    sequence(pid, Process::open, Process::image, |process| {
        process.correlate(gate)
    })
}

/// The order of one observation. Each step runs at most once and only if
/// every step before it succeeded. The opened process is dropped on every
/// path, before the caller has the result.
fn sequence<P>(
    pid: u32,
    open: impl FnOnce(u32) -> Option<P>,
    image: impl FnOnce(&P) -> Option<String>,
    package: impl FnOnce(&P) -> Result<Correlation, Rejection>,
) -> Option<Observation> {
    let process = open(pid)?;
    let image = image(&process)?;
    let package = package(&process);
    Some(Observation {
        pid,
        image,
        package,
    })
}

/// The name in the first `len` units, a length that excludes the terminator.
/// `None` if it is empty, leaves no room for the terminator, contains a NUL or
/// is not valid UTF-16.
fn decode(name: &[u16; UNITS], len: u32) -> Option<String> {
    let len = len as usize;
    if len == 0 || len >= UNITS || name[..len].contains(&0) {
        return None;
    }
    String::from_utf16(&name[..len]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        package_match::{Evidence, Index, Pass, VersionCheck},
        package_scope::require_unelevated,
    };
    use std::{
        cell::RefCell,
        mem::discriminant,
        panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    };

    const PID: u32 = 4244;
    const IMAGE: &str = r"\Device\HarddiskVolume3\Contoso\example.exe";

    /// One step, with the number of the process object it used.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        Open,
        Image(u32),
        Package(u32),
        Close(u32),
    }
    use Step::*;

    type Log = RefCell<Vec<Step>>;

    /// A generated process object that logs its own release.
    struct Process<'a> {
        object: u32,
        log: &'a Log,
    }

    impl Drop for Process<'_> {
        fn drop(&mut self) {
            self.log.borrow_mut().push(Close(self.object));
        }
    }

    /// Observes `PID` while it belongs to `object`, or to nothing that opens.
    fn run(
        log: &Log,
        object: Option<u32>,
        image: impl FnOnce() -> Option<String>,
        package: impl FnOnce() -> Result<Correlation, Rejection>,
    ) -> Option<Observation> {
        sequence(
            PID,
            |pid| {
                assert_eq!(pid, PID);
                log.borrow_mut().push(Open);
                object.map(|object| Process { object, log })
            },
            |process| {
                log.borrow_mut().push(Image(process.object));
                image()
            },
            |process| {
                log.borrow_mut().push(Package(process.object));
                package()
            },
        )
    }

    fn named() -> Option<String> {
        Some(IMAGE.to_owned())
    }

    /// Compares whole results without printing any names.
    fn same(a: &Result<Correlation, Rejection>, b: &Result<Correlation, Rejection>) -> bool {
        match (a, b) {
            (Ok(Correlation::Unique(a)), Ok(Correlation::Unique(b))) => {
                a.full_name == b.full_name && a.flags == b.flags && a.version == b.version
            }
            (Ok(a), Ok(b)) => discriminant(a) == discriminant(b),
            (Err(a), Err(b)) => a == b,
            _ => false,
        }
    }

    #[test]
    fn one_object_is_read_in_order_and_released_before_the_result() {
        let log = Log::default();
        // The first result ends the search with nothing left open.
        let first = (1..=2)
            .find_map(|object| run(&log, Some(object), named, || Ok(Correlation::NoPackage)));
        assert!(first.is_some());
        assert_eq!(*log.borrow(), [Open, Image(1), Package(1), Close(1)]);
    }

    #[test]
    fn a_failed_open_or_image_never_reaches_the_gate() {
        for (object, image, steps) in [
            (None, named as fn() -> _, &[Open][..]),
            (Some(1), || None, &[Open, Image(1), Close(1)]),
        ] {
            let log = Log::default();
            let result = run(&log, object, image, || panic!("checked without an image"));
            assert!(result.is_none());
            assert_eq!(*log.borrow(), steps);
        }
    }

    #[test]
    fn a_panic_in_either_read_releases_the_process_once() {
        // Unwinds without the panic hook's message.
        fn unwind<T>() -> T {
            resume_unwind(Box::new(()))
        }
        for (image, steps) in [
            (unwind as fn() -> _, &[Open, Image(1), Close(1)][..]),
            (named, &[Open, Image(1), Package(1), Close(1)]),
        ] {
            let log = Log::default();
            let result = catch_unwind(AssertUnwindSafe(|| run(&log, Some(1), image, unwind)));
            assert!(result.is_err());
            assert_eq!(*log.borrow(), steps);
        }
    }

    #[test]
    fn a_reused_id_gets_only_its_own_package_and_always_its_image() {
        fn unique(version: VersionCheck) -> Result<Correlation, Rejection> {
            Ok(Correlation::Unique(Evidence {
                full_name: "Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe".to_owned(),
                flags: [Some(false), None, Some(true), Some(false)],
                version,
            }))
        }
        // Successive objects behind one ID and image. A stopped gate rejects
        // every later one.
        let packages: [fn() -> Result<Correlation, Rejection>; 9] = [
            || unique(VersionCheck::Agrees([1, 2, 3, 4])),
            || Ok(Correlation::NoPackage),
            || unique(VersionCheck::Conflict),
            || Ok(Correlation::Ambiguous),
            || Ok(Correlation::NotListed),
            || Ok(Correlation::Withheld),
            || Err(Rejection::Unavailable),
            || Err(Rejection::Stopped),
            || Err(Rejection::Stopped),
        ];
        for (object, package) in (1..).zip(packages) {
            let log = Log::default();
            let result = run(&log, Some(object), named, package).expect("a readable image");
            let steps = [Open, Image(object), Package(object), Close(object)];
            assert_eq!(*log.borrow(), steps);
            assert_eq!(result.pid, PID);
            assert!(result.image == IMAGE, "object {object}");
            assert!(same(&result.package, &package()), "object {object}");
        }
    }

    #[test]
    fn image_names_are_kept_exactly_or_not_at_all() {
        /// Decodes `units` followed by units that must never be read.
        fn decoded(units: &[u16]) -> Option<String> {
            let mut name = [0xDC00; UNITS];
            name[..units.len()].copy_from_slice(units);
            decode(&name, units.len() as u32)
        }
        let longest = "x".repeat(UNITS - 1);
        for name in ["x", IMAGE, r"\Device\É\..\a/b. ", "\u{1F600}", &longest] {
            let units: Vec<u16> = name.encode_utf16().collect();
            assert!(decoded(&units).as_deref() == Some(name));
        }

        const X: u16 = b'x' as u16;
        for units in [
            &[][..],
            &[0],
            &[0, X],
            &[X, 0, X],
            &[X, 0],
            // Half of a surrogate pair, or both halves in the wrong order.
            &[X, 0xD83D],
            &[0xDE00, X],
            &[0xDE00, 0xD83D],
            // No room for the terminator.
            &[X; UNITS],
        ] {
            assert!(decoded(units).is_none());
        }
        for len in [UNITS as u32 + 1, u32::MAX] {
            assert!(decode(&[X; UNITS], len).is_none());
        }
    }

    /// Depends on how the test process was started, so it is opt-in.
    #[test]
    #[ignore = "reads this process's own account and package identity, unelevated and unpackaged only"]
    fn own_unpackaged_process_keeps_its_image_whatever_the_gate_says() {
        require_unelevated();
        let pid = std::process::id();
        let expected = super::super::image_name(pid).expect("this process has an image name");
        let (mut gate, signal) = Gate::new(1, || Some(0)).expect("a positive limit");
        let check = |gate: &mut Gate<_>, package| {
            let own = observe(pid, gate).expect("this process has an image name");
            assert_eq!(own.pid, pid);
            assert!(own.image == expected, "another image name");
            assert!(same(&own.package, &package), "another package result");
        };
        // The gate has no pass, then a complete empty one, then is stopped.
        check(&mut gate, Err(Rejection::Unavailable));
        let refreshed = gate.refresh(|| Some(Index::new(Pass::Finished, &[])));
        assert_eq!(refreshed, Ok(()));
        check(&mut gate, Ok(Correlation::NoPackage));
        signal.stop();
        check(&mut gate, Err(Rejection::Stopped));
    }

    /// Depends on how the test process was started, so it is opt-in.
    #[test]
    #[ignore = "reads this process's own account and package identity, unelevated and unpackaged only"]
    fn own_unpackaged_process_is_skipped_and_stays_usable() {
        require_unelevated();
        let process = super::Process::open(std::process::id()).expect("this process opens");
        assert_eq!(process.qualify(), Qualification::Skip);
        // Skipping gives no reason. A separate check of the same object finds
        // that it has no package.
        let (mut gate, _signal) = Gate::new(1, || Some(0)).expect("a positive limit");
        let refreshed = gate.refresh(|| Some(Index::new(Pass::Finished, &[])));
        assert_eq!(refreshed, Ok(()));
        let package = process.correlate(&mut gate);
        assert!(same(&package, &Ok(Correlation::NoPackage)));
    }
}

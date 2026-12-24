//! Checking that one process has the same user account as Stillwatch and one
//! consistent package full name.
//!
//! `check` then looks that name up once in one supplied pass. `qualify` takes
//! no pass and only says whether a candidate qualifies, is to be skipped or
//! must end the work because the caller is in doubt. Both read the account and
//! names through `probe`.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`
//! and nothing in the monitor, the commands or the output uses it. It opens
//! no process, enumerates nothing and retains nothing between calls.
//!
//! The caller is the account of this process's primary token, which may be
//! an alternate administrator and not the signed-in desktop user. A result
//! says nothing about a person, session, installer, ownership, current
//! registration, application or file version. The process, token and list
//! are not sampled together, and the target may exit or change tokens. Two
//! agreeing names are consistent reads that may share one source, not proof
//! against every race. An eligible entry is a reason for further testing,
//! never permission to publish it.

use super::{
    package_identity::{Identity, Outcome, from_startup, query_full_name},
    package_match::{Entry, Finding, Index},
};
use std::mem::offset_of;
use windows::{
    Win32::{
        Foundation::{E_HANDLE, ERROR_NO_TOKEN, HANDLE},
        Security::{
            EqualSid, GetTokenInformation, IsValidSid, PSID, SECURITY_MAX_SID_SIZE,
            TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
        },
        Storage::Packaging::Appx::GetPackageFullNameFromToken,
        System::Threading::{
            GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
        },
    },
    core::{Owned, PWSTR, Result},
};

/// Size of the fixed part of a `TokenUser` result.
const HEADER: usize = size_of::<TOKEN_USER>();
/// Most bytes in a `TokenUser` result, the SDK's `TOKEN_USER_MAX_SIZE`.
const CAPACITY: usize = HEADER + SECURITY_MAX_SID_SIZE as usize;
/// Most subauthorities in a SID.
const SUBAUTHORITIES: usize = 15;
/// 32-bit units in the longest SID: revision, count and identifier authority
/// in the first two, then the subauthorities.
const SID_UNITS: usize = 2 + SUBAUTHORITIES;

const _: () = assert!(
    HEADER == 16
        && CAPACITY == 84
        && offset_of!(User, sid) == HEADER
        && SID_UNITS * size_of::<u32>() == SECURITY_MAX_SID_SIZE as usize
);

/// One check's result. It does not implement `Debug`, as an entry holds a
/// name.
pub enum Decision<'a> {
    /// The accounts matched, both identity reads gave the same name and the
    /// supplied pass lists it exactly once. Keeps the list's own spelling
    /// and flags.
    Eligible(&'a Entry),
    /// The accounts matched and both identity reads explicitly reported no
    /// package. This does not depend on the pass, so a supplied but
    /// incomplete one still allows it.
    NoPackage,
    /// Anything else, with no reason given, as it could describe another
    /// account. A missing pass is always withheld, before any Windows call.
    Withheld,
}

/// What one check established, for `Gate::correlate`. `Decision` is the
/// coarser public form. It does not implement `Debug` either.
pub(super) enum Detail<'a> {
    /// The thread may be impersonating, or this process's own token or user
    /// could not be read. This says nothing about the target.
    CallerUncertain,
    /// The target's account or package identity was refused, unreadable or
    /// inconsistent, or there was no pass.
    Withheld,
    /// As `Decision::NoPackage`.
    NoPackage,
    /// The accounts matched and both identity reads gave the same name. This
    /// is that name's one lookup in the pass.
    Found(Finding<'a>),
}

impl<'a> From<Detail<'a>> for Decision<'a> {
    fn from(detail: Detail<'a>) -> Self {
        match detail {
            Detail::Found(Finding::Unique(entry)) => Self::Eligible(entry),
            Detail::NoPackage => Self::NoPackage,
            Detail::Found(_) | Detail::Withheld | Detail::CallerUncertain => Self::Withheld,
        }
    }
}

/// What one process observation is worth to an owner that may want a fresh
/// pass. It names no process, package, account or reason, authorizes no output
/// and does not show that a package is listed or installed.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Qualification {
    /// The accounts matched and two package reads on the held process object
    /// gave the same name. The process may no longer be running.
    Qualified,
    /// Ignore this candidate only. This does not mean that it has no package,
    /// nor that the caller's own account was readable.
    Skip,
    /// The caller is in doubt, so its owner must end this optional work.
    Stop,
}

/// What the steps shared by `check` and `qualify` established, for immediate
/// use. It does not implement `Debug`, as it can hold a name.
enum Probe {
    /// As `Detail::CallerUncertain`.
    CallerUncertain,
    /// The target's account or package identity was refused, unreadable or
    /// inconsistent.
    Withheld,
    /// As `Decision::NoPackage`.
    NoPackage,
    /// The accounts matched and both identity reads gave the same name. This
    /// is the process's own read.
    Named(Identity),
}

/// Checks the process behind `process` once against `index`, a pass its
/// supplier asserts is timely and for this process's own account. `None`
/// means there is no such pass. An `Index` cannot prove either property.
///
/// A thread that is impersonating anyone is refused on entry. The caller
/// must not change the thread's identity during the call.
///
/// # Safety
///
/// `process` must be a valid process handle opened with at least
/// `PROCESS_QUERY_LIMITED_INFORMATION` that stays open for the call. It is
/// borrowed and never closed.
pub unsafe fn check(process: HANDLE, index: Option<&Index>) -> Decision<'_> {
    // SAFETY: the caller keeps the same promise.
    unsafe { check_detail(process, index) }.into()
}

/// As `check`, but keeps doubt about the caller apart from a refused target,
/// and a verified name's lookup apart from both.
///
/// # Safety
///
/// As for `check`.
pub(super) unsafe fn check_detail(process: HANDLE, index: Option<&Index>) -> Detail<'_> {
    // SAFETY: the caller keeps the same promise.
    look_up(index, || unsafe { probe(process) })
}

/// Whether the process behind `process` has this process's own account and
/// one consistent package name. No pass is involved.
///
/// The thread is checked for impersonation on entry and again at the end. Two
/// samples cannot show that nothing changed in between, so the caller must
/// still not change the thread's identity during the call.
///
/// # Safety
///
/// As for `check`.
pub(super) unsafe fn qualify(process: HANDLE) -> Qualification {
    // SAFETY: the caller keeps the same promise.
    conclude(|| unsafe { probe(process) }, current_thread_token)
}

/// Looks a verified name up once in `index`. Without one, `probe` never runs.
fn look_up(index: Option<&Index>, probe: impl FnOnce() -> Probe) -> Detail<'_> {
    let Some(index) = index else {
        return Detail::Withheld;
    };
    match probe() {
        Probe::CallerUncertain => Detail::CallerUncertain,
        Probe::Withheld => Detail::Withheld,
        Probe::NoPackage => Detail::NoPackage,
        Probe::Named(identity) => Detail::Found(index.find(&identity).finding),
    }
}

/// Reduces `probe` to a qualification, which stands only if `thread`, a second
/// attempt to open the thread's token, still finds none. Everything `probe`
/// read is dropped before that attempt.
fn conclude<T>(probe: impl FnOnce() -> Probe, thread: impl FnOnce() -> Result<T>) -> Qualification {
    let provisional = match probe() {
        Probe::CallerUncertain => return Qualification::Stop,
        Probe::Named(_) => Qualification::Qualified,
        Probe::Withheld | Probe::NoPackage => Qualification::Skip,
    };
    if no_thread_token(thread()) {
        provisional
    } else {
        Qualification::Stop
    }
}

/// The account and identity steps of one check, with the real Windows calls.
///
/// # Safety
///
/// As for `check`.
unsafe fn probe(process: HANDLE) -> Probe {
    // SAFETY: the caller keeps `process` valid, and the current process
    // pseudo-handle always is. On success each open call stores a new
    // handle that only `open` receives. `decide` passes only live tokens
    // opened with TOKEN_QUERY, and `name` holds `length` units.
    decide(
        current_thread_token,
        || unsafe { open(|token| OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, token)) },
        || unsafe { open(|token| OpenProcessToken(process, TOKEN_QUERY, token)) },
        |token, user| unsafe { read_user(**token, user) },
        |token| {
            query_full_name(|length, name| unsafe {
                GetPackageFullNameFromToken(**token, length, Some(PWSTR(name.as_mut_ptr())))
            })
        },
        || unsafe { from_startup(process) },
    )
}

/// The order of the shared steps. Each runs at most once per token and only
/// if every step before it succeeded. Both tokens are dropped on return.
fn decide<T>(
    thread: impl FnOnce() -> Result<T>,
    caller: impl FnOnce() -> Result<T>,
    target: impl FnOnce() -> Result<T>,
    user: impl Fn(&T, &mut User) -> Option<u32>,
    token_package: impl FnOnce(&T) -> Outcome,
    process_package: impl FnOnce() -> Identity,
) -> Probe {
    if !no_thread_token(thread()) {
        return Probe::CallerUncertain;
    }
    let Ok(caller) = caller() else {
        return Probe::CallerUncertain;
    };
    let Ok(target) = target() else {
        return Probe::Withheld;
    };
    match same_user(&caller, &target, user) {
        Some(true) => {}
        Some(false) => return Probe::Withheld,
        None => return Probe::CallerUncertain,
    }
    let token_package = token_package(&target);
    if !matches!(token_package, Outcome::Present(_) | Outcome::NoPackage) {
        return Probe::Withheld;
    }
    let identity = process_package();
    match (&token_package, &identity.outcome) {
        (Outcome::NoPackage, Outcome::NoPackage) => Probe::NoPackage,
        (Outcome::Present(token), Outcome::Present(process))
            if token.as_str().is_ascii()
                && process.as_str().is_ascii()
                && token.as_str().eq_ignore_ascii_case(process.as_str()) =>
        {
            Probe::Named(identity)
        }
        _ => Probe::Withheld,
    }
}

/// Opens the calling thread's own token, which it has only while it is
/// impersonating. The access check uses the thread's own context.
pub(super) fn current_thread_token() -> Result<Owned<HANDLE>> {
    // SAFETY: the pseudo-handle is always valid, and on success the call
    // stores a new token handle that only `open` receives.
    unsafe { open(|token| OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, false, token)) }
}

/// Whether `probe`, an attempt to open the thread's token, shows that the
/// thread is not impersonating. Only an explicit absence does. A token that
/// did open is closed here.
pub(super) fn no_thread_token<T>(probe: Result<T>) -> bool {
    probe.is_err_and(|error| error.code() == ERROR_NO_TOKEN.to_hresult())
}

/// Panics unless this process is known to be unelevated. For opt-in tests
/// that read real account data. The messages hold no Windows error text.
pub(super) fn require_unelevated() {
    // SAFETY: the pseudo-handle is always valid, and on success the call
    // stores a new token handle that only `open` receives.
    let token = unsafe { open(|token| OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, token)) };
    let Ok(token) = token else {
        panic!("could not open this process's token");
    };
    let mut elevation = TOKEN_ELEVATION::default();
    let size = size_of::<TOKEN_ELEVATION>() as u32;
    let mut bytes = 0;
    // SAFETY: the token is open and `elevation` has `size` bytes.
    let read = unsafe {
        GetTokenInformation(
            *token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size,
            &mut bytes,
        )
    };
    assert!(
        read.is_ok() && bytes == size,
        "could not read this process's elevation"
    );
    assert!(elevation.TokenIsElevated == 0, "run this test unelevated");
}

/// Owns the token `query` opens. A success without a usable handle is an
/// error, and never the one that means there is no token.
///
/// # Safety
///
/// If `query` succeeds, the handle it stores must be null,
/// `INVALID_HANDLE_VALUE` or an open handle that `CloseHandle` may close and
/// that nothing else owns or will close. Its ownership passes to the result.
pub(super) unsafe fn open(query: impl FnOnce(&mut HANDLE) -> Result<()>) -> Result<Owned<HANDLE>> {
    let mut token = HANDLE::default();
    query(&mut token)?;
    if token.is_invalid() {
        return Err(E_HANDLE.into());
    }
    // SAFETY: `query` succeeded, so the caller passes on sole ownership.
    Ok(unsafe { Owned::new(token) })
}

/// Reads both users with `read` and compares them. `None` if the caller's SID
/// is unusable, and then the target is not read. Otherwise true only if the
/// target's SID is valid and equal. Equal users say nothing about access:
/// their tokens may still differ in rights, restrictions and elevation.
fn same_user<T>(
    caller: &T,
    target: &T,
    read: impl Fn(&T, &mut User) -> Option<u32>,
) -> Option<bool> {
    // Each header points into its own buffer, so neither moves once filled.
    let (mut caller_user, mut target_user) = (User::new(), User::new());
    let bytes = read(caller, &mut caller_user);
    let caller = bytes.and_then(|bytes| caller_user.sid(bytes))?;
    let bytes = read(target, &mut target_user);
    let Some(target) = bytes.and_then(|bytes| target_user.sid(bytes)) else {
        return Some(false);
    };
    // SAFETY: both slices are whole valid SIDs, borrowed from buffers that
    // outlive the call, which only reads them.
    let equal = unsafe {
        EqualSid(
            PSID(caller.as_ptr().cast_mut().cast()),
            PSID(target.as_ptr().cast_mut().cast()),
        )
    };
    Some(equal.is_ok())
}

/// Reads the user of `token` with one call and returns the reported size.
///
/// # Safety
///
/// `token` must be a valid token handle opened with `TOKEN_QUERY`.
pub(super) unsafe fn read_user(token: HANDLE, user: &mut User) -> Option<u32> {
    let mut bytes = 0;
    // SAFETY: `user` is aligned for TOKEN_USER and has CAPACITY usable bytes.
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some((&raw mut *user).cast()),
            CAPACITY as u32,
            &mut bytes,
        )
    }
    .ok()?;
    Some(bytes)
}

/// Storage for one `TokenUser` result: a header whose pointer should lead to
/// the SID that follows it. Any padding after `sid` is never offered or read.
#[repr(C)]
pub(super) struct User {
    header: TOKEN_USER,
    sid: [u32; SID_UNITS],
}

impl User {
    pub(super) fn new() -> Self {
        Self {
            header: TOKEN_USER::default(),
            sid: [0; SID_UNITS],
        }
    }

    /// The whole SID in a result of `bytes` bytes, if it lies after the
    /// header and within that size and Windows finds it valid. The header's
    /// pointer is only compared as a number, never followed.
    /// `User.Attributes` is ignored, as it is no part of the identity.
    pub(super) fn sid(&self, bytes: u32) -> Option<&[u32]> {
        let tail = (bytes as usize).checked_sub(HEADER)?;
        if tail > size_of_val(&self.sid) {
            return None;
        }
        let address = self.header.User.Sid.0.addr();
        let offset = address.checked_sub(self.sid.as_ptr().addr())?;
        if offset % size_of::<u32>() != 0 {
            return None;
        }
        // A partial last unit cannot hold part of an aligned SID.
        whole_sid(self.sid[..tail / size_of::<u32>()].get(offset / size_of::<u32>()..)?)
    }
}

/// The whole SID that `units` starts with, if Windows finds it valid.
pub(super) fn whole_sid(units: &[u32]) -> Option<&[u32]> {
    let [first, _, ..] = units else {
        return None;
    };
    let [revision, count, ..] = first.to_ne_bytes();
    let count = usize::from(count);
    if revision != 1 || !(1..=SUBAUTHORITIES).contains(&count) {
        return None;
    }
    let sid = units.get(..2 + count)?;
    // SAFETY: the slice is live, aligned and holds every subauthority the
    // SID counts, and the call only reads it.
    let valid = unsafe { IsValidSid(PSID(sid.as_ptr().cast_mut().cast())) };
    valid.as_bool().then_some(sid)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        package_identity::Source,
        package_match::{Flags, Pass, Row},
    };
    use std::cell::{Cell, RefCell};
    use windows::Win32::{
        Foundation::{
            APPMODEL_ERROR_NO_PACKAGE, ERROR_ACCESS_DENIED, ERROR_CANT_OPEN_ANONYMOUS,
            ERROR_INVALID_HANDLE, ERROR_SUCCESS, INVALID_HANDLE_VALUE, WIN32_ERROR,
        },
        System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };

    const X64: &str = "Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe";
    const X86: &str = "Contoso.Example_1.2.3.4_x86__8wekyb3d8bbwe";
    const NEWER: &str = "Contoso.Example_1.2.3.5_x64__8wekyb3d8bbwe";

    const FLAGS: Flags = [Some(false), None, Some(true), None];

    /// Every step of a check that reaches both package reads.
    const ALL: [&str; 7] = [
        "thread",
        "caller",
        "target",
        "caller user",
        "target user",
        "token package",
        "process package",
    ];

    /// `steps`, then the second thread probe that only `qualify` makes.
    fn then_exit(steps: &[&'static str]) -> Vec<&'static str> {
        [steps, &["exit thread"]].concat()
    }

    /// Whether a generated open succeeds.
    type Opened = std::result::Result<(), WIN32_ERROR>;

    /// A generated package read: a status, the reported count and the units
    /// written, decoded as a native one would be.
    #[derive(Clone)]
    struct Package(WIN32_ERROR, u32, Vec<u16>);

    impl Package {
        fn named(name: &str) -> Self {
            let units: Vec<u16> = name.encode_utf16().chain([0]).collect();
            Self(ERROR_SUCCESS, units.len() as u32, units)
        }

        fn failed(status: WIN32_ERROR) -> Self {
            Self(status, 0, Vec::new())
        }

        fn none() -> Self {
            Self::failed(APPMODEL_ERROR_NO_PACKAGE)
        }

        fn outcome(&self) -> Outcome {
            query_full_name(|length, name| {
                name[..self.2.len()].copy_from_slice(&self.2);
                *length = self.1;
                self.0
            })
        }
    }

    /// Generated answers for one check.
    #[derive(Clone)]
    struct Scene {
        thread: Opened,
        caller: Opened,
        target: Opened,
        /// The SID each token's read supplies, or `None` if it fails.
        caller_user: Option<Vec<u32>>,
        target_user: Option<Vec<u32>>,
        token_package: Package,
        process_package: Package,
        /// The second thread probe, which only `qualify` makes.
        exit: Opened,
    }

    impl Scene {
        /// The same user in both tokens and one package read twice.
        fn new(package: Package) -> Self {
            Self {
                thread: Err(ERROR_NO_TOKEN),
                caller: Ok(()),
                target: Ok(()),
                caller_user: Some(sid(&[21, 1, 2, 3, 1001])),
                target_user: Some(sid(&[21, 1, 2, 3, 1001])),
                token_package: package.clone(),
                process_package: package,
                exit: Err(ERROR_NO_TOKEN),
            }
        }

        fn run<'a>(&self, index: Option<&'a Index>) -> (Decision<'a>, Vec<&'static str>) {
            let (detail, steps) = self.detail(index);
            (detail.into(), steps)
        }

        /// Runs the check and returns the steps taken.
        fn detail<'a>(&self, index: Option<&'a Index>) -> (Detail<'a>, Vec<&'static str>) {
            self.steps(|probe, _| look_up(index, probe))
        }

        /// Qualifies the target and returns the steps taken.
        fn qualify(&self) -> (Qualification, Vec<&'static str>) {
            self.steps(|probe, exit| conclude(probe, exit))
        }

        /// Runs `check` on the generated shared steps and second thread probe,
        /// and returns the steps taken. Every token opened must have been
        /// dropped by then, and before that second probe.
        fn steps<R>(
            &self,
            check: impl for<'t> FnOnce(&dyn Fn() -> Probe, &dyn Fn() -> Result<Token<'t>>) -> R,
        ) -> (R, Vec<&'static str>) {
            let steps = RefCell::new(Vec::new());
            let step = |name| steps.borrow_mut().push(name);
            let live = Cell::new(0);
            let token = |name, result: Opened| {
                step(name);
                result.map_err(|status| status.to_hresult())?;
                live.set(live.get() + 1);
                Ok(Token { name, live: &live })
            };
            let probe = || {
                decide(
                    || token("thread", self.thread),
                    || token("caller", self.caller),
                    || token("target", self.target),
                    |token, user| {
                        let (name, sid) = match token.name {
                            "caller" => ("caller user", &self.caller_user),
                            _ => ("target user", &self.target_user),
                        };
                        step(name);
                        sid.as_ref().map(|sid| fill(user, 0, sid))
                    },
                    |token| {
                        assert_eq!(token.name, "target");
                        step("token package");
                        self.token_package.outcome()
                    },
                    || {
                        step("process package");
                        Identity {
                            source: Source::Startup,
                            outcome: self.process_package.outcome(),
                        }
                    },
                )
            };
            let result = check(&probe, &|| {
                assert_eq!(live.get(), 0);
                token("exit thread", self.exit)
            });
            assert_eq!(live.get(), 0);
            (result, steps.take())
        }

        /// Requires a withheld decision after exactly the first `steps` steps,
        /// put down to the caller only if the last one was about the caller.
        /// Qualifying must stop there for the caller and skip the target.
        fn withheld_after(&self, steps: usize) {
            let index = index(Pass::Finished, &[X64]);
            let (detail, taken) = self.detail(Some(&index));
            assert_eq!(taken, ALL[..steps]);
            let (expected, qualified) = match ALL[steps - 1] {
                "thread" | "caller" | "caller user" => {
                    ("caller uncertain", (Qualification::Stop, taken))
                }
                _ => ("withheld", (Qualification::Skip, then_exit(&taken))),
            };
            assert_eq!(detail_kind(&detail), expected);
            assert_eq!(kind(&detail.into()), "withheld");
            assert_eq!(self.qualify(), qualified);
        }
    }

    /// Stands in for a token handle, counted in `live` until it is dropped.
    struct Token<'a> {
        name: &'static str,
        live: &'a Cell<usize>,
    }

    impl Drop for Token<'_> {
        fn drop(&mut self) {
            self.live.set(self.live.get() - 1);
        }
    }

    /// A SID with revision 1, the NT authority and these subauthorities.
    pub(crate) fn sid(subauthorities: &[u32]) -> Vec<u32> {
        let count = subauthorities.len() as u8;
        let mut sid = vec![
            u32::from_ne_bytes([1, count, 0, 0]),
            u32::from_ne_bytes([0, 0, 0, 5]),
        ];
        sid.extend(subauthorities);
        sid
    }

    /// Writes `sid` to `user`, `offset` units after the header, points the
    /// header at it and returns the size in bytes.
    fn fill(user: &mut User, offset: usize, sid: &[u32]) -> u32 {
        user.sid[offset..offset + sid.len()].copy_from_slice(sid);
        user.header.User.Sid = PSID(user.sid[offset..].as_mut_ptr().cast());
        (HEADER + 4 * (offset + sid.len())) as u32
    }

    fn index(pass: Pass, names: &[&str]) -> Index {
        let names: Vec<Vec<u16>> = names.iter().map(|n| n.encode_utf16().collect()).collect();
        let rows: Vec<Row> = names
            .iter()
            .map(|name| Row {
                full_name: Some(name),
                version: None,
                flags: FLAGS,
            })
            .collect();
        Index::new(pass, &rows)
    }

    /// A decision without its entry, so failed assertions print no names.
    fn kind(decision: &Decision) -> &'static str {
        match decision {
            Decision::Eligible(_) => "eligible",
            Decision::NoPackage => "no package",
            Decision::Withheld => "withheld",
        }
    }

    fn detail_kind(detail: &Detail) -> &'static str {
        match detail {
            Detail::CallerUncertain => "caller uncertain",
            Detail::Withheld => "withheld",
            Detail::NoPackage => "no package",
            Detail::Found(Finding::Unique(_)) => "unique",
            Detail::Found(Finding::Ambiguous) => "ambiguous",
            Detail::Found(Finding::NotListed) => "not listed",
            Detail::Found(Finding::Incomplete) => "incomplete",
            Detail::Found(_) => "found without a name",
        }
    }

    #[test]
    fn one_listed_name_read_twice_is_eligible_as_listed() {
        let upper = X64.to_ascii_uppercase();
        let index = index(Pass::Finished, &[X86, &upper, NEWER]);
        let mut scene = Scene::new(Package::named(X64));
        scene.process_package = Package::named(&X64.to_ascii_lowercase());
        let (decision, steps) = scene.run(Some(&index));
        let Decision::Eligible(entry) = decision else {
            panic!("{}", kind(&decision));
        };
        assert!(entry.full_name.as_str() == upper);
        assert_eq!(entry.flags, FLAGS);
        assert_eq!(steps, ALL);
        let qualified = (Qualification::Qualified, then_exit(&ALL));
        assert_eq!(scene.qualify(), qualified);
    }

    #[test]
    fn only_a_missing_thread_token_at_the_end_keeps_a_qualification() {
        let mut other_user = Scene::new(Package::named(X64));
        other_user.target_user = Some(sid(&[21, 1, 2, 3, 1002]));
        for (mut scene, expected, steps) in [
            (Scene::new(Package::named(X64)), Qualification::Qualified, 7),
            (Scene::new(Package::none()), Qualification::Skip, 7),
            (other_user, Qualification::Skip, 5),
        ] {
            let steps = then_exit(&ALL[..steps]);
            assert_eq!(scene.qualify(), (expected, steps.clone()));
            for exit in [
                Ok(()),
                Err(ERROR_ACCESS_DENIED),
                Err(ERROR_CANT_OPEN_ANONYMOUS),
                Err(ERROR_INVALID_HANDLE),
            ] {
                scene.exit = exit;
                assert_eq!(scene.qualify(), (Qualification::Stop, steps.clone()));
            }
        }
    }

    #[test]
    fn a_missing_pass_is_withheld_before_any_step() {
        for package in [Package::none(), Package::named(X64)] {
            let (decision, steps) = Scene::new(package).run(None);
            assert_eq!(kind(&decision), "withheld");
            assert!(steps.is_empty());
        }
    }

    #[test]
    fn an_unusable_pass_only_allows_no_package() {
        for index in [
            index(Pass::Interrupted, &[X64]),
            index(Pass::Finished, &[X64, "unusable"]),
        ] {
            for (package, expected, detailed) in [
                (Package::none(), "no package", "no package"),
                (Package::named(X64), "withheld", "incomplete"),
            ] {
                let (detail, steps) = Scene::new(package).detail(Some(&index));
                assert_eq!(steps, ALL);
                assert_eq!(detail_kind(&detail), detailed);
                assert_eq!(kind(&detail.into()), expected);
            }
        }
    }

    #[test]
    fn unlisted_and_repeated_names_are_withheld_and_told_apart_only_in_detail() {
        let upper = X64.to_ascii_uppercase();
        for (names, expected) in [
            (&[][..], "not listed"),
            (&[X86, NEWER], "not listed"),
            (&[X64, &upper], "ambiguous"),
        ] {
            let index = index(Pass::Finished, names);
            let (detail, steps) = Scene::new(Package::named(X64)).detail(Some(&index));
            assert_eq!(steps, ALL);
            assert_eq!(detail_kind(&detail), expected);
            assert_eq!(kind(&detail.into()), "withheld");
        }
    }

    #[test]
    fn only_a_missing_thread_token_lets_a_check_continue() {
        let mut scene = Scene::new(Package::none());
        for thread in [
            Ok(()),
            Err(ERROR_ACCESS_DENIED),
            Err(ERROR_CANT_OPEN_ANONYMOUS),
            Err(ERROR_INVALID_HANDLE),
        ] {
            scene.thread = thread;
            scene.withheld_after(1);
        }
    }

    #[test]
    fn unreadable_tokens_stop_a_check_before_any_package_read() {
        let base = Scene::new(Package::none());
        // Only the thread probe may treat a missing token as an answer.
        for status in [ERROR_ACCESS_DENIED, ERROR_NO_TOKEN] {
            let mut scene = base.clone();
            scene.caller = Err(status);
            scene.withheld_after(2);
            let mut scene = base.clone();
            scene.target = Err(status);
            scene.withheld_after(3);
        }
        let mut scene = base.clone();
        scene.caller_user = None;
        scene.withheld_after(4);
        let mut scene = base;
        scene.target_user = None;
        scene.withheld_after(5);
    }

    #[test]
    fn different_or_invalid_users_stop_a_check_before_any_package_read() {
        let mut revision = sid(&[21, 1, 2, 3, 1001]);
        revision[0] = u32::from_ne_bytes([2, 5, 0, 0]);
        // An invalid caller stops the check before the target's user is read.
        for (other, as_caller) in [
            (sid(&[21, 1, 2, 3, 1002]), 5),
            (sid(&[21, 1, 2, 3]), 5),
            (sid(&[]), 4),
            (revision, 4),
        ] {
            let mut scene = Scene::new(Package::none());
            scene.target_user = Some(other);
            scene.withheld_after(5);
            std::mem::swap(&mut scene.caller_user, &mut scene.target_user);
            scene.withheld_after(as_caller);
        }
    }

    #[test]
    fn a_failed_token_package_read_prevents_the_process_read() {
        for package in [
            Package::failed(ERROR_ACCESS_DENIED),
            Package::named(""),
            Package::named("Contoso.Example_8wekyb3d8bbwe"),
            // A count past the buffer.
            Package(ERROR_SUCCESS, 129, Vec::new()),
        ] {
            let mut scene = Scene::new(Package::none());
            scene.token_package = package.clone();
            scene.withheld_after(6);
            // The same answer from the process is withheld after both reads.
            for token_package in [Package::none(), Package::named(X64)] {
                let mut scene = Scene::new(token_package);
                scene.process_package = package.clone();
                scene.withheld_after(7);
            }
        }
    }

    #[test]
    fn disagreeing_package_reads_are_withheld() {
        // Every name is listed once, so only the disagreement withholds.
        let index = index(Pass::Finished, &[X64, X86, NEWER]);
        for (token, process) in [
            (Package::named(X64), Package::named(NEWER)),
            (Package::named(X64), Package::named(X86)),
            (Package::named(X64), Package::none()),
            (Package::none(), Package::named(X64)),
        ] {
            let mut scene = Scene::new(token);
            scene.process_package = process;
            let (detail, steps) = scene.detail(Some(&index));
            assert_eq!(steps, ALL);
            assert_eq!(detail_kind(&detail), "withheld");
            assert_eq!(kind(&detail.into()), "withheld");
            assert_eq!(scene.qualify(), (Qualification::Skip, then_exit(&ALL)));
        }
    }

    #[test]
    fn each_check_stands_alone() {
        let listed = index(Pass::Finished, &[X64]);
        let replaced = index(Pass::Finished, &[NEWER]);
        let same = Scene::new(Package::named(X64));
        let newer = Scene::new(Package::named(NEWER));
        let unpackaged = Scene::new(Package::none());
        let mut other_user = same.clone();
        other_user.target_user = Some(sid(&[21, 1, 2, 3, 1002]));
        let mut impersonating = same.clone();
        impersonating.thread = Ok(());
        let mut impersonating_late = same.clone();
        impersonating_late.exit = Ok(());
        for _ in 0..2 {
            for (scene, index, expected) in [
                (&same, Some(&listed), "eligible"),
                (&other_user, Some(&listed), "withheld"),
                (&same, Some(&replaced), "withheld"),
                (&newer, Some(&replaced), "eligible"),
                (&newer, Some(&listed), "withheld"),
                (&unpackaged, Some(&listed), "no package"),
                (&same, None, "withheld"),
            ] {
                assert_eq!(kind(&scene.run(index).0), expected);
            }
            for (scene, expected) in [
                (&same, Qualification::Qualified),
                (&other_user, Qualification::Skip),
                (&newer, Qualification::Qualified),
                (&impersonating, Qualification::Stop),
                (&unpackaged, Qualification::Skip),
                (&impersonating_late, Qualification::Stop),
            ] {
                assert_eq!(scene.qualify().0, expected);
            }
        }
    }

    #[test]
    fn an_opened_token_needs_a_usable_handle() {
        for handle in [HANDLE::default(), INVALID_HANDLE_VALUE] {
            // SAFETY: neither value is an open handle.
            let result = unsafe {
                open(|token| {
                    *token = handle;
                    Ok(())
                })
            };
            // In particular not ERROR_NO_TOKEN, which would let a check go on.
            assert!(result.is_err_and(|error| error.code() == E_HANDLE));
        }
        // SAFETY: the query never succeeds.
        let result = unsafe { open(|_| Err(ERROR_NO_TOKEN.to_hresult().into())) };
        assert!(result.is_err_and(|error| error.code() == ERROR_NO_TOKEN.to_hresult()));
    }

    #[test]
    fn users_are_equal_only_with_the_same_whole_sid() {
        // Generated SIDs at the given offsets of two separate buffers.
        let same = |a: (usize, &[u32]), b: (usize, &[u32])| {
            same_user(&a, &b, |(offset, sid), user| Some(fill(user, *offset, sid)))
        };
        let user = sid(&[21, 1, 2, 3, 1001]);
        assert_eq!(same((0, &user), (0, &user)), Some(true));
        assert_eq!(same((0, &user), (3, &user)), Some(true));
        let other = sid(&[21, 1, 2, 3, 1002]);
        assert_eq!(same((0, &user), (0, &other)), Some(false));

        let mut subauthorities: Vec<u32> = (1..=15).collect();
        let longest = sid(&subauthorities);
        subauthorities[14] += 1;
        assert_eq!(same((0, &longest), (0, &longest)), Some(true));
        let other = sid(&subauthorities);
        assert_eq!(same((0, &longest), (0, &other)), Some(false));
    }

    #[test]
    fn a_sid_must_lie_whole_within_the_reported_size() {
        let expected = sid(&[21, 1, 2, 3, 1001]);
        let mut user = User::new();
        for offset in [0, 1, 10] {
            let bytes = fill(&mut user, offset, &expected);
            assert_eq!(user.sid(bytes), Some(&expected[..]));
            // The capacity is allowed, one byte more is not.
            assert_eq!(user.sid(CAPACITY as u32), Some(&expected[..]));
            for bad in [0, 15, 16, 23, bytes - 1, CAPACITY as u32 + 1, u32::MAX] {
                assert_eq!(user.sid(bad), None, "{bad} bytes");
            }
        }

        // Addresses are only numbers here and are never followed.
        let bytes = fill(&mut user, 0, &expected);
        let start = user.sid.as_ptr().addr();
        for bad in [
            0,
            // The header itself, then its last four bytes.
            start - HEADER,
            start - 4,
            start + 1,
            start + 2,
            // Too near the end for eight bytes, at the end and beyond it.
            start + 4 * (expected.len() - 1),
            start + 4 * expected.len(),
            start + 4 * SID_UNITS,
            start + 4 * SID_UNITS + 4,
            usize::MAX - 3,
            usize::MAX,
        ] {
            user.header.User.Sid = PSID(std::ptr::without_provenance_mut(bad));
            assert_eq!(user.sid(bytes), None);
        }
    }

    #[test]
    fn unsupported_sid_headers_are_refused() {
        let mut user = User::new();
        fill(&mut user, 0, &sid(&[7; 15]));
        for (revision, count, expected) in [
            (1, 1, Some(3)),
            (1, 15, Some(17)),
            (1, 0, None),
            (1, 16, None),
            (1, u8::MAX, None),
            (0, 1, None),
            (2, 1, None),
        ] {
            user.sid[0] = u32::from_ne_bytes([revision, count, 0, 0]);
            assert_eq!(user.sid(CAPACITY as u32).map(<[u32]>::len), expected);
        }
    }

    /// Depends on how the test process was started, so it is opt-in.
    #[test]
    #[ignore = "reads this process's own account and package identity, unelevated and unpackaged only"]
    fn own_unpackaged_process_has_no_package() {
        require_unelevated();
        let empty = index(Pass::Finished, &[]);
        let pid = std::process::id();
        // SAFETY: the new handle is owned here and outlives the check.
        let decision = unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
                .expect("this process opens");
            let process = Owned::new(process);
            kind(&check(*process, Some(&empty)))
        };
        assert_eq!(decision, "no package");
    }
}

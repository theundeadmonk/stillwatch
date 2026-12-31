mod candidates;
mod cell;
/// Ties a delayed check to the one startup row it is about, test-only.
#[cfg(test)]
mod delivery;
mod failures;
mod inspect;
/// Hands inspection outcomes to another thread within a bound, also test-only.
#[cfg(test)]
mod inspection_worker;
mod lifecycle;
mod loss;
mod native;
/// Holds an existing lock file for the inventory's owner, alone or with the data
/// folder's parent, or another for the monitor, once its folder and the file pass
/// their checks. Also test-only.
#[cfg(test)]
mod owner_lock;
/// Limits how long one supplied list may answer matches, also test-only.
#[cfg(test)]
mod package_freshness;
/// A package identity reader kept test-only until a consumer is approved.
#[cfg(test)]
mod package_identity;
/// Matches those identities against a supplied list, also test-only.
#[cfg(test)]
mod package_match;
/// Decides when to refresh such a list, also test-only.
#[cfg(test)]
mod package_schedule;
/// Checks a process's account before such a match, also test-only.
#[cfg(test)]
mod package_scope;
mod packages;
mod pe;
mod permissions;
mod processes;
/// Decides whether to read a trace an earlier monitor left, also test-only.
#[cfg(test)]
mod reconnect;
mod registry;
mod software;
mod tree;
/// Checks the owner and rules of a data folder, its parent, a data file, the
/// owner or monitor lock or the locks' own folder, and holds such a data folder and
/// its parent, alone or with the owner lock in one location. Can also create such a
/// location, empty, and record it in the registry for later process starts, create
/// its one empty file, send that file's ID from the service to the installer, add the
/// file, closed, to the record, check that an active one's location holds just that
/// file, retire the record, check the same for a retired one and then remove the file,
/// or tell whether it holds that file or nothing. Can also take the monitor lock that an
/// active record names, or, apart from both locks, the guard that lets one monitor at a
/// time observe. Also test-only.
#[cfg(test)]
mod writer_directory;
/// Checks this process's token against one service profile, also test-only.
#[cfg(test)]
mod writer_token;

use failures::Failures;
use inspect::{
    Change, Failure, FileFacts, Found, Inspector, Launch, Mode, Reason, Scope, Sighting,
};
use lifecycle::{Cleanup, EXTERNAL_STOP, INVALID, Lifecycle};
use pe::{FixedVersions, VersionEvidence};
use permissions::{Permissions, Replacement};
use registry::Format;
use std::{
    borrow::Cow,
    cell::RefCell,
    ffi::OsString,
    io::{self, Write},
    time::Instant,
};
use windows::{
    Win32::{
        Foundation::{E_ACCESSDENIED, ERROR_ALREADY_EXISTS, WIN32_ERROR},
        System::{Console::*, Diagnostics::Etw::*},
    },
    core::{BOOL, Error, GUID, PCWSTR, PWSTR, Result, w},
};

// Microsoft-Windows-Kernel-Process, WINEVENT_KEYWORD_PROCESS.
const PROVIDER: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const PROCESS: u64 = 0x10;

/// Shared by the main thread, the console control handler and the callback.
static LIFECYCLE: Lifecycle<Etw> = Lifecycle::new(Etw);

/// What the one session lost, recorded when it is stopped.
static LOSSES: loss::Totals = loss::Totals::new();

const USAGE: &str = "Stillwatch: unsupported arguments.\n\
                     Usage: stillwatch.exe [--paths-only | --file-permissions | --permissions | \
                     --registered | --registered-details | --watch-registered-details | \
                     --packages | \
                     --candidates \"C:\\folder\" | \
                     --candidate-tree \"C:\\folder\" ...]\n  \
                     Without arguments, report new or changed executables that start and \
                     changes to desktop app registrations and app packages.\n  \
                     --paths-only        Report executable paths without opening the files.\n  \
                     --file-permissions  Also look for broad write grants on each executable.\n  \
                     --permissions       Also look for broad write and replacement grants.\n  \
                     --registered        List desktop app registrations once, then exit.\n  \
                     --registered-details\n                      \
                     As --registered, with the recorded version values and their types.\n  \
                     --watch-registered-details\n                      \
                     Print those version values, then again when they change, until \
                     stopped with Ctrl+C.\n  \
                     --packages          List this account's app packages once, then exit.\n  \
                     --candidates \"C:\\folder\"\n                      \
                     List names ending in .exe directly in one local NTFS folder once, without \
                     opening them, then exit. Opening and listing the folder can still reach a \
                     storage provider or remote storage. Give the folder without a final \
                     backslash.\n  \
                     --candidate-tree \"C:\\folder\" [\"D:\\folder\" ...]\n                      \
                     As --candidates, also in the folders below it, by root number and \
                     relative path, then exit. Give 1 to 16 folders, each quoted separately \
                     without a final backslash; they are listed in argument order with shared \
                     limits. Subfolders are opened and listed too, which can reach more storage \
                     providers or remote storage.\n";

const PATHS_ONLY_NOTICE: &str = "Stillwatch: paths-only mode. Executable files are not opened, \
                                 so file inspection and change detection are off.\n";

const FILE_PERMISSIONS_NOTICE: &str = "Stillwatch: file-permissions mode. Each inspected \
    executable is opened as in full mode, also asking to read its permissions, which may be \
    audited. Its own permission rules are checked only for write or append grants to Everyone, \
    Authenticated Users or BUILTIN\\Users, when it is inspected; permission changes alone may \
    not be noticed. The result is not effective access or a malware verdict, its folder is not \
    checked, and the file can change after it is read.\n";

const PERMISSIONS_NOTICE: &str = "Stillwatch: permissions mode. Executables are checked as in \
    file-permissions mode. In addition, on every check, unchanged repeats included, the folder \
    each executable is opened through is opened for synchronous I/O and asking to read its \
    permissions, which may be audited, slow checks or delay other programs. When a file is \
    inspected, that folder's rules are checked for add-file and delete-child grants and the \
    file's for delete grants to Everyone, Authenticated Users or BUILTIN\\Users. A replacement \
    warning needs the same group allowed to add a file and to delete the file by either route. \
    Other folders, owners, attributes, locks and policy are not checked. The result is not \
    effective access or a malware verdict, permission changes alone may not be noticed, and \
    the folder and file can change after they are read.\n";

thread_local! {
    // The startup snapshot and ProcessTrace both run on the thread that calls
    // ProcessTrace, so no locking is needed. Main installs the one inspector
    // of the chosen mode on this thread before listening starts.
    static INSPECTOR: RefCell<Option<Inspector>> = const { RefCell::new(None) };
    // Failed checks reported on the same thread, summarized when watch returns.
    static FAILURES: RefCell<Failures> = RefCell::default();
}

// ETW writes the session name into the space following its properties.
#[repr(C)]
struct SessionBuffer {
    props: EVENT_TRACE_PROPERTIES,
    name: [u16; 64],
}

impl SessionBuffer {
    fn new() -> Self {
        let mut buffer = Self {
            props: Default::default(),
            name: [0; 64],
        };
        buffer.props.Wnode.BufferSize = size_of::<Self>() as u32;
        buffer.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        buffer.props.LoggerNameOffset = std::mem::offset_of!(Self, name) as u32;
        buffer
    }

    fn props(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        (&raw mut *self).cast()
    }
}

struct Etw;

impl Cleanup for Etw {
    fn close(&self, consumer: u64) -> WIN32_ERROR {
        // Closing a consumer handle this process opened unblocks ProcessTrace.
        unsafe { CloseTrace(PROCESSTRACE_HANDLE { Value: consumer }) }
    }

    fn stop(&self, session: u64) -> WIN32_ERROR {
        // Stops this process's own session by handle, never by name, with
        // dedicated properties that ETW may fill in.
        let mut buffer = SessionBuffer::new();
        let session = CONTROLTRACE_HANDLE { Value: session };
        let status = unsafe {
            ControlTraceW(
                session,
                PCWSTR::null(),
                buffer.props(),
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        LOSSES.record(status, &buffer.props);
        status
    }
}

/// Handles Ctrl+C, Ctrl+Break and closing the console window. Never writes
/// output or panics.
extern "system" fn interrupt(signal: u32) -> BOOL {
    if matches!(signal, CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT) {
        LIFECYCLE.shutdown();
        return true.into();
    }
    false.into()
}

fn property(event: &EVENT_RECORD, name: PCWSTR, buffer: &mut [u8]) -> bool {
    let field = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        ..Default::default()
    };
    // The event is live throughout the callback and names are static UTF-16 strings.
    unsafe { TdhGetProperty(event, None, &[field], buffer) == 0 }
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // Events buffered before a shutdown request are dropped unread.
    if LIFECYCLE.cancelled() {
        return;
    }
    // ETW owns the record and its payload for the duration of this callback.
    let event = unsafe { &*record };
    if loss::is_notice(&event.EventHeader) {
        loss::warn();
        return;
    }
    if event.EventHeader.ProviderId != PROVIDER || event.EventHeader.EventDescriptor.Id != 1 {
        return;
    }
    let mut pid = [0; 4];
    if !property(event, w!("ProcessID"), &mut pid) {
        return;
    }
    let mut image = [0u16; 1024];
    // A u16 array is contiguous and every bit pattern is a valid u16.
    let bytes =
        unsafe { std::slice::from_raw_parts_mut(image.as_mut_ptr().cast(), size_of_val(&image)) };
    if !property(event, w!("ImageName"), bytes) {
        return;
    }
    let pid = u32::from_le_bytes(pid);
    match image_name(&image) {
        Some(native) => report(Route::Live, pid, &native),
        None => warn(pid, "", Reason::UnsafePath),
    }
}

/// Decodes an image name up to its first terminator. `None` if the buffer
/// holds no terminator or the name is not valid UTF-16, as a repaired name
/// could name a different file.
fn image_name(buffer: &[u16]) -> Option<String> {
    let end = buffer.iter().position(|&c| c == 0)?;
    String::from_utf16(&buffer[..end]).ok()
}

/// What led to a report: the startup process list or a process start event.
/// It does not say when the process started, as events buffered while the list
/// is reported are delivered after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    Startup,
    Live,
}

/// An executable inspected in full mode, borrowed from the report under way. It
/// is new or changed, or its observer asked for it again. Text is untrusted and
/// not made safe to print. The names and versions are only what the file claims.
#[derive(Debug, PartialEq, Eq)]
struct Inspected<'a> {
    route: Route,
    /// The resolved drive path the file was opened by, in the letter case it
    /// was reported in. Not a canonical path.
    path: &'a str,
    facts: &'a FileFacts,
    arch: Option<&'a str>,
    /// The version details could not be read completely, so both names, both
    /// versions and `fixed` are `None`. If false, one that is `None` is missing
    /// from the file or, if a text, blank.
    incomplete: bool,
    product: Option<&'a str>,
    company: Option<&'a str>,
    file_version: Option<&'a str>,
    product_version: Option<&'a str>,
    /// The numeric versions, whatever the two texts say. They never stand in for
    /// a text that is `None`.
    fixed: Option<FixedVersions>,
}

/// How a full-mode inspection went, borrowed like `Inspected`.
#[derive(Debug, PartialEq, Eq)]
enum Outcome<'a> {
    Inspected(Inspected<'a>),
    /// It was tried and failed, so nothing is known but where, in the same form
    /// as for a file inspected, and the one reason that its warning gives.
    Failed {
        route: Route,
        path: &'a str,
        reason: Reason,
    },
}

/// What takes the outcomes of a session's full-mode inspections.
///
/// It runs on the reporting thread, inside the ETW callback for live events. It
/// must not panic, as that would cross the native callback, and must not block,
/// do I/O or log what it is given. It cannot keep the borrowed views, only copy
/// from them, and must not report or look up anything itself.
trait Observer {
    /// Whether to inspect again the unchanged file seen now by `route` at `path`.
    /// `missed` if there was no room for this version, by any route or case.
    fn retry(&self, route: Route, path: &str, missed: bool) -> bool;

    /// Takes one outcome. Returns whether there was no room for it.
    ///
    /// `evidence` is what the version texts of a file inspected were made from.
    /// Its texts can be longer than those, but all of them come from one version
    /// block of at most 65,535 bytes. There is none for a failed or incomplete
    /// inspection, or a file without a version resource.
    fn observe(&mut self, outcome: Outcome<'_>, evidence: Option<&VersionEvidence>) -> bool;
}

/// Takes nothing, so that nothing is ever missed or read again.
struct Unobserved;

impl Observer for Unobserved {
    fn retry(&self, _: Route, _: &str, _: bool) -> bool {
        false
    }
    fn observe(&mut self, _: Outcome<'_>, _: Option<&VersionEvidence>) -> bool {
        false
    }
}

/// Prints a process if its executable is new or changed, or in paths-only
/// mode if its path is new, or a sampled warning to stderr if it could not be
/// checked. A printed process whose version details are incomplete is
/// followed by a sampled diagnostic. Stops listening if stdout is closed.
fn report(route: Route, pid: u32, native: &str) {
    let out = &mut io::stdout();
    deliver_observed(&LIFECYCLE, out, route, pid, native, &mut Unobserved);
}

/// Reports through this thread's inspector to `out`, cancelling `lifecycle`
/// if `out` fails. Without an installed inspector nothing is looked up or
/// written, and listening is cancelled: there is no fallback mode.
///
/// Returns whether `out` accepted a whole launch row, even if shutdown was
/// requested meanwhile. Nothing is flushed, and a paths-only row never counts.
///
/// In full mode, `observer` is offered each new or changed file inspected, once
/// and before its row is formatted or written, unless shutdown was requested
/// during the lookup. A failed write or later shutdown does not take the offer
/// back, so an offer does not mean the row was written. Each failed inspection
/// is offered in the same way, before its warning. A name or drive mapping that
/// was refused is not, as nothing was inspected.
///
/// If `observer` had no room for a file inspected, the inspector remembers that
/// if it tracks the file. An unchanged file that `observer` asks for is inspected
/// again and only offered, with this route and spelling: it was reported before,
/// so nothing is written or warned about, and the result is false. Otherwise it
/// stays a silent repeat, as it does if it is found unchanged but then cannot be
/// inspected. A failure to find that out is offered and warned about as usual.
fn deliver_observed<C: Cleanup>(
    lifecycle: &Lifecycle<C>,
    out: &mut impl Write,
    route: Route,
    pid: u32,
    native: &str,
    observer: &mut impl Observer,
) -> bool {
    let retry = |path: &str, missed| observer.retry(route, path, missed);
    let found = INSPECTOR.with_borrow_mut(|slot| {
        slot.as_mut()
            .map(|inspector| inspector.lookup_with_facts(native, retry))
    });
    let Some(found) = found else {
        lifecycle.cancel();
        return false;
    };
    // Inspection can be slow, so check again before printing.
    if lifecycle.cancelled() {
        return false;
    }
    let found = match found {
        Ok(Some(found)) => found,
        Ok(None) => return false,
        Err(Failure {
            path,
            reason,
            attempted,
        }) => {
            if attempted {
                // Whether there was room is up to the observer to remember, as
                // no version was read that the inspector could note as missed.
                let failed = Outcome::Failed {
                    route,
                    path: &path,
                    reason,
                };
                observer.observe(failed, None);
            }
            warn(pid, &path, reason);
            return false;
        }
    };
    let (inspected, again) = match &found {
        Found::Report {
            sighting: Sighting::Launch(launch),
            facts: Some(facts),
        } => (
            Some((&launch.path, &launch.metadata, launch.incomplete, facts)),
            false,
        ),
        Found::Report { .. } => (None, false),
        Found::Retry {
            path,
            metadata,
            incomplete,
            facts,
        } => (Some((path, metadata, *incomplete, facts)), true),
    };
    if let Some((path, metadata, incomplete, facts)) = inspected {
        let outcome = Outcome::Inspected(Inspected {
            route,
            path,
            facts,
            arch: metadata.arch.as_deref(),
            incomplete,
            product: metadata.product.as_deref(),
            company: metadata.company.as_deref(),
            file_version: metadata.file_version.as_deref(),
            product_version: metadata.product_version.as_deref(),
            fixed: metadata.fixed,
        });
        let missed = observer.observe(outcome, metadata.evidence.as_deref());
        // A version reported for the first time starts out not missed.
        if missed || again {
            INSPECTOR.with_borrow_mut(|slot| {
                if let Some(inspector) = slot {
                    inspector.set_missed(path, missed);
                }
            });
        }
    }
    let Found::Report { sighting, .. } = found else {
        return false;
    };
    // Never panic across the native callback if stdout is closed.
    if writeln!(out, "{}", row(pid, &sighting)).is_err() {
        lifecycle.cancel();
        return false;
    }
    let Sighting::Launch(launch) = &sighting else {
        return false;
    };
    if launch.incomplete && !lifecycle.cancelled() {
        warn(pid, &launch.path, Reason::Incomplete);
    }
    true
}

/// One tab-separated output line of nine fields, ten in file-permissions
/// mode or eleven in permissions mode, without a line break.
fn row(pid: u32, sighting: &Sighting) -> String {
    let launch: &Launch = match sighting {
        Sighting::Launch(launch) => launch,
        Sighting::Path { path, cached } => {
            let name = path.rsplit('\\').next().unwrap_or_default();
            let uncached = if *cached { "" } else { " uncached" };
            return format!(
                "{pid}\t{}\t{}\t-\t-\t-\t-\t-\tpath only{uncached}",
                shown(name),
                shown(path)
            );
        }
    };
    let Launch {
        path,
        metadata,
        change,
        permissions,
        replacement,
        ..
    } = launch;
    let name = path.rsplit('\\').next().unwrap_or_default();
    // Metadata text is already cleaned and never empty.
    fn optional(value: Option<&str>) -> &str {
        value.unwrap_or("-")
    }
    let change = match change {
        Change::New => "new".to_owned(),
        Change::Uncached => "uncached".to_owned(),
        Change::Changed {
            old: None,
            new: None,
        } => "changed".to_owned(),
        Change::Changed { old, new } => {
            let [old, new] = [old, new].map(|version| optional(version.as_deref()));
            format!("changed {old} -> {new}")
        }
    };
    // A file-permissions or permissions row also hides line separators and
    // bidirectional controls in every untrusted field; other rows borrow
    // them unchanged.
    let hide = permissions.is_some();
    let path_text =
        |value: &str| value.replace(|c: char| if hide { hidden(c) } else { c.is_control() }, " ");
    fn text(value: &str, hide: bool) -> Cow<'_, str> {
        if hide && value.contains(hidden) {
            Cow::Owned(shown(value))
        } else {
            Cow::Borrowed(value)
        }
    }
    let mut line = format!(
        "{pid}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        path_text(name),
        path_text(path),
        text(optional(metadata.arch.as_deref()), hide),
        text(optional(metadata.product.as_deref()), hide),
        text(optional(metadata.company.as_deref()), hide),
        text(
            optional(metadata.display_product_version().as_deref()),
            hide
        ),
        text(optional(metadata.display_file_version().as_deref()), hide),
        text(&change, hide),
    );
    let labels = [
        permissions.map(Permissions::label),
        replacement.map(Replacement::label),
    ];
    for label in labels.into_iter().flatten() {
        line.push('\t');
        line.push_str(label);
    }
    line
}

/// A path shown in paths-only mode, or a field in a permission mode,
/// with each control character, line or paragraph separator and
/// bidirectional control replaced by a space.
fn shown(text: &str) -> String {
    text.replace(hidden, " ")
}

/// True for a character never shown in a paths-only or permission mode
/// row: a control character, U+2028, U+2029 or a Unicode `Bidi_Control`
/// character.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
                | '\u{2028}'
                | '\u{2029}'
        )
}

/// Counts a failed or incomplete check and prints it if it is due as an
/// example. A closed stderr is ignored and never stops monitoring.
fn warn(pid: u32, path: &str, reason: Reason) {
    let (count, show) = FAILURES.with_borrow_mut(|failures| failures.note(reason, Instant::now()));
    if show {
        let line = failures::example(pid, path, reason, count);
        let _ = io::stderr().write_all(line.as_bytes());
    }
}

/// Starts the session and consumer, reports running processes, then
/// processes events until shutdown and stops the session. Setup stops early
/// once shutdown is requested; cleanup is then left to the caller, as it is
/// after a setup error. Once the consumer is open, `software` is started if
/// `mode` includes it, and also left to the caller to stop.
fn listen(mode: Mode, software: &mut Option<software::Monitor>) -> Result<()> {
    let mut name: Vec<u16> = "Stillwatch\0".encode_utf16().collect();
    let mut log = EVENT_TRACE_LOGFILEW {
        LoggerName: PWSTR(name.as_mut_ptr()),
        ..Default::default()
    };
    log.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.Anonymous2.EventRecordCallback = Some(on_event);
    let started = LIFECYCLE.start(|| {
        let mut buffer = SessionBuffer::new();
        buffer.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        buffer.props.FlushTimer = 1;
        let mut session = CONTROLTRACE_HANDLE::default();
        // The name is null-terminated and the buffer has room for it.
        unsafe { StartTraceW(&mut session, PCWSTR(name.as_ptr()), buffer.props()).ok()? };
        Ok(session.Value)
    })?;
    if !started {
        return Ok(());
    }
    let enabled = LIFECYCLE.enable(|session| {
        // A zero timeout enables the provider asynchronously.
        unsafe {
            EnableTraceEx2(
                CONTROLTRACE_HANDLE { Value: session },
                &PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_INFORMATION as u8,
                PROCESS,
                0,
                0,
                None,
            )
            .ok()
        }
    })?;
    if !enabled {
        return Ok(());
    }
    // Both the name and log remain live until ProcessTrace returns.
    let opened = LIFECYCLE.open(|| match unsafe { OpenTraceW(&mut log) } {
        trace if trace.Value == INVALID => Err(Error::from_thread()),
        trace => Ok(trace.Value),
    })?;
    let Some(trace) = opened else {
        return Ok(());
    };
    let _ = writeln!(
        io::stderr(),
        "Listening for process starts. Press Ctrl+C to stop."
    );
    if watches_software(mode) {
        *software = software::Monitor::start(&LIFECYCLE);
    }
    // The session buffers new events until ProcessTrace delivers them on
    // this thread, so running processes are reported first, and an
    // executable seen by both is reported once by the shared inventory.
    let listing = processes::for_each_running(
        || LIFECYCLE.cancelled(),
        |pid, native| {
            // Shutdown may have been requested while the name was read.
            let live = !LIFECYCLE.cancelled();
            if live {
                report(Route::Startup, pid, native);
            }
            live
        },
    );
    if let Err(error) = listing {
        let _ = writeln!(
            io::stderr(),
            "Stillwatch: could not list running processes: {error}"
        );
    }
    LIFECYCLE
        .finish(|| unsafe { ProcessTrace(&[PROCESSTRACE_HANDLE { Value: trace }], None, None) })
}

/// Only monitoring without a switch also reports software changes.
fn watches_software(mode: Mode) -> bool {
    mode == Mode::Full
}

fn watch(mode: Mode) -> Result<()> {
    // The handler is registered before any session exists to clean up.
    unsafe { SetConsoleCtrlHandler(Some(interrupt), true)? };
    let mut software = None;
    let result = listen(mode, &mut software);
    // Cleans up after an early return. Otherwise nothing is left to do.
    LIFECYCLE.shutdown();
    // Last, so that a thread that is slow to end cannot keep the session.
    if let Some(software) = software {
        software.stop();
    }
    result.and(LIFECYCLE.result())
}

/// What one run of Stillwatch does.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Command {
    /// Monitor process starts in the given mode, and software changes in full mode.
    Watch(Mode),
    /// List desktop app registrations once with the given columns, then exit.
    Registered(Format),
    /// Print the version details of desktop app registrations as they are read, until
    /// stopped.
    WatchRegistered,
    /// List the calling user's app packages once, then exit.
    Packages,
    /// List the candidate executable names in one folder once, then exit.
    Candidates(Scope),
    /// List them in 1 to 16 folders, in order, and the folders below each
    /// once, then exit.
    CandidateTree(Vec<Scope>),
}

/// Reads the command line: no arguments for full monitoring, exactly one
/// of `--paths-only`, `--file-permissions`, `--permissions`, `--registered`,
/// `--registered-details`, `--watch-registered-details` or `--packages`,
/// `--candidates` and one folder, or `--candidate-tree` and 1 to 16 folders,
/// each passing the path checks as text. Anything else, including a repeated
/// switch or a combination, is refused.
fn parse(args: impl IntoIterator<Item = OsString>) -> Option<Command> {
    let mut args = args.into_iter();
    let command = match args.next() {
        None => Command::Watch(Mode::Full),
        Some(arg) if arg == "--paths-only" => Command::Watch(Mode::PathsOnly),
        Some(arg) if arg == "--file-permissions" => Command::Watch(Mode::FilePermissions),
        Some(arg) if arg == "--permissions" => Command::Watch(Mode::Permissions),
        Some(arg) if arg == "--registered" => Command::Registered(Format::Standard),
        Some(arg) if arg == "--registered-details" => Command::Registered(Format::Details),
        Some(arg) if arg == "--watch-registered-details" => Command::WatchRegistered,
        Some(arg) if arg == "--packages" => Command::Packages,
        Some(arg) if arg == "--candidates" => {
            Command::Candidates(Scope::parse(&args.next()?.into_string().ok()?)?)
        }
        Some(arg) if arg == "--candidate-tree" => {
            let mut scopes = Vec::new();
            for arg in args {
                if scopes.len() == tree::ROOTS {
                    return None;
                }
                scopes.push(Scope::parse(&arg.into_string().ok()?)?);
            }
            return (!scopes.is_empty()).then_some(Command::CandidateTree(scopes));
        }
        Some(_) => return None,
    };
    args.next().is_none().then_some(command)
}

/// Installs the session's only inspector on this thread. False if one is
/// already installed, which is left as it is.
fn install(inspector: Inspector) -> bool {
    INSPECTOR.with_borrow_mut(|slot| {
        let empty = slot.is_none();
        if empty {
            *slot = Some(inspector);
        }
        empty
    })
}

fn main() -> std::process::ExitCode {
    // Arguments are checked before the handler is registered or ETW is used.
    let mode = match parse(std::env::args_os().skip(1)) {
        Some(Command::Watch(mode)) => mode,
        // The registration list never starts monitoring.
        Some(Command::Registered(format)) => {
            let code = registry::run(format, &mut io::stdout().lock(), &mut io::stderr());
            return std::process::ExitCode::from(code);
        }
        // Neither does this, which only watches the registrations.
        Some(Command::WatchRegistered) => {
            let code = software::observations::run(&mut io::stdout().lock(), &mut io::stderr());
            return std::process::ExitCode::from(code);
        }
        // The package list never starts monitoring either.
        Some(Command::Packages) => {
            let code = packages::run(&mut io::stdout().lock(), &mut io::stderr());
            return std::process::ExitCode::from(code);
        }
        // Nor does the candidate list.
        Some(Command::Candidates(scope)) => {
            let code = candidates::run(&scope, &mut io::stdout().lock(), &mut io::stderr().lock());
            return std::process::ExitCode::from(code);
        }
        // Nor does the candidate tree.
        Some(Command::CandidateTree(scopes)) => {
            let code = tree::run(&scopes, &mut io::stdout().lock(), &mut io::stderr().lock());
            return std::process::ExitCode::from(code);
        }
        None => {
            let _ = io::stderr().write_all(USAGE.as_bytes());
            return std::process::ExitCode::FAILURE;
        }
    };
    if !install(Inspector::new(mode)) {
        let _ = writeln!(
            io::stderr(),
            "Stillwatch: the inspector was already set up."
        );
        return std::process::ExitCode::FAILURE;
    }
    let notice = match mode {
        Mode::PathsOnly => PATHS_ONLY_NOTICE,
        Mode::FilePermissions => FILE_PERMISSIONS_NOTICE,
        Mode::Permissions => PERMISSIONS_NOTICE,
        Mode::Full => "",
    };
    let _ = io::stderr().write_all(notice.as_bytes());
    let result = watch(mode);
    if let Some(summary) = FAILURES.with_borrow(Failures::summary) {
        let _ = io::stderr().write_all(summary.as_bytes());
    }
    if let Some(summary) = LOSSES.summary() {
        let _ = io::stderr().write_all(summary.as_bytes());
    }
    let Err(error) = result else {
        return std::process::ExitCode::SUCCESS;
    };
    let code = error.code();
    if code == EXTERNAL_STOP {
        eprintln!("Stillwatch: the ETW session was stopped externally.");
    } else {
        eprintln!("Stillwatch: {error}");
    }
    if code == E_ACCESSDENIED {
        eprintln!("ETW access denied. Run Stillwatch from an administrator terminal.");
    } else if code == ERROR_ALREADY_EXISTS.to_hresult() {
        eprintln!(
            "An ETW session named Stillwatch is already running. Another Stillwatch may be \
             active, possibly for another user, or an earlier one may have left it behind. \
             After confirming no Stillwatch is running for any user, remove it with: \
             logman stop Stillwatch -ets"
        );
    }
    std::process::ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{
        candidates::tests::Fixture,
        delivery::{
            Evidence, Limits, Owner, Reads, Refusal,
            worker::{
                Backend, Cleanup as Removal, End, Plan,
                tests::{PATIENCE, bounded, wait},
            },
        },
        inspect::{CHECKS, Metadata},
        inspection_worker::{
            Offer, Worker,
            tests::{bare, gated, next, reap, snapshot},
        },
        lifecycle::tests::{CONSUMER, Fake, SESSION, calls, running},
        pe::{Reading, fixture_with, le32, listed_fixture},
    };
    use std::{
        cell::Cell,
        io::Cursor,
        num::NonZeroU64,
        os::windows::{ffi::OsStringExt, fs::MetadataExt},
        sync::mpsc::{channel, sync_channel},
    };
    use windows::Win32::Foundation::ERROR_SUCCESS;

    /// Cleanup that touches no real ETW session, so tests never cancel the
    /// shared listener.
    struct NoEtw;

    impl Cleanup for NoEtw {
        fn close(&self, _: u64) -> WIN32_ERROR {
            ERROR_SUCCESS
        }
        fn stop(&self, _: u64) -> WIN32_ERROR {
            ERROR_SUCCESS
        }
    }

    /// Runs `test` on a new thread, with an empty inspector slot and no failures.
    fn fresh<T: Send>(test: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| scope.spawn(test).join().unwrap())
    }

    /// Gives each outcome to a closure, and never asks for a file again. Only a
    /// complete inspection may come with evidence.
    struct Taking<F: FnMut(Outcome<'_>) -> bool>(F);

    impl<F: FnMut(Outcome<'_>) -> bool> Observer for Taking<F> {
        fn retry(&self, _: Route, _: &str, _: bool) -> bool {
            false
        }
        fn observe(&mut self, outcome: Outcome<'_>, evidence: Option<&VersionEvidence>) -> bool {
            let complete = matches!(&outcome, Outcome::Inspected(seen) if !seen.incomplete);
            assert!(complete || evidence.is_none());
            self.0(outcome)
        }
    }

    /// `deliver_observed` for tests that need neither the route nor the offer.
    fn deliver<C: Cleanup>(
        lifecycle: &Lifecycle<C>,
        out: &mut impl Write,
        pid: u32,
        native: &str,
    ) -> bool {
        deliver_observed(lifecycle, out, Route::Live, pid, native, &mut Unobserved)
    }

    /// Output that is always closed, with the number of writes attempted.
    struct Closed(u32);

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            self.0 += 1;
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub fn summary() -> Option<String> {
        FAILURES.with_borrow(Failures::summary)
    }

    /// The drive path and NT name of a file that does not exist, on the
    /// volume of this test's executable.
    fn missing() -> (String, String) {
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap().to_owned();
        let mut native = None;
        processes::for_each_running(
            || false,
            |pid, name| {
                let own = pid == std::process::id();
                if own {
                    native = Some(name.to_owned());
                }
                !own
            },
        )
        .unwrap();
        let native = native.unwrap();
        // The NT name ends with the drive path after its letter and colon.
        let (drive, tail) = exe.split_at(2);
        assert!(drive.ends_with(':'), "{exe}");
        let device = native.strip_suffix(tail).expect(&native);
        let rest = format!("\\stillwatch-missing-{}\\a.exe", std::process::id());
        (format!("{drive}{rest}"), format!("{device}{rest}"))
    }

    #[test]
    fn accepts_no_arguments_or_exactly_one_option() {
        let args = |args: &[&str]| parse(args.iter().map(OsString::from));
        assert_eq!(args(&[]), Some(Command::Watch(Mode::Full)));
        assert_eq!(
            args(&["--file-permissions"]),
            Some(Command::Watch(Mode::FilePermissions))
        );
        assert_eq!(
            args(&["--paths-only"]),
            Some(Command::Watch(Mode::PathsOnly))
        );
        assert_eq!(
            args(&["--permissions"]),
            Some(Command::Watch(Mode::Permissions))
        );
        assert_eq!(
            args(&["--registered"]),
            Some(Command::Registered(Format::Standard))
        );
        assert_eq!(
            args(&["--registered-details"]),
            Some(Command::Registered(Format::Details))
        );
        assert_eq!(
            args(&["--watch-registered-details"]),
            Some(Command::WatchRegistered)
        );
        assert_eq!(args(&["--packages"]), Some(Command::Packages));
        // Software changes come with the full monitor only.
        assert!(watches_software(Mode::Full));
        for mode in [Mode::PathsOnly, Mode::FilePermissions, Mode::Permissions] {
            assert!(!watches_software(mode));
        }
        for refused in [
            &["--paths-only", "--paths-only"][..],
            &["--paths-only", "x"],
            &["x", "--paths-only"],
            &["--registered", "--registered"],
            &["--registered", "--paths-only"],
            &["--paths-only", "--registered"],
            &["--registered", "x"],
            &["--registered-details", "--registered-details"],
            &["--registered-details", "--registered"],
            &["--registered", "--registered-details"],
            &["--paths-only", "--registered-details"],
            &["--registered-details", "--packages"],
            &["--registered-details", "x"],
            &["x", "--registered-details"],
            &["--Registered-Details"],
            &["--registered-details="],
            &["--registered-detail"],
            &["--watch-registered-details", "--watch-registered-details"],
            &["--watch-registered-details", "--registered-details"],
            &["--registered-details", "--watch-registered-details"],
            &["--paths-only", "--watch-registered-details"],
            &["--watch-registered-details", "x"],
            &["--watch-registered-details="],
            &["--watch-registered"],
            &["--packages", "--packages"],
            &["--packages", "--registered"],
            &["--registered", "--packages"],
            &["--packages", "--paths-only"],
            &["--paths-only", "--packages"],
            &["--packages", "x"],
            &["x", "--packages"],
            &["--packages", "current-user"],
            &["--Packages"],
            &["--packages="],
            &["--packages "],
            &["--package"],
            &["-packages"],
            &["packages"],
            &["x", "--registered"],
            &["--Registered"],
            &["--registered="],
            &["--registered "],
            &["-registered"],
            &["registered"],
            &["--register"],
            &["--path-only"],
            &["--file-permissions", "--file-permissions"],
            &["--file-permissions", "--paths-only"],
            &["--paths-only", "--file-permissions"],
            &["--file-permissions", "--registered"],
            &["--packages", "--file-permissions"],
            &["--file-permissions", "x"],
            &["x", "--file-permissions"],
            &["--File-Permissions"],
            &["--file-permissions="],
            &["--file-permissions "],
            &["--file-permission"],
            &["--permissions", "--permissions"],
            &["--permissions", "--file-permissions"],
            &["--file-permissions", "--permissions"],
            &["--permissions", "--paths-only"],
            &["--paths-only", "--permissions"],
            &["--permissions", "--registered"],
            &["--packages", "--permissions"],
            &["--permissions", "x"],
            &["x", "--permissions"],
            &["--Permissions"],
            &["--permissions="],
            &["--permissions "],
            &["--permission"],
            &["-permissions"],
            &["permissions"],
            &["-file-permissions"],
            &["file-permissions"],
            &["--PATHS-ONLY"],
            &["--paths-only="],
            &["--paths-only "],
            &["-paths-only"],
            &["paths-only"],
            &[""],
        ] {
            assert_eq!(args(refused), None, "{refused:?}");
        }
        // A name that is not valid Unicode is refused, never repaired.
        let mut units: Vec<u16> = "--paths-only".encode_utf16().collect();
        units.push(0xd800);
        assert_eq!(parse([OsString::from_wide(&units)]), None);
        assert_eq!(parse([OsString::from_wide(&[0xd800])]), None);
        let mut units: Vec<u16> = "--registered".encode_utf16().collect();
        units.push(0xdc00);
        assert_eq!(parse([OsString::from_wide(&units)]), None);
        assert!(USAGE.is_ascii() && !USAGE.contains("--path-only"));
        let mut units: Vec<u16> = "--packages".encode_utf16().collect();
        units.push(0xd800);
        assert_eq!(parse([OsString::from_wide(&units)]), None);
        assert!(USAGE.contains(
            "[--paths-only | --file-permissions | --permissions | --registered | \
             --registered-details | --watch-registered-details | --packages | \
             --candidates \"C:\\folder\" | \
             --candidate-tree \"C:\\folder\" ...]"
        ));
        for notice in [FILE_PERMISSIONS_NOTICE, PERMISSIONS_NOTICE] {
            assert!(notice.is_ascii() && notice.ends_with(".\n"));
        }
    }

    #[test]
    fn candidates_take_exactly_one_checked_folder() {
        let args = |args: &[&str]| parse(args.iter().map(OsString::from));
        let scope = |letter, names: &[&str]| {
            Some(Command::Candidates(Scope {
                letter,
                names: names.iter().map(|&name| name.into()).collect(),
            }))
        };
        assert_eq!(args(&["--candidates", "C:\\Tools"]), scope('C', &["Tools"]));
        assert_eq!(
            args(&["--candidates", "c:\\Tools\\"]),
            scope('C', &["Tools"])
        );
        assert_eq!(
            args(&["--candidates", "z:\\A b\\.hidden\\\u{e9}"]),
            scope('Z', &["A b", ".hidden", "\u{e9}"])
        );
        let deepest = vec!["d"; 64].join("\\");
        assert!(args(&["--candidates", &format!("C:\\{deepest}")]).is_some());
        assert!(args(&["--candidates", &format!("C:\\{deepest}\\d")]).is_none());
        // The limit counts the whole argument, a final backslash included.
        let longest = format!(
            "C:\\{}\\{}",
            vec!["n".repeat(255); 3].join("\\"),
            "n".repeat(253)
        );
        assert_eq!(longest.len(), 1024);
        assert!(args(&["--candidates", &longest]).is_some());
        assert!(args(&["--candidates", &format!("{longest}\\")]).is_none());
        assert!(args(&["--candidates", &format!("{}\\", &longest[..1023])]).is_some());
        assert!(args(&["--candidates", &format!("{longest}x")]).is_none());
        assert!(args(&["--candidates", &format!("C:\\{}", "n".repeat(256))]).is_none());
        for refused in [
            &["--candidates"][..],
            &["--candidates", "C:\\Tools", "C:\\Other"],
            &["--candidates", "C:\\Tools", "--packages"],
            &["--packages", "--candidates", "C:\\Tools"],
            &["--paths-only", "--candidates", "C:\\Tools"],
            &["--candidates", "--candidates", "C:\\Tools"],
            &["--candidates", "--packages"],
            &["--Candidates", "C:\\Tools"],
            &["--candidates=C:\\Tools"],
            &["C:\\Tools"],
            &["--candidates", ""],
            &["--candidates", "C:"],
            &["--candidates", "C:\\"],
            &["--candidates", "C:\\\\"],
            &["--candidates", "C:Tools"],
            &["--candidates", "Tools"],
            &["--candidates", "\\Tools"],
            &["--candidates", "1:\\Tools"],
            &["--candidates", "\u{e9}:\\Tools"],
            &["--candidates", "\\\\server\\share\\Tools"],
            &["--candidates", "\\\\?\\C:\\Tools"],
            &["--candidates", "\\\\.\\C:\\Tools"],
            &["--candidates", "\\??\\C:\\Tools"],
            &["--candidates", "C:/Tools"],
            &["--candidates", "C:\\Tools/bin"],
            &["--candidates", "C:\\Tools\\\\bin"],
            &["--candidates", "C:\\Tools\\\\"],
            &["--candidates", "C:\\Tools\\."],
            &["--candidates", "C:\\Tools\\..\\Windows"],
            &["--candidates", "C:\\Tools."],
            &["--candidates", "C:\\Tools "],
            &["--candidates", " C:\\Tools"],
            &["--candidates", "C:\\Tools:stream"],
            &["--candidates", "C:\\Tools::$INDEX_ALLOCATION"],
            &["--candidates", "C:\\To*ls"],
            &["--candidates", "C:\\To?ls"],
            &["--candidates", "C:\\To<ls"],
            &["--candidates", "C:\\Tools|x"],
            &["--candidates", "C:\\%TEMP%\\x\u{7}"],
            // `"C:\Tools\"` in a command line arrives with a stray quote.
            &["--candidates", "C:\\Tools\""],
            &["--candidates", "\"C:\\Tools\""],
        ] {
            assert_eq!(args(refused), None, "{refused:?}");
        }
        let mut units: Vec<u16> = "C:\\Tools".encode_utf16().collect();
        units.push(0xd800);
        let folder = OsString::from_wide(&units);
        assert_eq!(parse([OsString::from("--candidates"), folder]), None);
        assert!(USAGE.contains("--candidates \"C:\\folder\"\n"));
    }

    #[test]
    fn candidate_tree_takes_1_to_16_checked_folders() {
        let args = |args: &[&str]| parse(args.iter().map(OsString::from));
        let scope = |letter, names: &[&str]| Scope {
            letter,
            names: names.iter().map(|&name| name.into()).collect(),
        };
        let tree =
            |letter, names: &[&str]| Some(Command::CandidateTree(vec![scope(letter, names)]));
        assert_eq!(
            args(&["--candidate-tree", "C:\\Tools"]),
            tree('C', &["Tools"])
        );
        assert_eq!(
            args(&["--candidate-tree", "c:\\Tools\\"]),
            tree('C', &["Tools"])
        );
        // The single-folder command is unchanged and never walks a tree.
        assert!(matches!(
            args(&["--candidates", "C:\\Tools"]),
            Some(Command::Candidates(_))
        ));
        // The same path limits as --candidates.
        let deepest = vec!["d"; 64].join("\\");
        assert!(args(&["--candidate-tree", &format!("C:\\{deepest}")]).is_some());
        assert!(args(&["--candidate-tree", &format!("C:\\{deepest}\\d")]).is_none());
        let longest = format!(
            "C:\\{}\\{}",
            vec!["n".repeat(255); 3].join("\\"),
            "n".repeat(253)
        );
        assert!(args(&["--candidate-tree", &longest]).is_some());
        assert!(args(&["--candidate-tree", &format!("{longest}\\")]).is_none());
        // Several folders, kept in argument order as given: repeats,
        // case variants and nested folders included.
        assert_eq!(
            args(&[
                "--candidate-tree",
                "C:\\Tools",
                "d:\\Portable Apps\\",
                "c:\\tools",
                "C:\\Tools\\bin",
                "C:\\Tools",
            ]),
            Some(Command::CandidateTree(vec![
                scope('C', &["Tools"]),
                scope('D', &["Portable Apps"]),
                scope('C', &["tools"]),
                scope('C', &["Tools", "bin"]),
                scope('C', &["Tools"]),
            ]))
        );
        let many = |n| {
            let mut all = vec!["--candidate-tree".to_string()];
            all.extend((1..=n).map(|i| format!("C:\\R{i}")));
            parse(all.into_iter().map(OsString::from))
        };
        let Some(Command::CandidateTree(sixteen)) = many(16) else {
            panic!("16 folders are accepted");
        };
        assert_eq!(sixteen.len(), 16);
        assert_eq!(sixteen[15], scope('C', &["R16"]));
        assert_eq!(many(17), None);
        // The --candidates command still takes exactly one.
        assert_eq!(args(&["--candidates", "C:\\Tools", "C:\\Other"]), None);
        for refused in [
            &["--candidate-tree"][..],
            // A switch after a folder, or a path split at a space.
            &["--candidate-tree", "C:\\Tools", "--candidates"],
            &[
                "--candidate-tree",
                "C:\\Tools",
                "--candidate-tree",
                "C:\\Other",
            ],
            &["--candidate-tree", "C:\\Tools", "--paths-only"],
            &["--candidate-tree", "C:\\Program", "Files\\Tools"],
            // Any invalid folder refuses them all, the last one included.
            &["--candidate-tree", "C:\\Tools", "C:\\Other", ""],
            &["--candidate-tree", "C:\\Tools", "C:\\Other", "C:\\Tools\""],
            &["--candidate-tree", "C:\\Tools", "C:\\Other", "C:/Other"],
            &["--candidates", "C:\\Tools", "--candidate-tree", "C:\\Tools"],
            &["--candidate-tree", "--candidates", "C:\\Tools"],
            &["--candidates", "--candidate-tree", "C:\\Tools"],
            &["--paths-only", "--candidate-tree", "C:\\Tools"],
            &["--candidate-tree", "C:\\Tools", "--packages"],
            &["--Candidate-Tree", "C:\\Tools"],
            &["--candidate-tree=C:\\Tools"],
            &["--candidates-tree", "C:\\Tools"],
            &["--candidate-tree", ""],
            &["--candidate-tree", "C:\\"],
            &["--candidate-tree", "C:Tools"],
            &["--candidate-tree", "\\\\server\\share\\Tools"],
            &["--candidate-tree", "\\\\?\\C:\\Tools"],
            &["--candidate-tree", "C:/Tools"],
            &["--candidate-tree", "C:\\Tools\\.."],
            &["--candidate-tree", "C:\\Tools:stream"],
            &["--candidate-tree", "C:\\To*ls"],
            &["--candidate-tree", "C:\\Tools\""],
        ] {
            assert_eq!(args(refused), None, "{refused:?}");
        }
        let mut units: Vec<u16> = "C:\\Tools".encode_utf16().collect();
        units.push(0xdc00);
        let folder = OsString::from_wide(&units);
        let tree = OsString::from("--candidate-tree");
        assert_eq!(parse([tree.clone(), folder.clone()]), None);
        let other = OsString::from("C:\\Other");
        assert_eq!(parse([tree, other, folder]), None);
        assert!(USAGE.contains("--candidate-tree \"C:\\folder\" [\"D:\\folder\" ...]\n"));
    }

    #[test]
    fn installs_one_inspector_and_never_replaces_it() {
        fresh(|| {
            assert!(install(Inspector::new(Mode::PathsOnly)));
            assert!(!install(Inspector::new(Mode::Full)));
            // The first inspector stays in place.
            let lifecycle = Lifecycle::new(NoEtw);
            let (path, native) = missing();
            let mut out = Vec::new();
            assert!(!deliver(&lifecycle, &mut out, 1, &native));
            let expected = format!("1\ta.exe\t{path}\t-\t-\t-\t-\t-\tpath only\n");
            assert_eq!(String::from_utf8(out).unwrap(), expected);
            assert!(!lifecycle.cancelled());
        });
    }

    #[test]
    fn reporting_without_an_inspector_cancels_without_looking_up() {
        fresh(|| {
            let lifecycle = Lifecycle::new(NoEtw);
            let checks = CHECKS.get();
            let mut out = Vec::new();
            for native in [missing().1, "C:\\a.exe:stream".into(), String::new()] {
                assert!(!unoffered(&lifecycle, &mut out, &native));
                assert!(lifecycle.cancelled());
            }
            assert!(out.is_empty());
            assert_eq!(summary(), None);
            assert_eq!(CHECKS.get(), checks);
            INSPECTOR.with_borrow(|slot| assert!(slot.is_none()));
        });
        // The shared listener is untouched.
        assert!(!LIFECYCLE.cancelled());
    }

    #[test]
    fn paths_only_reports_startup_and_live_sightings_once() {
        fresh(|| {
            assert!(install(Inspector::new(Mode::PathsOnly)));
            let lifecycle = Lifecycle::new(NoEtw);
            let checks = CHECKS.get();
            let own = std::process::id();
            let exe = std::env::current_exe().unwrap();
            let mut out = Vec::new();
            let mut own_native = None;
            // Startup: the running process list.
            processes::for_each_running(
                || lifecycle.cancelled(),
                |pid, native| {
                    if pid == own {
                        deliver(&lifecycle, &mut out, pid, native);
                        own_native = Some(native.to_owned());
                    }
                    true
                },
            )
            .unwrap();
            let own_native = own_native.unwrap();
            let line = String::from_utf8(std::mem::take(&mut out)).unwrap();
            let fields: Vec<&str> = line.strip_suffix('\n').unwrap().split('\t').collect();
            assert_eq!(fields.len(), 9);
            assert_eq!(fields[0], own.to_string());
            assert!(fields[2].eq_ignore_ascii_case(exe.to_str().unwrap()));
            assert_eq!(fields[3..], ["-", "-", "-", "-", "-", "path only"]);
            // Live: the same image again is silent; another path is printed.
            deliver(&lifecycle, &mut out, 7, &own_native);
            assert!(out.is_empty());
            let (path, native) = missing();
            deliver(&lifecycle, &mut out, 8, &native);
            deliver(&lifecycle, &mut out, 9, &path.to_uppercase());
            assert_eq!(
                String::from_utf8(std::mem::take(&mut out)).unwrap(),
                format!("8\ta.exe\t{path}\t-\t-\t-\t-\t-\tpath only\n")
            );
            // Refused names are counted as unsafe paths; network names are skipped.
            deliver(&lifecycle, &mut out, 10, "C:\\a.exe:stream");
            deliver(
                &lifecycle,
                &mut out,
                11,
                "\\Device\\Mup\\server\\share\\a.exe",
            );
            assert!(out.is_empty());
            assert_eq!(
                summary().unwrap(),
                "Stillwatch: failed checks this session, counted per attempt and not per \
                 file: Path could not be checked safely = 1.\n"
            );
            assert_eq!(CHECKS.get(), checks);
            assert!(!lifecycle.cancelled());
        });
    }

    #[test]
    fn full_mode_still_inspects_and_reports_changes() {
        fresh(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let lifecycle = Lifecycle::new(NoEtw);
            let checks = CHECKS.get();
            let exe = std::env::current_exe().unwrap();
            let exe = exe.to_str().unwrap();
            let mut out = Vec::new();
            assert!(deliver(&lifecycle, &mut out, 3, exe));
            let line = String::from_utf8(std::mem::take(&mut out)).unwrap();
            let fields: Vec<&str> = line.strip_suffix('\n').unwrap().split('\t').collect();
            assert_eq!(fields.len(), 9);
            assert_ne!(fields[3], "-");
            assert_eq!(fields[8], "new");
            assert!(!deliver(&lifecycle, &mut out, 4, exe));
            assert!(out.is_empty());
            assert_eq!(CHECKS.get(), checks + 2);
            // A missing file is a failed check, not a row.
            assert!(!deliver(&lifecycle, &mut out, 5, &missing().0));
            assert!(out.is_empty());
            assert!(summary().unwrap().contains("File or path not found = 1"));
        });
    }

    #[test]
    fn closed_output_or_shutdown_stops_printing() {
        fresh(|| {
            assert!(install(Inspector::new(Mode::PathsOnly)));
            let (path, native) = missing();
            let lifecycle = Lifecycle::new(NoEtw);
            deliver(&lifecycle, &mut Closed(0), 1, &native);
            assert!(lifecycle.cancelled());
            // Once cancelled, nothing more is printed or warned.
            let mut out = Vec::new();
            deliver(&lifecycle, &mut out, 2, &format!("{path}x"));
            deliver(&lifecycle, &mut out, 3, "C:\\a.exe:stream");
            assert!(out.is_empty());
            assert_eq!(summary(), None);
        });
    }

    /// Output that cancels the lifecycle whenever it accepts something.
    struct Cancelling<'a>(&'a Lifecycle<NoEtw>, Vec<u8>);

    impl Write for Cancelling<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.cancel();
            self.1.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A generated image cut `extra` bytes past its machine field, which shows
    /// its architecture but not its version details.
    fn incomplete(extra: usize) -> Vec<u8> {
        let mut image = listed_fixture();
        // The PE header offset, then a signature and the machine field.
        let header = le32(&image, 0x3c).unwrap() as usize;
        image.truncate(header + 6 + extra);
        image
    }

    #[test]
    fn only_a_whole_launch_row_counts_as_written() {
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        for mode in [Mode::Full, Mode::FilePermissions, Mode::Permissions] {
            // Reports a first launch to `out` with a new inspector.
            fn first<W: Write + Send>(mode: Mode, exe: &str, mut out: W) -> (bool, bool, W) {
                fresh(move || {
                    assert!(install(Inspector::new(mode)));
                    let lifecycle = Lifecycle::new(NoEtw);
                    let written = deliver(&lifecycle, &mut out, 3, exe);
                    (written, lifecycle.cancelled(), out)
                })
            }
            let (written, cancelled, row) = first(mode, exe, Vec::new());
            assert!(written && !cancelled);
            // A row cut short, even by only its line break, does not count.
            for left in [0, 3, row.len() - 1] {
                let out = Cursor::new(vec![0; left].into_boxed_slice());
                let (written, cancelled, short) = first(mode, exe, out);
                assert!(!written && cancelled);
                assert!(short.get_ref()[..] == row[..left], "{mode:?}, {left}");
            }
        }
        // Nothing is offered or written once shutdown was requested.
        fresh(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let lifecycle = Lifecycle::new(NoEtw);
            lifecycle.cancel();
            let checks = CHECKS.get();
            let mut out = Vec::new();
            assert!(!unoffered(&lifecycle, &mut out, exe));
            assert!(out.is_empty());
            assert_eq!(CHECKS.get(), checks + 1);
        });
    }

    #[test]
    fn changed_and_incomplete_rows_count_as_written() {
        fresh(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let lifecycle = Lifecycle::new(NoEtw);
            let folder = Fixture::new("incomplete");
            let file = folder.path("a.exe");
            let path = file.to_str().unwrap();
            for (extra, change) in [(0, "\tnew\n"), (4, "\tchanged\n")] {
                std::fs::write(&file, incomplete(extra)).unwrap();
                let mut out = Vec::new();
                assert!(deliver(&lifecycle, &mut out, 3, path));
                assert!(String::from_utf8(out).unwrap().ends_with(change));
            }
            assert!(!lifecycle.cancelled());
            // Shutdown during the write drops the diagnostic, not the row.
            std::fs::write(&file, incomplete(8)).unwrap();
            let mut out = Cancelling(&lifecycle, Vec::new());
            assert!(deliver(&lifecycle, &mut out, 3, path));
            assert!(out.1.ends_with(b"\tchanged\n"));
            let summary = summary().unwrap();
            assert!(summary.contains("incomplete version checks"), "{summary}");
            assert!(summary.ends_with(" = 2.\n"), "{summary}");
        });
    }

    /// The product, company, file version and product version that
    /// `listed_fixture` claims.
    pub const LISTED: [Option<&str>; 4] = [
        Some("Contoso Tool"),
        Some("Contoso"),
        Some("1.2.3.4 (release)"),
        Some("1.2"),
    ];

    /// The fixed versions that `listed_fixture` claims, which its texts differ
    /// from.
    pub const LISTED_FIXED: FixedVersions = FixedVersions {
        file: [1, 2, 3, 4],
        product: [5, 6, 7, 8],
    };

    /// Reports `path`, a new or changed x64 file with the given completeness,
    /// texts, in the order of `LISTED`, and fixed versions. Returns the facts
    /// offered, which must match the file on disk, and the row.
    fn offered(
        route: Route,
        path: &str,
        incomplete: bool,
        [product, company, file_version, product_version]: [Option<&str>; 4],
        fixed: Option<FixedVersions>,
    ) -> (FileFacts, String) {
        let lifecycle = Lifecycle::new(NoEtw);
        let mut out = Vec::new();
        let mut offer = None;
        let mut observer = Taking(|outcome| {
            let Outcome::Inspected(seen) = outcome else {
                panic!("not inspected");
            };
            let expected = Inspected {
                route,
                path,
                facts: seen.facts,
                arch: Some("x64"),
                incomplete,
                product,
                company,
                file_version,
                product_version,
                fixed,
            };
            assert_eq!(seen, expected);
            offer = Some(*seen.facts);
            false
        });
        let written = deliver_observed(&lifecycle, &mut out, route, 3, path, &mut observer);
        assert!(written && !lifecycle.cancelled());
        let facts = offer.unwrap();
        let disk = std::fs::metadata(path).unwrap();
        assert_eq!(
            (facts.size, facts.created, facts.modified),
            (
                disk.file_size(),
                disk.creation_time(),
                disk.last_write_time()
            )
        );
        (facts, String::from_utf8(out).unwrap())
    }

    /// Reports `native`, which must not be offered.
    fn unoffered(lifecycle: &Lifecycle<NoEtw>, out: &mut Vec<u8>, native: &str) -> bool {
        let mut observer = Taking(|_| panic!("offered"));
        deliver_observed(lifecycle, out, Route::Live, 3, native, &mut observer)
    }

    #[test]
    fn each_new_or_changed_file_is_offered_once_with_its_route() {
        fresh(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let folder = Fixture::new("offered");
            let file = folder.path("a.exe");
            let path = file.to_str().unwrap();
            let checks = CHECKS.get();
            std::fs::write(&file, incomplete(0)).unwrap();
            let (listed, _) = offered(Route::Startup, path, true, [None; 4], None);
            // The same file started again adds nothing.
            let mut out = Vec::new();
            assert!(!unoffered(&Lifecycle::new(NoEtw), &mut out, path));
            assert!(out.is_empty());
            // Rewritten in place, it is the same file with new evidence.
            let image = listed_fixture();
            std::fs::write(&file, &image).unwrap();
            let (started, _) = offered(Route::Live, path, false, LISTED, Some(LISTED_FIXED));
            assert_ne!(started.size, listed.size);
            assert_eq!(started.size, image.len() as u64);
            assert_eq!(started.file, listed.file);
            assert_eq!(CHECKS.get(), checks + 3);
        });
    }

    #[test]
    fn offered_paths_are_exact_and_missing_details_are_not_incomplete() {
        fresh(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let folder = Fixture::new("exact");
            // Mixed case, a line separator and a right-to-left override, all of
            // which names may hold.
            let file = folder.path("TOOL\u{2028}\u{202e}A.Exe");
            std::fs::write(&file, listed_fixture()).unwrap();
            let asked = file.to_str().unwrap();
            let (_, row) = offered(Route::Live, asked, false, LISTED, Some(LISTED_FIXED));
            assert!(row.contains(asked));

            // Without its resource directory, an image has no names or
            // versions to read.
            let mut unversioned = listed_fixture();
            let header = le32(&unversioned, 0x3c).unwrap() as usize;
            unversioned[header + 24 + 128..][..8].fill(0);
            let file = folder.path("none.exe");
            std::fs::write(&file, unversioned).unwrap();
            let path = file.to_str().unwrap();
            offered(Route::Startup, path, false, [None; 4], None);
        });
    }

    #[test]
    fn fixed_versions_are_offered_apart_from_texts_and_printed_without_them() {
        fresh(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let folder = Fixture::new("fixed");
            let file = folder.path("a.exe");
            let path = file.to_str().unwrap();
            // The product and file version texts of each file in turn, then the
            // last three columns of its row. Equal texts print the same.
            for (product, version, printed) in [
                (None, None, "5.6.7.8\t1.2.3.4\tnew"),
                (
                    Some("5.6.7.8"),
                    Some("1.2.3.4"),
                    "5.6.7.8\t1.2.3.4\tchanged 1.2.3.4 -> 1.2.3.4",
                ),
                (
                    None,
                    Some("2 (b)"),
                    "5.6.7.8\t2 (b)\tchanged 1.2.3.4 -> 2 (b)",
                ),
                (Some("9"), None, "9\t1.2.3.4\tchanged 2 (b) -> 1.2.3.4"),
            ] {
                let texts = [("ProductVersion", product), ("FileVersion", version)];
                let texts: Vec<_> = texts
                    .into_iter()
                    .filter_map(|(name, text)| Some((name, text?)))
                    .collect();
                std::fs::write(&file, fixture_with(&texts)).unwrap();
                let claimed = [None, None, version, product];
                let (_, row) = offered(Route::Live, path, false, claimed, Some(LISTED_FIXED));
                assert_eq!(row, format!("3\ta.exe\t{path}\tx64\t-\t-\t{printed}\n"));
            }
            // An incomplete check has no version to print, nor to compare with.
            std::fs::write(&file, incomplete(0)).unwrap();
            let (_, row) = offered(Route::Live, path, true, [None; 4], None);
            assert!(row.ends_with("\t-\t-\tchanged 1.2.3.4 -> -\n"), "{row}");
            std::fs::write(&file, fixture_with(&[])).unwrap();
            let (_, row) = offered(Route::Live, path, false, [None; 4], Some(LISTED_FIXED));
            assert!(row.ends_with("\tchanged - -> 1.2.3.4\n"), "{row}");
        });
    }

    #[test]
    fn only_full_mode_launches_are_offered() {
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        // The other modes still write their row.
        for (mode, launch) in [
            (Mode::PathsOnly, false),
            (Mode::FilePermissions, true),
            (Mode::Permissions, true),
        ] {
            fresh(|| {
                assert!(install(Inspector::new(mode)));
                let mut out = Vec::new();
                let written = unoffered(&Lifecycle::new(NoEtw), &mut out, exe);
                assert_eq!(written, launch, "{mode:?}");
                assert!(out.ends_with(b"\n"), "{mode:?}");
            });
        }
    }

    #[test]
    fn only_a_full_mode_inspection_that_fails_is_offered_as_failed() {
        let (path, native) = missing();
        fresh(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let lifecycle = Lifecycle::new(NoEtw);
            let mut out = Vec::new();
            // Offered at every sighting, by the path the name resolved to, and
            // before the warning.
            for route in [Route::Startup, Route::Live] {
                let mut offers = 0;
                let warned = summary();
                let mut observer = Taking(|outcome| {
                    let expected = Outcome::Failed {
                        route,
                        path: &path,
                        reason: Reason::NotFound,
                    };
                    assert_eq!(outcome, expected);
                    assert_eq!(summary(), warned);
                    offers += 1;
                    true
                });
                let written =
                    deliver_observed(&lifecycle, &mut out, route, 3, &native, &mut observer);
                assert!(!written);
                assert_eq!(offers, 1);
            }
            // A refused name and one on no known volume, which only warn.
            for native in ["C:\\a.exe:stream", "\\Device\\HarddiskVolume999999\\a.exe"] {
                assert!(!unoffered(&lifecycle, &mut out, native));
            }
            assert!(out.is_empty() && !lifecycle.cancelled());
            let warned = summary().unwrap();
            assert!(warned.contains("File or path not found = 2"), "{warned}");
            assert!(warned.contains("checked safely = 2"), "{warned}");
            // Neither is anything once shutdown was requested.
            lifecycle.cancel();
            assert!(!unoffered(&lifecycle, &mut out, &native));
            assert_eq!(summary().unwrap(), warned);
        });
        for mode in [Mode::FilePermissions, Mode::Permissions] {
            fresh(|| {
                assert!(install(Inspector::new(mode)));
                let mut out = Vec::new();
                assert!(!unoffered(&Lifecycle::new(NoEtw), &mut out, &native));
                assert!(out.is_empty());
                assert!(summary().unwrap().contains("not found = 1"), "{mode:?}");
            });
        }
    }

    /// Asks for every unchanged file again and hands each outcome to a worker.
    /// Notes the stored product and file version of each complete inspection.
    struct Evident(Worker, Vec<Option<[Vec<u16>; 2]>>);

    impl Observer for Evident {
        fn retry(&self, _: Route, _: &str, _: bool) -> bool {
            true
        }
        fn observe(&mut self, outcome: Outcome<'_>, evidence: Option<&VersionEvidence>) -> bool {
            self.1.push(evidence.map(|evidence| {
                let [table] = &evidence.tables[..] else {
                    panic!("{evidence:?}");
                };
                [&table.product_version, &table.file_version].map(|reading| match reading {
                    Reading::Text(text) => text.units.clone(),
                    other => panic!("{other:?}"),
                })
            }));
            let missed = self.0.observe(outcome, evidence);
            assert!(!missed && !self.0.lost());
            missed
        }
    }

    #[test]
    fn stored_versions_are_lent_whole_while_the_row_and_worker_stay_bounded() {
        bounded(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let folder = Fixture::new("evidence");
            let file = folder.path("a.exe");
            let path = file.to_str().unwrap();
            let padded = format!("{}1.2.3.4.5", " ".repeat(256));
            let long = "v".repeat(300);
            let shortened = format!("{}...", "v".repeat(253));
            let (worker, gate, sunk) = gated(|| Ok(()));
            drop(gate);
            let mut observer = Evident(worker, Vec::new());
            let mut sight = || {
                let mut out = Vec::new();
                let lifecycle = Lifecycle::new(NoEtw);
                deliver_observed(&lifecycle, &mut out, Route::Live, 3, path, &mut observer);
                let evidence = observer.1.pop().unwrap();
                assert!(observer.1.is_empty());
                (String::from_utf8(out).unwrap(), evidence, next(&sunk))
            };
            let stored = |product: &str, file: &str| {
                Some([product, file].map(|text| text.encode_utf16().collect::<Vec<_>>()))
            };

            let texts = [("ProductVersion", &*padded), ("FileVersion", &*long)];
            std::fs::write(&file, fixture_with(&texts)).unwrap();
            let (row, evidence, taken) = sight();
            assert!(
                row.ends_with(&format!("\t1.2.3.4.5\t{shortened}\tnew\n")),
                "{row}"
            );
            assert_eq!(evidence, stored(&padded, &long));
            // The worker gets only what the row shows.
            let texts =
                format!("file_version: Some({shortened:?}), product_version: Some(\"1.2.3.4.5\")");
            assert!(taken.contains(&texts), "{taken}");
            // An unchanged file that is read again has the same evidence.
            assert_eq!(sight(), (String::new(), stored(&padded, &long), taken));

            // Each later outcome has only its own evidence.
            let texts = [("ProductVersion", "2"), ("FileVersion", "2 ")];
            std::fs::write(&file, fixture_with(&texts)).unwrap();
            let (row, evidence, _) = sight();
            assert!(
                row.ends_with(&format!("\t2\t2\tchanged {shortened} -> 2\n")),
                "{row}"
            );
            assert_eq!(evidence, stored("2", "2 "));
            std::fs::write(&file, incomplete(0)).unwrap();
            let (row, evidence, _) = sight();
            assert!(row.ends_with("\t-\t-\tchanged 2 -> -\n"), "{row}");
            assert_eq!(evidence, None);
            std::fs::remove_file(&file).unwrap();
            let (row, evidence, taken) = sight();
            assert_eq!((row, evidence), (String::new(), None));
            assert!(taken.contains("NotFound"), "{taken}");
        });
    }

    /// Output that fails the test if it is used before the one offer.
    struct AfterOffer<'a, W> {
        offers: &'a Cell<u32>,
        out: W,
    }

    impl<W: Write> Write for AfterOffer<'_, W> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            assert_eq!(self.offers.get(), 1);
            self.out.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.out.flush()
        }
    }

    #[test]
    fn a_launch_is_offered_before_its_row_whatever_the_output_does() {
        /// Reports a first launch. Returns whether its row was written and
        /// whether listening was cancelled.
        fn first(lifecycle: &Lifecycle<NoEtw>, out: impl Write) -> (bool, bool) {
            assert!(install(Inspector::new(Mode::Full)));
            let exe = std::env::current_exe().unwrap();
            let exe = exe.to_str().unwrap();
            let offers = Cell::new(0);
            let mut out = AfterOffer {
                offers: &offers,
                out,
            };
            let mut observer = Taking(|_| {
                offers.set(offers.get() + 1);
                false
            });
            let written = deliver_observed(lifecycle, &mut out, Route::Live, 3, exe, &mut observer);
            assert_eq!(offers.get(), 1);
            (written, lifecycle.cancelled())
        }
        let row = fresh(|| {
            let mut row = Vec::new();
            assert_eq!(first(&Lifecycle::new(NoEtw), &mut row), (true, false));
            row
        });
        // A closed output is not tried again.
        fresh(|| {
            let mut out = Closed(0);
            assert_eq!(first(&Lifecycle::new(NoEtw), &mut out), (false, true));
            assert_eq!(out.0, 1);
        });
        // Room for nothing, a part, and all but the final line break.
        for room in [0, 3, row.len() - 1] {
            fresh(|| {
                let mut short = vec![0; room];
                let out = Cursor::new(&mut short[..]);
                assert_eq!(first(&Lifecycle::new(NoEtw), out), (false, true));
                assert!(short == row[..room]);
            });
        }
        fresh(|| {
            let lifecycle = Lifecycle::new(NoEtw);
            let mut out = Cancelling(&lifecycle, Vec::new());
            assert_eq!(first(&lifecycle, &mut out), (true, true));
            assert!(out.1 == row);
        });
    }

    #[test]
    fn a_worker_keeps_what_it_took_and_a_refused_offer_changes_no_report() {
        bounded(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let folder = Fixture::new("worker");
            let path = |name| folder.path(name).to_str().unwrap().to_owned();
            // Reports a new file, checked once. Returns whether its row was
            // written, what was offered and what became of the offer.
            let report = |worker: &mut Worker, name, mut out: &mut dyn Write| {
                let path = path(name);
                std::fs::write(&path, listed_fixture()).unwrap();
                let checks = CHECKS.get();
                let mut offer = None;
                let lifecycle = Lifecycle::new(NoEtw);
                let mut observer = Taking(|outcome| {
                    let Outcome::Inspected(seen) = outcome else {
                        panic!("not inspected");
                    };
                    let offered = worker.offer(&seen);
                    offer = Some((snapshot(&seen), offered));
                    offered == Offer::Full
                });
                let route = Route::Startup;
                let written =
                    deliver_observed(&lifecycle, &mut out, route, 3, &path, &mut observer);
                assert_eq!(CHECKS.get(), checks + 1);
                let (seen, offer) = offer.unwrap();
                (written, seen, offer)
            };
            let (mut worker, gate, sunk) = gated(|| Ok(()));
            let (written, first, offer) = report(&mut worker, "a.exe", &mut Vec::new());
            assert!(written && offer == Offer::Queued);
            // Compared without printing the fixture's path or file ID.
            assert!(next(&sunk) == first);
            // Queued behind the first, this one outlives its failed report.
            let (written, second, offer) = report(&mut worker, "b.exe", &mut Closed(0));
            assert!(!written && offer == Offer::Queued);
            let filler = bare("C:\\a.exe");
            for _ in 0..255 {
                assert_eq!(worker.offer(&filler), Offer::Queued);
            }
            assert!(!worker.lost());
            let mut row = Vec::new();
            let (written, _, offer) = report(&mut worker, "c.exe", &mut row);
            assert!(written && offer == Offer::Full);
            assert!(row.ends_with(b"\tnew\n"));

            // Now there is room, but unless asked for, the unchanged file is not
            // offered again, so only the gap tells that it is missing.
            gate.send(()).unwrap();
            assert!(next(&sunk) == second);
            let mut out = Vec::new();
            assert!(!unoffered(&Lifecycle::new(NoEtw), &mut out, &path("c.exe")));
            assert!(out.is_empty());
            assert!(worker.lost());
            drop(gate);
            assert!(!reap(worker.close()));
            assert!(sunk.iter().eq(vec![snapshot(&filler); 255]));
        });
    }

    /// Reports one sighting to `worker`, checked once, and returns what it printed.
    pub fn sight(worker: &mut Worker, route: Route, path: &str) -> String {
        let checks = CHECKS.get();
        let mut out = Vec::new();
        let lifecycle = Lifecycle::new(NoEtw);
        let written = deliver_observed(&lifecycle, &mut out, route, 3, path, worker);
        assert_eq!(written, !out.is_empty());
        assert_eq!(CHECKS.get(), checks + 1);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_refused_version_reaches_the_worker_when_seen_again_with_room() {
        bounded(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let folder = Fixture::new("refused");
            let [path, respelled] =
                ["a.exe", "A.Exe"].map(|name| folder.path(name).to_str().unwrap().to_owned());
            // Whether that is one row for a changed file.
            let changed = |out: String| out.contains("\tchanged ") && out.lines().count() == 1;
            // What the sink must get for the file as it is now, which a new
            // inspector reads independently. Complete ones claim both names and
            // the fixed versions.
            let expect = |route, path: &str| {
                let found = Inspector::new(Mode::Full).lookup_with_facts(path, |_, _| false);
                let Ok(Some(Found::Report {
                    sighting: Sighting::Launch(launch),
                    facts: Some(facts),
                })) = found
                else {
                    panic!("not inspected");
                };
                let [product, company, ..] = if launch.incomplete { [None; 4] } else { LISTED };
                snapshot(&Inspected {
                    route,
                    path,
                    facts: &facts,
                    arch: Some("x64"),
                    incomplete: launch.incomplete,
                    product,
                    company,
                    file_version: launch.metadata.file_version.as_deref(),
                    product_version: launch.metadata.product_version.as_deref(),
                    fixed: (!launch.incomplete).then_some(LISTED_FIXED),
                })
            };
            let (mut worker, gate, sunk) = gated(|| Ok(()));
            // Lets the sink take one more filler, which makes room for one.
            let filler = bare("C:\\a.exe");
            let make_room = |worker: &Worker| {
                assert!(!worker.has_room());
                gate.send(()).unwrap();
                assert!(next(&sunk) == snapshot(&filler));
                assert!(worker.has_room());
            };

            // The sink holds the first version and the queue is full.
            std::fs::write(&path, listed_fixture()).unwrap();
            assert!(sight(&mut worker, Route::Startup, &path).ends_with("\tnew\n"));
            assert!(next(&sunk) == expect(Route::Startup, &path));
            for _ in 0..256 {
                assert_eq!(worker.offer(&filler), Offer::Queued);
            }
            assert!(!worker.lost());

            // The second is printed, with its diagnostic, but refused.
            std::fs::write(&path, incomplete(0)).unwrap();
            assert!(changed(sight(&mut worker, Route::Startup, &path)));
            assert!(worker.lost());
            let warned = summary();
            assert!(warned.is_some());
            assert_eq!(sight(&mut worker, Route::Live, &path), "");

            // With room, neither a file that cannot be read now nor shutdown
            // uses up the retry.
            make_room(&worker);
            let writer = std::fs::OpenOptions::new().write(true).open(&path);
            assert_eq!(sight(&mut worker, Route::Live, &path), "");
            drop(writer.unwrap());
            let stopped = Lifecycle::new(NoEtw);
            stopped.cancel();
            let mut out = Vec::new();
            let written = deliver_observed(&stopped, &mut out, Route::Live, 3, &path, &mut worker);
            assert!(!written && out.is_empty() && worker.has_room());

            // It is then offered as it is seen now, silently and only once.
            let second = expect(Route::Live, &respelled);
            assert_eq!(sight(&mut worker, Route::Live, &respelled), "");
            make_room(&worker);
            assert_eq!(sight(&mut worker, Route::Live, &path), "");
            assert!(worker.has_room());
            assert_eq!(summary(), warned);

            // A refused version that was replaced is never offered.
            assert_eq!(worker.offer(&filler), Offer::Queued);
            let mut image = listed_fixture();
            std::fs::write(&path, &image).unwrap();
            assert!(changed(sight(&mut worker, Route::Live, &path)));
            make_room(&worker);
            image.push(0);
            std::fs::write(&path, &image).unwrap();
            let last = expect(Route::Live, &path);
            assert!(changed(sight(&mut worker, Route::Live, &path)));
            make_room(&worker);
            assert_eq!(sight(&mut worker, Route::Live, &path), "");
            assert!(worker.has_room());

            // A complete one that stays as it was is offered with both names and
            // the fixed versions, which are not its missing version texts, again
            // silently and only once.
            assert_eq!(worker.offer(&filler), Offer::Queued);
            let names = [("ProductName", "Contoso Tool"), ("CompanyName", "Contoso")];
            std::fs::write(&path, fixture_with(&names)).unwrap();
            assert!(changed(sight(&mut worker, Route::Startup, &path)));
            make_room(&worker);
            let named = expect(Route::Live, &respelled);
            assert!(named.contains("\"Contoso Tool\"") && named.contains("\"Contoso\""));
            assert!(named.contains("file_version: None, product_version: None, fixed: Some("));
            assert_eq!(sight(&mut worker, Route::Live, &respelled), "");
            make_room(&worker);
            assert_eq!(sight(&mut worker, Route::Live, &path), "");
            assert!(worker.has_room());
            assert_eq!(summary(), warned);

            // Recovering a version does not undo the loss.
            assert!(worker.lost());
            drop(gate);
            assert!(!reap(worker.close()));
            let filler = snapshot(&filler);
            let mut expected = vec![filler.clone(); 250];
            expected.extend([second, filler.clone(), last, filler, named]);
            assert!(sunk.iter().eq(expected));
        });
    }

    /// Optional work that reads a real lifecycle, with a clock and a pass
    /// that never change.
    struct Session<'a, C>(&'a Lifecycle<C>);

    impl<C: Cleanup + Sync> Reads for Session<'_, C> {
        fn tick(&self) -> Option<u64> {
            Some(1)
        }
        fn generation(&self) -> u64 {
            1
        }
        fn cancelled(&self) -> bool {
            self.0.cancelled()
        }
    }

    const LIMITS: Limits = Limits {
        tickets: 1,
        observation_age: 1,
        pass_age: 1,
    };

    #[test]
    fn real_rows_decide_which_startup_visit_may_be_checked() {
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        let folder = Fixture::new("delivery");
        let file = folder.path("a.exe");
        let path = file.to_str().unwrap();
        // One executable is listed twice at startup and seen again live.
        // Another is first seen live, then changed and listed.
        std::fs::write(&file, incomplete(0)).unwrap();
        let rows = fresh(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let lifecycle = Lifecycle::new(NoEtw);
            let session = Session(&lifecycle);
            let owner = Owner::new(Mode::Full, LIMITS, &session).unwrap();
            let mut out = Vec::new();
            // The generated object is a number.
            let startup = |out: &mut Vec<u8>, object: u32, image: &str| {
                let visit = owner.startup(
                    3,
                    |_| Some(object),
                    |_| Some(image.to_owned()),
                    |pid, image| deliver(&lifecycle, out, pid, image),
                    |_| true,
                );
                assert!(visit.keep_listing);
                (visit.written, visit.id.map(NonZeroU64::get), visit.job)
            };
            let (written, id, job) = startup(&mut out, 10, exe);
            assert!(written && id == Some(1));
            let job = job.unwrap();
            // The job stays blocked while everything else is reported.
            let (written, id, repeat) = startup(&mut out, 20, exe);
            assert!(!written && id.is_none() && repeat.is_none());
            assert!(!deliver(&lifecycle, &mut out, 3, exe));
            assert!(deliver(&lifecycle, &mut out, 3, path));
            std::fs::write(&file, incomplete(4)).unwrap();
            let (written, id, full) = startup(&mut out, 30, path);
            assert!(written && id == Some(2) && full.is_none());
            let completion = job.evaluate(|&object| {
                Ok(Evidence {
                    marker: object,
                    pass_start: 1,
                    generation: 1,
                })
            });
            let result = completion.unwrap().accept(|_| Ok(()));
            assert_eq!(result, Some((NonZeroU64::MIN, 10)));
            out
        });
        // The same sightings without optional work.
        std::fs::write(&file, incomplete(0)).unwrap();
        let ordinary = fresh(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let lifecycle = Lifecycle::new(NoEtw);
            let mut out = Vec::new();
            for image in [exe, exe, exe, path] {
                deliver(&lifecycle, &mut out, 3, image);
            }
            std::fs::write(&file, incomplete(4)).unwrap();
            deliver(&lifecycle, &mut out, 3, path);
            out
        });
        assert_eq!(rows.iter().filter(|&&byte| byte == b'\n').count(), 3);
        assert!(rows == ordinary, "optional work changed the output");
    }

    /// Answers with the generated object, which is a number.
    struct Echo;

    impl Backend for Echo {
        type Object = u32;
        type Marker = u32;
        fn read(&mut self) -> package_schedule::Outcome {
            package_schedule::Outcome::Success
        }
        fn check(&mut self, &object: &u32) -> std::result::Result<u32, Refusal> {
            Ok(object)
        }
        fn validate(&mut self, _: &u32) -> std::result::Result<(), Refusal> {
            Ok(())
        }
        fn remove(self) -> bool {
            true
        }
    }

    #[test]
    fn a_blocked_worker_delays_and_changes_no_ordinary_row() {
        bounded(|| {
            let exe = std::env::current_exe().unwrap();
            let exe = exe.to_str().unwrap();
            let folder = Fixture::new("worker");
            let [listed, live] = ["a.exe", "b.exe"].map(|name| folder.path(name));
            for file in [&listed, &live] {
                std::fs::write(file, incomplete(0)).unwrap();
            }
            let [listed, live] = [&listed, &live].map(|file| file.to_str().unwrap());

            assert!(install(Inspector::new(Mode::Full)));
            let lifecycle = Lifecycle::new(NoEtw);
            let session = Session(&lifecycle);
            let limits = Limits {
                tickets: 2,
                ..LIMITS
            };
            let (arrive, arrived) = channel();
            let (release, released) = channel::<()>();
            let out = RefCell::new(Vec::new());
            let mut accepted = Vec::new();
            let outcome = Plan::new(Mode::Full, limits, &session).run(
                move || {
                    arrive.send(()).unwrap();
                    wait(&released);
                    Ok(Echo)
                },
                |id, marker| accepted.push((id.get(), marker)),
                |producer| {
                    let producer = producer.unwrap();
                    for (object, image) in [(10, exe), (20, listed)] {
                        let visited = producer.startup(
                            3,
                            |_| Some(object),
                            |_| Some(image.to_owned()),
                            |pid, image| deliver(&lifecycle, &mut *out.borrow_mut(), pid, image),
                            |_| true,
                        );
                        assert!(visited.keep_listing && visited.written);
                        if object == 10 {
                            wait(&arrived);
                        }
                    }
                },
                || {
                    // Setup is still blocked, with the second job behind it.
                    let out = &mut *out.borrow_mut();
                    assert!(!deliver(&lifecycle, out, 3, exe));
                    assert!(deliver(&lifecycle, out, 3, live));
                    drop(release);
                },
            );
            assert_eq!(
                (outcome.end, outcome.cleanup),
                (End::Drained, Removal::Clean)
            );
            assert_eq!(accepted, [(1, 10), (2, 20)]);

            // The same sightings without a worker.
            let ordinary = fresh(|| {
                assert!(install(Inspector::new(Mode::Full)));
                let mut out = Vec::new();
                for image in [exe, listed, exe, live] {
                    deliver(&lifecycle, &mut out, 3, image);
                }
                out
            });
            let out = out.into_inner();
            assert_eq!(out.iter().filter(|&&byte| byte == b'\n').count(), 3);
            assert!(out == ordinary, "the worker changed the output");
        });
    }

    #[test]
    fn a_blocked_worker_does_not_keep_the_session_alive() {
        bounded(|| {
            let lifecycle = running(Fake::default());
            let session = Session(&lifecycle);
            let (arrive, arrived) = sync_channel(1);
            let (release, released) = sync_channel::<()>(1);
            let mut accepted = 0;
            let outcome = Plan::new(Mode::Full, LIMITS, &session).run(
                move || {
                    arrive.send(()).unwrap();
                    wait(&released);
                    Ok(Echo)
                },
                |_, _| accepted += 1,
                |producer| {
                    let visited = producer.unwrap().startup(
                        3,
                        |_| Some(10),
                        |_| Some(String::new()),
                        |_, _| true,
                        |_| true,
                    );
                    assert!(visited.keep_listing && visited.written);
                    // Unlike `wait`, this fails if the worker never got there.
                    assert_eq!(arrived.recv_timeout(PATIENCE), Ok(()));
                },
                // Owns `release`, so a panic here or above frees the worker too.
                || {
                    let ended = lifecycle.finish(|| {
                        assert_eq!(calls(&lifecycle), (vec![], vec![]));
                        // As the callback does while ProcessTrace runs.
                        lifecycle.cancel();
                        assert_eq!(calls(&lifecycle), (vec![CONSUMER], vec![]));
                        ERROR_SUCCESS
                    });
                    // Before the worker is released, and so before the join.
                    assert_eq!(calls(&lifecycle), (vec![CONSUMER], vec![SESSION]));
                    drop(release);
                    ended
                },
            );
            assert!(outcome.after_close.is_ok());
            assert_eq!(
                (outcome.end, outcome.cleanup),
                (End::Stopped, Removal::Clean)
            );
            assert_eq!(accepted, 0);
            // As at the end of `watch`.
            lifecycle.shutdown();
            assert_eq!(calls(&lifecycle), (vec![CONSUMER], vec![SESSION]));
            assert!(lifecycle.result().is_ok());
        });
    }

    #[test]
    fn a_cancelled_or_failed_write_offers_no_check_and_ends_the_listing() {
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        fn visit(lifecycle: &Lifecycle<NoEtw>, out: &mut impl Write, exe: &str, written: bool) {
            assert!(install(Inspector::new(Mode::Full)));
            let session = Session(lifecycle);
            let owner = Owner::new(Mode::Full, LIMITS, &session).unwrap();
            let mut list = || {
                owner.startup(
                    3,
                    |_| Some(()),
                    |_| Some(exe.to_owned()),
                    |pid, image| deliver(lifecycle, out, pid, image),
                    |_| panic!("offered after shutdown"),
                )
            };
            // Only the next visit says so. The monitor's walk ends before it.
            let visit = list();
            assert!(visit.keep_listing && visit.job.is_none());
            assert_eq!((visit.written, visit.id.is_some()), (written, written));
            let visit = list();
            assert!(!visit.keep_listing && !visit.written && visit.id.is_none());
        }
        fresh(|| {
            let lifecycle = Lifecycle::new(NoEtw);
            visit(&lifecycle, &mut Closed(0), exe, false);
        });
        fresh(|| {
            let lifecycle = Lifecycle::new(NoEtw);
            let mut out = Cancelling(&lifecycle, Vec::new());
            visit(&lifecycle, &mut out, exe, true);
            assert!(out.1.ends_with(b"\tnew\n"));
        });
    }

    #[test]
    fn paths_only_rows_have_nine_fields_and_no_hidden_characters() {
        let row_of = |path: &str, cached| {
            row(
                42,
                &Sighting::Path {
                    path: path.into(),
                    cached,
                },
            )
        };
        assert_eq!(
            row_of("C:\\Tools\\a.exe", true),
            "42\ta.exe\tC:\\Tools\\a.exe\t-\t-\t-\t-\t-\tpath only"
        );
        assert_eq!(
            row_of("C:\\a.exe", false),
            "42\ta.exe\tC:\\a.exe\t-\t-\t-\t-\t-\tpath only uncached"
        );
        let hidden_chars = [
            '\u{61c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}',
            '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{2028}', '\u{2029}',
            '\t', '\n', '\r', '\0', '\u{1b}', '\u{7f}', '\u{85}', '\u{9f}',
        ];
        for c in hidden_chars {
            assert!(hidden(c), "{c:?}");
            let line = row_of(&format!("C:\\d{c}r\\a{c}b.exe"), true);
            assert_eq!(
                line, "42\ta b.exe\tC:\\d r\\a b.exe\t-\t-\t-\t-\t-\tpath only",
                "{c:?}"
            );
        }
        // Neighbouring printable characters are kept.
        for c in [
            '\u{61b}', '\u{61d}', '\u{200d}', '\u{2010}', '\u{2027}', '\u{202f}', '\u{2065}',
            '\u{206a}', '\u{a0}', '\u{fe0f}', 'é', ' ',
        ] {
            assert!(!hidden(c), "{c:?}");
            let path = format!("C:\\a{c}b.exe");
            assert_eq!(
                row_of(&path, true),
                format!("42\ta{c}b.exe\t{path}\t-\t-\t-\t-\t-\tpath only")
            );
        }
    }

    #[test]
    fn full_mode_rows_are_unchanged() {
        let launch = |path: &str, change| {
            Sighting::Launch(Box::new(Launch {
                path: path.into(),
                metadata: Metadata {
                    arch: Some("x64".into()),
                    product: Some("P".into()),
                    company: None,
                    product_version: Some("1".into()),
                    file_version: Some("1.0".into()),
                    fixed: Some(LISTED_FIXED),
                    evidence: None,
                },
                change,
                incomplete: false,
                permissions: None,
                replacement: None,
            }))
        };
        assert_eq!(
            row(4242, &launch("C:\\T\\a\tb.exe", Change::New)),
            "4242\ta b.exe\tC:\\T\\a b.exe\tx64\tP\t-\t1\t1.0\tnew"
        );
        // Full mode only replaces control characters, as before.
        let changed = Change::Changed {
            old: None,
            new: Some("2".into()),
        };
        assert_eq!(
            row(1, &launch("C:\\a\u{202e}.exe", changed)),
            "1\ta\u{202e}.exe\tC:\\a\u{202e}.exe\tx64\tP\t-\t1\t1.0\tchanged - -> 2"
        );
        let plain = Change::Changed {
            old: None,
            new: None,
        };
        assert!(row(1, &launch("C:\\a.exe", plain)).ends_with("\tchanged"));
        assert!(row(1, &launch("C:\\a.exe", Change::Uncached)).ends_with("\tuncached"));
    }

    /// A launch row as permission modes report it; `replacement` is only
    /// set in permissions mode.
    fn assessed(
        path: &str,
        version: &str,
        change: Change,
        permissions: Permissions,
        replacement: Option<Replacement>,
    ) -> Sighting {
        Sighting::Launch(Box::new(Launch {
            path: path.into(),
            metadata: Metadata {
                arch: Some("x64".into()),
                product: Some(format!("P{version}")),
                company: None,
                product_version: Some(version.into()),
                file_version: Some(version.into()),
                fixed: Some(LISTED_FIXED),
                evidence: None,
            },
            change,
            incomplete: false,
            permissions: Some(permissions),
            replacement,
        }))
    }

    #[test]
    fn file_permissions_rows_have_ten_fields_and_no_hidden_characters() {
        let launch = |path: &str, version: &str, change, permissions| {
            assessed(path, version, change, permissions, None)
        };
        assert_eq!(
            row(
                7,
                &launch("C:\\T\\a.exe", "1", Change::New, Permissions::Write)
            ),
            "7\ta.exe\tC:\\T\\a.exe\tx64\tP1\t-\t1\t1\tnew\twarning: broad file write grant"
        );
        // Every outcome is the tenth field, on changed and uncached rows too.
        for (permissions, label) in [
            (Permissions::Append, "warning: broad append grant"),
            (Permissions::Unrestricted, "warning: unrestricted file DACL"),
            (Permissions::Unknown, "file permissions unknown"),
            (Permissions::NoMatch, "no matching broad file grant"),
        ] {
            for change in [
                Change::Uncached,
                Change::Changed {
                    old: Some("1".into()),
                    new: None,
                },
            ] {
                let line = row(7, &launch("C:\\a.exe", "1", change, permissions));
                let fields: Vec<&str> = line.split('\t').collect();
                assert_eq!(fields.len(), 10, "{line}");
                assert_eq!(fields[9], label);
            }
        }
        // An incomplete row, with its version details left out, has ten too.
        let incomplete = Sighting::Launch(Box::new(Launch {
            path: "C:\\a.exe".into(),
            metadata: Metadata {
                arch: Some("x64".into()),
                product: None,
                company: None,
                product_version: None,
                file_version: None,
                fixed: None,
                evidence: None,
            },
            change: Change::New,
            incomplete: true,
            permissions: Some(Permissions::Unknown),
            replacement: None,
        }));
        assert_eq!(
            row(7, &incomplete),
            "7\ta.exe\tC:\\a.exe\tx64\t-\t-\t-\t-\tnew\tfile permissions unknown"
        );
        // Hidden characters in the path, metadata or changed version text
        // cannot add a field or line or reorder how the row is displayed.
        for c in [
            '\u{202e}', '\u{2066}', '\u{2028}', '\u{61c}', '\t', '\n', '\u{85}',
        ] {
            let changed = Change::Changed {
                old: Some(format!("1{c}")),
                new: Some(format!("2{c}")),
            };
            let version = format!("2{c}");
            let path = format!("C:\\a{c}b.exe");
            let line = row(1, &launch(&path, &version, changed, Permissions::NoMatch));
            assert_eq!(
                line,
                "1\ta b.exe\tC:\\a b.exe\tx64\tP2 \t-\t2 \t2 \tchanged 1  -> 2 \t\
                 no matching broad file grant",
                "{c:?}"
            );
        }
    }

    #[test]
    fn file_permissions_mode_reports_permissions_once_per_inspection() {
        fresh(|| {
            assert!(install(Inspector::new(Mode::FilePermissions)));
            let lifecycle = Lifecycle::new(NoEtw);
            let checks = CHECKS.get();
            let reads = permissions::READS.get();
            let exe = std::env::current_exe().unwrap();
            let exe = exe.to_str().unwrap();
            let mut out = Vec::new();
            assert!(deliver(&lifecycle, &mut out, 3, exe));
            let line = String::from_utf8(std::mem::take(&mut out)).unwrap();
            let fields: Vec<&str> = line.strip_suffix('\n').unwrap().split('\t').collect();
            assert_eq!(fields.len(), 10, "{line}");
            assert_ne!(fields[3], "-");
            assert_eq!(fields[8], "new");
            // Expects the test executable on a local disk whose file system
            // keeps ACLs, such as NTFS: its permissions are then read once
            // through the data handle.
            assert_eq!(
                permissions::READS.get(),
                reads + 1,
                "run the tests from a local NTFS or other ACL-capable disk"
            );
            // An unchanged repeat is silent and reads no permissions.
            assert!(!deliver(&lifecycle, &mut out, 4, exe));
            assert!(out.is_empty());
            assert_eq!(permissions::READS.get(), reads + 1);
            assert_eq!(CHECKS.get(), checks + 2);
            // A missing file is the same failed check as in full mode.
            assert!(!deliver(&lifecycle, &mut out, 5, &missing().0));
            assert!(out.is_empty());
            assert!(summary().unwrap().contains("File or path not found = 1"));
        });
    }

    #[test]
    fn permissions_rows_have_eleven_fields_and_no_hidden_characters() {
        let launch = |path: &str, version: &str, change, permissions, replacement| {
            assessed(path, version, change, permissions, Some(replacement))
        };
        assert_eq!(
            row(
                7,
                &launch(
                    "C:\\T\\a.exe",
                    "1",
                    Change::New,
                    Permissions::Write,
                    Replacement::Grants
                )
            ),
            "7\ta.exe\tC:\\T\\a.exe\tx64\tP1\t-\t1\t1\tnew\t\
             warning: broad file write grant\twarning: broad replacement grants"
        );
        // Every pair of outcomes, both warnings included, is the tenth and
        // eleventh field.
        for (permissions, direct) in [
            (Permissions::Write, "warning: broad file write grant"),
            (Permissions::Append, "warning: broad append grant"),
            (Permissions::Unrestricted, "warning: unrestricted file DACL"),
            (Permissions::Unknown, "file permissions unknown"),
            (Permissions::NoMatch, "no matching broad file grant"),
        ] {
            for (replacement, label) in [
                (Replacement::Grants, "warning: broad replacement grants"),
                (Replacement::NoMatch, "no matching broad replacement grants"),
                (Replacement::Unknown, "replacement permissions unknown"),
            ] {
                let line = row(
                    7,
                    &launch("C:\\a.exe", "1", Change::Uncached, permissions, replacement),
                );
                let fields: Vec<&str> = line.split('\t').collect();
                assert_eq!(fields.len(), 11, "{line}");
                assert_eq!(fields[9..], [direct, label]);
            }
        }
        // Hidden characters in untrusted fields are replaced as in
        // file-permissions mode.
        for c in ['\u{202e}', '\u{2028}', '\t', '\n'] {
            let changed = Change::Changed {
                old: Some(format!("1{c}")),
                new: None,
            };
            let line = row(
                1,
                &launch(
                    &format!("C:\\a{c}b.exe"),
                    &format!("2{c}"),
                    changed,
                    Permissions::NoMatch,
                    Replacement::Unknown,
                ),
            );
            assert_eq!(
                line,
                "1\ta b.exe\tC:\\a b.exe\tx64\tP2 \t-\t2 \t2 \tchanged 1  -> -\t\
                 no matching broad file grant\treplacement permissions unknown",
                "{c:?}"
            );
        }
    }

    #[test]
    fn permissions_mode_reports_both_assessments_once_per_inspection() {
        fresh(|| {
            assert!(install(Inspector::new(Mode::Permissions)));
            let lifecycle = Lifecycle::new(NoEtw);
            let reads = permissions::READS.get();
            let exe = std::env::current_exe().unwrap();
            let exe = exe.to_str().unwrap();
            let mut out = Vec::new();
            assert!(deliver(&lifecycle, &mut out, 3, exe));
            let line = String::from_utf8(std::mem::take(&mut out)).unwrap();
            let fields: Vec<&str> = line.strip_suffix('\n').unwrap().split('\t').collect();
            assert_eq!(fields.len(), 11, "{line}");
            assert_eq!(fields[8], "new");
            // Expects the test executable on a local ACL-capable disk.
            assert_eq!(permissions::READS.get(), reads + 2);
            assert!(!deliver(&lifecycle, &mut out, 4, exe));
            assert!(out.is_empty());
            assert_eq!(permissions::READS.get(), reads + 2);
            assert!(!deliver(&lifecycle, &mut out, 5, &missing().0));
            assert!(out.is_empty());
            assert!(summary().unwrap().contains("File or path not found = 1"));
        });
    }

    #[test]
    fn full_mode_never_reads_permissions() {
        fresh(|| {
            assert!(install(Inspector::new(Mode::Full)));
            let lifecycle = Lifecycle::new(NoEtw);
            let reads = permissions::READS.get();
            let exe = std::env::current_exe().unwrap();
            let mut out = Vec::new();
            deliver(&lifecycle, &mut out, 3, exe.to_str().unwrap());
            let line = String::from_utf8(out).unwrap();
            let fields: Vec<&str> = line.strip_suffix('\n').unwrap().split('\t').collect();
            assert_eq!(fields.len(), 9, "{line}");
            assert_eq!(fields[8], "new");
            assert_eq!(permissions::READS.get(), reads);
        });
    }

    #[test]
    fn image_names_are_decoded_strictly() {
        let units = |text: &str| text.encode_utf16().collect::<Vec<_>>();
        let mut buffer = units("\\Device\\HarddiskVolume3\\a.exe\0ignored");
        assert_eq!(
            image_name(&buffer).as_deref(),
            Some("\\Device\\HarddiskVolume3\\a.exe")
        );
        assert_eq!(image_name(&[0, 0x41]).as_deref(), Some(""));
        // A full buffer without a terminator may have been cut short.
        assert_eq!(image_name(&[0x41; 1024]), None);
        // A lone surrogate is refused rather than replaced.
        buffer[3] = 0xd800;
        assert_eq!(image_name(&buffer), None);
        assert_eq!(image_name(&[0x41, 0xdc00, 0]), None);
    }
}

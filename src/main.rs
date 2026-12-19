mod failures;
mod inspect;
mod lifecycle;
mod native;
mod pe;
mod processes;

use failures::Failures;
use inspect::{Change, Failure, Inspector, Launch, Metadata, Reason};
use lifecycle::{Cleanup, EXTERNAL_STOP, INVALID, Lifecycle};
use std::{
    cell::RefCell,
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

thread_local! {
    // The startup snapshot and ProcessTrace both run on the thread that calls
    // ProcessTrace, so no locking is needed. The inspector is created on first use.
    static INSPECTOR: RefCell<Inspector> = RefCell::new(Inspector::default());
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
        unsafe {
            ControlTraceW(
                session,
                PCWSTR::null(),
                buffer.props(),
                EVENT_TRACE_CONTROL_STOP,
            )
        }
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
        Some(native) => report(pid, &native),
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

/// Prints a process if its executable is new or changed, or a sampled
/// warning to stderr if it could not be checked. A printed process whose
/// version details are incomplete is followed by a sampled diagnostic.
/// Stops listening if stdout is closed.
fn report(pid: u32, native: &str) {
    let found = INSPECTOR.with_borrow_mut(|inspector| inspector.lookup(native));
    // Inspection can be slow, so check again before printing.
    if LIFECYCLE.cancelled() {
        return;
    }
    // Only new and changed local executables are reported.
    let Launch {
        path,
        metadata:
            Metadata {
                arch,
                product,
                company,
                product_version,
                file_version,
            },
        change,
        incomplete,
    } = match found {
        Ok(Some(launch)) => launch,
        Ok(None) => return,
        Err(Failure { path, reason }) => {
            warn(pid, &path, reason);
            return;
        }
    };
    let name = path.rsplit('\\').next().unwrap_or_default();
    let field = |value: &str| value.replace(|c: char| c.is_control(), " ");
    // Metadata text is already cleaned and never empty.
    let optional = |value: Option<String>| value.unwrap_or_else(|| "-".to_owned());
    let change = match change {
        Change::New => "new".to_owned(),
        Change::Uncached => "uncached".to_owned(),
        Change::Changed {
            old: None,
            new: None,
        } => "changed".to_owned(),
        Change::Changed { old, new } => {
            format!("changed {} -> {}", optional(old), optional(new))
        }
    };
    let line = [
        pid.to_string(),
        field(name),
        field(&path),
        optional(arch),
        optional(product),
        optional(company),
        optional(product_version),
        optional(file_version),
        change,
    ]
    .join("\t");
    // Never panic across the native callback if stdout is closed.
    if writeln!(io::stdout(), "{line}").is_err() {
        LIFECYCLE.cancel();
        return;
    }
    if incomplete && !LIFECYCLE.cancelled() {
        warn(pid, &path, Reason::Incomplete);
    }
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
/// processes events until shutdown. Setup stops early once shutdown is
/// requested; cleanup is left to the caller.
fn listen() -> Result<()> {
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
    // The session buffers new events until ProcessTrace delivers them on
    // this thread, so running processes are reported first, and an
    // executable seen by both is reported once by the shared inventory.
    let listing = processes::for_each_running(|pid, native| {
        let live = !LIFECYCLE.cancelled();
        if live {
            report(pid, native);
        }
        live
    });
    if let Err(error) = listing {
        let _ = writeln!(
            io::stderr(),
            "Stillwatch: could not list running processes: {error}"
        );
    }
    // Skip ProcessTrace once shutdown was requested. A request just before
    // it closes the consumer, so its failure then counts as a clean stop.
    if LIFECYCLE.cancelled() {
        return Ok(());
    }
    let status = unsafe { ProcessTrace(&[PROCESSTRACE_HANDLE { Value: trace }], None, None) };
    LIFECYCLE.end(status)
}

fn watch() -> Result<()> {
    // The handler is registered before any session exists to clean up.
    unsafe { SetConsoleCtrlHandler(Some(interrupt), true)? };
    let result = listen();
    LIFECYCLE.shutdown();
    result.and(LIFECYCLE.result())
}

fn main() -> std::process::ExitCode {
    let result = watch();
    if let Some(summary) = FAILURES.with_borrow(Failures::summary) {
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

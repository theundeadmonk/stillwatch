mod inspect;
mod processes;

use inspect::{Change, Inspector, Launch, Metadata};
use std::{
    cell::RefCell,
    io::{self, Write},
    sync::atomic::{AtomicU64, Ordering},
};
use windows::{
    Win32::{
        Foundation::ERROR_CANCELLED,
        System::{Console::*, Diagnostics::Etw::*},
    },
    core::{BOOL, Error, GUID, PCWSTR, PWSTR, Result, w},
};

// Microsoft-Windows-Kernel-Process, WINEVENT_KEYWORD_PROCESS.
const PROVIDER: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const PROCESS: u64 = 0x10;
const INVALID: u64 = u64::MAX;
static CONSUMER: AtomicU64 = AtomicU64::new(INVALID);

thread_local! {
    // The startup snapshot and ProcessTrace both run on the thread that calls
    // ProcessTrace, so no locking is needed. The inspector is created on first use.
    static INSPECTOR: RefCell<Inspector> = RefCell::new(Inspector::default());
}

// ETW writes the session name into the space following its properties.
#[repr(C)]
struct SessionBuffer {
    props: EVENT_TRACE_PROPERTIES,
    name: [u16; 64],
}

/// False once Ctrl+C or a closed stdout has closed the consumer.
fn listening() -> bool {
    CONSUMER.load(Ordering::SeqCst) != INVALID
}

fn close_consumer() {
    let value = CONSUMER.swap(INVALID, Ordering::SeqCst);
    if value != INVALID {
        // Only the thread that took the handle closes it, unblocking ProcessTrace.
        unsafe {
            let _ = CloseTrace(PROCESSTRACE_HANDLE { Value: value });
        }
    }
}

extern "system" fn interrupt(signal: u32) -> BOOL {
    if matches!(signal, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        close_consumer();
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
    let end = image.iter().position(|&c| c == 0).unwrap_or(image.len());
    report(
        u32::from_le_bytes(pid),
        &String::from_utf16_lossy(&image[..end]),
    );
}

/// Prints a process if its executable is new or changed. Stops listening if
/// stdout is closed.
fn report(pid: u32, native: &str) {
    // Only new and changed local executables are reported.
    let Some(Launch {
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
    }) = INSPECTOR.with_borrow_mut(|inspector| inspector.lookup(native))
    else {
        return;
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
        close_consumer();
    }
}

fn listen(session: CONTROLTRACE_HANDLE, name: &mut [u16]) -> Result<()> {
    let mut log = EVENT_TRACE_LOGFILEW {
        LoggerName: PWSTR(name.as_mut_ptr()),
        ..Default::default()
    };
    log.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.Anonymous2.EventRecordCallback = Some(on_event);
    // Both the name and log remain live until ProcessTrace returns.
    unsafe {
        EnableTraceEx2(
            session,
            &PROVIDER,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            PROCESS,
            0,
            0,
            None,
        )
        .ok()?;
        let trace = OpenTraceW(&mut log);
        if trace.Value == INVALID {
            return Err(Error::from_thread());
        }
        CONSUMER.store(trace.Value, Ordering::SeqCst);
        let _ = writeln!(
            io::stderr(),
            "Listening for process starts. Press Ctrl+C to stop."
        );
        // The session buffers new events until ProcessTrace delivers them on
        // this thread, so running processes are reported first, and an
        // executable seen by both is reported once by the shared inventory.
        let listing = processes::for_each_running(|pid, native| {
            let live = listening();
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
        // Skip ProcessTrace on a consumer closed during the listing. Ctrl+C can
        // still close it just before ProcessTrace, which then fails; a closed
        // consumer means a clean stop either way.
        if !listening() {
            return Ok(());
        }
        let status = ProcessTrace(&[trace], None, None);
        if status == ERROR_CANCELLED || !listening() {
            Ok(())
        } else {
            status.ok()
        }
    }
}

fn watch() -> Result<()> {
    let mut name: Vec<u16> = "Stillwatch\0".encode_utf16().collect();
    let mut buffer = SessionBuffer {
        props: Default::default(),
        name: [0; 64],
    };
    buffer.props.Wnode.BufferSize = size_of::<SessionBuffer>() as u32;
    buffer.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    buffer.props.LoggerNameOffset = std::mem::offset_of!(SessionBuffer, name) as u32;
    buffer.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    buffer.props.FlushTimer = 1;
    let mut session = CONTROLTRACE_HANDLE::default();
    // Stop only a session we successfully created, including on setup errors.
    unsafe {
        SetConsoleCtrlHandler(Some(interrupt), true)?;
        let props = (&raw mut buffer).cast::<EVENT_TRACE_PROPERTIES>();
        StartTraceW(&mut session, PCWSTR(name.as_ptr()), props).ok()?;
        let result = listen(session, &mut name);
        close_consumer();
        let stopped = ControlTraceW(session, PCWSTR::null(), props, EVENT_TRACE_CONTROL_STOP);
        result.and(stopped.ok())
    }
}

fn main() -> std::process::ExitCode {
    match watch() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Stillwatch: {error}");
            if error.code() == windows::Win32::Foundation::E_ACCESSDENIED {
                eprintln!("ETW access denied. Run Stillwatch from an administrator terminal.");
            }
            std::process::ExitCode::FAILURE
        }
    }
}

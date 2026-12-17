use std::{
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

// ETW writes the session name into the space following its properties.
#[repr(C)]
struct SessionBuffer {
    props: EVENT_TRACE_PROPERTIES,
    name: [u16; 64],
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
    let name = if property(event, w!("ImageName"), bytes) {
        let end = image.iter().position(|&c| c == 0).unwrap_or(image.len());
        let path = &image[..end];
        String::from_utf16_lossy(
            path.rsplit(|&c| c == b'\\' as u16)
                .next()
                .unwrap_or_default(),
        )
    } else {
        "<unknown>".into()
    };
    // Never panic across the native callback if stdout is closed.
    if writeln!(io::stdout(), "{}\t{name}", u32::from_le_bytes(pid)).is_err() {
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
        let status = ProcessTrace(&[trace], None, None);
        if status == ERROR_CANCELLED {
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

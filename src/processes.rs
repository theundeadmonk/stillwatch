//! Best-effort listing of running processes and their image names.
//!
//! Each process is opened only for limited query access and only to read its
//! image name. Exited, protected and inaccessible processes are skipped.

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

/// Returns the IDs of the processes running now, up to `MAX_PROCESSES`.
fn process_ids() -> Result<Vec<u32>> {
    let mut ids = vec![0u32; 1024];
    loop {
        let mut used = 0;
        let size = size_of_val(ids.as_slice()) as u32;
        // EnumProcesses writes at most `size` bytes into the buffer.
        unsafe { EnumProcesses(ids.as_mut_ptr(), size, &mut used)? };
        let count = used as usize / size_of::<u32>();
        // A completely filled buffer may have cut the list short.
        if count < ids.len() || ids.len() >= MAX_PROCESSES {
            ids.truncate(count);
            return Ok(ids);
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

/// Calls `visit` with the ID and NT image name of each running process that
/// can be queried, until it returns false.
pub fn for_each_running(mut visit: impl FnMut(u32, &str) -> bool) -> Result<()> {
    for pid in process_ids()? {
        if let Some(name) = image_name(pid)
            && !visit(pid, &name)
        {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::{Change, Inspector};
    use std::process::{Command, Stdio};

    #[test]
    fn skips_processes_that_cannot_be_queried() {
        // The idle process and an ID that is never assigned (IDs are multiples of 4).
        assert_eq!(image_name(0), None);
        assert_eq!(image_name(u32::MAX), None);
    }

    #[test]
    fn running_processes_are_reported_once_alongside_later_events() {
        let system = format!("{}\\System32", std::env::var("SystemRoot").unwrap());
        let dir = std::env::temp_dir().join(format!("stillwatch-snapshot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("snapshot-child.exe");
        std::fs::copy(format!("{system}\\cmd.exe"), &path).unwrap();
        // The child waits on its piped standard input until it is killed.
        let mut child = Command::new(&path)
            .args(["/d", "/q", "/k"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut inspector = Inspector::default();
        let mut found = None;
        let mut own = false;
        let mut visits = 0;
        for_each_running(|pid, native| {
            visits += 1;
            own |= pid == std::process::id();
            if pid == child.id() {
                found = Some((native.to_owned(), inspector.lookup(native)));
            }
            true
        })
        .unwrap();
        let (native, launch) = found.unwrap();
        let launch = launch.unwrap();
        assert!(native.starts_with("\\Device\\"));
        assert_eq!(launch.path, path.to_str().unwrap());
        assert_eq!(launch.change, Change::New);
        assert!(own && visits > 2);
        // A later ETW start of the same unchanged file prints nothing.
        assert_eq!(inspector.lookup(&native), None);
        let mut calls = 0;
        for_each_running(|_, _| {
            calls += 1;
            false
        })
        .unwrap();
        assert_eq!(calls, 1);
        child.kill().unwrap();
        child.wait().unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}

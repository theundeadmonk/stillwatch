//! Holding the process of the running writer service, so that the monitor connects
//! only to a process it checked and can later tell whether that same one exited.
//!
//! Test-only like its parent, and nothing calls it outside tests. A process ID alone
//! is not enough: it may be invalid while a service starts or stops, and be reused
//! once its process is gone. `WriterProcess::open` therefore asks for the ID again
//! after it opened the process, and keeps the one handle that everything later uses.
//!
//! The caller's answers are trusted, not checked. They must come from the service
//! manager, for the service that the caller itself started once. This module neither
//! asks the service manager nor starts, stops, waits for or retries anything. Neither
//! a process ID nor an image path may be logged.

use std::{
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process,
};
use windows::{
    Win32::{
        Foundation::{HANDLE, STILL_ACTIVE},
        System::Threading::{
            GetExitCodeProcess, GetProcessId, OpenProcess, PROCESS_NAME_WIN32,
            PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        },
    },
    core::PWSTR,
};

/// Most UTF-16 units read of an image path, including the terminator.
const UNITS: usize = 1024;

/// The exit code that Windows gives for a process that has not exited.
const ACTIVE: u32 = STILL_ACTIVE.0 as u32;

/// Whether `id` can be that of the other side, which is never this process.
pub(super) fn another_process(id: u32) -> bool {
    id != 0 && id != process::id()
}

/// One process that was the expected writer's when `open` checked it.
///
/// Keep this after connecting, and also after failing to, as it is what can show that
/// this writer exited. It does not keep the process running, and dropping it does not
/// end it.
#[must_use = "without this, the writer's exit cannot be seen"]
pub struct WriterProcess {
    /// Not inherited by other processes, and only for limited queries.
    handle: OwnedHandle,
    id: u32,
}

impl WriterProcess {
    /// Tries once to open the process of the running writer service. `None` gives no
    /// reason and leaves nothing open.
    ///
    /// `running` must ask the service manager anew each time, always about the one
    /// service that the caller started. It must return the process ID only if that
    /// service has its own process and is running, and otherwise `None`. A service
    /// that is starting or stopping is not running. An answer that is remembered, or
    /// that comes from the service or its pipes, defeats the check. The writer must
    /// report that it is running only once it opened and checked both pipes, as
    /// nothing else tells the caller that it is ready.
    ///
    /// `image` is the full path of the writer's program without a final NUL, such as
    /// `C:\Folder\writer.exe`. It must come from a trusted source and be spelled just
    /// as Windows reports it: another case or another path to the same file is
    /// refused. A match does not show which file that is or that it is unchanged, so
    /// the file and its folders must be protected.
    ///
    /// `running` is called at most twice: before the process is opened, and after its
    /// ID and image were checked. The process must not have exited after that. It may
    /// still do so at any time later, so connect right away.
    pub fn open(image: &[u16], mut running: impl FnMut() -> Option<u32>) -> Option<Self> {
        let id = running().filter(|&id| another_process(id))?;
        // SAFETY: a successful open returns a new real handle, adopted exactly once.
        let handle = unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, id).ok()?;
            OwnedHandle::from_raw_handle(process.0)
        };
        let process = Self { handle, id };
        // SAFETY: the handle is open and has the access that the call needs.
        let opened = unsafe { GetProcessId(process.handle()) };
        (opened == id && process.has_image(image) && running() == Some(id) && process.is_active())
            .then_some(process)
    }

    /// Whether the process is known to have exited. False if it still runs, but also
    /// if that cannot be told or if it exited with code 259, which Windows gives for a
    /// running process. The writer must therefore never use that code.
    ///
    /// Even true does not show that the writer's pipes, files or locks are released,
    /// and alone never permits starting another writer.
    pub fn has_exited(&self) -> bool {
        self.exit_code().is_some_and(|code| code != ACTIVE)
    }

    /// Whether Windows just said that the process has not exited. False if it cannot
    /// be told. True also after an exit with code 259.
    pub(super) fn is_active(&self) -> bool {
        self.exit_code() == Some(ACTIVE)
    }

    /// The ID that the process was opened by. Only for comparing it with the pipes'.
    pub(super) fn id(&self) -> u32 {
        self.id
    }

    /// `None` if Windows does not tell.
    fn exit_code(&self) -> Option<u32> {
        let mut code = 0;
        // SAFETY: the borrow keeps the handle open and `code` is a live local.
        unsafe { GetExitCodeProcess(self.handle(), &mut code) }.ok()?;
        Some(code)
    }

    /// Whether Windows reports exactly `image`, which must be usable, as the path.
    fn has_image(&self, image: &[u16]) -> bool {
        // As only an equal path is accepted, this holds for the reported one too.
        if image.is_empty() || image.len() >= UNITS || image.contains(&0) {
            return false;
        }
        let mut name = [0; UNITS];
        let mut len = UNITS as u32;
        // SAFETY: the borrow keeps the handle open and `name` holds `len` units.
        let read = unsafe {
            QueryFullProcessImageNameW(
                self.handle(),
                PROCESS_NAME_WIN32,
                PWSTR(name.as_mut_ptr()),
                &mut len,
            )
        };
        read.is_ok() && name.get(..len as usize) == Some(image)
    }

    /// Only for a call made while `self` is borrowed.
    fn handle(&self) -> HANDLE {
        HANDLE(self.handle.as_raw_handle())
    }
}

/// These check real processes: more of this test program, each running only the one
/// test that waits. No failure may print a path or a process ID.
#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{delivery::worker::tests::PATIENCE, writer_directory::WriterProcess};
    use std::{
        env,
        io::{self, Read},
        process::{Child, Command, Stdio},
        thread,
        time::{Duration, Instant},
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, PROCESS_SYNCHRONIZE};

    /// A process that always runs, and is neither this one nor a child.
    const SYSTEM: u32 = 4;
    /// Tells a child the code it must exit with. Anyone may have set it, so alone it
    /// makes no process a child.
    const CHILD: &str = "STILLWATCH_TEST_WRITER_EXIT_CODE";
    /// All arguments of a child: the full name of the one test it runs, then a filter
    /// that matches no test, so that running only that test by hand is not a child.
    const ARGUMENTS: [&str; 3] = [
        "--exact",
        "writer_directory::process::tests::a_child_waits_until_its_input_is_closed",
        "only-as-a-child-of-the-writer-tests",
    ];
    /// Neither a test program's own code, 0 or 101, nor that of a running process.
    const EXIT: u32 = 86;

    /// Does nothing in an ordinary run. In a child, waits until the parent closes its
    /// input or is gone, then exits with the code that shows that this test ran.
    #[test]
    fn a_child_waits_until_its_input_is_closed() {
        if !env::args_os().skip(1).eq(ARGUMENTS) {
            return;
        }
        let given = env::var_os(CHILD).unwrap_or_default();
        let mut codes = [EXIT, ACTIVE].into_iter();
        let Some(code) = codes.find(|code| given == *code.to_string()) else {
            return;
        };
        let _ = io::stdin().read(&mut [0]);
        process::exit(code as i32);
    }

    /// A child that runs until `end`, or until this is dropped.
    pub struct Writer {
        child: Child,
        code: u32,
    }

    impl Writer {
        pub fn start() -> Self {
            Self::exiting_with(EXIT)
        }

        fn exiting_with(code: u32) -> Self {
            let child = Command::new(env::current_exe().unwrap())
                .args(ARGUMENTS)
                .env(CHILD, code.to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            Self { child, code }
        }

        /// Opens the child as the service manager's answers would allow.
        pub fn open(&self) -> Option<WriterProcess> {
            WriterProcess::open(&own_image(), || Some(self.child.id()))
        }

        /// Lets the child exit and waits for that. Fails if it had not been waiting,
        /// as when no test has the name given to it.
        pub fn end(&mut self) {
            drop(self.child.stdin.take());
            let started = Instant::now();
            let status = loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    break status;
                }
                assert!(started.elapsed() < PATIENCE, "the child did not exit");
                thread::sleep(Duration::from_millis(5));
            };
            assert_eq!(status.code(), Some(self.code as i32));
        }
    }

    /// Leaves no child behind when a test fails. Does nothing after `end`.
    impl Drop for Writer {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// The path of this program, and so of each child, as Windows spells it.
    fn own_image() -> Vec<u16> {
        let mut name = vec![0; UNITS];
        let mut len = UNITS as u32;
        // SAFETY: the pseudohandle is always valid and `name` holds `len` units.
        unsafe {
            QueryFullProcessImageNameW(
                GetCurrentProcess(),
                PROCESS_NAME_WIN32,
                PWSTR(name.as_mut_ptr()),
                &mut len,
            )
        }
        .unwrap();
        name.truncate(len as usize);
        name
    }

    /// Whether `open` succeeds with these answers, and how many it asked for.
    fn asked(image: &[u16], answers: [Option<u32>; 2]) -> (bool, usize) {
        let mut count = 0;
        let opened = WriterProcess::open(image, || {
            count += 1;
            answers[count - 1]
        });
        (opened.is_some(), count)
    }

    #[test]
    fn a_running_process_is_held_and_its_exit_is_seen() {
        let mut writer = Writer::start();
        let id = Some(writer.child.id());
        assert_eq!(asked(&own_image(), [id, id]), (true, 2));
        let process = writer.open().unwrap();
        assert!(Some(process.id()) == id);
        assert!(process.is_active() && !process.has_exited());
        writer.end();
        assert!(!process.is_active() && process.has_exited());
    }

    #[test]
    fn a_first_answer_without_another_process_is_refused_at_once() {
        for (case, first) in [None, Some(0), Some(process::id())].into_iter().enumerate() {
            let result = asked(&own_image(), [first, first]);
            assert_eq!(result, (false, 1), "case {case}");
        }
    }

    #[test]
    fn a_process_with_another_image_is_refused_before_asking_again() {
        let mut writer = Writer::start();
        let id = Some(writer.child.id());
        let image = own_image();
        let changed = |change: fn(&mut Vec<u16>)| {
            let mut image = image.clone();
            change(&mut image);
            image
        };
        for (case, wrong) in [
            changed(Vec::clear),
            changed(|image| image.truncate(image.len() - 1)),
            changed(|image| image.push(u16::from(b'x'))),
            changed(|image| image.push(0)),
            changed(|image| image.resize(UNITS, 0)),
            changed(|image| image.resize(UNITS + 1, u16::from(b'x'))),
            // The other case of the last letter in `.exe`.
            changed(|image| *image.last_mut().unwrap() ^= 0x20),
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(asked(wrong, [id, id]), (false, 1), "case {case}");
        }
        // Only the image was at fault.
        assert_eq!(asked(&image, [id, id]), (true, 2));
        writer.end();
    }

    #[test]
    fn a_missing_or_changed_second_answer_is_refused() {
        let mut writer = Writer::start();
        let id = Some(writer.child.id());
        for (case, second) in [None, Some(0), Some(process::id()), Some(SYSTEM)]
            .into_iter()
            .enumerate()
        {
            let result = asked(&own_image(), [id, second]);
            assert_eq!(result, (false, 2), "case {case}");
        }
        writer.end();
    }

    /// Both answers match, so only a check made after the second can refuse this.
    #[test]
    fn a_process_that_exits_during_the_second_answer_is_refused() {
        let mut writer = Writer::start();
        let id = writer.child.id();
        let mut count = 0;
        let opened = WriterProcess::open(&own_image(), || {
            count += 1;
            if count == 2 {
                writer.end();
            }
            Some(id)
        });
        assert!(opened.is_none());
        assert_eq!(count, 2);
    }

    /// A handle without the right to query is neither active nor exited.
    #[test]
    fn an_unknown_state_is_neither_running_nor_exited() {
        let mut writer = Writer::start();
        let id = writer.child.id();
        // SAFETY: a successful open returns a new real handle, adopted exactly once.
        let handle = unsafe {
            let process = OpenProcess(PROCESS_SYNCHRONIZE, false, id).unwrap();
            OwnedHandle::from_raw_handle(process.0)
        };
        let process = WriterProcess { handle, id };
        assert!(!process.is_active() && !process.has_exited());
        writer.end();
        assert!(!process.is_active() && !process.has_exited());
    }

    #[test]
    fn an_exit_with_the_code_of_a_running_process_is_never_seen() {
        let mut writer = Writer::exiting_with(ACTIVE);
        let process = writer.open().unwrap();
        writer.end();
        assert!(process.is_active() && !process.has_exited());
    }
}

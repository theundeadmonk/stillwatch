# Stillwatch

A Windows x64 prototype that prints details of processes started from new or
changed executables. It uses a real-time ETW session and stores no event
history.

Build in an ordinary PowerShell terminal with stable Rust (MSVC target),
Visual Studio C++ Build Tools and the Windows SDK.

    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked
    cargo build --release --locked

From an administrator PowerShell terminal in the repository, run:

    .\target\release\stillwatch.exe

In a second terminal, run cmd.exe /c exit and look for cmd.exe and its
PID in the listener within a few seconds. Run it again: the repeat prints
nothing, because cmd.exe has not changed. Press Ctrl+C, then restart to
confirm the session was released. If forced termination leaves a session,
verify no instance is running before using logman stop Stillwatch -ets.

Only processes started while the listener runs are seen. Console output is
synchronous and may lag during bursts.

## Output

Each process start from a new or changed local executable prints one
tab-separated line (see [Executable inventory](#executable-inventory));
other process starts print nothing:

    PID  name  path  architecture  product  company  product-version  file-version  inventory

For example (tabs shown as spaces):

    4242  cmd.exe  C:\WINDOWS\System32\cmd.exe  x64  Microsoft® Windows® Operating System  Microsoft Corporation  10.0.26100.9818  10.0.26100.9818 (WinBuild.160101.0800)  new

A `-` marks a value that is missing or unreadable.
Architecture comes from the PE header machine field (x86, x64, ARM64,
ARM64EC, ARM, IA64, or the raw hex value). The other fields come from the
file's version resource; if a version string is absent, the numeric fixed
version is used instead. Control characters in resource text are replaced
and each value is limited to 256 characters.

ETW reports NT device paths such as `\Device\HarddiskVolume3\...`. These are
mapped to drive letters of local volumes (fixed, removable, CD-ROM and RAM
disk). The map is refreshed on an unmatched device path at most every
5 seconds. Files on network drives, UNC or redirector paths, volumes without
a drive letter and oversized image names are never opened, so their launches
are not reported.

Inspection is read-only and offline. The PE header is read as bytes and
version resources are loaded as data through version.dll; inspected files are
never executed. Details are read from the file on disk, so they are still
available after a short-lived process exits, but not if its file was deleted.

## Executable inventory

Stillwatch keeps an in-memory inventory of the local executables launched
during the session, holding only each path's last file stamp (size, creation
time and last write time) and file version. The inventory column reports:

- `new` the first time a path is launched,
- `changed <old> -> <new>` the first time a path is launched after its file
  changed, with the old and new file versions (`-` where a version is
  missing; plain `changed` when neither is known),
- `uncached` for a path launched after the inventory is full (see below).

A launch whose file is unchanged since its last report prints nothing, and its
file is not read again beyond the stamp check. A file replaced with identical
values for all three stamp parts is treated as unchanged.

Paths are compared case-insensitively and tracked separately, so a copy of a
program in another folder is reported as new. A launch whose file is missing,
unreadable or not a PE image prints nothing and leaves any earlier entry
unchanged, so a passing read failure is never reported as new or changed.

The inventory holds at most 10,000 distinct paths, one small entry each. It is
never trimmed during a run, so a tracked path stays silent when unchanged and
is still reported when it changes, however many other paths are launched.
When the inventory first becomes full, Stillwatch prints one warning to
stderr. After that, every launch of an untracked path that can be inspected
is reported as `uncached`, including repeats, and the path is not stored and
displaces nothing.
Nothing is stored on disk and nothing is scanned in the background: the
inventory starts empty with each run and holds only launches seen since.

## Initial Windows x64 release baseline

During a local test with 100 short-lived cmd.exe launches in 12.25 seconds,
Stillwatch used 15.625 ms of process CPU time. Sampled private memory was
5.02 MiB and the working set peaked at 9.75 MiB. No additional CPU time
was measurable during 20 seconds before or 25 seconds after the burst.
These figures exclude terminal rendering and system-wide ETW costs.
The test did not measure event loss. They predate image inspection and have
not been repeated with it.

## Image inspection timing

In a single release-mode run without ETW, reading cmd.exe, notepad.exe and
explorer.exe took 0.2 to 0.5 ms each on the first lookup, and 18.8 ms for a
SysWOW64 file that was likely not in the file cache. This was an informal
measurement and not an end-to-end listener benchmark.

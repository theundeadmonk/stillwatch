# Stillwatch

A Windows x64 prototype that prints details of newly started processes. It
uses a real-time ETW session and stores no event history.

Build in an ordinary PowerShell terminal with stable Rust (MSVC target),
Visual Studio C++ Build Tools and the Windows SDK.

    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked
    cargo build --release --locked

From an administrator PowerShell terminal in the repository, run:

    .\target\release\stillwatch.exe

In a second terminal, run cmd.exe /c exit and look for cmd.exe and its
PID in the listener within a few seconds. Press Ctrl+C, then restart to
confirm the session was released. If forced termination leaves a session,
verify no instance is running before using logman stop Stillwatch -ets.

Only new launches are shown. Console output is synchronous and may lag
during bursts.

## Output

Each process start prints one tab-separated line:

    PID  name  path  architecture  product  company  product-version  file-version  inventory

For example (tabs shown as spaces):

    4242  cmd.exe  C:\WINDOWS\System32\cmd.exe  x64  Microsoft® Windows® Operating System  Microsoft Corporation  10.0.26100.9818  10.0.26100.9818 (WinBuild.160101.0800)  new

A `-` marks a value that is missing, unreadable or not applicable.
Architecture comes from the PE header machine field (x86, x64, ARM64,
ARM64EC, ARM, IA64, or the raw hex value). The other fields come from the
file's version resource; if a version string is absent, the numeric fixed
version is used instead. Control characters in resource text are replaced
and each value is limited to 256 characters.

ETW reports NT device paths such as `\Device\HarddiskVolume3\...`. These are
mapped to drive letters of local volumes (fixed, removable, CD-ROM and RAM
disk). The map is refreshed on an unmatched device path at most every
5 seconds. Paths on network drives, UNC or redirector paths, volumes without
a drive letter and oversized image names are printed when known, but their
files are not opened, so their other fields show `-`.

Inspection is read-only and offline. The PE header is read as bytes and
version resources are loaded as data through version.dll; inspected files are
never executed. Details are read from the file on disk, so they are still
available after a short-lived process exits, but not if its file was deleted.

Up to 512 results are cached by path. Each lookup checks the file size,
creation time and last write time, and any change causes a fresh read. A file
replaced with identical values for all three would keep its old result.

## Executable inventory

The cache doubles as an in-memory inventory of executables seen during the
session. The inventory column reports:

- `new` the first time a path is seen,
- `changed <old> -> <new>` on the next launch after the file at a known path
  changed, with its old and new file versions (`-` where a version is missing;
  plain `changed` when neither is known),
- `-` for unchanged repeats and for paths that are not inspected.

Paths are compared case-insensitively and tracked separately, so a copy of a
program in another folder is reported as new. A launch whose file is missing
or unreadable is reported as `-` and keeps any earlier entry, so a passing read
failure is never reported as new or changed. Nothing is stored on disk and
nothing is scanned in the background: the inventory starts empty with each
run and holds only launches seen since. When 512 paths are held, the least
recently launched one is forgotten and reported as `new` if it starts again.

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
SysWOW64 file that was likely not in the file cache. A cached lookup took
about 18 µs, mostly the file attribute check. This was an informal
measurement and not an end-to-end listener benchmark.

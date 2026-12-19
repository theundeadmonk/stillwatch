# Stillwatch

A Windows x64 prototype that prints details of the executables of running
processes at startup, then of processes started from new or changed
executables. It uses a real-time ETW session and stores no event history.

Build in an ordinary PowerShell terminal with stable Rust (MSVC target),
Visual Studio C++ Build Tools and the Windows SDK.

    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked
    cargo build --release --locked

From an administrator PowerShell terminal in the repository, run:

    .\target\release\stillwatch.exe

Stillwatch first prints the executables of processes already running, then
waits. In a second terminal, run cmd.exe /c exit and look for cmd.exe and its
PID in the listener within a few seconds; if a cmd.exe was already running at
startup it was printed then and this start prints nothing. Run it again: the
repeat prints nothing, because cmd.exe has not changed.

## Stopping and restarting

Press Ctrl+C or Ctrl+Break to stop. Stillwatch also tries to release its ETW
session when Windows sends a console close signal. Windows limits the time
available for cleanup. Output is synchronous, so a stalled pipe can delay
process exit even after the session has stopped.

If startup reports an existing session, Stillwatch leaves it alone. Another
instance may be running, or a crash or forced termination may have left the
session behind. In an administrator PowerShell window, check all users'
processes and the session before taking action.

    Get-Process -Name stillwatch -IncludeUserName
    logman query Stillwatch -ets

If a listener is running, stop it from its own terminal. Only if you have
confirmed that the session is abandoned and belongs to Stillwatch, run
`logman stop Stillwatch -ets` and restart Stillwatch. If in doubt, leave
the session alone.

## Running processes at startup

After the ETW session starts, Stillwatch lists the processes already running
once and passes each image to the same inventory as later process starts, so
an executable is printed once whether it is first seen running at startup or
started later. Starts that occur while the list is read are held in the ETW
session buffers and processed afterwards; a very long startup listing during
a burst of process starts can fill those buffers, and the excess starts are
lost. Ctrl+C stops the listing. If the list cannot be read, a warning goes to
stderr and monitoring continues.

Each process is opened only with limited query access to read its image
name, and its handle is closed at once. No command lines or other process
memory are read. Processes that exit first, protected processes and
processes the account cannot query are skipped without notice; an ordinary
terminal sees fewer of them than an administrator terminal. Several processes
of one executable print one line, with the PID of the first one listed.
Stillwatch lists itself among the running processes. There is no later
polling, so a process that started before the session and whose executable
changes is reported only when it is started again.

## Output

Each running process at startup and each process start from a new or changed
local executable prints one tab-separated line to stdout (see
[Executable inventory](#executable-inventory)); other process starts print
nothing there. Warnings, including sampled
[failed checks](#failed-checks), go to stderr only:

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
during the session, holding only each path's last file stamp and file
version. The inventory column reports:

- `new` the first time a path is seen running at startup or launched,
- `changed <old> -> <new>` the first time a path is launched after its file
  changed, with the old and new file versions (`-` where a version is
  missing; plain `changed` when neither is known),
- `uncached` for a path launched after the inventory is full (see below).

A launch whose file is unchanged since its last report prints nothing, and its
file is not read again beyond the stamp check.

Paths are compared case-insensitively and tracked separately, so a copy of a
program in another folder is reported as new. A launch whose file is missing,
unreadable or not a PE image prints no inventory line and leaves any earlier
entry unchanged, so a passing read failure is never reported as new or
changed; it counts as a [failed check](#failed-checks) instead. A failure
stores nothing and uses no inventory space, and the next launch of the path
tries again.

The inventory holds at most 10,000 distinct paths, one small entry each. It is
never trimmed during a run, so a tracked path stays silent when unchanged and
is still reported when it changes, however many other paths are launched.
When the inventory first becomes full, Stillwatch prints one warning to
stderr. After that, every launch of an untracked path that can be inspected
is reported as `uncached`, including repeats, and the path is not stored and
displaces nothing.
Nothing is stored on disk and nothing is scanned in the background: the
inventory starts empty with each run and holds only the executables of
processes running at startup and launches seen since.

### File stamp

The stamp is read through one handle that is opened for attribute access
only, without following a final reparse point, and closed at once. It holds:

- size, creation time and last write time,
- the volume serial number and file ID, so a different file renamed or moved
  over the path is a change even with identical size and times,
- the file's update sequence number (USN), so a rewrite that keeps size and
  times, or restores them, is a change while the volume's change journal is
  active,
- when available, the ID of the change journal that issued that USN.

Any difference in any part is reported as `changed`, including a part that
becomes readable or unreadable, such as a journal being created or deleted,
or a passing failure of the ID, USN or journal query on a file that can
otherwise be read.

The USN is read per file with `FSCTL_READ_FILE_USN_DATA` and is compared on
its own. The journal ID is extra context, so that equal USNs from different
journals are told apart. Microsoft documents `FSCTL_QUERY_USN_JOURNAL` for
volume handles; Stillwatch asks it through the file's own handle instead of
opening the volume on every launch, and leaves the ID out if the query fails.
The ID is also left out when the file's USN lies outside the journal's range,
below its lowest valid USN (older than the journal) or at or past its next
USN (left from an earlier journal). Stillwatch never creates or changes a
change journal, never reads its records, and does not poll.

Limits:

- An equal stamp is evidence, not proof, of unchanged content; file contents
  are never hashed. A launch is compared only with the last stamp seen at its
  path, so any number of changes in between are reported as one `changed`.
- The USN moves when the journal records a change, not on every write; the
  file system may combine several changes while the file is open into one
  record. Stillwatch does not guarantee that every write is seen, nor that
  every file system or volume, including every ReFS version, keeps USNs.
- The USN also moves for changes that leave the content alone, such as
  security, attribute, extended attribute, stream, hard link and rename
  changes, so these can be reported as `changed` with the same version.
- On volumes without an active change journal (FAT, exFAT, a deleted journal)
  the USN is absent or does not move, and a file rewritten in place with the
  same size, creation time and last write time is treated as unchanged.
- Deleting or recreating a journal changes the stamp of each file whose USN
  or journal context changes with it, so those files are reported as
  `changed` on their next launch. If the journal ID cannot be read and a
  recreated journal happens to give a rewritten file its earlier USN, the
  rewrite is missed.
- File IDs that the file system does not provide are likewise absent and add
  no evidence.

## Failed checks

When Windows will not let Stillwatch check a local executable, a warning on
stderr says why, for example:

    Stillwatch couldn't check 'tool.exe' (PID 2048). Windows reported 'access denied'. Failed checks for this reason so far = 1. Examples are limited.

Required steps are opening the file for its attributes, reading its file
metadata, opening it for reading, and seeking to and reading its PE header.
The reason comes from the Windows error code of the step that failed:

| Reason | Cause |
|---|---|
| File or path not found | codes 2 and 3 |
| Windows reported 'access denied' | code 5 |
| File in use or locked | codes 32 and 33 |
| Unreadable | codes 23 and 30; any other error while seeking or reading the header |
| Unrecognized or incomplete header | the file ends early (including code 38) or its MZ or PE signature or header offset is not accepted |
| Unsupported file type | the attribute check found a non-regular file, such as a final symbolic link |
| Unknown reason | any other error while opening the file or reading its metadata |

These messages describe a failed check, not a judgement of the file. Code 5
does not establish a permissions problem: Windows also returns it while a
file is being deleted, and for a directory opened the way Stillwatch opens
files. A file with an unrecognized header may simply be in another format.
A recognized header, in turn, does not prove that a file is valid, safe or
the same one that ran. Missing version details alone are not a failure.

Output is sampled per reason so that bursts cannot flood the terminal. The
first failure of each reason is shown at once; after that, a failure is
shown only if at least 60 seconds have passed since that reason's last
example. Every failed check is counted, and each example carries the total
for its reason so far. When Stillwatch stops normally it prints one line of
totals per reason to stderr if any check failed.

Limits:

- The attribute check opens the final link itself. A parent folder can still
  redirect the path, and later reads can reach a different file if the path
  changes during inspection.
- Counts are attempts, not files. A program started repeatedly counts each
  time, because a failed check is retried on every launch.
- Sampling can hide a particular file name, even deliberately: a failure
  arranged to take a reason's example slot keeps a later file of that reason
  out of view for up to a minute. The totals show that more checks failed but
  cannot recover the names, and none are stored. Treat the output as sampled
  warnings, never a complete audit history.
- Only the file name is shown, never the folder, so different files can show
  the same name. Characters outside printable ASCII, quotes and backslashes
  are escaped, and names are cut to 160 characters, marked with `...`.
- Counts cover local files that reached inspection, at startup and while
  monitoring. They say nothing about launches Windows did not deliver,
  processes whose image names could not be read, or files that are not
  inspected, such as network paths.
- A launch whose stamp equals the last successful check is skipped without
  reading the file, so it cannot fail and says nothing about whether the file
  is still readable. If the version resource cannot be loaded during a check
  that otherwise succeeds, the version stays blank until the file changes.
- Warnings are written synchronously on the thread that reports launches. A
  program that captures stdout but does not read stderr can fill the stderr
  pipe and stall monitoring, which can then lose launches; read both streams.
  Ctrl+C still releases the ETW session, but the process may not exit until
  stderr is read again. A closed stderr is ignored and monitoring continues.
- The totals line is lost if the process is ended without returning
  normally, such as by a console close or forced termination, or if stderr
  is unavailable.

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

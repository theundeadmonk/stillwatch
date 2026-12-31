# Stillwatch

A Windows x64 prototype that prints details of the executables of running
processes at startup, then of processes started from new or changed
executables, and reports changes to desktop app registrations and app
packages while it runs. It uses a real-time ETW session and stores no event
history.

Build in an ordinary PowerShell terminal with stable Rust (MSVC target),
Visual Studio C++ Build Tools and the Windows SDK. The proposed minimum is
Windows 10 version 1709 x64, pending checks on older builds: Stillwatch
imports a thread function from ntdll that earlier versions lack, so it may
not start on them at all.

    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked
    cargo build --release --locked

Every build embeds the package version in stillwatch.exe; see
[Version resource](#version-resource) for the extra check that confirms it.

From an administrator PowerShell terminal in the repository, run:

    .\target\release\stillwatch.exe

Stillwatch first prints the executables of processes already running, then
waits. In a second terminal, run cmd.exe /c exit and look for cmd.exe and its
PID in the listener within a few seconds; if a cmd.exe was already running at
startup it was printed then and this start prints nothing. Run it again: the
repeat prints nothing, because cmd.exe has not changed.

While it runs without arguments, Stillwatch also prints a line when a desktop
app registration or an app package is added, changed or removed. See
[Software changes](#software-changes).

To report executable paths without opening the files, run:

    .\target\release\stillwatch.exe --paths-only

See [Paths-only mode](#paths-only-mode). To also look for broad write
grants in the permissions of each executable inspected, run:

    .\target\release\stillwatch.exe --file-permissions

See [File-permissions mode](#file-permissions-mode). To also look for broad
grants on each executable's folder and file that could together replace it,
run:

    .\target\release\stillwatch.exe --permissions

See [Permissions mode](#permissions-mode). To list desktop app
registrations once and exit, without monitoring, from an ordinary terminal,
run:

    .\target\release\stillwatch.exe --registered

See [Registered software](#registered-software). To list them with the
version values that each installer recorded and their types, run:

    .\target\release\stillwatch.exe --registered-details

See [Registered version details](#registered-version-details). To print them
again whenever they change, until you press Ctrl+C, run:

    .\target\release\stillwatch.exe --watch-registered-details

See [Watching version details](#watching-version-details). To list the
app packages of your own account once and exit, also without monitoring, run:

    .\target\release\stillwatch.exe --packages

See [App packages](#app-packages). To list the names ending in `.exe`
directly in one folder on a local NTFS disk once and exit, without opening
the files, run:

    .\target\release\stillwatch.exe --candidates "C:\Tools"

See [Candidate names](#candidate-names). To list them, once, in one folder
and in the folders below it, by relative path, run:

    .\target\release\stillwatch.exe --candidate-tree "C:\Tools"

or, for up to 16 folders in one pass, each quoted separately:

    .\target\release\stillwatch.exe --candidate-tree "C:\Tools" "D:\Portable Apps"

See [Candidate tree](#candidate-tree). Stillwatch accepts no arguments,
exactly `--paths-only`, exactly `--file-permissions`, exactly
`--permissions`, exactly `--registered`, exactly `--registered-details`,
exactly `--watch-registered-details`, exactly `--packages`, exactly
`--candidates` followed by one folder, or exactly `--candidate-tree`
followed by 1 to 16 folders. Earlier versions ignored arguments; any other
argument, a repeated switch, a combination or a typo now prints a usage
message and exits with an error before any work starts.

## Stopping and restarting

Press Ctrl+C or Ctrl+Break to stop. Stillwatch also tries to release its ETW
session when Windows sends a console close signal. Windows limits the time
available for cleanup. Output is synchronous, so a stalled pipe can delay
process exit even after the session has stopped. Without arguments,
Stillwatch also waits up to 5 seconds for
[software monitoring](#software-changes) to end once the session has stopped.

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
lost. Any [warning about lost events](#lost-events) then follows only after
the listing. Ctrl+C stops the listing. If the list cannot be read, a warning
goes to stderr and monitoring continues.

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
nothing there. Without arguments, lines that start with `software` instead of
a PID are mixed in between, with [columns of their own](#software-changes).
Diagnostics, including sampled
[failed checks](#failed-checks) and [lost events](#lost-events), go to
stderr only. In [file-permissions mode](#file-permissions-mode), each line on
stdout also has a tenth column, which can hold a warning, and in
[permissions mode](#permissions-mode) also an eleventh. The nine columns are:

    PID  name  path  architecture  product  company  product-version  file-version  inventory

For example (tabs shown as spaces):

    4242  cmd.exe  C:\WINDOWS\System32\cmd.exe  x64  Microsoft® Windows® Operating System  Microsoft Corporation  10.0.26100.9818  10.0.26100.9818 (WinBuild.160101.0800)  new

A `-` marks a value that is missing or unreadable.
Architecture comes from the PE header machine field (x86, x64, ARM64,
ARM64EC, ARM, IA64, or the raw hex value). The other fields come from the
version resource embedded in the file; if a version string is absent, the
numeric fixed version is used instead. Control characters in resource text
are replaced and each value is limited to 256 characters.

Spaces around a version string are removed before that limit applies, so
padding neither hides nor cuts a version. A longer one is shown as its first
253 characters and `...`. A version string can also end in `...` itself, and
the line does not tell the two apart. Product and company names are cut at
256 characters without a mark, and spaces before a name count towards them.

While a file is reported, Stillwatch also holds both version strings as they
are stored, from each string table it looks in, with marks for text that was
shortened or otherwise altered for display, or that looks malformed. So a
shortened version is told apart from one that ends in `...` there. This is
an internal step: nothing prints, saves or otherwise uses them yet, and they
are dropped after the report. Other languages and string tables are only
noted as present. If the version data cannot be read completely, as
described below, none of it is held.

The version resource is resource type 16, ID 1, in the language-neutral
version if there is one, else US English, else the lowest language ID.
Strings come from the first of up to eight declared translations that has
them, then from the common tables 040904b0, 040904e4, 04090000 and
000004b0. Key names are compared ignoring ASCII case. Separate language
resource (MUI) files are never consulted, so a file that keeps its version
strings only there shows them as `-`. Embedded values are self-declared by
the file and prove nothing about its origin.

If the version data is malformed, ambiguous, unsupported or exceeds the
reading limits below, the line is still printed with the architecture and
`-` for all four version fields, followed by a sampled
[incomplete version check](#failed-checks) warning on stderr. Earlier
version details are never carried over to such a line. A file without any
version resource is a complete check with `-` fields and no warning.

ETW reports NT device paths such as `\Device\HarddiskVolume3\...`. These are
shown as drive paths, and only files on disk volumes reached through a drive
letter are checked, as described in [Path checks](#path-checks). Files on
network drives, UNC or redirector paths and drive letters that are not
present are never opened and their launches are not reported. Other local
paths that cannot be checked safely are reported as failed checks.

Inspection is read-only. The PE header and version resource are read as
bytes by Stillwatch itself; inspected files are never loaded or executed.
Details are read from the file on disk, so they are still available after a
short-lived process exits, but not if its file was deleted.

A file is checked in two steps. A probe opens it for its attributes only,
reads its [file stamp](#file-stamp) and closes it at once; a launch whose
stamp equals the recorded one ends there without reading the file. Otherwise
the file is opened once for reading, and its stamp, its PE header and
version resource, and its stamp again are all read through that one handle.
Unless that first stamp equals the probe's in every part, the check fails as
"File changed during check" before any of the file's contents are read, so
a file replaced between the probe and the read with a different stamp is
not reported in place of the one probed. The stamp recorded and the details
printed come from the same file, even if its name changes to point
elsewhere during the check. If the two stamps read through the handle
differ, or the file ends before its recorded size, the check also fails as
changed. A failed check records nothing, and the next launch of the path
tries again. Both opens
are made in the checked parent folder (see [Path checks](#path-checks)),
leave a final symbolic link or other reparse point unfollowed and ask
Windows not to recall remote content; a directory, a final reparse point,
or a file marked offline or recalled on data access is never read. These
flags do not guarantee that opening a file stays offline: a file system
filter can still act on the open.

While the reading handle is open, other programs can read, rename and
delete the file, but cannot open it for writing; a program that already has
it open for writing makes the check fail as in use. The handle is closed
before anything is printed. Each check reads at most 256 KiB in at most 32
regions and 64 read calls, at most 4,096 resource directory entries, 96
sections and 512 version resource nodes, and a version resource of at most
65,535 bytes. The PE header must start within the first 1 MiB.

## Path checks

Stillwatch never opens an image name as given. It first resolves it to a
drive path and a list of names below a disk volume, and refuses anything it
cannot check safely before opening a file.

- Drive letters are mapped by reading the first NT device each one maps to.
  Only a mapping to exactly `\Device\HarddiskVolume` followed by digits is a
  disk volume. Drive types are not queried. The map is refreshed at most
  every 5 seconds, on an unmapped `\Device\HarddiskVolume` name or on any
  lookup after a drive letter was found mapped to another volume.
- Accepted names are NT device paths on a mapped disk volume, drive paths
  such as `C:\dir\a.exe`, optionally prefixed by `\??\` or `\\?\`, and
  `\SystemRoot\` paths, which use the Windows folder Windows reports and
  never an environment variable.
- UNC paths in any form, names under `\Device\Mup` and
  `\Device\LanmanRedirector`, drive letters mapped to them, drive letters
  that are not present, and other namespaces such as `\\.\` or volume GUID
  names are skipped silently.
- Other `\Device\` names, unmapped disk volumes, drive letters mapped to
  anything else (such as a CD-ROM, RAM disk, substituted folder or another
  redirector), and drive letters whose mapping cannot be read are refused
  as failed checks.
- The image name and the drive path it expands to may each be at most
  1,024 UTF-16 units, with at most 64 names below the volume root, each of
  1 to 255 units. A name must not be empty, `.` or `..`, end in a space or
  dot, or contain `/`, `:` (so no alternate data streams), `*`, `?`, `"`,
  `<`, `>`, `|` or control characters. Names are never trimmed or
  normalized. A name such as `CON` is an ordinary name in its folder.

Before opening anything, Stillwatch checks again that the drive letter
still maps to the same volume. If it does not, the path is refused and
the map is refreshed on a later lookup. It then opens the volume root and each
folder on the path in turn, relative to the folder before it, without
following any reparse point and asking Windows not to recall content.
Each folder is opened for its attributes only and must be a plain
directory: a folder that is a link, junction, mount point or other reparse
point, or is marked offline or recalled on data access, stops the walk
before anything inside it is looked up. While a check runs, its thread
asks Windows to show cloud placeholders as reparse points, so files and
folders of cloud sync roots are seen as such; the thread's previous setting
is restored before anything is printed. The file is then probed and, if
needed, read through opens of its single name in the last folder, which is
closed as soon as the reading handle is open. At most two handles are held
at a time.

A refused path counts as "Path could not be checked safely", as does an
ETW image name that has no terminator in Stillwatch's 1,024-unit buffer or
is not valid UTF-16; such a name is shown as a file without a name. An
image name too long for that buffer cannot be read and is skipped without
a warning, as before. Errors Windows reports while opening a folder, such
as access denied or not found, keep their usual reasons.

This deliberately gives up some rows:

- Programs in linked or mounted folders, and anywhere under a cloud sync
  root, are refused even when their files are fully local. This includes
  programs on a Desktop or Documents folder redirected to a sync root.
- A folder whose attributes the account cannot read stops the walk with
  "access denied", even if the file itself is readable. Some packaged or
  protected apps can be missed this way.
- Deep or unusual names, and volumes that are not disk volumes, are refused.
- Each check opens every folder on the path, including for unchanged
  repeats, so deep paths cost more.

Limits:

- The mapping is checked at one point in time. A drive letter can still be
  reassigned after the check, and a disk volume can itself be stored
  remotely, such as on iSCSI or a virtual disk on a share.
- Each folder is checked when it is opened. A folder renamed after its
  check is still read, so its file can be shown under the old path. An
  ordinary file replaced between the probe and the read is refused as
  changed if its stamp differs from the probe's, but read as found if it is
  equal, as for one with the same size and times that no file ID or USN
  tells apart.
  A folder or file retagged in place after its check, mounted volume
  changes, file system filters, projected file systems and other callbacks
  on open are not guarded against.
- Showing placeholders relies on Windows and the cloud filter. Stillwatch
  does not claim that every network request, recall or redirection is
  avoided, nor that the bytes read are the ones that ran.

## Executable inventory

Stillwatch keeps an in-memory inventory of the local executables launched
during the session, holding only each path's last file stamp and file
version. The inventory column reports:

- `new` the first time a path is seen running at startup or launched,
- `changed <old> -> <new>` the first time a path is launched after its file
  changed, with the old and new file versions (`-` where a version is
  missing; plain `changed` when neither is known),
- `uncached` for a path launched after the inventory is full (see below).

A line with an incomplete version check is recorded like any other, with
`-` as its file version, so `changed 1.0 -> -` can follow a version that was
known before. Its unchanged repeats stay silent, and the next change of the
file is checked again.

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

The probe and the reading handle each read the stamp as described in
[Output](#output): both stamps read through the reading handle must equal
the probe's, and only then is the stamp recorded. It holds:

- size, creation time and last write time,
- the volume serial number and file ID, so a different file renamed or moved
  over the path is a change even with identical size and times, when IDs
  are available and differ (a file system can reuse the ID of a deleted
  file),
- the file's update sequence number (USN), so a rewrite that keeps size and
  times, or restores them, is a change while the volume's change journal is
  active,
- when available, the ID of the change journal that issued that USN.

Stamps are compared in two ways, and any difference in any part counts,
including a part that becomes readable or unreadable, such as a journal
being created or deleted, or a passing failure of the ID, USN or journal
query on a file that can otherwise be read:

- Across launches, a new probe's stamp is compared with the recorded one. A
  difference leads to an inspection, which prints a `changed` row if it
  succeeds.
- Within one inspection, both stamps read through the reading handle are
  compared with the probe's. A difference fails that check as "File changed
  during check", with nothing printed or recorded.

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
- A probe that differs from the recorded stamp followed by a read of the
  recorded file (recorded A, probe B, read A) used to stay silent; it now
  fails as changed and A stays recorded. A later launch that finds A stable
  stays silent, and one that finds B stable is reported once.
- A file that changes between the probe and the read, such as during
  repeated updates, or while a first launch or a scanner changes its
  metadata and so its USN, loses its row for that launch, or for every
  launch while this keeps happening. If the file ID, USN or journal ID can
  be read through one handle but persistently not through the other, every
  check of that file fails and it is never reported.
- The data open, and in the permission modes its request to read the file's
  permissions, happen before the comparison, so a replaced file is still
  opened before it is refused. Without a USN, as on FAT or exFAT, which have
  no change journal, a replacement with the same size and times is caught
  only if a file ID is available and differs. The comparison does not
  prevent remote opens, nor show that the file read is the one that ran.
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

## Paths-only mode

With `--paths-only`, Stillwatch never opens an executable, any folder on its
path or its volume to inspect it, even when the name looks local. It applies
the same [path checks](#path-checks) to image names as text, using only the
names Windows reports, the drive letter mappings and the Windows folder.
There is no fallback: if a name cannot be resolved, no file is opened
instead. At startup it prints a notice to stderr that file inspection and
change detection are off. Running without arguments is unchanged, and still
opens files with the limits described above, including redirection that a
file system filter or bind link can apply to an open.

Each running process at startup and each process start whose resolved path
has not been printed before prints one line with the same nine columns.
The architecture and the four version fields are always `-`, and the last
column is `path only`:

    4242  cmd.exe  C:\WINDOWS\System32\cmd.exe  -  -  -  -  -  path only

A path is a sighting of a name, not a check of a file. Stillwatch makes no
claim about where the file is stored, whether it exists or can be read,
which file ran, what Windows itself does to start the process, where output
is redirected, or what the started program does on the network. No row
is marked `new`, `changed` or plain `uncached`, since no file is checked.
The only other status is `path only uncached`, described below: the path
set is full and the path is printed without being tracked.

- Paths are kept in memory as in the [inventory](#executable-inventory),
  compared case-insensitively, at most 10,000 of them. A later start of a
  tracked path prints nothing, even if the file was replaced, and names
  that differ only in case share an entry, so one can hide another. After
  the set is full, Stillwatch prints the same one-time warning, and each
  start of an untracked path prints `path only uncached`.
- The path is shown as resolved from the image name. It may be stale, a
  virtual or linked location, or one of several names for the same file,
  such as a hard link or short name.
- Paths that the default mode would fail to read, such as missing,
  inaccessible or linked locations, are printed, so output can include
  sensitive folder and file names. In the name and path columns only, each
  control character, U+2028, U+2029 and each Unicode bidirectional control
  (U+061C, U+200E, U+200F, U+202A to U+202E and U+2066 to U+2069) is shown
  as a space. Paths are compared as reported, before this replacement.
- The same names are skipped or refused as in the default mode: UNC and
  network paths, drive letters that are not present, and other namespaces
  print nothing, while unsupported or unmapped volumes, substituted drives,
  drive mappings that changed and unusual names are counted as "Path could
  not be checked safely", as is an image name from Windows that is too
  long or not valid text. That is the only failed check in this mode: no
  file is opened, so no file check can fail, and no version check runs,
  so no incomplete version check is reported.

## File-permissions mode

With `--file-permissions`, Stillwatch monitors and inspects executables as
without arguments, with the same ETW access, inventory, failed checks and
limits, and adds a tenth column to every line: what the executable's own
permissions (its DACL) show about broad write grants. Running without
arguments, `--paths-only`, `--registered` and `--packages` are unchanged.
At startup it prints a notice to stderr that summarizes the limits below.

    PID  name  path  architecture  product  company  product-version  file-version  inventory  file-permissions

The last column is one of:

| Value | Meaning |
|---|---|
| `warning: broad file write grant` | a rule allows Everyone, Authenticated Users or BUILTIN\Users to overwrite the file's data (`FILE_WRITE_DATA`), and no applicable deny rule removes it |
| `warning: broad append grant` | the same for appending data (`FILE_APPEND_DATA`), when no such overwrite grant remains |
| `warning: unrestricted file DACL` | the file has no DACL at all (a null DACL), which places no restriction on access |
| `file permissions unknown` | the permissions could not be read or decoded, or deny rules remove every right that a broad rule grants |
| `no matching broad file grant` | none of the rules checked grants these rights to those three groups |

In every column of a line in this mode, each control character, U+2028,
U+2029 and Unicode bidirectional control is shown as a space, as in
[paths-only mode](#paths-only-mode), so such characters in a path or
version resource cannot add a column or line or reorder how a line is
displayed. Ordinary text, including text that looks like a label, is shown
as it is.

A warning is evidence of a broad rule, not of malware, not that the file was
or will be changed, and not that a particular account can write it. No value
means the file is clean or safe: `no matching broad file grant` says nothing
about other accounts or groups, including administrators, the owner,
INTERACTIVE, local or domain groups and individual users, nor about other
ways to change the file, such as through its folder, changing its
permissions or owner, deleting or renaming it. Actual access also depends
on each user's token, group memberships, rule order, integrity levels,
read-only attributes, locks and policy, none of which are evaluated, and no
write is ever attempted.

How permissions are read:

- They are read only when a file is inspected: when its probe stamp does
  not match the inventory, or its path is not tracked because the inventory
  is full, in which case each sighting is inspected again. An unchanged
  repeat of a tracked path still has its stamp read by the probe, as in the
  default mode, but no permissions are read. They are read only after the
  reading handle's stamps equal the probe's and the file was read, so a file
  refused as changed has none read. This is not a watch for permission
  changes: a change to permissions alone may or may not move the
  [file stamp](#file-stamp), so it may not produce a new line. Nothing about
  permissions is stored in the inventory.
- When a file is inspected, and only if the probe handle's volume reports a
  local disk device not marked remote, the file is opened for reading as
  usual with `READ_CONTROL` also requested, in the same checked parent
  folder and with the same flags. Requesting it can produce audit events
  where file access auditing is configured. If Windows refuses that open as
  access denied, the file is opened once more with the ordinary access,
  through the same parent folder, and the column shows `file permissions
  unknown`. That second open can find a different file if the name changed
  in between; as usual, its first stamp must equal the probe's or the check
  fails as changed, with no further open. Any other open failure is the
  ordinary failed check.
- After the file was read and its stamp checked, the same handle is checked
  again for a local disk device and for a file system that keeps
  persistent ACLs. Then only the DACL is requested once, into a fixed
  4,096-byte buffer; the owner, group and audit (SACL) parts are not. No
  privilege is enabled, no account or group name is looked up, and the
  folder is not queried. The handle is then closed as usual.
- The rules are decoded as bytes by a narrow reader of the documented
  self-relative layout. Allow and deny rules for a single account or group
  are supported; inherited rules count, and inherit-only rules are skipped.
  An applicable deny rule for anyone, in any position, removes each of the
  two rights it names from the broad grants; if that leaves none of the
  rights they grant, the result is unknown rather than no match. A
  conditional allow rule is ignored only if it cannot grant either right;
  its condition is never evaluated. Any other rule type, generic or
  `MAXIMUM_ALLOWED` rights on a rule that applies, more than 128 rules, a
  larger descriptor, or anything malformed or unexpected makes the whole
  result unknown, even after a broad grant was found.

Limits: the device checks are filters, not proof of local storage. A
virtual, remote-backed or filtered disk, a bind link or other redirection
can still affect the opens, as in the default mode. The permissions are
those of the file read through that handle when it was read, which may not
be the file that was launched, and they can change at any time afterwards.
The containing folder is not checked, so a file that cannot be overwritten
may still be replaceable through its folder; see
[permissions mode](#permissions-mode). Opening each executable is needed,
as in the default mode.

## Permissions mode

With `--permissions`, Stillwatch does everything `--file-permissions` does,
with the same tenth column, and adds an eleventh: what the permissions of
the executable's folder and of the file itself show about broad grants that
could together replace the file. The folder is the one the file was opened
through, the last folder of the checked walk from the volume root, or the
volume root itself for a file directly in it. `--file-permissions` and the
other modes are unchanged. At startup it prints a notice to stderr that
summarizes the limits below.

    PID  name  path  architecture  product  company  product-version  file-version  inventory  file-permissions  replacement

The last column is one of:

| Value | Meaning |
|---|---|
| `warning: broad replacement grants` | the same one of Everyone, Authenticated Users or BUILTIN\Users is allowed to add a file to the folder (`FILE_ADD_FILE`) and to delete the file, either through the folder (`FILE_DELETE_CHILD`) or through the file's own `DELETE` right, with no conflicting rule for those rights |
| `no matching broad replacement grants` | none of those three groups may add a file to the folder, or none may delete the file by either route |
| `replacement permissions unknown` | the evidence could not be read, was not supported, or did not settle it |

Both warnings can appear on one line. Rules are compared only within one
group: if one group may add a file and only another may delete it, the
result is unknown, because Stillwatch does not know whether one user is in
both. For the same reason a real overlap of groups can be missed. Adding
a file alone, deleting alone, reading and writing the file's data alone
never produce this warning; writing is the tenth column's. Hidden
characters are shown as spaces in every column, as in file-permissions
mode.

Like the tenth column, this is evidence of broad rules, not of malware,
not that the file was or will be replaced, and not that a particular account
can replace it. Only the immediate folder is considered; its parent
folders, the owner, `CREATOR OWNER`, `WRITE_DAC` and `WRITE_OWNER`,
read-only attributes, sharing and locks, tokens, integrity levels,
administrator rights, traversal and other policy are not. No replacement is
ever attempted.

How permissions are read:

- On every check of a path, including unchanged repeats, the walk opens
  that last folder asking also for `READ_CONTROL` and for synchronous I/O
  (`SYNCHRONIZE`), with the same sharing and flags otherwise. Folders
  above it are opened as in the default mode. Requesting that access
  happens before the probe and so before Stillwatch knows whether the file
  changed; it can produce audit events, break opportunistic locks or wait
  on other programs, and some file systems or filters can refuse it with
  an error other than access denied, which then fails the check where
  file-permissions mode would succeed. If Windows refuses it as access
  denied, the folder is opened once more with the ordinary access, by the
  same name in the same parent folder; its permissions are then not read
  and the column shows `replacement permissions unknown`.
- When a file is inspected, it is probed and opened as in file-permissions
  mode. If the probe handle's volume reports a local disk and the folder's
  open was allowed to read its permissions, the folder handle stays open
  until both assessments are done, so at most two handles are held: the
  folder and the file. Otherwise it is closed once the file is open, as in
  file-permissions mode. Only if the
  probe handle's volume reports a local disk, and after the file was read
  and its stamp checked, the file handle's volume reports a local disk
  with persistent ACLs, are any permissions read; otherwise both columns
  are unknown. The file's DACL is read first, if its open was allowed to,
  then the folder's, if its open was allowed to and its own volume checks
  pass. Each is requested once into the same kind of fixed 4,096-byte
  buffer, and decoded by the same reader, with the same limits, as in
  file-permissions mode. Nothing is opened again by name for them.
- An unreadable or undecodable file DACL leaves the file's delete route
  unknown, but a folder that alone allows the same group to add and delete
  still warns. An unreadable folder always gives unknown.
- For each of the three rights, a broad grant together with an applicable
  deny rule for anyone, or a conditional allow rule touching that right,
  makes that right unknown; the other route can still decide. A deny rule
  with no broad grant of that right counts as no grant. A conditional rule
  touching only `DELETE` does not change the tenth column. A folder with
  no DACL (a null DACL) allows all three groups every right; an empty DACL
  allows nothing.

Limits: the folder's permissions are read after the file was inspected,
through the handle of the folder the file was opened through, not the folder
now at that path; the folder and file are read one after the other, not at
once, and either can be moved, renamed or changed at any time.
The file that was launched, and what a later process sees at the path, may
differ. Holding the folder handle a little longer than file-permissions
mode can briefly delay an updater that renames or deletes that folder.
Permission changes alone may not be noticed, as in file-permissions mode.

## Registered software

`stillwatch.exe --registered` reads the desktop app registrations that
installers leave under `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
prints one line per registration, then exits. It needs no elevation, starts
no ETW session, and opens no executable, folder or path named in the
registry. It never writes to the registry, expands or resolves a value,
runs a command it finds, or loads another user's registry. It is a separate
one-shot command: monitoring, the inventory and failed-check counts are
untouched.

A registration says what an installer recorded. It does not prove that the
program is still installed, does not match any executable Stillwatch sees,
and its version is the version the installer registered, not a file
version. Hidden components, entries without a name and repeated names are
all listed: nothing is filtered, merged or sorted.

Three sources are read in this order, each once, with a fixed label pair:

- `machine` `64`: the machine key in the 64-bit registry view.
- `machine` `32`: the machine key in the 32-bit registry view.
- `user` `shared`: the key of the account running the command, shared by
  both views. Running as another account lists that account's entries.

The output is tab-separated text with LF line breaks and a header line:

    scope  view  key  name  publisher  registered_version  install_location  system_component

`key` is the registration's subkey name, which identifies it together with
`scope` and `view`. `name`, `publisher`, `registered_version` and
`install_location` are the `DisplayName`, `Publisher`, `DisplayVersion` and
`InstallLocation` string values, taken literally: a `%...%` variable is
shown as written, never expanded. `system_component` is the
`SystemComponent` value in decimal. A `1` is a flag the installer set to
report the registration as a system component. Unlike the monitoring rows, a blank cell
means the value is absent, empty or unusable, never `-`.

- Every text cell is escaped to printable ASCII with Rust's
  `char::escape_default`: backslashes, quotes, tabs, line breaks, other
  control characters and every non-ASCII character are shown as escapes,
  such as `\\`, `\t` or `\u{e9}`, so a path like `C:\Apps` prints as
  `C:\\Apps` and localized names are less readable. A leading `=`, `+`, `-`
  or `@`, after any spaces, is also shown as a Unicode escape. Treat every
  cell as untrusted text and prefer a plain text viewer; the escaping is not
  a promise that spreadsheet programs open the file safely.
- The output names installed software and install folders, which can
  include user names and other private details. Share it with care.
- Values are limited to 512 UTF-16 units for the name and publisher, 128
  for the version and 2,048 for the install location. A text value that is
  not `REG_SZ` or `REG_EXPAND_SZ`, is longer, is not valid UTF-16 or contains
  a NUL before its end, a `SystemComponent` that is not a 4-byte DWORD or
  an empty string, or a value that cannot be read is left blank and counted.
  The other cells of that registration are kept.
- Each source lists at most 8,192 subkeys and 8 MiB of rows. A source with
  exactly 8,192 subkeys, or with rows that fill exactly 8 MiB, is still
  complete. Any subkeys or rows past a limit are omitted and counted as a
  gap, and the list for that source ends at a complete row. Subkey names that are empty,
  truncated, contain a backslash or are not valid UTF-16 are skipped
  without being opened.
- The registry is read live, not as a snapshot. A registration that is
  added, removed or changed during the pass can be missed, listed twice or
  show values from different moments. A key deleted while it is read is
  dropped and counted. Each source key and subkey is opened with
  `REG_OPTION_OPEN_LINK`, so a registry link at that final key is opened as
  the link itself and its target is never read. A linked source or subkey
  can then show as empty or blank. Windows still resolves the fixed path
  that leads to each source key, and Stillwatch cannot rule out a registry
  link along that path.

A missing source is normal and lists nothing. A missing or empty value is
also normal and leaves its cell blank. A source has a gap when it cannot be
opened, a subkey is skipped, a value is rejected or cannot be read, subkeys
or rows past a limit are omitted, or listing stops on an error. Each source
with a gap gets one stderr line with fixed labels, counts and any Windows
error number. The line never includes a key name or value. Here is an
example.

    Stillwatch: incomplete registrations from machine/64: keys skipped = 1, values omitted = 2.

The exit code is 0 when every source was read in full, including empty
sources and sources that reach a limit exactly. It is 2 when the pass
finished with any gap. Every row written on exit
2 is complete and still usable, but the list is incomplete. A value that is
always malformed, or a subkey removed during the pass, can return 2 every
time. If stdout cannot be written, Stillwatch stops at once, prints
`Stillwatch: could not write the registration list.` and exits with 1, as
it does for a usage error. Output is synchronous, so a stalled pipe delays
the exit.

### Registered version details

`stillwatch.exe --registered-details` prints the same list with nine more
columns, to look into a version that seems wrong. It shows each recorded
version value as it is, with its type, and tells a missing value from an
empty or unusable one. It reads the same sources with the same rights,
privacy notes and limits as `--registered`, and four more values of each
registration. `--registered` does not read those four values. Monitoring
without arguments does, but [never prints them](#watching-version-details).

The first eight columns are those of `--registered`, unchanged. After them
come:

    registered_version_state  version_state  version_value  version_major_state  version_major  version_minor_state  version_minor  windows_installer_state  windows_installer

`registered_version_state` is about the `DisplayVersion` value shown in
`registered_version`. The other pairs are the state and the content of the
`Version`, `VersionMajor`, `VersionMinor` and `WindowsInstaller` values. A
state is one of:

| State | Meaning | Cell |
| --- | --- | --- |
| `dword` | A 4-byte little-endian `REG_DWORD`; never for `DisplayVersion` | Unsigned decimal |
| `sz` | A `REG_SZ` text | The text, blank if empty |
| `expand_sz` | A `REG_EXPAND_SZ` text, not expanded | The text, blank if empty |
| `absent` | The key has no such value | Blank |
| `too_long` | More than 128 UTF-16 units of text, or any value larger than the 258 bytes read | Blank |
| `unreadable` | Windows returned another error, such as access denied | Blank |
| `invalid` | Another type or size, invalid UTF-16, or a NUL before the end | Blank |

For example, for a made-up registration (tabs shown as spaces, blank cells
as `""`):

    machine  64  ExampleApp  Example App  Example Ltd  1.2.3.4  ""  ""  sz  dword  16908291  dword  3  sz  04  absent  ""

Here the three version values disagree with the registered version, or hold
less of it. Stillwatch shows that and does not choose between them.

- `version_value` is shown undecoded. Windows Installer packs a version into
  that number: the high byte, the next byte and the low 16 bits, so 16908291
  would be 1.2.3, without a fourth part. That is its convention, not a rule for
  other installers, so Stillwatch does not apply it. Nor does it check that
  `version_major` and `version_minor` hold the first two parts.
- Text keeps its spaces and leading zeros and is escaped like every other
  cell. `windows_installer` can be any number or text. Neither it nor any
  other value proves which installer was used, that the program is still
  installed, or that two versions are the same.
- Only the five values with a state are explained. A blank `name`,
  `publisher`, `install_location` or `system_component` can still be absent,
  empty or unusable. A subkey that is skipped has no row, so only the count on
  stderr shows it.
- `absent` is about the key as it was opened. If that key is a registry link,
  its target may have the value.
- Each value is read once, not all at the same moment. The list does not say
  when it was read, and nothing is stored or kept up to date.

Gaps, stderr lines and exit codes are those of `--registered`. Each
`too_long`, `unreadable` or `invalid` value counts once as omitted, and the
rest of its row is kept. `absent` and empty values are not gaps. The added
cells count toward the 8 MiB of rows. So this command can exit with 2, or
reach that limit sooner, where `--registered` exits with 0.

## Software changes

Run without arguments, Stillwatch also watches the desktop app registrations
that [`--registered`](#registered-software) lists and the app packages that
[`--packages`](#app-packages) lists, and prints one line to stdout for each
one that is added, changed or removed while it runs. The switches do not
include this: `--paths-only`, `--file-permissions` and `--permissions` print
launches only. The lines are mixed with the launch lines, always whole, and
have these eleven tab-separated columns:

    software  change  scope  source  old key  new key  name  publisher  old version  new version  component

For example (tabs shown as spaces, blank cells as `""`):

    software  changed  machine  registry64  ExampleApp  ExampleApp  Example App  Example Ltd  1.0  1.1  ""
    software  changed  current  package  Example.App_1.0.0.0_x64__8wekyb3d8bbwe  Example.App_1.1.0.0_x64__8wekyb3d8bbwe  Example.App  8wekyb3d8bbwe  1.0.0.0  1.1.0.0  ""

The first column tells them apart from launch lines, which start with a PID.
`change` is `added`, `changed` or `removed`. The four sources are `machine`
`registry64` and `machine` `registry32`, the machine key in both registry
views, `current` `registry-user`, the key of the account running Stillwatch,
and `current` `package`, the [app packages](#package-changes) of that account.
If you elevate with the credentials of another account, that is the other
account, not the one signed in. No other account is watched.

- For a registration, the keys are the names of its subkey. An added line has no
  old key or version and a removed line no new ones. A removed line shows the
  name, publisher and component last read. A new spelling of a key that
  differs only in letter case is the same registration and prints nothing by
  itself.
- A change of the name, publisher, version or component prints a line, so
  `changed` can show the same version twice. All direct registrations are
  included, also those marked as components. Four more version values are read
  and kept in memory, but make no line; see
  [Watching version details](#watching-version-details). Other values, such as
  the install location, are not read.
- Cells hold the same values, limits and escapes as in
  [Registered software](#registered-software), except that `component` is only
  ever `0`, `1` or blank. Any other number is treated as malformed. A blank
  cell means that the value is absent or empty. In a removed line, blank name,
  publisher, version and component cells can also mean that Stillwatch never
  managed to read that registration.
- The lines name software being installed and removed, which is private. Share
  them with care. Stillwatch stores nothing, sends nothing, and never writes to
  the registry, runs a command it finds or loads another user's registry.

What was registered at startup is never printed. Each source is first read in
silence, and stderr says when it is known:

    Stillwatch: watching software for the account running Stillwatch and machine-wide registrations.
    Stillwatch: software baseline ready (machine/registry64).

Up to the limits below, the rest is about the three registry sources. A source
that cannot be read fully, or keeps changing while it is read, is reported once
as incomplete, and once as restored when that is over:

    Stillwatch: software information incomplete (machine/registry64).
    Stillwatch: software information restored (machine/registry64).

Meanwhile the registrations that can be read are still followed, but nothing
is reported as removed unless a complete list, read while nothing changed,
no longer has it and its key no longer opens. Until a source was read
completely once, it prints no lines at all.

- Windows tells Stillwatch when a source changes. It then waits 150 ms and
  reads that source again. There is no polling: a source that is complete is
  not read until it changes. Errors that may pass, including denied access,
  are retried after 1 second, then less and less often, at least once a
  minute. Each retry reads the whole source again. While retries continue, a
  change is read after 1 second instead of 150 ms.
- A registration that cannot be read keeps the values last read, if any, and
  leaves its source incomplete. If access to it is denied, it is retried as
  above, since Windows may not signal that permission was granted. If it has a
  malformed value or is a registry link, it is not read again until the source
  changes.
- A registration that could not be read when it was first seen is filled in
  without a line once it can be. If it appeared while Stillwatch was running,
  its `added` line is therefore never printed. Only after an error that may
  pass, other than denied access, is it left out and still reported as added
  once it can be read.
- While a source has a subkey name that cannot be decoded, removals from that
  source are not reported.
- Each source keeps at most 8,192 registrations and 8 MiB of text, without the
  four [version details](#watching-version-details), which add at most 1.5 KiB
  of text to each registration. Past
  either limit, the source is incomplete and its changes are not reported
  until it is within them again.
- Each key on the way to a source is opened separately and must not be a
  registry link. Otherwise that source is incomplete.

Limits:

- A line describes what the registry held, or what Windows listed, when it was
  read. It does not prove that an installer succeeded or finished, that files
  exist, or when exactly the change happened, and it is not matched to any
  launch. One installation
  can print several lines, for example an `added` line with blank cells
  followed by a `changed` line.
- Only differences between two readings are seen. A registration that is
  added and removed again, or changed and changed back, in between is missed.
  Changes made while Stillwatch is not running are never reported.
- Programs that do not register themselves and other accounts are not covered.
- One thread watches all four sources. If Windows is slow to list the
  packages, the other software lines wait, but launches do not.
- The software lines share stdout and stderr with the rest. If a reader
  stops reading either, both kinds of lines can stall, launches can be lost
  and exit can be delayed. If stdout is closed, Stillwatch stops.
- If this part fails, launches are still monitored and stderr has one of these:

      Stillwatch: software monitoring unavailable.
      Stillwatch: software monitoring stopped unexpectedly.
      Stillwatch: software monitoring did not stop within 5 seconds.

### Watching version details

Run without arguments, Stillwatch also reads the `Version`, `VersionMajor`,
`VersionMinor` and `WindowsInstaller` values of each registration, with their
types, whenever it reads a source. It keeps only what it last read, in memory,
and prints none of it. A change or an unusable value there makes no software
line, does not make a source incomplete and is not retried.

`stillwatch.exe --watch-registered-details` shows what such reading finds. It
is a separate command that watches the same three registry sources by itself,
with the same waits, retries and limits. It cannot show what another running
Stillwatch has in memory, which may have been read at other moments. It needs
no elevation, starts no ETW session, reads no app packages and prints no launch
or software lines. It never writes to the registry and stores nothing. It runs
until Ctrl+C ends it.

The output is tab-separated text with LF line breaks and a header line:

    event  scope  source  key  registered_version  registered_version_state  version_state  version_value  version_major_state  version_major  version_minor_state  version_minor  windows_installer_state  windows_installer

`scope`, `source` and `key` are those of the software lines. The rest are the
values and states of
[Registered version details](#registered-version-details), escaped in the same
way. For example, for a made-up registration (tabs shown as spaces, blank cells
as `""`):

    observed  machine  registry64  ExampleApp  1.2.3.4  sz  dword  16908291  dword  3  sz  04  absent  ""
    observed  machine  registry64  ExampleApp  1.2.3.4  sz  unreadable_stale  ""  dword  3  sz  04  absent  ""
    removed  machine  registry64  ExampleApp  ""  ""  ""  ""  ""  ""  ""  ""  ""  ""

- An `observed` line comes with the first accepted reading of a registration,
  and then only when a value or state in it differs from the last one. Nothing
  is printed for a source until it was read completely once, while nothing
  changed. Then each registration that could be read has a line. A change of
  only the name, publisher, component or the spelling of the key prints none.
- A `removed` line has blank cells after the key. It comes only once the
  registration is shown to be gone, as for the software lines, and only if it
  was read before.
- If the name, publisher, `DisplayVersion` or component of a registration is
  unusable, or it cannot be opened, that reading does not count and prints
  nothing, also when it works again with the same values. `--registered-details`
  can still list the rest of such a registration.
- Each of the four other values can fail on its own: `too_long`, `unreadable` or
  `invalid`. With `_stale` after it, an earlier value of the same name under
  that key is still kept in memory. That value is never shown, and is no part of
  the present reading. It may even be of another program that used the same key
  name before. It is forgotten once the value is read again or absent, or the
  registration is removed. If the key is deleted during these reads, all four
  are `unreadable`.
- A failed value is not retried by itself. It is read again only with its
  source, after a change there or when something else is retried. Windows may
  not signal that access was granted.
- This is a list of readings, not a complete record or a snapshot. The values
  of a line are read one after another. Changes between two readings are
  missed, a line does not say when anything changed, and the last line of a key
  may be out of date, above all while its source is incomplete.
- No value proves which installer was used or that a program is still
  installed. Stillwatch does not interpret or choose between them.
- The lines name installed software, which is private. Share them with care.

The notices about each source are printed to stderr as described above. If a
line cannot be written, Stillwatch prints
`Stillwatch: could not write the registration details.` and exits with 1. A
closed reader is noticed only at the next line, and one that stops reading
stalls the command. If watching fails, stderr says that software monitoring is
unavailable or stopped unexpectedly, and the exit code is 1 as well. Ctrl+C
ends the process at once, so the last line can be incomplete. Before printing
anything, the command re-enables Ctrl+C in case the program that started it
left it ignored. If that fails, it says so and exits with 1.

### Package changes

App packages of the account running Stillwatch are read as by
[`--packages`](#app-packages), with the same package types and text limits. The
publisher name is not used. The notices are the same as above, with
`(current/package)`.

- The keys are full names, which contain the version. The name is the package
  name, not the title in the Start menu, `publisher` is the publisher ID, and
  `component` is always blank.
- An update replaces one full name with another. It is one `changed` line if
  the old version was the only one of its family, package types, architecture
  and resource ID, and the new one is too. Otherwise, or if another version
  may have been there too without being readable, there is a line for each
  version that was added or removed.
- Windows writes events about deployments of any account to the
  `Microsoft-Windows-AppXDeploymentServer/Operational` log. Stillwatch
  subscribes to new ones and takes each only as a hint to read its own
  packages again. It does not read what an event says and never changes the
  log. It reads the packages once there was no hint for 350 ms, or 2 seconds
  after the first one.
- Hints can be missing. So 15 minutes after the last complete list, Stillwatch
  subscribes anew and reads the packages again. Lists that cannot be used do
  not put this off. If this one cannot be used either, the next one is due
  15 minutes later. Time that the computer sleeps can delay this.
  Registrations are not read again like this.
- If the log is disabled or the subscription fails, the source is incomplete.
  Stillwatch tries to subscribe again after 1 second, then less and less
  often, at least once a minute, and reads the packages as soon as that works.
  Until then it only reads them at startup and every 15 minutes, even if a list
  fails. New packages are still reported then, but removed or replaced ones
  only after hints are back, as the list may have been read in the middle of a
  change.
- The shorter delays below only apply while the subscription works. A list that
  ends with an error, or during which there was a hint, is not used at all.
  After an error, it is read again after 1 second, then less and less often, at
  least once a minute. After three lists in a row with a hint,
  the source is incomplete and the next ones are delayed in the same way.
- A package with malformed data, or that Windows fails to describe, leaves the
  source incomplete and keeps what was last read. Others are still followed,
  but no removals are reported meanwhile, and no version change if that
  package could be of the same family. A new package that cannot be read is
  reported as added once it can be, and not at all if it is gone before that.
  After a failure, the packages are read again up to 7 times within about
  2 minutes, otherwise after the next hint or 15 minutes.
- If a package has no usable full name, version changes of others wait too. If
  that was so in the first list, new packages are recorded without a line, up to
  and including the first later list, read with a working subscription, in which
  all have a name. Any of them could be the one that had none. For the same
  reason, an update in that time only shows the old version as removed. Other
  data that cannot be read does not prolong this.
- If Windows listed any package before, an empty list is not believed. The
  source is then incomplete and keeps what it had.
- At most 8,192 packages are kept. Past that, the source is incomplete and its
  changes are not reported until it is within the limit again.
- A line says that the account's list changed. It does not show whether the
  package came from the Store, whether it was installed for other accounts, or
  whether it can be launched.

## App packages

`stillwatch.exe --packages` asks Windows once, through the WinRT
`PackageManager`, for the app packages registered to the account running
the command, prints one line per package, then exits. It is meant for an
ordinary terminal and uses only that account's own rights: it never asks
for or drops elevation. Run from an administrator terminal that uses
different administrator credentials, it lists the packages of that other
account instead. It starts no ETW session, never lists other accounts, and
never opens a package folder, manifest or file, looks up app names, or
installs, removes or changes a package. It is a separate one-shot command:
monitoring, the inventory, failed-check counts and `--registered` are
untouched.

A package line says what Windows reports for the account at that moment.
It does not match any executable Stillwatch sees, and says nothing about
trust, origin or whether an app can be launched. Several versions of one
family, the same version for several architectures, and resource packages
are all listed: nothing is filtered, merged or sorted. Several versions of
a family do not mean several copies of one app are installed.

The query asks for main, framework, bundle, resource and optional packages,
named one by one. The Windows default omits some of these, and legacy
Windows Phone XAP packages are not included. The output is tab-separated
text with LF line breaks and a header line:

    package_type  full_name  family_name  name  publisher  publisher_id  architecture  resource_id  package_version

- `package_type` joins the package's type flags that are set, in the order
  `framework`, `bundle`, `resource`, `optional`, with `+`, such as
  `resource+optional`. A package with none of them set is `main`. `main`
  does not mean the package holds an app that can be launched.
- `full_name`, `family_name`, `name`, `publisher`, `publisher_id` and
  `resource_id` are the package identity strings exactly as Windows reports
  them, escaped as below. Stillwatch does not split or check their syntax.
  `resource_id` is often blank.
- `architecture` is `x86`, `x64`, `arm`, `arm64`, `neutral`, `x86a64` (x86
  on Arm64) or `unknown`, or the value Windows reports in decimal for an
  architecture added later.
- `package_version` is the package identity version as
  `Major.Minor.Build.Revision` in decimal. It is the version in the package
  identity, not a file version and not the version an installer registered.

Treat every cell as untrusted text. The text cells are escaped to printable
ASCII exactly as in [Registered software](#registered-software), including
the escape of a leading `=`, `+`, `-` or `@`. The output names the
software of the account and its publishers, which can be private. Share it
with care.

- The identity strings are limited to the Windows SDK maximums in UTF-16
  units: 127 for the full name, 64 for the family name, 50 for the name,
  8,192 for the publisher, 13 for the publisher ID and 30 for the resource
  ID. A string that is longer, contains a NUL or is not valid UTF-16, a
  value that cannot be read, or an empty identity string other than the
  resource ID is left blank and counted. The other cells of that package
  are kept. A package whose identity or full name is unusable is skipped
  and counted. A `resource_id` that Windows reports as empty is normal and
  not a gap. A blank `resource_id` can also be an omission, but omissions
  are only counted in total.
- If any type flag cannot be read, `package_type` is left blank and counted,
  never assumed to be `main`. On an older Windows build that lacks a flag,
  every type is then blank and the pass reports gaps.
- One pass reads at most 8,192 packages, including skipped ones, and writes
  at most 8 MiB of rows after the header. Reaching a limit exactly is not a
  gap: a list of exactly 8,192 packages, or rows that fill exactly 8 MiB, is
  still complete. After the 8,192nd package, Stillwatch only asks Windows
  whether another follows, without reading it, and reports the limit if one
  does. The package whose row would pass 8 MiB is read but not printed, and
  the pass stops there and reports the limit. Only complete rows within the
  limit are printed, and only their blank values and the skipped packages
  are counted. These limits bound Stillwatch's own work, not the memory or
  time Windows needs to answer the query.
- The list is read live, not as a snapshot. A package that is added,
  removed or updated during the pass can be missed, listed twice or show
  values from different moments.
- Stillwatch itself makes no network request. Windows may start a package
  or deployment service on demand to answer the query (unverified), and
  Stillwatch cannot vouch for what Windows does internally.

The header is always printed, even when Windows cannot be asked at all. A
pass has a gap when a package or value is omitted because it could not be
read or was invalid, when a package or row beyond a limit stops the pass,
or when setup, activation, the query or reading the list fails. Only these
last failures stop the pass at once, without retry, and the rows already
printed are kept. A pass with gaps gets one stderr line with fixed labels, counts,
where it stopped and Windows error codes in hexadecimal, never package text
or Windows error messages. Access denied is named. Here is an example.

    Stillwatch: incomplete package list: listing stopped at query (error 0x80070005, access denied).

The exit code is 0 when the list was read in full, including an empty list
and a list that reaches a limit exactly. It is 2 when the pass had any gap.
A refused query is never shown as an empty list. If stdout cannot be
written, Stillwatch stops at once, prints `Stillwatch: could not write the
package list.` and exits with 1, as it does for a usage error. Output is
synchronous, so a stalled pipe delays the exit. The proposed Windows 10
version 1709 minimum has not been tested for this command.

## Candidate names

`stillwatch.exe --candidates "C:\Tools"` lists, once, the names ending in
`.exe` directly in one folder, then exits. It is meant for an ordinary
terminal and uses only the rights of the account running it: it never asks
for elevation. It starts no ETW session and leaves monitoring, the
inventory, failed-check counts, `--registered` and `--packages` untouched.

Only names are listed. No file in the folder is opened, read, checked for
a valid header or version, or run, and no subfolder is entered. A name
proves neither a valid executable nor an installed program, and a file
named otherwise can still be run. Scripts, archives and their contents are
not considered.

### The folder

The folder is one absolute drive path below a root, such as `C:\Tools`.
Give it in double quotes without a final backslash: in `"C:\Tools\"` the
backslash escapes the closing quote, and the folder then arrives with a
stray quote and is refused. One final backslash is otherwise accepted.
Roots, relative names, UNC and device paths, forward slashes, empty, `.`
or `..` names, streams, wildcards, quotes, control characters and names
ending in a space or dot are refused, as are more than 1,024 UTF-16 units
in the whole argument, more than 64 names or a name longer than 255 units.
These checks are made on the text alone; a refused folder prints the usage
message and exits with 1 before anything is opened. The current folder is
never used and nothing is looked up by Win32. Stillwatch does not expand
environment variables, so `%TEMP%` that reaches it is a literal name.

Before anything on the path is opened, Stillwatch writes and flushes this
notice to stderr, and stops with exit code 1 if it cannot:

    Stillwatch: candidate list. Only names visible in the folder are listed. No file in it is opened, read or run, so a name proves neither a valid executable nor an installed program. Opening and listing the folder can still reach a storage provider or remote storage behind a local-looking path. Use only a folder you know is local.

A successful write cannot prove that anyone read the notice, for example
when stderr is not connected.

The drive letter must map to a disk volume (`\Device\HarddiskVolume` and
a number). Network drives, substituted drives and other mappings are
refused. The folder is then reached as in [Path checks](#path-checks): from
the volume root, one name at a time, asking Windows not to follow links or
recall cloud content, with each folder, the volume root and the folder
itself required to be a plain folder: not a file, linked, mounted, offline
or recalled on access. If the last name is a file, it can be opened, as
the access to list a folder also allows reading a file's data, but it is
then refused by its attributes before anything is listed or read. Every
handle on the way must report a local disk, and the volume root and the
folder must report NTFS, removable NTFS disks included. ReFS, Dev
Drives, exFAT and FAT32 are refused in this first version. The drive
letter must still map to the same volume once the folder is open. Only
the folder itself is opened to list it; the folder handle is kept for the
whole pass, so a folder renamed during it is still the one listed.

These checks and requests do not guarantee physical locality, that no
network, storage provider or link is involved, or that nothing is
recalled. Windows can redirect a local-looking path through a bind link,
virtual disk or filter, which is not visible to these checks, and listing
a folder can involve a storage provider. Device and file system checks are
made on handles that are already open. Use the command only on a folder
you know is local.

### Output

The output is one column of text with LF line breaks and the header
`candidate_name`, printed only once the folder checks passed:

    candidate_name
    setup.exe
    \u{3d}calc.exe

Each name is printed once per directory entry, without its folder, in the
order Windows returns, and escaped to printable ASCII exactly as in
[Registered software](#registered-software), including the escape of a
leading `=`, `+`, `-` or `@`. Nothing is sorted or merged: hard links are
separate names, and names differing only in case are kept. Treat every
name as untrusted text. Names of software can be private; share the
output with care.

- A name qualifies by ending in `.exe`, ignoring ASCII case, the name
  `.exe` itself included. Hidden and system files are included.
- Folders, `.` and `..` are ignored, even if a folder's name ends in
  `.exe`. Other names not ending in `.exe` are ignored.
- A name longer than 255 UTF-16 units, not valid UTF-16, or failing the
  name checks above, such as one ending in a dot or space or holding a
  control character, is skipped and counted, whatever it ends in.
- A `.exe` entry marked as a link, app execution alias, offline, a cloud
  placeholder or recalled on open or data access, a device or virtual is
  skipped and counted. In a directory listing the recall-on-open flag
  shares its value with a flag for extended attributes, so a file with
  extended attributes may be skipped too. Skipping favours ordinary local
  files over listing every launchable name and cannot prove the other
  names are local.

The listing is live, not a snapshot. Names added, removed or renamed
during the pass can be missed, repeated or stale.

### Limits, exit codes and stopping

One pass processes at most 100,000 directory entries, of every kind, and
writes at most 8 MiB of rows after the header, line breaks included.
Windows returns entries in batches, so a pass can fetch more entries than
it processes. Reaching a limit exactly is not a gap: after the 100,000th
entry Stillwatch only asks whether another follows, and a row that would
pass 8 MiB is not printed. These limits bound Stillwatch's own work, not the
time Windows needs.

A pass that is not interrupted ends with one stderr line of counts and,
if it stopped early, why, with a hexadecimal status code when one is
available; never a name. For example:

    Stillwatch: candidate list complete: 12 listed, 0 skipped.
    Stillwatch: incomplete candidate list: 0 listed, 0 skipped, stopped: folder open failed (status 0xC0000022, access denied).

The exit code is 0 when the folder was listed to its end with nothing
skipped, including an empty folder. It is 2 when an entry was skipped, the
folder was refused or could not be opened or listed, a reply was malformed
or a limit stopped the pass; rows already printed are kept. It is 1 for a
usage error, a setup failure, or when stdout or stderr cannot be written
or flushed. A stdout failure stops the pass at once and is summarized as
`Stillwatch: could not write the candidate list` with the counts; a
failed notice stops before anything is opened, and a failed summary turns
any other code into 1. Output is synchronous, so a stalled pipe
delays the exit, and the last row of a broken write may be incomplete.

Ctrl+C and Ctrl+Break end the process through the Windows default
handler. Before writing the notice, Stillwatch re-enables Ctrl+C in case
the program that started it disabled it, and exits with 1 if that fails.
A stopped pass prints no summary, its last row may be incomplete and its
exit code is not one of the above, so treat its output as incomplete. A
process without a console, or with console input disabled, may have to be
stopped by other means. The proposed Windows 10 version 1709 minimum has
not been tested for this command.

## Candidate tree

`stillwatch.exe --candidate-tree "C:\Tools"` lists, once, the names ending
in `.exe` in one folder and in the folders below it, each by its path
relative to that folder, then exits.
`stillwatch.exe --candidate-tree "C:\Tools" "D:\Portable Apps"` does the
same for each of 1 to 16 folders in turn, in argument order, in one pass
with one header, one summary and shared limits. Like `--candidates`, it
runs from an ordinary terminal with the rights of the account running it,
never asks for elevation and starts no ETW session. `--candidates` itself
is unchanged: it takes exactly one folder and never enters a subfolder.

Entries listed as files are never opened to identify them, read, checked
or run, as with `--candidates`, so a name proves neither a valid
executable nor an installed program. Two opens can still touch a file, as
described below: a file given by mistake as the selected folder, and a
folder replaced by a file before it is opened. Folders are opened and
listed, which reaches more of the disk, and possibly more storage
providers or remote storage, than `--candidates` does: use it only on a
folder tree you know is local. Relative names of software and folders can
be private; share the output with care.

### The selected folders and the folders below them

Each folder argument is checked exactly as in [The folder](#the-folder),
with the same limits of 1,024 UTF-16 units, 64 names and 255 units per
name. All of them are checked before anything is opened: no folder, more
than 16, any argument that fails these checks, wherever it is, or any
other argument after `--candidate-tree`, a switch included, is refused with
the usage message and exit code 1. Earlier versions refused a second
valid folder this way; now each extra valid folder deliberately asks for
another walk, and so more folders opened and listed. The same drive and
volume checks apply, and each selected folder is reached and checked as for
`--candidates`: if it names a file, that file can be opened with the access
that also allows reading its data, then refused by its attributes before
anything is read, as a `skipped_folder` row at `.`.

Give each folder as its own quoted argument, without a final backslash:
`"C:\Tools" "D:\Portable Apps"`, not `"C:\Tools\"`, and not one
argument holding a list. Nothing is split at commas or semicolons, and no
wildcard, variable or response file is expanded. Stillwatch only sees the
arguments the shell delivers: an unquoted path with a space arrives as two
arguments and is refused at the second, and Windows PowerShell 5.1 can
silently drop an empty or `$null` argument and expands an array into
separate arguments. An empty argument that does arrive is refused. The
count in the notice and the root numbers below are of the arguments
received, which may differ from what was typed. Sixteen folders of the
longest allowed path can exceed the 8,191-character line limit of
`cmd.exe`; use smaller groups there. No shell is guaranteed to deliver
every argument intact, and there is no fallback or way to resume.

Before the drive is looked up, Stillwatch writes and flushes a notice to
stderr, and stops with exit code 1 if it cannot. For one folder it is
unchanged:

    Stillwatch: candidate tree. The folder and the folders below it are opened and listed, and the relative paths of candidate names and of gaps are printed; they can be sensitive. Listed files are not opened, read or run, so a name proves neither a valid executable nor an installed program. Opening and listing folders can still reach a link, storage provider or remote storage behind a local-looking path. Use only a folder tree you know is local.

For 2 to 16 folders, with the number of folder arguments received, for
example 2:

    Stillwatch: candidate tree. The 2 starting folders and their subfolders will be opened and listed in argument order, with shared limits. Earlier folders take priority. Overlapping selections can repeat results. Relative paths of candidates and gaps can be sensitive. Listed files are not opened, read or run. Names alone do not confirm valid executables or installed programs. Opening and listing folders can reach links, storage providers or remote storage behind local-looking paths. Choose only trees you know are local.

Selected folders are walked one after another, never in parallel. Each is
reached and checked afresh, its drive looked up again even when an earlier
folder was on the same drive, and walked with its own stack, depth and
relative path; all its folders are closed before the next one is opened.
Only the output, the shared limits and the counts for the summary carry
over. Duplicate, case-variant, nested and overlapping selections are each
walked on their own when reached, within the shared limits: nothing is
merged, sorted, canonicalized or removed, so the same file can be listed
more than once. A folder selected inside another is checked as a selected
folder, under the rules for one, which can differ from how it is checked
as a folder below another. Each further folder, repeats included, can open
and list more of the disk.

Each folder below the selected one is opened by its single checked name
relative to its already open parent, never by a full path, with the same
requests not to follow links or recall cloud content. Such requests cannot
guarantee that no link is involved. It is checked more strictly than the
selected folder, in two steps:

1. It is opened for its attributes only, and must be a plain folder, not
   marked as linked, offline, recalled on open or data access, a device or
   virtual; on a local disk reporting NTFS; with the selected folder's
   volume serial number, and a file ID that is neither zero nor all ones.
   In a folder's attributes the recall-on-open flag shares its value with
   a flag for extended attributes, so a folder with extended attributes
   may be skipped too.
2. While that handle stays open, the folder is opened again through it,
   with an empty relative name, to list it. The listing handle must pass
   the same checks and report the same volume serial number and file ID.

A folder replaced by a file between listing and opening is opened, for its
attributes only, then refused by them before any listing access is asked
for; its data is not read. A folder renamed or replaced after the first
check is still the one listed. No other way to list a folder is tried: if
the second open is refused, unsupported by a file system filter or a
Windows version, or any check fails, the folder is a gap. The empty-name
second open works on the NTFS systems tested; that it works on every
Windows build or with every filter is not claimed.

These are consistency checks on handles that are already open, not proof
of locality or containment. Opening a folder can still reach a bind link,
filter, storage provider or remote storage before any check is made, a
risk tracked in issue #11, and the risk grows with every folder opened. A
plain folder found at a name when it is opened is accepted, even if it
replaced the one listed.

### Output

The output is tab-separated text with LF line breaks and three columns.
The header is printed once per pass, once setup succeeds, before the first
selected folder is opened, so a refused folder still has one:

    root_number	kind	relative_path
    1	candidate	setup.exe
    1	candidate	bin\\=calc.exe
    1	candidate	\u{2d}x\\b.exe
    1	skipped_folder	cache
    1	invalid_entry	.

`root_number` is the position of the selected folder among the folder
arguments received, from `1` to `16`, in decimal without padding: `1` for
a single folder, whose output is unchanged. For example, with three
folders, the second missing and the third empty:

    root_number	kind	relative_path
    1	candidate	setup.exe
    2	skipped_folder	.

A refused or missing folder is a `skipped_folder` row at `.` with its own
number, and the pass goes on with the next; an empty folder, or one with no
candidate or gap, prints no row, and the numbers of later folders do not
change. `relative_path` is relative to the folder with that number, and is
escaped as a whole, exactly as names are in
[Candidate names](#candidate-names), so each backslash is doubled and only
a leading `=`, `+`, `-` or `@` of the whole path is escaped. `.` is the
selected folder itself; no absolute path, and no folder argument, is
printed, so relate each row to the arguments by its number. `kind` is one
of:

- `candidate`: a file whose valid name ends in `.exe`, ignoring ASCII case,
  not marked as above. Hidden and system files are included.
- `skipped_file`: a file whose valid name ends in `.exe`, marked as linked,
  an app execution alias, offline, a cloud placeholder, recalled on open or
  data access, a device or virtual.
- `skipped_folder`: a folder not listed, or not listed to its end: marked,
  below the depth limit, refused by a check, or failing to open or list, or
  with a malformed listing reply. Rows already printed for it are kept, so
  its coverage is partial. Hidden and system folders, and folders whose
  names end in `.exe`, are entered like any other.
- `invalid_entry`: an entry, file or folder, whose name is longer than 255
  UTF-16 units, not valid UTF-16, or fails the name checks of
  [The folder](#the-folder). The row names the folder holding it; the name
  itself is never printed.

There is one row per skipped entry; nothing below a skipped folder is
estimated. Other names, `.` and `..` are ignored. Rows come in argument
order, then in listing order, depth first: a folder's rows come where it
is listed. Nothing is sorted or merged: each hard link is a separate name,
and overlapping selections can repeat rows under different numbers. The walk is live, not
a snapshot: names and folders added, removed, moved or renamed during it
can be missed, repeated or stale, and a moved folder can take part of the
tree outside the selection while it is listed. Treat every path as
untrusted text, never as an instruction to open it.

### Limits, exit codes and stopping

At most 32 folders are open for listing at once, the selected folder
included, each with its own 32 KiB batch, so at most 1 MiB of batches. A
folder below the 32nd is a `skipped_folder` and its parent continues. Paths
are relative: a relative path holds at most 32 names, 8,191 UTF-16 units,
whatever the length of the selected folder's own path.

One pass, all its selected folders and the trees below them together,
processes at most 100,000 directory entries, of every kind, and writes at
most 8 MiB of rows after the header, of every kind, root numbers, tabs and
line breaks included, as `--candidates` does. The limits are shared, not
given to each folder: earlier folders take priority, and a large early
folder can use them up before later folders or siblings. Reaching a limit
exactly is not a gap. At the output limit exactly, later folders are still
walked, and the pass completes if they need no row. At the entry limit
exactly, with a folder argument left, the pass stops before that folder,
which is not opened, as none of its entries could be read. Past either
limit the pass stops: nothing is printed for the entries and folders not
reached, and a row that does not fit, a gap included, is neither printed
nor counted. With one folder, where it stopped is not printed; with
several, the summary gives the number of the folder it stopped in or
before. There is no way to resume. These limits are for one manual
inspection, not a complete disk inventory: run the command again on
smaller folders, or on the folders not attempted, instead. They bound
Stillwatch's own work, not the time Windows or a provider needs. Each
selected folder also takes up to 65 opens to reach, outside these limits.

A pass that is not interrupted ends with one stderr line: the number of
candidates, the number of gaps (every row other than `candidate`), the
reason for the first gap, and the reason the pass stopped, if it did, with
a hexadecimal status code when one is available; never a path. For one
folder it is unchanged, for example:

    Stillwatch: candidate tree complete: 12 candidates, 0 gaps.
    Stillwatch: incomplete candidate tree: 3 candidates, 2 gaps, first gap: folder reopen failed (status 0xC0000043), stopped: record limit reached.

For several folders, it also gives `roots attempted: K of N`, where N is
the number of folder arguments received and folders K+1 to N were not
attempted; the number of the folder holding the first gap; and the number
of the folder the pass stopped during, or, at the entry limit exactly
between folders, before. For example:

    Stillwatch: candidate tree complete: 3 candidates, 0 gaps, roots attempted: 2 of 2.
    Stillwatch: incomplete candidate tree: 1 candidate, 1 gap, roots attempted: 3 of 3, first gap at root 2: folder open failed (status 0xC0000034, not found).
    Stillwatch: incomplete candidate tree: 2 candidates, 0 gaps, roots attempted: 1 of 3, stopped before root 2: record limit reached.
    Stillwatch: incomplete candidate tree: 1 candidate, 1 gap, roots attempted: 3 of 4, first gap at root 1: linked or marked entry, stopped during root 3: record limit reached.
    Stillwatch: could not write the candidate tree: 2 candidates, 0 gaps, roots attempted: 1 of 3, stopped before root 2: record limit reached.

Counts are singular for one, as in `1 candidate, 1 gap`. There is one
summary per pass, never one per folder. The exit code is 0 only when every
selected folder was listed with no gap. It is 2 for any gap, a refused
selected folder or a limit. It is 1 for a usage error, a setup failure, or
when stdout or stderr cannot be written or flushed, which takes priority:
a stdout failure stops the pass at once, with no further folder attempted,
and is summarized as `Stillwatch: could not write the candidate tree` with
the counts and the reason for the first gap already found, if any; for
several folders also with the folders attempted and, if a limit was
reached before a failed final flush, where it stopped. Stopping, Ctrl+C and
stalled output behave as in [Candidate names](#candidate-names). While a
pass is stalled, its open folders stay open, which can delay renaming or
deleting them.

## Failed checks

When Windows will not let Stillwatch check a local executable, a warning on
stderr says why, for example:

    Stillwatch couldn't check 'tool.exe' (PID 2048). Windows reported 'access denied'. Failed checks for this reason so far = 1. Examples are limited.

Required steps are opening each folder on the path and reading its
attributes, opening the file for its attributes, reading its file
metadata, opening it for reading, seeking and reading through that handle,
and reading the DOS header, a PE header offset from 64 bytes to 1 MiB, the
PE signature and the two-byte machine field. A file that ends just after the
machine field still gives its architecture, with an incomplete version
check. The reason comes from the Windows error code of the step that failed:

| Reason | Cause |
|---|---|
| File or path not found | codes 2 and 3 |
| Windows reported 'access denied' | code 5 |
| File in use or locked | codes 32 and 33 |
| Unreadable | codes 23 and 30; any other error while seeking or reading, or too many short reads before the machine field |
| Unrecognized or incomplete header | the file is too short for the required header (including code 38) or its MZ or PE signature or header offset is not accepted |
| Unsupported file type | a non-regular file, such as a directory, a final symbolic link or other reparse point, or a file marked offline or recalled on data access |
| File changed during check | the first stamp read through the reading handle differs from the probe's, the stamps read before and after the file's contents differ, or the file ended before its recorded size |
| Unknown reason | any other error while opening the file or a folder on its path, or reading their metadata |
| Path could not be checked safely | a path refused by the [path checks](#path-checks), such as a linked, cloud or offline folder on the path, an unusual or unsupported name, or a drive mapping that changed |

An incomplete version check is not a failed check: the launch's line was
printed. It has its own sampled warning and total, for example:

    Stillwatch couldn't fully check 'tool.exe' (PID 2048). Version check incomplete (inventory row emitted). Incomplete version checks so far = 1. Examples are limited.

The warning follows the printed line and is skipped if output stopped first.

These messages describe a failed check, not a judgement of the file. Code 5
does not establish a permissions problem: Windows also returns it while a
file is being deleted, and for a folder on the path whose attributes the
account cannot read. A file with an unrecognized header may simply be in another format.
A recognized header, in turn, does not prove that a file is valid, safe or
the same one that ran, nor that the file named still holds what was read.
Missing version details alone are not a failure.

Output is sampled per reason so that bursts cannot flood the terminal. The
first failure of each reason is shown at once; after that, a failure is
shown only if at least 60 seconds have passed since that reason's last
example. Every failed check is counted, and each example carries the total
for its reason so far. When Stillwatch stops normally it prints one line of
totals per reason to stderr if any check failed, and a separate total of
incomplete version checks if there were any.

Limits:

- Both opens leave the final link itself unfollowed, and a linked parent
  folder is refused, but see the limits of the [path checks](#path-checks).
  The details describe the file the reading handle opened, which may no
  longer be the one launched, nor the one the name points to afterwards. A program writing the file through a shared writable
  mapping, or a file system with weak stamps, can still change its content
  unnoticed during a check.
- A file's own writers, and a rename of the folder that contains it, can be
  refused while it is being read. Paths are compared case-insensitively, so
  names differing only in case in a case-sensitive folder share an entry.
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
  monitoring, and refused paths. They say nothing about launches Windows did
  not deliver (see [Lost events](#lost-events)), processes whose image names
  could not be read, or files that are skipped, such as network paths.
- A launch whose stamp equals the last successful check is skipped without
  reading the file, so it cannot fail and says nothing about whether the file
  is still readable. If the version resource cannot be read completely during
  a check that otherwise succeeds, the version stays blank until the file
  changes. Local files with a visible reparse point, such as some hydrated
  cloud files or deduplicated files, are refused as unsupported, and files
  below a folder with one are refused as unsafe paths.
- Warnings are written synchronously on the thread that reports launches. A
  program that captures stdout but does not read stderr can fill the stderr
  pipe and stall monitoring, which can then lose launches; read both streams.
  Ctrl+C still releases the ETW session, but the process may not exit until
  stderr is read again. A closed stderr is ignored and monitoring continues.
- The totals line is lost if the process is ended without returning
  normally, such as by a console close or forced termination, or if stderr
  is unavailable.

## Lost events

Windows drops events when the ETW session's buffers are full, for example
during a burst of process starts or while Stillwatch is held up by a slow
check or a stalled pipe. In every monitoring mode, when Windows reports lost
events or real-time buffers, Stillwatch prints a warning on stderr and
continues:

    Stillwatch: Windows reported lost ETW events or buffers, so process launches may be missing. Monitoring continues. This warning is limited to one per 60 seconds.

The first report is shown at once; after that, one is shown only if at least
60 seconds have passed since the last warning, whichever kind it is. When
Stillwatch stops its session normally and Windows counted any loss, it also
prints one line of totals to stderr, for example:

    Stillwatch: Windows reported ETW losses this session, possibly from shutdown and not a count of missed launches: events lost = 12; real-time buffers lost = 0.

Limits:

- Windows delivers its reports among the other events, so a warning can come
  well after the loss. Reports not yet processed when Stillwatch stops are
  dropped, though the totals can still include those losses.
- The totals are Windows' own counts of events and of buffers, two different
  units. They can include losses during shutdown, and they do not say how
  many launches were missed, or which.
- A lost start event is not recovered. The startup listing or a later launch
  that is delivered can still reveal the executable, which is then printed
  only if it is new or changed, as usual.
- No warning and no totals do not guarantee that nothing was missed.
- The totals line can be missing after a console close or forced
  termination, if the session was stopped externally or could not be stopped
  completely, or if stderr is unavailable.

## Version resource

The build script embeds a standard Windows version resource, in US English
(040904B0), in every build of stillwatch.exe, including debug, check,
clippy and test builds. Its only version source is the package version in
Cargo.toml:

- FileVersion and ProductVersion are the exact package version, including
  any pre-release and build metadata, such as `0.2.0-rc.1+abc`.
- The fixed file and product versions are major.minor.patch.0, such as
  0.2.0.0. The pre-release flag is set only for a pre-release version and
  the debug flag is never set.
- ProductName and FileDescription are Stillwatch, InternalName is
  stillwatch and OriginalFilename is stillwatch.exe. CompanyName is empty,
  so no publisher is claimed.

The build fails, rather than leaving the version out, if any of these
holds:

- The host or target is not x86_64-pc-windows-msvc.
- A major, minor or patch number is above 65535, the Windows limit.
- The package version is longer than 256 characters, the most Stillwatch
  shows, or holds a character other than an ASCII letter, digit, `.`, `+`
  or `-`.
- The resource compiler fails or cannot be found.

The build uses rc.exe from the newest Windows 10 or later SDK registered
on the machine: the versioned `bin\10.x\x64` folder under the registry's
KitsRoot10, named for the lexicographically highest `lib\10.x` folder
with the Universal CRT. It does not look on PATH, in environment
variables, in an unversioned bin folder or in older SDKs. If none is
found, install or repair the Windows SDK with the Visual Studio
Installer.

To confirm the embedded version after the release build, run from the
repository:

    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File scripts\check-version.ps1

The script finds the package version and target\release\stillwatch.exe
with `cargo metadata`. To check a different file, such as one built with
another target directory, add `-Path` and its path. It reads the file with
Windows' FileVersionInfo, then runs one ignored unit test that reads the
same file with the Stillwatch reader, and fails unless both match and the
test passed. Neither runs the executable. The test needs the file named in
the STILLWATCH_VERSION_CHECK_EXE environment variable and fails without
it, so avoid running all ignored tests with `cargo test -- --ignored`.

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
measurement and not an end-to-end listener benchmark. It predates reading
the version resource directly and has not been repeated since.

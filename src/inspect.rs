//! Read-only, offline inspection of executable images named by ETW.
//!
//! In paths-only mode nothing on an image's path is opened: names are only
//! resolved and checked as text against the drive letter mappings.
//!
//! Files are only opened for reading. The PE header and embedded version
//! resource are parsed as bytes through one handle. Nothing is executed.
//!
//! A file is reached from its disk volume's root one checked name at a time,
//! and the walk stops at a linked folder or a folder marked as cloud or
//! offline content before looking inside it.
//!
//! In file-permissions mode the data handle of a file on a local disk also
//! asks to read the file's permissions, which are assessed through it after
//! the file was read. Nothing else is opened for them.
//!
//! Permissions mode does the same, and also opens the folder holding the
//! file, the last one on the walk, for synchronous I/O and asking to read its
//! permissions. Both are then assessed through the handles that were used,
//! with no other open.

use crate::{
    native::{self, Exposure, Open},
    pe,
    permissions::{self, Permissions, Replacement},
};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, Read, Seek, Write},
    os::windows::{
        fs::MetadataExt,
        io::{AsHandle, AsRawHandle, OwnedHandle},
    },
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{
            HANDLE, NTSTATUS, RtlNtStatusToDosError, STATUS_ACCESS_DENIED,
            STATUS_FILE_IS_A_DIRECTORY, STATUS_REPARSE_POINT_ENCOUNTERED,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
            GetLogicalDrives, QueryDosDeviceW,
        },
        System::{
            IO::DeviceIoControl,
            Ioctl::{
                FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_FILE_USN_DATA, READ_FILE_USN_DATA,
                USN_JOURNAL_DATA_V0, USN_RECORD_V2, USN_RECORD_V3,
            },
            SystemInformation::GetSystemWindowsDirectoryW,
        },
    },
    core::HSTRING,
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(5);
/// Most distinct paths remembered in one session, bounding inventory memory.
const MAX_INVENTORY: usize = 10_000;
/// Longest image name, and longest drive path it expands to, in UTF-16 units.
const MAX_PATH_UNITS: usize = 1024;
/// Most names below the volume root, the file's own included.
const MAX_NAMES: usize = 64;
/// Longest single name, in UTF-16 units.
pub const MAX_NAME_UNITS: usize = 255;
/// Attributes of a linked or mounted folder or file, or one whose content is
/// marked offline or recalled on access. A walk never looks inside such a
/// folder, and such a file is never read.
pub const MARKERS: u32 = FILE_ATTRIBUTE_REPARSE_POINT.0
    | FILE_ATTRIBUTE_OFFLINE.0
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;
/// Attributes of files whose content is never read: directories and marked files.
const SKIPPED: u32 = FILE_ATTRIBUTE_DIRECTORY.0 | MARKERS;

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// Returns what follows `prefix` in `name`, if `name` is `prefix` itself or
/// continues it with a backslash. Compared ignoring ASCII case.
fn under<'a>(name: &'a str, prefix: &str) -> Option<&'a str> {
    strip_prefix_ci(name, prefix).filter(|rest| rest.is_empty() || rest.starts_with('\\'))
}

/// Returns the first NT device name a drive letter currently maps to.
pub fn dos_device(letter: char) -> Option<String> {
    let mut target = [0u16; MAX_PATH_UNITS];
    let len = unsafe { QueryDosDeviceW(&HSTRING::from(format!("{letter}:")), Some(&mut target)) };
    let first = target
        .get(..len as usize)?
        .split(|&c| c == 0)
        .next()
        .filter(|first| !first.is_empty())?;
    String::from_utf16(first).ok()
}

/// Returns the Windows folder, such as `C:\Windows`, without consulting the
/// environment.
fn windows_folder() -> Option<String> {
    let mut buffer = [0u16; MAX_PATH_UNITS];
    // The length without the terminator, the size needed if the buffer is
    // too small, or zero on failure.
    let len = unsafe { GetSystemWindowsDirectoryW(Some(&mut buffer)) } as usize;
    let folder = buffer
        .get(..len)
        .filter(|_| len > 0 && len < buffer.len())?;
    String::from_utf16(folder).ok()
}

/// True for a disk volume device name: `\Device\HarddiskVolume` and decimal digits.
pub fn is_disk_volume(device: &str) -> bool {
    strip_prefix_ci(device, "\\Device\\HarddiskVolume")
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// True for a name on, or mapping to, a network redirector.
fn is_network(name: &str) -> bool {
    under(name, "\\Device\\Mup").is_some() || under(name, "\\Device\\LanmanRedirector").is_some()
}

/// What a present drive letter maps to.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Drive {
    /// A disk volume, such as `\Device\HarddiskVolume3`.
    Volume(String),
    /// A network redirector. Never opened or reported.
    Network,
    /// Any other mapping, such as a CD-ROM, RAM disk or substituted folder,
    /// or one that could not be read. Never opened, but reported.
    Unsupported,
}

impl Drive {
    fn of(device: Option<&str>) -> Self {
        match device {
            Some(device) if is_disk_volume(device) => Self::Volume(device.into()),
            Some(device) if is_network(device) => Self::Network,
            _ => Self::Unsupported,
        }
    }
}

/// A local file to check, named by validated names below a disk volume.
#[derive(Debug, PartialEq, Eq)]
struct Target {
    /// The drive path shown and inventoried, such as `C:\dir\a.exe`.
    path: String,
    letter: char,
    /// The volume `letter` mapped to when the path was resolved.
    device: String,
    /// The names below the volume root; the last one is the file's.
    names: Vec<String>,
}

/// How an image name is handled.
#[derive(Debug, PartialEq, Eq)]
enum Resolved {
    /// Not a path on a local disk volume: never opened and not reported.
    Skip,
    /// A disk volume missing from the drive map, which may be out of date.
    Unmapped(String),
    /// A local or unsupported path that cannot be checked safely. Holds the
    /// path whose file name a warning may show.
    Refuse(String),
    Local(Target),
}

/// True for a name that is opened only as itself in one folder: no
/// separators, stream or device syntax, wildcards, quotes, controls, or
/// trailing space or dot (which also rules out `.` and `..`).
pub fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_UNITS).contains(&name.encode_utf16().count())
        && !name.ends_with([' ', '.'])
        && !name.contains(|c: char| {
            c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
}

/// True for the attributes of a folder a walk may look inside: a directory
/// that is not linked, mounted, offline or recalled on access.
pub fn plain_folder(attributes: u32) -> bool {
    attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 && attributes & MARKERS == 0
}

/// A folder named as a drive path, such as `C:\Tools`, checked as text
/// only: nothing is opened and no mapping is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    /// The drive letter, in upper case.
    pub letter: char,
    /// The names below the volume root, at least one; the last is the
    /// folder's own.
    pub names: Vec<String>,
}

impl Scope {
    /// Parses an absolute drive path below a root, with one optional
    /// trailing backslash, under the limits and name checks of image
    /// paths. Refuses roots, relative, UNC and device names, forward
    /// slashes, empty or dot names, streams and wildcards.
    pub fn parse(path: &str) -> Option<Self> {
        let bytes = path.as_bytes();
        if path.encode_utf16().count() > MAX_PATH_UNITS
            || bytes.len() < 4
            || !bytes[0].is_ascii_alphabetic()
            || &bytes[1..3] != b":\\"
        {
            return None;
        }
        let rest = &path[3..];
        let names = checked_names(rest.strip_suffix('\\').unwrap_or(rest))?;
        Some(Self {
            letter: char::from(bytes[0].to_ascii_uppercase()),
            names: names.into_iter().map(Into::into).collect(),
        })
    }
}

/// The names in `rest`, split at backslashes, if there are at most
/// `MAX_NAMES` and every one is valid.
fn checked_names(rest: &str) -> Option<Vec<&str>> {
    let names: Vec<&str> = rest.split('\\').collect();
    (names.len() <= MAX_NAMES && names.iter().all(|name| valid_name(name))).then_some(names)
}

impl Target {
    /// Checks `rest`, the part of `path` after the drive's root backslash.
    fn resolve(letter: char, device: &str, path: String, rest: &str) -> Resolved {
        let names = match checked_names(rest) {
            Some(names) if path.encode_utf16().count() <= MAX_PATH_UNITS => names,
            _ => return Resolved::Refuse(path),
        };
        Resolved::Local(Self {
            letter,
            device: device.into(),
            names: names.into_iter().map(Into::into).collect(),
            path,
        })
    }

    fn file_name(&self) -> &str {
        // Splitting always yields at least one name.
        self.names.last().map_or("", String::as_str)
    }

    /// True if the letter still maps to the volume it mapped to when the
    /// path was resolved. It may have moved since the map was read.
    fn is_current(&self) -> bool {
        dos_device(self.letter).as_deref() == Some(self.device.as_str())
    }

    /// Opens the folder holding the file, from the volume root down, one
    /// checked name at a time. Each folder's handle is closed as soon as the
    /// next one is open. Callers first confirm the target `is_current`.
    ///
    /// If `upgrade`, that last folder, which may be the volume root, is
    /// opened as in `Folder::open` to read its permissions.
    fn parent(&self, upgrade: bool) -> Result<Folder, Reason> {
        let folders = &self.names[..self.names.len() - 1];
        let root = format!("{}\\", self.device);
        let mut folder = Folder::open(None, &root, upgrade && folders.is_empty())?;
        for (at, name) in folders.iter().enumerate() {
            let last = at + 1 == folders.len();
            folder = Folder::open(Some(&folder), name, upgrade && last)?;
        }
        Ok(folder)
    }
}

/// Maps NT device names such as `\Device\HarddiskVolume3` to drive letters.
#[derive(Debug)]
struct Devices {
    /// The first mapping of each present drive letter, A to Z.
    drives: [Option<Drive>; 26],
    /// The Windows folder as a drive path, if it could be read.
    system_root: Option<String>,
}

impl Devices {
    /// Reads the current mappings of the present drive letters. Nothing is
    /// opened, and no drive is queried beyond its letter's mapping.
    fn query() -> Self {
        let present = unsafe { GetLogicalDrives() };
        Self {
            drives: std::array::from_fn(|at| {
                (present & (1 << at) != 0).then(|| Drive::of(dos_device(letter(at)).as_deref()))
            }),
            system_root: windows_folder(),
        }
    }

    /// Resolves an ETW image name. Only paths on mapped disk volumes whose
    /// names all pass the checks may be opened.
    fn resolve(&self, native: &str) -> Resolved {
        match self.classify(native) {
            Resolved::Local(target) if native.encode_utf16().count() > MAX_PATH_UNITS => {
                Resolved::Refuse(target.path)
            }
            resolved => resolved,
        }
    }

    fn classify(&self, native: &str) -> Resolved {
        if is_network(native) {
            return Resolved::Skip;
        }
        if let Some(path) =
            strip_prefix_ci(native, "\\??\\").or_else(|| strip_prefix_ci(native, "\\\\?\\"))
        {
            return self.drive_path(path);
        }
        // UNC, `\\.\` and other non-disk names.
        if native.starts_with("\\\\") {
            return Resolved::Skip;
        }
        if let Some(rest) = strip_prefix_ci(native, "\\SystemRoot\\") {
            return match &self.system_root {
                Some(root) => self.drive_path(&format!("{root}\\{rest}")),
                None => Resolved::Refuse(native.into()),
            };
        }
        if strip_prefix_ci(native, "\\Device\\").is_some() {
            return self.device_path(native);
        }
        self.drive_path(native)
    }

    /// Resolves a drive path such as `C:\dir\a.exe`. Other names, such as UNC
    /// or volume GUID names, are skipped.
    fn drive_path(&self, path: &str) -> Resolved {
        let bytes = path.as_bytes();
        let Some(drive) = bytes
            .first()
            .filter(|b| b.is_ascii_alphabetic() && bytes.get(1) == Some(&b':'))
            .and_then(|b| self.drives[usize::from(b.to_ascii_uppercase() - b'A')].as_ref())
        else {
            return Resolved::Skip;
        };
        match drive {
            Drive::Network => Resolved::Skip,
            Drive::Unsupported => Resolved::Refuse(path.into()),
            Drive::Volume(device) => match path[2..].strip_prefix('\\') {
                Some(rest) => Target::resolve(char::from(bytes[0]), device, path.into(), rest),
                None => Resolved::Refuse(path.into()),
            },
        }
    }

    /// Resolves an NT device path to a drive path on the mapped volume.
    fn device_path(&self, native: &str) -> Resolved {
        for (at, drive) in self.drives.iter().enumerate() {
            if let Some(Drive::Volume(device)) = drive
                && let Some(rest) = under(native, device)
            {
                let letter = letter(at);
                return match rest.strip_prefix('\\') {
                    Some(rest) => {
                        Target::resolve(letter, device, format!("{letter}:\\{rest}"), rest)
                    }
                    None => Resolved::Refuse(native.into()),
                };
            }
        }
        let device_end = native
            .match_indices('\\')
            .nth(2)
            .map_or(native.len(), |(at, _)| at);
        if is_disk_volume(&native[..device_end]) {
            Resolved::Unmapped(native.into())
        } else {
            Resolved::Refuse(native.into())
        }
    }
}

fn letter(at: usize) -> char {
    char::from(b'A' + at as u8)
}

/// An open folder on the walk to a file, checked to be a plain directory.
/// Only its attributes can be read through it, and its permissions too if
/// `readable`: the folder was opened upgraded, with READ_CONTROL and
/// synchronous I/O.
struct Folder {
    handle: OwnedHandle,
    readable: bool,
}

impl Folder {
    /// Opens `name` in `parent`, or a volume root by its absolute name. If
    /// `upgrade`, the open also asks for synchronous I/O and to read the
    /// folder's permissions, and only a refusal is retried, once, as an
    /// ordinary open of the same name, which leaves it not `readable`.
    fn open(parent: Option<&Self>, name: &str, upgrade: bool) -> Result<Self, Reason> {
        let upgraded = upgrade.then_some(Open::FolderAndPermissions);
        let (handle, readable) = open_upgraded(upgraded, Open::Folder, |kind| {
            native::open(parent.map(|p| p.handle.as_handle()), name, kind)
        })
        .map_err(|status| status_reason(status, Op::AttributeOpen))?;
        let attributes =
            native::attributes(handle.as_handle()).map_err(|e| classify(Op::Metadata, &e))?;
        Ok(Self {
            readable,
            ..Self::adopt(handle, attributes)?
        })
    }

    /// Accepts an open handle with `attributes` as a folder to look inside,
    /// or closes it. A linked or marked folder, or a file, is refused. It is
    /// not `readable`.
    fn adopt(handle: OwnedHandle, attributes: u32) -> Result<Self, Reason> {
        if !plain_folder(attributes) {
            return Err(Reason::UnsafePath);
        }
        Ok(Self {
            handle,
            readable: false,
        })
    }

    /// Opens the file `name` in this folder.
    fn file(&self, name: &str, kind: Open) -> Result<File, Reason> {
        let op = match kind {
            Open::Data | Open::DataAndPermissions => Op::DataOpen,
            Open::Probe
            | Open::Folder
            | Open::FolderAndPermissions
            | Open::SyncFolder
            | Open::Listing => Op::AttributeOpen,
            #[cfg(test)]
            Open::UnsharedData
            | Open::RemovableData
            | Open::HoldFolder
            | Open::HoldParent
            | Open::GuardFolder => Op::DataOpen,
        };
        native::open(Some(self.handle.as_handle()), name, kind)
            .map(File::from)
            .map_err(|status| status_reason(status, op))
    }

    /// Reads the stamp of the file `name` through a handle without read
    /// access to its data, closed at once. Decides whether the file needs a
    /// check, whose data handle must then show the same stamp.
    fn probe(&self, name: &str) -> Result<Stamp, Reason> {
        Stamp::read(&self.file(name, Open::Probe)?)
    }

    /// Checks the file `name` through one data handle, so the stamp,
    /// architecture and version details all come from the same file. The
    /// folder is closed once the file is open. Fails as changed, before the
    /// image is read, unless the data handle's first stamp equals `probe`.
    fn inspect(self, name: &str, probe: Stamp) -> Result<Observation, Reason> {
        let file = self.file(name, Open::Data)?;
        drop(self);
        observe(&file, probe, |file| Stamp::read(file))
    }

    /// Checks the file `name` like `inspect`, against `probe`. If `eligible`,
    /// its data handle also asks to read the file's permissions, which are
    /// then assessed through that handle only once the file was read and its
    /// stamps matched; otherwise, or if only an ordinary data open was
    /// allowed, they are unknown.
    ///
    /// If `replacement`, the replacement grants are assessed too, only if
    /// `eligible`. The folder is then kept open until the assessment if it
    /// is `readable`; otherwise it is closed once the file is open, as
    /// without `replacement`, and the replacement grants are unknown.
    fn inspect_permissions(
        self,
        name: &str,
        probe: Stamp,
        eligible: bool,
        replacement: bool,
    ) -> Result<(Observation, Permissions, Option<Replacement>), Reason> {
        let upgraded = eligible.then_some(Open::DataAndPermissions);
        let (handle, readable) = open_upgraded(upgraded, Open::Data, |kind| {
            native::open(Some(self.handle.as_handle()), name, kind)
        })
        .map_err(|status| status_reason(status, Op::DataOpen))?;
        let folder = (eligible && replacement && self.readable).then_some(self);
        let file = File::from(handle);
        let found = observe(&file, probe, |file| Stamp::read(file))?;
        // Only an eligible file has a readable handle, so nothing is read or
        // queried unless one of the two can be assessed.
        let (direct, replaced) = if readable || (eligible && replacement) {
            let folder = folder.as_ref().map(|folder| folder.handle.as_handle());
            permissions::assess_both(&file, readable, folder)
        } else {
            (Permissions::Unknown, Replacement::Unknown)
        };
        Ok((found, direct, replacement.then_some(replaced)))
    }
}

/// Opens through `open` as `upgraded` if given, which asks for more access
/// than `ordinary`. Only a refusal of that request is retried, once, as
/// `ordinary`; any other failure is returned as it is. Returns the handle
/// and whether it has the extra access.
fn open_upgraded<H>(
    upgraded: Option<Open>,
    ordinary: Open,
    mut open: impl FnMut(Open) -> Result<H, NTSTATUS>,
) -> Result<(H, bool), NTSTATUS> {
    if let Some(upgraded) = upgraded {
        match open(upgraded) {
            Ok(handle) => return Ok((handle, true)),
            Err(STATUS_ACCESS_DENIED) => {}
            Err(status) => return Err(status),
        }
    }
    open(ordinary).map(|handle| (handle, false))
}

/// Classifies a failed native open.
fn status_reason(status: NTSTATUS, op: Op) -> Reason {
    match status {
        STATUS_REPARSE_POINT_ENCOUNTERED => Reason::UnsafePath,
        // Only file opens refuse directories.
        STATUS_FILE_IS_A_DIRECTORY => Reason::Unsupported,
        status => {
            // Only translates a status code.
            let code = unsafe { RtlNtStatusToDosError(status) };
            classify(op, &io::Error::from_raw_os_error(code as i32))
        }
    }
}

/// Image details for a process start. `None` means missing, blank or unreadable.
/// The version texts and `fixed` are independent, so what is printed as a
/// version comes from `display_product_version` and `display_file_version`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Metadata {
    pub arch: Option<String>,
    pub product: Option<String>,
    pub company: Option<String>,
    pub product_version: Option<String>,
    pub file_version: Option<String>,
    pub fixed: Option<pe::FixedVersions>,
    /// The version texts as stored, before they were cleaned for display.
    /// `None` without a version resource or if the check is incomplete.
    pub evidence: Option<Box<pe::VersionEvidence>>,
}

impl Metadata {
    /// The product version text or, without one, the fixed product version.
    pub fn display_product_version(&self) -> Option<Cow<'_, str>> {
        display_version(&self.product_version, self.fixed.map(|fixed| fixed.product))
    }

    /// The file version text or, without one, the fixed file version.
    pub fn display_file_version(&self) -> Option<Cow<'_, str>> {
        display_version(&self.file_version, self.fixed.map(|fixed| fixed.file))
    }
}

fn display_version(text: &Option<String>, fixed: Option<[u16; 4]>) -> Option<Cow<'_, str>> {
    match text {
        Some(text) => Some(Cow::Borrowed(text)),
        None => fixed.map(|[a, b, c, d]| Cow::Owned(format!("{a}.{b}.{c}.{d}"))),
    }
}

fn machine_name(machine: u16) -> String {
    match machine {
        0x014c => "x86".into(),
        0x8664 => "x64".into(),
        0xaa64 => "ARM64".into(),
        0xa641 => "ARM64EC".into(),
        0x01c4 => "ARM".into(),
        0x0200 => "IA64".into(),
        other => format!("0x{other:04x}"),
    }
}

/// Why a local file could not be checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    NotFound,
    AccessDenied,
    InUse,
    Unreadable,
    Header,
    Unsupported,
    /// The file ended early, its stamp changed while it was read, or the
    /// file opened for reading was not stamped as the probe was.
    Changed,
    Unknown,
    /// The image name or a folder on its path could not be checked safely,
    /// such as a linked or cloud folder, or an unusual or unsupported name.
    UnsafePath,
    /// Not a failure: the launch was reported, but its version details could
    /// not be read completely.
    Incomplete,
}

impl Reason {
    pub const ALL: [Self; 10] = [
        Self::NotFound,
        Self::AccessDenied,
        Self::InUse,
        Self::Unreadable,
        Self::Header,
        Self::Unsupported,
        Self::Changed,
        Self::Unknown,
        Self::UnsafePath,
        Self::Incomplete,
    ];

    /// Fixed printable ASCII text for warnings.
    pub fn label(self) -> &'static str {
        match self {
            Self::NotFound => "File or path not found",
            Self::AccessDenied => "Windows reported 'access denied'",
            Self::InUse => "File in use or locked",
            Self::Unreadable => "Unreadable",
            Self::Header => "Unrecognized or incomplete header",
            Self::Unsupported => "Unsupported file type",
            Self::Changed => "File changed during check",
            Self::Unknown => "Unknown reason",
            Self::UnsafePath => "Path could not be checked safely",
            Self::Incomplete => "Version check incomplete (inventory row emitted)",
        }
    }
}

/// A required file operation whose error decides the reason.
#[derive(Clone, Copy, Debug)]
enum Op {
    /// Opening the file, or a folder on its path, for its attributes.
    AttributeOpen,
    /// Reading the required metadata of the file or folder through that handle.
    Metadata,
    /// Opening the file to read its image.
    DataOpen,
    Seek,
    /// Reading the image.
    Read,
}

/// Classifies the original error of a failed required operation.
fn classify(op: Op, error: &io::Error) -> Reason {
    match (error.raw_os_error(), op) {
        (Some(2 | 3), _) => Reason::NotFound,
        (Some(5), _) => Reason::AccessDenied,
        (Some(32 | 33), _) => Reason::InUse,
        // ERROR_CRC and ERROR_READ_FAULT.
        (Some(23 | 30), _) => Reason::Unreadable,
        // ERROR_HANDLE_EOF.
        (Some(38), Op::Read) => Reason::Header,
        (_, Op::Read) if error.kind() == io::ErrorKind::UnexpectedEof => Reason::Header,
        (_, Op::Read | Op::Seek) => Reason::Unreadable,
        (_, Op::AttributeOpen | Op::Metadata | Op::DataOpen) => Reason::Unknown,
    }
}

/// Returns why the required part of an image could not be read.
fn fault_reason(fault: pe::Fault) -> Reason {
    match fault {
        pe::Fault::Header => Reason::Header,
        pe::Fault::Seek(error) => classify(Op::Seek, &error),
        pe::Fault::Read(error) => classify(Op::Read, &error),
        pe::Fault::Ended => Reason::Changed,
    }
}

/// What one check of a file found.
#[derive(Debug, PartialEq, Eq)]
struct Observation {
    /// The stamp of the file that was read.
    stamp: Stamp,
    metadata: Metadata,
    /// Set when the version details could not be read completely; they are
    /// then all `None`.
    incomplete: bool,
}

/// Reads the stamp of `file`, its image, then its stamp again. Fails as
/// changed, before any of the image is read, if the first stamp differs in
/// any part from `expected`, the probe stamp that missed the inventory, and
/// after the read if the last stamp differs from the first. A failure to
/// read either stamp is returned as it is.
fn observe<F: Read + Seek>(
    mut file: F,
    expected: Stamp,
    mut stamp: impl FnMut(&F) -> Result<Stamp, Reason>,
) -> Result<Observation, Reason> {
    let before = stamp(&file)?;
    if before != expected {
        return Err(Reason::Changed);
    }
    let image = pe::read(&mut file, before.size).map_err(fault_reason)?;
    if stamp(&file)? != before {
        return Err(Reason::Changed);
    }
    let incomplete = image.version.is_none();
    let pe::Version {
        product,
        company,
        product_version,
        file_version,
        fixed,
    } = image.version.unwrap_or_default();
    Ok(Observation {
        stamp: before,
        metadata: Metadata {
            arch: Some(machine_name(image.machine)),
            product,
            company,
            product_version,
            file_version,
            fixed,
            evidence: image.evidence.map(Box::new),
        },
        incomplete,
    })
}

/// How a launch differs from what this session has seen at its path.
#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    /// First launch of this path seen in the session.
    New,
    /// The file changed since the previous launch of this path; file versions as
    /// displayed, when known.
    Changed {
        old: Option<String>,
        new: Option<String>,
    },
    /// A path not in the full inventory; it is reported on every launch.
    Uncached,
}

/// A launch of a new or changed local executable.
#[derive(Debug, PartialEq, Eq)]
pub struct Launch {
    pub path: String,
    pub metadata: Metadata,
    pub change: Change,
    /// The version details could not be read completely and are left out.
    pub incomplete: bool,
    /// What the file's permissions show, in the permission modes only.
    /// Read when the file was inspected and never stored.
    pub permissions: Option<Permissions>,
    /// What the file's and its folder's permissions show about replacing
    /// it, in permissions mode only. Read and kept like `permissions`.
    pub replacement: Option<Replacement>,
}

/// Identifies one version of a file; any difference in any part, including a
/// part becoming available or unavailable, counts as a new version. Equal
/// stamps are not proof of equal content: parts that cannot be read add no
/// evidence, and the USN only moves while the volume's change journal is active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    size: u64,
    modified: u64,
    created: u64,
    /// Volume serial number and file ID: a file replaced by another has a new ID.
    file: Option<(u64, [u8; 16])>,
    /// The file's last USN, which moves whenever the active change journal
    /// records a change to the file, including metadata-only changes. `None`
    /// when the file system has none (FAT, exFAT) or the reply is invalid.
    usn: Option<i64>,
    /// ID of the change journal that issued `usn`, telling apart equal USNs
    /// from different journals. Best effort: `None` when the journal cannot
    /// be queried through the file's handle or did not issue `usn`.
    journal: Option<u64>,
}

impl Stamp {
    /// Reads the attributes, ID and USN of an open file. Nothing is written
    /// and the change journal is only queried. Fails for anything other than
    /// a regular file whose content may be read, including a symbolic link,
    /// which this module's opens do not follow, and a file marked offline or
    /// recalled on access.
    fn read(file: &File) -> Result<Self, Reason> {
        let info = file.metadata().map_err(|e| classify(Op::Metadata, &e))?;
        if !info.is_file() || info.file_attributes() & SKIPPED != 0 {
            return Err(Reason::Unsupported);
        }
        let handle = HANDLE(file.as_raw_handle());
        let usn = file_usn(handle);
        Ok(Self {
            size: info.file_size(),
            modified: info.last_write_time(),
            created: info.creation_time(),
            file: file_id(handle),
            usn,
            // Queried after the USN, so a journal that issued it has a later next USN.
            journal: usn.and_then(|usn| journal_id(handle, usn)),
        })
    }
}

/// What a file's own handle showed when a full-mode inspection read it. Values
/// are as Windows reported them, not proof of the content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileFacts {
    pub size: u64,
    /// Creation and last write times, in 100 ns units since 1601 (UTC).
    pub created: u64,
    pub modified: u64,
    /// Volume serial number and file ID, which only identify a file together.
    /// `None` if they could not be read.
    pub file: Option<(u64, [u8; 16])>,
}

impl FileFacts {
    fn of(stamp: &Stamp) -> Self {
        Self {
            size: stamp.size,
            created: stamp.created,
            modified: stamp.modified,
            file: stamp.file,
        }
    }
}

/// Returns the volume serial number and 128-bit file ID of an open file.
fn file_id(handle: HANDLE) -> Option<(u64, [u8; 16])> {
    let mut info = FILE_ID_INFO::default();
    // The buffer is a FILE_ID_INFO of the size passed; the handle is open.
    unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
        .ok()?;
    }
    Some((info.VolumeSerialNumber, info.FileId.Identifier))
}

/// Returns the file's USN, read through its own handle.
fn file_usn(handle: HANDLE) -> Option<i64> {
    let request = READ_FILE_USN_DATA {
        MinMajorVersion: 2,
        MaxMajorVersion: 3,
    };
    // Room for a version 3 record with a 255-character name.
    let mut record = [0u8; 1024];
    let mut returned = 0;
    // The buffers are local, of the sizes passed, and the call is synchronous.
    unsafe {
        DeviceIoControl(
            handle,
            FSCTL_READ_FILE_USN_DATA,
            Some((&raw const request).cast()),
            size_of_val(&request) as u32,
            Some(record.as_mut_ptr().cast()),
            record.len() as u32,
            Some(&mut returned),
            None,
        )
        .ok()?;
    }
    record_usn(record.get(..returned as usize)?)
}

/// Returns the ID of the active change journal if it issued `usn`.
///
/// Microsoft documents `FSCTL_QUERY_USN_JOURNAL` for volume handles. Opening
/// the volume on each launch would cost more than this context is worth, so
/// it is asked through the file's handle, which NTFS accepts, and any failure
/// only leaves the ID out.
fn journal_id(handle: HANDLE, usn: i64) -> Option<u64> {
    let mut journal = USN_JOURNAL_DATA_V0::default();
    let mut returned = 0;
    // The buffer is local, of the size passed, and the call is synchronous.
    unsafe {
        DeviceIoControl(
            handle,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some((&raw mut journal).cast()),
            size_of_val(&journal) as u32,
            Some(&mut returned),
            None,
        )
        .ok()?;
    }
    if (returned as usize) < size_of_val(&journal) {
        return None;
    }
    issued_by(&journal, usn)
}

/// Returns the journal's ID if `usn` lies in the range it has issued: from
/// its lowest valid USN, below which USNs predate the journal, up to its
/// next USN, at or past which they come from an earlier journal.
fn issued_by(journal: &USN_JOURNAL_DATA_V0, usn: i64) -> Option<u64> {
    (journal.LowestValidUsn..journal.NextUsn)
        .contains(&usn)
        .then_some(journal.UsnJournalID)
}

/// Offset of the USN in a version 2 or 3 USN record.
fn usn_offset(major: u16) -> Option<usize> {
    match major {
        2 => Some(std::mem::offset_of!(USN_RECORD_V2, Usn)),
        3 => Some(std::mem::offset_of!(USN_RECORD_V3, Usn)),
        _ => None,
    }
}

/// Reads the USN from a version 2 or 3 USN record, rejecting malformed ones.
fn record_usn(bytes: &[u8]) -> Option<i64> {
    let field = |at: usize, len: usize| bytes.get(at..at + len);
    let length = u32::from_le_bytes(field(0, 4)?.try_into().ok()?) as usize;
    let at = usn_offset(u16::from_le_bytes(field(4, 2)?.try_into().ok()?))?;
    if length > bytes.len() || length < at + 8 {
        return None;
    }
    let usn = i64::from_le_bytes(field(at, 8)?.try_into().ok()?);
    (usn >= 0).then_some(usn)
}

/// The last version seen at a path.
struct Seen {
    stamp: Stamp,
    /// As displayed, so it may be the fixed one.
    file_version: Option<String>,
    /// An offer of this version was refused for lack of room, which is a reason
    /// to read the file again at a later sighting. Never set without a worker.
    missed: bool,
}

/// Executable paths launched this session, up to `MAX_INVENTORY`, keyed by
/// case-folded path.
#[derive(Default)]
struct Inventory {
    seen: HashMap<String, Seen>,
}

impl Inventory {
    /// Inspects a new or changed file and records it. Returns `Ok(None)` for
    /// an unchanged repeat. The `probe` stamp decides whether to inspect;
    /// what is compared and recorded is the stamp of the file inspected.
    /// `check`'s inspection fails unless that stamp equals `probe`, which
    /// missed, so the silent match on it is only a defensive check of
    /// whatever `inspect` returns. When the file cannot be inspected,
    /// returns why without recording anything, so a passing failure never
    /// resets the path and a later sighting tries again. Once full, tracked
    /// paths are still updated, but other paths are only reported as
    /// uncached and never stored.
    fn record(
        &mut self,
        path: &str,
        probe: Stamp,
        inspect: impl FnOnce() -> Result<Observation, Reason>,
    ) -> Result<Option<(Observation, Change)>, Reason> {
        let found = self.record_or_retry(path, probe, |_| false, inspect)?;
        // Without a retry there is always a change.
        Ok(found.and_then(|(found, change)| Some((found, change?))))
    }

    /// Like `record`, but also inspects an unchanged repeat if `retry`, given
    /// whether its version was missed, asks for it. That has no `Change`,
    /// records nothing and leaves the version as missed as it was. If its
    /// inspection fails, it is a silent repeat.
    fn record_or_retry(
        &mut self,
        path: &str,
        probe: Stamp,
        retry: impl FnOnce(bool) -> bool,
        inspect: impl FnOnce() -> Result<Observation, Reason>,
    ) -> Result<Option<(Observation, Option<Change>)>, Reason> {
        let key = key(path);
        let known = self.seen.get(&key);
        if let Some(seen) = known.filter(|seen| seen.stamp == probe) {
            if !retry(seen.missed) {
                return Ok(None);
            }
            return Ok(inspect().ok().map(|found| (found, None)));
        }
        let known = known.map(|seen| seen.stamp);
        let found = inspect()?;
        let tracked = match known {
            // Defensive: not reached through `check`.
            Some(stamp) if stamp == found.stamp => return Ok(None),
            Some(_) => true,
            None => self.seen.len() < MAX_INVENTORY,
        };
        if !tracked {
            return Ok(Some((found, Some(Change::Uncached))));
        }
        let file_version = || found.metadata.display_file_version().map(Cow::into_owned);
        let seen = Seen {
            stamp: found.stamp,
            file_version: file_version(),
            missed: false,
        };
        let change = match self.seen.insert(key, seen) {
            Some(previous) => Change::Changed {
                old: previous.file_version,
                new: file_version(),
            },
            None => Change::New,
        };
        Ok(Some((found, Some(change))))
    }

    /// Notes whether the version recorded at `path` was missed. Does nothing
    /// for an uncached path, which is reported again anyway.
    fn set_missed(&mut self, path: &str, missed: bool) {
        if let Some(seen) = self.seen.get_mut(&key(path)) {
            seen.missed = missed;
        }
    }

    /// Returns true if `change` added the path that filled the inventory.
    /// Paths are never removed, so this happens at most once.
    fn filled_by(&self, change: &Change) -> bool {
        *change == Change::New && self.seen.len() == MAX_INVENTORY
    }
}

/// The key of a path in the inventory and the path set, so names that differ
/// only in case share an entry.
fn key(path: &str) -> String {
    path.to_lowercase()
}

/// Resolved paths sighted in paths-only mode, up to `MAX_INVENTORY`, keyed
/// like the inventory. Holds no file details.
#[derive(Default)]
struct Paths {
    seen: HashSet<String>,
}

impl Paths {
    /// Returns a sighting for a path not seen before, or `None` for a tracked
    /// repeat. Once full, other paths are reported as uncached on every
    /// sighting and never stored.
    fn sight(&mut self, path: String) -> Option<Sighting> {
        let key = key(&path);
        if self.seen.contains(&key) {
            return None;
        }
        let cached = self.seen.len() < MAX_INVENTORY;
        if cached {
            self.seen.insert(key);
        }
        Some(Sighting::Path { path, cached })
    }

    /// Returns true if `sighting` added the path that filled the set.
    /// Paths are never removed, so this happens at most once.
    fn filled_by(&self, sighting: &Sighting) -> bool {
        matches!(sighting, Sighting::Path { cached: true, .. }) && self.seen.len() == MAX_INVENTORY
    }
}

/// Warns once that the inventory or path set is full.
fn warn_full() {
    // Never panic in the ETW callback if stderr is closed.
    let _ = writeln!(
        io::stderr(),
        "Stillwatch: inventory full at {MAX_INVENTORY} paths; other new paths are reported as uncached on every launch."
    );
}

/// A local file that could not be checked, with its resolved path, or the
/// image name if it has none.
#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    pub path: String,
    pub reason: Reason,
    /// A full-mode inspection of the file at `path` was tried, even if it got no
    /// further than a folder on the way. Never set for a name or drive mapping
    /// that was refused, or in another mode.
    pub attempted: bool,
}

/// How a session handles local image names, chosen once at startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Inspect each new or changed executable and keep its file stamp.
    Full,
    /// As `Full`, also assessing the permissions of each file inspected.
    FilePermissions,
    /// As `FilePermissions`, also assessing broad grants of the file's folder
    /// and the file that could together replace it.
    Permissions,
    /// Report each resolved path once without opening anything on it.
    PathsOnly,
}

/// Which permissions a full inspection assesses, by mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Assess {
    Off,
    /// The file's own write and append grants.
    File,
    /// Those, and the replacement grants of the file and its folder.
    Both,
}

/// What a session remembers of the paths it reported. Only the full
/// variant holds a file inventory, so only it can reach `check`.
enum Tracking {
    Full {
        inventory: Inventory,
        assess: Assess,
    },
    PathsOnly(Paths),
}

/// Something to report for an image name.
#[derive(Debug, PartialEq, Eq)]
pub enum Sighting {
    /// A new or changed local executable, inspected unless in paths-only mode.
    Launch(Box<Launch>),
    /// A resolved path first seen in paths-only mode, or seen again after the
    /// path set filled (`cached` false). Nothing on the path was opened.
    Path { path: String, cached: bool },
}

/// What a lookup found.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    /// Something to report, with the facts of the file inspected for it.
    Report {
        sighting: Sighting,
        /// Set for every launch in full mode, and never in another mode.
        facts: Option<FileFacts>,
    },
    /// An unchanged file, already reported, that was read again only because
    /// the caller asked for it. Only in full mode.
    Retry {
        path: String,
        metadata: Metadata,
        incomplete: bool,
        facts: FileFacts,
    },
}

/// Resolves ETW image names and reports new and changed local executables,
/// or in paths-only mode their first resolved paths.
pub struct Inspector {
    devices: Devices,
    refreshed: Instant,
    /// A drive letter was found mapped to another volume since the refresh.
    stale: bool,
    tracking: Tracking,
}

impl Inspector {
    pub fn new(mode: Mode) -> Self {
        Self {
            devices: Devices::query(),
            refreshed: Instant::now(),
            stale: false,
            tracking: match mode {
                Mode::PathsOnly => Tracking::PathsOnly(Paths::default()),
                Mode::Full | Mode::FilePermissions | Mode::Permissions => Tracking::Full {
                    inventory: Inventory::default(),
                    assess: match mode {
                        Mode::FilePermissions => Assess::File,
                        Mode::Permissions => Assess::Both,
                        _ => Assess::Off,
                    },
                },
            },
        }
    }

    /// Returns a sighting to report, `Ok(None)` for unchanged or tracked
    /// repeats and for images that are not on a local disk, or why a local
    /// image name could not be checked. Every mode applies the same name and
    /// drive checks; only paths-only mode then opens nothing on the path.
    ///
    /// Full mode also reads an unchanged repeat again if `retry` asks for it,
    /// given its resolved path and whether it was noted as missed. Nothing else
    /// is put to `retry`, which must not use this inspector.
    pub fn lookup_with_facts(
        &mut self,
        native: &str,
        retry: impl FnOnce(&str, bool) -> bool,
    ) -> Result<Option<Found>, Failure> {
        let mut resolved = self.devices.resolve(native);
        // A newly mounted volume is picked up on a miss, and a moved one on a
        // lookup after its letter was found remapped, at most every few seconds.
        if (self.stale || matches!(resolved, Resolved::Unmapped(_)))
            && self.refreshed.elapsed() >= REFRESH_INTERVAL
        {
            self.devices = Devices::query();
            self.refreshed = Instant::now();
            self.stale = false;
            resolved = self.devices.resolve(native);
        }
        let target = match resolved {
            Resolved::Skip => return Ok(None),
            Resolved::Unmapped(path) | Resolved::Refuse(path) => {
                return Err(Failure {
                    path,
                    reason: Reason::UnsafePath,
                    attempted: false,
                });
            }
            Resolved::Local(target) => target,
        };
        // Nothing is opened on a letter that has moved to another volume.
        // This lookup is refused; a later one refreshes the map when due.
        if !target.is_current() {
            self.stale = true;
            return Err(Failure {
                path: target.path,
                reason: Reason::UnsafePath,
                attempted: false,
            });
        }
        let (inventory, assess) = match &mut self.tracking {
            Tracking::Full { inventory, assess } => (inventory, *assess),
            Tracking::PathsOnly(paths) => {
                let found = paths.sight(target.path);
                if found.as_ref().is_some_and(|found| paths.filled_by(found)) {
                    warn_full();
                }
                return Ok(found.map(|sighting| Found::Report {
                    sighting,
                    facts: None,
                }));
            }
        };
        let checked = check(&target, inventory, assess, retry);
        let path = target.path;
        let (
            Observation {
                stamp,
                metadata,
                incomplete,
            },
            change,
            permissions,
            replacement,
        ) = match checked {
            Ok(Some(found)) => found,
            Ok(None) => return Ok(None),
            Err(reason) => {
                return Err(Failure {
                    path,
                    reason,
                    attempted: assess == Assess::Off,
                });
            }
        };
        let Some(change) = change else {
            return Ok(Some(Found::Retry {
                path,
                metadata,
                incomplete,
                facts: FileFacts::of(&stamp),
            }));
        };
        if inventory.filled_by(&change) {
            warn_full();
        }
        Ok(Some(Found::Report {
            sighting: Sighting::Launch(Box::new(Launch {
                path,
                metadata,
                change,
                incomplete,
                permissions,
                replacement,
            })),
            facts: (assess == Assess::Off).then(|| FileFacts::of(&stamp)),
        }))
    }

    /// Notes whether the version recorded at `path`, as a lookup returned it,
    /// was missed, which a later lookup tells its `retry`. A newer version
    /// starts out not missed.
    pub fn set_missed(&mut self, path: &str, missed: bool) {
        if let Tracking::Full { inventory, .. } = &mut self.tracking {
            inventory.set_missed(path, missed);
        }
    }

    /// `lookup_with_facts` for tests that only need the sighting.
    #[cfg(test)]
    pub fn lookup(&mut self, native: &str) -> Result<Option<Sighting>, Failure> {
        let found = self.lookup_with_facts(native, |_, _| false)?;
        Ok(found.map(|found| match found {
            Found::Report { sighting, .. } => sighting,
            Found::Retry { .. } => unreachable!("not asked for"),
        }))
    }
}

#[cfg(test)]
thread_local! {
    /// Calls to `check` on this thread, the only route to opening a path.
    pub static CHECKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// A file inspected, how it changed unless it was only read again, and in the
/// permission modes what its permissions show.
type Checked = (
    Observation,
    Option<Change>,
    Option<Permissions>,
    Option<Replacement>,
);

/// Probes a local file and, if it is new or changed, inspects and records
/// it, also assessing the permissions `assess` asks for. The inspection
/// fails as changed, recording nothing, unless the data handle's first
/// stamp equals the probe's in every part. Every open, from the volume root
/// to the last stamp, happens with cloud placeholders exposed, and the
/// thread's mode is restored before returning.
///
/// If no permissions are assessed, an unchanged file that `retry` asks for is
/// inspected again in the same way, recording nothing.
fn check(
    target: &Target,
    inventory: &mut Inventory,
    assess: Assess,
    retry: impl FnOnce(&str, bool) -> bool,
) -> Result<Option<Checked>, Reason> {
    #[cfg(test)]
    CHECKS.set(CHECKS.get() + 1);
    let _exposed = Exposure::new().ok_or(Reason::UnsafePath)?;
    let parent = target.parent(assess == Assess::Both)?;
    let name = target.file_name();
    if assess == Assess::Off {
        let probe = parent.probe(name)?;
        let path = &target.path;
        let retry = |missed| retry(path, missed);
        let found =
            inventory.record_or_retry(path, probe, retry, || parent.inspect(name, probe))?;
        return Ok(found.map(|(found, change)| (found, change, None, None)));
    }
    // The probe handle stays open until its stamp misses the inventory, so
    // that only then its volume is checked, and is closed before the data
    // open. A probe hit reads no permissions; after a miss they are read only
    // once the data handle's stamps matched the probe's.
    let probe = parent.file(name, Open::Probe)?;
    let stamp = Stamp::read(&probe)?;
    let (mut direct, mut replaced) = (None, None);
    let found = inventory.record(&target.path, stamp, || {
        let eligible = permissions::local_disk(probe.as_handle());
        drop(probe);
        let (found, permissions, replacement) =
            parent.inspect_permissions(name, stamp, eligible, assess == Assess::Both)?;
        (direct, replaced) = (Some(permissions), replacement);
        Ok(found)
    })?;
    Ok(found.map(|(found, change)| (found, Some(change), direct, replaced)))
}

/// A reader of one previously listed file, kept test-only until a consumer
/// is approved.
#[cfg(test)]
mod listed_file;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::OpenOptions,
        io::{Cursor, SeekFrom},
        path::{Path, PathBuf},
        sync::OnceLock,
    };
    use windows::{
        Wdk::Storage::FileSystem::RtlQueryThreadPlaceholderCompatibilityMode,
        Win32::{
            Foundation::{
                STATUS_ACCESS_DENIED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
                STATUS_SHARING_VIOLATION,
            },
            Storage::FileSystem::{
                FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_NORMAL, SetFileAttributesW,
            },
        },
    };

    /// The launch of a successful full-mode lookup.
    fn launched(found: Result<Option<Sighting>, Failure>) -> Launch {
        match found {
            Ok(Some(Sighting::Launch(launch))) => *launch,
            other => panic!("{other:?}"),
        }
    }

    fn inventory(inspector: &Inspector) -> &Inventory {
        match &inspector.tracking {
            Tracking::Full { inventory, .. } => inventory,
            Tracking::PathsOnly(_) => panic!("paths-only inspector"),
        }
    }

    /// C: and D: are disk volumes, E: a CD-ROM and Z: a network drive.
    fn devices() -> Devices {
        let mut drives: [Option<Drive>; 26] = Default::default();
        drives[2] = Some(Drive::Volume("\\Device\\HarddiskVolume10".into()));
        drives[3] = Some(Drive::Volume("\\Device\\HarddiskVolume1".into()));
        drives[4] = Some(Drive::Unsupported);
        drives[25] = Some(Drive::Network);
        Devices {
            drives,
            system_root: Some("C:\\Windows".into()),
        }
    }

    fn local(path: &str) -> Resolved {
        let letter = char::from(path.as_bytes()[0]);
        let device = match letter.to_ascii_uppercase() {
            'C' => "\\Device\\HarddiskVolume10",
            'D' => "\\Device\\HarddiskVolume1",
            _ => unreachable!(),
        };
        Resolved::Local(Target {
            path: path.into(),
            letter,
            device: device.into(),
            names: path[3..].split('\\').map(Into::into).collect(),
        })
    }

    fn refused(path: &str) -> Resolved {
        Resolved::Refuse(path.into())
    }

    #[test]
    fn classifies_drive_mappings() {
        for device in ["\\Device\\HarddiskVolume3", "\\device\\HARDDISKVOLUME42"] {
            assert_eq!(Drive::of(Some(device)), Drive::Volume(device.into()));
        }
        for device in [
            "\\Device\\LanmanRedirector\\;Z:0000000000012345\\server\\share",
            "\\Device\\Mup\\;LanmanRedirector\\;Z:0000000000012345\\server\\share",
            "\\device\\mup",
        ] {
            assert_eq!(Drive::of(Some(device)), Drive::Network);
        }
        for device in [
            "\\Device\\HarddiskVolume",
            "\\Device\\HarddiskVolume3a",
            "\\Device\\HarddiskVolume3\\",
            "\\Device\\HarddiskVolume\u{0663}",
            "\\Device\\HarddiskVolumeShadowCopy1",
            "\\Device\\CdRom0",
            "\\Device\\Ramdisk0",
            "\\Device\\WebDavRedirector\\;W:0000\\server\\share",
            "\\Device\\Mupx",
            "\\??\\C:\\substituted",
            "",
        ] {
            assert_eq!(Drive::of(Some(device)), Drive::Unsupported, "{device}");
        }
        assert_eq!(Drive::of(None), Drive::Unsupported);
    }

    #[test]
    fn resolves_device_paths_on_component_boundaries() {
        let d = devices();
        assert_eq!(
            d.resolve("\\Device\\HarddiskVolume10\\Windows\\cmd.exe"),
            local("C:\\Windows\\cmd.exe")
        );
        assert_eq!(
            d.resolve("\\device\\harddiskvolume1\\Tools\\a.exe"),
            local("D:\\Tools\\a.exe")
        );
        // A volume that is not mapped may be newly mounted.
        for unmapped in [
            "\\Device\\HarddiskVolume100\\a.exe",
            "\\Device\\HarddiskVolume2\\a.exe",
            "\\Device\\HarddiskVolume01\\a.exe",
        ] {
            assert_eq!(d.resolve(unmapped), Resolved::Unmapped(unmapped.into()));
        }
        for unsafe_name in [
            "\\Device\\HarddiskVolume10",
            "\\Device\\HarddiskVolume10x\\a.exe",
            "\\Device\\HarddiskVolumeShadowCopy1\\Windows\\cmd.exe",
            "\\Device\\CdRom0\\setup.exe",
            "\\Device\\WebDavRedirector\\server\\a.exe",
        ] {
            assert_eq!(
                d.resolve(unsafe_name),
                refused(unsafe_name),
                "{unsafe_name}"
            );
        }
        assert_eq!(d.resolve("\\Device\\HarddiskVolume10\\"), refused("C:\\"));
    }

    #[test]
    fn resolves_namespace_prefixes_and_system_root() {
        let mut d = devices();
        assert_eq!(d.resolve("\\??\\C:\\x\\a.exe"), local("C:\\x\\a.exe"));
        assert_eq!(d.resolve("\\\\?\\d:\\a.exe"), local("d:\\a.exe"));
        assert_eq!(d.resolve("D:\\a.exe"), local("D:\\a.exe"));
        assert_eq!(
            d.resolve("\\SystemRoot\\System32\\smss.exe"),
            local("C:\\Windows\\System32\\smss.exe")
        );
        // Drives that are not disk volumes, and drive paths without a root.
        assert_eq!(d.resolve("E:\\setup.exe"), refused("E:\\setup.exe"));
        assert_eq!(d.resolve("\\??\\e:\\a.exe"), refused("e:\\a.exe"));
        assert_eq!(d.resolve("C:a.exe"), refused("C:a.exe"));
        assert_eq!(d.resolve("\\??\\C:"), refused("C:"));
        // The Windows folder is never taken from the environment.
        d.system_root = None;
        let name = "\\SystemRoot\\System32\\smss.exe";
        assert_eq!(d.resolve(name), refused(name));
        // An unusual Windows folder gets the same checks as any other path.
        d.system_root = Some("C:\\Win dows.".into());
        assert_eq!(
            d.resolve(name),
            refused("C:\\Win dows.\\System32\\smss.exe")
        );
        d.system_root = Some("\\\\server\\share".into());
        assert_eq!(d.resolve(name), Resolved::Skip);
    }

    #[test]
    fn never_inspects_network_or_unrelated_names() {
        let d = devices();
        for name in [
            "\\??\\UNC\\server\\share\\a.exe",
            "\\\\?\\unc\\server\\share\\a.exe",
            "\\\\server\\share\\a.exe",
            "\\Device\\Mup\\server\\share\\a.exe",
            "\\Device\\LanmanRedirector\\server\\share\\a.exe",
            "Z:\\a.exe",
            "\\??\\Z:\\a.exe",
            // A drive letter that is not present.
            "Y:\\a.exe",
            "\\\\.\\C:\\a.exe",
            "\\??\\GLOBALROOT\\Device\\HarddiskVolume10\\a.exe",
            "\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\a.exe",
            "\\??\\",
            "",
            "a.exe",
            "\\",
            "\\Windows\\a.exe",
            "1:\\a.exe",
        ] {
            assert_eq!(d.resolve(name), Resolved::Skip, "{name}");
        }
    }

    #[test]
    fn refuses_unusual_names_before_opening_anything() {
        let d = devices();
        for name in [
            "C:\\",
            "C:\\dir\\",
            "C:\\dir\\\\a.exe",
            "C:\\.\\a.exe",
            "C:\\dir\\..\\a.exe",
            "C:\\..",
            "C:\\dir/a.exe",
            "C:\\a.exe:stream",
            "C:\\a.exe::$DATA",
            "C:\\a*.exe",
            "C:\\a?.exe",
            "C:\\\"a\".exe",
            "C:\\a|b.exe",
            "C:\\a<b.exe",
            "C:\\a>b.exe",
            "C:\\a\u{1}.exe",
            "C:\\a\u{7f}.exe",
            "C:\\dir \\a.exe",
            "C:\\a.exe ",
            "C:\\a.exe.",
            "C:\\a.\\b.exe",
        ] {
            assert_eq!(d.resolve(name), refused(name), "{name:?}");
        }
        // Device and short names are only names in their folder.
        for name in [
            "C:\\CON",
            "C:\\dir\\nul.exe",
            "C:\\PROGRA~1\\a.exe",
            "C:\\a b\\.hidden\\x.y.exe",
            "C:\\caf\u{e9}\\\u{1f600}.exe",
        ] {
            assert_eq!(d.resolve(name), local(name), "{name:?}");
        }
    }

    #[test]
    fn limits_name_lengths_and_depth() {
        let d = devices();
        // 255 units, counting a character outside the BMP as two.
        let longest = format!("{}\u{1f600}", "n".repeat(253));
        let path = format!("C:\\{longest}");
        assert_eq!(d.resolve(&path), local(&path));
        let path = format!("C:\\{longest}x");
        assert_eq!(d.resolve(&path), refused(&path));
        let path = format!("C:{}", "\\n".repeat(MAX_NAMES));
        assert_eq!(d.resolve(&path), local(&path));
        let path = format!("C:{}", "\\n".repeat(MAX_NAMES + 1));
        assert_eq!(d.resolve(&path), refused(&path));
        // 1,024 units in all, as given or once expanded.
        let long = "n".repeat(MAX_NAME_UNITS - 1);
        let path = format!("C:\\{long}\\{long}\\{long}\\{long}\\x");
        assert_eq!(path.len(), MAX_PATH_UNITS);
        assert_eq!(d.resolve(&path), local(&path));
        let path = format!("{path}x");
        assert_eq!(d.resolve(&path), refused(&path));
        let rest = format!("{long}\\{long}\\{long}\\{}", "x".repeat(241));
        let native = format!("\\Device\\HarddiskVolume1\\{rest}");
        assert!(native.len() > MAX_PATH_UNITS);
        let expected = format!("D:\\{rest}");
        assert!(expected.len() <= MAX_PATH_UNITS);
        assert_eq!(d.resolve(&native), refused(&expected));
        let mut d = d;
        let root = format!("C:\\{}", "w".repeat(200));
        d.system_root = Some(root.clone());
        let rest = format!("{long}\\{long}\\{long}\\{}", "x".repeat(200));
        let name = format!("\\SystemRoot\\{rest}");
        assert!(name.len() <= MAX_PATH_UNITS);
        assert_eq!(d.resolve(&name), refused(&format!("{root}\\{rest}")));
    }

    #[test]
    fn resolves_live_system_volume() {
        let root = windows_folder().unwrap();
        let d = Devices::query();
        assert_eq!(d.system_root.as_deref(), Some(root.as_str()));
        let letter = root.chars().next().unwrap();
        let device = dos_device(letter).unwrap();
        let native = format!("{device}{}\\System32\\cmd.exe", &root[2..]);
        let Resolved::Local(target) = d.resolve(&native) else {
            panic!("{native}");
        };
        assert_eq!(target.path, format!("{root}\\System32\\cmd.exe"));
        assert_eq!(target.device, device);
        assert_eq!(target.file_name(), "cmd.exe");
    }

    /// The checked local target of a drive path, as the inspector resolves it.
    fn target(path: &str) -> Target {
        match Devices::query().resolve(path) {
            Resolved::Local(target) => target,
            other => panic!("{path}: {other:?}"),
        }
    }

    /// Probes a local file as the inspector does.
    fn probe(path: &str) -> Result<Stamp, Reason> {
        let target = target(path);
        let _exposed = Exposure::new().unwrap();
        target.parent(false)?.probe(target.file_name())
    }

    /// Probes and inspects a local file as the inspector does on a miss.
    fn inspect(path: &str) -> Result<Observation, Reason> {
        let target = target(path);
        let _exposed = Exposure::new().unwrap();
        let parent = target.parent(false)?;
        let probe = parent.probe(target.file_name())?;
        parent.inspect(target.file_name(), probe)
    }

    #[test]
    fn maps_open_statuses_to_reasons() {
        use Reason::*;
        let cases = [
            (
                STATUS_REPARSE_POINT_ENCOUNTERED,
                Op::AttributeOpen,
                UnsafePath,
            ),
            (STATUS_REPARSE_POINT_ENCOUNTERED, Op::DataOpen, UnsafePath),
            (STATUS_FILE_IS_A_DIRECTORY, Op::AttributeOpen, Unsupported),
            (STATUS_OBJECT_NAME_NOT_FOUND, Op::AttributeOpen, NotFound),
            (STATUS_OBJECT_PATH_NOT_FOUND, Op::DataOpen, NotFound),
            (STATUS_ACCESS_DENIED, Op::AttributeOpen, AccessDenied),
            (STATUS_SHARING_VIOLATION, Op::DataOpen, InUse),
            (NTSTATUS(0xC000_0001_u32 as i32), Op::AttributeOpen, Unknown),
        ];
        for (status, op, reason) in cases {
            assert_eq!(status_reason(status, op), reason, "{status:?}");
        }
    }

    #[test]
    fn reparse_ancestor_is_refused_before_descent() {
        let device = dos_device(windows_folder().unwrap().chars().next().unwrap()).unwrap();
        let root = || native::open(None, &format!("{device}\\"), Open::Folder).unwrap();
        let directory = FILE_ATTRIBUTE_DIRECTORY.0;
        // The refused handle is consumed and closed; no folder is returned
        // to open anything in.
        for attributes in [
            directory | FILE_ATTRIBUTE_REPARSE_POINT.0,
            directory | FILE_ATTRIBUTE_OFFLINE.0,
            directory | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0,
            FILE_ATTRIBUTE_ARCHIVE.0,
            0,
        ] {
            assert!(matches!(
                Folder::adopt(root(), attributes),
                Err(Reason::UnsafePath)
            ));
        }
        assert!(Folder::adopt(root(), directory).is_ok());
        // The root of the system volume is itself a plain folder.
        assert!(Folder::open(None, &format!("{device}\\"), false).is_ok());
    }

    #[test]
    fn walk_stops_at_marked_folders() {
        let dir = scratch("offline-dir");
        let file = dir.join("a.exe");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&file, pe(0x8664, 0x80)).unwrap();
        let name = file.to_str().unwrap();
        let set = |attributes| unsafe {
            SetFileAttributesW(&HSTRING::from(dir.to_str().unwrap()), attributes)
        };
        set(FILE_ATTRIBUTE_OFFLINE).unwrap();
        let mut inspector = Inspector::new(Mode::Full);
        let refused = Err(Failure {
            path: name.into(),
            reason: Reason::UnsafePath,
            attempted: true,
        });
        assert_eq!(inspector.lookup(name), refused);
        assert_eq!(probe(name), Err(Reason::UnsafePath));
        assert!(inventory(&inspector).seen.is_empty());
        set(FILE_ATTRIBUTE_NORMAL).unwrap();
        assert_eq!(launched(inspector.lookup(name)).change, Change::New);
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn walk_stops_at_linked_folders() {
        let real = scratch("link-real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("a.exe"), pe(0x8664, 0x80)).unwrap();
        let mut inspector = Inspector::new(Mode::Full);
        assert!(
            inspector
                .lookup(real.join("a.exe").to_str().unwrap())
                .is_ok()
        );
        // Absolute and relative links to a local folder.
        for (link, target) in [
            (scratch("link-absolute"), real.clone()),
            (scratch("link-relative"), PathBuf::from("link-real")),
        ] {
            match std::os::windows::fs::symlink_dir(&target, &link) {
                Ok(()) => {
                    let name = link.join("a.exe");
                    let name = name.to_str().unwrap();
                    assert_eq!(
                        inspector.lookup(name),
                        Err(Failure {
                            path: name.into(),
                            reason: Reason::UnsafePath,
                            attempted: true,
                        })
                    );
                    std::fs::remove_dir(&link).unwrap();
                }
                // Creating a link needs a privilege or Developer Mode.
                Err(e) if matches!(e.raw_os_error(), Some(1314 | 1 | 50)) => {
                    eprintln!("skipped folder link check without the privilege to create one");
                }
                Err(e) => panic!("could not create the test link: {e}"),
            }
        }
        assert_eq!(inventory(&inspector).seen.len(), 1);
        std::fs::remove_file(real.join("a.exe")).unwrap();
        std::fs::remove_dir(&real).unwrap();
    }

    #[test]
    fn held_parent_reads_the_file_it_found_after_a_rename() {
        let dir = scratch("renamed");
        let moved = scratch("renamed-away");
        let file = dir.join("a.exe");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&file, pe(0x8664, 0x80)).unwrap();
        let name = file.to_str().unwrap();
        let target = target(name);
        let _exposed = Exposure::new().unwrap();
        let parent = target.parent(false).unwrap();
        // The checked folder moves and another takes its name.
        std::fs::rename(&dir, &moved).unwrap();
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&file, pe(0x14c, 0x80)).unwrap();
        let probe = parent.probe(target.file_name()).unwrap();
        let found = parent.inspect(target.file_name(), probe).unwrap();
        assert_eq!(found.metadata.arch.as_deref(), Some("x64"));
        // A new walk finds the file now at the path.
        let found = inspect(name).unwrap();
        assert_eq!(found.metadata.arch.as_deref(), Some("x86"));
        for dir in [&dir, &moved] {
            std::fs::remove_file(dir.join("a.exe")).unwrap();
            std::fs::remove_dir(dir).unwrap();
        }
    }

    #[test]
    fn stale_drive_mappings_are_refused_until_refreshed() {
        let root = windows_folder().unwrap();
        let path = format!("{root}\\System32\\cmd.exe");
        let live = Devices::query();
        let letter = root.as_bytes()[0];
        let at = usize::from(letter.to_ascii_uppercase() - b'A');
        let Some(Drive::Volume(device)) = live.drives[at].clone() else {
            panic!("{root}");
        };
        let native = format!("{device}{}", &path[2..]);
        // The letter maps to another volume now.
        let mut stale = Devices::query();
        stale.drives[at] = Some(Drive::Volume("\\Device\\HarddiskVolume999999".into()));
        let mut inspector = Inspector {
            devices: stale,
            ..Inspector::new(Mode::Full)
        };
        let refused = |path: &str| {
            Err(Failure {
                path: path.into(),
                reason: Reason::UnsafePath,
                attempted: false,
            })
        };
        assert_eq!(inspector.lookup(&path), refused(&path));
        // The native name is unmapped and refused until a refresh is due.
        assert_eq!(inspector.lookup(&native), refused(&native));
        inspector.refreshed -= REFRESH_INTERVAL;
        assert_eq!(launched(inspector.lookup(&native)).path, path);
        assert_eq!(inspector.lookup(&path), Ok(None));
    }

    #[test]
    fn volumes_moved_to_another_letter_are_found_after_a_refresh() {
        let root = windows_folder().unwrap();
        let path = format!("{root}\\System32\\cmd.exe");
        let live = Devices::query();
        let at = usize::from(root.as_bytes()[0].to_ascii_uppercase() - b'A');
        let Some(Drive::Volume(device)) = live.drives[at].clone() else {
            panic!("{root}");
        };
        let native = format!("{device}{}", &path[2..]);
        // The volume was on another letter when the map was read. That letter
        // must not map to the volume now; nothing is actually remapped.
        let Some(old) = (0..26)
            .filter(|&other| other != at)
            .find(|&other| dos_device(letter(other)).as_deref() != Some(device.as_str()))
        else {
            eprintln!("skipped moved volume check without another letter to simulate");
            return;
        };
        let moved = format!("{}:{}", letter(old), &path[2..]);
        // The stale map holds the volume only on the old letter.
        let mut stale = Devices::query();
        let volume = Some(Drive::Volume(device));
        for drive in &mut stale.drives {
            if *drive == volume {
                *drive = None;
            }
        }
        stale.drives[old] = volume;
        let mut inspector = Inspector {
            devices: stale,
            ..Inspector::new(Mode::Full)
        };
        // Each lookup is refused, with no refresh until one is due.
        for _ in 0..3 {
            assert_eq!(
                inspector.lookup(&native),
                Err(Failure {
                    path: moved.clone(),
                    reason: Reason::UnsafePath,
                    attempted: false,
                })
            );
            assert!(inspector.stale);
        }
        inspector.refreshed -= REFRESH_INTERVAL;
        assert_eq!(launched(inspector.lookup(&native)).path, path);
        assert!(!inspector.stale);
        assert_eq!(inspector.lookup(&native), Ok(None));
    }

    #[test]
    fn hard_links_are_inventoried_per_path() {
        let path = scratch("hard-a.exe");
        let link = scratch("hard-b.exe");
        std::fs::write(&path, pe(0x8664, 0x80)).unwrap();
        std::fs::hard_link(&path, &link).unwrap();
        let mut inspector = Inspector::new(Mode::Full);
        for name in [&path, &link] {
            let launch = launched(inspector.lookup(name.to_str().unwrap()));
            assert_eq!(launch.change, Change::New);
        }
        assert_eq!(inspector.lookup(link.to_str().unwrap()), Ok(None));
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&link).unwrap();
    }

    #[test]
    fn opens_ask_for_permissions_only_when_eligible_and_retry_only_denials() {
        let attempt = |upgraded, ordinary, eligible: bool, results: &[Result<u8, NTSTATUS>]| {
            let mut kinds = Vec::new();
            let mut results = results.iter().copied();
            let opened = open_upgraded(eligible.then_some(upgraded), ordinary, |kind| {
                kinds.push(kind);
                results.next().unwrap()
            });
            (opened, kinds)
        };
        let run = |eligible, results: &[_]| attempt(Both, Data, eligible, results);
        use Open::{Data, DataAndPermissions as Both, Folder, FolderAndPermissions};
        let denied = Err(STATUS_ACCESS_DENIED);
        // Ineligible files get exactly the ordinary open, success or failure.
        assert_eq!(run(false, &[Ok(1)]), (Ok((1, false)), vec![Data]));
        assert_eq!(
            run(false, &[denied]),
            (denied.map(|h| (h, false)), vec![Data])
        );
        // Eligible files ask for both; only a denial is retried, once.
        assert_eq!(run(true, &[Ok(1)]), (Ok((1, true)), vec![Both]));
        assert_eq!(
            run(true, &[denied, Ok(2)]),
            (Ok((2, false)), vec![Both, Data])
        );
        assert_eq!(
            run(true, &[denied, denied]),
            (denied.map(|h| (h, false)), vec![Both, Data])
        );
        for status in [
            STATUS_SHARING_VIOLATION,
            STATUS_OBJECT_NAME_NOT_FOUND,
            STATUS_REPARSE_POINT_ENCOUNTERED,
            STATUS_FILE_IS_A_DIRECTORY,
        ] {
            assert_eq!(run(true, &[Err(status)]), (Err(status), vec![Both]));
        }
        // A folder is retried as an ordinary folder open, never as a file.
        let folder = |results: &[_]| attempt(FolderAndPermissions, Folder, true, results);
        assert_eq!(
            folder(&[Ok(1)]),
            (Ok((1, true)), vec![FolderAndPermissions])
        );
        assert_eq!(
            folder(&[denied, Ok(2)]),
            (Ok((2, false)), vec![FolderAndPermissions, Folder])
        );
        assert_eq!(
            folder(&[Err(STATUS_SHARING_VIOLATION)]),
            (Err(STATUS_SHARING_VIOLATION), vec![FolderAndPermissions])
        );
        assert_eq!(
            attempt(FolderAndPermissions, Folder, false, &[Ok(3)]),
            (Ok((3, false)), vec![Folder])
        );
    }

    #[test]
    fn file_permissions_mode_assesses_new_and_changed_files_only() {
        let path = scratch("permissions.exe");
        std::fs::write(&path, pe(0x8664, 0x80)).unwrap();
        let name = path.to_str().unwrap();
        let mut inspector = Inspector::new(Mode::FilePermissions);
        let reads = permissions::READS.get();
        let launch = launched(inspector.lookup(name));
        assert_eq!(launch.change, Change::New);
        assert!(launch.permissions.is_some());
        assert_eq!(permissions::READS.get(), reads + 1);
        // Unchanged repeats read no permissions.
        assert_eq!(inspector.lookup(name), Ok(None));
        assert_eq!(permissions::READS.get(), reads + 1);
        // A writer makes the check fail as in use, as in full mode, without
        // a retry or a permissions read.
        let writer = OpenOptions::new().write(true).open(&path).unwrap();
        let mut full = Inspector::new(Mode::Full);
        assert_eq!(
            full.lookup(name).map_err(|failure| failure.reason),
            Err(Reason::InUse)
        );
        drop(writer);
        let mut fresh = Inspector::new(Mode::FilePermissions);
        let writer = OpenOptions::new().write(true).open(&path).unwrap();
        assert_eq!(
            fresh.lookup(name).map_err(|failure| failure.reason),
            Err(Reason::InUse)
        );
        assert_eq!(permissions::READS.get(), reads + 1);
        drop(writer);
        // A changed file is assessed again. A different length makes the
        // change certain even when the write keeps the timestamp.
        std::fs::write(&path, pe(0x14c, 0x84)).unwrap();
        let launch = launched(inspector.lookup(name));
        assert!(matches!(launch.change, Change::Changed { .. }));
        assert!(launch.permissions.is_some());
        assert_eq!(permissions::READS.get(), reads + 2);
        // Full mode never assesses permissions.
        let launch = launched(full.lookup(name));
        assert_eq!(launch.permissions, None);
        assert_eq!(permissions::READS.get(), reads + 2);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn permissions_mode_assesses_the_file_and_its_folder_on_inspection_only() {
        let dir = scratch("replacement");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a.exe");
        std::fs::write(&path, pe(0x8664, 0x80)).unwrap();
        let name = path.to_str().unwrap();
        let mut inspector = Inspector::new(Mode::Permissions);
        let reads = permissions::READS.get();
        let launch = launched(inspector.lookup(name));
        assert_eq!(launch.change, Change::New);
        assert!(launch.permissions.is_some());
        // Expects a local NTFS or other ACL-capable disk: the file's DACL
        // and then its folder's are each read once.
        assert!(launch.replacement.is_some());
        assert_eq!(permissions::READS.get(), reads + 2);
        // Unchanged repeats read no permissions.
        assert_eq!(inspector.lookup(name), Ok(None));
        assert_eq!(permissions::READS.get(), reads + 2);
        // A writer makes the check fail as in use, as in full mode.
        let writer = OpenOptions::new().write(true).open(&path).unwrap();
        let mut fresh = Inspector::new(Mode::Permissions);
        assert_eq!(
            fresh.lookup(name).map_err(|failure| failure.reason),
            Err(Reason::InUse)
        );
        drop(writer);
        // So does a missing file, after the folder was opened.
        let missing = dir.join("missing.exe");
        assert_eq!(
            fresh
                .lookup(missing.to_str().unwrap())
                .map_err(|failure| failure.reason),
            Err(Reason::NotFound)
        );
        assert_eq!(permissions::READS.get(), reads + 2);
        // A changed file is assessed again.
        std::fs::write(&path, pe(0x14c, 0x84)).unwrap();
        let launch = launched(inspector.lookup(name));
        assert!(matches!(launch.change, Change::Changed { .. }));
        assert!(launch.permissions.is_some() && launch.replacement.is_some());
        assert_eq!(permissions::READS.get(), reads + 4);
        // The other modes never assess replacement.
        let launch = launched(Inspector::new(Mode::FilePermissions).lookup(name));
        assert!(launch.permissions.is_some());
        assert_eq!(launch.replacement, None);
        assert_eq!(permissions::READS.get(), reads + 5);
        let launch = launched(Inspector::new(Mode::Full).lookup(name));
        assert_eq!((launch.permissions, launch.replacement), (None, None));
        assert_eq!(permissions::READS.get(), reads + 5);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn replacement_reads_the_held_folder_only_when_it_may() {
        let dir = scratch("held-folder");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a.exe");
        std::fs::write(&path, pe(0x8664, 0x80)).unwrap();
        let target = target(path.to_str().unwrap());
        let name = target.file_name();
        let _exposed = Exposure::new().unwrap();
        let reads = permissions::READS.get();
        // The upgraded folder is synchronous, so its volume can be queried.
        let parent = target.parent(true).unwrap();
        assert!(parent.readable);
        assert!(permissions::local_disk(parent.handle.as_handle()));
        let probe = parent.probe(name).unwrap();
        let (_, _, replacement) = parent.inspect_permissions(name, probe, true, true).unwrap();
        assert!(replacement.is_some());
        assert_eq!(permissions::READS.get(), reads + 2);
        // An ordinary folder, as after a refused upgrade, is never queried,
        // and the file's own result is kept.
        let parent = target.parent(false).unwrap();
        assert!(!parent.readable);
        let (_, direct, replacement) = parent.inspect_permissions(name, probe, true, true).unwrap();
        assert_eq!(replacement, Some(Replacement::Unknown));
        assert_eq!(permissions::READS.get(), reads + 3);
        let parent = target.parent(false).unwrap();
        let (_, file_only, replacement) = parent
            .inspect_permissions(name, probe, true, false)
            .unwrap();
        assert_eq!((file_only, replacement), (direct, None));
        assert_eq!(permissions::READS.get(), reads + 4);
        // A file not on a local disk is read for neither.
        let parent = target.parent(true).unwrap();
        let (_, direct, replacement) = parent
            .inspect_permissions(name, probe, false, true)
            .unwrap();
        let unknown = (Permissions::Unknown, Some(Replacement::Unknown));
        assert_eq!((direct, replacement), unknown);
        assert_eq!(permissions::READS.get(), reads + 4);
        drop(_exposed);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn a_volume_root_holding_the_file_is_the_upgraded_folder() {
        // Nothing at the root is created or opened but the root itself.
        let drive = windows_folder().unwrap();
        let missing = format!(
            "{}\\stillwatch-missing-{}.exe",
            &drive[..2],
            std::process::id()
        );
        let target = target(&missing);
        assert_eq!(target.names.len(), 1);
        let _exposed = Exposure::new().unwrap();
        // The root is asked for the upgrade: it can read its permissions
        // exactly when the same upgraded open of it succeeds natively, which
        // a root's own ACL may refuse, and then its volume can be queried.
        let root = format!("{}\\", target.device);
        let native = native::open(None, &root, Open::FolderAndPermissions);
        match target.parent(true) {
            Ok(folder) => {
                assert_eq!(folder.readable, native.is_ok());
                assert!(!folder.readable || permissions::local_disk(folder.handle.as_handle()));
            }
            Err(_) => assert!(native.is_err_and(|status| status != STATUS_ACCESS_DENIED)),
        }
        assert!(!target.parent(false).unwrap().readable);
    }

    #[test]
    fn lookups_restore_the_placeholder_mode() {
        let mode = || unsafe { RtlQueryThreadPlaceholderCompatibilityMode() };
        let before = mode();
        let mut inspector = Inspector::new(Mode::Full);
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();
        assert!(inspector.lookup(exe).unwrap().is_some());
        assert_eq!(mode(), before);
        // An unchanged repeat, and failures at the walk and at the file.
        assert_eq!(inspector.lookup(exe), Ok(None));
        assert_eq!(mode(), before);
        let missing = scratch("missing-dir\\a.exe");
        assert!(inspector.lookup(missing.to_str().unwrap()).is_err());
        assert_eq!(mode(), before);
        let text = scratch("mode.exe");
        std::fs::write(&text, "not an image").unwrap();
        assert!(inspector.lookup(text.to_str().unwrap()).is_err());
        assert_eq!(mode(), before);
        std::fs::remove_file(&text).unwrap();
    }

    fn pe(machine: u16, offset: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; offset as usize + 6];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&offset.to_le_bytes());
        bytes[offset as usize..][..4].copy_from_slice(b"PE\0\0");
        bytes[offset as usize + 4..].copy_from_slice(&machine.to_le_bytes());
        bytes
    }

    /// Reads the machine field of an image in memory.
    fn pe_machine(bytes: impl AsRef<[u8]>) -> Result<u16, Reason> {
        let bytes = bytes.as_ref();
        let image = pe::read(Cursor::new(bytes), bytes.len() as u64).map_err(fault_reason)?;
        Ok(image.machine)
    }

    #[test]
    fn parses_pe_machine_and_rejects_malformed_headers() {
        assert_eq!(pe_machine(pe(0x8664, 0x80)), Ok(0x8664));
        assert_eq!(pe_machine(pe(0xaa64, 0x40)), Ok(0xaa64));
        let mut not_mz = pe(0x14c, 0x80);
        not_mz[0] = b'X';
        assert_eq!(pe_machine(not_mz), Err(Reason::Header));
        let mut bad_signature = pe(0x14c, 0x80);
        bad_signature[0x80] = b'X';
        assert_eq!(pe_machine(bad_signature), Err(Reason::Header));
        let mut truncated = pe(0x14c, 0x80);
        truncated.truncate(0x83);
        assert_eq!(pe_machine(truncated), Err(Reason::Header));
        let mut inside_dos_header = pe(0x14c, 0x80);
        inside_dos_header[0x3c..0x40].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(pe_machine(inside_dos_header), Err(Reason::Header));
        let mut far = pe(0x14c, 0x80);
        far[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(pe_machine(far), Err(Reason::Header));
        assert_eq!(pe_machine(b"MZ"), Err(Reason::Header));
        assert_eq!(machine_name(0x14c), "x86");
        assert_eq!(machine_name(0x1234), "0x1234");
    }

    #[test]
    fn reads_real_system_binary() {
        let path = format!(
            "{}\\System32\\cmd.exe",
            std::env::var("SystemRoot").unwrap()
        );
        let found = inspect(&path).unwrap();
        assert!(!found.incomplete);
        let metadata = found.metadata;
        assert!(metadata.arch.is_some());
        assert_eq!(metadata.company.as_deref(), Some("Microsoft Corporation"));
        assert!(metadata.product.is_some());
        assert!(metadata.product_version.is_some());
        assert!(metadata.file_version.is_some());
    }

    #[test]
    fn reads_architecture_and_version_of_own_image() {
        let exe = std::env::current_exe().unwrap();
        let found = inspect(exe.to_str().unwrap()).unwrap();
        // Test builds embed the same version resource as stillwatch.exe.
        assert!(!found.incomplete);
        let metadata = found.metadata;
        let expected = if cfg!(target_arch = "x86_64") {
            "x64"
        } else if cfg!(target_arch = "aarch64") {
            "ARM64"
        } else {
            "x86"
        };
        assert_eq!(metadata.arch.as_deref(), Some(expected));
        assert_eq!(metadata.company, None);
        assert_eq!(metadata.product.as_deref(), Some("Stillwatch"));
        let version = Some(env!("CARGO_PKG_VERSION"));
        assert_eq!(metadata.product_version.as_deref(), version);
        assert_eq!(metadata.file_version.as_deref(), version);
        assert_eq!(metadata.fixed, Some(pe::package_numbers()));
    }

    /// A path in a temp folder this test process created and alone owns, so
    /// fixtures never open or remove anything that was already there.
    fn scratch(name: &str) -> PathBuf {
        static ROOT: OnceLock<PathBuf> = OnceLock::new();
        ROOT.get_or_init(|| {
            let temp = std::env::temp_dir();
            let id = std::process::id();
            for n in 0..64 {
                let dir = temp.join(format!("stillwatch-test-{id}-{n}"));
                match std::fs::create_dir(&dir) {
                    Ok(()) => return dir,
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => panic!("could not create a scratch folder: {e}"),
                }
            }
            panic!("no free scratch folder name");
        })
        .join(name)
    }

    #[test]
    fn missing_and_non_pe_files_have_no_metadata() {
        assert_eq!(
            inspect("C:\\stillwatch\\missing.exe"),
            Err(Reason::NotFound)
        );
        let path = scratch("text.exe");
        std::fs::write(&path, "not an image").unwrap();
        assert_eq!(inspect(path.to_str().unwrap()), Err(Reason::Header));
        // Six bytes from the PE signature through the machine field give
        // the architecture, but the version check is incomplete.
        std::fs::write(&path, pe(0x14c, 0x80)).unwrap();
        let found = inspect(path.to_str().unwrap()).unwrap();
        assert!(found.incomplete);
        assert_eq!(found.metadata.arch.as_deref(), Some("x86"));
        assert_eq!(found.metadata.product, None);
        // One byte fewer fails.
        std::fs::write(&path, &pe(0x14c, 0x80)[..0x85]).unwrap();
        assert_eq!(inspect(path.to_str().unwrap()), Err(Reason::Header));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn classifies_failed_operations() {
        use Op::*;
        use Reason::*;
        let code = io::Error::from_raw_os_error;
        let eof = || io::Error::from(io::ErrorKind::UnexpectedEof);
        let cases = [
            (AttributeOpen, code(2), NotFound),
            (Metadata, code(3), NotFound),
            (Read, code(2), NotFound),
            (AttributeOpen, code(5), AccessDenied),
            // A read or seek can fail after a successful open.
            (Read, code(5), AccessDenied),
            (Seek, code(5), AccessDenied),
            (DataOpen, code(32), InUse),
            (Read, code(33), InUse),
            (DataOpen, code(23), Unreadable),
            (Read, code(30), Unreadable),
            (Read, eof(), Header),
            (Read, code(38), Header),
            (Seek, eof(), Unreadable),
            (DataOpen, code(38), Unknown),
            // Remaining errors, with or without a Windows code.
            (Read, code(1234), Unreadable),
            (Seek, io::Error::other("x"), Unreadable),
            (Read, io::Error::other("x"), Unreadable),
            (AttributeOpen, code(1234), Unknown),
            (Metadata, io::Error::other("x"), Unknown),
            (DataOpen, eof(), Unknown),
        ];
        for (op, error, reason) in cases {
            assert_eq!(classify(op, &error), reason, "{op:?} {error:?}");
        }
    }

    /// A reader whose reads fail with a Windows error code.
    struct Failing(i32);

    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(self.0))
        }
    }

    impl Seek for Failing {
        fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
            Err(io::Error::from_raw_os_error(self.0))
        }
    }

    #[test]
    fn header_read_errors_keep_their_reason() {
        let reason = |code| {
            pe::read(Failing(code), 1 << 20)
                .map(|_| ())
                .map_err(fault_reason)
        };
        assert_eq!(reason(5), Err(Reason::AccessDenied));
        assert_eq!(reason(33), Err(Reason::InUse));
        assert_eq!(reason(1234), Err(Reason::Unreadable));
    }

    #[test]
    fn stamps_only_regular_files() {
        let missing = scratch("missing-dir\\a.exe");
        assert_eq!(probe(missing.to_str().unwrap()), Err(Reason::NotFound));
        // A directory is refused by both file opens.
        let dir = scratch("directory.exe");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(probe(dir.to_str().unwrap()), Err(Reason::Unsupported));
        assert_eq!(inspect(dir.to_str().unwrap()), Err(Reason::Unsupported));
        std::fs::remove_dir(&dir).unwrap();
        // A file symbolic link is opened itself and is not a regular file.
        // Creating one needs a privilege or Developer Mode.
        let target = scratch("link-target.exe");
        let link = scratch("link.exe");
        std::fs::write(&target, pe(0x14c, 0x80)).unwrap();
        let _ = std::fs::remove_file(&link);
        match std::os::windows::fs::symlink_file(&target, &link) {
            Ok(()) => {
                assert_eq!(probe(link.to_str().unwrap()), Err(Reason::Unsupported));
                assert_eq!(inspect(link.to_str().unwrap()), Err(Reason::Unsupported));
                std::fs::remove_file(&link).unwrap();
            }
            // Missing privilege or a filesystem without symlink support.
            Err(e) if matches!(e.raw_os_error(), Some(1314 | 1 | 50)) => {}
            Err(e) => panic!("could not create the test symlink: {e}"),
        }
        std::fs::remove_file(&target).unwrap();
    }

    /// A complete check that read `metadata` from a file with `stamp`.
    fn checked(stamp: Stamp, metadata: Metadata) -> Result<Observation, Reason> {
        Ok(Observation {
            stamp,
            metadata,
            incomplete: false,
        })
    }

    fn version(file_version: &str) -> Metadata {
        Metadata {
            file_version: Some(file_version.into()),
            ..Default::default()
        }
    }

    #[test]
    fn displayed_versions_are_the_text_or_else_the_fixed_numbers() {
        let displayed = |metadata: &Metadata| {
            [
                metadata.display_product_version(),
                metadata.display_file_version(),
            ]
            .map(|version| version.map(Cow::into_owned))
        };
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(displayed(&Metadata::default()), [None, None]);
        assert_eq!(displayed(&version("1 (b)")), [None, some("1 (b)")]);
        // Zeros are a version, and components use all their bits.
        let numbered = Metadata {
            fixed: Some(pe::FixedVersions {
                file: [32769, 2, 3, 65535],
                product: [0; 4],
            }),
            ..Default::default()
        };
        assert_eq!(
            displayed(&numbered),
            [some("0.0.0.0"), some("32769.2.3.65535")]
        );
    }

    fn stamp(size: u64) -> Stamp {
        Stamp {
            size,
            modified: 1,
            created: 1,
            file: Some((1, [1; 16])),
            usn: Some(1),
            journal: Some(1),
        }
    }

    /// A version 2 or 3 USN record with a short name, as the file system returns it.
    fn usn_record(major: u16, usn: i64) -> Vec<u8> {
        let at = usn_offset(major).unwrap_or(std::mem::offset_of!(USN_RECORD_V3, Usn));
        let mut bytes = vec![0u8; at + 40];
        let length = bytes.len() as u32;
        bytes[..4].copy_from_slice(&length.to_le_bytes());
        bytes[4..6].copy_from_slice(&major.to_le_bytes());
        bytes[at..at + 8].copy_from_slice(&usn.to_le_bytes());
        bytes
    }

    #[test]
    fn parses_usn_records_and_rejects_invalid_ones() {
        assert_eq!(record_usn(&usn_record(2, 7)), Some(7));
        assert_eq!(record_usn(&usn_record(3, 1 << 40)), Some(1 << 40));
        for major in [0, 1, 4, u16::MAX] {
            assert_eq!(record_usn(&usn_record(major, 7)), None);
        }
        assert_eq!(record_usn(&usn_record(3, -1)), None);
        // A record cut short, or claiming more bytes than were returned.
        let record = usn_record(3, 7);
        assert_eq!(record_usn(&record[..44]), None);
        assert_eq!(record_usn(&record[..6]), None);
        assert_eq!(record_usn(&[]), None);
        let mut long = record.clone();
        long[..4].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(record_usn(&long), None);
        let mut short = record;
        short[..4].copy_from_slice(&40u32.to_le_bytes());
        assert_eq!(record_usn(&short), None);
    }

    #[test]
    fn handles_without_ids_or_journals_have_none() {
        // A pipe has neither a file ID nor a change journal.
        let (reader, _writer) = std::io::pipe().unwrap();
        let handle = HANDLE(reader.as_raw_handle());
        assert_eq!(file_id(handle), None);
        assert_eq!(file_usn(handle), None);
        assert_eq!(journal_id(handle, 1), None);
    }

    #[test]
    fn journal_id_only_for_usns_the_journal_issued() {
        let journal = USN_JOURNAL_DATA_V0 {
            UsnJournalID: 9,
            LowestValidUsn: 100,
            NextUsn: 200,
            ..Default::default()
        };
        assert_eq!(issued_by(&journal, 100), Some(9));
        assert_eq!(issued_by(&journal, 199), Some(9));
        // Left from before the journal, or from an earlier journal.
        assert_eq!(issued_by(&journal, 99), None);
        assert_eq!(issued_by(&journal, 200), None);
        // An inconsistent reply issues nothing.
        let reversed = USN_JOURNAL_DATA_V0 {
            LowestValidUsn: 200,
            NextUsn: 100,
            ..journal
        };
        assert_eq!(issued_by(&reversed, 150), None);
    }

    /// Rewrites a file in place and replaces it by rename, each time keeping
    /// its size and times. Without a journal or file IDs the stamp cannot
    /// tell these apart, so `require` demands both are available.
    fn check_changes_that_keep_size_and_times(file: &str, require: bool) {
        let path = scratch(file);
        let name = path.to_str().unwrap();
        let set_mtime = |path: &PathBuf| {
            let modified = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
            let file = OpenOptions::new().write(true).open(path).unwrap();
            file.set_modified(modified).unwrap();
        };
        std::fs::write(&path, "one").unwrap();
        set_mtime(&path);
        let mut inventory = Inventory::default();
        let stamp = probe(name).unwrap();
        let (_, change) = inventory
            .record(name, stamp, || checked(stamp, version("1")))
            .unwrap()
            .unwrap();
        assert_eq!(change, Change::New);
        assert_eq!(
            inventory.record(name, probe(name).unwrap(), || unreachable!()),
            Ok(None)
        );
        std::fs::write(&path, "two").unwrap();
        set_mtime(&path);
        let rewritten = probe(name).unwrap();
        assert_eq!(
            (
                rewritten.size,
                rewritten.modified,
                rewritten.created,
                rewritten.file
            ),
            (stamp.size, stamp.modified, stamp.created, stamp.file)
        );
        // A journal that issued the new USN moved it past the old one.
        let journaled = rewritten.journal.is_some();
        assert!(journaled || !require);
        if journaled {
            assert!(rewritten.usn > stamp.usn);
        }
        let expected = (rewritten != stamp).then(|| changed("1", "2"));
        assert_eq!(
            inventory
                .record(name, rewritten, || checked(rewritten, version("2")))
                .unwrap()
                .map(|(_, change)| change),
            expected
        );
        let last = if expected.is_some() { "2" } else { "1" };
        // A different file renamed over the path has a new ID.
        let other = scratch(&format!("other-{file}"));
        std::fs::write(&other, "two").unwrap();
        set_mtime(&other);
        std::fs::rename(&other, &path).unwrap();
        let replaced = probe(name).unwrap();
        assert_eq!(
            (replaced.size, replaced.modified),
            (rewritten.size, rewritten.modified)
        );
        assert!(replaced.file.is_some() || !require);
        if replaced.file.is_some() {
            assert_ne!(replaced.file, rewritten.file);
        }
        assert_eq!(
            inventory
                .record(name, replaced, || checked(replaced, version("3")))
                .unwrap()
                .map(|(_, change)| change),
            (replaced != rewritten).then(|| changed(last, "3"))
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn stamp_detects_changes_that_keep_size_and_times_when_supported() {
        check_changes_that_keep_size_and_times("rewrite.exe", false);
    }

    /// Needs a temp folder on a volume with an active change journal and file
    /// IDs, such as a default NTFS system volume: `cargo test -- --exact
    /// --ignored inspect::tests::stamp_detects_changes_that_keep_size_and_times_with_journal`.
    #[test]
    #[ignore = "needs an active change journal on the temp volume"]
    fn stamp_detects_changes_that_keep_size_and_times_with_journal() {
        check_changes_that_keep_size_and_times("journal.exe", true);
    }

    #[test]
    fn identity_and_usn_differences_or_transitions_are_changes() {
        let base = stamp(1);
        let variants = [
            Stamp {
                file: Some((2, [1; 16])),
                ..base
            },
            Stamp {
                file: Some((1, [2; 16])),
                ..base
            },
            Stamp { file: None, ..base },
            Stamp {
                usn: Some(2),
                ..base
            },
            Stamp { usn: None, ..base },
            Stamp {
                journal: Some(2),
                ..base
            },
            // A valid USN whose journal context is unavailable.
            Stamp {
                journal: None,
                ..base
            },
        ];
        for variant in variants {
            let mut inventory = Inventory::default();
            inventory
                .record("a", base, || checked(base, version("1")))
                .unwrap();
            assert_eq!(
                inventory
                    .record("a", variant, || checked(variant, version("1")))
                    .unwrap()
                    .unwrap()
                    .1,
                changed("1", "1")
            );
            // The reverse transition, such as a journal becoming available, too.
            assert_eq!(
                inventory
                    .record("a", base, || checked(base, version("1")))
                    .unwrap()
                    .unwrap()
                    .1,
                changed("1", "1")
            );
        }
    }

    #[test]
    fn unchanged_stamps_without_ids_or_usns_stay_silent() {
        // Volumes without file IDs or change journals fall back to the other parts.
        let weak = Stamp {
            file: None,
            usn: None,
            journal: None,
            ..stamp(1)
        };
        let mut inventory = Inventory::default();
        let (_, change) = inventory
            .record("a", weak, || checked(weak, version("1")))
            .unwrap()
            .unwrap();
        assert_eq!(change, Change::New);
        assert_eq!(inventory.record("a", weak, || unreachable!()), Ok(None));
        let (_, change) = inventory
            .record("a", Stamp { size: 2, ..weak }, || {
                checked(Stamp { size: 2, ..weak }, version("2"))
            })
            .unwrap()
            .unwrap();
        assert_eq!(change, changed("1", "2"));
        // A valid USN without journal context is still compared on its own.
        let unjournaled = Stamp {
            journal: None,
            ..stamp(1)
        };
        let mut inventory = Inventory::default();
        inventory
            .record("b", unjournaled, || checked(unjournaled, version("1")))
            .unwrap();
        assert_eq!(
            inventory.record("b", unjournaled, || unreachable!()),
            Ok(None)
        );
        let moved = Stamp {
            usn: Some(2),
            ..unjournaled
        };
        assert_eq!(
            inventory
                .record("b", moved, || checked(moved, version("1")))
                .unwrap()
                .unwrap()
                .1,
            changed("1", "1")
        );
    }

    fn changed(old: &str, new: &str) -> Change {
        Change::Changed {
            old: Some(old.into()),
            new: Some(new.into()),
        }
    }

    #[test]
    fn inventory_reports_new_and_changed_files_once() {
        let path = scratch("inventory.exe");
        let other = scratch("other.exe");
        let name = path.to_str().unwrap();
        std::fs::write(&path, "one").unwrap();
        std::fs::write(&other, "one").unwrap();
        let mut inventory = Inventory::default();
        let mut loads = 0;
        let mut record = |inventory: &mut Inventory, key: &str| {
            let stamp = probe(key)?;
            let found = inventory.record(key, stamp, || {
                loads += 1;
                checked(stamp, version(&format!("{loads}.0")))
            })?;
            Ok(found.map(|(found, change)| (found.metadata, change)))
        };
        assert_eq!(
            record(&mut inventory, name),
            Ok(Some((version("1.0"), Change::New)))
        );
        // Unchanged repeats, in any case, are silent and not reinspected.
        assert_eq!(record(&mut inventory, name), Ok(None));
        assert_eq!(record(&mut inventory, &name.to_uppercase()), Ok(None));
        // A distinct path is inventoried separately.
        let (_, change) = record(&mut inventory, other.to_str().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(change, Change::New);
        std::fs::write(&path, "changed").unwrap();
        assert_eq!(
            record(&mut inventory, name),
            Ok(Some((version("3.0"), changed("1.0", "3.0"))))
        );
        assert_eq!(record(&mut inventory, name), Ok(None));
        // A missing file is reported as such and keeps the earlier entry.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(record(&mut inventory, name), Err(Reason::NotFound));
        assert_eq!(inventory.seen.len(), 2);
        std::fs::write(&path, "replaced file").unwrap();
        assert_eq!(
            record(&mut inventory, name).unwrap().unwrap().1,
            changed("3.0", "4.0")
        );
        assert_eq!(loads, 4);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&other).unwrap();
    }

    #[test]
    fn failed_inspection_returns_why_and_keeps_prior_state() {
        let mut inventory = Inventory::default();
        let failed = || Err(Reason::InUse);
        assert_eq!(inventory.record("a", stamp(1), failed), Err(Reason::InUse));
        assert!(inventory.seen.is_empty());
        // A path that failed once is still new when it can be read.
        let (_, change) = inventory
            .record("a", stamp(1), || checked(stamp(1), version("1")))
            .unwrap()
            .unwrap();
        assert_eq!(change, Change::New);
        // A changed file that fails is tried again on every sighting.
        for _ in 0..2 {
            assert_eq!(inventory.record("a", stamp(2), failed), Err(Reason::InUse));
        }
        // The original stamp is still the recorded one, so it stays silent.
        assert_eq!(inventory.record("a", stamp(1), || unreachable!()), Ok(None));
        // The failed reads did not replace the recorded version.
        let (_, change) = inventory
            .record("a", stamp(2), || checked(stamp(2), version("2")))
            .unwrap()
            .unwrap();
        assert_eq!(change, changed("1", "2"));
        assert_eq!(inventory.record("a", stamp(2), || unreachable!()), Ok(None));
    }

    #[test]
    fn a_missed_version_is_read_again_only_if_asked_and_never_recorded() {
        fn never() -> Result<Observation, Reason> {
            panic!("read")
        }
        let [v1, v2, v3] = [1, 2, 3].map(stamp);
        let if_missed = |missed| missed;
        let mut inventory = Inventory::default();
        // A path that is not tracked has nothing to note.
        inventory.set_missed("a", true);
        assert!(inventory.seen.is_empty());
        inventory
            .record("a", v1, || checked(v1, version("1")))
            .unwrap();
        // Room alone is no reason to read, and neither is a miss alone.
        assert_eq!(
            inventory.record_or_retry("a", v1, if_missed, never),
            Ok(None)
        );
        inventory.set_missed("A", true);
        assert_eq!(
            inventory.record_or_retry("a", v1, |_| false, never),
            Ok(None)
        );
        // Both are, in any case and after a failure, until this is noted.
        let failed = || Err(Reason::InUse);
        assert_eq!(
            inventory.record_or_retry("a", v1, if_missed, failed),
            Ok(None)
        );
        for path in ["a", "A"] {
            let found =
                inventory.record_or_retry(path, v1, if_missed, || checked(v1, version("again")));
            let again = checked(v1, version("again")).unwrap();
            assert_eq!(found, Ok(Some((again, None))));
        }
        inventory.set_missed("a", false);
        assert_eq!(
            inventory.record_or_retry("a", v1, if_missed, never),
            Ok(None)
        );

        // The caller may also ask for one that was not missed, but is not asked
        // about any other. Reading it does not make it missed.
        let again = checked(v1, version("again")).unwrap();
        let found = inventory.record_or_retry("a", v1, |missed| !missed, || Ok(again));
        assert!(matches!(found, Ok(Some((_, None)))));
        assert!(!inventory.seen["a"].missed);

        // A newer version is an ordinary change from the version recorded, and
        // was not missed itself. Failing to read it stays an error.
        inventory.set_missed("a", true);
        assert_eq!(
            inventory.record_or_retry("a", v2, |_| unreachable!(), failed),
            Err(Reason::InUse)
        );
        assert!(inventory.seen["a"].missed);
        for (retry, stamp, old, new) in [(true, v2, "1", "2"), (false, v3, "2", "3")] {
            let (_, change) = inventory
                .record_or_retry("a", stamp, |_| retry, || checked(stamp, version(new)))
                .unwrap()
                .unwrap();
            assert_eq!(change, Some(changed(old, new)));
            assert_eq!(
                inventory.record_or_retry("a", stamp, if_missed, never),
                Ok(None)
            );
            inventory.set_missed("a", true);
        }
        assert_eq!(inventory.seen.len(), 1);
    }

    /// A check from a file with `stamp` whose version details are incomplete.
    fn partial(stamp: Stamp) -> Result<Observation, Reason> {
        Ok(Observation {
            stamp,
            metadata: Metadata {
                arch: Some("x64".into()),
                ..Default::default()
            },
            incomplete: true,
        })
    }

    #[test]
    fn observes_stamp_and_image_through_one_file() {
        let image = pe(0x8664, 0x80);
        let len = image.len() as u64;
        let sized = |size| Stamp { size, ..stamp(1) };
        let found = observe(Cursor::new(&image), sized(len), |_| Ok(sized(len))).unwrap();
        assert_eq!(found.stamp, sized(len));
        assert!(found.incomplete);
        assert_eq!(found.metadata.arch.as_deref(), Some("x64"));
        // A stamp that changes during the read fails the check, as does a
        // file that ends before its recorded size.
        let moved = Stamp {
            usn: Some(2),
            ..sized(len)
        };
        let first = sized(len);
        let mut stamps = [first, moved].into_iter();
        assert_eq!(
            observe(Cursor::new(&image), first, |_| Ok(stamps.next().unwrap())),
            Err(Reason::Changed)
        );
        let long = sized(len + 100);
        assert_eq!(
            observe(Cursor::new(&image), long, |_| Ok(long)),
            Err(Reason::Changed)
        );
        // A file that becomes unsupported, or whose header is rejected, fails.
        let mut stamps = [Ok(sized(len)), Err(Reason::Unsupported)].into_iter();
        assert_eq!(
            observe(Cursor::new(&image), sized(len), |_| stamps.next().unwrap()),
            Err(Reason::Unsupported)
        );
        let mut text = image.clone();
        text[0] = b'X';
        assert_eq!(
            observe(Cursor::new(&text), sized(len), |_| Ok(sized(len))),
            Err(Reason::Header)
        );
    }

    /// Observes, against `expected`, a file whose first stamp is `first` and
    /// whose reads fail with access denied, a reason only reading the image
    /// can return here.
    fn first_stamp(expected: Stamp, first: Result<Stamp, Reason>) -> Result<Observation, Reason> {
        let mut stamps = 0;
        let found = observe(Failing(5), expected, |_| {
            stamps += 1;
            first
        });
        // No second stamp follows a failed or refused read.
        assert_eq!(stamps, 1);
        found
    }

    #[test]
    fn a_first_stamp_unlike_the_probe_fails_before_the_image_is_read() {
        // A valid size, so a matching stamp goes on to read the image.
        let probe = stamp(1 << 20);
        assert_eq!(first_stamp(probe, Ok(probe)), Err(Reason::AccessDenied));
        // Any difference, including an ID, USN or journal gained or lost,
        // fails as changed without reading the image.
        let with = |change: fn(&mut Stamp)| {
            let mut other = probe;
            change(&mut other);
            other
        };
        let differing = [
            with(|s| s.size = 1),
            with(|s| s.modified = 2),
            with(|s| s.created = 2),
            with(|s| s.file = Some((1, [2; 16]))),
            with(|s| s.file = Some((2, [1; 16]))),
            with(|s| s.usn = Some(2)),
            with(|s| s.journal = Some(2)),
            with(|s| s.file = None),
            with(|s| s.usn = None),
            with(|s| s.journal = None),
        ];
        for other in differing {
            assert_eq!(first_stamp(probe, Ok(other)), Err(Reason::Changed));
            assert_eq!(first_stamp(other, Ok(probe)), Err(Reason::Changed));
        }
        // Parts absent from both stamps are equal, as without file IDs or a
        // change journal.
        let weak = Stamp {
            file: None,
            usn: None,
            journal: None,
            ..probe
        };
        assert_eq!(first_stamp(weak, Ok(weak)), Err(Reason::AccessDenied));
        // A first stamp that cannot be read keeps its own reason.
        for reason in [Reason::Unsupported, Reason::NotFound, Reason::Unknown] {
            assert_eq!(first_stamp(probe, Err(reason)), Err(reason));
        }
    }

    #[test]
    fn a_refused_permissions_open_falls_back_once_and_still_compares_stamps() {
        let image = pe(0x8664, 0x80);
        let probe = stamp(image.len() as u64);
        let other = Stamp {
            usn: Some(2),
            ..probe
        };
        for (first, expected) in [(probe, Ok(probe)), (other, Err(Reason::Changed))] {
            let mut kinds = Vec::new();
            let mut results = [Err(STATUS_ACCESS_DENIED), Ok(Cursor::new(&image))].into_iter();
            let (file, readable) =
                open_upgraded(Some(Open::DataAndPermissions), Open::Data, |kind| {
                    kinds.push(kind);
                    results.next().unwrap()
                })
                .unwrap();
            assert_eq!(kinds, [Open::DataAndPermissions, Open::Data]);
            assert!(!readable);
            assert_eq!(
                observe(file, probe, |_| Ok(first)).map(|found| found.stamp),
                expected
            );
        }
    }

    /// Replaces the file at `path` by renaming another over it, one byte
    /// longer, so its stamp differs on any file system.
    fn replace(path: &Path, bytes: &[u8]) {
        let other = path.with_extension("new");
        let mut longer = bytes.to_vec();
        longer.push(0);
        std::fs::write(&other, longer).unwrap();
        std::fs::rename(&other, path).unwrap();
    }

    #[test]
    fn a_file_replaced_after_its_probe_is_refused_in_every_assessment() {
        let dir = scratch("replaced-after-probe");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a.exe");
        let image = pe(0x8664, 0x80);
        let name = path.to_str().unwrap();
        let target = target(name);
        let file = target.file_name();
        let _exposed = Exposure::new().unwrap();
        // Full, file permissions and permissions assessments.
        for (upgrade, assess) in [(false, None), (false, Some(false)), (true, Some(true))] {
            let inspect = |parent: Folder, probe| match assess {
                None => parent.inspect(file, probe),
                Some(both) => parent
                    .inspect_permissions(file, probe, true, both)
                    .map(|(found, _, _)| found),
            };
            std::fs::write(&path, &image).unwrap();
            let reads = permissions::READS.get();
            let parent = target.parent(upgrade).unwrap();
            let probe = parent.probe(file).unwrap();
            replace(&path, &image);
            assert_eq!(inspect(parent, probe), Err(Reason::Changed));
            // No permissions are assessed for a refused file.
            assert_eq!(permissions::READS.get(), reads);
            // A later stable probe and inspection succeed.
            let parent = target.parent(upgrade).unwrap();
            let probe = parent.probe(file).unwrap();
            assert_eq!(inspect(parent, probe).map(|found| found.stamp), Ok(probe));
        }
        drop(_exposed);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn a_refused_mismatch_keeps_the_recorded_version() {
        let image = pe(0x8664, 0x80);
        let a = stamp(image.len() as u64);
        let b = Stamp { usn: Some(2), ..a };
        let image = &image;
        let inspect = |probe, first| move || observe(Cursor::new(image), probe, |_| Ok(first));
        let mut inventory = Inventory::default();
        let (_, change) = inventory.record("a", a, inspect(a, a)).unwrap().unwrap();
        assert_eq!(change, Change::New);
        // Recorded A, probe B, data A is refused, and A is kept.
        assert_eq!(
            inventory.record("a", b, inspect(b, a)),
            Err(Reason::Changed)
        );
        // A stable A stays quiet; a stable B is reported once.
        assert_eq!(inventory.record("a", a, || unreachable!()), Ok(None));
        let (_, change) = inventory.record("a", b, inspect(b, b)).unwrap().unwrap();
        assert_eq!(
            change,
            Change::Changed {
                old: None,
                new: None
            }
        );
        assert_eq!(inventory.record("a", b, || unreachable!()), Ok(None));
    }

    #[test]
    fn records_the_stamp_of_the_file_read_not_the_probe() {
        // Defensive, inventory only: `check` refuses an inspection whose
        // stamp differs from the probe's, so it never passes these.
        let mut inventory = Inventory::default();
        // The name led to another file by the time it was opened: that file is recorded.
        let (found, change) = inventory
            .record("a", stamp(1), || checked(stamp(2), version("2")))
            .unwrap()
            .unwrap();
        assert_eq!((found.stamp, change), (stamp(2), Change::New));
        assert_eq!(inventory.record("a", stamp(2), || unreachable!()), Ok(None));
        // A probe that differs, followed by a read of the recorded file,
        // stays silent in the inventory alone.
        assert_eq!(
            inventory.record("a", stamp(1), || checked(stamp(2), version("2"))),
            Ok(None)
        );
        assert_eq!(
            inventory
                .record("a", stamp(1), || checked(stamp(3), version("3")))
                .unwrap()
                .unwrap()
                .1,
            changed("2", "3")
        );
    }

    #[test]
    fn incomplete_versions_are_reported_and_recorded_without_old_details() {
        let mut inventory = Inventory::default();
        inventory
            .record("a", stamp(1), || checked(stamp(1), version("1")))
            .unwrap();
        // A changed file is reported even if its version cannot be read
        // completely, and the old version is never carried over.
        let (found, change) = inventory
            .record("a", stamp(2), || partial(stamp(2)))
            .unwrap()
            .unwrap();
        assert!(found.incomplete);
        assert_eq!(found.metadata.arch.as_deref(), Some("x64"));
        assert_eq!(found.metadata.file_version, None);
        assert_eq!(
            change,
            Change::Changed {
                old: Some("1".into()),
                new: None
            }
        );
        assert_eq!(inventory.record("a", stamp(2), || unreachable!()), Ok(None));
        // A failed check keeps the last record.
        assert_eq!(
            inventory.record("a", stamp(3), || Err(Reason::Changed)),
            Err(Reason::Changed)
        );
        assert_eq!(inventory.record("a", stamp(2), || unreachable!()), Ok(None));
        // A later change recovers the version.
        let (found, change) = inventory
            .record("a", stamp(3), || checked(stamp(3), version("3")))
            .unwrap()
            .unwrap();
        assert!(!found.incomplete);
        assert_eq!(
            change,
            Change::Changed {
                old: None,
                new: Some("3".into())
            }
        );
        // A new path is reported even when incomplete.
        let (found, change) = inventory
            .record("b", stamp(1), || partial(stamp(1)))
            .unwrap()
            .unwrap();
        assert_eq!((found.incomplete, change), (true, Change::New));
    }

    #[test]
    fn data_handle_refuses_writers_but_not_renames() {
        let path = scratch("held.exe");
        let moved = scratch("held-moved.exe");
        let _ = std::fs::remove_file(&moved);
        std::fs::write(&path, pe(0x8664, 0x80)).unwrap();
        let name = path.to_str().unwrap();
        // An open writer makes the check fail as in use until it is closed.
        let writer = OpenOptions::new().write(true).open(&path).unwrap();
        assert_eq!(inspect(name), Err(Reason::InUse));
        drop(writer);
        assert!(inspect(name).is_ok());
        // While the data handle is open, writers are refused but the name
        // can move, and the handle still reads the file it opened.
        let target = target(name);
        let _exposed = Exposure::new().unwrap();
        let held = target
            .parent(false)
            .unwrap()
            .file(target.file_name(), Open::Data)
            .unwrap();
        let before = Stamp::read(&held).unwrap();
        let refused = OpenOptions::new().write(true).open(&path).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(32));
        std::fs::rename(&path, &moved).unwrap();
        std::fs::write(&path, "replacement").unwrap();
        // The rename moves the USN but not the file ID.
        let current = Stamp::read(&held).unwrap();
        let found = observe(&held, current, |file| Stamp::read(file)).unwrap();
        assert_eq!(
            (found.stamp.file, found.stamp.size),
            (before.file, before.size)
        );
        assert_eq!(found.metadata.arch.as_deref(), Some("x64"));
        drop(held);
        std::fs::write(&moved, "rewritten").unwrap();
        std::fs::remove_file(&moved).unwrap();
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn offline_files_are_never_read() {
        let path = scratch("offline.exe");
        std::fs::write(&path, pe(0x8664, 0x80)).unwrap();
        let name = path.to_str().unwrap();
        let set = |attributes| unsafe { SetFileAttributesW(&HSTRING::from(name), attributes) };
        set(FILE_ATTRIBUTE_OFFLINE).unwrap();
        assert_eq!(probe(name), Err(Reason::Unsupported));
        assert_eq!(inspect(name), Err(Reason::Unsupported));
        set(FILE_ATTRIBUTE_NORMAL).unwrap();
        assert!(inspect(name).is_ok());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn inventory_without_versions_still_reports_changes() {
        let mut inventory = Inventory::default();
        let unversioned = |stamp| move || checked(stamp, Metadata::default());
        assert_eq!(
            inventory
                .record("a", stamp(1), unversioned(stamp(1)))
                .unwrap()
                .unwrap()
                .1,
            Change::New
        );
        assert_eq!(
            inventory
                .record("a", stamp(2), unversioned(stamp(2)))
                .unwrap()
                .unwrap()
                .1,
            Change::Changed {
                old: None,
                new: None
            }
        );
    }

    #[test]
    fn full_inventory_keeps_tracked_paths_and_reports_others_uncached() {
        let mut inventory = Inventory::default();
        let mut warnings = 0;
        let mut record = |inventory: &mut Inventory, path: &str, stamp, version: &str| {
            let (_, change) = inventory
                .record(path, stamp, || checked(stamp, self::version(version)))
                .unwrap()?;
            warnings += usize::from(inventory.filled_by(&change));
            Some(change)
        };
        let paths: Vec<String> = (0..MAX_INVENTORY)
            .map(|i| format!("C:\\tools\\{i}.exe"))
            .collect();
        for path in &paths {
            assert_eq!(
                record(&mut inventory, path, stamp(1), "1"),
                Some(Change::New)
            );
        }
        // Every tracked repeat stays silent and is not reinspected.
        for path in paths.iter().rev() {
            assert_eq!(
                inventory.record(path, stamp(1), || unreachable!()),
                Ok(None)
            );
        }
        // Another path is reported on each launch but never stored or evicting.
        for _ in 0..3 {
            assert_eq!(
                record(&mut inventory, "C:\\extra.exe", stamp(1), "1"),
                Some(Change::Uncached)
            );
        }
        // A failed check of an untracked path stores and evicts nothing.
        assert_eq!(
            inventory.record("C:\\extra.exe", stamp(1), || Err(Reason::Header)),
            Err(Reason::Header)
        );
        // An incomplete check of an untracked path is still reported.
        let (found, change) = inventory
            .record("C:\\extra.exe", stamp(1), || partial(stamp(1)))
            .unwrap()
            .unwrap();
        assert_eq!((found.incomplete, change), (true, Change::Uncached));
        // Tracked paths still report and record changes while full.
        assert_eq!(
            record(&mut inventory, &paths[0], stamp(2), "2"),
            Some(changed("1", "2"))
        );
        assert_eq!(record(&mut inventory, &paths[0], stamp(2), "3"), None);
        assert_eq!(inventory.seen.len(), MAX_INVENTORY);
        assert!(!inventory.seen.contains_key("c:\\extra.exe"));
        assert_eq!(warnings, 1);
    }

    #[test]
    fn file_facts_keep_every_bit_and_a_missing_id() {
        let mut id = [0; 16];
        (id[0], id[15]) = (1, 0xff);
        let high = Stamp {
            size: u64::MAX,
            modified: u64::MAX - 1,
            created: 1 << 63,
            file: Some((u64::MAX - 2, id)),
            ..stamp(1)
        };
        let facts = FileFacts {
            size: u64::MAX,
            created: 1 << 63,
            modified: u64::MAX - 1,
            file: Some((u64::MAX - 2, id)),
        };
        assert_eq!(FileFacts::of(&high), facts);
        assert_eq!(
            FileFacts::of(&Stamp { file: None, ..high }),
            FileFacts {
                file: None,
                ..facts
            }
        );
    }

    #[test]
    fn full_lookups_return_the_facts_of_the_file_inspected() {
        let path = scratch("facts.exe");
        let name = path.to_str().unwrap();
        let mut inspector = Inspector::new(Mode::Full);
        // Looks up the file, whose launch must carry the facts now on disk.
        let check = |inspector: &mut Inspector| {
            let found = inspector.lookup_with_facts(name, |_, _| false);
            let found = found.unwrap().unwrap();
            let Found::Report { sighting, facts } = found else {
                panic!("not reported");
            };
            assert_eq!(facts, Some(FileFacts::of(&probe(name).unwrap())));
            (facts.unwrap().size, launched(Ok(Some(sighting))).change)
        };
        std::fs::write(&path, pe(0x8664, 0x80)).unwrap();
        assert_eq!(check(&mut inspector), (0x86, Change::New));
        assert_eq!(inspector.lookup_with_facts(name, |_, _| false), Ok(None));
        // A changed file has its own facts, not those recorded before.
        std::fs::write(&path, pe(0x8664, 0x100)).unwrap();
        let (size, change) = check(&mut inspector);
        assert_eq!(size, 0x106);
        assert!(matches!(change, Change::Changed { .. }));
        // So has a file the full inventory does not record, every time.
        let mut full = Inspector::new(Mode::Full);
        let Tracking::Full { inventory, .. } = &mut full.tracking else {
            unreachable!();
        };
        inventory.seen.extend((0..MAX_INVENTORY).map(|i| {
            let seen = Seen {
                stamp: stamp(1),
                file_version: None,
                missed: false,
            };
            (format!("c:\\tools\\{i}.exe"), seen)
        }));
        for _ in 0..2 {
            assert_eq!(check(&mut full), (0x106, Change::Uncached));
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn inventory_tracks_real_executables_by_native_path() {
        let system = format!("{}\\System32", std::env::var("SystemRoot").unwrap());
        let path = scratch("tool.exe");
        let win32 = path.to_str().unwrap();
        let native = format!(
            "{}{}",
            dos_device(win32.chars().next().unwrap()).unwrap(),
            &win32[2..]
        );
        let mut inspector = Inspector::new(Mode::Full);
        let failure = |reason| {
            Err(Failure {
                path: win32.into(),
                reason,
                attempted: true,
            })
        };
        // A failed check names the resolved path and is retried next time.
        std::fs::write(&path, "not an image").unwrap();
        assert_eq!(inspector.lookup(&native), failure(Reason::Header));
        assert_eq!(inspector.lookup(&native), failure(Reason::Header));
        std::fs::copy(format!("{system}\\cmd.exe"), &path).unwrap();
        let first = launched(inspector.lookup(&native));
        assert_eq!(first.path, win32);
        assert_eq!(first.change, Change::New);
        assert_eq!(
            first.metadata.company.as_deref(),
            Some("Microsoft Corporation")
        );
        assert_eq!(inspector.lookup(&native), Ok(None));
        std::fs::copy(format!("{system}\\whoami.exe"), &path).unwrap();
        let second = launched(inspector.lookup(&native));
        assert!(second.metadata.file_version.is_some());
        assert_eq!(
            second.change,
            Change::Changed {
                old: first.metadata.file_version,
                new: second.metadata.file_version.clone(),
            }
        );
        assert_eq!(inspector.lookup(&native), Ok(None));
        std::fs::remove_file(&path).unwrap();
        // A missing image fails; network images are never opened.
        assert_eq!(inspector.lookup(&native), failure(Reason::NotFound));
        assert_eq!(
            inspector.lookup("\\Device\\Mup\\server\\share\\a.exe"),
            Ok(None)
        );
    }

    #[test]
    fn paths_only_reports_each_resolved_path_once_without_opening_it() {
        let root = windows_folder().unwrap();
        let letter = root.chars().next().unwrap();
        let device = dos_device(letter).unwrap();
        let file = scratch("paths-only.exe");
        std::fs::write(&file, "one").unwrap();
        let existing = file.to_str().unwrap();
        let missing = format!("{root}\\stillwatch-missing-{}\\a.exe", std::process::id());
        let denied = format!("{letter}:\\System Volume Information\\a.exe");
        let checks = CHECKS.get();
        let mut inspector = Inspector::new(Mode::PathsOnly);
        let path = |path: &str| {
            Ok(Some(Sighting::Path {
                path: path.into(),
                cached: true,
            }))
        };
        // The NT name resolves to the drive path, whether or not it exists or
        // could be read.
        let native = format!("{device}{}", &missing[2..]);
        assert_eq!(inspector.lookup(&native), path(&missing));
        assert_eq!(inspector.lookup(&missing), Ok(None));
        assert_eq!(inspector.lookup(&missing.to_uppercase()), Ok(None));
        assert_eq!(inspector.lookup(&denied), path(&denied));
        assert_eq!(inspector.lookup(existing), path(existing));
        // A replaced file at a tracked path stays silent.
        std::fs::write(&file, "replaced").unwrap();
        assert_eq!(inspector.lookup(existing), Ok(None));
        // Name and drive checks still apply.
        let refused = format!("{root}\\a.exe:stream");
        assert_eq!(
            inspector.lookup(&refused),
            Err(Failure {
                path: refused.clone(),
                reason: Reason::UnsafePath,
                attempted: false,
            })
        );
        assert_eq!(
            inspector.lookup("\\Device\\Mup\\server\\share\\a.exe"),
            Ok(None)
        );
        assert_eq!(inspector.lookup("\\\\server\\share\\a.exe"), Ok(None));
        assert_eq!(CHECKS.get(), checks);
        // Full mode checks the same file, and reports its replacement, whose
        // size differs even where times and the change journal do not.
        let mut full = Inspector::new(Mode::Full);
        std::fs::write(&file, pe(0x8664, 0x80)).unwrap();
        assert_eq!(launched(full.lookup(existing)).change, Change::New);
        std::fs::write(&file, pe(0x14c, 0x100)).unwrap();
        assert!(matches!(
            launched(full.lookup(existing)).change,
            Change::Changed { .. }
        ));
        assert_eq!(CHECKS.get(), checks + 2);
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn paths_only_refuses_stale_mappings_until_refreshed() {
        let root = windows_folder().unwrap();
        let path = format!("{root}\\stillwatch-stale.exe");
        let at = usize::from(root.as_bytes()[0].to_ascii_uppercase() - b'A');
        let Some(Drive::Volume(device)) = Devices::query().drives[at].clone() else {
            panic!("{root}");
        };
        let native = format!("{device}{}", &path[2..]);
        let mut stale = Devices::query();
        stale.drives[at] = Some(Drive::Volume("\\Device\\HarddiskVolume999999".into()));
        let mut inspector = Inspector {
            devices: stale,
            ..Inspector::new(Mode::PathsOnly)
        };
        let checks = CHECKS.get();
        let refused = |path: &str| {
            Err(Failure {
                path: path.into(),
                reason: Reason::UnsafePath,
                attempted: false,
            })
        };
        assert_eq!(inspector.lookup(&path), refused(&path));
        assert!(inspector.stale);
        assert_eq!(inspector.lookup(&native), refused(&native));
        inspector.refreshed -= REFRESH_INTERVAL;
        assert_eq!(
            inspector.lookup(&native),
            Ok(Some(Sighting::Path {
                path: path.clone(),
                cached: true,
            }))
        );
        assert_eq!(inspector.lookup(&path), Ok(None));
        assert_eq!(CHECKS.get(), checks);
    }

    #[test]
    fn full_path_set_keeps_tracked_paths_and_reports_others_uncached() {
        let mut paths = Paths::default();
        let mut warnings = 0;
        let mut sight = |paths: &mut Paths, path: &str| {
            let found = paths.sight(path.into())?;
            warnings += usize::from(paths.filled_by(&found));
            match found {
                Sighting::Path { cached, .. } => Some(cached),
                Sighting::Launch(_) => unreachable!(),
            }
        };
        for i in 0..MAX_INVENTORY {
            assert_eq!(
                sight(&mut paths, &format!("C:\\tools\\{i}.exe")),
                Some(true)
            );
        }
        for i in (0..MAX_INVENTORY).rev() {
            assert_eq!(sight(&mut paths, &format!("C:\\TOOLS\\{i}.EXE")), None);
        }
        // Another path is reported on each sighting but never stored.
        for _ in 0..3 {
            assert_eq!(sight(&mut paths, "C:\\extra.exe"), Some(false));
        }
        assert_eq!(paths.seen.len(), MAX_INVENTORY);
        assert!(!paths.seen.contains("c:\\extra.exe"));
        assert_eq!(warnings, 1);
    }
}

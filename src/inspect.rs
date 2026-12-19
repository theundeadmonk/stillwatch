//! Read-only, offline inspection of executable images named by ETW.
//!
//! Files are only opened for reading. The PE header and embedded version
//! resource are parsed as bytes through one handle. Nothing is executed.

use crate::pe;
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FileIdInfo, GetDriveTypeW, GetFileInformationByHandleEx,
            GetLogicalDrives, QueryDosDeviceW,
        },
        System::{
            IO::DeviceIoControl,
            Ioctl::{
                FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_FILE_USN_DATA, READ_FILE_USN_DATA,
                USN_JOURNAL_DATA_V0, USN_RECORD_V2, USN_RECORD_V3,
            },
        },
    },
    core::HSTRING,
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(5);
/// Most distinct paths remembered in one session, bounding inventory memory.
const MAX_INVENTORY: usize = 10_000;
/// Opens a final reparse point itself and asks not to recall remote content.
/// Neither flag proves that opening a file stays offline.
const NO_FOLLOW: u32 = FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_OPEN_NO_RECALL.0;
/// Attributes of files whose content is never read: directories, final
/// reparse points such as symbolic links, and files marked offline or
/// recalled on access.
const SKIPPED: u32 = FILE_ATTRIBUTE_DIRECTORY.0
    | FILE_ATTRIBUTE_REPARSE_POINT.0
    | FILE_ATTRIBUTE_OFFLINE.0
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;

/// Where an ETW image name points and whether it may be inspected.
#[derive(Debug, PartialEq, Eq)]
struct Location {
    path: String,
    /// Set only for drive-letter paths on local (non-network) volumes.
    local: bool,
}

/// Maps NT device names such as `\Device\HarddiskVolume3` to local drive letters.
#[derive(Debug)]
struct Devices {
    /// `(device, drive)` pairs, e.g. `("\Device\HarddiskVolume3", 'C')`.
    map: Vec<(String, char)>,
    system_root: String,
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// Returns the NT device name a drive letter currently maps to.
fn dos_device(letter: char) -> Option<String> {
    let mut target = [0u16; 512];
    let len = unsafe { QueryDosDeviceW(&HSTRING::from(format!("{letter}:")), Some(&mut target)) };
    let first = target[..len as usize].split(|&c| c == 0).next()?;
    String::from_utf16(first).ok()
}

impl Devices {
    /// Reads the current drive letters of local volumes. Network, unknown and
    /// unmounted drive types are left out so their files are never opened.
    fn query() -> Self {
        let mut map = Vec::new();
        let drives = unsafe { GetLogicalDrives() };
        for (bit, letter) in ('A'..='Z').enumerate() {
            if drives & (1 << bit) == 0 {
                continue;
            }
            let root = HSTRING::from(format!("{letter}:\\"));
            // Removable, fixed, CD-ROM and RAM disk.
            if !matches!(unsafe { GetDriveTypeW(&root) }, 2 | 3 | 5 | 6) {
                continue;
            }
            if let Some(device) = dos_device(letter)
                && strip_prefix_ci(&device, "\\Device\\").is_some()
            {
                map.push((device, letter));
            }
        }
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        Self { map, system_root }
    }

    fn is_local_drive(&self, path: &str) -> bool {
        let bytes = path.as_bytes();
        bytes.len() >= 3
            && bytes[1] == b':'
            && bytes[2] == b'\\'
            && self
                .map
                .iter()
                .any(|&(_, d)| d.eq_ignore_ascii_case(&char::from(bytes[0])))
    }

    /// Converts an NT namespace image name into a Win32 path, if it has one.
    fn win32_path(&self, native: &str) -> Option<String> {
        let path = strip_prefix_ci(native, "\\??\\")
            .or_else(|| strip_prefix_ci(native, "\\\\?\\"))
            .unwrap_or(native);
        if let Some(rest) = strip_prefix_ci(path, "UNC\\") {
            return Some(format!("\\\\{rest}"));
        }
        if let Some(rest) = strip_prefix_ci(path, "\\SystemRoot\\") {
            return Some(format!("{}\\{rest}", self.system_root));
        }
        for (device, letter) in &self.map {
            if let Some(rest) = strip_prefix_ci(path, device)
                && rest.starts_with('\\')
            {
                return Some(format!("{letter}:{rest}"));
            }
        }
        let drive = path.len() >= 3 && path.as_bytes()[1] == b':';
        (drive || path.starts_with("\\\\")).then(|| path.into())
    }

    /// Resolves an ETW image name; only local drive paths may be inspected.
    fn resolve(&self, native: &str) -> Location {
        let path = self.win32_path(native).unwrap_or_else(|| native.into());
        let local = self.is_local_drive(&path);
        Location { path, local }
    }
}

/// Image details printed for a process start. `None` means missing or unreadable.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Metadata {
    pub arch: Option<String>,
    pub product: Option<String>,
    pub company: Option<String>,
    pub product_version: Option<String>,
    pub file_version: Option<String>,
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
    /// The file ended early or its stamp changed while it was read.
    Changed,
    Unknown,
    /// Not a failure: the launch was reported, but its version details could
    /// not be read completely.
    Incomplete,
}

impl Reason {
    pub const ALL: [Self; 9] = [
        Self::NotFound,
        Self::AccessDenied,
        Self::InUse,
        Self::Unreadable,
        Self::Header,
        Self::Unsupported,
        Self::Changed,
        Self::Unknown,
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
            Self::Incomplete => "Version check incomplete (inventory row emitted)",
        }
    }
}

/// A required file operation whose error decides the reason.
#[derive(Clone, Copy, Debug)]
enum Op {
    /// Opening the file for its attributes.
    AttributeOpen,
    /// Reading the file's required metadata through that handle.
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

/// Opens a file for reading its data. Others may read, rename and delete it
/// meanwhile, but not write to it.
fn open_data(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_DELETE).0)
        .custom_flags(NO_FOLLOW)
        .open(path)
}

/// Checks a local file through one data handle, so the stamp, architecture
/// and version details all come from the same file.
fn inspect(path: &str) -> Result<Observation, Reason> {
    let file = open_data(path).map_err(|e| classify(Op::DataOpen, &e))?;
    observe(&file, |file| Stamp::read(file))
}

/// Reads the stamp of `file`, its image, then its stamp again, failing if
/// the two stamps differ.
fn observe<F: Read + Seek>(
    mut file: F,
    mut stamp: impl FnMut(&F) -> Result<Stamp, Reason>,
) -> Result<Observation, Reason> {
    let before = stamp(&file)?;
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
    } = image.version.unwrap_or_default();
    Ok(Observation {
        stamp: before,
        metadata: Metadata {
            arch: Some(machine_name(image.machine)),
            product,
            company,
            product_version,
            file_version,
        },
        incomplete,
    })
}

/// How a launch differs from what this session has seen at its path.
#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    /// First launch of this path seen in the session.
    New,
    /// The file changed since the previous launch of this path; file versions when known.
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
    /// Probes a path through a handle opened without following a final
    /// reparse point and without read access to its data, and closed at once.
    /// The probe only decides whether the file needs a check; a directory is
    /// refused by this open.
    fn of(path: &str) -> Result<Self, Reason> {
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
            .custom_flags(NO_FOLLOW)
            .open(path)
            .map_err(|e| classify(Op::AttributeOpen, &e))?;
        Self::read(&file)
    }

    /// Reads the attributes, ID and USN of an open file. Nothing is written
    /// and the change journal is only queried. Fails for anything other than
    /// a regular file whose content may be read, including a symbolic link,
    /// which this module's opens do not follow.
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
    file_version: Option<String>,
}

/// Executable paths launched this session, up to `MAX_INVENTORY`, keyed by
/// case-folded path.
#[derive(Default)]
struct Inventory {
    seen: HashMap<String, Seen>,
}

impl Inventory {
    /// Inspects a new or changed file and records it. Returns `Ok(None)` for
    /// an unchanged repeat. The `probe` stamp only decides whether to inspect;
    /// what is compared and recorded is the stamp of the file inspected, so a
    /// file that turns out to be the one already recorded stays silent. When
    /// the file cannot be inspected, returns why without recording anything,
    /// so a passing failure never resets the path and a later sighting tries
    /// again. Once full, tracked paths are still updated, but other paths are
    /// only reported as uncached and never stored.
    fn record(
        &mut self,
        path: &str,
        probe: Stamp,
        inspect: impl FnOnce() -> Result<Observation, Reason>,
    ) -> Result<Option<(Observation, Change)>, Reason> {
        let key = path.to_lowercase();
        let known = self.seen.get(&key).map(|seen| seen.stamp);
        if known == Some(probe) {
            return Ok(None);
        }
        let found = inspect()?;
        let tracked = match known {
            Some(stamp) if stamp == found.stamp => return Ok(None),
            Some(_) => true,
            None => self.seen.len() < MAX_INVENTORY,
        };
        if !tracked {
            return Ok(Some((found, Change::Uncached)));
        }
        let seen = Seen {
            stamp: found.stamp,
            file_version: found.metadata.file_version.clone(),
        };
        let change = match self.seen.insert(key, seen) {
            Some(previous) => Change::Changed {
                old: previous.file_version,
                new: found.metadata.file_version.clone(),
            },
            None => Change::New,
        };
        Ok(Some((found, change)))
    }

    /// Returns true if `change` added the path that filled the inventory.
    /// Paths are never removed, so this happens at most once.
    fn filled_by(&self, change: &Change) -> bool {
        *change == Change::New && self.seen.len() == MAX_INVENTORY
    }
}

/// A local file that could not be checked, with its resolved path.
#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    pub path: String,
    pub reason: Reason,
}

/// Resolves ETW image names and reports new and changed local executables.
pub struct Inspector {
    devices: Devices,
    refreshed: Instant,
    inventory: Inventory,
}

impl Default for Inspector {
    fn default() -> Self {
        Self {
            devices: Devices::query(),
            refreshed: Instant::now(),
            inventory: Inventory::default(),
        }
    }
}

impl Inspector {
    /// Returns a launch to report, `Ok(None)` for unchanged repeats and for
    /// images that are not local, or why a local image could not be checked.
    pub fn lookup(&mut self, native: &str) -> Result<Option<Launch>, Failure> {
        let mut location = self.devices.resolve(native);
        // A newly mounted volume is picked up on a miss, at most every few seconds.
        if !location.local
            && self.refreshed.elapsed() >= REFRESH_INTERVAL
            && strip_prefix_ci(native, "\\Device\\").is_some()
        {
            self.devices = Devices::query();
            self.refreshed = Instant::now();
            location = self.devices.resolve(native);
        }
        let Location { path, local } = location;
        if !local {
            return Ok(None);
        }
        let checked = Stamp::of(&path)
            .and_then(|probe| self.inventory.record(&path, probe, || inspect(&path)));
        let (
            Observation {
                metadata,
                incomplete,
                ..
            },
            change,
        ) = match checked {
            Ok(Some(found)) => found,
            Ok(None) => return Ok(None),
            Err(reason) => return Err(Failure { path, reason }),
        };
        if self.inventory.filled_by(&change) {
            // Never panic in the ETW callback if stderr is closed.
            let _ = writeln!(
                io::stderr(),
                "Stillwatch: inventory full at {MAX_INVENTORY} paths; other new paths are reported as uncached on every launch."
            );
        }
        Ok(Some(Launch {
            path,
            metadata,
            change,
            incomplete,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Cursor, SeekFrom},
        path::PathBuf,
    };
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, SetFileAttributesW};

    fn devices() -> Devices {
        Devices {
            map: vec![
                ("\\Device\\HarddiskVolume1".into(), 'D'),
                ("\\Device\\HarddiskVolume10".into(), 'C'),
            ],
            system_root: "C:\\Windows".into(),
        }
    }

    fn local(path: &str) -> Location {
        Location {
            path: path.into(),
            local: true,
        }
    }

    fn remote(path: &str) -> Location {
        Location {
            path: path.into(),
            local: false,
        }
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
        assert_eq!(
            d.resolve("\\Device\\HarddiskVolume100\\a.exe"),
            remote("\\Device\\HarddiskVolume100\\a.exe")
        );
    }

    #[test]
    fn resolves_namespace_prefixes_and_system_root() {
        let d = devices();
        assert_eq!(d.resolve("\\??\\C:\\x\\a.exe"), local("C:\\x\\a.exe"));
        assert_eq!(d.resolve("\\\\?\\d:\\a.exe"), local("d:\\a.exe"));
        assert_eq!(
            d.resolve("\\SystemRoot\\System32\\smss.exe"),
            local("C:\\Windows\\System32\\smss.exe")
        );
        // A drive letter that is not a known local volume is never opened.
        assert_eq!(d.resolve("Z:\\a.exe"), remote("Z:\\a.exe"));
    }

    #[test]
    fn never_inspects_network_or_unknown_paths() {
        let d = devices();
        assert_eq!(
            d.resolve("\\??\\UNC\\server\\share\\a.exe"),
            remote("\\\\server\\share\\a.exe")
        );
        assert_eq!(
            d.resolve("\\\\server\\share\\a.exe"),
            remote("\\\\server\\share\\a.exe")
        );
        for path in ["\\Device\\Mup\\server\\share\\a.exe", "", "a.exe", "\\"] {
            assert_eq!(d.resolve(path), remote(path));
        }
    }

    #[test]
    fn resolves_live_system_volume() {
        let root = std::env::var("SystemRoot").unwrap();
        let d = Devices::query();
        let device = dos_device(root.chars().next().unwrap()).unwrap();
        let native = format!("{device}{}\\System32\\cmd.exe", &root[2..]);
        let expected = format!("{root}\\System32\\cmd.exe");
        assert_eq!(d.resolve(&native), local(&expected));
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
    fn reads_architecture_of_unversioned_image() {
        let exe = std::env::current_exe().unwrap();
        let found = inspect(exe.to_str().unwrap()).unwrap();
        // An image without a version resource is a complete check.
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
        assert_eq!(metadata.product, None);
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("stillwatch-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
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
        assert_eq!(Stamp::of(missing.to_str().unwrap()), Err(Reason::NotFound));
        // This open refuses a directory with code 5.
        let dir = scratch("directory.exe");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(Stamp::of(dir.to_str().unwrap()), Err(Reason::AccessDenied));
        std::fs::remove_dir(&dir).unwrap();
        // A file symbolic link is opened itself and is not a regular file.
        // Creating one needs a privilege or Developer Mode.
        let target = scratch("link-target.exe");
        let link = scratch("link.exe");
        std::fs::write(&target, pe(0x14c, 0x80)).unwrap();
        let _ = std::fs::remove_file(&link);
        match std::os::windows::fs::symlink_file(&target, &link) {
            Ok(()) => {
                assert_eq!(Stamp::of(link.to_str().unwrap()), Err(Reason::Unsupported));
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
        let stamp = Stamp::of(name).unwrap();
        let (_, change) = inventory
            .record(name, stamp, || checked(stamp, version("1")))
            .unwrap()
            .unwrap();
        assert_eq!(change, Change::New);
        assert_eq!(
            inventory.record(name, Stamp::of(name).unwrap(), || unreachable!()),
            Ok(None)
        );
        std::fs::write(&path, "two").unwrap();
        set_mtime(&path);
        let rewritten = Stamp::of(name).unwrap();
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
        let replaced = Stamp::of(name).unwrap();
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
    /// IDs, such as a default NTFS system volume: `cargo test -- --ignored`.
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
            let stamp = Stamp::of(key)?;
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
        let found = observe(Cursor::new(&image), |_| Ok(sized(len))).unwrap();
        assert_eq!(found.stamp, sized(len));
        assert!(found.incomplete);
        assert_eq!(found.metadata.arch.as_deref(), Some("x64"));
        // A stamp that changes during the read fails the check, as does a
        // file that ends before its recorded size.
        let moved = Stamp {
            usn: Some(2),
            ..sized(len)
        };
        let mut stamps = [sized(len), moved].into_iter();
        assert_eq!(
            observe(Cursor::new(&image), |_| Ok(stamps.next().unwrap())),
            Err(Reason::Changed)
        );
        assert_eq!(
            observe(Cursor::new(&image), |_| Ok(sized(len + 100))),
            Err(Reason::Changed)
        );
        // A file that becomes unsupported, or whose header is rejected, fails.
        let mut stamps = [Ok(sized(len)), Err(Reason::Unsupported)].into_iter();
        assert_eq!(
            observe(Cursor::new(&image), |_| stamps.next().unwrap()),
            Err(Reason::Unsupported)
        );
        let mut text = image.clone();
        text[0] = b'X';
        assert_eq!(
            observe(Cursor::new(&text), |_| Ok(sized(len))),
            Err(Reason::Header)
        );
    }

    #[test]
    fn records_the_stamp_of_the_file_read_not_the_probe() {
        let mut inventory = Inventory::default();
        // The name led to another file by the time it was opened: that file is recorded.
        let (found, change) = inventory
            .record("a", stamp(1), || checked(stamp(2), version("2")))
            .unwrap()
            .unwrap();
        assert_eq!((found.stamp, change), (stamp(2), Change::New));
        assert_eq!(inventory.record("a", stamp(2), || unreachable!()), Ok(None));
        // A probe that differs, followed by a read of the recorded file, stays silent.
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
        let held = open_data(name).unwrap();
        let before = Stamp::read(&held).unwrap();
        let refused = OpenOptions::new().write(true).open(&path).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(32));
        std::fs::rename(&path, &moved).unwrap();
        std::fs::write(&path, "replacement").unwrap();
        // The rename moves the USN but not the file ID.
        let found = observe(&held, |file| Stamp::read(file)).unwrap();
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
        assert_eq!(Stamp::of(name), Err(Reason::Unsupported));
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
    fn inventory_tracks_real_executables_by_native_path() {
        let system = format!("{}\\System32", std::env::var("SystemRoot").unwrap());
        let path = scratch("tool.exe");
        let win32 = path.to_str().unwrap();
        let native = format!(
            "{}{}",
            dos_device(win32.chars().next().unwrap()).unwrap(),
            &win32[2..]
        );
        let mut inspector = Inspector::default();
        let failure = |reason| {
            Err(Failure {
                path: win32.into(),
                reason,
            })
        };
        // A failed check names the resolved path and is retried next time.
        std::fs::write(&path, "not an image").unwrap();
        assert_eq!(inspector.lookup(&native), failure(Reason::Header));
        assert_eq!(inspector.lookup(&native), failure(Reason::Header));
        std::fs::copy(format!("{system}\\cmd.exe"), &path).unwrap();
        let first = inspector.lookup(&native).unwrap().unwrap();
        assert_eq!(first.path, win32);
        assert_eq!(first.change, Change::New);
        assert_eq!(
            first.metadata.company.as_deref(),
            Some("Microsoft Corporation")
        );
        assert_eq!(inspector.lookup(&native), Ok(None));
        std::fs::copy(format!("{system}\\whoami.exe"), &path).unwrap();
        let second = inspector.lookup(&native).unwrap().unwrap();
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
}

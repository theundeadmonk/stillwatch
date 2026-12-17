//! Read-only, offline inspection of executable images named by ETW.
//!
//! Files are only opened for reading: the PE header is parsed from bytes and
//! version resources are loaded by version.dll as data. Nothing is executed.

use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::windows::fs::MetadataExt,
    time::{Duration, Instant},
};
use windows::{
    Win32::Storage::FileSystem::{
        FILE_VER_GET_NEUTRAL, GetDriveTypeW, GetFileVersionInfoExW, GetFileVersionInfoSizeExW,
        GetLogicalDrives, QueryDosDeviceW, VS_FFI_SIGNATURE, VS_FIXEDFILEINFO, VerQueryValueW,
    },
    core::HSTRING,
};

const CACHE_CAPACITY: usize = 512;
const REFRESH_INTERVAL: Duration = Duration::from_secs(5);
const MAX_VERSION_INFO: u32 = 1 << 20;
const MAX_TEXT: usize = 256;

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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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

/// Reads the COFF machine field of a PE image without loading it.
fn pe_machine(mut reader: impl Read + Seek) -> Option<u16> {
    let mut dos = [0u8; 64];
    reader.read_exact(&mut dos).ok()?;
    if &dos[..2] != b"MZ" {
        return None;
    }
    let offset = u32::from_le_bytes(dos[0x3c..0x40].try_into().ok()?);
    // The PE header must follow the DOS header and real images keep it near the start.
    if !(64..=0x10_0000).contains(&offset) {
        return None;
    }
    reader.seek(SeekFrom::Start(offset.into())).ok()?;
    let mut header = [0u8; 6];
    reader.read_exact(&mut header).ok()?;
    if &header[..4] != b"PE\0\0" {
        return None;
    }
    Some(u16::from_le_bytes([header[4], header[5]]))
}

/// Trims, removes control characters and bounds untrusted resource text.
fn clean(text: &str) -> Option<String> {
    let text = text.split('\0').next().unwrap_or_default();
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_TEXT)
        .collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

struct VersionBlock(Vec<u32>);

impl VersionBlock {
    fn load(path: &str) -> Option<Self> {
        let name = HSTRING::from(path);
        let mut handle = 0;
        let size = unsafe { GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL, &name, &mut handle) };
        if size == 0 || size > MAX_VERSION_INFO {
            return None;
        }
        // u32 storage keeps the block aligned for the structures inside it.
        let mut block = vec![0u32; size.div_ceil(4) as usize];
        unsafe {
            GetFileVersionInfoExW(
                FILE_VER_GET_NEUTRAL,
                &name,
                None,
                size,
                block.as_mut_ptr().cast(),
            )
            .ok()?;
        }
        Some(Self(block))
    }

    /// Returns the bytes of a value, checked to lie inside the block.
    fn query(&self, sub_block: &str) -> Option<&[u8]> {
        let mut pointer = std::ptr::null_mut();
        let mut len = 0u32;
        let found = unsafe {
            VerQueryValueW(
                self.0.as_ptr().cast(),
                &HSTRING::from(sub_block),
                &mut pointer,
                &mut len,
            )
        };
        if !found.as_bool() || pointer.is_null() {
            return None;
        }
        // String lengths are in UTF-16 units; other values are in bytes.
        let bytes = if sub_block.starts_with("\\StringFileInfo") {
            len as usize * 2
        } else {
            len as usize
        };
        let start = self.0.as_ptr() as usize;
        let end = start + self.0.len() * 4;
        let at = pointer as usize;
        if at < start || at > end {
            return None;
        }
        let bytes = bytes.min(end - at);
        // The range was checked to lie within the block borrowed by self.
        Some(unsafe { std::slice::from_raw_parts(pointer.cast::<u8>(), bytes) })
    }

    fn text(&self, sub_block: &str) -> Option<String> {
        let units: Vec<u16> = self
            .query(sub_block)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        clean(&String::from_utf16_lossy(&units))
    }

    fn fixed(&self) -> Option<VS_FIXEDFILEINFO> {
        let bytes = self.query("\\")?;
        if bytes.len() < size_of::<VS_FIXEDFILEINFO>() {
            return None;
        }
        let info = unsafe { bytes.as_ptr().cast::<VS_FIXEDFILEINFO>().read_unaligned() };
        (info.dwSignature == VS_FFI_SIGNATURE as u32).then_some(info)
    }

    fn translations(&self) -> Vec<String> {
        let mut found: Vec<String> = self
            .query("\\VarFileInfo\\Translation")
            .unwrap_or_default()
            .as_chunks::<4>()
            .0
            .iter()
            .take(8)
            .map(|&[l0, l1, p0, p1]| {
                let lang = u16::from_le_bytes([l0, l1]);
                let page = u16::from_le_bytes([p0, p1]);
                format!("{lang:04x}{page:04x}")
            })
            .collect();
        // Common tables for files with a missing or wrong translation list.
        for fallback in ["040904b0", "040904e4", "04090000", "000004b0"] {
            if !found.iter().any(|f| f == fallback) {
                found.push(fallback.into());
            }
        }
        found
    }
}

fn dotted(high: u32, low: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        high >> 16,
        high & 0xffff,
        low >> 16,
        low & 0xffff
    )
}

/// Reads version resource strings, falling back to the fixed version numbers.
fn version_info(path: &str) -> Metadata {
    let Some(block) = VersionBlock::load(path) else {
        return Metadata::default();
    };
    let tables = block.translations();
    let text = |key: &str| {
        tables
            .iter()
            .find_map(|t| block.text(&format!("\\StringFileInfo\\{t}\\{key}")))
    };
    let mut metadata = Metadata {
        product: text("ProductName"),
        company: text("CompanyName"),
        product_version: text("ProductVersion"),
        file_version: text("FileVersion"),
        ..Default::default()
    };
    if let Some(fixed) = block.fixed() {
        metadata
            .product_version
            .get_or_insert_with(|| dotted(fixed.dwProductVersionMS, fixed.dwProductVersionLS));
        metadata
            .file_version
            .get_or_insert_with(|| dotted(fixed.dwFileVersionMS, fixed.dwFileVersionLS));
    }
    metadata
}

/// Inspects a local file. Missing or malformed parts are left as `None`.
fn inspect(path: &str) -> Metadata {
    match File::open(path).ok().and_then(pe_machine) {
        Some(machine) => Metadata {
            arch: Some(machine_name(machine)),
            ..version_info(path)
        },
        None => Metadata::default(),
    }
}

/// How a launch compares with this session's inventory of executables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Change {
    /// Seen before and unchanged, or not inventoried (missing, unreadable or not local).
    #[default]
    None,
    /// First launch of this path seen in the session.
    New,
    /// The file differs from the previous launch of this path; file versions when known.
    Changed {
        old: Option<String>,
        new: Option<String>,
    },
}

/// Identifies one version of a file; any change forces a fresh read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    size: u64,
    modified: u64,
    created: u64,
}

impl Stamp {
    /// Reads the file's attributes without following a final reparse point.
    fn of(path: &str) -> Option<Self> {
        let info = std::fs::symlink_metadata(path).ok()?;
        if !info.is_file() {
            return None;
        }
        Some(Self {
            size: info.file_size(),
            modified: info.last_write_time(),
            created: info.creation_time(),
        })
    }
}

struct Entry {
    stamp: Stamp,
    metadata: Metadata,
    used: u64,
}

/// A bounded least-recently-used cache keyed by case-folded path. It is also
/// the session's executable inventory: a path evicted from it is new again.
struct Cache {
    entries: HashMap<String, Entry>,
    capacity: usize,
    clock: u64,
}

impl Cache {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity: capacity.max(1),
            clock: 0,
        }
    }

    /// Returns cached metadata when the stamp still matches, else loads it,
    /// along with how the file compares with its previous launch.
    fn get(
        &mut self,
        path: &str,
        stamp: Option<Stamp>,
        load: impl FnOnce() -> Metadata,
    ) -> (Metadata, Change) {
        // A missing or unreadable file is not reported and keeps any earlier
        // entry, so a passing read failure never looks like a new or changed file.
        let Some(stamp) = stamp else {
            return Default::default();
        };
        let key = path.to_lowercase();
        self.clock += 1;
        let previous = match self.entries.get_mut(&key) {
            Some(entry) if entry.stamp == stamp => {
                entry.used = self.clock;
                return (entry.metadata.clone(), Change::None);
            }
            Some(entry) => Some(entry.metadata.file_version.clone()),
            None => None,
        };
        let metadata = load();
        let change = match previous {
            Some(old) => Change::Changed {
                old,
                new: metadata.file_version.clone(),
            },
            None => Change::New,
        };
        if change == Change::New
            && self.entries.len() >= self.capacity
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.used)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(
            key,
            Entry {
                stamp,
                metadata: metadata.clone(),
                used: self.clock,
            },
        );
        (metadata, change)
    }
}

/// Resolves ETW image names and inspects local files with caching.
pub struct Inspector {
    devices: Devices,
    refreshed: Instant,
    cache: Cache,
}

impl Default for Inspector {
    fn default() -> Self {
        Self {
            devices: Devices::query(),
            refreshed: Instant::now(),
            cache: Cache::new(CACHE_CAPACITY),
        }
    }
}

impl Inspector {
    pub fn lookup(&mut self, native: &str) -> (String, Metadata, Change) {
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
        let (metadata, change) = if local {
            self.cache.get(&path, Stamp::of(&path), || inspect(&path))
        } else {
            Default::default()
        };
        (path, metadata, change)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Cursor, path::PathBuf};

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

    #[test]
    fn parses_pe_machine_and_rejects_malformed_headers() {
        assert_eq!(pe_machine(Cursor::new(pe(0x8664, 0x80))), Some(0x8664));
        assert_eq!(pe_machine(Cursor::new(pe(0xaa64, 0x40))), Some(0xaa64));
        let mut not_mz = pe(0x14c, 0x80);
        not_mz[0] = b'X';
        assert_eq!(pe_machine(Cursor::new(not_mz)), None);
        let mut bad_signature = pe(0x14c, 0x80);
        bad_signature[0x80] = b'X';
        assert_eq!(pe_machine(Cursor::new(bad_signature)), None);
        let mut truncated = pe(0x14c, 0x80);
        truncated.truncate(0x83);
        assert_eq!(pe_machine(Cursor::new(truncated)), None);
        let mut inside_dos_header = pe(0x14c, 0x80);
        inside_dos_header[0x3c..0x40].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(pe_machine(Cursor::new(inside_dos_header)), None);
        let mut far = pe(0x14c, 0x80);
        far[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(pe_machine(Cursor::new(far)), None);
        assert_eq!(pe_machine(Cursor::new(b"MZ")), None);
        assert_eq!(machine_name(0x14c), "x86");
        assert_eq!(machine_name(0x1234), "0x1234");
    }

    #[test]
    fn cleans_untrusted_text() {
        assert_eq!(clean("  Contoso\0junk"), Some("Contoso".into()));
        assert_eq!(clean("a\tb\u{1b}[31mc\n"), Some("a b [31mc".into()));
        assert_eq!(clean(" \0 "), None);
        assert_eq!(clean(&"x".repeat(1000)).unwrap().len(), MAX_TEXT);
    }

    #[test]
    fn reads_real_system_binary() {
        let path = format!(
            "{}\\System32\\cmd.exe",
            std::env::var("SystemRoot").unwrap()
        );
        let metadata = inspect(&path);
        assert!(metadata.arch.is_some());
        assert_eq!(metadata.company.as_deref(), Some("Microsoft Corporation"));
        assert!(metadata.product.is_some());
        assert!(metadata.product_version.is_some());
        assert!(metadata.file_version.is_some());
    }

    #[test]
    fn reads_architecture_of_unversioned_image() {
        let exe = std::env::current_exe().unwrap();
        let metadata = inspect(exe.to_str().unwrap());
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
        assert_eq!(inspect("C:\\stillwatch\\missing.exe"), Metadata::default());
        let path = scratch("text.exe");
        std::fs::write(&path, "not an image").unwrap();
        assert_eq!(inspect(path.to_str().unwrap()), Metadata::default());
        std::fs::write(&path, pe(0x14c, 0x80)).unwrap();
        let metadata = inspect(path.to_str().unwrap());
        assert_eq!(metadata.arch.as_deref(), Some("x86"));
        assert_eq!(metadata.product, None);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn inventory_reports_new_and_changed_files_once() {
        let path = scratch("inventory.exe");
        let other = scratch("other.exe");
        let name = path.to_str().unwrap();
        std::fs::write(&path, "one").unwrap();
        std::fs::write(&other, "one").unwrap();
        let mut cache = Cache::new(4);
        let mut loads = 0;
        let mut load = |cache: &mut Cache, key: &str| {
            cache.get(key, Stamp::of(key), || {
                loads += 1;
                Metadata {
                    file_version: Some(format!("{loads}.0")),
                    ..Default::default()
                }
            })
        };
        let changed = |old: &str, new: &str| Change::Changed {
            old: Some(old.into()),
            new: Some(new.into()),
        };
        let (metadata, change) = load(&mut cache, name);
        assert_eq!(metadata.file_version.as_deref(), Some("1.0"));
        assert_eq!(change, Change::New);
        // Unchanged repeats, in any case, reuse the result and are not reported.
        let upper = name.to_uppercase();
        assert_eq!(load(&mut cache, &upper), (metadata, Change::None));
        // A distinct path is inventoried separately.
        assert_eq!(load(&mut cache, other.to_str().unwrap()).1, Change::New);
        std::fs::write(&path, "changed").unwrap();
        assert_eq!(load(&mut cache, name).1, changed("1.0", "3.0"));
        assert_eq!(load(&mut cache, name).1, Change::None);
        // A missing file is not reported and does not reset the inventory.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(load(&mut cache, name), Default::default());
        assert_eq!(cache.entries.len(), 2);
        std::fs::write(&path, "replaced file").unwrap();
        assert_eq!(load(&mut cache, name).1, changed("3.0", "4.0"));
        assert_eq!(loads, 4);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&other).unwrap();
        assert!(Stamp::of(std::env::temp_dir().to_str().unwrap()).is_none());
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
        std::fs::copy(format!("{system}\\cmd.exe"), &path).unwrap();
        let (found, first, change) = inspector.lookup(&native);
        assert_eq!(found, win32);
        assert_eq!(change, Change::New);
        assert_eq!(
            inspector.lookup(&native),
            (found, first.clone(), Change::None)
        );
        std::fs::copy(format!("{system}\\whoami.exe"), &path).unwrap();
        let (_, second, change) = inspector.lookup(&native);
        assert_eq!(
            change,
            Change::Changed {
                old: first.file_version,
                new: second.file_version.clone(),
            }
        );
        assert!(second.file_version.is_some());
        assert_eq!(inspector.lookup(&native).2, Change::None);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn inventory_without_versions_still_reports_changes() {
        let stamp = |size| Stamp {
            size,
            modified: 1,
            created: 1,
        };
        let mut cache = Cache::new(2);
        assert_eq!(
            cache.get("a", Some(stamp(1)), Metadata::default).1,
            Change::New
        );
        let change = cache.get("a", Some(stamp(2)), Metadata::default).1;
        assert_eq!(
            change,
            Change::Changed {
                old: None,
                new: None
            }
        );
    }

    #[test]
    fn cache_evicts_least_recently_used() {
        let stamp = Stamp {
            size: 1,
            modified: 1,
            created: 1,
        };
        let mut cache = Cache::new(2);
        let mut loads = Vec::new();
        let mut changes = Vec::new();
        for key in ["a", "b", "a", "c", "a", "b"] {
            let (_, change) = cache.get(key, Some(stamp), || {
                loads.push(key);
                Metadata::default()
            });
            changes.push(change == Change::New);
        }
        assert_eq!(loads, ["a", "b", "c", "b"]);
        // An evicted path is forgotten, so its next launch is reported as new.
        assert_eq!(changes, [true, true, false, true, false, true]);
        assert_eq!(cache.entries.len(), 2);
    }
}

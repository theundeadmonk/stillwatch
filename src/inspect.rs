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
        GetLogicalDrives, QueryDosDeviceW, VS_FIXEDFILEINFO, VerQueryValueW,
    },
    core::PCWSTR,
};

const CACHE_CAPACITY: usize = 512;
const REFRESH_INTERVAL: Duration = Duration::from_secs(5);
const MAX_VERSION_INFO: u32 = 1 << 20;
const MAX_TEXT: usize = 256;

/// Where an ETW image name points and whether it may be inspected.
#[derive(Debug, PartialEq, Eq)]
pub struct Location {
    pub display: String,
    /// Set only for drive-letter paths on local (non-network) volumes.
    pub local: Option<String>,
}

/// Maps NT device names such as `\Device\HarddiskVolume3` to local drive letters.
#[derive(Debug, Default)]
pub struct Devices {
    /// `(device, drive)` pairs, e.g. `("\Device\HarddiskVolume3", 'C')`.
    map: Vec<(String, char)>,
    system_root: String,
}

fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

impl Devices {
    /// Reads the current drive letters of local volumes. Network, unknown and
    /// unmounted drive types are left out so their files are never opened.
    pub fn query() -> Self {
        let mut map = Vec::new();
        let drives = unsafe { GetLogicalDrives() };
        for (bit, letter) in ('A'..='Z').enumerate() {
            if drives & (1 << bit) == 0 {
                continue;
            }
            let root: Vec<u16> = format!("{letter}:\\\0").encode_utf16().collect();
            // Removable, fixed, CD-ROM and RAM disk.
            if !matches!(
                unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) },
                2 | 3 | 5 | 6
            ) {
                continue;
            }
            let name: Vec<u16> = format!("{letter}:\0").encode_utf16().collect();
            let mut target = [0u16; 512];
            let len = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut target)) };
            let first = target[..len as usize].split(|&c| c == 0).next();
            if let Some(Ok(device)) = first.map(String::from_utf16)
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

    fn drive_path(&self, path: String) -> Location {
        let local = self.is_local_drive(&path).then(|| path.clone());
        Location {
            display: path,
            local,
        }
    }

    /// Converts an ETW (NT namespace) image name into a Win32 path.
    pub fn resolve(&self, native: &str) -> Location {
        let other = |display: String| Location {
            display,
            local: None,
        };
        let path = strip_prefix_ci(native, "\\??\\")
            .or_else(|| strip_prefix_ci(native, "\\\\?\\"))
            .unwrap_or(native);
        if let Some(rest) = strip_prefix_ci(path, "UNC\\") {
            return other(format!("\\\\{rest}"));
        }
        if path.starts_with("\\\\") {
            return other(path.into());
        }
        if let Some(rest) = strip_prefix_ci(path, "\\SystemRoot\\") {
            return self.drive_path(format!("{}\\{rest}", self.system_root));
        }
        for (device, letter) in &self.map {
            if let Some(rest) = strip_prefix_ci(path, device)
                && rest.starts_with('\\')
            {
                return self.drive_path(format!("{letter}:{rest}"));
            }
        }
        if path.len() >= 3 && path.as_bytes()[1] == b':' {
            return self.drive_path(path.into());
        }
        other(native.into())
    }

    pub fn needs_refresh(&self, native: &str) -> bool {
        strip_prefix_ci(native, "\\Device\\").is_some() && self.resolve(native).local.is_none()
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

pub fn machine_name(machine: u16) -> String {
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
pub fn pe_machine(mut reader: impl Read + Seek) -> Option<u16> {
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
pub fn clean(text: &str) -> Option<String> {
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
        let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let name = PCWSTR(wide.as_ptr());
        let mut handle = 0;
        let size = unsafe { GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL, name, &mut handle) };
        if size == 0 || size > MAX_VERSION_INFO {
            return None;
        }
        // u32 storage keeps the block aligned for the structures inside it.
        let mut block = vec![0u32; size.div_ceil(4) as usize];
        unsafe {
            GetFileVersionInfoExW(
                FILE_VER_GET_NEUTRAL,
                name,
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
        let wide: Vec<u16> = sub_block.encode_utf16().chain([0]).collect();
        let mut pointer = std::ptr::null_mut();
        let mut len = 0u32;
        let found = unsafe {
            VerQueryValueW(
                self.0.as_ptr().cast(),
                PCWSTR(wide.as_ptr()),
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
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        clean(&String::from_utf16_lossy(&units))
    }

    fn fixed(&self) -> Option<VS_FIXEDFILEINFO> {
        let bytes = self.query("\\")?;
        if bytes.len() < size_of::<VS_FIXEDFILEINFO>() {
            return None;
        }
        let info = unsafe { bytes.as_ptr().cast::<VS_FIXEDFILEINFO>().read_unaligned() };
        (info.dwSignature == 0xfeef04bd).then_some(info)
    }

    fn translations(&self) -> Vec<String> {
        let mut found: Vec<String> = self
            .query("\\VarFileInfo\\Translation")
            .unwrap_or_default()
            .chunks_exact(4)
            .take(8)
            .map(|c| {
                let lang = u16::from_le_bytes([c[0], c[1]]);
                let page = u16::from_le_bytes([c[2], c[3]]);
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
pub fn version_info(path: &str, metadata: &mut Metadata) {
    let Some(block) = VersionBlock::load(path) else {
        return;
    };
    let tables = block.translations();
    let text = |key: &str| {
        tables
            .iter()
            .find_map(|t| block.text(&format!("\\StringFileInfo\\{t}\\{key}")))
    };
    metadata.product = text("ProductName");
    metadata.company = text("CompanyName");
    metadata.product_version = text("ProductVersion");
    metadata.file_version = text("FileVersion");
    if let Some(fixed) = block.fixed() {
        metadata
            .product_version
            .get_or_insert_with(|| dotted(fixed.dwProductVersionMS, fixed.dwProductVersionLS));
        metadata
            .file_version
            .get_or_insert_with(|| dotted(fixed.dwFileVersionMS, fixed.dwFileVersionLS));
    }
}

/// Inspects a local file. Missing or malformed parts are left as `None`.
pub fn inspect(path: &str) -> Metadata {
    let mut metadata = Metadata {
        arch: File::open(path).ok().and_then(pe_machine).map(machine_name),
        ..Default::default()
    };
    if metadata.arch.is_some() {
        version_info(path, &mut metadata);
    }
    metadata
}

/// Identifies one version of a file; any change forces a fresh read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    size: u64,
    modified: u64,
    created: u64,
}

impl Stamp {
    /// Reads the file's attributes without following a final reparse point.
    pub fn of(path: &str) -> Option<Self> {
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

/// A bounded least-recently-used cache keyed by case-folded path.
pub struct Cache {
    entries: HashMap<String, Entry>,
    capacity: usize,
    clock: u64,
}

impl Cache {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity: capacity.max(1),
            clock: 0,
        }
    }

    /// Returns cached metadata when the stamp still matches, else loads it.
    pub fn get(
        &mut self,
        path: &str,
        stamp: Option<Stamp>,
        load: impl FnOnce() -> Metadata,
    ) -> Metadata {
        let key = path.to_lowercase();
        let Some(stamp) = stamp else {
            // The file is gone or unreadable, so nothing can be validated later.
            self.entries.remove(&key);
            return Metadata::default();
        };
        self.clock += 1;
        if let Some(entry) = self.entries.get_mut(&key)
            && entry.stamp == stamp
        {
            entry.used = self.clock;
            return entry.metadata.clone();
        }
        let metadata = load();
        if !self.entries.contains_key(&key)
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
        metadata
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
    pub fn lookup(&mut self, native: &str) -> (String, Metadata) {
        // A newly mounted volume is picked up on a miss, at most every few seconds.
        if self.devices.needs_refresh(native) && self.refreshed.elapsed() >= REFRESH_INTERVAL {
            self.devices = Devices::query();
            self.refreshed = Instant::now();
        }
        let location = self.devices.resolve(native);
        let metadata = match &location.local {
            Some(path) => self.cache.get(path, Stamp::of(path), || inspect(path)),
            None => Metadata::default(),
        };
        (location.display, metadata)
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
            display: path.into(),
            local: Some(path.into()),
        }
    }

    fn remote(path: &str) -> Location {
        Location {
            display: path.into(),
            local: None,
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
        assert!(d.needs_refresh("\\Device\\HarddiskVolume100\\a.exe"));
        assert!(!d.needs_refresh("\\Device\\HarddiskVolume1\\a.exe"));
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
        let drive = &root[..2];
        let name: Vec<u16> = format!("{drive}\0").encode_utf16().collect();
        let mut target = [0u16; 512];
        let len = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut target)) };
        assert!(len > 0);
        let device = target[..len as usize].split(|&c| c == 0).next().unwrap();
        let native = format!(
            "{}{}\\System32\\cmd.exe",
            String::from_utf16(device).unwrap(),
            &root[2..]
        );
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
    fn cache_reuses_unchanged_files_and_reloads_changed_ones() {
        let path = scratch("cached.exe");
        let name = path.to_str().unwrap();
        std::fs::write(&path, "one").unwrap();
        let mut cache = Cache::new(4);
        let mut loads = 0;
        let mut load = |cache: &mut Cache, key: &str| {
            cache.get(key, Stamp::of(name), || {
                loads += 1;
                Metadata {
                    product: Some(format!("load {loads}")),
                    ..Default::default()
                }
            })
        };
        assert_eq!(load(&mut cache, name).product.as_deref(), Some("load 1"));
        let upper = name.to_uppercase();
        assert_eq!(load(&mut cache, &upper).product.as_deref(), Some("load 1"));
        std::fs::write(&path, "changed").unwrap();
        assert_eq!(load(&mut cache, name).product.as_deref(), Some("load 2"));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(load(&mut cache, name), Metadata::default());
        assert_eq!(cache.entries.len(), 0);
        assert!(Stamp::of(std::env::temp_dir().to_str().unwrap()).is_none());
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
        for key in ["a", "b", "a", "c", "a", "b"] {
            cache.get(key, Some(stamp), || {
                loads.push(key);
                Metadata::default()
            });
        }
        assert_eq!(loads, ["a", "b", "c", "b"]);
        assert_eq!(cache.entries.len(), 2);
    }
}

//! The standalone `--registered` and `--registered-details` commands: one
//! read-only pass over the desktop app registrations under the Uninstall key of
//! the machine, in both registry views, and of the calling user. Registry data is
//! untrusted text: it is never expanded, resolved, followed, executed or written
//! back.

use crate::cell::escape;
use std::io::{self, Write};
use windows::{
    Win32::{
        Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
            ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR,
        },
        System::Registry::*,
    },
    core::{Owned, PCWSTR, PWSTR, w},
};

const UNINSTALL: PCWSTR = w!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall");

const HEADER: &str = "scope\tview\tkey\tname\tpublisher\tregistered_version\t\
                      install_location\tsystem_component\n";

/// The columns of `HEADER`, then those that only `Format::Details` adds.
const DETAILS_HEADER: &str = "scope\tview\tkey\tname\tpublisher\tregistered_version\t\
                              install_location\tsystem_component\t\
                              registered_version_state\tversion_state\tversion_value\t\
                              version_major_state\tversion_major\t\
                              version_minor_state\tversion_minor\t\
                              windows_installer_state\twindows_installer\n";

/// Names returned per source before one more call checks for the end.
pub const MAX_KEYS: u32 = 8192;
/// Bytes of complete data rows written per source.
const MAX_OUTPUT: usize = 8 << 20;
/// A key name of at most 255 UTF-16 units and its terminator.
pub const NAME_UNITS: usize = 256;
/// The largest text limit, plus one unit for an optional final NUL.
pub const DATA_BYTES: usize = (2048 + 1) * 2;

const WRITE_FAILED: &str = "Stillwatch: could not write the registration list.\n";

/// Which columns the list has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Those of `--registered`.
    Standard,
    /// Also the states and values that `--registered-details` adds.
    Details,
}

/// One place registrations are read from, with fixed output labels.
#[cfg_attr(test, derive(PartialEq))]
pub struct Source {
    scope: &'static str,
    view: &'static str,
    root: HKEY,
    /// The registry view, repeated on every open of the source.
    flag: REG_SAM_FLAGS,
}

pub const SOURCES: [Source; 3] = [
    Source {
        scope: "machine",
        view: "64",
        root: HKEY_LOCAL_MACHINE,
        flag: KEY_WOW64_64KEY,
    },
    Source {
        scope: "machine",
        view: "32",
        root: HKEY_LOCAL_MACHINE,
        flag: KEY_WOW64_32KEY,
    },
    // The user's Uninstall key is shared by both views.
    Source {
        scope: "user",
        view: "shared",
        root: HKEY_CURRENT_USER,
        flag: REG_SAM_FLAGS(0),
    },
];

/// A registry value to read. Only `field!` makes one, so the name is always a
/// nul-terminated literal.
pub struct Field {
    name: PCWSTR,
    /// Accepted UTF-16 units, excluding an optional final NUL.
    pub limit: usize,
    #[cfg(test)]
    pub label: &'static str,
}

macro_rules! field {
    ($name:literal, $limit:expr) => {
        Field {
            name: w!($name),
            limit: $limit,
            #[cfg(test)]
            label: $name,
        }
    };
}

pub const TEXT_FIELDS: [Field; 4] = [
    field!("DisplayName", 512),
    field!("Publisher", 512),
    field!("DisplayVersion", 128),
    field!("InstallLocation", 2048),
];

/// Where `DisplayVersion` is in `TEXT_FIELDS`.
const DISPLAY_VERSION: usize = 2;

/// Read only for `Format::Details` and by software monitoring, each as text or a DWORD.
pub const DETAIL_FIELDS: [Field; 4] = [
    field!("Version", 128),
    field!("VersionMajor", 128),
    field!("VersionMinor", 128),
    field!("WindowsInstaller", 128),
];

pub const COMPONENT: Field = field!("SystemComponent", 0);

/// Holds the target of a registry link.
pub const LINK: Field = field!("SymbolicLinkValue", 0);

/// The registry calls one scan makes, replaced by an in-memory registry in
/// tests. A key closes when dropped. Software monitoring needs a few more.
pub trait Registry {
    type Key;
    fn open_root(&self, source: &Source) -> Result<Self::Key, WIN32_ERROR>;
    /// Opens a direct child by its nul-terminated name.
    fn open_child(
        &self,
        root: &Self::Key,
        source: &Source,
        name: &[u16],
    ) -> Result<Self::Key, WIN32_ERROR>;
    /// The length of the child name at `index`, written to `name`.
    fn enumerate(
        &self,
        root: &Self::Key,
        index: u32,
        name: &mut [u16; NAME_UNITS],
    ) -> Result<usize, WIN32_ERROR>;
    /// The status, type and returned byte count of one value read into `data`.
    fn query(
        &self,
        key: &Self::Key,
        field: &Field,
        data: &mut [u8],
    ) -> (WIN32_ERROR, REG_VALUE_TYPE, usize);
}

/// The Windows registry of the calling identity.
pub struct System;

/// Opens `path` under `parent` with `REG_OPTION_OPEN_LINK` and takes
/// ownership of the new handle. A registry link at the final key is opened
/// as the link itself. Windows still resolves earlier parts of `path`.
fn open(parent: HKEY, path: PCWSTR, access: REG_SAM_FLAGS) -> Result<Owned<HKEY>, WIN32_ERROR> {
    let mut key = HKEY::default();
    // `parent` is a predefined or open key, `path` is nul-terminated and
    // `key` is written only on success.
    let status =
        unsafe { RegOpenKeyExW(parent, path, Some(REG_OPTION_OPEN_LINK.0), access, &mut key) };
    if status != ERROR_SUCCESS {
        return Err(status);
    }
    // A successful open returns a new handle that only this caller closes.
    Ok(unsafe { Owned::new(key) })
}

/// Opens the direct child of `parent`, or of the source's hive without one, by its
/// nul-terminated name, in the view of the source. A registry link is opened as the
/// link itself.
pub fn open_component(
    parent: Option<&Owned<HKEY>>,
    source: &Source,
    name: &[u16],
    access: REG_SAM_FLAGS,
) -> Result<Owned<HKEY>, WIN32_ERROR> {
    assert_eq!(name.last(), Some(&0));
    let parent = parent.map_or(source.root, |key| **key);
    open(parent, PCWSTR(name.as_ptr()), access | source.flag)
}

impl Registry for System {
    type Key = Owned<HKEY>;

    fn open_root(&self, source: &Source) -> Result<Self::Key, WIN32_ERROR> {
        open(source.root, UNINSTALL, KEY_ENUMERATE_SUB_KEYS | source.flag)
    }

    fn open_child(
        &self,
        root: &Self::Key,
        source: &Source,
        name: &[u16],
    ) -> Result<Self::Key, WIN32_ERROR> {
        open_component(Some(root), source, name, KEY_QUERY_VALUE)
    }

    fn enumerate(
        &self,
        root: &Self::Key,
        index: u32,
        name: &mut [u16; NAME_UNITS],
    ) -> Result<usize, WIN32_ERROR> {
        let mut len = NAME_UNITS as u32;
        // `len` is the capacity of `name` in units, including the terminator.
        let status = unsafe {
            RegEnumKeyExW(
                **root,
                index,
                Some(PWSTR(name.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status);
        }
        Ok(len as usize)
    }

    fn query(
        &self,
        key: &Self::Key,
        field: &Field,
        data: &mut [u8],
    ) -> (WIN32_ERROR, REG_VALUE_TYPE, usize) {
        let mut kind = REG_VALUE_TYPE::default();
        let mut len = u32::try_from(data.len()).unwrap();
        // `data` is initialized storage of `len` bytes and the name is
        // nul-terminated. Windows writes at most `len` bytes.
        let status = unsafe {
            RegQueryValueExW(
                **key,
                field.name,
                None,
                Some(&raw mut kind),
                Some(data.as_mut_ptr()),
                Some(&raw mut len),
            )
        };
        (status, kind, len as usize)
    }
}

/// Where a source's root key stands after the open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Root {
    Opened,
    /// Not present, which is a normal, empty source.
    Missing,
    Failed(WIN32_ERROR),
}

/// What one source contributed, and any gaps in it.
#[derive(Debug, PartialEq, Eq)]
struct Report {
    root: Root,
    rows: usize,
    /// Child names that were invalid, or keys that could not be opened or
    /// were deleted while being read.
    skipped: u32,
    /// Values left blank because they were unusable.
    omitted: u32,
    key_limit: bool,
    output_limit: bool,
    /// The error that ended the listing early.
    stopped: Option<WIN32_ERROR>,
}

/// Why a value has no cell.
#[derive(Debug, PartialEq, Eq)]
pub enum Problem {
    /// Unusable: wrong type, size or encoding, or a failed read.
    Bad,
    /// The key was deleted, so the whole registration is dropped.
    Deleted,
}

/// A value with its type, taken literally.
#[derive(Debug, PartialEq, Eq)]
pub enum Typed {
    Dword(u32),
    Sz(Box<str>),
    ExpandSz(Box<str>),
}

/// Why a value could not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    TooLong,
    Unreadable,
    Invalid,
}

/// What is known about a value that is shown with its state.
#[derive(Debug, PartialEq, Eq)]
pub enum Detail {
    Absent,
    Read(Typed),
    /// A reading alone has no value here. Software monitoring keeps the one last read.
    Failed(Reason, Option<Typed>),
}

impl Detail {
    /// The state shown for the reading.
    pub fn state(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Read(Typed::Dword(_)) => "dword",
            Self::Read(Typed::Sz(_)) => "sz",
            Self::Read(Typed::ExpandSz(_)) => "expand_sz",
            Self::Failed(Reason::TooLong, _) => "too_long",
            Self::Failed(Reason::Unreadable, _) => "unreadable",
            Self::Failed(Reason::Invalid, _) => "invalid",
        }
    }

    /// The content shown for the reading, not yet escaped. Never one that was only kept.
    pub fn text(&self) -> String {
        match self {
            Self::Read(Typed::Dword(number)) => number.to_string(),
            Self::Read(Typed::Sz(text) | Typed::ExpandSz(text)) => text.to_string(),
            Self::Absent | Self::Failed(..) => String::new(),
        }
    }
}

/// Lists all registrations to `out` and summarizes gaps on `err`. Returns
/// the exit code: 0 complete, 2 complete pass with gaps, 1 output failure.
pub fn run(format: Format, out: &mut impl Write, err: &mut impl Write) -> u8 {
    run_with(&System, format, out, err)
}

fn run_with<R: Registry>(
    registry: &R,
    format: Format,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    match scan(registry, format, out) {
        Ok(reports) => summarize(&reports, err),
        Err(_) => {
            let _ = err.write_all(WRITE_FAILED.as_bytes());
            1
        }
    }
}

/// Writes the header and each source's rows, stopping at the first output
/// error.
fn scan<R: Registry>(
    registry: &R,
    format: Format,
    out: &mut impl Write,
) -> io::Result<Vec<Report>> {
    let header = match format {
        Format::Standard => HEADER,
        Format::Details => DETAILS_HEADER,
    };
    out.write_all(header.as_bytes())?;
    let reports = SOURCES
        .iter()
        .map(|source| list(registry, source, format, out))
        .collect::<io::Result<_>>()?;
    out.flush()?;
    Ok(reports)
}

/// Prints a line for each incomplete source. Returns 2 if there was one.
fn summarize(reports: &[Report], err: &mut impl Write) -> u8 {
    let mut code = 0;
    for (source, report) in SOURCES.iter().zip(reports) {
        if let Some(line) = diagnostic(source, report) {
            let _ = err.write_all(line.as_bytes());
            code = 2;
        }
    }
    code
}

/// A line of fixed labels and counts for an incomplete source.
fn diagnostic(source: &Source, report: &Report) -> Option<String> {
    let mut gaps = Vec::new();
    if let Root::Failed(status) = report.root {
        gaps.push(format!("source not opened (error {})", status.0));
    }
    if report.skipped > 0 {
        gaps.push(format!("keys skipped = {}", report.skipped));
    }
    if report.omitted > 0 {
        gaps.push(format!("values omitted = {}", report.omitted));
    }
    if report.key_limit {
        gaps.push("key limit reached".to_owned());
    }
    if report.output_limit {
        gaps.push("output limit reached".to_owned());
    }
    if let Some(status) = report.stopped {
        gaps.push(format!("listing stopped (error {})", status.0));
    }
    (!gaps.is_empty()).then(|| {
        format!(
            "Stillwatch: incomplete registrations from {}/{}: {}.\n",
            source.scope,
            source.view,
            gaps.join(", ")
        )
    })
}

/// Streams the direct children of one source to `out`, in enumeration order.
fn list<R: Registry>(
    registry: &R,
    source: &Source,
    format: Format,
    out: &mut impl Write,
) -> io::Result<Report> {
    let mut report = Report {
        root: Root::Opened,
        rows: 0,
        skipped: 0,
        omitted: 0,
        key_limit: false,
        output_limit: false,
        stopped: None,
    };
    let root = match registry.open_root(source) {
        Ok(root) => root,
        Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => {
            report.root = Root::Missing;
            return Ok(report);
        }
        Err(status) => {
            report.root = Root::Failed(status);
            return Ok(report);
        }
    };
    let mut name = [0; NAME_UNITS];
    let mut written = 0;
    // The call at MAX_KEYS only checks for the end and opens nothing.
    for index in 0..=MAX_KEYS {
        name.fill(0);
        let len = match registry.enumerate(&root, index, &mut name) {
            Ok(len) => len,
            Err(ERROR_NO_MORE_ITEMS) => break,
            Err(status) => {
                report.stopped = Some(status);
                break;
            }
        };
        if index == MAX_KEYS {
            report.key_limit = true;
            break;
        }
        let Some(key) = key_name(&name, len) else {
            report.skipped += 1;
            continue;
        };
        // The child is closed before its row is written.
        let Some((row, omitted)) = read(registry, &root, source, format, &name[..=len], &key)
        else {
            report.skipped += 1;
            continue;
        };
        report.omitted += omitted;
        if written + row.len() > MAX_OUTPUT {
            report.output_limit = true;
            break;
        }
        out.write_all(row.as_bytes())?;
        written += row.len();
        report.rows += 1;
    }
    Ok(report)
}

/// Decodes a child name of `len` units returned by enumeration. `None`
/// unless it is nonempty, terminated, free of NUL and backslash, and valid
/// UTF-16, so a lossy or truncated name is never opened.
pub fn key_name(buffer: &[u16; NAME_UNITS], len: usize) -> Option<String> {
    if len == 0 || len >= NAME_UNITS || buffer[len] != 0 {
        return None;
    }
    let units = &buffer[..len];
    if units.iter().any(|&c| c == 0 || c == u16::from(b'\\')) {
        return None;
    }
    String::from_utf16(units).ok()
}

/// Reads one registration into an output row with its line break, and the
/// number of values left blank because they were unusable. `None` if the
/// key could not be opened or was deleted while being read.
fn read<R: Registry>(
    registry: &R,
    root: &R::Key,
    source: &Source,
    format: Format,
    name: &[u16],
    key: &str,
) -> Option<(String, u32)> {
    let child = registry.open_child(root, source, name).ok()?;
    let mut data = [0; DATA_BYTES];
    let mut omitted = 0;
    let mut cell = |value: Result<String, Problem>| match value {
        Ok(text) => Some(text),
        Err(Problem::Bad) => {
            omitted += 1;
            Some(String::new())
        }
        Err(Problem::Deleted) => None,
    };
    let mut cells = Vec::with_capacity(TEXT_FIELDS.len() + 1);
    // The added cells, each after a tab.
    let mut details = String::new();
    for (at, field) in TEXT_FIELDS.iter().enumerate() {
        let data = &mut data[..(field.limit + 1) * 2];
        data.fill(0);
        let (status, kind, len) = registry.query(&child, field, data);
        let value = text_value(status, kind, len, data, field.limit);
        if format == Format::Details && at == DISPLAY_VERSION {
            let version = match typed_value(status, kind, len, data, field.limit) {
                // Only the added values may be numbers.
                Detail::Read(Typed::Dword(_)) => Detail::Failed(Reason::Invalid, None),
                version => version,
            };
            details = format!("\t{}", version.state());
        }
        cells.push(escape(&cell(value)?));
    }
    let number = &mut data[..4];
    number.fill(0);
    let (status, kind, len) = registry.query(&child, &COMPONENT, number);
    let component = cell(component_value(status, kind, len, number))?;
    if format == Format::Details {
        for field in &DETAIL_FIELDS {
            let (status, detail) = read_typed(registry, &child, field, &mut data);
            if status == ERROR_KEY_DELETED {
                return None;
            }
            omitted += u32::from(matches!(detail, Detail::Failed(..)));
            details += &format!("\t{}\t{}", detail.state(), escape(&detail.text()));
        }
    }
    let row = format!(
        "{}\t{}\t{}\t{}\t{}{details}\n",
        source.scope,
        source.view,
        escape(key),
        cells.join("\t"),
        component
    );
    Some((row, omitted))
}

/// Reads a value with its type into the start of `data`. Also returns the status, as a
/// deleted key only shows as unreadable.
pub fn read_typed<R: Registry>(
    registry: &R,
    key: &R::Key,
    field: &Field,
    data: &mut [u8; DATA_BYTES],
) -> (WIN32_ERROR, Detail) {
    let data = &mut data[..(field.limit + 1) * 2];
    data.fill(0);
    let (status, kind, len) = registry.query(key, field, data);
    (status, typed_value(status, kind, len, data, field.limit))
}

/// A text or DWORD value read into all of `data`.
fn typed_value(
    status: WIN32_ERROR,
    kind: REG_VALUE_TYPE,
    len: usize,
    data: &[u8],
    limit: usize,
) -> Detail {
    let failed = |reason| Detail::Failed(reason, None);
    match status {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND => return Detail::Absent,
        // Larger than `data`, whatever its type.
        ERROR_MORE_DATA => return failed(Reason::TooLong),
        _ => return failed(Reason::Unreadable),
    }
    let Some(bytes) = data.get(..len) else {
        return failed(Reason::Invalid);
    };
    let typed = match kind {
        REG_DWORD => <[u8; 4]>::try_from(bytes)
            .ok()
            .map(|bytes| Typed::Dword(u32::from_le_bytes(bytes))),
        REG_SZ => text(bytes, limit).map(|text| Typed::Sz(text.into())),
        REG_EXPAND_SZ => text(bytes, limit).map(|text| Typed::ExpandSz(text.into())),
        _ => None,
    };
    match typed {
        Some(typed) => Detail::Read(typed),
        // The unit kept for a final NUL holds text.
        None if (kind == REG_SZ || kind == REG_EXPAND_SZ)
            && len == data.len()
            && !data.ends_with(&[0, 0]) =>
        {
            failed(Reason::TooLong)
        }
        None => failed(Reason::Invalid),
    }
}

/// The bytes a query returned. `None` for an absent value.
fn returned(status: WIN32_ERROR, len: usize, data: &[u8]) -> Result<Option<&[u8]>, Problem> {
    match status {
        ERROR_SUCCESS => data.get(..len).map(Some).ok_or(Problem::Bad),
        ERROR_FILE_NOT_FOUND => Ok(None),
        ERROR_KEY_DELETED => Err(Problem::Deleted),
        _ => Err(Problem::Bad),
    }
}

/// A string value taken literally, or empty when absent.
pub fn text_value(
    status: WIN32_ERROR,
    kind: REG_VALUE_TYPE,
    len: usize,
    data: &[u8],
    limit: usize,
) -> Result<String, Problem> {
    let Some(bytes) = returned(status, len, data)? else {
        return Ok(String::new());
    };
    if kind != REG_SZ && kind != REG_EXPAND_SZ {
        return Err(Problem::Bad);
    }
    text(bytes, limit).ok_or(Problem::Bad)
}

/// A `SystemComponent` DWORD in decimal, or empty when absent or an empty
/// string.
pub fn component_value(
    status: WIN32_ERROR,
    kind: REG_VALUE_TYPE,
    len: usize,
    data: &[u8],
) -> Result<String, Problem> {
    let Some(bytes) = returned(status, len, data)? else {
        return Ok(String::new());
    };
    if kind == REG_DWORD
        && let Ok(bytes) = <[u8; 4]>::try_from(bytes)
    {
        return Ok(u32::from_le_bytes(bytes).to_string());
    }
    if (kind == REG_SZ || kind == REG_EXPAND_SZ) && text(bytes, 0).is_some() {
        return Ok(String::new());
    }
    Err(Problem::Bad)
}

/// Decodes UTF-16LE registry string data of at most `limit` units after
/// removing at most one final NUL. `None` for an odd length, a remaining
/// NUL or invalid UTF-16; nothing is repaired.
fn text(bytes: &[u8], limit: usize) -> Option<String> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let mut units: Vec<u16> = pairs.iter().map(|&pair| u16::from_le_bytes(pair)).collect();
    if units.last() == Some(&0) {
        units.pop();
    }
    if units.len() > limit || units.contains(&0) {
        return None;
    }
    String::from_utf16(&units).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_DATA};

    #[derive(Clone)]
    enum Value {
        Data(REG_VALUE_TYPE, Vec<u8>),
        /// A status, type and byte count returned as they are.
        Raw(WIN32_ERROR, REG_VALUE_TYPE, usize),
    }

    fn bytes(units: &[u16]) -> Vec<u8> {
        units.iter().flat_map(|unit| unit.to_le_bytes()).collect()
    }

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    /// A terminated `REG_SZ` value.
    fn sz(text: &str) -> Value {
        Value::Data(REG_SZ, bytes(&units(&format!("{text}\0"))))
    }

    fn dword(value: u32) -> Value {
        Value::Data(REG_DWORD, value.to_le_bytes().to_vec())
    }

    #[derive(Clone)]
    struct Child {
        name: Vec<u16>,
        open: WIN32_ERROR,
        values: Vec<(&'static str, Value)>,
    }

    fn child(name: &str, values: &[(&'static str, Value)]) -> Child {
        Child {
            name: units(name),
            open: ERROR_SUCCESS,
            values: values.to_vec(),
        }
    }

    struct Hive {
        root: WIN32_ERROR,
        children: Vec<Child>,
        /// Returned after the last child.
        end: WIN32_ERROR,
    }

    fn hive(children: Vec<Child>) -> Hive {
        Hive {
            root: ERROR_SUCCESS,
            children,
            end: ERROR_NO_MORE_ITEMS,
        }
    }

    fn empty() -> Hive {
        hive(Vec::new())
    }

    /// An in-memory registry of three sources that counts open keys.
    struct Fake {
        hives: [Hive; 3],
        live: Rc<Cell<usize>>,
        peak: Cell<usize>,
        enumerations: Cell<usize>,
        opened: RefCell<Vec<Vec<u16>>>,
        queried: RefCell<Vec<&'static str>>,
    }

    fn fake(hives: [Hive; 3]) -> Fake {
        Fake {
            hives,
            live: Rc::default(),
            peak: Cell::new(0),
            enumerations: Cell::new(0),
            opened: RefCell::default(),
            queried: RefCell::default(),
        }
    }

    struct Key {
        hive: usize,
        child: Option<usize>,
        live: Rc<Cell<usize>>,
    }

    impl Drop for Key {
        fn drop(&mut self) {
            self.live.set(self.live.get() - 1);
        }
    }

    impl Fake {
        fn key(&self, hive: usize, child: Option<usize>) -> Key {
            self.live.set(self.live.get() + 1);
            self.peak.set(self.peak.get().max(self.live.get()));
            Key {
                hive,
                child,
                live: self.live.clone(),
            }
        }
    }

    fn position(source: &Source) -> usize {
        SOURCES
            .iter()
            .position(|s| s.scope == source.scope && s.view == source.view)
            .unwrap()
    }

    impl Registry for Fake {
        type Key = Key;

        fn open_root(&self, source: &Source) -> Result<Key, WIN32_ERROR> {
            let at = position(source);
            match self.hives[at].root {
                ERROR_SUCCESS => Ok(self.key(at, None)),
                status => Err(status),
            }
        }

        fn open_child(
            &self,
            root: &Key,
            source: &Source,
            name: &[u16],
        ) -> Result<Key, WIN32_ERROR> {
            assert_eq!(root.hive, position(source));
            assert!(root.child.is_none());
            let (last, name) = name.split_last().unwrap();
            assert_eq!(*last, 0);
            self.opened.borrow_mut().push(name.to_vec());
            let hive = &self.hives[root.hive];
            let at = hive.children.iter().position(|c| c.name == name).unwrap();
            match hive.children[at].open {
                ERROR_SUCCESS => Ok(self.key(root.hive, Some(at))),
                status => Err(status),
            }
        }

        fn enumerate(
            &self,
            root: &Key,
            index: u32,
            name: &mut [u16; NAME_UNITS],
        ) -> Result<usize, WIN32_ERROR> {
            self.enumerations.set(self.enumerations.get() + 1);
            assert!(name.iter().all(|&c| c == 0));
            let hive = &self.hives[root.hive];
            let Some(child) = hive.children.get(index as usize) else {
                return Err(hive.end);
            };
            let len = child.name.len().min(NAME_UNITS);
            name[..len].copy_from_slice(&child.name[..len]);
            Ok(len)
        }

        fn query(
            &self,
            key: &Key,
            field: &Field,
            data: &mut [u8],
        ) -> (WIN32_ERROR, REG_VALUE_TYPE, usize) {
            assert!(data.iter().all(|&b| b == 0));
            self.queried.borrow_mut().push(field.label);
            let child = &self.hives[key.hive].children[key.child.unwrap()];
            let value = child.values.iter().find(|(name, _)| *name == field.label);
            match value.map(|(_, value)| value) {
                None => (ERROR_FILE_NOT_FOUND, REG_NONE, 0),
                Some(Value::Raw(status, kind, len)) => (*status, *kind, *len),
                Some(Value::Data(kind, bytes)) if bytes.len() > data.len() => {
                    (ERROR_MORE_DATA, *kind, bytes.len())
                }
                Some(Value::Data(kind, bytes)) => {
                    data[..bytes.len()].copy_from_slice(bytes);
                    (ERROR_SUCCESS, *kind, bytes.len())
                }
            }
        }
    }

    /// Runs a fake standard scan. Returns the exit code, stdout and stderr.
    fn run_fake(fake: &Fake) -> (u8, String, String) {
        run_as(Format::Standard, fake)
    }

    fn run_as(format: Format, fake: &Fake) -> (u8, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(fake, format, &mut out, &mut err);
        assert_eq!(fake.live.get(), 0);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn rows_follow_the_eight_column_contract() {
        let full = child(
            "{A}",
            &[
                ("DisplayName", sz("App")),
                ("Publisher", sz("Pub")),
                ("DisplayVersion", sz("1.2")),
                (
                    "InstallLocation",
                    Value::Data(REG_EXPAND_SZ, bytes(&units("%ProgramFiles%\\App"))),
                ),
                ("SystemComponent", dword(1)),
            ],
        );
        let fake = fake([
            hive(vec![
                full.clone(),
                child("Unnamed", &[]),
                child("Dup", &[("DisplayName", sz("App"))]),
            ]),
            hive(vec![child(
                "{A}",
                &[("DisplayName", sz("App32")), ("SystemComponent", dword(0))],
            )]),
            hive(vec![full]),
        ]);
        let (code, out, err) = run_fake(&fake);
        assert_eq!(
            out,
            "scope\tview\tkey\tname\tpublisher\tregistered_version\tinstall_location\t\
             system_component\n\
             machine\t64\t{A}\tApp\tPub\t1.2\t%ProgramFiles%\\\\App\t1\n\
             machine\t64\tUnnamed\t\t\t\t\t\n\
             machine\t64\tDup\tApp\t\t\t\t\n\
             machine\t32\t{A}\tApp32\t\t\t\t0\n\
             user\tshared\t{A}\tApp\tPub\t1.2\t%ProgramFiles%\\\\App\t1\n"
        );
        assert_eq!((code, err.as_str()), (0, ""));
        // At most the root and one child are open at a time.
        assert_eq!(fake.peak.get(), 2);
    }

    #[test]
    fn missing_roots_are_empty_and_denied_roots_are_gaps() {
        let mut fake = fake([empty(), empty(), empty()]);
        fake.hives[0].root = ERROR_FILE_NOT_FOUND;
        fake.hives[1].root = ERROR_PATH_NOT_FOUND;
        assert_eq!(run_fake(&fake), (0, HEADER.to_owned(), String::new()));
        fake.hives[2].root = ERROR_ACCESS_DENIED;
        let (code, out, err) = run_fake(&fake);
        assert_eq!((code, out.as_str()), (2, HEADER));
        assert_eq!(
            err,
            "Stillwatch: incomplete registrations from user/shared: source not opened \
             (error 5).\n"
        );
    }

    #[test]
    fn disappearing_keys_are_skipped_and_later_siblings_still_listed() {
        let mut gone = child("Gone", &[("DisplayName", sz("x"))]);
        gone.open = ERROR_FILE_NOT_FOUND;
        let mut denied = child("Denied", &[]);
        denied.open = ERROR_ACCESS_DENIED;
        let deleted = child(
            "Deleted",
            &[
                ("DisplayName", sz("x")),
                ("Publisher", Value::Raw(ERROR_KEY_DELETED, REG_NONE, 0)),
            ],
        );
        let fake = fake([
            hive(vec![
                gone,
                child("A", &[]),
                deleted,
                denied,
                child("B", &[]),
            ]),
            empty(),
            hive(vec![child("C", &[])]),
        ]);
        let (code, out, err) = run_fake(&fake);
        assert_eq!(
            out,
            format!(
                "{HEADER}machine\t64\tA\t\t\t\t\t\nmachine\t64\tB\t\t\t\t\t\n\
                 user\tshared\tC\t\t\t\t\t\n"
            )
        );
        assert_eq!(code, 2);
        assert_eq!(
            err,
            "Stillwatch: incomplete registrations from machine/64: keys skipped = 3.\n"
        );
    }

    #[test]
    fn invalid_names_are_never_opened() {
        let mut long = units(&"k".repeat(255));
        long.push(u16::from(b'x'));
        let fake = fake([
            hive(vec![
                child("a\\b", &[]),
                Child {
                    name: vec![0x41, 0xd800],
                    ..child("", &[])
                },
                child("", &[]),
                child("a\0b", &[]),
                Child {
                    name: long,
                    ..child("", &[])
                },
                child(&"k".repeat(255), &[]),
            ]),
            empty(),
            empty(),
        ]);
        let (code, out, err) = run_fake(&fake);
        assert_eq!(code, 2);
        assert_eq!(out.lines().count(), 2);
        assert_eq!(*fake.opened.borrow(), [units(&"k".repeat(255))]);
        assert!(err.ends_with("machine/64: keys skipped = 5.\n"));
    }

    #[test]
    fn child_names_are_checked_strictly() {
        let buffer = |text: &[u16]| {
            let mut buffer = [0; NAME_UNITS];
            buffer[..text.len()].copy_from_slice(text);
            buffer
        };
        let name = buffer(&units("{A}"));
        assert_eq!(key_name(&name, 3).as_deref(), Some("{A}"));
        assert_eq!(key_name(&name, 0), None);
        // The count must end at the terminator, with no NUL inside.
        assert_eq!(key_name(&name, 2), None);
        assert_eq!(key_name(&name, 4), None);
        assert_eq!(key_name(&buffer(&[0x41, 0, 0x42]), 3), None);
        assert_eq!(key_name(&buffer(&units("a\\b")), 3), None);
        assert_eq!(key_name(&buffer(&[0x41, 0xdc00]), 2), None);
        let full = buffer(&units(&"k".repeat(255)));
        assert_eq!(key_name(&full, 255).map(|k| k.len()), Some(255));
        let over = [0x6b; NAME_UNITS];
        assert_eq!(key_name(&over, NAME_UNITS), None);
        assert_eq!(key_name(&over, NAME_UNITS + 1), None);
    }

    #[test]
    fn unusable_values_are_blank_and_counted() {
        let fake = fake([
            hive(vec![
                child(
                    "A",
                    &[
                        ("DisplayName", sz("Kept")),
                        ("Publisher", Value::Data(REG_BINARY, bytes(&units("P")))),
                        ("DisplayVersion", sz(&"9".repeat(129))),
                        (
                            "InstallLocation",
                            Value::Raw(ERROR_ACCESS_DENIED, REG_SZ, 0),
                        ),
                        ("SystemComponent", sz("1")),
                    ],
                ),
                child("B", &[("DisplayVersion", sz("2"))]),
            ]),
            empty(),
            empty(),
        ]);
        let (code, out, err) = run_fake(&fake);
        assert_eq!(
            out,
            format!("{HEADER}machine\t64\tA\tKept\t\t\t\t\nmachine\t64\tB\t\t\t2\t\t\n")
        );
        assert_eq!(code, 2);
        assert_eq!(
            err,
            "Stillwatch: incomplete registrations from machine/64: values omitted = 4.\n"
        );
    }

    #[test]
    fn a_listing_error_stops_only_that_source_without_retry() {
        let mut fake = fake([
            hive(vec![child("A", &[])]),
            hive(vec![child("B", &[])]),
            empty(),
        ]);
        fake.hives[0].end = ERROR_MORE_DATA;
        let (code, out, err) = run_fake(&fake);
        assert_eq!(
            out,
            format!("{HEADER}machine\t64\tA\t\t\t\t\t\nmachine\t32\tB\t\t\t\t\t\n")
        );
        assert_eq!(code, 2);
        assert_eq!(
            err,
            "Stillwatch: incomplete registrations from machine/64: listing stopped \
             (error 234).\n"
        );
        // Two calls on each listed source, one on the empty one.
        assert_eq!(fake.enumerations.get(), 5);
    }

    #[test]
    fn the_key_limit_probes_once_for_the_end() {
        let names = |count: u32| {
            (0..count)
                .map(|i| child(&format!("k{i}"), &[]))
                .collect::<Vec<_>>()
        };
        let exact = fake([hive(names(MAX_KEYS)), empty(), empty()]);
        let (code, out, err) = run_fake(&exact);
        assert_eq!((code, err.as_str()), (0, ""));
        assert_eq!(out.lines().count(), MAX_KEYS as usize + 1);
        let over = fake([hive(names(MAX_KEYS + 2)), empty(), empty()]);
        let (code, out, err) = run_fake(&over);
        assert_eq!(code, 2);
        assert_eq!(out.lines().count(), MAX_KEYS as usize + 1);
        assert_eq!(over.opened.borrow().len(), MAX_KEYS as usize);
        assert_eq!(over.enumerations.get(), MAX_KEYS as usize + 1 + 2);
        assert_eq!(
            err,
            "Stillwatch: incomplete registrations from machine/64: key limit reached.\n"
        );
    }

    #[test]
    fn output_stops_before_a_row_would_pass_the_budget() {
        // Each non-ASCII unit escapes to 6 bytes.
        let location = sz(&"\u{e9}".repeat(2048));
        let rows = (0..800)
            .map(|i| child(&format!("{i:03}"), &[("InstallLocation", location.clone())]))
            .collect();
        let fake = fake([hive(rows), hive(vec![child("B", &[])]), empty()]);
        let (code, out, err) = run_fake(&fake);
        let first: Vec<&str> = out
            .lines()
            .filter(|l| l.starts_with("machine\t64"))
            .collect();
        let row_len = first[0].len() + 1;
        assert_eq!(row_len, 20 + 6 * 2048);
        assert_eq!(first.len(), MAX_OUTPUT / row_len);
        assert!(out.ends_with("machine\t32\tB\t\t\t\t\t\n"));
        assert_eq!(code, 2);
        assert_eq!(
            err,
            "Stillwatch: incomplete registrations from machine/64: output limit reached.\n"
        );
    }

    #[test]
    fn details_add_nine_columns_and_four_reads() {
        let conflicting = child(
            "{A}",
            &[
                ("DisplayName", sz("App")),
                ("DisplayVersion", sz("1.2.3.4")),
                ("Version", dword(0x0102_0003)),
                ("VersionMajor", dword(3)),
                ("VersionMinor", sz("04")),
                ("WindowsInstaller", dword(1)),
            ],
        );
        let fake = fake([
            hive(vec![conflicting, child("Bare", &[])]),
            hive(vec![child(
                "B",
                &[
                    ("DisplayVersion", sz("")),
                    (
                        "Version",
                        Value::Data(REG_EXPAND_SZ, bytes(&units("%V%\t1"))),
                    ),
                    ("VersionMajor", sz("=1")),
                    ("VersionMinor", dword(0)),
                    ("WindowsInstaller", sz("")),
                ],
            )]),
            hive(vec![child("C", &[("WindowsInstaller", dword(7))])]),
        ]);
        let (code, out, err) = run_as(Format::Details, &fake);
        assert_eq!(
            out,
            "scope\tview\tkey\tname\tpublisher\tregistered_version\tinstall_location\t\
             system_component\tregistered_version_state\tversion_state\tversion_value\t\
             version_major_state\tversion_major\tversion_minor_state\tversion_minor\t\
             windows_installer_state\twindows_installer\n\
             machine\t64\t{A}\tApp\t\t1.2.3.4\t\t\tsz\tdword\t16908291\tdword\t3\tsz\t04\t\
             dword\t1\n\
             machine\t64\tBare\t\t\t\t\t\tabsent\tabsent\t\tabsent\t\tabsent\t\tabsent\t\n\
             machine\t32\tB\t\t\t\t\t\tsz\texpand_sz\t%V%\\t1\tsz\t\\u{3d}1\tdword\t0\tsz\t\n\
             user\tshared\tC\t\t\t\t\t\tabsent\tabsent\t\tabsent\t\tabsent\t\tdword\t7\n"
        );
        assert_eq!((code, err.as_str()), (0, ""));
        let standard = [
            "DisplayName",
            "Publisher",
            "DisplayVersion",
            "InstallLocation",
            "SystemComponent",
        ];
        let added = [
            "Version",
            "VersionMajor",
            "VersionMinor",
            "WindowsInstaller",
        ];
        assert_eq!(
            fake.queried.take(),
            [&standard[..], &added].concat().repeat(4)
        );

        // The standard list is the first eight columns, without the added reads.
        let first: String = out
            .lines()
            .map(|line| line.split('\t').collect::<Vec<_>>()[..8].join("\t") + "\n")
            .collect();
        assert_eq!(run_fake(&fake), (0, first, String::new()));
        assert_eq!(fake.queried.take(), standard.repeat(4));
    }

    #[test]
    fn details_tell_absent_empty_and_unusable_values_apart() {
        let data = |kind, text: &str| Value::Data(kind, bytes(&units(text)));
        let nines = |count| "9".repeat(count);
        let full = nines(128);
        for (value, state, cell) in [
            (Value::Raw(ERROR_FILE_NOT_FOUND, REG_NONE, 0), "absent", ""),
            (data(REG_SZ, ""), "sz", ""),
            (data(REG_EXPAND_SZ, "\0"), "expand_sz", ""),
            (data(REG_SZ, " 01.020 \0"), "sz", " 01.020 "),
            // 128 units fit, with or without a final NUL.
            (data(REG_SZ, &full), "sz", &full),
            (
                data(REG_EXPAND_SZ, &(nines(128) + "\0")),
                "expand_sz",
                &full,
            ),
            // 129 units fill the buffer, or do not fit it with their final NUL.
            (data(REG_SZ, &nines(129)), "too_long", ""),
            (data(REG_SZ, &(nines(129) + "\0")), "too_long", ""),
            // The size counts before the content.
            (data(REG_SZ, &("\0".repeat(128) + "9")), "too_long", ""),
            (data(REG_SZ, &"\0".repeat(129)), "invalid", ""),
            (data(REG_SZ, "1\x002"), "invalid", ""),
            (Value::Data(REG_SZ, vec![0x31; 257]), "invalid", ""),
            (Value::Data(REG_SZ, bytes(&[0xd800])), "invalid", ""),
            // Any type can be larger than the buffer, but only text is too long
            // when it fills it.
            (Value::Data(REG_BINARY, vec![1; 259]), "too_long", ""),
            (Value::Data(REG_DWORD, vec![1; 259]), "too_long", ""),
            (Value::Data(REG_BINARY, vec![1; 258]), "invalid", ""),
            (Value::Data(REG_DWORD, vec![1; 258]), "invalid", ""),
            (Value::Data(REG_DWORD, vec![1; 3]), "invalid", ""),
            (Value::Data(REG_DWORD, Vec::new()), "invalid", ""),
            (Value::Data(REG_DWORD_BIG_ENDIAN, vec![1; 4]), "invalid", ""),
            (Value::Data(REG_QWORD, vec![1; 8]), "invalid", ""),
            (Value::Data(REG_VALUE_TYPE(99), vec![1; 4]), "invalid", ""),
            // A byte count beyond the buffer is never read.
            (Value::Raw(ERROR_SUCCESS, REG_SZ, 260), "invalid", ""),
            (Value::Raw(ERROR_SUCCESS, REG_DWORD, 260), "invalid", ""),
            (Value::Raw(ERROR_ACCESS_DENIED, REG_SZ, 2), "unreadable", ""),
            (
                Value::Raw(ERROR_INVALID_DATA, REG_DWORD, 4),
                "unreadable",
                "",
            ),
            (dword(0), "dword", "0"),
            (dword(u32::MAX), "dword", "4294967295"),
        ] {
            let mut values = vec![("DisplayVersion", value.clone())];
            values.extend(DETAIL_FIELDS.iter().map(|f| (f.label, value.clone())));
            let fake = fake([hive(vec![child("A", &values)]), empty(), empty()]);
            let (code, out, err) = run_as(Format::Details, &fake);
            // Only the added values may be numbers.
            let (shown, shown_state) = match state {
                "dword" => ("", "invalid"),
                _ => (cell, state),
            };
            let row = format!(
                "machine\t64\tA\t\t\t{shown}\t\t\t{shown_state}{}",
                format!("\t{state}\t{cell}").repeat(4)
            );
            assert_eq!(out.lines().nth(1), Some(row.as_str()));
            let omitted = match state {
                "dword" => 1,
                "invalid" | "too_long" | "unreadable" => 5,
                _ => 0,
            };
            if omitted == 0 {
                assert_eq!((code, err.as_str()), (0, ""), "{row}");
            } else {
                assert_eq!(code, 2);
                assert_eq!(
                    err,
                    format!(
                        "Stillwatch: incomplete registrations from machine/64: \
                         values omitted = {omitted}.\n"
                    )
                );
            }
        }
    }

    #[test]
    fn gaps_in_added_values_leave_the_standard_list_complete() {
        let fake = fake([
            hive(vec![
                child(
                    "Deleted",
                    &[(
                        "WindowsInstaller",
                        Value::Raw(ERROR_KEY_DELETED, REG_NONE, 0),
                    )],
                ),
                child(
                    "Kept",
                    &[
                        ("DisplayVersion", sz("1")),
                        ("Version", dword(1)),
                        ("VersionMajor", Value::Raw(ERROR_ACCESS_DENIED, REG_NONE, 0)),
                        ("VersionMinor", sz("2")),
                    ],
                ),
            ]),
            empty(),
            empty(),
        ]);
        let (code, out, err) = run_as(Format::Details, &fake);
        assert_eq!(
            out,
            format!(
                "{DETAILS_HEADER}machine\t64\tKept\t\t\t1\t\t\tsz\tdword\t1\tunreadable\t\tsz\t2\t\
                 absent\t\n"
            )
        );
        assert_eq!(code, 2);
        assert_eq!(
            err,
            "Stillwatch: incomplete registrations from machine/64: keys skipped = 1, \
             values omitted = 1.\n"
        );
        let (code, out, err) = run_fake(&fake);
        assert_eq!((code, err.as_str()), (0, ""));
        assert_eq!(out.lines().count(), 3);
    }

    #[test]
    fn added_cells_count_toward_the_output_budget() {
        // Each non-ASCII unit escapes to 6 bytes.
        let long = |units| sz(&"\u{e9}".repeat(units));
        let values = [
            ("InstallLocation", long(2048)),
            ("Version", long(128)),
            ("VersionMajor", long(128)),
        ];
        // They all fit without the added cells.
        let count = MAX_OUTPUT / (6 * 2048 + 100);
        let rows = (0..count)
            .map(|i| child(&format!("{i:03}"), &values))
            .collect();
        let fake = fake([hive(rows), empty(), empty()]);
        assert_eq!(run_fake(&fake).0, 0);
        let (code, out, err) = run_as(Format::Details, &fake);
        let rows: Vec<&str> = out.split_inclusive('\n').skip(1).collect();
        assert!(rows[0].len() > 6 * (2048 + 2 * 128));
        assert_eq!(rows.len(), MAX_OUTPUT / rows[0].len());
        assert!(rows.iter().all(|row| row.len() == rows[0].len()));
        assert_eq!(code, 2);
        assert_eq!(
            err,
            "Stillwatch: incomplete registrations from machine/64: output limit reached.\n"
        );
    }

    /// Output that fails once `room` bytes are used, and on every flush.
    struct Broken {
        room: usize,
    }

    impl Write for Broken {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.len() > self.room {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.room -= buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn an_output_failure_stops_the_scan_and_exits_1() {
        for (room, enumerations) in [(0, 0), (HEADER.len(), 1), (usize::MAX, 4)] {
            let mut denied = hive(vec![child("C", &[])]);
            denied.root = ERROR_ACCESS_DENIED;
            let fake = fake([
                hive(vec![child("A", &[])]),
                hive(vec![child("B", &[])]),
                denied,
            ]);
            let mut err = Vec::new();
            let mut out = Broken { room };
            assert_eq!(run_with(&fake, Format::Standard, &mut out, &mut err), 1);
            // The output failure takes precedence over the source gap.
            assert_eq!(err, WRITE_FAILED.as_bytes());
            assert_eq!(fake.live.get(), 0);
            // The first failed write ends the scan.
            assert_eq!(fake.enumerations.get(), enumerations, "{room}");
        }
    }

    /// Output that checks no child key is open while a row is written.
    struct Checked<'a>(&'a Fake, Vec<u8>);

    impl Write for Checked<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            assert!(self.0.live.get() <= 1);
            self.1.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn child_keys_are_closed_before_rows_are_written() {
        let fake = fake([
            hive(vec![child("A", &[]), child("B", &[])]),
            empty(),
            hive(vec![child("C", &[])]),
        ]);
        let mut out = Checked(&fake, Vec::new());
        let code = run_with(&fake, Format::Standard, &mut out, &mut io::sink());
        assert_eq!(code, 0);
        assert_eq!(out.1.split(|&b| b == b'\n').count(), 5);
    }

    #[test]
    fn text_values_are_bounded_and_never_repaired() {
        let value = |kind, data: &[u8], limit| {
            let mut buffer = vec![0; (limit + 1) * 2];
            buffer[..data.len()].copy_from_slice(data);
            text_value(ERROR_SUCCESS, kind, data.len(), &buffer, limit)
        };
        let ok = |text: &str| Ok(text.to_owned());
        let abc = bytes(&units("abc"));
        assert_eq!(value(REG_SZ, &abc, 3), ok("abc"));
        assert_eq!(value(REG_SZ, &bytes(&units("abc\0")), 3), ok("abc"));
        assert_eq!(value(REG_EXPAND_SZ, &bytes(&units("%X%\0")), 3), ok("%X%"));
        // Zero bytes and a lone NUL are empty, if the type is a string.
        assert_eq!(value(REG_SZ, &[], 3), ok(""));
        assert_eq!(value(REG_SZ, &[0, 0], 3), ok(""));
        assert_eq!(value(REG_BINARY, &[], 3), Err(Problem::Bad));
        assert_eq!(value(REG_MULTI_SZ, &abc, 3), Err(Problem::Bad));
        assert_eq!(value(REG_DWORD, &[1, 0, 0, 0], 3), Err(Problem::Bad));
        // One unit over the limit without a terminator.
        assert_eq!(value(REG_SZ, &bytes(&units("abcd")), 3), Err(Problem::Bad));
        let bad: [&[u8]; 5] = [
            &abc[..5],
            &bytes(&units("a\0b")),
            &bytes(&units("ab\0\0")),
            &bytes(&[0x61, 0xd800]),
            &bytes(&[0xdc00]),
        ];
        for bad in bad {
            assert_eq!(value(REG_SZ, bad, 3), Err(Problem::Bad), "{bad:?}");
        }
        // A byte count beyond the buffer is never read.
        let buffer = [0x61; 8];
        assert_eq!(
            text_value(ERROR_SUCCESS, REG_SZ, 10, &buffer, 3),
            Err(Problem::Bad)
        );
        for (status, expected) in [
            (ERROR_FILE_NOT_FOUND, ok("")),
            (ERROR_KEY_DELETED, Err(Problem::Deleted)),
            (ERROR_MORE_DATA, Err(Problem::Bad)),
            (ERROR_ACCESS_DENIED, Err(Problem::Bad)),
            (ERROR_INVALID_DATA, Err(Problem::Bad)),
        ] {
            assert_eq!(text_value(status, REG_SZ, 2, &buffer, 3), expected);
        }
    }

    #[test]
    fn text_limits_match_the_plan_at_the_boundary() {
        let limits: Vec<usize> = TEXT_FIELDS.iter().map(|f| f.limit).collect();
        assert_eq!(limits, [512, 512, 128, 2048]);
        assert_eq!(DATA_BYTES, (2048 + 1) * 2);
        for limit in limits {
            let mut buffer = vec![0; (limit + 1) * 2];
            let full = bytes(&vec![0x7a; limit]);
            buffer[..full.len()].copy_from_slice(&full);
            assert_eq!(
                text_value(ERROR_SUCCESS, REG_SZ, full.len(), &buffer, limit).map(|t| t.len()),
                Ok(limit)
            );
            // The terminated form fills the extra unit exactly.
            assert_eq!(
                text_value(ERROR_SUCCESS, REG_SZ, buffer.len(), &buffer, limit).map(|t| t.len()),
                Ok(limit)
            );
            buffer.fill(0x7a);
            assert_eq!(
                text_value(ERROR_SUCCESS, REG_SZ, buffer.len(), &buffer, limit),
                Err(Problem::Bad)
            );
        }
    }

    #[test]
    fn system_component_is_a_four_byte_dword() {
        let value = |kind, data: &[u8]| {
            let mut buffer = [0; 4];
            buffer[..data.len()].copy_from_slice(data);
            component_value(ERROR_SUCCESS, kind, data.len(), &buffer)
        };
        assert_eq!(value(REG_DWORD, &[1, 0, 0, 0]), Ok("1".into()));
        assert_eq!(value(REG_DWORD, &[0; 4]), Ok("0".into()));
        assert_eq!(value(REG_DWORD, &[0xff; 4]), Ok("4294967295".into()));
        assert_eq!(value(REG_SZ, &[]), Ok(String::new()));
        assert_eq!(value(REG_SZ, &[0, 0]), Ok(String::new()));
        for (kind, data) in [
            (REG_DWORD, &[1, 0, 0][..]),
            (REG_DWORD, &[]),
            (REG_DWORD_BIG_ENDIAN, &[0, 0, 0, 1]),
            (REG_QWORD, &[1, 0, 0, 0]),
            (REG_SZ, &[0x31, 0]),
            (REG_SZ, &[0x31, 0, 0, 0]),
            (REG_SZ, &[0]),
            (REG_BINARY, &[]),
        ] {
            assert_eq!(value(kind, data), Err(Problem::Bad), "{kind:?} {data:?}");
        }
        assert_eq!(
            component_value(ERROR_FILE_NOT_FOUND, REG_NONE, 0, &[0; 4]),
            Ok(String::new())
        );
        assert_eq!(
            component_value(ERROR_MORE_DATA, REG_QWORD, 8, &[0; 4]),
            Err(Problem::Bad)
        );
        assert_eq!(
            component_value(ERROR_KEY_DELETED, REG_NONE, 0, &[0; 4]),
            Err(Problem::Deleted)
        );
    }

    #[test]
    fn cells_are_escaped_to_printable_ascii() {
        for (text, cell) in [
            ("Plain App 1.0", "Plain App 1.0"),
            ("%ProgramFiles%\\A", "%ProgramFiles%\\\\A"),
            ("C:/a \"b\" 'c'", "C:/a \\\"b\\\" \\'c\\'"),
            ("a\tb\nc\rd", "a\\tb\\nc\\rd"),
            ("caf\u{e9}", "caf\\u{e9}"),
            ("a\u{202e}b\u{2066}", "a\\u{202e}b\\u{2066}"),
            ("\u{1f600}\u{7f}\u{1b}", "\\u{1f600}\\u{7f}\\u{1b}"),
            ("", ""),
            // A leading formula operator, after any spaces, is escaped.
            ("=1+2", "\\u{3d}1+2"),
            ("+1", "\\u{2b}1"),
            ("-1", "\\u{2d}1"),
            ("@SUM(A1)", "\\u{40}SUM(A1)"),
            ("  =x", "  \\u{3d}x"),
            ("   ", "   "),
            ("a=b-c", "a=b-c"),
            ("\t=x", "\\t=x"),
        ] {
            let escaped = escape(text);
            assert_eq!(escaped, cell, "{text:?}");
            assert!(escaped.bytes().all(|b| (0x20..0x7f).contains(&b)));
        }
        // The spaces are kept: undoing the operator escape restores the text.
        assert_eq!(escape("  =x").replacen("\\u{3d}", "=", 1), "  =x");
    }

    /// Reads the real registry without writing to it. Never prints or
    /// compares registry contents, which are private to the machine.
    #[test]
    fn the_real_scan_is_well_formed() {
        let mut out = Vec::new();
        let reports = scan(&System, Format::Standard, &mut out).unwrap();
        // Each fixed root was opened or attempted.
        assert_eq!(reports.len(), SOURCES.len());
        // Fails without printing the bytes, which may hold registry contents.
        let Ok(text) = String::from_utf8(out) else {
            panic!("the output is not UTF-8");
        };
        let mut lines = text.split_terminator('\n');
        assert!(lines.next() == Some(HEADER.trim_end()));
        let mut rows = [0; 3];
        for line in lines {
            let cells: Vec<&str> = line.split('\t').collect();
            assert!(cells.len() == 8);
            let source = SOURCES
                .iter()
                .position(|s| s.scope == cells[0] && s.view == cells[1]);
            assert!(source.is_some());
            rows[source.unwrap()] += 1;
            assert!(!cells[2].is_empty());
            assert!(
                line.bytes()
                    .all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
            );
            assert!(cells[7].is_empty() || cells[7].parse::<u32>().is_ok());
        }
        for (report, rows) in reports.iter().zip(rows) {
            assert!(report.rows == rows);
            assert!(report.root != Root::Missing || rows == 0);
        }
        let mut err = Vec::new();
        let code = summarize(&reports, &mut err);
        let gaps = SOURCES
            .iter()
            .zip(&reports)
            .filter(|(source, report)| diagnostic(source, report).is_some())
            .count();
        let err = String::from_utf8(err).unwrap();
        assert!(err.lines().count() == gaps);
        assert!(err.is_ascii());
        assert!(code == if gaps == 0 { 0 } else { 2 });
    }
}

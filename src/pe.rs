//! Safe, bounded reading of a PE image's architecture and embedded version
//! resource from an open file.
//!
//! Only the bytes needed are read, at checked offsets within the length
//! recorded for the file and within fixed budgets per check. Nothing is
//! loaded or executed, no other file or language resource is consulted, and
//! all embedded data is treated as untrusted.

use std::{
    fmt,
    io::{self, Read, Seek, SeekFrom},
    ops::Range,
};

/// A header screen kept test-only until a consumer is approved.
#[cfg(test)]
pub(crate) mod classifier;

/// The generated control the test-only listed-file reader inspects, one with
/// chosen texts, and the numbers that the build script embeds.
#[cfg(test)]
pub(crate) use tests::{fixture_with, listed_fixture, package_numbers};

/// Largest accepted offset of the PE header. It permits a seek, not a read.
const MAX_PE_OFFSET: u32 = 1 << 20;
/// Most file bytes read in one check.
const MAX_BYTES: u64 = 256 << 10;
/// Most contiguous regions read in one check, each after one seek.
const MAX_REGIONS: u32 = 32;
/// Most read calls in one check, including short and interrupted reads.
const MAX_CALLS: u32 = 64;
const MAX_SECTIONS: usize = 96;
/// Most resource directory entries read in one check, over all levels.
const MAX_ENTRIES: usize = 4096;
/// Most version resource nodes parsed in one check.
const MAX_NODES: u32 = 512;
/// Most declared translations tried, before the common fallbacks.
const MAX_TRANSLATIONS: usize = 8;
/// Most characters displayed of each resource text value.
const MAX_TEXT: usize = 256;
/// Ends a displayed version that was shortened, within `MAX_TEXT`.
const ELLIPSIS: &str = "...";

const SECTION_SIZE: usize = 40;
const RT_VERSION: u32 = 16;
const VS_VERSION_INFO: u32 = 1;
const LANG_NEUTRAL: u32 = 0;
const LANG_EN_US: u32 = 1033;
/// Marks a resource entry that leads to another directory table, and a named entry.
const HIGH_BIT: u32 = 1 << 31;
const FIXED_SIZE: usize = 52;
const FIXED_SIGNATURE: u32 = 0xfeef_04bd;
/// The four text fields, in the order `parse` returns them.
const FIELDS: [&str; 4] = [
    "ProductName",
    "CompanyName",
    "ProductVersion",
    "FileVersion",
];
/// Common string tables for files with a missing or wrong translation list.
const FALLBACK_TABLES: [&str; 4] = ["040904b0", "040904e4", "04090000", "000004b0"];

/// Why the required part of an image, or the file under it, could not be read.
#[derive(Debug)]
pub enum Fault {
    /// The DOS or PE header, up to the machine field, is missing or not accepted.
    Header,
    Seek(io::Error),
    /// A read failed, or the read budget ran out before the machine field.
    Read(io::Error),
    /// The file ended before the length recorded for it.
    Ended,
}

/// The version numbers of a fixed file info, each in dotted order. All zero is
/// a value like any other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedVersions {
    pub file: [u16; 4],
    pub product: [u16; 4],
}

/// Embedded version details for display, cleaned and bounded; `None` where
/// absent or blank.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Version {
    pub product: Option<String>,
    pub company: Option<String>,
    pub product_version: Option<String>,
    pub file_version: Option<String>,
    /// Kept apart from the version texts, which can differ from it. Neither is
    /// filled in from the other.
    pub fixed: Option<FixedVersions>,
}

/// The two version texts as the version block stores them, in every string
/// table consulted. All of it is untrusted, and none of it is displayed.
///
/// It covers only the one language and the tables that the display texts are
/// looked up in, so it does not show everything that a file claims.
#[derive(Debug, PartialEq, Eq)]
pub struct VersionEvidence {
    /// The resource language of the version block.
    pub language: u32,
    /// The version resource has other languages, which were not read.
    pub other_languages: bool,
    /// More translations are declared than are tried.
    pub more_translations: bool,
    /// The block has string tables under keys that are not tried.
    pub other_tables: bool,
    /// The tables consulted, each once, in lookup order.
    pub tables: Vec<TableEvidence>,
    /// Which of `tables` each display text came from, if there is one.
    pub product_version_from: Option<usize>,
    pub file_version_from: Option<usize>,
}

/// The version texts of one string table.
#[derive(Debug, PartialEq, Eq)]
pub struct TableEvidence {
    /// The language and code page tried, as eight hex digits.
    pub key: String,
    pub product_version: Reading,
    pub file_version: Reading,
}

/// What a string table holds for one field.
#[derive(Debug, PartialEq, Eq)]
pub enum Reading {
    Absent,
    /// The field appears more than once, so none of its values is kept.
    Duplicate,
    /// The value is typed binary, so it is not kept.
    Binary,
    Text(RawText),
}

/// A text value as stored. It is only as exact as its marks say.
#[derive(PartialEq, Eq)]
pub struct RawText {
    /// The UTF-16 units without the terminator and zeros that only pad it, or
    /// every unit of the value if it is `trailing`.
    pub units: Vec<u16>,
    pub shown: Shown,
    /// The units hold an unpaired surrogate.
    pub malformed: bool,
    /// There is more than zeros after the first NUL of the value.
    pub trailing: bool,
    /// The node has nonzero bytes after its value, which are not kept.
    pub excess: bool,
    /// The declared length is more than the node holds, such as one counted in
    /// bytes.
    pub clamped: bool,
}

/// Leaves out the units, which are untrusted and can be private.
impl fmt::Debug for RawText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawText")
            .field("units", &self.units.len())
            .field("shown", &self.shown)
            .field("malformed", &self.malformed)
            .field("trailing", &self.trailing)
            .field("excess", &self.excess)
            .field("clamped", &self.clamped)
            .finish()
    }
}

/// How a stored text compares with the text displayed when it is selected.
#[derive(Debug, PartialEq, Eq)]
pub enum Shown {
    /// Nothing is stored, so the lookup goes on.
    Empty,
    /// Nothing can be displayed of what is stored, so the lookup goes on.
    Blank,
    /// All units are displayed as they are.
    Verbatim,
    /// The displayed text was cleaned or cut at a NUL, but not shortened.
    Altered,
    /// The displayed text was too long and shortened, and maybe also altered.
    Shortened,
    /// The value has no terminator. A lookup that reaches it is incomplete.
    Unterminated,
}

/// What was read of an image.
#[derive(Debug, PartialEq, Eq)]
pub struct Image {
    /// The COFF machine field.
    pub machine: u16,
    /// `None` when the version data could not be read completely, because it
    /// is malformed, ambiguous, unsupported or over budget. An image without
    /// a version resource has an empty `Version`.
    pub version: Option<Version>,
    /// Where the version texts came from. `None` without a complete `version`
    /// or without a version resource.
    pub evidence: Option<VersionEvidence>,
}

/// Why reading stopped before the end.
enum Stop {
    /// Optional data is malformed, unsupported or over budget.
    Incomplete,
    Fault(Fault),
}

impl From<Fault> for Stop {
    fn from(fault: Fault) -> Self {
        Self::Fault(fault)
    }
}

type Step<T> = Result<T, Stop>;

fn incomplete<T>() -> Step<T> {
    Err(Stop::Incomplete)
}

fn need<T>(value: Option<T>) -> Step<T> {
    value.ok_or(Stop::Incomplete)
}

pub(crate) fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    let field = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(field.try_into().ok()?))
}

pub(crate) fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    let field = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(field.try_into().ok()?))
}

/// Rounds up to a multiple of four, as version resource nodes are aligned.
fn align(at: usize) -> usize {
    at.saturating_add(3) & !3
}

/// A file of recorded length, read in bounded regions.
struct Source<R> {
    reader: R,
    len: u64,
    bytes: u64,
    regions: u32,
    calls: u32,
}

impl<R: Read + Seek> Source<R> {
    /// Fills `buf` from `offset`. Ranges past the recorded length and spent
    /// budgets are incomplete; failed seeks and reads, and an end of file
    /// before the recorded length, are faults.
    fn fetch(&mut self, offset: u64, buf: &mut [u8]) -> Step<()> {
        self.fill(offset, buf, buf.len()).map(drop)
    }

    /// Like `fetch`, but when the read call budget runs out after at least
    /// `least` bytes, returns how many were filled.
    fn fill(&mut self, offset: u64, buf: &mut [u8], least: usize) -> Step<usize> {
        let count = need(u64::try_from(buf.len()).ok())?;
        if count == 0 {
            return Ok(0);
        }
        if offset.checked_add(count).is_none_or(|end| end > self.len) {
            return incomplete();
        }
        let bytes = need(self.bytes.checked_add(count))?;
        if self.regions >= MAX_REGIONS || bytes > MAX_BYTES {
            return incomplete();
        }
        self.regions += 1;
        self.bytes = bytes;
        self.reader
            .seek(SeekFrom::Start(offset))
            .map_err(Fault::Seek)?;
        let mut filled = 0;
        while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            if self.calls >= MAX_CALLS {
                break;
            }
            self.calls += 1;
            match self.reader.read(rest) {
                Ok(0) => return Err(Fault::Ended.into()),
                Ok(read) => filled = filled.saturating_add(read),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(Fault::Read(error).into()),
            }
        }
        if filled < least {
            return incomplete();
        }
        Ok(filled)
    }
}

/// Reads the machine field and, when possible, the embedded version of the
/// image in `reader`, whose recorded length is `len`.
///
/// The DOS header, its PE header offset, the PE signature and the machine
/// field are required. Everything after them is optional: a malformed,
/// unsupported or over-budget part leaves the version incomplete. Failed
/// reads and seeks, and an end of file before `len`, fail the whole read.
pub fn read(reader: impl Read + Seek, len: u64) -> Result<Image, Fault> {
    let mut source = Source {
        reader,
        len,
        bytes: 0,
        regions: 0,
        calls: 0,
    };
    // Ranges are checked first, so only the read budget is left to stop here.
    let required = |stop: Stop| match stop {
        Stop::Incomplete => Fault::Read(io::Error::other("too many short or interrupted reads")),
        Stop::Fault(fault) => fault,
    };
    let mut dos = [0u8; 64];
    if len < 64 {
        return Err(Fault::Header);
    }
    source.fetch(0, &mut dos).map_err(required)?;
    if !dos.starts_with(b"MZ") {
        return Err(Fault::Header);
    }
    let offset = le32(&dos, 0x3c).ok_or(Fault::Header)?;
    // The PE header must follow the DOS header and real images keep it near the start.
    if !(64..=MAX_PE_OFFSET).contains(&offset) {
        return Err(Fault::Header);
    }
    let offset = u64::from(offset);
    // The signature and machine are required; the rest of the COFF header is not.
    let mut coff = [0u8; 24];
    let available = len.saturating_sub(offset).min(24);
    if available < 6 {
        return Err(Fault::Header);
    }
    let head = coff
        .get_mut(..usize::try_from(available).map_err(|_| Fault::Header)?)
        .ok_or(Fault::Header)?;
    // Running out of read calls after the machine field still leaves it observed.
    let filled = source.fill(offset, head, 6).map_err(required)?;
    if !coff.starts_with(b"PE\0\0") {
        return Err(Fault::Header);
    }
    let machine = le16(&coff, 4).ok_or(Fault::Header)?;
    let (version, evidence) = if filled < 24 {
        (None, None)
    } else {
        match version(&mut source, offset, &coff) {
            Ok((version, evidence)) => (Some(version), evidence),
            Err(Stop::Incomplete) => (None, None),
            Err(Stop::Fault(fault)) => return Err(fault),
        }
    };
    Ok(Image {
        machine,
        version,
        evidence,
    })
}

/// Reads the version resource of the image whose PE header is at `pe`. There is
/// only evidence if there is one.
fn version<R: Read + Seek>(
    source: &mut Source<R>,
    pe: u64,
    coff: &[u8; 24],
) -> Step<(Version, Option<VersionEvidence>)> {
    let sections = usize::from(need(le16(coff, 6))?);
    if !(1..=MAX_SECTIONS).contains(&sections) {
        return incomplete();
    }
    let optional_size = need(le16(coff, 20))?;
    // Only the start of the optional header, up to 16 data directories, is read.
    let mut buffer = [0u8; 240];
    let optional = need(buffer.get_mut(..usize::from(optional_size).min(240)))?;
    source.fetch(pe + 24, optional)?;
    let optional = &*optional;
    // Offset of the data directories in a PE32 or PE32+ optional header.
    let directories = match need(le16(optional, 0))? {
        0x10b => 96,
        0x20b => 112,
        _ => return incomplete(),
    };
    if usize::from(optional_size) < directories {
        return incomplete();
    }
    let count = u64::from(need(le32(optional, directories - 4))?);
    if directories as u64 + count * 8 > u64::from(optional_size) {
        return incomplete();
    }
    // The resource directory is the third data directory.
    if count < 3 {
        return Ok(Default::default());
    }
    let start = u64::from(need(le32(optional, directories + 16))?);
    let size = u64::from(need(le32(optional, directories + 20))?);
    match (start, size) {
        (0, 0) => return Ok(Default::default()),
        (0, _) | (_, 0) => return incomplete(),
        // Relative virtual addresses are 32-bit.
        _ if start + size > 1 << 32 => return incomplete(),
        _ => {}
    }
    let mut table = vec![0u8; sections * SECTION_SIZE];
    source.fetch(pe + 24 + u64::from(optional_size), &mut table)?;
    let mut resources = Resources {
        source,
        sections: &table,
        start,
        size,
        entries: 0,
    };
    match resources.version_block()? {
        Some(block) => parse(&block).map(|(version, evidence)| (version, Some(evidence))),
        None => Ok(Default::default()),
    }
}

/// Returns where `count` bytes at `rva` lie in the file, if one section holds
/// all of them in its file data and no other section's virtual range covers
/// any of them. Bytes past a section's file data would be zero-filled in
/// memory and are never read.
fn file_offset(sections: &[u8], rva: u64, count: u64) -> Option<u64> {
    let end = rva.checked_add(count)?;
    let mut found = None;
    for section in sections.as_chunks::<SECTION_SIZE>().0 {
        let field = |at| le32(section, at).map(u64::from);
        let (virtual_size, start, raw_size, pointer) =
            (field(8)?, field(12)?, field(16)?, field(20)?);
        let extent = match virtual_size {
            0 => raw_size,
            _ => virtual_size,
        };
        if start <= rva && end <= start + extent.min(raw_size) {
            if found.replace(pointer + (rva - start)).is_some() {
                return None;
            }
        } else if start < end && rva < start + extent {
            return None;
        }
    }
    found
}

/// The version block read from an image.
struct Block {
    bytes: Vec<u8>,
    language: u32,
    /// The version resource has other languages.
    other_languages: bool,
}

/// The resource directory of an image.
struct Resources<'a, R> {
    source: &'a mut Source<R>,
    sections: &'a [u8],
    start: u64,
    size: u64,
    entries: usize,
}

impl<R: Read + Seek> Resources<'_, R> {
    /// Reads bytes at an offset within the resource directory.
    fn fetch(&mut self, at: u64, buf: &mut [u8]) -> Step<()> {
        let count = need(u64::try_from(buf.len()).ok())?;
        if at.checked_add(count).is_none_or(|end| end > self.size) {
            return incomplete();
        }
        let offset = need(file_offset(self.sections, self.start + at, count))?;
        self.source.fetch(offset, buf)
    }

    /// Returns the `(id, target)` pairs of the numeric entries of the
    /// directory table at `at`. Named entries come first and are skipped.
    fn table(&mut self, at: u64) -> Step<Vec<(u32, u32)>> {
        let mut header = [0u8; 16];
        self.fetch(at, &mut header)?;
        let named = usize::from(need(le16(&header, 12))?);
        let total = named + usize::from(need(le16(&header, 14))?);
        self.entries += total;
        if self.entries > MAX_ENTRIES {
            return incomplete();
        }
        let mut raw = vec![0u8; total * 8];
        self.fetch(at + 16, &mut raw)?;
        let mut ids = Vec::new();
        for (i, entry) in raw.as_chunks::<8>().0.iter().enumerate() {
            let (id, target) = (need(le32(entry, 0))?, need(le32(entry, 4))?);
            if (id & HIGH_BIT != 0) != (i < named) {
                return incomplete();
            }
            if i >= named {
                ids.push((id, target));
            }
        }
        Ok(ids)
    }

    /// Reads the version block at type 16, ID 1, preferring the neutral
    /// language, then US English, then the lowest language ID. `None` when
    /// there is no version resource.
    fn version_block(&mut self) -> Step<Option<Block>> {
        let root = self.table(0)?;
        let Some(types) = only(&root, RT_VERSION)? else {
            return Ok(None);
        };
        let types = subdirectory(types, &[0])?;
        let names = self.table(types)?;
        let names = subdirectory(need(only(&names, VS_VERSION_INFO)?)?, &[0, types])?;
        let languages = self.table(names)?;
        let &(language, _) = need(
            languages
                .iter()
                .min_by_key(|&&(id, _)| (id != LANG_NEUTRAL, id != LANG_EN_US, id)),
        )?;
        let leaf = need(only(&languages, language)?)?;
        if leaf & HIGH_BIT != 0 {
            return incomplete();
        }
        let mut entry = [0u8; 16];
        self.fetch(u64::from(leaf), &mut entry)?;
        let data = u64::from(need(le32(&entry, 0))?);
        let size = u64::from(need(le32(&entry, 4))?);
        // The version data must lie inside the resource directory's range
        // and hold at least a root node header before its length is read.
        if size < 8 || data < self.start || data + size > self.start + self.size {
            return incomplete();
        }
        // Only the root node's declared length is read, never trailing padding.
        let mut length = [0u8; 2];
        let at = need(file_offset(self.sections, data, 2))?;
        self.source.fetch(at, &mut length)?;
        let declared = u16::from_le_bytes(length);
        if declared < 8 || u64::from(declared) > size {
            return incomplete();
        }
        let at = need(file_offset(self.sections, data, u64::from(declared)))?;
        let mut bytes = vec![0u8; usize::from(declared)];
        let (head, rest) = bytes.split_at_mut(2);
        head.copy_from_slice(&length);
        self.source.fetch(at + 2, rest)?;
        Ok(Some(Block {
            bytes,
            language,
            other_languages: languages.len() > 1,
        }))
    }
}

/// Returns the target of the only entry with `id`, `None` if there is none.
/// Several entries with the selected ID are ambiguous.
fn only(entries: &[(u32, u32)], id: u32) -> Step<Option<u32>> {
    let mut found = entries.iter().filter(|&&(entry, _)| entry == id);
    match (found.next(), found.next()) {
        (None, _) => Ok(None),
        (Some(&(_, target)), None) => Ok(Some(target)),
        _ => incomplete(),
    }
}

/// Returns the offset of the directory table an entry leads to, refusing a
/// data entry and any table already visited on the route.
fn subdirectory(target: u32, visited: &[u64]) -> Step<u64> {
    if target & HIGH_BIT == 0 {
        return incomplete();
    }
    let at = u64::from(target & !HIGH_BIT);
    if visited.contains(&at) {
        return incomplete();
    }
    Ok(at)
}

/// A node of a version block; ranges index the block.
struct Node {
    key: Range<usize>,
    value: Range<usize>,
    /// The value length the node declares, before clamping.
    declared: usize,
    /// The value is typed binary rather than text.
    binary: bool,
    /// Ends where the node ends.
    children: Range<usize>,
}

/// A version block, parsed node by node within a node budget.
struct Tree<'a> {
    block: &'a [u8],
    nodes: u32,
}

impl Tree<'_> {
    /// Parses the node at `*at`, which must end by `end`, and moves `*at` to
    /// its next sibling. `None` once no sibling is left.
    fn next(&mut self, at: &mut usize, end: usize) -> Step<Option<Node>> {
        if *at >= end {
            return Ok(None);
        }
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return incomplete();
        }
        let start = *at;
        let length = usize::from(need(le16(self.block, start))?);
        let value_length = usize::from(need(le16(self.block, start + 2))?);
        let kind = need(le16(self.block, start + 4))?;
        let stop = start + length;
        // Every node holds its header and a terminated key, so siblings progress.
        if length < 8 || stop > end {
            return incomplete();
        }
        let key = start + 6;
        let mut key_end = key;
        loop {
            if key_end + 2 > stop {
                return incomplete();
            }
            if need(le16(self.block, key_end))? == 0 {
                break;
            }
            key_end += 2;
        }
        let value = align(key_end + 2).min(stop);
        let value_end = match kind {
            // Binary values are counted in bytes and must fit the node.
            0 if value + value_length <= stop => value + value_length,
            // Text is counted in UTF-16 units. Clamping it to the whole units
            // in the node tolerates lengths counted in bytes.
            1 => value + 2 * value_length.min((stop - value) / 2),
            _ => return incomplete(),
        };
        *at = align(stop);
        Ok(Some(Node {
            key: key..key_end,
            value: value..value_end,
            declared: value_length,
            binary: kind == 0,
            children: align(value_end).min(stop)..stop,
        }))
    }

    /// Compares a node's key with ASCII `name`, ignoring ASCII case.
    fn key_is(&self, key: &Range<usize>, name: &str) -> bool {
        let units = self
            .block
            .get(key.clone())
            .unwrap_or_default()
            .as_chunks::<2>()
            .0;
        units.len() == name.len()
            && units.iter().zip(name.bytes()).all(|(&unit, byte)| {
                u8::try_from(u16::from_le_bytes(unit))
                    .is_ok_and(|unit| unit.eq_ignore_ascii_case(&byte))
            })
    }
}

/// Where a string table holds a field.
enum Field {
    Absent,
    Text(Node),
    /// The field appears more than once in its table.
    Duplicate,
}

/// A string table's key and fields.
struct Table {
    key: Range<usize>,
    /// The table declares a value of its own.
    valued: bool,
    fields: [Field; 4],
}

/// Parses a version block: root, string tables and their strings, and the
/// translation list. Only nodes on these routes are parsed; other well
/// bounded nodes are skipped.
fn parse(source: &Block) -> Step<(Version, VersionEvidence)> {
    let block = source.bytes.as_slice();
    let mut tree = Tree { block, nodes: 0 };
    let root = need(tree.next(&mut 0, block.len())?)?;
    if !tree.key_is(&root.key, "VS_VERSION_INFO") {
        return incomplete();
    }
    let fixed = match need(block.get(root.value))? {
        // Only a declared empty value is absent, not a length the node lacks.
        [] if root.declared == 0 => None,
        info if root.binary
            && info.len() == FIXED_SIZE
            && le32(info, 0) == Some(FIXED_SIGNATURE) =>
        {
            Some(FixedVersions {
                file: need(components(info, 8))?,
                product: need(components(info, 16))?,
            })
        }
        _ => return incomplete(),
    };
    let mut tables: Option<Vec<Table>> = None;
    let mut variables = false;
    let mut translations: Option<&[u8]> = None;
    let mut at = root.children.start;
    while let Some(group) = tree.next(&mut at, root.children.end)? {
        // A group's value would hide its children, so groups have none.
        if tree.key_is(&group.key, "StringFileInfo") {
            if tables.is_some() || group.declared != 0 {
                return incomplete();
            }
            let mut found = Vec::new();
            let mut at = group.children.start;
            while let Some(table) = tree.next(&mut at, group.children.end)? {
                let mut fields = [const { Field::Absent }; 4];
                let mut at = table.children.start;
                while let Some(entry) = tree.next(&mut at, table.children.end)? {
                    if let Some(i) = FIELDS.iter().position(|name| tree.key_is(&entry.key, name)) {
                        fields[i] = match &fields[i] {
                            Field::Absent => Field::Text(entry),
                            _ => Field::Duplicate,
                        };
                    }
                }
                found.push(Table {
                    key: table.key,
                    valued: table.declared != 0,
                    fields,
                });
            }
            tables = Some(found);
        } else if tree.key_is(&group.key, "VarFileInfo") {
            if variables || group.declared != 0 {
                return incomplete();
            }
            variables = true;
            let mut at = group.children.start;
            while let Some(variable) = tree.next(&mut at, group.children.end)? {
                if tree.key_is(&variable.key, "Translation") {
                    let value = need(block.get(variable.value))?;
                    if translations.is_some()
                        || !value.len().is_multiple_of(4)
                        || (variable.declared != 0 && !variable.binary)
                    {
                        return incomplete();
                    }
                    translations = Some(value);
                }
            }
        }
    }
    let translations = translations.unwrap_or_default().as_chunks::<4>().0;
    let declared = translations
        .iter()
        .take(MAX_TRANSLATIONS)
        .map(|&[l0, l1, p0, p1]| {
            let language = u16::from_le_bytes([l0, l1]);
            let page = u16::from_le_bytes([p0, p1]);
            format!("{language:04x}{page:04x}")
        });
    // Each key once, so that no table is consulted or kept twice.
    let mut keys: Vec<String> = Vec::new();
    for key in declared.chain(FALLBACK_TABLES.map(Into::into)) {
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    // Each selected table must be unique and hold no value of its own.
    let tables = tables.unwrap_or_default();
    let mut chosen = Vec::new();
    for key in keys {
        let mut matching = tables.iter().filter(|table| tree.key_is(&table.key, &key));
        if let Some(table) = matching.next() {
            if table.valued || matching.next().is_some() {
                return incomplete();
            }
            chosen.push((key, table));
        }
    }
    let [product, company] = [
        lookup(block, &chosen, 0, clean)?,
        lookup(block, &chosen, 1, clean)?,
    ]
    .map(|found| found.map(|(_, text)| text));
    let version_text = |text: &str| clean_version(text).map(|(text, _)| text);
    let (product_version_from, product_version) = lookup(block, &chosen, 2, version_text)?.unzip();
    let (file_version_from, file_version) = lookup(block, &chosen, 3, version_text)?.unzip();
    let evidence = VersionEvidence {
        language: source.language,
        other_languages: source.other_languages,
        more_translations: translations.len() > MAX_TRANSLATIONS,
        // Each chosen table is a different one.
        other_tables: tables.len() > chosen.len(),
        tables: chosen
            .into_iter()
            .map(|(key, table)| TableEvidence {
                key,
                product_version: Reading::of(block, &table.fields[2]),
                file_version: Reading::of(block, &table.fields[3]),
            })
            .collect(),
        product_version_from,
        file_version_from,
    };
    let version = Version {
        product,
        company,
        product_version,
        file_version,
        fixed,
    };
    Ok((version, evidence))
}

/// Returns a field's text, as `clean` displays it, from the first chosen table
/// that has a nonblank value, and which table that is. A duplicate, binary or
/// unterminated value it reaches is incomplete.
fn lookup(
    block: &[u8],
    tables: &[(String, &Table)],
    field: usize,
    clean: fn(&str) -> Option<String>,
) -> Step<Option<(usize, String)>> {
    for (at, (_, table)) in tables.iter().enumerate() {
        let node = match &table.fields[field] {
            Field::Absent => continue,
            Field::Duplicate => return incomplete(),
            Field::Text(node) => node,
        };
        // A declared empty value is blank. A positive length with no text
        // in the node is unterminated, below.
        if node.declared == 0 {
            continue;
        }
        if node.binary {
            return incomplete();
        }
        let (units, end) = text(block, node);
        if let Some(text) = clean(&String::from_utf16_lossy(&units[..need(end)?])) {
            return Ok(Some((at, text)));
        }
    }
    Ok(None)
}

/// Returns the units of a text value and where its text ends in them, `None`
/// if it is unterminated.
fn text(block: &[u8], node: &Node) -> (Vec<u16>, Option<usize>) {
    let units: Vec<u16> = block
        .get(node.value.clone())
        .unwrap_or_default()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&unit| u16::from_le_bytes(unit))
        .collect();
    let end = units.iter().position(|&unit| unit == 0).or_else(|| {
        // A length that leaves out the terminator is accepted when the one
        // unit right after the value, still inside the node, is NUL.
        let terminated =
            node.value.end + 2 <= node.children.end && le16(block, node.value.end) == Some(0);
        terminated.then_some(units.len())
    });
    (units, end)
}

impl Reading {
    /// Keeps what a table holds for a field. Nothing here is incomplete, as
    /// the lookup may not have reached it.
    fn of(block: &[u8], field: &Field) -> Self {
        let node = match field {
            Field::Absent => return Self::Absent,
            Field::Duplicate => return Self::Duplicate,
            Field::Text(node) if node.binary && node.declared != 0 => return Self::Binary,
            Field::Text(node) => node,
        };
        let (mut units, end) = text(block, node);
        // A declared empty value needs no terminator.
        let end = end.or((node.declared == 0).then_some(0));
        let clamped = node.declared > units.len();
        let trailing = end.is_some_and(|end| units[end..].iter().any(|&unit| unit != 0));
        // From the value's own end, as its children start only once aligned.
        let excess = block
            .get(node.value.end..node.children.end)
            .is_some_and(|rest| rest.iter().any(|&byte| byte != 0));
        let shown = match end {
            None => Shown::Unterminated,
            Some(end) => {
                let text = clean_version(&String::from_utf16_lossy(&units[..end]));
                if !trailing {
                    units.truncate(end);
                }
                match text {
                    None if units.is_empty() && !excess => Shown::Empty,
                    None => Shown::Blank,
                    Some((_, true)) => Shown::Shortened,
                    Some((text, _)) if text.encode_utf16().eq(units.iter().copied()) => {
                        Shown::Verbatim
                    }
                    Some(_) => Shown::Altered,
                }
            }
        };
        Self::Text(RawText {
            malformed: char::decode_utf16(units.iter().copied()).any(|unit| unit.is_err()),
            units,
            shown,
            trailing,
            excess,
            clamped,
        })
    }
}

/// Reads a version number stored as its more significant DWORD, then the other,
/// each with the earlier component in its high word.
fn components(info: &[u8], at: usize) -> Option<[u16; 4]> {
    let (high, low) = (le32(info, at)?, le32(info, at.checked_add(4)?)?);
    Some([
        (high >> 16) as u16,
        high as u16,
        (low >> 16) as u16,
        low as u16,
    ])
}

/// Replaces the control characters of untrusted resource text.
fn printable(text: &str) -> impl Iterator<Item = char> {
    text.chars().map(|c| if c.is_control() { ' ' } else { c })
}

/// Trims, removes control characters and bounds untrusted resource text.
fn clean(text: &str) -> Option<String> {
    let text = text.split('\0').next().unwrap_or_default();
    let cleaned: String = printable(text).take(MAX_TEXT).collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Like `clean`, for a version up to its first NUL, but only bounds what is
/// left after trimming, and marks a version that was shortened. Also returns
/// whether it was, as a version can end like a shortened one.
fn clean_version(text: &str) -> Option<(String, bool)> {
    let cleaned: String = printable(text).collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().nth(MAX_TEXT).is_none() {
        return (!trimmed.is_empty()).then(|| (trimmed.to_owned(), false));
    }
    let kept = trimmed.chars().take(MAX_TEXT - ELLIPSIS.len());
    Some((kept.chain(ELLIPSIS.chars()).collect(), true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Virtual address and file offset of the only section.
    const SECTION_RVA: u32 = 0x1000;
    const RAW: usize = 0x200;
    const PE_AT: usize = 0x80;

    fn put16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// A minimal structurally valid PE32 (or PE32+ when `wide`) image with
    /// one section that holds `rsrc` as its resource directory.
    fn image(machine: u16, wide: bool, rsrc: Option<&[u8]>) -> Vec<u8> {
        let directories = if wide { 112 } else { 96 };
        let optional_size = directories + 16 * 8;
        let mut b = vec![0u8; RAW];
        b[..2].copy_from_slice(b"MZ");
        put32(&mut b, 0x3c, PE_AT as u32);
        b[PE_AT..PE_AT + 4].copy_from_slice(b"PE\0\0");
        put16(&mut b, PE_AT + 4, machine);
        put16(&mut b, PE_AT + 6, 1);
        put16(&mut b, PE_AT + 20, optional_size as u16);
        let optional = PE_AT + 24;
        put16(&mut b, optional, if wide { 0x20b } else { 0x10b });
        put32(&mut b, optional + directories - 4, 16);
        let section = optional + optional_size;
        b[section..section + 5].copy_from_slice(b".rsrc");
        if let Some(rsrc) = rsrc {
            let size = rsrc.len() as u32;
            put32(&mut b, optional + directories + 16, SECTION_RVA);
            put32(&mut b, optional + directories + 20, size);
            put32(&mut b, section + 8, size);
            put32(&mut b, section + 12, SECTION_RVA);
            put32(&mut b, section + 16, size);
            put32(&mut b, section + 20, RAW as u32);
            b.extend_from_slice(rsrc);
        }
        b
    }

    fn x64(rsrc: &[u8]) -> Vec<u8> {
        image(0x8664, true, Some(rsrc))
    }

    /// A resource directory tree: an entry leads to a table or to data.
    enum Res {
        Dir(Vec<(u32, Res)>),
        Data(Vec<u8>),
    }

    /// Lays out a resource directory, each table followed by its children.
    fn rsrc(entries: &[(u32, Res)]) -> Vec<u8> {
        fn put(out: &mut Vec<u8>, entries: &[(u32, Res)]) {
            let named = entries.iter().filter(|(id, _)| id & HIGH_BIT != 0).count();
            out.extend([0u8; 12]);
            out.extend((named as u16).to_le_bytes());
            out.extend(((entries.len() - named) as u16).to_le_bytes());
            let slots = out.len();
            out.resize(slots + 8 * entries.len(), 0);
            for (i, (id, child)) in entries.iter().enumerate() {
                let slot = slots + 8 * i;
                let target = out.len() as u32;
                put32(out, slot, *id);
                match child {
                    Res::Dir(children) => {
                        put32(out, slot + 4, target | HIGH_BIT);
                        put(out, children);
                    }
                    Res::Data(payload) => {
                        put32(out, slot + 4, target);
                        out.extend((SECTION_RVA + target + 16).to_le_bytes());
                        out.extend((payload.len() as u32).to_le_bytes());
                        out.extend([0u8; 8]);
                        out.extend(payload);
                        pad(out);
                    }
                }
            }
        }
        let mut out = Vec::new();
        put(&mut out, entries);
        out
    }

    /// A resource directory with version blocks in the given languages.
    fn versions(languages: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let languages = languages
            .iter()
            .map(|(id, block)| (*id, Res::Data(block.clone())))
            .collect();
        rsrc(&[(RT_VERSION, Res::Dir(vec![(1, Res::Dir(languages))]))])
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn utf16z(text: &str) -> Vec<u8> {
        let mut bytes = utf16(text);
        bytes.extend([0, 0]);
        bytes
    }

    fn pad(bytes: &mut Vec<u8>) {
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
    }

    /// A version block node with an explicit type and declared value length.
    fn node(key: &str, kind: u16, value: &[u8], declared: u16, children: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0, 0];
        b.extend(declared.to_le_bytes());
        b.extend(kind.to_le_bytes());
        b.extend(utf16z(key));
        if !value.is_empty() {
            pad(&mut b);
            b.extend(value);
        }
        for child in children {
            pad(&mut b);
            b.extend(child);
        }
        let length = b.len() as u16;
        b[..2].copy_from_slice(&length.to_le_bytes());
        b
    }

    fn string(key: &str, value: &str) -> Vec<u8> {
        let value = utf16z(value);
        node(key, 1, &value, (value.len() / 2) as u16, &[])
    }

    fn group(key: &str, children: &[Vec<u8>]) -> Vec<u8> {
        node(key, 1, &[], 0, children)
    }

    fn table(key: &str, strings: &[(&str, &str)]) -> Vec<u8> {
        let strings: Vec<_> = strings.iter().map(|(k, v)| string(k, v)).collect();
        group(key, &strings)
    }

    fn strings(tables: &[Vec<u8>]) -> Vec<u8> {
        group("StringFileInfo", tables)
    }

    fn translation(pairs: &[(u16, u16)]) -> Vec<u8> {
        let value: Vec<u8> = pairs
            .iter()
            .flat_map(|(l, p)| [l.to_le_bytes(), p.to_le_bytes()].concat())
            .collect();
        group(
            "VarFileInfo",
            &[node("Translation", 0, &value, value.len() as u16, &[])],
        )
    }

    /// A fixed file info with the file, then the product version, as the two
    /// DWORDs each is stored in.
    fn fixed_of([file_high, file_low, product_high, product_low]: [u32; 4]) -> Vec<u8> {
        [FIXED_SIGNATURE, 0x10000]
            .into_iter()
            .chain([file_high, file_low, product_high, product_low])
            .chain([0; 7])
            .flat_map(u32::to_le_bytes)
            .collect()
    }

    /// A fixed file info with file version 1.2.3.4 and product version 5.6.7.8.
    fn fixed() -> Vec<u8> {
        fixed_of([0x10002, 0x30004, 0x50006, 0x70008])
    }

    /// What `fixed` holds.
    const FIXED: FixedVersions = FixedVersions {
        file: [1, 2, 3, 4],
        product: [5, 6, 7, 8],
    };

    /// The fixed versions that the build script gives the package's binary.
    pub(crate) fn package_numbers() -> FixedVersions {
        let part = |text: &str| text.parse().unwrap();
        let version = [
            part(env!("CARGO_PKG_VERSION_MAJOR")),
            part(env!("CARGO_PKG_VERSION_MINOR")),
            part(env!("CARGO_PKG_VERSION_PATCH")),
            0,
        ];
        FixedVersions {
            file: version,
            product: version,
        }
    }

    fn info(fixed: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
        node("VS_VERSION_INFO", 0, fixed, fixed.len() as u16, children)
    }

    /// A typical version block with an English table.
    fn typical() -> Vec<u8> {
        info(
            &fixed(),
            &[
                strings(&[table(
                    "040904B0",
                    &[
                        ("CompanyName", "Contoso"),
                        ("FileDescription", "Tool"),
                        ("FileVersion", "1.2.3.4 (release)"),
                        ("ProductName", "Contoso Tool"),
                        ("ProductVersion", "1.2"),
                    ],
                )]),
                translation(&[(0x0409, 0x04b0)]),
            ],
        )
    }

    /// A program-like x64 GUI image with the typical version resource.
    pub(crate) fn listed_fixture() -> Vec<u8> {
        program(typical())
    }

    /// Like `listed_fixture`, with the same fixed versions but only `texts`.
    pub(crate) fn fixture_with(texts: &[(&str, &str)]) -> Vec<u8> {
        program(info(&fixed(), &[strings(&[table("040904b0", texts)])]))
    }

    /// A program-like x64 GUI image with `block` as its version resource: its
    /// executable image flag, alignments, image and header sizes are set,
    /// and its entry point lies in the file data of its executable section.
    fn program(block: Vec<u8>) -> Vec<u8> {
        let rsrc = versions(&[(1033, block)]);
        let mut b = x64(&rsrc);
        let optional = PE_AT + 24;
        let image_size = (SECTION_RVA + rsrc.len() as u32).next_multiple_of(0x1000);
        put16(&mut b, PE_AT + 22, 0x0002);
        put32(&mut b, optional + 16, SECTION_RVA);
        put32(&mut b, optional + 32, 0x1000);
        put32(&mut b, optional + 36, 0x200);
        put32(&mut b, optional + 56, image_size);
        put32(&mut b, optional + 60, RAW as u32);
        put16(&mut b, optional + 68, 2);
        put32(&mut b, optional + 240 + 36, 0x6000_0060);
        b
    }

    fn read_bytes(bytes: &[u8]) -> Result<Image, Fault> {
        read(Cursor::new(bytes), bytes.len() as u64)
    }

    /// The version read from an image with `block` as its only version resource.
    fn version_of(block: Vec<u8>) -> Option<Version> {
        read_bytes(&x64(&versions(&[(1033, block)])))
            .unwrap()
            .version
    }

    /// A version with the given texts, blank where absent, and no fixed info.
    fn details(fields: [&str; 4]) -> Version {
        let text = |s: &str| (!s.is_empty()).then(|| s.to_owned());
        Version {
            product: text(fields[0]),
            company: text(fields[1]),
            product_version: text(fields[2]),
            file_version: text(fields[3]),
            fixed: None,
        }
    }

    #[test]
    fn reads_versioned_pe32_pe32_plus_and_arm64_images() {
        // The fixed versions are kept although both have text that differs.
        let expected = Version {
            fixed: Some(FIXED),
            ..details(["Contoso Tool", "Contoso", "1.2", "1.2.3.4 (release)"])
        };
        let rsrc = versions(&[(1033, typical())]);
        for (machine, wide) in [
            (0x14c, false),
            (0x8664, true),
            (0xaa64, true),
            (0x1234, false),
        ] {
            let found = read_bytes(&image(machine, wide, Some(&rsrc))).unwrap();
            assert_eq!(found.machine, machine);
            assert_eq!(found.version.as_ref(), Some(&expected));
        }
    }

    #[test]
    fn images_without_version_resources_are_complete_and_blank() {
        let blank = Some(Version::default());
        assert_eq!(
            read_bytes(&image(0x8664, true, None)).unwrap().version,
            blank
        );
        // Resources of other types, including named ones, are not a version.
        let icons = rsrc(&[
            (HIGH_BIT | 0x40, Res::Data(vec![1, 2])),
            (
                3,
                Res::Dir(vec![(1, Res::Dir(vec![(1033, Res::Data(vec![0; 8]))]))]),
            ),
        ]);
        assert_eq!(read_bytes(&x64(&icons)).unwrap().version, blank);
        // Fewer than three data directories hold no resource directory.
        let mut few = x64(&versions(&[(1033, typical())]));
        put32(&mut few, PE_AT + 24 + 108, 2);
        assert_eq!(read_bytes(&few).unwrap().version, blank);
        // An empty version block has no values.
        assert_eq!(version_of(info(&[], &[])), blank);
    }

    #[test]
    fn keeps_fixed_versions_apart_from_texts() {
        let expect = |fixed, texts| {
            Some(Version {
                fixed: Some(fixed),
                ..details(texts)
            })
        };
        assert_eq!(version_of(info(&fixed(), &[])), expect(FIXED, [""; 4]));
        // Components use all their bits, the high word of each DWORD first.
        let high = fixed_of([0x8001_0002, 0x0003_ffff, 0xfffe_8000, 0x7fff_0000]);
        assert_eq!(
            version_of(info(&high, &[])),
            expect(
                FixedVersions {
                    file: [32769, 2, 3, 65535],
                    product: [65534, 32768, 32767, 0],
                },
                [""; 4]
            )
        );
        // Zeros are a version, unlike a missing fixed value.
        let zero = FixedVersions {
            file: [0; 4],
            product: [0; 4],
        };
        assert_eq!(
            version_of(info(&fixed_of([0; 4]), &[])),
            expect(zero, [""; 4])
        );
        // Text equal to the numbers is still text. A blank or missing one is
        // none, whatever the other is.
        let texts = |product, file| {
            let texts = [("ProductVersion", product), ("FileVersion", file)];
            [strings(&[table("040904b0", &texts)])]
        };
        for (product, file, kept) in [
            ("5.6.7.8", "1.2.3.4", ["", "", "5.6.7.8", "1.2.3.4"]),
            ("9", " \t ", ["", "", "9", ""]),
            ("", "9", ["", "", "", "9"]),
        ] {
            let block = info(&fixed(), &texts(product, file));
            assert_eq!(version_of(block), expect(FIXED, kept));
        }
        // A fixed value with a wrong signature or size is malformed, and usable
        // texts do not make up for it.
        let mut wrong = fixed();
        wrong[0] ^= 1;
        for malformed in [&wrong[..], &fixed()[..48]] {
            assert_eq!(version_of(info(malformed, &texts("9", "9"))), None);
        }
    }

    #[test]
    fn selects_neutral_then_us_english_then_lowest_language() {
        let block = |product: &str| {
            info(
                &[],
                &[strings(&[table("040904b0", &[("ProductName", product)])])],
            )
        };
        for (languages, expected) in [
            (vec![1031, 0, 1033], "0"),
            (vec![1036, 1033, 1031], "1033"),
            (vec![1036, 1031, 2052], "1031"),
        ] {
            let languages: Vec<_> = languages
                .iter()
                .map(|&id| (id, block(&id.to_string())))
                .collect();
            let found = read_bytes(&x64(&versions(&languages))).unwrap();
            assert_eq!(found.version.unwrap().product.as_deref(), Some(expected));
        }
    }

    #[test]
    fn reads_multilingual_tables_in_translation_order() {
        let japanese = "\u{30c4}\u{30fc}\u{30eb}";
        let block = info(
            &[],
            &[
                translation(&[(0x0411, 0x04b0), (0x0407, 0x04b0)]),
                strings(&[
                    table(
                        "040904b0",
                        &[("ProductName", "Tool"), ("CompanyName", "Contoso")],
                    ),
                    table(
                        "040704B0",
                        &[("ProductName", "Werkzeug"), ("FileVersion", "2")],
                    ),
                    table(
                        "041104b0",
                        &[("productname", japanese), ("CompanyName", "")],
                    ),
                ]),
            ],
        );
        // Japanese first, then German, then the English fallback, per field.
        assert_eq!(
            version_of(block),
            Some(details([japanese, "Contoso", "", "2"]))
        );
        // Only the first eight translations are tried before the fallbacks.
        let mut pairs = vec![(0x0401, 0x04b0); 8];
        pairs.push((0x0407, 0x04b0));
        let block = info(
            &[],
            &[
                translation(&pairs),
                strings(&[
                    table("040704b0", &[("ProductName", "Werkzeug")]),
                    table("000004b0", &[("ProductName", "Neutral")]),
                ]),
            ],
        );
        assert_eq!(
            version_of(block).unwrap().product.as_deref(),
            Some("Neutral")
        );
    }

    #[test]
    fn handles_text_oddities() {
        let product = |entry: Vec<u8>| {
            let block = info(&[], &[strings(&[group("040904b0", &[entry])])]);
            version_of(block).map(|v| v.product)
        };
        assert_eq!(
            product(string("ProductName", "a\tb\u{1b}c ")),
            Some(Some("a b c".into()))
        );
        assert_eq!(
            product(string("ProductName", &"v".repeat(1000))),
            Some(Some("v".repeat(MAX_TEXT)))
        );
        // An oversized length counted in bytes is clamped to the node, and
        // the text is still safely terminated within it.
        let value = utf16z("Tool");
        let bytes = node("ProductName", 1, &value, value.len() as u16, &[]);
        assert_eq!(product(bytes), Some(Some("Tool".into())));
        // Text stops at the first NUL.
        assert_eq!(
            product(string("ProductName", "One\0Two")),
            Some(Some("One".into()))
        );
        // An empty value is blank; an unterminated one is incomplete, as is
        // a positive length with no text in the node.
        assert_eq!(product(node("ProductName", 1, &[], 0, &[])), Some(None));
        assert_eq!(
            product(node("ProductName", 1, &utf16("Tool"), 4, &[])),
            None
        );
        assert_eq!(product(node("ProductName", 1, &[], 4, &[])), None);
        // A length that leaves out a terminator still in the node is
        // accepted, but only the one unit right after the value is checked.
        let value = utf16z("Tool");
        assert_eq!(
            product(node("ProductName", 1, &value, 4, &[])),
            Some(Some("Tool".into()))
        );
        assert_eq!(product(node("ProductName", 1, &value, 2, &[])), None);
        // Alignment padding after the node, before a sibling, is not its terminator.
        let unterminated = |entry: Vec<u8>| {
            let siblings = [entry, string("CompanyName", "Contoso")];
            let block = info(&[], &[strings(&[group("040904b0", &siblings)])]);
            version_of(block)
        };
        let padded = node("ProductName", 1, &utf16("Tol"), 3, &[]);
        assert_eq!(padded.len() % 4, 2);
        assert_eq!(unterminated(padded), None);
        // Unpaired surrogates are replaced rather than rejected.
        let mut odd = vec![0x00, 0xd8];
        odd.extend(utf16z("x"));
        assert_eq!(
            product(node("ProductName", 1, &odd, 3, &[])),
            Some(Some("\u{fffd}x".into()))
        );
        // A near-maximal block parses.
        let text = "w".repeat(32_600);
        let long = info(
            &[],
            &[strings(&[table("040904b0", &[("ProductName", &text)])])],
        );
        assert!(long.len() > 65_000);
        assert_eq!(
            version_of(long).unwrap().product,
            Some("w".repeat(MAX_TEXT))
        );
    }

    /// The version and evidence read from an image with `block` as its only
    /// version resource.
    fn evidence_of(block: Vec<u8>) -> (Version, VersionEvidence) {
        let image = read_bytes(&x64(&versions(&[(1033, block)]))).unwrap();
        (image.version.unwrap(), image.evidence.unwrap())
    }

    /// The displayed file version and stored text of an English table that only
    /// holds `entry`, a file version.
    fn file_version_of(entry: Vec<u8>) -> (Option<String>, RawText) {
        let block = info(&[], &[strings(&[group("040904b0", &[entry])])]);
        let (version, mut evidence) = evidence_of(block);
        let table = evidence.tables.pop().unwrap();
        assert!(evidence.tables.is_empty());
        assert_eq!(table.product_version, Reading::Absent);
        let from = version.file_version.is_some().then_some(0);
        assert_eq!(evidence.file_version_from, from);
        match table.file_version {
            Reading::Text(text) => (version.file_version, text),
            other => panic!("{other:?}"),
        }
    }

    /// A stored text without any mark.
    fn raw(text: &str, shown: Shown) -> RawText {
        RawText {
            units: text.encode_utf16().collect(),
            shown,
            malformed: false,
            trailing: false,
            excess: false,
            clamped: false,
        }
    }

    #[test]
    fn versions_are_trimmed_before_they_are_shortened_and_kept_whole() {
        let v = |count| "v".repeat(count);
        let spaces = |count| " ".repeat(count);
        for (stored, displayed, shown) in [
            // Padding neither shortens nor hides the version.
            (
                spaces(249) + "1.2.3.4.5",
                "1.2.3.4.5".into(),
                Shown::Altered,
            ),
            (
                spaces(256) + "1.2.3.4.5",
                "1.2.3.4.5".into(),
                Shown::Altered,
            ),
            (v(256), v(256), Shown::Verbatim),
            (v(256) + " ", v(256), Shown::Altered),
            (spaces(9) + &v(256), v(256), Shown::Altered),
            (v(257), v(253) + "...", Shown::Shortened),
            (spaces(9) + &v(257), v(253) + "...", Shown::Shortened),
            // Displayed the same, but this is all of it.
            (v(253) + "...", v(253) + "...", Shown::Verbatim),
            // Characters outside the BMP are counted and kept as one.
            (
                "\u{1f4bb}".repeat(256),
                "\u{1f4bb}".repeat(256),
                Shown::Verbatim,
            ),
            (
                "\u{1f4bb}".repeat(257),
                "\u{1f4bb}".repeat(253) + "...",
                Shown::Shortened,
            ),
            // A near-maximal block is kept whole.
            (v(32_600), v(253) + "...", Shown::Shortened),
            // These two are displayed the same.
            ("1.2\t(b)".into(), "1.2 (b)".into(), Shown::Altered),
            ("1.2 (b)".into(), "1.2 (b)".into(), Shown::Verbatim),
        ] {
            let found = file_version_of(string("FileVersion", &stored));
            assert_eq!(found, (Some(displayed), raw(&stored, shown)));
        }
        // Names are still bounded before they are trimmed.
        let padded = spaces(249) + "Contoso";
        let hidden = spaces(256) + "Contoso";
        let names = [("ProductName", &*hidden), ("CompanyName", &*padded)];
        let (version, evidence) = evidence_of(info(&[], &[strings(&[table("040904b0", &names)])]));
        assert_eq!(version, details(["", "Contoso", "", ""]));
        assert_eq!(evidence.tables[0].file_version, Reading::Absent);
        assert_eq!(evidence.file_version_from, None);
    }

    #[test]
    fn stored_versions_are_marked_where_they_are_not_exact() {
        let file =
            |value: &[u8], declared| file_version_of(node("FileVersion", 1, value, declared, &[]));
        let some = |text: &str| Some(text.to_owned());
        let verbatim = || raw("Tool", Shown::Verbatim);
        // The terminator, zeros after it and a length that leaves it out are
        // ordinary. A length counted in bytes is only noted.
        assert_eq!(file(&utf16z("Tool"), 5), (some("Tool"), verbatim()));
        assert_eq!(file(&utf16z("Tool"), 4), (some("Tool"), verbatim()));
        assert_eq!(file(&utf16z("Tool\0"), 6), (some("Tool"), verbatim()));
        let clamped = RawText {
            clamped: true,
            ..verbatim()
        };
        assert_eq!(file(&utf16z("Tool"), 10), (some("Tool"), clamped));
        // Nothing stored, however that is declared, and nothing to display.
        for (value, declared) in [("", 1), ("", 0), ("\0", 2)] {
            let empty = raw("", Shown::Empty);
            assert_eq!(file(&utf16z(value), declared), (None, empty));
        }
        let entry = node("FileVersion", 0, &[], 0, &[]);
        assert_eq!(file_version_of(entry), (None, raw("", Shown::Empty)));
        assert_eq!(file(&utf16z(" \t "), 4), (None, raw(" \t ", Shown::Blank)));
        // Data after the first NUL is kept as stored, but not displayed.
        for (stored, displayed, shown) in [
            ("One\0Two\0", some("One"), Shown::Altered),
            ("\0Two\0", None, Shown::Blank),
        ] {
            let trailing = RawText {
                trailing: true,
                ..raw(stored, shown)
            };
            let found = file(&utf16(stored), stored.len() as u16);
            assert_eq!(found, (displayed, trailing));
        }
        // Bytes that the declared length leaves out are noted, but not kept,
        // even if only one of them, before any alignment, is not zero.
        let excess = |text, shown| RawText {
            excess: true,
            ..raw(text, shown)
        };
        let found = file(&utf16z("Tool"), 0);
        assert_eq!(found, (None, excess("", Shown::Blank)));
        let found = file(&utf16z("1\0x"), 2);
        assert_eq!(found, (some("1"), excess("1", Shown::Verbatim)));
        let mut odd = utf16z("Tool");
        odd.push(1);
        let found = file(&odd, 5);
        assert_eq!(found, (some("Tool"), excess("Tool", Shown::Verbatim)));
        // An unpaired surrogate is kept, and replaced only for display.
        let mut value = vec![0x00, 0xd8];
        value.extend(utf16z("x"));
        let malformed = RawText {
            units: vec![0xd800, u16::from(b'x')],
            malformed: true,
            ..raw("", Shown::Altered)
        };
        assert_eq!(file(&value, 3), (some("\u{fffd}x"), malformed));
    }

    #[test]
    fn evidence_keeps_each_table_consulted_and_tells_which_was_displayed() {
        let texts = |product: &str, file: &str| {
            [("ProductVersion", product), ("FileVersion", file)]
                .map(|(key, text)| string(key, text))
                .to_vec()
        };
        // The bad values come after the ones displayed.
        let mut german = texts("3", "4");
        german.push(string("fileversion", "5"));
        german[0] = node("ProductVersion", 0, &[7], 1, &[]);
        let mut neutral = texts("6", "7");
        neutral[0] = node("ProductVersion", 1, &utf16("6"), 1, &[]);
        let block = |japanese: &[Vec<u8>], pairs: &[(u16, u16)]| {
            info(
                &fixed(),
                &[
                    translation(pairs),
                    strings(&[
                        group("000004b0", &neutral),
                        group("040704B0", &german),
                        group("041104b0", japanese),
                        table("040c04b0", &[("FileVersion", "8")]),
                    ]),
                ],
            )
        };
        let pairs = [(0x0411, 0x04b0), (0x0411, 0x04b0), (0x0407, 0x04b0)];
        let (version, evidence) = evidence_of(block(&texts("1", "2"), &pairs));
        assert_eq!(version.product_version.as_deref(), Some("1"));
        assert_eq!(version.file_version.as_deref(), Some("2"));
        assert_eq!(version.fixed, Some(FIXED));
        let text = |text, shown| Reading::Text(raw(text, shown));
        let tables = vec![
            TableEvidence {
                key: "041104b0".into(),
                product_version: text("1", Shown::Verbatim),
                file_version: text("2", Shown::Verbatim),
            },
            TableEvidence {
                key: "040704b0".into(),
                product_version: Reading::Binary,
                file_version: Reading::Duplicate,
            },
            TableEvidence {
                key: "000004b0".into(),
                product_version: text("6", Shown::Unterminated),
                file_version: text("7", Shown::Verbatim),
            },
        ];
        let expected = VersionEvidence {
            language: 1033,
            other_languages: false,
            more_translations: false,
            other_tables: true,
            tables,
            product_version_from: Some(0),
            file_version_from: Some(0),
        };
        assert_eq!(evidence, expected);
        // A bad value that the lookup reaches still leaves nothing.
        for japanese in [texts("", "2"), texts("1", " ")] {
            let bytes = x64(&versions(&[(1033, block(&japanese, &pairs))]));
            let image = read_bytes(&bytes).unwrap();
            assert_eq!((image.version, image.evidence), (None, None));
        }

        // Each text can come from another table, and what was not consulted is
        // told. The fixed versions fill in nothing.
        let mut pairs = [(0x0411, 0x04b0); 9];
        pairs[8] = (0x0407, 0x04b0);
        let block = info(
            &fixed(),
            &[
                translation(&pairs),
                strings(&[
                    table("041104b0", &[("FileVersion", " ")]),
                    table("040904b0", &[("FileVersion", "2")]),
                ]),
            ],
        );
        let languages = [(1036, typical()), (1031, block)];
        let found = read_bytes(&x64(&versions(&languages))).unwrap();
        let version = found.version.unwrap();
        assert_eq!(version.product_version, None);
        assert_eq!(version.file_version.as_deref(), Some("2"));
        let evidence = found.evidence.unwrap();
        assert_eq!(evidence.language, 1031);
        assert!(evidence.other_languages && evidence.more_translations);
        assert!(!evidence.other_tables);
        assert_eq!(evidence.tables.len(), 2);
        assert_eq!(evidence.tables[0].file_version, text(" ", Shown::Blank));
        assert_eq!(evidence.product_version_from, None);
        assert_eq!(evidence.file_version_from, Some(1));
        // An image without a version resource has nothing to tell of.
        assert_eq!(
            read_bytes(&image(0x8664, true, None)).unwrap().evidence,
            None
        );
    }

    #[test]
    fn stored_versions_are_left_out_of_debug_output() {
        let texts = [("ProductVersion", "secret"), ("FileVersion", "secret\0x")];
        let block = info(&[], &[strings(&[table("040904b0", &texts)])]);
        let units = "secret".encode_utf16().collect::<Vec<_>>();
        let image = read_bytes(&x64(&versions(&[(1033, block)]))).unwrap();
        let shown = format!("{:?}", image.evidence.unwrap());
        assert!(shown.contains("units: 6") && shown.contains("trailing: true"));
        assert!(!shown.contains("secret"), "{shown}");
        let listed = format!("{units:?}");
        assert!(!shown.contains(listed.trim_matches(['[', ']'])), "{shown}");
    }

    #[test]
    fn duplicates_matter_only_for_selected_keys() {
        // Unrelated duplicates, at any level, are ignored.
        let block = info(
            &[],
            &[
                group("Other", &[]),
                group("Other", &[]),
                strings(&[
                    table(
                        "040904b0",
                        &[
                            ("Comments", "a"),
                            ("Comments", "b"),
                            ("ProductName", "Tool"),
                        ],
                    ),
                    table("041104b0", &[]),
                    table("041104b0", &[]),
                ]),
            ],
        );
        assert_eq!(version_of(block).unwrap().product.as_deref(), Some("Tool"));
        // A selected field, table or group that is duplicated is ambiguous.
        let field = info(
            &[],
            &[strings(&[table(
                "040904b0",
                &[("ProductName", "A"), ("PRODUCTNAME", "B")],
            )])],
        );
        assert_eq!(version_of(field), None);
        let tables = info(
            &[],
            &[strings(&[table("040904b0", &[]), table("040904B0", &[])])],
        );
        assert_eq!(version_of(tables), None);
        let groups = info(&[], &[strings(&[]), strings(&[])]);
        assert_eq!(version_of(groups), None);
        let translations = info(&[], &[translation(&[]), translation(&[])]);
        assert_eq!(version_of(translations), None);
    }

    #[test]
    fn malformed_ansi_and_opaque_version_data_is_incomplete() {
        // A 16-bit style block without UTF-16 keys.
        let mut ansi = vec![0x18, 0, 0, 0];
        ansi.extend(b"VS_VERSION_INFO\0");
        ansi.extend([0; 4]);
        assert_eq!(version_of(ansi), None);
        assert_eq!(version_of(vec![0xa5; 300]), None);
        let mut bad_key = typical();
        bad_key[6] = b'X';
        assert_eq!(version_of(bad_key), None);
        // The last child below is a 36-byte StringFileInfo with no children.
        let empty = || info(&[], &[strings(&[])]);
        let child = empty().len() - 36;
        // A child that claims more than its parent holds, or no bytes at all.
        for length in [200, 0] {
            let mut bad = empty();
            put16(&mut bad, child, length);
            assert_eq!(version_of(bad), None, "{length}");
        }
        // An unknown value type.
        let mut kind = empty();
        put16(&mut kind, child + 4, 7);
        assert_eq!(version_of(kind), None);
        // A translation list of odd length.
        let odd = info(
            &[],
            &[group(
                "VarFileInfo",
                &[node("Translation", 0, &[1, 2, 3], 3, &[])],
            )],
        );
        assert_eq!(version_of(odd), None);
        // A root length beyond the resource's declared size.
        let mut long = typical();
        let len = long.len() as u16;
        put16(&mut long, 0, len + 4);
        assert_eq!(version_of(long), None);
    }

    #[test]
    fn misdeclared_values_and_types_are_incomplete() {
        let english = || table("040904b0", &[("ProductName", "Tool")]);
        // A container's value would hide its children behind the fixed
        // fallback or the English table.
        let valued = |key: &str, children: &[Vec<u8>]| node(key, 1, &[], 1000, children);
        let german = || node("Translation", 0, &[7, 4, 176, 4], 4, &[]);
        let german_table = || table("040704b0", &[("ProductName", "Werkzeug")]);
        for children in [
            vec![valued("StringFileInfo", &[english()])],
            vec![strings(&[valued(
                "040904b0",
                &[string("ProductName", "Tool")],
            )])],
            vec![
                valued("VarFileInfo", &[german()]),
                strings(&[german_table(), english()]),
            ],
        ] {
            assert_eq!(version_of(info(&fixed(), &children)), None);
        }
        // Text typed binary, a fixed value typed text and a translation list
        // typed text are malformed.
        let binary = node("FileVersion", 0, &utf16z("12"), 3, &[]);
        assert_eq!(
            version_of(info(&[], &[strings(&[group("040904b0", &[binary])])])),
            None
        );
        let mut text_fixed = typical();
        put16(&mut text_fixed, 2, (FIXED_SIZE / 2) as u16);
        put16(&mut text_fixed, 4, 1);
        assert_eq!(version_of(text_fixed), None);
        let text_list =
            |value: &[u8]| group("VarFileInfo", &[node("Translation", 1, value, 2, &[])]);
        // A text length with no text in the node is malformed too, so neither
        // the English fallback nor the fixed block stands in for it.
        for list in [text_list(&[9, 4, 176, 4]), text_list(&[])] {
            let children = [strings(&[english()]), list];
            assert_eq!(version_of(info(&fixed(), &children)), None);
        }
        assert_eq!(version_of(node("VS_VERSION_INFO", 1, &[], 26, &[])), None);
        // Unselected tables, empty values and binary typed containers with no
        // value stay tolerated.
        let block = info(
            &[],
            &[
                node(
                    "VarFileInfo",
                    0,
                    &[],
                    0,
                    &[node("Translation", 1, &[], 0, &[])],
                ),
                node(
                    "StringFileInfo",
                    0,
                    &[],
                    0,
                    &[
                        valued("041104b0", &[]),
                        node(
                            "040904b0",
                            0,
                            &[],
                            0,
                            &[
                                node("CompanyName", 0, &[], 0, &[]),
                                string("ProductName", "Tool"),
                            ],
                        ),
                    ],
                ),
            ],
        );
        assert_eq!(version_of(block), Some(details(["Tool", "", "", ""])));
    }

    #[test]
    fn malformed_resource_directories_are_incomplete() {
        let rsrc_bytes = versions(&[(1033, typical())]);
        let incomplete = |rsrc: &[u8]| read_bytes(&x64(rsrc)).unwrap().version.is_none();
        assert!(!incomplete(&rsrc_bytes));
        // Layout: root table at 0 (entry 16), type table at 24 (entry 40),
        // name table at 48 (entry 64), data entry at 72, data at 88.
        for (at, value) in [
            // A cycle back to the type table, and a language entry that is a table.
            (44, 24 | HIGH_BIT),
            (68, 48 | HIGH_BIT),
            // A type entry that is data, and no version ID 1.
            (20, 24),
            (40, 2),
            // A numeric entry counted as named.
            (12, 1),
            // Data outside the resource directory, or empty.
            (72, SECTION_RVA + 4096),
            (76, 0),
            (76, u32::MAX),
            // Entry offsets outside the resource directory.
            (68, 1 << 20),
            (44, HIGH_BIT | 0x7fff_fff0),
        ] {
            let mut bad = rsrc_bytes.clone();
            put32(&mut bad, at, value);
            assert!(incomplete(&bad), "{at} {value:#x}");
        }
        // Duplicate selected IDs are ambiguous, unrelated ones are not.
        let languages = |ids: &[u32]| {
            let blocks: Vec<_> = ids.iter().map(|&id| (id, typical())).collect();
            versions(&blocks)
        };
        assert!(incomplete(&languages(&[1033, 1033])));
        assert!(!incomplete(&languages(&[1033, 1036, 1036])));
        let empty = rsrc(&[(RT_VERSION, Res::Dir(vec![(1, Res::Dir(vec![]))]))]);
        assert!(incomplete(&empty));
        let types = rsrc(&[
            (RT_VERSION, Res::Dir(vec![])),
            (RT_VERSION, Res::Dir(vec![])),
        ]);
        assert!(incomplete(&types));
    }

    #[test]
    fn version_payload_smaller_than_a_root_is_never_read() {
        // A one-byte payload; the resource directory ends one byte after it.
        let mut bytes = x64(&versions(&[(1033, vec![1])]));
        put32(&mut bytes, PE_AT + 24 + 112 + 20, 89);
        let mut probe = Probe::new(Cursor::new(&bytes));
        assert_eq!(read(&mut probe, bytes.len() as u64).unwrap().version, None);
        assert!(probe.inner.position() <= (RAW + 88) as u64);
    }

    #[test]
    fn malformed_headers_and_sections_are_incomplete() {
        let good = x64(&versions(&[(1033, typical())]));
        let optional = PE_AT + 24;
        let section = optional + 240;
        let incomplete = |bytes: &[u8]| read_bytes(bytes).unwrap().version.is_none();
        assert!(!incomplete(&good));
        let cases: [(usize, u32, usize); 9] = [
            // No sections, too many sections, and an unknown optional header.
            (PE_AT + 6, 0, 2),
            (PE_AT + 6, 97, 2),
            (optional, 0x107, 2),
            // An optional header too small for its directories.
            (PE_AT + 20, 100, 2),
            (optional + 108, 1000, 4),
            // Half-zero resource directory.
            (optional + 112 + 16, 0, 4),
            (optional + 112 + 20, 0, 4),
            // Version data beyond the section's file data, which would be zero-filled.
            (section + 16, 64, 4),
            // A resource directory whose end overflows.
            (optional + 112 + 20, u32::MAX, 4),
        ];
        for (at, value, width) in cases {
            let mut bad = good.clone();
            match width {
                2 => put16(&mut bad, at, value as u16),
                _ => put32(&mut bad, at, value),
            }
            assert!(incomplete(&bad), "{at:#x} {value}");
        }
        // Two sections mapping the same addresses are ambiguous.
        let mut overlap = good.clone();
        put16(&mut overlap, PE_AT + 6, 2);
        let copy = overlap[section..section + 40].to_vec();
        overlap[section + 40..section + 80].copy_from_slice(&copy);
        assert!(incomplete(&overlap));
        // A second, separate section is fine.
        let mut separate = overlap;
        put32(&mut separate, section + 40 + 12, 0x10_0000);
        assert!(!incomplete(&separate));
        // So is one overlapping the first section away from the bytes read.
        let mut beside = separate.clone();
        let version_end = SECTION_RVA + 88 + typical().len() as u32;
        put32(&mut beside, section + 40 + 8, 4);
        put32(&mut beside, section + 40 + 12, version_end);
        put32(&mut beside, section + 40 + 16, 4);
        assert!(!incomplete(&beside));
        // A section whose virtual range covers part of the version data,
        // even one of its bytes or only past its own file data, is ambiguous.
        for (virtual_size, raw_size) in [(4, 4), (4, 0), (0, 4)] {
            let mut part = beside.clone();
            put32(&mut part, section + 40 + 8, virtual_size);
            put32(&mut part, section + 40 + 12, version_end - 1);
            put32(&mut part, section + 40 + 16, raw_size);
            assert!(incomplete(&part), "{virtual_size} {raw_size}");
        }
    }

    #[test]
    fn required_header_failures_and_six_byte_fragments() {
        let good = x64(&versions(&[(1033, typical())]));
        // Fewer than six bytes from the PE signature fail; six give the machine only.
        assert!(matches!(read_bytes(&good[..PE_AT + 5]), Err(Fault::Header)));
        let fragment = read_bytes(&good[..PE_AT + 6]).unwrap();
        assert_eq!((fragment.machine, fragment.version), (0x8664, None));
        assert!(read_bytes(&good[..PE_AT + 23]).unwrap().version.is_none());
        assert!(matches!(read_bytes(b"MZ"), Err(Fault::Header)));
        // A file shorter than its recorded length has changed.
        assert!(matches!(
            read(Cursor::new(&good[..40]), 1000),
            Err(Fault::Ended)
        ));
    }

    /// A reader that counts its use and can fail, return short reads, or be
    /// interrupted.
    struct Probe<R> {
        inner: R,
        bytes: u64,
        reads: u32,
        seeks: u32,
        chunk: usize,
        interrupt: bool,
        /// How many first calls are interrupted.
        interrupt_first: u32,
        fail_after: Option<u32>,
    }

    impl<R> Probe<R> {
        fn new(inner: R) -> Self {
            Self {
                inner,
                bytes: 0,
                reads: 0,
                seeks: 0,
                chunk: usize::MAX,
                interrupt: false,
                interrupt_first: 0,
                fail_after: None,
            }
        }

        fn within_budgets(&self) -> bool {
            self.bytes <= MAX_BYTES && self.reads <= MAX_CALLS && self.seeks <= MAX_REGIONS
        }
    }

    impl<R: Read> Read for Probe<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            if self.fail_after.is_some_and(|n| self.reads > n) {
                return Err(io::Error::from_raw_os_error(23));
            }
            if self.reads <= self.interrupt_first || self.interrupt && self.reads % 2 == 1 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = buf.len().min(self.chunk);
            let read = self.inner.read(&mut buf[..n])?;
            self.bytes += read as u64;
            Ok(read)
        }
    }

    impl<R: Seek> Seek for Probe<R> {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            self.seeks += 1;
            self.inner.seek(to)
        }
    }

    #[test]
    fn short_interrupted_and_failed_reads() {
        let good = x64(&versions(&[(1033, typical())]));
        let len = good.len() as u64;
        let expected = read_bytes(&good).unwrap();
        assert!(expected.version.is_some());
        // Moderate short and interrupted reads still complete within budget.
        let mut probe = Probe::new(Cursor::new(&good));
        probe.chunk = 256;
        probe.interrupt = true;
        assert_eq!(read(&mut probe, len).unwrap(), expected);
        assert!(probe.within_budgets());
        // One byte per call runs out of reads before the machine field, and
        // the check fails.
        let mut probe = Probe::new(Cursor::new(&good));
        probe.chunk = 1;
        assert!(matches!(read(&mut probe, len), Err(Fault::Read(_))));
        assert_eq!(probe.reads, MAX_CALLS);
        // Running out after the machine field leaves the version incomplete.
        let mut probe = Probe::new(Cursor::new(&good));
        probe.chunk = 8;
        let found = read(&mut probe, len).unwrap();
        assert_eq!((found.machine, found.version), (0x8664, None));
        assert!(probe.within_budgets());
        // Running out after the machine field but within the rest of the
        // COFF header still keeps the machine.
        // Interrupted calls leave eleven to read the DOS header six bytes
        // at a time and one for the signature and machine.
        let mut probe = Probe::new(Cursor::new(&good));
        probe.chunk = 6;
        probe.interrupt_first = MAX_CALLS - 12;
        let found = read(&mut probe, len).unwrap();
        assert_eq!((found.machine, found.version), (0x8664, None));
        assert_eq!(probe.reads, MAX_CALLS);
        // A real read error after the header overrides an incomplete result.
        for after in 2..8 {
            let mut probe = Probe::new(Cursor::new(&good));
            probe.fail_after = Some(after);
            match read(&mut probe, len) {
                Err(Fault::Read(error)) => assert_eq!(error.raw_os_error(), Some(23)),
                other => panic!("{after}: {other:?}"),
            }
        }
    }

    #[test]
    fn region_and_byte_budgets_are_enforced() {
        let data = vec![0u8; 1 << 20];
        let mut source = Source {
            reader: Cursor::new(&data),
            len: data.len() as u64,
            bytes: 0,
            regions: 0,
            calls: 0,
        };
        let mut buf = [0u8; 8];
        for _ in 0..MAX_REGIONS {
            assert!(source.fetch(0, &mut buf).is_ok());
        }
        assert!(matches!(source.fetch(0, &mut buf), Err(Stop::Incomplete)));
        source.regions = 0;
        let mut big = vec![0u8; MAX_BYTES as usize];
        assert!(matches!(source.fetch(0, &mut big), Err(Stop::Incomplete)));
        big.truncate((MAX_BYTES - source.bytes) as usize);
        assert!(source.fetch(0, &mut big).is_ok());
        source.bytes = 0;
        // Ranges past the recorded length or overflowing are never read.
        assert!(matches!(
            source.fetch(u64::MAX, &mut buf),
            Err(Stop::Incomplete)
        ));
        assert!(matches!(
            source.fetch(data.len() as u64 - 4, &mut buf),
            Err(Stop::Incomplete)
        ));
    }

    #[test]
    fn entry_and_node_budgets_are_enforced() {
        let version = || {
            (
                RT_VERSION,
                Res::Dir(vec![(1, Res::Dir(vec![(1033, Res::Data(typical()))]))]),
            )
        };
        // Other entries count toward the budget of 4096 over all tables.
        let mut many: Vec<_> = (100..4193).map(|id| (id, Res::Data(vec![0; 4]))).collect();
        many.push(version());
        assert!(read_bytes(&x64(&rsrc(&many))).unwrap().version.is_some());
        many.insert(0, (99, Res::Data(vec![0; 4])));
        assert!(read_bytes(&x64(&rsrc(&many))).unwrap().version.is_none());
        // 512 nodes parse; 513 do not.
        let block = |count: usize| {
            let children: Vec<_> = (0..count).map(|_| group("x", &[])).collect();
            info(&[], &[strings(&[group("040904b0", &children)])])
        };
        assert!(version_of(block(509)).is_some());
        assert!(version_of(block(510)).is_none());
    }

    /// A sparse file: zeros except at the given segments.
    struct Sparse {
        len: u64,
        segments: Vec<(u64, Vec<u8>)>,
        at: u64,
    }

    impl Read for Sparse {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.len.saturating_sub(self.at).min(buf.len() as u64) as usize;
            for (i, byte) in buf[..n].iter_mut().enumerate() {
                let at = self.at + i as u64;
                *byte = self
                    .segments
                    .iter()
                    .find(|(start, data)| (*start..*start + data.len() as u64).contains(&at))
                    .map_or(0, |(start, data)| data[(at - start) as usize]);
            }
            self.at += n as u64;
            Ok(n)
        }
    }

    impl Seek for Sparse {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            let SeekFrom::Start(at) = to else {
                unreachable!()
            };
            self.at = at;
            Ok(at)
        }
    }

    #[test]
    fn reads_only_needed_bytes_of_large_sparse_files() {
        // The PE header at the 1 MiB limit and version data 100 MB in.
        let pe_at = MAX_PE_OFFSET as usize;
        let good = x64(&versions(&[(1033, typical())]));
        let mut headers = good[PE_AT..RAW].to_vec();
        let data_at = 100_000_000u32;
        put32(&mut headers, 24 + 240 + 20, data_at);
        let mut dos = good[..64].to_vec();
        put32(&mut dos, 0x3c, pe_at as u32);
        let len = 1 << 30;
        let sparse = Sparse {
            len,
            segments: vec![
                (0, dos),
                (pe_at as u64, headers),
                (data_at.into(), good[RAW..].to_vec()),
            ],
            at: 0,
        };
        let mut probe = Probe::new(sparse);
        let found = read(&mut probe, len).unwrap();
        assert_eq!(found.version.unwrap().company.as_deref(), Some("Contoso"));
        assert!(probe.bytes < 4096, "{}", probe.bytes);
        assert!(probe.within_budgets());
        // One byte past the limit is not a PE header offset.
        let mut far = good.clone();
        put32(&mut far, 0x3c, MAX_PE_OFFSET + 1);
        assert!(matches!(read(Cursor::new(&far), len), Err(Fault::Header)));
    }

    #[test]
    fn truncations_and_bit_flips_never_panic_or_exceed_budgets() {
        let good = x64(&versions(&[(0, typical()), (1033, typical())]));
        for end in 0..=good.len() {
            let mut probe = Probe::new(Cursor::new(&good[..end]));
            let result = read(&mut probe, end as u64);
            assert!(probe.within_budgets(), "{end}");
            // Prefixes are files of their own length: they fail only before the machine.
            assert_eq!(result.is_err(), end < PE_AT + 6, "{end}");
        }
        for at in 0..good.len() {
            for bit in 0..8 {
                let mut bad = good.clone();
                bad[at] ^= 1 << bit;
                let mut probe = Probe::new(Cursor::new(&bad));
                let _ = read(&mut probe, bad.len() as u64);
                assert!(probe.within_budgets(), "{at} {bit}");
            }
        }
    }

    #[test]
    fn cleans_untrusted_text() {
        assert_eq!(clean("  Contoso\0junk"), Some("Contoso".into()));
        assert_eq!(clean("a\tb\u{1b}[31mc\n"), Some("a b [31mc".into()));
        assert_eq!(clean(" \0 "), None);
        assert_eq!(clean(&"x".repeat(1000)).unwrap().len(), MAX_TEXT);
    }

    /// Reads the version resource of the built executable named by
    /// `STILLWATCH_VERSION_CHECK_EXE`, an absolute path, without running it.
    /// Run through `scripts/check-version.ps1`, which sets it.
    #[test]
    #[ignore = "needs STILLWATCH_VERSION_CHECK_EXE; run by scripts/check-version.ps1"]
    fn built_executable_has_package_version() {
        let path = std::path::PathBuf::from(
            std::env::var_os("STILLWATCH_VERSION_CHECK_EXE")
                .expect("STILLWATCH_VERSION_CHECK_EXE must name the executable to check"),
        );
        assert!(path.is_absolute(), "{} is not absolute", path.display());
        let file = std::fs::File::open(&path).unwrap();
        let len = file.metadata().unwrap().len();
        let image = read(file, len).unwrap();
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(
            image.version,
            Some(Version {
                fixed: Some(package_numbers()),
                ..details(["Stillwatch", "", version, version])
            })
        );
    }

    mod classifier_tests {
        use super::*;
        use crate::pe::classifier::{
            HeaderKind::{self, *},
            classify,
        };

        const OPT: usize = PE_AT + 24;
        /// The section table of a 64-bit `program`.
        const TABLE: usize = OPT + 240;
        const FLAGS: usize = PE_AT + 22;
        const ENTRY: usize = OPT + 16;
        const IMAGE_SIZE: usize = OPT + 56;
        const HEADERS: usize = OPT + 60;
        const SUBSYSTEM: usize = OPT + 68;
        /// The CLR directory of a 64-bit optional header.
        const CLR: usize = OPT + 112 + 14 * 8;
        const EXEC: u32 = 0x6000_0020;
        const DATA: u32 = 0x4000_0040;

        /// Virtual size, RVA, raw size, raw pointer and characteristics.
        type Spec = [u32; 5];
        const CODE: Spec = [0x100, 0x1000, 0x200, 0x200, EXEC];
        const RDATA: Spec = [0x100, 0x2000, 0x200, 0x400, DATA];

        /// A console image with its entry point at 0x1000, an optional
        /// header of `optional_size` bytes declaring `directories`, and
        /// `sections`. Headers end at the next 0x200 after the section table
        /// and the file ends with the last section's file data.
        fn build(
            machine: u16,
            optional_size: usize,
            directories: u32,
            sections: &[Spec],
        ) -> Vec<u8> {
            let (magic, prefix) = if machine == 0x14c {
                (0x10b, 96)
            } else {
                (0x20b, 112)
            };
            let table = OPT + optional_size;
            let headers = (table + SECTION_SIZE * sections.len()).next_multiple_of(0x200);
            let raw_end = sections.iter().map(|s| s[3] + s[2]).max().unwrap_or(0);
            let mapped_end = sections
                .iter()
                .map(|s| s[1] + s[0].max(s[2]))
                .max()
                .unwrap_or(0);
            let mut b = vec![0u8; headers.max(raw_end as usize)];
            b[..2].copy_from_slice(b"MZ");
            put32(&mut b, 0x3c, PE_AT as u32);
            b[PE_AT..PE_AT + 4].copy_from_slice(b"PE\0\0");
            put16(&mut b, PE_AT + 4, machine);
            put16(&mut b, PE_AT + 6, sections.len() as u16);
            put16(&mut b, PE_AT + 20, optional_size as u16);
            put16(&mut b, FLAGS, 0x0002);
            put16(&mut b, OPT, magic);
            put32(&mut b, ENTRY, 0x1000);
            put32(&mut b, OPT + 32, 0x1000);
            put32(&mut b, OPT + 36, 0x200);
            put32(&mut b, IMAGE_SIZE, mapped_end.next_multiple_of(0x1000));
            put32(&mut b, HEADERS, headers as u32);
            put16(&mut b, SUBSYSTEM, 3);
            put32(&mut b, OPT + prefix - 4, directories);
            for (i, spec) in sections.iter().enumerate() {
                for (at, value) in [8, 12, 16, 20, 36].into_iter().zip(spec) {
                    put32(&mut b, table + SECTION_SIZE * i + at, *value);
                }
            }
            b
        }

        /// A console image with 16 data directories.
        fn program(machine: u16, sections: &[Spec]) -> Vec<u8> {
            let size = if machine == 0x14c { 224 } else { 240 };
            build(machine, size, 16, sections)
        }

        /// Moves the entry point to a 72-byte CLR header at 0x2000.
        fn managed(mut b: Vec<u8>) -> Vec<u8> {
            put32(&mut b, ENTRY, 0);
            put32(&mut b, CLR, 0x2000);
            put32(&mut b, CLR + 4, 72);
            b
        }

        fn kind(bytes: &[u8]) -> HeaderKind {
            classify(Cursor::new(bytes), bytes.len() as u64).unwrap()
        }

        /// An edit of a fixture and the kind it should screen as.
        type Case = (fn(&mut Vec<u8>), HeaderKind);

        /// Checks each edit of `base` alone.
        fn check_edits(base: &[u8], cases: &[Case]) {
            for (i, (edit, expected)) in cases.iter().enumerate() {
                let mut bytes = base.to_vec();
                edit(&mut bytes);
                assert_eq!(kind(&bytes), *expected, "case {i}");
            }
        }

        #[test]
        fn labels_supported_machines_subsystems_and_flags() {
            for machine in [0x14c, 0x8664, 0xaa64] {
                let base = program(machine, &[CODE]);
                assert_eq!(kind(&base), ProgramLike, "{machine:#x}");
                check_edits(
                    &base,
                    &[
                        (|b| put16(b, SUBSYSTEM, 2), ProgramLike),
                        (|b| put16(b, SUBSYSTEM, 1), OtherImage),
                        (|b| put16(b, SUBSYSTEM, 10), OtherImage),
                        // The system flag alone does not decide.
                        (|b| put16(b, FLAGS, 0x1002), ProgramLike),
                        // Neither DLLs nor other subsystems need an entry point.
                        (
                            |b| {
                                put16(b, SUBSYSTEM, 1);
                                put32(b, ENTRY, 0);
                            },
                            OtherImage,
                        ),
                        (
                            |b| {
                                put16(b, FLAGS, 0x2002);
                                put32(b, ENTRY, 0);
                            },
                            DllMarked,
                        ),
                        (
                            |b| {
                                put16(b, FLAGS, 0x2002);
                                put16(b, SUBSYSTEM, 1);
                            },
                            DllMarked,
                        ),
                        // Swaps the PE32 and PE32+ magic.
                        (|b| b[OPT + 1] ^= 3, Inconclusive),
                    ],
                );
            }
            // ARMNT, IA64, ARM64EC, ARM64X and an unknown machine, in
            // either optional header.
            for base in [0x14c, 0x8664] {
                for machine in [0x1c4, 0x200, 0xa641, 0xa64e, 0x1234] {
                    let mut bytes = program(base, &[CODE]);
                    put16(&mut bytes, PE_AT + 4, machine);
                    assert_eq!(kind(&bytes), Inconclusive, "{machine:#x}");
                }
            }
            // A DLL is screened like any image first: here its file data is
            // cut short, or its headers fill its image.
            let mut dll = program(0x8664, &[CODE]);
            put16(&mut dll, FLAGS, 0x2002);
            assert_eq!(kind(&dll[..dll.len() - 1]), Inconclusive);
            let mut empty = program(0x8664, &[[0; 5]]);
            put16(&mut empty, FLAGS, 0x2002);
            for (image_size, expected) in [(0x201, DllMarked), (0x200, Inconclusive)] {
                put32(&mut empty, IMAGE_SIZE, image_size);
                assert_eq!(kind(&empty), expected, "{image_size:#x}");
            }
        }

        #[test]
        fn screens_header_fields() {
            let base = program(0x8664, &[CODE]);
            check_edits(
                &base,
                &[
                    (|b| b[0] = b'X', SignatureMismatch),
                    (|b| b[PE_AT + 2] = 1, SignatureMismatch),
                    (|b| put32(b, 0x3c, 63), Inconclusive),
                    (|b| put32(b, 0x3c, MAX_PE_OFFSET + 1), Inconclusive),
                    (
                        |b| {
                            b.copy_within(PE_AT..0x200, 64);
                            put32(b, 0x3c, 64);
                        },
                        ProgramLike,
                    ),
                    (|b| put16(b, PE_AT + 6, 0), Inconclusive),
                    (|b| put16(b, PE_AT + 6, 97), Inconclusive),
                    (|b| put16(b, FLAGS, 0), Inconclusive),
                    (|b| put16(b, PE_AT + 20, 111), Inconclusive),
                    (|b| put32(b, OPT + 108, 17), Inconclusive),
                    (|b| put32(b, OPT + 108, 0), ProgramLike),
                    // Zero alignments are missing, low ones are accepted.
                    (|b| put32(b, OPT + 32, 0), Inconclusive),
                    (|b| put32(b, OPT + 36, 0), Inconclusive),
                    (
                        |b| {
                            put32(b, OPT + 32, 1);
                            put32(b, OPT + 36, 1);
                        },
                        ProgramLike,
                    ),
                    // Headers hold the section table, fit the file and leave
                    // room in the image.
                    (|b| put32(b, HEADERS, TABLE as u32 + 40), ProgramLike),
                    (|b| put32(b, HEADERS, TABLE as u32 + 39), Inconclusive),
                    (|b| put32(b, HEADERS, 0x401), Inconclusive),
                    (|b| put32(b, IMAGE_SIZE, 0x200), Inconclusive),
                    (|b| b.resize(0x2000, 0xcc), ProgramLike),
                ],
            );
            // The offset cap alone stops a seek the recorded length allows.
            let len = 2 * u64::from(MAX_PE_OFFSET);
            for (offset, seeks) in [(MAX_PE_OFFSET + 1, 1), (MAX_PE_OFFSET, 2)] {
                let mut bytes = base.clone();
                put32(&mut bytes, 0x3c, offset);
                let mut probe = Probe::new(Cursor::new(&bytes));
                let result = classify(&mut probe, len);
                match offset {
                    MAX_PE_OFFSET => assert!(matches!(result, Err(Fault::Ended))),
                    _ => assert_eq!(result.unwrap(), Inconclusive),
                }
                assert_eq!(probe.seeks, seeks, "{offset:#x}");
            }
        }

        #[test]
        fn screens_sections_and_entry_points() {
            let base = program(0x8664, &[CODE]);
            check_edits(
                &base,
                &[
                    (|b| put32(b, IMAGE_SIZE, 0x1100), ProgramLike),
                    (|b| put32(b, IMAGE_SIZE, 0x10ff), Inconclusive),
                    (|b| put32(b, TABLE + 12, 0x1ff), Inconclusive),
                    (|b| put32(b, TABLE + 12, 0xffff_f000), Inconclusive),
                    (|b| put32(b, TABLE + 8, u32::MAX), Inconclusive),
                    // File data must follow the headers and fit the file.
                    (|b| put32(b, TABLE + 20, 0x1ff), Inconclusive),
                    (|b| put32(b, TABLE + 20, 0), Inconclusive),
                    (|b| put32(b, TABLE + 20, u32::MAX), Inconclusive),
                    (|b| put32(b, TABLE + 16, 0x201), Inconclusive),
                    (|b| put32(b, TABLE + 16, 0x1ff), ProgramLike),
                    // A zero virtual size falls back to the raw size.
                    (|b| put32(b, TABLE + 8, 0), ProgramLike),
                    (
                        |b| {
                            put32(b, TABLE + 8, 0);
                            put32(b, ENTRY, 0x11ff);
                        },
                        ProgramLike,
                    ),
                    // The entry point lies in an executable section's mapped
                    // file data, not in raw padding or zero fill.
                    (|b| put32(b, ENTRY, 0x10ff), ProgramLike),
                    (|b| put32(b, ENTRY, 0xfff), Inconclusive),
                    (|b| put32(b, ENTRY, 0x1100), Inconclusive),
                    (|b| put32(b, ENTRY, 0), Inconclusive),
                    (|b| put32(b, TABLE + 36, DATA), Inconclusive),
                    (
                        |b| {
                            put32(b, TABLE + 8, 0x400);
                            put32(b, ENTRY, 0x11ff);
                        },
                        ProgramLike,
                    ),
                    (
                        |b| {
                            put32(b, TABLE + 8, 0x400);
                            put32(b, ENTRY, 0x1200);
                        },
                        Inconclusive,
                    ),
                ],
            );
            // Virtual ranges ascend without overlap; raw ones are free.
            let section = |rva, pointer| [0x100, rva, 0x200, pointer, DATA];
            for (sections, expected) in [
                (vec![CODE, RDATA], ProgramLike),
                (vec![CODE, section(0x1100, 0x400)], ProgramLike),
                (vec![CODE, section(0x10ff, 0x400)], Inconclusive),
                (vec![RDATA, CODE], Inconclusive),
                (
                    vec![[0x100, 0x1000, 0x200, 0x400, EXEC], section(0x2000, 0x200)],
                    ProgramLike,
                ),
                (vec![CODE, section(0x2000, 0x200)], ProgramLike),
                // Empty sections are ignored; zero-filled ones need no file data.
                (vec![CODE, [0; 5], RDATA], ProgramLike),
                (vec![CODE, [0x100, 0x2000, 0, 0, DATA]], ProgramLike),
                // A later bad section overrides earlier evidence.
                (vec![CODE, section(0x2000, 0)], Inconclusive),
            ] {
                assert_eq!(kind(&program(0x8664, &sections)), expected, "{sections:x?}");
            }
        }

        #[test]
        fn accepts_a_mapped_clr_header_only_without_native_entry() {
            let base = managed(program(0x8664, &[CODE, RDATA]));
            check_edits(
                &base,
                &[
                    (|_| {}, ProgramLike),
                    (|b| put32(b, CLR + 4, 71), Inconclusive),
                    (|b| put32(b, OPT + 108, 14), Inconclusive),
                    (|b| put32(b, CLR, 0x2100 - 72), ProgramLike),
                    (|b| put32(b, CLR, 0x2100 - 71), Inconclusive),
                    // The whole declared span, not just 72 bytes, must fit.
                    (
                        |b| {
                            put32(b, CLR, 0x2100 - 72);
                            put32(b, CLR + 4, 73);
                        },
                        Inconclusive,
                    ),
                    (|b| put32(b, CLR, 0x1000), ProgramLike),
                    (|b| put32(b, CLR, 0x1ff0), Inconclusive),
                    // No fallback from a bad native entry point.
                    (|b| put32(b, ENTRY, 0x5000), Inconclusive),
                ],
            );
            // Fifteen directories in a short optional header, and the
            // section table at the declared end of a long one.
            for (size, directories) in [(232, 15), (272, 16)] {
                let bytes = managed(build(0x8664, size, directories, &[CODE, RDATA]));
                assert_eq!(kind(&bytes), ProgramLike, "{size}");
            }
        }

        #[test]
        fn never_reads_section_contents() {
            for bytes in [
                program(0x8664, &[CODE, RDATA]),
                managed(program(0x8664, &[CODE, RDATA])),
            ] {
                // The reader ends after the section table, unlike the file.
                let mut probe = Probe::new(Cursor::new(&bytes[..TABLE + 80]));
                assert_eq!(
                    classify(&mut probe, bytes.len() as u64).unwrap(),
                    ProgramLike
                );
                assert_eq!((probe.seeks, probe.reads, probe.bytes), (4, 4, 400));
            }
        }

        #[test]
        fn strict_prefixes_are_inconclusive() {
            let bytes = program(0x8664, &[CODE]);
            assert_eq!(kind(&bytes), ProgramLike);
            for end in 0..bytes.len() {
                assert_eq!(kind(&bytes[..end]), Inconclusive, "{end}");
            }
            // The launch reader still observes the machine of a stub.
            let stub = read_bytes(&bytes[..PE_AT + 6]).unwrap();
            assert_eq!((stub.machine, stub.version), (0x8664, None));
            assert_eq!(kind(b"XX"), Inconclusive);
        }

        #[test]
        fn reads_are_bounded_and_faults_propagate() {
            // Headers end at 0x1200, and every section aliases the same file data.
            let specs: Vec<Spec> = (0..97)
                .map(|i| [0x100, 0x1000 * (i + 2), 0x200, 0x1200, EXEC])
                .collect();
            let mut most = program(0x8664, &specs[..96]);
            put32(&mut most, ENTRY, 0x2000);
            let mut probe = Probe::new(Cursor::new(&most));
            assert_eq!(
                classify(&mut probe, most.len() as u64).unwrap(),
                ProgramLike
            );
            assert_eq!((probe.seeks, probe.reads, probe.bytes), (4, 4, 4160));
            let over = program(0x8664, &specs);
            let mut probe = Probe::new(Cursor::new(&over));
            assert_eq!(
                classify(&mut probe, over.len() as u64).unwrap(),
                Inconclusive
            );
            assert_eq!((probe.seeks, probe.reads, probe.bytes), (2, 2, 88));

            // Short and interrupted reads complete within 64 calls or end
            // inconclusive.
            let bytes = program(0x8664, &[CODE]);
            let len = bytes.len() as u64;
            for (chunk, interrupt, interrupt_first, expected, reads) in [
                (16, true, 0, ProgramLike, 48),
                (8, true, 0, Inconclusive, MAX_CALLS),
                (1, false, 0, Inconclusive, MAX_CALLS),
                (usize::MAX, false, MAX_CALLS, Inconclusive, MAX_CALLS),
            ] {
                let mut probe = Probe::new(Cursor::new(&bytes));
                probe.chunk = chunk;
                probe.interrupt = interrupt;
                probe.interrupt_first = interrupt_first;
                assert_eq!(classify(&mut probe, len).unwrap(), expected, "{chunk}");
                assert_eq!(probe.reads, reads, "{chunk}");
            }

            for after in 0..4 {
                let mut probe = Probe::new(Cursor::new(&bytes));
                probe.fail_after = Some(after);
                match classify(&mut probe, len) {
                    Err(Fault::Read(error)) => assert_eq!(error.raw_os_error(), Some(23)),
                    other => panic!("{after}: {other:?}"),
                }
            }
            // A reader that ends before the recorded length has changed.
            for end in [100, TABLE + 20] {
                let result = classify(Cursor::new(&bytes[..end]), len);
                assert!(matches!(result, Err(Fault::Ended)), "{end}");
            }
        }
    }
}

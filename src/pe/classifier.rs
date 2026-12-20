//! A bounded screen of what a Windows image's headers resemble.
//!
//! It reads the DOS header, the PE signature and COFF header, the start of
//! the optional header and the section table, and nothing else. The answer
//! describes header declarations only: it never claims that an image is
//! valid, loadable, trusted or meant for the CPU it runs on.
//!
//! Test-only. Removal: at the next #12 consumer decision, or before closing
//! #12 if sooner, if a safe consumer is declined or abandoned, the producer
//! cannot supply trustworthy matching IDs, or locality rules a consumer out,
//! propose removing this module and its now-unused helpers, subject to
//! owner approval.

use super::{
    Fault, MAX_PE_OFFSET, MAX_SECTIONS, SECTION_SIZE, Source, Step, Stop, incomplete, le16, le32,
    need,
};
use std::io::{Read, Seek};

/// COFF characteristics.
const EXECUTABLE_IMAGE: u16 = 0x0002;
const DLL: u16 = 0x2000;
const MEM_EXECUTE: u64 = 0x2000_0000;
/// Windows GUI and console subsystems.
const SUBSYSTEMS: [u16; 2] = [2, 3];
/// Data directories read, up to and including the CLR runtime header.
const DIRECTORIES: usize = CLR_INDEX + 1;
const CLR_INDEX: usize = 14;
/// Size of the CLR runtime header.
const CLR_HEADER: u64 = 72;

/// What screened headers resemble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeaderKind {
    /// GUI or console headers whose native entry point, or with none a CLR
    /// header, lies in a section's file data.
    ProgramLike,
    /// Headers marked as a DLL.
    DllMarked,
    /// Headers of an image for another subsystem.
    OtherImage,
    /// A complete DOS header or PE signature block holds the wrong signature.
    SignatureMismatch,
    /// Too little evidence: short, unsupported, inconsistent or over budget.
    Inconclusive,
}

/// Screens the headers of the image in `reader`, whose recorded length is
/// `len`. Failed seeks and reads, and an end of file before `len`, are faults.
pub(crate) fn classify(reader: impl Read + Seek, len: u64) -> Result<HeaderKind, Fault> {
    let mut source = Source {
        reader,
        len,
        bytes: 0,
        regions: 0,
        calls: 0,
    };
    match screen(&mut source) {
        Ok(kind) => Ok(kind),
        Err(Stop::Incomplete) => Ok(HeaderKind::Inconclusive),
        Err(Stop::Fault(fault)) => Err(fault),
    }
}

fn screen<R: Read + Seek>(source: &mut Source<R>) -> Step<HeaderKind> {
    let mut dos = [0u8; 64];
    source.fetch(0, &mut dos)?;
    if !dos.starts_with(b"MZ") {
        return Ok(HeaderKind::SignatureMismatch);
    }
    let pe = need(le32(&dos, 0x3c))?;
    if !(64..=MAX_PE_OFFSET).contains(&pe) {
        return incomplete();
    }
    let pe = u64::from(pe);
    let mut coff = [0u8; 24];
    source.fetch(pe, &mut coff)?;
    if !coff.starts_with(b"PE\0\0") {
        return Ok(HeaderKind::SignatureMismatch);
    }
    // Only these machine and optional header pairs are screened. The
    // machine field says nothing about the CPU an image runs on.
    let (magic, prefix) = match need(le16(&coff, 4))? {
        0x014c => (0x10b, 96),
        0x8664 | 0xaa64 => (0x20b, 112),
        _ => return incomplete(),
    };
    let sections = usize::from(need(le16(&coff, 6))?);
    let optional_size = usize::from(need(le16(&coff, 20))?);
    let flags = need(le16(&coff, 22))?;
    if flags & EXECUTABLE_IMAGE == 0
        || !(1..=MAX_SECTIONS).contains(&sections)
        || optional_size < prefix
    {
        return incomplete();
    }
    let mut buffer = [0u8; 112 + DIRECTORIES * 8];
    let optional = need(buffer.get_mut(..optional_size.min(prefix + DIRECTORIES * 8)))?;
    source.fetch(pe + 24, optional)?;
    let optional = &*optional;
    let field = |at| need(le32(optional, at)).map(u64::from);
    let directories = field(prefix - 4)?;
    if need(le16(optional, 0))? != magic || directories * 8 > (optional_size - prefix) as u64 {
        return incomplete();
    }
    let entry = field(16)?;
    let (section_alignment, file_alignment) = (field(32)?, field(36)?);
    let (image_size, headers_size) = (field(56)?, field(60)?);
    let subsystem = need(le16(optional, 68))?;
    // Missing basic layout values leave nothing to describe.
    if section_alignment == 0 || file_alignment == 0 {
        return incomplete();
    }
    // The headers hold the whole section table, lie within the file and
    // leave room in the image.
    let table = pe + 24 + optional_size as u64;
    let table_size = sections * SECTION_SIZE;
    if table + table_size as u64 > headers_size
        || headers_size > source.len
        || headers_size >= image_size
    {
        return incomplete();
    }
    let clr = if directories > CLR_INDEX as u64 {
        let at = prefix + CLR_INDEX * 8;
        Some((field(at)?, field(at + 4)?)).filter(|&(_, size)| size >= CLR_HEADER)
    } else {
        None
    };
    let mut buffer = [0u8; MAX_SECTIONS * SECTION_SIZE];
    let table_bytes = need(buffer.get_mut(..table_size))?;
    source.fetch(table, table_bytes)?;
    let mut mapped_end = headers_size;
    let mut evidence = false;
    // Every section is checked, so a later bad one overrides earlier evidence.
    for section in table_bytes.as_chunks::<SECTION_SIZE>().0 {
        let field = |at| need(le32(section, at)).map(u64::from);
        let (virtual_size, start, raw_size, pointer) =
            (field(8)?, field(12)?, field(16)?, field(20)?);
        let extent = match virtual_size {
            0 => raw_size,
            _ => virtual_size,
        };
        if extent == 0 {
            continue;
        }
        // Virtual ranges ascend without overlap, after the headers and
        // within the image, so each address has one meaning.
        let end = start + extent;
        if start < mapped_end || end > image_size {
            return incomplete();
        }
        mapped_end = end;
        if raw_size == 0 {
            continue;
        }
        // File data lies after the headers and within the file.
        if pointer < headers_size || pointer + raw_size > source.len {
            return incomplete();
        }
        let backed = start..start + extent.min(raw_size);
        // The CLR header counts only for an image without a native entry point.
        evidence |= if entry != 0 {
            field(36)? & MEM_EXECUTE != 0 && backed.contains(&entry)
        } else {
            clr.is_some_and(|(at, size)| backed.start <= at && at + size <= backed.end)
        };
    }
    Ok(if flags & DLL != 0 {
        HeaderKind::DllMarked
    } else if !SUBSYSTEMS.contains(&subsystem) {
        HeaderKind::OtherImage
    } else if evidence {
        HeaderKind::ProgramLike
    } else {
        HeaderKind::Inconclusive
    })
}

//! Checking that a folder has the one owner and set of access rules proposed
//! for the data of a future inventory writer.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`, and
//! nothing creates such a folder yet.
//!
//! A match describes the rules read at that moment and nothing else. It is no
//! permission to use, change, replace or delete anything, and does not show
//! who had access before, what anyone can effectively do now, or that files
//! inside are protected or safe. A refusal gives no reason and must never lead
//! to replacing data: only the encoding measured on Windows is accepted, so an
//! equivalent one may be refused. Nothing read is kept.

use crate::{candidates::MARKED, native};
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use windows::Win32::{
    Foundation::HANDLE,
    Security::{
        DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR,
    },
    Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY,
};

/// Bytes in the only descriptor accepted.
const BYTES: usize = 188;
/// The same in little-endian 32-bit units, which all its parts are aligned to.
const UNITS: usize = BYTES / size_of::<u32>();

/// The first two units of a SID hold its revision, 1, then how many parts
/// follow, then its authority in six big-endian bytes. These are the first
/// unit for one, two and six parts, and the second for each authority.
const ONE_PART: u32 = 0x0101;
const TWO_PARTS: u32 = 0x0201;
const SIX_PARTS: u32 = 0x0601;
const CREATOR: u32 = 3 << 24;
const NT: u32 = 5 << 24;

/// Everything before the rules.
const HEADER: [u32; 11] = [
    // Revision 1 and control 0x9004: self-relative, with a protected DACL.
    0x9004_0001,
    // Offsets of the owner, group, SACL and DACL. Never followed.
    20,
    0,
    0,
    36,
    // The owner, BUILTIN\Administrators.
    TWO_PARTS,
    NT,
    32,
    544,
    // The DACL: revision 2, 152 bytes and 5 rules.
    0x0098_0002,
    5,
];

/// Whether `handle` is a plain folder owned by Administrators whose protected
/// rules are exactly those proposed for the service with SID `S-1-5-80-` and
/// then `service`.
///
/// The caller must supply a synchronous handle with `READ_CONTROL` and
/// `FILE_READ_ATTRIBUTES` to a folder on a local NTFS disk. It must have opened
/// the folder unfollowed, with cloud placeholders exposed, under parents it
/// trusts, pinned it and established which folder it is. `service` must come
/// from a trusted source independent of the folder. Of all that, only that it is
/// an unmarked folder is checked.
pub fn matches(handle: BorrowedHandle<'_>, service: &[u32; 5]) -> bool {
    let Ok(attributes) = native::attributes(handle) else {
        return false;
    };
    let mut descriptor = [0; UNITS];
    let size = size_of_val(&descriptor) as u32;
    let mut bytes = 0;
    // SAFETY: `descriptor` is a live local of `size` bytes, aligned for a
    // self-relative descriptor, and the handle is borrowed open.
    let read = unsafe {
        GetKernelObjectSecurity(
            HANDLE(handle.as_raw_handle()),
            (OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION).0,
            Some(PSECURITY_DESCRIPTOR(descriptor.as_mut_ptr().cast())),
            size,
            &mut bytes,
        )
    };
    // A longer descriptor does not fit and fails the call.
    read.is_ok() && fits(attributes, bytes, &descriptor, service)
}

/// Whether the attributes and the descriptor, reported as `bytes` long, are
/// those of a folder set up for `service`.
fn fits(attributes: u32, bytes: u32, descriptor: &[u32; UNITS], service: &[u32; 5]) -> bool {
    let directory = FILE_ATTRIBUTE_DIRECTORY.0;
    attributes & (directory | MARKED) == directory
        && bytes as usize == BYTES
        && descriptor
            .strip_prefix(&HEADER)
            .is_some_and(|rules| only_expected(rules, service))
}

/// Whether `rules` are the five expected ones, in any order. All of them only
/// allow access, so their order changes nothing.
fn only_expected(mut rules: &[u32], service: &[u32; 5]) -> bool {
    let &[a, b, c, d, e] = service;
    // Each starts with its size in bytes, inheritance flags and type, 0 to
    // allow, from the high half down. Its rights and SID follow.
    let mut expected: [&[u32]; 5] = [
        // SYSTEM and Administrators: full access, inherited by everything.
        &[0x0014_0300, 0x001F_01FF, ONE_PART, NT, 18],
        &[0x0018_0300, 0x001F_01FF, TWO_PARTS, NT, 32, 544],
        // The service, on the folder alone: add files, read attributes and
        // permissions, and synchronize.
        &[0x0028_0000, 0x0012_0082, SIX_PARTS, NT, 80, a, b, c, d, e],
        // The service, on files inside alone: read, write and delete.
        &[0x0028_0900, 0x0013_019F, SIX_PARTS, NT, 80, a, b, c, d, e],
        // OWNER RIGHTS, on files inside alone: synchronize, which takes away
        // an owner's implicit right to change permissions.
        &[0x0014_0900, 0x0010_0000, ONE_PART, CREATOR, 4],
    ];
    // Together they are as long as `rules`, and each is used up once found, so
    // reaching the end means that every one was there once.
    while !rules.is_empty() {
        let found = expected
            .iter_mut()
            .find(|rule| !rule.is_empty() && rules.starts_with(rule));
        let Some(rule) = found else {
            return false;
        };
        rules = &rules[rule.len()..];
        *rule = &[];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::OpenOptions,
        os::windows::{fs::OpenOptionsExt, io::AsHandle},
    };
    use windows::Win32::Storage::FileSystem::{
        DELETE, FILE_ADD_FILE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
        READ_CONTROL, SYNCHRONIZE,
    };

    const SERVICE: [u32; 5] = [11, 22, 33, 44, 55];
    const FOLDER: u32 = FILE_ATTRIBUTE_DIRECTORY.0;

    /// A SID as Windows stores it.
    fn sid(authority: u8, parts: &[u32]) -> Vec<u8> {
        let mut sid = vec![1, parts.len() as u8, 0, 0, 0, 0, 0, authority];
        sid.extend(parts.iter().flat_map(|part| part.to_le_bytes()));
        sid
    }

    /// An allow rule as Windows stores it.
    fn allow(flags: u8, rights: u32, sid: &[u8]) -> Vec<u8> {
        let size = (8 + sid.len() as u16).to_le_bytes();
        let mut rule = vec![0, flags, size[0], size[1]];
        rule.extend(rights.to_le_bytes());
        rule.extend(sid);
        rule
    }

    /// The rules in the order measured for a folder made natively: SYSTEM,
    /// Administrators, the service's folder and file rules, OWNER RIGHTS.
    fn rules() -> [Vec<u8>; 5] {
        let service = sid(5, &[80, 11, 22, 33, 44, 55]);
        let folder = FILE_ADD_FILE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
        let file = FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE;
        [
            allow(3, FILE_ALL_ACCESS.0, &sid(5, &[18])),
            allow(3, FILE_ALL_ACCESS.0, &sid(5, &[32, 544])),
            allow(0, folder.0, &service),
            allow(9, file.0, &service),
            allow(9, SYNCHRONIZE.0, &sid(3, &[4])),
        ]
    }

    /// The descriptor holding `rules`, with zeros after it if it is short, and
    /// its size in bytes.
    fn descriptor(rules: &[Vec<u8>]) -> ([u32; UNITS], u32) {
        let owner = sid(5, &[32, 544]);
        let rules_size = rules.concat().len() as u16;
        let mut bytes = vec![1, 0, 0x04, 0x90];
        for offset in [20, 0, 0, 20 + owner.len() as u32] {
            bytes.extend(offset.to_le_bytes());
        }
        bytes.extend(owner);
        bytes.extend([2, 0]);
        bytes.extend((8 + rules_size).to_le_bytes());
        bytes.extend((rules.len() as u32).to_le_bytes());
        bytes.extend(rules.concat());
        let mut units = [0; UNITS];
        for (unit, bytes) in units.iter_mut().zip(bytes.as_chunks().0) {
            *unit = u32::from_le_bytes(*bytes);
        }
        (units, bytes.len() as u32)
    }

    #[test]
    fn accepts_the_expected_rules_in_any_order() {
        // As measured: made natively, the same reordered, and made by .NET.
        for order in [[0, 1, 2, 3, 4], [1, 0, 2, 3, 4], [4, 0, 1, 3, 2]] {
            let (units, bytes) = descriptor(&order.map(|index| rules()[index].clone()));
            assert_eq!(bytes, 188);
            assert!(fits(FOLDER, bytes, &units, &SERVICE), "{order:?}");
        }
    }

    /// Covers every field of the owner, header and rules.
    #[test]
    fn every_bit_of_the_descriptor_counts() {
        let (units, bytes) = descriptor(&rules());
        for bit in 0..BYTES * 8 {
            let mut changed = units;
            changed[bit / 32] ^= 1 << (bit % 32);
            assert!(!fits(FOLDER, bytes, &changed, &SERVICE), "bit {bit}");
        }
        assert!(fits(FOLDER, bytes, &units, &SERVICE));
    }

    #[test]
    fn every_part_of_the_service_counts() {
        let (units, bytes) = descriptor(&rules());
        for part in 0..5 {
            let mut other = SERVICE;
            other[part] += 1;
            assert!(!fits(FOLDER, bytes, &units, &other), "part {part}");
        }
    }

    #[test]
    fn each_rule_is_needed_exactly_once() {
        // Another expected rule of the same size in place of each of these.
        for (missing, repeated) in [(0, 4), (4, 0), (2, 3), (3, 2)] {
            let mut rules = rules();
            rules[missing] = rules[repeated].clone();
            let (units, bytes) = descriptor(&rules);
            assert_eq!(bytes, 188);
            assert!(!fits(FOLDER, bytes, &units, &SERVICE));
        }
        for missing in 0..5 {
            let mut rules = rules().to_vec();
            rules.remove(missing);
            let (units, bytes) = descriptor(&rules);
            assert!(!fits(FOLDER, bytes, &units, &SERVICE));
            // Even if the zeros after it were reported as part of it.
            assert!(!fits(FOLDER, 188, &units, &SERVICE));
        }
    }

    #[test]
    fn the_size_must_be_exact() {
        let (units, _) = descriptor(&rules());
        for bytes in [0, 184, 187, 189, 192, u32::MAX] {
            assert!(!fits(FOLDER, bytes, &units, &SERVICE), "{bytes} bytes");
        }
    }

    #[test]
    fn only_an_unmarked_folder_is_accepted() {
        let (units, bytes) = descriptor(&rules());
        let fits = |attributes| fits(attributes, bytes, &units, &SERVICE);
        assert!(fits(FOLDER | FILE_ATTRIBUTE_HIDDEN.0));
        assert!(!fits(0));
        assert!(!fits(FILE_ATTRIBUTE_ARCHIVE.0));
        for marker in (0..32).map(|bit| 1 << bit).filter(|bit| MARKED & bit != 0) {
            assert!(!fits(FOLDER | marker), "{marker:#x}");
        }
    }

    /// Reads a real folder, which has no rules for this made-up service, also
    /// through a handle that may not read its permissions.
    #[test]
    fn an_ordinary_folder_is_refused() {
        let exe = std::env::current_exe().unwrap();
        for access in [FILE_READ_ATTRIBUTES, FILE_READ_ATTRIBUTES | READ_CONTROL] {
            let folder = OpenOptions::new()
                .access_mode((access | SYNCHRONIZE).0)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(exe.parent().unwrap())
                .unwrap();
            let attributes = native::attributes(folder.as_handle()).unwrap();
            assert_eq!(attributes & (FOLDER | MARKED), FOLDER);
            assert!(!matches(folder.as_handle(), &SERVICE));
        }
    }
}

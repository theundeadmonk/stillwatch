//! Checking that a data folder, a data file made inside it, the owner lock or
//! the separate folder that holds the lock has the one owner and set of access
//! rules proposed for it and a future inventory writer.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`, and
//! nothing creates such a folder or file yet.
//!
//! A match describes what was read at that moment and nothing else. It is no
//! permission to use, change, replace or delete anything, and does not show
//! who had access before, what anyone can effectively do now, or that files
//! inside a folder are protected or safe. A refusal gives no reason and must
//! never lead to replacing data: only the encodings measured on Windows are
//! accepted, so an equivalent one may be refused. Nothing read is kept.

use crate::{candidates::MARKED, native};
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use windows::Win32::{
    Foundation::HANDLE,
    Security::{
        DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, GetFileInformationByHandle,
    },
};

/// Bytes in the only descriptor accepted for a data folder.
const BYTES: usize = 188;
/// The same in little-endian 32-bit units, which all its parts are aligned to.
const UNITS: usize = BYTES / size_of::<u32>();
/// Bytes and units in the only descriptor accepted for a data file.
const FILE_BYTES: usize = 164;
const FILE_UNITS: usize = FILE_BYTES / size_of::<u32>();
/// Bytes and units in the only descriptor accepted for the owner lock, and in
/// the only one accepted for its folder.
const LOCK_BYTES: usize = 128;
const LOCK_UNITS: usize = LOCK_BYTES / size_of::<u32>();

/// The first two units of a SID hold its revision, 1, then how many parts
/// follow, then its authority in six big-endian bytes. These are the first
/// unit for one, two and six parts, and the second for each authority.
const ONE_PART: u32 = 0x0101;
const TWO_PARTS: u32 = 0x0201;
const SIX_PARTS: u32 = 0x0601;
const CREATOR: u32 = 3 << 24;
const NT: u32 = 5 << 24;

/// Everything before a data folder's rules.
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
/// rules are exactly those proposed for the data folder of the service with SID
/// `S-1-5-80-` and then `service`. The owner lock's folder has other rules, which
/// `matches_lock_parent` checks.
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
    read_descriptor(handle)
        .is_some_and(|(descriptor, bytes)| fits(attributes, bytes, &descriptor, service))
}

/// Whether `handle` is a plain file with a single link, owned by the service
/// with SID `S-1-5-80-` and then `service`, whose rules are exactly those
/// measured on files which that service made in a folder `matches` accepts. It
/// may be a database or one of the files SQLite keeps beside it.
///
/// The caller must supply a synchronous handle with `READ_CONTROL` and
/// `FILE_READ_ATTRIBUTES` to the unnamed stream of a file on a local NTFS disk.
/// It must have opened the expected name unfollowed, with cloud placeholders
/// exposed, under parents it trusts and has pinned, and established through
/// this handle which file it is. `service` must come from a trusted source
/// independent of the file. Of all that, only that it is an unmarked file is
/// checked.
///
/// SQLite may be using the file. The caller must share reading, writing and
/// deleting, should not ask for access to the data, and should close the handle
/// soon, as a deleted file can remain until its last handle closes. The handle
/// keeps hold of the file but not of its name: the file can still be changed,
/// renamed or deleted at any time, so having no link left can be an ordinary
/// race.
///
/// The links are counted before the owner and rules are read, so the two may
/// describe different moments, and either call can block. A match does not show
/// that the file will keep a single link, what it contains, or that SQLite can
/// safely open it. A refusal does not mean that it is damaged.
pub fn matches_data_file(handle: BorrowedHandle<'_>, service: &[u32; 5]) -> bool {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `info` is a live local of the type the call fills, and the handle
    // is borrowed open.
    let read = unsafe { GetFileInformationByHandle(HANDLE(handle.as_raw_handle()), &mut info) };
    read.is_ok()
        && plain_file(&info)
        && read_descriptor(handle)
            .is_some_and(|(descriptor, bytes)| file_fits(bytes, &descriptor, service))
}

/// Whether `handle` is the plain folder with file ID `id` on the volume with
/// serial number `volume`, owned by Administrators, whose protected rules are
/// exactly those proposed for the folder that holds nothing but the owner lock
/// of the service with SID `S-1-5-80-` and then `service`. They grant that
/// service only reading the folder's attributes and permissions, and
/// synchronizing. A data folder has other rules, which `matches` checks.
///
/// The caller must supply a synchronous handle with `READ_CONTROL` and
/// `FILE_READ_ATTRIBUTES` to a folder on a local NTFS disk. It must have opened
/// the folder unfollowed, with cloud placeholders exposed, under parents it
/// trusts. `volume`, `id` and `service` must come from a trusted source
/// independent of the folder.
///
/// The folder's attributes, volume, ID, owner and rules are checked. Its disk
/// and file system, how it was opened, its parents, and where `volume`, `id` and
/// `service` came from are not, and remain up to the caller. A match does not
/// show where the folder is or, as IDs can be reused, who made it.
///
/// The attributes and ID are read together, before the owner and rules, so the
/// two reads may describe different moments, and either call can block.
pub fn matches_lock_parent(
    handle: BorrowedHandle<'_>,
    volume: u32,
    id: u64,
    service: &[u32; 5],
) -> bool {
    let Ok(found) = native::identity(handle) else {
        return false;
    };
    read_descriptor(handle).is_some_and(|(descriptor, bytes)| {
        parent_fits(found, bytes, &descriptor, volume, id, service)
    })
}

/// Whether `handle` is owned by Administrators and has exactly the protected
/// rules proposed for the owner lock of the service with SID `S-1-5-80-` and then
/// `service`, which may only read it.
///
/// Only the owner and rules are checked. The caller must supply the handle that
/// holds the lock, synchronous and with `READ_CONTROL`, and must have
/// established through it that it is the expected plain file. `service` must
/// come from a trusted source independent of the file. The call can block.
pub fn matches_owner_lock(handle: BorrowedHandle<'_>, service: &[u32; 5]) -> bool {
    read_descriptor(handle)
        .is_some_and(|(descriptor, bytes)| lock_fits(Lock::File, bytes, &descriptor, service))
}

/// Reads the owner and rules of `handle`, and the size reported for them in
/// bytes. `None` if that fails, as it does if they need more than `N` units.
fn read_descriptor<const N: usize>(handle: BorrowedHandle<'_>) -> Option<([u32; N], u32)> {
    let mut descriptor = [0; N];
    let size = size_of_val(&descriptor) as u32;
    let mut bytes = 0;
    // SAFETY: `descriptor` is a live local of `size` bytes, aligned for a
    // self-relative descriptor, and the handle is borrowed open.
    unsafe {
        GetKernelObjectSecurity(
            HANDLE(handle.as_raw_handle()),
            (OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION).0,
            Some(PSECURITY_DESCRIPTOR(descriptor.as_mut_ptr().cast())),
            size,
            &mut bytes,
        )
    }
    .ok()?;
    Some((descriptor, bytes))
}

/// Whether `attributes` are those of an unmarked folder.
fn plain_folder(attributes: u32) -> bool {
    let directory = FILE_ATTRIBUTE_DIRECTORY.0;
    attributes & (directory | MARKED) == directory
}

/// Whether the attributes and the descriptor, reported as `bytes` long, are
/// those of a data folder set up for `service`.
fn fits(attributes: u32, bytes: u32, descriptor: &[u32; UNITS], service: &[u32; 5]) -> bool {
    plain_folder(attributes)
        && bytes as usize == BYTES
        && descriptor
            .strip_prefix(&HEADER)
            .is_some_and(|rules| only_expected(rules, service))
}

/// Whether `rules` are the five expected for a data folder.
fn only_expected(rules: &[u32], service: &[u32; 5]) -> bool {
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
    each_once(rules, &mut expected)
}

/// Whether `info` is that of an unmarked file with a single link.
fn plain_file(info: &BY_HANDLE_FILE_INFORMATION) -> bool {
    info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY.0 | MARKED) == 0 && info.nNumberOfLinks == 1
}

/// Whether the descriptor, reported as `bytes` long, is that of a data file
/// made by `service`.
fn file_fits(bytes: u32, descriptor: &[u32; FILE_UNITS], service: &[u32; 5]) -> bool {
    let &[a, b, c, d, e] = service;
    let header = [
        // Revision 1 and control 0x8004: self-relative, with a DACL.
        0x8004_0001,
        // Offsets of the owner, group, SACL and DACL. Never followed.
        20,
        0,
        0,
        52,
        // The owner, the service.
        SIX_PARTS,
        NT,
        80,
        a,
        b,
        c,
        d,
        e,
        // The DACL: revision 2, 112 bytes and 4 rules.
        0x0070_0002,
        4,
    ];
    // Laid out as a folder's, all without flags.
    let mut expected: [&[u32]; 4] = [
        // SYSTEM and Administrators: full access.
        &[0x0014_0000, 0x001F_01FF, ONE_PART, NT, 18],
        &[0x0018_0000, 0x001F_01FF, TWO_PARTS, NT, 32, 544],
        // The service: read, write and delete.
        &[0x0028_0000, 0x0013_019F, SIX_PARTS, NT, 80, a, b, c, d, e],
        // OWNER RIGHTS: synchronize, which takes away the service's implicit
        // right as owner to change permissions.
        &[0x0014_0000, 0x0010_0000, ONE_PART, CREATOR, 4],
    ];
    bytes as usize == FILE_BYTES
        && descriptor
            .strip_prefix(&header)
            .is_some_and(|rules| each_once(rules, &mut expected))
}

/// What is set up for the owner lock. Only the service's rights differ.
#[derive(Clone, Copy, Debug)]
enum Lock {
    /// The folder that holds the lock file.
    Folder,
    /// The lock file itself.
    File,
}

/// Whether what was `found` and the descriptor, reported as `bytes` long, are
/// those of the owner lock's folder set up for `service`, with the usable ID `id`
/// on `volume`.
fn parent_fits(
    found: native::Identity,
    bytes: u32,
    descriptor: &[u32; LOCK_UNITS],
    volume: u32,
    id: u64,
    service: &[u32; 5],
) -> bool {
    plain_folder(found.attributes)
        && found.volume == volume
        && found.id == id
        && id != 0
        && id != u64::MAX
        && lock_fits(Lock::Folder, bytes, descriptor, service)
}

/// Whether the descriptor, reported as `bytes` long, is that of `lock` set up
/// for `service`.
fn lock_fits(lock: Lock, bytes: u32, descriptor: &[u32; LOCK_UNITS], service: &[u32; 5]) -> bool {
    let &[a, b, c, d, e] = service;
    // Read attributes and permissions, and synchronize. The file also lets its
    // data be read, with the bit that would allow listing on a folder.
    let rights = match lock {
        Lock::Folder => 0x0012_0080,
        Lock::File => 0x0012_0081,
    };
    let header = [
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
        // The DACL: revision 2, 92 bytes and 3 rules.
        0x005C_0002,
        3,
    ];
    // Laid out as a folder's, all without flags.
    let mut expected: [&[u32]; 3] = [
        // SYSTEM and Administrators: full access.
        &[0x0014_0000, 0x001F_01FF, ONE_PART, NT, 18],
        &[0x0018_0000, 0x001F_01FF, TWO_PARTS, NT, 32, 544],
        // The service.
        &[0x0028_0000, rights, SIX_PARTS, NT, 80, a, b, c, d, e],
    ];
    bytes as usize == LOCK_BYTES
        && descriptor
            .strip_prefix(&header)
            .is_some_and(|rules| each_once(rules, &mut expected))
}

/// Whether `rules` are exactly the `expected` ones, in any order. All of them
/// only allow access, so their order changes nothing.
fn each_once(mut rules: &[u32], expected: &mut [&[u32]]) -> bool {
    // Each is used up once found, so none may be left at the end.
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
    expected.iter().all(|rule| rule.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::OpenOptions,
        os::windows::{fs::OpenOptionsExt, io::AsHandle},
    };
    use windows::Win32::Storage::FileSystem::{
        DELETE, FILE_ACCESS_RIGHTS, FILE_ADD_FILE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_ARCHIVE,
        FILE_ATTRIBUTE_HIDDEN, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, READ_CONTROL, SYNCHRONIZE,
    };

    const SERVICE: [u32; 5] = [11, 22, 33, 44, 55];
    const FOLDER: u32 = FILE_ATTRIBUTE_DIRECTORY.0;
    /// A made-up volume and folder on it, with both halves of the ID in use.
    const VOLUME: u32 = 7;
    const ID: u64 = 0x0005_0000_0000_1234;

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

    /// The folder's descriptor holding `rules`, as `encode` returns it.
    fn descriptor(rules: &[Vec<u8>]) -> ([u32; UNITS], u32) {
        encode(0x9004, &sid(5, &[32, 544]), rules)
    }

    /// A descriptor in `N` units, with zeros after it if it is short, and its
    /// size in bytes.
    fn encode<const N: usize>(control: u16, owner: &[u8], rules: &[Vec<u8>]) -> ([u32; N], u32) {
        let rules_size = rules.concat().len() as u16;
        let mut bytes = vec![1, 0];
        bytes.extend(control.to_le_bytes());
        for offset in [20, 0, 0, 20 + owner.len() as u32] {
            bytes.extend(offset.to_le_bytes());
        }
        bytes.extend(owner);
        bytes.extend([2, 0]);
        bytes.extend((8 + rules_size).to_le_bytes());
        bytes.extend((rules.len() as u32).to_le_bytes());
        bytes.extend(rules.concat());
        let mut units = [0; N];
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
        let (data, data_bytes) = descriptor(&rules());
        let (parent, parent_bytes) = lock_descriptor(&lock_rules(Lock::Folder));
        let accepted = |attributes| {
            let found = native::Identity {
                attributes,
                volume: VOLUME,
                id: ID,
            };
            [
                fits(attributes, data_bytes, &data, &SERVICE),
                parent_fits(found, parent_bytes, &parent, VOLUME, ID, &SERVICE),
            ]
        };
        assert_eq!(accepted(FOLDER), [true; 2]);
        assert_eq!(accepted(FOLDER | FILE_ATTRIBUTE_HIDDEN.0), [true; 2]);
        assert_eq!(accepted(0), [false; 2]);
        assert_eq!(accepted(FILE_ATTRIBUTE_ARCHIVE.0), [false; 2]);
        for marker in (0..32).map(|bit| 1 << bit).filter(|bit| MARKED & bit != 0) {
            assert_eq!(accepted(FOLDER | marker), [false; 2], "{marker:#x}");
        }
    }

    /// Everything else about the folder is as expected, as it would be for
    /// another folder set up for the same service.
    #[test]
    fn only_the_expected_lock_folder_is_accepted() {
        let (units, bytes) = lock_descriptor(&lock_rules(Lock::Folder));
        let accepted = |(found_volume, found_id), (volume, id)| {
            let found = native::Identity {
                attributes: FOLDER,
                volume: found_volume,
                id: found_id,
            };
            parent_fits(found, bytes, &units, volume, id, &SERVICE)
        };
        let expected = (VOLUME, ID);
        assert!(accepted(expected, expected));
        // The volume and each half of the ID count.
        for other in [(VOLUME + 1, ID), (VOLUME, ID ^ 1), (VOLUME, ID ^ 1 << 32)] {
            assert!(!accepted(other, expected), "{other:x?}");
            assert!(accepted(other, other), "{other:x?}");
        }
        // Unusable IDs never match, even each other.
        for id in [0, u64::MAX] {
            assert!(!accepted((VOLUME, id), (VOLUME, id)), "{id:#x}");
        }
    }

    /// Reads a real folder, which has no rules for this made-up service, also
    /// through a handle that may not read its permissions. The ID expected is
    /// the right one, so only the permissions are at fault.
    #[test]
    fn an_ordinary_folder_is_refused() {
        let exe = std::env::current_exe().unwrap();
        for access in [FILE_READ_ATTRIBUTES, FILE_READ_ATTRIBUTES | READ_CONTROL] {
            let folder = OpenOptions::new()
                .access_mode((access | SYNCHRONIZE).0)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(exe.parent().unwrap())
                .unwrap();
            let handle = folder.as_handle();
            let found = native::identity(handle).unwrap();
            assert_eq!(found.attributes & (FOLDER | MARKED), FOLDER);
            assert!(![0, u64::MAX].contains(&found.id));
            assert!(!matches(handle, &SERVICE));
            assert!(!matches_lock_parent(
                handle,
                found.volume,
                found.id,
                &SERVICE
            ));
        }
    }

    /// The SID of the service with these last parts.
    fn service_sid([a, b, c, d, e]: [u32; 5]) -> Vec<u8> {
        sid(5, &[80, a, b, c, d, e])
    }

    /// The rules measured on a file made by `service`: SYSTEM, Administrators,
    /// the service, OWNER RIGHTS.
    fn file_rules(service: [u32; 5]) -> [Vec<u8>; 4] {
        let file = FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE;
        [
            allow(0, FILE_ALL_ACCESS.0, &sid(5, &[18])),
            allow(0, FILE_ALL_ACCESS.0, &sid(5, &[32, 544])),
            allow(0, file.0, &service_sid(service)),
            allow(0, SYNCHRONIZE.0, &sid(3, &[4])),
        ]
    }

    /// A file's descriptor, as `encode` returns it.
    fn file_descriptor(owner: [u32; 5], rules: &[Vec<u8>]) -> ([u32; FILE_UNITS], u32) {
        encode(0x8004, &service_sid(owner), rules)
    }

    #[test]
    fn accepts_a_file_as_measured() {
        // Made in a folder made natively, by .NET, and natively reordered.
        for order in [[0, 1, 2, 3], [3, 0, 1, 2], [1, 0, 2, 3]] {
            let rules = order.map(|index| file_rules(SERVICE)[index].clone());
            let (units, bytes) = file_descriptor(SERVICE, &rules);
            assert_eq!(bytes, 164);
            assert!(file_fits(bytes, &units, &SERVICE), "{order:?}");
        }
    }

    /// Tries every choice of up to four rules in every order, under the header
    /// of a complete descriptor, so that only the rules can be refused.
    #[test]
    fn each_file_rule_is_needed_exactly_once_in_any_order() {
        let mut choices = file_rules(SERVICE).to_vec();
        let (complete, bytes) = file_descriptor(SERVICE, &choices);
        // The fifth choice leaves a rule out.
        choices.push(Vec::new());
        let mut accepted = 0;
        for number in 0..5_usize.pow(4) {
            let mut order = [1, 5, 25, 125].map(|place| number / place % 5);
            let rules = order.map(|index| choices[index].clone());
            let (mut units, _) = file_descriptor(SERVICE, &rules);
            units[..15].copy_from_slice(&complete[..15]);
            let fits = file_fits(bytes, &units, &SERVICE);
            order.sort_unstable();
            assert_eq!(fits, order == [0, 1, 2, 3], "{number}");
            accepted += usize::from(fits);
        }
        assert_eq!(accepted, 24);
    }

    /// Covers every field of the owner, header and rules.
    #[test]
    fn every_bit_of_a_file_descriptor_counts() {
        let (units, bytes) = file_descriptor(SERVICE, &file_rules(SERVICE));
        for bit in 0..FILE_BYTES * 8 {
            let mut changed = units;
            changed[bit / 32] ^= 1 << (bit % 32);
            assert!(!file_fits(bytes, &changed, &SERVICE), "bit {bit}");
        }
        assert!(file_fits(bytes, &units, &SERVICE));
    }

    #[test]
    fn a_file_must_belong_and_be_granted_to_the_same_expected_service() {
        for part in 0..5 {
            let mut other = SERVICE;
            other[part] += 1;
            for owner in [SERVICE, other] {
                for granted in [SERVICE, other] {
                    let (units, bytes) = file_descriptor(owner, &file_rules(granted));
                    for expected in [SERVICE, other] {
                        assert_eq!(
                            file_fits(bytes, &units, &expected),
                            owner == expected && granted == expected,
                            "part {part}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn the_size_of_a_file_descriptor_must_be_exact() {
        let (units, _) = file_descriptor(SERVICE, &file_rules(SERVICE));
        for bytes in [0, 160, 163, 165, 168, 188, u32::MAX] {
            assert!(!file_fits(bytes, &units, &SERVICE), "{bytes} bytes");
        }
    }

    #[test]
    fn only_an_unmarked_file_with_one_link_is_accepted() {
        let plain = |attributes, links| {
            plain_file(&BY_HANDLE_FILE_INFORMATION {
                dwFileAttributes: attributes,
                nNumberOfLinks: links,
                ..Default::default()
            })
        };
        let archive = FILE_ATTRIBUTE_ARCHIVE.0;
        assert!(plain(archive, 1));
        assert!(plain(archive | FILE_ATTRIBUTE_HIDDEN.0, 1));
        // The last link can be gone while the file is still open.
        for links in [0, 2, u32::MAX] {
            assert!(!plain(archive, links), "{links} links");
        }
        for refused in (0..32)
            .map(|bit| 1 << bit)
            .filter(|bit| (FOLDER | MARKED) & bit != 0)
        {
            assert!(!plain(archive | refused, 1), "{refused:#x}");
        }
    }

    /// Reads a real file, which has no rules for this made-up service, also
    /// through a handle that may not read its permissions.
    #[test]
    fn an_ordinary_file_is_refused() {
        let exe = std::env::current_exe().unwrap();
        for access in [FILE_READ_ATTRIBUTES, FILE_READ_ATTRIBUTES | READ_CONTROL] {
            // Shares reading, writing and deleting by default.
            let file = OpenOptions::new()
                .access_mode((access | SYNCHRONIZE).0)
                .open(&exe)
                .unwrap();
            let handle = file.as_handle();
            assert_eq!(native::attributes(handle).unwrap() & (FOLDER | MARKED), 0);
            assert!(!matches_data_file(handle, &SERVICE));
        }
    }

    const LOCKS: [Lock; 2] = [Lock::Folder, Lock::File];

    /// What the service may do with the lock's folder or file.
    fn lock_rights(lock: Lock) -> FILE_ACCESS_RIGHTS {
        let folder = FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
        match lock {
            Lock::Folder => folder,
            Lock::File => folder | FILE_READ_DATA,
        }
    }

    /// The rules proposed for the lock of `SERVICE`: SYSTEM, Administrators, the
    /// service.
    fn lock_rules(lock: Lock) -> [Vec<u8>; 3] {
        [
            allow(0, FILE_ALL_ACCESS.0, &sid(5, &[18])),
            allow(0, FILE_ALL_ACCESS.0, &sid(5, &[32, 544])),
            allow(0, lock_rights(lock).0, &service_sid(SERVICE)),
        ]
    }

    /// The descriptor of the lock's folder or file, as `encode` returns it.
    fn lock_descriptor(rules: &[Vec<u8>]) -> ([u32; LOCK_UNITS], u32) {
        encode(0x9004, &sid(5, &[32, 544]), rules)
    }

    /// Tries every choice of up to three rules in every order, under the header
    /// of a complete descriptor, so that only the rules can be refused.
    #[test]
    fn each_lock_rule_is_needed_exactly_once_in_any_order() {
        for lock in LOCKS {
            let mut choices = lock_rules(lock).to_vec();
            let (complete, bytes) = lock_descriptor(&choices);
            assert_eq!(bytes, 128);
            // The fourth choice leaves a rule out.
            choices.push(Vec::new());
            let mut accepted = 0;
            for number in 0..4_usize.pow(3) {
                let mut order = [1, 4, 16].map(|place| number / place % 4);
                let rules = order.map(|index| choices[index].clone());
                let (mut units, _) = lock_descriptor(&rules);
                units[..11].copy_from_slice(&complete[..11]);
                let fits = lock_fits(lock, bytes, &units, &SERVICE);
                order.sort_unstable();
                assert_eq!(fits, order == [0, 1, 2], "{lock:?} {number}");
                accepted += usize::from(fits);
            }
            assert_eq!(accepted, 6);
        }
    }

    /// Covers every field of the owner, header and rules.
    #[test]
    fn every_bit_of_a_lock_descriptor_counts() {
        for lock in LOCKS {
            let (units, bytes) = lock_descriptor(&lock_rules(lock));
            for bit in 0..LOCK_BYTES * 8 {
                let mut changed = units;
                changed[bit / 32] ^= 1 << (bit % 32);
                assert!(
                    !lock_fits(lock, bytes, &changed, &SERVICE),
                    "{lock:?} bit {bit}"
                );
            }
            assert!(lock_fits(lock, bytes, &units, &SERVICE));
        }
    }

    #[test]
    fn a_lock_must_be_granted_to_the_expected_service() {
        for lock in LOCKS {
            let (units, bytes) = lock_descriptor(&lock_rules(lock));
            for part in 0..5 {
                let mut other = SERVICE;
                other[part] += 1;
                assert!(
                    !lock_fits(lock, bytes, &units, &other),
                    "{lock:?} part {part}"
                );
            }
        }
    }

    /// The folder must not allow listing, nor the file lack reading. Generic
    /// read also allows reading extended attributes, which neither needs.
    #[test]
    fn a_lock_granting_other_rights_is_refused() {
        for (lock, other) in [(Lock::Folder, Lock::File), (Lock::File, Lock::Folder)] {
            for rights in [lock_rights(other), FILE_GENERIC_READ] {
                let mut rules = lock_rules(lock);
                rules[2] = allow(0, rights.0, &service_sid(SERVICE));
                let (units, bytes) = lock_descriptor(&rules);
                assert_eq!(bytes, 128);
                assert!(
                    !lock_fits(lock, bytes, &units, &SERVICE),
                    "{lock:?} {rights:?}"
                );
            }
        }
    }

    #[test]
    fn the_size_of_a_lock_descriptor_must_be_exact() {
        for lock in LOCKS {
            let (units, _) = lock_descriptor(&lock_rules(lock));
            for bytes in [0, 124, 127, 129, 132, 164, u32::MAX] {
                assert!(
                    !lock_fits(lock, bytes, &units, &SERVICE),
                    "{lock:?} {bytes} bytes"
                );
            }
        }
    }
}

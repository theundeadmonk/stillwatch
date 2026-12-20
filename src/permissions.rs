//! Reads one executable's own permissions (DACL) in `--file-permissions` mode
//! and looks only for broad write or append grants. In `--permissions` mode
//! the DACL of the folder it was opened through is also read, and the two are
//! checked for broad grants that could together replace the file.
//!
//! Each descriptor comes from one `GetKernelObjectSecurity` call on the
//! handle that was inspected or the folder handle it was opened through,
//! after both disk-device and persistent ACL checks on that handle. It is then decoded as bytes by a narrow reader of
//! the self-relative layout in Microsoft's MS-DTYP sections 2.4.2 (SID),
//! 2.4.4 (ACE), 2.4.5 (ACL) and 2.4.6 (security descriptor). Anything outside
//! the supported subset is reported as unknown, never as a partial result.
//!
//! The result is evidence about rules in the ACL, not about who can actually
//! write or replace the file: tokens, group membership, integrity levels,
//! the owner, ancestor folders, attributes, locks and other policy are not
//! considered.

use crate::pe::{le16, le32};
use std::{
    fs::File,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle},
};
use windows::{
    Wdk::Storage::FileSystem::{FileFsDeviceInformation, NtQueryVolumeInformationFile},
    Win32::{
        Foundation::{HANDLE, STATUS_SUCCESS},
        Security::{DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, PSECURITY_DESCRIPTOR},
        Storage::FileSystem::{FILE_DEVICE_DISK, GetVolumeInformationByHandleW},
        System::IO::IO_STATUS_BLOCK,
    },
};

/// What a file's DACL shows about broad write or append grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permissions {
    /// Everyone, Authenticated Users or BUILTIN\Users is allowed to
    /// overwrite the file's data, and no deny rule removes it.
    Write,
    /// As `Write`, but only appending is allowed.
    Append,
    /// The descriptor has no DACL at all, which places no restriction.
    Unrestricted,
    /// The permissions could not be read or decoded within the supported
    /// subset, or applicable deny rules remove every tracked right that
    /// the broad grants give.
    Unknown,
    /// No broad write or append grant was found among the rules checked.
    NoMatch,
}

impl Permissions {
    /// Fixed printable ASCII text for the output cell.
    pub fn label(self) -> &'static str {
        match self {
            Self::Write => "warning: broad file write grant",
            Self::Append => "warning: broad append grant",
            Self::Unrestricted => "warning: unrestricted file DACL",
            Self::Unknown => "file permissions unknown",
            Self::NoMatch => "no matching broad file grant",
        }
    }
}

/// What a folder's and its file's DACLs show about broad grants that could
/// together replace the file: adding a file to the folder, and deleting the
/// file through the folder or through the file's own DACL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replacement {
    /// The same one of Everyone, Authenticated Users or BUILTIN\Users is
    /// allowed to add files to the folder and, without a conflicting deny
    /// or conditional rule, to delete the file by either route.
    Grants,
    /// No broad group is allowed to add files to the folder, or none is
    /// allowed to delete the file by either route.
    NoMatch,
    /// The evidence was unavailable, unsupported or not conclusive.
    Unknown,
}

impl Replacement {
    /// Fixed printable ASCII text for the output cell.
    pub fn label(self) -> &'static str {
        match self {
            Self::Grants => "warning: broad replacement grants",
            Self::NoMatch => "no matching broad replacement grants",
            Self::Unknown => "replacement permissions unknown",
        }
    }
}

/// FILE_FS_DEVICE_INFORMATION: DeviceType then Characteristics.
#[repr(C)]
#[derive(Default)]
struct DeviceInfo {
    device_type: u32,
    characteristics: u32,
}

/// FILE_REMOTE_DEVICE, from wdm.h (`_FILE_FS_DEVICE_INFORMATION` and
/// `DEVICE_OBJECT` Characteristics): the device is remote.
const FILE_REMOTE_DEVICE: u32 = 0x10;
/// FILE_PERSISTENT_ACLS, from winnt.h (`GetVolumeInformationByHandleW`
/// file system flags): the file system preserves and enforces ACLs.
const FILE_PERSISTENT_ACLS: u32 = 0x8;

/// True only for a successful, complete reply naming a disk device that is
/// not marked remote.
fn disk_reply(succeeded: bool, returned: usize, info: &DeviceInfo) -> bool {
    succeeded
        && returned == size_of::<DeviceInfo>()
        && info.device_type == FILE_DEVICE_DISK.0
        && info.characteristics & FILE_REMOTE_DEVICE == 0
}

/// True if the open handle's volume reports a local disk device. Only a
/// filter: a disk can still be virtual or backed by remote storage.
pub fn local_disk(handle: BorrowedHandle<'_>) -> bool {
    let mut info = DeviceInfo::default();
    let mut io_status = IO_STATUS_BLOCK::default();
    // The buffer is a local two-u32 FILE_FS_DEVICE_INFORMATION of the size
    // passed, and the handle is open for synchronous I/O.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            HANDLE(handle.as_raw_handle()),
            &mut io_status,
            (&raw mut info).cast(),
            size_of::<DeviceInfo>() as u32,
            FileFsDeviceInformation,
        )
    };
    disk_reply(status == STATUS_SUCCESS, io_status.Information, &info)
}

/// True if the handle's volume reports a local disk that keeps persistent
/// ACLs. The handle must be open for synchronous I/O.
fn acl_disk(handle: BorrowedHandle<'_>) -> bool {
    local_disk(handle) && persistent_acls(handle)
}

/// True if the open file's volume reports persistent ACLs. Only the flags
/// are requested.
fn persistent_acls(handle: BorrowedHandle<'_>) -> bool {
    let mut flags = 0;
    // Only the flags output is passed; it is a local u32. The handle is open.
    let read = unsafe {
        GetVolumeInformationByHandleW(
            HANDLE(handle.as_raw_handle()),
            None,
            None,
            None,
            Some(&mut flags),
            None,
        )
    };
    read.is_ok() && flags & FILE_PERSISTENT_ACLS != 0
}

/// Largest descriptor read; a larger one is unknown.
const MAX_DESCRIPTOR: usize = 4096;
/// Size of a self-relative security descriptor header.
const HEADER: usize = 20;

/// Storage aligned for a native security descriptor.
#[repr(C, align(8))]
struct Descriptor([u8; MAX_DESCRIPTOR]);

#[cfg(test)]
thread_local! {
    /// Calls to `GetKernelObjectSecurity` on this thread.
    pub static READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Assesses the DACL of `file`, which must have been opened with
/// READ_CONTROL. The handle's volume is checked again first, and the
/// descriptor is read once into fixed storage, never retried or resized.
pub fn assess(file: &File) -> Permissions {
    let handle = file.as_handle();
    if !acl_disk(handle) {
        return Permissions::Unknown;
    }
    read(handle).map_or(Permissions::Unknown, |rules| rules.direct())
}

/// Assesses `file` like `assess`, and the broad replacement grants of it and
/// `folder`, the folder it was opened through. Both are unknown unless the
/// file's handle is on a local disk with persistent ACLs. The file's DACL is
/// read only if `readable`, its handle having READ_CONTROL; the folder's
/// only if given, which needs READ_CONTROL and synchronous I/O, and its own
/// volume checks pass. Each is read at most once, the file's first.
pub fn assess_both(
    file: &File,
    readable: bool,
    folder: Option<BorrowedHandle<'_>>,
) -> (Permissions, Replacement) {
    let handle = file.as_handle();
    if !acl_disk(handle) {
        return (Permissions::Unknown, Replacement::Unknown);
    }
    let file = if readable { read(handle) } else { None };
    let folder = folder.filter(|&folder| acl_disk(folder)).and_then(read);
    let direct = file.map_or(Permissions::Unknown, |rules| rules.direct());
    (direct, replacement(folder, file))
}

/// Reads the DACL through `handle`, open with READ_CONTROL, once into fixed
/// storage, and decodes it. `None` if it could not be read or decoded.
fn read(handle: BorrowedHandle<'_>) -> Option<Rules> {
    #[cfg(test)]
    READS.set(READS.get() + 1);
    let mut buffer = Descriptor([0; MAX_DESCRIPTOR]);
    let mut needed = 0;
    // The buffer is local, aligned and of the size passed; only the DACL is
    // requested, and the handle is open with READ_CONTROL.
    let read = unsafe {
        GetKernelObjectSecurity(
            HANDLE(handle.as_raw_handle()),
            DACL_SECURITY_INFORMATION.0,
            Some(PSECURITY_DESCRIPTOR(buffer.0.as_mut_ptr().cast())),
            MAX_DESCRIPTOR as u32,
            &mut needed,
        )
    };
    read.ok()?;
    decode(buffer.0.get(..needed as usize)?)
}

/// SE_DACL_PRESENT and SE_SELF_RELATIVE, both required.
const REQUIRED: u16 = 0x0004 | 0x8000;
/// Control bits also accepted: SE_DACL_DEFAULTED, SE_DACL_AUTO_INHERIT_REQ,
/// SE_DACL_AUTO_INHERITED and SE_DACL_PROTECTED.
const ACCEPTED: u16 = REQUIRED | 0x0008 | 0x0100 | 0x0400 | 0x1000;
/// Most ACEs decoded in one ACL.
const MAX_ACES: usize = 128;
/// ACE flags: object and container inherit, no propagate, inherit only, inherited.
const ACE_FLAGS: u8 = 0x1F;
const INHERIT_ONLY: u8 = 0x08;
const ACCESS_ALLOWED: u8 = 0;
const ACCESS_DENIED: u8 = 1;
const ACCESS_ALLOWED_CALLBACK: u8 = 9;
/// FILE_WRITE_DATA and FILE_APPEND_DATA on a file.
const WRITE: u32 = 0x2;
const APPEND: u32 = 0x4;
/// FILE_ADD_FILE and FILE_DELETE_CHILD on a folder. Adding a file shares
/// its bit with FILE_WRITE_DATA.
const ADD_FILE: u32 = 0x2;
const DELETE_CHILD: u32 = 0x40;
/// The standard DELETE right, on the file.
const DELETE: u32 = 0x1_0000;
/// Every right whose rules are collected.
const TRACKED: u32 = WRITE | APPEND | DELETE_CHILD | DELETE;
/// GENERIC_ALL, GENERIC_EXECUTE, GENERIC_WRITE, GENERIC_READ and
/// MAXIMUM_ALLOWED: bits whose file meaning is not fixed in a stored ACE.
const AMBIGUOUS: u32 = 0xF000_0000 | 0x0200_0000;

/// Everyone (S-1-1-0), Authenticated Users (S-1-5-11) and BUILTIN\Users
/// (S-1-5-32-545), as binary SIDs.
const BROAD: [&[u8]; 3] = [
    &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0],
    &[1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0],
    &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 0x02, 0, 0],
];

/// Returns the valid revision 1 SID at the start of `bytes`, of 1 to 15
/// subauthorities.
fn sid(bytes: &[u8]) -> Option<&[u8]> {
    let count = usize::from(*bytes.get(1)?);
    if bytes.first() != Some(&1) || !(1..=15).contains(&count) {
        return None;
    }
    bytes.get(..8 + 4 * count)
}

/// Classifies a self-relative security descriptor returned for a DACL-only
/// query. Pure: reads only the given bytes.
#[cfg(test)]
fn classify(descriptor: &[u8]) -> Permissions {
    decode(descriptor).map_or(Permissions::Unknown, |rules| rules.direct())
}

/// The applicable rules of one DACL for the tracked rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rules {
    /// Tracked rights allowed to each entry of `BROAD`, in order.
    granted: [u32; 3],
    /// Tracked rights in an applicable deny rule for any subject.
    denied: u32,
    /// Tracked rights in an applicable conditional allow rule for any
    /// subject, whose condition is never evaluated.
    conditional: u32,
    /// The descriptor has no DACL, which allows everything to everyone.
    null: bool,
}

impl Rules {
    /// The file's own broad write or append grants.
    fn direct(&self) -> Permissions {
        let rights = WRITE | APPEND;
        let granted = (self.granted[0] | self.granted[1] | self.granted[2]) & rights;
        let remaining = granted & !self.denied;
        if self.null {
            Permissions::Unrestricted
        } else if self.conditional & rights != 0 {
            Permissions::Unknown
        } else if remaining & WRITE != 0 {
            Permissions::Write
        } else if remaining & APPEND != 0 {
            Permissions::Append
        } else if granted != 0 {
            Permissions::Unknown
        } else {
            Permissions::NoMatch
        }
    }

    /// The broad subjects allowed `right`, one bit per entry of `BROAD`, or
    /// `None` if a conditional rule touches it or a deny rule for any
    /// subject overlaps a broad grant of it.
    fn allowed(&self, right: u32) -> Option<u8> {
        let subjects = (0..BROAD.len())
            .filter(|&at| self.granted[at] & right != 0)
            .fold(0, |set, at| set | 1 << at);
        let unclear = self.conditional & right != 0 || (subjects != 0 && self.denied & right != 0);
        (!unclear).then_some(subjects)
    }
}

/// Whether the same broad subject may add a file to `folder` and delete the
/// file through `folder` or through its own DACL, `file`. `None` is a DACL
/// that could not be read or decoded. Pure.
fn replacement(folder: Option<Rules>, file: Option<Rules>) -> Replacement {
    let Some(add) = folder.and_then(|rules| rules.allowed(ADD_FILE)) else {
        return Replacement::Unknown;
    };
    let child = folder.and_then(|rules| rules.allowed(DELETE_CHILD));
    let delete = file.and_then(|rules| rules.allowed(DELETE));
    if add == 0 {
        Replacement::NoMatch
    } else if add & (child.unwrap_or(0) | delete.unwrap_or(0)) != 0 {
        Replacement::Grants
    } else if child == Some(0) && delete == Some(0) {
        Replacement::NoMatch
    } else {
        Replacement::Unknown
    }
}

fn decode(sd: &[u8]) -> Option<Rules> {
    let control = le16(sd, 2)?;
    if sd.len() < HEADER
        || sd[0] != 1
        || sd[1] != 0
        || control & REQUIRED != REQUIRED
        || control & !ACCEPTED != 0
        || le32(sd, 4)? != 0
        || le32(sd, 8)? != 0
        || le32(sd, 12)? != 0
    {
        return None;
    }
    let offset = le32(sd, 16)? as usize;
    if offset == 0 {
        return Some(Rules {
            granted: [TRACKED; 3],
            denied: 0,
            conditional: 0,
            null: true,
        });
    }
    if offset < HEADER || !offset.is_multiple_of(4) {
        return None;
    }
    let acl = sd.get(offset..)?;
    let size = usize::from(le16(acl, 2)?);
    let count = usize::from(le16(acl, 4)?);
    if !matches!(acl.first(), Some(2 | 4))
        || acl.get(1) != Some(&0)
        || le16(acl, 6)? != 0
        || size < 8
        || !size.is_multiple_of(4)
        || count > MAX_ACES
    {
        return None;
    }
    let acl = acl.get(..size)?;
    let mut rules = Rules {
        granted: [0; 3],
        denied: 0,
        conditional: 0,
        null: false,
    };
    let mut at = 8;
    for _ in 0..count {
        let ace = acl.get(at..)?;
        let (kind, flags) = (*ace.first()?, *ace.get(1)?);
        let ace_size = usize::from(le16(ace, 2)?);
        let ace = ace.get(..ace_size)?;
        let mask = le32(ace, 4)?;
        let subject = sid(ace.get(8..)?)?;
        if !ace_size.is_multiple_of(4) || flags & !ACE_FLAGS != 0 {
            return None;
        }
        let exact = ace_size == 8 + subject.len();
        match kind {
            ACCESS_ALLOWED | ACCESS_DENIED if exact => {}
            // The opaque condition that follows the SID is never evaluated.
            ACCESS_ALLOWED_CALLBACK => {}
            _ => return None,
        }
        at += ace_size;
        if flags & INHERIT_ONLY != 0 {
            continue;
        }
        if mask & AMBIGUOUS != 0 {
            return None;
        }
        let tracked = mask & TRACKED;
        match kind {
            ACCESS_ALLOWED => {
                if let Some(at) = BROAD.iter().position(|&broad| broad == subject) {
                    rules.granted[at] |= tracked;
                }
            }
            ACCESS_DENIED => rules.denied |= tracked,
            // A conditional rule that could grant a tracked bit makes it unknown.
            _ => rules.conditional |= tracked,
        }
    }
    Some(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVERYONE: &[u8] = BROAD[0];
    const AUTHENTICATED: &[u8] = BROAD[1];
    const USERS: &[u8] = BROAD[2];
    /// BUILTIN\Administrators (S-1-5-32-544).
    const ADMINS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0];
    /// SYSTEM (S-1-5-18).
    const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    /// FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, as Windows stores them.
    const READ_EXECUTE: u32 = 0x1200A9;
    /// FILE_ALL_ACCESS.
    const FULL: u32 = 0x1F01FF;

    fn ace(kind: u8, flags: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
        let size = (8 + sid.len()) as u16;
        let mut ace = vec![kind, flags];
        ace.extend(size.to_le_bytes());
        ace.extend(mask.to_le_bytes());
        ace.extend(sid);
        ace
    }

    fn allow(mask: u32, sid: &[u8]) -> Vec<u8> {
        ace(ACCESS_ALLOWED, 0, mask, sid)
    }

    fn deny(mask: u32, sid: &[u8]) -> Vec<u8> {
        ace(ACCESS_DENIED, 0, mask, sid)
    }

    /// A callback allow ACE with an opaque 4-byte condition after the SID.
    fn callback(mask: u32, sid: &[u8]) -> Vec<u8> {
        let mut ace = ace(ACCESS_ALLOWED_CALLBACK, 0, mask, sid);
        ace.extend(*b"artx");
        let size = ace.len() as u16;
        ace[2..4].copy_from_slice(&size.to_le_bytes());
        ace
    }

    fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = aces.concat();
        let mut acl = vec![2, 0];
        acl.extend(((8 + body.len()) as u16).to_le_bytes());
        acl.extend((aces.len() as u16).to_le_bytes());
        acl.extend([0, 0]);
        acl.extend(body);
        acl
    }

    /// A self-relative descriptor with `control` and the DACL right after
    /// the header, or no DACL offset if `dacl` is `None`.
    fn descriptor(control: u16, dacl: Option<&[u8]>) -> Vec<u8> {
        let mut sd = vec![1, 0];
        sd.extend(control.to_le_bytes());
        sd.extend([0; 12]);
        let offset = if dacl.is_some() { HEADER as u32 } else { 0 };
        sd.extend(offset.to_le_bytes());
        sd.extend(dacl.unwrap_or_default());
        sd
    }

    fn of(aces: &[Vec<u8>]) -> Permissions {
        classify(&descriptor(0x8004, Some(&acl(aces))))
    }

    #[test]
    fn labels_are_fixed_ascii_without_clean_or_safe_claims() {
        for p in [
            Permissions::Write,
            Permissions::Append,
            Permissions::Unrestricted,
            Permissions::Unknown,
            Permissions::NoMatch,
        ] {
            let label = p.label();
            assert!(label.is_ascii() && !label.contains(['\t', '\n']));
            assert!(!label.contains("safe") && !label.contains("clean"));
        }
    }

    #[test]
    fn broad_write_and_append_grants_warn() {
        use Permissions::*;
        let base = || vec![allow(FULL, SYSTEM), allow(FULL, ADMINS)];
        for subject in [EVERYONE, AUTHENTICATED, USERS] {
            let with = |extra: Vec<u8>| {
                let mut aces = base();
                aces.push(extra);
                of(&aces)
            };
            assert_eq!(with(allow(WRITE, subject)), Write);
            assert_eq!(with(allow(FULL, subject)), Write);
            assert_eq!(with(allow(APPEND, subject)), Append);
            assert_eq!(with(allow(READ_EXECUTE, subject)), NoMatch);
            // Write attributes, delete and WRITE_DAC are outside this claim.
            assert_eq!(with(allow(0x100 | 0x10000 | 0x40000, subject)), NoMatch);
        }
        assert_eq!(of(&base()), NoMatch);
        // Other principals, however broad they may be in practice, do not count.
        assert_eq!(of(&[allow(FULL, ADMINS), allow(FULL, SYSTEM)]), NoMatch);
    }

    #[test]
    fn inherited_grants_count_and_inherit_only_rules_do_not() {
        use Permissions::*;
        // Inherited, object-inherit and container-inherit rules apply.
        for flags in [0x10, 0x01, 0x02, 0x04, 0x13] {
            assert_eq!(of(&[ace(0, flags, WRITE, USERS)]), Write, "{flags:#x}");
        }
        // Inherit-only rules, even with generic bits, are checked and skipped.
        for flags in [0x08, 0x09, 0x0B, 0x1B] {
            assert_eq!(of(&[ace(0, flags, WRITE, USERS)]), NoMatch, "{flags:#x}");
            assert_eq!(of(&[ace(0, flags, 0x1000_0000, USERS)]), NoMatch);
            assert_eq!(
                of(&[allow(WRITE, EVERYONE), ace(1, flags, WRITE, EVERYONE)]),
                Write
            );
        }
        // Audit and unknown flag bits are refused.
        for flags in [0x20, 0x40, 0x80] {
            assert_eq!(of(&[ace(0, flags, WRITE, USERS)]), Unknown, "{flags:#x}");
        }
    }

    #[test]
    fn denies_mask_grants_conservatively() {
        use Permissions::*;
        // A deny for any subject in any order removes the bit.
        for denied in [EVERYONE, SYSTEM, ADMINS] {
            assert_eq!(of(&[allow(WRITE, USERS), deny(WRITE, denied)]), Unknown);
            assert_eq!(of(&[deny(WRITE, denied), allow(WRITE, USERS)]), Unknown);
        }
        // Mixed bits: a surviving append is reported alone.
        assert_eq!(
            of(&[allow(WRITE | APPEND, EVERYONE), deny(WRITE, ADMINS)]),
            Append
        );
        assert_eq!(
            of(&[allow(WRITE | APPEND, EVERYONE), deny(APPEND, ADMINS)]),
            Write
        );
        assert_eq!(
            of(&[allow(WRITE | APPEND, EVERYONE), deny(WRITE | APPEND, USERS)]),
            Unknown
        );
        // Denies without an overlapping broad grant change nothing.
        assert_eq!(
            of(&[allow(READ_EXECUTE, USERS), deny(WRITE, USERS)]),
            NoMatch
        );
        assert_eq!(of(&[allow(APPEND, USERS), deny(WRITE, USERS)]), Append);
    }

    #[test]
    fn null_and_empty_dacls_differ() {
        assert_eq!(
            classify(&descriptor(0x8004, None)),
            Permissions::Unrestricted
        );
        assert_eq!(of(&[]), Permissions::NoMatch);
        // A protected, auto-inherited, defaulted DACL is accepted.
        let sd = descriptor(0x9504 | 0x0008, Some(&acl(&[allow(WRITE, EVERYONE)])));
        assert_eq!(classify(&sd), Permissions::Write);
    }

    #[test]
    fn unsupported_descriptors_are_unknown() {
        let dacl = acl(&[allow(READ_EXECUTE, USERS)]);
        let good = descriptor(0x8004, Some(&dacl));
        assert_eq!(classify(&good), Permissions::NoMatch);
        let edited = |at: usize, value: u8| {
            let mut sd = good.clone();
            sd[at] = value;
            classify(&sd)
        };
        // Revision, reserved byte, owner, group and SACL offsets.
        for (at, value) in [(0, 2), (1, 1), (4, 20), (8, 20), (12, 20)] {
            assert_eq!(edited(at, value), Permissions::Unknown, "{at}");
        }
        // Missing DACL-present or self-relative bits, SACL present, and
        // other control bits.
        for control in [0x8000, 0x0004, 0x8014, 0x8024, 0x8204, 0xC004, 0x8804] {
            let sd = descriptor(control, Some(&dacl));
            assert_eq!(classify(&sd), Permissions::Unknown, "{control:#x}");
        }
        // DACL offsets: misaligned, inside the header and past the end.
        for offset in [21u32, 16, 4, good.len() as u32, 4096] {
            let mut sd = good.clone();
            sd[16..20].copy_from_slice(&offset.to_le_bytes());
            assert_eq!(classify(&sd), Permissions::Unknown, "{offset}");
        }
        // ACL revision and reserved fields.
        for (at, value) in [(20, 1), (20, 3), (20, 5), (21, 1), (26, 1), (27, 1)] {
            assert_eq!(edited(at, value), Permissions::Unknown, "{at}");
        }
        let mut revision4 = good.clone();
        revision4[20] = 4;
        assert_eq!(classify(&revision4), Permissions::NoMatch);
    }

    #[test]
    fn malformed_lengths_and_truncations_are_unknown() {
        let sd = descriptor(0x8004, Some(&acl(&[allow(WRITE, USERS)])));
        assert_eq!(classify(&sd), Permissions::Write);
        // Every truncated prefix is unknown, never partial.
        for len in 0..sd.len() {
            assert_eq!(classify(&sd[..len]), Permissions::Unknown, "{len}");
        }
        let with_acl = |size: u16, count: u16| {
            let mut sd = sd.clone();
            sd[22..24].copy_from_slice(&size.to_le_bytes());
            sd[24..26].copy_from_slice(&count.to_le_bytes());
            classify(&sd)
        };
        let size = (sd.len() - HEADER) as u16;
        // ACL size too small, misaligned or past the end; ACE count past the ACL.
        for (size, count) in [(4, 0), (size - 2, 1), (size + 4, 1), (size, 2)] {
            assert_eq!(
                with_acl(size, count),
                Permissions::Unknown,
                "{size} {count}"
            );
        }
        // Fewer ACEs than present leaves a bounded unused tail.
        assert_eq!(with_acl(size, 0), Permissions::NoMatch);
        let with_ace_size = |ace_size: u16| {
            let mut sd = sd.clone();
            sd[30..32].copy_from_slice(&ace_size.to_le_bytes());
            classify(&sd)
        };
        // Zero, too short for a SID, misaligned, padded or past the ACL.
        for ace_size in [0, 4, 8, 22, 26, 28, 32] {
            assert_eq!(with_ace_size(ace_size), Permissions::Unknown, "{ace_size}");
        }
        // A larger ACL with an unused tail after the last ACE.
        let mut padded = acl(&[allow(WRITE, USERS)]);
        padded.extend([0; 8]);
        let len = padded.len() as u16;
        padded[2..4].copy_from_slice(&len.to_le_bytes());
        let mut sd = descriptor(0x8004, Some(&padded));
        assert_eq!(classify(&sd), Permissions::Write);
        // Bytes past the ACL in the descriptor are ignored too.
        sd.extend([0xFF; 4]);
        assert_eq!(classify(&sd), Permissions::Write);
    }

    #[test]
    fn sids_must_be_valid_and_match_exactly() {
        use Permissions::*;
        // Lookalikes: other authorities, extra or fewer subauthorities and
        // a different last subauthority.
        let lookalikes: [&[u8]; 5] = [
            &[1, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0],
            &[1, 2, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            &[1, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0],
            &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x22, 0x02, 0, 0],
            &[1, 2, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0, 0, 0, 0, 0],
        ];
        for sid in lookalikes {
            assert_eq!(of(&[allow(WRITE, sid)]), NoMatch, "{sid:?}");
        }
        // Invalid SID revision or subauthority counts.
        let invalid: [&[u8]; 3] = [
            &[2, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0],
            &[1, 0, 0, 0, 0, 0, 0, 1],
            &[1, 16, 0, 0, 0, 0, 0, 1],
        ];
        for sid in invalid {
            assert_eq!(of(&[allow(READ_EXECUTE, sid)]), Unknown, "{sid:?}");
        }
        // 15 subauthorities is the most allowed.
        let mut longest = vec![1, 15, 0, 0, 0, 0, 0, 5];
        longest.extend([0; 60]);
        assert_eq!(of(&[allow(WRITE, &longest)]), NoMatch);
    }

    #[test]
    fn ambiguous_bits_and_unsupported_aces_are_unknown_even_after_a_grant() {
        use Permissions::*;
        let grant = || allow(WRITE, EVERYONE);
        // Generic and MAXIMUM_ALLOWED bits on applicable allow or deny rules.
        for mask in [
            0x1000_0000,
            0x2000_0000,
            0x4000_0000,
            0x8000_0000,
            0x0200_0000,
        ] {
            assert_eq!(of(&[grant(), allow(mask, ADMINS)]), Unknown, "{mask:#x}");
            assert_eq!(of(&[grant(), deny(mask, ADMINS)]), Unknown, "{mask:#x}");
        }
        // Object, audit, deny callback and other ACE types.
        for kind in [2, 3, 4, 5, 6, 7, 8, 10, 11, 17, 18, 19] {
            assert_eq!(of(&[grant(), ace(kind, 0, READ_EXECUTE, SYSTEM)]), Unknown);
        }
        assert_eq!(of(&[grant()]), Write);
        assert_eq!(of(&[grant(), allow(0x1F01FF, ADMINS)]), Write);
    }

    #[test]
    fn callback_allows_are_ignored_only_without_tracked_bits() {
        use Permissions::*;
        // A read-only condition neither warns nor hides another grant.
        assert_eq!(of(&[callback(0x120089, USERS)]), NoMatch);
        assert_eq!(
            of(&[callback(0x120089, USERS), allow(WRITE, EVERYONE)]),
            Write
        );
        // A conditional write or append, or generic bits, is unknown.
        for mask in [WRITE, APPEND, 0x4000_0000, 0x0200_0000] {
            assert_eq!(of(&[callback(mask, SYSTEM)]), Unknown, "{mask:#x}");
            assert_eq!(
                of(&[allow(WRITE, EVERYONE), callback(mask, SYSTEM)]),
                Unknown
            );
        }
        // An inherit-only callback is checked, then skipped.
        let mut inherit_only = callback(WRITE, USERS);
        inherit_only[1] = 0x0B;
        assert_eq!(of(&[inherit_only]), NoMatch);
        // The SID still has to fit inside the ACE.
        let mut short = callback(READ_EXECUTE, USERS);
        short[2..4].copy_from_slice(&20u16.to_le_bytes());
        assert_eq!(of(&[short]), Unknown);
    }

    fn rules(aces: &[Vec<u8>]) -> Option<Rules> {
        decode(&descriptor(0x8004, Some(&acl(aces))))
    }

    /// The replacement result of a folder's and a file's ACEs.
    fn pair(folder: &[Vec<u8>], file: &[Vec<u8>]) -> Replacement {
        replacement(rules(folder), rules(file))
    }

    #[test]
    fn replacement_labels_are_fixed_ascii_without_clean_or_safe_claims() {
        for r in [
            Replacement::Grants,
            Replacement::NoMatch,
            Replacement::Unknown,
        ] {
            let label = r.label();
            assert!(label.is_ascii() && !label.contains(['\t', '\n']));
            assert!(!label.contains("safe") && !label.contains("clean"));
        }
    }

    #[test]
    fn replacement_needs_the_same_broad_group_to_add_and_delete() {
        use Replacement::*;
        let read = || vec![allow(READ_EXECUTE, USERS), allow(FULL, ADMINS)];
        for subject in [EVERYONE, AUTHENTICATED, USERS] {
            // Through the folder alone, in one rule or two.
            let both = allow(ADD_FILE | DELETE_CHILD, subject);
            assert_eq!(pair(&[both], &read()), Grants);
            let split = [allow(ADD_FILE, subject), allow(DELETE_CHILD, subject)];
            assert_eq!(pair(&split, &read()), Grants);
            assert_eq!(pair(&[allow(FULL, subject)], &read()), Grants);
            // Adding to the folder and deleting through the file's own DACL.
            let add = || vec![allow(ADD_FILE, subject)];
            assert_eq!(pair(&add(), &[allow(DELETE, subject)]), Grants);
            assert_eq!(pair(&add(), &[allow(FULL, subject)]), Grants);
            // Creating alone, deleting alone and reading never warn.
            assert_eq!(pair(&add(), &read()), NoMatch);
            assert_eq!(pair(&[allow(DELETE_CHILD, subject)], &read()), NoMatch);
            assert_eq!(pair(&read(), &[allow(DELETE, subject)]), NoMatch);
            assert_eq!(pair(&read(), &[allow(FULL, subject)]), NoMatch);
            assert_eq!(pair(&[allow(READ_EXECUTE, subject)], &read()), NoMatch);
            // A file write alone is the direct result's, not this one's.
            assert_eq!(pair(&read(), &[allow(WRITE | APPEND, subject)]), NoMatch);
        }
        // Other principals do not count, however broad.
        let admins = [allow(FULL, ADMINS), allow(FULL, SYSTEM)];
        assert_eq!(pair(&admins, &admins), NoMatch);
        // Adding a subfolder or deleting the folder itself is not a route,
        // and folder rights on the file are not either.
        let other = [allow(ADD_FILE | APPEND | DELETE, USERS)];
        assert_eq!(pair(&other, &[allow(DELETE_CHILD, USERS)]), NoMatch);
        assert_eq!(
            pair(&[allow(APPEND | DELETE_CHILD, USERS)], &read()),
            NoMatch
        );
    }

    #[test]
    fn replacement_split_between_groups_is_unknown() {
        use Replacement::*;
        let add = [allow(ADD_FILE, EVERYONE)];
        assert_eq!(pair(&add, &[allow(DELETE, USERS)]), Unknown);
        let split = [
            allow(ADD_FILE, EVERYONE),
            allow(DELETE_CHILD, AUTHENTICATED),
        ];
        assert_eq!(pair(&split, &[]), Unknown);
        // A matching pair still warns beside a split one.
        assert_eq!(
            pair(&split, &[allow(DELETE, USERS), allow(DELETE, EVERYONE)]),
            Grants
        );
    }

    #[test]
    fn replacement_routes_are_judged_independently() {
        use Replacement::*;
        let folder = [allow(ADD_FILE | DELETE_CHILD, USERS)];
        let file = [allow(DELETE, USERS)];
        // A deny for any subject on a broad grant makes that right unknown,
        // in any position; the other route still decides.
        for denied in [USERS, SYSTEM] {
            let child_denied = [folder[0].clone(), deny(DELETE_CHILD, denied)];
            assert_eq!(pair(&child_denied, &file), Grants);
            assert_eq!(pair(&child_denied, &[]), Unknown);
            let delete_denied = [deny(DELETE, denied), file[0].clone()];
            assert_eq!(pair(&folder, &delete_denied), Grants);
            assert_eq!(pair(&[allow(ADD_FILE, USERS)], &delete_denied), Unknown);
            let add_denied = [deny(ADD_FILE, denied), folder[0].clone()];
            assert_eq!(pair(&add_denied, &file), Unknown);
        }
        // A deny without a broad grant of that right grants nothing.
        let denied = [allow(DELETE_CHILD, USERS), deny(ADD_FILE, USERS)];
        assert_eq!(pair(&denied, &file), NoMatch);
        let no_delete = [allow(ADD_FILE, USERS), deny(DELETE_CHILD, SYSTEM)];
        assert_eq!(pair(&no_delete, &[deny(DELETE, SYSTEM)]), NoMatch);
        // An unreadable or invalid file leaves only the folder route.
        assert_eq!(replacement(rules(&folder), None), Grants);
        assert_eq!(replacement(rules(&[allow(ADD_FILE, USERS)]), None), Unknown);
        assert_eq!(
            replacement(rules(&[allow(READ_EXECUTE, USERS)]), None),
            NoMatch
        );
        assert_eq!(replacement(None, rules(&file)), Unknown);
        assert_eq!(replacement(None, None), Unknown);
    }

    #[test]
    fn replacement_conditions_affect_only_their_rights() {
        use Replacement::*;
        let file = [allow(DELETE, USERS)];
        let add = || allow(ADD_FILE, USERS);
        // A conditional delete-child leaves the file's route deciding.
        let conditional = [add(), callback(DELETE_CHILD, SYSTEM)];
        assert_eq!(pair(&conditional, &file), Grants);
        assert_eq!(pair(&conditional, &[]), Unknown);
        // A conditional add makes the result unknown, even beside a grant.
        let conditional = [
            allow(ADD_FILE | DELETE_CHILD, USERS),
            callback(ADD_FILE, SYSTEM),
        ];
        assert_eq!(pair(&conditional, &file), Unknown);
        // A conditional delete on the file never hides its write warning,
        // and is unknown only for replacement.
        let conditional = [allow(WRITE, EVERYONE), callback(DELETE, SYSTEM)];
        assert_eq!(of(&conditional), Permissions::Write);
        assert_eq!(pair(&[add()], &conditional), Unknown);
        assert_eq!(
            pair(&[allow(ADD_FILE | DELETE_CHILD, USERS)], &conditional),
            Grants
        );
        // A conditional write still makes the direct result unknown.
        let conditional = [allow(WRITE, EVERYONE), callback(APPEND, SYSTEM)];
        assert_eq!(of(&conditional), Permissions::Unknown);
        assert_eq!(pair(&[add()], &conditional), NoMatch);
        // Delete grants and denies never change the direct result.
        assert_eq!(
            of(&[allow(WRITE | DELETE, EVERYONE), deny(DELETE, SYSTEM)]),
            Permissions::Write
        );
    }

    #[test]
    fn replacement_counts_inherited_rules_and_skips_inherit_only_ones() {
        use Replacement::*;
        let file = [allow(READ_EXECUTE, USERS)];
        for flags in [0x10, 0x01, 0x02, 0x13] {
            let folder = [ace(0, flags, ADD_FILE | DELETE_CHILD, USERS)];
            assert_eq!(pair(&folder, &file), Grants, "{flags:#x}");
        }
        for flags in [0x08, 0x09, 0x0B, 0x1B] {
            let folder = [ace(0, flags, ADD_FILE | DELETE_CHILD, USERS)];
            assert_eq!(pair(&folder, &file), NoMatch, "{flags:#x}");
            let denied = [allow(FULL, USERS), ace(1, flags, FULL, SYSTEM)];
            assert_eq!(pair(&denied, &file), Grants, "{flags:#x}");
            let conditional = [allow(FULL, USERS), callback(FULL, SYSTEM)];
            let mut inherit_only = conditional.clone();
            inherit_only[1][1] = flags;
            assert_eq!(pair(&inherit_only, &file), Grants, "{flags:#x}");
            assert_eq!(pair(&conditional, &file), Unknown);
        }
    }

    #[test]
    fn replacement_null_empty_and_invalid_dacls() {
        use Replacement::*;
        let null = decode(&descriptor(0x8004, None));
        let empty = rules(&[]);
        let add = rules(&[allow(ADD_FILE, USERS)]);
        // No DACL allows every right to every broad group.
        assert_eq!(replacement(null, empty), Grants);
        assert_eq!(replacement(add, null), Grants);
        // An empty DACL allows nothing.
        assert_eq!(replacement(empty, null), NoMatch);
        assert_eq!(replacement(add, empty), NoMatch);
        // Invalid, unsupported or oversized descriptors give no facts.
        let mut invalid = descriptor(0x8004, Some(&acl(&[allow(FULL, USERS)])));
        invalid[0] = 2;
        assert_eq!(decode(&invalid), None);
        let generic = rules(&[allow(FULL, USERS), allow(0x1000_0000, ADMINS)]);
        assert_eq!(generic, None);
        let many = rules(&vec![allow(FULL, USERS); MAX_ACES + 1]);
        assert_eq!(many, None);
        assert_eq!(
            replacement(generic, rules(&[allow(DELETE, USERS)])),
            Unknown
        );
        assert_eq!(replacement(add, many), Unknown);
    }

    #[test]
    fn ace_count_is_bounded() {
        let aces = vec![allow(READ_EXECUTE, SYSTEM); MAX_ACES];
        assert_eq!(of(&aces), Permissions::NoMatch);
        let aces = vec![allow(READ_EXECUTE, SYSTEM); MAX_ACES + 1];
        assert_eq!(of(&aces), Permissions::Unknown);
    }

    #[test]
    fn device_replies_must_be_complete_local_disks() {
        let info = |device_type, characteristics| DeviceInfo {
            device_type,
            characteristics,
        };
        assert!(disk_reply(true, 8, &info(7, 0)));
        // Removable and other benign characteristics are allowed.
        assert!(disk_reply(true, 8, &info(7, 0x1 | 0x20000)));
        assert!(!disk_reply(false, 8, &info(7, 0)));
        assert!(!disk_reply(true, 4, &info(7, 0)));
        assert!(!disk_reply(true, 0, &info(7, 0)));
        assert!(!disk_reply(true, 8, &info(7, FILE_REMOTE_DEVICE)));
        // CD-ROM, network file system and virtual disk devices.
        for device_type in [2, 0x14, 0x24, 0] {
            assert!(!disk_reply(true, 8, &info(device_type, 0)), "{device_type}");
        }
    }

    #[test]
    fn reads_the_volume_of_a_real_local_file() {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_READ_ATTRIBUTES only: no READ_CONTROL.
        let exe = std::fs::OpenOptions::new()
            .access_mode(0x80)
            .open(std::env::current_exe().unwrap())
            .unwrap();
        let handle = std::os::windows::io::AsHandle::as_handle(&exe);
        assert!(local_disk(handle));
        assert!(persistent_acls(handle));
        // A handle without READ_CONTROL cannot read the DACL.
        let reads = READS.get();
        assert_eq!(assess(&exe), Permissions::Unknown);
        assert_eq!(READS.get(), reads + 1);
        // Without a readable file or folder nothing is read for both.
        let unknown = (Permissions::Unknown, Replacement::Unknown);
        assert_eq!(assess_both(&exe, false, None), unknown);
        assert_eq!(READS.get(), reads + 1);
    }
}

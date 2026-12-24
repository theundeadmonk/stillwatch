//! Holding one existing lock file, so that cooperating processes take turns.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`, and
//! nothing in the monitor takes this lock.
//!
//! The caller must already trust and pin the parent, a private folder on a
//! local NTFS disk whose own parents are protected and which is separate from
//! the replaceable data. It must know from elsewhere which file the lock is and
//! which service it is for, and must check separately that it runs as that
//! service: the file's rules do not show who is asking. None of that is checked
//! here. In particular, file IDs can be reused, so a match does not prove who
//! made the file.
//!
//! The lock only coordinates owners that all take it through this module. On
//! the Windows builds tested, while one holds it, another that also asks to
//! share nothing is refused. It does not keep out readers. The lock's rules let
//! the service only read it, and Windows can then relax a request to share
//! nothing: others that share reading could still open the file's data. Its
//! attributes can still be read.
//!
//! What is checked about the file held true at some moment while the lock was
//! being taken. The file information and the permissions are read separately,
//! so they may describe different moments. Holding the lock gives no permission
//! to open, change, report or delete anything. A missing lock is never created,
//! and a refusal must never lead to replacing, repairing or deleting one.

use crate::{
    candidates::MARKED,
    native::{self, Exposure, Open},
    writer_directory,
};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use windows::Win32::{
    Foundation::{HANDLE, STATUS_SHARING_VIOLATION},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, GetFileInformationByHandle,
    },
};

/// The only name ever opened.
const NAME: &str = "owner.lock";

/// Why the lock was not taken. Nothing is held then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Some handle, not necessarily another owner's, conflicts with this one.
    Busy,
    /// Anything else: missing, not the expected file, without the expected
    /// owner and rules, or not confirmed.
    Unavailable,
}

/// The held lock. Only dropping it, or the end of the process, releases it.
#[must_use = "the lock is released when this is dropped"]
pub struct OwnerLock<'p> {
    _file: OwnedHandle,
    _parent: BorrowedHandle<'p>,
}

impl<'p> OwnerLock<'p> {
    /// Tries once to take the lock in `parent`, which must be the file with
    /// index `id` on the volume with serial number `volume`, and must have the
    /// owner and rules of the lock for the service with SID `S-1-5-80-` and then
    /// `service`. All three must come from a trusted source independent of the
    /// file. Does not wait for another holder, though the calls to Windows can
    /// still block.
    pub fn acquire(
        parent: BorrowedHandle<'p>,
        volume: u32,
        id: u64,
        service: &[u32; 5],
    ) -> Result<Self, Refusal> {
        // Covers the open and every check, and ends before this returns.
        let exposed = Exposure::new().ok_or(Refusal::Unavailable)?;
        let file = open_expected(&exposed, parent, volume, id)?;
        if !writer_directory::matches_owner_lock(file.as_handle(), service) {
            return Err(Refusal::Unavailable);
        }
        Ok(Self {
            _file: file,
            _parent: parent,
        })
    }
}

/// Opens the lock file, sharing nothing, and checks everything but its owner
/// and rules. The handle alone is therefore not the lock.
fn open_expected(
    _exposed: &Exposure,
    parent: BorrowedHandle<'_>,
    volume: u32,
    id: u64,
) -> Result<OwnedHandle, Refusal> {
    let file = native::open(Some(parent), NAME, Open::OwnerLock).map_err(|status| {
        if status == STATUS_SHARING_VIOLATION {
            Refusal::Busy
        } else {
            Refusal::Unavailable
        }
    })?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // The structure is local and of the type the call fills; the handle is
    // open.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(|_| Refusal::Unavailable)?;
    if !expected(&info, volume, id) {
        return Err(Refusal::Unavailable);
    }
    Ok(file)
}

/// True for the plain, empty file with a single link that has a usable index
/// `id` on `volume`.
fn expected(info: &BY_HANDLE_FILE_INFORMATION, volume: u32, id: u64) -> bool {
    let found = u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow);
    info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY.0 | MARKED) == 0
        && info.dwVolumeSerialNumber == volume
        && found == id
        && id != 0
        && id != u64::MAX
        && info.nNumberOfLinks == 1
        && (info.nFileSizeHigh, info.nFileSizeLow) == (0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{candidates::tests::set_attributes, permissions};
    use std::{
        fs::{self, File, OpenOptions},
        os::windows::fs::OpenOptionsExt,
        path::PathBuf,
    };
    use windows::Win32::{
        Foundation::{ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_SHARING_VIOLATION},
        Security::{
            DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, OWNER_SECURITY_INFORMATION,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_OFFLINE,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_READ, FILE_SHARE_WRITE,
        },
    };

    /// Every other name a test gives the lock file or a second one.
    const OTHER: &str = "other.lock";
    /// A made-up service, which no fixture has rules for.
    const SERVICE: [u32; 5] = [11, 22, 33, 44, 55];

    /// A new folder in the temp folder that this test alone owns. Dropping it
    /// removes the two names used here and then the folder, which must be
    /// empty.
    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            for name in [NAME, OTHER] {
                let path = self.0.join(name);
                if fs::remove_file(&path).is_err() {
                    let _ = fs::remove_dir(&path);
                }
            }
            let removed = fs::remove_dir(&self.0);
            if !std::thread::panicking() {
                removed.expect("could not remove a fixture folder");
            }
        }
    }

    /// The parent, held so that it cannot be renamed, is closed before the
    /// folder is removed.
    struct Fixture {
        parent: File,
        folder: Folder,
    }

    impl Fixture {
        /// Expects the temp folder on a local NTFS disk.
        fn new(label: &str) -> Self {
            let id = std::process::id();
            let path = std::env::temp_dir().join(format!("stillwatch-owner-lock-{id}-{label}"));
            // Fails if the name is taken, so nothing existing is adopted.
            fs::create_dir(&path).unwrap();
            let folder = Folder(path);
            let parent = OpenOptions::new()
                .read(true)
                .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
                .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
                .open(&folder.0)
                .unwrap();
            assert!(permissions::local_disk(parent.as_handle()));
            assert!(native::ntfs(parent.as_handle()));
            Self { parent, folder }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.folder.0.join(name)
        }

        /// Creates an empty lock file, closed again, and returns its volume
        /// and ID.
        fn create(&self) -> (u32, u64) {
            let file = File::create_new(self.path(NAME)).unwrap();
            let identity = native::identity(file.as_handle()).unwrap();
            (identity.volume, identity.id)
        }

        /// Opens and checks the lock file apart from its owner and rules,
        /// which only an administrator could set up as expected.
        fn open(&self, (volume, id): (u32, u64)) -> Result<OwnedHandle, Refusal> {
            let exposed = Exposure::new().unwrap();
            open_expected(&exposed, self.parent.as_handle(), volume, id)
        }

        fn acquire(&self, (volume, id): (u32, u64)) -> Result<OwnerLock<'_>, Refusal> {
            OwnerLock::acquire(self.parent.as_handle(), volume, id, &SERVICE)
        }

        /// Expects a refusal that left no handle on the lock file.
        fn assert_unavailable(&self, identity: (u32, u64)) {
            assert_eq!(self.open(identity).err(), Some(Refusal::Unavailable));
            let alone = OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(self.path(NAME));
            assert!(alone.is_ok());
        }
    }

    /// This user may also write the fixture's file, which here makes sharing
    /// nothing exclude every data open. Under the rules `acquire` requires, only
    /// those that share nothing either are known to be excluded.
    #[test]
    fn a_writable_file_excludes_data_opens_until_dropped() {
        let fixture = Fixture::new("held");
        let identity = fixture.create();
        let open = |read, write, share| {
            OpenOptions::new()
                .read(read)
                .write(write)
                .share_mode(share)
                .open(fixture.path(NAME))
        };
        for _ in 0..2 {
            let held = fixture.open(identity).unwrap();
            assert_eq!(fixture.open(identity).err(), Some(Refusal::Busy));
            assert_eq!(fixture.acquire(identity).err(), Some(Refusal::Busy));
            for (read, write) in [(true, false), (false, true), (true, true)] {
                for share in [0, 7] {
                    let error = open(read, write, share)
                        .err()
                        .and_then(|e| e.raw_os_error());
                    assert_eq!(error, Some(ERROR_SHARING_VIOLATION.0 as i32));
                }
            }
            // The same file, by its ID, can be taken again afterwards.
            drop(held);
        }
        // Here any open data handle is a conflict, however much it shares.
        let reader = open(true, false, 7).unwrap();
        assert_eq!(fixture.open(identity).err(), Some(Refusal::Busy));
        drop(reader);
        assert!(fixture.open(identity).is_ok());
    }

    /// The file is as expected apart from its owner and rules, which can be read
    /// through the same handle.
    #[test]
    fn refuses_an_ordinary_file_for_its_permissions() {
        let fixture = Fixture::new("permissions");
        let identity = fixture.create();
        // Asks only for the size, so it always fails: for want of space if the
        // handle may read permissions, and otherwise for want of access.
        let size_error = |file: OwnedHandle| {
            let mut bytes = 0;
            // The size is a live local, no buffer is passed, and the handle is
            // open.
            let read = unsafe {
                GetKernelObjectSecurity(
                    HANDLE(file.as_raw_handle()),
                    (OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION).0,
                    None,
                    0,
                    &mut bytes,
                )
            };
            read.unwrap_err().code()
        };
        let data = native::open(Some(fixture.parent.as_handle()), NAME, Open::Data).unwrap();
        assert_eq!(size_error(data), ERROR_ACCESS_DENIED.to_hresult());
        let file = fixture.open(identity).unwrap();
        assert_eq!(size_error(file), ERROR_INSUFFICIENT_BUFFER.to_hresult());

        assert_eq!(fixture.acquire(identity).err(), Some(Refusal::Unavailable));
        // Nothing was kept open or changed.
        assert!(fixture.open(identity).is_ok());
    }

    #[test]
    fn a_missing_lock_is_not_created() {
        let fixture = Fixture::new("missing");
        let identity = fixture.create();
        fs::remove_file(fixture.path(NAME)).unwrap();
        assert_eq!(fixture.acquire(identity).err(), Some(Refusal::Unavailable));
        assert_eq!(fs::read_dir(&fixture.folder.0).unwrap().count(), 0);
    }

    #[test]
    fn refuses_a_folder() {
        let fixture = Fixture::new("folder");
        fs::create_dir(fixture.path(NAME)).unwrap();
        let folder = native::open(Some(fixture.parent.as_handle()), NAME, Open::Folder).unwrap();
        let identity = native::identity(folder.as_handle()).unwrap();
        drop(folder);
        let refused = fixture.open((identity.volume, identity.id)).err();
        assert_eq!(refused, Some(Refusal::Unavailable));
    }

    #[test]
    fn refuses_a_second_link() {
        let fixture = Fixture::new("link");
        let identity = fixture.create();
        fs::hard_link(fixture.path(NAME), fixture.path(OTHER)).unwrap();
        fixture.assert_unavailable(identity);
        fs::remove_file(fixture.path(OTHER)).unwrap();
        assert!(fixture.open(identity).is_ok());
    }

    #[test]
    fn refuses_and_keeps_contents() {
        let fixture = Fixture::new("contents");
        let identity = fixture.create();
        fs::write(fixture.path(NAME), b"kept").unwrap();
        fixture.assert_unavailable(identity);
        assert_eq!(fs::read(fixture.path(NAME)).unwrap(), b"kept");
    }

    #[test]
    fn refuses_another_volume_or_a_replacement() {
        let fixture = Fixture::new("identity");
        let (volume, id) = fixture.create();
        fixture.assert_unavailable((!volume, id));
        // The old file stays, so its ID cannot be reused.
        fs::rename(fixture.path(NAME), fixture.path(OTHER)).unwrap();
        let replacement = fixture.create();
        assert_ne!(replacement, (volume, id));
        fixture.assert_unavailable((volume, id));
        assert!(fixture.open(replacement).is_ok());
    }

    #[test]
    fn refuses_a_marked_file() {
        let fixture = Fixture::new("marked");
        let identity = fixture.create();
        set_attributes(&fixture.path(NAME), FILE_ATTRIBUTE_OFFLINE.0);
        fixture.assert_unavailable(identity);
        set_attributes(&fixture.path(NAME), FILE_ATTRIBUTE_NORMAL.0);
        assert!(fixture.open(identity).is_ok());
    }

    /// States that need privileges or another disk to set up.
    #[test]
    fn accepts_only_the_expected_metadata() {
        const ID: u64 = 0x0005_0000_0000_1234;
        let info = |attributes, id: u64| BY_HANDLE_FILE_INFORMATION {
            dwFileAttributes: attributes,
            dwVolumeSerialNumber: 7,
            nFileIndexHigh: (id >> 32) as u32,
            nFileIndexLow: id as u32,
            nNumberOfLinks: 1,
            ..Default::default()
        };
        let archive = FILE_ATTRIBUTE_ARCHIVE.0;
        let plain = info(archive, ID);
        assert!(expected(&plain, 7, ID));
        for marker in [
            FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_ATTRIBUTE_RECALL_ON_OPEN,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
        ] {
            assert!(!expected(&info(archive | marker.0, ID), 7, ID));
        }
        // Each half of the ID counts, and unusable IDs never match.
        assert!(!expected(&plain, 7, ID ^ 1));
        assert!(!expected(&plain, 7, ID ^ 1 << 32));
        for id in [0, u64::MAX] {
            assert!(!expected(&info(archive, id), 7, id));
        }
        // A file of exactly 4 GiB has only the high half set.
        let mut large = plain;
        large.nFileSizeHigh = 1;
        assert!(!expected(&large, 7, ID));
        // The last link can be gone while the file is still open.
        let mut unlinked = plain;
        unlinked.nNumberOfLinks = 0;
        assert!(!expected(&unlinked, 7, ID));
    }
}

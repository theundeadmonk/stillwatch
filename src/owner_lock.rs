//! Holding one existing lock file, so that cooperating processes take turns.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`, and
//! nothing in the monitor takes this lock.
//!
//! The caller must already trust and pin the parent, a private folder on a
//! local NTFS disk that also protects the lock file, and must know from
//! elsewhere which file the lock is. None of that is checked here. In
//! particular, file IDs can be reused, so a match does not prove who made the
//! file.
//!
//! Holding the lock keeps others from opening the file's data, and nothing
//! more. Its attributes can still be read, and it gives no permission to open,
//! report or delete anything else. A missing lock is never created. What is
//! checked about the file held true when the lock was taken.

use crate::{
    candidates::MARKED,
    native::{self, Exposure, Open},
};
use std::os::windows::io::{AsRawHandle, BorrowedHandle, OwnedHandle};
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
    /// Anything else: missing, not the expected file, or not confirmed.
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
    /// index `id` on the volume with serial number `volume`. Does not wait for
    /// another holder, though the calls to Windows can still block.
    pub fn acquire(parent: BorrowedHandle<'p>, volume: u32, id: u64) -> Result<Self, Refusal> {
        // Covers the open and the query, and ends before this returns.
        let _exposed = Exposure::new().ok_or(Refusal::Unavailable)?;
        let file = native::open(Some(parent), NAME, Open::OwnerLock).map_err(|status| {
            if status == STATUS_SHARING_VIOLATION {
                Refusal::Busy
            } else {
                Refusal::Unavailable
            }
        })?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // The structure is local and of the type the call fills; the handle
        // is open.
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
            .map_err(|_| Refusal::Unavailable)?;
        if !expected(&info, volume, id) {
            return Err(Refusal::Unavailable);
        }
        Ok(Self {
            _file: file,
            _parent: parent,
        })
    }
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
        os::windows::{fs::OpenOptionsExt, io::AsHandle},
        path::PathBuf,
    };
    use windows::Win32::{
        Foundation::ERROR_SHARING_VIOLATION,
        Storage::FileSystem::{
            FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_OFFLINE,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_READ, FILE_SHARE_WRITE,
        },
    };

    /// Every other name a test gives the lock file or a second one.
    const OTHER: &str = "other.lock";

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

        fn acquire(&self, (volume, id): (u32, u64)) -> Result<OwnerLock<'_>, Refusal> {
            OwnerLock::acquire(self.parent.as_handle(), volume, id)
        }

        /// Expects a refusal that left no handle on the lock file.
        fn assert_unavailable(&self, identity: (u32, u64)) {
            assert_eq!(self.acquire(identity).err(), Some(Refusal::Unavailable));
            let alone = OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(self.path(NAME));
            assert!(alone.is_ok());
        }
    }

    #[test]
    fn excludes_data_opens_until_dropped() {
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
            let held = fixture.acquire(identity).unwrap();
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
        // Any open data handle is a conflict, however much it shares.
        let reader = open(true, false, 7).unwrap();
        assert_eq!(fixture.acquire(identity).err(), Some(Refusal::Busy));
        drop(reader);
        assert!(fixture.acquire(identity).is_ok());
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
        let refused = fixture.acquire((identity.volume, identity.id)).err();
        assert_eq!(refused, Some(Refusal::Unavailable));
    }

    #[test]
    fn refuses_a_second_link() {
        let fixture = Fixture::new("link");
        let identity = fixture.create();
        fs::hard_link(fixture.path(NAME), fixture.path(OTHER)).unwrap();
        fixture.assert_unavailable(identity);
        fs::remove_file(fixture.path(OTHER)).unwrap();
        assert!(fixture.acquire(identity).is_ok());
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
        assert!(fixture.acquire(replacement).is_ok());
    }

    #[test]
    fn refuses_a_marked_file() {
        let fixture = Fixture::new("marked");
        let identity = fixture.create();
        set_attributes(&fixture.path(NAME), FILE_ATTRIBUTE_OFFLINE.0);
        fixture.assert_unavailable(identity);
        set_attributes(&fixture.path(NAME), FILE_ATTRIBUTE_NORMAL.0);
        assert!(fixture.acquire(identity).is_ok());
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

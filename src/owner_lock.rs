//! Holding one of two existing lock files, so that cooperating processes take turns.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`, and
//! nothing in the monitor takes either lock.
//!
//! `OwnerLock` is for whoever uses the inventory, such as its writer. `MonitorLock`
//! is for the monitor, which holds it while that writer holds the other. Each is a
//! file of its own, and holding one says nothing about the other. Only beginning a
//! reset, as `mark_for_reset` does with `Begin`, takes both, the monitor lock first, to
//! keep out whoever takes either.
//!
//! The locks have a folder of their own on a local NTFS disk, separate from the
//! replaceable data. Which folder it is, its owner and its rules are checked
//! before a file is opened, but not where the folder is. The caller must know
//! from elsewhere which folder and file these are and which service they are
//! for, and must check separately that it runs as that service, or as the trusted,
//! elevated monitor or maintenance process: the rules do not show who is asking.
//!
//! The folder and the file are told apart from others by their volume's serial
//! number and their 64-bit file IDs, which is enough on NTFS but not on every
//! file system. Another folder is refused even if it has the same rules and the
//! expected file was moved into it. IDs can be reused, so a match does not prove
//! who made the folder or file, where it is, or that it was never replaced.
//!
//! Holding the folder does not pin its name. In a test on Windows, an
//! administrator could rename a folder held only for its attributes and
//! permissions, even though that handle did not share deleting. The folder
//! stays in place only if its own parents are protected and SYSTEM and
//! Administrators, setup included, are trusted not to move it while it is in
//! use. A file is therefore opened relative to the held folder, which must
//! not be opened again by path. This is meant for the locks' folder alone, not
//! for files that SQLite opens by path or for a data folder, which
//! `writer_directory::HeldDirectory` holds in another way.
//!
//! The folder's rules do not grant the service the right to pass through it. To
//! open the owner lock's file, the proposed service relies on having
//! `SeChangeNotifyPrivilege` enabled, which is neither checked nor enabled here. If
//! Windows denies passing through, the lock is unavailable, and no other access is
//! tried.
//!
//! Each lock only coordinates those that all take it through this module. On
//! the Windows builds tested, while one holds it, another that also asks to
//! share nothing is refused. The owner lock does not keep out readers. Its rules
//! let the service only read it, and Windows can then relax a request to share
//! nothing: others that share reading could still open the file's data. The
//! monitor lock's rules let nobody but SYSTEM and Administrators open its file,
//! so that other accounts cannot keep it busy. The attributes of either can still
//! be read.
//!
//! `LockedParent` takes the owner lock and then holds the data folder's parent, and
//! keeps both while data folders inside are held, released and held again. The
//! lock stays separate from the data. Owners that take only the lock are kept
//! out too, but anything that holds the folders without it is not.
//!
//! What is checked about the folder and the file held true at some moment while
//! a lock was being taken. The file information and the permissions of each
//! are read separately, so they may describe different moments. Holding a lock
//! gives no permission to open, change, report or delete anything. A missing
//! lock or folder is never created. A refusal must never lead to replacing,
//! repairing or deleting a lock or a folder, to trying again by path, or to
//! expecting whatever is found there instead.

use crate::{
    candidates::MARKED,
    native::{self, Exposure, Open},
    writer_directory::{self, HeldDirectory, HeldParent},
};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use windows::Win32::{
    Foundation::{HANDLE, STATUS_SHARING_VIOLATION},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, GetFileInformationByHandle,
    },
};

/// The owner lock's file name. Only `create_location` creates this and the other.
pub const NAME: &str = "owner.lock";
/// The monitor lock's file name.
pub const MONITOR_NAME: &str = "monitor.lock";

/// Which folder and file a lock is, both on one local NTFS volume. The owner lock
/// and the monitor lock are different files, so each needs its own.
///
/// These must come from a trusted source independent of the folder and file
/// being checked. Reading them from those would make any folder and file match.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedLock {
    /// The volume's serial number.
    pub volume: u32,
    /// The folder's file ID, high part first.
    pub parent_id: u64,
    /// The lock file's own file ID, high part first.
    pub file_id: u64,
}

/// Why a lock, or the owner lock and the data folder's parent, was not taken.
/// Nothing is held then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The lock's folder passed its check, but opening the file in it was a
    /// sharing violation: some handle, not necessarily that of another owner or
    /// monitor, conflicts with this one. Which file it is and its permissions are
    /// not confirmed by then, so once it is free it may still turn out to be
    /// unavailable.
    ///
    /// From `LockedParent::acquire`, the data folder's parent was not examined, so
    /// it may be unavailable too.
    Busy,
    /// Anything else: the lock's folder or file is missing, not the expected
    /// one, without the expected owner and rules, or not confirmed. If the folder
    /// is refused, the file is not tried, so it may also be busy.
    ///
    /// From `LockedParent::acquire`, this can also mean that the data folder's
    /// parent is any of these or that another handle conflicts with holding it.
    /// The lock was then held briefly and released again before returning.
    Unavailable,
}

/// The held owner lock. Only dropping it, or the end of the process, releases it.
#[must_use = "the lock is released when this is dropped"]
pub struct OwnerLock<'p> {
    _file: OwnedHandle,
    _parent: BorrowedHandle<'p>,
}

impl<'p> OwnerLock<'p> {
    /// Tries once to take the lock in `parent`. That folder and the lock file in
    /// it must be the `expected` ones, and each must have the owner and rules
    /// proposed for the service with SID `S-1-5-80-` and then `service`, which
    /// must come from a trusted source as `expected` does. Does not wait for
    /// another holder, though the calls to Windows can still block.
    ///
    /// `parent` must be a synchronous handle with `FILE_READ_ATTRIBUTES`,
    /// `READ_CONTROL` and `SYNCHRONIZE` to a folder on a local NTFS disk, opened
    /// unfollowed, with cloud placeholders exposed and under parents the caller
    /// trusts. The caller must keep `parent` open until it releases the lock.
    ///
    /// The folder's attributes, volume, ID, owner and rules are checked. Its disk
    /// and file system, how it was opened, its parents, and where `expected` and
    /// `service` came from are not, and remain up to the caller.
    pub fn acquire(
        parent: BorrowedHandle<'p>,
        expected: ExpectedLock,
        service: &[u32; 5],
    ) -> Result<Self, Refusal> {
        Ok(Self {
            _file: take(Lock::Owner, parent, expected, service)?,
            _parent: parent,
        })
    }
}

/// Does nothing itself: the file's handle is closed right after, as it would be
/// without this. Its presence makes the borrow of `parent` last until this is
/// dropped, even at the end of a scope, as `acquire` requires of the caller.
/// Without it, the borrow could end at the last use. Leaking this, as with
/// `mem::forget`, still ends the borrow and leaves the handle open.
impl Drop for OwnerLock<'_> {
    fn drop(&mut self) {}
}

/// The held monitor lock, which `StartupMark::arm` requires, so that monitors that
/// overlap do not clear each other's warning. Beginning a reset takes it too, only so
/// that no such monitor may still clear its warning meanwhile. Dropping it, or the end of
/// the process, releases it.
///
/// It only excludes those that take it for the same history. It is not the owner
/// lock and keeps no writer out. Getting it does not show that no other monitor or
/// writer is running, or how an earlier one ended.
#[must_use = "the lock is released when this is dropped"]
pub struct MonitorLock<'p> {
    _file: OwnedHandle,
    _parent: BorrowedHandle<'p>,
}

impl<'p> MonitorLock<'p> {
    /// Tries once to take the monitor lock in `parent`, the folder that also holds
    /// the owner lock of the service with SID `S-1-5-80-` and then `service`. What
    /// `OwnerLock::acquire` says about `parent`, about where `expected` and `service`
    /// must come from, and about what is not checked applies here too. `expected`
    /// must name the monitor lock's own file, which only SYSTEM and Administrators
    /// may be allowed to open. `with_recorded_monitor` opens `parent` and takes
    /// `expected` from an installation's record.
    ///
    /// The caller must be trusted and elevated. What else it must do depends on why it
    /// takes this. None of it is checked.
    ///
    /// A monitor must take this once per run, before it touches the flag of
    /// `StartupMark` or starts monitoring, and keep it for the whole run. That includes
    /// the time after monitoring has stopped in which it may still clear the flag. The
    /// file must belong to the same history as the flag, and none of these may be set
    /// up, reset or replaced meanwhile. After either refusal, its run must leave the flag
    /// alone, not try again, and use `StartupMark::refused`, which says how to monitor and
    /// warn without the lock.
    ///
    /// Maintenance takes this only to begin a reset, in `mark_for_reset`, and only to keep
    /// monitors out. It must already hold the observation guard, so that no monitor that
    /// was let in to observe is refused this lock because of it, and keep both until the
    /// record is retired and flushed or that failed. It must never use `StartupMark` or its
    /// flag, and either refusal ends the attempt. Binding a file and all that needs a
    /// retired record do not take this. Setup only checks with it that a new, unused lock
    /// can be taken, and releases it at once.
    ///
    /// Neither getting the lock nor a refusal permits monitoring, starting a writer or
    /// anything else, or shows whether another monitor is running.
    ///
    /// The calls to Windows can block, so this does not belong where events are
    /// handled.
    pub fn acquire(
        parent: BorrowedHandle<'p>,
        expected: ExpectedLock,
        service: &[u32; 5],
    ) -> Result<Self, Refusal> {
        Ok(Self {
            _file: take(Lock::Monitor, parent, expected, service)?,
            _parent: parent,
        })
    }
}

/// Does nothing itself. Makes the borrow of `parent` last until this is dropped, as
/// for `OwnerLock`. Leaking this leaves the file open, so the lock then stays busy
/// until the process ends.
impl Drop for MonitorLock<'_> {
    fn drop(&mut self) {}
}

/// The held owner lock and, with it, the held parent of the data folder. Both are
/// released only together, by dropping this or by the end of the process.
///
/// This coordinates only owners that take the same lock. It does not keep others
/// from holding or using the folders without it, and is no permission to write.
/// What `OwnerLock` and `HeldParent` say about their limits applies here too.
#[must_use = "the lock and the folder are released when this is dropped"]
pub struct LockedParent<'a> {
    // Fields drop in this order, so the folder is released before the lock. That
    // makes for an orderly release, and nothing may rely on it for safety: it is
    // not known to hold if the process is ended.
    parent: HeldParent<'a>,
    _owner: OwnerLock<'a>,
}

impl<'a> LockedParent<'a> {
    /// Tries once to take the lock in `lock_folder`, as `OwnerLock::acquire`
    /// does, and only then to hold the data folder's parent `parent_name` in
    /// `root`, as `HeldParent::hold` does. That parent must have file ID
    /// `parent_id` on the volume of the `expected` lock, and the owner and rules
    /// proposed for the same `service`.
    ///
    /// A refused lock is reported as it is, without examining the parent. Any
    /// refusal of the parent is `Unavailable`, and releases the lock again.
    /// Until then another owner may find the lock busy, although this attempt
    /// fails. Nothing is created or changed. The calls to Windows can block, those
    /// for the parent while the lock is held.
    ///
    /// The caller must supply, trust and keep `lock_folder` and `root`, and the
    /// folders above them, just as those two functions require, until this is
    /// dropped. The lock's folder must be a lasting one, outside the data that may
    /// be replaced. `expected`, `parent_name`, `parent_id` and `service` must come
    /// from one trusted source outside both folders that says they belong
    /// together, all on one local NTFS volume. An equal volume serial number does
    /// not show that. None of this is checked, nor which account this process runs
    /// as or whether it may pass through the folders. Administrators and SYSTEM
    /// are trusted to cooperate.
    pub fn acquire(
        lock_folder: BorrowedHandle<'a>,
        expected: ExpectedLock,
        root: BorrowedHandle<'a>,
        parent_name: &str,
        parent_id: u64,
        service: &[u32; 5],
    ) -> Result<Self, Refusal> {
        let owner = OwnerLock::acquire(lock_folder, expected, service)?;
        let parent = HeldParent::hold(root, parent_name, expected.volume, parent_id, service)
            .ok_or(Refusal::Unavailable)?;
        Ok(Self {
            parent,
            _owner: owner,
        })
    }

    /// Tries once to hold the data folder `name` with file ID `id` in the held
    /// parent, as `HeldParent::hold_data` does and with the same demands on where
    /// `name` and `id` come from. The result cannot outlive this guard. Neither a
    /// refusal nor dropping the result releases the lock or the parent. More than
    /// one hold can exist at once, so the result is not exclusive.
    pub fn hold_data(&self, name: &str, id: u64) -> Option<HeldDirectory<'_>> {
        self.parent.hold_data(name, id)
    }
}

/// Which lock is taken. Decides both the file's name and what it must match.
#[derive(Clone, Copy, Debug)]
enum Lock {
    Owner,
    Monitor,
}

impl Lock {
    fn name(self) -> &'static str {
        match self {
            Lock::Owner => NAME,
            Lock::Monitor => MONITOR_NAME,
        }
    }

    /// Whether `file` has the owner and rules proposed for this lock.
    fn matches(self, file: BorrowedHandle<'_>, service: &[u32; 5]) -> bool {
        match self {
            Lock::Owner => writer_directory::matches_owner_lock(file, service),
            Lock::Monitor => writer_directory::matches_monitor_lock(file),
        }
    }
}

/// Opens the file of `lock` once `parent` passes its checks, and returns it if it
/// passes its own. The caller must keep the borrow of `parent` with the result.
fn take(
    lock: Lock,
    parent: BorrowedHandle<'_>,
    expected: ExpectedLock,
    service: &[u32; 5],
) -> Result<OwnedHandle, Refusal> {
    // Covers the open and every check, and ends before this returns.
    let exposed = Exposure::new().ok_or(Refusal::Unavailable)?;
    let ExpectedLock {
        volume,
        parent_id,
        file_id,
    } = expected;
    // Comes first, so that nothing in another or unsuitable folder is opened.
    if !writer_directory::matches_lock_parent(parent, volume, parent_id, service) {
        return Err(Refusal::Unavailable);
    }
    let file = open_expected(&exposed, lock, parent, volume, file_id)?;
    if !lock.matches(file.as_handle(), service) {
        return Err(Refusal::Unavailable);
    }
    Ok(file)
}

/// Opens the file of `lock`, requesting zero sharing, and checks everything about
/// it but its owner and rules, and nothing about `parent`. The handle alone is
/// therefore not the lock.
fn open_expected(
    _exposed: &Exposure,
    lock: Lock,
    parent: BorrowedHandle<'_>,
    volume: u32,
    id: u64,
) -> Result<OwnedHandle, Refusal> {
    let file = native::open(Some(parent), lock.name(), Open::UnsharedData).map_err(|status| {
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
    use crate::{candidates::tests::set_attributes, permissions, writer_directory::StartupMark};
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
    /// removes the three names used here and then the folder, which must be
    /// empty.
    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            for name in [NAME, MONITOR_NAME, OTHER] {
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

        /// Creates an empty owner lock file, closed again, and returns its volume
        /// and ID.
        fn create(&self) -> (u32, u64) {
            self.create_named(NAME)
        }

        fn create_named(&self, name: &str) -> (u32, u64) {
            let file = File::create_new(self.path(name)).unwrap();
            let identity = native::identity(file.as_handle()).unwrap();
            (identity.volume, identity.id)
        }

        /// Opens and checks the owner lock's file apart from its owner and rules
        /// and those of the folder, which only an administrator could set up as
        /// expected.
        fn open(&self, identity: (u32, u64)) -> Result<OwnedHandle, Refusal> {
            self.open_lock(Lock::Owner, identity)
        }

        /// Does what `open` does, for either lock.
        fn open_lock(&self, lock: Lock, (volume, id): (u32, u64)) -> Result<OwnedHandle, Refusal> {
            let exposed = Exposure::new().unwrap();
            open_expected(&exposed, lock, self.parent.as_handle(), volume, id)
        }

        /// The right IDs of the folder and of the lock file given, so that only
        /// their owner and rules are at fault.
        fn expected(&self, (volume, file_id): (u32, u64)) -> ExpectedLock {
            let parent = native::identity(self.parent.as_handle()).unwrap();
            assert_eq!(parent.volume, volume);
            assert!(![0, u64::MAX, file_id].contains(&parent.id));
            ExpectedLock {
                volume,
                parent_id: parent.id,
                file_id,
            }
        }

        /// Always refused, as an ordinary folder does not suit the lock.
        fn acquire(&self, identity: (u32, u64)) -> Result<OwnerLock<'_>, Refusal> {
            let expected = self.expected(identity);
            OwnerLock::acquire(self.parent.as_handle(), expected, &SERVICE)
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

    /// The busy file shows that the folder is refused before the file is tried.
    #[test]
    fn refuses_an_ordinary_parent_even_if_the_lock_is_busy() {
        let fixture = Fixture::new("parent");
        let identity = fixture.create();
        let held = fixture.open(identity).unwrap();
        assert_eq!(fixture.open(identity).err(), Some(Refusal::Busy));
        assert_eq!(fixture.acquire(identity).err(), Some(Refusal::Unavailable));
        drop(held);
        assert_eq!(fixture.acquire(identity).err(), Some(Refusal::Unavailable));
        // Nothing was kept open or changed.
        assert!(fixture.open(identity).is_ok());
    }

    /// Both files are there at once, each opened by its fixed name.
    #[test]
    fn the_monitor_and_owner_locks_are_held_and_released_separately() {
        let fixture = Fixture::new("separate");
        let owner = fixture.create();
        let monitor = fixture.create_named("monitor.lock");
        let held = fixture.open(owner).unwrap();
        for _ in 0..2 {
            let lock = fixture.open_lock(Lock::Monitor, monitor).unwrap();
            let again = fixture.open_lock(Lock::Monitor, monitor).err();
            assert_eq!(again, Some(Refusal::Busy));
            // It can be taken again after this, while the other is still held.
            drop(lock);
        }
        drop(held);
        // Neither is accepted as the other.
        for (lock, other) in [(Lock::Owner, monitor), (Lock::Monitor, owner)] {
            let refused = fixture.open_lock(lock, other).err();
            assert_eq!(refused, Some(Refusal::Unavailable), "{lock:?}");
        }
        // Nor is the owner lock used if the monitor lock is missing.
        fs::remove_file(fixture.path(MONITOR_NAME)).unwrap();
        let missing = fixture.open_lock(Lock::Monitor, owner).err();
        assert_eq!(missing, Some(Refusal::Unavailable));
        assert_eq!(fs::read_dir(&fixture.folder.0).unwrap().count(), 1);
    }

    /// Without the lock there is nothing to arm the flag with. The busy file shows
    /// that the folder is refused before the file is tried.
    #[test]
    fn a_monitor_lock_in_an_ordinary_folder_gives_no_mark() {
        let fixture = Fixture::new("monitor");
        let identity = fixture.create_named(MONITOR_NAME);
        let held = fixture.open_lock(Lock::Monitor, identity).unwrap();
        let acquired = MonitorLock::acquire(
            fixture.parent.as_handle(),
            fixture.expected(identity),
            &SERVICE,
        )
        .map(|mut lock| StartupMark::arm(&mut lock, None).armed());
        assert_eq!(acquired, Err(Refusal::Unavailable));
        drop(held);
        // Nothing was kept open.
        assert!(fixture.open_lock(Lock::Monitor, identity).is_ok());
    }

    /// Stops at the ordinary lock folder, before the lock or the data folder's
    /// parent is tried: only an administrator could set up ones that suit.
    #[test]
    fn refuses_a_data_parent_with_an_ordinary_lock_folder() {
        let fixture = Fixture::new("locked");
        let identity = fixture.create();
        let root = Fixture::new("locked-root");
        fs::create_dir(root.path(OTHER)).unwrap();
        let parent = native::open(Some(root.parent.as_handle()), OTHER, Open::Folder).unwrap();
        let id = native::identity(parent.as_handle()).unwrap().id;
        drop(parent);
        for name in [OTHER, "absent"] {
            let held = LockedParent::acquire(
                fixture.parent.as_handle(),
                fixture.expected(identity),
                root.parent.as_handle(),
                name,
                id,
                &SERVICE,
            )
            .map(|locked| locked.hold_data("data", id).is_some());
            assert_eq!(held, Err(Refusal::Unavailable));
        }
        // Nothing was kept open or created.
        assert!(fixture.open(identity).is_ok());
        assert_eq!(fs::read_dir(&root.folder.0).unwrap().count(), 1);
        fs::rename(root.path(OTHER), root.path(NAME)).unwrap();
    }

    /// The file is as expected apart from its owner and rules, which can be read
    /// through the same handle.
    #[test]
    fn refuses_an_ordinary_file_for_its_permissions() {
        let fixture = Fixture::new("permissions");
        let identity = fixture.create();
        // Asks only for the size, so it always fails: for want of space if the
        // handle may read permissions, and otherwise for want of access.
        let size_error = |file: &OwnedHandle| {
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
        assert_eq!(size_error(&data), ERROR_ACCESS_DENIED.to_hresult());
        drop(data);
        let file = fixture.open(identity).unwrap();
        assert_eq!(size_error(&file), ERROR_INSUFFICIENT_BUFFER.to_hresult());
        for lock in [Lock::Owner, Lock::Monitor] {
            assert!(!lock.matches(file.as_handle(), &SERVICE), "{lock:?}");
        }
    }

    #[test]
    fn a_missing_lock_is_not_created() {
        let fixture = Fixture::new("missing");
        let identity = fixture.create();
        fs::remove_file(fixture.path(NAME)).unwrap();
        assert_eq!(fixture.open(identity).err(), Some(Refusal::Unavailable));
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

//! Checking that a data folder, a data file made inside it, the data folder's
//! parent, the owner lock, the monitor lock or the separate folder that holds both
//! locks has the one owner and set of access rules proposed for it, and holding such
//! a data folder and its parent in place, also together with the owner lock in one
//! storage location.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`. Only
//! `create_location` creates such folders and both locks' files, all new and empty.
//! Only `install_location` calls it and records the result in the registry, where
//! `with_recorded_location` finds it after a restart of the process, until
//! `mark_for_reset` retires that record. From the same record, `with_recorded_monitor`
//! takes the monitor lock, also while a writer holds the location, and
//! `acquire_observation_guard` returns an `ObservationGuard`, also while both locks are
//! held. `with_guarded_monitor` holds that guard and then the lock for a monitor's whole
//! run, or the guard alone if the lock is refused. To retire the record, `mark_for_reset`
//! takes that guard and both locks itself.
//! Only `create_inventory_file` creates the inventory file, new and empty, and returns its
//! ID. Only
//! `create_and_send_inventory_file` calls it and sends that ID to the installer's
//! `FileIdReceiver`. The installer must then pass it to `bind_file`, which alone adds
//! that file to an active record. While the service is stopped, `check_active_file`
//! tells whether such a record names the one file that is there. Once the record is
//! retired, `check_retired_file` looks for that file and only `remove_retired_file`
//! removes it. If that was interrupted, `observe_retired_file` tells whether the folder
//! shows that file or nothing. `bind_file` and these four are all that list a data
//! folder. `PreparedStreams` and `open_streams` connect the monitor to a running
//! writer, which `parse_start_arguments` tells what to open and whether the monitor
//! knows of a gap, and whose process the monitor must hold as a `WriterProcess`. They
//! touch no storage. `StartupMark` sets one registry flag, apart from that record, for
//! a run of the monitor and tells whether an earlier run left it set, so that a run
//! that ended before a writer began is noticed. The monitor must hold its
//! `MonitorLock` for that.
//! Nothing calls any of them outside tests.
//!
//! A match describes what was read at that moment and nothing else. It is no
//! permission to use, change, replace or delete anything, and does not show
//! who had access before, what anyone can effectively do now, or that files
//! inside a folder are protected or safe. A refusal gives no reason and must
//! never lead to replacing data: only the encodings measured on Windows are
//! accepted, so an equivalent one may be refused. Apart from that one record
//! and that flag, nothing is kept for a later process start.

use crate::{
    candidates::MARKED,
    inspect,
    native::{self, Exposure, Open},
    owner_lock::{ExpectedLock, LockedParent, MonitorLock, Refusal},
    permissions,
};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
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

mod contents;
mod handoff;
mod process;
mod record;
mod setup;
mod startup;
mod streams;

pub use contents::RetiredContents;
pub use handoff::{FileIdReceiver, create_and_send_inventory_file};
pub use process::WriterProcess;
pub use record::{
    Reset, acquire_observation_guard, bind_file, check_active_file, check_retired_file,
    create_inventory_file, install_location, mark_for_reset, observe_retired_file,
    remove_retired_file, with_guarded_monitor, with_recorded_location, with_recorded_monitor,
};
pub use startup::StartupMark;
pub use streams::{PreparedStreams, open_streams, parse_start_arguments};

/// The names of the locks' folder and the data folder's parent in a location.
const COORDINATION: &str = "coordination";
const INVENTORY: &str = "inventory";
/// The data folder's name in its parent.
const DATA: &str = "data";

/// Bytes in the only descriptor accepted for a data folder.
const BYTES: usize = 188;
/// The same in little-endian 32-bit units, which all its parts are aligned to.
const UNITS: usize = BYTES / size_of::<u32>();
/// Bytes and units in the only descriptor accepted for a data file.
const FILE_BYTES: usize = 164;
const FILE_UNITS: usize = FILE_BYTES / size_of::<u32>();
/// Bytes and units in the only descriptor accepted for each `Role`.
const ROLE_BYTES: usize = 128;
const ROLE_UNITS: usize = ROLE_BYTES / size_of::<u32>();
/// Bytes and units in the only descriptor accepted for the monitor lock.
const MONITOR_BYTES: usize = 88;
const MONITOR_UNITS: usize = MONITOR_BYTES / size_of::<u32>();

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

/// An existing folder set up as the parent of a data folder, held so that it
/// stays under its name.
///
/// While this is held, an ordinary rename of the parent is refused, as measured
/// on local NTFS disks. Nothing is promised about other file systems or other
/// ways to move a folder. The data folder inside can still be renamed until
/// `hold_data` holds it too.
///
/// This is not a lock. Any number of these can hold one folder at once. An open
/// conflicts with the hold if it asks to delete the folder, or if it asks to
/// list it, pass through it or add to it without sharing reading. That differs
/// from `HeldDirectory`, which needs writing to be shared. An open that already
/// conflicts prevents the hold.
///
/// The folder, its name, owner and rules were as expected at some moment while
/// it was being taken, not all at the same one. Its attributes, permissions and
/// contents may change later, and it may be reachable by other paths. As IDs can
/// be reused, this does not show who made it. The folders above it are not held,
/// so this does not show that a whole path is safe to use, for SQLite or
/// anything else.
#[must_use = "the folder is released when this is dropped"]
pub struct HeldParent<'r> {
    folder: OwnedHandle,
    _root: BorrowedHandle<'r>,
    volume: u32,
    service: [u32; 5],
}

impl<'r> HeldParent<'r> {
    /// Tries once to hold the folder `name` in `root`, which must have file ID
    /// `id` on the volume with serial number `volume`, and the owner and rules
    /// proposed for the parent of the data folder of the service with SID
    /// `S-1-5-80-` and then `service`. Nothing is created, changed or listed, and
    /// nothing inside the folder is looked up. `None` gives no reason, leaves
    /// nothing held, and must never lead to repairing or replacing the folder or
    /// to expecting another one. The calls to Windows can block, and a refused
    /// folder may be held briefly.
    ///
    /// The caller must supply, trust and pin `root` and the folders above it just
    /// as `HeldDirectory::hold` requires for its `parent`, from before this call
    /// until the hold is dropped. `name`, `volume`, `id` and `service` must come
    /// from a trusted source independent of the folder. None of that is checked,
    /// nor whether this process may pass through the folders or is the only one
    /// using them.
    pub fn hold(
        root: BorrowedHandle<'r>,
        name: &str,
        volume: u32,
        id: u64,
        service: &[u32; 5],
    ) -> Option<Self> {
        let folder = hold_expected(Held::Parent, root, name, volume, id, service)?;
        Some(Self {
            folder,
            _root: root,
            volume,
            service: *service,
        })
    }

    /// Tries once to hold the data folder `name` in this one, as
    /// `HeldDirectory::hold` does, for the same volume and service. `name` and
    /// the folder's file ID `id` must come from a trusted source independent of
    /// both folders. This parent stays held at least as long as the result.
    pub fn hold_data(&self, name: &str, id: u64) -> Option<HeldDirectory<'_>> {
        HeldDirectory::hold(
            self.folder.as_handle(),
            name,
            self.volume,
            id,
            &self.service,
        )
    }
}

/// Does nothing itself: the folder's handle is closed right after, as it would
/// be without this. Its presence makes the borrow of `root` last until this is
/// dropped, even at the end of a scope. Without it, the borrow could end at the
/// last use, so `root` could be closed first, and with it any sharing that its
/// handle refuses. Leaking this, as with `mem::forget`, still ends the borrow
/// and leaves the handle open.
impl Drop for HeldParent<'_> {
    fn drop(&mut self) {}
}

/// An existing data folder, held so that it stays under its name.
///
/// While this is held, an ordinary rename of the folder is refused, as measured
/// on local NTFS disks: renaming needs an open that may delete, which the hold
/// does not share. Nothing is promised about other file systems or other ways
/// to move a folder.
///
/// This is not a lock. Any number of these can hold one folder at once, and
/// others may still open it, list it and change what is in it. An open conflicts
/// with the hold if it asks to delete the folder, or if it asks to list it, pass
/// through it or add to it without sharing writing. One that already exists
/// prevents the hold. Asking only for attributes, permissions or synchronizing
/// is not subject to sharing, so such an open neither conflicts nor pins.
///
/// The folder, its name, owner and rules were as expected at some moment while
/// it was being taken, not all at the same one. Nothing keeps its attributes or
/// permissions, or anything inside it, from changing later. Someone with enough
/// rights, perhaps the trusted service itself, might even turn it into a reparse
/// point; whether the service could was not tested. The folders above it are not
/// held here either, though `HeldParent` can hold the nearest. So this does not
/// show that a path to the folder is safe to use, for SQLite or anything else,
/// which still relies on trusted parties cooperating.
#[must_use = "the folder is released when this is dropped"]
pub struct HeldDirectory<'p> {
    folder: OwnedHandle,
    _parent: BorrowedHandle<'p>,
}

impl<'p> HeldDirectory<'p> {
    /// Tries once to hold the folder `name` in `parent`, which must have file ID
    /// `id` on the volume with serial number `volume`, and the owner and rules
    /// that `matches` requires for `service`. Nothing is created, changed or
    /// listed. `None` gives no reason, leaves nothing held, and must never lead
    /// to repairing or replacing the folder or to expecting another one. The
    /// calls to Windows can block, and a refused folder may be held briefly.
    ///
    /// `parent` must be a synchronous handle to a protected folder on a local
    /// NTFS disk, opened unfollowed, with cloud placeholders exposed. The caller
    /// must trust it and the folders above it, and keep them all pinned from
    /// before this call until the hold is dropped. Keeping `parent` open is not
    /// enough for that if it only reads attributes or permissions. `name`,
    /// `volume`, `id` and `service` must come from a trusted source independent
    /// of the folder.
    ///
    /// That `name` is a single valid one is checked, as are the folder's
    /// attributes, volume, ID, owner and rules. Everything about `parent` and the
    /// folders above it, and where the expected values came from, is not, and
    /// remains up to the caller.
    pub fn hold(
        parent: BorrowedHandle<'p>,
        name: &str,
        volume: u32,
        id: u64,
        service: &[u32; 5],
    ) -> Option<Self> {
        let folder = hold_expected(Held::Data, parent, name, volume, id, service)?;
        Some(Self {
            folder,
            _parent: parent,
        })
    }
}

/// Does nothing itself: the folder's handle is closed right after, as it would
/// be without this. Its presence makes the borrow of `parent` last until this is
/// dropped, even at the end of a scope. Without it, the borrow could end at the
/// last use, so a parent or lock that lent it could be released first. Leaking
/// this, as with `mem::forget`, still ends the borrow and leaves the handle open.
impl Drop for HeldDirectory<'_> {
    fn drop(&mut self) {}
}

/// Which existing folders and owner lock file make up one storage location, all on
/// the volume of that lock. The monitor lock is not part of this, as a writer neither
/// needs nor checks it.
///
/// These must come from one trusted source outside the location that says they
/// belong together. Reading them from the location would make any one match.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedLocation {
    /// The file ID of the location's top folder, high part first.
    pub location_id: u64,
    /// The volume, and the owner lock's folder and file.
    pub lock: ExpectedLock,
    /// The file ID of the data folder's parent, high part first.
    pub inventory_id: u64,
}

/// Tries once to hold the existing storage location `name` directly in `root`,
/// take its owner lock and hold its data folder's parent, then calls `use_it` with both
/// and returns its result. Everything is released before this returns.
///
/// The top folder `name` must have the owner and rules that `HeldParent` requires,
/// reused here although it holds no data folder itself. In it, `coordination`
/// must be the lock's folder and `inventory` the data folder's parent, which
/// `LockedParent::acquire` checks. Both are opened only in the held top folder,
/// never by path. Nothing is created, listed, changed or repaired.
///
/// The caller must supply a synchronous handle to the root of the fixed local
/// NTFS volume that Windows runs from, opened unfollowed, and must have checked
/// its owner, rules and place. The handle must stay open and the volume mounted
/// throughout. That it is the live volume matters: a clone or snapshot can have
/// the same serial number and IDs. Only that `root` is on a local NTFS disk is
/// checked here. `name` and `service` must come from the same trusted source as
/// `expected`. Which account this process runs as is not checked.
///
/// `Busy` comes only from opening the lock file and does not prove that another
/// owner has it. `Unavailable` is anything else, including all that comes before
/// the lock, such as another handle that conflicts with holding the top folder.
/// Neither may lead to repairing the location or using another one.
///
/// `use_it` must be trusted. It runs at most once, on this thread, with the lock
/// held for as long as it takes. It cannot return the guard or a folder held
/// through it, but leaking such a folder leaves that one held. The calls to
/// Windows can block too.
///
/// The top folder and the data folder's parent keep their names meanwhile, as
/// `HeldParent` describes. The lock's folder does not, so SYSTEM and
/// Administrators must cooperate. As IDs can be reused, success does not show
/// who made any of this. It does not make a whole path safe, for SQLite or
/// anything else, and is no permission to write. The order of release is not
/// known to hold if the process is ended.
pub fn with_locked_location<R>(
    root: BorrowedHandle<'_>,
    name: &str,
    expected: ExpectedLocation,
    service: &[u32; 5],
    use_it: impl FnOnce(&LockedParent<'_>) -> R,
) -> Result<R, Refusal> {
    let ExpectedLocation {
        location_id,
        lock,
        inventory_id,
    } = expected;
    // Dropped in reverse: the data folder's parent, the lock, the locks' folder,
    // then the top folder.
    let location = hold_location(root, name, lock.volume, location_id, service)?;
    let coordination = open_coordination(&location)?;
    let locked = LockedParent::acquire(
        coordination.as_handle(),
        lock,
        location.folder.as_handle(),
        INVENTORY,
        inventory_id,
        service,
    )?;
    Ok(use_it(&locked))
}

/// Tries once to take the monitor lock of the existing storage location `name` directly
/// in `root`, then calls `use_it` with it and returns its result. Everything is released
/// before this returns. `monitor_id` is the file ID of the lock's file, high part first,
/// and must come from the same trusted source as `expected`.
///
/// The top folder is held and the locks' folder opened as `with_locked_location` does,
/// with the same demands on the caller and the same limits. The owner lock and the data
/// folder's parent are neither needed nor looked at, so another process may hold them
/// meanwhile, or `use_it` may take them, as when a reset begins. Nothing is created,
/// listed, changed or repaired. What `MonitorLock::acquire` demands applies here too,
/// for each caller according to why it takes the lock.
///
/// `Busy` comes only from opening the monitor lock's file. `Unavailable` is anything
/// else.
fn with_monitor_lock<R>(
    root: BorrowedHandle<'_>,
    name: &str,
    expected: ExpectedLocation,
    monitor_id: u64,
    service: &[u32; 5],
    use_it: impl FnOnce(&mut MonitorLock<'_>) -> R,
) -> Result<R, Refusal> {
    let monitor = ExpectedLock {
        file_id: monitor_id,
        ..expected.lock
    };
    // Dropped in reverse: the lock, the locks' folder, then the top folder.
    let location = hold_location(root, name, monitor.volume, expected.location_id, service)?;
    let coordination = open_coordination(&location)?;
    let mut lock = MonitorLock::acquire(coordination.as_handle(), monitor, service)?;
    Ok(use_it(&mut lock))
}

/// The only one of its kind for one locks' folder, taken by a monitor to run alone, or by
/// `mark_for_reset` to begin a reset while no such monitor runs. A monitor must keep it for
/// its whole run, not only while it observes, as `with_guarded_monitor` does.
///
/// While this is held, taking another for the same folder is refused, as is an ordinary
/// rename of that folder, as measured on a local NTFS disk. Neither lock in the folder is
/// taken, and both can be taken and released meanwhile. Windows releases the folder when
/// the process ends, so nothing is left to clean up.
///
/// It excludes only within the one folder that the record names. Another installation, or
/// a location that was moved, copied or made again elsewhere, may have its own folder and
/// so its own guard, and both could then be held at once. It excludes only processes that
/// ask for it too: not older versions, the console, or an administrator who interferes.
/// Of all maintenance, only beginning a reset asks for it, before both locks. Setup,
/// binding a file and all that needs a retired record do not. Each of these, beginning a
/// reset included, must still keep monitors out in another way.
///
/// It is no permission to monitor, to start a writer or to start, change or stop a trace,
/// and does not show that no trace or other reader exists.
#[must_use = "another monitor may run, or a reset begin, once this is dropped"]
pub struct ObservationGuard<'r> {
    // Dropped in this order.
    _coordination: OwnedHandle,
    _location: HeldParent<'r>,
}

/// Tries once to take the observation guard of the existing storage location `name`
/// directly in `root`, with the demands and limits of `with_locked_location` for
/// everything but the owner lock and the data folder's parent, which are not looked at.
/// The locks' folder must have the ID in `expected` and pass `matches_lock_parent`, and is
/// checked again under its name once held. Nothing is created, listed, changed or repaired.
///
/// Every refusal is `Unavailable`, also when another guard exists.
fn hold_observation<'r>(
    root: BorrowedHandle<'r>,
    name: &str,
    expected: ExpectedLocation,
    service: &[u32; 5],
) -> Result<ObservationGuard<'r>, Refusal> {
    let ExpectedLock {
        volume, parent_id, ..
    } = expected.lock;
    let location = hold_location(root, name, volume, expected.location_id, service)?;
    let top = location.folder.as_handle();
    let held = Held::Coordination;
    let coordination = hold_expected(held, top, COORDINATION, volume, parent_id, service)
        .ok_or(Refusal::Unavailable)?;
    Ok(ObservationGuard {
        _coordination: coordination,
        _location: location,
    })
}

/// Holds the top folder of a location if `root` is on a local NTFS disk.
fn hold_location<'r>(
    root: BorrowedHandle<'r>,
    name: &str,
    volume: u32,
    id: u64,
    service: &[u32; 5],
) -> Result<HeldParent<'r>, Refusal> {
    if !permissions::local_disk(root) || !native::ntfs(root) {
        return Err(Refusal::Unavailable);
    }
    HeldParent::hold(root, name, volume, id, service).ok_or(Refusal::Unavailable)
}

/// Opens the locks' folder in the held top folder. It is not checked or pinned. Cloud
/// placeholders are exposed only until this returns.
fn open_coordination(location: &HeldParent<'_>) -> Result<OwnedHandle, Refusal> {
    let _exposed = Exposure::new().ok_or(Refusal::Unavailable)?;
    let top = Some(location.folder.as_handle());
    native::open(top, COORDINATION, Open::FolderAndPermissions).map_err(|_| Refusal::Unavailable)
}

/// Which folder is held. Decides both how it is opened and what it must match.
#[derive(Clone, Copy, Debug)]
enum Held {
    /// The parent of the data folder.
    Parent,
    /// The data folder.
    Data,
    /// The locks' folder, which only one can hold at a time.
    Coordination,
}

impl Held {
    /// Asks for a right that the folder's rules give the service or, for the locks'
    /// folder, only SYSTEM and Administrators.
    fn mode(self) -> Open {
        match self {
            Held::Parent => Open::HoldParent,
            Held::Data => Open::HoldFolder,
            Held::Coordination => Open::GuardFolder,
        }
    }
}

/// Holds the folder `name` in `parent` if it is the expected one, still has that
/// name once held, and has the owner and rules that `held` requires.
fn hold_expected(
    held: Held,
    parent: BorrowedHandle<'_>,
    name: &str,
    volume: u32,
    id: u64,
    service: &[u32; 5],
) -> Option<OwnedHandle> {
    // Covers every open and check, and ends before this returns.
    let exposed = Exposure::new()?;
    let found = look_up(&exposed, parent, name, volume, id)?;
    let folder = hold_found(&exposed, held, found, parent, name, volume, id)?;
    let handle = folder.as_handle();
    let matched = match held {
        Held::Parent => matches_parent(Role::DataParent, handle, volume, id, service),
        Held::Data => matches(handle, volume, id, service),
        Held::Coordination => matches_lock_parent(handle, volume, id, service),
    };
    matched.then_some(folder)
}

/// Opens `name` in `parent` for its attributes only, if it is the plain folder
/// with the usable ID `id` on `volume`. The handle does not hold it in place.
fn look_up(
    _exposed: &Exposure,
    parent: BorrowedHandle<'_>,
    name: &str,
    volume: u32,
    id: u64,
) -> Option<OwnedHandle> {
    if !inspect::valid_name(name) {
        return None;
    }
    let folder = native::open(Some(parent), name, Open::SyncFolder).ok()?;
    let found = native::identity(folder.as_handle()).ok()?;
    expected_folder(found, volume, id).then_some(folder)
}

/// Holds the folder that `look_up` returned as `found` for the same arguments,
/// if it still has that name once held. Its owner and rules are not checked.
fn hold_found(
    exposed: &Exposure,
    held: Held,
    found: OwnedHandle,
    parent: BorrowedHandle<'_>,
    name: &str,
    volume: u32,
    id: u64,
) -> Option<OwnedHandle> {
    // Not by name, which could by now be a file that this would open for writing
    // or executing.
    let folder = native::open(Some(found.as_handle()), "", held.mode()).ok()?;
    // The folder could be moved, and another put in its place, until it was held.
    look_up(exposed, parent, name, volume, id)?;
    Some(folder)
}

/// Whether `handle` is the plain folder with file ID `id` on the volume with
/// serial number `volume`, owned by Administrators, whose protected rules are
/// exactly those proposed for the data folder of the service with SID
/// `S-1-5-80-` and then `service`. The data folder's parent and the locks' folder
/// each have other rules.
///
/// The caller must supply a synchronous handle with `READ_CONTROL` and
/// `FILE_READ_ATTRIBUTES` to a folder on a local NTFS disk. It must have opened
/// the folder unfollowed, with cloud placeholders exposed, under parents it
/// trusts, and pinned it. `volume`, `id` and `service` must come from a trusted
/// source independent of the folder. Only the folder's attributes, volume, ID,
/// owner and rules are checked.
///
/// The attributes and ID are read together, before the owner and rules, so the
/// two reads may describe different moments, and either call can block.
pub fn matches(handle: BorrowedHandle<'_>, volume: u32, id: u64, service: &[u32; 5]) -> bool {
    let Ok(found) = native::identity(handle) else {
        return false;
    };
    expected_folder(found, volume, id)
        && read_descriptor(handle)
            .is_some_and(|(descriptor, bytes)| fits(found.attributes, bytes, &descriptor, service))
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
/// If SQLite may be using the file, the caller must share reading, writing and
/// deleting, should not ask for access to the data, and should close the handle
/// soon, as a deleted file can remain until its last handle closes. Such a handle
/// keeps hold of the file but not of its name: the file can still be changed,
/// renamed or deleted at any time, so having no link left can be an ordinary
/// race.
///
/// Only before SQLite first uses the file, or once it has closed it for good, may a
/// handle that shares nothing be checked instead, as `create_inventory_file`,
/// `bind_file`, `check_active_file`, `check_retired_file`, `observe_retired_file` and
/// `remove_retired_file` do. SQLite could not open the file meanwhile.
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
/// exactly those proposed for the folder meant for nothing but the owner lock of the
/// service with SID `S-1-5-80-` and then `service`, and the monitor lock. What is
/// in the folder is not checked. The rules grant that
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
    matches_parent(Role::LockFolder, handle, volume, id, service)
}

/// What `matches_lock_parent` describes, for the folder that `role` names.
fn matches_parent(
    role: Role,
    handle: BorrowedHandle<'_>,
    volume: u32,
    id: u64,
    service: &[u32; 5],
) -> bool {
    let Ok(found) = native::identity(handle) else {
        return false;
    };
    read_descriptor(handle).is_some_and(|(descriptor, bytes)| {
        parent_fits(role, found, bytes, &descriptor, volume, id, service)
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
        .is_some_and(|(descriptor, bytes)| role_fits(Role::LockFile, bytes, &descriptor, service))
}

/// Whether `handle` is owned by Administrators and has exactly the protected rules
/// proposed for the monitor lock: full access for SYSTEM and Administrators, and
/// nothing for the service or anyone else.
///
/// Only the owner and rules are checked. The caller must supply the handle that
/// holds the lock, just as for `matches_owner_lock`. The call can block.
pub fn matches_monitor_lock(handle: BorrowedHandle<'_>) -> bool {
    read_descriptor(handle).is_some_and(|(descriptor, bytes)| monitor_fits(bytes, &descriptor))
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

/// Whether what was `found` is an unmarked folder with the usable ID `id` on
/// `volume`.
fn expected_folder(found: native::Identity, volume: u32, id: u64) -> bool {
    plain_folder(found.attributes)
        && found.volume == volume
        && found.id == id
        && id != 0
        && id != u64::MAX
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

/// What is set up with one rule each for SYSTEM, Administrators and the service.
/// Only the service's rights and what is inherited differ. The monitor lock has no
/// rule for the service, so `monitor_fits` checks it instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// The folder that holds the lock files.
    LockFolder,
    /// The owner lock's file.
    LockFile,
    /// The folder that holds the data folder.
    DataParent,
}

/// Whether what was `found` and the descriptor, reported as `bytes` long, are
/// those of the folder that `role` names, set up for `service`, with the usable
/// ID `id` on `volume`.
fn parent_fits(
    role: Role,
    found: native::Identity,
    bytes: u32,
    descriptor: &[u32; ROLE_UNITS],
    volume: u32,
    id: u64,
    service: &[u32; 5],
) -> bool {
    expected_folder(found, volume, id) && role_fits(role, bytes, descriptor, service)
}

/// Whether the descriptor, reported as `bytes` long, is that of `role` set up
/// for `service`.
fn role_fits(role: Role, bytes: u32, descriptor: &[u32; ROLE_UNITS], service: &[u32; 5]) -> bool {
    // The service may read attributes and permissions, and synchronize. The owner
    // lock's file also lets its data be read, with the bit that would allow listing
    // on a folder. The data folder's parent also lets the service pass through it.
    //
    // Only that parent has its rules for SYSTEM and Administrators inherited, by
    // everything, so that something made in it by mistake would have them. The
    // data folder does not rely on this, as its own rules are protected.
    let (flags, rights) = match role {
        Role::LockFolder => (0, 0x0012_0080),
        Role::LockFile => (0, 0x0012_0081),
        Role::DataParent => (0x0300, 0x0012_00A0),
    };
    bytes as usize == ROLE_BYTES && three_rules(flags, rights, descriptor, service)
}

/// Whether the descriptor is owned by Administrators and has exactly three protected
/// rules, in any order: full access for SYSTEM and Administrators, both with the
/// inheritance `flags`, and `rights` for `service`. The caller must check the size
/// that Windows reported for it.
fn three_rules(
    flags: u32,
    rights: u32,
    descriptor: &[u32; ROLE_UNITS],
    service: &[u32; 5],
) -> bool {
    let &[a, b, c, d, e] = service;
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
    // Laid out as a data folder's.
    let mut expected: [&[u32]; 3] = [
        // SYSTEM and Administrators: full access.
        &[0x0014_0000 | flags, 0x001F_01FF, ONE_PART, NT, 18],
        &[0x0018_0000 | flags, 0x001F_01FF, TWO_PARTS, NT, 32, 544],
        // The service, never inherited.
        &[0x0028_0000, rights, SIX_PARTS, NT, 80, a, b, c, d, e],
    ];
    descriptor
        .strip_prefix(&header)
        .is_some_and(|rules| each_once(rules, &mut expected))
}

/// Whether the descriptor, reported as `bytes` long, is that of the monitor lock.
fn monitor_fits(bytes: u32, descriptor: &[u32; MONITOR_UNITS]) -> bool {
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
        // The DACL: revision 2, 52 bytes and 2 rules.
        0x0034_0002,
        2,
    ];
    // Laid out as a data folder's, without flags.
    let mut expected: [&[u32]; 2] = [
        // SYSTEM and Administrators: full access.
        &[0x0014_0000, 0x001F_01FF, ONE_PART, NT, 18],
        &[0x0018_0000, 0x001F_01FF, TWO_PARTS, NT, 32, 544],
    ];
    bytes as usize == MONITOR_BYTES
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
        fs::{self, File, OpenOptions},
        os::windows::fs::OpenOptionsExt,
        path::PathBuf,
    };
    use windows::Win32::{
        Foundation::STATUS_INVALID_PARAMETER,
        Security::{CONTAINER_INHERIT_ACE, GetSecurityDescriptorLength, OBJECT_INHERIT_ACE},
        Storage::FileSystem::{
            DELETE, FILE_ACCESS_RIGHTS, FILE_ADD_FILE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_ARCHIVE,
            FILE_ATTRIBUTE_HIDDEN, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
            FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            FILE_TRAVERSE, READ_CONTROL, SYNCHRONIZE,
        },
    };

    pub const SERVICE: [u32; 5] = [11, 22, 33, 44, 55];
    const FOLDER: u32 = FILE_ATTRIBUTE_DIRECTORY.0;
    /// A made-up volume and folder on it, with both halves of the ID in use.
    const VOLUME: u32 = 7;
    const ID: u64 = 0x0005_0000_0000_1234;

    /// A SID as Windows stores it.
    pub fn sid(authority: u8, parts: &[u32]) -> Vec<u8> {
        let mut sid = vec![1, parts.len() as u8, 0, 0, 0, 0, 0, authority];
        sid.extend(parts.iter().flat_map(|part| part.to_le_bytes()));
        sid
    }

    /// An allow rule as Windows stores it.
    pub fn allow(flags: u8, rights: u32, sid: &[u8]) -> Vec<u8> {
        let size = (8 + sid.len() as u16).to_le_bytes();
        let mut rule = vec![0, flags, size[0], size[1]];
        rule.extend(rights.to_le_bytes());
        rule.extend(sid);
        rule
    }

    /// The control, owner and DACL of the descriptor that Windows makes from the
    /// SDDL text `rules`, which must have no group or SACL. The owner must be
    /// Administrators.
    pub fn converted(rules: &str) -> (u32, Vec<u32>, Vec<u32>) {
        let descriptor = setup::descriptor(rules).unwrap();
        // SAFETY: the conversion returned a valid self-relative descriptor, so it
        // is one block of the length reported, and it outlives the copy.
        let bytes = unsafe {
            let bytes = GetSecurityDescriptorLength(PSECURITY_DESCRIPTOR(descriptor.0));
            std::slice::from_raw_parts(descriptor.0.cast::<u8>(), bytes as usize).to_vec()
        };
        let (units, rest) = bytes.as_chunks();
        assert!(rest.is_empty());
        let units: Vec<u32> = units.iter().map(|&unit| u32::from_le_bytes(unit)).collect();
        // Its first five units are the revision and control, then the offsets of
        // the owner, group, SACL and DACL.
        let [control, owner, group, sacl, dacl] = *units.first_chunk().unwrap();
        assert_eq!([group, sacl], [0; 2]);
        // Administrators has two parts, and a DACL starts with its size.
        let owner = &units[owner as usize / 4..][..4];
        let dacl = &units[dacl as usize / 4..];
        let dacl = &dacl[..(dacl[0] >> 16) as usize / 4];
        // Nothing else was in it.
        assert_eq!(5 + owner.len() + dacl.len(), units.len());
        (control, owner.to_vec(), dacl.to_vec())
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
        let parents = PARENTS.map(|role| (role, role_descriptor(&role_rules(role))));
        let accepted = |attributes| {
            let found = native::Identity {
                attributes,
                volume: VOLUME,
                id: ID,
            };
            let [lock, data_parent] = parents.map(|(role, (units, bytes))| {
                parent_fits(role, found, bytes, &units, VOLUME, ID, &SERVICE)
            });
            let data = fits(attributes, data_bytes, &data, &SERVICE);
            [data, lock, data_parent]
        };
        assert_eq!(accepted(FOLDER), [true; 3]);
        assert_eq!(accepted(FOLDER | FILE_ATTRIBUTE_HIDDEN.0), [true; 3]);
        assert_eq!(accepted(0), [false; 3]);
        assert_eq!(accepted(FILE_ATTRIBUTE_ARCHIVE.0), [false; 3]);
        for marker in (0..32).map(|bit| 1 << bit).filter(|bit| MARKED & bit != 0) {
            assert_eq!(accepted(FOLDER | marker), [false; 3], "{marker:#x}");
        }
    }

    /// Everything else about the folder is as expected, as it would be for
    /// another folder set up for the same service.
    #[test]
    fn only_the_expected_lock_folder_or_data_parent_is_accepted() {
        for role in PARENTS {
            let (units, bytes) = role_descriptor(&role_rules(role));
            let accepted = |(found_volume, found_id), (volume, id)| {
                let found = native::Identity {
                    attributes: FOLDER,
                    volume: found_volume,
                    id: found_id,
                };
                parent_fits(role, found, bytes, &units, volume, id, &SERVICE)
            };
            let expected = (VOLUME, ID);
            assert!(accepted(expected, expected));
            // The volume and each half of the ID count.
            for other in [(VOLUME + 1, ID), (VOLUME, ID ^ 1), (VOLUME, ID ^ 1 << 32)] {
                assert!(!accepted(other, expected), "{role:?} {other:x?}");
                assert!(accepted(other, other), "{role:?} {other:x?}");
            }
            // Unusable IDs never match, even each other.
            for id in [0, u64::MAX] {
                assert!(!accepted((VOLUME, id), (VOLUME, id)), "{role:?} {id:#x}");
            }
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
            assert!(!matches(handle, found.volume, found.id, &SERVICE));
            for role in PARENTS {
                let matched = matches_parent(role, handle, found.volume, found.id, &SERVICE);
                assert!(!matched, "{role:?}");
            }
        }
    }

    /// Those that any number can hold at once.
    const HELD: [Held; 2] = [Held::Parent, Held::Data];

    /// The name each test gives the folder to hold, and the only other one used.
    pub const NAME: &str = "data";
    pub const OTHER: &str = "other";

    /// A new folder in the temp folder that this test alone owns. Dropping it
    /// removes the two names used here, each a file or a folder holding at most
    /// files or empty folders with the same names, and then the folder itself.
    pub struct Folder(pub PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            let remove = |path: PathBuf| {
                if fs::remove_file(&path).is_err() {
                    let _ = fs::remove_dir(path);
                }
            };
            for name in [NAME, OTHER] {
                let path = self.0.join(name);
                for inside in [NAME, OTHER] {
                    remove(path.join(inside));
                }
                remove(path);
            }
            let removed = fs::remove_dir(&self.0);
            if !std::thread::panicking() {
                removed.expect("could not remove a fixture folder");
            }
        }
    }

    /// The parent, held so that it cannot be renamed, is closed before the
    /// folder is removed.
    pub struct Fixture {
        pub parent: File,
        pub folder: Folder,
    }

    impl Fixture {
        /// Expects the temp folder on a local NTFS disk.
        pub fn new(label: &str) -> Self {
            let id = std::process::id();
            let path = std::env::temp_dir().join(format!("stillwatch-data-folder-{id}-{label}"));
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

        pub fn path(&self, name: &str) -> PathBuf {
            self.folder.0.join(name)
        }

        /// Creates the folder to hold and returns its volume and ID.
        pub fn create(&self) -> (u32, u64) {
            fs::create_dir(self.path(NAME)).unwrap();
            let parent = Some(self.parent.as_handle());
            let folder = native::open(parent, NAME, Open::SyncFolder).unwrap();
            let found = native::identity(folder.as_handle()).unwrap();
            (found.volume, found.id)
        }

        fn look_up(&self, name: &str, (volume, id): (u32, u64)) -> Option<OwnedHandle> {
            let exposed = Exposure::new().unwrap();
            look_up(&exposed, self.parent.as_handle(), name, volume, id)
        }

        /// Everything `hold_expected` does after the first lookup, apart from
        /// checking the owner and rules, which only an administrator could set
        /// up as expected.
        fn hold_found(
            &self,
            held: Held,
            found: OwnedHandle,
            (volume, id): (u32, u64),
        ) -> Option<OwnedHandle> {
            let exposed = Exposure::new().unwrap();
            let parent = self.parent.as_handle();
            hold_found(&exposed, held, found, parent, NAME, volume, id)
        }

        /// Both steps with nothing in between.
        pub(super) fn hold(&self, held: Held, identity: (u32, u64)) -> Option<OwnedHandle> {
            self.hold_found(held, self.look_up(NAME, identity)?, identity)
        }

        /// Whether it can be renamed. If so, it is renamed back.
        pub fn renames(&self) -> bool {
            let renamed = fs::rename(self.path(NAME), self.path(OTHER)).is_ok();
            if renamed {
                fs::rename(self.path(OTHER), self.path(NAME)).unwrap();
            }
            renamed
        }
    }

    #[test]
    fn a_held_folder_cannot_be_renamed_until_every_hold_is_dropped() {
        let fixture = Fixture::new("held");
        let identity = fixture.create();
        for held in HELD {
            // Finding the folder is not enough to keep it in place.
            let found = fixture.look_up(NAME, identity).unwrap();
            assert!(fixture.renames());
            let first = fixture.hold_found(held, found, identity).unwrap();
            let second = fixture.hold(held, identity).unwrap();
            for folder in [first, second] {
                assert!(!fixture.renames(), "{held:?}");
                drop(folder);
            }
            assert!(fixture.renames(), "{held:?}");
        }
    }

    /// The folder found first is moved before it is held, and so is no longer the
    /// one with that name.
    #[test]
    fn a_folder_moved_before_it_is_held_is_refused() {
        let fixture = Fixture::new("moved");
        let identity = fixture.create();
        for (held, replaced) in HELD
            .into_iter()
            .flat_map(|held| [(held, false), (held, true)])
        {
            let found = fixture.look_up(NAME, identity).unwrap();
            fs::rename(fixture.path(NAME), fixture.path(OTHER)).unwrap();
            if replaced {
                assert_ne!(fixture.create(), identity);
            }
            // Holding it still works, so only looking it up again can refuse it.
            assert!(native::open(Some(found.as_handle()), "", held.mode()).is_ok());
            assert!(fixture.hold_found(held, found, identity).is_none());
            if replaced {
                fs::remove_dir(fixture.path(NAME)).unwrap();
            }
            // It is not left held, and is accepted again once back.
            fs::rename(fixture.path(OTHER), fixture.path(NAME)).unwrap();
            assert!(fixture.hold(held, identity).is_some());
        }
    }

    #[test]
    fn only_the_expected_folder_is_found_and_none_is_created() {
        let fixture = Fixture::new("found");
        let (volume, id) = fixture.create();
        assert!(fixture.look_up(NAME, (volume, id)).is_some());
        for other in [(!volume, id), (volume, id ^ 1), (volume, id ^ 1 << 32)] {
            assert!(fixture.look_up(NAME, other).is_none(), "{other:x?}");
        }
        // Windows would open the expected folder by either of these names.
        let parent = native::identity(fixture.parent.as_handle()).unwrap();
        assert!(fixture.look_up("", (parent.volume, parent.id)).is_none());
        let trailing = format!("{NAME}\\");
        assert!(fixture.look_up(&trailing, (volume, id)).is_none());
        // Missing.
        fs::remove_dir(fixture.path(NAME)).unwrap();
        assert!(fixture.look_up(NAME, (volume, id)).is_none());
        assert_eq!(fs::read_dir(&fixture.folder.0).unwrap().count(), 0);
    }

    /// Passing through a folder needs others to share reading, and adding files
    /// to it needs them to share writing.
    #[test]
    fn a_conflicting_open_prevents_holding_until_closed() {
        let fixture = Fixture::new("conflict");
        let identity = fixture.create();
        let all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let no_read = FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let no_write = FILE_SHARE_READ | FILE_SHARE_DELETE;
        // Whether the parent and the data folder can be held meanwhile.
        for (access, share, holds) in [
            (DELETE, all, [false, false]),
            (FILE_LIST_DIRECTORY, no_read, [false, true]),
            (FILE_LIST_DIRECTORY, no_write, [true, false]),
        ] {
            let other = OpenOptions::new()
                .access_mode((access | SYNCHRONIZE).0)
                .share_mode(share.0)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(fixture.path(NAME))
                .unwrap();
            assert!(fixture.look_up(NAME, identity).is_some());
            let held = || HELD.map(|held| fixture.hold(held, identity).is_some());
            assert_eq!(held(), holds, "{access:?} {share:?}");
            drop(other);
            assert_eq!(held(), [true; 2], "{access:?} {share:?}");
        }
    }

    /// The folder is as expected apart from its owner and rules.
    #[test]
    fn an_ordinary_folder_is_not_held() {
        let fixture = Fixture::new("ordinary");
        let (volume, id) = fixture.create();
        for held in HELD {
            assert!(fixture.hold(held, (volume, id)).is_some(), "{held:?}");
        }
        let parent = fixture.parent.as_handle();
        assert!(HeldDirectory::hold(parent, NAME, volume, id, &SERVICE).is_none());
        assert!(fixture.renames());
        assert!(HeldParent::hold(parent, NAME, volume, id, &SERVICE).is_none());
        assert!(fixture.renames());
    }

    /// Both folders are as expected apart from their owners and rules. The parent
    /// is held without checking its own, so that the one inside can be tried.
    #[test]
    fn a_held_parent_does_not_hold_the_folder_inside_it() {
        let fixture = Fixture::new("inside");
        let identity = fixture.create();
        let parent = HeldParent {
            folder: fixture.hold(Held::Parent, identity).unwrap(),
            _root: fixture.parent.as_handle(),
            volume: identity.0,
            service: SERVICE,
        };
        let [inside, moved] = [NAME, OTHER].map(|name| fixture.path(NAME).join(name));
        fs::create_dir(&inside).unwrap();
        let folder = parent.folder.as_handle();
        let data = native::open(Some(folder), NAME, Open::SyncFolder).unwrap();
        let id = native::identity(data.as_handle()).unwrap().id;
        // An open handle inside could itself keep the parent from being renamed.
        drop(data);
        assert!(parent.hold_data(NAME, id).is_none());
        fs::rename(&inside, &moved).unwrap();
        // Refusing it did not release the parent.
        assert!(!fixture.renames());
        drop(parent);
        fs::remove_dir(&moved).unwrap();
        assert!(fixture.renames());
    }

    /// Stops at the ordinary or absent top folder, before anything inside it is
    /// tried: only an administrator could set up a location that suits.
    #[test]
    fn an_ordinary_or_absent_location_is_refused_without_a_call() {
        let fixture = Fixture::new("location");
        let (volume, id) = fixture.create();
        // Only its owner and rules are at fault.
        assert!(fixture.hold(Held::Parent, (volume, id)).is_some());
        let expected = ExpectedLocation {
            location_id: id,
            lock: ExpectedLock {
                volume,
                parent_id: ID,
                file_id: ID,
            },
            inventory_id: ID,
        };
        for name in [NAME, OTHER] {
            let mut called = false;
            let root = fixture.parent.as_handle();
            let used = with_locked_location(root, name, expected, &SERVICE, |_| called = true);
            assert_eq!(used, Err(Refusal::Unavailable), "{name}");
            let used = with_monitor_lock(root, name, expected, ID, &SERVICE, |_| called = true);
            assert_eq!(used, Err(Refusal::Unavailable), "{name}");
            let guard = hold_observation(root, name, expected, &SERVICE);
            assert_eq!(guard.err(), Some(Refusal::Unavailable), "{name}");
            assert!(!called, "{name}");
            // Nothing was created or kept held.
            assert_eq!(fs::read_dir(&fixture.folder.0).unwrap().count(), 1);
            assert_eq!(fs::read_dir(fixture.path(NAME)).unwrap().count(), 0);
            assert!(fixture.renames(), "{name}");
        }
    }

    #[test]
    fn a_folder_is_opened_to_hold_only_by_an_empty_name_in_a_parent() {
        let fixture = Fixture::new("mode");
        fixture.create();
        let parent = Some(fixture.parent.as_handle());
        let folder = native::open(parent, NAME, Open::SyncFolder).unwrap();
        for held in HELD {
            let open = |parent, name| native::open(parent, name, held.mode()).err();
            assert_eq!(open(Some(folder.as_handle()), ""), None);
            assert_eq!(open(parent, NAME), Some(STATUS_INVALID_PARAMETER));
            assert_eq!(open(None, ""), Some(STATUS_INVALID_PARAMETER));
        }
    }

    /// Holds an ordinary folder as the guard does, without checking its owner and rules,
    /// which only an administrator could set up as expected.
    #[test]
    fn only_one_guard_holds_a_folder_until_dropped() {
        let fixture = Fixture::new("guard");
        let (volume, id) = fixture.create();
        let guard = || fixture.hold(Held::Coordination, (volume, id));
        let all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let open = |access: FILE_ACCESS_RIGHTS, share: FILE_SHARE_MODE| {
            OpenOptions::new()
                .access_mode((access | SYNCHRONIZE).0)
                .share_mode(share.0)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(fixture.path(NAME))
        };
        let parent = Some(fixture.parent.as_handle());

        let first = guard().unwrap();
        assert!(guard().is_none());
        assert!(!fixture.renames());
        // Listing the folder, or opening it as those who take a lock do, still works.
        assert!(open(FILE_LIST_DIRECTORY, all).is_ok());
        let folder = native::open(parent, NAME, Open::FolderAndPermissions).unwrap();
        drop(first);
        assert!(fixture.renames());
        // Neither kind of open handle prevents the next guard.
        let listing = open(FILE_LIST_DIRECTORY, all).unwrap();
        assert!(guard().is_some());
        drop(listing);

        // The guard needs writing to be shared, and does not share it.
        let no_write = FILE_SHARE_READ | FILE_SHARE_DELETE;
        for (access, share) in [(FILE_LIST_DIRECTORY, no_write), (FILE_ADD_FILE, all)] {
            let other = open(access, share).unwrap();
            assert!(guard().is_none(), "{access:?}");
            drop(other);
            assert!(guard().is_some(), "{access:?}");
        }

        let reopen = |parent, name| native::open(parent, name, Open::GuardFolder).err();
        assert_eq!(reopen(Some(folder.as_handle()), ""), None);
        assert_eq!(reopen(parent, NAME), Some(STATUS_INVALID_PARAMETER));
        assert_eq!(reopen(None, ""), Some(STATUS_INVALID_PARAMETER));

        // Only its owner and rules are at fault, and it is not left held.
        let root = fixture.parent.as_handle();
        assert!(hold_expected(Held::Coordination, root, NAME, volume, id, &SERVICE).is_none());
        assert!(fixture.renames());
    }

    /// The SID of the service with these last parts.
    pub fn service_sid([a, b, c, d, e]: [u32; 5]) -> Vec<u8> {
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

    const ROLES: [Role; 3] = [Role::LockFolder, Role::LockFile, Role::DataParent];
    /// Those that are folders.
    const PARENTS: [Role; 2] = [Role::LockFolder, Role::DataParent];

    /// What the service may do with what `role` names.
    fn role_rights(role: Role) -> FILE_ACCESS_RIGHTS {
        let common = FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
        match role {
            Role::LockFolder => common,
            Role::LockFile => common | FILE_READ_DATA,
            Role::DataParent => common | FILE_TRAVERSE,
        }
    }

    /// The flags of the rules for SYSTEM and Administrators.
    fn role_flags(role: Role) -> u8 {
        match role {
            Role::LockFolder | Role::LockFile => 0,
            Role::DataParent => (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE).0 as u8,
        }
    }

    /// The rules proposed for `role` and `SERVICE`: SYSTEM, Administrators, the
    /// service.
    fn role_rules(role: Role) -> [Vec<u8>; 3] {
        let flags = role_flags(role);
        [
            allow(flags, FILE_ALL_ACCESS.0, &sid(5, &[18])),
            allow(flags, FILE_ALL_ACCESS.0, &sid(5, &[32, 544])),
            allow(0, role_rights(role).0, &service_sid(SERVICE)),
        ]
    }

    /// The descriptor of any role holding `rules`, as `encode` returns it.
    fn role_descriptor(rules: &[Vec<u8>]) -> ([u32; ROLE_UNITS], u32) {
        encode(0x9004, &sid(5, &[32, 544]), rules)
    }

    /// Tries every choice of up to three rules in every order, under the header
    /// of a complete descriptor, so that only the rules can be refused.
    #[test]
    fn each_role_rule_is_needed_exactly_once_in_any_order() {
        for role in ROLES {
            let mut choices = role_rules(role).to_vec();
            let (complete, bytes) = role_descriptor(&choices);
            assert_eq!(bytes, 128);
            // The fourth choice leaves a rule out.
            choices.push(Vec::new());
            let mut accepted = 0;
            for number in 0..4_usize.pow(3) {
                let mut order = [1, 4, 16].map(|place| number / place % 4);
                let rules = order.map(|index| choices[index].clone());
                let (mut units, _) = role_descriptor(&rules);
                units[..11].copy_from_slice(&complete[..11]);
                let fits = role_fits(role, bytes, &units, &SERVICE);
                order.sort_unstable();
                assert_eq!(fits, order == [0, 1, 2], "{role:?} {number}");
                accepted += usize::from(fits);
            }
            assert_eq!(accepted, 6);
        }
    }

    /// Covers every field of the owner, header and rules.
    #[test]
    fn every_bit_of_a_role_descriptor_counts() {
        for role in ROLES {
            let (units, bytes) = role_descriptor(&role_rules(role));
            for bit in 0..ROLE_BYTES * 8 {
                let mut changed = units;
                changed[bit / 32] ^= 1 << (bit % 32);
                assert!(
                    !role_fits(role, bytes, &changed, &SERVICE),
                    "{role:?} bit {bit}"
                );
            }
            assert!(role_fits(role, bytes, &units, &SERVICE));
        }
    }

    #[test]
    fn a_role_must_be_granted_to_the_expected_service() {
        for role in ROLES {
            let (units, bytes) = role_descriptor(&role_rules(role));
            for part in 0..5 {
                let mut other = SERVICE;
                other[part] += 1;
                assert!(
                    !role_fits(role, bytes, &units, &other),
                    "{role:?} part {part}"
                );
            }
        }
    }

    #[test]
    fn no_role_is_accepted_as_another() {
        for role in ROLES {
            let (units, bytes) = role_descriptor(&role_rules(role));
            for expected in ROLES {
                assert_eq!(
                    role_fits(expected, bytes, &units, &SERVICE),
                    role == expected,
                    "{role:?} as {expected:?}"
                );
            }
        }
    }

    /// Only the service's rights are wrong. Neither folder may allow listing, nor
    /// may the lock file lack reading. Generic read also allows reading extended
    /// attributes, which none needs.
    #[test]
    fn a_role_granting_other_rights_is_refused() {
        for role in ROLES {
            let others = ROLES.into_iter().filter(|&other| other != role);
            for rights in others.map(role_rights).chain([FILE_GENERIC_READ]) {
                let mut rules = role_rules(role);
                rules[2] = allow(0, rights.0, &service_sid(SERVICE));
                let (units, bytes) = role_descriptor(&rules);
                assert_eq!(bytes, 128);
                assert!(
                    !role_fits(role, bytes, &units, &SERVICE),
                    "{role:?} {rights:?}"
                );
            }
        }
    }

    /// Only what is inherited is wrong, in one rule or in both of those that
    /// always agree. All the rights are as expected.
    #[test]
    fn a_role_with_other_inheritance_is_refused() {
        let inherited = role_flags(Role::DataParent);
        for role in ROLES {
            for changed in [&[0][..], &[1], &[0, 1], &[2]] {
                let mut rules = role_rules(role);
                for &rule in changed {
                    // The byte after the type.
                    rules[rule][1] ^= inherited;
                }
                let (units, bytes) = role_descriptor(&rules);
                assert_eq!(bytes, 128);
                assert!(
                    !role_fits(role, bytes, &units, &SERVICE),
                    "{role:?} {changed:?}"
                );
            }
        }
    }

    #[test]
    fn the_size_of_a_role_descriptor_must_be_exact() {
        for role in ROLES {
            let (units, _) = role_descriptor(&role_rules(role));
            for bytes in [0, 124, 127, 129, 132, 164, u32::MAX] {
                assert!(
                    !role_fits(role, bytes, &units, &SERVICE),
                    "{role:?} {bytes} bytes"
                );
            }
        }
    }

    /// The rules proposed for the monitor lock: SYSTEM, Administrators.
    fn monitor_rules() -> [Vec<u8>; 2] {
        [
            allow(0, FILE_ALL_ACCESS.0, &sid(5, &[18])),
            allow(0, FILE_ALL_ACCESS.0, &sid(5, &[32, 544])),
        ]
    }

    /// The monitor lock's descriptor holding `rules`, as `encode` returns it.
    fn monitor_descriptor(rules: &[Vec<u8>]) -> ([u32; MONITOR_UNITS], u32) {
        encode(0x9004, &sid(5, &[32, 544]), rules)
    }

    #[test]
    fn accepts_the_monitor_lock_as_measured_and_with_its_rules_reordered() {
        // Windows makes the same owner and rules from the text used to measure them.
        let (control, owner, dacl) = converted("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)");
        let units = [&[control, 20, 0, 0, 36], &owner[..], &dacl].concat();
        let [system, administrators] = monitor_rules();
        let measured = monitor_descriptor(&[system.clone(), administrators.clone()]);
        assert_eq!((&measured.0[..], measured.1), (&units[..], 88));
        let reordered = monitor_descriptor(&[administrators, system]);
        for (units, bytes) in [measured, reordered] {
            assert!(monitor_fits(bytes, &units));
        }
    }

    /// Covers the protection, the owner, and every right and flag of both rules.
    #[test]
    fn every_bit_and_the_size_of_the_monitor_lock_descriptor_count() {
        let (units, bytes) = monitor_descriptor(&monitor_rules());
        for bit in 0..MONITOR_BYTES * 8 {
            let mut changed = units;
            changed[bit / 32] ^= 1 << (bit % 32);
            assert!(!monitor_fits(bytes, &changed), "bit {bit}");
        }
        for bytes in [0, 84, 87, 89, 92, 128, u32::MAX] {
            assert!(!monitor_fits(bytes, &units), "{bytes} bytes");
        }
    }

    #[test]
    fn the_monitor_lock_needs_both_rules_and_allows_no_other() {
        let [system, administrators] = monitor_rules();
        let service = allow(0, role_rights(Role::LockFile).0, &service_sid(SERVICE));
        let (complete, size) = monitor_descriptor(&monitor_rules());
        for rules in [
            vec![],
            vec![system.clone()],
            vec![administrators.clone()],
            vec![system.clone(); 2],
            vec![administrators.clone(); 2],
            vec![system.clone(), service.clone()],
        ] {
            let (mut units, bytes) = monitor_descriptor(&rules);
            assert!(!monitor_fits(bytes, &units), "{rules:?}");
            // Nor if the header and size are those of the complete descriptor.
            units[..11].copy_from_slice(&complete[..11]);
            assert!(!monitor_fits(size, &units), "{rules:?}");
        }
        // A third rule, wherever it is, even if the header leaves it out.
        for place in 0..3 {
            let mut rules = monitor_rules().to_vec();
            rules.insert(place, service.clone());
            let (mut units, bytes) = monitor_descriptor(&rules);
            assert_eq!(bytes, 128);
            assert!(!monitor_fits(bytes, &units), "{place}");
            units[..11].copy_from_slice(&complete[..11]);
            assert!(!monitor_fits(bytes, &units), "{place}");
        }
    }
}
